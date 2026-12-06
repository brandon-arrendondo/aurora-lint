// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! ARR30-C: Do not form or use out-of-bounds pointers or array subscripts
//!
//! This rule checker detects various patterns of out-of-bounds array access including:
//! - Static array bounds violations
//! - Dynamic allocation bounds violations
//! - Pointer arithmetic beyond buffer bounds
//! - Variable Length Array (VLA) violations
//! - Function parameter array access without bounds checking
//! - Recursive function array access
//! - Dangerous library function usage (strcpy, sprintf, gets, etc.)
//!
//! # Known Limitations
//!
//! ## Macro Expansion
//! This implementation partially supports C preprocessor macros:
//!
//! **Supported:**
//! - Macro constants in array size declarations are resolved:
//!   ```c
//!   #define SIZE 10
//!   int arr[SIZE];  // SIZE is resolved to 10
//!   ```
//!
//! **NOT Supported:**
//! - Function-like macros that generate array accesses are NOT expanded.
//!   These appear as function calls to the parser, not as array subscripts.
//!
//! Example that will NOT be detected:
//! ```c
//! #define UNSAFE_ACCESS(arr, idx) arr[idx + 5]
//! int data[8];
//! UNSAFE_ACCESS(data, 6);  // Parser sees a function call, not data[11]
//! ```
//!
//! Proper detection would require:
//! - Running the C preprocessor (cpp or clang -E) before parsing
//! - Mapping violations back to original source locations via #line directives
//!
//! This is a complex architectural change that may be added in future versions.

use super::super::{CertRule, RuleViolation};
use crate::analyze::buffer_size::{self, BufferInfo, BufferSize};
use crate::analyze::cfg::{BlockId, FunctionCfg};
use crate::analyze::const_eval::{self, VarRangeMap};
use crate::analyze::context::{
    array_typedefs_in_reach, ArrayTypedef, ArrayTypedefsByFile, IncludeClosure, ProjectContext,
    TypedefLayer, TypedefSize,
};
use crate::analyze::dataflow::{
    compute_reaching_definitions, Definition, DefinitionKind, ReachingDefs,
};
use crate::analyze::function_summary::{collect_param_names, extract_function_name};
use crate::analyze::init_state::{file_proven_dead_lines, starts_in_dead_lines};
use crate::analyze::macro_expand::{
    self as macro_expand, collect_function_macro_arms, collect_function_macros, FunctionMacro,
    MacroArm, ProjectMacroArm,
};
use crate::analyze::name_writes::{FileNames, NameScope, ProjectNameTables, Scan};
use crate::analyze::noreturn;
use crate::analyze::preproc_arms;
use crate::analyze::side_effects;
use crate::analyze::value_range::RangeAnalysisResult;
use crate::analyze::vra_access;
use crate::manifest::Severity;
use crate::settings::IntFacts;
use lang_parsing_substrate::query;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use tree_sitter::Node;

// Import shared utility functions
use crate::utility::cert_c::ast_utils::{
    declaration_declarator_for, declaration_has_storage_class, declares_static,
    file_scope_declaration_where, file_scope_declarations, find_containing_for_loop,
    find_containing_function, find_containing_if_statement,
    find_enclosing_declaration_for_identifier, find_enclosing_declaration_where,
    find_identifier_in_declarator, find_parameter_declaration, get_identifier_from_declarator,
    get_node_text, is_address_of_expression, is_declaration_scope, resolve_identifier_binding,
    resolve_identifier_declarator, static_macro_names_in_scope, tree_root, IdentifierBinding,
};
use crate::utility::cert_c::call_roles;
use crate::utility::cert_c::data_model::{Fact, Rank};
use crate::utility::cert_c::guard_dominance::{
    self, collect_call_arg_guards, has_dominating_comparison, ComparisonKind,
};
use crate::utility::cert_c::node_children::NodeChildren;
use crate::utility::cert_c::nonzero_facts;
use crate::utility::cert_c::string_copy_guard;
use crate::utility::cert_c::terminator_store;

/// A constant store to an index: its byte span and value.
type StoreValue = (usize, usize, isize);

/// The declarations of one member array name, as each one's byte range,
/// static size and line.
type MemberArmSizes = Vec<(std::ops::Range<usize>, usize, usize)>;

/// A constant store to an index, as [`Arr30C::index_read_across_arms`] reads
/// it.
struct ArmStore<'t> {
    ident: Node<'t>,
    /// The arms enclosing it that do not hold the access, outermost first.
    arms: Vec<preproc_arms::EnclosingArm<'t>>,
    /// Whether it may not run on the way to the access.
    conditional: bool,
    value: StoreValue,
}

/// What a constant index holds at an access, read from the stores that reach
/// it, across preprocessor arms where they decide it.
enum ArmRead {
    /// Some configuration leaves a value this reading cannot say: the index
    /// is a variable.
    Unknown,
    /// One value per way to the access, in source order, each value once.
    /// `declined` when what the stores leave depends on something the fold
    /// does not follow, so that it claims no value, unless the value range at
    /// the access holds only one.
    Values {
        values: Vec<StoreValue>,
        declined: bool,
        /// Some store, or the index's declaration, sits in an arm apart from
        /// the access.
        across_arms: bool,
    },
}

/// [`FunctionReach`] per function start; `None` where there is no graph.
type FunctionReachCache = HashMap<usize, Option<Rc<FunctionReach>>>;

/// An object written in a function: its name and the scope its declarator
/// declares it in. Two declarations of one name directly in one scope can
/// only be alternative preprocessor arms, so they are one object.
type ObjectKey = (String, Option<usize>);

/// Per object: what it holds on entry, and its writes as (byte, whether it
/// is the object's own declaration, whether it may not run although its
/// statement does).
type ObjectWrites = HashMap<ObjectKey, (EntryValue, Vec<(usize, bool, bool)>)>;

/// What an object holds when its function is entered.
#[derive(Clone)]
enum EntryValue {
    /// Nothing: an automatic local, which only its writes give a value.
    Unset,
    /// Something from outside: a parameter, or a file-scope or `extern`
    /// object.
    Unknown,
    /// A `static` local holds what the last call left: its initializer
    /// (these byte offsets) or any write of the function, or `None` when it
    /// has no initializer to read.
    Kept(Option<Vec<usize>>),
}

/// The writes to the objects a function subscripts with, or subscripts,
/// and which of them reach each block over the function's control-flow
/// graph: goto and label edges, `continue`, loop back edges and `switch`
/// cases included, which no reading of the syntax alone follows. Built once
/// per function, for every such object in one pass.
struct FunctionReach {
    /// The function's own start: the byte of every value on entry.
    entry: usize,
    reaching: ReachingDefs,
    /// The definitions of each block, by index into `reaching.definitions`.
    defs_by_block: HashMap<BlockId, Vec<usize>>,
    /// Every statement of the graph: `(start, end, block, index in block)`.
    statements: Vec<(usize, usize, BlockId, usize)>,
    /// Per object: the variable its definitions carry, and what it holds on
    /// entry; absent for one never written, and `None` for one with a write
    /// in no statement of the graph.
    objects: HashMap<ObjectKey, Option<(String, EntryValue)>>,
}

/// The writes that may be the last before a read of one object.
struct Reached {
    /// Byte offsets of the writes; the function's start for a value on
    /// entry from outside.
    writes: Vec<usize>,
    /// A `static` local's value from an earlier call is among them, which
    /// value ranges, reading one call, do not see.
    kept: bool,
}

/// What [`Arr30C::index_read_over_flow`] reads of an index.
enum FlowRead {
    /// Every write that may reach is a constant store: their values, and
    /// whether a `static` local's value from an earlier call is among them.
    Values { values: Vec<StoreValue>, kept: bool },
    /// Some write that may reach is no constant store. `last` is the last
    /// write that may reach, where every one is in the function itself.
    Variable { last: Option<usize> },
}

impl FunctionReach {
    /// The innermost statement of the graph holding the byte `at`.
    fn locate(&self, at: usize) -> Option<(BlockId, usize)> {
        self.statements
            .iter()
            .filter(|(start, end, _, _)| *start <= at && at < *end)
            .min_by_key(|(start, end, _, _)| end - start)
            .map(|&(_, _, block, index)| (block, index))
    }

    /// The writes to `object` that may be the last before the byte `at`:
    /// the last one earlier in its own block, else every one reaching the
    /// block. `entry` is what the object holds on entry when it is never
    /// written. `None` when the graph cannot say.
    fn reaching_at(&self, object: &ObjectKey, entry: &EntryValue, at: usize) -> Option<Reached> {
        let (variable, entry) = match self.objects.get(object) {
            Some(Some((variable, entry))) => (Some(variable.as_str()), entry),
            Some(None) => return None,
            None => (None, entry),
        };
        let (block, index) = self.locate(at)?;
        let ids: Vec<usize> = match variable {
            None => Vec::new(),
            Some(variable) => {
                let defs = &self.reaching.definitions;
                let mut earlier: Vec<usize> = self
                    .defs_by_block
                    .get(&block)
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|&i| {
                        let d = &defs[i];
                        d.variable == variable
                            && (d.statement_index < index
                                || (d.statement_index == index && d.byte_offset < at))
                    })
                    .collect();
                earlier.sort_by_key(|&i| {
                    std::cmp::Reverse((defs[i].statement_index, defs[i].byte_offset))
                });
                // Back from `at` to the last write in the block that surely
                // runs, with every one that may run after it; with none,
                // what reaches the block too.
                let mut ids = Vec::new();
                let mut definite = false;
                for i in earlier {
                    ids.push(i);
                    if defs[i].kind != DefinitionKind::MayAssignment {
                        definite = true;
                        break;
                    }
                }
                if !definite {
                    ids.extend(
                        self.reaching
                            .reaching_in
                            .get(&block)
                            .into_iter()
                            .flatten()
                            .copied()
                            .filter(|&i| defs[i].variable == variable),
                    );
                }
                ids
            }
        };
        let mut writes = Vec::new();
        let mut kept = false;
        let from_entry = match variable {
            None => true,
            Some(_) => ids
                .iter()
                .any(|&i| self.reaching.definitions[i].byte_offset == self.entry),
        };
        for &i in &ids {
            let at = self.reaching.definitions[i].byte_offset;
            if at != self.entry {
                writes.push(at);
            }
        }
        if from_entry {
            match entry {
                EntryValue::Unset => {}
                EntryValue::Unknown | EntryValue::Kept(None) => writes.push(self.entry),
                EntryValue::Kept(Some(from)) => {
                    kept = true;
                    writes.extend(from.iter().copied());
                }
            }
        }
        writes.sort_unstable();
        writes.dedup();
        Some(Reached { writes, kept })
    }
}

/// What [`Arr30C::try_resolve_variable_to_constant`] makes of an index.
enum ResolvedIndex {
    Constant(isize),
    /// Nothing known: a variable index.
    Variable,
    /// The fold declined across arms, and it claims nothing about the
    /// index, as a value or as a variable (see [`ArmRead::Values`]).
    Declined,
}

/// What a jump after a store does to it.
#[derive(Clone, Copy, PartialEq)]
enum StoreJump {
    /// `return`, `goto` or a call that never returns: not on the way to the
    /// access this store is apart from.
    Leaves,
    /// `break` or `continue`: may or may not reach the access.
    Loops,
}

/// Which arms of one chain can compile at all.
struct ChainLiveness {
    /// One per arm, the `#if`'s first.
    live: Vec<bool>,
    /// The file proves the opening arm is always taken.
    opening_taken: bool,
}

/// Byte ranges of nodes, kept where a node's lifetime cannot be.
type ByteRanges = Vec<(usize, usize)>;

/// The names a file declares, with the source buffer's address and length
/// and the tree root's id they were read from.
type KeptFileNames = ((usize, usize, usize), std::rc::Rc<FileNames>);

/// A [`crate::utility::cert_c::loop_counter::CountingLoop`] by the byte
/// ranges and kinds of its nodes, kept across the accesses of one file.
struct CountingLoopRanges {
    decl: ((usize, usize), String),
    low: i64,
    limit: ((usize, usize), String),
    inclusive: bool,
    step: i64,
}

pub struct Arr30C {
    /// Macros any scanned file defines as `static`
    /// (`ProjectContext::static_macro_names`).
    project_static_macros: RefCell<Arc<HashSet<String>>>,
    /// The scan's macro definitions and function names, which classify the
    /// names a body uses when asking whether it writes a parameter.
    project_names: RefCell<Option<ProjectNameTables>>,
    /// Every arm of every function-like macro, the scan's
    /// (`ProjectContext::function_macro_arms`, with the files making each)
    /// and this file's own, which stand for a name the file defines: a
    /// guard's bound spelled through one (`idx < ARRAY_SIZE(tbl)`) is read
    /// only when every arm in force is the element-count idiom.
    project_macro_arms: RefCell<Arc<HashMap<String, Vec<ProjectMacroArm>>>>,
    file_macro_arms: RefCell<HashMap<String, Vec<MacroArm>>>,
    /// The resolved include graph (`ProjectContext::include_edges`), the
    /// scanned file's path, and its include closure, walked once per file:
    /// which headers' macro arms can be in force here.
    include_edges: RefCell<Arc<HashMap<String, Vec<String>>>>,
    file_path: RefCell<Option<std::path::PathBuf>>,
    include_closure: RefCell<Option<Option<IncludeClosure>>>,
    /// The array typedefs of the project's files
    /// (`ProjectContext::array_typedefs_by_file`), and per typedef name its
    /// definitions in this file's headers, looked up once per file
    /// ([`Self::header_typedef_definitions`]). Only the lookup is kept: the
    /// layers it gives depend on the macro constants a caller resolves a
    /// named size with.
    array_typedefs_by_file: RefCell<Arc<ArrayTypedefsByFile>>,
    header_typedef_definitions: RefCell<HashMap<String, Option<Rc<Vec<ArrayTypedef>>>>>,
    /// Per function: the writes to the objects its subscripts name and the
    /// definitions reaching each block over its CFG. Cleared per file.
    function_reach_cache: RefCell<FunctionReachCache>,
    /// Per function: where each name is first tested (see
    /// [`Arr30C::first_test_sites`]). Cleared per file.
    index_test_site_cache: RefCell<HashMap<usize, Rc<HashMap<String, usize>>>>,
    /// Those plus the file being scanned's own; set per file.
    static_macros: RefCell<HashSet<String>>,
    function_cfgs: RefCell<Arc<HashMap<usize, FunctionCfg>>>,
    vra_results: RefCell<Arc<HashMap<usize, RangeAnalysisResult>>>,
    /// Macro/enum/const constants gathered cross-file by the prescan
    /// (`context.macro_constants`). Merged with per-file constants so that
    /// buffer sizes defined in headers or other translation units resolve.
    macro_constants: RefCell<Arc<HashMap<String, i64>>>,
    /// Per-function cache of blob/value-accessor-tainted pointer names, keyed by
    /// the function node's start byte. `check_unbounded_decode_loop` runs once
    /// per loop; memoizing keeps the taint scan O(functions) instead of
    /// O(loops × function size) on large real-world files. Cleared per file.
    decode_taint_cache: RefCell<HashMap<usize, HashSet<String>>>,
    /// Per-function cache of `const char *` / `const unsigned char *` parameter
    /// names (and their cast-aliases) that have no paired length parameter —
    /// candidate unbounded input buffers for the param-decoder index over-read
    /// family (sqlite `kvvfsDecode` class). Keyed by function start
    /// byte. Cleared per file.
    param_decode_buf_cache: RefCell<HashMap<usize, HashSet<String>>>,
    /// Function start bytes that already produced a param-decoder over-read
    /// finding, so nested loops in the same function don't each emit one. Cleared
    /// per file.
    param_decode_reported: RefCell<HashSet<usize>>,
    /// Per-translation-unit interprocedural over-read summary, keyed by function
    /// name: the positional indices of `const char *` parameters that the
    /// function walks unbounded (embedded-increment subscript with no length
    /// bound). Drives a callsite over-read detector, where the
    /// over-reading loop sits in a helper (`readUtf8(z, ...)`) and the caller
    /// passes a tainted pointer (+offset) with no length argument. Built once per
    /// file; `None` until the root pass populates it. Cleared per file.
    helper_overread_summary: RefCell<Option<HashMap<String, Vec<usize>>>>,
    /// Per-file caller-validation summary, keyed by function name: the
    /// positional parameter indices that EVERY call site *in this file*
    /// bounds-checks before passing. Drives the validate-then-act suppression
    /// in `check_unvalidated_param_index`; see
    /// `build_caller_validated_params`. `None` until the root pass populates
    /// it. Cleared per file.
    caller_validated_params: RefCell<Option<HashMap<String, HashSet<usize>>>>,
    /// The cross-file half of the same summary, lifted from the prescan
    /// (`FunctionSummary::callsite_param_validated`): parameter indices that
    /// EVERY call site *in the whole scanned project* bounds-checks. Extends
    /// `caller_validated_params` to a callee whose only callers live in another
    /// translation unit, which the per-file summary cannot see at all. Empty
    /// when no prescan ran (a single-file scan, a unit test), which is why both
    /// summaries are kept rather than the file-local one being retired.
    project_validated_params: RefCell<HashMap<String, HashSet<usize>>>,
    /// The project's functions whose summary says they return a fresh
    /// allocation (`FunctionSummary::returns_allocation`): a wrapper such as
    /// `zero_alloc(&rc, bytes)` counts as an allocator where the size of
    /// what it returns is read. Empty when no prescan ran.
    project_allocating: RefCell<HashSet<String>>,
    /// File-scope-only buffer bindings (globals, struct/union member
    /// arrays, typedef-array members) — see `analyze_global_scope_buffers`.
    /// Computed once per file at the root `check()` call and used as the
    /// reset base for each function's own buffer tracking in
    /// `check_with_buffer_info`'s `function_definition` arm, so two
    /// functions with a same-named local buffer never conflate each
    /// other's size/allocation_line. Cleared per file.
    global_scope_buffers: RefCell<HashMap<String, BufferInfo>>,
    /// Names of object-like macros whose replacement text is exactly the null
    /// terminator (`#define EOS '\0'`, `#define NUL 0`), so that the
    /// terminator-bound test in `check_while_loop_pointer_increment` reads
    /// `while (*p != EOS)` as the NUL-terminated walk it is. Kept separate from
    /// `macro_constants` because `const_eval` evaluates integer literals only,
    /// so a character-literal `#define` never lands there. Cleared per file.
    null_sentinel_macros: RefCell<HashSet<String>>,
    /// Typedef-array-size table for the current file (`analyze_typedefs`),
    /// cached alongside `global_scope_buffers` so re-scanning each
    /// function's own locals doesn't re-run the whole-file regex scan once
    /// per function. Cleared per file.
    cached_typedefs: RefCell<HashMap<String, usize>>,
    /// This file's macro/enum/const constants (`collect_constants`), the
    /// same table the prescan sizes symbolic array bounds with, kept so
    /// `buffer_in_scope_at` can size a re-resolved declaration identically
    /// without every caller threading the table through. Cleared per file.
    cached_file_constants: RefCell<HashMap<String, i64>>,
    /// `find_preproc_conflicted_arrays` of the file being scanned; set per
    /// file.
    preproc_conflicted_arrays: RefCell<HashSet<String>>,
    /// The `(name, line)` of each struct or union member array in the
    /// file-scope buffer map: a size for an access through a member only.
    /// Set per file.
    member_array_entries: RefCell<HashSet<(String, usize)>>,
    /// The names the file being scanned declares, for the loop-counter
    /// proofs' [`NameScope`], with the source buffer and tree root they were
    /// read from. Read once per file.
    file_names: RefCell<Option<KeptFileNames>>,
    /// What `loop_counter::counting_loop` showed of a `for` loop of the file
    /// being scanned, by the loop's node id, the counter, and the address of
    /// the constants table it read with: an access in the same loop asks
    /// again. Kept as byte ranges. Set per file.
    counting_loops: RefCell<HashMap<(usize, String, usize), Option<CountingLoopRanges>>>,
    /// Each struct or union member array declared under a name more than
    /// once with a static size, as the declaration's byte range and its size:
    /// one per `#if` arm, which an access picks among by its own arm. Set per
    /// file.
    member_array_arms: RefCell<HashMap<String, MemberArmSizes>>,
    /// Where the file defines each macro, read once per file for
    /// `member_size_in_this_arm`.
    macro_definitions: RefCell<preproc_arms::MacroDefinitions>,
    /// The file-scope declarations of a name, as byte ranges, read once per
    /// name per file: an access to a guarded global asks at every use.
    file_scope_declarations: RefCell<HashMap<String, Rc<ByteRanges>>>,
    /// Every file-scope declaration, as byte ranges, under each identifier
    /// it holds, read once per file: a file of many guarded globals asks
    /// about each name once, and walking the file per name is quadratic.
    file_scope_by_identifier: RefCell<Option<HashMap<String, ByteRanges>>>,
    /// A function's local declarations of a name, as byte ranges, keyed by
    /// the function's start and the name, read once per file: a name only a
    /// struct member sizes is looked for at every use.
    local_declarations: RefCell<HashMap<(usize, String), Rc<ByteRanges>>>,
    /// The integer data model the settings credit: which limit macros and
    /// `sizeof` values are constants.
    data_model: Cell<IntFacts>,
    /// The settings of the scan, for whether a standard noreturn call ends
    /// a path.
    settings: RefCell<Option<std::sync::Arc<crate::settings::AnalysisSettings>>>,
    /// The typedefs and struct fields this file sees, which type an index by
    /// the declaration it resolves to.
    visible_types: RefCell<crate::analyze::context::VisibleTypes>,
    /// The typedefs this file's headers declare, for whether a type name
    /// between a strcpy length guard and its copy is one.
    header_typedefs: RefCell<string_copy_guard::HeaderTypedefs>,
    /// Whether this checker judges string terminator stores and nothing
    /// else: the instance STR31-C asks, which owns those stores. The
    /// registered ARR30-C leaves them alone.
    terminator_stores_only: Cell<bool>,
    /// Whether STR31-C runs in this scan. It owns the terminator stores;
    /// when it is off they stay this rule's, so that some rule still
    /// reports them.
    terminator_owner_runs: Cell<bool>,
}

/// Represents an index value that can be constant or variable
#[derive(Debug)]
#[allow(dead_code)]
enum IndexValue {
    Constant(isize),                   // Changed from usize to support negative indices
    Expression(String, Option<isize>), // Expression text and evaluated constant if possible
    Variable(String),
    Unknown,
}

/// Represents a pointer arithmetic offset
#[derive(Debug)]
#[allow(dead_code)]
enum OffsetValue {
    Constant(usize),
    Variable(String),
    Unknown,
}

/// Represents a pointer alias mapping
#[derive(Debug, Clone)]
struct PointerAlias {
    alias_name: String,      // The pointer variable name (e.g., "ptr", "int_array")
    original_buffer: String, // The original buffer name (e.g., "arr", "buffer")
    element_size_bytes: Option<usize>, // Element size for cast pointers (e.g., 4 for int, 1 for char)
    /// Whether a call may store the pointer: it is not an automatic local
    /// or parameter of the function, or that function takes its address.
    call_may_store: bool,
    /// Whether something after the store that made the alias may have
    /// given the pointer another value or stepped it, so it is the buffer
    /// on some paths only. Pointer arithmetic still reads it by its
    /// offset; a subscript in a loop counting below anything takes no size
    /// from it.
    partial: bool,
}

/// Accessors that return a pointer into untrusted/binary data that is *not*
/// guaranteed to be NUL-terminated or length-validated at the call site.
/// Walking such a pointer in a decode loop without a dominating bound check is
/// an out-of-bounds read (the sqlite real-world ARR30 FN family of
/// varint / terminator-chase decode loops over column/blob bytes). Gating on a
/// blob/value accessor — rather than any `char *` — keeps the plain
/// NUL-terminated C-string walk idiom (`while (*s) s++;`) out of scope, since
/// that pointer is the caller's responsibility to terminate.
const UNTRUSTED_BLOB_ACCESSORS: &[&str] = &[
    "sqlite3_column_blob",
    "sqlite3_column_text",
    "sqlite3_column_text16",
    "sqlite3_value_blob",
    "sqlite3_value_text",
    "sqlite3_value_text16",
];

/// Varint readers that consume a bounded-but-unchecked run of continuation
/// bytes from a pointer. Called in a decode loop over an untrusted pointer with
/// no `p < end` guard, they over-read past the buffer (CERT ARR30-C).
const VARINT_READERS: &[&str] = &[
    "getVarint",
    "getVarint32",
    "sqlite3GetVarint",
    "sqlite3GetVarint32",
    "fts3GetVarint",
    "fts3GetVarint32",
    "fts5GetVarint",
    "fts5GetVarint32",
];

/// Identifier-name substrings that [`subtree_has_bound_named_identifier`]
/// accepts as evidence a bounds check is present.
///
/// The match is a substring, not a whole token, and that is inherited
/// behavior rather than a choice: any name merely *containing* one of these
/// (`silence`, `discount`, `calendar`) counts as a bounds check and can
/// suppress a real violation. Recorded as a false-negative risk in section
/// 6.2 of docs/design/arr30-arr38-buffer-size-scoping.md; narrowing it to
/// token equality is a behavior change and deliberately not bundled with
/// an earlier dedup pass.
const BOUND_NAME_SUBSTRINGS: &[&str] = &["size", "length", "count"];

/// As [`BOUND_NAME_SUBSTRINGS`], plus the abbreviated `len` that
/// `check_while_loop_pointer_increment` additionally accepts. Kept as its
/// own list so the two call sites' differing sensitivity stays explicit.
const BOUND_NAME_SUBSTRINGS_WITH_LEN: &[&str] = &["size", "length", "count", "len"];

impl CertRule for Arr30C {
    fn reads_header_facts(&self) -> bool {
        true
    }

    fn set_analysis_settings(&self, settings: &std::sync::Arc<crate::settings::AnalysisSettings>) {
        self.data_model.set(settings.facts);
        *self.settings.borrow_mut() = Some(settings.clone());
    }

    fn set_visible_types(&self, types: &crate::analyze::context::VisibleTypes) {
        *self.visible_types.borrow_mut() = types.clone();
    }

    fn rule_id(&self) -> &'static str {
        "ARR30-C"
    }

    fn description(&self) -> &'static str {
        "Do not form or use out-of-bounds pointers or array subscripts"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn cert_id(&self) -> &'static str {
        "ARR30-C"
    }

    fn set_function_cfgs(&self, cfgs: &Arc<HashMap<usize, FunctionCfg>>) {
        *self.function_cfgs.borrow_mut() = Arc::clone(cfgs);
    }

    fn set_vra_results(&self, results: &Arc<HashMap<usize, RangeAnalysisResult>>) {
        *self.vra_results.borrow_mut() = Arc::clone(results);
    }

    fn set_project_context(&self, context: &ProjectContext) {
        *self.project_static_macros.borrow_mut() = context.static_macro_names.clone();
        *self.project_names.borrow_mut() = Some(ProjectNameTables::of(context));
        *self.project_macro_arms.borrow_mut() = Arc::clone(&context.function_macro_arms);
        *self.include_edges.borrow_mut() = Arc::clone(&context.include_edges);
        self.header_typedefs.borrow_mut().set_project(context);
        *self.array_typedefs_by_file.borrow_mut() = Arc::clone(&context.array_typedefs_by_file);
        *self.macro_constants.borrow_mut() = context.macro_constants.clone();
        *self.project_validated_params.borrow_mut() = context
            .function_summaries
            .iter()
            .filter(|(_, s)| !s.callsite_param_validated.is_empty())
            .map(|(name, s)| (name.clone(), s.callsite_param_validated.clone()))
            .collect();
        *self.project_allocating.borrow_mut() = context
            .function_summaries
            .iter()
            .filter(|(_, s)| s.returns_allocation)
            .map(|(name, _)| name.clone())
            .collect();
    }

    fn needs_vra(&self) -> bool {
        true
    }

    fn set_file_path(&self, path: &std::path::Path) {
        *self.file_path.borrow_mut() = Some(path.to_path_buf());
        *self.include_closure.borrow_mut() = None;
        self.header_typedef_definitions.borrow_mut().clear();
        self.header_typedefs.borrow_mut().set_file(path);
    }

    fn set_enabled_rules(&self, enabled: &dyn Fn(&str) -> bool) {
        self.terminator_owner_runs.set(enabled("STR31-C"));
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        // Analyze all buffer allocations once at root level
        if node.parent().is_none() {
            self.decode_taint_cache.borrow_mut().clear();
            *self.static_macros.borrow_mut() =
                static_macro_names_in_scope(source, &self.project_static_macros.borrow());
            self.param_decode_buf_cache.borrow_mut().clear();
            self.param_decode_reported.borrow_mut().clear();
            *self.null_sentinel_macros.borrow_mut() = collect_null_sentinel_macros(node, source);
            // Build the interprocedural over-read helper summary for this file:
            // function name -> indices of `const char *` params it
            // walks unbounded. Consumed by `check_overread_helper_callsite`.
            *self.helper_overread_summary.borrow_mut() =
                Some(self.build_helper_overread_summary(node, source));
            // Which parameters this file's callers already bounds-check before
            // passing. Consumed by `check_unvalidated_param_index`.
            *self.caller_validated_params.borrow_mut() =
                Some(self.build_caller_validated_params(node, source));
            let mut buffer_info = self.analyze_buffer_allocations(source);
            let pointer_aliases = self.analyze_pointer_aliases(source, &buffer_info);
            // An earlier fix: the file-scope-only base each function's own buffer
            // tracking resets to in `check_with_buffer_info`'s
            // `function_definition` arm, plus the typedef table it's built
            // from, cached so it isn't recomputed per function.
            *self.global_scope_buffers.borrow_mut() = self.analyze_global_scope_buffers(source);
            *self.cached_typedefs.borrow_mut() = self.analyze_typedefs(source);
            // Shared file-local function-like macro collection
            // (`crate::analyze::macro_expand`) — replaces ARR30's former private
            // extractor. Same per-file scope; deletes a duplicate of the engine
            // used by MEM30/EXP33/DCL31.
            let function_macros = collect_function_macros(node, source);
            *self.file_macro_arms.borrow_mut() = collect_function_macro_arms(source);
            self.function_reach_cache.borrow_mut().clear();
            self.index_test_site_cache.borrow_mut().clear();
            *self.file_names.borrow_mut() = None;
            self.counting_loops.borrow_mut().clear();
            let flexible_array_structs = self.find_flexible_array_structs(node, source);

            // An earlier fix: a C99/struct-hack flexible array member's *declared*
            // size (often a literal `[1]` or empty `[]`) is a placeholder --
            // the real element count lives at whatever allocation reserves
            // `sizeof(struct X) + n * sizeof(elem)`-style extra space for it
            // (directly, or via a macro wrapping that expression). Once such
            // an allocation is found anywhere in the file, stop treating the
            // member's declared size as a hard bound: every access to it
            // was, until now, checked against the placeholder size and
            // flagged regardless of how the real (structurally correlated)
            // count was proven safe elsewhere -- 0% TP across 4 real-world
            // oracles (measured in a delta-adjudication of ARR30-C).
            let variable_sized_flexible_members = self.find_variable_sized_flexible_members(
                source,
                &flexible_array_structs,
                &function_macros,
            );
            for member in &variable_sized_flexible_members {
                if let Some(buf) = buffer_info.get_mut(member) {
                    buf.size = BufferSize::Unknown;
                }
                if let Some(buf) = self.global_scope_buffers.borrow_mut().get_mut(member) {
                    buf.size = BufferSize::Unknown;
                }
            }

            // An earlier fix: the same array declared with DIFFERENT sizes in two
            // mutually exclusive preprocessor branches. Which one is compiled
            // depends on a macro this analysis does not evaluate, so neither
            // size is a fact about the built kernel -- and the name-keyed
            // buffer map keeps whichever declaration it saw last, which is
            // how accesses inside `#ifdef CHECKPOINT_PROFILER` came to be
            // reported against the `#else` branch's much larger array. Treat
            // the size as unknown rather than claim the wrong one.
            let conflicted = self.find_preproc_conflicted_arrays(node, source);
            for name in &conflicted {
                if let Some(buf) = buffer_info.get_mut(name) {
                    buf.size = BufferSize::Unknown;
                }
                if let Some(buf) = self.global_scope_buffers.borrow_mut().get_mut(name) {
                    buf.size = BufferSize::Unknown;
                }
            }
            *self.preproc_conflicted_arrays.borrow_mut() = conflicted;
            self.file_scope_declarations.borrow_mut().clear();
            *self.file_scope_by_identifier.borrow_mut() = None;
            self.local_declarations.borrow_mut().clear();

            // Collect macro/enum/const constants for loop bound resolution
            let macro_constants = self.collect_constants(node, source);
            *self.cached_file_constants.borrow_mut() = macro_constants.clone();

            self.check_with_buffer_info(
                node,
                source,
                &buffer_info,
                &pointer_aliases,
                &function_macros,
                &flexible_array_structs,
                &macro_constants,
            )
        } else {
            // This shouldn't happen as we control recursion, but handle gracefully
            Vec::new()
        }
    }
}

impl Arr30C {
    /// A checker that judges string terminator stores and nothing else, for
    /// STR31-C, which owns them: what this check proves of the index there
    /// is what STR31-C would otherwise have to prove again.
    pub(crate) fn for_terminator_stores() -> Self {
        let checker = Self::new();
        checker.terminator_stores_only.set(true);
        checker
    }

    pub fn new() -> Self {
        Self {
            project_static_macros: RefCell::new(Arc::new(HashSet::new())),
            project_names: RefCell::new(None),
            project_macro_arms: RefCell::default(),
            file_macro_arms: RefCell::default(),
            include_edges: RefCell::default(),
            file_path: RefCell::default(),
            include_closure: RefCell::default(),
            array_typedefs_by_file: RefCell::default(),
            header_typedef_definitions: RefCell::default(),
            function_reach_cache: RefCell::default(),
            index_test_site_cache: RefCell::default(),
            static_macros: RefCell::new(HashSet::new()),
            function_cfgs: RefCell::new(Arc::default()),
            vra_results: RefCell::new(Arc::default()),
            macro_constants: RefCell::new(Arc::new(HashMap::new())),
            decode_taint_cache: RefCell::new(HashMap::new()),
            param_decode_buf_cache: RefCell::new(HashMap::new()),
            param_decode_reported: RefCell::new(HashSet::new()),
            helper_overread_summary: RefCell::new(None),
            caller_validated_params: RefCell::new(None),
            project_validated_params: RefCell::new(HashMap::new()),
            project_allocating: RefCell::new(HashSet::new()),
            global_scope_buffers: RefCell::new(HashMap::new()),
            null_sentinel_macros: RefCell::new(HashSet::new()),
            cached_typedefs: RefCell::new(HashMap::new()),
            cached_file_constants: RefCell::new(HashMap::new()),
            preproc_conflicted_arrays: RefCell::new(HashSet::new()),
            member_array_entries: RefCell::new(HashSet::new()),
            file_names: RefCell::new(None),
            counting_loops: RefCell::new(HashMap::new()),
            member_array_arms: RefCell::new(HashMap::new()),
            macro_definitions: RefCell::default(),
            file_scope_declarations: RefCell::new(HashMap::new()),
            file_scope_by_identifier: RefCell::new(None),
            local_declarations: RefCell::new(HashMap::new()),
            data_model: Cell::new(IntFacts::default()),
            settings: RefCell::default(),
            visible_types: RefCell::default(),
            header_typedefs: RefCell::default(),
            terminator_stores_only: Cell::new(false),
            terminator_owner_runs: Cell::new(true),
        }
    }

    /// Collect compile-time integer constants for the current file: macro
    /// `#define`s, enums, and file-scope `[static] const` declarations, plus
    /// `<limits.h>`/`<stdint.h>` builtins. Uses the shared
    /// [`const_eval::collect_macro_constants`] (the same extractor that feeds
    /// the prescan context) rather than ARR30's former private parser, then
    /// merges in cross-file constants from the prescan (`set_project_context`)
    /// for names not defined in this file. Per-file definitions win.
    fn collect_constants(&self, root: &Node, source: &str) -> HashMap<String, i64> {
        const_eval::merged_macro_constants(
            &self.macro_constants.borrow(),
            root,
            source,
            self.data_model.get(),
        )
    }

    /// VRA-derived variable ranges at `expr_node`: its block's entry ranges
    /// carried through the block's statements before it, so `i--; a[i]`
    /// reads `i` after the step.
    fn vra_var_ranges_at(
        &self,
        expr_node: &Node,
        source: &str,
        macros: &HashMap<String, i64>,
    ) -> Option<VarRangeMap> {
        vra_access::var_ranges_replay_at(
            &self.function_cfgs.borrow(),
            &self.vra_results.borrow(),
            expr_node,
            source,
            macros,
        )
    }

    /// Analyze all buffer allocations in the source code using AST traversal.
    ///
    /// This is a *whole-file, name-keyed* map: it deliberately also walks
    /// into every function body, so two different functions that happen to
    /// declare a same-named local buffer will conflate — whichever
    /// declaration is encountered last in source order wins the map entry.
    /// That's harmless for this map's one remaining purpose (feeding
    /// `analyze_pointer_aliases`, which only ever does an existence check —
    /// `buffers.contains_key(name)` — to decide whether an identifier is a
    /// *tracked buffer at all*, never reading its size or allocation_line).
    /// It is NOT safe to use for size/line-sensitive violation checks across
    /// function boundaries; see `analyze_global_scope_buffers` and its use
    /// in `check_with_buffer_info`'s `function_definition` arm.
    fn analyze_buffer_allocations(&self, source: &str) -> HashMap<String, BufferInfo> {
        let mut buffers = HashMap::new();

        // Parse the source code into AST
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&crate::parser::c_language())
            .expect("Error loading C grammar");

        let tree = match parser.parse(source, None) {
            Some(t) => t,
            None => return buffers,
        };

        let root_node = tree.root_node();

        // Collect macro/enum/const constants (shared const_eval extractor +
        // cross-file prescan constants) for resolving symbolic buffer sizes.
        let macros = self.collect_constants(&root_node, source);

        // Second pass: collect typedef information (still needed for typedef arrays)
        let typedefs = self.analyze_typedefs(source);

        // Analyze struct member arrays declared with typedefs
        self.analyze_struct_typedef_members(source, &typedefs, &mut buffers);

        // Traverse AST to find all declarations, including those nested in
        // function bodies.
        self.extract_buffers_from_ast(&root_node, source, &mut buffers, &typedefs, &macros, true);

        buffers
    }

    /// Like `analyze_buffer_allocations`, but scoped to *file scope only*:
    /// globals, struct/union member arrays, and typedef-array members —
    /// never a local declared inside a function body. This is the safe,
    /// collision-free base that every function starts its own buffer
    /// tracking from in `check_with_buffer_info`'s `function_definition`
    /// arm: each function then layers its own locals on top via
    /// a fresh `extract_buffers_from_ast` call scoped to just that
    /// function's body, so two functions with a same-named local buffer
    /// (different size, different declaration line) never see each other's
    /// entry.
    fn analyze_global_scope_buffers(&self, source: &str) -> HashMap<String, BufferInfo> {
        let mut buffers = HashMap::new();

        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&crate::parser::c_language())
            .expect("Error loading C grammar");

        let tree = match parser.parse(source, None) {
            Some(t) => t,
            None => return buffers,
        };

        let root_node = tree.root_node();
        *self.macro_definitions.borrow_mut() =
            preproc_arms::MacroDefinitions::collect(&root_node, source);

        let macros = self.collect_constants(&root_node, source);
        let typedefs = self.analyze_typedefs(source);

        self.analyze_struct_typedef_members(source, &typedefs, &mut buffers);
        self.analyze_struct_field_array_buffers(
            &root_node,
            source,
            &typedefs,
            &macros,
            &mut buffers,
        );
        *self.member_array_entries.borrow_mut() = buffers
            .values()
            .map(|b| (b.name.clone(), b.allocation_line))
            .collect();

        // `include_function_bodies = false`: do not descend into any
        // function_definition's body here.
        self.extract_buffers_from_ast(&root_node, source, &mut buffers, &typedefs, &macros, false);

        buffers
    }

    /// Track array-typed struct/union member fields (e.g. `Matrix
    /// stack[RL_MAX_MATRIX_STACK_SIZE];` inside a struct body) as buffers.
    ///
    /// `extract_buffers_from_ast` only walks top-level `declaration` nodes,
    /// but a struct member is a `field_declaration` node in tree-sitter-c's
    /// grammar -- a declaration directly inside a struct/union body was
    /// never seen at all, so an access like `RLGL.State.stack[idx]` had no
    /// buffer size to check against and silently produced no violation,
    /// regardless of whether `idx` was validated (real example:
    /// raylib's rlgl.h `RLGL.State.stack[RL_MAX_MATRIX_STACK_SIZE]`).
    /// `field_declaration` reuses the same declarator grammar as
    /// `declaration`, so the existing extractor works unmodified once
    /// pointed at the right node kind.
    fn analyze_struct_field_array_buffers(
        &self,
        root: &Node,
        source: &str,
        typedefs: &HashMap<String, usize>,
        macros: &HashMap<String, i64>,
        buffers: &mut HashMap<String, BufferInfo>,
    ) {
        let mut sized: HashMap<String, MemberArmSizes> = HashMap::new();
        for field in query::find_descendants_of_kind(*root, "field_declaration") {
            if let Some(mut buffer) =
                self.extract_buffer_from_declaration_with_typedefs(&field, source, typedefs)
            {
                if let BufferSize::Symbolic(ref sym) = buffer.size {
                    if let Some(&value) = macros.get(sym) {
                        buffer.size = BufferSize::Static(value as usize);
                    }
                }
                if let BufferSize::Static(size) = buffer.size {
                    sized.entry(buffer.name.clone()).or_default().push((
                        field.byte_range(),
                        size,
                        buffer.allocation_line,
                    ));
                }
                // A member is known here by its name alone, and the first
                // declaration of a name sizes it.
                buffers.entry(buffer.name.clone()).or_insert(buffer);
            }
        }
        // Where the same name is declared with several sizes, each in an arm
        // no build compiles with the others (`keycodes[256]` under one `#if`
        // arm and `keycodes[512]` under another), each build has only its own
        // arm's (ADR-0010): an access picks its arm's declaration
        // (`member_size_in_this_arm`), and one no arm decides is held to the
        // smallest, which some build has. Members of different structs that
        // share a name are not alternatives, and keep the first.
        let field_at = |range: &std::ops::Range<usize>| {
            let mut node = root.descendant_for_byte_range(range.start, range.end)?;
            while node.byte_range() != *range || node.kind() != "field_declaration" {
                node = node.parent()?;
            }
            Some(node)
        };
        sized.retain(|_, declarations| {
            if declarations
                .iter()
                .all(|(_, size, _)| *size == declarations[0].1)
            {
                return false;
            }
            let nodes: Vec<Node> = declarations
                .iter()
                .filter_map(|(range, _, _)| field_at(range))
                .collect();
            nodes.len() == declarations.len()
                && nodes.iter().enumerate().all(|(i, a)| {
                    nodes[i + 1..]
                        .iter()
                        .all(|b| preproc_arms::never_compile_together(a, b, source))
                })
        });
        for (name, declarations) in &sized {
            if let (Some(entry), Some(&(_, size, line))) = (
                buffers.get_mut(name),
                declarations.iter().min_by_key(|(_, size, _)| *size),
            ) {
                entry.size = BufferSize::Static(size);
                entry.allocation_line = line;
            }
        }
        *self.member_array_arms.borrow_mut() = sized;
    }

    /// Extract function-like macros from preprocessor directives
    /// Recursively extract buffer allocations from AST.
    ///
    /// `include_function_bodies` controls whether this descends into a
    /// `function_definition`'s body at all. Callers building the shared
    /// file-scope base (`analyze_global_scope_buffers`) pass
    /// `false` so function-local buffers from different functions never
    /// land in the same name-keyed map; callers that need every buffer in
    /// the file regardless of scope (`analyze_buffer_allocations`, whose
    /// only remaining consumer just does a name-existence check for
    /// pointer-alias detection) pass `true`.
    /// Whether every declarator of `declaration` declares a function
    /// (`int f(int a[3]);`, `char *g(void);`), so it declares no object.
    /// A pointer to a function or an array of them is an object.
    fn declares_only_functions(declaration: &Node) -> bool {
        let mut cursor = declaration.walk();
        let mut declarators = declaration
            .children_by_field_name("declarator", &mut cursor)
            .peekable();
        declarators.peek().is_some()
            && declarators.all(|declarator| {
                let mut d = declarator;
                loop {
                    match d.kind() {
                        "pointer_declarator" => match d.child_by_field_name("declarator") {
                            Some(inner) => d = inner,
                            None => return false,
                        },
                        "function_declarator" => {
                            return d
                                .child_by_field_name("declarator")
                                .is_some_and(|inner| inner.kind() == "identifier");
                        }
                        _ => return false,
                    }
                }
            })
    }

    fn extract_buffers_from_ast(
        &self,
        node: &Node,
        source: &str,
        buffers: &mut HashMap<String, BufferInfo>,
        typedefs: &HashMap<String, usize>,
        macros: &HashMap<String, i64>,
        include_function_bodies: bool,
    ) {
        if !include_function_bodies && node.kind() == "function_definition" {
            return;
        }

        // Check if this node is a declaration. A prototype declares no
        // object: `void add(Mesh *m, Vec3 vertices[3]);` sizes nothing, and
        // its parameter's `[3]` is not even a size (C11 6.7.6.3p7).
        if node.kind() == "declaration" && !Self::declares_only_functions(node) {
            if let Some(mut buffer) =
                self.extract_buffer_from_declaration_with_typedefs(node, source, typedefs)
            {
                // Try to resolve macro constants in buffer size
                if let BufferSize::Symbolic(ref sym) = buffer.size {
                    if let Some(&value) = macros.get(sym) {
                        buffer.size = BufferSize::Static(value as usize);
                    }
                }

                // Handle realloc: keep existing buffer if it has smaller size
                if let Some(existing) = buffers.get(&buffer.name) {
                    match (&existing.size, &buffer.size) {
                        (
                            BufferSize::DynamicCalculated(old_size),
                            BufferSize::DynamicCalculated(new_size),
                        ) => {
                            if new_size < old_size {
                                buffers.insert(buffer.name.clone(), buffer.clone());
                            }
                        }
                        _ => {
                            buffers.insert(buffer.name.clone(), buffer.clone());
                        }
                    }
                } else {
                    buffers.insert(buffer.name.clone(), buffer.clone());
                }

                // For multidimensional arrays, extract inner dimensions
                self.extract_multidimensional_buffers(node, source, buffers, macros);
            } else {
                // A pointer to an array is no buffer, but the arrays it
                // points to have dimensions.
                self.extract_multidimensional_buffers(node, source, buffers, macros);
            }

            // Also check for VLA declarations using typedef
            // VLAs need special handling as they may not be caught by AST alone
            if let Some(mut vla_buffer) = self.extract_vla_from_declaration(node, source, typedefs)
            {
                // Try to resolve macro constants in VLA buffer size
                if let BufferSize::Symbolic(ref sym) = vla_buffer.size {
                    if let Some(&value) = macros.get(sym) {
                        vla_buffer.size = BufferSize::Static(value as usize);
                    }
                }

                // Only insert if not already in map (prefer the already-resolved version)
                if !buffers.contains_key(&vla_buffer.name) {
                    buffers.insert(vla_buffer.name.clone(), vla_buffer);
                }
            }
        }

        // Check if this node is a struct_specifier or union_specifier to extract member arrays
        if node.kind() == "struct_specifier" || node.kind() == "union_specifier" {
            self.extract_struct_member_arrays(node, source, buffers);
        }

        // Check for assignment expressions with malloc (e.g., matrix[i] = malloc(...))
        // This handles dynamic allocations inside loops
        if node.kind() == "assignment_expression" || node.kind() == "expression_statement" {
            let assign_node = if node.kind() == "assignment_expression" {
                Some(*node)
            } else if node.kind() == "expression_statement" {
                // Look for assignment_expression child
                node.child(0)
                    .filter(|c| c.kind() == "assignment_expression")
            } else {
                None
            };

            if let Some(assign) = assign_node {
                if let Some((buf_name, buf_info)) =
                    self.extract_buffer_from_assignment(&assign, source)
                {
                    // Insert wildcard buffers from malloc assignments
                    buffers.insert(buf_name, buf_info);
                }
            }
        }

        // Recursively process children
        for child in node.child_nodes() {
            self.extract_buffers_from_ast(
                &child,
                source,
                buffers,
                typedefs,
                macros,
                include_function_bodies,
            );
        }
    }

    /// Extract member arrays from struct_specifier or union_specifier node
    /// Handles patterns like:
    /// typedef struct {
    ///     char name[10];    // Extracts "name" with size 10
    ///     int scores[5];    // Extracts "scores" with size 5
    /// } Student;
    /// typedef union {
    ///     char bytes[4];    // Extracts "bytes" with size 4
    ///     int value;
    /// } Data;
    fn extract_struct_member_arrays(
        &self,
        node: &Node,
        source: &str,
        buffers: &mut HashMap<String, BufferInfo>,
    ) {
        // Find the field_declaration_list child node
        for child in node.child_nodes() {
            if child.kind() == "field_declaration_list" {
                // Process each field_declaration within the list
                for field in child.child_nodes() {
                    if field.kind() == "field_declaration" {
                        // Extract array member from field_declaration
                        if let Some(member_info) =
                            self.extract_array_from_field_declaration(&field, source)
                        {
                            buffers.insert(member_info.name.clone(), member_info);
                        }
                    }
                }
            }
        }
    }

    /// Extract array information from a field_declaration node
    /// Handles patterns like: char name[10]; or int scores[5];
    fn extract_array_from_field_declaration(
        &self,
        node: &Node,
        source: &str,
    ) -> Option<BufferInfo> {
        // Look for array_declarator within the field_declaration
        for child in node.child_nodes() {
            if child.kind() == "array_declarator" {
                // Extract member name and size from array_declarator
                let mut member_name: Option<String> = None;
                let mut array_size: Option<usize> = None;

                for j in 0..child.child_count() {
                    if let Some(declarator_child) = child.child(j) {
                        match declarator_child.kind() {
                            "field_identifier" => {
                                // Struct member names use field_identifier
                                member_name = Some(
                                    source[declarator_child.start_byte()
                                        ..declarator_child.end_byte()]
                                        .to_string(),
                                );
                            }
                            "identifier" if j == 0 => {
                                // Could also be a regular identifier in some cases
                                member_name = Some(
                                    source[declarator_child.start_byte()
                                        ..declarator_child.end_byte()]
                                        .to_string(),
                                );
                            }
                            "number_literal" => {
                                // Array size
                                let size_str = &source
                                    [declarator_child.start_byte()..declarator_child.end_byte()];
                                array_size = size_str.parse().ok();
                            }
                            _ => {}
                        }
                    }
                }

                // If we found both name and size, create BufferInfo
                if let (Some(name), Some(size)) = (member_name, array_size) {
                    return Some(BufferInfo {
                        name,
                        size: BufferSize::Static(size),
                        element_type: "struct_member".to_string(),
                        allocation_line: node.start_position().row + 1,
                        alloc_bytes: None,
                    });
                }
            }
        }
        None
    }

    /// Extract VLA (Variable Length Array) from declaration node
    fn extract_vla_from_declaration(
        &self,
        node: &Node,
        source: &str,
        _typedefs: &HashMap<String, usize>,
    ) -> Option<BufferInfo> {
        // Look for array_declarator with identifier size (not number_literal)
        for child in node.child_nodes() {
            if child.kind() == "init_declarator" {
                // Check first child for array_declarator
                if let Some(declarator) = child.child(0) {
                    if declarator.kind() == "array_declarator" {
                        return self.extract_vla_from_array_declarator(&declarator, source);
                    }
                }
            } else if child.kind() == "array_declarator" {
                return self.extract_vla_from_array_declarator(&child, source);
            }
        }
        None
    }

    /// Extract VLA from array_declarator if size is symbolic
    fn extract_vla_from_array_declarator(&self, node: &Node, source: &str) -> Option<BufferInfo> {
        let mut var_name: Option<String> = None;
        let mut size_expr: Option<String> = None;

        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                match child.kind() {
                    "identifier" if i == 0 => {
                        var_name = Some(source[child.start_byte()..child.end_byte()].to_string());
                    }
                    "identifier" if i > 0 => {
                        // This is a symbolic size (VLA)
                        let expr = &source[child.start_byte()..child.end_byte()];
                        // Verify it's not a number
                        if !expr.chars().all(|c| c.is_numeric()) {
                            size_expr = Some(expr.to_string());
                        }
                    }
                    "number_literal" => {
                        // This is a static size, not a VLA
                        return None;
                    }
                    _ => {}
                }
            }
        }

        if let (Some(name), Some(expr)) = (var_name, size_expr) {
            Some(BufferInfo {
                name,
                size: BufferSize::Symbolic(expr),
                element_type: "unknown".to_string(),
                allocation_line: node.start_position().row + 1,
                alloc_bytes: None,
            })
        } else {
            None
        }
    }

    /// Analyze pointer aliases in the source code using AST traversal
    fn analyze_pointer_aliases(
        &self,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> HashMap<String, PointerAlias> {
        let mut aliases = HashMap::new();

        // Parse the source code into AST
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&crate::parser::c_language())
            .expect("Error loading C grammar");

        let tree = match parser.parse(source, None) {
            Some(t) => t,
            None => return aliases,
        };

        let root_node = tree.root_node();

        // Traverse AST to find all pointer alias declarations
        self.extract_aliases_from_ast(&root_node, source, buffers, &mut aliases);

        aliases
    }

    /// Recursively extract pointer aliases from AST
    fn extract_aliases_from_ast(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
        aliases: &mut HashMap<String, PointerAlias>,
    ) {
        // Check if this node is a declaration
        // An alias made inside a function holds in that function alone
        // (`data = dataGoodBuffer;` in one test case is no alias of the
        // `data` another declares): it is keyed by the function too, and
        // read through [`Self::alias_at`].
        //
        // The alias must also hold on every path, read by
        // [`Self::alias_holds`].
        let containing = find_containing_function(node);
        let key = |name: &str| match containing {
            Some(func) => Self::alias_key_in(name, func.start_byte()),
            None => name.to_string(),
        };
        let holds = |alias: &PointerAlias, site: Option<Node>| {
            site.is_some_and(|site| Self::alias_holds(&site, &alias.original_buffer, source))
        };
        if node.kind() == "declaration" {
            if let Some(alias) = self.extract_alias_from_declaration(node, source, buffers) {
                let site = query::find_first_descendant(*node, |n| {
                    n.kind() == "identifier" && get_node_text(&n, source) == alias.alias_name
                });
                if holds(&alias, site) {
                    aliases.insert(key(&alias.alias_name), alias);
                }
            }
        }

        // Check for assignment expressions: "data = dataBadBuffer;"
        if node.kind() == "expression_statement" {
            if let Some(assign) = node.child(0) {
                if assign.kind() == "assignment_expression" {
                    if let (Some(left), Some(right)) = (
                        assign.child_by_field_name("left"),
                        assign.child_by_field_name("right"),
                    ) {
                        if left.kind() == "identifier" && right.kind() == "identifier" {
                            let lhs = &source[left.start_byte()..left.end_byte()];
                            let rhs = &source[right.start_byte()..right.end_byte()];
                            let alias = PointerAlias {
                                alias_name: lhs.to_string(),
                                original_buffer: rhs.to_string(),
                                element_size_bytes: None,
                                call_may_store: false,
                                partial: false,
                            };
                            if buffers.contains_key(rhs) && holds(&alias, Some(left)) {
                                aliases.insert(key(lhs), alias);
                            }
                        }
                    }
                }
            }
        }

        // Recursively process children
        for child in node.child_nodes() {
            self.extract_aliases_from_ast(&child, source, buffers, aliases);
        }
    }

    /// Whether the pointer `site` names is the buffer `original` wherever
    /// it is read in the function, whatever the order of its stores: every
    /// store to it there stores `original`, and nothing takes its address
    /// or steps it. Where `bufpt = buf;` is one case and `bufpt =
    /// va_arg(...)` another, or `reset(&p)` may store anything, the pointer
    /// has no one size. What a call or another function may store into a
    /// pointer that is not the function's own is the sibling walk's to
    /// read ([`Self::may_rebind`]). At file scope, no store in the file
    /// gives it anything else.
    fn alias_holds(site: &Node, original: &str, source: &str) -> bool {
        match find_containing_function(site) {
            Some(func) => Self::every_store_is(&func, site, original, source),
            None => Self::every_store_is(&tree_root(site), site, original, source),
        }
    }

    /// Whether a call made in `func` may store the pointer `site` names:
    /// it is not an automatic local or parameter of `func` by declaration
    /// (a file-scope or `static` pointer, which another function may
    /// store), or `func` takes its address.
    fn call_may_store(site: &Node, func: &Node, source: &str) -> bool {
        let name = get_node_text(site, source);
        let Some((decl, declarator)) = resolve_identifier_declarator(site, name, source) else {
            return true;
        };
        let automatic = func.start_byte() <= declarator.start_byte()
            && declarator.end_byte() <= func.end_byte()
            && !decl.child_nodes().any(|c| {
                c.kind() == "storage_class_specifier"
                    && matches!(get_node_text(&c, source), "static" | "extern")
            });
        !automatic || Self::address_taken_in(func, &declarator, name, source)
    }

    /// `alias`, made by a store at `site`, as the sibling walk records it:
    /// from that store on, until [`Self::may_rebind`] drops it. At file
    /// scope there is no order, so it is recorded only where it holds
    /// everywhere ([`Self::alias_holds`]).
    fn alias_from_here(site: &Node, mut alias: PointerAlias, source: &str) -> Option<PointerAlias> {
        match find_containing_function(site) {
            Some(func) => {
                alias.call_may_store = Self::call_may_store(site, &func, source);
                Some(alias)
            }
            None => Self::alias_holds(site, &alias.original_buffer, source).then_some(alias),
        }
    }

    /// Whether `scope` takes the address of the object `declarator`
    /// declares as `name`, by declaration.
    fn address_taken_in(scope: &Node, declarator: &Node, name: &str, source: &str) -> bool {
        let mut taken = false;
        Self::for_each_descendant(scope, &mut |n| {
            if taken || n.kind() != "pointer_expression" {
                return;
            }
            taken = n
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "&")
                && n.child_by_field_name("argument").is_some_and(|a| {
                    let a = Self::strip_parens(&a);
                    a.kind() == "identifier"
                        && get_node_text(&a, source) == name
                        && resolve_identifier_declarator(&a, name, source)
                            .is_none_or(|(_, d)| d.id() == declarator.id())
                });
        });
        taken
    }

    /// Whether `node` may give an alias `alias` recorded before it another
    /// value: it stores or steps a pointer of that name it does not itself
    /// declare (`p = arg();`, `p++`, `p += 4`), takes its address
    /// (`reset(&p)`), or makes a call where a call may store the pointer.
    fn may_rebind(node: &Node, alias: &PointerAlias, source: &str) -> bool {
        let name = alias.alias_name.as_str();
        let outside = |ident: &Node| {
            let ident = Self::strip_parens(ident);
            ident.kind() == "identifier"
                && get_node_text(&ident, source) == name
                && !resolve_identifier_declarator(&ident, name, source).is_some_and(|(_, d)| {
                    node.start_byte() <= d.start_byte() && d.end_byte() <= node.end_byte()
                })
        };
        let rebinds = |n: &Node| match n.kind() {
            "assignment_expression" => n.child_by_field_name("left").is_some_and(|l| outside(&l)),
            "update_expression" => n
                .child_by_field_name("argument")
                .is_some_and(|a| outside(&a)),
            "pointer_expression" => {
                n.child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&")
                    && n.child_by_field_name("argument")
                        .is_some_and(|a| outside(&a))
            }
            "call_expression" => alias.call_may_store,
            _ => false,
        };
        if rebinds(node) {
            return true;
        }
        let mut found = false;
        Self::for_each_descendant(node, &mut |n| {
            found = found || rebinds(&n);
        });
        found
    }

    /// Whether every store in `func` to the object `site` names (by
    /// declaration, ADR-0006) stores the buffer `original`, through casts
    /// and parentheses, and nothing takes that object's address. An
    /// occurrence that does not resolve is counted as the same object.
    fn every_store_is(func: &Node, site: &Node, original: &str, source: &str) -> bool {
        let name = get_node_text(site, source);
        let declared = resolve_identifier_declarator(site, name, source).map(|(_, d)| d.id());
        let same = |n: &Node| {
            let n = Self::strip_parens(n);
            n.kind() == "identifier"
                && get_node_text(&n, source) == name
                && match (
                    declared,
                    resolve_identifier_declarator(&n, name, source).map(|(_, d)| d.id()),
                ) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                }
        };
        let stores_original = |value: &Node| {
            let value = strip_parens_and_casts(*value);
            value.kind() == "identifier" && get_node_text(&value, source) == original
        };
        let mut agree = true;
        Self::for_each_descendant(func, &mut |n| {
            if !agree {
                return;
            }
            agree = match n.kind() {
                "assignment_expression" => {
                    let plain = n
                        .child_by_field_name("operator")
                        .is_some_and(|o| o.kind() == "=");
                    match (
                        n.child_by_field_name("left"),
                        n.child_by_field_name("right"),
                    ) {
                        (Some(left), Some(right)) if same(&left) => {
                            plain && stores_original(&right)
                        }
                        _ => true,
                    }
                }
                "update_expression" => !n.child_by_field_name("argument").is_some_and(|a| same(&a)),
                "init_declarator" => {
                    let target = n.child_by_field_name("declarator").and_then(|d| {
                        query::find_first_descendant(d, |x| x.kind() == "identifier")
                    });
                    match (target, n.child_by_field_name("value")) {
                        (Some(target), Some(value)) if same(&target) => stores_original(&value),
                        _ => true,
                    }
                }
                "pointer_expression" => {
                    !(n.child_by_field_name("operator")
                        .is_some_and(|o| o.kind() == "&")
                        && n.child_by_field_name("argument").is_some_and(|a| same(&a)))
                }
                _ => true,
            };
        });
        agree
    }

    /// The key of an alias `name` made in the function starting at byte
    /// `function_start`.
    fn alias_key_in(name: &str, function_start: usize) -> String {
        format!("{name}\u{0}{function_start}")
    }

    /// The alias `name` in force at `node`: one the walk recorded in scope
    /// there, or one made in the function `node` is in, or at file scope.
    fn alias_at<'m>(
        aliases: &'m HashMap<String, PointerAlias>,
        name: &str,
        node: &Node,
    ) -> Option<&'m PointerAlias> {
        aliases.get(name).or_else(|| {
            let func = find_containing_function(node)?;
            aliases.get(&Self::alias_key_in(name, func.start_byte()))
        })
    }

    /// Analyze typedef declarations for array types
    fn analyze_typedefs(&self, source: &str) -> HashMap<String, usize> {
        let mut typedefs = HashMap::new();

        // Pattern: typedef type TypeName[SIZE];
        let typedef_pattern = r"typedef\s+(?:\w+\s+)*\w+\s+(\w+)\s*\[\s*(\d+)\s*\]";

        if let Ok(re) = regex::Regex::new(typedef_pattern) {
            for caps in re.captures_iter(source) {
                if let (Some(typedef_name), Some(size_str)) = (caps.get(1), caps.get(2)) {
                    if let Ok(size) = size_str.as_str().parse::<usize>() {
                        typedefs.insert(typedef_name.as_str().to_string(), size);
                    }
                }
            }
        }

        typedefs
    }

    /// Analyze struct/union members that use typedef array types
    /// This handles cases like: struct { IntArray numbers; }
    fn analyze_struct_typedef_members(
        &self,
        source: &str,
        typedefs: &HashMap<String, usize>,
        buffers: &mut HashMap<String, BufferInfo>,
    ) {
        let lines: Vec<&str> = source.lines().collect();

        let re = regex::Regex::new(r"^\s*(\w+)\s+(\w+)\s*;").ok();
        for (line_idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();

            // Pattern: TypedefName member_name;
            // Look for lines that match typedef usage inside structs/unions
            if let Some(re) = &re {
                if let Some(caps) = re.captures(trimmed) {
                    if let (Some(type_match), Some(member_match)) = (caps.get(1), caps.get(2)) {
                        let type_name = type_match.as_str();
                        let member_name = member_match.as_str();

                        // Check if this is a known typedef
                        if let Some(&size) = typedefs.get(type_name) {
                            // Add as a tracked buffer using the member name
                            buffers.insert(
                                member_name.to_string(),
                                BufferInfo {
                                    name: member_name.to_string(),
                                    size: BufferSize::Static(size),
                                    element_type: type_name.to_string(),
                                    allocation_line: line_idx + 1,
                                    alloc_bytes: None,
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    /// Evaluate a memcpy/memmove count expression as a byte count.
    /// Handles:
    ///   - N*sizeof(T) → N * type_size_bytes
    ///   - (strlen(VAR)+1)*sizeof(char) → source_array_size * 1 (CWE-193)
    ///   - (wcslen(VAR)+1)*sizeof(wchar_t) → source_array_size * sizeof(wchar_t)
    ///     (CWE-193), at the table's width; a copy into a byte allocation,
    ///     where the width matters, is [`Self::wcslen_copy_into_byte_allocation`]'s
    ///   - Plain number → that many bytes
    fn evaluate_count_bytes(
        &self,
        count_expr: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Option<usize> {
        let trimmed = count_expr.trim();

        // Plain number
        if let Ok(n) = trimmed.parse::<usize>() {
            return Some(n);
        }

        // N*sizeof(T) → N * sizeof_bytes
        if trimmed.contains('*') && trimmed.contains("sizeof") {
            // Try strlen/wcslen resolution first
            if let Some(bytes) = self.resolve_strlen_sizeof_bytes(trimmed, buffers) {
                return Some(bytes);
            }
            // Fall back to plain N*sizeof(T)
            if let Some(mult_pos) = trimmed.find('*') {
                let count_str = trimmed[..mult_pos].trim();
                let sizeof_str = trimmed[mult_pos + 1..].trim();

                let count = buffer_size::extract_numeric_value(count_str);
                let sizeof_val = buffer_size::extract_sizeof_value(sizeof_str);

                if let (Some(c), Some(s)) = (count, sizeof_val) {
                    return Some(c * s);
                }
            }
        }

        // strlen(VAR) + 1 (without sizeof, implies sizeof(char)=1)
        if let Some(bytes) = self.resolve_strlen_plus_one(trimmed, buffers) {
            return Some(bytes);
        }

        None
    }

    /// Resolve (strlen(VAR)+1)*sizeof(char) or (wcslen(VAR)+1)*sizeof(wchar_t)
    /// to byte count using the source array size.
    fn resolve_strlen_sizeof_bytes(
        &self,
        expr: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Option<usize> {
        // Detect strlen or wcslen function call
        let fn_name = if expr.contains("strlen") {
            "strlen"
        } else if expr.contains("wcslen") {
            "wcslen"
        } else {
            return None;
        };

        // Extract variable name from strlen(VAR) or wcslen(VAR)
        let fn_start = expr.find(fn_name)?;
        let paren_start = expr[fn_start..].find('(')? + fn_start + 1;
        let paren_end = expr[paren_start..].find(')')? + paren_start;
        let var_name = expr[paren_start..paren_end].trim();

        // Look up variable in buffers
        let var_info = buffers.get(var_name)?;
        let var_elements = match var_info.size {
            BufferSize::Static(s) | BufferSize::DynamicCalculated(s) => s,
            _ => return None,
        };

        // Check for +1 pattern (null terminator inclusion)
        let has_plus_one = expr.contains("+ 1") || expr.contains("+1");

        // strlen(VAR) returns at most var_elements - 1
        // strlen(VAR) + 1 returns at most var_elements
        let count_elements = if has_plus_one {
            var_elements
        } else {
            var_elements.saturating_sub(1)
        };

        // Apply the sizeof multiplier from the expression: the caller only
        // resolves a count that spells one.
        let sizeof_val = buffer_size::extract_sizeof_value(expr)?;

        Some(count_elements * sizeof_val)
    }

    /// The byte-level comparison of a memcpy count with its destination's
    /// allocation (CWE-131 and CWE-193): the message when the count's bytes
    /// exceed the allocation's, `None` when they fit or either is unknown.
    fn memcpy_byte_overflow(
        &self,
        count_expr: &str,
        dest_info: &BufferInfo,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Option<String> {
        if let Some(verdict) = self.wcslen_copy_into_byte_allocation(count_expr, dest_info, buffers)
        {
            return verdict;
        }
        let dest_bytes = dest_info.alloc_bytes?;
        let count_bytes = self.evaluate_count_bytes(count_expr, buffers)?;
        (count_bytes > dest_bytes)
            .then(|| format!("memcpy copies {count_bytes} bytes into {dest_bytes}-byte buffer"))
    }

    /// Judge `memcpy(dest, src, (wcslen(src)+1) * sizeof(wchar_t))` into a
    /// destination allocated as a plain byte count (`malloc(m)`, no `sizeof`),
    /// where the width of `wchar_t` decides the finding. `None` when the call
    /// is not that shape, and the byte comparison judges it as before;
    /// `Some(None)` when it fits, `Some(Some(message))` when it overflows.
    ///
    /// A declared `wchar_t_bits` gives the width: the widest `sizeof(wchar_t)`
    /// it allows, `wchar_t_bits / CHAR_BIT` at the narrowest `CHAR_BIT`. An
    /// undeclared one is judged at the floor: a defect at some width it may
    /// have is reported. That width is bounded by
    /// [`IntFacts::wchar_bytes_bound`] where the facts give a bound, and is
    /// unbounded otherwise, so every nonzero copy then overflows some
    /// destination size. With the width undeclared the message names no
    /// byte count it cannot know.
    ///
    /// A source that is itself a plain byte allocation bounds the copy by its
    /// own bytes, whatever the width: `wcslen` stops inside it, so the copy
    /// takes at most its byte count with the terminator, one `wchar_t` fewer
    /// without, and that is compared with the destination's bytes directly.
    ///
    /// A destination scaled by `sizeof(wchar_t)` is left to the byte
    /// comparison, which sizes both sides at the same width so the width
    /// cancels.
    fn wcslen_copy_into_byte_allocation(
        &self,
        count_expr: &str,
        dest_info: &BufferInfo,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Option<Option<String>> {
        let compact: String = count_expr.split_whitespace().collect();
        if compact.contains("strlen(") || !compact.contains("wcslen(") {
            return None;
        }
        if !compact.contains("sizeof(wchar_t)") {
            return None;
        }
        let dest_bytes = dest_info.alloc_bytes?;
        match dest_info.size {
            BufferSize::Static(s) | BufferSize::DynamicCalculated(s) if s == dest_bytes => {}
            _ => return None,
        }
        let model = self.data_model.get();
        let declared_width = model
            .wchar_bits()
            .map(|bits| (bits / model.min_width(Rank::Char)).max(1) as usize);
        if let Some((source_bytes, plus_one)) =
            Self::wcslen_source_byte_allocation(&compact, buffers)
        {
            let bytes = if plus_one {
                source_bytes
            } else {
                source_bytes.saturating_sub(declared_width.unwrap_or(1))
            };
            return Some(
                (bytes > dest_bytes)
                    .then(|| format!("memcpy copies {bytes} bytes into {dest_bytes}-byte buffer")),
            );
        }
        // The source's element count, through the strlen-family resolver
        // at one byte per element.
        let elements = self.resolve_strlen_plus_one(count_expr, buffers)?;
        if let Some(width) = declared_width {
            let bytes = elements.checked_mul(width)?;
            return Some(
                (bytes > dest_bytes)
                    .then(|| format!("memcpy copies {bytes} bytes into {dest_bytes}-byte buffer")),
            );
        }
        let overflows = match model.wchar_bytes_bound() {
            Some(widest) => elements.saturating_mul(widest as usize) > dest_bytes,
            None => elements > 0,
        };
        Some(overflows.then(|| {
            format!(
                "memcpy copies {elements} * sizeof(wchar_t) bytes into {dest_bytes}-byte buffer"
            )
        }))
    }

    /// The byte count of the `wcslen` argument, and whether the count adds
    /// one for the terminator, when the whitespace-free count is exactly
    /// `wcslen(X) * sizeof(wchar_t)` or `(wcslen(X) + 1) * sizeof(wchar_t)`
    /// (either operand order, `1 + wcslen(X)` too) and `X` is a plain byte
    /// allocation (`malloc(m)`, no `sizeof`), whose size is a byte count
    /// rather than a count of `wchar_t` elements. Any other count (a larger
    /// offset, a second string, another factor) is not bounded by `X` alone.
    fn wcslen_source_byte_allocation(
        compact: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Option<(usize, bool)> {
        let length = compact
            .strip_suffix("*sizeof(wchar_t)")
            .or_else(|| compact.strip_prefix("sizeof(wchar_t)*"))?;
        let (call, plus_one) = match length
            .strip_prefix('(')
            .and_then(|inner| inner.strip_suffix(')'))
        {
            Some(inner) => {
                let call = inner
                    .strip_suffix("+1")
                    .or_else(|| inner.strip_prefix("1+"))?;
                (call, true)
            }
            None => (length, false),
        };
        let name = call.strip_prefix("wcslen(")?.strip_suffix(')')?;
        if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return None;
        }
        let source = buffers.get(name)?;
        let bytes = source.alloc_bytes?;
        match source.size {
            BufferSize::Static(s) | BufferSize::DynamicCalculated(s) if s == bytes => {
                Some((bytes, plus_one))
            }
            _ => None,
        }
    }

    /// Resolve strlen(VAR)+1 or wcslen(VAR)+1 (without sizeof wrapper)
    /// Used for strncpy(dest, src, strlen(src)+1) patterns
    fn resolve_strlen_plus_one(
        &self,
        expr: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Option<usize> {
        let fn_name = if expr.contains("strlen") {
            "strlen"
        } else if expr.contains("wcslen") {
            "wcslen"
        } else {
            return None;
        };

        // Extract variable name
        let fn_start = expr.find(fn_name)?;
        let paren_start = expr[fn_start..].find('(')? + fn_start + 1;
        let paren_end = expr[paren_start..].find(')')? + paren_start;
        let var_name = expr[paren_start..paren_end].trim();

        // Look up variable in buffers
        let var_info = buffers.get(var_name)?;
        let var_elements = match var_info.size {
            BufferSize::Static(s) | BufferSize::DynamicCalculated(s) => s,
            _ => return None,
        };

        // Check for +1
        let has_plus_one = expr.contains("+ 1") || expr.contains("+1");

        if has_plus_one {
            Some(var_elements)
        } else {
            Some(var_elements.saturating_sub(1))
        }
    }

    /// Get array name from subscript expression node
    fn get_array_name_from_subscript(&self, node: &Node, source: &str) -> Option<String> {
        let array_node = node.child(0)?;

        // If the child is itself a subscript_expression, we need the full text
        // For nested subscripts like matrix[0][5], this will return "matrix[0]"
        if array_node.kind() == "subscript_expression" {
            let text = &source[array_node.start_byte()..array_node.end_byte()];
            return Some(text.to_string());
        }

        let text = &source[array_node.start_byte()..array_node.end_byte()];

        // Check if this is member access (contains '.' or '->')
        if text.contains('.') {
            // Extract the member name after the last '.'
            if let Some(member) = text.split('.').next_back() {
                return Some(member.to_string());
            }
        }

        if text.contains("->") {
            // Extract the member name after the last '->'
            if let Some(member) = text.rsplit("->").next() {
                return Some(member.to_string());
            }
        }

        // Handle regular cases like arr[i], ptr[j]
        // Extract the base identifier
        let identifier = text
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .find(|s| !s.is_empty())?;

        Some(identifier.to_string())
    }

    /// The tracked buffer that `name` denotes AT `ident_node`, resolved by
    /// scope rather than by spelling (ADR-0006).
    ///
    /// `buffers` is keyed by name, and one function may declare a name more
    /// than once: valkey-cli.c's reshard prompt has `char buf[6]`, `char
    /// buf[255]` and `char buf[4]` in three blocks, and server.c's backlog
    /// check has `int mib[3]` and `int mib[2]` in mutually exclusive `#elif`
    /// branches. The per-function prescan keeps whichever declaration it saw
    /// LAST, so every `buf` access was reported against `buf[4]` and every
    /// `mib` access against `mib[2]` -- a size that is not the one on the
    /// line (a misfire per ADR-0005).
    ///
    /// Resolve the occurrence to its declaration. An entry recorded on that
    /// declaration's line is the one in scope, and stays (it may carry a
    /// later realloc). Otherwise:
    /// - an array declarator fixes its bound at the declaration, so the
    ///   bound is read from there and the entry is ignored;
    /// - a pointer declared here is sized by a later allocation, so the entry
    ///   stands only if that allocation lies within this declaration's scope;
    /// - failing both, nothing is known about this occurrence: silence, not
    ///   a guess from spelling.
    ///
    /// An occurrence that does not resolve to a `declaration` -- a parameter,
    /// a struct member, a name only a header declares -- keeps the name-keyed
    /// entry, since there is nothing in this file to check it against.
    ///
    /// `occurrence` must be the bare `identifier` node itself. A member
    /// access (`s.arg[7]`) names a field, not a variable, and resolving its
    /// spelling against the enclosing scopes would bind it to an unrelated
    /// local of the same name -- the same defect in the other direction --
    /// so anything but an identifier keeps the entry untouched. A caller
    /// working from parsed text passes whatever node it has; a non-identifier
    /// is simply not resolved.
    fn buffer_in_scope_at(
        &self,
        name: &str,
        occurrence: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Option<BufferInfo> {
        let entry = buffers.get(name);
        if occurrence.kind() != "identifier" {
            let by_name = match (
                entry,
                self.member_size_in_this_arm(name, occurrence, source),
            ) {
                (Some(e), Some((size, line))) if self.is_member_entry(e) => Some(BufferInfo {
                    size: BufferSize::Static(size),
                    allocation_line: line,
                    ..e.clone()
                }),
                _ => entry.cloned(),
            };
            return self.member_of_the_accessed_record(name, occurrence, source, by_name);
        }
        let found = resolve_identifier_declarator(occurrence, name, source);
        // Nothing sized under this name: no declaration to look further for.
        if found.is_none() && entry.is_none() {
            return None;
        }
        // A file-scope array of different sizes in exclusive arms claims no
        // bound, and a local that took its place in the map changes nothing.
        if found.is_none() && self.preproc_conflicted_arrays.borrow().contains(name) {
            return entry
                .filter(|e| matches!(e.size, BufferSize::Unknown))
                .cloned();
        }
        let Some((decl, declarator)) = self.binding_in_this_arm(found, occurrence, name, source)
        else {
            // A local of this name declared later, or in a block the access
            // is not in, is not what the access names: the object is one the
            // file does not show, of a size it does not say. Nor is a
            // declaration in an arm the access never compiles with, nor a
            // struct member, which a bare name never names.
            return entry
                .filter(|e| {
                    !self
                        .member_array_entries
                        .borrow()
                        .contains(&(e.name.clone(), e.allocation_line))
                        && !self.names_local_out_of_scope(e, occurrence, name, source)
                        && !self.entry_in_arm_apart(e, occurrence, name, source)
                })
                .cloned();
        };
        // A declarator left behind by a mis-parsed initializer (the GNU
        // register-asm form) cannot size a buffer here either.
        if decl.kind() != "declaration" || Self::declarator_split_by_parse_error(&decl, source) {
            return entry.cloned();
        }
        let decl_line = decl.start_position().row + 1;
        if let Some(e) = entry {
            // Two declarations on one line share this line number, so an
            // array is the entry's only if the sizes agree too.
            let other_size = declarator.kind() == "array_declarator"
                && self
                    .extract_buffer_from_array_declarator(&declarator, source)
                    .is_some_and(|own| match (&own.size, &e.size) {
                        (BufferSize::Static(a), BufferSize::Static(b)) => a != b,
                        _ => false,
                    });
            if e.allocation_line == decl_line && !other_size {
                return Some(e.clone());
            }
        }

        if declarator.kind() == "array_declarator" {
            let mut buffer = self.extract_buffer_from_array_declarator(&declarator, source)?;
            if let BufferSize::Symbolic(ref sym) = buffer.size {
                if let Some(&value) = self.cached_file_constants.borrow().get(sym) {
                    buffer.size = BufferSize::Static(value as usize);
                }
            }
            return Some(buffer);
        }

        // Declared here as a pointer and sized elsewhere: the entry is this
        // variable's only if its allocation sits inside the declaring block
        // (preprocessor conditionals are textual, not a scope, so walk
        // through them to the enclosing block).
        let e = entry?;
        let mut scope = decl.parent()?;
        while scope.kind().starts_with("preproc_") {
            scope = scope.parent()?;
        }
        let scope_end = scope.end_position().row + 1;
        (e.allocation_line >= decl_line && e.allocation_line <= scope_end).then(|| e.clone())
    }

    /// Whether `entry` is the file-scope map's struct or union member array.
    fn is_member_entry(&self, entry: &BufferInfo) -> bool {
        self.member_array_entries
            .borrow()
            .contains(&(entry.name.clone(), entry.allocation_line))
    }

    /// The entry found by the member's name, `by_name`, checked against the
    /// member the access `occurrence` (`g->buttons`) resolves to through the
    /// declaration of the object it belongs to (ADR-0006). Two structures
    /// may both have a member `buttons`; a member array keyed by name stands
    /// only when its declaration is one of those the access reaches, while
    /// an entry that is no member's declaration (an allocation) stays as it
    /// is. Otherwise
    /// the member's own declaration gives the size, and an access whose
    /// member declares none is not sized at all. An access that resolves to
    /// no member keeps `by_name`.
    fn member_of_the_accessed_record(
        &self,
        name: &str,
        occurrence: &Node,
        source: &str,
        by_name: Option<BufferInfo>,
    ) -> Option<BufferInfo> {
        if occurrence.kind() != "field_expression"
            || occurrence
                .child_by_field_name("field")
                .is_none_or(|field| get_node_text(&field, source) != name)
        {
            return by_name;
        }
        let Some(members) =
            crate::utility::cert_c::declarator_utils::field_expression_members(occurrence, source)
        else {
            // Which definition the access reads is not known (one behind an
            // `#if` with no `#else`, or a typedef from a header the scan does
            // not read), but its object's type still names a tag or a
            // typedef: a member of a record with another name is not it,
            // even where the dimensions agree.
            let other_record = by_name.as_ref().is_some_and(|entry| {
                Self::member_of_another_tag(occurrence, name, entry.allocation_line, source)
            });
            return if other_record { None } else { by_name };
        };
        let declared_on = |line: usize| {
            members.iter().any(|(field, _)| {
                (field.start_position().row + 1..=field.end_position().row + 1).contains(&line)
            })
        };
        // An entry that is neither one of the access's members nor another
        // record's member, nor an object declared under that name (a local
        // `vertices[3]` beside a member `*vertices`), is an allocation
        // stored through a member and stands.
        if by_name.as_ref().is_some_and(|entry| {
            declared_on(entry.allocation_line)
                || !(Self::member_declared_on_line(occurrence, name, entry.allocation_line, source)
                    || Self::object_declared_on_line(
                        occurrence,
                        name,
                        entry.allocation_line,
                        source,
                    ))
        }) {
            return by_name;
        }
        let macros = Arc::clone(&self.macro_constants.borrow());
        self.member_dimension_at(occurrence, 0, source, &macros)
    }

    /// `loop_counter::counting_loop` of `loop_node` and `counter`, kept per
    /// file ([`Self::counting_loops`]).
    #[allow(clippy::too_many_arguments)]
    fn counting_loop_kept<'t>(
        &self,
        loop_node: &Node<'t>,
        counter: &str,
        func: &Node<'t>,
        scope: &NameScope,
        source: &str,
        macro_constants: &HashMap<String, i64>,
        bound_int: &dyn Fn(&Node) -> Option<i64>,
    ) -> Option<crate::utility::cert_c::loop_counter::CountingLoop<'t>> {
        use crate::utility::cert_c::loop_counter::{counting_loop, CountingLoop};
        let key = (
            loop_node.id(),
            counter.to_string(),
            macro_constants as *const HashMap<String, i64> as usize,
        );
        let node_at = |(start, end): (usize, usize), kind: &str| {
            std::iter::successors(func.descendant_for_byte_range(start, end), Node::parent)
                .find(|n| n.start_byte() == start && n.end_byte() == end && n.kind() == kind)
        };
        if let Some(kept) = self.counting_loops.borrow().get(&key) {
            let kept = kept.as_ref()?;
            return Some(CountingLoop {
                decl: node_at(kept.decl.0, &kept.decl.1)?,
                low: kept.low,
                limit: node_at(kept.limit.0, &kept.limit.1)?,
                inclusive: kept.inclusive,
                step: kept.step,
            });
        }
        let proof = counting_loop(loop_node, counter, func, scope, source, bound_int);
        let ranges = proof.as_ref().map(|p| CountingLoopRanges {
            decl: (
                (p.decl.start_byte(), p.decl.end_byte()),
                p.decl.kind().to_string(),
            ),
            low: p.low,
            limit: (
                (p.limit.start_byte(), p.limit.end_byte()),
                p.limit.kind().to_string(),
            ),
            inclusive: p.inclusive,
            step: p.step,
        });
        self.counting_loops.borrow_mut().insert(key, ranges);
        proof
    }

    /// The names the translation unit `root` declares, read once per file.
    fn file_names_of(&self, root: &Node, source: &str) -> std::rc::Rc<FileNames> {
        let key = (source.as_ptr() as usize, source.len(), root.id());
        if let Some((kept, names)) = self.file_names.borrow().as_ref() {
            if *kept == key {
                return std::rc::Rc::clone(names);
            }
        }
        let names = FileNames::of(root, source);
        *self.file_names.borrow_mut() = Some((key, std::rc::Rc::clone(&names)));
        names
    }

    /// Whether the member `name` declared on line `line` belongs to a
    /// structure or union other than the type the object of the access
    /// `occurrence` is declared with. The object's type is followed through
    /// the typedefs in scope to a tag, or to a typedef name whose definition
    /// is not found, which is then compared with the tag and typedef names
    /// the record is defined with. `false` when the object's type names
    /// neither, or the line declares no member `name`.
    fn member_of_another_tag(occurrence: &Node, name: &str, line: usize, source: &str) -> bool {
        let Some(holder) =
            crate::utility::cert_c::declarator_utils::field_expression_holder(occurrence, source)
        else {
            return false;
        };
        // The names the object's type goes by, through the typedefs in
        // scope: the last one this follows is a tag, or a typedef name whose
        // definition is not found.
        let mut decl = holder;
        let mut holder_name = None;
        for _ in 0..8 {
            let Some(ty) = decl.child_by_field_name("type") else {
                break;
            };
            match ty.kind() {
                "struct_specifier" | "union_specifier" => {
                    holder_name = ty
                        .child_by_field_name("name")
                        .map(|tag| (Some(ty.kind()), get_node_text(&tag, source).to_string()));
                    break;
                }
                "type_identifier" => {
                    let spelled = get_node_text(&ty, source);
                    match crate::utility::cert_c::ast_utils::typedef_definition_in_scope(
                        &ty, spelled, source,
                    ) {
                        Some(typedef) => decl = typedef,
                        None => {
                            holder_name = Some((None, spelled.to_string()));
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        let Some((holder_kind, holder_name)) = holder_name else {
            return false;
        };
        let Some(field) = Self::member_declaration_on_line(occurrence, name, line, source) else {
            return false;
        };
        let Some(record) = std::iter::successors(field.parent(), Node::parent)
            .find(|n| matches!(n.kind(), "struct_specifier" | "union_specifier"))
        else {
            return false;
        };
        let tag = record
            .child_by_field_name("name")
            .map(|tag| get_node_text(&tag, source));
        match holder_kind {
            // A tag: the record is that structure only under its own tag.
            // An untagged record is a type of its own, and none other.
            Some(kind) => tag.is_none_or(|tag| record.kind() != kind || tag != holder_name),
            // A typedef name whose definition is not found: the record is
            // not it when neither its tag nor a typedef name declared with
            // its definition is spelled so. Only an access is silenced.
            None => {
                let typedef_names: Vec<&str> = record
                    .parent()
                    .filter(|p| p.kind() == "type_definition")
                    .map(|p| {
                        let mut cursor = p.walk();
                        p.children_by_field_name("declarator", &mut cursor)
                            .filter(|d| d.kind() == "type_identifier")
                            .map(|d| get_node_text(&d, source))
                            .collect()
                    })
                    .unwrap_or_default();
                tag != Some(holder_name.as_str()) && !typedef_names.contains(&holder_name.as_str())
            }
        }
    }

    /// Whether line `line` (1-based) of the file `node` is in holds a
    /// struct or union member declaration of `name`: the entry recorded
    /// there is some record's member, not an object or an allocation.
    fn member_declared_on_line(node: &Node, name: &str, line: usize, source: &str) -> bool {
        Self::member_declaration_on_line(node, name, line, source).is_some()
    }

    /// Whether line `line` (1-based) of the file `node` is in holds a
    /// declaration of an object `name` (`Vec3 vertices[3];`), not a member.
    fn object_declared_on_line(node: &Node, name: &str, line: usize, source: &str) -> bool {
        let Some(row) = line.checked_sub(1) else {
            return false;
        };
        let mut root = *node;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if n.end_position().row < row || n.start_position().row > row {
                continue;
            }
            if n.kind() == "declaration" {
                let mut cursor = n.walk();
                if n.children_by_field_name("declarator", &mut cursor)
                    .filter(|d| d.start_position().row == row)
                    .filter_map(|d| {
                        // Through init, pointer, array and parenthesized
                        // declarators to the name.
                        std::iter::successors(Some(d), |d| {
                            d.child_by_field_name("declarator").or_else(|| {
                                (d.kind() == "parenthesized_declarator")
                                    .then(|| d.named_child(0))
                                    .flatten()
                            })
                        })
                        .find(|d| d.kind() == "identifier")
                    })
                    .any(|declared| get_node_text(&declared, source) == name)
                {
                    return true;
                }
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        false
    }

    /// The `field_declaration` on line `line` (1-based) of the file `node`
    /// is in that declares a member `name`.
    fn member_declaration_on_line<'a>(
        node: &Node<'a>,
        name: &str,
        line: usize,
        source: &str,
    ) -> Option<Node<'a>> {
        let row = line.checked_sub(1)?;
        let mut root = *node;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if n.end_position().row < row || n.start_position().row > row {
                continue;
            }
            if n.kind() == "field_declaration" && n.start_position().row <= row {
                let mut cursor = n.walk();
                if n.children_by_field_name("declarator", &mut cursor)
                    .filter(|d| d.start_position().row == row)
                    .filter_map(|d| crate::utility::cert_c::declarator_utils::member_name(&d))
                    .any(|declared| get_node_text(&declared, source) == name)
                {
                    return Some(n);
                }
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        None
    }

    /// The size of the member array `name` that an access at `occurrence`
    /// reaches, where the member is declared with different sizes in
    /// mutually exclusive `#if` arms (ADR-0010). A declaration in an arm no
    /// build compiles with the access is not it, nor one behind an earlier
    /// arm of its chain whose test holds there. Of the rest, one every build
    /// compiling the access compiles is (`preproc_arms::arms_reaching`). One
    /// whose own tests hold there, but behind an earlier arm of its chain not
    /// shown false, is held to the smallest of it and that earlier arm's
    /// declarations, since a build may take the earlier arm. Where no arm is
    /// decided the smallest is, since a build may have only that one.
    fn member_size_in_this_arm(
        &self,
        name: &str,
        occurrence: &Node,
        source: &str,
    ) -> Option<(usize, usize)> {
        let arms = self.member_array_arms.borrow();
        let declarations = arms.get(name)?;
        let mut root = *occurrence;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        let nodes: Vec<(Node, (usize, usize))> = declarations
            .iter()
            .filter_map(|(range, size, line)| {
                let mut node = root.descendant_for_byte_range(range.start, range.end)?;
                while node.byte_range() != *range || node.kind() != "field_declaration" {
                    node = node.parent()?;
                }
                Some((node, (*size, *line)))
            })
            .filter(|(node, _)| !preproc_arms::never_compile_together(node, occurrence, source))
            .collect();
        let definitions = self.macro_definitions.borrow();
        let reaches: Vec<preproc_arms::Reach> = nodes
            .iter()
            .map(|(node, _)| preproc_arms::arms_reaching(node, occurrence, source, &definitions))
            .collect();
        let nodes: Vec<(Node, (usize, usize))> = nodes
            .into_iter()
            .zip(&reaches)
            .filter(|(_, reach)| !matches!(reach, preproc_arms::Reach::Never))
            .map(|(node, _)| node)
            .collect();
        let reached: Vec<(usize, &[preproc_arms::EnclosingArm])> = reaches
            .iter()
            .filter(|reach| !matches!(reach, preproc_arms::Reach::Never))
            .enumerate()
            .filter_map(|(i, reach)| match reach {
                preproc_arms::Reach::Through(open) => Some((i, open.as_slice())),
                _ => None,
            })
            .collect();
        let proven: Vec<(usize, usize)> = reached
            .iter()
            .filter(|(_, open)| open.is_empty())
            .map(|(i, _)| nodes[*i].1)
            .collect();
        if !proven.is_empty() {
            return proven.into_iter().min();
        }
        let in_open_arm = |node: &Node, open: &[preproc_arms::EnclosingArm]| {
            preproc_arms::enclosing_arms(node).iter().any(|arm| {
                open.iter()
                    .any(|o| o.head.id() == arm.head.id() && o.index == arm.index)
            })
        };
        let behind_earlier: Vec<(usize, usize)> = reached
            .iter()
            .flat_map(|(i, open)| {
                nodes
                    .iter()
                    .enumerate()
                    .filter(move |(j, (node, _))| j == i || in_open_arm(node, open))
                    .map(|(_, (_, sized))| *sized)
            })
            .collect();
        if !behind_earlier.is_empty() {
            return behind_earlier.into_iter().min();
        }
        nodes.iter().map(|(_, sized)| *sized).min()
    }

    /// The declaration `name` binds to at `occurrence`, given what the scope
    /// resolver `found` there (ADR-0006), once two gaps in that answer are
    /// closed. A declaration in an arm no configuration compiles with the
    /// occurrence does not bind it (ADR-0010), so the next one out does. And
    /// a file-scope object inside a conditional, an include guard's
    /// included, is one the resolver's file-scope lookup does not see.
    fn binding_in_this_arm<'a>(
        &self,
        found: Option<(Node<'a>, Node<'a>)>,
        occurrence: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Option<(Node<'a>, Node<'a>)> {
        let compiles_here =
            |d: &Node<'a>| !preproc_arms::never_compile_together(d, occurrence, source);
        let local = match found {
            Some(binding) if compiles_here(&binding.0) => return Some(binding),
            Some(_) => find_enclosing_declaration_where(occurrence, name, source, &compiles_here),
            None => None,
        };
        let decl = local.or_else(|| {
            let visible = self.file_scope_declarations_of(occurrence, name, source);
            let usable: Vec<&Node<'a>> = visible
                .iter()
                .filter(|d| d.start_byte() < occurrence.start_byte() && compiles_here(d))
                .collect();
            // `int buf[8]; extern int buf[];` is one array, of 8: a later
            // declaration that states no size takes none away.
            usable
                .iter()
                .rev()
                .find(|d| Self::states_array_size(d, name, source))
                .or(usable.last())
                .map(|d| **d)
        })?;
        let declarator = declaration_declarator_for(&decl, name, source)?;
        Some((decl, declarator))
    }

    /// The file-scope declarations of `name`, in source order, inside
    /// conditionals or not.
    fn file_scope_declarations_of<'a>(
        &self,
        occurrence: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Vec<Node<'a>> {
        let root = tree_root(occurrence);
        let ranges = self
            .file_scope_declarations
            .borrow_mut()
            .entry(name.to_string())
            .or_insert_with(|| {
                let mut index = self.file_scope_by_identifier.borrow_mut();
                let index = index.get_or_insert_with(|| Self::index_by_identifier(&root, source));
                Rc::new(
                    index
                        .get(name)
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|&(start, end)| {
                            root.descendant_for_byte_range(start, end).is_some_and(|d| {
                                declaration_declarator_for(&d, name, source).is_some()
                            })
                        })
                        .collect(),
                )
            })
            .clone();
        ranges
            .iter()
            .filter_map(|&(start, end)| root.descendant_for_byte_range(start, end))
            .collect()
    }

    /// The file-scope declarations under `root`, as byte ranges in source
    /// order, under each identifier each one holds.
    fn index_by_identifier(root: &Node, source: &str) -> HashMap<String, ByteRanges> {
        let mut index: HashMap<String, ByteRanges> = HashMap::new();
        for decl in file_scope_declarations(root, source) {
            let range = (decl.start_byte(), decl.end_byte());
            // A misread declaration can hold its name as a type name.
            let mut names: Vec<&str> = query::find_descendants_of_kind(decl, "identifier")
                .iter()
                .chain(query::find_descendants_of_kind(decl, "type_identifier").iter())
                .map(|n| get_node_text(n, source))
                .collect();
            names.sort_unstable();
            names.dedup();
            for name in names {
                index.entry(name.to_string()).or_default().push(range);
            }
        }
        index
    }

    /// True when `decl` declares `name` an array with a size written.
    fn states_array_size(decl: &Node, name: &str, source: &str) -> bool {
        declaration_declarator_for(decl, name, source).is_some_and(|declarator| {
            declarator.kind() == "array_declarator"
                && declarator.child_by_field_name("size").is_some()
        })
    }

    /// True when `entry` is the size of a file-scope declaration of `name` in
    /// an arm no configuration compiles with `occurrence`.
    fn entry_in_arm_apart(
        &self,
        entry: &BufferInfo,
        occurrence: &Node,
        name: &str,
        source: &str,
    ) -> bool {
        self.file_scope_declarations_of(occurrence, name, source)
            .iter()
            .any(|d| {
                d.start_position().row + 1 == entry.allocation_line
                    && preproc_arms::never_compile_together(d, occurrence, source)
            })
    }

    /// True when `entry` is the size of a local declaration of `name` in the
    /// function holding `occurrence` whose scope does not reach it: a later
    /// declaration, or one in a `for` or a block the occurrence is not in. An
    /// entry from anything else, an allocation assigned to the name say, is
    /// not this question's to answer.
    fn names_local_out_of_scope(
        &self,
        entry: &BufferInfo,
        occurrence: &Node,
        name: &str,
        source: &str,
    ) -> bool {
        let Some(func) = find_containing_function(occurrence) else {
            return false;
        };
        let ranges = self
            .local_declarations
            .borrow_mut()
            .entry((func.start_byte(), name.to_string()))
            .or_insert_with(|| {
                Rc::new(
                    query::find_descendants_of_kind(func, "declaration")
                        .into_iter()
                        .filter(|decl| declaration_declarator_for(decl, name, source).is_some())
                        .map(|decl| (decl.start_byte(), decl.end_byte()))
                        .collect(),
                )
            })
            .clone();
        let mut declared = false;
        for decl in ranges
            .iter()
            .filter_map(|&(start, end)| func.descendant_for_byte_range(start, end))
        {
            if decl.start_position().row + 1 != entry.allocation_line {
                continue;
            }
            declared = true;
            let reaches = decl.start_byte() < occurrence.start_byte()
                && !preproc_arms::never_compile_together(&decl, occurrence, source)
                && query::find_ancestor(decl, |n| is_declaration_scope(&n))
                    .is_some_and(|scope| spans(&scope, occurrence));
            if reaches {
                return false;
            }
        }
        declared
    }

    /// The `idx`-th argument of call expression `call` when it is a bare
    /// identifier -- the only argument shape [`Self::buffer_in_scope_at`]
    /// can resolve. Counts arguments the way [`Self::get_function_arguments`]
    /// does, so the index matches its returned text.
    fn argument_identifier_node<'a>(&self, call: &Node<'a>, idx: usize) -> Option<Node<'a>> {
        let args = call.child_nodes().find(|c| c.kind() == "argument_list")?;
        args.child_nodes()
            .filter(|a| !matches!(a.kind(), "(" | ")" | ","))
            .nth(idx)
            .filter(|a| a.kind() == "identifier")
    }

    /// Get the subscript index value (constant or variable)
    fn get_subscript_index_value(
        &self,
        node: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<IndexValue> {
        let mut index_node = self.get_subscript_index(node)?;
        // `buf[(i)]` indexes with `i`, whose declaration and writes the
        // checks below read.
        let mut bare = index_node;
        while bare.kind() == "parenthesized_expression" {
            match bare.named_child(0) {
                Some(inner) => bare = inner,
                None => break,
            }
        }
        if bare.kind() == "identifier" {
            index_node = bare;
        }
        let index_text = &source[index_node.start_byte()..index_node.end_byte()];

        // An integer literal in any base or with a suffix, or a character
        // constant (`'='`). It is read before the decimal parse below, which
        // would take an octal `017` for seventeen. A plain character
        // constant past 127 (`'\xff'`) is negative where plain `char` is
        // signed (C11 6.4.4.4p10), so unless the facts declare it unsigned
        // it is read as that negative value.
        if let Some(value) = const_eval::integer_literal_value(&index_node, source)
            .map(|v| {
                let plain_char = index_node.kind() == "char_literal"
                    && get_node_text(&index_node, source)
                        .trim_start()
                        .starts_with('\'');
                if plain_char && v > 127 && self.data_model.get().char_signed() != Some(false) {
                    v - 256
                } else {
                    v
                }
            })
            .and_then(|v| isize::try_from(v).ok())
        {
            return Some(IndexValue::Constant(value));
        }
        // A negative constant (`-1`) is not one token.
        if let Ok(const_val) = index_text.trim().parse::<isize>() {
            return Some(IndexValue::Constant(const_val));
        }

        // A bare name that's a known compile-time constant -- most commonly
        // a C `enum` constant (e.g. `MOUSE_BUTTON_LEFT = 0`) used to index a
        // fixed-size lookup table (`buttonState[MOUSE_BUTTON_LEFT]`). Unlike
        // a `#define`, tree-sitter never substitutes an enumerator's value
        // inline, so without this lookup every such index looks like an
        // unbounded runtime variable even though its value is fixed at
        // compile time. `collect_macro_constants` already folds
        // enum constants into this same map (see `Arr30C::collect_constants`
        // doc comment) -- restricted to a bare identifier (no `.`/`->`/
        // arithmetic) so this can't misfire on a struct field or expression
        // that merely shares a macro's name as a substring.
        if index_node.kind() == "identifier" {
            if let Some(&value) = macro_constants.get(index_text.trim()) {
                return Some(IndexValue::Constant(value as isize));
            }
        }

        // Try to evaluate as expression
        if let Some(eval_val) = self.evaluate_index_expression(index_text, &index_node, source) {
            return Some(IndexValue::Expression(
                index_text.to_string(),
                Some(eval_val),
            ));
        }

        // Check if it's an arithmetic expression with variable
        if self.is_arithmetic_expression(index_text) {
            return Some(IndexValue::Expression(index_text.to_string(), None));
        }

        // Try to resolve variable to a constant value via simple constant propagation
        match self.try_resolve_variable_to_constant(index_text, &index_node, node, source) {
            ResolvedIndex::Constant(value) => Some(IndexValue::Constant(value)),
            ResolvedIndex::Declined => Some(IndexValue::Unknown),
            // It's a simple variable
            ResolvedIndex::Variable => Some(IndexValue::Variable(index_text.to_string())),
        }
    }

    /// Evaluate compile-time constant index expressions
    fn evaluate_index_expression(
        &self,
        expr: &str,
        index_node: &Node,
        source: &str,
    ) -> Option<isize> {
        let expr = expr.trim();

        // Pattern 1: sizeof(var) - N
        if expr.contains("sizeof") && expr.contains('-') {
            return self.evaluate_sizeof_expression(expr, index_node, source);
        }

        // Pattern 2: Simple arithmetic with constants (e.g., "10 - 1")
        if let Some(result) = buffer_size::evaluate_simple_arithmetic(expr) {
            return Some(result);
        }

        None
    }

    /// Evaluate sizeof expressions like "sizeof(buffer) - 1"
    fn evaluate_sizeof_expression(
        &self,
        expr: &str,
        index_node: &Node,
        source: &str,
    ) -> Option<isize> {
        // Extract sizeof target and arithmetic operation
        // The whole index, so `i + sizeof(buf) - 1` is not read as its tail.
        let re = regex::Regex::new(r"^sizeof\s*\(\s*(\w+)\s*\)\s*(-|\+)\s*(\d+)$").ok()?;
        let caps = re.captures(expr)?;

        let var_name = caps.get(1)?.as_str();
        let op = caps.get(2)?.as_str();
        let operand: usize = caps.get(3)?.as_str().parse().ok()?;

        if let Some(size) = self.sizeof_operand_size(index_node, var_name, source) {
            match op {
                "-" if operand <= size => {
                    return Some((size - operand) as isize);
                }
                "+" => return Some((size + operand) as isize),
                _ => {}
            }
        }

        None
    }

    /// `sizeof(var_name)` inside `index_node`, in bytes, when `var_name` binds
    /// (ADR-0006) to an array declared with a literal size of one dimension
    /// whose element size the data model fixes (ADR-0011). That is the
    /// element count only for a `char` array: `int buf[8]` has a `sizeof` of
    /// 32 on lp64 and none under ISO C's widths. A parameter declared as an
    /// array is a pointer (C11 6.7.6.3p7), so its `sizeof` is no array's.
    /// tree-sitter reads a parenthesized operand as a type name as readily as
    /// an expression.
    fn sizeof_operand_size(
        &self,
        index_node: &Node,
        var_name: &str,
        source: &str,
    ) -> Option<usize> {
        let operand = query::find_first_descendant(*index_node, |n| {
            matches!(n.kind(), "identifier" | "type_identifier")
                && get_node_text(&n, source) == var_name
        })?;
        let found = resolve_identifier_declarator(&operand, var_name, source);
        let (decl, declarator) = self.binding_in_this_arm(found, &operand, var_name, source)?;
        if decl.kind() != "declaration"
            || declarator.kind() != "array_declarator"
            || declarator
                .child_by_field_name("declarator")
                .is_none_or(|inner| inner.kind() != "identifier")
        {
            return None;
        }
        let count = match self
            .extract_buffer_from_array_declarator(&declarator, source)?
            .size
        {
            BufferSize::Static(size) => size,
            _ => return None,
        };
        let element = decl.child_by_field_name("type")?;
        let (_, width) = self
            .data_model
            .get()
            .spelled_width(&get_node_text(&element, source))?;
        let element_bytes = if width.rank == Some(Rank::Char) {
            1
        } else {
            width.max? / self.data_model.get().get(Fact::CharBits)?
        };
        count.checked_mul(element_bytes as usize)
    }

    /// Check if expression contains arithmetic operators
    fn is_arithmetic_expression(&self, expr: &str) -> bool {
        expr.contains('+') || expr.contains('-') || expr.contains('*') || expr.contains('/')
    }

    /// Attempt to resolve a variable to a constant through simple intraprocedural constant propagation
    fn try_resolve_variable_to_constant(
        &self,
        var_name: &str,
        index_node: &Node,
        current_node: &Node,
        source: &str,
    ) -> ResolvedIndex {
        // Check if this variable is a loop counter - if so, don't resolve to constant
        // Loop counters change value during execution
        if let Some(for_node) = find_containing_for_loop(current_node) {
            if let Some(loop_var) = self.extract_loop_index_variable(&for_node, source) {
                if loop_var == var_name {
                    // This is a loop counter - don't resolve to its initial value
                    return ResolvedIndex::Variable;
                }
            }
        }

        // Find enclosing function
        let Some(func_node) = find_containing_function(current_node) else {
            return ResolvedIndex::Variable;
        };

        // Search for assignments to var_name within this function
        // Look for pattern: var_name = constant_literal
        let func_text = &source[func_node.start_byte()..func_node.end_byte()];

        // Regex pattern: var_name = digit+ OR var_name = -digit+, and nothing
        // else before the `;` -- `datalen = 1024 - 1;` is not an assignment of
        // 1024, which is what an unanchored match made it (the
        // clamp `if (datalen >= 1024) datalen = 1024 - 1;` then reported
        // `data[datalen]` as a constant index one past the end).
        let pattern = format!(r"\b{}\s*=\s*(-?\d+)\s*;", regex::escape(var_name));
        let Ok(re) = regex::Regex::new(&pattern) else {
            return ResolvedIndex::Variable;
        };

        // Check for non-constant assignments (e.g., var = func_call(...), var = other_var)
        // Pattern: var_name = <something> but exclude comparison operators (==, !=, <=, >=)
        let any_assign_pattern = format!(r"\b{}\s*=[^=!<>]", regex::escape(var_name));
        let Ok(any_assign_re) = regex::Regex::new(&any_assign_pattern) else {
            return ResolvedIndex::Variable;
        };

        // Only the assignments to the object the index names count: an
        // inner block's `int i = 2;` is a different `i` from the outer one,
        // and so is a member `s.i`.
        let binding = Self::assignment_binding_filter(&func_node, index_node, var_name, source);
        let binds = |at: usize| {
            binding
                .as_ref()
                .is_none_or(|b| b(func_node.start_byte() + at))
        };
        let total_assign_count = any_assign_re
            .find_iter(func_text)
            .filter(|m| binds(m.start()))
            .count();
        let constant_assigns: Vec<regex::Captures> = re
            .captures_iter(func_text)
            .filter(|c| c.get(0).is_some_and(|m| binds(m.start())))
            .collect();

        // Multiple assignments resolve only when ALL are constant, to the
        // last value (handles "data = -1; data = 7;" patterns where an
        // initialization is overwritten by a known-good value); one
        // assignment resolves to itself.
        if total_assign_count > 1 && constant_assigns.len() != total_assign_count {
            return ResolvedIndex::Variable;
        }
        let value = |c: &regex::Captures| c.get(1).and_then(|v| v.as_str().parse::<isize>().ok());
        let stores: Vec<StoreValue> = constant_assigns
            .iter()
            .filter_map(|c| {
                let whole = c.get(0)?;
                let start = func_node.start_byte();
                Some((start + whole.start(), start + whole.end(), value(c)?))
            })
            .collect();
        // A store too large to read says nothing, and nor do the others.
        if stores.len() != constant_assigns.len() {
            return ResolvedIndex::Variable;
        }
        let flow = self.index_read_over_flow(
            &func_node,
            index_node,
            current_node,
            var_name,
            &stores,
            source,
        );
        let mut kept = false;
        let (values, declined, across_arms) = match flow {
            // A step (`i += 9`, `i++`) is no constant store, but a value
            // range of one value is the index it leaves, where every write
            // that may reach is the function's own.
            Some(FlowRead::Variable { last: Some(last) }) => {
                let single = self
                    .index_range_at(&func_node, index_node, current_node, var_name, source)
                    .filter(|r| r.min == r.max)
                    .and_then(|r| isize::try_from(r.min).ok());
                return match single {
                    Some(value) => Self::constant_unless_aliased(
                        var_name,
                        (last, last + var_name.len(), value),
                        current_node,
                        source,
                    ),
                    None => ResolvedIndex::Variable,
                };
            }
            Some(FlowRead::Variable { last: None }) => return ResolvedIndex::Variable,
            // The graph follows every path; what it cannot follow is a test
            // of the index on the way, which the value range reads.
            Some(FlowRead::Values {
                values,
                kept: from_earlier_call,
            }) => {
                kept = from_earlier_call;
                (
                    values,
                    self.index_tested_before_cached(&func_node, current_node, var_name, source),
                    false,
                )
            }
            None => match Self::index_read_across_arms(
                &func_node,
                index_node,
                current_node,
                var_name,
                &stores,
                source,
            ) {
                ArmRead::Unknown => return ResolvedIndex::Variable,
                ArmRead::Values {
                    values,
                    declined,
                    across_arms,
                } => (values, declined, across_arms),
            },
        };
        // One value, undeclined, is the answer whatever the range says: a
        // range without it leaves it the furthest out, and one holding only
        // it confirms it. The replay costs a walk per access.
        let single = !declined && values.iter().all(|v| v.2 == values[0].2);
        // A range reads one call, so it knows nothing of a value a
        // `static` local kept from an earlier one.
        let range = if single || kept {
            None
        } else {
            self.index_range_at(&func_node, index_node, current_node, var_name, source)
        };
        let within: Vec<StoreValue> = match range {
            Some(r) => values
                .iter()
                .filter(|v| (r.min..=r.max).contains(&(v.2 as i64)))
                .copied()
                .collect(),
            None => values.clone(),
        };
        let only = range
            .filter(|r| r.min == r.max)
            .and_then(|r| within.last().copied().filter(|v| v.2 as i64 == r.min));
        let origin = match only {
            Some(origin) => origin,
            // Where no arm decides it, the index the fold cannot follow is
            // the variable it is, judged by its range at the access.
            None if declined && !across_arms => return ResolvedIndex::Variable,
            None if declined => return ResolvedIndex::Declined,
            // An array declared inside an arm pairs with that arm's index,
            // which the pick cannot see, so it keeps the last arm's value.
            None if Self::array_declared_in_preprocessor_arm(current_node, source) => {
                match values.last() {
                    Some(&last) => last,
                    None => return ResolvedIndex::Variable,
                }
            }
            // A range that holds no store's value is one a step moved past
            // them, which `stepped_constant_as_variable` reads from here.
            None => {
                match Self::furthest_out_of_range(if within.is_empty() { &values } else { &within })
                {
                    Some(origin) => origin,
                    None => return ResolvedIndex::Variable,
                }
            }
        };
        Self::constant_unless_aliased(var_name, origin, current_node, source)
    }

    /// `origin`'s value as the index, unless a write through a pointer to
    /// it may come between: `int i = 0; int *q = &i; *q = n;` leaves `i`
    /// holding `n`.
    fn constant_unless_aliased(
        var_name: &str,
        origin: StoreValue,
        access: &Node,
        source: &str,
    ) -> ResolvedIndex {
        if nonzero_facts::pointer_write_reaches(var_name, (origin.0, origin.1), access, source) {
            ResolvedIndex::Variable
        } else {
            ResolvedIndex::Constant(origin.2)
        }
    }

    /// The writes that may be the last before the read `ident`, of the
    /// object it names, over `func_node`'s control-flow graph. `None` when
    /// there is no graph, `ident` is no name or resolves to no declaration,
    /// or a write of the object lies in no statement of the graph.
    fn reaching_writes(
        &self,
        func_node: &Node,
        ident: &Node,
        var_name: &str,
        source: &str,
    ) -> Option<Reached> {
        self.reaching_writes_at(func_node, ident, var_name, source, ident.start_byte())
    }

    /// [`Self::reaching_writes`] as of byte `at`, where the read `ident` is
    /// evaluated: before a store it feeds, whose own byte comes earlier.
    fn reaching_writes_at(
        &self,
        func_node: &Node,
        ident: &Node,
        var_name: &str,
        source: &str,
        at: usize,
    ) -> Option<Reached> {
        if ident.kind() != "identifier" {
            return None;
        }
        let body = func_node.child_by_field_name("body")?;
        let (decl, used) = resolve_identifier_declarator(ident, var_name, source)?;
        let key = (var_name.to_string(), Self::declaring_scope(&used));
        let entry = Self::entry_value(&body, &decl, &used, source);
        let reach = self.function_reach(func_node, source)?;
        reach.reaching_at(&key, &entry, at)
    }

    /// The byte the read `ident` is evaluated at, for its reaching writes:
    /// its own, or, inside the value an assignment or initializer stores to
    /// the same object (`d = -d;`), that store's start, since the value is
    /// read before the store and the store's byte, its target, comes first.
    fn read_point(ident: &Node, source: &str) -> usize {
        use crate::utility::cert_c::result_checks::same_lvalue;
        let mut child = *ident;
        while let Some(parent) = child.parent() {
            let (target, value) = match parent.kind() {
                "assignment_expression" => (
                    parent.child_by_field_name("left"),
                    parent.child_by_field_name("right"),
                ),
                "init_declarator" => (
                    parent
                        .child_by_field_name("declarator")
                        .and_then(declared_name),
                    parent.child_by_field_name("value"),
                ),
                _ if parent.kind().ends_with("statement") => break,
                _ => (None, None),
            };
            if value.is_some_and(|v| v.id() == child.id())
                && target.is_some_and(|t| same_lvalue(&t, ident, source))
            {
                return parent.start_byte();
            }
            child = parent;
        }
        ident.start_byte()
    }

    /// What the object declared by `used` (in `decl`) holds when the
    /// function whose body is `body` is entered, before any of its writes
    /// are read: a `static` local's kept value is `Kept(None)` here.
    fn entry_value(body: &Node, decl: &Node, used: &Node, source: &str) -> EntryValue {
        let storage = |class: &str| {
            decl.children(&mut decl.walk()).any(|c| {
                c.kind() == "storage_class_specifier" && get_node_text(&c, source) == class
            })
        };
        if !spans(body, used) || storage("extern") {
            EntryValue::Unknown
        } else if storage("static") {
            EntryValue::Kept(None)
        } else {
            EntryValue::Unset
        }
    }

    fn function_reach(&self, func_node: &Node, source: &str) -> Option<Rc<FunctionReach>> {
        let key = func_node.start_byte();
        if let Some(hit) = self.function_reach_cache.borrow().get(&key) {
            return hit.clone();
        }
        let built = self.build_function_reach(func_node, source).map(Rc::new);
        self.function_reach_cache
            .borrow_mut()
            .insert(key, built.clone());
        built
    }

    /// Whether the write to `target` may not run although its statement
    /// does: it lies in the right operand of `&&` or `||`, or an arm of
    /// `?:`, or a `_Generic` association, within its expression; or under a
    /// branch or loop of a GNU statement expression (`({ ... })`), whose
    /// statements, and the blocks nested in them, are part of the expression
    /// that holds them, so the walk goes on past them. A write in an operand that is never evaluated
    /// is no write at all: see [`Self::in_unevaluated_operand`].
    fn evaluated_conditionally(target: &Node) -> bool {
        // Some block enclosing `n` is a statement expression's body, before
        // the function's own.
        let in_statement_expression = |n: &Node| {
            std::iter::successors(Some(*n), |b| b.parent())
                .take_while(|b| b.kind() != "function_definition")
                .any(|b| {
                    b.kind() == "compound_statement"
                        && b.parent()
                            .is_some_and(|p| p.kind() == "parenthesized_expression")
                })
        };
        let mut child = *target;
        while let Some(parent) = child.parent() {
            let is = |field: &str| {
                parent
                    .child_by_field_name(field)
                    .is_some_and(|f| f.id() == child.id())
            };
            match parent.kind() {
                "binary_expression"
                    if parent
                        .child_by_field_name("operator")
                        .is_some_and(|o| matches!(o.kind(), "&&" | "||"))
                        && is("right") =>
                {
                    return true;
                }
                "conditional_expression" if is("consequence") || is("alternative") => {
                    return true;
                }
                "generic_expression" => return true,
                "if_statement" | "while_statement" | "for_statement" | "do_statement"
                | "switch_statement"
                    if in_statement_expression(&parent) =>
                {
                    return true;
                }
                kind if (kind.ends_with("_statement") || kind == "declaration")
                    && in_statement_expression(&parent) => {}
                kind if kind.ends_with("_statement")
                    || matches!(kind, "declaration" | "function_definition") =>
                {
                    return false;
                }
                _ => {}
            }
            child = parent;
        }
        false
    }

    /// Whether `target` lies in the operand of `sizeof` or `_Alignof`, or in
    /// the controlling expression of `_Generic`, within its statement: never
    /// evaluated (C11 6.5.3.4p2, 6.5.1.1p3), so a store there never happens.
    /// The association `_Generic` selects is evaluated, and is one of several
    /// that may be: [`Self::evaluated_conditionally`]'s. The operand of a
    /// `sizeof` of a variable length array type is evaluated, but a store
    /// inside an array declarator's size is not a shape code writes.
    fn in_unevaluated_operand(target: &Node) -> bool {
        let mut child = *target;
        while let Some(parent) = child.parent() {
            let kind = parent.kind();
            if kind.ends_with("_statement") || matches!(kind, "declaration" | "function_definition")
            {
                return false;
            }
            match kind {
                "sizeof_expression" | "alignof_expression" => return true,
                "generic_expression"
                    if parent
                        .named_child(0)
                        .is_some_and(|controlling| controlling.id() == child.id()) =>
                {
                    return true;
                }
                _ => {}
            }
            child = parent;
        }
        false
    }

    /// Records the write `node` makes to `target`, when a subscript of the
    /// function names it, under the object it binds to.
    fn record_write(
        body: &Node,
        node: Node,
        target: Node,
        subscripted: &HashSet<&str>,
        written: &mut ObjectWrites,
        source: &str,
    ) {
        let target = guard_dominance::strip_arg_wrappers(&target);
        let name = get_node_text(&target, source);
        if target.kind() != "identifier"
            || !subscripted.contains(name)
            || Self::in_unevaluated_operand(&target)
        {
            return;
        }
        let declares = matches!(node.kind(), "init_declarator" | "declaration");
        let resolved = if declares {
            std::iter::successors(Some(node), |p| p.parent())
                .find(|p| p.kind() == "declaration")
                .map(|decl| (decl, target))
        } else {
            resolve_identifier_declarator(&target, name, source)
        };
        let Some((decl, used)) = resolved else {
            return;
        };
        let key = (name.to_string(), Self::declaring_scope(&used));
        written
            .entry(key)
            .or_insert_with(|| (Self::entry_value(body, &decl, &used, source), Vec::new()))
            .1
            .push((
                target.start_byte(),
                declares,
                node.kind() == "call_expression" || Self::evaluated_conditionally(&target),
            ));
    }

    /// The objects a call to a scanf-family function stores converted input
    /// in: each `&name` among its arguments, the name it addresses.
    fn scanf_stored_objects<'t>(call: &Node<'t>, source: &str) -> Vec<Node<'t>> {
        let stores = call
            .child_by_field_name("function")
            .filter(|f| f.kind() == "identifier")
            .is_some_and(|f| call_roles::stores_through_scanf_arguments(get_node_text(&f, source)));
        let Some(args) = call.child_by_field_name("arguments").filter(|_| stores) else {
            return Vec::new();
        };
        args.named_children(&mut args.walk())
            .filter_map(|a| {
                let a = guard_dominance::strip_arg_wrappers(&a);
                (a.kind() == "pointer_expression"
                    && a.child_by_field_name("operator")
                        .is_some_and(|o| o.kind() == "&"))
                .then(|| a.child_by_field_name("argument"))
                .flatten()
            })
            .collect()
    }

    /// Whether the write at `target`, an identifier, is a scanf-family
    /// call's store: `target` is addressed by an argument of one.
    fn is_scanf_store(target: &Node, source: &str) -> bool {
        std::iter::successors(target.parent(), |p| p.parent())
            .find(|p| p.kind() == "call_expression")
            .is_some_and(|call| {
                Self::scanf_stored_objects(&call, source)
                    .iter()
                    .any(|o| guard_dominance::strip_arg_wrappers(o).id() == target.id())
            })
    }

    /// One walk of the body for the writes of every object a subscript in
    /// it names, one solve of the graph for all of them.
    fn build_function_reach(&self, func_node: &Node, source: &str) -> Option<FunctionReach> {
        let cfgs = self.function_cfgs.borrow();
        let cfg = cfgs.get(&func_node.start_byte())?;
        let body = func_node.child_by_field_name("body")?;
        let mut subscripted: HashSet<&str> =
            query::find_descendants_of_kind(body, "subscript_expression")
                .iter()
                .flat_map(|s| query::find_descendants_of_kind(*s, "identifier"))
                .map(|id| get_node_text(&id, source))
                .collect();
        // And the names copied into one (`int data = dataCopy;`), or negated
        // into one (`int d = -n;`), whose own writes are where the index's
        // value comes from.
        let copies: Vec<(&str, &str)> = query::find_descendants(body, |n| {
            matches!(n.kind(), "assignment_expression" | "init_declarator")
        })
        .into_iter()
        .filter_map(|n| {
            let (target, value) = match n.kind() {
                "init_declarator" => (
                    n.child_by_field_name("declarator")
                        .and_then(declared_name)?,
                    n.child_by_field_name("value")?,
                ),
                _ => (
                    n.child_by_field_name("left")?,
                    n.child_by_field_name("right")?,
                ),
            };
            let mut value = strip_parens_and_casts(value);
            if value.kind() == "unary_expression"
                && value
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "-")
            {
                value = strip_parens_and_casts(value.child_by_field_name("argument")?);
            }
            (target.kind() == "identifier" && value.kind() == "identifier").then(|| {
                (
                    get_node_text(&target, source),
                    get_node_text(&value, source),
                )
            })
        })
        .collect();
        for _ in 0..Self::NEGATIVE_ORIGIN_DEPTH {
            let before = subscripted.len();
            for &(target, value) in &copies {
                if subscripted.contains(target) {
                    subscripted.insert(value);
                }
            }
            if subscripted.len() == before {
                break;
            }
        }
        // Per object: what it holds on entry, and its writes as (byte, the
        // declaration's own initializer or bare declaration).
        let mut written = ObjectWrites::new();
        for n in query::find_descendants(body, |n| {
            matches!(
                n.kind(),
                "assignment_expression"
                    | "update_expression"
                    | "init_declarator"
                    | "declaration"
                    | "call_expression"
            )
        }) {
            let targets: Vec<Node> = match n.kind() {
                // `scanf("%d", &i)` stores the input's value in `i`, or
                // nothing when the input does not convert.
                "call_expression" => Self::scanf_stored_objects(&n, source),
                "assignment_expression" => n.child_by_field_name("left").into_iter().collect(),
                "update_expression" => n.child_by_field_name("argument").into_iter().collect(),
                "init_declarator" => n
                    .child_by_field_name("declarator")
                    .and_then(declared_name)
                    .into_iter()
                    .collect(),
                // `int i;` declares the object with no value: a write of an
                // unknown one.
                _ => n
                    .children_by_field_name("declarator", &mut n.walk())
                    .filter_map(declared_name)
                    .collect(),
            };
            for target in targets {
                Self::record_write(&body, n, target, &subscripted, &mut written, source);
            }
        }
        let mut statements = Vec::new();
        for block in &cfg.blocks {
            for (index, &(start, end)) in block.statements.iter().enumerate() {
                statements.push((start, end, block.id, index));
            }
        }
        let mut reach = FunctionReach {
            entry: func_node.start_byte(),
            reaching: ReachingDefs {
                definitions: Vec::new(),
                reaching_in: HashMap::new(),
                reaching_out: HashMap::new(),
            },
            defs_by_block: HashMap::new(),
            statements,
            objects: HashMap::new(),
        };
        let mut keys: Vec<ObjectKey> = written.keys().cloned().collect();
        keys.sort_unstable();
        let mut definitions = Vec::new();
        for key in keys {
            let (entry, mut writes) = written.remove(&key)?;
            writes.sort_unstable();
            writes.dedup();
            let variable = format!("{}#{:?}", key.0, key.1);
            let def = |block_id, statement_index, byte_offset, may: bool| Definition {
                variable: variable.clone(),
                block_id,
                statement_index,
                kind: if may {
                    DefinitionKind::MayAssignment
                } else {
                    DefinitionKind::Assignment
                },
                byte_offset,
            };
            // A `static` local's own declaration runs once, before the
            // first call: its value, like any write's, is what a call may
            // find on entry.
            let entry = match entry {
                EntryValue::Kept(_) => {
                    let kept: Vec<usize> = writes.iter().map(|w| w.0).collect();
                    writes.retain(|w| !w.1);
                    EntryValue::Kept(Some(kept))
                }
                other => other,
            };
            let mut defs = Vec::with_capacity(writes.len() + 1);
            if !matches!(entry, EntryValue::Unset) {
                defs.push(def(cfg.entry, 0, reach.entry, false));
            }
            let located: Option<Vec<Definition>> = writes
                .iter()
                .map(|&(at, _, may)| {
                    reach
                        .locate(at)
                        .map(|(block, index)| def(block, index, at, may))
                })
                .collect();
            match located {
                Some(located) => {
                    defs.extend(located);
                    definitions.extend(defs);
                    reach.objects.insert(key, Some((variable, entry)));
                }
                None => {
                    reach.objects.insert(key, None);
                }
            }
        }
        reach.reaching = compute_reaching_definitions(cfg, definitions);
        for (i, d) in reach.reaching.definitions.iter().enumerate() {
            reach.defs_by_block.entry(d.block_id).or_default().push(i);
        }
        Some(reach)
    }

    /// What may reach the read `index_node` at `access` over the
    /// control-flow graph, where no store of the index and not its
    /// declaration sits in a preprocessor arm apart from the access (the
    /// graph takes every arm for a path; ADR-0010 makes them alternatives,
    /// which [`Self::index_read_across_arms`] reads). `None` when the graph
    /// cannot say.
    fn index_read_over_flow(
        &self,
        func_node: &Node,
        index_node: &Node,
        access: &Node,
        var_name: &str,
        stores: &[StoreValue],
        source: &str,
    ) -> Option<FlowRead> {
        let apart = Self::index_declared_apart(index_node, access, var_name, source)
            || stores.iter().any(|s| {
                func_node
                    .descendant_for_byte_range(s.0, s.0 + var_name.len())
                    .is_some_and(|n| Self::in_arm_apart(&n, access))
            });
        if apart {
            return None;
        }
        let reached = self.reaching_writes(func_node, index_node, var_name, source)?;
        if reached.writes.is_empty() {
            return None;
        }
        let mut values = Vec::with_capacity(reached.writes.len());
        for &at in &reached.writes {
            match stores.iter().find(|s| s.0 == at) {
                Some(&store) => values.push(store),
                None => {
                    let outside = reached.kept || reached.writes.contains(&func_node.start_byte());
                    return Some(FlowRead::Variable {
                        last: (!outside)
                            .then(|| reached.writes.iter().copied().max())
                            .flatten(),
                    });
                }
            }
        }
        Some(FlowRead::Values {
            values,
            kept: reached.kept,
        })
    }

    /// What a constant index holds at `access`: the values of the stores that
    /// reach it, across preprocessor arms where they decide it (ADR-0010: arms
    /// are alternatives, each compilable configuration counts, and an arm the
    /// file proves dead is none). `stores` are the constant assignments to the
    /// object the index names, as `(start, end, value)` in source order. These
    /// are no store here: one in an arm the access never compiles with or
    /// that is dead, one the code jumps away from before the access, and one
    /// after the access, unless a loop holds both, when it may run first. A
    /// store that may not run joins the value before it.
    fn index_read_across_arms<'a>(
        func_node: &Node<'a>,
        index_node: &Node<'a>,
        access: &Node<'a>,
        var_name: &str,
        stores: &[StoreValue],
        source: &'a str,
    ) -> ArmRead {
        let read = Self::arm_stores(func_node, access, var_name, stores, source);
        let across_arms = read.iter().any(|store| !store.arms.is_empty())
            || Self::index_declared_apart(index_node, access, var_name, source);
        // A store in no arm apart from the access compiles whenever it does.
        let compiled = if !across_arms {
            read.iter().collect()
        } else {
            Self::compiled_stores(&read, access, source)
        };
        let declined = Self::read_is_declined(&compiled, func_node, access, var_name, source);
        let kept: Vec<&ArmStore> = compiled
            .into_iter()
            .filter(|store| {
                (store.ident.start_byte() < access.start_byte() || store.conditional)
                    && !matches!(
                        Self::jump_after_store(&store.ident, access, source),
                        Some(StoreJump::Leaves)
                    )
            })
            .collect();
        let incoming = match Self::value_where_no_arm_declares(
            func_node, index_node, access, var_name, source,
        ) {
            Ok(values) => values,
            Err(()) => return ArmRead::Unknown,
        };
        let values = Self::join_arm_stores(&kept, 0, incoming, source);
        if values.is_empty() {
            ArmRead::Unknown
        } else {
            ArmRead::Values {
                values,
                declined,
                across_arms,
            }
        }
    }

    /// True when the declaration `index_node` binds to sits in an arm apart
    /// from `access`.
    fn index_declared_apart(
        index_node: &Node,
        access: &Node,
        var_name: &str,
        source: &str,
    ) -> bool {
        resolve_identifier_declarator(index_node, var_name, source)
            .is_some_and(|(decl, _)| Self::in_arm_apart(&decl, access))
    }

    /// True when `node` sits in an arm that does not hold `access`.
    fn in_arm_apart(node: &Node, access: &Node) -> bool {
        let holding = preproc_arms::enclosing_arms(access);
        preproc_arms::enclosing_arms(node).iter().any(|arm| {
            !holding
                .iter()
                .any(|h| h.head.id() == arm.head.id() && h.index == arm.index)
        })
    }

    /// Of the values that may reach an access, the one furthest out of range
    /// (the most negative, else the largest): any one may be the value at the
    /// access, so one out of bounds is reported and values all in bounds stay
    /// silent.
    fn furthest_out_of_range(values: &[StoreValue]) -> Option<StoreValue> {
        let min = values.iter().min_by_key(|v| v.2).copied();
        if min.is_some_and(|m| m.2 < 0) {
            min
        } else {
            values.iter().max_by_key(|v| v.2).copied()
        }
    }

    /// The value range of the index at `access`, when it speaks for every
    /// configuration: the declaration the index binds to, and every other
    /// declaration of its name in the function, compile whenever the access
    /// does. The range then holds every value the index may have there, so a
    /// store's value outside it does not reach (`if (0) i = 9;`), and a range
    /// of one value is the index on every way. A wider range says no more: it
    /// joins what correlated tests leave, does not know that a checking macro
    /// stops and reads two chains on one macro as independent, so it does
    /// not stand in for a fold that declined. An index declared in an arm
    /// apart from the access is one the range, kept per declaration, reads in
    /// a single arm.
    fn index_range_at(
        &self,
        func_node: &Node,
        index_node: &Node,
        access: &Node,
        var_name: &str,
        source: &str,
    ) -> Option<const_eval::ValueRange> {
        let constants = self.cached_file_constants.borrow();
        let range = self
            .vra_var_ranges_at(access, source, &constants)?
            .get(var_name)
            .copied()?;
        let apart = |node: &Node| Self::in_arm_apart(node, access);
        let (bound, _) = resolve_identifier_declarator(index_node, var_name, source)?;
        if apart(&bound) {
            return None;
        }
        let has_directives = source
            .get(func_node.start_byte()..func_node.end_byte())
            .is_some_and(|text| text.contains('#'));
        let declared_apart = has_directives
            && query::find_descendants_of_kind(*func_node, "declaration")
                .iter()
                .any(|d| declaration_declarator_for(d, var_name, source).is_some() && apart(d));
        (!declared_apart).then_some(range)
    }

    /// `read` without the stores no configuration compiles with `access`.
    fn compiled_stores<'r, 'a>(
        read: &'r [ArmStore<'a>],
        access: &Node<'a>,
        source: &str,
    ) -> Vec<&'r ArmStore<'a>> {
        let dead = file_proven_dead_lines(source);
        read.iter()
            .filter(|store| {
                !preproc_arms::never_compile_together(&store.ident, access, source)
                    && !starts_in_dead_lines(&store.ident, &dead)
            })
            .collect()
    }

    /// True when the fold cannot say what the arms leave, because the code
    /// between them and the access may narrow or rewrite the index on some
    /// path, or two chains ask about one macro and so are not independent. The
    /// fold is no flow analysis, so it declines rather than report a value
    /// that may not survive.
    fn read_is_declined(
        stores: &[&ArmStore],
        func_node: &Node,
        access: &Node,
        var_name: &str,
        source: &str,
    ) -> bool {
        if stores
            .iter()
            .any(|s| Self::jump_after_store(&s.ident, access, source) == Some(StoreJump::Loops))
        {
            return true;
        }
        // One store that may not run leaves the value before it standing on
        // the path that skips it. Any more, and they may answer one another.
        let branching: Vec<&&ArmStore> = stores.iter().filter(|s| s.conditional).collect();
        if branching.len() > 1
            || branching
                .iter()
                .any(|s| Self::store_in_two_way_branch(&s.ident, access))
        {
            return true;
        }
        Self::index_tested_before(func_node, access, var_name, source)
            || Self::chains_share_a_macro(stores, func_node, access, source)
    }

    /// True when the store at `ident` sits in a `switch` or an `if` with an
    /// `else`, apart from `access`: the other way may write or leave.
    fn store_in_two_way_branch(ident: &Node, access: &Node) -> bool {
        std::iter::successors(ident.parent(), |n| n.parent())
            .take_while(|n| n.kind() != "function_definition" && !spans(n, access))
            .any(|n| match n.kind() {
                "switch_statement" => true,
                "if_statement" => n.child_by_field_name("alternative").is_some(),
                _ => false,
            })
    }

    /// True when something before `access`, or holding it, tests the index, or
    /// may change it unseen: a branch condition, an assertion's argument, or
    /// its address taken.
    fn index_tested_before(func_node: &Node, access: &Node, var_name: &str, source: &str) -> bool {
        Self::index_test_sites(func_node, var_name, source)
            .first()
            .is_some_and(|&at| at < access.start_byte())
    }

    /// [`Self::index_tested_before`] with the function's test sites read
    /// once per function and file, for every name in one walk.
    fn index_tested_before_cached(
        &self,
        func_node: &Node,
        access: &Node,
        var_name: &str,
        source: &str,
    ) -> bool {
        let key = func_node.start_byte();
        let firsts = Rc::clone(
            self.index_test_site_cache
                .borrow_mut()
                .entry(key)
                .or_insert_with(|| Rc::new(Self::first_test_sites(func_node, source))),
        );
        firsts
            .get(var_name)
            .is_some_and(|&at| at < access.start_byte())
    }

    /// For every name [`Self::index_test_sites`] would find a site for, the
    /// start of its first one.
    fn first_test_sites(func_node: &Node, source: &str) -> HashMap<String, usize> {
        let mut firsts: HashMap<String, usize> = HashMap::new();
        let mut note = |region: Node, at: usize| {
            for id in query::find_descendants_of_kind(region, "identifier") {
                let first = firsts
                    .entry(get_node_text(&id, source).to_string())
                    .or_insert(at);
                *first = (*first).min(at);
            }
        };
        for n in query::find_descendants(*func_node, |n| {
            matches!(
                n.kind(),
                "if_statement"
                    | "while_statement"
                    | "do_statement"
                    | "for_statement"
                    | "switch_statement"
                    | "conditional_expression"
                    | "call_expression"
            )
        }) {
            if n.kind() != "call_expression" {
                if let Some(condition) = n.child_by_field_name("condition") {
                    note(condition, n.start_byte());
                }
                continue;
            }
            let Some(args) = n.child_by_field_name("arguments") else {
                continue;
            };
            for a in query::find_descendants(args, |a| {
                (a.kind() == "binary_expression"
                    && a.child_by_field_name("operator").is_some_and(|op| {
                        matches!(
                            get_node_text(&op, source),
                            "<" | "<=" | ">" | ">=" | "==" | "!="
                        )
                    }))
                    || is_address_of_expression(&a, source)
            }) {
                note(a, n.start_byte());
            }
        }
        firsts
    }

    /// The start of every place in `func_node` that tests the index
    /// `var_name` or takes its address, in source order: what
    /// [`Self::index_tested_before`] looks for before an access.
    fn index_test_sites(func_node: &Node, var_name: &str, source: &str) -> Vec<usize> {
        let names_index = |node: &Node| {
            query::find_first_descendant(*node, |n| {
                n.kind() == "identifier" && get_node_text(&n, source) == var_name
            })
            .is_some()
        };
        let mut sites: Vec<usize> = query::find_descendants(*func_node, |n| match n.kind() {
            "if_statement"
            | "while_statement"
            | "do_statement"
            | "for_statement"
            | "switch_statement"
            | "conditional_expression" => n
                .child_by_field_name("condition")
                .is_some_and(|c| names_index(&c)),
            "call_expression" => n.child_by_field_name("arguments").is_some_and(|args| {
                query::find_first_descendant(args, |a| {
                    (a.kind() == "binary_expression"
                        && a.child_by_field_name("operator").is_some_and(|op| {
                            matches!(
                                get_node_text(&op, source),
                                "<" | "<=" | ">" | ">=" | "==" | "!="
                            )
                        })
                        && names_index(&a))
                        || (is_address_of_expression(&a, source) && names_index(&a))
                })
                .is_some()
            }),
            _ => false,
        })
        .into_iter()
        .map(|n| n.start_byte())
        .collect();
        sites.sort_unstable();
        sites
    }

    /// True when a chain holding one of `stores` reads a macro that another
    /// chain before `access` reads too, and that other one holds a store, a
    /// jump or the access: the fold reads the first chain's arms as independent
    /// of the other's. A chain holding the access and opened by the same
    /// directive is [`preproc_arms::never_compile_together`]'s, already applied.
    /// Also true when the file sets a macro the chain reads and does not prove
    /// which arm that picks: `#define A 1` above `#if A` has one answer, which
    /// this does not evaluate.
    fn chains_share_a_macro(
        stores: &[&ArmStore],
        func_node: &Node,
        access: &Node,
        source: &str,
    ) -> bool {
        let mut store_chains: Vec<Node> = Vec::new();
        for store in stores {
            for arm in &store.arms {
                if !store_chains.iter().any(|h| h.id() == arm.head.id()) {
                    store_chains.push(arm.head);
                }
            }
        }
        let holding = preproc_arms::enclosing_arms(access);
        let directive = |head: &Node| {
            let end = head
                .child_by_field_name("condition")
                .or_else(|| head.child_by_field_name("name"))
                .map_or(head.start_byte(), |c| c.end_byte());
            source.get(head.start_byte()..end).map(str::to_string)
        };
        let others = query::find_descendants_of_kinds(*func_node, &["preproc_if", "preproc_ifdef"]);
        store_chains.iter().any(|chain| {
            let proven = Self::chain_liveness(chain, source);
            let decided = proven.opening_taken || !proven.live.first().copied().unwrap_or(true);
            let set_above = !decided && preproc_arms::chain_reads_macro_set_above(chain, source);
            let against_store_or_jump = others.iter().any(|other| {
                other.id() != chain.id()
                    && other.start_byte() < access.start_byte()
                    && preproc_arms::chains_read_one_macro(chain, other, source)
                    && (store_chains.iter().any(|h| h.id() == other.id())
                        || Self::chain_holds_jump(other, source))
            });
            set_above
                || against_store_or_jump
                || holding.iter().any(|arm| {
                    arm.head.id() != chain.id()
                        && preproc_arms::chains_read_one_macro(chain, &arm.head, source)
                        && directive(chain) != directive(&arm.head)
                })
        })
    }

    /// True when an arm of the chain opened by `head` leaves the flow.
    fn chain_holds_jump(head: &Node, source: &str) -> bool {
        Self::chain_arm_nodes(head)
            .iter()
            .any(|arm| Self::arm_leaves(arm, source))
    }

    /// The arm nodes of the chain opened by `head`, the `#if`'s first.
    fn chain_arm_nodes<'t>(head: &Node<'t>) -> Vec<Node<'t>> {
        std::iter::successors(Some(*head), |arm| arm.child_by_field_name("alternative")).collect()
    }

    /// The children of arm `arm` that belong to it: not its condition, and not
    /// the arms after it.
    fn arm_statements<'t>(arm: &Node<'t>) -> Vec<Node<'t>> {
        let skip = ["condition", "name", "alternative"]
            .map(|field| arm.child_by_field_name(field).map(|n| n.id()));
        let mut cursor = arm.walk();
        arm.named_children(&mut cursor)
            .filter(|child| !skip.contains(&Some(child.id())))
            .collect()
    }

    /// How a statement ends the flow, if it does.
    fn statement_jump(statement: &Node, source: &str) -> Option<StoreJump> {
        match statement.kind() {
            "return_statement" | "goto_statement" => Some(StoreJump::Leaves),
            "break_statement" | "continue_statement" => Some(StoreJump::Loops),
            "expression_statement" => statement
                .named_child(0)
                .filter(|call| {
                    call.kind() == "call_expression"
                        && noreturn::calls_stdlib_noreturn(call, source, None)
                })
                .map(|_| StoreJump::Leaves),
            _ => None,
        }
    }

    /// True when the flow never comes out of the end of `arm`: a statement of
    /// its own jumps, or a chain of its own with an `#else` does in every arm.
    fn arm_leaves(arm: &Node, source: &str) -> bool {
        Self::arm_statements(arm).iter().any(|statement| {
            if Self::statement_jump(statement, source).is_some() {
                return true;
            }
            Self::chain_leaves_in_every_arm(statement, source)
        })
    }

    /// True when `statement` is a chain with an `#else` whose every arm
    /// leaves the flow.
    fn chain_leaves_in_every_arm(statement: &Node, source: &str) -> bool {
        if !matches!(statement.kind(), "preproc_if" | "preproc_ifdef") {
            return false;
        }
        let arms = Self::chain_arm_nodes(statement);
        arms.last().is_some_and(|a| a.kind() == "preproc_else")
            && arms.iter().all(|a| Self::arm_leaves(a, source))
    }

    /// What ends the flow after the store at `ident`, on the way out to the
    /// block that holds `access`: a statement after it in its own block or arm,
    /// or in one around it that does not hold the access.
    fn jump_after_store(ident: &Node, access: &Node, source: &str) -> Option<StoreJump> {
        let mut from = *ident;
        while let Some(parent) = from.parent() {
            if parent.kind() == "function_definition" || spans(&parent, access) {
                return None;
            }
            let mut cursor = parent.walk();
            let jump = parent
                .named_children(&mut cursor)
                .filter(|sibling| sibling.start_byte() >= from.end_byte())
                .find_map(|sibling| {
                    Self::statement_jump(&sibling, source).or_else(|| {
                        Self::chain_leaves_in_every_arm(&sibling, source)
                            .then_some(StoreJump::Leaves)
                    })
                });
            if jump.is_some() {
                return jump;
            }
            from = parent;
        }
        None
    }

    /// `stores` read for [`Self::join_arm_stores`]: each store's identifier,
    /// the arms enclosing it that do not hold `access`, and whether it may
    /// not run on the way to `access`.
    fn arm_stores<'a>(
        func_node: &Node<'a>,
        access: &Node<'a>,
        var_name: &str,
        stores: &[StoreValue],
        source: &str,
    ) -> Vec<ArmStore<'a>> {
        let holding = preproc_arms::enclosing_arms(access);
        stores
            .iter()
            .filter_map(|&(start, end, value)| {
                let ident = func_node.descendant_for_byte_range(start, start + var_name.len())?;
                let arms = preproc_arms::enclosing_arms(&ident)
                    .into_iter()
                    .filter(|arm| {
                        !holding
                            .iter()
                            .any(|h| h.head.id() == arm.head.id() && h.index == arm.index)
                    })
                    .collect();
                let conditional = Self::store_may_not_run(&ident, access, source) || {
                    ident.start_byte() >= access.start_byte()
                        && Self::loop_holds_both(&ident, access)
                };
                Some(ArmStore {
                    ident,
                    arms,
                    conditional,
                    value: (start, end, value),
                })
            })
            .collect()
    }

    /// True when control flow that does not also hold `access` decides
    /// whether the store at `ident` runs.
    fn store_may_not_run(ident: &Node, access: &Node, source: &str) -> bool {
        std::iter::successors(ident.parent(), |n| n.parent())
            .take_while(|n| n.kind() != "function_definition")
            .any(|n| {
                let branches = match n.kind() {
                    "if_statement"
                    | "while_statement"
                    | "do_statement"
                    | "for_statement"
                    | "switch_statement"
                    | "conditional_expression" => true,
                    "binary_expression" => n
                        .child_by_field_name("operator")
                        .is_some_and(|op| matches!(get_node_text(&op, source), "&&" | "||")),
                    _ => false,
                };
                branches && !spans(&n, access)
            })
    }

    /// True when one loop holds both nodes.
    fn loop_holds_both(a: &Node, b: &Node) -> bool {
        std::iter::successors(a.parent(), |n| n.parent()).any(|n| {
            matches!(
                n.kind(),
                "while_statement" | "do_statement" | "for_statement"
            ) && spans(&n, b)
        })
    }

    /// What the index holds in a configuration where no arm declares it: an
    /// outer `int i = 9;` past `#if A int i = 1; #endif`. Empty when every
    /// configuration declares it in an arm, or no outer object exists, which
    /// is a configuration that does not compile. `Err` when the outer object
    /// holds what this reading cannot say: a parameter, a file-scope object,
    /// or a store of something other than a constant.
    fn value_where_no_arm_declares<'a>(
        func_node: &Node<'a>,
        index_node: &Node<'a>,
        access: &Node<'a>,
        var_name: &str,
        source: &'a str,
    ) -> Result<Vec<StoreValue>, ()> {
        if index_node.kind() != "identifier" {
            return Ok(Vec::new());
        }
        let Some((decl, declarator)) = resolve_identifier_declarator(index_node, var_name, source)
        else {
            return Ok(Vec::new());
        };
        if !Self::in_arm_apart(&decl, access)
            || side_effects::declarations_in_every_arm(&decl, var_name, source).is_some()
        {
            return Ok(Vec::new());
        }
        let inner_scope = Self::declaring_scope(&declarator);
        let outer = find_enclosing_declaration_where(index_node, var_name, source, &|d| {
            query::find_ancestor(*d, |n| is_declaration_scope(&n)).map(|s| s.id()) != inner_scope
        });
        let Some(outer) = outer else {
            let elsewhere = find_parameter_declaration(func_node, var_name, source).is_some()
                || file_scope_declaration_where(index_node, var_name, source, &|_| true).is_some();
            return if elsewhere { Err(()) } else { Ok(Vec::new()) };
        };
        let outer_declarator = declaration_declarator_for(&outer, var_name, source).ok_or(())?;
        let binds = Self::binds_to_declarator(func_node, outer_declarator, var_name, source);
        let func_text = &source[func_node.start_byte()..func_node.end_byte()];
        let escaped = regex::escape(var_name);
        let any = regex::Regex::new(&format!(r"\b{escaped}\s*=[^=!<>]")).map_err(|_| ())?;
        let constant =
            regex::Regex::new(&format!(r"\b{escaped}\s*=\s*(-?\d+)\s*;")).map_err(|_| ())?;
        let start = func_node.start_byte();
        let before = |at: usize| start + at < index_node.start_byte() && binds(start + at);
        let assigned = any
            .find_iter(func_text)
            .filter(|m| before(m.start()))
            .count();
        let stores: Vec<StoreValue> = constant
            .captures_iter(func_text)
            .filter_map(|c| {
                let whole = c.get(0)?;
                let value = c.get(1)?.as_str().parse::<isize>().ok()?;
                before(whole.start()).then_some((start + whole.start(), start + whole.end(), value))
            })
            .collect();
        if assigned != stores.len() {
            return Err(());
        }
        let read = Self::arm_stores(func_node, access, var_name, &stores, source);
        let kept = Self::compiled_stores(&read, access, source);
        Ok(Self::join_arm_stores(&kept, 0, Vec::new(), source))
    }

    /// The values `stores` can leave, given those `incoming`. A store outside
    /// any further arm replaces them, or joins them if it may not run. A
    /// chain's arms each start from what came in and their results join,
    /// along with what came in when some configuration passes through with
    /// no store: a live arm with none that does not jump away, or no `#else`.
    /// Each value is kept once, its last store, so what the fold holds is
    /// bounded by the distinct values and not by the ways through the arms.
    fn join_arm_stores(
        stores: &[&ArmStore],
        level: usize,
        incoming: Vec<StoreValue>,
        source: &str,
    ) -> Vec<StoreValue> {
        let mut state = incoming;
        let mut at = 0;
        while at < stores.len() {
            let store = stores[at];
            let Some(arm) = store.arms.get(level) else {
                if !store.conditional {
                    state.clear();
                }
                state.push(store.value);
                Self::keep_last_of_each_value(&mut state);
                at += 1;
                continue;
            };
            let head = arm.head;
            let run = stores[at..]
                .iter()
                .take_while(|s| s.arms.get(level).is_some_and(|a| a.head.id() == head.id()))
                .count();
            let mut indices: Vec<u32> = stores[at..at + run]
                .iter()
                .map(|s| s.arms[level].index)
                .collect();
            indices.dedup();
            let liveness = Self::chain_liveness(&head, source);
            let is_live = |index: u32| liveness.live.get(index as usize).copied().unwrap_or(true);
            let mut joined =
                if Self::chain_lets_incoming_through(&head, &indices, &liveness, source) {
                    state.clone()
                } else {
                    Vec::new()
                };
            for index in indices.into_iter().filter(|&i| is_live(i)) {
                let in_arm: Vec<&ArmStore> = stores[at..at + run]
                    .iter()
                    .filter(|s| s.arms[level].index == index)
                    .copied()
                    .collect();
                joined.extend(Self::join_arm_stores(
                    &in_arm,
                    level + 1,
                    state.clone(),
                    source,
                ));
            }
            Self::keep_last_of_each_value(&mut joined);
            state = joined;
            at += run;
        }
        state
    }

    /// Drop all but the last store of each value, keeping their order.
    fn keep_last_of_each_value(values: &mut Vec<StoreValue>) {
        let mut seen = HashSet::new();
        values.reverse();
        values.retain(|value| seen.insert(value.2));
        values.reverse();
    }

    /// Which arms of the chain opened by `head` can compile. The file proves
    /// the opening arm dead or always taken only from what comes before it
    /// (ADR-0010), so the question is asked of that text with an `#else` added,
    /// which the scanner needs in order to name the arm it rules out. A literal
    /// non-zero `#if` is taken as well, which the scanner does not read.
    fn chain_liveness(head: &Node, source: &str) -> ChainLiveness {
        let arms = Self::chain_arm_nodes(head);
        let dead = file_proven_dead_lines(source);
        let arm_dead = |arm: &Node| {
            let first_line = arm.start_position().row + 2;
            dead.iter()
                .any(|&(s, e)| first_line >= s && first_line <= e)
        };
        let condition = head
            .child_by_field_name("condition")
            .or_else(|| head.child_by_field_name("name"));
        let literal_true = condition
            .filter(|c| c.kind() == "number_literal")
            .and_then(|c| get_node_text(&c, source).parse::<i64>().ok())
            .is_some_and(|v| v != 0);
        let (opening_dead, opening_taken) = if literal_true {
            (false, true)
        } else {
            Self::opening_arm_proven(head, condition.as_ref(), source)
        };
        let live = arms
            .iter()
            .enumerate()
            .map(|(index, arm)| {
                if index == 0 {
                    !opening_dead
                } else {
                    !opening_taken && !arm_dead(arm)
                }
            })
            .collect();
        ChainLiveness {
            live,
            opening_taken,
        }
    }

    /// `(dead, taken)` for the opening arm of the chain at `head`.
    fn opening_arm_proven(head: &Node, condition: Option<&Node>, source: &str) -> (bool, bool) {
        let Some(condition) = condition else {
            return (false, false);
        };
        let Some(prefix) = source.get(..condition.end_byte()) else {
            return (false, false);
        };
        let opening_line = head.start_position().row + 1;
        let extra_lines = prefix[head.start_byte()..].matches('\n').count();
        let probe = format!("{prefix}\nx\n#else\ny\n#endif\n");
        let (then_line, else_line) = (
            opening_line + extra_lines + 1,
            opening_line + extra_lines + 3,
        );
        let dead = file_proven_dead_lines(&probe);
        let holds = |line: usize| dead.iter().any(|&(s, e)| line >= s && line <= e);
        (holds(then_line), holds(else_line))
    }

    /// True when a configuration gets through the chain opened by `head` with
    /// what came in: nothing the arms in `stored` do applies to it, and it
    /// does not jump away.
    fn chain_lets_incoming_through(
        head: &Node,
        stored: &[u32],
        liveness: &ChainLiveness,
        source: &str,
    ) -> bool {
        let arms = Self::chain_arm_nodes(head);
        let covers =
            liveness.opening_taken || arms.last().is_some_and(|a| a.kind() == "preproc_else");
        !covers
            || arms.iter().enumerate().any(|(index, arm)| {
                liveness.live[index]
                    && !stored.contains(&(index as u32))
                    && !Self::arm_leaves(arm, source)
            })
    }

    /// True when `func_node` steps or compound-assigns (`i++`, `(i)--`,
    /// `i += 2`) the object `index_node` names, resolved by declarator like
    /// [`Self::assignment_binding_filter`]; by name when the index's
    /// declarator cannot be found.
    fn steps_same_object(func_node: &Node, index_node: &Node, name: &str, source: &str) -> bool {
        let binding = Self::assignment_binding_filter(func_node, index_node, name, source);
        query::find_first_descendant(*func_node, |n| {
            if !is_step_of_identifier(&n, source, name) {
                return false;
            }
            let field = if n.kind() == "update_expression" {
                "argument"
            } else {
                "left"
            };
            n.child_by_field_name(field)
                .map(strip_parens_and_casts)
                .is_some_and(|o| binding.as_ref().is_none_or(|b| b(o.start_byte())))
        })
        .is_some()
    }

    /// A test of whether the name `var_name` starting at a byte offset
    /// inside `func_node` names the same object as `index_node`, resolved
    /// by declarator (ADR-0006). The occurrence that declares an object is
    /// its own declarator; any other is resolved at its own position. None
    /// when the index is not a bare identifier or its declarator cannot be
    /// found, so the caller keeps every occurrence.
    #[allow(clippy::type_complexity)]
    fn assignment_binding_filter<'a>(
        func_node: &Node<'a>,
        index_node: &Node<'a>,
        var_name: &str,
        source: &'a str,
    ) -> Option<Box<dyn Fn(usize) -> bool + 'a>> {
        if index_node.kind() != "identifier" {
            return None;
        }
        let (_, used) = resolve_identifier_declarator(index_node, var_name, source)?;
        Some(Self::binds_to_declarator(func_node, used, var_name, source))
    }

    /// A test of whether the name `var_name` starting at a byte offset inside
    /// `func_node` names the object `used` declares. A declaration of the
    /// same name directly in the same scope is an alternative preprocessor
    /// arm, and counts as the same object.
    fn binds_to_declarator<'a>(
        func_node: &Node<'a>,
        used: Node<'a>,
        var_name: &str,
        source: &'a str,
    ) -> Box<dyn Fn(usize) -> bool + 'a> {
        let func = *func_node;
        let name = var_name.to_string();
        Box::new(move |at: usize| {
            let Some(ident) = func.descendant_for_byte_range(at, at + name.len()) else {
                return false;
            };
            if ident.kind() != "identifier" || get_node_text(&ident, source) != name {
                return false;
            }
            let declares = ident.parent().is_some_and(|p| {
                p.kind() == "init_declarator"
                    && p.child_by_field_name("declarator")
                        .is_some_and(|d| d.id() == ident.id())
            });
            let declarator = if declares {
                Some(ident)
            } else {
                resolve_identifier_declarator(&ident, &name, source).map(|(_, d)| d)
            };
            declarator.is_some_and(|d| {
                d.id() == used.id() || Self::declaring_scope(&d) == Self::declaring_scope(&used)
            })
        })
    }

    /// True when the array `subscript` indexes may have another size in
    /// another preprocessor arm: it is declared inside a conditional arm
    /// within its scope that does not also hold the subscript, or it takes
    /// its size from a typedef name, which an arm may define with another
    /// size. An array that is not a name, or whose declaration is not
    /// found, counts as true.
    fn array_declared_in_preprocessor_arm(subscript: &Node, source: &str) -> bool {
        let mut array = subscript.child_by_field_name("argument");
        while let Some(inner) = array
            .filter(|a| a.kind() == "parenthesized_expression")
            .and_then(|a| a.named_child(0))
        {
            array = Some(inner);
        }
        let Some(array) = array.filter(|a| a.kind() == "identifier") else {
            return true;
        };
        let name = get_node_text(&array, source);
        let Some((declaration, declarator)) = resolve_identifier_declarator(&array, name, source)
        else {
            return true;
        };
        // `T buf;`: the size is the typedef's, not this declaration's.
        if declarator.kind() == "identifier"
            && declaration
                .child_by_field_name("type")
                .is_some_and(|t| t.kind() == "type_identifier")
        {
            return true;
        }
        // A conditional's span takes in its `#elif`/`#else` arms, which
        // are not the arm its own declarations are in.
        let holds_subscript = |p: &Node| {
            spans(p, subscript)
                && !p
                    .child_by_field_name("alternative")
                    .is_some_and(|alt| spans(&alt, subscript))
        };
        let mut n = declarator.parent();
        while let Some(p) = n {
            if matches!(
                p.kind(),
                "compound_statement" | "function_definition" | "for_statement" | "translation_unit"
            ) {
                return false;
            }
            if p.kind().starts_with("preproc_") && !holds_subscript(&p) {
                return true;
            }
            n = p.parent();
        }
        true
    }

    /// The id of the scope a declarator declares its name in. Two
    /// declarations of one name directly in the same scope can only be
    /// alternative preprocessor arms, so they are joined as one object.
    fn declaring_scope(declarator: &Node) -> Option<usize> {
        let mut n = declarator.parent();
        while let Some(p) = n {
            if matches!(
                p.kind(),
                "compound_statement" | "function_definition" | "for_statement" | "translation_unit"
            ) {
                return Some(p.id());
            }
            n = p.parent();
        }
        None
    }

    /// Resolve what `name` evaluates to at `position_node`'s source
    /// position, scope-correctly: finds the *specific* declaration bound to
    /// `name` at that point (disambiguating shadowed re-declarations in
    /// sibling/nested blocks — see `find_enclosing_declaration_for_identifier`),
    /// then scans only that declaration's enclosing block, in source order,
    /// for the last value assigned to `name` before `position_node`. If that
    /// value is itself read through a pointer dereference (`*ptr`), resolves
    /// through the pointer's current pointee instead of giving up (depth-
    /// bounded to avoid pathological chains — this bucket only ever needs
    /// one hop: read-through-alias followed by a plain constant).
    fn resolve_value_of_identifier_at(
        &self,
        name: &str,
        position_node: &Node,
        source: &str,
        depth: u8,
    ) -> Option<isize> {
        const MAX_DEPTH: u8 = 3;
        if depth > MAX_DEPTH {
            return None;
        }
        let value_node = self.find_last_assigned_value_expr(name, position_node, source)?;
        self.resolve_value_expr(&value_node, source, depth)
    }

    /// Find the value expression most recently assigned to `name` before
    /// `position_node`, scope-correctly (disambiguating shadowed
    /// re-declarations in sibling/nested blocks via
    /// `find_enclosing_declaration_for_identifier`), without resolving it
    /// further. Shared by `resolve_value_of_identifier_at` (which resolves
    /// the result to a constant) and `is_bounded_by_read_call_length`
    /// (which instead checks whether it's a `recv()`/`read()`-family call).
    fn find_last_assigned_value_expr<'a>(
        &self,
        name: &str,
        position_node: &Node<'a>,
        source: &str,
    ) -> Option<Node<'a>> {
        let decl = find_enclosing_declaration_for_identifier(position_node, name, source)?;
        let block = decl.parent()?;
        // A `for (T name = init; ...) { ... }` declaration's parent is the
        // `for_statement` itself, not a `compound_statement` of sequential
        // statements -- the "scan this block in source order for the last
        // assignment" model below doesn't apply: the update expression
        // (`name++`) sits textually *before* the body in the AST despite
        // running *after* it each iteration, and the loop variable ranges
        // over values rather than holding one constant. Resolving it to its
        // bare initializer (the only thing this scan would find, since
        // `i++` doesn't match `plain_assignment_value`'s plain-assignment
        // shape) would wrongly report every use of the loop variable as its
        // initial value -- e.g. `buffer[i]` inside the loop body would look
        // like `buffer[0]` always, hiding a real off-by-one overrun. Bail
        // out so the caller falls back to its loop/VRA-aware bounds check
        // instead.
        if block.kind() != "compound_statement" {
            return None;
        }

        let mut last_value_expr: Option<Node> = None;
        let mut last_store = (decl.start_byte(), decl.end_byte());
        if let Some(init) = Self::declaration_initializer_for(&decl, name, source) {
            last_value_expr = Some(init);
        }
        for stmt in block.child_nodes() {
            if stmt.id() == decl.id() {
                continue;
            }
            if stmt.start_byte() <= decl.start_byte()
                || stmt.start_byte() >= position_node.start_byte()
            {
                continue;
            }
            if let Some(value) = Self::plain_assignment_value(&stmt, name, source) {
                last_value_expr = Some(value);
                last_store = (stmt.start_byte(), stmt.end_byte());
            }
        }
        let last_store_end = last_store.1;

        // A step or compound assignment after that store changes the value
        // it gave (`i = 6; i -= 1; a[i]` indexes 5), and so does one anywhere
        // in a loop holding the access, which runs again before it.
        let access = position_node.start_byte();
        let stepped_between = query::find_first_descendant(block, |n| {
            n.start_byte() >= last_store_end
                && n.start_byte() < access
                && is_step_of_identifier(&n, source, name)
        })
        .is_some();
        let stepped_in_loop = std::iter::successors(position_node.parent(), |n| n.parent())
            .take_while(|n| n.id() != block.id())
            .any(|n| {
                matches!(
                    n.kind(),
                    "while_statement" | "do_statement" | "for_statement"
                ) && subtree_steps_identifier(n, source, name)
            });
        if stepped_between || stepped_in_loop {
            return None;
        }
        // So does a store through a pointer to it (`int i = 0; int *q = &i;
        // *q = n; a[i]` indexes `n`).
        if last_value_expr.is_some()
            && nonzero_facts::pointer_write_reaches(name, last_store, position_node, source)
        {
            return None;
        }

        last_value_expr
    }

    /// Resolve a value EXPRESSION node to a constant: a numeric literal
    /// directly, a plain identifier (recurses, scope-correctly, on that
    /// name at the expression's own position), or a pointer dereference
    /// (`*ptr` — resolves through whatever the pointer currently aliases,
    /// via `resolve_value_written_through_alias`).
    fn resolve_value_expr(&self, value_node: &Node, source: &str, depth: u8) -> Option<isize> {
        match value_node.kind() {
            "number_literal" => {
                let text = &source[value_node.start_byte()..value_node.end_byte()];
                text.trim().parse::<isize>().ok()
            }
            "unary_expression" => {
                // Handles a leading-minus literal, e.g. `-1`.
                let text = &source[value_node.start_byte()..value_node.end_byte()];
                text.trim().parse::<isize>().ok()
            }
            "identifier" => {
                let name = &source[value_node.start_byte()..value_node.end_byte()];
                self.resolve_value_of_identifier_at(name, value_node, source, depth + 1)
            }
            "pointer_expression" => {
                let op = value_node.child_by_field_name("operator")?;
                if &source[op.start_byte()..op.end_byte()] != "*" {
                    return None; // address-of, not a dereference read
                }
                let ptr_arg = value_node.child_by_field_name("argument")?;
                if ptr_arg.kind() != "identifier" {
                    return None;
                }
                let ptr_name = &source[ptr_arg.start_byte()..ptr_arg.end_byte()];
                let func_node = find_containing_function(value_node)?;
                let pointee_map = Self::build_pointee_map(&func_node, source);
                let pointee = pointee_map.get(ptr_name)?;
                self.resolve_value_written_through_alias(pointee, value_node, source, depth + 1)
            }
            _ => None,
        }
    }

    /// Find the most recent (highest byte offset, but still before
    /// `position_node`) statement of the form `*ptr = <expr>;` anywhere in
    /// the enclosing function where `ptr` is known (via the pointee map) to
    /// alias `pointee_name`, and resolve `<expr>` at that write's own
    /// position. This is what threads a write through one alias
    /// (`*dataPtr1 = data;`) to a read through a different alias of the same
    /// storage (`*dataPtr2`).
    fn resolve_value_written_through_alias(
        &self,
        pointee_name: &str,
        position_node: &Node,
        source: &str,
        depth: u8,
    ) -> Option<isize> {
        let func_node = find_containing_function(position_node)?;
        let pointee_map = Self::build_pointee_map(&func_node, source);

        let mut best: Option<Node> = None;
        Self::for_each_descendant(&func_node, &mut |n| {
            if n.kind() != "assignment_expression" || n.start_byte() >= position_node.start_byte() {
                return;
            }
            let Some(left) = n.child_by_field_name("left") else {
                return;
            };
            if left.kind() != "pointer_expression" {
                return;
            }
            let Some(ptr_arg) = left.child_by_field_name("argument") else {
                return;
            };
            if ptr_arg.kind() != "identifier" {
                return;
            }
            let ptr_name = &source[ptr_arg.start_byte()..ptr_arg.end_byte()];
            if pointee_map.get(ptr_name).map(String::as_str) != Some(pointee_name) {
                return;
            }
            if best.is_none_or(|b: Node| n.start_byte() > b.start_byte()) {
                best = Some(n);
            }
        });

        let write = best?;
        let value_node = write.child_by_field_name("right")?;
        self.resolve_value_expr(&value_node, source, depth)
    }

    /// The initializer value node of an `init_declarator` binding `name`
    /// within `decl` (a `declaration` node), if any.
    fn declaration_initializer_for<'a>(
        decl: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Option<Node<'a>> {
        for child in decl.child_nodes() {
            if child.kind() != "init_declarator" {
                continue;
            }
            let declarator = child.child_by_field_name("declarator")?;
            if get_identifier_from_declarator(&declarator, source) != name {
                continue;
            }
            return child.child_by_field_name("value");
        }
        None
    }

    /// The RHS value node of a plain `name = <expr>;` assignment statement
    /// (an `expression_statement` wrapping an `assignment_expression` whose
    /// LHS is exactly the bare identifier `name`), if `stmt` is one.
    fn plain_assignment_value<'a>(stmt: &Node<'a>, name: &str, source: &str) -> Option<Node<'a>> {
        if stmt.kind() != "expression_statement" {
            return None;
        }
        let assign = stmt.child(0)?;
        if assign.kind() != "assignment_expression"
            || assign
                .child_by_field_name("operator")
                .is_none_or(|op| op.kind() != "=")
        {
            return None;
        }
        let left = assign.child_by_field_name("left")?;
        if left.kind() != "identifier" || &source[left.start_byte()..left.end_byte()] != name {
            return None;
        }
        assign.child_by_field_name("right")
    }

    /// Map each pointer variable declared/assigned `&var` to the name of the
    /// storage it aliases (e.g. `"dataPtr1" -> "data"`), by one linear scan
    /// of `func_node`. Deliberately narrow: address-of only, no pointer
    /// arithmetic, no reassignment tracking — this bucket only needs `int
    /// *p = &x;`-shaped aliasing, and the outer variable is never re-pointed
    /// once declared in the Juliet dataflow-32 family this targets.
    fn build_pointee_map(func_node: &Node, source: &str) -> HashMap<String, String> {
        let mut map = HashMap::new();
        Self::for_each_descendant(func_node, &mut |n| {
            let (declarator, value) = match n.kind() {
                "init_declarator" => {
                    let Some(d) = n.child_by_field_name("declarator") else {
                        return;
                    };
                    let Some(v) = n.child_by_field_name("value") else {
                        return;
                    };
                    (d, v)
                }
                "assignment_expression" => {
                    let Some(l) = n.child_by_field_name("left") else {
                        return;
                    };
                    let Some(r) = n.child_by_field_name("right") else {
                        return;
                    };
                    if l.kind() != "identifier" {
                        return;
                    }
                    (l, r)
                }
                _ => return,
            };
            if value.kind() != "pointer_expression" {
                return;
            }
            let Some(op) = value.child_by_field_name("operator") else {
                return;
            };
            if &source[op.start_byte()..op.end_byte()] != "&" {
                return; // dereference, not address-of
            }
            let Some(addressed) = value.child_by_field_name("argument") else {
                return;
            };
            if addressed.kind() != "identifier" {
                return;
            }
            let Some(ptr_name) = find_identifier_in_declarator(&declarator, source) else {
                return;
            };
            let pointee_name = source[addressed.start_byte()..addressed.end_byte()].to_string();
            map.insert(ptr_name, pointee_name);
        });
        map
    }

    /// Visit every descendant of `node` (not including `node` itself),
    /// preorder, calling `visit` on each.
    fn for_each_descendant<'a>(node: &Node<'a>, visit: &mut impl FnMut(Node<'a>)) {
        for child in node.child_nodes() {
            visit(child);
            Self::for_each_descendant(&child, visit);
        }
    }

    // Removed: find_enclosing_function - now using ast_utils::find_containing_function

    // Removed: is_function_parameter - now using ast_utils::is_function_parameter with find_containing_function

    /// Returns true if the named parameter of `func_node` is declared with a
    /// non-primitive (user-defined) type such as an enum typedef.
    ///
    /// Used only to route such a parameter of a static function in
    /// `is_subscript_violation` to the buffer-bound check rather than the
    /// parameter-guard text match, which accepts any `if` naming the
    /// parameter. It proves nothing about the value: a C enum constrains
    /// nothing (ADR-0011).
    fn param_has_user_defined_type(func_node: &Node, param_name: &str, source: &str) -> bool {
        let primitive_types = [
            "int",
            "long",
            "short",
            "char",
            "float",
            "double",
            "void",
            "signed",
            "unsigned",
            "size_t",
            "ssize_t",
            "ptrdiff_t",
            "intptr_t",
            "uintptr_t",
            "bool",
            "_Bool",
            "int8_t",
            "int16_t",
            "int32_t",
            "int64_t",
            "uint8_t",
            "uint16_t",
            "uint32_t",
            "uint64_t",
        ];
        if let Some(declarator) = func_node.child_by_field_name("declarator") {
            if let Some(param_list) = find_param_list_node(&declarator) {
                for param in param_list.child_nodes() {
                    if param.kind() != "parameter_declaration" {
                        continue;
                    }
                    // Check if the declarator contains param_name
                    let param_text = &source[param.start_byte()..param.end_byte()];
                    if !param_text.contains(param_name) {
                        continue;
                    }
                    // Get the type
                    if let Some(type_node) = param.child_by_field_name("type") {
                        let type_text = &source[type_node.start_byte()..type_node.end_byte()];
                        let stripped = type_text
                            .replace("const", "")
                            .replace("volatile", "")
                            .replace("restrict", "")
                            .replace("struct", "")
                            .replace("union", "")
                            .replace("enum", "");
                        let stripped = stripped.trim();
                        return !primitive_types.contains(&stripped);
                    }
                }
            }
        }
        false
    }

    /// Does `func_node` guard `param_name` with `if (size < param)` -- the
    /// off-by-one spelling of `if (size <= param)` that the CERT wiki's
    /// `insert_in_table` example turns on? It leaves `size == param` falling
    /// through to `table[param]`, so it is an insufficient check rather than
    /// a missing one, and no *other* evidence of validation (a dominating
    /// comparison, a call site that range-checks the argument) may override
    /// that verdict.
    ///
    /// Given the occurrence `index` the access reads, the guard must test
    /// the object `index` resolves to: a shadowing declaration of the same
    /// name is another variable.
    fn has_off_by_one_bound_check(
        func_node: &Node,
        param_name: &str,
        index: Option<&Node>,
        source: &str,
    ) -> bool {
        if let Some(index) = index {
            return Self::occurrences_of(func_node, index, source)
                .iter()
                .any(|occ| Self::is_off_by_one_guard(occ, source));
        }
        let func_text = Self::text_sans_comments_and_strings(*func_node, source);
        let pattern = format!(
            r"\bif\s*\(\s*\w+\s*<\s*\b{}\b\s*\)",
            regex::escape(param_name)
        );
        regex::Regex::new(&pattern).is_ok_and(|re| re.is_match(&func_text))
    }

    /// Every identifier in `func_node` that names the object `index` does:
    /// the same spelling, resolved to the same declaration.
    fn occurrences_of<'t>(func_node: &Node<'t>, index: &Node, source: &str) -> Vec<Node<'t>> {
        use crate::utility::cert_c::result_checks::same_lvalue;
        let name = get_node_text(index, source);
        query::find_descendants(*func_node, |n| {
            n.kind() == "identifier"
                && get_node_text(&n, source) == name
                && same_lvalue(&n, index, source)
        })
    }

    /// Whether the occurrence `occ` is the right operand of a whole `if`
    /// condition `if (w < occ)`, `w` an identifier or a number: the
    /// off-by-one guard [`Self::has_off_by_one_bound_check`] spells.
    fn is_off_by_one_guard(occ: &Node, source: &str) -> bool {
        let Some(cmp) = occ.parent().filter(|p| p.kind() == "binary_expression") else {
            return false;
        };
        cmp.child_by_field_name("right")
            .is_some_and(|r| r.id() == occ.id())
            && cmp
                .child_by_field_name("operator")
                .is_some_and(|o| get_node_text(&o, source) == "<")
            && cmp
                .child_by_field_name("left")
                .is_some_and(|l| matches!(l.kind(), "identifier" | "number_literal"))
            && cmp
                .parent()
                .filter(|p| p.kind() == "parenthesized_expression")
                .and_then(|p| p.parent().filter(|i| i.kind() == "if_statement"))
                .is_some()
    }

    /// Whether the occurrence `occ` is read as a bound check is spelled by
    /// [`Self::has_function_parameter_bounds_check`]: `occ < w`, `w > occ`,
    /// `occ >= w` or `w <= occ` with `w` beginning (or, on the left, ending)
    /// in a word character, or a name in an `if` condition before its first
    /// `)`. A cast or parenthesis around the occurrence is part of it:
    /// `(unsigned)d < 10` checks `d`.
    fn is_bound_check_operand(occ: &Node, source: &str) -> bool {
        let starts_word = |n: &Node| {
            get_node_text(n, source)
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
        };
        let ends_word = |n: &Node| {
            get_node_text(n, source)
                .chars()
                .last()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
        };
        // `(unsigned)d < 10` and `(d) < 10` compare the occurrence too: the
        // operand is the outermost cast or parenthesis around it.
        let mut operand = *occ;
        while let Some(p) = operand.parent().filter(|p| {
            p.kind() == "parenthesized_expression"
                && p.parent().is_none_or(|g| g.kind() != "if_statement")
                || p.kind() == "cast_expression"
                    && p.child_by_field_name("value")
                        .is_some_and(|v| v.id() == operand.id())
        }) {
            operand = p;
        }
        if let Some(cmp) = operand.parent().filter(|p| p.kind() == "binary_expression") {
            let is = |field: &str| {
                cmp.child_by_field_name(field)
                    .is_some_and(|n| n.id() == operand.id())
            };
            let other = |field: &str, test: &dyn Fn(&Node) -> bool| {
                cmp.child_by_field_name(field).is_some_and(|n| test(&n))
            };
            let op = cmp
                .child_by_field_name("operator")
                .map(|o| get_node_text(&o, source));
            let guarded = match op {
                Some("<") | Some(">=") => is("left") && other("right", &starts_word),
                Some(">") | Some("<=") => is("right") && other("left", &ends_word),
                _ => false,
            };
            if guarded {
                return true;
            }
        }
        let mut current = Some(operand);
        while let Some(n) = current {
            if let Some(cond) = n
                .parent()
                .filter(|p| p.kind() == "if_statement")
                .and_then(|p| p.child_by_field_name("condition"))
                .filter(|c| c.id() == n.id())
            {
                return source
                    .get(cond.start_byte() + 1..operand.start_byte())
                    .is_some_and(|before| !before.contains(')'));
            }
            if n.kind().ends_with("statement") || n.kind() == "function_definition" {
                return false;
            }
            current = n.parent();
        }
        false
    }

    /// Check if function has ANY bounds validation for a parameter.
    ///
    /// Given the occurrence `index` the access reads, the spellings are read
    /// over the syntax tree, on occurrences that resolve to the object
    /// `index` does: `if (d < 10)` on a block-scope `d` that shadows the
    /// parameter bounds that `d`, not the parameter.
    fn has_function_parameter_bounds_check(
        &self,
        func_node: &Node,
        param_name: &str,
        index: Option<&Node>,
        source: &str,
    ) -> bool {
        let func_text = Self::text_sans_comments_and_strings(*func_node, source);
        // \b-anchored so a short param name (n, i, sz) can't match as a
        // substring of an unrelated longer identifier.
        let param_b = format!(r"\b{}\b", regex::escape(param_name));

        // Check for various bounds checking patterns:
        // 1. if (param < size) or if (param >= size) return
        // 2. Loop with param in condition: for (i = 0; i < size; i++)
        // 3. Presence of size/length/count parameter

        // IMPORTANT: Check for OFF-BY-ONE errors first!
        if Self::has_off_by_one_bound_check(func_node, param_name, index, source) {
            return false;
        }
        if let Some(index) = index {
            return Self::occurrences_of(func_node, index, source)
                .iter()
                .any(|occ| Self::is_bound_check_operand(occ, source));
        }

        let bounds_patterns = [
            format!(r"{}\s*<\s*\w+", param_b),   // param < size
            format!(r"\w+\s*>\s*{}", param_b),   // size > param
            format!(r"{}\s*>=\s*\w+", param_b),  // param >= size (with return/check)
            format!(r"\w+\s*<=\s*{}", param_b),  // size <= param (correct for realloc)
            format!(r"if\s*\([^)]*{}", param_b), // if statement with param
        ];

        for pattern in &bounds_patterns {
            if let Ok(re) = regex::Regex::new(pattern) {
                if re.is_match(&func_text) {
                    return true;
                }
            }
        }

        false
    }

    /// Check if array access is within a recursive function
    fn is_recursive_array_access(&self, subscript_node: &Node, source: &str) -> bool {
        // Find enclosing function
        if let Some(func_node) = find_containing_function(subscript_node) {
            // Get function name
            for child in func_node.child_nodes() {
                if child.kind() == "function_declarator" {
                    // Get function name (first child of function_declarator)
                    if let Some(name_node) = child.child(0) {
                        let func_name = &source[name_node.start_byte()..name_node.end_byte()];

                        // Search function body for calls to itself
                        let func_text = Self::text_sans_comments_and_strings(func_node, source);

                        // Look for function calls in the body (skip the declaration part)
                        // Pattern: function_name( — \b-anchored so a name that's a
                        // substring of another identifier (e.g. "foo" inside "myfoo")
                        // can't inflate the match count.
                        let call_pattern = format!(r"\b{}\s*\(", regex::escape(func_name));
                        if let Ok(re) = regex::Regex::new(&call_pattern) {
                            // Count matches - if more than 1, it's recursive (declaration + call)
                            let matches: Vec<_> = re.find_iter(&func_text).collect();
                            return matches.len() > 1;
                        }
                    }
                }
            }
        }
        false
    }

    /// Check if a recursive function has dangerous index modification patterns
    /// Returns true if recursion modifies indices in a way that will exceed bounds
    fn has_recursive_index_modification(
        &self,
        subscript_node: &Node,
        index_text: &str,
        source: &str,
        array_size: usize,
    ) -> bool {
        if !self.is_recursive_array_access(subscript_node, source) {
            return false;
        }

        if let Some(func_node) = find_containing_function(subscript_node) {
            let func_text = Self::text_sans_comments_and_strings(func_node, source);

            // Get function name for recursive call pattern
            let func_name = match self.get_function_name(&func_node, source) {
                Some(name) => name,
                None => return false,
            };

            // Look for recursive calls with index modifications like: func(arr, index + 2, ...)
            // Pattern: function_name(.*index \+ \d+ — \b-anchored on both the
            // function and index names so neither can match as a substring of
            // an unrelated longer identifier.
            let modification_pattern = format!(
                r"\b{}\s*\([^)]*\b{}\s*\+\s*(\d+)",
                regex::escape(&func_name),
                regex::escape(index_text)
            );
            if let Ok(re) = regex::Regex::new(&modification_pattern) {
                if let Some(caps) = re.captures(&func_text) {
                    if let Some(increment) = caps.get(1) {
                        if let Ok(inc_val) = increment.as_str().parse::<usize>() {
                            // Check if there's a depth limit
                            // Look for patterns like: if (depth > N) return
                            let depth_pattern = r"if\s*\(\s*\w+\s*>\s*(\d+)\s*\)";
                            if let Ok(depth_re) = regex::Regex::new(depth_pattern) {
                                if let Some(depth_caps) = depth_re.captures(&func_text) {
                                    if let Some(max_depth) = depth_caps.get(1) {
                                        if let Ok(max_d) = max_depth.as_str().parse::<usize>() {
                                            // Calculate maximum index: inc_val * max_d
                                            // If this exceeds array_size, it's a violation
                                            return inc_val * max_d >= array_size;
                                        }
                                    }
                                }
                            }
                            // No depth limit found, or couldn't parse - flag as dangerous
                            return true;
                        }
                    }
                }
            }
        }

        false
    }

    /// Get function name from function_definition node
    fn get_function_name(&self, func_node: &Node, source: &str) -> Option<String> {
        for child in func_node.child_nodes() {
            if child.kind() == "function_declarator" {
                if let Some(name_node) = child.child(0) {
                    return Some(source[name_node.start_byte()..name_node.end_byte()].to_string());
                }
            }
        }
        None
    }

    /// Enhanced bounds check that considers actual buffer size
    fn has_proper_bounds_check(
        &self,
        node: &Node,
        source: &str,
        buffer_size: usize,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        // A `for` loop bounds the index only as the tool can prove it: the
        // loop counts the index, its bound resolves within the dimension,
        // and nothing else may write the counter.
        if self.bounded_by_counter_loop(node, source, buffer_size, macro_constants) {
            return true;
        }

        // Check conditional bounds checking. A condition that names the
        // index's spelling as another declaration tests that one: an outer
        // `if (d < 10)` does not bound an inner `int d` that shadows it.
        if let Some(if_node) = find_containing_if_statement(node) {
            if Self::condition_may_test_index(&if_node, node, source)
                && self.check_if_bounds_against_size(&if_node, source, buffer_size, macro_constants)
            {
                return true;
            }
        }

        false
    }

    /// Whether the innermost `for` around the subscript `node` compares
    /// its own counter with `<` against anything, and with no `<=` (or the
    /// same written backwards), any counter where it has none the scan
    /// reads: the loop credit every subscript by a variable had before
    /// [`Self::bounded_by_counter_loop`] asked for a bound it can prove.
    fn counted_below_by_a_loop(&self, node: &Node, source: &str) -> bool {
        if node
            .child_by_field_name("index")
            .is_none_or(|i| i.kind() == "number_literal")
        {
            return false;
        }
        let Some(loop_node) = find_containing_for_loop(node) else {
            return false;
        };
        let Some(condition) = loop_node.child_by_field_name("condition") else {
            return false;
        };
        let counter = self
            .extract_loop_index_variable(&loop_node, source)
            .unwrap_or_default();
        let counter = counter.trim();
        let comparisons = query::find_descendants_of_kinds(
            condition,
            &["binary_expression", "comparison_expression"],
        );
        let against = |op: &str, side: &str| {
            comparisons.iter().any(|cmp| {
                binary_operator_text(cmp, source) == Some(op)
                    && (counter.is_empty() || operand_text(cmp, side, source) == counter)
            })
        };
        !against("<=", "left")
            && (against("<", "left") || (!against(">=", "right") && against(">", "right")))
    }

    /// Whether an enclosing `for` whose counter is the subscript's index
    /// bounds it, the innermost loop or one with other loops between them:
    /// in `for (i = 0; i < 3; i++) for (k = 0; k < 4; k++) mat[i][k]` the
    /// `i < 3` loop bounds `i`. The nearest loop that steps the index's
    /// spelling is the one that counts it, and its body may not write the
    /// counter otherwise. An access in the loop's body is bounded by the
    /// loop's condition; one in the condition only by a comparison an `&&`
    /// has already tested to its left (`i < 3 && a[i]`).
    fn bounded_by_counter_loop(
        &self,
        node: &Node,
        source: &str,
        buffer_size: usize,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        let Some(index) = node
            .child_by_field_name("index")
            .map(crate::analyze::name_writes::strip_parens)
            .filter(|i| i.kind() == "identifier")
        else {
            return false;
        };
        let var = get_node_text(&index, source);
        let mut current = find_containing_for_loop(node);
        while let Some(loop_node) = current {
            if self
                .extract_loop_index_variable(&loop_node, source)
                .as_deref()
                == Some(var)
                || Self::counter_initial_value(&loop_node, source, var).is_some()
            {
                if !Self::counts_the_same_object(&loop_node, &index, var, source) {
                    // A declaration in the body shadows the counter
                    // (`{ int i = 7; a[i]; }`): this loop counts another
                    // object.
                    return false;
                }
                let within = |field: &str| {
                    loop_node.child_by_field_name(field).filter(|b| {
                        b.start_byte() <= node.start_byte() && node.end_byte() <= b.end_byte()
                    })
                };
                let bounding = if within("body").is_some() {
                    loop_node
                        .child_by_field_name("condition")
                        .into_iter()
                        .collect()
                } else if let Some(condition) = within("condition") {
                    Self::tested_before_in_condition(&condition, node, source)
                } else {
                    Vec::new()
                };
                return !bounding.is_empty()
                    && loop_node
                        .child_by_field_name("body")
                        .is_some_and(|b| !subtree_assigns_identifier(b, source, var))
                    && !Self::counter_may_be_written_elsewhere(&loop_node, &index, var, source)
                    && bounding.iter().any(|condition| {
                        self.counter_loop_proves_bound(
                            &loop_node,
                            condition,
                            node,
                            source,
                            var,
                            buffer_size,
                            macro_constants,
                        )
                    });
            }
            current = loop_node.parent().and_then(|p| {
                if p.kind() == "for_statement" {
                    Some(p)
                } else {
                    find_containing_for_loop(&p)
                }
            });
        }
        false
    }

    /// Whether the index `index`, spelled `var`, names the object the loop
    /// `loop_node`'s condition tests, by declaration (ADR-0006). `true` when
    /// either does not resolve, as before.
    fn counts_the_same_object(loop_node: &Node, index: &Node, var: &str, source: &str) -> bool {
        let Some(tested) = loop_node.child_by_field_name("condition").and_then(|c| {
            query::find_descendants_of_kind(c, "identifier")
                .into_iter()
                .find(|id| get_node_text(id, source) == var)
        }) else {
            return true;
        };
        match (
            resolve_identifier_declarator(index, var, source),
            resolve_identifier_declarator(&tested, var, source),
        ) {
            (Some((_, of_index)), Some((_, of_counter))) => of_index.id() == of_counter.id(),
            _ => true,
        }
    }

    /// The comparisons a loop condition `condition` has already evaluated
    /// when it reaches `node`: the left operand of each `&&` that holds
    /// `node` in its right one (`i < 3 && a[i]`), under any parentheses.
    fn tested_before_in_condition<'t>(
        condition: &Node<'t>,
        node: &Node,
        source: &str,
    ) -> Vec<Node<'t>> {
        let mut tested = Vec::new();
        let mut current = *condition;
        loop {
            current = crate::analyze::name_writes::strip_parens(current);
            let (Some(left), Some(right)) = (
                current.child_by_field_name("left"),
                current.child_by_field_name("right"),
            ) else {
                return tested;
            };
            if current.kind() != "binary_expression"
                || current
                    .child_by_field_name("operator")
                    .is_none_or(|o| get_node_text(&o, source) != "&&")
            {
                return tested;
            }
            let holds =
                |n: &Node| n.start_byte() <= node.start_byte() && node.end_byte() <= n.end_byte();
            if holds(&right) {
                tested.push(left);
                current = right;
            } else if holds(&left) {
                current = left;
            } else {
                return tested;
            }
        }
    }

    /// Whether a write through a pointer inside `loop_node` may change the
    /// counter `index` names, by the function's address facts
    /// ([`AddressTakenLocals`], ADR-0006): its address escaped (stored
    /// anywhere but a local pointer), or a store through a pointer, a step
    /// through one, or a call handed a pointer in the loop may reach it.
    /// `&i` handed to a call outside the loop is a write at that call only
    /// while nothing in the loop could use a pointer the callee kept: the
    /// loop makes no call and stores through no pointer whose value the
    /// function cannot follow. Otherwise the address escaped. `None` when
    /// the counter is no local those facts know.
    ///
    /// [`AddressTakenLocals`]: crate::analyze::address_taken::AddressTakenLocals
    fn counter_written_through_a_pointer(
        loop_node: &Node,
        index: &Node,
        source: &str,
    ) -> Option<bool> {
        use crate::analyze::address_taken::{store_base, AddressTakenLocals};
        let func = find_containing_function(loop_node)?;
        let facts = AddressTakenLocals::of_function(&func, source);
        let local = facts.local_of(index)?;
        if facts.has_escaped(local) {
            return Some(true);
        }
        let through = |lvalue: &Node| {
            store_base(lvalue)
                .is_some_and(|base| facts.store_targets(&base, source).contains(&local))
        };
        let written = query::find_descendants_of_kinds(
            *loop_node,
            &[
                "assignment_expression",
                "update_expression",
                "call_expression",
            ],
        )
        .into_iter()
        .any(|n| match n.kind() {
            "assignment_expression" => n.child_by_field_name("left").is_some_and(|l| through(&l)),
            "update_expression" => n
                .child_by_field_name("argument")
                .is_some_and(|a| through(&a)),
            _ => n.child_by_field_name("arguments").is_some_and(|args| {
                args.named_children(&mut args.walk())
                    .any(|a| facts.argument_targets(&a, source).contains(&local))
            }),
        });
        Some(written || Self::kept_address_may_be_used(loop_node, &func, &facts, local, source))
    }

    /// Whether a call outside `loop_node` was handed the address of `local`
    /// (`setp(&i)`), so may have kept it, and the loop may then write it
    /// through that copy: it makes a call, or stores through a pointer whose
    /// value the function cannot follow.
    fn kept_address_may_be_used(
        loop_node: &Node,
        func: &Node,
        facts: &crate::analyze::address_taken::AddressTakenLocals,
        local: crate::analyze::address_taken::LocalId,
        source: &str,
    ) -> bool {
        use crate::analyze::address_taken::store_base;
        let in_loop = |n: &Node| {
            loop_node.start_byte() <= n.start_byte() && n.end_byte() <= loop_node.end_byte()
        };
        let handed_to_a_call = query::find_descendants_of_kind(*func, "call_expression")
            .into_iter()
            .filter(|c| !in_loop(c))
            .any(|c| {
                c.child_by_field_name("arguments").is_some_and(|args| {
                    args.named_children(&mut args.walk())
                        .any(|a| facts.argument_targets(&a, source).contains(&local))
                })
            });
        if !handed_to_a_call {
            return false;
        }
        // A store into an array object (`a3[i]` with `int a3[3]` at file
        // scope), by its declaration, writes that array and no pointee.
        let into_an_array = |base: &Node| {
            base.kind() == "identifier"
                && resolve_identifier_declarator(base, get_node_text(base, source), source)
                    .is_some_and(|(decl, declarator)| {
                        decl.kind() != "parameter_declaration"
                            && std::iter::successors(Some(declarator), |d| {
                                (d.kind() == "init_declarator")
                                    .then(|| d.child_by_field_name("declarator"))
                                    .flatten()
                            })
                            .last()
                            .is_some_and(|d| d.kind() == "array_declarator")
                    })
        };
        let unknown = |lvalue: &Node| {
            store_base(lvalue).is_some_and(|base| {
                !into_an_array(&base) && facts.store_reaches_unknown(&base, source)
            })
        };
        query::find_descendants_of_kinds(
            *loop_node,
            &[
                "assignment_expression",
                "update_expression",
                "call_expression",
            ],
        )
        .into_iter()
        .any(|n| match n.kind() {
            "assignment_expression" => n.child_by_field_name("left").is_some_and(|l| unknown(&l)),
            "update_expression" => n
                .child_by_field_name("argument")
                .is_some_and(|a| unknown(&a)),
            _ => true,
        })
    }

    /// Whether the index of `access` counts an enclosing `for` loop and a
    /// call before that loop kept the counter's address, which the loop may
    /// use ([`Self::kept_address_may_be_used`]). Value-range analysis reads
    /// such a call as a write there and nothing after it, so its range of
    /// the counter does not stand for the access.
    fn counter_address_kept_for_the_loop(&self, access: &Node, source: &str) -> bool {
        use crate::analyze::address_taken::AddressTakenLocals;
        let Some(index) = access
            .child_by_field_name("index")
            .map(crate::analyze::name_writes::strip_parens)
            .filter(|i| i.kind() == "identifier")
        else {
            return false;
        };
        let var = get_node_text(&index, source);
        let Some(func) = find_containing_function(access) else {
            return false;
        };
        let facts = AddressTakenLocals::of_function(&func, source);
        let Some(local) = facts.local_of(&index) else {
            return false;
        };
        let mut current = find_containing_for_loop(access);
        while let Some(loop_node) = current {
            if self
                .extract_loop_index_variable(&loop_node, source)
                .as_deref()
                == Some(var)
                || Self::counter_initial_value(&loop_node, source, var).is_some()
            {
                return Self::kept_address_may_be_used(&loop_node, &func, &facts, local, source);
            }
            current = loop_node.parent().and_then(|p| {
                if p.kind() == "for_statement" {
                    Some(p)
                } else {
                    find_containing_for_loop(&p)
                }
            });
        }
        false
    }

    /// Whether the function `loop_node` is in takes the address of a name
    /// spelled `var`: the reading where no address facts know the counter.
    fn counter_address_taken_by_name(loop_node: &Node, var: &str, source: &str) -> bool {
        let scope = find_containing_function(loop_node).unwrap_or_else(|| tree_root(loop_node));
        query::find_first_descendant(scope, |n| {
            n.kind() == "pointer_expression"
                && n.child_by_field_name("operator")
                    .is_some_and(|o| get_node_text(&o, source) == "&")
                && n.child_by_field_name("argument")
                    .map(crate::analyze::name_writes::strip_parens)
                    .is_some_and(|a| a.kind() == "identifier" && get_node_text(&a, source) == var)
        })
        .is_some()
    }

    /// Whether the counter `var` of `loop_node` may be written by something
    /// other than a statement of the loop that names it: a write through a
    /// pointer in the loop may reach it (`(*p)++` after `p = &i`, or
    /// `setp(&i)`), or its address escaped; the counter is not a
    /// local and the loop's body makes a call, which may write it, or it is
    /// a `static` local and the body calls the function it is in, whose
    /// call writes the same object.
    fn counter_may_be_written_elsewhere(
        loop_node: &Node,
        index: &Node,
        var: &str,
        source: &str,
    ) -> bool {
        if let Some(written) = Self::counter_written_through_a_pointer(loop_node, index, source) {
            if written {
                return true;
            }
        } else if Self::counter_address_taken_by_name(loop_node, var, source) {
            return true;
        }
        let declaration = resolve_identifier_declarator(index, var, source).map(|(decl, _)| decl);
        let local = declaration
            .as_ref()
            .is_some_and(|decl| find_containing_function(decl).is_some());
        let body_calls = |callee: Option<&str>| {
            loop_node.child_by_field_name("body").is_some_and(|b| {
                query::find_first_descendant(b, |n| {
                    n.kind() == "call_expression"
                        && callee.is_none_or(|name| {
                            n.child_by_field_name("function")
                                .map(crate::analyze::name_writes::strip_parens)
                                .is_some_and(|f| {
                                    f.kind() == "identifier" && get_node_text(&f, source) == name
                                })
                        })
                })
                .is_some()
            })
        };
        if !local {
            return body_calls(None);
        }
        let is_static = declaration.as_ref().is_some_and(|decl| {
            decl.children(&mut decl.walk()).any(|c| {
                c.kind() == "storage_class_specifier" && get_node_text(&c, source) == "static"
            })
        });
        is_static
            && find_containing_function(loop_node)
                .and_then(|f| {
                    let declarator = f.child_by_field_name("declarator")?;
                    query::find_first_descendant(declarator, |n| n.kind() == "function_declarator")
                        .or(Some(declarator))
                        .filter(|d| d.kind() == "function_declarator")
                        .and_then(|d| d.child_by_field_name("declarator"))
                        .map(|name| get_node_text(&name, source).to_string())
                })
                .is_some_and(|name| body_calls(Some(&name)))
    }

    /// Whether the loop `for (i = A; i < B; i++)` keeps its counter `var`
    /// in `[0, size)` as the tool can prove it: `A` is at least 0, the
    /// update only steps `var` up, and the condition bounds it by a value
    /// const_eval or VRA resolves to at most `size` (`<`) or below it (`<=`),
    /// or by an element-count macro over a declared array (`ARRAY_SIZE(a)`).
    /// The length of the string in the very array `access` subscripts
    /// (`i < strlen(s)` over `s[i]`) is below its size whatever the size:
    /// a string with no terminator inside the array is the call's own
    /// over-read. A bound it cannot resolve, such as `i < n` for an unknown
    /// `n`, proves nothing.
    #[allow(clippy::too_many_arguments)]
    fn counter_loop_proves_bound(
        &self,
        loop_node: &Node,
        condition: &Node,
        access: &Node,
        source: &str,
        var: &str,
        size: usize,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        let ranges = self
            .vra_var_ranges_at(condition, source, macro_constants)
            .unwrap_or_default();
        // `ARRAY_SIZE(tbl)` is the count `tbl` declares where every
        // definition of the macro in force is the element-count idiom.
        let value_range = |n: &Node| {
            let bare = crate::analyze::name_writes::strip_parens(*n);
            match bare.kind() {
                "call_expression" => {
                    if let Some(count) = Self::string_length_bound(&bare, source, macro_constants) {
                        return Some(const_eval::ValueRange::new(0, count - 1));
                    }
                    if Self::length_of_the_accessed_string(&bare, access, loop_node, source) {
                        return Some(const_eval::ValueRange::new(0, size as i64 - 1));
                    }
                    self.element_count_macro_bound(&bare, source, macro_constants)
                }
                "binary_expression" | "cast_expression" => {
                    Self::element_count_quotient(&bare, source, macro_constants)
                        .or_else(|| Self::element_count_offset(&bare, source, macro_constants))
                }
                "sizeof_expression" => Self::byte_array_size(&bare, source, macro_constants),
                _ => None,
            }
            .map(const_eval::ValueRange::exact)
            .or_else(|| {
                // Each reading encloses the value, so where two give a range
                // the value is in both: VRA may know only the type's range of
                // a local every store of which clamps.
                let evaluated = const_eval::try_evaluate_range(n, source, macro_constants, &ranges)
                    .or_else(|| Self::clamped_value_range(&bare, source, macro_constants, &ranges));
                let stored = self.reaching_stores_range(&bare, source, macro_constants);
                let both = match (evaluated, stored) {
                    (Some(a), Some(b)) if a.min.max(b.min) <= a.max.min(b.max) => Some(
                        const_eval::ValueRange::new(a.min.max(b.min), a.max.min(b.max)),
                    ),
                    (a, b) => a.or(b),
                };
                // An early exit before the loop (`if (n > ARRAY_SIZE(l) - 1)
                // return -1;`) caps a bound the loop leaves alone.
                match (
                    both,
                    self.exit_guard_cap(&bare, access, size, source, macro_constants),
                ) {
                    (Some(r), Some(cap)) if r.min <= cap => {
                        Some(const_eval::ValueRange::new(r.min, r.max.min(cap)))
                    }
                    (None, Some(cap)) => Some(const_eval::ValueRange::new(i64::MIN, cap)),
                    (r, _) => r,
                }
            })
        };
        let starts_non_negative = Self::counter_initial_value(loop_node, source, var)
            .and_then(|init| value_range(&init))
            .is_some_and(|r| r.min >= 0);
        let steps_up = loop_node
            .child_by_field_name("update")
            .is_some_and(|u| Self::update_only_steps_up(&u, source, var, &value_range));
        starts_non_negative
            && steps_up
            && Self::condition_bounds_counter(condition, source, var, size, &value_range)
    }

    /// The largest value the identifier `bound` can hold where it is read,
    /// from a guard evaluated before it whose one side is the only way on
    /// (`if (n > ARRAY_SIZE(l) - 1) return -1;`), with nothing writing the
    /// same object (by declaration) from the guard to the end of the loop
    /// that reads it. `bound` must be a parameter or automatic local whose
    /// address the function never takes. The guard's bound is read as the access's guards are
    /// ([`Self::guard_bound_value`]), so an element-count macro counts.
    fn exit_guard_cap(
        &self,
        bound: &Node,
        access: &Node,
        size: usize,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        if bound.kind() != "identifier" {
            return None;
        }
        let var = get_node_text(bound, source);
        let func = find_containing_function(bound)?;
        // Only the function's own parameter or automatic local, whose
        // address it never takes: a call can write a file-scope bound, and
        // a pointer can write one whose address escapes, between the guard
        // and the loop where no list of assignments shows it.
        let own_parameter =
            resolve_identifier_declarator(bound, var, source).is_some_and(|(decl, _)| {
                decl.kind() == "parameter_declaration"
                    && func.start_byte() <= decl.start_byte()
                    && decl.end_byte() <= func.end_byte()
            });
        if !(own_parameter || Self::names_automatic_local(&func, bound, var, source))
            || Self::address_taken_by_name(&func, var, source)
        {
            return None;
        }
        let buffer = access.child_by_field_name("argument")?;
        let buffer_name = get_node_text(&buffer, source);
        let elem_bytes = Self::access_element_bytes(access, buffer_name, source);
        let eval = |n: &Node| {
            self.guard_bound_value(n, source, buffer_name, size, elem_bytes, macro_constants)
        };
        let is_var = guard_dominance::binds_as(bound, source);
        guard_dominance::dominating_conditions_with_branches(bound)
            .into_iter()
            .filter_map(|(cond, branch)| {
                let known_true = branch?;
                let guard = cond.parent()?;
                let below = guard_dominance::condition_upper_bound(
                    &cond, &is_var, known_true, source, &eval,
                )?;
                (!self.var_reassigned_between(var, cond.end_byte(), &guard, bound, &func, source))
                    .then(|| below.checked_sub(1))
                    .flatten()
            })
            .min()
    }

    /// The range of the automatic local `ident` names, from every value the
    /// function stores into it (`len = strlen(buf);`), for a read where
    /// value-range analysis keeps no state. Every write of that object, by
    /// its declaration (ADR-0006), must be a plain store or initializer of a
    /// value whose range folds, and the function must never take its
    /// address; a step, a compound assignment or any other write is `None`.
    /// A read no write reaches is of an indeterminate value, EXP33-C's.
    fn reaching_stores_range(
        &self,
        ident: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<const_eval::ValueRange> {
        if ident.kind() != "identifier" {
            return None;
        }
        let name = get_node_text(ident, source);
        let func = find_containing_function(ident)?;
        if !Self::names_automatic_local(&func, ident, name, source)
            || Self::address_taken_by_name(&func, name, source)
        {
            return None;
        }
        let (_, declared) = resolve_identifier_declarator(ident, name, source)?;
        let same = |n: &Node| {
            let n = crate::analyze::name_writes::strip_parens(*n);
            n.kind() == "identifier"
                && get_node_text(&n, source) == name
                && resolve_identifier_declarator(&n, name, source)
                    .is_some_and(|(_, d)| d.id() == declared.id())
        };
        let mut joined: Option<const_eval::ValueRange> = None;
        let mut join = |value: &Node| -> Option<()> {
            let none = const_eval::VarRangeMap::new();
            let range = const_eval::try_evaluate_range(value, source, macro_constants, &none)
                .or_else(|| Self::clamped_value_range(value, source, macro_constants, &none))?;
            joined = Some(match joined {
                Some(j) => const_eval::ValueRange::new(j.min.min(range.min), j.max.max(range.max)),
                None => range,
            });
            Some(())
        };
        for n in query::find_descendants_of_kinds(
            func,
            &[
                "assignment_expression",
                "update_expression",
                "init_declarator",
            ],
        ) {
            match n.kind() {
                "update_expression" => {
                    if n.child_by_field_name("argument").is_some_and(|a| same(&a)) {
                        return None;
                    }
                }
                "assignment_expression" => {
                    if n.child_by_field_name("left").is_some_and(|l| same(&l)) {
                        if n.child_by_field_name("operator")
                            .is_none_or(|o| o.kind() != "=")
                        {
                            return None;
                        }
                        join(&n.child_by_field_name("right")?)?;
                    }
                }
                _ => {
                    if n.child_by_field_name("declarator")
                        .is_some_and(|d| d.id() == declared.id() || same(&d))
                    {
                        join(&n.child_by_field_name("value")?)?;
                    }
                }
            }
        }
        joined
    }

    /// The element-count idiom less or more a constant
    /// (`sizeof a / sizeof a[0] - 1`): that count, offset.
    fn element_count_offset(
        node: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        let node = crate::analyze::name_writes::strip_parens(*node);
        if node.kind() != "binary_expression" {
            return None;
        }
        let sign = match get_node_text(&node.child_by_field_name("operator")?, source) {
            "-" => -1,
            "+" => 1,
            _ => return None,
        };
        let count = Self::element_count_quotient(
            &node.child_by_field_name("left")?,
            source,
            macro_constants,
        )?;
        let offset = const_eval::try_evaluate_expr(
            &node.child_by_field_name("right")?,
            source,
            macro_constants,
        )?;
        count.checked_add(sign * offset)
    }

    /// `sizeof X` of an object declared as a one-dimensional array whose
    /// element is one byte: a character type, through the typedefs the file
    /// sees (`u8 buf[64]`), or an exact-width 8-bit type (`uint8_t`). Its
    /// size is then its element count on every implementation.
    fn byte_array_size(
        sizeof: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        use crate::utility::cert_c::data_model::Rank;
        use crate::utility::cert_c::expr_type::CType;
        let strip = crate::analyze::name_writes::strip_parens;
        let operand = sizeof
            .child_by_field_name("value")
            .or_else(|| sizeof.child_by_field_name("type"))?;
        let operand = strip(operand);
        // `sizeof(buf)` may parse as the size of a type named `buf`.
        let object = if operand.kind() == "type_descriptor" {
            operand
                .named_child(0)
                .filter(|t| t.kind() == "type_identifier")?
        } else {
            operand
        };
        let declared_object = matches!(object.kind(), "identifier" | "type_identifier");
        if !declared_object {
            return None;
        }
        let count = Self::declared_element_count(&object, source, macro_constants)?;
        // Type the name as an expression: re-find it as an identifier if the
        // parser read it as a type name.
        let types = crate::analyze::file_types::of(source)?;
        let element = match types.type_of(&object, source)? {
            CType::Array(Some(element)) => *element,
            _ => return None,
        };
        let one_byte = matches!(
            element,
            CType::Int {
                rank: Rank::Char,
                ..
            } | CType::IntOfWidth {
                min_bits: 8,
                max_bits: Some(8),
                ..
            }
        );
        one_byte.then_some(count)
    }

    /// An upper bound a conditional proves for its value where one arm is
    /// the name the condition compares with a bound and the other arm is no
    /// larger than that bound: `n > K ? K : n` and `n < K ? n : K` are at
    /// most `K`, whatever `n` is. The name must be the same object in the
    /// condition and the arm (ADR-0006). Only the top is known; the bottom
    /// is left open, so it bounds a loop's condition and nothing else.
    fn clamped_value_range(
        node: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
        ranges: &const_eval::VarRangeMap,
    ) -> Option<const_eval::ValueRange> {
        let strip = crate::analyze::name_writes::strip_parens;
        let node = strip(*node);
        if node.kind() != "conditional_expression" {
            return None;
        }
        let condition = strip(node.child_by_field_name("condition")?);
        let consequence = strip(node.child_by_field_name("consequence")?);
        let alternative = strip(node.child_by_field_name("alternative")?);
        if condition.kind() != "binary_expression" {
            return None;
        }
        let left = strip(condition.child_by_field_name("left")?);
        let right = strip(condition.child_by_field_name("right")?);
        let op = get_node_text(&condition.child_by_field_name("operator")?, source);
        // Normalise to `name OP bound`.
        let (name, op, bound) = match op {
            "<" | "<=" | ">" | ">=" if left.kind() == "identifier" => (left, op, right),
            "<" => (right, ">", left),
            "<=" => (right, ">=", left),
            ">" => (right, "<", left),
            ">=" => (right, "<=", left),
            _ => return None,
        };
        if name.kind() != "identifier" {
            return None;
        }
        // The arm that is the name is taken only where it is at most the
        // bound: on the true side of `name < K`, the false side of `name > K`.
        let (named_arm, other_arm) = match op {
            "<" | "<=" => (consequence, alternative),
            _ => (alternative, consequence),
        };
        let text = get_node_text(&name, source);
        let same_object = named_arm.kind() == "identifier"
            && get_node_text(&named_arm, source) == text
            && resolve_identifier_declarator(&named_arm, text, source).map(|(_, d)| d.id())
                == resolve_identifier_declarator(&name, text, source).map(|(_, d)| d.id());
        if !same_object {
            return None;
        }
        let evaluate =
            |n: &Node| const_eval::try_evaluate_range(n, source, macro_constants, ranges);
        let bound = evaluate(&bound)?;
        let other = evaluate(&other_arm)?;
        Some(const_eval::ValueRange::new(
            i64::MIN,
            bound.max.max(other.max),
        ))
    }

    /// The value the initializer of `loop_node` gives its counter `var`:
    /// `int i = A` or `i = A`, alone or once in a comma list (`i = A, p = q`).
    fn counter_initial_value<'t>(
        loop_node: &Node<'t>,
        source: &str,
        var: &str,
    ) -> Option<Node<'t>> {
        let init = loop_node.child_by_field_name("initializer")?;
        let assignment = match init.kind() {
            "declaration" => init.named_children(&mut init.walk()).find(|d| {
                d.kind() == "init_declarator"
                    && d.child_by_field_name("declarator")
                        .is_some_and(|n| get_node_text(&n, source) == var)
            })?,
            "assignment_expression" => init,
            // `i = 0, p = head`: the part that assigns the counter.
            "comma_expression" => {
                let mut part = Some(init);
                let mut found = None;
                while let Some(p) = part.map(crate::analyze::name_writes::strip_parens) {
                    let (head, rest) = if p.kind() == "comma_expression" {
                        (
                            p.child_by_field_name("left")?,
                            p.child_by_field_name("right"),
                        )
                    } else {
                        (p, None)
                    };
                    let head = crate::analyze::name_writes::strip_parens(head);
                    if head.kind() == "assignment_expression"
                        && head
                            .child_by_field_name("left")
                            .is_some_and(|l| get_node_text(&l, source) == var)
                    {
                        if found.is_some() {
                            return None;
                        }
                        found = Some(head);
                    }
                    part = rest;
                }
                found?
            }
            _ => return None,
        };
        let (name, value) = match assignment.kind() {
            "init_declarator" => ("declarator", "value"),
            _ => ("left", "right"),
        };
        (get_node_text(&assignment.child_by_field_name(name)?, source) == var
            && assignment
                .child_by_field_name("operator")
                .is_none_or(|o| get_node_text(&o, source) == "="))
        .then(|| assignment.child_by_field_name(value))
        .flatten()
    }

    /// Whether the update `update` of a loop only steps `var` up: `i++`,
    /// `++i` or `i += K` with `K` at least 1, alone or in a comma list.
    fn update_only_steps_up(
        update: &Node,
        source: &str,
        var: &str,
        value_range: &dyn Fn(&Node) -> Option<const_eval::ValueRange>,
    ) -> bool {
        let update = crate::analyze::name_writes::strip_parens(*update);
        match update.kind() {
            "comma_expression" => {
                let mut stepped = false;
                for part in update.named_children(&mut update.walk()) {
                    let part = crate::analyze::name_writes::strip_parens(part);
                    if Self::update_only_steps_up(&part, source, var, value_range) {
                        stepped = true;
                    } else if subtree_assigns_identifier(part, source, var) {
                        return false;
                    }
                }
                stepped
            }
            "update_expression" => {
                update
                    .child_by_field_name("argument")
                    .is_some_and(|a| get_node_text(&a, source) == var)
                    && get_node_text(&update, source).contains("++")
            }
            "assignment_expression" => {
                update
                    .child_by_field_name("left")
                    .is_some_and(|l| get_node_text(&l, source) == var)
                    && update
                        .child_by_field_name("operator")
                        .is_some_and(|o| get_node_text(&o, source) == "+=")
                    && update
                        .child_by_field_name("right")
                        .and_then(|r| value_range(&r))
                        .is_some_and(|r| r.min >= 1)
            }
            _ => false,
        }
    }

    /// Whether `condition` keeps `var` below `size` while it holds: a
    /// comparison `var < B` (or `B > var`) with `B` at most `size`, or
    /// `var <= B` (or `B >= var`) with `B` below it, alone or as one operand
    /// of `&&`.
    fn condition_bounds_counter(
        condition: &Node,
        source: &str,
        var: &str,
        size: usize,
        value_range: &dyn Fn(&Node) -> Option<const_eval::ValueRange>,
    ) -> bool {
        let condition = crate::analyze::name_writes::strip_parens(*condition);
        if condition.kind() != "binary_expression" {
            return false;
        }
        let (Some(left), Some(op), Some(right)) = (
            condition.child_by_field_name("left"),
            condition.child_by_field_name("operator"),
            condition.child_by_field_name("right"),
        ) else {
            return false;
        };
        let op = get_node_text(&op, source);
        if op == "&&" {
            return Self::condition_bounds_counter(&left, source, var, size, value_range)
                || Self::condition_bounds_counter(&right, source, var, size, value_range);
        }
        let is_var = |n: &Node| {
            let n = crate::analyze::name_writes::strip_parens(*n);
            n.kind() == "identifier" && get_node_text(&n, source) == var
        };
        let (bound, strict) = match op {
            "<" if is_var(&left) => (right, true),
            "<=" if is_var(&left) => (right, false),
            ">" if is_var(&right) => (left, true),
            ">=" if is_var(&right) => (left, false),
            _ => return false,
        };
        let Ok(size) = i64::try_from(size) else {
            return false;
        };
        value_range(&bound).is_some_and(|b| if strict { b.max <= size } else { b.max < size })
    }

    /// Whether the condition of `if_node` may be read as testing the index
    /// of the subscript `node`: it does not name the index's spelling only
    /// as another declaration. An outer `if (d < 10)` names the outer `d`,
    /// and an inner `int d` that shadows it is not what it tests.
    fn condition_may_test_index(if_node: &Node, node: &Node, source: &str) -> bool {
        use crate::utility::cert_c::result_checks::same_lvalue;
        let Some(index) = node
            .child_by_field_name("index")
            .map(crate::analyze::name_writes::strip_parens)
            .filter(|i| i.kind() == "identifier")
        else {
            return true;
        };
        let Some(condition) = if_node.child_by_field_name("condition") else {
            return true;
        };
        let name = get_node_text(&index, source);
        let spelled = query::find_descendants(condition, |n| {
            n.kind() == "identifier" && get_node_text(&n, source) == name
        });
        spelled.is_empty() || spelled.iter().any(|n| same_lvalue(n, &index, source))
    }

    /// Check if there's any form of dynamic bounds checking
    fn has_dynamic_bounds_check(&self, node: &Node, source: &str) -> bool {
        // Check for loop-based bounds checking
        if let Some(for_node) = find_containing_for_loop(node) {
            // Use empty string for index to do generic check
            if self.check_for_loop_bounds_generic(&for_node, source) {
                return true;
            }
        }

        // Check for conditional bounds checking
        if let Some(if_node) = find_containing_if_statement(node) {
            if self.check_if_bounds_generic(&if_node, source) {
                return true;
            }
        }

        // Check for function-level bounds checking (parameter validation).
        if let Some(func_node) = find_containing_function(node) {
            if subtree_has_bound_named_identifier(func_node, source, BOUND_NAME_SUBSTRINGS) {
                return true;
            }
        }

        false
    }

    // Removed: find_containing_for_loop - now using ast_utils::find_containing_for_loop
    // Removed: find_containing_if_statement - now using ast_utils::find_containing_if_statement

    /// Extract and resolve macro constant from loop condition
    /// For "j < ROWS", extracts "ROWS" and resolves to its value
    fn extract_and_resolve_macro_from_condition(
        &self,
        condition_text: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        // Look for pattern: variable < MACRO or variable <= MACRO
        // Handle both "< MACRO" and "<MACRO" (with or without space)

        // Try "<= " pattern first (more specific)
        if let Some(pos) = condition_text.find("<=") {
            let after_op = &condition_text[pos + 2..].trim_start();
            let macro_name: String = after_op
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();

            if !macro_name.is_empty() {
                if let Some(&value) = macro_constants.get(&macro_name) {
                    // For <=, the effective size is value + 1
                    return Some(value + 1);
                }
                // Try parsing as literal integer (e.g., "i <= 99")
                if let Ok(value) = macro_name.parse::<i64>() {
                    return Some(value + 1);
                }
            }
        }

        // Try "< " pattern
        if let Some(pos) = condition_text.find('<') {
            // Skip if this is <=
            if condition_text.chars().nth(pos + 1) != Some('=') {
                let after_op = &condition_text[pos + 1..].trim_start();
                let macro_name: String = after_op
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();

                if !macro_name.is_empty() {
                    if let Some(&value) = macro_constants.get(&macro_name) {
                        return Some(value);
                    }
                    // Try parsing as literal integer (e.g., "i < 100")
                    if let Ok(value) = macro_name.parse::<i64>() {
                        return Some(value);
                    }
                }
            }
        }

        None
    }

    /// Extract the condition text from an if_statement node (just the parenthesized expression)
    fn extract_if_condition_text(&self, if_node: &Node, source: &str) -> Option<String> {
        for child in if_node.child_nodes() {
            if child.kind() == "parenthesized_expression" {
                return Some(source[child.start_byte()..child.end_byte()].to_string());
            }
        }
        None
    }

    /// Check if statement bounds against specific buffer size
    fn check_if_bounds_against_size(
        &self,
        if_node: &Node,
        source: &str,
        size: usize,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        // Extract just the condition from the if-statement, not the full body
        let condition_text = match self.extract_if_condition_text(if_node, source) {
            Some(text) => text,
            None => {
                // Fallback to full text if we can't extract condition
                source[if_node.start_byte()..if_node.end_byte()].to_string()
            }
        };

        // A single-sided `idx < MACRO_NAME` (or a bare `idx < 10`) is just as
        // much a proper bounds guard as the `>=0 && <SOMETHING` pattern below
        // — it doesn't need a paired lower-bound check to be safe against an
        // *upper*-bound overrun, which is all ARR30-C's static-buffer check
        // cares about here. Resolve the macro (or literal) and compare
        // against the real buffer size, exactly like the for-loop path:
        // a `touchSlot < MAX_TOUCH_POINTS` guard on a
        // 10-element buffer is safe whether `touchSlot` is a plain local or
        // a struct field — `extract_and_resolve_macro_from_condition` never
        // looks at the left-hand side, so it already handles both shapes.
        if let Some(bound) =
            self.extract_and_resolve_macro_from_condition(&condition_text, macro_constants)
        {
            return bound <= size as i64;
        }

        // Look for patterns like: if (idx < SIZE) or if (idx < 3)
        if condition_text.contains(&format!("< {}", size)) {
            return true;
        }

        // Also check for macro-based bounds (e.g., "< ROWS", "< COLS")
        // Look for common comparison patterns that indicate bounds checking
        if condition_text.contains("< ")
            && (condition_text.contains(">=") || condition_text.contains("&&"))
        {
            // Pattern like: if (idx >= 0 && idx < SOMETHING)
            // This is a proper bounds check even if we don't know the exact value of SOMETHING
            return true;
        }

        false
    }

    /// Extract the index variable name from a for loop
    /// For loops like `for (int i = 0; i < 10; i++)`, extracts "i"
    fn extract_loop_index_variable(&self, for_node: &Node, source: &str) -> Option<String> {
        // Look for the loop initialization to find the index variable
        for child in for_node.child_nodes() {
            // Look for declaration or assignment in loop init
            if child.kind() == "declaration" {
                // Pattern: int i = 0
                for declarator in child.child_nodes() {
                    if declarator.kind() == "init_declarator" {
                        if let Some(identifier) = declarator.child(0) {
                            if identifier.kind() == "identifier" {
                                return Some(
                                    source[identifier.start_byte()..identifier.end_byte()]
                                        .to_string(),
                                );
                            }
                        }
                    }
                }
            } else if child.kind() == "assignment_expression" {
                // Pattern: i = 0
                if let Some(left) = child.child(0) {
                    if left.kind() == "identifier" {
                        return Some(source[left.start_byte()..left.end_byte()].to_string());
                    }
                }
            }
        }
        None
    }

    /// Extract buffer allocation from assignment expression
    /// Handles patterns like:
    /// - array[i] = malloc(size * sizeof(type))
    /// - ptr = realloc(ptr, new_size)
    /// - ptr = malloc(size)
    fn extract_buffer_from_assignment(
        &self,
        node: &Node,
        source: &str,
    ) -> Option<(String, BufferInfo)> {
        // Check if this is an assignment with malloc/calloc/realloc on the right side
        let mut left_node: Option<Node> = None;
        let mut right_node: Option<Node> = None;
        let mut found_assign = false;

        for child in node.child_nodes() {
            if child.kind() == "=" {
                found_assign = true;
            } else if !found_assign {
                left_node = Some(child);
            } else if child.kind() == "call_expression" {
                right_node = Some(child);
                break;
            } else if child.kind() == "cast_expression" {
                // Handle (type *)malloc(...) — unwrap cast to find call_expression
                if let Some(inner_call) = Self::unwrap_cast_to_call(&child) {
                    right_node = Some(inner_call);
                    break;
                }
            }
        }

        if !found_assign {
            return None;
        }

        let left = left_node?;
        let right = right_node?;

        // Check if right side is malloc/calloc/realloc
        let func_name_node = right.child(0)?;
        let func_name = &source[func_name_node.start_byte()..func_name_node.end_byte()];

        if !matches!(
            func_name,
            "malloc" | "calloc" | "realloc" | "alloca" | "ALLOCA"
        ) {
            return None;
        }

        // Handle subscript expressions (e.g., matrix[i])
        if left.kind() == "subscript_expression" {
            // Extract the base array name from subscript
            let base_array = self.get_base_array_from_subscript(&left, source)?;

            // Extract allocation size and byte count from malloc/calloc/realloc
            let (buffer_size, alloc_bytes) =
                self.extract_malloc_size_and_bytes_from_call(&right, source)?;

            // `m[i] = malloc(...)` sizes every `m[i]`; `m[i][j] = malloc(...)`
            // every `m[i][j]`.
            let buffer_name = Self::dimension_key(&base_array, Self::subscript_depth(&left));

            let buffer_info = BufferInfo {
                name: buffer_name.clone(),
                size: buffer_size,
                element_type: "unknown".to_string(),
                allocation_line: node.start_position().row + 1,
                alloc_bytes,
            };

            return Some((buffer_name, buffer_info));
        }

        // Handle simple identifier assignments (e.g., ptr = realloc(ptr, new_size))
        if left.kind() == "identifier" {
            let var_name = &source[left.start_byte()..left.end_byte()];

            // Extract allocation size and byte count from malloc/calloc/realloc
            let (buffer_size, alloc_bytes) =
                self.extract_malloc_size_and_bytes_from_call(&right, source)?;

            let buffer_info = BufferInfo {
                name: var_name.to_string(),
                size: buffer_size,
                element_type: "unknown".to_string(),
                allocation_line: node.start_position().row + 1,
                alloc_bytes,
            };

            return Some((var_name.to_string(), buffer_info));
        }

        None
    }

    /// Unwrap cast_expression to find inner call_expression
    /// Handles: (char *)malloc(...), (int *)calloc(...), etc.
    fn unwrap_cast_to_call<'a>(node: &Node<'a>) -> Option<Node<'a>> {
        node.child_nodes()
            .find(|&child| child.kind() == "call_expression")
    }

    /// Get base array name from subscript expression (e.g., "matrix" from "matrix[i]")
    /// `(*p)[k]` reads `p`'s first row as `p[0][k]` does, so the base of
    /// both is "p".
    fn get_base_array_from_subscript(&self, node: &Node, source: &str) -> Option<String> {
        let mut array_node = node.child(0)?;
        if let Some(pointer) = Self::dereferenced_operand(&array_node) {
            array_node = pointer;
        }
        if array_node.kind() == "identifier" {
            let text = &source[array_node.start_byte()..array_node.end_byte()];
            return Some(text.to_string());
        } else if array_node.kind() == "subscript_expression" {
            // Nested subscript - recursively get the base name
            // For matrix[i][j], this recursively extracts "matrix"
            return self.get_base_array_from_subscript(&array_node, source);
        }
        None
    }

    /// The operand of a parenthesized dereference used as an array, `p` in
    /// `(*p)[k]`: the subscript's first level, as the `0` is in `p[0][k]`.
    fn dereferenced_operand<'a>(node: &Node<'a>) -> Option<Node<'a>> {
        if node.kind() != "parenthesized_expression" {
            return None;
        }
        let inner = node.named_child(0)?;
        if inner.kind() != "pointer_expression"
            || inner.child_by_field_name("operator")?.kind() != "*"
        {
            return None;
        }
        inner.child_by_field_name("argument")
    }

    /// Get index text from subscript expression
    #[allow(dead_code)]
    fn get_subscript_index_text(&self, node: &Node, source: &str) -> Option<String> {
        let index_node = self.get_subscript_index(node)?;
        let text = &source[index_node.start_byte()..index_node.end_byte()];
        Some(text.to_string())
    }

    /// Extract both element-count size and raw byte count from malloc/calloc/realloc call
    fn extract_malloc_size_and_bytes_from_call(
        &self,
        node: &Node,
        source: &str,
    ) -> Option<(BufferSize, Option<usize>)> {
        // Get function name to determine which argument contains the size
        let func_name_node = node.child(0)?;
        let func_name = &source[func_name_node.start_byte()..func_name_node.end_byte()];

        // Find argument_list
        for child in node.child_nodes() {
            if child.kind() == "argument_list" {
                // For realloc, the size is the second argument
                // For malloc/calloc, the size is in the first argument
                let arg_index = if func_name == "realloc" { 1 } else { 0 };

                let mut current_arg = 0;
                for arg in child.child_nodes() {
                    if arg.kind() != "(" && arg.kind() != ")" && arg.kind() != "," {
                        if current_arg == arg_index {
                            let arg_text = &source[arg.start_byte()..arg.end_byte()];
                            let size = buffer_size::calculate_malloc_size(arg_text)?;
                            let alloc_bytes = buffer_size::calculate_alloc_bytes(arg_text);
                            return Some((size, alloc_bytes));
                        }
                        current_arg += 1;
                    }
                }
            }
        }
        None
    }

    /// The buffers key of the array a subscript expression yields: "m[*]"
    /// for `m[0]` and for `(*m)`, "cube[*][*]" for `cube[1][2]`.
    fn get_subscript_buffer_name(&self, node: &Node, source: &str) -> Option<String> {
        let base_name = match Self::dereferenced_operand(node) {
            Some(pointer) if pointer.kind() == "identifier" => {
                get_node_text(&pointer, source).to_string()
            }
            Some(pointer) if pointer.kind() == "subscript_expression" => {
                self.get_base_array_from_subscript(&pointer, source)?
            }
            Some(_) => return None,
            None => self.get_base_array_from_subscript(node, source)?,
        };
        Some(Self::dimension_key(&base_name, Self::subscript_depth(node)))
    }

    /// Check nested subscript expressions (multi-dimensional array access)
    /// For matrix[i][j], checks both:
    /// 1. Is i within bounds of matrix?
    /// 2. Is j within bounds of matrix[i]?
    fn check_nested_subscript(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
        macro_constants: &HashMap<String, i64>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // Get the inner subscript node (matrix[i]). Its own bound is checked
        // when the walk reaches it, as every subscript expression is; checking
        // it here as well reported it once more per enclosing subscript.
        if let Some(inner_node) = node.child(0) {
            if inner_node.kind() == "subscript_expression"
                || Self::dereferenced_operand(&inner_node).is_some()
            {
                // Get the buffer name for the inner subscript result
                // For matrix[0], this should look up "matrix[*]" in buffers;
                // a member's row, `s.a[0]`, is read off its declaration.
                let member_row;
                let inner_buffer = match self
                    .get_subscript_buffer_name(&inner_node, source)
                    .and_then(|key| buffers.get(&key))
                {
                    Some(found) => Some(found),
                    None => {
                        member_row = self.member_dimension(&inner_node, source, macro_constants);
                        member_row.as_ref()
                    }
                };
                if let Some(inner_buffer) = inner_buffer {
                    {
                        // Step 3: Check the outer index against the inner buffer's size
                        if let Some(outer_index) =
                            self.get_subscript_index_value(node, source, macro_constants)
                        {
                            let is_violation = match &inner_buffer.size {
                                BufferSize::Static(size) | BufferSize::DynamicCalculated(size) => {
                                    match &outer_index {
                                        IndexValue::Constant(idx) => {
                                            *idx < 0 || (*idx as usize) >= *size
                                        }
                                        IndexValue::Expression(_, Some(eval_idx)) => {
                                            *eval_idx < 0 || (*eval_idx as usize) >= *size
                                        }
                                        IndexValue::Expression(expr, None) => {
                                            self.check_expression_bounds(expr, *size)
                                        }
                                        // The inner index is judged as a
                                        // one-dimensional one is: proven by
                                        // VRA or by a guard already passed,
                                        // as well as by an enclosing check.
                                        IndexValue::Variable(var) => {
                                            !self.vra_proves_index_in_bounds(
                                                node,
                                                source,
                                                var,
                                                *size,
                                                macro_constants,
                                            ) && !self.is_bounded_by_dominating_guard(
                                                var,
                                                node,
                                                source,
                                                inner_buffer,
                                                *size,
                                                macro_constants,
                                            ) && !self.has_proper_bounds_check(
                                                node,
                                                source,
                                                *size,
                                                macro_constants,
                                            )
                                        }
                                        IndexValue::Unknown => false,
                                    }
                                }
                                _ => false,
                            };

                            if is_violation {
                                // Get the full array name for error message
                                let full_array_name =
                                    &source[inner_node.start_byte()..inner_node.end_byte()];

                                let msg = Self::oob_message(&outer_index);

                                violations.push(self.create_violation(
                                    node,
                                    full_array_name,
                                    inner_buffer,
                                    &msg,
                                ));
                            }
                        }
                    }
                }
            }
        }

        violations
    }

    /// Create a violation record
    fn create_violation(
        &self,
        node: &Node,
        array_name: &str,
        buffer_info: &BufferInfo,
        message: &str,
    ) -> RuleViolation {
        let start_point = node.start_position();

        let size_info = match &buffer_info.size {
            BufferSize::Static(s) => format!("size {}", s),
            BufferSize::DynamicCalculated(s) => format!("allocated size {}", s),
            BufferSize::Dynamic(expr) => format!("dynamic size ({})", expr),
            BufferSize::Symbolic(var) => format!("symbolic size ({})", var),
            BufferSize::Unknown => "unknown size".to_string(),
        };

        RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::High,
            message: format!(
                "{}: Buffer '{}' with {} (allocated at line {})",
                message, array_name, size_info, buffer_info.allocation_line
            ),
            file_path: String::new(),
            line: start_point.row + 1,
            column: start_point.column + 1,
            suggestion: Some(
                "Ensure array access is within allocated bounds. Add explicit bounds checking."
                    .to_string(),
            ),
            ..Default::default()
        }
    }

    /// Check array subscript expressions with buffer size analysis
    fn check_array_subscript(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
        aliases: &HashMap<String, PointerAlias>,
        macro_constants: &HashMap<String, i64>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // `&arr[n]` computes the ADDRESS of the n-th element -- a valid,
        // well-defined pointer value even when n is one past the array's
        // last element (C99 6.5.6p8). It is not a memory access, so none of
        // the read/write bounds checks below apply; this function only ever
        // sees the subscript itself, never a later dereference of the
        // resulting pointer. `pCx->aOffset = &pCx->aType[nField];` (sqlite
        // vdbe.c, a real-world FP -- an earlier fix) is exactly this shape.
        if node
            .parent()
            .is_some_and(|p| is_address_of_expression(&p, source))
        {
            return violations;
        }

        // The operand of `sizeof` or `_Alignof` is not evaluated (C11
        // 6.5.3.4p2), so `sizeof cube[3][0]` reads no element, unless the
        // subscript yields a variable length array, or sizes one in the
        // type `sizeof` is given (`sizeof(int[z[0][5]])`): either size is
        // computed.
        if Self::in_unevaluated_operand(node)
            && !Self::yields_variable_length_array(node, source, buffers)
            && !Self::sizes_sizeof_type(node, source, buffers)
        {
            return violations;
        }

        // A string terminator store, `buf[n] = '\0'` into a character array,
        // is a string-sized write, which STR31-C judges; ARR30-C keeps the
        // reads, and keeps the stores too when STR31-C does not run. STR31-C
        // asks its own instance about the stores.
        let terminator = terminator_store::is_terminator_store_target(node, source);
        let handed_over = !self.terminator_stores_only.get() && self.terminator_owner_runs.get();
        if (terminator && handed_over) || (!terminator && self.terminator_stores_only.get()) {
            return violations;
        }

        // Check if this is a nested subscript expression (e.g., matrix[0][5])
        if let Some(child) = node.child(0) {
            // `(*p)[k]` through a pointer to an array is `p[0][k]`, when
            // the declaration recorded the dimension it indexes.
            let row_of_pointer = Self::dereferenced_operand(&child).is_some()
                && self
                    .get_subscript_buffer_name(&child, source)
                    .is_some_and(|key| buffers.contains_key(&key));
            if child.kind() == "subscript_expression" || row_of_pointer {
                // Delegate to nested subscript handler
                return self.check_nested_subscript(node, source, buffers, macro_constants);
            }
        }

        if let Some(array_name) = self.get_array_name_from_subscript(node, source) {
            if let Some(index) = self.get_subscript_index_value(node, source, macro_constants) {
                // Check for function parameter violations FIRST, even if buffer not tracked
                // This handles cases like: void func(int arr[], int index) { arr[index]; }
                if let Some(violation) =
                    self.check_unvalidated_param_index(node, source, &index, &array_name)
                {
                    violations.push(violation);
                    return violations;
                }

                // Try to resolve alias first. A pointer that is the buffer
                // on some paths only keeps the loop credit it had before a
                // loop bounded its counter only as far as the tool can
                // prove: the array is not the buffer the loop may run over.
                let alias = Self::alias_at(aliases, &array_name, node);
                if alias.is_some_and(|a| a.partial) && self.counted_below_by_a_loop(node, source) {
                    return violations;
                }
                let (actual_buffer_name, element_size_bytes) = if let Some(alias) = alias {
                    (alias.original_buffer.as_str(), alias.element_size_bytes)
                } else {
                    (array_name.as_str(), None)
                };

                // Resolve the name to the declaration in scope at this
                // access, not to whichever same-named declaration the
                // prescan saw last.
                let resolved = node.child(0).and_then(|array_node| {
                    self.buffer_in_scope_at(actual_buffer_name, &array_node, source, buffers)
                });
                if let Some(buffer_info) = resolved.as_ref() {
                    // Calculate effective buffer size for cast pointers
                    let effective_size =
                        Self::effective_buffer_size(buffer_info, element_size_bytes);
                    let index = self.stepped_constant_as_variable(
                        node,
                        source,
                        index,
                        buffer_info,
                        effective_size,
                        macro_constants,
                    );

                    let is_violation = self.is_subscript_violation(
                        node,
                        source,
                        &index,
                        buffer_info,
                        effective_size,
                        macro_constants,
                        &array_name,
                    );

                    if is_violation {
                        let msg = self
                            .plain_char_index_may_be_negative(node, &index, source)
                            .unwrap_or_else(|| Self::oob_message(&index));
                        violations.push(self.create_violation(
                            node,
                            &array_name,
                            buffer_info,
                            &msg,
                        ));
                    }
                }
            }
        }

        violations
    }

    /// A constant out of bounds that is only the last `name = N;` of an index
    /// the function also steps (`i--`, `i -= 1`) is not the value at the
    /// access: `i = 4; while (i > 0) { i--; a[i] = 0; }` indexes 3 at most.
    /// Such an index is judged as the variable it is, by its range at the
    /// access, and when that range is one value out of bounds, it is reported
    /// as that index (`i = 4; i++; a[i]` names 5). An in-bounds constant is
    /// not the value either when the same object is stepped (`i = 3; i++;`
    /// indexes 4, and a search loop's counter is not its initial 0): it is
    /// the one value its range holds at the access, else the variable. Any
    /// constant for a buffer of no known size is left as it was.
    fn stepped_constant_as_variable(
        &self,
        node: &Node,
        source: &str,
        index: IndexValue,
        buffer_info: &BufferInfo,
        effective_size: usize,
        macro_constants: &HashMap<String, i64>,
    ) -> IndexValue {
        let IndexValue::Constant(idx) = index else {
            return index;
        };
        if !matches!(
            buffer_info.size,
            BufferSize::Static(_) | BufferSize::DynamicCalculated(_)
        ) {
            return index;
        }
        let Some(ident) = node
            .child_by_field_name("index")
            .filter(|i| i.kind() == "identifier")
        else {
            return index;
        };
        let name = &source[ident.start_byte()..ident.end_byte()];
        let Some(func) = find_containing_function(node) else {
            return index;
        };
        let in_bounds = idx >= 0 && (idx as usize) < effective_size;
        let stepped = if in_bounds {
            Self::steps_same_object(&func, &ident, name, source)
        } else {
            subtree_steps_identifier(func, source, name)
        };
        if !stepped {
            return index;
        }
        let at_access = self
            .vra_var_ranges_at(node, source, macro_constants)
            .and_then(|ranges| ranges.get(name).copied());
        match at_access {
            Some(r)
                if r.min == r.max
                    && (in_bounds || r.min < 0 || (r.min as usize) >= effective_size) =>
            {
                IndexValue::Constant(r.min as isize)
            }
            _ => IndexValue::Variable(name.to_string()),
        }
    }

    /// If `index` is a bare variable that is an unvalidated function
    /// parameter, build the "unvalidated function parameter index"
    /// violation directly (bypassing buffer-size tracking, since this
    /// applies even when the buffer isn't tracked at all).
    /// Like `ast_utils::is_function_parameter`, but correctly locates the
    /// `function_declarator` even when the function's return type wraps it
    /// in a `pointer_declarator` (e.g. `const char *GetGamepadName(int
    /// gamepad)`). `ast_utils::is_function_parameter` only looks for
    /// `function_declarator` as a *direct* child of the function_definition,
    /// so for a pointer-returning function it silently finds nothing and
    /// reports "not a parameter" — regardless of whether `var_name` really
    /// is one. That made ARR30-C's unvalidated-param-index detection depend
    /// on the *return type* of the enclosing function rather than on the
    /// index expression itself: `CORE.Input.Gamepad.axisCount[gamepad]`
    /// (enclosing function returns `int`) was flagged while the
    /// structurally identical `CORE.Input.Gamepad.name[gamepad]` (enclosing
    /// function returns `char *`) was missed. Reuses
    /// `find_function_declarator`, which already unwraps one level of
    /// `pointer_declarator` for exactly this reason (see its use in
    /// `check_return_pointer_arith_binary_expr`).
    fn is_function_parameter_any_return(
        &self,
        func_node: &Node,
        var_name: &str,
        source: &str,
    ) -> bool {
        let Some(declarator) = self.find_function_declarator(func_node) else {
            return false;
        };
        let Some(param_list) = find_param_list_node(&declarator) else {
            return false;
        };
        let param_text = &source[param_list.start_byte()..param_list.end_byte()];
        param_text
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|w| w == var_name)
    }

    /// The index of the subscript `node`, parentheses dropped, where it is
    /// the identifier `var`.
    fn index_identifier<'t>(node: &Node<'t>, var: &str, source: &str) -> Option<Node<'t>> {
        let index = crate::analyze::name_writes::strip_parens(node.child_by_field_name("index")?);
        (index.kind() == "identifier" && get_node_text(&index, source) == var).then_some(index)
    }

    /// Whether the index occurrence `index` resolves to a parameter of its
    /// function, not to a block-scope declaration that shadows one. An index
    /// that is not a plain identifier is left to the spelling, as before.
    fn names_a_parameter(index: Option<&Node>, source: &str) -> bool {
        index.is_none_or(|i| {
            matches!(
                resolve_identifier_binding(i, get_node_text(i, source), source),
                Some(IdentifierBinding::Parameter(_))
            )
        })
    }

    fn check_unvalidated_param_index(
        &self,
        node: &Node,
        source: &str,
        index: &IndexValue,
        array_name: &str,
    ) -> Option<RuleViolation> {
        let IndexValue::Variable(ref var) = index else {
            return None;
        };
        let func_node = find_containing_function(node)?;
        let index_occ = Self::index_identifier(node, var, source);
        if !self.is_function_parameter_any_return(&func_node, var, source)
            || !Self::names_a_parameter(index_occ.as_ref(), source)
        {
            return None;
        }
        if self.has_function_parameter_bounds_check(&func_node, var, index_occ.as_ref(), source) {
            return None;
        }
        // A `false` from `has_function_parameter_bounds_check` can mean it found
        // an off-by-one guard rather than no guard at all, and the two
        // structural paths below must not talk over that verdict -- the guard
        // they would find is the broken one.
        if !Self::has_off_by_one_bound_check(&func_node, var, index_occ.as_ref(), source) {
            // The guard may be structural rather than one of the spellings
            // `has_function_parameter_bounds_check`'s regexes recognise.
            // pureftpd's `while (len != 0) { len--; ... msg[len] ... }` bounds
            // `len` by the very loop condition it is decremented under -- the
            // ordinary buffer-plus-its-own-length calling convention, read as
            // an unvalidated index because the check is a `while` and not an
            // `if`.
            if has_dominating_comparison(var, node, source, ComparisonKind::Any) {
                return None;
            }
            if self.param_validated_by_callers(&func_node, var, source) {
                return None;
            }
        }
        if Self::index_is_bounded_by_alloc_roundup(&func_node, array_name, var, source) {
            return None;
        }
        let start_point = node.start_position();
        Some(RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::High,
            message: format!(
                "Potentially unsafe array access with unvalidated function parameter index '{}'",
                var
            ),
            file_path: String::new(),
            line: start_point.row + 1,
            column: start_point.column + 1,
            suggestion: Some(
                "Add bounds checking for function parameter before using as array index."
                    .to_string(),
            ),
            ..Default::default()
        })
    }

    /// Does every call site of `var`'s own function already bounds-check the
    /// argument it passes at `var`'s parameter position?
    ///
    /// Answered from two summaries: `caller_validated_params`, built from this
    /// file's own call sites, and `project_validated_params`, lifted from the
    /// prescan's project-wide view so a callee whose only callers live in
    /// another translation unit is reachable at all.
    ///
    /// The pattern this exists for is the deliberate validate-then-act split:
    /// seL4's `decodeVCPUInjectIRQ()`/`invokeVCPUInjectIRQ()` pair, where decode
    /// range-checks every argument and invoke is written to trust it (a
    /// formally verified architectural convention, not a missing check), and
    /// curl's `Curl_bufq_peek_at()`/`chunk_peek_at()`. Read on its own the
    /// callee's index parameter is indistinguishable from an unvalidated one,
    /// which is what made this the bulk of ARR30-C's real-world
    /// unvalidated-parameter-index false positives.
    fn param_validated_by_callers(&self, func_node: &Node, var: &str, source: &str) -> bool {
        let Some(func_name) = extract_function_name(func_node, source) else {
            return false;
        };
        let Some(param_idx) = collect_param_names(func_node, source)
            .iter()
            .position(|p| p == var)
        else {
            return false;
        };
        let validated_in_file =
            self.caller_validated_params
                .borrow()
                .as_ref()
                .is_some_and(|summary| {
                    summary
                        .get(&func_name)
                        .is_some_and(|indices| indices.contains(&param_idx))
                });
        // Either summary suffices. They are not refinements of each other: the
        // project-wide one is absent without a prescan, and when both are
        // present the file-local one can credit a position the project-wide one
        // disqualifies (an unguarded caller in another file). Letting the
        // cross-file view *revoke* a file-local suppression would be a separate
        // decision in the other direction, reinstating findings an earlier fix
        // removed; this task only extends the suppression's reach.
        validated_in_file
            || self
                .project_validated_params
                .borrow()
                .get(&func_name)
                .is_some_and(|indices| indices.contains(&param_idx))
    }

    /// Build the per-file caller-validation summary consumed by
    /// [`Self::param_validated_by_callers`]: function name -> the positional
    /// argument indices that *every* call site in this file guards with a
    /// dominating comparison on the variable it passes.
    ///
    /// Conservative in three deliberate ways. An argument that is not a bare
    /// variable (parenthesis and cast wrappers aside) never counts as
    /// validated; a single unguarded call site disqualifies that position for
    /// the whole function; and a function with no call site in this file gets
    /// no entry at all, so it keeps being checked on its own body as before.
    /// The residual risk is a non-`static` callee whose callers in *other*
    /// translation units validate nothing -- accepted, because the finding
    /// class this suppresses labels every guarded call site wrong today.
    fn build_caller_validated_params(
        &self,
        root: &Node,
        source: &str,
    ) -> HashMap<String, HashSet<usize>> {
        let mut sites: HashMap<String, Vec<Vec<bool>>> = HashMap::new();
        collect_call_arg_guards(root, source, &mut sites);

        let mut summary: HashMap<String, HashSet<usize>> = HashMap::new();
        for (callee, calls) in sites {
            let arity = calls.iter().map(|c| c.len()).max().unwrap_or(0);
            let validated: HashSet<usize> = (0..arity)
                .filter(|idx| calls.iter().all(|c| c.get(*idx).copied().unwrap_or(false)))
                .collect();
            if !validated.is_empty() {
                summary.insert(callee, validated);
            }
        }
        summary
    }

    /// Is `array_name[var]` provably in-bounds because `array_name` was
    /// allocated to a size that's a "round `var` up to a multiple of `D`,
    /// plus padding" expression of `var` itself?
    ///
    /// This is the classic MD5/SHA1-style hash padding idiom:
    /// ```c
    /// int newDataSize = ((((dataSize + K1) / D) + C) * D) - K2;
    /// unsigned char *msg = RL_CALLOC(newDataSize + K_OUTER, 1);
    /// msg[dataSize] = 128;
    /// ```
    /// aurora-lint has no preprocessor and doesn't track `RL_CALLOC`/similar aliases
    /// as allocation calls at all, so `msg` was never a tracked buffer and
    /// this rule fell through to the generic "unvalidated function parameter
    /// index" check, which knows nothing about the allocation. Rather than
    /// widen buffer tracking to arbitrary macro-aliased allocators (a much
    /// bigger, riskier change), this proves the specific inequality that
    /// makes the access safe: for any non-negative integer `var`,
    /// `floor((var + K1) / D) * D` is always strictly greater than
    /// `var + K1 - D`, so the surrounding `+ C`, `* D`, `- K2`, `+ K_OUTER`
    /// terms are safe exactly when `K1 + D*(C-1) + K_OUTER >= K2` — see the
    /// derivation in `match_roundup_formula`'s doc comment. Any allocation
    /// shape that doesn't match this exact algebraic pattern returns `false`
    /// (still flagged), so this can only suppress, never miss, a violation.
    fn index_is_bounded_by_alloc_roundup(
        func_node: &Node,
        array_name: &str,
        var: &str,
        source: &str,
    ) -> bool {
        let Some(size_arg) = Self::find_alloc_size_arg_for_var(func_node, array_name, source)
        else {
            return false;
        };
        let Some((top_ident, k_outer)) = Self::split_ident_plus_const(&size_arg, source) else {
            return false;
        };
        if top_ident == var {
            // Direct subterm case: `calloc(var + k_outer, ...)` -- safe iff
            // the padding is strictly positive.
            return k_outer >= 1;
        }
        let Some(inner_expr) = Self::find_local_init_expr(func_node, &top_ident, source) else {
            return false;
        };
        if let Some((k1, d, c, k2)) = Self::match_roundup_formula(&inner_expr, var, source) {
            if d <= 0 {
                return false;
            }
            return k1 + d * (c - 1) + k_outer >= k2;
        }
        // Fall back to the two-statement mod-based round-up idiom,
        // e.g. SHA-256-style padding, which `match_roundup_formula` can't
        // match since it's a single-expression div-mul pattern.
        k_outer >= 0
            && Self::expr_is_var_plus_nonneg(&inner_expr, var, source)
            && Self::has_mod_roundup_followup(func_node, &top_ident, source)
    }

    /// Does `expr` reduce to `var`, `var + K` (a literal `K >= 0`), or
    /// `var + sizeof(...)` (any `sizeof` is always `>= 1`, so its exact
    /// value doesn't matter for the non-negativity proof this feeds)?
    fn expr_is_var_plus_nonneg(node: &Node, var: &str, source: &str) -> bool {
        let node = Self::strip_parens(node);
        let is_var =
            |n: &Node| n.kind() == "identifier" && &source[n.start_byte()..n.end_byte()] == var;
        if is_var(&node) {
            return true;
        }
        if node.kind() != "binary_expression" {
            return false;
        }
        let Some(op) = node.child_by_field_name("operator") else {
            return false;
        };
        if &source[op.start_byte()..op.end_byte()] != "+" {
            return false;
        }
        let Some(lhs) = node.child_by_field_name("left") else {
            return false;
        };
        let Some(rhs) = node.child_by_field_name("right") else {
            return false;
        };
        let lhs = Self::strip_parens(&lhs);
        let rhs = Self::strip_parens(&rhs);
        let is_nonneg_const = |n: &Node| match n.kind() {
            "sizeof_expression" => true,
            _ => Self::parse_int_literal(n, source).is_some_and(|k| k >= 0),
        };
        (is_var(&lhs) && is_nonneg_const(&rhs)) || (is_var(&rhs) && is_nonneg_const(&lhs))
    }

    /// Find, anywhere in `func_node`, a `tmp += (D - (tmp % D))` or
    /// `tmp = tmp + (D - (tmp % D))` statement for `tmp` -- the mod-based
    /// round-up-to-a-multiple-of-`D` idiom. `D - (tmp % D)` is always in
    /// `[1, D]` (when `tmp % D == 0`, the full `D` is added, never `0`), so
    /// matching this shape proves the statement always strictly increases
    /// `tmp`, regardless of `D`'s concrete value.
    fn has_mod_roundup_followup(func_node: &Node, tmp: &str, source: &str) -> bool {
        let mut found = false;
        Self::walk_for_mod_roundup_followup(func_node, tmp, source, &mut found);
        found
    }

    fn walk_for_mod_roundup_followup(node: &Node, tmp: &str, source: &str, found: &mut bool) {
        if *found {
            return;
        }
        if node.kind() == "assignment_expression" {
            if let (Some(left), Some(op), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("operator"),
                node.child_by_field_name("right"),
            ) {
                let op_text = &source[op.start_byte()..op.end_byte()];
                let left_is_tmp = left.kind() == "identifier"
                    && &source[left.start_byte()..left.end_byte()] == tmp;
                if left_is_tmp {
                    let addend = match op_text {
                        "+=" => Some(right),
                        "=" => Self::extract_self_addend(&right, tmp, source),
                        _ => None,
                    };
                    if let Some(addend) = addend {
                        if Self::is_mod_roundup_addend(&addend, tmp, source) {
                            *found = true;
                            return;
                        }
                    }
                }
            }
        }
        for child in node.child_nodes() {
            Self::walk_for_mod_roundup_followup(&child, tmp, source, found);
            if *found {
                return;
            }
        }
    }

    /// Match `tmp + X` or `X + tmp` -> `X` (the non-`tmp` addend), for the
    /// `tmp = tmp + X` self-reassignment form.
    fn extract_self_addend<'a>(node: &Node<'a>, tmp: &str, source: &str) -> Option<Node<'a>> {
        let node = Self::strip_parens(node);
        if node.kind() != "binary_expression" {
            return None;
        }
        let op = node.child_by_field_name("operator")?;
        if &source[op.start_byte()..op.end_byte()] != "+" {
            return None;
        }
        let lhs = Self::strip_parens(&node.child_by_field_name("left")?);
        let rhs = Self::strip_parens(&node.child_by_field_name("right")?);
        let is_tmp =
            |n: &Node| n.kind() == "identifier" && &source[n.start_byte()..n.end_byte()] == tmp;
        if is_tmp(&lhs) {
            return Some(rhs);
        }
        if is_tmp(&rhs) {
            return Some(lhs);
        }
        None
    }

    /// Does `addend` match `D - (tmp % D)` for some positive integer literal
    /// `D`?
    fn is_mod_roundup_addend(addend: &Node, tmp: &str, source: &str) -> bool {
        let addend = Self::strip_parens(addend);
        if addend.kind() != "binary_expression" {
            return false;
        }
        let Some(op) = addend.child_by_field_name("operator") else {
            return false;
        };
        if &source[op.start_byte()..op.end_byte()] != "-" {
            return false;
        }
        let Some(lhs) = addend.child_by_field_name("left") else {
            return false;
        };
        let Some(rhs) = addend.child_by_field_name("right") else {
            return false;
        };
        let Some(d) = Self::parse_int_literal(&Self::strip_parens(&lhs), source) else {
            return false;
        };
        if d <= 0 {
            return false;
        }
        let rhs = Self::strip_parens(&rhs);
        if rhs.kind() != "binary_expression" {
            return false;
        }
        let Some(mod_op) = rhs.child_by_field_name("operator") else {
            return false;
        };
        if &source[mod_op.start_byte()..mod_op.end_byte()] != "%" {
            return false;
        }
        let Some(mod_lhs) = rhs.child_by_field_name("left") else {
            return false;
        };
        let Some(mod_rhs) = rhs.child_by_field_name("right") else {
            return false;
        };
        let mod_lhs = Self::strip_parens(&mod_lhs);
        if mod_lhs.kind() != "identifier"
            || &source[mod_lhs.start_byte()..mod_lhs.end_byte()] != tmp
        {
            return false;
        }
        Self::parse_int_literal(&Self::strip_parens(&mod_rhs), source) == Some(d)
    }

    /// Find the size argument of the allocation call that initializes
    /// `array_name` somewhere in `func_node` (init_declarator or plain
    /// assignment, optionally through a pointer cast). Matches any call
    /// whose function name contains "alloc"/"ALLOC" -- this is intentionally
    /// broad (covers `malloc`/`calloc`/`realloc`/`alloca` and macro aliases
    /// like `RL_MALLOC`/`RL_CALLOC` that aurora-lint has no preprocessor to resolve)
    /// since an accidental match on an unrelated function only feeds into
    /// `match_roundup_formula`'s exact algebraic pattern match, which will
    /// simply fail to match and change nothing.
    fn find_alloc_size_arg_for_var<'a>(
        func_node: &Node<'a>,
        array_name: &str,
        source: &str,
    ) -> Option<Node<'a>> {
        let mut result = None;
        Self::walk_for_alloc_size_arg(func_node, array_name, source, &mut result);
        result
    }

    fn walk_for_alloc_size_arg<'a>(
        node: &Node<'a>,
        array_name: &str,
        source: &str,
        result: &mut Option<Node<'a>>,
    ) {
        if result.is_some() {
            return;
        }
        let lhs_name = match node.kind() {
            "init_declarator" => node
                .child_by_field_name("declarator")
                .map(|d| get_identifier_from_declarator(&d, source)),
            "assignment_expression" => node
                .child_by_field_name("left")
                .filter(|l| l.kind() == "identifier")
                .map(|l| source[l.start_byte()..l.end_byte()].to_string()),
            _ => None,
        };
        if lhs_name.as_deref() == Some(array_name) {
            if let Some(value) = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("right"))
            {
                let call = if value.kind() == "call_expression" {
                    Some(value)
                } else if value.kind() == "cast_expression" {
                    Self::unwrap_cast_to_call(&value)
                } else {
                    None
                };
                if let Some(call) = call {
                    if let Some(size_arg) = Self::alloc_call_size_arg(&call, source) {
                        *result = Some(size_arg);
                        return;
                    }
                }
            }
        }
        for child in node.child_nodes() {
            Self::walk_for_alloc_size_arg(&child, array_name, source, result);
            if result.is_some() {
                return;
            }
        }
    }

    /// Pick out the argument of an alloc-like call that represents the total
    /// byte count, given its arity/name: `malloc(size)`/`alloca(size)` ->
    /// the sole argument; `realloc(ptr, size)` -> the 2nd argument;
    /// `calloc(count, elem_size)` -> the count, but only when `elem_size` is
    /// the literal `1` (otherwise the byte count isn't `count` alone, and
    /// this is out of scope).
    fn alloc_call_size_arg<'a>(call: &Node<'a>, source: &str) -> Option<Node<'a>> {
        let func_name_node = call.child(0)?;
        if func_name_node.kind() != "identifier" {
            return None;
        }
        let func_name = &source[func_name_node.start_byte()..func_name_node.end_byte()];
        if !func_name.to_ascii_uppercase().contains("ALLOC") {
            return None;
        }
        let arg_list = call.child_by_field_name("arguments")?;
        let args: Vec<Node> = arg_list
            .child_nodes()
            .filter(|c| !matches!(c.kind(), "(" | ")" | ","))
            .collect();
        match args.len() {
            1 => Some(args[0]),
            2 if func_name.to_ascii_uppercase().contains("REALLOC") => Some(args[1]),
            2 => {
                let elem_text = source[args[1].start_byte()..args[1].end_byte()].trim();
                // `sizeof(char)`/`sizeof(unsigned char)`/`sizeof(signed char)`
                // are also always 1, same as a literal `1`.
                let is_size_one = elem_text == "1"
                    || matches!(
                        elem_text
                            .strip_prefix("sizeof(")
                            .and_then(|s| s.strip_suffix(')'))
                            .map(str::trim),
                        Some("char") | Some("unsigned char") | Some("signed char")
                    );
                is_size_one.then_some(args[0])
            }
            _ => None,
        }
    }

    /// Find `name`'s own initializer expression from a local declaration
    /// inside `func_node` (one level of variable indirection).
    fn find_local_init_expr<'a>(
        func_node: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Option<Node<'a>> {
        let mut result = None;
        Self::walk_for_local_init_expr(func_node, name, source, &mut result);
        result
    }

    fn walk_for_local_init_expr<'a>(
        node: &Node<'a>,
        name: &str,
        source: &str,
        result: &mut Option<Node<'a>>,
    ) {
        if result.is_some() {
            return;
        }
        if node.kind() == "init_declarator" {
            if let Some(declarator) = node.child_by_field_name("declarator") {
                if get_identifier_from_declarator(&declarator, source) == name {
                    *result = node.child_by_field_name("value");
                    if result.is_some() {
                        return;
                    }
                }
            }
        }
        for child in node.child_nodes() {
            Self::walk_for_local_init_expr(&child, name, source, result);
            if result.is_some() {
                return;
            }
        }
    }

    /// Strip redundant `parenthesized_expression` wrappers.
    fn strip_parens<'a>(node: &Node<'a>) -> Node<'a> {
        let mut n = *node;
        while n.kind() == "parenthesized_expression" {
            let Some(inner) = n.child_nodes().find(|c| !matches!(c.kind(), "(" | ")")) else {
                break;
            };
            n = inner;
        }
        n
    }

    /// Match `IDENT`, `IDENT + K`, `K + IDENT`, or `IDENT - K` -> `(IDENT, K)`
    /// (with `K = 0` for the bare-identifier case).
    fn split_ident_plus_const(node: &Node, source: &str) -> Option<(String, i64)> {
        let node = Self::strip_parens(node);
        if node.kind() == "identifier" {
            return Some((source[node.start_byte()..node.end_byte()].to_string(), 0));
        }
        if node.kind() != "binary_expression" {
            return None;
        }
        let op = node.child_by_field_name("operator")?;
        let op_text = &source[op.start_byte()..op.end_byte()];
        if op_text != "+" && op_text != "-" {
            return None;
        }
        let lhs = Self::strip_parens(&node.child_by_field_name("left")?);
        let rhs = Self::strip_parens(&node.child_by_field_name("right")?);
        if lhs.kind() == "identifier" {
            let k = Self::parse_int_literal(&rhs, source)?;
            let k = if op_text == "-" { -k } else { k };
            return Some((source[lhs.start_byte()..lhs.end_byte()].to_string(), k));
        }
        if op_text == "+" && rhs.kind() == "identifier" {
            let k = Self::parse_int_literal(&lhs, source)?;
            return Some((source[rhs.start_byte()..rhs.end_byte()].to_string(), k));
        }
        None
    }

    fn parse_int_literal(node: &Node, source: &str) -> Option<i64> {
        if node.kind() != "number_literal" {
            return None;
        }
        source[node.start_byte()..node.end_byte()]
            .trim()
            .parse::<i64>()
            .ok()
    }

    /// Match a `binary_expression` with operator `op` where one side is an
    /// integer literal, returning `(other_side, literal_value)`. For `+`/`*`
    /// (commutative) either side may hold the literal; for `-`/`/`
    /// (`rhs_only`), only the right-hand side may, since `X - K` and `K - X`
    /// (likewise `X / K` vs `K / X`) are not interchangeable.
    fn match_binary_with_const<'a>(
        node: &Node<'a>,
        op: &str,
        rhs_only: bool,
        source: &str,
    ) -> Option<(Node<'a>, i64)> {
        if node.kind() != "binary_expression" {
            return None;
        }
        let op_node = node.child_by_field_name("operator")?;
        if &source[op_node.start_byte()..op_node.end_byte()] != op {
            return None;
        }
        let lhs = Self::strip_parens(&node.child_by_field_name("left")?);
        let rhs = Self::strip_parens(&node.child_by_field_name("right")?);
        if let Some(k) = Self::parse_int_literal(&rhs, source) {
            return Some((lhs, k));
        }
        if !rhs_only {
            if let Some(k) = Self::parse_int_literal(&lhs, source) {
                return Some((rhs, k));
            }
        }
        None
    }

    /// Match the round-up-to-a-multiple allocation-size idiom against `var`:
    /// `( ( (var [+ K1]) / D ) [+ C] ) * D  [- K2]` -> `(K1, D, C, K2)`
    /// (`K1`/`C`/`K2` default to 0 when the corresponding term is absent).
    ///
    /// Soundness argument: floor division means `(var + K1) / D * D` is
    /// always in `(var + K1 - D, var + K1]`, so
    /// `((var + K1) / D + C) * D` is always in
    /// `(var + K1 - D + C*D, var + K1 + C*D]`. Subtracting `K2` and adding
    /// the caller's own `K_OUTER` (from `split_ident_plus_const` on the
    /// allocation's top-level size argument) shifts that lower bound to
    /// `var + K1 - D + C*D - K2 + K_OUTER` (exclusive), which strictly
    /// exceeds `var` exactly when `K1 + D*(C-1) + K_OUTER >= K2` -- the
    /// condition checked by the caller.
    fn match_roundup_formula(node: &Node, var: &str, source: &str) -> Option<(i64, i64, i64, i64)> {
        let node = Self::strip_parens(node);
        let (mul_part, k2) = match Self::match_binary_with_const(&node, "-", true, source) {
            Some((lhs, k)) => (lhs, k),
            None => (node, 0),
        };
        let mul_part = Self::strip_parens(&mul_part);
        let (mid, d) = Self::match_binary_with_const(&mul_part, "*", false, source)?;
        let mid = Self::strip_parens(&mid);
        let (div_part, c) = match Self::match_binary_with_const(&mid, "+", false, source) {
            Some((other, k)) => (other, k),
            None => (mid, 0),
        };
        let div_part = Self::strip_parens(&div_part);
        let (numer, d2) = Self::match_binary_with_const(&div_part, "/", true, source)?;
        if d2 != d {
            return None;
        }
        let (ident, k1) = Self::split_ident_plus_const(&numer, source)?;
        if ident != var {
            return None;
        }
        Some((k1, d, c, k2))
    }

    /// Convert a tracked buffer's byte/element size into the effective
    /// element count for bounds checks, accounting for cast-pointer aliases
    /// (whose size is tracked in bytes of a different element type).
    fn effective_buffer_size(buffer_info: &BufferInfo, element_size_bytes: Option<usize>) -> usize {
        match &buffer_info.size {
            BufferSize::Static(size) | BufferSize::DynamicCalculated(size) => {
                match element_size_bytes {
                    Some(elem_bytes) => size / elem_bytes,
                    None => *size,
                }
            }
            _ => 0, // Handled separately per BufferSize variant below
        }
    }

    /// Dispatch bounds-violation detection by the buffer's size-tracking kind.
    fn is_subscript_violation(
        &self,
        node: &Node,
        source: &str,
        index: &IndexValue,
        buffer_info: &BufferInfo,
        effective_size: usize,
        macro_constants: &HashMap<String, i64>,
        buffer_name: &str,
    ) -> bool {
        match &buffer_info.size {
            BufferSize::Static(_) | BufferSize::DynamicCalculated(_) => self
                .is_fixed_size_violation(
                    node,
                    source,
                    index,
                    buffer_info,
                    effective_size,
                    macro_constants,
                    buffer_name,
                ),
            BufferSize::Symbolic(size_var) => self.is_symbolic_size_violation(index, size_var),
            BufferSize::Dynamic(size) => match index {
                IndexValue::Variable(var)
                    if self.dynamic_size_bounds_index(
                        node,
                        source,
                        var,
                        size,
                        buffer_info,
                        macro_constants,
                    ) =>
                {
                    false
                }
                IndexValue::Variable(_) | IndexValue::Expression(_, None) => {
                    !self.has_dynamic_bounds_check(node, source)
                }
                _ => false,
            },
            BufferSize::Unknown => false,
        }
    }

    /// Whether a guard that dominates the access bounds `var` by a byte
    /// buffer's allocated size, when that size is a constant the macros
    /// spell (`malloc(SC_MAX_ARG_LENGTH + 1)` against `arg_len <
    /// SC_MAX_ARG_LENGTH`). The bytes count elements only where an element
    /// is one byte, read off the pointer's declaration at the access
    /// (ADR-0006). A size with a variable in it is left alone: the variable
    /// may change between the allocation and the guard.
    fn dynamic_size_bounds_index(
        &self,
        node: &Node,
        source: &str,
        var: &str,
        size: &str,
        buffer_info: &BufferInfo,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        if Self::access_element_bytes(node, &buffer_info.name, source) != Some(1)
            || self.pointer_moved_since_allocation(node, buffer_info, source)
        {
            return false;
        }
        let Some(bytes) = Self::constant_sum(size, macro_constants).filter(|&b| b > 0) else {
            return false;
        };
        self.is_bounded_by_dominating_guard(
            var,
            node,
            source,
            buffer_info,
            bytes as usize,
            macro_constants,
        )
    }

    /// Whether the index of the subscript `access` names an automatic local
    /// of `func`: no parameter, `static`, `extern` or file-scope object.
    fn automatic_local(func: &Node, access: &Node, var: &str, source: &str) -> bool {
        Self::index_occurrence(access, var, source)
            .is_some_and(|index| Self::names_automatic_local(func, &index, var, source))
    }

    /// Whether the occurrence `ident` of `name` in `func` resolves to an
    /// automatic local of `func`.
    fn names_automatic_local(func: &Node, ident: &Node, name: &str, source: &str) -> bool {
        let Some(body) = func.child_by_field_name("body") else {
            return false;
        };
        resolve_identifier_declarator(ident, name, source).is_some_and(|(decl, used)| {
            matches!(
                Self::entry_value(&body, &decl, &used, source),
                EntryValue::Unset
            )
        })
    }

    /// Whether `&name` appears anywhere in `func`, through parentheses: a
    /// write through the pointer is one no list of writes to the name holds.
    fn address_taken_by_name(func: &Node, name: &str, source: &str) -> bool {
        query::find_descendants_of_kind(*func, "pointer_expression")
            .iter()
            .filter(|e| {
                e.child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&")
            })
            .filter_map(|e| e.child_by_field_name("argument"))
            .any(|a| {
                let a = guard_dominance::strip_arg_wrappers(&a);
                a.kind() == "identifier" && get_node_text(&a, source) == name
            })
    }

    /// Whether the write to `var` at byte `at` of `func` stores a value in
    /// `0..size`: a plain store or initializer of a constant in range, or of
    /// a bitwise and with a constant mask below `size`, which no operand
    /// can carry past it.
    fn write_stores_below(
        func: &Node,
        at: usize,
        var: &str,
        size: usize,
        macro_constants: &HashMap<String, i64>,
        source: &str,
    ) -> bool {
        let Some(target) = func.descendant_for_byte_range(at, at + var.len()) else {
            return false;
        };
        let value = target.parent().and_then(|p| match p.kind() {
            "init_declarator" => p.child_by_field_name("value"),
            "assignment_expression"
                if p.child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "=") =>
            {
                p.child_by_field_name("right")
            }
            _ => None,
        });
        let Some(value) = value.map(strip_parens_and_casts) else {
            return false;
        };
        let below = |n: &Node| {
            const_eval::try_evaluate_expr(n, source, macro_constants)
                .is_some_and(|v| v >= 0 && (v as u64) < size as u64)
        };
        if below(&value) {
            return true;
        }
        value.kind() == "binary_expression"
            && value
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "&")
            && [
                value.child_by_field_name("left"),
                value.child_by_field_name("right"),
            ]
            .into_iter()
            .flatten()
            .any(|operand| below(&strip_parens_and_casts(operand)))
    }

    /// Whether the write to `var` at byte `at` of `func` copies the counter
    /// of a `for` loop it runs in, `k = i;`, where the loop's condition
    /// bounds the counter by a count the buffer the access `node` subscripts
    /// holds at least as many elements as:
    ///
    /// ```c
    /// for (i = 0; i < n; i++)
    ///     if (a[i] < a[k]) k = i;
    /// a[k] = 0;
    /// ```
    ///
    /// The counter is proved by `loop_counter::counting_loop` (nothing but
    /// the loop's header writes it, from a constant of zero or more), and is
    /// copied as it is: a cast on the copy may truncate it. The count is a
    /// constant the counter's type reaches and the buffer, a fixed array
    /// wherever it is read, holds; or an object that stays put
    /// ([`Self::count_stays_put`]), of the counter's signedness and no wider,
    /// that the buffer is sized by ([`Self::buffer_holds_count`]).
    #[allow(clippy::too_many_arguments)]
    fn write_copies_bounded_counter(
        &self,
        func: &Node,
        node: &Node,
        at: usize,
        var: &str,
        buffer_info: &BufferInfo,
        effective_size: usize,
        macro_constants: &HashMap<String, i64>,
        source: &str,
    ) -> bool {
        let Some(write) = func
            .descendant_for_byte_range(at, at + var.len())
            .and_then(|target| target.parent())
        else {
            return false;
        };
        let value = match write.kind() {
            "init_declarator" => write.child_by_field_name("value"),
            "assignment_expression"
                if write
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "=") =>
            {
                write.child_by_field_name("right")
            }
            _ => None,
        };
        let Some(copied) = value
            .map(crate::analyze::name_writes::strip_parens)
            .filter(|v| v.kind() == "identifier")
        else {
            return false;
        };
        self.counter_within_buffer(
            func,
            node,
            &copied,
            &write,
            buffer_info,
            effective_size,
            macro_constants,
            source,
        )
    }

    /// Whether `counter`, an occurrence of a local, is the counter of a `for`
    /// loop whose body holds `anchor`, proved by
    /// `loop_counter::counting_loop`, and that loop's condition bounds it by
    /// a count the buffer the access `node` subscripts holds at least as
    /// many elements as: a constant the counter's type reaches and the
    /// buffer, a fixed array wherever it is read, holds; or an object that
    /// stays put ([`Self::count_stays_put`]), of the counter's signedness
    /// and no wider, that the buffer is sized by
    /// ([`Self::buffer_holds_count`]). See
    /// [`Self::write_copies_bounded_counter`].
    #[allow(clippy::too_many_arguments)]
    fn counter_within_buffer(
        &self,
        func: &Node,
        node: &Node,
        counter_node: &Node,
        anchor: &Node,
        buffer_info: &BufferInfo,
        effective_size: usize,
        macro_constants: &HashMap<String, i64>,
        source: &str,
    ) -> bool {
        use crate::utility::cert_c::loop_counter;
        let copied = *counter_node;
        let counter = get_node_text(&copied, source);
        let Some(counter_decl) = loop_counter::local_declaration_id(&copied, counter, source)
        else {
            return false;
        };
        let loops: Vec<Node> = std::iter::successors(anchor.parent(), |n| n.parent())
            .take_while(|n| n.kind() != "function_definition")
            .filter(|n| {
                n.kind() == "for_statement"
                    && n.child_by_field_name("body")
                        .is_some_and(|b| spans(&b, anchor))
            })
            .collect();
        if loops.is_empty() {
            return false;
        }
        let mut root = *node;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        let tables = self.project_names.borrow();
        let scope = NameScope::with_file_names(self.file_names_of(&root, source), tables.as_ref());
        let bound_int = |n: &Node| const_eval::try_evaluate_expr(n, source, macro_constants);
        let elem_bytes = Self::access_element_bytes(node, &buffer_info.name, source);
        for loop_node in loops {
            let Some(proof) = self.counting_loop_kept(
                &loop_node,
                counter,
                func,
                &scope,
                source,
                macro_constants,
                &bound_int,
            ) else {
                continue;
            };
            if proof.decl.id() != counter_decl || proof.low < 0 {
                return false;
            }
            if let Some(limit) = self.guard_bound_value(
                &proof.limit,
                source,
                &buffer_info.name,
                effective_size,
                elem_bytes,
                macro_constants,
            ) {
                let high = if proof.inclusive { limit } else { limit - 1 };
                let held = crate::analyze::value_range::declaration_guaranteed_range(
                    &proof.decl,
                    source,
                    macro_constants,
                )
                .is_some_and(|range| {
                    proof.low >= range.min
                        && high
                            .checked_add(proof.step)
                            .is_some_and(|top| top <= range.max)
                });
                return held
                    && high < effective_size as i64
                    && self.buffer_is_the_array(func, node, buffer_info, source);
            }
            return !proof.inclusive
                && Self::count_stays_put(func, &proof.limit, &scope, source)
                && self.counter_reaches_count(&copied, &proof.limit, source)
                && self.buffer_holds_count(
                    func,
                    node,
                    &proof.limit,
                    buffer_info,
                    effective_size,
                    elem_bytes,
                    macro_constants,
                    source,
                );
        }
        false
    }

    /// Whether the counter `counter` reaches the count `count` without
    /// wrapping and compares with it as it is: both are integers of one
    /// signedness and the counter's type is no narrower. An unsigned counter
    /// against a signed count meets `-1` as `UINT_MAX`.
    fn counter_reaches_count(&self, counter: &Node, count: &Node, source: &str) -> bool {
        use crate::utility::cert_c::expr_type;
        let types = self.visible_types.borrow();
        let model = self.data_model.get();
        let env = expr_type::TypeEnv::visible(&types, model);
        let (Some(counter_type), Some(count_type)) = (
            expr_type::declared_type(counter, source, &env),
            expr_type::expr_type(count, source, &env),
        ) else {
            return false;
        };
        let (Some(counter_unsigned), Some(count_unsigned)) =
            (counter_type.is_unsigned(), count_type.is_unsigned())
        else {
            return false;
        };
        counter_unsigned == count_unsigned
            && Self::integer_width(&counter_type, model)
                .zip(Self::integer_width(&count_type, model))
                .is_some_and(|(c, n)| !c.may_be_narrower_than(n))
    }

    /// Whether the count `count` holds one value through the function: it
    /// is a parameter or a non-`static` automatic local, or a member reached
    /// from one (`p->n`, `*pn`), that nothing in the function writes, takes
    /// the address of, or copies into another name, and no macro names
    /// (`scope`'s [`Scan::Writes`] over the function). Reached through a
    /// pointer, any call could write it through an alias, so the function
    /// may call nothing but an allocator, and the pointer may reach no other
    /// name by any route ([`Self::pointer_root_escapes`]).
    fn count_stays_put(func: &Node, count: &Node, scope: &NameScope, source: &str) -> bool {
        use crate::utility::cert_c::result_checks::same_lvalue;
        let count = guard_dominance::strip_arg_wrappers(count);
        let mut root = count;
        let mut through_pointer = false;
        loop {
            let base = match root.kind() {
                "field_expression" => {
                    through_pointer |= root
                        .child_by_field_name("operator")
                        .is_some_and(|o| o.kind() == "->");
                    root.child_by_field_name("argument")
                }
                "pointer_expression" => {
                    through_pointer = true;
                    root.child_by_field_name("argument")
                }
                "subscript_expression" => {
                    through_pointer = true;
                    root.child_by_field_name("argument")
                }
                _ => break,
            };
            match base {
                Some(b) => root = guard_dominance::strip_arg_wrappers(&b),
                None => return false,
            }
        }
        if root.kind() != "identifier" {
            return false;
        }
        let name = get_node_text(&root, source);
        let held_here = match resolve_identifier_binding(&root, name, source) {
            Some(IdentifierBinding::Parameter(_)) => true,
            Some(IdentifierBinding::Local(decl)) => {
                !declaration_has_storage_class(&decl, "static", source)
                    && !declaration_has_storage_class(&decl, "extern", source)
            }
            _ => false,
        };
        let is_root = |n: &Node| n.kind() == "identifier" && same_lvalue(n, &root, source);
        if !held_here
            || Self::object_written_in(func, &count, source)
            || Self::object_written_in(func, &root, source)
            || func.child_by_field_name("body").is_none_or(|body| {
                scope.may_write(
                    &body,
                    source,
                    name,
                    &is_root,
                    Scan::Writes {
                        entered_from_outside: false,
                    },
                )
            })
        {
            return false;
        }
        let copied = query::find_descendants(*func, |n| {
            let value = match n.kind() {
                "init_declarator" => n.child_by_field_name("value"),
                "assignment_expression" => n.child_by_field_name("right"),
                _ => None,
            };
            value.is_some_and(|v| same_lvalue(&strip_parens_and_casts(v), &root, source))
        });
        if !copied.is_empty() || (through_pointer && Self::pointer_root_escapes(func, &is_root)) {
            return false;
        }
        !through_pointer
            || query::find_descendants_of_kind(*func, "call_expression")
                .iter()
                .all(|call| {
                    call.child_by_field_name("function")
                        .filter(|f| f.kind() == "identifier")
                        .is_some_and(|f| call_roles::is_allocator_call(get_node_text(&f, source)))
                })
    }

    /// Whether the pointer an occurrence of which `is_root` recognizes
    /// reaches another name by a route a plain copy does not cover: an
    /// address derived from it (`p + 0`, `&p[0]`, `&p->n`, `&*p`, through
    /// parentheses and casts) that is stored, combined, or handed on.
    /// Reading through it (`p->n`, `*p` as a value) is the only use left.
    fn pointer_root_escapes(func: &Node, is_root: &dyn Fn(&Node) -> bool) -> bool {
        fn climb(mut e: Node<'_>) -> Node<'_> {
            while let Some(p) = e.parent() {
                if matches!(p.kind(), "parenthesized_expression" | "cast_expression") {
                    e = p;
                } else {
                    break;
                }
            }
            e
        }
        !query::find_descendants(*func, |occ| {
            if !is_root(&occ) {
                return false;
            }
            // The pointer itself, then each object read through it.
            let mut e = climb(occ);
            loop {
                let Some(p) = e.parent() else { return false };
                let is_base = p
                    .child_by_field_name("argument")
                    .is_some_and(|a| a.id() == e.id());
                let pointer = e.id() == climb(occ).id();
                match p.kind() {
                    "binary_expression"
                        if pointer
                            && p.child_by_field_name("operator")
                                .is_some_and(|o| matches!(o.kind(), "+" | "-")) =>
                    {
                        return true;
                    }
                    "conditional_expression"
                        if pointer
                            && p.child_by_field_name("condition")
                                .is_none_or(|c| c.id() != e.id()) =>
                    {
                        return true;
                    }
                    "comma_expression" if pointer => return true,
                    "field_expression" | "subscript_expression" if is_base => e = climb(p),
                    "pointer_expression" if is_base => {
                        if p.child(0).is_some_and(|op| op.kind() == "&") {
                            return true;
                        }
                        e = climb(p);
                    }
                    _ => return false,
                }
            }
        })
        .is_empty()
    }

    /// Whether the access `node` reads the fixed array `buffer_info` names
    /// wherever it runs: it subscripts that array, or a pointer every write
    /// of which that may reach the access stores the array.
    fn buffer_is_the_array(
        &self,
        func: &Node,
        node: &Node,
        buffer_info: &BufferInfo,
        source: &str,
    ) -> bool {
        let Some(array) = node.child(0).filter(|a| a.kind() == "identifier") else {
            return false;
        };
        if Self::names_the_array(&array, buffer_info, source) {
            return true;
        }
        let name = get_node_text(&array, source);
        self.reaching_writes(func, &array, name, source)
            .is_some_and(|reached| {
                !reached.writes.is_empty()
                    && reached.writes.iter().all(|&at| {
                        Self::pointer_store(func, at, name)
                            .is_some_and(|(_, v)| Self::names_the_array(&v, buffer_info, source))
                    })
            })
    }

    /// Whether `value` is an occurrence of the fixed array `buffer_info`
    /// names, resolved by its declaration: one on the line the buffer was
    /// declared on.
    fn names_the_array(value: &Node, buffer_info: &BufferInfo, source: &str) -> bool {
        value.kind() == "identifier"
            && get_node_text(value, source) == buffer_info.name
            && matches!(buffer_info.size, BufferSize::Static(_))
            && resolve_identifier_declarator(value, &buffer_info.name, source).is_some_and(
                |(decl, _)| decl.start_position().row + 1 == buffer_info.allocation_line,
            )
    }

    /// The write that stores to the pointer `name` at byte `at` of `func`,
    /// and the value it stores, parentheses and casts dropped: an
    /// initializer (`T *a = v`, under its pointer declarator) or a plain
    /// assignment.
    fn pointer_store<'t>(func: &Node<'t>, at: usize, name: &str) -> Option<(Node<'t>, Node<'t>)> {
        let mut write = func
            .descendant_for_byte_range(at, at + name.len())
            .and_then(|t| t.parent())?;
        while write.kind() == "pointer_declarator" {
            write = write.parent()?;
        }
        let value = match write.kind() {
            "init_declarator" => write.child_by_field_name("value"),
            "assignment_expression"
                if write
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "=") =>
            {
                write.child_by_field_name("right")
            }
            _ => None,
        }?;
        Some((write, strip_parens_and_casts(value)))
    }

    /// Whether `n` writes the object `object` denotes, or the variable at
    /// its root (`p` of `p->n`): an assignment to it, `++`/`--` on it, or
    /// its address taken.
    fn writes_object(n: &Node, object: &Node, source: &str) -> bool {
        use crate::utility::cert_c::result_checks::same_lvalue;
        let mut root = guard_dominance::strip_arg_wrappers(object);
        while matches!(
            root.kind(),
            "field_expression" | "subscript_expression" | "pointer_expression"
        ) {
            match root.child_by_field_name("argument") {
                Some(base) => root = guard_dominance::strip_arg_wrappers(&base),
                None => break,
            }
        }
        let hits = |target: Option<Node>| {
            target.is_some_and(|t| {
                same_lvalue(&t, object, source)
                    || (root.id() != object.id() && same_lvalue(&t, &root, source))
            })
        };
        match n.kind() {
            "assignment_expression" => hits(n.child_by_field_name("left")),
            "update_expression" => hits(n.child_by_field_name("argument")),
            "pointer_expression" => {
                n.child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&")
                    && hits(n.child_by_field_name("argument"))
            }
            _ => false,
        }
    }

    /// Whether anything in `func` writes `object` ([`Self::writes_object`]).
    fn object_written_in(func: &Node, object: &Node, source: &str) -> bool {
        !query::find_descendants(*func, |n| Self::writes_object(&n, object, source)).is_empty()
    }

    /// Whether the buffer the access `node` subscripts holds at least `count`
    /// elements wherever it is read: every write of the pointer that may
    /// reach the access stores an allocation of `count` elements of the
    /// pointer's own type ([`Self::allocates_count`]), or the fixed array
    /// `buffer_info` names where an `if (count > S)` that runs before the
    /// access, S at most the array's size, replaces it with such an
    /// allocation, so the array is kept only when the count fits:
    ///
    /// ```c
    /// T aStatic[4], *a = aStatic;
    /// if (n > ArraySize(aStatic)) a = malloc(sizeof(T) * n);
    /// ```
    #[allow(clippy::too_many_arguments)]
    fn buffer_holds_count(
        &self,
        func: &Node,
        node: &Node,
        count: &Node,
        buffer_info: &BufferInfo,
        effective_size: usize,
        elem_bytes: Option<usize>,
        macro_constants: &HashMap<String, i64>,
        source: &str,
    ) -> bool {
        use crate::utility::cert_c::result_checks::same_lvalue;
        let Some(array) = node.child(0).filter(|a| a.kind() == "identifier") else {
            return false;
        };
        if Self::names_the_array(&array, buffer_info, source) {
            return false;
        }
        let name = get_node_text(&array, source);
        let Some(reached) = self.reaching_writes(func, &array, name, source) else {
            return false;
        };
        let allocates_count =
            |value: &Node| self.allocates_count(func, node, &array, value, count, source);
        let eval = |n: &Node| {
            self.guard_bound_value(
                n,
                source,
                &buffer_info.name,
                effective_size,
                elem_bytes,
                macro_constants,
            )
        };
        let is_count = |n: &Node| same_lvalue(n, count, source);
        !reached.writes.is_empty()
            && reached.writes.iter().all(|&at| {
                let Some((write, value)) = Self::pointer_store(func, at, name) else {
                    return false;
                };
                if allocates_count(&value) {
                    return true;
                }
                if !Self::names_the_array(&value, buffer_info, source) {
                    return false;
                }
                // The fixed array: an `if` after this store, in a block
                // the access runs in, keeps it only where the count fits
                // and otherwise stores an allocation of the count.
                query::find_descendants_of_kind(*func, "if_statement")
                    .into_iter()
                    .any(|guard| {
                        guard.start_byte() >= write.end_byte()
                            && guard.end_byte() <= node.start_byte()
                            && guard.parent().is_some_and(|block| {
                                block.kind() == "compound_statement" && spans(&block, node)
                            })
                            && guard
                                .child_by_field_name("alternative")
                                .is_none_or(|alt| !Self::object_written_in(&alt, &array, source))
                            && guard
                                .child_by_field_name("condition")
                                .and_then(|cond| {
                                    guard_dominance::condition_upper_bound(
                                        &cond, &is_count, false, source, &eval,
                                    )
                                })
                                .is_some_and(|b| b >= 0 && b as usize <= effective_size + 1)
                            && guard
                                .child_by_field_name("consequence")
                                .is_some_and(|then| {
                                    Self::top_level_statements(then).iter().any(|stmt| {
                                        stmt.kind() == "expression_statement"
                                            && stmt.named_child(0).is_some_and(|e| {
                                                e.kind() == "assignment_expression"
                                                    && e.child_by_field_name("left").is_some_and(
                                                        |l| same_lvalue(&l, &array, source),
                                                    )
                                                    && e.child_by_field_name("right").is_some_and(
                                                        |r| {
                                                            allocates_count(
                                                                &strip_parens_and_casts(r),
                                                            )
                                                        },
                                                    )
                                            })
                                    })
                                })
                    })
            })
    }

    /// The statements of `stmt` that run whenever it does: its own children
    /// for a block, else `stmt` itself.
    fn top_level_statements<'t>(stmt: Node<'t>) -> Vec<Node<'t>> {
        if stmt.kind() == "compound_statement" {
            stmt.named_children(&mut stmt.walk()).collect()
        } else {
            vec![stmt]
        }
    }

    /// Whether `value` is a call to an allocator that allocates `count`
    /// elements of the type the pointer `pointer` (subscripted by `node`)
    /// points to. The callee is a standard or declared allocator
    /// (`call_roles::is_allocator_call`) or a project function whose summary
    /// returns an allocation; the size is `sizeof(T) * count` bytes, spelled
    /// in the call or in the initializer of a local nothing else writes, or
    /// `calloc`'s `(count, sizeof(T))`. `T` is the pointer's element type:
    /// `sizeof` of that type's spelling (a typedef name the parse reads as
    /// a parenthesized name and that names no object), of `*pointer` or
    /// `pointer[0]`, or of a type of the same width.
    fn allocates_count(
        &self,
        func: &Node,
        node: &Node,
        pointer: &Node,
        value: &Node,
        count: &Node,
        source: &str,
    ) -> bool {
        use crate::utility::cert_c::result_checks::same_lvalue;
        if value.kind() != "call_expression" {
            return false;
        }
        let Some(callee) = value
            .child_by_field_name("function")
            .filter(|f| f.kind() == "identifier")
            .map(|f| get_node_text(&f, source))
        else {
            return false;
        };
        if !call_roles::is_allocator_call(callee)
            && !self.project_allocating.borrow().contains(callee)
        {
            return false;
        }
        let pointer_name = get_node_text(pointer, source);
        let element_type = resolve_identifier_declarator(pointer, pointer_name, source)
            .filter(|(_, declarator)| {
                Self::declarator_levels(*declarator).is_some_and(|l| l == ["pointer"])
            })
            .and_then(|(decl, _)| decl.child_by_field_name("type"))
            .map(|t| {
                get_node_text(&t, source)
                    .split_whitespace()
                    .collect::<String>()
            });
        let element_bytes = Self::access_element_bytes(node, pointer_name, source);
        let of_element = |n: &Node| {
            let n = guard_dominance::strip_arg_wrappers(n);
            if n.kind() != "sizeof_expression" {
                return false;
            }
            if let Some(ty) = n.child_by_field_name("type") {
                let spelled: String = get_node_text(&ty, source).split_whitespace().collect();
                return element_type.as_deref() == Some(spelled.as_str())
                    || element_bytes.is_some_and(|bytes| {
                        buffer_size::sizeof_type_bytes(&spelled) == Some(bytes)
                    });
            }
            n.child_by_field_name("value").is_some_and(|operand| {
                let operand = guard_dominance::strip_arg_wrappers(&operand);
                match operand.kind() {
                    // `sizeof(T)` of a typedef name the parse could not
                    // tell from a variable.
                    "identifier" => {
                        element_type.as_deref() == Some(get_node_text(&operand, source))
                            && resolve_identifier_declarator(
                                &operand,
                                get_node_text(&operand, source),
                                source,
                            )
                            .is_none()
                    }
                    "pointer_expression" => operand
                        .child_by_field_name("argument")
                        .is_some_and(|a| same_lvalue(&a, pointer, source)),
                    "subscript_expression" => {
                        operand
                            .child_by_field_name("argument")
                            .is_some_and(|a| same_lvalue(&a, pointer, source))
                            && operand.child_by_field_name("index").is_some_and(|i| {
                                const_eval::try_evaluate_expr(&i, source, &HashMap::new())
                                    == Some(0)
                            })
                    }
                    _ => false,
                }
            })
        };
        let is_count =
            |n: &Node| same_lvalue(&guard_dominance::strip_arg_wrappers(n), count, source);
        let product = |n: &Node| {
            let n = guard_dominance::strip_arg_wrappers(n);
            n.kind() == "binary_expression"
                && n.child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "*")
                && match (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) {
                    (Some(l), Some(r)) => {
                        (of_element(&l) && is_count(&r)) || (is_count(&l) && of_element(&r))
                    }
                    _ => false,
                }
        };
        let args: Vec<Node> = value
            .child_by_field_name("arguments")
            .map(|a| {
                a.named_children(&mut a.walk())
                    .filter(|n| n.kind() != "comment")
                    .collect()
            })
            .unwrap_or_default();
        if callee == "calloc" {
            return args.len() == 2 && is_count(&args[0]) && of_element(&args[1]);
        }
        args.iter().any(|arg| {
            if product(arg) {
                return true;
            }
            let arg = guard_dominance::strip_arg_wrappers(arg);
            if arg.kind() != "identifier" {
                return false;
            }
            let name = get_node_text(&arg, source);
            resolve_identifier_declarator(&arg, name, source).is_some_and(|(_, declarator)| {
                let init = if declarator.kind() == "init_declarator" {
                    Some(declarator)
                } else {
                    declarator
                        .parent()
                        .filter(|p| p.kind() == "init_declarator")
                };
                init.and_then(|d| d.child_by_field_name("value"))
                    .is_some_and(|v| product(&v))
                    && !Self::object_written_in(func, &arg, source)
            })
        })
    }

    /// Whether the pointer an access subscripts may hold anything but the
    /// allocation its size comes from: its address is taken anywhere in the
    /// function (`skip(&p)`, `char **pp = &p`), or a write that reaches the
    /// access over the control-flow graph is not a plain store on the
    /// allocation's line (`p += 40`, `p++`, `p = q`, before the access or
    /// around a loop, `goto` included). A pointer the graph cannot read, or
    /// one whose value on entry may reach, counts as moved.
    fn pointer_moved_since_allocation(
        &self,
        node: &Node,
        buffer_info: &BufferInfo,
        source: &str,
    ) -> bool {
        let Some(array) = node.child(0).filter(|a| a.kind() == "identifier") else {
            return true;
        };
        let name = &buffer_info.name;
        let Some(func) = find_containing_function(node) else {
            return true;
        };
        let Some((_, used)) = resolve_identifier_declarator(&array, name, source) else {
            return true;
        };
        let binds = Self::binds_to_declarator(&func, used, name, source);
        let address_taken = query::find_descendants_of_kind(func, "pointer_expression")
            .iter()
            .filter(|e| {
                e.child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&")
            })
            .filter_map(|e| e.child_by_field_name("argument"))
            .map(|a| guard_dominance::strip_arg_wrappers(&a))
            .any(|a| {
                a.kind() == "identifier"
                    && get_node_text(&a, source) == name.as_str()
                    && binds(a.start_byte())
            });
        if address_taken {
            return true;
        }
        let Some(reached) = self.reaching_writes(&func, &array, name, source) else {
            return true;
        };
        let plain_store_on_allocation_line = |at: usize| {
            func.descendant_for_byte_range(at, at + name.len())
                .filter(|t| t.start_position().row + 1 == buffer_info.allocation_line)
                .and_then(|t| {
                    std::iter::successors(t.parent(), |p| p.parent()).find(|p| {
                        !matches!(p.kind(), "pointer_declarator" | "parenthesized_declarator")
                    })
                })
                .is_some_and(|p| match p.kind() {
                    "init_declarator" => true,
                    "assignment_expression" => p
                        .child_by_field_name("operator")
                        .is_some_and(|o| o.kind() == "="),
                    _ => false,
                })
        };
        reached.writes.len() != 1 || !plain_store_on_allocation_line(reached.writes[0])
    }

    /// The value of `text` when it is a sum of integer literals and named
    /// constants (`SC_MAX_ARG_LENGTH + 1`), parenthesized or not; `None` for
    /// any other expression.
    fn constant_sum(text: &str, macro_constants: &HashMap<String, i64>) -> Option<i64> {
        Self::bare_text(text)
            .split('+')
            .try_fold(0i64, |sum, term| {
                let term = Self::bare_text(term);
                let value = if term.starts_with(|c: char| c.is_ascii_digit()) {
                    Self::parse_c_integer(&term)?
                } else if term.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    *macro_constants.get(&term)?
                } else {
                    return None;
                };
                sum.checked_add(value)
            })
    }

    /// A decimal or hexadecimal integer literal, with any `u`/`l` suffix.
    fn parse_c_integer(text: &str) -> Option<i64> {
        let digits = text.trim_end_matches(['u', 'U', 'l', 'L']);
        match digits
            .strip_prefix("0x")
            .or_else(|| digits.strip_prefix("0X"))
        {
            Some(hex) => i64::from_str_radix(hex, 16).ok(),
            None if digits.len() > 1 && digits.starts_with('0') => None,
            None => digits.parse().ok(),
        }
    }

    /// The width in bytes of one element of the array or pointer an access
    /// subscripts, read off the declaration its identifier resolves to.
    /// The type specifier gives the element's width only when the name is
    /// one pointer or one array level over it: `char **v` has pointer
    /// elements, and `char b[2][3]` rows of three.
    fn access_element_bytes(node: &Node, buffer_name: &str, source: &str) -> Option<usize> {
        let array = node.child(0).filter(|array| array.kind() == "identifier")?;
        let (decl, declarator) = resolve_identifier_declarator(&array, buffer_name, source)?;
        if Self::declarator_levels(declarator)?.len() != 1 {
            return None;
        }
        let ty = get_node_text(&decl.child_by_field_name("type")?, source);
        buffer_size::sizeof_type_bytes(ty.trim())
            .or_else(|| Self::one_byte_typedef(ty.trim()).then_some(1))
    }

    /// The pointer and array levels a declarator puts over its type,
    /// outermost first and parentheses dropped, so the last is the name's own
    /// kind: `*p[4]` is `[pointer, array]`, an array of pointers, and
    /// `(*p)[8]` is `[array, pointer]`, a pointer to an array. `None` for a
    /// function declarator or anything else that is no object's.
    fn declarator_levels(declarator: Node) -> Option<Vec<&'static str>> {
        let mut levels = Vec::new();
        let mut d = declarator;
        loop {
            match d.kind() {
                "identifier" => return Some(levels),
                "pointer_declarator" => levels.push("pointer"),
                "array_declarator" => levels.push("array"),
                "init_declarator" | "parenthesized_declarator" | "attributed_declarator" => {}
                _ => return None,
            }
            d = d.child_by_field_name("declarator").or_else(|| {
                d.named_children(&mut d.walk())
                    .find(|c| c.kind().ends_with("declarator") || c.kind() == "identifier")
            })?;
        }
    }

    /// Bounds check for statically/dynamically-calculated fixed-size buffers.
    fn is_fixed_size_violation(
        &self,
        node: &Node,
        source: &str,
        index: &IndexValue,
        buffer_info: &BufferInfo,
        effective_size: usize,
        macro_constants: &HashMap<String, i64>,
        buffer_name: &str,
    ) -> bool {
        match index {
            IndexValue::Constant(idx) => {
                // Constant index access - check for negative indices OR out of bounds
                *idx < 0 || (*idx as usize) >= effective_size
            }
            IndexValue::Expression(_, Some(eval_idx)) => {
                // Expression evaluated to constant - check bounds
                *eval_idx < 0 || (*eval_idx as usize) >= effective_size
            }
            IndexValue::Expression(expr, None) => {
                // Expression with variable component - analyze it
                self.check_expression_bounds(expr, effective_size)
            }
            IndexValue::Variable(var) => self.is_fixed_size_variable_index_violation(
                node,
                source,
                var,
                buffer_info,
                effective_size,
                macro_constants,
                buffer_name,
            ),
            IndexValue::Unknown => false,
        }
    }

    /// VRA's proof that `var` is in `[0, effective_size)` at the access,
    /// unless a call kept the address of the loop counter it is
    /// ([`Self::counter_address_kept_for_the_loop`]).
    /// Where VRA keeps no state (a block unreachable under the entry facts),
    /// an index parameter the body never writes still has its entry range.
    fn vra_proves_index_in_bounds(
        &self,
        node: &Node,
        source: &str,
        var: &str,
        effective_size: usize,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        if self.counter_address_kept_for_the_loop(node, source) {
            return false;
        }
        self.vra_var_ranges_at(node, source, macro_constants)
            .and_then(|ranges| ranges.get(var).copied())
            .or_else(|| {
                let ident = node
                    .child_by_field_name("index")
                    .filter(|i| i.kind() == "identifier")?;
                let tables = self.project_names.borrow();
                vra_access::unwritten_param_entry_range(
                    &self.function_cfgs.borrow(),
                    &self.vra_results.borrow(),
                    &ident,
                    var,
                    source,
                    || {
                        let mut root = *node;
                        while let Some(parent) = root.parent() {
                            root = parent;
                        }
                        NameScope::with_file_names(
                            self.file_names_of(&root, source),
                            tables.as_ref(),
                        )
                    },
                )
            })
            .or_else(|| {
                // An index that is no name is bounded by its own operators
                // where they fix a range: `!x` is 0 or 1 whatever `x` is.
                let index = node
                    .child_by_field_name("index")
                    .map(crate::analyze::name_writes::strip_parens)
                    .filter(|i| i.kind() != "identifier")?;
                let ranges = self
                    .vra_var_ranges_at(node, source, macro_constants)
                    .unwrap_or_default();
                const_eval::try_evaluate_range(&index, source, macro_constants, &ranges)
            })
            .map(|range| range.min >= 0 && (range.max as usize) < effective_size)
            .unwrap_or(false)
    }

    /// Bounds check for a bare-variable index into a fixed-size buffer: VRA
    /// proof, recursive-modification heuristic, then parameter/general
    /// bounds-check fallbacks.
    fn is_fixed_size_variable_index_violation(
        &self,
        node: &Node,
        source: &str,
        var: &str,
        buffer_info: &BufferInfo,
        effective_size: usize,
        macro_constants: &HashMap<String, i64>,
        buffer_name: &str,
    ) -> bool {
        let vra_safe =
            self.vra_proves_index_in_bounds(node, source, var, effective_size, macro_constants);
        if vra_safe {
            return false;
        }
        // Pointer-aliasing constant resolution: an additional
        // proof source alongside VRA, for patterns VRA can't model at all
        // (VRA has zero pointer-dereference modeling) — write-then-read
        // through an aliased pointer (`*dataPtr1 = data; ... *dataPtr2`,
        // both pointing at the same storage). Deliberately additive-only:
        // if the resolved value is itself out of range, this does NOT
        // short-circuit to "violation" — a resolved-but-out-of-range value
        // may still be correctly guarded by a surrounding `if`, which
        // `has_proper_bounds_check` below already handles (e.g. Juliet's
        // `goodB2G` variant); it just falls through exactly as before this
        // check existed.
        // It reads one assignment, so it says nothing where several writes
        // may reach the access: `int i = 0; if (c) i = 7; else i = 8;` is no
        // proof that `i` is 0.
        let reached = node
            .child_by_field_name("index")
            .filter(|i| i.kind() == "identifier")
            .zip(find_containing_function(node))
            .and_then(|(index, func)| {
                self.reaching_writes(&func, &index, var, source)
                    .map(|reached| (func, reached))
            });
        // Every write that may reach the access stores a value under the
        // size: `n = 0;` then `n = (n + 1) & 63;` around a loop, whatever the
        // range the loop's join leaves. Only an automatic local whose
        // address is not taken has no writer but these: a callee may write
        // a global, and an earlier call a `static`.
        if reached.as_ref().is_some_and(|(func, reached)| {
            !reached.writes.is_empty()
                && Self::automatic_local(func, node, var, source)
                && !Self::address_taken_by_name(func, var, source)
                && reached.writes.iter().all(|&at| {
                    Self::write_stores_below(func, at, var, effective_size, macro_constants, source)
                        || self.write_copies_bounded_counter(
                            func,
                            node,
                            at,
                            var,
                            buffer_info,
                            effective_size,
                            macro_constants,
                            source,
                        )
                })
        }) {
            return false;
        }
        let several_reach = reached.is_some_and(|(_, reached)| reached.writes.len() > 1);
        let alias_safe = !several_reach
            && self
                .resolve_value_of_identifier_at(var, node, source, 0)
                .map(|v| v >= 0 && (v as usize) < effective_size)
                .unwrap_or(false);
        if alias_safe {
            return false;
        }
        // recv()/read()-family return-value proof: a third proof
        // source alongside VRA and alias resolution above, for the Juliet
        // CWE-789 boilerplate idiom `recvResult = recv(sock, inputBuffer,
        // CHAR_ARRAY_SIZE - 1, 0); ... inputBuffer[recvResult] = '\0';`. The
        // return value of a bounded-read call against a given buffer and
        // length argument can never exceed that length -- safe by
        // construction, not by a runtime check VRA/alias resolution could see.
        if self.is_bounded_by_read_call_length(
            var,
            node,
            source,
            buffer_name,
            effective_size,
            macro_constants,
        ) {
            return false;
        }
        // NUL-sentinel walk proof: a `for` loop whose own
        // condition is the terminator test on the very buffer being
        // subscripted bounds the index by the terminator's offset -- a bound
        // none of the comparison-based channels below can see, because the
        // index is never related to the size at all.
        if self.is_bounded_by_sentinel_walk(
            var,
            node,
            source,
            buffer_name,
            effective_size,
            macro_constants,
        ) {
            return false;
        }
        // Guard already evaluated on the way here: an
        // early-return size check or a clamp, neither of which ENCLOSES the
        // access and so neither of which `has_proper_bounds_check` below can
        // see.
        if self.is_bounded_by_dominating_guard(
            var,
            node,
            source,
            buffer_info,
            effective_size,
            macro_constants,
        ) {
            return false;
        }
        if self.has_recursive_index_modification(node, var, source, effective_size) {
            return true;
        }
        if let Some(func_node) = find_containing_function(node) {
            let index_occ = Self::index_identifier(node, var, source);
            if self.is_function_parameter_any_return(&func_node, var, source)
                && Self::names_a_parameter(index_occ.as_ref(), source)
                && !(declares_static(&func_node, source, &self.static_macros.borrow())
                    && Self::param_has_user_defined_type(&func_node, var, source))
            {
                return !self.has_function_parameter_bounds_check(
                    &func_node,
                    var,
                    index_occ.as_ref(),
                    source,
                );
            }
        }
        // The index is the counter of a loop bounded by a count the buffer
        // holds: `for (i = 0; i < n; i++) a[i]` with `a` sized by `n`.
        if let (Some(func), Some(index)) = (
            find_containing_function(node),
            node.child_by_field_name("index")
                .map(crate::analyze::name_writes::strip_parens)
                .filter(|i| i.kind() == "identifier"),
        ) {
            if self.counter_within_buffer(
                &func,
                node,
                &index,
                node,
                buffer_info,
                effective_size,
                macro_constants,
                source,
            ) {
                return false;
            }
        }
        !(self.has_proper_bounds_check(node, source, effective_size, macro_constants)
            && self.upper_guard_suffices(node, source, var, macro_constants))
    }

    /// Whether a guard that bounds the index `var` of the subscript `node`
    /// from above bounds the access. A guard on the upper end alone (`if
    /// (data < 10)`) leaves a signed index free to be negative, CERT
    /// ARR30-C's own noncompliant case. So where the analysis sees how an
    /// automatic local may come to be negative, the lower end must hold as
    /// well. A field, global or parameter, written where this function cannot
    /// see, and a local of no negative origin keep the upper guard's credit:
    /// whether they can be negative is not decided here.
    fn upper_guard_suffices(
        &self,
        node: &Node,
        source: &str,
        var: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        let Some(func_node) = find_containing_function(node) else {
            return true;
        };
        !Self::automatic_local(&func_node, node, var, source)
            || !self.index_may_be_negative(&func_node, node, source, var, macro_constants)
            || self.index_cannot_be_negative(node, source, var, macro_constants)
    }

    /// Whether the analysis sees a way for the automatic local `var`, the
    /// index of `node`, to be negative there: a write that may reach the
    /// access stores a value that may be negative by what it says
    /// ([`Self::value_may_be_negative`]), or whatever the input says, as a
    /// scanf-family call does through `&var`. An index of no such origin is
    /// not judged here, as a field or parameter is not.
    fn index_may_be_negative(
        &self,
        func_node: &Node,
        node: &Node,
        source: &str,
        var: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        Self::index_occurrence(node, var, source).is_some_and(|index| {
            self.read_may_be_negative(func_node, &index, source, macro_constants, 0)
        })
    }

    /// How many copies, `?:` arms and macro expansions
    /// [`Self::value_may_be_negative`] follows before it gives up.
    const NEGATIVE_ORIGIN_DEPTH: usize = 4;

    /// Whether the read `ident` of an automatic local of `func_node` may see
    /// a negative value: some write that may reach it is a scanf-family
    /// call's store, or stores a value that may be negative.
    fn read_may_be_negative(
        &self,
        func_node: &Node,
        ident: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
        depth: usize,
    ) -> bool {
        self.some_reaching_store(func_node, ident, source, &|v| {
            self.value_may_be_negative(Some(func_node), v, source, macro_constants, depth)
        })
    }

    /// Whether some write that may reach the read `ident` of an automatic
    /// local of `func_node` is a scanf-family call's store, or a plain store
    /// of a value `stored` accepts.
    fn some_reaching_store(
        &self,
        func_node: &Node,
        ident: &Node,
        source: &str,
        stored: &dyn Fn(&Node) -> bool,
    ) -> bool {
        let name = get_node_text(ident, source);
        if !Self::names_automatic_local(func_node, ident, name, source) {
            return false;
        }
        let Some(reached) = self.reaching_writes_at(
            func_node,
            ident,
            name,
            source,
            Self::read_point(ident, source),
        ) else {
            return false;
        };
        reached.writes.iter().any(|&at| {
            let Some(target) = func_node.descendant_for_byte_range(at, at + name.len()) else {
                return false;
            };
            if Self::is_scanf_store(&target, source) {
                return true;
            }
            let Some(write) = target.parent() else {
                return false;
            };
            let value = match write.kind() {
                "init_declarator" => write.child_by_field_name("value"),
                "assignment_expression"
                    if write
                        .child_by_field_name("operator")
                        .is_some_and(|o| o.kind() == "=") =>
                {
                    write.child_by_field_name("right")
                }
                _ => None,
            };
            value.is_some_and(|v| stored(&v))
        })
    }

    /// Whether the read `ident` of an automatic local may hold a value of
    /// either sign: a write that may reach it stores what `scanf` reads, or
    /// a value that is not a constant and may be negative
    /// ([`Self::value_may_be_negative`]), such as `atoi`'s result, which may
    /// as well be positive. A constant stored (`n = -1`) has one sign, and
    /// its negation is not what makes the read negative.
    fn read_may_take_either_sign(
        &self,
        func_node: &Node,
        ident: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
        depth: usize,
    ) -> bool {
        depth <= Self::NEGATIVE_ORIGIN_DEPTH
            && self.some_reaching_store(func_node, ident, source, &|v| {
                const_eval::try_evaluate_expr(v, source, macro_constants).is_none()
                    && self.value_may_be_negative(
                        Some(func_node),
                        v,
                        source,
                        macro_constants,
                        depth,
                    )
            })
    }

    /// Whether a condition that governs the read `ident` proves it is not
    /// positive there (`if (w < 0)`, `w <= 0 ? -w : 0`, the false arm of
    /// `if (w > 0)`), with every write of it that may reach the read made
    /// before that condition, so the value tested is the value read.
    fn proved_non_positive(
        &self,
        func_node: &Node,
        ident: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        let name = get_node_text(ident, source);
        let var = guard_dominance::binds_as(ident, source);
        let eval = |n: &Node| const_eval::try_evaluate_expr(n, source, macro_constants);
        let writes = self
            .reaching_writes_at(
                func_node,
                ident,
                name,
                source,
                Self::read_point(ident, source),
            )
            .map(|reached| reached.writes)
            .unwrap_or_default();
        guard_dominance::dominating_conditions_with_branches(ident)
            .iter()
            .any(|(cond, branch)| {
                branch.is_some_and(|known_true| {
                    guard_dominance::condition_upper_bound(cond, &var, known_true, source, &eval)
                        .is_some_and(|bound| bound <= 1)
                        && writes.iter().all(|&at| at < cond.start_byte())
                })
            })
    }

    /// The lower bound a condition that governs the read `ident` proves for
    /// it there (`if (w < 0) return;`, the false arm of `w < 0 ? 0 : w`, the
    /// true arm of `w > 3 ? w - 3 : w`), the highest one when several do,
    /// with every write of it that may reach the read made before that
    /// condition, so the value tested is the value read.
    fn proved_lower_bound(
        &self,
        func_node: &Node,
        ident: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        let name = get_node_text(ident, source);
        let var = guard_dominance::binds_as(ident, source);
        let eval = |n: &Node| const_eval::try_evaluate_expr(n, source, macro_constants);
        let writes = self
            .reaching_writes_at(
                func_node,
                ident,
                name,
                source,
                Self::read_point(ident, source),
            )
            .map(|reached| reached.writes)
            .unwrap_or_default();
        guard_dominance::dominating_conditions_with_branches(ident)
            .iter()
            .filter_map(|(cond, branch)| {
                let known_true = (*branch)?;
                if !writes.iter().all(|&at| at < cond.start_byte()) {
                    return None;
                }
                guard_dominance::condition_lower_bound(
                    cond,
                    &var,
                    known_true,
                    source,
                    &eval,
                    &|_| false,
                )
            })
            .max()
    }

    /// Whether the stored value `value` may be negative by what it says: a
    /// negative constant; the negation of a call's result, or a difference
    /// whose left operand may be negative (`-rnd() - 1`), where nothing
    /// tested the result's sign first; the negation of an automatic local
    /// that may hold either sign ([`Self::read_may_take_either_sign`]:
    /// `n = atoi(s); d = -n;`), unless a condition proves it is not positive
    /// where it is negated ([`Self::proved_non_positive`]: `if (w < 0) w =
    /// -w;`, the usual reason to write one);
    /// a standard call that may return a negative value
    /// (`std_functions::may_return_negative`: `atoi`, `strtol`, `getchar`);
    /// a `?:` or comma expression one of whose results may be; a copy of an
    /// automatic local whose own read may be (`int d = copy;`), within
    /// `func_node`; or an invocation of a function-like macro one of whose
    /// definitions in reach expands to such a value (Juliet's `RAND32()`,
    /// whose second arm is `-URAND31() - 1`).
    fn value_may_be_negative(
        &self,
        func_node: Option<&Node>,
        value: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
        depth: usize,
    ) -> bool {
        if depth > Self::NEGATIVE_ORIGIN_DEPTH {
            return false;
        }
        let mut v = *value;
        loop {
            v = match v.kind() {
                "parenthesized_expression" => match v.named_child(0) {
                    Some(inner) => inner,
                    None => break,
                },
                "cast_expression" => {
                    if self.casts_to_narrow_unsigned(&v, source) {
                        return false;
                    }
                    match v.child_by_field_name("value") {
                        Some(inner) => inner,
                        None => break,
                    }
                }
                _ => break,
            };
        }
        if let Some(c) = const_eval::try_evaluate_expr(&v, source, macro_constants) {
            return c < 0;
        }
        let again = |n: &Node, depth: usize| {
            self.value_may_be_negative(func_node, n, source, macro_constants, depth)
        };
        match v.kind() {
            "conditional_expression" => ["consequence", "alternative"].iter().any(|f| {
                v.child_by_field_name(f)
                    .is_some_and(|arm| again(&arm, depth + 1))
            }),
            "comma_expression" => v
                .child_by_field_name("right")
                .is_some_and(|r| again(&r, depth)),
            "unary_expression" => {
                if v.child_by_field_name("operator")
                    .is_none_or(|o| o.kind() != "-")
                {
                    return false;
                }
                let Some(operand) = v
                    .child_by_field_name("argument")
                    .map(strip_parens_and_casts)
                else {
                    return false;
                };
                match operand.kind() {
                    "call_expression" => true,
                    "identifier" => func_node.is_some_and(|func| {
                        !self.proved_non_positive(func, &operand, source, macro_constants)
                            && self.read_may_take_either_sign(
                                func,
                                &operand,
                                source,
                                macro_constants,
                                depth + 1,
                            )
                    }),
                    _ => false,
                }
            }
            "binary_expression" => {
                if v.child_by_field_name("operator")
                    .is_none_or(|o| o.kind() != "-")
                {
                    return false;
                }
                let Some(left) = v.child_by_field_name("left") else {
                    return false;
                };
                // `if (d < 0) return; d = d - 1;` may be negative, and
                // `d > 3 ? d - 3 : d` may not: a left operand proved at
                // least `low` stays non-negative less a constant up to it.
                let proved = func_node
                    .zip(
                        Some(crate::analyze::name_writes::strip_parens(left))
                            .filter(|l| l.kind() == "identifier"),
                    )
                    .and_then(|(func, l)| {
                        self.proved_lower_bound(func, &l, source, macro_constants)
                    });
                let subtrahend = v
                    .child_by_field_name("right")
                    .and_then(|r| const_eval::try_evaluate_expr(&r, source, macro_constants));
                match (proved, subtrahend) {
                    (Some(low), Some(c)) if low >= 0 => low < c,
                    _ => again(&left, depth),
                }
            }
            "identifier" => func_node.is_some_and(|func| {
                self.proved_lower_bound(func, &v, source, macro_constants)
                    .is_none_or(|low| low < 0)
                    && self.read_may_be_negative(func, &v, source, macro_constants, depth + 1)
            }),
            "call_expression" => {
                let Some(callee) = v
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "identifier")
                else {
                    return false;
                };
                let name = get_node_text(&callee, source);
                if crate::utility::cert_c::std_functions::may_return_negative(name) {
                    return true;
                }
                let args: Vec<String> = v
                    .child_by_field_name("arguments")
                    .map(|a| {
                        a.named_children(&mut a.walk())
                            .filter(|n| n.kind() != "comment")
                            .map(|n| get_node_text(&n, source).to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                self.macro_arms_in_reach(name).iter().any(|arm| {
                    if arm.variadic.is_some() || arm.params.len() != args.len() {
                        return false;
                    }
                    let table = HashMap::from([(
                        name.to_string(),
                        FunctionMacro {
                            params: arm.params.clone(),
                            body: arm.body.clone(),
                            alternatives: Vec::new(),
                        },
                    )]);
                    let Some(expanded) = macro_expand::expand_invocation(&table, name, &args)
                    else {
                        return false;
                    };
                    let text =
                        format!("void __sqc_expansion(void) {{ __sqc_value = ({expanded}); }}");
                    let Some(tree) = crate::analyze::init_state::parse_expansion(&text) else {
                        return false;
                    };
                    query::find_descendants_of_kind(tree.root_node(), "assignment_expression")
                        .first()
                        .and_then(|a| a.child_by_field_name("right"))
                        .is_some_and(|expansion| {
                            self.value_may_be_negative(
                                None,
                                &expansion,
                                &text,
                                macro_constants,
                                depth + 1,
                            )
                        })
                })
            }
            _ => false,
        }
    }

    /// The occurrence of the index `var` in the subscript `node`, its
    /// parentheses dropped (`buf[(i)]`): what the index's declaration is
    /// resolved from.
    fn index_occurrence<'t>(node: &Node<'t>, var: &str, source: &str) -> Option<Node<'t>> {
        let is = |n: &Node| n.kind() == "identifier" && get_node_text(n, source) == var;
        node.child_by_field_name("index")
            .map(|mut i| {
                while i.kind() == "parenthesized_expression" {
                    match i.named_child(0) {
                        Some(inner) => i = inner,
                        None => break,
                    }
                }
                i
            })
            .filter(|i| is(i))
            .or_else(|| query::find_first_descendant(*node, |n| is(&n)))
    }

    /// Whether an identifier occurrence is the index `var` of the subscript
    /// `node`: the same declaration (ADR-0006), or the same spelling where
    /// the subscript holds no occurrence of it to resolve from.
    fn index_binding<'t>(
        node: &Node<'t>,
        var: &'t str,
        source: &'t str,
    ) -> Box<dyn Fn(&Node) -> bool + 't> {
        match Self::index_occurrence(node, var, source) {
            Some(site) => Box::new(guard_dominance::binds_as(&site, source)),
            None => Box::new(move |n: &Node| {
                n.kind() == "identifier" && get_node_text(n, source) == var
            }),
        }
    }

    /// Whether `var`, the index of the subscript `node`, cannot be negative
    /// there: VRA's range for it at the access starts at zero or above, the
    /// declaration it resolves to gives it an unsigned type, or a condition
    /// already evaluated on the way to the access proves its lower end
    /// (`data >= 0 && data < 10`, `(unsigned) data < 10`, an early
    /// `if (data < 0) return;`) and nothing writes it in between. A view of
    /// the index through a cast proves its lower end only when the cast is
    /// to an unsigned type at least as wide as the index's own: `(unsigned
    /// char) data < 10` holds for `data == -250`.
    fn index_cannot_be_negative(
        &self,
        node: &Node,
        source: &str,
        var: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        if self
            .vra_var_ranges_at(node, source, macro_constants)
            .and_then(|ranges| ranges.get(var).copied())
            .is_some_and(|range| range.min >= 0)
        {
            return true;
        }
        let Some(index) = Self::index_occurrence(node, var, source) else {
            return false;
        };
        let types = self.visible_types.borrow();
        let model = self.data_model.get();
        let env = crate::utility::cert_c::expr_type::TypeEnv::visible(&types, model);
        let index_type = crate::utility::cert_c::expr_type::declared_type(&index, source, &env);
        if index_type.as_ref().and_then(|t| t.is_unsigned()) == Some(true) {
            return true;
        }
        let Some(func_node) = find_containing_function(node) else {
            return false;
        };
        let index_width = index_type
            .as_ref()
            .and_then(|t| Self::integer_width(t, model));
        let eval = |n: &Node| const_eval::try_evaluate_expr(n, source, macro_constants);
        let unsigned_view = |n: &Node| {
            n.kind() == "cast_expression"
                && n.child_by_field_name("type").is_some_and(|t| {
                    crate::utility::cert_c::expr_type::classify_spelling(
                        &source[t.start_byte()..t.end_byte()],
                        &env,
                    )
                    .filter(|ty| ty.is_unsigned() == Some(true))
                    .and_then(|ty| Self::integer_width(&ty, model))
                    .zip(index_width)
                    .is_some_and(|(cast, index)| !cast.may_be_narrower_than(index))
                })
        };
        let is_var = Self::index_binding(node, var, source);
        guard_dominance::dominating_conditions_with_branches(node)
            .into_iter()
            .any(|(cond, branch)| {
                let (Some(known_true), Some(guard)) = (branch, cond.parent()) else {
                    return false;
                };
                guard_dominance::condition_lower_bound(
                    &cond,
                    &is_var,
                    known_true,
                    source,
                    &eval,
                    &unsigned_view,
                )
                .is_some_and(|low| low >= 0)
                    && !self.var_reassigned_between(
                        var,
                        cond.end_byte(),
                        &guard,
                        node,
                        &func_node,
                        source,
                    )
            })
    }

    /// True when `cast` converts to an unsigned type every target makes
    /// narrower than `int`: the value is then between zero and that type's
    /// maximum, and promotes to a non-negative `int`
    /// (`(unsigned char)getchar()`). A type that may be as wide as `int`
    /// could wrap to a negative one when stored back.
    fn casts_to_narrow_unsigned(&self, cast: &Node, source: &str) -> bool {
        let Some(t) = cast.child_by_field_name("type") else {
            return false;
        };
        let types = self.visible_types.borrow();
        let model = self.data_model.get();
        let env = crate::utility::cert_c::expr_type::TypeEnv::visible(&types, model);
        let int_min = model
            .width_of(crate::utility::cert_c::data_model::Rank::Int)
            .min;
        crate::utility::cert_c::expr_type::classify_spelling(
            &source[t.start_byte()..t.end_byte()],
            &env,
        )
        .filter(|ty| ty.is_unsigned() == Some(true))
        .and_then(|ty| Self::integer_width(&ty, model))
        .and_then(|w| w.max)
        .is_some_and(|bits| bits < int_min)
    }

    /// An integer type's width as the data model knows it.
    fn integer_width(
        ty: &crate::utility::cert_c::expr_type::CType,
        model: crate::utility::cert_c::data_model::IntFacts,
    ) -> Option<crate::utility::cert_c::data_model::IntWidth> {
        use crate::utility::cert_c::expr_type::CType;
        match ty {
            CType::Int { rank, .. } => Some(model.width_of(*rank)),
            CType::IntOfWidth {
                min_bits, max_bits, ..
            } => Some(crate::utility::cert_c::data_model::IntWidth {
                rank: None,
                min: *min_bits,
                max: *max_bits,
            }),
            _ => None,
        }
    }

    /// True when a guard already evaluated by the time `node` runs proves
    /// `var < bound` for a `bound <= effective_size`, and nothing reassigns
    /// `var` between that guard and the access.
    ///
    /// Two idioms, both invisible to the enclosing-`if`/`for` checks because
    /// the guard PRECEDES the access rather than enclosing it:
    ///
    /// ```c
    /// res = readlink(path, buf, sizeof(buf));
    /// if (res < 0 || (size_t) res >= sizeof(buf))   /* early return */
    ///     return -1;
    /// buf[res] = '\0';
    ///
    /// if (len >= sizeof(name))                       /* clamp */
    ///     len = sizeof(name) - 1;
    /// name[len] = '\0';
    /// ```
    ///
    /// For the first, `dominating_conditions_with_branches` says the site is
    /// reached on the condition's FALSE side (the body always leaves), and
    /// `condition_upper_bound` reads `res < sizeof(buf)` off the false
    /// disjunction. For the second the branch is unknown -- the body falls
    /// through -- but its single statement assigns `var` a value below the
    /// same bound, so `var < bound` holds on both paths. A `sizeof` of the
    /// very array being indexed is resolved to that array's byte size, which
    /// bounds an element index only through the element width: `res <
    /// sizeof(buf)` on `int buf[N]` proves `res < 4N`, not `res < N`, and is
    /// declined.
    ///
    /// The bound is a fact about `var` at the guard; a later assignment or
    /// `++` breaks it, and inside a loop the guard did not itself precede, an
    /// assignment anywhere in that loop's body does too (it runs before the
    /// next iteration's access). Such an assignment declines the proof.
    fn is_bounded_by_dominating_guard(
        &self,
        var: &str,
        node: &Node,
        source: &str,
        buffer_info: &BufferInfo,
        effective_size: usize,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        let Some(func_node) = find_containing_function(node) else {
            return false;
        };
        // The array extractor records no element type, so read it off the
        // buffer's own declaration -- resolved from the subscript's array
        // identifier, never from the name alone (ADR-0006).
        let elem_bytes = Self::access_element_bytes(node, &buffer_info.name, source);
        let eval = |n: &Node| {
            self.guard_bound_value(
                n,
                source,
                &buffer_info.name,
                effective_size,
                elem_bytes,
                macro_constants,
            )
            .or_else(|| {
                (elem_bytes == Some(1))
                    .then(|| Self::length_of_indexed_string(n, node, source))
                    .flatten()
                    .and_then(|()| (effective_size as i64).checked_sub(1))
            })
        };
        let is_var = Self::index_binding(node, var, source);
        for (cond, branch) in guard_dominance::dominating_conditions_with_branches(node) {
            let Some(guard) = cond.parent() else {
                continue;
            };
            // Where the proven fact starts holding, and from where a
            // reassignment would break it.
            let (bound, holds_from) = match branch {
                Some(known_true) => (
                    guard_dominance::condition_upper_bound(
                        &cond, &is_var, known_true, source, &eval,
                    ),
                    cond.end_byte(),
                ),
                None => (
                    self.clamp_upper_bound(&guard, &cond, &is_var, source, &eval),
                    guard.end_byte(),
                ),
            };
            let Some(bound) = bound else {
                continue;
            };
            if bound < 0 || bound as usize > effective_size {
                continue;
            }
            if !self.var_reassigned_between(var, holds_from, &guard, node, &func_node, source) {
                return self.upper_guard_suffices(node, source, var, macro_constants);
            }
        }
        false
    }

    /// Byte-wide element aliases `sizeof_type_bytes` does not know: the
    /// kernel-style `u8`/`s8` and Windows' `BYTE`/`TCHAR`-without-UNICODE
    /// are the ones the corpus indexes with a `sizeof(buf)` bound.
    fn one_byte_typedef(ty: &str) -> bool {
        matches!(ty, "u8" | "s8" | "__u8" | "__s8" | "BYTE" | "uchar")
    }

    /// The clamp idiom: `guard` is a lone `if (cond) var = value;` -- no
    /// `else`, a consequence that is exactly one assignment to `var` -- so
    /// after it `var` is either below what the FALSE condition proves or equal
    /// to `value`. The exclusive bound covering both, or `None`.
    fn clamp_upper_bound(
        &self,
        guard: &Node,
        cond: &Node,
        is_var: &dyn Fn(&Node) -> bool,
        source: &str,
        eval: &dyn Fn(&Node) -> Option<i64>,
    ) -> Option<i64> {
        if guard.kind() != "if_statement" || guard.child_by_field_name("alternative").is_some() {
            return None;
        }
        let mut stmt = guard.child_by_field_name("consequence")?;
        if stmt.kind() == "compound_statement" {
            let mut cursor = stmt.walk();
            let mut inner = stmt
                .named_children(&mut cursor)
                .filter(|c| c.kind() != "comment");
            stmt = inner.next()?;
            if inner.next().is_some() {
                return None;
            }
        }
        if stmt.kind() != "expression_statement" {
            return None;
        }
        let assign = stmt.named_child(0)?;
        if assign.kind() != "assignment_expression"
            || assign.child_by_field_name("operator")?.kind() != "="
        {
            return None;
        }
        let left = assign.child_by_field_name("left")?;
        if !is_var(&left) {
            return None;
        }
        let assigned = eval(&assign.child_by_field_name("right")?)?;
        let when_false = guard_dominance::condition_upper_bound(cond, is_var, false, source, eval)?;
        Some(when_false.max(assigned.checked_add(1)?))
    }

    /// `Some(())` when a guard's bound `bound` is the length of the string
    /// held in the array `access` indexes: `strlen(s)` of the same object
    /// (by resolved declaration, ADR-0006), or a local whose one write in
    /// the function is `len = strlen(s)` or `size_t len = strlen(s);`, with
    /// no step, compound assignment or `&len` anywhere. `strlen` stops at
    /// the terminator, which lies inside the array, so the bound is at most
    /// the array's size less one; a string with no terminator in the array
    /// is the `strlen` call's own over-read, not this access's.
    fn length_of_indexed_string(bound: &Node, access: &Node, source: &str) -> Option<()> {
        let array = guard_dominance::strip_arg_wrappers(&access.child_by_field_name("argument")?);
        if array.kind() != "identifier" {
            return None;
        }
        let is_strlen_of_array = |value: &Node| {
            let call = guard_dominance::strip_arg_wrappers(value);
            call.kind() == "call_expression"
                && call
                    .child_by_field_name("function")
                    .is_some_and(|f| get_node_text(&f, source) == "strlen")
                && call
                    .child_by_field_name("arguments")
                    .and_then(|a| a.named_child(0))
                    .map(|a| guard_dominance::strip_arg_wrappers(&a))
                    .is_some_and(|a| {
                        a.kind() == "identifier"
                            && crate::utility::cert_c::result_checks::same_lvalue(
                                &array, &a, source,
                            )
                    })
        };
        let bound = guard_dominance::strip_arg_wrappers(bound);
        if is_strlen_of_array(&bound) {
            return Some(());
        }
        if bound.kind() != "identifier" {
            return None;
        }
        let name = get_node_text(&bound, source);
        let (decl, declarator) = resolve_identifier_declarator(&bound, name, source)?;
        if decl.kind() != "declaration" || crate::utility::cert_c::ast_utils::at_file_scope(&decl) {
            return None;
        }
        let body = find_containing_function(access)?.child_by_field_name("body")?;
        let names_len = |n: &Node| {
            let n = guard_dominance::strip_arg_wrappers(n);
            n.kind() == "identifier"
                && get_node_text(&n, source) == name
                && crate::utility::cert_c::result_checks::same_lvalue(&bound, &n, source)
        };
        let mut strlen_writes = 0;
        let mut other_writes = 0;
        Self::for_each_descendant(&body, &mut |n| {
            // The value a write gives `len`: `Some(true)` from `strlen` of
            // the array, `Some(false)` from anything else, `None` for a node
            // that does not write it.
            let write = match n.kind() {
                "assignment_expression" => n
                    .child_by_field_name("left")
                    .filter(|l| names_len(l))
                    .map(|_| {
                        n.child_by_field_name("operator")
                            .is_some_and(|o| o.kind() == "=")
                            && n.child_by_field_name("right")
                                .is_some_and(|r| is_strlen_of_array(&r))
                    }),
                "update_expression" => n
                    .child_by_field_name("argument")
                    .filter(|a| names_len(a))
                    .map(|_| false),
                // `&len` may hand it to a write.
                "pointer_expression" => n
                    .child_by_field_name("argument")
                    .filter(|a| {
                        names_len(a)
                            && n.child_by_field_name("operator")
                                .is_some_and(|o| o.kind() == "&")
                    })
                    .map(|_| false),
                "init_declarator"
                    if n.id() == declarator.id()
                        || n.child_by_field_name("declarator")
                            .is_some_and(|d| d.id() == declarator.id()) =>
                {
                    Some(
                        n.child_by_field_name("value")
                            .is_some_and(|v| is_strlen_of_array(&v)),
                    )
                }
                _ => None,
            };
            match write {
                Some(true) => strlen_writes += 1,
                Some(false) => other_writes += 1,
                None => {}
            }
        });
        (strlen_writes == 1 && other_writes == 0).then_some(())
    }

    /// Resolve a guard's bound expression to a value, the way the guard's
    /// author meant it: `sizeof(<this buffer>)` is the array's byte size --
    /// admitted as an element bound only when the elements are one byte wide
    /// -- and `+`/`-` over such terms and constants is folded, so `sizeof(buf)
    /// - 1` resolves even though no constant table knows the array.
    fn guard_bound_value(
        &self,
        node: &Node,
        source: &str,
        buffer_name: &str,
        effective_size: usize,
        elem_bytes: Option<usize>,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        let n = guard_dominance::strip_arg_wrappers(node);
        match n.kind() {
            "sizeof_expression" => {
                let operand = n
                    .child_by_field_name("value")
                    .map(|v| guard_dominance::strip_arg_wrappers(&v));
                // A pointer's or a parameter's `sizeof` measures the pointer,
                // whatever it points at.
                let measures_pointer = |o: &Node| {
                    resolve_identifier_declarator(o, buffer_name, source).is_some_and(
                        |(decl, declarator)| {
                            decl.kind() == "parameter_declaration"
                                || Self::declarator_levels(declarator)
                                    .is_some_and(|l| l.last() == Some(&"pointer"))
                        },
                    )
                };
                if operand.is_some_and(|o| {
                    o.kind() == "identifier"
                        && get_node_text(&o, source) == buffer_name
                        && !measures_pointer(&o)
                }) {
                    // `res < sizeof(buf)` bounds an INDEX only when a byte is
                    // an element; on `int buf[N]` it says `res < 4N`.
                    return (elem_bytes == Some(1)).then_some(effective_size as i64);
                }
                const_eval::try_evaluate_expr(&n, source, macro_constants)
            }
            "binary_expression" => {
                if let Some(v) = const_eval::try_evaluate_expr(&n, source, macro_constants) {
                    return Some(v);
                }
                let op = n.child_by_field_name("operator")?.kind();
                let l = self.guard_bound_value(
                    &n.child_by_field_name("left")?,
                    source,
                    buffer_name,
                    effective_size,
                    elem_bytes,
                    macro_constants,
                )?;
                let r = self.guard_bound_value(
                    &n.child_by_field_name("right")?,
                    source,
                    buffer_name,
                    effective_size,
                    elem_bytes,
                    macro_constants,
                )?;
                match op {
                    "+" => l.checked_add(r),
                    "-" => l.checked_sub(r),
                    _ => None,
                }
            }
            "call_expression" => self
                .element_count_macro_bound(&n, source, macro_constants)
                .or_else(|| const_eval::try_evaluate_expr(&n, source, macro_constants)),
            // `i < 3.5` lets `i` reach 3: no one bound.
            _ => const_eval::try_evaluate_expr_portable(&n, source, macro_constants),
        }
    }

    /// A function-like macro call whose every definition in force is the
    /// element-count idiom `sizeof(X) / sizeof((X)[0])` (`ARRAY_SIZE(tbl)`)
    /// over one parameter `X`: the count of elements the argument passed as
    /// `X` declares. That argument is an array name, or one subscripted
    /// (`tbl[k]` counts `tbl`'s second dimension), resolved by its
    /// declaration at the call, never by its spelling (ADR-0006); an array
    /// of pointers (`T *a[2]`) counts its elements; a parameter or a
    /// pointer, to an array or not, is `None`, since `sizeof` then measures
    /// a pointer and the quotient is no count.
    fn element_count_macro_bound(
        &self,
        call: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        let callee = call.child_by_field_name("function")?;
        if callee.kind() != "identifier" {
            return None;
        }
        let name = get_node_text(&callee, source);
        let arg_nodes: Vec<Node> = call
            .child_by_field_name("arguments")?
            .named_children(&mut call.walk())
            .filter(|a| a.kind() != "comment")
            .collect();
        let position = self.element_count_macro_position(name)?;
        Self::declared_element_count(arg_nodes.get(position)?, source, macro_constants)
    }

    /// The element-count idiom written out, `sizeof(X) / sizeof((X)[0])`
    /// (`sizeof a / sizeof a[0]`, or `sizeof *a` for the element), with or
    /// without parentheses around each
    /// operand and under a cast of the quotient: the count of elements `X`
    /// declares, as [`Self::element_count_macro_bound`] counts a macro's
    /// argument. Any other quotient is `None`.
    fn element_count_quotient(
        node: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        let strip = crate::analyze::name_writes::strip_parens;
        let mut quotient = strip(*node);
        while quotient.kind() == "cast_expression" {
            quotient = strip(quotient.child_by_field_name("value")?);
        }
        if quotient.kind() != "binary_expression"
            || get_node_text(&quotient.child_by_field_name("operator")?, source) != "/"
        {
            return None;
        }
        // `sizeof(a)` may parse as the size of a type named `a`.
        let sizeof_operand = |side: &str| {
            let size = strip(quotient.child_by_field_name(side)?);
            if size.kind() != "sizeof_expression" {
                return None;
            }
            let operand = size
                .child_by_field_name("value")
                .or_else(|| size.child_by_field_name("type"))?;
            let operand = strip(operand);
            Some(if operand.kind() == "type_descriptor" {
                operand
                    .named_child(0)
                    .filter(|t| t.kind() == "type_identifier")?
            } else {
                operand
            })
        };
        let counted = sizeof_operand("left")?;
        let element = sizeof_operand("right")?;
        let first = match element.kind() {
            "subscript_expression" => element
                .child_by_field_name("index")
                .filter(|i| const_eval::integer_literal_value(i, source) == Some(0))
                .and(element.child_by_field_name("argument")),
            // `sizeof *a`, the first element as `a[0]` is.
            "pointer_expression"
                if element
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "*") =>
            {
                element.child_by_field_name("argument")
            }
            _ => None,
        }
        .map(strip)?;
        (Self::bare_text(get_node_text(&first, source))
            == Self::bare_text(get_node_text(&counted, source)))
        .then(|| Self::declared_element_count(&counted, source, macro_constants))
        .flatten()
    }

    /// The count of elements of the array a `strlen(X)` call measures, when
    /// `X` names an array object declared with a constant size (by its
    /// declaration, ADR-0006): the length is then below that count, since
    /// `strlen` stops at a terminator inside the array, and a string with
    /// none is the call's own over-read. The file must not define `strlen`
    /// as a macro, which may measure anything.
    fn string_length_bound(
        call: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        let (callee, operand) = Self::string_length_operand(call, source)?;
        if callee != "strlen" {
            return None;
        }
        Self::declared_element_count(&operand, source, macro_constants)
    }

    /// Whether `call` is `strlen` or `wcslen` of the array `access`
    /// subscripts, the same object by declaration (ADR-0006), which the
    /// body of `loop_node` does not rebind and whose address the function
    /// never takes.
    fn length_of_the_accessed_string(
        call: &Node,
        access: &Node,
        loop_node: &Node,
        source: &str,
    ) -> bool {
        let Some((_, operand)) = Self::string_length_operand(call, source) else {
            return false;
        };
        let Some(array) = access
            .child_by_field_name("argument")
            .map(crate::analyze::name_writes::strip_parens)
            .filter(|a| a.kind() == "identifier")
        else {
            return false;
        };
        let name = get_node_text(&array, source);
        if get_node_text(&operand, source) != name {
            return false;
        }
        let declared =
            |n: &Node| resolve_identifier_declarator(n, name, source).map(|(_, d)| d.id());
        declared(&operand).is_some_and(|d| declared(&array) == Some(d))
            && loop_node
                .child_by_field_name("body")
                .is_some_and(|b| !subtree_assigns_identifier(b, source, name))
            && find_containing_function(loop_node)
                .is_some_and(|f| !Self::address_taken_by_name(&f, name, source))
    }

    /// The callee (`strlen` or `wcslen`) and the identifier operand of a
    /// string-length call, where the file does not define the name as a
    /// macro.
    fn string_length_operand<'t>(
        call: &Node<'t>,
        source: &str,
    ) -> Option<(&'static str, Node<'t>)> {
        let callee = call.child_by_field_name("function")?;
        if callee.kind() != "identifier" {
            return None;
        }
        let callee = match get_node_text(&callee, source) {
            "strlen" => "strlen",
            "wcslen" => "wcslen",
            _ => return None,
        };
        let mut root = *call;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        if query::find_first_descendant(root, |n| {
            n.kind().starts_with("preproc_")
                && n.kind().ends_with("def")
                && n.child_by_field_name("name")
                    .is_some_and(|name| get_node_text(&name, source) == callee)
        })
        .is_some()
        {
            return None;
        }
        let arguments = call.child_by_field_name("arguments")?;
        if arguments.named_child_count() != 1 {
            return None;
        }
        let operand = guard_dominance::strip_arg_wrappers(&arguments.named_child(0)?);
        (operand.kind() == "identifier").then_some((callee, operand))
    }

    /// The count of elements the array `operand` names declares: an array
    /// name, or one subscripted (`tbl[k]` counts `tbl`'s second dimension),
    /// resolved by its declaration, never by its spelling (ADR-0006). See
    /// [`Self::element_count_macro_bound`].
    fn declared_element_count(
        operand: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        let mut root = guard_dominance::strip_arg_wrappers(operand);
        let mut depth = 0;
        while root.kind() == "subscript_expression" {
            root = guard_dominance::strip_arg_wrappers(&root.child_by_field_name("argument")?);
            depth += 1;
        }
        if root.kind() == "field_expression" {
            // A member array (`p->apHash`), by the member's declaration in
            // the structure the object is declared with; every definition
            // found must give the dimension the same count.
            let mut count = None;
            for (_, declarator) in
                crate::utility::cert_c::declarator_utils::field_expression_members(&root, source)?
            {
                let n = Self::declarator_dimension(
                    declarator,
                    "field_identifier",
                    depth,
                    source,
                    macro_constants,
                )?;
                if count.is_some_and(|c| c != n) {
                    return None;
                }
                count = Some(n);
            }
            return count;
        }
        if !matches!(root.kind(), "identifier" | "type_identifier") {
            return None;
        }
        let (decl, declarator) =
            resolve_identifier_declarator(&root, get_node_text(&root, source), source)?;
        if decl.kind() != "declaration" {
            return None;
        }
        Self::declarator_dimension(declarator, "identifier", depth, source, macro_constants)
    }

    /// The constant count of dimension `depth` that `declarator` declares
    /// for the name it ends in, a node of kind `name_kind`.
    fn declarator_dimension(
        mut declarator: Node,
        name_kind: &str,
        depth: usize,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> Option<i64> {
        if declarator.kind() == "init_declarator" {
            declarator = declarator.child_by_field_name("declarator")?;
        }
        // `T *a[2]` is an array of two pointers, which parses as a pointer
        // declarator around the array; `T (*a)[2]`, one pointer to an
        // array, keeps its pointer inside parentheses and is no count.
        while declarator.kind() == "pointer_declarator" {
            declarator = declarator.child_by_field_name("declarator")?;
        }
        // `T a[5][4]` nests as `(a[5])[4]`: the outermost declarator is the
        // last dimension.
        let mut sizes = Vec::new();
        while declarator.kind() == "array_declarator" {
            sizes.push(declarator.child_by_field_name("size"));
            declarator = declarator.child_by_field_name("declarator")?;
        }
        if declarator.kind() != name_kind {
            return None;
        }
        sizes.reverse();
        let size = (*sizes.get(depth)?)?;
        const_eval::try_evaluate_expr(&size, source, macro_constants).filter(|&n| n > 0)
    }

    /// The parameter position of `X` when every definition of the macro
    /// `name` that can be in force here is `sizeof(X) / sizeof((X)[0])`:
    /// this file's own arms (each `#ifdef` arm and each definition after an
    /// `#undef` counts) and the project's arms the file's include closure
    /// reaches, since a file's own definition may be the fallback of an
    /// `#ifndef` whose header defines the name first (ADR-0010: arms are
    /// alternatives, so one arm spelling another quotient, `(sizeof(a))`,
    /// leaves no count to credit). Where the closure is unknown, a file
    /// defining the name answers alone, and otherwise every project arm
    /// counts. A variadic definition, or arms over different parameters,
    /// is `None`.
    fn element_count_macro_position(&self, name: &str) -> Option<usize> {
        let arms = self.macro_arms_in_reach(name);
        if arms.is_empty() {
            return None;
        }
        let mut position = None;
        for arm in &arms {
            if arm.variadic.is_some() {
                return None;
            }
            let counted = Self::element_count_operand(&arm.body)?;
            let at = arm.params.iter().position(|p| *p == counted)?;
            if position.is_some_and(|p| p != at) {
                return None;
            }
            position = Some(at);
        }
        position
    }

    /// Every definition of the function-like macro `name` that can be in
    /// force here: this file's own arms, and the project's arms the file's
    /// include closure reaches. Where the closure is unknown, a file
    /// defining the name answers alone, and otherwise every project arm
    /// counts.
    fn macro_arms_in_reach(&self, name: &str) -> Vec<MacroArm> {
        let mut arms = self
            .file_macro_arms
            .borrow()
            .get(name)
            .cloned()
            .unwrap_or_default();
        let closure = self.include_closure();
        if arms.is_empty() || closure.is_some() {
            let table = Arc::clone(&self.project_macro_arms.borrow());
            arms.extend(macro_expand::reachable_arms(&table, name, closure.as_ref()));
        }
        arms
    }

    /// This file's include closure, walked once per file; `None` when the
    /// file or its edges are unknown, when every arm counts.
    fn include_closure(&self) -> Option<IncludeClosure> {
        if self.include_closure.borrow().is_none() {
            let closure = self
                .file_path
                .borrow()
                .as_deref()
                .and_then(|path| IncludeClosure::of(&self.include_edges.borrow(), path));
            *self.include_closure.borrow_mut() = Some(closure);
        }
        self.include_closure.borrow().clone().flatten()
    }

    /// The `X` of an expansion `sizeof(X) / sizeof((X)[0])` (or
    /// `sizeof(*X)`), white space
    /// and the parentheses around each part dropped, and a cast of the
    /// quotient to a standard integer type (`(int)(sizeof(X)/sizeof(X[0]))`,
    /// sqlite's `ArraySize`) looked through, as no count of array elements
    /// is too large for one; `None` for any other shape.
    fn element_count_operand(expansion: &str) -> Option<String> {
        let mut text = Self::bare_text(expansion);
        const COUNT_CASTS: &[&str] = &[
            "(int)",
            "(unsigned)",
            "(unsignedint)",
            "(long)",
            "(unsignedlong)",
            "(size_t)",
        ];
        if let Some(rest) = COUNT_CASTS.iter().find_map(|c| text.strip_prefix(c)) {
            text = Self::bare_text(rest);
        }
        let mut depth = 0i32;
        let mut slash = None;
        for (i, c) in text.char_indices() {
            match c {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                '/' if depth == 0 => {
                    if slash.is_some() {
                        return None;
                    }
                    slash = Some(i);
                }
                _ => {}
            }
        }
        let slash = slash?;
        let sizeof_operand = |part: &str| {
            part.strip_prefix("sizeof")
                .filter(|rest| rest.starts_with('('))
                .map(Self::bare_text)
                .filter(|o| !o.is_empty())
        };
        let counted = sizeof_operand(&text[..slash])?;
        let element = sizeof_operand(&text[slash + 1..])?;
        let first = element
            .strip_suffix("[0]")
            .or_else(|| element.strip_prefix('*'))
            .map(Self::bare_text)?;
        (first == counted).then_some(counted)
    }

    /// `text` without white space or the parentheses that wrap all of it.
    fn bare_text(text: &str) -> String {
        let mut t: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        while t.starts_with('(') && t.ends_with(')') && Self::wraps_whole(&t) {
            t = t[1..t.len() - 1].to_string();
        }
        t
    }

    /// Whether the `(` opening `t` is closed by its last character.
    fn wraps_whole(t: &str) -> bool {
        let mut depth = 0i32;
        for (i, c) in t.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return i == t.len() - 1;
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// Whether anything writes `var` between a guard and the access it is
    /// meant to cover: an assignment (plain or compound) or `++`/`--` whose
    /// target is `var`, lying after `holds_from` and before the access -- or
    /// anywhere inside a loop that encloses the access but not the guard,
    /// since that runs before the loop's next visit to the access.
    fn var_reassigned_between(
        &self,
        var: &str,
        holds_from: usize,
        guard: &Node,
        site: &Node,
        func_node: &Node,
        source: &str,
    ) -> bool {
        let mut range_end = site.start_byte();
        let mut cursor = *site;
        while let Some(parent) = cursor.parent() {
            if parent.id() == func_node.id() {
                break;
            }
            if matches!(
                parent.kind(),
                "for_statement" | "while_statement" | "do_statement"
            ) && !(parent.start_byte() <= guard.start_byte()
                && guard.end_byte() <= parent.end_byte())
            {
                range_end = range_end.max(parent.end_byte());
            }
            cursor = parent;
        }
        let mut written = false;
        Self::for_each_descendant(func_node, &mut |n| {
            if written || n.start_byte() < holds_from || n.start_byte() >= range_end {
                return;
            }
            let target = match n.kind() {
                "assignment_expression" => n.child_by_field_name("left"),
                "update_expression" => n.child_by_field_name("argument"),
                _ => None,
            };
            if target.is_some_and(|t| t.kind() == "identifier" && get_node_text(&t, source) == var)
            {
                written = true;
            }
        });
        written
    }

    /// True if `var`'s value is provably bounded by a same-buffer
    /// `recv()`/`read()`-family call's own length argument:
    /// `var = recv(fd, buf, len_expr, flags)` (or `read(fd, buf, len_expr)`)
    /// where `buf` is textually the same buffer being indexed and
    /// `len_expr` evaluates to a constant `<= effective_size`. Such a
    /// call's return value can never exceed the length it was given
    /// against that exact buffer.
    ///
    /// Searches the whole enclosing function (not just `var`'s own
    /// declaration-scope block, unlike `find_last_assigned_value_expr`):
    /// Juliet's `do { ... recvResult = recv(...); ... } while (0);`
    /// idiom assigns inside a nested compound statement one level below
    /// `recvResult`'s own declaration block, which a same-block-only scan
    /// would never see.
    fn is_bounded_by_read_call_length(
        &self,
        var: &str,
        node: &Node,
        source: &str,
        buffer_name: &str,
        effective_size: usize,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        const BOUNDED_RETURN_CALLS: &[&str] = &["recv", "read", "recvfrom", "pread"];

        let Some(func_node) = find_containing_function(node) else {
            return false;
        };

        let mut found = false;
        Self::for_each_descendant(&func_node, &mut |n| {
            if found || n.kind() != "assignment_expression" || n.start_byte() >= node.start_byte() {
                return;
            }
            let Some(left) = n.child_by_field_name("left") else {
                return;
            };
            if left.kind() != "identifier" || &source[left.start_byte()..left.end_byte()] != var {
                return;
            }
            let Some(value_node) = n.child_by_field_name("right") else {
                return;
            };
            if value_node.kind() != "call_expression" {
                return;
            }
            let Some(function_node) = value_node.child_by_field_name("function") else {
                return;
            };
            let func_name = source[function_node.start_byte()..function_node.end_byte()].trim();
            if !BOUNDED_RETURN_CALLS.contains(&func_name) {
                return;
            }
            let Some(arguments) = value_node.child_by_field_name("arguments") else {
                return;
            };
            let mut cursor = arguments.walk();
            let args: Vec<Node> = arguments.named_children(&mut cursor).collect();
            // recv(fd, buf, len, flags) / read(fd, buf, len) / recvfrom(fd,
            // buf, len, flags, addr, addrlen) / pread(fd, buf, len, offset)
            // -- the buffer is always arg 1, the length is always arg 2.
            let (Some(buf_arg), Some(len_arg)) = (args.get(1), args.get(2)) else {
                return;
            };
            let buf_text = source[buf_arg.start_byte()..buf_arg.end_byte()].trim();
            if buf_text != buffer_name {
                return;
            }
            found = const_eval::try_evaluate_expr(len_arg, source, macro_constants)
                .map(|v| v >= 0 && (v as usize) <= effective_size)
                .unwrap_or(false);
        });
        // The call returns -1 on failure: below the buffer for a signed
        // result, and the type's largest value once stored into an unsigned
        // one. So the result must be signed, and shown not negative where
        // it indexes: by its range (`if (r <= 0) return;`), or, since the
        // call returns nothing below -1, by a guard that rules -1 out
        // (`if (r == -1 || r == 0) break;`).
        found
            && !Self::declared_unsigned_at(node, var, source)
            && (self
                .vra_var_ranges_at(node, source, macro_constants)
                .and_then(|ranges| ranges.get(var).copied())
                .is_some_and(|range| range.min >= 0)
                || self.guard_rules_out_minus_one(node, var, source, macro_constants))
    }

    /// Whether a guard evaluated before the read of `var` inside `node`,
    /// whose one side is the only way on, proves `var` is not -1, with
    /// nothing writing `var` from the guard to the read.
    fn guard_rules_out_minus_one(
        &self,
        node: &Node,
        var: &str,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        let Some(read) = query::find_first_descendant(*node, |n| {
            n.kind() == "identifier" && get_node_text(&n, source) == var
        }) else {
            return false;
        };
        let Some(func) = find_containing_function(&read) else {
            return false;
        };
        let is_var = guard_dominance::binds_as(&read, source);
        // A constant the scan cannot see (a platform header's
        // `SOCKET_ERROR`) can be neither proven -1 nor ruled out; a guard
        // against it falls back to the credit the read call always had.
        let compare = |n: &Node| {
            const_eval::try_evaluate_expr(n, source, macro_constants)
                .map(|v| v.cmp(&-1))
                .or_else(|| {
                    Self::names_nothing_the_scan_declares(n, source)
                        .then_some(std::cmp::Ordering::Equal)
                })
        };
        guard_dominance::dominating_conditions_with_branches(&read)
            .into_iter()
            .any(|(cond, branch)| {
                let (Some(known_true), Some(guard)) = (branch, cond.parent()) else {
                    return false;
                };
                guard_dominance::condition_excludes_value(
                    &cond,
                    &is_var,
                    known_true,
                    source,
                    &compare,
                    &|_| true,
                ) && !self.var_reassigned_between(
                    var,
                    cond.end_byte(),
                    &guard,
                    &read,
                    &func,
                    source,
                )
            })
    }

    /// Whether `n` is a bare name that neither a declaration in scope nor a
    /// `#define` anywhere in the file binds: a constant from a header the
    /// scan does not hold.
    fn names_nothing_the_scan_declares(n: &Node, source: &str) -> bool {
        if n.kind() != "identifier" {
            return false;
        }
        let name = get_node_text(n, source);
        if resolve_identifier_declarator(n, name, source).is_some() {
            return false;
        }
        let mut root = *n;
        while let Some(p) = root.parent() {
            root = p;
        }
        query::find_first_descendant(root, |d| {
            matches!(d.kind(), "preproc_def" | "preproc_function_def")
                && d.child_by_field_name("name")
                    .is_some_and(|m| get_node_text(&m, source) == name)
        })
        .is_none()
    }

    /// Whether `var`, as an occurrence inside `node` resolves it (ADR-0006),
    /// is declared with an unsigned integer type: `unsigned ...`, `size_t`
    /// or a `uintN_t`.
    fn declared_unsigned_at(node: &Node, var: &str, source: &str) -> bool {
        let occurrence = query::find_first_descendant(*node, |n| {
            n.kind() == "identifier" && get_node_text(&n, source) == var
        })
        .unwrap_or(*node);
        resolve_identifier_declarator(&occurrence, var, source)
            .and_then(|(decl, _)| decl.child_by_field_name("type"))
            .is_some_and(|ty| {
                let ty = get_node_text(&ty, source);
                ty == "size_t"
                    || ty.starts_with("unsigned")
                    || (ty.starts_with("uint") && ty.ends_with("_t"))
            })
    }

    /// True when `var` indexes `buffer_name` inside a `for` loop whose own
    /// condition is the NUL-terminator test on that same buffer --
    /// `for (int i = 0; buf[i] != '\0'; i++)`, and the bare-truth-value
    /// spelling `for (; buf[i]; i++)`.
    ///
    /// The walk is bounded by the terminator rather than by a relational test,
    /// so every comparison-based channel in this rule sees a variable index
    /// never compared against the size and reports. It is bounded all the
    /// same: the body only runs for an `i` the condition just read as
    /// non-NUL, so `i` is at most the terminator's own offset, and
    /// [`Self::buffer_terminated_within_extent`] is what establishes that
    /// offset lies inside the array.
    ///
    /// Restricted to `for` loops whose body neither reassigns `var` nor stores
    /// into the buffer at some other index: the argument above is precisely
    /// "the value the condition tested is the value the body uses, and the
    /// terminator it found is still there", and either of those breaks it. A
    /// `while` loop carries its increment in the body, so it is out of scope
    /// by construction.
    fn is_bounded_by_sentinel_walk(
        &self,
        var: &str,
        node: &Node,
        source: &str,
        buffer_name: &str,
        effective_size: usize,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        let Some(for_node) = find_containing_for_loop(node) else {
            return false;
        };
        let Some(condition) = for_node.child_by_field_name("condition") else {
            return false;
        };
        if !self.is_sentinel_test_on(condition, source, buffer_name, var) {
            return false;
        }
        if let Some(body) = for_node.child_by_field_name("body") {
            if subtree_assigns_identifier(body, source, var)
                || subtree_writes_buffer_at_other_index(body, source, buffer_name, var)
            {
                return false;
            }
        }
        self.buffer_terminated_within_extent(
            buffer_name,
            effective_size,
            &for_node,
            source,
            macro_constants,
        )
    }

    /// True when `condition` tests `buffer_name[index]` against the null
    /// terminator: `buf[i] != '\0'`, `'\0' != buf[i]`, or `buf[i]` used
    /// directly as a truth value. Recurses through `&&`/`||` so a compound
    /// condition counts on either operand.
    fn is_sentinel_test_on(
        &self,
        condition: Node,
        source: &str,
        buffer_name: &str,
        index: &str,
    ) -> bool {
        let condition = strip_parens_and_casts(condition);
        if condition.kind() == "binary_expression" {
            let op = binary_operator_text(&condition, source).unwrap_or("");
            let (Some(left), Some(right)) = (
                condition.child_by_field_name("left"),
                condition.child_by_field_name("right"),
            ) else {
                return false;
            };
            if matches!(op, "&&" | "||") {
                return self.is_sentinel_test_on(left, source, buffer_name, index)
                    || self.is_sentinel_test_on(right, source, buffer_name, index);
            }
            if op != "!=" {
                return false;
            }
            let sentinel_macros = self.null_sentinel_macros.borrow();
            return (is_subscript_of(left, source, buffer_name, index)
                && is_null_sentinel(right, source, &sentinel_macros))
                || (is_subscript_of(right, source, buffer_name, index)
                    && is_null_sentinel(left, source, &sentinel_macros));
        }
        is_subscript_of(condition, source, buffer_name, index)
    }

    /// True when the fixed-size local array `buffer_name` provably holds a NUL
    /// inside its own `effective_size` bytes by the time `loop_node` runs.
    ///
    /// Two ways to establish it, both purely local:
    ///
    /// - the declaration zero-fills the array (`char b[256] = { 0 };`), and
    ///   every write before the loop is bounded short of the last byte, which
    ///   therefore stays NUL; or
    /// - every write before the loop is a call that places a terminator inside
    ///   the length it is given, and that length fits the array.
    ///
    /// Anything else fails: an unbounded `strcpy`/`sprintf`/`strcat`, a
    /// bounded call whose length is not a compile-time constant, a direct
    /// subscript store (which can consume the byte the initialiser reserved),
    /// or the buffer handed in the destination position to a function this
    /// does not recognise. None of those keeps a terminator inside the array.
    fn buffer_terminated_within_extent(
        &self,
        buffer_name: &str,
        effective_size: usize,
        loop_node: &Node,
        source: &str,
        macro_constants: &HashMap<String, i64>,
    ) -> bool {
        if effective_size == 0 {
            return false;
        }
        let Some(func_node) = find_containing_function(loop_node) else {
            return false;
        };
        let zero_initialized =
            local_array_is_zero_initialized(&func_node, source, buffer_name, effective_size);

        let mut ok = true;
        let mut any_write = false;
        let mut all_writes_terminate = true;
        Self::for_each_descendant(&func_node, &mut |n| {
            if !ok || n.start_byte() >= loop_node.start_byte() {
                return;
            }
            if n.kind() == "assignment_expression" {
                if let Some(left) = n.child_by_field_name("left") {
                    let left = strip_parens_and_casts(left);
                    if left.kind() == "subscript_expression"
                        && subscript_base(left, source) == Some(buffer_name)
                    {
                        ok = false;
                    }
                }
                return;
            }
            if n.kind() != "call_expression" {
                return;
            }
            let (Some(function_node), Some(arguments)) = (
                n.child_by_field_name("function"),
                n.child_by_field_name("arguments"),
            ) else {
                return;
            };
            let mut cursor = arguments.walk();
            let args: Vec<Node> = arguments.named_children(&mut cursor).collect();
            // Only the destination position is treated as a write; the buffer
            // anywhere else is a source operand and cannot remove its own
            // terminator.
            let Some(dest) = args.first() else {
                return;
            };
            if source[dest.start_byte()..dest.end_byte()].trim() != buffer_name {
                return;
            }
            any_write = true;
            let name = source[function_node.start_byte()..function_node.end_byte()].trim();
            let bounded_by = |len_index: usize, limit: usize| {
                args.get(len_index)
                    .and_then(|len_arg| {
                        write_length_value(
                            len_arg,
                            source,
                            buffer_name,
                            effective_size,
                            macro_constants,
                        )
                    })
                    .is_some_and(|len| len >= 0 && (len as usize) <= limit)
            };
            if let Some(&(_, len_index)) = TERMINATING_BOUNDED_WRITES
                .iter()
                .find(|(func, _)| *func == name)
            {
                ok = bounded_by(len_index, effective_size);
            } else if let Some(&(_, len_index)) = UNTERMINATING_BOUNDED_WRITES
                .iter()
                .find(|(func, _)| *func == name)
            {
                all_writes_terminate = false;
                ok = bounded_by(len_index, effective_size - 1);
            } else {
                ok = false;
            }
        });

        ok && (zero_initialized || (any_write && all_writes_terminate))
    }

    /// VLA-with-symbolic-size bounds check: only catches provably
    /// out-of-bounds patterns (exact match on the size variable, or a
    /// statically-known offset from it).
    fn is_symbolic_size_violation(&self, index: &IndexValue, size_var: &str) -> bool {
        match index {
            IndexValue::Variable(var) => {
                // Check if var == size_var (e.g., vla[n] when size is n)
                // This is always out of bounds (valid range: 0 to n-1)
                var == size_var
            }
            IndexValue::Expression(expr, _) => {
                // Check for symbolic violations like "n + 5" when size is "n"
                self.check_symbolic_bounds(expr, size_var)
            }
            IndexValue::Constant(idx) => {
                // Negative index is always invalid
                *idx < 0
            }
            IndexValue::Unknown => false,
        }
    }

    /// The message for a negative constant index that is a plain character
    /// constant past 127 (`t['\xff']`): its value is implementation-defined,
    /// negative only where plain `char` is signed (C11 6.4.4.4p10), which
    /// the message says rather than naming one value as the index.
    fn plain_char_index_may_be_negative(
        &self,
        node: &Node,
        index: &IndexValue,
        source: &str,
    ) -> Option<String> {
        let IndexValue::Constant(value) = index else {
            return None;
        };
        if *value >= 0 {
            return None;
        }
        let constant =
            crate::analyze::name_writes::strip_parens(node.child_by_field_name("index")?);
        let text = get_node_text(&constant, source);
        (constant.kind() == "char_literal" && text.trim_start().starts_with('\'')).then(|| {
            format!(
                "Out-of-bounds array access: character constant {} may be negative ({} where plain char is signed)",
                text.trim(),
                value
            )
        })
    }

    /// Build the out-of-bounds diagnostic message for a violating index.
    fn oob_message(index: &IndexValue) -> String {
        match index {
            IndexValue::Constant(idx) => format!("Out-of-bounds array access at index {}", idx),
            IndexValue::Expression(expr, Some(eval_idx)) => format!(
                "Out-of-bounds array access: '{}' evaluates to {}",
                expr, eval_idx
            ),
            IndexValue::Expression(expr, None) => {
                format!("Potentially unsafe array access with expression '{}'", expr)
            }
            IndexValue::Variable(var) => format!(
                "Potentially unsafe array access with variable index '{}'",
                var
            ),
            IndexValue::Unknown => "Potentially unsafe array access".to_string(),
        }
    }

    /// Check if an expression with variables could cause out-of-bounds access
    /// For expressions like "var + 5", if constant >= size, it's always unsafe
    fn check_expression_bounds(&self, expr: &str, size: usize) -> bool {
        // Pattern: var + const or const + var
        if expr.contains('+') {
            let parts: Vec<&str> = expr.split('+').collect();
            if parts.len() == 2 {
                // Try to extract the constant part
                for part in parts {
                    if let Ok(const_offset) = part.trim().parse::<usize>() {
                        // If constant offset >= size, ANY value of var causes overflow
                        // (even var = 0 would result in index >= size)
                        if const_offset >= size {
                            return true;
                        }
                    }
                }
            }
        }

        // Pattern: var - const (less common but possible)
        // This is generally safer, so we don't flag without more context

        // For other expressions, require bounds checking
        false
    }

    /// Check symbolic bounds for VLA expressions
    /// Returns true if the expression is provably out of bounds
    fn check_symbolic_bounds(&self, index_expr: &str, size_var: &str) -> bool {
        let expr = index_expr.trim();

        // Pattern 1: size_var + constant (where constant > 0)
        // e.g., "n + 5" when size is "n" - ALWAYS out of bounds
        if expr.contains('+') {
            let parts: Vec<&str> = expr.split('+').collect();
            if parts.len() == 2 {
                let (part1, part2) = (parts[0].trim(), parts[1].trim());

                // Check if one part is size_var and other is positive constant
                if part1 == size_var {
                    if let Ok(offset) = part2.parse::<isize>() {
                        return offset > 0; // ALWAYS out of bounds
                    }
                } else if part2 == size_var {
                    if let Ok(offset) = part1.parse::<isize>() {
                        return offset > 0;
                    }
                }
            }
        }

        // Pattern 2: index == size_var (e.g., vla[n] when size is n)
        // This is out of bounds (valid range: 0 to n-1)
        if expr == size_var {
            return true;
        }

        // Pattern 3: size_var - constant (where constant < 0 would be a problem)
        // e.g., "n - 1" when size is "n" is VALID (last element)
        // We don't flag this as it's generally safe

        false
    }

    /// Check pointer arithmetic for bounds violations
    fn check_pointer_arithmetic(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
        aliases: &HashMap<String, PointerAlias>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        if let Some((ptr_name, offset)) = self.extract_pointer_arithmetic(node, source) {
            // Try to resolve alias first
            let (actual_buffer_name, element_size_bytes) =
                if let Some(alias) = Self::alias_at(aliases, &ptr_name, node) {
                    (alias.original_buffer.as_str(), alias.element_size_bytes)
                } else {
                    (ptr_name.as_str(), None)
                };

            let resolved = self.buffer_in_scope_at(
                actual_buffer_name,
                &node.child_by_field_name("left").unwrap_or(*node),
                source,
                buffers,
            );
            if let Some(buffer_info) = resolved.as_ref() {
                match &buffer_info.size {
                    BufferSize::Static(size) | BufferSize::DynamicCalculated(size) => {
                        if let OffsetValue::Constant(off) = offset {
                            // Calculate effective buffer size in elements
                            let effective_size = if let Some(elem_bytes) = element_size_bytes {
                                // For cast pointers, convert byte size to element count
                                // buffer is malloc(16), cast to int* (4 bytes) = 4 ints
                                size / elem_bytes
                            } else {
                                // No cast, use size as-is
                                *size
                            };

                            if off >= effective_size {
                                let msg = format!(
                                    "Pointer arithmetic moves {} elements beyond buffer bounds (effective size: {})",
                                    off, effective_size
                                );
                                violations.push(self.create_violation(
                                    node,
                                    &ptr_name,
                                    buffer_info,
                                    &msg,
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        violations
    }

    /// Check for pointer arithmetic in return statements
    /// Detects patterns like: return buffer + index (where index can be negative)
    fn check_return_pointer_arithmetic(
        &self,
        return_node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
        aliases: &HashMap<String, PointerAlias>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // Look for binary_expression children (e.g., "buffer + offset")
        for child in return_node.child_nodes() {
            if child.kind() != "binary_expression" {
                continue;
            }
            if let Some(violation) = self.check_return_pointer_arith_binary_expr(
                &child,
                return_node,
                source,
                buffers,
                aliases,
            ) {
                violations.push(violation);
            }
        }

        violations
    }

    /// Check a single `buffer + offset` (or `offset + buffer`) binary
    /// expression found in a return statement for an unchecked signed
    /// offset parameter.
    fn check_return_pointer_arith_binary_expr(
        &self,
        child: &Node,
        return_node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
        aliases: &HashMap<String, PointerAlias>,
    ) -> Option<RuleViolation> {
        let (left_name, right_name) = self.extract_binary_expr_operands(child, source)?;
        let offset =
            Self::resolve_pointer_arith_offset(&left_name, &right_name, buffers, aliases, child)?;

        // Check if offset is a signed function parameter without lower bound check
        let func_node = find_containing_function(return_node)?;
        // Extract the function_declarator from within the function_definition
        // (it may be nested inside a pointer_declarator for pointer return types)
        let func_declarator = self.find_function_declarator(&func_node)?;
        let param_decl = Self::find_matching_param_declaration(&func_declarator, offset, source)?;

        let param_text = &source[param_decl.start_byte()..param_decl.end_byte()];
        // Check if the type is signed (int, long, ssize_t, etc.)
        let is_signed = param_text.contains("int ")
            && !param_text.contains("unsigned")
            && !param_text.contains("size_t");
        if !is_signed || self.has_lower_bound_check(&func_node, offset, source) {
            return None;
        }

        let start_point = child.start_position();
        Some(RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::High,
            message: format!(
                "Pointer arithmetic with signed parameter '{}' that lacks lower bound check (>= 0). Negative values cause undefined behavior.",
                offset
            ),
            file_path: String::new(),
            line: start_point.row + 1,
            column: start_point.column + 1,
            suggestion: Some(format!(
                "Add check: if ({} >= 0 && {} < size)",
                offset, offset
            )),
            ..Default::default()
        })
    }

    /// Given the two operand names of a `a + b` expression, determine which
    /// one is a tracked buffer (resolving aliases) and return the name of
    /// the other operand (the pointer-arithmetic offset), in whichever
    /// order they appeared.
    fn resolve_pointer_arith_offset<'a>(
        left_name: &'a str,
        right_name: &'a str,
        buffers: &HashMap<String, BufferInfo>,
        aliases: &HashMap<String, PointerAlias>,
        at: &Node,
    ) -> Option<&'a str> {
        let resolve = |name: &str| -> String {
            Self::alias_at(aliases, name, at)
                .map(|alias| alias.original_buffer.clone())
                .unwrap_or_else(|| name.to_string())
        };
        if buffers.contains_key(&resolve(left_name)) {
            return Some(right_name);
        }
        if buffers.contains_key(&resolve(right_name)) {
            return Some(left_name);
        }
        None
    }

    /// Find the `parameter_declaration` inside `func_declarator`'s
    /// `parameter_list` that declares `offset`, matched on identifier token
    /// boundaries rather than as a raw substring -- a short offset name
    /// (`i`, `n`, `sz`) would otherwise match inside an unrelated longer
    /// parameter's name or type and return the wrong declaration. Same token
    /// split `is_function_parameter_any_return` already uses.
    fn find_matching_param_declaration<'a>(
        func_declarator: &Node<'a>,
        offset: &str,
        source: &str,
    ) -> Option<Node<'a>> {
        for param_list in func_declarator.child_nodes() {
            if param_list.kind() != "parameter_list" {
                continue;
            }
            for param_decl in param_list.child_nodes() {
                if param_decl.kind() != "parameter_declaration" {
                    continue;
                }
                let param_text = &source[param_decl.start_byte()..param_decl.end_byte()];
                if param_text
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|w| w == offset)
                {
                    return Some(param_decl);
                }
            }
        }
        None
    }

    /// Check while loops for unbounded pointer increment
    /// Detects patterns like: while (*ptr != delim) *dest++ = *src++;
    fn check_while_loop_pointer_increment(
        &self,
        while_node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        let (Some(condition), Some(body)) = (
            while_node.child_by_field_name("condition"),
            while_node.child_by_field_name("body"),
        ) else {
            return violations;
        };

        // Genuine `identifier++`/`++identifier`/`identifier--`/`--identifier`
        // updates in the loop body — walking update_expression nodes instead
        // of substring-scanning the body's raw text means a comment or
        // string literal mentioning "++" can't fake an increment.
        let incremented_pointers: Vec<String> =
            query::find_descendants_of_kind(body, "update_expression")
                .iter()
                .filter(|u| {
                    u.child_by_field_name("operator").is_some_and(|o| {
                        matches!(&source[o.start_byte()..o.end_byte()], "++" | "--")
                    })
                })
                // An increment sitting inside a *nested* loop is that loop's
                // to bound, not this one's: seL4's
                // `while (1) { for (; is_space(*p) && *p != 0; p++); ... }`
                // is bounded by the inner header, and blaming the outer
                // `while (1)` for it reports a walk nothing here controls.
                .filter(|u| Self::innermost_loop_of(u).is_some_and(|l| l.id() == while_node.id()))
                .filter_map(|u| u.child_by_field_name("argument"))
                .map(|arg| source[arg.start_byte()..arg.end_byte()].to_string())
                .collect();

        if incremented_pointers.is_empty() {
            return violations; // No pointer increment, safe
        }

        // Check if there's bounds checking in the condition: a genuine
        // relational comparison, or a reference to a bound/limit-named
        // variable — matched against the condition's own binary_expression
        // operators and identifier nodes, not its raw text, so a comment or
        // unrelated string literal can't fake a bounds check.
        let has_relational_comparison =
            query::find_descendants_of_kind(condition, "binary_expression")
                .iter()
                .any(|cmp| {
                    cmp.child_by_field_name("operator").is_some_and(|o| {
                        matches!(
                            &source[o.start_byte()..o.end_byte()],
                            "<" | ">" | "<=" | ">="
                        )
                    })
                });
        let has_bound_named_identifier =
            subtree_has_bound_named_identifier(condition, source, BOUND_NAME_SUBSTRINGS_WITH_LEN);
        // A NUL/NULL sentinel test or an explicit end-pointer comparison bounds
        // the walk just as a size comparison does -- the terminator IS the
        // bound. Without this the single most common correct C idiom
        // (`while (*s) s++;`, `while (*argp != NULL) argp++;`) reads as an
        // unbounded increment.
        let has_terminator_bound = condition_has_terminator_bound(
            condition,
            source,
            &incremented_pointers,
            &self.null_sentinel_macros.borrow(),
        );
        // A counter that provably decreases by one every iteration bounds the
        // walk as surely as a size comparison does -- see
        // `loop_has_decrementing_counter_bound` for why only the unary form,
        // and only an unconditional one, is accepted.
        let has_counter_bound = loop_has_decrementing_counter_bound(condition, body, source);
        let has_bounds_check = has_relational_comparison
            || has_bound_named_identifier
            || has_terminator_bound
            || has_counter_bound;

        if !has_bounds_check {
            // Unbounded pointer increment detected — check if any incremented
            // pointer is a tracked buffer or is genuinely dereferenced in the body.
            for ptr_name in incremented_pointers {
                // Matches a bare `*ptr` dereference as well as the combined
                // `*ptr++`/`*ptr--` deref-and-increment idiom, where the
                // pointer_expression's argument is the update_expression
                // rather than the bare identifier.
                let derefs_ptr = query::find_descendants_of_kind(body, "pointer_expression")
                    .iter()
                    .any(|n| {
                        n.child_by_field_name("argument").is_some_and(|a| {
                            if source[a.start_byte()..a.end_byte()] == *ptr_name {
                                return true;
                            }
                            // `*ptr++` (postfix): the pointer_expression's argument is
                            // the update_expression. `*++ptr` (prefix) is NOT matched —
                            // it dereferences the pointer's *next* position, not the
                            // pre-increment one, so it isn't the same access pattern.
                            a.kind() == "update_expression"
                                && matches!(
                                    (
                                        a.child_by_field_name("operator"),
                                        a.child_by_field_name("argument")
                                    ),
                                    (Some(op), Some(arg)) if op.start_byte() > arg.start_byte()
                                )
                                && a.child_by_field_name("argument").is_some_and(|inner| {
                                    source[inner.start_byte()..inner.end_byte()] == *ptr_name
                                })
                        })
                    });
                if buffers.contains_key(&ptr_name) || derefs_ptr {
                    let start_point = while_node.start_position();
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Unbounded while loop with pointer increment. Loop increments '{}' without size/length bounds checking.",
                            ptr_name
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some(
                            "Add bounds checking to while condition (e.g., counter < max_size)".to_string()
                        ),
                        ..Default::default()
                    });
                    break; // Only report once per while loop
                }
            }
        }

        violations
    }

    /// Collect the names of local pointers in `func_node` that are tainted by an
    /// untrusted/binary accessor (see [`UNTRUSTED_BLOB_ACCESSORS`]). A pointer is
    /// tainted when it is declared/assigned directly from such a call, or aliased
    /// from an already-tainted pointer (`q = p;`). Two passes resolve simple
    /// one-hop aliasing without a full dataflow.
    fn collect_blob_tainted_pointers(&self, func_node: &Node, source: &str) -> HashSet<String> {
        let mut tainted: HashSet<String> = HashSet::new();
        // Direct taint from accessor calls.
        Self::walk_collect_blob_taint(func_node, source, &mut tainted);
        // One extra pass to propagate `q = p;` aliases (covers the common
        // "advance a cursor copy of the blob pointer" shape).
        let mut changed = true;
        let mut guard = 0;
        while changed && guard < 4 {
            changed = false;
            guard += 1;
            Self::walk_propagate_alias_taint(func_node, source, &mut tainted, &mut changed);
        }
        tainted
    }

    fn walk_collect_blob_taint(node: &Node, source: &str, tainted: &mut HashSet<String>) {
        for node in
            query::find_descendants_of_kinds(*node, &["init_declarator", "assignment_expression"])
        {
            if node.kind() == "init_declarator" {
                if let (Some(decl), Some(value)) = (
                    node.child_by_field_name("declarator"),
                    node.child_by_field_name("value"),
                ) {
                    let rhs = &source[value.start_byte()..value.end_byte()];
                    if Self::text_calls_blob_accessor(rhs) {
                        if let Some(name) = find_identifier_in_declarator(&decl, source) {
                            tainted.insert(name);
                        }
                    }
                }
            } else if node.kind() == "assignment_expression" {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    if left.kind() == "identifier" {
                        let rhs = &source[right.start_byte()..right.end_byte()];
                        if Self::text_calls_blob_accessor(rhs) {
                            tainted.insert(source[left.start_byte()..left.end_byte()].to_string());
                        }
                    }
                }
            }
        }
    }

    fn walk_propagate_alias_taint(
        node: &Node,
        source: &str,
        tainted: &mut HashSet<String>,
        changed: &mut bool,
    ) {
        let propagate =
            |lhs: &str, rhs_node: &Node, tainted: &mut HashSet<String>, changed: &mut bool| {
                if rhs_node.kind() == "identifier" {
                    let rhs = &source[rhs_node.start_byte()..rhs_node.end_byte()];
                    if tainted.contains(rhs) && !tainted.contains(lhs) {
                        tainted.insert(lhs.to_string());
                        *changed = true;
                    }
                }
            };
        for node in
            query::find_descendants_of_kinds(*node, &["init_declarator", "assignment_expression"])
        {
            if node.kind() == "init_declarator" {
                if let (Some(decl), Some(value)) = (
                    node.child_by_field_name("declarator"),
                    node.child_by_field_name("value"),
                ) {
                    if let Some(name) = find_identifier_in_declarator(&decl, source) {
                        propagate(&name, &value, tainted, changed);
                    }
                }
            } else if node.kind() == "assignment_expression" {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    if left.kind() == "identifier" {
                        let lhs = source[left.start_byte()..left.end_byte()].to_string();
                        propagate(&lhs, &right, tainted, changed);
                    }
                }
            }
        }
    }

    /// True if `text` contains a call to one of the untrusted blob/value accessors.
    fn text_calls_blob_accessor(text: &str) -> bool {
        UNTRUSTED_BLOB_ACCESSORS
            .iter()
            .any(|acc| text.contains(&format!("{}(", acc)))
    }

    /// `node`'s source span with every `comment`/`string_literal`/`char_literal`
    /// byte range blanked to spaces (newlines preserved, so line numbers derived
    /// from the result stay meaningful). The decode-loop heuristics below do
    /// substring/regex matching over raw source spans for expedience — this
    /// sanitization pass is what keeps a comment (`// p++ removed`) or a string
    /// literal (`"advance p < end"`) from injecting a false match into those
    /// checks, without having to re-derive each heuristic from the AST.
    fn text_sans_comments_and_strings(node: Node, source: &str) -> String {
        let base = node.start_byte();
        let mut bytes = source.as_bytes()[base..node.end_byte()].to_vec();
        for n in
            query::find_descendants_of_kinds(node, &["comment", "string_literal", "char_literal"])
        {
            let start = n.start_byte() - base;
            let end = (n.end_byte() - base).min(bytes.len());
            for b in &mut bytes[start..end] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
        }
        String::from_utf8(bytes).unwrap_or_default()
    }

    /// Detect an unbounded decode loop over an untrusted (blob/value-derived)
    /// pointer: a `while`/`for`/`do` loop that advances a tainted pointer (or
    /// feeds it to a varint reader) while chasing a terminator or continuation
    /// bit, with no dominating bound check (`p < end`, a counter `< len`, etc.).
    /// This is the ARR30-C false-negative family from the sqlite real-world audit:
    /// the rule formerly fired on bounded indices it misread and
    /// missed these genuine over-reads.
    fn check_unbounded_decode_loop(&self, loop_node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // Split the loop into its control text (everything except the body — the
        // `while`/`for` condition, the `for` update clause, and a `do`-while's
        // trailing condition) and the body itself.
        let body = match Self::loop_body_node(loop_node) {
            Some(b) => b,
            None => return violations,
        };
        let loop_text = Self::text_sans_comments_and_strings(*loop_node, source);
        let body_rel_start = body.start_byte() - loop_node.start_byte();
        let body_rel_end = body.end_byte() - loop_node.start_byte();
        let header = format!(
            "{}{}",
            &loop_text[..body_rel_start],
            &loop_text[body_rel_end..]
        );
        let body_text = loop_text[body_rel_start..body_rel_end].to_string();

        // Taint is scoped to the containing function. Memoize per function so
        // the scan runs once per function rather than once per loop.
        let func_node = match find_containing_function(loop_node) {
            Some(f) => f,
            None => return violations,
        };
        let func_key = func_node.start_byte();
        if !self.decode_taint_cache.borrow().contains_key(&func_key) {
            // Cheap pre-filter: only walk the function when its text mentions a
            // blob/value accessor at all, otherwise cache an empty set.
            let func_text = Self::text_sans_comments_and_strings(func_node, source);
            let tainted = if Self::text_calls_blob_accessor(&func_text) {
                self.collect_blob_tainted_pointers(&func_node, source)
            } else {
                HashSet::new()
            };
            self.decode_taint_cache
                .borrow_mut()
                .insert(func_key, tainted);
        }
        let cache = self.decode_taint_cache.borrow();
        let tainted = match cache.get(&func_key) {
            Some(t) if !t.is_empty() => t,
            _ => return violations,
        };

        // Candidate walked pointers: tainted pointers incremented in the loop, or
        // tainted pointers passed to a varint reader inside the loop body.
        let mut candidates: Vec<String> = Vec::new();
        let scan = format!("{}\n{}", header, body_text);
        for ptr in tainted {
            let incremented = scan.contains(&format!("{}++", ptr))
                || scan.contains(&format!("++{}", ptr))
                || scan.contains(&format!("{} +=", ptr))
                || scan.contains(&format!("{}+=", ptr));
            let in_varint = VARINT_READERS.iter().any(|r| {
                // crude arg check: "READER(...ptr..." where ptr is an early arg
                if let Some(pos) = scan.find(&format!("{}(", r)) {
                    let after = &scan[pos..];
                    let argstart = after.find('(').map(|i| pos + i).unwrap_or(pos);
                    let argend = after.find(')').map(|i| pos + i).unwrap_or(scan.len());
                    if argstart < argend {
                        return scan[argstart..argend]
                            .split(|c: char| !c.is_alphanumeric() && c != '_')
                            .any(|tok| tok == ptr);
                    }
                }
                false
            });
            if incremented || in_varint {
                candidates.push(ptr.clone());
            }
        }

        for ptr in candidates {
            if Self::pointer_walk_is_bounded(&ptr, &header, &body_text) {
                continue;
            }
            let start_point = loop_node.start_position();
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::High,
                message: format!(
                    "Unbounded decode loop over untrusted pointer '{}': the loop advances a pointer derived from blob/column bytes with no bound check before the read, allowing an out-of-bounds read.",
                    ptr
                ),
                file_path: String::new(),
                line: start_point.row + 1,
                column: start_point.column + 1,
                suggestion: Some(
                    "Bound the walk against the buffer extent (e.g. `while (p < end)`/`p + n <= end`) before dereferencing or decoding.".to_string(),
                ),
                ..Default::default()
            });
        }

        violations
    }

    /// The statement node that forms a loop's body (the compound/expression
    /// statement following the header), for `while`/`for`/`do` loops.
    fn loop_body_node<'a>(loop_node: &Node<'a>) -> Option<Node<'a>> {
        if let Some(body) = loop_node.child_by_field_name("body") {
            return Some(body);
        }
        // Fallback: last statement-like child.
        let mut found = None;
        for child in loop_node.child_nodes() {
            if matches!(
                child.kind(),
                "compound_statement" | "expression_statement" | "if_statement"
            ) {
                found = Some(child);
            }
        }
        found
    }

    /// True if the walk of `ptr` is bounded by a guard against an end pointer or
    /// a length counter, anywhere in the loop header or body. Conservative: any
    /// relational comparison in the header, a pointer-difference, an inequality
    /// of `ptr` itself against another expression, or a length countdown counts
    /// as "bounded" so we only fire on genuinely open-ended terminator chases.
    fn pointer_walk_is_bounded(ptr: &str, header: &str, body: &str) -> bool {
        // A relational operator in the header (e.g. `for (...; p < end; ...)`,
        // `while (n < len)`) is a bound. Note `*p != term` uses `!=`, not `<`/`>`,
        // so a pure terminator chase is not caught here.
        if header.contains('<') || header.contains('>') {
            return true;
        }
        let hay = format!("{}\n{}", header, body);
        // `ptr` itself (not `*ptr`) compared against another expression: pointer
        // bound such as `p != end`, `p == zEnd`, `p >= end`.
        for op in ["==", "!=", ">=", "<=", "<", ">"] {
            if hay.contains(&format!("{} {}", ptr, op)) || hay.contains(&format!("{}{}", ptr, op)) {
                // Exclude the dereference compare `*ptr != term`: that is the
                // terminator test, not a bound. We already keyed on the bare
                // identifier, so `*p` won't match `p ==` here.
                return true;
            }
            if hay.contains(&format!("{} {}", op, ptr)) {
                return true;
            }
        }
        // Pointer difference against another expression (`end - p`, `p - base`).
        if hay.contains(&format!("- {}", ptr))
            || hay.contains(&format!("{} -", ptr))
            || hay.contains(&format!("-{}", ptr))
        {
            return true;
        }
        false
    }

    /// Detect the param-decoder index over-read family (sqlite
    /// `kvvfsDecode` class). Target shape: a function whose input buffer is a
    /// `const char *` / `const unsigned char *` *parameter* (or a cast-alias of
    /// one) with no paired length parameter, walked inside a loop by an
    /// embedded-increment subscript (`a[++i]`, `a[i++]`) where the index is never
    /// relationally bounded against a length. Unlike the blob-accessor walk
    /// handled by [`Self::check_unbounded_decode_loop`], the bytes come straight
    /// from a parameter rather than a recognised accessor call.
    ///
    /// The plain NUL-terminated C-string walk (`while (*s) s++;`,
    /// `for (; s[i]; i++)`) is gated out two ways: its read sits in the loop
    /// *condition* (condition-guarded), and the embedded-increment subscript form
    /// is rare in that idiom.
    fn check_param_decode_overread(&self, loop_node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        let func_node = match find_containing_function(loop_node) {
            Some(f) => f,
            None => return violations,
        };
        let func_key = func_node.start_byte();
        // One finding per function: nested loops over the same buffer shouldn't
        // each emit.
        if self.param_decode_reported.borrow().contains(&func_key) {
            return violations;
        }

        if !self.param_decode_buf_cache.borrow().contains_key(&func_key) {
            let bufs = self.collect_param_decode_buffers(&func_node, source);
            self.param_decode_buf_cache
                .borrow_mut()
                .insert(func_key, bufs);
        }
        let cache = self.param_decode_buf_cache.borrow();
        let bufs = match cache.get(&func_key) {
            Some(b) if !b.is_empty() => b,
            _ => return violations,
        };

        // Split this loop into control text (condition / update) and body.
        let body = match Self::loop_body_node(loop_node) {
            Some(b) => b,
            None => return violations,
        };
        let loop_text = Self::text_sans_comments_and_strings(*loop_node, source);
        let body_rel_start = body.start_byte() - loop_node.start_byte();
        let body_rel_end = body.end_byte() - loop_node.start_byte();
        let header = format!(
            "{}{}",
            &loop_text[..body_rel_start],
            &loop_text[body_rel_end..]
        );

        let func_text = Self::text_sans_comments_and_strings(func_node, source);

        // Embedded-increment subscripts (`buf[++i]` / `buf[i++]`) on a candidate
        // buffer, attributed to the innermost enclosing loop so the same access
        // isn't double-reported by an outer loop.
        let mut hits: Vec<(String, String, tree_sitter::Point)> = Vec::new();
        Self::collect_embedded_increment_subscripts(&body, source, bufs, loop_node, &mut hits);

        for (buf, idx, point) in hits {
            // Condition-guarded read of this buffer (`while (buf[i])`) is the
            // caller-contract NUL/length walk — not an over-read.
            if header.contains(&format!("{}[", buf)) || header.contains(&format!("*{}", buf)) {
                continue;
            }
            // The index is bounded somewhere in the function (`i < n`, `n > i`).
            if Self::index_is_relationally_bounded(&idx, &func_text) {
                continue;
            }
            self.param_decode_reported.borrow_mut().insert(func_key);
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::High,
                message: format!(
                    "Unbounded index over-read of parameter buffer '{}': the loop advances index '{}' into a const-char* parameter (no length argument) with no bound check before the read, allowing an out-of-bounds read.",
                    buf, idx
                ),
                file_path: String::new(),
                line: point.row + 1,
                column: point.column + 1,
                suggestion: Some(
                    "Pass and check an explicit length for the input buffer (e.g. `i < nIn`) before indexing it.".to_string(),
                ),
                ..Default::default()
            });
            break;
        }

        violations
    }

    /// Collect the `const char *` / `const unsigned char *` parameters of
    /// `func_node` that have no paired length parameter (the immediately
    /// following parameter is not an integer scalar), plus any local pointer that
    /// is a cast-alias of such a parameter (`const unsigned char *aIn =
    /// (const unsigned char*)a;`).
    fn collect_param_decode_buffers(&self, func_node: &Node, source: &str) -> HashSet<String> {
        // Same length-unpaired `const char *` parameter scan the
        // interprocedural helper-overread summary needs; this call site wants
        // the names as a set and does not care about their positions.
        let mut bufs: HashSet<String> =
            Self::const_char_ptr_params_without_length(func_node, source)
                .into_iter()
                .map(|(name, _position)| name)
                .collect();

        if !bufs.is_empty() {
            // A couple of passes resolve `aIn = (cast)a; q = aIn;` chains.
            let mut changed = true;
            let mut guard = 0;
            while changed && guard < 3 {
                changed = false;
                guard += 1;
                Self::walk_collect_cast_aliases(func_node, source, &mut bufs, &mut changed);
            }
        }
        bufs
    }

    /// True if `text` (a non-pointer parameter declaration) names an integer
    /// scalar type — the shape of a length/count argument.
    fn type_text_is_int_scalar(text: &str) -> bool {
        const INT_TOKENS: &[&str] = &[
            "int",
            "long",
            "short",
            "size_t",
            "ssize_t",
            "unsigned",
            "int8_t",
            "int16_t",
            "int32_t",
            "int64_t",
            "uint8_t",
            "uint16_t",
            "uint32_t",
            "uint64_t",
            "intptr_t",
            "uintptr_t",
            "ptrdiff_t",
        ];
        INT_TOKENS.iter().any(|t| {
            text.split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|tok| tok == *t)
        })
    }

    /// Add to `bufs` any local pointer declared as a cast (or direct alias) of an
    /// existing candidate buffer (`const unsigned char *aIn = (cast)a;`).
    fn walk_collect_cast_aliases(
        node: &Node,
        source: &str,
        bufs: &mut HashSet<String>,
        changed: &mut bool,
    ) {
        for node in query::find_descendants_of_kind(*node, "init_declarator") {
            if let (Some(decl), Some(value)) = (
                node.child_by_field_name("declarator"),
                node.child_by_field_name("value"),
            ) {
                if let Some(inner) = Self::unwrap_to_identifier(&value, source) {
                    if bufs.contains(&inner) {
                        if let Some(name) = find_identifier_in_declarator(&decl, source) {
                            if !bufs.contains(&name) {
                                bufs.insert(name);
                                *changed = true;
                            }
                        }
                    }
                }
            }
        }
    }

    /// Unwrap casts / parentheses to the bare identifier they wrap, if any.
    fn unwrap_to_identifier(node: &Node, source: &str) -> Option<String> {
        match node.kind() {
            "identifier" => Some(source[node.start_byte()..node.end_byte()].to_string()),
            "cast_expression" => node
                .child_by_field_name("value")
                .and_then(|v| Self::unwrap_to_identifier(&v, source)),
            "parenthesized_expression" => {
                // The wrapped expression is the non-punctuation child.
                let mut found = None;
                for child in node.child_nodes() {
                    if child.is_named() {
                        found = Self::unwrap_to_identifier(&child, source);
                    }
                }
                found
            }
            _ => None,
        }
    }

    /// Walk `body`, collecting `(buffer, index_var, position)` for every
    /// `buf[++i]` / `buf[i++]` subscript whose `buf` is a candidate and whose
    /// innermost enclosing loop is `loop_node` (so an outer loop won't also claim
    /// it).
    fn collect_embedded_increment_subscripts(
        node: &Node,
        source: &str,
        bufs: &HashSet<String>,
        loop_node: &Node,
        out: &mut Vec<(String, String, tree_sitter::Point)>,
    ) {
        for node in query::find_descendants_of_kind(*node, "subscript_expression") {
            if let (Some(arg), Some(index)) = (
                node.child_by_field_name("argument"),
                node.child_by_field_name("index"),
            ) {
                if arg.kind() == "identifier" {
                    let buf = source[arg.start_byte()..arg.end_byte()].to_string();
                    if bufs.contains(&buf) && index.kind() == "update_expression" {
                        if let Some(operand) = index.child_by_field_name("argument") {
                            if operand.kind() == "identifier"
                                && Self::innermost_loop_of(&node)
                                    .map(|l| l.start_byte() == loop_node.start_byte())
                                    .unwrap_or(false)
                            {
                                let idx =
                                    source[operand.start_byte()..operand.end_byte()].to_string();
                                out.push((buf, idx, node.start_position()));
                            }
                        }
                    }
                }
            }
        }
    }

    /// The nearest enclosing `while`/`for`/`do` loop of `node`, if any.
    fn innermost_loop_of<'a>(node: &Node<'a>) -> Option<Node<'a>> {
        let mut cur = node.parent();
        while let Some(n) = cur {
            if matches!(
                n.kind(),
                "while_statement" | "for_statement" | "do_statement"
            ) {
                return Some(n);
            }
            cur = n.parent();
        }
        None
    }

    /// True if `idx` appears as a whole token next to a relational operator
    /// (`idx < n`, `n >= idx`) anywhere in `func_text` — i.e. the index is
    /// bounded against a length somewhere in the function.
    fn index_is_relationally_bounded(idx: &str, func_text: &str) -> bool {
        let e = regex::escape(idx);
        let pat = format!(r"(\b{0}\b\s*(<=?|>=?))|((<=?|>=?)\s*\b{0}\b)", e);
        regex::Regex::new(&pat)
            .map(|re| re.is_match(func_text))
            .unwrap_or(false)
    }

    /// Build the per-file interprocedural over-read summary: walk every
    /// `function_definition` in the translation unit and record, by function name,
    /// the positional indices of its `const char *` parameters that are walked
    /// unbounded. Only functions with at least one such parameter are stored.
    fn build_helper_overread_summary(
        &self,
        root: &Node,
        source: &str,
    ) -> HashMap<String, Vec<usize>> {
        let mut summary = HashMap::new();
        self.collect_overread_helpers(root, source, &mut summary);
        summary
    }

    fn collect_overread_helpers(
        &self,
        node: &Node,
        source: &str,
        out: &mut HashMap<String, Vec<usize>>,
    ) {
        if node.kind() == "function_definition" {
            if let Some(name) = self.get_function_name(node, source) {
                let indices = Self::helper_overread_param_indices(node, source);
                if !indices.is_empty() {
                    out.insert(name, indices);
                }
            }
        }
        for child in node.child_nodes() {
            self.collect_overread_helpers(&child, source, out);
        }
    }

    /// Positional indices of `const char *` parameters of `func_node` that are
    /// walked unbounded: indexed by an embedded-increment subscript (`p[i++]` /
    /// `p[++i]`) inside a loop whose index is never relationally bounded in the
    /// function body. Mirrors `check_param_decode_overread`'s over-read shape but
    /// (a) reports the *parameter position* for call-site mapping and (b) drops the
    /// condition-guard veto — the call-site taint gate in
    /// `check_overread_helper_callsite` supplies the precision instead.
    fn helper_overread_param_indices(func_node: &Node, source: &str) -> Vec<usize> {
        let candidates = Self::const_char_ptr_params_without_length(func_node, source);
        if candidates.is_empty() {
            return Vec::new();
        }
        let func_text = &source[func_node.start_byte()..func_node.end_byte()];
        let cand_names: HashSet<String> = candidates.iter().map(|(n, _)| n.clone()).collect();
        let mut overread: HashSet<String> = HashSet::new();
        Self::walk_param_overread(func_node, source, &cand_names, func_text, &mut overread);
        let mut out: Vec<usize> = candidates
            .iter()
            .filter(|(n, _)| overread.contains(n))
            .map(|(_, idx)| *idx)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Ordered `(name, position)` for each `const char *` parameter of `func_node`
    /// that has no paired length parameter (the next parameter is not an integer
    /// scalar). Position counts only `parameter_declaration` children, matching the
    /// positional index of named call-site arguments.
    ///
    /// The paired-length convention this encodes: a `(buf, len)` pair places
    /// the integer length immediately after the pointer, so a `const char *`
    /// not followed by an integer scalar is treated as length-unbounded.
    ///
    /// Single implementation of that scan for the file --
    /// `collect_param_decode_buffers` reuses it and discards the positions.
    fn const_char_ptr_params_without_length(
        func_node: &Node,
        source: &str,
    ) -> Vec<(String, usize)> {
        let declarator = match func_node.child_by_field_name("declarator") {
            Some(d) => d,
            None => return Vec::new(),
        };
        let param_list = match find_param_list_node(&declarator) {
            Some(p) => p,
            None => return Vec::new(),
        };
        // (name, is_const_char_ptr, is_int_scalar) per parameter, in order.
        let mut params: Vec<(Option<String>, bool, bool)> = Vec::new();
        for i in 0..param_list.child_count() {
            let param = match param_list.child(i) {
                Some(p) if p.kind() == "parameter_declaration" => p,
                _ => continue,
            };
            let text = &source[param.start_byte()..param.end_byte()];
            let is_ptr = text.contains('*');
            let is_ccp = is_ptr && text.contains("char") && text.contains("const");
            let is_int = !is_ptr && Self::type_text_is_int_scalar(text);
            let name = param
                .child_by_field_name("declarator")
                .and_then(|d| find_identifier_in_declarator(&d, source));
            params.push((name, is_ccp, is_int));
        }
        let mut out = Vec::new();
        for idx in 0..params.len() {
            let (name, is_ccp, _) = &params[idx];
            if !*is_ccp {
                continue;
            }
            if let Some(name) = name {
                let next_is_len = params.get(idx + 1).map(|p| p.2).unwrap_or(false);
                if !next_is_len {
                    out.push((name.clone(), idx));
                }
            }
        }
        out
    }

    /// Insert into `overread` any candidate buffer name indexed by an
    /// embedded-increment subscript (`buf[i++]` / `buf[++i]`) inside a loop whose
    /// index is never relationally bounded in `func_text`.
    fn walk_param_overread(
        node: &Node,
        source: &str,
        cand_names: &HashSet<String>,
        func_text: &str,
        overread: &mut HashSet<String>,
    ) {
        for node in query::find_descendants_of_kind(*node, "subscript_expression") {
            if let (Some(arg), Some(index)) = (
                node.child_by_field_name("argument"),
                node.child_by_field_name("index"),
            ) {
                if arg.kind() == "identifier" {
                    let buf = source[arg.start_byte()..arg.end_byte()].to_string();
                    if cand_names.contains(&buf)
                        && index.kind() == "update_expression"
                        && Self::innermost_loop_of(&node).is_some()
                    {
                        if let Some(operand) = index.child_by_field_name("argument") {
                            if operand.kind() == "identifier" {
                                let idx =
                                    source[operand.start_byte()..operand.end_byte()].to_string();
                                if !Self::index_is_relationally_bounded(&idx, func_text) {
                                    overread.insert(buf);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// The base pointer identifier of a call argument, stripping `+ offset`
    /// arithmetic, casts, and parentheses (`zOut + p->nPrefix` -> `zOut`,
    /// `(const unsigned char*)a` -> `a`).
    fn arg_base_identifier(node: &Node, source: &str) -> Option<String> {
        match node.kind() {
            "identifier" => Some(source[node.start_byte()..node.end_byte()].to_string()),
            "cast_expression" => node
                .child_by_field_name("value")
                .and_then(|v| Self::arg_base_identifier(&v, source)),
            "parenthesized_expression" => {
                let mut found = None;
                for child in node.child_nodes() {
                    if child.is_named() {
                        found = Self::arg_base_identifier(&child, source);
                    }
                }
                found
            }
            "binary_expression" => node
                .child_by_field_name("left")
                .and_then(|l| Self::arg_base_identifier(&l, source))
                .or_else(|| {
                    node.child_by_field_name("right")
                        .and_then(|r| Self::arg_base_identifier(&r, source))
                }),
            "pointer_expression" | "unary_expression" => node
                .child_by_field_name("argument")
                .and_then(|a| Self::arg_base_identifier(&a, source)),
            _ => None,
        }
    }

    /// Interprocedural over-read at a call site. When the callee is a
    /// helper that walks one of its `const char *` parameters unbounded (per the
    /// per-file `helper_overread_summary`) and the corresponding argument resolves
    /// — after stripping `+ offset` / casts — to a pointer tainted by a
    /// blob/value accessor in the *caller*, the call passes untrusted bytes into an
    /// unbounded read with no length argument. Canonical: nextchar.c
    /// `readUtf8(zOut + p->nPrefix, &cNext)` where `zOut = sqlite3_column_text(...)`.
    fn check_overread_helper_callsite(&self, call_node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // Callee must be a bare-identifier function with a known over-read summary.
        let callee = match call_node.child_by_field_name("function") {
            Some(f) if f.kind() == "identifier" => source[f.start_byte()..f.end_byte()].to_string(),
            _ => return violations,
        };
        let indices = match self
            .helper_overread_summary
            .borrow()
            .as_ref()
            .and_then(|s| s.get(&callee))
        {
            Some(v) if !v.is_empty() => v.clone(),
            _ => return violations,
        };

        // Positional (named) arguments at the call site.
        let arg_list = match call_node.child_by_field_name("arguments") {
            Some(a) => a,
            None => return violations,
        };
        let mut args: Vec<Node> = Vec::new();
        for child in arg_list.child_nodes() {
            if child.is_named() {
                args.push(child);
            }
        }

        // Caller-scope blob/value taint, memoized in the shared decode cache.
        let caller = match find_containing_function(call_node) {
            Some(f) => f,
            None => return violations,
        };
        let caller_key = caller.start_byte();
        if !self.decode_taint_cache.borrow().contains_key(&caller_key) {
            let func_text = &source[caller.start_byte()..caller.end_byte()];
            let tainted = if Self::text_calls_blob_accessor(func_text) {
                self.collect_blob_tainted_pointers(&caller, source)
            } else {
                HashSet::new()
            };
            self.decode_taint_cache
                .borrow_mut()
                .insert(caller_key, tainted);
        }
        let cache = self.decode_taint_cache.borrow();
        let tainted = match cache.get(&caller_key) {
            Some(t) if !t.is_empty() => t,
            _ => return violations,
        };

        for k in indices {
            let arg = match args.get(k) {
                Some(a) => a,
                None => continue,
            };
            let base = match Self::arg_base_identifier(arg, source) {
                Some(b) => b,
                None => continue,
            };
            if !tainted.contains(&base) {
                continue;
            }
            let point = call_node.start_position();
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::High,
                message: format!(
                    "Out-of-bounds read passing untrusted pointer '{}' to '{}': the callee walks this argument unbounded (no length argument), so bytes derived from a blob/column accessor are read past their extent.",
                    base, callee
                ),
                file_path: String::new(),
                line: point.row + 1,
                column: point.column + 1,
                suggestion: Some(
                    "Pass and enforce an explicit length/end for the buffer, or bound the helper's walk against the input extent.".to_string(),
                ),
                ..Default::default()
            });
            break;
        }

        violations
    }

    /// Check for malloc/calloc/realloc calls without proper NULL checks before pointer arithmetic
    /// Detects patterns where malloc() result is used in pointer arithmetic without NULL validation
    fn check_malloc_null_pointer_arithmetic(
        &self,
        func_node: &Node,
        source: &str,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // Track all malloc/calloc/realloc assignments and their variable names
        let mut malloc_vars: HashMap<String, usize> = HashMap::new(); // var_name -> line_number

        // First pass: find all malloc/calloc/realloc calls
        self.find_malloc_assignments(func_node, source, &mut malloc_vars);

        if malloc_vars.is_empty() {
            return violations; // No malloc calls, nothing to check
        }

        // Second pass: for each malloc variable, check if it has NULL check with return/exit
        for var_name in malloc_vars.keys() {
            let has_safe_null_check =
                self.has_safe_null_check_in_function(func_node, source, var_name);

            if !has_safe_null_check {
                // Third pass: find pointer arithmetic on this variable
                if let Some(violation_line) =
                    self.find_pointer_arithmetic_usage(func_node, source, var_name)
                {
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Pointer arithmetic on potentially NULL pointer '{}' from a heap allocator. \
                            No NULL check found before use at line {}.",
                            var_name, violation_line
                        ),
                        file_path: String::new(),
                        line: violation_line,
                        column: 1,
                        suggestion: Some(format!(
                            "Add NULL check: if ({} == NULL) {{ /* handle error */ }}",
                            var_name
                        )),
                        ..Default::default()
                    });
                }
            }
        }

        violations
    }

    /// Whether `value` is a call to a heap allocator (malloc/calloc/
    /// realloc/aligned_alloc/strdup/strndup), unwrapping a leading cast
    /// (`(char *)malloc(n)`) if present. Matched against the callee
    /// identifier node, not the RHS's raw text, so a string-literal
    /// initializer like `char *msg = "malloc(10) failed";` can't be
    /// mistaken for an allocation.
    ///
    /// Only feeds `check_malloc_null_pointer_arithmetic`'s NULL-check-
    /// before-pointer-arithmetic tracking here, not any numeric-size
    /// extraction — so widening from the original malloc/calloc/realloc-only
    /// list to the shared `call_roles::is_allocator_call` set
    /// is a plain recall improvement: `aligned_alloc`/`strdup`/`strndup`
    /// can also return NULL and are equally subject to the same
    /// missing-NULL-check bug.
    fn is_alloc_call(value: &Node, source: &str) -> bool {
        let value = match value.kind() {
            "cast_expression" => value.child_by_field_name("value").unwrap_or(*value),
            _ => *value,
        };
        value.kind() == "call_expression"
            && value.child_by_field_name("function").is_some_and(|f| {
                call_roles::is_allocator_call(&source[f.start_byte()..f.end_byte()])
            })
    }

    /// Find all malloc/calloc/realloc assignments in a function
    fn find_malloc_assignments(
        &self,
        node: &Node,
        source: &str,
        malloc_vars: &mut HashMap<String, usize>,
    ) {
        // Check current node for malloc assignment
        if node.kind() == "declaration" {
            for child in node.child_nodes() {
                if child.kind() == "init_declarator" {
                    if child
                        .child_by_field_name("value")
                        .is_some_and(|v| Self::is_alloc_call(&v, source))
                    {
                        if let Some(var_name) = self.extract_assignment_lhs(node, source) {
                            let line = node.start_position().row + 1;
                            malloc_vars.insert(var_name, line);
                        }
                    }
                    break;
                }
            }
        } else if node.kind() == "assignment_expression" {
            if node
                .child_by_field_name("right")
                .is_some_and(|r| Self::is_alloc_call(&r, source))
            {
                if let Some(var_name) = self.extract_assignment_lhs(node, source) {
                    let line = node.start_position().row + 1;
                    malloc_vars.insert(var_name, line);
                }
            }
        }

        // Recursively check children
        for child in node.child_nodes() {
            self.find_malloc_assignments(&child, source, malloc_vars);
        }
    }

    /// Extract the left-hand side variable name from an assignment
    fn extract_assignment_lhs(&self, node: &Node, source: &str) -> Option<String> {
        // For declaration: char *buffer = malloc(...)
        if node.kind() == "declaration" {
            for child in node.child_nodes() {
                if child.kind() == "init_declarator" {
                    // Get the declarator (left side)
                    if let Some(declarator) = child.child(0) {
                        let name = get_identifier_from_declarator(&declarator, source);
                        return if name.is_empty() { None } else { Some(name) };
                    }
                }
            }
        }

        // For assignment_expression: buffer = malloc(...)
        if node.kind() == "assignment_expression" {
            if let Some(lhs) = node.child(0) {
                if lhs.kind() == "identifier" {
                    return Some(source[lhs.start_byte()..lhs.end_byte()].to_string());
                }
            }
        }

        None
    }

    /// Check if there's a safe NULL check (with return/exit) for the given variable in the function
    fn has_safe_null_check_in_function(
        &self,
        func_node: &Node,
        source: &str,
        var_name: &str,
    ) -> bool {
        self.find_safe_null_check(func_node, source, var_name)
    }

    /// Recursively search for NULL check
    /// A NULL check is considered safe if it exists, even without explicit return/exit
    /// The presence of the check indicates awareness of the NULL possibility
    fn find_safe_null_check(&self, node: &Node, source: &str, var_name: &str) -> bool {
        // Check if this is an if statement with NULL check
        if node.kind() == "if_statement" {
            if let Some(condition) = node.child_by_field_name("condition") {
                if Self::condition_has_null_check(&condition, source, var_name) {
                    return true; // NULL check found - considered safe
                }
            }
        }

        // Recursively check children
        for child in node.child_nodes() {
            if self.find_safe_null_check(&child, source, var_name) {
                return true;
            }
        }

        false
    }

    /// Whether `condition` checks `var_name` for NULL: `var == NULL`,
    /// `NULL == var`, `var != NULL`, `NULL != var`, or `!var`. Matched
    /// against the comparison's own operand nodes, not the condition's raw
    /// text, so a comment or string literal mentioning the variable name
    /// can't fake a check that isn't actually there.
    fn condition_has_null_check(condition: &Node, source: &str, var_name: &str) -> bool {
        let is_var = |n: &Node| {
            n.kind() == "identifier" && &source[n.start_byte()..n.end_byte()] == var_name
        };
        // `NULL` is its own dedicated node kind ("null") in tree-sitter-c,
        // not an `identifier` — plus a defensive fallback for a
        // project-defined `NULL` macro that resolves to a plain identifier.
        let is_null = |n: &Node| {
            n.kind() == "null"
                || (n.kind() == "identifier" && &source[n.start_byte()..n.end_byte()] == "NULL")
        };

        let has_binary_null_check =
            query::find_descendants_of_kind(*condition, "binary_expression")
                .iter()
                .any(|cmp| {
                    let is_eq_or_neq = cmp.child_by_field_name("operator").is_some_and(|o| {
                        matches!(&source[o.start_byte()..o.end_byte()], "==" | "!=")
                    });
                    let (Some(left), Some(right)) = (
                        cmp.child_by_field_name("left"),
                        cmp.child_by_field_name("right"),
                    ) else {
                        return false;
                    };
                    is_eq_or_neq
                        && ((is_var(&left) && is_null(&right))
                            || (is_null(&left) && is_var(&right)))
                });
        if has_binary_null_check {
            return true;
        }

        query::find_descendants_of_kind(*condition, "unary_expression")
            .iter()
            .any(|u| {
                u.child_by_field_name("operator")
                    .is_some_and(|o| &source[o.start_byte()..o.end_byte()] == "!")
                    && u.child_by_field_name("argument")
                        .is_some_and(|a| is_var(&a))
            })
    }

    /// Find pointer arithmetic usage of the given variable
    /// Returns the line number where pointer arithmetic is used, or None
    fn find_pointer_arithmetic_usage(
        &self,
        node: &Node,
        source: &str,
        var_name: &str,
    ) -> Option<usize> {
        let is_var = |n: &Node| {
            n.kind() == "identifier" && &source[n.start_byte()..n.end_byte()] == var_name
        };

        // `var + offset` / `offset + var` — matched against the binary `+`
        // operator's own operand nodes, not the enclosing span's raw text,
        // so this can't collide with an unrelated `== NULL`/`!= NULL` check
        // elsewhere in the same (possibly large) enclosing node.
        if node.kind() == "binary_expression" {
            let is_plus = node
                .child_by_field_name("operator")
                .is_some_and(|o| &source[o.start_byte()..o.end_byte()] == "+");
            if is_plus {
                let involves_var = [
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ]
                .into_iter()
                .flatten()
                .any(|side| is_var(&side));
                if involves_var {
                    return Some(node.start_position().row + 1);
                }
            }
        }

        // `var += offset`
        if node.kind() == "assignment_expression" {
            let is_plus_eq = node
                .child_by_field_name("operator")
                .is_some_and(|o| &source[o.start_byte()..o.end_byte()] == "+=");
            if is_plus_eq && node.child_by_field_name("left").is_some_and(|l| is_var(&l)) {
                return Some(node.start_position().row + 1);
            }
        }

        // Recursively check children
        for child in node.child_nodes() {
            if let Some(line) = self.find_pointer_arithmetic_usage(&child, source, var_name) {
                return Some(line);
            }
        }

        None
    }

    /// Find all structs with flexible array members
    /// Returns HashMap of struct_name -> flexible_member_name
    fn find_flexible_array_structs(&self, root: &Node, source: &str) -> HashMap<String, String> {
        let mut flexible_structs = HashMap::new();
        self.collect_flexible_array_structs(root, source, &mut flexible_structs);
        flexible_structs
    }

    /// Of `flexible_array_structs` (struct name -> its trailing flexible/
    /// struct-hack member name), return the member names whose owning
    /// struct is allocated somewhere in the file with a
    /// `sizeof(struct X) + N * sizeof(elem)`-style expression that reserves
    /// *extra* space beyond the struct itself -- proof that the member's
    /// real element count lives at the allocation site, not its declared
    /// size. Both a direct literal-arithmetic size expression
    /// and one hidden behind a file-local function-like macro (e.g. a
    /// `SZ(n)` wrapper) are recognized: the macro case is resolved via
    /// `macro_expand::expand_invocation` before pattern-matching, since
    /// `buffer_size`'s parsers only ever see literal text.
    fn find_variable_sized_flexible_members(
        &self,
        source: &str,
        flexible_array_structs: &HashMap<String, String>,
        function_macros: &HashMap<String, FunctionMacro>,
    ) -> HashSet<String> {
        let mut result = HashSet::new();
        for (struct_name, member_name) in flexible_array_structs {
            if Self::struct_has_variable_sized_alloc(source, struct_name, member_name)
                || function_macros.values().any(|m| {
                    Self::text_reserves_extra_space_for_struct(&m.body, struct_name, member_name)
                })
            {
                result.insert(member_name.clone());
            }
        }
        result
    }

    /// Does the file's source text (or, via the `function_macros` check in
    /// `find_variable_sized_flexible_members`, a macro body) reserve extra
    /// space for `struct_name`'s trailing flexible/struct-hack member
    /// `member_name`, via either the `sizeof(struct struct_name) +
    /// N*sizeof(elem)` idiom or the `offsetof(struct_name, member_name) +
    /// N*sizeof(elem)` idiom (the latter is how real-world code -- e.g.
    /// sqlite's FTS3/FTS5 code, an earlier fix's corpus -- actually computes this
    /// size, since it doesn't depend on the compiler's struct padding)?
    ///
    /// Deliberately a whole-file text scan rather than tracing the
    /// allocation call's argument expression: the size computation is
    /// commonly one indirection removed from the call itself (stored in a
    /// local `nByte = sizeof(struct X) + n*sizeof(elem)` and only the local
    /// passed to the allocator), or hidden entirely inside a `SZ(N)`-style
    /// macro's *body* (checked separately against `function_macros`, since
    /// the macro is usually defined once per struct and reused generically
    /// without repeating the struct name at each call site). A pattern this
    /// distinctive (`sizeof`/`offsetof` naming this exact struct, plus
    /// extra arithmetic) essentially only ever appears in the
    /// struct-hack-allocation context, so a plain text match is a safe,
    /// low-risk proxy for "is this struct actually allocated this way
    /// somewhere" without needing to prove the call site itself.
    fn struct_has_variable_sized_alloc(source: &str, struct_name: &str, member_name: &str) -> bool {
        Self::text_reserves_extra_space_for_struct(source, struct_name, member_name)
    }

    /// Does `text` contain `sizeof(struct_name)`/`sizeof(struct
    /// struct_name)`, or `offsetof(struct_name, member_name)`, *plus*
    /// additional arithmetic -- i.e. more than just the bare struct size or
    /// bare offset, proving extra space was reserved for a trailing
    /// flexible/struct-hack member? `offsetof` is the more common
    /// real-world idiom (it doesn't depend on the compiler's struct
    /// padding); `sizeof` is the simpler/older one.
    fn text_reserves_extra_space_for_struct(
        text: &str,
        struct_name: &str,
        member_name: &str,
    ) -> bool {
        let sizeof_pattern = format!(
            r"sizeof\s*\(\s*(struct\s+)?{}\s*\)",
            regex::escape(struct_name)
        );
        let offsetof_pattern = format!(
            r"offsetof\s*\(\s*{}\s*,\s*{}\s*\)",
            regex::escape(struct_name),
            regex::escape(member_name)
        );
        for pattern in [&sizeof_pattern, &offsetof_pattern] {
            let Ok(re) = regex::Regex::new(pattern) else {
                continue;
            };
            for m in re.find_iter(text) {
                // The bare match alone (modulo surrounding whitespace/
                // parens on its own line/statement) just accounts for the
                // struct itself -- no extra space. `+`/`*` immediately
                // adjacent (outside the match) is the "+ N * sizeof(elem)"
                // extra term that proves this is a struct-hack allocation.
                let after = text[m.end()..].trim_start();
                let before = text[..m.start()].trim_end();
                let adjacent_op = |s: &str, front: bool| {
                    let c = if front {
                        s.chars().next()
                    } else {
                        s.chars().next_back()
                    };
                    matches!(c, Some('+') | Some('*'))
                };
                if adjacent_op(after, true) || adjacent_op(before, false) {
                    return true;
                }
            }
        }
        false
    }

    /// Recursively collect structs with flexible array members
    fn collect_flexible_array_structs(
        &self,
        node: &Node,
        source: &str,
        flexible_structs: &mut HashMap<String, String>,
    ) {
        // Look for struct_specifier nodes
        if node.kind() == "struct_specifier" {
            // Try to extract struct name and check for flexible array member
            if let Some(name_node) = node.child_by_field_name("name") {
                let struct_name = &source[name_node.start_byte()..name_node.end_byte()];

                // Check if struct has a field_declaration_list
                if let Some(body_node) = node.child_by_field_name("body") {
                    // Look for last field - if it's an array with no size, it's flexible
                    if let Some(flexible_member) =
                        self.find_flexible_array_member(&body_node, source)
                    {
                        flexible_structs.insert(struct_name.to_string(), flexible_member);
                    }
                }
            }
        }

        // Recursively check children
        for child in node.child_nodes() {
            self.collect_flexible_array_structs(&child, source, flexible_structs);
        }
    }

    /// Find flexible array member in a struct body (field_declaration_list)
    /// Returns the member name if found
    fn find_flexible_array_member(&self, body_node: &Node, source: &str) -> Option<String> {
        // Get the last field_declaration
        let mut last_field = None;
        for child in body_node.child_nodes() {
            if child.kind() == "field_declaration" {
                last_field = Some(child);
            }
        }

        // Check if last field is a flexible array (array with no size)
        if let Some(field) = last_field {
            let field_text = &source[field.start_byte()..field.end_byte()];

            // Flexible array pattern: identifier[] with no size (C99);
            // identifier[1] (the pre-C99 "struct hack" idiom -- a literal
            // size of exactly 1 as the trailing field); or identifier[NAME]
            // where NAME's own spelling names it as a flexible-array-size
            // macro (e.g. sqlite's `FLEXARRAY`, which expands to nothing
            // under C99 or `1` otherwise -- aurora-lint has no preprocessor, so the
            // bracket contents are seen as a bare, unresolved identifier
            // either way). All three are the same "real size lives at the
            // allocation site, not the declaration" pattern.
            if let Some(open_pos) = field_text.rfind('[') {
                if let Some(close_rel) = field_text[open_pos..].find(']') {
                    let inside = field_text[open_pos + 1..open_pos + close_rel].trim();
                    let is_flexible_size = inside.is_empty()
                        || inside == "1"
                        || (inside
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                            && inside
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                            && inside.to_ascii_uppercase().contains("FLEX"));
                    if is_flexible_size {
                        let before_bracket = &field_text[..open_pos];
                        if let Some(identifier) = before_bracket.split_whitespace().last() {
                            return Some(identifier.trim_end_matches('[').to_string());
                        }
                    }
                }
            }
        }

        None
    }

    /// Find identifier in a node
    #[allow(dead_code)]
    fn find_identifier_in_node(&self, node: &Node, source: &str) -> Option<String> {
        if node.kind() == "identifier" {
            return Some(source[node.start_byte()..node.end_byte()].to_string());
        }

        // Recursively check children
        for child in node.child_nodes() {
            if let Some(id) = self.find_identifier_in_node(&child, source) {
                return Some(id);
            }
        }

        None
    }

    /// Check for insufficient malloc of flexible array structs
    /// Detects pointer arithmetic on flexible array members
    fn check_flexible_array_malloc(
        &self,
        func_node: &Node,
        source: &str,
        flexible_array_structs: &HashMap<String, String>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        if flexible_array_structs.is_empty() {
            return violations; // No flexible array structs
        }

        // Find ALL pointer arithmetic on flexible array members
        // (This is suspicious because it requires proper allocation)
        for (struct_name, member_name) in flexible_array_structs {
            if let Some(violation_line) =
                self.find_any_flexible_member_arithmetic(func_node, source, member_name)
            {
                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Pointer arithmetic on flexible array member '{}'. \
                        Ensure struct '{}' is allocated with extra space: malloc(sizeof(struct {}) + n * sizeof(...))",
                        member_name, struct_name, struct_name
                    ),
                    file_path: String::new(),
                    line: violation_line,
                    column: 1,
                    suggestion: Some(format!(
                        "Verify allocation includes space for flexible array: malloc(sizeof(struct {}) + array_size * sizeof(element))",
                        struct_name
                    )),
                    ..Default::default()
                });
            }
        }

        violations
    }

    /// Find a while loop whose condition walks the flexible array member
    /// `member_name` with `++`/`--` -- the unsafe pattern when the member's
    /// real extent lives at the allocation site rather than in its declared
    /// size. Pattern: `while (first++ != last)` over `s->buf`.
    ///
    /// The loop must actually walk the member, either by name or through a
    /// local initialized from it (`const char *first = s->buf;`). This
    /// function used to ignore the member entirely (its parameter was named
    /// `_member_name`) and return the line of ANY while loop with `++` or
    /// `--` in its condition, anywhere in the function. Since the caller asks
    /// once per flexible-array struct in the file, one such loop produced one
    /// finding per struct -- all at that same line, each naming a struct and
    /// member the line does not mention. In sqlite's fts5_index.c the loop
    /// was `while( *p++ & 0x80 );`, an unrelated varint skip, credited to
    /// five different structs at once.
    fn find_any_flexible_member_arithmetic(
        &self,
        node: &Node,
        source: &str,
        member_name: &str,
    ) -> Option<usize> {
        // Members are recorded as written in the declarator, so a pointer
        // member arrives spelled `*apTombstone`; access sites spell the bare
        // name.
        let member = member_name.trim_start_matches('*').trim();
        if member.is_empty() {
            return None;
        }
        let walk_names = Self::member_walk_names(node, source, member);
        self.find_member_walk_loop(node, source, &walk_names)
    }

    /// The names by which this function can walk `member`: the member itself,
    /// plus every local whose initializer mentions it (`const char *first =
    /// s->buf;` makes `first` a cursor into the member).
    fn member_walk_names(node: &Node, source: &str, member: &str) -> HashSet<String> {
        let mut names = HashSet::new();
        names.insert(member.to_string());
        for init in query::find_descendants_of_kind(*node, "init_declarator") {
            let Some(value) = init.child_by_field_name("value") else {
                continue;
            };
            if !Self::text_mentions_word(get_node_text(&value, source), member) {
                continue;
            }
            let Some(declarator) = init.child_by_field_name("declarator") else {
                continue;
            };
            let name = get_identifier_from_declarator(&declarator, source);
            if !name.is_empty() {
                names.insert(name);
            }
        }
        names
    }

    /// True when `text` contains `word` as a whole identifier rather than as
    /// a substring of a longer name.
    fn text_mentions_word(text: &str, word: &str) -> bool {
        text.split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|w| w == word)
    }

    /// Recursive search for a while loop whose condition increments or
    /// decrements one of `walk_names`.
    fn find_member_walk_loop(
        &self,
        node: &Node,
        source: &str,
        walk_names: &HashSet<String>,
    ) -> Option<usize> {
        if node.kind() == "while_statement" {
            if let Some(condition_node) = node.child_by_field_name("condition") {
                let condition_text =
                    &source[condition_node.start_byte()..condition_node.end_byte()];

                // Both are required: the finding names the member, so a loop
                // that never touches it is not evidence about it.
                if (condition_text.contains("++") || condition_text.contains("--"))
                    && walk_names
                        .iter()
                        .any(|name| Self::text_mentions_word(condition_text, name))
                {
                    return Some(node.start_position().row + 1);
                }
            }
        }

        // Recursively check children
        for child in node.child_nodes() {
            if let Some(line) = self.find_member_walk_loop(&child, source, walk_names) {
                return Some(line);
            }
        }

        None
    }

    /// Find the function_declarator node within a function_definition
    /// Handles both direct children and nested cases (e.g., pointer return types)
    fn find_function_declarator<'a>(&self, func_def_node: &'a Node) -> Option<Node<'a>> {
        for child in func_def_node.child_nodes() {
            if child.kind() == "function_declarator" {
                return Some(child);
            } else if child.kind() == "pointer_declarator" {
                // For pointer return types like int *f(...), the function_declarator is nested
                for nested in child.child_nodes() {
                    if nested.kind() == "function_declarator" {
                        return Some(nested);
                    }
                }
            }
        }
        None
    }

    /// Extract operands from binary expression (e.g., "buffer + offset")
    /// Returns (left_operand, right_operand) if both are identifiers
    fn extract_binary_expr_operands(&self, node: &Node, source: &str) -> Option<(String, String)> {
        // Look for pattern: identifier + identifier
        let mut left_name = None;
        let mut right_name = None;
        let mut found_plus = false;

        for child in node.child_nodes() {
            match child.kind() {
                "identifier" if left_name.is_none() => {
                    left_name = Some(source[child.start_byte()..child.end_byte()].to_string());
                }
                "+" => {
                    found_plus = true;
                }
                "identifier" if found_plus && right_name.is_none() => {
                    right_name = Some(source[child.start_byte()..child.end_byte()].to_string());
                }
                _ => {}
            }
        }

        if let (Some(left), Some(right)) = (left_name, right_name) {
            Some((left, right))
        } else {
            None
        }
    }

    /// Check if a function parameter has a lower bound check (>= 0 or > -1)
    fn has_lower_bound_check(&self, func_node: &Node, param_name: &str, source: &str) -> bool {
        let func_text = Self::text_sans_comments_and_strings(*func_node, source);
        // \b-anchored so a short param name can't match as a substring of an
        // unrelated longer identifier.
        let param_b = format!(r"\b{}\b", regex::escape(param_name));

        // Look for patterns like: if (param >= 0) or if (param > -1) or if (0 <= param)
        let lower_bound_patterns = [
            format!(r"{}\s*>=\s*0", param_b),
            format!(r"{}\s*>\s*-1", param_b),
            format!(r"0\s*<=\s*{}", param_b),
        ];

        for pattern in &lower_bound_patterns {
            if let Ok(re) = regex::Regex::new(pattern) {
                if re.is_match(&func_text) {
                    return true;
                }
            }
        }

        false
    }

    /// Extract pointer arithmetic information from assignment
    fn extract_pointer_arithmetic(
        &self,
        node: &Node,
        source: &str,
    ) -> Option<(String, OffsetValue)> {
        let text = &source[node.start_byte()..node.end_byte()];

        // Pattern: ptr += offset
        if text.contains("+=") {
            let parts: Vec<&str> = text.split("+=").collect();
            if parts.len() == 2 {
                let ptr_name = parts[0].trim().to_string();
                let offset_str = parts[1].trim().trim_end_matches(';');

                let offset = if let Ok(const_val) = offset_str.parse::<usize>() {
                    OffsetValue::Constant(const_val)
                } else {
                    OffsetValue::Variable(offset_str.to_string())
                };

                return Some((ptr_name, offset));
            }
        }

        // Pattern: ptr = ptr + offset
        if text.contains('=') && text.contains('+') {
            let parts: Vec<&str> = text.split('=').collect();
            if parts.len() == 2 {
                let ptr_name = parts[0].trim().to_string();
                let rhs = parts[1].trim();

                if rhs.starts_with(&ptr_name) && rhs.contains('+') {
                    let offset_parts: Vec<&str> = rhs.split('+').collect();
                    if offset_parts.len() == 2 {
                        let offset_str = offset_parts[1].trim().trim_end_matches(';');

                        let offset = if let Ok(const_val) = offset_str.parse::<usize>() {
                            OffsetValue::Constant(const_val)
                        } else {
                            OffsetValue::Variable(offset_str.to_string())
                        };

                        return Some((ptr_name, offset));
                    }
                }
            }
        }

        None
    }

    /// Check if assignment is pointer arithmetic
    fn is_pointer_arithmetic_assignment(&self, node: &Node, source: &str) -> bool {
        let text = &source[node.start_byte()..node.end_byte()];
        text.contains("+=") || (text.contains('=') && text.contains('+'))
    }
}

impl Arr30C {
    /// Internal recursive check function that carries buffer_info through the tree
    fn check_with_buffer_info(
        &self,
        node: &Node,
        source: &str,
        buffer_info: &HashMap<String, BufferInfo>,
        aliases: &HashMap<String, PointerAlias>,
        function_macros: &HashMap<String, FunctionMacro>,
        flexible_array_structs: &HashMap<String, String>, // struct_name -> flexible_member_name
        macro_constants: &HashMap<String, i64>, // macro_name -> value (for loop bound resolution)
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // Clone the maps to allow modification during traversal
        let mut local_buffers = buffer_info.clone();
        let mut local_aliases = aliases.clone();

        // Check multiple violation patterns BEFORE extracting declarations
        // This ensures we use the parent's context for checking this node
        match node.kind() {
            "subscript_expression" => {
                violations.extend(self.check_array_subscript(
                    node,
                    source,
                    &local_buffers,
                    &local_aliases,
                    macro_constants,
                ));
            }
            "assignment_expression" if self.is_pointer_arithmetic_assignment(node, source) => {
                violations.extend(self.check_pointer_arithmetic(
                    node,
                    source,
                    &local_buffers,
                    &local_aliases,
                ));
            }
            "call_expression" => {
                violations.extend(self.check_dangerous_function_call(node, source, &local_buffers));
                violations.extend(self.check_macro_invocation(
                    node,
                    source,
                    &local_buffers,
                    function_macros,
                ));
                // Interprocedural over-read: a tainted (blob/value-derived)
                // pointer passed into a helper that walks the matching param
                // unbounded, with no length argument.
                violations.extend(self.check_overread_helper_callsite(node, source));
            }
            "return_statement" => {
                // Check for pointer arithmetic in return statements like: return buffer + offset
                violations.extend(self.check_return_pointer_arithmetic(
                    node,
                    source,
                    &local_buffers,
                    &local_aliases,
                ));
            }
            "while_statement" => {
                // Check for unbounded pointer increment in while loops
                violations.extend(self.check_while_loop_pointer_increment(
                    node,
                    source,
                    &local_buffers,
                ));
                // Taint-gated unbounded decode-loop over untrusted blob/column
                // bytes.
                violations.extend(self.check_unbounded_decode_loop(node, source));
                // Param-decoder index over-read: const-char* parameter walked by
                // an embedded-increment subscript with no length bound.
                violations.extend(self.check_param_decode_overread(node, source));
            }
            "for_statement" | "do_statement" => {
                violations.extend(self.check_unbounded_decode_loop(node, source));
                violations.extend(self.check_param_decode_overread(node, source));
            }
            "function_definition" => {
                // An earlier fix: reset to the file-scope-only base (globals,
                // struct/union member arrays, typedef-array members) rather
                // than additively prescanning onto whatever buffer state
                // was inherited from the parent scope — that inherited
                // state may hold a *different* function's same-named local
                // buffer (e.g. two functions each with their own `char
                // buf[N]` of different sizes), which would otherwise leak
                // into this function's violation messages (wrong size,
                // wrong allocation_line). Then pre-scan just this
                // function's own body for its own buffer declarations and
                // malloc assignments, so buffers allocated in nested scopes
                // (if-blocks, loops) are visible to sibling scopes for
                // overflow checks — scoped to this function alone.
                local_buffers = self.global_scope_buffers.borrow().clone();
                // An earlier fix: a parameter's name (e.g. `buf`) can collide with
                // an unrelated global-scope buffer of the same name -- a
                // struct/union member array, a typedef-array member, or a
                // global variable declared in a completely different part of
                // the file. No source in this file ever legitimately inserts
                // a *parameter*'s own size into `buffers` (only "declaration"
                // nodes are tracked, never "parameter_declaration"), so any
                // hit under a parameter's name here is always that
                // collision, not real size info for the parameter -- e.g.
                // hostap's `wpas_p2ps_get_feat_cap_str(char *buf, ...)` was
                // linked to an unrelated struct's `u8 buf[0]` flexible-array
                // member from a different function entirely. Strip those
                // names from the base map before layering this function's
                // own local declarations back on, so a real local buffer
                // that happens to shadow a parameter name (rare, but valid
                // C) is still tracked correctly.
                // An old-style definition names its parameters in an
                // identifier list, `void f(grid) int grid[][4]; {...}`.
                let old_style =
                    crate::utility::cert_c::ast_utils::old_style_parameter_names(node, source);
                for param_name in collect_param_names(node, source)
                    .into_iter()
                    .chain(old_style.iter().map(|name| name.to_string()))
                {
                    let rows = Self::dimension_key(&param_name, 1);
                    local_buffers.retain(|key, _| key != &param_name && !key.starts_with(&rows));
                }
                // A parameter's own rows are its declaration's: in
                // `int pa[][4]` and `int (*pa)[4]` the parameter is a pointer
                // to rows of four (C11 6.7.6.3p7 adjusts only the outermost
                // array), so `pa[0][4]` is past its row as surely as a
                // local's would be.
                if let Some(parameters) =
                    crate::utility::cert_c::ast_utils::own_function_declarator(node)
                        .and_then(|declarator| declarator.child_by_field_name("parameters"))
                {
                    for parameter in parameters.named_children(&mut parameters.walk()) {
                        if parameter.kind() == "parameter_declaration" {
                            self.extract_multidimensional_buffers(
                                &parameter,
                                source,
                                &mut local_buffers,
                                macro_constants,
                            );
                        }
                    }
                }
                // An old-style definition declares them in the list before
                // its body, and an array there is adjusted the same way
                // (C11 6.9.1p10).
                if !old_style.is_empty() {
                    for declaration in
                        crate::utility::cert_c::ast_utils::old_style_parameter_declarations(node)
                    {
                        self.extract_multidimensional_buffers(
                            &declaration,
                            source,
                            &mut local_buffers,
                            macro_constants,
                        );
                    }
                }
                if let Some(body) = node.child_by_field_name("body") {
                    let typedefs = self.cached_typedefs.borrow();
                    self.extract_buffers_from_ast(
                        &body,
                        source,
                        &mut local_buffers,
                        &typedefs,
                        macro_constants,
                        true,
                    );
                }
                // Check for malloc/calloc/realloc without proper NULL checks
                violations.extend(self.check_malloc_null_pointer_arithmetic(node, source));
                // Check for insufficient malloc of flexible array structs
                violations.extend(self.check_flexible_array_malloc(
                    node,
                    source,
                    flexible_array_structs,
                ));
            }
            _ => {}
        }

        // Recursively check children, accumulating declarations as we go
        // This ensures declarations are visible to subsequent siblings
        for child in node.child_nodes() {
            self.update_local_state_from_child(
                &child,
                source,
                &mut local_buffers,
                &mut local_aliases,
            );

            // Recursively check this child with the accumulated context
            violations.extend(self.check_with_buffer_info(
                &child,
                source,
                &local_buffers,
                &local_aliases,
                function_macros,
                flexible_array_structs,
                macro_constants,
            ));
        }

        violations
    }

    /// Update `local_buffers`/`local_aliases` with any declaration, malloc/realloc
    /// assignment, or simple pointer-alias assignment carried by `child`, so a
    /// sibling visited later in the same `check_with_buffer_info` recursion sees it.
    fn update_local_state_from_child(
        &self,
        child: &Node,
        source: &str,
        local_buffers: &mut HashMap<String, BufferInfo>,
        local_aliases: &mut HashMap<String, PointerAlias>,
    ) {
        // An alias recorded before this child holds on every path past it
        // only if the child gives the pointer no other value; otherwise it
        // is partial. One the whole-file pass made (keyed by function)
        // needs no such check: it holds on every path.
        for (key, alias) in local_aliases.iter_mut() {
            if !alias.partial && !key.contains('\0') && Self::may_rebind(child, alias, source) {
                alias.partial = true;
            }
        }

        // Extract declarations from this child if it's a declaration node
        if child.kind() == "declaration" {
            if let Some(new_buffer) = self.extract_buffer_from_declaration(child, source) {
                // Only insert if not already tracked (line-based analysis takes precedence for realloc tracking)
                if !local_buffers.contains_key(&new_buffer.name) {
                    local_buffers.insert(new_buffer.name.clone(), new_buffer);
                }
            }
            if let Some(new_alias) =
                self.extract_alias_from_declaration(child, source, local_buffers)
            {
                let site = query::find_first_descendant(*child, |n| {
                    n.kind() == "identifier" && get_node_text(&n, source) == new_alias.alias_name
                });
                if let Some(alias) =
                    site.and_then(|site| Self::alias_from_here(&site, new_alias.clone(), source))
                {
                    local_aliases.insert(alias.alias_name.clone(), alias);
                }
            }
        }

        // Track malloc/realloc assignments (e.g., matrix[i] = malloc(...) or ptr = realloc(ptr, size))
        // Check both assignment_expression nodes and their parents (expression_statement)
        let assignment_node = if child.kind() == "assignment_expression" {
            Some(*child)
        } else if child.kind() == "expression_statement" {
            // Look for assignment_expression child
            child
                .child(0)
                .filter(|c| c.kind() == "assignment_expression")
        } else {
            None
        };

        if let Some(assign_node) = assignment_node {
            if let Some((buf_name, buf_info)) =
                self.extract_buffer_from_assignment(&assign_node, source)
            {
                // Insert or update the buffer entry
                local_buffers.insert(buf_name, buf_info);
            }

            // Track pointer aliases from simple assignments: data = dataBadBuffer
            if let (Some(left), Some(right)) = (
                assign_node.child_by_field_name("left"),
                assign_node.child_by_field_name("right"),
            ) {
                if left.kind() == "identifier" && right.kind() == "identifier" {
                    let lhs = &source[left.start_byte()..left.end_byte()];
                    let rhs = &source[right.start_byte()..right.end_byte()];
                    let alias = PointerAlias {
                        alias_name: lhs.to_string(),
                        original_buffer: rhs.to_string(),
                        element_size_bytes: None,
                        call_may_store: false,
                        partial: false,
                    };
                    if local_buffers.contains_key(rhs) {
                        if let Some(alias) = Self::alias_from_here(&left, alias, source) {
                            local_aliases.insert(lhs.to_string(), alias);
                        }
                    }
                }
            }
        }
    }

    /// Names declared as arrays with DIFFERENT sizes in two mutually
    /// exclusive branches of one preprocessor conditional.
    ///
    /// `#ifdef CHECKPOINT_PROFILER` and its `#else` each declare
    /// `profiler_entries`, at `MAX_UNIQUE_CHECKPOINTS` and
    /// `MAX_UNIQUE_INSTRUCTIONS` elements. Exactly one is compiled, and
    /// nothing in the AST says which, so a bound taken from either is a
    /// coin flip -- reported as fact.
    ///
    /// Same-size redeclarations are NOT conflicts: both branches agree on the
    /// bound, so it stays checkable.
    fn find_preproc_conflicted_arrays(&self, root: &Node, source: &str) -> HashSet<String> {
        let mut conflicted = HashSet::new();
        for cond in query::find_descendants_of_kinds(*root, &["preproc_ifdef", "preproc_if"]) {
            let Some(alternative) = cond.child_by_field_name("alternative") else {
                continue;
            };
            // The `then` arm is everything under the conditional that is not
            // its alternative subtree, so a chain of `#elif`/`#else` is
            // compared against it as a whole -- every arm of the chain is
            // mutually exclusive with the `then` arm either way.
            let mut then_arm = HashMap::new();
            for child in cond.child_nodes() {
                if child.id() == alternative.id() {
                    continue;
                }
                Self::collect_array_sizes(&child, source, &mut then_arm);
            }
            let mut else_arm = HashMap::new();
            Self::collect_array_sizes(&alternative, source, &mut else_arm);

            for (name, size) in &then_arm {
                if else_arm.get(name).is_some_and(|other| other != size) {
                    conflicted.insert(name.clone());
                }
            }
        }
        conflicted
    }

    /// Record `{array name -> size expression as written}` for every
    /// `array_declarator` under `node`.
    fn collect_array_sizes(node: &Node, source: &str, out: &mut HashMap<String, String>) {
        for decl in query::find_descendants_of_kind(*node, "array_declarator") {
            let Some(name_node) = decl.child_by_field_name("declarator") else {
                continue;
            };
            if name_node.kind() != "identifier" {
                continue;
            }
            let name = get_node_text(&name_node, source).to_string();
            let size = decl
                .child_by_field_name("size")
                .map(|n| get_node_text(&n, source).trim().to_string())
                .unwrap_or_default();
            out.insert(name, size);
        }
    }

    /// True when this declaration has an ERROR child spanning an `=`, meaning
    /// the parse lost the declarator/initializer boundary and any
    /// declarator-shaped sibling after it is really initializer text.
    ///
    /// See the call sites for why the `=` is the discriminator rather than
    /// `has_error()` alone.
    fn declarator_split_by_parse_error(node: &Node, source: &str) -> bool {
        for child in node.child_nodes() {
            if child.kind() == "ERROR" && get_node_text(&child, source).contains('=') {
                return true;
            }
        }
        false
    }

    /// Extract buffer information from a declaration AST node (with typedef support)
    fn extract_buffer_from_declaration_with_typedefs(
        &self,
        node: &Node,
        source: &str,
        typedefs: &HashMap<String, usize>,
    ) -> Option<BufferInfo> {
        // tree-sitter's C grammar has no rule for the GNU register-asm form,
        // so `register word_t r7 asm("x7") = smc_args.arg[7];` parses as an
        // ERROR that swallows the declarator and its `=`, leaving the tail of
        // the INITIALIZER -- the subscript read `arg[7]` -- behind as a stray
        // `array_declarator`. Read as a declaration, that says `arg` has size
        // 7, which made index 7 of an 8-element array look out of bounds
        // .
        //
        // The `=` is what identifies this: an ERROR spanning it means the
        // declarator/initializer boundary was mis-parsed, so a declarator-
        // shaped node after it is really part of the initializer expression.
        // A parse error that does NOT swallow an `=` leaves the declarator
        // intact and is still trustworthy -- an unknown storage-class macro
        // before `int buf[8] = ...` errors on that name alone, and its
        // `buf[8]` is a real declaration.
        if Self::declarator_split_by_parse_error(node, source) {
            return None;
        }

        // Look for declarator nodes that contain array or pointer declarations
        for child in node.child_nodes() {
            match child.kind() {
                "init_declarator" => {
                    // Handles: int arr[5] = {...};
                    return self.extract_buffer_from_init_declarator_with_typedefs(
                        &child, source, typedefs,
                    );
                }
                "array_declarator" => {
                    // Handles: int arr[5];
                    return self.extract_buffer_from_array_declarator(&child, source);
                }
                // For function pointer arrays like void (*functions[3])(void)
                // the array_declarator is nested inside function_declarator
                "function_declarator" | "pointer_declarator" => {
                    // Recursively search for array_declarator
                    if let Some(buffer) = self.find_array_declarator_in_node(&child, source) {
                        return Some(buffer);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Recursively search for array_declarator in a node tree. A
    /// declarator under a parameter list declares a parameter of a function
    /// type (`void (*fp)(Mesh *, Vec3 vertices[3]);`), which is no object
    /// here and whose `[3]` is not even a size (C11 6.7.6.3p7).
    fn find_array_declarator_in_node(&self, node: &Node, source: &str) -> Option<BufferInfo> {
        if node.kind() == "parameter_list" {
            return None;
        }
        if node.kind() == "array_declarator" {
            return self.extract_buffer_from_array_declarator(node, source);
        }

        // Recursively search children
        for child in node.child_nodes() {
            if let Some(buffer) = self.find_array_declarator_in_node(&child, source) {
                return Some(buffer);
            }
        }
        None
    }

    /// Extract buffer information from a declaration AST node (without typedefs)
    fn extract_buffer_from_declaration(&self, node: &Node, source: &str) -> Option<BufferInfo> {
        // See extract_buffer_from_declaration_with_typedefs: a declarator left
        // behind by a mis-parsed initializer cannot size a buffer.
        if Self::declarator_split_by_parse_error(node, source) {
            return None;
        }

        // Look for declarator nodes that contain array or pointer declarations
        for child in node.child_nodes() {
            match child.kind() {
                "init_declarator" => {
                    // Handles: int arr[5] = {...};
                    return self.extract_buffer_from_init_declarator(&child, source);
                }
                "array_declarator" => {
                    // Handles: int arr[5];
                    return self.extract_buffer_from_array_declarator(&child, source);
                }
                _ => {}
            }
        }
        None
    }

    /// Extract buffer from init_declarator node (declarations with initializers, with typedef support)
    fn extract_buffer_from_init_declarator_with_typedefs(
        &self,
        node: &Node,
        source: &str,
        typedefs: &HashMap<String, usize>,
    ) -> Option<BufferInfo> {
        // First child is the declarator
        let declarator = node.child(0)?;

        if declarator.kind() == "array_declarator" {
            return self.extract_buffer_from_array_declarator(&declarator, source);
        } else if declarator.kind() == "function_declarator" {
            // For function pointer arrays like: void (*functions[3])(void) = {...}
            // the array_declarator is nested inside function_declarator
            return self.find_array_declarator_in_node(&declarator, source);
        } else if declarator.kind() == "pointer_declarator" {
            // Check if this is a malloc/calloc/alloca assignment
            for child in node.child_nodes() {
                if child.kind() == "call_expression" {
                    return self.extract_buffer_from_malloc_call(&declarator, &child, source);
                }
                // Handle cast expression wrapping allocation: (type *)ALLOCA(...)
                if child.kind() == "cast_expression" {
                    if let Some(call) = self.find_call_in_cast(&child) {
                        return self.extract_buffer_from_malloc_call(&declarator, &call, source);
                    }
                }
            }
        } else if declarator.kind() == "identifier" {
            // Simple identifier - could be typedef usage
            let var_name = &source[declarator.start_byte()..declarator.end_byte()];

            // Check if this declaration has an initializer that's a call_expression (malloc)
            for child in node.child_nodes() {
                if child.kind() == "call_expression" {
                    return self.extract_buffer_from_malloc_call(&declarator, &child, source);
                }
                // Handle cast expression wrapping allocation: (type *)ALLOCA(...)
                if child.kind() == "cast_expression" {
                    if let Some(call) = self.find_call_in_cast(&child) {
                        return self.extract_buffer_from_malloc_call(&declarator, &call, source);
                    }
                }
            }

            // Could be a typedef array - check parent declaration for type
            if let Some(parent) = node.parent() {
                if parent.kind() == "declaration" {
                    return self.check_typedef_declaration(&parent, var_name, source, typedefs);
                }
            }
        }

        None
    }

    /// Extract buffer from init_declarator node (declarations with initializers, without typedefs)
    fn extract_buffer_from_init_declarator(&self, node: &Node, source: &str) -> Option<BufferInfo> {
        // First child is the declarator
        let declarator = node.child(0)?;

        if declarator.kind() == "array_declarator" {
            return self.extract_buffer_from_array_declarator(&declarator, source);
        } else if declarator.kind() == "pointer_declarator" {
            // Check if this is a malloc/calloc/alloca assignment
            for child in node.child_nodes() {
                if child.kind() == "call_expression" {
                    return self.extract_buffer_from_malloc_call(&declarator, &child, source);
                }
                // Handle cast expression wrapping allocation: (type *)ALLOCA(...)
                if child.kind() == "cast_expression" {
                    if let Some(call) = self.find_call_in_cast(&child) {
                        return self.extract_buffer_from_malloc_call(&declarator, &call, source);
                    }
                }
            }
        } else if declarator.kind() == "identifier" {
            // Simple identifier - could be typedef usage
            let var_name = &source[declarator.start_byte()..declarator.end_byte()];

            // Check if this declaration has an initializer that's a call_expression (malloc)
            for child in node.child_nodes() {
                if child.kind() == "call_expression" {
                    return self.extract_buffer_from_malloc_call(&declarator, &child, source);
                }
                // Handle cast expression wrapping allocation: (type *)ALLOCA(...)
                if child.kind() == "cast_expression" {
                    if let Some(call) = self.find_call_in_cast(&child) {
                        return self.extract_buffer_from_malloc_call(&declarator, &call, source);
                    }
                }
            }

            // Could be a typedef array - check parent declaration for type (fallback without typedef cache)
            if let Some(parent) = node.parent() {
                if parent.kind() == "declaration" {
                    // Create empty typedefs map for fallback
                    let empty_typedefs = HashMap::new();
                    return self.check_typedef_declaration(
                        &parent,
                        var_name,
                        source,
                        &empty_typedefs,
                    );
                }
            }
        }

        None
    }

    /// Extract buffer info from array_declarator
    /// For multidimensional arrays, extracts the INNERMOST dimension (the base array)
    /// The caller is responsible for extracting outer dimensions
    fn extract_buffer_from_array_declarator(
        &self,
        node: &Node,
        source: &str,
    ) -> Option<BufferInfo> {
        // Check if first child is a nested array_declarator (multidimensional array)
        if let Some(first_child) = node.child(0) {
            if first_child.kind() == "array_declarator" {
                // This is a multidimensional array like int matrix[3][4]
                // The nested array_declarator contains the outer dimension (3)
                // This node contains the inner dimension (4)
                // We should extract from the nested one to get the base buffer
                return self.extract_buffer_from_array_declarator(&first_child, source);
            }
        }

        // Single-dimensional array or innermost dimension of multidimensional array
        let mut var_name: Option<String> = None;
        let mut size: Option<usize> = None;
        let mut size_expr: Option<String> = None;

        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                match child.kind() {
                    // `field_identifier` is the same declarator-name position
                    // as `identifier`, but that's the node kind tree-sitter-c
                    // uses for a struct/union member's own name (a
                    // `field_declaration`'s array_declarator, e.g. `Matrix
                    // stack[N];` inside a struct body) -- distinct from a
                    // top-level `declaration`'s plain `identifier`. Without
                    // this, the member's name was never captured, and if the
                    // array size was itself a bare identifier (a macro name,
                    // not yet expanded here), IT got misread as the "name"
                    // instead, silently dropping the buffer entirely
                    // (real example: raylib's rlgl.h `Matrix
                    // stack[RL_MAX_MATRIX_STACK_SIZE];`).
                    "identifier" | "field_identifier" => {
                        if var_name.is_none() {
                            var_name =
                                Some(source[child.start_byte()..child.end_byte()].to_string());
                        } else if i > 0 {
                            // This is the size expression (VLA)
                            let expr = &source[child.start_byte()..child.end_byte()];
                            size_expr = Some(expr.to_string());
                        }
                    }
                    "number_literal" => {
                        let size_str = &source[child.start_byte()..child.end_byte()];
                        size = size_str.parse().ok();
                    }
                    // Handle binary expressions like 10+1 in array size declarations
                    "binary_expression" => {
                        let expr_text = &source[child.start_byte()..child.end_byte()];
                        if let Some(val) = buffer_size::evaluate_simple_arithmetic(expr_text) {
                            if val >= 0 {
                                size = Some(val as usize);
                            }
                        } else {
                            size_expr = Some(expr_text.to_string());
                        }
                    }
                    // Handle parenthesized expressions like (10+1) in array sizes
                    "parenthesized_expression" => {
                        let expr_text = &source[child.start_byte()..child.end_byte()];
                        let inner = expr_text.trim_start_matches('(').trim_end_matches(')');
                        if let Some(val) = buffer_size::evaluate_simple_arithmetic(inner) {
                            if val >= 0 {
                                size = Some(val as usize);
                            }
                        }
                    }
                    // `T (a)[4]` is an array of four; `T (*p)[4]` declares a
                    // pointer to one, which is no buffer of four elements:
                    // `p[5]` steps over five arrays, and nothing here knows
                    // how many there are.
                    "parenthesized_declarator" if var_name.is_none() && i == 0 => {
                        let mut inner = child;
                        while inner.kind() == "parenthesized_declarator" {
                            inner = inner.named_child(0)?;
                        }
                        if inner.kind() != "identifier" {
                            return None;
                        }
                        var_name = Some(get_node_text(&inner, source).to_string());
                    }
                    _ => {}
                }
            }
        }

        let name = var_name?;
        let line = node.start_position().row + 1;

        if let Some(s) = size {
            Some(BufferInfo {
                name,
                size: BufferSize::Static(s),
                element_type: "unknown".to_string(),
                allocation_line: line,
                alloc_bytes: None,
            })
        } else {
            size_expr.map(|expr| BufferInfo {
                name,
                size: BufferSize::Symbolic(expr),
                element_type: "unknown".to_string(),
                allocation_line: line,
                alloc_bytes: None,
            })
        }
    }

    /// Extract multidimensional array buffers
    /// For `int cube[2][3][4]`, where "cube" (size 2) was already created by
    /// extract_buffer_from_array_declarator, creates one entry per inner
    /// dimension, keyed by how many subscripts reach it:
    /// - "cube[*]" with size 3, the bound of the index in `cube[i][j]`
    /// - "cube[*][*]" with size 4, the bound of the index in `cube[i][j][k]`
    fn extract_multidimensional_buffers(
        &self,
        decl_node: &Node,
        source: &str,
        buffers: &mut HashMap<String, BufferInfo>,
        macros: &HashMap<String, i64>,
    ) {
        // Each declarator in the declaration: an array, a pointer
        // (`char *names[3][8]` is a pointer declarator around the arrays),
        // or a bare name whose type is an array typedef.
        let mut cursor = decl_node.walk();
        let declarators: Vec<Node> = decl_node
            .children_by_field_name("declarator", &mut cursor)
            .collect();
        for declarator in &declarators {
            self.extract_inner_dimensions(decl_node, declarator, source, buffers, macros);
        }
    }

    /// Create the per-dimension entries of a multidimensional array from its
    /// declarator, read as the layers of its type outward from the name
    /// ([`Self::type_layers`]), followed by those of an array typedef it is
    /// declared with. `T a[2][3][4]` is three arrays: the first is the base
    /// buffer itself, and dimension `d` is keyed `a` followed by `d` copies
    /// of `[*]`. A pointer is a layer too, one subscript deep: in
    /// `T (*p)[4]` the four are `p[*]`, and in `T *names[3][8]` the eight
    /// are `names[*]` and the pointers past them have no bound.
    fn extract_inner_dimensions(
        &self,
        decl_node: &Node,
        declarator: &Node,
        source: &str,
        buffers: &mut HashMap<String, BufferInfo>,
        macros: &HashMap<String, i64>,
    ) {
        let Some((name, layers)) = self.declared_layers(decl_node, declarator, source, macros)
        else {
            return;
        };
        // The rows of an array are as long as declared whatever its own
        // length is, so they are recorded even where that length gave no
        // buffer (`int a[n][4]`, `extern int a[][4]`), and for every
        // declarator of the declaration, not only the one the base buffer
        // came from.
        let base_name = name.as_str();
        for (depth, layer) in layers.iter().enumerate().skip(1) {
            let TypeLayer::Array(Some(size), line) = layer else {
                continue;
            };
            buffers.insert(
                Self::dimension_key(base_name, depth),
                BufferInfo {
                    name: base_name.to_string(),
                    size: size.clone(),
                    element_type: "array_element".to_string(),
                    allocation_line: *line,
                    alloc_bytes: None,
                },
            );
        }
    }

    /// The name `declarator` declares and the layers of its type read
    /// outward from that name: `a[3][4]` is two arrays, `*names[3][8]` two
    /// arrays and then a pointer, `(*aps[3])[4]` an array, a pointer and an
    /// array. Each array carries its size, with macro constants resolved,
    /// and its line.
    fn type_layers(
        &self,
        declarator: &Node,
        source: &str,
        macros: &HashMap<String, i64>,
    ) -> Option<(String, Vec<TypeLayer>)> {
        match declarator.kind() {
            "identifier" | "field_identifier" | "type_identifier" => {
                Some((get_node_text(declarator, source).to_string(), Vec::new()))
            }
            "init_declarator" | "parenthesized_declarator" => {
                let inner = declarator
                    .child_by_field_name("declarator")
                    .or_else(|| declarator.named_child(0))?;
                self.type_layers(&inner, source, macros)
            }
            "array_declarator" => {
                let inner = declarator.child_by_field_name("declarator")?;
                let (name, mut layers) = self.type_layers(&inner, source, macros)?;
                let size = self
                    .extract_array_size(declarator, source)
                    .map(|size| match size {
                        BufferSize::Symbolic(ref sym) => macros
                            .get(sym)
                            .map_or(size.clone(), |&value| BufferSize::Static(value as usize)),
                        size => size,
                    });
                layers.push(TypeLayer::Array(size, declarator.start_position().row + 1));
                Some((name, layers))
            }
            "pointer_declarator" => {
                let inner = declarator.child_by_field_name("declarator")?;
                let (name, mut layers) = self.type_layers(&inner, source, macros)?;
                layers.push(TypeLayer::Pointer);
                Some((name, layers))
            }
            _ => None,
        }
    }

    /// [`Self::type_layers`] of one declarator of `decl` (a declaration,
    /// a member's or a typedef's), followed by the layers of the array
    /// typedef `decl`'s type names, if it names one. The typedef is the one
    /// the name binds to where `decl` is written (ADR-0006), so a block's
    /// own typedef hides a file-scope one of the same name, and a typedef
    /// of a typedef is read through the one it names in turn.
    fn declared_layers(
        &self,
        decl: &Node,
        declarator: &Node,
        source: &str,
        macros: &HashMap<String, i64>,
    ) -> Option<(String, Vec<TypeLayer>)> {
        let (name, mut layers) = self.type_layers(declarator, source, macros)?;
        let mut decl = *decl;
        // A typedef chain is finite in a well-formed file; the bound only
        // stops a misparse from looping.
        for _ in 0..16 {
            let Some(named) = decl
                .child_by_field_name("type")
                .filter(|t| t.kind() == "type_identifier")
            else {
                break;
            };
            let type_name = get_node_text(&named, source);
            let Some(typedef) = crate::utility::cert_c::ast_utils::typedef_definition_in_scope(
                &named, type_name, source,
            ) else {
                // No typedef of the name in this file is in scope: a header
                // the file includes may define it.
                let line = named.start_position().row + 1;
                if let Some(header) = self.header_typedef_layers(type_name, macros) {
                    layers.extend(header.into_iter().map(|layer| match layer {
                        TypeLayer::Array(size, _) => TypeLayer::Array(size, line),
                        pointer => pointer,
                    }));
                }
                break;
            };
            let mut cursor = typedef.walk();
            let Some(own) = typedef
                .children_by_field_name("declarator", &mut cursor)
                .filter_map(|d| self.type_layers(&d, source, macros))
                .find(|(declared, _)| declared == type_name)
            else {
                break;
            };
            layers.extend(own.1);
            decl = typedef;
        }
        Some((name, layers))
    }

    /// The layers of the typedef `name` as the headers this file includes
    /// define it, followed through a typedef of a typedef, when every
    /// definition in reach agrees on them (one translation unit cannot
    /// define a typedef two ways, C11 6.7p3, so differing ones are arms of
    /// which this file sees one it cannot tell). Each array's line is left
    /// 0 for the caller to place. `None` when the file's include closure is
    /// unknown, no header in it defines the name, or none of its
    /// definitions is an array.
    fn header_typedef_layers(
        &self,
        name: &str,
        macros: &HashMap<String, i64>,
    ) -> Option<Vec<TypeLayer>> {
        self.find_header_typedef_layers(name, macros, 0)
            .filter(|layers| layers.iter().any(|l| matches!(l, TypeLayer::Array(..))))
    }

    /// The definitions of the typedef `name` in the headers this file
    /// reaches ([`array_typedefs_in_reach`]), looked up once per file.
    fn header_typedef_definitions(&self, name: &str) -> Option<Rc<Vec<ArrayTypedef>>> {
        if let Some(known) = self.header_typedef_definitions.borrow().get(name) {
            return known.clone();
        }
        let found = self.include_closure().and_then(|closure| {
            let file = self
                .file_path
                .borrow()
                .as_deref()
                .map(crate::analyze::compile_commands::real_path)?;
            array_typedefs_in_reach(&self.array_typedefs_by_file.borrow(), &file, &closure, name)
                .map(Rc::new)
        });
        self.header_typedef_definitions
            .borrow_mut()
            .insert(name.to_string(), found.clone());
        found
    }

    fn find_header_typedef_layers(
        &self,
        name: &str,
        macros: &HashMap<String, i64>,
        depth: usize,
    ) -> Option<Vec<TypeLayer>> {
        // A typedef chain is finite; the bound only stops a cycle the
        // headers' arms could spell.
        if depth > 16 {
            return None;
        }
        let definitions = self.header_typedef_definitions(name)?;
        let mut agreed: Option<Vec<TypeLayer>> = None;
        for definition in definitions.iter() {
            let mut layers: Vec<TypeLayer> = definition
                .layers
                .iter()
                .map(|layer| match layer {
                    TypedefLayer::Pointer => TypeLayer::Pointer,
                    TypedefLayer::Array(TypedefSize::Static(n)) => {
                        TypeLayer::Array(usize::try_from(*n).ok().map(BufferSize::Static), 0)
                    }
                    TypedefLayer::Array(TypedefSize::Name(sym)) => TypeLayer::Array(
                        Some(macros.get(sym).map_or_else(
                            || BufferSize::Symbolic(sym.clone()),
                            |&value| BufferSize::Static(value as usize),
                        )),
                        0,
                    ),
                    TypedefLayer::Array(TypedefSize::Unread) => TypeLayer::Array(None, 0),
                })
                .collect();
            if let Some(through) = &definition.through {
                if let Some(more) = self.find_header_typedef_layers(through, macros, depth + 1) {
                    layers.extend(more);
                }
            }
            match &agreed {
                None => agreed = Some(layers),
                Some(first) if *first == layers => {}
                Some(_) => return None,
            }
        }
        agreed
    }

    /// The dimension a subscript of a struct or union member yields, read
    /// off the member's own declaration: `s.a[0]` is a row of `int a[3][4]`,
    /// four elements. The member is found through the declaration of the
    /// object it belongs to, the structure that declaration names, and that
    /// structure's member of the name (ADR-0006), never by the member's
    /// name alone, which two structures may both use. `None` unless every
    /// declaration of the member found gives the dimension one size.
    fn member_dimension(
        &self,
        node: &Node,
        source: &str,
        macros: &HashMap<String, i64>,
    ) -> Option<BufferInfo> {
        let depth = Self::subscript_depth(node);
        if depth == 0 {
            return None;
        }
        self.member_dimension_at(node, depth, source, macros)
    }

    /// The dimension at layer `depth` of the member array `node` reaches
    /// once its subscripts and dereferences are peeled: layer 0 is the
    /// member's own outermost dimension. See [`Self::member_dimension`].
    fn member_dimension_at(
        &self,
        node: &Node,
        depth: usize,
        source: &str,
        macros: &HashMap<String, i64>,
    ) -> Option<BufferInfo> {
        let mut base = *node;
        loop {
            let next = if base.kind() == "subscript_expression" {
                base.child(0)
            } else {
                Self::dereferenced_operand(&base)
            };
            match next {
                Some(array) => base = array,
                None => break,
            }
        }
        if base.kind() != "field_expression" {
            return None;
        }
        let field_name = get_node_text(&base.child_by_field_name("field")?, source).to_string();
        let members =
            crate::utility::cert_c::declarator_utils::field_expression_members(&base, source)?;
        let mut found: Option<(BufferSize, usize)> = None;
        for (field, declarator) in &members {
            let (_, layers) = self.declared_layers(field, declarator, source, macros)?;
            let TypeLayer::Array(Some(size), line) = layers.get(depth)? else {
                return None;
            };
            match &found {
                None => found = Some((size.clone(), *line)),
                Some((first, _)) if first == size => {}
                Some(_) => return None,
            }
        }
        let (size, line) = found?;
        Some(BufferInfo {
            name: field_name,
            size,
            element_type: "array_element".to_string(),
            allocation_line: line,
            alloc_bytes: None,
        })
    }

    /// Whether `node` is evaluated because it is part of an array size in
    /// the type name a `sizeof` is given, `sizeof(int[z[0][5]])`, and every
    /// unevaluated operand around it is one of those. A subscript is never
    /// an integer constant expression, so an array size it is part of
    /// makes the type a variable length array, and `sizeof` evaluates that
    /// size (C11 6.5.3.4p2); the `sizeof` itself is then a value like any
    /// other, evaluated only where its own context is. An expression operand
    /// of variable length array type is evaluated too, and with it the size
    /// in a cast inside it (`sizeof(*(int (*)[z[0][5]])p)`,
    /// [`Self::has_variable_length_array_type`]). So the walk goes on past
    /// such a `sizeof`, and stops with `false` at an operand that is never
    /// evaluated: any other expression operand of a `sizeof`, any operand of
    /// `_Alignof`, and the controlling expression of `_Generic`
    /// (`_Alignof(int[sizeof(int[z[0][5]])])`,
    /// `sizeof(int[_Generic(z[0][5], int: 1, default: 2)])`).
    fn sizes_sizeof_type(node: &Node, source: &str, buffers: &HashMap<String, BufferInfo>) -> bool {
        let mut through_type = false;
        let mut crossed_sizeof = false;
        let mut child = *node;
        while let Some(parent) = child.parent() {
            match parent.kind() {
                "sizeof_expression" => {
                    let sized_type = through_type && child.kind() == "type_descriptor";
                    let evaluated_operand = child.kind() != "type_descriptor"
                        && Self::has_variable_length_array_type(&child, source, buffers);
                    if !sized_type && !evaluated_operand {
                        return false;
                    }
                    crossed_sizeof = true;
                    through_type = false;
                }
                "type_descriptor" => through_type = true,
                "alignof_expression" => return false,
                "generic_expression"
                    if parent
                        .named_child(0)
                        .is_some_and(|controlling| controlling.id() == child.id()) =>
                {
                    return false;
                }
                kind if kind.ends_with("_statement")
                    || matches!(kind, "declaration" | "function_definition") =>
                {
                    return crossed_sizeof;
                }
                _ => {}
            }
            child = parent;
        }
        crossed_sizeof
    }

    /// Whether the expression `operand` has a variable length array type,
    /// which makes `sizeof` evaluate it (C11 6.5.3.4p2): a subscript of a
    /// declared variable length array that leaves one
    /// ([`Self::yields_variable_length_array`]), or one dereference or
    /// subscript of a cast to a pointer to an array whose size is not a
    /// constant, `*(int (*)[n])p` and `((int (*)[n])p)[0]`. A size counts as
    /// not constant only on evidence: a subscript, never an integer constant
    /// expression, or a name that resolves to an object's declaration. A
    /// name that may be a macro or an enumerator is no evidence, so
    /// `sizeof(*(int (*)[N])p)` stays unevaluated.
    fn has_variable_length_array_type(
        operand: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> bool {
        fn peel<'t>(mut n: Node<'t>) -> Node<'t> {
            while n.kind() == "parenthesized_expression"
                && Arr30C::dereferenced_operand(&n).is_none()
            {
                match n.named_child(0) {
                    Some(inner) => n = inner,
                    None => break,
                }
            }
            n
        }
        let operand = peel(*operand);
        if operand.kind() == "subscript_expression"
            && Self::yields_variable_length_array(&operand, source, buffers)
        {
            return true;
        }
        // `(*e)` is a dereference the peel above kept.
        let operand = match Self::dereferenced_operand(&operand) {
            Some(_) => operand.named_child(0).unwrap_or(operand),
            None => operand,
        };
        let pointer = match operand.kind() {
            "subscript_expression" => operand.child(0),
            "pointer_expression"
                if operand
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "*") =>
            {
                operand.child_by_field_name("argument")
            }
            _ => None,
        };
        let Some(cast) = pointer.map(peel).filter(|p| p.kind() == "cast_expression") else {
            return false;
        };
        let Some(array) = cast
            .child_by_field_name("type")
            .and_then(|t| t.child_by_field_name("declarator"))
            .filter(|d| d.kind() == "abstract_array_declarator")
        else {
            return false;
        };
        // `(*)` alone inside the array: a pointer to the array, and no more.
        let mut inner = array.child_by_field_name("declarator");
        while let Some(d) = inner.filter(|d| d.kind() == "abstract_parenthesized_declarator") {
            inner = d.named_child(0);
        }
        let pointer_to_array = inner.is_some_and(|d| {
            d.kind() == "abstract_pointer_declarator"
                && d.child_by_field_name("declarator").is_none()
        });
        pointer_to_array
            && array.child_by_field_name("size").is_some_and(|size| {
                std::iter::once(size)
                    .chain(query::find_descendants_of_kind(
                        size,
                        "subscript_expression",
                    ))
                    .chain(query::find_descendants_of_kind(size, "identifier"))
                    .any(|n| {
                        if let Some(unevaluated) = Self::unevaluated_operand_holder(&n, &size) {
                            return Self::operand_of_unevaluated_is_vla(
                                &unevaluated,
                                source,
                                buffers,
                            );
                        }
                        match n.kind() {
                            "subscript_expression" => true,
                            "identifier" => {
                                resolve_identifier_declarator(&n, get_node_text(&n, source), source)
                                    .is_some()
                            }
                            _ => false,
                        }
                    })
            })
    }

    /// The `sizeof` or `_Alignof` between `node` and `size` (inclusive)
    /// whose operand `node` is in, if any. Its operand is not evaluated
    /// unless it has variable length array type (C11 6.5.3.4p2), so what
    /// it names says nothing about whether `size` is constant: `[sizeof x]`
    /// with `int x` is an integer constant expression.
    fn unevaluated_operand_holder<'t>(node: &Node<'t>, size: &Node<'t>) -> Option<Node<'t>> {
        std::iter::successors(Some(*node), Node::parent)
            .take_while(|n| n.start_byte() >= size.start_byte() && n.end_byte() <= size.end_byte())
            .find(|n| matches!(n.kind(), "sizeof_expression" | "alignof_expression"))
    }

    /// Whether the operand of `holder`, a `sizeof` or `_Alignof`, has
    /// variable length array type, which makes the size it gives not a
    /// constant: an expression this rule sees as one
    /// ([`Self::has_variable_length_array_type`]), or a name whose own
    /// array has a size read from a variable. A type name is not read here.
    fn operand_of_unevaluated_is_vla(
        holder: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> bool {
        let Some(operand) = holder.child_by_field_name("value") else {
            return false;
        };
        let mut named = operand;
        while named.kind() == "parenthesized_expression" {
            match named.named_child(0) {
                Some(inner) => named = inner,
                None => break,
            }
        }
        Self::has_variable_length_array_type(&operand, source, buffers)
            || (named.kind() == "identifier"
                && buffers.get(get_node_text(&named, source)).is_some_and(|b| {
                    matches!(b.size, BufferSize::Symbolic(_) | BufferSize::Dynamic(_))
                }))
    }

    /// Whether the subscript `node` yields a variable length array: some
    /// dimension of its array at or past the subscript's depth has a size
    /// read from a variable. A member is never one. Any symbolic size
    /// counts, a macro no table here resolves included (`char b[4][BUFSZ]`
    /// with `BUFSZ` from a header the scan did not read): such a size may
    /// be a variable's, and taking it for one keeps the subscript reported,
    /// as it was before `sizeof` operands were skipped.
    fn yields_variable_length_array(
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> bool {
        let mut base = *node;
        while base.kind() == "subscript_expression" {
            match base.child(0) {
                Some(array) => base = array,
                None => return false,
            }
        }
        if base.kind() != "identifier" {
            return false;
        }
        let name = get_node_text(&base, source);
        let depth = Self::subscript_depth(node);
        (depth..depth + 8).any(|d| {
            buffers
                .get(&Self::dimension_key(name, d))
                .is_some_and(|b| matches!(b.size, BufferSize::Symbolic(_) | BufferSize::Dynamic(_)))
        })
    }

    /// The buffers key of the dimension `depth` subscripts into `base`:
    /// `base` followed by `depth` copies of `[*]`.
    fn dimension_key(base: &str, depth: usize) -> String {
        format!("{}{}", base, "[*]".repeat(depth))
    }

    /// How many subscripts a subscript expression applies to its base
    /// array: 1 for `a[i]` and for `(*a)`, 3 for `a[i][j][k]` and for
    /// `(*a)[j][k]`.
    fn subscript_depth(node: &Node) -> usize {
        let mut depth = 0;
        let mut current = *node;
        loop {
            let next = if current.kind() == "subscript_expression" {
                current.child(0)
            } else {
                Self::dereferenced_operand(&current)
            };
            match next {
                Some(array) => {
                    depth += 1;
                    current = array;
                }
                None => break,
            }
        }
        depth
    }

    /// Extract the size from an array_declarator node
    fn extract_array_size(&self, node: &Node, source: &str) -> Option<BufferSize> {
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                if child.kind() == "number_literal" {
                    let size_str = &source[child.start_byte()..child.end_byte()];
                    if let Ok(size) = size_str.parse::<usize>() {
                        return Some(BufferSize::Static(size));
                    }
                } else if child.kind() == "identifier" && i > 0 {
                    // VLA with symbolic size
                    let expr = &source[child.start_byte()..child.end_byte()];
                    return Some(BufferSize::Symbolic(expr.to_string()));
                }
            }
        }
        None
    }

    /// Extract buffer from malloc/calloc call
    fn extract_buffer_from_malloc_call(
        &self,
        declarator: &Node,
        call_node: &Node,
        source: &str,
    ) -> Option<BufferInfo> {
        let var_name = if declarator.kind() == "pointer_declarator" {
            // Navigate to the identifier within pointer_declarator (may be nested for double pointers)
            find_identifier_in_declarator(declarator, source)?
        } else {
            source[declarator.start_byte()..declarator.end_byte()].to_string()
        };

        // Get function name
        let func_name_node = call_node.child(0)?;
        let func_name = &source[func_name_node.start_byte()..func_name_node.end_byte()];

        // Find argument_list
        for child in call_node.child_nodes() {
            if child.kind() == "argument_list" {
                return self.parse_malloc_arguments(
                    func_name,
                    &child,
                    source,
                    &var_name,
                    call_node.start_position().row + 1,
                );
            }
        }

        None
    }

    /// Find call_expression inside a cast_expression (e.g., (int *)ALLOCA(100))
    fn find_call_in_cast<'a>(&self, cast_node: &Node<'a>) -> Option<Node<'a>> {
        cast_node
            .child_nodes()
            .find(|&child| child.kind() == "call_expression")
    }

    /// Parse malloc/calloc/realloc arguments from argument_list node
    fn parse_malloc_arguments(
        &self,
        func_name: &str,
        arg_list: &Node,
        source: &str,
        var_name: &str,
        line: usize,
    ) -> Option<BufferInfo> {
        match func_name {
            "malloc" | "alloca" | "ALLOCA" => {
                // Get first argument
                for child in arg_list.child_nodes() {
                    if child.kind() != "(" && child.kind() != ")" && child.kind() != "," {
                        let arg_text = &source[child.start_byte()..child.end_byte()];
                        let alloc_bytes = buffer_size::calculate_alloc_bytes(arg_text);
                        let size = buffer_size::calculate_malloc_size(arg_text)?;
                        return Some(BufferInfo {
                            name: var_name.to_string(),
                            size,
                            element_type: "unknown".to_string(),
                            allocation_line: line,
                            alloc_bytes,
                        });
                    }
                }
            }
            "realloc" => {
                // Get second argument (size) - first arg is the old pointer
                let mut args = Vec::new();
                for child in arg_list.child_nodes() {
                    if child.kind() != "(" && child.kind() != ")" && child.kind() != "," {
                        args.push(&source[child.start_byte()..child.end_byte()]);
                    }
                }
                if args.len() >= 2 {
                    let alloc_bytes = buffer_size::calculate_alloc_bytes(args[1]);
                    let size = buffer_size::calculate_malloc_size(args[1])?;
                    return Some(BufferInfo {
                        name: var_name.to_string(),
                        size,
                        element_type: "unknown".to_string(),
                        allocation_line: line,
                        alloc_bytes,
                    });
                }
            }
            "calloc" => {
                // Get first argument (count)
                let mut args = Vec::new();
                for child in arg_list.child_nodes() {
                    if child.kind() != "(" && child.kind() != ")" && child.kind() != "," {
                        args.push(&source[child.start_byte()..child.end_byte()]);
                    }
                }
                if args.len() >= 2 {
                    if let Some(count) = buffer_size::extract_numeric_value(args[0]) {
                        if let Some(sizeof_val) = buffer_size::extract_sizeof_value(args[1]) {
                            return Some(BufferInfo {
                                name: var_name.to_string(),
                                size: BufferSize::DynamicCalculated(count),
                                element_type: "unknown".to_string(),
                                allocation_line: line,
                                alloc_bytes: Some(count * sizeof_val),
                            });
                        }
                    }
                }
            }
            _ => {}
        }
        None
    }

    /// Check if a declaration uses a typedef array type
    fn check_typedef_declaration(
        &self,
        decl_node: &Node,
        var_name: &str,
        source: &str,
        typedefs: &HashMap<String, usize>,
    ) -> Option<BufferInfo> {
        // Get type from declaration
        for child in decl_node.child_nodes() {
            if child.kind() == "type_identifier" {
                let type_name = &source[child.start_byte()..child.end_byte()];

                // Check if this type is in our cached typedefs
                if let Some(&size) = typedefs.get(type_name) {
                    return Some(BufferInfo {
                        name: var_name.to_string(),
                        size: BufferSize::Static(size),
                        element_type: type_name.to_string(),
                        allocation_line: decl_node.start_position().row + 1,
                        alloc_bytes: None,
                    });
                }
            }
        }
        None
    }

    /// Extract pointer alias from declaration AST node
    fn extract_alias_from_declaration(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Option<PointerAlias> {
        // Look for init_declarator with pointer assignment
        for child in node.child_nodes() {
            if child.kind() == "init_declarator" {
                return self.extract_alias_from_init_declarator(&child, source, buffers);
            }
        }
        None
    }

    /// Extract alias from init_declarator
    fn extract_alias_from_init_declarator(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Option<PointerAlias> {
        // First, check for cast expression (int *ptr = (int *)buffer)
        let mut declarator_child: Option<Node> = None;

        for child in node.child_nodes() {
            if child.kind() == "pointer_declarator" || child.kind() == "identifier" {
                declarator_child = Some(child);
            } else if child.kind() == "cast_expression" {
                if let Some(decl) = declarator_child {
                    return self.extract_alias_from_cast(&decl, &child, source, buffers);
                }
            }
        }

        // Check for direct assignment (int *ptr = buffer)
        if let Some(declarator) = node.child(0) {
            // Look for assigned value
            for i in 1..node.child_count() {
                if let Some(child) = node.child(i) {
                    if child.kind() == "identifier" {
                        let ptr_name = find_identifier_in_declarator(&declarator, source)?;
                        let buf_name = &source[child.start_byte()..child.end_byte()];

                        if buffers.contains_key(buf_name) {
                            return Some(PointerAlias {
                                alias_name: ptr_name,
                                original_buffer: buf_name.to_string(),
                                element_size_bytes: None,
                                call_may_store: false,
                                partial: false,
                            });
                        }
                    }
                }
            }
        }

        None
    }

    /// Extract alias from cast expression
    fn extract_alias_from_cast(
        &self,
        declarator: &Node,
        cast_node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Option<PointerAlias> {
        let ptr_name = find_identifier_in_declarator(declarator, source)?;

        // Get cast type
        let mut cast_type: Option<&str> = None;
        let mut target: Option<&str> = None;

        for child in cast_node.child_nodes() {
            match child.kind() {
                "type_descriptor" => {
                    // Extract type from type_descriptor
                    for type_node in child.child_nodes() {
                        if type_node.kind() == "primitive_type" {
                            cast_type = Some(&source[type_node.start_byte()..type_node.end_byte()]);
                        }
                    }
                }
                "identifier" => {
                    target = Some(&source[child.start_byte()..child.end_byte()]);
                }
                _ => {}
            }
        }

        if let (Some(cast_t), Some(buf_name)) = (cast_type, target) {
            if buffers.contains_key(buf_name) {
                let elem_size = match cast_t {
                    "char" => Some(1),
                    "short" => Some(2),
                    "int" => Some(4),
                    "long" => Some(8),
                    "float" => Some(4),
                    "double" => Some(8),
                    _ => None,
                };

                return Some(PointerAlias {
                    alias_name: ptr_name,
                    original_buffer: buf_name.to_string(),
                    element_size_bytes: elem_size,
                    call_may_store: false,
                    partial: false,
                });
            }
        }

        None
    }

    // Removed: extract_identifier_from_declarator - now using ast_utils::find_identifier_in_declarator

    /// Check for dangerous library function calls that can cause buffer overflows
    fn check_dangerous_function_call(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // Get function name
        if let Some(func_name_node) = node.child(0) {
            let func_name = &source[func_name_node.start_byte()..func_name_node.end_byte()];

            match func_name {
                "strcpy" | "wcscpy" => violations.extend(self.check_strcpy(node, source, buffers)),
                "strcat" => violations.extend(self.check_strcat(node, source, buffers)),
                "memcpy" | "memmove" | "wmemcpy" | "wmemmove" => {
                    violations.extend(self.check_memcpy(node, source, buffers))
                }
                "strncpy" | "wcsncpy" => {
                    violations.extend(self.check_strncpy(node, source, buffers))
                }
                "sprintf" => violations.extend(self.check_sprintf(node, source, buffers)),
                "gets" => violations.extend(self.check_gets(node, source, buffers)),
                _ => {}
            }
        }

        violations
    }

    /// Whether a macro body subscripts anything where the subscript is
    /// evaluated: a `[` outside every `sizeof(...)` operand. `ARRAY_SIZE(a)`'s
    /// `sizeof(a) / sizeof((a)[0])` reads no element.
    fn subscripts_outside_sizeof(body: &str) -> bool {
        let bytes = body.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if !body.is_char_boundary(i) {
                i += 1;
                continue;
            }
            let after_sizeof = body[i..].starts_with("sizeof")
                && !body[..i].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                && !body[i + 6..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
            if after_sizeof {
                let rest = body[i + 6..].trim_start();
                if !rest.starts_with('(') {
                    // `sizeof x[0]`: an unparenthesized operand runs to the
                    // end of its unary expression, which a text scan cannot
                    // bound; count its subscript as evaluated.
                    i += 6;
                    continue;
                }
                let open = body.len() - rest.len();
                let mut depth = 0i32;
                let mut j = open;
                while j < bytes.len() {
                    match bytes[j] {
                        b'(' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                // `sizeof (a)[i]` is `sizeof((a)[i])`: a postfix subscript
                // after the parentheses is still the operand.
                i = j + 1;
                loop {
                    let rest = &body[i.min(body.len())..];
                    let skipped = rest.len() - rest.trim_start().len();
                    if !rest.trim_start().starts_with('[') {
                        break;
                    }
                    let mut k = i + skipped;
                    let mut depth = 0i32;
                    while k < bytes.len() {
                        match bytes[k] {
                            b'[' => depth += 1,
                            b']' => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                        k += 1;
                    }
                    i = k + 1;
                }
                continue;
            }
            if bytes[i] == b'[' {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Check for macro invocations that might involve array access
    /// Since macros are not expanded, we flag them for manual review if they:
    /// 1. Match a known function-like macro definition
    /// 2. Take arguments that include tracked buffer names
    fn check_macro_invocation(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
        function_macros: &HashMap<String, FunctionMacro>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // Get the function/macro name
        if let Some(func_name_node) = node.child(0) {
            let func_name = &source[func_name_node.start_byte()..func_name_node.end_byte()];

            // Check if this matches a known function-like macro
            if let Some(macro_info) = function_macros.get(func_name) {
                // Check if the macro body contains array subscript syntax
                if Self::subscripts_outside_sizeof(&macro_info.body) {
                    // Get the arguments to see if any are tracked buffers
                    if let Some(args) = self.get_function_arguments(node, source) {
                        let mut involves_buffer = false;
                        for arg in &args {
                            let arg_name = arg.trim();
                            if buffers.contains_key(arg_name) {
                                involves_buffer = true;
                                break;
                            }
                        }

                        // Flag for manual review ONLY when the array-indexing
                        // macro is invoked on a buffer ARR30 actually tracks.
                        // The former `|| !args.is_empty()` fired on every
                        // array-indexing macro call regardless of whether any
                        // tracked buffer was involved — pure manual-review noise
                        // (e.g. md5/sha round macros over fixed local state).
                        // Migrating to the shared cross-region macro collector
                        // exposed many more such macros, so this guard is what
                        // keeps the migration a precision win; the genuine
                        // out-of-bounds-on-a-tracked-buffer case (Juliet
                        // testcases_macro_over.c) still flags.
                        if involves_buffer {
                            let start_point = node.start_position();
                            violations.push(RuleViolation {
                                rule_id: "ARR30-C".to_string(),
                                severity: Severity::Medium,
                                message: format!(
                                    "Macro '{}' may generate array access that cannot be statically analyzed. Macro body: '{}'. Manual review required to ensure bounds safety",
                                    func_name,
                                    macro_info.body
                                ),
                                file_path: String::new(),
                                line: start_point.row + 1,
                                column: start_point.column + 1,
                                suggestion: Some(
                                    "Manually verify that macro expansion does not create out-of-bounds access"
                                        .to_string(),
                                ),
                                requires_manual_review: Some(true),
                            });
                        }
                    }
                }
            }
        }

        violations
    }

    /// Check strcpy calls for buffer overflow potential
    fn check_strcpy(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // A dominating `strlen(src) < sizeof(dst)` guard (or `>=` then a
        // return) leaves room for the copy and its terminator.
        if string_copy_guard::strcpy_fits_by_length_guard(
            node,
            source,
            self.settings.borrow().as_deref(),
            Some(&self.header_typedefs.borrow()),
        ) {
            return violations;
        }

        // strcpy(dest, src) - arguments are in argument_list node
        if let Some(args) = self.get_function_arguments(node, source) {
            if args.len() >= 2 {
                let dest_name = args[0].trim();
                let src_text = args[1].trim();

                // Check if destination is a tracked buffer
                if let Some(dest_info) = self
                    .buffer_in_scope_at(
                        dest_name,
                        &self.argument_identifier_node(node, 0).unwrap_or(*node),
                        source,
                        buffers,
                    )
                    .as_ref()
                {
                    // Provably safe by source content length: when the source
                    // buffer was filled by a memset whose content (+ null
                    // terminator) fits the destination, the copy cannot
                    // overflow. This is the actual string length written, which
                    // is more precise than the source buffer's capacity — the
                    // distinction that keeps the bad-section overflow (fill >
                    // dest) flagged while suppressing the good-section copy.
                    //
                    // Restricted to Static (stack-array) destinations: the
                    // buffers map is file-wide, so a malloc'd pointer reused
                    // across functions (DynamicCalculated) can carry another
                    // function's size and make this comparison unsound.
                    if let BufferSize::Static(dest_s) = dest_info.size {
                        if let Some(content_len) =
                            buffer_size::memset_content_length(src_text, source, node)
                        {
                            if dest_s > content_len {
                                return violations;
                            }
                        }
                    }

                    // Check if source is a string literal or tracked buffer
                    let src_size = if src_text.starts_with('"') {
                        // String literal - count characters (rough estimate)
                        Some(src_text.len() - 2) // Subtract quotes, actual length may vary
                    } else if let Some(src_info) = self
                        .buffer_in_scope_at(
                            src_text,
                            &self.argument_identifier_node(node, 1).unwrap_or(*node),
                            source,
                            buffers,
                        )
                        .as_ref()
                    {
                        // Source is also a tracked buffer
                        match src_info.size {
                            BufferSize::Static(s) | BufferSize::DynamicCalculated(s) => Some(s),
                            _ => None,
                        }
                    } else {
                        None
                    };

                    // If we know both sizes, check if source is larger
                    if let Some(src_s) = src_size {
                        if let BufferSize::Static(dest_s) | BufferSize::DynamicCalculated(dest_s) =
                            dest_info.size
                        {
                            if src_s > dest_s {
                                violations.push(self.create_library_violation(
                                    node,
                                    dest_name,
                                    dest_info,
                                    &format!(
                                        "strcpy may overflow: source size {} > destination size {}",
                                        src_s, dest_s
                                    ),
                                ));
                                return violations;
                            }
                        }
                    }

                    // Even if we can't determine exact sizes, strcpy is inherently unsafe
                    // Only flag if source is unknown (not a literal) AND destination has
                    // a known size. For Dynamic-sized buffers (e.g., malloc(n*sizeof(char)))
                    // we can't prove overflow, so skip the warning.
                    if !src_text.starts_with('"') && src_size.is_none() {
                        if matches!(
                            dest_info.size,
                            BufferSize::Static(_) | BufferSize::DynamicCalculated(_)
                        ) {
                            violations.push(self.create_library_violation(
                                node,
                                dest_name,
                                dest_info,
                                "strcpy with unknown source size can cause buffer overflow",
                            ));
                        }
                    }
                }
            }
        }

        violations
    }

    /// Check strcat calls for buffer overflow potential
    fn check_strcat(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        if let Some(args) = self.get_function_arguments(node, source) {
            if args.len() >= 2 {
                let dest_name = args[0].trim();
                let src_text = args[1].trim();

                if let Some(dest_info) = self
                    .buffer_in_scope_at(
                        dest_name,
                        &self.argument_identifier_node(node, 0).unwrap_or(*node),
                        source,
                        buffers,
                    )
                    .as_ref()
                {
                    // Provably safe by source content length: a strcat into a
                    // freshly-emptied destination whose source was memset to a
                    // length that fits cannot overflow. Mirrors the strcpy gate
                    // and matches Juliet's good-section `*_cat` shape (dest = "").
                    // Static-only: see the strcpy gate's note on file-wide
                    // pointer aliasing for DynamicCalculated destinations.
                    if let BufferSize::Static(dest_s) = dest_info.size {
                        if let Some(content_len) =
                            buffer_size::memset_content_length(src_text, source, node)
                        {
                            if dest_s > content_len {
                                return violations;
                            }
                        }
                    }

                    // strcat is dangerous without knowing current string length
                    // Only flag for known-size buffers; Dynamic-sized buffers can't be proven unsafe
                    if matches!(
                        dest_info.size,
                        BufferSize::Static(_) | BufferSize::DynamicCalculated(_)
                    ) {
                        violations.push(self.create_library_violation(
                            node,
                            dest_name,
                            dest_info,
                            "strcat can cause buffer overflow without length checks",
                        ));
                    }
                }
            }
        }

        violations
    }

    /// Check strncpy/wcsncpy calls for buffer overflow potential
    /// strncpy(dest, src, count) — overflow when count > dest size
    fn check_strncpy(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // strncpy(dest, src, count)
        if let Some(args) = self.get_function_arguments(node, source) {
            if args.len() >= 3 {
                let dest_name = args[0].trim();
                let count_expr = args[2].trim();

                if let Some(dest_info) = self
                    .buffer_in_scope_at(
                        dest_name,
                        &self.argument_identifier_node(node, 0).unwrap_or(*node),
                        source,
                        buffers,
                    )
                    .as_ref()
                {
                    // Provably safe by source content length: when the count is
                    // `strlen(src)`/`wcslen(src)`, the bytes copied equal the
                    // source's actual string length, not its buffer capacity.
                    // If that memset-established length fits the destination the
                    // copy is safe — keeps the bad-section overflow flagged
                    // (fill 100 > dest) while suppressing the good-section copy
                    // (fill 49 fits dest[50]).
                    // Static-only: see the strcpy gate's note on file-wide
                    // pointer aliasing for DynamicCalculated destinations.
                    if let BufferSize::Static(dest_s) = dest_info.size {
                        if let Some(src_var) = strlen_argument(count_expr) {
                            if let Some(content_len) =
                                buffer_size::memset_content_length(src_var, source, node)
                            {
                                if dest_s > content_len {
                                    return violations;
                                }
                            }
                        }
                    }

                    // Try plain numeric count
                    let count = if let Ok(c) = count_expr.parse::<usize>() {
                        Some(c)
                    } else {
                        // Try strlen/wcslen resolution (e.g., strlen(source) + 1)
                        self.resolve_strlen_plus_one(count_expr, buffers)
                    };

                    if let Some(c) = count {
                        if let BufferSize::Static(dest_s) | BufferSize::DynamicCalculated(dest_s) =
                            dest_info.size
                        {
                            if c > dest_s {
                                violations.push(self.create_library_violation(
                                    node,
                                    dest_name,
                                    dest_info,
                                    &format!(
                                        "strncpy copies {} bytes into {}-byte buffer",
                                        c, dest_s
                                    ),
                                ));
                            }
                        }
                        // Also check byte-level for malloc(N) without sizeof
                        if let Some(dest_bytes) = dest_info.alloc_bytes {
                            if c > dest_bytes && violations.is_empty() {
                                violations.push(self.create_library_violation(
                                    node,
                                    dest_name,
                                    dest_info,
                                    &format!(
                                        "strncpy copies {} bytes into {}-byte buffer",
                                        c, dest_bytes
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
        }

        violations
    }

    /// Check memcpy/memmove calls for buffer overflow potential
    fn check_memcpy(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // memcpy(dest, src, count)
        if let Some(args) = self.get_function_arguments(node, source) {
            if args.len() >= 3 {
                let dest_name = args[0].trim();
                let src_name = args[1].trim();
                let count_expr = args[2].trim();

                if let Some(dest_info) = self
                    .buffer_in_scope_at(
                        dest_name,
                        &self.argument_identifier_node(node, 0).unwrap_or(*node),
                        source,
                        buffers,
                    )
                    .as_ref()
                {
                    // Try to parse count — handle plain numbers, N*sizeof(T), and sizeof(src) patterns
                    let count = if let Ok(c) = count_expr.parse::<usize>() {
                        Some(c)
                    } else if count_expr.contains("sizeof") && count_expr.contains('*') {
                        // N*sizeof(T) pattern — evaluate as element count
                        if let Some(size) = buffer_size::calculate_malloc_size(count_expr) {
                            match size {
                                BufferSize::Static(s) | BufferSize::DynamicCalculated(s) => Some(s),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    } else if count_expr.contains("sizeof") {
                        // sizeof(src) pattern — use source buffer size
                        if let Some(src_info) = self
                            .buffer_in_scope_at(
                                src_name,
                                &self.argument_identifier_node(node, 1).unwrap_or(*node),
                                source,
                                buffers,
                            )
                            .as_ref()
                        {
                            match src_info.size {
                                BufferSize::Static(s) | BufferSize::DynamicCalculated(s) => Some(s),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    // Check 1: Element-count comparison (existing logic)
                    let mut already_flagged = false;
                    if let Some(c) = count {
                        if let BufferSize::Static(dest_s) | BufferSize::DynamicCalculated(dest_s) =
                            dest_info.size
                        {
                            if c > dest_s {
                                violations.push(self.create_library_violation(
                                    node,
                                    dest_name,
                                    dest_info,
                                    &format!(
                                        "memcpy copies {} bytes into {}-byte buffer",
                                        c, dest_s
                                    ),
                                ));
                                already_flagged = true;
                            }
                        }
                    }

                    // Check 2: Byte-level comparison (CWE-131 and CWE-193 detection)
                    // This catches cases where element counts match but byte counts don't
                    // (e.g., malloc(10) vs 10*sizeof(int)), and strlen-based count
                    // expressions (e.g., (strlen(src)+1)*sizeof(char))
                    if !already_flagged {
                        if let Some(message) =
                            self.memcpy_byte_overflow(count_expr, dest_info, buffers)
                        {
                            violations.push(
                                self.create_library_violation(node, dest_name, dest_info, &message),
                            );
                        }
                    }
                }
            }
        }

        violations
    }

    /// Check sprintf calls (always potentially unsafe)
    fn check_sprintf(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        if let Some(args) = self.get_function_arguments(node, source) {
            if !args.is_empty() {
                let dest_name = args[0].trim();

                if let Some(dest_info) = self
                    .buffer_in_scope_at(
                        dest_name,
                        &self.argument_identifier_node(node, 0).unwrap_or(*node),
                        source,
                        buffers,
                    )
                    .as_ref()
                {
                    // Only flag for known-size buffers; Dynamic-sized buffers can't be proven unsafe
                    if matches!(
                        dest_info.size,
                        BufferSize::Static(_) | BufferSize::DynamicCalculated(_)
                    ) {
                        violations.push(self.create_library_violation(
                            node,
                            dest_name,
                            dest_info,
                            "sprintf can cause buffer overflow; use snprintf instead",
                        ));
                    }
                }
            }
        }

        violations
    }

    /// Check gets calls (always unsafe)
    fn check_gets(
        &self,
        node: &Node,
        source: &str,
        buffers: &HashMap<String, BufferInfo>,
    ) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        if let Some(args) = self.get_function_arguments(node, source) {
            if !args.is_empty() {
                let dest_name = args[0].trim();

                if let Some(dest_info) = self
                    .buffer_in_scope_at(
                        dest_name,
                        &self.argument_identifier_node(node, 0).unwrap_or(*node),
                        source,
                        buffers,
                    )
                    .as_ref()
                {
                    violations.push(self.create_library_violation(
                        node,
                        dest_name,
                        dest_info,
                        "gets is inherently unsafe and can cause buffer overflow",
                    ));
                }
            }
        }

        violations
    }

    /// Extract function arguments from a call_expression node
    fn get_function_arguments(&self, node: &Node, source: &str) -> Option<Vec<String>> {
        // Find the argument_list node
        for child in node.child_nodes() {
            if child.kind() == "argument_list" {
                let mut args = Vec::new();
                for arg_node in child.child_nodes() {
                    if arg_node.kind() != "(" && arg_node.kind() != ")" && arg_node.kind() != "," {
                        let arg_text = &source[arg_node.start_byte()..arg_node.end_byte()];
                        args.push(arg_text.to_string());
                    }
                }
                return Some(args);
            }
        }
        None
    }

    /// Create a violation for dangerous library function
    fn create_library_violation(
        &self,
        node: &Node,
        buffer_name: &str,
        buffer_info: &BufferInfo,
        message: &str,
    ) -> RuleViolation {
        let start_point = node.start_position();

        let size_info = match &buffer_info.size {
            BufferSize::Static(s) => format!("size {}", s),
            BufferSize::DynamicCalculated(s) => format!("allocated size {}", s),
            BufferSize::Dynamic(expr) => format!("dynamic size ({})", expr),
            BufferSize::Symbolic(var) => format!("symbolic size ({})", var),
            BufferSize::Unknown => "unknown size".to_string(),
        };

        RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::High,
            message: format!("{}: Buffer '{}' with {} (allocated at line {})",
                           message, buffer_name, size_info, buffer_info.allocation_line),
            file_path: String::new(),
            line: start_point.row + 1,
            column: start_point.column + 1,
            suggestion: Some("Use safer alternatives like strncpy, strncat, snprintf, or fgets with proper size limits.".to_string()),
            ..Default::default()
        }
    }

    /// Get array node from subscript expression
    #[allow(dead_code)]
    fn get_subscript_array<'a>(&self, node: &'a Node<'a>) -> Option<Node<'a>> {
        node.child(0)
    }

    /// Get index node from subscript expression
    fn get_subscript_index<'a>(&self, node: &'a Node<'a>) -> Option<Node<'a>> {
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                if child.kind() != "[" && child.kind() != "]" && i > 0 {
                    return Some(child);
                }
            }
        }
        None
    }

    /// Generic loop bounds check (when the index variable is unknown): a `<`
    /// comparison in the loop condition with no `<=` alongside it. Matched on
    /// operator nodes rather than on `" < "` in the condition text, for the
    /// reason that loop bounds are read from nodes: a text match makes the
    /// verdict depend on the spacing around operators.
    fn check_for_loop_bounds_generic(&self, for_node: &Node, source: &str) -> bool {
        for child in for_node.child_nodes() {
            if (child.kind() == "binary_expression" || child.kind() == "comparison_expression")
                && subtree_has_strict_less_bound(child, source)
            {
                return true;
            }
        }
        false
    }

    /// Generic if bounds check (when the index variable is unknown). See
    /// [`Self::check_for_loop_bounds_generic`].
    fn check_if_bounds_generic(&self, if_node: &Node, source: &str) -> bool {
        for child in if_node.child_nodes() {
            if (child.kind() == "parenthesized_expression" || child.kind() == "binary_expression")
                && subtree_has_strict_less_bound(child, source)
            {
                return true;
            }
        }
        false
    }
}

/// Recursively search for a `parameter_list` node inside a declarator subtree.
/// Extract the single argument of a `strlen(VAR)` / `wcslen(VAR)` expression.
/// Returns `None` when `expr` is not a bare strlen/wcslen call (e.g. it has a
/// `+ 1` addend or wraps a more complex argument).
fn strlen_argument(expr: &str) -> Option<&str> {
    let expr = expr.trim();
    let inner = expr
        .strip_prefix("strlen(")
        .or_else(|| expr.strip_prefix("wcslen("))?;
    let arg = inner.strip_suffix(')')?.trim();
    if arg.is_empty() || arg.contains([',', '(', ')']) {
        return None;
    }
    Some(arg)
}

/// True when any `identifier` in `root`'s subtree has a name containing one
/// of `bound_substrings` -- the "an identifier named like a bound implies a
/// bounds check" heuristic, shared by `has_dynamic_bounds_check` (whole
/// containing function) and `check_while_loop_pointer_increment` (the loop
/// condition alone).
///
/// Matched against each identifier node's own text rather than the subtree's
/// raw span, so a comment or string literal mentioning "size"/"length"/
/// "count" cannot fake a bounds check. See [`BOUND_NAME_SUBSTRINGS`] for why
/// the per-name test is a substring match.
fn subtree_has_bound_named_identifier(root: Node, source: &str, bound_substrings: &[&str]) -> bool {
    query::find_descendants_of_kind(root, "identifier")
        .iter()
        .any(|id| {
            let text = &source[id.start_byte()..id.end_byte()];
            bound_substrings.iter().any(|s| text.contains(s))
        })
}

/// Non-numeric spellings of the null terminator that ends a C string or a
/// NULL-terminated pointer array (`argv`/`environ`-style). Numeric spellings
/// are handled by [`is_zero_valued_text`] instead, which asks what the literal
/// is *worth* rather than which spellings someone remembered to list -- the
/// enumerated form silently missed `0x00` and, worse, read it as a definitely
/// non-NUL constant, so `while (*p == 0x00) p++;` counted as terminator-bounded
/// when it is the one comparison that isn't.
///
/// What a walk compares against still decides whether the walk is bounded at
/// all -- see [`condition_has_terminator_bound`] -- so this stays a test for
/// *zero*, never "any integer literal".
const NULL_SENTINEL_LITERALS: &[&str] = &["'\\0'", "L'\\0'", "NULL", "nullptr"];

/// True when `text` is a numeric constant expression worth exactly zero, in any
/// spelling (`0`, `0x0`, `0x00`, `0UL`, `00`).
fn is_zero_valued_text(text: &str) -> bool {
    const_eval::try_evaluate_text_public(text, &HashMap::new()) == Some(0)
}

/// Names of object-like macros defined in this translation unit whose
/// replacement text is exactly a null terminator (`#define EOS '\0'`).
///
/// `const_eval::collect_macro_constants` cannot supply these: it evaluates
/// integer constant expressions, and a character literal is not one, so the
/// pervasive `#define EOS '\0'` spelling resolves to nothing there.
fn collect_null_sentinel_macros(root: &Node, source: &str) -> HashSet<String> {
    query::find_descendants_of_kind(*root, "preproc_def")
        .iter()
        .filter_map(|def| {
            let name = def.child_by_field_name("name")?;
            let value = def.child_by_field_name("value")?;
            let value_text = source[value.start_byte()..value.end_byte()].trim();
            (NULL_SENTINEL_LITERALS.contains(&value_text) || is_zero_valued_text(value_text))
                .then(|| source[name.start_byte()..name.end_byte()].to_string())
        })
        .collect()
}

/// The operator text of a `binary_expression`/`comparison_expression`, taken
/// from the operator NODE. Every bounds verdict in this rule keys off this
/// rather than off a substring of the condition, so that `i<n` and `i < n`
/// are the same code to the analysis.
fn binary_operator_text<'s>(node: &Node, source: &'s str) -> Option<&'s str> {
    if node.kind() != "binary_expression" && node.kind() != "comparison_expression" {
        return None;
    }
    let op = node.child_by_field_name("operator")?;
    Some(source[op.start_byte()..op.end_byte()].trim())
}

/// Text of `node`'s `field` operand with parentheses and casts peeled, or `""`
/// when there is no such operand.
fn operand_text<'s>(node: &Node, field: &str, source: &'s str) -> &'s str {
    match node.child_by_field_name(field) {
        Some(operand) => {
            let operand = strip_parens_and_casts(operand);
            source[operand.start_byte()..operand.end_byte()].trim()
        }
        None => "",
    }
}

/// True when `root`'s subtree holds a `<` comparison and no `<=` -- the
/// index-agnostic form of a safe upper bound, for the generic checks that run
/// when the loop's index variable could not be identified.
fn subtree_has_strict_less_bound(root: Node, source: &str) -> bool {
    let comparisons =
        query::find_descendants_of_kinds(root, &["binary_expression", "comparison_expression"]);
    !comparisons
        .iter()
        .any(|cmp| binary_operator_text(cmp, source) == Some("<="))
        && comparisons
            .iter()
            .any(|cmp| binary_operator_text(cmp, source) == Some("<"))
}

/// One layer of a declared type, read outward from the declared name: an
/// array of the size given (`None` when the size is not read) on its line,
/// or a pointer.
#[derive(Clone, Debug, PartialEq)]
enum TypeLayer {
    Array(Option<BufferSize>, usize),
    Pointer,
}

/// The array operand of a `subscript_expression`, as written.
fn subscript_base<'s>(node: Node, source: &'s str) -> Option<&'s str> {
    let base = node.child_by_field_name("argument")?;
    Some(source[base.start_byte()..base.end_byte()].trim())
}

/// The index operand of a `subscript_expression`, as written.
fn subscript_index_text<'s>(node: Node, source: &'s str) -> Option<&'s str> {
    let index = node.child_by_field_name("index")?;
    Some(source[index.start_byte()..index.end_byte()].trim())
}

/// True when `node` is exactly `buffer_name[index]` -- the read a sentinel
/// test has to be guarding for the walk to be terminator-bounded.
fn is_subscript_of(node: Node, source: &str, buffer_name: &str, index: &str) -> bool {
    let node = strip_parens_and_casts(node);
    node.kind() == "subscript_expression"
        && subscript_base(node, source) == Some(buffer_name)
        && subscript_index_text(node, source) == Some(index)
}

/// True when `root`'s subtree assigns to, increments or decrements `name`.
fn subtree_assigns_identifier(root: Node, source: &str, name: &str) -> bool {
    query::find_first_descendant(root, |n| {
        let field = match n.kind() {
            "assignment_expression" => "left",
            "update_expression" => "argument",
            _ => return false,
        };
        operand_text(&n, field, source) == name
    })
    .is_some()
}

/// True when `root`'s subtree steps `name` (`i++`, `--i`) or assigns it with
/// a compound operator (`i -= 1`): writes after which the last `name = N;`
/// no longer gives its value.
fn subtree_steps_identifier(root: Node, source: &str, name: &str) -> bool {
    query::find_first_descendant(root, |n| is_step_of_identifier(&n, source, name)).is_some()
}

/// True when `n` itself steps `name` or assigns it with a compound operator.
fn is_step_of_identifier(n: &Node, source: &str, name: &str) -> bool {
    let field = match n.kind() {
        "assignment_expression"
            if n.child_by_field_name("operator")
                .is_some_and(|op| op.kind() != "=") =>
        {
            "left"
        }
        "update_expression" => "argument",
        _ => return false,
    };
    operand_text(n, field, source) == name
}

/// True when `root`'s subtree stores into `buffer_name` at any index other
/// than `index`.
fn subtree_writes_buffer_at_other_index(
    root: Node,
    source: &str,
    buffer_name: &str,
    index: &str,
) -> bool {
    query::find_first_descendant(root, |n| {
        if n.kind() != "assignment_expression" {
            return false;
        }
        let Some(left) = n.child_by_field_name("left") else {
            return false;
        };
        let left = strip_parens_and_casts(left);
        left.kind() == "subscript_expression"
            && subscript_base(left, source) == Some(buffer_name)
            && subscript_index_text(left, source) != Some(index)
    })
    .is_some()
}

/// Bounded writes that place a terminator inside the length they are given:
/// safe for a length up to the whole array. Paired with the argument index
/// holding that length.
const TERMINATING_BOUNDED_WRITES: &[(&str, usize)] =
    &[("snprintf", 1), ("vsnprintf", 1), ("strlcpy", 2)];

/// Bounded writes that fill up to `n` bytes without promising a terminator:
/// safe only for `n <= size - 1`, which leaves the zero-initialised last byte
/// of the array intact. `strncat`/`strlcat` are deliberately absent -- their
/// length counts bytes appended *past* the existing contents, so it says
/// nothing about the total extent written.
const UNTERMINATING_BOUNDED_WRITES: &[(&str, usize)] =
    &[("strncpy", 2), ("memcpy", 2), ("memmove", 2), ("memset", 2)];

/// Evaluate a bounded write's length argument.
///
/// `sizeof(buf)` and `sizeof(buf) - N` are read against `effective_size`
/// first, because the general constant folder has no notion of this buffer's
/// declared size and falls back to `sizeof(x) >= 1` for an unknown operand --
/// a length of 1 would read as trivially safe and suppress a real finding.
fn write_length_value(
    len_arg: &Node,
    source: &str,
    buffer_name: &str,
    effective_size: usize,
    macro_constants: &HashMap<String, i64>,
) -> Option<i64> {
    let text: String = source[len_arg.start_byte()..len_arg.end_byte()]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let sizeof_rest = text
        .strip_prefix(&format!("sizeof({})", buffer_name))
        .or_else(|| text.strip_prefix(&format!("sizeof{}", buffer_name)));
    if let Some(rest) = sizeof_rest {
        if rest.is_empty() {
            return Some(effective_size as i64);
        }
        let offset: i64 = rest.strip_prefix('-')?.parse().ok()?;
        return Some(effective_size as i64 - offset);
    }
    const_eval::try_evaluate_expr(len_arg, source, macro_constants)
}

/// True when `value` initialises an array so that its last byte is NUL:
/// `= { 0 }`, `= {}`, or a string literal that fits inside `size` (a literal
/// exactly filling the array is legal C and carries no terminator, which is
/// why the length is compared rather than assumed).
fn is_zero_fill_initializer(value: Node, source: &str, size: usize) -> bool {
    match value.kind() {
        "initializer_list" => {
            let mut cursor = value.walk();
            let all_zero = value
                .named_children(&mut cursor)
                .all(|c| source[c.start_byte()..c.end_byte()].trim() == "0");
            all_zero
        }
        "string_literal" => {
            // Escapes make this an over-count of the initialised bytes, which
            // errs toward rejecting -- the safe direction here.
            source[value.start_byte()..value.end_byte()]
                .trim()
                .len()
                .saturating_sub(2)
                < size
        }
        _ => false,
    }
}

/// True when `name` is declared inside `func_node` as an array of `size`
/// elements whose initialiser leaves a NUL in the last one.
fn local_array_is_zero_initialized(
    func_node: &Node,
    source: &str,
    name: &str,
    size: usize,
) -> bool {
    query::find_descendants_of_kind(*func_node, "init_declarator")
        .iter()
        .any(|decl| {
            let Some(declarator) = decl.child_by_field_name("declarator") else {
                return false;
            };
            if declarator.kind() != "array_declarator" {
                return false;
            }
            if declarator
                .child_by_field_name("declarator")
                .map(|inner| source[inner.start_byte()..inner.end_byte()].trim())
                != Some(name)
            {
                return false;
            }
            decl.child_by_field_name("value")
                .is_some_and(|value| is_zero_fill_initializer(value, source, size))
        })
}

/// `node` with parentheses and casts peeled off, so `((void *)0)` and `0` are
/// the same expression to the sentinel tests below.
fn strip_parens_and_casts<'a>(node: Node<'a>) -> Node<'a> {
    let mut cur = node;
    loop {
        let inner = match cur.kind() {
            "parenthesized_expression" => cur.named_child(0),
            "cast_expression" => cur.child_by_field_name("value"),
            _ => None,
        };
        match inner {
            Some(n) => cur = n,
            None => return cur,
        }
    }
}

/// True when `node` denotes the null terminator: one of
/// [`NULL_SENTINEL_LITERALS`], or a macro that expands to one.
fn is_null_sentinel(node: Node, source: &str, sentinel_macros: &HashSet<String>) -> bool {
    let n = strip_parens_and_casts(node);
    let text = source[n.start_byte()..n.end_byte()].trim();
    NULL_SENTINEL_LITERALS.contains(&text)
        || is_zero_valued_text(text)
        || sentinel_macros.contains(text)
}

/// True when `node` denotes a constant that is definitely *not* the null
/// terminator -- a non-`'\0'` character literal, a non-zero integer literal, or
/// a name that is not a known null-sentinel macro. Used only for the `==`
/// direction, where a non-NUL comparand is what makes the walk terminate.
fn is_non_null_constant(node: Node, source: &str, sentinel_macros: &HashSet<String>) -> bool {
    let n = strip_parens_and_casts(node);
    if !matches!(n.kind(), "char_literal" | "number_literal" | "identifier") {
        return false;
    }
    !is_null_sentinel(n, source, sentinel_macros)
}

/// True when `node` reads through the walked pointer -- a dereference (`*p`), a
/// subscript (`p[0]`), a field access, or an assignment capturing such a read
/// (`(c = *p++)`). This is the operand a sentinel comparison has to be testing
/// for the comparison to be a terminator check rather than an unrelated scalar
/// one.
fn reads_walked_data(node: Node, source: &str) -> bool {
    let n = strip_parens_and_casts(node);
    match n.kind() {
        "pointer_expression" => n
            .child_by_field_name("operator")
            .is_some_and(|o| &source[o.start_byte()..o.end_byte()] == "*"),
        "subscript_expression" | "field_expression" => true,
        "assignment_expression" => n.child_by_field_name("right").is_some_and(|r| {
            let r = strip_parens_and_casts(r);
            r.kind() == "call_expression" || reads_walked_data(r, source)
        }),
        _ => false,
    }
}

/// As [`reads_walked_data`], plus a bare producer call -- the
/// `while (fgets(line, sizeof line, fp) != NULL)` / `while (readdir(d) != NULL)`
/// shape, where the loop stops on the call's sentinel return. Accepted only
/// against an explicit sentinel comparison, never as a bare truth value.
fn is_terminator_read_operand(node: Node, source: &str) -> bool {
    let n = strip_parens_and_casts(node);
    n.kind() == "call_expression" || reads_walked_data(n, source)
}

/// True when `node`, used directly as a truth value, is a read through a
/// pointer -- the sentinel test with the comparison left implicit
/// (`while (*s)`, `while (p != NULL && *p)`, `while (!*s)`) -- or a NUL-false
/// `<ctype.h>` classifier applied to one, which is the same test written as a
/// predicate (`while (isdigit(*z))`). Recurses through `&&`, `||` and `!` so a
/// compound condition counts on either operand, which is what makes
/// `while (end_not_reached && IS_DIGIT(*curr))` read correctly.
fn boolean_operand_reads_walked_data(node: Node, source: &str) -> bool {
    let n = strip_parens_and_casts(node);
    if n.kind() == "binary_expression" {
        let is_logical = n
            .child_by_field_name("operator")
            .is_some_and(|o| matches!(&source[o.start_byte()..o.end_byte()], "&&" | "||"));
        if !is_logical {
            return false;
        }
        return n
            .child_by_field_name("left")
            .is_some_and(|l| boolean_operand_reads_walked_data(l, source))
            || n.child_by_field_name("right")
                .is_some_and(|r| boolean_operand_reads_walked_data(r, source));
    }
    if n.kind() == "unary_expression" {
        return n
            .child_by_field_name("argument")
            .is_some_and(|a| boolean_operand_reads_walked_data(a, source));
    }
    reads_walked_data(n, source) || is_nul_false_classifier_call(n, source)
}

/// `<ctype.h>` classifiers that are FALSE for the null terminator, so
/// `while (isX(*p)) p++;` stops at the end of a NUL-terminated string exactly
/// as `while (*p != 0) p++;` does.
///
/// `iscntrl` and `isascii` are deliberately absent: both are TRUE for `'\0'`,
/// so a walk they gate is not terminator-bounded and must stay flagged. That
/// asymmetry is the whole reason this is a list and not "any call named `is*`".
const NUL_FALSE_CTYPE_CLASSIFIERS: &[&str] = &[
    "isalnum", "isalpha", "isblank", "isdigit", "isgraph", "islower", "isprint", "ispunct",
    "isspace", "isupper", "isxdigit",
];

/// Does `name` name one of [`NUL_FALSE_CTYPE_CLASSIFIERS`], allowing for the
/// project-local aliases these are almost always reached through?
///
/// Matched on the normalised name's *suffix* because the wrappers are named
/// every which way -- `sqlite3Isdigit`, `IS_DIGIT`, `ISDIGIT`, lua's `lisdigit`
/// -- while all of them end in the classifier they forward to. Underscores are
/// dropped and case folded first, so `IS_DIGIT` and `isdigit` are one name.
///
/// A suffix match alone would be far too generous, which is why the caller also
/// requires the argument to be a read through the pointer the loop walks: a
/// classifier applied to something else says nothing about this walk.
fn is_nul_false_classifier_name(name: &str) -> bool {
    let normalized: String = name
        .chars()
        .filter(|c| *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    NUL_FALSE_CTYPE_CLASSIFIERS
        .iter()
        .any(|c| normalized.ends_with(c))
}

/// Maximum wrapper calls unwrapped around a classifier's argument. Two covers
/// every observed shape (`isspace(UCHAR(*p))`, `lisdigit(cast_uchar(**pc))`);
/// the bound is here so a pathological nest cannot walk the tree forever.
const MAX_CLASSIFIER_ARG_WRAPPERS: usize = 2;

/// True when `node`, after peeling parens, casts and up to
/// [`MAX_CLASSIFIER_ARG_WRAPPERS`] single-argument wrapper calls, reads through
/// a pointer. The wrappers are the `(unsigned char)` coercion every codebase
/// puts around a `<ctype.h>` argument, spelled as a macro or a function
/// depending on the project -- `UCHAR(*pc->p)`, `cast_uchar(**pc)`.
fn classifier_arg_reads_walked_data(node: Node, source: &str, depth: usize) -> bool {
    let n = strip_parens_and_casts(node);
    if reads_walked_data(n, source) {
        return true;
    }
    if depth >= MAX_CLASSIFIER_ARG_WRAPPERS || n.kind() != "call_expression" {
        return false;
    }
    let Some(args) = n.child_by_field_name("arguments") else {
        return false;
    };
    let inner: Vec<Node> = args
        .child_nodes()
        .filter(|a| a.is_named() && a.kind() != "comment")
        .collect();
    match inner.as_slice() {
        [only] => classifier_arg_reads_walked_data(*only, source, depth + 1),
        _ => false,
    }
}

/// True when `node` is a call to a NUL-false `<ctype.h>` classifier applied to
/// a read through the walked pointer.
///
/// This is the same insight as the sentinel test one layer up: the classifier
/// is false for `'\0'`, so it *is* the terminator check, just written as a
/// predicate. `while (sqlite3Isdigit(*z)) z++;` cannot run off the end of a
/// terminated string any more than `while (*z != 0) z++;` can.
fn is_nul_false_classifier_call(node: Node, source: &str) -> bool {
    let n = strip_parens_and_casts(node);
    if n.kind() != "call_expression" {
        return false;
    }
    let Some(callee) = n.child_by_field_name("function") else {
        return false;
    };
    if callee.kind() != "identifier"
        || !is_nul_false_classifier_name(&source[callee.start_byte()..callee.end_byte()])
    {
        return false;
    }
    let Some(args) = n.child_by_field_name("arguments") else {
        return false;
    };
    args.child_nodes()
        .filter(|a| a.is_named() && a.kind() != "comment")
        .any(|a| classifier_arg_reads_walked_data(a, source, 0))
}

/// True when the loop is bounded by a counter that provably decreases by one on
/// every iteration, in either of the two places the idiom is written:
///
/// * in the condition -- `while (n--)`, `while (--left != 0)`, `while (tmp--)`.
///   The decrement runs whenever the condition is evaluated, so the loop cannot
///   run more times than the counter's initial value.
/// * as an unconditional statement at the top level of the body --
///   `while (left) { *p++ = ...; left--; }`. Top level is what makes it
///   *dominate* the pointer increment; a decrement nested inside an `if`, a
///   `switch` or an inner loop may not run on an iteration that still advances
///   the pointer, and is deliberately not accepted.
///
/// Only the unary `--` counts. `left -= len` is the same idiom to a reader but
/// not to this test: it terminates only if `len` is positive, and hostap's
/// `left -= len; rpos += len;` pairs it with a pointer advanced by that same
/// variable amount -- a bound that exists in the data, not in the loop shape.
/// Those stay flagged.
///
/// A counter that the loop reads *through* is never accepted: `while (p--)`
/// with `*p` in the body walks a pointer downward, which is a walk to bound
/// rather than a bound on one. Note this cannot be phrased as "not one of the
/// incremented pointers" -- that list collects `--` updates too, so a genuine
/// counter decremented in the body would exclude itself.
fn loop_has_decrementing_counter_bound(condition: Node, body: Node, source: &str) -> bool {
    let dereferenced = |name: &str| -> bool {
        [condition, body].iter().any(|root| {
            query::find_descendants_of_kinds(
                *root,
                &[
                    "pointer_expression",
                    "subscript_expression",
                    "field_expression",
                ],
            )
            .iter()
            .any(|n| {
                n.child_by_field_name("argument")
                    .into_iter()
                    .chain(n.child_by_field_name("value"))
                    .any(|a| {
                        let a = strip_parens_and_casts(a);
                        a.kind() == "identifier" && source[a.start_byte()..a.end_byte()] == *name
                    })
            })
        })
    };

    let decremented_name = |u: &Node| -> Option<String> {
        let op = u.child_by_field_name("operator")?;
        if &source[op.start_byte()..op.end_byte()] != "--" {
            return None;
        }
        let arg = u.child_by_field_name("argument")?;
        if arg.kind() != "identifier" {
            return None;
        }
        let name = source[arg.start_byte()..arg.end_byte()].to_string();
        (!dereferenced(&name)).then_some(name)
    };

    if query::find_descendants_of_kind(condition, "update_expression")
        .iter()
        .any(|u| decremented_name(u).is_some())
    {
        return true;
    }

    // Body form: the condition must be exactly the counter's truthiness, so
    // that the identifier the body decrements is unambiguously the one the
    // loop tests. `while (*c != K)` and `while (!done)` name identifiers too,
    // and neither is a counter.
    let counter = strip_parens_and_casts(condition);
    if counter.kind() != "identifier" {
        return false;
    }
    let counter = &source[counter.start_byte()..counter.end_byte()];
    body.child_nodes()
        .filter(|st| st.kind() == "expression_statement")
        .filter_map(|st| st.named_child(0))
        .filter(|e| e.kind() == "update_expression")
        .any(|e| decremented_name(&e).as_deref() == Some(counter))
}

/// True when `condition` bounds the walk through a *terminator* rather than a
/// size comparison, which is all `check_while_loop_pointer_increment`'s
/// relational and bound-name tests look for. Without this the most common
/// correct C idiom there is -- scanning to a NUL/NULL sentinel -- reads as an
/// unbounded pointer increment.
///
/// Which comparand terminates the walk is decided by the operator, because the
/// question is only ever "does the NUL byte stop this loop?":
///
/// - `*p != K` continues while the pointee differs from `K`, so the terminator
///   stops it exactly when `K` is NUL. `while (*p != 0)`, `while (*p != EOS)`
///   and `while ((c = *p++) != 0)` are bounded; `while (*p != delim)` and
///   `while (*p != 0xFE)` are the genuine violations and stay flagged.
/// - `*p == K` continues while the pointee equals `K`, so the terminator stops
///   it for every `K` except NUL -- `while (*p == '-') p++;` cannot run off the
///   end of a terminated string.
///
/// Three further shapes count: a bare dereference used as the truth value
/// (`while (*s) s++;`); a NUL-false `<ctype.h>` classifier applied to such a
/// read (`while (sqlite3Isdigit(*z)) z++;`), which is the terminator test
/// written as a predicate -- see [`is_nul_false_classifier_call`]; and a
/// `==`/`!=` naming one of the loop's own incremented pointers as a bare
/// identifier, which is either an explicit end-pointer stop
/// (`while (filepnt != fileend)`) or a pointer-array sentinel scan
/// (`while (path != NULL && *path != NULL)`).
///
/// The comparison's other operand must be a read *through* a pointer (or a
/// producer call), so testing a neighbouring scalar against zero is never
/// mistaken for a terminator check.
fn condition_has_terminator_bound(
    condition: Node,
    source: &str,
    incremented: &[String],
    sentinel_macros: &HashSet<String>,
) -> bool {
    if boolean_operand_reads_walked_data(condition, source) {
        return true;
    }
    query::find_descendants_of_kind(condition, "binary_expression")
        .iter()
        .any(|cmp| {
            let Some(op) = cmp.child_by_field_name("operator") else {
                return false;
            };
            let op = &source[op.start_byte()..op.end_byte()];
            if !matches!(op, "==" | "!=") {
                return false;
            }
            let (Some(left), Some(right)) = (
                cmp.child_by_field_name("left"),
                cmp.child_by_field_name("right"),
            ) else {
                return false;
            };
            for (value, other) in [(left, right), (right, left)] {
                let terminates = if op == "!=" {
                    is_null_sentinel(other, source, sentinel_macros)
                } else {
                    is_non_null_constant(other, source, sentinel_macros)
                };
                if terminates && is_terminator_read_operand(value, source) {
                    return true;
                }
                let bare = strip_parens_and_casts(value);
                if bare.kind() == "identifier"
                    && incremented
                        .iter()
                        .any(|p| p == &source[bare.start_byte()..bare.end_byte()])
                {
                    return true;
                }
            }
            false
        })
}

fn find_param_list_node<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    if node.kind() == "parameter_list" {
        return Some(*node);
    }
    for child in node.child_nodes() {
        if let Some(found) = find_param_list_node(&child) {
            return Some(found);
        }
    }
    None
}

/// Whether `outer` spans `inner` in the source.
/// The name a declarator declares through pointer and parenthesized
/// declarators (`*p`, `(*p)`), when it is a plain object's.
fn declared_name(declarator: Node<'_>) -> Option<Node<'_>> {
    let mut d = declarator;
    while matches!(d.kind(), "pointer_declarator" | "parenthesized_declarator") {
        d = d
            .child_by_field_name("declarator")
            .or_else(|| d.named_child(0))?;
    }
    (d.kind() == "identifier").then_some(d)
}

fn spans(outer: &Node, inner: &Node) -> bool {
    outer.start_byte() <= inner.start_byte() && outer.end_byte() >= inner.end_byte()
}
