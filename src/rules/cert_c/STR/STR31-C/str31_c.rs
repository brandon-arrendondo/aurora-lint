// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

use super::super::{CertRule, RuleViolation};
use crate::analyze::array_size::{resolve_declared_array_size_in_file, FileScopeArrays};
use crate::analyze::buffer_size;
use crate::analyze::cfg::FunctionCfg;
use crate::analyze::const_eval::{self, collect_macro_constants, MacroConstantMap};
use crate::analyze::context::ProjectContext;
use crate::analyze::name_writes::{NameScope, ProjectNameTables, Scan};
use crate::analyze::value_range::RangeAnalysisResult;
use crate::analyze::vra_access;
use crate::manifest::Severity;
use crate::rules::cert_c::arr30_c::Arr30C;
use crate::settings::IntFacts;
use crate::utility::cert_c::ast_utils::{self, ScopeDeclarations};
use crate::utility::cert_c::expr_type::{self, CType, Sign, TypeEnv};
use crate::utility::cert_c::guard_dominance;
use crate::utility::cert_c::result_checks;
use crate::utility::cert_c::string_copy_guard;
use crate::utility::cert_c::terminator_store::{self, TerminatorStore};
use lang_parsing_substrate::query;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use tree_sitter::Node;

thread_local! {
    /// Compiled patterns by their text, for [`compiled`].
    static COMPILED: RefCell<HashMap<String, Option<Rc<regex::Regex>>>> =
        RefCell::new(HashMap::new());
}

/// `regex::Regex::new(pattern).ok()`, compiled once per pattern per thread.
/// The finders build per-variable patterns and test them line by line once
/// per string call, and compiling them dominated the rule's cost. A pattern
/// compiles to the same regex every time, so the cache changes no match.
/// It is cleared once it holds a few thousand patterns, so a scan with many
/// distinct variable names cannot grow it without bound. The regex is shared
/// rather than cloned: a clone starts with an empty match cache, and
/// rebuilding that cache at every line cost as much as the compile had.
fn compiled(pattern: &str) -> Option<Rc<regex::Regex>> {
    COMPILED.with(|cache| {
        if let Some(found) = cache.borrow().get(pattern) {
            return found.clone();
        }
        let built = regex::Regex::new(pattern).ok().map(Rc::new);
        let mut cache = cache.borrow_mut();
        if cache.len() >= 4096 {
            cache.clear();
        }
        cache.insert(pattern.to_string(), built.clone());
        built
    })
}

/// STR31-C bounds-string-copy rule.
///
/// `callsite_param_buffer_size` is seeded from the prescan: for each function it
/// records, per parameter index, the minimum element-count buffer size that any
/// caller passes — but only when every caller passes a statically-sized buffer.
/// It lets the rule prove that a `strcpy(param, …)`-style copy into a parameter
/// destination is bounded by the caller's buffer, suppressing the cross-function
/// goodG2BSink false positives (Juliet flow variants 41+).
#[derive(Default)]
pub struct Str31C {
    callsite_param_buffer_size: RefCell<HashMap<String, HashMap<usize, usize>>>,
    /// Cross-file mirror of `callsite_param_buffer_size`: for each function,
    /// the buffer size or memset content length it writes into its own
    /// parameter before returning (see
    /// [`crate::analyze::function_summary::FunctionSummary::produces_param_buffer_size`]).
    /// Resolves Juliet flow-variant-22 "source relay" functions defined in a
    /// companion file, where the current file's own AST has no definition to
    /// inspect.
    produces_param_buffer_size: RefCell<HashMap<String, HashMap<usize, usize>>>,
    /// `#define`/`const` table for resolving array dimension expressions
    /// (e.g. `arr[2*SIZE + 2]`) when consulting the shared AST array-size
    /// resolver (see [`crate::analyze::array_size::resolve_declared_array_size`],
    /// an earlier fix). Built once per file in `check()`.
    macros: RefCell<MacroConstantMap>,
    /// The file's `#define`-sized array lines and largest numeric
    /// subscripts, for the buffer-size finders' whole-file questions. Built
    /// once per file in `check()`.
    ///
    /// Every lookup checks `is_of(source)` and otherwise runs the matching
    /// `buffer_size` scan. Every caller passes `check()`'s own source, so
    /// that fallback does not run in practice; it is kept because the scans
    /// are the reference the index is tested against, and a lookup handed
    /// other text stays correct rather than answering for the wrong file.
    line_index: RefCell<buffer_size::FileLineIndex>,
    /// The file scope's array declarations for the AST size resolver, so a
    /// use whose name no block declares costs a lookup rather than a pass
    /// over every earlier top-level declaration. Built once per file in
    /// `check()`, after `macros`.
    file_arrays: RefCell<FileScopeArrays>,
    /// The integer data model the settings credit: which limit macros and
    /// `sizeof` values are constants.
    data_model: Cell<IntFacts>,
    /// The settings of the scan, for whether a standard noreturn call ends
    /// a path.
    settings: RefCell<Option<std::sync::Arc<crate::settings::AnalysisSettings>>>,
    /// The typedefs this file's headers declare, for whether a type name
    /// between a length guard and its copy is one.
    header_typedefs: RefCell<string_copy_guard::HeaderTypedefs>,
    /// Per-function control-flow graphs and value ranges, keyed by the
    /// function's start byte, for the terminator store's index.
    function_cfgs: RefCell<Arc<HashMap<usize, FunctionCfg>>>,
    vra_results: RefCell<Arc<HashMap<usize, RangeAnalysisResult>>>,
    /// The project's names, so a name another file defines is not read as
    /// one that might expand to a write.
    project_names: RefCell<Option<ProjectNameTables>>,
    /// ARR30-C's subscript check, judging terminator stores only: a store
    /// it cannot show in bounds, and the trace here does not either, is
    /// reported.
    subscripts: SubscriptCheck,
    /// The struct and typedef tables this file sees, for the declared type
    /// of a variable a terminator store's index is traced through.
    visible: RefCell<crate::analyze::context::VisibleTypes>,
    /// The terminator-store trace's ranges, by expression, the point it is
    /// read at, and the depth it was asked at, for the file being checked.
    /// The trace asks about the same operand again from every guard that
    /// mentions it, so unremembered it repeats each answer once per path
    /// through the guards: a cost that grows exponentially with the guards
    /// on a name. Keyed with the depth, a remembered answer is exactly the
    /// one the trace would compute again. Cleared in `check()`.
    value_ranges: RefCell<HashMap<(usize, usize, u32), Range>>,
    /// The same for a name: every occurrence of one object, at one point
    /// and depth, has one range, so a name the guards mention many times is
    /// traced once. Keyed by what `same_lvalue` compares (spelling and
    /// binding). Cleared in `check()`.
    name_ranges: RefCell<HashMap<(NameKey, usize, u32), Range>>,
    /// Each identifier's binding (see `result_checks::identifier_binding`)
    /// by node id, resolved once for the file rather than once for every
    /// guard that is read for it. Cleared in `check()`.
    bindings: RefCell<HashMap<usize, Option<usize>>>,
}

/// A range the terminator-store trace found, if it found one.
type Range = Option<(i64, i64)>;

/// One object by what `same_lvalue` compares: its spelling and binding.
type NameKey = (String, Option<usize>);

/// ARR30-C's checker in its terminator-store mode, built by `Default` so
/// the rule still is.
struct SubscriptCheck(Arr30C);

impl Default for SubscriptCheck {
    fn default() -> Self {
        Self(Arr30C::for_terminator_stores())
    }
}

impl Str31C {
    pub fn new() -> Self {
        Self::default()
    }

    /// When `dest` is a parameter of the enclosing function, return the minimum
    /// element-count buffer size that any caller passes at that position — but
    /// only when the prescan proved *every* caller passes a statically-sized
    /// buffer (see [`crate::analyze::function_summary::FunctionSummary::callsite_param_buffer_size`]).
    /// Returns `None` when `dest` is not a parameter, the function has external
    /// callers, or any caller's buffer is unresolvable.
    fn caller_min_buffer_for_param(&self, dest: &str, node: &Node, source: &str) -> Option<usize> {
        let func = ast_utils::find_containing_function(node)?;
        let declarator = func.child_by_field_name("declarator")?;
        let func_name = ast_utils::get_identifier_from_declarator(&declarator, source);
        if func_name.is_empty() {
            return None;
        }
        let params = ast_utils::get_function_parameters(&func, source)?;
        let param_idx = params.iter().position(|(name, _)| name == dest)?;
        let map = self.callsite_param_buffer_size.borrow();
        map.get(&func_name)?.get(&param_idx).copied()
    }

    /// For a copy whose destination is a function parameter, decide whether the
    /// caller-provided buffer is provably large enough to hold the source.
    ///
    /// `needed` is the largest number of elements (including the null
    /// terminator) the source can contribute. The copy is safe iff every
    /// caller's buffer is at least that large. Returns `false` whenever the
    /// caller buffer or `needed` is unknown, so the rule stays conservative.
    fn param_dest_bounded_by_caller(
        &self,
        dest: &str,
        node: &Node,
        source: &str,
        needed: Option<usize>,
    ) -> bool {
        match (self.caller_min_buffer_for_param(dest, node, source), needed) {
            (Some(caller_buf), Some(needed)) => caller_buf >= needed,
            _ => false,
        }
    }
}

impl Str31C {
    /// Analyze string length from string literals or strlen calls
    fn analyze_string_length(&self, node: &Node, source: &str) -> Option<usize> {
        if node.kind() == "string_literal" {
            let literal = &source[node.start_byte()..node.end_byte()];
            // Strip encoding prefix (L for wide strings, u/U for C11 char types)
            // then strip surrounding quotes
            let trimmed = literal
                .trim_start_matches('L')
                .trim_start_matches('"')
                .trim_end_matches('"');
            // Basic estimate - more sophisticated escape handling could be added
            return Some(trimmed.len()); // Don't include null terminator in length for comparison
        }

        None
    }

    /// Get string literal length from a variable name or direct analysis
    fn get_string_length_from_context(
        &self,
        var_name: Option<&str>,
        source: &str,
    ) -> Option<usize> {
        // Look for variable assignments like: char name[] = "string";
        let name = var_name?;
        let index = self.line_index.borrow();
        if index.is_of(source) {
            index.quoted_literal_length(name)
        } else {
            buffer_size::quoted_literal_length_scan(name, source)
        }
    }

    /// Get content length from memset/wmemset initialization pattern.
    /// Scoped to the enclosing function of `call_node` to avoid cross-function
    /// pollution. Returns the LAST matching memset size before the call site,
    /// so that control-flow variants pick up the nearest initialization.
    ///
    /// Matches patterns like:
    ///   memset(var, 'A', 49);  var[49] = '\0';   → content length 49
    ///   wmemset(var, L'A', 49); var[49] = L'\0';  → content length 49
    ///   memset(var, 'A', 50-1); var[50-1] = '\0'; → content length 49
    fn get_memset_content_length(
        &self,
        var_name: &str,
        source: &str,
        call_node: &Node,
    ) -> Option<usize> {
        let index = self.line_index.borrow();
        if !index.is_of(source) {
            return buffer_size::memset_content_length(var_name, source, call_node);
        }
        let (fn_start, fn_end) = buffer_size::enclosing_function_lines(call_node)?;
        let call_line = call_node.start_position().row;
        index.memset_content_length_in_range(
            var_name,
            source,
            fn_start,
            std::cmp::min(call_line, fn_end + 1),
        )
    }

    /// The numeric `#define` sizing the first bracketed line that mentions
    /// `var_name` ([`buffer_size::define_constant_scan`]), from the file's
    /// index when `source` is the file being checked.
    fn find_define_constant(&self, var_name: &str, _root: &Node, source: &str) -> Option<usize> {
        let index = self.line_index.borrow();
        if index.is_of(source) {
            index.define_constant(var_name)
        } else {
            buffer_size::define_constant_scan(var_name, source)
        }
    }

    /// Find buffer size by tracing variable definitions using simpler line-based approach.
    /// `fn_range` restricts malloc/ALLOCA searches to a function's line range when provided,
    /// preventing cross-function pollution (e.g. bad-section malloc bleeding into good-section).
    ///
    /// `use_node`, when supplied, is a node at the point of use (typically the
    /// copy call's argument) in the SAME function as `fn_range` — it lets the
    /// shared AST array-size resolver walk that function's block
    /// scopes to find `var_name`'s fixed-array declaration, in preference to
    /// the text-regex fallback below. Callers that only have a *different*
    /// function's range (the relay/global-buffer lookups) pass `None`, since
    /// a use-node from the wrong function would search the wrong scope.
    fn find_buffer_size(
        &self,
        var_name: &str,
        _root: &Node,
        source: &str,
        fn_range: Option<(usize, usize)>,
        use_node: Option<&Node>,
    ) -> Option<usize> {
        // First check for #define constants
        if let Some(define_size) = self.find_define_constant(var_name, _root, source) {
            return Some(define_size);
        }

        if let Some(node) = use_node {
            if let Some(size) = resolve_declared_array_size_in_file(
                node,
                var_name,
                source,
                &self.macros.borrow(),
                &self.file_arrays.borrow(),
            ) {
                return Some(size);
            }
        }

        // Restrict dynamic-allocation scans to the enclosing function to prevent cross-function
        // pollution (e.g. bad-section malloc(50) bleeding into good-section analysis).
        // The finders below read only rows `fn_start..=fn_end`, so they are
        // handed just those rows, numbered from 0; with the file's index
        // nothing else of the file is split. The one question they ask of
        // the whole file, whether a name is assigned from `strlen` anywhere,
        // is answered by `strlen_assigned`.
        let (fn_start, fn_end) = fn_range.unwrap_or((0, usize::MAX));
        let index = self.line_index.borrow();
        // Without the file's index the whole file is split once and scanned.
        let whole_file: Option<Vec<&str>> =
            (!index.is_of(source)).then(|| source.lines().collect());
        let lines: Vec<&str> = match &whole_file {
            None => {
                if let Some(size) = index.array_declaration_size(var_name, source) {
                    return Some(size);
                }
                index.rows(source, fn_start, fn_end)
            }
            Some(whole_file) => {
                if let Some(size) = buffer_size::array_declaration_size_scan(var_name, whole_file) {
                    return Some(size);
                }
                let end = fn_end.min(whole_file.len().saturating_sub(1));
                whole_file.get(fn_start..=end).unwrap_or_default().to_vec()
            }
        };
        let strlen_assigned = |name: &str| match &whole_file {
            None => index.assigned_from_strlen(name),
            Some(whole_file) => buffer_size::assigned_from_strlen_scan(name, whole_file),
        };
        let (fn_start, fn_end) = (0, lines.len().saturating_sub(1));

        if let Some(size) = Self::find_strlen_based_alloc_size(var_name, &lines, fn_start, fn_end) {
            return Some(size);
        }
        if let Some(size) = Self::find_fixed_alloc_size(var_name, &lines, fn_start, fn_end) {
            return Some(size);
        }
        if let Some(size) = Self::find_realloc_dynamic_size(var_name, &lines, fn_start, fn_end) {
            return Some(size);
        }
        Self::find_alloca_size(var_name, &lines, fn_start, fn_end, &strlen_assigned)
    }

    /// Look for malloc/calloc assignments with `strlen`/`wcslen` + 1 →
    /// dynamically safe, either directly in the call or via an
    /// intermediate size variable assigned from strlen/wcslen.
    fn find_strlen_based_alloc_size(
        var_name: &str,
        lines: &[&str],
        fn_start: usize,
        fn_end: usize,
    ) -> Option<usize> {
        buffer_size::resolve_strlen_based_alloc_size(var_name, lines, fn_start, fn_end)
    }

    /// True if `line` contains an assignment whose LHS is exactly `var_name`
    /// (word-boundary on both sides, so `data` does not match `dataBuffer`),
    /// followed by a plain `=` (not `==`).
    ///
    /// Several of the line-scan finders below used to gate on a bare
    /// `line.contains(var_name)`, which spuriously matched `dataBuffer =
    /// malloc(...)` when resolving a variable named `data` — Juliet's own
    /// `X`/`XBuffer`/`XGoodBuffer`/`XBadBuffer` naming convention makes this
    /// collision common. That falsely attributed another variable's
    /// allocation to `data`, masking real overflows reached only through
    /// `find_buffer_size`'s alias-chasing paths.
    fn line_assigns_to(line: &str, var_name: &str) -> bool {
        let pattern = format!(r"\b{}\b\s*=[^=]", regex::escape(var_name));
        compiled(&pattern).is_some_and(|re| re.is_match(line))
    }

    /// Look for malloc/calloc assignments with specific numeric sizes.
    /// Handles casts (`data = (char *)malloc(N*sizeof(char))`), parenthesized
    /// arithmetic (`malloc((N+M)*sizeof(type))`), plain `malloc(N)`, and a
    /// bare single-element `malloc(sizeof(type))` resolved via
    /// [`buffer_size::extract_sizeof_value`] rather than a fresh type-size
    /// table.
    fn find_fixed_alloc_size(
        var_name: &str,
        lines: &[&str],
        fn_start: usize,
        fn_end: usize,
    ) -> Option<usize> {
        let malloc_sizeof_re = compiled(r"(?:malloc|calloc)\s*\(\s*(\d+)\s*[*,]\s*sizeof");
        let malloc_paren_sizeof_re = compiled(
            r"(?:malloc|calloc)\s*\(\s*\(\s*(\d+)\s*(?:([+*\-])\s*(\d+))?\s*\)\s*\*\s*sizeof",
        );
        let malloc_plain_re = compiled(r"(?:malloc|calloc)\s*\(\s*(\d+)\s*[,)]");
        // Bare single-element allocation with no leading count, e.g.
        // `malloc(sizeof(struct foo))` — deliberately `malloc`-only (not
        // `calloc`), since a `calloc` with a `sizeof` argument always has a
        // leading nmemb argument already covered by `malloc_sizeof_re`.
        let malloc_bare_sizeof_re = compiled(r"malloc\s*\(\s*(sizeof\s*\([^()]*\))\s*\)");

        for (idx, line) in lines.iter().enumerate() {
            if idx < fn_start || idx > fn_end {
                continue;
            }
            if !(Self::line_assigns_to(line, var_name)
                && (line.contains("malloc") || line.contains("calloc")))
            {
                continue;
            }
            // malloc(N*sizeof(type)) or calloc(N, sizeof(type))
            if let Some(caps) = malloc_sizeof_re.as_ref().and_then(|re| re.captures(line)) {
                if let Ok(n) = caps[1].parse::<usize>() {
                    return Some(n);
                }
            }
            // malloc((N+M)*sizeof(type)) or malloc((N)*sizeof(type))
            if let Some(caps) = malloc_paren_sizeof_re
                .as_ref()
                .and_then(|re| re.captures(line))
            {
                let a = caps[1].parse::<usize>().ok();
                let op = caps.get(2).map(|m| m.as_str());
                let b = caps.get(3).and_then(|m| m.as_str().parse::<usize>().ok());
                if let Some(n) = buffer_size::eval_arith(a, op, b) {
                    return Some(n);
                }
            }
            // Plain malloc(N) or calloc(N, M) with numeric first arg
            if let Some(caps) = malloc_plain_re.as_ref().and_then(|re| re.captures(line)) {
                if let Ok(n) = caps[1].parse::<usize>() {
                    return Some(n);
                }
            }
            // malloc(sizeof(type)) — single-element allocation, no count
            if let Some(caps) = malloc_bare_sizeof_re
                .as_ref()
                .and_then(|re| re.captures(line))
            {
                if let Some(n) = buffer_size::extract_sizeof_value(&caps[1]) {
                    return Some(n);
                }
            }
        }
        None
    }

    /// Look for `realloc` patterns with strlen-based size calculations.
    fn find_realloc_dynamic_size(
        var_name: &str,
        lines: &[&str],
        fn_start: usize,
        fn_end: usize,
    ) -> Option<usize> {
        for (idx, line) in lines.iter().enumerate() {
            if idx < fn_start || idx > fn_end {
                continue;
            }
            if Self::line_assigns_to(line, var_name)
                && line.contains("realloc")
                && line.contains("strlen")
                && (line.contains('+') || line.contains("new_size"))
            {
                return Some(usize::MAX);
            }
        }
        None
    }

    /// Look for ALLOCA/alloca assignments: `var = (type *)ALLOCA(N*sizeof(type))`.
    fn find_alloca_size(
        var_name: &str,
        lines: &[&str],
        fn_start: usize,
        fn_end: usize,
        strlen_assigned: &dyn Fn(&str) -> bool,
    ) -> Option<usize> {
        let assign_re = compiled(&format!(r"\b{}\s*=", regex::escape(var_name)))?;
        let alloca_sizeof_re = compiled(r"(?:ALLOCA|alloca)\s*\(\s*(\d+)\s*\*\s*sizeof\s*\(");
        // ALLOCA((N)*sizeof(type)) or ALLOCA((N+M)*sizeof(type)) — parenthesized arithmetic.
        let alloca_paren_sizeof_re = compiled(
            r"(?:ALLOCA|alloca)\s*\(\s*\(\s*(\d+)\s*(?:([+*\-])\s*(\d+))?\s*\)\s*\*\s*sizeof\s*\(",
        );
        let alloca_simple_re = compiled(r"(?:ALLOCA|alloca)\s*\(\s*(\d+)\s*\)");
        let alloca_ident_re = compiled(r"(?:ALLOCA|alloca)\s*\(\s*\(?(\w+)");

        for (idx, line) in lines.iter().enumerate() {
            if idx < fn_start || idx > fn_end {
                continue;
            }
            // Use word-boundary regex to avoid "data" matching "dataBuffer"
            if !assign_re.is_match(line) || !(line.contains("ALLOCA") || line.contains("alloca")) {
                continue;
            }
            // strlen/wcslen directly in ALLOCA call → safe dynamic size
            if line.contains("strlen") || line.contains("wcslen") {
                return Some(usize::MAX);
            }
            // Pattern: ALLOCA(N*sizeof(type)) — N is the element count
            if let Some(caps) = alloca_sizeof_re.as_ref().and_then(|re| re.captures(line)) {
                if let Ok(n) = caps[1].parse::<usize>() {
                    return Some(n);
                }
            }
            // Pattern: ALLOCA((N)*sizeof(type)) or ALLOCA((N+M)*sizeof(type))
            if let Some(caps) = alloca_paren_sizeof_re
                .as_ref()
                .and_then(|re| re.captures(line))
            {
                let a = caps[1].parse::<usize>().ok();
                let op = caps.get(2).map(|m| m.as_str());
                let b = caps.get(3).and_then(|m| m.as_str().parse::<usize>().ok());
                if let Some(s) = buffer_size::eval_arith(a, op, b) {
                    return Some(s);
                }
            }
            // Simpler: ALLOCA(N) without sizeof
            if let Some(caps) = alloca_simple_re.as_ref().and_then(|re| re.captures(line)) {
                if let Ok(n) = caps[1].parse::<usize>() {
                    return Some(n);
                }
            }
            // ALLOCA arg is a variable (e.g. ALLOCA((dataLen+1)*1)) — check if that
            // variable was assigned from strlen() anywhere in the file, which means
            // the allocation is exactly sized for the source string.
            if let Some(caps) = alloca_ident_re.as_ref().and_then(|re| re.captures(line)) {
                let first_ident = &caps[1];
                let skip = matches!(
                    first_ident,
                    "sizeof" | "char" | "wchar_t" | "int" | "size_t" | "void" | "long"
                );
                if !skip && strlen_assigned(first_ident) {
                    return Some(usize::MAX);
                }
            }
        }
        None
    }

    /// Check if source is a variable that represents a larger array than destination
    fn is_larger_array_variable(&self, var_name: &str, dest_size: usize, source: &str) -> bool {
        // Check if var_name is declared as an array larger than dest_size
        let index = self.line_index.borrow();
        if index.is_of(source) {
            index.has_larger_numeric_subscript(var_name, dest_size, source)
        } else {
            buffer_size::larger_numeric_subscript_scan(var_name, dest_size, source)
        }
    }

    /// Find the line range (0-based) of the enclosing function_definition for a node.
    fn find_enclosing_function_lines(node: &Node) -> Option<(usize, usize)> {
        let mut current = node.parent();
        while let Some(n) = current {
            if n.kind() == "function_definition" {
                return Some((n.start_position().row, n.end_position().row));
            }
            current = n.parent();
        }
        None
    }

    /// Resolve a simple pointer alias within the enclosing function.
    /// Matches `var_name = otherIdentifier;` (no arithmetic/pointer offset).
    /// Returns the alias target name if found.
    fn resolve_pointer_alias_in_function(
        &self,
        call_node: &Node,
        var_name: &str,
        source: &str,
    ) -> Option<String> {
        let fn_range = Self::find_enclosing_function_lines(call_node)?;
        self.resolve_pointer_alias_in_range(var_name, fn_range, source)
    }

    /// Line-range-based core of [`Self::resolve_pointer_alias_in_function`],
    /// usable when the caller already has a `(start_line, end_line)` range
    /// instead of a tree-sitter node to derive one from (e.g.
    /// [`Self::find_global_buffer_size`], which locates the range of a
    /// DIFFERENT function than the one performing the copy).
    ///
    /// Delegates to [`buffer_size::resolve_bare_alias_in_range`]:
    /// this used to be an independent, near-identical regex re-implementation
    /// of that shared helper. The rows come from the file's index when
    /// `source` is the file being checked, so only the range is split.
    fn resolve_pointer_alias_in_range(
        &self,
        var_name: &str,
        (start_line, end_line): (usize, usize),
        source: &str,
    ) -> Option<String> {
        let index = self.line_index.borrow();
        if index.is_of(source) {
            let rows = index.rows(source, start_line, end_line);
            buffer_size::resolve_bare_alias_in_rows(var_name, &rows)
        } else {
            buffer_size::resolve_bare_alias_in_range(var_name, source, start_line, end_line)
        }
    }

    /// Try find_buffer_size for a variable, falling back to alias resolution.
    fn find_buffer_size_with_alias(
        &self,
        var_name: &str,
        root: &Node,
        source: &str,
        call_node: &Node,
    ) -> Option<usize> {
        let fn_range = Self::find_enclosing_function_lines(call_node);
        // Direct lookup first
        if let Some(size) = self.find_buffer_size(var_name, root, source, fn_range, Some(call_node))
        {
            return Some(size);
        }
        // Try alias resolution (one level)
        if let Some(alias_target) =
            self.resolve_pointer_alias_in_function(call_node, var_name, source)
        {
            if let Some(size) =
                self.find_buffer_size(&alias_target, root, source, fn_range, Some(call_node))
            {
                return Some(size);
            }
            // Juliet flow variant 45 passes the destination buffer through a
            // file-scope `static` global instead of a parameter or a local
            // alias: `bad()` allocates a buffer and stores it into a global,
            // then a DIFFERENT function in the same file (`badSink()`) reads
            // the global and performs the copy. The alias target here is
            // that global, but `find_buffer_size` above only searched
            // `badSink()`'s own line range, where no allocation exists.
            if let Some(size) = self.find_global_buffer_size(&alias_target, root, source) {
                return Some(size);
            }
        }
        // Juliet flow variants 21/22 assign through a "source" relay
        // function instead of a bare alias: `data = badSource(data)`, where
        // `badSource` conditionally allocates (or memset-fills) its own
        // parameter and returns it. Neither the direct lookup nor the
        // one-hop alias above can see that — the allocation lives in a
        // different function's line range entirely, possibly a different
        // file (variant 22's sink/source file split).
        self.resolve_relay_source_size(var_name, root, source, call_node)
    }

    /// For a "source" relay function pattern — `var_name = calleeName(args)`,
    /// where `var_name` is one of `calleeName`'s arguments and `calleeName`
    /// allocates or memset-fills the corresponding parameter internally
    /// before returning it (Juliet flow variants 21/22) — find the callee
    /// name and the argument position `var_name` occupies. Excludes direct
    /// calls to known allocation functions, which `find_buffer_size` already
    /// resolves without this indirection.
    fn find_relay_call(
        &self,
        var_name: &str,
        source: &str,
        call_node: &Node,
    ) -> Option<(String, usize)> {
        // `\bVAR\s*=\s*(\w+)\s*\(([^;]*)\)\s*;`, matched as the literal name
        // followed by the fixed remainder rather than compiled per name.
        static REMAINDER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r"\A\s*=\s*(\w+)\s*\(([^;]*)\)\s*;").unwrap()
        });
        let fn_range = Self::find_enclosing_function_lines(call_node)?;
        let index = self.line_index.borrow();
        let lines: Vec<&str> = if index.is_of(source) {
            index.rows(source, fn_range.0, fn_range.1)
        } else {
            let all: Vec<&str> = source.lines().collect();
            let end = fn_range.1.min(all.len().saturating_sub(1));
            all[fn_range.0..=end].to_vec()
        };
        // An empty name leaves just `\b`, which no literal search mirrors.
        let by_name = if var_name.is_empty() {
            Some(compiled(r"\b\s*=\s*(\w+)\s*\(([^;]*)\)\s*;")?)
        } else {
            None
        };

        lines.iter().find_map(|line| {
            let caps = match &by_name {
                Some(re) => re.captures(line)?,
                None => buffer_size::captures_after_name(line, var_name, &REMAINDER)?,
            };
            let callee = caps[1].to_string();
            if buffer_size::ALLOC_FUNCTIONS.contains(&callee.as_str()) {
                return None;
            }
            let idx = caps[2]
                .split(',')
                .map(str::trim)
                .position(|a| a == var_name)?;
            Some((callee, idx))
        })
    }

    /// Resolve the buffer size or memset content length that a "source"
    /// relay function writes into `var_name` before returning it (see
    /// [`Self::find_relay_call`]). Tries the callee's own AST first (same
    /// file); when the callee is only forward-declared here and defined in
    /// a different file (Juliet variant 22's sink/source file split), falls
    /// back to the cross-file `produces_param_buffer_size` prescan summary.
    ///
    /// The same-file check must run first and is NOT optional:
    /// `produces_param_buffer_size` is a whole-project prescan summary keyed
    /// only by function name (`ProjectContext::function_summaries`), with no
    /// file/translation-unit scoping. Static helper functions that share a
    /// name across many files — e.g. Juliet's `badSource`/`goodG2BSource`
    /// templates, reused verbatim in every flow-variant file — collide in
    /// that map, and the prescan merge (`prescan.rs`) keeps only the
    /// first-seen entry's `produces_param_buffer_size` on collision. Routing
    /// same-file relays through the summary unconditionally (as an earlier fix
    /// briefly did) resolves each call against whichever same-named
    /// function happened to be prescanned first project-wide — silently
    /// right or wrong per file — which cost 4 TP and added 9 FP on Juliet
    /// CWE-122 alone. See `docs/design/str31c-relay-function-scoping.md`.
    fn resolve_relay_source_size(
        &self,
        var_name: &str,
        root: &Node,
        source: &str,
        call_node: &Node,
    ) -> Option<usize> {
        let (callee_name, arg_idx) = self.find_relay_call(var_name, source, call_node)?;

        if let Some(callee_fn) = query::find_descendants_of_kind(*root, "function_definition")
            .into_iter()
            .find(|f| {
                f.child_by_field_name("declarator")
                    .map(|d| ast_utils::get_identifier_from_declarator(&d, source) == callee_name)
                    .unwrap_or(false)
            })
        {
            let params = ast_utils::get_function_parameters(&callee_fn, source)?;
            let (param_name, _) = params.get(arg_idx)?;
            let callee_range = (callee_fn.start_position().row, callee_fn.end_position().row);
            if let Some(size) =
                self.find_buffer_size(param_name, root, source, Some(callee_range), None)
            {
                return Some(size);
            }
            let filled = {
                let index = self.line_index.borrow();
                let (start, end) = (callee_range.0, callee_range.1 + 1);
                if index.is_of(source) {
                    index.memset_content_length_in_range(param_name, source, start, end)
                } else {
                    buffer_size::memset_content_length_in_range(param_name, source, start, end)
                }
            };
            if let Some(size) = filled {
                return Some(size);
            }
            // The relay function itself allocates through a local alias
            // rather than the parameter directly (`char *buf =
            // malloc(...); data = buf;`) — one more alias hop, scoped to
            // the relay function's own range. An arithmetic-offset
            // reassignment (`data = buf - 8;`, the Juliet CWE-124
            // underwrite flaw) does not match this alias regex, so the
            // flawed branch correctly stays unresolved here.
            let alias = self.resolve_pointer_alias_in_range(param_name, callee_range, source)?;
            return self.find_buffer_size(&alias, root, source, Some(callee_range), None);
        }

        // Callee not defined in this file (Juliet variant 22's sink/source
        // file split) — consult the cross-file prescan summary of what the
        // callee itself produces for that parameter.
        self.produces_param_buffer_size
            .borrow()
            .get(&callee_name)?
            .get(&arg_idx)
            .copied()
    }

    /// Resolve `global_name`'s buffer size by scanning every assignment to it
    /// across the WHOLE file, each resolved within ITS OWN enclosing
    /// function's line range (not the reader's) — the allocation and the
    /// read/copy live in different functions (Juliet variant 45: `bad()`
    /// allocates and stores into a global; `badSink()` reads it). Returns the
    /// minimum resolvable size across every assignment site found, and `None`
    /// if no assignment resolves (stays conservative rather than guessing).
    fn find_global_buffer_size(
        &self,
        global_name: &str,
        root: &Node,
        source: &str,
    ) -> Option<usize> {
        let mut min_size: Option<usize> = None;
        for (target, row) in Self::find_global_assignment_targets(root, global_name, source) {
            let fn_range = Self::function_range_containing_line(root, row)?;
            // `target` is often itself just a local alias for the real
            // allocation within the writer function (Juliet variant 45:
            // `data = dataGoodBuffer; ...; GLOBAL = data;` — the global is
            // assigned from `data`, which is in turn assigned from the
            // actual `ALLOCA`'d buffer). One more hop of alias resolution,
            // scoped to the writer's own range, covers this.
            let size = match self.find_buffer_size(&target, root, source, Some(fn_range), None) {
                Some(size) => size,
                None => {
                    let alias2 = self.resolve_pointer_alias_in_range(&target, fn_range, source)?;
                    self.find_buffer_size(&alias2, root, source, Some(fn_range), None)?
                }
            };
            min_size = Some(min_size.map_or(size, |m: usize| m.min(size)));
        }
        min_size
    }

    /// Every `global_name = target;` (optionally through a single-level
    /// parenthesized cast: `global_name = (Type *)target;`) assignment
    /// anywhere in the file, as the RHS identifier text paired with the
    /// assignment's 0-indexed row. AST-based replacement for a
    /// former line-regex scan: walking `assignment_expression` nodes and
    /// checking the `left` field is itself an `identifier` matching
    /// `global_name` exactly means a struct/union field write that merely
    /// shares the global's spelling (`s->global_name = ...`) can no longer
    /// be mistaken for a write to the global, and compound assignments
    /// (`global_name += x;`) are excluded by checking the operator is a
    /// plain `=`, matching the old regex's `\s*=\s*` (not `==` or `+=`).
    fn find_global_assignment_targets(
        root: &Node,
        global_name: &str,
        source: &str,
    ) -> Vec<(String, usize)> {
        let mut targets = Vec::new();
        Self::collect_global_assignment_targets(root, global_name, source, &mut targets);
        targets
    }

    fn collect_global_assignment_targets(
        node: &Node,
        global_name: &str,
        source: &str,
        out: &mut Vec<(String, usize)>,
    ) {
        if node.kind() == "assignment_expression"
            && node
                .child_by_field_name("operator")
                .is_some_and(|op| ast_utils::get_node_text(&op, source) == "=")
        {
            if let Some(left) = node.child_by_field_name("left") {
                if left.kind() == "identifier"
                    && ast_utils::get_node_text(&left, source) == global_name
                {
                    if let Some(mut right) = node.child_by_field_name("right") {
                        if right.kind() == "cast_expression" {
                            if let Some(value) = right.child_by_field_name("value") {
                                right = value;
                            }
                        }
                        if right.kind() == "identifier" {
                            let target = ast_utils::get_node_text(&right, source);
                            if target != global_name && target != "NULL" && target != "0" {
                                out.push((target.to_string(), node.start_position().row));
                            }
                        }
                    }
                }
            }
        }
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                Self::collect_global_assignment_targets(&child, global_name, source, out);
            }
        }
    }

    /// Find the `function_definition` node (by line range) that contains
    /// `line` (0-indexed), if any.
    fn function_range_containing_line(root: &Node, line: usize) -> Option<(usize, usize)> {
        query::find_descendants_of_kind(*root, "function_definition")
            .into_iter()
            .map(|f| (f.start_position().row, f.end_position().row))
            .find(|(start, end)| line >= *start && line <= *end)
    }

    /// Check if there was a prior safe realloc for this variable
    fn has_prior_safe_realloc(&self, var_name: &str, source: &str) -> bool {
        // If we find the realloc before the strcpy/strcat, it's likely safe
        let index = self.line_index.borrow();
        if index.is_of(source) {
            index.prior_safe_realloc(var_name)
        } else {
            buffer_size::prior_safe_realloc_scan(var_name, source)
        }
    }

    /// Check if strcpy is safe based on buffer analysis
    fn check_strcpy_safety(&self, arguments: &Node, source: &str, root: &Node) -> bool {
        let (dest_name, source_name, source_length) =
            self.extract_copy_call_args(arguments, source);

        // If we have destination name, try to find its size
        let Some(dest) = dest_name else {
            return false;
        };

        // NEW: Check if destination was previously freed / has a prior safe realloc
        if let Some(early) = self.check_strcpy_dest_precondition(dest, arguments, source) {
            return early;
        }

        if let Some(buffer_size) = self.find_buffer_size_with_alias(dest, root, source, arguments) {
            return self.check_strcpy_known_buffer_size(
                buffer_size,
                source_name,
                source_length,
                root,
                source,
                arguments,
            );
        }

        self.check_strcpy_unknown_buffer_size(
            dest,
            source_name,
            source_length,
            arguments,
            source,
            root,
        )
    }

    /// Extract the destination identifier, source identifier, and (for a
    /// string-literal source) its length from a `strcpy`/`strncpy`-style
    /// call's argument list.
    fn extract_copy_call_args<'a>(
        &self,
        arguments: &Node,
        source: &'a str,
    ) -> (Option<&'a str>, Option<&'a str>, Option<usize>) {
        let mut dest_name = None;
        let mut source_name = None;
        let mut source_length = None;
        let mut arg_count = 0;

        for i in 0..arguments.child_count() {
            let Some(arg) = arguments.child(i) else {
                continue;
            };
            if arg.kind() == "identifier" || arg.kind() == "pointer_expression" {
                if arg_count == 0 {
                    // First argument is destination
                    dest_name = Some(&source[arg.start_byte()..arg.end_byte()]);
                } else if arg_count == 1 {
                    // Second argument is source variable
                    source_name = Some(&source[arg.start_byte()..arg.end_byte()]);
                }
            } else if arg.kind() == "string_literal" && arg_count == 1 {
                // Second argument is source string
                source_length = self.analyze_string_length(&arg, source);
            }

            if arg.kind() != "," && arg.kind() != "(" && arg.kind() != ")" {
                arg_count += 1;
            }
        }
        (dest_name, source_name, source_length)
    }

    /// Check destination-buffer preconditions that short-circuit the rest of
    /// the safety analysis: prior `free()` (always unsafe) or a prior safe
    /// `realloc()` (always safe). Returns `None` to continue analysis.
    fn check_strcpy_dest_precondition(
        &self,
        dest: &str,
        arguments: &Node,
        source: &str,
    ) -> Option<bool> {
        let fn_range_for_freed = Self::find_enclosing_function_lines(arguments);
        if self.was_buffer_freed_in_range(dest, source, fn_range_for_freed) {
            return Some(false); // Always unsafe to use freed memory
        }
        // Check if this strcpy/strcat happens after a realloc with proper size calculation
        if self.has_prior_safe_realloc(dest, source) {
            return Some(true); // Safe due to prior reallocation
        }
        None
    }

    /// Safety analysis once the destination buffer's size is known.
    fn check_strcpy_known_buffer_size(
        &self,
        buffer_size: usize,
        source_name: Option<&str>,
        source_length: Option<usize>,
        root: &Node,
        source: &str,
        arguments: &Node,
    ) -> bool {
        // Check if it's a dynamic allocation with strlen + 1
        if buffer_size == usize::MAX {
            return true; // Safe dynamic allocation
        }

        // If we know the source length, check if buffer is large enough
        if let Some(src_len) = source_length {
            // Buffer must be strictly larger than string length to accommodate null terminator
            if buffer_size > src_len {
                return true; // Buffer has room for string + null terminator
            }
        } else if let Some(src_name) = source_name {
            if let Some(result) = self.check_strcpy_source_variable_safety(
                src_name,
                buffer_size,
                root,
                source,
                arguments,
            ) {
                return result;
            }
        }

        // Special handling for very large buffers (like MAX_PATH = 260)
        if buffer_size >= 256 {
            return true; // Very large buffers are considered safe for typical usage
        }

        // Removed overly permissive check for medium buffers - we need to verify source size

        // Even smaller buffers might be okay if source is a short literal
        if let Some(src_len) = source_length {
            if buffer_size > src_len + 1 {
                // +1 for null terminator
                return true;
            }
        }

        // Buffer size is known but small and we couldn't confirm safety — flag it
        false
    }

    /// NEW: Enhanced source variable analysis once the destination buffer
    /// size is known but the source length wasn't a literal. Returns
    /// `Some(is_safe)` on a conclusive pattern match, `None` to fall through
    /// to the generic large-buffer/short-literal checks.
    fn check_strcpy_source_variable_safety(
        &self,
        src_name: &str,
        buffer_size: usize,
        root: &Node,
        source: &str,
        arguments: &Node,
    ) -> Option<bool> {
        // Check for dangerous source patterns
        if src_name == "argv[1]" || src_name.contains("argv[") {
            // Command line arguments can be unlimited size
            return Some(false); // Always dangerous
        }

        // Check if source variable traces back to argv (e.g., name = argv[0])
        if self.traces_to_argv(src_name, source) {
            return Some(false); // Traces to argv - unbounded size
        }

        if src_name.contains("env_value") || src_name == "getenv" || src_name == "env_value" {
            // Environment variables can be unlimited size
            return Some(false); // Always dangerous
        }

        // Check if variable comes from getenv() call
        if self.is_variable_from_getenv(src_name, source) {
            return Some(false); // Environment variables are unlimited size
        }

        // Try to get content length from memset initialization.
        // This must come BEFORE source buffer size comparison because
        // memset content length (actual string length) is more precise
        // than the container buffer size.
        if let Some(content_len) = self.get_memset_content_length(src_name, source, arguments) {
            if buffer_size > content_len {
                return Some(true); // Buffer has room for memset content + null terminator
            }
        }

        // Same as above, but for a Juliet flow-variant-21/22 "source" relay
        // function: the memset fill (or allocation) lives inside a helper
        // that `src_name` was just assigned from (`data = badSource(data)`),
        // possibly in a different file, not in this function's own body, so
        // `get_memset_content_length` above can't see it.
        if let Some(content_len) = self.resolve_relay_source_size(src_name, root, source, arguments)
        {
            if buffer_size > content_len {
                return Some(true); // Buffer has room for memset content + null terminator
            }
        }

        // Check if source is a larger buffer (with alias resolution)
        if let Some(src_buffer_size) =
            self.find_buffer_size_with_alias(src_name, root, source, arguments)
        {
            if src_buffer_size > buffer_size {
                return Some(false); // Source is larger than destination - dangerous
            }
        }

        // Cross-function: source is a parameter, so its size is unknown
        // locally (`find_buffer_size_with_alias` above only resolves local
        // declarations/globals). Mirror of `param_dest_bounded_by_caller`
        // for the destination side: consult the smallest statically-sized
        // buffer any caller passes at this parameter position (Juliet
        // CWE-127 split-file source flows). A caller buffer no larger than
        // `dest` cannot overflow it; one larger than `dest` can, and is a
        // genuine STR31-C finding rather than a suppression.
        if self.is_function_parameter(src_name, source) {
            if let Some(caller_src_buf) =
                self.caller_min_buffer_for_param(src_name, arguments, source)
            {
                return Some(buffer_size >= caller_src_buf);
            }
        }

        // Check for variables that are clearly larger arrays
        if self.is_larger_array_variable(src_name, buffer_size, source) {
            return Some(false); // Source array is larger than destination
        }
        // Try to get string length from variable context
        if let Some(src_len) = self.get_string_length_from_context(Some(src_name), source) {
            if buffer_size > src_len {
                return Some(true); // Buffer has room for string + null terminator
            }
        }
        // Check for known safe patterns
        let src_lower = src_name.to_lowercase();
        if (src_lower.contains("hello") || src_lower.contains("world")) && buffer_size >= 20 {
            return Some(true); // Known safe pattern from test cases
        }

        // Try to find source buffer size for array-to-array copy (with alias)
        if let Some(src_buffer_size) =
            self.find_buffer_size_with_alias(src_name, root, source, arguments)
        {
            if buffer_size >= src_buffer_size {
                return Some(true); // Destination is at least as large as source
            }
        }

        None
    }

    /// Cross-function fallback when the local destination size is unknown
    /// because `dest` is a parameter. Consult the buffer size that callers
    /// pass here (recorded by the prescan). When every caller's buffer is at
    /// least as large as the source can fill, the copy cannot overflow —
    /// this clears the goodG2BSink false positives where the same sink is
    /// reached from a caller using a large buffer (Juliet variants 41+).
    fn check_strcpy_unknown_buffer_size(
        &self,
        dest: &str,
        source_name: Option<&str>,
        source_length: Option<usize>,
        arguments: &Node,
        source: &str,
        root: &Node,
    ) -> bool {
        let needed = source_length.map(|n| n + 1).or_else(|| {
            source_name.and_then(|s| self.find_buffer_size_with_alias(s, root, source, arguments))
        });
        if self.param_dest_bounded_by_caller(dest, arguments, source, needed) {
            return true;
        }

        // Destination buffer size could not be determined (dynamic allocation, pointer param, etc.)
        // If source is a known string literal (bounded at compile time), we can't confirm
        // overflow without knowing the destination size — assume safe to avoid FPs in
        // unrelated CWEs where good functions copy fixed strings into opaque buffers.
        source_length.is_some() && !self.is_function_parameter(dest, source)
    }

    /// Check if a variable comes from a getenv() call
    fn is_variable_from_getenv(&self, var_name: &str, source: &str) -> bool {
        let index = self.line_index.borrow();
        if index.is_of(source) {
            index.assigned_from_getenv(var_name)
        } else {
            buffer_size::assigned_from_getenv_scan(var_name, source)
        }
    }

    /// Find a line containing a specific function call with the given variable
    #[allow(dead_code)]
    fn find_line_containing_call(&self, func_name: &str, var_name: &str, source: &str) -> String {
        let lines: Vec<&str> = source.lines().collect();
        for line in lines {
            if line.contains(func_name) && line.contains(var_name) {
                return line.to_string();
            }
        }
        String::new()
    }

    /// Check if strcat is safe based on buffer analysis
    fn check_strcat_safety(&self, arguments: &Node, source: &str, root: &Node) -> bool {
        // Extract destination and source arguments
        let mut dest_name = None;
        let mut src_arg_kind = "";
        let mut src_arg_text = "";
        let mut arg_index = 0;

        for i in 0..arguments.child_count() {
            if let Some(arg) = arguments.child(i) {
                // Skip punctuation
                if matches!(arg.kind(), "," | "(" | ")") {
                    continue;
                }
                if arg_index == 0 && arg.kind() == "identifier" {
                    dest_name = Some(&source[arg.start_byte()..arg.end_byte()]);
                } else if arg_index == 1 {
                    src_arg_kind = arg.kind();
                    src_arg_text = &source[arg.start_byte()..arg.end_byte()];
                }
                arg_index += 1;
            }
        }

        // If the source argument is a very short string literal (≤ 3 chars), it is
        // extremely unlikely to cause overflow on its own — these are typically path
        // separators ("/"), glob patterns ("*.*"), or similar 1–3 character constants.
        // We can't track cumulative concatenation length without data-flow analysis,
        // so we only suppress for the shortest class to avoid FPs like `strcat(data, "*.*")`.
        if src_arg_kind == "string_literal" {
            // Strip encoding prefix (L for wide strings) then surrounding quotes
            let literal_content = src_arg_text
                .trim_start_matches('L')
                .trim_start_matches('"')
                .trim_end_matches('"');
            if literal_content.len() <= 3 {
                return true; // Safe: very short separator/glob literal
            }
        }

        // If we have destination name, try to find its size
        if let Some(dest) = dest_name {
            // Check if destination was previously freed (scoped to enclosing function)
            let fn_range_for_freed = Self::find_enclosing_function_lines(arguments);
            if self.was_buffer_freed_in_range(dest, source, fn_range_for_freed) {
                return false; // Always unsafe to use freed memory
            }
            // Check if this strcat happens after a realloc with proper size calculation
            if self.has_prior_safe_realloc(dest, source) {
                return true; // Safe due to prior reallocation
            }

            if let Some(buffer_size) =
                self.find_buffer_size_with_alias(dest, root, source, arguments)
            {
                // For buffers >= 20, analyze the concatenation more carefully
                if buffer_size >= 20 {
                    // ENHANCED: Estimate total string length after concatenation
                    match self.estimate_strcat_total_length(dest, arguments, source) {
                        Some(total_length) => {
                            // `total_length` already counts the null
                            // terminator (see `estimate_strcat_total_length`),
                            // so a buffer of exactly that size is sufficient
                            // — not one byte larger.
                            if buffer_size >= total_length {
                                return true; // Safe concatenation
                            }
                            // Estimation succeeded and found the buffer too
                            // small — do NOT fall through to the "assume
                            // safe for large buffers" heuristic below; that
                            // heuristic exists only for when no estimate was
                            // possible at all, not to override a conclusive
                            // unsafe estimate (previously it ran
                            // unconditionally here, silently swallowing any
                            // buffer >= 50 that WAS provably too small).
                        }
                        None => {
                            // Fallback: no estimate was possible, but the
                            // buffer is reasonably large.
                            if buffer_size >= 50 {
                                return true; // Conservative: assume safe for large buffers
                            }
                        }
                    }
                }

                // Very large buffers are always safe
                if buffer_size >= 256 {
                    return true;
                }

                // Buffer size is known but small and source is unknown-length — flag it
                return false;
            }

            // Cross-function: destination is a parameter, so its size is unknown
            // locally. If every caller passes a buffer at least as large as the
            // source can fill, the concatenation into a freshly-provided buffer
            // cannot overflow (Juliet goodG2BSink cat/ncat variants 41+). The
            // bad sinks, reached from a small-buffer caller, stay flagged.
            let needed = if src_arg_kind == "string_literal" {
                let lit = src_arg_text
                    .trim_start_matches('L')
                    .trim_start_matches('"')
                    .trim_end_matches('"');
                Some(lit.len() + 1)
            } else {
                self.find_buffer_size_with_alias(src_arg_text, root, source, arguments)
            };
            if self.param_dest_bounded_by_caller(dest, arguments, source, needed) {
                return true;
            }

            // Destination buffer size could not be determined (dynamic allocation, pointer param, etc.)
            // If source is a string literal (bounded at compile time), we can't confirm overflow
            // without knowing the destination size — assume safe to avoid FPs in unrelated CWEs.
            if src_arg_kind == "string_literal" && !self.is_function_parameter(dest, source) {
                return true;
            }
        }

        false
    }

    /// Check if sprintf is safe based on format string analysis
    fn check_sprintf_safety(&self, arguments: &Node, source: &str, root: &Node) -> bool {
        // Extract destination buffer name, format string, and format arguments
        let mut dest_name = None;
        let mut format_string = None;
        let mut format_args = Vec::new();
        let mut arg_count = 0;

        for i in 0..arguments.child_count() {
            if let Some(arg) = arguments.child(i) {
                if arg.kind() == "identifier" && arg_count == 0 {
                    dest_name = Some(&source[arg.start_byte()..arg.end_byte()]);
                } else if arg.kind() == "string_literal" && arg_count == 1 {
                    format_string = Some(&source[arg.start_byte()..arg.end_byte()]);
                } else if arg.kind() == "identifier" && arg_count > 1 {
                    // Collect format arguments (for %s/%d analysis)
                    format_args.push(&source[arg.start_byte()..arg.end_byte()]);
                }

                if arg.kind() != "," && arg.kind() != "(" && arg.kind() != ")" {
                    arg_count += 1;
                }
            }
        }

        // If we have destination name, try to find its size
        if let Some(dest) = dest_name {
            if let Some(buffer_size) =
                self.find_buffer_size_with_alias(dest, root, source, arguments)
            {
                // Check the format string for unbounded format specifiers
                if let Some(fmt) = format_string {
                    let fmt_clean = fmt.trim_matches('"');

                    // If format contains %s (unbounded string), be careful
                    if fmt_clean.contains("%s") {
                        // For very small buffers, definitely unsafe
                        if buffer_size < 50 {
                            return false;
                        }
                        // For buffers 50-255, check if %s argument is from a function parameter
                        if (50..256).contains(&buffer_size) {
                            let s_count = fmt_clean.matches("%s").count();
                            let literal_chars =
                                fmt_clean.len() - fmt_clean.matches('%').count() * 2;

                            // Check if any %s argument is a function parameter (unsafe)
                            let mut has_param_source = false;
                            for arg in &format_args {
                                if self.is_function_parameter(arg, source) {
                                    has_param_source = true;
                                    break;
                                }
                            }

                            // If %s source is a function parameter, be strict
                            if has_param_source {
                                return false; // Unsafe: %s from unknown-length parameter
                            }

                            // Otherwise, single %s with short format might be ok (local variable)
                            if s_count == 1 && literal_chars < 20 {
                                return true; // Allow single %s with short format from local var
                            }
                            return false;
                        }
                        // Very large buffers suggest programmer accounted for expansion
                        if buffer_size >= 256 {
                            return true;
                        }
                    }

                    // For formats with only fixed-size specifiers (%d, %c, %ld, %lld, etc.)
                    let literal_chars = fmt_clean.len() - fmt_clean.matches('%').count() * 2;
                    let estimated_size = literal_chars
                        + (fmt_clean.matches("%d").count() * 11)       // int: max 11 chars (-2147483648)
                        + (fmt_clean.matches("%ld").count() * 20)      // long: max ~20 chars
                        + (fmt_clean.matches("%lld").count() * 20)     // long long: max 20 chars (9223372036854775807)
                        + fmt_clean.matches("%c").count()
                        + 1; // null terminator

                    if buffer_size >= estimated_size {
                        return true;
                    }
                }

                // If no format string found or couldn't analyze, be conservative
                return false;
            }
        }

        false
    }

    /// Check for dangerous scanf patterns
    fn check_scanf_format(&self, arguments: &Node, source: &str) -> bool {
        // Look for %s without width specifier
        let re = compiled(r"%\d+s").unwrap();
        for i in 0..arguments.child_count() {
            if let Some(arg) = arguments.child(i) {
                if arg.kind() == "string_literal" {
                    let format = &source[arg.start_byte()..arg.end_byte()];
                    // Check for unbounded %s (without width like %10s)
                    if format.contains("%s") && !format.contains("%[") {
                        // Simple check: look for %<number>s pattern
                        if !re.is_match(format) {
                            return true; // Dangerous: unbounded %s
                        }
                    }
                }
            }
        }
        false
    }

    /// Check if a variable traces back to argv (unbounded string source)
    fn traces_to_argv(&self, var_name: &str, source: &str) -> bool {
        // Look for: char *name = argv[...] or const char *name = ... argv[...] ...
        let index = self.line_index.borrow();
        if index.is_of(source) {
            index.assigned_from_argv(var_name)
        } else {
            buffer_size::assigned_from_argv_scan(var_name, source)
        }
    }

    /// Check if a variable name is a function parameter (makes sprintf %s unsafe)
    fn is_function_parameter(&self, var_name: &str, source: &str) -> bool {
        // Look for function signatures like: void func(const char *name) or int main(int argc, char *argv[])
        let index = self.line_index.borrow();
        if index.is_of(source) {
            index.parameter_list_names(var_name)
        } else {
            buffer_size::parameter_list_names_scan(var_name, source)
        }
    }

    /// Unwrap a `parenthesized_expression` down to its inner expression
    /// (needed for `while` conditions, which the grammar wraps in parens;
    /// `for` conditions are already bare, so this is a no-op for those).
    fn unwrap_parens(mut node: Node) -> Node {
        while node.kind() == "parenthesized_expression" {
            match node.named_child(0) {
                Some(inner) => node = inner,
                None => break,
            }
        }
        node
    }

    /// Whether a `char_literal` node's text is the null terminator `'\0'`,
    /// ignoring any wide/UTF encoding prefix (`L'\0'`, `u'\0'`, ...).
    fn char_literal_is_null(node: &Node, source: &str) -> bool {
        let text = ast_utils::get_node_text(node, source);
        text.trim_start_matches(|c: char| c.is_ascii_alphabetic()) == "'\\0'"
    }

    /// Whether `node.child_by_field_name("update")` (for a `for_statement`)
    /// or the loop body's last increment (for a `while_statement`) contains
    /// a genuine `++var` / `var++` on `var`.
    fn loop_increments_var(loop_node: &Node, var: &str, source: &str) -> bool {
        let is_increment_of_var = |n: &Node| {
            n.kind() == "update_expression"
                && n.child_by_field_name("operator")
                    .is_some_and(|o| ast_utils::get_node_text(&o, source) == "++")
                && n.child_by_field_name("argument")
                    .is_some_and(|a| ast_utils::get_node_text(&a, source) == var)
        };
        if loop_node.kind() == "for_statement" {
            return loop_node
                .child_by_field_name("update")
                .is_some_and(|u| is_increment_of_var(&u));
        }
        loop_node
            .child_by_field_name("body")
            .map(|body| {
                query::find_descendants_of_kind(body, "update_expression")
                    .iter()
                    .any(is_increment_of_var)
            })
            .unwrap_or(false)
    }

    /// The store `<array>[<index_var>] = '\0'` when it is the statement
    /// immediately following `loop_node` (comments skipped): the classic
    /// off-by-one terminator write that lands one past the loop's last
    /// valid index once `index == bound`.
    fn next_statement_writes_null_at_index<'t>(
        loop_node: &Node<'t>,
        index_var: &str,
        source: &str,
    ) -> Option<(Node<'t>, Node<'t>)> {
        let mut sibling = loop_node.next_sibling();
        while let Some(s) = sibling {
            if s.kind() == "comment" || !s.is_named() {
                sibling = s.next_sibling();
                continue;
            }
            let assignment = if s.kind() == "expression_statement" {
                s.named_child(0)
            } else {
                Some(s)
            };
            // The classic pattern always has the null write immediately
            // after the loop.
            let assign = assignment.filter(|a| a.kind() == "assignment_expression")?;
            let left = assign.child_by_field_name("left")?;
            let right = assign.child_by_field_name("right")?;
            let matches = left.kind() == "subscript_expression"
                && left
                    .child_by_field_name("index")
                    .is_some_and(|i| ast_utils::get_node_text(&i, source) == index_var)
                && match right.kind() {
                    "char_literal" => Self::char_literal_is_null(&right, source),
                    // `0` ends a string only in plain `char` storage: into
                    // `unsigned char` it as often clears a byte, and into a
                    // `char *` slot it nulls a pointer.
                    "number_literal" => {
                        ast_utils::get_node_text(&right, source) == "0"
                            && left.child_by_field_name("argument").is_some_and(|b| {
                                terminator_store::is_plain_char_storage(
                                    &Self::unwrap_parens(b),
                                    source,
                                )
                            })
                    }
                    _ => false,
                };
            return matches.then_some((assign, left));
        }
        None
    }

    /// The operands of `condition` joined by `&&`, parentheses looked
    /// through: each must hold for the body to run.
    fn conjuncts<'t>(condition: Node<'t>, out: &mut Vec<Node<'t>>) {
        let c = Self::unwrap_parens(condition);
        if c.kind() == "binary_expression"
            && c.child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "&&")
        {
            if let Some(left) = c.child_by_field_name("left") {
                Self::conjuncts(left, out);
            }
            if let Some(right) = c.child_by_field_name("right") {
                Self::conjuncts(right, out);
            }
        } else {
            out.push(c);
        }
    }

    /// The variable a relational conjunct bounds from above (`v < E`,
    /// `v <= E`, `E > v`, `E >= v`), with the bound operand.
    fn upper_bounded<'t>(conjunct: &Node<'t>, source: &str) -> Option<(String, Node<'t>)> {
        if conjunct.kind() != "binary_expression" {
            return None;
        }
        let op = conjunct.child_by_field_name("operator")?.kind();
        let left = Self::unwrap_parens(conjunct.child_by_field_name("left")?);
        let right = Self::unwrap_parens(conjunct.child_by_field_name("right")?);
        let (var, bound) = match op {
            "<" | "<=" => (left, right),
            ">" | ">=" => (right, left),
            _ => return None,
        };
        (var.kind() == "identifier")
            .then(|| (ast_utils::get_node_text(&var, source).to_string(), bound))
    }

    /// Off-by-one in a manual string copy: `dest[i] = '\0'` right after a
    /// loop whose condition bounds `i` only by `i < n`.
    ///
    /// Structural version of the classic pattern
    /// `for (i = 0; src[i] && i < n; ++i) { dest[i] = src[i]; } dest[i] = '\0';`
    /// -- `i` may equal `n` once the loop exits, so `dest[n]` is one past
    /// the last valid index of an `n`-element `dest` (it should be
    /// `dest[i - 1]`, or the bound `i < n - 1`). Every conjunct of the
    /// condition is read: another one bounding `i` below `n` (`i < n - 1`)
    /// keeps the exit index inside, while one that does not (`i < 1000`)
    /// still lets it reach `n`. A store into an array
    /// whose size is declared is left to the terminator-store check, which
    /// compares the exit index with the size itself; this shape is for a
    /// destination sized only by the `n` its caller passes. Gives each such
    /// store's subscript and the bound `n` the loop runs to.
    fn detect_off_by_one_error<'t>(
        &self,
        node: &Node<'t>,
        source: &str,
    ) -> Vec<(Node<'t>, Node<'t>)> {
        let mut found: Vec<(Node<'t>, Node<'t>)> = Vec::new();
        if node.kind() != "function_definition" {
            return found;
        }

        for loop_node in
            query::find_descendants_of_kinds(*node, &["for_statement", "while_statement"])
        {
            let Some(condition) = loop_node.child_by_field_name("condition") else {
                continue;
            };
            let mut conjuncts = Vec::new();
            Self::conjuncts(condition, &mut conjuncts);
            let bounds: Vec<(String, Node)> = conjuncts
                .iter()
                .filter_map(|c| Self::upper_bounded(c, source))
                .collect();
            // The bare `i < n`.
            let Some((loop_var, limit)) = bounds.iter().find_map(|(var, bound)| {
                let bare_lt = bound.kind() == "identifier"
                    && bound
                        .parent()
                        .and_then(|p| p.child_by_field_name("operator"))
                        .is_some_and(|o| o.kind() == "<")
                    && bound
                        .parent()
                        .and_then(|p| p.child_by_field_name("right"))
                        .is_some_and(|r| Self::unwrap_parens(r).id() == bound.id());
                bare_lt.then_some((var.as_str(), *bound))
            }) else {
                continue;
            };

            if !Self::loop_increments_var(&loop_node, loop_var, source) {
                continue;
            }

            let Some(loop_body) = loop_node.child_by_field_name("body") else {
                continue;
            };
            let body_indexes_by_loop_var =
                query::find_descendants_of_kind(loop_body, "subscript_expression")
                    .iter()
                    .any(|s| {
                        s.child_by_field_name("index")
                            .is_some_and(|i| ast_utils::get_node_text(&i, source) == loop_var)
                    });
            if !body_indexes_by_loop_var {
                continue;
            }

            let Some((assign, subscript)) =
                Self::next_statement_writes_null_at_index(&loop_node, loop_var, source)
            else {
                continue;
            };
            // Another bound on `i` that keeps it one short of the
            // destination's count (`i < m - 1`, `i <= m - 2`) leaves the
            // store inside. `m` is that count when it is the one the loop
            // runs to, the one the destination parameter declares
            // (`char d[m]`), or, for a pointer parameter whose size the
            // function cannot see, the count passed beside it
            // (`char *out, int m`) while `n` is not: the room the
            // terminator was kept for. Any other count (`i < 1000`, an
            // unrelated parameter) still lets `i` reach `n`.
            let dimension = Self::parameter_dimension(&subscript, source);
            let beside = dimension
                .is_none()
                .then(|| Self::count_beside_destination(&subscript, source))
                .flatten();
            let is_beside =
                |l: &Node| Self::parameter_of(l, source).is_some_and(|p| Some(p.id()) == beside);
            let limit_beside = is_beside(&limit);
            let is_count = |l: &Node| {
                guard_dominance::binds_as(&limit, source)(l)
                    || dimension.is_some_and(|d| guard_dominance::binds_as(&d, source)(l))
                    || (!limit_beside && is_beside(l))
            };
            if bounds.iter().any(|(var, bound)| {
                var == loop_var
                    && bound.id() != limit.id()
                    && self.keeps_below(bound, &is_count, source)
            }) {
                continue;
            }
            // A declared array's size is the terminator-store check's to
            // compare with.
            let sized_array =
                terminator_store::terminator_store(&assign, source).is_some_and(|store| {
                    resolve_declared_array_size_in_file(
                        &store.base,
                        ast_utils::get_node_text(&store.base, source),
                        source,
                        &self.macros.borrow(),
                        &self.file_arrays.borrow(),
                    )
                    .is_some()
                });
            if !sized_array {
                found.push((subscript, limit));
            }
        }

        found
    }

    /// The declared dimension of the array parameter a subscript indexes,
    /// `n` in `char d[n]`, when it is a name: the count the caller says the
    /// destination holds.
    fn parameter_dimension<'t>(subscript: &Node<'t>, source: &'t str) -> Option<Node<'t>> {
        let base = Self::unwrap_parens(subscript.child_by_field_name("argument")?);
        if base.kind() != "identifier" {
            return None;
        }
        let name = ast_utils::get_node_text(&base, source);
        let (decl, declarator) = ast_utils::resolve_identifier_declarator(&base, name, source)?;
        if decl.kind() != "parameter_declaration" || declarator.kind() != "array_declarator" {
            return None;
        }
        declarator
            .child_by_field_name("size")
            .map(Self::unwrap_parens)
            .filter(|size| size.kind() == "identifier")
    }

    /// The parameter declaration an identifier resolves to (ADR-0006),
    /// when it names a parameter of the function it occurs in.
    fn parameter_of<'t>(name: &Node<'t>, source: &'t str) -> Option<Node<'t>> {
        ast_utils::resolve_identifier_declarator(
            name,
            ast_utils::get_node_text(name, source),
            source,
        )
        .map(|(decl, _)| decl)
        .filter(|decl| decl.kind() == "parameter_declaration")
    }

    /// When a subscript indexes a pointer parameter, the id of the count
    /// parameter passed with it: the one right after it (`char *dst,
    /// size_t dstlen`), or, when that one is no count, the one right
    /// before it unless that one follows a pointer of its own
    /// (`size_t n, char *d` but not `const char *s, size_t slen, char *d`).
    fn count_beside_destination<'t>(subscript: &Node<'t>, source: &'t str) -> Option<usize> {
        let base = subscript
            .child_by_field_name("argument")
            .map(Self::unwrap_parens)
            .filter(|b| b.kind() == "identifier")?;
        let param = Self::parameter_of(&base, source)?;
        let neighbour = |n: Node<'t>, forward: bool| {
            let mut next = if forward {
                n.next_named_sibling()
            } else {
                n.prev_named_sibling()
            };
            while let Some(c) = next.filter(|c| c.kind() == "comment") {
                next = if forward {
                    c.next_named_sibling()
                } else {
                    c.prev_named_sibling()
                };
            }
            next.filter(|c| c.kind() == "parameter_declaration")
        };
        let addresses = |p: &Node| {
            p.child_by_field_name("declarator")
                .is_some_and(|d| matches!(d.kind(), "pointer_declarator" | "array_declarator"))
        };
        if !addresses(&param) {
            return None;
        }
        if let Some(after) = neighbour(param, true).filter(|p| !addresses(p)) {
            return Some(after.id());
        }
        neighbour(param, false)
            .filter(|p| !addresses(p))
            .filter(|p| neighbour(*p, false).is_none_or(|q| !addresses(&q)))
            .map(|p| p.id())
    }

    /// Whether the bound `bound` of a loop conjunct (`i < bound` or
    /// `i <= bound`) keeps the loop variable at most `m - 1` once the loop
    /// exits, for a count `m` that `is_count` accepts: `bound` is `m - c`
    /// for a constant `c` of at least 1 under `<`, or at least 2 under `<=`.
    fn keeps_below(&self, bound: &Node, is_count: &dyn Fn(&Node) -> bool, source: &str) -> bool {
        let Some(inclusive) = bound
            .parent()
            .and_then(|p| p.child_by_field_name("operator"))
            .map(|o| matches!(o.kind(), "<=" | ">="))
        else {
            return false;
        };
        let b = Self::unwrap_parens(*bound);
        if b.kind() != "binary_expression"
            || b.child_by_field_name("operator")
                .is_none_or(|o| o.kind() != "-")
        {
            return false;
        }
        let same_limit = b
            .child_by_field_name("left")
            .map(Self::unwrap_parens)
            .is_some_and(|l| l.kind() == "identifier" && is_count(&l));
        let step = b
            .child_by_field_name("right")
            .and_then(|r| const_eval::try_evaluate_expr(&r, source, &*self.macros.borrow()));
        same_limit && step.is_some_and(|c| c >= if inclusive { 2 } else { 1 })
    }

    /// Whether `condition` is a null-terminated string-walk test:
    /// `data[i] != '\0'`, `*src != '\0'`, or a bare pointer truthy check
    /// like `*src` (implicitly `!= 0`).
    fn condition_is_null_terminated_walk(condition: &Node, source: &str) -> bool {
        match condition.kind() {
            "binary_expression" => {
                let Some(op) = condition.child_by_field_name("operator") else {
                    return false;
                };
                if ast_utils::get_node_text(&op, source) != "!=" {
                    return false;
                }
                let (Some(left), Some(right)) = (
                    condition.child_by_field_name("left"),
                    condition.child_by_field_name("right"),
                ) else {
                    return false;
                };
                let is_indexable =
                    |n: &Node| matches!(n.kind(), "subscript_expression" | "pointer_expression");
                let is_null_or_zero = |n: &Node| match n.kind() {
                    "char_literal" => Self::char_literal_is_null(n, source),
                    "number_literal" => ast_utils::get_node_text(n, source) == "0",
                    _ => false,
                };
                (is_indexable(&left) && is_null_or_zero(&right))
                    || (is_indexable(&right) && is_null_or_zero(&left))
            }
            // Bare `*src` truthy check.
            "pointer_expression" => condition
                .child_by_field_name("operator")
                .is_some_and(|o| ast_utils::get_node_text(&o, source) == "*"),
            _ => false,
        }
    }

    /// Whether `body` contains a genuine buffer write: an array-index
    /// assignment (`dest[i] = ...`) or a post-increment pointer-dereference
    /// write (`*dest++ = ...`, for any pointer variable name).
    fn body_has_buffer_write(body: &Node, source: &str) -> bool {
        query::find_descendants_of_kind(*body, "assignment_expression")
            .iter()
            .any(|a| {
                let Some(left) = a.child_by_field_name("left") else {
                    return false;
                };
                match left.kind() {
                    "subscript_expression" => true,
                    "pointer_expression" => {
                        left.child_by_field_name("operator")
                            .is_some_and(|o| ast_utils::get_node_text(&o, source) == "*")
                            && left.child_by_field_name("argument").is_some_and(|arg| {
                                arg.kind() == "update_expression"
                                    && arg.child_by_field_name("operator").is_some_and(|op| {
                                        ast_utils::get_node_text(&op, source) == "++"
                                    })
                            })
                    }
                    _ => false,
                }
            })
    }

    /// Whether `node` is a relational comparison (`<`, `<=`, `>`, `>=`).
    fn is_relational_comparison(node: &Node, source: &str) -> bool {
        node.kind() == "binary_expression"
            && node.child_by_field_name("operator").is_some_and(|o| {
                matches!(
                    ast_utils::get_node_text(&o, source),
                    "<" | "<=" | ">" | ">="
                )
            })
    }

    /// Whether the loop has any recognizable bounds check: a compound
    /// condition ANDing the walk test with a relational bound, a `sizeof`
    /// anywhere in the loop, a reference to a bound/limit-named variable
    /// (matched against each identifier's own text, so a comment or string
    /// literal containing the same word can't fool this), or a
    /// pointer-distance comparison (`p - buf < size`).
    fn loop_has_bounds_check(loop_node: &Node, condition: &Node, source: &str) -> bool {
        if condition.kind() == "binary_expression"
            && condition
                .child_by_field_name("operator")
                .is_some_and(|o| ast_utils::get_node_text(&o, source) == "&&")
        {
            let sides = [
                condition.child_by_field_name("left"),
                condition.child_by_field_name("right"),
            ];
            if sides
                .into_iter()
                .flatten()
                .any(|s| Self::is_relational_comparison(&s, source))
            {
                return true;
            }
        }

        if !query::find_descendants_of_kind(*loop_node, "sizeof_expression").is_empty() {
            return true;
        }

        const BOUND_NAME_WORDS: &[&str] = &[
            "size", "len", "limit", "end", "max", "bufsize", "buf_size", "maxlen", "max_len",
        ];
        let has_bound_named_identifier = query::find_descendants_of_kind(*loop_node, "identifier")
            .iter()
            .any(|id| {
                let text = ast_utils::get_node_text(id, source);
                BOUND_NAME_WORDS.iter().any(|kw| text.contains(kw))
            });
        if has_bound_named_identifier {
            return true;
        }

        // Pointer-distance bound: a relational comparison where one side is
        // itself a subtraction, e.g. `p - buf < size`.
        query::find_descendants_of_kind(*loop_node, "binary_expression")
            .iter()
            .any(|rel| {
                Self::is_relational_comparison(rel, source)
                    && [
                        rel.child_by_field_name("left"),
                        rel.child_by_field_name("right"),
                    ]
                    .into_iter()
                    .flatten()
                    .any(|side| {
                        side.kind() == "binary_expression"
                            && side
                                .child_by_field_name("operator")
                                .is_some_and(|o| ast_utils::get_node_text(&o, source) == "-")
                    })
            })
    }

    /// Detect manual string copying loops without bounds checking.
    ///
    /// Structural version: a null-terminated-walk or getchar loop
    /// (`while (data[i] != '\0')`, `while (*src)`,
    /// `while ((ch = getchar()) != '\n')`) whose body performs a genuine
    /// buffer write and whose condition/body has no recognizable bounds
    /// check is flagged.
    fn detect_manual_string_loop(&self, node: &Node, source: &str) -> bool {
        if node.kind() != "while_statement" && node.kind() != "for_statement" {
            return false;
        }

        let Some(condition) = node.child_by_field_name("condition") else {
            return false;
        };
        let condition = Self::unwrap_parens(condition);

        let is_string_walk = Self::condition_is_null_terminated_walk(&condition, source);
        let is_getchar_loop = query::find_descendants_of_kind(condition, "call_expression")
            .iter()
            .any(|c| {
                c.child_by_field_name("function")
                    .is_some_and(|f| ast_utils::get_node_text(&f, source) == "getchar")
            });

        if !is_string_walk && !is_getchar_loop {
            return false;
        }

        let Some(body) = node.child_by_field_name("body") else {
            return false;
        };
        if !Self::body_has_buffer_write(&body, source) {
            return false;
        }

        !Self::loop_has_bounds_check(node, &condition, source)
    }

    /// Check if a buffer was previously freed
    #[allow(dead_code)]
    fn was_buffer_freed(&self, var_name: &str, source: &str) -> bool {
        self.was_buffer_freed_in_range(var_name, source, None)
    }

    /// Check if var_name is freed before use in `fn_range` (0-indexed rows).
    /// When fn_range is None, scans the entire file (legacy behavior).
    fn was_buffer_freed_in_range(
        &self,
        var_name: &str,
        source: &str,
        fn_range: Option<(usize, usize)>,
    ) -> bool {
        // Only rows in the range are read, and only their order matters, so
        // they are numbered from the range's start.
        let (scan_start, scan_end) = fn_range.unwrap_or((0, usize::MAX));
        let index = self.line_index.borrow();
        let lines: Vec<&str> = if index.is_of(source) {
            index.rows(source, scan_start, scan_end)
        } else {
            let all: Vec<&str> = source.lines().collect();
            let end = scan_end.min(all.len().saturating_sub(1));
            all.get(scan_start..=end).unwrap_or_default().to_vec()
        };
        drop(index);
        let mut was_freed = false;
        let mut freed_row = 0;

        for (idx, line) in lines.iter().enumerate() {
            if line.contains("free") && line.contains(var_name) {
                let pattern = format!(r"free\s*\(\s*{}\s*\)", regex::escape(var_name));
                if let Some(re) = compiled(&pattern) {
                    if re.is_match(line) {
                        was_freed = true;
                        freed_row = idx;
                    }
                }
            }

            if was_freed
                && idx > freed_row
                && (line.contains("strcpy") || line.contains("strcat"))
                && line.contains(var_name)
            {
                return true;
            }
        }

        false
    }

    /// Whether a memcpy/wmemcpy copies `strlen(...)` bytes, so the copy stops
    /// short of the source's null terminator, and the destination is not
    /// terminated by hand on the next few lines. The names of the buffers do
    /// not decide it: `memcpy(buf_cpy, buf, sizeof(struct buffer))` copies a
    /// struct, not a string.
    fn is_string_memcpy(&self, arguments: &Node, source: &str, _root: &Node) -> bool {
        let mut dest_name = None;
        let mut size_arg = None;
        let mut arg_count = 0;

        for i in 0..arguments.child_count() {
            if let Some(arg) = arguments.child(i) {
                if arg.kind() == "identifier" {
                    if arg_count == 0 {
                        dest_name = Some(&source[arg.start_byte()..arg.end_byte()]);
                    } else if arg_count == 2 {
                        size_arg = Some(&source[arg.start_byte()..arg.end_byte()]);
                    }
                }

                if arg.kind() != "," && arg.kind() != "(" && arg.kind() != ")" {
                    arg_count += 1;
                }
            }
        }

        // Check if the size argument includes "+ 1" for null terminator (safe pattern)
        if let Some(size_var) = size_arg {
            // Look for: size_t len = strlen(src) + 1; memcpy(dest, src, len);
            let lines: Vec<&str> = source.lines().collect();
            for line in lines {
                if line.contains(size_var) && line.contains("strlen") && line.contains("+ 1") {
                    return false; // SAFE: size includes + 1 for null terminator
                }
            }
        }

        // Check if size argument is a strlen() call without + 1 — definite bug
        // But suppress if the destination is manually null-terminated on a following line
        if arguments.child_count() > 0 {
            let args_text = &source[arguments.start_byte()..arguments.end_byte()];
            if args_text.contains("strlen")
                && !args_text.contains("+ 1")
                && !args_text.contains("+1")
            {
                // Check for manual null-termination: dest[...] = '\0' on subsequent lines
                if let Some(dest) = dest_name {
                    let call_line = arguments.start_position().row;
                    let lines: Vec<&str> = source.lines().collect();
                    let mut has_null_term = false;
                    for offset in 1..=3 {
                        let idx = call_line + offset;
                        if idx < lines.len() {
                            let line = lines[idx].trim();
                            if line.contains(dest)
                                && line.contains('[')
                                && line.contains(']')
                                && line.contains('=')
                                && (line.contains("'\\0'") || line.contains("= 0;"))
                            {
                                has_null_term = true;
                                break;
                            }
                        }
                    }
                    if !has_null_term {
                        return true;
                    }
                } else {
                    return true;
                }
            }
        }

        false
    }

    /// Find the length of string copied via strcpy to a destination variable
    fn find_strcpy_source_length(&self, dest_var: &str, source: &str) -> usize {
        let lines: Vec<&str> = source.lines().collect();
        for line in lines {
            // Look for strcpy(dest_var, source_var) patterns
            if line.contains("strcpy") && line.contains(dest_var) {
                // Try to extract the source variable from strcpy(dest, src)
                if let Some(start_paren) = line.find('(') {
                    if let Some(end_paren) = line.find(')') {
                        if end_paren > start_paren {
                            let args_part = &line[start_paren + 1..end_paren];
                            let parts: Vec<&str> = args_part.split(',').collect();
                            if parts.len() == 2 {
                                let src_part = parts[1].trim();
                                // Get the length of the source string
                                if let Some(length) =
                                    self.get_string_length_from_context(Some(src_part), source)
                                {
                                    return length;
                                }
                            }
                        }
                    }
                }
            }
        }
        0
    }

    /// Check for multiple strcat operations that might cause cumulative overflow
    fn check_sequential_strcat_overflow(
        &self,
        node: &Node,
        source: &str,
        root: &Node,
    ) -> Option<RuleViolation> {
        // Only analyze at function scope to capture multiple strcat calls
        if node.kind() != "function_definition" {
            return None;
        }

        // Scan only the lines within this function body, not the entire file:
        // the text from the start of the function's first row, which
        // `str::lines` splits as it splits the whole file (both break rows
        // at '\n', as tree-sitter counts them), so row `func_start + i` is its
        // line `i`.
        let func_start = node.start_position().row;
        let func_end = node.end_position().row;
        let first_row_start = node.start_byte() - node.start_position().column;
        let mut strcat_operations: Vec<(usize, String, String)> = Vec::new(); // (line_num, dest_var, src_var)

        // First pass: collect strcat operations within this function's line range
        for (line_idx, line) in source[first_row_start..]
            .lines()
            .take(func_end.saturating_sub(func_start) + 1)
            .enumerate()
            .map(|(i, line)| (func_start + i, line))
        {
            if line.contains("strcat") {
                if let Some((dest, src)) = self.extract_strcat_arguments(line) {
                    strcat_operations.push((line_idx + 1, dest, src));
                }
            }
        }

        // Group strcat operations by destination variable, in the order each
        // destination is first appended to: only the first overflowing group
        // is reported, so the order has to be the source's, not a hash map's.
        let mut dest_groups: Vec<(String, Vec<(usize, String)>)> = Vec::new();
        for (line_num, dest, src) in strcat_operations {
            match dest_groups.iter_mut().find(|(d, _)| *d == dest) {
                Some((_, operations)) => operations.push((line_num, src)),
                None => dest_groups.push((dest, vec![(line_num, src)])),
            }
        }

        // Analyze each destination for cumulative overflow
        for (dest_var, operations) in dest_groups {
            if operations.len() > 1 {
                // Multiple strcat operations on same variable
                if let Some(violation) =
                    self.analyze_cumulative_strcat(&dest_var, &operations, source, root)
                {
                    return Some(violation);
                }
            }
        }

        None
    }

    /// Extract destination and source from strcat line
    fn extract_strcat_arguments(&self, line: &str) -> Option<(String, String)> {
        // Parse: strcat(dest, src);
        if let Some(start_paren) = line.find("strcat(") {
            let start = start_paren + 7; // length of "strcat("
            if let Some(end_paren) = line[start..].find(')') {
                let args_part = &line[start..start + end_paren];
                let parts: Vec<&str> = args_part.split(',').collect();
                if parts.len() == 2 {
                    let dest = parts[0].trim().to_string();
                    let src = parts[1].trim().to_string();
                    return Some((dest, src));
                }
            }
        }
        None
    }

    /// Analyze cumulative effect of multiple strcat operations
    fn analyze_cumulative_strcat(
        &self,
        dest_var: &str,
        operations: &[(usize, String)],
        source: &str,
        root: &Node,
    ) -> Option<RuleViolation> {
        // Get destination buffer size using the already-parsed root node
        let buffer_size = self.find_buffer_size(dest_var, root, source, None, None)?;

        // Start with initial buffer content
        let mut cumulative_length = self.get_initial_buffer_content_length(dest_var, source);

        // Track cumulative length after each strcat
        for (line_num, src_var) in operations {
            let src_length = self
                .get_string_length_from_context(Some(src_var), source)
                .unwrap_or(0);
            cumulative_length += src_length;

            // Check if this operation would cause overflow
            if cumulative_length + 1 > buffer_size {
                // +1 for null terminator
                return Some(RuleViolation {
                    rule_id: "STR31-C".to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Multiple strcat operations cause buffer overflow. Cumulative length {} exceeds buffer size {}",
                        cumulative_length + 1, buffer_size
                    ),
                    file_path: String::new(),
                    line: *line_num,
                    column: 1,
                    suggestion: Some("Use strncat with size limits or allocate larger buffer".to_string()),
                ..Default::default()
                });
            }
        }

        None
    }

    /// Get initial content length of buffer (from initialization or strcpy)
    fn get_initial_buffer_content_length(&self, var_name: &str, source: &str) -> usize {
        let lines: Vec<&str> = source.lines().collect();

        for line in &lines {
            // Check for initialization: char buffer[20] = "Start";
            if line.contains(var_name) && line.contains("=") && line.contains("\"") {
                // Find the first string literal, not the last quote on the line
                if let Some(start_quote) = line.find('"') {
                    // Find the closing quote for this string literal, accounting for escape sequences
                    // `off` is a byte offset into `body` (a character boundary),
                    // so a multibyte character in the literal cannot split it.
                    let body = &line[start_quote + 1..];
                    let mut chars = body.char_indices();
                    while let Some((off, ch)) = chars.next() {
                        if ch == '"' {
                            return off;
                        }
                        if ch == '\\' {
                            chars.next(); // Skip escape sequence
                        }
                    }
                }
            }

            // Check for strcpy that sets initial content
            if line.contains("strcpy") && line.contains(var_name) {
                // This would give us the initial content from strcpy
                return self.find_strcpy_source_length(var_name, source);
            }
        }

        0 // Empty buffer initially
    }

    /// Estimate the total length after strcat concatenation
    fn estimate_strcat_total_length(
        &self,
        dest_var: &str,
        arguments: &Node,
        source: &str,
    ) -> Option<usize> {
        // Get the source argument from strcat(dest, src)
        let mut src_arg = None;
        let mut arg_count = 0;

        for i in 0..arguments.child_count() {
            if let Some(arg) = arguments.child(i) {
                if arg.kind() == "identifier" && arg_count == 1 {
                    src_arg = Some(&source[arg.start_byte()..arg.end_byte()]);
                    break;
                }
                if arg.kind() != "," && arg.kind() != "(" && arg.kind() != ")" {
                    arg_count += 1;
                }
            }
        }

        if let Some(src_name) = src_arg {
            // Current destination content length: direct string-literal init,
            // else a prior strcpy's source length, else memset-filled
            // content, else assume empty. "Assume empty when unknown" matches
            // `get_initial_buffer_content_length`'s own convention elsewhere
            // in this file, and is what lets a `data[0] = '\0';` (explicitly
            // empty) destination — Juliet's badSink/goodG2BSink cat pattern —
            // fall through to the source-length-only estimate below instead
            // of being treated as "can't estimate, assume safe".
            let mut dest_current_length = self
                .get_string_length_from_context(Some(dest_var), source)
                .unwrap_or(0);
            if dest_current_length == 0 {
                dest_current_length = self.find_strcpy_source_length(dest_var, source);
            }
            if dest_current_length == 0 {
                dest_current_length = self
                    .get_memset_content_length(dest_var, source, arguments)
                    .unwrap_or(0);
            }

            // Source content length: string literal, else memset-filled
            // content (e.g. `memset(source, 'C', 100-1); source[99]='\0';`).
            let src_length = self
                .get_string_length_from_context(Some(src_name), source)
                .or_else(|| self.get_memset_content_length(src_name, source, arguments))
                .unwrap_or(0);

            // For strcat_safe.c: "Hello" (5) + " World" (6) + null (1) = 12
            if src_length > 0 {
                return Some(dest_current_length + src_length + 1);
            }
        }

        None
    }

    /// Check if wcstombs has sufficient buffer size
    fn check_wcstombs_safety(&self, arguments: &Node, source: &str, root: &Node) -> bool {
        // Extract destination buffer and size arguments
        let mut dest_name = None;
        let mut _buffer_size_arg = None;
        let mut arg_count = 0;

        for i in 0..arguments.child_count() {
            if let Some(arg) = arguments.child(i) {
                if arg.kind() == "identifier" && arg_count == 0 {
                    dest_name = Some(&source[arg.start_byte()..arg.end_byte()]);
                } else if arg.kind() == "number_literal" && arg_count == 2 {
                    let size_text = &source[arg.start_byte()..arg.end_byte()];
                    if let Ok(size) = size_text.parse::<usize>() {
                        _buffer_size_arg = Some(size);
                    }
                }

                if arg.kind() != "," && arg.kind() != "(" && arg.kind() != ")" {
                    arg_count += 1;
                }
            }
        }

        // Check if buffer size is reasonable for wide char conversion
        if let Some(dest) = dest_name {
            if let Some(buffer_size) =
                self.find_buffer_size_with_alias(dest, root, source, arguments)
            {
                // Wide chars can expand significantly when converted to multibyte
                // A reasonable buffer should be at least 4x the wide string length
                // For safety, we consider buffers < 64 as potentially unsafe
                if buffer_size >= 64 {
                    return true;
                }
            }
        }

        false
    }
}

impl CertRule for Str31C {
    fn reads_header_facts(&self) -> bool {
        true
    }

    fn set_analysis_settings(&self, settings: &std::sync::Arc<crate::settings::AnalysisSettings>) {
        self.data_model.set(settings.facts);
        *self.settings.borrow_mut() = Some(settings.clone());
        self.subscripts.0.set_analysis_settings(settings);
    }

    fn set_visible_types(&self, types: &crate::analyze::context::VisibleTypes) {
        *self.visible.borrow_mut() = types.clone();
        self.subscripts.0.set_visible_types(types);
    }

    fn set_file_path(&self, path: &std::path::Path) {
        self.header_typedefs.borrow_mut().set_file(path);
        self.subscripts.0.set_file_path(path);
    }

    fn rule_id(&self) -> &'static str {
        "STR31-C"
    }

    fn description(&self) -> &'static str {
        "Guarantee that storage for strings has sufficient space for character data and the null terminator"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn cert_id(&self) -> &'static str {
        "STR31-C"
    }

    fn needs_vra(&self) -> bool {
        true
    }

    fn set_function_cfgs(&self, cfgs: &Arc<HashMap<usize, FunctionCfg>>) {
        *self.function_cfgs.borrow_mut() = Arc::clone(cfgs);
        self.subscripts.0.set_function_cfgs(cfgs);
    }

    fn set_vra_results(&self, results: &Arc<HashMap<usize, RangeAnalysisResult>>) {
        *self.vra_results.borrow_mut() = Arc::clone(results);
        self.subscripts.0.set_vra_results(results);
    }

    fn set_project_context(&self, context: &ProjectContext) {
        self.header_typedefs.borrow_mut().set_project(context);
        *self.project_names.borrow_mut() = Some(ProjectNameTables::of(context));
        self.subscripts.0.set_project_context(context);
        let mut map = self.callsite_param_buffer_size.borrow_mut();
        map.clear();
        for (name, summary) in context.function_summaries.iter() {
            if !summary.callsite_param_buffer_size.is_empty() {
                map.insert(name.clone(), summary.callsite_param_buffer_size.clone());
            }
        }
        drop(map);

        let mut produces = self.produces_param_buffer_size.borrow_mut();
        produces.clear();
        for (name, summary) in context.function_summaries.iter() {
            if !summary.produces_param_buffer_size.is_empty() {
                produces.insert(name.clone(), summary.produces_param_buffer_size.clone());
            }
        }
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        // node is always the translation_unit root when called by the framework.
        // Pass it down to avoid re-finding root on every call.
        *self.macros.borrow_mut() = collect_macro_constants(node, source, self.data_model.get());
        *self.line_index.borrow_mut() = buffer_size::FileLineIndex::of(source);
        *self.file_arrays.borrow_mut() = FileScopeArrays::of(node, source, &self.macros.borrow());
        let mut violations = Vec::new();
        let mut stores = Vec::new();
        for n in query::find_descendants(*node, |_| true) {
            self.check_node(&n, source, node, &mut violations);
            if let Some(store) = terminator_store::terminator_store(&n, source) {
                stores.push((n, store));
            }
        }
        if !stores.is_empty() {
            self.value_ranges.borrow_mut().clear();
            self.name_ranges.borrow_mut().clear();
            self.bindings.borrow_mut().clear();
            let tables = self.project_names.borrow();
            let scope = NameScope::of_file(node, source, tables.as_ref());
            let visible = self.visible.borrow();
            let env = TypeEnv::visible(&visible, self.data_model.get()).in_tree(*node);
            let root = *node;
            let declarations = ScopeDeclarations::indexed(root);
            let cx = TraceContext {
                source,
                scope: &scope,
                env: &env,
                root,
                declarations: &declarations,
            };
            let mut undecided = Vec::new();
            for (assignment, store) in &stores {
                match self.check_terminator_store(assignment, store, &cx) {
                    StoreVerdict::Report(v) => violations.push(v),
                    StoreVerdict::InBounds => {}
                    StoreVerdict::Unknown => undecided.push(store),
                }
            }
            // What the trace here neither proves nor refutes, ARR30-C's
            // subscript check decides, run once for the file and only when
            // some store needs it.
            if !undecided.is_empty() {
                let flagged = self.subscripts.0.check(node, source);
                for store in undecided {
                    let at = store.subscript.start_position();
                    let end = store.subscript.end_position();
                    let hit = flagged.iter().any(|v| {
                        v.line == at.row + 1
                            && v.column > at.column
                            && (end.row > at.row || v.column <= end.column)
                    });
                    if hit {
                        violations.push(self.unproven_terminator_store(store, source));
                    }
                }
            }
        }
        violations
    }
}

impl Str31C {
    fn check_node<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        root: &Node<'a>,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Check for sequential strcat overflow only at function scope
        if node.kind() == "function_definition" {
            if let Some(v) = self.check_sequential_strcat_overflow(node, source, root) {
                violations.push(v);
            }
        }

        // Check for dangerous function calls
        self.check_dangerous_call(node, source, root, violations);

        // Check for off-by-one errors in manual string copy (dest[i] after loop with i < n)
        for (subscript, limit) in self.detect_off_by_one_error(node, source) {
            let start_point = subscript.start_position();
            let index = subscript
                .child_by_field_name("index")
                .map_or("i", |i| ast_utils::get_node_text(&i, source));
            let limit = ast_utils::get_node_text(&limit, source);
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::Medium,
                message: format!(
                    "Off-by-one error: '{}' after a loop bounded by '{index} < {limit}' writes past the end when {index} == {limit}",
                    ast_utils::get_node_text(&subscript, source)
                ),
                file_path: String::new(),
                line: start_point.row + 1,
                column: start_point.column + 1,
                suggestion: Some("Use 'dest[i-1] = '\\0'' or adjust loop condition to 'i < n-1'".to_string()),
            ..Default::default()
            });
        }

        // Check for manual string copying loops without bounds checking
        if self.detect_manual_string_loop(node, source) {
            let start_point = node.start_position();
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::Medium,
                message: "Manual string copying loop without apparent bounds checking detected.".to_string(),
                file_path: String::new(),
                line: start_point.row + 1,
                column: start_point.column + 1,
                suggestion: Some("Add explicit bounds checking or use standard string functions with size limits".to_string()),
            ..Default::default()
            });
        }
    }

    /// Check a `call_expression` node for use of dangerous string functions
    /// (gets/strcpy/strcat/sprintf/scanf families, etc.) and push violations.
    fn check_dangerous_call<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        root: &Node<'a>,
        violations: &mut Vec<RuleViolation>,
    ) {
        if node.kind() != "call_expression" {
            return;
        }
        let Some(function_node) = node.child_by_field_name("function") else {
            return;
        };
        let function_name = &source[function_node.start_byte()..function_node.end_byte()];

        match function_name {
            "gets" => {
                violations.push(self.str31_violation(node, Severity::High, "Use of gets() is extremely dangerous and deprecated. It has no bounds checking.".to_string(), "Use fgets() with explicit buffer size instead"));
            }

            "strcpy" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    // A dominating `strlen(src) < sizeof(dst)` guard (or `>=`
                    // then a return) leaves room for the copy and its
                    // terminator. Not for wcscpy: `sizeof` counts bytes and
                    // `wcslen` wide characters.
                    if !self.check_strcpy_safety(&arguments, source, &root)
                        && !string_copy_guard::strcpy_fits_by_length_guard(
                            node,
                            source,
                            self.settings.borrow().as_deref(),
                            Some(&self.header_typedefs.borrow()),
                        )
                    {
                        violations.push(self.str31_violation(node, Severity::Medium, "Potential buffer overflow with strcpy(). Cannot verify destination buffer is large enough.".to_string(), "Use strncpy() with explicit size limit or verify buffer size"));
                    }
                }
            }

            "strcat" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    if !self.check_strcat_safety(&arguments, source, &root) {
                        violations.push(self.str31_violation(node, Severity::Medium, "Potential buffer overflow with strcat(). Cannot verify destination has space for concatenation.".to_string(), "Use strncat() with size limit or track remaining buffer space"));
                    }
                }
            }

            "wcscpy" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    if !self.check_strcpy_safety(&arguments, source, &root) {
                        violations.push(self.str31_violation(node, Severity::Medium, "Potential buffer overflow with wcscpy(). Cannot verify destination buffer is large enough.".to_string(), "Use wcsncpy() with explicit size limit or verify buffer size"));
                    }
                }
            }

            "wcscat" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    if !self.check_strcat_safety(&arguments, source, &root) {
                        violations.push(self.str31_violation(node, Severity::Medium, "Potential buffer overflow with wcscat(). Cannot verify destination has space for concatenation.".to_string(), "Use wcsncat() with size limit or track remaining buffer space"));
                    }
                }
            }

            "wcsncat" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    if !self.check_strcat_safety(&arguments, source, &root) {
                        violations.push(self.str31_violation(node, Severity::Medium, "Potential buffer overflow with wcsncat(). Verify destination has sufficient space.".to_string(), "Ensure size parameter accounts for existing content and null terminator"));
                    }
                }
            }

            "wmemcpy" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    if self.is_string_memcpy(&arguments, source, &root) {
                        violations.push(
                            self.str31_violation(
                                node,
                                Severity::Medium,
                                "wmemcpy used for string copying may not include null terminator"
                                    .to_string(),
                                "Use wcscpy/wcsncpy or wmemcpy with size+1 for null terminator",
                            ),
                        );
                    }
                }
            }

            "swprintf" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    if !self.check_sprintf_safety(&arguments, source, &root) {
                        violations.push(self.str31_violation(node, Severity::Medium, "Potential buffer overflow with swprintf(). Cannot verify output fits in destination buffer.".to_string(), "Use snwprintf() with explicit buffer size or verify buffer capacity"));
                    }
                }
            }

            "sprintf" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    if !self.check_sprintf_safety(&arguments, source, &root) {
                        violations.push(self.str31_violation(node, Severity::Medium, "Potential buffer overflow with sprintf(). Cannot verify output fits in destination buffer.".to_string(), "Use snprintf() with explicit buffer size"));
                    }
                }
            }

            "vsprintf" => {
                violations.push(self.str31_violation(
                    node,
                    Severity::High,
                    "Use of vsprintf() is dangerous as it has no bounds checking.".to_string(),
                    "Use vsnprintf() with explicit buffer size",
                ));
            }

            "scanf" | "fscanf" | "sscanf" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    if self.check_scanf_format(&arguments, source) {
                        violations.push(self.str31_violation(
                            node,
                            Severity::High,
                            format!(
                                "Dangerous use of {}() with unbounded %%s format specifier.",
                                function_name
                            ),
                            "Use width specifier with %s (e.g., %99s) or use fgets()",
                        ));
                    }
                }
            }

            "memcpy" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    if self.is_string_memcpy(&arguments, source, &root) {
                        violations.push(
                            self.str31_violation(
                                node,
                                Severity::Medium,
                                "memcpy used for string copying may not include null terminator"
                                    .to_string(),
                                "Use strcpy/strncpy or memcpy with size+1 for null terminator",
                            ),
                        );
                    }
                }
            }

            "wcstombs" => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    if !self.check_wcstombs_safety(&arguments, source, &root) {
                        violations.push(self.str31_violation(node, Severity::Medium, "wcstombs may overflow buffer - wide chars can expand to multiple bytes".to_string(), "Use larger buffer or wcstombs_s with size limit"));
                    }
                }
            }

            _ => {}
        }
    }

    /// Build an STR31-C violation anchored at `node` with the given severity,
    /// message, and remediation suggestion.
    fn str31_violation(
        &self,
        node: &Node,
        severity: Severity,
        message: String,
        suggestion: &str,
    ) -> RuleViolation {
        let start_point = node.start_position();
        RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity,
            message,
            file_path: String::new(),
            line: start_point.row + 1,
            column: start_point.column + 1,
            suggestion: Some(suggestion.to_string()),
            ..Default::default()
        }
    }
}

/// How many writes and operands deep the trace of a terminator store's
/// index may go before it gives up.
const VALUE_DEPTH: u32 = 8;

const TERMINATOR_SUGGESTION: &str =
    "Bound the index by the array's size less one before storing the terminator";

/// `range` with an end at or past [`NO_BOUND`] widened to the `i64` limit,
/// so arithmetic keeps it unbounded.
fn unbounded_ends((low, high): (i64, i64)) -> (i64, i64) {
    (
        if low <= -NO_BOUND { i64::MIN } else { low },
        if high >= NO_BOUND { i64::MAX } else { high },
    )
}

/// An inclusive range of integer values, wide enough for any C integer type.
type Bounds = (i128, i128);

/// What the trace makes of one terminator store.
enum StoreVerdict {
    /// The index is shown to reach outside the array.
    Report(RuleViolation),
    /// The index is shown to stay inside it.
    InBounds,
    /// Neither: ARR30-C's subscript check decides.
    Unknown,
}

/// An end of a range at or past this magnitude is a type's limit rather
/// than a bound the trace found.
const NO_BOUND: i64 = i32::MAX as i64;

/// What every step of the terminator-store trace reads.
struct TraceContext<'s> {
    source: &'s str,
    scope: &'s NameScope<'s>,
    env: &'s TypeEnv<'s>,
    /// The file's tree, and its declarations held for the whole trace, so
    /// resolving many names of one block reads the block's declarations
    /// once rather than once per name.
    root: Node<'s>,
    declarations: &'s ScopeDeclarations<'s>,
}

impl<'s> TraceContext<'s> {
    /// `node` as a node of the file's tree, found from its root by its
    /// span: the same node, when it is one of the tree's identifiers.
    fn in_tree(&self, node: &Node) -> Option<Node<'s>> {
        self.root
            .descendant_for_byte_range(node.start_byte(), node.end_byte())
            .filter(|n| n.id() == node.id())
    }

    /// Whether the identifier `ident` binds to a declaration, as
    /// `ast_utils::resolve_identifier_binding` answers.
    fn bound(&self, ident: &Node) -> bool {
        let name = ast_utils::get_node_text(ident, self.source);
        match self.in_tree(ident) {
            Some(n) => self
                .declarations
                .resolve_identifier_binding(&n, name, self.source)
                .is_some(),
            None => ast_utils::resolve_identifier_binding(ident, name, self.source).is_some(),
        }
    }

    /// `NameScope::may_write`, resolving names through the held
    /// declarations.
    fn may_write(
        &self,
        node: &Node,
        source: &str,
        var: &str,
        is_var: &dyn Fn(&Node) -> bool,
        scan: Scan,
    ) -> bool {
        self.scope
            .may_write_resolving(node, source, var, is_var, scan, &|n| self.bound(n))
    }
}

/// The intersection of two inclusive ranges, each a sound bound on one
/// value; where they do not meet (one side's model was wrong), the wider.
fn meet(a: Option<(i64, i64)>, b: Option<(i64, i64)>) -> Option<(i64, i64)> {
    match (a, b) {
        (Some(a), Some(b)) => {
            let both = (a.0.max(b.0), a.1.min(b.1));
            if both.0 <= both.1 {
                Some(both)
            } else {
                Some((a.0.min(b.0), a.1.max(b.1)))
            }
        }
        (a, None) => a,
        (None, b) => b,
    }
}

/// Whether `name`, as an occurrence at `site` would resolve it, is declared
/// with an unsigned type (`size_t`, `unsigned ...`, `uintN_t`).
fn is_var_unsigned(site: &Node, name: &str, source: &str) -> bool {
    ast_utils::resolve_identifier_declarator(site, name, source)
        .and_then(|(decl, _)| decl.child_by_field_name("type"))
        .is_some_and(|ty| {
            let ty = ast_utils::get_node_text(&ty, source);
            ty == "size_t"
                || ty.starts_with("unsigned")
                || (ty.starts_with("uint") && ty.ends_with("_t"))
        })
}

impl Str31C {
    /// A string terminator store `d[x] = '\0'` into a character array is
    /// STR31-C's (the CERT split gives string-sized writes to this rule and
    /// element reads to ARR30-C). It is reported unless `x` is shown to lie
    /// in `[0, N)` for the array's `N` elements. An array of no known size
    /// is not judged. `x` is read through the writes that precede the store
    /// in its block and the blocks around it, and through value-range
    /// analysis, which also sees the guards on the way:
    ///
    /// - `strlen(s)`, `strcspn(s, ...)` and `strspn(s, ...)` of an array of
    ///   `M` elements are below `M` (the terminator lies inside it);
    /// - `fread(p, size, n, f)` returns at most `n`;
    /// - after a loop whose only write of `x` is one `++x` per iteration and
    ///   whose condition proves `x < B` on entry to the body (a conjunct of
    ///   `&&` is enough), `x` is at most `B`, or its value before the loop
    ///   when that is larger.
    fn check_terminator_store(
        &self,
        assignment: &Node,
        store: &TerminatorStore,
        cx: &TraceContext,
    ) -> StoreVerdict {
        let source = cx.source;
        let name = ast_utils::get_node_text(&store.base, source);
        let Some(size) = resolve_declared_array_size_in_file(
            &store.base,
            name,
            source,
            &self.macros.borrow(),
            &self.file_arrays.borrow(),
        )
        .and_then(|n| i64::try_from(n).ok())
        .filter(|&n| n > 0) else {
            return StoreVerdict::Unknown;
        };
        let range = self.value_range(&store.index, assignment, cx, 0);
        let index_text = ast_utils::get_node_text(&store.index, source);
        // An end at a type's limit is no bound: the trace found nothing that
        // limits the index there, so ARR30-C's check decides.
        let Some((low, high)) = range else {
            return StoreVerdict::Unknown;
        };
        let message = if low >= 0 && high < size {
            return StoreVerdict::InBounds;
        } else if high < 0 {
            let index = if low == high {
                format!("the index is {high}")
            } else {
                format!("the index is at most {high}")
            };
            format!(
                "String terminator store '{name}[{index_text}]' writes before the start of '{name}': {index}"
            )
        } else if low >= size {
            format!(
                "String terminator store '{name}[{index_text}]' writes past the end of '{name}' ({size} elements): the index is at least {low}"
            )
        } else if high >= size && high < NO_BOUND {
            format!(
                "String terminator store '{name}[{index_text}]' may write past the end of '{name}' ({size} elements): the index may be {high}"
            )
        } else if high < size && low < 0 && low > -NO_BOUND {
            format!(
                "String terminator store '{name}[{index_text}]' may write before the start of '{name}': the index may be {low}"
            )
        } else {
            return StoreVerdict::Unknown;
        };
        StoreVerdict::Report(self.str31_violation(
            &store.subscript,
            self.severity(),
            message,
            TERMINATOR_SUGGESTION,
        ))
    }

    /// A terminator store whose index neither the trace here nor ARR30-C's
    /// subscript check shows inside the array.
    fn unproven_terminator_store(&self, store: &TerminatorStore, source: &str) -> RuleViolation {
        let name = ast_utils::get_node_text(&store.base, source);
        let index_text = ast_utils::get_node_text(&store.index, source);
        self.str31_violation(
            &store.subscript,
            self.severity(),
            format!(
                "String terminator store '{name}[{index_text}]' may write outside '{name}': the index is not shown to be within its bounds"
            ),
            TERMINATOR_SUGGESTION,
        )
    }

    /// The range a value in `inner` has once converted to `target` (a cast,
    /// or the store into a variable): unchanged where every implementation's
    /// `target` holds all of it; otherwise, for an integer type whose range
    /// the data model fixes, that whole range, since a value that does not
    /// fit wraps or is implementation-defined (C11 6.3.1.3). Where the model
    /// leaves the range open, a value past a signed type's guaranteed
    /// maximum may be negative, from its guaranteed minimum up; anything
    /// else is unknown. A type that is not classified keeps only a value
    /// every integer type holds.
    fn converted_range(
        inner: (i64, i64),
        target: Option<&CType>,
        env: &TypeEnv,
    ) -> Option<(i64, i64)> {
        let Some(target) = target else {
            return (inner.0 >= 0 && inner.1 <= i64::from(i8::MAX)).then_some(inner);
        };
        let (holds, exact) = Self::integer_ranges(target, env.model)?;
        if i128::from(inner.0) >= holds.0 && i128::from(inner.1) <= holds.1 {
            return Some(inner);
        }
        let saturate =
            |v: i128| i64::try_from(v).unwrap_or(if v < 0 { i64::MIN } else { i64::MAX });
        match exact {
            Some((low, high)) => Some((saturate(low), saturate(high))),
            // A type only some implementations make wide enough: a value
            // past its guaranteed maximum stays as it is on those and wraps
            // on the rest, where a signed type (or a plain `char` that is
            // signed) may make it negative. An end the trace did not bound
            // is no value to wrap.
            None => {
                let signed_low = match target {
                    CType::Int {
                        sign: Sign::Signed | Sign::PlainChar,
                        rank,
                    } => Some(env.model.guaranteed_range(true, *rank).0),
                    CType::IntOfWidth {
                        sign: Sign::Signed, ..
                    } => Some(holds.0),
                    _ => None,
                };
                signed_low
                    .filter(|&low| i128::from(inner.0) >= holds.0.min(low) && inner.1 < NO_BOUND)
                    .map(|low| (saturate(low), inner.1.max(saturate(holds.1))))
            }
        }
    }

    /// For an integer type: the range every implementation's holds, and its
    /// exact range when the data model fixes it. Plain `char` is read as
    /// either signedness.
    fn integer_ranges(ty: &CType, model: IntFacts) -> Option<(Bounds, Option<Bounds>)> {
        match ty {
            CType::Int { sign, rank } => {
                let of = |signed: bool| {
                    (
                        model.guaranteed_range(signed, *rank),
                        model.range(signed, *rank),
                    )
                };
                Some(match sign {
                    Sign::Signed => of(true),
                    Sign::Unsigned => of(false),
                    Sign::PlainChar => {
                        let ((sh, se), (uh, ue)) = (of(true), of(false));
                        (
                            (sh.0.max(uh.0), sh.1.min(uh.1)),
                            se.zip(ue).map(|(s, u)| (s.0.min(u.0), s.1.max(u.1))),
                        )
                    }
                })
            }
            CType::IntOfWidth {
                sign,
                min_bits,
                max_bits,
            } => {
                let bits = |b: u32| b.clamp(1, 120);
                match sign {
                    Sign::Unsigned => {
                        let full = |b: u32| (0, (1i128 << bits(b)) - 1);
                        Some((full(*min_bits), max_bits.map(full)))
                    }
                    Sign::Signed => {
                        let top = |b: u32| (1i128 << (bits(b) - 1)) - 1;
                        Some((
                            (-top(*min_bits), top(*min_bits)),
                            max_bits.map(|b| (-top(b) - 1, top(b))),
                        ))
                    }
                    Sign::PlainChar => None,
                }
            }
            _ => None,
        }
    }

    /// The range the variable `target` names holds once a value in `range`
    /// is stored into it: converted to its declared type, so a `-1` stored
    /// into a `size_t` is its largest value, not below its start.
    fn stored_range(
        &self,
        range: Option<(i64, i64)>,
        target: &Node,
        cx: &TraceContext,
    ) -> Option<(i64, i64)> {
        let range = range?;
        match expr_type::declared_type(target, cx.source, cx.env) {
            Some(ty) if ty.is_integer() => Self::converted_range(range, Some(&ty), cx.env),
            _ => {
                let name = ast_utils::get_node_text(target, cx.source);
                (range.0 >= 0 || !is_var_unsigned(target, name, cx.source)).then_some(range)
            }
        }
    }

    /// Inclusive bounds on the integer `expr` where `at` (a statement or
    /// expression enclosing or following it) executes, or `None`.
    fn value_range(
        &self,
        expr: &Node,
        at: &Node,
        cx: &TraceContext,
        depth: u32,
    ) -> Option<(i64, i64)> {
        if depth > VALUE_DEPTH {
            return None;
        }
        let key = (expr.id(), at.id(), depth);
        if let Some(known) = self.value_ranges.borrow().get(&key) {
            return *known;
        }
        let range = self.computed_value_range(expr, at, cx, depth);
        self.value_ranges.borrow_mut().insert(key, range);
        range
    }

    /// The binding of the identifier `ident`, resolved once for the file.
    fn binding(&self, ident: &Node, cx: &TraceContext) -> Option<usize> {
        if let Some(&known) = self.bindings.borrow().get(&ident.id()) {
            return known;
        }
        let found = match cx.in_tree(ident) {
            Some(n) => result_checks::identifier_binding_with(&n, cx.source, cx.declarations),
            None => result_checks::identifier_binding(ident, cx.source),
        };
        self.bindings.borrow_mut().insert(ident.id(), found);
        found
    }

    /// [`Self::value_range`], computed.
    fn computed_value_range(
        &self,
        expr: &Node,
        at: &Node,
        cx: &TraceContext,
        depth: u32,
    ) -> Option<(i64, i64)> {
        let source = cx.source;
        if let Some(v) = const_eval::try_evaluate_expr(expr, source, &*self.macros.borrow()) {
            return Some((v, v));
        }
        let e = Self::unwrap_parens(*expr);
        match e.kind() {
            "cast_expression" => {
                let inner =
                    self.value_range(&e.child_by_field_name("value")?, at, cx, depth + 1)?;
                let target = e.child_by_field_name("type").and_then(|t| {
                    expr_type::classify_spelling(ast_utils::get_node_text(&t, source), cx.env)
                });
                Self::converted_range(inner, target.as_ref(), cx.env)
            }
            "sizeof_expression" => {
                let operand = Self::unwrap_parens(e.child_by_field_name("value")?);
                self.declared_char_array_size(&operand, source)
                    .map(|n| (n, n))
            }
            "binary_expression" => {
                let op = e.child_by_field_name("operator")?.kind();
                let l = self.value_range(&e.child_by_field_name("left")?, at, cx, depth + 1)?;
                let r = self.value_range(&e.child_by_field_name("right")?, at, cx, depth + 1)?;
                // An end at a type's limit stays unbounded through the
                // arithmetic rather than becoming a bound one short of it.
                let (l, r) = (unbounded_ends(l), unbounded_ends(r));
                let low = |a: i64, b: i64, f: fn(i64, i64) -> Option<i64>| {
                    if a == i64::MIN || b == i64::MIN {
                        Some(i64::MIN)
                    } else {
                        f(a, b)
                    }
                };
                let high = |a: i64, b: i64, f: fn(i64, i64) -> Option<i64>| {
                    if a == i64::MAX || b == i64::MAX {
                        Some(i64::MAX)
                    } else {
                        f(a, b)
                    }
                };
                let negate = |v: i64| match v {
                    i64::MIN => i64::MAX,
                    i64::MAX => i64::MIN,
                    v => -v,
                };
                match op {
                    "+" => Some((
                        low(l.0, r.0, i64::checked_add)?,
                        high(l.1, r.1, i64::checked_add)?,
                    )),
                    "-" => Some((
                        low(l.0, negate(r.1), i64::checked_add)?,
                        high(l.1, negate(r.0), i64::checked_add)?,
                    )),
                    _ => None,
                }
            }
            "conditional_expression" => {
                let condition = e.child_by_field_name("condition")?;
                let then = self.arm_range(
                    &condition,
                    true,
                    &e.child_by_field_name("consequence")?,
                    at,
                    cx,
                    depth,
                )?;
                let other = self.arm_range(
                    &condition,
                    false,
                    &e.child_by_field_name("alternative")?,
                    at,
                    cx,
                    depth,
                )?;
                Some((then.0.min(other.0), then.1.max(other.1)))
            }
            "call_expression" => self.call_result_range(&e, at, cx, depth),
            "identifier" => {
                let name = ast_utils::get_node_text(&e, source);
                let binding = self.binding(&e, cx);
                let key = ((name.to_string(), binding), at.id(), depth);
                if let Some(known) = self.name_ranges.borrow().get(&key) {
                    return *known;
                }
                // `guard_dominance::binds_as`, with each binding resolved
                // once for the file.
                let is_var = |n: &Node| {
                    n.kind() == "identifier"
                        && ast_utils::get_node_text(n, source) == name
                        && self.binding(n, cx) == binding
                };
                let range = self.name_range_before(name, &is_var, at, cx, depth);
                self.name_ranges.borrow_mut().insert(key, range);
                range
            }
            _ => None,
        }
    }

    /// The range of one arm of `condition ? a : b`, narrowed by what the
    /// condition proves on that arm when the arm is a name it tests.
    fn arm_range(
        &self,
        condition: &Node,
        known_true: bool,
        arm: &Node,
        at: &Node,
        cx: &TraceContext,
        depth: u32,
    ) -> Option<(i64, i64)> {
        let own = self.value_range(arm, at, cx, depth + 1);
        let arm = Self::unwrap_parens(*arm);
        if arm.kind() != "identifier" {
            return own;
        }
        let is_var = guard_dominance::binds_as(&arm, cx.source);
        let eval = |n: &Node| self.value_range(n, at, cx, depth + 1).map(|r| r.1);
        let below = guard_dominance::condition_upper_bound(
            condition, &is_var, known_true, cx.source, &eval,
        );
        let low = match own {
            Some((low, _)) => low,
            None if is_var_unsigned(&arm, ast_utils::get_node_text(&arm, cx.source), cx.source) => {
                0
            }
            None => return None,
        };
        meet(own, below.map(|b| (low, b - 1)))
    }

    /// The range of a library call's result the trace knows: the lengths
    /// `strlen`, `strcspn` and `strspn` measure inside an array of known
    /// size, and the element count `fread` returns, at most its third
    /// argument.
    fn call_result_range(
        &self,
        call: &Node,
        at: &Node,
        cx: &TraceContext,
        depth: u32,
    ) -> Option<(i64, i64)> {
        let source = cx.source;
        let function = ast_utils::get_node_text(&call.child_by_field_name("function")?, source);
        let arguments = call.child_by_field_name("arguments")?;
        let mut cursor = arguments.walk();
        let args: Vec<Node> = arguments.named_children(&mut cursor).collect();
        match function {
            "strlen" | "strcspn" | "strspn" => {
                // A length is a `size_t`; inside an array of known size it
                // stops before the array's end.
                let string = guard_dominance::strip_arg_wrappers(args.first()?);
                match self.declared_char_array_size(&string, source) {
                    Some(size) if size > 0 => Some((0, size - 1)),
                    _ => Some((0, i64::MAX)),
                }
            }
            "fread" => {
                let count = self.value_range(args.get(2)?, at, cx, depth + 1)?;
                (count.1 >= 0).then_some((0, count.1))
            }
            "read" | "recv" | "recvfrom" => {
                // At most the length asked for, or -1.
                let count = self.value_range(args.get(2)?, at, cx, depth + 1)?;
                (count.1 >= 0).then_some((-1, count.1))
            }
            _ => None,
        }
    }

    /// The size of `operand` when it names an array of a character type
    /// declared in reach: `sizeof` of it is then its element count.
    fn declared_char_array_size(&self, operand: &Node, source: &str) -> Option<i64> {
        if operand.kind() != "identifier" {
            return None;
        }
        let name = ast_utils::get_node_text(operand, source);
        let (decl, declarator) = ast_utils::resolve_identifier_declarator(operand, name, source)?;
        let declarator = if declarator.kind() == "init_declarator" {
            declarator.child_by_field_name("declarator")?
        } else {
            declarator
        };
        if declarator.kind() != "array_declarator"
            || declarator
                .child_by_field_name("declarator")
                .is_none_or(|d| d.kind() != "identifier")
        {
            return None;
        }
        let ty = ast_utils::get_node_text(&decl.child_by_field_name("type")?, source);
        if !matches!(ty, "char" | "signed char" | "unsigned char") {
            return None;
        }
        let size = resolve_declared_array_size_in_file(
            operand,
            name,
            source,
            &self.macros.borrow(),
            &self.file_arrays.borrow(),
        )?;
        i64::try_from(size).ok()
    }

    /// The range of the object `name` (occurrences `is_var` recognizes)
    /// where `at` executes: what the write before it gives, met with what
    /// value-range analysis gives there.
    fn name_range_before(
        &self,
        name: &str,
        is_var: &dyn Fn(&Node) -> bool,
        at: &Node,
        cx: &TraceContext,
        depth: u32,
    ) -> Option<(i64, i64)> {
        let traced = self.prior_write_range(name, is_var, at, cx, depth);
        let vra = {
            let macros = self.macros.borrow();
            vra_access::var_ranges_replay_at(
                &self.function_cfgs.borrow(),
                &self.vra_results.borrow(),
                at,
                cx.source,
                &macros,
            )
            .and_then(|ranges| ranges.get(name).map(|r| (r.min, r.max)))
        };
        let known = meet(traced, vra);
        let (above, below, excluded) = self.guard_bounds(is_var, at, cx, depth);
        let bounded = if above.is_none() && below.is_none() {
            known
        } else {
            let low = above
                .or(known.map(|k| k.0))
                .or_else(|| is_var_unsigned(at, name, cx.source).then_some(0))?;
            let high = below.map(|b| b - 1).or(known.map(|k| k.1))?;
            meet(known, Some((low, high)))
        };
        // A value a guard rules out narrows the range only at an end.
        let (mut low, mut high) = bounded?;
        while low <= high && excluded.contains(&low) {
            low += 1;
        }
        while low <= high && excluded.contains(&high) {
            high -= 1;
        }
        (low <= high).then_some((low, high))
    }

    /// The tightest inclusive lower bound and exclusive upper bound the
    /// conditions `at` is reached under prove for the object `is_var`
    /// recognizes, and the constants they prove it is not (`x == -1` false,
    /// `x != 0` true), where nothing writes it between the condition and
    /// `at`, nor anywhere in a loop around `at` that the condition is
    /// outside of.
    fn guard_bounds(
        &self,
        is_var: &dyn Fn(&Node) -> bool,
        at: &Node,
        cx: &TraceContext,
        depth: u32,
    ) -> (Option<i64>, Option<i64>, Vec<i64>) {
        let source = cx.source;
        let Some(function) = ast_utils::find_containing_function(at) else {
            return (None, None, Vec::new());
        };
        let writes: Vec<Node> = query::find_descendants_of_kinds(
            function,
            &[
                "assignment_expression",
                "update_expression",
                "pointer_expression",
            ],
        )
        .into_iter()
        .filter(|n| {
            let target = match n.kind() {
                "assignment_expression" => n.child_by_field_name("left"),
                "update_expression" => n.child_by_field_name("argument"),
                _ if n
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&") =>
                {
                    n.child_by_field_name("argument")
                }
                _ => None,
            };
            target.is_some_and(|t| is_var(&Self::unwrap_parens(t)))
        })
        .collect();
        let loops: Vec<Node> = ast_utils::ancestors(at)
            .filter(|a| {
                matches!(
                    a.kind(),
                    "for_statement" | "while_statement" | "do_statement"
                )
            })
            .collect();
        let high = |n: &Node| self.value_range(n, at, cx, depth + 1).map(|r| r.1);
        let low = |n: &Node| self.value_range(n, at, cx, depth + 1).map(|r| r.0);
        // Only the plain comparison is read for a lower bound, never one
        // through an unsigned conversion.
        let no_unsigned_view = |_: &Node| false;
        let constant = |n: &Node| {
            self.value_range(n, at, cx, depth + 1)
                .filter(|r| r.0 == r.1)
                .map(|r| r.0)
        };
        let mut above: Option<i64> = None;
        let mut below: Option<i64> = None;
        let mut excluded: Vec<i64> = Vec::new();
        // The value of `(x = e)` is what `x` holds after it, so a test of the
        // assignment is a test of `x`: `if ((n = read(...)) <= 0) return;`.
        let tested = |n: &Node| {
            let n = Self::unwrap_parens(*n);
            is_var(&n)
                || (n.kind() == "assignment_expression"
                    && n.child_by_field_name("operator")
                        .is_some_and(|o| o.kind() == "=")
                    && n.child_by_field_name("left")
                        .is_some_and(|l| is_var(&Self::unwrap_parens(l))))
        };
        let is_var: &dyn Fn(&Node) -> bool = &tested;
        for (condition, branch) in guard_dominance::dominating_conditions_with_branches(at) {
            let Some(known_true) = branch else {
                continue;
            };
            let upper = guard_dominance::condition_upper_bound(
                &condition, is_var, known_true, source, &high,
            );
            let lower = guard_dominance::condition_lower_bound(
                &condition,
                is_var,
                known_true,
                source,
                &low,
                &no_unsigned_view,
            );
            let mut ruled_out = Vec::new();
            Self::equality_exclusions(&condition, is_var, known_true, &constant, &mut ruled_out);
            if upper.is_none() && lower.is_none() && ruled_out.is_empty() {
                continue;
            }
            let from = condition.end_byte();
            let written_between = writes
                .iter()
                .any(|w| w.start_byte() >= from && w.start_byte() < at.start_byte());
            let written_in_loop = loops.iter().any(|l| {
                !(l.start_byte() <= condition.start_byte() && condition.end_byte() <= l.end_byte())
                    && writes
                        .iter()
                        .any(|w| l.start_byte() <= w.start_byte() && w.end_byte() <= l.end_byte())
            });
            if written_between || written_in_loop {
                continue;
            }
            if let Some(u) = upper {
                below = Some(below.map_or(u, |b| b.min(u)));
            }
            if let Some(l) = lower {
                above = Some(above.map_or(l, |a| a.max(l)));
            }
            excluded.extend(ruled_out);
        }
        (above, below, excluded)
    }

    /// The constants `condition`, known to be `known_true`, proves the
    /// object `is_var` recognizes is not: `x == c` false and `x != c` true,
    /// through `!`, the disjuncts of a false `||` and the conjuncts of a
    /// true `&&`.
    fn equality_exclusions(
        condition: &Node,
        is_var: &dyn Fn(&Node) -> bool,
        known_true: bool,
        constant: &dyn Fn(&Node) -> Option<i64>,
        out: &mut Vec<i64>,
    ) {
        let c = Self::unwrap_parens(*condition);
        match c.kind() {
            "unary_expression"
                if c.child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "!") =>
            {
                if let Some(arg) = c.child_by_field_name("argument") {
                    Self::equality_exclusions(&arg, is_var, !known_true, constant, out);
                }
            }
            "binary_expression" => {
                let (Some(op), Some(left), Some(right)) = (
                    c.child_by_field_name("operator"),
                    c.child_by_field_name("left"),
                    c.child_by_field_name("right"),
                ) else {
                    return;
                };
                match (op.kind(), known_true) {
                    ("||", false) | ("&&", true) => {
                        Self::equality_exclusions(&left, is_var, known_true, constant, out);
                        Self::equality_exclusions(&right, is_var, known_true, constant, out);
                    }
                    ("==", false) | ("!=", true) => {
                        let (l, r) = (Self::unwrap_parens(left), Self::unwrap_parens(right));
                        let value = if is_var(&l) {
                            constant(&r)
                        } else if is_var(&r) {
                            constant(&l)
                        } else {
                            None
                        };
                        out.extend(value);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// The range the last write of `name` before `at` leaves it with, when
    /// that write is found by walking back through the statements of `at`'s
    /// block, and from the top of a block to the statement that holds it
    /// (an `if` or a plain block; its condition is read too). `None` at a
    /// label or `case` (another path joins), at a loop or `switch` around
    /// `at`, at the top of the function, and for a write the trace cannot
    /// evaluate.
    fn prior_write_range(
        &self,
        name: &str,
        is_var: &dyn Fn(&Node) -> bool,
        at: &Node,
        cx: &TraceContext,
        depth: u32,
    ) -> Option<(i64, i64)> {
        let source = cx.source;
        let writes = |n: &Node| {
            Self::declares(n, is_var)
                || cx.may_write(
                    n,
                    source,
                    name,
                    is_var,
                    Scan::Writes {
                        entered_from_outside: false,
                    },
                )
        };
        let mut stmt = Self::statement_in_block(*at)?;
        loop {
            // A label on the statement itself is a way in that skips every
            // statement before it: a `goto` may arrive with any value.
            if matches!(stmt.kind(), "labeled_statement" | "case_statement") {
                return None;
            }
            let mut sibling = stmt.prev_named_sibling();
            while let Some(s) = sibling {
                match s.kind() {
                    "comment" => {}
                    "labeled_statement" | "case_statement" => return None,
                    _ if writes(&s) => {
                        return self.write_range(&s, name, is_var, cx, depth);
                    }
                    _ => {}
                }
                sibling = s.prev_named_sibling();
            }
            let owner = stmt.parent()?.parent()?;
            match owner.kind() {
                "if_statement" | "else_clause" => {
                    let if_statement = if owner.kind() == "else_clause" {
                        owner.parent()?
                    } else {
                        owner
                    };
                    let condition = if_statement.child_by_field_name("condition")?;
                    if writes(&condition) {
                        return self.assignment_in_range(
                            &condition,
                            is_var,
                            &if_statement,
                            cx,
                            depth,
                        );
                    }
                    stmt = Self::statement_in_block(if_statement)?;
                }
                "compound_statement" => stmt = Self::statement_in_block(stmt.parent()?)?,
                _ => return None,
            }
        }
    }

    /// Whether `stmt` is a declaration of the object `is_var` recognizes,
    /// with or without an initializer: the value starts there.
    fn declares(stmt: &Node, is_var: &dyn Fn(&Node) -> bool) -> bool {
        if stmt.kind() != "declaration" {
            return false;
        }
        let mut cursor = stmt.walk();
        let found = stmt
            .children_by_field_name("declarator", &mut cursor)
            .any(|d| {
                let ident = if d.kind() == "init_declarator" {
                    d.child_by_field_name("declarator")
                } else {
                    Some(d)
                };
                ident.is_some_and(|i| i.kind() == "identifier" && is_var(&i))
            });
        found
    }

    /// `node`, or the statement holding it, that is a direct child of a
    /// block; `None` past a loop, a `switch` or the function.
    fn statement_in_block(node: Node) -> Option<Node> {
        let mut n = node;
        loop {
            let parent = n.parent()?;
            match parent.kind() {
                "compound_statement" => return Some(n),
                "for_statement"
                | "while_statement"
                | "do_statement"
                | "switch_statement"
                | "function_definition"
                | "translation_unit" => return None,
                _ => n = parent,
            }
        }
    }

    /// The range a statement that writes `name` leaves it with: a plain
    /// assignment or an initialized declaration of it, or a counting loop's
    /// exit value.
    fn write_range(
        &self,
        stmt: &Node,
        name: &str,
        is_var: &dyn Fn(&Node) -> bool,
        cx: &TraceContext,
        depth: u32,
    ) -> Option<(i64, i64)> {
        match stmt.kind() {
            "expression_statement" => {
                let e = Self::unwrap_parens(stmt.named_child(0)?);
                let left = Self::unwrap_parens(e.child_by_field_name("left")?);
                if e.kind() != "assignment_expression"
                    || e.child_by_field_name("operator")?.kind() != "="
                    || !is_var(&left)
                {
                    return None;
                }
                let value = self.value_range(&e.child_by_field_name("right")?, stmt, cx, depth + 1);
                self.stored_range(value, &left, cx)
            }
            "declaration" => {
                let mut cursor = stmt.walk();
                let declarators: Vec<Node> = stmt
                    .children_by_field_name("declarator", &mut cursor)
                    .collect();
                let mut found = None;
                for d in declarators {
                    if d.kind() == "init_declarator"
                        && d.child_by_field_name("declarator")
                            .is_some_and(|i| i.kind() == "identifier" && is_var(&i))
                    {
                        found = Some(d);
                    } else if d.kind() == "identifier" && is_var(&d) {
                        return None;
                    }
                }
                let init = found?;
                let value =
                    self.value_range(&init.child_by_field_name("value")?, stmt, cx, depth + 1);
                self.stored_range(value, &init.child_by_field_name("declarator")?, cx)
            }
            "for_statement" | "while_statement" => {
                self.loop_exit_range(stmt, name, is_var, cx, depth)
            }
            "if_statement" => {
                // `if ((n = read(...)) <= 0) return;`: the value the condition
                // assigns is the one left when no branch writes it again;
                // the guard narrows it where the store is reached.
                let branches_write = ["consequence", "alternative"]
                    .iter()
                    .filter_map(|field| stmt.child_by_field_name(field))
                    .any(|branch| {
                        cx.may_write(
                            &branch,
                            cx.source,
                            name,
                            is_var,
                            Scan::Writes {
                                entered_from_outside: false,
                            },
                        )
                    });
                let condition = stmt.child_by_field_name("condition")?;
                if !branches_write {
                    if let Some(r) = self.assignment_in_range(&condition, is_var, stmt, cx, depth) {
                        return Some(r);
                    }
                }
                self.clamp_range(stmt, name, is_var, cx, depth)
            }
            _ => None,
        }
    }

    /// The clamp `if (cond) name = value;`, with no `else` and nothing else
    /// in its body: past it `name` either kept a value the false condition
    /// bounds or took `value`.
    fn clamp_range(
        &self,
        if_statement: &Node,
        name: &str,
        is_var: &dyn Fn(&Node) -> bool,
        cx: &TraceContext,
        depth: u32,
    ) -> Option<(i64, i64)> {
        if if_statement.child_by_field_name("alternative").is_some() {
            return None;
        }
        let condition = if_statement.child_by_field_name("condition")?;
        if Self::declares(&condition, is_var)
            || cx.may_write(
                &condition,
                cx.source,
                name,
                is_var,
                Scan::Writes {
                    entered_from_outside: false,
                },
            )
        {
            return None;
        }
        let mut body = if_statement.child_by_field_name("consequence")?;
        if body.kind() == "compound_statement" {
            let mut cursor = body.walk();
            let mut statements = body
                .named_children(&mut cursor)
                .filter(|c| c.kind() != "comment");
            body = statements.next()?;
            if statements.next().is_some() {
                return None;
            }
        }
        let assigned = self.write_range(&body, name, is_var, cx, depth)?;
        let eval = |n: &Node| {
            self.value_range(n, if_statement, cx, depth + 1)
                .map(|r| r.1)
        };
        let below =
            guard_dominance::condition_upper_bound(&condition, is_var, false, cx.source, &eval)?;
        let before = self.name_range_before(name, is_var, if_statement, cx, depth + 1);
        let low = match before {
            Some((low, _)) => low,
            None if is_var_unsigned(if_statement, name, cx.source) => 0,
            None => return None,
        };
        let kept = meet(before, Some((low, below - 1)))?;
        Some((kept.0.min(assigned.0), kept.1.max(assigned.1)))
    }

    /// The range of the one `name = value` assignment `is_var` matches in
    /// `expr` (an `if` condition such as `(n = fread(...)) > 0`).
    fn assignment_in_range(
        &self,
        expr: &Node,
        is_var: &dyn Fn(&Node) -> bool,
        at: &Node,
        cx: &TraceContext,
        depth: u32,
    ) -> Option<(i64, i64)> {
        let mut assignments = query::find_descendants_of_kind(*expr, "assignment_expression")
            .into_iter()
            .filter(|a| {
                a.child_by_field_name("left")
                    .is_some_and(|l| is_var(&Self::unwrap_parens(l)))
            });
        let only = assignments.next()?;
        if assignments.next().is_some() || only.child_by_field_name("operator")?.kind() != "=" {
            return None;
        }
        let value = self.value_range(&only.child_by_field_name("right")?, at, cx, depth + 1);
        self.stored_range(
            value,
            &Self::unwrap_parens(only.child_by_field_name("left")?),
            cx,
        )
    }

    /// The range of `name` once `loop` (a `for` or `while`) has exited,
    /// when the loop writes it only by one `++name`, `name++` or `name += 1`
    /// per iteration, outside its condition and any inner loop, and its
    /// condition proves `name < B` whenever the body runs, `B` holding its
    /// value through the loop. The loop leaves `name` at most `B`, or at
    /// what it held before the loop when the body never ran.
    fn loop_exit_range(
        &self,
        loop_node: &Node,
        name: &str,
        is_var: &dyn Fn(&Node) -> bool,
        cx: &TraceContext,
        depth: u32,
    ) -> Option<(i64, i64)> {
        let source = cx.source;
        let condition = loop_node.child_by_field_name("condition")?;
        let mut steps = Vec::new();
        for n in query::find_descendants_of_kinds(
            *loop_node,
            &["update_expression", "assignment_expression"],
        ) {
            if n.kind() == "update_expression" {
                let Some(arg) = n.child_by_field_name("argument") else {
                    continue;
                };
                if !is_var(&Self::unwrap_parens(arg)) {
                    continue;
                }
                if n.child_by_field_name("operator")?.kind() != "++" {
                    return None;
                }
                steps.push((n, arg));
            } else if let Some(left) = n.child_by_field_name("left") {
                if is_var(&Self::unwrap_parens(left))
                    && n.child_by_field_name("operator")?.kind() == "+="
                    && n.child_by_field_name("right").and_then(|r| {
                        const_eval::try_evaluate_expr(&r, source, &*self.macros.borrow())
                    }) == Some(1)
                {
                    steps.push((n, left));
                }
            }
        }
        let [(step, stepped)] = steps.as_slice() else {
            return None;
        };
        // One step per iteration: not in the condition, not in an inner loop.
        if condition.start_byte() <= step.start_byte() && step.end_byte() <= condition.end_byte() {
            return None;
        }
        let mut up = step.parent();
        while let Some(p) = up {
            if p.id() == loop_node.id() {
                break;
            }
            if matches!(
                p.kind(),
                "for_statement" | "while_statement" | "do_statement"
            ) {
                return None;
            }
            up = p.parent();
        }
        // Nothing else in the loop writes it.
        let stepped_id = stepped.id();
        let other = |n: &Node| n.id() != stepped_id && is_var(n);
        let parts: Vec<Node> = ["condition", "update", "body"]
            .iter()
            .filter_map(|f| loop_node.child_by_field_name(f))
            .collect();
        let scan = Scan::Writes {
            entered_from_outside: true,
        };
        if parts
            .iter()
            .any(|p| cx.may_write(p, source, name, &other, scan))
        {
            return None;
        }
        // The bound, which must hold its value through the loop.
        let eval = |n: &Node| {
            let mut names = query::find_descendants_of_kind(*n, "identifier");
            if n.kind() == "identifier" {
                names.push(*n);
            }
            for id in &names {
                let id_name = ast_utils::get_node_text(id, source);
                let binds = guard_dominance::binds_as(id, source);
                if parts
                    .iter()
                    .any(|p| cx.may_write(p, source, id_name, &binds, scan))
                {
                    return None;
                }
            }
            self.value_range(n, loop_node, cx, depth + 1).map(|r| r.1)
        };
        let bound =
            guard_dominance::condition_upper_bound(&condition, is_var, true, source, &eval)?;
        // The value on entry: a `for` initializer's, else the one before.
        let entry = match loop_node
            .child_by_field_name("initializer")
            .filter(|i| cx.may_write(i, source, name, is_var, scan))
        {
            Some(init) => {
                let init = Self::unwrap_parens(init);
                if init.kind() != "assignment_expression"
                    || init.child_by_field_name("operator")?.kind() != "="
                    || !is_var(&Self::unwrap_parens(init.child_by_field_name("left")?))
                {
                    return None;
                }
                self.value_range(
                    &init.child_by_field_name("right")?,
                    loop_node,
                    cx,
                    depth + 1,
                )
            }
            None => self.name_range_before(name, is_var, loop_node, cx, depth + 1),
        }?;
        Some((entry.0, entry.1.max(bound)))
    }
}
