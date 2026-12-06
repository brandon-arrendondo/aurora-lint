// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

use super::super::{CertRule, RuleViolation};
use crate::analyze::cfg::{self, FunctionCfg};
use crate::analyze::const_eval::{self, MacroConstantMap, VarRangeMap};
use crate::analyze::context::SummaryLookup;
use crate::analyze::context::{ProjectContext, ScopedTable, VisibleTypes};
use crate::analyze::function_summary::{self, FunctionSummary};
use crate::analyze::macro_expand::FunctionMacro;
use crate::analyze::noreturn::ByNoreturnTrust;
use crate::analyze::value_range::RangeAnalysisResult;
use crate::analyze::vra_access;
use crate::manifest::Severity;
use crate::rules::cert_c::int_provenance;
use crate::settings::IntFacts;
use crate::utility::cert_c::absolute_value;
use crate::utility::cert_c::ast_utils::{
    self, get_node_text, get_sanitized_node_text, ScopeDeclarations,
};
use crate::utility::cert_c::constant_expression;
use crate::utility::cert_c::data_model::{self, Rank};
use crate::utility::cert_c::expr_type::{self, integer_literal_width, FileTypes, TypeEnv};
use crate::utility::cert_c::float_typing;
use crate::utility::cert_c::guard_dominance;
use crate::utility::cert_c::nonzero_facts;
use crate::utility::cert_c::overflow_helpers;
use crate::utility::cert_c::pointer_typing::{self, PointerFacts};
use crate::utility::cert_c::std_functions;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tree_sitter::Node;

/// Width, in bits, of arithmetic performed on a 64-bit signed operand. The
/// usual arithmetic conversions carry the whole operation up to the wider
/// operand's type, so `INT_MAX` is the wrong limit to check such an
/// operation against.
const WIDE_ARITH_BITS: u32 = 64;

/// Depth cap on the recursive walk that asks an operand's type, matching
/// INT30-C's cap for its own sibling walk.
const OPERAND_TYPE_MAX_DEPTH: u32 = 8;

/// The most named nodes a signed addition may hold for its operands'
/// bounds to be asked whether it stays in its type
/// ([`Int32C::addition_stays_in_its_type`]). An expression of a real file
/// that the bounds settle holds a handful; a longer one is reported as it
/// was before that check.
const BOUNDED_ADDITION_NODES: usize = 64;

/// Whether `node`'s subtree holds at most `limit` named nodes, `node`
/// included. Stops counting at the limit, so it costs at most `limit`
/// steps whatever the subtree's size.
fn holds_at_most(node: &Node, limit: usize) -> bool {
    let mut stack = vec![*node];
    let mut seen = 0;
    while let Some(n) = stack.pop() {
        seen += 1;
        if seen > limit {
            return false;
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    true
}

/// `node` with any enclosing parentheses peeled, so a located subexpression
/// can be compared against the argument it was found in.
fn strip_outer_parens<'a>(node: &Node<'a>) -> Node<'a> {
    let mut n = *node;
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(inner) => n = inner,
            None => break,
        }
    }
    n
}

pub struct Int32C {
    project_macros: RefCell<Arc<MacroConstantMap>>,
    current_macros: RefCell<MacroConstantMap>,
    /// The project's macro definitions and typedefs, which the constant
    /// test types a comparison's macro operand by.
    project_tables: RefCell<constant_expression::ProjectTables>,
    struct_field_types: RefCell<Arc<HashMap<String, HashMap<String, String>>>>,
    /// The typedefs and struct fields this file sees, for typing operands by
    /// declaration.
    visible: RefCell<VisibleTypes>,
    /// One-level typedef alias map (`word_t` -> `unsigned long`, `paddr_t` ->
    /// `word_t`, ...), populated project-wide by `set_project_context`.
    /// Resolved recursively by `overflow_helpers::typedef_chain_is_unsigned`
    /// in `classify_declared_type`.
    typedef_types: RefCell<Arc<HashMap<String, String>>>,
    /// Function-like macro definitions, project-wide. Lets
    /// `infer_type` recognize a call-like operand (e.g. seL4's `BIT(n)`) as
    /// unsigned via `macro_yields_unsigned_constant` rather than falling
    /// through to "unknown" and flagging a signed-overflow FP on
    /// arithmetic that's actually unsigned.
    function_macros: RefCell<Arc<HashMap<String, FunctionMacro>>>,
    function_cfgs: RefCell<Arc<HashMap<usize, FunctionCfg>>>,
    vra_results: RefCell<Arc<HashMap<usize, RangeAnalysisResult>>>,
    function_summaries: RefCell<ScopedTable<FunctionSummary>>,
    /// Globals known to be written by a tainted function (file → function name
    /// set). Used by the provenance gate to treat a global operand fed from an
    /// untrusted source as risky.
    global_writers: RefCell<Arc<HashMap<String, HashSet<String>>>>,
    /// Per-function memo of variable names fed from a risky source, keyed by the
    /// containing function's tree-sitter node id. Computed once per function by a
    /// single body walk (avoids re-walking the body for every arithmetic
    /// operand). Cleared at the start of each `check()` (node ids are unique only
    /// within one parse tree).
    risky_vars_cache: RefCell<HashMap<usize, HashSet<String>>>,
    /// Reverse call graph: callee name → the functions that call it. Backs the
    /// parameter arm of the provenance gate (`int_provenance::ParamContext`).
    callers: RefCell<Arc<HashMap<String, HashSet<String>>>>,
    /// Per-function memo of parameter names, keyed by function node id; cleared
    /// per file alongside `risky_vars_cache`.
    param_names_cache: RefCell<HashMap<usize, Vec<String>>>,
    /// Per-function memo of `get_sanitized_node_text`, keyed by the containing
    /// function's tree-sitter node id. `has_function_level_overflow_check_scoped`
    /// re-sanitized (a full AST descendant walk to blank comments/strings) the
    /// same function's text once per risky-operand candidate; on a function
    /// with many candidates that was O(candidates * function_size) = O(n^2).
    /// Cleared at the start of each `check()`, same as `risky_vars_cache`
    /// .
    function_text_cache: RefCell<HashMap<usize, std::rc::Rc<str>>>,
    /// File-scope pointer names and pointer-returning functions, for the
    /// pointer-arithmetic gate. Rebuilt per file.
    pointer_facts: RefCell<PointerFacts>,
    /// Arrays declared in a header or another file, from `set_project_context`.
    project_arrays: RefCell<Arc<HashSet<String>>>,
    /// Declared return type of every function this file defines or
    /// prototypes (`overflow_helpers::collect_function_return_types`), so a
    /// call operand can be classified instead of falling to "unknown"
    /// . Rebuilt per file.
    function_return_types: RefCell<HashMap<String, String>>,
    /// Answers about sub-expressions within one scope's candidates.
    memo: ScopeMemo,
    /// Each identifier's enclosing declarations, for
    /// [`Self::find_variable_declaration`]; built on its first use in a file.
    enclosing_declarations: RefCell<Option<EnclosingDeclarations>>,
    /// The integer data model the settings credit: which limit macros and
    /// `sizeof` values are constants.
    data_model: Cell<IntFacts>,
    /// The project's macros, for what replaces a library name in a file.
    project_library_macros: RefCell<absolute_value::ProjectLibraryMacros>,
    /// Where `abs`, `labs` and `llabs` name the library's function in the
    /// current file ([`absolute_value::LibraryNames`]).
    library_absolute_value: RefCell<absolute_value::LibraryNames>,
    /// The left shifts the general check reported in this walk, by node id,
    /// and the allocation size reports whose whole argument is one of
    /// those shifts (index into the walk's violations, shift's node id).
    /// One operation is reported once: the size report gives way to the
    /// shift's own ([`Int32C::check_node`]).
    reported_shifts: RefCell<HashSet<usize>>,
    size_shift_reports: RefCell<Vec<(usize, usize)>>,
    /// The path of the file being checked, for its include closure.
    file_path: RefCell<Option<std::path::PathBuf>>,
    /// The settings the rule runs under, for the noreturn set they trust.
    settings: RefCell<Arc<crate::settings::AnalysisSettings>>,
    /// The prescan's cross-file noreturn functions
    /// (`ProjectContext::noreturn_functions`), under each noreturn setting.
    noreturn_functions: RefCell<ByNoreturnTrust<Arc<HashSet<String>>>>,
    /// The functions that do not return as the current file sees them,
    /// for an early exit before an abs call; built on its first use in a
    /// file.
    file_noreturn_names: RefCell<Option<HashSet<String>>>,
}

impl Int32C {
    pub fn new() -> Self {
        Self {
            project_macros: RefCell::new(Arc::new(MacroConstantMap::new())),
            current_macros: RefCell::new(MacroConstantMap::new()),
            project_tables: RefCell::new(constant_expression::ProjectTables::default()),
            struct_field_types: RefCell::new(Arc::new(HashMap::new())),
            visible: RefCell::default(),
            typedef_types: RefCell::new(Arc::new(HashMap::new())),
            function_macros: RefCell::new(Arc::new(HashMap::new())),
            function_cfgs: RefCell::new(Arc::default()),
            vra_results: RefCell::new(Arc::default()),
            function_summaries: RefCell::default(),
            global_writers: RefCell::new(Arc::new(HashMap::new())),
            risky_vars_cache: RefCell::new(HashMap::new()),
            callers: RefCell::default(),
            param_names_cache: RefCell::new(HashMap::new()),
            function_text_cache: RefCell::new(HashMap::new()),
            pointer_facts: RefCell::new(PointerFacts::default()),
            project_arrays: RefCell::new(Arc::new(HashSet::new())),
            function_return_types: RefCell::new(HashMap::new()),
            memo: ScopeMemo::default(),
            enclosing_declarations: RefCell::new(None),
            data_model: Cell::new(IntFacts::default()),
            project_library_macros: RefCell::default(),
            library_absolute_value: RefCell::default(),
            reported_shifts: RefCell::default(),
            size_shift_reports: RefCell::default(),
            file_path: RefCell::default(),
            settings: RefCell::default(),
            noreturn_functions: RefCell::default(),
            file_noreturn_names: RefCell::default(),
        }
    }

    /// Get VRA-derived variable ranges at a specific expression node,
    /// replaying the containing block up to the expression.
    fn vra_var_ranges_at(&self, expr_node: &Node, source: &str) -> Option<VarRangeMap> {
        vra_access::var_ranges_replay_at(
            &self.function_cfgs.borrow(),
            &self.vra_results.borrow(),
            expr_node,
            source,
            &self.current_macros.borrow(),
        )
    }

    /// Variable ranges to evaluate an expression at `node` with: VRA's
    /// replayed ranges, backed by each narrow-typed variable's promoted-type
    /// range wherever VRA has nothing more precise.
    ///
    /// The backing is what lets the range engine reach a verdict on `char c,
    /// char d` parameters at all. Without it `c + d` is simply unresolvable,
    /// so [`const_eval::expression_fits_in_signed_vra`] cannot prove the
    /// thing promotion guarantees, and the expression falls through to the
    /// provenance gate -- which fires on an unresolved operand by design
    /// .
    ///
    /// `type_map` is already function-scoped by `check_node`, so a name that
    /// is `char` in one function and `int` in another does not leak a bogus
    /// range across the boundary. VRA wins wherever it has an entry: its
    /// range is flow-sensitive and never wider than the declared type's.
    fn value_ranges_at(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
    ) -> Option<VarRangeMap> {
        let vra = self.vra_var_ranges_at(node, source);
        let mut ranges: VarRangeMap = type_map
            .iter()
            .filter_map(|(name, declared)| {
                const_eval::promoted_range_for_type(declared, self.data_model.get())
                    .map(|r| (name.clone(), r))
            })
            .collect();
        if ranges.is_empty() {
            return vra;
        }
        if let Some(vra) = vra {
            ranges.extend(vra);
        }
        Some(ranges)
    }
}

/// Answers about the candidates of one scope, a function or file scope, that
/// each ask about a whole sub-expression: [`Int32C::infer_type`], and
/// whether an expression is floating, pointer arithmetic or a constant. Every operator of
/// a long `1 + 1 + ...` chain asks them of its operands, and each answer walks
/// the operand's whole subtree, so without them the rule cost the square (for
/// the types, the cube) of the chain's length. Node ids are unique only within
/// one parse tree and the answers depend on the scope's type map, so the memo
/// answers only while the candidate loop is in a scope and empties when it
/// moves to another.
#[derive(Default)]
struct ScopeMemo {
    /// The function (`Some(None)` for file scope) the memo is for; `None`
    /// outside the candidate loop, where nothing is memoized.
    scope: Cell<Option<Option<usize>>>,
    types: RefCell<HashMap<usize, String>>,
    float: float_typing::FloatMemo,
    pointer: pointer_typing::PointerMemo,
    constant: const_eval::ConstMemo,
}

impl ScopeMemo {
    fn enter(&self, function: Option<usize>) {
        if self.scope.get() != Some(function) {
            self.forget();
            self.scope.set(Some(function));
        }
    }

    fn leave(&self) {
        self.forget();
        self.scope.set(None);
    }

    fn forget(&self) {
        self.types.borrow_mut().clear();
        self.float.clear();
        self.pointer.clear();
        self.constant.clear();
    }

    fn active(&self) -> bool {
        self.scope.get().is_some()
    }

    /// The function (`None` for file scope) the candidate loop is in, or
    /// `None` outside it.
    fn function(&self) -> Option<Option<usize>> {
        self.scope.get()
    }

    fn get_type(&self, node: &Node) -> Option<String> {
        if !self.active() {
            return None;
        }
        self.types.borrow().get(&node.id()).cloned()
    }

    fn put_type(&self, node: &Node, t: &str) {
        if self.active() {
            self.types.borrow_mut().insert(node.id(), t.to_string());
        }
    }

    fn float(&self) -> Option<&float_typing::FloatMemo> {
        self.active().then_some(&self.float)
    }

    fn pointer(&self) -> Option<&pointer_typing::PointerMemo> {
        self.active().then_some(&self.pointer)
    }

    fn constant(&self) -> Option<&const_eval::ConstMemo> {
        self.active().then_some(&self.constant)
    }
}

/// The `declaration` nodes around each identifier of one file, read in one
/// walk of its tree: [`Int32C::find_variable_declaration`]'s fallback asks
/// each identifier for them, nearest first.
struct EnclosingDeclarations {
    /// Node id -> the nearest `declaration` that strictly encloses it, for
    /// every node inside one.
    around: HashMap<usize, usize>,
    /// Declaration node id -> its sanitized text.
    text: HashMap<usize, String>,
}

impl EnclosingDeclarations {
    fn collect(root: &Node, source: &str) -> Self {
        let mut found = Self {
            around: HashMap::new(),
            text: HashMap::new(),
        };
        let mut cursor = root.walk();
        // The nearest declaration enclosing the cursor's node, one entry per
        // level of the walk.
        let mut nearest: Vec<Option<usize>> = vec![None];
        loop {
            crate::analyze::containment::checkpoint();
            let node = cursor.node();
            let outer = *nearest.last().unwrap_or(&None);
            let is_declaration = node.kind() == "declaration";
            if let Some(outer) = outer {
                found.around.insert(node.id(), outer);
            }
            if is_declaration {
                found
                    .text
                    .insert(node.id(), get_sanitized_node_text(&node, source));
            }
            if cursor.goto_first_child() {
                nearest.push(if is_declaration {
                    Some(node.id())
                } else {
                    outer
                });
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return found;
                }
                nearest.pop();
            }
        }
    }

    /// The nearest declaration strictly enclosing the node `id`.
    fn around(&self, id: usize) -> Option<usize> {
        self.around.get(&id).copied()
    }
}

/// What [`Int32C::check_node`] needs of a candidate's ancestors, carried down
/// the walk by [`ast_utils::descendants_of_kinds_with`].
#[derive(Clone, Copy, Default)]
struct AncestorFacts<'a> {
    /// The innermost `function_definition` enclosing the node.
    function: Option<Node<'a>>,
    /// Inside a compile-time context, where nothing overflows at run time:
    /// `sizeof`, `_Static_assert`, an enumerator's value or an array size
    /// (`int arr[N + 1]`), below the innermost function definition.
    compile_time: bool,
    /// The innermost `for`/`while`/`do` enclosing the node within its
    /// function, whose conditions bound the loop variables.
    innermost_loop: Option<Node<'a>>,
    /// The node's nearest [`NEAR_ANCESTORS`] ancestors, its parent first,
    /// for the guards [`Int32C::is_inside_bounds_checked_block`] looks for.
    near: [Option<Node<'a>>; NEAR_ANCESTORS],
}

/// How far up [`Int32C::is_inside_bounds_checked_block`] looks for a guard.
const NEAR_ANCESTORS: usize = 15;

impl<'a> AncestorFacts<'a> {
    /// The facts for a child of `parent`, given `parent`'s own.
    fn step(&self, parent: Node<'a>) -> Self {
        let mut near = [None; NEAR_ANCESTORS];
        near[0] = Some(parent);
        near[1..].copy_from_slice(&self.near[..NEAR_ANCESTORS - 1]);
        match parent.kind() {
            "function_definition" => AncestorFacts {
                function: Some(parent),
                compile_time: false,
                innermost_loop: None,
                near,
            },
            "for_statement" | "while_statement" | "do_statement" => AncestorFacts {
                innermost_loop: Some(parent),
                near,
                ..*self
            },
            "sizeof_expression"
            | "static_assert_declaration"
            | "enumerator"
            | "array_declarator" => AncestorFacts {
                compile_time: true,
                near,
                ..*self
            },
            _ => AncestorFacts { near, ..*self },
        }
    }

    /// The node's ancestors, nearest first: the ones carried down, then on
    /// by `Node::parent()`.
    fn ancestors(&self) -> impl Iterator<Item = Node<'a>> + '_ {
        // Lazily: `parent()` costs the node's depth.
        let beyond = std::iter::successors(self.near[NEAR_ANCESTORS - 1], |n| n.parent()).skip(1);
        self.near.iter().map_while(|p| *p).chain(beyond)
    }
}

impl CertRule for Int32C {
    fn reads_header_facts(&self) -> bool {
        true
    }

    fn set_analysis_settings(&self, settings: &std::sync::Arc<crate::settings::AnalysisSettings>) {
        self.data_model.set(settings.facts);
        *self.settings.borrow_mut() = Arc::clone(settings);
    }

    fn rule_id(&self) -> &'static str {
        "INT32-C"
    }

    fn description(&self) -> &'static str {
        "Ensure that operations on signed integers do not result in overflow"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn cert_id(&self) -> &'static str {
        "INT32-C"
    }

    fn set_project_context(&self, context: &ProjectContext) {
        *self.project_arrays.borrow_mut() = Arc::new(context.project_array_objects());
        *self.project_macros.borrow_mut() = context.macro_constants.clone();
        *self.struct_field_types.borrow_mut() = context.struct_field_types.clone();
        *self.typedef_types.borrow_mut() = context.typedef_types.clone();
        *self.function_macros.borrow_mut() = context.function_macros.clone();
        *self.function_summaries.borrow_mut() = context.function_summaries.clone();
        *self.global_writers.borrow_mut() = context.global_writers.clone();

        *self.callers.borrow_mut() = context.callers.clone();
        *self.project_library_macros.borrow_mut() =
            absolute_value::ProjectLibraryMacros::of(context);
        *self.noreturn_functions.borrow_mut() = context.noreturn_functions.clone();
        *self.project_tables.borrow_mut() =
            constant_expression::ProjectTables::from_context(context);
    }

    fn set_file_path(&self, path: &std::path::Path) {
        *self.file_path.borrow_mut() = Some(path.to_path_buf());
    }

    fn set_visible_types(&self, types: &crate::analyze::context::VisibleTypes) {
        *self.struct_field_types.borrow_mut() = types.struct_field_types.clone();
        *self.visible.borrow_mut() = types.clone();
        *self.typedef_types.borrow_mut() = types.typedef_types.clone();
    }

    fn set_function_cfgs(&self, cfgs: &Arc<HashMap<usize, FunctionCfg>>) {
        *self.function_cfgs.borrow_mut() = Arc::clone(cfgs);
    }

    fn set_vra_results(&self, results: &Arc<HashMap<usize, RangeAnalysisResult>>) {
        *self.vra_results.borrow_mut() = Arc::clone(results);
    }

    fn needs_vra(&self) -> bool {
        true
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();
        let type_map = self.collect_variable_types(node, source);

        // Merge project-level macros with per-file macros (per-file wins)
        *self.current_macros.borrow_mut() = const_eval::merged_macro_constants(
            &self.project_macros.borrow(),
            node,
            source,
            self.data_model.get(),
        );

        // Risky-var memo is keyed on tree-sitter node ids, which are only unique
        // within a single parse tree — reset it for each file.
        self.risky_vars_cache.borrow_mut().clear();
        self.param_names_cache.borrow_mut().clear();
        self.function_text_cache.borrow_mut().clear();
        *self.enclosing_declarations.borrow_mut() = None;
        *self.file_noreturn_names.borrow_mut() = None;

        *self.pointer_facts.borrow_mut() = PointerFacts::collect(node, source).with_project(
            self.project_arrays.borrow().clone(),
            self.visible.borrow().struct_field_shapes.clone(),
        );
        *self.function_return_types.borrow_mut() =
            overflow_helpers::collect_function_return_types(node, source);
        *self.library_absolute_value.borrow_mut() = absolute_value::LibraryNames::of(
            node,
            source,
            &["abs", "labs", "llabs"],
            |name| {
                self.function_summaries
                    .borrow()
                    .get(name)
                    .is_some_and(|summary| !summary.has_internal_linkage)
            },
            &self.project_library_macros.borrow(),
            self.file_path.borrow().as_deref(),
        );

        let visible = self.visible.borrow();
        let env = TypeEnv::visible(&visible, self.data_model.get()).in_tree(*node);
        self.check_node(node, source, &mut violations, &type_map, &env);

        // `report_inner_signed_size_arithmetic` names an operation nested in
        // a size argument; the operator walker may have reported that same
        // operation on its own. One overflow, one finding: the sink report
        // yields to the operator one on its line.
        let operator_reports: HashSet<(usize, String)> = violations
            .iter()
            .filter(|v| !v.message.contains(" before its conversion to size_t: '"))
            .filter_map(|v| quoted_expression(&v.message).map(|e| (v.line, e)))
            .collect();
        violations.retain(|v| {
            !v.message.contains(" before its conversion to size_t: '")
                || quoted_expression(&v.message)
                    .is_none_or(|e| !operator_reports.contains(&(v.line, e)))
        });
        violations
    }
}

/// The last single-quoted span of a finding message: the expression every
/// arithmetic report in this rule ends with.
fn quoted_expression(message: &str) -> Option<String> {
    let end = message.rfind('\'')?;
    let start = message[..end].rfind('\'')?;
    Some(message[start + 1..end].to_string())
}

impl Int32C {
    fn check_node(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &HashMap<String, String>,
        env: &TypeEnv,
    ) {
        self.reported_shifts.borrow_mut().clear();
        self.size_shift_reports.borrow_mut().clear();
        // Each candidate's enclosing function and whether it sits in a
        // compile-time context are carried down the walk, not climbed to
        // per candidate.
        let candidates = ast_utils::descendants_of_kinds_with(
            *node,
            &[
                "binary_expression",
                "assignment_expression",
                "unary_expression",
                "update_expression",
                "call_expression",
            ],
            AncestorFacts::default(),
            |facts, parent| facts.step(parent),
        );

        // Scope type_map per function to avoid cross-function name collisions
        // (e.g., float X_pred in one function vs int32_t X_pred in another).
        // Memoized per enclosing function_definition node id so it's only
        // computed once even though many candidates share the same function.
        let mut fn_type_maps: HashMap<usize, HashMap<String, String>> = HashMap::new();

        for (candidate, facts) in candidates {
            crate::analyze::containment::checkpoint();
            // Skip nodes inside compile-time contexts (cannot overflow at runtime)
            if facts.compile_time {
                continue;
            }

            let scoped_type_map: &HashMap<String, String> = match facts.function {
                Some(func_node) => fn_type_maps
                    .entry(func_node.id())
                    .or_insert_with(|| self.collect_variable_types(&func_node, source)),
                None => type_map,
            };
            // Every type asked for below is asked under `scoped_type_map`,
            // which only the enclosing function decides.
            self.memo.enter(facts.function.map(|f| f.id()));
            if let Some(function) = facts.function {
                self.function_text(&function, source);
            }
            let scoped_type_map = &FileTypes {
                map: scoped_type_map,
                env,
            };

            match candidate.kind() {
                "binary_expression" => {
                    self.check_binary_operation(
                        &candidate,
                        source,
                        violations,
                        scoped_type_map,
                        env,
                        &facts,
                    );
                }
                "assignment_expression" => {
                    self.check_assignment_operation(
                        &candidate,
                        source,
                        violations,
                        scoped_type_map,
                        env,
                        &facts,
                    );
                }
                "unary_expression" => {
                    self.check_unary_operation(
                        &candidate,
                        source,
                        violations,
                        scoped_type_map,
                        env,
                        &facts,
                    );
                }
                "update_expression" => {
                    self.check_increment_decrement(
                        &candidate,
                        source,
                        violations,
                        scoped_type_map,
                        &facts,
                    );
                }
                "call_expression" => {
                    self.check_function_call(&candidate, source, violations, scoped_type_map, env);
                }
                _ => {}
            }
        }
        self.memo.leave();
        // An allocation size that is one signed left shift is that shift's
        // finding, which the general check made: report the operation once.
        let reported = self.reported_shifts.borrow();
        let repeated: HashSet<usize> = self
            .size_shift_reports
            .borrow()
            .iter()
            .filter(|(_, shift)| reported.contains(shift))
            .map(|(index, _)| *index)
            .collect();
        if !repeated.is_empty() {
            let mut index = 0;
            violations.retain(|_| {
                index += 1;
                !repeated.contains(&(index - 1))
            });
        }
    }

    /// For compound assignments (`x op= y`), check if `x op y` provably fits
    /// in a signed integer of `bits` width using constant evaluation.
    /// Note: only resolves the RHS — the LHS is the mutation target and its
    /// initial assignment doesn't reflect its current value (especially in loops).
    fn compound_expr_fits_signed(&self, node: &Node, source: &str, op: &str, bits: u32) -> bool {
        let macros = self.current_macros.borrow();
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let loop_ranges = const_eval::extract_loop_var_ranges(node, source, &macros);
            let mut var_ranges = loop_ranges.clone();
            // Only resolve RHS identifiers — LHS is the mutation target
            const_eval::resolve_identifiers_in_expr_memo(
                &right,
                source,
                &macros,
                &loop_ranges,
                &mut var_ranges,
                self.memo.constant(),
            );
            // LHS: only use loop ranges and macros (not local assignments)
            let lr = const_eval::try_evaluate_range(&left, source, &macros, &loop_ranges);
            let rr = const_eval::try_evaluate_range(&right, source, &macros, &var_ranges);
            if let (Some(lr), Some(rr)) = (lr, rr) {
                let result = match op {
                    "+" => lr.add(&rr),
                    "-" => lr.sub(&rr),
                    "*" => lr.mul(&rr),
                    "<<" => lr.shl(&rr),
                    _ => None,
                };
                if let Some(range) = result {
                    return range.fits_in_signed(bits);
                }
            }
        }
        false
    }

    fn check_binary_operation(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        env: &TypeEnv,
        site: &AncestorFacts,
    ) {
        // INT32-C concerns signed INTEGER overflow (UB). C's usual arithmetic
        // conversions promote the whole expression to float/double the moment
        // either operand is float-typed, at which point overflow saturates to
        // inf rather than wrapping/UB — so skip float-typed operations
        // entirely, matching INT33-C's division_is_floating gate.
        if self.operands_are_floating(node, source, env) {
            return;
        }

        // `ptr + int` / `ptr - int` is pointer arithmetic and `ptr - ptr` a
        // ptrdiff_t computation; neither is the signed integer overflow this
        // rule detects. Forming an out-of-bounds pointer is ARR30-C's
        // concern.
        if self.is_pointer_arithmetic(node, source, type_map, env.root(), env.declarations()) {
            return;
        }

        if let Some(operator) = self.get_operator(node, source) {
            match operator.as_str() {
                "+" => self.check_addition(node, source, violations, type_map, site),
                "-" => self.check_subtraction(node, source, violations, type_map, site),
                "*" => self.check_multiplication(node, source, violations, type_map, site),
                "/" => self.check_division(node, source, violations, type_map, site),
                "%" => self.check_modulo(node, source, violations, type_map, site),
                "<<" => self.check_left_shift(node, source, violations, type_map, site),
                _ => {}
            }
        }
    }

    fn check_assignment_operation(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        env: &TypeEnv,
        site: &AncestorFacts,
    ) {
        // See check_binary_operation: skip compound assignments whose operand
        // types make this floating-point arithmetic, not integer overflow.
        if self.operands_are_floating(node, source, env) {
            return;
        }

        // See check_binary_operation: `buf += n` advances a pointer.
        if self.is_pointer_arithmetic(node, source, type_map, env.root(), env.declarations()) {
            return;
        }

        if let Some(operator) = self.get_assignment_operator(node, source) {
            match operator.as_str() {
                "+=" => self.check_compound_addition(node, source, violations, type_map, site),
                "-=" => self.check_compound_subtraction(node, source, violations, type_map, site),
                "*=" => {
                    self.check_compound_multiplication(node, source, violations, type_map, site)
                }
                "/=" => self.check_compound_division(node, source, violations),
                "%=" => self.check_compound_modulo(node, source, violations),
                "<<=" => self.check_compound_left_shift(node, source, violations, type_map, site),
                _ => {}
            }
        }
    }

    fn check_unary_operation(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        env: &TypeEnv,
        site: &AncestorFacts,
    ) {
        if let Some(operator) = self.get_unary_operator(node, source) {
            if operator == "-" {
                // See check_binary_operation: `-x` on a float-typed operand
                // isn't the -INT_MIN overflow INT32-C covers.
                if let Some(argument) = node.child_by_field_name("argument") {
                    if float_typing::expr_is_float_with(&argument, source, env, self.memo.float()) {
                        return;
                    }
                }
                self.check_negation(node, source, violations, type_map, site);
            }
        }
    }

    /// Best-effort: is this expression pointer arithmetic rather than integer
    /// arithmetic? Delegates to the shared [`pointer_typing`] engine, supplying
    /// INT32-C's struct field map and this file's pointer facts.
    fn is_pointer_arithmetic<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        type_map: &FileTypes,
        root: Option<&Node<'a>>,
        scopes: Option<&ScopeDeclarations>,
    ) -> bool {
        let sft = self.struct_field_types.borrow();
        let facts = self.pointer_facts.borrow();
        match self.memo.pointer() {
            Some(memo) => pointer_typing::is_pointer_arithmetic_with(
                root, scopes, node, source, type_map, &sft, &facts, memo,
            ),
            None => pointer_typing::is_pointer_arithmetic_in(
                root, scopes, node, source, type_map, &sft, &facts,
            ),
        }
    }

    /// Whether the signed addition `node` provably stays in the range of the
    /// type it is done in, from its operands' bounds
    /// ([`const_eval::operation_stays_in_its_type`]).
    ///
    /// Only an addition of at most [`BOUNDED_ADDITION_NODES`] named nodes is
    /// bounded. Bounding types every operand again at every level beneath
    /// it, and every `+` of a chain is checked, so a long sum would cost
    /// the cube of its length; a larger addition is reported as it was
    /// before this check existed.
    fn addition_stays_in_its_type(&self, node: &Node, source: &str, type_map: &FileTypes) -> bool {
        if !holds_at_most(node, BOUNDED_ADDITION_NODES) {
            return false;
        }
        let macros = self.current_macros.borrow();
        let vra_ranges = self.vra_var_ranges_at(node, source);
        const_eval::operation_stays_in_its_type(
            node,
            source,
            &macros,
            vra_ranges.as_ref(),
            type_map.env,
            self.data_model.get(),
            const_eval::OperationsChecked::Signed,
        ) == Some(true)
    }

    /// True if `node`'s left or right operand is float-typed, making this a
    /// floating-point operation rather than the integer arithmetic INT32-C
    /// covers. Shared by [`check_binary_operation`] and
    /// [`check_assignment_operation`], both of which have `left`/`right`
    /// fields.
    fn operands_are_floating(&self, node: &Node, source: &str, env: &TypeEnv) -> bool {
        ["left", "right"].iter().any(|f| {
            node.child_by_field_name(f).is_some_and(|n| {
                float_typing::expr_is_float_with(&n, source, env, self.memo.float())
            })
        })
    }

    fn check_addition(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let left_type = self.infer_type(&left, source, type_map);
            let right_type = self.infer_type(&right, source, type_map);

            // Skip if any operand is a non-integer type (char, float, pointer, etc.)
            if left_type == "not_applicable" || right_type == "not_applicable" {
                return;
            }

            // Skip if either operand is unsigned — unsigned wrap is INT30-C, not INT32-C
            if left_type == "unsigned" || right_type == "unsigned" {
                return;
            }

            if self.is_signed_type(&left_type) || self.is_signed_type(&right_type) {
                // Opt-in provenance gate: only flag when an operand derives
                // from untrusted/unbounded input. Bounded local state (counters,
                // indices, struct-field counts) cannot reach the type limit here.
                if !self.has_risky_operand_provenance(node, source, type_map, site) {
                    return;
                }

                // Skip if using wider type (cast to long long before addition)
                let left_text = get_node_text(&left, source);
                let right_text = get_node_text(&right, source);
                if self.has_wider_cast(left_text, right_text) {
                    return;
                }

                // Skip if inside a block guarded by a type-limit bounds check
                if self.is_inside_bounds_checked_block(node, source, site) {
                    return;
                }

                // Skip if constant evaluation proves the result fits where it
                // lands. An unresolved destination proves nothing, so it does
                // not skip.
                if self.result_fits_destination(node, source, type_map, site) {
                    return;
                }

                // Skip an addition its operands' bounds keep inside the type
                // it is done in, as the size path does: `(n >> 24) + 1` on an
                // `int n` of a known width cannot reach `INT_MAX`. Not for a
                // result stored back into a narrower type, which is the
                // truncating-store channel and is checked against the
                // destination above.
                if !self.result_is_narrow_store(node, source, type_map, site)
                    && self.addition_stays_in_its_type(node, source, type_map)
                {
                    return;
                }

                // Skip opaque_value + small_literal (e.g. strlen() + 1)
                // but NOT for known full-range functions (atoi, rand, etc.)
                if Self::is_small_increment_of_opaque(
                    node,
                    source,
                    &self.function_summaries.borrow(),
                ) {
                    return;
                }

                if !self.has_overflow_check_addition(node, source) {
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    let (limit_max, limit_min) =
                        Self::limit_names(self.signed_arith_width_bits(node, source, type_map));
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Signed integer addition '{}' may overflow without proper checking",
                            expr_text
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some(format!(
                            "Add overflow check: if ((b > 0 && a > {max} - b) || (b < 0 && a < {min} - b)) {{ /* handle error */ }}",
                            max = limit_max,
                            min = limit_min
                        )),
                    ..Default::default()
                    });
                }
            }
        }
    }

    fn check_subtraction(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let left_type = self.infer_type(&left, source, type_map);
            let right_type = self.infer_type(&right, source, type_map);

            // Skip if any operand is a non-integer type (char, float, pointer, etc.)
            if left_type == "not_applicable" || right_type == "not_applicable" {
                return;
            }

            // Skip if either operand is unsigned — unsigned wrap is INT30-C, not INT32-C
            if left_type == "unsigned" || right_type == "unsigned" {
                return;
            }

            if self.is_signed_type(&left_type) || self.is_signed_type(&right_type) {
                // Skip if both operands are constants (compiler handles these)
                let left_text = get_node_text(&left, source);
                let right_text = get_node_text(&right, source);
                if self.is_constant_expression(left_text) && self.is_constant_expression(right_text)
                {
                    return; // Safe - constant expression
                }

                // Opt-in provenance gate (see check_addition).
                if !self.has_risky_operand_provenance(node, source, type_map, site) {
                    return;
                }

                // Skip if using wider type (cast to long long before subtraction)
                if self.has_wider_cast(left_text, right_text) {
                    return;
                }

                // Skip if inside a block guarded by a type-limit bounds check
                if self.is_inside_bounds_checked_block(node, source, site) {
                    return;
                }

                // Skip if constant evaluation proves the result fits where it
                // lands. An unresolved destination proves nothing, so it does
                // not skip.
                if self.result_fits_destination(node, source, type_map, site) {
                    return;
                }

                if !self.has_overflow_check_subtraction(node, source) {
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    let (limit_max, limit_min) =
                        Self::limit_names(self.signed_arith_width_bits(node, source, type_map));
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Signed integer subtraction '{}' may overflow without proper checking",
                            expr_text
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some(format!(
                            "Add overflow check: if ((b < 0 && a > {max} + b) || (b > 0 && a < {min} + b)) {{ /* handle error */ }}",
                            max = limit_max,
                            min = limit_min
                        )),
                    ..Default::default()
                    });
                }
            }
        }
    }

    fn check_multiplication(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let left_type = self.infer_type(&left, source, type_map);
            let right_type = self.infer_type(&right, source, type_map);

            // Skip if any operand is a non-integer type (char, float, pointer, etc.)
            if left_type == "not_applicable" || right_type == "not_applicable" {
                return;
            }

            // Skip if either operand is unsigned — unsigned wrap is INT30-C, not INT32-C
            if left_type == "unsigned" || right_type == "unsigned" {
                return;
            }

            if self.is_signed_type(&left_type) || self.is_signed_type(&right_type) {
                // Opt-in provenance gate (see check_addition).
                if !self.has_risky_operand_provenance(node, source, type_map, site) {
                    return;
                }

                // Skip if using wider type (cast to long long before multiplication)
                let left_text = get_node_text(&left, source);
                let right_text = get_node_text(&right, source);
                if self.has_wider_cast(left_text, right_text) {
                    return; // Safe - using wider type
                }

                // Skip if operands are bounded for-loop variables
                if self.is_in_bounded_for_loop(node, source) {
                    return;
                }

                // Skip if inside a block guarded by a type-limit bounds check
                if self.is_inside_bounds_checked_block(node, source, site) {
                    return;
                }

                // Skip if constant evaluation proves the result fits where it
                // lands. An unresolved destination proves nothing, so it does
                // not skip.
                if self.result_fits_destination(node, source, type_map, site) {
                    return;
                }

                if !self.has_overflow_check_multiplication(node, source) {
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Signed integer multiplication '{}' may overflow without proper checking",
                            expr_text
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some("Add overflow check using complex multiplication overflow detection".to_string()),
                    ..Default::default()
                    });
                }
            }
        }
    }

    fn check_division(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let left_text = get_node_text(&left, source);
            let right_text = get_node_text(&right, source);
            let left_type = self.infer_type(&left, source, type_map);
            let right_type = self.infer_type(&right, source, type_map);

            // Skip if any operand is a non-integer type (char, float, pointer, etc.)
            if left_type == "not_applicable" || right_type == "not_applicable" {
                return;
            }

            // Skip if either operand is unsigned — unsigned wrap is INT30-C, not INT32-C
            if left_type == "unsigned" || right_type == "unsigned" {
                return;
            }

            // Check for signed integer division
            // INT_MIN / -1 causes overflow because -INT_MIN cannot be represented
            if self.is_signed_type(&left_type) || self.is_signed_type(&right_type) {
                // Check if there's explicit INT_MIN/-1 pattern OR generic signed division without checks
                let has_explicit_risk = right_text.trim() == "-1"
                    || right_text.contains("-1")
                    || left_text.contains("INT_MIN")
                    || left_text.contains("LONG_MIN")
                    || self.could_be_int_min(&left, source);

                // Also flag generic signed division of variables (could be INT_MIN / -1 at runtime)
                // but skip if the right operand (divisor) is unsigned — can't be -1.
                // Opt-in provenance gate: a bounded local divisor cannot be -1
                // and a bounded dividend cannot be INT_MIN, so require risky
                // provenance for the generic (non-literal) case.
                let is_variable_division = left.kind() == "identifier"
                    && right.kind() == "identifier"
                    && !self.is_unsigned_type(&right_type)
                    && self.has_risky_operand_provenance(node, source, type_map, site);

                if (has_explicit_risk || is_variable_division)
                    && !self.has_division_overflow_check(node, source)
                    && !self.division_cannot_overflow(node, &left, &right, source, type_map)
                {
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Signed integer division '{}' may overflow (INT_MIN / -1)",
                            expr_text
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some("Add check: if (dividend == INT_MIN && divisor == -1) { /* handle error */ }".to_string()),
                    ..Default::default()
                    });
                }
            }
        }
    }

    fn check_modulo(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let left_text = get_node_text(&left, source);
            let right_text = get_node_text(&right, source);
            let left_type = self.infer_type(&left, source, type_map);
            let right_type = self.infer_type(&right, source, type_map);

            // Skip if any operand is a non-integer type (char, float, pointer, etc.)
            if left_type == "not_applicable" || right_type == "not_applicable" {
                return;
            }

            // Skip if either operand is unsigned — unsigned wrap is INT30-C, not INT32-C
            if left_type == "unsigned" || right_type == "unsigned" {
                return;
            }

            // Check for signed integer modulo
            // INT_MIN % -1 causes overflow
            if self.is_signed_type(&left_type) || self.is_signed_type(&right_type) {
                let has_explicit_risk = (left_text.contains("INT_MIN")
                    || left_text.contains("LONG_MIN")
                    || self.could_be_int_min(&left, source))
                    && (right_text == "-1" || right_text.contains("-1"));

                // Also flag generic signed modulo of variables (could be INT_MIN % -1 at runtime)
                // but skip if the right operand (divisor) is unsigned — can't be -1.
                // Opt-in provenance gate (see check_division).
                let is_variable_modulo = left.kind() == "identifier"
                    && right.kind() == "identifier"
                    && !self.is_unsigned_type(&right_type)
                    && self.has_risky_operand_provenance(node, source, type_map, site);

                if (has_explicit_risk || is_variable_modulo)
                    && !self.has_modulo_overflow_check(node, source)
                {
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Signed integer modulo '{}' may overflow (INT_MIN % -1)",
                            expr_text
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some("Add check: if (dividend == INT_MIN && divisor == -1) { /* handle error */ }".to_string()),
                    ..Default::default()
                    });
                }
            }
        }
    }

    fn check_negation(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let Some(argument) = node.child_by_field_name("argument") {
            let _arg_text = get_node_text(&argument, source);
            let arg_type = self.infer_type(&argument, source, type_map);

            // Skip if operand is a non-integer type (char, float, pointer, etc.)
            if arg_type == "not_applicable" {
                return;
            }

            // Check for negation of signed integers, especially -INT_MIN which causes overflow.
            // Opt-in provenance gate: only INT_MIN negates to overflow, which a
            // bounded local operand cannot reach.
            if self.is_signed_type(&arg_type)
                && self.has_risky_operand_provenance(node, source, type_map, site)
                && !self.has_negation_overflow_check(node, source)
            {
                let start_point = node.start_position();
                let expr_text = get_node_text(node, source);

                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Signed integer negation '{}' may overflow (-INT_MIN)",
                        expr_text
                    ),
                    file_path: String::new(),
                    line: start_point.row + 1,
                    column: start_point.column + 1,
                    suggestion: Some(
                        "Add check: if (value == INT_MIN) { /* handle error */ }".to_string(),
                    ),
                    ..Default::default()
                });
            }
        }
    }

    fn check_left_shift(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let (Some(left), Some(_right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let left_type = self.infer_type(&left, source, type_map);

            // Skip if operand is a non-integer type (char, float, pointer, etc.)
            if left_type == "not_applicable" {
                return;
            }

            if self.is_signed_type(&left_type) {
                // Skip if inside a block guarded by a type-limit bounds check
                if self.is_inside_bounds_checked_block(node, source, site) {
                    return;
                }

                // Skip if constant evaluation proves the result fits where it
                // lands. An unresolved destination proves nothing, so it does
                // not skip.
                if self.result_fits_destination(node, source, type_map, site) {
                    return;
                }

                // Opt-in provenance gate (see check_addition).
                if !self.has_risky_operand_provenance(node, source, type_map, site) {
                    return;
                }

                if !self.has_shift_overflow_check(node, source) {
                    self.reported_shifts.borrow_mut().insert(node.id());
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Signed integer left shift '{}' may overflow or exhibit undefined behavior",
                            expr_text
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some("Validate shift amount and check for overflow before shifting".to_string()),
                    ..Default::default()
                    });
                }
            }
        }
    }

    /// True when the right operand of a compound assignment makes the whole
    /// operation unsigned, so it belongs to INT30-C rather than here.
    ///
    /// `+=`, `-=` and `*=` apply the usual arithmetic conversions, and this
    /// rule models arithmetic at [`Self::promoted_bits`], where an unsigned
    /// operand converts the operation. These checks typed their LEFT operand
    /// only, so sqlite's `i64 iRowid += u64 iDelta` -- a varint delta read
    /// off an index page, which wraps as unsigned -- was reported as signed
    /// overflow. The binary path already makes that dispatch
    /// (`check_addition` skips whenever EITHER operand is unsigned); the
    /// compound path never asked, and nothing noticed while an `i64` operand
    /// classified `not_applicable` and left the rule before this point.
    ///
    /// Deliberately not applied to `<<=`: a shift's result type is its
    /// promoted LEFT operand's type and the right operand takes no part in
    /// the usual arithmetic conversions, so an unsigned shift count leaves a
    /// signed shift signed.
    fn compound_rhs_is_unsigned(&self, node: &Node, source: &str, type_map: &FileTypes) -> bool {
        match node.child_by_field_name("right") {
            Some(right) => self.infer_type(&right, source, type_map) == "unsigned",
            None => false,
        }
    }

    fn check_compound_addition(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let Some(left) = node.child_by_field_name("left") {
            let left_type = self.infer_type(&left, source, type_map);

            // Skip if operand is a non-integer type (char, float, pointer, etc.)
            if left_type == "not_applicable" {
                return;
            }

            // Skip if the right operand makes the arithmetic unsigned --
            // unsigned wrap is INT30-C's, not this rule's.
            if self.compound_rhs_is_unsigned(node, source, type_map) {
                return;
            }

            if self.is_signed_type(&left_type) {
                // Skip if inside a block guarded by a type-limit bounds check
                if self.is_inside_bounds_checked_block(node, source, site) {
                    return;
                }

                // Skip if constant evaluation proves the result fits back in the
                // assignment target, which is where the promoted result lands
                let vra_bits = self.check_width_bits(
                    self.stored_type_bits(&left_type),
                    node,
                    source,
                    type_map,
                );
                if self.compound_expr_fits_signed(node, source, "+", vra_bits) {
                    return;
                }

                // Opt-in provenance gate (see check_addition).
                if !self.has_risky_operand_provenance(node, source, type_map, site) {
                    return;
                }

                if !self.has_overflow_check_compound(node, source) {
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Signed integer compound addition '{}' may overflow without checking",
                            expr_text
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some(
                            "Add overflow check before compound assignment".to_string(),
                        ),
                        ..Default::default()
                    });
                }
            }
        }
    }

    fn check_compound_subtraction(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let Some(left) = node.child_by_field_name("left") {
            let left_type = self.infer_type(&left, source, type_map);

            // Skip if operand is a non-integer type (char, float, pointer, etc.)
            if left_type == "not_applicable" {
                return;
            }

            // Skip if the right operand makes the arithmetic unsigned --
            // unsigned wrap is INT30-C's, not this rule's.
            if self.compound_rhs_is_unsigned(node, source, type_map) {
                return;
            }

            if self.is_signed_type(&left_type) {
                // Skip if inside a block guarded by a type-limit bounds check
                if self.is_inside_bounds_checked_block(node, source, site) {
                    return;
                }

                // Skip if constant evaluation proves the result fits back in the
                // assignment target, which is where the promoted result lands
                let vra_bits = self.check_width_bits(
                    self.stored_type_bits(&left_type),
                    node,
                    source,
                    type_map,
                );
                if self.compound_expr_fits_signed(node, source, "-", vra_bits) {
                    return;
                }

                // Opt-in provenance gate (see check_addition).
                if !self.has_risky_operand_provenance(node, source, type_map, site) {
                    return;
                }

                if !self.has_overflow_check_compound(node, source) {
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Signed integer compound subtraction '{}' may overflow without checking",
                            expr_text
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some("Add overflow check before compound assignment".to_string()),
                    ..Default::default()
                    });
                }
            }
        }
    }

    fn check_compound_multiplication(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let Some(left) = node.child_by_field_name("left") {
            let left_type = self.infer_type(&left, source, type_map);

            // Skip if operand is a non-integer type (char, float, pointer, etc.)
            if left_type == "not_applicable" {
                return;
            }

            // Skip if the right operand makes the arithmetic unsigned --
            // unsigned wrap is INT30-C's, not this rule's.
            if self.compound_rhs_is_unsigned(node, source, type_map) {
                return;
            }

            if self.is_signed_type(&left_type) {
                // Skip if inside a block guarded by a type-limit bounds check
                if self.is_inside_bounds_checked_block(node, source, site) {
                    return;
                }

                // Skip if constant evaluation proves the result fits back in the
                // assignment target, which is where the promoted result lands
                let vra_bits = self.check_width_bits(
                    self.stored_type_bits(&left_type),
                    node,
                    source,
                    type_map,
                );
                if self.compound_expr_fits_signed(node, source, "*", vra_bits) {
                    return;
                }

                // Opt-in provenance gate (see check_addition).
                if !self.has_risky_operand_provenance(node, source, type_map, site) {
                    return;
                }

                if !self.has_overflow_check_compound(node, source) {
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Signed integer compound multiplication '{}' may overflow without checking",
                            expr_text
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some("Add overflow check before compound assignment".to_string()),
                    ..Default::default()
                    });
                }
            }
        }
    }

    fn check_compound_division(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let left_text = get_node_text(&left, source);
            let right_text = get_node_text(&right, source);

            if (left_text.contains("INT_MIN") || self.could_be_int_min(&left, source))
                && (right_text == "-1" || right_text.contains("-1"))
                && !self.has_overflow_check_compound(node, source)
            {
                let start_point = node.start_position();
                let expr_text = get_node_text(node, source);

                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Signed integer compound division '{}' may overflow (INT_MIN /= -1)",
                        expr_text
                    ),
                    file_path: String::new(),
                    line: start_point.row + 1,
                    column: start_point.column + 1,
                    suggestion: Some("Add check before assignment: if (left == INT_MIN && right == -1) { /* handle error */ }".to_string()),
                    ..Default::default()
                });
            }
        }
    }

    fn check_compound_modulo(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let left_text = get_node_text(&left, source);
            let right_text = get_node_text(&right, source);

            if (left_text.contains("INT_MIN") || self.could_be_int_min(&left, source))
                && (right_text == "-1" || right_text.contains("-1"))
                && !self.has_overflow_check_compound(node, source)
            {
                let start_point = node.start_position();
                let expr_text = get_node_text(node, source);

                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Signed integer compound modulo '{}' may overflow (INT_MIN %= -1)",
                        expr_text
                    ),
                    file_path: String::new(),
                    line: start_point.row + 1,
                    column: start_point.column + 1,
                    suggestion: Some("Add check before assignment: if (left == INT_MIN && right == -1) { /* handle error */ }".to_string()),
                    ..Default::default()
                });
            }
        }
    }

    fn check_compound_left_shift(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let Some(left) = node.child_by_field_name("left") {
            let left_type = self.infer_type(&left, source, type_map);

            // Skip if operand is a non-integer type (char, float, pointer, etc.)
            if left_type == "not_applicable" {
                return;
            }

            if self.is_signed_type(&left_type) {
                // Skip if constant evaluation proves the result fits back in the
                // assignment target, which is where the promoted result lands
                let vra_bits = self.check_width_bits(
                    self.stored_type_bits(&left_type),
                    node,
                    source,
                    type_map,
                );
                if self.compound_expr_fits_signed(node, source, "<<", vra_bits) {
                    return;
                }

                // Opt-in provenance gate (see check_addition).
                if !self.has_risky_operand_provenance(node, source, type_map, site) {
                    return;
                }

                if !self.has_overflow_check_compound(node, source) {
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Signed integer compound left shift '{}' may overflow or exhibit undefined behavior",
                            expr_text
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some("Validate shift amount and check for overflow before assignment".to_string()),
                        ..Default::default()
                    });
                }
            }
        }
    }

    fn check_increment_decrement(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) {
        if let Some(argument) = node.child_by_field_name("argument") {
            let arg_type = self.infer_type(&argument, source, type_map);

            // Skip if operand is a non-integer type (char, float, pointer, etc.)
            if arg_type == "not_applicable" {
                return;
            }

            if self.is_signed_type(&arg_type) {
                // Opt-in provenance gate: a bounded counter cannot reach INT_MAX
                // (++) or INT_MIN (--); only an untrusted/unbounded operand can.
                if !self.has_risky_operand_provenance(node, source, type_map, site) {
                    return;
                }

                // Skip if this is part of a safe for loop (bounded, starting from small values)
                if self.is_in_safe_for_loop(node, source) {
                    return;
                }

                // Skip if inside a block guarded by a type-limit bounds check
                if self.is_inside_bounds_checked_block(node, source, site) {
                    return;
                }

                // Skip if VRA proves the result fits back in the variable being
                // updated, which is where the promoted result lands
                if self.expression_fits_in(
                    node,
                    source,
                    type_map,
                    site,
                    self.stored_type_bits(&arg_type),
                    matches!(arg_type.as_str(), "char" | "short"),
                ) {
                    return;
                }

                let operator = self.get_update_operator(node, source);
                if (operator == "++" || operator == "--")
                    && !self.has_overflow_check_update(node, source)
                {
                    let start_point = node.start_position();
                    let expr_text = get_node_text(node, source);

                    let (limit_max, limit_min) =
                        Self::limit_names(self.signed_arith_width_bits(node, source, type_map));
                    let message = if operator == "++" {
                        format!(
                            "Signed integer increment '{}' may overflow at {}",
                            expr_text, limit_max
                        )
                    } else {
                        format!(
                            "Signed integer decrement '{}' may overflow at {}",
                            expr_text, limit_min
                        )
                    };

                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::Medium,
                        message,
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some(
                            "Add bounds checking before increment/decrement".to_string(),
                        ),
                        ..Default::default()
                    });
                }
            }
        }
    }

    fn check_function_call(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
        env: &TypeEnv,
    ) {
        if let Some(function_node) = node.child_by_field_name("function") {
            let function_name = get_node_text(&function_node, source);

            // Check for functions that commonly receive arithmetic expressions that might overflow
            match function_name {
                "malloc" | "calloc" | "realloc" => {
                    self.check_allocation_overflow(
                        node,
                        source,
                        function_name,
                        violations,
                        type_map,
                    );
                }
                "memcpy" | "memmove" | "memset" => {
                    self.check_memory_function_overflow(
                        node,
                        source,
                        function_name,
                        violations,
                        type_map,
                    );
                }
                "abs" | "labs" | "llabs" => {
                    self.check_abs_overflow(node, source, function_name, violations, env);
                }
                _ => {}
            }
        }
    }

    fn check_allocation_overflow(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
    ) {
        // Which argument positions actually carry a size computation.
        // `realloc`'s first argument is the pointer being resized, never a
        // size, but the loop below used to check every argument and would
        // report "realloc() argument 1 contains arithmetic that may
        // overflow: 'pglob->gl_pathv'". `calloc` has two --
        // nmemb and size -- and either can overflow the product.
        let is_size_arg = |idx: usize| match function_name {
            "realloc" => idx == 1,
            "calloc" => idx <= 1,
            _ => idx == 0,
        };

        if let Some(arguments) = node.child_by_field_name("arguments") {
            let mut arg_idx = 0;
            for i in 0..arguments.child_count() {
                if let Some(arg_node) = arguments.child(i) {
                    let kind = arg_node.kind();
                    if kind == "(" || kind == ")" || kind == "," {
                        continue;
                    }
                    if !is_size_arg(arg_idx) {
                        arg_idx += 1;
                        continue;
                    }

                    // A bare identifier has no arithmetic in its own text
                    // (e.g. `malloc(to_len)`). Walk back one assignment hop
                    // to the statement that computed it -- `to_len =
                    // from_len * 2U + 1U;` -- so that expression gets the
                    // same overflow check an inline `malloc(from_len * 2U +
                    // 1U)` would.
                    let resolved_rhs = if arg_node.kind() == "identifier" {
                        let var_name = get_node_text(&arg_node, source);
                        ast_utils::find_containing_function(&arg_node)
                            .and_then(|f| f.child_by_field_name("body"))
                            .and_then(|body| {
                                overflow_helpers::resolve_identifier_assignment_expr(
                                    &body, var_name, source, &arg_node,
                                )
                            })
                    } else {
                        None
                    };
                    let check_node = resolved_rhs.as_ref().unwrap_or(&arg_node);

                    // Signedness-gated like every other path in this rule
                    // . An allocation size computed by UNSIGNED
                    // arithmetic -- `data * sizeof(T)`, `from_len * 2U + 1U`
                    // -- wraps rather than overflows, and that CWE-680 shape
                    // is INT30-C's (`check_allocation_size_wrap`). What stays
                    // here is a size computed in a signed type, `n * 4` on
                    // an `int`. The predicate also excludes pointer
                    // arithmetic (`n1 - p + 1` is bounded by its object,
                    // an earlier fix), and reads a two-stage `(a * b) * sizeof(T)`
                    // as unsigned throughout -- the inner signed product is
                    // an earlier fix's.
                    let Some(signed) = self
                        .signed_arithmetic_in(check_node, source, type_map)
                        .or_else(|| {
                            self.promoted_operation_outside_int(check_node, source, type_map)
                        })
                    else {
                        arg_idx += 1;
                        continue;
                    };
                    // An inner signed operation under an unsigned result
                    // (`(a * b) * sizeof(T)`) is performed at promoted int
                    // width before the conversion; that is the bound it must
                    // fit, and the operation the report should name.
                    let inner_signed = signed.id() != strip_outer_parens(check_node).id();
                    if inner_signed {
                        self.report_inner_signed_size_arithmetic(
                            node,
                            &signed,
                            function_name,
                            &format!("argument {}", arg_idx + 1),
                            source,
                            violations,
                        );
                        arg_idx += 1;
                        continue;
                    }

                    let arg_text = get_node_text(check_node, source);
                    if self.node_contains_arithmetic(check_node, source) {
                        // Use const_eval to check if the arithmetic provably fits
                        let macros = self.current_macros.borrow();
                        let vra_ranges = self.vra_var_ranges_at(check_node, source);
                        // A signed sum or product proven to stay in its own
                        // type fits 64 bits too, though no range reaches its
                        // operands (a bit-field, bounded by its width).
                        let fits_64 = const_eval::expression_fits_in_signed_vra(
                            check_node,
                            source,
                            &macros,
                            64,
                            vra_ranges.as_ref(),
                        ) || const_eval::operation_stays_in_its_type(
                            &strip_outer_parens(check_node),
                            source,
                            &macros,
                            vra_ranges.as_ref(),
                            type_map.env,
                            self.data_model.get(),
                            const_eval::OperationsChecked::Signed,
                        ) == Some(true);
                        // The signed product is converted to size_t at the
                        // call; a value that fits 64 bits but exceeds a
                        // 32-bit size_t is still a wrong allocation on ILP32,
                        // so both bounds are kept (the second is the same
                        // test INT30-C's unsigned path applies).
                        let wraps_32_size_t = const_eval::expression_overflows_unsigned_vra(
                            check_node,
                            source,
                            &macros,
                            32,
                            vra_ranges.as_ref(),
                        );
                        // The sum or product itself is done in its own type
                        // before that conversion, and must fit it too.
                        let in_their_types = const_eval::operations_stay_in_their_types(
                            check_node,
                            source,
                            &macros,
                            vra_ranges.as_ref(),
                            type_map.env,
                            self.data_model.get(),
                            const_eval::OperationsChecked::Signed,
                            &|_| false,
                        );
                        if fits_64 && !wraps_32_size_t && in_their_types {
                            arg_idx += 1;
                            continue;
                        }
                        drop(macros);
                        if !self.has_allocation_overflow_check(node, source) {
                            let start_point = node.start_position();
                            let message = if resolved_rhs.is_some() {
                                format!(
                                    "{}() argument {} ('{}') was computed by arithmetic that may overflow: '{}'",
                                    function_name,
                                    arg_idx + 1,
                                    get_node_text(&arg_node, source),
                                    arg_text
                                )
                            } else {
                                format!(
                                    "{}() argument {} contains arithmetic that may overflow: '{}'",
                                    function_name,
                                    arg_idx + 1,
                                    arg_text
                                )
                            };
                            let operation = strip_outer_parens(check_node);
                            if operation.kind() == "binary_expression"
                                && operation
                                    .child_by_field_name("operator")
                                    .is_some_and(|op| op.kind() == "<<")
                            {
                                self.size_shift_reports
                                    .borrow_mut()
                                    .push((violations.len(), operation.id()));
                            }
                            violations.push(RuleViolation {
                                rule_id: self.rule_id().to_string(),
                                severity: Severity::High,
                                message,
                                file_path: String::new(),
                                line: start_point.row + 1,
                                column: start_point.column + 1,
                                suggestion: Some(
                                    "Validate arithmetic operations before passing to allocation functions"
                                        .to_string(),
                                ),
                                ..Default::default()
                            });
                        }
                    }
                    arg_idx += 1;
                }
            }
        }
    }

    fn check_memory_function_overflow(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        type_map: &FileTypes,
    ) {
        // Check size arguments for arithmetic that might overflow
        let size_arg_idx: usize = match function_name {
            "memcpy" | "memmove" | "memset" => 2, // Third argument is size
            _ => return,
        };

        if let Some(arguments) = node.child_by_field_name("arguments") {
            let mut arg_idx = 0;
            for i in 0..arguments.child_count() {
                if let Some(arg_node) = arguments.child(i) {
                    let kind = arg_node.kind();
                    if kind == "(" || kind == ")" || kind == "," {
                        continue;
                    }
                    if arg_idx == size_arg_idx {
                        // Simple field access (e.g., struct->field) is not arithmetic.
                        // contains_arithmetic() text match hits '->' as '-'.
                        if arg_node.kind() == "field_expression" {
                            return;
                        }
                        // sizeof(...) always yields size_t, no signed overflow.
                        // contains_arithmetic() false-matches the `*` in `sizeof(*ctx)`.
                        if arg_node.kind() == "sizeof_expression" {
                            return;
                        }
                        // This checker is otherwise purely text/VRA-shape-based and
                        // never consults the declared-type map, so a genuinely
                        // unsigned size computation (a word_t/paddr_t-typedef-family
                        // struct-field subtraction, e.g. seL4's `ui_p_regs.end -
                        // ui_p_regs.start`) had no way to be recognized as safe --
                        // wrap-on-negative there is well-defined unsigned behavior,
                        // not an INT32-C concern. Reuses the same declared-type
                        // classification (now typedef-chain-aware) the other
                        // arithmetic checks already use.
                        // That gate looked only at a bare `binary_expression`,
                        // so `(len - curlen + 1)` in parentheses, and pointer
                        // differences like `n1 - p` or `SPT.end - SPT.base`
                        // (ptrdiff_t, not "unsigned"), still reached the report
                        // . The predicate below unwraps parentheses,
                        // treats pointer arithmetic as not-integer, and looks
                        // INSIDE an unsigned product for a signed sub-term.
                        let Some(signed) = self
                            .signed_arithmetic_in(&arg_node, source, type_map)
                            .or_else(|| {
                                self.promoted_operation_outside_int(&arg_node, source, type_map)
                            })
                        else {
                            return;
                        };
                        if signed.id() != strip_outer_parens(&arg_node).id() {
                            self.report_inner_signed_size_arithmetic(
                                node,
                                &signed,
                                function_name,
                                "size argument",
                                source,
                                violations,
                            );
                            return;
                        }
                        let arg_text = get_node_text(&arg_node, source);
                        if self.contains_arithmetic(arg_text) {
                            // Use const_eval to check if the arithmetic provably fits
                            let macros = self.current_macros.borrow();
                            let vra_ranges = self.vra_var_ranges_at(&arg_node, source);
                            // Fitting 64 bits is not enough: the arithmetic is
                            // done in its own type before the conversion to
                            // `size_t`, and `n + 1` on an `int` overflows at
                            // `INT_MAX`.
                            let fits_64 = const_eval::expression_fits_in_signed_vra(
                                &arg_node,
                                source,
                                &macros,
                                64,
                                vra_ranges.as_ref(),
                            ) || const_eval::operation_stays_in_its_type(
                                &strip_outer_parens(&arg_node),
                                source,
                                &macros,
                                vra_ranges.as_ref(),
                                type_map.env,
                                self.data_model.get(),
                                const_eval::OperationsChecked::Signed,
                            ) == Some(true);
                            if fits_64
                                && const_eval::operations_stay_in_their_types(
                                    &arg_node,
                                    source,
                                    &macros,
                                    vra_ranges.as_ref(),
                                    type_map.env,
                                    self.data_model.get(),
                                    const_eval::OperationsChecked::Signed,
                                    &|_| false,
                                )
                            {
                                return;
                            }
                            drop(macros);
                            if !self.has_memory_function_overflow_check(node, source) {
                                let start_point = node.start_position();
                                violations.push(RuleViolation {
                                    rule_id: self.rule_id().to_string(),
                                    severity: Severity::High,
                                    message: format!(
                                        "{}() size argument contains arithmetic that may overflow: '{}'",
                                        function_name, arg_text
                                    ),
                                    file_path: String::new(),
                                    line: start_point.row + 1,
                                    column: start_point.column + 1,
                                    suggestion: Some(
                                        "Validate size calculations before passing to memory functions"
                                            .to_string(),
                                    ),
                                    ..Default::default()
                                });
                            }
                        }
                        return;
                    }
                    arg_idx += 1;
                }
            }
        }
    }

    /// Report `signed`, a signed operation nested under an unsigned size
    /// computation handed to `call` (`(a * b) * sizeof(T)`), unless interval
    /// arithmetic proves it fits promoted int width or the call is guarded.
    /// The outer unsigned product is INT30-C's; the inner
    /// signed one is this rule's, and it overflows or not on its own
    /// operands, so the fit is tested on it alone.
    fn report_inner_signed_size_arithmetic(
        &self,
        call: &Node,
        signed: &Node,
        function_name: &str,
        which_arg: &str,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Only a multiplicative inner operation is the CWE-680 two-stage
        // hazard. An additive one -- `(n + 1) * sizeof(T)`, `(nNew - i) *
        // sizeof(T)` -- overflows int only for a count already within one
        // of INT_MAX; measured on the corpora, every such report was an
        // adjudicated judgment FP on a small count.
        if !self
            .get_operator(signed, source)
            .is_some_and(|op| matches!(op.as_str(), "*" | "<<"))
        {
            return;
        }
        let macros = self.current_macros.borrow();
        let vra_ranges = self.vra_var_ranges_at(signed, source);
        if const_eval::expression_fits_in_signed_vra(
            signed,
            source,
            &macros,
            self.promoted_bits(),
            vra_ranges.as_ref(),
        ) {
            return;
        }
        drop(macros);
        if self.has_allocation_overflow_check(call, source)
            || self.has_memory_function_overflow_check(call, source)
        {
            return;
        }
        let start_point = call.start_position();
        violations.push(RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::High,
            message: format!(
                "{}() {} performs signed arithmetic that may overflow before its conversion to size_t: '{}'",
                function_name,
                which_arg,
                get_node_text(signed, source)
            ),
            file_path: String::new(),
            line: start_point.row + 1,
            column: start_point.column + 1,
            suggestion: Some(
                "Validate the signed factors, or perform the multiplication in size_t"
                    .to_string(),
            ),
            ..Default::default()
        });
    }

    /// An operation of `node` done in a signed type after the integer
    /// promotions that may leave that type's range, for an expression
    /// [`Self::signed_arithmetic_in`] reads as unsigned by its operands'
    /// declared types: `p->w * p->w` on two `uint16_t` members is `int`
    /// arithmetic (C11 6.3.1.1p2), and overflows `int` above 46340.
    fn promoted_operation_outside_int<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        type_map: &FileTypes,
    ) -> Option<Node<'a>> {
        let macros = self.current_macros.borrow();
        let vra_ranges = self.vra_var_ranges_at(node, source);
        const_eval::operation_outside_its_type(
            node,
            source,
            &macros,
            vra_ranges.as_ref(),
            type_map.env,
            self.data_model.get(),
            const_eval::OperationsChecked::Signed,
            &|_| false,
        )
    }

    /// The outermost operation in `node` that C performs in a SIGNED integer
    /// type, if any: `node`'s own arithmetic when its result is signed, or
    /// else the first such operation inside an operand.
    ///
    /// Looks through parentheses. Pointer arithmetic (`p - q - 1`, `buf +
    /// n`) is not integer arithmetic: ptrdiff_t and pointer formation are
    /// ARR30-C's, and nothing inside a pointer expression is descended
    /// into. A result the usual arithmetic conversions make unsigned
    /// (`sizeof(T) * n`, `len - curlen + 1` on size_t) or non-integer is
    /// not signed either -- but its operands may be: `(a * b) * sizeof(T)`
    /// performs `a * b` in int before anything is converted, and that
    /// product can overflow with the outer one never involved.
    /// So an unsigned result is not the end of the question, only the end
    /// of it for THIS operation. Anything else -- signed, narrow, or
    /// unresolved -- counts, so an operand this rule cannot type keeps the
    /// report it always had.
    fn signed_arithmetic_in<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        type_map: &FileTypes,
    ) -> Option<Node<'a>> {
        match node.kind() {
            "parenthesized_expression" => {
                let inner = node.named_child(0)?;
                self.signed_arithmetic_in(&inner, source, type_map)
            }
            "binary_expression" => {
                let op = self.get_operator(node, source)?;
                let left = node.child_by_field_name("left")?;
                let right = node.child_by_field_name("right")?;
                let inside = |this: &Self| {
                    this.signed_arithmetic_in(&left, source, type_map)
                        .or_else(|| this.signed_arithmetic_in(&right, source, type_map))
                };
                if !matches!(op.as_str(), "+" | "-" | "*" | "<<") {
                    return inside(self);
                }
                if self.is_pointer_arithmetic(node, source, type_map, None, None) {
                    return None;
                }
                if matches!(
                    self.infer_type(node, source, type_map).as_str(),
                    "unsigned" | "not_applicable"
                ) {
                    return inside(self);
                }
                Some(*node)
            }
            _ => None,
        }
    }

    fn check_abs_overflow(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        env: &TypeEnv,
    ) {
        // abs(INT_MIN), labs(LONG_MIN), llabs(LLONG_MIN) all cause overflow
        // because the absolute value of the minimum signed integer cannot be represented

        // Only the library's function has the parameter type the rest reads:
        // not a function the project defines under the name, a macro, or a
        // pointer to a function called by it (ADR-0006).
        let Some(argument) = self.library_absolute_value_argument(node, source, function_name)
        else {
            return;
        };

        // Skip when the argument's type keeps it off the parameter's most
        // negative value, as `labs((long)int_value)` does on LP64.
        if abs_argument_excludes_minimum(argument, source, function_name, env) {
            return;
        }

        // Skip when control reaching the call has ruled the minimum out.
        if self.abs_argument_guarded(node, argument, source, function_name, env) {
            return;
        }

        let start_point = node.start_position();
        let expr_text = get_node_text(node, source);

        violations.push(RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::High,
            message: format!(
                "{}() may overflow when called with most negative value ({}): '{}'",
                function_name,
                match function_name {
                    "labs" => "LONG_MIN",
                    "llabs" => "LLONG_MIN",
                    _ => "INT_MIN",
                },
                expr_text
            ),
            file_path: String::new(),
            line: start_point.row + 1,
            column: start_point.column + 1,
            suggestion: Some(
                "Check if argument equals INT_MIN/LONG_MIN/LLONG_MIN before calling abs/labs/llabs"
                    .to_string(),
            ),
            ..Default::default()
        });
    }

    /// The one argument of `call`, a call of `function_name`, when that is
    /// the library's absolute-value function in this file and the callee
    /// resolves to no object where it stands.
    fn library_absolute_value_argument<'t>(
        &self,
        call: &Node<'t>,
        source: &str,
        function_name: &str,
    ) -> Option<Node<'t>> {
        let callee = call.child_by_field_name("function")?;
        if callee.kind() != "identifier"
            || !self
                .library_absolute_value
                .borrow()
                .library_at(function_name, callee.start_byte())
        {
            return None;
        }
        absolute_value::sole_argument_of_function_call(call, &callee, source)
    }

    /// Whether control reaching `call`, a call of the library's
    /// `function_name` with `argument`, has ruled out the parameter's most
    /// negative value. Either the argument's values are bounded above the
    /// minimum there ([`absolute_value::value_bounds`]: value-range analysis
    /// for a variable, a constant's value, and otherwise each operand's
    /// type, so `abs(a - b)` over two `uint8_t` operands passes), or the
    /// argument is a variable whose value reaches the parameter unchanged
    /// ([`abs_operand_reaching_unchanged`]) and a condition known to hold
    /// there excludes the minimum
    /// ([`nonzero_facts::known_conditions`],
    /// [`guard_dominance::condition_excludes_value`]): an enclosing test, an
    /// `&&` conjunct before the call, a `?:` branch, or an early exit. A
    /// comparison the call itself stands in proves nothing of its
    /// argument: `abs(x) < 10` is `abs(INT_MIN)` when `x` may be `INT_MIN`.
    fn abs_argument_guarded(
        &self,
        call: &Node,
        argument: Node,
        source: &str,
        function_name: &str,
        env: &TypeEnv,
    ) -> bool {
        let Some(rank) = absolute_value::parameter_rank(function_name) else {
            return false;
        };
        let facts = self.data_model.get();
        let (guaranteed_minimum, guaranteed_maximum) = facts.guaranteed_range(true, rank);
        let (minimum, maximum) = facts
            .range(true, rank)
            .unwrap_or((guaranteed_minimum - 1, guaranteed_maximum));
        let macros = self.current_macros.borrow();
        let values_of = |node: &Node| {
            expr_type::expr_type(node, source, env)
                .and_then(|ty| absolute_value::IntegerValues::of(&ty, env.model))
        };
        let ranges = self.vra_var_ranges_at(call, source);
        // A variable's range where it stands. An open end is not a value
        // the code established but the end of `i64`, so it is read as the
        // variable's type's limit, and as an open end where the width is
        // open.
        let known = |node: &Node| {
            let variable = (node.kind() == "identifier")
                .then(|| ranges.as_ref()?.get(get_node_text(node, source)).copied())
                .flatten();
            // Value-range analysis does not convert what it stores, so an
            // open end is the variable's own limit only when nothing of a
            // wider type was stored into it: after `if (l > 100) x = l;`
            // with a `long l`, the open top is `long`'s.
            let variable = variable.filter(|range| {
                let open =
                    data_model::is_open_bottom(range.min) || data_model::is_open_top(range.max);
                !open || stores_hold_type(node, source, &values_of)
            });
            variable
                .map(|range| {
                    let own = values_of(node).and_then(absolute_value::IntegerValues::bounds);
                    let lo = if data_model::is_open_bottom(range.min) {
                        own.map_or(absolute_value::OPEN_BELOW, |(lo, _)| lo)
                    } else {
                        i128::from(range.min)
                    };
                    let hi = if data_model::is_open_top(range.max) {
                        own.map_or(absolute_value::OPEN_ABOVE, |(_, hi)| hi)
                    } else {
                        i128::from(range.max)
                    };
                    (lo, hi)
                })
                .or_else(|| {
                    const_eval::try_evaluate_expr(node, source, &*macros)
                        .map(|value| (i128::from(value), i128::from(value)))
                })
        };
        // An argument whose type may hold values the parameter's does not
        // converts to it, so its values must also stay under the maximum.
        let parameter = absolute_value::IntegerValues::signed_of_rank(rank, env.model);
        let converts_unchanged =
            values_of(&argument).is_some_and(|v| v == parameter || v.fit_in(parameter));
        let bounded = absolute_value::value_bounds(&argument, source, &values_of, &known)
            .is_some_and(|(lo, hi)| lo > minimum && (converts_unchanged || hi <= maximum));
        if bounded {
            return true;
        }
        let Some(operand) = abs_operand_reaching_unchanged(argument, source, function_name, env)
        else {
            return false;
        };
        let name = get_node_text(&operand, source).to_string();
        if self.file_noreturn_names.borrow().is_none() {
            let settings = Arc::clone(&self.settings.borrow());
            let root = ast_utils::ancestors(call).last().unwrap_or(*call);
            *self.file_noreturn_names.borrow_mut() =
                Some(crate::analyze::noreturn::noreturn_names_for_file(
                    self.noreturn_functions.borrow().get(&settings),
                    &root,
                    source,
                    &settings,
                ));
        }
        let noreturn = self.file_noreturn_names.borrow();
        let known = nonzero_facts::known_conditions(
            call,
            std::slice::from_ref(&name),
            source,
            noreturn.as_ref().expect("built above"),
        );
        let eval = |n: &Node| const_eval::try_evaluate_expr(n, source, &*macros);
        let compare = absolute_value::compare_with_minimum(rank, facts, source, &eval);
        let var = guard_dominance::binds_as(&operand, source);
        // An operand the type reader cannot type may be a macro constant
        // (`#define ULIM 5u`) or an enumerator, typed from what it is; the
        // file's constant test is built only when one is met.
        let tables = self.project_tables.borrow();
        let root = ast_utils::ancestors(call).last().unwrap_or(*call);
        let constants = std::cell::OnceCell::new();
        let operand_values = |node: &Node| {
            values_of(node).or_else(|| {
                let test = constants.get_or_init(|| {
                    constant_expression::ConstantExpressions::new(root, source, &tables)
                });
                absolute_value::IntegerValues::of(&test.constant_type(node, env.model)?, env.model)
            })
        };
        let signed = |comparison: &Node| {
            absolute_value::compares_in_signed_type(comparison, source, env.model, &operand_values)
        };
        known.iter().any(|(condition, truth)| {
            guard_dominance::condition_excludes_value(
                condition, &var, *truth, source, &compare, &signed,
            )
        })
    }

    /// Collect variable types from function parameters and local declarations.
    /// Walks the entire AST to find all function_definition nodes and collects
    /// types from their parameters and body declarations.
    fn collect_variable_types(&self, node: &Node, source: &str) -> HashMap<String, String> {
        overflow_helpers::collect_variable_types(node, source)
    }

    fn infer_type(&self, node: &Node, source: &str, type_map: &FileTypes) -> String {
        if let Some(t) = self.memo.get_type(node) {
            return t;
        }
        let t = self.infer_type_uncached(node, source, type_map);
        self.memo.put_type(node, &t);
        t
    }

    fn infer_type_uncached(&self, node: &Node, source: &str, type_map: &FileTypes) -> String {
        let text = get_node_text(node, source);

        // Check the type map FIRST — most reliable source of type info.
        // Must come before text heuristics because variable names like "index"
        // contain "int" as a substring, causing false signed classification.
        if node.kind() == "identifier" {
            // The map is built over the whole file and keyed by name, so a
            // `size_t wpa_ie_len` in one function reads as the `int
            // wpa_ie_len` of another (hostap wpa_auth.c). The
            // occurrence's own declaration is authoritative (ADR-0006); the
            // map answers only for a name this file does not declare.
            if let Some(declared) = type_map.declared_type(node, text, source) {
                return self.classify_declared_type(&declared);
            }
            if let Some(declared_type) = type_map.get(text) {
                return self.classify_declared_type(declared_type);
            }
        }

        // Parentheses do not change a type. Without this, `(random() %
        // kvstoreSize(kvs)) + 1` typed its left operand from the TEXT of the
        // parenthesized expression -- "unknown" -- and the `+ 1` read as a
        // signed addition on an unsigned long long.
        if node.kind() == "parenthesized_expression" {
            if let Some(inner) = node.named_child(0) {
                return self.infer_type(&inner, source, type_map);
            }
        }

        // `sizeof` yields size_t whatever its operand spells: `sizeof(int)`
        // used to read as "signed" off the `int` in its text, so
        // `sizeof(int) * numconns` was a signed multiplication (
        // valkey rio.c). Unsigned wrap of a size_t product is INT30-C's.
        if node.kind() == "sizeof_expression" {
            return "unsigned".to_string();
        }

        if let Some(t) = Self::infer_type_from_unsigned_literal_text(text) {
            return t;
        }

        // A call to a function this file defines or declares has the return
        // type it was declared with: `kvstoreSize(kvs)` is
        // `unsigned long long`, so `random() % kvstoreSize(kvs)` converts to
        // it and the `+ 1` after is unsigned arithmetic.
        if node.kind() == "call_expression" {
            if let Some(t) = self.infer_type_from_call_return(node, source) {
                return t;
            }
        }

        // Call-like operand invoking a function-like macro (e.g. seL4's
        // `BIT(n)` -> `(UL_CONST(1) << (n))`): aurora-lint has no preprocessor, so
        // this looked like an ordinary unresolvable call and fell through
        // to "unknown", making a signed-looking operand on the other side
        // of `-`/`+` look risky even though the macro's own definition
        // makes the result an unsigned constant.
        if node.kind() == "call_expression" {
            if let Some(t) = self.infer_type_from_macro_call(node, source) {
                return t;
            }
        }

        // Field expressions (e.g., s->count): try to resolve via struct field type database
        if node.kind() == "field_expression" {
            return self.infer_field_expression_type(node, source, type_map);
        }

        // Binary expressions: propagate unsigned/not_applicable from sub-operands.
        if node.kind() == "binary_expression" {
            if let Some(t) = self.infer_binary_expression_type(node, source, type_map) {
                return t;
            }
        }

        if let Some(t) = Self::infer_type_from_keyword_text(node, text) {
            return t;
        }

        // Fall back to old heuristic for variable names not in the type map
        if text.chars().all(|c| c.is_ascii_alphabetic() || c == '_') {
            if let Some(declared_type) =
                self.find_variable_declaration(node, source, text, type_map.env.root())
            {
                return declared_type;
            }
        }

        if let Some(t) = Self::infer_type_from_identifier_name(text) {
            return t;
        }

        // For variables NOT in the type map, default to unknown instead of signed
        // This prevents false positives on variables whose type we can't determine
        "unknown".to_string()
    }

    /// The classified return type of the function `node` (a
    /// `call_expression`) invokes, when this file declares or defines it.
    fn infer_type_from_call_return(&self, node: &Node, source: &str) -> Option<String> {
        let func = node.child_by_field_name("function")?;
        if func.kind() != "identifier" {
            return None;
        }
        let name = get_node_text(&func, source);
        let declared = self.function_return_types.borrow().get(name).cloned()?;
        Some(self.classify_declared_type(&declared))
    }

    /// If `node` (a `call_expression`) invokes a known function-like macro
    /// that yields an unsigned constant, per
    /// [`Self::macro_yields_unsigned_constant`], classify it `"unsigned"`.
    /// Otherwise `None` (fall through to the rest of `infer_type`'s chain).
    fn infer_type_from_macro_call(&self, node: &Node, source: &str) -> Option<String> {
        let func = node.child_by_field_name("function")?;
        if func.kind() != "identifier" {
            return None;
        }
        let name = get_node_text(&func, source);
        let macros = self.function_macros.borrow();
        if Self::is_unsigned_constant_helper_name(name)
            || Self::macro_yields_unsigned_constant(&macros, name, 4)
        {
            return Some("unsigned".to_string());
        }
        None
    }

    /// Names of well-known "make this an unsigned constant" helper macros —
    /// the standard idiom (also seen as `_UL`/`_AC(x, UL)` in the Linux
    /// kernel; seL4's own `util.h` names them `UL_CONST`/`ULL_CONST`) for
    /// defining an integer literal with a specific unsigned suffix via
    /// token-pasting (`PASTE(x, ul)` -> `1ul`) so the same header also
    /// parses under a raw assembler (`#define UL_CONST(x) x`, no suffix,
    /// under `#ifdef __ASSEMBLER__`). aurora-lint has no preprocessor and never
    /// expands `#`/`##` (`macro_expand`'s deliberate scope cut — real cpp
    /// semantics needed), and its "first `#define` wins" tie-break across
    /// `#ifdef` branches happens to pick the assembler branch here (it's
    /// textually first), which would otherwise misclassify the constant as
    /// plain (signed) `int`. Recognized by name instead: whichever branch
    /// aurora-lint's macro table resolved to, invoking a macro with one of these
    /// names is-by-convention always meant to produce an unsigned value in
    /// every real (non-assembler) C translation unit -- the only kind aurora-lint
    /// ever scans.
    fn is_unsigned_constant_helper_name(name: &str) -> bool {
        matches!(
            name,
            "UL_CONST" | "ULL_CONST" | "U_CONST" | "UINT_CONST" | "U64_CONST"
        )
    }

    /// True if `name`'s own definition in `macros` directly, or
    /// transitively through nested macro calls it invokes (bounded by
    /// `depth`), invokes a macro matching
    /// [`Self::is_unsigned_constant_helper_name`]. Pure text scan over
    /// already-collected macro bodies (`FunctionMacro.body`) -- doesn't
    /// need full parameter substitution/rescanning since only the STATIC
    /// structure of which macro calls which matters here, not any
    /// particular call site's actual argument values (e.g. seL4's `BIT(n)`
    /// = `(UL_CONST(1) << (n))` is unsigned for every `n`, and `MASK(n)` =
    /// `(BIT(n) - UL_CONST(1))` transitively so via `BIT`).
    fn macro_yields_unsigned_constant(
        macros: &HashMap<String, FunctionMacro>,
        name: &str,
        depth: u32,
    ) -> bool {
        if depth == 0 {
            return false;
        }
        let Some(m) = macros.get(name) else {
            return false;
        };
        for tok in Self::call_like_identifier_tokens(&m.body) {
            if Self::is_unsigned_constant_helper_name(&tok) {
                return true;
            }
            if tok != name
                && macros.contains_key(&tok)
                && Self::macro_yields_unsigned_constant(macros, &tok, depth - 1)
            {
                return true;
            }
        }
        false
    }

    /// Every identifier token in `text` that is immediately followed
    /// (ignoring whitespace) by `(` -- i.e. looks like a macro/function
    /// call site within a macro's replacement-list text.
    fn call_like_identifier_tokens(text: &str) -> Vec<String> {
        let chars: Vec<char> = text.chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            if chars[i].is_ascii_alphabetic() || chars[i] == '_' {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let mut j = i;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < chars.len() && chars[j] == '(' {
                    out.push(chars[start..i].iter().collect());
                }
            } else {
                i += 1;
            }
        }
        out
    }

    /// Classify a resolved declared-type string (from the type map or a
    /// struct field database) into INT32-C's signedness/width bucket.
    /// Narrow signed types are tracked distinctly (`char`/`short`) so VRA
    /// checks use their actual bit width; non-integer types are
    /// `not_applicable`.
    fn classify_declared_type(&self, declared_type: &str) -> String {
        if self.is_unsigned_type(declared_type) {
            return "unsigned".to_string();
        }
        // `declared_type` is the alias name exactly as written (e.g.
        // "word_t", "paddr_t") -- `is_unsigned_type` only recognizes it
        // directly if it happens to spell out "unsigned"/"uint"/"size_t".
        // Resolve the full, possibly multi-level and cross-file typedef
        // chain before falling through to the signed/not_applicable
        // guesses below.
        if overflow_helpers::typedef_chain_is_unsigned(declared_type, &self.typedef_types.borrow())
        {
            return "unsigned".to_string();
        }
        if let Some(bucket) = Self::classify_type_spelling(declared_type) {
            return bucket;
        }
        // The spelling says nothing, but it may still be an alias for a
        // signed arithmetic type: `time_t`, `curl_off_t`, sqlite's `i64`,
        // valkey's `mstime_t`. The unsigned side of this question already
        // walks the chain above; the signed side used to stop at the
        // spelling and call every such operand `not_applicable`, so
        // arithmetic on it fell out of the rule entirely.
        // Classify the chain's terminal instead of the alias name.
        //
        // An alias whose chain reaches nothing we recognize -- an opaque
        // leaf, a name defined only in a header the scan never reads --
        // stays `not_applicable`. Silence is the honest answer for an
        // occurrence that cannot be resolved (ADR-0006); a table of known
        // typedef names would be the guess-from-spelling this is fixing.
        let resolved =
            overflow_helpers::resolve_typedef_chain(declared_type, &self.typedef_types.borrow());
        if resolved != declared_type {
            if let Some(bucket) = Self::classify_type_spelling(&resolved) {
                return bucket;
            }
        }
        // Non-integer types (float, double, pointers, structs) — not applicable to INT32-C
        "not_applicable".to_string()
    }

    /// The signedness/width bucket a *builtin* type spelling names, or
    /// `None` when the spelling is not one this rule recognizes (an alias,
    /// a struct, a floating or pointer type). Split out of
    /// [`Self::classify_declared_type`] so the same question can be asked
    /// of an alias's resolved terminal, not only of the alias as written.
    fn classify_type_spelling(type_str: &str) -> Option<String> {
        if type_str == "int8_t" {
            return Some("char".to_string());
        }
        if type_str == "int16_t" || type_str.contains("short") {
            return Some("short".to_string());
        }
        // Only return signed if the type is clearly an integer type
        if type_str.contains("int") || type_str.contains("long") || type_str == "signed" {
            return Some("signed".to_string());
        }
        // char is a signed integer type (on most platforms); tracked
        // distinctly so `stored_type_bits` can tell how wide a *destination*
        // it makes -- never how wide the arithmetic is (that is always
        // `promoted_bits`; see `result_width_bits`).
        if type_str == "char" || type_str == "signed char" {
            return Some("char".to_string());
        }
        None
    }

    /// Explicit unsigned-type/literal text markers, applicable regardless of node kind.
    fn infer_type_from_unsigned_literal_text(text: &str) -> Option<String> {
        // Look for explicit unsigned type indicators
        if text.contains("unsigned") || text.contains("size_t") || text.contains("uint") {
            return Some("unsigned".to_string());
        }
        // Look for unsigned literals. The suffix may carry a length too:
        // `1ul`, `1UL`, `0x80ull` are all unsigned, and reading `1ul` as
        // "unknown" let `(1ul << n) - 1ul` type itself from `n` alone
        // (valkey hashtable.c).
        if text.ends_with('u') || text.ends_with('U') {
            return Some("unsigned".to_string());
        }
        if text.starts_with(|c: char| c.is_ascii_digit()) {
            // The integer-suffix alphabet is `uUlL`; none of it is a hex
            // digit, so peeling it off `0xful` still leaves `0xf` intact.
            let digits = text.trim_end_matches(['u', 'U', 'l', 'L']);
            let suffix = &text[digits.len()..];
            if suffix.contains(['u', 'U']) {
                return Some("unsigned".to_string());
            }
        }
        // Look for unsigned constants
        if text.contains("UINT_MAX") || text.contains("SIZE_MAX") {
            return Some("unsigned".to_string());
        }
        None
    }

    /// `field_expression` case (e.g., `s->count`): resolve via the struct
    /// field type database, else `not_applicable`.
    fn infer_field_expression_type(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
    ) -> String {
        let sft = self.struct_field_types.borrow();
        match crate::utility::cert_c::ast_utils::resolve_field_expression_type(
            node, source, type_map, &sft,
        ) {
            Some(field_type) => self.classify_declared_type(&field_type),
            None => "not_applicable".to_string(),
        }
    }

    /// `binary_expression` case: propagate unsigned/not_applicable from
    /// sub-operands. If any operand in the chain is unsigned, the whole
    /// expression should be treated as unsigned (matching C integer
    /// promotion rules for unsigned types). Returns `None` if either
    /// operand is missing (fall through to the generic text heuristics).
    fn infer_binary_expression_type(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
    ) -> Option<String> {
        let (left, right) = (
            node.child_by_field_name("left")?,
            node.child_by_field_name("right")?,
        );
        let lt = self.infer_type(&left, source, type_map);
        let rt = self.infer_type(&right, source, type_map);
        if lt == "unsigned" || rt == "unsigned" {
            return Some("unsigned".to_string());
        }
        if lt == "not_applicable" || rt == "not_applicable" {
            return Some("not_applicable".to_string());
        }
        if lt == "signed" || rt == "signed" {
            return Some("signed".to_string());
        }
        // Narrow operands promote to int, but the narrow-type annotation is
        // kept so a caller can tell how wide a destination this expression
        // makes when it is itself assigned somewhere.
        if lt == "short" || rt == "short" {
            return Some("short".to_string());
        }
        if lt == "char" || rt == "char" {
            return Some("char".to_string());
        }
        Some("unknown".to_string())
    }

    /// Explicit signed/short keyword and integer-literal text markers
    /// (type specifiers in casts/declarations, and bare numeric literals —
    /// identifiers are handled earlier via the type map).
    fn infer_type_from_keyword_text(node: &Node, text: &str) -> Option<String> {
        if node.kind() != "identifier" && text.contains("short") {
            return Some("short".to_string());
        }
        if node.kind() != "identifier"
            && (text.contains("signed") || text.contains("int") || text.contains("long"))
        {
            return Some("signed".to_string());
        }
        // Look for signed integer constants
        if text.contains("INT_MAX") || text.contains("INT_MIN") {
            return Some("signed".to_string());
        }
        // Plain numbers without unsigned suffix are typically signed
        if text.chars().all(|c| c.is_ascii_digit() || c == '-') {
            return Some("signed".to_string());
        }
        None
    }

    /// Naming-convention fallback for identifiers absent from the type map:
    /// ALL_CAPS macros are unresolvable without expansion, and common
    /// prefixes (`u`/`i`) or substrings (`size`/`len`/`count`/`index`) hint
    /// at signedness.
    fn infer_type_from_identifier_name(text: &str) -> Option<String> {
        // ALL_CAPS identifiers (including those with digits/underscores) are macros whose
        // type cannot be determined without macro expansion. Hardware register addresses
        // (e.g., AFE_INT_EN) look like signed integer literals to the type inference but
        // are actually pointer-width constants. Treat as not_applicable to avoid FPs.
        if !text.is_empty()
            && text
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            return Some("not_applicable".to_string());
        }
        // Variable names that suggest unsigned integers
        if text.starts_with('u') || text.contains("size") || text.contains("len") {
            return Some("unsigned".to_string());
        }
        // Variable names that suggest signed integers
        if text.starts_with('i')
            || text.contains("signed")
            || text.contains("count")
            || text.contains("index")
        {
            return Some("signed".to_string());
        }
        None
    }

    /// The signedness the nearest enclosing declaration that names
    /// `var_name` in its text spells, for an identifier the type map does
    /// not answer for. The declarations come from
    /// [`EnclosingDeclarations`], built once per file, so each identifier
    /// costs the number of declarations around it rather than a climb of
    /// `Node::parent()` (which costs the node's depth) to the root: on a long
    /// sum outside any function body that climb made the rule cubic in the
    /// sum's length.
    fn find_variable_declaration(
        &self,
        node: &Node,
        source: &str,
        var_name: &str,
        root: Option<&Node>,
    ) -> Option<String> {
        let mut enclosing = self.enclosing_declarations.borrow_mut();
        if enclosing.is_none() {
            *enclosing = root.map(|root| EnclosingDeclarations::collect(root, source));
        }
        let enclosing = enclosing.as_ref()?;
        let mut current = enclosing.around(node.id());
        while let Some(declaration) = current {
            // Sanitized: a comment/string literal inside the declaration
            // (e.g. an initializer) can't spoof "unsigned"/"signed".
            let decl_text = &enclosing.text[&declaration];
            if decl_text.contains(var_name) {
                if decl_text.contains("unsigned") {
                    return Some("unsigned".to_string());
                }
                if decl_text.contains("signed") || decl_text.contains("int") {
                    return Some("signed".to_string());
                }
            }
            current = enclosing.around(declaration);
        }
        None
    }

    fn is_signed_type(&self, type_str: &str) -> bool {
        ast_utils::is_signed_type(type_str)
    }

    /// The limit macros a suggestion should name for arithmetic performed at
    /// `bits`. A `long long` addition cannot exceed `INT_MAX`, so telling the
    /// reader to check against it describes an overflow that is not the one
    /// being reported.
    fn limit_names(bits: u32) -> (&'static str, &'static str) {
        if bits >= WIDE_ARITH_BITS {
            ("INT64_MAX", "INT64_MIN")
        } else {
            ("INT_MAX", "INT_MIN")
        }
    }

    /// The width the arithmetic at `node` is actually performed at: 64 when
    /// an operand is a portably-64-bit signed type, else
    /// [`Self::promoted_bits`].
    ///
    /// [`Self::promoted_bits`]'s own doc scopes it to "anything `int`-wide or
    /// NARROWER", and the rule applied it to every signed operand anyway, so
    /// a `long long` addition was checked -- and its suggestion written --
    /// against `INT_MAX`. The signed counterpart of INT30-C's
    /// `arith_width_bits`, and it splits the operand shapes the
    /// same way, because C does: a shift is performed in the promoted type of
    /// its LEFT operand alone, a compound assignment and `++`/`--` convert
    /// back into their destination, and a binary expression is as wide as its
    /// wider operand.
    fn signed_arith_width_bits(&self, node: &Node, source: &str, type_map: &FileTypes) -> u32 {
        let wide = |n: Option<Node>| {
            n.is_some_and(|n| self.operand_is_wide_signed(&n, source, type_map, 0))
        };
        let operand_wide = match node.kind() {
            "binary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| matches!(get_node_text(&op, source), "<<" | ">>")) =>
            {
                wide(node.child_by_field_name("left"))
            }
            "binary_expression" => {
                wide(node.child_by_field_name("left")) || wide(node.child_by_field_name("right"))
            }
            "assignment_expression" => wide(node.child_by_field_name("left")),
            _ => wide(node.child_by_field_name("argument")),
        };
        if operand_wide {
            WIDE_ARITH_BITS
        } else {
            let literal =
                |n: Option<Node>| n.map_or(0, |n| self.operand_literal_bits(&n, source, 0));
            let literal_bits = match node.kind() {
                "binary_expression"
                    if node
                        .child_by_field_name("operator")
                        .is_some_and(|op| matches!(get_node_text(&op, source), "<<" | ">>")) =>
                {
                    literal(node.child_by_field_name("left"))
                }
                "binary_expression" => literal(node.child_by_field_name("left"))
                    .max(literal(node.child_by_field_name("right"))),
                _ => 0,
            };
            self.promoted_bits().max(literal_bits)
        }
    }

    /// The width the constants among this operand's own operands give the
    /// arithmetic (C11 6.4.4.1p5: a constant is the first of `int`, `long`,
    /// `long long` that holds it), 0 when there is none. Recurses through the
    /// shapes that carry a type without changing it, as
    /// [`Self::operand_is_wide_signed`] does.
    fn operand_literal_bits(&self, node: &Node, source: &str, depth: u32) -> u32 {
        if depth > OPERAND_TYPE_MAX_DEPTH {
            return 0;
        }
        match node.kind() {
            "number_literal" => {
                integer_literal_width(get_node_text(node, source), self.data_model.get())
                    .unwrap_or(0)
            }
            "parenthesized_expression" => node
                .named_child(0)
                .map_or(0, |n| self.operand_literal_bits(&n, source, depth + 1)),
            "binary_expression" => {
                let side = |name: &str| {
                    node.child_by_field_name(name)
                        .map_or(0, |n| self.operand_literal_bits(&n, source, depth + 1))
                };
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| matches!(get_node_text(&op, source), "<<" | ">>"))
                {
                    side("left")
                } else {
                    side("left").max(side("right"))
                }
            }
            _ => 0,
        }
    }

    /// Whether this operand's type is 64-bit signed on every data model the
    /// pinned corpora build for, resolving an identifier to its own
    /// declaration before consulting the file-wide map (ADR-0006) and walking
    /// a typedef chain before matching a spelling.
    ///
    /// Recurses through the shapes that carry a type without changing it,
    /// depth-capped like INT30-C's sibling because a real operand nests
    /// arbitrarily.
    fn operand_is_wide_signed(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        depth: u32,
    ) -> bool {
        if depth > OPERAND_TYPE_MAX_DEPTH {
            return false;
        }
        let typedefs = self.typedef_types.borrow();
        let model = self.data_model.get();
        let is_wide = |t: &str| overflow_helpers::is_64bit_signed(t, &typedefs, model);
        let recurse = |n: Option<Node>| {
            n.is_some_and(|n| self.operand_is_wide_signed(&n, source, type_map, depth + 1))
        };
        match node.kind() {
            "parenthesized_expression" => recurse(node.named_child(0)),
            "cast_expression" => node
                .child_by_field_name("type")
                .is_some_and(|t| is_wide(get_node_text(&t, source))),
            "binary_expression" => {
                recurse(node.child_by_field_name("left"))
                    || recurse(node.child_by_field_name("right"))
            }
            // An `ll`/`LL` literal is `long long` by its own suffix.
            "number_literal" => {
                let text = get_node_text(node, source).to_ascii_lowercase();
                text.ends_with("ll") && !text.ends_with("ull")
            }
            "identifier" => {
                let name = get_node_text(node, source);
                match type_map.declared_type(node, name, source) {
                    Some(declared) => is_wide(&declared),
                    None => type_map.get(name).is_some_and(|t| is_wide(t)),
                }
            }
            "field_expression" => {
                let sft = self.struct_field_types.borrow();
                ast_utils::resolve_field_expression_type(node, source, type_map, &sft)
                    .is_some_and(|t| is_wide(&t))
            }
            "call_expression" => match node.child_by_field_name("function") {
                Some(f) if f.kind() == "identifier" => self
                    .function_return_types
                    .borrow()
                    .get(get_node_text(&f, source))
                    .is_some_and(|t| is_wide(t)),
                _ => false,
            },
            _ => false,
        }
    }

    /// Storage width of a type as `classify_declared_type` spells it.
    ///
    /// This is the width a *value* is kept at, never the width arithmetic is
    /// performed at -- see [`Self::result_width_bits`].
    fn stored_type_bits(&self, classified_type: &str) -> u32 {
        match classified_type {
            "char" => 8,
            "short" => 16,
            _ => self.promoted_bits(),
        }
    }

    /// Width, in bits, at which C performs integer arithmetic on anything
    /// `int`-wide or narrower: the width `int` is guaranteed under the data
    /// model (32 on a declared model, 16 under ISO C's). The usual arithmetic
    /// conversions promote every narrower type to `int` first, so there is no
    /// such thing as 8-bit arithmetic to check against, and a fit proven at
    /// this width holds wherever the code is built.
    fn promoted_bits(&self) -> u32 {
        self.data_model.get().min_width(Rank::Int)
    }

    /// True when interval arithmetic proves the result of `node` fits its
    /// destination.
    fn result_fits_destination(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) -> bool {
        self.expression_fits_in(
            node,
            source,
            type_map,
            site,
            self.result_width_bits(node, source, type_map, site),
            self.result_is_narrow_store(node, source, type_map, site),
        )
    }

    /// The width a fit check should be made against, given the destination
    /// width the caller computed.
    ///
    /// A NARROW destination keeps its own width: that is the
    /// truncating-store channel, where an `int`-wide result is checked
    /// against the `short` or `char` it is being stored back into. Anything
    /// `int`-wide or wider is the overflow channel instead, and there the
    /// question is how wide the arithmetic itself is -- `INT_MAX` is simply
    /// not the limit a `long long` operation can exceed.
    fn check_width_bits(
        &self,
        destination_bits: u32,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
    ) -> u32 {
        if destination_bits < self.promoted_bits() {
            return destination_bits;
        }
        self.signed_arith_width_bits(node, source, type_map)
    }

    /// [`const_eval::expression_fits_in_signed_vra`] over this rule's macro
    /// set and [`Self::value_ranges_at`]'s promoted-range-backed variable
    /// ranges.
    ///
    /// `destination_bits` is where the result lands. A NARROW destination
    /// (`short`, `char`) is the truncating-store channel, checked at its own
    /// width; anything else is the overflow channel, checked at the width of
    /// the arithmetic itself (see [`Self::check_width_bits`]).
    fn expression_fits_in(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        site: &AncestorFacts,
        destination_bits: u32,
        narrow_store: bool,
    ) -> bool {
        let bits = self.check_width_bits(destination_bits, node, source, type_map);
        let ranges = self.value_ranges_at(node, source, type_map);
        // Only the overflow channel reads an open side as the limit of the
        // width being checked. For a narrow store that width is the
        // destination's, not the operand's: an `int` operand's open end is
        // not `SCHAR_MAX` just because the result is stored in a `signed
        // char`, and clamping it there would let the store prove itself.
        let ranges = match ranges {
            Some(ranges) if !self.data_model.get().width_known(Rank::Int) && !narrow_store => {
                Some(self.bound_open_ranges(ranges, node, source, type_map, bits))
            }
            other => other,
        };
        const_eval::expression_fits_in_signed_vra_at(
            node,
            site.innermost_loop.as_ref(),
            source,
            &self.current_macros.borrow(),
            bits,
            ranges.as_ref(),
            self.memo.constant(),
        )
    }

    /// Under ISO C's widths an `int` has no width, so a side of its range no
    /// guard bounds runs to the end of `i64`, and the arithmetic over two such
    /// ranges leaves `i64` and gives up (the syntactic fallback that follows
    /// then proves a fit nothing supports). That side is the type's own limit,
    /// whatever width the type has, so it is read as the limit of the
    /// `bits`-wide type the fit is asked of: `x + 1` with `x <= 1000` then
    /// fits (the lower side stays at the type's minimum plus one), where `x +
    /// y` of two unguarded operands, or `x * 2`, still does not on any width.
    fn bound_open_ranges(
        &self,
        ranges: VarRangeMap,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        bits: u32,
    ) -> VarRangeMap {
        if bits == 0 || bits >= 64 {
            return ranges;
        }
        let (low, high) = (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1);
        ranges
            .into_iter()
            .map(|(name, range)| {
                let keep = self.guards_bound_no_wider_than(node, source, type_map, &name, bits);
                let min = data_model::bound_open_bottom(range.min, range.max, low, keep);
                let max = data_model::bound_open_top(range.min, range.max, high, keep);
                (name, const_eval::ValueRange::new(min, max))
            })
            .collect()
    }

    /// Whether every comparison that governs `node` and mentions `var` is
    /// against an operand no wider than `bits`, the checked width, so that
    /// the distance a guard leaves from a type's limit is the checked type's
    /// own. `i < count` bounds `i` below the limit of `count`'s type, which
    /// is `i`'s only if `count` is no wider; an operand this cannot place (a
    /// call, a subscript) is taken as possibly wider.
    fn guards_bound_no_wider_than(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        var: &str,
        bits: u32,
    ) -> bool {
        guard_dominance::comparison_operands_of(var, node, source)
            .iter()
            .all(|operand| {
                self.operand_min_width(operand, source, type_map, 0)
                    .is_some_and(|width| {
                        // An unsigned operand as wide as the checked type
                        // does not promote to it: the comparison converts
                        // the checked variable to unsigned, so a guard
                        // `i < u` leaves `i == INT_MAX` through.
                        width <= bits
                            && (width < bits
                                || !self.operand_is_unsigned(operand, source, type_map, 0))
                    })
            })
    }

    /// Whether `node`, by what it is made of, has an unsigned type: a name,
    /// field or cast of one, a `u`-suffixed constant, or arithmetic with an
    /// unsigned operand. `false` for anything it cannot place.
    fn operand_is_unsigned(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        depth: u32,
    ) -> bool {
        if depth > OPERAND_TYPE_MAX_DEPTH {
            return false;
        }
        let unsigned_type = |t: &str| {
            let typedefs = self.typedef_types.borrow();
            ast_utils::is_unsigned_type(&overflow_helpers::resolve_typedef_chain(t, &typedefs))
        };
        let recurse = |n: Option<Node>| {
            n.is_some_and(|n| self.operand_is_unsigned(&n, source, type_map, depth + 1))
        };
        match node.kind() {
            "parenthesized_expression" => recurse(node.named_child(0)),
            "unary_expression" => recurse(node.child_by_field_name("argument")),
            "number_literal" => get_node_text(node, source)
                .trim_start_matches(|c: char| c != 'u' && c != 'U' && !c.is_alphabetic())
                .to_ascii_lowercase()
                .contains('u'),
            "sizeof_expression" => true,
            "cast_expression" => node
                .child_by_field_name("type")
                .is_some_and(|t| unsigned_type(get_node_text(&t, source))),
            "binary_expression" => {
                recurse(node.child_by_field_name("left"))
                    || recurse(node.child_by_field_name("right"))
            }
            "identifier" => {
                let name = get_node_text(node, source);
                match type_map.declared_type(node, name, source) {
                    Some(declared) => unsigned_type(&declared),
                    None => type_map.get(name).is_some_and(|t| unsigned_type(t)),
                }
            }
            "field_expression" => {
                let sft = self.struct_field_types.borrow();
                ast_utils::resolve_field_expression_type(node, source, type_map, &sft)
                    .is_some_and(|t| unsigned_type(&t))
            }
            _ => false,
        }
    }

    /// The width the data model guarantees the type of `node`, for the
    /// shapes whose type follows from what they are made of: a name, a
    /// constant, a cast, `sizeof`, a field, and arithmetic over them. `None`
    /// for anything else, which a caller must take as possibly wider.
    fn operand_min_width(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        depth: u32,
    ) -> Option<u32> {
        if depth > OPERAND_TYPE_MAX_DEPTH {
            return None;
        }
        let model = self.data_model.get();
        let of_type = |t: &str| -> Option<u32> {
            let typedefs = self.typedef_types.borrow();
            let resolved = overflow_helpers::resolve_typedef_chain(t, &typedefs);
            let base = resolved
                .replace("const", " ")
                .replace("volatile", " ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            model.spelled_width(&base).map(|(_, width)| width.min)
        };
        let recurse = |n: Option<Node>| self.operand_min_width(&n?, source, type_map, depth + 1);
        match node.kind() {
            "parenthesized_expression" => recurse(node.named_child(0)),
            "number_literal" => integer_literal_width(get_node_text(node, source), model),
            "char_literal" => Some(self.promoted_bits()),
            "sizeof_expression" => model.spelled_width("size_t").map(|(_, w)| w.min),
            "cast_expression" => node
                .child_by_field_name("type")
                .and_then(|t| of_type(get_node_text(&t, source))),
            "unary_expression" => recurse(node.child_by_field_name("argument")),
            "binary_expression" => {
                let (l, r) = (
                    recurse(node.child_by_field_name("left"))?,
                    recurse(node.child_by_field_name("right"))?,
                );
                Some(l.max(r))
            }
            "identifier" => {
                let name = get_node_text(node, source);
                match type_map.declared_type(node, name, source) {
                    Some(declared) => of_type(&declared),
                    None => type_map.get(name).and_then(|t| of_type(t)),
                }
            }
            "field_expression" => {
                let sft = self.struct_field_types.borrow();
                ast_utils::resolve_field_expression_type(node, source, type_map, &sft)
                    .and_then(|t| of_type(&t))
            }
            _ => None,
        }
    }

    /// The width the result of `node` must be representable in.
    ///
    /// **Not the operands' width.** C's usual arithmetic conversions promote
    /// everything narrower than `int` before the arithmetic runs, so `char +
    /// char` and `short * short` are 32-bit operations, and no `+`, `-` or
    /// `*` over two promoted narrow operands can leave `int` (the widest such
    /// product, `-32768 * -32768`, is under `INT_MAX`). Taking the operands'
    /// declared 8 or 16 bits inverted the premise in both directions at once:
    /// the fits-check refused to skip provably-safe promoted arithmetic, and
    /// the definite-overflow channel of the provenance gate called `short a =
    /// 32000, b = 1000; a + b` a *certain* overflow.
    ///
    /// What can still lose data is storing that promoted result back into
    /// something narrow -- `short result = data * data`, which is Juliet's
    /// entire CWE-190 `short`/`char` cohort and a real defect. On the letter
    /// of the standard that is a conversion, so INT31-C's; nothing owns it
    /// yet (see the narrow-truncating-store task, which decides the home).
    /// Until something does, INT32-C keeps reporting it, checked against the
    /// destination's width.
    ///
    /// A destination that does not resolve to a narrow integer -- a pointer,
    /// a float, an `int`-or-wider, a name absent from the type map -- gets
    /// [`Self::promoted_bits`], as does every consumer that stores nowhere at
    /// all: a call argument, a comparison, an enclosing expression. Widening
    /// the narrow-destination cases past simple variables and struct fields
    /// (to `buf[i] = a + b`, `*p = a + b`) is deliberately left alone: those
    /// are pervasive in string code, and whether they should fire is the
    /// narrow-truncating-store task's call, not a side effect of this one.
    fn result_width_bits(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) -> u32 {
        self.result_destination_class(node, source, type_map, site)
            .map_or_else(
                || self.promoted_bits(),
                |class| self.stored_type_bits(&class),
            )
    }

    /// Whether the result is stored into a `char` or `short`: the
    /// truncating-store channel. Decided by the destination's type, not its
    /// width -- under ISO C's widths a `short` is as wide as `int`'s guaranteed
    /// minimum, and is still a store that can lose data wherever `int` is
    /// wider.
    fn result_is_narrow_store(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) -> bool {
        matches!(
            self.result_destination_class(node, source, type_map, site)
                .as_deref(),
            Some("char" | "short")
        )
    }

    /// The type class (`classify_declared_type`'s spelling) of what the
    /// result of `node` is stored into, or `None` when it is stored nowhere
    /// narrow (see [`Self::result_width_bits`]). `site` is `node`'s.
    fn result_destination_class(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) -> Option<String> {
        let mut child = *node;
        for parent in site.ancestors() {
            match parent.kind() {
                // Transparent: the value flows straight through.
                "parenthesized_expression" | "comma_expression" => {}
                "cast_expression" => {
                    return parent
                        .child_by_field_name("type")
                        .and_then(|t| self.declared_destination_class(get_node_text(&t, source)));
                }
                "init_declarator" => {
                    if parent.child_by_field_name("value").map(|v| v.id()) != Some(child.id()) {
                        return None;
                    }
                    return self.declarator_destination_class(&parent, source);
                }
                "assignment_expression" => {
                    if parent.child_by_field_name("right").map(|v| v.id()) != Some(child.id()) {
                        return None;
                    }
                    return parent
                        .child_by_field_name("left")
                        .map(|lhs| self.infer_type(&lhs, source, type_map));
                }
                // `return a + b` from a narrow-returning function truncates
                // exactly like a narrow assignment does.
                "return_statement" => {
                    return site
                        .function
                        .and_then(|func| self.declarator_destination_class(&func, source));
                }
                _ => return None,
            }
            child = parent;
        }
        None
    }

    /// Destination class for a node carrying a `type` field alongside a
    /// `declarator` -- a `declaration`'s `init_declarator` (via its parent) or
    /// a `function_definition`. A pointer or array declarator makes the
    /// destination a pointer regardless of the base type, so `char *p = q - 8`
    /// stores into a pointer, not into a `char`.
    fn declarator_destination_class(&self, node: &Node, source: &str) -> Option<String> {
        let declarator_kind = node
            .child_by_field_name("declarator")
            .map(|d| d.kind().to_string())
            .unwrap_or_default();
        if declarator_kind == "pointer_declarator" || declarator_kind == "array_declarator" {
            return None;
        }
        let owner = if node.kind() == "init_declarator" {
            node.parent()?
        } else {
            *node
        };
        owner
            .child_by_field_name("type")
            .and_then(|t| self.declared_destination_class(get_node_text(&t, source)))
    }

    /// Class of a destination spelled as declared type text. A `*` anywhere
    /// in it makes it a pointer, which is no narrow integer.
    fn declared_destination_class(&self, declared_type: &str) -> Option<String> {
        let declared_type = declared_type.trim();
        if declared_type.contains('*') {
            return None;
        }
        Some(self.classify_declared_type(declared_type))
    }

    fn is_unsigned_type(&self, type_str: &str) -> bool {
        type_str == "unsigned"
            || type_str == "size_t"
            || type_str.contains("uint")
            || type_str.starts_with("unsigned ")
            || type_str == "SIZE_MAX"
            || overflow_helpers::is_short_unsigned_typedef(type_str)
            || ast_utils::is_unsigned_type(type_str)
    }

    fn could_be_int_min(&self, node: &Node, source: &str) -> bool {
        let text = get_node_text(node, source);
        text.contains("INT_MIN")
            || (text.starts_with("min") && (text.contains("val") || text.contains("num")))
    }

    /// Check if either operand has a wider-type cast (long long), making overflow impossible.
    fn has_wider_cast(&self, left_text: &str, right_text: &str) -> bool {
        let has_ll = |text: &str| {
            text.contains("long long")
                || text.starts_with("(signed long long)")
                || text.starts_with("(long long)")
                || text.starts_with("(int64_t)")
                || text.starts_with("(int_least64_t)")
        };
        has_ll(left_text) || has_ll(right_text)
    }

    /// Extract operand identifier names from a binary expression node.
    /// Returns a vec of variable names found in the left/right operands.
    fn extract_operand_names(&self, node: &Node, source: &str) -> Vec<String> {
        overflow_helpers::extract_operand_names(node, source)
    }

    /// Opt-in provenance gate.
    ///
    /// Returns true when at least one operand of this arithmetic node derives
    /// from untrusted or unbounded input — a full-range parser (`atoi`,
    /// `strtol`, `rand`, `RAND32`, ...), an environment/IO taint source
    /// (`scanf`, `recv`, `fgets`, ...), a tainted-summary callee return, or a
    /// global written by a tainted function. When this returns false, every
    /// operand is bounded local state (loop counters, register/cursor indices,
    /// struct-field counts, page-size offsets) and the operation is treated as
    /// practically non-overflowing.
    ///
    /// This flips INT32-C from "fire unless proven safe" (opt-out abstract
    /// interpretation) to "fire only when provenance is risky" (opt-in taint),
    /// matching precision-oriented tools (ELAID, the Clang taint checker) and
    /// eliminating the bounded-counter false positives that dominate hardened
    /// codebases such as SQLite.
    ///
    /// Signed width this operation is checked against, matching what each
    /// `check_*` site computes for its VRA check: `min` of the two operand
    /// widths for binary ops, the single operand width for unary/compound ops.
    fn operand_vra_bits(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) -> u32 {
        let ty = |field: &str| {
            node.child_by_field_name(field)
                .map(|n| self.infer_type(&n, source, type_map))
        };
        match node.kind() {
            // A plain binary operation produces a value; what bounds it is
            // where that value is stored, not how wide its operands were
            // declared.
            "binary_expression" => self.result_width_bits(node, source, type_map, site),
            // `-x` writes nothing back: its value has the operand's promoted
            // type, a cast to `long long` included.
            "unary_expression" => self.signed_arith_width_bits(node, source, type_map),
            // A compound assignment or an update operation writes back into
            // its own target, so the target *is* the destination.
            _ => match (ty("left"), ty("argument")) {
                (Some(l), _) => self.stored_type_bits(&l),
                (None, Some(a)) => self.stored_type_bits(&a),
                (None, None) => self.promoted_bits(),
            },
        }
    }

    /// The gate runs in every configuration. When no cross-file context is
    /// present (`function_summaries` empty — a run without `-d`) the
    /// project-local taint channels find nothing to match, but the standard
    /// taint-source names and the value-based VRA-overflow channel still apply,
    /// so such a run reports a subset of what a `-d` run reports rather than
    /// falling back to a louder, unmeasured rule.
    fn has_risky_operand_provenance(
        &self,
        node: &Node,
        source: &str,
        type_map: &FileTypes,
        site: &AncestorFacts,
    ) -> bool {
        // VRA-concrete-overflow channel: a provably-overflowing expression
        // (e.g. INT_MAX + 1, width-sensitive for short/char) is risky regardless
        // of operand provenance. Value-based, so it works without cross-file
        // context too.
        let vra_bits = self.operand_vra_bits(node, source, type_map, site);
        if const_eval::expression_overflows_signed_vra_with(
            node,
            source,
            &self.current_macros.borrow(),
            vra_bits,
            self.value_ranges_at(node, source, type_map).as_ref(),
            self.memo.constant(),
        ) {
            return true;
        }

        let summaries = self.function_summaries.borrow();
        let func = match site.function {
            Some(f) => f,
            None => return true,
        };
        let body = match func.child_by_field_name("body") {
            Some(b) => b,
            None => return true,
        };

        // Compute (once per function) the set of variable names fed from a risky
        // source, memoized by the function node id.
        let func_id = func.id();
        {
            let mut cache = self.risky_vars_cache.borrow_mut();
            cache
                .entry(func_id)
                .or_insert_with(|| int_provenance::collect_risky_vars(&body, &summaries, source));
        }
        let cache = self.risky_vars_cache.borrow();
        let risky_vars = match cache.get(&func_id) {
            Some(s) => s,
            None => return true,
        };
        let global_writers = self.global_writers.borrow();

        // A parameter carries whatever its callers pass, so its provenance is a
        // property of the call sites and needs the reverse call graph. Without
        // cross-file context (`summaries` empty — a run without `-d`) there are
        // no callers to reason from, so the parameter arm stays off and the
        // gate keeps its older, narrower behaviour rather than firing on every
        // parameter it cannot bound.
        {
            let mut cache = self.param_names_cache.borrow_mut();
            cache.entry(func_id).or_insert_with(|| {
                // Every position kept, unnamed ones included: a call site's
                // argument is matched to its parameter by position.
                function_summary::collect_param_names(&func, source)
            });
        }
        let param_names = self.param_names_cache.borrow();
        let param_ctx = match (
            cfg::get_function_name(&func, source),
            param_names.get(&func_id),
        ) {
            (Some(func_name), Some(params)) if !summaries.is_empty() => {
                Some(int_provenance::ParamContext { func_name, params })
            }
            _ => None,
        };

        let mut operands = Vec::new();
        if let Some(l) = node.child_by_field_name("left") {
            operands.push(l);
        }
        if let Some(r) = node.child_by_field_name("right") {
            operands.push(r);
        }
        if let Some(a) = node.child_by_field_name("argument") {
            operands.push(a);
        }

        operands.iter().any(|op| {
            int_provenance::operand_is_risky(
                op,
                risky_vars,
                &summaries,
                &global_writers,
                param_ctx.as_ref(),
                source,
            )
        })
    }

    /// Returns true if this binary_expression is `opaque + small_literal` or
    /// `small_literal + opaque`, where "opaque" is a call_expression or an
    /// identifier whose value comes from a call_expression, AND the callee is
    /// not known to return full-range values.
    ///
    /// Functions like `strlen()` return bounded values where +1 is safe.
    /// Functions like `atoi()` or `rand()` can return any value in the type
    /// range, so their result + small literal is a genuine overflow risk.
    fn is_small_increment_of_opaque(
        node: &Node,
        source: &str,
        summaries: &(impl SummaryLookup + ?Sized),
    ) -> bool {
        if node.kind() != "binary_expression" {
            return false;
        }
        let (left, right) = match (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            (Some(l), Some(r)) => (l, r),
            _ => return false,
        };

        let is_small_literal = |n: &Node| -> bool {
            if n.kind() != "number_literal" {
                return false;
            }
            let text = get_node_text(n, source).trim().to_string();
            text.parse::<u64>().is_ok_and(|v| v <= 10)
        };

        // Resolve the callee function name from a call_expression or an
        // identifier initialized from a call_expression. Returns None if
        // the node is not call-derived.
        let resolve_callee = |n: &Node| -> Option<String> {
            if n.kind() == "call_expression" {
                return n
                    .child_by_field_name("function")
                    .and_then(|f| f.utf8_text(source.as_bytes()).ok())
                    .map(|s| s.trim().to_string());
            }
            if n.kind() == "identifier" {
                let var_name = get_node_text(n, source);
                if let Some(func) = ast_utils::find_containing_function(n) {
                    if let Some(body) = func.child_by_field_name("body") {
                        return overflow_helpers::resolve_identifier_call_name(
                            &body, var_name, source, n,
                        );
                    }
                }
            }
            None
        };

        // Check if either operand is opaque + small literal
        let callee = if is_small_literal(&right) {
            resolve_callee(&left)
        } else if is_small_literal(&left) {
            resolve_callee(&right)
        } else {
            return false; // Neither side is a small literal
        };

        let callee = match callee {
            Some(name) => name,
            None => return false, // Not call-derived, not opaque
        };

        // Known full-range functions: never suppress (atoi, rand, strtol, etc.)
        if std_functions::is_full_range_return_function(&callee) {
            return false;
        }

        // Local function carrying taint (directly or transitively) returns
        // untrusted values; or one with a proven wide return range: don't
        // suppress. Keeps the small-increment heuristic consistent with the
        // provenance gate for cross-function tainted-return data flow.
        if let Some(summary) = summaries.get(&callee) {
            if summary.has_env03_taint_source || summary.returns_tainted {
                return false;
            }
            if let Some(ref return_range) = summary.return_range {
                let signed_danger = i32::MAX as i64 - 10;
                if return_range.max >= signed_danger {
                    return false;
                }
            }
        }

        // Default: suppress (safe for strlen, wcslen, unknown helpers)
        true
    }

    fn contains_arithmetic(&self, expr: &str) -> bool {
        expr.contains('+') || expr.contains('-') || expr.contains('*') || expr.contains('/')
    }

    /// AST dual of [`Self::contains_arithmetic`], used for allocation-size
    /// arguments. A raw text scan cannot tell an arithmetic
    /// operator from a punctuation coincidence: the `->` of a member access
    /// reads as `-`, and the deref in `sizeof *p` reads as `*`. Both spell
    /// a size argument with zero arithmetic in it, and both were flagged as
    /// "contains arithmetic that may overflow".
    ///
    /// Walks the subtree instead and reports only a real operator: a
    /// `binary_expression`, a `unary_expression` negation (`-x` overflows on
    /// `INT_MIN`), or an `update_expression`. A `pointer_expression`'s `*`
    /// is a deref, and a `sizeof` is a compile-time constant whose operand
    /// is unevaluated -- neither can overflow, so `sizeof` is not descended
    /// into at all. Operator set matches `contains_arithmetic`'s (`%`
    /// excluded), plus `<<`: a left shift is a multiplication by `2^k`, and
    /// `a << 24` on a promoted `uint8_t` overflows `int` as `a * 16777216`
    /// does. A shift by an amount that may reach the width is INT34-C's
    /// finding, which reports it, and is not reported here.
    fn node_contains_arithmetic(&self, node: &Node, source: &str) -> bool {
        if node.kind() == "sizeof_expression" {
            return false;
        }
        if matches!(
            node.kind(),
            "binary_expression" | "unary_expression" | "update_expression"
        ) {
            for i in 0..node.child_count() {
                if let Some(child) = node.child(i) {
                    if matches!(
                        get_node_text(&child, source),
                        "+" | "-" | "*" | "/" | "<<" | "++" | "--"
                    ) {
                        return true;
                    }
                }
            }
        }
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                if self.node_contains_arithmetic(&child, source) {
                    return true;
                }
            }
        }
        false
    }

    fn is_constant_expression(&self, expr: &str) -> bool {
        // Check if expression is a constant (literal number or named constant like INT_MAX)
        let trimmed = expr.trim();

        // Numeric literals
        if trimmed
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == '+')
        {
            return true;
        }

        // Named constants
        if trimmed.contains("INT_MAX")
            || trimmed.contains("INT_MIN")
            || trimmed.contains("LONG_MAX")
            || trimmed.contains("LONG_MIN")
            || trimmed.contains("LLONG_MAX")
            || trimmed.contains("LLONG_MIN")
            || trimmed.contains("UINT_MAX")
            || trimmed.contains("SIZE_MAX")
        {
            return true;
        }

        false
    }

    /// Check if a binary expression is inside a for-loop with a small constant bound,
    /// making overflow impossible (e.g., `i * i` where `i < 100`).
    ///
    /// Requires the operation's operands to actually include the loop
    /// variable — a small loop trip count says nothing about the range of
    /// an unrelated value used inside the loop body (e.g. `data * 2` where
    /// `data` comes from external input, inside `for (j = 0; j < 1; j++)`).
    /// Pre-existing gap found while auditing an earlier fix's comment-sanitization
    /// fix here: 18 genuine Juliet overflow/underflow violations (flow
    /// variant 17, for-loop control flow) were only being correctly flagged
    /// because a comment mentioning "LLONG_MAX" (substring-matching
    /// "LONG_MAX") coincidentally tripped the near-limit-value early-return
    /// below on the unsanitized text — not because the heuristic itself
    /// checked operand relevance.
    fn is_in_bounded_for_loop(&self, node: &Node, source: &str) -> bool {
        let mut current = node.parent();
        while let Some(parent) = current {
            if parent.kind() == "for_statement" {
                // Sanitized so a comment/string literal anywhere in the loop
                // (including its body) can't spoof a limit macro and flip
                // this bounded-loop determination.
                let for_text = get_sanitized_node_text(&parent, source);
                // Check that the loop doesn't involve near-limit values
                if for_text.contains("INT_MAX")
                    || for_text.contains("LONG_MAX")
                    || for_text.contains("INT_MIN")
                    || for_text.contains("LONG_MIN")
                {
                    return false;
                }
                // Heuristic: if the for-loop condition contains a small numeric bound
                // (< 4 digits), the loop variable won't overflow in typical arithmetic
                // — but only when the flagged operation actually operates on that
                // loop variable (not an unrelated value merely used inside the loop).
                if let Some(condition) = parent.child_by_field_name("condition") {
                    let cond_text = get_node_text(&condition, source);
                    // Look for patterns like "i < 100" or "i <= 999"
                    let bound_re = cond_text
                        .split(|c: char| !c.is_ascii_digit())
                        .filter(|s| !s.is_empty())
                        .any(|num| {
                            num.len() <= 4
                                && num.parse::<i64>().is_ok_and(|n| (0..=10000).contains(&n))
                        });
                    if bound_re {
                        let loop_vars = self.extract_operand_names(&condition, source);
                        let op_vars = self.extract_operand_names(node, source);
                        if op_vars.iter().any(|v| loop_vars.contains(v)) {
                            return true;
                        }
                    }
                }
                return false;
            }
            if parent.kind() == "function_definition" {
                break;
            }
            current = parent.parent();
        }
        false
    }

    fn is_in_safe_for_loop(&self, node: &Node, source: &str) -> bool {
        // Walk up the tree to see if this node is in a for_statement
        // Only consider it safe if the loop has clear small bounds
        let mut current = node.parent();
        while let Some(parent) = current {
            if parent.kind() == "for_statement" {
                // Check if this is a typical safe for loop (starting from 0 or small value)
                // by looking at the initializer
                if let Some(initializer) = parent.child_by_field_name("initializer") {
                    // Convert initializer to text and check if it's safe
                    // Safe patterns: i = 0, i = 1, etc. (small constants)
                    // Unsafe patterns: i = INT_MAX - 2, etc.
                    let init_text = get_node_text(&initializer, source);
                    if init_text.contains("INT_MAX")
                        || init_text.contains("LONG_MAX")
                        || init_text.contains("INT_MIN")
                        || init_text.contains("LONG_MIN")
                    {
                        return false; // Unsafe - loop starts near limits
                    }
                    return true; // Safe - typical for loop
                }
            }
            // Stop at function boundary
            if parent.kind() == "function_definition" {
                break;
            }
            current = parent.parent();
        }
        false
    }

    fn has_overflow_check_addition(&self, node: &Node, source: &str) -> bool {
        // First check the immediate surrounding context (parent/grandparent) — strict pattern
        if self.has_surrounding_check(node, source, &["INT_MAX", "INT_MIN", " - ", " > ", " < "]) {
            return true;
        }

        // Check for any signed limit macro with a comparison operator in the function.
        // Relaxed from requiring ALL of [INT_MAX, INT_MIN, " - ", " > ", " < "] to
        // requiring any limit macro + comparison — handles CHAR_MAX, SHRT_MAX, etc.
        // The scoped check (guard_keywords + operand match) ensures precision.
        self.has_function_level_overflow_check(node, source, &[" > "])
            || self.has_function_level_overflow_check(node, source, &[" < "])
            || self.has_function_level_overflow_check(node, source, &[" >= "])
            || self.has_function_level_overflow_check(node, source, &[" <= "])
            || guard_dominance::has_dominating_limit_guard(node, node, source)
    }

    fn has_overflow_check_subtraction(&self, node: &Node, source: &str) -> bool {
        // First check the immediate surrounding context (parent/grandparent)
        if self.has_surrounding_check(node, source, &["INT_MAX", "INT_MIN", " + ", " > ", " < "]) {
            return true;
        }

        // Then check the broader function context for overflow checks
        self.has_function_level_overflow_check(
            node,
            source,
            &["INT_MAX", "INT_MIN", " + ", " > ", " < "],
        ) || guard_dominance::has_dominating_limit_guard(node, node, source)
    }

    fn has_overflow_check_multiplication(&self, node: &Node, source: &str) -> bool {
        // Check for multiplication overflow patterns:
        // 1. if (a > INT_MAX / b) - division-based check
        // 2. Complex checks with INT_MAX/INT_MIN and division
        if self.has_surrounding_check(node, source, &["INT_MAX", " / "])
            || self.has_surrounding_check(node, source, &["INT_MIN", " / "])
            || self.has_surrounding_check(node, source, &["LONG_MAX", " / "])
            || self.has_surrounding_check(node, source, &["LONG_MIN", " / "])
        {
            return true;
        }

        // Function-level checks
        if self.has_function_level_patterns_any(node, source, &["INT_MAX", " / "])
            || self.has_function_level_patterns_any(node, source, &["INT_MIN", " / "])
            || self.has_function_level_patterns_any(node, source, &["LONG_MAX", " / "])
            || self.has_function_level_patterns_any(node, source, &["LONG_MIN", " / "])
        {
            return true;
        }

        guard_dominance::has_dominating_limit_guard(node, node, source)
    }

    /// Whether the ranges of `left / right` rule out the one division that
    /// overflows, the type's minimum divided by -1: the dividend cannot be
    /// that minimum (`INT_MAX / b`, a constant or a range above it), or the
    /// divisor cannot be -1 (`INT_MIN / a` where `a > 0` holds).
    fn division_cannot_overflow(
        &self,
        node: &Node,
        left: &Node,
        right: &Node,
        source: &str,
        type_map: &FileTypes,
    ) -> bool {
        let bits = self.signed_arith_width_bits(node, source, type_map);
        let min = if bits >= 64 {
            i64::MIN
        } else {
            -(1i64 << (bits - 1))
        };
        let macros = self.current_macros.borrow();
        let ranges = self
            .value_ranges_at(node, source, type_map)
            .unwrap_or_default();
        let dividend_above_min = const_eval::try_evaluate_range(left, source, &macros, &ranges)
            .is_some_and(|l| l.min > min);
        let divisor_not_minus_one = || {
            const_eval::try_evaluate_range(right, source, &macros, &ranges)
                .is_some_and(|r| r.min > -1 || r.max < -1)
        };
        dividend_above_min || divisor_not_minus_one()
    }

    fn has_division_overflow_check(&self, node: &Node, source: &str) -> bool {
        // Check for INT_MIN/-1 or LONG_MIN/-1 or LLONG_MIN/-1 division overflow checks
        if self.has_surrounding_check(node, source, &["INT_MIN", " == ", " -1"])
            || self.has_surrounding_check(node, source, &["LONG_MIN", " == ", " -1"])
            || self.has_surrounding_check(node, source, &["LLONG_MIN", " == ", " -1"])
        {
            return true;
        }

        self.has_function_level_patterns_any(node, source, &["INT_MIN", " == ", " -1"])
            || self.has_function_level_patterns_any(node, source, &["LONG_MIN", " == ", " -1"])
            || self.has_function_level_patterns_any(node, source, &["LLONG_MIN", " == ", " -1"])
    }

    fn has_modulo_overflow_check(&self, node: &Node, source: &str) -> bool {
        // Check for INT_MIN%- 1 or LONG_MIN%-1 or LLONG_MIN%-1 modulo overflow checks
        if self.has_surrounding_check(node, source, &["INT_MIN", " == ", " -1"])
            || self.has_surrounding_check(node, source, &["LONG_MIN", " == ", " -1"])
            || self.has_surrounding_check(node, source, &["LLONG_MIN", " == ", " -1"])
        {
            return true;
        }

        self.has_function_level_patterns_any(node, source, &["INT_MIN", " == ", " -1"])
            || self.has_function_level_patterns_any(node, source, &["LONG_MIN", " == ", " -1"])
            || self.has_function_level_patterns_any(node, source, &["LLONG_MIN", " == ", " -1"])
    }

    fn has_negation_overflow_check(&self, node: &Node, source: &str) -> bool {
        // Check for negation of INT_MIN, LONG_MIN, or LLONG_MIN
        if self.has_surrounding_check(node, source, &["INT_MIN", " == "])
            || self.has_surrounding_check(node, source, &["LONG_MIN", " == "])
            || self.has_surrounding_check(node, source, &["LLONG_MIN", " == "])
        {
            return true;
        }

        self.has_function_level_patterns_any(node, source, &["INT_MIN", " == "])
            || self.has_function_level_patterns_any(node, source, &["LONG_MIN", " == "])
            || self.has_function_level_patterns_any(node, source, &["LLONG_MIN", " == "])
    }

    fn has_shift_overflow_check(&self, node: &Node, source: &str) -> bool {
        // Check for left shift overflow patterns:
        // Complete check requires BOTH:
        // 1. Shift amount validation AND value range check
        // 2. Value range check: a > (INT_MAX >> b) or similar with LONG_MAX

        // Check for value range pattern (most comprehensive)
        if self.has_surrounding_check(node, source, &["LONG_MAX", " >> "])
            || self.has_surrounding_check(node, source, &["INT_MAX", " >> "])
        {
            return true;
        }

        if self.has_function_level_patterns_any(node, source, &["LONG_MAX", " >> "])
            || self.has_function_level_patterns_any(node, source, &["INT_MAX", " >> "])
        {
            return true;
        }

        // Only accept PRECISION if it's combined with value range checks
        // (PRECISION alone is insufficient - see wiki_noncompliant_6)
        if (self.has_surrounding_check(node, source, &["PRECISION"])
            || self.has_function_level_patterns_any(node, source, &["PRECISION"]))
            && (self.has_function_level_patterns_any(node, source, &[" >> "])
                || self.has_function_level_patterns_any(node, source, &[" < ", "sizeof"]))
        {
            return false; // PRECISION + shift amount check only is insufficient
        }

        // sizeof-based complete checks
        self.has_surrounding_check(node, source, &[" < ", "sizeof", "* 8"])
    }

    fn has_overflow_check_compound(&self, node: &Node, source: &str) -> bool {
        if self.has_surrounding_check(node, source, &["if", "INT_MAX", "INT_MIN"]) {
            return true;
        }
        self.has_function_level_overflow_check(node, source, &["if", "INT_MAX", "INT_MIN"])
    }

    fn has_overflow_check_update(&self, node: &Node, source: &str) -> bool {
        // For increment: check if value == INT_MAX
        // For decrement: check if value == INT_MIN
        // We need to detect EITHER check, not both
        if self.has_surrounding_check(node, source, &["if", "INT_MAX", " == "])
            || self.has_surrounding_check(node, source, &["if", "INT_MIN", " == "])
        {
            return true;
        }

        self.has_function_level_patterns_any(node, source, &["if", "INT_MAX", " == "])
            || self.has_function_level_patterns_any(node, source, &["if", "INT_MIN", " == "])
    }

    fn has_allocation_overflow_check(&self, node: &Node, source: &str) -> bool {
        // The text form demands "SIZE_MAX", " / " and " > " all with their
        // surrounding spaces, so `count > SIZE_MAX/sizeof(int)` -- the exact
        // idiom it exists to honour -- did not match. The dominance form is
        // spacing- and order-insensitive and also sees the guard as an `&&`
        // conjunct or an earlier `if`.
        self.has_surrounding_check(node, source, &["SIZE_MAX", " / ", " > ", "if"])
            || guard_dominance::has_dominating_limit_guard(node, node, source)
    }

    fn has_memory_function_overflow_check(&self, node: &Node, source: &str) -> bool {
        self.has_surrounding_check(node, source, &["SIZE_MAX", " > ", "if"])
            || guard_dominance::has_dominating_limit_guard(node, node, source)
    }

    /// Check if the function containing this node has overflow checking code (all patterns must match).
    /// Scoped to operands: requires at least one operand name from the flagged expression to appear
    /// near the overflow guard pattern, preventing one variable's check from suppressing another's.
    fn has_function_level_overflow_check(
        &self,
        node: &Node,
        source: &str,
        patterns: &[&str],
    ) -> bool {
        self.has_function_level_overflow_check_scoped(node, source, patterns)
    }

    /// Check if the function containing this node has overflow checking code (all patterns must match).
    /// Variant used when operand names are not applicable (e.g., compound assignments).
    fn has_function_level_patterns_any(
        &self,
        node: &Node,
        source: &str,
        patterns: &[&str],
    ) -> bool {
        self.has_function_level_overflow_check_scoped(node, source, patterns)
    }

    /// Core operand-scoped function-level overflow check.
    /// Checks that:
    /// 1. All the given patterns exist in the function (e.g., "INT_MAX", " - ")
    /// 2. At least one operand from the flagged expression appears in a line that
    ///    also contains at least one of the overflow-guard keywords (INT_MAX, INT_MIN, etc.)
    fn has_function_level_overflow_check_scoped(
        &self,
        node: &Node,
        source: &str,
        patterns: &[&str],
    ) -> bool {
        let Some(func_text) = self.enclosing_function_text(node, source) else {
            return false;
        };

        // First: do the patterns even exist in this function?
        if !patterns.iter().all(|p| func_text.contains(p)) {
            return false;
        }

        // Collecting the operand names walks the whole operation, so it
        // waits until the patterns are found.
        let operand_names = self.extract_operand_names(node, source);

        // If we have no operand names to scope against, fall back to
        // the old behavior (patterns found anywhere in the function)
        if operand_names.is_empty() {
            return true;
        }

        // The overflow-guard keywords we look for near operand names
        let guard_keywords = [
            "INT_MAX",
            "INT_MIN",
            "LONG_MAX",
            "LONG_MIN",
            "LLONG_MAX",
            "LLONG_MIN",
            "UINT_MAX",
            "SIZE_MAX",
            "CHAR_MAX",
            "CHAR_MIN",
            "SCHAR_MAX",
            "SCHAR_MIN",
            "SHRT_MAX",
            "SHRT_MIN",
        ];

        // Search for lines that contain an overflow guard keyword AND
        // at least one operand name from the flagged expression.
        func_text.lines().any(|line| {
            let trimmed = line.trim();
            guard_keywords.iter().any(|kw| trimmed.contains(kw))
                && operand_names
                    .iter()
                    .any(|name| self.contains_word(trimmed, name))
        })
    }

    /// The sanitized text of the innermost function enclosing `node`,
    /// memoized per function so a comment/string literal elsewhere in the
    /// function can't spoof an overflow-guard pattern and silently suppress
    /// a real violation. Inside the candidate loop that function is the
    /// candidate's, which the walk carried down and [`Self::check_node`]
    /// stored the text of; climbing `Node::parent()` to it from every
    /// candidate instead cost the cube of a long sum's length.
    fn enclosing_function_text(&self, node: &Node, source: &str) -> Option<std::rc::Rc<str>> {
        if let Some(function) = self.memo.function() {
            return function.and_then(|id| self.function_text_cache.borrow().get(&id).cloned());
        }
        let mut current = node.parent();
        while let Some(parent) = current {
            if parent.kind() == "function_definition" {
                return Some(self.function_text(&parent, source));
            }
            current = parent.parent();
        }
        None
    }

    /// [`get_sanitized_node_text`] of `function`, memoized by node id.
    fn function_text(&self, function: &Node, source: &str) -> std::rc::Rc<str> {
        self.function_text_cache
            .borrow_mut()
            .entry(function.id())
            .or_insert_with(|| get_sanitized_node_text(function, source).into())
            .clone()
    }

    /// Check if `text` contains `word` as a whole word (not a substring of another identifier).
    fn contains_word(&self, text: &str, word: &str) -> bool {
        overflow_helpers::contains_word(text, word)
    }

    /// Check if the arithmetic node is inside a block guarded by a type-limit bounds check.
    /// Walks up ancestors (up to 15 levels) looking for an `if_statement` whose condition
    /// references a signed type-limit macro AND at least one operand of the arithmetic.
    fn is_inside_bounds_checked_block(
        &self,
        node: &Node,
        source: &str,
        site: &AncestorFacts,
    ) -> bool {
        const SIGNED_LIMIT_MACROS: &[&str] = &[
            "INT_MAX",
            "INT_MIN",
            "LONG_MAX",
            "LONG_MIN",
            "LLONG_MAX",
            "LLONG_MIN",
            "CHAR_MAX",
            "CHAR_MIN",
            "SCHAR_MAX",
            "SCHAR_MIN",
            "SHRT_MAX",
            "SHRT_MIN",
        ];

        // The operation's operand names, read only when a guard names a
        // limit: collecting them walks the whole operation.
        let op_names = std::cell::OnceCell::new();
        let op_names = || op_names.get_or_init(|| self.extract_operand_names(node, source));
        for parent in site.near.iter().map_while(|p| *p) {
            if parent.kind() == "function_definition" {
                break;
            }
            if matches!(
                parent.kind(),
                "if_statement" | "while_statement" | "for_statement"
            ) {
                if let Some(condition) = parent.child_by_field_name("condition") {
                    let cond_text = get_node_text(&condition, source);
                    let has_limit = SIGNED_LIMIT_MACROS
                        .iter()
                        .any(|m| self.contains_word(cond_text, m));
                    if has_limit {
                        if op_names().is_empty() {
                            return true;
                        }
                        if op_names()
                            .iter()
                            .any(|name| self.contains_word(cond_text, name))
                        {
                            return true;
                        }
                    }
                    // For while/for: check if the loop-bounded variable is the
                    // same as the operation's target variable. E.g., `while (attempts < MAX)`
                    // bounds `attempts`, so `attempts++` is safe, but `sum += x` is not.
                    if matches!(parent.kind(), "while_statement" | "for_statement") {
                        let bounded_vars = self.extract_loop_bounded_vars(&condition, source);
                        if let Some(target) = self.extract_mutation_target(node, source) {
                            if bounded_vars.contains(&target) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    /// Extract the target variable of a mutation operation.
    /// For `x += y` → "x", for `x++` → "x", for `a * b` → None (not a mutation).
    fn extract_mutation_target(&self, node: &Node, source: &str) -> Option<String> {
        match node.kind() {
            "augmented_assignment_expression" | "assignment_expression" => {
                if let Some(left) = node.child_by_field_name("left") {
                    if left.kind() == "identifier" {
                        let name = get_node_text(&left, source);
                        if !name.is_empty() {
                            return Some(name.to_string());
                        }
                    }
                }
                None
            }
            "update_expression" => {
                if let Some(arg) = node.child_by_field_name("argument") {
                    if arg.kind() == "identifier" {
                        let name = get_node_text(&arg, source);
                        if !name.is_empty() {
                            return Some(name.to_string());
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Extract variable names that are bounded by comparison operators in a
    /// loop condition. E.g., `i < N` → ["i"], `attempts < MAX && ret != 0` → ["attempts"].
    fn extract_loop_bounded_vars(&self, condition: &Node, source: &str) -> Vec<String> {
        let cond_text = get_node_text(condition, source);
        // Strip outer parens
        let cond_text = cond_text
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(cond_text);
        let mut vars = Vec::new();
        // Split on && to handle compound conditions
        for part in cond_text.split("&&") {
            let part = part.trim();
            // Look for `var < expr`, `var <= expr`, `var > expr`, `var >= expr`
            for op in &["<=", ">=", "<", ">"] {
                if let Some(pos) = part.find(op) {
                    let left = part[..pos].trim();
                    let right = part[pos + op.len()..].trim();
                    // Left-side bounded: `var < BOUND`
                    if matches!(*op, "<" | "<=") && is_simple_c_identifier(left) {
                        vars.push(left.to_string());
                    }
                    // Right-side bounded: `BOUND > var`
                    if matches!(*op, ">" | ">=") && is_simple_c_identifier(right) {
                        vars.push(right.to_string());
                    }
                    break; // Only match first operator per sub-expression
                }
            }
        }
        vars
    }

    fn has_surrounding_check(&self, node: &Node, source: &str, patterns: &[&str]) -> bool {
        if let Some(parent) = node.parent() {
            if let Some(grandparent) = parent.parent() {
                // Sanitizing only blanks bytes to spaces, so a pattern with
                // no space in it that the raw text lacks, the sanitized text
                // lacks too. Checking that first skips the sanitizing walk
                // of the whole context for nearly every operator, which on a
                // long sum cost the square of its length.
                let raw = get_node_text(&grandparent, source);
                if patterns
                    .iter()
                    .any(|pattern| !pattern.contains(' ') && !raw.contains(pattern))
                {
                    return false;
                }
                // Sanitized so a comment/string literal in the surrounding
                // context can't spoof an overflow-guard pattern and
                // silently suppress a real violation.
                let context = get_sanitized_node_text(&grandparent, source);
                return patterns.iter().all(|pattern| context.contains(pattern));
            }
        }
        false
    }

    fn get_operator(&self, node: &Node, source: &str) -> Option<String> {
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                let text = get_node_text(&child, source);
                if matches!(text, "+" | "-" | "*" | "/" | "%" | "<<" | ">>") {
                    return Some(text.to_string());
                }
            }
        }
        None
    }

    fn get_assignment_operator(&self, node: &Node, source: &str) -> Option<String> {
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                let text = get_node_text(&child, source);
                if matches!(text, "+=" | "-=" | "*=" | "/=" | "%=" | "<<=" | ">>=") {
                    return Some(text.to_string());
                }
            }
        }
        None
    }

    fn get_unary_operator(&self, node: &Node, source: &str) -> Option<String> {
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                let text = get_node_text(&child, source);
                if matches!(text, "-" | "+" | "!" | "~") {
                    return Some(text.to_string());
                }
            }
        }
        None
    }

    fn get_update_operator(&self, node: &Node, source: &str) -> String {
        overflow_helpers::get_update_operator(node, source)
    }
}

fn is_simple_c_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Whether every value stored into the local variable or parameter `var`
/// has a type whose values its own type holds (`values_of`,
/// [`absolute_value::IntegerValues::fit_in`]): a parameter's incoming value,
/// its initializer, and each assignment to the object it names, resolved by
/// declaration (ADR-0006), in its function. False for a variable whose
/// address is taken, which a callee may write, for one declared outside a
/// function, and where a type is not known.
fn stores_hold_type(
    var: &Node,
    source: &str,
    values_of: &dyn Fn(&Node) -> Option<absolute_value::IntegerValues>,
) -> bool {
    let name = get_node_text(var, source);
    let Some(own) = values_of(var) else {
        return false;
    };
    let holds = |from: absolute_value::IntegerValues, to: absolute_value::IntegerValues| {
        from == to || from.fit_in(to)
    };
    // A cast is a conversion as much as the store is: `x = (int)u` takes
    // `u`'s value, whatever `int` makes of it.
    let fits = |value: &Node| {
        let mut node = *value;
        let mut to = own;
        loop {
            let Some(values) = values_of(&node) else {
                return false;
            };
            if !holds(values, to) {
                return false;
            }
            match node.kind() {
                "parenthesized_expression" => match node.named_child(0) {
                    Some(inner) => node = inner,
                    None => return true,
                },
                "cast_expression" => match node.child_by_field_name("value") {
                    Some(inner) => {
                        to = values;
                        node = inner;
                    }
                    None => return false,
                },
                _ => return true,
            }
        }
    };
    let Some((declaration, declarator)) =
        ast_utils::resolve_identifier_declarator(var, name, source)
    else {
        return false;
    };
    let Some(function) =
        ast_utils::ancestors(&declaration).find(|n| n.kind() == "function_definition")
    else {
        return false;
    };
    let same_object = |ident: &Node| {
        get_node_text(ident, source) == name
            && ast_utils::resolve_identifier_declarator(ident, name, source)
                .is_some_and(|(_, d)| d.id() == declarator.id())
    };
    fn bare(mut n: Node<'_>) -> Node<'_> {
        while n.kind() == "parenthesized_expression" {
            match n.named_child(0) {
                Some(inner) => n = inner,
                None => break,
            }
        }
        n
    }
    let initializer = ast_utils::ancestors(&declarator)
        .take_while(|n| n.id() != declaration.id())
        .chain(std::iter::once(declarator))
        .find(|n| n.kind() == "init_declarator")
        .and_then(|d| d.child_by_field_name("value"));
    if initializer.is_some_and(|value| !fits(&value)) {
        return false;
    }
    let nodes = ["assignment_expression", "pointer_expression"]
        .into_iter()
        .flat_map(|kind| lang_parsing_substrate::query::find_descendants_of_kind(function, kind));
    for node in nodes {
        match node.kind() {
            "assignment_expression" => {
                let target = node.child_by_field_name("left").map(bare);
                if target.is_some_and(|t| t.kind() == "identifier" && same_object(&t))
                    && !node.child_by_field_name("right").is_some_and(|r| fits(&r))
                {
                    return false;
                }
            }
            _ => {
                let address = node
                    .child_by_field_name("operator")
                    .is_some_and(|op| get_node_text(&op, source) == "&");
                let operand = node.child_by_field_name("argument").map(bare);
                if address && operand.is_some_and(|o| o.kind() == "identifier" && same_object(&o)) {
                    return false;
                }
            }
        }
    }
    true
}

/// The variable `argument`, the argument of a call of the library's
/// `abs`, `labs` or `llabs` (`function_name`), passes to the parameter with
/// its value unchanged: through parentheses and casts each of which holds
/// every value it receives, to a parameter type that holds them too (its
/// own type, or one [`absolute_value::IntegerValues::fit_in`]), so a guard on the variable
/// is a guard on the parameter. `None` for any other argument, and for a
/// variable of no known integer type.
fn abs_operand_reaching_unchanged<'t>(
    argument: Node<'t>,
    source: &str,
    function_name: &str,
    env: &TypeEnv,
) -> Option<Node<'t>> {
    let rank = absolute_value::parameter_rank(function_name)?;
    let (operand, casts) = absolute_value::peel_casts(argument)?;
    if operand.kind() != "identifier" {
        return None;
    }
    let values_of = |node: &Node| {
        expr_type::expr_type(node, source, env)
            .and_then(|ty| absolute_value::IntegerValues::of(&ty, env.model))
    };
    // A type holds its own values, whatever widths the model leaves open.
    let keeps = |from: absolute_value::IntegerValues, to| from == to || from.fit_in(to);
    let mut values = values_of(&operand)?;
    for cast in casts.iter().rev() {
        let to = values_of(cast)?;
        if !keeps(values, to) {
            return None;
        }
        values = to;
    }
    let parameter = absolute_value::IntegerValues::signed_of_rank(rank, env.model);
    keeps(values, parameter).then_some(operand)
}

/// Whether `argument`, the argument of a call of the library's `abs`,
/// `labs` or `llabs` (`function_name`), can never be the most negative
/// value of the function's parameter type, `int`, `long` or `long long`
/// (C11 7.22.6.1), whose absolute value is not representable. The argument
/// converts to that type at the call whatever it was cast to, so
/// `abs((long)x)` passes `x`'s value back to `int`, `INT_MIN` included: a
/// cast helps only by what it lets through. The values are followed from
/// the operand's type through each cast, innermost first: a cast that
/// holds every value it receives keeps them, and one that does not may
/// yield any value of its own type
/// ([`absolute_value::IntegerValues::fit_in`]). They exclude the
/// parameter's minimum when the widest their type may be is below the
/// narrowest the parameter may be, on every implementation the data model
/// allows. An operand of no known type that no cast narrows is not known
/// to exclude it.
fn abs_argument_excludes_minimum(
    argument: Node,
    source: &str,
    function_name: &str,
    env: &TypeEnv,
) -> bool {
    let Some(parameter_rank) = absolute_value::parameter_rank(function_name) else {
        return false;
    };
    let Some((operand, casts)) = absolute_value::peel_casts(argument) else {
        return false;
    };
    let values_of = |node: &Node| {
        expr_type::expr_type(node, source, env)
            .and_then(|ty| absolute_value::IntegerValues::of(&ty, env.model))
    };
    let mut values = values_of(&operand);
    for cast in casts.iter().rev() {
        let Some(to) = values_of(cast) else {
            return false;
        };
        if !values.is_some_and(|v| v.fit_in(to)) {
            values = Some(to);
        }
    }
    let parameter = absolute_value::IntegerValues::signed_of_rank(parameter_rank, env.model);
    values.is_some_and(|v| v.exclude_minimum_of(parameter))
}
