// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

use super::super::{CertRule, RuleViolation};
use crate::analyze::check_macros::{MacroDefinition, ObjectMacroTimeline};
use crate::analyze::const_eval;
use crate::analyze::context::ProjectContext;
use crate::analyze::context::ScopedTable;
use crate::analyze::function_summary::{self, FunctionSummary};
use crate::analyze::macro_expand::FunctionMacro;
use crate::analyze::macro_gaps;
use crate::analyze::noreturn::ByNoreturnTrust;
use crate::analyze::points_to::{lvalue_of, resolve_canonical, AliasMap, LValue};
use crate::manifest::Severity;
use crate::settings::AnalysisSettings;
use crate::utility::cert_c::ast_utils::{self, get_node_text};
use crate::utility::cert_c::call_roles;
use crate::utility::cert_c::clearing_extent::cleared_extent;
use crate::utility::cert_c::guard_dominance;
use crate::utility::cert_c::node_children::NodeChildren;
use crate::utility::cert_c::overflow_helpers;
use lang_parsing_substrate::query;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use tree_sitter::Node;

#[derive(Default)]
pub struct Mem30C {
    /// Cross-file function-like macro definitions (from the prescan / macro
    /// engine). Used to recognize "safe free" macros that free AND null their
    /// argument (e.g. curl `Curl_safefree`).
    function_macros: RefCell<Arc<HashMap<String, FunctionMacro>>>,
    /// Cross-file function summaries from prescan: which arguments a callee's
    /// body releases (`unconditional_frees_params`), and whether it follows
    /// realloc's contract (`reallocates_first_param`). A callee's name is not
    /// evidence of either -- hostap's `plink_free_count` is a pure counter.
    function_summaries: RefCell<ScopedTable<FunctionSummary>>,
    /// Project-wide `#define ALIAS target` map, merged in `check` with this
    /// file's own, so `mbedtls_free(p)` dispatches as the literal `free` it
    /// expands to.
    project_aliases: RefCell<Arc<HashMap<String, String>>>,
    /// Every live target of each project alias
    /// (`ProjectContext::macro_alias_alternatives`): a name that is `free`
    /// or `realloc` in one build dispatches as that call.
    project_alias_alternatives: RefCell<Arc<HashMap<String, Vec<String>>>>,
    /// Function-like macros the prescan found defined more than one way in a
    /// single file under conditions the platform profile cannot settle
    /// (`macro_gaps::MacroGapKind::AmbiguousDefinition`). Merged in `check`
    /// with this file's own; see `MemoryAnalyzer::ambiguous_macros`.
    project_ambiguous_macros: RefCell<Arc<HashSet<String>>>,
    /// Cross-file noreturn function names from the prescan, unioned in
    /// `check` with this file's own declarations and the stdlib set, so a
    /// branch ending in `exit(1)` or a project `fatal()` is known to have
    /// no successor. Held under each noreturn setting (`ByNoreturnTrust`);
    /// `settings` picks one.
    noreturn_functions: RefCell<ByNoreturnTrust<Arc<HashSet<String>>>>,
    /// The run's policy and environment settings.
    settings: RefCell<Arc<AnalysisSettings>>,
    /// Typedefs that hide a pointer, and the project-wide one-level typedef
    /// alias map. Both feed `arg_can_be_freed`, which must not read a
    /// pointer-hiding alias (`client`, `LPPOINT`) as a non-pointer and drop a
    /// real free on the name-heuristic path.
    pointer_typedef_names: RefCell<Arc<HashSet<String>>>,
    project_typedef_types: RefCell<Arc<HashMap<String, String>>>,
    /// Project-wide `#define NAME value` / enumerator values, merged in
    /// `check` with this file's own, so two constant names an `if` compares
    /// a value against are told apart by VALUE where the value is known:
    /// `x == A` and `x == B` partition nothing if both are 1.
    project_macros: RefCell<Arc<const_eval::MacroConstantMap>>,
    /// Every `#define` of every scanned file and header
    /// (`ProjectContext::macro_definitions`): an object-like macro a header
    /// defines (`#define HADVQ (q++)`) steps what it writes in a file that
    /// neither defines nor undefines the name.
    project_macro_definitions: RefCell<Arc<HashMap<String, Vec<MacroDefinition>>>>,
}

impl Mem30C {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CertRule for Mem30C {
    fn reads_header_facts(&self) -> bool {
        true
    }

    fn rule_id(&self) -> &'static str {
        "MEM30-C"
    }

    fn description(&self) -> &'static str {
        "Do not access freed memory"
    }

    fn severity(&self) -> Severity {
        Severity::Critical
    }

    fn cert_id(&self) -> &'static str {
        "MEM30-C"
    }

    fn set_analysis_settings(&self, settings: &Arc<AnalysisSettings>) {
        *self.settings.borrow_mut() = Arc::clone(settings);
    }

    fn set_project_context(&self, context: &ProjectContext) {
        *self.function_macros.borrow_mut() = context.function_macros.clone();
        *self.function_summaries.borrow_mut() = context.function_summaries.clone();
        *self.project_aliases.borrow_mut() = context.macro_aliases.clone();
        *self.project_alias_alternatives.borrow_mut() = context.macro_alias_alternatives.clone();
        *self.noreturn_functions.borrow_mut() = context.noreturn_functions.clone();
        *self.pointer_typedef_names.borrow_mut() = context.pointer_typedef_names.clone();
        *self.project_typedef_types.borrow_mut() = context.typedef_types.clone();
        *self.project_macros.borrow_mut() = context.macro_constants.clone();
        *self.project_macro_definitions.borrow_mut() = context.macro_definitions.clone();
        *self.project_ambiguous_macros.borrow_mut() = Arc::new(
            context
                .macro_gaps
                .iter()
                .filter(|g| g.kind == macro_gaps::MacroGapKind::AmbiguousDefinition)
                .map(|g| g.name.clone())
                .collect(),
        );
    }

    fn set_visible_types(&self, types: &crate::analyze::context::VisibleTypes) {
        *self.project_typedef_types.borrow_mut() = types.typedef_types.clone();
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // First pass: collect global variable information and cross-function patterns
        let mut global_tracker = GlobalTracker::new();
        global_tracker.scan_for_globals(node, source);
        global_tracker.scan_functions(node, source);

        // Check for cross-function violations
        global_tracker.check_cross_function_violations(node, source, &mut violations);

        // Precompute "safe free" macros invoked in this file: function-like
        // macros that free AND null their argument (e.g. curl Curl_safefree).
        // MEM30 already treats them as a free (name contains FREE) but cannot
        // see the `= NULL`; this lets the analyzer clear the freed state.
        // Phase 2c-iii of docs/design/macro-expansion.md.
        //
        // The table is the project prescan's merged with this file's own
        // definitions (per-file wins, as INT34-C/PRE31-C do). A scan with no
        // `-d` has no prescan table at all, so a macro defined in the scanned
        // file itself was invisible and every later `free(p)` after
        // `my_safefree(p)` was reported as a double-free (the follow-up to
        // MEM31-C ownership an earlier fix). Collecting from the file is one AST
        // walk; the old "skip when the prescan table is empty" shortcut is
        // what hid the macro.
        let (macro_null_params, macro_only_null_params, macro_clear_params, function_macros) = {
            let mut macros = HashMap::clone(&self.function_macros.borrow());
            macros.extend(crate::analyze::macro_expand::collect_function_macros(
                node, source,
            ));
            let mut invoked = HashSet::new();
            collect_invoked_macro_names(node, source, &macros, &mut invoked);
            let mut nulls: HashMap<String, Vec<usize>> = HashMap::new();
            let mut only_nulls: HashMap<String, Vec<usize>> = HashMap::new();
            let mut clears: HashMap<String, Vec<usize>> = HashMap::new();
            for name in invoked {
                let idx = crate::analyze::macro_expand::macro_nulls_param_indices(
                    &macros,
                    &name,
                    crate::analyze::macro_expand::Live::All,
                );
                if !idx.is_empty() {
                    nulls.insert(name.clone(), idx);
                }
                // A macro whose whole expansion, in every build, is the
                // null assignment of an argument: the call is that
                // assignment and nothing else.
                let idx = crate::analyze::macro_expand::macro_only_nulls_param_indices(
                    &macros,
                    &name,
                    crate::analyze::macro_expand::Live::All,
                );
                if !idx.is_empty() {
                    only_nulls.insert(name.clone(), idx);
                }
                // The macro half of clearing-call recognition, paired with
                // `FunctionSummary::clears_params` (the function half)
                // exactly as MEM03-C pairs them: hostap's `#define
                // os_memset(s, c, n) memset(s, c, n)` is the same overwrite
                // as a direct `memset`, and must clear the same freed paths.
                let idx = crate::analyze::macro_expand::macro_clears_param_indices(
                    &macros,
                    &name,
                    crate::analyze::macro_expand::Live::All,
                );
                if !idx.is_empty() {
                    clears.insert(name, idx);
                }
            }
            (nulls, only_nulls, clears, Arc::new(macros))
        };

        // Names of union typedefs in this file, so the analyzer can restrict
        // member-aliasing-on-free to genuine union variables.
        let mut union_typedef_names = HashSet::new();
        collect_union_typedef_names(node, source, &mut union_typedef_names);

        let mut macro_aliases =
            const_eval::merged_macro_aliases(&self.project_aliases.borrow(), node, source);
        // A free or realloc in one build starts the finding in that build
        // (ADR-0010 D1), whatever the alias is in the others; a declared
        // deallocator or realloc-like allocator is one too. An allocator
        // is left out: this rule only stops looking at a call it maps to
        // `malloc`/`calloc`, which would hide what the other build's callee
        // does to its arguments.
        const_eval::with_accusing_alias_targets(
            &mut macro_aliases,
            &const_eval::merged_macro_alias_alternatives(
                &self.project_alias_alternatives.borrow(),
                node,
                source,
            ),
            |t| call_roles::is_deallocator(t) || call_roles::is_realloc_like(t),
        );

        // Function-like macros this file defines more than one way under a
        // condition the platform profile cannot settle -- curl's
        // `FREE_ON_WINLDAP(x)` is `curlx_free(x)` under `#ifdef
        // USE_WIN32_LDAP` and `do {} while(0)` in the `#else`. The collector
        // keeps the first body; whether the macro frees anything is
        // genuinely unknown to a scan with no configuration, so the
        // name-contains-FREE guess must not turn such a call into a free
        // (the same audit `--report-macro-gaps` prints).
        let mut ambiguous_macros: HashSet<String> =
            HashSet::clone(&self.project_ambiguous_macros.borrow());
        ambiguous_macros.extend(
            macro_gaps::audit_definitions(source, "")
                .gaps
                .into_iter()
                .filter(|g| g.kind == macro_gaps::MacroGapKind::AmbiguousDefinition)
                .map(|g| g.name),
        );

        // Functions that never return to their caller: the stdlib set, the
        // prescan's cross-file set, and this file's own, under the run's
        // noreturn settings.
        let settings = Arc::clone(&self.settings.borrow());
        let noreturn_names = crate::analyze::noreturn::noreturn_names_for_file(
            self.noreturn_functions.borrow().get(&settings),
            node,
            source,
            &settings,
        );

        let macro_constants = const_eval::merged_macro_constants(
            &self.project_macros.borrow(),
            node,
            source,
            self.settings.borrow().facts,
        );

        // Second pass: per-function analysis
        let mut analyzer = MemoryAnalyzer::new(
            macro_null_params,
            macro_only_null_params,
            macro_clear_params,
            function_macros,
            union_typedef_names,
            self.function_summaries.borrow().clone(),
            macro_aliases,
            ambiguous_macros,
            noreturn_names,
            self.pointer_typedef_names.borrow().clone(),
            self.project_typedef_types.borrow().clone(),
            macro_constants,
        );
        analyzer.header_macros = Arc::clone(&self.project_macro_definitions.borrow());
        analyzer.analyze_node(node, source, &mut violations);

        violations
    }
}

/// Collect the names introduced by `typedef union {...} NAME;` (or
/// `typedef union Tag NAME;`) under `node`. These let MEM30-C recognize
/// union-typed variable declarations without full type resolution.
fn collect_union_typedef_names(node: &Node, source: &str, out: &mut HashSet<String>) {
    for td in query::find_descendants_of_kind(*node, "type_definition") {
        // A typedef whose head the parse swallowed names no type.
        if crate::utility::cert_c::declarator_utils::typedef_head_was_swallowed(&td) {
            continue;
        }
        if let Some(ty) = td.child_by_field_name("type") {
            if ty.kind() == "union_specifier" {
                let mut cursor = td.walk();
                for decl in td.children_by_field_name("declarator", &mut cursor) {
                    let name = type_identifier_name(&decl, source);
                    if !name.is_empty() {
                        out.insert(name);
                    }
                }
            }
        }
    }
}

/// Extract the `type_identifier` name from a typedef declarator (the new type
/// name), unwrapping pointer declarators if present.
fn type_identifier_name(node: &Node, source: &str) -> String {
    match node.kind() {
        "type_identifier" => get_node_text(node, source).to_string(),
        _ => {
            for child in node.child_nodes() {
                let name = type_identifier_name(&child, source);
                if !name.is_empty() {
                    return name;
                }
            }
            String::new()
        }
    }
}

/// Collect names of function-like macros (present in `macros`) invoked as
/// `call_expression`s under `node` — limits the safe-free computation to macros
/// actually used in the file.
fn collect_invoked_macro_names(
    node: &Node,
    source: &str,
    macros: &HashMap<String, FunctionMacro>,
    out: &mut HashSet<String>,
) {
    for call in query::find_descendants_of_kind(*node, "call_expression") {
        if let Some(func) = call.child_by_field_name("function") {
            if func.kind() == "identifier" {
                let name = get_node_text(&func, source);
                if macros.contains_key(name) {
                    out.insert(name.to_string());
                }
            }
        }
    }
}

/// True if a function name denotes a fresh heap allocation — the libc
/// `malloc`/`calloc` or a project wrapper such as `mosquitto_malloc`,
/// `curlx_calloc`, `Curl_strdup`, `xstrndup`. Used to clear a pointer's freed
/// state on reassignment (an earlier fix pattern 1). `realloc` is matched and handled
/// separately by the caller (it also invalidates the old pointer), so it is
/// excluded here.
fn is_fresh_allocation_name(name: &str) -> bool {
    let u = name.to_uppercase();
    if u.contains("REALLOC") {
        return false;
    }
    u.contains("ALLOC") || u.contains("STRDUP") || u.contains("STRNDUP") || u.contains("MEMDUP")
}

/// `expr` with any enclosing parentheses removed.
fn unwrap_parens<'a>(expr: &Node<'a>) -> Node<'a> {
    let mut current = *expr;
    while current.kind() == "parenthesized_expression" {
        match current.named_child(0) {
            Some(inner) => current = inner,
            None => break,
        }
    }
    current
}

/// `expr` with any enclosing parentheses and casts removed: a cast changes
/// the type of an address, never which object it addresses.
fn unwrap_parens_and_casts<'a>(expr: &Node<'a>) -> Node<'a> {
    let mut current = *expr;
    loop {
        match current.kind() {
            "parenthesized_expression" => match current.named_child(0) {
                Some(inner) => current = inner,
                None => return current,
            },
            "cast_expression" => match current.child_by_field_name("value") {
                Some(inner) => current = inner,
                None => return current,
            },
            _ => return current,
        }
    }
}

/// Does this declarator declare an ARRAY -- the wrapper nearest the name is
/// an `array_declarator`? `char *arr[10]` (pointer_declarator around
/// array_declarator around the name) is an array of pointers, so yes;
/// `char (*p)[10]` (array_declarator around a parenthesized
/// pointer_declarator) is a pointer to an array, so no.
fn declarator_is_array(declarator: &Node) -> bool {
    let mut current = *declarator;
    let mut nearest = None;
    loop {
        match current.kind() {
            "array_declarator" | "pointer_declarator" | "function_declarator" => {
                nearest = Some(current.kind());
                match current.child_by_field_name("declarator") {
                    Some(inner) => current = inner,
                    None => break,
                }
            }
            "parenthesized_declarator" => match current.named_child(0) {
                Some(inner) => current = inner,
                None => break,
            },
            _ => break,
        }
    }
    nearest == Some("array_declarator")
}

/// The left-hand side of the plain `=` assignment whose right-hand side is
/// this call (through parentheses and casts), or `None` when the call's
/// result goes anywhere else. `x = (T *) f(x)` gives `x`; a compound
/// assignment reads its destination and is not a plain overwrite.
fn assignment_target_of_call<'a>(call_node: &Node<'a>) -> Option<Node<'a>> {
    let mut current = *call_node;
    loop {
        let parent = current.parent()?;
        match parent.kind() {
            "parenthesized_expression" | "cast_expression" => current = parent,
            "assignment_expression" => {
                let is_rhs =
                    parent.child_by_field_name("right").map(|r| r.id()) == Some(current.id());
                let plain = parent
                    .child_by_field_name("operator")
                    .is_none_or(|op| op.kind() == "=");
                return (is_rhs && plain).then(|| parent.child_by_field_name("left"))?;
            }
            _ => return None,
        }
    }
}

/// The value of an integer literal (`2`, `0x10`, `3u`).
fn integer_literal_value(node: &Node, source: &str) -> Option<i64> {
    if node.kind() != "number_literal" {
        return None;
    }
    let text = get_node_text(node, source).trim_end_matches(['u', 'U', 'l', 'L']);
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => i64::from_str_radix(hex, 16).ok(),
        None if text.len() > 1 && text.starts_with('0') => i64::from_str_radix(&text[1..], 8).ok(),
        None => text.parse().ok(),
    }
}

/// One element's own slot, `p[K]`: `p` a variable or a field path with no
/// subscript of its own, and `K` an integer literal or the loop index
/// `index` names, bound to its value. Keyed as a pseudo-field `[K]` of the
/// array, apart from it and from every other element, since `lvalue_of`
/// drops the index and `p[0]` and `p[1]` would share one key.
fn element_lvalue(node: &Node, source: &str, index: Option<(&str, i64)>) -> Option<LValue> {
    let node = crate::analyze::init_state::strip_arg_casts(node);
    if node.kind() != "subscript_expression" {
        return None;
    }
    let base = node.child_by_field_name("argument")?;
    if !matches!(base.kind(), "identifier" | "field_expression") || path_has_subscript(&base) {
        return None;
    }
    let at = node.child_by_field_name("index")?;
    let value = match (at.kind(), index) {
        ("identifier", Some((name, value))) if get_node_text(&at, source) == name => value,
        _ => integer_literal_value(&at, source)?,
    };
    Some(LValue::Field(
        std::rc::Rc::new(lvalue_of(&base, source)?),
        format!("[{value}]"),
    ))
}

/// The name a `for` initializer binds and its integer start: `int k = 0`
/// (one declarator) or `k = 0`.
fn loop_index_start<'t>(init: &Node<'t>, source: &str) -> Option<(Node<'t>, i64)> {
    let (name, value) = match init.kind() {
        "declaration" => {
            let mut declarators = init
                .named_child_nodes()
                .filter(|c| c.kind() == "init_declarator");
            let d = declarators.next()?;
            if declarators.next().is_some() {
                return None;
            }
            (
                d.child_by_field_name("declarator")?,
                d.child_by_field_name("value")?,
            )
        }
        "assignment_expression"
            if init.child_by_field_name("operator").map(|o| o.kind()) == Some("=") =>
        {
            (
                init.child_by_field_name("left")?,
                init.child_by_field_name("right")?,
            )
        }
        _ => return None,
    };
    (name.kind() == "identifier").then_some(())?;
    Some((name, integer_literal_value(&value, source)?))
}

/// Whether `node` is the identifier `name`.
fn names(node: Option<Node>, name: &str, source: &str) -> bool {
    node.is_some_and(|n| n.kind() == "identifier" && get_node_text(&n, source) == name)
}

/// The first value a `for` condition on `name` stops at: `k < 2`, `k != 2`
/// or `k <= 1`.
fn loop_index_end(condition: &Node, name: &str, source: &str) -> Option<i64> {
    if condition.kind() != "binary_expression"
        || !names(condition.child_by_field_name("left"), name, source)
    {
        return None;
    }
    let bound = integer_literal_value(&condition.child_by_field_name("right")?, source)?;
    match condition.child_by_field_name("operator")?.kind() {
        "<" | "!=" => Some(bound),
        "<=" => bound.checked_add(1),
        _ => None,
    }
}

/// Whether a `for` update steps `name` by one: `k++`, `++k` or `k += 1`.
fn steps_by_one(update: &Node, name: &str, source: &str) -> bool {
    match update.kind() {
        "update_expression" => {
            names(update.child_by_field_name("argument"), name, source)
                && update.child_by_field_name("operator").map(|o| o.kind()) == Some("++")
        }
        "assignment_expression" => {
            names(update.child_by_field_name("left"), name, source)
                && update.child_by_field_name("operator").map(|o| o.kind()) == Some("+=")
                && update
                    .child_by_field_name("right")
                    .and_then(|r| integer_literal_value(&r, source))
                    == Some(1)
        }
        _ => false,
    }
}

/// The index name and its values when `node` is a `for` over constant
/// bounds (`for (int k = 0; k < 2; k++)`, `<=`, `!=`, `++k`, `k += 1`) that
/// runs at most 16 times.
fn constant_loop_indices(node: &Node, source: &str) -> Option<(String, Vec<i64>)> {
    let (name, start) = loop_index_start(&node.child_by_field_name("initializer")?, source)?;
    let name = get_node_text(&name, source).to_string();
    let end = loop_index_end(&node.child_by_field_name("condition")?, &name, source)?;
    let update = node.child_by_field_name("update")?;
    (steps_by_one(&update, &name, source) && start < end && end - start <= 16)
        .then(|| (name, (start..end).collect()))
}

/// One statement of a loop body [`MemoryAnalyzer::summarise_element_loop`] applies
/// per index value: a free of an indexed element, or a store into one.
enum ElementStep<'t> {
    Free(Node<'t>, Node<'t>),
    Assign(Node<'t>, Node<'t>),
}

/// The steps of a loop body made only of frees of, and plain assignments
/// to, elements indexed by `name`, with at least one free; `None` for any
/// other body.
fn element_loop_steps<'t>(
    body: &Node<'t>,
    name: &str,
    source: &str,
) -> Option<Vec<ElementStep<'t>>> {
    let statements: Vec<Node> = if body.kind() == "compound_statement" {
        body.named_child_nodes()
            .filter(|s| s.kind() != "comment")
            .collect()
    } else {
        vec![*body]
    };
    let indexed = |n: &Node| element_lvalue(n, source, Some((name, 0))).is_some();
    let mut steps = Vec::new();
    for statement in &statements {
        (statement.kind() == "expression_statement").then_some(())?;
        let expr = statement.named_child(0)?;
        let left = expr.child_by_field_name("left");
        let step = match expr.kind() {
            "call_expression" => {
                let arg = call_roles::freed_argument(&expr, source).filter(|a| indexed(a))?;
                ElementStep::Free(expr, arg)
            }
            "assignment_expression"
                if expr.child_by_field_name("operator").map(|o| o.kind()) == Some("=")
                    && left.is_some_and(|l| indexed(&l)) =>
            {
                ElementStep::Assign(expr, left?)
            }
            _ => return None,
        };
        steps.push(step);
    }
    steps
        .iter()
        .any(|s| matches!(s, ElementStep::Free(..)))
        .then_some(steps)
}

/// True if a field-access chain (`a[i].f`, `p->arr[i].f`, `a[i]->f`) passes
/// through a subscript anywhere below its top.
fn path_has_subscript(node: &Node) -> bool {
    let mut cur = *node;
    loop {
        match cur.kind() {
            "subscript_expression" => return true,
            "field_expression"
            | "pointer_expression"
            | "parenthesized_expression"
            | "cast_expression" => {
                let next = cur
                    .child_by_field_name("argument")
                    .or_else(|| cur.child_by_field_name("value"))
                    .or_else(|| cur.child_nodes().find(|c| c.is_named()));
                match next {
                    Some(n) => cur = n,
                    None => return false,
                }
            }
            _ => return false,
        }
    }
}

/// `&x` -- a `pointer_expression` whose operator is `&` rather than `*`.
/// The operand of an address-of expression `&x`, or `None` for anything
/// else (a deref `*x` is the same node kind with a different operator).
/// The operand-returning companion to [`is_address_of`], which answers the
/// same question without handing back what was addressed.
fn address_of_operand<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    if node.kind() != "pointer_expression" {
        return None;
    }
    let op = node.child_by_field_name("operator")?;
    (op.kind() == "&").then(|| node.child_by_field_name("argument"))?
}

fn is_address_of(node: &Node, source: &str) -> bool {
    node.kind() == "pointer_expression"
        && node
            .child_by_field_name("operator")
            .map(|op| get_node_text(&op, source) == "&")
            .unwrap_or(false)
}

/// Tracks global variables and cross-function memory patterns
struct GlobalTracker {
    /// Global variable declarations
    global_vars: HashSet<String>,
    /// Subset of global_vars that are pointer or array types — only these can hold
    /// stack addresses, so stack-escape checks are gated on this set.
    global_pointer_vars: HashSet<String>,
    /// Functions that free specific global variables: function_name -> freed_globals
    functions_that_free: HashMap<String, HashSet<String>>,
    /// Functions that access specific global variables: function_name -> accessed_globals
    functions_that_access: HashMap<String, HashSet<String>>,
    /// Dangerous patterns: VLA/stack pointers assigned to globals
    stack_escape_violations: Vec<(usize, usize, String)>, // (line, col, message)
    /// Functions that free their parameters (dangerous for caller)
    functions_that_free_params: HashMap<String, HashSet<String>>, // func_name -> param_names
    /// Signal handlers that free globals
    signal_handlers: HashSet<String>,
    /// Thread functions that access globals
    thread_functions: HashSet<String>,
    /// Functions that call longjmp after freeing globals
    longjmp_after_free: HashMap<String, HashSet<String>>, // func_name -> freed_globals
    /// Recursive function patterns: func -> (accesses global, frees global, has recursive call)
    recursive_patterns: Vec<(usize, usize, String)>, // (line, col, message)
    /// Realloc with zero size patterns
    realloc_zero_patterns: Vec<(usize, usize, String)>, // (line, col, message)
}

impl GlobalTracker {
    fn new() -> Self {
        Self {
            global_vars: HashSet::new(),
            global_pointer_vars: HashSet::new(),
            functions_that_free: HashMap::new(),
            functions_that_access: HashMap::new(),
            stack_escape_violations: Vec::new(),
            functions_that_free_params: HashMap::new(),
            signal_handlers: HashSet::new(),
            thread_functions: HashSet::new(),
            longjmp_after_free: HashMap::new(),
            recursive_patterns: Vec::new(),
            realloc_zero_patterns: Vec::new(),
        }
    }

    /// First scan: identify global variables at file scope. A `declaration`
    /// with `translation_unit` as its direct parent can never itself be
    /// nested inside a `#if 0` block (a `preproc_if` node, not
    /// `translation_unit`, would be its direct parent in that case), so the
    /// original recursive `is_preproc_if_zero` prune never actually changed
    /// which declarations matched here — this flat query is behavior-identical.
    fn scan_for_globals(&mut self, node: &Node, source: &str) {
        for decl in query::find_descendants(*node, |n| {
            n.kind() == "declaration" && n.parent().is_some_and(|p| p.kind() == "translation_unit")
        }) {
            self.extract_global_declarations(&decl, source);
        }
    }

    fn extract_global_declarations(&mut self, node: &Node, source: &str) {
        for child in node.child_nodes() {
            if child.kind() == "pointer_declarator" {
                let name = self.extract_declarator_name(&child, source);
                if !name.is_empty() {
                    self.global_vars.insert(name.clone());
                    self.global_pointer_vars.insert(name);
                }
            } else if child.kind() == "init_declarator" {
                let name = self.extract_declarator_name(&child, source);
                if !name.is_empty() {
                    self.global_vars.insert(name.clone());
                    // init_declarator contains a pointer_declarator if declared as pointer
                    if declarator_contains_pointer_or_array(&child) {
                        self.global_pointer_vars.insert(name);
                    }
                }
            } else if child.kind() == "array_declarator" {
                let name = self.extract_declarator_name(&child, source);
                if !name.is_empty() {
                    self.global_vars.insert(name.clone());
                    self.global_pointer_vars.insert(name);
                }
            } else if child.kind() == "identifier" {
                let name = get_node_text(&child, source).to_string();
                self.global_vars.insert(name);
                // plain identifier declarator → scalar, not a pointer
            }
        }
    }

    /// Second scan: analyze functions for free/access patterns. Unlike
    /// `scan_for_globals`, a `function_definition` is not required to be a
    /// direct child of `translation_unit`, so a function nested inside a
    /// `#if 0` block would otherwise be picked up by a plain kind search —
    /// the ancestor check below replicates the original recursive prune that
    /// skipped descending into `is_preproc_if_zero` subtrees entirely.
    fn scan_functions(&mut self, node: &Node, source: &str) {
        // One value for every assignment target resolved below, so the
        // file-scope declarations are read and indexed by name once: a fresh
        // one per target read them all again for each.
        let scopes = ast_utils::ScopeDeclarations::default();
        for func in query::find_descendants(*node, |n| {
            n.kind() == "function_definition"
                && query::find_ancestor(n, |a| is_preproc_if_zero(&a, source)).is_none()
        }) {
            self.analyze_function_patterns(&func, source, &scopes);
            // Check for realloc zero-size pattern
            self.check_realloc_noncompliant_pattern(&func, source);
        }
    }

    /// Whether `body` has a comparison guarding `size_var` against zero
    /// (`size_var != 0`, `size_var > 0`, `0 != size_var`, `0 < size_var`),
    /// matched structurally against the comparison's own operand nodes —
    /// never against raw text, so a comment or string mentioning the same
    /// words can't fake a guard that isn't actually there.
    fn body_has_positive_size_guard(body: &Node, size_var: &str, source: &str) -> bool {
        query::find_descendants_of_kind(*body, "binary_expression")
            .iter()
            .any(|cmp| {
                let Some(op) = cmp
                    .child_by_field_name("operator")
                    .map(|o| get_node_text(&o, source))
                else {
                    return false;
                };
                if !matches!(op, "!=" | ">" | "<") {
                    return false;
                }
                let (Some(left), Some(right)) = (
                    cmp.child_by_field_name("left"),
                    cmp.child_by_field_name("right"),
                ) else {
                    return false;
                };
                let is_var =
                    |n: &Node| n.kind() == "identifier" && get_node_text(n, source) == size_var;
                let is_zero =
                    |n: &Node| n.kind() == "number_literal" && get_node_text(n, source) == "0";
                (is_var(&left) && is_zero(&right)) || (is_zero(&left) && is_var(&right))
            })
    }

    /// Check for wiki_noncompliant_3 pattern: `realloc(ptr, size)` without a
    /// guard that `size` is nonzero, followed later in the body by
    /// `free(ptr)` — realloc is permitted to free `ptr` and return `NULL`
    /// when `size == 0`, so the later `free(ptr)` can be a double-free.
    fn check_realloc_noncompliant_pattern(&mut self, func_node: &Node, source: &str) {
        let Some(body) = func_node.child_by_field_name("body") else {
            return;
        };

        for realloc_call in query::find_descendants_of_kind(body, "call_expression") {
            let is_realloc = realloc_call
                .child_by_field_name("function")
                .is_some_and(|f| call_roles::is_realloc_like(get_node_text(&f, source)));
            if !is_realloc {
                continue;
            }
            let Some(args) = realloc_call.child_by_field_name("arguments") else {
                continue;
            };
            let named_args: Vec<Node> = args.named_child_nodes().collect();
            let [ptr_arg, size_arg] = named_args.as_slice() else {
                continue;
            };

            // A clearly-positive size (a literal, or `sizeof(...)` without a
            // zero-valued multiplier) can never realloc-as-free — skip.
            if self.is_constant_positive_size(get_node_text(size_arg, source)) {
                continue;
            }
            // A runtime guard on the size variable makes this the compliant
            // pattern.
            if size_arg.kind() == "identifier"
                && Self::body_has_positive_size_guard(
                    &body,
                    get_node_text(size_arg, source),
                    source,
                )
            {
                continue;
            }

            let ptr_var = self.extract_base_variable(ptr_arg, source);
            if ptr_var.is_empty() {
                continue;
            }
            let freed_after = query::find_descendants_of_kind(body, "call_expression")
                .into_iter()
                .filter(|c| c.start_byte() > realloc_call.start_byte())
                .any(|c| {
                    call_roles::freed_argument(&c, source)
                        .is_some_and(|arg| self.extract_base_variable(&arg, source) == ptr_var)
                });
            if freed_after {
                self.realloc_zero_patterns.push((
                    func_node.start_position().row + 1,
                    1,
                    format!(
                        "Potential double-free: realloc({}, ...) may free memory when size is 0, then free({}) is called",
                        ptr_var, ptr_var
                    ),
                ));
            }
        }
    }

    /// Check if a size expression is clearly a positive constant
    fn is_constant_positive_size(&self, size_expr: &str) -> bool {
        let expr = size_expr.trim();

        // If it contains sizeof with a non-zero multiplier, it's positive
        // e.g., "10 * sizeof(int)", "sizeof(int) * 10"
        if expr.contains("sizeof") {
            // If there's a multiplier that's clearly positive
            let has_positive_mult = expr.chars().any(|c| c.is_ascii_digit() && c != '0');
            if has_positive_mult {
                return true;
            }
            // sizeof alone without multiplication could be valid
            if !expr.contains('*') && !expr.contains('+') {
                // Just sizeof(something) - always positive
                return true;
            }
        }

        // If it's a simple positive integer constant
        if let Ok(val) = expr.parse::<u64>() {
            return val > 0;
        }

        // If it starts with a non-zero digit (like "10 * ...")
        if expr
            .chars()
            .next()
            .map(|c| c.is_ascii_digit() && c != '0')
            .unwrap_or(false)
        {
            return true;
        }

        false
    }

    fn analyze_function_patterns<'a>(
        &mut self,
        func_node: &Node<'a>,
        source: &str,
        scopes: &ast_utils::ScopeDeclarations<'a>,
    ) {
        // Get function name
        let func_name = self.get_function_name(func_node, source);
        if func_name.is_empty() {
            return;
        }

        // Get function parameters
        let params = self.get_function_params(func_node, source);

        let mut freed_globals = HashSet::new();
        let mut accessed_globals = HashSet::new();
        let mut freed_params = HashSet::new();
        let mut has_longjmp = false;
        let mut has_recursive_call = false;
        let mut global_access_after_recursive: Vec<(String, usize, usize)> = Vec::new();

        // Scan function body
        if let Some(body) = func_node.child_by_field_name("body") {
            self.scan_function_body(
                &body,
                source,
                &params,
                &mut freed_globals,
                &mut accessed_globals,
                &mut freed_params,
                &func_name,
                &mut has_longjmp,
                &mut has_recursive_call,
                &mut global_access_after_recursive,
                scopes,
            );
        }

        if !freed_globals.is_empty() {
            self.functions_that_free
                .insert(func_name.clone(), freed_globals.clone());
        }
        if !accessed_globals.is_empty() {
            self.functions_that_access
                .insert(func_name.clone(), accessed_globals);
        }
        if !freed_params.is_empty() {
            self.functions_that_free_params
                .insert(func_name.clone(), freed_params);
        }

        // Track longjmp after free pattern
        if has_longjmp && !freed_globals.is_empty() {
            self.longjmp_after_free
                .insert(func_name.clone(), freed_globals.clone());
        }

        // Check for recursive UAF pattern
        if has_recursive_call && !freed_globals.is_empty() {
            for (global, line, col) in global_access_after_recursive {
                if freed_globals.contains(&global) {
                    self.recursive_patterns.push((
                        line,
                        col,
                        format!(
                            "Recursive UAF: '{}' accesses global '{}' after recursive call that may free it",
                            func_name, global
                        ),
                    ));
                }
            }
        }
    }

    /// Preorder scan, left-to-right, same order as the original recursive
    /// walk — `has_recursive_call` is order-dependent (it's read by
    /// `scan_identifier_access` at the point of traversal), so the explicit
    /// stack below must visit nodes in exactly the same sequence a recursive
    /// descent would. Converted after a deep-if-nesting stress
    /// fixture showed this walk — despite being described as a "secondary,
    /// bounded-depth concern" — does in fact overflow the native stack on
    /// the same adversarial input class the main `MemoryAnalyzer` conversion
    /// targets.
    fn scan_function_body<'a>(
        &mut self,
        node: &Node<'a>,
        source: &str,
        params: &HashSet<String>,
        freed_globals: &mut HashSet<String>,
        accessed_globals: &mut HashSet<String>,
        freed_params: &mut HashSet<String>,
        func_name: &str,
        has_longjmp: &mut bool,
        has_recursive_call: &mut bool,
        global_access_after_recursive: &mut Vec<(String, usize, usize)>,
        scopes: &ast_utils::ScopeDeclarations<'a>,
    ) {
        let mut stack: Vec<Node> = vec![*node];
        while let Some(n) = stack.pop() {
            match n.kind() {
                "call_expression" => {
                    self.scan_call_expression(
                        &n,
                        source,
                        params,
                        freed_globals,
                        freed_params,
                        func_name,
                        has_longjmp,
                        has_recursive_call,
                    );
                }
                "identifier" => {
                    self.scan_identifier_access(
                        &n,
                        source,
                        accessed_globals,
                        has_recursive_call,
                        global_access_after_recursive,
                    );
                }
                "assignment_expression" => {
                    self.scan_assignment_escape(&n, source, scopes);
                }
                _ => {}
            }

            let count = n.child_count();
            for i in (0..count).rev() {
                if let Some(child) = n.child(i) {
                    if is_preproc_if_zero(&child, source) {
                        continue;
                    }
                    stack.push(child);
                }
            }
        }
    }

    /// Text of the `n`-th (1-based) non-punctuation argument of a call expression.
    fn nth_arg_text(&self, node: &Node, n: usize, source: &str) -> Option<String> {
        let args = node.child_by_field_name("arguments")?;
        let mut arg_count = 0;
        for arg in args.child_nodes() {
            if arg.kind() != "(" && arg.kind() != ")" && arg.kind() != "," {
                arg_count += 1;
                if arg_count == n {
                    return Some(get_node_text(&arg, source).to_string());
                }
            }
        }
        None
    }

    /// Handle a `call_expression` node: track free()'d globals/params, signal &
    /// pthread handler registrations, longjmp use, and recursive self-calls.
    #[allow(clippy::too_many_arguments)]
    fn scan_call_expression(
        &mut self,
        node: &Node,
        source: &str,
        params: &HashSet<String>,
        freed_globals: &mut HashSet<String>,
        freed_params: &mut HashSet<String>,
        func_name: &str,
        has_longjmp: &mut bool,
        has_recursive_call: &mut bool,
    ) {
        let Some(func) = node.child_by_field_name("function") else {
            return;
        };
        let called_func = get_node_text(&func, source);

        // Check for free() calls, and a declared deallocator's own argument
        if let Some(position) = call_roles::frees_argument(called_func) {
            if let Some(args) = node.child_by_field_name("arguments") {
                let freed = args
                    .child_nodes()
                    .filter(|a| a.kind() != "(" && a.kind() != ")" && a.kind() != ",")
                    .nth(position);
                if let Some(arg) = freed {
                    let var_name = self.extract_base_variable(&arg, source);
                    if self.global_vars.contains(&var_name) {
                        freed_globals.insert(var_name.clone());
                    }
                    if params.contains(&var_name) {
                        freed_params.insert(var_name);
                    }
                }
            }
        }

        // Check for signal() registration - second argument is the handler
        if called_func == "signal" {
            if let Some(handler) = self.nth_arg_text(node, 2, source) {
                self.signal_handlers.insert(handler);
            }
        }

        // Check for pthread_create - third argument is thread function
        if called_func == "pthread_create" {
            if let Some(thread_func) = self.nth_arg_text(node, 3, source) {
                self.thread_functions.insert(thread_func);
            }
        }

        // Check for longjmp
        if called_func == "longjmp" {
            *has_longjmp = true;
        }

        // Check for recursive call
        if called_func == func_name {
            *has_recursive_call = true;
            // After this call, scan for global accesses
            // We need to track accesses that come AFTER this recursive call
            // This is tricky with recursion, so we'll collect all accesses
            // and check later
        }

        // Note: realloc zero-size pattern removed - too many false positives
        // The pattern where realloc(ptr, 0) may free ptr is implementation-defined
        // and hard to detect without knowing if size can be 0
    }

    /// Handle an `identifier` node: record reads of global variables (outside free()
    /// args), tracking those that occur after a recursive call for pattern detection.
    fn scan_identifier_access(
        &mut self,
        node: &Node,
        source: &str,
        accessed_globals: &mut HashSet<String>,
        has_recursive_call: &mut bool,
        global_access_after_recursive: &mut Vec<(String, usize, usize)>,
    ) {
        // Check if accessing a global variable
        let var_name = get_node_text(node, source).to_string();
        if self.global_vars.contains(&var_name) {
            // Check if this is a read access (not inside free() args)
            if !self.is_inside_free_call(node, source) {
                accessed_globals.insert(var_name.clone());
                // Track line/col for recursive pattern detection
                if *has_recursive_call {
                    global_access_after_recursive.push((
                        var_name,
                        node.start_position().row + 1,
                        node.start_position().column + 1,
                    ));
                }
            }
        }
    }

    /// Handle an `assignment_expression` node: flag a stack pointer escape when
    /// the address of automatic storage is assigned to a global pointer
    /// variable.
    ///
    /// Two things have to be true, and each is read from the declarators
    /// rather than from a name being global or not (ADR-0006):
    ///
    /// - The assignment's target IS the global pointer variable. A field,
    ///   dereference or element on the left (`mct->global.tcon = GTCON_EN`
    ///   through sel4's file-scope MMIO pointer, valkey's `myself->flags |=
    ///   ...`) writes into the object the global points at and never changes
    ///   what the global holds; the global was only the BASE of the lvalue,
    ///   and 32 of the 35 misfires were that.
    /// - The assigned value is the address of automatic storage: a local
    ///   array or VLA (its name decays to a pointer to it), or `&` of a local
    ///   or parameter object. A local POINTER (`EvictionPoolLRU = ep` after
    ///   `ep = zmalloc(...)`, `Users = old_users`) holds whatever it points
    ///   at -- heap, the previous value of the global -- and "not a global and
    ///   not a parameter" said nothing about that.
    fn scan_assignment_escape<'a>(
        &mut self,
        node: &Node<'a>,
        source: &str,
        scopes: &ast_utils::ScopeDeclarations<'a>,
    ) {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return;
        };
        let target = unwrap_parens(&left);
        if target.kind() != "identifier" {
            return;
        }
        let left_var = get_node_text(&target, source).to_string();
        // Only pointer/array globals can actually hold a stack address;
        // scalar integer globals (u8/u16/u32 counters, state vars, etc.) cannot.
        if !self.global_pointer_vars.contains(&left_var) {
            return;
        }
        if !matches!(
            scopes.resolve_identifier_binding(&target, &left_var, source),
            Some(ast_utils::IdentifierBinding::Global(_))
        ) {
            // The name is shadowed here by a local or parameter of its own.
            return;
        }
        if Self::is_address_of_automatic_storage(&right, source) {
            self.stack_escape_violations.push((
                node.start_position().row + 1,
                node.start_position().column + 1,
                format!(
                    "Stack pointer escape: local array/VLA assigned to global '{}'",
                    left_var
                ),
            ));
        }
    }

    /// Does `expr` evaluate to the address of an object with automatic
    /// storage duration, as its declarators say? Through parentheses and
    /// casts: a local array or VLA used as a value (it decays), or `&` of a
    /// local or parameter object -- the object itself, a `.` member of it, or
    /// an element of a local array. `&p->f` and `&p[i]` for a pointer `p`
    /// address whatever `p` points at, which is not known to be automatic.
    /// A `static` local is not automatic. Anything unresolvable is not
    /// claimed.
    fn is_address_of_automatic_storage(expr: &Node, source: &str) -> bool {
        let expr = unwrap_parens_and_casts(expr);
        match expr.kind() {
            "identifier" => {
                Self::automatic_declarator(&expr, source).is_some_and(|d| declarator_is_array(&d))
            }
            "pointer_expression" => {
                let is_address_of = expr
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "&")
                    || expr.child_nodes().any(|c| c.kind() == "&");
                if !is_address_of {
                    return false;
                }
                let Some(arg) = expr.child_by_field_name("argument") else {
                    return false;
                };
                Self::is_automatic_object(&unwrap_parens(&arg), source)
            }
            _ => false,
        }
    }

    /// Is `lv` an object with automatic storage duration: a local or
    /// parameter name, a `.` member of one, or an element of a local array?
    fn is_automatic_object(lv: &Node, source: &str) -> bool {
        match lv.kind() {
            "identifier" => Self::automatic_declarator(lv, source).is_some(),
            "field_expression" => {
                let through_pointer = lv.child_nodes().any(|c| c.kind() == "->");
                !through_pointer
                    && lv
                        .child_by_field_name("argument")
                        .is_some_and(|a| Self::is_automatic_object(&unwrap_parens(&a), source))
            }
            "subscript_expression" => lv.child_by_field_name("argument").is_some_and(|a| {
                let a = unwrap_parens(&a);
                a.kind() == "identifier"
                    && Self::automatic_declarator(&a, source)
                        .is_some_and(|d| declarator_is_array(&d))
            }),
            _ => false,
        }
    }

    /// The declarator binding this occurrence, when the binding is a local
    /// declaration without `static`/`extern` or a parameter -- automatic
    /// storage either way. `None` for a global, a static local, a function,
    /// or a name that resolves to nothing in this file.
    fn automatic_declarator<'a>(ident: &Node<'a>, source: &str) -> Option<Node<'a>> {
        let name = get_node_text(ident, source);
        let (decl, declarator) = ast_utils::resolve_identifier_declarator(ident, name, source)?;
        if declarator.kind() == "function_declarator" {
            return None;
        }
        match decl.kind() {
            "parameter_declaration" => Some(declarator),
            _ => {
                let static_or_extern = decl.child_nodes().any(|c| {
                    c.kind() == "storage_class_specifier"
                        && matches!(get_node_text(&c, source), "static" | "extern")
                });
                // A file-scope declaration is never automatic; the binding
                // fallback reaches one only when no local or parameter binds
                // the name. One in an `#if` arm is file scope as well: it
                // is inside no function.
                let file_scope = ast_utils::find_containing_function(&decl).is_none();
                (!static_or_extern && !file_scope).then_some(declarator)
            }
        }
    }

    /// Check for realloc with potentially zero size followed by free on failure
    #[allow(dead_code)]
    fn check_realloc_zero_pattern(&mut self, node: &Node, source: &str) {
        // Check if this realloc is in an if/initialization context where
        // the old pointer is freed on NULL return
        // Pattern: c_str2 = realloc(c_str1, size); if (c_str2 == NULL) { free(c_str1); }

        // Get the old pointer being reallocated
        if let Some(args) = node.child_by_field_name("arguments") {
            let mut old_ptr = String::new();
            let mut size_param = String::new();
            let mut arg_count = 0;

            for arg in args.child_nodes() {
                if arg.kind() != "(" && arg.kind() != ")" && arg.kind() != "," {
                    arg_count += 1;
                    if arg_count == 1 {
                        old_ptr = self.extract_base_variable(&arg, source);
                    } else if arg_count == 2 {
                        size_param = get_node_text(&arg, source).to_string();
                    }
                }
            }

            // If size could be 0, and this is followed by free(old_ptr) on NULL,
            // it's potentially a double-free
            // For now, flag if size is a variable (could be 0) and pattern matches
            if !old_ptr.is_empty() && !size_param.is_empty() {
                // Check if size is not a constant > 0
                let size_is_constant_positive =
                    size_param.parse::<u64>().map(|v| v > 0).unwrap_or(false);

                if !size_is_constant_positive {
                    // Check if this realloc is followed by if (result == NULL) { free(old_ptr); }
                    if self.is_followed_by_null_check_and_free(node, &old_ptr, source) {
                        self.realloc_zero_patterns.push((
                            node.start_position().row + 1,
                            node.start_position().column + 1,
                            format!(
                                "Potential double-free: realloc({}, {}) with size 0 may free memory, then free({}) is called on NULL",
                                old_ptr, size_param, old_ptr
                            ),
                        ));
                    }
                }
            }
        }
    }

    fn is_followed_by_null_check_and_free(
        &self,
        realloc_node: &Node,
        old_ptr: &str,
        source: &str,
    ) -> bool {
        // Walk up to find if we're in an initialization/assignment
        // Then look for sibling if-statement that checks NULL and frees

        let mut current = realloc_node.parent();
        while let Some(parent) = current {
            if parent.kind() == "init_declarator" || parent.kind() == "assignment_expression" {
                // Found the assignment, now look for sibling if-statement
                if let Some(stmt_parent) = parent.parent() {
                    if let Some(container) = stmt_parent.parent() {
                        // Look for if-statement siblings
                        for sibling in container.child_nodes() {
                            if sibling.kind() == "if_statement" {
                                // Check if this if-statement has a free(old_ptr) call
                                let if_text = get_node_text(&sibling, source);
                                let free_pattern = format!("free({})", old_ptr);
                                if if_text.contains(&free_pattern) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            current = parent.parent();
        }
        false
    }

    fn is_inside_free_call(&self, node: &Node, source: &str) -> bool {
        // Walk up to find if we're inside a free() argument list
        let mut current = node.parent();
        while let Some(parent) = current {
            if parent.kind() == "argument_list" {
                // Check if the grandparent is actually a call to free() —
                // any other call (e.g. printf(x, *global)) must NOT suppress
                // the access, or genuine UAF reads passed to unrelated
                // functions go untracked.
                if let Some(call) = parent.parent() {
                    if call.kind() == "call_expression" {
                        if let Some(func) = call.child_by_field_name("function") {
                            if func.kind() == "identifier"
                                && call_roles::is_deallocator(get_node_text(&func, source))
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            current = parent.parent();
        }
        false
    }

    /// Check for cross-function violations
    fn check_cross_function_violations(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Add stack escape violations
        for (line, col, msg) in &self.stack_escape_violations {
            violations.push(RuleViolation {
                rule_id: "MEM30-C".to_string(),
                severity: Severity::Critical,
                message: msg.clone(),
                file_path: String::new(),
                line: *line,
                column: *col,
                suggestion: Some(
                    "Do not save pointers to stack-allocated memory in global variables."
                        .to_string(),
                ),
                ..Default::default()
            });
        }

        // Add recursive UAF violations
        for (line, col, msg) in &self.recursive_patterns {
            violations.push(RuleViolation {
                rule_id: "MEM30-C".to_string(),
                severity: Severity::Critical,
                message: msg.clone(),
                file_path: String::new(),
                line: *line,
                column: *col,
                suggestion: Some(
                    "Save or guard global pointer before recursive call that may free it."
                        .to_string(),
                ),
                ..Default::default()
            });
        }

        // Add realloc zero-size violations (from text-based pattern matching)
        for (line, col, msg) in &self.realloc_zero_patterns {
            violations.push(RuleViolation {
                rule_id: "MEM30-C".to_string(),
                severity: Severity::Critical,
                message: msg.clone(),
                file_path: String::new(),
                line: *line,
                column: *col,
                suggestion: Some(
                    "Check size != 0 before calling realloc, or handle size == 0 explicitly."
                        .to_string(),
                ),
                ..Default::default()
            });
        }

        // Check for setjmp/longjmp UAF pattern
        self.check_setjmp_longjmp_pattern(node, source, violations);

        // Check for global-based UAF patterns
        // Pattern: func A frees global, func B accesses it, and main calls A then B
        self.check_call_sequence_violations(node, source, violations);

        // Note: Parameter-freed pattern removed - freeing a parameter is not itself a
        // MEM30-C violation; it's a valid API pattern (e.g., "consume" functions).
        // The actual UAF happens in the *caller* if they access the pointer after.

        // Check for signal handler freeing globals that main uses
        for handler in &self.signal_handlers {
            if let Some(freed) = self.functions_that_free.get(handler) {
                for global in freed {
                    // Check if any function accesses this global after signal could fire
                    for (func, accessed) in &self.functions_that_access {
                        if func != handler && accessed.contains(global) {
                            violations.push(RuleViolation {
                                rule_id: "MEM30-C".to_string(),
                                severity: Severity::Critical,
                                message: format!(
                                    "Signal handler '{}' frees global '{}' which is accessed in '{}' - potential UAF",
                                    handler, global, func
                                ),
                                file_path: String::new(),
                                line: 1,
                                column: 1,
                                suggestion: Some(
                                    "Avoid freeing memory in signal handlers that may be accessed elsewhere."
                                        .to_string(),
                                ),
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }

        // Check for thread function race conditions
        for thread_func in &self.thread_functions {
            if let Some(accessed) = self.functions_that_access.get(thread_func) {
                for global in accessed {
                    // Check if any other function frees this global
                    for (func, freed) in &self.functions_that_free {
                        if func != thread_func && freed.contains(global) {
                            violations.push(RuleViolation {
                                rule_id: "MEM30-C".to_string(),
                                severity: Severity::Critical,
                                message: format!(
                                    "Thread function '{}' accesses global '{}' which is freed in '{}' - race condition",
                                    thread_func, global, func
                                ),
                                file_path: String::new(),
                                line: 1,
                                column: 1,
                                suggestion: Some(
                                    "Use synchronization to protect shared memory in multi-threaded code."
                                        .to_string(),
                                ),
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }
    }

    /// Whether `scope` contains a genuine dereference of `var`: `*var`,
    /// `var->field`, or `var[i]`. Matched against the actual
    /// pointer/field/subscript expression nodes' `argument` field, never
    /// against raw text, so a comment or string literal mentioning the same
    /// variable name can't fake an access that isn't really there.
    fn scope_derefs_var(scope: &Node, var: &str, source: &str) -> bool {
        query::find_descendants_of_kinds(
            *scope,
            &[
                "pointer_expression",
                "field_expression",
                "subscript_expression",
            ],
        )
        .iter()
        .any(|n| {
            if n.kind() == "pointer_expression"
                && n.child_by_field_name("operator")
                    .is_none_or(|o| get_node_text(&o, source) != "*")
            {
                return false; // `&var` is an address-of, not a dereference
            }
            n.child_by_field_name("argument")
                .is_some_and(|a| get_node_text(&a, source) == var)
        })
    }

    /// Check for setjmp/longjmp UAF pattern
    /// Pattern: setjmp() followed by call to function that frees global and longjmps,
    /// with else branch accessing the freed global
    fn check_setjmp_longjmp_pattern(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        for if_node in query::find_descendants_of_kind(*node, "if_statement") {
            let Some(condition) = if_node.child_by_field_name("condition") else {
                continue;
            };
            let condition_calls_setjmp =
                query::find_descendants_of_kind(condition, "call_expression")
                    .iter()
                    .any(|c| {
                        c.child_by_field_name("function")
                            .is_some_and(|f| get_node_text(&f, source) == "setjmp")
                    });
            if !condition_calls_setjmp {
                continue;
            }
            let Some(consequence) = if_node.child_by_field_name("consequence") else {
                continue;
            };

            for (func_name, freed_globals) in &self.longjmp_after_free {
                let consequence_calls_func =
                    query::find_descendants_of_kind(consequence, "call_expression")
                        .iter()
                        .any(|c| {
                            c.child_by_field_name("function")
                                .is_some_and(|f| get_node_text(&f, source) == func_name.as_str())
                        });
                if !consequence_calls_func {
                    continue;
                }
                let Some(alternative) = if_node.child_by_field_name("alternative") else {
                    continue;
                };
                for global in freed_globals {
                    if Self::scope_derefs_var(&alternative, global, source) {
                        violations.push(RuleViolation {
                            rule_id: "MEM30-C".to_string(),
                            severity: Severity::Critical,
                            message: format!(
                                "setjmp/longjmp UAF: '{}' frees global '{}' and longjmps, then else branch accesses it",
                                func_name, global
                            ),
                            file_path: String::new(),
                            line: alternative.start_position().row + 1,
                            column: alternative.start_position().column + 1,
                            suggestion: Some(
                                "Do not access memory freed before longjmp in else branch."
                                    .to_string(),
                            ),
                            ..Default::default()
                        });
                    }
                }
            }
        }
    }

    /// Check for sequences like: call free_func(); call access_func();
    fn check_call_sequence_violations(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Find function bodies and check call sequences
        for func in query::find_descendants_of_kind(*node, "function_definition") {
            if let Some(body) = func.child_by_field_name("body") {
                self.analyze_call_sequence(&body, source, violations);
            }
        }
    }

    fn analyze_call_sequence(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Collect all call expressions in order
        let mut calls: Vec<(String, usize, usize)> = Vec::new();
        self.collect_calls(node, source, &mut calls);

        // Track which globals have been freed so far
        let mut freed_globals: HashSet<String> = HashSet::new();

        for (func_name, line, col) in &calls {
            // Check if this function accesses any freed globals
            if let Some(accessed) = self.functions_that_access.get(func_name) {
                for global in accessed {
                    if freed_globals.contains(global) {
                        violations.push(RuleViolation {
                            rule_id: "MEM30-C".to_string(),
                            severity: Severity::Critical,
                            message: format!(
                                "Cross-function UAF: '{}' accesses global '{}' which was freed earlier",
                                func_name, global
                            ),
                            file_path: String::new(),
                            line: *line,
                            column: *col,
                            suggestion: Some(
                                "Do not access global memory after it has been freed."
                                    .to_string(),
                            ),
                            ..Default::default()
                        });
                    }
                }
            }

            // Update freed globals based on this call
            if let Some(freed) = self.functions_that_free.get(func_name) {
                for global in freed {
                    freed_globals.insert(global.clone());
                }
            }
        }
    }

    /// Collect all call expressions under `node` in source order — order
    /// matters here (the result feeds a sequential scan in
    /// `analyze_call_sequence`). `query::find_descendants_of_kind` preserves
    /// the same left-to-right pre-order a recursive descent produces, so
    /// this is order-identical to the original recursive walk.
    fn collect_calls(&self, node: &Node, source: &str, calls: &mut Vec<(String, usize, usize)>) {
        for call in query::find_descendants_of_kind(*node, "call_expression") {
            if let Some(func) = call.child_by_field_name("function") {
                let func_name = get_node_text(&func, source).to_string();
                calls.push((
                    func_name,
                    call.start_position().row + 1,
                    call.start_position().column + 1,
                ));
            }
        }
    }

    fn get_function_name(&self, func_node: &Node, source: &str) -> String {
        if let Some(declarator) = func_node.child_by_field_name("declarator") {
            return self.extract_function_declarator_name(&declarator, source);
        }
        String::new()
    }

    fn extract_function_declarator_name(&self, node: &Node, source: &str) -> String {
        match node.kind() {
            "identifier" => get_node_text(node, source).to_string(),
            "function_declarator" => {
                if let Some(declarator) = node.child_by_field_name("declarator") {
                    self.extract_function_declarator_name(&declarator, source)
                } else {
                    String::new()
                }
            }
            "pointer_declarator" => {
                if let Some(declarator) = node.child_by_field_name("declarator") {
                    self.extract_function_declarator_name(&declarator, source)
                } else {
                    String::new()
                }
            }
            _ => String::new(),
        }
    }

    fn get_function_params(&self, func_node: &Node, source: &str) -> HashSet<String> {
        let mut params = HashSet::new();
        if let Some(declarator) = func_node.child_by_field_name("declarator") {
            self.extract_params_from_declarator(&declarator, source, &mut params);
        }
        params
    }

    fn extract_params_from_declarator(
        &self,
        node: &Node,
        source: &str,
        params: &mut HashSet<String>,
    ) {
        match node.kind() {
            "function_declarator" => {
                if let Some(parameters) = node.child_by_field_name("parameters") {
                    for param in parameters.child_nodes() {
                        if param.kind() == "parameter_declaration" {
                            if let Some(declarator) = param.child_by_field_name("declarator") {
                                let name = self.extract_declarator_name(&declarator, source);
                                if !name.is_empty() {
                                    params.insert(name);
                                }
                            }
                        }
                    }
                }
            }
            "pointer_declarator" => {
                if let Some(declarator) = node.child_by_field_name("declarator") {
                    self.extract_params_from_declarator(&declarator, source, params);
                }
            }
            _ => {}
        }
    }

    fn extract_declarator_name(&self, node: &Node, source: &str) -> String {
        match node.kind() {
            "identifier" => get_node_text(node, source).to_string(),
            "pointer_declarator" | "init_declarator" => {
                if let Some(declarator) = node.child_by_field_name("declarator") {
                    self.extract_declarator_name(&declarator, source)
                } else {
                    // Try to find identifier child
                    for child in node.child_nodes() {
                        if child.kind() == "identifier" {
                            return get_node_text(&child, source).to_string();
                        }
                    }
                    String::new()
                }
            }
            "array_declarator" => {
                // int arr[10] - get the identifier
                for child in node.child_nodes() {
                    if child.kind() == "identifier" {
                        return get_node_text(&child, source).to_string();
                    }
                }
                String::new()
            }
            _ => String::new(),
        }
    }

    fn extract_base_variable(&self, node: &Node, source: &str) -> String {
        match node.kind() {
            "identifier" => get_node_text(node, source).to_string(),
            "pointer_expression" | "field_expression" | "subscript_expression" => {
                if let Some(arg) = node.child_by_field_name("argument") {
                    self.extract_base_variable(&arg, source)
                } else {
                    String::new()
                }
            }
            "parenthesized_expression" => {
                for child in node.child_nodes() {
                    if child.kind() != "(" && child.kind() != ")" {
                        return self.extract_base_variable(&child, source);
                    }
                }
                String::new()
            }
            "cast_expression" => {
                if let Some(value) = node.child_by_field_name("value") {
                    self.extract_base_variable(&value, source)
                } else {
                    String::new()
                }
            }
            _ => String::new(),
        }
    }
}

/// Which branch of an if-statement corresponds to realloc returning NULL
#[derive(Debug, PartialEq)]
enum ReallocNullBranch {
    Then, // if (result == NULL) or if (!result) — then-branch is the NULL case
    Else, // if (result) or if (result != NULL) — else-branch is the NULL case
}

/// A literal, or an identifier that reads as a named constant (all-caps,
/// no lowercase) rather than a variable -- the same "known value, not
/// something else's current value" test `EqPred`'s condition parsing and
/// the branch-sibling status-assignment scan both need.
fn is_all_caps_or_literal_constant(node: &Node, source: &str) -> bool {
    match node.kind() {
        "number_literal" | "char_literal" => true,
        "identifier" => {
            let t = get_node_text(node, source);
            t.chars().any(|c| c.is_ascii_uppercase()) && !t.chars().any(|c| c.is_ascii_lowercase())
        }
        _ => false,
    }
}

/// `lv` is (or, `negated`, is not) one of `constants`: what an `if`
/// condition of the form `x == A`, `x == A || x == B` or `x != A` asserts on
/// the arm it guards, with `A`/`B` literals or ALL_CAPS names. Two such
/// predicates on the same `lv` can be provably disjoint, which is what makes
/// a free under one of them not a free under the other.
#[derive(Clone, Debug, PartialEq, Eq)]
struct EqPred {
    lv: LValue,
    constants: HashSet<String>,
    negated: bool,
    /// The tested lvalue is reached through a pointer (`*rc`, `q->rc`,
    /// `rc[0]`), so a callee handed that pointer (`h(rc)`, `h(q)`) can
    /// change it.
    via_pointer: bool,
    /// Where the variable at the root of `lv` is declared, when that is a
    /// parameter or a non-`static` local of the function: the same spelling
    /// in another scope (an inner block's own `int rc`, a global) is another
    /// object, and two predicates speak of one value only when this agrees.
    /// `None` for anything else, which is never recorded.
    decl: Option<usize>,
}

impl EqPred {
    /// Whether no value of `lv` satisfies both `self` and `other`.
    fn disjoint_from(&self, other: &EqPred) -> bool {
        self.lv == other.lv
            && self.decl.is_some()
            && self.decl == other.decl
            && self.constants_disjoint_from(other)
    }

    /// Whether no value satisfies both tests, read as tests of one value:
    /// what [`Self::disjoint_from`] asks beyond whether both speak of the
    /// same object.
    fn constants_disjoint_from(&self, other: &EqPred) -> bool {
        match (self.negated, other.negated) {
            (false, false) => self.constants.is_disjoint(&other.constants),
            (false, true) => self.constants.is_subset(&other.constants),
            (true, false) => other.constants.is_subset(&self.constants),
            // Two complements always overlap on an unknown domain.
            (true, true) => false,
        }
    }

    fn negation(&self) -> EqPred {
        EqPred {
            lv: self.lv.clone(),
            constants: self.constants.clone(),
            negated: !self.negated,
            via_pointer: self.via_pointer,
            decl: self.decl,
        }
    }
}

/// The subset of `MemoryAnalyzer`'s fields that are forked across an
/// `if`/`else` branch and either merged back (via `MemoryAnalyzer::
/// merge_if_branches`) or restored verbatim before the else-branch walk.
#[derive(Clone)]
struct BranchState {
    freed_vars: HashSet<LValue>,
    /// Objects whose free happened only on paths where predicates on other
    /// lvalues held: `if (rep->type == ARRAY) zfree(rep->val.array);`
    /// records `rep->val.array -> [rep->type == ARRAY]`, and a free nested
    /// under two such tests records both. A later arm guarded by a
    /// predicate disjoint from ANY of them -- `if (rep->type == MAP)` --
    /// does not have the object freed. A predicate is dropped
    /// when its lvalue is assigned; the record is ignored once the object
    /// is no longer in `freed_vars`.
    freed_under: HashMap<LValue, Vec<EqPred>>,
    /// Where each freed object was freed. Forked with `freed_vars`: the
    /// preprocessor-split test compares a report site against this, and a
    /// then-branch free must not become the "prior free" the else-branch
    /// is measured from.
    freed_at: HashMap<LValue, usize>,
    nullified_vars: HashSet<LValue>,
    aliases: AliasMap,
    element_cut: HashSet<LValue>,
    realloc_updated: HashSet<LValue>,
    realloc_invalidated: HashSet<LValue>,
}

impl BranchState {
    fn fork(analyzer: &MemoryAnalyzer) -> Self {
        Self {
            freed_vars: analyzer.freed_vars.clone(),
            freed_under: analyzer.freed_under.clone(),
            freed_at: analyzer.freed_at.clone(),
            nullified_vars: analyzer.nullified_vars.clone(),
            aliases: analyzer.aliases.clone(),
            element_cut: analyzer.element_cut.clone(),
            realloc_updated: analyzer.realloc_updated.clone(),
            realloc_invalidated: analyzer.realloc_invalidated.clone(),
        }
    }

    fn restore(&self, analyzer: &mut MemoryAnalyzer) {
        analyzer.freed_vars = self.freed_vars.clone();
        analyzer.freed_under = self.freed_under.clone();
        analyzer.freed_at = self.freed_at.clone();
        analyzer.nullified_vars = self.nullified_vars.clone();
        analyzer.aliases = self.aliases.clone();
        analyzer.element_cut = self.element_cut.clone();
        analyzer.realloc_updated = self.realloc_updated.clone();
        analyzer.realloc_invalidated = self.realloc_invalidated.clone();
    }

    /// This path leaves `lv` holding NULL, so nothing it pointed to is
    /// reachable through it any more.
    fn forget_freed(&mut self, lv: &LValue) {
        self.freed_vars.remove(lv);
        self.freed_under.remove(lv);
        self.freed_at.remove(lv);
        self.realloc_invalidated.remove(lv);
    }
}

struct MemoryAnalyzer {
    // Track which variables are currently freed
    freed_vars: HashSet<LValue>,
    // See `BranchState::freed_under`.
    freed_under: HashMap<LValue, Vec<EqPred>>,
    // Byte offset (start_byte) of the free site that most recently marked each
    // name freed. Consulted only on a candidate double-free, to detect whether a
    // preprocessor conditional directive separates the two free sites.
    freed_at: HashMap<LValue, usize>,
    // Track aliases: if alias = ptr, then aliases[alias] = ptr
    aliases: AliasMap,
    // Alias keys whose link is not followed for an ELEMENT key: one side was
    // stepped (`q++`, `p++`) since the alias was made, so `q[0]` and `p[0]`
    // name different slots. The scalar alias itself stays (a use of `q`
    // after `free(p)` is still one of the freed block). A union at merges:
    // not following a link only forgets.
    element_cut: HashSet<LValue>,
    // Track which variables have been set to NULL after free
    nullified_vars: HashSet<LValue>,
    // Track realloc old pointers that have been updated to new pointer
    realloc_updated: HashSet<LValue>,
    // Track realloc relationships: realloc_map[old_ptr] = new_ptr
    // When we see new_ptr = realloc(old_ptr, ...), old_ptr becomes potentially invalid
    realloc_invalidated: HashSet<LValue>,
    // Maps realloc result variable -> original pointers that were invalidated.
    // Used to clear invalidation in else-branches where realloc returned NULL
    // (meaning the original pointer is still valid).
    realloc_source: HashMap<LValue, Vec<LValue>>,
    // Track union members - when one member is freed, all are freed. Keyed by
    // the base variable's name (union tracking is base-variable-scoped, not
    // field-sensitive); values are the member LValues so they stay
    // comparable against freed_vars/realloc_invalidated.
    union_members: HashMap<String, HashSet<LValue>>,
    // Function-like "safe free" macros (free AND null their arg): macro name ->
    // nulled parameter indices. A call to one of these clears the freed state of
    // its argument, matching the macro's own `= NULL` (Phase 2c-iii).
    macro_null_params: HashMap<String, Vec<usize>>,
    // Function-like macros whose whole expansion is the null assignment of a
    // parameter (`#define CLEAR(x) ((x) = NULL)`): macro name -> that
    // parameter's index. A call to one is that assignment and nothing else.
    macro_only_null_params: HashMap<String, Vec<usize>>,
    // Function-like macros that overwrite a destination parameter (hostap's
    // `os_memset`): macro name -> destination parameter indices. The macro
    // half of `clear_freed_paths_overwritten_by_clearing_call`.
    macro_clear_params: HashMap<String, Vec<usize>>,
    // Function-like macros, the project's merged with this file's own: what
    // `macro_freed_param_indices` expands.
    function_macros: Arc<HashMap<String, FunctionMacro>>,
    // Names of union *typedefs* in this translation unit (e.g.
    // `typedef union {...} ptr_union_t;` -> "ptr_union_t"). Used to recognize
    // union-typed variable declarations. File-global; cloned per function.
    union_typedef_names: HashSet<String>,
    // Names of variables in the CURRENT function declared with a union type
    // (directly `union {...}`/`union Tag`, or a union typedef). ONLY for these
    // does freeing one member invalidate the sibling members (genuine storage
    // aliasing). Struct/struct-pointer bases are excluded, which prevents the
    // struct-field-free cascade FP — e.g. `free(data->state.range)` must not
    // poison `data->state` / other `data->*` fields. Repopulated per
    // function in `analyze_function`.
    union_typed_vars: HashSet<String>,
    // Cross-file function summaries from prescan. When a callee's real
    // `frees_params` is known, it overrides the name-based free heuristic
    // below — see `process_call_expression`.
    function_summaries: ScopedTable<FunctionSummary>,
    // `#define ALIAS target` map (project-wide plus this file); a callee is
    // dispatched on the name its alias chain ends at.
    macro_aliases: HashMap<String, String>,
    // Function-like macros with more than one live definition (project-wide
    // plus this file). A callee named here whose only claim to being a free
    // is its NAME is treated as an opaque call, not a free.
    ambiguous_macros: HashSet<String>,
    /// Callees that never return to this function (`exit`, `abort`,
    /// `longjmp`, anything declared noreturn). A branch ending in one has
    /// no join edge: whatever it freed is not carried past the `if`,
    /// `switch` or label it sits in.
    noreturn_names: HashSet<String>,
    // Typedefs that hide a pointer, and the project-wide one-level typedef
    // alias map. `arg_can_be_freed` needs both to tell a genuine non-pointer
    // argument from a pointer wearing an alias.
    pointer_typedef_names: Arc<HashSet<String>>,
    typedef_types: Arc<HashMap<String, String>>,
    /// The open `break` targets around the statement being walked, innermost
    /// last: `Some(exits)` for a loop, collecting the state at each `break`
    /// and `continue` that leaves its body, `None` for a `switch`, whose
    /// `break` belongs to the switch and is merged by `merge_switch_arms`.
    /// Read by `Frame::AfterLoop` Each exit records whether it
    /// was a `continue`, which re-tests the loop's condition before it can
    /// reach the code after the loop; a `break` does not.
    breakables: Vec<Option<Vec<(BranchState, bool)>>>,
    /// Known compile-time constant values (project `#define`s and
    /// enumerators plus this file's), for `equality_predicate`.
    macro_constants: const_eval::MacroConstantMap,
    /// Every place in the function being walked that may change a variable,
    /// for asking whether a tested value changed since it was tested.
    write_index: WriteIndex,
    /// What each function-like macro invoked in this function writes; see
    /// [`MacroWriteTable`].
    macro_writes: RefCell<HashMap<String, MacroWrites>>,
    /// The file's object-like macros, shared by its functions' walks; see
    /// [`MacroWriteTable`].
    object_macros: Arc<OnceLock<ObjectMacroTimeline>>,
    /// Every `#define` of the scanned files and headers, for an object-like
    /// macro this file does not define (`MacroWriteTable::header_macros`).
    header_macros: Arc<HashMap<String, Vec<MacroDefinition>>>,
    /// [`MacroWriteTable::names_memo`], kept for the function.
    macro_names: RefCell<HashMap<(String, usize), MacroNames>>,
    /// [`MacroWriteTable::expansions`], kept for the function.
    macro_expansions: std::cell::Cell<usize>,
}

/// Whether the lvalue `node` names is reached through a pointer: a `*`
/// dereference, a `->` or a subscript anywhere on its path (`*rc`, `q->rc`,
/// `(*q).rc`, `rc[0]`, `s.rc[0]`), so a callee handed that pointer can
/// change it. An array handed to a call is a pointer to its elements.
fn reached_through_pointer(node: &Node, source: &str) -> bool {
    let mut n = *node;
    loop {
        n = match n.kind() {
            "parenthesized_expression" => match n.named_child(0) {
                Some(inner) => inner,
                None => return false,
            },
            "cast_expression" => match n.child_by_field_name("value") {
                Some(inner) => inner,
                None => return false,
            },
            "field_expression" => {
                if n.child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "->")
                {
                    return true;
                }
                match n.child_by_field_name("argument") {
                    Some(inner) => inner,
                    None => return false,
                }
            }
            "subscript_expression" => return true,
            "pointer_expression" => return !is_address_of(&n, source),
            _ => return false,
        };
    }
}

/// The variable an lvalue path starts from (`rc` in `*rc`, `s.rc[0]`,
/// `(q)->rc`), through parentheses and casts.
fn root_identifier<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    let mut n = *node;
    loop {
        n = match n.kind() {
            "identifier" => return Some(n),
            "parenthesized_expression" => n.named_child(0)?,
            "cast_expression" => n.child_by_field_name("value")?,
            "field_expression" | "subscript_expression" | "pointer_expression" => {
                n.child_by_field_name("argument")?
            }
            _ => return None,
        };
    }
}

/// Where the root variable of the lvalue `node` is declared, when it is a
/// parameter or a non-`static` local (see `EqPred::decl`).
fn automatic_root_decl(node: &Node, source: &str) -> Option<usize> {
    let ident = root_identifier(node)?;
    GlobalTracker::automatic_declarator(&ident, source).map(|d| d.start_byte())
}

/// Where the variable `ident` names is declared, whatever its storage.
fn binding_of(ident: &Node, source: &str) -> Option<usize> {
    let name = get_node_text(ident, source);
    ast_utils::resolve_identifier_declarator(ident, name, source).map(|(_, d)| d.start_byte())
}

/// Whether a write to storage rooted at a variable spelled like `pred`'s
/// may change the value `pred` tests. `binding` is where the written
/// variable is declared, when that was resolved (only for a spelling the
/// function declares more than once): another declaration is another
/// object. A call handed the variable or a member of it (`by_pointer_arg`)
/// can change only what that points to; a member (`within`, `h(s.rc)`)
/// reaches only the values tested under it, not `s.other` or `rep->type`
/// beside the `rep->v` that `free(rep->v)` is handed.
fn write_may_change(site: &IndexedWrite, pred: &EqPred) -> bool {
    site.binding.is_none_or(|b| Some(b) == pred.decl)
        && (!site.by_pointer_arg || pred.via_pointer)
        && site
            .within
            .as_ref()
            .is_none_or(|w| pred.lv == *w || pred.lv.is_inside(w))
}

/// A [`WriteSite`] as the [`WriteIndex`] keeps it under its root.
#[derive(Clone)]
struct IndexedWrite {
    byte: usize,
    by_pointer_arg: bool,
    binding: Option<usize>,
    within: Option<LValue>,
}

/// What a function-like macro invocation may write, beyond what a call
/// with the same arguments would (see [`KnownMacroWrites`]). `None` for an
/// invocation whose definition is not known.
type MacroWrites = Option<KnownMacroWrites>;

/// What a function-like macro whose definition is known may write.
#[derive(Clone)]
struct KnownMacroWrites {
    /// The parameter positions it writes, after nested macros expand.
    written: Vec<usize>,
    /// The parameter positions every live definition writes.
    written_in_every_build: Vec<usize>,
    /// The identifiers its body names that are not parameters
    /// (`#define RETRY() (rc = g())` writes the caller's `rc`).
    free: Vec<String>,
    /// The parameter positions whose address it takes
    /// (`#define REG(x) reg(&(x))`): the pointer may be kept by whatever
    /// it is handed to.
    addressed: Vec<usize>,
    /// The identifiers that are not parameters whose address it takes.
    addressed_free: Vec<String>,
}

/// The function-like macros a write search reads, and what each one is
/// found to write (memoised per name).
struct MacroWriteTable<'a> {
    table: &'a HashMap<String, FunctionMacro>,
    cache: &'a RefCell<HashMap<String, MacroWrites>>,
    /// The file's object-like `#define`s, read the first time a bare
    /// identifier statement asks.
    objects: &'a OnceLock<ObjectMacroTimeline>,
    /// Every `#define` of the scanned files and headers: where an
    /// object-like macro the file neither defines nor undefines gets its
    /// replacement lists.
    header_macros: &'a HashMap<String, Vec<MacroDefinition>>,
    /// [`Self::names_in_every_build`] by name and line, for the answers no
    /// cycle cut short: a macro used twice in one expansion is followed
    /// once.
    names_memo: &'a RefCell<HashMap<(String, usize), MacroNames>>,
    /// The definitions [`Self::names_in_every_build`] has expanded in the
    /// function so far. Macros that name each other in cycles can be
    /// reached by exponentially many paths, which a memo of uncut answers
    /// does not shorten: past `MAX_EXPANSIONS` every walk in the function
    /// answers `Unknown`, which cuts every link, so it can only miss a
    /// finding.
    expansions: &'a std::cell::Cell<usize>,
    source: &'a str,
}

/// What a macro name stands for to the element-alias cut
/// ([`MacroWriteTable::names_in_every_build`]).
#[derive(Clone)]
enum MacroNames {
    /// The name is no macro on the line.
    NotMacro,
    /// The variables it may write in every build.
    Writes(HashSet<String>),
    /// Its expansion nests past what is followed: it may write anything.
    Unknown,
}

/// One walk of [`MacroWriteTable::names_in_every_build`] from a use.
#[derive(Default)]
struct MacroWalk {
    /// A cycle or a cap stopped the walk below the macro being read, so
    /// its answer depends on where the walk began and is not memoised.
    cut_short: bool,
}

/// The definitions of a macro name on a line, as
/// [`MacroWriteTable::definitions_at`] finds them.
enum MacroDefinitionsAt {
    NotMacro,
    /// Some build leaves the name undefined, or one of its definitions is
    /// unreadable: a fact every build must hold names nothing.
    NamesNothing,
    /// Each live definition's replacement list and parameters.
    Bodies(Vec<(String, Vec<String>)>),
}

impl MacroWriteTable<'_> {
    /// What a call of `name` writes as a macro, or `Some(None)` when it is
    /// none: `None` for a function.
    fn writes(&self, name: &str) -> Option<MacroWrites> {
        if let Some(found) = self.cache.borrow().get(name) {
            return Some(found.clone());
        }
        let found = if let Some(m) = self.table.get(name) {
            let written = crate::analyze::macro_expand::macro_writes_param_indices(
                self.table,
                name,
                crate::analyze::macro_expand::Live::Any,
            );
            // Every free identifier of the body counts, function names and
            // constants included: naming more than the body writes only
            // forgets more, never records a free.
            let free: Vec<String> = crate::analyze::macro_expand::body_identifiers(&m.body)
                .into_iter()
                .filter(|id| !m.params.iter().any(|p| p == id))
                .collect();
            let (addressed, addressed_free) = crate::analyze::macro_expand::macro_address_taken(
                self.table,
                name,
                &is_all_caps_name,
            );
            let written_in_every_build = crate::analyze::macro_expand::macro_writes_param_indices(
                self.table,
                name,
                crate::analyze::macro_expand::Live::All,
            );
            Some(KnownMacroWrites {
                written,
                written_in_every_build,
                free,
                addressed,
                addressed_free,
            })
        } else if is_all_caps_name(name) {
            // Spelled as a macro, with no definition in sight: it may do
            // anything to its arguments.
            None
        } else {
            return None;
        };
        self.cache
            .borrow_mut()
            .insert(name.to_string(), found.clone());
        Some(found)
    }

    /// The identifiers the object-like macros this file defines as `name`
    /// on `line` (from 1) name, and those of them whose address a body
    /// takes: `RETRY;` under `#define RETRY rc = retry()` writes `rc`, and
    /// `REGRC;` under `#define REGRC reg(&rc)` hands a pointer to it on.
    /// Empty when the file defines no such macro.
    fn object_writes(&self, name: &str, line: usize) -> ObjectMacroWrites {
        let timeline = self
            .objects
            .get_or_init(|| ObjectMacroTimeline::of(self.source));
        let bodies = &timeline.in_force(name, line).bodies;
        let named = |ids: fn(&str) -> Vec<String>| -> Vec<String> {
            bodies
                .iter()
                .flat_map(|body| ids(body))
                .filter(|id| id != name)
                .collect()
        };
        ObjectMacroWrites {
            written: named(crate::analyze::macro_expand::body_identifiers),
            addressed: named(crate::analyze::macro_expand::address_taken_identifiers),
        }
    }

    /// The variables an object-like macro defined as `name` on `line`
    /// (from 1), by this file or by a header it does not override, may
    /// write in every build that compiles the line, through the macros its
    /// body uses in turn: `ADVQ2` under `#define ADVQ2 ADVQ` and
    /// `#define ADVQ (q++)` writes `q`. `Writes(empty)` or `NotMacro` when
    /// it writes nothing or is no object-like macro there.
    fn object_names_in_every_build(&self, name: &str, line: usize) -> MacroNames {
        if self.table.contains_key(name)
            && !self
                .objects
                .get_or_init(|| ObjectMacroTimeline::of(self.source))
                .defines(name)
        {
            // A function-like macro's name with no call is no expansion.
            return MacroNames::NotMacro;
        }
        self.names_in_every_build(name, line, &mut Vec::new(), &mut MacroWalk::default())
    }

    /// The live definitions of the macro `name` on `line`: this file's
    /// object-like ones in force there, else the function-like table's,
    /// else, for a name the file never defines or undefines, the
    /// object-like ones the scanned headers give it.
    fn definitions_at(&self, name: &str, line: usize) -> MacroDefinitionsAt {
        let timeline = self
            .objects
            .get_or_init(|| ObjectMacroTimeline::of(self.source));
        let in_force = timeline.in_force(name, line);
        if !in_force.bodies.is_empty() {
            if in_force.inherits {
                return MacroDefinitionsAt::NamesNothing;
            }
            return MacroDefinitionsAt::Bodies(
                in_force
                    .bodies
                    .into_iter()
                    .map(|body| (body, Vec::new()))
                    .collect(),
            );
        }
        if let Some(m) = self.table.get(name) {
            let own = [Some(m.clone())];
            let all: &[Option<FunctionMacro>] = if m.alternatives.is_empty() {
                &own
            } else {
                &m.alternatives
            };
            if all.iter().any(Option::is_none) {
                return MacroDefinitionsAt::NamesNothing;
            }
            return MacroDefinitionsAt::Bodies(
                all.iter()
                    .flatten()
                    .map(|d| (d.body.clone(), d.params.clone()))
                    .collect(),
            );
        }
        if timeline.defines(name) {
            return MacroDefinitionsAt::NotMacro;
        }
        let Some(defs) = self.header_macros.get(name).filter(|d| !d.is_empty()) else {
            return MacroDefinitionsAt::NotMacro;
        };
        let mut bodies = Vec::new();
        for def in defs {
            match def {
                MacroDefinition::Object { body } => bodies.push((body.clone(), Vec::new())),
                _ => return MacroDefinitionsAt::NamesNothing,
            }
        }
        MacroDefinitionsAt::Bodies(bodies)
    }

    /// The variables that are no macro which the macro `name` may write on
    /// `line` in every build, after the macros its body uses expand in
    /// turn (the parameters of a function-like one left out). A body
    /// writes what it steps, assigns, writes through or takes the address
    /// of, what it hands to a written parameter of a function-like macro,
    /// and anything it hands to an all-caps macro whose definition is not
    /// in sight; a read (`(void)q`, `q != NULL`) writes nothing. A step one
    /// build's definition makes and another's does not is a step only some
    /// build makes, and a fact that keeps a finding quiet must hold in
    /// every build (ADR-0010 D1), so the definitions in force meet by
    /// intersection. A name some build leaves undefined writes nothing, and
    /// so does a macro met again inside its own expansion. One nested past
    /// `MAX_NESTING`, or met after `MAX_EXPANSIONS` definitions have been
    /// expanded in the function ([`Self::expansions`]), is `Unknown`: it
    /// may write anything. Answers no cycle cut short are kept by name and
    /// place among the file's directives: between two directives a macro
    /// stands for the same definitions on every line.
    fn names_in_every_build(
        &self,
        name: &str,
        line: usize,
        active: &mut Vec<String>,
        walk: &mut MacroWalk,
    ) -> MacroNames {
        let position = self
            .objects
            .get_or_init(|| ObjectMacroTimeline::of(self.source))
            .position(line);
        let key = (name.to_string(), position);
        if let Some(found) = self.names_memo.borrow().get(&key) {
            return found.clone();
        }
        let outer_cut_short = std::mem::replace(&mut walk.cut_short, false);
        let found = self.names_in_every_build_unmemoised(name, line, active, walk);
        if !walk.cut_short {
            self.names_memo.borrow_mut().insert(key, found.clone());
        }
        walk.cut_short |= outer_cut_short;
        found
    }

    /// [`Self::names_in_every_build`] without the memo.
    fn names_in_every_build_unmemoised(
        &self,
        name: &str,
        line: usize,
        active: &mut Vec<String>,
        walk: &mut MacroWalk,
    ) -> MacroNames {
        const MAX_NESTING: usize = 64;
        const MAX_EXPANSIONS: usize = 16384;
        let definitions = match self.definitions_at(name, line) {
            MacroDefinitionsAt::NotMacro => return MacroNames::NotMacro,
            MacroDefinitionsAt::NamesNothing => return MacroNames::Writes(HashSet::new()),
            MacroDefinitionsAt::Bodies(bodies) => bodies,
        };
        if active.iter().any(|a| a == name) {
            walk.cut_short = true;
            return MacroNames::Writes(HashSet::new());
        }
        let expanded = self.expansions.get() + 1;
        self.expansions.set(expanded);
        if active.len() >= MAX_NESTING || expanded > MAX_EXPANSIONS {
            walk.cut_short = true;
            return MacroNames::Unknown;
        }
        active.push(name.to_string());
        let mut every: Option<HashSet<String>> = None;
        let mut unknown = false;
        for (body, params) in definitions {
            let mut written = HashSet::new();
            let own = |id: &String| id != name && !params.contains(id);
            for id in crate::analyze::macro_expand::identifiers_body_may_write(&body) {
                if own(&id) && !self.is_macro_at(&id, line) {
                    written.insert(id);
                }
            }
            for (callee, args) in crate::analyze::macro_expand::calls_in_body(&body) {
                if !own(&callee) {
                    continue;
                }
                let positions: Vec<usize> = if self.table.contains_key(&callee) {
                    crate::analyze::macro_expand::macro_writes_param_indices(
                        self.table,
                        &callee,
                        crate::analyze::macro_expand::Live::All,
                    )
                } else if is_all_caps_name(&callee) && !self.is_macro_at(&callee, line) {
                    (0..args.len()).collect()
                } else {
                    Vec::new()
                };
                for at in positions {
                    let Some(arg) = args.get(at) else { continue };
                    written.extend(
                        crate::analyze::macro_expand::body_identifiers(arg)
                            .into_iter()
                            .filter(|id| own(id) && !self.is_macro_at(id, line)),
                    );
                }
            }
            for id in crate::analyze::macro_expand::body_identifiers(&body) {
                if !own(&id) {
                    continue;
                }
                match self.names_in_every_build(&id, line, active, walk) {
                    MacroNames::NotMacro => {}
                    MacroNames::Writes(inner) => written.extend(inner),
                    MacroNames::Unknown => unknown = true,
                }
            }
            every = Some(match every {
                None => written,
                Some(so_far) => so_far.intersection(&written).cloned().collect(),
            });
        }
        active.pop();
        if unknown {
            return MacroNames::Unknown;
        }
        MacroNames::Writes(every.unwrap_or_default())
    }

    /// Whether `name` is a macro on `line` ([`Self::definitions_at`]).
    fn is_macro_at(&self, name: &str, line: usize) -> bool {
        !matches!(
            self.definitions_at(name, line),
            MacroDefinitionsAt::NotMacro
        )
    }
}

/// The operands of a subscript the walk visits for what they do: the
/// index, and the array operand unless it is a plain path. A step or a
/// rebinding there (`(q++)[0]`, `a[q++ != 0]`, `a[(q = r) != 0]`,
/// `NEXT[0]`) changes what `q` points at. A path operand (`s->v[i]`) is
/// checked with the subscript and not visited twice.
fn evaluated_subscript_operands<'a>(subscript: &Node<'a>, source: &str) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    if let Some(array) = subscript.child_by_field_name("argument") {
        if array.kind() == "identifier" || lvalue_of(&array, source).is_none() {
            out.push(array);
        }
    }
    if let Some(index) = subscript.child_by_field_name("index") {
        if !is_preproc_if_zero(&index, source) && index.kind() != "sizeof_expression" {
            out.push(index);
        }
    }
    out
}

/// Whether `identifier` is read by the preprocessor rather than expanded
/// in code: the name an `#ifdef`/`#ifndef` tests, or anything in an
/// `#if`/`#elif` condition (`defined(ADVQ)` included).
fn in_preprocessor_condition(identifier: &Node) -> bool {
    let mut child = *identifier;
    while let Some(parent) = child.parent() {
        let kind = parent.kind();
        if kind == "preproc_defined" {
            return true;
        }
        if kind.starts_with("preproc_") {
            let field = |f: &str| {
                parent
                    .child_by_field_name(f)
                    .is_some_and(|n| n.id() == child.id())
            };
            return field("name") || field("condition");
        }
        // Only an expression climbs to a directive's condition: anything
        // else (a statement, a declaration) is code, and stopping there
        // keeps the climb short in deeply nested code.
        if !kind.ends_with("_expression") && kind != "argument_list" {
            return false;
        }
        child = parent;
    }
    false
}

/// What an object-like macro statement may write: every identifier its
/// body names, and those whose address the body takes.
struct ObjectMacroWrites {
    written: Vec<String>,
    addressed: Vec<String>,
}

/// The object-like macro a bare identifier statement (`RETRY;`) invokes,
/// when the file defines one of that name.
fn object_macro_statement<'a>(
    node: &Node<'a>,
    source: &str,
    macros: &MacroWriteTable,
) -> Option<(String, ObjectMacroWrites)> {
    if node.kind() != "expression_statement" || node.named_child_count() != 1 {
        return None;
    }
    let ident = node.named_child(0).filter(|c| c.kind() == "identifier")?;
    let name = get_node_text(&ident, source);
    let writes = macros.object_writes(name, node.start_position().row + 1);
    (!writes.written.is_empty()).then(|| (name.to_string(), writes))
}

/// Whether `n` is a call, an `asm` statement, or an object-like macro
/// statement, that may run code which writes through a pointer an earlier
/// call kept. `free` runs none: the release a test was recorded for is no
/// write to the status.
fn may_run_caller_code(n: &Node, source: &str, macros: &MacroWriteTable) -> bool {
    match n.kind() {
        "call_expression" => n
            .child_by_field_name("function")
            .is_none_or(|f| get_node_text(&f, source) != "free"),
        "gnu_asm_expression" => true,
        _ => object_macro_statement(n, source, macros).is_some(),
    }
}

/// When `n` invokes a macro (a function-like one, or an object-like
/// macro statement), the variables whose address its expansion takes:
/// `rc` for `REG(rc)` under `#define REG(x) reg(&(x))`, or for `REGRC;`
/// under `#define REGRC reg(&rc)`. Empty for a macro whose definition is
/// not known, whose writes already count every argument. `None` for
/// anything but a macro invocation.
fn macro_addresses(n: &Node, source: &str, macros: &MacroWriteTable) -> Option<Vec<String>> {
    match n.kind() {
        "call_expression" => {
            let callee = n
                .child_by_field_name("function")
                .filter(|f| f.kind() == "identifier")?;
            let writes = macros.writes(get_node_text(&callee, source))?;
            let Some(known) = writes else {
                return Some(Vec::new());
            };
            let mut out = known.addressed_free.clone();
            let args = n.child_by_field_name("arguments")?;
            for (i, arg) in args.named_child_nodes().enumerate() {
                if !known.addressed.contains(&i) {
                    continue;
                }
                let mut pending = vec![arg];
                while let Some(m) = pending.pop() {
                    if m.kind() == "identifier" {
                        out.push(get_node_text(&m, source).to_string());
                    }
                    pending.extend(m.child_nodes());
                }
            }
            Some(out)
        }
        "expression_statement" => {
            object_macro_statement(n, source, macros).map(|(_, writes)| writes.addressed)
        }
        _ => None,
    }
}

/// Whether the value of a child of `parent` may reach anything that
/// outlives the statement, so may be a pointer a call there was handed
/// (`int *q = keep(&rc);`), given `parent_kept` for `parent` itself. Not so
/// under a full expression statement or a `(void)` cast, which discard it,
/// nor as an `if`, `while` or `switch` condition or an operand of a
/// comparison, `&&`, `||` or `!`, which only test it. Parentheses pass on
/// what holds for them. Read from the parent as the walk goes down, since
/// tree-sitter finds a node's parent by walking down from the root.
fn value_kept_under(parent: &Node, parent_kept: bool, source: &str) -> bool {
    match parent.kind() {
        "parenthesized_expression" => parent_kept,
        "expression_statement"
        | "if_statement"
        | "while_statement"
        | "do_statement"
        | "switch_statement"
        | "condition_clause" => false,
        "cast_expression" => parent
            .child_by_field_name("type")
            .is_none_or(|t| get_node_text(&t, source).trim() != "void"),
        "unary_expression" => parent
            .child_by_field_name("operator")
            .is_none_or(|op| get_node_text(&op, source) != "!"),
        "binary_expression" => parent.child_by_field_name("operator").is_none_or(|op| {
            !matches!(
                get_node_text(&op, source),
                "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||"
            )
        }),
        _ => true,
    }
}

/// The variables and field chains whose value `value` may pass on as a
/// pointer: `rc` in `rc`, `x ? rc : 0`, `rc + 1`, `(f(), rc)` or `{ rc, 0 }`,
/// but not where it is dereferenced, subscripted, compared or handed to a
/// call (calls are read on their own).
fn passed_on_values<'a>(value: &Node<'a>, source: &str) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    let mut pending = vec![*value];
    while let Some(n) = pending.pop() {
        let n = unwrap_parens_and_casts(&n);
        if is_variable_or_field_chain(&n) {
            out.push(n);
            continue;
        }
        match n.kind() {
            "conditional_expression" => pending.extend(
                ["consequence", "alternative"]
                    .iter()
                    .filter_map(|f| n.child_by_field_name(f)),
            ),
            "update_expression" => pending.extend(n.child_by_field_name("argument")),
            "comma_expression" | "assignment_expression" => {
                pending.extend(n.child_by_field_name("right"))
            }
            "binary_expression" => {
                let compares = n.child_by_field_name("operator").is_some_and(|op| {
                    matches!(
                        get_node_text(&op, source),
                        "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||"
                    )
                });
                if !compares {
                    pending.extend(
                        ["left", "right"]
                            .iter()
                            .filter_map(|f| n.child_by_field_name(f)),
                    );
                }
            }
            "initializer_list" => pending.extend(n.named_child_nodes()),
            "initializer_pair" => pending.extend(n.child_by_field_name("value")),
            _ => {}
        }
    }
    out
}

/// `SETRC`, `RETRY2`: a name spelled the way C spells macros. An
/// undefined callee spelled so is read as a macro that may write any of its
/// arguments; one spelled otherwise (`setrc(rc)` with no declaration in
/// sight, which could equally be a macro from a header the scan does not
/// see) is read as a function, which gets its arguments by value. The
/// spelling only ever widens the writes, so it can drop a recorded free but
/// never record one.
fn is_all_caps_name(name: &str) -> bool {
    name.chars().any(|c| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// A place that may change the value of storage rooted at the variable
/// `root`: an assignment to it or into it, `++`/`--`, taking its address,
/// an argument a function-like macro writes or a variable its body names,
/// or (`by_pointer_arg`) handing the variable or a member of it to a call,
/// which can change only what it points to. `binding` is where the
/// written variable is declared, resolved only for a spelling declared
/// more than once in the function.
struct WriteSite {
    root: String,
    write: IndexedWrite,
}

impl WriteSite {
    /// Whether this site may change the value `pred` tests.
    fn changes(&self, pred: &EqPred) -> bool {
        self.root == pred.lv.root_var() && write_may_change(&self.write, pred)
    }
}

/// The write sites `node` itself is, not counting its children: what
/// [`WriteIndex::of`] collects one node at a time. `shadowed` names the
/// spellings the function declares more than once, whose sites are bound
/// to a declaration.
fn node_write_sites(
    node: &Node,
    source: &str,
    macros: &MacroWriteTable,
    shadowed: &HashSet<String>,
) -> Vec<WriteSite> {
    let site = |target: Option<Node>, by_pointer_arg: bool| {
        write_site_at(
            &target?,
            node.start_byte(),
            by_pointer_arg,
            source,
            shadowed,
        )
    };
    match node.kind() {
        "assignment_expression" => site(node.child_by_field_name("left"), false)
            .into_iter()
            .collect(),
        "update_expression" => site(node.child_by_field_name("argument"), false)
            .into_iter()
            .collect(),
        "pointer_expression" => site(address_of_operand(node), false).into_iter().collect(),
        "call_expression" => {
            let Some(args) = node.child_by_field_name("arguments") else {
                return Vec::new();
            };
            let args: Vec<Node> = args.named_child_nodes().collect();
            let mut out: Vec<WriteSite> = args
                .iter()
                .filter_map(|arg| {
                    let a = unwrap_parens_and_casts(arg);
                    is_variable_or_field_chain(&a)
                        .then(|| site(Some(a), true))
                        .flatten()
                })
                .collect();
            let callee = node
                .child_by_field_name("function")
                .filter(|f| f.kind() == "identifier");
            let writes = callee.and_then(|f| macros.writes(get_node_text(&f, source)));
            if let Some(writes) = writes {
                // A macro is no call: `SETRC(rc)` may assign `rc` itself. Every
                // variable in a written argument counts, and every argument of
                // a macro whose definition is not known.
                let written = |i: usize| match &writes {
                    Some(known) => known.written.contains(&i),
                    None => true,
                };
                for (i, arg) in args.iter().enumerate() {
                    if !written(i) {
                        continue;
                    }
                    let mut pending = vec![*arg];
                    while let Some(n) = pending.pop() {
                        if n.kind() == "identifier" {
                            out.extend(site(Some(n), false));
                        }
                        pending.extend(n.child_nodes());
                    }
                }
                if let Some(known) = &writes {
                    out.extend(known.free.iter().map(|name| WriteSite {
                        root: name.clone(),
                        write: IndexedWrite {
                            byte: node.start_byte(),
                            by_pointer_arg: false,
                            binding: None,
                            within: None,
                        },
                    }));
                }
            }
            out
        }
        "expression_statement" => object_macro_statement(node, source, macros)
            .map(|(_, writes)| {
                writes
                    .written
                    .into_iter()
                    .map(|name| WriteSite {
                        root: name,
                        write: IndexedWrite {
                            byte: node.start_byte(),
                            by_pointer_arg: false,
                            binding: None,
                            within: None,
                        },
                    })
                    .collect()
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// A write at `byte` to the storage `target` names (see [`WriteSite`]).
fn write_site_at(
    target: &Node,
    byte: usize,
    by_pointer_arg: bool,
    source: &str,
    shadowed: &HashSet<String>,
) -> Option<WriteSite> {
    let lv = lvalue_of(target, source)?;
    let root = lv.root_var().to_string();
    let binding = if shadowed.contains(&root) {
        root_identifier(target).and_then(|ident| binding_of(&ident, source))
    } else {
        None
    };
    let within = (by_pointer_arg && target.kind() != "identifier").then(|| lv.clone());
    Some(WriteSite {
        root,
        write: IndexedWrite {
            byte,
            by_pointer_arg,
            binding,
            within,
        },
    })
}

/// The names a function's parameters and declarations declare more than
/// once (an inner block's own `int rc` beside the outer one).
fn shadowed_names(function: &Node, source: &str) -> HashSet<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut shadowed = HashSet::new();
    let mut pending = vec![*function];
    while let Some(n) = pending.pop() {
        if matches!(n.kind(), "declaration" | "parameter_declaration") {
            let mut cursor = n.walk();
            for declarator in n.children_by_field_name("declarator", &mut cursor) {
                let mut d = declarator;
                while let Some(inner) = d.child_by_field_name("declarator") {
                    if d.kind() == "function_declarator" {
                        break;
                    }
                    d = inner;
                }
                if d.kind() == "identifier" {
                    let name = get_node_text(&d, source).to_string();
                    if !seen.insert(name.clone()) {
                        shadowed.insert(name);
                    }
                }
            }
        }
        pending.extend(n.child_nodes());
    }
    shadowed
}

/// The write sites of one function, by root, in source order: built once
/// per function, so that whether a tested value changes inside some span
/// (an arm, a loop, the rest of an arm) is a lookup rather than a walk of
/// the span. A walk per `if` made 2000 nested `if`s around one free
/// quadratic.
#[derive(Default)]
struct WriteIndex {
    by_root: HashMap<String, Vec<IndexedWrite>>,
    /// Variables whose address the function keeps (`q = &rc`, `&s.rc` in an
    /// initializer, `q = keep(&rc)`) anywhere: a pointer made before a test
    /// can change the value after it without naming it.
    address_taken: HashSet<String>,
    /// Pointers the function copies (`int *q = rc;`, `q = s->next`)
    /// anywhere, or hands to a call whose value it keeps: what they point
    /// to may change through the copy, unseen, wherever it was made.
    copied: HashMap<String, Vec<IndexedWrite>>,
    /// Storage a call was handed a pointer to (`reg(&rc)`, `setup(&c, s)`)
    /// with the call's value discarded or only tested: the callee may have
    /// kept the pointer, so from that call on (from the start of a loop or
    /// backward `goto` around it) every call may change what it points to.
    /// `byte` is where that starts.
    escaped: HashMap<String, Vec<IndexedWrite>>,
    /// Where each call and each object-like macro statement starts, in
    /// order: a call [`Self::escaped`] storage may change.
    calls: Vec<usize>,
    /// From each label a later `goto` returns to, to the end of the last
    /// such `goto`: a loop by another name.
    back_edges: Vec<std::ops::Range<usize>>,
    /// The span of every `for`, `while` and `do` in the function.
    loops: Vec<std::ops::Range<usize>>,
    /// See [`shadowed_names`].
    shadowed: HashSet<String>,
}

impl WriteIndex {
    fn of(node: &Node, source: &str, macros: &MacroWriteTable) -> Self {
        let shadowed = shadowed_names(node, source);
        let mut by_root: HashMap<String, Vec<IndexedWrite>> = HashMap::new();
        let mut address_taken = HashSet::new();
        let mut copied: HashMap<String, Vec<IndexedWrite>> = HashMap::new();
        let mut escapes: Vec<(WriteSite, usize)> = Vec::new();
        let mut calls = Vec::new();
        let mut labels: HashMap<String, usize> = HashMap::new();
        let mut gotos: Vec<(String, usize, usize)> = Vec::new();
        let mut handed = HashSet::new();
        let mut loops = Vec::new();
        let mut pending = vec![(*node, None, true)];
        while let Some((n, outer_loop, kept)) = pending.pop() {
            let sites = node_write_sites(&n, source, macros, &shadowed);
            if let Some(addressed) = macro_addresses(&n, source, macros) {
                // A macro may hand what it writes on to a call that keeps
                // it (`#define REG(x) reg(&(x))`, or one nested deeper),
                // which the walk does not see: each such write escapes too,
                // as `&x` handed to a call does.
                address_taken.extend(addressed);
                let at = n.start_byte();
                let from = outer_loop.map_or(at, |l: usize| l.min(at));
                escapes.extend(sites.iter().map(|site| {
                    let mut write = site.write.clone();
                    write.byte = from;
                    (
                        WriteSite {
                            root: site.root.clone(),
                            write,
                        },
                        at,
                    )
                }));
            }
            for site in sites {
                by_root.entry(site.root).or_default().push(site.write);
            }
            Self::note_pointer_flow(
                &n,
                outer_loop,
                kept,
                source,
                &shadowed,
                &mut handed,
                &mut address_taken,
                &mut copied,
                &mut escapes,
            );
            if may_run_caller_code(&n, source, macros) {
                calls.push(n.start_byte());
            }
            match n.kind() {
                "labeled_statement" => {
                    if let Some(label) = n.child_by_field_name("label") {
                        labels.insert(get_node_text(&label, source).to_string(), n.start_byte());
                    }
                }
                "goto_statement" => {
                    if let Some(label) = n.child_by_field_name("label") {
                        gotos.push((
                            get_node_text(&label, source).to_string(),
                            n.start_byte(),
                            n.end_byte(),
                        ));
                    }
                }
                _ => {}
            }
            let inner_loop = match n.kind() {
                "for_statement" | "while_statement" | "do_statement" => {
                    loops.push(n.start_byte()..n.end_byte());
                    outer_loop.or(Some(n.start_byte()))
                }
                _ => outer_loop,
            };
            let children_kept = value_kept_under(&n, kept, source);
            pending.extend(n.child_nodes().map(|c| (c, inner_loop, children_kept)));
        }
        for sites in by_root.values_mut() {
            sites.sort_by_key(|w| w.byte);
        }
        let mut back_edges: HashMap<usize, usize> = HashMap::new();
        for (label, at, end) in gotos {
            if let Some(&start) = labels.get(&label) {
                if start < at {
                    let edge_end = back_edges.entry(start).or_insert(end);
                    *edge_end = (*edge_end).max(end);
                }
            }
        }
        calls.sort_unstable();
        let mut index = WriteIndex {
            by_root,
            address_taken,
            copied,
            escaped: HashMap::new(),
            calls,
            back_edges: back_edges.into_iter().map(|(s, e)| s..e).collect(),
            loops,
            shadowed,
        };
        for (mut site, call_start) in escapes {
            // A backward `goto` around the call is a loop too.
            for edge in index.back_edges.iter().filter(|e| e.contains(&call_start)) {
                site.write.byte = site.write.byte.min(edge.start);
            }
            index.escaped.entry(site.root).or_default().push(site.write);
        }
        index
    }

    /// Where `n` hands a pointer on: `&x` anywhere but straight to a call
    /// keeps `x`'s address; a pointer copied into a variable keeps what it
    /// points to; `&x` or a pointer handed to a call escapes to the callee,
    /// which may keep it, and through the call's value when that is kept.
    /// A call's arguments are read at the call, which the walk reaches
    /// before them (`handed` records the `&x` it read there), so no node
    /// asks for its parent: tree-sitter finds a parent by walking down from
    /// the root. An escape starts at `outer_loop`, the start of the
    /// outermost loop around `n`, when there is one. `kept` is whether the
    /// value of `n` may outlive its statement (see [`value_kept_under`]).
    #[allow(clippy::too_many_arguments)]
    fn note_pointer_flow(
        n: &Node,
        outer_loop: Option<usize>,
        kept: bool,
        source: &str,
        shadowed: &HashSet<String>,
        handed: &mut HashSet<usize>,
        address_taken: &mut HashSet<String>,
        copied: &mut HashMap<String, Vec<IndexedWrite>>,
        escapes: &mut Vec<(WriteSite, usize)>,
    ) {
        let at = n.start_byte();
        if let Some(operand) = address_of_operand(n) {
            if !handed.contains(&n.id()) {
                if let Some(lv) = lvalue_of(&operand, source) {
                    address_taken.insert(lv.root_var().to_string());
                }
            }
            return;
        }
        let value = match n.kind() {
            "init_declarator" => n.child_by_field_name("value"),
            "assignment_expression" => n.child_by_field_name("right"),
            "call_expression" => None,
            _ => return,
        };
        if let Some(value) = value {
            for passed in passed_on_values(&value, source) {
                if let Some(site) = write_site_at(&passed, at, true, source, shadowed) {
                    copied.entry(site.root).or_default().push(site.write);
                }
            }
            return;
        }
        let Some(args) = n.child_by_field_name("arguments") else {
            return;
        };
        let carries = kept;
        let from = outer_loop.map_or(at, |l| l.min(at));
        for arg in args.named_child_nodes() {
            let arg = unwrap_parens_and_casts(&arg);
            let site = if let Some(operand) = address_of_operand(&arg) {
                handed.insert(arg.id());
                let Some(lv) = lvalue_of(&operand, source) else {
                    continue;
                };
                if carries {
                    address_taken.insert(lv.root_var().to_string());
                    continue;
                }
                let operand = unwrap_parens_and_casts(&operand);
                write_site_at(&operand, from, false, source, shadowed).map(|mut site| {
                    site.write.within = (operand.kind() != "identifier").then(|| lv.clone());
                    site
                })
            } else if is_variable_or_field_chain(&arg) {
                let site = write_site_at(&arg, from, true, source, shadowed);
                if carries {
                    if let Some(site) = &site {
                        copied
                            .entry(site.root.clone())
                            .or_default()
                            .push(site.write.clone());
                    }
                }
                site
            } else {
                None
            };
            escapes.extend(site.map(|site| (site, at)));
        }
    }

    /// Whether a site starting inside `span` may change the value `pred`
    /// tests.
    fn changes_within(&self, pred: &EqPred, span: std::ops::Range<usize>) -> bool {
        let Some(sites) = self.by_root.get(pred.lv.root_var()) else {
            return false;
        };
        let from = sites.partition_point(|w| w.byte < span.start);
        sites[from..]
            .iter()
            .take_while(|w| w.byte < span.end)
            .any(|w| write_may_change(w, pred))
            || self.escaped_changes_within(pred, span)
    }

    /// Whether a call inside `span` may change what `pred` tests through a
    /// pointer an earlier call kept (see [`Self::escaped`]).
    fn escaped_changes_within(&self, pred: &EqPred, span: std::ops::Range<usize>) -> bool {
        let Some(escapes) = self.escaped.get(pred.lv.root_var()) else {
            return false;
        };
        escapes
            .iter()
            .filter(|e| write_may_change(e, pred))
            .any(|e| {
                let start = span.start.max(e.byte);
                let first = self.calls.partition_point(|&c| c < start);
                self.calls.get(first).is_some_and(|&c| c < span.end)
            })
    }

    /// Whether the call or object-like macro statement starting at `at` may
    /// change what `pred` tests through a pointer an earlier call kept.
    fn escaped_changes_at(&self, pred: &EqPred, at: usize) -> bool {
        self.calls.binary_search(&at).is_ok() && self.escaped_changes_within(pred, at..at + 1)
    }

    /// Whether a free may be recorded under `pred` at all: it tests a
    /// parameter or a non-`static` local (anything else a call can change
    /// unseen) whose address the function never keeps, through a pointer
    /// the function never copies (a pointer to it can change it).
    fn can_record(&self, pred: &EqPred) -> bool {
        pred.decl.is_some()
            && !self.address_taken.contains(pred.lv.root_var())
            && !self
                .copied
                .get(pred.lv.root_var())
                .is_some_and(|copies| copies.iter().any(|w| write_may_change(w, pred)))
    }
}

/// The spans of every loop enclosing `node` within its function, and of
/// every backward `goto` around it: a value one iteration writes reaches
/// the next iteration's tests. Read from the index, not by climbing
/// parents, which tree-sitter finds by walking down from the root.
fn enclosing_loop_spans(node: Option<Node>, index: &WriteIndex) -> Vec<std::ops::Range<usize>> {
    let Some(at) = node.map(|n| n.start_byte()) else {
        return Vec::new();
    };
    index
        .back_edges
        .iter()
        .filter(|e| e.contains(&at))
        .chain(index.loops.iter().filter(|l| l.start < at && at < l.end))
        .cloned()
        .collect()
}

/// Whether `node`, inside any parens, is a variable or a chain of field
/// accesses down to one (`p`, `c->buffer`, `(s.inner).next`): something an
/// assignment replaces, not a place inside the block it points to, which
/// `*p` and `a[0]` are.
fn is_variable_or_field_chain(node: &Node) -> bool {
    let mut n = *node;
    loop {
        match n.kind() {
            "identifier" => return true,
            "parenthesized_expression" | "field_expression" => {
                let next = if n.kind() == "field_expression" {
                    n.child_by_field_name("argument")
                } else {
                    n.named_child(0)
                };
                match next {
                    Some(c) => n = c,
                    None => return false,
                }
            }
            _ => return false,
        }
    }
}

impl MemoryAnalyzer {
    fn new(
        macro_null_params: HashMap<String, Vec<usize>>,
        macro_only_null_params: HashMap<String, Vec<usize>>,
        macro_clear_params: HashMap<String, Vec<usize>>,
        function_macros: Arc<HashMap<String, FunctionMacro>>,
        union_typedef_names: HashSet<String>,
        function_summaries: ScopedTable<FunctionSummary>,
        macro_aliases: HashMap<String, String>,
        ambiguous_macros: HashSet<String>,
        noreturn_names: HashSet<String>,
        pointer_typedef_names: Arc<HashSet<String>>,
        typedef_types: Arc<HashMap<String, String>>,
        macro_constants: const_eval::MacroConstantMap,
    ) -> Self {
        Self {
            freed_vars: HashSet::new(),
            freed_under: HashMap::new(),
            freed_at: HashMap::new(),
            aliases: HashMap::new(),
            element_cut: HashSet::new(),
            nullified_vars: HashSet::new(),
            realloc_updated: HashSet::new(),
            realloc_invalidated: HashSet::new(),
            realloc_source: HashMap::new(),
            union_members: HashMap::new(),
            macro_null_params,
            macro_only_null_params,
            macro_clear_params,
            function_macros,
            union_typedef_names,
            pointer_typedef_names,
            typedef_types,
            union_typed_vars: HashSet::new(),
            function_summaries,
            macro_aliases,
            ambiguous_macros,
            noreturn_names,
            breakables: Vec::new(),
            macro_constants,
            write_index: WriteIndex::default(),
            macro_writes: RefCell::new(HashMap::new()),
            object_macros: Arc::new(OnceLock::new()),
            header_macros: Arc::new(HashMap::new()),
            macro_names: RefCell::new(HashMap::new()),
            macro_expansions: std::cell::Cell::new(0),
        }
    }

    /// Main analysis entry point - recursively analyze the AST
    fn analyze_node(&mut self, node: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        if is_preproc_if_zero(node, source) {
            return;
        }
        if node.kind() == "function_definition" {
            // Analyze each function with fresh state to avoid cross-function pollution
            let mut func_analyzer = MemoryAnalyzer::new(
                self.macro_null_params.clone(),
                self.macro_only_null_params.clone(),
                self.macro_clear_params.clone(),
                Arc::clone(&self.function_macros),
                self.union_typedef_names.clone(),
                self.function_summaries.clone(),
                self.macro_aliases.clone(),
                self.ambiguous_macros.clone(),
                self.noreturn_names.clone(),
                self.pointer_typedef_names.clone(),
                self.typedef_types.clone(),
                self.macro_constants.clone(),
            );
            func_analyzer.object_macros = Arc::clone(&self.object_macros);
            func_analyzer.header_macros = Arc::clone(&self.header_macros);
            func_analyzer.analyze_function(node, source, violations);
            return; // Don't recurse further - function handled completely
        }

        // Recursively process child nodes (top-level traversal)
        for child in node.child_nodes() {
            self.analyze_node(&child, source, violations);
        }
    }

    fn macro_write_table<'s>(&'s self, source: &'s str) -> MacroWriteTable<'s> {
        MacroWriteTable {
            table: &self.function_macros,
            cache: &self.macro_writes,
            objects: &self.object_macros,
            header_macros: &self.header_macros,
            names_memo: &self.macro_names,
            expansions: &self.macro_expansions,
            source,
        }
    }

    /// Analyze a single function with isolated state
    fn analyze_function(&mut self, node: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        // Identify union-typed locals/params first so member-aliasing on free is
        // restricted to genuine unions (not struct fields). See an earlier fix.
        self.collect_union_typed_vars(node, source);
        self.write_index = WriteIndex::of(node, source, &self.macro_write_table(source));
        self.analyze_function_body(node, source, violations);
    }

    /// Walk a function for declarations whose type is a union (directly
    /// `union {...}`/`union Tag`, or a union typedef from `union_typedef_names`)
    /// and record the declared variable names in `union_typed_vars`.
    fn collect_union_typed_vars(&mut self, node: &Node, source: &str) {
        let candidates =
            query::find_descendants_of_kinds(*node, &["declaration", "parameter_declaration"]);
        for decl_node in candidates {
            if let Some(ty) = decl_node.child_by_field_name("type") {
                let is_union = ty.kind() == "union_specifier"
                    || (ty.kind() == "type_identifier"
                        && self
                            .union_typedef_names
                            .contains(get_node_text(&ty, source)));
                if is_union {
                    let mut cursor = decl_node.walk();
                    for decl in decl_node.children_by_field_name("declarator", &mut cursor) {
                        let name = self.extract_declarator_name(&decl, source);
                        if !name.is_empty() {
                            self.union_typed_vars.insert(name);
                        }
                    }
                }
            }
        }
    }

    /// Analyze nodes within a function.
    ///
    /// Uses an explicit heap-allocated frame stack instead of native
    /// recursion: deeply/adversarially nested `if`/expression
    /// trees (Juliet-style generated code) can otherwise blow the native
    /// call stack, one frame per nesting level. `Frame::Visit` mirrors the
    /// original per-node dispatch + "recurse into children" fallthrough;
    /// `if_statement` additionally needs to suspend mid-procedure across its
    /// condition/then/else parts and resume with a branch merge, which the
    /// `AfterCondition`/`AfterThen`/`AfterElse` continuation frames encode
    /// (condition -> then-branch -> capture -> reset -> else-branch ->
    /// capture -> merge -> resume caller). This is a pure mechanical
    /// conversion: merge policy and ordering of side effects are preserved
    /// exactly, including the pre-existing quirk that `self.aliases` is
    /// reset before the else-branch but never re-merged afterward (it ends
    /// up as whatever the else-branch — or the reset, if there's no else —
    /// last left it as).
    fn analyze_function_body(
        &mut self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        enum Frame<'a> {
            Visit(Node<'a>),
            /// A call with realloc's contract, once its arguments have been
            /// walked: C evaluates them before the call, so a use of the old
            /// pointer inside them (`pvInsertAt(pv, elem, pvLen(pv))`) comes
            /// before the release, not after it.
            AfterReallocArgs(Node<'a>),
            /// A call that releases memory, once its arguments have been
            /// walked: the same order for the same reason. `release(ap->er,
            /// ap)` reads `ap->er` before `release` frees `ap`.
            AfterFreeingCallArgs(Node<'a>),
            AfterCondition {
                if_node: Node<'a>,
                consequence: Option<Node<'a>>,
                alternative: Option<Node<'a>>,
            },
            AfterThen {
                if_node: Node<'a>,
                consequence: Option<Node<'a>>,
                alternative: Option<Node<'a>>,
                /// Boxed: a `BranchState` is several maps, and the frame
                /// stack holds one per open `if`.
                pre_state: Box<BranchState>,
                realloc_null_branch: Option<ReallocNullBranch>,
                /// What the condition asserts on the then arm, when it is
                /// an equality test against constants (`EqPred`).
                then_pred: Option<EqPred>,
            },
            AfterElse {
                consequence: Option<Node<'a>>,
                alternative: Option<Node<'a>>,
                pre_state: Box<BranchState>,
                then_state: Box<BranchState>,
                then_returns: bool,
                /// The `if`'s condition, read for a predicate only when an
                /// arm freed something.
                condition: Option<Node<'a>>,
            },
            /// `switch` statement whose condition has just been visited —
            /// forks the pre-switch state and starts the first case arm
            /// .
            StartSwitchCases {
                cases: Vec<Node<'a>>,
            },
            /// A `case`/`default` arm's own statements have just been
            /// visited — record its exit state + whether it unconditionally
            /// diverges (break/return/goto/continue), then either start the
            /// next arm (from a FRESH copy of `pre_state`, unioned with this
            /// arm's exit state if it fell through) or, if this was the last
            /// arm, merge all non-diverging arms' states back onto the
            /// analyzer.
            SwitchCaseDone {
                cases: Vec<Node<'a>>,
                idx: usize,
                pre_state: Box<BranchState>,
                exit_states: Vec<(BranchState, bool)>,
            },
            /// A loop's body has just been walked. The code after the loop
            /// is reached from the state before it (zero iterations), from
            /// every `break` and `continue` in the body (collected in
            /// `breakables` while the body was walked), and from the end of
            /// the body -- unless the body's last statement leaves the
            /// function, in which case the end of the body reaches nothing
            /// .
            AfterLoop {
                body: Option<Node<'a>>,
                condition: Option<Node<'a>>,
                pre_state: Box<BranchState>,
            },
        }

        // `skip_ids` names argument nodes a just-processed call_expression
        // already marked freed (an earlier fix's `freed_arg_ids`) — the free's own
        // target isn't a use of the pointer it just freed, so re-walking it
        // as one would misreport "accessing freed memory" at the free
        // call's own line. Empty for every non-call_expression caller.
        // Separately, a `sizeof` operand is never evaluated in C (barring
        // the rare VLA case), so it's never a real use of whatever it names
        // either — skipped unconditionally.
        fn push_children<'a>(
            stack: &mut Vec<Frame<'a>>,
            node: &Node<'a>,
            source: &str,
            skip_ids: &HashSet<usize>,
        ) {
            let count = node.child_count();
            for i in (0..count).rev() {
                let Some(child) = node.child(i) else { continue };
                if is_preproc_if_zero(&child, source) || child.kind() == "sizeof_expression" {
                    continue;
                }
                if child.kind() == "argument_list" && !skip_ids.is_empty() {
                    push_call_args(stack, &child, source, skip_ids);
                    continue;
                }
                stack.push(Frame::Visit(child));
            }
        }

        fn push_call_args<'a>(
            stack: &mut Vec<Frame<'a>>,
            args_node: &Node<'a>,
            source: &str,
            skip_ids: &HashSet<usize>,
        ) {
            let count = args_node.child_count();
            for i in (0..count).rev() {
                let Some(arg) = args_node.child(i) else {
                    continue;
                };
                if is_preproc_if_zero(&arg, source)
                    || skip_ids.contains(&arg.id())
                    || arg.kind() == "sizeof_expression"
                {
                    continue;
                }
                stack.push(Frame::Visit(arg));
            }
        }

        /// The top-level `case_statement` children of a `switch` statement's
        /// body, in source order.
        fn collect_switch_cases<'a>(switch_node: &Node<'a>) -> Vec<Node<'a>> {
            let mut cases = Vec::new();
            if let Some(body) = switch_node.child_by_field_name("body") {
                let mut cursor = body.walk();
                for child in body.named_children(&mut cursor) {
                    if child.kind() == "case_statement" {
                        cases.push(child);
                    }
                }
            }
            cases
        }

        /// Handle a `Frame::StartSwitchCases` frame: fork the pre-switch
        /// state and kick off the first arm (or do nothing for an empty
        /// switch body).
        fn handle_start_switch_cases<'a>(
            analyzer: &mut MemoryAnalyzer,
            stack: &mut Vec<Frame<'a>>,
            source: &str,
            cases: Vec<Node<'a>>,
        ) {
            if cases.is_empty() {
                return;
            }
            let pre_state = BranchState::fork(analyzer);
            // A `break` in an arm ends the switch, not any loop around it.
            analyzer.breakables.push(None);
            push_switch_case(analyzer, stack, source, cases, 0, pre_state, Vec::new());
        }

        /// Handle a `Frame::SwitchCaseDone` frame: record the arm just
        /// finished, then either start the next arm or, if this was the
        /// last, merge every arm's contribution back onto the analyzer.
        fn handle_switch_case_done<'a>(
            analyzer: &mut MemoryAnalyzer,
            stack: &mut Vec<Frame<'a>>,
            source: &str,
            cases: Vec<Node<'a>>,
            idx: usize,
            pre_state: BranchState,
            mut exit_states: Vec<(BranchState, bool)>,
        ) {
            let exit_state = BranchState::fork(analyzer);
            let diverges = analyzer.case_arm_diverges(&cases[idx], source);
            exit_states.push((exit_state, diverges));
            let next_idx = idx + 1;
            if next_idx < cases.len() {
                push_switch_case(
                    analyzer,
                    stack,
                    source,
                    cases,
                    next_idx,
                    pre_state,
                    exit_states,
                );
            } else {
                analyzer.breakables.pop();
                MemoryAnalyzer::merge_switch_arms(
                    analyzer,
                    source,
                    &pre_state,
                    &cases,
                    &exit_states,
                );
            }
        }

        /// Reset analyzer state to `pre_state`, union in the previous arm's
        /// exit state if it fell through (fallthrough means the previous
        /// arm's state is ALSO reachable at the top of this one, in addition
        /// to a direct jump from the switch dispatch, which only ever sees
        /// `pre_state`), then push this case's own statements (excluding the
        /// `case`/`default` keyword and value) onto the stack followed by a
        /// `SwitchCaseDone` continuation.
        fn push_switch_case<'a>(
            analyzer: &mut MemoryAnalyzer,
            stack: &mut Vec<Frame<'a>>,
            source: &str,
            cases: Vec<Node<'a>>,
            idx: usize,
            pre_state: BranchState,
            exit_states: Vec<(BranchState, bool)>,
        ) {
            pre_state.restore(analyzer);
            if let Some((prev_state, prev_diverges)) = exit_states.last() {
                if !prev_diverges {
                    analyzer.union_state_from(prev_state);
                }
            }

            let case_node = cases[idx];
            stack.push(Frame::SwitchCaseDone {
                cases: cases.clone(),
                idx,
                pre_state: Box::new(pre_state),
                exit_states,
            });
            let value_id = case_node.child_by_field_name("value").map(|v| v.id());
            let stmts: Vec<Node<'a>> = case_node
                .child_nodes()
                .filter(|c| {
                    !matches!(c.kind(), "case" | "default" | ":") && Some(c.id()) != value_id
                })
                .collect();
            for stmt in stmts.into_iter().rev() {
                if !is_preproc_if_zero(&stmt, source) {
                    stack.push(Frame::Visit(stmt));
                }
            }
        }

        let no_skip: HashSet<usize> = HashSet::new();
        let mut stack: Vec<Frame> = vec![Frame::Visit(*node)];
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Visit(n) => {
                    if !self.freed_under.is_empty() {
                        self.forget_preds_changed_at(&n, source);
                    }
                    match n.kind() {
                        "if_statement" => {
                            let consequence = n.child_by_field_name("consequence");
                            let alternative = n.child_by_field_name("alternative");
                            let condition = n.child_by_field_name("condition");
                            stack.push(Frame::AfterCondition {
                                if_node: n,
                                consequence,
                                alternative,
                            });
                            if let Some(condition) = condition {
                                stack.push(Frame::Visit(condition));
                            }
                        }
                        "switch_statement" => {
                            // Each `case`/`default` arm is mutually exclusive with
                            // its siblings — a free in one arm must not poison a
                            // later arm's use of the same variable.
                            // Collect the arms first, then visit the condition
                            // before starting the first arm.
                            stack.push(Frame::StartSwitchCases {
                                cases: collect_switch_cases(&n),
                            });
                            if let Some(condition) = n.child_by_field_name("condition") {
                                stack.push(Frame::Visit(condition));
                            }
                        }
                        "call_expression" if self.call_reallocates(&n, source) => {
                            stack.push(Frame::AfterReallocArgs(n));
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        "call_expression" => {
                            self.call_refills_elements(&n, source);
                            if let Some(targets) = self.freeing_call_targets(&n, source) {
                                // The arguments the call releases are still
                                // skipped: passing a pointer to be freed is the
                                // release, not a use of it.
                                stack.push(Frame::AfterFreeingCallArgs(n));
                                push_children(&mut stack, &n, source, &targets);
                                continue;
                            }
                            let freed_arg_ids =
                                self.process_call_expression(&n, source, violations);
                            self.clear_freed_args_overwritten_by_result(&n, source, &freed_arg_ids);
                            self.clear_freed_paths_overwritten_by_clearing_call(&n, source);
                            push_children(&mut stack, &n, source, &freed_arg_ids);
                        }
                        "assignment_expression" => {
                            self.process_assignment(&n, source, violations);
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        "init_declarator" => {
                            self.process_init_declarator(&n, source, violations);
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        "declaration" => {
                            self.process_plain_declarators(&n, source);
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        "pointer_expression" => {
                            // Check for dereference of freed memory (*ptr)
                            self.check_pointer_dereference(&n, source, violations);
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        "subscript_expression" => {
                            // Check for array access on freed memory (arr[i]).
                            self.check_subscript_access(&n, source, violations);
                            stack.extend(
                                evaluated_subscript_operands(&n, source)
                                    .into_iter()
                                    .map(Frame::Visit),
                            );
                        }
                        "binary_expression" => {
                            // Check for pointer arithmetic on freed memory (ptr + n)
                            self.check_binary_expression(&n, source, violations);
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        "return_statement" => {
                            // Check for returning freed memory
                            self.check_return_statement(&n, source, violations);
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        "for_statement" | "while_statement" | "do_statement" => {
                            // A test of a value the loop changes holds on the first
                            // iteration at most: later ones see the change through
                            // the back edge.
                            self.forget_preds_changed_within(n.start_byte()..n.end_byte());
                            if n.kind() == "for_statement" {
                                // Check for dangerous loop free patterns
                                self.check_for_loop_pattern(&n, source, violations);
                                self.summarise_element_loop(&n, source, violations);
                            }
                            // An element the loop may refill is unknown on
                            // every path out of it, the one that skips the
                            // body included (after the summary, which has
                            // reported what its index values free).
                            self.forget_elements_refilled_in(&n, source);
                            self.breakables.push(Some(Vec::new()));
                            stack.push(Frame::AfterLoop {
                                body: n.child_by_field_name("body"),
                                condition: n.child_by_field_name("condition"),
                                pre_state: Box::new(BranchState::fork(self)),
                            });
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        "update_expression" => {
                            // `p++` makes `p[0]` another element.
                            if let Some(array) = n
                                .child_by_field_name("argument")
                                .and_then(|a| lvalue_of(&a, source))
                            {
                                self.cut_element_links_of(&array);
                                self.forget_elements_of(&array);
                            }
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        "identifier" => self.object_macro_refills_elements(&n, source),
                        "break_statement" => self.record_loop_exit(false),
                        "continue_statement" => self.record_loop_exit(true),
                        "labeled_statement" => {
                            // A label a later `goto` returns to opens a loop.
                            self.forget_preds_changed_on_back_edges_from(n.start_byte());
                            self.reset_state_if_label_unreachable_by_fallthrough(&n, source);
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        "field_expression" => {
                            // Check for field access on freed memory (ptr->field)
                            self.check_field_access(&n, source, violations);
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                        _ => {
                            push_children(&mut stack, &n, source, &no_skip);
                        }
                    }
                }
                Frame::AfterCondition {
                    if_node,
                    consequence,
                    alternative,
                } => {
                    let (pre_state, realloc_null_branch, then_pred) =
                        self.enter_then_arm(&if_node, source);
                    stack.push(Frame::AfterThen {
                        if_node,
                        consequence,
                        alternative,
                        pre_state: Box::new(pre_state),
                        realloc_null_branch,
                        then_pred,
                    });
                    if let Some(consequence) = consequence {
                        stack.push(Frame::Visit(consequence));
                    }
                }
                Frame::AfterThen {
                    if_node,
                    consequence,
                    alternative,
                    pre_state,
                    realloc_null_branch,
                    then_pred,
                } => {
                    let then_state = BranchState::fork(self);
                    let then_returns = consequence
                        .map(|c| self.unconditionally_diverges(&c, source))
                        .unwrap_or(false);
                    self.enter_else_arm(
                        &if_node,
                        &pre_state,
                        realloc_null_branch,
                        &then_pred,
                        source,
                    );
                    stack.push(Frame::AfterElse {
                        consequence,
                        alternative,
                        pre_state,
                        then_state: Box::new(then_state),
                        then_returns,
                        condition: if_node.child_by_field_name("condition"),
                    });
                    if let Some(alternative) = alternative {
                        stack.push(Frame::Visit(alternative));
                    }
                }
                Frame::AfterElse {
                    consequence,
                    alternative,
                    pre_state,
                    then_state,
                    then_returns,
                    condition,
                } => {
                    let else_state = BranchState::fork(self);
                    let else_returns = alternative
                        .map(|a| self.unconditionally_diverges(&a, source))
                        .unwrap_or(false);
                    Self::merge_if_branches(
                        self,
                        &pre_state,
                        &then_state,
                        then_returns,
                        &else_state,
                        else_returns,
                    );
                    self.record_frees_under(
                        &pre_state,
                        &then_state,
                        &else_state,
                        condition,
                        consequence,
                        alternative,
                        source,
                    );
                }
                Frame::StartSwitchCases { cases } => {
                    handle_start_switch_cases(self, &mut stack, source, cases);
                }
                Frame::SwitchCaseDone {
                    cases,
                    idx,
                    pre_state,
                    exit_states,
                } => {
                    handle_switch_case_done(
                        self,
                        &mut stack,
                        source,
                        cases,
                        idx,
                        *pre_state,
                        exit_states,
                    );
                }
                Frame::AfterLoop {
                    body,
                    condition,
                    pre_state,
                } => self.finish_loop(body, condition, &pre_state, source),
                Frame::AfterReallocArgs(call) => {
                    self.process_call_expression(&call, source, violations);
                }
                Frame::AfterFreeingCallArgs(call) => {
                    let freed_arg_ids = self.process_call_expression(&call, source, violations);
                    self.clear_freed_args_overwritten_by_result(&call, source, &freed_arg_ids);
                    self.clear_freed_paths_overwritten_by_clearing_call(&call, source);
                }
            }
        }
    }

    /// The condition of an `if` has been visited; set up the then arm.
    /// Returns the state to restore for the else arm, which arm (if any) is
    /// a realloc's NULL-result path, and what the condition asserts on the
    /// then arm when it is an equality test against constants.
    fn enter_then_arm(
        &mut self,
        if_node: &Node,
        source: &str,
    ) -> (BranchState, Option<ReallocNullBranch>, Option<EqPred>) {
        // Check if the condition tests a realloc result variable.
        // Pattern: if (temp) or if (temp != NULL) means then=realloc succeeded, else=failed.
        // Pattern: if (!temp) or if (temp == NULL) means then=realloc failed, else=succeeded.
        // When realloc fails (returns NULL), the original pointer is still valid.
        let realloc_null_branch = self.detect_realloc_condition_branch(if_node, source);
        let pre_state = BranchState::fork(self);
        let condition = if_node.child_by_field_name("condition");

        // If the then-branch is the realloc-failed path, clear invalidation there
        if realloc_null_branch == Some(ReallocNullBranch::Then) {
            if let Some(cond) = condition {
                self.clear_realloc_invalidation_for_condition(&cond, source);
            }
        }

        // A predicate's declaration is resolved only when a record on the
        // same lvalue could be dropped by it: resolving climbs parents, and
        // most tests rule nothing out.
        let then_pred = condition.and_then(|c| self.recorded_equality_predicate(&c, source));
        if let Some(pred) = &then_pred {
            self.drop_frees_disjoint_from(pred);
        }
        // `if (rc == OK && other)`: every conjunct holds on the then arm, so
        // an equality test among them rules out a free made only under a
        // disjoint one (sqlite's os_win.c frees `p` on the `rc != SQLITE_OK`
        // arm and uses it under `rc == SQLITE_OK && ...`). The then arm only:
        // the else arm knows just that SOME conjunct failed, so none of them
        // becomes `then_pred`, which also names what the else arm negates.
        // A negated conjunct (`!(rc != OK)`) is not read, which only keeps a
        // free that a reading of it would have ruled out.
        let conjuncts = condition
            .map(|c| guard_dominance::conjuncts(&c))
            .unwrap_or_default();
        if conjuncts.len() > 1 {
            for conjunct in conjuncts {
                if let Some(pred) = self.recorded_equality_predicate(&conjunct, source) {
                    self.drop_frees_disjoint_from(&pred);
                }
            }
        }
        // `if (buf != staticbuf)`: on this arm the two are not the same
        // object, whatever `char *buf = staticbuf;` recorded earlier --
        // valkey's sds.c frees `buf` under exactly that test, and the alias
        // made it a free of `staticbuf` too. The else arm of
        // `==` is the same fact; `enter_else_arm` handles it.
        if let Some((a, b)) = condition.and_then(|c| Self::pointer_comparison(&c, source, true)) {
            self.unalias_pair(&a, &b);
        }
        (pre_state, realloc_null_branch, then_pred)
    }

    /// The then arm has been walked (and forked by the caller); reset to the
    /// pre-`if` state and assert on it what the else arm knows.
    fn enter_else_arm(
        &mut self,
        if_node: &Node,
        pre_state: &BranchState,
        realloc_null_branch: Option<ReallocNullBranch>,
        then_pred: &Option<EqPred>,
        source: &str,
    ) {
        pre_state.restore(self);
        let condition = if_node.child_by_field_name("condition");
        // If the else-branch is the realloc-failed path, clear invalidation there
        if realloc_null_branch == Some(ReallocNullBranch::Else) {
            if let Some(cond) = condition {
                self.clear_realloc_invalidation_for_condition(&cond, source);
            }
        }
        if let Some(pred) = then_pred {
            self.drop_frees_disjoint_from(&pred.negation());
        }
        if let Some((a, b)) = condition.and_then(|c| Self::pointer_comparison(&c, source, false)) {
            self.unalias_pair(&a, &b);
        }
    }

    /// Union `other`'s tracked sets into the analyzer's current state
    /// (used for switch-arm fallthrough — the state carried in from the
    /// previous arm is possible IN ADDITION TO whatever this arm's own
    /// statements do, not instead of it).
    fn union_state_from(&mut self, other: &BranchState) {
        self.freed_vars.extend(other.freed_vars.iter().cloned());
        for (k, v) in &other.freed_at {
            self.freed_at.entry(k.clone()).or_insert(*v);
        }
        self.nullified_vars
            .extend(other.nullified_vars.iter().cloned());
        self.realloc_invalidated
            .extend(other.realloc_invalidated.iter().cloned());
        self.realloc_updated
            .extend(other.realloc_updated.iter().cloned());
        self.element_cut.extend(other.element_cut.iter().cloned());
        for (k, v) in other.aliases.iter() {
            self.aliases.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    /// Merge every arm's exit state that actually reaches the code after the
    /// `switch` back onto `analyzer`, mirroring `merge_if_branches`'
    /// semantics generalized to N arms: union freed/nullified/
    /// realloc-tracked sets across all such arms, except a variable
    /// nullified in EVERY live arm is not considered freed. Liveness here is
    /// `case_reaches_after_switch` (return/goto/continue truly skip past the
    /// switch; a `break`, unlike in `case_arm_diverges`'s fallthrough sense,
    /// does NOT — it's exactly how an arm reaches the code after the switch)
    /// — using `case_arm_diverges` here instead was an earlier fix's bug: it
    /// treated a free-then-`break` arm as "unreachable after the switch"
    /// and silently dropped the free from the merged state. If the switch
    /// has no `default` arm, a value that matches none of the cases falls
    /// through untouched, so `pre_state` itself is always one of the live
    /// possibilities. If no arm reaches the code after the switch, it's
    /// unreachable — keep `pre_state`, matching `merge_if_branches`' "both
    /// branches return" case. `aliases` is left as whatever the
    /// last-processed arm set it to, mirroring `merge_if_branches`'
    /// documented aliases quirk.
    /// The `freed_under` records that survive a join: an object keeps its
    /// record only if every live path on which it is freed carries that same
    /// record. A path that frees it unconditionally, or under another
    /// predicate, makes the record a lie about the merged state.
    fn merge_freed_under(
        live: &[&BranchState],
        freed_vars: &HashSet<LValue>,
    ) -> HashMap<LValue, Vec<EqPred>> {
        let mut out = HashMap::new();
        for var in freed_vars {
            let mut agreed: Option<Vec<EqPred>> = None;
            for state in live.iter().filter(|s| s.freed_vars.contains(var)) {
                let here = state.freed_under.get(var).cloned().unwrap_or_default();
                agreed = Some(match agreed {
                    None => here,
                    Some(acc) => acc.into_iter().filter(|p| here.contains(p)).collect(),
                });
            }
            if let Some(preds) = agreed {
                if !preds.is_empty() {
                    out.insert(var.clone(), preds);
                }
            }
        }
        out
    }

    /// After an `if`: an object freed in exactly one arm, and not before the
    /// `if`, was freed only where that arm held. Two independent sources of
    /// "where that arm held" are recorded, unioned: `pred`, when the `if`'s
    /// own condition is an equality test against constants; and, always,
    /// `branch_sibling_const_facts` on that arm's body -- a status variable
    /// the arm itself unconditionally sets, sitting beside the free rather
    /// than gating it (sqlite fts3_write.c: the free and `rc = SQLITE_NOMEM`
    /// are sibling statements under a *pointer*-comparison `if`, which is no
    /// `EqPred`, but a later `if (rc == SQLITE_OK)` is -- and disjoint from
    /// it). Records nothing for an object already freed on entry (that free
    /// was unconditional) or freed in both arms.
    fn record_frees_under(
        &mut self,
        pre_state: &BranchState,
        then_state: &BranchState,
        else_state: &BranchState,
        condition: Option<Node>,
        consequence: Option<Node>,
        alternative: Option<Node>,
        source: &str,
    ) {
        // A free recorded under `rc != OK` is a free under that test only
        // while `rc` still holds the value it was tested with. An arm that
        // changes `rc` (`rc = g();`, `rc++`, `h(&rc)`) leaves it unknown, so
        // its test is not recorded for that arm; a loop around the `if` that
        // changes `rc` carries the change to the next test through the back
        // edge (a backward `goto` too), so nothing on `rc` is recorded at
        // all. Nor is a test of anything but a parameter or non-`static`
        // local whose address the function never keeps beyond a call: a
        // global, a static, or a variable a pointer can reach changes where
        // the walk does not see it. Each arm is read only when it freed
        // something of its own: most `if`s record nothing.
        let newly_freed = |arm: &BranchState, other: &BranchState| -> Vec<LValue> {
            arm.freed_vars
                .iter()
                .filter(|var| {
                    !pre_state.freed_vars.contains(*var)
                        && !other.freed_vars.contains(*var)
                        && self.freed_vars.contains(*var)
                })
                .cloned()
                .collect()
        };
        let then_vars = newly_freed(then_state, else_state);
        let else_vars = newly_freed(else_state, then_state);
        if then_vars.is_empty() && else_vars.is_empty() {
            return;
        }
        let pred = condition.and_then(|c| self.equality_predicate(&c, source, true));
        let arms = [
            (then_vars, consequence, pred.clone()),
            (else_vars, alternative, pred.as_ref().map(EqPred::negation)),
        ];
        let mut loop_spans = None;
        for (vars, arm, arm_pred) in arms {
            if vars.is_empty() {
                continue;
            }
            let facts = Self::branch_sibling_const_facts(
                arm,
                source,
                &self.macro_constants,
                &self.write_index,
            );
            if arm_pred.is_none() && facts.is_empty() {
                continue;
            }
            let index = &self.write_index;
            let loop_spans = loop_spans
                .get_or_insert_with(|| enclosing_loop_spans(consequence.or(alternative), index));
            let in_loop = |p: &EqPred| {
                loop_spans
                    .iter()
                    .any(|span| index.changes_within(p, span.clone()))
            };
            let arm_pred = arm_pred.filter(|p| {
                let arm_span = arm.map(|a| a.start_byte()..a.end_byte()).unwrap_or(0..0);
                index.can_record(p) && !index.changes_within(p, arm_span) && !in_loop(p)
            });
            // A sibling fact already accounts for the writes in its own arm.
            let facts: Vec<EqPred> = facts
                .into_iter()
                .filter(|f| index.can_record(f) && !in_loop(f))
                .collect();
            let new: Vec<&EqPred> = arm_pred.iter().chain(facts.iter()).collect();
            if new.is_empty() {
                continue;
            }
            for var in vars {
                let preds = self.freed_under.entry(var).or_default();
                for p in &new {
                    if !preds.contains(p) {
                        preds.push((*p).clone());
                    }
                }
            }
        }
    }

    /// Constant-equality facts a branch arm's body establishes unconditionally
    /// through its own direct-child statements: `x = A;` where `A` is a
    /// literal or ALL_CAPS name, the same shape `equality_predicate` reads out
    /// of a *condition*, here read out of a *sibling assignment* instead. Only
    /// direct children of `branch` count -- an assignment inside a further
    /// nested `if`/`while`/`for`/`switch` is conditional relative to `branch`,
    /// not a fact true of the whole arm. A later assignment to the same
    /// variable overrides an earlier one (source order).
    fn branch_sibling_const_facts(
        branch: Option<Node>,
        source: &str,
        macro_constants: &const_eval::MacroConstantMap,
        writes: &WriteIndex,
    ) -> Vec<EqPred> {
        let Some(branch) = branch else {
            return Vec::new();
        };
        let stmts: Vec<Node> = if branch.kind() == "compound_statement" {
            let mut cursor = branch.walk();
            branch.children(&mut cursor).collect()
        } else {
            vec![branch]
        };
        let mut facts: Vec<(EqPred, usize)> = Vec::new();
        for stmt in stmts {
            let assignment = if stmt.kind() == "expression_statement" {
                stmt.child(0)
            } else {
                None
            };
            let Some(assignment) = assignment else {
                continue;
            };
            if assignment.kind() != "assignment_expression" {
                continue;
            }
            let is_plain_eq = assignment
                .child_by_field_name("operator")
                .is_some_and(|op| get_node_text(&op, source) == "=");
            if !is_plain_eq {
                continue;
            }
            let Some(left) = assignment.child_by_field_name("left") else {
                continue;
            };
            let Some(right) = assignment.child_by_field_name("right") else {
                continue;
            };
            if !is_all_caps_or_literal_constant(&right, source) {
                continue;
            }
            let Some(lv) = lvalue_of(&left, source) else {
                continue;
            };
            let text = get_node_text(&right, source);
            let key = match const_eval::try_evaluate_text_public(text, macro_constants) {
                Some(v) => format!("#{v}"),
                None => text.to_string(),
            };
            facts.retain(|(f, _)| f.lv != lv);
            facts.push((
                EqPred {
                    lv,
                    constants: [key].into_iter().collect(),
                    negated: false,
                    via_pointer: reached_through_pointer(&left, source),
                    decl: automatic_root_decl(&left, source),
                },
                assignment.start_byte(),
            ));
        }
        // A fact holds when the arm ends only if nothing after its own
        // assignment changes the variable again: `rc = OK; rc++;`,
        // `rc = OK; if (y) rc = g();` and `rc = OK; h(&rc);` all leave `rc`
        // unknown.
        let end = branch.end_byte();
        facts
            .into_iter()
            .filter(|(fact, at)| !writes.changes_within(fact, (*at + 1)..end))
            .map(|(fact, _)| fact)
            .collect()
    }

    /// Forget every predicate a free was recorded under that something
    /// inside `span` (a loop, around to its back edge) may change.
    fn forget_preds_changed_within(&mut self, span: std::ops::Range<usize>) {
        if self.freed_under.is_empty() {
            return;
        }
        let index = &self.write_index;
        for under in self.freed_under.values_mut() {
            under.retain(|p| !index.changes_within(p, span.clone()));
        }
        self.freed_under.retain(|_, under| !under.is_empty());
    }

    /// [`Self::forget_preds_changed_within`] each backward `goto` span that
    /// opens at the label starting at `label_start`.
    fn forget_preds_changed_on_back_edges_from(&mut self, label_start: usize) {
        let edges: Vec<std::ops::Range<usize>> = self
            .write_index
            .back_edges
            .iter()
            .filter(|e| e.start == label_start)
            .cloned()
            .collect();
        for edge in edges {
            self.forget_preds_changed_within(edge);
        }
    }

    /// Forget every predicate a free was recorded under that `n` itself may
    /// change: a write it is, or a call that may write through a pointer an
    /// earlier call kept. The free is then unconditional again.
    fn forget_preds_changed_at(&mut self, n: &Node, source: &str) {
        let sites = node_write_sites(
            n,
            source,
            &self.macro_write_table(source),
            &self.write_index.shadowed,
        );
        let index = &self.write_index;
        let at = n.start_byte();
        for under in self.freed_under.values_mut() {
            under.retain(|p| {
                !sites.iter().any(|site| site.changes(p)) && !index.escaped_changes_at(p, at)
            });
        }
        self.freed_under.retain(|_, under| !under.is_empty());
    }

    /// Entering an arm on which `pred` holds: an object freed only under a
    /// predicate disjoint from it is not freed here. valkey's call_reply.c
    /// frees `rep->val.array` under `rep->type == ARRAY || rep->type ==
    /// SET` and walks it again under `rep->type == MAP || rep->type ==
    /// ATTRIBUTE`; sqlite's update.c ends the WHERE loop under `eOnePass ==
    /// ONEPASS_OFF` and uses it in the else of the same test.
    fn drop_frees_disjoint_from(&mut self, pred: &EqPred) {
        let dropped: Vec<LValue> = self
            .freed_under
            .iter()
            .filter(|(var, under)| {
                self.freed_vars.contains(*var) && under.iter().any(|u| u.disjoint_from(pred))
            })
            .map(|(var, _)| var.clone())
            .collect();
        for var in dropped {
            self.freed_vars.remove(&var);
            self.freed_at.remove(&var);
            self.freed_under.remove(&var);
        }
    }

    /// `a != b` (`want_unequal`) or `a == b` (not) between two plain
    /// lvalues, through parentheses: the pair whose arm of the `if` is the
    /// one on which they are known to be different objects.
    fn pointer_comparison(
        condition: &Node,
        source: &str,
        want_unequal: bool,
    ) -> Option<(LValue, LValue)> {
        let cond = unwrap_parens(condition);
        if cond.kind() != "binary_expression" {
            return None;
        }
        let op = get_node_text(&cond.child_by_field_name("operator")?, source);
        if op != if want_unequal { "!=" } else { "==" } {
            return None;
        }
        let l = unwrap_parens(&cond.child_by_field_name("left")?);
        let r = unwrap_parens(&cond.child_by_field_name("right")?);
        Some((lvalue_of(&l, source)?, lvalue_of(&r, source)?))
    }

    /// Forget that `a` and `b` name the same object, in either direction.
    /// Branch-local: `aliases` is forked and restored around each arm.
    fn unalias_pair(&mut self, a: &LValue, b: &LValue) {
        if self.aliases.get(a) == Some(b) {
            self.aliases.remove(a);
        }
        if self.aliases.get(b) == Some(a) {
            self.aliases.remove(b);
        }
    }

    /// `x == A`, `x == A || x == B`, `x != A`, through parentheses, where
    /// `x` is a plain lvalue and each constant a literal or an ALL_CAPS
    /// name -- the shapes that can be read as a partition of `x`'s value
    /// without knowing anything else. A lower-case identifier may be a
    /// variable equal to another, so it does not count. A constant whose
    /// value is known (`macro_constants`) is recorded by value, so two names
    /// for the same number are the same constant; one whose value is not
    /// (an enumerator without an initializer) is recorded by name.
    ///
    /// `resolve` is whether to find `decl`; without it `decl` is `None`,
    /// which no record is ever made under and no record is disjoint from.
    fn equality_predicate(&self, condition: &Node, source: &str, resolve: bool) -> Option<EqPred> {
        fn is_constant(node: &Node, source: &str) -> bool {
            is_all_caps_or_literal_constant(node, source)
        }
        let one = |node: &Node| -> Option<(LValue, String, bool, bool, Option<usize>)> {
            let node = unwrap_parens(node);
            if node.kind() != "binary_expression" {
                return None;
            }
            let op = node.child_by_field_name("operator")?;
            let negated = match get_node_text(&op, source) {
                "==" => false,
                "!=" => true,
                _ => return None,
            };
            let l = unwrap_parens(&node.child_by_field_name("left")?);
            let r = unwrap_parens(&node.child_by_field_name("right")?);
            let (lv, c, tested) = if is_constant(&r, source) {
                (lvalue_of(&l, source)?, r, l)
            } else if is_constant(&l, source) {
                (lvalue_of(&r, source)?, l, r)
            } else {
                return None;
            };
            Some((
                lv,
                get_node_text(&c, source).to_string(),
                negated,
                reached_through_pointer(&tested, source),
                if resolve {
                    automatic_root_decl(&tested, source)
                } else {
                    None
                },
            ))
        };
        let cond = unwrap_parens(condition);
        // A disjunction of equalities on one lvalue, or a single test.
        let mut leaves = vec![cond];
        let mut terms = Vec::new();
        while let Some(n) = leaves.pop() {
            let n = unwrap_parens(&n);
            if n.kind() == "binary_expression"
                && n.child_by_field_name("operator")
                    .is_some_and(|o| get_node_text(&o, source) == "||")
            {
                leaves.push(n.child_by_field_name("right")?);
                leaves.push(n.child_by_field_name("left")?);
            } else {
                terms.push(one(&n)?);
            }
        }
        let (lv, _, negated, _, decl) = terms.first()?.clone();
        let via_pointer = terms.iter().any(|t| t.3);
        if negated && terms.len() > 1 {
            // `x != A || x != B` is always true for A != B; not a partition.
            return None;
        }
        let mut constants = HashSet::new();
        for (tlv, c, tneg, _, tdecl) in terms {
            if tlv != lv || tneg != negated || tdecl != decl {
                return None;
            }
            let key = match const_eval::try_evaluate_text_public(&c, &self.macro_constants) {
                Some(v) => format!("#{v}"),
                None => c,
            };
            constants.insert(key);
        }
        Some(EqPred {
            lv,
            constants,
            negated,
            via_pointer,
            decl,
        })
    }

    /// [`Self::equality_predicate`] of `condition`, with its declaration
    /// resolved only when a free is recorded under a test of the same
    /// lvalue that it, or its negation on the else arm, could rule out:
    /// all [`Self::drop_frees_disjoint_from`] can drop. `rc != K` never
    /// rules out a free under `rc != 0`, so a chain of such tests resolves
    /// nothing.
    fn recorded_equality_predicate(&self, condition: &Node, source: &str) -> Option<EqPred> {
        let pred = self.equality_predicate(condition, source, false)?;
        let recorded = self.freed_under.values().flatten().any(|under| {
            under.lv == pred.lv
                && (under.constants_disjoint_from(&pred)
                    || under.constants_disjoint_from(&pred.negation()))
        });
        if recorded {
            self.equality_predicate(condition, source, true)
        } else {
            Some(pred)
        }
    }

    fn merge_switch_arms(
        analyzer: &mut Self,
        source: &str,
        pre_state: &BranchState,
        cases: &[Node],
        exit_states: &[(BranchState, bool)],
    ) {
        let has_default = cases
            .iter()
            .any(|c| c.child_by_field_name("value").is_none());

        let mut live: Vec<&BranchState> = cases
            .iter()
            .zip(exit_states.iter())
            .filter(|(case_node, _)| analyzer.case_reaches_after_switch(case_node, source))
            .map(|(_, (s, _))| s)
            .collect();
        if !has_default {
            live.push(pre_state);
        }

        if live.is_empty() {
            pre_state.restore(analyzer);
            return;
        }
        Self::merge_live_states(analyzer, pre_state, &live);
    }

    /// The state after a construct that several paths reach: the union of
    /// what each live path freed and invalidated. Shared by `switch` arms
    /// and loop exits.
    fn merge_live_states(analyzer: &mut Self, pre_state: &BranchState, live: &[&BranchState]) {
        let mut freed_vars = HashSet::new();
        let mut freed_at = HashMap::new();
        let mut nullified_vars = HashSet::new();
        let mut realloc_invalidated = HashSet::new();
        let mut realloc_updated = HashSet::new();
        for s in live {
            freed_vars.extend(s.freed_vars.iter().cloned());
            for (k, v) in &s.freed_at {
                freed_at.entry(k.clone()).or_insert(*v);
            }
            nullified_vars.extend(s.nullified_vars.iter().cloned());
            realloc_invalidated.extend(s.realloc_invalidated.iter().cloned());
            realloc_updated.extend(s.realloc_updated.iter().cloned());
            analyzer.element_cut.extend(s.element_cut.iter().cloned());
        }
        // A variable nullified in EVERY live arm was safely NULL-guarded
        // everywhere it could have been freed — don't treat it as freed
        // after the switch (mirrors merge_if_branches' both-branches check).
        for var in pre_state.nullified_vars.iter() {
            if live.iter().all(|s| s.nullified_vars.contains(var)) {
                freed_vars.remove(var);
            }
        }
        // A var carried into nullified_vars from an arm that never freed it
        // (e.g. an untaken arm's stale pre-switch state) must not mask a
        // real free hit from another arm — freed and nullified are mutually
        // exclusive terminal states for the same var on the same path.
        nullified_vars.retain(|var| !freed_vars.contains(var));
        analyzer.freed_under = Self::merge_freed_under(live, &freed_vars);
        analyzer.freed_vars = freed_vars;
        analyzer.freed_at = freed_at;
        analyzer.nullified_vars = nullified_vars;
        analyzer.realloc_invalidated = realloc_invalidated;
        analyzer.realloc_updated = realloc_updated;
    }

    /// Merge post-then/post-else state back onto `analyzer` after an
    /// `if`/`else`, per which branch(es) unconditionally diverge. `aliases`
    /// is deliberately excluded — see the note on `analyze_function_body`.
    fn merge_if_branches(
        analyzer: &mut Self,
        pre_state: &BranchState,
        then_state: &BranchState,
        then_returns: bool,
        else_state: &BranchState,
        else_returns: bool,
    ) {
        if then_returns && else_returns {
            // Both branches return - code after is unreachable, keep saved state
            analyzer.freed_vars = pre_state.freed_vars.clone();
            analyzer.freed_under = pre_state.freed_under.clone();
            analyzer.freed_at = pre_state.freed_at.clone();
            analyzer.nullified_vars = pre_state.nullified_vars.clone();
            analyzer.realloc_invalidated = pre_state.realloc_invalidated.clone();
            analyzer.realloc_updated = pre_state.realloc_updated.clone();
            analyzer.element_cut = pre_state.element_cut.clone();
        } else if then_returns {
            // Only then returns - use else branch state
            analyzer.freed_vars = else_state.freed_vars.clone();
            analyzer.freed_under = else_state.freed_under.clone();
            analyzer.freed_at = else_state.freed_at.clone();
            analyzer.nullified_vars = else_state.nullified_vars.clone();
            analyzer.realloc_invalidated = else_state.realloc_invalidated.clone();
            analyzer.realloc_updated = else_state.realloc_updated.clone();
            analyzer.element_cut = else_state.element_cut.clone();
        } else if else_returns {
            // Only else returns - use then branch state
            analyzer.freed_vars = then_state.freed_vars.clone();
            analyzer.freed_under = then_state.freed_under.clone();
            analyzer.freed_at = then_state.freed_at.clone();
            analyzer.nullified_vars = then_state.nullified_vars.clone();
            analyzer.realloc_invalidated = then_state.realloc_invalidated.clone();
            analyzer.realloc_updated = then_state.realloc_updated.clone();
            analyzer.element_cut = then_state.element_cut.clone();
        } else {
            // Neither returns - merge states
            // For use-after-free detection: if freed in EITHER branch, it's potentially freed after
            // This ensures we catch use-after-free even on conditional frees
            let mut freed_vars = then_state.freed_vars.clone();
            for var in else_state.freed_vars.iter() {
                freed_vars.insert(var.clone());
            }
            // But remove vars that were nullified in both branches
            for var in pre_state.nullified_vars.iter() {
                if then_state.nullified_vars.contains(var)
                    && else_state.nullified_vars.contains(var)
                {
                    freed_vars.remove(var);
                }
            }
            analyzer.freed_under = Self::merge_freed_under(&[then_state, else_state], &freed_vars);
            analyzer.freed_vars = freed_vars;
            // Free sites follow the union: whichever branch freed it, that is
            // where it was freed (then-branch wins a tie; the site only feeds
            // the preprocessor-split test).
            let mut freed_at = else_state.freed_at.clone();
            freed_at.extend(then_state.freed_at.iter().map(|(k, v)| (k.clone(), *v)));
            analyzer.freed_at = freed_at;

            // Union of nullified, minus anything that ends up freed above —
            // freed and nullified are mutually exclusive terminal states for
            // the same var on the same path, and a var nullified in only one
            // branch (e.g. carried over from stale pre-if state) must not
            // mask a real free hit from the other branch via is_freed()'s
            // nullified-checked-first ordering.
            let mut nullified_vars = then_state.nullified_vars.clone();
            for var in else_state.nullified_vars.iter() {
                nullified_vars.insert(var.clone());
            }
            nullified_vars.retain(|var| !analyzer.freed_vars.contains(var));
            analyzer.nullified_vars = nullified_vars;

            // For realloc_invalidated: use union (if invalidated in either branch, could be invalid)
            // This is conservative for detecting use-after-free
            let mut realloc_invalidated = then_state.realloc_invalidated.clone();
            for var in else_state.realloc_invalidated.iter() {
                realloc_invalidated.insert(var.clone());
            }
            analyzer.realloc_invalidated = realloc_invalidated;

            // Union of realloc_updated
            let mut realloc_updated = then_state.realloc_updated.clone();
            for var in else_state.realloc_updated.iter() {
                realloc_updated.insert(var.clone());
            }
            analyzer.realloc_updated = realloc_updated;
            analyzer.element_cut = then_state
                .element_cut
                .union(&else_state.element_cut)
                .cloned()
                .collect();
        }
    }

    /// Check if a branch unconditionally diverges — i.e. control does NOT fall
    /// through to the statement after the enclosing `if`. That is true not only
    /// for `return`, but for any branch terminator that transfers control
    /// elsewhere: `goto`, `break`, `continue`. A free inside such a branch must
    /// not propagate to the post-`if` merged state, or the next statement (or a
    /// sibling `if(...){ free(p); goto/break; }`) is wrongly flagged as
    /// use-after-free / double-free. This was the dominant remaining MEM30 FP on
    /// real-world C (curl ldap.c / fopen.c, mosquitto ctrl_shell_*.c), where
    /// error branches free-then-`goto cleanup` / free-then-`break` (an earlier fix
    /// pattern 2). The merge only recognized `return` before.
    /// This walker processes a function body as one linear sequence,
    /// threading free-tracking state through textual/AST order (if/switch
    /// are the only forks). A label whose immediately preceding sibling
    /// statement unconditionally diverges (return/goto/continue, or a bare
    /// break) can only be reached via a `goto NAME;` elsewhere in the
    /// function -- NOT by falling through from that preceding statement,
    /// since it never falls through at all. Carrying forward the state
    /// accumulated up to that point is therefore wrong: e.g. hostap's
    /// eap_sim.c pattern frees `resp` on the normal post-loop
    /// fallthrough path, `return`s, and an `invalid:` label after that
    /// return (reached only via a forward `goto invalid;` from inside the
    /// loop) frees the SAME variable again on its own, mutually exclusive
    /// path -- not a real double-free, but the linear walk sees the second
    /// free right after the first with no reset in between. Reset the
    /// free/realloc tracking state before processing the label's target
    /// statement in that case.
    fn reset_state_if_label_unreachable_by_fallthrough(&mut self, label_node: &Node, source: &str) {
        // A comment is a named sibling too, and valkey's cluster.c puts a
        // three-line one between `return;` and `socket_err:`; the label's
        // predecessor in the FLOW is the last statement before it.
        let mut prev = label_node.prev_named_sibling();
        while let Some(p) = prev {
            if p.kind() != "comment" {
                break;
            }
            prev = p.prev_named_sibling();
        }
        let Some(prev) = prev else {
            return;
        };
        if !self.control_flow_diverges(&prev, source, true) {
            return;
        }
        self.freed_vars.clear();
        self.freed_at.clear();
        self.nullified_vars.clear();
        self.realloc_updated.clear();
        self.realloc_invalidated.clear();
        self.element_cut.clear();
    }

    fn unconditionally_diverges(&self, node: &Node, source: &str) -> bool {
        self.control_flow_diverges(node, source, true)
    }

    /// Core of `unconditionally_diverges`, parameterized on whether a bare
    /// `break_statement` counts as diverging. Two callers need different
    /// answers to "does control fall through to the code right after this
    /// construct": for an `if`-branch nested inside a `switch`/loop, `break`
    /// jumps OUT of that enclosing construct, so it correctly counts as
    /// diverging relative to the code after the `if` (this is
    /// `unconditionally_diverges`'s existing, unchanged behavior). But for a
    /// `switch` ARM itself, `break` is exactly how control reaches the code
    /// after the *switch* — the opposite of diverging past it — while
    /// `return`/`goto`/`continue` still skip past it entirely (see
    /// `case_reaches_after_switch`).
    ///
    /// A statement that calls a noreturn function (`exit(1)`, `abort()`,
    /// `longjmp`, a project `fatal()` declared `_Noreturn`) diverges the
    /// same way a `return` does: control never comes back to this function,
    /// so the arm has no join edge and nothing it freed is carried past the
    /// merge. sqlite's `if( rc!=SQLITE_OK ){ ...;
    /// sqlite3_close(db); exit(1); }` was reporting every later use of `db`
    /// as a use-after-free, and valkey's `freeReplyObject(reply);
    /// valkeyFree(ctx); exit(1);` the single legitimate frees after it.
    fn control_flow_diverges(&self, node: &Node, source: &str, break_diverges: bool) -> bool {
        // Explicit work/result stacks instead of native recursion:
        // a chain of else-less nested `if`s (each testing this function on
        // its own consequence) recurses once per nesting level here too,
        // independent of `analyze_function_body`'s own conversion, so it
        // needs the same treatment to stay stack-safe on deeply nested input.
        enum Frame<'a> {
            Eval(Node<'a>),
            /// No node to evaluate (e.g. an `if` with no `else`) — contributes
            /// `false`, matching the original `.unwrap_or(false)`.
            PushFalse,
            AndCombine,
        }

        // A compound statement's result is exactly its last real statement's
        // result (braces/comments aren't statements), so chains of nested
        // compounds can be unwrapped in a plain loop — no stack growth.
        // tree-sitter-c wraps an `else` branch's body in its own `else_clause`
        // node (the `alternative` field's value), distinct from the `if`/`for`
        // body node returned directly by the `consequence`/`body` field — so an
        // else-branch's terminator was never being seen at all (every
        // `else_clause` fell through to the `_ => false` arm below), making
        // `else_returns` always false and any free in an `else` arm leak into
        // the general "neither branch returns" union-merge as if it hadn't
        // terminated. Unwrap it the same way as `compound_statement`.
        fn resolve<'a>(mut node: Node<'a>) -> Option<Node<'a>> {
            loop {
                match node.kind() {
                    "compound_statement" => {
                        let mut last_child = None;
                        for child in node.child_nodes() {
                            if child.kind() != "{"
                                && child.kind() != "}"
                                && child.kind() != "comment"
                            {
                                last_child = Some(child);
                            }
                        }
                        match last_child {
                            Some(last) => node = last,
                            None => return None,
                        }
                    }
                    "else_clause" => {
                        let mut inner = None;
                        for child in node.child_nodes() {
                            if child.kind() != "else" && child.kind() != "comment" {
                                inner = Some(child);
                            }
                        }
                        match inner {
                            Some(n) => node = n,
                            None => return None,
                        }
                    }
                    _ => return Some(node),
                }
            }
        }

        let mut work: Vec<Frame> = vec![Frame::Eval(*node)];
        let mut results: Vec<bool> = Vec::new();
        while let Some(frame) = work.pop() {
            match frame {
                Frame::PushFalse => results.push(false),
                Frame::AndCombine => {
                    let b = results.pop().unwrap_or(false);
                    let a = results.pop().unwrap_or(false);
                    results.push(a && b);
                }
                Frame::Eval(n) => match resolve(n) {
                    None => results.push(false),
                    Some(resolved) => match resolved.kind() {
                        "return_statement" | "goto_statement" | "continue_statement" => {
                            results.push(true);
                        }
                        "break_statement" => {
                            results.push(break_diverges);
                        }
                        "expression_statement" => {
                            results.push(crate::analyze::noreturn::is_noreturn_call_statement(
                                &resolved,
                                source,
                                &self.noreturn_names,
                            ));
                        }
                        "if_statement" => {
                            // An if-statement unconditionally diverges only if
                            // BOTH branches unconditionally diverge.
                            work.push(Frame::AndCombine);
                            match resolved.child_by_field_name("alternative") {
                                Some(alt) => work.push(Frame::Eval(alt)),
                                None => work.push(Frame::PushFalse),
                            }
                            match resolved.child_by_field_name("consequence") {
                                Some(cons) => work.push(Frame::Eval(cons)),
                                None => work.push(Frame::PushFalse),
                            }
                        }
                        _ => results.push(false),
                    },
                },
            }
        }
        results.pop().unwrap_or(false)
    }

    /// True if a `case`/`default` arm unconditionally diverges — i.e. it
    /// doesn't fall through into the next arm — by checking whether its
    /// LAST statement diverges (`break`/`return`/`goto`/`continue`, or an
    /// `if` whose both branches do), same simplification level as
    /// `unconditionally_diverges` itself. An arm with no statements at all
    /// (a bare grouped `case` label, e.g. `case B:` immediately followed by
    /// `case C:`) trivially falls through.
    fn case_arm_diverges(&self, case_node: &Node, source: &str) -> bool {
        match Self::case_last_statement(case_node) {
            Some(stmt) => self.control_flow_diverges(&stmt, source, true),
            None => false,
        }
    }

    /// True if control can reach the code AFTER THE WHOLE `switch` from this
    /// arm — the complement of "diverges past the switch". Unlike
    /// `case_arm_diverges` (which asks "does this arm avoid falling through
    /// to the NEXT arm", where `break` counts the same as `return`/`goto`/
    /// `continue`), a `break` here is exactly how an arm normally reaches
    /// the code after the switch, so it must NOT be treated the same as
    /// `return`/`goto`/`continue` (which really do skip past it). Getting
    /// this wrong made a free-then-break arm look "unreachable after the
    /// switch" and silently drop the free from the merged post-switch state
    /// .
    fn case_reaches_after_switch(&self, case_node: &Node, source: &str) -> bool {
        match Self::case_last_statement(case_node) {
            Some(stmt) => !self.control_flow_diverges(&stmt, source, false),
            // No statements at all (a bare grouped case label, e.g. `case
            // B:` immediately followed by `case C:`) always falls through
            // to the next arm rather than reaching the code after the
            // switch on its own — whatever that next arm (or the arm it
            // eventually falls into) contributes is already counted there.
            None => false,
        }
    }

    /// A `break` (`continuing` false) or `continue` has been reached: the
    /// state here reaches the code after the innermost loop. A `break` binds
    /// to the innermost breakable, and only a loop needs telling -- a switch
    /// arm's exit state is recorded by `SwitchCaseDone`; a `continue` goes
    /// back to the head of the innermost LOOP, through any switch in
    /// between, and the condition there can fail.
    fn record_loop_exit(&mut self, continuing: bool) {
        let state = BranchState::fork(self);
        let target = if continuing {
            self.breakables.iter_mut().rev().flatten().next()
        } else {
            self.breakables.last_mut().and_then(|b| b.as_mut())
        };
        if let Some(exits) = target {
            exits.push((state, continuing));
        }
    }

    /// The loop's body has been walked: the code after the loop is reached
    /// from the state before it, from every recorded `break`/`continue`,
    /// and from the end of the body unless its last statement leaves the
    /// function. `break` is how a body reaches the code after the loop and
    /// `continue` re-tests the condition, so neither leaves; a body whose
    /// last statement returns, jumps away or never returns does. valkey's
    /// acl.c ends a `for` body with `sdsfreesplitres(argv, argc); ...;
    /// return 1;` and frees `argv` again right after the loop, on the path
    /// that only the body's `continue`s reach.
    ///
    /// Every path but a `break` reaches the code after the loop only by
    /// failing the loop's condition. When that condition is a non-NULL test
    /// of one pointer -- `for (; p; p = pNext) { ...; free(p); }` -- those
    /// paths leave with that pointer NULL, so the last iteration's freed mark
    /// does not survive on them: sqlite's vdbesort.c stores `p` back into the
    /// list head after such a loop. A `break` skips the test and can leave
    /// the pointer freed and non-NULL, so its exits keep the mark.
    fn finish_loop(
        &mut self,
        body: Option<Node>,
        condition: Option<Node>,
        pre_state: &BranchState,
        source: &str,
    ) {
        let exits = self.breakables.pop().flatten().unwrap_or_default();
        let end_state = BranchState::fork(self);
        let body_reaches_after = body.is_none_or(|b| !self.loop_body_leaves_function(&b, source));
        let mut tested_pre = pre_state.clone();
        let mut tested_end = end_state;
        let mut exits = exits;
        if let Some(lv) = condition.and_then(|c| Self::condition_tests_non_null(&c, source)) {
            tested_pre.forget_freed(&lv);
            tested_end.forget_freed(&lv);
            for (state, continuing) in &mut exits {
                if *continuing {
                    state.forget_freed(&lv);
                }
            }
        }
        let mut live: Vec<&BranchState> = vec![&tested_pre];
        live.extend(exits.iter().map(|(state, _)| state));
        if body_reaches_after {
            live.push(&tested_end);
        }
        Self::merge_live_states(self, pre_state, &live);
    }

    /// The pointer a loop condition proves NULL when it fails: `p`,
    /// `p != NULL` and `NULL != p` (or `0`/`nullptr`), where `p` is a
    /// variable or a member path. Anything else -- a dereference, a
    /// subscript, a conjunction -- proves nothing about one pointer.
    fn condition_tests_non_null(condition: &Node, source: &str) -> Option<LValue> {
        fn path(node: &Node, source: &str) -> Option<LValue> {
            let node = unwrap_parens(node);
            match node.kind() {
                "identifier" => lvalue_of(&node, source),
                "field_expression" => {
                    path(&node.child_by_field_name("argument")?, source)?;
                    lvalue_of(&node, source)
                }
                _ => None,
            }
        }
        fn is_null(node: &Node, source: &str) -> bool {
            matches!(
                get_node_text(&unwrap_parens(node), source),
                "NULL" | "0" | "nullptr"
            )
        }
        let cond = unwrap_parens(condition);
        if cond.kind() != "binary_expression" {
            return path(&cond, source);
        }
        let op = cond.child_by_field_name("operator")?;
        if get_node_text(&op, source) != "!=" {
            return None;
        }
        let left = cond.child_by_field_name("left")?;
        let right = cond.child_by_field_name("right")?;
        if is_null(&right, source) {
            path(&left, source)
        } else if is_null(&left, source) {
            path(&right, source)
        } else {
            None
        }
    }

    /// Whether a loop body's last statement leaves the function -- returns,
    /// jumps to a label, or calls something that never returns -- so the end
    /// of the body reaches nothing. A `break` reaches the code after the
    /// loop and a `continue` re-tests the condition, so neither counts here;
    /// both record their state in `breakables` when walked.
    fn loop_body_leaves_function(&self, body: &Node, source: &str) -> bool {
        let resolved = match body.kind() {
            "compound_statement" => Self::compound_last_statement(body),
            _ => Some(*body),
        };
        match resolved {
            Some(last) if last.kind() == "continue_statement" => false,
            Some(last) => self.control_flow_diverges(&last, source, false),
            None => false,
        }
    }

    /// The last statement of a compound statement, skipping comments.
    fn compound_last_statement<'a>(block: &Node<'a>) -> Option<Node<'a>> {
        (0..block.child_count())
            .filter_map(|i| block.child(i))
            .rfind(|c| !matches!(c.kind(), "{" | "}" | "comment"))
    }

    /// The last real statement child of a `case`/`default` arm, excluding
    /// the `case`/`default` keyword, `:`, and the case value expression.
    fn case_last_statement<'a>(case_node: &Node<'a>) -> Option<Node<'a>> {
        let value_id = case_node.child_by_field_name("value").map(|v| v.id());
        (0..case_node.child_count())
            .filter_map(|i| case_node.child(i))
            .rfind(|c| !matches!(c.kind(), "case" | "default" | ":") && Some(c.id()) != value_id)
    }

    /// Detect if an if-statement's condition tests a realloc result variable.
    /// Returns which branch corresponds to realloc returning NULL (failed).
    fn detect_realloc_condition_branch(
        &self,
        if_node: &Node,
        source: &str,
    ) -> Option<ReallocNullBranch> {
        let condition = if_node.child_by_field_name("condition")?;
        // Unwrap parenthesized_expression
        let cond = if condition.kind() == "parenthesized_expression" {
            condition.child(1).unwrap_or(condition)
        } else {
            condition
        };

        match cond.kind() {
            // if (result) — non-null in then, null in else
            "identifier" => {
                let var = LValue::Var(get_node_text(&cond, source).to_string());
                if self.realloc_updated.contains(&var) {
                    Some(ReallocNullBranch::Else)
                } else {
                    None
                }
            }
            // if (!result) — null in then, non-null in else
            "unary_expression" => {
                if let Some(op) = cond.child(0) {
                    if get_node_text(&op, source) == "!" {
                        if let Some(arg) = cond.child_by_field_name("argument") {
                            let inner = if arg.kind() == "parenthesized_expression" {
                                arg.child(1).unwrap_or(arg)
                            } else {
                                arg
                            };
                            if inner.kind() == "identifier" {
                                let var = LValue::Var(get_node_text(&inner, source).to_string());
                                if self.realloc_updated.contains(&var) {
                                    return Some(ReallocNullBranch::Then);
                                }
                            }
                        }
                    }
                }
                None
            }
            // if (result != NULL) or if (result == NULL)
            "binary_expression" => {
                if let (Some(left), Some(op), Some(right)) = (
                    cond.child_by_field_name("left"),
                    cond.child_by_field_name("operator"),
                    cond.child_by_field_name("right"),
                ) {
                    let op_text = get_node_text(&op, source);
                    let left_text = get_node_text(&left, source);
                    let right_text = get_node_text(&right, source);

                    let (var, is_null_cmp) =
                        if right_text == "NULL" || right_text == "0" || right_text == "nullptr" {
                            (left_text, true)
                        } else if left_text == "NULL" || left_text == "0" || left_text == "nullptr"
                        {
                            (right_text, true)
                        } else {
                            ("", false)
                        };
                    let var = LValue::Var(var.to_string());

                    if is_null_cmp && self.realloc_updated.contains(&var) {
                        match op_text {
                            // if (result == NULL) — then=null, else=non-null
                            "==" => Some(ReallocNullBranch::Then),
                            // if (result != NULL) — then=non-null, else=null
                            "!=" => Some(ReallocNullBranch::Else),
                            _ => None,
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Clear realloc invalidation for the original pointer(s) corresponding to
    /// the realloc result tested in the given condition. Called in the branch
    /// where realloc returned NULL, meaning the original pointer is still valid.
    fn clear_realloc_invalidation_for_condition(&mut self, condition: &Node, source: &str) {
        let cond = if condition.kind() == "parenthesized_expression" {
            condition.child(1).unwrap_or(*condition)
        } else {
            *condition
        };

        // Extract the variable being tested
        let var_name = match cond.kind() {
            "identifier" => get_node_text(&cond, source).to_string(),
            "unary_expression" => {
                if let Some(arg) = cond.child_by_field_name("argument") {
                    let inner = if arg.kind() == "parenthesized_expression" {
                        arg.child(1).unwrap_or(arg)
                    } else {
                        arg
                    };
                    if inner.kind() == "identifier" {
                        get_node_text(&inner, source).to_string()
                    } else {
                        return;
                    }
                } else {
                    return;
                }
            }
            "binary_expression" => {
                if let (Some(left), Some(right)) = (
                    cond.child_by_field_name("left"),
                    cond.child_by_field_name("right"),
                ) {
                    let lt = get_node_text(&left, source);
                    let rt = get_node_text(&right, source);
                    if rt == "NULL" || rt == "0" || rt == "nullptr" {
                        lt.to_string()
                    } else if lt == "NULL" || lt == "0" || lt == "nullptr" {
                        rt.to_string()
                    } else {
                        return;
                    }
                } else {
                    return;
                }
            }
            _ => return,
        };
        let var_name = LValue::Var(var_name);

        // Look up which original pointers this realloc result corresponds to
        if let Some(old_ptrs) = self.realloc_source.get(&var_name) {
            for old_ptr in old_ptrs.clone() {
                self.realloc_invalidated.remove(&old_ptr);
            }
        }
    }

    /// Check if a node contains a return statement
    #[allow(dead_code)]
    fn contains_return(&self, node: &Node) -> bool {
        query::find_first_descendant(*node, |n| n.kind() == "return_statement").is_some()
    }

    /// Process function calls - free(), malloc(), printf(), etc.
    /// Returns the node ids of arguments this call just marked freed --
    /// the call site that passes a pointer to be freed must not be
    /// re-walked as a "use" of that same pointer, or the free call's own
    /// argument gets flagged as accessing freed memory at its own line.
    fn process_call_expression(
        &mut self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) -> HashSet<usize> {
        if let Some(function_node) = node.child_by_field_name("function") {
            // The spelling in the source keys the safe-free macro table
            // (`macro_null_params`); everything else classifies the callee
            // by the name its `#define` alias chain ends at.
            let spelled_name = get_node_text(&function_node, source);
            let function_name = self.callee(spelled_name);

            match function_name {
                "free" => {
                    return self.process_free_call(node, source, violations);
                }
                declared if call_roles::frees_argument(declared).is_some() => {
                    let k = call_roles::frees_argument(declared);
                    return self.process_free_call_at(node, source, k, violations);
                }
                "malloc" | "calloc" => {
                    // Allocation will be tracked via assignment
                    return HashSet::new();
                }
                realloc if call_roles::is_realloc_like(realloc) => {
                    // For realloc, the original pointer may become invalid
                    // Track the old pointer as invalidated in case it's used
                    self.track_realloc_old_pointer(node, source);
                    return HashSet::new();
                }
                _ => {
                    // A wrapper whose body releases its first argument and hands
                    // back a fresh block is realloc by what it does (hostap's
                    // `os_realloc_array`), and a failed call leaves the old
                    // block live: `n = os_realloc_array(freq, ...); if (!n) {
                    // os_free(freq); ... }` is no double free.
                    if self.releases_like_realloc(function_name) {
                        self.track_realloc_old_pointer(node, source);
                        return HashSet::new();
                    }

                    // A cross-file FunctionSummary (real analysis of the callee's
                    // body) says which arguments the call releases: a pure
                    // counter whose name happens to contain "free" (hostap's
                    // `plink_free_count`) releases nothing, and a multi-argument
                    // call releases only the parameters its body frees
                    // (`ap_free_sta(hapd, sta)`).
                    //
                    // Uses `unconditional_frees_params`, NOT the broader (MAY-free)
                    // `frees_params`: a callee that only frees its argument on some
                    // conditional path (e.g. an error branch) doesn't definitely
                    // free it at every call site, and marking it as freed
                    // unconditionally here caused cascading false UAF/double-free
                    // reports at callers who took a different path.
                    if let Some(summary) = self.function_summaries.get(function_name).cloned() {
                        // Only the frees of definitions this call can link
                        // against: one in an exclusive #if arm never meets it.
                        let must_free =
                            summary.unconditional_frees_at(source, node.start_position().row + 1);
                        if !must_free.is_empty() {
                            let freed = self
                                .process_summary_free_call(node, source, &must_free, violations);
                            self.process_address_of_args(node, source, Some(&summary), violations);
                            self.process_field_frees(node, source, &summary, violations);
                            return freed;
                        }
                        self.check_function_args_for_freed(node, source, violations);
                        self.process_address_of_args(node, source, Some(&summary), violations);
                        self.process_field_frees(node, source, &summary, violations);
                        return HashSet::new();
                    }

                    // A function-like macro with a live definition that
                    // expands to a release of an argument -- `free`, a
                    // declared deallocator, or a function whose body always
                    // frees it -- is that release in that build. A macro this
                    // file defines more than one way under a condition no
                    // platform profile settles is not read at all: curl's
                    // `FREE_ON_WINLDAP` is a real free in one arm and a no-op
                    // in the other, and the walk would pair the free with
                    // what the no-op arm's code does to the same names (its
                    // `attr = attribute` alias made every error branch of
                    // ldap.c a double free). Its argument is still checked
                    // for prior frees like any other call.
                    let macro_frees = if self.ambiguous_macros.contains(spelled_name) {
                        Vec::new()
                    } else {
                        self.macro_freed_param_indices(spelled_name, node, source)
                    };
                    if !macro_frees.is_empty() {
                        let indices: HashSet<usize> = macro_frees.into_iter().collect();
                        let freed_arg_ids =
                            self.process_summary_free_call(node, source, &indices, violations);
                        // A "safe free" macro (curl `Curl_safefree`, mosquitto
                        // `mosquitto_FREE`, …) also sets the argument to NULL
                        // inside its body. If the macro engine flagged this
                        // macro as nulling a parameter, clear that argument's
                        // freed state, exactly as an explicit `p = NULL;` would.
                        if let Some(indices) = self.macro_null_params.get(spelled_name).cloned() {
                            self.clear_freed_for_nulled_args(node, source, &indices);
                        }
                        return freed_arg_ids;
                    }

                    // A macro whose whole expansion is `(x) = NULL`, called
                    // as a statement of its own, leaves the argument NULL.
                    // Its base is still read, so `CLEAR(c->buffer)` after
                    // `free(c)` is still checked below.
                    if let Some(indices) = self.macro_only_null_params.get(spelled_name).cloned() {
                        self.clear_freed_for_only_nulled_args(node, source, &indices);
                    }
                    // Check if any argument is a freed pointer
                    self.check_function_args_for_freed(node, source, violations);
                    self.process_address_of_args(node, source, None, violations);
                }
            }
        }
        HashSet::new()
    }

    /// When `call` releases memory -- `free`, a declared deallocator, a
    /// function whose summary frees an argument or a field of one at this
    /// call, or a macro that expands to such a release -- the node ids of the
    /// arguments it releases, which [`Self::mark_arg_freed`] would report.
    /// `None` for any other call. Classified as
    /// [`Self::process_call_expression`] classifies it, without changing
    /// any state, so the walk can read the arguments before the release.
    fn freeing_call_targets(&self, call: &Node, source: &str) -> Option<HashSet<usize>> {
        let spelled = get_node_text(&call.child_by_field_name("function")?, source);
        let name = self.callee(spelled);
        let args = Self::release_args(call);
        let at = |indices: &mut dyn Iterator<Item = usize>| -> HashSet<usize> {
            indices
                .filter_map(|k| args.get(k))
                .filter(|arg| Self::release_is_tracked(arg, source))
                .map(|arg| arg.id())
                .collect()
        };
        match name {
            "free" => {
                let arg = args.last()?;
                let k = args.len() - 1;
                Some(if self.arg_can_be_freed(*arg, source) {
                    at(&mut std::iter::once(k))
                } else {
                    HashSet::new()
                })
            }
            declared if call_roles::frees_argument(declared).is_some() => {
                let k = call_roles::frees_argument(declared)?;
                let arg = args.get(k)?;
                Some(if self.arg_can_be_freed(*arg, source) {
                    at(&mut std::iter::once(k))
                } else {
                    HashSet::new()
                })
            }
            "malloc" | "calloc" => None,
            realloc if call_roles::is_realloc_like(realloc) => None,
            _ if self.releases_like_realloc(name) => None,
            _ => {
                let line = call.start_position().row + 1;
                if let Some(summary) = self.function_summaries.get(name) {
                    let must_free = summary.unconditional_frees_at(source, line);
                    let frees_fields = !summary
                        .at(source, line)
                        .unconditional_frees_param_fields
                        .is_empty();
                    return (!must_free.is_empty() || frees_fields)
                        .then(|| at(&mut must_free.into_iter()));
                }
                if self.ambiguous_macros.contains(spelled) {
                    return None;
                }
                let macro_frees = self.macro_freed_param_indices(spelled, call, source);
                (!macro_frees.is_empty()).then(|| at(&mut macro_frees.into_iter()))
            }
        }
    }

    /// The argument nodes of `call` as the release paths count positions:
    /// every child of the argument list but its punctuation.
    fn release_args<'t>(call: &Node<'t>) -> Vec<Node<'t>> {
        call.child_by_field_name("arguments")
            .map(|a| {
                a.child_nodes()
                    .filter(|arg| !matches!(arg.kind(), "," | "(" | ")"))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether [`Self::mark_arg_freed`] tracks a release of `arg`, so
    /// reports its id: an identifier or a field path with no subscript,
    /// possibly under a cast.
    fn release_is_tracked(arg: &Node, source: &str) -> bool {
        let actual = match arg.kind() {
            "cast_expression" => arg.child_by_field_name("value").unwrap_or(*arg),
            _ => *arg,
        };
        matches!(actual.kind(), "identifier" | "field_expression")
            && !path_has_subscript(&actual)
            && lvalue_of(&actual, source).is_some()
    }

    /// Process free() call - mark variable as freed
    fn process_free_call(
        &mut self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) -> HashSet<usize> {
        self.process_free_call_at(node, source, None, violations)
    }

    /// [`Self::process_free_call`] with the freed argument's position known:
    /// a declared deallocator names it (`settings::memory`). `None` keeps the
    /// shape rule below.
    fn process_free_call_at(
        &mut self,
        node: &Node,
        source: &str,
        position: Option<usize>,
        violations: &mut Vec<RuleViolation>,
    ) -> HashSet<usize> {
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return HashSet::new();
        };

        // Collect the real (non-punctuation) argument nodes.
        let mut arg_nodes = Vec::new();
        for arg in arguments.child_nodes() {
            if arg.kind() != "," && arg.kind() != "(" && arg.kind() != ")" {
                arg_nodes.push(arg);
            }
        }

        // A free-like call frees exactly ONE object. For the standard single-argument
        // `free(p)` that is trivially the only argument. For allocator/context APIs with
        // a `(handle, target)` signature — e.g. sqlite3DbFree(db, x), sqlite3*Delete(db, x),
        // g_slice_free(type, x) — the freed object is the LAST operand; the leading
        // handle/type operand is a live object that must NOT be marked freed. Treating
        // every argument as freed was the dominant MEM30-C false-positive source on
        // real-world C (the live db handle was flagged as use-after-free / double-free).
        let chosen = match position {
            Some(k) => arg_nodes.get(k),
            None => arg_nodes.last(),
        };
        let Some(arg) = chosen.copied() else {
            return HashSet::new();
        };
        if !self.arg_can_be_freed(arg, source) {
            return HashSet::new();
        }
        self.mark_arg_freed(node, arg, source, violations)
            .into_iter()
            .collect()
    }

    /// Can this argument name an object a free-shaped call releases?
    ///
    /// Only consulted on the NAME-heuristic path, where all we know is that
    /// the callee is spelled like a deallocator: a resolved `FunctionSummary`
    /// already says which parameter is freed and is trusted over this.
    ///
    /// Nothing is released through a non-pointer. sel4 spells ordinary
    /// accessors with FREE in the name -- `cap_untyped_cap_get_capFreeIndex(cap)`
    /// takes a `cap_t` BY VALUE, `OFFSET_TO_FREE_INDEX(offset)` an integer
    /// counter -- and the last-argument rule marked each one freed, so every
    /// later read of the cap or the counter became a use-after-free
    /// .
    ///
    /// The bar is POSITIVE evidence of a non-pointer, never the absence of a
    /// `*` in the type's spelling. `resolve_identifier_declared_type` hands
    /// back the declaration's type field verbatim, so a typedef that hides the
    /// pointer answers with no `*` in it: valkey's `typedef struct _client
    /// {...} *client;` makes `freeClient(client c)` look non-pointer, and
    /// rejecting there deleted a real use-after-free (`zfree(c)` then
    /// `listSearchKey(config.clients, c)`, valkey-benchmark.c:556) -- resolving
    /// the declarator and then asking a spelling question about the answer is
    /// the same mistake ADR-0006 is about. So a type is only non-pointer once
    /// the shared pointer-typedef set and the shared typedef chain both say it
    /// is not one, and anything unresolved is left alone.
    fn arg_can_be_freed(&self, arg: Node, source: &str) -> bool {
        let inner = if arg.kind() == "cast_expression" {
            arg.child_by_field_name("value").unwrap_or(arg)
        } else {
            arg
        };
        if inner.kind() != "identifier" {
            return true;
        }
        let name = get_node_text(&inner, source);
        // A function designator is not an object, so it is not what any call
        // releases. `listSetFreeMethod(list, aofListFree)` REGISTERS a free
        // callback on a list; the last-argument rule read the callback itself
        // as the freed thing, and registering the same one on two lists in a
        // function came back as "aofListFree freed multiple times" (valkey
        // aof.c, sentinel.c, valkey-cli.c). A name carrying a
        // FunctionSummary is one the prescan saw defined, which is what makes
        // this a resolution rather than a guess about the spelling.
        if self.function_summaries.contains_key(name) {
            return false;
        }
        let Some(ty) = ast_utils::resolve_identifier_declared_type(&inner, &name, source) else {
            return true;
        };
        if ast_utils::is_pointer_type(&ty) {
            return true;
        }
        let bare = ty.trim();
        if self.pointer_typedef_names.contains(bare) {
            return true;
        }
        ast_utils::is_pointer_type(&overflow_helpers::resolve_typedef_chain(
            bare,
            &self.typedef_types,
        ))
    }

    /// Mark the SPECIFIC parameter positions a cross-file `FunctionSummary`
    /// determined this callee actually frees. Unlike
    /// `process_free_call`'s "assume it's the last argument" heuristic —
    /// needed when all we have is the callee's *name* — this is driven by
    /// real analysis of the callee's body, so it correctly frees e.g. the
    /// 2nd argument of `ap_free_sta(hapd, sta)` without the leading `hapd`
    /// handle ever being touched.
    fn process_summary_free_call(
        &mut self,
        node: &Node,
        source: &str,
        param_indices: &HashSet<usize>,
        violations: &mut Vec<RuleViolation>,
    ) -> HashSet<usize> {
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return HashSet::new();
        };
        let mut arg_nodes = Vec::new();
        for arg in arguments.child_nodes() {
            if arg.kind() != "," && arg.kind() != "(" && arg.kind() != ")" {
                arg_nodes.push(arg);
            }
        }
        let mut freed_arg_ids = HashSet::new();
        for &idx in param_indices {
            if let Some(&arg) = arg_nodes.get(idx) {
                if let Some(id) = self.mark_arg_freed(node, arg, source, violations) {
                    freed_arg_ids.insert(id);
                }
            }
        }
        freed_arg_ids
    }

    /// Shared "mark this argument's lvalue as freed" logic — double-free
    /// check, union-member propagation, alias propagation — factored out of
    /// `process_free_call` so `process_summary_free_call` can drive it with
    /// summary-resolved argument positions instead of a name-based guess.
    fn mark_arg_freed(
        &mut self,
        node: &Node,
        arg: Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) -> Option<usize> {
        // For pointer dereference expressions like free(*ptr),
        // the memory pointed to by *ptr is freed, not ptr itself.
        // Skip tracking for these complex patterns to avoid false positives.
        if arg.kind() == "pointer_expression" {
            // We're freeing *ptr, not ptr. Skip tracking.
            return None;
        }

        // `free(p[1])` with a constant index frees that element's own slot;
        // `p[1] = p[0]` made it the same block as `p[0]`.
        if let Some(element) = self.element_key(&arg, source, None) {
            let display_name = get_node_text(&arg, source).to_string();
            self.mark_lvalue_freed(node, element, &display_name, source, violations);
            return None;
        }

        // For subscript expressions like free(arr[i]),
        // the memory at arr[i] is freed, not arr itself.
        // Skip tracking to avoid false positives.
        if arg.kind() == "subscript_expression" {
            // We're freeing arr[i], not arr. Skip tracking.
            return None;
        }

        // For cast expressions like free((type)ptr), extract the inner value
        let actual_arg = if arg.kind() == "cast_expression" {
            if let Some(value) = arg.child_by_field_name("value") {
                value
            } else {
                arg
            }
        } else {
            arg
        };

        // For field expressions like free(data->name), track the full field
        // path, not just the base variable; for a bare identifier this is
        // just the identifier. Only these two top-level kinds are accepted
        // as free targets — everything else (e.g. a cast-wrapped
        // `&x`/`*x`, which `lvalue_of` would otherwise happily unwrap) is
        // skipped to avoid false positives, matching the original behavior.
        if actual_arg.kind() != "identifier" && actual_arg.kind() != "field_expression" {
            return None;
        }
        // `free(a[i].f)`: the freed object is a member of ONE element, and
        // `lvalue_of` drops the index, so `a[1].f` and `a[0].f` would share a
        // key -- curl's `socks_sspi.c` frees `sspi_w_token[1].pvBuffer` on
        // the success path and `sspi_w_token[0].pvBuffer` right after, and
        // was reported as a double-free. Same policy as the
        // `free(arr[i])` skip above: not tracked rather than tracked wrongly.
        if path_has_subscript(&actual_arg) {
            return None;
        }
        let lv = lvalue_of(&actual_arg, source)?;
        let display_name = get_node_text(&actual_arg, source).to_string();
        self.mark_lvalue_freed(node, lv, &display_name, source, violations);

        // Report this argument's node id so callers can skip re-walking it
        // as a "use" of the pointer it just marked freed — the call site
        // that passes a pointer to be freed isn't itself a use-after-free
        // .
        Some(arg.id())
    }

    /// What a callee's body does to the fields of an argument: handed
    /// `&box`, its `param->buffer` is the caller's `box.buffer`; handed a
    /// pointer `c`, it is `c->buffer`. Run after
    /// [`Self::process_address_of_args`], whose refill of `box` itself
    /// leaves its fields as they were.
    ///
    /// The fields the body assigns through the parameter
    /// (`param_field_writes`) are refilled, so their freed state is
    /// forgotten first: `init(&b)` after `free(b.buffer)` gives `b.buffer` a
    /// fresh block, and a later `free(b.buffer)` is no double free. A field
    /// whose value the body only hands on (`show(c->data)`) may have what
    /// it points at written, so only the paths under it are forgotten. A
    /// body whose uses of the parameter are not all accounted for may refill
    /// any field, and every freed path inside the argument is forgotten.
    ///
    /// Then each field the body frees on every path
    /// (`unconditional_frees_param_fields`) is released here.
    /// `destroy_container(&c)` twice, its body `if (c && c->buffer)
    /// free(c->buffer);`, frees `c.buffer` twice: the guard skips the free
    /// only while the field holds nothing to free.
    fn process_field_frees(
        &mut self,
        call: &Node,
        source: &str,
        summary: &FunctionSummary,
        violations: &mut Vec<RuleViolation>,
    ) {
        let seen = summary.at(source, call.start_position().row + 1);
        let args = crate::analyze::macro_semantics::positional_args(call);
        for (idx, arg) in args.iter().enumerate() {
            let fields = seen.unconditional_frees_param_fields.get(&idx);
            let refills = seen.param_field_writes.get(&idx);
            if fields.is_none() && refills.is_some_and(HashSet::is_empty) {
                continue;
            }
            let (base, separator) = match address_of_operand(arg) {
                Some(inner) => (inner, "."),
                None => (*arg, "->"),
            };
            if base.kind() != "identifier" && base.kind() != "field_expression" {
                continue;
            }
            if path_has_subscript(&base) {
                continue;
            }
            let Some(base_lv) = lvalue_of(&base, source) else {
                continue;
            };
            match refills {
                Some(paths) => {
                    for path in paths {
                        // `data->*`: the callee writes through the field's
                        // value, so only the paths under the field change.
                        let (path, field_too) = match path
                            .strip_suffix(function_summary::BELOW_FIELD)
                            .and_then(|p| p.strip_suffix("->"))
                        {
                            Some(field) => (field, false),
                            None => (path.as_str(), true),
                        };
                        let lv = path.split("->").fold(base_lv.clone(), |lv, field| {
                            LValue::Field(std::rc::Rc::new(lv), field.to_string())
                        });
                        self.rebind_forgets_paths_inside(&lv);
                        if field_too {
                            self.forget_freed_path(&lv);
                        }
                    }
                }
                // Some use of the parameter could write through it unseen.
                None => self.rebind_forgets_paths_inside(&base_lv),
            }
            let Some(fields) = fields else {
                continue;
            };
            let base_text = get_node_text(&base, source);
            let mut fields: Vec<&String> = fields.iter().collect();
            fields.sort();
            for path in fields {
                let lv = path.split("->").fold(base_lv.clone(), |lv, field| {
                    LValue::Field(std::rc::Rc::new(lv), field.to_string())
                });
                let display = format!("{base_text}{separator}{path}");
                self.mark_lvalue_freed(call, lv, &display, source, violations);
            }
        }
    }

    /// The lvalue half of [`Self::mark_arg_freed`]: report a double free
    /// when `lv` is already freed, then mark it, its union siblings and its
    /// aliases freed by the release at `node`.
    fn mark_lvalue_freed(
        &mut self,
        node: &Node,
        lv: LValue,
        display_name: &str,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        // For union support: also track the base variable — when
        // free(u.member1) is called, u.member2 also becomes invalid.
        let base_var = lv.is_field().then(|| lv.root_var().to_string());

        // Resolve to canonical name (in case of alias)
        let canonical = resolve_canonical(&self.aliases, &lv);

        // Check for double-free (only check freed_vars, not realloc_invalidated)
        // It's OK to free a realloc-invalidated pointer (that's expected when realloc fails)
        //
        // Suppress when a preprocessor *conditional* directive separates this free
        // from the one that marked the object freed: aurora-lint has no preprocessor, so the
        // two frees may sit in mutually-exclusive build configurations (sibling
        // `#if`-guarded `else if` arms, or a diverging `#else` branch followed by a
        // fall-through free). Their parse order is not a real execution sequence, so
        // the inferred double-free is unsound.
        let preproc_split = self
            .freed_at
            .get(&canonical)
            .or_else(|| self.freed_at.get(&lv))
            .copied()
            .is_some_and(|prior| {
                let here = node.start_byte();
                preproc_conditional_between(source, prior.min(here), prior.max(here))
            });
        if self.is_actually_freed(&canonical)
            && !self.nullified_vars.contains(&canonical)
            && !preproc_split
        {
            violations.push(RuleViolation {
                rule_id: "MEM30-C".to_string(),
                severity: Severity::Critical,
                message: format!("Double-free: '{}' freed multiple times", display_name),
                file_path: String::new(),
                line: node.start_position().row + 1,
                column: node.start_position().column + 1,
                suggestion: Some(
                    "Set pointer to NULL after freeing to prevent double-free.".to_string(),
                ),
                ..Default::default()
            });
        }

        // Mark as freed
        self.freed_vars.insert(canonical.clone());
        self.freed_vars.insert(lv.clone());
        // Record the free site for the preproc-split double-free check above.
        let free_byte = node.start_byte();
        self.freed_at.insert(canonical.clone(), free_byte);
        self.freed_at.insert(lv.clone(), free_byte);
        // For union support: track union member relationships
        // When free(u.member) is called, all u.* accesses become invalid.
        // GATED on the base being a genuine union-typed variable: freeing a
        // struct field (e.g. `free(data->state.range)`) must NOT poison sibling
        // fields, which was the dominant MEM30 cascade FP on real-world C
        // . Members of a true union overlap in storage, so freeing one
        // does invalidate the others; struct fields are independent allocations.
        if let Some(base) = base_var {
            if !base.is_empty() && self.union_typed_vars.contains(&base) {
                // Add to union tracking - all field accesses on this base are suspect
                self.union_members
                    .entry(base)
                    .or_default()
                    .insert(lv.clone());
            }
        }

        // Also mark any aliases as freed
        let aliases_to_free: Vec<LValue> = self
            .aliases
            .iter()
            .filter(|(_, v)| **v == canonical || **v == lv)
            .map(|(k, _)| k.clone())
            .collect();
        for alias in aliases_to_free {
            self.freed_vars.insert(alias);
        }
    }

    /// `f(&p)` after `free(p)`: the callee was handed the SLOT, and the
    /// idiom is that it refills it -- curl's `curlx_free(newhost); result =
    /// ftp_control_addr_dup(data, &newhost);` writes `*newhostp` on every
    /// path (confirmed against the source: the failure path assigns NULL and
    /// returns an error), and every later use of `newhost` was reported
    /// against the original free -- seven findings off one repair, and the
    /// same shape runs through curl's `Curl_urldecode(..., &unescaped, ...)`
    /// and `Curl_cwriter_create(&writer, ...)`, hostap's gnutls and EHT
    /// paths, and 88 findings from a single `cmd` in valkey-benchmark.c
    /// .
    ///
    /// Policy mirrors EXP33-C's `&var`-initializes rule (an earlier fix bug #3):
    /// credit the write by DEFAULT -- for a callee with no summary as much
    /// as for one that writes on every path -- and withhold it only on
    /// POSITIVE evidence. "Absent from the MUST set" is not evidence: that
    /// set cannot see through a function pointer, and withholding on the
    /// absence of an answer is the mistake ADR-0006 names.
    ///
    /// Two kinds of positive evidence. A summary proving a returning path
    /// writes nothing through the parameter
    /// (`conditional_modifies_params`) keeps `p` freed, because that path
    /// leaves it dangling. And a callee that frees the POINTEE on every
    /// path (`unconditional_frees_param_pointees`, the `void **` safe-free
    /// wrapper) is a second free of `p`, not a refill, so `free(p);
    /// safe_free(&p);` stays a double free rather than being silently
    /// cleared.
    fn process_address_of_args(
        &mut self,
        call: &Node,
        source: &str,
        summary: Option<&FunctionSummary>,
        violations: &mut Vec<RuleViolation>,
    ) {
        let args = crate::analyze::macro_semantics::positional_args(call);
        for (idx, arg) in args.iter().enumerate() {
            let Some(inner) = address_of_operand(arg) else {
                continue;
            };
            if inner.kind() != "identifier" && inner.kind() != "field_expression" {
                continue;
            }
            // Only a pointee the body frees on EVERY path is a release to
            // accuse from, as for a by-value argument: sqlite's
            // `fts3Appendf(pRc, &zRet, ...)` frees and replaces `*pz` only
            // while `*pRc` is SQLITE_OK. A MAY release falls through to the
            // refill below.
            if summary.is_some_and(|s| s.unconditional_frees_param_pointees.contains(&idx)) {
                self.mark_arg_freed(call, inner, source, violations);
                // hostap's `nl_destroy_handles(&bss->nl_mgmt)` frees `*handle`
                // and then writes `*handle = NULL` on every path: the caller's
                // pointer is left NULL, as after `free(p); p = NULL;`, not
                // dangling. A NULL write some path skips leaves it dangling
                // there, so it cannot clear the release.
                if summary.is_some_and(|s| s.unconditional_nulls_param_pointees.contains(&idx)) {
                    if let Some(lv) = lvalue_of(&inner, source) {
                        self.freed_vars.remove(&lv);
                        self.realloc_invalidated.remove(&lv);
                        self.freed_at.remove(&lv);
                        self.nullified_vars.insert(lv);
                    }
                }
                continue;
            }
            if summary.is_some_and(|s| s.conditional_modifies_params.contains(&idx)) {
                continue;
            }
            let Some(lv) = lvalue_of(&inner, source) else {
                continue;
            };
            // The slot is rebound exactly as `process_assignment` rebinds it
            // for `p = make_buffer()`: the written lvalue AS SPELLED (no alias
            // resolution -- `target` still holds the old value after `p` is
            // refilled), a field path clears only itself so `free(s);
            // f(&s->x);` keeps `s` freed, and a plain identifier drops its own
            // alias link.
            self.freed_vars.remove(&lv);
            self.nullified_vars.remove(&lv);
            self.realloc_invalidated.remove(&lv);
            self.freed_at.remove(&lv);
            if inner.kind() == "identifier" {
                self.sever_aliases_of(&lv);
            }
        }
    }

    /// The name a call spelled `spelled` is classified under: a role (`free`,
    /// a declared deallocator, realloc's contract, `malloc`/`calloc`)
    /// anywhere in its `#define` alias chain, else the first link with a
    /// body, else the chain's end. valkey's `zfree` is `valkey_free`, and
    /// only `zfree` has a summary. Every site that classifies a callee asks
    /// this, so a call and the assignment it sits in agree on what it is.
    fn callee<'s>(&'s self, spelled: &'s str) -> &'s str {
        const_eval::resolve_macro_alias_preferring(
            &self.macro_aliases,
            spelled,
            |n| {
                call_roles::is_deallocator(n)
                    || call_roles::is_realloc_like(n)
                    || matches!(n, "malloc" | "calloc")
            },
            |n| self.function_summaries.contains_key(n),
            // An accusation needs a release in one build, so any build the
            // chain distinguishes may supply it.
            |_| true,
        )
    }

    /// Whether `call` is a call with realloc's contract (see
    /// `releases_like_realloc`), classified as `process_call_expression`
    /// classifies it.
    fn call_reallocates(&self, call: &Node, source: &str) -> bool {
        call.child_by_field_name("function").is_some_and(|f| {
            let name = self.callee(get_node_text(&f, source));
            self.releases_like_realloc(name)
        })
    }

    /// Whether a call to `name` follows realloc's contract on its first
    /// argument: `realloc` itself or a callee declared with its contract, or
    /// a function whose body returns such a call made on its first parameter
    /// (`FunctionSummary::reallocates_first_param`, hostap's
    /// `os_realloc_array`). The old pointer is invalidated only once the
    /// result is known to be non-NULL, which `track_realloc_old_pointer`
    /// tracks. A body that frees its argument and returns some other fresh
    /// block (`free(old); return malloc(n);`) is not this: the old block is
    /// gone whatever the result.
    fn releases_like_realloc(&self, name: &str) -> bool {
        call_roles::is_realloc_like(name)
            || self
                .function_summaries
                .get(name)
                .is_some_and(|s| s.reallocates_first_param)
    }

    /// Parameter indices the function-like macro `spelled` releases in SOME
    /// live definition -- the accusing merge (ADR-0010 D1): a free in one
    /// build starts a finding there -- by expanding its body and
    /// reading each call in it as the walk reads a direct one:
    /// alias-resolved, then `free`, a declared deallocator, or a function
    /// whose summary always frees that argument at this call. Empty when
    /// `spelled` is no such macro.
    fn macro_freed_param_indices(&self, spelled: &str, call: &Node, source: &str) -> Vec<usize> {
        let line = call.start_position().row + 1;
        crate::analyze::macro_expand::macro_param_indices_released_at(
            &self.function_macros,
            spelled,
            |callee, k| {
                let resolved = self.callee(callee);
                call_roles::frees_argument(resolved) == Some(k)
                    || self
                        .function_summaries
                        .get(resolved)
                        .is_some_and(|s| s.unconditional_frees_at(source, line).contains(&k))
            },
            crate::analyze::macro_expand::Live::Any,
        )
    }

    /// For a "safe free" macro call (frees AND nulls its argument), clear the
    /// freed state of each nulled positional argument — mirroring the macro's
    /// own `arg = NULL` (which `process_free_call` cannot see). Replicates the
    /// NULL-assignment clearing in [`process_assignment`]. Phase 2c-iii.
    fn clear_freed_for_nulled_args(&mut self, call: &Node, source: &str, indices: &[usize]) {
        let args = crate::analyze::macro_semantics::positional_args(call);
        for &idx in indices {
            let Some(arg) = args.get(idx) else { continue };
            let Some(lv) = lvalue_of(arg, source) else {
                continue;
            };
            self.nullified_vars.insert(lv.clone());
            self.freed_vars.remove(&lv);
            self.realloc_invalidated.remove(&lv);

            // Also clear the base variable, matching the original dual-key
            // (full-path + base) clearing: e.g. `SAFE_FREE(data->x)` must
            // not leave `data` itself considered freed by some other
            // (possibly heuristic-driven) tracking elsewhere in the function.
            let base = LValue::Var(lv.root_var().to_string());
            self.nullified_vars.insert(base.clone());
            self.freed_vars.remove(&base);
        }
    }

    /// The argument at each of `indices` is assigned NULL by a macro that
    /// does nothing else, so it holds nothing freed afterwards. Only that
    /// lvalue is cleared: unlike a safe-free macro's release, the call frees
    /// nothing, so `CLEAR(c->buffer)` after `free(c)` leaves `c` freed and a
    /// later read of `c->len` is still a use after free. Aliases of the
    /// argument and paths inside what it pointed to are left as they are.
    ///
    /// Nothing is cleared unless the call is a statement of its own: under
    /// `c && CLEAR(p)` or `c ? CLEAR(p) : 0` the assignment may not happen.
    /// Nor is an argument cleared unless it is a variable or a field
    /// (inside any parens): `CLEAR(*pp)` or `CLEAR(a[0])` writes into the
    /// freed block, and the walk would read it as clearing `pp` or `a`.
    fn clear_freed_for_only_nulled_args(&mut self, call: &Node, source: &str, indices: &[usize]) {
        let mut stmt = call.parent();
        while let Some(p) = stmt.filter(|p| p.kind() == "parenthesized_expression") {
            stmt = p.parent();
        }
        if stmt.map(|p| p.kind()) != Some("expression_statement") {
            return;
        }
        let args = crate::analyze::macro_semantics::positional_args(call);
        for &idx in indices {
            let Some(arg) = args.get(idx) else { continue };
            if !is_variable_or_field_chain(arg) {
                continue;
            }
            let Some(lv) = lvalue_of(arg, source) else {
                continue;
            };
            self.nullified_vars.insert(lv.clone());
            self.freed_vars.remove(&lv);
            self.realloc_invalidated.remove(&lv);
        }
    }

    /// Process assignment expression - track aliases and NULL assignments
    fn process_assignment(
        &mut self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        self.process_assignment_inner(node, source, violations);
        // `p[1] = p[0]`: the element's own slot, which the inner pass, keyed
        // on the whole array, leaves alone.
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let element = self.element_key(&left, source, None).or_else(|| {
                // `*p = x` stores into `p[0]`.
                let deref = crate::analyze::init_state::strip_arg_casts(&left);
                (deref.kind() == "pointer_expression"
                    && deref.child_by_field_name("operator").map(|o| o.kind()) == Some("*"))
                .then(|| deref.child_by_field_name("argument"))
                .flatten()
                .and_then(|a| lvalue_of(&a, source))
                .map(|a| LValue::Field(std::rc::Rc::new(self.element_base(&a)), "[0]".to_string()))
            });
            match element {
                Some(element) => self.assign_element(element, &right, source, None),
                None => self.store_refills_elements(&left, source),
            }
        }
        // Only now, with the right-hand side accounted for: `ptr =
        // realloc(ptr, n)` needs `old_ptr -> ptr` still in place while the
        // realloc tracking above marks the aliases of the OLD block
        // invalidated. After that, nothing that aliased the assigned
        // lvalue refers to what it now holds.
        if let Some(left) = node.child_by_field_name("left") {
            if matches!(left.kind(), "identifier" | "field_expression") {
                if let Some(left_lv) = lvalue_of(&left, source) {
                    // (A predicate on the assigned value was forgotten when
                    // the walk reached this assignment: see `node_write_sites`.)
                    self.aliases.retain(|_, target| *target != left_lv);
                }
            }
        }
    }

    fn process_assignment_inner(
        &mut self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            // Full lvalue for field expressions (e.g., im->clip->list); None
            // for anything that isn't a trackable storage location.
            let Some(left_lv) = lvalue_of(&left, source) else {
                return;
            };
            let left_var = LValue::Var(left_lv.root_var().to_string());

            // Before any state changes: storing through `c` reads `c`.
            self.check_store_through_freed_base(&left, node, source, violations);

            // Assigning NULL clears the freed status of exactly the location
            // assigned: `p = NULL` clears `p`, `data->name = NULL` clears
            // `data->name` and leaves `data` as it was. `*pp = NULL` and
            // `a[0] = NULL` store into the block `pp` or `a` points to, so
            // they clear nothing, and the write checks below and on the
            // left-hand side's own visit see them as the uses they are.
            let right_text = get_node_text(&right, source);
            if right_text.trim() == "NULL" || right_text.trim() == "0" {
                if is_variable_or_field_chain(&left) {
                    self.nullified_vars.insert(left_lv.clone());
                    self.freed_vars.remove(&left_lv);
                    self.realloc_invalidated.remove(&left_lv);
                    self.rebind_forgets_paths_inside(&left_lv);
                    return;
                }
                if left.kind() != "pointer_expression" {
                    return;
                }
            }

            // Check if this is a dereference write (*ptr = value)
            if left.kind() == "pointer_expression" {
                // This is writing through a pointer
                if let Some(arg) = left.child_by_field_name("argument") {
                    if let Some(ptr_var) = lvalue_of(&arg, source) {
                        let ptr_var = LValue::Var(ptr_var.root_var().to_string());
                        if self.is_freed(&ptr_var) {
                            violations.extend(self.uaf(
                                RuleViolation {
                                    rule_id: "MEM30-C".to_string(),
                                    severity: Severity::Critical,
                                    message: format!(
                                        "Use-after-free: writing to freed memory via '{}'",
                                        ptr_var.root_var()
                                    ),
                                    file_path: String::new(),
                                    line: node.start_position().row + 1,
                                    column: node.start_position().column + 1,
                                    suggestion: Some(
                                        "Do not access memory after freeing it.".to_string(),
                                    ),
                                    ..Default::default()
                                },
                                &ptr_var,
                                source,
                            ));
                        }
                    }
                }
                return;
            }

            // Writing to a container ELEMENT (`arr[i] = value`, including
            // `container->field[i] = value`) never reassigns the
            // container's own pointer identity — unlike a plain identifier
            // or field LHS, it must not clear the container's freed/
            // realloc-invalidated state below (that logic is for "this
            // storage location now holds a fresh/live value", which isn't
            // true here: only one element changed). `lvalue_of` is
            // deliberately index-insensitive, so a subscript LHS's
            // `left_lv` collapses to the exact same LValue as the
            // container/field itself — without this early return, the
            // "reassigning to a live value" branch below would incorrectly
            // erase that container's real invalidation (e.g. the realloc
            // self-assign-into-field UAF pattern, CERT wiki noncompliant
            // example: `im->clip->list[i] = x;` after `gdRealloc(im->clip
            // ->list, ...)` without writing the result back). No violation
            // is reported here: the left-hand subscript_expression node is
            // still independently visited via the generic child traversal
            // (unlike a field-expression LHS, check_subscript_access has no
            // "skip if LHS of assignment" guard), so it already reports the
            // UAF on its own — reporting here too would just duplicate it.
            if left.kind() == "subscript_expression" {
                return;
            }

            // Check if right side is a realloc result variable
            // If we're assigning a realloc result to the original pointer (ptr = new_ptr),
            // clear the freed status since the pointer is now valid again
            let right_var =
                lvalue_of(&right, source).map(|rv| LValue::Var(rv.root_var().to_string()));
            if let Some(right_var) = right_var {
                self.rebind_from_variable(&left, &right, &left_lv, &left_var, &right_var);
            } else if left.kind() == "identifier" {
                // RHS is a non-variable expression (call result, etc.). A plain
                // pointer reassignment still overwrites any prior dangling
                // state (`free(p); p = make_buffer();`), so clear it.
                self.freed_vars.remove(&left_var);
                self.nullified_vars.remove(&left_var);
                self.realloc_invalidated.remove(&left_var);
                self.aliases.remove(&left_var);
                self.rebind_forgets_paths_inside(&left_var);
            } else if left.kind() == "field_expression" {
                // Same reassignment-overwrites-dangling-state principle as the
                // identifier case above, for a field LHS whose RHS is a
                // non-variable expression (typically a call result). Without
                // this, `os_free(data->x); data->x = some_wrapper();` only
                // cleared the freed state when `some_wrapper`'s name matched
                // the `is_fresh_allocation_name` heuristic below — an
                // arbitrary project function (e.g. hostap's
                // `eap_sim_db_get_next_pseudonym`) left the field permanently
                // marked freed even though this statement, like any
                // reassignment, plainly gives it a fresh value. The field
                // only: `data` keeps its own state, and when it was freed the
                // store was a use of it (`check_store_through_freed_base`).
                self.freed_vars.remove(&left_lv);
                self.nullified_vars.remove(&left_lv);
                self.realloc_invalidated.remove(&left_lv);
                self.aliases.remove(&left_var);
                self.rebind_forgets_paths_inside(&left_lv);
            }

            // Check if right side is pointer arithmetic on freed memory
            if right.kind() == "binary_expression" {
                self.check_binary_expression(&right, source, violations);
            }

            // Clear freed status if reassigning the pointer to a fresh
            // allocation. Reassignment overwrites the dangling pointer, so the
            // variable is no longer freed; `FREE(p); p = wrapper_alloc(...);
            // if(!p){}` was a dominant free-then-reassign FP (an earlier fix pattern
            // 1). Two generalizations over the old literal `malloc`/`calloc`
            // check: (a) the RHS may be cast-wrapped, e.g. `p = (char *)x_malloc(n)`;
            // (b) the allocator is often a project *wrapper* — mosquitto_malloc,
            // curlx_calloc, Curl_strdup — not the bare libc name. The freed
            // full path is cleared too (e.g. `s->buf = pkg_malloc(...)`).
            let alloc_rhs = if right.kind() == "cast_expression" {
                right.child_by_field_name("value").unwrap_or(right)
            } else {
                right
            };
            if alloc_rhs.kind() == "call_expression" {
                if let Some(func) = alloc_rhs.child_by_field_name("function") {
                    let func_name = self.callee(get_node_text(&func, source));
                    if self.releases_like_realloc(func_name) {
                        // Track the old pointer passed to realloc as invalidated
                        let old_ptrs = self.track_realloc_old_pointer(&alloc_rhs, source);
                        // For realloc, track that the result location holds the
                        // realloc result. Key on BOTH the base var and the full
                        // field path: a self-assign `cfg->topics = realloc(cfg->topics,
                        // n)` stores the result back into the field path, so the
                        // field — not just the base `cfg` — must be recorded as
                        // holding a realloc result (otherwise the recursion below
                        // re-invalidates it and the later `cfg->topics[i]` reads
                        // false-flag as use-after-free).
                        self.realloc_updated.insert(left_var.clone());
                        if left_lv != left_var {
                            self.realloc_updated.insert(left_lv.clone());
                        }
                        if !old_ptrs.is_empty() {
                            self.realloc_source
                                .insert(left_var.clone(), old_ptrs.clone());
                            if left_lv != left_var {
                                self.realloc_source.insert(left_lv.clone(), old_ptrs);
                            }
                        }
                        self.clear_freed_state(&left_lv);
                    } else if is_fresh_allocation_name(&func_name) {
                        self.clear_freed_state(&left_lv);
                    }
                }
            }
        }
    }

    /// `c->len = v` (or `c->len += v`) after `free(c)`: the store writes into
    /// the freed block, a use of `c` as much as reading `c->len` is. The
    /// left-hand side is skipped by `check_field_access` (a store into a
    /// freed member, `c->buf = x` after `free(c->buf)`, is a rebind, not a
    /// use), so the base is checked here. Only a base that is a variable,
    /// through parens and casts: a deeper base (`a->b->c`, `(*pp)->f`,
    /// `v[i]->f`) is visited and checked as a read on its own.
    fn check_store_through_freed_base(
        &self,
        left: &Node,
        assignment: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        if left.kind() != "field_expression"
            || left
                .child_by_field_name("operator")
                .is_none_or(|op| op.kind() != "->")
        {
            return;
        }
        let Some(mut base) = left.child_by_field_name("argument") else {
            return;
        };
        loop {
            base = match base.kind() {
                "parenthesized_expression" => match base.named_child(0) {
                    Some(inner) => inner,
                    None => return,
                },
                "cast_expression" => match base.child_by_field_name("value") {
                    Some(inner) => inner,
                    None => return,
                },
                _ => break,
            };
        }
        if base.kind() != "identifier" {
            return;
        }
        let base_lv = LValue::Var(get_node_text(&base, source).to_string());
        if !self.is_freed(&base_lv) {
            return;
        }
        violations.extend(self.uaf(
            RuleViolation {
                rule_id: "MEM30-C".to_string(),
                severity: Severity::Critical,
                message: format!(
                    "Use-after-free: writing to member of freed pointer '{}'",
                    base_lv.root_var()
                ),
                file_path: String::new(),
                line: assignment.start_position().row + 1,
                column: assignment.start_position().column + 1,
                suggestion: Some("Do not access members of freed memory.".to_string()),
                ..Default::default()
            },
            &base_lv,
            source,
        ));
    }

    /// `x = f(x)` where `f` freed `x`: the store of `f`'s result
    /// into `x` follows the call, so `x` no longer holds the value that was
    /// freed and does not keep its state -- the same overwrite-clears rule
    /// `process_assignment` applies to `free(p); p = make_buffer();`. That
    /// visit is pre-order and had nothing to clear when it ran: the free
    /// happens inside the right-hand side it walks into afterwards, and
    /// its mark was landing on the variable AFTER the clear. hostap's
    /// consume-and-rebuild helpers (`wpabuf_zeropad`, `wpabuf_concat`,
    /// `asn1_encaps`, ...) are used this way at every call site, and every
    /// later use, free or re-pass of `x` -- `pfs->secret = wpabuf_zeropad(
    /// pfs->secret, ...)` included -- was reported against the stale state.
    ///
    /// Only the arguments this call actually freed are considered (the ids
    /// `process_call_expression` returned), and only the one the result is
    /// stored into: `y = f(x)` leaves `x` freed, which it is.
    fn clear_freed_args_overwritten_by_result(
        &mut self,
        call: &Node,
        source: &str,
        freed_arg_ids: &HashSet<usize>,
    ) {
        if freed_arg_ids.is_empty() {
            return;
        }
        let Some(left) = assignment_target_of_call(call) else {
            return;
        };
        let Some(left_lv) = lvalue_of(&left, source) else {
            return;
        };
        let Some(arguments) = call.child_by_field_name("arguments") else {
            return;
        };
        let overwritten = arguments
            .named_child_nodes()
            .filter(|arg| freed_arg_ids.contains(&arg.id()))
            .map(|arg| match arg.kind() {
                "cast_expression" => arg.child_by_field_name("value").unwrap_or(arg),
                _ => arg,
            })
            .any(|arg| lvalue_of(&arg, source).as_ref() == Some(&left_lv));
        if !overwritten {
            return;
        }
        // Only the stored-into location changes: `c->x = f(c->x)` gives
        // `c->x` a new value and leaves `c` as it was.
        self.clear_freed_state(&left_lv);
        let left_var = LValue::Var(left_lv.root_var().to_string());
        self.sever_aliases_of(&left_var);
    }

    /// A clearing call overwrites the pointer members inside its
    /// destination, so a path freed before it no longer holds the value a
    /// later read returns -- the same overwrite-clears rule
    /// `process_assignment` applies to `free(p); p = NULL;`, reached by a
    /// route that assignment tracking cannot see.
    ///
    /// sqlite uses both spellings of the idiom. `sqlite3session.c`'s
    /// `sqlite3_free(sOut.aBuf); memset(&sOut, 0, sizeof(sOut));` nulls the
    /// member and the function then frees `sOut.aBuf` again on its way out,
    /// which was reported as a double free of a pointer the memset had
    /// already set to NULL. `fts3_aux.c` frees three members of `*pCsr` and
    /// then zeroes from one member to the end of the object -- `memset(
    /// &pCsr->csr, 0, ((u8*)&pCsr[1]) - (u8*)&pCsr->csr)` -- after which
    /// every one of those members reads NULL, not freed storage.
    ///
    /// Runs after `process_call_expression`, so a clearing call that is
    /// *itself* a use of freed memory (`free(p); memset(p, 0, n);`) is
    /// reported first and only then forgotten. Only field paths are
    /// cleared: a bare variable is the pointer, which lives outside the
    /// memory written, and rebinding one through `&p` is
    /// `process_address_of_args`'s job.
    fn clear_freed_paths_overwritten_by_clearing_call(&mut self, call: &Node, source: &str) {
        if self.freed_vars.is_empty() {
            return;
        }
        let Some(function_node) = call.child_by_field_name("function") else {
            return;
        };
        // Same classification order as `process_call_expression`: the
        // source spelling keys the macro table, everything else resolves
        // through the `#define` alias chain first.
        let spelled_name = get_node_text(&function_node, source);
        let function_name = const_eval::resolve_macro_alias(&self.macro_aliases, spelled_name);
        let dest_indices: Vec<usize> = if call_roles::is_memory_clearing_call(function_name) {
            vec![0]
        } else if let Some(indices) = self.macro_clear_params.get(spelled_name) {
            indices.clone()
        } else if let Some(summary) = self.function_summaries.get(function_name) {
            // Forgetting a freed path is a suppression, so the clear must
            // hold in every definition this call can link with, as the
            // macro half above asks of every arm.
            let summary = summary.at_all(source, call.start_position().row + 1);
            let mut indices: Vec<usize> = summary.clears_params.iter().copied().collect();
            indices.sort_unstable();
            indices
        } else {
            Vec::new()
        };
        if dest_indices.is_empty() {
            return;
        }
        let args = crate::analyze::macro_semantics::positional_args(call);
        for idx in dest_indices {
            let Some(dest) = args.get(idx) else { continue };
            let rest: Vec<Node> = args.iter().skip(idx + 1).copied().collect();
            let Some(extent) = cleared_extent(dest, &rest, source) else {
                continue;
            };
            let overwritten: Vec<LValue> = self
                .freed_vars
                .iter()
                .filter(|lv| extent.covers(lv))
                .cloned()
                .collect();
            for lv in overwritten {
                self.forget_freed_path(&lv);
            }
        }
    }

    /// Drop every trace of one freed field path, leaving the object it sits
    /// in alone. The companion to `clear_freed_state`, which also clears the
    /// base variable -- wrong here, because overwriting `s`'s members says
    /// nothing about `s` itself.
    /// A rebind of `lv` also invalidates every freed path INSIDE it: once
    /// `p` points at different storage, `p->buf` names a different object
    /// and the mark left by freeing the previous object's buffer is stale.
    ///
    /// sqlite's fts3_write.c flush loop is the case: `for(i=0;i<iRoot;i++){
    /// NodeWriter *pNode = &pWriter->aNodeWriter[i]; ...
    /// sqlite3_free(pNode->block.a); sqlite3_free(pNode->key.a); }` frees a
    /// DIFFERENT element's two buffers each time round, and without this the
    /// second iteration read as a repeat free of `pNode->block.a`. Every
    /// rebind site already cleared the rebound lvalue itself;
    /// none of them reached the paths hanging off it.
    ///
    /// The counterpart of `forget_freed_path`'s other caller
    /// from the opposite direction: there the storage was overwritten, here
    /// the path now names different storage.
    fn rebind_forgets_paths_inside(&mut self, lv: &LValue) {
        let stale: Vec<LValue> = self
            .freed_vars
            .iter()
            .chain(self.realloc_invalidated.iter())
            .filter(|path| path.is_inside(lv))
            .cloned()
            .collect();
        for path in stale {
            self.forget_freed_path(&path);
        }
        // An element of a rebound array (`p[1]` aliasing `p[0]`) aliases
        // nothing any more, either way.
        let element_inside = |path: &LValue| {
            path.is_inside(lv) && matches!(path, LValue::Field(_, f) if f.starts_with('['))
        };
        self.aliases
            .retain(|alias, target| !element_inside(alias) && !element_inside(target));
    }

    /// [`element_lvalue`] with the array resolved through the aliases: after
    /// `q = p`, `q[0]` is `p[0]`.
    fn element_key(&self, node: &Node, source: &str, index: Option<(&str, i64)>) -> Option<LValue> {
        match element_lvalue(node, source, index)? {
            LValue::Field(base, slot) => Some(LValue::Field(
                std::rc::Rc::new(self.element_base(&base)),
                slot,
            )),
            other => Some(other),
        }
    }

    /// The array an element of `base` is a slot of: `base` followed through
    /// the aliases, stopping at a link [`Self::element_cut`] marks.
    fn element_base(&self, base: &LValue) -> LValue {
        let mut at = base.clone();
        for _ in 0..=self.aliases.len() {
            if self.element_cut.contains(&at) {
                break;
            }
            match self.aliases.get(&at) {
                Some(next) if *next != at => at = next.clone(),
                _ => break,
            }
        }
        at
    }

    /// `pointer` was stepped (`p++`, `--p`): cut every alias link from it
    /// and every link whose chain passes through it, so no element key
    /// resolves across the step in either direction.
    fn cut_element_links_of(&mut self, pointer: &LValue) {
        if !self.aliases.contains_key(pointer) && !self.aliases.values().any(|t| t == pointer) {
            return;
        }
        // Walk the links backwards from `pointer` once: every alias whose
        // chain reaches it, found in time linear in the alias map.
        let mut into: HashMap<&LValue, Vec<&LValue>> = HashMap::new();
        for (alias, target) in &self.aliases {
            if alias != target {
                into.entry(target).or_default().push(alias);
            }
        }
        let mut cut: HashSet<LValue> = HashSet::new();
        if self.aliases.contains_key(pointer) {
            cut.insert(pointer.clone());
        }
        let mut pending = vec![pointer];
        while let Some(at) = pending.pop() {
            for alias in into.get(at).into_iter().flatten() {
                if cut.insert((*alias).clone()) {
                    pending.push(alias);
                }
            }
        }
        self.element_cut.extend(cut);
    }

    /// Forget every element of `array` (and of anything inside it): its
    /// freed state and the aliases to or from it. A store whose index is not
    /// a constant, a call handed the array or an element's address, or the
    /// array stepped (`p++`), may have refilled any of them.
    fn forget_elements_of(&mut self, array: &LValue) {
        let array = self.element_base(array);
        let element_inside = |path: &LValue| {
            matches!(path, LValue::Field(_, f) if f.starts_with('[')) && path.is_inside(&array)
        };
        let stale: Vec<LValue> = self
            .freed_vars
            .iter()
            .chain(self.nullified_vars.iter())
            .filter(|p| element_inside(p))
            .cloned()
            .collect();
        for path in stale {
            self.forget_freed_path(&path);
        }
        self.aliases
            .retain(|alias, target| !element_inside(alias) && !element_inside(target));
    }

    /// The array whose elements a store into `left` may refill without
    /// naming one by a constant index: `p[i] = x` (any non-constant index)
    /// refills some element of `p`.
    fn store_refills_elements(&mut self, left: &Node, source: &str) {
        let left = crate::analyze::init_state::strip_arg_casts(left);
        if left.kind() != "subscript_expression" || element_lvalue(&left, source, None).is_some() {
            return;
        }
        if let Some(array) = left
            .child_by_field_name("argument")
            .and_then(|b| lvalue_of(&b, source))
        {
            self.forget_elements_of(&array);
        }
    }

    /// Every element-refilling store or call in `node`
    /// ([`Self::store_refills_elements`], [`Self::call_refills_elements`]),
    /// applied up front: a loop's merge with the path that skips it would
    /// otherwise bring an element's freed state back.
    fn forget_elements_refilled_in(&mut self, node: &Node, source: &str) {
        let mut pending = vec![*node];
        while let Some(n) = pending.pop() {
            match n.kind() {
                "assignment_expression" => {
                    if let Some(left) = n.child_by_field_name("left") {
                        self.store_refills_elements(&left, source);
                    }
                }
                "call_expression" => self.call_refills_elements(&n, source),
                "identifier" => self.object_macro_refills_elements(&n, source),
                _ => {}
            }
            pending.extend(n.named_child_nodes());
        }
    }

    /// A call handed an array (`refill(p)`, `memcpy(p, ...)`) or the address
    /// of one of its elements or of the object holding it (`get(&p[0])`,
    /// `memcpy(&s, ...)`) may store into any of its elements.
    fn call_refills_elements(&mut self, call: &Node, source: &str) {
        for arg in crate::analyze::macro_semantics::positional_args(call) {
            let arg = crate::analyze::init_state::strip_arg_casts(&arg);
            let target = match arg.kind() {
                "identifier" | "field_expression" => Some(arg),
                "pointer_expression"
                    if arg.child_by_field_name("operator").map(|o| o.kind()) == Some("&") =>
                {
                    arg.child_by_field_name("argument").map(|a| {
                        let a = crate::analyze::init_state::strip_arg_casts(&a);
                        match a.kind() {
                            "subscript_expression" => {
                                a.child_by_field_name("argument").unwrap_or(a)
                            }
                            _ => a,
                        }
                    })
                }
                _ => None,
            };
            if let Some(array) = target.and_then(|t| lvalue_of(&t, source)) {
                self.forget_elements_of(&array);
                if arg.kind() == "pointer_expression" {
                    // `advance(&q)` may step `q` itself.
                    self.cut_element_links_of(&array);
                }
            }
        }
        for stepped in self.macro_written_variables(call, source) {
            self.forget_elements_of(&stepped);
            self.cut_element_links_of(&stepped);
        }
    }

    /// An object-like macro the file defines, wherever its name appears
    /// (`ADVQ;`, `(void)ADVQ;`, `if (ADVQ)`, `c = TAKE;` under
    /// `#define TAKE (*q++)`, a `for` increment), may step or refill
    /// whatever it names in every build, through the macros its body uses.
    fn object_macro_refills_elements(&mut self, identifier: &Node, source: &str) {
        if !self.holds_element_state() {
            // Nothing a step could cut or forget.
            return;
        }
        let line = identifier.start_position().row + 1;
        let name = get_node_text(identifier, source);
        let macros = self.macro_write_table(source);
        if !macros.is_macro_at(name, line) || in_preprocessor_condition(identifier) {
            // No macro, or `#ifdef ADVQ`, `#if defined(ADVQ)`: a test, not
            // an expansion.
            return;
        }
        let stepped = match macros.object_names_in_every_build(name, line) {
            MacroNames::NotMacro => return,
            MacroNames::Writes(names) => names,
            MacroNames::Unknown => {
                // An expansion nested past what is followed may step any
                // pointer: no element link survives it.
                self.cut_every_element_link();
                return;
            }
        };
        for stepped in stepped {
            let stepped = LValue::Var(stepped);
            self.forget_elements_of(&stepped);
            self.cut_element_links_of(&stepped);
        }
    }

    /// Every pointer an alias names may have been stepped:
    /// [`Self::forget_elements_of`] and [`Self::cut_element_links_of`] for
    /// each of them, in one pass over the state rather than one per pointer.
    fn cut_every_element_link(&mut self) {
        let roots: HashSet<String> = self
            .aliases
            .iter()
            .flat_map(|(alias, target)| [alias.root_var(), target.root_var()])
            .map(str::to_string)
            .collect();
        let element_of_a_root = |path: &LValue| {
            matches!(path, LValue::Field(_, f) if f.starts_with('['))
                && roots.contains(path.root_var())
        };
        let stale: Vec<LValue> = self
            .freed_vars
            .iter()
            .chain(self.nullified_vars.iter())
            .filter(|p| element_of_a_root(p))
            .cloned()
            .collect();
        for path in stale {
            self.forget_freed_path(&path);
        }
        self.element_cut.extend(self.aliases.keys().cloned());
        self.aliases
            .retain(|alias, target| !element_of_a_root(alias) && !element_of_a_root(target));
    }

    /// Whether the function holds anything a step could change: an alias
    /// link, or an element's freed or nulled state.
    fn holds_element_state(&self) -> bool {
        fn has_element(path: &LValue) -> bool {
            match path {
                LValue::Var(_) => false,
                LValue::Field(base, f) => f.starts_with('[') || has_element(base),
            }
        }
        !self.aliases.is_empty()
            || self
                .freed_vars
                .iter()
                .chain(self.nullified_vars.iter())
                .any(has_element)
    }

    /// The variables a function-like macro invocation may write in every
    /// build: every variable in an argument each live definition writes
    /// (`STEP(q)` under `#define STEP(x) ((x)++)`), or in any argument of a
    /// macro whose definition is not in sight, and the variables each
    /// definition's body names, through the macros it uses in turn
    /// (`G_FREE()` under `#define G_FREE() ADV_Q()` and
    /// `#define ADV_Q() (q++)` names `q`). Empty for anything that is not a
    /// macro invocation.
    fn macro_written_variables(&self, call: &Node, source: &str) -> Vec<LValue> {
        let macros = self.macro_write_table(source);
        let Some((name, writes)) = call
            .child_by_field_name("function")
            .filter(|f| f.kind() == "identifier")
            .map(|f| get_node_text(&f, source))
            .and_then(|name| macros.writes(name).map(|w| (name, w)))
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let args = crate::analyze::macro_semantics::positional_args(call);
        for (i, arg) in args.iter().enumerate() {
            if writes
                .as_ref()
                .is_some_and(|known| !known.written_in_every_build.contains(&i))
            {
                continue;
            }
            let mut pending = vec![*arg];
            while let Some(n) = pending.pop() {
                if n.kind() == "identifier" {
                    out.push(LValue::Var(get_node_text(&n, source).to_string()));
                }
                pending.extend(n.child_nodes());
            }
        }
        if writes.is_some() {
            let line = call.start_position().row + 1;
            match macros.names_in_every_build(
                name,
                line,
                &mut Vec::new(),
                &mut MacroWalk::default(),
            ) {
                MacroNames::NotMacro => {}
                MacroNames::Writes(names) => out.extend(names.into_iter().map(LValue::Var)),
                MacroNames::Unknown => out.extend(
                    self.aliases
                        .iter()
                        .flat_map(|(alias, target)| [alias, target])
                        .map(|lv| LValue::Var(lv.root_var().to_string())),
                ),
            }
        }
        out
    }

    /// `p[J] = value`: the element holds a new pointer, so it is no longer
    /// freed and nothing that aliased it refers to what it now holds. Copied
    /// from another constant element or a variable (`p[1] = p[0]`, `p[1] =
    /// q`), it aliases that pointer: freeing both is a double free.
    fn assign_element(
        &mut self,
        element: LValue,
        right: &Node,
        source: &str,
        index: Option<(&str, i64)>,
    ) {
        self.forget_freed_path(&element);
        self.sever_aliases_of(&element);
        self.rebind_forgets_paths_inside(&element);
        let right = crate::analyze::init_state::strip_arg_casts(right);
        let copied = match right.kind() {
            "identifier" => Some(LValue::Var(get_node_text(&right, source).to_string())),
            _ => self.element_key(&right, source, index),
        };
        if let Some(copied) = copied {
            let canonical = resolve_canonical(&self.aliases, &copied);
            if self.is_actually_freed(&canonical) {
                self.freed_vars.insert(element.clone());
            }
            self.aliases.insert(element, canonical);
        }
    }

    /// A `for` over constant bounds whose body only frees or assigns
    /// elements indexed by the loop index (`for (k = 0; k < 2; k++)
    /// free(p[k]);`), run once per index value: the walk reads the body
    /// once, with the index unknown, and so tracks none of its elements.
    fn summarise_element_loop(
        &mut self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        let Some((name, values)) = constant_loop_indices(node, source) else {
            return;
        };
        let Some(steps) = node
            .child_by_field_name("body")
            .and_then(|b| element_loop_steps(&b, &name, source))
        else {
            return;
        };
        for value in values {
            let index = Some((name.as_str(), value));
            for step in &steps {
                self.apply_element_step(step, index, source, violations);
            }
        }
    }

    /// One [`ElementStep`] with the loop index bound to a value.
    fn apply_element_step(
        &mut self,
        step: &ElementStep,
        index: Option<(&str, i64)>,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        match step {
            ElementStep::Free(call, arg) => {
                if let Some(element) = self.element_key(arg, source, index) {
                    let display = get_node_text(arg, source).to_string();
                    self.mark_lvalue_freed(call, element, &display, source, violations);
                }
            }
            ElementStep::Assign(expr, left) => {
                if let (Some(element), Some(right)) = (
                    self.element_key(left, source, index),
                    expr.child_by_field_name("right"),
                ) {
                    self.assign_element(element, &right, source, index);
                }
            }
        }
    }

    fn forget_freed_path(&mut self, lv: &LValue) {
        self.freed_vars.remove(lv);
        self.freed_at.remove(lv);
        self.freed_under.remove(lv);
        self.nullified_vars.remove(lv);
        self.realloc_invalidated.remove(lv);
    }

    /// `left = right` where the right-hand side names a variable: the alias
    /// and realloc bookkeeping of a pointer copy (extracted from
    /// `process_assignment_inner`).
    fn rebind_from_variable(
        &mut self,
        left: &Node,
        right: &Node,
        left_lv: &LValue,
        left_var: &LValue,
        right_var: &LValue,
    ) {
        // Check if right_var was the result of a realloc on left_var
        // This handles: new_ptr = realloc(ptr, ...); ptr = new_ptr;
        // Also handles: im->clip->list = more; after more = gdRealloc(im->clip->list, ...)
        if self.realloc_updated.contains(right_var) {
            // Clear the assigned path (for a plain identifier, the base
            // variable itself); a field store leaves its base as it was.
            self.freed_vars.remove(left_lv);
            self.nullified_vars.remove(left_lv);
            self.realloc_invalidated.remove(left_lv);
            // Also clear any aliases pointing to the old value
            self.aliases.remove(left_var);
        }

        if right.kind() == "identifier" && self.is_freed(right_var) {
            // Aliasing a dangling pointer (`p = q;` after free(q)) — the
            // new variable also dangles. Gated on an identifier RHS:
            // a subscript/field RHS copies a value out of a container,
            // not the dangling pointer itself.
            //
            // What dangles is the ASSIGNED LOCATION, not the object it
            // sits in. `h->head = p;` after free(p) makes `h->head`
            // dangle; `h` itself was never freed, and marking the root
            // reported every unrelated sibling (`h->count`) as a
            // use-after-free of `h`. For a plain identifier
            // LHS the path IS the root, so that case is unchanged.
            self.freed_vars.insert(left_lv.clone());
            self.aliases.insert(left_lv.clone(), right_var.clone());
            self.element_cut.remove(left_lv);
        } else {
            // Reassigning the pointer to a live value overwrites any
            // prior dangling state: `free(p); p = newbuf;` and the
            // reassign-before-return shape (`free(text); text = temp;
            // return text;`) must clear `p`/`text` (an earlier fix patterns
            // 1 & 2). Clear the assigned lvalue path; for a plain
            // identifier that IS the base name, so `free(s); s->f = x;`
            // does not un-track the still-freed base `s`.
            self.freed_vars.remove(left_lv);
            self.nullified_vars.remove(left_lv);
            self.realloc_invalidated.remove(left_lv);
            self.aliases.remove(left_var);
            if right.kind() == "identifier" && left.kind() == "identifier" {
                // Track a fresh pointer-to-pointer alias.
                self.aliases.insert(left_var.clone(), right_var.clone());
                self.element_cut.remove(left_var);
            }
        }
        // Either way the assigned location now holds a different pointer,
        // so the paths hanging off it name different storage.
        self.rebind_forgets_paths_inside(left_lv);
    }

    /// A variable that has just been given a new value aliases nothing it
    /// aliased before, and nothing that aliased IT still refers to the object
    /// it now holds. `aliases` is keyed alias -> target, so removing the key
    /// alone left `old_s -> s` in place across `old_s = s; s = create(); free(
    /// old_s);`, and the free of the previous object reached the fresh one
    /// through the stale entry: valkey's debug_lua.c reported `return s` as
    /// returning freed memory.
    fn sever_aliases_of(&mut self, var: &LValue) {
        self.aliases.remove(var);
        self.aliases.retain(|_, target| target != var);
    }

    /// Clear all freed/nullified/realloc-invalidation tracking for the
    /// location an assignment stores into, e.g. after reassigning it to a
    /// fresh allocation. Only that location: a store into `c->buf` gives
    /// `c->buf` a new value and leaves `c` itself as it was, freed included.
    fn clear_freed_state(&mut self, lv: &LValue) {
        self.freed_vars.remove(lv);
        self.nullified_vars.remove(lv);
        self.realloc_invalidated.remove(lv);
    }

    /// A declaration WITHOUT an initializer (`char *unescaped;`) is as much a
    /// fresh binding as one with (`process_init_declarator`), and
    /// needs the same clearing: the analyzer is scope-flat, so curl's
    /// `ldap.c::_ldap_url_parse2`, which declares `char *unescaped;` in
    /// three sibling blocks and frees it in each, saw the second block's
    /// `Curl_urldecode(..., &unescaped, ...)` as a use of the FIRST block's
    /// freed pointer. `init_declarator` children are left to
    /// their own handler; only bare `identifier`/`pointer_declarator`
    /// declarators are cleared here.
    fn process_plain_declarators(&mut self, node: &Node, source: &str) {
        for child in node.child_nodes() {
            // `buf_t parts[2];`: an array of a pointer typedef, whose
            // elements are tracked.
            if !matches!(
                child.kind(),
                "identifier" | "pointer_declarator" | "array_declarator"
            ) {
                continue;
            }
            let name = self.extract_declarator_name(&child, source);
            if name.is_empty() {
                continue;
            }
            let lv = LValue::Var(name);
            self.freed_vars.remove(&lv);
            self.nullified_vars.remove(&lv);
            self.realloc_invalidated.remove(&lv);
            self.sever_aliases_of(&lv);
            self.rebind_forgets_paths_inside(&lv);
        }
    }

    /// Process variable initialization (int *p = ptr)
    fn process_init_declarator(
        &mut self,
        node: &Node,
        source: &str,
        _violations: &mut Vec<RuleViolation>,
    ) {
        if let (Some(declarator), Some(value)) = (
            node.child_by_field_name("declarator"),
            node.child_by_field_name("value"),
        ) {
            let left_var = self.extract_declarator_name(&declarator, source);
            if left_var.is_empty() {
                return;
            }
            let left_var = LValue::Var(left_var);

            // A declaration introduces a FRESH binding for `left_var`. The
            // analyzer is scope-flat, so a same-named local re-declared in a
            // sibling block (`{ T *temp = RL_CALLOC(..); ..; RL_FREE(temp); }`
            // repeated per if/else arm — rmodels.c glTF loaders) would
            // otherwise inherit the prior arm's freed state and false-flag the
            // new buffer's use/free. Clearing on declaration is always sound:
            // the new variable cannot alias the old freed storage (
            // init-declarator analog of free-then-reassign). The alias branch
            // below re-marks it freed if it genuinely aliases a freed pointer.
            self.freed_vars.remove(&left_var);
            self.nullified_vars.remove(&left_var);
            self.realloc_invalidated.remove(&left_var);
            self.sever_aliases_of(&left_var);
            self.rebind_forgets_paths_inside(&left_var);

            // Check if this is a realloc initialization
            if value.kind() == "call_expression" {
                if let Some(func) = value.child_by_field_name("function") {
                    let func_name = self.callee(get_node_text(&func, source));
                    if self.releases_like_realloc(func_name) {
                        // Track that left_var is the result of realloc
                        self.realloc_updated.insert(left_var.clone());
                        // Also track what pointer was passed to realloc (it's now invalidated)
                        let old_ptrs = self.track_realloc_old_pointer(&value, source);
                        if !old_ptrs.is_empty() {
                            self.realloc_source.insert(left_var.clone(), old_ptrs);
                        }
                        return;
                    } else if func_name == "malloc" || func_name == "calloc" {
                        // Fresh allocation, nothing special to track
                        return;
                    }
                }
            }

            // Check for cast expression wrapping a call
            if value.kind() == "cast_expression" {
                if let Some(inner_value) = value.child_by_field_name("value") {
                    if inner_value.kind() == "call_expression" {
                        if let Some(func) = inner_value.child_by_field_name("function") {
                            let func_name = self.callee(get_node_text(&func, source));
                            if self.releases_like_realloc(func_name) {
                                self.realloc_updated.insert(left_var.clone());
                                let old_ptrs = self.track_realloc_old_pointer(&inner_value, source);
                                if !old_ptrs.is_empty() {
                                    self.realloc_source.insert(left_var.clone(), old_ptrs);
                                }
                                return;
                            } else if func_name == "malloc" || func_name == "calloc" {
                                return;
                            }
                        }
                    }
                }
            }

            // Only a *direct* pointer copy (`T *q = p;`) aliases the same
            // storage. A subscript/field/cast initializer (`Image f =
            // imFonts[0];`) copies a value OUT of a container — freeing the
            // container (`free(imFonts)`) must NOT mark the copy freed
            // (an earlier fix container-vs-member; rtext.c fullFont). Restricting
            // aliasing to an identifier RHS prevents that false UAF.
            if value.kind() == "identifier" {
                let right_var = LValue::Var(get_node_text(&value, source).to_string());
                self.aliases.insert(left_var.clone(), right_var.clone());
                self.element_cut.remove(&left_var);
                // If source is freed, the new variable is also freed
                if self.is_freed(&right_var) {
                    self.freed_vars.insert(left_var);
                }
            }
        }
    }

    /// Check pointer dereference (*ptr) for use-after-free
    fn check_pointer_dereference(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Skip if this is the left side of an assignment (handled separately)
        if let Some(parent) = node.parent() {
            if parent.kind() == "assignment_expression" {
                if let Some(left) = parent.child_by_field_name("left") {
                    if left.start_byte() == node.start_byte() {
                        return; // Handled in process_assignment
                    }
                }
            }
        }

        // `&p` is address-of, not a dereference: it names the variable's own
        // storage, which is live whatever `p` points at.
        if is_address_of(node, source) {
            return;
        }

        if let Some(arg) = node.child_by_field_name("argument") {
            if let Some(lv) = lvalue_of(&arg, source) {
                let var_name = LValue::Var(lv.root_var().to_string());
                if self.is_freed(&var_name) {
                    violations.extend(self.uaf(
                        RuleViolation {
                            rule_id: "MEM30-C".to_string(),
                            severity: Severity::Critical,
                            message: format!(
                                "Use-after-free: dereferencing freed pointer '{}'",
                                var_name.root_var()
                            ),
                            file_path: String::new(),
                            line: node.start_position().row + 1,
                            column: node.start_position().column + 1,
                            suggestion: Some("Do not access memory after freeing it.".to_string()),
                            ..Default::default()
                        },
                        &var_name,
                        source,
                    ));
                }
            }
        }
    }

    /// Check array subscript access (arr[i]) for use-after-free
    fn check_subscript_access(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let Some(arg) = node.child_by_field_name("argument") {
            let Some(lv) = lvalue_of(&arg, source) else {
                return;
            };
            // First check if the full path is freed (e.g., obj->data.values)
            if self.is_freed(&lv) {
                violations.extend(self.uaf(
                    RuleViolation {
                        rule_id: "MEM30-C".to_string(),
                        severity: Severity::Critical,
                        message: format!(
                            "Use-after-free: accessing freed array '{}'",
                            get_node_text(&arg, source)
                        ),
                        file_path: String::new(),
                        line: node.start_position().row + 1,
                        column: node.start_position().column + 1,
                        suggestion: Some("Do not access memory after freeing it.".to_string()),
                        ..Default::default()
                    },
                    &lv,
                    source,
                ));
                return;
            }

            // Also check base variable
            let var_name = LValue::Var(lv.root_var().to_string());
            if self.is_freed(&var_name) {
                violations.extend(self.uaf(
                    RuleViolation {
                        rule_id: "MEM30-C".to_string(),
                        severity: Severity::Critical,
                        message: format!(
                            "Use-after-free: accessing freed array '{}'",
                            var_name.root_var()
                        ),
                        file_path: String::new(),
                        line: node.start_position().row + 1,
                        column: node.start_position().column + 1,
                        suggestion: Some("Do not access memory after freeing it.".to_string()),
                        ..Default::default()
                    },
                    &var_name,
                    source,
                ));
            }
        }
    }

    /// Check binary expression for pointer arithmetic on freed memory
    fn check_binary_expression(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Check for ptr + n or ptr - n patterns
        if let (Some(left), Some(operator)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("operator"),
        ) {
            let op_text = get_node_text(&operator, source);
            if op_text == "+" || op_text == "-" {
                if let Some(left_var) = lvalue_of(&left, source) {
                    let left_var = LValue::Var(left_var.root_var().to_string());
                    if self.is_freed(&left_var) {
                        violations.extend(self.uaf(
                            RuleViolation {
                                rule_id: "MEM30-C".to_string(),
                                severity: Severity::Critical,
                                message: format!(
                                    "Use-after-free: pointer arithmetic on freed pointer '{}'",
                                    left_var.root_var()
                                ),
                                file_path: String::new(),
                                line: node.start_position().row + 1,
                                column: node.start_position().column + 1,
                                suggestion: Some(
                                    "Do not use freed pointers in arithmetic.".to_string(),
                                ),
                                ..Default::default()
                            },
                            &left_var,
                            source,
                        ));
                    }
                }
            }
        }
    }

    /// Check function arguments for use of freed memory
    fn check_function_args_for_freed(
        &mut self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let Some(arguments) = node.child_by_field_name("arguments") {
            for arg in arguments.child_nodes() {
                if arg.kind() == "," || arg.kind() == "(" || arg.kind() == ")" {
                    continue;
                }

                // `f(&p)` passes the ADDRESS of the variable, not the
                // freed pointer it holds; the callee receiving a slot is
                // the out-parameter idiom that refills it
                // (`process_address_of_args`), not a use (
                // 1234).
                if is_address_of(&arg, source) {
                    continue;
                }

                if let Some(lv) = lvalue_of(&arg, source) {
                    let var_name = LValue::Var(lv.root_var().to_string());
                    if self.is_freed(&var_name) {
                        violations.extend(self.uaf(
                            RuleViolation {
                                rule_id: "MEM30-C".to_string(),
                                severity: Severity::Critical,
                                message: format!(
                                    "Use-after-free: passing freed pointer '{}' to function",
                                    var_name.root_var()
                                ),
                                file_path: String::new(),
                                line: node.start_position().row + 1,
                                column: node.start_position().column + 1,
                                suggestion: Some(
                                    "Do not pass freed memory to functions.".to_string(),
                                ),
                                ..Default::default()
                            },
                            &var_name,
                            source,
                        ));
                    }
                }
            }
        }
    }

    /// Check return statement for returning freed memory
    fn check_return_statement(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Check if the return value is a freed pointer
        for child in node.child_nodes() {
            if child.kind() == "return" {
                continue;
            }
            if let Some(lv) = lvalue_of(&child, source) {
                let var_name = LValue::Var(lv.root_var().to_string());
                if self.is_freed(&var_name) {
                    violations.extend(self.uaf(
                        RuleViolation {
                            rule_id: "MEM30-C".to_string(),
                            severity: Severity::Critical,
                            message: format!(
                                "Use-after-free: returning freed pointer '{}'",
                                var_name.root_var()
                            ),
                            file_path: String::new(),
                            line: node.start_position().row + 1,
                            column: node.start_position().column + 1,
                            suggestion: Some(
                                "Do not return freed memory from functions.".to_string(),
                            ),
                            ..Default::default()
                        },
                        &var_name,
                        source,
                    ));
                }
            }
        }
    }

    /// Check for loop pattern for dangerous p = p->next after free(p)
    /// Look for the classic linked-list free error:
    /// `for (p = head; p != NULL; p = p->next) { free(p); }` — `free(p)` in
    /// the body invalidates `p` before the update clause dereferences it via
    /// `p->next`.
    fn check_for_loop_pattern(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        let Some(update) = node.child_by_field_name("update") else {
            return;
        };
        if update.kind() != "assignment_expression" {
            return;
        }
        let (Some(left), Some(right)) = (
            update.child_by_field_name("left"),
            update.child_by_field_name("right"),
        ) else {
            return;
        };
        if left.kind() != "identifier" {
            return;
        }
        let var = get_node_text(&left, source);
        // `p = p->next`-shaped advance: RHS is a field access on `p` itself.
        let advances_via_field = right.kind() == "field_expression"
            && right
                .child_by_field_name("argument")
                .is_some_and(|a| get_node_text(&a, source) == var);
        if !advances_via_field {
            return;
        }

        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        let frees_var = query::find_descendants_of_kind(body, "call_expression")
            .iter()
            .any(|c| {
                call_roles::freed_argument(c, source)
                    .and_then(|arg| lvalue_of(&arg, source))
                    .is_some_and(|lv| lv.root_var() == var)
            });
        if frees_var {
            violations.push(RuleViolation {
                rule_id: "MEM30-C".to_string(),
                severity: Severity::Critical,
                message: format!(
                    "Use-after-free in loop: accessing '{}'->next after free({})",
                    var, var
                ),
                file_path: String::new(),
                line: node.start_position().row + 1,
                column: node.start_position().column + 1,
                suggestion: Some("Save pointer->next before freeing pointer.".to_string()),
                ..Default::default()
            });
        }
    }

    /// Check field access for use-after-free (ptr->field)
    fn check_field_access(&self, node: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        // Skip if parent is a subscript_expression (checked in check_subscript_access)
        if let Some(parent) = node.parent() {
            if parent.kind() == "subscript_expression" {
                return;
            }
            // `&o->h` names the slot holding the pointer without reading the
            // pointer: handing it to a callee that frees `*hp` is the release
            // itself, not a use of what it released. `&o->h->fd` still reads
            // `o->h`, through its own field access, and `&p->base` after
            // `p` itself was freed computes from the freed `p`.
            if parent.kind() == "pointer_expression"
                && parent
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "&")
                && !node
                    .child_by_field_name("argument")
                    .and_then(|base| lvalue_of(&base, source))
                    .is_some_and(|base| self.is_freed(&base))
            {
                return;
            }
        }

        // Skip if this is inside a free() or realloc() call - handled separately
        if let Some(parent) = node.parent() {
            if parent.kind() == "argument_list" {
                if let Some(grandparent) = parent.parent() {
                    if grandparent.kind() == "call_expression" {
                        if let Some(func) = grandparent.child_by_field_name("function") {
                            let func_name = self.callee(get_node_text(&func, source));
                            // Skip for free, realloc, and their declared variants
                            if call_roles::is_deallocator(func_name)
                                || self.releases_like_realloc(func_name)
                            {
                                return;
                            }
                        }
                    }
                }
            }
            // Skip if this is the left side of an assignment (handled elsewhere)
            if parent.kind() == "assignment_expression" {
                if let Some(left) = parent.child_by_field_name("left") {
                    if left.start_byte() == node.start_byte() {
                        return;
                    }
                }
            }
        }

        // Check if the full field expression is freed (e.g., buf->data) —
        // structurally, so `p->buf` and `(*p).buf` are recognized as the
        // same field regardless of spelling.
        let Some(lv) = lvalue_of(node, source) else {
            return;
        };
        if self.is_freed(&lv) {
            violations.extend(self.uaf(
                RuleViolation {
                    rule_id: "MEM30-C".to_string(),
                    severity: Severity::Critical,
                    message: format!(
                        "Use-after-free: accessing freed pointer '{}'",
                        get_node_text(node, source)
                    ),
                    file_path: String::new(),
                    line: node.start_position().row + 1,
                    column: node.start_position().column + 1,
                    suggestion: Some("Do not access freed memory.".to_string()),
                    ..Default::default()
                },
                &lv,
                source,
            ));
            return;
        }

        // Check if the base of field expression is freed
        let var_name = LValue::Var(lv.root_var().to_string());
        if self.is_freed(&var_name) {
            violations.extend(self.uaf(
                RuleViolation {
                    rule_id: "MEM30-C".to_string(),
                    severity: Severity::Critical,
                    message: format!(
                        "Use-after-free: accessing member of freed pointer '{}'",
                        var_name.root_var()
                    ),
                    file_path: String::new(),
                    line: node.start_position().row + 1,
                    column: node.start_position().column + 1,
                    suggestion: Some("Do not access members of freed memory.".to_string()),
                    ..Default::default()
                },
                &var_name,
                source,
            ));
        }
    }

    /// Finish a use-after-free finding on `lv`: `None` when a preprocessor
    /// conditional separates the free from this use, since the two may sit
    /// in builds that never compile together.
    fn uaf(&self, violation: RuleViolation, lv: &LValue, source: &str) -> Option<RuleViolation> {
        // A preprocessor conditional between the free and this use puts the
        // two in what may be mutually exclusive build configurations --
        // curl's `curl_dbg_freeaddrinfo` frees `freethis` in each arm of an
        // `#ifdef USE_LWIPSOCK / #elif / #else` chain, and the linear walk
        // sees arm two "use" what arm one freed. The double-free path has
        // declined to report across such a split since an earlier fix; a
        // use-after-free across one is the same unsound sequence.
        let freed_byte = self
            .freed_at
            .get(lv)
            .or_else(|| self.aliases.get(lv).and_then(|c| self.freed_at.get(c)))
            .copied();
        if let Some(prior) = freed_byte {
            let here = byte_offset_of_line(source, violation.line);
            if preproc_conditional_between(source, prior.min(here), prior.max(here)) {
                return None;
            }
        }
        Some(violation)
    }

    /// Check if a variable is in freed state (considering aliases and realloc invalidation)
    /// Used for use-after-free detection
    fn is_freed(&self, lv: &LValue) -> bool {
        if self.nullified_vars.contains(lv) {
            return false;
        }
        if self.freed_vars.contains(lv) {
            return true;
        }
        // Check if invalidated by realloc (old pointer after realloc)
        if self.realloc_invalidated.contains(lv) {
            return true;
        }
        // Check if it's an alias of a freed or invalidated variable
        if let Some(canonical) = self.aliases.get(lv) {
            if self.nullified_vars.contains(canonical) {
                return false;
            }
            if self.freed_vars.contains(canonical) || self.realloc_invalidated.contains(canonical) {
                return true;
            }
        }
        // Check if any union member sharing this base is freed.
        // Require that `lv` is a field of `base` — not `base` itself, which
        // would incorrectly trigger on `free(base->field)` and then flag the
        // subsequent `free(base)` as a use-after-free.
        if lv.is_field() {
            if let Some(members) = self.union_members.get(lv.root_var()) {
                for member in members {
                    if self.freed_vars.contains(member) || self.realloc_invalidated.contains(member)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Check if a variable has actually been freed (not just realloc-invalidated)
    /// Used for double-free detection - it's OK to free a realloc-invalidated pointer
    fn is_actually_freed(&self, lv: &LValue) -> bool {
        if self.nullified_vars.contains(lv) {
            return false;
        }
        if self.freed_vars.contains(lv) {
            return true;
        }
        // Check if it's an alias of a freed variable (not realloc-invalidated)
        if let Some(canonical) = self.aliases.get(lv) {
            if self.nullified_vars.contains(canonical) {
                return false;
            }
            if self.freed_vars.contains(canonical) {
                return true;
            }
        }
        false
    }

    /// Track the old pointer passed to realloc as invalidated.
    /// Returns the old pointer lvalues that were invalidated (for realloc_source tracking).
    fn track_realloc_old_pointer(&mut self, call_node: &Node, source: &str) -> Vec<LValue> {
        let mut invalidated = Vec::new();
        if let Some(args) = call_node.child_by_field_name("arguments") {
            // First argument to realloc is the old pointer
            for arg in args.child_nodes() {
                if arg.kind() != "(" && arg.kind() != ")" && arg.kind() != "," {
                    // For an out-param idiom like `realloc(*out, n)` or
                    // `realloc(out[i], n)` — the double/triple-pointer
                    // shape used by e.g. `get_if_names(char ***out)` —
                    // the argument is the *pointee* `*out`/`out[i]`, not
                    // `out` itself. `lvalue_of` unwraps derefs/subscripts
                    // down to the base identifier (by design, for
                    // field-sensitivity elsewhere — see points_to.rs), so
                    // without this guard the base variable `out` would
                    // be recorded as invalidated even though `out` the
                    // pointer variable was never freed; only the buffer
                    // it pointed to was. That false invalidation then
                    // self-triggers on this very same argument node when
                    // the generic traversal re-visits it as a plain
                    // dereference (`*out` is a `pointer_expression`,
                    // independently checked by `check_pointer_dereference`),
                    // reporting a UAF on the realloc call's own old-pointer
                    // read. `mark_arg_freed` already declines to track a
                    // `free(*ptr)`/`free(arr[i])` argument for the same
                    // reason (task: MEM30-C false UAF on triple-pointer
                    // out-params) — mirror that here for realloc.
                    if matches!(arg.kind(), "pointer_expression" | "subscript_expression") {
                        break;
                    }
                    // For field expressions (like im->clip->list), track the full
                    // field path since only that specific field becomes invalid;
                    // `lvalue_of` already gives exactly that for a top-level
                    // field_expression, and collapses to the base identifier for
                    // every other node kind — matching the old
                    // extract_base_variable fallback in one call.
                    let old_ptr = lvalue_of(&arg, source);

                    if let Some(old_ptr) = old_ptr {
                        // Self-realloc guard: if the old pointer already holds a
                        // realloc result (`X = realloc(X, n)`), the result is
                        // stored straight back into X, so X is not dangling. The
                        // assignment handler clears X within the statement, but
                        // the post-assignment recursion re-enters this realloc
                        // call; without this guard it would re-invalidate the
                        // just-cleared self-assigned pointer (a false UAF on the
                        // subsequent `X[i]` read). A genuine `new = realloc(old, n)`
                        // is unaffected: `old` is not in realloc_updated.
                        if self.realloc_updated.contains(&old_ptr) {
                            break;
                        }
                        // The old pointer is now potentially invalid
                        self.realloc_invalidated.insert(old_ptr.clone());
                        invalidated.push(old_ptr.clone());
                        // Also invalidate any aliases pointing to the old pointer
                        let aliases_to_invalidate: Vec<LValue> = self
                            .aliases
                            .iter()
                            .filter(|(_, v)| **v == old_ptr)
                            .map(|(k, _)| k.clone())
                            .collect();
                        for alias in aliases_to_invalidate {
                            self.realloc_invalidated.insert(alias.clone());
                            invalidated.push(alias);
                        }
                    }
                    break; // Only need the first argument
                }
            }
        }
        invalidated
    }

    /// Extract variable name from a declarator node
    fn extract_declarator_name(&self, node: &Node, source: &str) -> String {
        match node.kind() {
            "identifier" => get_node_text(node, source).to_string(),
            "pointer_declarator" => {
                if let Some(declarator) = node.child_by_field_name("declarator") {
                    self.extract_declarator_name(&declarator, source)
                } else {
                    String::new()
                }
            }
            _ => {
                // Try to find an identifier child
                for child in node.child_nodes() {
                    if child.kind() == "identifier" {
                        return get_node_text(&child, source).to_string();
                    }
                }
                String::new()
            }
        }
    }
}

/// Returns true if `node` is a `#if 0 … #endif` preprocessor block.
/// Tree-sitter C represents this as a `preproc_if` with a `condition` field
/// whose text is the literal `0`. Code inside such a block is never compiled
/// and must not be analysed by any rule.
fn is_preproc_if_zero(node: &tree_sitter::Node, source: &str) -> bool {
    if node.kind() != "preproc_if" {
        return false;
    }
    if let Some(cond) = node.child_by_field_name("condition") {
        return get_node_text(&cond, source).trim() == "0";
    }
    false
}

/// Returns true if a C preprocessor *conditional* directive (`#if`, `#ifdef`,
/// `#ifndef`, `#elif`, `#else`, `#endif`) appears textually in `source` between
/// byte offsets `start` and `end`. Used to suppress a double-free inferred across
/// such a directive: without a preprocessor aurora-lint cannot know whether the two free
/// sites are co-compiled or live in mutually-exclusive configurations, so their
/// raw parse order is not a sound execution sequence. `#define` /
/// `#include` and other non-conditional directives are ignored — they do not
/// gate code in or out.
/// Byte offset at which 1-based `line` starts (the source length when the
/// line is past the end), for comparing a reported site against `freed_at`.
fn byte_offset_of_line(source: &str, line: usize) -> usize {
    if line <= 1 {
        return 0;
    }
    let mut remaining = line - 1;
    for (i, b) in source.bytes().enumerate() {
        if b == b'\n' {
            remaining -= 1;
            if remaining == 0 {
                return i + 1;
            }
        }
    }
    source.len()
}

fn preproc_conditional_between(source: &str, start: usize, end: usize) -> bool {
    if start >= end || end > source.len() {
        return false;
    }
    for line in source[start..end].lines() {
        let Some(rest) = line.trim_start().strip_prefix('#') else {
            continue;
        };
        let word: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphabetic())
            .collect();
        if matches!(
            word.as_str(),
            "if" | "ifdef" | "ifndef" | "elif" | "else" | "endif"
        ) {
            return true;
        }
    }
    false
}

/// Returns true if the declarator node (e.g., an init_declarator) contains a
/// pointer_declarator or array_declarator child, meaning the variable is a
/// pointer or array rather than a scalar integer.
fn declarator_contains_pointer_or_array(node: &tree_sitter::Node) -> bool {
    query::find_first_descendant(*node, |n| {
        matches!(n.kind(), "pointer_declarator" | "array_declarator")
    })
    .is_some()
}
