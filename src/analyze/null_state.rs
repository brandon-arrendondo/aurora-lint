//! Null-state forward dataflow analysis using the CFG.
//!
//! Computes the null/non-null state of pointer variables at every point in a
//! function. Used by EXP34-C to detect null pointer dereferences with proper
//! flow sensitivity through branches, loops, and early returns.

use super::cfg::{BasicBlock, BlockId, CfgEdge, FunctionCfg};
use super::dataflow::{find_node_at_range, StatementLookup};
use crate::analyze::context::SummaryLookup;
use crate::analyze::function_summary::FunctionSummary;
use crate::analyze::init_state;
use crate::utility::cert_c::node_children::NodeChildren;
use lang_parsing_substrate::query;
use std::collections::{HashMap, HashSet, VecDeque};
use tree_sitter::Node;

// ---------------------------------------------------------------------------
// Null lattice
// ---------------------------------------------------------------------------

/// Null state for a single pointer variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NullState {
    /// No information (bottom of lattice).
    Unknown,
    /// Definitely assigned NULL / 0 / nullptr.
    DefinitelyNull,
    /// May or may not be null (merged paths, malloc return, etc.).
    PossiblyNull,
    /// Known non-null (checked, assigned &var, assigned non-null literal, etc.).
    NotNull,
}

impl NullState {
    /// Lattice join: merge two states from converging paths.
    pub fn join(self, other: NullState) -> NullState {
        use NullState::*;
        if self == other {
            return self;
        }
        match (self, other) {
            (Unknown, x) | (x, Unknown) => x,
            _ => PossiblyNull,
        }
    }

    /// Returns true if dereference at this state is potentially unsafe.
    pub fn is_unsafe(self) -> bool {
        matches!(self, NullState::DefinitelyNull | NullState::PossiblyNull)
    }
}

/// State map: variable name -> NullState.
pub type StateMap = HashMap<String, NullState>;

/// Join two state maps (union of keys, lattice join per key).
fn join_states(a: &StateMap, b: &StateMap) -> StateMap {
    let mut result = a.clone();
    for (var, &state_b) in b {
        let entry = result.entry(var.clone()).or_insert(NullState::Unknown);
        *entry = entry.join(state_b);
    }
    result
}

// ---------------------------------------------------------------------------
// Analysis result
// ---------------------------------------------------------------------------

/// Result of null-state analysis for one function.
pub struct NullAnalysisResult {
    /// The policy the analysis ran under; a per-position query replays the
    /// block's statements under the same one.
    pub policy: NullPolicy,
    /// Entry state for each block (after joining predecessors + edge refinement).
    pub block_entry_states: HashMap<BlockId, StateMap>,
    /// Exit state for each block (after simulating block statements).
    #[allow(dead_code)]
    pub block_exit_states: HashMap<BlockId, StateMap>,
    /// Set of variables declared as pointer types.
    pub declared_pointers: HashSet<String>,
}

/// The ADR-0015 policy options the null-state analysis honors. `Default` is
/// the default policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NullPolicy {
    /// `assert_is_guard`: a plain `assert(...)` (strippable by `NDEBUG`)
    /// establishes the pointers its condition proves non-null. An abort-check
    /// macro no configuration strips is a guard under every policy.
    pub assert_is_guard: bool,
    /// `first_site_only`: a null test on a pointer already dereferenced does
    /// not re-introduce null (see `apply_edge_refinement`).
    pub first_site_only: bool,
}

impl Default for NullPolicy {
    fn default() -> Self {
        Self::from_settings(&crate::settings::AnalysisSettings::default())
    }
}

impl NullPolicy {
    /// The options `settings` resolves to.
    pub fn from_settings(settings: &crate::settings::AnalysisSettings) -> Self {
        Self {
            assert_is_guard: settings.flag("assert_is_guard"),
            first_site_only: settings.flag("first_site_only"),
        }
    }
}

// ---------------------------------------------------------------------------
// Edge refinement (condition parsing)
// ---------------------------------------------------------------------------

/// Information extracted from a condition for edge refinement.
struct ConditionInfo {
    /// Variable being checked.
    var_name: String,
    /// State on the true-branch edge, or `None` when this edge licenses no
    /// per-variable conclusion.
    true_state: Option<NullState>,
    /// State on the false-branch edge, or `None` when this edge licenses no
    /// per-variable conclusion.
    false_state: Option<NullState>,
}

impl ConditionInfo {
    /// A leaf null test, where both edges are exact.
    fn exact(var_name: String, true_state: NullState, false_state: NullState) -> Self {
        ConditionInfo {
            var_name,
            true_state: Some(true_state),
            false_state: Some(false_state),
        }
    }
}

/// Parse a condition AST node and collect ALL null-check conditions.
/// For compound `||` conditions like `ptr == NULL || q == NULL`, returns info
/// for every null-checked variable (not just the first one).
fn parse_all_null_conditions(node: &Node, source: &str) -> Vec<ConditionInfo> {
    match node.kind() {
        "parenthesized_expression" => {
            // Unwrap parens: child(0)='(', child(1)=expr, child(2)=')'
            node.child(1)
                .map(|inner| parse_all_null_conditions(&inner, source))
                .unwrap_or_default()
        }
        "binary_expression" => {
            let Some(left) = node.child_by_field_name("left") else {
                return Vec::new();
            };
            let Some(operator) = node.child_by_field_name("operator") else {
                return Vec::new();
            };
            let Some(right) = node.child_by_field_name("right") else {
                return Vec::new();
            };
            let op = get_text(&operator, source);

            match op.as_str() {
                "==" => {
                    // ptr == NULL  => true: DefinitelyNull, false: NotNull
                    // NULL == ptr  => same
                    if let Some(var) = extract_null_check_var(&left, &right, source) {
                        return vec![ConditionInfo::exact(
                            var,
                            NullState::DefinitelyNull,
                            NullState::NotNull,
                        )];
                    }
                    Vec::new()
                }
                "!=" => {
                    // ptr != NULL  => true: NotNull, false: DefinitelyNull
                    if let Some(var) = extract_null_check_var(&left, &right, source) {
                        return vec![ConditionInfo::exact(
                            var,
                            NullState::NotNull,
                            NullState::DefinitelyNull,
                        )];
                    }
                    Vec::new()
                }
                "||" => {
                    // `A || B` false => BOTH are false, so each operand's own
                    // false_state holds exactly.
                    //
                    // `A || B` TRUE says only that at least one held: from
                    // `!p || !q` being true, `p` may be null or not. The old
                    // comment here already said "conservative (don't refine)",
                    // but nothing expressed that -- the infos were returned
                    // verbatim and the caller applied `true_state` on the true
                    // edge regardless, marking BOTH `p` and `q` DefinitelyNull.
                    // `None` is how the edge says it licenses no conclusion
                    // .
                    let mut all = parse_all_null_conditions(&left, source);
                    all.extend(parse_all_null_conditions(&right, source));
                    for info in &mut all {
                        info.true_state = None;
                    }
                    all
                }
                "&&" => {
                    // `A && B` true => BOTH are true, so each operand's own
                    // true_state holds exactly.
                    //
                    // `A && B` FALSE is `!A || !B` and says nothing about
                    // either conjunct on its own. Applying `false_state` there
                    // read `!(sta && f(...))` as `!sta` and marked `sta`
                    // DefinitelyNull, which joined back to PossiblyNull and
                    // reported a null dereference 65 lines later in hostap's
                    // ieee802_1x_encapsulate_radius.
                    let mut all = parse_all_null_conditions(&left, source);
                    all.extend(parse_all_null_conditions(&right, source));
                    for info in &mut all {
                        info.false_state = None;
                    }
                    all
                }
                _ => Vec::new(),
            }
        }
        "unary_expression" => {
            // !ptr => true: DefinitelyNull, false: NotNull
            let Some(operator) = node.child(0) else {
                return Vec::new();
            };
            if get_text(&operator, source) == "!" {
                let Some(arg) = node.child_by_field_name("argument") else {
                    return Vec::new();
                };
                if let Some(var) = tested_pointer(&arg, source) {
                    return vec![ConditionInfo::exact(
                        var,
                        NullState::DefinitelyNull,
                        NullState::NotNull,
                    )];
                }
            }
            Vec::new()
        }
        "identifier" | "assignment_expression" => {
            // if (ptr) / if ((ptr = f())) => true: NotNull, false: DefinitelyNull
            tested_pointer(node, source)
                .map(|var| {
                    vec![ConditionInfo::exact(
                        var,
                        NullState::NotNull,
                        NullState::DefinitelyNull,
                    )]
                })
                .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

/// The pointer whose value `node` yields when it is tested: a bare
/// identifier, or a plain assignment to one, `(p = malloc(n))`, whose value
/// IS the new `p`. So `if ((p = malloc(n)) == NULL) return;` and
/// `if (!(p = get()))` test `p` exactly as the two-statement spelling does.
/// Without this every such guard refined nothing and the dereference after it
/// read as unchecked -- setproctitle.c's `if (!(base = argv[0])) return;`
/// and every `(p = malloc(...)) == NULL` idiom. A compound assignment
/// (`p += n`) is not this idiom and is left unrefined.
fn tested_pointer(node: &Node, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" => Some(get_text(node, source)),
        "parenthesized_expression" => node
            .named_child(0)
            .filter(|_| node.named_child_count() == 1)
            .and_then(|inner| tested_pointer(&inner, source)),
        "assignment_expression" => {
            let op = node.child_by_field_name("operator")?;
            if get_text(&op, source) != "=" {
                return None;
            }
            let left = node.child_by_field_name("left")?;
            (left.kind() == "identifier").then(|| get_text(&left, source))
        }
        _ => None,
    }
}

/// True when `condition` explicitly tests `var` for NULL-ness, in either
/// polarity: bare truthiness (`p`, `!p`) or a comparison against NULL/0
/// (`p == NULL`, `NULL != p`, `p != 0`, ...), anywhere in the operand tree.
///
/// This answers "did the code check this pointer?", NOT "is it non-null
/// here?" — deliberately, because those are different questions owned by
/// different rules. API00-C asks whether a function validates its parameters;
/// whether a particular dereference is guarded is EXP34-C's job. So the
/// check-and-substitute idiom counts:
///
/// ```c
/// if (overflow == NULL) { overflow = &dummy; }   /* validated */
/// ```
///
/// even though `overflow` is null on the branch the condition selects.
/// `parse_all_null_conditions` is what to reach for when the per-branch
/// state is what matters.
///
/// Structural, so it is insensitive to how the source is spaced: `if(p && x)`,
/// `if( p && x )` and `if (p&&x)` all answer the same. That is the point of it
/// existing — an earlier fix traced two sqlite API00-C false positives to a text
/// matcher looking for `"(p &&"`, which requires the variable to sit
/// immediately after the opening paren and so never fires on sqlite's
/// `if( p && ... )` brace style. Text matching also produced the mirror-image
/// error: `"(sc)"` matched inside the call `sc_sporadic(sc)` and `"base != 0"`
/// inside `*base != 0`, crediting guards that tested a predicate's result or a
/// pointee rather than the pointer.
///
/// Matching is on operands, not on text, so a guard on a *neighbouring*
/// pointer is never credited to this one: `!hapd->driver || !hapd->drv_priv`
/// tests neither `hapd` nor a parameter named `addr`, and both correctly stay
/// unvalidated.
pub fn condition_tests_null(condition: &Node, var: &str, source: &str) -> bool {
    match condition.kind() {
        // child(0)='(', child(1)=expr, child(2)=')'
        "parenthesized_expression" => condition
            .child(1)
            .is_some_and(|inner| condition_tests_null(&inner, var, source)),
        // if (p)
        "identifier" => get_text(condition, source) == var,
        // if (!p) — but not if (!f(p)), whose argument is a call
        "unary_expression" => {
            condition
                .child(0)
                .is_some_and(|op| get_text(&op, source) == "!")
                && condition
                    .child_by_field_name("argument")
                    .is_some_and(|arg| condition_tests_null(&arg, var, source))
        }
        "binary_expression" => {
            let Some(left) = condition.child_by_field_name("left") else {
                return false;
            };
            let Some(operator) = condition.child_by_field_name("operator") else {
                return false;
            };
            let Some(right) = condition.child_by_field_name("right") else {
                return false;
            };
            match get_text(&operator, source).as_str() {
                // A test buried in a conjunction or disjunction is still a
                // test: `if (p && p->n > 0)`, `if (!a || !b)`.
                "&&" | "||" => {
                    condition_tests_null(&left, var, source)
                        || condition_tests_null(&right, var, source)
                }
                // extract_null_check_var requires one side to be literally
                // NULL/0 and the other a bare identifier, so `p != q` and
                // `p->k != VUPVAL` are correctly not null tests.
                "==" | "!=" => {
                    extract_null_check_var(&left, &right, source).is_some_and(|v| v == var)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// Given left and right operands of == or !=, extract the variable name
/// if one side is NULL and the other is an identifier.
fn extract_null_check_var(left: &Node, right: &Node, source: &str) -> Option<String> {
    if is_null_value(&get_text(right, source)) {
        tested_pointer(left, source)
    } else if is_null_value(&get_text(left, source)) {
        tested_pointer(right, source)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Transfer function (per-block simulation)
// ---------------------------------------------------------------------------

/// Simulate a single block's statements on the given entry state,
/// returning the exit state.
fn apply_transfer(
    block: &BasicBlock,
    entry: &StateMap,
    statements: &StatementLookup,
    source: &str,
    declared_pointers: &mut HashSet<String>,
    summaries: &(impl SummaryLookup + ?Sized),
    policy: NullPolicy,
) -> StateMap {
    let mut state = entry.clone();
    for &(start, end) in &block.statements {
        if let Some(stmt_node) = statements.find(start, end) {
            process_statement_for_null_state(
                &stmt_node,
                source,
                &mut state,
                declared_pointers,
                summaries,
                policy,
            );
        }
    }
    state
}

/// Process a single statement/expression, updating null state.
fn process_statement_for_null_state(
    node: &Node,
    source: &str,
    state: &mut StateMap,
    declared_pointers: &mut HashSet<String>,
    summaries: &(impl SummaryLookup + ?Sized),
    policy: NullPolicy,
) {
    // Cross-file output params (a follow-on to the EXP33-C fix):
    // any call anywhere in this statement -- bare statement, assignment RHS,
    // or nested inside an if/while condition -- that FunctionSummary::modifies_params
    // says writes through a pointer param marks that param's address-of/bare-array
    // argument NotNull. Applied unconditionally up front (additive, not a dispatch
    // branch) so it doesn't depend on the statement's top-level shape the way
    // process_expression_null's assignment-only dispatch does.
    for call in query::find_descendants_of_kind(*node, "call_expression") {
        apply_cross_file_output_params_null(&call, source, state, summaries);
        apply_cross_file_nulls_params_null(&call, source, state, summaries);
    }

    match node.kind() {
        "declaration" => {
            process_declaration_null(node, source, state, declared_pointers, summaries);
        }
        "expression_statement" => {
            // Handle assert(var) before other expression processing
            process_assert_for_null_state(node, source, state, summaries, policy);
            if let Some(expr) = node.child(0) {
                process_expression_null(&expr, source, state, declared_pointers, summaries);
            }
        }
        "assignment_expression" => {
            process_expression_null(node, source, state, declared_pointers, summaries);
        }
        // Switch statements are opaque in the CFG — walk the body to find
        // declarations and assignments inside case/default blocks.
        "switch_statement" => {
            if let Some(body) = node.child_by_field_name("body") {
                walk_switch_body_for_null_state(
                    &body,
                    source,
                    state,
                    declared_pointers,
                    summaries,
                    policy,
                );
            }
        }
        // Condition expressions (parenthesized_expression at top level of if/while)
        // are added as statements in the condition block. We don't mutate null state
        // from conditions — that's handled by edge refinement.
        _ => {
            // Recognize assert(var) / assert(var != NULL) as making var NotNull
            process_assert_for_null_state(node, source, state, summaries, policy);
            // Recurse into compound expressions to find nested assignments
            for child in node.child_nodes() {
                if child.kind() == "assignment_expression" {
                    process_expression_null(&child, source, state, declared_pointers, summaries);
                }
            }
        }
    }
}

/// Recursively walk the body of a switch_statement (compound_statement containing
/// case_statement / default nodes) and process all declarations and assignments
/// for null-state tracking.  The switch is opaque in the CFG, so we process
/// all reachable statements sequentially as an approximation.
fn walk_switch_body_for_null_state(
    node: &Node,
    source: &str,
    state: &mut StateMap,
    declared_pointers: &mut HashSet<String>,
    summaries: &(impl SummaryLookup + ?Sized),
    policy: NullPolicy,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "case_statement" | "compound_statement" => {
                // Recurse into case/default bodies and compound blocks
                walk_switch_body_for_null_state(
                    &child,
                    source,
                    state,
                    declared_pointers,
                    summaries,
                    policy,
                );
            }
            "declaration" | "expression_statement" | "assignment_expression" => {
                process_statement_for_null_state(
                    &child,
                    source,
                    state,
                    declared_pointers,
                    summaries,
                    policy,
                );
            }
            _ => {}
        }
    }
}

fn process_declaration_null(
    node: &Node,
    source: &str,
    state: &mut StateMap,
    declared_pointers: &mut HashSet<String>,
    summaries: &(impl SummaryLookup + ?Sized),
) {
    for child in node.child_nodes() {
        match child.kind() {
            "init_declarator" => {
                process_init_declarator_null(&child, source, state, declared_pointers, summaries)
            }
            "pointer_declarator" | "identifier" => {
                // Bare uninitialized pointer: "int *ptr;"
                let var_name = get_identifier_from_declarator(&child, source);
                if !var_name.is_empty()
                    && is_pointer_or_array_declarator(&child)
                    && !contains_array(&child)
                {
                    declared_pointers.insert(var_name.clone());
                    state.insert(var_name, NullState::PossiblyNull);
                }
            }
            _ => {}
        }
    }
}

/// `init_declarator` case of [`process_declaration_null`]: resolve the
/// pointer's initial null state, or mark it `PossiblyNull` when declared
/// without an initializer.
fn process_init_declarator_null(
    child: &Node,
    source: &str,
    state: &mut StateMap,
    declared_pointers: &mut HashSet<String>,
    summaries: &(impl SummaryLookup + ?Sized),
) {
    let Some(declarator) = child.child_by_field_name("declarator") else {
        return;
    };
    let var_name = get_identifier_from_declarator(&declarator, source);
    if var_name.is_empty() {
        return;
    }
    let is_ptr = is_pointer_or_array_declarator(&declarator) && !contains_array(&declarator);
    if is_ptr {
        declared_pointers.insert(var_name.clone());
    }
    if !is_ptr {
        return;
    }

    match child.child_by_field_name("value") {
        Some(value) => resolve_pointer_init_state(var_name, &value, source, state, summaries),
        None => {
            // Uninitialized pointer
            state.insert(var_name, NullState::PossiblyNull);
        }
    }
}

/// Classify the null state of a pointer's initializer expression, applying
/// same-variable/field/subscript/dereference/cast propagation rules before
/// falling back to the literal classification.
fn resolve_pointer_init_state(
    var_name: String,
    value: &Node,
    source: &str,
    state: &mut StateMap,
    summaries: &(impl SummaryLookup + ?Sized),
) {
    if let Some(through) = returned_argument_state(value, source, state, summaries) {
        state.insert(var_name, through);
        return;
    }
    let rval = classify_rvalue_null(value, source, summaries);
    if rval == NullState::NotNull {
        if let Some(propagated) = try_propagate_notnull_source_state(value, source, state) {
            state.insert(var_name, propagated);
            return;
        }
    }
    // Propagate pointee state through cast: dataPtr = (T*)voidPtr
    // Variant 64: void pointer cast preserves pointee null state
    if value.kind() == "cast_expression" {
        propagate_cast_pointee_state(&var_name, value, source, state);
    }
    state.insert(var_name, rval);
}

/// The state of a call's result that is null exactly when one of its
/// arguments is (`FunctionSummary::returns_param`): `skip(buf)` or
/// `same("abc")` is not null, `same(p)` is what `p` is. `None` for
/// anything else, or for an argument whose state is not known to be
/// non-null, which leaves the result to the summary's `can_return_null`.
fn returned_argument_state(
    value: &Node,
    source: &str,
    state: &StateMap,
    summaries: &(impl SummaryLookup + ?Sized),
) -> Option<NullState> {
    let call = crate::analyze::init_state::strip_arg_casts(value);
    if call.kind() != "call_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    // A local function pointer spelled like a function is not that function.
    if function.kind() != "identifier"
        || crate::analyze::side_effects::designates_object(&function, source)
    {
        return None;
    }
    let index = summaries.get(&get_text(&function, source))?.returns_param?;
    let arg = call.child_by_field_name("arguments")?.named_child(index)?;
    argument_not_null(&arg, source, state).then_some(NullState::NotNull)
}

/// Whether an argument is provably not null: a string literal, an address,
/// an array object, a tracked name whose state is `NotNull`, or arithmetic
/// on one of those (`p + 1`). Anything else, a field or a call, is no proof.
fn argument_not_null(arg: &Node, source: &str, state: &StateMap) -> bool {
    let arg = crate::analyze::init_state::strip_arg_casts(arg);
    match arg.kind() {
        "string_literal" | "concatenated_string" => true,
        "pointer_expression" => arg.child_by_field_name("operator").map(|o| o.kind()) == Some("&"),
        "identifier" => match state.get(&get_text(&arg, source)) {
            Some(&tracked) => tracked == NullState::NotNull,
            None => crate::analyze::function_summary::names_array_object(&arg, source),
        },
        "binary_expression" => {
            let side = |f: &str| {
                arg.child_by_field_name(f)
                    .is_some_and(|o| argument_not_null(&o, source, state))
            };
            match arg.child_by_field_name("operator").map(|o| o.kind()) {
                Some("+") => side("left") || side("right"),
                Some("-") => side("left"),
                _ => false,
            }
        }
        _ => false,
    }
}

/// When a pointer initializer provably resolves to `NotNull` on its own
/// terms (e.g. `malloc(...)`), check whether it's actually a propagation
/// from another tracked value — a same-named variable (`current = head`), a
/// struct field (`ptr = other->next`), an array element (`data = arr[idx]`,
/// variant 66), or a dereference (`data = *dataPtr`, variant 63/64) — whose
/// *tracked* state should be inherited instead of the literal `NotNull`.
fn try_propagate_notnull_source_state(
    value: &Node,
    source: &str,
    state: &StateMap,
) -> Option<NullState> {
    // Propagate from another variable: Node *current = head;
    if value.kind() == "identifier" {
        let src_name = get_text(value, source);
        if let Some(&src_state) = state.get(&src_name) {
            return Some(src_state);
        }
    }
    // Propagate from field access: ptr = other->next
    if value.kind() == "field_expression" {
        if let Some(arg) = value.child_by_field_name("argument") {
            let base = get_text(&arg, source);
            // Check dotted key first (struct field null propagation)
            if let Some(field_node) = value.child_by_field_name("field") {
                let field_name = get_text(&field_node, source);
                let dotted = format!("{}.{}", base, field_name);
                if let Some(&field_state) = state.get(&dotted) {
                    return Some(field_state);
                }
            }
            if let Some(&base_state) = state.get(&base) {
                if base_state.is_unsafe() {
                    return Some(NullState::PossiblyNull);
                }
            }
        }
    }
    // Propagate from array subscript: data = arr[idx]
    // Variant 66: array element null propagation (uses "arr.idx" dotted key)
    if value.kind() == "subscript_expression" {
        if let (Some(arg), Some(idx)) = (
            value.child_by_field_name("argument"),
            value.child_by_field_name("index"),
        ) {
            let base = get_text(&arg, source);
            let index = get_text(&idx, source);
            let dotted = format!("{}.{}", base, index);
            if let Some(&elem_state) = state.get(&dotted) {
                return Some(elem_state);
            }
        }
    }
    // Propagate from pointer dereference: data = *dataPtr
    // or data = (*dataPtr) (parenthesized form in variant 64)
    // Variant 63/64: pointer-to-pointer null propagation
    extract_deref_pointee_state(value, source, state)
}

/// `dataPtr = (T*)voidPtr` case: void-pointer casts preserve the pointee's
/// null state, tracked under the `*var_name` dereference key (variant 64).
fn propagate_cast_pointee_state(var_name: &str, value: &Node, source: &str, state: &mut StateMap) {
    let Some(inner) = value.child_by_field_name("value") else {
        return;
    };
    let inner = unwrap_parens(&inner);
    if inner.kind() != "identifier" {
        return;
    }
    let inner_name = get_text(&inner, source);
    let src_key = format!("*{}", inner_name);
    if let Some(&s) = state.get(&src_key) {
        let dst_key = format!("*{}", var_name);
        state.insert(dst_key, s);
    }
}

/// Mark `&var`/bare-array output args of `call` as NotNull, using cross-file
/// `FunctionSummary::unconditional_modifies_params` (a follow-on to
/// the EXP33-C fix -- see `Exp33C::build_cross_file_output_params` /
/// `init_state.rs`'s `try_process_cross_file_output_params` for the
/// reference implementation and its "must be additive, not a short-circuit"
/// lesson, which does not apply here since this helper only ever *adds* a
/// NotNull marking and never replaces or skips any other transfer logic).
///
/// MUST-write set, not the MAY set `modifies_params` (found by a rule
/// architecture sweep): `NotNull` is an assertion,
/// not a suppression, so it needs the same MUST-strength guarantee EXP33-C's
/// own `build_cross_file_output_params` requires for the same field, and for
/// the same reason -- CERT's own canonical EXP33-C example, `set_flag(n,
/// &sign)`, writes `*sign` only when `n != 0`, and `modifies_params` alone
/// cannot tell a caller on the no-write path from one on the write path.
/// Using it here marked `sign` `NotNull` unconditionally, a false negative
/// (a real null-deref silently marked safe) rather than the false-positive
/// direction EXP33-C's own MAY-set bug had, and unlike that bug this one
/// sits in generic dataflow infrastructure every null-state-reading rule
/// shares, not one rule's own check.
///
/// Subtracted from `conditional_modifies_params` rather than assumed
/// disjoint, matching `build_cross_file_output_params`'s own comment on why:
/// prescan unions both sets across every definition linked under one name,
/// so a project shipping two `#ifdef`ed variants -- one writing on every
/// path, one able to return without writing -- can put the same index in
/// both, and only the intersection-free result is a real guarantee.
fn apply_cross_file_output_params_null(
    call: &Node,
    source: &str,
    state: &mut StateMap,
    summaries: &(impl SummaryLookup + ?Sized),
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    if func.kind() != "identifier" {
        return;
    }
    let func_name = get_text(&func, source);
    let Some(summary) = summaries.get(&func_name) else {
        return;
    };
    if summary.unconditional_modifies_params.is_empty() {
        return;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };
    let mut arg_idx: usize = 0;
    for arg in args.child_nodes() {
        if matches!(arg.kind(), "," | "(" | ")") {
            continue;
        }
        if summary.unconditional_modifies_params.contains(&arg_idx)
            && !summary.conditional_modifies_params.contains(&arg_idx)
        {
            let var_name = extract_output_arg_var(&arg, source);
            if !var_name.is_empty() && state.contains_key(&var_name) {
                // The write says the callee stored something, not what: a
                // callee whose own body leaves NULL there on some path
                // (`*ppStmt = 0; ... return rc;`, or `*pp = malloc(n);`)
                // leaves the caller's pointer possibly NULL. Only for `&p`:
                // a store through a plain pointer argument lands in its
                // pointee and says nothing about the pointer itself.
                let takes_address = arg.kind() == "pointer_expression";
                let after =
                    if takes_address && summary.may_leave_null_through_params.contains(&arg_idx) {
                        NullState::PossiblyNull
                    } else {
                        NullState::NotNull
                    };
                state.insert(var_name, after);
            }
        }
        arg_idx += 1;
    }
}

/// Mirror of `apply_cross_file_output_params_null` for the opposite fact:
/// a call whose summary says it unconditionally nulls an argument
/// (`FunctionSummary::nulls_params` — real functions never set this; it is
/// synthesized per-file for "safe free" macros like `mosquitto_FREE`/
/// `Curl_safefree`/`SAFE_FREE` via `macro_expand::macro_nulls_param_indices`,
/// see EXP34-C's `set_project_context`/`check`) marks that argument
/// `DefinitelyNull` going forward. Without this, a bare
/// `mosquitto_FREE(auth_method);` statement is just an opaque call_expression
/// to the dataflow — no `= NULL` assignment is visible in the unexpanded AST
/// — so a null-pointer-dereference/misuse of `auth_method` right after the
/// free (e.g. passed to a `%s` logging call) was never detected.
fn apply_cross_file_nulls_params_null(
    call: &Node,
    source: &str,
    state: &mut StateMap,
    summaries: &(impl SummaryLookup + ?Sized),
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    if func.kind() != "identifier" {
        return;
    }
    let func_name = get_text(&func, source);
    let Some(summary) = summaries.get(&func_name) else {
        return;
    };
    if summary.nulls_params.is_empty() {
        return;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };
    let mut arg_idx: usize = 0;
    for arg in args.child_nodes() {
        if matches!(arg.kind(), "," | "(" | ")") {
            continue;
        }
        if summary.nulls_params.contains(&arg_idx) {
            let var_name = extract_output_arg_var(&arg, source);
            if !var_name.is_empty() && state.contains_key(&var_name) {
                state.insert(var_name, NullState::DefinitelyNull);
            }
        }
        arg_idx += 1;
    }
}

/// Extract the target variable name from an output-position call argument:
/// `&var` (address-of) or a bare identifier (array-decay / already-a-pointer).
///
/// `&var.field` and `&var[i]` also name storage inside `var`, which
/// `init_state::addressed_object_root` is what recognises -- and `&var->field`
/// deliberately does not, because that address lies inside the pointee and so
/// carries no claim about `var`.
fn extract_output_arg_var(arg: &Node, source: &str) -> String {
    if arg.kind() == "pointer_expression" {
        let text = get_text(arg, source);
        if text.starts_with('&') {
            if let Some(inner) = arg.child_by_field_name("argument") {
                if let Some(root) = init_state::addressed_object_root(&inner) {
                    return get_text(&root, source);
                }
            }
        }
    } else if arg.kind() == "identifier" {
        return get_text(arg, source);
    }
    String::new()
}

fn process_expression_null(
    node: &Node,
    source: &str,
    state: &mut StateMap,
    declared_pointers: &HashSet<String>,
    summaries: &(impl SummaryLookup + ?Sized),
) {
    if node.kind() != "assignment_expression" {
        return;
    }
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };

    let left_name = get_text(&left, source);
    let left_is_ptr = left.kind() != "identifier" || declared_pointers.contains(&left_name);
    if !left_is_ptr {
        return;
    }

    resolve_assignment_null_state(left_name, &right, source, state, summaries);
}

/// Classify the null state of an assignment's RHS, applying the same
/// variable/field/subscript/dereference/cast propagation rules as
/// [`resolve_pointer_init_state`] before falling back to the literal
/// classification.
fn resolve_assignment_null_state(
    left_name: String,
    right: &Node,
    source: &str,
    state: &mut StateMap,
    summaries: &(impl SummaryLookup + ?Sized),
) {
    if let Some(through) = returned_argument_state(right, source, state, summaries) {
        state.insert(left_name, through);
        return;
    }
    let new_state = classify_rvalue_null(right, source, summaries);
    if new_state == NullState::NotNull {
        if let Some(propagated) = try_propagate_notnull_source_state(right, source, state) {
            state.insert(left_name, propagated);
            return;
        }
    }
    // Propagate pointee state through cast: dataPtr = (T*)voidPtr (variant 64)
    if right.kind() == "cast_expression" {
        propagate_cast_pointee_state(&left_name, right, source, state);
    }
    // Non-nullable function call clears null taint
    if right.kind() == "call_expression" && new_state == NullState::NotNull {
        state.insert(left_name, NullState::NotNull);
        return;
    }
    state.insert(left_name, new_state);
}

/// Recognize an `assert(...)` precondition and mark every pointer the asserted
/// condition proves non-null. Because `assert` evaluates its condition (and the
/// program continues only if it holds), this covers `assert(p)` (truthiness),
/// `assert(p != NULL)`, `assert(p && p->x)` (both `&&` operands hold), and
/// `assert(p->n <= p->m)` (operands are dereferenced, so the base is non-null).
///
/// Conservative: `||`, `!`, and `== NULL` do not establish non-null and are not
/// propagated (SQLite uses these idioms pervasively, so this is the dominant
/// EXP34-C false-positive source on real-world C).
///
/// The same holds for a call whose summary says it returns only when one
/// argument is true (`FunctionSummary::returns_only_if_param_true`, set for
/// an assert-style macro no configuration compiles out): that argument is
/// read as the asserted condition.
fn process_assert_for_null_state(
    node: &Node,
    source: &str,
    state: &mut StateMap,
    summaries: &(impl SummaryLookup + ?Sized),
    policy: NullPolicy,
) {
    // Look for expression_statement -> call_expression -> assert
    let call_node = if node.kind() == "expression_statement" {
        node.child(0)
    } else if node.kind() == "call_expression" {
        Some(*node)
    } else {
        None
    };

    let Some(call) = call_node else { return };
    if call.kind() != "call_expression" {
        return;
    }
    let Some(function) = call.child_by_field_name("function") else {
        return;
    };
    let name = get_text(&function, source);
    // A plain `assert` is compiled out under NDEBUG, so it guards only when
    // the policy credits it (`assert_is_guard`); an abort-check macro no
    // configuration strips is a guard under every policy.
    let (cond_index, strict) = if name == "assert" {
        if !policy.assert_is_guard {
            return;
        }
        (0, false)
    } else if let Some(i) = summaries
        .get(&name)
        .and_then(|s| s.returns_only_if_param_true)
    {
        (i, true)
    } else {
        return;
    };
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };

    let mut arg_idx = 0usize;
    for arg in args.child_nodes() {
        if arg.kind() == "(" || arg.kind() == ")" || arg.kind() == "," {
            continue;
        }
        if arg_idx == cond_index {
            if strict {
                collect_checked_nonnull(&arg, source, state);
            } else {
                collect_assert_nonnull(&arg, source, true, state);
            }
            return;
        }
        arg_idx += 1;
    }
}

/// Collect pointers proven non-null by an asserted condition.
///
/// `bool_pos` is true when `node` sits in a boolean/truthiness position
/// (the whole condition, or an operand of `&&`); a bare identifier there is a
/// non-null test. In value position (operands of a comparison such as `<=`) a
/// bare identifier proves nothing, but a dereference of it still does.
fn collect_assert_nonnull(node: &Node, source: &str, bool_pos: bool, state: &mut StateMap) {
    match node.kind() {
        "parenthesized_expression" => {
            if let Some(inner) = node.child(1) {
                collect_assert_nonnull(&inner, source, bool_pos, state);
            }
        }
        "identifier" if bool_pos => {
            state.insert(get_text(node, source), NullState::NotNull);
        }
        // Any dereference proves its base pointer is non-null.
        "field_expression" => {
            if let Some(arg) = node.child_by_field_name("argument") {
                mark_deref_base_nonnull(&arg, source, state);
            }
        }
        "subscript_expression" => {
            if let Some(arg) = node.child(0) {
                mark_deref_base_nonnull(&arg, source, state);
            }
        }
        "pointer_expression" => {
            let is_deref = node
                .child_by_field_name("operator")
                .map(|o| get_text(&o, source) == "*")
                .unwrap_or(false);
            if is_deref {
                if let Some(arg) = node.child_by_field_name("argument") {
                    mark_deref_base_nonnull(&arg, source, state);
                }
            }
        }
        "binary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .map(|o| get_text(&o, source))
                .unwrap_or_default();
            let left = node.child_by_field_name("left");
            let right = node.child_by_field_name("right");
            match op.as_str() {
                "&&" => {
                    if let Some(l) = left {
                        collect_assert_nonnull(&l, source, true, state);
                    }
                    if let Some(r) = right {
                        collect_assert_nonnull(&r, source, true, state);
                    }
                }
                "!=" => {
                    if let (Some(l), Some(r)) = (left, right) {
                        let lt = get_text(&l, source);
                        let rt = get_text(&r, source);
                        if is_null_value(rt.trim()) && l.kind() == "identifier" {
                            state.insert(lt, NullState::NotNull);
                        } else if is_null_value(lt.trim()) && r.kind() == "identifier" {
                            state.insert(rt, NullState::NotNull);
                        } else {
                            collect_assert_nonnull(&l, source, false, state);
                            collect_assert_nonnull(&r, source, false, state);
                        }
                    }
                }
                // `||` only guarantees the left operand evaluates; `!` negates.
                "||" => {
                    if let Some(l) = left {
                        collect_assert_nonnull(&l, source, false, state);
                    }
                }
                // Comparisons/arithmetic (`<=`, `==`, `+`, ...): both operands are
                // evaluated in value position, so derefs within them prove non-null.
                _ => {
                    if let Some(l) = left {
                        collect_assert_nonnull(&l, source, false, state);
                    }
                    if let Some(r) = right {
                        collect_assert_nonnull(&r, source, false, state);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Collect the pointers a *checked* condition proves non-null when it holds:
/// `p`, `p != NULL` / `NULL != p`, and each operand of `&&`. Nothing else.
///
/// Stricter than [`collect_assert_nonnull`] on purpose. A dereference inside
/// the condition (`M(p->n > 0)`) runs before the check, so it proves nothing
/// (ADR-0011: a prior dereference is not a check), and an operand of `||`
/// need not hold at all (`M(p != NULL || err)`).
fn collect_checked_nonnull(node: &Node, source: &str, state: &mut StateMap) {
    match node.kind() {
        "parenthesized_expression" => {
            if let Some(inner) = node.child(1) {
                collect_checked_nonnull(&inner, source, state);
            }
        }
        "identifier" | "field_expression" => {
            if let Some(key) = checked_value_key(node, source) {
                state.insert(key, NullState::NotNull);
            }
        }
        "binary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .map(|o| get_text(&o, source))
                .unwrap_or_default();
            let (Some(l), Some(r)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return;
            };
            match op.as_str() {
                "&&" => {
                    collect_checked_nonnull(&l, source, state);
                    collect_checked_nonnull(&r, source, state);
                }
                "!=" => {
                    let (l, r) = (unwrap_parens(&l), unwrap_parens(&r));
                    let key = if is_null_value(get_text(&r, source).trim()) {
                        checked_value_key(&l, source)
                    } else if is_null_value(get_text(&l, source).trim()) {
                        checked_value_key(&r, source)
                    } else {
                        None
                    };
                    if let Some(key) = key {
                        state.insert(key, NullState::NotNull);
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
}

/// The state key a checked value is tracked under: the variable itself, or
/// the dotted `base.field` key for `base->field` / `base.field` on a plain
/// variable (the key `try_propagate_notnull_source_state` reads, so
/// `M(s->next); p = s->next;` carries the proof over to `p`).
fn checked_value_key(node: &Node, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" => Some(get_text(node, source)),
        "field_expression" => {
            let base = node.child_by_field_name("argument")?;
            let field = node.child_by_field_name("field")?;
            (base.kind() == "identifier")
                .then(|| format!("{}.{}", get_text(&base, source), get_text(&field, source)))
        }
        _ => None,
    }
}

/// Mark the base identifier of a dereferenced expression as NotNull.
fn mark_deref_base_nonnull(node: &Node, source: &str, state: &mut StateMap) {
    if node.kind() == "identifier" {
        state.insert(get_text(node, source), NullState::NotNull);
    } else {
        // Nested deref (e.g. p->a->b): recurse so the outermost base is marked too.
        collect_assert_nonnull(node, source, false, state);
    }
}

/// Unwrap parenthesized_expression nodes to get the inner expression.
fn unwrap_parens<'a>(node: &'a Node<'a>) -> Node<'a> {
    let mut n = *node;
    while n.kind() == "parenthesized_expression" {
        if let Some(inner) = n.child(1) {
            n = inner;
        } else {
            break;
        }
    }
    n
}

/// Extract pointee null state from a dereference expression (*ptr or (*ptr)).
/// Returns Some(state) if the dereference target has a "*name" key in state.
fn extract_deref_pointee_state(node: &Node, source: &str, state: &StateMap) -> Option<NullState> {
    let inner = unwrap_parens(node);
    if inner.kind() == "pointer_expression" {
        if let Some(op) = inner.child_by_field_name("operator") {
            if get_text(&op, source) == "*" {
                if let Some(arg) = inner.child_by_field_name("argument") {
                    let arg_name = get_text(&arg, source);
                    let deref_key = format!("*{}", arg_name);
                    if let Some(&deref_state) = state.get(&deref_key) {
                        return Some(deref_state);
                    }
                }
            }
        }
    }
    None
}

/// Classify the null state resulting from an rvalue expression.
fn classify_rvalue_null(
    node: &Node,
    source: &str,
    summaries: &(impl SummaryLookup + ?Sized),
) -> NullState {
    let text = get_text(node, source);
    let trimmed = text.trim();

    // NULL/0/nullptr
    if is_null_value(trimmed) {
        return NullState::DefinitelyNull;
    }

    // Cast to NULL: (type*)NULL
    if node.kind() == "cast_expression" {
        if let Some(value) = node.child_by_field_name("value") {
            let vt = get_text(&value, source);
            if is_null_value(vt.trim()) {
                return NullState::DefinitelyNull;
            }
        }
    }

    // Nullable function call
    if node.kind() == "call_expression" {
        if let Some(function) = node.child_by_field_name("function") {
            let func_name = get_text(&function, source);
            if is_nullable_function(&func_name, summaries) {
                return NullState::PossiblyNull;
            }
        }
    }

    // Cast wrapping a nullable call
    if node.kind() == "cast_expression" {
        if let Some(value) = node.child_by_field_name("value") {
            if value.kind() == "call_expression" {
                if let Some(function) = value.child_by_field_name("function") {
                    let func_name = get_text(&function, source);
                    if is_nullable_function(&func_name, summaries) {
                        return NullState::PossiblyNull;
                    }
                }
            }
        }
    }

    // Address-of is always non-null
    if node.kind() == "pointer_expression" {
        if let Some(op) = node.child_by_field_name("operator") {
            if get_text(&op, source) == "&" {
                return NullState::NotNull;
            }
        }
    }

    // String literal is always non-null
    if node.kind() == "string_literal" {
        return NullState::NotNull;
    }

    NullState::NotNull
}

// ---------------------------------------------------------------------------
// File-scope global null-state pre-pass
// ---------------------------------------------------------------------------

/// Collect null states for file-scope (static or global) pointer variables.
///
/// Scans all file-scope pointer variable declarations, then walks all function
/// bodies to find assignments to those variables. Returns a map from variable
/// name to its joined null state across all assignment sites.
///
/// Used by EXP34-C to detect patterns like Juliet variant 45:
/// ```c
/// static char *globalData;
/// void bad() { globalData = NULL; badSink(); }
/// void badSink() { char *data = globalData; data[0]; }
/// ```
pub fn collect_file_scope_null_states(
    root: &Node,
    source: &str,
    summaries: &(impl SummaryLookup + ?Sized),
) -> StateMap {
    let mut global_vars: HashSet<String> = HashSet::new();
    let mut result: StateMap = StateMap::new();

    // Pass 1: Identify file-scope pointer variable declarations.
    // Walk top-level nodes (and preproc blocks) for declarations.
    collect_file_scope_pointer_decls(root, source, &mut global_vars, &mut result, summaries);

    if global_vars.is_empty() {
        return result;
    }

    // Pass 2: Walk all function bodies for assignments to these globals.
    collect_global_assignments(root, source, &global_vars, &mut result, summaries);

    result
}

/// Identify file-scope pointer declarations and their initializer states.
fn collect_file_scope_pointer_decls(
    node: &Node,
    source: &str,
    global_vars: &mut HashSet<String>,
    result: &mut StateMap,
    summaries: &(impl SummaryLookup + ?Sized),
) {
    for child in node.child_nodes() {
        match child.kind() {
            "declaration" => {
                // Check if any declarator is a pointer type
                for declarator in child.child_nodes() {
                    if declarator.kind() == "init_declarator" {
                        if let Some(decl) = declarator.child_by_field_name("declarator") {
                            if is_pointer_or_array_declarator(&decl) && !contains_array(&decl) {
                                let name = get_identifier_from_declarator(&decl, source);
                                if !name.is_empty() {
                                    global_vars.insert(name.clone());

                                    // Classify the initializer if present
                                    if let Some(value) = declarator.child_by_field_name("value") {
                                        let state = classify_rvalue_null(&value, source, summaries);
                                        result.insert(name, state);
                                    }
                                    // No initializer: C default for file-scope is zero/NULL
                                    // but we'll be conservative and leave as Unknown to
                                    // let assignments determine the state
                                }
                            }
                        }
                    } else if is_pointer_or_array_declarator(&declarator)
                        && !contains_array(&declarator)
                    {
                        // Direct declarator without init (e.g., `static char *p;`)
                        let name = get_identifier_from_declarator(&declarator, source);
                        if !name.is_empty()
                            && declarator.kind() != "storage_class_specifier"
                            && declarator.kind() != "type_qualifier"
                            && declarator.kind() != "primitive_type"
                            && declarator.kind() != "type_identifier"
                        {
                            global_vars.insert(name);
                            // File-scope without initializer: technically zero-initialized
                            // but leave as Unknown to let assignments drive the state
                        }
                    }
                }
            }
            // Recurse into preprocessor blocks to find declarations
            k if k.starts_with("preproc_") => {
                collect_file_scope_pointer_decls(&child, source, global_vars, result, summaries);
            }
            _ => {}
        }
    }
}

/// Walk all function bodies looking for assignments to file-scope globals.
fn collect_global_assignments(
    node: &Node,
    source: &str,
    global_vars: &HashSet<String>,
    result: &mut StateMap,
    summaries: &(impl SummaryLookup + ?Sized),
) {
    for child in node.child_nodes() {
        match child.kind() {
            "function_definition" => {
                if let Some(body) = child.child_by_field_name("body") {
                    scan_body_for_global_assignments(&body, source, global_vars, result, summaries);
                }
            }
            k if k.starts_with("preproc_") => {
                collect_global_assignments(&child, source, global_vars, result, summaries);
            }
            _ => {}
        }
    }
}

/// Recursively scan a function body for assignments to global variables.
fn scan_body_for_global_assignments(
    node: &Node,
    source: &str,
    global_vars: &HashSet<String>,
    result: &mut StateMap,
    summaries: &(impl SummaryLookup + ?Sized),
) {
    if node.kind() == "assignment_expression" {
        if let Some(left) = node.child_by_field_name("left") {
            let var_name = get_text(&left, source);
            if global_vars.contains(&var_name) {
                if let Some(right) = node.child_by_field_name("right") {
                    let rhs_text = get_text(&right, source);
                    // If RHS is itself a variable, check if it's a known global
                    // or classify the rvalue directly
                    let new_state =
                        if right.kind() == "identifier" && global_vars.contains(&rhs_text) {
                            result.get(&rhs_text).copied().unwrap_or(NullState::Unknown)
                        } else if right.kind() == "identifier" {
                            // RHS is a local variable — we can't know its value
                            // from the pre-pass. Check if it's a null literal.
                            if is_null_value(&rhs_text) {
                                NullState::DefinitelyNull
                            } else {
                                // Could be anything — look at what we can infer.
                                // In Juliet variant 45, the pattern is:
                                //   data = NULL; globalVar = data;
                                // We need to check if this local was just assigned NULL.
                                // Since we can't track locals in the pre-pass, check
                                // the preceding statement for a null assignment to this var.
                                check_preceding_null_assign(node, &rhs_text, source)
                            }
                        } else {
                            classify_rvalue_null(&right, source, summaries)
                        };

                    // Join with existing state
                    let existing = result.get(&var_name).copied().unwrap_or(NullState::Unknown);
                    result.insert(var_name, existing.join(new_state));
                }
            }
        }
    }

    // Recurse into children
    for child in node.child_nodes() {
        scan_body_for_global_assignments(&child, source, global_vars, result, summaries);
    }
}

/// Check if the preceding statement in the same compound_statement assigns
/// NULL to the given variable. Handles the common Juliet pattern:
///   data = NULL;
///   globalVar = data;
fn check_preceding_null_assign(assignment_node: &Node, var_name: &str, source: &str) -> NullState {
    // Walk up to find the containing expression_statement, then check the previous sibling
    let expr_stmt = if assignment_node.parent().map(|p| p.kind()) == Some("expression_statement") {
        assignment_node.parent().unwrap()
    } else {
        return NullState::Unknown;
    };

    if let Some(prev) = expr_stmt.prev_sibling() {
        if prev.kind() == "expression_statement" {
            if let Some(expr) = prev.child(0) {
                if expr.kind() == "assignment_expression" {
                    if let Some(left) = expr.child_by_field_name("left") {
                        if get_text(&left, source) == var_name {
                            if let Some(right) = expr.child_by_field_name("right") {
                                let rhs = get_text(&right, source);
                                if is_null_value(rhs.trim()) {
                                    return NullState::DefinitelyNull;
                                }
                                // Non-null assignment (e.g., data = "Good")
                                return classify_rvalue_null(&right, source, &HashMap::new());
                            }
                        }
                    }
                }
            }
        }
        // Check for declaration: `char *data = NULL;` or `char *data;`
        if prev.kind() == "declaration" {
            for child in prev.child_nodes() {
                if child.kind() == "init_declarator" {
                    if let Some(decl) = child.child_by_field_name("declarator") {
                        let name = get_identifier_from_declarator(&decl, source);
                        if name == var_name {
                            if let Some(value) = child.child_by_field_name("value") {
                                let vtext = get_text(&value, source);
                                if is_null_value(vtext.trim()) {
                                    return NullState::DefinitelyNull;
                                }
                                return classify_rvalue_null(&value, source, &HashMap::new());
                            }
                        }
                    }
                }
            }
        }
    }

    NullState::Unknown
}

// ---------------------------------------------------------------------------
// Forward dataflow (worklist algorithm)
// ---------------------------------------------------------------------------

/// Run null-state forward dataflow on a function CFG.
///
/// `func_node` is the `function_definition` AST node (for param extraction).
/// `source` is the full source text.
/// `summaries` are inter-procedural function summaries.
#[allow(dead_code)]
pub fn analyze_null_states(
    cfg: &FunctionCfg,
    func_node: &Node,
    source: &str,
    summaries: &HashMap<String, FunctionSummary>,
) -> NullAnalysisResult {
    analyze_null_states_with_globals(
        cfg,
        func_node,
        source,
        summaries,
        &StateMap::new(),
        None,
        NullPolicy::default(),
    )
}

/// Like `analyze_null_states` but seeds the initial state with file-scope
/// global variable null states collected by `collect_file_scope_null_states`.
///
/// If `func_name` is provided, uses call-site-derived parameter null states
/// from `summaries[func_name].callsite_param_null_states` to seed parameters
/// instead of blanket PossiblyNull.
pub fn analyze_null_states_with_globals(
    cfg: &FunctionCfg,
    func_node: &Node,
    source: &str,
    summaries: &(impl SummaryLookup + ?Sized),
    global_states: &StateMap,
    func_name: Option<&str>,
    policy: NullPolicy,
) -> NullAnalysisResult {
    let body = match func_node.child_by_field_name("body") {
        Some(b) => b,
        None => {
            return NullAnalysisResult {
                policy,
                block_entry_states: HashMap::new(),
                block_exit_states: HashMap::new(),
                declared_pointers: HashSet::new(),
            }
        }
    };

    let (initial_state, mut declared_pointers) =
        seed_initial_null_state(func_node, source, summaries, global_states, func_name);

    let proven_nonnull_params =
        collect_proven_nonnull_params(func_node, source, summaries, func_name);

    let mut entry_states: HashMap<BlockId, StateMap> = HashMap::new();
    let mut exit_states: HashMap<BlockId, StateMap> = HashMap::new();

    // Initialize all blocks
    for block in &cfg.blocks {
        entry_states.insert(block.id, StateMap::new());
        exit_states.insert(block.id, StateMap::new());
    }

    // Entry block gets initial state
    entry_states.insert(cfg.entry, initial_state.clone());
    let entry_exit = apply_transfer(
        &cfg.blocks[cfg.entry],
        &initial_state,
        &StatementLookup::new(&body),
        source,
        &mut declared_pointers,
        summaries,
        policy,
    );
    exit_states.insert(cfg.entry, entry_exit);

    run_null_state_worklist(
        cfg,
        &body,
        source,
        summaries,
        &mut declared_pointers,
        &mut entry_states,
        &mut exit_states,
        &proven_nonnull_params,
        policy,
    );

    NullAnalysisResult {
        policy,
        block_entry_states: entry_states,
        block_exit_states: exit_states,
        declared_pointers,
    }
}

/// Build the entry-block null-state seed: global variable states, then
/// (if the function's declarator is available) call-site-derived parameter
/// states, struct-field states (variant 67), and pointer-to-pointer pointee
/// states (variant 63).
fn seed_initial_null_state(
    func_node: &Node,
    source: &str,
    summaries: &(impl SummaryLookup + ?Sized),
    global_states: &StateMap,
    func_name: Option<&str>,
) -> (StateMap, HashSet<String>) {
    let mut declared_pointers = HashSet::new();
    let mut initial_state = StateMap::new();

    // Seed with global variable states
    for (name, &state) in global_states {
        initial_state.insert(name.clone(), state);
        declared_pointers.insert(name.clone());
    }

    // Look up call-site-derived param states if func_name is available
    let func_summary = func_name.and_then(|name| summaries.get(name));
    let callsite_states = func_summary.map(|s| &s.callsite_param_null_states);

    let Some(declarator) = func_node.child_by_field_name("declarator") else {
        return (initial_state, declared_pointers);
    };
    collect_param_pointer_state(
        &declarator,
        source,
        &mut initial_state,
        &mut declared_pointers,
        callsite_states,
    );

    if let Some(summary) = func_summary {
        seed_callsite_field_null_states(func_node, source, summary, &mut initial_state);
        seed_callsite_pointee_null_states(func_node, source, summary, &mut initial_state);
    }

    (initial_state, declared_pointers)
}

/// Seed struct field null states: "paramName.fieldName" → NullState.
/// Enables variant 67 detection (struct field null propagation across functions).
fn seed_callsite_field_null_states(
    func_node: &Node,
    source: &str,
    summary: &FunctionSummary,
    initial_state: &mut StateMap,
) {
    if summary.callsite_param_field_null_states.is_empty() {
        return;
    }
    let param_names = crate::analyze::function_summary::collect_param_names(func_node, source);
    for (param_idx, field_states) in &summary.callsite_param_field_null_states {
        let Some(param_name) = param_names.get(*param_idx) else {
            continue;
        };
        if param_name.is_empty() {
            continue;
        }
        for (field_name, &state) in field_states {
            let key = format!("{}.{}", param_name, field_name);
            initial_state.insert(key, state);
        }
    }
}

/// Seed pointer-to-pointer pointee null states: "*paramName" → NullState.
/// Enables variant 63 detection (pointer-to-pointer null propagation) — when
/// caller passes `&data` where `data=NULL`, sink receives `**param` and
/// `*param` yields the NULL pointer.
fn seed_callsite_pointee_null_states(
    func_node: &Node,
    source: &str,
    summary: &FunctionSummary,
    initial_state: &mut StateMap,
) {
    if summary.callsite_param_pointee_null_states.is_empty() {
        return;
    }
    let param_names = crate::analyze::function_summary::collect_param_names(func_node, source);
    for (param_idx, &state) in &summary.callsite_param_pointee_null_states {
        let Some(param_name) = param_names.get(*param_idx) else {
            continue;
        };
        if param_name.is_empty() {
            continue;
        }
        let key = format!("*{}", param_name);
        initial_state.insert(key, state);
    }
}

/// Run the forward-dataflow worklist fixpoint over the CFG, updating
/// `entry_states`/`exit_states` in place.
#[allow(clippy::too_many_arguments)]
fn run_null_state_worklist(
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    summaries: &(impl SummaryLookup + ?Sized),
    declared_pointers: &mut HashSet<String>,
    entry_states: &mut HashMap<BlockId, StateMap>,
    exit_states: &mut HashMap<BlockId, StateMap>,
    proven_nonnull_params: &HashSet<String>,
    policy: NullPolicy,
) {
    // One lookup for the body, shared by every block's transfer.
    let statements = StatementLookup::new(body);
    // Worklist — companion set for O(1) membership test instead of O(N) VecDeque::contains.
    let mut worklist: VecDeque<BlockId> = VecDeque::new();
    let mut in_worklist: HashSet<BlockId> = HashSet::new();
    for (succ, _) in cfg.successors(cfg.entry) {
        worklist.push_back(succ);
        in_worklist.insert(succ);
    }

    let mut iterations = 0;
    const MAX_ITERATIONS: usize = 500;

    while let Some(block_id) = worklist.pop_front() {
        in_worklist.remove(&block_id);
        iterations += 1;
        crate::analyze::containment::checkpoint();
        if iterations > MAX_ITERATIONS * cfg.blocks.len() {
            crate::analyze::containment::cap_reached("the null-state worklist");
            break;
        }

        // Join predecessor exit states with edge refinement
        let preds = cfg.predecessors(block_id);
        let mut new_entry = StateMap::new();
        let mut first = true;

        for (pred_id, edge_kind) in &preds {
            let pred_exit = exit_states.get(pred_id).cloned().unwrap_or_default();

            // Apply edge refinement from condition
            let refined = apply_edge_refinement(
                &pred_exit,
                *pred_id,
                edge_kind,
                cfg,
                body,
                source,
                proven_nonnull_params,
                policy.first_site_only,
            );

            if first {
                new_entry = refined;
                first = false;
            } else {
                new_entry = join_states(&new_entry, &refined);
            }
        }

        if first {
            // No predecessors (unreachable block)
            continue;
        }

        // Accumulate: a block's entry is the join of every entry computed for
        // it so far, never just the latest one. The transfer is not monotone
        // -- an assignment from a key that is not tracked yet yields the
        // literal `NotNull`, but once that key is tracked it inherits its
        // state, e.g. `DefinitelyNull` -- so with overwriting, a stale value
        // from an early trip round a nested loop keeps circulating and the
        // worklist never settles. Joining makes every entry climb a finite
        // lattice, so the fixpoint is reached; and it keeps that first trip's
        // contribution, which overwriting dropped although the path is real.
        // Where the transfer is monotone the entries only climb anyway, so
        // this changes nothing there.
        if let Some(old_entry) = entry_states.get(&block_id) {
            new_entry = join_states(old_entry, &new_entry);
        }

        // Compute exit state
        let block = &cfg.blocks[block_id];
        let new_exit = apply_transfer(
            block,
            &new_entry,
            &statements,
            source,
            declared_pointers,
            summaries,
            policy,
        );

        // Check convergence
        let old_exit = exit_states.get(&block_id);
        if old_exit.is_none_or(|old| *old != new_exit) {
            entry_states.insert(block_id, new_entry);
            exit_states.insert(block_id, new_exit);

            // Add successors to worklist
            for (succ, _) in cfg.successors(block_id) {
                if in_worklist.insert(succ) {
                    worklist.push_back(succ);
                }
            }
        } else {
            entry_states.insert(block_id, new_entry);
        }
    }
}

/// Names of this function's parameters that every visible call site proves
/// non-null.
///
/// Gated on internal linkage: for an externally-visible function a caller can
/// live in a translation unit the prescan never saw, so "every call site we
/// found" is not "every call site". (`aggregate_callsite_null_states` already
/// pushes an implicit `Unknown` vector for header-declared functions, which
/// breaks the proof independently; this gate also covers a non-static function
/// that simply has no header declaration among the scanned files.)
///
/// The set itself carries the other half of that argument: a static function
/// whose address is taken is called through the stored pointer by code that
/// names it nowhere, so `aggregate_callsite_null_states` withholds the proof
/// for it (`FunctionSummary::address_taken`) and this returns empty.
///
/// Empty whenever anything is missing — no `func_name`, no summary, external
/// linkage — so the caller keeps its existing conservative behaviour.
fn collect_proven_nonnull_params(
    func_node: &Node,
    source: &str,
    summaries: &(impl SummaryLookup + ?Sized),
    func_name: Option<&str>,
) -> HashSet<String> {
    let mut out = HashSet::new();
    let Some(summary) = func_name.and_then(|n| summaries.get(n)) else {
        return out;
    };
    if !summary.caller_set_is_closed() || summary.callsite_param_proven_nonnull.is_empty() {
        return out;
    }
    let params = crate::analyze::function_summary::collect_param_names(func_node, source);
    for &idx in &summary.callsite_param_proven_nonnull {
        if let Some(name) = params.get(idx) {
            if !name.is_empty() {
                out.insert(name.clone());
            }
        }
    }
    out
}

/// Apply edge refinement: given a predecessor's exit state and the edge type,
/// refine the state based on the predecessor's condition.
fn apply_edge_refinement(
    pred_exit: &StateMap,
    pred_id: BlockId,
    edge_kind: &CfgEdge,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    proven_nonnull_params: &HashSet<String>,
    first_site_only: bool,
) -> StateMap {
    let mut state = pred_exit.clone();

    // Only refine on TrueBranch/FalseBranch edges
    let is_true = matches!(edge_kind, CfgEdge::TrueBranch);
    let is_false = matches!(edge_kind, CfgEdge::FalseBranch);
    if !is_true && !is_false {
        return state;
    }

    // Get the condition range from the predecessor block
    let pred_block = match cfg.get_block(pred_id) {
        Some(b) => b,
        None => return state,
    };
    let (cond_start, cond_end) = match pred_block.condition_range {
        Some(r) => r,
        None => return state,
    };

    // Find the condition AST node
    let cond_node = match find_node_at_range(body, cond_start, cond_end) {
        Some(n) => n,
        None => return state,
    };

    // The condition's ancestors, from one descent of `body` and only if a
    // dominating-dereference question is asked.
    let mut cond_site: Option<Option<crate::utility::cert_c::guard_dominance::SiteAncestors>> =
        None;

    // Parse condition for null-check info (all vars in compound conditions)
    for info in parse_all_null_conditions(&cond_node, source) {
        let refined_state = if is_true {
            info.true_state
        } else {
            info.false_state
        };
        // Only refine if the variable is tracked
        let Some(current) = state.get(&info.var_name).copied() else {
            continue;
        };

        let new_state = match refined_state {
            // An exact edge: the operand's own polarity settles it.
            Some(exact) => exact,
            // A disjunctive edge (`&&` false, `||` true). The variable may be
            // in the state this operand implies, or the OTHER operand may be
            // what made the compound condition go this way and this one is
            // untouched. Joining those is PossiblyNull.
            //
            // Not "leave it alone": for a parameter with no caller evidence
            // the incoming state is NotNull, so leaving it would silently
            // assert non-null and lose the genuine finding in
            // `f(p) { if (p && g(p)) return; p->x; }` -- reached ONLY along
            // this edge.
            None => NullState::PossiblyNull,
        };

        // ...unless the code has already dereferenced the variable before this
        // condition. Then it is non-null on every path that reaches the test --
        // otherwise the program faulted at that earlier dereference -- so the
        // null disjunct is impossible and the pointer keeps the state it had.
        // This is what separates hostap's dead-defensive `if (sta && ...)`,
        // 36 lines after `sta->eapol_sm`, from a real guard on an
        // unconstrained parameter. It is the `first_site_only` relaxation:
        // the later sites depend on the same missing check as the earlier
        // dereference, so the strict policy does not credit it and reports
        // them too. The join alone cannot tell them apart:
        // join(NotNull, DefinitelyNull) is PossiblyNull either way.
        let introduces_null = matches!(
            new_state,
            NullState::DefinitelyNull | NullState::PossiblyNull
        );
        //
        // A parameter every visible call site proves non-null is the same
        // argument one level out: the null disjunct cannot be what made the
        // condition go this way, because no caller supplies a null. This is
        // strictly the PROOF (`callsite_param_proven_nonnull`), never the
        // majority vote in `callsite_param_null_states` -- the vote lets an
        // `Unknown` caller abstain and can outvote a `PossiblyNull` one, so it
        // cannot license discarding a disjunct. Without it, mosquitto's
        // `if(!prefix || strlen(prefix) != 0)` joins to PossiblyNull even
        // though `bridge__create_prefix` is static and both call sites are
        // guarded by `if(local_prefix)` / `if(remote_prefix)`.
        if introduces_null
            && current != NullState::DefinitelyNull
            && (proven_nonnull_params.contains(&info.var_name)
                || (first_site_only && {
                    use crate::utility::cert_c::guard_dominance::{
                        has_dominating_dereference, has_dominating_dereference_in, SiteAncestors,
                    };
                    match cond_site.get_or_insert_with(|| SiteAncestors::new(body, &cond_node)) {
                        Some(site) => has_dominating_dereference_in(&info.var_name, site, source),
                        None => has_dominating_dereference(&info.var_name, &cond_node, source),
                    }
                }))
        {
            continue;
        }

        state.insert(info.var_name, new_state);
    }

    state
}

// ---------------------------------------------------------------------------
// Dereference query
// ---------------------------------------------------------------------------

/// Check if dereferencing `var_name` at byte offset `deref_byte` is potentially unsafe.
///
/// Finds the block containing `deref_byte`, simulates from block entry up to
/// that point, and returns true if the variable is in an unsafe null state.
pub fn is_null_deref_at(
    result: &NullAnalysisResult,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    var_name: &str,
    deref_byte: usize,
    summaries: &(impl SummaryLookup + ?Sized),
) -> bool {
    // Find which block contains this dereference
    let block = match find_block_containing(cfg, deref_byte) {
        Some(b) => b,
        None => return false, // Can't determine — be conservative
    };

    // Get entry state for this block
    let entry = match result.block_entry_states.get(&block.id) {
        Some(s) => s,
        None => return false,
    };

    // Simulate forward from entry through statements up to the dereference
    let mut state = entry.clone();
    let mut declared_pointers = result.declared_pointers.clone();

    let statements = StatementLookup::new(body);
    for &(start, end) in &block.statements {
        // Stop before processing statements that come after the dereference
        if start >= deref_byte {
            break;
        }
        // One step per replayed statement: a long block replayed for each
        // of its dereferences is quadratic, and the budget must see it.
        super::containment::checkpoint();
        if let Some(stmt_node) = statements.find(start, end) {
            if end > deref_byte && is_guard_statement(&stmt_node, source, summaries) {
                break;
            }
            process_statement_for_null_state(
                &stmt_node,
                source,
                &mut state,
                &mut declared_pointers,
                summaries,
                result.policy,
            );
        }
    }

    // Check variable's state at dereference point
    match state.get(var_name) {
        Some(ns) => ns.is_unsafe(),
        None => false, // Unknown variable — not tracked as pointer
    }
}

/// Query the null state of a variable at a given byte offset.
///
/// Returns the concrete NullState (not just unsafe/safe). Used by call-site
/// null propagation to distinguish DefinitelyNull from PossiblyNull.
pub fn get_var_state_at(
    result: &NullAnalysisResult,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    var_name: &str,
    byte_offset: usize,
    summaries: &(impl SummaryLookup + ?Sized),
) -> NullState {
    let block = match find_block_containing(cfg, byte_offset) {
        Some(b) => b,
        None => return NullState::Unknown,
    };

    let entry = match result.block_entry_states.get(&block.id) {
        Some(s) => s,
        None => return NullState::Unknown,
    };

    let mut state = entry.clone();
    let mut declared_pointers = result.declared_pointers.clone();

    let statements = StatementLookup::new(body);
    for &(start, end) in &block.statements {
        if start >= byte_offset {
            break;
        }
        super::containment::checkpoint();
        if let Some(stmt_node) = statements.find(start, end) {
            if end > byte_offset && is_guard_statement(&stmt_node, source, summaries) {
                break;
            }
            process_statement_for_null_state(
                &stmt_node,
                source,
                &mut state,
                &mut declared_pointers,
                summaries,
                result.policy,
            );
        }
    }

    state.get(var_name).copied().unwrap_or(NullState::Unknown)
}

/// True when `stmt` is a call to a callee that returns only when one argument
/// is true (`FunctionSummary::returns_only_if_param_true`). A position inside
/// such a statement is evaluated *before* the check, so the check proves
/// nothing there: `serverAssert(c->bufpos == 0)` dereferences `c` unguarded.
/// The statement-replay loops stop in front of it rather than apply its
/// refinement to its own argument.
/// True when `stmt` is a check whose credit applies only once it has run:
/// an abort-check call ([`is_abort_check_statement`]) or an `assert(...)`.
/// A dereference inside the statement's own argument is evaluated before the
/// check has established anything, so the statement must not guard it.
fn is_guard_statement(
    stmt: &Node,
    source: &str,
    summaries: &(impl SummaryLookup + ?Sized),
) -> bool {
    if is_abort_check_statement(stmt, source, summaries) {
        return true;
    }
    let call = if stmt.kind() == "expression_statement" {
        stmt.child(0)
    } else {
        Some(*stmt)
    };
    call.filter(|c| c.kind() == "call_expression")
        .and_then(|c| c.child_by_field_name("function"))
        .is_some_and(|f| get_text(&f, source) == "assert")
}

fn is_abort_check_statement(
    stmt: &Node,
    source: &str,
    summaries: &(impl SummaryLookup + ?Sized),
) -> bool {
    let call = if stmt.kind() == "expression_statement" {
        stmt.child(0)
    } else {
        Some(*stmt)
    };
    call.filter(|c| c.kind() == "call_expression")
        .and_then(|c| c.child_by_field_name("function"))
        .and_then(|f| summaries.get(&get_text(&f, source)))
        .is_some_and(|s| s.returns_only_if_param_true.is_some())
}

/// Find the basic block whose byte range contains the given offset.
fn find_block_containing(cfg: &FunctionCfg, byte_offset: usize) -> Option<&BasicBlock> {
    // First try statement-level containment (more precise)
    for block in &cfg.blocks {
        for &(start, end) in &block.statements {
            if byte_offset >= start && byte_offset < end {
                return Some(block);
            }
        }
    }
    // Fallback to block byte range
    cfg.blocks.iter().find(|block| {
        block.byte_range.0 > 0
            && byte_offset >= block.byte_range.0
            && byte_offset < block.byte_range.1
    })
}

// ---------------------------------------------------------------------------
// Parameter collection
// ---------------------------------------------------------------------------

fn collect_param_pointer_state(
    declarator: &Node,
    source: &str,
    state: &mut StateMap,
    declared_pointers: &mut HashSet<String>,
    callsite_states: Option<&HashMap<usize, NullState>>,
) {
    if declarator.kind() == "function_declarator" {
        if let Some(params) = declarator.child_by_field_name("parameters") {
            let mut param_idx: usize = 0;
            for param in params.child_nodes() {
                if param.kind() == "parameter_declaration" {
                    let param_text = get_text(&param, source);
                    if let Some(param_decl) = param.child_by_field_name("declarator") {
                        let name = get_identifier_from_declarator(&param_decl, source);
                        if !name.is_empty()
                            && (is_pointer_or_array_declarator(&param_decl)
                                || param_text.contains('*')
                                || param_text.starts_with("FILE")
                                || name.contains("callback"))
                        {
                            declared_pointers.insert(name.clone());
                            // Use call-site-derived state if available,
                            // falling back to PossiblyNull (default)
                            let seed_state = if let Some(cs) = callsite_states {
                                // Have inter-procedural call-site data.
                                // If prescan resolved a concrete state, use it.
                                // If Unknown or missing, treat as NotNull — same
                                // as no-callsite-data ("callers are responsible").
                                cs.get(&param_idx)
                                    .copied()
                                    .map(|s| match s {
                                        NullState::Unknown => NullState::NotNull,
                                        other => other,
                                    })
                                    .unwrap_or(NullState::NotNull)
                            } else {
                                // No call-site data — assume params are non-null
                                // (callers are responsible for null checks)
                                NullState::NotNull
                            };
                            state.insert(name, seed_state);
                        }
                    }
                    param_idx += 1;
                }
            }
        }
    } else {
        for child in declarator.child_nodes() {
            collect_param_pointer_state(&child, source, state, declared_pointers, callsite_states);
        }
    }
}

// ---------------------------------------------------------------------------
// Helper functions (shared with EXP34-C)
// ---------------------------------------------------------------------------

fn get_text(node: &Node, source: &str) -> String {
    source[node.start_byte()..node.end_byte()].to_string()
}

/// Whether trimmed `text` is a literal null spelling (`NULL`, `0`, `nullptr`).
pub fn is_null_value(text: &str) -> bool {
    let t = text.trim();
    t == "NULL" || t == "0" || t == "nullptr"
}

/// Whether `func_name` may return NULL: either its [`FunctionSummary`] says
/// so, or it's one of a fixed list of standard-library/POSIX/sqlite
/// functions known to be nullable.
pub fn is_nullable_function(func_name: &str, summaries: &(impl SummaryLookup + ?Sized)) -> bool {
    if let Some(summary) = summaries.get(func_name) {
        if summary.can_return_null {
            return true;
        }
    }
    matches!(
        func_name,
        "malloc"
            | "calloc"
            | "realloc"
            // sqlite's own allocator wrappers (ext/misc/vfstrace.c:895-class FN,
            // an earlier fix): sqlite3_malloc/sqlite3_malloc64 return NULL on OOM just
            // like the stdlib functions they wrap, but aren't in FunctionSummary
            // unless the whole sqlite3 source tree is in the -d prescan set.
            | "sqlite3_malloc"
            | "sqlite3_malloc64"
            | "sqlite3_realloc"
            | "sqlite3_realloc64"
            | "strstr"
            | "strchr"
            | "strrchr"
            | "fopen"
            // The Windows CRT's wide-path fopen, NULL on failure the same way.
            | "_wfopen"
            | "fdopen"
            | "freopen"
            | "tmpfile"
            | "popen"
            | "getenv"
            | "setlocale"
            | "strtok"
            | "bsearch"
            | "fgets"
            | "gets"
            | "strdup"
            | "strndup"
            | "strpbrk"
            | "memchr"
            | "localtime"
            | "gmtime"
            | "asctime"
            | "ctime"
            | "create_int"
    )
}

/// Whether `node` is a cast expression whose value is a null literal (e.g. `(void*)0`).
#[allow(dead_code)]
pub fn is_cast_to_null(node: &Node, source: &str) -> bool {
    if node.kind() == "cast_expression" {
        if let Some(value) = node.child_by_field_name("value") {
            let vt = get_text(&value, source);
            return is_null_value(vt.trim());
        }
    }
    false
}

/// Whether `declarator` is, or nests, a pointer or array declarator.
///
/// Not the same predicate as
/// `declarator_utils::is_pointer_declarator`: that one asks
/// "does a `pointer_declarator` occur anywhere in this tree", so a bare
/// array (`int arr[10];`, no pointer anywhere) is `false`. This one
/// short-circuits `true` at the first `array_declarator` it sees, so a
/// bare array is `true` here. Most call sites in this file pair this with
/// `!contains_array(..)`, which cancels the difference back out to "has a
/// pointer_declarator and is not an array" -- but `EXP34-C` calls this one
/// alone (arrays decay to pointers at a call site, which is the case it
/// wants to treat as "declared pointer"), so the two functions cannot be
/// collapsed into one without changing that behavior.
pub fn is_pointer_or_array_declarator(declarator: &Node) -> bool {
    match declarator.kind() {
        "pointer_declarator" => true,
        "array_declarator" => true,
        _ => {
            for child in declarator.child_nodes() {
                if is_pointer_or_array_declarator(&child) {
                    return true;
                }
            }
            false
        }
    }
}

fn contains_array(node: &Node) -> bool {
    if node.kind() == "array_declarator" {
        return true;
    }
    for child in node.child_nodes() {
        if contains_array(&child) {
            return true;
        }
    }
    false
}

fn get_identifier_from_declarator(declarator: &Node, source: &str) -> String {
    match declarator.kind() {
        "identifier" => get_text(declarator, source),
        "pointer_declarator" | "array_declarator" => {
            if let Some(inner) = declarator.child_by_field_name("declarator") {
                get_identifier_from_declarator(&inner, source)
            } else {
                String::new()
            }
        }
        _ => {
            for child in declarator.child_nodes() {
                if child.kind() == "identifier" {
                    return get_text(&child, source);
                }
            }
            String::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::cfg::build_function_cfg;

    fn analyze(code: &str) -> (FunctionCfg, NullAnalysisResult, tree_sitter::Tree, String) {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let root = tree.root_node();
        let func = root
            .child_nodes()
            .find(|c| c.kind() == "function_definition")
            .unwrap();
        let cfg = build_function_cfg(&func, code).unwrap();
        let summaries = HashMap::new();
        let result = analyze_null_states(&cfg, &func, code, &summaries);
        (cfg, result, tree, code.to_string())
    }

    #[test]
    fn test_null_assigned_then_deref() {
        let code = r#"
void foo() {
    int *p = NULL;
    *p = 42;
}
"#;
        let (cfg, result, tree, source) = analyze(code);
        let root = tree.root_node();
        let func = root.child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        // Find dereference byte — "*p = 42"
        let deref_pos = source.find("*p = 42").unwrap();
        let summaries = HashMap::new();
        assert!(is_null_deref_at(
            &result, &cfg, &body, &source, "p", deref_pos, &summaries
        ));
    }

    #[test]
    fn test_cross_file_output_param_marks_not_null() {
        // A follow-on: a cross-file function known from
        // FunctionSummary::unconditional_modifies_params to write through
        // param index 0 on every path must clear NullState for the
        // address-of'd variable, including when the call sits inside an
        // if-condition and is not wrapped in an rc = call(); if (rc == ...)
        // pattern. Both modifies_params (MAY) and unconditional_modifies_params
        // (MUST) are set here to model a genuinely unconditional writer --
        // an earlier fix made apply_cross_file_output_params_null require the MUST
        // set, since the MAY set alone let a conditional writer (CERT's own
        // set_flag(n, &sign) example) wrongly clear a real null-deref finding.
        let code = r#"
void foo(void) {
    struct thing *out = NULL;
    if (fetch_thing(&out) < 0)
        return;
    use(out->field);
}
"#;
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let root = tree.root_node();
        let func = root
            .child_nodes()
            .find(|c| c.kind() == "function_definition")
            .unwrap();
        let cfg = build_function_cfg(&func, code).unwrap();
        let body = func.child_by_field_name("body").unwrap();

        let mut summary = FunctionSummary::default();
        summary.modifies_params.insert(0);
        summary.unconditional_modifies_params.insert(0);
        let mut summaries = HashMap::new();
        summaries.insert("fetch_thing".to_string(), summary);

        let result = analyze_null_states(&cfg, &func, code, &summaries);
        let use_pos = code.find("out->field").unwrap();
        assert!(
            !is_null_deref_at(&result, &cfg, &body, code, "out", use_pos, &summaries),
            "out should be NotNull via the cross-file output-param call, even though \
             it sits inside an if-condition rather than an rc = call(); if (rc==...) pattern"
        );
    }

    #[test]
    fn test_cross_file_conditional_output_param_does_not_mark_not_null() {
        // an earlier fix: a cross-file function whose write is only CONDITIONAL
        // (in modifies_params but not unconditional_modifies_params -- CERT's
        // own EXP33-C noncompliant example, set_flag(n, &sign), writes *sign
        // only when n != 0) must NOT clear NullState for the address-of'd
        // variable. apply_cross_file_output_params_null used to read the raw
        // MAY set and mark `out` NotNull regardless, a false negative that
        // silently hid a real null-deref on the no-write path.
        let code = r#"
void foo(void) {
    struct thing *out = 0;
    maybe_fetch_thing(0, &out);
    use(out->field);
}
"#;
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let root = tree.root_node();
        let func = root
            .child_nodes()
            .find(|c| c.kind() == "function_definition")
            .unwrap();
        let cfg = build_function_cfg(&func, code).unwrap();
        let body = func.child_by_field_name("body").unwrap();

        let mut summary = FunctionSummary::default();
        summary.modifies_params.insert(1);
        summary.conditional_modifies_params.insert(1);
        let mut summaries = HashMap::new();
        summaries.insert("maybe_fetch_thing".to_string(), summary);

        let result = analyze_null_states(&cfg, &func, code, &summaries);
        let use_pos = code.find("out->field").unwrap();
        assert!(
            is_null_deref_at(&result, &cfg, &body, code, "out", use_pos, &summaries),
            "out started null and the callee's write is only conditional (not in \
             unconditional_modifies_params), so it must still be reported as a \
             possible null dereference -- the MAY set alone must not clear it"
        );
    }

    #[test]
    fn test_null_check_before_deref() {
        let code = r#"
void foo() {
    int *p = NULL;
    if (p != NULL) {
        *p = 42;
    }
}
"#;
        let (cfg, result, tree, source) = analyze(code);
        let root = tree.root_node();
        let func = root.child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let deref_pos = source.find("*p = 42").unwrap();
        let summaries = HashMap::new();
        assert!(!is_null_deref_at(
            &result, &cfg, &body, &source, "p", deref_pos, &summaries
        ));
    }

    #[test]
    fn test_early_return_after_null_check() {
        let code = r#"
int foo(int *p) {
    if (p == NULL) {
        return -1;
    }
    *p = 42;
    return 0;
}
"#;
        let (cfg, result, tree, source) = analyze(code);
        let root = tree.root_node();
        let func = root.child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let deref_pos = source.find("*p = 42").unwrap();
        let summaries = HashMap::new();
        assert!(!is_null_deref_at(
            &result, &cfg, &body, &source, "p", deref_pos, &summaries
        ));
    }

    #[test]
    fn test_deref_inside_null_branch() {
        let code = r#"
void foo(int *p) {
    if (p == NULL) {
        *p = 42;
    }
}
"#;
        let (cfg, result, tree, source) = analyze(code);
        let root = tree.root_node();
        let func = root.child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let deref_pos = source.find("*p = 42").unwrap();
        let summaries = HashMap::new();
        assert!(is_null_deref_at(
            &result, &cfg, &body, &source, "p", deref_pos, &summaries
        ));
    }

    #[test]
    fn test_malloc_with_check() {
        let code = r#"
void foo() {
    int *p = malloc(sizeof(int));
    if (p == NULL) {
        return;
    }
    *p = 42;
}
"#;
        let (cfg, result, tree, source) = analyze(code);
        let root = tree.root_node();
        let func = root.child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let deref_pos = source.find("*p = 42").unwrap();
        let summaries = HashMap::new();
        assert!(!is_null_deref_at(
            &result, &cfg, &body, &source, "p", deref_pos, &summaries
        ));
    }

    #[test]
    fn test_malloc_without_check() {
        let code = r#"
void foo() {
    int *p = malloc(sizeof(int));
    *p = 42;
}
"#;
        let (cfg, result, tree, source) = analyze(code);
        let root = tree.root_node();
        let func = root.child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let deref_pos = source.find("*p = 42").unwrap();
        let summaries = HashMap::new();
        assert!(is_null_deref_at(
            &result, &cfg, &body, &source, "p", deref_pos, &summaries
        ));
    }

    #[test]
    fn test_while_loop_guard() {
        let code = r#"
void foo(int *p) {
    while (p != NULL) {
        *p = 42;
        p = NULL;
    }
}
"#;
        let (cfg, result, tree, source) = analyze(code);
        let root = tree.root_node();
        let func = root.child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let deref_pos = source.find("*p = 42").unwrap();
        let summaries = HashMap::new();
        assert!(!is_null_deref_at(
            &result, &cfg, &body, &source, "p", deref_pos, &summaries
        ));
    }

    #[test]
    fn test_global_prepass_null_static() {
        // Variant 45 pattern: static global assigned NULL, read in sink function
        let code = r#"
static int *globalData;

void source() {
    int *data;
    data = NULL;
    globalData = data;
}

void sink() {
    int *data = globalData;
    *data = 42;
}
"#;
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let root = tree.root_node();
        let summaries = HashMap::new();

        let globals = collect_file_scope_null_states(&root, code, &summaries);
        assert_eq!(globals.get("globalData"), Some(&NullState::DefinitelyNull));

        // Now analyze sink() with global states
        let sink_func = root
            .child_nodes()
            .find(|c| {
                c.kind() == "function_definition"
                    && code[c.start_byte()..c.end_byte()].contains("sink")
            })
            .unwrap();
        let cfg = build_function_cfg(&sink_func, code).unwrap();
        let result = analyze_null_states_with_globals(
            &cfg,
            &sink_func,
            code,
            &summaries,
            &globals,
            None,
            NullPolicy::default(),
        );
        let body = sink_func.child_by_field_name("body").unwrap();
        let deref_pos = code.find("*data = 42").unwrap();
        assert!(is_null_deref_at(
            &result, &cfg, &body, code, "data", deref_pos, &summaries
        ));
    }

    #[test]
    fn test_global_prepass_nonnull_static() {
        // Good variant: static global assigned non-null, should NOT flag
        let code = r#"
static char *globalData;

void source() {
    char *data;
    data = "Good";
    globalData = data;
}

void sink() {
    char *data = globalData;
    data[0];
}
"#;
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let root = tree.root_node();
        let summaries = HashMap::new();

        let globals = collect_file_scope_null_states(&root, code, &summaries);
        assert_eq!(globals.get("globalData"), Some(&NullState::NotNull));
    }
}
