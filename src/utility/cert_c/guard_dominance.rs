//! Structural "is this variable guarded here?" queries.
//!
//! Several rules need to answer the same question about a specific site in a
//! function: *has some comparison on `var` already been evaluated by the time
//! control reaches this expression?* The recurring wrong answer is a text
//! search for a canonical spelling — `format!("if ({} < ", param)` and
//! friends — which misses the same guard written without a space
//! (`if( c<128 )`), with a reversed operand (`5 > nBuf`), against a
//! non-literal bound (`idx >= wa->num`), or as one `&&` conjunct.
//!
//! What this module provides instead is the AST relation the text search was
//! standing in for:
//!
//! * [`guard_dominance::dominating_conditions`] — every condition expression that has been
//!   evaluated when `site` executes, in two flavours: conditions that
//!   *enclose* the site (an `if`/`while`/`for`/`switch` whose body it is in, a
//!   `?:` branch, the left operand of an `&&`/`||` whose right operand it is
//!   in) and conditions of `if` statements that *precede* it in one of its
//!   ancestor blocks.
//! * [`guard_dominance::condition_compares_var`] — whether a condition tests `var` at all, in
//!   either operand order, with the variable nested anywhere inside an operand
//!   (`SIZE_MAX - n < x`, `p->len < n`), and with `!n` read as the `n == 0` it
//!   is. Which operators count is the caller's choice
//!   ([`guard_dominance::ComparisonKind`]) — the answer differs for a bounds question and an
//!   overflow question.
//! * [`guard_dominance::has_dominating_comparison`] — the two composed, which is what a rule
//!   asking "was this parameter validated before here?" wants.
//!
//! **Deliberately not here: `assert(...)`.** An assert compiles out under
//! `NDEBUG`, and an earlier fix's re-audit of API00-C found crediting
//! assert-only guards as validation was the single largest source of missed
//! true positives in that rule. A rule for which an assert *is* the right
//! answer (a bounds precondition inside a codebase that ships with asserts
//! enabled) should collect those conditions itself and pass them to
//! [`guard_dominance::condition_compares_var`], so that choice stays visible at the call site
//! rather than buried in a shared default.
//!
//! Dominance here is the AST approximation, not a CFG dominator computation:
//! `goto` into the middle of a guarded region, or a guard reached only through
//! a `switch` fallthrough, are not modelled. Both directions of that
//! imprecision have been acceptable for the rules using it, and the AST form
//! needs no CFG build per query.

use super::ast_utils::{self, get_node_text};
use crate::analyze::const_eval::{try_evaluate_expr, MacroConstantMap};
use crate::utility::cert_c::node_children::NodeChildren;
use lang_parsing_substrate::query;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use tree_sitter::Node;

/// Operators that order a variable against something — these always bound it.
const ORDERING_OPERATORS: &[&str] = &["<", "<=", ">", ">="];

/// Which comparisons count as testing a variable, for a caller whose notion of
/// "tested" is a bound rather than an ordering.
///
/// The split exists because equality is not one thing. For a *size* question
/// (is this length checked before the copy?) `len == 5` pins `len` exactly and
/// is as good a bound as `len < 6`. For an *overflow* question it usually is
/// not: `idx == BTREE_DATA_VERSION` excludes one arbitrary value out of the
/// whole range and leaves `36 + idx*4` exactly as unbounded as before, while
/// `n == INT_MIN` before negating `n` excludes precisely the value that
/// overflows and is the entire guard.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ComparisonKind {
    /// `< <= > >=`, `==`/`!=` against anything, and `!var`.
    Any,
    /// `< <= > >=` always; `==`/`!=` only against zero or an integer limit
    /// (`INT_MIN`, `SIZE_MAX`, `SMALLEST_INT32`, …); and `!var`, which is
    /// `var == 0`.
    OrderingOrExtremeEquality,
}

/// True when some comparison on `var` has been evaluated by the time `site`
/// executes — see the module docs for exactly which relations count.
pub fn has_dominating_comparison(
    var: &str,
    site: &Node,
    source: &str,
    kind: ComparisonKind,
) -> bool {
    has_dominating_comparison_in(&dominating_conditions(site), var, source, kind)
}

/// [`has_dominating_comparison`] over conditions already collected for the
/// site, so a caller asking about several variables at one site (every
/// argument of a call) walks the ancestors once instead of once per variable.
pub fn has_dominating_comparison_in(
    conditions: &[Node],
    var: &str,
    source: &str,
    kind: ComparisonKind,
) -> bool {
    conditions
        .iter()
        .any(|cond| condition_compares_var(cond, var, source, kind))
}

/// Per-argument "was this bounds-checked before the call?" flags for one call
/// site, in argument order.
///
/// An argument that is not a bare variable once parentheses and casts are
/// peeled off never counts as validated: `f(i)` and `f((word_t)i)` ask about
/// `i`, but `f(get_index(cap))` and `f(i + 1)` are expressions this module has
/// no dominating-comparison question to ask about.
///
/// Callers aggregating these across every call site of a function get the
/// "which parameters do all callers already check?" summary that the
/// validate-then-act split (a `decode`-style entry point range-checking every
/// argument before an `invoke`-style callee written to trust it) needs in
/// order not to read the callee's parameter as unvalidated.
pub fn call_arg_guards(call_node: &Node, source: &str) -> Vec<bool> {
    call_arg_guards_from(call_node, source, || dominating_conditions(call_node))
}

/// [`call_arg_guards`] with the call's ancestors already in hand.
pub fn call_arg_guards_in(call: &SiteAncestors, source: &str) -> Vec<bool> {
    call_arg_guards_from(&call.site, source, || dominating_conditions_in(call))
}

/// [`call_arg_guards_in`], reading preceding conditions and their
/// comparisons through `conditions`, which one walk holds for all its calls.
pub fn call_arg_guards_cached<'a>(
    call: &SiteAncestors<'a>,
    source: &str,
    conditions: &PrecedingConditions<'a>,
) -> Vec<bool> {
    call_arg_guards_with(
        &call.site,
        source,
        || dominating_conditions_cached(call, conditions),
        |cond, var| conditions.compares(cond, var, source, ComparisonKind::Any),
    )
}

fn call_arg_guards_from<'a>(
    call_node: &Node<'a>,
    source: &str,
    dominating: impl FnOnce() -> Vec<Node<'a>>,
) -> Vec<bool> {
    call_arg_guards_with(call_node, source, dominating, |cond, var| {
        condition_compares_var(cond, var, source, ComparisonKind::Any)
    })
}

fn call_arg_guards_with<'a>(
    call_node: &Node<'a>,
    source: &str,
    dominating: impl FnOnce() -> Vec<Node<'a>>,
    compares: impl Fn(&Node<'a>, &str) -> bool,
) -> Vec<bool> {
    let mut dominating = Some(dominating);
    let Some(arg_list) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut guards = Vec::new();
    // The dominating conditions are a property of the call site, not of the
    // argument; collect them once for every argument to consult. Lazily,
    // since a call with no bare-identifier argument never asks.
    let mut conditions: Option<Vec<Node>> = None;
    for arg in arg_list.child_nodes() {
        if !arg.is_named() || arg.kind() == "comment" {
            continue;
        }
        let inner = strip_arg_wrappers(&arg);
        guards.push(
            inner.kind() == "identifier" && {
                let var = get_node_text(&inner, source);
                conditions
                    .get_or_insert_with(|| {
                        dominating.take().expect("conditions are collected once")()
                    })
                    .iter()
                    .any(|cond| compares(cond, &var))
            },
        );
    }
    guards
}

/// Record [`call_arg_guards`] for every call through a plain identifier under
/// `node`, keyed by callee name.
///
/// Walks the whole subtree rather than descending only into
/// `function_definition` bodies, so that a per-file caller and a project-wide
/// one summarise exactly the same set of call sites — the two scopes of this
/// question are otherwise free to drift apart, and a suppression that appears
/// or vanishes depending on which one answered would be untraceable. A call in
/// a static initializer has no dominating condition and so is recorded as
/// unguarded, which errs toward keeping the finding.
pub fn collect_call_arg_guards(
    node: &Node,
    source: &str,
    out: &mut std::collections::HashMap<String, Vec<Vec<bool>>>,
) {
    collect_call_arg_guards_under(
        node,
        &mut Vec::new(),
        source,
        &PrecedingConditions::default(),
        out,
    );
}

/// [`collect_call_arg_guards`] carrying the walk's own ancestors, outermost
/// first, for [`call_arg_guards_in`].
fn collect_call_arg_guards_under<'a>(
    node: &Node<'a>,
    stack: &mut Vec<Node<'a>>,
    source: &str,
    conditions: &PrecedingConditions<'a>,
    out: &mut std::collections::HashMap<String, Vec<Vec<bool>>>,
) {
    if node.kind() == "call_expression" {
        if let Some(callee) = node.child_by_field_name("function") {
            if callee.kind() == "identifier" {
                let site = SiteAncestors::from_chain(*node, stack.iter().rev().copied().collect());
                out.entry(get_node_text(&callee, source).to_string())
                    .or_default()
                    .push(call_arg_guards_cached(&site, source, conditions));
            }
        }
    }
    stack.push(*node);
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_call_arg_guards_under(&child, stack, source, conditions, out);
    }
    stack.pop();
}

/// Peel parentheses and casts off a call argument, so `f((word_t)index)` reads
/// as passing `index`.
pub fn strip_arg_wrappers<'a>(node: &Node<'a>) -> Node<'a> {
    let mut current = strip_parens(node);
    while current.kind() == "cast_expression" {
        let Some(value) = current.child_by_field_name("value") else {
            break;
        };
        current = strip_parens(&value);
    }
    current
}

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

/// Every condition expression already evaluated when `site` executes.
///
/// Two relations, in this order: conditions *enclosing* `site` (innermost
/// first) and conditions of `if` statements *preceding* it in an ancestor
/// block. Returned as nodes rather than a bool so a caller can apply its own
/// predicate (a bound on a specific expression, a null test, a status code)
/// instead of [`condition_compares_var`].
pub fn dominating_conditions<'a>(site: &Node<'a>) -> Vec<Node<'a>> {
    #[cfg(test)]
    CONDITION_CLIMBS.with(|n| n.set(n.get() + 1));
    let mut conditions = enclosing_conditions(site);
    conditions.extend(preceding_if_conditions(site));
    conditions
}

#[cfg(test)]
thread_local! {
    /// How many times [`dominating_conditions`] read a site's ancestors for
    /// its conditions on this thread: a walk out of the site, as deep as it.
    static CONDITION_CLIMBS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// [`dominating_conditions`] walks on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_condition_climbs() -> usize {
    CONDITION_CLIMBS.with(|n| n.replace(0))
}

/// `site`'s ancestors, held so the questions in this module can walk outward
/// from it without a `Node::parent` call per level.
///
/// `parent()` is not a pointer hop: tree-sitter recovers it by descending from
/// the root, so a climb costs O(depth) per level and O(depth²) to the
/// function. An `else if` chain nests each arm inside the one before, so a
/// function's depth grows with its length and asking at every call site makes
/// it cubic. One descent from a root ([`SiteAncestors::new`]) or the stack of a
/// walk that is already descending ([`SiteAncestors::from_chain`]) gives the
/// same ancestors at O(depth) once.
///
/// The `_in` functions taking one answer exactly as their climbing namesakes
/// do; above the node the chain was built from they climb with `parent()`
/// like those.
#[derive(Debug, Clone)]
pub struct SiteAncestors<'a> {
    site: Node<'a>,
    /// `site`'s parent first, outward to the node the chain was built from.
    chain: Vec<Node<'a>>,
}

impl<'a> SiteAncestors<'a> {
    /// The ancestors of `site` from one descent of `root`, which holds it;
    /// `None` when it does not.
    pub fn new(root: &Node<'a>, site: &Node<'a>) -> Option<Self> {
        let mut chain = crate::utility::cert_c::ast_utils::ancestors_from_root(root, site)?;
        chain.reverse();
        if site.id() != root.id() {
            chain.push(*root);
        }
        Some(Self { site: *site, chain })
    }

    /// From ancestors the caller already holds, innermost first: `chain[0]`
    /// is `site`'s parent and each next node the parent of the one before.
    pub fn from_chain(site: Node<'a>, chain: Vec<Node<'a>>) -> Self {
        Self { site, chain }
    }

    /// The same for `child`, a child of this site.
    pub fn child(&self, child: Node<'a>) -> Self {
        let mut chain = Vec::with_capacity(self.chain.len() + 1);
        chain.push(self.site);
        chain.extend_from_slice(&self.chain);
        Self { site: child, chain }
    }

    /// The node these are the ancestors of.
    pub fn site(&self) -> Node<'a> {
        self.site
    }

    /// `site`'s ancestors innermost first: the held chain, then whatever lies
    /// above it by `parent()`, lazily.
    fn ancestors(&self) -> impl Iterator<Item = Node<'a>> + '_ {
        let top = self.chain.last().copied().unwrap_or(self.site);
        self.chain
            .iter()
            .copied()
            .chain(std::iter::successors(Some(top), |n| n.parent()).skip(1))
    }
}

/// `site`'s ancestors innermost first, from one descent from the tree's
/// root ([`ast_utils::ancestors`]). A lazy `parent()` climb costs O(depth)
/// a step, so even a climb that stops at the enclosing function was
/// O(depth²) from a site deep in an expression.
fn climb<'a>(site: &Node<'a>) -> impl Iterator<Item = Node<'a>> {
    ast_utils::ancestors(site)
}

/// [`dominating_conditions`] with the ancestors already in hand.
pub fn dominating_conditions_in<'a>(site: &SiteAncestors<'a>) -> Vec<Node<'a>> {
    let mut conditions: Vec<Node<'a>> = enclosing_conditions_from(&site.site, site.ancestors())
        .into_iter()
        .map(|(cond, _)| cond)
        .collect();
    conditions.extend(preceding_if_conditions_from(&site.site, site.ancestors()));
    conditions
}

/// [`dominating_conditions_in`], reading preceding conditions through
/// `conditions`.
pub fn dominating_conditions_cached<'a>(
    site: &SiteAncestors<'a>,
    conditions: &PrecedingConditions<'a>,
) -> Vec<Node<'a>> {
    let mut out: Vec<Node<'a>> = enclosing_conditions_from(&site.site, site.ancestors())
        .into_iter()
        .map(|(cond, _)| cond)
        .collect();
    out.extend(conditions.preceding(&site.site, site.ancestors()));
    out
}

/// [`dominating_conditions_with_branches_in`], reading preceding conditions
/// and their branches through `conditions`.
pub fn dominating_conditions_with_branches_cached<'a>(
    site: &SiteAncestors<'a>,
    conditions: &PrecedingConditions<'a>,
) -> Vec<(Node<'a>, Option<bool>)> {
    let at = site.site;
    let mut out: Vec<(Node<'a>, Option<bool>)> = enclosing_conditions_from(&at, site.ancestors())
        .into_iter()
        .map(|(cond, owner)| (cond, condition_branch_under(&owner, &at)))
        .collect();
    out.extend(
        conditions
            .preceding(&at, site.ancestors())
            .into_iter()
            .map(|cond| (cond, conditions.branch(&cond, &at))),
    );
    out
}

/// One block's block-level `if` conditions, each with the start byte of the
/// statement holding it, in statement order.
type BlockConditions<'a> = Rc<[(usize, Node<'a>)]>;

/// A condition's parent, with the parent's [`branch_past`].
type ConditionParent<'a> = (Node<'a>, Option<bool>);

/// What [`preceding_if_conditions_from`] reads at every site of a walk,
/// read once: each block's block-level `if` conditions, and for each
/// condition its parent and the questions asked of it.
///
/// Without it every site re-reads every statement before it in each
/// enclosing block, and climbs `parent()` twice per condition it finds for
/// the condition's branch, so a function of N guarded statements costs N²
/// statement reads and parent climbs. A site takes the prefix of its
/// block's list that precedes it, so the answers are the same.
///
/// Keyed by node id, so one value serves one tree and must not outlive it.
#[derive(Default)]
pub struct PrecedingConditions<'a> {
    /// Per block: `(start byte of the statement holding it, condition)` for
    /// every condition [`collect_block_level_if_conditions`] finds in the
    /// block's named children, in their order.
    by_block: RefCell<HashMap<usize, BlockConditions<'a>>>,
    /// Per condition: its parent, and that parent's [`branch_past`].
    parents: RefCell<HashMap<usize, Option<ConditionParent<'a>>>>,
    /// Per (condition, variable, kind): [`condition_compares_var`].
    compares: RefCell<HashMap<(usize, String, ComparisonKind), bool>>,
}

impl<'a> PrecedingConditions<'a> {
    fn block(&self, block: &Node<'a>) -> BlockConditions<'a> {
        if let Some(known) = self.by_block.borrow().get(&block.id()) {
            return known.clone();
        }
        #[cfg(test)]
        PRECEDING_BLOCK_READS.with(|n| n.set(n.get() + 1));
        let mut entries = Vec::new();
        let mut found = Vec::new();
        let mut cursor = block.walk();
        for stmt in block.named_children(&mut cursor) {
            collect_block_level_if_conditions(&stmt, &mut found);
            entries.extend(found.drain(..).map(|cond| (stmt.start_byte(), cond)));
        }
        let entries: BlockConditions<'a> = entries.into();
        self.by_block
            .borrow_mut()
            .insert(block.id(), entries.clone());
        entries
    }

    /// [`preceding_if_conditions_from`].
    fn preceding(
        &self,
        site: &Node<'a>,
        ancestors: impl Iterator<Item = Node<'a>>,
    ) -> Vec<Node<'a>> {
        let mut conditions = Vec::new();
        let mut current = *site;
        for parent in ancestors {
            if BLOCK_LIKE_KINDS.contains(&parent.kind()) {
                // The statements are in byte order, so the ones starting
                // before `current` are a prefix: where the scan of the
                // block's children stopped.
                let entries = self.block(&parent);
                let before = entries.partition_point(|&(start, _)| start < current.start_byte());
                conditions.extend(entries[..before].iter().map(|&(_, cond)| cond));
            }
            if parent.kind() == "function_definition" {
                break;
            }
            current = parent;
        }
        conditions
    }

    /// [`dominating_condition_branch`].
    fn branch(&self, cond: &Node<'a>, site: &Node<'a>) -> Option<bool> {
        let known = self.parents.borrow().get(&cond.id()).copied();
        let parent = known.unwrap_or_else(|| {
            let parent = cond.parent().map(|p| (p, branch_past(&p)));
            self.parents.borrow_mut().insert(cond.id(), parent);
            parent
        });
        let (parent, past) = parent?;
        condition_branch_under_with(&parent, site, || past)
    }

    /// [`condition_compares_var`].
    fn compares(&self, cond: &Node<'a>, var: &str, source: &str, kind: ComparisonKind) -> bool {
        let key = (cond.id(), var.to_string(), kind);
        if let Some(&known) = self.compares.borrow().get(&key) {
            return known;
        }
        let answer = condition_compares_var(cond, var, source, kind);
        self.compares.borrow_mut().insert(key, answer);
        answer
    }
}

#[cfg(test)]
thread_local! {
    /// How many blocks [`PrecedingConditions`] read the statements of on
    /// this thread.
    static PRECEDING_BLOCK_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many times [`branch_past`] read an `if` on this thread.
    static BRANCH_PAST_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// [`dominating_conditions_with_branches`] with the ancestors already in
/// hand. An enclosing condition's statement is one of those ancestors, so its
/// branch is read without the `parent()` call
/// [`dominating_condition_branch`] would make for it.
pub fn dominating_conditions_with_branches_in<'a>(
    site: &SiteAncestors<'a>,
) -> Vec<(Node<'a>, Option<bool>)> {
    let at = site.site;
    let mut out: Vec<(Node<'a>, Option<bool>)> = enclosing_conditions_from(&at, site.ancestors())
        .into_iter()
        .map(|(cond, owner)| (cond, condition_branch_under(&owner, &at)))
        .collect();
    out.extend(
        preceding_if_conditions_from(&at, site.ancestors())
            .into_iter()
            .map(|cond| {
                let branch = dominating_condition_branch(&cond, &at);
                (cond, branch)
            }),
    );
    out
}

/// [`dominating_conditions`] with each condition's
/// [`dominating_condition_branch`] for `site` resolved alongside it.
///
/// Both halves depend on the site's position only, so a caller with several
/// questions about one site -- one per argument of a call -- computes this
/// once. Walking up to the enclosing function costs a `Node::parent` per
/// level, and tree-sitter answers each of those by descending from the root,
/// so the walk is quadratic in nesting depth and worth not repeating.
pub fn dominating_conditions_with_branches<'a>(site: &Node<'a>) -> Vec<(Node<'a>, Option<bool>)> {
    dominating_conditions(site)
        .into_iter()
        .map(|cond| {
            let branch = dominating_condition_branch(&cond, site);
            (cond, branch)
        })
        .collect()
}

/// Conditions that govern `site` by enclosing it.
///
/// A `do`-`while` condition is deliberately excluded: it runs *after* the body,
/// so it establishes nothing on the first iteration.
fn enclosing_conditions<'a>(site: &Node<'a>) -> Vec<Node<'a>> {
    enclosing_conditions_from(site, climb(site))
        .into_iter()
        .map(|(cond, _)| cond)
        .collect()
}

/// [`enclosing_conditions`] over `site`'s `ancestors` (innermost first), each
/// condition paired with the ancestor it is a child of.
fn enclosing_conditions_from<'a>(
    site: &Node<'a>,
    ancestors: impl Iterator<Item = Node<'a>>,
) -> Vec<(Node<'a>, Node<'a>)> {
    let mut conditions = Vec::new();

    for parent in ancestors {
        match parent.kind() {
            // The condition holds throughout the body/branches. `else if` is
            // an `if_statement` inside an `else_clause`, so walking up from a
            // site in an else-if branch reaches that inner `if` first and the
            // outer one after — both are collected, which is what the
            // else-if-chain range tests (`if(c<128) … else if(c<65536) …`)
            // need.
            "if_statement"
            | "while_statement"
            | "for_statement"
            | "switch_statement"
            | "conditional_expression" => {
                if let Some(cond) = parent.child_by_field_name("condition") {
                    // A site inside the condition itself is not governed by it.
                    if !spans(&cond, site) {
                        conditions.push((cond, parent));
                    }
                }
            }
            // `<guard> && <expr>` / `<guard> || <expr>`: short-circuiting means
            // the left operand has been evaluated wherever the right one runs.
            "binary_expression" => {
                let is_logical = parent
                    .child_by_field_name("operator")
                    .map(|op| matches!(op.kind(), "&&" | "||"))
                    .unwrap_or(false);
                if is_logical {
                    if let (Some(left), Some(right)) = (
                        parent.child_by_field_name("left"),
                        parent.child_by_field_name("right"),
                    ) {
                        if spans(&right, site) {
                            conditions.push((left, parent));
                        }
                    }
                }
            }
            "function_definition" => break,
            _ => {}
        }
    }

    conditions
}

/// Conditions that are known **true** where `site` executes — an `if` or `?:`
/// branch it sits in the *consequence* of, a `while`/`for` body, and the left
/// operand of an `&&` whose right operand holds it.
///
/// Strictly narrower than [`dominating_conditions`], which also returns the
/// conditions of *preceding* `if` statements: those were evaluated, but nothing
/// says which way they went. Only the enclosing ones are facts here.
///
/// Being *evaluated* at `site` and being *true* at `site` are different
/// questions, and `enclosing_conditions` answers the first. Three of its
/// results are evaluated but NOT true here, so each is filtered out by
/// resolving [`dominating_condition_branch`] rather than by re-deriving the
/// position:
///
/// - the left operand of a `||`. Reaching the right operand means the left was
///   FALSE. Returning it as a fact let EXP34-C's
///   [`is_nonnull_by_correlated_exit_guard`] discharge a conjunct that had not
///   been established and drop a real possibly-null dereference — a
///   suppression that was not provable.
/// - an `else` branch's condition, which is false exactly where the branch runs.
/// - a `switch` condition, where the case label governs and not truthiness.
///
/// The `&&` case is legitimate and deliberately kept: there the left operand
/// really did evaluate true. The fix is the polarity, not the source.
pub fn conditions_known_true_at<'a>(site: &Node<'a>) -> Vec<Node<'a>> {
    enclosing_conditions(site)
        .into_iter()
        .filter(|cond| dominating_condition_branch(cond, site) == Some(true))
        .collect()
}

/// True when an earlier exit-guard proves `var` non-null at `site`, given the
/// conditions known true there.
///
/// The shape, which `null_state`'s per-variable lattice cannot express:
///
/// ```c
/// if (isIndex && (!pSchema || (pSchema->schemaFlags & LOADED) == 0))
///         return 1;                  /* guard exits */
/// ...
/// if (isIndex) {
///         ... sqliteHashFirst(&pSchema->idxHash) ...   /* pSchema is non-null */
/// }
/// ```
///
/// Reaching past the guard means `!(isIndex && (…))`. That alone says nothing
/// about `pSchema` — which is exactly why the sound join in an earlier fix reports
/// PossiblyNull here. But at a site where `isIndex` is *known true*, the
/// negation collapses to `!(!pSchema || …)`, i.e. `pSchema` non-null.
///
/// So: every conjunct of the guard except one must be known true at `site`, and
/// that remaining conjunct must be a disjunction one of whose terms asserts
/// `var` is null (`!var`, `var == NULL`, `0 == var`). Then `!guard` implies
/// `var != NULL` with no approximation. Anything less exact returns false.
///
/// Does NOT cover two shapes from the same cohort: a loop bound
/// discharging the other disjunct (`for (i = 0; i < n; i++)` proving `n != 0`
/// against a `(!items && n != 0)` guard), which needs integer reasoning; and
/// multi-guard case analysis (`!a && b`, `a && !b`, `!a && !b` in sequence),
/// which needs several guard negations conjoined.
pub fn is_nonnull_by_correlated_exit_guard(var: &str, site: &Node, source: &str) -> bool {
    // Unwrap parentheses on both sides before comparing: tree-sitter gives an
    // `if` statement's condition as the parenthesized_expression `( isIndex )`,
    // while the guard's own conjunct is the bare `isIndex`. `conjuncts` already
    // unwraps; this is the other half of the same normalization.
    // Every conjunct of a condition known true is itself known true, so
    // `if (f && g)` supplies both `f` and `g` -- otherwise a two-flag guard
    // matches nothing.
    let known_true: Vec<String> = conditions_known_true_at(site)
        .iter()
        .flat_map(|c| conjuncts(c))
        .map(|c| normalized_text(&c, source))
        .collect();
    if known_true.is_empty() {
        return false;
    }

    let site_start = site.start_byte();
    let mut current = *site;
    while let Some(parent) = current.parent() {
        if BLOCK_LIKE_KINDS.contains(&parent.kind()) {
            let mut cursor = parent.walk();
            for stmt in parent.named_children(&mut cursor) {
                if stmt.start_byte() >= current.start_byte() {
                    break;
                }
                if exit_guard_proves_nonnull(&stmt, var, &known_true, site_start, source) {
                    return true;
                }
            }
        }
        if parent.kind() == "function_definition" {
            break;
        }
        current = parent;
    }
    false
}

/// One preceding block-level statement, looking through preprocessor wrappers:
/// is it an `if` whose body always leaves, and whose negated condition proves
/// `var` non-null given `known_true`?
fn exit_guard_proves_nonnull(
    stmt: &Node,
    var: &str,
    known_true: &[String],
    site_start: usize,
    source: &str,
) -> bool {
    if BLOCK_LIKE_KINDS.contains(&stmt.kind()) && stmt.kind() != "compound_statement" {
        let mut cursor = stmt.walk();
        return stmt
            .named_children(&mut cursor)
            .any(|inner| exit_guard_proves_nonnull(&inner, var, known_true, site_start, source));
    }
    if stmt.kind() != "if_statement" || stmt.end_byte() > site_start {
        return false;
    }
    // An `else` means the guard is a branch, not a bail-out: falling past it
    // does not establish the negation on its own.
    if stmt.child_by_field_name("alternative").is_some() {
        return false;
    }
    let Some(consequence) = stmt.child_by_field_name("consequence") else {
        return false;
    };
    if !always_leaves(&consequence) {
        return false;
    }
    let Some(condition) = stmt.child_by_field_name("condition") else {
        return false;
    };

    let parts = conjuncts(&condition);
    if parts.len() < 2 {
        return false;
    }
    // Exactly one conjunct may be the null test; every other one must be a
    // fact at the site, or the negation does not distribute.
    parts.iter().enumerate().any(|(i, candidate)| {
        let others_all_known = parts
            .iter()
            .enumerate()
            .all(|(j, other)| i == j || known_true.contains(&normalized_text(other, source)));
        others_all_known && disjunct_asserts_null(candidate, var, source)
    })
}

/// Whether control leaving `node` normally is impossible — the statement, or
/// the last statement of the block, transfers control away.
fn always_leaves(node: &Node) -> bool {
    match node.kind() {
        "return_statement" | "goto_statement" | "break_statement" | "continue_statement" => true,
        "compound_statement" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .last()
                .is_some_and(|last| always_leaves(&last))
        }
        _ => false,
    }
}

/// Split an expression on `&&`, descending through parentheses: `a && (b
/// && c)` gives `a`, `b`, `c`, and an expression that is not a `&&` gives
/// itself, unwrapped of its parentheses.
pub fn conjuncts<'a>(node: &Node<'a>) -> Vec<Node<'a>> {
    split_logical(node, "&&")
}

/// Split an expression on `||`, descending through parentheses.
fn disjuncts<'a>(node: &Node<'a>) -> Vec<Node<'a>> {
    split_logical(node, "||")
}

fn split_logical<'a>(node: &Node<'a>, op: &str) -> Vec<Node<'a>> {
    let inner = unwrap_parens(node);
    if inner.kind() == "binary_expression"
        && inner
            .child_by_field_name("operator")
            .is_some_and(|o| o.kind() == op)
    {
        if let (Some(l), Some(r)) = (
            inner.child_by_field_name("left"),
            inner.child_by_field_name("right"),
        ) {
            let mut out = split_logical(&l, op);
            out.extend(split_logical(&r, op));
            return out;
        }
    }
    vec![inner]
}

fn unwrap_parens<'a>(node: &Node<'a>) -> Node<'a> {
    let mut n = *node;
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(inner) => n = inner,
            None => break,
        }
    }
    n
}

/// True when `expr` is a disjunction with at least one term asserting that
/// `var` IS null, so negating the whole thing yields `var != NULL`.
fn disjunct_asserts_null(expr: &Node, var: &str, source: &str) -> bool {
    disjuncts(expr)
        .iter()
        .any(|term| term_asserts_null(term, var, source))
}

/// `!var`, `var == NULL`, `var == 0`, and the reversed operand orders.
fn term_asserts_null(term: &Node, var: &str, source: &str) -> bool {
    let t = unwrap_parens(term);
    if t.kind() == "unary_expression" {
        let bang = t.child(0).map(|c| get_node_text(&c, source)) == Some("!");
        return bang
            && t.child_by_field_name("argument")
                .is_some_and(|a| a.kind() == "identifier" && get_node_text(&a, source) == var);
    }
    if t.kind() == "binary_expression" {
        let is_eq = t
            .child_by_field_name("operator")
            .is_some_and(|o| o.kind() == "==");
        if !is_eq {
            return false;
        }
        if let (Some(l), Some(r)) = (
            t.child_by_field_name("left"),
            t.child_by_field_name("right"),
        ) {
            let (lt, rt) = (get_node_text(&l, source), get_node_text(&r, source));
            let is_null = |s: &str| s == "NULL" || s == "0" || s == "nullptr";
            return (lt == var && is_null(rt)) || (rt == var && is_null(lt));
        }
    }
    false
}

/// Condition text with runs of whitespace collapsed, so two spellings of the
/// same condition compare equal across line breaks and indentation.
fn normalized_text(node: &Node, source: &str) -> String {
    get_node_text(node, source)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// True when `var` has been *dereferenced* by the time `site` executes — so
/// the program either already faulted or `var` is non-null here.
///
/// The dual of [`has_dominating_comparison`]: that one asks whether the code
/// checked a variable, this one asks whether the code already committed to it
/// being valid. A null test on a pointer with a dominating dereference is
/// dead-defensive code, and treating it as evidence of nullability is what let
/// hostap's `ieee802_1x_encapsulate_radius` — `sta->eapol_sm` in its first
/// statement, `if (sta && …)` 36 lines later — report a null dereference of
/// `sta` further down.
///
/// Counted as dominating: a dereference inside a condition that encloses
/// `site` (it was evaluated to get here), and one in a preceding block-level
/// `declaration` or `expression_statement`, or in the condition of a preceding
/// `if` chain. Deliberately NOT counted: a dereference in a preceding loop or
/// `if` *body*, or nested in a preceding `switch` — those may not have run.
/// Same AST approximation, and same caveats, as the rest of this module.
pub fn has_dominating_dereference(var: &str, site: &Node, source: &str) -> bool {
    has_dominating_dereference_from(var, site, source, || climb(site))
}

/// [`has_dominating_dereference`] with the ancestors already in hand.
pub fn has_dominating_dereference_in(var: &str, site: &SiteAncestors, source: &str) -> bool {
    has_dominating_dereference_from(var, &site.site, source, || site.ancestors())
}

fn has_dominating_dereference_from<'a, I: Iterator<Item = Node<'a>>>(
    var: &str,
    site: &Node<'a>,
    source: &str,
    ancestors: impl Fn() -> I,
) -> bool {
    if enclosing_conditions_from(site, ancestors())
        .iter()
        .any(|(cond, _)| subtree_dereferences_var(cond, var, source))
    {
        return true;
    }

    let mut current = *site;
    for parent in ancestors() {
        if BLOCK_LIKE_KINDS.contains(&parent.kind()) {
            let mut cursor = parent.walk();
            for stmt in parent.named_children(&mut cursor) {
                if stmt.start_byte() >= current.start_byte() {
                    break;
                }
                if preceding_statement_dereferences_var(&stmt, var, source) {
                    return true;
                }
            }
        }
        if parent.kind() == "function_definition" {
            break;
        }
        current = parent;
    }
    false
}

/// The write to `var` that every path to `site` executes last: a plain
/// `var = value;` statement, or a non-`static` `T *var = value;` declaration.
#[derive(Debug, Clone, Copy)]
pub struct DominatingAssignment<'a> {
    /// The `expression_statement` or `declaration` holding the write.
    pub statement: Node<'a>,
    /// The value assigned: the assignment's right operand or the initializer.
    pub value: Node<'a>,
}

/// The assignment to `var` that dominates `site` with no other write between
/// them, i.e. the value `var` holds when `site` executes, if the AST can say.
///
/// Walks outward from `site`. In each enclosing block (a `{}` body, a `case`,
/// or a preprocessor arm) the statements preceding the site are read nearest
/// first; the first plain `var = value;` statement or initialized declaration
/// of `var` is the answer. `None`, meaning "not known", when before reaching one:
///
/// * a preceding statement writes `var` any other way (inside an `if` or loop
///   body, `var += n`, `&var` handed to a callee, a condition's `(var = f())`);
/// * a label is crossed or passed, since a `goto` can enter below the write;
/// * a loop enclosing `site` but not the write also writes `var`, which
///   reaches `site` on the back edge;
/// * `var`'s declaration is reached with no initializer, or is `static`
///   (its initializer runs once, not on every path to `site`);
/// * the function's top is reached.
///
/// The question a whole-function "last write wins" table cannot answer:
/// `it = NULL; ... it = iter_init(); release(it);` passes the iterator, not
/// NULL, whatever order a flat walk visited the two writes in.
pub fn dominating_assignment<'a>(
    var: &str,
    site: &Node<'a>,
    source: &str,
    index: &WriteIndex,
) -> Option<DominatingAssignment<'a>> {
    dominating_assignment_from(var, site, source, index, climb(site))
}

/// [`dominating_assignment`] with the ancestors already in hand.
pub fn dominating_assignment_in<'a>(
    var: &str,
    site: &SiteAncestors<'a>,
    source: &str,
    index: &WriteIndex,
) -> Option<DominatingAssignment<'a>> {
    dominating_assignment_from(var, &site.site, source, index, site.ancestors())
}

/// [`dominating_assignment`] for a caller that also counts some statement
/// the index does not record as a write to `var` as setting its value:
/// `classify` is asked first of each straight-line statement preceding
/// `site`, and answers `Some(Some(_))` for the value that statement sets,
/// `Some(None)` when it leaves the value unknown, and `None` when the
/// statement is to be judged as [`dominating_assignment`] judges it.
/// FIO21-C counts `tmpnam(buf);` as writing the generated name into `buf`.
pub fn dominating_write<'a, T>(
    var: &str,
    site: &Node<'a>,
    source: &str,
    index: &WriteIndex,
    classify: impl Fn(&Node<'a>) -> Option<Option<T>>,
) -> Option<Dominating<'a, T>> {
    dominating_from(site, index, climb(site), var, false, |stmt| {
        classify(stmt)
            .map(|found| found.map(Dominating::Other))
            .or_else(|| assignment_of(stmt, var, source).map(|a| a.map(Dominating::Assignment)))
    })
}

/// What [`dominating_write`] found.
#[derive(Debug, Clone, Copy)]
pub enum Dominating<'a, T> {
    /// A plain assignment or initialized declaration, as
    /// [`dominating_assignment`] finds one.
    Assignment(DominatingAssignment<'a>),
    /// A statement the caller's `classify` recognized.
    Other(T),
}

fn dominating_assignment_from<'a>(
    var: &str,
    site: &Node<'a>,
    source: &str,
    index: &WriteIndex,
    ancestors: impl Iterator<Item = Node<'a>>,
) -> Option<DominatingAssignment<'a>> {
    dominating_from(site, index, ancestors, var, true, |stmt| {
        assignment_of(stmt, var, source)
    })
}

/// With `indexed`, `classify` must answer `None` of every statement that
/// neither declares `var` nor writes it as the index counts writes, as
/// [`assignment_of`] does: the preceding statements are then read only
/// where the index places a label, a write or a declaration of `var`, the
/// others being ones the walk would pass over, so a query costs what bears
/// on `var` rather than every statement before the site.
fn dominating_from<'a, T>(
    site: &Node<'a>,
    index: &WriteIndex,
    ancestors: impl Iterator<Item = Node<'a>>,
    var: &str,
    indexed: bool,
    classify: impl Fn(&Node<'a>) -> Option<Option<T>>,
) -> Option<T> {
    let mut loops: Vec<Node<'a>> = Vec::new();
    let mut current = *site;
    for parent in ancestors {
        match parent.kind() {
            "function_definition" | "labeled_statement" => return None,
            "for_statement" | "while_statement" | "do_statement" => loops.push(parent),
            _ => {}
        }
        // A `#else`/`#elif` arm's preceding siblings are the other arm.
        let is_alternative = parent.kind().starts_with("preproc_")
            && parent
                .child_by_field_name("alternative")
                .is_some_and(|alt| alt.id() == current.id());
        let straight_line = !is_alternative
            && (BLOCK_LIKE_KINDS.contains(&parent.kind()) || parent.kind() == "case_statement");
        let preceding: Box<dyn Iterator<Item = Node<'a>>> = if indexed {
            Box::new(index.children_bearing_on(&parent, current.start_byte(), var))
        } else {
            let mut preceding = Vec::new();
            let mut cursor = parent.walk();
            for child in parent.named_children(&mut cursor) {
                if child.start_byte() >= current.start_byte() {
                    break;
                }
                preceding.push(child);
            }
            Box::new(preceding.into_iter().rev())
        };
        for stmt in preceding {
            if index.label_within(&stmt) {
                return None;
            }
            if straight_line {
                match classify(&stmt) {
                    Some(Some(found)) => {
                        return loops
                            .iter()
                            .all(|l| !index.written_within(l, var))
                            .then_some(found);
                    }
                    Some(None) => return None,
                    None => {}
                }
            }
            if index.written_within(&stmt, var) {
                return None;
            }
        }
        current = parent;
    }
    None
}

/// Every label and every write to a variable in one function, found in a
/// single walk so `dominating_assignment` can ask "does this statement write
/// `var`" or "does it hold a label" of each preceding statement without
/// re-walking its subtree. Without it the cost per query grows with the code
/// before the site, which made a function's total quadratic in its size.
///
/// A write is what `var_written_within` counts: an assignment to the bare
/// identifier, `++`/`--` on it, or `&var`.
#[derive(Debug, Default)]
pub struct WriteIndex {
    /// Start byte of each `labeled_statement`, ascending.
    labels: Vec<usize>,
    /// Per variable, the byte range of each write, ascending by start.
    writes: std::collections::HashMap<String, Vec<(usize, usize)>>,
    /// Per variable, the start byte of each `declaration` declaring it,
    /// ascending.
    declarations: std::collections::HashMap<String, Vec<usize>>,
}

impl WriteIndex {
    /// Index `root` (a function body) and everything under it.
    pub fn new(root: &Node, source: &str) -> Self {
        let mut index = Self::default();
        let mut cursor = root.walk();
        'walk: loop {
            let node = cursor.node();
            index.record(&node, source);
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() || cursor.node().id() == root.id() {
                    break 'walk;
                }
            }
        }
        index
    }

    fn record(&mut self, node: &Node, source: &str) {
        let bare = |n: Option<Node>| {
            n.filter(|n| n.kind() == "identifier")
                .map(|n| get_node_text(&n, source).to_string())
        };
        let var = match node.kind() {
            "labeled_statement" => {
                self.labels.push(node.start_byte());
                return;
            }
            "declaration" => {
                let mut cursor = node.walk();
                for declarator in node.children_by_field_name("declarator", &mut cursor) {
                    if let Some(name) = declared_name(&declarator, source) {
                        let starts = self.declarations.entry(name.to_string()).or_default();
                        if starts.last() != Some(&node.start_byte()) {
                            starts.push(node.start_byte());
                        }
                    }
                }
                return;
            }
            "assignment_expression" => bare(node.child_by_field_name("left")),
            "update_expression" => bare(node.child_by_field_name("argument")),
            "pointer_expression"
                if node.child(0).map(|c| get_node_text(&c, source)) == Some("&") =>
            {
                bare(node.child_by_field_name("argument"))
            }
            _ => None,
        };
        if let Some(var) = var {
            self.writes
                .entry(var)
                .or_default()
                .push((node.start_byte(), node.end_byte()));
        }
    }

    /// The named children of `parent` that start before `before` and hold a
    /// label, a write of `var` or a declaration of it, nearest `before`
    /// first: the only ones of them [`dominating_from`] stops at when its
    /// `classify` is [`assignment_of`]. Found one at a time, so a walk that
    /// stops at the nearest reads no further.
    fn children_bearing_on<'s, 'a>(
        &'s self,
        parent: &Node<'a>,
        before: usize,
        var: &str,
    ) -> BearingChildren<'s, 'a> {
        let from = parent.start_byte();
        let labels = {
            let lo = self.labels.partition_point(|&l| l < from);
            let hi = self.labels.partition_point(|&l| l < before);
            &self.labels[lo..hi.max(lo)]
        };
        let writes = self.writes.get(var).map_or(&[][..], |writes| {
            let lo = writes.partition_point(|&(start, _)| start < from);
            let hi = writes.partition_point(|&(start, _)| start < before);
            &writes[lo..hi.max(lo)]
        });
        let declarations = self.declarations.get(var).map_or(&[][..], |starts| {
            let lo = starts.partition_point(|&p| p < from);
            let hi = starts.partition_point(|&p| p < before);
            &starts[lo..hi.max(lo)]
        });
        BearingChildren {
            parent: *parent,
            labels,
            writes,
            declarations,
        }
    }

    /// Whether `node` is, or contains, a labeled statement.
    fn label_within(&self, node: &Node) -> bool {
        let first = self.labels.partition_point(|&l| l < node.start_byte());
        self.labels.get(first).is_some_and(|&l| l < node.end_byte())
    }

    /// `var_written_within`, answered from the index.
    fn written_within(&self, node: &Node, var: &str) -> bool {
        let Some(writes) = self.writes.get(var) else {
            return false;
        };
        let first = writes.partition_point(|&(start, _)| start < node.start_byte());
        writes
            .get(first)
            .is_some_and(|&(start, end)| start < node.end_byte() && end <= node.end_byte())
    }
}

/// [`WriteIndex::children_bearing_on`]: the positions left to read, each
/// list ascending, read from its end.
struct BearingChildren<'s, 'a> {
    parent: Node<'a>,
    labels: &'s [usize],
    writes: &'s [(usize, usize)],
    declarations: &'s [usize],
}

impl<'a> Iterator for BearingChildren<'_, 'a> {
    type Item = Node<'a>;

    fn next(&mut self) -> Option<Node<'a>> {
        loop {
            let position = [
                self.labels.last().copied(),
                self.writes.last().map(|&(start, _)| start),
                self.declarations.last().copied(),
            ]
            .into_iter()
            .flatten()
            .max()?;
            // One byte, not an empty range: a node ending at `position`
            // would otherwise be found in place of the one starting there.
            let child = self
                .parent
                .descendant_for_byte_range(position, position + 1)
                .and_then(|mut node| loop {
                    match node.parent() {
                        Some(up) if up.id() == self.parent.id() => break Some(node),
                        Some(up) => node = up,
                        None => break None,
                    }
                })
                .filter(|child| child.is_named());
            // Every position from the child's start on is in it, or in an
            // unnamed token: none is read again.
            let past = child.map_or(position, |c| c.start_byte().min(position));
            self.labels = &self.labels[..self.labels.partition_point(|&l| l < past)];
            self.writes = &self.writes[..self.writes.partition_point(|&(start, _)| start < past)];
            self.declarations =
                &self.declarations[..self.declarations.partition_point(|&p| p < past)];
            if let Some(child) = child {
                return Some(child);
            }
        }
    }
}

/// How one block-level statement bears on `var`: `Some(Some(_))` when it is a
/// plain `var = value;` or a non-`static` initialized declaration of `var`,
/// `Some(None)` when it declares `var` otherwise (no initializer, or
/// `static`), `None` when it is neither.
fn assignment_of<'a>(
    stmt: &Node<'a>,
    var: &str,
    source: &str,
) -> Option<Option<DominatingAssignment<'a>>> {
    match stmt.kind() {
        "expression_statement" => {
            let expr = stmt.named_child(0)?;
            let is_plain = expr.kind() == "assignment_expression"
                && expr
                    .child_by_field_name("operator")
                    .is_some_and(|op| get_node_text(&op, source) == "=");
            let left = expr.child_by_field_name("left")?;
            if !is_plain || left.kind() != "identifier" || get_node_text(&left, source) != var {
                return None;
            }
            Some(Some(DominatingAssignment {
                statement: *stmt,
                value: expr.child_by_field_name("right")?,
            }))
        }
        "declaration" => {
            let mut cursor = stmt.walk();
            let declarator = stmt
                .children_by_field_name("declarator", &mut cursor)
                .find(|d| declared_name(d, source) == Some(var))?;
            let mut cursor = stmt.walk();
            let is_static = stmt.named_children(&mut cursor).any(|c| {
                c.kind() == "storage_class_specifier" && get_node_text(&c, source) == "static"
            });
            let value = (declarator.kind() == "init_declarator")
                .then(|| declarator.child_by_field_name("value"))
                .flatten();
            Some(match value {
                Some(value) if !is_static => Some(DominatingAssignment {
                    statement: *stmt,
                    value,
                }),
                _ => None,
            })
        }
        _ => None,
    }
}

/// The identifier a declarator binds, through `init_declarator`, pointer,
/// array, function and parenthesized wrappers.
fn declared_name<'s>(declarator: &Node, source: &'s str) -> Option<&'s str> {
    let mut node = *declarator;
    loop {
        if node.kind() == "identifier" {
            return node.utf8_text(source.as_bytes()).ok();
        }
        node = match node.child_by_field_name("declarator") {
            Some(inner) => inner,
            None => {
                let mut cursor = node.walk();
                let inner = node.named_children(&mut cursor).next()?;
                if node.kind() != "parenthesized_declarator" {
                    return None;
                }
                inner
            }
        };
    }
}

/// One preceding block-level statement: does it dereference `var` on every
/// path through it? Looks through preprocessor wrappers the same way
/// `collect_block_level_if_conditions` does.
fn preceding_statement_dereferences_var(stmt: &Node, var: &str, source: &str) -> bool {
    if BLOCK_LIKE_KINDS.contains(&stmt.kind()) && stmt.kind() != "compound_statement" {
        let mut cursor = stmt.walk();
        return stmt
            .named_children(&mut cursor)
            .any(|inner| preceding_statement_dereferences_var(&inner, var, source));
    }
    match stmt.kind() {
        // Straight-line code: whatever it dereferences, it dereferenced.
        "declaration" | "expression_statement" | "return_statement" => {
            subtree_dereferences_var(stmt, var, source)
        }
        // Only the conditions run unconditionally; the branch bodies do not.
        "if_statement" => {
            let mut conditions = Vec::new();
            collect_if_chain_conditions(stmt, &mut conditions);
            conditions
                .iter()
                .any(|cond| subtree_dereferences_var(cond, var, source))
        }
        _ => false,
    }
}

/// Whether `node`'s subtree contains a dereference of `var` — `var->f`, `*var`
/// or `var[i]`. `var.f` is not one: it needs no valid pointer.
fn subtree_dereferences_var(node: &Node, var: &str, source: &str) -> bool {
    query::find_descendants_of_kinds(
        *node,
        &[
            "field_expression",
            "pointer_expression",
            "subscript_expression",
        ],
    )
    .iter()
    .any(|n| {
        let base = match n.kind() {
            "field_expression" => {
                let arrow = n
                    .child_by_field_name("operator")
                    .is_some_and(|op| get_node_text(&op, source) == "->");
                if !arrow {
                    return false;
                }
                n.child_by_field_name("argument")
            }
            "pointer_expression" => {
                if n.child(0).map(|c| get_node_text(&c, source)) != Some("*") {
                    return false;
                }
                n.child_by_field_name("argument")
            }
            _ => n.child_by_field_name("argument"),
        };
        base.is_some_and(|b| b.kind() == "identifier" && get_node_text(&b, source) == var)
    })
}

/// Node kinds whose children are statements at the enclosing block's level.
///
/// The preprocessor wrappers are here because aurora-lint does not preprocess: a
/// `#ifdef`-guarded region keeps its own AST node, so the statements inside it
/// are one level deeper than they will be after preprocessing. Treating them
/// as block-level is what lets a guard and the arithmetic it protects be seen
/// as siblings when both live inside the same `#if` (hostap's
/// `eloop_wait_for_read_sock` has `if (sock < 0) return;` and
/// `select(sock + 1, …)` inside one `#if defined(CONFIG_ELOOP_SELECT)`). It
/// also means a guard from a *branch that will not be compiled* can be
/// credited — the same approximation every other preproc-descending rule here
/// makes, and the conservative direction for a guard search.
const BLOCK_LIKE_KINDS: &[&str] = &[
    "compound_statement",
    "preproc_if",
    "preproc_ifdef",
    "preproc_else",
    "preproc_elif",
];

/// Conditions of `if` statements that precede `site` in one of its ancestor
/// blocks.
///
/// Only `if` statements count, and only at block level. A guard nested inside
/// a preceding `if`'s own body does not reach `site`, and a preceding loop's
/// condition is false by the time the loop exits — neither is validation.
fn preceding_if_conditions<'a>(site: &Node<'a>) -> Vec<Node<'a>> {
    preceding_if_conditions_from(site, climb(site))
}

/// [`preceding_if_conditions`] over `site`'s `ancestors`, innermost first.
fn preceding_if_conditions_from<'a>(
    site: &Node<'a>,
    ancestors: impl Iterator<Item = Node<'a>>,
) -> Vec<Node<'a>> {
    let mut conditions = Vec::new();
    let mut current = *site;

    for parent in ancestors {
        if BLOCK_LIKE_KINDS.contains(&parent.kind()) {
            let mut cursor = parent.walk();
            for stmt in parent.named_children(&mut cursor) {
                if stmt.start_byte() >= current.start_byte() {
                    break;
                }
                collect_block_level_if_conditions(&stmt, &mut conditions);
            }
        }
        if parent.kind() == "function_definition" {
            break;
        }
        current = parent;
    }

    conditions
}

/// Collect from one preceding block-level statement, looking through
/// preprocessor wrappers to the statements they hold.
fn collect_block_level_if_conditions<'a>(stmt: &Node<'a>, out: &mut Vec<Node<'a>>) {
    if BLOCK_LIKE_KINDS.contains(&stmt.kind()) && stmt.kind() != "compound_statement" {
        let mut cursor = stmt.walk();
        for inner in stmt.named_children(&mut cursor) {
            collect_block_level_if_conditions(&inner, out);
        }
        return;
    }
    collect_if_chain_conditions(stmt, out);
}

/// Push the condition of `stmt` and of every `else if` chained onto it — all of
/// them are evaluated before control leaves the statement.
fn collect_if_chain_conditions<'a>(stmt: &Node<'a>, out: &mut Vec<Node<'a>>) {
    let mut current = *stmt;
    loop {
        if current.kind() != "if_statement" {
            return;
        }
        if let Some(cond) = current.child_by_field_name("condition") {
            out.push(cond);
        }
        let alternative = match current.child_by_field_name("alternative") {
            Some(a) => a,
            None => return,
        };
        // Tree-sitter wraps `else` in an `else_clause`; an `else if` is an
        // `if_statement` inside it.
        current = if alternative.kind() == "else_clause" {
            let mut cursor = alternative.walk();
            let inner = alternative
                .named_children(&mut cursor)
                .find(|c| c.kind() == "if_statement");
            match inner {
                Some(inner) => inner,
                None => return,
            }
        } else {
            alternative
        };
    }
}

/// True when `condition` tests `var`'s value somewhere inside it.
///
/// Operand order does not matter, and the variable may sit at any depth inside
/// an operand — `x > SIZE_MAX - n` and `p->len < n` both count. `!var` is read
/// as `var == 0`.
pub fn condition_compares_var(
    condition: &Node,
    var: &str,
    source: &str,
    kind: ComparisonKind,
) -> bool {
    let operator = condition
        .child_by_field_name("operator")
        .map(|op| op.kind())
        .unwrap_or("");
    let is_test = match condition.kind() {
        "binary_expression" => {
            ORDERING_OPERATORS.contains(&operator)
                || (matches!(operator, "==" | "!=")
                    && (kind == ComparisonKind::Any || equality_bounds_var(condition, var, source)))
        }
        "unary_expression" => operator == "!",
        _ => false,
    };
    if is_test && mentions_var(condition, var, source) {
        return true;
    }

    let mut cursor = condition.walk();
    let any_child_compares = condition
        .named_children(&mut cursor)
        .any(|child| condition_compares_var(&child, var, source, kind));
    any_child_compares
}

/// Whether `condition`, known to have evaluated to `known_true`, rules out
/// zero for any expression in `exprs`.
///
/// This is the zero-flavoured sibling of [`condition_compares_var`]: that one
/// asks whether a variable was *tested*, this one asks what the test *proved*,
/// which needs the branch the caller got from
/// [`dominating_condition_branch`]. `exprs` are matched on whitespace-stripped
/// source text (outer parentheses peeled), so a caller can ask about a field
/// access or a call the same way as about a plain variable.
///
/// The condition is decomposed by truth value: a true `&&` makes every conjunct
/// a fact and a false `||` makes every disjunct false, `!` flips the truth,
/// and parentheses are transparent. A leaf is either the expression itself
/// (truthy when true) or a comparison of it against a constant `c` that
/// [`try_evaluate_expr`] can resolve; with the operator flipped to put the
/// expression on the left and negated when the leaf is known false, it
/// excludes zero exactly when `x != 0`, `x == c` with `c != 0`, `x > c` with
/// `c >= 0`, `x >= c` with `c >= 1`, `x < c` with `c <= 0`, or `x <= c` with
/// `c <= -1`. Nothing is inferred from a comparison against something
/// non-constant, or from a true `||` / false `&&`, which prove nothing about
/// any single term.
pub fn condition_excludes_zero(
    condition: &Node,
    exprs: &[String],
    known_true: bool,
    source: &str,
    macros: &MacroConstantMap,
) -> bool {
    let cond = unwrap_parens(condition);
    match cond.kind() {
        "binary_expression" => {
            let Some(op) = cond.child_by_field_name("operator").map(|o| o.kind()) else {
                return false;
            };
            let (Some(left), Some(right)) = (
                cond.child_by_field_name("left"),
                cond.child_by_field_name("right"),
            ) else {
                return false;
            };
            match op {
                "&&" if known_true => {
                    condition_excludes_zero(&left, exprs, true, source, macros)
                        || condition_excludes_zero(&right, exprs, true, source, macros)
                }
                "||" if !known_true => {
                    condition_excludes_zero(&left, exprs, false, source, macros)
                        || condition_excludes_zero(&right, exprs, false, source, macros)
                }
                "&&" | "||" => false,
                "==" | "!=" | "<" | "<=" | ">" | ">=" => {
                    comparison_excludes_zero(op, &left, &right, exprs, known_true, source, macros)
                }
                _ => false,
            }
        }
        "unary_expression" => {
            let is_not = cond
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "!");
            match cond.child_by_field_name("argument") {
                Some(arg) if is_not => {
                    condition_excludes_zero(&arg, exprs, !known_true, source, macros)
                }
                _ => false,
            }
        }
        // The expression itself as the whole condition: truthy means non-zero.
        _ => known_true && exprs.iter().any(|e| e == &squeeze_text(&cond, source)),
    }
}

/// One relational leaf of [`condition_excludes_zero`]: `left OP right` with the
/// given truth value, where one side is an expression of interest and the
/// other a resolvable integer constant.
fn comparison_excludes_zero(
    op: &str,
    left: &Node,
    right: &Node,
    exprs: &[String],
    known_true: bool,
    source: &str,
    macros: &MacroConstantMap,
) -> bool {
    let left_is_expr = exprs.iter().any(|e| e == &squeeze_text(left, source));
    let right_is_expr = exprs.iter().any(|e| e == &squeeze_text(right, source));
    // Normalise to `x OP c`: flip the operator when the expression is on the
    // right (`0 < x` is `x > 0`), and give up when it is on both sides or
    // neither.
    let (op, constant) = match (left_is_expr, right_is_expr) {
        (true, false) => (op, right),
        (false, true) => (
            match op {
                "<" => ">",
                "<=" => ">=",
                ">" => "<",
                ">=" => "<=",
                other => other,
            },
            left,
        ),
        _ => return false,
    };
    let Some(c) = try_evaluate_expr(constant, source, macros) else {
        return false;
    };
    // A leaf known false is its own negation.
    let op = if known_true {
        op
    } else {
        match op {
            "==" => "!=",
            "!=" => "==",
            "<" => ">=",
            "<=" => ">",
            ">" => "<=",
            ">=" => "<",
            other => other,
        }
    };
    match op {
        "!=" => c == 0,
        "==" => c != 0,
        ">" => c >= 0,
        ">=" => c >= 1,
        "<" => c <= 0,
        "<=" => c <= -1,
        _ => false,
    }
}

/// The exclusive upper bound that `condition`, known to have evaluated to
/// `known_true`, proves for `var`: `Some(b)` means `var < b` holds wherever
/// that truth value does.
///
/// The bounds-flavoured sibling of [`condition_excludes_zero`], for the
/// question a bounds rule asks of an early-return guard: after
/// `if (res < 0 || (size_t) res >= sizeof(buf)) return -1;` control that
/// reaches the next statement saw the condition FALSE, so both disjuncts are
/// false and `res < sizeof(buf)`. The decomposition is the same: a true `&&`
/// or a false `||` makes each side a fact (the tighter bound wins), `!` flips
/// the truth, parentheses and casts are transparent -- `(size_t) res` is
/// still a test of `res`. A leaf is `var OP c`, either operand order, with
/// `c` resolved by the caller's `eval`, which is how a rule supplies what it
/// alone knows (`sizeof(buf)` for the very array being indexed). Known true,
/// `<` proves `c` and `<=` and `==` prove `c + 1`; known false, `>=` proves
/// `c` and `>` proves `c + 1`. A true `||`, a false `&&`, a lower-bound test
/// and an unresolved `c` prove no upper bound.
///
/// `var` says whether an identifier occurrence is the variable asked about:
/// [`binds_as`] decides it by the declaration the occurrence resolves to, so
/// a test of a shadowed `d` in an outer block bounds nothing of the inner
/// `d` (ADR-0006).
///
/// This says what the condition proved at the moment it was evaluated. Whether
/// `var` still holds that value at the site is the caller's question -- see
/// ARR30-C's reassignment check for the shape it takes.
pub fn condition_upper_bound(
    condition: &Node,
    var: &dyn Fn(&Node) -> bool,
    known_true: bool,
    source: &str,
    eval: &dyn Fn(&Node) -> Option<i64>,
) -> Option<i64> {
    let cond = unwrap_parens(condition);
    match cond.kind() {
        "binary_expression" => {
            let op = cond.child_by_field_name("operator")?.kind();
            let left = cond.child_by_field_name("left")?;
            let right = cond.child_by_field_name("right")?;
            match op {
                "&&" if known_true => tighter(
                    condition_upper_bound(&left, var, true, source, eval),
                    condition_upper_bound(&right, var, true, source, eval),
                ),
                "||" if !known_true => tighter(
                    condition_upper_bound(&left, var, false, source, eval),
                    condition_upper_bound(&right, var, false, source, eval),
                ),
                "&&" | "||" => None,
                "==" | "<" | "<=" | ">" | ">=" => {
                    comparison_upper_bound(op, &left, &right, var, known_true, eval)
                }
                _ => None,
            }
        }
        "unary_expression" => {
            let is_not = cond
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "!");
            let arg = cond.child_by_field_name("argument")?;
            is_not
                .then(|| condition_upper_bound(&arg, var, !known_true, source, eval))
                .flatten()
        }
        _ => None,
    }
}

/// The smaller of two optional bounds; either alone when the other is absent.
fn tighter(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    }
}

/// One relational leaf of [`condition_upper_bound`].
fn comparison_upper_bound(
    op: &str,
    left: &Node,
    right: &Node,
    var: &dyn Fn(&Node) -> bool,
    known_true: bool,
    eval: &dyn Fn(&Node) -> Option<i64>,
) -> Option<i64> {
    let is_var = |n: &Node| var(&strip_arg_wrappers(n));
    let (op, constant) = match (is_var(left), is_var(right)) {
        (true, false) => (op, right),
        (false, true) => (
            match op {
                "<" => ">",
                "<=" => ">=",
                ">" => "<",
                ">=" => "<=",
                other => other,
            },
            left,
        ),
        _ => return None,
    };
    let c = eval(constant)?;
    match (op, known_true) {
        ("<", true) | (">=", false) => Some(c),
        ("<=", true) | ("==", true) | (">", false) => c.checked_add(1),
        _ => None,
    }
}

/// Whether an identifier occurrence names the same variable as `site`, an
/// occurrence of it, as [`result_checks::same_lvalue`] decides: the same
/// spelling resolving to the same declarator, or, where neither resolves (a
/// name a macro or an unread header declares), the same spelling. One that
/// resolves never matches one that does not. The predicate
/// [`condition_upper_bound`] and [`condition_lower_bound`] take for `var`.
///
/// [`result_checks::same_lvalue`]: crate::utility::cert_c::result_checks::same_lvalue
pub fn binds_as<'t>(site: &Node<'t>, source: &'t str) -> impl Fn(&Node) -> bool + 't {
    let site = *site;
    move |n: &Node| {
        n.kind() == "identifier"
            && crate::utility::cert_c::result_checks::same_lvalue(&site, n, source)
    }
}

/// The inclusive lower bound that `condition`, known to have evaluated to
/// `known_true`, proves for `var`: `Some(b)` means `var >= b` holds wherever
/// that truth value does.
///
/// The mirror of [`condition_upper_bound`], decomposed the same way: a true
/// `&&` or a false `||` makes each side a fact (the higher bound wins), `!`
/// flips the truth, parentheses are transparent. A leaf is `var OP c`,
/// either operand order, `c` resolved by `eval`. Known true, `>=` and `==`
/// prove `c` and `>` proves `c + 1`; known false, `<` proves `c` and `<=`
/// proves `c + 1`.
///
/// A cast is transparent to the upper-bound reading but not to this one:
/// `(short) n > 0` says nothing of `n`'s sign. One kind of cast does prove a
/// lower bound: where `unsigned_view` says the operand converts `var` to an
/// unsigned type at least as wide as `var`'s own, any upper bound the leaf
/// proves (`(unsigned) n < 10`) also proves `n >= 0`, since a negative `n`
/// converts to a value above every bound a signed `n` could meet. The
/// caller owns the width test: a narrower type wraps a negative value back
/// into range (`(unsigned char) -250` is 6).
pub fn condition_lower_bound(
    condition: &Node,
    var: &dyn Fn(&Node) -> bool,
    known_true: bool,
    source: &str,
    eval: &dyn Fn(&Node) -> Option<i64>,
    unsigned_view: &dyn Fn(&Node) -> bool,
) -> Option<i64> {
    let cond = unwrap_parens(condition);
    let higher = |a: Option<i64>, b: Option<i64>| match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, None) => a,
        (None, b) => b,
    };
    match cond.kind() {
        "binary_expression" => {
            let op = cond.child_by_field_name("operator")?.kind();
            let left = cond.child_by_field_name("left")?;
            let right = cond.child_by_field_name("right")?;
            let side = |n: &Node, truth: bool| {
                condition_lower_bound(n, var, truth, source, eval, unsigned_view)
            };
            match op {
                "&&" if known_true => higher(side(&left, true), side(&right, true)),
                "||" if !known_true => higher(side(&left, false), side(&right, false)),
                "&&" | "||" => None,
                "==" | "<" | "<=" | ">" | ">=" => {
                    let is_var = |n: &Node| var(&strip_parens(n));
                    let (op, constant) = match (is_var(&left), is_var(&right)) {
                        (true, false) => (op, right),
                        (false, true) => (
                            match op {
                                "<" => ">",
                                "<=" => ">=",
                                ">" => "<",
                                ">=" => "<=",
                                other => other,
                            },
                            left,
                        ),
                        _ => {
                            let unsigned_of_var = |n: &Node| {
                                let n = strip_parens(n);
                                unsigned_view(&n) && var(&strip_arg_wrappers(&n))
                            };
                            return (unsigned_of_var(&left) || unsigned_of_var(&right))
                                .then(|| {
                                    comparison_upper_bound(op, &left, &right, var, known_true, eval)
                                })
                                .flatten()
                                .map(|_| 0);
                        }
                    };
                    let c = eval(&constant)?;
                    match (op, known_true) {
                        (">=", true) | ("==", true) | ("<", false) => Some(c),
                        (">", true) | ("<=", false) => c.checked_add(1),
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        "unary_expression" => {
            let is_not = cond
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "!");
            let arg = cond.child_by_field_name("argument")?;
            is_not
                .then(|| condition_lower_bound(&arg, var, !known_true, source, eval, unsigned_view))
                .flatten()
        }
        _ => None,
    }
}

/// Whether `condition`, known to have evaluated to `known_true`, proves that
/// `var` is not one value: `compare` says how an operand compares with that
/// value (`Some(Equal)` for an operand that is it, `None` for one it cannot
/// place).
///
/// Decomposed as [`condition_lower_bound`] is: a true `&&` or a false `||`
/// makes each side a fact (either one is enough), `!` flips the truth, and
/// parentheses are transparent, casts not. A leaf is `var OP c`, either
/// operand order, read with the operator negated when the leaf is known
/// false. `!=` the value, `==` another value, `>` the value or more, `>=`
/// more than it, `<` the value or less and `<=` less than it prove it, so
/// the early exit `if (x == INT_MIN) return;` and the conjunct
/// `x > INT_MIN &&` both do.
///
/// A leaf counts only where `signed_comparison` says the comparison is
/// performed in a signed type that holds `var`. One the usual arithmetic
/// conversions perform in an unsigned type (`x >= 0u`, `x > 5U`) converts
/// a negative `var` to a large value first (C11 6.3.1.8), so it is true
/// for the most negative one too. The caller owns the type test.
pub fn condition_excludes_value(
    condition: &Node,
    var: &dyn Fn(&Node) -> bool,
    known_true: bool,
    source: &str,
    compare: &dyn Fn(&Node) -> Option<std::cmp::Ordering>,
    signed_comparison: &dyn Fn(&Node) -> bool,
) -> bool {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let cond = unwrap_parens(condition);
    match cond.kind() {
        "binary_expression" => {
            let Some(op) = cond.child_by_field_name("operator").map(|o| o.kind()) else {
                return false;
            };
            let (Some(left), Some(right)) = (
                cond.child_by_field_name("left"),
                cond.child_by_field_name("right"),
            ) else {
                return false;
            };
            let side = |n: &Node, truth: bool| {
                condition_excludes_value(n, var, truth, source, compare, signed_comparison)
            };
            match op {
                "&&" if known_true => side(&left, true) || side(&right, true),
                "||" if !known_true => side(&left, false) || side(&right, false),
                "==" | "!=" | "<" | "<=" | ">" | ">=" => {
                    let is_var = |n: &Node| var(&strip_parens(n));
                    let (op, constant) = match (is_var(&left), is_var(&right)) {
                        (true, false) => (op, right),
                        (false, true) => (
                            match op {
                                "<" => ">",
                                "<=" => ">=",
                                ">" => "<",
                                ">=" => "<=",
                                other => other,
                            },
                            left,
                        ),
                        _ => return false,
                    };
                    if !signed_comparison(&cond) {
                        return false;
                    }
                    let op = if known_true {
                        op
                    } else {
                        match op {
                            "==" => "!=",
                            "!=" => "==",
                            "<" => ">=",
                            "<=" => ">",
                            ">" => "<=",
                            _ => "<",
                        }
                    };
                    let Some(order) = compare(&strip_parens(&constant)) else {
                        return false;
                    };
                    match op {
                        "!=" => order == Equal,
                        "==" => order != Equal,
                        ">" => order != Less,
                        ">=" => order == Greater,
                        "<" => order != Greater,
                        _ => order == Less,
                    }
                }
                _ => false,
            }
        }
        "unary_expression" => {
            let is_not = cond
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "!");
            is_not
                && cond.child_by_field_name("argument").is_some_and(|arg| {
                    condition_excludes_value(
                        &arg,
                        var,
                        !known_true,
                        source,
                        compare,
                        signed_comparison,
                    )
                })
        }
        _ => false,
    }
}

/// `node`'s source text with every whitespace character removed and any
/// outer parentheses peeled -- the spelling [`condition_excludes_zero`]
/// matches its `exprs` against, so `( a - b )` and `a-b` compare equal.
pub fn squeeze_text(node: &Node, source: &str) -> String {
    let inner = unwrap_parens(node);
    get_node_text(&inner, source)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// For an `==`/`!=` test mentioning `var`, whether the *other* operand is a
/// value whose exclusion actually bounds `var`: zero, or an integer limit.
fn equality_bounds_var(comparison: &Node, var: &str, source: &str) -> bool {
    let (Some(left), Some(right)) = (
        comparison.child_by_field_name("left"),
        comparison.child_by_field_name("right"),
    ) else {
        return false;
    };
    // Whichever side is not the variable is the value being excluded. If both
    // sides mention it the test is between two expressions of `var`, which
    // bounds nothing.
    let other = match (
        mentions_var(&left, var, source),
        mentions_var(&right, var, source),
    ) {
        (true, false) => right,
        (false, true) => left,
        _ => return false,
    };
    let text = get_node_text(&other, source).trim();
    is_zero_literal(text) || is_integer_limit_name(text)
}

fn is_zero_literal(text: &str) -> bool {
    matches!(
        text,
        "0" | "0x0" | "0X0" | "0u" | "0U" | "0L" | "0l" | "0UL" | "0ul"
    )
}

/// Names that spell an integer type's extreme value.
///
/// Deliberately shape-matched rather than a fixed list, so a project's own
/// spelling is covered -- sqlite writes `SMALLEST_INT32`/`LARGEST_INT32` for
/// what `<limits.h>` calls `INT32_MIN`/`INT32_MAX`. Anchored at the token
/// edges so an ordinary constant that merely contains the letters (say a
/// `MAX_RETRIES_MINIMUM_BACKOFF`) is not mistaken for one.
fn is_integer_limit_name(text: &str) -> bool {
    if text.contains(char::is_lowercase) {
        return false;
    }
    text.ends_with("_MIN")
        || text.ends_with("_MAX")
        || text.starts_with("SMALLEST_")
        || text.starts_with("LARGEST_")
}

/// True when a condition already evaluated at `site` bounds one of the
/// variables appearing in `expr` against an integer limit — `n > SIZE_MAX /
/// sizeof(T)`, `count >= UINT_MAX - len`, `a > INT_MAX / b`.
///
/// This is the overflow-guard question INT30-C and INT32-C each answered with
/// a text search for one canonical spelling. Those searches required the
/// literal `" / "` and `" > "` *with surrounding spaces*, so the very idiom
/// they exist to honour slipped past whenever it was written
/// `SIZE_MAX/sizeof(x)`, and they scanned ancestor statements only, missing an
/// `&&` conjunct or a preceding `if`.
///
/// Requiring a limit name in the condition keeps this far narrower than
/// [`has_dominating_comparison`] alone: an ordinary `if (n < 5)` bounds `n`
/// but is not read here as an overflow guard.
pub fn has_dominating_limit_guard(expr: &Node, site: &Node, source: &str) -> bool {
    let limit_conditions: Vec<Node> = dominating_conditions(site)
        .into_iter()
        .filter(|cond| condition_mentions_integer_limit(cond, source))
        .collect();
    limit_guard_among(expr, &limit_conditions, source)
}

/// [`has_dominating_limit_guard`] for a caller that has the governing
/// conditions which name an integer limit ([`mentions_integer_limit`]) in
/// hand, e.g. carried down a walk ([`governing_condition`],
/// [`block_level_if_conditions`]): `expr`'s variables are read only when
/// there is one. The same answer.
pub fn limit_guard_among(expr: &Node, limit_conditions: &[Node], source: &str) -> bool {
    if limit_conditions.is_empty() {
        return false;
    }
    let vars = expression_variables(expr, source);
    limit_conditions.iter().any(|cond| {
        vars.iter().any(|v| {
            condition_compares_var(cond, v, source, ComparisonKind::OrderingOrExtremeEquality)
        })
    })
}

/// Whether `node` is an identifier naming an integer type's extreme value:
/// what [`has_dominating_limit_guard`] requires a condition to hold
/// somewhere, as a predicate on one node.
pub fn mentions_integer_limit(node: &Node, source: &str) -> bool {
    node.kind() == "identifier"
        && node
            .utf8_text(source.as_bytes())
            .is_ok_and(|text| is_integer_limit_name(text.trim()))
}

/// The condition `parent` governs every non-empty site under its child
/// `child` with, as [`dominating_conditions`] reads its ancestors: the
/// condition of an `if`, loop, `switch` or `?:` for any child but the
/// condition itself, and the left operand of `&&`/`||` for its right
/// operand. A walk that carries these down, starting afresh below each
/// function definition, holds what [`dominating_conditions`] climbs for.
pub fn governing_condition<'a>(parent: &Node<'a>, child: &Node<'a>) -> Option<Node<'a>> {
    match parent.kind() {
        "if_statement"
        | "while_statement"
        | "for_statement"
        | "switch_statement"
        | "conditional_expression" => parent
            .child_by_field_name("condition")
            .filter(|cond| !spans(cond, child)),
        "binary_expression" => {
            let is_logical = parent
                .child_by_field_name("operator")
                .map(|op| matches!(op.kind(), "&&" | "||"))
                .unwrap_or(false);
            let right = parent.child_by_field_name("right")?;
            if is_logical && spans(&right, child) {
                parent.child_by_field_name("left")
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Whether [`dominating_conditions`] reads the earlier statements of a
/// `kind` node for `if` conditions that held on the way past them.
pub fn is_block_like(kind: &str) -> bool {
    BLOCK_LIKE_KINDS.contains(&kind)
}

/// The `if` conditions one earlier statement of a block-like node
/// ([`is_block_like`]) contributes to [`dominating_conditions`] for a site
/// after it.
pub fn block_level_if_conditions<'a>(stmt: &Node<'a>) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    collect_block_level_if_conditions(stmt, &mut out);
    out
}

/// Which ends of a value a limit-macro guard has bounded where a site runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LimitBounds {
    /// Capped from above: `v <= LIMIT` or `v < LIMIT` holds here.
    pub top: bool,
    /// Floored from below: `v >= LIMIT` or `v > LIMIT` holds here.
    pub bottom: bool,
}

/// The bounds against an integer-limit name that hold at `site` for the
/// variables of `expr`, taking each governing condition on the branch the
/// site is in ([`dominating_condition_branch`]).
///
/// Direction and branch both matter. `if (d <= UCHAR_MAX) {} else { site }`
/// runs where `d > UCHAR_MAX`, a floor and not a cap, and `v >= SCHAR_MAX`
/// leaves the top of `v` exactly as open as before. A condition contributes
/// only what it makes true on that branch: both sides of a true `&&` or a
/// false `||`, nothing from a true `||` or a false `&&`, a negation with the
/// polarity flipped.
pub fn dominating_limit_bounds(expr: &Node, site: &Node, source: &str) -> LimitBounds {
    fn walk(cond: Node, truth: bool, var: &str, source: &str, out: &mut LimitBounds) {
        match cond.kind() {
            "parenthesized_expression" => {
                if let Some(inner) = cond.named_child(0) {
                    walk(inner, truth, var, source, out);
                }
            }
            "unary_expression" => {
                let negation = cond
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "!");
                if let (true, Some(arg)) = (negation, cond.child_by_field_name("argument")) {
                    walk(arg, !truth, var, source, out);
                }
            }
            "binary_expression" => {
                let op = cond
                    .child_by_field_name("operator")
                    .map(|o| get_node_text(&o, source))
                    .unwrap_or("");
                let (Some(left), Some(right)) = (
                    cond.child_by_field_name("left"),
                    cond.child_by_field_name("right"),
                ) else {
                    return;
                };
                match (op, truth) {
                    ("&&", true) | ("||", false) => {
                        walk(left, truth, var, source, out);
                        walk(right, truth, var, source, out);
                    }
                    ("<" | "<=" | ">" | ">=" | "==", _) => {
                        let is_var = |n: &Node| {
                            let mut n = *n;
                            while n.kind() == "parenthesized_expression" {
                                match n.named_child(0) {
                                    Some(inner) => n = inner,
                                    None => break,
                                }
                            }
                            n.kind() == "identifier" && get_node_text(&n, source) == var
                        };
                        // `limit OP var` is `var FLIPPED limit`.
                        let (limit, op) = if is_var(&left) {
                            (right, op)
                        } else if is_var(&right) {
                            let flipped = match op {
                                "<" => ">",
                                "<=" => ">=",
                                ">" => "<",
                                ">=" => "<=",
                                other => other,
                            };
                            (left, flipped)
                        } else {
                            return;
                        };
                        if !condition_mentions_integer_limit(&limit, source)
                            && !is_integer_limit_name(get_node_text(&limit, source).trim())
                        {
                            return;
                        }
                        // What holds on this branch.
                        let holds = match (op, truth) {
                            ("<" | "<=", true) | (">" | ">=", false) => (true, false),
                            (">" | ">=", true) | ("<" | "<=", false) => (false, true),
                            ("==", true) => (true, true),
                            _ => (false, false),
                        };
                        out.top |= holds.0;
                        out.bottom |= holds.1;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    let mut out = LimitBounds::default();
    let vars = expression_variables(expr, source);
    for (cond, branch) in dominating_conditions_with_branches(site) {
        let Some(truth) = branch else { continue };
        for var in &vars {
            walk(cond, truth, var, source, &mut out);
        }
    }
    out
}

/// The identifier names appearing in `expr` — the operands of the arithmetic
/// whose guard is being looked for.
fn expression_variables(expr: &Node, source: &str) -> Vec<String> {
    let mut names: Vec<String> = query::find_descendants_of_kind(*expr, "identifier")
        .iter()
        .filter_map(|n| n.utf8_text(source.as_bytes()).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !is_integer_limit_name(s))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// True when `condition` names an integer type's extreme value anywhere inside
/// it — the marker that separates an overflow guard from an ordinary bound.
fn condition_mentions_integer_limit(condition: &Node, source: &str) -> bool {
    query::find_descendants_of_kind(*condition, "identifier")
        .iter()
        .filter_map(|n| n.utf8_text(source.as_bytes()).ok())
        .any(|text| is_integer_limit_name(text.trim()))
}

/// The expressions `var` is compared against in the conditions that govern
/// `site` ([`dominating_conditions`]): for `i < count && ok` and `var` = `i`,
/// `count`. A comparison whose either side mentions `var` contributes the
/// other side; `&&`, `||`, `!` and parentheses are looked through; a
/// condition that is not a comparison contributes nothing.
///
/// For a caller that asks what TYPE bounded a value: a bound from a wider
/// type does not bound a narrower one.
pub fn comparison_operands_of<'a>(var: &str, site: &Node<'a>, source: &str) -> Vec<Node<'a>> {
    fn walk<'a>(cond: Node<'a>, var: &str, source: &str, out: &mut Vec<Node<'a>>) {
        match cond.kind() {
            "parenthesized_expression" => {
                if let Some(inner) = cond.named_child(0) {
                    walk(inner, var, source, out);
                }
            }
            "unary_expression" => {
                if let Some(arg) = cond.child_by_field_name("argument") {
                    walk(arg, var, source, out);
                }
            }
            "binary_expression" => {
                let op = cond
                    .child_by_field_name("operator")
                    .map(|o| get_node_text(&o, source))
                    .unwrap_or("");
                let (Some(left), Some(right)) = (
                    cond.child_by_field_name("left"),
                    cond.child_by_field_name("right"),
                ) else {
                    return;
                };
                match op {
                    "&&" | "||" => {
                        walk(left, var, source, out);
                        walk(right, var, source, out);
                    }
                    "<" | "<=" | ">" | ">=" | "==" | "!=" => {
                        if mentions_var(&left, var, source) {
                            out.push(right);
                        }
                        if mentions_var(&right, var, source) {
                            out.push(left);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for cond in dominating_conditions(site) {
        walk(cond, var, source, &mut out);
    }
    out
}

/// True when `var` appears as an identifier anywhere under `node`.
///
/// Matched on the AST identifier node, so it is exact rather than a substring:
/// a parameter named `c` is not found in `abc`, and `n` is not found in `len`.
/// A `p->n` field access is a `field_identifier`, not an `identifier`, so it
/// correctly does not count as a use of a variable `n`.
pub fn mentions_var(node: &Node, var: &str, source: &str) -> bool {
    if node.kind() == "identifier" {
        return get_node_text(node, source) == var;
    }
    let mut cursor = node.walk();
    let any_child_mentions = node
        .named_children(&mut cursor)
        .any(|child| mentions_var(&child, var, source));
    any_child_mentions
}

/// True when `outer`'s byte range contains `inner`'s.
fn spans(outer: &Node, inner: &Node) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

/// True when control cannot fall out of the bottom of `stmt`: it is itself a
/// `goto`/`return`/`break`/`continue`, or a block whose last non-comment
/// statement is one.
///
/// A block that cannot fall off its end cannot be left except by a jump
/// either, so accepting it is exact rather than optimistic. Every other shape
/// is rejected — including a block ending in a preprocessor wrapper, where
/// what runs depends on a `-D` this analyzer does not resolve.
pub fn always_diverges(stmt: &Node) -> bool {
    always_diverges_with(stmt, &|_| false)
}

/// [`always_diverges`], where `ends_path` names further statements the
/// caller knows control cannot fall out of: a call to a function that never
/// returns, which only the caller's noreturn set can say. The block rule is
/// the same, so a branch diverges only if its LAST statement does:
/// `{ if (v) return 0; }`, a loop whose `break` leaves only that loop, and a
/// `switch` whose `break` leaves only the switch all fall through, while
/// `{ log(); exit(1); }` does not when `ends_path` accepts the call.
pub fn always_diverges_with(stmt: &Node, ends_path: &dyn Fn(&Node) -> bool) -> bool {
    match stmt.kind() {
        "goto_statement" | "return_statement" | "break_statement" | "continue_statement" => true,
        "compound_statement" => {
            let mut last = None;
            for child in stmt.child_nodes() {
                // An empty statement (`exit(1); ;`) does nothing, so it
                // cannot be what the block falls out of.
                let empty =
                    child.kind() == "expression_statement" && child.named_child_count() == 0;
                if empty || matches!(child.kind(), "comment" | "{" | "}") {
                    continue;
                }
                last = Some(child);
            }
            last.is_some_and(|l| always_diverges_with(&l, ends_path))
        }
        _ => ends_path(stmt),
    }
}

/// True when `stmt` is a loop control never leaves by its own condition or
/// by a `break`: `for (;;)`, or `while`/`do ... while` on a nonzero integer
/// literal, with no `break` that ends this loop (one inside a nested loop or
/// `switch` ends only that) and no `goto` that could jump out. A `return` or
/// a call that never returns inside it leaves the whole function, which is
/// no fall-through either.
pub fn loops_forever(stmt: &Node, source: &str) -> bool {
    let infinite = match stmt.kind() {
        "for_statement" => stmt.child_by_field_name("condition").is_none(),
        "while_statement" | "do_statement" => stmt
            .child_by_field_name("condition")
            .is_some_and(|c| is_nonzero_integer_literal(&c, source)),
        _ => false,
    };
    if !infinite {
        return false;
    }
    let escapes = query::find_first_descendant(*stmt, |n| match n.kind() {
        "goto_statement" => true,
        "break_statement" => query::find_ancestor(n, |a| {
            matches!(
                a.kind(),
                "for_statement" | "while_statement" | "do_statement" | "switch_statement"
            )
        })
        .is_some_and(|owner| owner.id() == stmt.id()),
        _ => false,
    });
    escapes.is_none()
}

/// A parenthesized or bare integer literal whose value is not zero (`1`,
/// `(1)`, `0x1u`).
fn is_nonzero_integer_literal(node: &Node, source: &str) -> bool {
    let mut n = *node;
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(inner) => n = inner,
            None => return false,
        }
    }
    if n.kind() != "number_literal" {
        return false;
    }
    let text = get_node_text(&n, source)
        .trim()
        .trim_end_matches(['u', 'U', 'l', 'L'])
        .to_ascii_lowercase();
    let value = if let Some(hex) = text.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else if text.len() > 1 && text.starts_with('0') {
        u64::from_str_radix(&text[1..], 8).ok()
    } else {
        text.parse::<u64>().ok()
    };
    value.is_some_and(|v| v != 0)
}

/// Which way a condition from [`dominating_conditions`] had to evaluate for
/// control to reach `site`: `Some(true)`, `Some(false)`, or `None` when the
/// relation does not pin it down.
///
/// [`dominating_conditions`] answers "was this condition evaluated before
/// `site`?" and returns bare nodes, which is all a bounds question needs — a
/// comparison that has been evaluated bounds the variable whichever way it
/// went. A *null* question additionally needs the branch, because
/// `if (!p) { site }` and `if (!p) return; site` say opposite things about the
/// very same condition. This is that missing half.
///
/// Deliberately `None` rather than a guess in three places:
///
/// - **An `else if` chain reaching past itself.** Control can arrive after
///   `if (a) X else if (!p) Y` without ever evaluating `!p` (when `a` held and
///   `X` fell through), so a site following the chain learns nothing. Only a
///   lone `if` whose consequence [`always_diverges`] pins its condition false
///   for a following site.
/// - **After a loop.** The condition is false on exit, but the body may have
///   reassigned the variable, so only the body counts.
/// - **A `switch`.** The governing relation is the case label, not the
///   condition's truthiness.
pub fn dominating_condition_branch(cond: &Node, site: &Node) -> Option<bool> {
    condition_branch_under(&cond.parent()?, site)
}

/// [`dominating_condition_branch`] for a condition whose parent, `parent`, is
/// already known.
fn condition_branch_under(parent: &Node, site: &Node) -> Option<bool> {
    condition_branch_under_with(parent, site, || branch_past(parent))
}

/// [`condition_branch_under`] for a site in neither branch of the `if` (or
/// `?:`) `parent`, which does not depend on where the site is: `false` past
/// a lone `if` whose consequence always diverges, otherwise unknown.
///
/// An `else if` is an `if_statement` under an `else_clause`. Such a tail
/// looks exactly like a lone exiting `if` from here, but a site following
/// the chain may have arrived through an earlier branch that fell through,
/// never evaluating this condition at all — so the chain, not this link, is
/// what would have to exit.
fn branch_past(parent: &Node) -> Option<bool> {
    #[cfg(test)]
    BRANCH_PAST_READS.with(|n| n.set(n.get() + 1));
    let lone_if_that_exits = parent.kind() == "if_statement"
        && !parent
            .parent()
            .is_some_and(|g| matches!(g.kind(), "else_clause" | "if_statement"))
        && parent.child_by_field_name("alternative").is_none()
        && parent
            .child_by_field_name("consequence")
            .is_some_and(|c| always_diverges(&c));
    lone_if_that_exits.then_some(false)
}

/// [`condition_branch_under`], with `past` giving [`branch_past`] when the
/// site is in neither branch of an `if` or `?:`.
fn condition_branch_under_with(
    parent: &Node,
    site: &Node,
    past: impl FnOnce() -> Option<bool>,
) -> Option<bool> {
    let parent = *parent;
    match parent.kind() {
        "if_statement" | "conditional_expression" => {
            if parent
                .child_by_field_name("consequence")
                .is_some_and(|c| spans(&c, site))
            {
                return Some(true);
            }
            if parent
                .child_by_field_name("alternative")
                .is_some_and(|a| spans(&a, site))
            {
                return Some(false);
            }
            past()
        }
        "while_statement" | "for_statement" => parent
            .child_by_field_name("body")
            .and_then(|b| spans(&b, site).then_some(true)),
        // Short-circuit: the right operand runs only when the left was true
        // (`&&`) or false (`||`).
        "binary_expression" => {
            let operator = parent.child_by_field_name("operator")?;
            let right = parent.child_by_field_name("right")?;
            if !spans(&right, site) {
                return None;
            }
            match operator.kind() {
                "&&" => Some(true),
                "||" => Some(false),
                _ => None,
            }
        }
        _ => None,
    }
}

/// True when an earlier exit-guard, with its other conjunct discharged by an
/// enclosing loop bound, proves `var` non-null at `site`.
///
/// The shape, hostap's `wpa_dbus_dict_append_string_array`:
///
/// ```c
/// if (!key || (!items && num_items != 0) || !begin_array(...))
///         return FALSE;
/// ...
/// for (i = 0; i < num_items; i++)
///         ... items[i] ...          /* items is non-null */
/// ```
///
/// Two steps neither the null-state join nor
/// [`is_nonnull_by_correlated_exit_guard`] can take. First, the guard is a
/// *disjunction*: falling past it makes every top-level disjunct false
/// independently, so `!(!items && num_items != 0)` holds with nothing else
/// needing to be known — where the correlated-exit-guard shape needs the
/// guard's *other conjuncts* to be facts. Second, discharging the surviving
/// `num_items != 0` is integer reasoning, not flag correlation: the loop
/// condition `i < num_items` with `i` non-negative gives `num_items > 0`.
///
/// Only `<` qualifies. `i <= n` leaves `n == 0` reachable when `i` is 0, and
/// crediting it would turn this into exactly the unsound refinement an earlier fix
/// replaced.
pub fn is_nonnull_by_loop_bounded_exit_guard(var: &str, site: &Node, source: &str) -> bool {
    let positive = loop_bounded_positive_vars(site, source);
    if positive.is_empty() {
        return false;
    }

    let site_start = site.start_byte();
    let mut current = *site;
    while let Some(parent) = current.parent() {
        if BLOCK_LIKE_KINDS.contains(&parent.kind()) {
            let mut cursor = parent.walk();
            for stmt in parent.named_children(&mut cursor) {
                if stmt.start_byte() >= current.start_byte() {
                    break;
                }
                if loop_bounded_guard_proves_nonnull(&stmt, var, &positive, site_start, source) {
                    return true;
                }
            }
        }
        if parent.kind() == "function_definition" {
            break;
        }
        current = parent;
    }
    false
}

/// One preceding block-level statement: is it a bail-out `if` one of whose
/// disjuncts is `(!var && <positive>)`, so falling past it proves `var`
/// non-null?
fn loop_bounded_guard_proves_nonnull(
    stmt: &Node,
    var: &str,
    positive: &[String],
    site_start: usize,
    source: &str,
) -> bool {
    if BLOCK_LIKE_KINDS.contains(&stmt.kind()) && stmt.kind() != "compound_statement" {
        let mut cursor = stmt.walk();
        return stmt.named_children(&mut cursor).any(|inner| {
            loop_bounded_guard_proves_nonnull(&inner, var, positive, site_start, source)
        });
    }
    if stmt.kind() != "if_statement" || stmt.end_byte() > site_start {
        return false;
    }
    // Same reasoning as `exit_guard_proves_nonnull`: an `else` makes this a
    // branch rather than a bail-out, and falling past establishes nothing.
    if stmt.child_by_field_name("alternative").is_some() {
        return false;
    }
    let Some(consequence) = stmt.child_by_field_name("consequence") else {
        return false;
    };
    if !always_leaves(&consequence) {
        return false;
    }
    let Some(condition) = stmt.child_by_field_name("condition") else {
        return false;
    };

    // The guard did not fire, so the condition is false, so *every* top-level
    // disjunct is false. Each one can be examined on its own.
    disjuncts(&condition).iter().any(|disjunct| {
        let parts = conjuncts(disjunct);
        if parts.len() < 2 {
            return false;
        }
        // `!(a && b)` pins nothing unless every conjunct but the null test is
        // known true here; then the null test must be the false one.
        parts.iter().enumerate().any(|(i, candidate)| {
            term_asserts_null(candidate, var, source)
                && parts
                    .iter()
                    .enumerate()
                    .all(|(j, other)| i == j || asserts_positive(other, positive, source))
        })
    })
}

/// Variables an enclosing loop bound proves strictly positive at `site`.
///
/// Only counts a loop whose *body* contains `site` — a bound in the condition
/// says nothing at the site if the site is the condition itself.
fn loop_bounded_positive_vars(site: &Node, source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = *site;
    while let Some(parent) = current.parent() {
        if matches!(parent.kind(), "for_statement" | "while_statement") {
            let in_body = parent
                .child_by_field_name("body")
                .is_some_and(|body| node_spans(&body, site));
            if in_body {
                if let Some(bound) = strict_upper_bound_var(&parent, source) {
                    out.push(bound);
                }
            }
        }
        if parent.kind() == "function_definition" {
            break;
        }
        current = parent;
    }
    out
}

/// `outer` encloses `inner` by byte range.
fn node_spans(outer: &Node, inner: &Node) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

/// The `n` of a `for (i = 0; i < n; i++)`, when the index is provably
/// non-negative throughout the body — so `n > i >= 0` inside it.
fn strict_upper_bound_var(loop_node: &Node, source: &str) -> Option<String> {
    let condition = loop_node.child_by_field_name("condition")?;
    let cond = unwrap_parens(&condition);
    if cond.kind() != "binary_expression" {
        return None;
    }
    if cond.child_by_field_name("operator")?.kind() != "<" {
        return None;
    }
    let index = unwrap_parens(&cond.child_by_field_name("left")?);
    let bound = unwrap_parens(&cond.child_by_field_name("right")?);
    if index.kind() != "identifier" || bound.kind() != "identifier" {
        return None;
    }
    let index_name = get_node_text(&index, source);
    if !index_nonnegative_throughout(loop_node, index_name, source) {
        return None;
    }
    Some(get_node_text(&bound, source).to_string())
}

/// The index starts at a non-negative literal and the body never writes it, so
/// the only writer is the loop's own update.
///
/// Without the body check a `for (i = 0; i < n; i++) { i = -1; ... }` would be
/// credited: `i < n` with a negative `i` is satisfiable at `n == 0`, which is
/// precisely the case the caller is trying to exclude. Contrived in isolation,
/// but the same shape appears for real as a decrement in an inner retry loop.
fn index_nonnegative_throughout(loop_node: &Node, index: &str, source: &str) -> bool {
    if loop_node.kind() != "for_statement" {
        return false;
    }
    let Some(initializer) = loop_node.child_by_field_name("initializer") else {
        return false;
    };
    if !init_sets_nonnegative_literal(&initializer, index, source) {
        return false;
    }
    match loop_node.child_by_field_name("body") {
        Some(body) => !var_written_within(&body, index, source),
        None => false,
    }
}

/// `i = 0` or `int i = 0` — the two spellings of a `for` initializer.
fn init_sets_nonnegative_literal(init: &Node, index: &str, source: &str) -> bool {
    match init.kind() {
        "assignment_expression" => {
            let (Some(left), Some(right)) = (
                init.child_by_field_name("left"),
                init.child_by_field_name("right"),
            ) else {
                return false;
            };
            left.kind() == "identifier"
                && get_node_text(&left, source) == index
                && is_nonnegative_literal(&right, source)
        }
        "declaration" => {
            let mut cursor = init.walk();
            let found = init.named_children(&mut cursor).any(|child| {
                child.kind() == "init_declarator"
                    && child.child_by_field_name("declarator").is_some_and(|d| {
                        d.kind() == "identifier" && get_node_text(&d, source) == index
                    })
                    && child
                        .child_by_field_name("value")
                        .is_some_and(|v| is_nonnegative_literal(&v, source))
            });
            found
        }
        _ => false,
    }
}

fn is_nonnegative_literal(node: &Node, source: &str) -> bool {
    let n = unwrap_parens(node);
    n.kind() == "number_literal" && !get_node_text(&n, source).starts_with('-')
}

/// Any write to `var` inside `node`: assignment, `++`/`--`, or an address-of
/// that hands the variable to something that could write it.
fn var_written_within(node: &Node, var: &str, source: &str) -> bool {
    for assign in query::find_descendants_of_kind(*node, "assignment_expression") {
        if assign
            .child_by_field_name("left")
            .is_some_and(|l| l.kind() == "identifier" && get_node_text(&l, source) == var)
        {
            return true;
        }
    }
    for update in query::find_descendants_of_kind(*node, "update_expression") {
        if update
            .child_by_field_name("argument")
            .is_some_and(|a| a.kind() == "identifier" && get_node_text(&a, source) == var)
        {
            return true;
        }
    }
    for unary in query::find_descendants_of_kind(*node, "pointer_expression") {
        let takes_address = unary.child(0).map(|c| get_node_text(&c, source)) == Some("&");
        if takes_address
            && unary
                .child_by_field_name("argument")
                .is_some_and(|a| a.kind() == "identifier" && get_node_text(&a, source) == var)
        {
            return true;
        }
    }
    false
}

/// Whether `term` asserts that one of `positive` is non-zero: `n`, `n != 0`,
/// `n > 0`, and the reversed operand orders.
fn asserts_positive(term: &Node, positive: &[String], source: &str) -> bool {
    let t = unwrap_parens(term);
    let is_bounded = |s: &str| positive.iter().any(|p| p == s);

    if t.kind() == "identifier" {
        return is_bounded(get_node_text(&t, source));
    }
    if t.kind() != "binary_expression" {
        return false;
    }
    let (Some(operator), Some(left), Some(right)) = (
        t.child_by_field_name("operator"),
        t.child_by_field_name("left"),
        t.child_by_field_name("right"),
    ) else {
        return false;
    };
    let lt = get_node_text(&unwrap_parens(&left), source);
    let rt = get_node_text(&unwrap_parens(&right), source);
    let is_zero = |s: &str| s == "0";

    match operator.kind() {
        "!=" => (is_bounded(lt) && is_zero(rt)) || (is_bounded(rt) && is_zero(lt)),
        ">" => is_bounded(lt) && is_zero(rt),
        "<" => is_zero(lt) && is_bounded(rt),
        _ => false,
    }
}

/// Ceiling on variables in a case split. Four gives sixteen rows, covers every
/// shape seen in the corpus, and keeps a pathological function from turning
/// this into an exponential walk.
const MAX_CASE_VARS: usize = 4;

/// True when a run of preceding bail-out guards forms a case split that leaves
/// only assignments in which `var` is non-null.
///
/// The shape, hostap's `x509_name_compare`:
///
/// ```c
/// if (!a && b)  return -1;
/// if (a && !b)  return 1;
/// if (!a && !b) return 0;
/// if (a->num_attr < b->num_attr)   /* a and b are both non-null */
/// ```
///
/// No single guard proves anything here — each one negated leaves two of the
/// four nullness combinations open, which is why the sound join reports
/// PossiblyNull. Together they exhaust every combination but `(non-null,
/// non-null)`, and reaching the dereference means none of them fired.
///
/// So rather than pattern-match "three guards", this reads each guard as a
/// conjunction of zero/non-zero literals, enumerates the assignments, drops
/// the ones some guard would have caught, and asks whether `var` is non-null
/// in every survivor. Exact for the shapes it models, and it covers two- and
/// four-guard splits without further cases. A guard it cannot read as such a
/// conjunction is ignored rather than approximated — ignoring one can only
/// leave more survivors, so the answer stays conservative.
pub fn is_nonnull_by_exhaustive_case_guards(var: &str, site: &Node, source: &str) -> bool {
    let mut clauses: Vec<Vec<(String, bool)>> = Vec::new();
    let site_start = site.start_byte();
    let mut current = *site;
    let mut function = None;

    while let Some(parent) = current.parent() {
        if BLOCK_LIKE_KINDS.contains(&parent.kind()) {
            let mut cursor = parent.walk();
            for stmt in parent.named_children(&mut cursor) {
                if stmt.start_byte() >= current.start_byte() {
                    break;
                }
                collect_case_guard(&stmt, site_start, source, &mut clauses);
            }
        }
        if parent.kind() == "function_definition" {
            function = Some(parent);
            break;
        }
        current = parent;
    }

    if clauses.is_empty() {
        return false;
    }

    let mut vars: Vec<String> = Vec::new();
    for clause in &clauses {
        for (name, _) in clause {
            if !vars.iter().any(|v| v == name) {
                vars.push(name.clone());
            }
        }
    }
    let Some(target) = vars.iter().position(|v| v == var) else {
        return false;
    };
    if vars.len() > MAX_CASE_VARS {
        return false;
    }

    // Every variable in the split must still hold the value the guards tested.
    // Scanning the whole function for writes is coarser than the region
    // between the first guard and the site, but it only ever *withholds* the
    // veto, which is the safe direction for a check that suppresses findings.
    let Some(func) = function else {
        return false;
    };
    if vars.iter().any(|v| var_written_within(&func, v, source)) {
        return false;
    }

    let mut any_survivor = false;
    for assignment in 0u32..(1u32 << vars.len()) {
        let is_nonnull = |i: usize| assignment & (1 << i) != 0;
        let caught = clauses.iter().any(|clause| {
            clause.iter().all(|(name, expects_null)| {
                let i = vars
                    .iter()
                    .position(|v| v == name)
                    .expect("collected above");
                // The literal holds when the variable's zero-ness matches what
                // the literal asserts.
                is_nonnull(i) != *expects_null
            })
        });
        if caught {
            continue;
        }
        any_survivor = true;
        if !is_nonnull(target) {
            return false;
        }
    }

    // No survivor at all means the guards contradict each other, which means
    // the model is wrong rather than the site unreachable. Claim nothing.
    any_survivor
}

/// Read one preceding statement as a bail-out guard whose condition is a pure
/// conjunction of zero/non-zero literals, appending it to `out`.
fn collect_case_guard(
    stmt: &Node,
    site_start: usize,
    source: &str,
    out: &mut Vec<Vec<(String, bool)>>,
) {
    if BLOCK_LIKE_KINDS.contains(&stmt.kind()) && stmt.kind() != "compound_statement" {
        let mut cursor = stmt.walk();
        let inner: Vec<Node> = stmt.named_children(&mut cursor).collect();
        for child in inner {
            collect_case_guard(&child, site_start, source, out);
        }
        return;
    }
    if stmt.kind() != "if_statement" || stmt.end_byte() > site_start {
        return;
    }
    if stmt.child_by_field_name("alternative").is_some() {
        return;
    }
    let Some(consequence) = stmt.child_by_field_name("consequence") else {
        return;
    };
    if !always_leaves(&consequence) {
        return;
    }
    let Some(condition) = stmt.child_by_field_name("condition") else {
        return;
    };

    let mut clause = Vec::new();
    for part in conjuncts(&condition) {
        match nullness_literal(&part, source) {
            Some(literal) => clause.push(literal),
            // Not a pure case-split guard. Dropping it is what keeps the
            // enumeration conservative.
            None => return,
        }
    }
    if !clause.is_empty() {
        out.push(clause);
    }
}

/// `(name, asserts_zero)` for `!v`, `v`, `v == NULL`, `v != NULL`, `v == 0`,
/// `v != 0` and the reversed operand orders.
fn nullness_literal(term: &Node, source: &str) -> Option<(String, bool)> {
    let t = unwrap_parens(term);

    if t.kind() == "identifier" {
        return Some((get_node_text(&t, source).to_string(), false));
    }

    if t.kind() == "unary_expression" {
        if t.child(0).map(|c| get_node_text(&c, source)) != Some("!") {
            return None;
        }
        let argument = unwrap_parens(&t.child_by_field_name("argument")?);
        if argument.kind() != "identifier" {
            return None;
        }
        return Some((get_node_text(&argument, source).to_string(), true));
    }

    if t.kind() == "binary_expression" {
        let asserts_zero = match t.child_by_field_name("operator")?.kind() {
            "==" => true,
            "!=" => false,
            _ => return None,
        };
        let left = unwrap_parens(&t.child_by_field_name("left")?);
        let right = unwrap_parens(&t.child_by_field_name("right")?);
        let left_text = get_node_text(&left, source);
        let right_text = get_node_text(&right, source);
        let is_zero = |s: &str| s == "NULL" || s == "0" || s == "nullptr";

        if left.kind() == "identifier" && is_zero(right_text) {
            return Some((left_text.to_string(), asserts_zero));
        }
        if right.kind() == "identifier" && is_zero(left_text) {
            return Some((right_text.to_string(), asserts_zero));
        }
    }

    None
}

/// Whether `step` executes, earlier in the same function, on every path that
/// reaches `target`: `step` starts before `target`, and every conditional
/// part of the code enclosing `step` also encloses `target`. So a `step`
/// guarded by `if (p != NULL) { step; ...; target; }` qualifies, as does one
/// in an `if` or loop CONDITION (`if (0 != mlock(p, n)) return;` always
/// evaluates the call) or in a `do { } while` body (which always runs once).
/// It does not qualify when it sits in an `if` / `else` / `case` / loop body,
/// a `for` update clause, a `?:` branch, or the right operand of `&&` / `||`
/// that `target` is outside.
///
/// Jumps are answered conservatively, never optimistically: a function with
/// any `goto` or label answers `false` (the jump may skip `step`), and so
/// does a `do` body with a `break` or `continue` before `step`. An early
/// `return` before `step` is harmless here, since a path that returns never
/// reaches `target`. For exact answers over jumps, use `analyze::cfg`.
pub fn runs_before_on_every_path(step: &Node, target: &Node) -> bool {
    step.start_byte() < target.start_byte()
        && !function_has_goto(step)
        && escapes_no_conditional_part(step, |part| {
            part.start_byte() <= target.start_byte() && target.end_byte() <= part.end_byte()
        })
}

/// Whether `step` executes on every path that continues from `from`:
/// `step` starts after `from`, and every conditional part enclosing `step`
/// also encloses `from` (so `p = malloc(n); if (!p) return NULL; lock(p);`
/// qualifies, while a lock in an `if` body that the allocation is outside
/// does not). The dual of [`runs_before_on_every_path`], with the same
/// conservative answer (`false`) for a function with a `goto` or label and
/// for a `do` body with a `break`/`continue` before `step`.
pub fn runs_on_every_path_from(step: &Node, from: &Node) -> bool {
    step.start_byte() > from.start_byte()
        && !function_has_goto(step)
        && escapes_no_conditional_part(step, |part| {
            part.start_byte() <= from.start_byte() && from.end_byte() <= part.end_byte()
        })
}

/// Whether `node` executes on every path through its function: no `if` /
/// `else` / `case` / loop body, `for` update clause, `?:` branch, or right
/// operand of `&&` / `||` encloses it, and no `return` before it can leave
/// the function first. Conditions, `do { } while` bodies without an earlier
/// `break`/`continue`, and preprocessor arms (a build configuration, not a
/// runtime branch) do not make it conditional. A function with a `goto` or
/// label answers `false`.
pub fn always_executes(node: &Node) -> bool {
    if function_has_goto(node) {
        return false;
    }
    if let Some(func) = enclosing_function(node) {
        let returns_first =
            lang_parsing_substrate::query::find_descendants_of_kind(func, "return_statement")
                .into_iter()
                .any(|r| r.end_byte() <= node.start_byte());
        if returns_first {
            return false;
        }
    }
    escapes_no_conditional_part(node, |_| false)
}

fn enclosing_function<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    lang_parsing_substrate::query::find_ancestor(*node, |a| a.kind() == "function_definition")
}

/// What [`always_executes`] asks of the whole function around a site,
/// computed once per function instead of once per site: asking it per call
/// rescans the function for jumps each time, so a function's total grows with
/// calls x size.
#[derive(Debug, Clone, Copy)]
pub struct FunctionJumpFacts {
    has_goto: bool,
    /// End byte of the earliest `return` in the function.
    first_return_end: Option<usize>,
}

impl FunctionJumpFacts {
    /// The facts of `func`, a `function_definition`.
    pub fn new(func: &Node) -> Self {
        let has_goto = lang_parsing_substrate::query::find_first_descendant(*func, |n| {
            matches!(n.kind(), "goto_statement" | "labeled_statement")
        })
        .is_some();
        let first_return_end =
            lang_parsing_substrate::query::find_descendants_of_kind(*func, "return_statement")
                .into_iter()
                .map(|r| r.end_byte())
                .min();
        Self {
            has_goto,
            first_return_end,
        }
    }
}

/// [`always_executes`] for a `node` inside `func`, with `facts` =
/// [`FunctionJumpFacts::new`]`(func)`. The same answer as `always_executes`
/// when `func` is `node`'s innermost enclosing function; the ancestors come
/// from one descent of `func` rather than a `parent()` climb per level.
pub fn always_executes_in(func: &Node, facts: &FunctionJumpFacts, node: &Node) -> bool {
    if facts.has_goto
        || facts
            .first_return_end
            .is_some_and(|end| end <= node.start_byte())
    {
        return false;
    }
    let Some(path) = crate::utility::cert_c::ast_utils::ancestors_from_root(func, node) else {
        return always_executes(node);
    };
    // Each node's parent, from `node` out to `func`.
    let mut parents = std::collections::HashMap::with_capacity(path.len() + 1);
    let mut child = *node;
    for ancestor in path.iter().rev().chain(std::iter::once(func)) {
        parents.insert(child.id(), *ancestor);
        child = *ancestor;
    }
    escapes_no_conditional_part_via(node, |n| parents.get(&n.id()).copied(), |_| false)
}

fn function_has_goto(node: &Node) -> bool {
    enclosing_function(node).is_some_and(|f| {
        lang_parsing_substrate::query::find_first_descendant(f, |n| {
            matches!(n.kind(), "goto_statement" | "labeled_statement")
        })
        .is_some()
    })
}

/// Whether a `break` or `continue` that leaves `do_body` appears before
/// `before` (one nested in an inner loop or `switch` leaves that instead;
/// a `continue` in an inner `switch` still leaves the `do`).
fn do_body_jumps_before(do_body: &Node, before: usize) -> bool {
    fn walk(n: &Node, before: usize, in_loop: bool, in_switch: bool) -> bool {
        if n.start_byte() >= before {
            return false;
        }
        match n.kind() {
            "break_statement" if !in_loop && !in_switch => return true,
            "continue_statement" if !in_loop => return true,
            _ => {}
        }
        let (loop_here, switch_here) = match n.kind() {
            "for_statement" | "while_statement" | "do_statement" => (true, in_switch),
            "switch_statement" => (in_loop, true),
            _ => (in_loop, in_switch),
        };
        n.child_nodes()
            .any(|c| walk(&c, before, loop_here, switch_here))
    }
    do_body
        .child_nodes()
        .any(|c| walk(&c, before, false, false))
}

/// Whether `step` sits in a `?:` branch or the right operand of `&&` / `||`
/// that `target` is outside: an expression-level branch that may skip
/// `step`. `analyze::cfg` keeps a whole condition or expression statement
/// in one block, so a CFG dominance answer cannot see this branch; a caller
/// that falls back to the CFG when [`runs_before_on_every_path`] says no
/// must not do so for a `step` this answers true for.
pub fn in_expression_branch_outside(step: &Node, target: &Node) -> bool {
    let mut cur = *step;
    while let Some(parent) = cur.parent() {
        if parent.kind() == "function_definition" {
            return false;
        }
        let is = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == cur.id())
        };
        let branch = match parent.kind() {
            "conditional_expression" => is("consequence") || is("alternative"),
            "binary_expression" => {
                is("right")
                    && parent
                        .child_by_field_name("operator")
                        .is_some_and(|op| matches!(op.kind(), "&&" | "||"))
            }
            _ => false,
        };
        if branch
            && !(cur.start_byte() <= target.start_byte() && target.end_byte() <= cur.end_byte())
        {
            return true;
        }
        cur = parent;
    }
    false
}

/// One `#if`/`#ifdef` chain enclosing a step, as its arms' byte ranges in
/// order (the first arm, each `#elif`, the `#else`). `complete` says every
/// configuration compiles one arm: the chain ends in an `#else`, or an arm
/// is `#if 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreprocChoice {
    /// Each arm's `(start, end)` byte range, in source order.
    pub arms: Vec<(usize, usize)>,
    /// Per arm: no configuration compiles it, read off literal conditions
    /// only -- its own condition is `0`, or an earlier arm's is a nonzero
    /// literal. A condition naming a macro (`__cplusplus`, `_WIN32`) is
    /// never dead here: which configurations exist is not this walk's to
    /// assume (ADR-0010).
    pub dead: Vec<bool>,
    /// Every configuration compiles one arm.
    pub complete: bool,
}

const PREPROC_IF_LIKE: &[&str] = &[
    "preproc_if",
    "preproc_ifdef",
    "preproc_elif",
    "preproc_elifdef",
];

/// Every preprocessor chain whose arm holds `step` but not `target`: the
/// build configurations in which `step` is compiled out while `target`
/// stays (ADR-0010: arms are configurations, and each one is judged).
/// [`runs_before_on_every_path`] deliberately treats an arm as
/// unconditional, since within one configuration it is; a caller that must
/// hold in EVERY configuration asks this too and requires its guarantee in
/// each arm of each chain. A file's include guard is not a configuration
/// and is skipped. Only the chains enclosing `step` are named: a guard found
/// in another arm has its own nested chains, which the caller asks about by
/// calling this again for that guard (MEM06-C's `in_every_configuration`).
pub fn preproc_choices_outside(step: &Node, target: &Node, source: &str) -> Vec<PreprocChoice> {
    let encloses = |(s, e): (usize, usize)| s <= target.start_byte() && target.end_byte() <= e;
    let mut out = Vec::new();
    let mut cur = *step;
    while let Some(parent) = cur.parent() {
        if parent.kind() == "function_definition" || parent.kind() == "translation_unit" {
            break;
        }
        let in_arm = match parent.kind() {
            "preproc_else" => true,
            k if PREPROC_IF_LIKE.contains(&k) => {
                let field_is = |f: &str| {
                    parent
                        .child_by_field_name(f)
                        .is_some_and(|c| c.id() == cur.id())
                };
                !field_is("alternative") && !field_is("condition") && !field_is("name")
            }
            _ => false,
        };
        if in_arm {
            let mut root = parent;
            while let Some(up) = root.parent() {
                let is_alt = PREPROC_IF_LIKE.contains(&up.kind())
                    && up
                        .child_by_field_name("alternative")
                        .is_some_and(|a| a.id() == root.id());
                if !is_alt {
                    break;
                }
                root = up;
            }
            if !crate::utility::cert_c::ast_utils::is_include_guard(&root, source) {
                let choice = preproc_chain(&root, source);
                let own = choice
                    .arms
                    .iter()
                    .copied()
                    .find(|&(s, e)| s <= step.start_byte() && step.start_byte() < e);
                if !own.is_some_and(encloses) {
                    out.push(choice);
                }
            }
        }
        cur = parent;
    }
    out
}

fn preproc_chain(root: &Node, source: &str) -> PreprocChoice {
    // A literal integer condition, looking through parentheses.
    let literal = |cond: Node| -> Option<i64> {
        let mut t = cond.utf8_text(source.as_bytes()).unwrap_or("").trim();
        while let Some(inner) = t.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
            t = inner.trim();
        }
        t.trim_end_matches(['u', 'U', 'l', 'L']).parse::<i64>().ok()
    };
    let mut arms = Vec::new();
    let mut dead = Vec::new();
    let mut taken = false;
    let mut node = *root;
    loop {
        if node.kind() == "preproc_else" {
            arms.push((node.start_byte(), node.end_byte()));
            dead.push(taken);
            return PreprocChoice {
                arms,
                dead,
                complete: true,
            };
        }
        let condition = node.child_by_field_name("condition");
        let head_end = condition
            .or_else(|| node.child_by_field_name("name"))
            .map_or(node.start_byte(), |c| c.end_byte());
        let alternative = node.child_by_field_name("alternative");
        let arm_end = alternative.map_or(node.end_byte(), |a| a.start_byte());
        arms.push((head_end, arm_end));
        let value = condition.and_then(literal);
        dead.push(taken || value == Some(0));
        taken |= value.is_some_and(|v| v != 0);
        match alternative {
            Some(a) => node = a,
            None => {
                return PreprocChoice {
                    arms,
                    dead,
                    complete: taken,
                }
            }
        }
    }
}

/// Walk from `node` to its function, and whenever it sits in a conditional
/// part of an ancestor, require `allowed(part)`.
fn escapes_no_conditional_part(node: &Node, allowed: impl Fn(&Node) -> bool) -> bool {
    escapes_no_conditional_part_via(node, |n| n.parent(), allowed)
}

/// [`escapes_no_conditional_part`] with the way to a node's parent supplied.
fn escapes_no_conditional_part_via<'a>(
    node: &Node<'a>,
    parent_of: impl Fn(&Node<'a>) -> Option<Node<'a>>,
    allowed: impl Fn(&Node) -> bool,
) -> bool {
    let mut cur = *node;
    while let Some(parent) = parent_of(&cur) {
        if parent.kind() == "function_definition" || parent.kind() == "translation_unit" {
            return true;
        }
        let is = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == cur.id())
        };
        // The conditional part: the child itself for a body or branch, but
        // the whole `case` for a statement in one, since a case's
        // statements are its direct children and run as one arm.
        let part = match parent.kind() {
            "if_statement" if is("consequence") || is("alternative") => Some(cur),
            "else_clause" | "case_statement" => Some(parent),
            "while_statement" if is("body") => Some(cur),
            "for_statement" if is("body") || is("update") => Some(cur),
            "do_statement" if is("body") && do_body_jumps_before(&cur, node.start_byte()) => {
                Some(cur)
            }
            "conditional_expression" if is("consequence") || is("alternative") => Some(cur),
            "binary_expression"
                if is("right")
                    && parent
                        .child_by_field_name("operator")
                        .is_some_and(|op| matches!(op.kind(), "&&" | "||")) =>
            {
                Some(cur)
            }
            _ => None,
        };
        if part.is_some_and(|p| !allowed(&p)) {
            return false;
        }
        cur = parent;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use lang_parsing_substrate::query;
    use tree_sitter::Parser;

    fn parse_c_code(code: &str) -> tree_sitter::Tree {
        let mut parser = Parser::new();
        let language = crate::parser::c_language();
        parser.set_language(&language).unwrap();
        parser.parse(code, None).unwrap()
    }

    /// At every call of a function mixing lone and exiting `if`s, `else if`
    /// chains, `#ifdef`-wrapped guards, nested blocks, loops and `&&`
    /// guards, [`PrecedingConditions`] gives the conditions, branches and
    /// argument guards the per-site walk gives, and reads each block's
    /// statements once for every call: per call, it read every statement
    /// before the call again. Counted rather than timed.
    #[test]
    fn preceding_conditions_read_each_block_once_and_answer_as_the_walk() {
        let mut src = String::from(
            "int g(int *, int);\nint *h(void);\nvoid f(int c, int *q) {\n    int *s = 0;\n",
        );
        for i in 0..80 {
            src.push_str(&format!(
                "    if (c == {i}) {{ s = q; g(s, c); }}\n\
                 \x20   if (!s) return;\n\
                 \x20   if (c > {i}) g(s, c); else if (s == 0) g(q, c); else {{ g(s, {i}); }}\n\
                 #ifdef CHECK\n    if (q == 0) goto out;\n#endif\n\
                 \x20   while (c < {i}) {{ if (s) g(s, c); c++; }}\n\
                 \x20   {{ int *t = h(); if (t && g(t, c)) g(t, c); }}\n"
            ));
        }
        src.push_str("out:\n    g(s, c);\n}\n");
        let tree = parse_c_code(&src);
        let root = tree.root_node();
        let calls = query::find_descendants_of_kind(root, "call_expression");
        let blocks = query::find_descendants_of_kind(root, "compound_statement").len()
            + query::find_descendants_of_kind(root, "preproc_ifdef").len();
        assert!(calls.len() > 500);

        PRECEDING_BLOCK_READS.with(|n| n.set(0));
        let conditions = PrecedingConditions::default();
        for call in &calls {
            let site = SiteAncestors::new(&root, call).unwrap();
            assert_eq!(
                call_arg_guards_cached(&site, &src, &conditions),
                call_arg_guards_in(&site, &src),
                "argument guards at byte {}",
                call.start_byte()
            );
            assert_eq!(
                dominating_conditions_cached(&site, &conditions)
                    .iter()
                    .map(|c| c.id())
                    .collect::<Vec<_>>(),
                dominating_conditions_in(&site)
                    .iter()
                    .map(|c| c.id())
                    .collect::<Vec<_>>(),
            );
            assert_eq!(
                dominating_conditions_with_branches_cached(&site, &conditions)
                    .iter()
                    .map(|(c, b)| (c.id(), *b))
                    .collect::<Vec<_>>(),
                dominating_conditions_with_branches_in(&site)
                    .iter()
                    .map(|(c, b)| (c.id(), *b))
                    .collect::<Vec<_>>(),
            );
        }
        assert!(PRECEDING_BLOCK_READS.with(|n| n.get()) <= blocks);

        // Each preceding condition's branch past its `if` is read once,
        // whatever the number of sites after it: per site, it was read
        // again for every condition before the site.
        let ifs = query::find_descendants_of_kind(root, "if_statement").len();
        BRANCH_PAST_READS.with(|n| n.set(0));
        let conditions = PrecedingConditions::default();
        for call in &calls {
            let site = SiteAncestors::new(&root, call).unwrap();
            dominating_conditions_with_branches_cached(&site, &conditions);
        }
        assert!(BRANCH_PAST_READS.with(|n| n.get()) <= ifs);
    }

    /// Ask whether `var` is guarded at the *last* `+`/`-`/`*`/`<<` expression
    /// in `src` -- the fixtures below each have exactly one arithmetic site.
    fn guarded_at_arithmetic(src: &str, var: &str, kind: ComparisonKind) -> bool {
        let tree = parse_c_code(src);
        let site = query::find_descendants_of_kind(tree.root_node(), "binary_expression")
            .into_iter()
            .find(|n| {
                n.child_by_field_name("operator")
                    .is_some_and(|op| matches!(op.kind(), "+" | "-" | "*" | "<<"))
            })
            .expect("fixture has an arithmetic expression");
        has_dominating_comparison(var, &site, src, kind)
    }

    fn guarded(src: &str, var: &str) -> bool {
        guarded_at_arithmetic(src, var, ComparisonKind::OrderingOrExtremeEquality)
    }

    /// The branch a dominating condition took at the call marked by `sink(`.
    /// Fixtures below hold exactly one such call.
    fn branch_at_sink(src: &str) -> Vec<Option<bool>> {
        let tree = parse_c_code(src);
        let site = query::find_descendants_of_kind(tree.root_node(), "call_expression")
            .into_iter()
            .find(|n| {
                n.child_by_field_name("function")
                    .is_some_and(|f| get_node_text(&f, src) == "sink")
            })
            .expect("fixture has a sink() call");
        dominating_conditions(&site)
            .iter()
            .map(|c| dominating_condition_branch(c, &site))
            .collect()
    }

    /// The exclusive upper bound `condition_upper_bound` proves for `var` at
    /// the `sink(` call, from every dominating condition with a known
    /// branch; literals only, so `eval` is the plain constant evaluator.
    fn upper_bound_at_sink(src: &str, var: &str) -> Option<i64> {
        let tree = parse_c_code(src);
        let site = query::find_descendants_of_kind(tree.root_node(), "call_expression")
            .into_iter()
            .find(|n| {
                n.child_by_field_name("function")
                    .is_some_and(|f| get_node_text(&f, src) == "sink")
            })
            .expect("fixture has a sink() call");
        let macros = MacroConstantMap::new();
        let eval = |n: &Node| try_evaluate_expr(n, src, &macros);
        let is_var = binds_as(&sink_argument(&site, var, src), src);
        dominating_conditions_with_branches(&site)
            .into_iter()
            .filter_map(|(cond, branch)| condition_upper_bound(&cond, &is_var, branch?, src, &eval))
            .min()
    }

    /// The occurrence of `var` among the `sink(` call's arguments.
    fn sink_argument<'t>(site: &Node<'t>, var: &str, src: &str) -> Node<'t> {
        query::find_first_descendant(*site, |n| {
            n.kind() == "identifier" && get_node_text(&n, src) == var
        })
        .expect("sink() is passed the variable")
    }

    /// The inclusive lower bound `condition_lower_bound` proves for `var` at
    /// the `sink(` call, from every dominating condition with a known
    /// branch; a cast to `unsigned` is the only unsigned view.
    fn lower_bound_at_sink(src: &str, var: &str) -> Option<i64> {
        let tree = parse_c_code(src);
        let site = query::find_descendants_of_kind(tree.root_node(), "call_expression")
            .into_iter()
            .find(|n| {
                n.child_by_field_name("function")
                    .is_some_and(|f| get_node_text(&f, src) == "sink")
            })
            .expect("fixture has a sink() call");
        let macros = MacroConstantMap::new();
        let eval = |n: &Node| try_evaluate_expr(n, src, &macros);
        let unsigned_view = |n: &Node| {
            n.kind() == "cast_expression"
                && n.child_by_field_name("type")
                    .is_some_and(|t| get_node_text(&t, src) == "unsigned")
        };
        let is_var = binds_as(&sink_argument(&site, var, src), src);
        dominating_conditions_with_branches(&site)
            .into_iter()
            .filter_map(|(cond, branch)| {
                condition_lower_bound(&cond, &is_var, branch?, src, &eval, &unsigned_view)
            })
            .max()
    }

    /// Whether some dominating condition with a known branch at the `sink(`
    /// call proves `i` is not 5, by `condition_excludes_value`; a
    /// comparison with a `u`-suffixed literal is the only unsigned one.
    fn excludes_five_at_sink(src: &str) -> bool {
        let tree = parse_c_code(src);
        let site = query::find_descendants_of_kind(tree.root_node(), "call_expression")
            .into_iter()
            .find(|n| {
                n.child_by_field_name("function")
                    .is_some_and(|f| get_node_text(&f, src) == "sink")
            })
            .expect("fixture has a sink() call");
        let macros = MacroConstantMap::new();
        let compare = |n: &Node| try_evaluate_expr(n, src, &macros).map(|v| v.cmp(&5));
        let signed = |leaf: &Node| {
            !query::find_descendants_of_kind(*leaf, "number_literal")
                .iter()
                .any(|n| get_node_text(n, src).ends_with(['u', 'U']))
        };
        let is_var = binds_as(&sink_argument(&site, "i", src), src);
        dominating_conditions_with_branches(&site)
            .into_iter()
            .any(|(cond, branch)| {
                branch.is_some_and(|truth| {
                    condition_excludes_value(&cond, &is_var, truth, src, &compare, &signed)
                })
            })
    }

    #[test]
    fn excludes_value_reads_each_operator_against_the_value() {
        // (test, constant, proves `i != 5` where it holds, where it fails)
        let cases = [
            ("!=", 5, true, false),
            ("!=", 4, false, true),
            ("==", 5, false, true),
            ("==", 4, true, false),
            (">", 5, true, false),
            (">", 4, false, true),
            (">=", 6, true, false),
            (">=", 5, false, true),
            ("<", 5, true, false),
            ("<", 6, false, true),
            ("<=", 4, true, false),
            ("<=", 5, false, true),
        ];
        for (op, c, when_true, when_false) in cases {
            let held = format!("void f(int i) {{ if (i {op} {c}) sink(i); }}");
            let failed = format!("void f(int i) {{ if (i {op} {c}) ; else sink(i); }}");
            assert_eq!(excludes_five_at_sink(&held), when_true, "{held}");
            assert_eq!(excludes_five_at_sink(&failed), when_false, "{failed}");
        }
    }

    #[test]
    fn excludes_value_credits_only_a_comparison_made_signed() {
        // `i > 5u` holds for every negative `i`, converted to unsigned; a
        // signed conjunct beside it still proves it.
        assert!(!excludes_five_at_sink(
            "void f(int i) { if (i > 5u) sink(i); }"
        ));
        assert!(!excludes_five_at_sink(
            "void f(int i) { if (i == 5U) return; sink(i); }"
        ));
        assert!(!excludes_five_at_sink(
            "void f(int i) { if (i > 4 && i != 5u) sink(i); }"
        ));
        assert!(excludes_five_at_sink(
            "void f(int i) { if (i > 5u && i != 5) sink(i); }"
        ));
    }

    #[test]
    fn excludes_value_decomposes_as_the_bound_readers_do() {
        // Operand order, a true conjunct, a false disjunct, a negation.
        assert!(excludes_five_at_sink(
            "void f(int i) { if (5 != i) sink(i); }"
        ));
        assert!(excludes_five_at_sink(
            "void f(int i) { if (5 < i) sink(i); }"
        ));
        assert!(excludes_five_at_sink(
            "void f(int i, int j) { if (j && i != 5) sink(i); }"
        ));
        assert!(excludes_five_at_sink(
            "int f(int i, int j) { if (j || i == 5) return 0; sink(i); return 1; }"
        ));
        assert!(excludes_five_at_sink(
            "void f(int i) { if (!(i == 5)) sink(i); }"
        ));
        assert!(excludes_five_at_sink(
            "void f(int i) { i != 5 && sink(i); }"
        ));
        // A true disjunction, a false conjunction, another variable, a cast,
        // and a constant it cannot place prove nothing.
        assert!(!excludes_five_at_sink(
            "void f(int i, int j) { if (j || i != 5) sink(i); }"
        ));
        assert!(!excludes_five_at_sink(
            "int f(int i, int j) { if (j && i == 5) return 0; sink(i); return 1; }"
        ));
        assert!(!excludes_five_at_sink(
            "void f(int i, int j) { if (j != 5) sink(i); }"
        ));
        assert!(!excludes_five_at_sink(
            "void f(int i) { if ((char)i != 5) sink(i); }"
        ));
        assert!(!excludes_five_at_sink(
            "void f(int i, int k) { if (i != k) sink(i); }"
        ));
    }

    #[test]
    fn lower_bound_true_conjunction_and_operand_order() {
        assert_eq!(
            lower_bound_at_sink("void f(int i) { if (i >= 0 && i < 10) sink(i); }", "i"),
            Some(0)
        );
        assert_eq!(
            lower_bound_at_sink("void f(int i) { if (2 < i) sink(i); }", "i"),
            Some(3)
        );
        assert_eq!(
            lower_bound_at_sink("void f(int i) { if (i == 4) sink(i); }", "i"),
            Some(4)
        );
    }

    #[test]
    fn lower_bound_false_disjunction_and_negation() {
        // The early return: past it both disjuncts are false.
        assert_eq!(
            lower_bound_at_sink(
                "int f(int i) { if (i < 0 || i >= 10) return -1; sink(i); return 0; }",
                "i"
            ),
            Some(0)
        );
        assert_eq!(
            lower_bound_at_sink("void f(int i) { if (!(i <= 1)) sink(i); }", "i"),
            Some(2)
        );
    }

    #[test]
    fn lower_bound_proves_nothing_from_an_upper_bound_or_a_true_disjunction() {
        assert_eq!(
            lower_bound_at_sink("void f(int i) { if (i < 10) sink(i); }", "i"),
            None
        );
        assert_eq!(
            lower_bound_at_sink("void f(int i) { if (i >= 0 || i < 10) sink(i); }", "i"),
            None
        );
        // A signed cast says nothing of the sign.
        assert_eq!(
            lower_bound_at_sink("void f(int i) { if ((short) i > 0) sink(i); }", "i"),
            None
        );
    }

    #[test]
    fn lower_bound_from_an_unsigned_view_with_an_upper_bound() {
        assert_eq!(
            lower_bound_at_sink("void f(int i) { if ((unsigned) i < 10) sink(i); }", "i"),
            Some(0)
        );
        // An unsigned view with no upper bound proves nothing.
        assert_eq!(
            lower_bound_at_sink("void f(int i) { if ((unsigned) i > 3) sink(i); }", "i"),
            None
        );
    }

    #[test]
    fn bounds_of_a_shadowed_name_do_not_carry() {
        // The outer test is of the outer `d`; the inner `d` is another object.
        let src = "void f(int d, int e) { if (d >= 0 && d < 10) { int d = e; sink(d); } }";
        assert_eq!(lower_bound_at_sink(src, "d"), None);
        assert_eq!(upper_bound_at_sink(src, "d"), None);
        // The same test with no inner declaration still bounds it.
        let src = "void f(int d) { if (d >= 0 && d < 10) { sink(d); } }";
        assert_eq!(lower_bound_at_sink(src, "d"), Some(0));
        assert_eq!(upper_bound_at_sink(src, "d"), Some(10));
    }

    #[test]
    fn binds_as_matches_spelling_only_where_neither_resolves() {
        // `d` is a local of `f` and an undeclared name in `g`.
        let src = "void f(void) { int d = 0; sink(d); } void g(void) { sink(d); sink(d); }";
        let tree = parse_c_code(src);
        let ds: Vec<_> = query::find_descendants_of_kind(tree.root_node(), "identifier")
            .into_iter()
            .filter(|n| get_node_text(n, src) == "d")
            .collect();
        let (local, in_g, also_in_g) = (ds[1], ds[2], ds[3]);
        assert!(binds_as(&local, src)(&ds[0]));
        assert!(!binds_as(&local, src)(&in_g));
        assert!(!binds_as(&in_g, src)(&local));
        assert!(binds_as(&in_g, src)(&also_in_g));
    }

    #[test]
    fn upper_bound_false_disjunction_with_cast() {
        // The early-return idiom: both disjuncts are false past the guard,
        // and the cast on `res` is transparent.
        let src = "int f(int res) { if (res < 0 || (size_t) res >= 128) return -1; sink(res); return 0; }";
        assert_eq!(upper_bound_at_sink(src, "res"), Some(128));
    }

    #[test]
    fn upper_bound_true_conjunction_and_operand_order() {
        assert_eq!(
            upper_bound_at_sink("void f(int i) { if (i >= 0 && 10 > i) sink(i); }", "i"),
            Some(10)
        );
        // `<=` known true is one past the tested value.
        assert_eq!(
            upper_bound_at_sink("void f(int i) { if (i <= 9) sink(i); }", "i"),
            Some(10)
        );
        // `>` known false is `<=`, so again one past.
        assert_eq!(
            upper_bound_at_sink("void f(int i) { if (i > 9) return; sink(i); }", "i"),
            Some(10)
        );
    }

    #[test]
    fn upper_bound_negation_flips_the_truth() {
        assert_eq!(
            upper_bound_at_sink("void f(int i) { if (!(i < 8)) return; sink(i); }", "i"),
            Some(8)
        );
    }

    #[test]
    fn upper_bound_proves_nothing_from_a_true_disjunction_or_lower_bound() {
        assert_eq!(
            upper_bound_at_sink("void f(int i, int c) { if (i < 8 || c) sink(i); }", "i"),
            None
        );
        assert_eq!(
            upper_bound_at_sink("void f(int i) { if (i < 0) return; sink(i); }", "i"),
            None
        );
        // A non-diverging guard body says nothing about the fall-through.
        assert_eq!(
            upper_bound_at_sink("void f(int i) { if (i >= 8) i++; sink(i); }", "i"),
            None
        );
    }

    #[test]
    fn test_branch_enclosing_consequence_is_true() {
        let out = branch_at_sink("void f(char *p) { if (p) { sink(p); } }");
        assert_eq!(out, vec![Some(true)]);
    }

    #[test]
    fn test_branch_enclosing_alternative_is_false() {
        let out = branch_at_sink("void f(char *p) { if (!p) { g(); } else { sink(p); } }");
        assert_eq!(out, vec![Some(false)]);
    }

    #[test]
    fn test_branch_lone_diverging_if_pins_following_site_false() {
        let out = branch_at_sink("void f(char *p) { if (!p) return; sink(p); }");
        assert_eq!(out, vec![Some(false)]);
    }

    #[test]
    fn test_branch_else_if_chain_reaching_past_itself_is_none() {
        // Control reaches sink() with `!p` never evaluated, when `a` held and
        // the first branch fell through. Neither condition may be credited.
        let out = branch_at_sink(
            "void f(int a, char *p) { if (a) { g(); } else if (!p) { return; } sink(p); }",
        );
        assert!(out.iter().all(|b| b.is_none()), "got {:?}", out);
    }

    #[test]
    fn test_branch_non_diverging_if_is_none() {
        let out = branch_at_sink("void f(char *p) { if (!p) { g(); } sink(p); }");
        assert!(out.iter().all(|b| b.is_none()), "got {:?}", out);
    }

    #[test]
    fn test_branch_logical_and_right_is_true() {
        let out = branch_at_sink("int f(char *p) { return p && sink(p); }");
        assert_eq!(out, vec![Some(true)]);
    }

    #[test]
    fn test_branch_logical_or_right_is_false() {
        // hostap's interworking.c:1457 shape: reaching the right operand means
        // the left disjunct was false.
        let out = branch_at_sink("int f(char *p) { return p == 0 || sink(p); }");
        assert_eq!(out, vec![Some(false)]);
    }

    #[test]
    fn test_branch_after_loop_is_none() {
        let out = branch_at_sink("void f(char *p) { while (p) { g(); } sink(p); }");
        assert!(out.iter().all(|b| b.is_none()), "got {:?}", out);
    }

    #[test]
    fn test_always_diverges_shapes() {
        let tree = parse_c_code(
            "void f(void) { { return; } { g(); } { g(); goto e; } { if (x) return; } }",
        );
        let blocks: Vec<_> =
            query::find_descendants_of_kind(tree.root_node(), "compound_statement")
                .into_iter()
                .filter(|b| b.parent().is_some_and(|p| p.kind() == "compound_statement"))
                .collect();
        let got: Vec<bool> = blocks.iter().map(always_diverges).collect();
        // return; / falls through / goto at the end / conditional return only
        assert_eq!(got, vec![true, false, true, false]);
    }

    #[test]
    fn early_return_guard_without_spaces_counts() {
        // The spelling that defeated the text patterns: `N<0`, not `N < 0`.
        assert!(guarded(
            "int f(int N){ if(N<0) return 0; return N+1; }",
            "N"
        ));
    }

    #[test]
    fn enclosing_branch_condition_counts() {
        assert!(guarded(
            "int f(int c){ if(c<128){ return c+1; } return 0; }",
            "c"
        ));
    }

    #[test]
    fn else_if_branch_carries_its_own_bound() {
        assert!(guarded(
            "int f(int c){ if(c<128){ return 0; } else if(c<65536){ return c+1; } return 0; }",
            "c"
        ));
    }

    #[test]
    fn loop_condition_bound_counts() {
        assert!(guarded(
            "int f(int argc){ int i; for(i=1;i<argc;i++){ return argc-1; } return 0; }",
            "argc"
        ));
    }

    #[test]
    fn reversed_operands_and_compound_bound_count() {
        assert!(guarded(
            "void f(struct s *p, unsigned idx){ if(idx>=p->num) return; while(idx+1<p->num) idx++; }",
            "idx"
        ));
        assert!(guarded(
            "int f(int n){ if(5>n) return 0; return n+1; }",
            "n"
        ));
    }

    #[test]
    fn guard_as_one_conjunct_counts() {
        assert!(guarded("int f(int n){ return n>0 && n+1; }", "n"));
    }

    #[test]
    fn negation_guard_counts() {
        assert!(guarded("int f(int n){ if(!n) return 0; return n*2; }", "n"));
    }

    #[test]
    fn guard_after_the_arithmetic_does_not_count() {
        assert!(!guarded(
            "int f(int n){ int d = n*2; if(n<0) return 0; return d; }",
            "n"
        ));
    }

    #[test]
    fn guard_in_a_sibling_branch_does_not_count() {
        assert!(!guarded(
            "int f(int flag, int n){ if(flag){ if(n<100) return n; return 0; } return n+1; }",
            "n"
        ));
    }

    #[test]
    fn a_comparison_containing_the_arithmetic_does_not_guard_it() {
        // `off+n > limit` can wrap before `>` is evaluated, so the check
        // cannot have bounded `n` beforehand.
        assert!(!guarded(
            "int f(unsigned off, unsigned n, unsigned limit){ if(off+n>limit) return 0; return 1; }",
            "n"
        ));
    }

    #[test]
    fn guard_on_a_different_variable_does_not_count() {
        assert!(!guarded(
            "int f(int m, int n){ if(m<0) return 0; return n+1; }",
            "n"
        ));
    }

    #[test]
    fn substring_of_another_identifier_is_not_the_variable() {
        // `len` is guarded; `n` is not, even though "n" occurs inside "len".
        assert!(!guarded(
            "int f(int len, int n){ if(len<0) return 0; return n+1; }",
            "n"
        ));
    }

    #[test]
    fn guard_and_arithmetic_inside_one_preproc_block_are_siblings() {
        // aurora-lint does not preprocess, so the `#if` keeps its own AST node and the
        // guard would otherwise be invisible to a block-level scan.
        assert!(guarded(
            "int f(int sock){\n#ifdef USE_SELECT\n if(sock<0) return 0;\n return sock+1;\n#endif\n}",
            "sock"
        ));
    }

    #[test]
    fn arbitrary_equality_bounds_nothing_for_overflow() {
        // `idx == SOME_CONST` excludes one value out of the range, leaving
        // `36 + idx*4` exactly as unbounded as before...
        let src = "int f(int idx){ if(idx==DATA_VERSION){ return 0; } return 36+idx*4; }";
        assert!(!guarded(src, "idx"));
        // ...but for a caller asking a bounds question rather than an overflow
        // question, pinning a variable to one value is a bound.
        assert!(guarded_at_arithmetic(src, "idx", ComparisonKind::Any));
    }

    #[test]
    fn equality_against_the_overflowing_extreme_is_the_guard() {
        assert!(guarded(
            "int f(int n){ if(n==INT_MIN){ return 0; } return n*-1; }",
            "n"
        ));
        assert!(guarded(
            "int f(int n){ if(n==SMALLEST_INT32){ return 0; } return n*-1; }",
            "n"
        ));
    }

    #[test]
    fn integer_limit_names_are_token_anchored() {
        assert!(is_integer_limit_name("INT_MIN"));
        assert!(is_integer_limit_name("SIZE_MAX"));
        assert!(is_integer_limit_name("SMALLEST_INT32"));
        assert!(!is_integer_limit_name("MAX_RETRIES"));
        assert!(!is_integer_limit_name("int_max"));
    }

    #[test]
    fn do_while_condition_does_not_guard_its_first_iteration() {
        assert!(!guarded(
            "int f(int n){ int t=0; do { t = n+1; } while(n>0); return t; }",
            "n"
        ));
    }
    /// Ask whether the loop-bound discharge proves `var` non-null at the last
    /// `var[...]` subscript in `src`.
    fn nonnull_by_loop_bound(src: &str, var: &str) -> bool {
        let tree = parse_c_code(src);
        let site = query::find_descendants_of_kind(tree.root_node(), "subscript_expression")
            .into_iter()
            .last()
            .expect("fixture has a subscript expression");
        is_nonnull_by_loop_bounded_exit_guard(var, &site, src)
    }

    #[test]
    fn test_loop_bound_discharges_disjunct_guard() {
        // hostap wpa_dbus_dict_append_string_array, reduced.
        assert!(nonnull_by_loop_bound(
            "int f(const char *key, const char **items, unsigned n) {
                 unsigned i;
                 if (!key || (!items && n != 0) || !begin(key))
                         return 0;
                 for (i = 0; i < n; i++)
                         use(items[i]);
                 return 1;
             }",
            "items"
        ));
    }

    #[test]
    fn test_loop_bound_accepts_positive_spelling_of_the_other_conjunct() {
        assert!(nonnull_by_loop_bound(
            "int f(const char **items, unsigned n) {
                 unsigned i;
                 if (!items && n > 0)
                         return 0;
                 for (i = 0; i < n; i++)
                         use(items[i]);
                 return 1;
             }",
            "items"
        ));
    }

    #[test]
    fn test_loop_bound_rejects_non_strict_bound() {
        // `i <= n` with i == 0 leaves n == 0 reachable, so the guard's other
        // conjunct is not discharged and `items` may still be null.
        assert!(!nonnull_by_loop_bound(
            "int f(const char **items, unsigned n) {
                 unsigned i;
                 if (!items && n != 0)
                         return 0;
                 for (i = 0; i <= n; i++)
                         use(items[i]);
                 return 1;
             }",
            "items"
        ));
    }

    #[test]
    fn test_loop_bound_rejects_index_written_in_body() {
        assert!(!nonnull_by_loop_bound(
            "int f(const char **items, int n) {
                 int i;
                 if (!items && n != 0)
                         return 0;
                 for (i = 0; i < n; i++) {
                         i = -1;
                         use(items[i]);
                 }
                 return 1;
             }",
            "items"
        ));
    }

    #[test]
    fn test_loop_bound_rejects_guard_with_else() {
        // An `else` makes the guard a branch, not a bail-out.
        assert!(!nonnull_by_loop_bound(
            "int f(const char **items, unsigned n) {
                 unsigned i;
                 if (!items && n != 0)
                         log();
                 else
                         other();
                 for (i = 0; i < n; i++)
                         use(items[i]);
                 return 1;
             }",
            "items"
        ));
    }

    #[test]
    fn test_loop_bound_rejects_without_a_loop() {
        assert!(!nonnull_by_loop_bound(
            "int f(const char **items, unsigned n) {
                 if (!items && n != 0)
                         return 0;
                 use(items[0]);
                 return 1;
             }",
            "items"
        ));
    }

    #[test]
    fn test_loop_bound_rejects_when_guard_conjunct_is_unrelated() {
        // `other != 0` is not the loop bound, so nothing discharges it.
        assert!(!nonnull_by_loop_bound(
            "int f(const char **items, unsigned n, unsigned other) {
                 unsigned i;
                 if (!items && other != 0)
                         return 0;
                 for (i = 0; i < n; i++)
                         use(items[i]);
                 return 1;
             }",
            "items"
        ));
    }
    /// Ask whether the case-split enumeration proves `var` non-null at the
    /// last member access in `src`.
    fn nonnull_by_case_split(src: &str, var: &str) -> bool {
        let tree = parse_c_code(src);
        let site = query::find_descendants_of_kind(tree.root_node(), "field_expression")
            .into_iter()
            .last()
            .expect("fixture has a member access");
        is_nonnull_by_exhaustive_case_guards(var, &site, src)
    }

    #[test]
    fn test_case_split_three_guards_prove_both_operands() {
        // hostap x509_name_compare, reduced. The reported dereference is `b`,
        // and the same split proves `a`.
        let src = "int f(struct n *a, struct n *b) {
                       if (!a && b)  return -1;
                       if (a && !b)  return 1;
                       if (!a && !b) return 0;
                       return a->num < b->num;
                   }";
        assert!(nonnull_by_case_split(src, "b"));
        assert!(nonnull_by_case_split(src, "a"));
    }

    #[test]
    fn test_case_split_incomplete_split_proves_nothing() {
        // Drop the (!a && !b) case: both null survives, so `a` may be null.
        assert!(!nonnull_by_case_split(
            "int f(struct n *a, struct n *b) {
                 if (!a && b) return -1;
                 if (a && !b) return 1;
                 return a->num;
             }",
            "a"
        ));
    }

    #[test]
    fn test_case_split_accepts_explicit_null_comparisons() {
        let src = "int f(struct n *a, struct n *b) {
                       if (a == NULL && b != NULL) return -1;
                       if (a != NULL && b == NULL) return 1;
                       if (a == NULL && b == NULL) return 0;
                       return a->num < b->num;
                   }";
        assert!(nonnull_by_case_split(src, "b"));
    }

    #[test]
    fn test_case_split_rejects_when_a_variable_is_reassigned() {
        // `b` is written after the split, so the guards no longer describe it.
        assert!(!nonnull_by_case_split(
            "int f(struct n *a, struct n *b, struct n *c) {
                 if (!a && b)  return -1;
                 if (a && !b)  return 1;
                 if (!a && !b) return 0;
                 b = c;
                 return a->num < b->num;
             }",
            "b"
        ));
    }

    #[test]
    fn test_case_split_rejects_non_bailout_guard() {
        // The third guard falls through instead of returning, so reaching the
        // dereference does not mean it failed.
        assert!(!nonnull_by_case_split(
            "int f(struct n *a, struct n *b) {
                 if (!a && b)  return -1;
                 if (a && !b)  return 1;
                 if (!a && !b) log();
                 return a->num < b->num;
             }",
            "a"
        ));
    }

    #[test]
    fn test_case_split_ignores_unmodellable_guard_conservatively() {
        // `strcmp(...)` is not a nullness literal, so that guard is dropped --
        // which leaves the split incomplete rather than over-claiming.
        assert!(!nonnull_by_case_split(
            "int f(struct n *a, struct n *b) {
                 if (!a && b) return -1;
                 if (a && !b) return 1;
                 if (strcmp(x, y)) return 0;
                 return a->num < b->num;
             }",
            "a"
        ));
    }

    #[test]
    fn test_case_split_single_null_guard_still_proves_nonnull() {
        assert!(nonnull_by_case_split(
            "int f(struct n *a) { if (!a) return 0; return a->num; }",
            "a"
        ));
    }

    /// The first `call_expression` whose callee is spelled `name`.
    fn call_named<'a>(root: Node<'a>, src: &str, name: &str) -> Node<'a> {
        query::find_descendants_of_kind(root, "call_expression")
            .into_iter()
            .find(|c| {
                c.child_by_field_name("function")
                    .is_some_and(|f| f.utf8_text(src.as_bytes()).unwrap() == name)
            })
            .unwrap()
    }

    fn runs_before(src: &str) -> bool {
        let tree = parse_c_code(src);
        let root = tree.root_node();
        runs_before_on_every_path(
            &call_named(root, src, "step"),
            &call_named(root, src, "target"),
        )
    }

    fn always(src: &str) -> bool {
        let tree = parse_c_code(src);
        always_executes(&call_named(tree.root_node(), src, "step"))
    }

    #[test]
    fn runs_before_accepts_guard_condition_and_do_body() {
        assert!(runs_before(
            "void f(int p) { if (p) { step(); target(); } }"
        ));
        assert!(runs_before(
            "void f(void) { if (0 != step()) return; target(); }"
        ));
        assert!(runs_before(
            "void f(void) { do { step(); } while (0); target(); }"
        ));
        assert!(runs_before(
            "void f(int m) { switch (m) { default: step(); target(); break; } }"
        ));
    }

    #[test]
    fn runs_before_rejects_branches_and_jumps() {
        assert!(!runs_before("void f(int p) { if (p) step(); target(); }"));
        assert!(!runs_before(
            "void f(int p) { if (p || step()) {} target(); }"
        ));
        assert!(!runs_before(
            "void f(int m) { switch (m) { case 1: step(); case 2: target(); } }"
        ));
        assert!(!runs_before(
            "void f(int n) { int i; for (i = 0; i < n; step()) {} target(); }"
        ));
        assert!(!runs_before(
            "void f(int p) { if (p) goto out; step(); out: target(); }"
        ));
        assert!(!runs_before(
            "void f(int p) { do { if (p) break; step(); } while (0); target(); }"
        ));
        assert!(!runs_before("void f(void) { target(); step(); }"));
    }

    #[test]
    fn always_executes_respects_early_returns_and_jumps() {
        assert!(always("void f(void) { step(); }"));
        assert!(always("void f(void) { if (step()) {} }"));
        assert!(always("void f(int p) { step(); if (p) return; }"));
        assert!(!always("void f(int p) { if (p) return; step(); }"));
        assert!(!always("void f(int p) { if (p) step(); }"));
        assert!(!always("void f(int p) { if (p) goto out; step(); out: ; }"));
    }

    fn runs_from(src: &str) -> bool {
        let tree = parse_c_code(src);
        let root = tree.root_node();
        runs_on_every_path_from(
            &call_named(root, src, "step"),
            &call_named(root, src, "from"),
        )
    }

    #[test]
    fn runs_from_follows_the_origin_into_its_own_arm() {
        assert!(runs_from("void f(int c) { if (c) { from(); step(); } }"));
        assert!(runs_from("void f(void) { from(); if (!step()) return; }"));
        assert!(!runs_from("void f(int c) { from(); if (c) step(); }"));
        assert!(!runs_from(
            "void f(int c) { from(); if (c) goto out; out: step(); }"
        ));
        assert!(!runs_from("void f(void) { step(); from(); }"));
    }

    /// `preproc_choices_outside` over the `step()` and `target()` calls.
    fn choices(src: &str) -> Vec<PreprocChoice> {
        let tree = parse_c_code(src);
        let call = |name: &str| {
            query::find_descendants_of_kind(tree.root_node(), "call_expression")
                .into_iter()
                .find(|c| {
                    c.child_by_field_name("function")
                        .is_some_and(|f| f.utf8_text(src.as_bytes()).unwrap() == name)
                })
                .unwrap()
        };
        preproc_choices_outside(&call("step"), &call("target"), src)
    }

    #[test]
    fn an_ifdef_else_pair_is_one_complete_two_arm_choice() {
        let got = choices(
            "void f(void) {\n#ifdef _WIN32\n    step();\n#else\n    other();\n#endif\n    target();\n}\n",
        );
        assert_eq!(got.len(), 1);
        assert!(got[0].complete);
        assert_eq!(got[0].arms.len(), 2);
    }

    #[test]
    fn an_ifdef_without_else_is_incomplete() {
        let got =
            choices("void f(void) {\n#ifdef USE_LOCK\n    step();\n#endif\n    target();\n}\n");
        assert_eq!(got.len(), 1);
        assert!(!got[0].complete);
        assert_eq!(got[0].arms.len(), 1);
    }

    #[test]
    fn an_if_elif_else_chain_has_three_arms_whichever_holds_the_step() {
        let src = "void f(void) {\n#if A\n    a();\n#elif B\n    step();\n#else\n    c();\n#endif\n    target();\n}\n";
        let got = choices(src);
        assert_eq!(got.len(), 1);
        assert!(got[0].complete);
        assert_eq!(got[0].arms.len(), 3);
        let step_at = src.find("step").unwrap();
        assert!(got[0].arms[1].0 <= step_at && step_at < got[0].arms[1].1);
    }

    #[test]
    fn a_literal_condition_marks_the_arms_it_rules_out() {
        let got = choices(
            "void f(void) {\n#if 0\n    other();\n#else\n    step();\n#endif\n    target();\n}\n",
        );
        assert_eq!(got[0].dead, vec![true, false]);
        let got = choices("void f(void) {\n#if 1\n    step();\n#endif\n    target();\n}\n");
        assert!(
            got[0].complete,
            "#if 1 compiles its arm in every configuration"
        );
        let got = choices("void f(void) {\n#ifdef __cplusplus\n    other();\n#else\n    step();\n#endif\n    target();\n}\n");
        assert_eq!(
            got[0].dead,
            vec![false, false],
            "a macro condition is never dead here"
        );
    }

    #[test]
    fn a_step_and_target_in_one_arm_is_no_choice() {
        assert!(
            choices("void f(void) {\n#ifdef X\n    step();\n    target();\n#endif\n}\n").is_empty()
        );
        assert!(choices("void f(void) { step(); target(); }").is_empty());
    }

    /// Sources covering every relation the `_in` variants reproduce: `&&` and
    /// `||` operands, else-if chains, loops, `?:`, `switch`, preprocessor
    /// arms, `goto`, an early `return`, a `do`-`while`, and a function nested
    /// in a block.
    const EQUIVALENCE_SOURCES: &[&str] = &[
        "int f(int *p, int *q, int n) {\n\
             int x = 0;\n\
             if (p && *p > 0 && q) { x = g(p, q); }\n\
             else if (n > 3 || !q) { x = h(n); }\n\
             else if (p != 0) { p = q; x = g(p, n ? q : p); }\n\
             while (n-- > 0 && p) { x += *p; sink(p, x); }\n\
             for (int i = 0; i < n; i++) { if (i > 2) break; sink(q, i); }\n\
             do { x--; sink(p, x); } while (x > 0 && q);\n\
             switch (n) { case 1: sink(p, n); break; default: x = q ? *q : 0; }\n\
             return x > 0 ? g(p, q) : h(x);\n\
         }\n",
        "int f(int *p, int n) {\n\
             int *q = p;\n\
             if (!p) goto out;\n\
             q = p + 1;\n\
             sink(q, *p);\n\
         out:\n\
             sink(p, n);\n\
             return n;\n\
         }\n",
        "void f(char *p, int n) {\n\
             if (n < 0) return;\n\
             p[0] = 1;\n\
         #ifdef X\n\
             if (p) sink(p, n);\n\
         #else\n\
             sink(p, n + 1);\n\
         #endif\n\
             if (n > 4 && p[1]) { char *r = p; r = r + n; sink(r, n); }\n\
         }\n",
        "void outer(int *p) {\n\
             int x = 1;\n\
             if (p) {\n\
                 void inner(int *q) { if (q && x) sink(q, x); }\n\
                 inner(p);\n\
             }\n\
         }\n",
    ];

    /// Each `_in` variant answers exactly as its climbing namesake, at every
    /// identifier and call of every equivalence source, whether the
    /// ancestors come from a descent of the root or of the function.
    #[test]
    fn site_ancestors_answer_as_the_climb_does() {
        let mut sites_with_conditions = 0;
        let mut derefs_seen = 0;
        let mut assignments_seen = 0;
        for src in EQUIVALENCE_SOURCES {
            let tree = parse_c_code(src);
            let root = tree.root_node();
            let sites = query::find_descendants(root, |n| {
                matches!(
                    n.kind(),
                    "identifier" | "call_expression" | "binary_expression"
                )
            });
            assert!(!sites.is_empty());
            for site in &sites {
                let func = find_containing_function_for_test(site);
                let mut builders =
                    vec![SiteAncestors::new(&root, site).expect("site is under the root")];
                if let Some(f) = func {
                    builders
                        .push(SiteAncestors::new(&f, site).expect("site is under its function"));
                }
                let ids = |v: Vec<Node>| v.iter().map(|n| n.id()).collect::<Vec<_>>();
                if !dominating_conditions(site).is_empty() {
                    sites_with_conditions += 1;
                }
                for anc in &builders {
                    assert_eq!(
                        ids(dominating_conditions(site)),
                        ids(dominating_conditions_in(anc)),
                        "{src}"
                    );
                    let with = |v: Vec<(Node, Option<bool>)>| {
                        v.iter().map(|(n, b)| (n.id(), *b)).collect::<Vec<_>>()
                    };
                    assert_eq!(
                        with(dominating_conditions_with_branches(site)),
                        with(dominating_conditions_with_branches_in(anc)),
                        "{src}"
                    );
                    for var in ["p", "q", "r", "x"] {
                        let deref = has_dominating_dereference(var, site, src);
                        derefs_seen += usize::from(deref);
                        assert_eq!(
                            deref,
                            has_dominating_dereference_in(var, anc, src),
                            "{var} in {src}"
                        );
                        if let Some(body) = func.and_then(|f| f.child_by_field_name("body")) {
                            let index = WriteIndex::new(&body, src);
                            let stmt =
                                |a: Option<DominatingAssignment>| a.map(|a| a.statement.id());
                            let climbed = stmt(dominating_assignment(var, site, src, &index));
                            assignments_seen += usize::from(climbed.is_some());
                            assert_eq!(
                                climbed,
                                stmt(dominating_assignment_in(var, anc, src, &index)),
                                "{var} in {src}"
                            );
                        }
                    }
                    if site.kind() == "call_expression" {
                        assert_eq!(
                            call_arg_guards(site, src),
                            call_arg_guards_in(anc, src),
                            "{src}"
                        );
                    }
                }
            }
        }
        // Not vacuous: the sources exercise each relation.
        assert!(sites_with_conditions > 20, "{sites_with_conditions}");
        assert!(
            derefs_seen > 0 && assignments_seen > 0,
            "{derefs_seen} {assignments_seen}"
        );
        let nested = parse_c_code(EQUIVALENCE_SOURCES[3]);
        assert!(
            query::find_descendants_of_kind(nested.root_node(), "function_definition")
                .iter()
                .any(|f| f.parent().is_some_and(|p| p.kind() == "compound_statement")),
            "the last source nests a function in a block"
        );
    }

    /// `collect_call_arg_guards` carries its walk's stack as each call's
    /// ancestors; the result is what asking every call on its own gives.
    #[test]
    fn collected_call_arg_guards_match_per_call_answers() {
        for src in EQUIVALENCE_SOURCES {
            let tree = parse_c_code(src);
            let mut collected = std::collections::HashMap::new();
            collect_call_arg_guards(&tree.root_node(), src, &mut collected);
            let mut expected: std::collections::HashMap<String, Vec<Vec<bool>>> =
                std::collections::HashMap::new();
            let mut calls = query::find_descendants_of_kind(tree.root_node(), "call_expression");
            calls.sort_by_key(|c| c.start_byte());
            for call in calls {
                let callee = call.child_by_field_name("function").unwrap();
                if callee.kind() == "identifier" {
                    expected
                        .entry(get_node_text(&callee, src).to_string())
                        .or_default()
                        .push(call_arg_guards(&call, src));
                }
            }
            assert_eq!(collected, expected, "{src}");
        }
    }

    /// `always_executes_in` answers as `always_executes` for every node whose
    /// innermost function is the one its facts were taken from -- across a
    /// `goto`, an early `return` and a `do`-`while`.
    #[test]
    fn always_executes_in_answers_as_always_executes() {
        let mut seen = std::collections::HashSet::new();
        for src in EQUIVALENCE_SOURCES {
            let tree = parse_c_code(src);
            for func in query::find_descendants_of_kind(tree.root_node(), "function_definition") {
                let facts = FunctionJumpFacts::new(&func);
                for node in query::find_descendants(func, |_| true) {
                    if find_containing_function_for_test(&node).map(|f| f.id()) != Some(func.id()) {
                        continue;
                    }
                    let climbed = always_executes(&node);
                    seen.insert(climbed);
                    assert_eq!(
                        climbed,
                        always_executes_in(&func, &facts, &node),
                        "{} at {} in {src}",
                        node.kind(),
                        node.start_byte()
                    );
                }
            }
        }
        assert_eq!(seen.len(), 2, "both answers occur");
    }

    fn find_containing_function_for_test<'a>(node: &Node<'a>) -> Option<Node<'a>> {
        query::find_ancestor(*node, |a| a.kind() == "function_definition")
    }
}
