// Common AST utilities for CERT C rules
// This module provides reusable functions for navigating and extracting information from the C AST

use crate::utility::cert_c::data_model::{IntFacts, IntWidth};
use crate::utility::cert_c::node_children::NodeChildren;
use crate::utility::cert_c::node_index::{NearestColumn, NodeIndex};
use crate::utility::cert_c::pp_tokens;
use lang_parsing_substrate::query;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

// ============================================================================
// Node Text Extraction
// ============================================================================

/// Extract the text content of a node from the source code
pub fn get_node_text<'a>(node: &Node, source: &'a str) -> &'a str {
    query::node_text(*node, source.as_bytes())
}

/// Does this call's name look like a custom deallocator (destroy_*, free_*,
/// delete_*, cleanup_*, release_*, close_*, or the matching suffix forms)?
///
/// A name is not evidence of a free, and no analysis reads this: a call
/// frees only where a body, a macro expansion or a project declaration shows
/// it (`call_roles::frees_argument`, `FunctionSummary::frees_params`). It
/// survives for `--report-deallocator-candidates`, which lists callees of
/// this shape that nothing proves, so a user can declare the real ones.
pub fn is_deallocation_call_name(func_name: &str) -> bool {
    if crate::analyze::macro_semantics::is_container_unlink_macro(func_name) {
        return false;
    }
    let lower_name = func_name.to_lowercase();
    lower_name.starts_with("destroy_")
        || lower_name.starts_with("free_")
        || lower_name.starts_with("delete_")
        || lower_name.starts_with("cleanup_")
        || lower_name.starts_with("release_")
        || lower_name.starts_with("close_")
        || lower_name.ends_with("_destroy")
        || lower_name.ends_with("_free")
        || lower_name.ends_with("_delete")
        || lower_name.ends_with("_cleanup")
        || lower_name.ends_with("_release")
        || lower_name.ends_with("_close")
}

/// Extract the text content of a node as an owned String
pub fn get_node_text_owned(node: &Node, source: &str) -> String {
    query::node_text(*node, source.as_bytes()).to_string()
}

/// Extract a node's text with comment, string-literal, and char-literal spans
/// blanked out (replaced with spaces, preserving byte offsets/length).
///
/// For rules whose heuristics are too intricate to safely re-derive as pure
/// AST structural checks, this lets an existing text-substring heuristic run
/// against sanitized text instead — so a `.contains("UINT_MAX")` or similar
/// pattern can no longer be spoofed by a comment or string literal elsewhere
/// in the scanned span (a real false-negative risk: silent suppression of a
/// genuine violation, which is the worse failure direction for a security tool).
pub fn get_sanitized_node_text(node: &Node, source: &str) -> String {
    let start = node.start_byte();
    let end = node.end_byte();
    let mut bytes = source.as_bytes()[start..end].to_vec();
    for lit in
        query::find_descendants_of_kinds(*node, &["comment", "string_literal", "char_literal"])
    {
        let lit_start = lit.start_byte().max(start);
        let lit_end = lit.end_byte().min(end);
        if lit_start < lit_end {
            // Blank every byte except embedded newlines, so a multi-line
            // comment/string doesn't collapse onto one line — callers that
            // scan sanitized text line-by-line (`.lines()`) rely on the
            // original line structure being preserved.
            for b in &mut bytes[(lit_start - start)..(lit_end - start)] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

// ============================================================================
// AST Navigation
// ============================================================================

/// A per-file cache of every AST node's parent, so an ancestor walk pays
/// O(1) per step instead of O(depth).
///
/// `tree_sitter::Node::parent()` is not a pointer hop -- it recovers a parent
/// by descending from the tree root, so one call costs O(depth). A rule that
/// walks up from a node therefore pays O(depth^2), and running that once per
/// descendant of a file whose node count grows with its nesting depth is
/// cubic. On the 2,000-level `if`-nesting fixture that cost ~24 s total
/// across the whole rule set (this repo); STR34-C alone spent 2.9 s
/// there re-descending from the root once per identifier.
///
/// Build one map per file with `ParentMap::new(root)` (a single pre-order
/// walk, O(n)), then hand `&ParentMap` to the ancestor helpers below. Any
/// rule that walks ancestors more than a bounded few levels should use this
/// -- pattern (3) in `docs/design/internal-capability-catalog.md`, alongside
/// prune-on-the-way-down and carry-a-stack.
pub struct ParentMap<'a> {
    parents: std::collections::HashMap<usize, Node<'a>>,
}

impl<'a> ParentMap<'a> {
    /// Build a parent map for every node in `root`'s subtree with a single
    /// pre-order walk (O(n) nodes, O(1) per step).
    pub fn new(root: Node<'a>) -> Self {
        let mut parents = std::collections::HashMap::new();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                parents.insert(child.id(), node);
                stack.push(child);
            }
        }
        Self { parents }
    }

    /// The direct parent of `node`, or `None` if `node` is the map's root.
    pub fn parent_of(&self, node: Node<'a>) -> Option<Node<'a>> {
        self.parents.get(&node.id()).copied()
    }

    /// The nearest strict ancestor of `node` satisfying `pred`, or `None`.
    pub fn find_ancestor(
        &self,
        node: Node<'a>,
        mut pred: impl FnMut(Node<'a>) -> bool,
    ) -> Option<Node<'a>> {
        let mut cur = self.parent_of(node);
        while let Some(n) = cur {
            if pred(n) {
                return Some(n);
            }
            cur = self.parent_of(n);
        }
        None
    }
}

/// Find the containing function definition for a given node
/// Returns the function_definition node that contains the given node
pub fn find_containing_function<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    if node.kind() == "function_definition" {
        return Some(*node);
    }
    ancestors(node).find(|a| a.kind() == "function_definition")
}

/// Every descendant of `root` matching one of `kinds` that lies **outside**
/// any function definition, found by pruning at `function_definition` on the
/// way down.
///
/// Use this instead of collecting all descendants and rejecting the ones
/// [`find_containing_function`] answers for. `Node::parent()` is not a
/// pointer hop: tree-sitter recovers a parent by descending from the tree
/// root, so it costs O(depth). An ancestor query per candidate therefore
/// costs O(depth²), and running one over a whole file whose node count grows
/// with its nesting depth makes the pass cubic — 800 nested `if`s took
/// CON40-C 23 s before this replaced two such filters (this repo).
/// Pruning is O(n) and needs no ancestor query at all.
pub fn file_scope_descendants_of_kinds<'a>(root: Node<'a>, kinds: &[&str]) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "function_definition" {
            continue;
        }
        if kinds.contains(&node.kind()) {
            out.push(node);
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'a>> = node.children(&mut cursor).collect();
        stack.extend(children.into_iter().rev());
    }
    out
}

/// Every descendant of `root` matching one of `kinds`, in the pre-order
/// [`query::find_descendants_of_kinds`] yields (root included), each paired
/// with a fact about its ancestors carried down on the way: a node's state is
/// `step(&parent_state, parent)`, folded from `init` at `root`. `root`'s own
/// state is `init`.
///
/// This is the carry-it-down form of a per-node ancestor climb. Asking a
/// climbing predicate ("inside `sizeof`?", "which function?") of every
/// candidate pays O(depth) `Node::parent()` calls of O(depth) each, so a file
/// whose candidates nest as deep as they are many (a long `a + b + ...` chain,
/// an `else if` ladder) costs the cube of its size; here every node pays one
/// `step`.
pub fn descendants_of_kinds_with<'a, S: Clone>(
    root: Node<'a>,
    kinds: &[&str],
    init: S,
    step: impl Fn(&S, Node<'a>) -> S,
) -> Vec<(Node<'a>, S)> {
    let mut out = Vec::new();
    let mut stack = vec![(root, init)];
    while let Some((node, state)) = stack.pop() {
        let mut cursor = node.walk();
        let children: Vec<Node<'a>> = node.children(&mut cursor).collect();
        if !children.is_empty() {
            let inner = step(&state, node);
            stack.extend(children.into_iter().rev().map(|c| (c, inner.clone())));
        }
        if kinds.contains(&node.kind()) {
            out.push((node, state));
        }
    }
    out
}

/// The file-scope items of `root`, in source order: its children, looking
/// through every preprocessor conditional (`#if`/`#ifdef`/`#elif`/`#else`
/// arm) and every parser `ERROR` node on the way, and stopping everywhere
/// else. A `function_definition`, `declaration`, `preproc_def` or
/// `preproc_call` is yielded as an item, never entered.
///
/// The `ERROR` half is the reason this exists. tree-sitter has no
/// preprocessor, and one construct it cannot place (a macro that expands to
/// a `case` label, a `##` paste in a `#define`) can make its recovery wrap
/// the rest of the file in ONE `ERROR` node. The definitions inside it still
/// parse normally, as that node's children (ADR-0008), but a walk that steps
/// into `preproc_*` and not into `ERROR` misses every one of them: mbedtls
/// `ssl_tls12_client.c` hid its ~40 functions that way, and hostap `sme.c`
/// hid the `static const` that bounded a divisor, so INT33-C reported a
/// division by zero.
///
/// Unlike [`file_scope_descendants_of_kinds`], which enters every node
/// outside a function, this does not reach into a declaration's initializer
/// or a struct body, and it yields the function definitions themselves.
pub fn top_level_items<'a>(root: Node<'a>) -> TopLevelItems<'a> {
    TopLevelItems::new(root, true)
}

/// [`top_level_items`] without entering `#if` arms: the root's children,
/// looking through parser `ERROR` nodes only.
///
/// For a walk that reads the file's direct children and has never chosen
/// among `#if` arms. Entering them is a separate decision with its own
/// cost: a name declared in two arms of an `#ifdef` (sel4's
/// `profiler_entries`, sized differently in each) has no one declaration in
/// the built program, since which arm compiles is a configuration this
/// analysis does not know (ADR-0010), and a lookup that took the first
/// would turn a guess into a bound a rule reports from. An `ERROR` is not a
/// configuration choice, so its items are always the file's. A lookup for a
/// name in an arm also reads that arm's own items, this way, from the arm
/// ([`file_scope_binder_seen_from`]).
pub fn top_level_items_outside_arms<'a>(root: Node<'a>) -> TopLevelItems<'a> {
    #[cfg(test)]
    TOP_LEVEL_WALKS.with(|n| n.set(n.get() + 1));
    TopLevelItems::new(root, false)
}

/// The iterator [`top_level_items`] and [`top_level_items_outside_arms`]
/// return.
pub struct TopLevelItems<'a> {
    /// Nodes still to visit, the next one last.
    stack: Vec<Node<'a>>,
    /// Whether to look through `#if`/`#ifdef`/`#elif`/`#else` arms.
    arms: bool,
}

impl<'a> TopLevelItems<'a> {
    fn new(root: Node<'a>, arms: bool) -> Self {
        let mut stack: Vec<Node<'a>> = root.child_nodes().collect();
        stack.reverse();
        TopLevelItems { stack, arms }
    }

    /// Whether this walk looks through a node of this kind.
    fn is_transparent(&self, kind: &str) -> bool {
        kind == "ERROR" || (self.arms && is_conditional_arm(kind))
    }
}

/// Whether a node of this kind is an arm of a preprocessor conditional.
fn is_conditional_arm(kind: &str) -> bool {
    matches!(
        kind,
        "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" | "preproc_else"
    )
}

/// Whether the file-scope item `item` sits in an `#if` arm rather than
/// directly in the file (looking through parser `ERROR` nodes): an item
/// [`top_level_items_outside_arms`] does not yield. `false` inside a
/// function, where an arm does not make a declaration file scope.
pub fn in_a_file_scope_arm(item: &Node) -> bool {
    for ancestor in ancestors(item) {
        match ancestor.kind() {
            "translation_unit" | "function_definition" => return false,
            kind if is_conditional_arm(kind) => {
                return find_containing_function(&ancestor).is_none();
            }
            _ => {}
        }
    }
    false
}

impl<'a> Iterator for TopLevelItems<'a> {
    type Item = Node<'a>;

    fn next(&mut self) -> Option<Node<'a>> {
        while let Some(node) = self.stack.pop() {
            if !self.is_transparent(node.kind()) {
                return Some(node);
            }
            let start = self.stack.len();
            self.stack.extend(node.child_nodes());
            self.stack[start..].reverse();
        }
        None
    }
}

/// Walk up from `ident_node` through enclosing scopes — `compound_statement`
/// blocks and `for_statement` init clauses — to find the nearest
/// `declaration` that binds `name`, preferring the latest (highest byte
/// offset) such declaration before `ident_node`'s own position within each
/// scope. Correctly disambiguates shadowed re-declarations of the same name
/// in sibling or nested blocks — unlike a whole-function text/regex scan,
/// which cannot tell two different declarations of the same identifier
/// apart.
///
/// `for (int i = 0; i < n; i++) { ... }` declares `i` as a direct child of
/// the `for_statement` itself, not of any `compound_statement` — its scope
/// is the whole for-statement (condition, update, and body). A search that
/// only scanned `compound_statement` children would never find it, making
/// every read of a for-loop variable (in the condition, the update, or the
/// body) fail to resolve back to its own declaration.
///
/// A scope's own declaration search is preprocessor-transparent: `#ifdef
/// X ... #endif` is textual inclusion, not a new C scope, so `int color;`
/// written inside one has the same enclosing-block scope as if it were
/// written directly — a read anywhere else in that same block (inside a
/// different `#ifdef`/`#else` branch, or after the `#endif` entirely) must
/// still resolve back to it. Scanning only literal `declaration`-kind
/// direct children would miss any declaration nested one or more
/// `preproc_if`/`preproc_ifdef`/`preproc_elif`/`preproc_else` levels down.
///
/// Stops at the function body (does not resolve to a parameter — callers
/// needing that should also check `is_function_parameter` separately).
pub fn find_enclosing_declaration_for_identifier<'a>(
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    find_enclosing_declaration_for_identifier_in(&tree_root(ident_node), ident_node, name, source)
}

/// [`find_enclosing_declaration_for_identifier`] by climbing from
/// `ident_node` with `Node::parent`, at O(depth²).
fn find_enclosing_declaration_for_identifier_climbing<'a>(
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    #[cfg(test)]
    CLIMBS.with(|n| n.set(n.get() + 1));
    let mut scopes = Vec::new();
    let mut search_from = *ident_node;
    while let Some(scope) = query::find_ancestor(search_from, |n| is_declaration_scope(&n)) {
        scopes.push(scope);
        search_from = scope;
    }
    find_declaration_in_scope_chain(&scopes, ident_node.start_byte(), name, source)
}

/// The root of the tree holding `node`, in constant time.
///
/// Climbing to it with `Node::parent` costs O(depth²): tree-sitter answers
/// each `parent()` by descending from the root. Every node carries a
/// pointer to its tree, and the tree knows its root, so this asks the tree.
///
/// The crate denies `unsafe` code, and this is its one exception. The
/// tree-sitter bindings give no safe way to get from a node to its tree,
/// and the substrate's root-down queries (`query::ancestors`,
/// `find_ancestor_from_root`) need the root in hand; without it every
/// outward walk from a deep node is O(depth²). The call is sound because
/// the tree outlives every node borrowed from it.
#[allow(unsafe_code)]
pub fn tree_root<'a>(node: &Node<'a>) -> Node<'a> {
    let raw = node.into_raw();
    // SAFETY: `raw.tree` is the tree `node` was read from, which outlives
    // `'a` because `node` borrows it for `'a`; tree-sitter's own
    // `Tree::root_node` is this same call on that pointer, and the node it
    // returns is never null.
    unsafe { Node::from_raw(tree_sitter::ffi::ts_tree_root_node(raw.tree)) }
}

/// The nodes strictly between `root` and `node` on the way down, outermost
/// first, found by descending from `root` with `child_with_descendant`.
/// `None` when `node` is not under `root`.
///
/// This is the ancestor chain `Node::parent()` would climb, at O(depth)
/// total instead of O(depth) per step: tree-sitter recovers a parent by
/// descending from the tree root, so a climb of `d` levels costs O(d²).
pub fn ancestors_from_root<'a>(root: &Node<'a>, node: &Node<'a>) -> Option<Vec<Node<'a>>> {
    #[cfg(test)]
    DESCENTS.with(|n| n.set(n.get() + 1));
    let mut path = Vec::new();
    let mut current = *root;
    while current.id() != node.id() {
        if current.id() != root.id() {
            path.push(current);
        }
        current = current.child_with_descendant(*node)?;
    }
    Some(path)
}

/// `node`'s ancestors, innermost first and ending at the tree's root: the
/// nodes a `Node::parent` climb visits, from the substrate's one descent
/// (`query::ancestors`) from [`tree_root`]. The climb costs O(depth) a
/// step, so O(depth²) to the top; this costs O(depth). The substrate's
/// `_from_root` queries need the root in hand; this finds it.
pub fn ancestors<'a>(node: &Node<'a>) -> impl Iterator<Item = Node<'a>> {
    query::ancestors(tree_root(node), *node).into_iter().rev()
}

/// [`find_enclosing_declaration_for_identifier`] for a caller that has the
/// tree's root, at O(depth) per identifier rather than O(depth²): the scope
/// chain comes from one descent ([`ancestors_from_root`]) instead of a
/// `parent()` climb. Same answer; falls back to the climb if `ident_node`
/// is not under `root`.
pub fn find_enclosing_declaration_for_identifier_in<'a>(
    root: &Node<'a>,
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    ScopeDeclarations::default()
        .find_enclosing_declaration_for_identifier_in(root, ident_node, name, source)
}

/// The declarations directly in each scope, as
/// [`find_declaration_in_scope_chain`] reads them, collected once per scope
/// for every identifier resolved through one value. Without it each
/// resolution reads every statement of every enclosing block again, so
/// resolving each identifier of a long function is quadratic in its length.
///
/// The file-scope `declaration`s outside conditional arms are read once
/// too, and those directly in each arm around an identifier: a name no block
/// or parameter binds is looked up among them, and walking the translation
/// unit for each such identifier is quadratic in a file whose top level
/// holds thousands of `#ifdef` groups.
///
/// Keyed by node id, so one value serves one tree and must not outlive it.
/// The `_in` resolvers here give the answers the free functions of the same
/// name give.
///
/// One built with [`ScopeDeclarations::indexed`] also finds the scopes
/// around an identifier without descending from the root to it: it indexes
/// the tree once ([`NodeIndex`]) and steps from each scope or function
/// around the identifier straight to the next, so a resolution costs the
/// scopes around the identifier, not its depth. Hold such a value for a
/// whole file; the index costs a pass over the tree.
///
/// Each scope's declarations, the file-scope items and each function's
/// parameter declarations are indexed by the names they may bind once a
/// value has asked of them twice, so a lookup reads the few that may bind
/// its name rather than all of them: resolving every name of a block, a file
/// or a parameter list that declares N of them was quadratic in N. A value
/// asked once, as a free resolver's is, scans as before and builds nothing.
#[derive(Default)]
pub struct ScopeDeclarations<'a> {
    by_scope: std::cell::RefCell<HashMap<usize, std::rc::Rc<Binders<'a>>>>,
    globals: std::cell::RefCell<HashMap<usize, std::rc::Rc<Binders<'a>>>>,
    /// Each function's parameters as [`get_function_parameters`] reads them,
    /// and its `parameter_declaration`s, by the function's id.
    parameters: std::cell::RefCell<HashMap<usize, std::rc::Rc<FunctionParameters<'a>>>>,
    /// The root to index, and the index once a resolution asks for it.
    indexed_root: Option<Node<'a>>,
    index: std::cell::OnceCell<std::rc::Rc<ScopeIndex<'a>>>,
    /// The one subtree indexed by [`ScopeDeclarations::within`].
    within: Option<SubtreeScopes<'a>>,
}

/// What [`ScopeDeclarations::within`] reads for the identifiers under one
/// subtree: the scopes above it, the same for every one of them, and an
/// index of the subtree alone, built on the first resolution.
struct SubtreeScopes<'a> {
    root: Node<'a>,
    subtree: Node<'a>,
    /// The nodes from below `root` down to `subtree`, outermost first, that
    /// a resolution reads ([`read_by_resolution`]): `subtree` itself among
    /// them when it is one.
    outer: Vec<Node<'a>>,
    index: std::cell::OnceCell<ScopeIndex<'a>>,
}

/// A tree's [`NodeIndex`] and, for every node, the nearest declaration
/// scope, function definition or conditional arm at or above it: the only
/// ancestors a resolution reads. Built once per tree; share it among the
/// [`ScopeDeclarations`] of one file with [`ScopeDeclarations::over`].
pub struct ScopeIndex<'a> {
    nodes: NodeIndex<'a>,
    scopes: NearestColumn,
}

impl<'a> ScopeIndex<'a> {
    /// Index the tree under `root`, its root.
    pub fn new(root: Node<'a>) -> Self {
        debug_assert!(
            root.parent().is_none(),
            "ScopeIndex::new takes the tree's root, not a {}",
            root.kind()
        );
        let nodes = NodeIndex::new(root);
        let scopes = nodes.nearest_column(read_by_resolution);
        Self { nodes, scopes }
    }

    /// [`ScopeIndex::new`] for the nodes under `subtree` alone: the
    /// ancestors it gives a node stop at `subtree`.
    fn of_subtree(subtree: Node<'a>) -> Self {
        let nodes = NodeIndex::new(subtree);
        let scopes = nodes.nearest_column(read_by_resolution);
        Self { nodes, scopes }
    }

    /// The tree's nodes and their parents.
    pub fn nodes(&self) -> &NodeIndex<'a> {
        &self.nodes
    }
}

/// Whether a resolution reads `node` among an identifier's ancestors:
/// [`scope_chain_declaration`] reads the declaration scopes,
/// [`containing_function_on_path`] the function definitions, and
/// [`arms_on_path`] the conditional arms.
fn read_by_resolution(node: &Node) -> bool {
    encloses_with_a_scope(node) || is_conditional_arm(node.kind())
}

/// Whether a name used under `node` is outside the file scope's own items:
/// `node` is a declaration scope or a function definition.
fn encloses_with_a_scope(node: &Node) -> bool {
    is_declaration_scope(node) || node.kind() == "function_definition"
}

/// The items of one scope, the file scope or a parameter list that may bind
/// a name, in source order, and once asked of twice, the ones that may bind
/// each name ([`binder_names`]), in the same order.
pub(crate) struct Binders<'a> {
    items: std::rc::Rc<[Node<'a>]>,
    asked: std::cell::Cell<bool>,
    by_name: std::cell::OnceCell<HashMap<String, Vec<Node<'a>>>>,
}

impl<'a> Binders<'a> {
    fn new(items: std::rc::Rc<[Node<'a>]>) -> Self {
        Self {
            items,
            asked: std::cell::Cell::new(false),
            by_name: std::cell::OnceCell::new(),
        }
    }

    /// The items that may bind `name`, in source order: every item the first
    /// time, which costs a scan and no index; from the second, only those
    /// [`binder_names`] lists under `name`. Every item that binds `name`
    /// either way, so a caller asking which one does gets the same answer.
    fn may_bind(&self, name: &str, source: &str) -> &[Node<'a>] {
        let candidates = self.candidates(name, source);
        #[cfg(test)]
        BINDER_READS.with(|n| n.set(n.get() + candidates.len()));
        candidates
    }

    fn candidates(&self, name: &str, source: &str) -> &[Node<'a>] {
        if !self.asked.replace(true) {
            return &self.items;
        }
        let by_name = self.by_name.get_or_init(|| {
            let mut by_name: HashMap<String, Vec<Node<'a>>> = HashMap::new();
            for item in self.items.iter() {
                for bound in binder_names(item, source) {
                    let candidates = by_name.entry(bound).or_default();
                    // `int a, a;` lists one item twice under one name.
                    if candidates.last().map(|c| c.id()) != Some(item.id()) {
                        candidates.push(*item);
                    }
                }
            }
            by_name
        });
        by_name.get(name).map_or(&[], Vec::as_slice)
    }
}

/// One function's parameters: the `(name, type)` pairs
/// [`resolver_parameters`] reads, and its `parameter_declaration`s, then the
/// declarations of an old-style definition's declaration list.
struct FunctionParameters<'a> {
    listed: Option<Vec<(String, String)>>,
    /// The names an old-style definition's identifier list gives its
    /// parameters, which alone its declaration list binds.
    old_style: Vec<String>,
    /// Each name's first pair in `listed`, once asked of twice.
    asked: std::cell::Cell<bool>,
    first: std::cell::OnceCell<HashMap<String, usize>>,
    declarations: Binders<'a>,
}

impl<'a> FunctionParameters<'a> {
    fn of(function: &Node<'a>, source: &str) -> Self {
        let declarations: std::rc::Rc<[Node<'a>]> = own_function_declarator(function)
            .and_then(|d| d.child_by_field_name("parameters"))
            .map(|params| {
                params
                    .child_nodes()
                    .filter(|p| p.kind() == "parameter_declaration")
                    .chain(old_style_parameter_declarations(function))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            listed: resolver_parameters(function, source),
            old_style: old_style_parameter_names(function, source)
                .into_iter()
                .map(str::to_string)
                .collect(),
            asked: std::cell::Cell::new(false),
            first: std::cell::OnceCell::new(),
            declarations: Binders::new(declarations),
        }
    }

    /// The type of the first parameter [`resolver_parameters`] lists under
    /// `name`.
    fn type_of(&self, name: &str) -> Option<&str> {
        let listed = self.listed.as_ref()?;
        let index = if self.asked.replace(true) {
            *self
                .first
                .get_or_init(|| {
                    let mut first = HashMap::new();
                    for (i, (n, _)) in listed.iter().enumerate() {
                        first.entry(n.clone()).or_insert(i);
                    }
                    first
                })
                .get(name)?
        } else {
            #[cfg(test)]
            BINDER_READS.with(|n| n.set(n.get() + listed.len()));
            listed.iter().position(|(n, _)| n == name)?
        };
        Some(&listed[index].1)
    }

    /// The declaration binding `name`, as [`resolver_parameter_declaration`]
    /// finds it.
    fn declaration(&self, name: &str, source: &str) -> Option<Node<'a>> {
        let old_style = self.old_style.iter().any(|n| n == name);
        self.declarations
            .may_bind(name, source)
            .iter()
            .copied()
            .filter(|p| p.kind() == "parameter_declaration" || old_style)
            .find(|p| declaration_declarator_for(p, name, source).is_some())
    }
}

/// Every name [`declaration_declarator_for`] compares a declarator of
/// `decl_node` to: a superset of the names it binds, since that function
/// asks more of a misparsed statement once the name matches. Keying an index
/// by these loses no binding.
fn binder_names(decl_node: &Node, source: &str) -> Vec<String> {
    if decl_node.kind() == "expression_statement" {
        if let Some(parts) = misparsed_parts(decl_node) {
            return vec![get_node_text(&parts.declared, source).to_string()];
        }
        return paren_declarator_parts(decl_node).map_or_else(Vec::new, |parts| {
            parts
                .declared
                .iter()
                .map(|d| get_node_text(d, source).to_string())
                .collect()
        });
    }
    let mut names = Vec::new();
    for child in decl_node.child_nodes() {
        let declarator = match child.kind() {
            "init_declarator" => child.child_by_field_name("declarator").unwrap_or(child),
            "identifier" | "pointer_declarator" | "array_declarator" | "function_declarator" => {
                child
            }
            _ => continue,
        };
        names.push(get_identifier_from_declarator(&declarator, source));
    }
    names
}

impl<'a> ScopeDeclarations<'a> {
    /// A value for the tree under `root` (its root) that finds the scopes
    /// around an identifier through an index of the tree, built on the
    /// first resolution, instead of a descent from `root` per identifier.
    /// Same answers.
    pub fn indexed(root: Node<'a>) -> Self {
        // An index of a subtree would answer for its nodes alone, and the
        // resolutions under it would miss the file scope above it.
        debug_assert!(
            root.parent().is_none(),
            "ScopeDeclarations::indexed takes the tree's root, not a {}",
            root.kind()
        );
        Self {
            indexed_root: Some(root),
            ..Self::default()
        }
    }

    /// A value for the tree under `root` (its root) that finds the scopes
    /// around an identifier under `subtree` from an index of `subtree`
    /// alone, built on the first resolution, and the scopes above
    /// `subtree`, read once here. Same answers as
    /// [`ScopeDeclarations::indexed`], for a caller that resolves the names
    /// of one function: indexing the whole tree for each function of a
    /// large file is a pass over the file each time. An identifier outside
    /// `subtree` is resolved by a descent from `root`.
    pub fn within(root: Node<'a>, subtree: Node<'a>) -> Self {
        let within = ancestors_from_root(&root, &subtree).map(|above| {
            let mut outer: Vec<Node<'a>> = above.into_iter().filter(read_by_resolution).collect();
            if subtree.id() != root.id() && read_by_resolution(&subtree) {
                outer.push(subtree);
            }
            SubtreeScopes {
                root,
                subtree,
                outer,
                index: std::cell::OnceCell::new(),
            }
        });
        Self {
            within,
            ..Self::default()
        }
    }

    /// [`ScopeDeclarations::indexed`] over an index already built for the
    /// tree, shared with whatever else the caller resolves through it.
    pub fn over(index: std::rc::Rc<ScopeIndex<'a>>) -> Self {
        let declarations = Self {
            indexed_root: Some(index.nodes.root()),
            ..Self::default()
        };
        let _ = declarations.index.set(index);
        declarations
    }

    /// [`ScopeDeclarations::resolve_identifier_declarator_in`] from the root
    /// this value was built for with [`ScopeDeclarations::indexed`], for an
    /// occurrence of any lifetime: the occurrence is looked up in the index
    /// by its id and resolved as the index's node, which is the same node.
    /// `None` when this value has no index, or `ident_node` is not in its
    /// tree, so the caller resolves another way; `Some(None)` when it
    /// resolves to nothing.
    #[allow(clippy::option_option)]
    pub fn resolve_identifier_declarator_indexed(
        &self,
        ident_node: &Node,
        name: &str,
        source: &str,
    ) -> Option<Option<(Node<'a>, Node<'a>)>> {
        let root = self.indexed_root?;
        let row = self.scope_index(root).nodes.row(ident_node)?;
        let ident = self.scope_index(root).nodes.node(row);
        Some(self.resolve_identifier_declarator_in(&root, &ident, name, source))
    }

    /// The index of the tree this value was built for with
    /// [`ScopeDeclarations::indexed`] or [`ScopeDeclarations::over`], built
    /// now if no resolution has built it yet: the tree's nodes and their
    /// parents, for a caller that also steps up the tree. `None` for a value
    /// with no root.
    pub fn nodes(&self) -> Option<&NodeIndex<'a>> {
        let root = self.indexed_root?;
        Some(&self.scope_index(root).nodes)
    }

    fn scope_index(&self, root: Node<'a>) -> &ScopeIndex<'a> {
        self.index
            .get_or_init(|| std::rc::Rc::new(ScopeIndex::new(root)))
    }

    /// The ancestors of `ident_node` below `root` that a resolution reads,
    /// outermost first: from the index when this value has one for `root`'s
    /// tree, else every ancestor, from one descent. `None` when
    /// `ident_node` is not under `root`.
    fn resolution_path(&self, root: &Node<'a>, ident_node: &Node<'a>) -> Option<Vec<Node<'a>>> {
        if let Some(within) = self.within.as_ref().filter(|w| w.root.id() == root.id()) {
            let index = within
                .index
                .get_or_init(|| ScopeIndex::of_subtree(within.subtree));
            if ident_node.id() != within.subtree.id() && index.nodes.row(ident_node).is_some() {
                let mut inner: Vec<Node<'a>> = index
                    .nodes
                    .ancestors_where(&index.scopes, ident_node)
                    .filter(|n| n.id() != within.subtree.id())
                    .collect();
                inner.reverse();
                let mut path = within.outer.clone();
                path.extend(inner);
                return Some(path);
            }
        }
        if let Some(indexed) = self.indexed_root.filter(|r| r.id() == root.id()) {
            let index = self.scope_index(indexed);
            if index.nodes.row(ident_node).is_some() {
                let mut path: Vec<Node<'a>> = index
                    .nodes
                    .ancestors_where(&index.scopes, ident_node)
                    .filter(|n| n.id() != root.id())
                    .collect();
                path.reverse();
                return Some(path);
            }
        }
        ancestors_from_root(root, ident_node)
    }

    fn of(&self, scope: &Node<'a>, source: &str) -> std::rc::Rc<Binders<'a>> {
        if let Some(known) = self.by_scope.borrow().get(&scope.id()) {
            return known.clone();
        }
        #[cfg(test)]
        SCOPE_DECLARATION_READS.with(|n| n.set(n.get() + 1));
        #[cfg(test)]
        SCOPE_STATEMENT_READS.with(|n| n.set(n.get() + scope.named_child_count()));
        let mut declarations = Vec::new();
        collect_declarations_transparent_to_preproc(scope, source, &mut declarations);
        let declarations = std::rc::Rc::new(Binders::new(declarations.into()));
        self.by_scope
            .borrow_mut()
            .insert(scope.id(), declarations.clone());
        declarations
    }

    /// The items among [`top_level_items_outside_arms`] of `top`, the
    /// translation unit or a conditional arm at file scope, that can bind a
    /// name ([`binds_at_file_scope`]), in its order.
    fn globals(&self, top: &Node<'a>) -> std::rc::Rc<Binders<'a>> {
        if let Some(known) = self.globals.borrow().get(&top.id()) {
            return known.clone();
        }
        let globals = std::rc::Rc::new(Binders::new(
            top_level_items_outside_arms(*top)
                .filter(binds_at_file_scope)
                .collect(),
        ));
        self.globals.borrow_mut().insert(top.id(), globals.clone());
        globals
    }

    /// `function`'s parameters, read once for every name resolved in it.
    fn parameters(&self, function: &Node<'a>, source: &str) -> std::rc::Rc<FunctionParameters<'a>> {
        if let Some(known) = self.parameters.borrow().get(&function.id()) {
            return known.clone();
        }
        let parameters = std::rc::Rc::new(FunctionParameters::of(function, source));
        self.parameters
            .borrow_mut()
            .insert(function.id(), parameters.clone());
        parameters
    }

    /// [`find_enclosing_declaration_for_identifier_in`].
    pub fn find_enclosing_declaration_for_identifier_in(
        &self,
        root: &Node<'a>,
        ident_node: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Option<Node<'a>> {
        let Some(path) = self.resolution_path(root, ident_node) else {
            return find_enclosing_declaration_for_identifier_climbing(ident_node, name, source);
        };
        scope_chain_declaration(root, &path, ident_node, name, source, self)
    }

    /// [`find_declaration_in_scope_chain`], reading each scope's
    /// declarations through this value.
    pub fn find_declaration_in_scope_chain(
        &self,
        scopes: &[Node<'a>],
        ident_start: usize,
        name: &str,
        source: &str,
    ) -> Option<Node<'a>> {
        declaration_in_scopes(scopes, ident_start, name, source, self)
    }

    /// [`resolve_identifier_binding_in`].
    pub fn resolve_identifier_binding_in(
        &self,
        root: &Node<'a>,
        ident_node: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Option<IdentifierBinding<'a>> {
        let Some(path) = self.resolution_path(root, ident_node) else {
            return resolve_identifier_binding_climbing(ident_node, name, source);
        };
        binding_on_path(root, &path, ident_node, name, source, self)
    }

    /// [`resolve_identifier_declarator_in`].
    pub fn resolve_identifier_declarator_in(
        &self,
        root: &Node<'a>,
        ident_node: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Option<(Node<'a>, Node<'a>)> {
        let Some(path) = self.resolution_path(root, ident_node) else {
            return resolve_identifier_declarator_climbing(ident_node, name, source);
        };
        declarator_on_path(root, &path, ident_node, name, source, self)
    }

    /// [`resolve_identifier_binding`] through this value: from the root of
    /// `ident_node`'s own tree, so through the index when this value was
    /// built over that tree, and the same answer either way.
    pub fn resolve_identifier_binding(
        &self,
        ident_node: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Option<IdentifierBinding<'a>> {
        self.resolve_identifier_binding_in(&tree_root(ident_node), ident_node, name, source)
    }

    /// [`resolve_identifier_declarator`] through this value; see
    /// [`ScopeDeclarations::resolve_identifier_binding`].
    pub fn resolve_identifier_declarator(
        &self,
        ident_node: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Option<(Node<'a>, Node<'a>)> {
        self.resolve_identifier_declarator_in(&tree_root(ident_node), ident_node, name, source)
    }

    /// [`resolve_identifier_type`] through this value; see
    /// [`ScopeDeclarations::resolve_identifier_binding`].
    pub fn resolve_identifier_type(
        &self,
        ident_node: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Option<String> {
        binding_type_text(
            self.resolve_identifier_binding(ident_node, name, source)?,
            source,
        )
    }

    /// [`resolve_identifier_declared_type`] through this value; see
    /// [`ScopeDeclarations::resolve_identifier_binding`].
    pub fn resolve_identifier_declared_type(
        &self,
        ident_node: &Node<'a>,
        name: &str,
        source: &str,
    ) -> Option<String> {
        let (decl, declarator) = self.resolve_identifier_declarator(ident_node, name, source)?;
        declared_type_of(&decl, declarator, source)
    }

    /// [`resolve_identifier_declared_type`] by
    /// [`ScopeDeclarations::resolve_identifier_declarator_indexed`], for an
    /// occurrence of any lifetime: `None` when this value has no index or
    /// `ident_node` is not in its tree, `Some(None)` when it resolves to no
    /// declared type.
    #[allow(clippy::option_option)]
    pub fn resolve_identifier_declared_type_indexed(
        &self,
        ident_node: &Node,
        name: &str,
        source: &str,
    ) -> Option<Option<String>> {
        let resolved = self.resolve_identifier_declarator_indexed(ident_node, name, source)?;
        Some(resolved.and_then(|(decl, declarator)| declared_type_of(&decl, declarator, source)))
    }
}

#[cfg(test)]
thread_local! {
    /// How many scopes [`ScopeDeclarations`] read the declarations of on
    /// this thread.
    static SCOPE_DECLARATION_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many walks [`top_level_items_outside_arms`] began on this
    /// thread, by any caller.
    static TOP_LEVEL_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many statements those scopes held between them.
    static SCOPE_STATEMENT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many resolutions climbed from their identifier with
    /// `Node::parent` on this thread.
    static CLIMBS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many descents [`ancestors_from_root`] made on this thread.
    static DESCENTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many items [`ScopeDeclarations`] asked whether they bind a name:
    /// a scope's, the file scope's or a parameter list's, all of them when
    /// it scans and the name's own when it reads its index.
    static BINDER_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Walks of a translation unit's top level outside `#if` arms
/// ([`top_level_items_outside_arms`]) begun on this thread since the last
/// call, whoever began them.
#[cfg(test)]
pub(crate) fn take_top_level_walks() -> usize {
    TOP_LEVEL_WALKS.with(|n| n.replace(0))
}

/// Resolutions that climbed with `Node::parent`, and descents from a root,
/// on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_climbs_and_descents() -> (usize, usize) {
    (
        CLIMBS.with(|n| n.replace(0)),
        DESCENTS.with(|n| n.replace(0)),
    )
}

/// Items [`ScopeDeclarations`] asked whether they bind a name on this
/// thread since the last call.
#[cfg(test)]
pub(crate) fn take_binder_reads() -> usize {
    BINDER_READS.with(|n| n.replace(0))
}

/// Statements [`ScopeDeclarations`] read on this thread since the last
/// call: a cache per function reads each scope's once, and a resolution per
/// identifier reads every enclosing scope's again.
#[cfg(test)]
pub(crate) fn take_scope_statement_reads() -> usize {
    SCOPE_STATEMENT_READS.with(|n| n.replace(0))
}

/// The innermost-first scope chain of `path` (with `root` itself when it is
/// a scope, as the climb would reach it), searched as
/// [`find_declaration_in_scope_chain`] searches it.
fn scope_chain_declaration<'a>(
    root: &Node<'a>,
    path: &[Node<'a>],
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
    declarations: &ScopeDeclarations<'a>,
) -> Option<Node<'a>> {
    let scopes: Vec<Node<'a>> = std::iter::once(*root)
        .chain(path.iter().copied())
        .filter(is_declaration_scope)
        .rev()
        .collect();
    declaration_in_scopes(&scopes, ident_node.start_byte(), name, source, declarations)
}

/// [`find_enclosing_declaration_for_identifier`], considering only the
/// declarations `keep` accepts: the nearest one that does, in the innermost
/// scope holding one. A caller that has ruled a nearer declaration out (one
/// in a preprocessor arm the use is not in, say) finds what binds the name
/// past it.
pub fn find_enclosing_declaration_where<'a>(
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
    keep: &dyn Fn(&Node<'a>) -> bool,
) -> Option<Node<'a>> {
    let ident_start = ident_node.start_byte();
    let mut search_from = *ident_node;
    while let Some(scope) = query::find_ancestor(search_from, |n| is_declaration_scope(&n)) {
        let mut declarations = Vec::new();
        collect_declarations_transparent_to_preproc(&scope, source, &mut declarations);
        let best = declarations
            .into_iter()
            .filter(|child| {
                child.start_byte() < ident_start
                    && declaration_binds_name(child, name, source)
                    && keep(child)
            })
            .max_by_key(|child| child.start_byte());
        if best.is_some() {
            return best;
        }
        search_from = scope;
    }
    None
}

/// The last file-scope declaration of `name` before `ident_node` that `keep`
/// accepts, looking through preprocessor conditionals, which the scope
/// resolver's file-scope lookup does not look into. Walks the file's top
/// level, so it is for a lookup the resolver has already failed.
pub fn file_scope_declaration_where<'a>(
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
    keep: &dyn Fn(&Node<'a>) -> bool,
) -> Option<Node<'a>> {
    file_scope_declarations_of_name(&tree_root(ident_node), name, source)
        .into_iter()
        .filter(|declaration| {
            declaration.start_byte() < ident_node.start_byte() && keep(declaration)
        })
        .max_by_key(|declaration| declaration.start_byte())
}

/// Every file-scope declaration of `name` under `root`, in source order,
/// inside conditionals or not, and inside an `extern "C" { ... }` block: a
/// header's `#ifdef __cplusplus` wrapper puts the whole file in one. For a
/// caller asking at many uses of one name, which keeps the answer instead of
/// walking the file each time.
pub fn file_scope_declarations_of_name<'a>(
    root: &Node<'a>,
    name: &str,
    source: &str,
) -> Vec<Node<'a>> {
    let mut declarations = file_scope_declarations(root, source);
    declarations.retain(|declaration| declaration_binds_name(declaration, name, source));
    declarations
}

/// Every file-scope declaration under `root`, of any name, in source order,
/// as [`file_scope_declarations_of_name`] reads them: for a caller asking
/// about many names, which reads the file once and keeps the answer.
pub fn file_scope_declarations<'a>(root: &Node<'a>, source: &str) -> Vec<Node<'a>> {
    let mut scopes = vec![*root];
    collect_linkage_bodies(root, &mut scopes);
    let mut declarations = Vec::new();
    for scope in &scopes {
        collect_declarations_transparent_to_preproc(scope, source, &mut declarations);
    }
    declarations.sort_by_key(|declaration| declaration.start_byte());
    declarations
}

/// The bodies of the `extern "C"` blocks reachable from `scope` through
/// preprocessor conditionals and other such blocks.
fn collect_linkage_bodies<'a>(scope: &Node<'a>, out: &mut Vec<Node<'a>>) {
    let mut cursor = scope.walk();
    for child in scope.children(&mut cursor) {
        match child.kind() {
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_else" => {
                collect_linkage_bodies(&child, out);
            }
            "linkage_specification" => {
                if let Some(body) = child
                    .child_by_field_name("body")
                    .filter(|body| body.kind() == "declaration_list")
                {
                    out.push(body);
                    collect_linkage_bodies(&body, out);
                }
            }
            _ => {}
        }
    }
}

/// True if `node` opens one of the scopes
/// [`find_enclosing_declaration_for_identifier`] searches.
pub fn is_declaration_scope(node: &Node) -> bool {
    matches!(node.kind(), "compound_statement" | "for_statement")
}

/// The body of [`find_enclosing_declaration_for_identifier`], over a scope
/// chain the caller already has: `scopes` innermost-first, `ident_start` the
/// identifier's start byte.
///
/// A caller already descending the tree can keep that chain on a stack for
/// free. Rediscovering it per identifier cannot: `Node::parent()` recovers a
/// parent by descending from the tree root, so it costs O(depth), one
/// resolution costs O(depth²), and resolving every read in a file whose node
/// count grows with its nesting depth is cubic -- 2,000 nested `if`s took
/// MSC13-C 93 s (this repo).
pub fn find_declaration_in_scope_chain<'a>(
    scopes: &[Node<'a>],
    ident_start: usize,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    declaration_in_scopes(
        scopes,
        ident_start,
        name,
        source,
        &ScopeDeclarations::default(),
    )
}

/// [`find_declaration_in_scope_chain`], reading each scope's declarations
/// through `declarations`.
fn declaration_in_scopes<'a>(
    scopes: &[Node<'a>],
    ident_start: usize,
    name: &str,
    source: &str,
    declarations: &ScopeDeclarations<'a>,
) -> Option<Node<'a>> {
    for scope in scopes {
        let binders = declarations.of(scope, source);
        let best = binders
            .may_bind(name, source)
            .iter()
            .copied()
            .filter(|child| {
                child.start_byte() < ident_start && declaration_binds_name(child, name, source)
            })
            .max_by_key(|child| child.start_byte());
        if best.is_some() {
            return best;
        }
    }
    None
}

/// Collect every `declaration` directly inside `scope`, transparently
/// descending into any nested `#if`/`#ifdef`/`#elif`/`#else` branch (any
/// depth) — see [`find_enclosing_declaration_for_identifier`] for why —
/// and into `case`/`default` labels, which are not scopes either.
///
/// A `case` label with no braces around its body does not open a block:
/// `switch (x) { case 1: int y = f(); g(y); }` declares `y` in the
/// switch's own compound_statement, exactly as if the label were not
/// there. tree-sitter-c nests those statements under a `case_statement`
/// node all the same, so scanning only the compound_statement's literal
/// children finds no declaration and every read of `y` fails to resolve
/// back to it. A `case` whose body IS braced is a different matter: the
/// `compound_statement` under the label is a real scope and is left to
/// the caller's outward walk, which is why the recursion below descends
/// through `case_statement` but never through a block.
///
/// A statement of the misparsed shapes is a candidate only when its callee
/// could name a type: a call (`T(*x)(...)`), or a name some `typedef` in the
/// file declares (`T (x) = init;`), since nothing else makes the second a
/// declaration and a block of `use(buf);` calls would otherwise hand every
/// one to each lookup of `buf`.
fn collect_declarations_transparent_to_preproc<'a>(
    scope: &Node<'a>,
    source: &str,
    out: &mut Vec<Node<'a>>,
) {
    let typedefs = std::cell::OnceCell::new();
    collect_scope_declarations(scope, source, &typedefs, out);
}

fn collect_scope_declarations<'a>(
    scope: &Node<'a>,
    source: &str,
    typedefs: &std::cell::OnceCell<std::rc::Rc<FileTypedefs>>,
    out: &mut Vec<Node<'a>>,
) {
    let condition_id = scope.child_by_field_name("condition").map(|n| n.id());
    let name_id = scope.child_by_field_name("name").map(|n| n.id());
    // A cursor, not `scope.child(i)`: tree-sitter finds the i-th child by
    // walking from the first, so indexing every child of a block with
    // hundreds of statements is quadratic in its length, once per lookup.
    let mut cursor = scope.walk();
    for child in scope.children(&mut cursor) {
        if Some(child.id()) == condition_id || Some(child.id()) == name_id {
            continue;
        }
        match child.kind() {
            "declaration" => out.push(child),
            // A typedef-led function-pointer declaration tree-sitter read as
            // a call; whether it is one is `misparsed_function_pointer_
            // declaration`'s question, asked by `declaration_declarator_for`.
            "expression_statement" => {
                let Some(callee) = misparsed_declaration_callee(&child) else {
                    continue;
                };
                let may_name_a_type = callee.kind() == "call_expression"
                    || typedefs
                        .get_or_init(|| FileTypedefs::of(&tree_root(&child), source))
                        .declares_typedef(get_node_text(&callee, source));
                if may_name_a_type {
                    out.push(child);
                }
            }
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_else" | "case_statement" => {
                collect_scope_declarations(&child, source, typedefs, out);
            }
            _ => {}
        }
    }
}

/// True if a `declaration` node binds `name` via a direct declarator (`T
/// name;`) or an `init_declarator` (`T name = value;`), including
/// comma-separated multi-declarator declarations.
fn declaration_binds_name(decl_node: &Node, name: &str, source: &str) -> bool {
    declaration_declarator_for(decl_node, name, source).is_some()
}

/// The specific declarator sub-node within a (possibly multi-declarator)
/// `declaration` -- or a `parameter_declaration`, which has the same child
/// shape -- that binds `name`, so its own node kind can be inspected: `int
/// a, *b;` must not report `a` as a pointer just because `b` is one in the
/// same declaration. An `init_declarator` is unwrapped to the declarator it
/// carries. `None` when no declarator in the node binds `name`.
pub fn declaration_declarator_for<'a>(
    decl_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    if decl_node.kind() == "expression_statement" {
        // The name first: the declaration question reads the scopes around
        // the statement, and a scope can hold many statements of this shape.
        if let Some(parts) = misparsed_parts(decl_node) {
            if get_node_text(&parts.declared, source) != name {
                return None;
            }
            return misparsed_function_pointer_declaration(decl_node, source);
        }
        let parts = paren_declarator_parts(decl_node)?;
        let declared = parts
            .declared
            .iter()
            .copied()
            .find(|d| get_node_text(d, source) == name)?;
        return paren_declaration_declares(decl_node, &parts, source).then_some(declared);
    }
    for child in decl_node.child_nodes() {
        let declarator = match child.kind() {
            "init_declarator" => child.child_by_field_name("declarator").unwrap_or(child),
            "identifier" | "pointer_declarator" | "array_declarator" | "function_declarator" => {
                child
            }
            _ => continue,
        };
        if get_identifier_from_declarator(&declarator, source) == name {
            return Some(declarator);
        }
    }
    None
}

/// C keywords that can begin a parameter's type: an argument list holding
/// one is a parameter list, since no expression starts with them.
const TYPE_KEYWORDS: &[&str] = &[
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool",
    "const", "volatile", "struct", "union", "enum",
];

/// Whether `stmt` may hold the `T(*x)(...)` shape or the `T(x) = init;`
/// one: an `expression_statement` holding a call -- or `call = init`, or
/// either first in a comma list -- whose callee is itself a call or a name.
/// A few node kinds, cheap enough to ask of every statement of every scope a
/// lookup walks; a statement that passes is a candidate only, and
/// [`declaration_declarator_for`] reads the whole shape ([`misparsed_parts`],
/// [`paren_declarator_parts`]) before taking it for a declaration.
fn has_misparsed_declaration_shape(stmt: &Node) -> bool {
    misparsed_declaration_callee(stmt).is_some()
}

/// The callee of the call [`has_misparsed_declaration_shape`] finds: the
/// `T(*x)` call of `T(*x)(...)`, or the name `T` of `T (x) = init;`.
fn misparsed_declaration_callee<'a>(stmt: &Node<'a>) -> Option<Node<'a>> {
    let mut expr = stmt.named_child_nodes().find(|c| c.kind() != "comment")?;
    if expr.kind() == "comma_expression" {
        expr = expr.child(0)?;
    }
    let call = match expr.kind() {
        "call_expression" => Some(expr),
        "assignment_expression" => expr.child(0),
        _ => None,
    };
    // A call's first child is its callee.
    call.filter(|c| c.kind() == "call_expression")
        .and_then(|c| c.child(0))
        .filter(|callee| matches!(callee.kind(), "call_expression" | "identifier"))
}

/// The grammar fields [`misparsed_parts`] reads, by id: it is asked of
/// every expression statement of every scope a lookup walks, and
/// `child_by_field_name` searches the field names on each call.
struct MisparsedFields {
    function: u16,
    arguments: u16,
    operator: u16,
    left: u16,
    right: u16,
    argument: u16,
}

fn misparsed_fields() -> &'static MisparsedFields {
    static FIELDS: std::sync::OnceLock<MisparsedFields> = std::sync::OnceLock::new();
    FIELDS.get_or_init(|| {
        let language = crate::parser::c_language();
        let id = |name: &str| language.field_id_for_name(name).map_or(0, |id| id.get());
        MisparsedFields {
            function: id("function"),
            arguments: id("arguments"),
            operator: id("operator"),
            left: id("left"),
            right: id("right"),
            argument: id("argument"),
        }
    })
}

/// The parts of the `T(*x)(...)` shape.
struct MisparsedParts<'a> {
    /// The call of `T(*x)` with the parameter list.
    outer: Node<'a>,
    /// `T`.
    type_name: Node<'a>,
    /// `x`.
    declared: Node<'a>,
    /// Whether an `= init` follows.
    initialized: bool,
    /// `CC` in `T(CC *x)(...)`, which tree-sitter reads as `CC * x`: a
    /// calling convention if the statement is a declaration
    /// ([`is_calling_convention`]).
    convention: Option<Node<'a>>,
}

/// The parts of the `T(*x)(...)` shape, or of `T(CC *x)(...)`.
fn misparsed_parts<'a>(stmt: &Node<'a>) -> Option<MisparsedParts<'a>> {
    let fields = misparsed_fields();
    let expr = stmt.named_child_nodes().find(|c| c.kind() != "comment")?;
    let (outer, initialized) = match expr.kind() {
        "call_expression" => (expr, false),
        "assignment_expression" => {
            let op = expr.child_by_field_id(fields.operator)?;
            if op.kind() != "=" {
                return None;
            }
            (expr.child_by_field_id(fields.left)?, true)
        }
        _ => return None,
    };
    if outer.kind() != "call_expression" {
        return None;
    }
    let inner = outer.child_by_field_id(fields.function)?;
    if inner.kind() != "call_expression" {
        return None;
    }
    let type_name = inner.child_by_field_id(fields.function)?;
    if type_name.kind() != "identifier" {
        return None;
    }
    let mut args = inner
        .child_by_field_id(fields.arguments)?
        .named_child_nodes()
        .filter(|c| c.kind() != "comment");
    let mut target = args.next()?;
    if args.next().is_some() {
        return None;
    }
    // `(CC *x)`, `(CC **x)`: a multiplication of `CC` by `x` or `*x`.
    let mut convention = None;
    if target.kind() == "binary_expression" {
        if target.child_by_field_id(fields.operator)?.kind() != "*" {
            return None;
        }
        convention = Some(target.child_by_field_id(fields.left)?);
        target = target.child_by_field_id(fields.right)?;
    } else if target.kind() != "pointer_expression" {
        return None;
    }
    // `(*x)`, `(**x)`: each level a `*`, ending at the declared name.
    while target.kind() == "pointer_expression" {
        if target.child_by_field_id(fields.operator)?.kind() != "*" {
            return None;
        }
        target = target.child_by_field_id(fields.argument)?;
    }
    (target.kind() == "identifier").then_some(MisparsedParts {
        outer,
        type_name,
        declared: target,
        initialized,
        convention,
    })
}

/// The name declared by a block-scope function-pointer declaration whose
/// return type is a typedef, which tree-sitter-c reads as a call:
/// `LONG (*RegDeleteKeyA)(HKEY, LPCSTR) = 0;` parses as `LONG(*RegDeleteKeyA)`
/// called with `(HKEY, LPCSTR)`, then assigned 0, because the grammar cannot
/// know `LONG` names a type. Without this, every resolver misses the local,
/// and a later `RegDeleteKeyA(...)` through it is taken for the function of
/// that name (ADR-0006).
///
/// The statement is a declaration when something says so; otherwise it stays
/// the call it parsed as:
/// - an `= init` follows: a call expression is never an lvalue, so
///   `T(*x)(a) = 0` can only be a declaration;
/// - a parameter starts with a type keyword (`T (*x)(int)`): no argument
///   expression does;
/// - a `typedef` of `T` is in scope at the statement ([`typedef_in_scope`]),
///   and no function-like macro of that name makes the statement its use
///   (`#define trace(x) log_fn(x)` beside `typedef LONG (*trace)(HKEY)`);
/// - the statement is at file scope, through preprocessor arms: C has no
///   expression statement there, so `LONG (*x)(HKEY);` declares `x` even
///   with `LONG` from `<windows.h>`.
///
/// In a block, a typedef that only a header declares, with no initializer
/// and no keyword among the parameters (`LONG (*x)(HKEY);` with `LONG` from
/// `<windows.h>`), is left a call: the file alone cannot tell it from
/// `f(*p)(x)`.
///
/// With a calling convention inside the parentheses, `LONG (WINAPI *x)(HKEY);`
/// parses as `LONG(WINAPI * x)`: the statement is a declaration, at any scope,
/// exactly when that operand is a calling convention
/// ([`is_calling_convention`]), since none can be multiplied. Any other
/// operand leaves the statement the call it parsed as, whatever else is
/// there: `f(a * b)(x) = 0;` is no declaration this can read.
pub fn misparsed_function_pointer_declaration<'a>(
    stmt: &Node<'a>,
    source: &str,
) -> Option<Node<'a>> {
    let MisparsedParts {
        outer,
        type_name,
        declared,
        initialized,
        convention,
    } = misparsed_parts(stmt)?;
    if let Some(convention) = convention {
        // A pointer named for a convention is no declaration this reads, and
        // resolving the convention by declaration stops here.
        if CALLING_CONVENTIONS.contains(&get_node_text(&declared, source)) {
            return None;
        }
        return is_calling_convention(&convention, source).then_some(declared);
    }
    if initialized {
        return Some(declared);
    }
    let keyword_param = outer.child_by_field_name("arguments").is_some_and(|args| {
        args.named_child_nodes().any(|arg| {
            matches!(arg.kind(), "primitive_type" | "sized_type_specifier")
                || TYPE_KEYWORDS
                    .iter()
                    .any(|k| get_node_text(&arg, source).split_whitespace().next() == Some(k))
        })
    });
    let type_name = get_node_text(&type_name, source);
    if keyword_param
        || at_file_scope(stmt)
        || (typedef_in_scope(stmt, type_name, source)
            && !defines_function_like_macro(source, type_name))
    {
        return Some(declared);
    }
    None
}

/// The parts of the `T(x) [= init];` shape: a declaration whose declarator
/// is parenthesized, after a typedef name, which tree-sitter-c reads as a
/// call of `T`, or an assignment to one: `conn_p (log) = get_log();` parses
/// as `conn_p(log)` assigned `get_log()`. A comma list after it, `T (a),
/// (b) = 0, *c;`, is a comma expression of the rest.
struct ParenDeclaratorParts<'a> {
    /// `T`.
    type_name: Node<'a>,
    /// Each name the list declares, in order.
    declared: Vec<Node<'a>>,
}

/// The parts of the `T(x) [= init], ...;` shape ([`ParenDeclaratorParts`]).
/// Each declarator may be parenthesized again or led by `*`s; anything else
/// in the list, a call or an arithmetic operand, makes it no such shape.
fn paren_declarator_parts<'a>(stmt: &Node<'a>) -> Option<ParenDeclaratorParts<'a>> {
    let fields = misparsed_fields();
    let mut rest = stmt.named_child_nodes().find(|c| c.kind() != "comment")?;
    // `a, b, c` is `a, (b, c)`.
    let mut items = Vec::new();
    while rest.kind() == "comma_expression" {
        items.push(rest.child_by_field_id(fields.left)?);
        rest = rest.child_by_field_id(fields.right)?;
    }
    items.push(rest);
    let mut items = items
        .into_iter()
        .map(|item| initialized_declarator(item, fields));
    let call = items.next()?;
    if call.kind() != "call_expression" {
        return None;
    }
    let type_name = call.child_by_field_id(fields.function)?;
    if type_name.kind() != "identifier" {
        return None;
    }
    let mut args = call
        .child_by_field_id(fields.arguments)?
        .named_child_nodes()
        .filter(|c| c.kind() != "comment");
    let first = declarator_name(args.next()?, fields)?;
    if args.next().is_some() {
        return None;
    }
    let mut declared = vec![first];
    for item in items {
        declared.push(declarator_name(item, fields)?);
    }
    Some(ParenDeclaratorParts {
        type_name,
        declared,
    })
}

/// `x` for `x = init`, else the item itself.
fn initialized_declarator<'a>(item: Node<'a>, fields: &MisparsedFields) -> Node<'a> {
    if item.kind() != "assignment_expression" {
        return item;
    }
    item.child_by_field_id(fields.operator)
        .filter(|op| op.kind() == "=")
        .and_then(|_| item.child_by_field_id(fields.left))
        .unwrap_or(item)
}

/// The name an expression read as a declarator declares: `x`, `(x)`, `*x`,
/// and any nesting of those.
fn declarator_name<'a>(mut node: Node<'a>, fields: &MisparsedFields) -> Option<Node<'a>> {
    loop {
        match node.kind() {
            "identifier" => return Some(node),
            "parenthesized_expression" => {
                let mut inner = node.named_child_nodes().filter(|c| c.kind() != "comment");
                node = inner.next()?;
                if inner.next().is_some() {
                    return None;
                }
            }
            "pointer_expression" => {
                if node.child_by_field_id(fields.operator)?.kind() != "*" {
                    return None;
                }
                node = node.child_by_field_id(fields.argument)?;
            }
            _ => return None,
        }
    }
}

/// Whether a statement of the `T(x) [= init];` shape is the declaration:
/// exactly when `T` names a type by a `typedef` in scope at the statement
/// ([`typedef_in_scope`]), at any scope, since a type cannot be called. A
/// `T` the file does not show as a typedef leaves it the call it parsed as,
/// whatever follows: `REG(x) = v;` with a macro `REG` assigns through it,
/// and at file scope `EXPORT_SYMBOL(f);` is a macro use, not a declaration.
/// A function-like macro of the typedef's name makes it that macro's use
/// (`typedef struct vec2 vec2; #define vec2(...)`).
fn paren_declaration_declares(stmt: &Node, parts: &ParenDeclaratorParts, source: &str) -> bool {
    let type_name = get_node_text(&parts.type_name, source);
    typedef_in_scope(stmt, type_name, source) && !defines_function_like_macro(source, type_name)
}

/// Whether `call`, a `call_expression`, is the typedef name and declarator
/// of a declaration tree-sitter read as a call: `conn_p(log)` in `conn_p
/// (log) = get_log();`, or `lng(*fp)` in `lng (*fp)(int);`, when the
/// statement is read as the declaration ([`paren_declaration_declares`],
/// [`misparsed_function_pointer_declaration`]). Its callee is a type, not
/// a function.
pub fn call_is_a_misparsed_declaration(call: &Node, source: &str) -> bool {
    let mut stmt = *call;
    while let Some(parent) = stmt.parent() {
        stmt = parent;
        if !matches!(
            stmt.kind(),
            "call_expression" | "assignment_expression" | "comma_expression"
        ) {
            break;
        }
    }
    if stmt.kind() != "expression_statement" {
        return false;
    }
    let is_type_of_call = |type_name: Node| type_name.parent().is_some_and(|p| p.id() == call.id());
    if let Some(parts) = misparsed_parts(&stmt) {
        return is_type_of_call(parts.type_name)
            && misparsed_function_pointer_declaration(&stmt, source).is_some();
    }
    paren_declarator_parts(&stmt).is_some_and(|parts| {
        is_type_of_call(parts.type_name) && paren_declaration_declares(&stmt, &parts, source)
    })
}

/// Calling conventions, by the keyword or by the macro the platform headers
/// spell them with. A file that uses one of the macros rarely defines it, so
/// the name alone has to say it.
const CALLING_CONVENTIONS: &[&str] = &[
    "__cdecl",
    "_cdecl",
    "__stdcall",
    "_stdcall",
    "__fastcall",
    "_fastcall",
    "__thiscall",
    "__vectorcall",
    "__pascal",
    "_pascal",
    "__clrcall",
    "WINAPI",
    "WINAPIV",
    "APIENTRY",
    "APIPRIVATE",
    "CALLBACK",
    "PASCAL",
    "CDECL",
    "NTAPI",
    "WSAAPI",
    "STDMETHODCALLTYPE",
    "STDMETHODVCALLTYPE",
    "STDAPICALLTYPE",
    "STDAPIVCALLTYPE",
    "RPC_ENTRY",
    "EFIAPI",
    "GLAPIENTRY",
];

/// Whether `node`, read as an operand of `*`, is a calling convention: an
/// `__attribute__((...))`, or a name [`names_calling_convention`] accepts
/// that nothing in scope declares as an object, function, parameter or
/// enumerator (`int WINAPI = 3;`, `enum { NTAPI = 3 };`), since each of those
/// can be multiplied.
fn is_calling_convention(node: &Node, source: &str) -> bool {
    match node.kind() {
        "identifier" => {
            let name = get_node_text(node, source);
            names_calling_convention(name, source, 0)
                && resolve_identifier_binding(node, name, source).is_none()
                && !enumerator_in_scope(node, name, source)
        }
        "call_expression" => node
            .child(0)
            .is_some_and(|f| matches!(get_node_text(&f, source), "__attribute__" | "__attribute")),
        _ => false,
    }
}

/// Whether `name` stands for calling conventions alone, `depth` macros
/// down. A name this file defines as an object-like macro stands for what
/// every definition expands to (`#define MYAPI __stdcall`, `#define MYAPI
/// WINAPI`), so `#define CALLBACK 2` makes `CALLBACK` a number. Any other
/// name is a convention when [`CALLING_CONVENTIONS`] lists it. A definition
/// that expands to nothing counts too: the blanking pass before the parse
/// removes the uses of a macro empty in every arm, but not of one empty in
/// only some.
fn names_calling_convention(name: &str, source: &str, depth: usize) -> bool {
    let definitions = object_macro_definitions(source, name);
    if definitions.is_empty() {
        return CALLING_CONVENTIONS.contains(&name);
    }
    // A macro of a macro of a convention is two levels; four is plenty, and
    // stops a macro defined by its own name.
    depth < 4
        && definitions.iter().all(|define| {
            define
                .as_ref()
                .is_some_and(|define| expands_to_calling_conventions(define, source, depth + 1))
        })
}

/// Whether a macro's replacement list is calling conventions and attributes
/// only: names [`names_calling_convention`] accepts, each `__attribute__`
/// with its parenthesized arguments, or nothing. Comments are white space
/// wherever they sit.
fn expands_to_calling_conventions(
    define: &pp_tokens::DefineDirective,
    source: &str,
    depth: usize,
) -> bool {
    let tokens = define.tokens();
    let mut k = 0;
    while let Some(token) = tokens.get(k) {
        if token.kind != pp_tokens::PpKind::Identifier {
            return false;
        }
        if matches!(&*token.text, "__attribute__" | "__attribute") {
            if !tokens.get(k + 1).is_some_and(|t| t.is("(")) {
                return false;
            }
            let Some(close) = pp_tokens::matching_close(&tokens, k + 1) else {
                return false;
            };
            k = close + 1;
        } else if names_calling_convention(&token.text, source, depth) {
            k += 1;
        } else {
            return false;
        }
    }
    true
}

/// Every object-like `#define name` in `source`, read by the preprocessor's
/// own lexing ([`pp_tokens::parse_define_directive`]), or `None` for one
/// whose comment never closes, which nothing can read. A function-like
/// definition is left out: a name not followed by `(` is not its use.
fn object_macro_definitions<'s>(
    source: &'s str,
    name: &str,
) -> Vec<Option<pp_tokens::DefineDirective<'s>>> {
    macro_definitions_named(source, name)
        .into_iter()
        .filter(|(_, define)| define.params.is_none())
        .map(|(unclosed, define)| (!unclosed).then_some(define))
        .collect()
}

/// Whether `source` defines `name` as a function-like macro, in any arm:
/// then `name (x);` is that macro's use wherever the definition reaches,
/// whatever a typedef of the name says, since the preprocessor expands it
/// before any declaration is read.
fn defines_function_like_macro(source: &str, name: &str) -> bool {
    macro_definitions_named(source, name)
        .iter()
        .any(|(_, define)| define.params.is_some())
}

/// Every `#define name` in `source`, each with whether a comment in it never
/// closes ([`pp_tokens::directive_comment_unclosed`]), read by the
/// preprocessor's own lexing ([`pp_tokens::parse_define_directive`]).
fn macro_definitions_named<'s>(
    source: &'s str,
    name: &str,
) -> Vec<(bool, pp_tokens::DefineDirective<'s>)> {
    // Lexing the file is the cost; a file whose directives never name
    // `name` has nothing to lex for.
    let named = source.lines().any(|line| {
        line.trim_start().starts_with('#') && line.contains("define") && line.contains(name)
    });
    if !named {
        return Vec::new();
    }
    pp_tokens::directive_starts(source)
        .into_iter()
        .filter_map(|at| {
            let text = source.get(at..)?;
            let define = pp_tokens::parse_define_directive(text)?;
            if define.name != name {
                return None;
            }
            Some((pp_tokens::directive_comment_unclosed(text), define))
        })
        .collect()
}

/// Whether an enumerator named `name` is declared before `node` in a scope
/// enclosing it: `enum { NTAPI = 3 };` makes `NTAPI` a constant there.
pub fn enumerator_in_scope(node: &Node, name: &str, source: &str) -> bool {
    enumerator_scope(node, name, source).is_some()
}

/// The innermost scope (a block or the translation unit) enclosing `node`
/// in which an enumerator named `name` is declared before `node`.
fn enumerator_scope<'a>(node: &Node<'a>, name: &str, source: &str) -> Option<Node<'a>> {
    let mut root = *node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let before = node.start_byte();
    let mut innermost: Option<Node<'a>> = None;
    let mut cursor = root.walk();
    let mut descending = true;
    loop {
        let n = cursor.node();
        if descending && n.start_byte() < before {
            if n.kind() == "enumerator"
                && n.child_by_field_name("name")
                    .is_some_and(|id| get_node_text(&id, source) == name)
            {
                let scope = ancestors(&n)
                    .find(|a| matches!(a.kind(), "compound_statement" | "translation_unit"));
                if let Some(s) = scope.filter(|s| s.start_byte() <= before && before < s.end_byte())
                {
                    if innermost.is_none_or(|i| s.start_byte() >= i.start_byte()) {
                        innermost = Some(s);
                    }
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
        }
        if cursor.goto_next_sibling() {
            descending = true;
        } else if cursor.goto_parent() {
            descending = false;
        } else {
            return innermost;
        }
    }
}

/// Whether the occurrence `ident` of `name` names an enumeration constant:
/// an enumerator declared before it in a scope at least as deep as the
/// declaration or parameter [`resolve_identifier_binding_in`] binds it to.
/// `extern int *g;` at file scope and `enum { g = 4 };` in a block make `g`
/// in that block the constant 4. The binding resolvers see declarations
/// only, so they answer with the pointer.
pub fn names_enumerator_in_scope<'a>(
    root: &Node<'a>,
    ident: &Node<'a>,
    name: &str,
    source: &str,
) -> bool {
    let Some(enum_scope) = enumerator_scope(ident, name, source) else {
        return false;
    };
    let binding_scope = match resolve_identifier_binding_in(root, ident, name, source) {
        None => return true,
        Some(IdentifierBinding::Global(_)) => return true,
        Some(IdentifierBinding::Parameter(_)) => find_containing_function(ident),
        Some(IdentifierBinding::Local(decl)) => {
            ancestors(&decl).find(|a| matches!(a.kind(), "compound_statement" | "for_statement"))
        }
    };
    binding_scope.is_none_or(|b| enum_scope.start_byte() >= b.start_byte())
}

/// Whether `stmt` is an item of the translation unit itself, directly or
/// through `#if` arms. Not through an `ERROR`: parser recovery can leave a
/// function body's statements there with no block around them.
///
/// Recovery can also strand a body statement directly under the
/// translation unit, beside an `ERROR` rather than inside one (an extra
/// `}`), so a stranded `get(*ctx)(1);` would read as declaring `ctx`. That
/// takes the exact `f(*p)(x)` call shape as well, and a real file-scope
/// `declaration` of the name still wins ([`file_scope_binder`]).
pub(crate) fn at_file_scope(stmt: &Node) -> bool {
    let mut node = *stmt;
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "translation_unit" => return true,
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef"
            | "preproc_else" => node = parent,
            _ => return false,
        }
    }
    false
}

/// Whether a top-level item can bind a name at file scope: a `declaration`,
/// or a typedef-led function-pointer declaration tree-sitter read as a call
/// ([`misparsed_function_pointer_declaration`], asked by
/// [`declaration_declarator_for`]).
fn binds_at_file_scope(item: &Node) -> bool {
    item.kind() == "declaration"
        || (item.kind() == "expression_statement" && has_misparsed_declaration_shape(item))
}

/// The file-scope item among `items` that binds `name`: the first
/// `declaration` of it, else the first misparsed statement declaring it.
/// A `declaration` wins whatever the order: in a valid program the two
/// cannot both declare the name, so the statement is then a macro use
/// (`REGISTER(*count)(int);` before `int count;`) and declares nothing.
fn file_scope_binder<'a>(
    items: impl Iterator<Item = Node<'a>>,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    let mut misparsed = None;
    for item in items {
        if !binds_at_file_scope(&item) || !declaration_binds_name(&item, name, source) {
            continue;
        }
        if item.kind() == "declaration" {
            return Some(item);
        }
        misparsed.get_or_insert(item);
    }
    misparsed
}

/// The conditional arms around a name at file scope, from `path`, its
/// ancestors outermost first: the arms whose own items the name can see,
/// which are the ones on its way up to the translation unit. A conditional
/// the name is in the `#elif`/`#else` of holds another arm's items, not its
/// own, so it is left out; no arm in a scope or function counts, since the
/// scope lookup reads those as the scope's.
fn arms_on_path<'a>(path: impl Iterator<Item = Node<'a>>) -> Vec<Node<'a>> {
    let mut arms = Vec::new();
    let mut path = path.peekable();
    while let Some(node) = path.next() {
        if encloses_with_a_scope(&node) {
            break;
        }
        if !is_conditional_arm(node.kind()) {
            continue;
        }
        let leaves_through_alternative = node
            .child_by_field_name("alternative")
            .is_some_and(|alt| path.peek().is_some_and(|next| next.id() == alt.id()));
        if !leaves_through_alternative {
            arms.push(node);
        }
    }
    arms
}

/// [`file_scope_binder`] over what a name at `ident_start` can see at file
/// scope: `outside`, the file's items outside any arm, and `in_arms`, the
/// items of the arms around it ([`arms_on_path`]), in source order so the
/// first declaration wins wherever it stands.
///
/// An item in an arm counts only before the name, since a declaration binds
/// from its own point on. `outside` is taken whole, as it was before arms
/// were read: narrowing it is a change of its own to every lookup in a file
/// with no conditional at all.
///
/// No other arm is read: which of two arms compiles is a configuration this
/// analysis does not know (ADR-0010), but a name in one arm is compiled with
/// that arm's own declarations in every configuration that compiles it.
fn file_scope_binder_seen_from<'a>(
    outside: impl Iterator<Item = Node<'a>>,
    in_arms: impl Iterator<Item = Node<'a>>,
    ident_start: usize,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    let mut items: Vec<Node<'a>> = in_arms
        .filter(|item| {
            item.start_byte() < ident_start
                && binds_at_file_scope(item)
                && declaration_binds_name(item, name, source)
        })
        .collect();
    if items.is_empty() {
        return file_scope_binder(outside, name, source);
    }
    items.extend(outside);
    items.sort_by_key(Node::start_byte);
    file_scope_binder(items.into_iter(), name, source)
}

/// Whether `name` names a type at `node` by a `typedef` in this file: the
/// nearest binding of `name` that precedes `node`, in the innermost
/// enclosing block that has one, out to file scope, is a `type_definition`
/// declaring that name (`TypedefShape::of`, so a name a typedef merely
/// mentions, as `pick` in `typedef int (*cb)(pick);`, is not one). A local
/// object or function of that name, or a parameter, in a nearer scope, or
/// after the typedef in the same scope and before `node`, hides the typedef
/// (ADR-0006), and so does a local
/// declared through the same misparsed shape (`FP (*pick)(RF) = choose;`);
/// a typedef inside another function's body is not in scope at all.
/// Preprocessor arms and `case` labels open no scope. An enumeration
/// constant of that name does not hide it; only an ill-formed program has
/// both in one scope.
///
/// The bindings come from the file's [`FileTypedefs`], built once per parsed
/// file, so a name no typedef in the file declares is answered at once and
/// another costs a binary search per enclosing scope.
fn typedef_in_scope(node: &Node, name: &str, source: &str) -> bool {
    typedef_definition_in_scope(node, name, source).is_some()
}

/// The `type_definition` that makes `name` a type at `node`, when
/// [`typedef_in_scope`] holds: the nearest binding, by the same scope walk.
/// `None` when no typedef in this file is in scope there, as for a type a
/// header defines.
pub fn typedef_definition_in_scope<'a>(
    node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    let mut root = *node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let file = FileTypedefs::of(&root, source);
    let bindings = file.bindings.get(name)?;
    let before = node.start_byte();
    let mut child = *node;
    while let Some(scope) = child.parent() {
        #[cfg(test)]
        count_typedef_work(|w| w.steps += 1);
        match scope.kind() {
            "compound_statement" | "translation_unit" => {
                let id = ScopeId::of(&scope);
                let preceding = bindings.partition_point(|b| (b.scope, b.end) <= (id, before));
                for binding in bindings[..preceding]
                    .iter()
                    .rev()
                    .take_while(|b| b.scope == id)
                {
                    #[cfg(test)]
                    count_typedef_work(|w| w.steps += 1);
                    match binding.kind {
                        ScopeBindingKind::Typedef => {
                            return root
                                .descendant_for_byte_range(binding.start, binding.end)
                                .and_then(|n| {
                                    std::iter::successors(Some(n), Node::parent)
                                        .find(|n| n.kind() == "type_definition")
                                })
                        }
                        ScopeBindingKind::Ordinary => return None,
                        ScopeBindingKind::Misparsed => {
                            if file.misparsed_declares(&root, binding, source) {
                                return None;
                            }
                        }
                    }
                }
            }
            "function_definition" => {
                let is_parameter = resolver_parameters(&scope, source)
                    .is_some_and(|params| params.iter().any(|(n, _)| n == name));
                if is_parameter {
                    return None;
                }
            }
            "for_statement" => {
                let in_initializer = scope
                    .child_by_field_name("initializer")
                    .is_some_and(|init| {
                        init.end_byte() <= before
                            && init.kind() == "declaration"
                            && declaration_binds_name(&init, name, source)
                    });
                if in_initializer {
                    return None;
                }
            }
            _ => {}
        }
        child = scope;
    }
    None
}

/// The work [`typedef_in_scope`] did on this thread: [`FileTypedefs`]
/// looked up and built, scopes and bindings stepped through, and misparsed
/// statements read. Tests bound these counts rather than the time they take, so the
/// bound holds on any machine and a per-lookup rebuild or scan still fails.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
struct TypedefWork {
    lookups: usize,
    builds: usize,
    steps: usize,
    misparsed_reads: usize,
}

#[cfg(test)]
thread_local! {
    static TYPEDEF_WORK: std::cell::Cell<TypedefWork> = const {
        std::cell::Cell::new(TypedefWork { lookups: 0, builds: 0, steps: 0, misparsed_reads: 0 })
    };
}

#[cfg(test)]
fn count_typedef_work(add: impl FnOnce(&mut TypedefWork)) {
    TYPEDEF_WORK.with(|w| {
        let mut work = w.get();
        add(&mut work);
        w.set(work);
    });
}

/// A `compound_statement` or `translation_unit`, by its byte range: the
/// same in every parse of one text, where a node id is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ScopeId(usize, usize);

impl ScopeId {
    fn of(scope: &Node) -> Self {
        ScopeId(scope.start_byte(), scope.end_byte())
    }
}

/// One binding of a typedef name that a scope holds directly.
#[derive(Debug, Clone, Copy)]
struct ScopeBinding {
    /// The `compound_statement` or `translation_unit` holding it.
    scope: ScopeId,
    /// The binding item's byte range.
    start: usize,
    end: usize,
    kind: ScopeBindingKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeBindingKind {
    /// A `type_definition` declaring the name.
    Typedef,
    /// A declaration or function definition binding it as an object or
    /// function.
    Ordinary,
    /// A `T(*name)(...)` statement, which binds the name only if
    /// [`misparsed_function_pointer_declaration`] reads it as a declaration,
    /// or a `T(name) = init;` one, only if [`paren_declaration_declares`].
    Misparsed,
}

/// For one parsed file, each name some `typedef` in it declares, with every
/// binding of that name in the ordinary namespace that a block or the file
/// holds directly (through preprocessor arms and `case` labels), sorted by
/// scope and then by where the binding ends. Names no typedef declares are
/// absent: nothing can make them a type here.
#[derive(Debug, Default)]
struct FileTypedefs {
    bindings: HashMap<String, Vec<ScopeBinding>>,
    /// What [`Self::misparsed_declares`] found, by the statement's start.
    misparsed: std::cell::RefCell<HashMap<usize, bool>>,
}

/// How many files' [`FileTypedefs`] one thread keeps: the file being
/// checked, and the small trees parsed from its macro expansions.
const FILE_TYPEDEFS_KEPT: usize = 4;

thread_local! {
    /// Each kept file's text, and its bindings.
    static FILE_TYPEDEFS: std::cell::RefCell<Vec<(std::rc::Rc<str>, std::rc::Rc<FileTypedefs>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

impl FileTypedefs {
    /// The bindings of the file `root` was parsed from, built on the first
    /// question about its text and kept per thread. The text is the key,
    /// compared whole: a reparse, or another file, can reuse the address of
    /// the text or the tree a kept entry was built from.
    fn of(root: &Node, source: &str) -> std::rc::Rc<FileTypedefs> {
        #[cfg(test)]
        count_typedef_work(|w| w.lookups += 1);
        if let Some(found) = FILE_TYPEDEFS.with(|kept| {
            kept.borrow()
                .iter()
                .find(|(text, _)| **text == *source)
                .map(|(_, f)| f.clone())
        }) {
            return found;
        }
        let built = std::rc::Rc::new(Self::build(root, source));
        FILE_TYPEDEFS.with(|kept| {
            let mut kept = kept.borrow_mut();
            if kept.len() >= FILE_TYPEDEFS_KEPT {
                kept.remove(0);
            }
            kept.push((source.into(), built.clone()));
        });
        built
    }

    fn build(root: &Node, source: &str) -> Self {
        use crate::utility::cert_c::declarator_utils::{
            typedef_declarators, typedef_head_was_swallowed, TypedefShape,
        };
        #[cfg(test)]
        count_typedef_work(|w| w.builds += 1);
        // A typedef whose head the parse swallowed declares none of the names
        // after it: they are a parameter list's, not types.
        let typedef_names = |item: &Node| -> Vec<String> {
            if typedef_head_was_swallowed(item) {
                return Vec::new();
            }
            typedef_declarators(item)
                .iter()
                .filter_map(|d| TypedefShape::of(d, source).name)
                .collect()
        };
        let mut scopes = Vec::new();
        let mut names = std::collections::HashSet::new();
        let mut cursor = root.walk();
        let mut descending = true;
        loop {
            if descending {
                let n = cursor.node();
                match n.kind() {
                    "compound_statement" | "translation_unit" => scopes.push(n),
                    "type_definition" => names.extend(typedef_names(&n)),
                    _ => {}
                }
                if cursor.goto_first_child() {
                    continue;
                }
            }
            if cursor.goto_next_sibling() {
                descending = true;
            } else if cursor.goto_parent() {
                descending = false;
            } else {
                break;
            }
        }
        let mut bindings: HashMap<String, Vec<ScopeBinding>> = HashMap::new();
        if names.is_empty() {
            return Self::default();
        }
        for scope in scopes {
            let mut items = Vec::new();
            collect_scope_items(&scope, &mut items);
            for item in items {
                let mut bind = |name: String, kind| {
                    if names.contains(&name) {
                        bindings.entry(name).or_default().push(ScopeBinding {
                            scope: ScopeId::of(&scope),
                            start: item.start_byte(),
                            end: item.end_byte(),
                            kind,
                        });
                    }
                };
                match item.kind() {
                    "type_definition" => {
                        for name in typedef_names(&item) {
                            bind(name, ScopeBindingKind::Typedef);
                        }
                    }
                    "declaration" => {
                        for child in item.child_nodes() {
                            let declarator = match child.kind() {
                                "init_declarator" => {
                                    child.child_by_field_name("declarator").unwrap_or(child)
                                }
                                "identifier"
                                | "pointer_declarator"
                                | "array_declarator"
                                | "function_declarator" => child,
                                _ => continue,
                            };
                            bind(
                                get_identifier_from_declarator(&declarator, source),
                                ScopeBindingKind::Ordinary,
                            );
                        }
                    }
                    "function_definition" => {
                        if let Some(d) = item.child_by_field_name("declarator") {
                            bind(
                                get_identifier_from_declarator(&d, source),
                                ScopeBindingKind::Ordinary,
                            );
                        }
                    }
                    "expression_statement" => {
                        if let Some(parts) = misparsed_parts(&item) {
                            bind(
                                get_node_text_owned(&parts.declared, source),
                                ScopeBindingKind::Misparsed,
                            );
                        } else if let Some(parts) = paren_declarator_parts(&item) {
                            for declared in parts.declared {
                                bind(
                                    get_node_text_owned(&declared, source),
                                    ScopeBindingKind::Misparsed,
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for list in bindings.values_mut() {
            list.sort_by_key(|b| (b.scope, b.end));
        }
        Self {
            bindings,
            misparsed: Default::default(),
        }
    }

    /// Whether some `typedef` in the file declares `name`.
    fn declares_typedef(&self, name: &str) -> bool {
        self.bindings.contains_key(name)
    }

    /// Whether the `Misparsed` binding's statement is a declaration. It only
    /// asks about statements before it, so the question ends.
    fn misparsed_declares(&self, root: &Node, binding: &ScopeBinding, source: &str) -> bool {
        if let Some(&known) = self.misparsed.borrow().get(&binding.start) {
            return known;
        }
        #[cfg(test)]
        count_typedef_work(|w| w.misparsed_reads += 1);
        let stmt = root
            .descendant_for_byte_range(binding.start, binding.end)
            .and_then(|mut n| loop {
                if n.kind() == "expression_statement" && n.start_byte() == binding.start {
                    return Some(n);
                }
                n = n.parent()?;
            });
        let declares = stmt.is_some_and(|stmt| {
            misparsed_function_pointer_declaration(&stmt, source).is_some()
                || paren_declarator_parts(&stmt)
                    .is_some_and(|parts| paren_declaration_declares(&stmt, &parts, source))
        });
        self.misparsed.borrow_mut().insert(binding.start, declares);
        declares
    }
}

/// The items directly in `scope`, through preprocessor arms and `case`
/// labels, in source order.
fn collect_scope_items<'a>(scope: &Node<'a>, out: &mut Vec<Node<'a>>) {
    let mut cursor = scope.walk();
    for child in scope.children(&mut cursor) {
        match child.kind() {
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_else" | "case_statement" => {
                collect_scope_items(&child, out)
            }
            _ => out.push(child),
        }
    }
}

/// The `parameter_declaration` node of `function_node` that binds `name`.
/// Node-level counterpart of the `(name, type text)` pairs
/// [`get_function_parameters`] returns, for callers that need the
/// declarator's own kind rather than a textual type (a `*` in the text
/// cannot say whether it belongs to this name or to a sibling).
pub fn find_parameter_declaration<'a>(
    function_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    let declarator = own_function_declarator(function_node)?;
    let params = declarator.child_by_field_name("parameters")?;
    params
        .child_nodes()
        .filter(|p| p.kind() == "parameter_declaration")
        .find(|p| declaration_declarator_for(p, name, source).is_some())
}

/// What a stream argument names, so two calls on the same stream share a
/// key: an identifier by the declaration it resolves to (ADR-0006: a name
/// shadowed in an inner block is another stream), anything else (`ctx->fp`,
/// `files[i]`) by its text, parentheses dropped. A name nothing in reach
/// declares, as `stdout` is to a file whose `<stdio.h>` is not expanded, is
/// keyed by its text. FIO39-C and FIO46-C.
pub fn stream_key(stream: &Node, source: &str) -> String {
    let mut expr = *stream;
    while expr.kind() == "parenthesized_expression" {
        match expr.named_child(0) {
            Some(inner) => expr = inner,
            None => break,
        }
    }
    let text = get_node_text(&expr, source);
    if expr.kind() == "identifier" {
        if let Some((_, declarator)) = resolve_identifier_declarator(&expr, text, source) {
            return format!("decl@{}", declarator.start_byte());
        }
    }
    format!("text:{text}")
}

/// `_Atomic(T) x;` or `_Atomic(T) x = v;` with no storage class, which the
/// grammar reads as an `ERROR` holding the `_Atomic` and then an expression
/// statement casting `x` to `T`: the name's node. CON40-C and MSC06-C.
pub fn misread_atomic_declaration<'a>(error: &Node<'a>, source: &str) -> Option<Node<'a>> {
    let mut named = error.named_child_nodes();
    let only = named.next()?;
    if named.next().is_some()
        || only.kind() != "type_qualifier"
        || get_node_text(&only, source) != "_Atomic"
    {
        return None;
    }
    let statement = error.next_named_sibling()?;
    if statement.kind() != "expression_statement" {
        return None;
    }
    let cast = statement.named_child(0)?;
    if cast.kind() != "cast_expression"
        || !source
            .get(error.end_byte()..cast.start_byte())
            .is_some_and(|gap| gap.trim().is_empty())
    {
        return None;
    }
    // `_Atomic(void)` declares nothing (C11 6.7.2.4p3).
    if cast.child_by_field_name("type").is_some_and(|t| {
        get_node_text(&t, source)
            .split_whitespace()
            .collect::<String>()
            == "void"
    }) {
        return None;
    }
    let value = cast.child_by_field_name("value")?;
    let ident = match value.kind() {
        "identifier" => value,
        "assignment_expression" => value.child_by_field_name("left")?,
        _ => return None,
    };
    (ident.kind() == "identifier").then_some(ident)
}

/// Resolve `ident_node` (an occurrence of `name`) to the node that declares
/// it AND the declarator within that node which binds this name:
/// `(declaration | parameter_declaration, declarator)`. Same three-way
/// fallback as [`resolve_identifier_binding`] (nearest enclosing local
/// declaration, else the containing function's parameter, else a file-scope
/// global), but hands back nodes for the parameter case too, so a caller
/// classifying the declared type can read the specifiers and the declarator
/// kind by one code path regardless of where the name was bound. Reach for
/// this over [`resolve_identifier_binding`] when the question is "what TYPE
/// is this name declared with here" rather than "where is it bound".
pub fn resolve_identifier_declarator<'a>(
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<(Node<'a>, Node<'a>)> {
    resolve_identifier_declarator_in(&tree_root(ident_node), ident_node, name, source)
}

/// [`resolve_identifier_declarator`] by climbing from `ident_node` with
/// `Node::parent`, at O(depth²).
fn resolve_identifier_declarator_climbing<'a>(
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<(Node<'a>, Node<'a>)> {
    let decl = match resolve_identifier_binding_climbing(ident_node, name, source)? {
        IdentifierBinding::Local(decl) | IdentifierBinding::Global(decl) => decl,
        IdentifierBinding::Parameter(_) => {
            let func = find_containing_function(ident_node)?;
            resolver_parameter_declaration(&func, name, source)?
        }
    };
    let declarator = declaration_declarator_for(&decl, name, source)?;
    Some((decl, declarator))
}

/// [`resolve_identifier_declarator`] for a caller that has the tree's root;
/// see [`resolve_identifier_binding_in`].
pub fn resolve_identifier_declarator_in<'a>(
    root: &Node<'a>,
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<(Node<'a>, Node<'a>)> {
    ScopeDeclarations::default().resolve_identifier_declarator_in(root, ident_node, name, source)
}

/// [`resolve_identifier_declarator_in`] for a caller that already has
/// `path` = [`ancestors_from_root`]`(root, ident_node)`, so the tree is not
/// descended again.
pub fn resolve_identifier_declarator_on_path<'a>(
    root: &Node<'a>,
    path: &[Node<'a>],
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<(Node<'a>, Node<'a>)> {
    declarator_on_path(
        root,
        path,
        ident_node,
        name,
        source,
        &ScopeDeclarations::default(),
    )
}

fn declarator_on_path<'a>(
    root: &Node<'a>,
    path: &[Node<'a>],
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
    declarations: &ScopeDeclarations<'a>,
) -> Option<(Node<'a>, Node<'a>)> {
    let decl = match binding_on_path(root, path, ident_node, name, source, declarations)? {
        IdentifierBinding::Local(decl) | IdentifierBinding::Global(decl) => decl,
        IdentifierBinding::Parameter(_) => {
            let func = containing_function_on_path(root, path)?;
            declarations
                .parameters(&func, source)
                .declaration(name, source)?
        }
    };
    let declarator = declaration_declarator_for(&decl, name, source)?;
    Some((decl, declarator))
}

/// The declared type of the variable `ident_node` (an occurrence of `name`)
/// refers to, spelled the way the integer-hazard rules' type maps spell it:
/// the declaration's `type` field verbatim (`size_t`, `unsigned long`,
/// `struct foo`, a typedef alias), with ` *` appended when the declarator is
/// a pointer or an array -- an array name used as an operand decays to a
/// pointer. Storage classes and qualifiers are not part of the `type` field
/// and so never appear.
///
/// This is [`resolve_identifier_declarator`] asked the type question, and it
/// exists because a file-wide `{name -> type}` map answers it wrong whenever
/// two functions declare the same name differently: hostap's wpa_auth.c has
/// `size_t wpa_ie_len` in one function and `int wpa_ie_len` in another, and
/// the map handed the second to the first (ADR-0006). `None` when
/// the occurrence does not resolve to a declaration in this file.
pub fn resolve_identifier_declared_type(
    ident_node: &Node,
    name: &str,
    source: &str,
) -> Option<String> {
    let (decl, declarator) = resolve_identifier_declarator(ident_node, name, source)?;
    declared_type_of(&decl, declarator, source)
}

/// [`resolve_identifier_declared_type`] for a caller that has the tree's
/// root; see [`resolve_identifier_binding_in`].
pub fn resolve_identifier_declared_type_in(
    root: &Node,
    ident_node: &Node,
    name: &str,
    source: &str,
) -> Option<String> {
    let (decl, declarator) = resolve_identifier_declarator_in(root, ident_node, name, source)?;
    declared_type_of(&decl, declarator, source)
}

/// [`resolve_identifier_declared_type`] once the declaration is known.
fn declared_type_of(decl: &Node, declarator: Node, source: &str) -> Option<String> {
    let base = get_node_text(&decl.child_by_field_name("type")?, source)
        .trim()
        .to_string();
    if base.is_empty() {
        return None;
    }
    let mut d = declarator;
    let mut pointer_like = false;
    loop {
        match d.kind() {
            "pointer_declarator" | "array_declarator" => pointer_like = true,
            // `T (*fp)(...)` / `T *f(...)`: a function pointer or a function,
            // neither an integer operand this spelling can describe.
            "function_declarator" => return None,
            "parenthesized_declarator" => {}
            _ => break,
        }
        match d.child_by_field_name("declarator") {
            Some(inner) => d = inner,
            None => break,
        }
    }
    Some(if pointer_like {
        format!("{} *", base)
    } else {
        base
    })
}

/// The type of the identifier occurrence `ident`, spelled as the
/// function-local `{name -> type}` maps spell it
/// ([`crate::utility::cert_c::overflow_helpers::collect_variable_types`],
/// [`crate::utility::cert_c::float_typing::collect_variable_types`]): the
/// declaration's type specifier, plus ` *` when the name's own declarator is
/// a pointer (an array keeps its element type).
///
/// A name is not a variable (ADR-0006). Those maps are keyed by name, so a
/// same-named variable in another function (a map built from a translation
/// unit) or in an inner block (a function's map flattens its scopes) answers
/// for this occurrence, and a file-scope variable, which the maps never
/// record, is typed by some function's same-named local. When the occurrence
/// resolves to a declaration (a local, a parameter of its enclosing function,
/// or a file-scope variable at the top level of the translation unit), that
/// declaration is the answer -- `None` if the map spelling cannot express it
/// (an enum or union type, a function), never the map's same-named entry.
///
/// `type_map` answers whenever the occurrence does not resolve, which is not
/// the same as "the file never declares the name". A declaration that
/// [`resolve_identifier_declarator`] cannot reach still falls through to the
/// map: a global declared only in a header, a file-scope declaration nested
/// in `#if`, or a parameter of a function whose header is an unexpanded macro
/// (`SM_STATE(M, S) { ... }`). A map built from the whole translation unit
/// can then still answer with another function's same-named local, exactly
/// as it did before this primitive existed. That fallback keeps the old
/// behaviour for those shapes; it does not make them right.
pub fn identifier_type<'m>(
    ident: &Node,
    source: &str,
    type_map: &'m HashMap<String, String>,
) -> Option<std::borrow::Cow<'m, str>> {
    let name = get_node_text(ident, source);
    if let Some((decl, declarator)) = resolve_identifier_declarator(ident, name, source) {
        return declaration_type_spelling(&decl, &declarator, source).map(std::borrow::Cow::Owned);
    }
    type_map
        .get(name)
        .map(|t| std::borrow::Cow::Borrowed(t.as_str()))
}

/// The `{name -> type}` map spelling of `declarator` in `decl`, as
/// [`identifier_type`] returns it for a resolved occurrence. `None` for a
/// function or function pointer, and for a type specifier the maps do not
/// record.
pub fn declaration_type_spelling(decl: &Node, declarator: &Node, source: &str) -> Option<String> {
    let mut base = String::new();
    for child in decl.child_nodes() {
        if matches!(
            child.kind(),
            "primitive_type" | "sized_type_specifier" | "type_identifier" | "struct_specifier"
        ) {
            base = get_node_text(&child, source).to_string();
        }
    }
    if base.is_empty() {
        return None;
    }
    let mut d = *declarator;
    loop {
        match d.kind() {
            "function_declarator" => return None,
            "pointer_declarator" | "array_declarator" | "parenthesized_declarator" => {}
            _ => break,
        }
        match d
            .child_by_field_name("declarator")
            .or_else(|| d.named_child(0))
        {
            Some(inner) if inner.id() != d.id() => d = inner,
            _ => break,
        }
    }
    Some(if declarator.kind() == "pointer_declarator" {
        format!("{} *", base)
    } else {
        base
    })
}

/// Fallback for file-scope (global) declarations, which
/// `find_enclosing_declaration_for_identifier` intentionally does not
/// resolve to (it only walks enclosing `compound_statement` blocks).
/// Restricted to the file's [`top_level_items_outside_arms`] and the arms
/// around the identifier ([`file_scope_binder_seen_from`]) so it can't cross
/// into an unrelated function body, nor pick one of two `#if` arms'
/// declarations for a name outside them.
///
/// This generalizes a scan that MSC05-C, MSC15-C, and CON34-C each
/// hand-rolled independently (an earlier fix item #3) as a type- or
/// qualifier-filtered variant of the same walk.
pub fn find_global_declaration_for_identifier<'a>(
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    let mut top = *ident_node;
    while let Some(p) = top.parent() {
        top = p;
    }
    let path: Vec<Node<'a>> = ancestors(ident_node).collect();
    let arms = arms_on_path(path.into_iter().rev());
    file_scope_binder_seen_from(
        top_level_items_outside_arms(top),
        arms.iter()
            .flat_map(|arm| top_level_items_outside_arms(*arm)),
        ident_node.start_byte(),
        name,
        source,
    )
}

/// Where an identifier use resolves to its binding declaration/parameter.
pub enum IdentifierBinding<'a> {
    /// Bound by a local (block-scope) declaration.
    Local(Node<'a>),
    /// Bound by a function parameter; carries the parameter's type text
    /// since a parameter has no `declaration` node of its own to point at.
    Parameter(String),
    /// Bound by a file-scope (translation-unit level) declaration.
    Global(Node<'a>),
}

/// Resolve `ident_node` (an occurrence of `name`) to wherever it's bound:
/// the nearest enclosing local declaration, else the containing function's
/// parameter list, else a file-scope global declaration. Chains
/// [`find_enclosing_declaration_for_identifier`], [`get_function_parameters`],
/// and [`find_global_declaration_for_identifier`] in that order so callers
/// don't each hand-roll the same 3-way fallback (an earlier fix item #3 -- MSC05-C,
/// MSC15-C, FIO34-C, ENV34-C, INT34-C, and CON34-C all did this
/// independently).
pub fn resolve_identifier_binding<'a>(
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<IdentifierBinding<'a>> {
    resolve_identifier_binding_in(&tree_root(ident_node), ident_node, name, source)
}

/// [`resolve_identifier_binding`] by climbing from `ident_node` with
/// `Node::parent`, at O(depth²).
fn resolve_identifier_binding_climbing<'a>(
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<IdentifierBinding<'a>> {
    #[cfg(test)]
    CLIMBS.with(|n| n.set(n.get() + 1));
    if let Some(decl) = find_enclosing_declaration_for_identifier_climbing(ident_node, name, source)
    {
        return Some(IdentifierBinding::Local(decl));
    }
    if let Some(func) = find_containing_function(ident_node) {
        if let Some(params) = resolver_parameters(&func, source) {
            if let Some((_, ptype)) = params.iter().find(|(n, _)| n == name) {
                return Some(IdentifierBinding::Parameter(ptype.clone()));
            }
        }
    }
    find_global_declaration_for_identifier(ident_node, name, source).map(IdentifierBinding::Global)
}

/// [`resolve_identifier_binding`] for a caller that has the tree's root:
/// the scope chain, the containing function and the translation unit all
/// come from one descent ([`ancestors_from_root`]), so nothing climbs with
/// `Node::parent()`. Same answer; falls back to the climbing version if
/// `ident_node` is not under `root`.
pub fn resolve_identifier_binding_in<'a>(
    root: &Node<'a>,
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<IdentifierBinding<'a>> {
    ScopeDeclarations::default().resolve_identifier_binding_in(root, ident_node, name, source)
}

fn binding_on_path<'a>(
    root: &Node<'a>,
    path: &[Node<'a>],
    ident_node: &Node<'a>,
    name: &str,
    source: &str,
    declarations: &ScopeDeclarations<'a>,
) -> Option<IdentifierBinding<'a>> {
    if let Some(decl) = scope_chain_declaration(root, path, ident_node, name, source, declarations)
    {
        return Some(IdentifierBinding::Local(decl));
    }
    if let Some(func) = containing_function_on_path(root, path) {
        if let Some(ptype) = declarations.parameters(&func, source).type_of(name) {
            return Some(IdentifierBinding::Parameter(ptype.to_string()));
        }
    }
    // The climbing version's translation unit is the topmost ancestor.
    let top = std::iter::once(*root).chain(path.iter().copied()).next()?;
    let globals = declarations.globals(&top);
    let arms: Vec<_> = arms_on_path(path.iter().copied())
        .iter()
        .map(|arm| declarations.globals(arm))
        .collect();
    file_scope_binder_seen_from(
        globals.may_bind(name, source).iter().copied(),
        arms.iter()
            .flat_map(|arm| arm.may_bind(name, source).iter().copied()),
        ident_node.start_byte(),
        name,
        source,
    )
    .map(IdentifierBinding::Global)
}

/// The innermost `function_definition` on `root` + `path`, as
/// [`find_containing_function`] finds it by climbing.
fn containing_function_on_path<'a>(root: &Node<'a>, path: &[Node<'a>]) -> Option<Node<'a>> {
    std::iter::once(*root)
        .chain(path.iter().copied())
        .rev()
        .find(|n| n.kind() == "function_definition")
}

/// Extract the type text (tokens before the declarator) of a `declaration`
/// node, e.g. `time_t x;` -> `"time_t"`, `static unsigned int x;` ->
/// `"static unsigned int"`. Public because this exact scan was independently
/// hand-rolled in ARR39-C, MSC15-C, and FIO34-C before being
/// consolidated here.
pub fn declaration_type_text(decl: &Node, source: &str) -> String {
    decl.child_nodes()
        .take_while(|c| {
            !matches!(
                c.kind(),
                "identifier" | "init_declarator" | "pointer_declarator" | "array_declarator"
            )
        })
        .map(|c| get_node_text(&c, source))
        .collect::<Vec<_>>()
        .join(" ")
}

/// True if a `declaration` node carries the given `type_qualifier` (e.g.
/// `"const"`, `"volatile"`) as a direct child. Only looks at the
/// declaration's own qualifiers, not a specific declarator's — matches the
/// pattern already used by callers checking e.g. `const char *ptr;`.
pub fn declaration_has_qualifier(decl: &Node, qualifier: &str, source: &str) -> bool {
    (0..decl.child_count()).any(|i| {
        decl.child(i)
            .is_some_and(|c| c.kind() == "type_qualifier" && get_node_text(&c, source) == qualifier)
    })
}

/// True if a `declaration` node carries the given `storage_class_specifier`
/// (e.g. `"static"`, `"extern"`) as a direct child.
pub fn declaration_has_storage_class(decl: &Node, storage_class: &str, source: &str) -> bool {
    (0..decl.child_count()).any(|i| {
        decl.child(i).is_some_and(|c| {
            c.kind() == "storage_class_specifier" && get_node_text(&c, source) == storage_class
        })
    })
}

/// Whether `decl` (a `declaration`) gives its objects thread storage
/// duration: `_Thread_local`, `thread_local`, `__thread` or
/// `__declspec(thread)`. The parser respells `_Thread_local` as
/// `thread_local` before the grammar reads it (the grammar does not know the
/// C11 spelling); a tree parsed without that pass may still hold it as a type
/// name, so a type identifier spelled either way counts.
pub fn declaration_is_thread_local(decl: &Node, source: &str) -> bool {
    decl.child_nodes().any(|c| {
        let text = get_node_text(&c, source);
        match c.kind() {
            "storage_class_specifier" | "type_identifier" => {
                matches!(text, "_Thread_local" | "thread_local" | "__thread")
            }
            "ms_declspec_modifier" => text.contains("thread"),
            _ => false,
        }
    })
}

/// True if `node` is a `*p`-style dereference. `*p` and `&p` both parse as
/// `pointer_expression` in this grammar, disambiguated only by the
/// `operator` field's text -- conflating them is a real FP source (an
/// earlier MEM33-C fix, MEM30-C's `scope_derefs_var`), so this is the shared
/// primitive rather than each rule re-deriving the field check.
pub fn is_dereference_expression(node: &Node, source: &str) -> bool {
    node.kind() == "pointer_expression"
        && node
            .child_by_field_name("operator")
            .is_some_and(|o| get_node_text(&o, source) == "*")
}

/// True if `node` is a `&p`-style address-of expression. See
/// [`is_dereference_expression`].
pub fn is_address_of_expression(node: &Node, source: &str) -> bool {
    node.kind() == "pointer_expression"
        && node
            .child_by_field_name("operator")
            .is_some_and(|o| get_node_text(&o, source) == "&")
}

/// Convenience wrapper over [`resolve_identifier_binding`] for callers that
/// only need the resolved type text, not the binding site itself.
pub fn resolve_identifier_type(ident_node: &Node, name: &str, source: &str) -> Option<String> {
    binding_type_text(
        resolve_identifier_binding(ident_node, name, source)?,
        source,
    )
}

/// The type text a binding declares.
fn binding_type_text(binding: IdentifierBinding, source: &str) -> Option<String> {
    match binding {
        IdentifierBinding::Local(decl) | IdentifierBinding::Global(decl) => {
            Some(declaration_type_text(&decl, source))
        }
        IdentifierBinding::Parameter(ptype) => Some(ptype),
    }
}

/// Check if a node is inside a loop (for, while, or do-while)
///
/// No function-boundary short-circuit: `function_definition`s never nest in
/// C, so walking past one to check outer scopes can't happen in practice —
/// same result as the boundary-stopping version, one predicate instead of two.
pub fn is_inside_loop(node: &Node) -> bool {
    query::find_ancestor(*node, |n| {
        matches!(
            n.kind(),
            "for_statement" | "while_statement" | "do_statement"
        )
    })
    .is_some()
}

/// Check if a node is inside a conditional statement (if, else if, switch)
#[allow(dead_code)]
pub fn is_inside_conditional(node: &Node) -> bool {
    query::find_ancestor(*node, |n| {
        matches!(n.kind(), "if_statement" | "switch_statement")
    })
    .is_some()
}

/// Whether `node` sits inside the CONDITION of a preprocessor conditional —
/// the `A && B` of `#if A && B` or `#elif A && B`.
///
/// Deliberately narrower than "inside a preprocessor conditional". A node in
/// the guarded BODY of an `#if`/`#ifdef` is ordinary runtime code and answers
/// `false`; only the directive's own condition answers `true`. That condition
/// is evaluated by the preprocessor at translation time, so runtime notions —
/// side effects, evaluation order, short-circuit skipping — do not apply to
/// it, and a rule reasoning about them must not descend into it. Walking up
/// to any `preproc_*` ancestor instead (as a rule wanting "is this
/// conditionally compiled" would) answers `true` for the body too, which
/// silently suppresses real findings in every `#ifdef` block in the corpus.
///
/// `#ifdef`/`#ifndef` (`preproc_ifdef`) carry a bare macro `name` rather than
/// an expression, so they hold no node this can be asked about.
pub fn is_in_preproc_condition(node: &Node) -> bool {
    let mut current = *node;
    while let Some(parent) = current.parent() {
        if matches!(parent.kind(), "preproc_if" | "preproc_elif")
            && parent
                .child_by_field_name("condition")
                .is_some_and(|c| c.id() == current.id())
        {
            return true;
        }
        current = parent;
    }
    false
}

/// [`is_in_preproc_condition`] carried down a walk instead of climbed to, as
/// the state [`descendants_of_kinds_with`] threads: start from `default()` at
/// the root, pass [`InPreprocCondition::step`] as the step, and ask
/// [`InPreprocCondition::holds`] of each node with the state it was paired
/// with. Same answer, without the per-node climb that makes a long `&&` or
/// `+` chain cost the cube of its length.
#[derive(Clone, Copy, Default)]
pub struct InPreprocCondition {
    /// This node's parent is in a preprocessor condition, or is one.
    inherited: bool,
    /// The condition child of this node's parent, when the parent is an
    /// `#if` or `#elif`.
    condition: Option<usize>,
}

impl InPreprocCondition {
    /// The state `parent`'s children inherit, from `parent`'s own state.
    pub fn step(&self, parent: Node) -> Self {
        Self {
            inherited: self.holds(parent),
            condition: matches!(parent.kind(), "preproc_if" | "preproc_elif")
                .then(|| parent.child_by_field_name("condition"))
                .flatten()
                .map(|c| c.id()),
        }
    }

    /// Whether `node`, paired with this state, is inside a preprocessor
    /// condition (or is one).
    pub fn holds(&self, node: Node) -> bool {
        self.inherited || self.condition == Some(node.id())
    }
}

/// Whether `node` is a file-scope include guard: `#ifndef NAME` whose first
/// directive is `#define NAME`, with no `#else`/`#elif` arm.
///
/// The idiom guards a header against double inclusion, so the definitions
/// under it are the header's ONLY definitions — never one arm of an
/// alternate-body choice. A predicate that treats every `preproc_ifdef`
/// ancestor as "conditionally compiled" (the shape an earlier fix's gate wanted,
/// for a `#if X ... #else` stub body) makes every function in every guarded
/// header conditional: hostap's `dl_list_add` in `list.h` then earns no
/// `stores_params`, and the intrusive-list linkers built on it lose their
/// borrowed-result reading. Ask this before walking up to a
/// preprocessor ancestor and stop at a guard.
///
/// Deliberately tight: top level of the file (`translation_unit` parent), the
/// `#ifndef` form, and the name re-`#define`d as the first directive under
/// it. A guard-shaped block nested in a function, or one with an `#else`,
/// answers `false` and keeps whatever caution the caller had.
pub fn is_include_guard(node: &Node, source: &str) -> bool {
    if node.kind() != "preproc_ifdef"
        || node.child(0).is_none_or(|d| d.kind() != "#ifndef")
        || node.parent().is_none_or(|p| p.kind() != "translation_unit")
        || node.child_by_field_name("alternative").is_some()
    {
        return false;
    }
    let Some(name) = node.child_by_field_name("name") else {
        return false;
    };
    let name = get_node_text(&name, source);
    let mut cursor = node.walk();
    let first = node
        .named_children(&mut cursor)
        .find(|c| c.kind() != "comment" && c.kind() != "identifier");
    first.is_some_and(|first| {
        first.kind() == "preproc_def"
            && first
                .child_by_field_name("name")
                .is_some_and(|n| get_node_text(&n, source) == name)
    })
}

/// Whether the byte at `offset` sits on a preprocessor directive's *logical*
/// line: the physical line it is on, or the first line of a backslash-continued
/// run ending in it, begins (ignoring leading whitespace) with `#`.
///
/// The text-level companion to [`is_in_preproc_condition`], and the one to
/// reach for when a rule is misreading a directive. They answer the same
/// question on different inputs and neither subsumes the other:
///
/// - [`is_in_preproc_condition`] asks the *tree*, and is exact when tree-sitter
///   built a `preproc_if` with a `condition` field.
/// - This asks the *source*, and still works when it did not.
///
/// That distinction is the whole point. tree-sitter has no preprocessor, so a
/// directive it cannot place is absorbed into an `ERROR` node — and then there
/// is no `preproc_if`, no `condition` field, and nothing for the tree-level
/// predicate to match. Measured on the real corpus:
/// `is_in_preproc_condition` answers `false` at *every* site where a rule was
/// actually misreading a directive as C, because the parse damage that confuses
/// the rule is the same damage that destroyed the nodes. A directive intact
/// enough for the tree-level check was never the one misfiring. So a rule
/// fixing this class needs this predicate, not that one — see ADR-0008.
///
/// Answers `false` for the guarded BODY of a directive, which is ordinary
/// runtime code: body lines do not start with `#`. That is the same boundary
/// [`is_in_preproc_condition`] draws, and the reason neither is a blanket
/// "is this near a preprocessor" test.
///
/// Continuation lines are followed upward because only the first line of a
/// multi-line `#if A && \` / `B` carries the `#`, and a rule can land on any
/// of them.
///
/// Not folded into `analyze::unknown_identifier_recovery::line_is_preprocessor_directive`
/// or `analyze::embedded_js_blank::on_directive_line`, which look similar: both
/// are pre-parse passes with deliberately different bounds (the latter examines
/// only the text *before* the byte, so it answers `false` when the byte is the
/// `#` itself), and neither follows continuations. Changing them to satisfy a
/// rule-layer caller would alter passes that run before parsing.
pub fn is_on_preproc_directive_line(source: &str, offset: usize) -> bool {
    preproc_directive_start(source, offset).is_some()
}

/// Byte offset of the first line of the preprocessor directive whose LOGICAL
/// line holds `offset` — the start of that physical line, not the `#` —
/// or `None` when `offset` is not on a directive line. Same test as
/// [`is_on_preproc_directive_line`], for a caller that has to read the
/// directive's text up to `offset`: tree-sitter ends a `#define`'s
/// `preproc_arg` at a `/* */` comment on a continued line and parses the rest
/// of the body as C, so a rule landing there needs the part it lost. (The
/// pre-parse pass `define_comment_blank` blanks such comments; the one shape
/// it leaves, a comment that hides an unspliced line break, still parses
/// this way.)
pub fn preproc_directive_start(source: &str, offset: usize) -> Option<usize> {
    let offset = offset.min(source.len());
    let mut line_start = source[..offset].rfind('\n').map_or(0, |i| i + 1);

    // Walk up through backslash-continued predecessors to the logical line's
    // real first line, which is the only one carrying the `#`.
    while line_start > 0 {
        let prev_newline = line_start - 1;
        let prev_start = source[..prev_newline].rfind('\n').map_or(0, |i| i + 1);
        // Tolerate trailing whitespace after the backslash: C requires the
        // backslash immediately before the newline, but real headers carry
        // aligned continuations and compilers accept them with a warning.
        if source[prev_start..prev_newline].trim_end().ends_with('\\') {
            line_start = prev_start;
        } else {
            break;
        }
    }

    // Bound the slice to this line. Trimming the rest of the file instead would
    // skip over blank lines and read a later line's `#`.
    let line_end = source[line_start..]
        .find('\n')
        .map_or(source.len(), |i| line_start + i);
    source[line_start..line_end]
        .trim_start()
        .starts_with('#')
        .then_some(line_start)
}

/// Byte offset of the first code token at or after `from`, skipping
/// whitespace, `//` and `/* */` comments, and whole preprocessor directive
/// lines (backslash continuations and a block comment trailing the directive
/// included). `None` when only those remain.
///
/// The question a rule asks when tree-sitter left a construct unattached
/// across a directive: what does the compiler see next in SOME configuration?
/// `if (a) { ... }` / `#ifdef X` / `else { ... }` parses with no
/// `alternative`, because `preproc_ifdef` is a block item and an `else`
/// cannot begin one, yet the chain does end in an `else`. This reads past the
/// directive to it. It does not choose an arm: under `#ifdef X` / `#else`
/// both arms' text is skipped alike and the first code token of the first
/// arm is what comes back, so a caller testing for a keyword gets "present in
/// the source", not "present in every build".
pub fn next_code_offset(source: &str, from: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut i = from.min(bytes.len());
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if bytes[i..].starts_with(b"//") {
            i = source[i..].find('\n').map_or(bytes.len(), |n| i + n);
        } else if bytes[i..].starts_with(b"/*") {
            i = source[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |n| i + 2 + n + 2);
        } else if c == b'#' && is_on_preproc_directive_line(source, i) {
            i = end_of_directive(source, i);
        } else {
            return Some(i);
        }
    }
    None
}

/// Offset just past the directive whose `#` is at `start`: the end of its
/// logical line, following backslash continuations and any block comment
/// that opens on it (`#endif /* FOO` / `   BAR */`), since a newline inside
/// that comment does not end the directive.
fn end_of_directive(source: &str, start: usize) -> usize {
    let bytes = source.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"/*") {
            i = source[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |n| i + 2 + n + 2);
        } else if bytes[i..].starts_with(b"//") {
            return source[i..].find('\n').map_or(bytes.len(), |n| i + n);
        } else if bytes[i] == b'\n' {
            if source[start..i].trim_end().ends_with('\\') {
                i += 1;
            } else {
                return i;
            }
        } else {
            i += 1;
        }
    }
    bytes.len()
}

/// Whether the byte at `offset` lies inside a string or character literal in
/// `source`.
///
/// For when the TREE says a byte is code and the SOURCE says it is text. That
/// disagreement is not hypothetical: tree-sitter has no preprocessor, and a
/// directive it cannot place is absorbed into an `ERROR` node that can swallow
/// the quote delimiters with it. hostap's
/// `wpa_printf(MSG_ERROR, "Line %d: Invalid bss_load_test", line)` then
/// reparses the literal's own contents as C — the `%` of the `%d` conversion
/// specifier becomes a modulo operator and the words around it become its
/// operands, so INT33-C reported "division by 'bss_load_test'" and INT10-C a
/// signed modulo, on a line holding neither (ADR-0008).
///
/// Checking that the operator node exists does not catch this — it does exist,
/// it is simply made of a character that was inside a literal. The only thing
/// that distinguishes the two is the source.
///
/// Comments are tracked so a quote or apostrophe inside one (`/* don't */`)
/// cannot leave the scanner stuck in a literal and suppress every finding after
/// it. A byte inside a comment answers `false`: it is not in a literal, and a
/// node parsed out of a comment is a different pathology.
///
/// Scans from the start of `source`, so it is O(offset). Call it at the point a
/// finding is about to be reported, not while walking every candidate node.
pub fn is_in_string_or_char_literal(source: &str, offset: usize) -> bool {
    let bytes = source.as_bytes();
    let end = offset.min(bytes.len());
    let mut i = 0;
    while i < end {
        match bytes[i] {
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            quote @ (b'"' | b'\'') => {
                let open = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        break;
                    }
                    // An unterminated literal must not swallow the rest of the
                    // file: a lone apostrophe is ordinary in prose that a
                    // damaged parse may have dragged in.
                    if bytes[i] == b'\n' {
                        break;
                    }
                    i += 1;
                }
                if i >= end {
                    // `offset` fell between the delimiters.
                    return offset > open && i < bytes.len() && bytes[i] == quote;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

// ============================================================================
// Identifier Extraction from Declarators
// ============================================================================

/// Extract identifier name from a declarator node
/// Handles simple identifiers, pointer declarators, and array declarators
///
/// Examples:
/// - int x           -> "x"
/// - int *ptr        -> "ptr"
/// - int arr\[10\]     -> "arr"
/// - int **ptr       -> "ptr"
/// - int (*fn)(int)  -> "fn"
pub fn get_identifier_from_declarator(declarator: &Node, source: &str) -> String {
    match declarator.kind() {
        "identifier" => get_node_text_owned(declarator, source),
        "pointer_declarator"
        | "array_declarator"
        | "function_declarator"
        | "parenthesized_declarator" => {
            // Recursively search for the identifier
            for child in declarator.child_nodes() {
                if child.kind() == "identifier" {
                    return get_node_text_owned(&child, source);
                }
                let nested = get_identifier_from_declarator(&child, source);
                if !nested.is_empty() {
                    return nested;
                }
            }
            String::new() // Return empty string for consistency with original implementations
        }
        _ => String::new(), // Return empty string for consistency with original implementations
    }
}

/// Names of the functions declared by an `ERROR` node wrapping declarations
/// tree-sitter could not finish.
///
/// A prototype or definition decorated with a trailing attribute macro
/// (`__THROW`, `__wur`, `__nonnull ((1))`), or interrupted by a preprocessor
/// conditional inside its own declarator, does not parse as a `declaration`
/// or a `function_definition` at all: tree-sitter emits an `ERROR` node whose
/// children are the specifiers, the `function_declarator`, and the undigested
/// tokens. glibc writes most of POSIX that way — every `sigaction`,
/// `sigprocmask` and `setuid` prototype has this shape — so a walk that only
/// visits `declaration`/`function_definition` nodes reads the whole POSIX
/// surface as undeclared. sqlite's `columnNullValue`, whose
/// definition carries a conditional `__attribute__((aligned(8)))`, is the
/// same node shape reached from the other cause.
///
/// Returns *every* such declaration, because one `ERROR` is not always one
/// declaration: recovery in a heavily macro-decorated file can collapse the
/// whole translation unit into a single `ERROR` whose children are its
/// top-level items (pure-ftpd's `src/ftpd.c` does this), and there stopping at
/// the first match would recover one name out of hundreds.
///
/// What is recognized is a run of type/storage specifiers immediately followed
/// by a function declarator — the shape of a declaration and nothing else. Any
/// other child ends the run, so a misparsed *call* recovered inside an `ERROR`,
/// which never has specifiers in front of it, is not read back as a
/// declaration.
///
/// A pointer-returning prototype (`char *strdup(...) __THROW`) is *not*
/// affected — it still parses as a `declaration` — so this is a supplement to
/// the normal declaration walk, never a replacement for it: call it on the
/// `ERROR`, then keep recursing.
pub fn function_names_in_error_declaration(node: &Node, source: &str) -> Vec<String> {
    error_declarations(node, source)
        .into_iter()
        .map(|decl| decl.name)
        .collect()
}

/// One declaration recovered from inside an `ERROR` node: everything the
/// normal `declaration` walk would have given a rule, had tree-sitter managed
/// to build the node.
/// `return_type` and `parameters` have no in-tree consumer yet: nothing
/// stores a *prototype's* parameter types project-wide today
/// (`FunctionSummary` carries parameter indices, not types), so wiring them
/// into a rule needs a `ProjectContext` field that an earlier fix did not scope.
/// They are read by the real-world probe and are the point of the promotion.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ErrorDeclaration {
    /// The declared function's name.
    pub name: String,
    /// The specifier run in front of the declarator, joined with single
    /// spaces (`"static const char *"` loses no token but is not
    /// whitespace-faithful to the source).
    pub return_type: String,
    /// `(name, type)` per parameter, as [`get_function_parameters`] returns
    /// them for a real `declaration`. Empty when the declarator carries no
    /// `parameter_list` the extractor could read.
    ///
    /// CAVEAT for any future consumer: when a parameter list is split by an
    /// `#if`, recovery can merge BOTH arms into one list. hostap's
    /// `wpa_supplicant_ctrl_iface_detach` comes back carrying the
    /// `CONFIG_CTRL_IFACE_UDP_IPV6` token and two different `from`
    /// parameters. The names and types are individually real, but the arity
    /// is not, so this is safe to read a parameter's TYPE from and unsafe to
    /// count.
    pub parameters: Vec<(String, String)>,
}

/// Read every declaration back out of an `ERROR` node -- name, return type
/// and parameter list, where [`function_names_in_error_declaration`] returns
/// only the name.
///
/// RECOGNITION is unchanged in kind: a run of type/storage specifiers
/// immediately followed by a function declarator, and any other sibling ends
/// the run. That guard is what keeps a misparsed *call* out -- recovery
/// reports hostap's `else if (os_strcmp(buf, "rsne_override") == 0)` chain as
/// 34 `function_declarator`s under `parenthesized_declarator`s, and a call
/// never has specifiers in front of it. Two subtrees are skipped outright for
/// the same reason, and because the ordinary walk already covers them:
///
///   * `declaration` -- recovery often keeps a real `declaration` node inside
///     the `ERROR` (raylib's `rgestures.h` holds ten under a
///     `linkage_specification`). Those are not damaged; a walker that
///     recurses through `ERROR` sees them with no help from here.
///   * `parenthesized_declarator` -- the call shape above.
///   * `function_definition` -- it has its own body and declarator, and
///     `get_function_parameters` reads it directly.
///
/// UNLIKE the name-only reader this replaces, the scan RECURSES. The
/// specifier-run shape is not always a direct child of the `ERROR`:
/// measured across the nine pinned real-world checkouts, 37 such declarators
/// sit at depth 1 and 15 deeper, so a direct-children-only scan silently
/// dropped the latter (and the four whose run this now joins across a
/// recovered sibling).
pub fn error_declarations(node: &Node, source: &str) -> Vec<ErrorDeclaration> {
    let mut declarations = Vec::new();
    if node.kind() != "ERROR" {
        return declarations;
    }
    collect_error_declarations(node, source, &mut declarations);
    declarations
}

fn collect_error_declarations(node: &Node, source: &str, out: &mut Vec<ErrorDeclaration>) {
    let mut specifiers: Vec<String> = Vec::new();
    for child in node.child_nodes() {
        match child.kind() {
            "storage_class_specifier"
            | "type_qualifier"
            | "primitive_type"
            | "sized_type_specifier"
            | "type_identifier"
            | "struct_specifier"
            | "union_specifier"
            | "enum_specifier" => {
                specifiers.push(get_node_text(&child, source).trim().to_string());
                continue;
            }
            "function_declarator" | "pointer_declarator" if !specifiers.is_empty() => {
                if crate::utility::cert_c::declarator_utils::is_function_declarator(&child) {
                    let name = get_identifier_from_declarator(&child, source);
                    if !name.is_empty() {
                        let stars = pointer_depth(&child);
                        let mut return_type = specifiers.join(" ");
                        if stars > 0 {
                            return_type.push(' ');
                            return_type.extend(std::iter::repeat_n('*', stars));
                        }
                        out.push(ErrorDeclaration {
                            name,
                            return_type,
                            parameters: parameters_of_declarator(&child, source),
                        });
                    }
                }
                specifiers.clear();
                continue;
            }
            // Already-structured, or provably not a declaration -- see the
            // doc comment on `error_declarations`.
            "declaration" | "parenthesized_declarator" | "function_definition" => {
                specifiers.clear();
                continue;
            }
            _ => {}
        }
        specifiers.clear();
        collect_error_declarations(&child, source, out);
    }
}

/// How many `pointer_declarator` layers wrap the `function_declarator`, i.e.
/// the pointer depth of the function's RETURN type.
///
/// The specifier run alone is not the return type. `struct wpa_authenticator *
/// wpa_init(...)` (hostap) puts `struct wpa_authenticator` in the specifiers
/// and the `*` in a `pointer_declarator` around the `function_declarator`, so
/// joining specifiers reports it as returning a struct BY VALUE -- wrong in
/// the one direction that matters, since a consumer would conclude the result
/// cannot be NULL.
fn pointer_depth(declarator: &Node) -> usize {
    if declarator.kind() != "pointer_declarator" {
        return 0;
    }
    let nested = declarator
        .child_nodes()
        .map(|c| pointer_depth(&c))
        .max()
        .unwrap_or(0);
    1 + nested
}

/// The parameters of a `function_declarator`, whether it is the declarator
/// itself or wrapped in a `pointer_declarator` for a pointer-returning
/// function.
fn parameters_of_declarator(declarator: &Node, source: &str) -> Vec<(String, String)> {
    if declarator.kind() == "function_declarator" {
        return extract_parameters(declarator, source).unwrap_or_default();
    }
    for child in declarator.child_nodes() {
        let nested = parameters_of_declarator(&child, source);
        if !nested.is_empty() {
            return nested;
        }
    }
    Vec::new()
}

/// Find identifier in a declarator node, returns Option instead of "unknown" string.
///
/// Delegates to [`get_identifier_from_declarator`], which (unlike this
/// function's original implementation) checks the declarator's own node kind
/// before scanning its children — needed for a bare, unwrapped declarator
/// (`int j = 0;`) where the declarator field IS the identifier directly.
/// The old children-only scan returned `None` for that shape, which caused a
/// live regression in CON34-C's OpenMP shared-variable detection.
pub fn find_identifier_in_declarator(declarator: &Node, source: &str) -> Option<String> {
    let name = get_identifier_from_declarator(declarator, source);
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

// ============================================================================
// Function Parameter Extraction
// ============================================================================

/// Extract function parameters as (name, full_type) tuples
/// Returns None if the function has no parameters or parameter list not found
pub fn get_function_parameters(
    function_node: &Node,
    source: &str,
) -> Option<Vec<(String, String)>> {
    let declarator = own_function_declarator(function_node)?;
    extract_parameters(&declarator, source)
}

/// The names an old-style (K&R) definition's identifier list gives its
/// parameters, `a` and `b` in `int f(a, b) int a; char *b; { ... }`, in
/// order. Empty for a prototype-style definition.
pub fn old_style_parameter_names<'a>(function_node: &Node<'a>, source: &'a str) -> Vec<&'a str> {
    own_function_declarator(function_node)
        .and_then(|d| d.child_by_field_name("parameters"))
        .map(|params| {
            params
                .named_child_nodes()
                .filter(|p| p.kind() == "identifier")
                .map(|p| get_node_text(&p, source))
                .collect()
        })
        .unwrap_or_default()
}

/// The declarations of an old-style definition's declaration list, the
/// ones between its declarator and its body (`int a; char *b;` in
/// `int f(a, b) int a; char *b; { ... }`), which declare the parameters its
/// identifier list names (C11 6.9.1p6). tree-sitter-c makes them children of
/// the `function_definition`, outside every block, so a lookup through the
/// blocks around a use never meets them. Empty for any other definition.
pub fn old_style_parameter_declarations<'a>(function_node: &Node<'a>) -> Vec<Node<'a>> {
    if function_node.kind() != "function_definition" {
        return Vec::new();
    }
    function_node
        .named_child_nodes()
        .filter(|c| c.kind() == "declaration")
        .collect()
}

/// The `(name, type)` pairs the resolver binds parameters with:
/// [`get_function_parameters`], and for an old-style definition each name of
/// its identifier list with the type its declaration list gives it,
/// `struct wide *p` for `p` in `int f(p) struct wide *p; { ... }`. A listed
/// name the declaration list leaves undeclared is an `int` parameter (C90
/// 6.7.1), so it still binds, and a same-named global does not answer for it.
fn resolver_parameters(function_node: &Node, source: &str) -> Option<Vec<(String, String)>> {
    let mut params = get_function_parameters(function_node, source).unwrap_or_default();
    let names = old_style_parameter_names(function_node, source);
    if !names.is_empty() {
        let declarations = old_style_parameter_declarations(function_node);
        for name in names {
            let declared = declarations.iter().find_map(|decl| {
                let declarator = declaration_declarator_for(decl, name, source)?;
                Some(format!(
                    "{} {}",
                    declaration_type_text(decl, source),
                    get_node_text(&declarator, source)
                ))
            });
            params.push((name.to_string(), declared.unwrap_or_else(|| "int".into())));
        }
    }
    (!params.is_empty()).then_some(params)
}

/// The node the resolver hands back for parameter `name` of
/// `function_node`: its `parameter_declaration`
/// ([`find_parameter_declaration`]), or for an old-style definition the
/// declaration in its declaration list that declares the name, when the
/// identifier list names it. `None` for an undeclared (implicitly `int`)
/// old-style parameter, which has no declaration to point at.
fn resolver_parameter_declaration<'a>(
    function_node: &Node<'a>,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    find_parameter_declaration(function_node, name, source).or_else(|| {
        if !old_style_parameter_names(function_node, source).contains(&name) {
            return None;
        }
        old_style_parameter_declarations(function_node)
            .into_iter()
            .find(|decl| declaration_declarator_for(decl, name, source).is_some())
    })
}

/// For every function this file defines or declares, the indices of its
/// parameters that carry a `restrict` qualifier (`restrict`, `__restrict`
/// or `__restrict__`, as a `type_qualifier` anywhere in the parameter's
/// declarator chain, so `int *restrict p` and `char *const restrict s` both
/// count). Functions with no restrict parameter are absent. Walks
/// `function_definition` and prototype `declaration` nodes, recursing
/// through preprocessor and linkage blocks; a name declared more than once
/// keeps the first form seen. This is the only fact EXP43-C needs about a
/// callee -- a call that repeats an argument is undefined only if the
/// parameter it lands on is restrict-qualified.
pub fn restrict_parameter_indices(root: &Node, source: &str) -> HashMap<String, Vec<usize>> {
    parameter_indices_where(root, source, is_restrict_parameter)
}

/// Whether the parameter declaration `p` is `restrict`-qualified.
fn is_restrict_parameter(p: &Node, source: &str) -> bool {
    query::find_first_descendant(*p, |n| {
        n.kind() == "type_qualifier"
            && matches!(
                get_node_text(&n, source),
                "restrict" | "__restrict" | "__restrict__"
            )
    })
    .is_some()
}

/// Which functions [`const_pointee_parameter_indices`] reports.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PrototypeScope {
    /// What another translation unit can call: a `static` function is left
    /// out, since no other file can call it.
    Exported,
    /// Every function the file declares, `static` ones too: a header's are
    /// every includer's, and a `.c` file's are its own calls'.
    Visible,
}

/// For every function this file defines or declares, the indices of its
/// parameters declared as a pointer to `const` one level down
/// ([`parameter_points_to_const`]), an empty list for one with none, so a
/// function declared to take only pointers to non-const is known as one. A
/// caller passing a pointer to one of those parameters hands the callee no
/// way to write what it points to without a cast: the prototype is the
/// fact, whatever file defines the function. Every declaration counts: a
/// parameter is in when any of them declares it so, since prototypes in
/// different `#if` arms are alternatives and a finding in one build is
/// reported (ADR-0010). `scope` picks the functions.
pub fn const_pointee_parameter_indices(
    root: &Node,
    source: &str,
    scope: PrototypeScope,
) -> HashMap<String, Vec<usize>> {
    const_pointee_forms(&parameter_forms(root, source), root, source, scope)
}

/// [`const_pointee_parameter_indices`] over forms already read.
fn const_pointee_forms(
    forms: &[ParameterForm],
    root: &Node,
    source: &str,
    scope: PrototypeScope,
) -> HashMap<String, Vec<usize>> {
    let type_macros = const_pointer_type_macros(root, source);
    let keep = |p: &Node, source: &str| parameter_points_to_const(p, source, &type_macros);
    let mut out: HashMap<String, Vec<usize>> = HashMap::new();
    for form in forms {
        if form.internal && scope == PrototypeScope::Exported {
            continue;
        }
        union_indices(
            out.entry(form.name.clone()).or_default(),
            &form.indices_where(source, keep),
        );
    }
    out
}

/// [`restrict_parameter_indices`] and [`const_pointee_parameter_indices`]
/// from one walk of the file's prototypes.
pub fn prototype_parameter_tables(
    root: &Node,
    source: &str,
    scope: PrototypeScope,
) -> (HashMap<String, Vec<usize>>, HashMap<String, Vec<usize>>) {
    let forms = parameter_forms(root, source);
    (
        first_forms_where(&forms, source, is_restrict_parameter),
        const_pointee_forms(&forms, root, source, scope),
    )
}

/// The object-like macros this file defines, in any arm, as a pointer to
/// `const` one level deep: `#define __CONST_SOCKADDR_ARG const struct
/// sockaddr *`, read by its definition rather than its name. A type with
/// `const` before its one `*`, and nothing after it but the pointer's own
/// qualifiers.
pub fn const_pointer_type_macros(root: &Node, source: &str) -> HashSet<String> {
    fn walk(node: &Node, source: &str, out: &mut HashSet<String>) {
        for child in node.child_nodes() {
            match child.kind() {
                "preproc_def" => {
                    let (Some(name), Some(value)) = (
                        child.child_by_field_name("name"),
                        child.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    if is_const_pointer_type(get_node_text(&value, source)) {
                        out.insert(get_node_text(&name, source).to_string());
                    }
                }
                kind if kind.starts_with("preproc_")
                    || kind == "linkage_specification"
                    || kind == "declaration_list" =>
                {
                    walk(&child, source, out);
                }
                _ => {}
            }
        }
    }
    fn is_const_pointer_type(body: &str) -> bool {
        let Some((pointee, after)) = body.split_once('*') else {
            return false;
        };
        let words: Vec<&str> = pointee.split_whitespace().collect();
        let word = |w: &&str| w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        words.len() >= 2
            && words.iter().all(word)
            && words.contains(&"const")
            && after.split_whitespace().all(|w| {
                matches!(
                    w,
                    "const" | "volatile" | "restrict" | "__restrict" | "__restrict__"
                )
            })
    }
    let mut out = HashSet::new();
    walk(root, source, &mut out);
    out
}

/// Add `more` to the sorted index list `into`, keeping it sorted and free of
/// duplicates.
pub fn union_indices(into: &mut Vec<usize>, more: &[usize]) {
    into.extend_from_slice(more);
    into.sort_unstable();
    into.dedup();
}

/// Whether a `parameter_declaration` declares a pointer to `const` one
/// level deep: `const T *p`, `const T *const p`, `const T s[]` or
/// `const T *` unnamed, or a plain `p` of a type spelled by one of
/// `type_macros` ([`const_pointer_type_macros`]: glibc's
/// `__CONST_SOCKADDR_ARG __addr`). Not `T *const p` (the pointer's own
/// qualifier), and not `const T **p` or `const T *v[]`, whose pointee is a
/// pointer the callee may write.
pub fn parameter_points_to_const(
    param: &Node,
    source: &str,
    type_macros: &HashSet<String>,
) -> bool {
    let declarator = param.child_by_field_name("declarator");
    if declarator.is_none_or(|d| d.kind() == "identifier")
        && param
            .child_by_field_name("type")
            .is_some_and(|t| type_macros.contains(get_node_text(&t, source)))
    {
        return true;
    }
    let const_specifier = param
        .child_nodes()
        .any(|c| c.kind() == "type_qualifier" && get_node_text(&c, source) == "const");
    let Some(declarator) = param.child_by_field_name("declarator") else {
        return false;
    };
    let one_level = matches!(
        declarator.kind().trim_start_matches("abstract_"),
        "pointer_declarator" | "array_declarator"
    ) && declarator
        .child_by_field_name("declarator")
        .is_none_or(|inner| {
            !inner.kind().ends_with("pointer_declarator")
                && !inner.kind().ends_with("array_declarator")
        });
    const_specifier && one_level
}

/// The indices of each function's (or function pointer's) parameters that
/// `keep` accepts, for every one this file defines or declares, by name:
/// the first declaration with any.
fn parameter_indices_where(
    root: &Node,
    source: &str,
    keep: impl Fn(&Node, &str) -> bool + Copy,
) -> HashMap<String, Vec<usize>> {
    first_forms_where(&parameter_forms(root, source), source, keep)
}

/// Per name, the indices `keep` accepts in the first undamaged form that
/// has any.
fn first_forms_where(
    forms: &[ParameterForm],
    source: &str,
    keep: impl Fn(&Node, &str) -> bool + Copy,
) -> HashMap<String, Vec<usize>> {
    let mut out = HashMap::new();
    for form in forms.iter().filter(|f| !f.damaged) {
        let indices = form.indices_where(source, keep);
        if !indices.is_empty() {
            out.entry(form.name.clone()).or_insert(indices);
        }
    }
    out
}

/// One declaration's or definition's parameter list, as
/// [`parameter_forms`] reads it.
struct ParameterForm<'a> {
    name: String,
    /// Its `parameter_declaration`s, in order.
    params: Vec<Node<'a>>,
    /// Declared `static`.
    internal: bool,
    /// Read from a parser `ERROR` a macro after the parameter list caused
    /// ([`prototypes_damaged_by_a_trailing_macro`]).
    damaged: bool,
}

impl ParameterForm<'_> {
    /// The indices of the parameters `keep` accepts.
    fn indices_where(&self, source: &str, keep: impl Fn(&Node, &str) -> bool) -> Vec<usize> {
        self.params
            .iter()
            .enumerate()
            .filter(|(_, p)| keep(p, source))
            .map(|(i, _)| i)
            .collect()
    }
}

/// Every function (or function pointer) this file defines or declares, in
/// file order, with its parameter list.
fn parameter_forms<'a>(root: &Node<'a>, source: &str) -> Vec<ParameterForm<'a>> {
    fn walk<'a>(node: &Node<'a>, source: &str, out: &mut Vec<ParameterForm<'a>>) {
        if node.kind() == "ERROR" {
            for (declarator, internal) in prototypes_damaged_by_a_trailing_macro(node, source) {
                record(&declarator, source, internal, true, out);
            }
        }
        for child in node.child_nodes() {
            match child.kind() {
                "function_definition" | "declaration" => {
                    // A function's own list; failing that, a function
                    // pointer's (`void (*fp)(int *restrict, int *restrict)`),
                    // since a call through it reads the same list.
                    let declarator = own_function_declarator(&child)
                        .or_else(|| first_function_declarator(&child));
                    if let Some(declarator) = declarator {
                        let internal = child.child_nodes().any(|c| {
                            c.kind() == "storage_class_specifier"
                                && get_node_text(&c, source) == "static"
                        });
                        record(&declarator, source, internal, false, out);
                    }
                }
                kind if kind.starts_with("preproc_")
                    || kind == "linkage_specification"
                    || kind == "declaration_list"
                    || kind == "ERROR" =>
                {
                    walk(&child, source, out);
                }
                _ => {}
            }
        }
    }
    fn record<'a>(
        declarator: &Node<'a>,
        source: &str,
        internal: bool,
        damaged: bool,
        out: &mut Vec<ParameterForm<'a>>,
    ) {
        let Some(name_node) = declarator.child_by_field_name("declarator") else {
            return;
        };
        let name = match name_node.kind() {
            "identifier" => get_node_text(&name_node, source).to_string(),
            "parenthesized_declarator" => get_identifier_from_declarator(&name_node, source),
            _ => return,
        };
        if name.is_empty() {
            return;
        }
        let Some(params) = declarator.child_by_field_name("parameters") else {
            return;
        };
        out.push(ParameterForm {
            name,
            params: params
                .named_child_nodes()
                .filter(|p| p.kind() == "parameter_declaration")
                .collect(),
            internal,
            damaged,
        });
    }
    let mut out = Vec::new();
    walk(root, source, &mut out);
    out
}

/// The prototypes in a parser `ERROR` that a macro after the parameter list
/// broke: glibc's `extern long strtol (const char *, char **, int) __THROW
/// __nonnull ((1));` parses as an `ERROR` holding the specifiers and a
/// `function_declarator` with the macro inside it, not as a `declaration`.
/// A `function_declarator` (or a pointer to one) counts when its nearest
/// preceding sibling is a type, so a call or an expression that happens to
/// sit in the same damaged region is not taken for a prototype. Each comes
/// with whether `static` stands among the specifiers before it.
fn prototypes_damaged_by_a_trailing_macro<'a>(
    error: &Node<'a>,
    source: &str,
) -> Vec<(Node<'a>, bool)> {
    const TYPES: &[&str] = &[
        "primitive_type",
        "sized_type_specifier",
        "type_identifier",
        "struct_specifier",
        "union_specifier",
        "enum_specifier",
        "macro_type_specifier",
    ];
    let children: Vec<Node<'a>> = error.named_child_nodes().collect();
    let mut out = Vec::new();
    for (at, child) in children.iter().enumerate() {
        let declarator = match child.kind() {
            "function_declarator" => Some(*child),
            "pointer_declarator" => first_function_declarator(child),
            _ => None,
        };
        let Some(declarator) = declarator else {
            continue;
        };
        if at == 0 || !TYPES.contains(&children[at - 1].kind()) {
            continue;
        }
        let internal = children[..at]
            .iter()
            .rev()
            .take_while(|c| {
                TYPES.contains(&c.kind())
                    || matches!(c.kind(), "type_qualifier" | "storage_class_specifier")
            })
            .any(|c| c.kind() == "storage_class_specifier" && get_node_text(c, source) == "static");
        out.push((declarator, internal));
    }
    out
}

/// The `function_declarator` that holds `function_node`'s own parameters:
/// the one its declarator chain applies to the declared name
/// ([`name_function_declarator`](crate::utility::cert_c::declarator_utils::name_function_declarator)),
/// so a return type's derivations are seen through. `char *f(int n)` gives
/// `(int n)`, and `int (*f(int n))(double)`, a function returning a function
/// pointer, gives `(int n)` and not the returned pointer's `(double)`. `None`
/// when the node's declarator does not declare a function.
pub fn own_function_declarator<'a>(function_node: &Node<'a>) -> Option<Node<'a>> {
    function_node
        .child_by_field_name("declarator")
        .and_then(|d| crate::utility::cert_c::declarator_utils::name_function_declarator(&d))
}

/// The first `function_declarator` among `node`'s children, looking inside
/// `pointer_declarator`s: for a declaration of a function pointer, the
/// pointed-to function's list. A function's own list is
/// [`own_function_declarator`]'s.
fn first_function_declarator<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    for child in node.child_nodes() {
        match child.kind() {
            "function_declarator" => return Some(child),
            "pointer_declarator" => {
                if let Some(found) = first_function_declarator(&child) {
                    return Some(found);
                }
            }
            _ => {}
        }
    }
    None
}

/// Extract parameters from a function declarator node
fn extract_parameters(declarator_node: &Node, source: &str) -> Option<Vec<(String, String)>> {
    let mut parameters = Vec::new();

    // Find parameter_list node
    for child in declarator_node.child_nodes() {
        if child.kind() == "parameter_list" {
            // Extract each parameter
            for param in child.child_nodes() {
                if param.kind() == "parameter_declaration" {
                    if let Some((name, param_type)) = extract_parameter_info(&param, source) {
                        parameters.push((name, param_type));
                    }
                }
            }
        }
    }

    if parameters.is_empty() {
        None
    } else {
        Some(parameters)
    }
}

/// Extract parameter information (name and type) from a parameter declaration
fn extract_parameter_info(param_node: &Node, source: &str) -> Option<(String, String)> {
    let param_text = get_node_text(param_node, source);

    // Look for declarator pattern
    for child in param_node.child_nodes() {
        if matches!(
            child.kind(),
            "array_declarator" | "pointer_declarator" | "function_declarator"
        ) {
            // Found array, pointer, or function pointer parameter
            if let Some(identifier) = find_identifier_in_declarator(&child, source) {
                return Some((identifier, param_text.to_string()));
            }
        } else if child.kind() == "identifier" {
            // Simple parameter
            let name = get_node_text(&child, source);
            return Some((name.to_string(), param_text.to_string()));
        }
    }

    None
}

/// Check if a variable name appears in the function's parameter list. The
/// list is the one applied to the function's own name, so a function whose
/// return type is a pointer (`char *f(int n)`) or a function pointer
/// (`int (*f(int n))(double)`) has its parameters found.
pub fn is_function_parameter(function_node: &Node, var_name: &str, source: &str) -> bool {
    let Some(declarator) = own_function_declarator(function_node) else {
        return false;
    };
    let Some(param_list) = declarator.child_by_field_name("parameters") else {
        return false;
    };
    // A parameter's own declarator names it, so a size or type in the list
    // (`char buf[PATH_MAX]`) is not a parameter. An old-style list names
    // its parameters as bare identifiers: `int f(a, b) int a, b; {...}`.
    param_list.child_nodes().any(|param| match param.kind() {
        "parameter_declaration" => {
            extract_parameter_info(&param, source).is_some_and(|(name, _)| name == var_name)
        }
        "identifier" => get_node_text(&param, source) == var_name,
        _ => false,
    })
}

// ============================================================================
// Type Checking Utilities
// ============================================================================

/// Check if a parameter type string indicates an array parameter
pub fn is_array_parameter_type(param_type: &str) -> bool {
    param_type.contains('[') || (param_type.contains('*') && !param_type.contains("const char *"))
}

/// Check if a type string represents a pointer type
pub fn is_pointer_type(type_str: &str) -> bool {
    type_str.contains('*')
}

/// Check if a type string represents a generic (non-pointer-storage) integer
/// type: `int`/`unsigned`/`long`/`short`/`char`/`size_t`/`ptrdiff_t`, but NOT
/// `uintptr_t`/`intptr_t` (those are pointer-storage-safe integer types, a
/// distinct concept from "is this an integer at all").
pub fn is_integer_type(type_str: &str) -> bool {
    const INTEGER_TYPES: &[&str] = &[
        "int",
        "unsigned",
        "long",
        "short",
        "char",
        "size_t",
        "ptrdiff_t",
    ];
    INTEGER_TYPES.iter().any(|&t| {
        type_str.contains(t) && !type_str.contains("uintptr_t") && !type_str.contains("intptr_t")
    })
}

/// Check if a type string represents a signed integer type
#[allow(dead_code)]
pub fn is_signed_type(type_str: &str) -> bool {
    matches!(
        type_str.trim(),
        "int"
            | "short"
            | "long"
            | "char"
            | "signed"
            | "signed int"
            | "signed short"
            | "signed long"
            | "long long"
            | "signed long long"
            | "signed char"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "ptrdiff_t"
            | "ssize_t"
    )
}

/// What `model` knows about the width of a known integer type name, or `None`
/// when the spelling is not one it recognizes (a typedef out of a header, a
/// struct, a pointer). See [`IntFacts::spelled_width`] for the spellings.
///
/// The width is not a single number unless a data model is declared: under
/// ISO C's widths an `int` is at least 16 bits and possibly more. A caller
/// proving something safe from a width (a shift count below it, a value
/// inside the type's range) uses `min`; one asking whether one type can be
/// narrower than another uses [`IntWidth::may_be_narrower_than`].
pub fn integer_type_width(type_str: &str, model: IntFacts) -> Option<IntWidth> {
    model.spelled_width(type_str).map(|(_, width)| width)
}

/// Check if a type string represents an unsigned integer type.
///
/// Besides the C spellings, the Win32 SDK's fixed unsigned typedef names
/// (`DWORD`, `UINT32`, `ULONG_PTR`, ...) are recognised by name: they are
/// defined in headers the scan never reads, so no typedef chain can reach
/// them, and without this a `(UINT32)strlen(s) + 1` allocation size was
/// signed to one rule and untyped to the other, so neither reported it
/// (ventoy).
#[allow(dead_code)]
pub fn is_unsigned_type(type_str: &str) -> bool {
    type_str.contains("unsigned")
        || matches!(
            type_str.trim(),
            "size_t" | "uint8_t" | "uint16_t" | "uint32_t" | "uint64_t" | "uintptr_t" | "uintmax_t"
        )
        || is_win32_unsigned_typedef(type_str.trim())
}

/// The Win32 SDK's unsigned integer typedef names, as spelled in
/// `<windows.h>` / `<basetsd.h>`. A fixed vocabulary, not a shape.
pub fn is_win32_unsigned_typedef(type_str: &str) -> bool {
    matches!(
        type_str,
        "BYTE"
            | "UCHAR"
            | "WORD"
            | "USHORT"
            | "DWORD"
            | "DWORD32"
            | "DWORD64"
            | "DWORDLONG"
            | "UINT"
            | "UINT8"
            | "UINT16"
            | "UINT32"
            | "UINT64"
            | "ULONG"
            | "ULONG32"
            | "ULONG64"
            | "ULONGLONG"
            | "QWORD"
            | "SIZE_T"
            | "ULONG_PTR"
            | "DWORD_PTR"
            | "UINT_PTR"
            | "UINT_FAST8_T"
            | "UINT_FAST16_T"
            | "UINT_FAST32_T"
            | "UINT_FAST64_T"
    )
}

// ============================================================================
// Operator Extraction
// ============================================================================

/// Extract the operator from a binary expression node
pub fn get_binary_operator<'a>(node: &Node, source: &'a str) -> Option<&'a str> {
    // The operator is usually a child of the binary expression
    for child in node.child_nodes() {
        let kind = child.kind();
        // Check if this is an operator token
        if matches!(
            kind,
            "+" | "-"
                | "*"
                | "/"
                | "%"
                | "=="
                | "!="
                | "<"
                | ">"
                | "<="
                | ">="
                | "&&"
                | "||"
                | "&"
                | "|"
                | "^"
                | "<<"
                | ">>"
                | "="
                | "+="
                | "-="
                | "*="
                | "/="
                | "%="
                | "&="
                | "|="
                | "^="
                | "<<="
                | ">>="
        ) {
            return Some(get_node_text(&child, source));
        }
    }
    None
}

// ============================================================================
// Array Size Extraction
// ============================================================================

/// Find array size from declaration in preceding text
/// Looks for patterns like: type array_name\[size\]
/// Returns the size if found and it's a constant
#[allow(dead_code)]
pub fn find_array_size(array_name: &str, preceding_text: &str) -> Option<usize> {
    // Look for array declaration pattern: array_name[number]
    let pattern = format!("{}[", array_name);

    if let Some(pos) = preceding_text.rfind(&pattern) {
        // Extract the size between [ and ]
        let after_bracket = &preceding_text[pos + pattern.len()..];
        if let Some(close_bracket) = after_bracket.find(']') {
            let size_str = after_bracket[..close_bracket].trim();

            // Try to parse as a number
            if let Ok(size) = size_str.parse::<usize>() {
                return Some(size);
            }

            // Try to handle simple arithmetic expressions like 2*3 or 10+5
            if size_str.contains('*') {
                let parts: Vec<&str> = size_str.split('*').collect();
                if parts.len() == 2 {
                    if let (Ok(a), Ok(b)) = (
                        parts[0].trim().parse::<usize>(),
                        parts[1].trim().parse::<usize>(),
                    ) {
                        return Some(a * b);
                    }
                }
            }
        }
    }

    None
}

/// Get the size of a C type in bytes
/// This is a best-effort approximation for common types
#[allow(dead_code)]
pub fn get_type_size(type_name: &str) -> usize {
    match type_name.trim() {
        "char" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" => 1,
        "short" | "signed short" | "unsigned short" | "int16_t" | "uint16_t" => 2,
        "int" | "signed int" | "unsigned int" | "int32_t" | "uint32_t" | "float" => 4,
        "long" | "signed long" | "unsigned long" | "long long" | "signed long long"
        | "unsigned long long" | "int64_t" | "uint64_t" | "double" | "size_t" | "ptrdiff_t" => 8,
        "long double" => 16,
        t if t.ends_with('*') => 8, // Pointer size on 64-bit
        _ => 4,                     // Default to int size
    }
}

// ============================================================================
// Context Analysis
// ============================================================================

/// Check if a subscript expression is on the left side of an assignment (write context)
/// Handles nested subscripts like matrix\[i\]\[j\] = value
pub fn is_write_context(node: &Node) -> bool {
    let mut current = *node;

    // Walk up the tree while we're in subscript expressions
    loop {
        if let Some(parent) = current.parent() {
            if parent.kind() == "assignment_expression" {
                // Check if current node (or its ancestor subscript) is the left side
                if let Some(left) = parent.child_by_field_name("left") {
                    return left.id() == current.id();
                }
                return false;
            } else if parent.kind() == "subscript_expression" {
                // Keep walking up through nested subscripts
                current = parent;
            } else {
                // Hit a different node type, not a write context
                return false;
            }
        } else {
            // No parent, not a write context
            return false;
        }
    }
}

/// The identifier sitting in the "type" position of a cast that
/// `tree-sitter-c` mis-parsed as something else, or `None` when `node` is not
/// one of those shapes.
///
/// Whether `(N)&x` is a cast or a bitwise AND depends on whether `N` names a
/// type -- the C grammar cannot decide it without a typedef table, and
/// `tree-sitter-c` does not consult one here. Measured, for
/// `typedef word_t seL4_Word;` declared in the same file:
///
/// ```text
///   (seL4_Word)x     cast_expression                      <- the only one that works
///   (seL4_Word)&x    binary_expression   left: (T)  op &
///   (seL4_Word)*p    binary_expression   left: (T)  op *
///   (seL4_Word)-y    binary_expression   left: (T)  op -
///   (seL4_Word)+y    binary_expression   left: (T)  op +
///   (seL4_Word)(x)   call_expression     function: (T)
/// ```
///
/// The parse is IDENTICAL with the typedef absent, so this is not a matter of
/// the typedef being out of scope in a per-file parse -- there is no scanner
/// state to pre-seed, and no amount of cross-file typedef knowledge reaches
/// it. Recognising the shape after the fact is the only available fix
/// .
///
/// Deliberately PURELY STRUCTURAL: it returns the name whatever it is, and the
/// caller must confirm the name is a typedef before treating the node as a
/// cast. `(mask) & flags` has exactly this shape and is a real bitwise AND
/// when `mask` is a variable, so the type knowledge -- which is per-rule and
/// sometimes cross-file -- has to stay with the caller.
pub fn misparsed_cast_type_name<'a>(node: &Node, source: &'a str) -> Option<&'a str> {
    let candidate = match node.kind() {
        // `(T)&x` and friends: the "type" lands in the left operand.
        "binary_expression" => {
            let op = node.child_by_field_name("operator")?;
            if !matches!(get_node_text(&op, source), "&" | "*" | "-" | "+") {
                return None;
            }
            node.child_by_field_name("left")?
        }
        // `(T)(x)`: the "type" lands in the callee position.
        "call_expression" => node.child_by_field_name("function")?,
        _ => return None,
    };

    if candidate.kind() != "parenthesized_expression" {
        return None;
    }
    // Exactly one named child, and it is a bare identifier -- `(a + b) & c`
    // and `(s->mask) & c` are ordinary expressions, not mis-parsed casts.
    if candidate.named_child_count() != 1 {
        return None;
    }
    let inner = candidate.named_child(0)?;
    if inner.kind() != "identifier" {
        return None;
    }
    Some(get_node_text(&inner, source))
}

/// Check if a node is part of a sizeof expression
pub fn is_in_sizeof(node: &Node) -> bool {
    query::nearest_ancestor_of_kind(*node, "sizeof_expression").is_some()
}

/// True when `node` sits in an operand C never evaluates: `sizeof`,
/// `_Alignof` / `__alignof__`, `offsetof`, or GNU `typeof` / `__typeof__`
/// (which the grammar has no node for, so it arrives as a macro type
/// specifier or a call of that name). Stops at the enclosing function.
///
/// An `assert(...)` argument is deliberately not one of them. In the debug
/// configuration it is compiled and evaluated, so whatever a rule would say
/// about the expression elsewhere it says there too (ADR-0010 D5).
///
/// The size of an array in a `sizeof` type name is evaluated when it makes a
/// variable length array type (C11 6.5.3.4p2): `n` in `sizeof(char[n])` is
/// read. A constant size reads no object either way, so any size expression
/// of an array declarator inside a `sizeof` type name counts as evaluated.
/// The `sizeof` of an expression (`sizeof *p`, `sizeof x`) stays unevaluated:
/// only a VLA-typed operand is evaluated, and what that evaluates is the
/// size, not the operand's name.
pub fn is_in_unevaluated_operand(node: &Node, source: &str) -> bool {
    const TYPEOF: &[&str] = &["typeof", "__typeof__", "__typeof"];
    // Whether the path so far runs through the size of an array declarator
    let mut in_array_size = false;
    let mut child = *node;
    for parent in ancestors(node) {
        if matches!(
            parent.kind(),
            "array_declarator" | "abstract_array_declarator"
        ) && parent.child_by_field_name("size") == Some(child)
        {
            in_array_size = true;
        }
        let from = child;
        child = parent;
        match parent.kind() {
            "sizeof_expression"
                if in_array_size
                    && from.kind() == "type_descriptor"
                    && parent.child_by_field_name("type") == Some(from) =>
            {
                // `sizeof(char[n])`: `n` is evaluated, though an enclosing
                // unevaluated operand may still hold the whole `sizeof`
                in_array_size = false;
            }
            "sizeof_expression" | "alignof_expression" | "offsetof_expression" => return true,
            "macro_type_specifier" | "call_expression" => {
                let field = if parent.kind() == "call_expression" {
                    "function"
                } else {
                    "name"
                };
                let callee = parent.child_by_field_name(field);
                if callee.is_some_and(|f| TYPEOF.contains(&get_node_text(&f, source))) {
                    return true;
                }
            }
            "function_definition" => break,
            _ => {}
        }
    }
    false
}

// ============================================================================
// Control Flow Navigation Utilities
// ============================================================================

/// Find the containing for loop statement for a given node
///
/// # Arguments
/// * `node` - The starting node to search from
///
/// # Returns
/// The for_statement node that contains the given node, or None if not found
///
/// # Examples
/// ```no_run
/// use aurora_lint::utility::cert_c::ast_utils::find_containing_for_loop;
/// use tree_sitter::Node;
/// // When checking a subscript inside a for loop:
/// // let subscript_node: Node = /* get from parsed AST */;
/// // if let Some(for_loop) = find_containing_for_loop(&subscript_node) {
/// //     // Analyze loop bounds
/// // }
/// ```
pub fn find_containing_for_loop<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    query::nearest_ancestor_of_kind(*node, "for_statement")
}

/// Find the containing if statement for a given node
///
/// # Arguments
/// * `node` - The starting node to search from
///
/// # Returns
/// The if_statement node that contains the given node, or None if not found
///
/// # Examples
/// ```no_run
/// use aurora_lint::utility::cert_c::ast_utils::find_containing_if_statement;
/// use tree_sitter::Node;
/// // When checking if array access is within a bounds check:
/// // let subscript_node: Node = /* get from parsed AST */;
/// // if let Some(if_stmt) = find_containing_if_statement(&subscript_node) {
/// //     // Check if condition validates bounds
/// // }
/// ```
pub fn find_containing_if_statement<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    query::nearest_ancestor_of_kind(*node, "if_statement")
}

// ============================================================================
// Struct Type Resolution
// ============================================================================

/// Extract the struct name from a C type string.
///
/// Handles patterns like:
/// - `"struct MyStruct *"` → `Some("MyStruct")`
/// - `"struct MyStruct"` → `Some("MyStruct")`
/// - `"MyStruct *"` → `Some("MyStruct")`
/// - `"MyStruct"` → `Some("MyStruct")`
/// - `"int"` → `None` (primitive type, not a struct)
///
/// For typedef'd structs (e.g., `typedef struct Foo { ... } Foo;`), the
/// type_map entry may be just `"Foo *"` without the `struct` keyword.
pub fn extract_struct_name_from_type(type_str: &str) -> Option<&str> {
    let trimmed = type_str.trim();

    // Strip pointer/const/volatile qualifiers from both ends
    let mut base = trimmed
        .trim_end_matches('*')
        .trim_end()
        .trim_end_matches("const")
        .trim_end_matches("volatile")
        .trim();
    loop {
        let next = base
            .strip_prefix("const ")
            .or_else(|| base.strip_prefix("volatile "))
            .unwrap_or(base)
            .trim();
        if next == base {
            break;
        }
        base = next;
    }

    // Skip obvious primitives
    if matches!(
        base,
        "int"
            | "unsigned int"
            | "signed int"
            | "short"
            | "unsigned short"
            | "long"
            | "unsigned long"
            | "long long"
            | "unsigned long long"
            | "char"
            | "unsigned char"
            | "signed char"
            | "float"
            | "double"
            | "void"
            | "_Bool"
    ) {
        return None;
    }
    // Skip stdint types
    if base.ends_with("_t")
        && (base.starts_with("int") || base.starts_with("uint") || base.starts_with("size"))
    {
        return None;
    }

    // "struct MyStruct" → "MyStruct"
    if let Some(name) = base.strip_prefix("struct ") {
        let name = name.trim();
        if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return Some(name);
        }
        return None;
    }

    // Bare identifier (typedef'd name) — must look like an identifier, not a primitive
    if !base.is_empty()
        && base
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
        && base.chars().all(|c| c.is_alphanumeric() || c == '_')
    {
        return Some(base);
    }

    None
}

/// Resolve the type of a `field_expression` node using the variable type map
/// and struct field type database.
///
/// Given `s->count` where `s` is declared as `struct MyStruct *s`:
/// 1. Extracts field name "count" from the field_expression
/// 2. Looks up base variable "s" → "struct MyStruct *" in type_map
/// 3. Extracts struct name "MyStruct"
/// 4. Looks up "MyStruct"."count" → "int" in struct_field_types
pub fn resolve_field_expression_type(
    node: &Node,
    source: &str,
    type_map: &std::collections::HashMap<String, String>,
    struct_field_types: &std::collections::HashMap<
        String,
        std::collections::HashMap<String, String>,
    >,
) -> Option<String> {
    let struct_name = resolve_field_container(node, source, type_map, struct_field_types)?;
    let field_name = node
        .child_by_field_name("field")?
        .utf8_text(source.as_bytes())
        .ok()?;
    struct_field_types
        .get(&struct_name)
        .and_then(|fields| fields.get(field_name))
        .cloned()
}

/// The struct whose member the `field_expression` `node` reads: the struct
/// the type of `node`'s base names (`wpa_supplicant` for
/// `wpa_s->sme`, with `wpa_s` declared `struct wpa_supplicant *`).
pub fn resolve_field_container(
    node: &Node,
    source: &str,
    type_map: &std::collections::HashMap<String, String>,
    struct_field_types: &std::collections::HashMap<
        String,
        std::collections::HashMap<String, String>,
    >,
) -> Option<String> {
    let argument = node.child_by_field_name("argument")?;

    // Resolve the struct type of the argument. Supports chained access
    // (`a.b.c`, `a->b.c`) by recursing through nested field_expressions.
    let base_type = match argument.kind() {
        "identifier" => identifier_type(&argument, source, type_map)?.into_owned(),
        "field_expression" => {
            resolve_field_expression_type(&argument, source, type_map, struct_field_types)?
        }
        "pointer_expression" => {
            // `*p.field` — dereference one pointer level from `p`'s type.
            let inner = argument.child_by_field_name("argument")?;
            if inner.kind() != "identifier" {
                return None;
            }
            let t = identifier_type(&inner, source, type_map)?;
            t.strip_suffix(" *")
                .or_else(|| t.strip_suffix('*'))
                .map(|s| s.trim().to_string())?
        }
        _ => return None,
    };

    extract_struct_name_from_type(&base_type).map(str::to_string)
}

/// Result of inspecting a `struct_specifier` for packed-ness.
pub enum PackedSignal {
    /// Not packed (or no signal found).
    No,
    /// Directly `__attribute__((packed))` on the specifier — resolved
    /// without needing any other file's context.
    Direct,
    /// A trailing bare identifier between the closing brace and the
    /// terminating `;`/field name (e.g. `struct foo { ... } STRUCT_PACKED;`)
    /// that *might* be a packed-attribute macro — its `#define` may live in
    /// a different file (a header this one doesn't textually include in
    /// aurora-lint's no-preprocessor model), so the caller must resolve the name
    /// against a project-wide macro-name set.
    MacroCandidate(String),
}

/// Inspect `struct_specifier` (a struct *definition*, with a body) for a
/// packed-attribute signal. Some C parsers have no preprocessor, so a
/// trailing macro token like hostap's `STRUCT_PACKED` gets parsed as if it
/// were a declarator/field name rather than an attribute — the caller
/// resolves that candidate name against `#define`s collected project-wide
/// (see `macro_expands_to_packed`), which keeps this codebase-independent
/// rather than a hardcoded name heuristic.
pub fn struct_specifier_packed_signal(s: &Node, source: &str) -> PackedSignal {
    for attr in query::find_descendants_of_kind(*s, "attribute_specifier") {
        if get_node_text(&attr, source).contains("packed") {
            return PackedSignal::Direct;
        }
    }
    let Some(parent) = s.parent() else {
        return PackedSignal::No;
    };
    if !matches!(
        parent.kind(),
        "declaration" | "field_declaration" | "type_definition"
    ) {
        return PackedSignal::No;
    }
    let parent_text = get_node_text(&parent, source);
    let struct_text = get_node_text(s, source);
    let Some(tail) = parent_text.strip_prefix(struct_text) else {
        return PackedSignal::No;
    };
    let Ok(ident_re) = regex::Regex::new(r"[A-Za-z_][A-Za-z0-9_]*") else {
        return PackedSignal::No;
    };
    match ident_re.find(tail) {
        Some(m) => PackedSignal::MacroCandidate(m.as_str().to_string()),
        None => PackedSignal::No,
    }
}

/// True if `struct_specifier` is packed, resolving any trailing-macro
/// candidate against `#define`s in this SAME `source` text only. Used by
/// the single-file/intra-file prescan path (test fixtures); the cross-file
/// prescan path resolves `MacroCandidate`s against a project-wide macro-name
/// set instead (see `analyze::prescan::collect_packed_structs`).
pub fn struct_specifier_is_packed(s: &Node, source: &str) -> bool {
    match struct_specifier_packed_signal(s, source) {
        PackedSignal::Direct => true,
        PackedSignal::MacroCandidate(name) => macro_expands_to_packed(&name, source),
        PackedSignal::No => false,
    }
}

/// True if `#define name ...` appears in `source` and its replacement text
/// contains "packed" (e.g. `#define STRUCT_PACKED __attribute__
/// ((packed))`).
pub fn macro_expands_to_packed(name: &str, source: &str) -> bool {
    let Ok(re) = regex::Regex::new(&format!(
        r"(?m)^\s*#\s*define\s+{}\b.*$",
        regex::escape(name)
    )) else {
        return false;
    };
    re.find(source)
        .map(|m| m.as_str().contains("packed"))
        .unwrap_or(false)
}

/// `#define NAME <body>` lines, compiled once. Group 1 is the macro name,
/// group 2 the rest of the line. The three per-file `#define` sweeps below
/// each ran on every prescanned file, and compiling a fresh `Regex` per call
/// cost more than the matching itself.
pub(crate) fn define_line_re() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?m)^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\b([^\n]*)$").unwrap()
    })
}

/// Collect every `#define NAME ...` object-macro name in `source` whose
/// replacement text contains "packed" (e.g. hostap's `#define STRUCT_PACKED
/// __attribute__ ((packed))`). Plain regex over raw text, not AST-based —
/// deliberately independent of any single file's struct definitions so it
/// can be merged project-wide and used to resolve `PackedSignal::MacroCandidate`s
/// found in *other* files.
pub fn collect_packed_macro_names(source: &str, out: &mut std::collections::HashSet<String>) {
    for cap in define_line_re().captures_iter(source) {
        let line = cap.get(0).map(|m| m.as_str()).unwrap_or("");
        if line.contains("packed") {
            if let Some(name) = cap.get(1) {
                out.insert(name.as_str().to_string());
            }
        }
    }
}

/// True if `#define name ...` appears anywhere in `source`, regardless of
/// what it expands to. Used to recognize a trailing bare identifier right
/// after a struct/union/enum body (e.g. `struct foo { ... } SOME_MACRO;`) as
/// an attribute-position macro invocation rather than a genuine object
/// declaration: aurora-lint has no preprocessor, so such a macro is parsed as if it
/// were the declared object's name, but a real C identifier can never
/// collide with an in-scope `#define` name (the preprocessor would have
/// substituted it first) — so if the name is a known macro, this can't be a
/// real declaration (DCL40-C an earlier fix).
pub fn is_defined_macro_name(name: &str, source: &str) -> bool {
    let Ok(re) = regex::Regex::new(&format!(r"(?m)^\s*#\s*define\s+{}\b", regex::escape(name)))
    else {
        return false;
    };
    re.is_match(source)
}

/// Each object-like macro `source` defines, with the byte offset of every
/// `#define` of it. A function-like `#define NAME(x)` is left out: it
/// replaces `NAME` only where a `(` follows, so a plain occurrence of the
/// name is not an invocation of it. So is a rename, `#define NAME other` or
/// `#define NAME (other)`, whose replacement is one identifier: `NAME`
/// then names whatever `other` names, declared object or not.
pub fn object_like_macro_definitions(source: &str) -> HashMap<String, Vec<usize>> {
    static DEFINE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?m)^[ \t]*#[ \t]*define[ \t]+(\w+)(\()?").expect("valid regex")
    });
    let mut out: HashMap<String, Vec<usize>> = HashMap::new();
    for c in DEFINE.captures_iter(source) {
        if c.get(2).is_some() {
            continue;
        }
        if let (Some(all), Some(name)) = (c.get(0), c.get(1)) {
            if replacement_is_one_identifier(&source[all.end()..]) {
                continue;
            }
            out.entry(name.as_str().to_string())
                .or_default()
                .push(all.start());
        }
    }
    out
}

/// Whether the replacement list that starts `rest`, up to the end of its
/// logical line, is a single identifier, optionally parenthesized.
fn replacement_is_one_identifier(rest: &str) -> bool {
    let mut line = String::new();
    for l in rest.split('\n') {
        let l = l.strip_suffix('\r').unwrap_or(l);
        match l.strip_suffix('\\') {
            Some(cont) => line.push_str(cont),
            None => {
                line.push_str(l);
                break;
            }
        }
        line.push(' ');
    }
    let mut text = line.as_str();
    if let Some(at) = text.find("//") {
        text = &text[..at];
    }
    let mut stripped = String::new();
    while let Some(open) = text.find("/*") {
        stripped.push_str(&text[..open]);
        stripped.push(' ');
        text = text[open + 2..]
            .find("*/")
            .map_or("", |close| &text[open + 2 + close + 2..]);
    }
    stripped.push_str(text);
    let mut body = stripped.trim();
    while let Some(inner) = body.strip_prefix('(').and_then(|b| b.strip_suffix(')')) {
        body = inner.trim();
    }
    let mut chars = body.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Every name [`is_defined_macro_name`] answers true for in one `source`,
/// collected in a single pass. Asking that function about each function of a
/// file rescans the whole file per question, which is quadratic in file size;
/// build this once per file instead and ask it.
pub struct DefinedMacroNames<'s> {
    source: &'s str,
    names: std::collections::HashSet<&'s str>,
}

impl<'s> DefinedMacroNames<'s> {
    /// Index every `#define`d name in `source`.
    pub fn of(source: &'s str) -> Self {
        // The prefix of `is_defined_macro_name`'s pattern, with the name
        // captured. Matches can only start at a line start and end at the
        // name, so iterating them never steps over a `#define` the
        // single-name pattern would find, and `\w+` is maximal, so `name\b`
        // matches exactly when the captured word is `name`.
        static DEFINE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r"(?m)^\s*#\s*define\s+(\w+)").expect("valid regex")
        });
        let names = DEFINE
            .captures_iter(source)
            .filter_map(|c| c.get(1).map(|m| m.as_str()))
            .collect();
        Self { source, names }
    }

    /// Same answer as `is_defined_macro_name(name, source)`.
    pub fn contains(&self, name: &str) -> bool {
        // `\w` as the regex crate reads it, so "a word" here and in the
        // patterns agree on every character.
        static WORD: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"^\w+$").expect("valid regex"));
        if WORD.is_match(name) {
            self.names.contains(name)
        } else {
            // Not a plain word: the set's word-boundary argument does not
            // apply, so ask the single-name scan.
            is_defined_macro_name(name, self.source)
        }
    }

    /// The source this index was built from.
    pub fn source(&self) -> &'s str {
        self.source
    }
}

/// True if `name` looks like a preprocessor macro constant *by naming
/// convention alone*: ALL_CAPS letters, digits and underscores only, and not
/// starting with a digit (so a bare numeric literal is never mistaken for a
/// macro name). Empty input is never a macro name.
///
/// This never consults an actual `#define` — prefer
/// `is_defined_macro_name` (or `ProjectContext`'s project-wide macro-name
/// set) whenever the definition is reachable, and prefer
/// `analyze::macro_expand` whenever the macro's *value* matters. This is the
/// last-resort guess for "is this identifier a compile-time constant?" when
/// no definition is in scope — e.g. distinguishing `int a[SIZE]` (not a VLA)
/// from `int a[n]` (a VLA).
///
/// Single source of truth for a heuristic that was independently
/// reimplemented in five rules with slightly different edge cases:
/// MEM05-C, ARR32-C, MEM33-C, DCL03-C, EXP08-C.
///
/// # Examples
/// ```
/// use aurora_lint::utility::cert_c::ast_utils::is_likely_macro_constant;
/// assert!(is_likely_macro_constant("MAX_SIZE"));
/// assert!(is_likely_macro_constant("_BUF_LEN2"));
/// assert!(!is_likely_macro_constant("bufLen"));
/// assert!(!is_likely_macro_constant("10"));
/// assert!(!is_likely_macro_constant(""));
/// ```
pub fn is_likely_macro_constant(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
}

/// Collect every `#define NAME ...` object-macro name in `source`,
/// regardless of what it expands to. Plain regex over raw text, not
/// AST-based — deliberately independent of any single file's declarations
/// so it can be merged project-wide and used to resolve a trailing bare
/// identifier found in *other* files against the macro's actual `#define`
/// (which commonly lives in a different header, e.g. hostap's
/// `STRUCT_PACKED` in `utils/common.h` vs. structs in
/// `common/ieee802_11_defs.h`). Generalizes `collect_packed_macro_names` to
/// any macro name, not just packed-attribute ones — see `is_defined_macro_name`.
pub fn collect_defined_macro_names(source: &str, out: &mut std::collections::HashSet<String>) {
    for cap in define_line_re().captures_iter(source) {
        if let Some(name) = cap.get(1) {
            out.insert(name.as_str().to_string());
        }
    }
}

/// The identifier `callee` is when it is `(name)`, one identifier in
/// parentheses: a call `(name)(x)` reaches the function, never a
/// function-like macro of the name (C11 7.1.4p1), and a C parser reads a
/// cast of a parenthesized operand, `(u32) (a + b)`, the same way.
pub fn parenthesized_identifier<'t>(callee: &Node<'t>) -> Option<Node<'t>> {
    if callee.kind() != "parenthesized_expression" || callee.named_child_count() != 1 {
        return None;
    }
    callee.named_child(0).filter(|n| n.kind() == "identifier")
}

/// Insert the name of every `#undef NAME` in `source` into `out`: the
/// companion of [`collect_defined_macro_names`], merged project-wide into
/// `ProjectContext::undefined_macro_names`.
pub fn collect_undefined_macro_names(source: &str, out: &mut std::collections::HashSet<String>) {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r"(?m)^\s*#\s*undef\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
    });
    for cap in re.captures_iter(source) {
        if let Some(name) = cap.get(1) {
            out.insert(name.as_str().to_string());
        }
    }
}

/// True if `name` is a C keyword.
///
/// Single source of truth for the check, shared by
/// `analyze::unknown_identifier_recovery` (which must never blank a keyword
/// stranded in an `ERROR` node) and by rules that read a declared name out
/// of a recovered parse. A keyword appearing where an identifier belongs is
/// always a parse artifact, never a real name — the C grammar reserves
/// these, so no declaration can ever bind one.
pub fn is_c_keyword(name: &str) -> bool {
    matches!(
        name,
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "_Alignas"
            | "_Alignof"
            | "_Atomic"
            | "_Bool"
            | "_Complex"
            | "_Generic"
            | "_Imaginary"
            | "_Noreturn"
            | "_Static_assert"
            | "_Thread_local"
    )
}

/// The exact attribute spellings that mean "this may legitimately go
/// unused" — GCC/clang's `unused` attribute in each of its accepted forms,
/// and C23/C++'s `maybe_unused`. Matched as whole tokens, which is what
/// keeps `warn_unused_result` (one token, not `unused`) out.
const UNUSED_ATTRIBUTE_TOKENS: &[&str] = &[
    "unused",
    "__unused",
    "__unused__",
    "maybe_unused",
    "__maybe_unused",
    "__maybe_unused__",
];

/// True if `text` contains an unused-attribute token as a whole token.
fn mentions_unused_attribute_token(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if is_ident_start_char(chars[i]) {
            let start = i;
            while i < chars.len() && is_ident_body_char(chars[i]) {
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            if UNUSED_ATTRIBUTE_TOKENS.contains(&tok.as_str()) {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

fn is_ident_start_char(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_body_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// True if `text` carries an unused-attribute annotation *written out* —
/// `__attribute__((unused))`, `__attribute__((__unused__))`,
/// `[[maybe_unused]]`, or the bare `__unused`/`__maybe_unused` spellings.
///
/// The attribute-syntax requirement is what makes this safe to run over a
/// whole declaration: `int unused;` declares a variable that happens to be
/// *named* `unused` and must still be reported, so a bare `unused` token
/// only counts inside `__attribute__(...)` or `[[...]]`.
pub fn has_unused_attribute(text: &str) -> bool {
    if (text.contains("__attribute__") || text.contains("[["))
        && mentions_unused_attribute_token(text)
    {
        return true;
    }
    // Reserved-identifier spellings need no surrounding syntax: `__unused`
    // cannot be a user's own variable name.
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if is_ident_start_char(chars[i]) {
            let start = i;
            while i < chars.len() && is_ident_body_char(chars[i]) {
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            if tok.starts_with("__") && UNUSED_ATTRIBUTE_TOKENS.contains(&tok.as_str()) {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

/// Collect every `#define NAME ...` whose replacement text *is* an
/// unused-attribute annotation (e.g. seL4's `#define UNUSED
/// __attribute__((unused))`). Plain regex over raw text like
/// `collect_packed_macro_names`, and deliberately independent of any single
/// file's declarations so it can be merged project-wide: the `#define`
/// almost always lives in a header far from the annotated declaration.
///
/// Resolving the macro's *body* is what keeps this name-independent — a
/// project spelling the macro `SEL4_UNUSED`, `MAYBE`, or anything else is
/// recognized, and a macro merely *named* `UNUSED` that expands to
/// something else is not.
pub fn collect_unused_attribute_macro_names(
    source: &str,
    out: &mut std::collections::HashSet<String>,
) {
    for cap in define_line_re().captures_iter(source) {
        let body = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        // A function-like macro (`#define UNUSED_PARAM(x) ...`) is not an
        // attribute annotation, so require the body to not open with `(`
        // immediately after the name.
        if body.starts_with('(') {
            continue;
        }
        if mentions_unused_attribute_token(body) {
            if let Some(name) = cap.get(1) {
                out.insert(name.as_str().to_string());
            }
        }
    }
}

/// Add to `out` the name of every object-like `#define` in `source` whose
/// replacement list contains the token `static`, in any preprocessor branch:
/// `#define STATIC static`, `#define LOCAL_INLINE static inline`.
///
/// Tree-sitter does not expand macros, so a declaration written
/// `STATIC int f(void)` never shows a `static` storage-class specifier. What
/// makes such a prefix mean `static` is its definition, not its spelling: an
/// undefined `PRIVATE` is not static, and a project's `#define LOCAL static`
/// is. A name defined as `static` in one branch and as nothing in another
/// (production vs unit-test builds) is `static` in the configuration that
/// matters for linkage. A chain through a second macro
/// (`#define MY_LOCAL STATIC`) is not followed. Merged project-wide into
/// `ProjectContext::static_macro_names`; see [`static_macro_names_in_scope`].
pub fn collect_static_macro_names(source: &str, out: &mut std::collections::HashSet<String>) {
    for cap in define_line_re().captures_iter(source) {
        let body = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        // A function-like macro opens its parameter list right after the
        // name; its body is not a storage-class spelling.
        if body.starts_with('(') {
            continue;
        }
        let body = body.split("/*").next().unwrap_or(body);
        let body = body.split("//").next().unwrap_or(body);
        if body
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|token| token == "static")
        {
            if let Some(name) = cap.get(1) {
                out.insert(name.as_str().to_string());
            }
        }
    }
}

/// The macros that spell `static` in scope for one file: every scanned
/// file's (`ProjectContext::static_macro_names`) plus this file's own.
/// Compute once per file and pass to [`declares_static`].
pub fn static_macro_names_in_scope(
    source: &str,
    project: &std::collections::HashSet<String>,
) -> std::collections::HashSet<String> {
    let mut names = project.clone();
    collect_static_macro_names(source, &mut names);
    names
}

/// Whether the function definition or declaration `node` has internal
/// linkage as written: a `static` storage-class specifier, or a token before
/// its parameter list or initializer (on its first line) that
/// `static_macros` says expands to `static`.
pub fn declares_static(
    node: &Node,
    source: &str,
    static_macros: &std::collections::HashSet<String>,
) -> bool {
    let mut cursor = node.walk();
    if node.children(&mut cursor).any(|child| {
        child.kind() == "storage_class_specifier" && get_node_text(&child, source) == "static"
    }) {
        return true;
    }
    let text = get_node_text(node, source);
    let first_line = text.lines().next().unwrap_or("");
    let prefix = first_line.split(['(', '=']).next().unwrap_or(first_line);
    prefix
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|token| !token.is_empty() && static_macros.contains(token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tree_sitter::Parser;

    fn parse_c_code(code: &str) -> (tree_sitter::Tree, String) {
        let mut parser = Parser::new();
        let language = crate::parser::c_language();
        parser.set_language(&language).unwrap();
        let tree = parser.parse(code, None).unwrap();
        (tree, code.to_string())
    }

    /// What the three resolvers of `declarations` say of `ident`, by node id.
    fn resolutions<'a>(
        declarations: &ScopeDeclarations<'a>,
        root: &Node<'a>,
        ident: &Node<'a>,
        name: &str,
        source: &str,
    ) -> (Option<usize>, Option<String>, Option<(usize, usize)>) {
        let enclosing = declarations
            .find_enclosing_declaration_for_identifier_in(root, ident, name, source)
            .map(|n| n.id());
        let binding = declarations
            .resolve_identifier_binding_in(root, ident, name, source)
            .map(|b| match b {
                IdentifierBinding::Local(n) => format!("local {}", n.id()),
                IdentifierBinding::Global(n) => format!("global {}", n.id()),
                IdentifierBinding::Parameter(t) => format!("parameter {t}"),
            });
        let declarator = declarations
            .resolve_identifier_declarator_in(root, ident, name, source)
            .map(|(decl, declarator)| (decl.id(), declarator.id()));
        (enclosing, binding, declarator)
    }

    /// Every identifier of `code` resolves through an indexed
    /// [`ScopeDeclarations`] exactly as through a plain one, by all three
    /// resolvers, and so it does through one indexing only a function's
    /// body ([`ScopeDeclarations::within`]), for each function: the names
    /// under that body and, by a descent, every other.
    fn assert_indexed_resolution_agrees(code: &str) {
        let (tree, source) = parse_c_code(code);
        let root = tree.root_node();
        let plain = ScopeDeclarations::default();
        let indexed = ScopeDeclarations::indexed(root);
        let idents = query::find_descendants(root, |n| n.kind() == "identifier");
        for ident in &idents {
            let name = get_node_text(ident, &source);
            assert_eq!(
                resolutions(&plain, &root, ident, name, &source),
                resolutions(&indexed, &root, ident, name, &source),
                "`{name}` at {}",
                ident.start_byte()
            );
        }
        let bodies = query::find_descendants(root, |n| n.kind() == "function_definition")
            .into_iter()
            .filter_map(|f| f.child_by_field_name("body"));
        for body in bodies {
            let within = ScopeDeclarations::within(root, body);
            for ident in &idents {
                let name = get_node_text(ident, &source);
                assert_eq!(
                    resolutions(&indexed, &root, ident, name, &source),
                    resolutions(&within, &root, ident, name, &source),
                    "`{name}` at {}, within the body at {}",
                    ident.start_byte(),
                    body.start_byte()
                );
            }
        }
    }

    /// Shadowing in blocks and for-init, parameters, globals inside and
    /// outside `#if`, statement expressions, a GNU nested function, a
    /// `case` without braces, K&R parameters, a misparsed function-pointer
    /// declaration and a parse error: an indexed resolution steps only
    /// through the scopes and functions around each identifier, and reads
    /// the same declarations.
    #[test]
    fn an_indexed_resolution_answers_as_a_descent_does() {
        assert_indexed_resolution_agrees(
            "int g; static unsigned long w;\n\
             #if A\nint cond;\n#else\nlong cond;\n#endif\n\
             typedef int T; typedef int (*fp)(int);\n\
             int f(int a, char *b, int c[3]) {\n\
             \x20 int x = a + g; { unsigned x = 2u; x += a * (x - w); }\n\
             \x20 for (int i = 0; i < x; i++) { int a = i; g += a + i + cond; }\n\
             \x20 int y = ({ int x = 3; x + a; }) + x;\n\
             \x20 switch (a) { case 1: int z = a; g = z; break; case 2: { int z = 2; g = z; } }\n\
             \x20 int inner(int q) { return q + x + g; }\n\
             \x20 T T2 = (T)a; fp(cb)(int); \n\
             \x20 return inner(y) + b[0] + c[1] + T2 + sizeof x;\n\
             }\n\
             int kr(p, q) int p; char *q; { return p + *q + g; }\n\
             void broken(void) { g = ; ) w = g; }\n",
        );
    }

    /// The same, at a depth where a descent per identifier costs the
    /// square of the depth: nested blocks each declaring and using names,
    /// and a sum hundreds of terms deep.
    #[test]
    fn an_indexed_resolution_answers_as_a_descent_does_deep_in_blocks_and_sums() {
        let mut code = String::from("int g;\nint f(int x) {\n");
        for d in 0..60 {
            code.push_str(&format!("if (x) {{ int v{d} = x + g; x += v{d};\n"));
        }
        code.push_str(&"}\n".repeat(60));
        code.push_str(&format!("return {}x;\n}}\n", "x + g + ".repeat(300)));
        assert_indexed_resolution_agrees(&code);
    }

    /// Every rule fixture, through [`assert_indexed_resolution_agrees`].
    /// Slow in a debug build; run with `--ignored` after changing either
    /// resolution path.
    #[test]
    #[ignore]
    fn an_indexed_resolution_answers_as_a_descent_does_on_every_fixture() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/rules");
        let mut pending = vec![root];
        let mut files = 0;
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                } else if crate::files::is_c_file(&path) {
                    let Ok(code) = std::fs::read_to_string(&path) else {
                        continue;
                    };
                    assert_indexed_resolution_agrees(&code);
                    files += 1;
                }
            }
        }
        assert!(files > 1000, "only {files} fixtures found");
    }

    /// [`ancestors`] is the chain a `Node::parent` climb visits, innermost
    /// first and ending at the root, for every node of a file mixing
    /// blocks, loops, `#ifdef`s, a nested function and a parse error, and
    /// the root has none.
    #[test]
    fn ancestors_are_the_parent_chain() {
        let code = "int g;\n\
            void f(int c) {\n\
            #ifdef X\n  int t = c;\n#endif\n\
            \x20 for (int i = 0; i < c; i++) { if (i) g += i; else { g -= (c + i) * 2; } }\n\
            \x20 void inner(void) { g = sizeof(c); }\n\
            }\n\
            void h(void) { g = ; ) }\n";
        let (tree, _) = parse_c_code(code);
        let root = tree.root_node();
        let nodes = query::find_descendants(root, |_| true);
        assert!(nodes.len() > 100);
        for node in &nodes {
            let climbed: Vec<usize> = std::iter::successors(node.parent(), |n| n.parent())
                .map(|n| n.id())
                .collect();
            let descended: Vec<usize> = ancestors(node).map(|n| n.id()).collect();
            assert_eq!(
                descended,
                climbed,
                "{} at byte {}",
                node.kind(),
                node.start_byte()
            );
        }
    }

    /// The tree's root comes from the tree, not a climb, and through it the
    /// free resolvers answer every identifier exactly as climbing with
    /// `Node::parent` does, over shadowing blocks, `for` declarations,
    /// declarations under `#ifdef`, parameters, globals, a K&R definition,
    /// a nested function and a framing parse error. On a sum thousands of
    /// terms deep they never climb: a climb from there costs O(depth²), and
    /// one per identifier was cubic in the sum's length.
    #[test]
    fn free_resolvers_descend_from_the_tree_root_and_answer_as_the_climb() {
        let code = "int glob;\n\
            int kr(a, b) int a; char *b; { return a + *b; }\n\
            void f(int c, int *q) {\n\
            \x20   int *s = 0;\n\
            #ifdef CHECK\n    int t = c;\n#else\n    long t = 0;\n#endif\n\
            \x20   for (int i = 0; i < c; i++) { int s = i + t; glob += s; }\n\
            \x20   { int *s = q; *s = glob; }\n\
            \x20   void inner(void) { int y = c; glob = y + t; }\n\
            \x20   s = q + c;\n\
            }\n\
            void g(void) { undeclared = glob; ) }\n";
        let deep = format!(
            "unsigned f(unsigned x) {{ return ({}x) << 4; }}\n",
            "x + ".repeat(3_000)
        );
        for code in [code.to_string(), deep] {
            let (tree, src) = parse_c_code(&code);
            let root = tree.root_node();
            let idents = query::find_descendants_of_kind(root, "identifier");
            let shape = |b: Option<IdentifierBinding>| match b {
                Some(IdentifierBinding::Local(d)) => Some((0, d.id(), String::new())),
                Some(IdentifierBinding::Parameter(t)) => Some((1, 0, t)),
                Some(IdentifierBinding::Global(d)) => Some((2, d.id(), String::new())),
                None => None,
            };
            let ids = |d: Option<Node>| d.map(|d| d.id());
            CLIMBS.with(|n| n.set(0));
            let free: Vec<_> = idents
                .iter()
                .map(|id| {
                    let name = get_node_text(id, &src);
                    assert_eq!(tree_root(id).id(), root.id());
                    (
                        shape(resolve_identifier_binding(id, name, &src)),
                        resolve_identifier_declarator(id, name, &src)
                            .map(|(d, r)| (d.id(), r.id())),
                        ids(find_enclosing_declaration_for_identifier(id, name, &src)),
                    )
                })
                .collect();
            assert_eq!(CLIMBS.with(|n| n.get()), 0);
            // The climb itself is the cubic cost on the deep sum, so compare
            // a sample there.
            let step = if idents.len() > 1_000 { 500 } else { 1 };
            for (id, free) in idents.iter().zip(&free).step_by(step) {
                let name = get_node_text(id, &src);
                let climbed = (
                    shape(resolve_identifier_binding_climbing(id, name, &src)),
                    resolve_identifier_declarator_climbing(id, name, &src)
                        .map(|(d, r)| (d.id(), r.id())),
                    ids(find_enclosing_declaration_for_identifier_climbing(
                        id, name, &src,
                    )),
                );
                assert_eq!(free, &climbed, "{name} at byte {}", id.start_byte());
            }
        }
    }

    /// An old-style definition's declaration list binds the parameters its
    /// identifier list names (C11 6.9.1p6), so a same-named global never
    /// answers for one: `p` in the body is the `struct wide *p` of the list,
    /// not the file's `struct decoy *p`, and `n`, listed but never declared,
    /// is an `int` parameter with no declaration (C90 6.7.1), not the global
    /// `n`. A declaration of a name the list does not give (`q`) binds
    /// nothing, and a prototype-style definition is unchanged. Indexed and
    /// climbing resolutions agree.
    #[test]
    fn an_old_style_declaration_list_binds_its_parameters_over_globals() {
        let code = "struct decoy { signed char len; };\n\
            struct wide { int len; };\n\
            struct decoy *p; long n; int q;\n\
            int kr(p, n, x) struct wide *p; int x, q; { return p->len + n + x + q; }\n\
            int proto(int x) { return p->len + x; }\n";
        let (tree, src) = parse_c_code(code);
        let root = tree.root_node();
        let uses: Vec<Node> = query::find_descendants_of_kind(root, "identifier")
            .into_iter()
            .filter(|id| query::find_ancestor(*id, |n| n.kind() == "return_statement").is_some())
            .collect();
        let at = |name: &str, nth: usize| {
            *uses
                .iter()
                .filter(|id| get_node_text(id, &src) == name)
                .nth(nth)
                .unwrap()
        };
        let indexed = ScopeDeclarations::indexed(root);
        let declared = |id: Node| {
            let name = get_node_text(&id, &src);
            let free = resolve_identifier_declarator(&id, name, &src)
                .map(|(d, r)| (get_node_text(&d, &src).to_string(), r.id()));
            let climbed = resolve_identifier_declarator_climbing(&id, name, &src)
                .map(|(d, r)| (get_node_text(&d, &src).to_string(), r.id()));
            let through = indexed
                .resolve_identifier_declarator_indexed(&id, name, &src)
                .flatten()
                .map(|(d, r)| (get_node_text(&d, &src).to_string(), r.id()));
            assert_eq!(free, climbed, "`{name}` at {}", id.start_byte());
            assert_eq!(free, through, "`{name}` at {}", id.start_byte());
            free.map(|(d, _)| d)
        };
        assert_eq!(declared(at("p", 0)).as_deref(), Some("struct wide *p;"));
        assert_eq!(declared(at("x", 0)).as_deref(), Some("int x, q;"));
        assert_eq!(declared(at("n", 0)), None);
        assert!(matches!(
            resolve_identifier_binding(&at("n", 0), "n", &src),
            Some(IdentifierBinding::Parameter(t)) if t == "int"
        ));
        assert!(matches!(
            resolve_identifier_binding(&at("p", 0), "p", &src),
            Some(IdentifierBinding::Parameter(t)) if t == "struct wide *p"
        ));
        assert_eq!(
            resolve_identifier_declared_type(&at("p", 0), "p", &src).as_deref(),
            Some("struct wide *")
        );
        assert_eq!(declared(at("q", 0)).as_deref(), Some("int q;"));
        assert_eq!(declared(at("p", 1)).as_deref(), Some("struct decoy *p;"));
    }

    /// Every identifier of a function of 300 guarded blocks, with shadowing
    /// locals, resolves through one [`ScopeDeclarations`] exactly as through
    /// the free `_in` resolvers, and each block's declarations are read once
    /// for all of them: per identifier, the function's own block of 300
    /// statements was read again each time. Counted rather than timed.
    #[test]
    fn scope_declarations_read_each_block_once_and_answer_as_the_free_resolvers() {
        let mut code =
            String::from("int g(int *);\nint glob;\nvoid f(int c, int *q) {\n    int *s = 0;\n");
        for i in 0..300 {
            code.push_str(&format!(
                "    if (c == {i}) {{ s = q; g(s); glob = c; }}\n    {{ int *s = q; g(s); }}\n"
            ));
        }
        code.push_str("    g(s);\n}\n");
        let (tree, src) = parse_c_code(&code);
        let root = tree.root_node();
        let idents = descendants_of_kinds_with(root, &["identifier"], (), |_, _| ());
        let blocks = descendants_of_kinds_with(root, &["compound_statement"], (), |_, _| ()).len();
        assert!(idents.len() > 3_000);

        let shape = |b: Option<IdentifierBinding>| match b {
            Some(IdentifierBinding::Local(d)) => Some((0, d.id(), String::new())),
            Some(IdentifierBinding::Parameter(t)) => Some((1, 0, t)),
            Some(IdentifierBinding::Global(d)) => Some((2, d.id(), String::new())),
            None => None,
        };
        let declarations = ScopeDeclarations::default();
        for (id, ()) in &idents {
            let name = get_node_text(id, &src);
            assert_eq!(
                shape(declarations.resolve_identifier_binding_in(&root, id, name, &src)),
                shape(resolve_identifier_binding_in(&root, id, name, &src)),
            );
            assert_eq!(
                declarations
                    .resolve_identifier_declarator_in(&root, id, name, &src)
                    .map(|(d, x)| (d.id(), x.id())),
                resolve_identifier_declarator_in(&root, id, name, &src)
                    .map(|(d, x)| (d.id(), x.id())),
            );
            assert_eq!(
                declarations
                    .find_enclosing_declaration_for_identifier_in(&root, id, name, &src)
                    .map(|d| d.id()),
                find_enclosing_declaration_for_identifier_in(&root, id, name, &src).map(|d| d.id()),
            );
        }
        // Counted over the cached resolvers alone: each free one reads afresh.
        SCOPE_DECLARATION_READS.with(|n| n.set(0));
        let declarations = ScopeDeclarations::default();
        for (id, ()) in &idents {
            let name = get_node_text(id, &src);
            declarations.resolve_identifier_binding_in(&root, id, name, &src);
            declarations.resolve_identifier_declarator_in(&root, id, name, &src);
            declarations.find_enclosing_declaration_for_identifier_in(&root, id, name, &src);
        }
        assert!(SCOPE_DECLARATION_READS.with(|n| n.get()) <= blocks);
    }

    /// The binding of the last `name` occurrence in `code`, as
    /// `resolve_identifier_binding` reports it: `Some(true)` for an object
    /// (a local or parameter), `Some(false)` for anything else it resolves
    /// to, `None` when nothing binds it.
    fn last_occurrence_is_local(code: &str, name: &str) -> Option<bool> {
        let (tree, src) = parse_c_code(code);
        let last = query::find_descendants_of_kind(tree.root_node(), "identifier")
            .into_iter()
            .filter(|n| get_node_text(n, &src) == name)
            .max_by_key(|n| n.start_byte())?;
        resolve_identifier_binding(&last, name, &src).map(|b| {
            matches!(
                b,
                IdentifierBinding::Local(_) | IdentifierBinding::Parameter(_)
            )
        })
    }

    #[test]
    fn a_typedef_led_function_pointer_local_misread_as_a_call_binds_its_name() {
        let with = |decl: &str| {
            format!(
                "typedef long LONG;\nvoid f(void)\n{{\n    {decl}\n    RegDeleteKeyA(0, \"x\");\n}}\n"
            )
        };
        // An initializer: a call is never an lvalue, so this is a declaration
        // whatever `T` is.
        assert_eq!(
            last_occurrence_is_local(
                &with("UNKNOWN (*RegDeleteKeyA)(HKEY, LPCSTR) = 0;"),
                "RegDeleteKeyA"
            ),
            Some(true)
        );
        // A type keyword among the parameters.
        assert_eq!(
            last_occurrence_is_local(
                &with("UNKNOWN (*RegDeleteKeyA)(int, LPCSTR);"),
                "RegDeleteKeyA"
            ),
            Some(true)
        );
        // `T` is this file's typedef.
        assert_eq!(
            last_occurrence_is_local(
                &with("LONG (*RegDeleteKeyA)(HKEY, LPCSTR);"),
                "RegDeleteKeyA"
            ),
            Some(true)
        );
        // Two levels of pointer.
        assert_eq!(
            last_occurrence_is_local(&with("LONG (**RegDeleteKeyA)(HKEY) = 0;"), "RegDeleteKeyA"),
            Some(true)
        );
        // The built-in spelling was always a declaration.
        assert_eq!(
            last_occurrence_is_local(
                &with("long (*RegDeleteKeyA)(HKEY, LPCSTR) = 0;"),
                "RegDeleteKeyA"
            ),
            Some(true)
        );
    }

    #[test]
    fn a_file_scope_function_pointer_misread_as_a_call_binds_its_name() {
        // `LONG` from a header the file does not show: in a block this stays
        // the call it parsed as, but no expression statement stands at file
        // scope, so there it declares `g`.
        let code = "LONG (*g)(HKEY);\nvoid f(void)\n{\n    g(0);\n}\n";
        assert_eq!(last_occurrence_is_local(code, "g"), Some(false));
        let (tree, src) = parse_c_code(code);
        let root = tree.root_node();
        let call = query::find_descendants_of_kind(root, "identifier")
            .into_iter()
            .filter(|n| get_node_text(n, &src) == "g")
            .max_by_key(|n| n.start_byte())
            .unwrap();
        assert!(matches!(
            resolve_identifier_binding_in(&root, &call, "g", &src),
            Some(IdentifierBinding::Global(_))
        ));
        assert_eq!(
            find_global_declaration_for_identifier(&call, "g", &src).map(|d| d.kind()),
            Some("expression_statement")
        );
        // No parameters to say declaration.
        let empty = "LONG (*g)();\nvoid f(void)\n{\n    g();\n}\n";
        assert_eq!(last_occurrence_is_local(empty, "g"), Some(false));
        // Under an `#if` arm it is a declaration too, but of one build only:
        // the file-scope lookups do not choose among arms.
        let armed = "#ifdef DYN\nLONG (*g)(HKEY);\n#endif\nvoid f(void)\n{\n    g(0);\n}\n";
        let (tree, src) = parse_c_code(armed);
        let stmt = query::find_descendants_of_kind(tree.root_node(), "expression_statement")
            .into_iter()
            .next()
            .unwrap();
        assert!(misparsed_function_pointer_declaration(&stmt, &src).is_some());
        assert_eq!(last_occurrence_is_local(armed, "g"), None);
    }

    /// Whether the last `name` resolves to a local, by the climbing resolver
    /// and by the one that walks down from the root, which must agree.
    fn last_occurrence_is_local_both_ways(code: &str, name: &str) -> Option<bool> {
        let climbing = last_occurrence_is_local(code, name);
        let (tree, src) = parse_c_code(code);
        let root = tree.root_node();
        let last = query::find_descendants_of_kind(root, "identifier")
            .into_iter()
            .filter(|n| get_node_text(n, &src) == name)
            .max_by_key(|n| n.start_byte())?;
        let from_root = resolve_identifier_binding_in(&root, &last, name, &src).map(|b| {
            matches!(
                b,
                IdentifierBinding::Local(_) | IdentifierBinding::Parameter(_)
            )
        });
        assert_eq!(climbing, from_root, "{code}");
        climbing
    }

    #[test]
    fn a_function_pointer_with_a_calling_convention_misread_as_a_call_binds_its_name() {
        // `LONG(WINAPI * g)` called with `(HKEY)`: nothing multiplies a
        // calling convention, so it declares `g`, in a block or at file scope.
        let in_block = |decl: &str| format!("void f(void)\n{{\n    {decl}\n    g(0);\n}}\n");
        for decl in [
            "LONG (WINAPI *g)(HKEY);",
            "LONG (CALLBACK *g)(HKEY) = 0;",
            "LONG (__stdcall **g)(HKEY);",
            "LONG (__attribute__((stdcall)) *g)(HKEY);",
        ] {
            assert_eq!(
                last_occurrence_is_local_both_ways(&in_block(decl), "g"),
                Some(true),
                "{decl}"
            );
        }
        let at_file_scope = "LONG (APIENTRY *g)(HKEY);\nvoid f(void)\n{\n    g(0);\n}\n";
        assert_eq!(
            last_occurrence_is_local_both_ways(at_file_scope, "g"),
            Some(false)
        );
        // A macro this file defines to conventions and attributes, in every
        // arm that defines it.
        for defines in [
            "#define MYAPI __stdcall\n",
            "#define MYAPI WINAPI /* the platform's */\n",
            "#define MYAPI __attribute__((ms_abi)) EFIAPI\n",
            "#ifdef _WIN32\n#define MYAPI __stdcall\n#else\n#define MYAPI\n#endif\n",
            "#define MYAPI /* the platform's */ __stdcall\n",
            "#define MYAPI __stdcall // see /* the ABI\n",
        ] {
            let code = format!("{defines}{}", in_block("LONG (MYAPI *g)(HKEY);"));
            assert_eq!(
                last_occurrence_is_local_both_ways(&code, "g"),
                Some(true),
                "{code}"
            );
        }
        // A listed name the file gives its own conventions, one an
        // enumerator in another function declares, out of scope here, and
        // one only a pointer named for it would declare, which nothing reads
        // as a declaration.
        for (defines, decl) in [
            (
                "",
                "LONG (WINAPI *WINAPI)(HKEY);\n    LONG (WINAPI *g)(HKEY);",
            ),
            ("#define CALLBACK __stdcall\n", "LONG (CALLBACK *g)(HKEY);"),
            (
                "void h(void)\n{\n    enum { NTAPI = 3 };\n}\n",
                "LONG (NTAPI *g)(HKEY);",
            ),
        ] {
            let code = format!("{defines}{}", in_block(decl));
            assert_eq!(
                last_occurrence_is_local_both_ways(&code, "g"),
                Some(true),
                "{code}"
            );
        }
    }

    #[test]
    fn a_parenthesized_declarator_after_a_typedef_misread_as_a_call_binds_its_name() {
        // `conn_p(x)`, assigned or not: a type cannot be called, so with
        // `conn_p` a typedef in scope it declares `x`, over a file typedef of
        // that name too.
        let with = |stmt: &str| {
            format!(
                "typedef struct conn *conn_p;\ntypedef int x;\nconn_p get(void);\nvoid f(void)\n{{\n    {stmt}\n    use(x);\n}}\n"
            )
        };
        for stmt in [
            "conn_p (x) = get();",
            "conn_p (x);",
            "conn_p ((x));",
            "conn_p (*x) = 0;",
            "conn_p (a), (x) = get();",
            "conn_p (a) = 0, x, (b);",
            "conn_p (a), *(x);",
        ] {
            assert_eq!(
                last_occurrence_is_local_both_ways(&with(stmt), "x"),
                Some(true),
                "{stmt}"
            );
        }
        // At file scope too, by the same evidence.
        let at_file_scope =
            "typedef struct conn *conn_p;\nconn_p (g) = 0;\nvoid f(void)\n{\n    use(g);\n}\n";
        assert!(matches!(
            last_occurrence_is_local_both_ways(at_file_scope, "g"),
            Some(false)
        ));
        let (tree, src) = parse_c_code(at_file_scope);
        let used = query::find_descendants_of_kind(tree.root_node(), "identifier")
            .into_iter()
            .filter(|n| get_node_text(n, &src) == "g")
            .max_by_key(|n| n.start_byte())
            .unwrap();
        assert_eq!(
            find_global_declaration_for_identifier(&used, "g", &src).map(|d| d.kind()),
            Some("expression_statement")
        );
    }

    #[test]
    fn a_call_of_a_name_no_typedef_declares_stays_a_call() {
        // `reg` is no typedef here, or a nearer object hides it: `reg(x)` is
        // a call or a macro use, assigned or not, and `x` the object before.
        let with = |defines: &str, stmt: &str| {
            format!("{defines}int x;\nvoid f(int a)\n{{\n    {stmt}\n    x = 1;\n}}\n")
        };
        for (defines, stmt) in [
            ("", "reg(x) = 1;"),
            ("", "reg(x);"),
            ("#define reg(v) v\n", "reg(x) = 1;"),
            ("typedef int reg;\n", "int reg;\n    reg(x) = 1;"),
            ("typedef int reg;\n", "reg(x, a);"),
            ("typedef int reg;\n", "reg(x) = 1, a + 1;"),
            ("typedef int reg;\n", "reg(x + 1) = 1;"),
            ("void g(void) { typedef int reg; }\n", "reg(x) = 1;"),
            // A local `reg` declared through the shape hides the typedef.
            (
                "typedef struct s *T;\ntypedef int reg;\n",
                "T (reg) = 0;\n    reg(x) = 1;",
            ),
            // A function-like macro of the typedef's name is what runs.
            ("typedef int reg;\n#define reg(v) log_it(v)\n", "reg (x);"),
            (
                "typedef int reg;\n#ifdef TRACE\n#define reg(v) log_it(v)\n#endif\n",
                "reg (x) = 1;",
            ),
            // And of a function-pointer typedef's name.
            (
                "typedef int (*reg)(int);\n#define reg(v) log_it(v)\n",
                "reg (*x)(1);",
            ),
        ] {
            let code = with(defines, stmt);
            assert_eq!(
                last_occurrence_is_local_both_ways(&code, "x"),
                Some(false),
                "{code}"
            );
        }
        // A macro use at file scope declares nothing either.
        let macro_use = "int f(void)\n{\n    return 0;\n}\nEXPORT_SYMBOL(f);\nint g(void)\n{\n    return f();\n}\n";
        let (tree, src) = parse_c_code(macro_use);
        let used = query::find_descendants_of_kind(tree.root_node(), "identifier")
            .into_iter()
            .filter(|n| get_node_text(n, &src) == "f")
            .max_by_key(|n| n.start_byte())
            .unwrap();
        assert_eq!(
            find_global_declaration_for_identifier(&used, "f", &src).map(|d| d.kind()),
            None
        );
    }

    #[test]
    fn a_product_inside_a_call_of_a_call_stays_a_call() {
        // Nothing says `a` is a calling convention, so `a * g` is a product,
        // and `g` the object declared before it.
        let with = |defines: &str, stmt: &str| {
            format!("{defines}int g;\nvoid f(int a)\n{{\n    {stmt}\n    g = 1;\n}}\n")
        };
        for (defines, stmt) in [
            ("", "pick(a * g)(1);"),
            ("", "pick(a * g)(1) = 0;"),
            ("", "pick(a * g)(int);"),
            ("#define MYAPI 2\n", "pick(MYAPI * g)(1);"),
            ("#define MYAPI(x) __stdcall\n", "pick(MYAPI * g)(1);"),
            ("#define MYAPIS __stdcall\n", "pick(MYAPI * g)(1);"),
            (
                "#ifdef X\n#define MYAPI __stdcall\n#else\n#define MYAPI 2\n#endif\n",
                "pick(MYAPI * g)(1);",
            ),
            ("#define MYAPI MYAPI\n", "pick(MYAPI * g)(1);"),
            ("#define MYAPI /* ms */ 2\n", "pick(MYAPI * g)(1);"),
            // A listed name the file gives another meaning is that meaning.
            ("#define CALLBACK 2\n", "pick(CALLBACK * g)(1);"),
            (
                "#undef PASCAL\n#define PASCAL 100000\n",
                "pick(PASCAL * g)(1);",
            ),
            ("enum { NTAPI = 3 };\n", "pick(NTAPI * g)(1);"),
            ("", "int WINAPI = 3;\n    pick(WINAPI * g)(1);"),
            ("", "enum { EFIAPI = 3 };\n    pick(EFIAPI * g)(1);"),
            (
                "#define MYAPI __stdcall \\\n    + 1\n",
                "pick(MYAPI * g)(1);",
            ),
        ] {
            let code = with(defines, stmt);
            assert_eq!(
                last_occurrence_is_local_both_ways(&code, "g"),
                Some(false),
                "{code}"
            );
        }
        // A comment never closed leaves the body unreadable: no convention.
        let code = format!(
            "{}#define MYAPI /* never closed\n",
            with("", "pick(MYAPI * g)(1);")
        );
        assert_eq!(
            last_occurrence_is_local_both_ways(&code, "g"),
            Some(false),
            "{code}"
        );
    }

    #[test]
    fn a_file_scope_declaration_binds_before_a_misparsed_statement_of_its_name() {
        // Both cannot declare `count` in a valid program, so the statement is
        // a macro use and the declaration binds, before or after it.
        for code in [
            "REGISTER(*count)(int);\nint count;\nvoid h(int v)\n{\n    count = v;\n}\n",
            "int count;\nREGISTER(*count)(int);\nvoid h(int v)\n{\n    count = v;\n}\n",
        ] {
            let (tree, src) = parse_c_code(code);
            let root = tree.root_node();
            let used = query::find_descendants_of_kind(root, "identifier")
                .into_iter()
                .filter(|n| get_node_text(n, &src) == "count")
                .max_by_key(|n| n.start_byte())
                .unwrap();
            assert_eq!(
                find_global_declaration_for_identifier(&used, "count", &src).map(|d| d.kind()),
                Some("declaration"),
                "{code}"
            );
            let Some(IdentifierBinding::Global(decl)) =
                resolve_identifier_binding_in(&root, &used, "count", &src)
            else {
                panic!("no file-scope binding: {code}");
            };
            assert_eq!(decl.kind(), "declaration", "{code}");
        }
    }

    #[test]
    fn a_call_shaped_like_one_stays_a_call() {
        // `pick` is a function returning a function pointer: `pick(*table)`
        // is called, and its result called with `(x)`. Nothing says
        // declaration, so `table` is not declared here.
        let code = "int (*pick(int t))(int);\nint table;\nint f(int x)\n{\n    pick(*table)(x);\n    return table;\n}\n";
        let (tree, src) = parse_c_code(code);
        let stmt = query::find_descendants_of_kind(tree.root_node(), "expression_statement")
            .into_iter()
            .next()
            .unwrap();
        assert!(misparsed_function_pointer_declaration(&stmt, &src).is_none());
        assert_eq!(last_occurrence_is_local(code, "table"), Some(false));
        // An unknown type name with neither initializer nor keyword
        // parameter is not taken for one either.
        let unknown = "void f(void)\n{\n    LONG (*g)(HKEY);\n    g(0);\n}\n";
        assert_eq!(last_occurrence_is_local(unknown, "g"), None);
    }

    #[test]
    fn a_typedef_whose_head_the_parse_swallowed_is_in_scope_for_no_name() {
        // Cut down from miniaudio: the unknown `WINAPI` sends the parse into
        // recovery, which takes the typedef's head into an ERROR and reads
        // the rest as `typedef const char *lpSubKey, ulOptions, samDesired`
        // in the function's block.
        let code = "typedef unsigned short WORD;\n\
                    void g(void)\n\
                    {\n\
                    typedef LONG (WINAPI * PFN)(HKEY hKey, const char* lpSubKey, DWORD ulOptions, DWORD samDesired, HKEY* phkResult);\n\
                    x = 1;\n\
                    }\n";
        let (tree, src) = parse_c_code(code);
        let typedef = query::find_descendants_of_kind(tree.root_node(), "type_definition")
            .into_iter()
            .last()
            .unwrap();
        assert!(
            crate::utility::cert_c::declarator_utils::typedef_head_was_swallowed(&typedef),
            "the fixture no longer reproduces the recovery"
        );
        let after = tree
            .root_node()
            .descendant_for_byte_range(src.find("x = 1").unwrap(), src.find("x = 1").unwrap())
            .unwrap();
        for name in ["DWORD", "ulOptions", "samDesired", "lpSubKey", "phkResult"] {
            assert!(
                typedef_definition_in_scope(&after, name, &src).is_none(),
                "{name}"
            );
        }
        // A whole typedef in the same file still is.
        assert!(typedef_definition_in_scope(&after, "WORD", &src).is_some());
    }

    #[test]
    fn only_a_typedef_in_scope_at_the_statement_makes_it_a_declaration() {
        let declares = |code: &str| last_occurrence_is_local(code, "rand") == Some(true);
        let call = "pick(*rand)(x);\n    rand();";
        // In scope: at file scope before the function, or earlier in an
        // enclosing block.
        assert!(declares(&format!(
            "typedef int pick;\nvoid f(int x)\n{{\n    {call}\n}}\n"
        )));
        assert!(declares(&format!(
            "void f(int x)\n{{\n    typedef int pick;\n    {{\n        {call}\n    }}\n}}\n"
        )));
        // A local object of the typedef's name hides it.
        assert!(!declares(&format!(
            "typedef int pick;\nvoid f(int x)\n{{\n    int (*pick)(int) = 0;\n    {call}\n}}\n"
        )));
        // So does a parameter.
        assert!(!declares(&format!(
            "typedef int pick;\nvoid f(int (*pick)(int), int x)\n{{\n    {call}\n}}\n"
        )));
        // A typedef inside another function, before or after the use.
        assert!(!declares(&format!(
            "void g(void) {{ typedef int pick; }}\nvoid f(int x)\n{{\n    {call}\n}}\n"
        )));
        assert!(!declares(&format!(
            "void f(int x)\n{{\n    {call}\n}}\nvoid g(void) {{ typedef int pick; }}\n"
        )));
        // A typedef only after the statement.
        assert!(!declares(&format!(
            "void f(int x)\n{{\n    {call}\n}}\ntypedef int pick;\n"
        )));
        // A typedef that only mentions the name, as a parameter type.
        assert!(!declares(&format!(
            "typedef int (*cb)(pick);\nvoid f(int x)\n{{\n    {call}\n}}\n"
        )));
        // `bool` is an ordinary identifier before C23 without <stdbool.h>.
        assert!(!declares(
            "void f(int bool)\n{\n    pick(*rand)(bool);\n    rand();\n}\n"
        ));
    }

    /// Resolves every `name(...)` call statement in `code` whose callee is
    /// an identifier `pick` accepts, from a fresh per-thread cache, and
    /// returns how many resolve to a local with the typedef work it took.
    fn resolve_calls_counting(code: &str, pick: impl Fn(&str) -> bool) -> (usize, TypedefWork) {
        FILE_TYPEDEFS.with(|kept| kept.borrow_mut().clear());
        TYPEDEF_WORK.with(|w| w.set(TypedefWork::default()));
        let (tree, src) = parse_c_code(code);
        let mut locals = 0;
        for call in query::find_descendants_of_kind(tree.root_node(), "call_expression") {
            let callee = call.child_by_field_name("function").unwrap();
            if callee.kind() != "identifier"
                || call.parent().unwrap().kind() != "expression_statement"
            {
                continue;
            }
            let name = get_node_text(&callee, &src);
            if !pick(name) {
                continue;
            }
            if matches!(
                resolve_identifier_binding(&callee, name, &src),
                Some(IdentifierBinding::Local(_))
            ) {
                locals += 1;
            }
        }
        (locals, TYPEDEF_WORK.with(|w| w.get()))
    }

    #[test]
    fn a_name_passed_to_calls_is_resolved_without_asking_about_each_call() {
        // `use(buf);` has the parenthesized-declarator shape, but no typedef
        // declares `use`: a lookup of `buf` does not ask the file's typedef
        // index about every such statement before it.
        let work = |n: usize| {
            let code = format!(
                "typedef int conn_p;\nvoid use(char *);\nvoid f(char *buf)\n{{\n{}}}\n",
                "    use(buf);\n".repeat(n)
            );
            FILE_TYPEDEFS.with(|kept| kept.borrow_mut().clear());
            TYPEDEF_WORK.with(|w| w.set(TypedefWork::default()));
            let (tree, src) = parse_c_code(&code);
            for buf in query::find_descendants_of_kind(tree.root_node(), "identifier")
                .into_iter()
                .filter(|n| get_node_text(n, &src) == "buf")
            {
                assert!(matches!(
                    resolve_identifier_binding(&buf, "buf", &src),
                    Some(IdentifierBinding::Parameter(_))
                ));
            }
            TYPEDEF_WORK.with(|w| w.get())
        };
        let (small, large) = (work(100), work(200));
        assert!(large.lookups <= 2 * small.lookups, "{small:?} {large:?}");
    }

    /// The typedef work for 2N of a shape is at most twice that for N: one
    /// index per file, and steps that grow linearly, never with the square.
    fn assert_linear(small: TypedefWork, large: TypedefWork, what: &str) {
        assert_eq!(
            (small.builds, large.builds),
            (1, 1),
            "{what}: {small:?} {large:?}"
        );
        assert!(
            large.steps <= 2 * small.steps,
            "{what}: {small:?} {large:?}"
        );
        assert!(
            large.misparsed_reads <= 2 * small.misparsed_reads,
            "{what}: {small:?} {large:?}"
        );
    }

    #[test]
    fn many_typedef_led_function_pointer_locals_resolve_in_linear_work() {
        // One function with N `XT (*pK)(YT);` locals and N calls through
        // them: the typedef evidence is read only for the statement that
        // declares the name being resolved.
        let shape = |n: usize| {
            let mut code = String::from("typedef int XT;\ntypedef int YT;\nvoid f(void)\n{\n");
            for k in 0..n {
                code.push_str(&format!("    XT (*p{k})(YT);\n"));
            }
            for k in 0..n {
                code.push_str(&format!("    p{k}(0);\n"));
            }
            code.push_str("}\n");
            resolve_calls_counting(&code, |name| name.starts_with('p'))
        };
        let (locals, small) = shape(100);
        assert_eq!(locals, 100);
        let (locals, large) = shape(200);
        assert_eq!(locals, 200);
        assert_linear(small, large, "one function");
    }

    #[test]
    fn typedef_led_locals_across_many_functions_resolve_in_linear_work() {
        // N prototypes and N functions, each with a `T (*p)(U);` local and a
        // call through it, asked once with no typedef of T in the file (no
        // evidence: each statement stays a call) and once with a file-scope
        // typedef (each is a local): the file's typedef bindings are built
        // once, not walked from every statement out to file scope.
        for (typedef, is_local) in [("", false), ("typedef int XT;\n", true)] {
            let shape = |n: usize| {
                let mut code = String::from(typedef);
                for k in 0..n {
                    code.push_str(&format!("int proto{k}(int);\n"));
                }
                for k in 0..n {
                    code.push_str(&format!(
                        "void f{k}(void)\n{{\n    XT (*p)(YT);\n    p(0);\n}}\n"
                    ));
                }
                resolve_calls_counting(&code, |name| name == "p")
            };
            let (locals, small) = shape(500);
            assert_eq!(locals, if is_local { 500 } else { 0 }, "{typedef:?}");
            let (locals, large) = shape(1000);
            assert_eq!(locals, if is_local { 1000 } else { 0 }, "{typedef:?}");
            assert_linear(small, large, typedef);
        }
    }

    #[test]
    fn a_local_declared_through_the_misparsed_shape_hides_the_typedef() {
        let code = "typedef int pick;\ntypedef int (*FP)(int);\ntypedef int (*RF)(void);\n\
                    FP choose(RF);\nint f(int x)\n{\n    FP (*pick)(RF) = choose;\n    \
                    pick(*rand)(x);\n    return rand();\n}\n";
        let (tree, src) = parse_c_code(code);
        let statements: Vec<Node> =
            query::find_descendants_of_kind(tree.root_node(), "expression_statement");
        let declares: Vec<bool> = statements
            .iter()
            .map(|s| misparsed_function_pointer_declaration(s, &src).is_some())
            .collect();
        assert_eq!(declares, vec![true, false]);
    }

    /// A run of case-label macro statements long enough that tree-sitter's
    /// recovery wraps the rest of the file in one `ERROR`, then `absorbed`
    /// for recovery to read as part of a bogus definition, then `items`.
    fn framed_by_error(items: &str) -> String {
        let mut src = String::from(
            "#define C2S(x) case x: return #x;\n\
             static const char *cmd_name(int cmd)\n{\n\tswitch (cmd) {\n",
        );
        for i in 0..24 {
            src.push_str(&format!("\tC2S(CMD_{})\n", i));
        }
        src.push_str("\t}\n\treturn \"unknown\";\n}\n");
        src.push_str("static int absorbed(void)\n{\n\treturn 0;\n}\n");
        src.push_str(items);
        src
    }

    #[test]
    fn top_level_items_look_through_preprocessor_arms_and_error_nodes() {
        let (tree, source) = parse_c_code(&framed_by_error(
            "#ifdef A\nint in_arm;\n#else\nint in_else;\n#endif\n\
             #pragma warning(disable: 4996)\n\
             int f(void)\n{\n\tint local;\n\treturn 0;\n}\n",
        ));
        let root = tree.root_node();
        assert!(root.child_nodes().any(|c| c.kind() == "ERROR"));
        let items: Vec<(&str, &str)> = top_level_items(root)
            .filter(|n| {
                matches!(
                    n.kind(),
                    "declaration" | "function_definition" | "preproc_call"
                )
            })
            .map(|n| (n.kind(), get_node_text(&n, &source)))
            .collect();
        let has =
            |kind: &str, text: &str| items.iter().any(|(k, t)| *k == kind && t.contains(text));
        assert!(has("declaration", "in_arm"), "{items:?}");
        assert!(has("declaration", "in_else"), "{items:?}");
        assert!(has("preproc_call", "warning(disable"), "{items:?}");
        assert!(has("function_definition", "int f(void)"), "{items:?}");
        assert!(
            !has("declaration", "int local"),
            "a function body is an item, never entered"
        );
        let order: Vec<usize> = top_level_items(root).map(|n| n.start_byte()).collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "source order");

        let outside: Vec<&str> = top_level_items_outside_arms(root)
            .filter(|n| n.kind() == "declaration")
            .map(|n| get_node_text(&n, &source))
            .collect();
        assert!(
            !outside
                .iter()
                .any(|t| t.contains("in_arm") || t.contains("in_else")),
            "{outside:?}"
        );
        assert!(
            top_level_items_outside_arms(root).any(|n| n.kind() == "function_definition"
                && get_node_text(&n, &source).starts_with("int f(void)")),
            "the ERROR's items are still the file's"
        );
    }

    /// What every route to the file-scope lookup binds the use of `x` in
    /// `code` to, as the text of the declaration; the routes must agree. The
    /// use is the one occurrence of `x` that is not a declarator.
    fn file_scope_binding_of_use_of_x(code: &str) -> Option<String> {
        let (tree, source) = parse_c_code(code);
        let root = tree.root_node();
        let used = query::find_descendants_of_kind(root, "identifier")
            .into_iter()
            .find(|i| {
                get_node_text(i, &source) == "x"
                    && i.parent().is_some_and(|p| {
                        !matches!(
                            p.kind(),
                            "array_declarator" | "init_declarator" | "declaration"
                        )
                    })
            })
            .expect("a use of x");
        let id = |b: Option<IdentifierBinding>| match b {
            Some(IdentifierBinding::Global(d)) => Some(d.id()),
            Some(_) => panic!("x is bound at file scope or not at all: {code}"),
            None => None,
        };
        let free = id(resolve_identifier_binding(&used, "x", &source));
        let indexed = ScopeDeclarations::indexed(root);
        // Twice: the first answer scans, the second reads the name's index.
        for _ in 0..2 {
            assert_eq!(
                id(indexed.resolve_identifier_binding(&used, "x", &source)),
                free,
                "indexed: {code}"
            );
        }
        let cached = ScopeDeclarations::default();
        for _ in 0..2 {
            assert_eq!(
                id(cached.resolve_identifier_binding(&used, "x", &source)),
                free,
                "descent: {code}"
            );
        }
        assert_eq!(
            id(resolve_identifier_binding_climbing(&used, "x", &source)),
            free,
            "climb: {code}"
        );
        assert_eq!(
            find_global_declaration_for_identifier(&used, "x", &source).map(|d| d.id()),
            free,
            "global lookup: {code}"
        );
        assert_eq!(
            resolve_identifier_declarator(&used, "x", &source).map(|(d, _)| d.id()),
            free,
            "declarator: {code}"
        );
        query::find_descendants_of_kind(root, "declaration")
            .into_iter()
            .find(|d| Some(d.id()) == free)
            .map(|d| get_node_text(&d, &source).to_string())
    }

    #[test]
    fn a_name_sees_the_file_scope_declarations_of_the_arms_around_it() {
        for (code, want) in [
            // An include guard.
            (
                "#ifndef G\n#define G\nchar x[4];\nint f(void) { return x[1]; }\n#endif\n",
                "char x[4];",
            ),
            // Every arm out to the file scope, nested.
            (
                "#ifdef A\nchar x[4];\n#ifdef B\nint f(void) { return x[1]; }\n#endif\n#endif\n",
                "char x[4];",
            ),
            // The arm the name is in, with a sibling arm declaring it too.
            (
                "#ifdef A\nchar x[4];\n#else\nchar x[8];\nint f(void) { return x[1]; }\n#endif\n",
                "char x[8];",
            ),
            (
                "#if A\nchar x[4];\n#elif B\nchar x[6];\nint f(void) { return x[1]; }\n#else\nchar x[8];\n#endif\n",
                "char x[6];",
            ),
            // The enclosing conditional's own #if arm, entered through its
            // #else, is still the arm around the inner one.
            (
                "#ifdef A\nchar x[4];\n#ifdef B\nchar y;\n#else\nint f(void) { return x[1]; }\n#endif\n#endif\n",
                "char x[4];",
            ),
            // A use at file scope, not in a function.
            ("#ifdef A\nint x;\nint y = sizeof(x);\n#endif\n", "int x;"),
            // In source order with the file scope: the first declaration.
            (
                "extern char x[];\n#ifdef A\nchar x[4];\nint f(void) { return x[1]; }\n#endif\n",
                "extern char x[];",
            ),
            (
                "#ifdef A\nchar x[4];\nint f(void) { return x[1]; }\n#endif\nchar x[8];\n",
                "char x[4];",
            ),
        ] {
            assert_eq!(file_scope_binding_of_use_of_x(code).as_deref(), Some(want), "{code}");
        }
    }

    #[test]
    fn a_name_does_not_see_declarations_of_arms_it_is_not_in() {
        for code in [
            // A sibling arm, entered or left through the alternative.
            "#ifdef A\nchar x[4];\n#else\nint f(void) { return x[1]; }\n#endif\n",
            "#if A\nchar x[4];\n#elif B\nint f(void) { return x[1]; }\n#endif\n",
            "#if A\nchar x[4];\n#elif B\nchar y;\n#else\nint f(void) { return x[1]; }\n#endif\n",
            "#ifdef A\nint f(void) { return x[1]; }\n#else\nchar x[4];\n#endif\n",
            // An arm the name is past, or a nested one beside it.
            "#ifdef A\nchar x[4];\n#endif\nint f(void) { return x[1]; }\n",
            "#ifdef A\n#ifdef B\nchar x[4];\n#endif\nint f(void) { return x[1]; }\n#endif\n",
            // A declaration after the name binds nothing yet.
            "#ifdef A\nint f(void) { return x[1]; }\nchar x[4];\n#endif\n",
            // An outer arm's later declaration, with the name in a nested one.
            "#ifdef A\n#ifdef B\nint f(void) { return x[1]; }\n#endif\nchar x[4];\n#endif\n",
            // The conditional's condition reads no declaration of its arm.
            "#if x\nchar x[4];\n#endif\n",
        ] {
            assert_eq!(file_scope_binding_of_use_of_x(code), None, "{code}");
        }
    }

    #[test]
    fn a_global_declared_inside_a_framing_error_is_found() {
        let (tree, source) = parse_c_code(&framed_by_error(
            "static int counter;\nvoid bump(void)\n{\n\tcounter++;\n}\n",
        ));
        let root = tree.root_node();
        let use_site = query::find_descendants_of_kind(root, "identifier")
            .into_iter()
            .rfind(|i| get_node_text(i, &source) == "counter")
            .expect("the use in bump");
        let decl = find_global_declaration_for_identifier(&use_site, "counter", &source)
            .expect("the file-scope declaration sits inside the ERROR");
        assert!(get_node_text(&decl, &source).starts_with("static int counter"));
        assert!(matches!(
            resolve_identifier_binding_in(&root, &use_site, "counter", &source),
            Some(IdentifierBinding::Global(_))
        ));
    }

    /// A function nested in a block (GNU C, or a parse a macro confused)
    /// sees the block's earlier declarations. The climbing lookup goes past
    /// the inner function to find them, so a descent must start at the tree's
    /// root to give the same answer; one rooted at the inner function does
    /// not.
    #[test]
    fn descent_from_the_tree_root_resolves_as_the_climb_through_a_nested_function() {
        let (tree, source) = parse_c_code(
            "void outer(void) {\n    int x = 1;\n    void inner(void) { int y = x; use(y); }\n    inner();\n}\n",
        );
        let root = tree.root_node();
        let inner = query::find_descendants_of_kind(root, "function_definition")
            .into_iter()
            .find(|f| f.parent().is_some_and(|p| p.kind() == "compound_statement"))
            .expect("inner is parsed as a nested function_definition");
        assert_eq!(tree_root(&inner).id(), root.id());
        let idents = query::find_descendants_of_kind(root, "identifier");
        for ident in &idents {
            let name = get_node_text(ident, &source);
            let ids = |d: Option<Node>| d.map(|d| d.id());
            assert_eq!(
                ids(find_enclosing_declaration_for_identifier_climbing(
                    ident, name, &source
                )),
                ids(find_enclosing_declaration_for_identifier_in(
                    &root, ident, name, &source
                )),
                "{name} at {}",
                ident.start_byte()
            );
        }
        let x_in_inner = idents
            .iter()
            .find(|i| {
                get_node_text(i, &source) == "x" && inner.byte_range().contains(&i.start_byte())
            })
            .expect("inner reads x");
        assert!(
            find_enclosing_declaration_for_identifier_climbing(x_in_inner, "x", &source).is_some()
        );
        assert!(
            find_enclosing_declaration_for_identifier_in(&inner, x_in_inner, "x", &source)
                .is_none(),
            "rooted at the inner function, the outer block is out of reach"
        );
    }

    #[test]
    fn test_get_node_text() {
        let (tree, source) = parse_c_code("int x = 5;");
        let root = tree.root_node();
        let text = get_node_text(&root, &source);
        assert_eq!(text, "int x = 5;");
    }

    #[test]
    fn test_find_containing_function() {
        let (tree, _source) = parse_c_code("void foo() { int x = 5; }");
        let root = tree.root_node();

        // Find the declaration node (int x = 5)
        let func_def = root.child(0).unwrap();
        assert_eq!(func_def.kind(), "function_definition");

        // Find a node inside the function
        let compound_stmt = func_def.child_by_field_name("body").unwrap();
        let decl = compound_stmt.child(1).unwrap(); // Skip opening brace

        let containing_func = find_containing_function(&decl);
        assert!(containing_func.is_some());
        assert_eq!(containing_func.unwrap().kind(), "function_definition");
    }

    #[test]
    fn test_find_array_size() {
        let text = "int main() { int arr[10]; }";
        let size = find_array_size("arr", text);
        assert_eq!(size, Some(10));
    }

    #[test]
    fn test_is_signed_type() {
        assert!(is_signed_type("int"));
        assert!(is_signed_type("signed int"));
        assert!(is_signed_type("int32_t"));
        assert!(!is_signed_type("unsigned int"));
        assert!(!is_signed_type("size_t"));
    }

    #[test]
    fn test_is_unsigned_type() {
        assert!(is_unsigned_type("unsigned int"));
        assert!(is_unsigned_type("size_t"));
        assert!(is_unsigned_type("uint32_t"));
        assert!(!is_unsigned_type("int"));
        assert!(!is_unsigned_type("signed int"));
    }

    #[test]
    fn test_get_type_size() {
        assert_eq!(get_type_size("char"), 1);
        assert_eq!(get_type_size("short"), 2);
        assert_eq!(get_type_size("int"), 4);
        assert_eq!(get_type_size("long"), 8);
        assert_eq!(get_type_size("int *"), 8);
    }

    /// `find_enclosing_declaration_for_identifier` must resolve a
    /// `for (int i = ...; ...) { ... }` loop variable's declaration for
    /// every occurrence within the for-statement (condition, update, and
    /// body) -- not just ones inside a nested `compound_statement`. The
    /// declaration is a direct child of `for_statement`, one level away
    /// from any `compound_statement`, which an earlier version of this
    /// function never looked at (an earlier fix regression, fixed alongside).
    #[test]
    fn test_find_enclosing_declaration_for_identifier_for_loop_var() {
        let (tree, source) =
            parse_c_code("void f(void) { for (int i = 0; i < 10; i++) { use(i); } }");
        let root = tree.root_node();
        let idents = query::find_descendants_of_kind(root, "identifier");
        let occurrences: Vec<_> = idents
            .iter()
            .filter(|n| get_node_text(n, &source) == "i")
            .collect();
        // declarator, condition, update, and the body's use(i) -- 4 total.
        assert_eq!(occurrences.len(), 4);
        let decl_node = occurrences[0];
        for occurrence in &occurrences[1..] {
            let resolved = find_enclosing_declaration_for_identifier(occurrence, "i", &source);
            assert!(
                resolved.is_some(),
                "expected occurrence at byte {} to resolve to the for-loop's own declaration",
                occurrence.start_byte()
            );
            let resolved = resolved.unwrap();
            assert!(resolved.start_byte() <= decl_node.start_byte());
            assert_eq!(resolved.kind(), "declaration");
        }
    }

    /// A shadowing re-declaration inside the loop body must still win over
    /// the for-loop's own declaration -- the widened for_statement search
    /// must not short-circuit the existing nearest-scope-wins behavior.
    #[test]
    fn test_find_enclosing_declaration_for_identifier_shadow_in_loop_body() {
        let (tree, source) =
            parse_c_code("void f(void) { for (int i = 0; i < 10; i++) { int i = 5; use(i); } }");
        let root = tree.root_node();
        let idents = query::find_descendants_of_kind(root, "identifier");
        let use_i = idents
            .iter()
            .rev()
            .find(|n| get_node_text(n, &source) == "i")
            .unwrap();
        let resolved = find_enclosing_declaration_for_identifier(use_i, "i", &source).unwrap();
        let inner_decl_text = get_node_text(&resolved, &source);
        assert!(
            inner_decl_text.contains("= 5"),
            "expected the inner shadowing declaration, got: {inner_decl_text}"
        );
    }

    /// A declaration written inside a `#ifdef`/`#endif` block has the same
    /// enclosing scope as one written directly -- textual inclusion, not a
    /// new C scope. A read anywhere else in that enclosing block (inside
    /// the same `#ifdef` branch, or after the `#endif` entirely) must still
    /// resolve back to it, not fail to resolve just because the
    /// declaration is nested one level inside a `preproc_ifdef` rather than
    /// being a direct child of the enclosing `compound_statement`.
    #[test]
    fn test_find_enclosing_declaration_for_identifier_inside_ifdef() {
        let (tree, source) = parse_c_code(
            "int f(int x) { \
             #ifdef NEED_AP_MLME\n\
             int color = x;\n\
             #endif\n\
             return color; }",
        );
        let root = tree.root_node();
        let idents = query::find_descendants_of_kind(root, "identifier");
        let use_color = idents
            .iter()
            .rev()
            .find(|n| get_node_text(n, &source) == "color")
            .unwrap();
        let resolved = find_enclosing_declaration_for_identifier(use_color, "color", &source);
        assert!(
            resolved.is_some(),
            "expected the ifdef-nested declaration to resolve"
        );
        assert_eq!(resolved.unwrap().kind(), "declaration");
    }
}

#[cfg(test)]
mod preproc_and_literal_position_tests {
    use super::{is_in_string_or_char_literal, is_on_preproc_directive_line, next_code_offset};

    fn at(src: &str, needle: &str) -> usize {
        src.find(needle).expect("needle present in fixture")
    }

    #[test]
    fn directive_line_detected_and_body_is_not() {
        let src = "#if defined(X)\nint a = b / c;\n#endif\n";
        assert!(is_on_preproc_directive_line(src, at(src, "defined")));
        // The guarded body is ordinary runtime code.
        assert!(!is_on_preproc_directive_line(src, at(src, "b / c")));
    }

    #[test]
    fn directive_continuation_lines_follow_upward() {
        // Only the first physical line carries the `#`, but a rule can land on
        // any of them.
        let src = "#if defined(A) && \\\n    defined(B)\nint x;\n";
        assert!(is_on_preproc_directive_line(src, at(src, "defined(B)")));
        assert!(!is_on_preproc_directive_line(src, at(src, "int x")));
    }

    #[test]
    fn next_code_offset_skips_comments_and_directives() {
        // curl lib/curlx/timeval.c: the final else sits in an #ifdef arm
        // below a comment.
        let src = "}\n  /*\n   * fallback\n   */\n#ifdef HAVE_X\n  else {\n";
        assert_eq!(next_code_offset(src, 1), Some(at(src, "else")));
        // A continued directive and a comment trailing a directive across a
        // newline are both part of the directive.
        let src = "}\n#if defined(A) && \\\n    defined(B)\n#endif /* A\n  B */\nelse x;\n";
        assert_eq!(next_code_offset(src, 1), Some(at(src, "else")));
        // A '#' not at the start of a line is code.
        let src = "} /* c */ # x\n";
        assert_eq!(next_code_offset(src, 1), Some(at(src, "#")));
        assert_eq!(next_code_offset("} // only\n#endif\n", 1), None);
    }

    #[test]
    fn blank_line_does_not_borrow_a_later_hash() {
        // Trimming the rest of the file rather than this line would skip the
        // blank line and find the `#` below it.
        let src = "int a;\n\n#define B 1\n";
        assert!(!is_on_preproc_directive_line(src, at(src, "\n\n") + 1));
    }

    #[test]
    fn string_contents_are_not_code() {
        // The hostap shape: the `%` of a conversion specifier is inside a
        // literal, however the damaged tree parsed it.
        let src = "f(\"Line %d: Invalid bss_load_test\", line);\n";
        assert!(is_in_string_or_char_literal(src, at(src, "%d")));
        assert!(is_in_string_or_char_literal(src, at(src, "bss_load_test")));
    }

    #[test]
    fn real_operators_outside_literals_are_code() {
        let src = "printf(\"%d\", a % b);\n";
        assert!(is_in_string_or_char_literal(src, at(src, "%d")));
        // The modulo after the literal closes is genuine.
        assert!(!is_in_string_or_char_literal(src, at(src, "a % b") + 2));
    }

    #[test]
    fn apostrophe_in_comment_does_not_swallow_the_file() {
        // A naive scanner opens a char literal at "don't" and then reports
        // every later byte as being inside it.
        let src = "/* don't do this */\nint z = a % b;\n";
        assert!(!is_in_string_or_char_literal(src, at(src, "a % b") + 2));
    }

    #[test]
    fn escapes_and_nested_quotes_are_handled() {
        let src = "const char *s = \"it's \\\" tricky\";\nint z = a % b;\n";
        assert!(is_in_string_or_char_literal(src, at(src, "tricky")));
        assert!(!is_in_string_or_char_literal(src, at(src, "a % b") + 2));
    }

    #[test]
    fn char_literal_contents_are_not_code() {
        let src = "if (c == '%') { }\nint z = a % b;\n";
        assert!(is_in_string_or_char_literal(src, at(src, "'%'") + 1));
        assert!(!is_in_string_or_char_literal(src, at(src, "a % b") + 2));
    }
}

#[cfg(test)]
mod include_guard_tests {
    use super::is_include_guard;
    use tree_sitter::Parser;

    fn parse(code: &str) -> tree_sitter::Tree {
        let mut parser = Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        parser.parse(code, None).unwrap()
    }

    /// The first `preproc_ifdef` at file scope.
    fn top_ifdef<'a>(tree: &'a tree_sitter::Tree) -> tree_sitter::Node<'a> {
        let root = tree.root_node();
        let mut cursor = root.walk();
        let found = root
            .named_children(&mut cursor)
            .find(|n| n.kind() == "preproc_ifdef");
        found.expect("fixture has a file-scope #ifdef/#ifndef")
    }

    #[test]
    fn guard_with_matching_define_first() {
        let src = "#ifndef LIST_H\n#define LIST_H\nstatic inline void f(int *p) { *p = 1; }\n#endif /* LIST_H */\n";
        let tree = parse(src);
        assert!(is_include_guard(&top_ifdef(&tree), src));
    }

    #[test]
    fn comment_before_the_define_is_allowed() {
        let src = "#ifndef LIST_H\n/* guard */\n#define LIST_H\nint x;\n#endif\n";
        let tree = parse(src);
        assert!(is_include_guard(&top_ifdef(&tree), src));
    }

    #[test]
    fn ifdef_is_not_a_guard() {
        let src = "#ifdef LIST_H\n#define LIST_H\nint x;\n#endif\n";
        let tree = parse(src);
        assert!(!is_include_guard(&top_ifdef(&tree), src));
    }

    #[test]
    fn different_name_is_not_a_guard() {
        // `#ifndef HAVE_FOO` / `#define foo(x) ...`: a fallback definition,
        // which is exactly the alternate-body shape the caller is cautious of.
        let src = "#ifndef HAVE_FOO\n#define foo(x) (x)\nint x;\n#endif\n";
        let tree = parse(src);
        assert!(!is_include_guard(&top_ifdef(&tree), src));
    }

    #[test]
    fn else_arm_is_not_a_guard() {
        let src = "#ifndef X\n#define X\nint a;\n#else\nint b;\n#endif\n";
        let tree = parse(src);
        assert!(!is_include_guard(&top_ifdef(&tree), src));
    }

    #[test]
    fn code_before_the_define_is_not_a_guard() {
        let src = "#ifndef X\nint a;\n#define X\n#endif\n";
        let tree = parse(src);
        assert!(!is_include_guard(&top_ifdef(&tree), src));
    }

    #[test]
    fn nested_guard_shape_is_not_a_guard() {
        // Same text one level down: not at file scope, so the tight
        // predicate declines and the caller keeps its caution.
        let src = "void f(void) {\n#ifndef X\n#define X\nint a;\n#endif\n}\n";
        let tree = parse(src);
        let root = tree.root_node();
        let nested = {
            fn find<'a>(n: tree_sitter::Node<'a>) -> Option<tree_sitter::Node<'a>> {
                if n.kind() == "preproc_ifdef" {
                    return Some(n);
                }
                let mut c = n.walk();
                let kids: Vec<_> = n.children(&mut c).collect();
                kids.into_iter().find_map(find)
            }
            find(root).expect("nested #ifndef parsed")
        };
        assert!(!is_include_guard(&nested, src));
    }
}

#[cfg(test)]
mod static_macro_tests {
    use super::{
        collect_static_macro_names, declares_static, get_node_text, static_macro_names_in_scope,
    };
    use tree_sitter::Parser;

    fn parse_c_code(code: &str) -> (tree_sitter::Tree, String) {
        let mut parser = Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        (tree, code.to_string())
    }

    #[test]
    fn static_macro_names_come_from_definitions() {
        let src = "#define STATIC static\n\
                   #define LOCAL_FN static inline /* internal */\n\
                   #define PRIVATE\n\
                   #define NOT_STATIC /* static */ int\n\
                   #define STATIC_ASSERT(c) _Static_assert(c, #c)\n\
                   #define MY_STATICS 3\n";
        let mut names = std::collections::HashSet::new();
        collect_static_macro_names(src, &mut names);
        let mut names: Vec<_> = names.into_iter().collect();
        names.sort();
        assert_eq!(names, ["LOCAL_FN", "STATIC"]);
    }

    #[test]
    fn declares_static_through_a_defined_macro_only() {
        let src = "#define LOCAL_FN static\n\
                   #define PRIVATE\n\
                   LOCAL_FN int a(void) { return 0; }\n\
                   PRIVATE int b(void) { return 0; }\n\
                   static int c(void) { return 0; }\n\
                   INTERNAL int d(void) { return 0; }\n\
                   int e(void) { return 0; }\n";
        let (tree, source) = parse_c_code(src);
        let statics = static_macro_names_in_scope(&source, &std::collections::HashSet::new());
        let mut verdicts = Vec::new();
        let root = tree.root_node();
        let mut cursor = root.walk();
        for node in root.children(&mut cursor) {
            if node.kind() == "function_definition" {
                let name = get_node_text(&node, &source)
                    .split('(')
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .last()
                    .unwrap()
                    .to_string();
                verdicts.push((name, declares_static(&node, &source, &statics)));
            }
        }
        let expected: Vec<(String, bool)> = [
            ("a", true),
            ("b", false),
            ("c", true),
            ("d", false),
            ("e", false),
        ]
        .into_iter()
        .map(|(n, v)| (n.to_string(), v))
        .collect();
        assert_eq!(verdicts, expected);
    }

    #[test]
    fn a_project_static_macro_counts_without_a_local_define() {
        let (tree, source) = parse_c_code("STATIC int f(void) { return 0; }\n");
        let project: std::collections::HashSet<String> = ["STATIC".to_string()].into();
        let statics = static_macro_names_in_scope(&source, &project);
        let f = tree.root_node().child(0).unwrap();
        assert!(declares_static(&f, &source, &statics));
    }
}

#[cfg(test)]
mod defined_macro_names_tests {
    use super::{is_defined_macro_name, DefinedMacroNames};

    /// The one-pass index answers exactly what the per-name scan does, on
    /// the shapes where a word-boundary or line-start difference could
    /// show: indented and spaced-out directives, a name that prefixes
    /// another, a directive split across lines, `#define` inside a line, and
    /// non-ASCII names on both sides of the regex crate's `\w`.
    #[test]
    fn agrees_with_the_per_name_scan() {
        let src = "#define A 1\n\
                   \t#  define   B_LONG(x) x\n\
                   #define\nSPLIT 2\n\
                   int x; #define NOT_AT_LINE_START 3\n\
                   #define\u{e9}t\u{e9} 4\n\
                   #define a\u{b2}x 5\n\
                   #undef A\n\
                   #define C\n";
        let index = DefinedMacroNames::of(src);
        for name in [
            "A",
            "B",
            "B_LONG",
            "SPLIT",
            "NOT_AT_LINE_START",
            "\u{e9}t\u{e9}",
            "a",
            "a\u{b2}",
            "a\u{b2}x",
            "C",
            "D",
            "",
            "A B",
        ] {
            assert_eq!(
                index.contains(name),
                is_defined_macro_name(name, src),
                "{name:?}"
            );
        }
    }
}
