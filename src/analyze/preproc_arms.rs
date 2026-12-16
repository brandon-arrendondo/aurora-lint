//! Which byte offsets a preprocessor conditional puts in MUTUALLY EXCLUSIVE
//! arms.
//!
//! aurora-lint does not preprocess, so tree-sitter parses BOTH arms of an
//! `#ifdef`/`#else` and a name declared once per arm becomes one name whose
//! recorded history interleaves two lifetimes that cannot both exist. Any
//! analysis that answers "what did this name hold at byte P" by reading
//! backwards through the file therefore has to know that a record in the other
//! arm is not a record at all -- hostap's `wpa_driver_ndis_get_names` declares
//! `pos` once per arm, and the `#ifdef` arm's `pos = (WCHAR *) (b + off)` was
//! answering queries in the `#else` arm's `pos - names`.
//!
//! This is the OPPOSITE stance to
//! `ast_utils::collect_declarations_transparent_to_preproc`, and deliberately:
//! a declaration in EITHER arm is a declaration, so a search for one should
//! look through the fork. The fact wanted here is narrower and positive --
//! these two offsets sit in DIFFERENT arms of one conditional, so no single
//! translation unit contains both.

use crate::analyze::const_eval;
use lang_parsing_substrate::query;
use std::collections::HashMap;
use std::ops::Range;
use tree_sitter::Node;

/// One arm of one conditional chain: which chain, and which of its arms.
type ArmId = (u32, u32);

/// The preprocessor branch structure of one translation unit, indexed for
/// point queries.
///
/// Built as a partition of the file into regions whose enclosing arms do not
/// change, each carrying the arms that enclose it, innermost last. Answering
/// is then a binary search plus a walk over two short lists -- the nesting
/// depth of `#if`s, not the number of them, which is what keeps a file with
/// hundreds of conditionals from costing a linear scan on every lookup.
#[derive(Clone, Debug, Default)]
pub struct PreprocArms {
    /// Region boundaries, ascending. Region `i` spans
    /// `boundaries[i]..boundaries[i + 1]`.
    boundaries: Vec<usize>,
    /// The arms enclosing each region, sorted by chain id. One entry per
    /// region, so `paths.len() + 1 == boundaries.len()` whenever either is
    /// non-empty.
    paths: Vec<Vec<ArmId>>,
}

impl PreprocArms {
    /// Read every conditional chain under `root`.
    ///
    /// A chain is headed by `preproc_if`/`preproc_ifdef` and linked by the
    /// `alternative` field through its `#elif`/`#elifdef`/`#else` arms. A
    /// chain nested inside an arm is collected as its own entry, which is what
    /// makes the answer compositional: two offsets are exclusive if ANY chain
    /// splits them, at whatever depth.
    ///
    /// A chain with no alternative is dropped: `#ifdef X ... #endif` puts
    /// nothing in a second arm, so it can never separate two offsets.
    pub fn collect(root: &Node) -> Self {
        let mut arms: Vec<(Range<usize>, ArmId)> = Vec::new();
        let mut chain_id: u32 = 0;
        for head in query::find_descendants_of_kinds(*root, &["preproc_if", "preproc_ifdef"]) {
            let mut spans: Vec<Range<usize>> = Vec::new();
            let mut start = head.start_byte();
            let mut current = head;
            loop {
                match current.child_by_field_name("alternative") {
                    Some(alternative) => {
                        spans.push(start..alternative.start_byte());
                        start = alternative.start_byte();
                        current = alternative;
                    }
                    None => {
                        spans.push(start..current.end_byte());
                        break;
                    }
                }
            }
            if spans.len() < 2 {
                continue;
            }
            for (index, span) in spans.into_iter().enumerate() {
                arms.push((span, (chain_id, index as u32)));
            }
            chain_id += 1;
        }
        if arms.is_empty() {
            return Self::default();
        }

        let mut boundaries: Vec<usize> = arms
            .iter()
            .flat_map(|(span, _)| [span.start, span.end])
            .collect();
        boundaries.sort_unstable();
        boundaries.dedup();

        let paths = boundaries
            .windows(2)
            .map(|edges| {
                // Any point inside the region has the same enclosing arms, and
                // a region never straddles a boundary, so one probe decides it.
                let probe = edges[0];
                let mut enclosing: Vec<ArmId> = arms
                    .iter()
                    .filter(|(span, _)| span.contains(&probe))
                    .map(|(_, id)| *id)
                    .collect();
                enclosing.sort_unstable();
                enclosing
            })
            .collect();

        Self { boundaries, paths }
    }

    /// Whether some conditional puts `a` and `b` in two different arms.
    ///
    /// False whenever either offset is outside every chain, which is the
    /// answer that keeps this positive-only: an offset above the `#if` or
    /// below the `#endif` coexists with both arms.
    pub fn exclusive(&self, a: usize, b: usize) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let (Some(first), Some(second)) = (self.path_at(a), self.path_at(b)) else {
            return false;
        };
        // Both lists are sorted by chain id, so one merge walk finds every
        // chain they share and stops at the first that splits them.
        let (mut i, mut j) = (0, 0);
        while i < first.len() && j < second.len() {
            let ((left_chain, left_arm), (right_chain, right_arm)) = (first[i], second[j]);
            match left_chain.cmp(&right_chain) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    if left_arm != right_arm {
                        return true;
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        false
    }

    /// The arms enclosing `pos`, or `None` when it falls outside every chain.
    fn path_at(&self, pos: usize) -> Option<&[ArmId]> {
        let region = self.boundaries.partition_point(|edge| *edge <= pos);
        // `paths` is one shorter than `boundaries`, so an offset at or past
        // the last boundary indexes off the end and reads as outside -- which
        // it is: the final boundary is the last `#endif`.
        let path = self.paths.get(region.checked_sub(1)?)?;
        if path.is_empty() {
            None
        } else {
            Some(path)
        }
    }
}

/// One conditional arm enclosing a node: the chain's `#if`/`#ifdef`, and the
/// arm's place in that chain (0 for the `#if`'s own).
#[derive(Clone, Copy, Debug)]
pub struct EnclosingArm<'t> {
    /// The `preproc_if` or `preproc_ifdef` opening the chain.
    pub head: Node<'t>,
    /// The arm's place in the chain, 0 for the `#if`'s own.
    pub index: u32,
}

/// The arms enclosing `node`, outermost first. A chain with no alternative
/// counts too: `#ifdef X ... #endif` still holds its body.
pub fn enclosing_arms<'t>(node: &Node<'t>) -> Vec<EnclosingArm<'t>> {
    let mut arms = Vec::new();
    let mut from = *node;
    while let Some(parent) = from.parent() {
        let is_arm = matches!(
            parent.kind(),
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" | "preproc_else"
        );
        let through_alternative = parent
            .child_by_field_name("alternative")
            .is_some_and(|alternative| alternative.id() == from.id());
        if !is_arm || through_alternative {
            from = parent;
            continue;
        }
        let mut head = parent;
        let mut index = 0;
        while matches!(
            head.kind(),
            "preproc_elif" | "preproc_elifdef" | "preproc_else"
        ) {
            let Some(previous) = head.parent() else {
                break;
            };
            head = previous;
            index += 1;
        }
        arms.push(EnclosingArm { head, index });
        from = head;
    }
    arms.reverse();
    arms
}

/// The chain's opening directive as written, `#ifdef A` or `#if A > 1`: two
/// chains opened by the same text ask the same question.
fn opening_directive<'s>(head: &Node, source: &'s str) -> Option<&'s str> {
    let condition = head
        .child_by_field_name("condition")
        .or_else(|| head.child_by_field_name("name"))?;
    source.get(head.start_byte()..condition.end_byte())
}

/// The names a condition's text mentions, `defined` aside.
fn names_in(condition: &str) -> impl Iterator<Item = &str> {
    condition
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|word| {
            word.chars().next().is_some_and(|c| !c.is_ascii_digit()) && *word != "defined"
        })
}

/// The names the conditions of every arm of the chain opened by `head` read.
pub fn chain_condition_names<'s>(head: &Node, source: &'s str) -> Vec<&'s str> {
    let mut names = Vec::new();
    let mut arm = Some(*head);
    while let Some(current) = arm {
        let condition = current
            .child_by_field_name("condition")
            .or_else(|| current.child_by_field_name("name"));
        if let Some(text) = condition.and_then(|c| source.get(c.byte_range())) {
            names.extend(names_in(text));
        }
        arm = current.child_by_field_name("alternative");
    }
    names
}

/// Whether a `#define` or `#undef` line in `text` names one of `names`.
fn redefines_any(text: &str, names: &[&str]) -> bool {
    text.lines().any(|line| {
        let Some(directive) = line.trim_start().strip_prefix('#') else {
            return false;
        };
        let directive = directive.trim_start();
        let Some(rest) = directive
            .strip_prefix("define")
            .or_else(|| directive.strip_prefix("undef"))
        else {
            return false;
        };
        names_in(rest).next().is_some_and(|n| names.contains(&n))
    })
}

/// Whether the chains opened by `a` and `b` read a macro in common that the
/// file does not define or undefine between them, so that their arms do not
/// vary independently.
pub fn chains_read_one_macro(a: &Node, b: &Node, source: &str) -> bool {
    let theirs = chain_condition_names(b, source);
    let shared: Vec<&str> = chain_condition_names(a, source)
        .into_iter()
        .filter(|name| theirs.contains(name))
        .collect();
    let first = a.start_byte().min(b.start_byte());
    let second = a.start_byte().max(b.start_byte());
    shared.iter().any(|name| {
        !source
            .get(first..second)
            .is_none_or(|between| redefines_any(between, std::slice::from_ref(name)))
    })
}

/// Whether the file defines or undefines a macro the chain opened by `head`
/// reads, before that chain.
pub fn chain_reads_macro_set_above(head: &Node, source: &str) -> bool {
    let names = chain_condition_names(head, source);
    source
        .get(..head.start_byte())
        .is_some_and(|above| redefines_any(above, &names))
}

/// Whether no configuration compiles both `a` and `b`: one chain puts them in
/// different arms, or two chains opened by the same directive put one in the
/// opening arm and the other past it (`#if A` ... `#else` ... `#endif`, then
/// `#if A` again). The second holds only if the file defines or undefines no
/// name of that directive from the first chain's start to the second's, so an
/// include guard's own `#define` does not make its `#ifndef` two questions
/// with one answer. An `#include` between them is not looked into. Nor
/// does it hold for one chain inside the other: a brace opened in one arm
/// and closed in another leads the parser to nest chains that follow one
/// another, the outer chain's opening arm running on over the inner chain.
/// Positive-only, like [`PreprocArms::exclusive`], and for a caller with
/// nodes in hand and no reason to index the whole file.
pub fn never_compile_together(a: &Node, b: &Node, source: &str) -> bool {
    let theirs = enclosing_arms(b);
    enclosing_arms(a).iter().any(|ours| {
        theirs.iter().any(|other| {
            if ours.head.id() == other.head.id() {
                return ours.index != other.index;
            }
            if (ours.index == 0) == (other.index == 0) {
                return false;
            }
            let in_sequence = ours.head.end_byte() <= other.head.start_byte()
                || other.head.end_byte() <= ours.head.start_byte();
            if !in_sequence {
                return false;
            }
            let Some(directive) = opening_directive(&ours.head, source) else {
                return false;
            };
            if opening_directive(&other.head, source) != Some(directive) {
                return false;
            }
            let first = ours.head.start_byte().min(other.head.start_byte());
            let second = ours.head.start_byte().max(other.head.start_byte());
            let names: Vec<&str> = names_in(directive.trim_start_matches('#'))
                .filter(|n| !matches!(*n, "if" | "ifdef" | "ifndef"))
                .collect();
            !source
                .get(first..second)
                .is_none_or(|between| redefines_any(between, &names))
        })
    })
}

/// The arm node itself for an [`EnclosingArm`]: its chain's head, followed
/// through `alternative` as many times as the arm's place.
fn arm_node<'t>(arm: &EnclosingArm<'t>) -> Option<Node<'t>> {
    let mut node = arm.head;
    for _ in 0..arm.index {
        node = node.child_by_field_name("alternative")?;
    }
    Some(node)
}

/// One alternative of an arm's test, an `&&` of terms: the names it requires
/// defined (`defined(A)`, `#ifdef A`) and undefined (`!defined(B)`,
/// `#ifndef B`). `unknown` marks a term read no further (`C > 1`, a bare
/// `X`, whose value and not its definition decides), and `never` a literal
/// `0`.
#[derive(Clone, Debug, Default)]
struct Conjunction<'s> {
    defined: Vec<&'s str>,
    undefined: Vec<&'s str>,
    unknown: bool,
    never: bool,
}

impl Conjunction<'_> {
    /// One name tested, and nothing else.
    fn single_term(&self) -> bool {
        !self.unknown && !self.never && self.defined.len() + self.undefined.len() == 1
    }
}

fn peel_parentheses<'t>(node: &Node<'t>) -> Node<'t> {
    let mut inner = *node;
    while inner.kind() == "parenthesized_expression" {
        match inner.named_child(0) {
            Some(child) => inner = child,
            None => break,
        }
    }
    inner
}

fn operator_is(node: &Node, source: &str, operator: &str) -> bool {
    node.kind() == "binary_expression"
        && node
            .child_by_field_name("operator")
            .and_then(|op| source.get(op.byte_range()))
            == Some(operator)
}

/// Read `node` as terms of one `&&` chain into `out`.
fn read_conjunction<'s>(node: &Node, source: &'s str, out: &mut Conjunction<'s>) {
    let node = peel_parentheses(node);
    let name_of = |defined: &Node| {
        defined
            .named_child(0)
            .and_then(|n| source.get(n.byte_range()))
    };
    match node.kind() {
        "binary_expression" if operator_is(&node, source, "&&") => {
            for side in ["left", "right"] {
                match node.child_by_field_name(side) {
                    Some(operand) => read_conjunction(&operand, source, out),
                    None => out.unknown = true,
                }
            }
        }
        "preproc_defined" => match name_of(&node) {
            Some(name) => out.defined.push(name),
            None => out.unknown = true,
        },
        "unary_expression" => {
            let negated = node
                .child_by_field_name("argument")
                .map(|a| peel_parentheses(&a))
                .filter(|a| a.kind() == "preproc_defined")
                .and_then(|a| name_of(&a));
            let is_not = node
                .child_by_field_name("operator")
                .and_then(|op| source.get(op.byte_range()))
                == Some("!");
            match negated {
                Some(name) if is_not => out.undefined.push(name),
                _ => out.unknown = true,
            }
        }
        "number_literal" => match const_eval::integer_literal_value(&node, source) {
            Some(0) => out.never = true,
            Some(_) => {}
            None => out.unknown = true,
        },
        _ => out.unknown = true,
    }
}

/// Read `node` as alternatives of an `||`, each an `&&` chain.
fn read_disjunction<'s>(node: &Node, source: &'s str, out: &mut Vec<Conjunction<'s>>) {
    let node = peel_parentheses(node);
    if operator_is(&node, source, "||") {
        for side in ["left", "right"] {
            if let Some(operand) = node.child_by_field_name(side) {
                read_disjunction(&operand, source, out);
            }
        }
        return;
    }
    let mut conjunction = Conjunction::default();
    read_conjunction(&node, source, &mut conjunction);
    out.push(conjunction);
}

/// An arm's own test as alternatives; `None` for `#else`, which has none.
fn arm_test<'s>(arm: &Node, source: &'s str) -> Option<Vec<Conjunction<'s>>> {
    match arm.kind() {
        "preproc_ifdef" | "preproc_elifdef" => {
            let negative = arm
                .child(0)
                .and_then(|t| source.get(t.byte_range()))
                .is_some_and(|t| t.contains("ndef"));
            let mut conjunction = Conjunction::default();
            match arm
                .child_by_field_name("name")
                .and_then(|n| source.get(n.byte_range()))
            {
                Some(name) if negative => conjunction.undefined.push(name),
                Some(name) => conjunction.defined.push(name),
                None => conjunction.unknown = true,
            }
            Some(vec![conjunction])
        }
        "preproc_if" | "preproc_elif" => {
            let mut alternatives = Vec::new();
            match arm.child_by_field_name("condition") {
                Some(condition) => read_disjunction(&condition, source, &mut alternatives),
                None => alternatives.push(Conjunction {
                    unknown: true,
                    ..Conjunction::default()
                }),
            }
            Some(alternatives)
        }
        _ => None,
    }
}

/// The arms of the chain opened by `head` before its arm `index`.
fn earlier_arms<'t>(head: Node<'t>, index: u32) -> impl Iterator<Item = (u32, Node<'t>)> {
    std::iter::successors(Some(head), |arm| arm.child_by_field_name("alternative"))
        .take(index as usize)
        .enumerate()
        .map(|(i, arm)| (i as u32, arm))
}

/// What every configuration compiling a node has: the names its enclosing
/// arms require defined or undefined, read off each arm's own test where it
/// is a single alternative, and off each earlier arm of the chain where that
/// arm's every alternative tests one name (so its being false says which).
#[derive(Debug, Default)]
struct Known<'s> {
    defined: Vec<&'s str>,
    undefined: Vec<&'s str>,
}

fn known_at<'s>(at: &Node, source: &'s str) -> Known<'s> {
    let mut known = Known::default();
    for arm in enclosing_arms(at) {
        if let Some(mut test) = arm_node(&arm).and_then(|node| arm_test(&node, source)) {
            if test.len() == 1 {
                let only = test.remove(0);
                known.defined.extend(only.defined);
                known.undefined.extend(only.undefined);
            }
        }
        for (_, earlier) in earlier_arms(arm.head, arm.index) {
            let Some(test) = arm_test(&earlier, source) else {
                continue;
            };
            if test.iter().all(Conjunction::single_term) {
                for term in test {
                    known.undefined.extend(term.defined);
                    known.defined.extend(term.undefined);
                }
            }
        }
    }
    known
}

/// Where the file `#define`s each object-like macro, read once per file: for
/// each definition, the names known defined wherever it runs (each
/// alternative of its arm's test, with every macro the arm defines beside
/// it). A macro defined outside any arm, or `#undef`'d anywhere, has no entry
/// worth reading (`None`).
///
/// What this reads is the file's own text. A macro set on the command line
/// (`-DUNIX`) is defined where none of these definitions runs, so the
/// implication drawn from it holds only for a build that leaves the macro to
/// the file.
#[derive(Debug, Default)]
pub struct MacroDefinitions {
    /// Each definition's place in `arms`, by the macro it defines.
    sites: HashMap<String, Option<Vec<usize>>>,
    /// For each arm holding a definition, the names known defined wherever
    /// it runs. Every definition in one arm knows the same names, so the arm
    /// keeps one list for all of them: a list per definition would hold
    /// every name the arm defines once for each, quadratic in a header that
    /// defines thousands of registers under its include guard.
    arms: Vec<Vec<Vec<String>>>,
    /// Every `#define` and `#undef` some configuration runs, in file order.
    changes: Vec<MacroChange>,
}

/// One `#define` or `#undef` of [`MacroDefinitions`].
#[derive(Debug)]
struct MacroChange {
    name: String,
    /// Where the directive starts.
    at: usize,
    /// `true` for a `#define`, `false` for an `#undef`.
    defines: bool,
    /// The arms around it, as each chain's start and the arm's place.
    arms: Vec<(usize, u32)>,
}

impl MacroChange {
    fn new(name: &str, node: &Node, defines: bool) -> Self {
        Self {
            name: name.to_owned(),
            at: node.start_byte(),
            defines,
            arms: enclosing_arms(node)
                .iter()
                .map(|arm| (arm.head.start_byte(), arm.index))
                .collect(),
        }
    }
}

/// Whether some arm around `node` is one no configuration takes (`#if 0`).
fn under_never_arm(node: &Node, source: &str) -> bool {
    enclosing_arms(node).iter().any(|arm| {
        arm_node(arm)
            .and_then(|node| arm_test(&node, source))
            .is_some_and(|test| test.iter().all(|alternative| alternative.never))
    })
}

impl MacroDefinitions {
    /// Read every `#define` and `#undef` under `root`.
    pub fn collect(root: &Node, source: &str) -> Self {
        let mut sites: HashMap<String, Option<Vec<usize>>> = HashMap::new();
        let mut arms: Vec<Vec<Vec<String>>> = Vec::new();
        // Each arm's place in `arms`, by its node.
        let mut arm_at: HashMap<usize, usize> = HashMap::new();
        let mut changes: Vec<MacroChange> = Vec::new();
        let name_of = |d: &Node| {
            d.child_by_field_name("name")
                .and_then(|n| source.get(n.byte_range()))
        };
        for define in query::find_descendants_of_kind(*root, "preproc_def") {
            let Some(name) = name_of(&define) else {
                continue;
            };
            // A definition no configuration runs (`#if 0`) defines nothing.
            if under_never_arm(&define, source) {
                continue;
            }
            changes.push(MacroChange::new(name, &define, true));
            let arm = define.parent().filter(|p| {
                matches!(
                    p.kind(),
                    "preproc_if"
                        | "preproc_ifdef"
                        | "preproc_elif"
                        | "preproc_elifdef"
                        | "preproc_else"
                )
            });
            let site = arm.map(|arm| {
                *arm_at.entry(arm.id()).or_insert_with(|| {
                    let beside: Vec<String> = (0..arm.named_child_count())
                        .filter_map(|i| arm.named_child(i))
                        .filter(|sibling| sibling.kind() == "preproc_def")
                        .filter_map(|sibling| name_of(&sibling))
                        .map(str::to_owned)
                        .collect();
                    let test =
                        arm_test(&arm, source).unwrap_or_else(|| vec![Conjunction::default()]);
                    let test = test
                        .into_iter()
                        .filter(|alternative| !alternative.never)
                        .map(|alternative| {
                            alternative
                                .defined
                                .iter()
                                .map(|n| (*n).to_owned())
                                .chain(beside.iter().cloned())
                                .collect()
                        })
                        .collect::<Vec<Vec<String>>>();
                    arms.push(test);
                    arms.len() - 1
                })
            });
            let entry = sites
                .entry(name.to_owned())
                .or_insert_with(|| Some(Vec::new()));
            match (entry.as_mut(), site) {
                (Some(list), Some(site)) => list.push(site),
                _ => *entry = None,
            }
        }
        for call in query::find_descendants_of_kind(*root, "preproc_call") {
            let directive = call
                .child_by_field_name("directive")
                .and_then(|d| source.get(d.byte_range()))
                .unwrap_or("");
            if directive.trim() != "#undef" {
                continue;
            }
            let argument = call
                .child_by_field_name("argument")
                .and_then(|a| source.get(a.byte_range()))
                .unwrap_or("");
            if under_never_arm(&call, source) {
                continue;
            }
            if let Some(name) = names_in(argument).next() {
                sites.insert(name.to_owned(), None);
                changes.push(MacroChange::new(name, &call, false));
            }
        }
        for define in query::find_descendants_of_kind(*root, "preproc_function_def") {
            if let Some(name) = name_of(&define) {
                if !under_never_arm(&define, source) {
                    changes.push(MacroChange::new(name, &define, true));
                }
            }
        }
        changes.sort_by_key(|change| change.at);
        Self {
            sites,
            arms,
            changes,
        }
    }

    /// Whether some configuration `#define`s or `#undef`s one of `names` in
    /// the bytes `range`.
    fn changes_in(&self, names: &[&str], range: Range<usize>) -> bool {
        self.changes_within(range)
            .any(|change| names.contains(&change.name.as_str()))
    }

    /// The changes that start in the bytes `range`, in file order.
    fn changes_within(&self, range: Range<usize>) -> impl Iterator<Item = &MacroChange> {
        let first = self
            .changes
            .partition_point(|change| change.at < range.start);
        self.changes[first..]
            .iter()
            .take_while(move |change| change.at < range.end)
    }

    /// Whether every definition of `name` runs only where `test` holds, by
    /// the names known defined there.
    fn only_where(&self, name: &str, test: &[Conjunction]) -> bool {
        let Some(Some(sites)) = self.sites.get(name) else {
            return false;
        };
        !sites.is_empty()
            && sites.iter().all(|&arm| {
                self.arms[arm].iter().all(|known| {
                    test.iter().any(|alternative| {
                        !alternative.unknown
                            && !alternative.never
                            && alternative.undefined.is_empty()
                            && !alternative.defined.is_empty()
                            && alternative
                                .defined
                                .iter()
                                .all(|n| known.iter().any(|k| k == n))
                    })
                })
            })
    }
}

/// Whether `test` holds wherever `known` does: one alternative's every term
/// is known, or a macro known defined is defined by the file only where the
/// test holds.
fn holds(test: &[Conjunction], known: &Known, definitions: &MacroDefinitions) -> bool {
    let direct = test.iter().any(|alternative| {
        !alternative.unknown
            && !alternative.never
            && alternative
                .defined
                .iter()
                .all(|n| known.defined.contains(n))
            && alternative
                .undefined
                .iter()
                .all(|n| known.undefined.contains(n))
    });
    direct
        || known
            .defined
            .iter()
            .any(|name| definitions.only_where(name, test))
}

/// Whether `test` is false wherever `known` holds: every alternative has a
/// term known false, or is a literal `0`.
fn fails(test: &[Conjunction], known: &Known) -> bool {
    test.iter().all(|alternative| {
        alternative.never
            || alternative
                .defined
                .iter()
                .any(|n| known.undefined.contains(n))
            || alternative
                .undefined
                .iter()
                .any(|n| known.defined.contains(n))
    })
}

/// How the configurations compiling an access stand to a declaration, as
/// [`arms_reaching`] reads the tests of the arms around the declaration.
#[derive(Debug)]
pub enum Reach<'t> {
    /// No configuration compiling the access compiles the declaration: an
    /// arm around it has its test false there, or an earlier arm of its
    /// chain has its test hold there, and a chain takes its first true arm.
    Never,
    /// Neither shown: some arm's test is not shown to hold or to fail.
    Unshown,
    /// Every arm around the declaration has its test hold. The earlier arms
    /// of those chains not shown false come with it, as `(head, index)`
    /// pairs: empty means the declaration is compiled wherever the access
    /// is, and an arm left over means a build compiling the access may take
    /// that arm instead.
    Through(Vec<EnclosingArm<'t>>),
}

/// Whether every configuration compiling `at` compiles `of` as well, as far
/// as the tests of the arms around `of` show. Each such arm must have its own
/// test hold wherever `at` compiles (an `#else` has none), and every earlier
/// arm of its chain must be false there, since a chain takes its first true
/// arm only.
///
/// A test holds where the arms around `at` require each name of one of its
/// alternatives (`defined(A) || defined(B)`, `#ifdef A`, `!defined(C)`), or
/// require a macro the file defines only where the test holds (see
/// [`MacroDefinitions`]). An earlier arm is false where they require a name
/// it tests the other way in each alternative, or it is `#if 0`.
///
/// The arms around `of` are tested where their directives are, and so are
/// the arms around `at`, so the two say nothing of each other where some
/// configuration `#define`s or `#undef`s a name those arms test after the
/// first of those directives and before the later of `of` and `at`: that is
/// [`Reach::Unshown`]. A chain around both is tested once for both, so its
/// own directive starts no such span. It does where a name it tests is one
/// the other arms test too, since what it says of that name is then compared
/// with what they say; an include guard's `#define` of its own name changes
/// nothing.
pub fn arms_reaching<'t>(
    of: &Node<'t>,
    at: &Node,
    source: &str,
    definitions: &MacroDefinitions,
) -> Reach<'t> {
    let around = enclosing_arms(of);
    let around_at = enclosing_arms(at);
    let in_both = |arm: &EnclosingArm| {
        around_at
            .iter()
            .any(|other| other.head.id() == arm.head.id())
    };
    let own: Vec<&EnclosingArm> = around
        .iter()
        .filter(|arm| !in_both(arm))
        .chain(
            around_at
                .iter()
                .filter(|arm| !around.iter().any(|ours| ours.head.id() == arm.head.id())),
        )
        .collect();
    let tested: Vec<&str> = own
        .iter()
        .flat_map(|arm| chain_condition_names(&arm.head, source))
        .collect();
    let end = of.start_byte().max(at.start_byte());
    let start = own
        .iter()
        .map(|arm| arm.head.start_byte())
        .chain([of.start_byte(), at.start_byte()])
        .min()
        .unwrap_or(0);
    if definitions.changes_in(&tested, start..end) {
        return Reach::Unshown;
    }
    // A name a shared chain tests may have changed since, ahead of every
    // arm only one side is in. Where its last change runs wherever that
    // chain's arm does, that change says what both sides see of it.
    let shared: Vec<(usize, u32)> = around
        .iter()
        .filter(|arm| in_both(arm))
        .map(|arm| (arm.head.start_byte(), arm.index))
        .collect();
    let mut settled: Vec<(&str, bool)> = Vec::new();
    for arm in around.iter().filter(|arm| in_both(arm)) {
        for name in chain_condition_names(&arm.head, source) {
            if !tested.contains(&name) || settled.iter().any(|(n, _)| *n == name) {
                continue;
            }
            let Some(last) = definitions
                .changes_within(arm.head.start_byte()..end)
                .filter(|change| change.name == name)
                .last()
            else {
                continue;
            };
            if !last.arms.iter().all(|place| shared.contains(place)) {
                return Reach::Unshown;
            }
            settled.push((name, last.defines));
        }
    }
    let mut known = known_at(at, source);
    for (name, defined) in settled {
        known.defined.retain(|n| *n != name);
        known.undefined.retain(|n| *n != name);
        if defined {
            known.defined.push(name);
        } else {
            known.undefined.push(name);
        }
    }
    let mut open = Vec::new();
    let mut shown = true;
    // An arm around both sides is taken wherever `at` is compiled.
    let own_arms: Vec<EnclosingArm> = around.iter().filter(|arm| !in_both(arm)).copied().collect();
    for arm in own_arms {
        let Some(node) = arm_node(&arm) else {
            return Reach::Unshown;
        };
        if let Some(test) = arm_test(&node, source) {
            if fails(&test, &known) {
                return Reach::Never;
            }
            shown &= holds(&test, &known, definitions);
        }
        for (index, earlier) in earlier_arms(arm.head, arm.index) {
            let Some(test) = arm_test(&earlier, source) else {
                continue;
            };
            if holds(&test, &known, definitions) {
                return Reach::Never;
            }
            if !fails(&test, &known) {
                open.push(EnclosingArm {
                    head: arm.head,
                    index,
                });
            }
        }
    }
    if shown {
        Reach::Through(open)
    } else {
        Reach::Unshown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::c_language;

    fn arms_of(source: &str) -> PreprocArms {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&c_language()).unwrap();
        let tree = parser.parse(source, None).unwrap();
        PreprocArms::collect(&tree.root_node())
    }

    fn at(source: &str, needle: &str) -> usize {
        source.find(needle).expect("needle present in fixture")
    }

    /// `never_compile_together` of the identifiers `a` and `b` in `source`.
    fn apart(source: &str) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&c_language()).unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let node = |needle: &str| {
            let at = at(source, needle);
            root.descendant_for_byte_range(at, at + 1).unwrap()
        };
        never_compile_together(&node("int a"), &node("int b"), source)
    }

    /// `arms_reaching` of `int a` at `int b` in `source`: `Some(n)` with the
    /// number of earlier arms left open.
    fn reach(source: &str) -> Option<usize> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&c_language()).unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let node = |needle: &str| {
            let at = at(source, needle);
            root.descendant_for_byte_range(at, at + 1).unwrap()
        };
        let definitions = MacroDefinitions::collect(&root, source);
        match arms_reaching(&node("int a"), &node("int b"), source, &definitions) {
            Reach::Through(open) => Some(open.len()),
            Reach::Never | Reach::Unshown => None,
        }
    }

    fn taken(source: &str) -> bool {
        reach(source) == Some(0)
    }

    /// Whether `arms_reaching` of `int a` at `int b` is `Reach::Never`.
    fn never_reached(source: &str) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&c_language()).unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let node = |needle: &str| {
            let at = at(source, needle);
            root.descendant_for_byte_range(at, at + 1).unwrap()
        };
        let definitions = MacroDefinitions::collect(&root, source);
        matches!(
            arms_reaching(&node("int a"), &node("int b"), source, &definitions),
            Reach::Never
        )
    }

    #[test]
    fn an_arm_behind_an_earlier_arm_taken_at_the_access_is_never_reached() {
        let chain = "#if defined(A)\nint x;\n#elif defined(B)\nint y;\n#else\nint a;\n#endif\n";
        assert!(never_reached(&format!("{chain}#ifdef B\nint b;\n#endif\n")));
        assert!(never_reached(&format!("{chain}#ifdef A\nint b;\n#endif\n")));
        assert!(!never_reached(&format!(
            "{chain}#ifdef C\nint b;\n#endif\n"
        )));
        assert_eq!(
            reach(&format!("{chain}#ifdef C\nint b;\n#endif\n")),
            Some(2)
        );
        // An arm whose own test is false at the access is never reached.
        assert!(never_reached(
            "#ifdef A\nint a;\n#endif\n#ifndef A\nint b;\n#endif\n"
        ));
    }

    #[test]
    fn a_tested_name_redefined_between_declaration_and_access_decides_nothing() {
        let decl = "#ifndef A\nint x;\n#else\nint a;\n#endif\n";
        let access = "#ifdef A\nint b;\n#endif\n";
        assert!(taken(&format!("{decl}{access}")));
        for change in ["#define A\n", "#undef A\n"] {
            let source = format!("{decl}{change}{access}");
            assert_eq!(reach(&source), None);
            assert!(!never_reached(&source));
        }
        // Nor where the change sits in the declaration's own arm, ahead of it.
        assert_eq!(
            reach(&format!(
                "#ifndef A\n#define A\nint x;\n#else\nint a;\n#endif\n{access}"
            )),
            None
        );
        // Or between the access's own arm and the declaration, inside it.
        assert_eq!(
            reach("#ifdef A\n#undef A\n#ifdef A\nint a;\n#endif\nint b;\n#endif\n"),
            None
        );
        // An include guard's own name is not one the arms around `a` test.
        assert!(taken(&format!(
            "#ifndef H\n#define H\n{decl}{access}#endif\n"
        )));
        // A change no build runs changes nothing.
        assert!(taken(&format!("{decl}#if 0\n#undef A\n#endif\n{access}")));
        // A name the arms around the declaration do not test changes nothing.
        assert!(taken(&format!("{decl}#define Q\n{access}")));
    }

    #[test]
    fn a_guard_s_own_definition_settles_its_name_for_both_sides() {
        let guarded = |body: &str| format!("#ifndef H\n#define H\n{body}#endif\n");
        assert!(taken(&guarded(
            "#ifdef H\nint a;\n#else\nint x;\n#endif\n#if defined(H) && defined(H)\nint b;\n#endif\n"
        )));
        assert!(never_reached(&guarded(
            "#ifdef H\nint x;\n#else\nint a;\n#endif\n#if defined(H) && defined(H)\nint b;\n#endif\n"
        )));
        assert!(taken(&guarded(
            "#if defined(H) && defined(W)\nint a;\n#else\nint x;\n#endif\n#if defined(W)\nint b;\n#endif\n"
        )));
        // A change inside an arm only one side is in settles nothing.
        assert_eq!(
            reach(&guarded(
                "#ifdef Q\n#undef H\n#endif\n#ifdef H\nint a;\n#endif\n#ifdef H\nint b;\n#endif\n"
            )),
            None
        );
        // The #undef inside the access's own arm, ahead of the struct.
        assert!(never_reached(
            "#ifdef A\n#undef A\n#ifdef A\nint a;\n#endif\nint b;\n#endif\n"
        ));
    }

    #[test]
    fn a_zero_in_any_base_is_never_true() {
        for zero in ["0", "0x0", "0b0", "00", "0UL"] {
            assert_eq!(
                reach(&format!(
                    "#if {zero}\nint x;\n#elif defined(B)\nint a;\n#endif\n#ifdef B\nint b;\n#endif\n"
                )),
                Some(0),
                "{zero}"
            );
        }
    }

    #[test]
    fn a_definition_no_build_runs_vouches_for_nothing() {
        let decl = "#ifdef A\nint a;\n#endif\n";
        let use_u = "#ifdef U\nint b;\n#endif\n";
        assert!(!taken(&format!("#if 0\n#define U\n#endif\n{decl}{use_u}")));
        assert!(!taken(&format!(
            "#if 0\n#ifdef A\n#define U\n#endif\n#endif\n{decl}{use_u}"
        )));
        assert!(taken(&format!(
            "#ifdef A\n#define U\n#endif\n{decl}{use_u}"
        )));
    }

    #[test]
    fn an_arm_is_taken_where_its_test_is_required() {
        let decl = "#if defined(A) || defined(B)\nint a;\n#endif\n";
        assert!(taken(&format!("{decl}#ifdef A\nint b;\n#endif\n")));
        assert!(taken(&format!(
            "{decl}#if defined(B) && C\nint b;\n#endif\n"
        )));
        assert!(!taken(&format!("{decl}#ifdef C\nint b;\n#endif\n")));
        assert!(!taken(&format!("{decl}int b;\n")));
        assert!(!taken(&format!("{decl}#if A || C\nint b;\n#endif\n")));
        // A bare name is tested by its value, not by its being defined.
        assert!(!taken("#if A\nint a;\n#endif\n#ifdef A\nint b;\n#endif\n"));
        assert!(taken(
            "#ifndef A\nint a;\n#endif\n#if !defined(A)\nint b;\n#endif\n"
        ));
        assert!(!taken(
            "#ifdef A\nint x;\n#else\nint a;\n#endif\n#ifdef A\nint b;\n#endif\n"
        ));
    }

    #[test]
    fn a_later_arm_is_taken_only_where_every_earlier_arm_is_false() {
        let chain = "#if defined(A)\nint x;\n#elif defined(B)\nint a;\n#endif\n";
        // Under B alone, A may be defined too, and the first arm is taken.
        assert_eq!(
            reach(&format!("{chain}#ifdef B\nint b;\n#endif\n")),
            Some(1)
        );
        assert_eq!(
            reach(&format!(
                "{chain}#if defined(B) && !defined(A)\nint b;\n#endif\n"
            )),
            Some(0)
        );
        assert_eq!(
            reach("#if 0\nint x;\n#elif defined(B)\nint a;\n#endif\n#ifdef B\nint b;\n#endif\n"),
            Some(0)
        );
        // An `#else` is taken where every earlier test is false.
        assert_eq!(
            reach("#ifndef A\nint x;\n#else\nint a;\n#endif\n#ifdef A\nint b;\n#endif\n"),
            Some(0)
        );
        assert_eq!(
            reach("#ifndef A\nint x;\n#else\nint a;\n#endif\n#ifdef B\nint b;\n#endif\n"),
            Some(1)
        );
    }

    #[test]
    fn every_arm_around_a_declaration_must_be_taken() {
        let nested = "#ifndef A\nint x;\n#else\n#ifdef B\nint a;\n#endif\n#endif\n";
        assert_eq!(
            reach(&format!("{nested}#ifdef B\nint b;\n#endif\n")),
            Some(1)
        );
        assert_eq!(
            reach(&format!(
                "{nested}#if defined(A) && defined(B)\nint b;\n#endif\n"
            )),
            Some(0)
        );
        assert_eq!(reach(&format!("{nested}#ifdef A\nint b;\n#endif\n")), None);
    }

    #[test]
    fn an_arm_is_taken_through_a_macro_defined_only_under_its_test() {
        let decl = "#if defined(A) || defined(B)\nint a;\n#endif\n";
        let use_u = "#ifdef U\nint b;\n#endif\n";
        assert!(taken(&format!(
            "#ifdef A\n#define U\n#endif\n#if defined(B)\n#define U\n#endif\n{decl}{use_u}"
        )));
        assert!(taken(&format!(
            "#if !defined(Z)\n#define A\n#define U\n#endif\n{decl}{use_u}"
        )));
        assert!(taken(&format!(
            "#if defined(A) || defined(B)\n#define U\n#endif\n{decl}{use_u}"
        )));
        assert!(!taken(&format!(
            "#ifdef A\n#define U\n#endif\n#define U\n{decl}{use_u}"
        )));
        assert!(!taken(&format!(
            "#ifdef A\n#define U\n#endif\n#undef U\n{decl}{use_u}"
        )));
        assert!(!taken(&format!(
            "#ifdef C\n#define U\n#endif\n{decl}{use_u}"
        )));
        assert!(!taken(&format!("{decl}{use_u}")));
    }

    #[test]
    fn arms_of_one_chain_never_compile_together() {
        assert!(apart("#if X\nint a;\n#else\nint b;\n#endif\n"));
        assert!(apart("#if X\nint a;\n#elif Y\nint b;\n#endif\n"));
        assert!(!apart("#if X\nint a;\nint b;\n#endif\n"));
    }

    #[test]
    fn a_repeated_condition_is_read_as_one_chain() {
        assert!(apart(
            "#if X\nint a;\n#else\nint c;\n#endif\n#if X\nint d;\n#else\nint b;\n#endif\n"
        ));
        assert!(!apart(
            "#if X\nint a;\n#else\nint c;\n#endif\n#if X\nint b;\n#else\nint d;\n#endif\n"
        ));
        assert!(!apart(
            "#if X\nint a;\n#else\nint c;\n#endif\n#if Y\nint d;\n#else\nint b;\n#endif\n"
        ));
        // Past the opening arm in both: `#elif`s of unknown relation.
        assert!(!apart(
            "#if X\n#elif Y\nint a;\n#endif\n#if X\n#elif Z\nint b;\n#endif\n"
        ));
        // One chain inside the other's opening arm is not a second asking.
        assert!(!apart(
            "#if X\nint a;\n#if X\n#else\nint b;\n#endif\n#endif\n"
        ));
    }

    #[test]
    fn a_macro_redefined_between_two_chains_splits_nothing() {
        assert!(!apart(
            "#if X\nint a;\n#endif\n#undef X\n#if X\n#else\nint b;\n#endif\n"
        ));
        assert!(!apart(
            "#if X\nint a;\n#endif\n#define X 0\n#if X\n#else\nint b;\n#endif\n"
        ));
        // An include guard defines its own name inside the first chain.
        assert!(!apart(
            "#ifndef X\n#define X\nint a;\n#endif\n#ifndef X\n#else\nint b;\n#endif\n"
        ));
        // Every name of a compound condition counts; another name changes nothing.
        assert!(!apart(
            "#if X && Y\nint a;\n#endif\n#define Y 0\n#if X && Y\n#else\nint b;\n#endif\n"
        ));
        assert!(apart(
            "#if X\nint a;\n#endif\n#define Z 0\n#if X\n#else\nint b;\n#endif\n"
        ));
    }

    #[test]
    fn a_chain_reads_the_names_of_every_arm() {
        let source = "#if X > 1 && defined(Y)\n#elif Z\n#else\n#endif\n";
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&c_language()).unwrap();
        let tree = parser.parse(source, None).unwrap();
        let head = tree.root_node().named_child(0).unwrap();
        assert_eq!(chain_condition_names(&head, source), ["X", "Y", "Z"]);
    }

    #[test]
    fn chains_read_one_macro_unless_it_changes_between_them() {
        let read = |source: &str| {
            let mut parser = tree_sitter::Parser::new();
            parser.set_language(&c_language()).unwrap();
            let tree = parser.parse(source, None).unwrap();
            let heads = query::find_descendants_of_kinds(
                tree.root_node(),
                &["preproc_if", "preproc_ifdef"],
            );
            chains_read_one_macro(&heads[0], &heads[1], source)
        };
        assert!(read("#ifdef X\n#endif\n#if defined(X) && Y\n#endif\n"));
        assert!(!read("#ifdef X\n#endif\n#ifdef Y\n#endif\n"));
        assert!(!read("#ifdef X\n#endif\n#undef X\n#ifdef X\n#endif\n"));
    }

    #[test]
    fn outside_every_arm_compiles_with_any() {
        assert!(!apart("int a;\n#if X\nint b;\n#endif\n"));
    }

    #[test]
    fn two_arms_of_one_ifdef_are_exclusive() {
        let source = "void f(void)\n{\n#ifdef A\n\tint x = 1;\n#else\n\tint y = 2;\n#endif\n}\n";
        let arms = arms_of(source);
        assert!(arms.exclusive(at(source, "int x"), at(source, "int y")));
    }

    #[test]
    fn one_arm_is_not_exclusive_with_itself() {
        let source = "void f(void)\n{\n#ifdef A\n\tint x = 1;\n\tint z = x;\n#else\n\tint y = 2;\n#endif\n}\n";
        let arms = arms_of(source);
        assert!(!arms.exclusive(at(source, "int x"), at(source, "int z")));
    }

    #[test]
    fn code_outside_the_chain_coexists_with_both_arms() {
        let source = "void f(void)\n{\n\tint w = 0;\n#ifdef A\n\tint x = 1;\n#else\n\tint y = 2;\n#endif\n}\n";
        let arms = arms_of(source);
        assert!(!arms.exclusive(at(source, "int w"), at(source, "int x")));
        assert!(!arms.exclusive(at(source, "int w"), at(source, "int y")));
    }

    #[test]
    fn an_elif_arm_is_exclusive_with_both_of_its_neighbours() {
        let source = "void f(void)\n{\n#if A\n\tint x = 1;\n#elif B\n\tint y = 2;\n#else\n\tint z = 3;\n#endif\n}\n";
        let arms = arms_of(source);
        assert!(arms.exclusive(at(source, "int x"), at(source, "int y")));
        assert!(arms.exclusive(at(source, "int y"), at(source, "int z")));
        assert!(arms.exclusive(at(source, "int x"), at(source, "int z")));
    }

    #[test]
    fn a_chain_with_no_else_never_separates_anything() {
        let source = "void f(void)\n{\n#ifdef A\n\tint x = 1;\n#endif\n\tint y = 2;\n}\n";
        let arms = arms_of(source);
        assert!(!arms.exclusive(at(source, "int x"), at(source, "int y")));
    }

    #[test]
    fn code_after_the_last_endif_coexists_with_both_arms() {
        let source = "void f(void)\n{\n#ifdef A\n\tint x = 1;\n#else\n\tint y = 2;\n#endif\n\tint w = 0;\n}\n";
        let arms = arms_of(source);
        assert!(!arms.exclusive(at(source, "int w"), at(source, "int x")));
        assert!(!arms.exclusive(at(source, "int w"), at(source, "int y")));
    }

    #[test]
    fn two_sequential_chains_do_not_separate_their_first_arms() {
        let source = concat!(
            "void f(void)\n{\n#ifdef A\n\tint x = 1;\n#else\n\tint p = 0;\n#endif\n",
            "#ifdef B\n\tint y = 2;\n#else\n\tint q = 0;\n#endif\n}\n"
        );
        let arms = arms_of(source);
        assert!(!arms.exclusive(at(source, "int x"), at(source, "int y")));
        assert!(arms.exclusive(at(source, "int x"), at(source, "int p")));
        assert!(arms.exclusive(at(source, "int y"), at(source, "int q")));
    }

    #[test]
    fn a_nested_chain_splits_within_an_arm() {
        let source = concat!(
            "void f(void)\n{\n#ifdef A\n",
            "#ifdef B\n\tint x = 1;\n#else\n\tint y = 2;\n#endif\n",
            "#else\n\tint z = 3;\n#endif\n}\n"
        );
        let arms = arms_of(source);
        assert!(arms.exclusive(at(source, "int x"), at(source, "int y")));
        assert!(arms.exclusive(at(source, "int x"), at(source, "int z")));
        assert!(arms.exclusive(at(source, "int y"), at(source, "int z")));
    }

    /// A header defining `n` registers under its include guard.
    fn register_header(n: usize) -> String {
        let mut source = String::from("#ifndef REGS_H\n#define REGS_H\n");
        for i in 0..n {
            source.push_str(&format!("#define REG_{i} (0x{i:x}u)\n"));
        }
        source.push_str("#endif\n");
        source
    }

    /// The definitions in one arm share the arm's list of names known
    /// defined, so what is read grows with the arm, not with its square.
    #[test]
    fn the_definitions_in_one_arm_share_its_known_names() {
        let source = register_header(50);
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&c_language()).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let definitions = MacroDefinitions::collect(&tree.root_node(), &source);
        assert_eq!(definitions.arms.len(), 1);
        for i in 0..50 {
            assert_eq!(definitions.sites[&format!("REG_{i}")], Some(vec![0]));
        }
        assert!(!definitions.arms[0].is_empty());
        assert!(definitions.arms[0]
            .iter()
            .all(|known| (0..50).all(|i| known.contains(&format!("REG_{i}")))));
    }

    /// Reading the definitions of a header eight times longer takes about
    /// eight times as long. How it times is
    /// [`crate::analyze::scaling_check`].
    #[test]
    fn reading_definitions_scales_linearly_with_the_arm() {
        let check = crate::analyze::scaling_check::costs_under(
            &register_header(500),
            &register_header(4000),
            crate::analyze::scaling_check::LINEAR_BOUND,
            |source| {
                let mut parser = tree_sitter::Parser::new();
                parser.set_language(&c_language()).unwrap();
                let tree = parser.parse(source, None).unwrap();
                std::hint::black_box(MacroDefinitions::collect(&tree.root_node(), source));
            },
        );
        if let Err(times) = check {
            panic!("8x the input: {times}");
        }
    }
}
