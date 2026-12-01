//! Whether a guard already evaluated at a `strcpy(dst, src)` proves the copy
//! fits: `if (strlen(src) < sizeof(dst)) strcpy(dst, src);`, or
//! `if (strlen(src) >= sizeof dst) return; strcpy(dst, src);`.
//!
//! The copy writes `strlen(src) + 1` bytes, so a condition known to hold at
//! the call that gives `strlen(src) + 1 <= sizeof(dst)` rules the overflow
//! out. Read only from the AST and only by resolved declaration (ADR-0006):
//!
//! * the guard is one of [`guard_dominance::dominating_conditions_with_branches`]
//!   with the branch the call needs pinned down, a conjunct of it on the true
//!   branch (`a && b`) or a disjunct on the false branch (`if (a || b)
//!   return;`), with `!` read as the negation it is;
//! * its operands are `strlen(x)` and `sizeof(y)` / `sizeof y`, each possibly
//!   offset by an integer literal (`strlen(x) + 1 <= sizeof y`,
//!   `strlen(x) <= sizeof(y) - 1`), and the off-by-one forms
//!   (`strlen(x) <= sizeof y`) prove nothing;
//! * `x` names the object the call's source names, and `y` the object its
//!   destination names, which is an array declared in a `declaration` -- an
//!   array parameter is a pointer, whose `sizeof` says nothing about the
//!   buffer;
//! * nothing between the guard and the call may change either one: an
//!   assignment or `++`/`--` whose operand is rooted at one of them, `&` of
//!   one, or any call other than `strlen` (a callee may write through an
//!   argument or through an alias of a global).
//!
//! Not modelled: a write through a pointer that aliases the source (`p =
//! src; ...; *p = c;`) between the guard and the copy.

use super::ast_utils::{self, get_node_text};
use super::guard_dominance;
use super::nonzero_facts::Between;
use lang_parsing_substrate::query;
use tree_sitter::Node;

/// True when `call`, a `strcpy(dst, src)` call expression, is governed by a
/// guard proving `strlen(src) + 1 <= sizeof(dst)` for the same two objects,
/// with neither of them changed between the guard and the call.
pub fn strcpy_fits_by_length_guard(call: &Node, source: &str) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let operands: Vec<Node> = args.named_children(&mut cursor).collect();
    let [dst, src] = operands.as_slice() else {
        return false;
    };
    let dst = guard_dominance::strip_arg_wrappers(dst);
    let src = guard_dominance::strip_arg_wrappers(src);
    let (Some(dst_decl), Some(src_decl)) =
        (declarator_id(&dst, source), declarator_id(&src, source))
    else {
        return false;
    };
    if !is_array_object(&dst, source) {
        return false;
    }
    let objects = Objects {
        dst: dst_decl,
        src: src_decl,
    };
    guard_dominance::dominating_conditions_with_branches(call)
        .into_iter()
        .any(|(cond, branch)| {
            branch.is_some_and(|truth| proves_fit(&cond, truth, &objects, source))
                && !touched_between(&cond, call, &objects, source)
        })
}

/// The declarations the destination and source names resolve to at the call.
struct Objects {
    dst: usize,
    src: usize,
}

/// The id of the declarator `node`, an identifier, resolves to.
fn declarator_id(node: &Node, source: &str) -> Option<usize> {
    if !matches!(node.kind(), "identifier" | "type_identifier") {
        return None;
    }
    let name = get_node_text(node, source);
    ast_utils::resolve_identifier_declarator(node, name, source).map(|(_, d)| d.id())
}

/// Whether the identifier `node` names an array object, so `sizeof` of it is
/// the buffer's size: declared with an array declarator in a `declaration`,
/// not a parameter (which is adjusted to a pointer).
fn is_array_object(node: &Node, source: &str) -> bool {
    let name = get_node_text(node, source);
    ast_utils::resolve_identifier_declarator(node, name, source).is_some_and(
        |(decl, declarator)| decl.kind() == "declaration" && array_binds_name(&declarator),
    )
}

/// Whether the declarator's derivation applied to the name is an array:
/// `buf[16]` or `buf[16] = "x"`, not `*bufs[4]` (an array of pointers, whose
/// `sizeof` is not a string's room) or `(*p)[16]` (a pointer to an array).
fn array_binds_name(declarator: &Node) -> bool {
    let mut d = *declarator;
    if d.kind() == "init_declarator" {
        match d.child_by_field_name("declarator") {
            Some(inner) => d = inner,
            None => return false,
        }
    }
    d.kind() == "array_declarator"
        && d.child_by_field_name("declarator")
            .is_some_and(|inner| inner.kind() == "identifier")
}

/// Whether `cond`, known to have evaluated to `truth` at the call, gives
/// `strlen(src) + 1 <= sizeof(dst)`.
fn proves_fit(cond: &Node, truth: bool, objects: &Objects, source: &str) -> bool {
    let cond = guard_dominance::strip_arg_wrappers(cond);
    match cond.kind() {
        "unary_expression" => {
            let is_not = cond
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "!");
            is_not
                && cond
                    .child_by_field_name("argument")
                    .is_some_and(|arg| proves_fit(&arg, !truth, objects, source))
        }
        "binary_expression" => {
            let (Some(left), Some(op), Some(right)) = (
                cond.child_by_field_name("left"),
                cond.child_by_field_name("operator"),
                cond.child_by_field_name("right"),
            ) else {
                return false;
            };
            match (op.kind(), truth) {
                ("&&", true) | ("||", false) => {
                    proves_fit(&left, truth, objects, source)
                        || proves_fit(&right, truth, objects, source)
                }
                ("<" | "<=" | ">" | ">=", _) => {
                    comparison_proves_fit(&left, op.kind(), &right, truth, objects, source)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// One operand of a guard: which of the two lengths it is, plus a literal
/// offset.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Base {
    /// `strlen` of the source.
    Length,
    /// `sizeof` of the destination.
    Room,
}

/// Whether `left op right`, evaluated to `truth`, gives
/// `strlen(src) + 1 <= sizeof(dst)`.
fn comparison_proves_fit(
    left: &Node,
    op: &str,
    right: &Node,
    truth: bool,
    objects: &Objects,
    source: &str,
) -> bool {
    let (Some((lb, lo)), Some((rb, ro))) =
        (term(left, objects, source), term(right, objects, source))
    else {
        return false;
    };
    // Put the length on the left: `sizeof y > strlen(x)` is `strlen(x) < sizeof y`.
    let (op, a, c) = match (lb, rb) {
        (Base::Length, Base::Room) => (op, lo, ro),
        (Base::Room, Base::Length) => (mirror(op), ro, lo),
        _ => return false,
    };
    // The relation that holds at the call: the comparison, or its negation.
    let holds = if truth { op } else { negate(op) };
    // strlen + a  holds  sizeof + c. The copy needs strlen + 1 <= sizeof.
    match holds {
        // strlen + 1 <= sizeof + (c - a)
        "<" => c - a <= 0,
        // strlen + 1 <= sizeof + (c - a) + 1
        "<=" => c - a <= -1,
        _ => false,
    }
}

fn mirror(op: &str) -> &'static str {
    match op {
        "<" => ">",
        "<=" => ">=",
        ">" => "<",
        _ => "<=",
    }
}

fn negate(op: &str) -> &'static str {
    match op {
        "<" => ">=",
        "<=" => ">",
        ">" => "<=",
        _ => "<",
    }
}

/// `strlen(src)` or `sizeof(dst)` plus an integer literal: `strlen(s) + 1`,
/// `1 + strlen(s)`, `sizeof buf - 1`.
fn term(node: &Node, objects: &Objects, source: &str) -> Option<(Base, i64)> {
    let node = strip_parens(node);
    if node.kind() == "binary_expression" {
        let left = node.child_by_field_name("left")?;
        let right = node.child_by_field_name("right")?;
        let op = node.child_by_field_name("operator")?;
        return match op.kind() {
            "+" => {
                if let Some(k) = integer_literal(&right, source) {
                    term(&left, objects, source).and_then(|(b, o)| Some((b, o.checked_add(k)?)))
                } else {
                    let k = integer_literal(&left, source)?;
                    term(&right, objects, source).and_then(|(b, o)| Some((b, o.checked_add(k)?)))
                }
            }
            "-" => {
                let k = integer_literal(&right, source)?;
                term(&left, objects, source).and_then(|(b, o)| Some((b, o.checked_sub(k)?)))
            }
            _ => None,
        };
    }
    if is_strlen_of(&node, objects.src, source) {
        return Some((Base::Length, 0));
    }
    if is_sizeof_of(&node, objects.dst, source) {
        return Some((Base::Room, 0));
    }
    None
}

/// `strlen(x)` where `x` resolves to the declarator `src`.
fn is_strlen_of(node: &Node, src: usize, source: &str) -> bool {
    if node.kind() != "call_expression" {
        return false;
    }
    let callee_is_strlen = node
        .child_by_field_name("function")
        .is_some_and(|f| f.kind() == "identifier" && get_node_text(&f, source) == "strlen");
    if !callee_is_strlen {
        return false;
    }
    let Some(args) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let operands: Vec<Node> = args.named_children(&mut cursor).collect();
    let [arg] = operands.as_slice() else {
        return false;
    };
    declarator_id(&guard_dominance::strip_arg_wrappers(arg), source) == Some(src)
}

/// `sizeof(y)` or `sizeof y` where `y` resolves to the declarator `dst`.
/// `sizeof(y)` may parse as a type name; the name is resolved the same way.
fn is_sizeof_of(node: &Node, dst: usize, source: &str) -> bool {
    if node.kind() != "sizeof_expression" {
        return false;
    }
    let operand = if let Some(value) = node.child_by_field_name("value") {
        strip_parens(&value)
    } else if let Some(ty) = node.child_by_field_name("type") {
        // `sizeof(dst)` read as a type descriptor holding one type_identifier.
        let mut cursor = ty.walk();
        let parts: Vec<Node> = ty.named_children(&mut cursor).collect();
        match parts.as_slice() {
            [only]
                if only.kind() == "type_identifier"
                    && ty.child_by_field_name("declarator").is_none() =>
            {
                *only
            }
            _ => return false,
        }
    } else {
        return false;
    };
    declarator_id(&operand, source) == Some(dst)
}

fn strip_parens<'a>(node: &Node<'a>) -> Node<'a> {
    let mut n = *node;
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(inner) => n = inner,
            None => break,
        }
    }
    n
}

/// A decimal, hex or octal integer literal, suffixes allowed.
fn integer_literal(node: &Node, source: &str) -> Option<i64> {
    let node = strip_parens(node);
    if node.kind() != "number_literal" {
        return None;
    }
    let text = get_node_text(&node, source)
        .trim()
        .trim_end_matches(['u', 'U', 'l', 'L'])
        .to_ascii_lowercase();
    if let Some(hex) = text.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else if text.len() > 1 && text.starts_with('0') {
        i64::from_str_radix(&text[1..], 8).ok()
    } else {
        text.parse::<i64>().ok()
    }
}

/// Whether anything between `cond` and `call` may change the source or the
/// destination: a write rooted at one of them, its address taken, or a call
/// other than `strlen`.
fn touched_between(cond: &Node, call: &Node, objects: &Objects, source: &str) -> bool {
    let Some(func) = ast_utils::find_containing_function(call) else {
        return true;
    };
    let between = Between::new(cond, call, source);
    let rooted_at_object = |operand: Option<Node>| {
        operand.is_some_and(|op| {
            root_identifier(&op).is_some_and(|id| {
                let d = declarator_id(&id, source);
                d == Some(objects.src) || d == Some(objects.dst)
            })
        })
    };
    query::find_first_descendant(func, |n| {
        between.holds(&n)
            && match n.kind() {
                "assignment_expression" => rooted_at_object(n.child_by_field_name("left")),
                "update_expression" => rooted_at_object(n.child_by_field_name("argument")),
                "pointer_expression" => {
                    n.child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "&")
                        && rooted_at_object(n.child_by_field_name("argument"))
                }
                "call_expression" => !n.child_by_field_name("function").is_some_and(|f| {
                    f.kind() == "identifier" && get_node_text(&f, source) == "strlen"
                }),
                _ => false,
            }
    })
    .is_some()
}

/// The identifier an lvalue is rooted at: `buf` for `buf`, `buf[i]`,
/// `*buf`, `buf.f`, `(buf)`, `(char *)buf`.
fn root_identifier<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    let mut n = guard_dominance::strip_arg_wrappers(node);
    loop {
        let next = match n.kind() {
            "identifier" => return Some(n),
            "subscript_expression" => n.child_by_field_name("argument"),
            "field_expression" => n.child_by_field_name("argument"),
            "pointer_expression" => n.child_by_field_name("argument"),
            _ => return None,
        }?;
        n = guard_dominance::strip_arg_wrappers(&next);
    }
}
