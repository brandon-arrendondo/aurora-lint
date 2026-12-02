// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! A string terminator store, `d[x] = '\0'`: the write that ends a string
//! in a character array. The CERT split hands such stores to STR31-C (a
//! string-sized write) and leaves element reads to ARR30-C, so both rules
//! recognize the store the same way here.

use crate::utility::cert_c::ast_utils::{self, get_node_text};
use crate::utility::cert_c::guard_dominance::strip_arg_wrappers;
use tree_sitter::Node;

/// The parts of a terminator store `base[index] = NUL`.
pub(crate) struct TerminatorStore<'t> {
    /// The `subscript_expression` written.
    pub subscript: Node<'t>,
    /// The array operand, an identifier.
    pub base: Node<'t>,
    /// The index operand.
    pub index: Node<'t>,
}

/// The terminator store `assignment` is: a plain `=` whose left side is
/// `name[index]` (parentheses looked through) and whose right side, under
/// parentheses and casts, is a null character constant (`'\0'`, `L'\0'`,
/// ...) or the integer `0`, into an object declared as an array of a
/// character type. A store through a pointer is not one: where the pointer
/// points (moved by `p += n`, by a callee handed `&p`, or rebound) is
/// ARR30-C's question, which tracks it. The integer `0` counts only for plain
/// `char`: `unsigned char buf[N]; buf[n] = 0;` is as often a byte buffer
/// cleared as a string ended, while `'\0'` names the terminator whatever
/// the character type. `None` for anything else, including a name that
/// resolves to no declaration (its type is not known) and a multi-
/// dimensional subscript (`rows[i][j]`, whose row a size would have to be
/// read through).
pub(crate) fn terminator_store<'t>(
    assignment: &Node<'t>,
    source: &str,
) -> Option<TerminatorStore<'t>> {
    if assignment.kind() != "assignment_expression"
        || assignment.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    let left = strip_parens(assignment.child_by_field_name("left")?);
    if left.kind() != "subscript_expression" {
        return None;
    }
    let base = strip_parens(left.child_by_field_name("argument")?);
    let index = left.child_by_field_name("index")?;
    if base.kind() != "identifier" {
        return None;
    }
    let right = strip_arg_wrappers(&assignment.child_by_field_name("right")?);
    let char_literal = match right.kind() {
        "char_literal" => {
            if !is_null_char_literal(&right, source) {
                return None;
            }
            true
        }
        "number_literal" if get_node_text(&right, source) == "0" => false,
        _ => return None,
    };
    let name = get_node_text(&base, source);
    let (decl, declarator) = ast_utils::resolve_identifier_declarator(&base, name, source)?;
    if !array_of_character(&decl, &declarator, char_literal, source) {
        return None;
    }
    Some(TerminatorStore {
        subscript: left,
        base,
        index,
    })
}

/// Whether `node`, the left side of some assignment, is the subscript of a
/// [`terminator_store`].
pub(crate) fn is_terminator_store_target(subscript: &Node, source: &str) -> bool {
    let mut top = *subscript;
    while let Some(parent) = top.parent() {
        if parent.kind() != "parenthesized_expression" {
            break;
        }
        top = parent;
    }
    let Some(assignment) = top.parent().filter(|p| p.kind() == "assignment_expression") else {
        return false;
    };
    if assignment
        .child_by_field_name("left")
        .is_none_or(|l| l.id() != top.id())
    {
        return false;
    }
    terminator_store(&assignment, source).is_some_and(|s| s.subscript.id() == subscript.id())
}

/// Whether a `char_literal` is the null character, any encoding prefix
/// (`L'\0'`, `u'\0'`) aside; `'\x0'` and `'\000'` included.
fn is_null_char_literal(node: &Node, source: &str) -> bool {
    let text = get_node_text(node, source).trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let Some(body) = text.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')) else {
        return false;
    };
    match body.strip_prefix('\\') {
        Some(rest) if rest.starts_with('x') || rest.starts_with('X') => {
            let digits = &rest[1..];
            !digits.is_empty() && digits.chars().all(|c| c == '0')
        }
        Some(rest) => !rest.is_empty() && rest.chars().all(|c| c == '0'),
        None => false,
    }
}

/// Whether the declaration declares the name as a one-dimensional array of
/// a character type: plain `char` always, and with `char_literal` also
/// `signed char`, `unsigned char` and `wchar_t`, under any qualifiers. A
/// typedef for one of them is not read through. A parameter declared as an
/// array is a pointer (C11 6.7.6.3p7), so it is not one.
fn array_of_character(decl: &Node, declarator: &Node, char_literal: bool, source: &str) -> bool {
    decl.kind() == "declaration"
        && one_level(declarator, false)
        && match type_words(decl, source).as_slice() {
            ["char"] => true,
            ["signed", "char"] | ["unsigned", "char"] | ["wchar_t"] => char_literal,
            _ => false,
        }
}

/// Whether the identifier `base` is declared, as a local, a file-scope
/// object or a parameter, a one-dimensional array of plain `char` or a
/// pointer to one: storage where the integer `0` written is a string's
/// terminator rather than a byte cleared or a pointer nulled.
pub(crate) fn is_plain_char_storage(base: &Node, source: &str) -> bool {
    if base.kind() != "identifier" {
        return false;
    }
    let name = get_node_text(base, source);
    let Some((decl, declarator)) = ast_utils::resolve_identifier_declarator(base, name, source)
    else {
        return false;
    };
    matches!(decl.kind(), "declaration" | "parameter_declaration")
        && one_level(&declarator, true)
        && type_words(&decl, source).as_slice() == ["char"]
}

/// Whether exactly one array level (or, with `pointer`, one array or
/// pointer level), and nothing else, lies between `declarator` and the
/// name it declares.
fn one_level(declarator: &Node, pointer: bool) -> bool {
    let mut levels = 0;
    let mut d = *declarator;
    loop {
        match d.kind() {
            "identifier" => break,
            "array_declarator" => levels += 1,
            "pointer_declarator" if pointer => levels += 1,
            "init_declarator" | "parenthesized_declarator" | "attributed_declarator" => {}
            _ => return false,
        }
        let Some(inner) = d.child_by_field_name("declarator") else {
            return false;
        };
        d = inner;
    }
    levels == 1
}

/// The words of a declaration's type specifiers, `unsigned char` as two.
fn type_words<'s>(decl: &Node, source: &'s str) -> Vec<&'s str> {
    let Some(ty) = decl.child_by_field_name("type") else {
        return Vec::new();
    };
    {
        let mut words = Vec::new();
        let mut cursor = decl.walk();
        for child in decl.children(&mut cursor) {
            if child.kind() == "sized_type_specifier" || child.id() == ty.id() {
                words.extend(get_node_text(&child, source).split_whitespace());
            }
        }
        words
    }
}

fn strip_parens(node: Node) -> Node {
    let mut n = node;
    while n.kind() == "parenthesized_expression" {
        let Some(inner) = n.named_child(0) else {
            break;
        };
        n = inner;
    }
    n
}
