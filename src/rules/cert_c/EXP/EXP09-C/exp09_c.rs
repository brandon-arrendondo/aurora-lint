// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! EXP09-C: Use sizeof to determine the size of a type or variable
//!
//! Do not hard code the size of a type into an application. Because of alignment,
//! padding, and differences in basic types (e.g., 32-bit versus 64-bit pointers),
//! the size of most types can vary between compilers and versions.
//!
//! ## Examples:
//!
//! **Non-compliant (hardcoded size):**
//! ```c
//! int **matrix = (int **)calloc(100, 4);  // Hardcoded 4 bytes
//! ```
//!
//! **Compliant (using sizeof):**
//! ```c
//! int **matrix = (int **)calloc(100, sizeof(*matrix));
//! ```
//!
//! ## Detection
//!
//! An allocation call (`malloc`, `calloc`, `realloc`, `aligned_alloc`, and
//! the `alloca` extension) whose size has an integer-literal factor and no
//! `sizeof` anywhere in it: `malloc(16)`, `malloc(n * 4)`, `calloc(4, n)`.
//! For `calloc` both arguments are factors of the size, so `calloc(10,
//! sizeof(int))` names its element size and is not reported, and a count
//! of one element (`calloc(1, size)`) names no size. A constant a macro
//! spells is not read.
//!
//! EXP09-C-EX1 exempts an allocation for a character type, whose size is 1
//! by definition: the type the result is presumed to be for (TS 17961 5.21
//! [insufmem]) is read from a cast of the call (`(char *)malloc(16)`), the
//! object an initializer declares (`unsigned char *p = malloc(16);`), or the
//! object an assignment stores it in, each by its resolved declaration, and
//! a pointer to any character type is exempt. Where no presumed type can be
//! read (the call is an argument or a return value, or a pointer typedef
//! types the destination) the call is reported as before.

use super::super::{CertRule, RuleViolation};
use crate::analyze::context::VisibleTypes;
use crate::manifest::Severity;
use crate::settings::{AnalysisSettings, IntFacts};
use crate::utility::cert_c::ast_utils::get_node_text;
use crate::utility::cert_c::expr_type::{self, CType, Rank, TypeEnv};
use lang_parsing_substrate::query;
use std::cell::{Cell, RefCell};
use tree_sitter::Node;

#[derive(Default)]
pub struct Exp09C {
    /// The typedef and struct tables this file sees, for typing the
    /// allocation's destination.
    visible: RefCell<VisibleTypes>,
    /// The integer data model the settings credit, for typing.
    data_model: Cell<IntFacts>,
}

impl CertRule for Exp09C {
    fn rule_id(&self) -> &'static str {
        "EXP09-C"
    }

    fn description(&self) -> &'static str {
        "Use sizeof to determine the size of a type or variable"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn cert_id(&self) -> &'static str {
        "EXP09-C"
    }

    fn set_visible_types(&self, types: &VisibleTypes) {
        *self.visible.borrow_mut() = types.clone();
    }

    fn set_analysis_settings(&self, settings: &std::sync::Arc<AnalysisSettings>) {
        self.data_model.set(settings.facts);
    }

    fn scan(&self, node: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        let visible = self.visible.borrow();
        let env = TypeEnv::visible(&visible, self.data_model.get()).in_tree(*node);
        for call in query::find_descendants_of_kind(*node, "call_expression") {
            let Some(function) = call.child_by_field_name("function") else {
                continue;
            };
            let name = get_node_text(&function, source);
            let Some(size_args) = size_arguments(name) else {
                continue;
            };
            let Some(arguments) = call.child_by_field_name("arguments") else {
                continue;
            };
            let mut cursor = arguments.walk();
            let args: Vec<Node> = arguments
                .named_children(&mut cursor)
                .filter(|a| a.kind() != "comment")
                .collect();
            let sizes: Vec<Node> = size_args
                .iter()
                .filter_map(|&i| args.get(i).copied())
                .collect();
            if sizes.len() != size_args.len()
                || sizes.iter().any(contains_sizeof)
                || character_destination(&call, source, &env)
            {
                continue;
            }
            // calloc's count of one element (`calloc(1, size)`, a zeroing
            // allocator) names no type's size.
            let one_element = |arg: &Node| {
                name == "calloc"
                    && arg.id() == sizes[0].id()
                    && get_node_text(&strip_parens(arg), source) == "1"
            };
            let Some(literal) = sizes
                .iter()
                .rev()
                .filter(|arg| !one_element(arg))
                .find_map(literal_factor)
            else {
                continue;
            };
            let literal_value = get_node_text(&literal, source);
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                message: format!(
                    "Hardcoded size '{}' used in {}(). Use sizeof() to determine type sizes instead of hardcoding them.",
                    literal_value, name
                ),
                severity: self.severity(),
                line: literal.start_position().row + 1,
                column: literal.start_position().column + 1,
                file_path: String::new(),
                suggestion: Some(format!(
                    "Replace '{}' with sizeof(type) or sizeof(variable) for portability",
                    literal_value
                )),
                requires_manual_review: None,
            });
        }
    }
}

/// The argument positions whose product is the size `name` allocates, for
/// an allocation function; `None` for anything else.
fn size_arguments(name: &str) -> Option<&'static [usize]> {
    match name {
        "malloc" | "alloca" => Some(&[0]),
        "calloc" => Some(&[0, 1]),
        "realloc" | "aligned_alloc" => Some(&[1]),
        _ => None,
    }
}

/// Whether a `sizeof` (or `_Alignof`) appears anywhere in `node`.
fn contains_sizeof(node: &Node) -> bool {
    query::find_first_descendant(*node, |n| {
        matches!(n.kind(), "sizeof_expression" | "alignof_expression")
    })
    .is_some()
}

/// An integer literal that is a factor of `node`: `node` itself, or an
/// operand of a `*` chain it heads, through parentheses.
fn literal_factor<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    let node = strip_parens(node);
    match node.kind() {
        "number_literal" => Some(node),
        "binary_expression"
            if node
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "*") =>
        {
            ["left", "right"]
                .into_iter()
                .filter_map(|f| node.child_by_field_name(f))
                .find_map(|operand| literal_factor(&operand))
        }
        _ => None,
    }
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

/// Whether the type the allocation `call` is presumed to be for is a
/// character type (EXP09-C-EX1): read from a cast of the call, the object
/// an initializer declares, or the lvalue an assignment stores the call in.
fn character_destination(call: &Node, source: &str, env: &TypeEnv) -> bool {
    let mut at = *call;
    let mut parent = call.parent();
    while let Some(p) = parent.filter(|p| p.kind() == "parenthesized_expression") {
        at = p;
        parent = p.parent();
    }
    let Some(parent) = parent else {
        return false;
    };
    let destination = match parent.kind() {
        "cast_expression" => expr_type::expr_type(&parent, source, env),
        "init_declarator" => {
            if parent
                .child_by_field_name("value")
                .is_none_or(|v| v.id() != at.id())
            {
                return false;
            }
            let Some(decl) = parent.parent().filter(|d| d.kind() == "declaration") else {
                return false;
            };
            expr_type::declarator_type(&decl, &parent, source, env)
        }
        "assignment_expression" => {
            let is_right = parent
                .child_by_field_name("right")
                .is_some_and(|r| r.id() == at.id());
            let plain = parent
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "=");
            if !(is_right && plain) {
                return false;
            }
            parent
                .child_by_field_name("left")
                .and_then(|left| expr_type::expr_type(&left, source, env))
        }
        _ => None,
    };
    matches!(
        destination,
        Some(CType::Pointer(Some(pointee))) if matches!(*pointee, CType::Int { rank: Rank::Char, .. })
    )
}
