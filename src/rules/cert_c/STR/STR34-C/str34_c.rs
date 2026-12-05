// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

use super::super::{CertRule, RuleViolation};
use crate::manifest::Severity;
use crate::utility::cert_c::ast_utils::{get_node_text, ParentMap, ScopeDeclarations};
use crate::utility::cert_c::node_children::NodeChildren;
use lang_parsing_substrate::query;
use std::collections::HashMap;
use tree_sitter::Node;

pub struct Str34C;

/// The signed and plain char pointers and arrays in scope, keyed by the
/// declarator that declares each one, with the declarations an occurrence
/// is resolved through.
///
/// A name is not a variable (ADR-0006). Keyed by name, an `int nextword` in
/// one function was read as the `char **nextword` parameter of a prototype
/// elsewhere in the file, and an `robj *err` as some other `char *err`. An
/// occurrence counts only when it resolves to a declarator recorded here.
struct CharVars<'s, 'a> {
    /// (declaration row, signed char, levels of indirection) per declarator id.
    by_declarator: HashMap<usize, (usize, bool, usize)>,
    /// What an occurrence is resolved through.
    scope: &'s ScopeDeclarations<'a>,
}

impl CharVars<'_, '_> {
    /// The entry for the declaration that the identifier `ident` resolves
    /// to, when that declaration is a recorded char pointer or array.
    fn get(&self, ident: &Node, source: &str) -> Option<(usize, bool, usize)> {
        if ident.kind() != "identifier" {
            return None;
        }
        let name = get_node_text(ident, source);
        let (_, declarator) = self
            .scope
            .resolve_identifier_declarator_indexed(ident, name, source)??;
        self.by_declarator.get(&declarator.id()).copied()
    }

    fn is_empty(&self) -> bool {
        self.by_declarator.is_empty()
    }
}

impl CertRule for Str34C {
    fn rule_id(&self) -> &'static str {
        "STR34-C"
    }

    fn description(&self) -> &'static str {
        "Cast characters to unsigned char before converting to larger integer sizes"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn cert_id(&self) -> &'static str {
        "STR34-C"
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();
        let parents = ParentMap::new(*node);
        // Resolution reads the scopes around an occurrence from an index of
        // the whole tree, so only a translation unit gets one.
        let scope = if node.parent().is_none() {
            ScopeDeclarations::indexed(*node)
        } else {
            ScopeDeclarations::default()
        };
        self.check_translation_unit(node, source, &parents, &scope, &mut violations);
        violations
    }
}

impl Str34C {
    /// Process each function definition with its own char variables
    fn check_translation_unit<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        parents: &ParentMap<'a>,
        scope: &ScopeDeclarations<'a>,
        violations: &mut Vec<RuleViolation>,
    ) {
        if node.kind() == "function_definition" {
            // Collect char variables scoped to this function
            let mut by_declarator = HashMap::new();
            self.collect_char_variables(node, source, &mut by_declarator);
            let char_vars = CharVars {
                by_declarator,
                scope,
            };
            self.check_node(node, source, parents, &char_vars, violations);
            return; // Don't recurse further into this function
        }

        // For non-function nodes, also check with the file-scope char variables
        // (handles global declarations)
        if node.kind() == "translation_unit" {
            let mut by_declarator = HashMap::new();
            // Collect only file-scope declarations (not inside functions)
            for child in node.child_nodes() {
                if child.kind() == "declaration" {
                    self.collect_char_variables(&child, source, &mut by_declarator);
                }
            }
            let file_char_vars = CharVars {
                by_declarator,
                scope,
            };
            // Check file-scope code with file-scope vars
            if !file_char_vars.is_empty() {
                self.check_node(node, source, parents, &file_char_vars, violations);
            }
        }

        // Recurse to find function_definitions
        for child in node.child_nodes() {
            self.check_translation_unit(&child, source, parents, scope, violations);
        }
    }

    /// Collect the signed and plain char pointer variables, keyed by the id
    /// of the declarator that declares each one.
    fn collect_char_variables(
        &self,
        node: &Node,
        source: &str,
        char_vars: &mut HashMap<usize, (usize, bool, usize)>,
    ) {
        for n in query::find_descendants(*node, |_| true) {
            if n.kind() == "declaration" {
                if let Some(type_node) = n.child_by_field_name("type") {
                    let type_text = get_node_text(&type_node, source);
                    let trimmed = type_text.trim();

                    // Check for any char type (signed, unsigned, or plain)
                    let is_signed_char = trimmed == "signed char";
                    let is_plain_char = trimmed == "char";
                    let _is_unsigned_char = trimmed == "unsigned char";

                    if is_signed_char || is_plain_char {
                        // Extract variable names from declarators
                        // Only track signed/plain char pointer variables — unsigned char
                        // doesn't need cast to unsigned char before widening
                        for child in n.child_nodes() {
                            if child.kind() == "init_declarator" {
                                if let Some(declarator) = child.child_by_field_name("declarator") {
                                    // Check if it's a pointer declarator
                                    if declarator.kind() == "pointer_declarator"
                                        && self.get_declarator_name(&declarator, source).is_some()
                                    {
                                        let depth = self.declarator_depth(&declarator);
                                        char_vars.insert(
                                            declarator.id(),
                                            (n.start_position().row, is_signed_char, depth),
                                        );
                                    }
                                }
                            } else if child.kind() == "pointer_declarator" {
                                // Plain declarator without initialization
                                if self.get_declarator_name(&child, source).is_some() {
                                    let depth = self.declarator_depth(&child);
                                    char_vars.insert(
                                        child.id(),
                                        (n.start_position().row, is_signed_char, depth),
                                    );
                                }
                            }
                        }
                    }
                }
            }

            // Track char pointer/array function parameters
            if n.kind() == "parameter_declaration" {
                // Use full parameter text to check for unsigned char (tree-sitter may
                // split "unsigned char" across type and qualifier nodes)
                let full_param_text = get_node_text(&n, source);
                let has_unsigned = full_param_text.contains("unsigned");

                if let Some(type_node) = n.child_by_field_name("type") {
                    let type_text = get_node_text(&type_node, source);
                    let trimmed = type_text.trim();
                    // Strip const/volatile qualifiers for matching
                    let base_type = trimmed
                        .replace("const ", "")
                        .replace("volatile ", "")
                        .trim()
                        .to_string();

                    let is_signed_char = base_type == "signed char";
                    let is_plain_char = base_type == "char" && !has_unsigned;

                    if is_signed_char || is_plain_char {
                        if let Some(declarator) = n.child_by_field_name("declarator") {
                            // pointer_declarator (char *str) or array_declarator (char buf[])
                            if declarator.kind() == "pointer_declarator"
                                || declarator.kind() == "array_declarator"
                            {
                                if self.get_declarator_name(&declarator, source).is_some() {
                                    let depth = self.declarator_depth(&declarator);
                                    char_vars.insert(
                                        declarator.id(),
                                        (n.start_position().row, is_signed_char, depth),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// True when the identifier `ident` resolves to a tracked
    /// char-pointer/array variable at exactly
    /// one level of indirection -- the only depth at which a single
    /// `*name`/`name[i]` dereference actually yields a scalar `char`. At
    /// depth > 1 (`char **`, `char ***`, ...) the same syntax yields another
    /// pointer, not a char.
    fn is_single_indirection_char(&self, char_vars: &CharVars, ident: &Node, source: &str) -> bool {
        char_vars
            .get(ident, source)
            .is_some_and(|(_, _, depth)| depth == 1)
    }

    /// Count levels of pointer/array indirection in a declarator chain (e.g.
    /// `***if_names` is depth 3, `*str` is depth 1, `buf[]` is depth 1).
    /// A single `*`/`[]` on the tracked variable only reaches a scalar
    /// `char` when depth is exactly 1 -- at depth > 1 it yields another
    /// pointer, so treating it as a char-widening site misclassifies e.g.
    /// `char **`/`char ***` as plain `char`.
    fn declarator_depth(&self, node: &Node) -> usize {
        match node.kind() {
            "pointer_declarator" | "array_declarator" => {
                let inner_depth = node
                    .child_by_field_name("declarator")
                    .map(|inner| self.declarator_depth(&inner))
                    .unwrap_or(0);
                1 + inner_depth
            }
            _ => 0,
        }
    }

    /// Extract variable name from declarator
    fn get_declarator_name(&self, node: &Node, source: &str) -> Option<String> {
        match node.kind() {
            "identifier" => Some(get_node_text(node, source).to_string()),
            "array_declarator" | "pointer_declarator" => {
                if let Some(declarator) = node.child_by_field_name("declarator") {
                    self.get_declarator_name(&declarator, source)
                } else {
                    for child in node.child_nodes() {
                        if child.kind() == "identifier" {
                            return Some(get_node_text(&child, source).to_string());
                        }
                    }
                    None
                }
            }
            _ => None,
        }
    }

    /// Check node and its children for violations
    fn check_node<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        parents: &ParentMap<'a>,
        char_vars: &CharVars,
        violations: &mut Vec<RuleViolation>,
    ) {
        for n in query::find_descendants(*node, |_| true) {
            // Check for direct assignment to larger integer types
            if n.kind() == "init_declarator" {
                self.check_init_declarator(&n, source, parents, char_vars, violations);
            }

            // Check for assignment expressions
            if n.kind() == "assignment_expression" {
                self.check_assignment_expression(&n, source, parents, char_vars, violations);
            }

            // Check for subscript expressions (array indexing)
            if n.kind() == "subscript_expression" {
                self.check_subscript_expression(&n, source, parents, char_vars, violations);
            }

            // Check for pointer dereferences assigned to larger types
            if n.kind() == "pointer_expression" {
                self.check_pointer_expression(&n, source, parents, char_vars, violations);
            }

            // Check for cast expressions that cast char to larger types
            if n.kind() == "cast_expression" {
                self.check_cast_expression(&n, source, parents, char_vars, violations);
            }
        }
    }

    /// Check init_declarator for problematic assignments
    fn check_init_declarator<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        parents: &ParentMap<'a>,
        char_vars: &CharVars,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let Some(_declarator) = node.child_by_field_name("declarator") {
            if let Some(value) = node.child_by_field_name("value") {
                // Check if the declarator is a larger integer type
                if let Some(parent) = parents.parent_of(*node) {
                    if parent.kind() == "declaration" {
                        if let Some(type_node) = parent.child_by_field_name("type") {
                            let type_text = get_node_text(&type_node, source);

                            if self.is_larger_integer_type(&type_text) {
                                // Check if value involves a char variable without proper cast
                                self.check_char_usage_in_expression(
                                    &value, source, parents, char_vars, violations,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Check assignment expressions
    fn check_assignment_expression<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        parents: &ParentMap<'a>,
        char_vars: &CharVars,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let Some(left) = node.child_by_field_name("left") {
            if let Some(right) = node.child_by_field_name("right") {
                // A plain store of a character into a character object
                // does not widen it, unless the stored value is then used
                // (`i = c = *s`, `table[c = *s]`). A compound assignment
                // (`h /= *s`) computes in int, so its operand is converted.
                if is_plain_assignment(node)
                    && self.value_is_not_widened(*node, parents, source, char_vars.scope)
                    && self.is_char_target(&left, source, char_vars.scope)
                {
                    return;
                }
                // Only check if the right side is a pointer dereference WITHOUT a cast
                // (If it has a cast, it will be checked by check_cast_expression)
                if right.kind() == "pointer_expression" || right.kind() == "update_expression" {
                    // Check if it involves a char pointer dereference
                    self.check_pointer_dereference_in_expression(
                        &right, source, char_vars, violations,
                    );
                }
            }
        }
    }

    /// Check for pointer dereferences in expressions
    fn check_pointer_dereference_in_expression(
        &self,
        node: &Node,
        source: &str,
        char_vars: &CharVars,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Check if this is a pointer expression (*ptr)
        if node.kind() == "pointer_expression" && is_dereference(node) {
            if let Some(argument) = node.child_by_field_name("argument") {
                if let Some(base) = self.extract_identifier(&argument) {
                    if self.is_single_indirection_char(char_vars, &base, source) {
                        let base_name = get_node_text(&base, source);
                        violations.push(RuleViolation {
                            rule_id: self.rule_id().to_string(),
                            severity: Severity::Medium,
                            message: format!(
                                "Pointer dereference '*{}' (char type) assigned to larger type without cast to 'unsigned char' - may cause sign extension",
                                base_name
                            ),
                            file_path: String::new(),
                            line: node.start_position().row + 1,
                            column: node.start_position().column + 1,
                            suggestion: Some("Cast to 'unsigned char' before assignment: (unsigned char)*ptr".to_string()),
                            ..Default::default()
                        });
                    }
                }
            }
        }

        // Check if this is an update expression that contains a pointer dereference (*ptr++)
        if node.kind() == "update_expression" {
            if let Some(argument) = node.child_by_field_name("argument") {
                // Recursively check the argument
                self.check_pointer_dereference_in_expression(
                    &argument, source, char_vars, violations,
                );
            }
        }
    }

    /// Check subscript expressions (array indexing)
    fn check_subscript_expression<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        parents: &ParentMap<'a>,
        char_vars: &CharVars,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let Some(index) = node.child_by_field_name("index") {
            // Check if index is a char variable without cast to unsigned char
            if let Some(ident) = self.extract_identifier(&index) {
                if char_vars.get(&ident, source).is_some() {
                    let identifier = get_node_text(&ident, source);
                    // Check if there's a cast to unsigned char
                    if !self.has_unsigned_char_cast(&index, source, parents) {
                        violations.push(RuleViolation {
                            rule_id: self.rule_id().to_string(),
                            severity: Severity::Medium,
                            message: format!(
                                "Array index uses '{}' (signed/plain char) without cast to 'unsigned char' - may cause negative index",
                                identifier
                            ),
                            file_path: String::new(),
                            line: node.start_position().row + 1,
                            column: node.start_position().column + 1,
                            suggestion: Some("Cast to 'unsigned char' before using as array index".to_string()),
                            ..Default::default()
                        });
                    }
                }
            }
        }
    }

    /// Check pointer expressions
    fn check_pointer_expression<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        parents: &ParentMap<'a>,
        char_vars: &CharVars,
        violations: &mut Vec<RuleViolation>,
    ) {
        // `&x` takes an address; only a dereference `*x` reads a char.
        if !is_dereference(node) {
            return;
        }
        // Check if pointer dereference is of a char pointer
        if let Some(argument) = node.child_by_field_name("argument") {
            let arg_text = get_node_text(&argument, source);

            if let Some(base) = self.extract_identifier(&argument) {
                // Look for char pointer types
                if self.is_single_indirection_char(char_vars, &base, source) {
                    // Check if this dereference is being assigned to a larger type
                    if let Some(parent) = parents.parent_of(*node) {
                        // For `*ptr = value`, this pointer_expression is the
                        // assignment's write *target* -- the char byte is being
                        // written, not read and widened, so STR34-C's
                        // sign-extension-on-read premise doesn't apply.
                        let is_assignment_write_target = parent.kind() == "assignment_expression"
                            && parent
                                .child_by_field_name("left")
                                .is_some_and(|left| left == *node);

                        // A plain store of a character into a character
                        // object does not widen it, unless the stored value
                        // is then used; a compound assignment computes in
                        // int and does.
                        let stores_into_char = match parent.kind() {
                            "assignment_expression" => {
                                is_plain_assignment(&parent)
                                    && self.value_is_not_widened(
                                        parent,
                                        parents,
                                        source,
                                        char_vars.scope,
                                    )
                                    && parent.child_by_field_name("left").is_some_and(|left| {
                                        self.is_char_target(&left, source, char_vars.scope)
                                    })
                            }
                            "init_declarator" => {
                                self.declares_char_object(&parent, source, parents)
                            }
                            _ => false,
                        };

                        if (parent.kind() == "init_declarator"
                            || parent.kind() == "assignment_expression")
                            && !is_assignment_write_target
                            && !stores_into_char
                        {
                            // Check if there's a cast to unsigned char
                            if !self.has_unsigned_char_cast(node, source, parents) {
                                violations.push(RuleViolation {
                                    rule_id: self.rule_id().to_string(),
                                    severity: Severity::Medium,
                                    message: format!(
                                        "Pointer dereference '*{}' (char type) assigned without cast to 'unsigned char' - may cause sign extension",
                                        arg_text
                                    ),
                                    file_path: String::new(),
                                    line: node.start_position().row + 1,
                                    column: node.start_position().column + 1,
                                    suggestion: Some("Cast to 'unsigned char' before assignment to larger type".to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    /// Check cast expressions for improper casting
    fn check_cast_expression<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        _parents: &ParentMap<'a>,
        char_vars: &CharVars,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Get the type being cast to
        if let Some(type_node) = node.child_by_field_name("type") {
            let type_text = get_node_text(&type_node, source);

            // Check if casting to a larger integer type (not unsigned char)
            if self.is_larger_integer_type(&type_text)
                && !type_text.contains("unsigned")
                && !type_text.contains("char")
            {
                // Get the value being cast
                if let Some(value) = node.child_by_field_name("value") {
                    // Check if the value involves a char dereference
                    if value.kind() == "pointer_expression" && is_dereference(&value) {
                        if let Some(argument) = value.child_by_field_name("argument") {
                            if let Some(base) = self.extract_identifier(&argument) {
                                if self.is_single_indirection_char(char_vars, &base, source) {
                                    violations.push(RuleViolation {
                                        rule_id: self.rule_id().to_string(),
                                        severity: Severity::Medium,
                                        message: format!(
                                            "Cast from char pointer dereference to '{}' without intermediate cast to 'unsigned char' - may cause sign extension",
                                            type_text.trim()
                                        ),
                                        file_path: String::new(),
                                        line: node.start_position().row + 1,
                                        column: node.start_position().column + 1,
                                        suggestion: Some("Cast to 'unsigned char' before casting to larger type: (type)(unsigned char)*ptr".to_string()),
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                    }
                }
            }

            // Also check for unsigned int/long/etc. casts from char
            if self.is_larger_integer_type(&type_text)
                && type_text.contains("unsigned")
                && !type_text.contains("char")
            {
                // Get the value being cast
                if let Some(value) = node.child_by_field_name("value") {
                    // Check if the value involves a char dereference
                    if value.kind() == "pointer_expression" && is_dereference(&value) {
                        if let Some(argument) = value.child_by_field_name("argument") {
                            if let Some(base) = self.extract_identifier(&argument) {
                                if self.is_single_indirection_char(char_vars, &base, source) {
                                    violations.push(RuleViolation {
                                        rule_id: self.rule_id().to_string(),
                                        severity: Severity::Medium,
                                        message: format!(
                                            "Cast from char pointer dereference to '{}' without intermediate cast to 'unsigned char' - may cause sign extension",
                                            type_text.trim()
                                        ),
                                        file_path: String::new(),
                                        line: node.start_position().row + 1,
                                        column: node.start_position().column + 1,
                                        suggestion: Some("Cast to 'unsigned char' before casting to larger type: (type)(unsigned char)*ptr".to_string()),
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Check if an expression involves char variables without proper casting
    fn check_char_usage_in_expression<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        parents: &ParentMap<'a>,
        char_vars: &CharVars,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Once a node is inside an unsigned-char cast, all its descendants are
        // too (ancestors only accumulate going down), so filtering each
        // visited node this way matches the original short-circuit exactly.
        for n in
            query::find_descendants(*node, |c| !self.has_unsigned_char_cast(&c, source, parents))
        {
            // Check for identifiers that are char variables
            if n.kind() == "identifier" {
                let var_name = get_node_text(&n, source);
                // char_vars only ever tracks pointer/array-typed names (see
                // collect_char_variables), so a bare identifier match here
                // would be a *pointer value* flowing into a wider integer --
                // a real type mismatch, but not the char-widening sign-
                // extension issue this branch's message describes. Gate on
                // depth 0 (never true for a tracked entry) rather than
                // deleting the dead branch outright.
                if char_vars
                    .get(&n, source)
                    .is_some_and(|(_, _, depth)| depth == 0)
                {
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::Medium,
                        message: format!(
                            "'{}' (signed/plain char) converted to larger integer type without cast to 'unsigned char' - may cause sign extension",
                            var_name
                        ),
                        file_path: String::new(),
                        line: n.start_position().row + 1,
                        column: n.start_position().column + 1,
                        suggestion: Some("Cast to 'unsigned char' before conversion to larger type".to_string()),
                        ..Default::default()
                    });
                }
            }

            // Check for pointer dereferences
            if n.kind() == "pointer_expression" && is_dereference(&n) {
                if let Some(argument) = n.child_by_field_name("argument") {
                    if let Some(base) = self.extract_identifier(&argument) {
                        if self.is_single_indirection_char(char_vars, &base, source) {
                            let base_name = get_node_text(&base, source);
                            violations.push(RuleViolation {
                                rule_id: self.rule_id().to_string(),
                                severity: Severity::Medium,
                                message: format!(
                                    "Pointer dereference '*{}' (char type) converted without cast to 'unsigned char' - may cause sign extension",
                                    base_name
                                ),
                                file_path: String::new(),
                                line: n.start_position().row + 1,
                                column: n.start_position().column + 1,
                                suggestion: Some("Cast to 'unsigned char' before conversion to larger type".to_string()),
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }
    }

    /// Check if a node has a cast to unsigned char in its ancestor chain.
    ///
    /// Walks ancestors via the per-file parent map (O(1) per step) instead of
    /// `Node::parent()` (O(depth)), which turned this predicate cubic on
    /// deep-nested fixtures -- see an earlier fix.
    fn has_unsigned_char_cast<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        parents: &ParentMap<'a>,
    ) -> bool {
        let is_uchar_cast = |n: Node<'a>| -> bool {
            n.kind() == "cast_expression"
                && n.child_by_field_name("type")
                    .map(|t| {
                        let text = get_node_text(&t, source);
                        text.contains("unsigned") && text.contains("char")
                    })
                    .unwrap_or(false)
        };
        is_uchar_cast(*node) || parents.find_ancestor(*node, is_uchar_cast).is_some()
    }

    /// Check if a type is a larger integer type (int, long, size_t, etc.)
    fn is_larger_integer_type(&self, type_text: &str) -> bool {
        let trimmed = type_text.trim();

        // Check for integer types larger than char
        trimmed == "int"
            || trimmed == "long"
            || trimmed == "long int"
            || trimmed == "long long"
            || trimmed == "long long int"
            || trimmed == "unsigned int"
            || trimmed == "unsigned long"
            || trimmed == "unsigned long int"
            || trimmed == "unsigned long long"
            || trimmed == "unsigned long long int"
            || trimmed == "size_t"
            || trimmed == "ptrdiff_t"
            || trimmed == "intptr_t"
            || trimmed == "uintptr_t"
            || trimmed.contains("int32")
            || trimmed.contains("int64")
            || trimmed.contains("uint32")
            || trimmed.contains("uint64")
    }

    /// The variable an operand names: the identifier at its base through
    /// subscripts, dereferences, increments and parentheses. A member
    /// (`p->buf`) names no variable, and the address `&x` is not a read of
    /// `x`'s pointee.
    fn extract_identifier<'t>(&self, node: &Node<'t>) -> Option<Node<'t>> {
        match node.kind() {
            "identifier" => Some(*node),
            "subscript_expression" | "update_expression" => {
                self.extract_identifier(&node.child_by_field_name("argument")?)
            }
            "pointer_expression" if is_dereference(node) => {
                self.extract_identifier(&node.child_by_field_name("argument")?)
            }
            "parenthesized_expression" => node
                .child_nodes()
                .find(|c| c.kind() != "(" && c.kind() != ")")
                .and_then(|c| self.extract_identifier(&c)),
            _ => None,
        }
    }

    /// Whether the `init_declarator` `init` declares a char object (of any
    /// signedness), not a pointer or a wider integer: its initializer is a
    /// plain store.
    fn declares_char_object<'a>(
        &self,
        init: &Node<'a>,
        source: &str,
        parents: &ParentMap<'a>,
    ) -> bool {
        let Some(decl) = parents.parent_of(*init) else {
            return false;
        };
        let Some(type_node) = decl.child_by_field_name("type") else {
            return false;
        };
        is_char_spelling(get_node_text(&type_node, source))
            && init
                .child_by_field_name("declarator")
                .is_some_and(|d| d.kind() == "identifier")
    }

    /// Whether the left side of an assignment is itself a character object
    /// (a char variable, or one dereference of a pointer to or array of
    /// char, of any signedness), so a plain store into it is not widened.
    fn is_char_target(&self, left: &Node, source: &str, scope: &ScopeDeclarations) -> bool {
        self.char_type_of(left, source, scope).is_some()
    }

    /// The character type (`char`, `signed char` or `unsigned char`, without
    /// qualifiers) of the object `expr` designates, by its declaration: a
    /// variable, or an element `p[i]` or `*p` of a pointer or array. `None`
    /// for any other expression or type.
    fn char_type_of(&self, expr: &Node, source: &str, scope: &ScopeDeclarations) -> Option<String> {
        let (base, derefs) = match expr.kind() {
            "identifier" => (*expr, 0),
            "subscript_expression" => (self.extract_identifier(expr)?, 1),
            "pointer_expression" if is_dereference(expr) => (self.extract_identifier(expr)?, 1),
            _ => return None,
        };
        let name = get_node_text(&base, source);
        let (decl, declarator) = scope
            .resolve_identifier_declarator_indexed(&base, name, source)
            .flatten()?;
        let spelling = get_node_text(&decl.child_by_field_name("type")?, source);
        if !is_char_spelling(spelling) || self.declarator_depth(&declarator) != derefs {
            return None;
        }
        Some(
            spelling
                .split_whitespace()
                .filter(|w| !matches!(*w, "const" | "volatile"))
                .collect::<Vec<_>>()
                .join(" "),
        )
    }

    /// Whether the value of the plain assignment `node` into a character
    /// object is never converted to a wider type in a way its sign can show:
    /// it is discarded (an expression statement, the left operand of a
    /// comma, a `for` initializer or update), or it is only tested against
    /// 0 (a controlling expression, an operand of `!`, `&&`, `||`, the
    /// condition of `?:`), or it is an operand of `==` or `!=` whose other
    /// operand reads the same whatever the char's signedness: an integer
    /// literal in 0..=127, a character literal, or an object declared with
    /// the same character type. Any other use reads the stored char as an
    /// int (`i = c = *s`, `return c = *s`, `g(c = *s)`, `table[c = *s]`), and
    /// so do `(c = *s) == 0xFF`, `!= EOF` and every relational comparison,
    /// whose result depends on the sign.
    fn value_is_not_widened<'a>(
        &self,
        node: Node<'a>,
        parents: &ParentMap<'a>,
        source: &str,
        scope: &ScopeDeclarations,
    ) -> bool {
        let mut current = node;
        while let Some(parent) = parents.parent_of(current) {
            match parent.kind() {
                "parenthesized_expression" => current = parent,
                "expression_statement" => return true,
                "comma_expression" => {
                    if parent.child_by_field_name("left") == Some(current) {
                        return true;
                    }
                    current = parent;
                }
                "for_statement" | "while_statement" | "do_statement" | "if_statement" => {
                    return true
                }
                "conditional_expression" => {
                    return parent.child_by_field_name("condition") == Some(current)
                }
                "unary_expression" => {
                    return parent
                        .child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "!")
                }
                "binary_expression" => {
                    let Some(op) = parent.child_by_field_name("operator") else {
                        return false;
                    };
                    return match op.kind() {
                        "&&" | "||" => true,
                        "==" | "!=" => {
                            let other = if parent.child_by_field_name("left") == Some(current) {
                                parent.child_by_field_name("right")
                            } else {
                                parent.child_by_field_name("left")
                            };
                            other.is_some_and(|other| {
                                self.compares_alike(node, other, source, scope)
                            })
                        }
                        _ => false,
                    };
                }
                _ => return false,
            }
        }
        false
    }

    /// Whether `other`, compared for equality with the value of the char
    /// store `assignment`, gives the same answer whatever the char's
    /// signedness: a character literal, an integer literal in 0..=127, or an
    /// object declared with the store's own character type.
    fn compares_alike(
        &self,
        assignment: Node,
        other: Node,
        source: &str,
        scope: &ScopeDeclarations,
    ) -> bool {
        let mut other = other;
        while other.kind() == "parenthesized_expression" {
            match other.named_child(0) {
                Some(inner) => other = inner,
                None => return false,
            }
        }
        let target = assignment
            .child_by_field_name("left")
            .and_then(|left| self.char_type_of(&left, source, scope));
        match other.kind() {
            // A plain character literal has type int and the value its char
            // has. One in 0..=127 equals a stored char of any type exactly
            // when the char does; above that it is -1..-128 or 128..255 as
            // plain char is signed or not, which a `char` or `unsigned char`
            // store reads alike, but a `signed char` store does not.
            "char_literal" => plain_char_literal_value(get_node_text(&other, source))
                .is_some_and(|value| value <= 127 || target.as_deref() != Some("signed char")),
            "number_literal" => small_non_negative_literal(get_node_text(&other, source)).is_some(),
            _ => target.is_some() && target == self.char_type_of(&other, source, scope),
        }
    }
}

/// Whether the `assignment_expression` is a plain `=`, not a compound
/// assignment (`+=`, `/=`, `>>=`, ...), which computes `E1 op E2` under the
/// usual arithmetic conversions.
fn is_plain_assignment(assignment: &Node) -> bool {
    assignment
        .child_by_field_name("operator")
        .is_some_and(|op| op.kind() == "=")
}

/// The value of an integer literal when it lies in 0..=127, the range every
/// character type holds alike.
fn small_non_negative_literal(text: &str) -> Option<u32> {
    let digits = text.trim_end_matches(['u', 'U', 'l', 'L']);
    let value = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()?
    } else if digits.len() > 1 && digits.starts_with('0') {
        u32::from_str_radix(&digits[1..], 8).ok()?
    } else {
        digits.parse().ok()?
    };
    (value <= 127).then_some(value)
}

/// The byte value of an unprefixed character literal holding exactly one
/// character: an ASCII source character or one simple, octal or hex escape.
/// None for a wide or Unicode literal (`L'..'`, `u'..'`, `U'..'`, `u8'..'`),
/// a multi-character constant, a universal character name or a non-ASCII
/// source character, whose value is not one char's.
fn plain_char_literal_value(text: &str) -> Option<u32> {
    let body = text.strip_prefix('\'')?.strip_suffix('\'')?;
    let mut chars = body.chars();
    let value = match chars.next()? {
        '\\' => {
            let rest = chars.as_str();
            let first = rest.chars().next()?;
            match first {
                '0'..='7' => {
                    let digits: String =
                        rest.chars().take_while(|c| c.is_digit(8)).take(3).collect();
                    if digits.len() != rest.len() {
                        return None;
                    }
                    u32::from_str_radix(&digits, 8).ok()?
                }
                'x' => {
                    let hex = &rest[1..];
                    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                        return None;
                    }
                    u32::from_str_radix(hex, 16).ok()?
                }
                _ => {
                    if rest.len() != 1 {
                        return None;
                    }
                    // Every simple escape names an ASCII character.
                    match first {
                        'n' | 't' | 'r' | 'a' | 'b' | 'f' | 'v' | '\\' | '\'' | '"' | '?' => {
                            first as u32
                        }
                        _ => return None,
                    }
                }
            }
        }
        c if c.is_ascii() && chars.as_str().is_empty() => c as u32,
        _ => return None,
    };
    (value <= 0xFF).then_some(value)
}

/// Whether the type specifier `text` is `char`, `signed char` or
/// `unsigned char`, qualified or not.
fn is_char_spelling(text: &str) -> bool {
    text.split_whitespace()
        .filter(|w| !matches!(*w, "const" | "volatile" | "signed" | "unsigned"))
        .eq(["char"])
}

/// Whether the `pointer_expression` `node` is a dereference `*x`, not an
/// address `&x`.
fn is_dereference(node: &Node) -> bool {
    node.child_by_field_name("operator")
        .is_some_and(|op| op.kind() == "*")
}
