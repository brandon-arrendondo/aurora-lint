// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

use super::super::{CertRule, RuleViolation};
use crate::analyze::cfg::FunctionCfg;
use crate::analyze::const_eval::{self, MacroConstantMap, ValueRange, VarRangeMap};
use crate::analyze::value_range::RangeAnalysisResult;
use crate::analyze::vra_access;
use crate::manifest::Severity;
use crate::settings::{AnalysisSettings, IntFacts};
use crate::utility::cert_c::ast_utils::{
    self, get_node_text, integer_type_width, is_unsigned_type,
};
use crate::utility::cert_c::data_model::{self, Rank};
use crate::utility::cert_c::float_typing::{self, StructFieldTypes};
use crate::utility::cert_c::guard_dominance;
use crate::utility::cert_c::overflow_helpers;
use lang_parsing_substrate::query;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tree_sitter::Node;

#[derive(Default)]
pub struct Int08C {
    function_cfgs: RefCell<Arc<HashMap<usize, FunctionCfg>>>,
    vra_results: RefCell<Arc<HashMap<usize, RangeAnalysisResult>>>,
    /// The integer data model the settings credit: how wide `int` and the
    /// narrow types are guaranteed to be.
    data_model: Cell<IntFacts>,
    /// Project-wide typedef aliases, so a declared `u64` is followed to the
    /// type it names before its width is asked.
    typedef_types: RefCell<std::sync::Arc<HashMap<String, String>>>,
}

impl CertRule for Int08C {
    fn rule_id(&self) -> &'static str {
        "INT08-C"
    }

    fn description(&self) -> &'static str {
        "Verify that all integer values are in range"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn cert_id(&self) -> &'static str {
        "INT08-C"
    }

    fn set_analysis_settings(&self, settings: &std::sync::Arc<AnalysisSettings>) {
        self.data_model.set(settings.facts);
    }

    fn set_project_context(&self, context: &crate::analyze::context::ProjectContext) {
        *self.typedef_types.borrow_mut() = context.typedef_types.clone();
    }

    fn set_visible_types(&self, types: &crate::analyze::context::VisibleTypes) {
        *self.typedef_types.borrow_mut() = types.typedef_types.clone();
    }

    fn set_function_cfgs(&self, cfgs: &Arc<HashMap<usize, FunctionCfg>>) {
        *self.function_cfgs.borrow_mut() = Arc::clone(cfgs);
    }

    fn set_vra_results(&self, results: &Arc<HashMap<usize, RangeAnalysisResult>>) {
        *self.vra_results.borrow_mut() = Arc::clone(results);
    }

    /// The truncating-store channel asks what a variable's value *is* at one
    /// program point, which only flow-sensitive ranges can answer soundly.
    fn needs_vra(&self) -> bool {
        true
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();
        let macros = const_eval::collect_macro_constants(node, source, self.data_model.get());

        // Each function gets its own `variables` scope: a same-named
        // variable in a different function is a different object, and
        // `collect_declarations` doesn't even see parameter declarations
        // (only `declaration`-kind locals), so a stale entry from one
        // function (e.g. a narrow `char c`) could leak into an unrelated
        // same-named variable in another function (e.g. an `int c`
        // parameter) and misfire here. Scope both the
        // collection and the check per `function_definition`, mirroring
        // EXP39-C/STR32-C's per-function reset pattern.
        let functions = query::find_descendants_of_kind(*node, "function_definition");
        if functions.is_empty() {
            let mut variables: HashMap<String, (String, usize)> = HashMap::new();
            self.collect_declarations(node, source, &mut variables);
            let types = float_typing::collect_variable_types(node, source);
            self.check_arithmetic_expressions(
                node,
                source,
                &variables,
                &types,
                &macros,
                &mut violations,
            );
            self.check_truncating_stores(node, source, &variables, &macros, &mut violations);
        } else {
            for func in functions {
                let mut variables: HashMap<String, (String, usize)> = HashMap::new();
                self.collect_declarations(&func, source, &mut variables);
                let types = float_typing::collect_variable_types(&func, source);
                self.check_arithmetic_expressions(
                    &func,
                    source,
                    &variables,
                    &types,
                    &macros,
                    &mut violations,
                );
                self.check_truncating_stores(&func, source, &variables, &macros, &mut violations);
            }
        }

        violations
    }
}

impl Int08C {
    /// Collect variable declarations and their types
    fn collect_declarations(
        &self,
        node: &Node,
        source: &str,
        variables: &mut HashMap<String, (String, usize)>,
    ) {
        for n in query::find_descendants_of_kind(*node, "declaration") {
            let decl_text = get_node_text(&n, source);

            // Extract type and variable name
            if let Some((var_type, var_name)) = self.parse_declaration(&decl_text) {
                variables.insert(var_name, (var_type, n.start_position().row + 1));
            }
        }
    }

    /// Parse declaration to extract type and variable name
    fn parse_declaration(&self, decl_text: &str) -> Option<(String, String)> {
        let parts: Vec<&str> = decl_text.split_whitespace().collect();

        if parts.len() >= 2 {
            // Handle types like "int x", "unsigned int x", "long x"
            if parts.len() >= 3 && (parts[0] == "unsigned" || parts[0] == "signed") {
                // "unsigned int x" or "signed int x"
                let var_type = format!("{} {}", parts[0], parts[1]);
                let var_name = parts[2]
                    .trim_end_matches(';')
                    .trim_end_matches(',')
                    .split('=')
                    .next()?
                    .trim()
                    .to_string();
                return Some((var_type, var_name));
            } else {
                // Simple type like "int x" or "long x"
                let var_type = parts[0].to_string();
                let var_name = parts[1]
                    .trim_end_matches(';')
                    .trim_end_matches(',')
                    .split('=')
                    .next()?
                    .trim()
                    .to_string();
                return Some((var_type, var_name));
            }
        }

        None
    }

    /// Check arithmetic expressions for overflow risks
    fn check_arithmetic_expressions(
        &self,
        node: &Node,
        source: &str,
        variables: &HashMap<String, (String, usize)>,
        types: &HashMap<String, String>,
        macros: &MacroConstantMap,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Check if this is a binary expression (arithmetic)
        if node.kind() == "binary_expression" {
            if let Some(op) = node.child_by_field_name("operator") {
                let op_text = get_node_text(&op, source);

                // `/`, `%` and `>>` are excluded entirely: none of them can
                // grow a value's magnitude past whatever the dividend/shiftee
                // already was, so a narrow-typed operand promoted to `int`
                // can never make one of these exceed `int`'s range -- unlike
                // `+`/`-`/`*`/`<<`, which can grow magnitude
                // and so are still worth checking below.
                if matches!(op_text.trim(), "+" | "-" | "*" | "<<") {
                    // Get the operands
                    if let (Some(left), Some(right)) = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    ) {
                        // Check if operands involve narrow integer types
                        let left_vars = self.extract_variables(&left, source);
                        let right_vars = self.extract_variables(&right, source);

                        let mut all_vars: HashSet<String> = HashSet::new();
                        all_vars.extend(left_vars);
                        all_vars.extend(right_vars);

                        let mut narrow_vars: Vec<(&String, &String)> = all_vars
                            .iter()
                            .filter_map(|var| {
                                variables.get(var).and_then(|(var_type, _)| {
                                    self.is_narrow_integer_type(var_type)
                                        .then_some((var, var_type))
                                })
                            })
                            .collect();
                        // `all_vars` is a HashSet, so its iteration order is
                        // reseeded per process. The message names
                        // `narrow_vars[0]`, which made two runs of the same
                        // binary on the same tree report a different variable
                        // for one expression (`min_c` vs `max_c` at
                        // curl/src/tool_urlglob.c:265). Sort so the pick is
                        // stable -- see the MSC04-C determinism task, whose
                        // SCC-path half is the same defect.
                        narrow_vars.sort_unstable_by(|a, b| a.0.cmp(b.0));

                        if narrow_vars.is_empty() {
                            // No narrow-typed operand at all -- not this
                            // rule's concern (plain `int`/`long` overflow is
                            // INT32-C's, see is_narrow_integer_type's doc).
                        } else if (op_text.trim() == "+" || op_text.trim() == "-")
                            && self.narrow_sums_fit_int()
                        {
                            // `+`/`-` of narrow (char/short) operands cannot
                            // overflow a promoted `int` twice as wide as the
                            // widest of them: even unsigned short's 65535
                            // summed or differenced with another narrow value
                            // tops out in the low hundred thousands, nowhere
                            // near a 32-bit INT_MAX. Provably safe by
                            // construction -- nothing to flag. ISO C
                            // guarantees `int` only 16 bits, where 32767 +
                            // 1 already overflows, so without a declared data
                            // model the sum goes to the range check below.
                        } else if self.promoted_arithmetic_overflows_int(
                            node, source, types, macros, variables,
                        ) {
                            // `*`/`<<` CAN overflow a narrow-typed operand's
                            // promoted range (e.g. `unsigned short * unsigned
                            // short` can exceed INT_MAX), so these are the
                            // only operators left that need an actual bound
                            // check -- and only a *proven* one fires.
                            let (var, var_type) = narrow_vars[0];
                            if !self.has_overflow_protection(node, var, var_type, source) {
                                violations.push(RuleViolation {
                                    rule_id: self.rule_id().to_string(),
                                    message: format!(
                                        "Arithmetic '{}' can leave the range of the 'int' its operands promote to (operand '{}' is '{}')",
                                        get_node_text(node, source).split_whitespace().collect::<Vec<_>>().join(" "),
                                        var,
                                        var_type
                                    ),
                                    severity: self.severity(),
                                    line: node.start_position().row + 1,
                                    column: node.start_position().column + 1,
                                    file_path: String::new(),
                                    suggestion: Some(format!(
                                        "Compute in a wider type (e.g., 'long' instead of '{}') or bound the operands before the operation",
                                        var_type
                                    )),
                                    requires_manual_review: None,
                                });
                                // Only report once per expression
                                return;
                            }
                        }
                    }
                }
            }
        }

        // Recursively check children
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.check_arithmetic_expressions(&child, source, variables, types, macros, violations);
        }
    }

    /// Stores whose value provably does not fit the narrow object they are
    /// stored into.
    ///
    /// ```c
    /// short a = 32000, b = 1000;
    /// short result = a + b;      /* 33000 truncates to -32536 */
    /// ```
    ///
    /// The *arithmetic* there is correct and deliberately not flagged: both
    /// operands promote to `int` and 33000 fits it comfortably (an earlier fix
    /// moved this shape out of tests/fail for exactly that reason). The
    /// **store** is the defect, and it is what this rule's own title asks
    /// about -- verify that all integer values are in range. Nothing else in
    /// the suite catches it: INT31-C's conversion check compares DECLARED
    /// widths, so `short = short + short` is width-equal and it stays silent
    /// (a value-based channel there is its own task), and INT32-C's premise
    /// is about the arithmetic, which is fine here.
    ///
    /// Both rules firing would be acceptable under
    /// `docs/design/cross-rule-overlap.md`; INT08-C takes it because the
    /// promoted-range machinery is already wired here.
    ///
    /// Definite only. The stored range has to lie ENTIRELY outside the
    /// destination's, which in practice means operands the range engine can
    /// resolve to constants -- a range merely straddling the bound is a
    /// *possible* truncation and not this rule's claim. That is why the
    /// expected volume is low: this is recall work, not FP work.
    ///
    /// Whether the store is reachable is the range engine's answer, not this
    /// rule's. Juliet's CWE-190 good sink stores inside a branch its own
    /// condition contradicts:
    ///
    /// ```c
    /// data = CHAR_MAX;
    /// if (data < CHAR_MAX) { char result = data + 1; }   /* never runs */
    /// ```
    ///
    /// VRA once carried `data` into that branch as `[127, 127]`, and this
    /// check withdrew its claim whenever any operand had a dominating
    /// comparison -- which also withdrew it from `if (data == CHAR_MAX)`,
    /// where the guard PROVES the truncation (44 true positives in the same
    /// cohort). Since an earlier fix a contradicted branch has no range entry, so
    /// `stored_value_range` returns `None` there and the store is never
    /// judged; a satisfiable guard leaves the range it admits. No gate of
    /// this rule's own is needed, and none is applied.
    fn check_truncating_stores(
        &self,
        node: &Node,
        source: &str,
        variables: &HashMap<String, (String, usize)>,
        macros: &MacroConstantMap,
        violations: &mut Vec<RuleViolation>,
    ) {
        for (destination, value) in Self::collect_stores(node, source) {
            let Some((var_type, _)) = variables.get(&destination) else {
                continue;
            };
            if !self.is_narrow_integer_type(var_type) {
                continue;
            }
            let Some(width) = integer_type_width(var_type, self.data_model.get()) else {
                continue;
            };
            let Some(range) = self.stored_value_range(&value, source, macros) else {
                continue;
            };
            // An open end is the limit of some type the data model leaves
            // unfixed, and a guard written against another limit
            // (`d <= UCHAR_MAX` after `d = ULONG_MAX`) is not related to it
            // by the ranges, so judging the store would call the guarded
            // branch a truncation. That is the only shape skipped: where
            // the width is fixed the end is a real value, and a store no
            // limit guard governs is a truncation on every implementation.
            // The guard has to bound the open end toward the destination, on
            // the branch the store is in: a cap for an open top, a floor for
            // an open bottom.
            let width_open = self.value_width_is_open(&value, source);
            let open_top = data_model::is_open_top(range.max);
            let open_bottom = data_model::is_open_bottom(range.min);
            if width_open && (open_top || open_bottom) {
                let bounds = guard_dominance::dominating_limit_bounds(&value, &value, source);
                if (!open_top || bounds.top) && (!open_bottom || bounds.bottom) {
                    continue;
                }
            }
            // The width it is guaranteed: a value outside that range is
            // truncated on the narrowest target the data model allows.
            if !Self::range_is_entirely_outside(&range, width.min, is_unsigned_type(var_type)) {
                continue;
            }
            let qualifier = if width.max.is_some() {
                String::new()
            } else {
                format!(" where it has only the {} bits ISO C guarantees", width.min)
            };
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                message: format!(
                    "Value of '{}' is {} and cannot be represented in '{} {}'{} -- the store truncates",
                    get_node_text(&value, source)
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" "),
                    if open_top && (width_open || !self.value_fits_i64(&value, source, macros)) {
                        format!("at least {}", range.min)
                    } else if width_open && open_bottom {
                        format!("at most {}", range.max)
                    } else if range.min == range.max {
                        range.min.to_string()
                    } else {
                        format!("in [{}, {}]", range.min, range.max)
                    },
                    var_type,
                    destination,
                    qualifier
                ),
                severity: self.severity(),
                line: value.start_position().row + 1,
                column: value.start_position().column + 1,
                file_path: String::new(),
                suggestion: Some(format!(
                    "Widen '{}' to a type that holds the computed value, or bound the value before storing it",
                    destination
                )),
                requires_manual_review: None,
            });
        }
    }

    /// Whether the data model leaves open the width of what `value` reads,
    /// so that a range end at a type's limit is an unknown and not a number.
    ///
    /// Decided from the facts first: when they fix the exact width of every
    /// integer rank (every data model but iso) no limit is open, whatever the
    /// declaration looks like. Only when a rank is unknown is the type of
    /// each variable read consulted, resolved from its own declaration
    /// (qualifiers, storage classes and parameters included); one whose
    /// width the facts fix is a number.
    fn value_width_is_open(&self, value: &Node, source: &str) -> bool {
        let facts = self.data_model.get();
        const RANKS: [Rank; 5] = [
            Rank::Char,
            Rank::Short,
            Rank::Int,
            Rank::Long,
            Rank::LongLong,
        ];
        if RANKS.iter().all(|r| facts.width_known(*r)) {
            return false;
        }
        !self
            .value_types(value, source)
            .iter()
            .any(|(_, width)| width.max.is_some())
    }

    /// Whether a range end at the `i64` limit is a bound of what `value`
    /// reads, and not the clamp that stands for something wider or unknown.
    ///
    /// It is when every name `value` reads is a macro constant or a variable
    /// declared with a type spelling the facts give an exact width, which is
    /// not an unsigned type of 64 bits or more (its top does not fit). A
    /// variable declared through a typedef never counts: the ranges are
    /// seeded from the spelling alone and know nothing of what an alias
    /// names, so the end there is the clamp whatever the alias resolves to.
    fn value_fits_i64(&self, value: &Node, source: &str, macros: &MacroConstantMap) -> bool {
        query::find_descendants_of_kind(*value, "identifier")
            .iter()
            .all(|id| match self.identifier_type(id, source) {
                Some((unsigned, width, aliased)) => {
                    !aliased && width.max.is_some_and(|m| !unsigned || m < 64)
                }
                None => macros.contains_key(get_node_text(id, source)),
            })
    }

    /// `(is unsigned, width)` for each integer variable `value` reads whose
    /// declaration spells a type the facts recognise. A variable declared
    /// through a typedef is left out: the alias map is keyed by name alone, so
    /// it can answer for a same-named alias from another scope or file, and
    /// an alias never counts as bounded.
    fn value_types(&self, value: &Node, source: &str) -> Vec<(bool, data_model::IntWidth)> {
        query::find_descendants_of_kind(*value, "identifier")
            .iter()
            .filter_map(|id| self.identifier_type(id, source))
            .filter(|(_, _, aliased)| !aliased)
            .map(|(unsigned, width, _)| (unsigned, width))
            .collect()
    }

    /// The signedness and width of the variable `id` resolves to, following
    /// the typedef chain of its declared type first, and whether that took
    /// following an alias.
    fn identifier_type(
        &self,
        id: &Node,
        source: &str,
    ) -> Option<(bool, data_model::IntWidth, bool)> {
        let name = get_node_text(id, source);
        let declared = ast_utils::resolve_identifier_declared_type(id, name, source)?;
        let ty = overflow_helpers::resolve_typedef_chain(&declared, &self.typedef_types.borrow());
        let width = integer_type_width(&ty, self.data_model.get())?;
        Some((is_unsigned_type(&ty), width, ty != declared.trim()))
    }

    /// Every `(destination name, stored expression)` pair under `node`: both
    /// `short r = a + b;` and a later `r = a + b;`.
    ///
    /// Only a bare identifier destination counts. A field, subscript or
    /// dereference names an object whose declared type this rule's
    /// `variables` map does not hold, and guessing one is how the inverted
    /// premise an earlier fix removed got in.
    fn collect_stores<'a>(node: &Node<'a>, source: &str) -> Vec<(String, Node<'a>)> {
        let mut stores = Vec::new();
        for init in query::find_descendants_of_kind(*node, "init_declarator") {
            let (Some(declarator), Some(value)) = (
                init.child_by_field_name("declarator"),
                init.child_by_field_name("value"),
            ) else {
                continue;
            };
            if declarator.kind() == "identifier" {
                stores.push((get_node_text(&declarator, source).to_string(), value));
            }
        }
        for assign in query::find_descendants_of_kind(*node, "assignment_expression") {
            if assign.child_by_field_name("operator").map(|o| o.kind()) != Some("=") {
                continue;
            }
            let (Some(left), Some(right)) = (
                assign.child_by_field_name("left"),
                assign.child_by_field_name("right"),
            ) else {
                continue;
            };
            if left.kind() == "identifier" {
                stores.push((get_node_text(&left, source).to_string(), right));
            }
        }
        stores
    }

    /// The range of a stored expression, evaluated with the **flow-sensitive**
    /// ranges VRA has at this exact program point.
    ///
    /// The type's promoted range is the wrong seed here -- that is what proves
    /// an arithmetic expression *can* leave `int`, whereas this channel has to
    /// prove a specific value *does* leave the destination. A backward scan for
    /// the variable's last resolvable assignment is wrong too, and not merely
    /// imprecise: in
    ///
    /// ```c
    /// char data = ' ';
    /// if (cond) { data = 2; }        /* the value that reaches the store */
    /// char result = data * data;
    /// ```
    ///
    /// it walks past the nested assignment and reports 32 * 32 with full
    /// confidence. That is Juliet's `goodG2B` shape, so the first thing such a
    /// scan does is flag the *fixed* function. Only a real dataflow answer is
    /// admissible for a claim this definite; no VRA result means no finding.
    fn stored_value_range(
        &self,
        value: &Node,
        source: &str,
        macros: &MacroConstantMap,
    ) -> Option<ValueRange> {
        // An explicit cast at the top of the stored value is the narrowing
        // conversion this rule judges, written out (`char c = (char)data;`):
        // the value it converts is what must fit. Range evaluation gives a
        // cast the range of its type, which would hide the truncation.
        let mut converted = *value;
        while matches!(
            converted.kind(),
            "cast_expression" | "parenthesized_expression"
        ) {
            let inner = if converted.kind() == "cast_expression" {
                converted.child_by_field_name("value")
            } else {
                converted.named_child(0)
            };
            let Some(inner) = inner else { break };
            converted = inner;
        }
        let var_ranges = vra_access::var_ranges_replay_at(
            &self.function_cfgs.borrow(),
            &self.vra_results.borrow(),
            &converted,
            source,
            macros,
        )?;
        const_eval::try_evaluate_range(&converted, source, macros, &var_ranges)
    }

    /// Does no value in `range` fit a `width`-bit integer of this signedness?
    ///
    /// Deliberately stronger than `!fits_in_*`, which is true of a range that
    /// merely straddles the bound -- the same distinction
    /// `expression_overflows_signed_vra` draws against `expression_fits_*`.
    fn range_is_entirely_outside(range: &ValueRange, width: u32, unsigned: bool) -> bool {
        if width == 0 || width >= 64 {
            return false;
        }
        let (type_min, type_max) = if unsigned {
            (0i64, (1i64 << width) - 1)
        } else {
            (-(1i64 << (width - 1)), (1i64 << (width - 1)) - 1)
        };
        range.min > type_max || range.max < type_min
    }

    /// True only when interval arithmetic over the operands' promoted
    /// ranges *proves* that `expr` (a `*`/`<<` already known to involve a
    /// narrow-typed operand) can leave the narrowest `int` the data model allows. Seeds every
    /// narrow-typed variable in scope with its promoted-type range so
    /// `const_eval::try_evaluate_range` can walk the whole expression tree,
    /// handling nested parens, literals and `#define` constants along the
    /// way.
    ///
    /// Positive-only, deliberately. An operand whose range cannot be resolved
    /// -- a struct field, a subscript, a call result, an unrelated wide
    /// variable -- yields `false` rather than falling back to a guard-text
    /// heuristic. Whatever overflow risk such an expression carries is the
    /// *wide* operand's, and `int` overflow is INT32-C's concern, not this
    /// rule's (see `is_narrow_integer_type`'s doc). Falling back re-emitted
    /// the very inverted premise an earlier fix fixed, on every expression the
    /// range engine could not resolve -- in real code, most of them.
    ///
    /// This channel has zero measured recall: zero findings on
    /// the official real-world run (sqc-0.4.336-117d1624, all nine oracle
    /// codebases) and absent from Juliet's own CWE-190/191/197 rule
    /// breakdowns. Not a wiring bug -- the requirement that the WHOLE
    /// expression resolve is apparently just rarely satisfied by a narrow-var
    /// arithmetic expression in either corpus. Kept enabled anyway: CERT
    /// rates INT08-C Medium/P4/L3, and a correct rule with no demonstrated
    /// recall is a legitimate thing to keep -- just don't expect it to
    /// contribute real-world or Juliet volume.
    fn promoted_arithmetic_overflows_int(
        &self,
        expr: &Node,
        source: &str,
        types: &HashMap<String, String>,
        macros: &MacroConstantMap,
        variables: &HashMap<String, (String, usize)>,
    ) -> bool {
        // Floating-point arithmetic is not integer overflow. `(float)x *
        // (1.0f/31)` reaches this check only because a narrow variable
        // appears somewhere in it; without the guard its fate would rest on
        // however `try_evaluate_range` happens to treat a float literal.
        if float_typing::expr_is_float_by_name_map(expr, source, types, &StructFieldTypes::new()) {
            return false;
        }

        // A call result is a WIDE operand whatever its range: `b * rand()`
        // leaves `int` because `rand()` reaches `INT_MAX`, not because `b` is
        // a `char`. The range engine now bounds a standard PRNG by contract,
        // which would otherwise turn the policy above on its
        // head for exactly the calls it can resolve; the policy is about
        // whose overflow it is, not about what resolves.
        if query::find_first_descendant(*expr, |n| n.kind() == "call_expression").is_some() {
            return false;
        }

        // What the range engine knows at this point narrows each type range.
        // A function it analyzed with no ranges reaching `expr` is a branch it
        // proves never runs, and nothing computed there is a value the
        // program holds (Juliet's `if (data < SHRT_MAX)` good sink after
        // `data = SHRT_MAX`).
        let (cfgs, vra) = (self.function_cfgs.borrow(), self.vra_results.borrow());
        let flow = vra_access::var_ranges_replay_at(&cfgs, &vra, expr, source, macros);
        let analyzed = crate::utility::cert_c::ast_utils::find_containing_function(expr)
            .is_some_and(|f| {
                vra.contains_key(&f.start_byte()) && cfgs.contains_key(&f.start_byte())
            });
        if analyzed && flow.is_none() {
            return false;
        }
        let mut var_ranges: VarRangeMap = HashMap::new();
        // A plain `char` known to hold a value its every-target range leaves
        // out (`char c = -3`) holds it where `char` is signed and its
        // unsigned counterpart (253) where it is not: both readings, kept for
        // a shift with no range below.
        let mut char_readings: Vec<(String, ValueRange, ValueRange)> = Vec::new();
        for (name, (var_type, _)) in variables {
            if let Some(range) = self.promoted_range_for_type(var_type) {
                let known = flow.as_ref().and_then(|f| f.get(name));
                let range = match known {
                    Some(known) if known.min <= range.max && range.min <= known.max => {
                        ValueRange::new(known.min.max(range.min), known.max.min(range.max))
                    }
                    Some(known) if var_type.trim() == "char" => {
                        if let Some(readings) = self.plain_char_readings(known) {
                            char_readings.push((name.clone(), readings.0, readings.1));
                        }
                        range
                    }
                    _ => range,
                };
                var_ranges.insert(name.clone(), range);
            }
        }

        // Against the narrowest `int` the data model allows: 32 bits on a
        // declared model, 16 under ISO C's guarantees.
        // A shift whose range would leave `i64` has none
        // (`ValueRange::shl`); its least value, computed wide, still says
        // whether it surely leaves `int` (`c << 62`).
        let int_bits = self.data_model.get().min_width(Rank::Int);
        match const_eval::try_evaluate_range(expr, source, macros, &var_ranges) {
            Some(range) => !range.fits_in_signed(int_bits),
            None => {
                let int_max = (1i128 << (int_bits - 1)) - 1;
                let leaves_int = |ranges: &VarRangeMap| {
                    const_eval::left_shift_surely_exceeds(expr, source, macros, ranges, int_max)
                        || negative_left_shift_surely_below(
                            expr,
                            source,
                            macros,
                            ranges,
                            -(int_max + 1),
                        )
                };
                if leaves_int(&var_ranges) {
                    return true;
                }
                if char_readings.is_empty() {
                    return false;
                }
                let (mut signed, mut unsigned) = (var_ranges.clone(), var_ranges);
                for (name, as_signed, as_unsigned) in char_readings {
                    signed.insert(name.clone(), as_signed);
                    unsigned.insert(name, as_unsigned);
                }
                leaves_int(&signed) && leaves_int(&unsigned)
            }
        }
    }

    /// The two readings of a plain `char` known to hold `known`, a range its
    /// every-target range leaves out: as a `signed char` and as an
    /// `unsigned char`, the same bits. `None` unless `known` lies wholly on
    /// one side, below zero or above `SCHAR_MAX`, within the values either
    /// signedness can hold.
    fn plain_char_readings(&self, known: &ValueRange) -> Option<(ValueRange, ValueRange)> {
        let model = self.data_model.get();
        let signed = const_eval::guaranteed_range_for_type("signed char", model)?;
        let unsigned = const_eval::guaranteed_range_for_type("unsigned char", model)?;
        let modulus = unsigned.max.checked_add(1)?;
        if known.min >= signed.min && known.max < 0 {
            Some((
                *known,
                ValueRange::new(known.min + modulus, known.max + modulus),
            ))
        } else if known.min > signed.max && known.max <= unsigned.max {
            Some((
                ValueRange::new(known.min - modulus, known.max - modulus),
                *known,
            ))
        } else {
            None
        }
    }

    /// Whether `+` or `-` of two operands narrower than `int` always stays
    /// inside `int`: `int` is known to be wider than twice the widest of them.
    fn narrow_sums_fit_int(&self) -> bool {
        let model = self.data_model.get();
        match (
            model.range(false, Rank::Short),
            model.range(true, Rank::Int),
        ) {
            (Some((_, short_max)), Some((_, int_max))) => 2 * short_max <= int_max,
            _ => false,
        }
    }

    /// The value range a narrow integer type holds on every target the data
    /// model allows, after promotion to `int`: a witness range, since this
    /// channel proves an overflow rather than its absence
    /// ([`const_eval::guaranteed_range_for_type`]).
    fn promoted_range_for_type(&self, type_name: &str) -> Option<ValueRange> {
        const_eval::guaranteed_range_for_type(type_name, self.data_model.get())
    }

    /// Extract variable names from an expression
    fn extract_variables(&self, node: &Node, source: &str) -> HashSet<String> {
        query::find_descendants_of_kind(*node, "identifier")
            .into_iter()
            .map(|n| get_node_text(&n, source).trim().to_string())
            .collect()
    }

    /// Check if a type is a narrow integer type (prone to overflow)
    /// Per CERT INT08-C, narrow types are those smaller than int:
    /// char, short, and their signed/unsigned variants.
    /// int itself is NOT narrow - overflow on int is covered by INT32-C.
    ///
    /// Recorded in this rule's TOML as `[references] related = ["INT32-C"]`
    /// (cross-rule overlap policy:
    /// docs/design/cross-rule-overlap.md). This is a `related` tag, not a
    /// validated `defers_to` exception -- an earlier fix found only 16
    /// ground-truth-labeled co-located lines for this pair (all agree-FP),
    /// far short of the "every labeled instance" subsumption bar. If `int`
    /// is ever added back to the narrow-type set, it is a detection-behavior
    /// change and needs delta-adjudication before any precision claim.
    fn is_narrow_integer_type(&self, type_name: &str) -> bool {
        matches!(
            type_name,
            "short" | "char" | "signed short" | "unsigned short" | "signed char" | "unsigned char"
        )
    }

    /// Check if there's appropriate overflow protection for this expression
    fn has_overflow_protection(
        &self,
        expr_node: &Node,
        var_name: &str,
        _var_type: &str,
        source: &str,
    ) -> bool {
        // Find the containing scope
        let mut current = expr_node.parent();
        let mut scope: Option<Node> = None;

        while let Some(node) = current {
            if matches!(
                node.kind(),
                "compound_statement" | "function_definition" | "translation_unit" | "if_statement"
            ) {
                scope = Some(node);
                break;
            }
            current = node.parent();
        }

        if let Some(scope_node) = scope {
            // Look for overflow checks BEFORE this expression
            // Proper checks would be like: if (i >= INT_MAX) or if (i < INT_MAX)
            // NOT checks that use the overflowing expression itself like: if (i + 1 <= i)
            return self.find_proper_overflow_check(
                &scope_node,
                expr_node.start_position().row,
                var_name,
                source,
            );
        }

        false
    }

    /// Find proper overflow check that comes BEFORE the expression
    fn find_proper_overflow_check(
        &self,
        scope: &Node,
        expr_line: usize,
        var_name: &str,
        source: &str,
    ) -> bool {
        query::find_descendants_of_kind(*scope, "if_statement")
            .into_iter()
            .filter(|n| n.start_position().row < expr_line)
            .any(|n| {
                let Some(condition) = n.child_by_field_name("condition") else {
                    return false;
                };
                let cond_text = get_node_text(&condition, source);

                // Check for proper overflow protection patterns
                // Good: "i >= INT_MAX", "i < INT_MAX", "i > MAX_VALUE"
                // Bad: "i + 1 <= i" (uses the overflowing expression itself)
                cond_text.contains(var_name) && self.is_proper_range_check(&cond_text, var_name)
            })
    }

    /// Check if a condition is a proper range check
    fn is_proper_range_check(&self, condition: &str, var_name: &str) -> bool {
        // Proper checks compare the variable against limits like INT_MAX, MAX_VALUE
        // Not proper: checks that use arithmetic on the variable itself

        // Look for comparisons with MAX/MIN constants
        if (condition.contains("MAX") || condition.contains("MIN")) && condition.contains(var_name)
        {
            // Check that the variable appears WITHOUT arithmetic operators applied to it
            // e.g., "i >= INT_MAX" is good, but "i + 1 <= i" is bad
            let has_var_arithmetic = condition.contains(&format!("{} +", var_name))
                || condition.contains(&format!("{} -", var_name))
                || condition.contains(&format!("{} *", var_name))
                || condition.contains(&format!("{} /", var_name))
                || condition.contains(&format!("+ {}", var_name))
                || condition.contains(&format!("- {}", var_name));

            return !has_var_arithmetic;
        }

        false
    }
}

/// Whether `node`, `a << k` or `a <<= k`, falls below `limit` for every value
/// its operands' ranges allow: the left operand is negative throughout, and
/// its greatest value shifted by the least amount is already below `limit`
/// (`char c = -3; c << 62`). Computed in `i128`, where a shift of an `i64` by
/// less than 64 cannot wrap; the whole shift's range, which would leave
/// `i64`, is not formed. The negative counterpart of
/// `const_eval::left_shift_surely_exceeds`, kept to this rule so INT30-C and
/// INT32-C, which answer a negative left operand otherwise, do not move. An
/// amount that may be negative or reach 64 proves nothing.
fn negative_left_shift_surely_below(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    limit: i128,
) -> bool {
    let shifts = match node.kind() {
        "binary_expression" | "assignment_expression" => node
            .child_by_field_name("operator")
            .is_some_and(|op| matches!(op.kind(), "<<" | "<<=")),
        _ => false,
    };
    if !shifts {
        return false;
    }
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return false;
    };
    let range_of = |n: &Node| const_eval::try_evaluate_range(n, source, macros, var_ranges);
    let (Some(value), Some(amount)) = (range_of(&left), range_of(&right)) else {
        return false;
    };
    if value.max >= 0 || amount.min < 0 || amount.max > 63 {
        return false;
    }
    (i128::from(value.max) << amount.min) < limit
}
