// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! MSC32-C: Properly seed pseudorandom number generators
//!
//! This rule detects calls to random number generation functions (rand, random)
//! without a prior call to seed functions (srand, srandom) in the same function scope.
//!
//! ## Examples:
//!
//! **Non-compliant:**
//! ```c
//! void func(void) {
//!     printf("%d\n", rand());  // VIOLATION: rand() called without srand()
//! }
//! ```
//!
//! **Compliant:**
//! ```c
//! void func(void) {
//!     srand(time(NULL));       // OK: srand() called before rand()
//!     printf("%d\n", rand());
//! }
//! ```
//!
//! ## Detection Strategy:
//! - Find function definitions
//! - Track calls to seed functions (srand, srandom)
//! - Track calls to RNG functions (rand, random)
//! - Report violations if RNG called without prior seed
//!
//! ## The rand48 family and caller-state generators
//!
//! The generator set follows the declared environment. Where POSIX holds
//! (declared, or assumed by the default preset), the XSI `drand48` family
//! is read: `lrand48`, `drand48` and `mrand48` draw from a state that only
//! `srand48`, `seed48` or `lcong48` seed, so a draw with no seeding call of
//! that family before it in the function is reported (a seed of another
//! family, `srand` included, does not count), and a seeding call whose
//! argument is a constant is reported at the call: it gives the same
//! sequence on every run.
//!
//! A caller-state generator draws from the object its argument points to,
//! so it is judged by that object's initial state: `erand48`, `nrand48` and
//! `jrand48` (their `xsubi` array) where POSIX holds, and `rand_r` (its
//! seed) only on a declared edition before POSIX.1-2024, which removed it.
//! A local object never written before the draw, or written only with
//! constants, is reported at the draw; one written from anything else
//! (`seed = time(NULL);`) is not. An object whose address goes to another
//! call, a parameter, or a file-scope object is not judged.

use super::super::{CertRule, RuleViolation};
use crate::analyze::const_eval::{self, ConstantNameSets, MacroConstantMap};
use crate::manifest::Severity;
use crate::settings::{AnalysisSettings, PosixState, PosixVersion};
use crate::utility::cert_c::ast_utils::{self, get_node_text};
use lang_parsing_substrate::query;
use std::cell::RefCell;
use std::sync::Arc;
use tree_sitter::Node;

#[derive(Default)]
pub struct Msc32C {
    /// The scan's settings, for whether POSIX holds and its edition.
    settings: RefCell<Option<Arc<AnalysisSettings>>>,
    /// The file being checked, as the scan spelled it.
    file: RefCell<Option<String>>,
}

impl CertRule for Msc32C {
    fn rule_id(&self) -> &'static str {
        "MSC32-C"
    }

    fn description(&self) -> &'static str {
        "Properly seed pseudorandom number generators"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn cert_id(&self) -> &'static str {
        "MSC32-C"
    }

    fn set_analysis_settings(&self, settings: &Arc<AnalysisSettings>) {
        *self.settings.borrow_mut() = Some(Arc::clone(settings));
    }

    fn set_file_path(&self, path: &std::path::Path) {
        *self.file.borrow_mut() = Some(path.to_string_lossy().into_owned());
    }

    fn scan(&self, node: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        self.check_node(node, source, violations);
    }
}

/// Which POSIX generators the environment declares.
#[derive(Clone, Copy)]
struct Generators {
    /// The XSI `drand48` family: POSIX holds.
    rand48: bool,
    /// `rand_r`: a declared edition before POSIX.1-2024.
    rand_r: bool,
}

/// What a caller-state generator's object holds at a draw.
#[derive(PartialEq)]
enum State {
    /// Never written before the draw.
    Unseeded,
    /// Written only with constants.
    Constant,
    /// Written from something that may differ between runs.
    Seeded,
    /// Not judged: its address escapes, or it is not a local object.
    Unknown,
}

impl Msc32C {
    fn check_node(&self, node: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        let generators = self.generators();
        // Check function definitions
        for func in query::find_descendants_of_kind(*node, "function_definition") {
            self.check_function(&func, source, violations);
            self.check_posix_generators(&func, source, generators, violations);
        }
    }

    /// The POSIX generators the settings declare for this file.
    fn generators(&self) -> Generators {
        let settings = self.settings.borrow();
        let Some(settings) = settings.as_deref() else {
            return Generators {
                rand48: false,
                rand_r: false,
            };
        };
        let state = settings.posix_for(self.file.borrow().as_deref());
        Generators {
            rand48: state.holds(),
            rand_r: matches!(
                state,
                PosixState::Declared(v, _) if v != PosixVersion::None && v < PosixVersion::Posix2024
            ),
        }
    }

    /// The `drand48` family's seeding and draws, and the caller-state
    /// generators' objects, in `func`.
    fn check_posix_generators(
        &self,
        func: &Node,
        source: &str,
        generators: Generators,
        violations: &mut Vec<RuleViolation>,
    ) {
        if !generators.rand48 && !generators.rand_r {
            return;
        }
        let Some(body) = func.child_by_field_name("body") else {
            return;
        };
        let mut seeded = false;
        for call in query::find_descendants_of_kind(body, "call_expression") {
            let Some(callee) = call
                .child_by_field_name("function")
                .filter(|f| f.kind() == "identifier")
            else {
                continue;
            };
            let name = get_node_text(&callee, source);
            let first_arg = call
                .child_by_field_name("arguments")
                .and_then(|a| a.named_child(0));
            match name {
                "srand48" | "seed48" | "lcong48" if generators.rand48 => {
                    seeded = true;
                    let constant = first_arg.is_some_and(|arg| {
                        if name == "srand48" {
                            is_constant(&arg, source)
                        } else {
                            object_state(&arg, &call, func, source) == State::Constant
                        }
                    });
                    if constant {
                        self.report(
                            &call,
                            format!(
                                "'{name}()' seeds the drand48 generators with a constant - every run draws the same sequence"
                            ),
                            violations,
                        );
                    }
                }
                "lrand48" | "drand48" | "mrand48" if generators.rand48 && !seeded => {
                    self.report(
                        &call,
                        format!(
                            "Pseudorandom number generator '{name}()' called without proper seeding - no srand48(), seed48() or lcong48() call seeds it first"
                        ),
                        violations,
                    );
                }
                "erand48" | "nrand48" | "jrand48" if generators.rand48 => {
                    self.check_caller_state(&call, name, first_arg, func, source, violations);
                }
                "rand_r" if generators.rand_r => {
                    self.check_caller_state(&call, name, first_arg, func, source, violations);
                }
                _ => {}
            }
        }
    }

    /// Report a caller-state draw whose object was never seeded, or only
    /// with constants.
    fn check_caller_state(
        &self,
        call: &Node,
        name: &str,
        arg: Option<Node>,
        func: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        let Some(arg) = arg else {
            return;
        };
        let why = match object_state(&arg, call, func, source) {
            State::Unseeded => "whose state is never seeded",
            State::Constant => "whose state is seeded only with constants",
            State::Seeded | State::Unknown => return,
        };
        self.report(
            call,
            format!(
                "Pseudorandom number generator '{name}()' draws from '{}' {why} - every run draws the same sequence",
                get_node_text(&arg, source)
            ),
            violations,
        );
    }

    fn report(&self, call: &Node, message: String, violations: &mut Vec<RuleViolation>) {
        violations.push(RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::Medium,
            message,
            file_path: String::new(),
            line: call.start_position().row + 1,
            column: call.start_position().column + 1,
            suggestion: Some(
                "Seed the generator's state from a source that differs between runs (e.g., time() or /dev/urandom)"
                    .to_string(),
            ),
            ..Default::default()
        });
    }

    fn check_function(&self, func: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        // Get function body
        let body = match func.child_by_field_name("body") {
            Some(b) => b,
            None => return,
        };

        // Track whether we've seen a seed call
        let mut has_seed = false;

        // Track all function calls in order
        let mut calls = Vec::new();
        self.collect_calls(&body, source, &mut calls);

        // Check each call
        for call in &calls {
            if self.is_seed_function(&call.func_name) {
                has_seed = true;
            } else if self.is_rng_function(&call.func_name) {
                if !has_seed {
                    // RNG called without prior seed
                    self.report_violation_at(call.line, call.column, &call.func_name, violations);
                }
            }
        }
    }

    fn collect_calls(&self, node: &Node, source: &str, calls: &mut Vec<FunctionCall>) {
        for call_node in query::find_descendants_of_kind(*node, "call_expression") {
            if let Some(function) = call_node.child_by_field_name("function") {
                let func_name = &source[function.start_byte()..function.end_byte()];
                calls.push(FunctionCall {
                    line: call_node.start_position().row + 1,
                    column: call_node.start_position().column + 1,
                    func_name: func_name.to_string(),
                });
            }
        }
    }

    fn is_seed_function(&self, name: &str) -> bool {
        matches!(name, "srand" | "srandom" | "seed_r")
    }

    fn is_rng_function(&self, name: &str) -> bool {
        matches!(name, "rand" | "random")
    }

    fn report_violation_at(
        &self,
        line: usize,
        column: usize,
        func_name: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        violations.push(RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::Medium,
            message: format!(
                "Pseudorandom number generator '{}()' called without proper seeding - will produce predictable sequences",
                func_name
            ),
            file_path: String::new(),
            line,
            column,
            suggestion: Some(format!(
                "Call srand() or srandom() with a non-deterministic seed (e.g., from time() or /dev/urandom) before calling {}()",
                func_name
            )),
            ..Default::default()
        });
    }
}

struct FunctionCall {
    line: usize,
    column: usize,
    func_name: String,
}

/// Whether `node` is a compile-time constant: a literal, a macro or
/// enumerator, or arithmetic over them.
fn is_constant(node: &Node, source: &str) -> bool {
    const_eval::is_compile_time_constant_expr(
        node,
        source,
        &MacroConstantMap::default(),
        ConstantNameSets::none(),
    )
}

/// The object a caller-state argument points to: `x` for `&x`, `x` (an
/// array) and `&x[0]`, through parentheses and casts.
fn pointed_object<'a>(arg: &Node<'a>) -> Option<Node<'a>> {
    let mut n = *arg;
    loop {
        n = match n.kind() {
            "parenthesized_expression" => n.named_child(0)?,
            "cast_expression" => n.child_by_field_name("value")?,
            "pointer_expression"
                if n.child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&") =>
            {
                let inner = n.child_by_field_name("argument")?;
                match inner.kind() {
                    "subscript_expression" => inner.child_by_field_name("argument")?,
                    _ => inner,
                }
            }
            "identifier" => return Some(n),
            _ => return None,
        };
    }
}

/// What the local object `arg` points to holds when `call` draws from it,
/// read from its declaration and every write to it in `func` before the
/// call (ADR-0006: each occurrence by its resolved declaration).
fn object_state(arg: &Node, call: &Node, func: &Node, source: &str) -> State {
    let Some(object) = pointed_object(arg) else {
        return State::Unknown;
    };
    let name = get_node_text(&object, source);
    let Some((decl, declarator)) = ast_utils::resolve_identifier_declarator(&object, name, source)
    else {
        return State::Unknown;
    };
    let local = decl.kind() == "declaration"
        && decl.start_byte() >= func.start_byte()
        && decl.end_byte() <= func.end_byte();
    if !local {
        return State::Unknown;
    }
    let mut constant = false;
    let mut seeded = false;
    // The resolver hands back the declarator that binds the name; its
    // initializer, if any, is on the enclosing `init_declarator`.
    let init = std::iter::successors(Some(declarator), |n| n.parent())
        .take_while(|n| n.id() != decl.id())
        .find(|n| n.kind() == "init_declarator");
    if let Some(init) = init {
        match init.child_by_field_name("value") {
            Some(v) if initializer_is_constant(&v, source) => constant = true,
            Some(_) => seeded = true,
            None => {}
        }
    } else if get_node_text(&decl, source)
        .split_whitespace()
        .any(|w| w == "static")
    {
        // A static object with no initializer starts as zero.
        constant = true;
    }
    for occurrence in query::find_descendants_of_kind(*func, "identifier") {
        if occurrence.start_byte() >= call.start_byte()
            || get_node_text(&occurrence, source) != name
            || occurrence.id() == object.id()
        {
            continue;
        }
        let same = ast_utils::resolve_identifier_declarator(&occurrence, name, source)
            .is_some_and(|(_, d)| d.id() == declarator.id());
        if !same {
            continue;
        }
        match write_to(&occurrence, source) {
            Write::Constant => constant = true,
            Write::Seeded => seeded = true,
            Write::Escapes => return State::Unknown,
            Write::None => {}
        }
    }
    if seeded {
        State::Seeded
    } else if constant {
        State::Constant
    } else {
        State::Unseeded
    }
}

/// What one occurrence of the object does to it.
enum Write {
    /// Stores a constant (`s = 42;`, `x[0] = 1;`), or changes it by one
    /// (`s += 1;`, `s++`).
    Constant,
    /// Stores something else.
    Seeded,
    /// Hands its address or array to a call, which may write it.
    Escapes,
    /// Reads it.
    None,
}

const GENERATOR_CALLS: &[&str] = &[
    "rand_r", "erand48", "nrand48", "jrand48", "seed48", "lcong48",
];

fn write_to(occurrence: &Node, source: &str) -> Write {
    // Climb to the lvalue or argument the occurrence is the base of.
    let mut at = *occurrence;
    while let Some(p) = at.parent() {
        let base = match p.kind() {
            "subscript_expression" => p.child_by_field_name("argument"),
            "parenthesized_expression" => p.named_child(0),
            _ => None,
        };
        if base.is_some_and(|b| b.id() == at.id()) {
            at = p;
        } else {
            break;
        }
    }
    let Some(parent) = at.parent() else {
        return Write::None;
    };
    match parent.kind() {
        "assignment_expression"
            if parent
                .child_by_field_name("left")
                .is_some_and(|l| l.id() == at.id()) =>
        {
            match parent.child_by_field_name("right") {
                Some(rhs) if is_constant(&rhs, source) => Write::Constant,
                Some(_) => Write::Seeded,
                None => Write::None,
            }
        }
        "update_expression" => Write::Constant,
        "pointer_expression"
            if parent
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "&") =>
        {
            if passed_to_generator(&parent, source) {
                Write::None
            } else {
                Write::Escapes
            }
        }
        "argument_list" => {
            if passed_to_generator(&at, source) {
                Write::None
            } else {
                Write::Escapes
            }
        }
        _ => Write::None,
    }
}

/// Whether `arg` is an argument of a generator call that only draws from
/// or seeds the object, which is no write of a new seed.
fn passed_to_generator(arg: &Node, source: &str) -> bool {
    arg.parent()
        .filter(|l| l.kind() == "argument_list")
        .and_then(|l| l.parent())
        .and_then(|c| c.child_by_field_name("function"))
        .is_some_and(|f| GENERATOR_CALLS.contains(&get_node_text(&f, source)))
}

/// Whether an initializer is a constant, or a braced list of constants.
fn initializer_is_constant(value: &Node, source: &str) -> bool {
    if value.kind() == "initializer_list" {
        let mut cursor = value.walk();
        let all = value
            .named_children(&mut cursor)
            .filter(|c| c.kind() != "comment")
            .all(|c| initializer_is_constant(&c, source));
        return all;
    }
    is_constant(value, source)
}
