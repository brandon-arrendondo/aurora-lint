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
//! The generator set follows the declared environment, read for the whole
//! project as the other POSIX-dependent rules read it. Where a POSIX
//! edition is declared, and under the default preset, the XSI `drand48`
//! family is read. `lrand48`, `drand48` and `mrand48` draw from a state
//! that only `srand48`, `seed48` or `lcong48` seed: a draw is reported when
//! no seeding call of that family in the file is compiled wherever the draw
//! is (a seed of another family, `srand` included, does not count; a
//! seeding call in the draw's own function must come before it). Until
//! seeding is followed from the program's entry points, a seeding call in
//! any function of the file credits the draw. A seeding call whose argument
//! is an integer constant expression, or an array holding only those, is
//! reported at the call: it gives the same sequence on every run.
//!
//! A caller-state generator draws from the object its argument points to,
//! so it is judged by the state that object holds where the draw runs:
//! `erand48`, `nrand48` and `jrand48` (their `xsubi` array) under the same
//! facts, and `rand_r` (its seed) only on a declared edition before
//! POSIX.1-2024, which removed it. Each write to a local object (resolved
//! by declaration, ADR-0006) is a definition, and the ones that may reach
//! the draw over the function's control-flow graph, every preprocessor arm
//! a path (ADR-0010), are what it may hold: a scalar is reported when one of
//! them leaves it unset or holding a constant, an array when none of them
//! stores a value that differs between runs. A pointer argument is judged
//! by the object whose address it holds on every path, and not judged when
//! that is not known. An object whose address goes to any other call, a
//! parameter, a file-scope object or a structure member is not judged.
//!
//! A constant is what folds to an integer constant expression; a macro
//! counts only when its expansion folds, and a name nothing defines is no
//! proof of one. A call counts only when it names the library's generator:
//! a file's own function, object or macro of that name does not
//! ([`library_function_replaced`]), nor does a local or parameter.

use super::super::{CertRule, RuleViolation};
use crate::analyze::cfg::{BlockId, FunctionCfg};
use crate::analyze::const_eval::{self, MacroConstantMap};
use crate::analyze::context::ProjectContext;
use crate::analyze::dataflow::{compute_reaching_definitions, Definition, DefinitionKind};
use crate::analyze::noreturn::library_function_replaced;
use crate::analyze::preproc_arms::{arms_reaching, MacroDefinitions, Reach};
use crate::manifest::Severity;
use crate::settings::{AnalysisSettings, PosixVersion};
use crate::utility::cert_c::ast_utils::{
    declaration_has_storage_class, get_node_text, IdentifierBinding, ScopeDeclarations,
};
use crate::utility::cert_c::automatic_storage::{pointer_value_origin, AutomaticKind};
use crate::utility::cert_c::guard_dominance::WriteIndex;
use lang_parsing_substrate::query;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tree_sitter::Node;

/// The drand48 family's seeding calls.
const RAND48_SEEDS: &[&str] = &["srand48", "seed48", "lcong48"];
/// The drand48 family's draws from the shared state.
const RAND48_DRAWS: &[&str] = &["lrand48", "drand48", "mrand48"];
/// The drand48 family's draws from a caller's array.
const XSUBI_DRAWS: &[&str] = &["erand48", "nrand48", "jrand48"];

#[derive(Default)]
pub struct Msc32C {
    /// The scan's settings, for whether POSIX is declared and its edition.
    settings: RefCell<Option<Arc<AnalysisSettings>>>,
    /// The prescan's macro tables: a project macro named like a generator
    /// replaces the library function in the files that can see it.
    project: RefCell<Option<ProjectContext>>,
    /// The file being checked, for the headers it includes.
    file_path: RefCell<Option<PathBuf>>,
    /// Each function's control-flow graph, by its start byte.
    cfgs: RefCell<Arc<HashMap<usize, FunctionCfg>>>,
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

    fn set_project_context(&self, context: &ProjectContext) {
        *self.project.borrow_mut() = Some(context.clone());
    }

    fn set_file_path(&self, path: &std::path::Path) {
        *self.file_path.borrow_mut() = Some(path.to_path_buf());
    }

    fn set_function_cfgs(&self, cfgs: &Arc<HashMap<usize, FunctionCfg>>) {
        *self.cfgs.borrow_mut() = Arc::clone(cfgs);
    }

    fn scan(&self, node: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        self.check_node(node, source, violations);
    }
}

/// Which POSIX generators the environment declares.
#[derive(Clone, Copy)]
struct Generators {
    /// The XSI `drand48` family: POSIX is declared, or assumed by the preset.
    rand48: bool,
    /// `rand_r`: a declared edition before POSIX.1-2024.
    rand_r: bool,
}

/// What a caller-state generator's object may hold where it is drawn from.
#[derive(Clone, Copy, PartialEq)]
enum State {
    /// Never written.
    Unseeded,
    /// Holding a constant.
    Constant,
    /// Written from something that may differ between runs.
    Seeded,
    /// Not judged.
    Unknown,
}

/// One file's reading, shared by every call in it.
struct FileFacts<'t> {
    macros: MacroConstantMap,
    scopes: ScopeDeclarations<'t>,
    definitions: MacroDefinitions,
    /// The generator names a file's own function, object or macro replaces.
    replaced: HashSet<&'static str>,
}

impl FileFacts<'_> {
    /// Whether `node` folds to an integer constant expression.
    fn is_constant(&self, node: &Node, source: &str) -> bool {
        const_eval::try_evaluate_expr(node, source, &self.macros).is_some()
    }

    /// Whether an initializer is a constant, or a braced list of them.
    fn initializer_is_constant(&self, value: &Node, source: &str) -> bool {
        if value.kind() == "initializer_list" {
            let mut cursor = value.walk();
            let all = value
                .named_children(&mut cursor)
                .filter(|c| c.kind() != "comment")
                .all(|c| self.initializer_is_constant(&c, source));
            return all;
        }
        self.is_constant(value, source)
    }
}

impl Msc32C {
    fn check_node(&self, node: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        // Check function definitions
        for func in query::find_descendants_of_kind(*node, "function_definition") {
            self.check_function(&func, source, violations);
        }
        self.check_posix_generators(node, source, violations);
    }

    /// The POSIX generators the settings declare for the project.
    fn generators(&self) -> Generators {
        let settings = self.settings.borrow();
        match settings.as_deref() {
            Some(settings) => Generators {
                rand48: settings.posix_holds_project(),
                rand_r: settings.posix_declared_before(PosixVersion::Posix2024),
            },
            None => Generators {
                rand48: false,
                rand_r: false,
            },
        }
    }

    /// The library generator `call` names, if it names one this
    /// environment declares.
    fn generator_called<'t>(
        &self,
        call: &Node<'t>,
        source: &str,
        generators: Generators,
        facts: &FileFacts<'t>,
    ) -> Option<&'static str> {
        let callee = call
            .child_by_field_name("function")
            .filter(|f| f.kind() == "identifier")?;
        let text = get_node_text(&callee, source);
        let name = RAND48_SEEDS
            .iter()
            .chain(RAND48_DRAWS)
            .chain(XSUBI_DRAWS)
            .chain(["rand_r"].iter())
            .copied()
            .find(|n| *n == text)?;
        let declared = if name == "rand_r" {
            generators.rand_r
        } else {
            generators.rand48
        };
        if !declared || facts.replaced.contains(name) {
            return None;
        }
        // A local or parameter of the name, or a file-scope object (a
        // function pointer), is not the library's function.
        match facts
            .scopes
            .resolve_identifier_binding(&callee, name, source)
        {
            Some(IdentifierBinding::Local(_)) | Some(IdentifierBinding::Parameter(_)) => None,
            Some(IdentifierBinding::Global(decl)) => {
                let declares_function = query::find_first_descendant(decl, |n| {
                    n.kind() == "function_declarator"
                        && n.child_by_field_name("declarator").is_some_and(|d| {
                            d.kind() == "identifier" && get_node_text(&d, source) == name
                        })
                })
                .is_some();
                declares_function.then_some(name)
            }
            None => Some(name),
        }
    }

    /// The `drand48` family's seeding and draws, and the caller-state
    /// generators' objects, in the file under `root`.
    fn check_posix_generators(
        &self,
        root: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        let generators = self.generators();
        if !generators.rand48 && !generators.rand_r {
            return;
        }
        let calls = query::find_descendants_of_kind(*root, "call_expression");
        let mentioned: HashSet<&str> = calls
            .iter()
            .filter_map(|c| c.child_by_field_name("function"))
            .map(|f| get_node_text(&f, source))
            .collect();
        let candidates: Vec<&'static str> = RAND48_SEEDS
            .iter()
            .chain(RAND48_DRAWS)
            .chain(XSUBI_DRAWS)
            .chain(["rand_r"].iter())
            .copied()
            .filter(|n| mentioned.contains(n))
            .collect();
        if candidates.is_empty() {
            return;
        }
        let model = self
            .settings
            .borrow()
            .as_deref()
            .map(|s| s.facts)
            .unwrap_or_default();
        let replaced = {
            let project = self.project.borrow();
            let file_path = self.file_path.borrow();
            candidates
                .into_iter()
                .filter(|n| {
                    library_function_replaced(
                        root,
                        source,
                        n,
                        project.as_ref(),
                        file_path.as_deref(),
                    )
                })
                .collect()
        };
        let facts = FileFacts {
            macros: const_eval::collect_macro_constants(root, source, model),
            scopes: ScopeDeclarations::indexed(*root),
            definitions: MacroDefinitions::collect(root, source),
            replaced,
        };
        let named: Vec<(Node, &'static str)> = calls
            .into_iter()
            .filter_map(|c| {
                self.generator_called(&c, source, generators, &facts)
                    .map(|n| (c, n))
            })
            .collect();
        let seeds: Vec<Node> = named
            .iter()
            .filter(|(_, n)| RAND48_SEEDS.contains(n))
            .map(|(c, _)| *c)
            .collect();
        let generator_ids: HashSet<usize> = named.iter().map(|(c, _)| c.id()).collect();
        let cfgs = Arc::clone(&self.cfgs.borrow());
        for (call, name) in &named {
            let Some(func) = enclosing_function(call) else {
                continue;
            };
            let first_arg = call.child_by_field_name("arguments").and_then(|a| {
                a.named_children(&mut a.walk())
                    .find(|c| c.kind() != "comment")
            });
            let judge = |arg| {
                cfgs.get(&func.start_byte()).map_or(State::Unknown, |cfg| {
                    object_state(&arg, call, &func, cfg, source, &facts, &generator_ids)
                })
            };
            if RAND48_SEEDS.contains(name) {
                let constant = first_arg.is_some_and(|arg| {
                    if *name == "srand48" {
                        facts.is_constant(&arg, source)
                    } else {
                        judge(arg) == State::Constant
                    }
                });
                if constant {
                    self.report(
                        call,
                        format!(
                            "'{name}()' seeds the drand48 generators with a constant - every run draws the same sequence"
                        ),
                        violations,
                    );
                }
            } else if RAND48_DRAWS.contains(name) {
                let seeded = seeds.iter().any(|seed| {
                    let ordered = enclosing_function(seed).is_none_or(|f| f.id() != func.id())
                        || seed.start_byte() < call.start_byte();
                    ordered
                        && matches!(
                            arms_reaching(seed, call, source, &facts.definitions),
                            Reach::Through(_)
                        )
                });
                if !seeded {
                    self.report(
                        call,
                        format!(
                            "Pseudorandom number generator '{name}()' called without proper seeding - no srand48(), seed48() or lcong48() call seeds it first"
                        ),
                        violations,
                    );
                }
            } else if let Some(arg) = first_arg {
                let why = match judge(arg) {
                    State::Unseeded => "whose state may never be seeded",
                    State::Constant => "whose state may hold only constants",
                    State::Seeded | State::Unknown => continue,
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
        }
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

fn enclosing_function<'t>(node: &Node<'t>) -> Option<Node<'t>> {
    std::iter::successors(node.parent(), |n| n.parent()).find(|n| n.kind() == "function_definition")
}

fn strip_parens_and_casts<'t>(node: &Node<'t>) -> Option<Node<'t>> {
    let mut n = *node;
    loop {
        n = match n.kind() {
            "parenthesized_expression" => n.named_child(0)?,
            "cast_expression" => n.child_by_field_name("value")?,
            _ => return Some(n),
        };
    }
}

/// The local object a caller-state argument draws from.
struct Drawn<'t> {
    /// Its declaration.
    decl: Node<'t>,
    /// The declarator that binds it.
    declarator: Node<'t>,
    /// The pointer's binding declarator, when the argument is a pointer
    /// holding the object's address.
    via: Option<Node<'t>>,
}

/// The local object a caller-state argument draws from: `&x` and `&x[0]`
/// name `x`; an array names itself; a pointer names the automatic object
/// whose address it holds on every path to `call`. `None` when that is not
/// known.
fn drawn_object<'t>(
    arg: &Node<'t>,
    call: &Node<'t>,
    func: &Node<'t>,
    source: &str,
    facts: &FileFacts<'t>,
) -> Option<Drawn<'t>> {
    let n = strip_parens_and_casts(arg)?;
    let ident = match n.kind() {
        "pointer_expression"
            if n.child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "&") =>
        {
            let inner = strip_parens_and_casts(&n.child_by_field_name("argument")?)?;
            let inner = match inner.kind() {
                "subscript_expression" => {
                    strip_parens_and_casts(&inner.child_by_field_name("argument")?)?
                }
                _ => inner,
            };
            (inner.kind() == "identifier").then_some(inner)?
        }
        "identifier" => n,
        _ => return None,
    };
    let name = get_node_text(&ident, source);
    let (decl, declarator) = facts
        .scopes
        .resolve_identifier_declarator(&ident, name, source)?;
    if n.kind() == "identifier" && !declares_array(&declarator, name, source) {
        // A pointer: the object it points to on every path.
        let body = func.child_by_field_name("body")?;
        let index = WriteIndex::new(&body, source);
        let origin = pointer_value_origin(&ident, call, &facts.scopes, source, &index)?;
        if origin.kind != AutomaticKind::Local {
            return None;
        }
        let object_decl = std::iter::successors(origin.node.parent(), |p| p.parent())
            .find(|p| p.kind() == "declaration")?;
        return Some(Drawn {
            decl: object_decl,
            declarator: origin.node,
            via: Some(declarator),
        });
    }
    Some(Drawn {
        decl,
        declarator,
        via: None,
    })
}

/// Whether `occurrence` resolves to the object `declarator` binds.
fn binds_to<'t>(
    occurrence: &Node<'t>,
    name: &str,
    declarator: &Node,
    source: &str,
    facts: &FileFacts<'t>,
) -> bool {
    facts
        .scopes
        .resolve_identifier_declarator(occurrence, name, source)
        .is_some_and(|(_, d)| d.id() == declarator.id())
}

/// Whether the address-of expression `address` is the value bound to the
/// pointer `pointer` declares: its initializer, or the right side of an
/// assignment to it.
fn binds_pointer<'t>(
    address: &Node<'t>,
    pointer: &Node,
    source: &str,
    facts: &FileFacts<'t>,
) -> bool {
    let Some(parent) = address.parent() else {
        return false;
    };
    match parent.kind() {
        "init_declarator" => {
            parent
                .child_by_field_name("value")
                .is_some_and(|v| v.id() == address.id())
                && std::iter::successors(Some(*pointer), |n| n.parent())
                    .any(|n| n.id() == parent.id())
        }
        "assignment_expression" => {
            parent
                .child_by_field_name("right")
                .is_some_and(|v| v.id() == address.id())
                && parent.child_by_field_name("left").is_some_and(|l| {
                    l.kind() == "identifier"
                        && binding_identifier(pointer).is_some_and(|p| {
                            let name = get_node_text(&p, source);
                            get_node_text(&l, source) == name
                                && binds_to(&l, name, pointer, source, facts)
                        })
                })
        }
        _ => false,
    }
}

/// What one use of the pointer the draw goes through does to the object it
/// points to: a store through it (`*p = v`, `p[i] = v`), or its value
/// handed to another call or copied, which escapes.
fn pointer_use(
    occurrence: &Node,
    source: &str,
    array: bool,
    facts: &FileFacts,
    generator_calls: &HashSet<usize>,
) -> Write {
    let Some(parent) = occurrence.parent() else {
        return Write::None;
    };
    let stored = |lvalue: &Node, whole: bool| {
        let Some(assign) = lvalue
            .parent()
            .filter(|a| a.kind() == "assignment_expression")
            .filter(|a| {
                a.child_by_field_name("left")
                    .is_some_and(|l| l.id() == lvalue.id())
            })
        else {
            return Write::None;
        };
        match assign.child_by_field_name("right") {
            Some(rhs) if facts.is_constant(&rhs, source) => {
                if assign
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "=")
                {
                    Write::Store {
                        value: State::Constant,
                        whole,
                    }
                } else {
                    Write::None
                }
            }
            Some(_) => Write::Store {
                value: State::Seeded,
                whole,
            },
            None => Write::None,
        }
    };
    match parent.kind() {
        "pointer_expression"
            if parent
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "*") =>
        {
            stored(&parent, !array)
        }
        "subscript_expression"
            if parent
                .child_by_field_name("argument")
                .is_some_and(|a| a.id() == occurrence.id()) =>
        {
            stored(&parent, false)
        }
        "assignment_expression"
            if parent
                .child_by_field_name("left")
                .is_some_and(|l| l.id() == occurrence.id()) =>
        {
            Write::None
        }
        "argument_list" => {
            if passed_to_generator(occurrence, generator_calls) {
                Write::None
            } else {
                Write::Escapes
            }
        }
        "init_declarator" | "assignment_expression" => Write::Escapes,
        _ => Write::None,
    }
}

/// Whether `declarator` declares `name` as an array (of anything).
fn declares_array(declarator: &Node, name: &str, source: &str) -> bool {
    let mut n = *declarator;
    loop {
        match n.kind() {
            "array_declarator" => return true,
            "pointer_declarator" | "function_declarator" => return false,
            "identifier" => return get_node_text(&n, source) != name,
            _ => {}
        }
        n = match n
            .child_by_field_name("declarator")
            .or_else(|| n.named_child(0))
        {
            Some(c) => c,
            None => return false,
        };
    }
}

/// What the local object the caller-state argument `arg` draws from may
/// hold where `call` runs: the writes of it that may reach `call` over
/// `cfg`.
fn object_state<'t>(
    arg: &Node<'t>,
    call: &Node<'t>,
    func: &Node<'t>,
    cfg: &FunctionCfg,
    source: &str,
    facts: &FileFacts<'t>,
    generator_calls: &HashSet<usize>,
) -> State {
    let Some(Drawn {
        decl,
        declarator,
        via,
    }) = drawn_object(arg, call, func, source, facts)
    else {
        return State::Unknown;
    };
    let local = decl.kind() == "declaration"
        && decl.start_byte() >= func.start_byte()
        && decl.end_byte() <= func.end_byte()
        && !declaration_has_storage_class(&decl, "extern", source);
    if !local {
        return State::Unknown;
    }
    let Some(name_node) = binding_identifier(&declarator) else {
        return State::Unknown;
    };
    let name = get_node_text(&name_node, source);
    let array = declares_array(&declarator, name, source);
    let is_static = declaration_has_storage_class(&decl, "static", source);
    // The declaration's own value.
    let init = std::iter::successors(Some(declarator), |n| n.parent())
        .take_while(|n| n.id() != decl.id())
        .find(|n| n.kind() == "init_declarator")
        .and_then(|i| i.child_by_field_name("value"));
    let declared = match init {
        Some(v) if facts.initializer_is_constant(&v, source) => State::Constant,
        Some(_) => State::Seeded,
        // A static object with no initializer starts as zero.
        None if is_static => State::Constant,
        None => State::Unseeded,
    };
    // Every write in the function, by its resolved declaration.
    let mut writes: Vec<(usize, State, bool)> = Vec::new();
    let Some(body) = func.child_by_field_name("body") else {
        return State::Unknown;
    };
    let pointer =
        via.and_then(|p| binding_identifier(&p).map(|n| (p, n, get_node_text(&n, source))));
    for occurrence in query::find_descendants_of_kind(body, "identifier") {
        let text = get_node_text(&occurrence, source);
        let write = if text == name
            && occurrence.id() != name_node.id()
            && binds_to(&occurrence, name, &declarator, source, facts)
        {
            // The address bound to the pointer the draw goes through.
            let bound = pointer.is_some_and(|(p, _, _)| {
                lvalue_root(&occurrence)
                    .parent()
                    .filter(|a| {
                        a.kind() == "pointer_expression"
                            && a.child_by_field_name("operator")
                                .is_some_and(|o| o.kind() == "&")
                    })
                    .is_some_and(|a| binds_pointer(&a, &p, source, facts))
            });
            if bound {
                Write::None
            } else {
                write_to(&occurrence, source, array, facts, generator_calls)
            }
        } else if let Some((p, _, p_text)) =
            pointer.filter(|(_, n, t)| text == *t && occurrence.id() != n.id())
        {
            if binds_to(&occurrence, p_text, &p, source, facts) {
                pointer_use(&occurrence, source, array, facts, generator_calls)
            } else {
                Write::None
            }
        } else {
            Write::None
        };
        match write {
            Write::Store { value, whole } => {
                let may = !whole || evaluated_conditionally(&occurrence);
                writes.push((occurrence.start_byte(), value, may));
            }
            Write::Escapes => return State::Unknown,
            Write::None => {}
        }
    }
    // A static object's declaration runs once: what reaches past it is
    // what an earlier call left, its initial value or any write of the
    // function. `Unknown` marks that value through the graph.
    let at_declaration = if is_static { State::Unknown } else { declared };
    let reached = reaching_states(
        cfg,
        decl.start_byte(),
        at_declaration,
        &writes,
        call.start_byte(),
    );
    let mut states = match reached {
        Some(states) if !states.is_empty() => states,
        _ => return State::Unknown,
    };
    if is_static && states.contains(&State::Unknown) {
        states.retain(|s| *s != State::Unknown);
        states.push(declared);
        states.extend(writes.iter().map(|w| w.1));
    }
    if states.contains(&State::Unknown) {
        return State::Unknown;
    }
    judge(&states, array)
}

/// The identifier a declarator binds.
fn binding_identifier<'t>(declarator: &Node<'t>) -> Option<Node<'t>> {
    if declarator.kind() == "identifier" {
        return Some(*declarator);
    }
    query::find_first_descendant(*declarator, |n| n.kind() == "identifier")
}

/// The verdict on the states that may reach a draw. A scalar is predictable
/// when any of them leaves it unset or constant; an array when none of its
/// stores reaching the draw differs between runs.
fn judge(states: &[State], array: bool) -> State {
    let any = |s: State| states.contains(&s);
    if array {
        if any(State::Seeded) {
            State::Seeded
        } else if any(State::Constant) {
            State::Constant
        } else {
            State::Unseeded
        }
    } else if any(State::Unseeded) {
        State::Unseeded
    } else if any(State::Constant) {
        State::Constant
    } else {
        State::Seeded
    }
}

/// The states of the writes (`(byte, state, may)`, after the declaration's
/// own at `declared_at`) that may be the last before the byte `at`, over
/// `cfg`. `None` when a write cannot be placed in the graph.
fn reaching_states(
    cfg: &FunctionCfg,
    declared_at: usize,
    declared: State,
    writes: &[(usize, State, bool)],
    at: usize,
) -> Option<Vec<State>> {
    let mut statements: Vec<(usize, usize, BlockId, usize)> = Vec::new();
    for block in &cfg.blocks {
        for (index, &(start, end)) in block.statements.iter().enumerate() {
            statements.push((start, end, block.id, index));
        }
    }
    let locate = |byte: usize| {
        statements
            .iter()
            .filter(|(start, end, _, _)| *start <= byte && byte < *end)
            .min_by_key(|(start, end, _, _)| end - start)
            .map(|&(_, _, block, index)| (block, index))
    };
    let mut all: Vec<(usize, State, bool)> = vec![(declared_at, declared, false)];
    all.extend_from_slice(writes);
    all.sort_by_key(|w| w.0);
    let mut definitions = Vec::with_capacity(all.len());
    for &(byte, _, may) in &all {
        let (block_id, statement_index) = locate(byte)?;
        definitions.push(Definition {
            variable: "seed".to_string(),
            block_id,
            statement_index,
            kind: if may {
                DefinitionKind::MayAssignment
            } else {
                DefinitionKind::Assignment
            },
            byte_offset: byte,
        });
    }
    let (block, index) = locate(at)?;
    let reaching = compute_reaching_definitions(cfg, definitions);
    let defs = &reaching.definitions;
    let mut earlier: Vec<usize> = (0..defs.len())
        .filter(|&i| {
            let d = &defs[i];
            d.block_id == block
                && (d.statement_index < index || (d.statement_index == index && d.byte_offset < at))
        })
        .collect();
    earlier.sort_by_key(|&i| std::cmp::Reverse((defs[i].statement_index, defs[i].byte_offset)));
    // Back from `at` to the last write in the block that surely runs, with
    // every one that may run after it; with none, what reaches the block.
    let mut ids = Vec::new();
    let mut surely = false;
    for i in earlier {
        ids.push(i);
        if defs[i].kind != DefinitionKind::MayAssignment {
            surely = true;
            break;
        }
    }
    if !surely {
        ids.extend(
            reaching
                .reaching_in
                .get(&block)
                .into_iter()
                .flatten()
                .copied(),
        );
    }
    let state_of = |i: usize| {
        all.iter()
            .find(|w| w.0 == defs[i].byte_offset)
            .map(|w| w.1)
            .unwrap_or(State::Unknown)
    };
    Some(ids.into_iter().map(state_of).collect())
}

/// The lvalue or operand `occurrence` is the base of: through
/// parentheses and the array of a subscript (`x[0]`, `(x)[i]`).
fn lvalue_root<'t>(occurrence: &Node<'t>) -> Node<'t> {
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
    at
}

/// What one occurrence of the object does to it.
enum Write {
    /// Stores `value`; `whole` when it replaces the whole object (not one
    /// element of an array).
    Store { value: State, whole: bool },
    /// Hands its address to a call that may write it, or keeps it.
    Escapes,
    /// Reads it, or changes it by a constant (`s += 1`, `s++`), which keeps
    /// what it held predictable or not.
    None,
}

fn write_to(
    occurrence: &Node,
    source: &str,
    array: bool,
    facts: &FileFacts,
    generator_calls: &HashSet<usize>,
) -> Write {
    // Climb to the lvalue or argument the occurrence is the base of.
    let at = lvalue_root(occurrence);
    // One element of an array, not the whole object, when a subscript
    // lies on the way up.
    let whole = !std::iter::successors(Some(*occurrence), |n| n.parent())
        .take_while(|n| n.id() != at.id())
        .chain(std::iter::once(at))
        .any(|n| n.kind() == "subscript_expression");
    let Some(parent) = at.parent() else {
        return Write::None;
    };
    let field_is = |field: &str| {
        parent
            .child_by_field_name(field)
            .is_some_and(|l| l.id() == at.id())
    };
    match parent.kind() {
        "assignment_expression" if field_is("left") => {
            let plain = parent
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "=");
            match parent.child_by_field_name("right") {
                Some(rhs) if facts.is_constant(&rhs, source) => {
                    if plain {
                        Write::Store {
                            value: State::Constant,
                            whole,
                        }
                    } else {
                        Write::None
                    }
                }
                Some(_) => Write::Store {
                    value: State::Seeded,
                    whole,
                },
                None => Write::None,
            }
        }
        "update_expression" => Write::None,
        "field_expression" => Write::None,
        "pointer_expression"
            if parent
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "&") =>
        {
            if passed_to_generator(&parent, generator_calls) {
                Write::None
            } else {
                Write::Escapes
            }
        }
        "argument_list" => {
            if passed_to_generator(&at, generator_calls) {
                Write::None
            } else {
                Write::Escapes
            }
        }
        // An array copied whole into a pointer (`p = x;`,
        // `unsigned short *p = x;`): another name may write it.
        "init_declarator" | "assignment_expression" if array && whole => Write::Escapes,
        _ => Write::None,
    }
}

/// Whether `arg` is an argument of a library generator call, which only
/// draws from or seeds the object it is given and stores no new seed.
fn passed_to_generator(arg: &Node, generator_calls: &HashSet<usize>) -> bool {
    arg.parent()
        .filter(|l| l.kind() == "argument_list")
        .and_then(|l| l.parent())
        .is_some_and(|c| generator_calls.contains(&c.id()))
}

/// Whether a write at `target` may not run although its statement does:
/// under the right operand of `&&` or `||`, or an arm of `?:`.
fn evaluated_conditionally(target: &Node) -> bool {
    let mut child = *target;
    while let Some(parent) = child.parent() {
        let is = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|f| f.id() == child.id())
        };
        match parent.kind() {
            "binary_expression"
                if parent
                    .child_by_field_name("operator")
                    .is_some_and(|o| matches!(o.kind(), "&&" | "||"))
                    && is("right") =>
            {
                return true;
            }
            "conditional_expression" if is("consequence") || is("alternative") => return true,
            kind if kind.ends_with("_statement")
                || matches!(kind, "declaration" | "function_definition") =>
            {
                return false;
            }
            _ => {}
        }
        child = parent;
    }
    false
}
