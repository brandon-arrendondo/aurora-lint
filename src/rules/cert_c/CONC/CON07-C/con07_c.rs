// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! CON07-C: Ensure that compound operations on shared variables are atomic
//!
//! Compound operations are operations that consist of more than one discrete
//! operation. Expressions that include postfix or prefix increment (++), postfix or
//! prefix decrement (--), or compound assignment operators always result in compound
//! operations. Compound assignment expressions use operators such as *=, /=, %=,
//! +=, -=, <<=, >>=, ^=, and |=. Compound operations on shared variables must be
//! performed atomically to prevent data races.
//!
//! ## Examples:
//!
//! **Non-compliant:**
//! ```c
//! static int a;
//! static int b;
//!
//! int get_sum(void) {
//!   return a + b;  // Non-atomic compound operation on shared variables
//! }
//!
//! void set_values(int new_a, int new_b) {
//!   a = new_a;  // Non-atomic compound operation
//!   b = new_b;
//! }
//! ```
//!
//! **Compliant (Mutex):**
//! ```c
//! #include <threads.h>
//!
//! static int a;
//! static int b;
//! mtx_t flag_mutex;
//!
//! int get_sum(void) {
//!   if (thrd_success != mtx_lock(&flag_mutex)) {
//!     /* Handle error */
//!   }
//!   int sum = a + b;
//!   if (thrd_success != mtx_unlock(&flag_mutex)) {
//!     /* Handle error */
//!   }
//!   return sum;
//! }
//! ```
//!
//! **Compliant (Atomic struct):**
//! ```c
//! #include <stdatomic.h>
//!
//! static _Atomic struct ab_s {
//!   int a, b;
//! } ab;
//!
//! int get_sum(void) {
//!   struct ab_s new_ab = atomic_load(&ab);
//!   return new_ab.a + new_ab.b;
//! }
//! ```
//!
//! ## Detection Strategy:
//! - Find static variables that are accessed by multiple operations
//! - Detect compound operations: +=, -=, *=, /=, %=, <<=, >>=, ^=, |=, ++, --
//! - Check for functions that read multiple static variables without synchronization
//! - Look for functions that perform operations on static variables without mutex locks
//! - Check for absence of atomic operations or mutex locks
//! - A `const` object (`static const int table[]`, `char *const p`) is never
//!   written, so no other thread's access can interleave with a change to
//!   it: it is not one of the shared variables an operation is on, judged
//!   per declarator by declaration (a `const char *s` is a writable pointer).
//! - Shared objects are collected per declarator, with or without an
//!   initializer (`static int a[4], *p;`), and each occurrence is matched by
//!   declaration: a local, a parameter or a block-scope enumerator of the
//!   same name hides the shared object.
//! - A compound operation on part of a shared object (`g.n++`,
//!   `g.flags |= 4`, `arr[j].x++`, `m[i][j] = m[i][j] + 1`) is one on that
//!   object. Each subscript must be of an array the object is declared as
//!   (through its typedef); subscripting a pointer reaches its pointee, which
//!   the next bullet judges.
//! - `x++` or `x += n` on an `_Atomic` object is a single atomic
//!   read-modify-write and is not reported: a whole atomic object
//!   (`_Atomic int`, `atomic_int` with `<stdatomic.h>` included), an element
//!   of an atomic array (`c[i]++`), a member this file's definition of the
//!   structure declares atomic (`g.refs++`), or the pointee of a pointer to
//!   one (`(*p)++`). `x = x + 1` is two accesses, and a member of an atomic
//!   structure is not atomic on its own, so both still are.
//! - A compound operation through a pointer (`(*p)++`, `p[i] += n`,
//!   `p->n++`) is judged by what the pointer points at, not by where the
//!   pointer itself is stored: a thread-local pointer into a shared array
//!   still mutates the array. It is reported, naming the shared object,
//!   only when every value the pointer is ever given (its initializer and
//!   each assignment, by declaration) is the address of, or into, a shared
//!   object. A pointer whose address is taken, a parameter, or one with any
//!   other origin points at something unknown, and is not reported.

use super::super::{CertRule, RuleViolation};
use crate::analyze::cfg;
use crate::analyze::concurrency_roots;
use crate::analyze::context::ProjectContext;
use crate::analyze::macro_expand::{
    collect_function_macros, macro_output_param_indices, FunctionMacro, Live,
};
use crate::analyze::points_to::lvalue_of;
use crate::manifest::Severity;
use crate::settings::threads::ThreadOpKind;
use crate::utility::cert_c::ast_utils::{
    ancestors, declaration_is_thread_local, find_containing_function, get_node_text,
    is_in_unevaluated_operand, resolve_identifier_binding, resolve_identifier_declarator,
    typedef_definition_in_scope, IdentifierBinding,
};
use crate::utility::cert_c::declarator_utils::{
    declares_atomic_object, declares_const_object, declares_function, declares_pointer_to_atomic,
    member_declarations, record_definitions_of, typedef_declarators, TypedefShape,
};
use crate::utility::cert_c::node_children::NodeChildren;
use crate::utility::cert_c::thread_api::{self, ProjectFunctions};
use lang_parsing_substrate::query;
use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::HashSet;
use tree_sitter::Node;

/// The static/file-scope-global variables collected from a translation
/// unit, keyed by name to the byte offset(s) of the `declaration` node(s)
/// that bind them. Plain name matching against this set isn't enough
/// on its own -- a same-named local variable or parameter in an unrelated
/// scope would be misattributed as an access to the shared variable.
/// [`StaticVars::resolves`] closes that gap by checking, via
/// [`resolve_identifier_binding`], that a candidate identifier occurrence
/// actually binds to one of the recorded declarations rather than shadowing
/// it.
#[derive(Debug, Default)]
struct StaticVars {
    decls: HashMap<String, Vec<usize>>,
    /// Every enumerator declared inside a block, by name: its own start byte
    /// and its block's byte range. A block-scope `enum { p = 3 }` hides a
    /// shared `p` from there to the end of the block, which
    /// [`resolve_identifier_binding`] does not see.
    block_enumerators: HashMap<String, Vec<(usize, std::ops::Range<usize>)>>,
}

impl StaticVars {
    fn record(&mut self, name: String, decl_start: usize) {
        self.decls.entry(name).or_default().push(decl_start);
    }

    fn contains(&self, name: &str) -> bool {
        self.decls.contains_key(name)
    }

    /// True if `id_node` (an occurrence of `name`) actually resolves to one
    /// of the recorded declarations for that name, rather than a same-named
    /// local variable, parameter or block-scope enumerator shadowing it in
    /// this scope.
    fn resolves(&self, id_node: &Node, name: &str, source: &str) -> bool {
        let Some(starts) = self.decls.get(name) else {
            return false;
        };
        let decl_start = match resolve_identifier_binding(id_node, name, source) {
            Some(IdentifierBinding::Local(decl)) | Some(IdentifierBinding::Global(decl)) => {
                decl.start_byte()
            }
            _ => return false,
        };
        starts.contains(&decl_start)
            && !self.enumerator_hides(id_node.start_byte(), name, decl_start)
    }

    /// Whether an enumerator named `name`, declared before `at` in a block
    /// that holds `at` and is nested inside the scope of the declaration at
    /// `decl_start` (so opens after it), hides that declaration at `at`.
    fn enumerator_hides(&self, at: usize, name: &str, decl_start: usize) -> bool {
        self.block_enumerators.get(name).is_some_and(|found| {
            found.iter().any(|(start, block)| {
                *start < at && block.contains(&at) && block.start > decl_start
            })
        })
    }
}

#[derive(Debug, Default)]
pub struct Con07C {
    /// Function names reachable from a real concurrent-execution root (ISR,
    /// thread-spawn entry point, or `signal()` handler) — see an earlier fix /
    /// `docs/design/con03-con07-isr-thread-reachability.md`. Populated from
    /// `ProjectContext::concurrency_reachable` when a `-d` prescan ran;
    /// `check()` ORs it with a same-file-only fallback so the rule still
    /// works (reduced recall) on a single-file run.
    concurrency_reachable: RefCell<HashSet<String>>,
    /// The project's function definitions in every scanned file, for a
    /// library name the project defines itself.
    project: RefCell<Option<ProjectFunctions>>,
    /// Per translation unit: what each pointer is proven to point into,
    /// worked out once per pointer however many writes go through it.
    pointers: RefCell<PointerFacts>,
}

/// What [`proven_pointees`] needs about one translation unit beyond the
/// pointer itself, built once per file.
#[derive(Debug, Default)]
struct PointerFacts {
    /// Every identifier token in a `#define` body: a pointer named in one
    /// may be retargeted where the tree does not show it.
    macro_tokens: HashSet<String>,
    /// The start byte of every identifier in the translation unit, by name,
    /// so a pointer's occurrences are found without walking the whole tree
    /// once per pointer.
    identifiers: HashMap<String, Vec<usize>>,
    /// The file's function-like macros, read the first time a pointer is
    /// judged: one may assign a pointer passed to it (`SET(p, v)`).
    macros: Option<HashMap<String, FunctionMacro>>,
    /// [`proven_pointees`] by the start byte of the identifier the pointer's
    /// declarator declares: one declaration can declare several pointers.
    pointees: HashMap<usize, Option<Vec<String>>>,
}

/// What [`compound_writes_through_pointers`] found in a function body.
#[derive(Debug, Default)]
struct ThroughPointers {
    /// The shared objects written through a pointer.
    pointees: Vec<String>,
    /// The pointers those writes went through.
    pointers: Vec<String>,
}

impl CertRule for Con07C {
    fn rule_id(&self) -> &'static str {
        "CON07-C"
    }

    fn description(&self) -> &'static str {
        "Ensure that compound operations on shared variables are atomic"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn cert_id(&self) -> &'static str {
        "CON07-C"
    }

    fn set_project_context(&self, context: &ProjectContext) {
        self.concurrency_reachable
            .borrow_mut()
            .extend(context.concurrency_reachable.iter().cloned());
        *self.project.borrow_mut() = Some(ProjectFunctions::of(context));
    }

    fn set_file_path(&self, path: &std::path::Path) {
        if let Some(project) = self.project.borrow_mut().as_mut() {
            project.set_file(path);
        }
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // First pass: collect static variables
        let static_vars = self.collect_static_variables(node, source);
        *self.pointers.borrow_mut() = PointerFacts {
            macro_tokens: macro_body_tokens(node, source),
            identifiers: identifiers_by_name(node, source),
            macros: None,
            pointees: HashMap::new(),
        };

        // Same-file fallback, OR'd with whatever a `-d` prescan already
        // populated via set_project_context (see that method's docs).
        self.concurrency_reachable
            .borrow_mut()
            .extend(concurrency_roots::reachable_within_file(node, source));

        // Second pass: check for non-atomic compound operations on these variables
        self.check_node(node, source, &static_vars, &mut violations);

        violations
    }
}

impl Con07C {
    pub fn new() -> Self {
        Self::default()
    }

    /// Collect all static variable names from the translation unit
    fn collect_static_variables(&self, node: &Node, source: &str) -> StaticVars {
        let mut static_vars = StaticVars::default();
        self.find_static_variables(node, source, &mut static_vars);
        static_vars
    }

    /// Record each object a shared declaration declares, by declarator:
    /// `static int a, b[4], *p = 0, (*cb)(void);` declares four, whether or
    /// not each has an initializer. A function, and a `const` object, is
    /// not shared state an operation can be on.
    fn find_static_variables(&self, node: &Node, source: &str, static_vars: &mut StaticVars) {
        for decl_node in query::find_descendants_of_kind(*node, "declaration") {
            if !declaration_is_shared(&decl_node, source) {
                continue;
            }
            let mut cursor = decl_node.walk();
            for declarator in decl_node.children_by_field_name("declarator", &mut cursor) {
                let declarator = if declarator.kind() == "init_declarator" {
                    match declarator.child_by_field_name("declarator") {
                        Some(inner) => inner,
                        None => continue,
                    }
                } else {
                    declarator
                };
                if declares_function(&declarator)
                    || declares_const_object(&decl_node, &declarator, source)
                {
                    continue;
                }
                if let Some(name) = declarator_name(&declarator) {
                    static_vars.record(
                        get_node_text(&name, source).to_string(),
                        decl_node.start_byte(),
                    );
                }
            }
        }
        for enumerator in query::find_descendants_of_kind(*node, "enumerator") {
            let (Some(name), Some(block)) = (
                enumerator.child_by_field_name("name"),
                ancestors(&enumerator).find(|a| a.kind() == "compound_statement"),
            ) else {
                continue;
            };
            static_vars
                .block_enumerators
                .entry(get_node_text(&name, source).to_string())
                .or_default()
                .push((enumerator.start_byte(), block.byte_range()));
        }
    }

    fn check_node(
        &self,
        node: &Node,
        source: &str,
        static_vars: &StaticVars,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Look for function definitions that might access static variables
        for func_node in query::find_descendants_of_kind(*node, "function_definition") {
            self.check_function_for_non_atomic_operations(
                &func_node,
                source,
                static_vars,
                violations,
            );
        }
    }

    fn check_function_for_non_atomic_operations(
        &self,
        function_node: &Node,
        source: &str,
        static_vars: &StaticVars,
        violations: &mut Vec<RuleViolation>,
    ) {
        let func_name = cfg::get_function_name(function_node, source)
            .unwrap_or("<unknown>")
            .to_string();

        // Skip initialization functions (they run before threading typically)
        if func_name.to_lowercase().contains("init") {
            return;
        }

        // Skip functions that use mutex locks (compliant)
        if self.uses_mutex_lock(function_node, source) {
            return;
        }

        // Skip functions never reachable from a real concurrent-execution
        // root (ISR, thread-spawn entry point, signal() handler) -- a
        // compound operation that only ever runs on one execution path
        // can't race with itself. See an earlier fix /
        // docs/design/con03-con07-isr-thread-reachability.md.
        if !self
            .concurrency_reachable
            .borrow()
            .contains(func_name.as_str())
        {
            return;
        }

        // Get function body
        let body = match function_node.child_by_field_name("body") {
            Some(b) => b,
            None => return,
        };

        // Check for compound operations on static variables, and on the
        // shared objects a pointer is proven to point into
        let mut static_var_accesses = self.find_static_var_accesses(&body, source, static_vars);
        let through =
            compound_writes_through_pointers(&body, source, &mut self.pointers.borrow_mut());
        // A shared pointer that is only read through is not itself an
        // object the operation is on
        static_var_accesses.retain(|name| {
            !through.pointers.contains(name)
                || !only_dereferenced_in(&body, name, source, static_vars)
        });
        let through_pointers = through.pointees;
        static_var_accesses.extend(through_pointers.iter().cloned());
        static_var_accesses.sort();
        static_var_accesses.dedup();

        // If function performs a compound write on multiple static variables, flag it.
        // Pure reads of multiple statics are not a compound-operation violation.
        if static_var_accesses.len() > 1 {
            let has_compound_write = !through_pointers.is_empty()
                || static_var_accesses
                    .iter()
                    .any(|v| self.has_compound_operation_on_var(&body, source, v, static_vars));
            let combines_reads = self.combines_multiple_vars(&body, source, static_vars);
            let writes_multiple = self.writes_multiple_vars(&body, source, static_vars);
            if has_compound_write || combines_reads || writes_multiple {
                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::Medium,
                    message: format!(
                        "Function '{}' performs compound operation on shared static variables ({}) without synchronization",
                        func_name,
                        static_var_accesses.join(", ")
                    ),
                    file_path: String::new(),
                    line: function_node.start_position().row + 1,
                    column: function_node.start_position().column + 1,
                    suggestion: Some(
                        "Use mutex locks (mtx_lock/mtx_unlock) or atomic operations to ensure atomicity".to_string()
                    ),
                    ..Default::default()
                });
            }
        } else if static_var_accesses.len() == 1 {
            // Check for compound assignment operations on a single static variable
            if !through_pointers.is_empty()
                || self.has_compound_operation_on_var(
                    &body,
                    source,
                    &static_var_accesses[0],
                    static_vars,
                )
            {
                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::Medium,
                    message: format!(
                        "Function '{}' performs compound operation on shared static variable '{}' without synchronization",
                        func_name,
                        static_var_accesses[0]
                    ),
                    file_path: String::new(),
                    line: function_node.start_position().row + 1,
                    column: function_node.start_position().column + 1,
                    suggestion: Some(
                        "Use mutex locks (mtx_lock/mtx_unlock) or atomic operations to ensure atomicity".to_string()
                    ),
                    ..Default::default()
                });
            }
        }
    }

    fn uses_mutex_lock(&self, node: &Node, source: &str) -> bool {
        let project = self.project.borrow();
        query::find_first_descendant(*node, |n| {
            if n.kind() != "call_expression" {
                return false;
            }
            // A lock or unlock by its thread-API contract: C11, POSIX and
            // any declared family.
            if thread_api::thread_op(&n, source, project.as_ref()).is_some_and(|call| {
                matches!(
                    call.kind(),
                    ThreadOpKind::MutexLock | ThreadOpKind::MutexUnlock
                )
            }) {
                return true;
            }
            let Some(func) = n.child_by_field_name("function") else {
                return false;
            };
            let func_name = get_node_text(&func, source);
            // Locks no thread-API family describes yet.
            matches!(
                func_name,
                "stdThreadLockAcquire"
                    | "stdThreadLockRelease"
                    // Zephyr RTOS: mutex, spinlock (the type is `struct
                    // k_spinlock`, the calls are `k_spin_*`), and the
                    // interrupt-masking critical section older Zephyr code
                    // uses in place of either.
                    | "k_mutex_lock"
                    | "k_mutex_unlock"
                    | "k_spin_lock"
                    | "k_spin_unlock"
                    | "irq_lock"
                    | "irq_unlock"
            )
        })
        .is_some()
    }

    fn find_static_var_accesses(
        &self,
        node: &Node,
        source: &str,
        static_vars: &StaticVars,
    ) -> Vec<String> {
        let mut accesses = Vec::new();
        self.collect_static_var_accesses(node, source, static_vars, &mut accesses);
        accesses.sort();
        accesses.dedup();
        accesses
    }

    fn collect_static_var_accesses(
        &self,
        node: &Node,
        source: &str,
        static_vars: &StaticVars,
        accesses: &mut Vec<String>,
    ) {
        for id_node in query::find_descendants_of_kind(*node, "identifier") {
            let name = get_node_text(&id_node, source);
            if static_vars.contains(name) && static_vars.resolves(&id_node, name, source) {
                accesses.push(name.to_string());
            }
        }
    }

    fn has_compound_operation_on_var(
        &self,
        node: &Node,
        source: &str,
        var_name: &str,
        static_vars: &StaticVars,
    ) -> bool {
        query::find_first_descendant(*node, |n| {
            // `x++`, `x += n` and `x = x + n`, on `x` itself or on part of it
            // (`x.f++`, `x[i] |= m`, `x[i].f = x[i].f + 1`)
            let (target, operator) = match n.kind() {
                "update_expression" => (n.child_by_field_name("argument"), None),
                "assignment_expression" => (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("operator")
                        .map(|o| get_node_text(&o, source)),
                ),
                _ => return false,
            };
            let Some(target) = target else {
                return false;
            };
            let Some((object, steps)) = shared_static_written(&target, source, static_vars) else {
                return false;
            };
            let whole = steps.is_empty();
            if get_node_text(&object, source) != var_name {
                return false;
            }
            if operator != Some("=") {
                // A compound assignment or `++`/`--` of an `_Atomic` object
                // is one atomic read-modify-write (C11 6.5.2.4p2,
                // 6.5.16.2p3): the whole object, an element of an atomic
                // array or an atomic member. A member of an atomic
                // structure is not one (6.5.2.3p5)
                return !writes_atomic_part(&object, &steps, var_name, source);
            }
            if !whole {
                return is_compound_assignment(&n, &target, source);
            }
            // `x = x OP expr`: two accesses, atomic object or not. A `sizeof`
            // operand is never evaluated: `p = malloc(sizeof *p)` reads nothing
            n.child_by_field_name("right").is_some_and(|right| {
                query::find_descendants_of_kind(right, "identifier")
                    .into_iter()
                    .any(|id| {
                        get_node_text(&id, source) == var_name
                            && !is_in_unevaluated_operand(&id, source)
                            && static_vars.resolves(&id, var_name, source)
                    })
            })
        })
        .is_some()
    }

    /// Names from `static_vars` referenced anywhere in `node`'s subtree,
    /// excluding occurrences that actually resolve to a same-named
    /// shadowing local variable or parameter rather than the shared one.
    fn vars_referenced_in(
        &self,
        node: &Node,
        source: &str,
        static_vars: &StaticVars,
    ) -> std::collections::HashSet<String> {
        let mut found = std::collections::HashSet::new();
        for id_node in query::find_descendants_of_kind(*node, "identifier") {
            let name = get_node_text(&id_node, source);
            if static_vars.contains(name) && static_vars.resolves(&id_node, name, source) {
                found.insert(name.to_string());
            }
        }
        found
    }

    /// True if any single expression (e.g. `a + b`, or
    /// `atomic_load(&a) + atomic_load(&b)`) combines reads of two or more
    /// distinct shared variables — each read may individually be atomic,
    /// but the combination isn't (CERT's "Addition of Atomic Integers"
    /// noncompliant example).
    fn combines_multiple_vars(&self, body: &Node, source: &str, static_vars: &StaticVars) -> bool {
        query::find_descendants_of_kind(*body, "binary_expression")
            .into_iter()
            .any(|expr| self.vars_referenced_in(&expr, source, static_vars).len() > 1)
    }

    /// True if two or more distinct shared variables are each individually
    /// written (plain assignment or an atomic store/exchange/init call)
    /// somewhere in this function — writing correlated shared state one
    /// variable at a time is not atomic as a whole, even if each
    /// individual write is.
    fn writes_multiple_vars(&self, body: &Node, source: &str, static_vars: &StaticVars) -> bool {
        let mut written = std::collections::HashSet::new();

        for assign in query::find_descendants_of_kind(*body, "assignment_expression") {
            if let Some(left) = assign.child_by_field_name("left") {
                let left_text = get_node_text(&left, source);
                if left.kind() == "identifier"
                    && static_vars.contains(left_text)
                    && static_vars.resolves(&left, left_text, source)
                {
                    written.insert(left_text.to_string());
                }
            }
        }

        for call in query::find_descendants_of_kind(*body, "call_expression") {
            let Some(func) = call.child_by_field_name("function") else {
                continue;
            };
            let func_name = get_node_text(&func, source);
            if !matches!(
                func_name,
                "atomic_store"
                    | "atomic_store_explicit"
                    | "atomic_exchange"
                    | "atomic_exchange_explicit"
                    | "atomic_init"
            ) {
                continue;
            }
            let Some(args) = call.child_by_field_name("arguments") else {
                continue;
            };
            if let Some(first_arg) = args.named_child(0) {
                written.extend(self.vars_referenced_in(&first_arg, source, static_vars));
            }
        }

        written.len() > 1
    }
}

/// Whether the objects `decl` (a `declaration`) declares are shared between
/// threads: `static` ones, and file-scope ones this file owns (not
/// `extern`) that are not a mutex or thread handle. An object with thread
/// storage duration is each thread's own, so no other thread shares it.
fn declaration_is_shared(decl: &Node, source: &str) -> bool {
    if declaration_is_thread_local(decl, source) {
        return false;
    }
    let mut is_static = false;
    let mut is_file_scope = decl
        .parent()
        .is_some_and(|p| p.kind() == "translation_unit");
    let mut is_mutex_or_thread_type = false;
    for child in decl.child_nodes() {
        match child.kind() {
            "storage_class_specifier" => match get_node_text(&child, source) {
                "static" => is_static = true,
                // extern declarations are not owned by this file
                "extern" => is_file_scope = false,
                _ => {}
            },
            "type_identifier" => {
                let type_name = get_node_text(&child, source);
                if type_name.contains("mutex")
                    || type_name.contains("pthread")
                    || type_name.contains("thrd")
                    || type_name.contains("cnd")
                {
                    is_mutex_or_thread_type = true;
                }
            }
            _ => {}
        }
    }
    is_static || (is_file_scope && !is_mutex_or_thread_type)
}

/// The shared objects `body` performs a compound operation on through a
/// pointer: a compound assignment, an increment or decrement, or
/// `*p = *p + n`, whose target is `*p`, `p[i]`, `p->f` or `*(p + k)`, where
/// `p` is proven to point into shared objects ([`proven_pointees`]), and
/// the pointers they went through.
fn compound_writes_through_pointers(
    body: &Node,
    source: &str,
    facts: &mut PointerFacts,
) -> ThroughPointers {
    let mut found = ThroughPointers::default();
    for op in
        query::find_descendants_of_kinds(*body, &["assignment_expression", "update_expression"])
    {
        let target = if op.kind() == "update_expression" {
            op.child_by_field_name("argument")
        } else {
            op.child_by_field_name("left")
                .filter(|left| is_compound_assignment(&op, left, source))
        };
        let Some(pointer) = target.and_then(|t| pointer_through(&t, source)) else {
            continue;
        };
        let name = get_node_text(&pointer, source);
        let Some((decl, declarator)) = resolve_identifier_declarator(&pointer, name, source) else {
            continue;
        };
        let Some(declared) = declarator_name(&declarator) else {
            continue;
        };
        // `(*p)++` or `p[i] += n` on the `_Atomic` object `p` points at is
        // one atomic read-modify-write. `p->f` reaches a member, which is
        // not when the pointee is an atomic structure (C11 6.5.2.3p5), and
        // is when the structure's definition declares `f` atomic, as for
        // `g.f`
        let read_modify_write = op.kind() == "update_expression"
            || op
                .child_by_field_name("operator")
                .is_some_and(|o| get_node_text(&o, source) != "=");
        let written = target.map(strip_parens_and_casts);
        if read_modify_write
            && written
                .is_some_and(|t| matches!(t.kind(), "pointer_expression" | "subscript_expression"))
            && pointer_spelling(&decl, &declarator, source)
                .is_some_and(|(d, dd)| declares_pointer_to_atomic(&d, &dd, source))
        {
            continue;
        }
        if facts.macros.is_none() && !facts.pointees.contains_key(&declared.start_byte()) {
            let mut root = *body;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            facts.macros = Some(collect_function_macros(&root, source));
        }
        let pointees = facts
            .pointees
            .entry(declared.start_byte())
            .or_insert_with(|| {
                proven_pointees(
                    &decl,
                    &declarator,
                    name,
                    source,
                    &facts.macro_tokens,
                    &facts.identifiers,
                    facts.macros.as_ref().unwrap_or(&HashMap::new()),
                )
            });
        let Some(objects) = pointees.clone() else {
            continue;
        };
        if read_modify_write
            && written.is_some_and(|t| {
                t.kind() == "field_expression"
                    && writes_atomic_member_of_pointee(&t, &decl, &declarator, source)
                    && pointees_hold_atomic_member(&t, &decl, &declarator, name, source, facts)
            })
        {
            continue;
        }
        found.pointees.extend(objects);
        found.pointers.push(name.to_string());
    }
    for list in [&mut found.pointees, &mut found.pointers] {
        list.sort();
        list.dedup();
    }
    found
}

/// The shared object `target` writes, whole or in part, and the steps from
/// the write to it, outermost first (none for the whole object): `x`, or
/// `x[i]`, `x.f`, `x[i].f`, `x[i][j]`, through
/// parentheses, `x` resolving by declaration to one of `static_vars`. Each
/// subscript must be of an array `x` is declared as, through its typedef:
/// subscripting a pointer writes its pointee, which
/// [`compound_writes_through_pointers`] judges, and a member's type is not
/// read, so `x.f[i]` is not proven. `->` and `*` reach a pointee.
fn shared_static_written<'a>(
    target: &Node<'a>,
    source: &str,
    static_vars: &StaticVars,
) -> Option<(Node<'a>, Vec<Node<'a>>)> {
    let mut object = strip_parens_and_casts(*target);
    // Each step from `x` to the written location, outermost first
    let mut steps = Vec::new();
    loop {
        match object.kind() {
            "subscript_expression" => {}
            "field_expression"
                if object
                    .child_by_field_name("operator")
                    .is_some_and(|o| get_node_text(&o, source) == ".") => {}
            _ => break,
        }
        steps.push(object);
        object = strip_parens_and_casts(object.child_by_field_name("argument")?);
    }
    if object.kind() != "identifier" {
        return None;
    }
    let name = get_node_text(&object, source);
    if !static_vars.contains(name) || !static_vars.resolves(&object, name, source) {
        return None;
    }
    if !steps.is_empty() {
        let (decl, declarator) = resolve_identifier_declarator(&object, name, source)?;
        let mut derivations = object_derivations(&decl, &declarator, source).into_iter();
        let mut in_member = false;
        for step in steps.iter().rev() {
            if step.kind() == "field_expression" {
                in_member = true;
            } else if in_member || derivations.next() != Some("array_declarator") {
                return None;
            }
        }
    }
    Some((object, steps))
}

/// Whether the part of the shared object `object` that a write through
/// `steps` reaches ([`shared_static_written`], outermost first) is itself an
/// `_Atomic` object, by declaration: the whole object, an element of an
/// atomic array (`_Atomic int c[8]; c[i]++`, through a typedef'd row too),
/// or a member declared atomic in this file's definition of the structure
/// (`struct S { atomic_int refs; }; static struct S g; g.refs++`, and
/// `objs[i].refs` for an array of them). A member of an atomic structure is
/// not atomic on its own (C11 6.5.2.3p5), nor is any member of a structure
/// whose definition this file does not hold, or holds in `#if` arms that
/// disagree.
fn writes_atomic_part(object: &Node, steps: &[Node], name: &str, source: &str) -> bool {
    let Some((decl, declarator)) = resolve_identifier_declarator(object, name, source) else {
        return false;
    };
    let atomic = declares_atomic_object(&decl, &declarator, source);
    // Innermost first: subscripts of the object's arrays, then members
    let fields: Vec<&Node> = steps
        .iter()
        .rev()
        .skip_while(|s| s.kind() == "subscript_expression")
        .collect();
    if fields.is_empty() {
        // `shared_static_written` matched each subscript to an array
        // derivation, so an element of an atomic array is atomic
        return atomic;
    }
    let subscripts = steps.len() - fields.len();
    if atomic || object_derivations(&decl, &declarator, source).len() != subscripts {
        return false;
    }
    member_is_atomic(&decl, &fields, source)
}

/// Whether `p->f`, `member`, writes an `_Atomic` member by the type of the
/// pointer `p` (declared by `declarator` in `decl`): `p` is one plain
/// pointer, in its own declarator or a typedef's ([`pointer_spelling`]), to
/// a structure that is not itself atomic, and [`member_is_atomic`] holds of
/// `f` in that structure's definition.
fn writes_atomic_member_of_pointee(
    member: &Node,
    decl: &Node,
    declarator: &Node,
    source: &str,
) -> bool {
    object_derivations(decl, declarator, source) == ["pointer_declarator"]
        && pointer_spelling(decl, declarator, source)
            .is_some_and(|(d, dd)| !declares_pointer_to_atomic(&d, &dd, source))
        && member_is_atomic(decl, &[member], source)
}

/// Whether `p->f`, `member`, writes an `_Atomic` member of every object the
/// pointer `p` is proven to point at ([`pointer_origins`]). A value given
/// to `p` without a cast has `p`'s pointee type (C11 6.5.16.1p1), so the
/// pointer's type is trusted for it, whatever member or element of an
/// object it addresses. A value with a cast may make `p` point at an object
/// whose type does not say the member is atomic, so it is read by the
/// object's own declaration: the object, or an element of its arrays, is a
/// structure that is not itself atomic, and [`member_is_atomic`] holds of
/// `f` in its definition.
fn pointees_hold_atomic_member(
    member: &Node,
    decl: &Node,
    declarator: &Node,
    name: &str,
    source: &str,
    facts: &PointerFacts,
) -> bool {
    let no_macros = HashMap::new();
    let Some(origins) = pointer_origins(
        decl,
        declarator,
        name,
        source,
        &facts.macro_tokens,
        &facts.identifiers,
        facts.macros.as_ref().unwrap_or(&no_macros),
    ) else {
        return false;
    };
    origins.iter().all(|origin| {
        let cast = query::find_first_descendant(*origin, |n| n.kind() == "cast_expression")
            .is_some()
            || origin.kind() == "cast_expression";
        !cast
            || addressed_shared_object(origin, source).is_some_and(|object| {
                object.steps.iter().all(|s| *s == "subscript_expression")
                    && object_derivations(&object.decl, &object.declarator, source).len()
                        == object.steps.len()
                    && !declares_atomic_object(&object.decl, &object.declarator, source)
                    && member_is_atomic(&object.decl, &[member], source)
            })
    })
}

/// The declaration and declarator that spell the one `*` of the pointer
/// `declarator` declares in `decl`: the pointer's own when it is `*p`, or,
/// for a plain name whose type is a typedef in scope, that typedef's, and
/// so on through a chain of them. `None` for anything else.
fn pointer_spelling<'a>(
    decl: &Node<'a>,
    declarator: &Node<'a>,
    source: &str,
) -> Option<(Node<'a>, Node<'a>)> {
    let (mut decl, mut declarator) = (*decl, *declarator);
    for _ in 0..8 {
        match pointer_derivations(&declarator).as_slice() {
            ["pointer_declarator"] => return Some((decl, declarator)),
            [] => {}
            _ => return None,
        }
        let type_name = decl
            .child_by_field_name("type")
            .filter(|t| t.kind() == "type_identifier")?;
        let name = get_node_text(&type_name, source);
        let typedef = typedef_definition_in_scope(&type_name, name, source)?;
        declarator = typedef_declarators(&typedef)
            .into_iter()
            .find(|d| TypedefShape::of(d, source).name.as_deref() == Some(name))?;
        decl = typedef;
    }
    None
}

/// Whether the member chain `fields` (innermost first, each a `.` access,
/// the first possibly `->` from a pointer whose `decl` is passed)
/// of an object of the type `decl` names ends in an `_Atomic` member, no
/// member before it atomic or derived, in every definition visible.
fn member_is_atomic(decl: &Node, fields: &[&Node], source: &str) -> bool {
    let Some((first, rest)) = fields.split_first() else {
        return false;
    };
    let Some(field) = first.child_by_field_name("field") else {
        return false;
    };
    let field = get_node_text(&field, source);
    let records = record_definitions_of(decl, source);
    !records.is_empty()
        && records.iter().all(|record| {
            let members = member_declarations(record, field, source);
            !members.is_empty()
                && members.iter().all(|(member, declarator)| {
                    if !object_derivations(member, declarator, source).is_empty() {
                        return false;
                    }
                    let atomic = declares_atomic_object(member, declarator, source);
                    if rest.is_empty() {
                        atomic
                    } else {
                        !atomic && member_is_atomic(member, rest, source)
                    }
                })
        })
}

/// [`pointer_derivations`] of `declarator`, then of the typedef in scope
/// that `decl`'s type names, and so on: `typedef int Row[4]; static Row
/// rows[3];` derives `rows` by two arrays.
fn object_derivations(decl: &Node, declarator: &Node, source: &str) -> Vec<&'static str> {
    let mut kinds = pointer_derivations(declarator);
    let mut decl = *decl;
    for _ in 0..8 {
        let Some(type_name) = decl
            .child_by_field_name("type")
            .filter(|t| t.kind() == "type_identifier")
        else {
            break;
        };
        let name = get_node_text(&type_name, source);
        let Some(typedef) = typedef_definition_in_scope(&type_name, name, source) else {
            break;
        };
        let Some(named) = typedef_declarators(&typedef)
            .into_iter()
            .find(|d| TypedefShape::of(d, source).name.as_deref() == Some(name))
        else {
            break;
        };
        kinds.extend(pointer_derivations(&named));
        decl = typedef;
    }
    kinds
}

/// Whether every occurrence of the shared variable `name` in `body` is a
/// pointer being dereferenced (`*name`, `name[i]`, `name->f`), never the
/// pointer itself being read or written.
fn only_dereferenced_in(body: &Node, name: &str, source: &str, static_vars: &StaticVars) -> bool {
    query::find_descendants_of_kind(*body, "identifier")
        .into_iter()
        .filter(|id| get_node_text(id, source) == name && static_vars.resolves(id, name, source))
        .all(|id| {
            let mut child = id;
            while let Some(parent) = child.parent() {
                match parent.kind() {
                    "parenthesized_expression" | "cast_expression" => child = parent,
                    "binary_expression" if parent.child_by_field_name("left") == Some(child) => {
                        child = parent
                    }
                    _ => return pointer_through(&parent, source) == Some(id),
                }
            }
            false
        })
}

/// The start byte of every identifier in `root`, by name.
fn identifiers_by_name(root: &Node, source: &str) -> HashMap<String, Vec<usize>> {
    let mut found: HashMap<String, Vec<usize>> = HashMap::new();
    for id in query::find_descendants_of_kind(*root, "identifier") {
        found
            .entry(get_node_text(&id, source).to_string())
            .or_default()
            .push(id.start_byte());
    }
    found
}

/// Every identifier token in the body of a `#define` in `root`, apart from
/// a function-like macro's own parameters.
fn macro_body_tokens(root: &Node, source: &str) -> HashSet<String> {
    let tokens = |text: &str| -> Vec<String> {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|token| !token.is_empty())
            .map(str::to_string)
            .collect()
    };
    let mut found = HashSet::new();
    for def in query::find_descendants_of_kinds(*root, &["preproc_def", "preproc_function_def"]) {
        let Some(value) = def.child_by_field_name("value") else {
            continue;
        };
        let params = def
            .child_by_field_name("parameters")
            .map(|p| tokens(get_node_text(&p, source)))
            .unwrap_or_default();
        found.extend(
            tokens(get_node_text(&value, source))
                .into_iter()
                .filter(|token| !params.contains(token)),
        );
    }
    found
}

/// Whether the assignment `op` to `left` reads what it writes: a compound
/// operator, or `=` with the same location on the right (`*p = *p + 1`),
/// outside a `sizeof` or other operand C never evaluates. The location is
/// the object as a whole ([`lvalue_of`] drops subscripts), so a read of a
/// different element counts: `a[i] = a[j] + 1` reads and writes the shared
/// array `a`, as the rule treats any part of a shared object as the object.
fn is_compound_assignment(op: &Node, left: &Node, source: &str) -> bool {
    let operator = op
        .child_by_field_name("operator")
        .map(|o| get_node_text(&o, source))
        .unwrap_or("=");
    if operator != "=" {
        return true;
    }
    let (Some(target), Some(right)) = (lvalue_of(left, source), op.child_by_field_name("right"))
    else {
        return false;
    };
    query::find_first_descendant(right, |n| {
        matches!(
            n.kind(),
            "pointer_expression" | "subscript_expression" | "field_expression"
        ) && lvalue_of(&n, source).as_ref() == Some(&target)
            && !is_in_unevaluated_operand(&n, source)
    })
    .is_some()
}

/// The pointer variable an lvalue writes through: `p` in `*p`, `p[i]`,
/// `p->f` and `*(p + k)`, through parentheses and casts. `None` for a
/// plain variable, a `.` member, or a pointer that is not a bare name.
fn pointer_through<'a>(target: &Node<'a>, source: &str) -> Option<Node<'a>> {
    let target = strip_parens_and_casts(*target);
    let base = match target.kind() {
        "pointer_expression"
            if target
                .child_by_field_name("operator")
                .is_some_and(|o| get_node_text(&o, source) == "*") =>
        {
            target.child_by_field_name("argument")?
        }
        "subscript_expression" => target.child_by_field_name("argument")?,
        "field_expression"
            if target
                .child_by_field_name("operator")
                .is_some_and(|o| get_node_text(&o, source) == "->") =>
        {
            target.child_by_field_name("argument")?
        }
        _ => return None,
    };
    let mut base = strip_parens_and_casts(base);
    if base.kind() == "binary_expression" {
        base = strip_parens_and_casts(base.child_by_field_name("left")?);
    }
    (base.kind() == "identifier").then_some(base)
}

/// The shared objects the pointer `name`, declared by `declarator` in
/// `decl`, is proven to point into: every value it is ever given -- its
/// initializer and each plain assignment, pointer arithmetic keeping the
/// object -- is the address of, or into, a shared object. Occurrences are
/// matched by declaration (ADR-0006), among the `identifiers` of that name
/// within the declaring block for a block-scope pointer. `None` when the
/// pointer is a parameter, has external linkage (another file may retarget
/// it), is named in a macro body or passed where a function-like macro
/// assigns its argument, has its address taken, has no origin, or any
/// origin is something else (a thread-local object, another pointer, a
/// call). A pointer declared through a typedef (`typedef struct S *SP;
/// SP p = &g;`) is read through it.
fn proven_pointees(
    decl: &Node,
    declarator: &Node,
    name: &str,
    source: &str,
    macro_tokens: &HashSet<String>,
    identifiers: &HashMap<String, Vec<usize>>,
    macros: &HashMap<String, FunctionMacro>,
) -> Option<Vec<String>> {
    let mut objects = Vec::new();
    for origin in pointer_origins(
        decl,
        declarator,
        name,
        source,
        macro_tokens,
        identifiers,
        macros,
    )? {
        objects.push(shared_object_addressed(&origin, source)?);
    }
    objects.sort();
    objects.dedup();
    Some(objects)
}

/// Every value the pointer [`proven_pointees`] judges is ever given: its
/// initializer and each plain assignment's value. `None` where
/// [`proven_pointees`] is.
fn pointer_origins<'a>(
    decl: &Node<'a>,
    declarator: &Node<'a>,
    name: &str,
    source: &str,
    macro_tokens: &HashSet<String>,
    identifiers: &HashMap<String, Vec<usize>>,
    macros: &HashMap<String, FunctionMacro>,
) -> Option<Vec<Node<'a>>> {
    if decl.kind() != "declaration"
        || object_derivations(decl, declarator, source).first() != Some(&"pointer_declarator")
        || macro_tokens.contains(name)
    {
        return None;
    }
    let scope = decl.parent()?;
    let storage: Vec<&str> = decl
        .child_nodes()
        .filter(|c| c.kind() == "storage_class_specifier")
        .map(|c| get_node_text(&c, source))
        .collect();
    // Inside no function is file scope, in an `#if` arm too: the scope
    // itself is then the arm, which holds every occurrence that binds here.
    let file_scope = find_containing_function(decl).is_none();
    if storage.contains(&"extern") || (file_scope && !storage.contains(&"static")) {
        return None;
    }
    let declared = declarator_name(declarator)?;
    let mut origins: Vec<Node> = declarator
        .parent()
        .filter(|p| p.kind() == "init_declarator")
        .and_then(|p| p.child_by_field_name("value"))
        .into_iter()
        .collect();
    let occurrences = identifiers
        .get(name)
        .into_iter()
        .flatten()
        .filter(|&&start| scope.start_byte() <= start && start < scope.end_byte())
        .filter_map(|&start| scope.descendant_for_byte_range(start, start + name.len()))
        .filter(|node| node.kind() == "identifier");
    for occurrence in occurrences {
        if occurrence == declared
            || resolve_identifier_declarator(&occurrence, name, source)
                .is_none_or(|(d, _)| d != *decl)
        {
            continue;
        }
        // `(p) = ...` and `&(p)` name the pointer as surely as `p` does
        let mut child = occurrence;
        let mut parent = occurrence.parent();
        while let Some(p) = parent.filter(|p| p.kind() == "parenthesized_expression") {
            child = p;
            parent = p.parent();
        }
        let Some(parent) = parent else {
            continue;
        };
        if is_macro_output_argument(&parent, &child, source, macros) {
            return None;
        }
        match parent.kind() {
            "assignment_expression" if parent.child_by_field_name("left") == Some(child) => {
                match parent
                    .child_by_field_name("operator")
                    .map(|o| get_node_text(&o, source))
                {
                    Some("=") => origins.push(parent.child_by_field_name("right")?),
                    Some("+=" | "-=") => {}
                    _ => return None,
                }
            }
            "pointer_expression"
                if parent
                    .child_by_field_name("operator")
                    .is_some_and(|o| get_node_text(&o, source) == "&") =>
            {
                return None;
            }
            _ => {}
        }
    }
    if origins.is_empty() {
        return None;
    }
    Some(origins)
}

/// Whether `argument` is an argument a function-like macro assigns
/// (`SET(p, v)` for `#define SET(x, v) ((x) = (v))`), `arguments` being
/// the call's argument list.
fn is_macro_output_argument(
    arguments: &Node,
    argument: &Node,
    source: &str,
    macros: &HashMap<String, FunctionMacro>,
) -> bool {
    if arguments.kind() != "argument_list" {
        return false;
    }
    let Some(callee) = arguments
        .parent()
        .filter(|call| call.kind() == "call_expression")
        .and_then(|call| call.child_by_field_name("function"))
        .filter(|function| function.kind() == "identifier")
    else {
        return false;
    };
    let Some(index) = arguments
        .named_children(&mut arguments.walk())
        .filter(|a| a.kind() != "comment")
        .position(|a| a == *argument)
    else {
        return false;
    };
    macro_output_param_indices(macros, get_node_text(&callee, source), Live::Any).contains(&index)
}

/// The kinds of declarator `declarator` derives its identifier's type by,
/// the one applied to the identifier first: `[pointer_declarator,
/// array_declarator]` for `(*p)[4]`, a pointer to an array, and the reverse
/// for `*p[4]`, an array of pointers.
fn pointer_derivations(declarator: &Node) -> Vec<&'static str> {
    let mut kinds = Vec::new();
    let mut node = *declarator;
    // A typedef's chain ends in the name it defines
    while !matches!(
        node.kind(),
        "identifier" | "type_identifier" | "field_identifier"
    ) {
        let inner = if node.kind() == "parenthesized_declarator" {
            node.named_child(0)
        } else {
            kinds.push(node.kind());
            node.child_by_field_name("declarator")
        };
        let Some(inner) = inner else {
            break;
        };
        node = inner;
    }
    kinds.reverse();
    kinds
}

/// The identifier a declarator declares.
fn declarator_name<'a>(declarator: &Node<'a>) -> Option<Node<'a>> {
    let mut node = *declarator;
    loop {
        if node.kind() == "identifier" {
            return Some(node);
        }
        node = if node.kind() == "parenthesized_declarator" {
            node.named_child(0)?
        } else {
            node.child_by_field_name("declarator")?
        };
    }
}

/// The shared object `value` is the address of or into: `&x`, `&x[i]`,
/// `&x.f`, an array `x` (which decays to its first element's address), or
/// any of these plus or minus an offset, `x` resolving by declaration to a
/// shared object ([`declaration_is_shared`]). Each subscript, and a
/// decaying `x`, must be of an array `x` is declared as: subscripting a
/// pointer reaches its pointee, not `x`, and a member's type is not known,
/// so `&x.f[i]` is not proven.
fn shared_object_addressed(value: &Node, source: &str) -> Option<String> {
    addressed_shared_object(value, source).map(|a| a.name)
}

/// The shared object [`shared_object_addressed`] finds, with its
/// declaration and the steps from it to the addressed part, outermost
/// first: none for `&x`, a subscript for `&x[i]` and for a decaying `x`.
struct AddressedObject<'a> {
    name: String,
    decl: Node<'a>,
    declarator: Node<'a>,
    steps: Vec<&'static str>,
}

/// [`shared_object_addressed`], keeping the object's declaration and steps.
fn addressed_shared_object<'a>(value: &Node<'a>, source: &str) -> Option<AddressedObject<'a>> {
    let value = strip_parens_and_casts(*value);
    // Each step from `x` to the addressed object, outermost first
    let mut steps = Vec::new();
    let object = match value.kind() {
        "binary_expression" => {
            return addressed_shared_object(&value.child_by_field_name("left")?, source)
        }
        "pointer_expression"
            if value
                .child_by_field_name("operator")
                .is_some_and(|o| get_node_text(&o, source) == "&") =>
        {
            let mut object = strip_parens_and_casts(value.child_by_field_name("argument")?);
            while matches!(object.kind(), "subscript_expression" | "field_expression") {
                if object.kind() == "field_expression"
                    && object
                        .child_by_field_name("operator")
                        .is_some_and(|o| get_node_text(&o, source) == "->")
                {
                    return None;
                }
                steps.push(object.kind());
                object = strip_parens_and_casts(object.child_by_field_name("argument")?);
            }
            object
        }
        "identifier" => {
            steps.push("subscript_expression");
            value
        }
        _ => return None,
    };
    if object.kind() != "identifier" {
        return None;
    }
    let name = get_node_text(&object, source);
    let (decl, declarator) = resolve_identifier_declarator(&object, name, source)?;
    if decl.kind() != "declaration"
        || !declaration_is_shared(&decl, source)
        || declares_const_object(&decl, &declarator, source)
    {
        return None;
    }
    let mut derivations = pointer_derivations(&declarator).into_iter();
    let mut in_member = false;
    for step in steps.iter().rev() {
        if *step == "field_expression" {
            in_member = true;
        } else if in_member || derivations.next() != Some("array_declarator") {
            return None;
        }
    }
    Some(AddressedObject {
        name: name.to_string(),
        decl,
        declarator,
        steps,
    })
}

/// `node` with any enclosing parentheses and casts removed.
fn strip_parens_and_casts(mut node: Node) -> Node {
    loop {
        match node.kind() {
            "parenthesized_expression" => match node.named_child(0) {
                Some(inner) => node = inner,
                None => return node,
            },
            "cast_expression" => match node.child_by_field_name("value") {
                Some(inner) => node = inner,
                None => return node,
            },
            _ => return node,
        }
    }
}
