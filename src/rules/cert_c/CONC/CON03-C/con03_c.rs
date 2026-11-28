// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! CON03-C: Ensure visibility when accessing shared variables
//!
//! This rule detects shared primitive variables accessed across threads without proper
//! synchronization mechanisms. To ensure visibility of the most recent update, the write
//! to the variable must happen before the read.
//!
//! ## Examples:
//!
//! **Non-compliant:**
//! ```c
//! static int done = 0;  // Non-volatile, non-atomic shared flag
//!
//! void* worker_thread(void* arg) {
//!   while (!done) {
//!     // Do work...
//!   }
//!   return NULL;
//! }
//!
//! void shutdown() {
//!   done = 1;  // May not be visible to worker thread
//! }
//! ```
//!
//! **Compliant (volatile):**
//! ```c
//! static volatile int done = 0;  // Volatile ensures visibility
//!
//! void* worker_thread(void* arg) {
//!   while (!done) {
//!     // Do work...
//!   }
//!   return NULL;
//! }
//! ```
//!
//! **Compliant (mutex-protected):**
//! ```c
//! static int done = 0;
//! static mtx_t done_mutex;
//!
//! void* worker_thread(void* arg) {
//!   while (1) {
//!     mtx_lock(&done_mutex);
//!     int local_done = done;
//!     mtx_unlock(&done_mutex);
//!     if (local_done) break;
//!   }
//!   return NULL;
//! }
//!
//! void shutdown() {
//!   mtx_lock(&done_mutex);
//!   done = 1;
//!   mtx_unlock(&done_mutex);
//! }
//! ```
//!
//! **Compliant (atomic):**
//! ```c
//! #include <stdatomic.h>
//! static atomic_int done = ATOMIC_VAR_INIT(0);
//!
//! void* worker_thread(void* arg) {
//!   while (!atomic_load(&done)) {
//!     // Do work...
//!   }
//!   return NULL;
//! }
//! ```
//!
//! ## Detection Strategy:
//! - Identify global/static variables that could be shared across threads
//! - Check if variables are declared volatile, atomic, or mutex-protected
//! - Flag variables that lack proper synchronization mechanisms

use super::super::{CertRule, RuleViolation};
use crate::analyze::cfg;
use crate::analyze::check_macros::MacroDefinition;
use crate::analyze::concurrency_roots;
use crate::analyze::context::{
    typedef_arms_in_reach, typedef_declared_in_reach, IncludeClosure, ProjectContext,
};
use crate::manifest::Severity;
use crate::utility::cert_c::ast_utils::{
    declaration_has_storage_class, get_node_text, IdentifierBinding, ScopeDeclarations,
};
use crate::utility::cert_c::declarator_utils::{
    self, declares_function, inner_declarator, is_declared_name, object_pointer_declarator,
    typedef_declarators, TypedefShape,
};
use lang_parsing_substrate::query;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tree_sitter::Node;

/// What a declaration's type resolves to, through object-like macros and
/// typedefs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaseType {
    /// A synchronization primitive: the object IS the synchronization.
    Lock,
    /// An atomic type.
    Atomic,
    /// A `volatile`-qualified type reached through a typedef
    /// (`typedef volatile int flag_t;`): the rule reads it as it reads a
    /// declaration's own `volatile`.
    Volatile,
    /// Anything else.
    Other,
    /// The spelling could not be resolved: a macro or typedef cycle
    /// (`#define A B` / `#define B A`), a chain past the resolution cap, or
    /// a project type name nothing the scan read defines.
    Unknown,
}

impl BaseType {
    /// One answer for several definitions of a name (the arms of an `#if`).
    /// Which arm is compiled is unknown, so one that is not a lock or an
    /// atomic keeps the object; past that, an unresolved arm is unknown.
    fn join(self, other: BaseType) -> BaseType {
        use BaseType::*;
        match (self, other) {
            (Other, _) | (_, Other) => Other,
            (Unknown, _) | (_, Unknown) => Unknown,
            (Lock, _) | (_, Lock) => Lock,
            (Atomic, Atomic) => Atomic,
            // Both keep the object out, whichever arm is compiled.
            (Volatile, _) | (_, Volatile) => Volatile,
        }
    }
}

/// How many names one type spelling may expand through before it is
/// `BaseType::Unknown`.
const TYPE_RESOLUTION_CAP: usize = 32;

/// `file -> typedef name -> each definition's aliased type`
/// (`ProjectContext::typedef_arms_by_file`).
type TypedefArmsByFile = HashMap<String, HashMap<String, Vec<String>>>;

/// One object CON03-C may report, with the declaration it is reported at.
struct SharedVar<'a> {
    name: String,
    decl: Node<'a>,
    /// Declared at file scope. Every file-scope declaration of a name in one
    /// translation unit denotes the same object (C11 6.2.2), so a use that
    /// binds to no local and no parameter is a use of this one. A block-scope
    /// `static` is used only where a use resolves to a declaration of it.
    file_scope: bool,
    /// The block a block-scope `static` is declared in (`enclosing_block`);
    /// a use that resolves to any declaration of the name in that block is a
    /// use of it, whichever `#if` arm's declaration it found.
    block: Option<usize>,
    /// The reported declaration has an initializer, so it is the object's
    /// definition rather than a tentative one.
    initialized: bool,
    is_volatile: bool,
    is_atomic: bool,
}

#[derive(Debug, Default)]
pub struct Con03C {
    /// Function names reachable from a real concurrent-execution root (ISR,
    /// thread-spawn entry point, or `signal()` handler) — see an earlier fix /
    /// `docs/design/con03-con07-isr-thread-reachability.md`. Populated from
    /// `ProjectContext::concurrency_reachable` when a `-d` prescan ran;
    /// `check()` ORs it with a same-file-only fallback so the rule still
    /// works (reduced recall) on a single-file run.
    concurrency_reachable: RefCell<HashSet<String>>,
    /// Every `#define` the prescan saw, so a lock type spelled through an
    /// object-like macro (`#define my_mutex_t pthread_mutex_t`) is still
    /// recognised as a lock.
    macro_definitions: RefCell<Arc<HashMap<String, Vec<MacroDefinition>>>>,
    /// The typedef aliases this file sees, its own definitions winning over
    /// the project's (`set_visible_types`), for the same question asked of a
    /// typedef name.
    typedef_types: RefCell<Arc<HashMap<String, String>>>,
    /// Typedef names that name a function type (`typedef int (cb_t)(void);`):
    /// `static cb_t handler;` declares a function, not a variable.
    function_typedef_names: RefCell<Arc<HashSet<String>>>,
    /// Every typedef name each file the scan read declares, headers reached
    /// through `-I` outside the scan included (`ProjectContext::
    /// typedef_names_by_file`). `typedef_types` holds only the scanned
    /// files' simple typedefs, so a name here and not there is still the
    /// project's type, not an unresolved one.
    typedef_names_by_file: RefCell<Arc<HashMap<String, HashSet<String>>>>,
    /// The typedef names a macro's expansion declares in each read file
    /// (`DECLARE_HANDLE(HWND);`, `ProjectContext::
    /// macro_declared_typedef_names`): a definition no file spells out.
    macro_declared_typedef_names: RefCell<Arc<HashMap<String, HashSet<String>>>>,
    /// The typedef names the file being checked declares itself, for a run
    /// with no project context.
    own_typedef_names: RefCell<HashSet<String>>,
    /// Every definition the file being checked gives each typedef name it
    /// declares, one per live `#if` arm (`prescan::collect_typedef_arms`):
    /// the one-definition table keeps only one of them.
    own_typedef_arms: RefCell<HashMap<String, Vec<String>>>,
    /// Each read file's typedef definitions (`ProjectContext::
    /// typedef_arms_by_file`): what a name from a header outside the scan
    /// aliases, when it is a simple one.
    typedef_arms_by_file: RefCell<Arc<TypedefArmsByFile>>,
    /// Both layers of the include graph (`ProjectContext::include_edges` and
    /// `include_edges_beyond_search_path`), the checked file's real path, and
    /// its include closure, walked once per file: a typedef in a file the
    /// translation unit does not include does not answer for a name.
    include_edges: RefCell<Arc<HashMap<String, Vec<String>>>>,
    include_edges_beyond: RefCell<Arc<HashMap<String, Vec<String>>>>,
    /// The reverse of both layers (`IncludeClosure::includers_of`), so a
    /// file another one `#include`s reads what its includer's unit sees.
    /// Built lazily, the first time a lookup walks the closure: a scan hands
    /// each file a fresh context, so this is once per file that needs it.
    includers: RefCell<Option<HashMap<String, Vec<String>>>>,
    file_path: RefCell<String>,
    include_closure: RefCell<Option<Option<IncludeClosure>>>,
}

impl CertRule for Con03C {
    fn rule_id(&self) -> &'static str {
        "CON03-C"
    }

    fn description(&self) -> &'static str {
        "Ensure visibility when accessing shared variables"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn cert_id(&self) -> &'static str {
        "CON03-C"
    }

    fn set_project_context(&self, context: &ProjectContext) {
        self.concurrency_reachable
            .borrow_mut()
            .extend(context.concurrency_reachable.iter().cloned());
        *self.macro_definitions.borrow_mut() = Arc::clone(&context.macro_definitions);
        *self.typedef_types.borrow_mut() = Arc::clone(&context.typedef_types);
        *self.function_typedef_names.borrow_mut() = Arc::clone(&context.function_typedef_names);
        *self.typedef_names_by_file.borrow_mut() = Arc::clone(&context.typedef_names_by_file);
        *self.typedef_arms_by_file.borrow_mut() = Arc::clone(&context.typedef_arms_by_file);
        *self.macro_declared_typedef_names.borrow_mut() =
            Arc::clone(&context.macro_declared_typedef_names);
        *self.include_edges.borrow_mut() = Arc::clone(&context.include_edges);
        *self.include_edges_beyond.borrow_mut() =
            Arc::clone(&context.include_edges_beyond_search_path);
        *self.includers.borrow_mut() = None;
        *self.include_closure.borrow_mut() = None;
    }

    fn set_file_path(&self, path: &std::path::Path) {
        *self.file_path.borrow_mut() = crate::analyze::compile_commands::real_path(path);
        *self.include_closure.borrow_mut() = None;
    }

    fn set_visible_types(&self, types: &crate::analyze::context::VisibleTypes) {
        *self.typedef_types.borrow_mut() = Arc::clone(&types.typedef_types);
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();

        // Same-file fallback, OR'd with whatever a `-d` prescan already
        // populated via set_project_context (see that method's docs).
        self.concurrency_reachable
            .borrow_mut()
            .extend(concurrency_roots::reachable_within_file(node, source));

        let own_typedefs = Self::own_typedef_kinds(node, source);
        *self.own_typedef_names.borrow_mut() = Self::own_typedef_names(node, source);
        let mut own_arms = HashMap::new();
        crate::analyze::prescan::collect_typedef_arms(node, source, &mut own_arms);
        *self.own_typedef_arms.borrow_mut() = own_arms;
        let shared_vars = self.collect_shared_variables(node, source, &own_typedefs);
        let uses = Self::identifier_uses_by_function(node, source);
        // One index of the file for every use resolved below: a fresh one
        // per use read every file-scope declaration again for each.
        let scopes = ScopeDeclarations::indexed(*node);

        // Check each shared variable for proper synchronization
        for var in &shared_vars {
            if !var.is_volatile && !var.is_atomic {
                // CON03-C reports at the variable's *declaration* site, not
                // an access site, so reachability has to be checked at the
                // function(s) that actually touch the variable -- a
                // declaration is never itself a call-graph node. Skip
                // (rather than always flag) when no accessing function is
                // reachable from a concurrent root: the value can't race if
                // nothing that reads/writes it ever runs concurrently.
                // See docs/design/con03-con07-isr-thread-reachability.md.
                let reachable = self.concurrency_reachable.borrow();
                let is_reachable = uses.get(var.name.as_str()).is_some_and(|sites| {
                    sites.iter().any(|(func, id)| {
                        reachable.contains(func.as_str())
                            && Self::is_use_of(&scopes, node, id, var, source)
                    })
                });
                drop(reachable);
                if !is_reachable {
                    continue;
                }

                let line = var.decl.start_position().row + 1;
                let column = var.decl.start_position().column + 1;
                let var_name = &var.name;
                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::Medium,
                    message: format!(
                        "Shared variable '{}' lacks proper synchronization (not volatile or atomic). This may cause visibility issues across threads.",
                        var_name
                    ),
                    file_path: String::new(),
                    line,
                    column,
                    suggestion: Some(
                        "Consider declaring the variable as 'volatile', using atomic types (atomic_int, etc.), or protecting access with mutexes".to_string()
                    ),
                    ..Default::default()
                });
            }
        }

        violations
    }
}

impl Con03C {
    pub fn new() -> Self {
        Self::default()
    }

    /// The identifiers in each function body, grouped by spelling, with the
    /// name of the function they occur in. CON03-C reports at a variable's
    /// declaration, which is never a call-graph node, so reachability is
    /// judged at the functions that use the variable; [`Self::is_use_of`]
    /// decides which of these occurrences actually refer to it.
    fn identifier_uses_by_function<'a>(
        root: &Node<'a>,
        source: &'a str,
    ) -> HashMap<&'a str, Vec<(String, Node<'a>)>> {
        let mut uses: HashMap<&'a str, Vec<(String, Node<'a>)>> = HashMap::new();
        for func in query::find_descendants_of_kind(*root, "function_definition") {
            let Some(body) = func.child_by_field_name("body") else {
                continue;
            };
            let Some(name) = cfg::get_function_name(&func, source) else {
                continue;
            };
            for id in query::find_descendants_of_kind(body, "identifier") {
                // A declaration's own name is not a use: a block-scope
                // `static int s;` would otherwise count as used by itself.
                if is_declared_name(&id) {
                    continue;
                }
                uses.entry(get_node_text(&id, source))
                    .or_default()
                    .push((name.to_string(), id));
            }
        }
        uses
    }

    /// Whether `id`, an identifier spelled like `var`, refers to it. The
    /// occurrence is resolved by scope (ADR-0006): a local or a parameter of
    /// the same name shadows a file-scope variable, and a block-scope
    /// `static` is reached only through a declaration in its own block. An occurrence
    /// that binds to nothing in this file (its file-scope declaration sits
    /// in an `#if` arm, say) still names the file-scope object: there is no
    /// inner declaration for it to name instead.
    fn is_use_of<'a>(
        scopes: &ScopeDeclarations<'a>,
        root: &Node<'a>,
        id: &Node<'a>,
        var: &SharedVar,
        source: &str,
    ) -> bool {
        match scopes.resolve_identifier_binding_in(root, id, &var.name, source) {
            Some(IdentifierBinding::Local(decl)) => {
                if var.file_scope {
                    // `extern int x;` inside a block redeclares the file-scope `x`.
                    declaration_has_storage_class(&decl, "extern", source)
                } else {
                    Self::enclosing_block(&decl) == var.block
                }
            }
            Some(IdentifierBinding::Parameter(_)) => false,
            Some(IdentifierBinding::Global(_)) | None => var.file_scope,
        }
    }

    /// Collect all global and static variables that could be shared across
    /// threads: every declarator of every such declaration, with or without
    /// an initializer, so `static int a, b;` yields both `a` and `b`.
    fn collect_shared_variables<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        own_typedefs: &HashMap<String, bool>,
    ) -> Vec<SharedVar<'a>> {
        let mut shared_vars: Vec<SharedVar<'a>> = Vec::new();
        // (scope, name) -> index in `shared_vars`: one object per name per
        // scope. The scope is `None` at file scope, else the block's id.
        let mut index: HashMap<(Option<usize>, String), usize> = HashMap::new();

        for decl_node in query::find_descendants_of_kind(*node, "declaration") {
            // Check if this is a global or static declaration
            let is_static = self.has_storage_class(&decl_node, source, "static");
            let is_global = self.is_global_scope(&decl_node);

            if !(is_static || is_global) {
                continue;
            }

            // const-qualified variables are read-only — no data races possible
            if self.has_type_qualifier(&decl_node, source, "const") {
                continue;
            }

            // Synchronization primitives ARE the synchronization — don't flag
            // them, nor a pointer to one, which is a handle to it. A type
            // whose spelling cannot be resolved names an unknown object:
            // stay silent rather than guess (ADR-0006).
            let base = self.base_type(&decl_node, source);
            if matches!(base, BaseType::Lock | BaseType::Unknown) {
                continue;
            }
            let base_atomic =
                base == BaseType::Atomic || self.has_type_qualifier(&decl_node, source, "_Atomic");
            let typedef_volatile = base == BaseType::Volatile;

            // Thread-local storage gives each thread its own object: nothing
            // is shared.
            if Self::is_thread_local(&decl_node, source) {
                continue;
            }

            // A `;` the parser had to invent means this is not a declaration
            // in the source: a macro attribute ahead of a function definition
            // (`BOOT_CODE` on its own line, then `static word_t f(...)`) reads
            // as `BOOT_CODE static word_t;`, whose "declarator" is a type name.
            if decl_node
                .child(decl_node.child_count().saturating_sub(1))
                .is_some_and(|last| last.is_missing())
            {
                continue;
            }

            let base_volatile =
                typedef_volatile || self.has_type_qualifier(&decl_node, source, "volatile");
            let is_extern = self.has_storage_class(&decl_node, source, "extern");
            let block = Self::enclosing_block(&decl_node);
            let file_scope = block.is_none();

            let mut cursor = decl_node.walk();
            for child in decl_node.children_by_field_name("declarator", &mut cursor) {
                let (declarator, initialized) = if child.kind() == "init_declarator" {
                    match child.child_by_field_name("declarator") {
                        Some(d) => (d, true),
                        None => continue,
                    }
                } else {
                    (child, false)
                };
                // A prototype declares a function, not an object, and so does
                // a bare name declared through a function-type typedef.
                // A function cannot be initialized, so `= NULL` settles it.
                if declares_function(&declarator)
                    || (!initialized
                        && self.declares_function_through_typedef(
                            &decl_node,
                            &declarator,
                            source,
                            own_typedefs,
                        ))
                {
                    continue;
                }
                // `extern int x;` defines nothing: the object is reported at
                // its definition, in this file or another.
                if is_extern && !initialized {
                    continue;
                }
                let name = self.extract_variable_name(&declarator, source);
                if name.is_empty() {
                    continue;
                }
                // A pointer declared `*const` cannot change after its
                // initializer: there is nothing to race on, whatever it
                // points at (`volatile struct regs *const r`).
                if object_pointer_declarator(&declarator)
                    .is_some_and(|ptr| self.has_type_qualifier(&ptr, source, "const"))
                {
                    continue;
                }
                // The object's own qualifiers: for a pointer, those after its
                // `*` (`int *volatile p`), never the pointee's (`volatile int *p`).
                let (is_volatile, is_atomic) = match object_pointer_declarator(&declarator) {
                    Some(ptr) => (
                        self.has_type_qualifier(&ptr, source, "volatile"),
                        self.has_type_qualifier(&ptr, source, "_Atomic"),
                    ),
                    None => (base_volatile, base_atomic),
                };
                let var = SharedVar {
                    name,
                    decl: decl_node,
                    file_scope,
                    block,
                    initialized,
                    is_volatile,
                    is_atomic,
                };
                // Two declarations of one name in one scope are one object:
                // a tentative definition (`int x;`) and the definition, or the
                // alternatives of an `#if`/`#else` that each declare it. Report
                // it once, at the last definition, so a tentative definition
                // never displaces one with an initializer.
                match index.get(&(block, var.name.clone())) {
                    Some(&i) => {
                        if var.initialized || !shared_vars[i].initialized {
                            shared_vars[i] = var;
                        }
                    }
                    None => {
                        index.insert((block, var.name.clone()), shared_vars.len());
                        shared_vars.push(var);
                    }
                }
            }
        }
        shared_vars
    }

    /// The block a block-scope declaration belongs to, as its node id; `None`
    /// at file scope.
    fn enclosing_block(node: &Node) -> Option<usize> {
        let mut cur = node.parent();
        while let Some(p) = cur {
            match p.kind() {
                "compound_statement" => return Some(p.id()),
                "function_definition" => return Some(p.id()),
                _ => {}
            }
            cur = p.parent();
        }
        None
    }

    /// Every typedef name this file defines, and whether a definition of it
    /// names a function type (`typedef int (handler)(void);`). The file's own
    /// definition is the one in scope, so it decides over the project's
    /// (ADR-0006); the project's answers for a name the file only receives
    /// through a header.
    fn own_typedef_kinds(root: &Node, source: &str) -> HashMap<String, bool> {
        let mut kinds: HashMap<String, bool> = HashMap::new();
        for def in query::find_descendants_of_kind(*root, "type_definition") {
            // A typedef whose head the parse swallowed names no type.
            if declarator_utils::typedef_head_was_swallowed(&def) {
                continue;
            }
            for declarator in typedef_declarators(&def) {
                if let Some(name) = TypedefShape::of(&declarator, source).name {
                    *kinds.entry(name).or_default() |= declares_function(&declarator);
                }
            }
        }
        kinds
    }

    /// Every name this file's typedefs declare, whatever the shape: a
    /// function type's (`typedef void (event_fn)(int);`) too, which
    /// [`TypedefShape`] leaves unnamed.
    fn own_typedef_names(root: &Node, source: &str) -> HashSet<String> {
        let mut names = HashSet::new();
        for def in query::find_descendants_of_kind(*root, "type_definition") {
            if declarator_utils::typedef_head_was_swallowed(&def) {
                continue;
            }
            for declarator in typedef_declarators(&def) {
                let mut d = declarator;
                while d.kind() != "type_identifier" {
                    if let Some(name) = Self::parenthesized_name_read_as_parameter(&d) {
                        d = name;
                        break;
                    }
                    match d.child_by_field_name("declarator").or_else(|| {
                        d.named_child(0)
                            .filter(|_| d.kind() == "parenthesized_declarator")
                    }) {
                        Some(inner) => d = inner,
                        None => break,
                    }
                }
                if d.kind() == "type_identifier" {
                    names.insert(get_node_text(&d, source).to_string());
                }
            }
        }
        names
    }

    /// The name of `typedef unsigned char (digest_t)[32];`, which the parser
    /// reads as a function named `char` taking one parameter of type
    /// `digest_t`. A keyword cannot be a declarator's name, so the lone
    /// parameter type is the name the typedef declares.
    fn parenthesized_name_read_as_parameter<'t>(d: &Node<'t>) -> Option<Node<'t>> {
        if d.kind() != "function_declarator"
            || d.child_by_field_name("declarator")?.kind() != "primitive_type"
        {
            return None;
        }
        let params = d.child_by_field_name("parameters")?;
        let mut cursor = params.walk();
        let named: Vec<Node<'t>> = params.named_children(&mut cursor).collect();
        let [param] = named[..] else {
            return None;
        };
        let ty = param.child_by_field_name("type")?;
        (param.kind() == "parameter_declaration"
            && param.named_child_count() == 1
            && ty.kind() == "type_identifier")
            .then_some(ty)
    }

    /// Whether `declarator` declares a function because the declaration's
    /// type is a typedef for a function type and the name is bare:
    /// `static handler_fn on_read;` declares a function, while
    /// `static handler_fn *on_read;` declares a pointer to one, an object.
    fn declares_function_through_typedef(
        &self,
        decl: &Node,
        declarator: &Node,
        source: &str,
        own_typedefs: &HashMap<String, bool>,
    ) -> bool {
        let Some(ty) = decl.child_by_field_name("type") else {
            return false;
        };
        if ty.kind() != "type_identifier" {
            return false;
        }
        let name = get_node_text(&ty, source);
        let is_function_type = match own_typedefs.get(name) {
            Some(&own) => own,
            None => self.function_typedef_names.borrow().contains(name),
        };
        if !is_function_type {
            return false;
        }
        let mut d = *declarator;
        while d.kind() == "parenthesized_declarator" {
            match inner_declarator(&d) {
                Some(inner) => d = inner,
                None => return false,
            }
        }
        d.kind() == "identifier"
    }

    /// Whether the declaration gives its objects thread storage duration
    /// (`ast_utils::declaration_is_thread_local`).
    fn is_thread_local(decl: &Node, source: &str) -> bool {
        crate::utility::cert_c::ast_utils::declaration_is_thread_local(decl, source)
    }

    /// What the declaration's type is: its specifier, resolved through
    /// object-like macros and the typedefs this file sees, so a lock spelled
    /// `#define my_mutex_t pthread_mutex_t` is still a lock. Only the type is
    /// read, never the declarators: in `static int my_atomic_count, plain;`
    /// neither name says anything about the type.
    fn base_type(&self, decl: &Node, source: &str) -> BaseType {
        let Some(ty) = decl.child_by_field_name("type") else {
            return BaseType::Other;
        };
        // A struct's members are not its type: `struct { sem_t s; int n; }`
        // is not a semaphore. Only the tag names it.
        let spelling = match ty.kind() {
            "struct_specifier" | "union_specifier" => match ty.child_by_field_name("name") {
                Some(tag) => format!(
                    "{} {}",
                    ty.kind().trim_end_matches("_specifier"),
                    get_node_text(&tag, source)
                ),
                None => return BaseType::Other,
            },
            _ => get_node_text(&ty, source).to_string(),
        };
        let mut budget = TYPE_RESOLUTION_CAP;
        self.resolve_spelling(&spelling, false, &mut Vec::new(), &mut budget)
    }

    /// Resolve a type spelling. A single name is expanded through every
    /// definition of it as an object-like macro or a typedef; anything else
    /// (`struct k_mutex`, `_Atomic int`) is classified as written.
    /// `under_typedef` says a typedef the scan read led here.
    fn resolve_spelling(
        &self,
        text: &str,
        under_typedef: bool,
        stack: &mut Vec<String>,
        budget: &mut usize,
    ) -> BaseType {
        // A `volatile` the spelling carries (a typedef's arm, `volatile
        // int`, or a macro's body) qualifies the object whatever the type
        // under it resolves to; a lock or an atomic type says more. Not in a
        // pointer, array or function spelling (`#define VPTR volatile int *`),
        // where it may qualify what the object points at.
        if !text.contains(['*', '(', '[']) && type_tokens(text).any(|t| t == "volatile") {
            let unqualified: String = type_tokens(text)
                .filter(|t| *t != "volatile")
                .collect::<Vec<_>>()
                .join(" ");
            return match self.resolve_spelling(&unqualified, under_typedef, stack, budget) {
                kind @ (BaseType::Lock | BaseType::Atomic) => kind,
                _ => BaseType::Volatile,
            };
        }
        let names: Vec<&str> = type_tokens(text)
            .filter(|t| !matches!(*t, "const" | "static" | "extern"))
            .collect();
        let [name] = names[..] else {
            return classify_spelling(text);
        };
        if stack.iter().any(|s| s == name) || *budget == 0 {
            return BaseType::Unknown;
        }
        *budget -= 1;
        // Each definition, with whether it is a typedef's. The macro table
        // spans every file, so a name one file renames (`#define Font
        // X11Font`) and another defines as a typedef has both as arms;
        // neither is known to be the one this file sees.
        let mut definitions: Vec<(String, bool)> = Vec::new();
        if let Some(defs) = self.macro_definitions.borrow().get(name) {
            for def in defs {
                match def {
                    MacroDefinition::Object { body } => {
                        definitions.push((body.clone(), under_typedef))
                    }
                    _ => return BaseType::Other,
                }
            }
        }
        // This file's own definitions win, every arm of them
        // (`typedef SOCKET mosq_sock_t;` under `#ifdef WIN32`, `typedef int
        // mosq_sock_t;` otherwise). For a name only other files define,
        // every arm they give comes first. Either way the one-definition
        // table keeps only one of them, and is read only when no arm is a
        // simple type.
        let header = self.header_typedef(name);
        let visible = self.typedef_types.borrow().get(name).cloned();
        let own = self.own_typedef_names.borrow().contains(name);
        let own_arms: Vec<String> = self
            .own_typedef_arms
            .borrow()
            .get(name)
            .into_iter()
            .flatten()
            .filter(|arm| !arm.is_empty())
            .cloned()
            .collect();
        let typedef_arm = match (header, visible) {
            _ if own && !own_arms.is_empty() => Some(Ok(own_arms)),
            (_, Some(aliased)) if own => Some(Ok(vec![aliased])),
            // No typedef this translation unit includes declares the name:
            // the one-definition table's entry is another file's.
            (None, _) => None,
            (Some(aliased), _) if !aliased.is_empty() => Some(Ok(aliased)),
            // Every arm in reach is of another kind (a struct, a pointer):
            // the one-definition table answers, and it spans every file, so
            // its entry may be another file's definition. That predates the
            // include-closure lookups above.
            (Some(_), Some(aliased)) => Some(Ok(vec![aliased])),
            // A typedef of a pointer, array, function, struct, union or
            // enum: read as written, as before.
            (Some(_), None) => Some(Err(classify_spelling(name))),
        };
        let typedef_kind = match typedef_arm {
            Some(Ok(aliased)) => {
                definitions.extend(aliased.into_iter().map(|a| (a, true)));
                None
            }
            Some(Err(kind)) => Some(kind),
            // A name a typedef the scan read aliases (`typedef sqlite_uint64
            // u64;` when nothing read defines `sqlite_uint64`) is read by its
            // spelling, as before: the declared type has a definition. A
            // name only a macro leads to does not, since the macro may be
            // another file's.
            None if definitions.is_empty() && under_typedef => return classify_spelling(name),
            None if definitions.is_empty() => return classify_unresolved_name(name),
            None => None,
        };
        stack.push(name.to_string());
        let resolved = definitions
            .iter()
            .map(|(d, typedef)| self.resolve_spelling(d, *typedef, stack, budget))
            .chain(typedef_kind)
            .reduce(BaseType::join)
            .unwrap_or(BaseType::Other);
        stack.pop();
        resolved
    }

    /// The simple types a file the scan read aliases `name` to, each
    /// distinct one once (empty when every definition is of another kind),
    /// or `None` when nothing the scan read declares `name` a typedef, in
    /// its own text or through a macro.
    ///
    /// Only the files the checked file's translation unit includes count
    /// (`typedef_declared_in_reach`, `typedef_arms_in_reach`): another file's typedef
    /// of the same name is a different type, or none this unit sees.
    fn header_typedef(&self, name: &str) -> Option<Vec<String>> {
        self.walk_include_closure();
        let walked = self.include_closure.borrow();
        let closure = walked.as_ref().and_then(Option::as_ref);
        let file = self.file_path.borrow();
        let declared_in = |table: &RefCell<Arc<HashMap<String, HashSet<String>>>>| {
            typedef_declared_in_reach(&table.borrow(), &file, closure, name)
        };
        if !self.own_typedef_names.borrow().contains(name)
            && !declared_in(&self.typedef_names_by_file)
            && !declared_in(&self.macro_declared_typedef_names)
        {
            return None;
        }
        let mut aliased =
            typedef_arms_in_reach(&self.typedef_arms_by_file.borrow(), &file, closure, name)
                .unwrap_or_default();
        aliased.retain(|arm| !arm.is_empty());
        Some(aliased)
    }

    /// Walk the checked file's include closure into `include_closure`, once
    /// per file.
    fn walk_include_closure(&self) {
        if self.include_closure.borrow().is_none() {
            let file = self.file_path.borrow();
            let edges = self.include_edges.borrow();
            let beyond = self.include_edges_beyond.borrow();
            let layers: [&HashMap<String, Vec<String>>; 2] = [&edges, &beyond];
            let mut includers = self.includers.borrow_mut();
            let includers = includers.get_or_insert_with(|| IncludeClosure::includers_of(&layers));
            let closure = (!file.is_empty())
                .then(|| {
                    IncludeClosure::of_including_units(
                        &layers,
                        includers,
                        std::path::Path::new(&*file),
                    )
                })
                .flatten();
            *self.include_closure.borrow_mut() = Some(closure);
        }
    }

    fn has_storage_class(&self, node: &Node, source: &str, class: &str) -> bool {
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                if child.kind() == "storage_class_specifier" {
                    let text = get_node_text(&child, source);
                    if text == class {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn has_type_qualifier(&self, node: &Node, source: &str, qualifier: &str) -> bool {
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                if child.kind() == "type_qualifier" {
                    let text = get_node_text(&child, source);
                    if text == qualifier {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn is_global_scope(&self, node: &Node) -> bool {
        // Check if parent is translation_unit (global scope)
        if let Some(parent) = node.parent() {
            parent.kind() == "translation_unit"
        } else {
            false
        }
    }

    fn extract_variable_name(&self, declarator: &Node, source: &str) -> String {
        // Handle different declarator types
        match declarator.kind() {
            "identifier" => get_node_text(declarator, source).to_string(),
            "pointer_declarator" | "array_declarator" => {
                // Navigate to the identifier
                if let Some(inner) = declarator.child_by_field_name("declarator") {
                    return self.extract_variable_name(&inner, source);
                }
                String::new()
            }
            _ => {
                // Try to find identifier in children
                for i in 0..declarator.child_count() {
                    if let Some(child) = declarator.child(i) {
                        if child.kind() == "identifier" {
                            return get_node_text(&child, source).to_string();
                        }
                        let name = self.extract_variable_name(&child, source);
                        if !name.is_empty() {
                            return name;
                        }
                    }
                }
                String::new()
            }
        }
    }
}

/// The identifier-like tokens of a type spelling.
fn type_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
}

/// What a single type name with no macro or typedef definition in sight
/// names. A keyword type is an ordinary object type, and a name the standard
/// library declares (`pthread_mutex_t`, `atomic_int`, `size_t`) is read by
/// its spelling, since its header is seldom scanned. Any other name is the
/// project's own type, whose definition the scan did not see (its header is
/// missing): it may name a function type (`static handler_fn on_read;`
/// declares a function) or a lock, so it resolves to nothing rather than to
/// a guess from the spelling (ADR-0006).
fn classify_unresolved_name(name: &str) -> BaseType {
    const KEYWORD_TYPES: [&str; 11] = [
        "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool",
        "_Complex", "void",
    ];
    match classify_spelling(name) {
        BaseType::Other
            if !KEYWORD_TYPES.contains(&name)
                && !crate::utility::cert_c::expr_type::is_standard_typedef_name(name)
                && !crate::utility::cert_c::expr_type::is_posix_type_name(name) =>
        {
            BaseType::Unknown
        }
        base => base,
    }
}

/// What a type spelling names, matched by whole token so a name that merely
/// contains one (`sem_t_bytes`, `mask_sem`) does not count.
fn classify_spelling(text: &str) -> BaseType {
    const LOCKS: [&str; 10] = [
        "pthread_mutex_t",
        "pthread_rwlock_t",
        "pthread_cond_t",
        "pthread_spinlock_t",
        "pthread_barrier_t",
        "mtx_t",
        "cnd_t",
        "sem_t",
        // Windows' locks, which a portability layer often reaches through
        // its own macro or typedef.
        "CRITICAL_SECTION",
        "SRWLOCK",
    ];
    // Zephyr RTOS declares its primitives as bare structs, never through a
    // typedef, so only `struct k_mutex` counts, not a `k_mutex` of any other kind.
    const ZEPHYR_STRUCTS: [&str; 4] = ["k_mutex", "k_spinlock", "k_sem", "k_condvar"];
    let tokens: Vec<&str> = type_tokens(text).collect();
    let is_lock = tokens.iter().any(|t| LOCKS.contains(t))
        || tokens
            .windows(2)
            .any(|w| w[0] == "struct" && ZEPHYR_STRUCTS.contains(&w[1]));
    // C11 7.17 reserves `atomic_` for type names, not tags:
    // `struct atomic_stats` is an ordinary struct.
    let is_tag = |i: usize| i > 0 && matches!(tokens[i - 1], "struct" | "union" | "enum");
    if is_lock {
        BaseType::Lock
    } else if tokens
        .iter()
        .enumerate()
        .any(|(i, t)| *t == "_Atomic" || (t.starts_with("atomic_") && !is_tag(i)))
    {
        BaseType::Atomic
    } else {
        BaseType::Other
    }
}
