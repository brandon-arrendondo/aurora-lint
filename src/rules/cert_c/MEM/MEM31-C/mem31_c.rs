// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

use super::super::{CertRule, RuleViolation};
use crate::analyze::const_eval;
use crate::analyze::context::{self, ProjectContext, ScopedTable, VisibleTypes};
use crate::analyze::deallocator_candidates;
use crate::analyze::function_summary::{self, FunctionSummary};
use crate::analyze::init_state;
use crate::analyze::macro_expand::{self, FunctionMacro};
use crate::analyze::noreturn::ByNoreturnTrust;
use crate::analyze::preproc_arms::PreprocArms;
use crate::manifest::Severity;
use crate::settings::{AnalysisSettings, IntFacts};
use std::borrow::Cow;

/// Where a call sits: its source and 1-based line, which decide the `#if`
/// arms its callee's definitions must share with it.
type Site<'s> = (&'s str, usize);

fn site_of<'s>(node: &Node, source: &'s str) -> Site<'s> {
    (source, node.start_position().row + 1)
}
use crate::utility::cert_c::ast_utils;
use crate::utility::cert_c::call_roles;
use crate::utility::cert_c::declarator_utils;
use crate::utility::cert_c::expr_type::{self, CType, TypeEnv};
use crate::utility::cert_c::node_children::NodeChildren;
use crate::utility::cert_c::overflow_helpers;
use crate::utility::cert_c::pointer_typing::{self, PointerFacts};
use lang_parsing_substrate::query;
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tree_sitter::Node;

/// `arg` with every enclosing parenthesis and cast removed: the expression
/// a call actually hands over, since `(struct crypto_ec_key *) pkey` names
/// `pkey` and nothing else.
fn peel_casts_and_parens(mut n: Node) -> Node {
    loop {
        let inner = match n.kind() {
            "parenthesized_expression" => n.named_child(0),
            "cast_expression" => n.child_by_field_name("value"),
            // `*&x` is `x`.
            "pointer_expression"
                if n.child_by_field_name("operator").map(|o| o.kind()) == Some("*") =>
            {
                n.child_by_field_name("argument")
                    .and_then(|a| address_of_operand(peel_casts_and_parens(a)))
            }
            _ => None,
        };
        match inner {
            Some(i) => n = i,
            None => return n,
        }
    }
}

/// The object a call argument hands over by value: a variable (`p`), a
/// field or an element (`d.handles`, `x->handles`, `paths[i]`), through any
/// casts and parentheses, since `free((void *) p)` releases `p` and nothing
/// else. `None` for anything else.
///
/// Every reader of a released argument goes through this one: the walk's
/// `free`, freeing-macro and `realloc` readers, the loop-over-an-array free
/// pattern, the label pre-scan, and [`released_argument_name`]. When the walk read the argument's own node
/// kind and the pre-scan peeled casts, a cast free was credited on every
/// path through a cleanup label and on none that reached it any other way.
fn released_object(arg: Node) -> Option<Node> {
    let node = peel_casts_and_parens(arg);
    matches!(
        node.kind(),
        "identifier" | "field_expression" | "subscript_expression"
    )
    .then_some(node)
}

/// The name of the object a call argument hands over for release, as the
/// walk keys it, and whether it is handed over by address: the
/// [`released_object`] by value, or the address of one, `&var`, `&p->f` or
/// `&arr[0]`, as a `safe_free(void **)` helper is handed it. `None` for
/// anything else.
fn released_argument_name(arg: Node, source: &str) -> Option<(String, bool)> {
    match released_object(arg) {
        Some(node) => Some((ast_utils::get_node_text_owned(&node, source), false)),
        None => address_of_operand(peel_casts_and_parens(arg))
            .and_then(released_object)
            .map(|target| (ast_utils::get_node_text_owned(&target, source), true)),
    }
}

/// Whether a tracked spelling can mean only one object: an index that can
/// change between two uses makes `a[i]` a different element at each.
fn names_one_object(name: &str) -> bool {
    name.split('[').skip(1).all(|after| {
        after
            .split(']')
            .next()
            .is_some_and(|index| index.trim().parse::<u64>().is_ok())
    })
}

/// Whether `decl` carries the `static` storage class.
fn declares_static(decl: &Node, source: &str) -> bool {
    decl.child_nodes().any(|c| {
        c.kind() == "storage_class_specifier" && ast_utils::get_node_text(&c, source) == "static"
    })
}

/// Whether `decl` carries the `extern` storage class.
fn declares_extern(decl: &Node, source: &str) -> bool {
    decl.child_nodes().any(|c| {
        c.kind() == "storage_class_specifier" && ast_utils::get_node_text(&c, source) == "extern"
    })
}

/// A statement that overwrites an object whole: a plain assignment over it
/// or a `memset` sized to it. `object` is its spelling, `at` where the
/// overwrite starts (row, column; 0-based), and `reaches` the access-path
/// steps below `object` whose storage it overwrites.
///
/// What the overwrite reaches depends on its kind. An assignment over `x`,
/// or a `memset(&x, 0, sizeof x)`, writes `x`'s own storage: the members
/// `x.f`, and the elements `x[i]` only when `x` is an array object (so only
/// for `memset`, since an array is never assigned). Assigning a pointer
/// does not touch what it pointed to: `tail = tail->next` leaves the old
/// node's `next` holding its block. A `memset(p, 0, sizeof *p)` writes the
/// pointee instead: `p->f` and `p[i]`.
#[derive(Clone)]
struct Overwrite {
    object: String,
    at: (usize, usize),
    reaches: &'static [&'static str],
}

impl Overwrite {
    /// Whether this overwrite replaces the holder a block tracked as
    /// `var_name` sits in: `object` followed by a step it reaches, so
    /// `memset(&table[i], ...)` clears `table[i].data` and an assignment to
    /// `table[i].id` does not.
    fn clears_holder_of(&self, var_name: &str) -> bool {
        let var_name: String = var_name.chars().filter(|c| !c.is_whitespace()).collect();
        var_name
            .strip_prefix(self.object.as_str())
            .is_some_and(|rest| self.reaches.iter().any(|step| rest.starts_with(step)))
    }
}

/// Whether `node`, a call or assignment, is a whole statement that runs on
/// every path through the function that reaches it: its statement sits in
/// the function body through blocks and labels only, under no `if`, loop,
/// `switch` or preprocessor arm. A clear under a condition is not a clear on
/// the path that skips it.
fn runs_unconditionally(node: &Node) -> bool {
    let Some(mut current) = node
        .parent()
        .filter(|parent| parent.kind() == "expression_statement")
    else {
        return false;
    };
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "function_definition" => return true,
            "compound_statement" | "labeled_statement" => current = parent,
            _ => return false,
        }
    }
    false
}

/// The identifiers an access path indexes with: `i` and `j` of
/// `t[i].a[j + 1]`.
fn index_identifiers(path: &str) -> Vec<&str> {
    path.split('[')
        .skip(1)
        .filter_map(|after| after.split(']').next())
        .flat_map(|index| {
            index
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter(|token| {
                    token
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphabetic() || c == '_')
                })
        })
        .collect()
}

/// Whether `function` writes one of `names` (by assignment or `++`/`--`)
/// strictly between the positions `from` and `to`: an index that changed
/// there names another element at the clear than at the store.
fn written_between(
    function: &Node,
    names: &[&str],
    from: (usize, usize),
    to: (usize, usize),
    source: &str,
) -> bool {
    let named = |n: Option<Node>| {
        n.map(peel_casts_and_parens).is_some_and(|n| {
            n.kind() == "identifier" && names.contains(&ast_utils::get_node_text(&n, source))
        })
    };
    !query::find_descendants(*function, |n| {
        let at = (n.start_position().row, n.start_position().column);
        at > from
            && at < to
            && match n.kind() {
                "assignment_expression" => named(n.child_by_field_name("left")),
                "update_expression" => named(n.child_by_field_name("argument")),
                _ => false,
            }
    })
    .is_empty()
}

/// Whether `function` reads the holder of a block tracked as `var_name` as
/// a value strictly between the positions `from` and `to`: the spelling
/// itself or an enclosing object of it (`table[i].data`, `table[i]`) as the
/// right side of an `=` or an initializer, a call argument, or a `return`
/// operand. A block copied out (`p = table[i].data`, `saved = table[i]`) or
/// handed on (`registry_add(table[i].data)`) before its holder is cleared
/// has left through that copy, and the clear loses nothing. Its address
/// (`load(&table[i])`) and a test of it in a condition are not reads of the
/// value.
fn holder_read_between(
    function: &Node,
    var_name: &str,
    from: (usize, usize),
    to: (usize, usize),
    source: &str,
) -> bool {
    let var_name: String = var_name.chars().filter(|c| !c.is_whitespace()).collect();
    let reads = |n: Option<Node>| {
        n.is_some_and(|n| {
            let spelled = compact_spelling(&n, source);
            var_name.strip_prefix(spelled.as_str()).is_some_and(|rest| {
                rest.is_empty()
                    || rest.starts_with('.')
                    || rest.starts_with("->")
                    || rest.starts_with('[')
            })
        })
    };
    !query::find_descendants(*function, |n| {
        let at = (n.start_position().row, n.start_position().column);
        at > from
            && at < to
            && match n.kind() {
                "assignment_expression" => reads(n.child_by_field_name("right")),
                "init_declarator" => reads(n.child_by_field_name("value")),
                "argument_list" => n.named_child_nodes().any(|arg| reads(Some(arg))),
                "return_statement" => reads(n.named_child(0)),
                _ => false,
            }
    })
    .is_empty()
}

/// The spelling of `node` with its whitespace removed, so `sizeof *p` and
/// `sizeof(* p)` compare equal.
fn compact_spelling(node: &Node, source: &str) -> String {
    ast_utils::get_node_text(&peel_casts_and_parens(*node), source)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The variable a tracked spelling is reached through: `s` of `s->a[0].b`.
fn spelled_root(name: &str) -> Option<&str> {
    let start = name.find(|c: char| c.is_alphabetic() || c == '_')?;
    let rest = &name[start..];
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The first occurrence of the variable `name` in `node`.
fn first_identifier_named<'t>(node: &Node<'t>, name: &str, source: &str) -> Option<Node<'t>> {
    let mut stack = vec![*node];
    while let Some(current) = stack.pop() {
        if current.kind() == "identifier" && ast_utils::get_node_text(&current, source) == name {
            return Some(current);
        }
        let mut children: Vec<_> = current.child_nodes().collect();
        children.reverse();
        stack.extend(children);
    }
    None
}

/// The occurrence of the variable `root` that the allocation at `site` is
/// assigned or initialized into.
fn allocation_target<'t>(
    block: &Node<'t>,
    site: tree_sitter::Point,
    root: &str,
    source: &str,
) -> Option<Node<'t>> {
    let mut node = block.descendant_for_point_range(site, site)?;
    while node.id() != block.id() {
        let target = match node.kind() {
            "assignment_expression" => node.child_by_field_name("left"),
            "init_declarator" => node.child_by_field_name("declarator"),
            _ => None,
        };
        if let Some(target) = target {
            return first_identifier_named(&target, root, source);
        }
        node = node.parent()?;
    }
    None
}

/// Reduce a call argument to the variable it names, reporting whether it was
/// named by address.
///
/// `p` yields `(p, false)`; `&p` and `(void **)&p` yield `(p, true)`.
/// Parentheses and casts are transparent. Anything else — a field, a
/// subscript, a nested call — yields `None`.
fn strip_call_argument(arg: Node) -> Option<(Node, bool)> {
    let peel = peel_casts_and_parens;
    let node = peel(arg);
    if node.kind() == "identifier" {
        return Some((node, false));
    }
    let inner = address_of_operand(node)?;
    (inner.kind() == "identifier").then_some((inner, true))
}

/// What `&x` takes the address of, through casts and parentheses: `x` of
/// `&x` and `&(x)`. `None` for anything that is not an address-of, and in
/// particular for a dereference, since `*pp` is spelled with the same
/// `pointer_expression` node and hands over what `pp` points to, not `pp`.
fn address_of_operand(node: Node) -> Option<Node> {
    if node.kind() != "pointer_expression" || node.child_by_field_name("operator")?.kind() != "&" {
        return None;
    }
    Some(peel_casts_and_parens(node.child_by_field_name("argument")?))
}

/// A plain `=` assignment, as opposed to a compound one (`+=`, `>>=`, ...).
/// Only a plain assignment replaces what the name holds; a compound one
/// adjusts the value already there, so a pointer that was freed is still the
/// pointer that was freed.
fn is_plain_assignment(node: &Node, source: &str) -> bool {
    node.child_by_field_name("operator")
        .map(|op| ast_utils::get_node_text_owned(&op, source))
        .as_deref()
        == Some("=")
}

pub struct Mem31C {
    function_summaries: RefCell<ScopedTable<FunctionSummary>>,
    value_only_globals: RefCell<Arc<HashSet<String>>>,
    struct_field_types: RefCell<Arc<HashMap<String, HashMap<String, String>>>>,
    struct_typedef_aliases: RefCell<Arc<HashMap<String, String>>>,
    known_functions: RefCell<Arc<HashSet<String>>>,
    function_macros: RefCell<Arc<HashMap<String, FunctionMacro>>>,
    /// Cross-file noreturn function names from the prescan, unioned in
    /// `check` with the ones this file declares for itself. Held under each
    /// noreturn setting (`ByNoreturnTrust`); `settings` picks one.
    noreturn_functions: RefCell<ByNoreturnTrust<Arc<HashSet<String>>>>,
    /// The run's policy and environment settings.
    settings: RefCell<Arc<AnalysisSettings>>,
    /// Project-wide `#define ALIAS target` map, merged in `check` with this
    /// file's own. A callee is classified by the name the chain ends at, so
    /// `mbedtls_calloc(...)` is an allocation and `mbedtls_free(...)` is a
    /// literal `free`, not a `*_free`-shaped guess.
    project_aliases: RefCell<Arc<HashMap<String, String>>>,
    /// Every live target of each project alias
    /// (`ProjectContext::macro_alias_alternatives`), for allocators.
    project_alias_alternatives: RefCell<Arc<HashMap<String, Vec<String>>>>,
    /// Names `#define`d only in some configurations
    /// (`ProjectContext::conditional_macro_names`), unioned per file with the
    /// file's own: an alias among them and a body under the same name are
    /// two builds (`const_eval::alias_chain_builds`).
    project_conditional_macros: RefCell<Arc<HashSet<String>>>,
    /// The typedefs and struct tables this file sees, for typing the operand
    /// of an ordering test ([`OperandTypes`]).
    visible_types: RefCell<VisibleTypes>,
    /// `ProjectContext::pointer_typedef_names`, for a typedef only a header
    /// declares.
    project_pointer_typedefs: RefCell<Arc<HashSet<String>>>,
    /// `ProjectContext::function_pointer_typedef_names`, likewise.
    project_function_pointer_typedefs: RefCell<Arc<HashSet<String>>>,
}

impl Mem31C {
    pub fn new() -> Self {
        Self {
            function_summaries: RefCell::default(),
            value_only_globals: RefCell::new(Arc::new(HashSet::new())),
            struct_field_types: RefCell::new(Arc::new(HashMap::new())),
            struct_typedef_aliases: RefCell::new(Arc::new(HashMap::new())),
            known_functions: RefCell::new(Arc::new(HashSet::new())),
            function_macros: RefCell::new(Arc::new(HashMap::new())),
            noreturn_functions: RefCell::default(),
            settings: RefCell::default(),
            project_aliases: RefCell::new(Arc::new(HashMap::new())),
            project_alias_alternatives: RefCell::new(Arc::new(HashMap::new())),
            project_conditional_macros: RefCell::new(Arc::new(HashSet::new())),
            visible_types: RefCell::default(),
            project_pointer_typedefs: RefCell::default(),
            project_function_pointer_typedefs: RefCell::default(),
        }
    }
}

impl CertRule for Mem31C {
    fn reads_header_facts(&self) -> bool {
        true
    }

    fn rule_id(&self) -> &'static str {
        "MEM31-C"
    }

    fn description(&self) -> &'static str {
        "Free dynamically allocated memory when no longer needed"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn cert_id(&self) -> &'static str {
        "MEM31-C"
    }

    fn set_analysis_settings(&self, settings: &Arc<AnalysisSettings>) {
        *self.settings.borrow_mut() = Arc::clone(settings);
    }

    fn set_project_context(&self, context: &ProjectContext) {
        *self.function_summaries.borrow_mut() = context.function_summaries.clone();
        *self.value_only_globals.borrow_mut() = context.value_only_globals.clone();
        *self.struct_field_types.borrow_mut() = context.struct_field_types.clone();
        *self.struct_typedef_aliases.borrow_mut() = context.struct_typedef_aliases.clone();
        *self.known_functions.borrow_mut() = context.known_functions.clone();
        *self.function_macros.borrow_mut() = context.function_macros.clone();
        *self.noreturn_functions.borrow_mut() = context.noreturn_functions.clone();
        *self.project_aliases.borrow_mut() = context.macro_aliases.clone();
        *self.project_alias_alternatives.borrow_mut() = context.macro_alias_alternatives.clone();
        *self.project_conditional_macros.borrow_mut() = context.conditional_macro_names.clone();
        *self.project_pointer_typedefs.borrow_mut() = context.pointer_typedef_names.clone();
        *self.project_function_pointer_typedefs.borrow_mut() =
            context.function_pointer_typedef_names.clone();
    }

    fn set_visible_types(&self, types: &crate::analyze::context::VisibleTypes) {
        *self.struct_field_types.borrow_mut() = types.struct_field_types.clone();
        *self.visible_types.borrow_mut() = types.clone();
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();
        let summaries = self.function_summaries.borrow();
        let value_only_globals = self.value_only_globals.borrow();
        let project_fields = self.struct_field_types.borrow();
        // A bodyless `typedef struct cte cte_t;` files the fields under the
        // tag, so the alias gets the same field set here, once per file, and a
        // declaration spelled `cte_t *` resolves its fields directly.
        let mut own_aliases = HashMap::new();
        crate::analyze::prescan::collect_struct_typedef_aliases(node, source, &mut own_aliases);
        let struct_field_types = context::fold_struct_typedef_aliases(
            std::borrow::Cow::Borrowed(&**project_fields),
            self.struct_typedef_aliases
                .borrow()
                .iter()
                .chain(own_aliases.iter()),
        );
        let known_functions = self.known_functions.borrow();
        let function_macros = self.function_macros.borrow();
        let mut conditional_macros = HashSet::clone(&self.project_conditional_macros.borrow());
        conditional_macros
            .extend(crate::analyze::check_macros::collect_conditional_macro_names(source));

        // A call that never returns ends its branch exactly as `return` does.
        // The prescan set carries declarations from headers this parse never
        // sees; the per-file pass catches a helper declared only here.
        let settings = Arc::clone(&self.settings.borrow());
        let noreturn_names = crate::analyze::noreturn::noreturn_names_for_file(
            self.noreturn_functions.borrow().get(&settings),
            node,
            source,
            &settings,
        );
        let mut macro_aliases =
            const_eval::merged_macro_aliases(&self.project_aliases.borrow(), node, source);
        let settled_aliases = macro_aliases.clone();
        // An allocation starts a leak finding, so an alias that is an
        // allocator in one build allocates there (ADR-0010 D1): mbedtls's
        // `mbedtls_calloc` is `calloc` unless MBEDTLS_PLATFORM_MEMORY. A free
        // only suppresses one, and stays on the settled aliases. `realloc`
        // does both: it allocates, and releases the pointer it is passed,
        // which a later free makes a double free but which also stops that
        // pointer leaking. Through such an alias it keeps the first two and
        // not the third (`realloc_in_one_build`).
        let alternatives = const_eval::merged_macro_alias_alternatives(
            &self.project_alias_alternatives.borrow(),
            node,
            source,
        );
        // A standard allocator first, so a finding names `calloc` where one
        // arm is `calloc` and another a declared platform hook; a name no
        // arm of which is standard then maps to its declared allocator.
        const_eval::with_accusing_alias_targets(&mut macro_aliases, &alternatives, |t| {
            call_roles::is_heap_allocator(t) || call_roles::is_string_duplicator(t)
        });
        const_eval::with_accusing_alias_targets(
            &mut macro_aliases,
            &alternatives,
            call_roles::is_allocator_call,
        );
        // A free suppresses only where every build frees: mbedtls's
        // `mbedtls_free` is `free` in one arm and the platform hook
        // MBEDTLS_PLATFORM_FREE_MACRO in the other, which frees the same
        // argument once the project declares it (`[environment.deallocators]`).
        const_eval::with_agreeing_alias_targets(
            &mut macro_aliases,
            &alternatives,
            call_roles::frees_argument,
        );
        let realloc_in_one_build: HashSet<String> = macro_aliases
            .iter()
            .filter(|(name, target)| {
                call_roles::is_realloc_like(target)
                    && !call_roles::is_realloc_like(const_eval::resolve_macro_alias(
                        &settled_aliases,
                        name,
                    ))
            })
            .map(|(name, _)| name.clone())
            .collect();

        // Analyze each function independently for memory leaks. A real C
        // file never nests one function_definition inside another, but
        // Lua's lvm.c writes its opcode dispatch as
        // `vmdispatch(o) { vmcase(OP_X) { ... } vmcase(OP_Y) { ... } }`
        // where vmdispatch/vmcase are *unexpanded* macro calls (`#define
        // vmdispatch(o) switch(o)` / `#define vmcase(l) case l:`) --
        // tree-sitter, parsing the raw unexpanded text, reads each
        // `IDENT(args) { ... }` shape as its own nested function_definition.
        // Without filtering, find_descendants_of_kind returns the real
        // enclosing function AND every one of these nested pseudo-functions,
        // and each is analyzed as its own independent top-level unit --
        // producing exact-duplicate MEM31-C findings
        // (lua 35 rows -> 25 unique; hostap 1245 -> 1234). Keeping only
        // outermost function_definitions (no function_definition ancestor)
        // is a no-op on every normal file and fixes this at the source
        // rather than deduping at export.
        let visible_types = self.visible_types.borrow();
        let project_pointer_typedefs = self.project_pointer_typedefs.borrow();
        let project_function_pointer_typedefs = self.project_function_pointer_typedefs.borrow();
        let operand_types = OperandTypes {
            visible: &visible_types,
            pointer_typedefs: &project_pointer_typedefs,
            function_pointer_typedefs: &project_function_pointer_typedefs,
            model: settings.facts,
            facts: OnceCell::new(),
            typedefs: OnceCell::new(),
        };
        let close_is_defined_macro = OnceCell::new();
        let close_never_an_object = OnceCell::new();
        for func in query::find_descendants_of_kind(*node, "function_definition") {
            if overflow_helpers::enclosing_function_definition(&func).is_some() {
                continue;
            }
            let mut analyzer = MemoryLeakAnalyzer::new(
                &summaries,
                &value_only_globals,
                &struct_field_types,
                &known_functions,
                &function_macros,
                &noreturn_names,
                &macro_aliases,
                &conditional_macros,
            );
            analyzer.realloc_in_one_build = Some(&realloc_in_one_build);
            analyzer.close_is_defined_macro = Some(&close_is_defined_macro);
            analyzer.close_never_an_object = Some(&close_never_an_object);
            analyzer.operand_types = Some(&operand_types);
            analyzer.current_function = Some(func);
            analyzer.analyze_function(&func, source, &mut violations);
        }

        violations
    }
}

/// Everything a path carries in this walk: the branch state plus the
/// allocation and escape records. Recorded at each `break`/`continue` that
/// leaves a loop body, and merged into what continues after the loop
/// .
#[derive(Clone)]
struct LoopExitState {
    state: LeakBranchState,
    allocated: HashMap<String, AllocInfo>,
    escaped: HashSet<String>,
}

impl LoopExitState {
    fn fork(analyzer: &MemoryLeakAnalyzer) -> Self {
        Self {
            state: LeakBranchState::fork(analyzer),
            allocated: analyzer.allocated_memory.clone(),
            escaped: analyzer.escaped_memory.clone(),
        }
    }
}

struct MemoryLeakAnalyzer<'a> {
    // Track allocated memory by variable name
    allocated_memory: HashMap<String, AllocInfo>,
    // Track freed memory: var_name -> (line, column) of free call
    freed_memory: HashMap<String, (usize, usize)>,
    // Names whose entry in `freed_memory` suppresses a leak but cannot
    // support calling a later free of that name a double free: the mark was
    // credited from an ALIAS rather than written at that spelling (see
    // `mark_freed_with_aliases`), or it rests on a callee that frees the
    // argument on SOME path only (see `process_freeing_callee`).
    unaccusable_frees: HashSet<String>,
    // Track variables that are returned or stored globally
    escaped_memory: HashSet<String>,
    // Track variables known to be NULL in current scope (from NULL checks)
    null_variables: HashSet<String>,
    // Names whose mark in `null_variables` came from a success test whose
    // branch jumps away (see `after_true_branch`). That mark says the name
    // is empty on the code below the test, which stops being true once an
    // allocation there fills it again, so the allocation clears it.
    success_test_marks: HashSet<String>,
    // Collect double-free violations during analysis
    double_free_violations: Vec<RuleViolation>,
    // Calls, in the function being walked, that handed a tracked allocation
    // to an unproven callee shaped like a deallocator: (variable, callee,
    // 1-based argument, line). Collected only for
    // `--report-deallocator-candidates`, and read back once the function's
    // leaks are known; never an input to a finding.
    deallocator_candidates: Vec<(String, String, usize, usize)>,
    // Collect leak violations found at early returns
    leak_violations: Vec<RuleViolation>,
    // Track if we're inside a loop (for double-free detection)
    in_loop: bool,
    // Track loop nesting depth for proper double-free detection
    loop_depth: usize,
    /// The open `break` targets around the statement being walked, innermost
    /// last: `Some(exits)` for a loop, collecting the path state at each
    /// `break` and `continue` that leaves its body, `None` for a `switch`,
    /// whose `break` belongs to the switch. Read by `Frame::ExitLoop`
    /// .
    breakables: Vec<Option<Vec<LoopExitState>>>,
    // What is freed at each label (for goto analysis): the label's byte
    // offset and the pointers its cleanup block frees, one entry per
    // occurrence of the name. One name can label two blocks when they sit in
    // mutually exclusive preprocessor arms (hostap's `crypto_openssl.c` has
    // `fail:` once per OpenSSL major version); `label_frees_for` picks the
    // one a given `goto` can actually reach.
    label_frees: HashMap<String, Vec<(usize, HashSet<String>)>>,
    // What each label's cleanup block overwrites whole, keyed like
    // `label_frees`: the block's own top-level statements that clear an
    // object (`overwrite_at`). A block held in a member of a file-scope
    // object is lost when the cleanup clears that holder.
    label_overwrites: HashMap<String, Vec<(usize, Vec<Overwrite>)>>,
    // Which byte offsets of this function sit in different arms of one
    // `#if`/`#elif`/`#else` chain, and so never compile together.
    arms: PreprocArms,
    // The freed-pointer state each goto-reachable label is actually entered
    // with: `freed_memory` snapshotted at every visited `goto L`, intersected
    // across all of them. See `visit_labeled_statement`.
    goto_freed_states: HashMap<String, HashMap<String, (usize, usize)>>,
    // The union of the same snapshots: what SOME `goto L` had freed. A free
    // at the label of a pointer in here but not in the intersection is a
    // double free on that path. See `visit_labeled_statement`.
    goto_maybe_freed: HashMap<String, HashMap<String, (usize, usize)>>,
    // The union of `unaccusable_frees` over the same snapshots: a mark that
    // could not accuse on the path that jumped cannot accuse at the label.
    goto_unaccusable: HashMap<String, HashSet<String>>,
    // Pointers freed on some, not every, path into the label the walk is
    // currently below -- consulted only by the free handlers, never by the
    // leak sweeps, which keep their must-freed reading of `freed_memory`.
    maybe_freed: HashMap<String, (usize, usize)>,
    // Frees dropped from `freed_memory` on entry to a goto-only label,
    // re-credited by the end-of-function leak sweep. See
    // `visit_labeled_statement`.
    discarded_label_frees: HashMap<String, (usize, usize)>,
    // The allocation site each visited `goto L` saw every name holding, one
    // map per `goto`. See `visit_labeled_statement`.
    goto_alias_sites: HashMap<String, Vec<GotoWay>>,
    // Where each name was given each block it held, as `(line, column)`
    // (the allocation, or the copy from another name), with that block's
    // allocation site. Read where a `goto` sits in a loop (`ways_into`).
    record_points: HashMap<String, Vec<RecordPoint>>,
    // Below a label, the other names a name's block goes by on the ways in:
    // each name that, on every way in where it holds a block, holds the same
    // one as this name. A name rebound before the label (`certs = NULL` after
    // the fall-through path's free) still frees, at the label, what every
    // `goto` left in it and in its aliases. A name assigned below the label
    // leaves the map. See `block_aliases_of`.
    label_entry_aliases: HashMap<String, ((usize, usize), Vec<String>)>,
    // Below a label only `goto` reaches, the names that held no block on any
    // way in: the walk recorded their blocks on the path the label does not
    // continue, so a return below it does not leak them. A name given a block
    // below the label leaves the set.
    empty_on_entry: HashSet<String>,
    // The name each allocation site's block was first stored into: the one a
    // leak of the block is reported under, whatever other names hold it.
    allocation_roots: HashMap<(usize, usize), String>,
    // Track realloc relationships: result_var -> old_ptr
    realloc_relations: HashMap<String, String>,
    // Track if signal() has been called in this function
    signal_registered: bool,
    // Track loop allocation/free patterns: array_base -> (alloc_condition, free_condition)
    loop_array_patterns: HashMap<String, LoopArrayEvidence>,
    // Function summaries from prescan for inter-procedural analysis
    function_summaries: &'a ScopedTable<FunctionSummary>,
    // Names of this function's own parameters (an earlier fix: a struct reached
    // through a bare parameter is caller-owned/borrowed — this function
    // populating one of its fields doesn't make this function responsible
    // for freeing it at return).
    function_params: HashSet<String>,
    // Parameters whose *pointee* was freshly allocated in this function via
    // a `*param = malloc(...)`-shaped out-parameter assignment. A struct
    // reached this way (e.g. `(*out)->field = malloc(...)`) IS this
    // function's own fresh allocation, not a borrowed caller struct, so it
    // stays a leak candidate.
    deref_allocated_params: HashSet<String>,
    // Local variables bound to whatever an unrecognized call or a field/
    // subscript read handed back (`dev = p2p_create_device(...)`, `ftpc =
    // Curl_conn_meta_get(...)`) rather than a fresh allocation this
    // function made itself. Such a local is a borrowed handle
    // into a longer-lived object -- almost always a lookup/registry
    // accessor that already filed the object somewhere with its own
    // teardown -- so `local->field = alloc()` through it is that object's
    // business, not a leak candidate this function is responsible for at
    // its own return. Cleared whenever the name is reassigned from a real
    // allocation, so a later `dev = malloc(...)` in the same function
    // stops treating it as borrowed.
    borrowed_locals: HashSet<String>,
    // Local variables declared `static` (function-static storage
    // duration): CERT's own MEM31-C-EX2 exempts memory that's kept alive
    // for the remaining lifetime of the program, and a function-static
    // pointer used as a lazily-initialized cache (allocate once, reuse
    // across calls, never freed) is exactly that pattern -- not a leak
    // just because the function returns without freeing it.
    static_variables: HashSet<String>,
    // Locals declared with a non-pointer, non-array declarator that are
    // never used in a pointer-shaped way anywhere in the body (no `->`,
    // no unary `*`, no subscript, no NULL comparison). Nothing that holds
    // heap memory can look like this, so a `*_new`-style *name-heuristic*
    // allocation stored into one of them is not an allocation at all
    // .
    value_only_locals: HashSet<String>,
    // Project-wide value-only globals (`ProjectContext::value_only_globals`,
    // an earlier fix): the cross-file counterpart of `value_only_locals` for a
    // name-heuristic allocation stored straight into a genuine global/extern
    // variable with no local declaration in this function at all (e.g.
    // seL4's `current_lookup_fault = lookup_fault_new(...)`, assigned from
    // several translation units, declared only via `extern` in a header).
    value_only_globals: &'a HashSet<String>,
    // Struct-field assignment targets whose DECLARED FIELD TYPE is positively
    // a non-pointer (task: MEM31-C `*_new` return-type FP). The third target
    // shape `value_only_locals`/`value_only_globals` do not reach: the guard
    // those two apply is about the ROOT variable's declared shape, and for
    // `callerSlot->cap = cap_null_cap_new()` the root is a perfectly real
    // `cte_t *`, so neither set ever matches and the name-shape guess stands
    // unchallenged. What settles it is the field's own type -- `struct cte`
    // declares `cap_t cap;`, a struct held by value, so nothing stored there
    // can be heap memory to begin with.
    value_only_fields: HashSet<String>,
    // Project-wide `struct_name -> field_name -> type_text`, used to resolve
    // the above. Cross-file by necessity: seL4 declares `struct cte` in
    // `include/object/structures.h` and assigns its field in
    // `src/fastpath/fastpath.c`. Every struct typedef alias is folded in
    // (`context::fold_struct_typedef_aliases`). Required, not optional: seL4
    // spells all three of the structs this guard needs as a BODYLESS typedef
    // sitting apart from its body -- `struct cte { cap_t cap; };` on one line
    // and `typedef struct cte cte_t;` four lines later -- and the prescan files
    // the fields under the TAG only.
    struct_field_types: &'a HashMap<String, HashMap<String, String>>,
    // Every function name the prescan saw DECLARED or DEFINED anywhere in the
    // project (`ProjectContext::known_functions`). The field guard fires only
    // when the callee is absent from this set -- see
    // `track_allocation_guarded`.
    known_functions: &'a HashSet<String>,
    // Every function-like macro the prescan collected project-wide
    // (`ProjectContext::function_macros`). Needed only to resolve a field
    // access whose base is a cast macro rather than a variable -- see
    // `macro_cast_pointer_type`.
    function_macros: &'a HashMap<String, FunctionMacro>,
    // Names of functions that never return to their caller, from the prescan
    // (headers included) unioned with this file's own declarations. A call to
    // one ends a branch the way `return` does.
    noreturn_names: &'a HashSet<String>,
    // `#define ALIAS target` map (project-wide plus this file); see
    // `callee_name`.
    macro_aliases: &'a HashMap<String, String>,
    // See `Mem31C::project_conditional_macros`.
    conditional_macros: &'a HashSet<String>,
    // Aliases that are `realloc` in some builds only: a call through one
    // allocates and may release its argument, but does not prove it did.
    realloc_in_one_build: Option<&'a HashSet<String>>,
    // Whether the file `#define`s `close`, asked on the first tracked
    // `close` and shared by every function of the file, so a file of many
    // closes scans its source once rather than once per call.
    close_is_defined_macro: Option<&'a OnceCell<bool>>,
    // Whether the file spells `close` only as a callee or as the name a
    // prototype declares, so no object of that name exists anywhere in it.
    // Shared by every function of the file like `close_is_defined_macro`.
    close_never_an_object: Option<&'a OnceCell<bool>>,
    // What types the operand of an ordering test (`ResultTest`); `None` reads
    // every such operand as unresolved.
    operand_types: Option<&'a OperandTypes<'a>>,
    // This function's `{name -> declared type}` map, built on the same
    // first need.
    variable_types: OnceCell<HashMap<String, String>>,
    // The function being analyzed, which `variable_types` is read from.
    current_function: Option<Node<'a>>,
    // Whether `close` names an object in this function, kept from its first
    // tracked `close` when the function spells `close` only as the callee of
    // a call: nothing in it can then declare the name, so every call
    // resolves it as the first did, and resolving it once per call walked
    // every statement before each of them.
    close_names_object: OnceCell<Option<bool>>,
    // Where a call through one of `realloc_in_one_build` released each
    // variable, so a double free it causes says so rather than naming a
    // jump.
    released_in_one_build: HashMap<String, (usize, usize)>,
    // Where a call released each variable in only some of the definitions
    // it can link with (`FunctionSummary::at`, not `at_all`): a later free is
    // a double free in those builds, and it still leaks in the others.
    released_by_some_definition: HashMap<String, (usize, usize)>,
    // The `realloc_relations` result variables whose call frees the old
    // block in only some builds: success does not free it everywhere.
    realloc_in_some_builds: HashSet<String>,
}

#[derive(Debug, Clone)]
struct AllocInfo {
    line: usize,
    column: usize,
    alloc_type: String,
    /// Whether the object the allocation was stored into outlives the
    /// function, as its declaration says (`static_holder_of`); `None` when
    /// the store's target did not resolve, and the spelling decides instead
    /// (see `held_by_static`). A copy made by `q = p` resolves `q`'s own
    /// declaration, so it is `None` only when that store does not resolve.
    static_holder: Option<bool>,
}

/// The allocation site each tracked name holds, at one point of the walk.
type NameSites = HashMap<String, (usize, usize)>;

/// Where a name was given a block, and the block's allocation site, each as
/// `(line, column)`.
type RecordPoint = ((usize, usize), (usize, usize));

/// What one `goto` saw: the allocation site each name held there, and the
/// loops around the `goto`, as (start, end) `(line, column)` pairs.
struct GotoWay {
    sites: NameSites,
    loops: Vec<((usize, usize), (usize, usize))>,
}

/// The subset of `MemoryLeakAnalyzer`'s fields that are forked/reset/merged
/// across `if`/`switch` branches.
#[derive(Clone, Default)]
struct LeakBranchState {
    freed_memory: HashMap<String, (usize, usize)>,
    unaccusable_frees: HashSet<String>,
    maybe_freed: HashMap<String, (usize, usize)>,
    null_variables: HashSet<String>,
}

impl LeakBranchState {
    fn fork(analyzer: &MemoryLeakAnalyzer) -> Self {
        Self {
            freed_memory: analyzer.freed_memory.clone(),
            unaccusable_frees: analyzer.unaccusable_frees.clone(),
            maybe_freed: analyzer.maybe_freed.clone(),
            null_variables: analyzer.null_variables.clone(),
        }
    }

    fn restore(&self, analyzer: &mut MemoryLeakAnalyzer) {
        analyzer.freed_memory = self.freed_memory.clone();
        analyzer.unaccusable_frees = self.unaccusable_frees.clone();
        analyzer.maybe_freed = self.maybe_freed.clone();
        analyzer.null_variables = self.null_variables.clone();
    }
}

// (alloc_info, free_info, loop_condition), as returned by
// `MemoryLeakAnalyzer::find_loop_array_pattern` plus the loop's own
// condition text.
type LoopArrayPattern = (
    Option<(String, (usize, usize))>,
    Option<(String, (usize, usize))>,
    Option<String>,
);

/// What the loops over one array base said about it: the allocating loop's
/// condition together with the site to report, and the freeing loop's
/// condition.
///
/// The condition and the site are one field because neither is meaningful
/// without the other -- an allocating loop was seen, or it was not. Keeping
/// them apart is what let the report fall back to a hardcoded line.
///
/// Neither loop says who owns the elements, and a loop-array finding is a
/// claim that this function drops them. `outlives_function` and
/// `elements_released` are what the function does with the array besides
/// looping over it (`loop_array_ownership`).
#[derive(Default)]
struct LoopArrayEvidence {
    alloc: Option<(String, (usize, usize))>,
    free_cond: Option<String>,
    /// The array is not this function's to release: its storage is not a
    /// local of this function, or the local is returned or stored somewhere
    /// that outlives the call.
    outlives_function: bool,
    /// Some call in the function releases an element (`free(a[i])`,
    /// `os_free(a[--i])`, `decrRefCount(a[j])`), in whatever loop shape.
    elements_released: bool,
}

/// Explicit continuation-stack frames driving `MemoryLeakAnalyzer::
/// analyze_node` — see that method's doc comment for why.
enum Frame<'a> {
    Visit(Node<'a>),
    /// Resume an `if`'s else-branch handling once the then-branch's own
    /// subtree (pushed on top of this frame) has fully drained.
    AfterTrueBranch {
        if_node: Node<'a>,
        saved_state: LeakBranchState,
        saved_allocated: HashMap<String, AllocInfo>,
        saved_escaped: HashSet<String>,
        /// The branch cannot fall through into the statement after the
        /// `if` (`branch_cannot_fall_through`).
        true_leaves: bool,
        else_leaves: bool,
        else_clause: Option<Node<'a>>,
        truthiness_var: Option<String>,
        non_null_check_var: Option<String>,
    },
    /// Merge then/else results once the else-branch's own subtree has fully
    /// drained.
    AfterElseBranch {
        if_node: Node<'a>,
        saved_state: LeakBranchState,
        saved_allocated: HashMap<String, AllocInfo>,
        saved_escaped: HashSet<String>,
        true_leaves: bool,
        else_leaves: bool,
        true_state: Box<LeakBranchState>,
        /// What the true arm held when it ended; the else arm is walked
        /// from the pre-`if` records instead.
        true_allocated: HashMap<String, AllocInfo>,
        true_escaped: HashSet<String>,
    },
    /// Reset to `pre_state`/`pre_allocated` and walk the next `switch` case,
    /// once the previous case's own subtree has fully drained.
    SwitchNextCase {
        remaining_reversed: Vec<Node<'a>>,
        /// The case whose statements have just drained, if any.
        walked: Option<Node<'a>>,
        pre_state: LeakBranchState,
        pre_allocated: HashMap<String, AllocInfo>,
    },
    /// Decrement loop-nesting bookkeeping (and, for `for`, record the array
    /// alloc/free loop-condition pattern) once the loop body's own subtree
    /// has fully drained, then settle what continues after the loop: the
    /// state before it, every `break`/`continue` recorded while the body was
    /// walked (`breakables`), and the end of the body when the loop can end
    /// by its condition and the body's last statement does not leave the
    /// function.
    ExitLoop {
        loop_node: Node<'a>,
        array_pattern: Option<LoopArrayPattern>,
        pre: Box<LoopExitState>,
    },
    /// Fold the arm just walked into `merged`, then reset to `pre_state` and
    /// walk the next arm of an `#if`/`#elif`/`#else` chain; restore `merged`
    /// once the last arm has drained. See `visit_preproc_chain`.
    PreprocNextArm {
        remaining_reversed: Vec<Node<'a>>,
        /// The arm whose statements have just drained.
        walked: Node<'a>,
        pre_state: Box<PreprocArmState>,
        /// `None` until an arm that falls through has been folded in.
        merged: Option<Box<PreprocArmState>>,
    },
}

/// The analyzer state one arm of a preprocessor conditional starts from and
/// leaves behind: `LeakBranchState` plus what the goto/label machinery has
/// recorded, since a label and its gotos can sit wholly inside one arm.
#[derive(Clone, Default)]
struct PreprocArmState {
    branch: LeakBranchState,
    allocated_memory: HashMap<String, AllocInfo>,
    goto_freed_states: HashMap<String, HashMap<String, (usize, usize)>>,
    goto_maybe_freed: HashMap<String, HashMap<String, (usize, usize)>>,
    goto_unaccusable: HashMap<String, HashSet<String>>,
}

impl PreprocArmState {
    fn fork(analyzer: &MemoryLeakAnalyzer) -> Self {
        Self {
            branch: LeakBranchState::fork(analyzer),
            allocated_memory: analyzer.allocated_memory.clone(),
            goto_freed_states: analyzer.goto_freed_states.clone(),
            goto_maybe_freed: analyzer.goto_maybe_freed.clone(),
            goto_unaccusable: analyzer.goto_unaccusable.clone(),
        }
    }

    fn restore(&self, analyzer: &mut MemoryLeakAnalyzer) {
        self.branch.restore(analyzer);
        analyzer.allocated_memory = self.allocated_memory.clone();
        analyzer.goto_freed_states = self.goto_freed_states.clone();
        analyzer.goto_maybe_freed = self.goto_maybe_freed.clone();
        analyzer.goto_unaccusable = self.goto_unaccusable.clone();
    }

    /// Fold the state one arm ended on into this one, as the state the code
    /// below the chain is entered with.
    ///
    /// Only one arm exists in any translation unit, and the walk cannot know
    /// which, so every fact an arm establishes is kept: a pointer freed or
    /// allocated in ANY arm is freed or allocated below the `#endif` -- the
    /// same lenient union `finish_if` applies to a branch neither side of
    /// which returns. The goto entry states fold the way
    /// `record_goto_entry_state` folds one more goto: intersection for what
    /// every jump agrees is freed, union for what some jump freed.
    fn absorb(&mut self, other: Self) {
        self.branch.unaccusable_frees = merge_unaccusable(&[
            (&self.branch.freed_memory, &self.branch.unaccusable_frees),
            (&other.branch.freed_memory, &other.branch.unaccusable_frees),
        ]);
        for (var, pos) in other.branch.freed_memory {
            self.branch.freed_memory.entry(var).or_insert(pos);
        }
        for (var, pos) in other.branch.maybe_freed {
            self.branch.maybe_freed.entry(var).or_insert(pos);
        }
        self.branch
            .null_variables
            .extend(other.branch.null_variables);
        for (var, info) in other.allocated_memory {
            self.allocated_memory.entry(var).or_insert(info);
        }
        for (label, state) in other.goto_freed_states {
            match self.goto_freed_states.get_mut(&label) {
                Some(mine) => mine.retain(|var, _| state.contains_key(var)),
                None => {
                    self.goto_freed_states.insert(label, state);
                }
            }
        }
        for (label, state) in other.goto_maybe_freed {
            let union = self.goto_maybe_freed.entry(label).or_default();
            for (var, pos) in state {
                union.entry(var).or_insert(pos);
            }
        }
        for (label, names) in other.goto_unaccusable {
            self.goto_unaccusable
                .entry(label)
                .or_default()
                .extend(names);
        }
    }
}

/// One path into a join: its `freed_memory` and its `unaccusable_frees`.
type JoiningPath<'a> = (&'a HashMap<String, (usize, usize)>, &'a HashSet<String>);

/// The `unaccusable_frees` of paths that join, given each path's
/// `freed_memory` beside it. A name stays unaccusable only where every path
/// that released it did so in a way that cannot accuse: in
/// `if (c) free(p); else maybe_release(p, k); free(p);` the first arm's
/// release is certain, and the free() below is a double free on its path.
/// A path that did not release the name at all has no say.
fn merge_unaccusable(paths: &[JoiningPath]) -> HashSet<String> {
    paths
        .iter()
        .flat_map(|(_, unaccusable)| unaccusable.iter())
        .filter(|name| {
            paths.iter().all(|(freed, unaccusable)| {
                !freed.contains_key(*name) || unaccusable.contains(*name)
            })
        })
        .cloned()
        .collect()
}

/// The arms of the conditional chain headed by `head`, in source order:
/// `head` itself, then each node reached through the `alternative` field.
fn preproc_chain_arms<'n>(head: Node<'n>) -> Vec<Node<'n>> {
    let mut arms = vec![head];
    let mut current = head;
    while let Some(alternative) = current.child_by_field_name("alternative") {
        arms.push(alternative);
        current = alternative;
    }
    arms
}

/// Push one arm's own statements: everything but the directive's
/// condition/name and the next arm, which `visit_preproc_chain` walks
/// separately.
fn push_arm_children<'a>(stack: &mut Vec<Frame<'a>>, arm: &Node<'a>) {
    let skip = [
        arm.child_by_field_name("condition"),
        arm.child_by_field_name("name"),
        arm.child_by_field_name("alternative"),
    ];
    for child in arm.child_nodes().collect::<Vec<_>>().into_iter().rev() {
        if skip.iter().flatten().any(|s| s.id() == child.id()) {
            continue;
        }
        stack.push(Frame::Visit(child));
    }
}

/// The statement control reaches after `node` when it falls through, looking
/// past the end of a preprocessor arm to the statement after its `#endif`.
///
/// A statement's next sibling inside an arm is, at the arm's end, the NEXT
/// ARM (`preproc_else`/`preproc_elif` are children of the chain's head, so
/// siblings of the head arm's statements), which control never falls into;
/// and at the end of the last arm there is no sibling at all, though the
/// statement after the `#endif` is exactly where control goes. A sibling
/// that is itself a chain HEAD is different: control does enter a following
/// `#ifdef`, and it is returned like any statement.
fn next_statement_sibling<'n>(node: &Node<'n>) -> Option<Node<'n>> {
    const ARM_KINDS: [&str; 5] = [
        "preproc_if",
        "preproc_ifdef",
        "preproc_elif",
        "preproc_elifdef",
        "preproc_else",
    ];
    const ALTERNATIVE_KINDS: [&str; 3] = ["preproc_elif", "preproc_elifdef", "preproc_else"];
    let mut current = *node;
    loop {
        match current.next_named_sibling() {
            Some(sibling) if !ALTERNATIVE_KINDS.contains(&sibling.kind()) => return Some(sibling),
            Some(_) | None => {
                // At the end of an arm: climb to the chain's head and
                // continue with what follows the `#endif`.
                let mut arm = current.parent()?;
                if !ARM_KINDS.contains(&arm.kind()) {
                    return None;
                }
                while let Some(parent) = arm.parent().filter(|p| ARM_KINDS.contains(&p.kind())) {
                    if parent.child_by_field_name("alternative").map(|a| a.id()) != Some(arm.id()) {
                        break;
                    }
                    arm = parent;
                }
                current = arm;
            }
        }
    }
}

/// The statement control reaches when it falls off the end of the block
/// holding `last`, which has no statement after it in that block.
///
/// A cleanup label kept inside `if (0) { fail: ...; }` runs its block and
/// then whatever follows the `if`, which is where such code puts the shared
/// release. Falling off the braced consequence or `else` arm of an `if`, or
/// a bare nested block, continues after that statement, climbing as long as
/// the statement is itself the last one in its block.
///
/// Only a statement that sits directly in a block, or in a preprocessor arm
/// inside one, falls off that block's end. One that is the unbraced body of
/// a loop or an `if` does not: that construct decides where control goes
/// next, and the rest of the enclosing block, a `return` included, still
/// runs. A loop body falls back to its condition and a `switch` body out of
/// the `switch`; neither is followed, and nor is anything past the
/// function's own body, so the walk stops there and credits nothing it
/// cannot see executed.
fn statement_after_block_end<'n>(last: &Node<'n>) -> Option<Node<'n>> {
    let mut statement = *last;
    loop {
        // Only a statement that sits directly in the block (or in a
        // preprocessor arm inside it) falls off that block's end; a braceless
        // loop or `if` body in between owns where control goes next.
        let mut up = statement.parent()?;
        while matches!(
            up.kind(),
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" | "preproc_else"
        ) {
            up = up.parent()?;
        }
        if up.kind() != "compound_statement" {
            return None;
        }
        let block = up;
        let holder = block.parent()?;
        let mut outer = match holder.kind() {
            "if_statement" => holder,
            "else_clause" => holder.parent().filter(|p| p.kind() == "if_statement")?,
            "compound_statement" => block,
            _ => return None,
        };
        // `else if (0) { ... }` ends the whole chain.
        while let Some(chain) = outer
            .parent()
            .filter(|p| p.kind() == "else_clause")
            .and_then(|clause| clause.parent())
            .filter(|p| p.kind() == "if_statement")
        {
            outer = chain;
        }
        if let Some(next) = next_statement_sibling(&outer) {
            return Some(next);
        }
        statement = outer;
    }
}

/// Every spelling of a summarized field path. The summary joins a path's
/// segments with `->` whatever the callee wrote, so `free(p->b.c)` is
/// recorded as `b->c`; the caller tracks the member by its own spelling,
/// `a.b.c`, and either operator may stand between two inner segments. A
/// path longer than four segments keeps only the recorded spelling.
fn inner_field_spellings(path: &str) -> Vec<String> {
    let segments: Vec<&str> = path.split("->").collect();
    if segments.len() > 4 {
        return vec![path.to_string()];
    }
    let mut spellings = vec![segments[0].to_string()];
    for segment in &segments[1..] {
        spellings = spellings
            .into_iter()
            .flat_map(|head| [format!("{head}->{segment}"), format!("{head}.{segment}")])
            .collect();
    }
    spellings
}

/// The label a `goto_statement` jumps to.
fn goto_target(goto: &Node, source: &str) -> Option<String> {
    goto.child_nodes()
        .find(|child| child.kind() == "statement_identifier")
        .map(|label| ast_utils::get_node_text_owned(&label, source))
}

/// How many `goto` statements in the function around `node` jump to `label`.
fn gotos_to(node: &Node, label: &str, source: &str) -> usize {
    let mut function = *node;
    while function.kind() != "function_definition" {
        match function.parent() {
            Some(parent) => function = parent,
            None => break,
        }
    }
    query::find_descendants_of_kind(function, "goto_statement")
        .iter()
        .filter(|goto| goto_target(goto, source).as_deref() == Some(label))
        .count()
}

fn push_children<'a>(stack: &mut Vec<Frame<'a>>, node: &Node<'a>) {
    let count = node.child_count();
    for i in (0..count).rev() {
        if let Some(child) = node.child(i) {
            stack.push(Frame::Visit(child));
        }
    }
}

impl<'a> MemoryLeakAnalyzer<'a> {
    fn new(
        function_summaries: &'a ScopedTable<FunctionSummary>,
        value_only_globals: &'a HashSet<String>,
        struct_field_types: &'a HashMap<String, HashMap<String, String>>,
        known_functions: &'a HashSet<String>,
        function_macros: &'a HashMap<String, FunctionMacro>,
        noreturn_names: &'a HashSet<String>,
        macro_aliases: &'a HashMap<String, String>,
        conditional_macros: &'a HashSet<String>,
    ) -> Self {
        Self {
            allocated_memory: HashMap::new(),
            freed_memory: HashMap::new(),
            unaccusable_frees: HashSet::new(),
            escaped_memory: HashSet::new(),
            null_variables: HashSet::new(),
            success_test_marks: HashSet::new(),
            double_free_violations: Vec::new(),
            deallocator_candidates: Vec::new(),
            leak_violations: Vec::new(),
            in_loop: false,
            loop_depth: 0,
            breakables: Vec::new(),
            label_frees: HashMap::new(),
            label_overwrites: HashMap::new(),
            arms: PreprocArms::default(),
            goto_freed_states: HashMap::new(),
            goto_maybe_freed: HashMap::new(),
            goto_unaccusable: HashMap::new(),
            maybe_freed: HashMap::new(),
            discarded_label_frees: HashMap::new(),
            goto_alias_sites: HashMap::new(),
            record_points: HashMap::new(),
            label_entry_aliases: HashMap::new(),
            empty_on_entry: HashSet::new(),
            allocation_roots: HashMap::new(),
            realloc_relations: HashMap::new(),
            signal_registered: false,
            loop_array_patterns: HashMap::new(),
            function_summaries,
            function_params: HashSet::new(),
            deref_allocated_params: HashSet::new(),
            borrowed_locals: HashSet::new(),
            static_variables: HashSet::new(),
            value_only_locals: HashSet::new(),
            value_only_globals,
            value_only_fields: HashSet::new(),
            struct_field_types,
            known_functions,
            function_macros,
            noreturn_names,
            macro_aliases,
            conditional_macros,
            realloc_in_one_build: None,
            close_is_defined_macro: None,
            close_never_an_object: None,
            operand_types: None,
            variable_types: OnceCell::new(),
            current_function: None,
            close_names_object: OnceCell::new(),
            released_in_one_build: HashMap::new(),
            released_by_some_definition: HashMap::new(),
            realloc_in_some_builds: HashSet::new(),
        }
    }

    /// The name a call's callee resolves to once object-like aliases are
    /// followed: `mbedtls_calloc` is `calloc` when the project says
    /// `#define mbedtls_calloc calloc`. Every classification below (literal
    /// free/realloc, allocator, summary lookup) reads this, never the raw
    /// spelling, so a renamed allocator is seen by what it is rather than by
    /// what its name happens to contain.
    fn callee_name(&self, function: &Node, source: &str) -> String {
        let raw = ast_utils::get_node_text(function, source);
        let role = |n: &str| {
            call_roles::is_deallocator(n)
                || call_roles::is_realloc_like(n)
                || call_roles::is_allocator_call(n)
        };
        let known = |n: &str| self.function_summaries.contains_key(n);
        // One name per configuration the chain distinguishes: valkey's
        // unconditional `#define zfree valkey_free` is `zfree`'s body in
        // every build, an alias defined only under `#ifdef` beside a body is
        // two builds.
        let builds = const_eval::alias_chain_builds(self.macro_aliases, raw, role, known, |n| {
            self.conditional_macros.contains(n)
        });
        // This rule both suppresses (a leak) and accuses (a double free) on
        // a release, so one build's release is not enough for either: where
        // the builds disagree, the call is read as the build that releases
        // nothing (ADR-0010 D1).
        let releases = |n: &str| {
            call_roles::is_deallocator(n)
                || call_roles::is_realloc_like(n)
                || self.function_summaries.get(n).is_some_and(|s| {
                    !s.frees_params.is_empty() || !s.frees_param_pointees.is_empty()
                })
        };
        let split = builds.iter().any(|n| releases(n)) && builds.iter().any(|n| !releases(n));
        let chosen = if split {
            builds.iter().find(|n| !releases(n))
        } else {
            builds
                .iter()
                .find(|n| role(n))
                .or_else(|| builds.iter().find(|n| known(n)))
        };
        chosen.copied().unwrap_or(raw).to_string()
    }

    /// Parameter indices the function-like macro `func_name` frees, by
    /// expanding its body and reading each call in it the way the walk
    /// reads a direct one: alias-resolved, then `free`, a declared
    /// deallocator, or a function whose summary frees that argument. curl's
    /// `Curl_safefree(ptr)` frees through `curlx_free`, an object-like alias
    /// of `free`, which the fixed-list `macro_frees_param_indices` cannot
    /// see. Empty when `func_name` is not a function-like macro at all.
    fn macro_freed_param_indices(&self, func_name: &str, site: Site) -> Vec<usize> {
        if self.function_macros.is_empty() {
            return Vec::new();
        }
        macro_expand::macro_param_indices_released_at(
            self.function_macros,
            func_name,
            |callee, k| {
                let resolved = const_eval::resolve_macro_alias(self.macro_aliases, callee);
                // A declaration names its argument; `free` has only one.
                call_roles::frees_argument(resolved) == Some(k)
                    || self.callee_releases_arg(resolved, k, false, site)
            },
            macro_expand::Live::All,
        )
    }

    /// `func_name`'s summary as the call at `site` sees it: facts from a
    /// definition in an `#if` arm that call cannot compile with are gone,
    /// and a release -- a free, a store, a close, an escaping result -- holds
    /// only when every definition the call can link with has it
    /// (`FunctionSummary::at_all`). Every such fact stops this rule reporting
    /// a leak, and a build whose definition does not release still leaks
    /// (ADR-0010, per consumer).
    fn summary_at(&self, func_name: &str, site: Site) -> Option<Cow<'a, FunctionSummary>> {
        self.function_summaries
            .get(func_name)
            .map(|summary| summary.at_all(site.0, site.1))
    }

    /// `func_name`'s summary as the call at `site` sees it when one
    /// definition holding a fact is enough (`FunctionSummary::at`): what the
    /// call may have freed, for judging a later free of the same block.
    fn summary_at_any(&self, func_name: &str, site: Site) -> Option<Cow<'a, FunctionSummary>> {
        self.function_summaries
            .get(func_name)
            .map(|summary| summary.at(site.0, site.1))
    }

    fn analyze_function(
        &mut self,
        func_node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let Some(body) = func_node.child_by_field_name("body") {
            let first_violation = violations.len();
            self.deallocator_candidates.clear();
            self.function_params = function_summary::collect_param_names(func_node, source)
                .into_iter()
                .filter(|n| !n.is_empty())
                .collect();
            self.static_variables = Self::collect_static_variable_names(&body, source);
            self.value_only_locals = Self::collect_value_only_locals(&body, source);
            self.value_only_fields = Self::collect_value_only_fields(
                func_node,
                &body,
                source,
                self.struct_field_types,
                self.function_macros,
            );

            // Pre-analysis: collect what variables are freed at each label
            self.arms = PreprocArms::collect(&body);
            self.goto_freed_states.clear();
            self.goto_maybe_freed.clear();
            self.goto_unaccusable.clear();
            self.maybe_freed.clear();
            self.discarded_label_frees.clear();
            self.label_overwrites.clear();
            self.success_test_marks.clear();
            self.collect_label_frees(&body, source);

            // Main pass: collect all memory operations and detect double-frees
            self.analyze_node(&body, source);

            // Add double-free violations found during analysis
            violations.append(&mut self.double_free_violations);

            // Add leak violations found at early returns
            violations.append(&mut self.leak_violations);

            // Final pass: check for leaks at end of function. The state the
            // walk ends on is whatever the last statement left, which after a
            // goto-only label is that label's entry state -- so re-credit the
            // frees dropped there. They happened on a real path (the one that
            // returns before the label); dropping them is right for judging a
            // double free inside the label block and wrong for judging a leak
            // at the end of the function.
            let discarded = std::mem::take(&mut self.discarded_label_frees);
            for (var, pos) in discarded {
                self.freed_memory.entry(var).or_insert(pos);
            }
            self.detect_leaks(violations);
            self.record_deallocator_candidates(&violations[first_violation..]);
        }
    }

    /// Hand `--report-deallocator-candidates` every call noted by
    /// [`Self::note_deallocator_candidate`] whose allocation this function
    /// then reported leaked: declaring that callee would change the verdict.
    fn record_deallocator_candidates(&mut self, found: &[RuleViolation]) {
        for (var, callee, argument, line) in std::mem::take(&mut self.deallocator_candidates) {
            let quoted = format!("'{}'", var);
            let leaked = found.iter().any(|v| {
                let m = v.message.to_lowercase();
                (m.contains("leak") || m.contains("not freed")) && v.message.contains(&quoted)
            });
            if leaked {
                deallocator_candidates::record(&callee, argument, line);
            }
        }
    }

    /// Note a call that hands a tracked allocation to a callee shaped like a
    /// deallocator by NAME that nothing proves frees anything: no body that
    /// releases or escapes it, and no macro. The name is read for the report
    /// only; the walk has already treated the call as the ordinary call it is.
    fn note_deallocator_candidate(&mut self, node: &Node, source: &str, func_name: &str) {
        if !deallocator_candidates::enabled()
            || !ast_utils::is_deallocation_call_name(func_name)
            || self.function_macros.contains_key(func_name)
        {
            return;
        }
        let site = site_of(node, source);
        if let Some(summary) = self.summary_at(func_name, site) {
            if !summary.frees_params.is_empty()
                || !summary.frees_param_pointees.is_empty()
                || !summary.frees_param_fields.is_empty()
                || !summary.stores_params.is_empty()
                || summary.sole_param_escapes_unnamed_call
            {
                return;
            }
        }
        let line = node.start_position().row + 1;
        for (idx, arg) in Self::call_args(*node).enumerate() {
            let Some((target, false)) = strip_call_argument(arg) else {
                continue;
            };
            let var = ast_utils::get_node_text_owned(&target, source);
            if self.allocated_memory.contains_key(&var) {
                self.deallocator_candidates
                    .push((var, func_name.to_string(), idx + 1, line));
            }
        }
    }

    /// What the function an allocating loop sits in does with the array,
    /// besides the loop: `(outlives_function, elements_released)` for
    /// [`LoopArrayEvidence`].
    ///
    /// The loop-array check pairs an allocating loop with a freeing loop
    /// over the same base, and with no ownership model every array whose
    /// elements someone else releases read as leaking. 1491's relocated
    /// real-world findings were all of that kind: an array returned to a
    /// caller that frees it (hostap's completion lists), elements stored
    /// into a struct or global with its own release path (`iface->bss`,
    /// `c->argv`, `server.exec_argv`, sel4's kernel page tables), and
    /// elements released by a loop the pairing does not recognise
    /// (`os_free(paths[--i])` at an `out:` label, `decrRefCount(objects[i])`).
    ///
    /// Storage is this function's own only when the base resolves, through
    /// `.` fields and subscripts, to a non-`static` local (ADR-0006: by
    /// declaration, not spelling). A `->` or a call on the way (`G(L)->x`)
    /// reaches an object someone else holds; a parameter, a global or a
    /// static outlives the call. A local then escapes the way a tracked
    /// block does in the main walk: returned, assigned into anything but a
    /// local, or handed to a callee whose `stores_params` covers it.
    fn loop_array_ownership(&self, loop_node: &Node, source: &str) -> (bool, bool) {
        let Some(assign) = query::find_first_descendant(*loop_node, |n| {
            n.kind() == "assignment_expression"
                && n.child_by_field_name("left")
                    .is_some_and(|left| left.kind() == "subscript_expression")
                && n.child_by_field_name("right")
                    .is_some_and(|right| self.is_allocation_call(&right, source))
        }) else {
            return (false, false);
        };
        let Some(base) = assign
            .child_by_field_name("left")
            .and_then(|left| left.child_by_field_name("argument"))
        else {
            return (false, false);
        };
        let Some(func) = ast_utils::find_containing_function(loop_node) else {
            return (false, false);
        };
        let base_text = ast_utils::get_node_text(&peel_casts_and_parens(base), source);
        let released = self.function_releases_elements_of(&func, base_text, source);
        let Some(local) = Self::local_array_storage(base, source) else {
            return (true, released);
        };
        let name = ast_utils::get_node_text(&local, source);
        (self.local_array_escapes(&func, name, source), released)
    }

    /// The local identifier `base` is storage of, through `.` fields,
    /// subscripts, casts and parentheses, or `None` when the storage is not
    /// a non-`static` local of the enclosing function.
    fn local_array_storage<'t>(base: Node<'t>, source: &str) -> Option<Node<'t>> {
        let mut n = base;
        loop {
            n = peel_casts_and_parens(n);
            match n.kind() {
                "identifier" => break,
                "subscript_expression" => n = n.child_by_field_name("argument")?,
                "field_expression" => {
                    let through_pointer = n.child_nodes().any(|c| c.kind() == "->");
                    if through_pointer {
                        return None;
                    }
                    n = n.child_by_field_name("argument")?;
                }
                _ => return None,
            }
        }
        let name = ast_utils::get_node_text(&n, source);
        match ast_utils::resolve_identifier_binding(&n, name, source)? {
            ast_utils::IdentifierBinding::Local(decl)
                if !ast_utils::declaration_has_storage_class(&decl, "static", source) =>
            {
                Some(n)
            }
            _ => None,
        }
    }

    /// Whether the local array `name` leaves `func`: returned, assigned into
    /// anything but a local, or passed to a callee that stores it.
    fn local_array_escapes(&self, func: &Node, name: &str, source: &str) -> bool {
        let is_name = |n: Node| {
            strip_call_argument(n).is_some_and(|(t, by_address)| {
                !by_address && ast_utils::get_node_text(&t, source) == name
            })
        };
        query::find_first_descendant(*func, |n| match n.kind() {
            "return_statement" => n.named_child(0).is_some_and(is_name),
            "assignment_expression" => {
                n.child_by_field_name("right").is_some_and(is_name)
                    && n.child_by_field_name("left").is_some_and(|left| {
                        let left = peel_casts_and_parens(left);
                        left.kind() != "identifier"
                            || !matches!(
                                ast_utils::resolve_identifier_binding(
                                    &left,
                                    ast_utils::get_node_text(&left, source),
                                    source
                                ),
                                Some(ast_utils::IdentifierBinding::Local(_))
                            )
                    })
            }
            "call_expression" => {
                let Some(summary) = n.child_by_field_name("function").and_then(|f| {
                    self.summary_at(&self.callee_name(&f, source), site_of(&n, source))
                }) else {
                    return false;
                };
                Self::call_args(n)
                    .enumerate()
                    .any(|(idx, arg)| summary.stores_params.contains(&idx) && is_name(arg))
            }
            _ => false,
        })
        .is_some()
    }

    /// Whether some call in `func` releases an element of the array spelled
    /// `base_text`: `free`, a recognised deallocator, a macro that frees
    /// that argument, or a callee whose `frees_params` covers it, handed
    /// `base_text[...]`.
    fn function_releases_elements_of(&self, func: &Node, base_text: &str, source: &str) -> bool {
        query::find_first_descendant(*func, |n| {
            if n.kind() != "call_expression" {
                return false;
            }
            let Some(function) = n.child_by_field_name("function") else {
                return false;
            };
            let callee = self.callee_name(&function, source);
            let site = site_of(&n, source);
            let summary = self.summary_at(&callee, site);
            let declared = call_roles::frees_argument(&callee);
            let by_macro = self.macro_freed_param_indices(&callee, site);
            Self::call_args(n).enumerate().any(|(idx, arg)| {
                let arg = peel_casts_and_parens(arg);
                arg.kind() == "subscript_expression"
                    && arg.child_by_field_name("argument").is_some_and(|b| {
                        ast_utils::get_node_text(&peel_casts_and_parens(b), source) == base_text
                    })
                    && (declared == Some(idx)
                        || by_macro.contains(&idx)
                        || summary
                            .as_ref()
                            .is_some_and(|s| s.frees_params.contains(&idx)))
            })
        })
        .is_some()
    }

    /// A call's arguments, in order, without the punctuation.
    fn call_args<'t>(call: Node<'t>) -> impl Iterator<Item = Node<'t>> {
        let args = call.child_by_field_name("arguments");
        (0..args.map_or(0, |a| a.child_count()))
            .filter_map(move |i| args.and_then(|a| a.child(i)))
            .filter(|n| !matches!(n.kind(), "," | "(" | ")" | "comment"))
    }

    /// Find array allocation or free pattern in a for loop.
    ///
    /// Returns the array's base text and the 1-based line/column of the
    /// `array[i] = malloc(...)` (or `free(array[i])`) that matched -- the site
    /// a finding about this loop belongs on. It used to return a `bool` that
    /// was always `true` and that no caller read, which left `detect_leaks`
    /// with no position to report and a hardcoded one in its place.
    fn find_loop_array_pattern(
        &self,
        node: &Node,
        source: &str,
        is_alloc: bool,
    ) -> Option<(String, (usize, usize))> {
        if is_alloc {
            // Looking for array[i] = malloc() pattern
            let assign = query::find_first_descendant(*node, |n| {
                n.kind() == "assignment_expression"
                    && n.child_by_field_name("left")
                        .is_some_and(|left| left.kind() == "subscript_expression")
                    && n.child_by_field_name("right")
                        .is_some_and(|right| self.is_allocation_call(&right, source))
            })?;
            let left = assign.child_by_field_name("left")?;
            // Extract array base (e.g., "array" from "array[i]")
            let base = left.child_by_field_name("argument")?;
            let pos = assign.start_position();
            Some((
                ast_utils::get_node_text_owned(&base, source),
                (pos.row + 1, pos.column + 1),
            ))
        } else {
            // Looking for free(array[i]) pattern: the freed argument (a
            // declared deallocator's own, or any of free's) is a subscript.
            // The position of that argument, if the call is such a free.
            let freed_subscript = |n: Node<'_>| -> Option<usize> {
                if n.kind() != "call_expression" {
                    return None;
                }
                let callee = self.callee_name(&n.child_by_field_name("function")?, source);
                let k = call_roles::frees_argument(&callee)?;
                Self::call_args(n).enumerate().position(|(i, arg)| {
                    (callee == "free" || i == k)
                        && released_object(arg)
                            .is_some_and(|object| object.kind() == "subscript_expression")
                })
            };
            let call = query::find_first_descendant(*node, |n| freed_subscript(n).is_some())?;
            let arg = Self::call_args(call).nth(freed_subscript(call)?)?;
            let base = released_object(arg)?.child_by_field_name("argument")?;
            let pos = call.start_position();
            Some((
                ast_utils::get_node_text_owned(&base, source),
                (pos.row + 1, pos.column + 1),
            ))
        }
    }

    /// Check for macro calls that might hide early returns (e.g., CHECK_AND_RETURN, ASSERT_RETURN)
    fn check_for_return_macro(&mut self, node: &Node, source: &str) {
        // Find call_expression children
        for child in node.child_nodes() {
            if child.kind() == "call_expression" {
                if let Some(function) = child.child_by_field_name("function") {
                    // Read through parentheses: `(exit)(1)` calls `exit`.
                    let func_name = crate::analyze::noreturn::callee_spelling(&child, source)
                        .map(|(_, name)| name)
                        .unwrap_or_else(|| ast_utils::get_node_text_owned(&function, source));
                    let upper_name = func_name.to_uppercase();

                    // A call that ends the process is not an early
                    // return out of a function that leaks -- the OS
                    // reclaims everything still held. Reporting it named
                    // every live allocation at each `exit()`/`abort()`/
                    // noreturn-helper call site, which is exactly the
                    // shape of the ftpd.c `fortunes_file` findings this
                    // heuristic produced. Checked before the
                    // name test because the terminating callee usually
                    // matches it too.
                    let terminates = crate::analyze::noreturn::is_process_terminating_name(
                        &func_name,
                        self.noreturn_names,
                    );
                    if terminates
                        || crate::analyze::noreturn::is_stdlib_noreturn_function(&func_name)
                    {
                        let names_function =
                            crate::analyze::noreturn::called_function_name(&child, source)
                                .is_some();
                        if terminates && names_function {
                            continue;
                        }
                        // A pointer or parameter spelled like a terminator, or
                        // this file's own function by a library name, is an
                        // ordinary call. It neither ends the process nor is a
                        // macro hiding a return, so the name heuristic below
                        // does not apply (ADR-0006).
                        if !names_function
                            || !crate::analyze::noreturn::calls_stdlib_noreturn(
                                &child, source, None,
                            )
                        {
                            continue;
                        }
                    }

                    // Heuristic: macro names containing RETURN, EXIT, or similar might hide early returns
                    if upper_name.contains("RETURN")
                        || upper_name.contains("EXIT")
                        || upper_name.contains("ABORT")
                    {
                        // Check if there's allocated memory that would be leaked
                        let call_pos = child.start_position();
                        for (var_name, alloc_info) in &self.allocated_memory {
                            if self.escaped_memory.contains(var_name)
                                || self.freed_memory.contains_key(var_name)
                                || self.null_variables.contains(var_name)
                                || self.held_by_static(var_name, alloc_info)
                                || var_name.contains('@')
                            {
                                continue;
                            }

                            self.leak_violations.push(RuleViolation {
                                rule_id: "MEM31-C".to_string(),
                                severity: Severity::High,
                                message: format!(
                                    "Potential memory leak: '{}' allocated with '{}' may not be freed if {} causes early return",
                                    var_name, alloc_info.alloc_type, func_name
                                ),
                                file_path: String::new(),
                                line: call_pos.row + 1,
                                column: call_pos.column + 1,
                                suggestion: Some(format!(
                                    "Free '{}' before {} or restructure to avoid potential leak",
                                    var_name, func_name
                                )),
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }
    }

    /// Collect the names of local variables declared `static` within this
    /// function body -- their storage persists for the program's lifetime,
    /// so not freeing them before the function returns isn't a leak
    /// (MEM31-C-EX2).
    fn collect_static_variable_names(body: &Node, source: &str) -> HashSet<String> {
        let mut names = HashSet::new();
        for decl in query::find_descendants_of_kind(*body, "declaration") {
            if !declares_static(&decl, source) {
                continue;
            }
            let mut cursor = decl.walk();
            for child in decl.children(&mut cursor) {
                let declarator = match child.kind() {
                    "init_declarator" => child.child_by_field_name("declarator"),
                    "pointer_declarator" | "identifier" | "array_declarator" => Some(child),
                    _ => None,
                };
                if let Some(mut d) = declarator {
                    // Unwrap pointer_declarator layers to reach the identifier.
                    while d.kind() == "pointer_declarator" {
                        match d.child_by_field_name("declarator") {
                            Some(inner) => d = inner,
                            None => break,
                        }
                    }
                    if d.kind() == "identifier" {
                        names.insert(ast_utils::get_node_text(&d, source).to_string());
                    }
                }
            }
        }
        names
    }

    /// Is the block `var_name` tracks held by a local of static storage
    /// duration, which outlives every return? A field or element counts with
    /// its object: pureftpd-style `static struct passwd pwret;` keeps
    /// `pwret.pw_dir` reachable after the function returns, as `static char
    /// *p` keeps `p`. So does `sp->a` through `static struct s *sp`, the
    /// init-once cache, although the struct is a heap block: `sp` still
    /// reaches it, and reassigning `sp` re-files the old block as lost.
    ///
    /// The declaration the allocation's store resolved to decides
    /// (`AllocInfo::static_holder`), so a `static` object in one block does
    /// not exempt an automatic one of the same name in another. Only a store
    /// that did not resolve falls back to the name.
    ///
    /// A `name@line:column` record is the block a reassignment took from
    /// `name` (`rebind_name`), which nothing holds any more, static or not.
    fn held_by_static(&self, var_name: &str, info: &AllocInfo) -> bool {
        if var_name.contains('@') {
            return false;
        }
        info.static_holder.unwrap_or_else(|| {
            spelled_root(var_name).is_some_and(|root| self.static_variables.contains(root))
        })
    }

    /// The overwrite `node` performs, when it is a plain assignment or a
    /// `memset` whose size is the object it clears (`sizeof x` for `&x`,
    /// `sizeof *p` for `p`, `sizeof a` for an array `a`). A `memset` sized
    /// any other way may clear only part of it, and is not one.
    fn overwrite_at(&self, node: &Node, source: &str) -> Option<Overwrite> {
        let at = (node.start_position().row, node.start_position().column);
        if node.kind() == "assignment_expression" {
            if !is_plain_assignment(node, source) {
                return None;
            }
            let left = node.child_by_field_name("left")?;
            return Some(Overwrite {
                object: compact_spelling(&left, source),
                at,
                reaches: &["."],
            });
        }
        if node.kind() != "call_expression"
            || self.callee_name(&node.child_by_field_name("function")?, source) != "memset"
        {
            return None;
        }
        let arguments = node.child_by_field_name("arguments")?;
        let destination = peel_casts_and_parens(arguments.named_child(0)?);
        let size = arguments
            .named_child(2)
            .filter(|size| size.kind() == "sizeof_expression")?
            .child_by_field_name("value")?;
        let size = compact_spelling(&size, source);
        if let Some(object) = address_of_operand(destination) {
            let spelled = compact_spelling(&object, source);
            if size != spelled {
                return None;
            }
            let reaches: &'static [&'static str] = if Self::is_array_object(&object, source) {
                &[".", "["]
            } else {
                &["."]
            };
            return Some(Overwrite {
                object: spelled,
                at,
                reaches,
            });
        }
        let spelled = compact_spelling(&destination, source);
        let whole = size == format!("*{spelled}")
            || (size == spelled && Self::is_array_object(&destination, source));
        whole.then_some(Overwrite {
            object: spelled,
            at,
            reaches: &["->", "["],
        })
    }

    /// Whether `node` is a variable declared as an array.
    fn is_array_object(node: &Node, source: &str) -> bool {
        if node.kind() != "identifier" {
            return false;
        }
        let name = ast_utils::get_node_text(node, source);
        ast_utils::resolve_identifier_declarator(node, name, source).is_some_and(
            |(_, declarator)| {
                let declarator = if declarator.kind() == "init_declarator" {
                    declarator.child_by_field_name("declarator")
                } else {
                    Some(declarator)
                };
                declarator.is_some_and(|d| d.kind() == "array_declarator")
            },
        )
    }

    /// Whether `overwrite` clears the holder of the block `info` records
    /// under `var_name`: a block stored into a member of a file-scope object
    /// (`static_holder` resolved to `Some(true)`), whose access path the
    /// overwrite reaches, through indices nothing rewrote between the store
    /// and the clear, and whose holder nothing read as a value in between
    /// (`holder_read_between`).
    fn clears_static_holder(
        overwrite: &Overwrite,
        var_name: &str,
        info: &AllocInfo,
        function: Option<&Node>,
        source: &str,
    ) -> bool {
        if info.static_holder != Some(true) || !overwrite.clears_holder_of(var_name) {
            return false;
        }
        let Some(function) = function else {
            return false;
        };
        let stored = (info.line.saturating_sub(1), info.column.saturating_sub(1));
        let indices = index_identifiers(&overwrite.object);
        (indices.is_empty() || !written_between(function, &indices, stored, overwrite.at, source))
            && !holder_read_between(function, var_name, stored, overwrite.at, source)
    }

    /// A store into a member of a file-scope object outlives the return only
    /// while that holder keeps the block. Once `node` overwrites the holder
    /// on every path through it (`memset(&table[i], 0, sizeof(table[i]))`,
    /// `table[i] = empty`), the block is held by nothing, and the returns
    /// after it are judged like any other.
    fn withdraw_cleared_holders(&mut self, node: &Node, source: &str) {
        if !runs_unconditionally(node) {
            return;
        }
        let Some(overwrite) = self.overwrite_at(node, source) else {
            return;
        };
        let function = query::find_ancestor(*node, |a| a.kind() == "function_definition");
        for (var_name, info) in self.allocated_memory.iter_mut() {
            if Self::clears_static_holder(&overwrite, var_name, info, function.as_ref(), source) {
                info.static_holder = Some(false);
            }
        }
    }

    /// The overwrite a statement of a cleanup block performs as a whole
    /// statement, through any labels on it. Nested statements are not read:
    /// a clear under an `if` in the block does not run on every jump to it.
    fn block_statement_overwrite(&self, statement: &Node, source: &str) -> Option<Overwrite> {
        let mut current = *statement;
        while current.kind() == "labeled_statement" {
            current = current
                .named_child(current.named_child_count().checked_sub(1)?)
                .filter(|inner| inner.kind() != "statement_identifier")?;
        }
        if current.kind() != "expression_statement" {
            return None;
        }
        self.overwrite_at(&current.named_child(0)?, source)
    }

    /// [`AllocInfo::static_holder`] for the allocation `alloc_call` stored
    /// into `var_name`: whether the object `var_name` is reached through
    /// lives past the return. A local declared `static` does. So does a
    /// file-scope object, whatever its storage class, or one a local
    /// `extern` declaration names, when the block is stored into a member or
    /// element of it (`file_static.x`,
    /// `table[0]`). A block stored straight into a file-scope pointer keeps
    /// the reports a global pointer always had, for the block its next
    /// store overwrites. An automatic local or a parameter does not hold the
    /// block past the return. `None` when the store's target does not
    /// resolve.
    fn static_holder_of(var_name: &str, alloc_call: &Node, source: &str) -> Option<bool> {
        let root = spelled_root(var_name)?;
        let function = query::find_ancestor(*alloc_call, |a| a.kind() == "function_definition")?;
        let target = allocation_target(&function, alloc_call.start_position(), root, source)?;
        let (decl, _) = ast_utils::resolve_identifier_declarator(&target, root, source)?;
        let local = query::find_ancestor(decl, |a| a.id() == function.id()).is_some();
        // A local `extern` declaration names a file-scope object.
        if !local || (decl.kind() == "declaration" && declares_extern(&decl, source)) {
            return Some(var_name != root);
        }
        Some(decl.kind() == "declaration" && declares_static(&decl, source))
    }

    /// Collect the locals that provably cannot hold heap memory: declared
    /// with a plain (non-pointer, non-array) declarator *and* never used
    /// through any pointer-shaped operation in the whole body.
    ///
    /// This exists to corroborate `is_allocation_call`'s name-shape
    /// heuristic (`*_new`, `create_*`, `*_alloc`, `*_dup`, ...), which is a
    /// guess about an unseen callee, not evidence. seL4 builds its
    /// capability/page-table types with a code generator whose value
    /// constructors are named exactly like that (`pte_new`,
    /// `cap_frame_cap_new`, `seL4_Fault_VMFault_new`) but return a small
    /// struct *by value* — `pte_t pte = pte_new(...)` is a register/stack
    /// value, so "not freed" is never a leak.
    ///
    /// A pointer typedef (`typedef struct foo *foo_t;`) declared without a
    /// `*` is the case this deliberately does not exclude on the declarator
    /// alone: any such variable that really holds heap memory gets
    /// dereferenced, indexed, or NULL-checked somewhere, and each of those
    /// uses takes it back out of this set.
    fn collect_value_only_locals(body: &Node, source: &str) -> HashSet<String> {
        let mut candidates = HashSet::new();
        for decl in query::find_descendants_of_kind(*body, "declaration") {
            let mut cursor = decl.walk();
            for child in decl.children(&mut cursor) {
                let declarator = match child.kind() {
                    "init_declarator" => child.child_by_field_name("declarator"),
                    "pointer_declarator" | "identifier" | "array_declarator" => Some(child),
                    _ => None,
                };
                let Some(d) = declarator else { continue };
                if declarator_utils::is_pointer_declarator(&d)
                    || declarator_utils::is_array_declarator(&d)
                    || declarator_utils::is_function_declarator(&d)
                {
                    continue;
                }
                let name = ast_utils::get_identifier_from_declarator(&d, source);
                if !name.is_empty() {
                    candidates.insert(name);
                }
            }
        }

        if candidates.is_empty() {
            return candidates;
        }

        for node in query::find_descendants(*body, |n| {
            matches!(
                n.kind(),
                "field_expression"
                    | "pointer_expression"
                    | "subscript_expression"
                    | "binary_expression"
            )
        }) {
            for used in pointer_shaped_operand_names(&node, source) {
                candidates.remove(&used);
            }
        }

        candidates
    }

    /// Collect the struct-field assignment targets that provably cannot hold
    /// heap memory: the field's DECLARED TYPE is positively a non-pointer,
    /// and the field is never used through a pointer-shaped operation
    /// anywhere in the body.
    ///
    /// The field-target counterpart of [`collect_value_only_locals`], and it
    /// exists because the guard those sets apply is keyed on the ROOT
    /// variable's declared shape. For `callerSlot->cap = cap_null_cap_new()`
    /// the root is a genuine `cte_t *`, so `value_only_locals` and
    /// `value_only_globals` both correctly decline to match and the
    /// `*_new` name-shape guess about an unseen callee stands unchallenged.
    /// The evidence that settles it is one level in: `struct cte` declares
    /// `cap_t cap;`, a struct held BY VALUE, so the call's result is a
    /// register/stack value and "not freed" is not a leak.
    ///
    /// Keying on the field type rather than on the callee's return type is
    /// deliberate. The callee's return type is the more direct evidence and
    /// is simply not available here: seL4's bitfield value constructors
    /// (`cap_null_cap_new`, `seL4_Fault_NullFault_new`, `call_stack_new`) are
    /// declared only in `<object/structures_gen.h>`, emitted at build time by
    /// `tools/bitfield_gen.py` and never on disk -- the case
    /// `ProjectContext::unresolved_project_headers` already records. No
    /// declaration means no return type to read, whereas the struct that
    /// receives the value is ordinary source we do parse.
    ///
    /// A pointer TYPEDEF spelled without a `*` (`typedef struct foo *foo_t;`)
    /// is why the type test alone is not the whole predicate: the field type
    /// resolves to a bare name that looks like a value. The body scan is what
    /// covers it -- a field that really holds heap memory gets dereferenced,
    /// indexed, or NULL-checked somewhere, and any one of those uses takes it
    /// back out of this set. Same one-directional bargain the locals version
    /// makes: positive evidence of non-pointer-ness suppresses, absence of
    /// evidence never does.
    fn collect_value_only_fields(
        func_node: &Node,
        body: &Node,
        source: &str,
        struct_field_types: &HashMap<String, HashMap<String, String>>,
        function_macros: &HashMap<String, FunctionMacro>,
    ) -> HashSet<String> {
        if struct_field_types.is_empty() {
            return HashSet::new();
        }
        // Only a fallback: `resolve_field_expression_type` types an identifier
        // base by its own declaration, a file-scope one included, so a function
        // that declares nothing still resolves `slot_regs->cap` on a global.
        let type_map = overflow_helpers::collect_variable_types(func_node, source);

        let mut candidates = HashSet::new();
        for assign in query::find_descendants_of_kind(*body, "assignment_expression") {
            let Some(left) = assign.child_by_field_name("left") else {
                continue;
            };
            if left.kind() != "field_expression" {
                continue;
            }
            let resolved = ast_utils::resolve_field_expression_type(
                &left,
                source,
                &type_map,
                struct_field_types,
            )
            .or_else(|| {
                resolve_macro_based_field_type(&left, source, struct_field_types, function_macros)
            });
            let Some(field_type) = resolved else {
                continue;
            };
            if ast_utils::is_pointer_type(&field_type)
                || ast_utils::is_array_parameter_type(&field_type)
            {
                continue;
            }
            candidates.insert(ast_utils::get_node_text_owned(&left, source));
        }

        if candidates.is_empty() {
            return candidates;
        }

        for node in query::find_descendants(*body, |n| {
            matches!(
                n.kind(),
                "field_expression"
                    | "pointer_expression"
                    | "subscript_expression"
                    | "binary_expression"
            )
        }) {
            for used in pointer_shaped_field_texts(&node, source) {
                candidates.remove(&used);
            }
        }

        candidates
    }

    /// True if `alloc_type` (the callee name recorded in `AllocInfo`) was
    /// recognized as an allocator *only* by `is_allocation_call`'s name-shape
    /// heuristic — neither a standard allocator nor a callee whose computed
    /// summary says it returns an allocation.
    fn is_name_heuristic_allocator(&self, alloc_type: &str) -> bool {
        !call_roles::is_allocator_call(alloc_type)
            && !self
                .function_summaries
                .get(alloc_type)
                .is_some_and(|summary| summary.returns_allocation)
    }

    /// Record `var_name` as holding allocated memory, unless the allocation
    /// was a bare name-shape guess about a variable that cannot be a pointer
    /// (see `collect_value_only_locals`).
    fn track_allocation(&mut self, var_name: String, info: AllocInfo) -> bool {
        let guard_name = var_name.clone();
        self.track_allocation_guarded(var_name, guard_name, info)
    }

    /// Like `track_allocation`, but checks `value_only_locals` (and its
    /// project-wide counterpart `value_only_globals`) against
    /// `guard_name` rather than the tracked `var_name` key itself. Needed
    /// for a struct-field/array-element target (`fc_ret.remainder = ...`),
    /// where the tracked key is the whole field expression's text but the
    /// pointer-evidence guard is about the *root* variable's declared shape
    /// (`fc_ret`) -- without this split, a field assignment on a plain
    /// value-type local never matches anything in `value_only_locals`
    /// (which only ever holds bare declared identifiers), so the guard
    /// silently never fires for the field-target path.
    fn track_allocation_guarded(
        &mut self,
        var_name: String,
        guard_name: String,
        info: AllocInfo,
    ) -> bool {
        // The field guard carries one extra condition the other two do not:
        // the callee must be absent from `known_functions`, i.e. the project
        // declares it nowhere at all.
        //
        // The name-shape heuristic is, in this rule's own words, "a guess
        // about an unseen callee". Where the callee IS seen, that guess is not
        // what is speaking -- the real inter-procedural analysis is -- and a
        // type guess about the DESTINATION must not overrule it. curl's
        // `addr_ctx->thread_hnd = Curl_thread_create(...)` is the case that
        // settles it: `curl_thread_t` is a POINTER typedef spelled without a
        // `*`, so the field looks like a value, and the body scan misses it
        // too because the null test is written against curl's own
        // `curl_thread_t_null` sentinel rather than `NULL`. Suppressing there
        // would discard a genuine allocation -- `Curl_thread_create` really
        // does `curlx_malloc(sizeof(pthread_t))`. Its prototype is right there
        // in `lib/curl_threads.h`, which is what this condition reads.
        //
        // seL4's value constructors are the opposite shape and the reason the
        // guard exists: `cap_null_cap_new` and friends are declared ONLY in
        // the build-time-generated `<object/structures_gen.h>`, so the project
        // knows the name from call sites alone. Nothing but the destination's
        // type is available to judge them by.
        let value_only_target = self.value_only_locals.contains(&guard_name)
            || self.value_only_globals.contains(&guard_name)
            || (self.value_only_fields.contains(&var_name)
                && !self.known_functions.contains(&info.alloc_type));
        if value_only_target && self.is_name_heuristic_allocator(&info.alloc_type) {
            return false;
        }
        self.allocation_roots
            .entry((info.line, info.column))
            .or_insert_with(|| var_name.clone());
        self.empty_on_entry.remove(&var_name);
        self.record_points
            .entry(var_name.clone())
            .or_default()
            .push(((info.line, info.column), (info.line, info.column)));
        self.allocated_memory.insert(var_name, info);
        true
    }

    /// The names among `candidates` a leak is reported under: one per block.
    /// Names that hold one allocation site's block are one leak, so a block
    /// walked through `pos = buf; pos++` is reported once, under the name it
    /// was allocated into where that name is among them, and otherwise under
    /// a name the code spells (not a re-filed `name@line:column`), the first
    /// by spelling.
    fn one_name_per_block<'m>(
        &self,
        candidates: Vec<(&'m String, &'m AllocInfo)>,
    ) -> Vec<(&'m String, &'m AllocInfo)> {
        let mut by_site: HashMap<(usize, usize), (&'m String, &'m AllocInfo)> = HashMap::new();
        for (name, info) in candidates {
            let site = (info.line, info.column);
            let root = self.allocation_roots.get(&site);
            match by_site.get(&site) {
                None => {
                    by_site.insert(site, (name, info));
                }
                Some((kept, _)) => {
                    let rank = |n: &String| (root != Some(n), n.contains('@'), n.clone());
                    if rank(name) < rank(kept) {
                        by_site.insert(site, (name, info));
                    }
                }
            }
        }
        let mut kept: Vec<(&'m String, &'m AllocInfo)> = by_site.into_values().collect();
        kept.sort_by(|a, b| a.0.cmp(b.0));
        kept
    }

    /// Pre-analyze function to find what variables are freed at each labeled
    /// statement.
    ///
    /// A `labeled_statement` wraps exactly ONE statement, but a cleanup label
    /// is nearly always written as a run of siblings:
    ///
    /// ```c
    /// done:
    ///     BN_free(x);
    ///     EC_POINT_free(pub);
    ///     return ret;
    /// ```
    ///
    /// Only `BN_free(x)` is a descendant of the label; everything after it is
    /// a sibling in the enclosing block. Scanning the label node alone saw the
    /// first free and none of the rest, so every `goto done` reported the
    /// later-freed pointers as leaked -- 6 residual false positives in
    /// hostap's `crypto_openssl.c` alone, whose `done:` frees six pointers
    /// across siblings. Keep walking siblings until one cannot fall through,
    /// using `statement_falls_through` -- the same predicate the main walk
    /// uses -- so the prescan and the walk agree on where a label's block ends.
    ///
    /// Falling through into a following label is deliberate: entering at
    /// `done:` really does run a later `out:`'s frees too, and `out:` still
    /// gets its own scan for the jumps that target it directly.
    ///
    /// This inherits, rather than introduces, the assumption that a
    /// conditional free (`if (p) free(p);`) frees on every path into the
    /// label -- scanning a braced label body already counted those.
    ///
    /// A block that ends in a `goto` continues at that label: hostap's
    /// `fail: EVP_PKEY_free(pkey); pkey = NULL; goto out;` runs `out:`'s
    /// frees on every entry, so a jump to `fail:` reaches them too. The
    /// jumps are resolved after every label has been scanned, since the
    /// target may sit below the block that jumps to it.
    ///
    /// A block that ends in `return x;` hands `x` to the caller, which
    /// counts here as releasing it: the set only ever withholds a goto leak
    /// report, and a returned object is not leaked by the jump. Not when the
    /// block writes `x` before returning it (`fail: x = NULL; return x;`):
    /// what it returns is then not the block the jump carried.
    ///
    /// A release of a member is not a release of the object holding it: a
    /// label that frees only `p->f` leaves the jump's leak of `p` reported.
    fn collect_label_frees(&mut self, node: &Node, source: &str) {
        // (label, its offset, label it ends by jumping to)
        let mut jumps: Vec<(String, usize, String)> = Vec::new();
        for label in query::find_descendants_of_kind(*node, "labeled_statement") {
            // Get the label name
            if let Some(label_node) = label.child(0) {
                if label_node.kind() == "statement_identifier" {
                    let label_name = ast_utils::get_node_text_owned(&label_node, source);
                    // Collect all free() calls reachable from this label
                    let mut freed_vars = HashSet::new();
                    self.collect_frees_in_label(&label, source, &mut freed_vars);

                    // The label's own statement is only the first on its path;
                    // the rest of the cleanup block follows as siblings.
                    let mut last = label
                        .named_child(label.named_child_count().saturating_sub(1))
                        .filter(|inner| inner.kind() != "statement_identifier");
                    // Every statement the block runs, the label's own first.
                    let mut block = vec![label];
                    if self.labeled_body_falls_through(&label, source) {
                        let mut next = next_statement_sibling(&label);
                        let mut previous = label;
                        while let Some(sibling) =
                            next.or_else(|| statement_after_block_end(&previous))
                        {
                            previous = sibling;
                            if sibling.kind() != "comment" {
                                self.collect_frees_in_label(&sibling, source, &mut freed_vars);
                                block.push(sibling);
                                last = Some(sibling);
                                if !self.statement_falls_through(&sibling, source) {
                                    break;
                                }
                            }
                            next = next_statement_sibling(&sibling);
                        }
                    }
                    // A block that ends by returning an object hands it to
                    // the caller: hostap's `not_compatible: ... return auth;`
                    // does not leak the `auth` a jump to it carries. A block
                    // that writes the name first returns something else
                    // (`fail: r = NULL; return r;`), and the block the jump
                    // carried is lost there.
                    if let Some(returned) = last
                        .filter(|stmt| stmt.kind() == "return_statement")
                        .and_then(|stmt| stmt.named_child(0))
                        .and_then(released_object)
                    {
                        let name = ast_utils::get_node_text_owned(&returned, source);
                        if !block
                            .iter()
                            .any(|stmt| writes_spelling(stmt, &name, source))
                        {
                            freed_vars.insert(name);
                        }
                    }
                    if let Some(target) = last
                        .filter(|stmt| stmt.kind() == "goto_statement")
                        .and_then(|stmt| goto_target(&stmt, source))
                    {
                        jumps.push((label_name.clone(), label.start_byte(), target));
                    }
                    let overwritten: Vec<Overwrite> = block
                        .iter()
                        .filter_map(|stmt| self.block_statement_overwrite(stmt, source))
                        .collect();
                    self.label_overwrites
                        .entry(label_name.clone())
                        .or_default()
                        .push((label.start_byte(), overwritten));

                    self.label_frees
                        .entry(label_name)
                        .or_default()
                        .push((label.start_byte(), freed_vars));
                }
            }
        }

        // Resolve each jump to the frees of the block it lands in, following
        // a chain of them. A bounded pass count stands in for a cycle check:
        // `a: goto b; b: goto a;` is an infinite loop in the program too.
        for _ in 0..jumps.len() {
            let mut grew = false;
            for (label, offset, target) in &jumps {
                let Some(reached) = self.label_frees_for(target, *offset).cloned() else {
                    continue;
                };
                if let Some((_, frees)) = self
                    .label_frees
                    .get_mut(label)
                    .and_then(|blocks| blocks.iter_mut().find(|(at, _)| at == offset))
                {
                    let before = frees.len();
                    frees.extend(reached);
                    grew |= frees.len() != before;
                }
            }
            if !grew {
                break;
            }
        }
    }

    /// True if control reaches the statement *after* a `labeled_statement`,
    /// i.e. the single statement the label wraps is not itself a jump.
    /// Asking `statement_falls_through` about the `labeled_statement` node
    /// directly would always answer yes: its kind is neither a jump nor a
    /// call, so `done: return -1;` would read as falling through into the
    /// next label's frees.
    fn labeled_body_falls_through(&self, label: &Node, source: &str) -> bool {
        label
            .named_child(label.named_child_count().saturating_sub(1))
            .filter(|inner| inner.kind() != "statement_identifier")
            .is_none_or(|inner| self.statement_falls_through(&inner, source))
    }

    /// Collect all free() calls reachable from a labeled statement. Calls
    /// nested inside a `return` statement's own expression are excluded (a
    /// `return_statement` node prunes further descent into its children in
    /// the original recursive walk) — replicated here by filtering out any
    /// `call_expression` with a `return_statement` ancestor. A label can
    /// never be lexically nested inside a `return` expression in valid C, so
    /// walking the full (unbounded) ancestor chain from each call cannot
    /// cross above `node` and pick up an unrelated `return_statement`.
    ///
    /// A wrapper whose summary frees an argument counts here for the same
    /// reason it counts in the main walk (`process_summarized_deallocator`):
    /// hostap's cleanup labels free through wrappers, never through bare
    /// `free`, so a prescan that recognized only `free` claimed those labels
    /// cleaned up nothing and every `goto` into one looked like a leaked
    /// allocation. Reading the same predicate keeps the prescan and the walk
    /// from disagreeing about what a free is.
    fn collect_frees_in_label(&self, node: &Node, source: &str, freed_vars: &mut HashSet<String>) {
        for call in query::find_descendants_of_kind(*node, "call_expression") {
            if query::find_ancestor(call, |a| a.kind() == "return_statement").is_some() {
                continue;
            }
            if let Some(function) = call.child_by_field_name("function") {
                let func_name = self.callee_name(&function, source);
                // A freeing macro counts here as it does in the walk
                // (`process_freeing_macro`): curl's cleanup labels free
                // through `Curl_safefree`.
                let site = site_of(&call, source);
                let macro_frees = self.macro_freed_param_indices(&func_name, site);
                if !macro_frees.is_empty() {
                    if let Some(arguments) = call.child_by_field_name("arguments") {
                        let args: Vec<Node> = arguments
                            .child_nodes()
                            .filter(|a| !matches!(a.kind(), "," | "(" | ")"))
                            .collect();
                        for idx in macro_frees {
                            if let Some(object) =
                                args.get(idx).and_then(|arg| released_object(*arg))
                            {
                                freed_vars.insert(ast_utils::get_node_text_owned(&object, source));
                            }
                        }
                    }
                    continue;
                }
                // A callee the prescan SAW free a parameter counts whatever
                // it is called: hostap's `fail:` blocks release through
                // `crypto_ec_key_deinit`/`tls_deinit`. `callee_releases_arg`
                // below then asks the same summary WHICH argument.
                let declared = call_roles::frees_argument(&func_name);
                // A one-parameter callee whose body hands the parameter to a
                // call through a function pointer disposes of it where
                // nothing can follow (`sqlite3_free` -> `xFree`): the walk
                // reads that as an escape (`process_storing_callee`), and a
                // label doing it is not a label that leaks the block. This
                // set only ever withholds a goto leak report.
                if declared.is_none()
                    && self
                        .summary_at(&func_name, site)
                        .is_some_and(|s| s.sole_param_escapes_unnamed_call)
                {
                    if let Some((name, false)) = Self::call_args(call)
                        .next()
                        .and_then(|arg| released_argument_name(arg, source))
                    {
                        freed_vars.insert(name);
                    }
                    continue;
                }
                // A helper that frees only FIELDS off what it is handed
                // releases them at the label as it does in the walk
                // (`credit_callee_freed_fields`): pureftpd-style
                // `error: freefields(&pw);`.
                if declared.is_none() {
                    for (param_idx, arg) in Self::call_args(call).enumerate() {
                        if let Some((name, through_address_of)) =
                            released_argument_name(arg, source)
                        {
                            freed_vars.extend(self.callee_freed_field_keys(
                                &func_name,
                                param_idx,
                                &name,
                                through_address_of,
                                site,
                            ));
                        }
                    }
                }
                if declared.is_some() || self.summary_frees_some_param(&func_name, site) {
                    if let Some(arguments) = call.child_by_field_name("arguments") {
                        let mut param_idx = 0usize;
                        for arg in arguments.child_nodes() {
                            if matches!(arg.kind(), "," | "(" | ")") {
                                continue;
                            }
                            let this_param_idx = param_idx;
                            param_idx += 1;
                            // Casts and parentheses are as transparent
                            // here as in the walk's `strip_call_argument`:
                            // hostap's `fail:` hands `pkey` to
                            // `crypto_ec_key_deinit` as `(struct
                            // crypto_ec_key *) pkey`.
                            let arg = peel_casts_and_parens(arg);
                            // Only `&var` names `var` by address; `*pp`
                            // hands over what `pp` points to.
                            let address_of = address_of_operand(arg);
                            let through_address_of = address_of.is_some();
                            if declared.is_some_and(|k| func_name != "free" && k != this_param_idx)
                            {
                                continue;
                            }
                            if declared.is_none()
                                && !self.callee_releases_arg(
                                    &func_name,
                                    this_param_idx,
                                    through_address_of,
                                    site,
                                )
                            {
                                continue;
                            }
                            // `&var` reaches a deallocator that nulls its
                            // out-parameter -- same spelling the walk
                            // accepts.
                            if let Some(object) = released_object(address_of.unwrap_or(arg)) {
                                freed_vars.insert(ast_utils::get_node_text_owned(&object, source));
                            }
                        }
                    }
                }
            }
        }
    }

    /// Entry point: analyze a function body (or any subtree) using an
    /// explicit heap-allocated frame stack instead of native recursion
    /// . `analyze_node`/`analyze_children`/`analyze_if`/
    /// `analyze_switch`/`analyze_for_loop`/`analyze_simple_loop`/
    /// `process_statement` previously formed a mutually-recursive walk whose
    /// depth tracked C statement nesting — deeply/adversarially nested
    /// input (Juliet-style generated code) could overflow the native call
    /// stack. This is a pure mechanical conversion: dispatch, traversal
    /// order (left-to-right, preorder), and branch-merge policy for `if`
    /// (freed_memory/null_variables) are unchanged, including the
    /// pre-existing quirk that `analyze_switch` never merges/restores state
    /// after its last case (state is left as whatever that case produced).
    /// Note `analyze_children`'s original recursion, unlike MEM30-C's,
    /// never filtered out `#if 0` subtrees — that omission is preserved
    /// here too, not fixed under cover of this refactor.
    fn analyze_node(&mut self, node: &Node, source: &str) {
        let mut stack: Vec<Frame> = vec![Frame::Visit(*node)];
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Visit(n) => self.visit(n, source, &mut stack),
                Frame::AfterTrueBranch {
                    if_node,
                    saved_state,
                    saved_allocated,
                    saved_escaped,
                    true_leaves,
                    else_leaves,
                    else_clause,
                    truthiness_var,
                    non_null_check_var,
                } => self.after_true_branch(
                    if_node,
                    saved_state,
                    saved_allocated,
                    saved_escaped,
                    true_leaves,
                    else_leaves,
                    else_clause,
                    truthiness_var,
                    non_null_check_var,
                    source,
                    &mut stack,
                ),
                Frame::AfterElseBranch {
                    if_node,
                    saved_state,
                    saved_allocated,
                    saved_escaped,
                    true_leaves,
                    else_leaves,
                    true_state,
                    true_allocated,
                    true_escaped,
                } => {
                    let else_state = LeakBranchState::fork(self);
                    Self::finish_if(
                        self,
                        &if_node,
                        &saved_state,
                        &saved_allocated,
                        true_leaves,
                        else_leaves,
                        &true_state,
                        &else_state,
                        true,
                    );
                    // The allocation and escape records follow the same
                    // rule as the branch state: the code after the `if` holds
                    // what the arms that reach it held. An arm that leaves
                    // takes its allocations with it -- `if (cfg) { new_argv
                    // = sdssplitargs(..); ... sdsfreesplitres(new_argv);
                    // continue; } else { ... }` in valkey's config.c
                    // otherwise carried `new_argv` past the `if` with its
                    // free left behind in the discarded arm, and reported it
                    // leaked at every later exit. Same record
                    // `after_true_branch` keeps for the else-less shape.
                    match (true_leaves, else_leaves) {
                        (true, false) => {}
                        (false, true) => {
                            self.allocated_memory = true_allocated;
                            self.escaped_memory = true_escaped;
                        }
                        _ => {
                            // Both arms reach the code below -- or neither
                            // does, and nothing below is reachable, so the
                            // record only has to keep the end-of-function
                            // sweep quiet about what the arms disposed of.
                            // Either way the record this walk has always
                            // continued with here is the else arm's changes
                            // applied on top of the true arm's: a block the
                            // true arm freed or handed over stays gone, one
                            // the else arm made is added, one it freed is
                            // removed.
                            let else_allocated =
                                std::mem::replace(&mut self.allocated_memory, true_allocated);
                            for (k, v) in else_allocated.iter() {
                                if !saved_allocated.contains_key(k) {
                                    self.allocated_memory.insert(k.clone(), v.clone());
                                }
                            }
                            for k in saved_allocated.keys() {
                                if !else_allocated.contains_key(k) {
                                    self.allocated_memory.remove(k);
                                }
                            }
                            let else_escaped =
                                std::mem::replace(&mut self.escaped_memory, true_escaped);
                            self.escaped_memory
                                .extend(else_escaped.difference(&saved_escaped).cloned());
                            for k in saved_escaped.difference(&else_escaped) {
                                self.escaped_memory.remove(k);
                            }
                        }
                    }
                }
                Frame::SwitchNextCase {
                    remaining_reversed,
                    walked,
                    pre_state,
                    pre_allocated,
                } => self.switch_next_case(
                    remaining_reversed,
                    walked,
                    pre_state,
                    pre_allocated,
                    source,
                    &mut stack,
                ),
                Frame::ExitLoop {
                    loop_node,
                    array_pattern,
                    pre,
                } => self.exit_loop(&loop_node, array_pattern, &pre, source),
                Frame::PreprocNextArm {
                    remaining_reversed,
                    walked,
                    pre_state,
                    merged,
                } => self.preproc_next_arm(
                    remaining_reversed,
                    walked,
                    pre_state,
                    merged,
                    source,
                    &mut stack,
                ),
            }
        }
    }

    /// Dispatch for a single visited node: leaf statements are handled
    /// directly; statements that need to suspend across a nested subtree
    /// (`if`/`switch`/loops) push continuation frames instead of recursing.
    fn visit<'n>(&mut self, n: Node<'n>, source: &str, stack: &mut Vec<Frame<'n>>) {
        match n.kind() {
            "declaration" | "expression_statement" => {
                self.visit_declaration_or_expr(n, source, stack)
            }
            "assignment_expression" => {
                // The call on the right runs and returns BEFORE its result is
                // bound, and for `buf = rehash(buf)` -- a callee that releases
                // its argument and hands back a fresh block under the same
                // name -- that order is the whole answer. Processing the
                // assignment first let the rebind clear the freed mark and
                // the call then re-applied it to the NEW block, so the next
                // `free(buf)` read as a double free (introduced by
                // 14f1d004 and caught by hostap's
                // `extra_ies = p2p_pasn_service_hash(p2p, extra_ies)`).
                if let Some(right) = n.child_by_field_name("right") {
                    self.process_nested_calls(&right, source);
                }
                self.withdraw_cleared_holders(&n, source);
                self.process_assignment(&n, source);
            }
            "call_expression" => {
                self.withdraw_cleared_holders(&n, source);
                self.process_call(&n, source)
            }
            "return_statement" => self.process_return(&n, source),
            "goto_statement" => self.analyze_goto(&n, source),
            "break_statement" => self.record_loop_exit(false),
            "continue_statement" => self.record_loop_exit(true),
            "labeled_statement" => self.visit_labeled_statement(n, source, stack),
            "for_statement" => self.visit_for_statement(n, source, stack),
            "while_statement" | "do_statement" => self.visit_while_do_statement(stack, n),
            "if_statement" => self.visit_if_statement(n, source, stack),
            "switch_statement" => self.visit_switch_statement(n, source, stack),
            "preproc_if" | "preproc_ifdef" => self.visit_preproc_chain(n, stack),
            _ => push_children(stack, &n),
        }
    }

    /// `declaration`/`expression_statement`: `init_declarator` children are
    /// handled inline (no further traversal, matching the original); any
    /// other child is deferred onto the stack instead of a recursive
    /// `analyze_node` call, preserving left-to-right order.
    fn visit_declaration_or_expr<'n>(
        &mut self,
        n: Node<'n>,
        source: &str,
        stack: &mut Vec<Frame<'n>>,
    ) {
        // Check for macro calls that might hide early returns
        self.check_for_return_macro(&n, source);
        let mut pending: Vec<Node> = Vec::new();
        for child in n.child_nodes() {
            if child.kind() == "init_declarator" {
                // Same evaluation order as the assignment arm above.
                if let Some(value) = child.child_by_field_name("value") {
                    self.process_nested_calls(&value, source);
                }
                self.process_init_declarator_child(&child, source);
            } else {
                pending.push(child);
            }
        }
        for child in pending.into_iter().rev() {
            stack.push(Frame::Visit(child));
        }
    }

    /// A label reached only by `goto` is not entered with the state of the
    /// code textually above it, so the linear walk must not carry that state
    /// in.
    ///
    /// pure-ftpd's `pure-pw.c` writes the ordinary cleanup-label shape:
    /// `free(file2); return PW_ERROR_UNEXPECTED_ERROR;` and then a `bye:`
    /// label whose own block frees `file2` again. Walking straight through
    /// left `file2` in `freed_memory` across the label, so the label's free
    /// read as a double free -- of a pointer that, on every path that can
    /// actually reach the label, had never been freed at all. The `return`
    /// ends that path first.
    ///
    /// The entry state is recovered from the gotos themselves rather than
    /// discarded: `record_goto_entry_state` intersects `freed_memory` across
    /// every `goto` to this label, so a pointer counts as freed here only if
    /// every incoming jump had freed it. Intersecting rather than clearing
    /// matters for leaks -- a pointer freed before *all* of the gotos is
    /// still freed at the label and must not resurface as a leak at its
    /// return.
    ///
    /// Deliberately narrow: the state is left exactly as it is whenever the
    /// fall-through can reach the label, and whenever no `goto` to it has
    /// been visited yet (a forward jump, whose state this linear walk has
    /// not seen). Both keep today's behaviour instead of guessing.
    ///
    /// What is dropped here is kept in `discarded_label_frees` and given
    /// back to the end-of-function leak sweep. hostap's OpenSSL wrappers
    /// write the cleanup label *before* the error label -- `done:` frees
    /// everything and returns, then `fail:` nulls the result and jumps back
    /// to `done:` -- so the linear walk ends the function on `fail:`'s entry
    /// state. Without re-crediting, every pointer `done:` had freed read as
    /// a leak (22 of them across hostap alone).
    fn visit_labeled_statement<'n>(
        &mut self,
        n: Node<'n>,
        source: &str,
        stack: &mut Vec<Frame<'n>>,
    ) {
        if let Some(label) = n.child(0).filter(|c| c.kind() == "statement_identifier") {
            let name = ast_utils::get_node_text_owned(&label, source);
            let goto_only = !self.fall_through_reaches(&n, source);
            // A `goto` below the label (a jump back) is reached after it, so
            // its way in is not recorded yet and nothing is known of it.
            let every_way_seen =
                self.goto_alias_sites.get(&name).map_or(0, Vec::len) >= gotos_to(&n, &name, source);
            self.label_entry_aliases = if every_way_seen {
                self.aliases_on_the_ways_into(&name, goto_only)
            } else {
                HashMap::new()
            };
            self.empty_on_entry =
                if every_way_seen && goto_only && self.goto_alias_sites.contains_key(&name) {
                    let ways = self.ways_into(&name, true);
                    self.allocated_memory
                        .keys()
                        .filter(|var| ways.iter().all(|way| !way.contains_key(*var)))
                        .cloned()
                        .collect()
                } else {
                    HashSet::new()
                };
            if goto_only {
                if let Some(entry_state) = self.goto_freed_states.get(&name).cloned() {
                    for (var, pos) in std::mem::replace(&mut self.freed_memory, entry_state) {
                        self.discarded_label_frees.entry(var).or_insert(pos);
                    }
                }
                // Whatever was possibly freed above belongs to the path the
                // preceding statement ended; the label's own possibilities
                // are the gotos'.
                self.maybe_freed.clear();
            }
            // The intersection above says what is freed on EVERY way in; the
            // union says what is freed on SOME way in. A free at the label of
            // a pointer only in the union is a double free on that path --
            // the shape `free(p); goto out;` ... `out: if (p) free(p);` --
            // and the intersection alone can never see it, because the other
            // gotos (or the fall-through) vote it out.
            if let Some(union) = self.goto_maybe_freed.get(&name).cloned() {
                for (var, pos) in union {
                    if !self.freed_memory.contains_key(&var) {
                        self.maybe_freed.entry(var).or_insert(pos);
                    }
                }
            }
            if let Some(names) = self.goto_unaccusable.get(&name).cloned() {
                self.unaccusable_frees.extend(names);
            }
        }
        push_children(stack, &n);
    }

    /// For each name holding one block on the ways into the label `name` (at
    /// each `goto` to it, and on the fall-through unless the label is
    /// `goto_only`), the other names that hold that block only where it does:
    /// on every way in where one of them holds the block, the name holds it
    /// too. Freeing the name at the label then releases the block wherever
    /// they hold it. A name holding two blocks on two ways in is left out.
    fn aliases_on_the_ways_into(
        &self,
        name: &str,
        goto_only: bool,
    ) -> HashMap<String, ((usize, usize), Vec<String>)> {
        let ways = self.ways_into(name, goto_only);
        let mut site_of: HashMap<&String, Option<(usize, usize)>> = HashMap::new();
        for way in &ways {
            for (var, site) in way.iter() {
                let entry = site_of.entry(var).or_insert(Some(*site));
                if *entry != Some(*site) {
                    *entry = None;
                }
            }
        }
        let mut holders: HashMap<(usize, usize), Vec<&String>> = HashMap::new();
        for (var, site) in &site_of {
            if let Some(site) = site {
                holders.entry(*site).or_default().push(var);
            }
        }
        let mut aliases = HashMap::new();
        for (site, names) in &holders {
            for var in names {
                let covered: Vec<String> = names
                    .iter()
                    .filter(|other| *other != var)
                    .filter(|other| {
                        ways.iter().all(|way| {
                            way.get(**other) != Some(site) || way.get(*var) == Some(site)
                        })
                    })
                    .map(|other| (*other).clone())
                    .collect();
                if !covered.is_empty() {
                    aliases.insert((*var).clone(), (*site, covered));
                }
            }
        }
        aliases
    }

    /// The allocation site each name holds on each way into the label
    /// `name`: one map per `goto` to it, and the current one unless the label
    /// is `goto_only`.
    ///
    /// The walk reads a loop once, so a `goto` inside a loop is seen as its
    /// first pass sees it. A name given its block further down that loop's
    /// body holds that block when a later pass takes the `goto`, so it counts
    /// as holding the block the loop last gave it on that way in, whatever
    /// it holds by the label.
    fn ways_into(&self, name: &str, goto_only: bool) -> Vec<NameSites> {
        let within = |point: &(usize, usize), (start, end): &((usize, usize), (usize, usize))| {
            start <= point && point <= end
        };
        let mut ways: Vec<NameSites> = Vec::new();
        for way in self.goto_alias_sites.get(name).into_iter().flatten() {
            let mut sites = way.sites.clone();
            if !way.loops.is_empty() {
                for (var, points) in &self.record_points {
                    if sites.contains_key(var) {
                        continue;
                    }
                    let given_in_loop = points
                        .iter()
                        .rev()
                        .find(|(point, _)| way.loops.iter().any(|range| within(point, range)));
                    if let Some((_, site)) = given_in_loop {
                        sites.insert(var.clone(), *site);
                    }
                }
            }
            ways.push(sites);
        }
        if !goto_only {
            ways.push(self.alias_sites());
        }
        ways
    }

    /// The allocation site each tracked name holds now.
    fn alias_sites(&self) -> HashMap<String, (usize, usize)> {
        self.allocated_memory
            .iter()
            .map(|(var, info)| (var.clone(), (info.line, info.column)))
            .collect()
    }

    /// Fold the current `freed_memory` into the recorded entry states for
    /// `target_label`: the intersection (`goto_freed_states`, what every
    /// `goto` agrees is freed) and the union (`goto_maybe_freed`, what any
    /// of them freed), with the marks among them that cannot accuse
    /// (`goto_unaccusable`).
    fn record_goto_entry_state(&mut self, target_label: &str, goto: &Node) {
        let sites = self.alias_sites();
        let mut loops = Vec::new();
        let mut at = goto.parent();
        while let Some(node) = at {
            if node.kind() == "function_definition" {
                break;
            }
            if matches!(
                node.kind(),
                "for_statement" | "while_statement" | "do_statement"
            ) {
                let (start, end) = (node.start_position(), node.end_position());
                loops.push((
                    (start.row + 1, start.column + 1),
                    (end.row + 1, end.column + 1),
                ));
            }
            at = node.parent();
        }
        self.goto_alias_sites
            .entry(target_label.to_string())
            .or_default()
            .push(GotoWay { sites, loops });
        match self.goto_freed_states.get_mut(target_label) {
            Some(state) => state.retain(|var, _| self.freed_memory.contains_key(var)),
            None => {
                self.goto_freed_states
                    .insert(target_label.to_string(), self.freed_memory.clone());
            }
        }
        let union = self
            .goto_maybe_freed
            .entry(target_label.to_string())
            .or_default();
        for (var, pos) in &self.freed_memory {
            union.entry(var.clone()).or_insert(*pos);
        }
        self.goto_unaccusable
            .entry(target_label.to_string())
            .or_default()
            .extend(self.unaccusable_frees.iter().cloned());
    }

    /// Report a free of `var_name` that is a double free on some, not every,
    /// path into the current label; a must-freed pointer was reported by the
    /// caller already. Either way the pointer is now freed on every path.
    fn report_possible_double_free(
        &mut self,
        var_name: &str,
        free_pos: tree_sitter::Point,
        call_name: &str,
    ) {
        if self.unaccusable_frees.contains(var_name) {
            self.maybe_freed.remove(var_name);
            return;
        }
        if let Some(&(freed_line, freed_column)) = self.maybe_freed.get(var_name) {
            let at = Some(&(freed_line, freed_column));
            let how = if self.released_in_one_build.get(var_name) == at {
                "by a call that is realloc in some builds"
            } else if self.released_by_some_definition.get(var_name) == at {
                "by a call that frees it in some builds"
            } else {
                "on a path that jumps to this label"
            };
            self.double_free_violations.push(RuleViolation {
                rule_id: "MEM31-C".to_string(),
                severity: Severity::High,
                message: format!(
                    "Possible double free: '{}' was already freed at line {} {}",
                    var_name, freed_line, how
                ),
                file_path: String::new(),
                line: free_pos.row + 1,
                column: free_pos.column + 1,
                suggestion: Some(format!(
                    "Set '{}' = NULL after the free at line {} or remove this duplicate {}() call",
                    var_name, freed_line, call_name
                )),
                ..Default::default()
            });
        }
        self.maybe_freed.remove(var_name);
    }

    /// True if control can fall out of the statement textually preceding
    /// `label` into it. A `return`, `goto`, `break`, `continue` or a call to
    /// a function that never returns ends that path; anything else --
    /// including no preceding statement at all -- is treated as reaching,
    /// which is the conservative answer here.
    fn fall_through_reaches(&self, label: &Node, source: &str) -> bool {
        let mut prev = label.prev_named_sibling();
        while let Some(n) = prev {
            if n.kind() != "comment" {
                return self.statement_falls_through(&n, source);
            }
            prev = n.prev_named_sibling();
        }
        true
    }

    /// True if control can continue past `stmt` to the next statement in its
    /// block -- false for `return`/`goto`/`break`/`continue` and for a call
    /// to a function that never returns.
    fn statement_falls_through(&self, stmt: &Node, source: &str) -> bool {
        !matches!(
            stmt.kind(),
            "return_statement" | "goto_statement" | "break_statement" | "continue_statement"
        ) && !crate::analyze::noreturn::is_noreturn_call_statement(
            stmt,
            source,
            self.noreturn_names,
        )
    }

    fn visit_for_statement<'n>(&mut self, n: Node<'n>, source: &str, stack: &mut Vec<Frame<'n>>) {
        let loop_condition = n
            .child_by_field_name("condition")
            .map(|c| ast_utils::get_node_text_owned(&c, source));
        self.in_loop = true;
        self.loop_depth += 1;
        let alloc_info = self.find_loop_array_pattern(&n, source, true);
        let free_info = self.find_loop_array_pattern(&n, source, false);
        self.breakables.push(Some(Vec::new()));
        stack.push(Frame::ExitLoop {
            loop_node: n,
            array_pattern: Some((alloc_info, free_info, loop_condition)),
            pre: Box::new(LoopExitState::fork(self)),
        });
        push_children(stack, &n);
    }

    fn visit_while_do_statement<'n>(&mut self, stack: &mut Vec<Frame<'n>>, n: Node<'n>) {
        self.in_loop = true;
        self.loop_depth += 1;
        self.breakables.push(Some(Vec::new()));
        stack.push(Frame::ExitLoop {
            loop_node: n,
            array_pattern: None,
            pre: Box::new(LoopExitState::fork(self)),
        });
        push_children(stack, &n);
    }

    /// A `break` (`continuing` false) or `continue` has been reached: the
    /// path state here reaches the code after the innermost loop. A `break`
    /// binds to the innermost breakable and only a loop needs telling (a
    /// switch's cases are settled by `switch_next_case`); a `continue` goes
    /// back to the head of the innermost LOOP through any switch in between
    /// .
    fn record_loop_exit(&mut self, continuing: bool) {
        let mut state = LoopExitState::fork(self);
        // `p = alloc(); if (!p) break;` -- on this path `p` holds nothing,
        // and the arm's own state says so (`visit_if_statement` marks the
        // null-checked name for the arm it is null in). Carrying the
        // allocation record out would report it leaked at the sweep.
        state
            .allocated
            .retain(|name, _| !state.state.null_variables.contains(name));
        let target = if continuing {
            self.breakables.iter_mut().rev().flatten().next()
        } else {
            self.breakables.last_mut().and_then(|b| b.as_mut())
        };
        if let Some(exits) = target {
            exits.push(state);
        }
    }

    fn visit_if_statement<'n>(&mut self, n: Node<'n>, source: &str, stack: &mut Vec<Frame<'n>>) {
        // The condition runs to completion before either branch is taken, so
        // its calls and assignments are processed here, into the pre-fork
        // state.
        if let Some(condition) = n.child_by_field_name("condition") {
            self.process_condition(&condition, source);
        }

        let saved_state = LeakBranchState::fork(self);
        let saved_allocated = self.allocated_memory.clone();
        let saved_escaped = self.escaped_memory.clone();

        let null_check_var = self.get_null_check_variable(&n, source);
        let non_null_check_var = self.get_non_null_check_variable(&n, source);
        let truthiness_var = self.get_truthiness_check_variable(&n, source);

        // The consequence is whatever statement follows the condition, braced
        // or not. Matching only a `compound_statement` here left every
        // braceless body unvisited: `if (p) free(p);` -- the standard cleanup
        // idiom -- neither counted as a free for the leak sweep nor as one for
        // double-free detection, while `if (p) { free(p); }` did both.
        let true_branch: Option<Node> = n.child_by_field_name("consequence");
        let else_clause: Option<Node> = n.child_nodes().find(|child| child.kind() == "else_clause");

        let true_leaves = true_branch
            .as_ref()
            .is_some_and(|b| self.branch_cannot_fall_through(b, source));
        let else_leaves = else_clause
            .as_ref()
            .is_some_and(|e| self.branch_cannot_fall_through(e, source));

        if let Some(ref var_name) = null_check_var {
            self.null_variables.insert(var_name.clone());
            // Mutations from here on land in the TRUE branch: the fork above
            // is what the else arm is restored from.
            self.restore_realloc_old_ptr_on_failure(var_name);
        }
        self.clear_realloc_invalidation_if_related(&truthiness_var, n);
        self.clear_realloc_invalidation_if_related(&non_null_check_var, n);

        stack.push(Frame::AfterTrueBranch {
            if_node: n,
            saved_state,
            saved_allocated,
            saved_escaped,
            true_leaves,
            else_leaves,
            else_clause,
            truthiness_var,
            non_null_check_var,
        });
        if let Some(branch) = true_branch {
            stack.push(Frame::Visit(branch));
        }
    }

    /// The failure direction of `clear_realloc_invalidation_if_related`: a
    /// NULL result means the realloc-shaped call did NOT take the old block,
    /// so a freed mark recorded for it must be undone on this branch.
    ///
    /// hostap's `os_realloc` is the shape, and it is written the way a
    /// careful wrapper has to be -- allocate first, bail out before touching
    /// the caller's block:
    ///
    /// ```c
    /// n = os_malloc(size);
    /// if (n == NULL) return NULL;   /* old block deliberately NOT freed */
    /// os_free(ptr);                 /* only once the new block exists */
    /// return n;
    /// ```
    ///
    /// The free sits at the body's top level, so `frees_params` records it --
    /// correctly, as a MAY fact -- and every caller's
    /// `nbuf = os_realloc(subelem, n); if (!nbuf) os_free(subelem);` then read
    /// as a double free of a block that is still perfectly alive. The
    /// callee's early return and the caller's null test are the SAME path,
    /// and this is where the walk gets to say so.
    fn restore_realloc_old_ptr_on_failure(&mut self, result_var: &str) {
        let Some(old_ptr) = self.realloc_relations.get(result_var).cloned() else {
            return;
        };
        self.freed_memory.remove(&old_ptr);
        self.unaccusable_frees.remove(&old_ptr);
        self.maybe_freed.remove(&old_ptr);
        self.released_by_some_definition.remove(&old_ptr);
    }

    /// The variable a call's result is bound to, reading through the casts
    /// and parentheses a wrapper's result is routinely written with.
    /// `None` when the result is discarded or used in place.
    fn assigned_result_var(call: &Node, source: &str) -> Option<String> {
        let mut node = *call;
        while let Some(parent) = node.parent() {
            match parent.kind() {
                "parenthesized_expression" | "cast_expression" => node = parent,
                "assignment_expression" => {
                    let left = parent.child_by_field_name("left")?;
                    return (left.kind() == "identifier")
                        .then(|| ast_utils::get_node_text_owned(&left, source));
                }
                "init_declarator" => {
                    let decl = parent.child_by_field_name("declarator")?;
                    let name = ast_utils::get_node_text_owned(&decl, source);
                    return name.rsplit(['*', ' ']).next().map(str::to_string);
                }
                _ => return None,
            }
        }
        None
    }

    /// If `result_var` is a tracked realloc result, its old pointer's
    /// invalidation was already recorded when the realloc ran; a truthiness
    /// or non-NULL check on the result means the realloc succeeded, so the
    /// old pointer is (re-)treated as freed rather than dangling.
    fn clear_realloc_invalidation_if_related(
        &mut self,
        result_var: &Option<String>,
        if_node: Node,
    ) {
        let Some(result_var) = result_var else {
            return;
        };
        if let Some(old_ptr) = self.realloc_relations.get(result_var).cloned() {
            // Freed in only some builds: it stays that way on success.
            if self.realloc_in_some_builds.contains(result_var) {
                return;
            }
            let pos = if_node.start_position();
            self.freed_memory
                .insert(old_ptr, (pos.row + 1, pos.column + 1));
        }
    }

    fn visit_switch_statement<'n>(
        &mut self,
        n: Node<'n>,
        source: &str,
        stack: &mut Vec<Frame<'n>>,
    ) {
        // Only the cases are pushed below, so the selector's own calls are
        // reached here or not at all -- the same gap the `if` condition had.
        if let Some(condition) = n.child_by_field_name("condition") {
            self.process_nested_calls(&condition, source);
        }

        let mut cases: Vec<Node> = Vec::new();
        if let Some(body) = n.child_by_field_name("body") {
            for child in body.child_nodes() {
                if child.kind() == "case_statement" {
                    cases.push(child);
                }
            }
        }
        cases.reverse();
        // A `break` in a case ends the switch, not any loop around it.
        self.breakables.push(None);
        stack.push(Frame::SwitchNextCase {
            remaining_reversed: cases,
            walked: None,
            pre_state: LeakBranchState::fork(self),
            pre_allocated: self.allocated_memory.clone(),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn after_true_branch<'n>(
        &mut self,
        if_node: Node<'n>,
        saved_state: LeakBranchState,
        saved_allocated: HashMap<String, AllocInfo>,
        saved_escaped: HashSet<String>,
        true_leaves: bool,
        else_leaves: bool,
        else_clause: Option<Node<'n>>,
        truthiness_var: Option<String>,
        non_null_check_var: Option<String>,
        source: &str,
        stack: &mut Vec<Frame<'n>>,
    ) {
        let true_state = LeakBranchState::fork(self);

        if let Some(else_node) = else_clause {
            saved_state.restore(self);
            // The else arm did not see what the true arm allocated or
            // disowned; it starts from the pre-`if` records, and
            // `AfterElseBranch` settles which arm's records continue.
            let true_allocated =
                std::mem::replace(&mut self.allocated_memory, saved_allocated.clone());
            let true_escaped = std::mem::replace(&mut self.escaped_memory, saved_escaped.clone());
            if let Some(ref var_name) = truthiness_var {
                self.null_variables.insert(var_name.clone());
            }
            if let Some(ref var_name) = non_null_check_var {
                self.null_variables.insert(var_name.clone());
            }
            stack.push(Frame::AfterElseBranch {
                if_node,
                saved_state,
                saved_allocated,
                saved_escaped,
                true_leaves,
                else_leaves,
                true_state: Box::new(true_state),
                true_allocated,
                true_escaped,
            });
            stack.push(Frame::Visit(else_node));
        } else {
            // No else clause - the "else path" is just the saved state
            Self::finish_if(
                self,
                &if_node,
                &saved_state,
                &saved_allocated,
                true_leaves,
                else_leaves,
                &true_state,
                &saved_state,
                false,
            );
            // The fall-through path is the pre-branch path, and that
            // includes what it held: `if (!ctx->ctx) { free(ctx); ctx =
            // NULL; goto fail; }` dropped `ctx` from the allocation records
            // for the rest of the function, so a later `return ctx` no
            // longer escaped the fields hanging off it. Only when the
            // branch cannot fall through: a branch that allocates and then
            // only conditionally returns did allocate on the path that
            // falls out of it. What had escaped is part of the same record:
            // `u->mosq = mosq; ... if (err) { mosquitto_FREE(mosq); return
            // -1; }` disowns the name inside the branch, and mosquitto's
            // websockets.c then reported `mosq` leaked at every later
            // return.
            if true_leaves {
                self.allocated_memory = saved_allocated;
                self.escaped_memory = saved_escaped;
                // Only the failed test reaches the code below, as only it
                // reaches an else arm: after `if (p != NULL) { ...; return
                // 0; }` the name holds nothing to leak, when the test speaks
                // for the block (`success_test_settles`). A branch that
                // returned settled the block there, reporting it if it leaked,
                // so the record goes and the sweep does not report it again.
                // One that jumps takes the block on to its target, where the
                // sweep is still what reports a leak.
                let Some(last) = if_node
                    .child_by_field_name("consequence")
                    .and_then(|branch| Self::last_statement_of(&branch))
                else {
                    return;
                };
                let returned = last.kind() == "return_statement";
                for var_name in [truthiness_var, non_null_check_var].into_iter().flatten() {
                    if (!returned && self.null_variables.contains(&var_name))
                        || !self.success_test_settles(&if_node, &last, &var_name, source)
                    {
                        continue;
                    }
                    if returned {
                        self.allocated_memory.remove(&var_name);
                    } else {
                        self.success_test_marks.insert(var_name.clone());
                        self.null_variables.insert(var_name);
                    }
                }
            }
        }
    }

    /// Whether the code below an else-less `if`, whose branch ends at `last`,
    /// is reached only with `name` empty. The test has to speak for the block
    /// the record is about, on every path from the allocation to that code:
    ///
    /// - The allocation sits before the `if`, inside the block holding it, so
    ///   no path skips the `if` by way of an enclosing `if`, an `else` or a
    ///   loop that ran no times.
    /// - No jump lies between them, and the name is not reassigned there, so
    ///   the test is reached and tests what was allocated.
    /// - The tested spelling is the binding allocated into, and no index
    ///   that can change makes it another element.
    /// - Nothing in the branch but its last statement leaves it, so what the
    ///   branch holds cannot reach the code below some other way.
    fn success_test_settles(&self, if_node: &Node, last: &Node, name: &str, source: &str) -> bool {
        let Some(record) = self.allocated_memory.get(name) else {
            return false;
        };
        let Some(block) = if_node.parent() else {
            return false;
        };
        let site = tree_sitter::Point {
            row: record.line.saturating_sub(1),
            column: record.column.saturating_sub(1),
        };
        let (Some(root), Some(consequence), Some(condition)) = (
            spelled_root(name),
            if_node.child_by_field_name("consequence"),
            if_node.child_by_field_name("condition"),
        ) else {
            return false;
        };
        if !names_one_object(name) {
            return false;
        }
        let Some(target) = allocation_target(&block, site, root, source) else {
            return false;
        };
        let Some(tested) = first_identifier_named(&condition, root, source) else {
            return false;
        };
        let binding = |node: &Node| {
            ast_utils::resolve_identifier_declarator(node, root, source)
                .map(|(_, declarator)| declarator.id())
        };
        binding(&target) == binding(&tested)
            && !self.span_loses_the_block(&block, site, if_node, name, root, source)
            && !self.may_leave(&consequence, last, source)
    }

    /// Whether, between the allocation at `site` and `if_node`, a jump can
    /// skip the test or the name stops holding what was allocated. A `break`
    /// that stays inside the span counts too, which only withholds the reading.
    fn span_loses_the_block(
        &self,
        block: &Node,
        site: tree_sitter::Point,
        if_node: &Node,
        name: &str,
        root: &str,
        source: &str,
    ) -> bool {
        let names_it = |node: Option<Node>| {
            node.map(|n| ast_utils::get_node_text(&n, source))
                .is_some_and(|text| text == name || text == root)
        };
        let mut stack = vec![*block];
        while let Some(node) = stack.pop() {
            if node.end_position() <= site || node.start_byte() >= if_node.start_byte() {
                continue;
            }
            let holds_site = node.start_position() <= site && site < node.end_position();
            let loses = match node.kind() {
                "goto_statement" | "break_statement" | "continue_statement" => true,
                "call_expression" => self.call_may_jump(&node, source),
                "assignment_expression" => {
                    !holds_site && names_it(node.child_by_field_name("left"))
                }
                "update_expression" => names_it(node.child_by_field_name("argument")),
                "pointer_expression" => {
                    node.child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "&")
                        && names_it(node.child_by_field_name("argument"))
                }
                _ => false,
            };
            if loses {
                return true;
            }
            stack.extend(node.child_nodes());
        }
        false
    }

    /// Whether anything in `branch` but its last statement leaves it. A
    /// `break` or `continue` a loop or switch inside the branch consumes
    /// stays in it.
    fn may_leave(&self, branch: &Node, last: &Node, source: &str) -> bool {
        let mut stack = vec![(*branch, false, false)];
        while let Some((node, in_loop, in_switch)) = stack.pop() {
            let kind = node.kind();
            let leaves = node.id() != last.id()
                && match kind {
                    "goto_statement" => true,
                    "continue_statement" => !in_loop,
                    "break_statement" => !in_loop && !in_switch,
                    "call_expression" => self.call_may_jump(&node, source),
                    _ => false,
                };
            if leaves {
                return true;
            }
            let in_loop =
                in_loop || matches!(kind, "for_statement" | "while_statement" | "do_statement");
            let in_switch = in_switch || kind == "switch_statement";
            stack.extend(node.child_nodes().map(|c| (c, in_loop, in_switch)));
        }
        false
    }

    fn call_may_jump(&self, call: &Node, source: &str) -> bool {
        call.child_by_field_name("function")
            .filter(|function| function.kind() == "identifier")
            .is_some_and(|function| {
                macro_expand::macro_may_jump(
                    self.function_macros,
                    ast_utils::get_node_text(&function, source),
                )
            })
    }

    fn switch_next_case<'n>(
        &mut self,
        mut remaining_reversed: Vec<Node<'n>>,
        walked: Option<Node<'n>>,
        pre_state: LeakBranchState,
        pre_allocated: HashMap<String, AllocInfo>,
        source: &str,
        stack: &mut Vec<Frame<'n>>,
    ) {
        if let Some(case) = remaining_reversed.pop() {
            pre_state.restore(self);
            self.allocated_memory = pre_allocated.clone();
            stack.push(Frame::SwitchNextCase {
                remaining_reversed,
                walked: Some(case),
                pre_state: pre_state.clone(),
                pre_allocated,
            });
            stack.push(Frame::Visit(case));
            return;
        }
        self.breakables.pop();
        if walked.is_some_and(|case| self.case_cannot_fall_through(&case, source)) {
            // The chain ends on whatever the last case left (pre-existing
            // quirk: no merge across cases) -- unless that case left the
            // function, in which case nothing it did reaches the code after
            // the `switch`. hostap's driver_wext.c `default: os_free(ext);
            // return -1;` followed by the shared `os_free(ext)` read as a
            // double free once the enclosing branch's state was kept
            // .
            pre_state.restore(self);
            self.allocated_memory = pre_allocated;
        }
    }

    /// An `#if`/`#elif`/`#else` chain is not a sequence of statements: only
    /// one arm exists in any translation unit. aurora-lint does not
    /// preprocess, so the tree carries every arm, and a linear walk read a
    /// free in the OpenSSL-3 arm of hostap's `crypto_openssl.c` as already
    /// done when it reached the legacy arm's `err:` label -- two frees that
    /// never compile together, reported as a double free on one path (and
    /// the legacy arm's own declarations of the same names as re-allocations
    /// of the first arm's). Each arm is therefore walked from the state the
    /// chain was entered with, the way a `switch` walks each case, and what
    /// the arms leave behind is folded by `PreprocArmState::absorb` into the
    /// state the code below the `#endif` continues from.
    ///
    /// A chain with no alternative (`#ifdef X ... #endif`) is left to the
    /// plain walk: its one arm coexists with everything around it.
    fn visit_preproc_chain<'n>(&mut self, n: Node<'n>, stack: &mut Vec<Frame<'n>>) {
        let mut arms = preproc_chain_arms(n);
        if arms.len() < 2 {
            push_children(stack, &n);
            return;
        }
        arms.reverse();
        let first = arms.pop().expect("chain has at least two arms");
        let pre_state = Box::new(PreprocArmState::fork(self));
        // The fold starts empty and is the union of what the arms end on.
        // Every arm starts from `pre_state`, so an entry fact survives if
        // any arm kept it -- and a name every arm dropped stays dropped:
        // seeding with the entry state re-admitted `filename` after both
        // arms of mosquitto's `#ifdef WIN32` had freed and nulled it.
        stack.push(Frame::PreprocNextArm {
            remaining_reversed: arms,
            walked: first,
            merged: None,
            pre_state,
        });
        push_arm_children(stack, &first);
    }

    /// Fold the arm that just drained and start the next one.
    ///
    /// An arm that cannot fall through -- hostap's eap_sim.c `#else
    /// os_free(data); return NULL; #endif` -- contributes nothing to the
    /// state below the `#endif`: in the translation unit that compiles it,
    /// that code is never reached, and folding its free in reported the
    /// real arm's later `os_free(data)` as a double free. If no
    /// arm falls through, the code below is dead in every unit and the
    /// entry state is kept, as `finish_if` keeps it when both branches
    /// leave.
    fn preproc_next_arm<'n>(
        &mut self,
        mut remaining_reversed: Vec<Node<'n>>,
        walked: Node<'n>,
        pre_state: Box<PreprocArmState>,
        mut merged: Option<Box<PreprocArmState>>,
        source: &str,
        stack: &mut Vec<Frame<'n>>,
    ) {
        if !self.preproc_arm_cannot_fall_through(&walked, source) {
            merged
                .get_or_insert_with(Box::default)
                .absorb(PreprocArmState::fork(self));
        }
        match remaining_reversed.pop() {
            Some(arm) => {
                pre_state.restore(self);
                stack.push(Frame::PreprocNextArm {
                    remaining_reversed,
                    walked: arm,
                    pre_state,
                    merged,
                });
                push_arm_children(stack, &arm);
            }
            None => match merged {
                Some(merged) => merged.restore(self),
                None => pre_state.restore(self),
            },
        }
    }

    /// The frees at the `label` a `goto` at byte `goto_offset` reaches: the
    /// occurrence of that name not in a preprocessor arm exclusive with the
    /// goto's own. Under any one preprocessing there is at most one.
    fn label_frees_for(&self, label: &str, goto_offset: usize) -> Option<&HashSet<String>> {
        self.label_frees
            .get(label)?
            .iter()
            .find(|(label_offset, _)| !self.arms.exclusive(goto_offset, *label_offset))
            .map(|(_, frees)| frees)
    }

    /// What continues after a loop. The body was walked as a straight line,
    /// so the state here is the end of the body; the code after the loop is
    /// also reached from the state before it (zero iterations) and from
    /// every `break` and `continue` in the body -- and NOT from the end of
    /// the body when the loop has no condition to fail (`for (;;)`, `while
    /// (1)`) or the body's last statement leaves the function. hostap's
    /// os_rel2abs_path retry idiom `for (;;) { buf = os_malloc(len); if
    /// (getcwd(buf, len) == NULL) { os_free(buf); ..; len *= 2; } else
    /// break; } ... os_free(buf);` read the end of the body -- the arm that
    /// loops back and re-allocates -- as reaching the free below, so the
    /// free was a double free and the `if` a conditional leak; only the
    /// `break` arm gets there, with `buf` live. Same optimism
    /// the `if` merge has: freed on any path counts as freed, and a block
    /// the loop entered with that some path released or handed over (`free(
    /// a[i]); a[i] = NULL;` drops the record) stays released; a block some
    /// path allocated stays recorded.
    fn merge_loop_exits(&mut self, loop_node: &Node, pre: &LoopExitState, source: &str) {
        let exits = self.breakables.pop().flatten().unwrap_or_default();
        let end = LoopExitState::fork(self);
        let end_reaches_after = !Self::loop_has_no_exit_condition(loop_node, source)
            && !loop_node
                .child_by_field_name("body")
                .is_some_and(|b| self.loop_body_leaves_function(&b, source));
        let mut live: Vec<&LoopExitState> = vec![pre];
        live.extend(exits.iter());
        if end_reaches_after {
            live.push(&end);
        }
        // Start from the state before the loop and fold every other live
        // path in; a `continue` in an infinite loop is not a path out.
        let base = if end_reaches_after || !exits.is_empty() {
            live[0]
        } else {
            pre
        };
        base.state.restore(self);
        self.allocated_memory = base.allocated.clone();
        self.escaped_memory = base.escaped.clone();
        self.unaccusable_frees = merge_unaccusable(
            &live
                .iter()
                .map(|l| (&l.state.freed_memory, &l.state.unaccusable_frees))
                .collect::<Vec<_>>(),
        );
        for other in &live[1..] {
            for (k, v) in &other.state.freed_memory {
                self.freed_memory.entry(k.clone()).or_insert(*v);
            }
            for (k, v) in &other.state.maybe_freed {
                self.maybe_freed.entry(k.clone()).or_insert(*v);
            }
            // `null_variables` is a suppression set (guarded or nulled
            // somewhere on the way), not a fact about every path: union,
            // as the end of the body alone used to contribute it.
            self.null_variables
                .extend(other.state.null_variables.iter().cloned());
            // A name both paths hold takes the later path's record:
            // `codes = tmp` inside the body rewrote `codes` to `tmp`'s
            // allocation site, and that shared site is what makes the
            // `free(codes)` after the loop credit `tmp` (`block_aliases_of`).
            for (k, v) in &other.allocated {
                self.allocated_memory.insert(k.clone(), v.clone());
            }
            self.allocated_memory
                .retain(|k, _| !pre.allocated.contains_key(k) || other.allocated.contains_key(k));
            self.escaped_memory.extend(other.escaped.iter().cloned());
        }
        // A success test's mark speaks only for the path below that test, so
        // the union above must not carry it onto a path out that still holds
        // the block: `while (more) { p = malloc(n); if (p) { use(p); break; }
        // } return 0;` leaves by the `break` with `p` live, and the mark from
        // the fall-through hid its leak at the return. It survives where
        // every path out either carries it or holds no block under the name.
        let marks = &self.success_test_marks;
        self.null_variables.retain(|name| {
            !marks.contains(name)
                || live.iter().all(|l| {
                    l.state.null_variables.contains(name) || !l.allocated.contains_key(name)
                })
        });
    }

    /// `for (;;)`, `while (1)`, `while (true)`: a loop only a `break`,
    /// `return` or `goto` leaves.
    fn loop_has_no_exit_condition(loop_node: &Node, source: &str) -> bool {
        match loop_node.kind() {
            "for_statement" => loop_node.child_by_field_name("condition").is_none(),
            "while_statement" | "do_statement" => loop_node
                .child_by_field_name("condition")
                .map(|c| {
                    let mut inner = c;
                    while inner.kind() == "parenthesized_expression" {
                        match inner.named_child(0) {
                            Some(n) => inner = n,
                            None => break,
                        }
                    }
                    let text = ast_utils::get_node_text_owned(&inner, source);
                    text == "true" || text.parse::<i64>().is_ok_and(|v| v != 0)
                })
                .unwrap_or(false),
            _ => false,
        }
    }

    /// Whether a loop body's last statement leaves the function -- a
    /// `return`, a `goto`, a noreturn call, an `if`/`else` whose arms both
    /// do. A `break` reaches the code after the loop and a `continue` the
    /// condition, so neither counts; both recorded their state when walked.
    fn loop_body_leaves_function(&self, body: &Node, source: &str) -> bool {
        let last = if body.kind() == "compound_statement" {
            Self::last_statement_of(body)
        } else {
            Some(*body)
        };
        match last {
            Some(l) if matches!(l.kind(), "break_statement" | "continue_statement") => false,
            Some(l) => self.statement_cannot_fall_through(&l, source),
            None => false,
        }
    }

    fn exit_loop(
        &mut self,
        loop_node: &Node,
        array_pattern: Option<LoopArrayPattern>,
        pre: &LoopExitState,
        source: &str,
    ) {
        self.merge_loop_exits(loop_node, pre, source);
        if let Some((alloc_info, free_info, loop_condition)) = array_pattern {
            if let Some((array_base, site)) = alloc_info {
                if let Some(cond) = &loop_condition {
                    let (outlives, released) = self.loop_array_ownership(loop_node, source);
                    let entry = self.loop_array_patterns.entry(array_base).or_default();
                    entry.alloc = Some((cond.clone(), site));
                    entry.outlives_function |= outlives;
                    entry.elements_released |= released;
                }
            }
            if let Some((array_base, _)) = free_info {
                if let Some(cond) = &loop_condition {
                    let entry = self.loop_array_patterns.entry(array_base).or_default();
                    entry.free_cond = Some(cond.clone());
                }
            }
        }
        self.loop_depth -= 1;
        if self.loop_depth == 0 {
            self.in_loop = false;
        }
    }

    /// Merge post-then/post-else state back onto `analyzer` after an `if`,
    /// per which branch(es) cannot fall through, and report conditional
    /// leaks when neither leaves and both branches exist.
    #[allow(clippy::too_many_arguments)]
    fn finish_if(
        analyzer: &mut Self,
        if_node: &Node,
        saved_state: &LeakBranchState,
        saved_allocated: &HashMap<String, AllocInfo>,
        true_leaves: bool,
        else_leaves: bool,
        true_state: &LeakBranchState,
        else_state: &LeakBranchState,
        else_clause_present: bool,
    ) {
        if true_leaves && !else_leaves {
            else_state.restore(analyzer);
        } else if else_leaves && !true_leaves {
            true_state.restore(analyzer);
        } else if else_clause_present {
            if !true_leaves {
                analyzer.report_conditional_leaks(
                    if_node,
                    saved_allocated,
                    &saved_state.null_variables,
                    &true_state.freed_memory,
                    &else_state.freed_memory,
                    &else_state.null_variables,
                );
            }
            // Both arms reach the code below, or neither does. When neither
            // does, nothing below is reachable and what continues only has
            // to keep the end-of-function sweep honest: restoring the
            // pre-`if` freed set there -- what this did until an earlier fix --
            // reported `p = malloc(n); if (c) { free(p); return 1; } else {
            // free(p); return 0; }` as never freed, because the sweep saw
            // the allocation and neither arm's free. The union of the two
            // arms' freed sets is the record that is wrong on no path
            // anyone can still be on.
            let mut merged = true_state.freed_memory.clone();
            for (k, v) in else_state.freed_memory.clone() {
                merged.entry(k).or_insert(v);
            }
            analyzer.freed_memory = merged;
            analyzer.unaccusable_frees = merge_unaccusable(&[
                (&true_state.freed_memory, &true_state.unaccusable_frees),
                (&else_state.freed_memory, &else_state.unaccusable_frees),
            ]);
            let mut maybe = true_state.maybe_freed.clone();
            for (k, v) in else_state.maybe_freed.clone() {
                maybe.entry(k).or_insert(v);
            }
            analyzer.maybe_freed = maybe;
        }
        // else: no else clause - just keep current (true-branch) state
    }

    /// Inline body of the original `process_statement`'s `init_declarator`
    /// branch — allocation bookkeeping only, never recurses.
    fn process_init_declarator_child(&mut self, child: &Node, source: &str) {
        if let Some(declarator) = child.child_by_field_name("declarator") {
            let var_name = self.get_variable_name(&declarator, source);

            // A declaration introduces a NEW object, so every fact this rule
            // holds about the one the name used to denote stops applying --
            // the same reasoning `rebind_name` states for an assignment, and
            // stronger here, because a declaration cannot be the pointer it
            // shadows. This state is keyed by name with no scope attached, so
            // without the reset a sibling block's `char *zSql = ...` inherited
            // the previous block's freed mark and its `sqlite3_free(zSql)`
            // read as a double free (sqlite mptest.c:1192). Only
            // the three shapes handled below used to clear anything, and only
            // by overwriting the allocation record, so an initializer that is
            // not a recognised allocator -- `sqlite3_mprintf` is not one --
            // left every stale fact in place.
            //
            // A declaration introduces a NEW object, so a freed mark left
            // over from the one the name used to denote does not apply to it.
            // This state is keyed by name with no scope attached, so without
            // the reset a sibling block's `char *zSql = ...` inherited the
            // previous block's mark and its `sqlite3_free(zSql)` read as a
            // double free (sqlite mptest.c:1192). Only three
            // initializer shapes were handled below, and only by overwriting
            // the allocation record, so an initializer that is not a
            // recognised allocator -- `sqlite3_mprintf` is not one -- left
            // the mark in place.
            //
            // GATED ON THERE BEING A MARK, and the allocation record goes
            // with it, because the two are one fact: the record says which
            // block, the mark says it died. Each half alone was measured
            // wrong across the 12 corpora. Clearing the mark and keeping the
            // record leaves a dead block looking merely allocated, so the
            // end-of-function sweep reports it leaked -- curl's
            // tool_findfile.c `home` and hostap's ieee802_11.c `pub` gained
            // leak reports that way. Clearing the record unconditionally,
            // for a name that carries no mark at all, reaches declarations
            // this defect is not about and cost valkey's raxRemove two more
            // sites of the pre-existing false `h` leak (rax.c:1055 and :1211
            // beside the :1166 the base already reported).
            //
            // The old block is not re-filed under a `name@line:column` alias
            // the way `rebind_name` would: the walk has no scopes, so an
            // OUTER allocation still live past the inner block would be
            // re-filed as leaked at the inner declaration although the outer
            // `free` releases it. Dropping the record can only withhold a
            // leak report, the safe direction for an accusation this rule
            // cannot scope precisely.
            if self.freed_memory.contains_key(&var_name) || self.maybe_freed.contains_key(&var_name)
            {
                self.freed_memory.remove(&var_name);
                self.maybe_freed.remove(&var_name);
                self.unaccusable_frees.remove(&var_name);
                self.allocated_memory.remove(&var_name);
            }

            if let Some(value) = child.child_by_field_name("value") {
                if self.is_allocation_call(&value, source) {
                    let pos = value.start_position();
                    let alloc_type = self.get_allocation_type(&value, source);

                    // Special handling for realloc: track relationship for later
                    if self.reallocates(&alloc_type, site_of(&value, source)) {
                        self.handle_realloc_in_decl(&var_name, &value, source);
                    }

                    let tracked = self.track_allocation(
                        var_name.clone(),
                        AllocInfo {
                            line: pos.row + 1,
                            column: pos.column + 1,
                            alloc_type: alloc_type.clone(),
                            static_holder: Self::static_holder_of(&var_name, &value, source),
                        },
                    );
                    // If signal handler has been registered, warn about potential leak
                    if tracked && self.signal_registered {
                        self.leak_violations.push(RuleViolation {
                            rule_id: "MEM31-C".to_string(),
                            severity: Severity::High,
                            message: format!(
                                "Potential memory leak: '{}' allocated with '{}' may not be freed if signal handler terminates the program",
                                var_name, alloc_type
                            ),
                            file_path: String::new(),
                            line: pos.row + 1,
                            column: pos.column + 1,
                            suggestion: Some(format!(
                                "Allocate '{}' before registering signal handlers, or ensure cleanup in signal handler",
                                var_name
                            )),
                            ..Default::default()
                        });
                    }
                } else if value.kind() == "call_expression" || value.kind() == "field_expression" {
                    // an earlier fix: `struct foo *dev = lookup(...);` in
                    // combined declaration+initializer form -- same
                    // borrowed-handle reasoning as the plain-assignment
                    // catch-all in process_assignment, just not reachable
                    // through that path for this syntax shape.
                    self.borrowed_locals.insert(var_name);
                }
            }
        }
    }

    /// A goto can bypass cleanup code; report leaks for allocations that aren't
    /// freed at the target label.
    fn analyze_goto(&mut self, node: &Node, source: &str) {
        // First, find the target label
        let target_label = goto_target(node, source).unwrap_or_default();

        self.record_goto_entry_state(&target_label, node);

        // Get what variables are freed at the target label
        let label_freed_vars = self
            .label_frees_for(&target_label, node.start_byte())
            .cloned();

        let label_overwrites = self
            .label_overwrites
            .get(&target_label)
            .and_then(|blocks| {
                blocks
                    .iter()
                    .find(|(at, _)| !self.arms.exclusive(node.start_byte(), *at))
            })
            .map(|(_, overwrites)| overwrites);
        let function = query::find_ancestor(*node, |a| a.kind() == "function_definition");

        let goto_pos = node.start_position();
        let mut leaking = Vec::new();
        for (var_name, alloc_info) in &self.allocated_memory {
            // A block held in a member of a file-scope object outlives the
            // return only while that holder keeps it: a cleanup block that
            // clears the holder (`memset(&table[i], 0, ...)`) drops the
            // only pointer to it.
            let holder_cleared = label_overwrites.is_some_and(|overwrites| {
                overwrites.iter().any(|overwrite| {
                    Self::clears_static_holder(
                        overwrite,
                        var_name,
                        alloc_info,
                        function.as_ref(),
                        source,
                    )
                })
            });
            if self.escaped_memory.contains(var_name)
                || self.freed_memory.contains_key(var_name)
                || self.null_variables.contains(var_name)
                || (self.held_by_static(var_name, alloc_info) && !holder_cleared)
                || self.empty_on_entry.contains(var_name)
                || var_name.contains('@')
            {
                continue;
            }

            // Check if this variable is freed at the target label
            // Also check for field expression variants (e.g., bundle->data matches bundle)
            // and other names for the same block: a cleanup label that frees
            // `buf` also releases the `eth = (struct ether_header *) buf`
            // the body reads it through.
            let aliases = self.block_aliases_of(var_name);
            let is_freed_at_label = label_freed_vars.as_ref().is_some_and(|freed| {
                freed.contains(var_name)
                    || aliases.iter().any(|a| freed.contains(a))
                    || freed.iter().any(|f| {
                        // Check if var_name is a field and its container is freed
                        if let Some(base) = var_name.split("->").next() {
                            f == base
                        } else {
                            false
                        }
                    })
            });

            if is_freed_at_label {
                continue; // This variable is properly cleaned up at the label
            }
            leaking.push((var_name, alloc_info));
        }
        for (var_name, alloc_info) in self.one_name_per_block(leaking) {
            self.leak_violations.push(RuleViolation {
                rule_id: "MEM31-C".to_string(),
                severity: Severity::High,
                message: format!(
                    "Potential memory leak: '{}' allocated with '{}' may not be freed due to goto",
                    var_name, alloc_info.alloc_type
                ),
                file_path: String::new(),
                line: goto_pos.row + 1,
                column: goto_pos.column + 1,
                suggestion: Some(format!(
                    "Ensure '{}' is freed before this goto or at the target label",
                    var_name
                )),
                ..Default::default()
            });
        }
    }

    /// When neither `if` branch returns, report allocations freed in the true branch
    /// but not the else branch (and not nulled there) as conditional leaks.
    #[allow(clippy::too_many_arguments)]
    fn report_conditional_leaks(
        &mut self,
        node: &Node,
        saved_allocated: &HashMap<String, AllocInfo>,
        saved_null: &HashSet<String>,
        true_freed: &HashMap<String, (usize, usize)>,
        else_freed: &HashMap<String, (usize, usize)>,
        else_null: &HashSet<String>,
    ) {
        let if_pos = node.start_position();
        for (var_name, alloc_info) in saved_allocated {
            // Skip variables that shouldn't be checked
            if self.escaped_memory.contains(var_name)
                || saved_null.contains(var_name)
                || self.held_by_static(var_name, alloc_info)
                || var_name.contains('@')
            {
                continue;
            }

            let freed_in_true = true_freed.contains_key(var_name);
            let freed_in_else = else_freed.contains_key(var_name);
            let null_in_else = else_null.contains(var_name);

            // Report leak only if freed in true but not else, and not null in else
            if freed_in_true && !freed_in_else && !null_in_else {
                self.leak_violations.push(RuleViolation {
                    rule_id: "MEM31-C".to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Conditional memory leak: '{}' allocated with '{}' is only freed in one branch",
                        var_name, alloc_info.alloc_type
                    ),
                    file_path: String::new(),
                    line: if_pos.row + 1,
                    column: if_pos.column + 1,
                    suggestion: Some(format!("Ensure '{}' is freed in both branches", var_name)),
                    ..Default::default()
                });
            }
        }
    }

    /// Handle realloc when used in a declaration - tracks the relationship for later analysis
    fn handle_realloc_in_decl(&mut self, result_var: &str, call_node: &Node, source: &str) {
        // Handle cast expressions
        let actual_call = if call_node.kind() == "cast_expression" {
            call_node.child_by_field_name("value")
        } else {
            Some(*call_node)
        };

        if let Some(call) = actual_call {
            if call.kind() == "call_expression" {
                if let Some(arguments) = call.child_by_field_name("arguments") {
                    for arg in arguments.child_nodes() {
                        if arg.kind() != "," && arg.kind() != "(" && arg.kind() != ")" {
                            // First argument to realloc is the old pointer
                            if arg.kind() == "identifier" {
                                let old_ptr = ast_utils::get_node_text_owned(&arg, source);
                                // Track: result_var was assigned from realloc(old_ptr)
                                self.realloc_relations
                                    .insert(result_var.to_string(), old_ptr);
                            }
                            break; // Only process first argument
                        }
                    }
                }
            }
        }
    }

    /// Walk down an lvalue expression (the target of a struct-field or
    /// array-element assignment) to find its root identifier, following
    /// `field_expression` -> `argument`, `subscript_expression` -> `argument`,
    /// `parenthesized_expression` unwrapping, and unary `*` dereference.
    /// Returns `(root_name, saw_deref)` where `saw_deref` is true if a `*`
    /// dereference or `[]` subscript was crossed en route to the root:
    /// distinguishes `cfg->field` — direct borrowed-struct-parameter
    /// access — from `(*out)->field` — an out-parameter pattern that may
    /// point at a struct this function itself just allocated).
    fn root_identifier_of_lvalue(&self, node: &Node, source: &str) -> Option<(String, bool)> {
        let mut current = *node;
        let mut saw_deref = false;
        loop {
            match current.kind() {
                "identifier" => {
                    return Some((ast_utils::get_node_text_owned(&current, source), saw_deref));
                }
                "field_expression" => {
                    current = current.child_by_field_name("argument")?;
                }
                "subscript_expression" => {
                    saw_deref = true;
                    current = current.child_by_field_name("argument")?;
                }
                "pointer_expression" => {
                    // `*p` and `&p` both parse as `pointer_expression` in
                    // this tree-sitter-c grammar (see points_to.rs), but
                    // `&p` can never appear as (part of) an lvalue chain --
                    // only `*p` can be assigned through -- so any
                    // pointer_expression reached while walking an
                    // assignment's LHS here is unambiguously a dereference.
                    saw_deref = true;
                    current = current.child_by_field_name("argument")?;
                }
                "parenthesized_expression" => {
                    current = current.named_child(0)?;
                }
                "unary_expression" => {
                    let op = current
                        .child_by_field_name("operator")
                        .map(|o| ast_utils::get_node_text_owned(&o, source))
                        .unwrap_or_default();
                    if op != "*" {
                        return None;
                    }
                    saw_deref = true;
                    current = current.child_by_field_name("argument")?;
                }
                _ => return None,
            }
        }
    }

    /// Is `left` (a struct-field/array-element lvalue) a leak candidate this
    /// function should be held responsible for, or does it reach into a
    /// caller-owned/borrowed struct via a bare function parameter, or a
    /// LOCAL that merely holds a reference to a longer-lived
    /// object this function never allocated?
    ///
    /// A parameter's struct is only "owned" by this function if the
    /// parameter itself was used as an out-parameter that this function
    /// freshly allocated into (`*param = malloc(...)`); a plain
    /// `param->field = alloc()` is always borrowed.
    ///
    /// A LOCAL's struct is owned unless `root` is a `borrowed_locals` entry
    /// -- bound to whatever an unrecognized call or field/subscript read
    /// handed back, not a fresh allocation THIS function made. Assuming
    /// ownership just because `root` isn't a parameter was wrong: `dev =
    /// p2p_create_device(p2p, addr)` (hostap) and `ftpc =
    /// Curl_conn_meta_get(data->conn, ...)` (curl) both bind a local to a
    /// handle obtained from a lookup/registry accessor, not a fresh
    /// allocation -- the object outlives this function, owned and
    /// eventually freed by whatever container the accessor reached into (a
    /// peer-device list, a connection's per-protocol metadata store).
    /// `field = alloc()` written through such a handle is a legitimate
    /// update to a longer-lived object, not this function's own
    /// responsibility to free before it returns. A plain local declared
    /// with no initializing call at all (`data_container_t container;`)
    /// is never in `borrowed_locals`, so it stays owned, same as before.
    fn is_this_function_owned_field_target(&self, left: &Node, source: &str) -> bool {
        let Some((root, saw_deref)) = self.root_identifier_of_lvalue(left, source) else {
            // Couldn't determine a root identifier (unusual lvalue shape) -
            // preserve prior behavior and still track it.
            return true;
        };
        if !self.function_params.contains(&root) {
            return !self.borrowed_locals.contains(&root);
        }
        saw_deref && self.deref_allocated_params.contains(&root)
    }

    /// Track `*param = malloc(...)`-shaped out-parameter allocations: this is
    /// the signal that a struct reached through `param` was freshly
    /// allocated by this function, not borrowed from the caller.
    fn record_deref_allocated_param(&mut self, left: &Node, right: &Node, source: &str) {
        let op = left
            .child_by_field_name("operator")
            .map(|o| ast_utils::get_node_text_owned(&o, source))
            .unwrap_or_default();
        if op != "*" || !self.is_allocation_call(right, source) {
            return;
        }
        let Some(arg) = left.child_by_field_name("argument") else {
            return;
        };
        if arg.kind() != "identifier" {
            return;
        }
        let name = ast_utils::get_node_text_owned(&arg, source);
        if self.function_params.contains(&name) {
            self.deref_allocated_params.insert(name);
        }
    }

    /// A block stored somewhere other than a plain local -- through a
    /// dereference (`*out = p`), into a field (`list->head = p`) or an
    /// element (`slots[i] = p`) -- is now reachable from that place, so this
    /// function is no longer the only owner and the walk must not report it
    /// leaked at a later return.
    ///
    /// The dereference form is the out-parameter idiom -- hostap's
    /// `*publ = pubkey; *priv = privkey; return dh;` -- and until this the
    /// walk did not read it as an escape at all: `*out = malloc(...)` was
    /// recorded for `record_deref_allocated_param`, and `*out = local` was
    /// dropped on the floor. Most functions of that shape never showed the
    /// resulting leak because the `if (!p) goto err;` guarding every such
    /// pointer left `p` in `null_variables` for the rest of the function
    /// (see `branch_cannot_fall_through`), which is the wrong reason to be right.
    ///
    /// The right-hand side is read through parentheses and casts:
    /// `head->next = (struct node *) p` hands over the same block.
    fn escape_stored_block(&mut self, left: &Node, right: &Node, source: &str) {
        if left.kind() != "field_expression"
            && left.kind() != "subscript_expression"
            && left
                .child_by_field_name("operator")
                .map(|o| ast_utils::get_node_text(&o, source))
                != Some("*")
        {
            return;
        }
        let Some((stored, false)) = released_argument_name(*right, source) else {
            return;
        };
        if names_one_object(&stored) && self.allocated_memory.contains_key(&stored) {
            self.mark_escaped_with_aliases(&stored);
        }
    }

    /// A fresh allocation into `name` ends what a success test said about it:
    /// after `if (p) { free(p); goto out; } p = malloc(n); return 1;` the
    /// name holds the new block at the return, and the mark the test left
    /// would hide its leak. Marks from anywhere else are left alone.
    fn clear_success_test_mark(&mut self, name: &str) {
        if self.success_test_marks.remove(name) {
            self.null_variables.remove(name);
        }
    }

    fn process_assignment(&mut self, node: &Node, source: &str) {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            // `*out = malloc(...)` parses as "pointer_expression" in this
            // tree-sitter-c grammar, not "unary_expression" -- without this
            // arm, record_deref_allocated_param's out-parameter tracking
            // never fired for the real dereference-assignment
            // pattern it exists to detect.
            if matches!(left.kind(), "unary_expression" | "pointer_expression") {
                self.record_deref_allocated_param(&left, &right, source);
                self.escape_stored_block(&left, &right, source);
                return;
            }

            // Handle field expressions on the left - track allocation if RHS is allocation
            // e.g., data->text = malloc(100) or array[i] = malloc(50)
            if left.kind() == "field_expression" || left.kind() == "subscript_expression" {
                // A field is tracked under its full spelling, and the same
                // rule that clears a bare name's freed mark on reassignment
                // (the identifier arm below) applies: whatever `name->f`
                // holds after `name->f = ...`, it is not the block that was
                // freed under it. hostap's x509v3.c does `os_free(name->
                // alt_email); name->alt_email = os_zalloc(len + 1);` and
                // then frees it again on a later error path, which read as
                // a double free for as long as the mark survived. And
                // `free(oid.p); oid.p = NULL;` (mbedtls x509_create.c) leaves
                // nothing under the name to report at the next return, so
                // the freed block's tracking goes with the mark.
                if is_plain_assignment(node, source) {
                    let key = ast_utils::get_node_text_owned(&left, source);
                    let was_freed = self.freed_memory.remove(&key).is_some();
                    self.maybe_freed.remove(&key);
                    let is_null = right.kind() == "null"
                        || ast_utils::get_node_text_owned(&right, source) == "NULL";
                    if was_freed && is_null {
                        self.allocated_memory.remove(&key);
                    }
                }
                // If right side is an allocation, track it with the full expression as key
                if self.is_allocation_call(&right, source) {
                    if !self.is_this_function_owned_field_target(&left, source) {
                        return;
                    }
                    let var_name = ast_utils::get_node_text_owned(&left, source);
                    let guard_name = self
                        .root_identifier_of_lvalue(&left, source)
                        .map(|(root, _)| root)
                        .unwrap_or_else(|| var_name.clone());
                    let pos = right.start_position();
                    let alloc_type = self.get_allocation_type(&right, source);
                    self.clear_success_test_mark(&var_name);
                    let static_holder = Self::static_holder_of(&var_name, &right, source);
                    self.track_allocation_guarded(
                        var_name,
                        guard_name,
                        AllocInfo {
                            line: pos.row + 1,
                            column: pos.column + 1,
                            alloc_type,
                            static_holder,
                        },
                    );
                } else {
                    // If right side is an allocated variable, mark it as escaped
                    // e.g., list->head = new_node (new_node escapes)
                    self.escape_stored_block(&left, &right, source);
                }
                return;
            }

            // Handle identifiers for allocation tracking
            let var_name = if left.kind() == "identifier" {
                ast_utils::get_node_text_owned(&left, source)
            } else {
                return;
            };

            // Whatever the name held on the way into the label above, it
            // holds this value now.
            self.label_entry_aliases.remove(&var_name);
            self.empty_on_entry.remove(&var_name);

            // Check if this variable was previously allocated
            let was_allocated = self.allocated_memory.contains_key(&var_name);

            // The name a plain pointer-to-pointer assignment copies from, with
            // casts and parentheses peeled off. A chained assignment's value
            // is what its inner assignment stored: `first = last = key`
            // binds `last` to `key`'s block first, then copies from `last`,
            // so every name in the chain aliases the block. Only a chain
            // that ends in a name is bound this way; one that ends in an
            // allocation binds no name, as before.
            // Any other inner assignment (`a = b = NULL`) is read as before.
            let value = init_state::strip_arg_casts(&right);
            let aliased_identifier = if Self::chain_ends_in_name(&value, source) {
                self.process_assignment(&value, source);
                init_state::strip_arg_casts(&tested_operand(value))
            } else {
                value
            };

            // Check if assigning result of allocation
            if self.is_allocation_call(&right, source) {
                // If the variable was already allocated and not freed, it's a leak
                // -- unless the allocating call is the thing that released it.
                // `p = realloc(p, n)` and its wrappers consume the old block and
                // hand back a new one, so the old allocation never leaks.
                // Nor is there a block to lose when the name is known NULL:
                // `p = getenv_dup(a); if (!p) p = getenv_dup(b);` is the
                // fallback idiom, and the first call is tracked as an
                // allocation whether or not it produced one, so re-filing
                // it reported curl's `detect_proxy` leaking six blocks that
                // the `!proxy` guard says never existed.
                if was_allocated
                    && !self.freed_memory.contains_key(&var_name)
                    && !self.null_variables.contains(&var_name)
                    && !self.escaped_memory.contains(&var_name)
                    && !self.call_releases_var(&right, source, &var_name)
                {
                    // The old allocation is now leaked - we need to create a unique identifier for it
                    // Since we can't track the old allocation separately, we'll generate a violation now
                    if let Some(old_alloc) = self.allocated_memory.get(&var_name) {
                        // We'll mark this as leaked by creating a unique name for the old allocation
                        let leaked_name =
                            format!("{}@{}:{}", var_name, old_alloc.line, old_alloc.column);
                        self.allocated_memory.insert(leaked_name, old_alloc.clone());
                    }
                }

                // New allocation clears freed status (variable now points to valid memory)
                self.freed_memory.remove(&var_name);
                self.maybe_freed.remove(&var_name);
                // ... and escaped status: whatever the name handed away, this
                // block is a fresh one the function owns again.
                self.escaped_memory.remove(&var_name);
                // ... and borrowed status: a fresh allocation IS this
                // function's own, whatever this name held before.
                self.borrowed_locals.remove(&var_name);
                self.clear_success_test_mark(&var_name);

                let pos = right.start_position();
                let alloc_type = self.get_allocation_type(&right, source);
                self.track_allocation(
                    var_name.clone(),
                    AllocInfo {
                        line: pos.row + 1,
                        column: pos.column + 1,
                        alloc_type,
                        static_holder: Self::static_holder_of(&var_name, &right, source),
                    },
                );
            } else if aliased_identifier.kind() == "identifier" {
                // Check if assigning allocated pointer to another variable.
                // Casts and parentheses are transparent: `o = (PACKET_OID_DATA
                // *) buf` binds `o` to the same block as `buf`, and reading it
                // as an opaque right-hand side left `o` holding whatever
                // allocation record it had before while the free of `buf` was
                // credited only to `buf`.
                let right_var = ast_utils::get_node_text_owned(&aliased_identifier, source);

                // Assignment of one pointer to another clears the freed status
                // (e.g., buffer = temp after realloc)
                self.freed_memory.remove(&var_name);
                self.maybe_freed.remove(&var_name);

                if self.allocated_memory.contains_key(&right_var) {
                    // Transfer ownership
                    if let Some(alloc_info) = self.allocated_memory.get(&right_var).cloned() {
                        // The record's `static_holder` speaks for
                        // `right_var`; the copy's is the declaration this
                        // store into `var_name` resolves to.
                        let alloc_info = AllocInfo {
                            static_holder: Self::static_holder_of(&var_name, &right, source),
                            ..alloc_info
                        };
                        let at = node.start_position();
                        self.record_points
                            .entry(var_name.clone())
                            .or_default()
                            .push((
                                (at.row + 1, at.column + 1),
                                (alloc_info.line, alloc_info.column),
                            ));
                        self.allocated_memory.insert(var_name, alloc_info);
                        // The original variable still holds the allocation until freed
                    }
                }
            } else if right.kind() == "null"
                || ast_utils::get_node_text_owned(&right, source) == "NULL"
            {
                // The name now holds NULL, not an allocation. A later
                // `free(p)` is `free(NULL)`, which does nothing, so it is
                // neither a double free nor a leak site -- `free(p); p =
                // NULL;` is the idiom this rule's own suggestion recommends,
                // and it read as a double free at the next `if (p) free(p);`
                // for as long as the freed mark survived the assignment.
                self.rebind_name(&var_name, was_allocated, true);
                self.null_variables.insert(var_name);
            } else if is_plain_assignment(node, source) {
                // Any other right-hand side: an allocator wrapper this rule
                // does not recognize (`login = curlx_strdup(tok)`), a field
                // read (`writer = data->req.writer_stack`), a subscript. Only
                // the three shapes above used to clear the freed mark, so
                // `free(p); p = wrapper(); free(p);` reported a double free
                // whenever the wrapper missed `is_allocation_call`. curl's
                // `curlx_strdup` misses it by an underscore (the heuristic
                // tests a `_dup` suffix) and is a macro, so no summary can
                // rescue it either -- clearing on the assignment itself is
                // the property that actually holds, rather than one more
                // name. Compound assignment is excluded: `p += n` adjusts the
                // pointer that was freed rather than replacing it.
                //
                // The old block is NOT re-filed as leaked here, unlike the
                // NULL case: `p = NULL` provably drops it, whereas an opaque
                // right-hand side may well have consumed it -- `tmp =
                // os_realloc_array(tmp, n)` is the common shape, and re-filing
                // reported the reallocated block as a leak at the line that
                // grew it. Whether a reassignment through an unreadable callee
                // leaks belongs to the ownership-escape work, not here.
                self.freed_memory.remove(&var_name);
                self.maybe_freed.remove(&var_name);
                // an earlier fix: this name now holds whatever the unreadable
                // right-hand side handed back -- a lookup/registry accessor
                // (`dev = p2p_create_device(...)`) or a field/subscript read
                // (`writer = data->req.writer_stack`) reaches a longer-lived
                // object this function did not itself allocate, so a later
                // `local->field = alloc()` through it is not this
                // function's leak to report.
                self.borrowed_locals.insert(var_name);
            }
        }
    }

    /// Whether `node` is a plain assignment to a name whose value, through
    /// any further plain assignments, casts and parentheses, is a name:
    /// `last = key` and `mid = last = key`, but not `last = malloc(n)`.
    fn chain_ends_in_name(node: &Node, source: &str) -> bool {
        let mut current = *node;
        loop {
            if current.kind() != "assignment_expression" || !is_plain_assignment(&current, source) {
                return false;
            }
            if current
                .child_by_field_name("left")
                .is_none_or(|left| left.kind() != "identifier")
            {
                return false;
            }
            let Some(right) = current.child_by_field_name("right") else {
                return false;
            };
            let right = init_state::strip_arg_casts(&right);
            match right.kind() {
                "identifier" => return true,
                "assignment_expression" => current = right,
                _ => return false,
            }
        }
    }

    /// The name is being given a new value, so every fact this rule holds
    /// about the pointer it used to hold stops applying to the name: whatever
    /// it holds now, it is not the block that was allocated or freed under
    /// it. An allocation the name still owned is re-filed under its
    /// `name@line:column` alias when `refile_leak` says the old block is
    /// provably dropped rather than possibly consumed by whatever produced
    /// the new value, so the end-of-function sweep still reports it.
    ///
    /// "Still owned" excludes a block that has escaped. `field = p; p =
    /// NULL;` is the ownership-transfer idiom -- store, then disown the
    /// local -- and re-filing `p` there reported the transfer itself as the
    /// leak (mbedtls ssl_tls.c's `peer_cert = chain; chain = NULL;`).
    /// `detect_leaks` skips escaped names, but the `name@line:column` alias
    /// is not one of them, so the exclusion has to happen here.
    fn rebind_name(&mut self, var_name: &str, was_allocated: bool, refile_leak: bool) {
        if refile_leak
            && was_allocated
            && !self.freed_memory.contains_key(var_name)
            && !self.escaped_memory.contains(var_name)
        {
            if let Some(old_alloc) = self.allocated_memory.get(var_name).cloned() {
                let leaked_name = format!("{}@{}:{}", var_name, old_alloc.line, old_alloc.column);
                self.allocated_memory.insert(leaked_name, old_alloc);
            }
        }
        self.allocated_memory.remove(var_name);
        self.freed_memory.remove(var_name);
        self.maybe_freed.remove(var_name);
        self.escaped_memory.remove(var_name);
    }

    fn process_call(&mut self, node: &Node, source: &str) {
        let Some(mut function) = node.child_by_field_name("function") else {
            return;
        };
        // `(exit)(1)` calls `exit`: the parentheses only keep a function-like
        // macro of that name from expanding.
        while function.kind() == "parenthesized_expression" {
            match function.named_child(0) {
                Some(inner) => function = inner,
                None => return,
            }
        }
        let func_name = self.callee_name(&function, source);

        // Check for signal() registration - may lead to async termination
        if func_name == "signal" {
            self.signal_registered = true;
        }

        // Check for termination calls that leak memory. The call must reach
        // the library's function: a pointer or parameter spelled like one, or
        // this file's own definition of the name, returns like any call, and
        // naming it as `exit()` would report a termination that is not there
        // (ADR-0005, ADR-0006). That holds through a macro alias too
        // (`#define bail exit`): the alias expands to whatever `exit` names
        // in this file.
        if matches!(
            func_name.as_str(),
            "abort" | "exit" | "_Exit" | "_exit" | "quick_exit" | "longjmp" | "siglongjmp"
        ) {
            let spelled_itself = crate::analyze::noreturn::callee_spelling(node, source)
                .is_some_and(|(_, spelled)| spelled == func_name);
            let reaches_library = if !spelled_itself {
                let mut root = *node;
                while let Some(parent) = root.parent() {
                    root = parent;
                }
                !crate::analyze::noreturn::library_names_redefined(&root, source)
                    .contains(&func_name)
            } else if func_name == "siglongjmp" {
                crate::analyze::noreturn::called_function_name(node, source).is_some()
            } else {
                crate::analyze::noreturn::calls_stdlib_noreturn(node, source, None)
            };
            if reaches_library {
                self.report_termination_leaks(node, &func_name);
                return;
            }
        }

        self.process_rebinding_macro(node, source, &func_name);

        // A function-like macro whose body frees an argument is a free by
        // what it expands to, whatever it is called. `free` and `realloc`
        // keep their own handlers even where a project redefines them as
        // macros (valkey's `#define free(ptr) je_free(ptr)`).
        if !matches!(func_name.as_str(), "free" | "realloc")
            && call_roles::frees_argument(&func_name).is_none()
            && !call_roles::is_realloc_like(&func_name)
            && self.process_freeing_macro(node, source, &func_name)
        {
            return;
        }

        let reallocates = self.reallocates(&func_name, site_of(node, source));

        // A function whose body was seen to release what it is handed. One
        // that follows realloc's contract is `process_realloc_call`'s: its
        // release of the old block happens only when it succeeds.
        if call_roles::frees_argument(&func_name).is_none()
            && !reallocates
            && self.summary_proves_release(&func_name, site_of(node, source))
        {
            self.process_summarized_deallocator(node, source, &func_name);
        }

        if func_name == "free" {
            self.process_free_call(node, source, None);
        } else if let Some(k) = call_roles::frees_argument(&func_name) {
            // A declared deallocator frees the argument its declaration
            // names, as `free` frees its one: proof, not a name guess.
            self.process_free_call(node, source, Some(k));
        } else if reallocates {
            let spelled = node
                .child_by_field_name("function")
                .map(|f| ast_utils::get_node_text(&f, source))
                .unwrap_or_default();
            let in_one_build = self
                .realloc_in_one_build
                .is_some_and(|names| names.contains(spelled));
            self.process_realloc_call(node, source, in_one_build);
        } else {
            self.process_library_close(node, source, &func_name);
            self.note_deallocator_candidate(node, source, &func_name);
            self.process_freeing_callee(node, source, &func_name);
            self.process_storing_callee(node, source, &func_name);
            self.process_reobtaining_callee(node, source, &func_name);
        }
    }

    /// The library's `close` releases the descriptor it is handed. A
    /// descriptor reaches the allocation records from an acquirer such as
    /// `epoll_create`, under a field or element it was stored in, and only a
    /// record from one of those is released: `close(p)` on a `malloc` block
    /// frees nothing, whatever `close` is here. It is no deallocator, so a
    /// second `close` is not read as a double free. A `close` the project
    /// defines is read by its summary instead, and neither a macro of that
    /// name nor an object such as a function pointer is this call.
    fn process_library_close(&mut self, node: &Node, source: &str, func_name: &str) {
        if func_name != "close" {
            return;
        }
        let Some((name, false)) = Self::call_args(*node)
            .next()
            .and_then(|arg| released_argument_name(arg, source))
        else {
            return;
        };
        let holds_descriptor = self
            .allocated_memory
            .get(&name)
            .is_some_and(|record| call_roles::is_descriptor_acquirer(&record.alloc_type));
        if !holds_descriptor || !names_one_object(&name) || self.freed_memory.contains_key(&name) {
            return;
        }
        let Some(function) = node.child_by_field_name("function") else {
            return;
        };
        if function.kind() != "identifier"
            || ast_utils::get_node_text(&function, source) != func_name
            || self.function_macros.contains_key(func_name)
            || self.macro_aliases.contains_key(func_name)
            || self.conditional_macros.contains(func_name)
            || self.close_is_defined_macro.map_or_else(
                || ast_utils::is_defined_macro_name(func_name, source),
                |cell| *cell.get_or_init(|| ast_utils::is_defined_macro_name(func_name, source)),
            )
            || self.summary_at(func_name, site_of(node, source)).is_some()
            || self.close_names_object(&function, func_name, source)
        {
            return;
        }
        let pos = node.start_position();
        self.mark_freed_with_aliases(&name, (pos.row + 1, pos.column + 1));
    }

    /// Whether the identifier `function`, the callee of a `close` call,
    /// resolves to an object such as a function pointer.
    ///
    /// Resolving it walks every declaration in scope before the call, file
    /// scope included, so doing that at every call was quadratic in a file
    /// of many functions or a function of many closes. Only a declaration
    /// can make the name an object, so where the name is spelled nowhere but
    /// as a callee, the answer is shared: across the file when it is not
    /// even declared there except by a prototype, else across the function,
    /// from its first call.
    fn close_names_object(&self, function: &Node, func_name: &str, source: &str) -> bool {
        let resolve = || {
            ast_utils::resolve_identifier_declarator(function, func_name, source)
                .is_some_and(|(_, declarator)| expr_type::declarator_shape(&declarator) != "(")
        };
        let callee = |id: &Node| {
            id.parent().is_some_and(|parent| {
                parent.kind() == "call_expression"
                    && parent.child_by_field_name("function") == Some(*id)
            })
        };
        let prototype_name = |id: &Node| {
            id.parent().is_some_and(|parent| {
                parent.kind() == "function_declarator"
                    && parent.child_by_field_name("declarator") == Some(*id)
                    && parent.parent().is_some_and(|outer| {
                        matches!(outer.kind(), "declaration" | "function_definition")
                    })
            })
        };
        let spelled_only = |scope: Node, allowed: &dyn Fn(&Node) -> bool| {
            query::find_descendants_of_kind(scope, "identifier")
                .into_iter()
                .all(|id| ast_utils::get_node_text(&id, source) != func_name || allowed(&id))
        };
        if let Some(cell) = self.close_never_an_object {
            let mut root = *function;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            if *cell.get_or_init(|| spelled_only(root, &|id| callee(id) || prototype_name(id))) {
                return false;
            }
        }
        let Some(func) = self.current_function else {
            return resolve();
        };
        match *self
            .close_names_object
            .get_or_init(|| spelled_only(func, &callee).then(resolve))
        {
            Some(names_object) => names_object,
            None => resolve(),
        }
    }

    /// A pointer handed to a callee BY ADDRESS may come back naming a
    /// different block, so whatever this function knew about the old one
    /// stops applying to the name.
    ///
    /// `p = alloc()` already clears the freed mark; `f(&p)` did not, because
    /// it is not a rebind in the tree at all -- the name only appears as the
    /// operand of an `&`. So a pointer re-obtained through an output
    /// parameter kept the mark from its previous release and the next free
    /// of it read as a double free: hostap's `ndis_events.c`, where `pObj`
    /// comes back from `IEnumWbemClassObject_Next(..., &pObj, ...)` after an
    /// earlier `_Release`, and curl's `Curl_cwriter_create(&writer, ...)`
    /// after `Curl_cwriter_free` on the previous arm.
    ///
    /// EVIDENCE POLARITY, stated because it is the whole decision. The
    /// consumer is a double-free ACCUSATION, so the safe direction is to
    /// withhold: a callee with NO summary clears the mark. That is the same
    /// "unseen, not nothing" reading `resolve_name_shaped_frees` already
    /// applies to an empty `may_free`, and it is what the external COM calls
    /// at the hostap sites need. The two cases that do NOT clear are both
    /// positive evidence from the callee's own body:
    ///
    ///  - `frees_param_pointees` holds the index: `safe_free(&p)` RELEASES
    ///    the pointee rather than rebinding it, and `process_freeing_callee`
    ///    has just marked it freed. Clearing here would undo that.
    ///  - a summary exists and `modifies_params` does not hold the index:
    ///    the callee was read and found only to read through the pointer.
    ///
    /// The allocation record goes with the mark, and that is deliberate
    /// rather than incidental. Clearing the freed mark alone would leave a
    /// block that was genuinely released sitting in `allocated_memory` with
    /// nothing recording its death, turning a withdrawn double-free
    /// accusation into a fresh LEAK accusation about the same block -- the
    /// direction this change exists to avoid. Forgetting the name settles
    /// both: the old block was freed, so it is not leaked, and the new one
    /// is not this function's allocation unless something else records it.
    fn process_reobtaining_callee(&mut self, node: &Node, source: &str, func_name: &str) {
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return;
        };
        let summary = self.summary_at(func_name, site_of(node, source));

        let mut param_idx = 0usize;
        for arg in arguments.child_nodes() {
            if matches!(arg.kind(), "," | "(" | ")") {
                continue;
            }
            let idx = param_idx;
            param_idx += 1;

            let Some((target, true)) = strip_call_argument(arg) else {
                continue;
            };
            if let Some(summary) = &summary {
                if summary.frees_param_pointees.contains(&idx)
                    || !summary.modifies_params.contains(&idx)
                {
                    continue;
                }
            }
            let var_name = ast_utils::get_node_text_owned(&target, source);
            if !self.freed_memory.contains_key(&var_name)
                && !self.maybe_freed.contains_key(&var_name)
            {
                continue;
            }
            self.freed_memory.remove(&var_name);
            self.maybe_freed.remove(&var_name);
            self.unaccusable_frees.remove(&var_name);
            self.allocated_memory.remove(&var_name);
        }
    }

    /// An `if` condition, which runs before either branch is taken. Its
    /// calls are processed as `process_nested_calls` processes them
    /// anywhere else, and an assignment in it binds what it stores just as
    /// the statement would, so `if ((p = malloc(n)) == NULL) return -1;`
    /// allocates into `p` exactly as `p = malloc(n); if (p == NULL) return
    /// -1;` does. Only the statement arm of `visit` ever reached
    /// `process_assignment`, so a block allocated inside the test was never
    /// tracked, and leaked unreported on every later path.
    ///
    /// An assignment binds only where the statement arm would bind it: in
    /// condition position, through parentheses, casts, `!`, comparisons,
    /// `&&`/`||`, a comma and the arms of `?:`. One nested in a call's
    /// arguments or in another assignment's value is not, since the
    /// statement arm never binds those either: `p = q = malloc(n);` tracks
    /// neither name, and `if ((p = q = malloc(n)) == NULL)` must not track
    /// `q` alone as a block of its own. Their calls are still processed.
    ///
    /// The parts are taken in evaluation order -- the value an assignment
    /// stores before the assignment, the arguments of a call before the call
    /// -- because a later operand can be the one that disposes of the block:
    /// `if ((p = make()) == NULL || !take(p))` hands `p` over after it is
    /// bound. A condition with no assignment in it is processed as it always
    /// was.
    fn process_condition(&mut self, condition: &Node, source: &str) {
        let assigns = !query::find_descendants(*condition, |n| n.kind() == "assignment_expression")
            .is_empty();
        if !assigns {
            self.process_nested_calls(condition, source);
            return;
        }
        enum Step {
            /// Visit a node; `binds` says whether an assignment here is in
            /// condition position.
            Enter { binds: bool },
            /// The value has been processed: bind the assignment.
            Bind,
            /// The arguments have been processed: process the call.
            Call,
        }
        let mut pending = vec![(*condition, Step::Enter { binds: true })];
        while let Some((node, step)) = pending.pop() {
            match step {
                Step::Bind => self.process_assignment(&node, source),
                Step::Call => {
                    let reallocates = node
                        .child_by_field_name("function")
                        .map(|f| self.callee_name(&f, source))
                        .is_some_and(|name| self.reallocates(&name, site_of(&node, source)));
                    if !reallocates {
                        self.process_call(&node, source);
                    }
                }
                Step::Enter { binds } => match node.kind() {
                    "assignment_expression" => {
                        // Same order as the statement arm of `visit`: the
                        // value, then the binding. The left operand is a
                        // place, not a value, and that arm reads no calls in
                        // it either. Nothing in the value binds.
                        if binds {
                            pending.push((node, Step::Bind));
                        }
                        if let Some(right) = node.child_by_field_name("right") {
                            pending.push((right, Step::Enter { binds: false }));
                        }
                    }
                    kind => {
                        let binds = binds && kind != "call_expression";
                        if kind == "call_expression" {
                            pending.push((node, Step::Call));
                        }
                        let mut children: Vec<Node> = node.child_nodes().collect();
                        children.reverse();
                        pending.extend(
                            children
                                .into_iter()
                                .map(|child| (child, Step::Enter { binds })),
                        );
                    }
                },
            }
        }
    }

    /// Process every call inside `expr` that the enclosing construct does not
    /// already account for itself.
    ///
    /// The walk only ever saw a call in STATEMENT position. `visit` hands a
    /// `return_statement` and an `assignment_expression` to their own
    /// handlers without pushing their children, an `init_declarator` is
    /// consumed inline, and `if`/`switch` push frames rather than their
    /// condition -- so anywhere else a call was never processed at all and
    /// every ownership fact its callee carries was dark:
    ///
    /// ```c
    /// release_it(m);            /* frees m -- seen        */
    /// return release_it(m);     /* frees m -- NOT seen    */
    /// rc = release_it(m);       /* frees m -- NOT seen    */
    /// int rc = release_it(m);   /* frees m -- NOT seen    */
    /// if (release_it(m) != 0)   /* frees m -- NOT seen    */
    /// ```
    ///
    /// The tail-call form is not a corner case: it is how hostap writes ~40
    /// of its `return eap_peer_method_register(eap);` registrations, and
    /// `if (!Curl_hash_add2(...))` is curl's own spelling of an insertion
    /// that takes ownership. `for`/`while`/`do` need nothing: they push
    /// their children, so a call in their condition is already reached.
    ///
    /// Only `realloc` (and a callee with its contract, `Self::reallocates`)
    /// is skipped, because the enclosing construct runs its
    /// own handler for the old block and entering `process_realloc_call` on
    /// top of that frees the same pointer twice in the walk's own state.
    /// Allocation calls in general are NOT skipped -- a function can
    /// allocate AND take ownership of an argument in one call, as curl's
    /// `hash_elem_create(key, len, p, dtor)` does.
    fn process_nested_calls(&mut self, expr: &Node, source: &str) {
        let calls: Vec<Node> = query::find_descendants(*expr, |n| n.kind() == "call_expression")
            .into_iter()
            .filter(|call| {
                call.child_by_field_name("function")
                    .map(|f| self.callee_name(&f, source))
                    .is_none_or(|name| !self.reallocates(&name, site_of(call, source)))
            })
            .collect();
        for call in calls {
            self.process_call(&call, source);
        }
    }

    /// Handle a call to a function whose prescan summary says it STORES one
    /// of its parameters somewhere outliving the call -- into a container, a
    /// context with a destructor, or a registry. The block is no longer this
    /// function's alone to free, so the walk must not report it leaked at a
    /// later return.
    ///
    /// The third way a block escapes, beside being stored here
    /// (`escape_stored_block`) and being returned (`escape_returned_block`):
    /// until this, handing a pointer to a callee was never an escape at all,
    /// so `he = hash_elem_create(...); hash_elem_link(h, slot, he);` reported
    /// `he` leaked on the very statement that gives it away.
    ///
    /// Reads `stores_params`, and `sole_param_escapes_unnamed_call` for a
    /// one-parameter callee -- no name shape. The summary
    /// is a MAY fact, which is the polarity a suppression needs: hostap's
    /// `eap_peer_method_register` frees its argument on two error paths and
    /// links it into a list on the rest, and neither half alone covers every
    /// path.
    fn process_storing_callee(&mut self, node: &Node, source: &str, func_name: &str) {
        let Some(summary) = self.summary_at(func_name, site_of(node, source)) else {
            return;
        };
        // A sole parameter the body hands to a call through a function
        // pointer went somewhere nothing can read (`sqlite3_free(p)` releases
        // through `xFree`). Neither a free nor a leak of it can be shown, so
        // the block escapes: no leak, and no later double free on its account.
        let sole_escapes = summary.sole_param_escapes_unnamed_call;
        if summary.stores_params.is_empty() && !sole_escapes {
            return;
        }
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return;
        };

        let mut escaped = Vec::new();
        let mut param_idx = 0usize;
        for arg in arguments.child_nodes() {
            if matches!(arg.kind(), "," | "(" | ")") {
                continue;
            }
            // `&p` hands over the caller's VARIABLE, not the block's value;
            // that is `frees_param_pointees`' shape and not a store of the
            // pointer this walk is tracking.
            if summary.stores_params.contains(&param_idx) || (sole_escapes && param_idx == 0) {
                // A field or element handed over by value escapes as a
                // variable does: mbedtls's `mbedtls_free(oid.p)`.
                if let Some((name, false)) = released_argument_name(arg, source) {
                    if self.allocated_memory.contains_key(&name) {
                        escaped.push(name);
                    }
                }
            }
            param_idx += 1;
        }

        for name in escaped {
            self.mark_escaped_with_aliases(&name);
        }
    }

    /// A call to a function-like macro whose expansion frees one of its
    /// arguments: `Curl_safefree(p)`, `tool_safefree(p)`, mosquitto's
    /// `mosquitto_FREE(p)`. Returns false when `func_name` is no such macro,
    /// leaving the call to the ordinary dispatch.
    ///
    /// The walk recognizes a free as literal `free`, a declared deallocator,
    /// or a callee whose summary frees its parameter, and a safe-free macro
    /// is none of them: it is a macro, so no summary exists. So
    /// `Curl_safefree(no_proxy)` at the
    /// tail of curl's `create_conn_helper_init_proxy` released nothing as
    /// far as this rule could see, and `no_proxy` was reported leaked at the
    /// end of the function. The macro table already knows what the body
    /// does -- which arguments it frees (`macro_freed_param_indices`) and
    /// which it also nulls (`macro_nulls_param_indices`, the engine MEM30-C
    /// reads); a free-and-null macro is `free(p); p = NULL;` in one call and
    /// leaves the name exactly as that sequence does, so a second
    /// `Curl_safefree(p)` is `free(NULL)` rather than a double free.
    /// A function-like macro whose body assigns a whole argument
    /// (`macro_output_param_indices`) leaves that name holding a new value,
    /// so no release recorded against the old one carries over. hostap's
    /// `dl_list_for_each_safe(item, n, list, type, member)` opens with
    /// `item = dl_list_entry(...)`: a second loop over the list visits
    /// other elements than the ones the first loop released. Forgetting a
    /// mark suppresses an accusation, so the assignment must be in every
    /// live definition (`Live::All`).
    fn process_rebinding_macro(&mut self, node: &Node, source: &str, func_name: &str) {
        let rebound = macro_expand::macro_output_param_indices(
            self.function_macros,
            func_name,
            macro_expand::Live::All,
        );
        if rebound.is_empty() {
            return;
        }
        let args: Vec<Node> = Self::call_args(*node).collect();
        for idx in rebound {
            let Some(arg) = args.get(idx) else { continue };
            if arg.kind() != "identifier" {
                continue;
            }
            let name = ast_utils::get_node_text_owned(arg, source);
            self.freed_memory.remove(&name);
            self.maybe_freed.remove(&name);
            self.unaccusable_frees.remove(&name);
        }
    }

    fn process_freeing_macro(&mut self, node: &Node, source: &str, func_name: &str) -> bool {
        let frees = self.macro_freed_param_indices(func_name, site_of(node, source));
        if frees.is_empty() {
            return false;
        }
        let nulls = macro_expand::macro_nulls_param_indices(
            self.function_macros,
            func_name,
            macro_expand::Live::All,
        );
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return true;
        };
        let args: Vec<Node> = arguments
            .child_nodes()
            .filter(|a| !matches!(a.kind(), "," | "(" | ")"))
            .collect();
        let free_pos = node.start_position();
        for idx in frees {
            let Some(object) = args.get(idx).and_then(|arg| released_object(*arg)) else {
                continue;
            };
            let var_name = ast_utils::get_node_text_owned(&object, source);
            let nulled = nulls.contains(&idx);
            if nulled {
                self.maybe_freed.remove(&var_name);
            } else if self.freed_memory.contains_key(&var_name)
                && !self.unaccusable_frees.contains(&var_name)
            {
                self.double_free_violations.push(RuleViolation {
                    rule_id: "MEM31-C".to_string(),
                    severity: Severity::High,
                    message: format!("Double free detected: '{}' was already freed", var_name),
                    file_path: String::new(),
                    line: free_pos.row + 1,
                    column: free_pos.column + 1,
                    suggestion: Some(format!(
                        "Remove this duplicate {}() call or set '{}' = NULL after first free",
                        func_name, var_name
                    )),
                    ..Default::default()
                });
            } else {
                self.report_possible_double_free(&var_name, free_pos, func_name);
            }
            self.mark_freed_with_aliases(&var_name, (free_pos.row + 1, free_pos.column + 1));
            if nulled {
                // Freed just above, so nothing is re-filed as leaked; the
                // name simply stops meaning the block, as after `p = NULL`.
                let was_allocated = self.allocated_memory.contains_key(&var_name);
                self.rebind_name(&var_name, was_allocated, true);
                self.null_variables.insert(var_name);
            }
        }
        true
    }

    /// Report leaks of still-live allocations at a termination call (abort/exit/longjmp).
    fn report_termination_leaks(&mut self, node: &Node, func_name: &str) {
        let call_pos = node.start_position();

        for (var_name, alloc_info) in &self.allocated_memory {
            if self.escaped_memory.contains(var_name)
                || self.freed_memory.contains_key(var_name)
                || self.null_variables.contains(var_name)
                || self.held_by_static(var_name, alloc_info)
                || var_name.contains('@')
            {
                continue;
            }

            self.leak_violations.push(RuleViolation {
                rule_id: "MEM31-C".to_string(),
                severity: Severity::High,
                message: format!(
                    "Memory leak: '{}' allocated with '{}' is not freed before {}()",
                    var_name, alloc_info.alloc_type, func_name
                ),
                file_path: String::new(),
                line: call_pos.row + 1,
                column: call_pos.column + 1,
                suggestion: Some(format!(
                    "Free '{}' before calling {}()",
                    var_name, func_name
                )),
                ..Default::default()
            });
        }
    }

    /// Handle a call to a function whose prescan summary shows its body
    /// releasing an argument -- by value (`frees_params`), through a `&var`
    /// pointee (`frees_param_pointees`), or only fields off it
    /// (`frees_param_fields`): report a release of an argument this walk
    /// already saw freed, mark the argument freed, and credit the fields.
    ///
    /// Only the body is evidence. A callee with no summary releases nothing
    /// this rule can show, whatever it is called; a project whose
    /// deallocator has no body in the scan declares it, and the call is then
    /// `process_free_call`'s.
    fn process_summarized_deallocator(&mut self, node: &Node, source: &str, func_name: &str) {
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return;
        };
        let site = site_of(node, source);
        let Some(summary) = self.summary_at(func_name, site) else {
            return;
        };

        let mut param_idx = 0usize;
        for arg in arguments.child_nodes() {
            if arg.kind() == "," || arg.kind() == "(" || arg.kind() == ")" {
                continue;
            }
            let this_param_idx = param_idx;
            param_idx += 1;
            // A field or element handed over by value is released as surely
            // as a variable: hostap's `os_free(d.handles)`, `os_free(paths[i])`.
            let Some((var_name, through_address_of)) = released_argument_name(arg, source) else {
                continue;
            };
            let free_pos = node.start_position();

            if !Self::summary_releases_arg(&summary, this_param_idx, through_address_of) {
                self.credit_callee_freed_fields(
                    func_name,
                    this_param_idx,
                    &var_name,
                    through_address_of,
                    free_pos,
                    site,
                );
                continue;
            }

            // A callee that frees `*p` and then sets `*p = NULL` leaves the
            // caller's variable NULL, so calling it again releases nothing.
            let nulls_pointee =
                through_address_of && summary.nulls_param_pointees.contains(&this_param_idx);
            // A double free is an accusation, so the second release must be
            // one the body always performs, by value or through `&var`:
            // `frees_params`/`frees_param_pointees` are MAY facts, and
            // valkey's `addReplyBulkSds(c, ...)` frees `c` only on the error
            // path that closes the client -- every later reply to `c` read as
            // a second free. The mark below still records the release, which
            // is all a leak needs.
            let must_free = if through_address_of {
                summary
                    .unconditional_frees_param_pointees
                    .contains(&this_param_idx)
            } else {
                summary.unconditional_frees_params.contains(&this_param_idx)
            };
            if nulls_pointee {
                self.maybe_freed.remove(&var_name);
            } else if !must_free {
                // Not an accusation either way; see above.
            } else if self.freed_memory.contains_key(&var_name)
                && !self.unaccusable_frees.contains(&var_name)
            {
                self.double_free_violations.push(RuleViolation {
                    rule_id: "MEM31-C".to_string(),
                    severity: Severity::High,
                    message: format!("Double free detected: '{}' was already freed", var_name),
                    file_path: String::new(),
                    line: free_pos.row + 1,
                    column: free_pos.column + 1,
                    suggestion: Some(format!(
                        "Remove this duplicate {}() call or set the pointer to NULL after first free",
                        func_name
                    )),
                    ..Default::default()
                });
            } else {
                self.report_possible_double_free(&var_name, free_pos, func_name);
            }

            self.freed_memory
                .insert(var_name.clone(), (free_pos.row + 1, free_pos.column + 1));
            if must_free && !nulls_pointee {
                self.unaccusable_frees.remove(&var_name);
            } else {
                self.unaccusable_frees.insert(var_name.clone());
            }
            // The block is released under every name that holds it, as a
            // direct `free` releases it (`mark_freed_with_aliases`):
            // `x509_certificate_chain_free(certs)` frees the list `signer`
            // walks. Those marks only clear a leak, never accuse.
            for alias in self.block_aliases_of(&var_name) {
                self.freed_memory
                    .insert(alias.clone(), (free_pos.row + 1, free_pos.column + 1));
                self.unaccusable_frees.insert(alias);
            }

            self.credit_callee_freed_fields(
                func_name,
                this_param_idx,
                &var_name,
                through_address_of,
                free_pos,
                site,
            );
        }
    }

    /// If the callee's summary shows it frees specific struct fields off
    /// this parameter internally (e.g. `destroy_person(&p)` where
    /// `destroy_person` does `free((*p)->name); free(*p);`), credit those
    /// fields as freed here too — otherwise they read as leaks even though
    /// ownership was transferred to the deallocator (an earlier fix: MEM31-C
    /// ownership model). `field` may itself be an arrow-joined chain (e.g.
    /// "will->topic") for nested structs.
    ///
    /// Handed `&var`, the callee's `param->f` is the caller's `var.f`, a
    /// struct object's own field: pureftpd-style `freefields(&pwret)` frees
    /// `pwret.pw_dir`. Its `(*param)->f` is `var->f`, as for
    /// `destroy_person(&p)`. The summary does not say which it read, and C's
    /// types allow only one of them for a given `var`, so both spellings are
    /// credited: the one that does not fit `var` names nothing the walk
    /// tracks.
    fn credit_callee_freed_fields(
        &mut self,
        func_name: &str,
        param_idx: usize,
        var_name: &str,
        through_address_of: bool,
        free_pos: tree_sitter::Point,
        site: Site,
    ) {
        for field_key in
            self.callee_freed_field_keys(func_name, param_idx, var_name, through_address_of, site)
        {
            self.freed_memory
                .insert(field_key.clone(), (free_pos.row + 1, free_pos.column + 1));
            // `frees_param_fields` is a MAY fact, and says nothing of
            // the NULL the callee often writes back: hostap's
            // `wpas_dpp_deinit(wpa_s)` frees and clears
            // `wpa_s->dpp_config_obj_override`, so the caller's own
            // os_free() of it that follows releases NULL.
            self.unaccusable_frees.insert(field_key);
        }
    }

    /// The caller's names for the fields `func_name`'s summary frees off
    /// its parameter `param_idx`, handed `var_name` (`&var_name` when
    /// `through_address_of`). See [`Self::credit_callee_freed_fields`] for
    /// why `&var` yields both `var.f` and `var->f`.
    fn callee_freed_field_keys(
        &self,
        func_name: &str,
        param_idx: usize,
        var_name: &str,
        through_address_of: bool,
        site: Site,
    ) -> Vec<String> {
        let Some(summary) = self.summary_at(func_name, site) else {
            return Vec::new();
        };
        let Some(fields) = summary.frees_param_fields.get(&param_idx) else {
            return Vec::new();
        };
        let separators: &[&str] = if through_address_of {
            &["->", "."]
        } else {
            &["->"]
        };
        fields
            .iter()
            .flat_map(|field| {
                let inner = inner_field_spellings(field);
                separators.iter().flat_map(move |separator| {
                    inner
                        .iter()
                        .map(move |path| format!("{var_name}{separator}{path}"))
                        .collect::<Vec<_>>()
                })
            })
            .collect()
    }

    /// Handle a `free()` call: record double-frees and mark the argument plus any
    /// aliases (same allocation site) as freed.
    /// `only` is the one argument a declared deallocator frees; `None` for
    /// `free`, whose every argument is read.
    fn process_free_call(&mut self, node: &Node, source: &str, only: Option<usize>) {
        for (k, arg) in Self::call_args(*node).enumerate() {
            if only.is_some_and(|o| o != k) {
                continue;
            }
            let Some(object) = released_object(arg) else {
                continue;
            };
            let var_name = ast_utils::get_node_text_owned(&object, source);

            if var_name.is_empty() {
                continue;
            }
            let free_pos = node.start_position();

            // Check for double-free: if already freed, report violation.
            // A mark this name only inherited from an alias is not enough --
            // see `mark_freed_with_aliases`.
            if self.freed_memory.contains_key(&var_name)
                && !self.unaccusable_frees.contains(&var_name)
            {
                self.double_free_violations.push(RuleViolation {
                    rule_id: "MEM31-C".to_string(),
                    severity: Severity::High,
                    message: format!("Double free detected: '{}' was already freed", var_name),
                    file_path: String::new(),
                    line: free_pos.row + 1,
                    column: free_pos.column + 1,
                    suggestion: Some(format!(
                        "Remove this duplicate free() call or set '{}' = NULL after first free",
                        var_name
                    )),
                    ..Default::default()
                });
            } else {
                self.report_possible_double_free(&var_name, free_pos, "free");
            }

            self.mark_freed_with_aliases(&var_name, (free_pos.row + 1, free_pos.column + 1));
        }
    }

    /// Every OTHER name currently holding the same block as `var_name`.
    ///
    /// Two names share a block when their `AllocInfo` points at the same
    /// allocation site, which is how `process_assignment` records an alias
    /// (`o = buf`, or `o = (T *) buf`). Whatever becomes true of the block —
    /// it was freed, it escaped, the cleanup label releases it — is true
    /// through every one of these spellings, and crediting only the spelling
    /// that happens to be written reports the others as leaked.
    ///
    /// Below a label, the names that held `var_name`'s block only where it
    /// did on the ways in count too (`label_entry_aliases`):
    /// `free(certs); certs = NULL;` on the fall-through path leaves `certs`
    /// holding nothing by the time the walk reaches `fail: free(certs);`,
    /// though each `goto fail` left it holding the block its `last` and
    /// `signer` walk wherever they walk it.
    ///
    /// One allocation site is read as one block. In a loop that is not so:
    /// `prev` may hold the block an earlier pass allocated while `cur` holds
    /// this pass's, both from the same call, and freeing one is then credited
    /// to the other. A direct `free` has always been read the same way; a
    /// free inside a callee now is too.
    fn block_aliases_of(&self, var_name: &str) -> Vec<String> {
        let mut aliases: Vec<String> = match self.allocated_memory.get(var_name) {
            Some(original) => self
                .allocated_memory
                .iter()
                .filter(|(k, v)| {
                    k.as_str() != var_name && v.line == original.line && v.column == original.column
                })
                .map(|(k, _)| k.clone())
                .collect(),
            None => Vec::new(),
        };
        if let Some((site, names)) = self.label_entry_aliases.get(var_name) {
            for name in names {
                let holds_it = self
                    .allocated_memory
                    .get(name)
                    .is_some_and(|info| (info.line, info.column) == *site);
                if holds_it && !aliases.contains(name) {
                    aliases.push(name.clone());
                }
            }
        }
        aliases
    }

    /// Mark `var_name` freed, and with it every other name holding the block.
    ///
    /// An alias-derived mark is remembered in `unaccusable_frees`, because the
    /// two directions are not equally safe. Suppressing a leak needs only
    /// that the block died, which the alias record establishes. Accusing a
    /// later `free(other_name)` of being a double free needs the two names to
    /// denote the same block ON THAT PATH, which it does not: hostap's
    /// `tls_init` aliases `tls_global = context` and then frees each under
    /// `if (context != tls_global)`, a guard this walk does not read.
    fn mark_freed_with_aliases(&mut self, var_name: &str, free_pos: (usize, usize)) {
        self.freed_memory.insert(var_name.to_string(), free_pos);
        self.unaccusable_frees.remove(var_name);

        for alias in self.block_aliases_of(var_name) {
            self.freed_memory.insert(alias.clone(), free_pos);
            self.unaccusable_frees.insert(alias);
        }
    }

    /// Mark `var_name` escaped, and with it the block's other names and any
    /// allocations tracked as fields hanging off it.
    ///
    /// The field sweep is why returning a container does not report its
    /// members as leaked; the alias sweep is the same reasoning one step
    /// over. `return buf` where `rsnie = (struct rsn_ie_hdr *) buf` gives the
    /// caller the whole block, `rsnie` included.
    fn mark_escaped_with_aliases(&mut self, var_name: &str) {
        self.escaped_memory.insert(var_name.to_string());

        let field_prefix = format!("{}->", var_name);
        let to_escape: Vec<String> = self
            .allocated_memory
            .keys()
            .filter(|k| k.starts_with(&field_prefix))
            .cloned()
            .chain(self.block_aliases_of(var_name))
            .collect();
        for name in to_escape {
            self.escaped_memory.insert(name);
        }
    }

    /// Handle a `realloc()` call: the first argument's old memory is freed.
    /// Through an alias that is `realloc` in only some builds
    /// (`in_one_build`) it is freed in those: a later free of it is a double
    /// free there, but it still leaks where the alias is something else.
    fn process_realloc_call(&mut self, node: &Node, source: &str, in_one_build: bool) {
        // realloc can be used to free memory (when new size is 0) or reallocate
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return;
        };
        let mut arg_count = 0;
        let mut first_arg = String::new();
        let free_pos = node.start_position();

        for arg in arguments.child_nodes() {
            if arg.kind() != "," && arg.kind() != "(" && arg.kind() != ")" {
                // Keyed by variable only, as a cast is transparent:
                // `realloc((void *) p, 0)` releases `p`.
                if let Some(object) = (arg_count == 0)
                    .then(|| released_object(arg))
                    .flatten()
                    .filter(|object| object.kind() == "identifier")
                {
                    first_arg = ast_utils::get_node_text_owned(&object, source);
                }
                arg_count += 1;
            }
        }

        if !first_arg.is_empty() && in_one_build {
            let pos = (free_pos.row + 1, free_pos.column + 1);
            self.released_in_one_build.insert(first_arg.clone(), pos);
            self.maybe_freed.insert(first_arg, pos);
        } else if !first_arg.is_empty() {
            // realloc frees the old memory and allocates new
            self.freed_memory
                .insert(first_arg.clone(), (free_pos.row + 1, free_pos.column + 1));
        }
    }

    /// Handle a call to a user function whose prescan summary indicates it frees
    /// one of its parameters: mark the matching allocated argument as freed.
    ///
    /// Two argument shapes count. `release(p)` matches `frees_params` — the
    /// pointer value handed in is released. `safe_free(&p)` matches
    /// `frees_param_pointees` — the callee frees `*param`, so it is the
    /// caller's own variable that dies, and the argument names it by address.
    /// Casts and parentheses are transparent in both, which matters because
    /// the `void **` idiom is almost always written `safe_free((void **)&p)`.
    fn process_freeing_callee(&mut self, node: &Node, source: &str, func_name: &str) {
        // Check if passing allocated memory to a function that frees it.
        // Use prescan function summaries to determine if the callee frees
        // the parameter at the corresponding index.
        // Only the facts of definitions this call can link against: one in
        // an exclusive #if arm never meets it. A free every such definition
        // makes kills the block; one only some make is a double free for a
        // later free in those builds, and a leak in the rest.
        let site = site_of(node, source);
        let Some(summary) = self.summary_at(func_name, site) else {
            return;
        };
        let Some(some) = self.summary_at_any(func_name, site) else {
            return;
        };
        let frees_here = &summary.frees_params;
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return;
        };

        let mut param_idx = 0usize;
        for arg in arguments.child_nodes() {
            if arg.kind() == "," || arg.kind() == "(" || arg.kind() == ")" {
                continue;
            }
            if let Some((var_name, through_address_of)) = released_argument_name(arg, source) {
                let frees = if through_address_of {
                    summary.frees_param_pointees.contains(&param_idx)
                } else {
                    frees_here.contains(&param_idx)
                };
                let frees_in_some = if through_address_of {
                    some.frees_param_pointees.contains(&param_idx)
                } else {
                    some.frees_params.contains(&param_idx)
                };
                if !frees && frees_in_some && self.allocated_memory.contains_key(&var_name) {
                    let free_pos = node.start_position();
                    let pos = (free_pos.row + 1, free_pos.column + 1);
                    self.released_by_some_definition
                        .insert(var_name.clone(), pos);
                    self.maybe_freed.insert(var_name.clone(), pos);
                    // Realloc-shaped in those builds: the caller's
                    // `if (!result)` branch still holds the old block.
                    if some.returns_allocation && !through_address_of {
                        if let Some(result) = Self::assigned_result_var(node, source) {
                            self.realloc_relations
                                .insert(result.clone(), var_name.clone());
                            self.realloc_in_some_builds.insert(result);
                        }
                    }
                }
                if frees && self.allocated_memory.contains_key(&var_name) {
                    let free_pos = node.start_position();
                    self.mark_freed_with_aliases(
                        &var_name,
                        (free_pos.row + 1, free_pos.column + 1),
                    );
                    // `frees_params` is a MAY fact: sqlite's
                    // `sqlite3_result_error(ctx, zMsg, -1)` releases
                    // `zMsg` only when handed SQLITE_DYNAMIC, so the
                    // caller's own `sqlite3_free(zMsg)` that follows is
                    // no double free. Only an unconditional release may
                    // back that accusation.
                    let must_free = if through_address_of {
                        summary
                            .unconditional_frees_param_pointees
                            .contains(&param_idx)
                    } else {
                        summary.unconditional_frees_params.contains(&param_idx)
                    };
                    if !must_free {
                        self.unaccusable_frees.insert(var_name.clone());
                    }
                    // A callee that frees a pointer argument AND hands
                    // back a fresh block is realloc-shaped, and it can
                    // only have taken the old block if it succeeded.
                    // Recording the pair lets the caller's `if (!result)`
                    // branch undo the mark.
                    if summary.returns_allocation && !through_address_of {
                        if let Some(result) = Self::assigned_result_var(node, source) {
                            self.realloc_in_some_builds.remove(&result);
                            self.realloc_relations.insert(result, var_name.clone());
                        }
                    }
                }
            }
            param_idx += 1;
        }
    }

    /// True when `expr` is a call that releases `var_name` as it runs: a
    /// project-local wrapper whose prescan summary frees the parameter `p` is
    /// passed to, either by value (`frees_params`, the safe-realloc shape) or
    /// through its pointee (`frees_param_pointees`). Without this the
    /// reassignment reads as an allocation dropped on the floor.
    ///
    /// Deliberately excludes bare `realloc(p, n)`: `p = realloc(p, n)` loses the
    /// original block when the call fails, which is a finding this rule is
    /// meant to make (see tests/fail/testcases_realloc_leak.c). A wrapper that
    /// hands the original pointer back on failure does not have that hole,
    /// which is what its summary records.
    fn call_releases_var(&self, expr: &Node, source: &str, var_name: &str) -> bool {
        let mut call = *expr;
        loop {
            let inner = match call.kind() {
                "parenthesized_expression" => call.named_child(0),
                "cast_expression" => call.child_by_field_name("value"),
                _ => None,
            };
            match inner {
                Some(i) => call = i,
                None => break,
            }
        }
        if call.kind() != "call_expression" {
            return false;
        }
        let Some(function) = call.child_by_field_name("function") else {
            return false;
        };
        let func_name = self.callee_name(&function, source);
        let Some(arguments) = call.child_by_field_name("arguments") else {
            return false;
        };
        let summary = self.summary_at(&func_name, site_of(&call, source));
        let mut param_idx = 0usize;
        for arg in arguments.child_nodes() {
            if arg.kind() == "," || arg.kind() == "(" || arg.kind() == ")" {
                continue;
            }
            if let Some((target, through_address_of)) = strip_call_argument(arg) {
                if ast_utils::get_node_text_owned(&target, source) == var_name {
                    if let Some(summary) = &summary {
                        let frees = if through_address_of {
                            summary.frees_param_pointees.contains(&param_idx)
                        } else {
                            summary.frees_params.contains(&param_idx)
                        };
                        if frees {
                            return true;
                        }
                    }
                }
            }
            param_idx += 1;
        }
        false
    }

    fn process_return(&mut self, node: &Node, source: &str) {
        let return_pos = node.start_position();

        // If returning allocated memory, it escapes and shouldn't be considered a leak
        for child in node.child_nodes() {
            self.escape_returned_block(&child, source);
        }

        self.process_nested_calls(node, source);

        // Check for leaks at this return point
        let leaking: Vec<(&String, &AllocInfo)> = self
            .allocated_memory
            .iter()
            // Skip variables that are escaped, freed, null, static, or contain @ (leaked marker)
            .filter(|(var_name, alloc_info)| {
                !(self.escaped_memory.contains(*var_name)
                    || self.freed_memory.contains_key(*var_name)
                    || self.null_variables.contains(*var_name)
                    || self.held_by_static(var_name, alloc_info)
                    || self.empty_on_entry.contains(*var_name)
                    || var_name.contains('@'))
            })
            .collect();
        for (var_name, alloc_info) in self.one_name_per_block(leaking) {
            // Memory allocated but not freed at this return point - leak!
            self.leak_violations.push(RuleViolation {
                rule_id: "MEM31-C".to_string(),
                severity: Severity::High,
                message: format!(
                    "Memory leak: '{}' allocated with '{}' is not freed before return",
                    var_name, alloc_info.alloc_type
                ),
                file_path: String::new(),
                line: return_pos.row + 1,
                column: return_pos.column + 1,
                suggestion: Some(format!("Free '{}' before this return statement", var_name)),
                ..Default::default()
            });
        }
    }

    /// Mark the block a `return` expression hands to the caller as escaped,
    /// with its field allocations and other names (`mark_escaped_with_aliases`).
    ///
    /// The expression is read through parentheses and casts, and through
    /// both arms of a conditional: hostap writes every `crypto_ec_key *`
    /// return as `return (struct crypto_ec_key *) pkey;`, and the walk saw
    /// a `cast_expression` where it wanted an `identifier`, so the very
    /// statement that gives the block away was reported as leaking it.
    fn escape_returned_block(&mut self, expr: &Node, source: &str) {
        if expr.kind() == "conditional_expression" {
            for field in ["consequence", "alternative"] {
                if let Some(arm) = expr.child_by_field_name(field) {
                    self.escape_returned_block(&arm, source);
                }
            }
            return;
        }
        // `return (char *) newptr + PREFIX_SIZE;` (valkey's zmalloc) hands
        // out the block through an offset into it; the caller frees it
        // through the matching subtraction.
        if expr.kind() == "binary_expression"
            && expr
                .child_by_field_name("operator")
                .is_some_and(|op| matches!(op.kind(), "+" | "-"))
        {
            for field in ["left", "right"] {
                if let Some(operand) = expr.child_by_field_name(field) {
                    self.escape_returned_block(&operand, source);
                }
            }
            return;
        }
        let Some((var_name, false)) = released_argument_name(*expr, source) else {
            return;
        };
        if names_one_object(&var_name) && self.allocated_memory.contains_key(&var_name) {
            self.mark_escaped_with_aliases(&var_name);
        }
    }

    /// Check if an if_statement's condition is a truthiness check (if (ptr))
    /// Returns the variable name - ptr is NOT NULL in true branch, NULL in else branch
    fn get_truthiness_check_variable(&self, if_node: &Node, source: &str) -> Option<String> {
        if let Some(condition) = if_node.child_by_field_name("condition") {
            // Handle parenthesized expression
            let cond = if condition.kind() == "parenthesized_expression" {
                condition.child(1)?
            } else {
                condition
            };
            // `if ((p = malloc(n)))` tests `p`, as does `if (p = malloc(n), p)`.
            let cond = tested_operand(last_operand(cond));

            // Plain identifier or field_expression as condition means truthiness check
            // if (ptr) { ... } else { /* ptr is NULL here */ }
            if matches!(
                cond.kind(),
                "identifier" | "field_expression" | "subscript_expression"
            ) {
                return Some(ast_utils::get_node_text_owned(&cond, source));
            }
        }
        None
    }

    /// The variable a comparison tests for an integer acquirer's failure
    /// value, when `cond` is that test in the direction `want` asks about. A
    /// file descriptor or handle returned as an `int` reports failure as
    /// `-1` or any negative value, so `if (fd == -1)` is that acquirer's
    /// NULL check: on its true branch nothing was acquired and nothing can
    /// leak. Either operand order is read (`-1 == fd`, `0 > fd`).
    ///
    /// The equality forms (`== -1`, `!= -1`) are read whatever the operand
    /// is: a pointer compared with `-1` is a constraint violation without a
    /// cast, and a cast is not an operand this reads. The ordering forms
    /// (`< 0`, `>= 0`, `<= -1`, `> -1`) are not like that, since C orders a
    /// pointer against `0` with no cast, so they are read only when the
    /// operand does not resolve to a pointer ([`Self::operand_is_pointer`]).
    /// On a pointer, `b < 0` is never true, so it cannot be the allocation's
    /// failure branch. An operand whose type does not resolve keeps the
    /// integer reading.
    ///
    /// A zero test (`fd == 0`, `fd <= 0`) is not a failure test, since 0 is
    /// a valid descriptor; `== 0` keeps its NULL reading.
    fn negative_result_test(&self, cond: &Node, source: &str, want: ResultTest) -> Option<String> {
        let op = cond.child_by_field_name("operator")?;
        let op = ast_utils::get_node_text_owned(&op, source);
        // `(fd = open(path, O_RDONLY)) < 0` tests `fd`.
        let left = tested_operand(cond.child_by_field_name("left")?);
        let right = tested_operand(cond.child_by_field_name("right")?);
        // Read `CONST op x` as `x op' CONST`.
        let (tested, constant, op) = if is_tested_operand(&left) {
            (left, right, op.as_str())
        } else if is_tested_operand(&right) {
            let mirrored = match op.as_str() {
                "<" => ">",
                ">" => "<",
                "<=" => ">=",
                ">=" => "<=",
                other => other,
            };
            (right, left, mirrored)
        } else {
            return None;
        };
        let constant: String = ast_utils::get_node_text_owned(&constant, source)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let (reads, ordering) = match (op, constant.as_str()) {
            ("==", "-1") => (ResultTest::Failure, false),
            ("!=", "-1") => (ResultTest::Success, false),
            ("<", "0") | ("<=", "-1") => (ResultTest::Failure, true),
            (">=", "0") | (">", "-1") => (ResultTest::Success, true),
            _ => return None,
        };
        if reads != want || (ordering && self.operand_is_pointer(&tested, source)) {
            return None;
        }
        Some(ast_utils::get_node_text_owned(&tested, source))
    }

    /// `operand` resolves to a pointer, or to an array, which decays to one:
    /// by the declarator its occurrence resolves to (ADR-0006), through a
    /// typedef ([`OperandTypes::typedefs`]), as an element of an array or
    /// pointer, or as a field by its declared type and shape.
    fn operand_is_pointer(&self, operand: &Node, source: &str) -> bool {
        let Some(types) = self.operand_types else {
            return false;
        };
        let root = ast_utils::tree_root(operand);
        let facts = types
            .facts
            .get_or_init(|| PointerFacts::collect(&root, source));
        let variable_types = self.variable_types.get_or_init(|| {
            self.current_function
                .map(|f| overflow_helpers::collect_variable_types(&f, source))
                .unwrap_or_default()
        });
        if pointer_typing::expr_is_pointer(
            operand,
            source,
            variable_types,
            self.struct_field_types,
            facts,
        ) {
            return true;
        }
        let env = TypeEnv::new(
            types.typedefs(&root, source),
            &types.visible.struct_field_types,
            &types.visible.struct_field_shapes,
            &types.visible.struct_typedef_aliases,
            types.model,
        );
        matches!(
            expr_type::expr_type(operand, source, &env),
            Some(CType::Pointer(_) | CType::Array(_))
        )
    }

    /// Check if an if_statement's condition is a NULL check (var == NULL)
    /// Returns the variable name if it's a NULL check
    fn get_null_check_variable(&self, if_node: &Node, source: &str) -> Option<String> {
        let condition = if_node.child_by_field_name("condition")?;
        self.null_check_variable_in(&condition, source)
    }

    /// The variable `cond` proves NULL when it is true: `p == NULL`, `!p`,
    /// or either conjunct of an `&&` -- both hold in the true branch, so
    /// `if (!proxy && !strequal(...))` is as much a NULL check on `proxy`
    /// as `if (!proxy)`. Only this true-branch reading distributes over
    /// `&&`. The non-NULL and truthiness checks say what holds in the ELSE
    /// branch, where an `&&` proves only its last conjunct's variable empty,
    /// and only when that conjunct assigned it (`non_null_check_variable_in`).
    /// `!(a && b)` is true exactly there, so the `!` arm below reads it
    /// through that check and gets the same answer.
    fn null_check_variable_in(&self, condition: &Node, source: &str) -> Option<String> {
        // Handle parenthesized expression
        let cond = if condition.kind() == "parenthesized_expression" {
            condition.child(1)?
        } else {
            *condition
        };
        // `if ((p = malloc(n)), p == NULL)` tests its last operand.
        if cond.kind() == "comma_expression" {
            return self.null_check_variable_in(&last_operand(cond), source);
        }
        // `c ? A : 0` is true only when `c` and `A` are, so it proves what `A`
        // proves; `c ? 0 : B` likewise proves what `B` does. Any other
        // conditional proves nothing about either arm.
        if cond.kind() == "conditional_expression" {
            let consequence = cond.child_by_field_name("consequence")?;
            let alternative = cond.child_by_field_name("alternative")?;
            if is_false_constant(&alternative, source) {
                return self.null_check_variable_in(&consequence, source);
            }
            if is_false_constant(&consequence, source) {
                return self.null_check_variable_in(&alternative, source);
            }
            return None;
        }

        // Look for binary_expression with == NULL or != NULL
        if cond.kind() == "binary_expression" {
            let op_text = cond
                .child_by_field_name("operator")
                .map(|op| ast_utils::get_node_text_owned(&op, source))
                .unwrap_or_default();

            if op_text == "&&" {
                let left = cond.child_by_field_name("left")?;
                let right = cond.child_by_field_name("right")?;
                return self
                    .null_check_variable_in(&left, source)
                    .or_else(|| self.null_check_variable_in(&right, source));
            }

            // `if ((p = malloc(a)) == NULL || (q = malloc(b)) == NULL)`: the
            // true branch is taken when `p` failed, with `q` never assigned,
            // or when `q` failed, with `p` holding a block. Only the last
            // disjunct's variable is empty on every way in, and only when
            // that disjunct is what gave it its value: a test of a variable
            // assigned earlier proves nothing when an earlier disjunct is
            // what held. `p` is a real leak there unless the branch frees it.
            if op_text == "||" {
                let right = cond.child_by_field_name("right")?;
                return self
                    .null_check_variable_in(&right, source)
                    .filter(|tested| assigns_to(&right, tested, source));
            }

            if let Some(tested) = self.negative_result_test(&cond, source, ResultTest::Failure) {
                return Some(tested);
            }

            // Only handle == (var is NULL in true branch)
            if op_text == "==" {
                let left = tested_operand(cond.child_by_field_name("left")?);
                let right = tested_operand(cond.child_by_field_name("right")?);

                let left_text = ast_utils::get_node_text_owned(&left, source);
                let right_text = ast_utils::get_node_text_owned(&right, source);

                // Check for var == NULL or NULL == var
                // Handle identifier, field_expression, and subscript_expression
                if right_text == "NULL" || right_text == "0" || right.kind() == "null" {
                    if matches!(
                        left.kind(),
                        "identifier" | "field_expression" | "subscript_expression"
                    ) {
                        return Some(left_text);
                    }
                }
                if left_text == "NULL" || left_text == "0" || left.kind() == "null" {
                    if matches!(
                        right.kind(),
                        "identifier" | "field_expression" | "subscript_expression"
                    ) {
                        return Some(right_text);
                    }
                }
            }
        }

        // Handle unary NOT: if (!ptr) means ptr is falsy (NULL) in true branch
        if cond.kind() == "unary_expression" {
            let op_text = cond
                .child_by_field_name("operator")
                .map(|op| ast_utils::get_node_text_owned(&op, source))
                .unwrap_or_default();

            if op_text == "!" {
                // `!(p = malloc(n))` tests `p`.
                if let Some(arg) = cond.child_by_field_name("argument").map(tested_operand) {
                    if matches!(
                        arg.kind(),
                        "identifier" | "field_expression" | "subscript_expression"
                    ) {
                        return Some(ast_utils::get_node_text_owned(&arg, source));
                    }
                    // `!(fd >= 0)` is true when the success test is false.
                    if arg.kind() == "parenthesized_expression" {
                        return self.non_null_check_variable_in(&arg, source);
                    }
                }
            }
        }
        None
    }

    /// Check if an if_statement's condition is a non-NULL check (var != NULL)
    /// Returns the variable name if it's a non-NULL check
    /// For `if (ptr != NULL) { ... } else { ... }`, ptr is NOT NULL in true branch, NULL in else
    fn get_non_null_check_variable(&self, if_node: &Node, source: &str) -> Option<String> {
        let condition = if_node.child_by_field_name("condition")?;
        self.non_null_check_variable_in(&condition, source)
    }

    /// The variable `condition` proves NULL when it is false: `p != NULL`, a
    /// success test, the last conjunct of an `&&` when that conjunct assigned
    /// it (`(p = malloc(a)) && (q = malloc(b))` is false with `q` empty
    /// whichever conjunct failed), or the negation of a test that proves it
    /// NULL when true (`!(p == NULL)`, `!!p`). The negation of an `&&` is
    /// false only when both conjuncts hold, which proves neither operand
    /// NULL, so it is not read.
    fn non_null_check_variable_in(&self, condition: &Node, source: &str) -> Option<String> {
        // Handle parenthesized expression
        let cond = if condition.kind() == "parenthesized_expression" {
            condition.child(1)?
        } else {
            *condition
        };
        if cond.kind() == "comma_expression" {
            return self.non_null_check_variable_in(&last_operand(cond), source);
        }

        if cond.kind() == "unary_expression" {
            let op = cond.child_by_field_name("operator")?;
            if ast_utils::get_node_text(&op, source) != "!" {
                return None;
            }
            let negated = peel_casts_and_parens(cond.child_by_field_name("argument")?);
            let is_conjunction = negated.kind() == "binary_expression"
                && negated
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "&&");
            if is_conjunction {
                return None;
            }
            return self.null_check_variable_in(&negated, source);
        }

        // Look for binary_expression with != NULL
        if cond.kind() == "binary_expression" {
            let op_text = cond
                .child_by_field_name("operator")
                .map(|op| ast_utils::get_node_text_owned(&op, source))
                .unwrap_or_default();

            // The dual of the `||` reading in `null_check_variable_in`. `if ((p =
            // malloc(a)) != NULL && (q = malloc(b)) != NULL)` is false when `p`
            // failed, with `q` never assigned, or when `q` failed, with `p`
            // holding a block. Only the last conjunct's variable is empty on
            // every way into the else arm, and only when that conjunct is what
            // gave it its value.
            if op_text == "&&" {
                let right = cond.child_by_field_name("right")?;
                return self
                    .non_null_check_variable_in(&right, source)
                    .or_else(|| truthy_operand(&right, source))
                    .filter(|tested| assigns_to(&right, tested, source));
            }

            if let Some(tested) = self.negative_result_test(&cond, source, ResultTest::Success) {
                return Some(tested);
            }

            // Handle != (var is NOT NULL in true branch, NULL in else branch)
            if op_text == "!=" {
                let left = tested_operand(cond.child_by_field_name("left")?);
                let right = tested_operand(cond.child_by_field_name("right")?);

                let left_text = ast_utils::get_node_text_owned(&left, source);
                let right_text = ast_utils::get_node_text_owned(&right, source);

                // Check for var != NULL or NULL != var
                if right_text == "NULL" || right_text == "0" || right.kind() == "null" {
                    if matches!(
                        left.kind(),
                        "identifier" | "field_expression" | "subscript_expression"
                    ) {
                        return Some(left_text);
                    }
                }
                if left_text == "NULL" || left_text == "0" || left.kind() == "null" {
                    if matches!(
                        right.kind(),
                        "identifier" | "field_expression" | "subscript_expression"
                    ) {
                        return Some(right_text);
                    }
                }
            }
        }
        None
    }

    /// A call to `func_name` follows realloc's contract on its first
    /// argument: `realloc` or a declared reallocator, or a function whose
    /// body returns one called on its first parameter
    /// (`FunctionSummary::reallocates_first_param`, hostap's
    /// `os_realloc_array`). The old block dies only when the call succeeds.
    fn reallocates(&self, func_name: &str, site: Site) -> bool {
        call_roles::is_realloc_like(func_name)
            || self
                .summary_at(func_name, site)
                .is_some_and(|s| s.reallocates_first_param)
    }

    /// The prescan saw `func_name`'s body release a parameter -- by value
    /// or through a `&var` pointee.
    fn summary_frees_some_param(&self, func_name: &str, site: Site) -> bool {
        self.summary_at(func_name, site).is_some_and(|summary| {
            !summary.frees_params.is_empty() || !summary.frees_param_pointees.is_empty()
        })
    }

    /// The prescan saw `func_name`'s body release something it was handed:
    /// a parameter, a parameter's pointee, or fields off one. A callee that
    /// releases nothing it was handed -- mbedtls's `mbedtls_gcm_free(ctx)`
    /// zeroizes the members and frees no pointer -- is not a deallocator,
    /// whatever it is called.
    fn summary_proves_release(&self, func_name: &str, site: Site) -> bool {
        self.summary_at(func_name, site).is_some_and(|summary| {
            !summary.frees_params.is_empty()
                || !summary.frees_param_pointees.is_empty()
                || !summary.frees_param_fields.is_empty()
        })
    }

    /// Does `summary`'s body release the object its argument at `param_idx`
    /// names -- by value, or through the pointee when the argument is
    /// `&var`? A callee whose body frees only FIELDS off the parameter
    /// (`mbedtls_cipher_free(ctx)` releasing `ctx->cipher_ctx`) leaves the
    /// parameter itself alive, and the fields are credited separately.
    fn summary_releases_arg(
        summary: &FunctionSummary,
        param_idx: usize,
        through_address_of: bool,
    ) -> bool {
        if through_address_of {
            summary.frees_param_pointees.contains(&param_idx)
        } else {
            summary.frees_params.contains(&param_idx)
        }
    }

    /// [`Self::summary_releases_arg`] for the summary of `func_name` as the
    /// call at `site` sees it; `false` with no summary.
    fn callee_releases_arg(
        &self,
        func_name: &str,
        param_idx: usize,
        through_address_of: bool,
        site: Site,
    ) -> bool {
        self.summary_at(func_name, site).is_some_and(|summary| {
            Self::summary_releases_arg(&summary, param_idx, through_address_of)
        })
    }

    /// True when every value `func_name`'s body may return comes from a
    /// stream opener (`call_roles::is_stream_opener`) or from a wrapper
    /// that does, and none of it from an allocator. `NULL`, a parameter or a
    /// global such as `stdout` may be returned too.
    ///
    /// Answers false, on purpose, for: a callee with no body in the scan; a
    /// body whose returns the summary could not read; a return carrying a
    /// value of unread origin (`FunctionSummary::returns_unresolved_value`:
    /// a call through a function pointer, or an assignment such as
    /// `return (f = fopen(...));`); a function-like macro wrapper, which has
    /// no summary; and a wrapper that reaches itself again, recursion
    /// included. Each of those leaves the call to the name shape below.
    ///
    /// `site` picks the definitions the call sees, as for
    /// `returned_value_escapes`; a wrapper's own callees are read whole.
    fn returns_only_streams(&self, func_name: &str, site: Site) -> bool {
        let Some(summary) = self.summary_at(func_name, site) else {
            return false;
        };
        let mut path = vec![func_name.to_string()];
        self.summary_returns_only_streams(&summary, &mut path)
    }

    /// [`Self::returns_only_streams`] for one summary, `path` holding the
    /// wrappers on the way here: a name on it again is a cycle, while the
    /// same wrapper reached down two sibling branches is not.
    fn summary_returns_only_streams(
        &self,
        summary: &FunctionSummary,
        path: &mut Vec<String>,
    ) -> bool {
        if summary.returns_allocation
            || summary.returns_unresolved_value
            || summary.returned_callees.is_empty()
        {
            return false;
        }
        summary.returned_callees.iter().all(|callee| {
            if call_roles::is_stream_opener(callee) {
                return true;
            }
            if path.iter().any(|seen| seen == callee) {
                return false;
            }
            let Some(inner) = self.function_summaries.get(callee) else {
                return false;
            };
            path.push(callee.clone());
            let streams = self.summary_returns_only_streams(&inner, path);
            path.pop();
            streams
        })
    }

    fn is_allocation_call(&self, node: &Node, source: &str) -> bool {
        // Handle cast expressions like (char *)malloc(...)
        if node.kind() == "cast_expression" {
            if let Some(value) = node.child_by_field_name("value") {
                return self.is_allocation_call(&value, source);
            }
        }

        if node.kind() == "call_expression" {
            if let Some(function) = node.child_by_field_name("function") {
                let func_name = self.callee_name(&function, source);

                // A constructor whose summary shows it linked the object it
                // returns into a container, a context or a global -- hostap's
                // get-or-create `bss_get`/`ap_sta_add`, curl's
                // `curl_slist_append` -- hands its caller a BORROWED pointer:
                // dropping it leaks nothing the container does not still
                // hold, and a later release through the container is not a
                // double free of a block the caller owned. Evidence read off
                // the callee's body outranks any name shape below (the fact is MAY,
                // the polarity that licenses a
                // suppression, exactly as `stores_params` is).
                if self
                    .summary_at(&func_name, site_of(node, source))
                    .is_some_and(|summary| summary.returned_value_escapes)
                {
                    return false;
                }

                // Standard allocation functions
                if call_roles::is_allocator_call(&func_name) {
                    return true;
                }

                // A wrapper whose body hands back only what a stream opener
                // returned holds a `FILE *`, not a heap block, whatever its
                // name: pureftpd's `create_newpasswd` returns `fdopen`'s
                // stream, and its caller's `fclose` on every path is not a
                // leak. The body outranks the name shape below.
                if self.returns_only_streams(&func_name, site_of(node, source)) {
                    return false;
                }

                // Heuristic: function names that suggest allocation
                let lower_name = func_name.to_lowercase();
                if lower_name.starts_with("create_")
                    || lower_name.starts_with("alloc_")
                    || lower_name.starts_with("new_")
                    || lower_name.starts_with("make_")
                    || lower_name.starts_with("build_")
                    || lower_name.ends_with("_alloc")
                    || lower_name.ends_with("_create")
                    || lower_name.ends_with("_new")
                    || lower_name.ends_with("_dup")
                {
                    return true;
                }

                // Inter-procedural: a user-defined wrapper whose body was
                // seen to malloc/calloc/realloc/aligned_alloc and return the
                // result (FunctionSummary.returns_allocation) is just as much
                // a fresh allocation as the literal/heuristic cases above.
                // Without this, reassigning through such a wrapper after a
                // free (e.g. `txt = octet_string_str(hash);`) never clears
                // freed_memory, so the next free(txt) is flagged as a false
                // double-free against stale state (task: MEM31-C wrapper
                // reassignment).
                if self
                    .function_summaries
                    .get(&func_name)
                    .is_some_and(|summary| summary.returns_allocation)
                {
                    return true;
                }
            }
        }
        false
    }

    fn get_allocation_type(&self, node: &Node, source: &str) -> String {
        // Handle cast expressions like (char *)malloc(...)
        if node.kind() == "cast_expression" {
            if let Some(value) = node.child_by_field_name("value") {
                return self.get_allocation_type(&value, source);
            }
        }

        if node.kind() == "call_expression" {
            if let Some(function) = node.child_by_field_name("function") {
                return self.callee_name(&function, source);
            }
        }
        "unknown".to_string()
    }

    /// Resolve a declarator's bound identifier, unwrapping arbitrarily-nested
    /// pointer/array/function/parenthesized declarators (see
    /// `ast_utils::get_identifier_from_declarator`). Returns `"unknown"`
    /// (this rule's existing not-found sentinel) instead of an empty string.
    fn get_variable_name(&self, declarator: &Node, source: &str) -> String {
        match ast_utils::get_identifier_from_declarator(declarator, source) {
            name if name.is_empty() => "unknown".to_string(),
            name => name,
        }
    }

    fn detect_leaks(&self, violations: &mut Vec<RuleViolation>) {
        let leaking: Vec<(&String, &AllocInfo)> = self
            .allocated_memory
            .iter()
            .filter(|(var_name, alloc_info)| {
                !self.freed_memory.contains_key(*var_name)
                    && !self.escaped_memory.contains(*var_name)
                    && !self.held_by_static(var_name, alloc_info)
            })
            .collect();
        for (var_name, alloc_info) in self.one_name_per_block(leaking) {
            {
                violations.push(RuleViolation {
                    rule_id: "MEM31-C".to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Memory allocated with '{}' for variable '{}' is not freed",
                        alloc_info.alloc_type, var_name
                    ),
                    file_path: String::new(),
                    line: alloc_info.line,
                    column: alloc_info.column,
                    suggestion: Some(format!(
                        "Add 'free({})' before the variable goes out of scope",
                        var_name
                    )),
                    ..Default::default()
                });
            }
        }

        // Check for mismatched loop allocation/free patterns. Both findings are
        // about the allocation, so both are reported at the
        // `array[i] = malloc(...)` that `find_loop_array_pattern` matched --
        // not, as they were, at line 1 of whatever file the walk was in, which
        // named a construct that is not there and collapsed every such finding
        // in one file onto a single key.
        for (array_base, evidence) in &self.loop_array_patterns {
            let Some((alloc_cond, (line, column))) = &evidence.alloc else {
                continue;
            };
            if evidence.outlives_function {
                continue;
            }
            match &evidence.free_cond {
                Some(free_cond) if free_cond != alloc_cond => {
                    // Extract the numeric bounds if possible for a clearer message
                    violations.push(RuleViolation {
                        rule_id: "MEM31-C".to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Array '{}' elements allocated in loop with condition '{}' but freed with different condition '{}' - some elements may leak",
                            array_base, alloc_cond, free_cond
                        ),
                        file_path: String::new(),
                        line: *line,
                        column: *column,
                        suggestion: Some(format!(
                            "Ensure all elements of '{}' are freed with the same loop bounds used for allocation",
                            array_base
                        )),
                        ..Default::default()
                    });
                }
                Some(_) => {}
                None if evidence.elements_released => {}
                None => {
                    // Allocated in loop but not freed in any loop
                    violations.push(RuleViolation {
                        rule_id: "MEM31-C".to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Array '{}' elements allocated in loop but not freed in a matching loop - elements may leak",
                            array_base
                        ),
                        file_path: String::new(),
                        line: *line,
                        column: *column,
                        suggestion: Some(format!(
                            "Free all elements of '{}' in a loop with the same bounds",
                            array_base
                        )),
                        ..Default::default()
                    });
                }
            }
        }
    }

    /// True if `branch` -- an `else_clause`, a `compound_statement`, or a
    /// single statement -- can never continue into the statement after the
    /// `if` it belongs to.
    ///
    /// Decided by the branch's LAST statement, the way the compiler decides
    /// reachability: a `return`, a `goto`, a call to a function that never
    /// returns (`exit()`, `abort()`, a `_Noreturn` error handler -- a
    /// `free()` before one cannot reach the code after the `if`),
    /// or an `if`/`else` whose two arms both cannot fall through. A block
    /// ends where its last statement ends, so nesting is looked through.
    ///
    /// NOT "a return somewhere inside". That reading -- the one this had
    /// until an earlier fix -- made `if (ie) { wps = malloc(n); if (!wps)
    /// return; free(wps); }` restore the pre-`if` freed set after the outer
    /// branch, because a return existed inside it, while the allocation the
    /// same branch made on its fall-through path stayed recorded. The block
    /// was then reported "not freed" at the end of every function with a
    /// guarded local declared inside a block: hostap's
    /// `ieee802_11_vendor_ie_concat` cluster, 41 sites over three files,
    /// and the `if (!p) return; free(p);` shape is the commonest guard
    /// there is. A branch that returns only on a nested path does fall
    /// through on the others, and what it freed and allocated on the way
    /// belongs to the code after the `if`.
    ///
    /// curl's wolfssl.c `if (result) { wolfSSL_SESSION_free(session); goto
    /// out; }` with no else and a second free below is why `goto` counts:
    /// keeping that branch's state read the second free as a double free on
    /// the path the goto never takes. What the goto path itself freed is not
    /// lost by restoring the pre-branch state: `analyze_goto` has already
    /// folded it into the label's entry state.
    ///
    /// `break` and `continue` join them since an earlier fix: both leave the
    /// branch, and the path state they carry is recorded for the loop's
    /// exit merge rather than folded into the statement after the `if`.
    fn branch_cannot_fall_through(&self, branch: &Node, source: &str) -> bool {
        Self::last_statement_of(branch)
            .is_some_and(|last| self.statement_cannot_fall_through(&last, source))
    }

    /// Whether control never continues past `stmt` to its next sibling.
    ///
    /// `continue` and `break` count: the statements after them in the loop
    /// body are not reached on that path. What the path holds is not lost --
    /// `record_loop_exit` captured it, and `merge_loop_exits` folds it into
    /// the code after the loop. A preprocessor arm is looked
    /// into (`preproc_arm_cannot_fall_through`), because a branch that ends
    /// `#ifdef X ... return; #endif }` ends there.
    fn statement_cannot_fall_through(&self, stmt: &Node, source: &str) -> bool {
        match stmt.kind() {
            "return_statement" | "goto_statement" | "continue_statement" | "break_statement" => {
                true
            }
            "compound_statement" | "else_clause" => self.branch_cannot_fall_through(stmt, source),
            "if_statement" => {
                let else_clause = stmt
                    .child_nodes()
                    .find(|child| child.kind() == "else_clause");
                match (stmt.child_by_field_name("consequence"), else_clause) {
                    (Some(consequence), Some(else_clause)) => {
                        self.branch_cannot_fall_through(&consequence, source)
                            && self.branch_cannot_fall_through(&else_clause, source)
                    }
                    _ => false,
                }
            }
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_else" => {
                let own = self.preproc_arm_cannot_fall_through(stmt, source);
                match stmt.child_by_field_name("alternative") {
                    // Every arm of the chain must end the branch: only one
                    // is compiled, and control falls through whichever one
                    // does not leave.
                    Some(alternative) => {
                        own && self.statement_cannot_fall_through(&alternative, source)
                    }
                    // A chain-less `#ifdef X ... #endif` is walked as
                    // coexisting with the code around it (see
                    // `visit_preproc_chain`), and it ends the branch on the
                    // same terms.
                    None => own,
                }
            }
            _ => crate::analyze::noreturn::is_noreturn_call_statement(
                stmt,
                source,
                self.noreturn_names,
            ),
        }
    }

    /// Whether one arm's OWN statements -- not the next arm's -- end by
    /// leaving.
    fn preproc_arm_cannot_fall_through(&self, arm: &Node, source: &str) -> bool {
        Self::preproc_arm_last_statement(arm)
            .is_some_and(|last| self.statement_cannot_fall_through(&last, source))
    }

    /// The last of an arm's own statements: everything but the directive's
    /// condition/name, the next arm, and comments.
    fn preproc_arm_last_statement<'n>(arm: &Node<'n>) -> Option<Node<'n>> {
        let skip = [
            arm.child_by_field_name("condition"),
            arm.child_by_field_name("name"),
            arm.child_by_field_name("alternative"),
        ];
        (0..arm.named_child_count())
            .rev()
            .filter_map(|i| arm.named_child(i))
            .find(|child| {
                Self::is_statement(child) && !skip.iter().flatten().any(|s| s.id() == child.id())
            })
    }

    /// Whether a `case` ends by leaving the function (or its enclosing
    /// loop): its last statement, which a `break` is not -- `break` exits
    /// the `switch` into the code after it.
    fn case_cannot_fall_through(&self, case: &Node, source: &str) -> bool {
        let value = case.child_by_field_name("value");
        (0..case.named_child_count())
            .rev()
            .filter_map(|i| case.named_child(i))
            .find(|child| Self::is_statement(child) && value.is_none_or(|v| v.id() != child.id()))
            .is_some_and(|last| {
                last.kind() != "break_statement"
                    && self.statement_cannot_fall_through(&last, source)
            })
    }

    /// The last statement of a branch, looking inside an `else_clause` and
    /// a `compound_statement`; a single unbraced statement is its own last.
    fn last_statement_of<'n>(branch: &Node<'n>) -> Option<Node<'n>> {
        let mut last = *branch;
        while matches!(last.kind(), "else_clause" | "compound_statement") {
            last = (0..last.named_child_count())
                .rev()
                .filter_map(|i| last.named_child(i))
                .find(Self::is_statement)?;
        }
        Some(last)
    }

    /// Whether a block's named child is a statement at all, as opposed to
    /// a comment or a stray directive the parser kept as a sibling.
    ///
    /// hostap's wpa_supplicant.c splits an `if`/`else if`/`else` chain with
    /// `#ifdef CONFIG_WPS ... #endif` around the middle arm, and tree-sitter
    /// then parses the `#endif` as a `preproc_call` INSIDE that arm's block,
    /// after its `return`. Reading the directive as the arm's last statement
    /// made the arm fall through, and the `os_free(wpa_ie)` before its
    /// `return` was reported again as a double free at the two frees below
    /// the chain. A directive is not where control ends up.
    fn is_statement(node: &Node) -> bool {
        !matches!(
            node.kind(),
            "comment" | "preproc_call" | "preproc_def" | "preproc_function_def" | "preproc_include"
        )
    }
}

/// Resolve the declared type of `left`'s field when `left`'s base is a cast
/// macro rather than a variable.
///
/// seL4 writes `REPLY_PTR(next_ptr)->replyPrev = call_stack_new(0, false)`,
/// where `#define REPLY_PTR(r) ((reply_t *) (r))`.
/// `resolve_field_expression_type` resolves a base through the declared-type
/// map, which is keyed on variable names, so a `call_expression` base has
/// nothing to look up. The field is the same value-typed `call_stack_t` the
/// guard already suppresses two lines further down on `reply->replyPrev`; only
/// how the base is spelled differs.
///
/// Expanding the invocation against the project's own macro table is the
/// name-independent route CLAUDE.md requires over a spelling heuristic: the
/// cast in the expansion is the type declaration the code actually gives for
/// that expression, and it comes from the project's `#define`, not from
/// anything this rule assumes about the name.
fn resolve_macro_based_field_type(
    left: &Node,
    source: &str,
    struct_field_types: &HashMap<String, HashMap<String, String>>,
    function_macros: &HashMap<String, FunctionMacro>,
) -> Option<String> {
    let field_node = left.child_by_field_name("field")?;
    let field_name = ast_utils::get_node_text_owned(&field_node, source);
    let argument = left.child_by_field_name("argument")?;
    let cast_type = macro_cast_pointer_type(&argument, source, function_macros)?;
    let struct_name = ast_utils::extract_struct_name_from_type(&cast_type)?;
    // Typedef aliases are already folded into the map, so an alias looks up
    // directly.
    struct_field_types
        .get(struct_name)?
        .get(&field_name)
        .cloned()
}

/// The pointer type a macro invocation casts to, or `None` if `base` is not a
/// call of a known function-like macro that expands to a leading pointer cast.
fn macro_cast_pointer_type(
    base: &Node,
    source: &str,
    function_macros: &HashMap<String, FunctionMacro>,
) -> Option<String> {
    if base.kind() != "call_expression" || function_macros.is_empty() {
        return None;
    }
    let function = base.child_by_field_name("function")?;
    if function.kind() != "identifier" {
        return None;
    }
    let name = ast_utils::get_node_text_owned(&function, source);
    let arguments = base.child_by_field_name("arguments")?;
    let args: Vec<String> = arguments
        .named_child_nodes()
        .map(|a| ast_utils::get_node_text_owned(&a, source))
        .collect();
    let expanded = macro_expand::expand_invocation(function_macros, &name, &args)?;
    leading_pointer_cast_type(&expanded)
}

/// The type of a leading pointer cast in `text`, after peeling redundant outer
/// parentheses: `((reply_t *) (r))` yields `reply_t *`.
///
/// Only a POINTER cast counts, and only one that has something after it to
/// apply to. `MACRO(x)->field` can only be a field access if the expansion
/// produced something dereferenceable, so a bare `(reply_t *)` with nothing
/// following it, or a non-pointer cast, means the expansion is not the base
/// this is trying to type and guessing further would be worse than declining.
fn leading_pointer_cast_type(text: &str) -> Option<String> {
    let mut s = text.trim();
    while let Some(inner) = strip_redundant_parens(s) {
        s = inner;
    }
    let close = matching_paren(s)?;
    let cast = s[1..close].trim();
    if s[close + 1..].trim().is_empty() || !cast.ends_with('*') {
        return None;
    }
    Some(cast.to_string())
}

/// `s` with one wrapping parenthesis pair removed, if `s` is entirely
/// parenthesised (`(a)(b)` is not, and is returned as `None`).
fn strip_redundant_parens(s: &str) -> Option<&str> {
    if matching_paren(s)? + 1 != s.len() {
        return None;
    }
    Some(s[1..s.len() - 1].trim())
}

/// Byte offset of the `)` matching the `(` that `s` must start with.
fn matching_paren(s: &str) -> Option<usize> {
    if !s.starts_with('(') {
        return None;
    }
    let mut depth = 0usize;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Names used through a pointer-shaped operation in `node`: `p->f`, `*p`,
/// `p[i]`, or a `p == NULL`/`p != NULL` comparison. Any one of these is
/// evidence that `p` really is a pointer even when its declarator carries no
/// `*` (a pointer typedef), which is what takes it back out of
/// `collect_value_only_locals`' candidate set.
///
/// `&p` is deliberately not evidence: taking the address of a plain value
/// local is ordinary C and says nothing about `p`'s own type.
/// The field-expression texts `node` uses in a pointer-shaped way: base of
/// `->`, base of a subscript, operand of a unary `*`, or either side of a
/// `==`/`!=` against `NULL`.
///
/// The field-target counterpart of [`pointer_shaped_operand_names`], which
/// yields bare identifiers only. Kept separate rather than widened, because
/// that function also feeds `collect_value_only_locals` -- whose candidate set
/// holds nothing but declared identifiers, so adding field texts there would
/// only cost a scan.
///
/// A `.` base is deliberately not evidence: `a.b` says nothing about whether
/// `a` is a pointer, and by the same token it says nothing about `b`.
fn pointer_shaped_field_texts(node: &Node, source: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut push_field = |n: Option<Node>| {
        if let Some(n) = n {
            if n.kind() == "field_expression" {
                names.push(ast_utils::get_node_text_owned(&n, source));
            }
        }
    };

    match node.kind() {
        "field_expression" => {
            let is_arrow = node
                .child_by_field_name("operator")
                .map(|op| ast_utils::get_node_text(&op, source) == "->")
                .unwrap_or(false);
            if is_arrow {
                push_field(node.child_by_field_name("argument"));
            }
        }
        "pointer_expression" => {
            let is_deref = node
                .child_by_field_name("operator")
                .map(|op| ast_utils::get_node_text(&op, source) == "*")
                .unwrap_or(false);
            if is_deref {
                push_field(node.child_by_field_name("argument"));
            }
        }
        "subscript_expression" => {
            push_field(node.child_by_field_name("argument"));
        }
        "binary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .map(|o| ast_utils::get_node_text_owned(&o, source))
                .unwrap_or_default();
            if op == "==" || op == "!=" {
                let left = node.child_by_field_name("left");
                let right = node.child_by_field_name("right");
                for (field, other) in [(left, right), (right, left)] {
                    let (Some(field), Some(other)) = (field, other) else {
                        continue;
                    };
                    if ast_utils::get_node_text(&other, source) == "NULL" {
                        push_field(Some(field));
                    }
                }
            }
        }
        _ => {}
    }
    names
}

fn pointer_shaped_operand_names(node: &Node, source: &str) -> Vec<String> {
    let mut names = Vec::new();
    match node.kind() {
        "field_expression" => {
            // Only `->` implies the base is a pointer; `.` does not.
            let is_arrow = node
                .child_by_field_name("operator")
                .map(|op| ast_utils::get_node_text(&op, source) == "->")
                .unwrap_or(false);
            if is_arrow {
                if let Some(arg) = node.child_by_field_name("argument") {
                    if arg.kind() == "identifier" {
                        names.push(ast_utils::get_node_text_owned(&arg, source));
                    }
                }
            }
        }
        "pointer_expression" => {
            let is_deref = node
                .child_by_field_name("operator")
                .map(|op| ast_utils::get_node_text(&op, source) == "*")
                .unwrap_or(false);
            if is_deref {
                if let Some(arg) = node.child_by_field_name("argument") {
                    if arg.kind() == "identifier" {
                        names.push(ast_utils::get_node_text_owned(&arg, source));
                    }
                }
            }
        }
        "subscript_expression" => {
            if let Some(arg) = node.child_by_field_name("argument") {
                if arg.kind() == "identifier" {
                    names.push(ast_utils::get_node_text_owned(&arg, source));
                }
            }
        }
        "binary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .map(|o| ast_utils::get_node_text_owned(&o, source))
                .unwrap_or_default();
            if op == "==" || op == "!=" {
                let left = node.child_by_field_name("left");
                let right = node.child_by_field_name("right");
                for (ident, other) in [(left, right), (right, left)] {
                    let (Some(ident), Some(other)) = (ident, other) else {
                        continue;
                    };
                    if ident.kind() == "identifier"
                        && ast_utils::get_node_text(&other, source) == "NULL"
                    {
                        names.push(ast_utils::get_node_text_owned(&ident, source));
                    }
                }
            }
        }
        _ => {}
    }
    names
}

/// Which outcome of an acquisition a
/// [`MemoryLeakAnalyzer::negative_result_test`] asks about.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ResultTest {
    /// True when the acquisition failed: `x == -1`, `x < 0`, `x <= -1`.
    Failure,
    /// True when it succeeded: `x != -1`, `x >= 0`, `x > -1`.
    Success,
}

/// What one file types the operand of an ordering test against, built on the
/// first such test ([`MemoryLeakAnalyzer::operand_is_pointer`]).
struct OperandTypes<'a> {
    visible: &'a VisibleTypes,
    pointer_typedefs: &'a HashSet<String>,
    function_pointer_typedefs: &'a HashSet<String>,
    model: IntFacts,
    facts: OnceCell<PointerFacts>,
    typedefs: OnceCell<HashMap<String, String>>,
}

impl OperandTypes<'_> {
    /// [`expr_type::typedefs_with_derivations`] over the visible table and the
    /// project's pointer typedef names.
    fn typedefs(&self, root: &Node, source: &str) -> &HashMap<String, String> {
        self.typedefs.get_or_init(|| {
            expr_type::typedefs_with_derivations(
                &self.visible.typedef_types,
                root,
                source,
                self.pointer_typedefs,
                self.function_pointer_typedefs,
            )
        })
    }
}

/// An operand [`MemoryLeakAnalyzer::negative_result_test`] can name: a variable, a field, or an
/// element.
fn is_tested_operand(node: &Node) -> bool {
    matches!(
        node.kind(),
        "identifier" | "field_expression" | "subscript_expression"
    )
}

/// The object a test of `node` reads. The value of a plain assignment is
/// what it stored into its left operand, so `(p = malloc(n)) == NULL` tests
/// `p` and `(st->fd = epoll_create(1)) < 0` tests `st->fd`, through any
/// parentheses. Anything that is not an assignment is returned unchanged,
/// parentheses included.
fn tested_operand(node: Node) -> Node {
    // `op.kind()` rather than `is_plain_assignment`: the anonymous operator
    // node's kind is its own spelling, so no source text is needed here.
    let mut inner = node;
    while inner.kind() == "parenthesized_expression" {
        match inner.named_child(0) {
            Some(child) => inner = child,
            None => return node,
        }
    }
    let plain = inner
        .child_by_field_name("operator")
        .is_some_and(|op| op.kind() == "=");
    if inner.kind() == "assignment_expression" && plain {
        if let Some(left) = inner.child_by_field_name("left") {
            return tested_operand(left);
        }
    }
    node
}

/// Whether `expr` assigns to the object spelled `name` with a plain `=`.
///
/// This compares spellings, which ADR-0006 warns against for resolving what
/// an occurrence refers to. It is sound here because both spellings come
/// from one expression: `name` is what a test inside `expr` reads, and an
/// assignment in the same expression cannot sit in a different scope, so the
/// same spelling there is the same object. The one exception is a GNU
/// statement expression, `({ char *p = ...; p = x; })`, whose block can
/// declare a `p` of its own. An assignment to that inner `p` would satisfy
/// this check for the outer one. A condition that opens a scope inside its
/// own test is rare enough that this is accepted rather than resolved.
fn assigns_to(expr: &Node, name: &str, source: &str) -> bool {
    query::find_descendants(*expr, |n| n.kind() == "assignment_expression")
        .into_iter()
        .any(|assignment| {
            is_plain_assignment(&assignment, source)
                && assignment
                    .child_by_field_name("left")
                    .is_some_and(|left| ast_utils::get_node_text(&left, source) == name)
        })
}

/// Whether anything under `node` may give the object spelled `name` a new
/// value: an assignment to it with any operator, a `++`/`--` of it, its
/// address taken (a callee handed `&name` may store through it), or a
/// declaration of the same name, whose object a later use of the spelling
/// would be.
///
/// This compares spellings, which ADR-0006 warns against for resolving what
/// an occurrence refers to. Here the answer only withholds a credit, so a
/// spelling that names some other object makes the check say yes and the
/// report stand; it never makes a write look absent.
fn writes_spelling(node: &Node, name: &str, source: &str) -> bool {
    let spelled = |n: Option<Node>| {
        n.map(peel_casts_and_parens)
            .is_some_and(|n| ast_utils::get_node_text(&n, source) == name)
    };
    !query::find_descendants(*node, |n| match n.kind() {
        "assignment_expression" => spelled(n.child_by_field_name("left")),
        "update_expression" => spelled(n.child_by_field_name("argument")),
        "pointer_expression" => {
            n.child_by_field_name("operator").map(|o| o.kind()) == Some("&")
                && spelled(n.child_by_field_name("argument"))
        }
        "identifier" => {
            ast_utils::get_node_text(&n, source) == name && declarator_utils::is_declared_name(&n)
        }
        _ => false,
    })
    .is_empty()
}

/// The operand whose value `node` has: the last operand of a comma
/// expression (`a, b, c` is `c`), through parentheses around it.
fn last_operand(node: Node) -> Node {
    let mut current = node;
    loop {
        match current.kind() {
            "comma_expression" => match current.child_by_field_name("right") {
                Some(right) => current = right,
                None => return current,
            },
            "parenthesized_expression" if current.id() != node.id() => {
                match current.named_child(0) {
                    Some(inner) if inner.kind() == "comma_expression" => current = inner,
                    _ => return current,
                }
            }
            _ => return current,
        }
    }
}

/// A constant whose truth value is false: `0`, `false` or `NULL`, through
/// parentheses.
fn is_false_constant(node: &Node, source: &str) -> bool {
    let inner = peel_casts_and_parens(*node);
    inner.kind() == "null"
        || inner.kind() == "false"
        || matches!(
            ast_utils::get_node_text(&inner, source),
            "0" | "NULL" | "false"
        )
}

/// The object a bare truth test of `node` reads: `p` of `(p = malloc(n))`
/// or of `p`, when it is a variable, a field or an element.
fn truthy_operand(node: &Node, source: &str) -> Option<String> {
    let tested = tested_operand(peel_casts_and_parens(*node));
    is_tested_operand(&tested).then(|| ast_utils::get_node_text_owned(&tested, source))
}
