// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

use super::super::{CertRule, RuleViolation};
use crate::analyze::context::{ConstPointeeParams, ProjectContext};
use crate::analyze::dead_regions;
use crate::analyze::file_types::{self, FileTypes};
use crate::analyze::macro_expand::{self, FunctionMacro};
use crate::manifest::Severity;
use crate::utility::cert_c::ast_utils::{self, ScopeDeclarations};
use crate::utility::cert_c::declarator_utils::{self, TypedefShape};
use crate::utility::cert_c::expr_type::{self, CType, TypeEnv};
use crate::utility::cert_c::node_children::NodeChildren;
use lang_parsing_substrate::query;
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use tree_sitter::Node;

pub struct Dcl13C {
    /// Function-like macro definitions from the prescan (project-wide, the
    /// scan target included). A macro invocation parses as a
    /// `call_expression`, and an element lvalue passed to it --
    /// `CHACHA20_QUARTERROUND(st[0], st[4], …)` -- is a write to `st` when
    /// the macro body assigns that parameter, which no real function call
    /// with the same shape could be. Handle only, per the
    /// project-context convention in `docs/design/internal-capability-catalog.md`.
    function_macros: RefCell<Arc<HashMap<String, FunctionMacro>>>,
    /// Names of typedefs that name a function type itself
    /// (`typedef int cb_t(int)`), from the prescan: a `cb_t *cb` parameter
    /// points to a function, which no `const` can qualify. Read only for a
    /// name no typedef of this file binds where the parameter is.
    function_typedef_names: RefCell<Arc<HashSet<String>>>,
    /// Each function's parameters declared pointer to const, from the
    /// prescan: a callee this file calls without declaring it.
    const_pointee_params: RefCell<Arc<HashMap<String, ConstPointeeParams>>>,
    /// Every definition of every function-like macro, from the prescan:
    /// what a macro call does with each argument, variadic ones included.
    function_macro_arms: RefCell<Arc<HashMap<String, Vec<macro_expand::ProjectMacroArm>>>>,
    /// Names only headers from outside the project define as macros (a
    /// system header's `#define printf(...) __printf_chk (...)`), from the
    /// prescan.
    implementation_macros: RefCell<Arc<HashSet<String>>>,
    /// Every object-like macro of string literals and names any scanned
    /// file or resolved header defines, from the prescan: a printf format
    /// spelled through one (`PFX "%s"`, `"%" PRIx64`).
    string_literal_macros: RefCell<Arc<HashMap<String, Vec<String>>>>,
}

impl Dcl13C {
    pub fn new() -> Self {
        Self {
            function_macros: RefCell::new(Arc::new(HashMap::new())),
            function_typedef_names: RefCell::default(),
            const_pointee_params: RefCell::default(),
            function_macro_arms: RefCell::default(),
            implementation_macros: RefCell::default(),
            string_literal_macros: RefCell::default(),
        }
    }
}

impl Default for Dcl13C {
    fn default() -> Self {
        Self::new()
    }
}

impl CertRule for Dcl13C {
    fn reads_header_facts(&self) -> bool {
        true
    }

    fn rule_id(&self) -> &'static str {
        "DCL13-C"
    }

    fn description(&self) -> &'static str {
        "Declare function parameters that are pointers to values not changed by the function as const"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn cert_id(&self) -> &'static str {
        "DCL13-C"
    }

    fn set_project_context(&self, context: &ProjectContext) {
        *self.function_macros.borrow_mut() = context.function_macros.clone();
        *self.function_typedef_names.borrow_mut() = context.function_typedef_names.clone();
        *self.const_pointee_params.borrow_mut() = context.const_pointee_params.clone();
        *self.function_macro_arms.borrow_mut() = context.function_macro_arms.clone();
        *self.implementation_macros.borrow_mut() = context.macros_defined_outside_project.clone();
        *self.string_literal_macros.borrow_mut() = context.string_literal_macros.clone();
    }

    /// Function definitions only. A prototype says nothing about what the
    /// function does with a pointee: `select(int, fd_set *readfds, ...)`
    /// writes through `readfds` whatever the parameter is called, and a
    /// definition elsewhere in the file may be another build's stub (an
    /// empty `static inline` in an `#else` arm). The finding is made where
    /// the body shows the pointee is left unchanged, and making that
    /// parameter `const` there makes every prototype follow.
    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        let macros = self.function_macros.borrow();
        let const_pointee_params = self.const_pointee_params.borrow();
        let arms = self.function_macro_arms.borrow();
        let implementation_macros = self.implementation_macros.borrow();
        let string_literal_macros = self.string_literal_macros.borrow();
        let file_string_literal_macros = OnceCell::new();
        let mut root = *node;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        let format_macros = FormatMacros {
            project: &string_literal_macros,
            file: &file_string_literal_macros,
            root,
            source,
        };
        let file_arms = OnceCell::new();
        let file_const_pointee_params = OnceCell::new();
        let file_type_macros = OnceCell::new();
        let macro_writes = MacroFreeWrites::default();
        let function_typedefs = self.function_typedef_names.borrow();
        let declarations = OnceCell::new();
        let types = file_types::of(source);
        let type_env = OnceCell::new();
        let mut violations = Vec::new();
        for func in query::find_descendants_of_kinds(*node, &["function_definition"]) {
            let candidates = candidate_params(&func, source, &function_typedefs);
            if candidates.is_empty() {
                continue;
            }
            let Some(body) = func.child_by_field_name("body") else {
                continue;
            };
            let declarations = declarations.get_or_init(|| ScopeDeclarations::indexed(root));
            let body_facts = BodyFacts::collect(
                &func,
                &body,
                &Reader {
                    source,
                    declarations,
                    types: types.as_ref(),
                    type_env: &type_env,
                    macros: &macros,
                    const_pointee_params: &const_pointee_params,
                    file_root: root,
                    file_const_pointee_params: &file_const_pointee_params,
                    file_type_macros: &file_type_macros,
                    arms: &arms,
                    implementation_macros: &implementation_macros,
                    format_macros: &format_macros,
                    file_arms: &file_arms,
                    macro_writes: &macro_writes,
                    keys: RefCell::default(),
                    shapes: RefCell::default(),
                },
            );
            for param in candidates {
                if body_facts.leaves_unchanged(param.key) {
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::Low,
                        message: format!(
                            "Pointer parameter '{}' is not modified and should be declared const",
                            param.name
                        ),
                        file_path: String::new(),
                        line: param.line,
                        column: param.column,
                        suggestion: Some(format!(
                            "Declare parameter as 'const <type> *{}'",
                            param.name
                        )),
                        ..Default::default()
                    });
                }
            }
        }
        violations
    }
}

/// A non-`const` pointer parameter of a function definition, to data.
struct Param {
    name: String,
    /// The parameter's declarator node id: the key every use of it in the
    /// body resolves to.
    key: usize,
    line: usize,
    column: usize,
}

/// The `function_declarator` that declares the function a definition
/// defines: the one whose own declarator is the function's name. A pointer
/// or parentheses may come between (`char *f(...)`, `int (*f(int))(int)`,
/// whose outer list is the returned pointer's). `None` when a function
/// declarator is applied directly to another: no C declaration is a
/// function returning a function, so that is a parse that recovered from
/// something else -- a run of file-scope function-pointer declarations a
/// macro prefix and suffix the parser could not read, swallowed into the
/// definition that follows them -- and none of its parameter lists is the
/// definition's.
fn own_function_declarator<'t>(func: &Node<'t>) -> Option<Node<'t>> {
    let mut declarator = func.child_by_field_name("declarator")?;
    loop {
        match declarator.kind() {
            "function_declarator" => {
                let mut inner = declarator.child_by_field_name("declarator")?;
                while inner.kind() == "parenthesized_declarator"
                    || inner.kind() == "attributed_declarator"
                {
                    inner = declarator_utils::inner_declarator(&inner)?;
                }
                match inner.kind() {
                    "identifier" => return Some(declarator),
                    "function_declarator" => return None,
                    _ => declarator = inner,
                }
            }
            "pointer_declarator" | "parenthesized_declarator" | "attributed_declarator" => {
                declarator = declarator_utils::inner_declarator(&declarator)?;
            }
            _ => return None,
        }
    }
}

/// The function's name, when its declarator is one [`own_function_declarator`]
/// reads.
fn function_name<'s>(function_declarator: &Node, source: &'s str) -> Option<&'s str> {
    let mut inner = function_declarator.child_by_field_name("declarator")?;
    while inner.kind() != "identifier" {
        inner = declarator_utils::inner_declarator(&inner)?;
    }
    Some(ast_utils::get_node_text(&inner, source))
}

/// The parameters of a function definition DCL13-C asks about: named,
/// pointers to data, and not already pointers to `const`.
fn candidate_params(func: &Node, source: &str, function_typedefs: &HashSet<String>) -> Vec<Param> {
    let Some(declarator) = own_function_declarator(func) else {
        return Vec::new();
    };
    // main()'s signature (int argc, char *argv[]) is mandated by the C
    // standard; requiring const on argv is incorrect.
    if function_name(&declarator, source) == Some("main") {
        return Vec::new();
    }
    let Some(list) = declarator.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut cursor = list.walk();
    let params: Vec<Node> = list
        .named_children(&mut cursor)
        .filter(|p| p.kind() == "parameter_declaration")
        .collect();
    params
        .iter()
        .filter_map(|p| candidate_param(p, source, function_typedefs))
        .collect()
}

/// One `parameter_declaration` as a [`Param`], when it is a non-`const`
/// pointer to data. A pointer to a function, spelled out
/// (`void (*cb)(int)`) or through a typedef of a function type
/// (`cb_t *cb`), is not one: a function cannot be `const`-qualified. A
/// parameter whose type is a typedef this file defines as a pointer to
/// non-`const` data (`typedef char *str;`, `str s`) is one.
fn candidate_param(
    param: &Node,
    source: &str,
    function_typedefs: &HashSet<String>,
) -> Option<Param> {
    let declarator = param.child_by_field_name("declarator")?;
    let mut cursor = param.walk();
    let qualified_const = param
        .children(&mut cursor)
        .any(|c| c.kind() == "type_qualifier" && ast_utils::get_node_text(&c, source) == "const");
    if qualified_const {
        return None;
    }
    // A pointee already `const` at the level this rule would qualify
    // (`void *const *data`, or a typedef of a const type in scope) leaves
    // nothing to ask for.
    if declarator_utils::declares_pointer_to_const(param, &declarator, source) {
        return None;
    }
    let type_name = param
        .child_by_field_name("type")
        .filter(|t| t.kind() == "type_identifier")
        .map(|t| ast_utils::get_node_text(&t, source));
    let ident = match declarator.kind() {
        "pointer_declarator" | "array_declarator" => {
            if declarator_utils::is_function_declarator(&declarator) {
                return None;
            }
            if let Some(name) = type_name {
                if names_function_type(param, name, source, function_typedefs) {
                    return None;
                }
            }
            declared_identifier(&declarator)?
        }
        "identifier" => {
            let name = type_name?;
            if !names_pointer_to_data(param, name, source) {
                return None;
            }
            declarator
        }
        _ => return None,
    };
    let name = ast_utils::get_node_text(&ident, source).to_string();
    let pos = declarator.start_position();
    Some(Param {
        name,
        key: declarator.id(),
        line: pos.row + 1,
        column: pos.column + 1,
    })
}

/// Whether `decl` lies outside every function definition.
fn at_file_scope(decl: &Node) -> bool {
    !std::iter::successors(decl.parent(), Node::parent).any(|n| n.kind() == "function_definition")
}

/// The parameter `name` of a function definition that encloses another
/// definition holding `ident`, innermost first, as its
/// `(parameter_declaration, declarator)`. A loop macro such as
/// `list_for_each(s) { … }` parses as a definition nested in the body, and
/// the resolver looks for parameters in the innermost definition only, so
/// the outer function's parameters read inside the loop would otherwise
/// resolve to nothing. In C's scope order they come before any file-scope
/// declaration of the name, and after every block declaration between, which
/// the resolver has already found.
fn enclosing_parameter<'t>(
    ident: &Node<'t>,
    name: &str,
    source: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    std::iter::successors(ident.parent(), Node::parent)
        .filter(|n| n.kind() == "function_definition")
        .skip(1)
        .find_map(|func| {
            let list = own_function_declarator(&func)?.child_by_field_name("parameters")?;
            let mut cursor = list.walk();
            let found = list
                .named_children(&mut cursor)
                .filter(|p| p.kind() == "parameter_declaration")
                .find_map(|p| {
                    let declarator = p.child_by_field_name("declarator")?;
                    let ident = declared_identifier(&declarator)?;
                    (ast_utils::get_node_text(&ident, source) == name).then_some((p, declarator))
                });
            found
        })
}

/// The function definition `node` is in, innermost.
fn innermost_function<'t>(node: &Node<'t>) -> Option<Node<'t>> {
    std::iter::successors(node.parent(), Node::parent).find(|n| n.kind() == "function_definition")
}

/// The parameter `name` of the innermost function definition holding `at`,
/// as its `(parameter_declaration, declarator)`.
fn own_parameter<'t>(at: &Node<'t>, name: &str, source: &str) -> Option<(Node<'t>, Node<'t>)> {
    let list =
        own_function_declarator(&innermost_function(at)?)?.child_by_field_name("parameters")?;
    let mut cursor = list.walk();
    let found = list
        .named_children(&mut cursor)
        .filter(|p| p.kind() == "parameter_declaration")
        .find_map(|p| {
            let declarator = p.child_by_field_name("declarator")?;
            let ident = declared_identifier(&declarator)?;
            (ast_utils::get_node_text(&ident, source) == name).then_some((p, declarator))
        });
    found
}

/// Whether the block declaration `decl` sits in a conditional arm that no
/// build compiles together with the signature of the function holding `at`:
/// the two arms' readable `defined` terms fix one macro both ways. Only a
/// declaration under a conditional inside that function is asked about,
/// since one outside it is in every build the function is; an arm whose
/// condition cannot be read fixes nothing, and the declaration stands.
fn excluded_by_signature(decl: &Node, at: &Node, source: &str) -> bool {
    let Some(func) = innermost_function(at) else {
        return false;
    };
    let in_arm_of_body = std::iter::successors(decl.parent(), Node::parent)
        .take_while(|n| n.id() != func.id())
        .any(|n| {
            matches!(
                n.kind(),
                "preproc_ifdef"
                    | "preproc_if"
                    | "preproc_elif"
                    | "preproc_elifdef"
                    | "preproc_else"
            )
        });
    if !in_arm_of_body {
        return false;
    }
    let Some(signature) = own_function_declarator(&func) else {
        return false;
    };
    let mut terms = dead_regions::arm_assumptions(decl, source);
    terms.extend(dead_regions::arm_assumptions(&signature, source));
    terms.extend(recovered_arm_terms(&func, source));
    terms
        .iter()
        .any(|(name, defined)| terms.contains(&(name.clone(), !defined)))
}

/// The `(macro, defined)` term of the arm a definition sits in when
/// recovery left that arm's directives as bare tokens of an `ERROR` node
/// rather than a conditional around it: `#ifdef X` / `void f(int *a)` /
/// `#else` / `void f(int *b)` / `#endif` / `{ … }` can parse as an `ERROR`
/// holding `#ifdef`, `X`, the first prototype and `#else`, followed by a
/// definition of the second signature whose own `ERROR` child holds the
/// `#endif` between its signature and body. Read only from the directives
/// attached to this definition: the `#else` right before it with a
/// prototype of the same function and `#ifdef X`/`#ifndef X` before that,
/// or `#ifdef X`/`#ifndef X` right before it. Any other shape reads nothing.
fn recovered_arm_terms(func: &Node, source: &str) -> Vec<(String, bool)> {
    recovered_arm_term(func, source).into_iter().collect()
}

fn recovered_arm_term(func: &Node, source: &str) -> Option<(String, bool)> {
    if func.parent()?.kind() != "ERROR" {
        return None;
    }
    let body = func.child_by_field_name("body")?;
    let mut cursor = func.walk();
    let endif_before_body = func.children(&mut cursor).any(|c| {
        c.kind() == "ERROR" && c.end_byte() <= body.start_byte() && {
            let mut inner = c.walk();
            let has_endif = c.children(&mut inner).any(|t| t.kind() == "#endif");
            has_endif
        }
    });
    if !endif_before_body {
        return None;
    }
    let name = function_name(&own_function_declarator(func)?, source)?;
    let mut prev = func.prev_sibling()?;
    let in_else = prev.kind() == "#else";
    if in_else {
        let prototype = prev.prev_sibling().filter(|d| d.kind() == "declaration")?;
        let declarator = prototype.child_by_field_name("declarator")?;
        if function_declarator_of(declarator).and_then(|d| function_name(&d, source)) != Some(name)
        {
            return None;
        }
        prev = prototype.prev_sibling()?;
    }
    let macro_name = Some(prev).filter(|n| n.kind() == "identifier")?;
    let directive = macro_name.prev_sibling()?;
    let defined = match directive.kind() {
        "#ifdef" => true,
        "#ifndef" => false,
        _ => return None,
    };
    Some((
        ast_utils::get_node_text(&macro_name, source).to_string(),
        defined != in_else,
    ))
}

/// The identifier a declarator chain declares.
fn declared_identifier<'t>(declarator: &Node<'t>) -> Option<Node<'t>> {
    let mut cur = *declarator;
    loop {
        if cur.kind() == "identifier" {
            return Some(cur);
        }
        cur = declarator_utils::inner_declarator(&cur)?;
    }
}

/// Whether `name`, the type of `param`, is a typedef of a function type:
/// the typedef of this file in scope there when there is one (ADR-0006),
/// else one the project declares.
fn names_function_type(
    param: &Node,
    name: &str,
    source: &str,
    function_typedefs: &HashSet<String>,
) -> bool {
    match typedef_shape_in_scope(param, name, source) {
        Some(shape) => shape.is_function && !shape.is_pointer,
        None => function_typedefs.contains(name),
    }
}

/// Whether `name`, the type of `param`, is a typedef this file defines in
/// scope there as a pointer to non-`const` data. A typedef only a header
/// defines is not read: a platform's opaque handle types (`HANDLE`, a
/// `va_list` that is a `char *`) are pointers no `const` on the parameter
/// can reach.
fn names_pointer_to_data(param: &Node, name: &str, source: &str) -> bool {
    if name == "va_list" {
        return false;
    }
    let Some(definition) = ast_utils::typedef_definition_in_scope(param, name, source) else {
        return false;
    };
    declarator_utils::pointer_typedef_names_in(&definition, source)
        .iter()
        .any(|n| n == name)
}

/// The shape of the declarator by which the typedef of this file in scope
/// at `node` defines `name`.
fn typedef_shape_in_scope(node: &Node, name: &str, source: &str) -> Option<TypedefShape> {
    let definition = ast_utils::typedef_definition_in_scope(node, name, source)?;
    declarator_utils::typedef_declarators(&definition)
        .iter()
        .map(|d| TypedefShape::of(d, source))
        .find(|shape| shape.name.as_deref() == Some(name))
}

/// Functions known to NOT modify their pointer arguments.
/// If a pointer parameter is passed to a function NOT in this list,
/// we conservatively assume the function may modify the pointed-to data.
const READ_ONLY_FUNCTIONS: &[&str] = &[
    // C stdio - output (read format string and args)
    // The printf family's `...` arguments depend on the format: see
    // `printf_argument_read`.
    // `vfprintf`'s stream is written: see `STREAM_FIRST_ARG_FUNCTIONS`.
    "vprintf", "puts", "fputs", "putchar", "fputc",
    "putc", // C stdio - file ops (don't modify pointer args)
    "ftell", "feof", "ferror", "fopen", // C string - read-only
    "strlen", "strcmp", "strncmp", "strchr", "strrchr", "strstr", "strpbrk", "strspn", "strcspn",
    "strerror", // C wide string - read-only
    "wcslen", "wcscmp", "wcsncmp", "wcschr", "wcsrchr", "wcsstr",
    // C memory - read-only
    "memcmp", "memchr",
    // C search/sort (bsearch reads the array; qsort modifies so NOT listed)
    "bsearch", // C string - duplication (reads source string)
    "strdup", "strndup", "wcsdup", // C conversion (first arg is read-only string)
    "atoi", "atol", "atof", "atoll", // C ctype
    "isalpha", "isdigit", "isalnum", "isspace", "isupper", "islower", "ispunct", "isprint",
    "iscntrl", "isxdigit", "isgraph", "toupper", "tolower", // C math
    "abs", "labs", "llabs", "fabs", "sqrt", "pow", "ceil", "floor", "log", "log10", "exp", "sin",
    "cos", "tan", // C assert / control flow
    "assert", "exit", "abort", "_exit", "_Exit", // POSIX - read-only for pointer args
    "write", "open", "close", "perror", "access",
];

/// Library functions that read their first argument and write through
/// another: `stat(path, &st)` fills `st`.
const READS_FIRST_ARG_ONLY: &[&str] = &["stat", "lstat"];

/// Library functions that write to the stream their first argument names
/// and read every other argument: the `FILE` object holds the stream's
/// position, buffer and error state, which output changes.
const STREAM_FIRST_ARG_FUNCTIONS: &[&str] = &["vfprintf", "vfwprintf"];

/// Library functions that read their first argument and return a pointer
/// into it, without `const`: `char *e = strchr(s, ':'); *e = 0;` writes
/// what `s` points to.
const RETURNS_INTO_FIRST_ARG: &[&str] = &[
    "strchr", "strrchr", "strstr", "strpbrk", "memchr", "wcschr", "wcsrchr", "wcsstr",
];

/// Functions whose first argument is a write destination. Passing
/// `param->field` as that argument writes memory `param` points to when the
/// member is an array (hostap's `os_memcpy(pasn->own_addr, addr,
/// ETH_ALEN)`); the member's type is not always known, so here any member
/// or element of the pointee counts.
const WRITE_DEST_FIRST_ARG_FUNCTIONS: &[&str] = &[
    "memcpy",
    "os_memcpy",
    "memmove",
    "os_memmove",
    "memset",
    "os_memset",
    "strcpy",
    "os_strlcpy",
    "strncpy",
];

/// What one function body reads with: the text, the file's declarations
/// and types, and the project's function-like macros.
struct Reader<'r, 't> {
    source: &'r str,
    declarations: &'r ScopeDeclarations<'t>,
    types: Option<&'r Rc<FileTypes>>,
    /// The file's type environment over its indexed tree, built when an
    /// expression is first typed.
    type_env: &'r OnceCell<Option<TypeEnv<'r>>>,
    macros: &'r HashMap<String, FunctionMacro>,
    /// Each function's parameters declared pointer to const, by the
    /// prototype any scanned file or resolved header gives.
    const_pointee_params: &'r HashMap<String, ConstPointeeParams>,
    /// The file's translation unit root.
    file_root: Node<'t>,
    /// The same for the prototypes this file itself gives anywhere, its
    /// `static` functions included, read once when a call first needs
    /// them: the project's table leaves out another file's statics.
    file_const_pointee_params: &'r OnceCell<HashMap<String, Vec<usize>>>,
    /// The file's own `#define`s of a pointer-to-const type, for a
    /// prototype in scope that spells its parameter's type through one.
    file_type_macros: &'r OnceCell<HashSet<String>>,
    /// Every definition of every function-like macro, variadic ones
    /// included.
    arms: &'r HashMap<String, Vec<macro_expand::ProjectMacroArm>>,
    /// Names only headers from outside the project define as macros.
    implementation_macros: &'r HashSet<String>,
    /// The object-like macros a printf format may be spelled through.
    format_macros: &'r FormatMacros<'r, 't>,
    /// This file's own function-like macro definitions, variadic ones
    /// included, read once when a call first needs them: a `.c` file's
    /// macros are not in the project's table.
    file_arms: &'r OnceCell<HashMap<String, Vec<macro_expand::MacroArm>>>,
    /// What each macro's replacement list may write of the caller's names.
    macro_writes: &'r MacroFreeWrites,
    /// Each identifier occurrence resolved so far, by node id.
    keys: RefCell<HashMap<usize, Option<Resolved>>>,
    /// Whether each expression typed so far is a pointer or an array, by
    /// node id: typing a member reads the record's definitions anew.
    shapes: RefCell<HashMap<usize, Option<Shape>>>,
}

/// Whether an expression's type is a pointer or an array.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Pointer,
    Array,
    Other,
}

/// What an identifier occurrence resolves to.
#[derive(Clone, Copy)]
struct Resolved {
    /// The declarator node id: one per declared object.
    key: usize,
    /// Declared in the function: a parameter, or a block-scope object
    /// without `static` or `extern`. Its value ends with the call.
    automatic: bool,
    /// A block-scope array or record object (not a parameter, which is a
    /// pointer whatever its declarator says): storage of this call.
    aggregate: bool,
    /// Its type can hold a pointer to the parameter's pointee as written:
    /// a pointer to non-`const`, an array, a record, or a type name. A
    /// pointer to `const` or an arithmetic object cannot.
    holds_pointer: bool,
}

/// Where an assignment's right-hand side goes.
enum Target {
    /// Into an automatic object of this call (a local pointer, or an
    /// element or member of a local array or record).
    Local(usize),
    /// Somewhere that outlives the call, as a pointer to non-`const`.
    Escapes,
    /// Nowhere a pointer to the pointee can be kept.
    Nowhere,
}

impl<'t> Reader<'_, 't> {
    fn text(&self, node: &Node) -> &str {
        ast_utils::get_node_text(node, self.source)
    }

    fn resolve(&self, ident: &Node<'t>) -> Option<Resolved> {
        if let Some(known) = self.keys.borrow().get(&ident.id()) {
            return *known;
        }
        let resolved = self.resolve_name_at(ident, self.text(ident));
        self.keys.borrow_mut().insert(ident.id(), resolved);
        resolved
    }

    /// The object `name` names where `at` is, by declaration.
    ///
    /// A block declaration in a conditional arm that no build compiles
    /// together with the function's own signature is not the one a use
    /// names: under `#ifdef A` / `void g(struct r *p0)` / `#else` /
    /// `void g(struct t *q)` / `#endif` with one shared body, an `#ifdef A`
    /// local `q` exists only in the builds that have no parameter `q`, and
    /// the shared `q->f = 1` names the parameter in every other build. The
    /// declaration resolver collects through conditional arms, so such a
    /// local is passed over for the function's own parameter of that name.
    fn resolve_name_at(&self, at: &Node<'t>, name: &str) -> Option<Resolved> {
        let found = self
            .declarations
            .resolve_identifier_declarator(at, name, self.source);
        match found {
            Some((decl, _)) if !at_file_scope(&decl) => {
                match own_parameter(at, name, self.source) {
                    Some(parameter) if excluded_by_signature(&decl, at, self.source) => {
                        Some(self.binder_past_excluded(at, name).unwrap_or(parameter))
                    }
                    _ => found,
                }
            }
            _ => enclosing_parameter(at, name, self.source).or(found),
        }
        .map(|(decl, declarator)| self.describe(&decl, &declarator))
    }

    /// The nearest block declaration of `name` around `at`, in the function
    /// holding it, that the signature's arm does not exclude: what binds the
    /// name once an excluded declaration is passed over, before the
    /// parameter. `None` when the next binder is the parameter.
    fn binder_past_excluded(&self, at: &Node<'t>, name: &str) -> Option<(Node<'t>, Node<'t>)> {
        let func = innermost_function(at)?;
        let decl = ast_utils::find_enclosing_declaration_where(at, name, self.source, &|d| {
            !excluded_by_signature(d, at, self.source)
        })?;
        if innermost_function(&decl).is_none_or(|f| f.id() != func.id()) {
            return None;
        }
        let declarator = ast_utils::declaration_declarator_for(&decl, name, self.source)?;
        Some((decl, declarator))
    }

    fn describe(&self, decl: &Node<'t>, declarator: &Node<'t>) -> Resolved {
        let parameter = decl.kind() == "parameter_declaration";
        let block_scope = decl.kind() == "declaration"
            && std::iter::successors(decl.parent(), Node::parent)
                .any(|n| n.kind() == "compound_statement")
            && !{
                let mut cursor = decl.walk();
                let static_or_extern = decl.children(&mut cursor).any(|c| {
                    c.kind() == "storage_class_specifier"
                        && matches!(self.text(&c), "static" | "extern")
                });
                static_or_extern
            };
        // A record only when it is declared as one: `struct s **pp` is a
        // pointer, and `*pp` is memory it points to.
        let aggregate = block_scope
            && (declarator.kind() == "array_declarator"
                || (!matches!(
                    declarator.kind(),
                    "pointer_declarator" | "function_declarator"
                ) && decl
                    .child_by_field_name("type")
                    .is_some_and(|t| matches!(t.kind(), "struct_specifier" | "union_specifier"))));
        let holds_pointer = !self.points_to_const(decl, declarator)
            && match declarator.kind() {
                "pointer_declarator" | "array_declarator" => true,
                _ => decl.child_by_field_name("type").is_some_and(|t| {
                    !matches!(t.kind(), "primitive_type" | "sized_type_specifier")
                }),
            };
        Resolved {
            key: declarator.id(),
            automatic: parameter || block_scope,
            aggregate,
            holds_pointer,
        }
    }

    /// Whether the declaration declares `declarator` a pointer to `const`
    /// (`const char *q`, `const T *const q`): `const` among its specifiers
    /// and one level of pointer.
    fn points_to_const(&self, decl: &Node, declarator: &Node) -> bool {
        let mut cursor = decl.walk();
        let const_specifier = decl
            .children(&mut cursor)
            .any(|c| c.kind() == "type_qualifier" && self.text(&c) == "const");
        const_specifier
            && matches!(
                declarator.kind(),
                "pointer_declarator" | "abstract_pointer_declarator"
            )
            && declarator_utils::inner_declarator(declarator)
                .is_none_or(|inner| !inner.kind().ends_with("pointer_declarator"))
    }

    fn type_is_pointer(&self, expr: &Node) -> bool {
        self.shape(expr) == Some(Shape::Pointer)
    }

    fn type_is_array(&self, expr: &Node) -> bool {
        self.shape(expr) == Some(Shape::Array)
    }

    /// Whether `expr`'s type is a pointer or an array, typed once per node.
    fn shape(&self, expr: &Node) -> Option<Shape> {
        if let Some(known) = self.shapes.borrow().get(&expr.id()) {
            return *known;
        }
        let shape = self
            .type_env
            .get_or_init(|| self.types.map(|t| t.env().in_tree(self.file_root)))
            .as_ref()
            .and_then(|env| expr_type::expr_type(expr, self.source, env))
            .map(|t| match t {
                CType::Pointer(_) => Shape::Pointer,
                CType::Array(_) => Shape::Array,
                _ => Shape::Other,
            });
        self.shapes.borrow_mut().insert(expr.id(), shape);
        shape
    }

    /// The identifiers whose value `expr`'s value may be, or point into
    /// what they point to: `p`, `(T *)p`, `p + n`, `c ? p : q`, `&p->m`,
    /// `&p[i]`, `p->arr` for an array member, a local array or record
    /// holding `p` (`v`, `v[0]`, `x.m`), and an initializer list or
    /// compound literal of any of these.
    fn roots(&self, expr: &Node<'t>, out: &mut Vec<Node<'t>>) {
        match expr.kind() {
            "identifier" => out.push(*expr),
            "parenthesized_expression" => {
                if let Some(inner) = expr.named_child(0) {
                    self.roots(&inner, out);
                }
            }
            "cast_expression" => {
                if let Some(value) = expr.child_by_field_name("value") {
                    self.roots(&value, out);
                }
            }
            // `p + n`, `n + p` and `p - n` point into what `p` does; `p - q`
            // of two pointers is a number.
            "binary_expression" => {
                let operator = expr
                    .child_by_field_name("operator")
                    .map(|op| self.text(&op))
                    .unwrap_or_default();
                let (Some(left), Some(right)) = (
                    expr.child_by_field_name("left"),
                    expr.child_by_field_name("right"),
                ) else {
                    return;
                };
                match operator {
                    "+" => {
                        self.roots(&left, out);
                        self.roots(&right, out);
                    }
                    "-" => {
                        let mut subtrahend = Vec::new();
                        self.roots(&right, &mut subtrahend);
                        if subtrahend.is_empty() {
                            self.roots(&left, out);
                        }
                    }
                    _ => {}
                }
            }
            "conditional_expression" => {
                for field in ["consequence", "alternative"] {
                    if let Some(side) = expr.child_by_field_name(field) {
                        self.roots(&side, out);
                    }
                }
            }
            "comma_expression" => {
                if let Some(right) = expr.child_by_field_name("right") {
                    self.roots(&right, out);
                }
            }
            "assignment_expression" => {
                if let Some(right) = expr.child_by_field_name("right") {
                    self.roots(&right, out);
                }
            }
            "update_expression" => {
                if let Some(argument) = expr.child_by_field_name("argument") {
                    self.roots(&argument, out);
                }
            }
            "pointer_expression" => {
                let Some(argument) = expr.child_by_field_name("argument") else {
                    return;
                };
                let address = expr
                    .child_by_field_name("operator")
                    .is_some_and(|op| self.text(&op) == "&");
                if address {
                    self.object_roots(&argument, out);
                } else if self.local_aggregate(&argument) || self.type_is_array(expr) {
                    self.object_roots(expr, out);
                }
            }
            "subscript_expression" => {
                let base = expr.child_by_field_name("argument");
                if base.is_some_and(|b| self.local_aggregate(&b)) || self.type_is_array(expr) {
                    self.object_roots(expr, out);
                }
            }
            "field_expression" if self.type_is_array(expr) || self.member_of_local(expr) => {
                self.object_roots(expr, out);
            }
            "initializer_list" | "compound_literal_expression" | "initializer_pair" => {
                let mut cursor = expr.walk();
                for child in expr.named_children(&mut cursor) {
                    self.roots(&child, out);
                }
            }
            "call_expression" => {
                let into_first = expr
                    .child_by_field_name("function")
                    .is_some_and(|f| RETURNS_INTO_FIRST_ARG.contains(&self.text(&f)));
                if into_first {
                    if let Some(first) = expr
                        .child_by_field_name("arguments")
                        .and_then(|a| a.named_child(0))
                    {
                        self.roots(&first, out);
                    }
                }
            }
            _ => {}
        }
    }

    /// The identifiers the object `lvalue` designates lies in, as
    /// [`Self::roots`] names them: `p` for `*p`, `p->m`, `p[i]` and members
    /// and elements of those; `x` for a local `x`, `x.m` or `x[i]`.
    fn object_roots(&self, lvalue: &Node<'t>, out: &mut Vec<Node<'t>>) {
        match lvalue.kind() {
            "identifier" => out.push(*lvalue),
            "parenthesized_expression" => {
                if let Some(inner) = lvalue.named_child(0) {
                    self.object_roots(&inner, out);
                }
            }
            "pointer_expression" => {
                if let Some(argument) = lvalue.child_by_field_name("argument") {
                    if self.local_aggregate(&argument) {
                        self.object_roots(&argument, out);
                    } else {
                        self.roots(&argument, out);
                    }
                }
            }
            "field_expression" => {
                let Some(argument) = lvalue.child_by_field_name("argument") else {
                    return;
                };
                let arrow = lvalue
                    .child_by_field_name("operator")
                    .is_some_and(|op| self.text(&op) == "->");
                if arrow {
                    self.roots(&argument, out);
                } else {
                    self.object_roots(&argument, out);
                }
            }
            "subscript_expression" => {
                let Some(argument) = lvalue.child_by_field_name("argument") else {
                    return;
                };
                if self.local_aggregate(&argument) {
                    self.object_roots(&argument, out);
                } else {
                    self.roots(&argument, out);
                    // `&p->a[i]` is in `*p` when `a` is an array member;
                    // through a member known to be a pointer it is memory
                    // `*p` only points to.
                    if argument.kind() == "field_expression" && !self.type_is_pointer(&argument) {
                        self.object_roots(&argument, out);
                    }
                }
            }
            "compound_literal_expression" => self.roots(lvalue, out),
            _ => {}
        }
    }

    /// Whether `expr` designates a block-scope array or record object of
    /// this call, or a member or element of one, so that its elements are
    /// this call's storage and not memory a pointer reaches.
    fn local_aggregate(&self, expr: &Node<'t>) -> bool {
        match expr.kind() {
            "identifier" => self.resolve(expr).is_some_and(|r| r.aggregate),
            "parenthesized_expression" => expr
                .named_child(0)
                .is_some_and(|e| self.local_aggregate(&e)),
            "field_expression" => {
                let dot = expr
                    .child_by_field_name("operator")
                    .is_some_and(|op| self.text(&op) == ".");
                dot && expr
                    .child_by_field_name("argument")
                    .is_some_and(|a| self.local_aggregate(&a))
            }
            "subscript_expression" => expr
                .child_by_field_name("argument")
                .is_some_and(|a| self.local_aggregate(&a)),
            _ => false,
        }
    }

    /// `x.m` (or `x.a.m`, `x[i].m`) of a local array or record `x`.
    fn member_of_local(&self, field: &Node<'t>) -> bool {
        let dot = field
            .child_by_field_name("operator")
            .is_some_and(|op| self.text(&op) == ".");
        dot && field
            .child_by_field_name("argument")
            .is_some_and(|a| self.local_aggregate(&a))
    }

    /// The pointers through which writing `lvalue` writes: `p` for `*p`,
    /// `p->m`, `p[i]`, `p->a[i]` and `p->s.m`. A local object, or a member or
    /// element of a local array or record, is this call's storage: writing
    /// it writes through nothing.
    fn written_through(&self, lvalue: &Node<'t>, out: &mut Vec<Node<'t>>) {
        match lvalue.kind() {
            "parenthesized_expression" => {
                if let Some(inner) = lvalue.named_child(0) {
                    self.written_through(&inner, out);
                }
            }
            "pointer_expression" => {
                if let Some(argument) = lvalue.child_by_field_name("argument") {
                    if self.local_aggregate(&argument) {
                        self.written_through(&argument, out);
                    } else {
                        self.roots(&argument, out);
                    }
                }
            }
            "field_expression" | "subscript_expression" if !self.local_aggregate(lvalue) => {
                self.object_roots(lvalue, out);
            }
            _ => {}
        }
    }

    /// Where storing into `lvalue` puts the stored value.
    fn target(&self, lvalue: &Node<'t>) -> Target {
        match lvalue.kind() {
            "parenthesized_expression" => match lvalue.named_child(0) {
                Some(inner) => self.target(&inner),
                None => Target::Nowhere,
            },
            "identifier" => match self.resolve(lvalue) {
                Some(r) if r.automatic && r.holds_pointer => Target::Local(r.key),
                Some(r) if r.automatic || !r.holds_pointer => Target::Nowhere,
                _ => Target::Escapes,
            },
            "field_expression" | "subscript_expression" => {
                if self.local_aggregate(lvalue) {
                    let mut bottom = Vec::new();
                    self.object_roots(lvalue, &mut bottom);
                    match bottom.first().and_then(|b| self.resolve(b)) {
                        Some(r) => Target::Local(r.key),
                        None => Target::Nowhere,
                    }
                } else {
                    Target::Escapes
                }
            }
            _ => Target::Escapes,
        }
    }

    /// Whether the callee `function` declares its parameter `index` a
    /// pointer to `const`, by the declaration of it this file has in scope:
    /// passing a pointer there writes nothing.
    fn callee_reads_only(&self, function: &Node<'t>, index: usize) -> bool {
        if function.kind() != "identifier" {
            return false;
        }
        let name = self.text(function);
        if let Some(read) = self.standard_printf_argument_read(function, name, index) {
            return read;
        }
        self.callee_named_reads_only(function, name, index)
    }

    /// [`printf_argument_read`] for a call of `function` that is the
    /// library's printf-family function: not the file's or project's macro
    /// of that name, nor a local object spelled like it (ADR-0006).
    fn standard_printf_argument_read(
        &self,
        function: &Node<'t>,
        name: &str,
        index: usize,
    ) -> Option<bool> {
        if !PRINTF_FAMILY.iter().any(|(n, _)| *n == name) {
            return None;
        }
        if self.names_a_macro(name) {
            let file_arms = self
                .file_arms
                .get_or_init(|| macro_expand::collect_function_macro_arms(self.source));
            if !printf_macro_is_the_implementation(
                name,
                self.macros,
                self.arms,
                file_arms,
                self.implementation_macros,
            ) {
                return None;
            }
        }
        if let Some((_, declarator)) =
            self.declarations
                .resolve_identifier_declarator(function, name, self.source)
        {
            function_declarator_of(declarator)?;
        }
        let args = function.parent()?.child_by_field_name("arguments")?;
        let &(_, format_at) = PRINTF_FAMILY.iter().find(|(n, _)| *n == name)?;
        if index > format_at {
            let format = args.named_child(format_at)?;
            if format.kind() == "identifier" && self.format_strings(&format).is_none() {
                return Some(false);
            }
        }
        printf_argument_read(name, &args, index, self.source, self.format_macros)
    }

    /// The macro tables a replacement list is read against.
    fn macro_tables<'s>(
        &'s self,
        file_arms: &'s HashMap<String, Vec<macro_expand::MacroArm>>,
    ) -> MacroTables<'s> {
        MacroTables {
            macros: self.macros,
            arms: self.arms,
            file_arms,
            implementation_macros: self.implementation_macros,
            format_macros: self.format_macros,
        }
    }

    /// Whether `name` is a function-like macro the file or the project
    /// defines.
    fn names_a_macro(&self, name: &str) -> bool {
        self.macros.contains_key(name)
            || self.arms.contains_key(name)
            || self
                .file_arms
                .get_or_init(|| macro_expand::collect_function_macro_arms(self.source))
                .contains_key(name)
    }

    /// Whether the call of the macro `name` whose callee is `at` passes, as
    /// its argument `format`, a printf format whose `...` argument `slot`
    /// is only read ([`ArmUses::formats`]); false where `at` calls another
    /// name, whose arguments are not this call's.
    fn call_site_format_reads(
        &self,
        at: &Node<'t>,
        name: &str,
        format: usize,
        slot: usize,
    ) -> bool {
        if at.kind() != "identifier" || self.text(at) != name {
            return false;
        }
        let Some(format) = at
            .parent()
            .filter(|c| c.kind() == "call_expression")
            .and_then(|c| c.child_by_field_name("arguments"))
            .and_then(|args| args.named_child(format))
        else {
            return false;
        };
        self.format_strings(&format)
            .is_some_and(|formats| formats.iter().all(|f| printf_slot_read(f, slot)))
    }

    /// [`FormatMacros::strings`] for a format in the file, except that an
    /// identifier the file declares, a local or a parameter spelled like
    /// some macro, is an object and no literal (ADR-0006).
    fn format_strings(&self, format: &Node<'t>) -> Option<Vec<String>> {
        if format.kind() == "identifier"
            && self
                .declarations
                .resolve_identifier_declarator(format, self.text(format), self.source)
                .is_some()
        {
            return None;
        }
        self.format_macros.strings(format, self.source)
    }

    /// [`Self::callee_reads_only`] for the function `name` names where `at`
    /// is.
    fn callee_named_reads_only(&self, at: &Node<'t>, name: &str, index: usize) -> bool {
        // Their standard prototypes take every argument after the
        // destination as a source to read (`const void *`, `const char *`).
        if READ_ONLY_FUNCTIONS.contains(&name)
            || (index > 0 && WRITE_DEST_FIRST_ARG_FUNCTIONS.contains(&name))
            || (index == 0 && READS_FIRST_ARG_ONLY.contains(&name))
            || (index > 0 && STREAM_FIRST_ARG_FUNCTIONS.contains(&name))
        {
            return true;
        }
        // A function-like macro reads its argument only when every
        // definition hands that parameter, whole, only to callees that read
        // only, and does nothing else with it but read, and so does the
        // function of that name where one is declared: the remedy is one
        // `const` that every build compiles with, so a write in any of them
        // wins.
        if self.names_a_macro(name) {
            let file_arms = self
                .file_arms
                .get_or_init(|| macro_expand::collect_function_macro_arms(self.source));
            let every_definition_reads = self
                .macro_writes
                .param_passed_to(name, index, &self.macro_tables(file_arms))
                .iter()
                .all(|found| {
                    found.as_ref().is_some_and(|found| {
                        found.passed.iter().all(|(callee, j)| {
                            callee != name && self.callee_named_reads_only(at, callee, *j)
                        }) && found.formats.iter().all(|&(format, slot)| {
                            self.call_site_format_reads(at, name, format, slot)
                        })
                    })
                });
            return every_definition_reads
                && self
                    .function_named_reads_only(at, name, index)
                    .unwrap_or(true);
        }
        self.function_named_reads_only(at, name, index)
            .unwrap_or(false)
    }

    /// Whether the function `name` declares parameter `index` one it only
    /// reads, by the declaration in scope at `at`, failing that the
    /// prototype the file gives elsewhere (a `static` defined below the
    /// call), failing that the one a header or another scanned file
    /// declares. `None` when nothing declares a function of that name.
    fn function_named_reads_only(&self, at: &Node<'t>, name: &str, index: usize) -> Option<bool> {
        let Some((_, declarator)) =
            self.declarations
                .resolve_identifier_declarator(at, name, self.source)
        else {
            let own = self.file_const_pointee_params.get_or_init(|| {
                ast_utils::const_pointee_parameter_indices(
                    &self.file_root,
                    self.source,
                    ast_utils::PrototypeScope::Visible,
                )
            });
            return own
                .get(name)
                .or_else(|| self.const_pointee_params.get(name).map(|c| &c.indices))
                .map(|indices| indices.contains(&index));
        };
        let Some(function_declarator) = function_declarator_of(declarator) else {
            return Some(false);
        };
        let Some(list) = function_declarator.child_by_field_name("parameters") else {
            return Some(false);
        };
        let mut cursor = list.walk();
        let Some(param) = list
            .named_children(&mut cursor)
            .filter(|p| matches!(p.kind(), "parameter_declaration" | "variadic_parameter"))
            .nth(index)
        else {
            return Some(false);
        };
        if param.kind() != "parameter_declaration" {
            return Some(false);
        }
        // An arithmetic parameter receives a copy of a value: no pointer.
        let arithmetic = param.child_by_field_name("type").is_some_and(|t| {
            matches!(
                t.kind(),
                "primitive_type" | "sized_type_specifier" | "enum_specifier"
            )
        });
        Some(match param.child_by_field_name("declarator") {
            Some(d) if arithmetic && d.kind() == "identifier" => true,
            Some(_) => ast_utils::parameter_points_to_const(
                &param,
                self.source,
                self.file_type_macros.get_or_init(|| {
                    ast_utils::const_pointer_type_macros(&self.file_root, self.source)
                }),
            ),
            None => false,
        })
    }
}

/// The `function_declarator` a declarator declares a function with, seen
/// through its pointer and parenthesized layers: `None` for an object.
fn function_declarator_of<'t>(declarator: Node<'t>) -> Option<Node<'t>> {
    let mut cur = declarator;
    loop {
        if cur.kind() == "function_declarator" {
            return Some(cur);
        }
        cur = declarator_utils::inner_declarator(&cur)?;
    }
}

/// The standard printf family, each with its format parameter's index.
const PRINTF_FAMILY: &[(&str, usize)] = &[
    ("printf", 0),
    ("fprintf", 1),
    ("sprintf", 1),
    ("snprintf", 2),
    ("wprintf", 0),
    ("fwprintf", 1),
    ("swprintf", 2),
];

/// Whether argument `index` of a call to the standard printf-family
/// function `name`, its arguments `args`, is only read; `None` when `name`
/// is not one. Before the format: the stream (its `FILE` object's
/// position, buffer and error state) and a `s*printf` destination are
/// written, and `snprintf`'s size read. The format is read. A `...` argument is read when
/// the format is a string literal after preprocessing (adjacent literals
/// and object-like macros of literals, `PFX "%s"`, `"%" PRIx64`, joined as
/// translation phase 6 joins them) and no conversion that consumes the
/// argument is `%n`, which stores through it: conversions pair with
/// arguments in order, or by their `%k$` number in a format that numbers
/// them. An argument past every conversion of an ordered format is
/// evaluated and ignored (C11 7.21.6.1p2), so read. Where the format may
/// be one of several strings (a macro defined differently in another arm),
/// the argument must be read under each. After a format that is not a
/// literal, any `...` argument may be one `%n` writes.
fn printf_argument_read(
    name: &str,
    args: &Node,
    index: usize,
    text: &str,
    format_macros: &FormatMacros,
) -> Option<bool> {
    let &(_, format_at) = PRINTF_FAMILY.iter().find(|(n, _)| *n == name)?;
    if index < format_at {
        return Some(index > 0);
    }
    if index == format_at {
        return Some(true);
    }
    let format = args.named_child(format_at)?;
    let Some(formats) = format_macros.strings(&format, text) else {
        return Some(false);
    };
    let slot = index - format_at - 1;
    Some(formats.iter().all(|format| printf_slot_read(format, slot)))
}

/// Whether the printf format `format` only reads `...` argument `slot` (0
/// the first).
fn printf_slot_read(format: &str, slot: usize) -> bool {
    use crate::utility::cert_c::format_slots::{self, Reading};
    if let Some(by_argument) = format_slots::printf_positional_arguments(format) {
        return by_argument
            .get(slot)
            .is_some_and(|conversions| !conversions.is_empty() && !conversions.contains(&'n'));
    }
    match format_slots::printf_reading(format) {
        Reading::OtherFamily => false,
        reading => reading.spec(slot).is_none_or(|spec| !spec.ends_with('n')),
    }
}

/// What handing a macro's parameter `tracked` to the standard printf-family
/// function `name` as argument `index` of `args`, in the replacement list
/// `text`, does with the macro call's argument. Where `__VA_ARGS__` stands
/// at or before the format (`#define DBG(...) fprintf(stderr,
/// __VA_ARGS__)`), the format is one of the call's own arguments, and so it
/// is where the format is a named parameter (`#define LOG(fmt, ...)
/// printf(fmt, __VA_ARGS__)`): the argument's slot is known, and whether
/// it is read is the call site's format's to say ([`Use::Format`]). An
/// argument whose place among the call's arguments `__VA_ARGS__` makes
/// unknown may be anything, `%n`'s included.
fn printf_use_in_body(
    name: &str,
    args: &Node,
    index: usize,
    text: &str,
    format_macros: &FormatMacros,
    tracked: &Tracked,
) -> Use {
    let verdict = |read: bool| if read { Use::Read } else { Use::Write };
    let Some(&(_, format_at)) = PRINTF_FAMILY.iter().find(|(n, _)| *n == name) else {
        return Use::Write;
    };
    // The stream or destination is written; `snprintf`'s size is read.
    let before_format = |at: usize| at > 0;
    let spelled: Vec<&str> = args
        .named_child_nodes()
        .map(|a| {
            if a.kind() == "identifier" {
                ast_utils::get_node_text(&a, text)
            } else {
                ""
            }
        })
        .collect();
    let variadic_at = tracked
        .variadic
        .and_then(|(_, v)| spelled.iter().position(|s| *s == v));
    let tracked_is_variadic = tracked
        .variadic
        .is_some_and(|(_, v)| spelled.get(index) == Some(&v));
    // Where the argument stands among the call's arguments once
    // `__VA_ARGS__` is spread.
    let at = if tracked_is_variadic {
        index + tracked.offset
    } else {
        index
    };
    if let Some(v) = variadic_at {
        if v < index && !tracked_is_variadic {
            return Use::Write;
        }
        if v <= format_at {
            let Some((start, _)) = tracked.variadic else {
                return Use::Write;
            };
            if v + 1 != spelled.len() {
                return Use::Write;
            }
            return match at.cmp(&format_at) {
                std::cmp::Ordering::Less => verdict(before_format(at)),
                std::cmp::Ordering::Equal => Use::Read,
                std::cmp::Ordering::Greater => {
                    Use::Format(start + (format_at - v), at - format_at - 1)
                }
            };
        }
    }
    match at.cmp(&format_at) {
        std::cmp::Ordering::Less => verdict(before_format(at)),
        std::cmp::Ordering::Equal => Use::Read,
        std::cmp::Ordering::Greater => {
            let slot = at - format_at - 1;
            let Some(format) = args.named_child(format_at) else {
                return Use::Write;
            };
            let format_text = ast_utils::get_node_text(&format, text);
            if format.kind() == "identifier" {
                if let Some(param) = tracked.params.iter().position(|p| p == format_text) {
                    return Use::Format(param, slot);
                }
            }
            match format_macros.strings(&format, text) {
                Some(formats) => verdict(formats.iter().all(|f| printf_slot_read(f, slot))),
                None => Use::Write,
            }
        }
    }
}

/// What one replacement list is read against: the function-like macros it
/// may invoke, and the object-like ones a printf format in it may be
/// spelled through.
#[derive(Clone, Copy)]
struct MacroTables<'a> {
    macros: &'a HashMap<String, FunctionMacro>,
    arms: &'a HashMap<String, Vec<macro_expand::ProjectMacroArm>>,
    file_arms: &'a HashMap<String, Vec<macro_expand::MacroArm>>,
    implementation_macros: &'a HashSet<String>,
    format_macros: &'a FormatMacros<'a, 'a>,
}

impl MacroTables<'_> {
    /// [`printf_macro_is_the_implementation`] for `name`.
    fn printf_implementation(&self, name: &str) -> bool {
        printf_macro_is_the_implementation(
            name,
            self.macros,
            self.arms,
            self.file_arms,
            self.implementation_macros,
        )
    }
}

/// The object-like macros of string literals and names a printf format may
/// be spelled through: the file's own for a name it defines, else every
/// one a scanned file or resolved header makes.
struct FormatMacros<'a, 't> {
    project: &'a HashMap<String, Vec<String>>,
    /// The file's own, read when a format first needs them.
    file: &'a OnceCell<HashMap<String, Vec<String>>>,
    root: Node<'t>,
    source: &'a str,
}

/// How deep object-like macros of a format are followed, and how many
/// alternative strings one format may stand for, before it counts as not
/// a literal.
const MAX_FORMAT_MACRO_DEPTH: usize = 8;
const MAX_FORMAT_ALTERNATIVES: usize = 16;

impl FormatMacros<'_, '_> {
    /// The strings the expression `node` may be after preprocessing, each
    /// as written between its quotes; `None` when it is not one, or not
    /// only string literals and object-like macros of them.
    fn strings(&self, node: &Node, text: &str) -> Option<Vec<String>> {
        let parts: Vec<Node> = match node.kind() {
            "concatenated_string" => node.named_child_nodes().collect(),
            "string_literal" | "identifier" => vec![*node],
            _ => return None,
        };
        let mut out = vec![String::new()];
        for part in parts {
            let alternatives = match part.kind() {
                "string_literal" => {
                    vec![crate::utility::cert_c::format_slots::string_literal_text(
                        &part, text,
                    )?]
                }
                "identifier" => self.expand(ast_utils::get_node_text(&part, text), 0)?,
                _ => return None,
            };
            out = joined(&out, &alternatives)?;
        }
        Some(out)
    }

    /// The strings the object-like macro `name` may expand to.
    fn expand(&self, name: &str, depth: usize) -> Option<Vec<String>> {
        if depth >= MAX_FORMAT_MACRO_DEPTH {
            return None;
        }
        use crate::utility::cert_c::format_slots::{self, LiteralToken};
        let own = self
            .file
            .get_or_init(|| format_slots::string_literal_macros(&self.root, self.source));
        let definitions = own.get(name).or_else(|| self.project.get(name))?;
        let mut out = Vec::new();
        for body in definitions {
            let mut strings = vec![String::new()];
            for token in format_slots::literal_tokens(body)? {
                let alternatives = match token {
                    LiteralToken::String(s) => vec![s],
                    LiteralToken::Name(n) => self.expand(&n, depth + 1)?,
                };
                strings = joined(&strings, &alternatives)?;
            }
            out.extend(strings);
            if out.len() > MAX_FORMAT_ALTERNATIVES {
                return None;
            }
        }
        out.sort();
        out.dedup();
        Some(out)
    }
}

/// Each of `prefixes` followed by each of `suffixes`; `None` past
/// [`MAX_FORMAT_ALTERNATIVES`].
fn joined(prefixes: &[String], suffixes: &[String]) -> Option<Vec<String>> {
    if prefixes.len() * suffixes.len() > MAX_FORMAT_ALTERNATIVES {
        return None;
    }
    Some(
        prefixes
            .iter()
            .flat_map(|p| suffixes.iter().map(move |s| format!("{p}{s}")))
            .collect(),
    )
}

/// What a function body does with pointers, read once for all of its
/// parameters.
struct BodyFacts {
    /// `target <- sources`: a local object that may come to hold a pointer
    /// into what any source object points to.
    edges: HashMap<usize, Vec<usize>>,
    /// Objects through which the body writes, or whose value it hands to a
    /// callee that may write through it, returns, or stores where it
    /// outlives the call as a pointer to non-`const`.
    written: HashSet<usize>,
}

/// The values a pointer variable takes in turn. A plain `p = value;` that
/// every run of the body executes once, before what follows it (a statement
/// of the body, or of a block nested in it, in a function without `goto` or
/// labels), starts a new value of `p`: an occurrence after it, and its own
/// left operand, name that value, linked to what `p` held before only
/// through the roots of `value`. `data = malloc(n); return data;` returns
/// nothing of what `data` pointed to on entry.
#[derive(Default)]
struct Versions {
    /// Per object: `(byte after the assignment, the new value's key)`, in
    /// order.
    by_key: HashMap<usize, Vec<(usize, usize)>>,
    /// The left operand of each such assignment: the new value's key.
    left: HashMap<usize, usize>,
}

impl Versions {
    fn of<'t>(body: &Node<'t>, reader: &Reader<'_, 't>) -> Self {
        let mut versions = Versions::default();
        let jumps = query::find_first_descendant(*body, |n| {
            matches!(n.kind(), "goto_statement" | "labeled_statement")
        });
        if jumps.is_some() {
            return versions;
        }
        let mut blocks = vec![*body];
        while let Some(block) = blocks.pop() {
            let mut cursor = block.walk();
            for statement in block.named_children(&mut cursor) {
                match statement.kind() {
                    "compound_statement" => blocks.push(statement),
                    "expression_statement" => {
                        let Some(assignment) = statement
                            .named_child(0)
                            .filter(|a| a.kind() == "assignment_expression")
                        else {
                            continue;
                        };
                        let plain = assignment
                            .child_by_field_name("operator")
                            .is_some_and(|op| reader.text(&op) == "=");
                        let Some(left) = assignment
                            .child_by_field_name("left")
                            .filter(|l| plain && l.kind() == "identifier")
                        else {
                            continue;
                        };
                        if let Some(r) = reader.resolve(&left) {
                            if r.automatic && r.holds_pointer {
                                versions
                                    .by_key
                                    .entry(r.key)
                                    .or_default()
                                    .push((statement.end_byte(), assignment.id()));
                                versions.left.insert(left.id(), assignment.id());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for values in versions.by_key.values_mut() {
            values.sort_unstable();
        }
        versions
    }

    /// The key of the value of the object `key` that the occurrence `node`
    /// names.
    fn key_at(&self, node: &Node, key: usize) -> usize {
        if let Some(&value) = self.left.get(&node.id()) {
            return value;
        }
        self.by_key
            .get(&key)
            .and_then(|values| {
                values
                    .iter()
                    .rev()
                    .find(|(after, _)| *after <= node.start_byte())
            })
            .map_or(key, |&(_, value)| value)
    }
}

impl BodyFacts {
    fn collect<'t>(func: &Node<'t>, body: &Node<'t>, reader: &Reader<'_, 't>) -> Self {
        let mut edges: Vec<(usize, Vec<Node<'t>>)> = Vec::new();
        let mut written: Vec<Node<'t>> = Vec::new();
        let mut written_keys: Vec<(Node<'t>, usize)> = Vec::new();
        let versions = Versions::of(body, reader);
        let returns_const = returns_pointer_to_const(func, reader);
        let mut stack = vec![*body];
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            stack.extend(node.children(&mut cursor));
            match node.kind() {
                "init_declarator" => {
                    let (Some(declarator), Some(value)) = (
                        node.child_by_field_name("declarator"),
                        node.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    let mut roots = Vec::new();
                    reader.roots(&value, &mut roots);
                    if roots.is_empty() {
                        continue;
                    }
                    let Some(ident) = declared_identifier(&declarator) else {
                        continue;
                    };
                    match reader.resolve(&ident) {
                        Some(r) if r.automatic && r.holds_pointer => {
                            edges.push((versions.key_at(&ident, r.key), roots))
                        }
                        Some(r) if r.automatic || !r.holds_pointer => {}
                        _ => written.extend(roots),
                    }
                }
                "assignment_expression" => {
                    let Some(left) = node.child_by_field_name("left") else {
                        continue;
                    };
                    reader.written_through(&left, &mut written);
                    let plain = node
                        .child_by_field_name("operator")
                        .is_some_and(|op| reader.text(&op) == "=");
                    let Some(right) = node.child_by_field_name("right").filter(|_| plain) else {
                        continue;
                    };
                    let mut roots = Vec::new();
                    reader.roots(&right, &mut roots);
                    if roots.is_empty() {
                        continue;
                    }
                    match reader.target(&left) {
                        Target::Local(key) => edges.push((versions.key_at(&left, key), roots)),
                        Target::Escapes => written.extend(roots),
                        Target::Nowhere => {}
                    }
                }
                "update_expression" => {
                    if let Some(argument) = node.child_by_field_name("argument") {
                        reader.written_through(&argument, &mut written);
                    }
                }
                "call_expression" => {
                    collect_call(&node, reader, &mut written);
                    macro_free_writes(&node, reader, &mut written_keys);
                }
                "return_statement" if !returns_const => {
                    if let Some(value) = node.named_child(0) {
                        reader.roots(&value, &mut written);
                    }
                }
                _ => {}
            }
        }
        let mut by_target: HashMap<usize, Vec<usize>> = HashMap::new();
        for (target, roots) in edges {
            for root in roots {
                if let Some(r) = reader.resolve(&root) {
                    by_target
                        .entry(versions.key_at(&root, r.key))
                        .or_default()
                        .push(target);
                }
            }
        }
        BodyFacts {
            edges: by_target,
            written: written
                .iter()
                .filter_map(|n| reader.resolve(n).map(|r| versions.key_at(n, r.key)))
                .chain(written_keys.iter().map(|(n, key)| versions.key_at(n, *key)))
                .collect(),
        }
    }

    /// Whether nothing the body does writes what the parameter `key` points
    /// to, through it or through any local that may come to hold a pointer
    /// into it, and no such pointer outlives the call as a pointer to
    /// non-`const`.
    fn leaves_unchanged(&self, key: usize) -> bool {
        let mut seen = HashSet::from([key]);
        let mut work = vec![key];
        while let Some(object) = work.pop() {
            if self.written.contains(&object) {
                return false;
            }
            for &next in self.edges.get(&object).into_iter().flatten() {
                if seen.insert(next) {
                    work.push(next);
                }
            }
        }
        true
    }
}

/// A call's arguments: each that may carry a pointer into a parameter's
/// pointee is written unless the callee is known to read only.
fn collect_call<'t>(call: &Node<'t>, reader: &Reader<'_, 't>, written: &mut Vec<Node<'t>>) {
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };
    let function = call.child_by_field_name("function");
    let name = function.map(|f| reader.text(&f)).unwrap_or_default();
    let read_only = READ_ONLY_FUNCTIONS.contains(&name);
    let macro_writes = macro_written_indices(name, reader.macros);
    let mut cursor = args.walk();
    for (index, arg) in args.named_children(&mut cursor).enumerate() {
        if !read_only {
            let mut roots = Vec::new();
            reader.roots(&arg, &mut roots);
            // A copy's source `&x` copies the bytes of `x` itself, a pointer
            // into the pointee when `x` holds one: the copy may outlive the
            // call.
            let copies_a_pointer = index > 0
                && WRITE_DEST_FIRST_ARG_FUNCTIONS.contains(&name)
                && is_address_of(&arg, reader);
            if !roots.is_empty()
                && (copies_a_pointer
                    || !function.is_some_and(|f| reader.callee_reads_only(&f, index)))
            {
                written.extend(roots);
            }
        }
        if index == 0 && WRITE_DEST_FIRST_ARG_FUNCTIONS.contains(&name) {
            reader.object_roots(&arg, written);
        }
        // A function-like macro substitutes the argument text, so an
        // element or member passed to one whose body assigns that
        // parameter (`CHACHA20_QUARTERROUND(st[0], st[4], …)` expanding to
        // `st[0] += st[4]; …`) is written. Which parameters a macro assigns
        // comes from `macro_expand::macro_writes_param_indices`, which
        // expands the body, nested macros included.
        if macro_writes.contains(&index) {
            reader.written_through(&arg, written);
        }
    }
}

/// Whether `expr` is `&x` of a variable `x`, through parentheses and casts.
fn is_address_of(expr: &Node, reader: &Reader) -> bool {
    match expr.kind() {
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|e| is_address_of(&e, reader)),
        "cast_expression" => expr
            .child_by_field_name("value")
            .is_some_and(|e| is_address_of(&e, reader)),
        "pointer_expression" => {
            expr.child_by_field_name("operator")
                .is_some_and(|op| reader.text(&op) == "&")
                && expr
                    .child_by_field_name("argument")
                    .is_some_and(|a| a.kind() == "identifier")
        }
        _ => false,
    }
}

/// The parameters the function-like macro `name` assigns, if it is one.
fn macro_written_indices(name: &str, macros: &HashMap<String, FunctionMacro>) -> Vec<usize> {
    if !macros.contains_key(name) {
        return Vec::new();
    }
    macro_expand::macro_writes_param_indices(macros, name, macro_expand::Live::All)
        .into_iter()
        .collect()
}

/// The objects a function-like macro invocation reaches through the names
/// its replacement list uses without declaring them: `#define ALERT(t)
/// pend_alert(ssl, t)` names the caller's `ssl`, resolved where the
/// invocation is. Each counts as written unless every use of it in the
/// replacement list, nested macros included, is a whole argument of a callee
/// known to read only.
fn macro_free_writes<'t>(
    call: &Node<'t>,
    reader: &Reader<'_, 't>,
    keys: &mut Vec<(Node<'t>, usize)>,
) {
    let Some(function) = call
        .child_by_field_name("function")
        .filter(|f| f.kind() == "identifier")
    else {
        return;
    };
    let name = reader.text(&function);
    if !reader.macros.contains_key(name) {
        return;
    }
    let file_arms = reader
        .file_arms
        .get_or_init(|| macro_expand::collect_function_macro_arms(reader.source));
    let written = reader
        .macro_writes
        .written_free_names(name, &reader.macro_tables(file_arms));
    for free in written.iter() {
        let writes = free.written
            || free
                .passed
                .iter()
                .any(|(callee, index)| !reader.callee_named_reads_only(&function, callee, *index));
        if !writes {
            continue;
        }
        if let Some(r) = reader.resolve_name_at(&function, &free.name) {
            keys.push((function, r.key));
        }
    }
}

/// Per macro name, the identifiers its replacement lists (nested macros
/// included) use without declaring them and may write through: built once
/// per macro, since a macro is invoked at many calls.
#[derive(Default)]
struct MacroFreeWrites {
    by_macro: RefCell<HashMap<String, Rc<Vec<FreeName>>>>,
    /// Per (macro, argument index), per definition: `None` when that
    /// definition may write through the argument itself, else each
    /// `(callee, argument index)` it is handed to whole.
    by_param: RefCell<HashMap<(String, usize), Rc<ArgumentUses>>>,
}

/// Per definition of a macro, what it does with one argument: `None` for a
/// definition that may write through it, else what [`ArmUses`] lists.
type ArgumentUses = Vec<Option<ArmUses>>;

/// What one definition of a macro does with an argument it does not write
/// through.
#[derive(Default)]
struct ArmUses {
    /// Each `(callee, argument index)` it hands the argument to whole.
    passed: Vec<(String, usize)>,
    /// Each `(format, slot)` where it hands the argument to the standard
    /// printf family as `...` argument `slot` of a format the call of the
    /// macro passes as its argument `format`: read when that argument is a
    /// literal whose conversion for `slot` is not `%n`.
    formats: Vec<(usize, usize)>,
}

/// One identifier a macro uses without declaring it: whether some use
/// writes through it or keeps it, and else each `(callee, argument index)`
/// it is handed to whole, which the caller's declarations decide.
struct FreeName {
    name: String,
    written: bool,
    passed: Vec<(String, usize)>,
}

/// What one use of a macro's free name or parameter does with it.
enum Use {
    Read,
    Write,
    Passed(String, usize),
    /// `...` argument `slot` of a printf-family call whose format is the
    /// macro call's argument at this index ([`ArmUses::formats`]).
    Format(usize, usize),
}

/// The macro parameter whose uses a replacement list is searched for, and
/// where its argument stands: the named parameters, and the variadic one
/// with the index of its first argument and how far past it the argument
/// is.
struct Tracked<'a> {
    params: &'a [String],
    variadic: Option<(usize, &'a str)>,
    offset: usize,
}

impl MacroFreeWrites {
    fn param_passed_to(&self, name: &str, index: usize, tables: &MacroTables) -> Rc<ArgumentUses> {
        let key = (name.to_string(), index);
        if let Some(found) = self.by_param.borrow().get(&key) {
            return Rc::clone(found);
        }
        let result = Rc::new(param_uses(name, index, tables));
        self.by_param.borrow_mut().insert(key, Rc::clone(&result));
        result
    }

    fn written_free_names(&self, name: &str, tables: &MacroTables) -> Rc<Vec<FreeName>> {
        let macros = tables.macros;
        if let Some(found) = self.by_macro.borrow().get(name) {
            return Rc::clone(found);
        }
        let mut free = HashSet::new();
        let mut seen = HashSet::new();
        macro_free_names(name, macros, &mut seen, &mut free);
        let mut names: Vec<String> = free.into_iter().collect();
        names.sort();
        let mut written: Vec<FreeName> = names
            .into_iter()
            .map(|name| FreeName {
                name,
                written: false,
                passed: Vec::new(),
            })
            .collect();
        let mut parser = tree_sitter::Parser::new();
        let parsed = parser.set_language(&crate::parser::c_language()).is_ok();
        for m in seen.iter().flat_map(|n| macro_definitions(n, macros)) {
            let may_write = macro_expand::identifiers_body_may_write(&m.body);
            let wrapped = format!("void dcl13_macro_body(void) {{\n{}\n;}}\n", m.body);
            let tree = if parsed {
                parser.parse(&wrapped, None)
            } else {
                None
            };
            let used = macro_expand::body_identifiers(&m.body);
            for free in written.iter_mut().filter(|f| !f.written) {
                if may_write.contains(&free.name) {
                    free.written = true;
                    continue;
                }
                let Some(tree) = &tree else {
                    free.written |= used.contains(&free.name);
                    continue;
                };
                let is_macro = |n: &str| macros.contains_key(n) && !tables.printf_implementation(n);
                let found_uses = uses(
                    &tree.root_node(),
                    &wrapped,
                    &free.name,
                    &is_macro,
                    tables,
                    None,
                );
                if has_unparsed_occurrence(&tree.root_node(), &wrapped, &free.name) {
                    free.written = true;
                    continue;
                }
                for u in found_uses {
                    match u {
                        Use::Read => {}
                        Use::Write | Use::Format(..) => free.written = true,
                        Use::Passed(callee, index) => free.passed.push((callee, index)),
                    }
                }
            }
        }
        let written = Rc::new(written);
        self.by_macro
            .borrow_mut()
            .insert(name.to_string(), Rc::clone(&written));
        written
    }
}

/// What each of the macro `name`'s definitions does with argument
/// `index`: `None` for one that may write through it or takes fewer
/// arguments, else each callee it hands the argument to whole. Every
/// definition the project makes is listed, variadic ones included: an
/// argument past the named parameters is the variadic one, and handing
/// `__VA_ARGS__` on passes it at the same distance past where
/// `__VA_ARGS__` stands.
fn param_uses(name: &str, index: usize, tables: &MacroTables) -> ArgumentUses {
    let MacroTables {
        macros,
        arms,
        file_arms,
        ..
    } = *tables;
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(&crate::parser::c_language()).is_err() {
        return Vec::new();
    }
    // The file's own definitions and every header's; failing both, the
    // expansion table's (whose variadic parameter, if any, is spelled
    // `...` or `args...` in its list).
    let mut definitions: Vec<macro_expand::MacroArm> = file_arms
        .get(name)
        .into_iter()
        .flatten()
        .cloned()
        .chain(arms.get(name).into_iter().flatten().map(|a| a.arm.clone()))
        .collect();
    if definitions.is_empty() {
        definitions = macro_definitions(name, macros)
            .into_iter()
            .map(|m| {
                let mut arm = macro_expand::MacroArm::from(m);
                if let Some(last) = arm.params.last().cloned() {
                    if let Some(named) = last.strip_suffix("...") {
                        arm.params.pop();
                        let spelled = if named.trim().is_empty() {
                            "__VA_ARGS__".to_string()
                        } else {
                            named.trim().to_string()
                        };
                        arm.variadic = Some((arm.params.len(), spelled));
                    }
                }
                arm
            })
            .collect();
    }
    definitions
        .iter()
        .map(|arm| {
            let (param, offset) = match (arm.params.get(index), &arm.variadic) {
                (Some(param), _) => (param.clone(), 0),
                (None, Some((start, spelled))) if index >= *start => {
                    (spelled.clone(), index - start)
                }
                _ => return None,
            };
            let body = swallowed_commas_spelled_plainly(&arm.body, &param);
            if macro_expand::identifiers_body_may_write(&body).contains(&param) {
                return None;
            }
            let wrapped = format!("void dcl13_macro_body(void) {{\n{body}\n;}}\n");
            let tree = parser.parse(&wrapped, None)?;
            let mut found = ArmUses::default();
            let is_macro = |n: &str| {
                (macros.contains_key(n) || arms.contains_key(n)) && !tables.printf_implementation(n)
            };
            let tracked = Tracked {
                params: &arm.params,
                variadic: arm.variadic.as_ref().map(|(start, v)| (*start, v.as_str())),
                offset,
            };
            let found_uses = uses(
                &tree.root_node(),
                &wrapped,
                &param,
                &is_macro,
                tables,
                Some(&tracked),
            );
            if has_unparsed_occurrence(&tree.root_node(), &wrapped, &param) {
                return None;
            }
            for u in found_uses {
                match u {
                    Use::Read => {}
                    Use::Write => return None,
                    Use::Passed(callee, j) => found.passed.push((callee, j + offset)),
                    Use::Format(format, slot) => found.formats.push((format, slot)),
                }
            }
            Some(found)
        })
        .collect()
}

/// Whether the parsed replacement list `root`, of `text`, spells `name`
/// somewhere its parse holds no token of it: outside string and character
/// literals and comments, and not as an operand of `#` or `##`, but inside
/// text the parse read as no C (`cas_##bits(dst, ...)`, a paste that
/// leaves the rest of its line a directive's text). What such an
/// occurrence does is unknown.
fn has_unparsed_occurrence(root: &Node, text: &str, name: &str) -> bool {
    let mut tokens = HashSet::new();
    let mut opaque = Vec::new();
    let mut stack = vec![*root];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "comment" | "string_literal" | "char_literal") {
            opaque.push(node.byte_range());
            continue;
        }
        if node.child_count() == 0 {
            if node.utf8_text(text.as_bytes()).ok() == Some(name) {
                tokens.insert(node.start_byte());
            }
            continue;
        }
        stack.extend(node.children(&mut node.walk()));
    }
    let bytes = text.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0;
    while i < bytes.len() {
        if let Some(range) = opaque.iter().find(|r| r.contains(&i)) {
            i = range.end;
            continue;
        }
        if !is_word(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_word(bytes[i]) {
            i += 1;
        }
        if &text[start..i] != name || tokens.contains(&start) {
            continue;
        }
        let pasted_or_stringized =
            text[..start].trim_end().ends_with('#') || text[i..].trim_start().starts_with("##");
        if !pasted_or_stringized {
            return true;
        }
    }
    false
}

/// `body` with GNU's `, ## __VA_ARGS__` (or `, ## args`) spelled `,
/// __VA_ARGS__`: the paste only drops the comma when nothing is passed, and
/// as written it is no C expression to parse.
fn swallowed_commas_spelled_plainly(body: &str, variadic: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(at) = rest.find("##") {
        let after = rest[at + 2..].trim_start();
        let before = rest[..at].trim_end();
        if before.ends_with(',')
            && after.starts_with(variadic)
            && !after[variadic.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
        {
            out.push_str(before);
            out.push(' ');
            rest = after;
        } else {
            out.push_str(&rest[..at + 2]);
            rest = &rest[at + 2..];
        }
    }
    out.push_str(rest);
    out
}

/// Whether some occurrence of `name` in the parsed replacement list `root`
/// may carry its value somewhere it can be written through: handed to a
/// callee that may write through that parameter, stored, returned, or its
/// address taken. A dereference, a member or element read, a comparison,
/// `sizeof`, and a callee's name are reads; an assignment through it is
/// [`macro_expand::identifiers_body_may_write`]'s.
fn uses(
    root: &Node,
    text: &str,
    name: &str,
    is_macro: &dyn Fn(&str) -> bool,
    tables: &MacroTables,
    tracked: Option<&Tracked>,
) -> Vec<Use> {
    query::find_descendants_of_kind(*root, "identifier")
        .into_iter()
        .filter(|n| ast_utils::get_node_text(n, text) == name)
        .map(|occurrence| use_of(occurrence, text, is_macro, tables.format_macros, tracked))
        .collect()
}

fn use_of(
    occurrence: Node,
    text: &str,
    is_macro: &dyn Fn(&str) -> bool,
    format_macros: &FormatMacros,
    tracked: Option<&Tracked>,
) -> Use {
    let verdict = |w: bool| if w { Use::Write } else { Use::Read };
    let mut cur = occurrence;
    // Whether `cur` still carries the pointer value (not a member or
    // element read through it).
    let mut pointer = true;
    while let Some(parent) = cur.parent() {
        let field = |f: &str| {
            parent
                .child_by_field_name(f)
                .is_some_and(|c| c.id() == cur.id())
        };
        match parent.kind() {
            "parenthesized_expression" | "cast_expression" => {}
            "binary_expression" => {
                let op = parent
                    .child_by_field_name("operator")
                    .map(|o| ast_utils::get_node_text(&o, text))
                    .unwrap_or_default();
                let offset = op == "+" || (op == "-" && field("left"));
                if !(pointer && offset) {
                    return Use::Read;
                }
            }
            "conditional_expression" => {
                if field("condition") {
                    return Use::Read;
                }
            }
            "pointer_expression" => {
                let op = parent
                    .child_by_field_name("operator")
                    .map(|o| ast_utils::get_node_text(&o, text))
                    .unwrap_or_default();
                if op == "&" {
                    // `&p` hands on the variable itself; `&p->m` a pointer
                    // into what it points to.
                    if pointer {
                        return Use::Write;
                    }
                    pointer = true;
                } else {
                    return Use::Read;
                }
            }
            "field_expression" | "subscript_expression" => {
                if !field("argument") {
                    return Use::Read;
                }
                pointer = false;
            }
            // A member handed on whole may be an array member, a pointer
            // into the pointee: the callee decides, as for the pointer.
            "argument_list" if !pointer && cur.kind() != "field_expression" => {
                return Use::Read;
            }
            "argument_list" => {
                let Some(call) = parent.parent().filter(|c| c.kind() == "call_expression") else {
                    return Use::Write;
                };
                let index = {
                    let mut cursor = parent.walk();
                    let position = parent
                        .named_children(&mut cursor)
                        .position(|a| a.id() == cur.id())
                        .unwrap_or(0);
                    position
                };
                let callee = call
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "identifier")
                    .map(|f| ast_utils::get_node_text(&f, text));
                return match callee {
                    Some(callee) if READ_ONLY_FUNCTIONS.contains(&callee) => Use::Read,
                    Some(callee) if STREAM_FIRST_ARG_FUNCTIONS.contains(&callee) => {
                        verdict(index == 0)
                    }
                    Some(callee) if is_macro(callee) => Use::Write,
                    Some(callee) => match tracked {
                        Some(tracked) if PRINTF_FAMILY.iter().any(|(n, _)| *n == callee) => {
                            printf_use_in_body(callee, &parent, index, text, format_macros, tracked)
                        }
                        _ => {
                            match printf_argument_read(callee, &parent, index, text, format_macros)
                            {
                                Some(read) => verdict(!read),
                                None => Use::Passed(callee.to_string(), index),
                            }
                        }
                    },
                    None => Use::Write,
                };
            }
            "call_expression" => return verdict(!field("function")),
            "sizeof_expression"
            | "expression_statement"
            | "if_statement"
            | "while_statement"
            | "do_statement"
            | "for_statement"
            | "switch_statement"
            | "unary_expression" => return Use::Read,
            _ => return verdict(pointer),
        }
        cur = parent;
    }
    verdict(pointer)
}

/// Whether the function-like macro `name`, a standard printf-family name,
/// is the implementation's own form of that function rather than a
/// project's wrapper: only headers from outside the project define it, or
/// every definition is a call of a name reserved to the implementation
/// (C11 7.1.3: `__` or `_` and a capital), as glibc's and Apple's
/// fortified `#define printf(...) __printf_chk (...)` and `#define
/// sprintf(str, ...) __builtin___sprintf_chk (...)` are. A call of it is
/// the standard function's, read as one.
fn printf_macro_is_the_implementation(
    name: &str,
    macros: &HashMap<String, FunctionMacro>,
    arms: &HashMap<String, Vec<macro_expand::ProjectMacroArm>>,
    file_arms: &HashMap<String, Vec<macro_expand::MacroArm>>,
    implementation_macros: &HashSet<String>,
) -> bool {
    if !PRINTF_FAMILY.iter().any(|(n, _)| *n == name) {
        return false;
    }
    let own = file_arms.get(name);
    if own.is_none() && implementation_macros.contains(name) {
        return true;
    }
    let bodies: Vec<&str> = own
        .into_iter()
        .flatten()
        .map(|a| a.body.as_str())
        .chain(
            arms.get(name)
                .into_iter()
                .flatten()
                .map(|a| a.arm.body.as_str()),
        )
        .chain(
            macro_definitions(name, macros)
                .into_iter()
                .map(|m| m.body.as_str()),
        )
        .collect();
    !bodies.is_empty() && bodies.iter().all(|body| calls_a_reserved_name(body))
}

/// Whether the replacement list `body` is a call of a name reserved to the
/// implementation: `__printf_chk (...)`, `__builtin___sprintf_chk (...)`.
fn calls_a_reserved_name(body: &str) -> bool {
    let body = body.trim_start();
    let end = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(body.len());
    let (callee, rest) = body.split_at(end);
    let reserved = callee.starts_with("__")
        || (callee.starts_with('_') && callee[1..].starts_with(|c: char| c.is_ascii_uppercase()));
    reserved && rest.trim_start().starts_with('(')
}

/// The definitions of the macro `name`: the one expansions use and every
/// live alternative.
fn macro_definitions<'m>(
    name: &str,
    macros: &'m HashMap<String, FunctionMacro>,
) -> Vec<&'m FunctionMacro> {
    let Some(m) = macros.get(name) else {
        return Vec::new();
    };
    std::iter::once(m)
        .chain(m.alternatives.iter().flatten())
        .collect()
}

/// The identifiers the replacement lists of `name`, and of the macros they
/// invoke, use without declaring them as a parameter; `seen` collects every
/// macro visited.
fn macro_free_names(
    name: &str,
    macros: &HashMap<String, FunctionMacro>,
    seen: &mut HashSet<String>,
    free: &mut HashSet<String>,
) {
    if !seen.insert(name.to_string()) {
        return;
    }
    for m in macro_definitions(name, macros) {
        for ident in macro_expand::body_identifiers(&m.body) {
            if macros.contains_key(&ident) {
                macro_free_names(&ident, macros, seen, free);
            } else if !m.params.contains(&ident) {
                free.insert(ident);
            }
        }
    }
}

/// Whether the function returns a pointer to `const`, so a pointer into a
/// parameter's pointee it returns cannot be written through by the caller.
fn returns_pointer_to_const(func: &Node, reader: &Reader) -> bool {
    match func.child_by_field_name("declarator") {
        Some(d) if d.kind() == "pointer_declarator" => {
            let mut cursor = func.walk();
            let const_specifier = func
                .children(&mut cursor)
                .any(|c| c.kind() == "type_qualifier" && reader.text(&c) == "const");
            const_specifier
                && declarator_utils::inner_declarator(&d)
                    .is_some_and(|inner| inner.kind() == "function_declarator")
        }
        _ => false,
    }
}
