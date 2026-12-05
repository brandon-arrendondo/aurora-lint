// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! STR02-C: Sanitize data passed to complex subsystems
//!
//! This rule detects when string data is passed to complex subsystems (command
//! processors, databases, external programs) without proper sanitization, which
//! can lead to injection vulnerabilities.
//!
//! Resolves macro aliases (#define SYSTEM system) via project context.
//!
//! Uses intra-function taint tracking: only flags system()/popen() calls when
//! the argument is tainted by external input sources (recv, scanf, fgets, etc.).
//!
//! Also covers SQL injection (CWE-89) and LDAP injection (CWE-90), through
//! the calls in `QUERY_SINKS`: `sqlite3_exec`, `sqlite3_get_table`,
//! `mysql_query`, `mysql_real_query` and `PQexec` run a SQL statement
//! built from one string, and the OpenLDAP `ldap_search*` calls read their
//! filter argument as an RFC 4515 filter, so they are exactly the "complex
//! subsystem" this rule's CERT text describes -- the same shape as
//! `system()`/`popen()`, just a different interpreter. The
//! `sqlite3_prepare*` calls are sinks too: a statement prepared from a
//! string built from input is injected as surely as one executed at once.
//! Only bound parameters are safe, and a literal statement with `?`
//! placeholders is never reported, since a literal argument never is.
//!
//! `query_buffer_inputs_all_validated` recognizes one real-world defensive
//! shape found while validating this against hostap: a raw
//! tainted var explicitly checked against a project-local allow-list
//! function (`if (!valid_db_string(x)) return NULL;`) before being
//! `snprintf`'d into the query buffer, even though STR02-C has no way to
//! know that validator's name in advance.
//!
//! Parameters are tainted-by-default (external input), but
//! `collect_literal_only_static_params` lifts that default for
//! a `static` function's parameter when every call site *in this same
//! file* passes a string literal at that position -- e.g. hostap's
//! `db_table_exists(sqlite3 *db, const char *name)`, reimplemented as a
//! `static` helper in 3 files and called only as `db_table_exists(db,
//! "pseudonyms")` / `db_table_exists(db, "reauth")`, no longer flags
//! `name`. Deliberately scoped to `static` functions and literal-only
//! observations rather than reusing prescan's project-wide
//! `callsite_param_tainted`/`callsite_param_taint_observed` bits (as
//! FIO30-C does): those bits call an argument "tainted" only when a
//! *recognized* taint source produced it, so a pointer parameter fed by a
//! deeper taint chain the narrow call-site scan can't see (e.g. hostap's
//! `db_update_milenage_sqn(struct milenage_parameters *m)`, where `m`
//! carries an EAP-AKA IMSI read over a socket several calls upstream)
//! would read as "observed, not tainted" and get wrongly suppressed --
//! confirmed by a full-hostap rerun during this task's validation, which
//! went from 3 residual findings to 0 under that broader signal. The
//! narrower literal-only signal has no such failure mode: a string literal
//! is unconditionally safe regardless of how deep the taint analysis goes.
//!
//! Two more FP shapes found adjudicating hostap's remaining findings
//! , both fixed:
//!
//! - `is_char_loop_validated_before` recognizes an inline char-allowlist
//!   validation loop (`for (i = 0; i < len; i++) { if (allowed) continue;
//!   return -1; }`) as a validator alongside `is_validated_before`'s
//!   call-shaped guard -- hostap's `eap_user_sqlite_get` validates its
//!   identity string exactly this way before building a query from it.
//! - `TAINT_OVERWRITE_PROPAGATORS` (the subset of `TAINT_PROPAGATORS`
//!   that overwrite dest from scratch, e.g. `snprintf`/`strcpy`, as
//!   opposed to append-style `strcat`) clears a variable's taint when one
//!   of these calls rewrites it from non-tainted sources -- hostap's
//!   `eap_user_db.c` reuses one `cmd` buffer for two queries in the same
//!   function; the second is a pure literal, but without this fix `cmd`
//!   stayed tainted from the first query's build for the rest of the
//!   function.
//!
//! ## Non-compliant example:
//!
//! ```c
//! char buffer[512];
//! sprintf(buffer, "/bin/mail %s < /tmp/email", addr);
//! system(buffer);  // User-controlled addr can inject commands
//! ```
//!
//! ```c
//! char query[256];
//! sprintf(query, "SELECT * FROM users WHERE name='%s'", username);
//! sqlite3_exec(db, query, 0, 0, &errmsg);  // User-controlled username can inject SQL
//! ```
//!
//! ## Compliant solution:
//!
//! ```c
//! // Use execl() instead of system() to avoid shell interpretation
//! execl("/bin/mail", "mail", addr, (char *)NULL);
//! ```
//!
//! ```c
//! // Use a parameterized query instead of building SQL from a string
//! sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name=?", -1, &stmt, NULL);
//! sqlite3_bind_text(stmt, 1, username, -1, SQLITE_STATIC);
//! ```

use super::super::{CertRule, RuleViolation};
use crate::analyze::cfg;
use crate::analyze::const_eval;
use crate::analyze::context::ProjectContext;
use crate::analyze::context::ScopedTable;
use crate::analyze::function_summary::FunctionSummary;
use crate::manifest::Severity;
use crate::utility::cert_c::ast_utils::{
    declares_static, get_node_text, get_sanitized_node_text, static_macro_names_in_scope,
    tree_root, IdentifierBinding, ScopeDeclarations,
};
use crate::utility::cert_c::node_children::NodeChildren;
use crate::utility::cert_c::thread_api;
use lang_parsing_substrate::query;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tree_sitter::Node;

/// Functions whose return values or output parameters introduce tainted data.
const TAINT_SOURCES: &[&str] = &[
    "recv", "recvfrom", "recvmsg", "read", "fread", "fgets", "fgetws", "gets", "scanf", "fscanf",
    "sscanf", "getenv", "getchar", "getwchar", "fgetc", "fgetwc", "getc", "getwc", "gets_s",
    "fgets_s", "wscanf", "fwscanf", "swscanf",
];

/// Functions that copy/concatenate taint: if any source arg is tainted,
/// the destination becomes tainted. (dest is typically first arg.)
/// `_snprintf` and `_snwprintf` are the Microsoft C runtime's spellings.
const TAINT_PROPAGATORS: &[&str] = &[
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "sprintf",
    "snprintf",
    "_snprintf",
    "memcpy",
    "memmove",
    "wcscpy",
    "wcsncpy",
    "wcscat",
    "wcsncat",
    "swprintf",
    "_snwprintf",
];

/// What a query sink's string argument is read as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Interpreter {
    Sql,
    Ldap,
}

/// Calls that hand one string to an interpreter other than the shell, with
/// the index of that argument: a SQL statement, or an LDAP search filter
/// (RFC 4515), for the OpenLDAP calls and their Windows spellings. A
/// statement prepared from a string (`sqlite3_prepare_v2`)
/// is built from that string as much as one executed at once; only its
/// bound parameters are not, and a literal statement with `?` placeholders
/// is never reported. The OpenLDAP search calls take the filter fourth.
const QUERY_SINKS: &[(&str, usize, Interpreter)] = &[
    ("sqlite3_exec", 1, Interpreter::Sql),
    ("sqlite3_get_table", 1, Interpreter::Sql),
    ("sqlite3_prepare", 1, Interpreter::Sql),
    ("sqlite3_prepare_v2", 1, Interpreter::Sql),
    ("sqlite3_prepare_v3", 1, Interpreter::Sql),
    ("sqlite3_prepare16", 1, Interpreter::Sql),
    ("sqlite3_prepare16_v2", 1, Interpreter::Sql),
    ("sqlite3_prepare16_v3", 1, Interpreter::Sql),
    ("mysql_query", 1, Interpreter::Sql),
    ("mysql_real_query", 1, Interpreter::Sql),
    ("PQexec", 1, Interpreter::Sql),
    // libpq's calls that run or prepare a statement from its text: the
    // parameters these take are bound, the statement text is not.
    ("PQexecParams", 1, Interpreter::Sql),
    ("PQprepare", 2, Interpreter::Sql),
    ("PQsendQuery", 1, Interpreter::Sql),
    ("PQsendQueryParams", 1, Interpreter::Sql),
    ("PQsendPrepare", 2, Interpreter::Sql),
    ("mysql_send_query", 1, Interpreter::Sql),
    ("mysql_stmt_prepare", 1, Interpreter::Sql),
    ("ldap_search", 3, Interpreter::Ldap),
    ("ldap_search_s", 3, Interpreter::Ldap),
    ("ldap_search_st", 3, Interpreter::Ldap),
    ("ldap_search_ext", 3, Interpreter::Ldap),
    ("ldap_search_ext_s", 3, Interpreter::Ldap),
    // The Windows LDAP API's narrow and wide spellings of the same calls,
    // which `<winldap.h>` maps the plain names to.
    ("ldap_searchA", 3, Interpreter::Ldap),
    ("ldap_searchW", 3, Interpreter::Ldap),
    ("ldap_search_sA", 3, Interpreter::Ldap),
    ("ldap_search_sW", 3, Interpreter::Ldap),
    ("ldap_search_stA", 3, Interpreter::Ldap),
    ("ldap_search_stW", 3, Interpreter::Ldap),
    ("ldap_search_extA", 3, Interpreter::Ldap),
    ("ldap_search_extW", 3, Interpreter::Ldap),
    ("ldap_search_ext_sA", 3, Interpreter::Ldap),
    ("ldap_search_ext_sW", 3, Interpreter::Ldap),
];

/// The query sink `name` is, if any: the index of its interpreted argument
/// and what reads it.
fn query_sink(name: &str) -> Option<(usize, Interpreter)> {
    QUERY_SINKS
        .iter()
        .find(|(sink, _, _)| *sink == name)
        .map(|&(_, index, interpreter)| (index, interpreter))
}

/// A callee an alias can reach for this rule to report: a source of
/// tainted data, a function that passes it on, or a command/query sink. An
/// overwriting copy (`TAINT_OVERWRITE_PROPAGATORS`) is left out: with a clean
/// source it clears the destination's taint, which only an alias that is
/// such a copy in every build may do.
fn accused_callee(name: &str) -> bool {
    TAINT_SOURCES.contains(&name)
        || (TAINT_PROPAGATORS.contains(&name) && !TAINT_OVERWRITE_PROPAGATORS.contains(&name))
        || matches!(name, "system" | "popen")
        || query_sink(name).is_some()
        || name.starts_with("exec")
        || name.starts_with("_exec")
}

/// Where an SQLite formatting call puts its text.
enum SqliteFormatDest {
    Returned,
    Argument(usize),
}

/// The index of an SQLite formatting call's format argument, and where its
/// text goes.
fn sqlite_format_call(name: &str) -> Option<(usize, SqliteFormatDest)> {
    match name {
        "sqlite3_mprintf" => Some((0, SqliteFormatDest::Returned)),
        "sqlite3_snprintf" => Some((2, SqliteFormatDest::Argument(1))),
        _ => None,
    }
}

/// For a literal SQLite format string, one entry per argument it consumes,
/// in order: whether that argument's text goes into the statement as it
/// is (`%s`, `%z`, `%c`). `%q`, `%Q` and `%w` escape it, and a numeric
/// conversion, or a `*` width or precision, writes only digits. `None`
/// when the format is not a literal.
fn sqlite_format_conversions(format: &Node, source: &str) -> Option<Vec<bool>> {
    if format.kind() != "string_literal" && format.kind() != "concatenated_string" {
        return None;
    }
    let text = get_node_text(format, source);
    let mut conversions = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            continue;
        }
        // Flags, width, precision and length, then the conversion.
        loop {
            match chars.next() {
                Some('%') | None => break,
                Some('*') => conversions.push(false),
                // SQLite's flags, width, precision and its one length
                // modifier; `z` is its `%z` conversion, not a length.
                Some(c) if "-+ #0!,.123456789l".contains(c) => {}
                Some(c) => {
                    conversions.push(matches!(c, 's' | 'z' | 'c'));
                    break;
                }
            }
        }
    }
    Some(conversions)
}

/// Whether the `assignment_expression` is a plain `=`, not a compound
/// assignment.
fn is_plain_assignment(assignment: &Node) -> bool {
    assignment
        .child_by_field_name("operator")
        .is_some_and(|op| op.kind() == "=")
}

/// Whether `name` is a library function this rule reports a call to: a
/// command processor, a query sink, or an `exec*` call.
fn is_sink_name(name: &str) -> bool {
    matches!(name, "system" | "popen") || query_sink(name).is_some() || EXEC_SINKS.contains(&name)
}

/// The `exec*` calls [`Str02C::check_exec_family_call`] reads.
const EXEC_SINKS: &[&str] = &[
    "execl", "execle", "execlp", "execv", "execvp", "execve", "_execl", "_execle", "_execlp",
    "_execv", "_execvp", "_execve",
];

/// The subset of `TAINT_PROPAGATORS` that *overwrite* dest from scratch
/// (as opposed to `strcat`/`wcscat`-style append, which layers onto
/// dest's existing content and so can't launder prior taint). When one of
/// these calls has no tainted source arg, dest's taint from an earlier,
/// unrelated write is stale and gets cleared: hostap's
/// `eap_user_db.c` reuses one `cmd` buffer for two separate queries in the
/// same function -- the first `os_snprintf` pulls in a tainted `id_str`,
/// the second is a pure string literal with no substitutions -- and
/// without this, `cmd` reads as permanently tainted for the rest of the
/// function.
const TAINT_OVERWRITE_PROPAGATORS: &[&str] = &[
    "strcpy",
    "strncpy",
    "sprintf",
    "snprintf",
    "_snprintf",
    "memcpy",
    "memmove",
    "wcscpy",
    "wcsncpy",
    "swprintf",
    "_snwprintf",
];

/// A tainted object: the declaration an occurrence of it resolves to, with
/// the name it declares there (ADR-0006), so a block's own `argv` is not the
/// `argv` parameter it shadows; or the bare name, for an occurrence that
/// resolves to no declaration in the file.
#[derive(Clone, PartialEq, Eq, Hash)]
enum TaintKey {
    Declared(usize, String),
    Unresolved(String),
}

/// The tainted objects of one function, and what resolves their
/// occurrences.
struct Taint<'s, 'a> {
    keys: HashSet<TaintKey>,
    /// The tainted objects whose taint traces to a taint-source call, not
    /// only to a parameter presumed tainted. Only these pass their taint on
    /// through a plain copy: a parameter's presumption reaches a sink
    /// directly or through the copying calls, as it always has.
    from_input: HashSet<TaintKey>,
    /// Each pointer the function points at an object with `p = &x`, and
    /// that object: `*p` reads and writes `x`.
    aliases: HashMap<TaintKey, TaintKey>,
    root: Node<'a>,
    scope: &'s ScopeDeclarations<'a>,
}

impl<'a> Taint<'_, 'a> {
    /// The object the identifier occurrence `ident` names.
    fn key(&self, ident: &Node<'a>, source: &str) -> TaintKey {
        let name = get_node_text(ident, source);
        match self
            .scope
            .resolve_identifier_declarator_in(&self.root, ident, name, source)
        {
            Some((decl, _)) => TaintKey::Declared(decl.id(), name.to_string()),
            None => TaintKey::Unresolved(name.to_string()),
        }
    }

    /// The object an operand (`buf`, `&buf[1]`, `(char *)p`, `p->name`)
    /// reads or writes, by its base identifier ([`base_identifier`]).
    fn operand_key(&self, operand: &Node<'a>, source: &str) -> Option<TaintKey> {
        if let Some(pointer) = dereferenced_identifier(*operand) {
            let key = self.key(&pointer, source);
            if let Some(target) = self.aliases.get(&key) {
                return Some(target.clone());
            }
        }
        base_identifier(*operand).map(|ident| self.key(&ident, source))
    }

    /// The key of the object `name`, declared by the `init_declarator`
    /// `init`: by the declaration holding it, as an occurrence resolves.
    fn declared_key(init: &Node, name: String) -> TaintKey {
        match init.parent() {
            Some(declaration) if !name.is_empty() => TaintKey::Declared(declaration.id(), name),
            _ => TaintKey::Unresolved(name),
        }
    }

    /// Taint `key`; `from_input` when the taint traces to a source call.
    fn taint_key(&mut self, key: TaintKey, from_input: bool) {
        if from_input {
            self.from_input.insert(key.clone());
        }
        self.keys.insert(key);
    }

    fn taint(&mut self, operand: &Node<'a>, source: &str, from_input: bool) {
        if let Some(key) = self.operand_key(operand, source) {
            self.taint_key(key, from_input);
        }
    }

    fn clear(&mut self, operand: &Node<'a>, source: &str) {
        if let Some(key) = self.operand_key(operand, source) {
            self.keys.remove(&key);
            self.from_input.remove(&key);
        }
    }

    fn is_tainted(&self, operand: &Node<'a>, source: &str) -> bool {
        self.operand_key(operand, source)
            .is_some_and(|key| self.keys.contains(&key))
    }

    fn is_from_input(&self, operand: &Node<'a>, source: &str) -> bool {
        self.operand_key(operand, source)
            .is_some_and(|key| self.from_input.contains(&key))
    }

    /// Whether the operand's base identifier is a parameter of the function
    /// it occurs in, not a local or global of the same name.
    fn is_parameter(&self, operand: &Node<'a>, source: &str) -> bool {
        base_identifier(*operand).is_some_and(|ident| {
            let name = get_node_text(&ident, source);
            matches!(
                self.scope
                    .resolve_identifier_binding_in(&self.root, &ident, name, source),
                Some(IdentifierBinding::Parameter(_))
            )
        })
    }

    /// How much is tainted, for the fixpoint to see a change.
    fn size(&self) -> usize {
        self.keys.len() + self.from_input.len()
    }
}

/// The pointer `p` an operand `*p` dereferences, through parentheses and
/// casts, when `p` is a plain name.
fn dereferenced_identifier(node: Node) -> Option<Node> {
    let mut node = node;
    loop {
        node = match node.kind() {
            "cast_expression" => node.child_by_field_name("value")?,
            "parenthesized_expression" => node
                .child_nodes()
                .find(|c| c.is_named() && c.kind() != "comment")?,
            "pointer_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "*") =>
            {
                let argument = node.child_by_field_name("argument")?;
                return (argument.kind() == "identifier").then_some(argument);
            }
            _ => return None,
        };
    }
}

/// The object `&x` takes the address of, through parentheses and casts.
fn address_of_identifier(node: Node) -> Option<Node> {
    let mut node = node;
    loop {
        node = match node.kind() {
            "cast_expression" => node.child_by_field_name("value")?,
            "parenthesized_expression" => node
                .child_nodes()
                .find(|c| c.is_named() && c.kind() != "comment")?,
            "pointer_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "&") =>
            {
                return base_identifier(node.child_by_field_name("argument")?);
            }
            _ => return None,
        };
    }
}

/// The identifier an operand is based on, as [`extract_base_var`] reads its
/// text: through `&`/`*`, casts, parentheses, subscripts, member access,
/// `++`/`--` and the left operand of an arithmetic or assignment
/// expression. `None` for anything else (a call, a literal).
fn base_identifier(node: Node) -> Option<Node> {
    let mut node = node;
    loop {
        node = match node.kind() {
            "identifier" => return Some(node),
            "pointer_expression"
            | "subscript_expression"
            | "field_expression"
            | "update_expression" => node.child_by_field_name("argument")?,
            "cast_expression" => node.child_by_field_name("value")?,
            "binary_expression" | "assignment_expression" => node.child_by_field_name("left")?,
            "parenthesized_expression" => node
                .child_nodes()
                .find(|c| c.is_named() && c.kind() != "comment")?,
            _ => return None,
        };
    }
}

pub struct Str02C {
    /// Macros any scanned file defines as `static`
    /// (`ProjectContext::static_macro_names`).
    project_static_macros: RefCell<Arc<HashSet<String>>>,
    /// Those plus the file being scanned's own; set per file.
    static_macros: RefCell<HashSet<String>>,
    project_aliases: RefCell<Arc<HashMap<String, String>>>,
    /// Every live target of each project alias
    /// (`ProjectContext::macro_alias_alternatives`), for the names an alias
    /// accuses through in some build.
    project_alias_alternatives: RefCell<Arc<HashMap<String, Vec<String>>>>,
    current_aliases: RefCell<HashMap<String, String>>,
    function_summaries: RefCell<ScopedTable<FunctionSummary>>,
    /// Reverse call graph: callee_name → set of caller names. Built from
    /// ProjectContext's forward `call_graph` in `set_project_context`.
    callers: RefCell<Arc<HashMap<String, HashSet<String>>>>,
    /// Per-file: `static` function name → parameter indices
    /// where every in-file call site passed a string literal. Recomputed
    /// at the start of every `check()` call by
    /// `collect_literal_only_static_params`.
    literal_only_params: RefCell<HashMap<String, HashSet<usize>>>,
}

impl Str02C {
    pub fn new() -> Self {
        Self {
            project_static_macros: RefCell::new(Arc::new(HashSet::new())),
            static_macros: RefCell::new(HashSet::new()),
            project_aliases: RefCell::new(Arc::new(HashMap::new())),
            project_alias_alternatives: RefCell::new(Arc::new(HashMap::new())),
            current_aliases: RefCell::new(HashMap::new()),
            function_summaries: RefCell::default(),
            callers: RefCell::default(),
            literal_only_params: RefCell::new(HashMap::new()),
        }
    }

    /// Resolve a function name through macro aliases.
    fn resolve_name(&self, name: &str) -> String {
        let aliases = self.current_aliases.borrow();
        if let Some(target) = aliases.get(name) {
            target.clone()
        } else {
            name.to_string()
        }
    }

    /// Whether `call` reaches the library function `target` this rule names
    /// as a sink, rather than a function or macro of that name the project
    /// defines itself (ADR-0006).
    fn reaches_library(&self, call: &Node, target: &str, source: &str) -> bool {
        thread_api::reaches_library_function(
            call,
            target,
            source,
            Some(&*self.function_summaries.borrow()),
        )
    }

    /// Walk all nodes: for function bodies use taint tracking,
    /// for bare code (no function) fall back to non-literal detection.
    ///
    /// Uses an explicit stack instead of recursion. The prune at
    /// `function_definition` keeps this shallow in practice (bounded by
    /// non-function nesting at translation-unit scope, which is rarely deep
    /// in real C), but it's still an unbounded native recursion in
    /// principle -- the same risk class as the original ARR00-C/MEM33-C bug
    /// -- so it gets the same treatment for consistency.
    fn check_functions(&self, root: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        let mut stack = vec![*root];
        while let Some(node) = stack.pop() {
            if node.kind() == "function_definition" {
                self.check_single_function(&node, source, violations);
                continue;
            }
            // Bare code at translation_unit level: use non-literal fallback
            if node.kind() == "call_expression" && self.find_containing_function(&node).is_none() {
                self.check_dangerous_function_call_legacy(&node, source, violations);
            }
            for child in node.child_nodes().collect::<Vec<_>>().into_iter().rev() {
                stack.push(child);
            }
        }
    }

    /// Find the containing function_definition for a node, if any.
    fn find_containing_function<'a>(&self, node: &Node<'a>) -> Option<Node<'a>> {
        let mut current = *node;
        while let Some(parent) = current.parent() {
            if parent.kind() == "function_definition" {
                return Some(parent);
            }
            current = parent;
        }
        None
    }

    /// Analyze a single function: collect tainted variables, then check sinks.
    fn check_single_function(
        &self,
        func_node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        let root = tree_root(func_node);
        let scope = ScopeDeclarations::within(root, *func_node);
        let mut tainted = Taint {
            keys: HashSet::new(),
            from_input: HashSet::new(),
            aliases: HashMap::new(),
            root,
            scope: &scope,
        };

        // Function parameters are tainted by default (external input)
        self.collect_param_names(func_node, source, &mut tainted);

        // Collect tainted variables from the function body
        self.collect_tainted_vars(func_node, source, &mut tainted);

        // Check sinks (system/popen/exec) for tainted arguments
        self.check_sinks(func_node, source, &tainted, func_node, violations);
    }

    /// Extract parameter names from a function definition and mark them as
    /// tainted -- unless every call site to this (necessarily `static`)
    /// function within this same file passes a string literal at that
    /// parameter position (e.g. hostap's `db_table_exists(db, name)`,
    /// always called with a literal table name). Looked up from
    /// `literal_only_params`, populated per-file by
    /// `collect_literal_only_static_params`.
    fn collect_param_names(&self, func_node: &Node, source: &str, tainted: &mut Taint) {
        let literal_only = cfg::get_function_name(func_node, source)
            .and_then(|name| self.literal_only_params.borrow().get(name).cloned());
        if let Some(declarator) = func_node.child_by_field_name("declarator") {
            self.find_param_names(&declarator, source, tainted, literal_only.as_ref());
        }
    }

    fn find_param_names(
        &self,
        node: &Node,
        source: &str,
        tainted: &mut Taint,
        literal_only: Option<&HashSet<usize>>,
    ) {
        for (idx, param) in query::find_descendants_of_kind(*node, "parameter_declaration")
            .into_iter()
            .enumerate()
        {
            // Get the declarator child which has the parameter name
            if let Some(decl) = param.child_by_field_name("declarator") {
                let name = get_node_text(&decl, source);
                let base = extract_base_var(&name);
                if base.is_empty() {
                    continue;
                }
                if literal_only.is_some_and(|idxs| idxs.contains(&idx)) {
                    continue;
                }
                // Keyed as an occurrence of the parameter resolves.
                tainted.keys.insert(TaintKey::Declared(param.id(), base));
            }
        }
    }

    /// For each `static` function defined in this file, the set of
    /// parameter indices where every call site in this file passes a
    /// string literal argument at that position. Restricted to `static`
    /// functions specifically: that's the only case where "every call site
    /// visible in this file" is the same as "every call site, period" -- a
    /// non-static function could have external callers this file can't
    /// see, so its parameters must stay conservatively tainted-by-default.
    fn collect_literal_only_static_params(
        &self,
        root: &Node,
        source: &str,
    ) -> HashMap<String, HashSet<usize>> {
        let mut static_fns: HashSet<String> = HashSet::new();
        for func in query::find_descendants_of_kind(*root, "function_definition") {
            if declares_static(&func, source, &self.static_macros.borrow()) {
                if let Some(name) = cfg::get_function_name(&func, source) {
                    static_fns.insert(name.to_string());
                }
            }
        }
        if static_fns.is_empty() {
            return HashMap::new();
        }

        let mut call_sites: HashMap<String, Vec<Vec<bool>>> = HashMap::new();
        for call in query::find_descendants_of_kind(*root, "call_expression") {
            let Some(function_node) = call.child_by_field_name("function") else {
                continue;
            };
            if function_node.kind() != "identifier" {
                continue;
            }
            let name = get_node_text(&function_node, source);
            let resolved = self.resolve_name(&name);
            if !static_fns.contains(&resolved) {
                continue;
            }
            let Some(args_node) = call.child_by_field_name("arguments") else {
                continue;
            };
            let arg_literal: Vec<bool> = self
                .collect_argument_nodes(&args_node)
                .iter()
                .map(|a| self.is_string_literal(a))
                .collect();
            call_sites.entry(resolved).or_default().push(arg_literal);
        }

        let mut result: HashMap<String, HashSet<usize>> = HashMap::new();
        for (name, sites) in call_sites {
            let max_params = sites.iter().map(|v| v.len()).max().unwrap_or(0);
            let mut literal_idxs = HashSet::new();
            for idx in 0..max_params {
                let mut any_site = false;
                let mut all_literal = true;
                for site in &sites {
                    match site.get(idx) {
                        Some(true) => any_site = true,
                        Some(false) => {
                            any_site = true;
                            all_literal = false;
                        }
                        None => {}
                    }
                }
                if any_site && all_literal {
                    literal_idxs.insert(idx);
                }
            }
            if !literal_idxs.is_empty() {
                result.insert(name, literal_idxs);
            }
        }
        result
    }

    /// Walk a function body to find variables tainted by external input.
    ///
    /// Besides the calls that read input or copy it, a plain copy (`x = y`,
    /// `T x = y`) of a value read from input passes its taint on, a store through a pointer set with
    /// `p = &x` taints `x` and a read through it reads `x`, and a member
    /// stored and loaded taints and reads its whole object. The steps are
    /// taken in source order, again until nothing more is tainted (at most
    /// four passes, which bounds the cost on long copy chains), so a copy made before the input is read into its
    /// source still follows it as the function's loop or later code may.
    fn collect_tainted_vars<'a>(&self, node: &Node<'a>, source: &str, tainted: &mut Taint<'_, 'a>) {
        let steps = query::find_descendants_of_kinds(
            *node,
            &[
                "call_expression",
                "init_declarator",
                "assignment_expression",
            ],
        );
        for step in &steps {
            self.record_alias(step, source, tainted);
        }
        for _ in 0..4 {
            let before = tainted.size();
            for step in &steps {
                match step.kind() {
                    "call_expression" => self.check_taint_from_call(step, source, tainted),
                    _ => self.check_taint_from_copy(step, source, tainted),
                }
            }
            if tainted.size() == before {
                break;
            }
        }
    }

    /// Record `p = &x` or `T *p = &x`: `*p` names `x` from then on.
    fn record_alias<'a>(&self, step: &Node<'a>, source: &str, tainted: &mut Taint<'_, 'a>) {
        let (pointer, value) = match step.kind() {
            "init_declarator" => {
                let Some(value) = step.child_by_field_name("value") else {
                    return;
                };
                let Some(declarator) = step.child_by_field_name("declarator") else {
                    return;
                };
                let name = extract_base_var(get_node_text(&declarator, source));
                (Taint::declared_key(step, name), value)
            }
            "assignment_expression" if is_plain_assignment(step) => {
                let (Some(left), Some(right)) = (
                    step.child_by_field_name("left"),
                    step.child_by_field_name("right"),
                ) else {
                    return;
                };
                if left.kind() != "identifier" {
                    return;
                }
                (tainted.key(&left, source), right)
            }
            _ => return,
        };
        if let Some(target) = address_of_identifier(value) {
            let target = tainted.key(&target, source);
            tainted.aliases.insert(pointer, target);
        }
    }

    /// A plain copy of a tainted value taints what it is copied into.
    fn check_taint_from_copy<'a>(
        &self,
        step: &Node<'a>,
        source: &str,
        tainted: &mut Taint<'_, 'a>,
    ) {
        match step.kind() {
            "init_declarator" => {
                let (Some(declarator), Some(value)) = (
                    step.child_by_field_name("declarator"),
                    step.child_by_field_name("value"),
                ) else {
                    return;
                };
                if tainted.is_from_input(&value, source) {
                    let name = extract_base_var(get_node_text(&declarator, source));
                    tainted.taint_key(Taint::declared_key(step, name), true);
                }
            }
            "assignment_expression" if is_plain_assignment(step) => {
                let (Some(left), Some(right)) = (
                    step.child_by_field_name("left"),
                    step.child_by_field_name("right"),
                ) else {
                    return;
                };
                if tainted.is_from_input(&right, source) {
                    tainted.taint(&left, source, true);
                }
            }
            _ => {}
        }
    }

    /// Check if a call expression introduces taint into a variable.
    fn check_taint_from_call<'a>(
        &self,
        call_node: &Node<'a>,
        source: &str,
        tainted: &mut Taint<'_, 'a>,
    ) {
        let func_name = match call_node.child_by_field_name("function") {
            Some(f) => {
                let name = get_node_text(&f, source);
                self.resolve_name(&name)
            }
            None => return,
        };

        let args_node = match call_node.child_by_field_name("arguments") {
            Some(a) => a,
            None => return,
        };

        let args = self.collect_argument_nodes(&args_node);

        // Direct taint sources: the function returns or writes tainted data
        if TAINT_SOURCES.contains(&func_name.as_str()) {
            match func_name.as_str() {
                // recv(sock, buf, ...) — buf (arg 1) is tainted
                "recv" | "recvfrom" | "recvmsg" | "read" | "fread" => {
                    if let Some(buf) = args.get(1) {
                        tainted.taint(buf, source, true);
                    }
                }
                // fgets(buf, size, stream) — buf (arg 0) is tainted
                "fgets" | "fgetws" | "fgets_s" | "gets" | "gets_s" => {
                    if let Some(buf) = args.first() {
                        tainted.taint(buf, source, true);
                    }
                }
                // scanf("%s", &var) — all args after format are tainted
                "scanf" | "fscanf" | "sscanf" | "wscanf" | "fwscanf" | "swscanf" => {
                    for arg in args.iter().skip(1) {
                        tainted.taint(arg, source, true);
                    }
                }
                // getenv() — return value is tainted (check assignment)
                "getenv" => {
                    self.taint_assignment_target(call_node, source, tainted, true);
                }
                _ => {
                    // Generic: taint the assignment target if any
                    self.taint_assignment_target(call_node, source, tainted, true);
                }
            }
        }

        // SQLite's own formatting: `%q`, `%Q` and `%w` escape the value for
        // an SQL string literal or identifier, and a numeric conversion
        // writes digits, so only a value substituted as text (`%s`, `%z`,
        // `%c`) carries its taint into the statement. `sqlite3_mprintf`
        // returns the text; `sqlite3_snprintf` writes it into its second
        // argument. A clean statement does not clear an earlier taint: the
        // taint set is the function's final state, so a clear would also
        // hide a sink that ran before the clean write.
        if let Some((format_index, dest)) = sqlite_format_call(&func_name) {
            // The arguments substituted as text, and whether any is tainted
            // and any from input.
            let raw: Vec<Node> = args.get(format_index).map_or_else(Vec::new, |format| {
                let substituted = &args[format_index + 1..];
                match sqlite_format_conversions(format, source) {
                    Some(conversions) => conversions
                        .iter()
                        .zip(substituted)
                        .filter(|(&raw, _)| raw)
                        .map(|(_, arg)| *arg)
                        .collect(),
                    None => substituted.to_vec(),
                }
            });
            let carries = raw.iter().any(|arg| tainted.is_tainted(arg, source));
            let from_input = raw.iter().any(|arg| tainted.is_from_input(arg, source));
            if carries {
                match dest {
                    SqliteFormatDest::Returned => {
                        self.taint_assignment_target(call_node, source, tainted, from_input)
                    }
                    SqliteFormatDest::Argument(i) => {
                        if let Some(buffer) = args.get(i) {
                            tainted.taint(buffer, source, from_input);
                        }
                    }
                }
            }
        }

        // Taint propagation: strcpy(dest, src) — if src is tainted, dest becomes tainted
        if TAINT_PROPAGATORS.contains(&func_name.as_str()) {
            let has_tainted_source = args
                .iter()
                .skip(1)
                .any(|arg| tainted.is_tainted(arg, source));
            let from_input = args
                .iter()
                .skip(1)
                .any(|arg| tainted.is_from_input(arg, source));
            if let Some(dest) = args.first() {
                if has_tainted_source {
                    tainted.taint(dest, source, from_input);
                } else if TAINT_OVERWRITE_PROPAGATORS.contains(&func_name.as_str()) {
                    // Clean overwrite: whatever taint `dest` carried
                    // from an earlier, unrelated write no longer applies.
                    tainted.clear(dest, source);
                }
            }
        }
    }

    /// If a call is used in an assignment (e.g., `data = getenv("HOME")`),
    /// taint the assigned variable.
    fn taint_assignment_target<'a>(
        &self,
        call_node: &Node<'a>,
        source: &str,
        tainted: &mut Taint<'_, 'a>,
        from_input: bool,
    ) {
        if let Some(parent) = call_node.parent() {
            match parent.kind() {
                "assignment_expression" => {
                    if let Some(left) = parent.child_by_field_name("left") {
                        tainted.taint(&left, source, from_input);
                    }
                }
                "init_declarator" => {
                    if let Some(decl) = parent.child_by_field_name("declarator") {
                        let name = extract_base_var(get_node_text(&decl, source));
                        tainted.taint_key(Taint::declared_key(&parent, name), from_input);
                    }
                }
                _ => {}
            }
        }
    }

    /// Collect argument text strings from an argument_list node.
    fn collect_arguments(&self, args_node: &Node, source: &str) -> Vec<String> {
        let mut args = Vec::new();
        for child in args_node.child_nodes() {
            if child.kind() != "(" && child.kind() != ")" && child.kind() != "," {
                args.push(get_node_text(&child, source).to_string());
            }
        }
        args
    }

    /// Check system()/popen()/exec*() calls for tainted arguments.
    fn check_sinks<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        tainted: &Taint<'_, 'a>,
        func_scope: &Node,
        violations: &mut Vec<RuleViolation>,
    ) {
        for n in query::find_descendants_of_kind(*node, "call_expression") {
            self.check_dangerous_function_call(&n, source, tainted, func_scope, violations);
        }
    }

    /// Check for calls to dangerous functions with potentially unsanitized arguments
    fn check_dangerous_function_call<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        tainted: &Taint<'_, 'a>,
        func_scope: &Node,
        violations: &mut Vec<RuleViolation>,
    ) {
        if node.kind() != "call_expression" {
            return;
        }

        if let Some(function_node) = node.child_by_field_name("function") {
            let func_name = get_node_text(&function_node, source);
            let resolved = self.resolve_name(&func_name);
            if is_sink_name(&resolved) && !self.reaches_library(node, &resolved, source) {
                return;
            }

            match resolved.as_str() {
                "system" | "popen" => {
                    self.check_command_injection_risk(
                        node, source, &func_name, &resolved, tainted, func_scope, violations,
                    );
                }
                name if query_sink(name).is_some() => {
                    let (arg_index, interpreter) = query_sink(name).expect("matched above");
                    self.check_sql_injection_risk(
                        node,
                        source,
                        &func_name,
                        &resolved,
                        (arg_index, interpreter),
                        tainted,
                        func_scope,
                        violations,
                    );
                }
                "execl" | "execle" | "execlp" | "execv" | "execvp" | "execve" | "_execl"
                | "_execle" | "_execlp" | "_execv" | "_execvp" | "_execve" => {
                    self.check_exec_family_call(node, source, &func_name, &resolved, violations);
                }
                _ => {}
            }
        }
    }

    /// Check a query sink ([`QUERY_SINKS`]) for SQL injection (CWE-89) or
    /// LDAP injection (CWE-90). Only flags when the query or filter argument
    /// (at `arg_index`) is tainted by external input -- mirrors
    /// `check_command_injection_risk` exactly, including the cross-function
    /// suppression, since these are the same "tainted string reaches a
    /// complex-subsystem interpreter" shape STR02-C already models for
    /// system()/popen().
    fn check_sql_injection_risk<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        display_name: &str,
        resolved_name: &str,
        (arg_index, interpreter): (usize, Interpreter),
        tainted: &Taint<'_, 'a>,
        func_scope: &Node,
        violations: &mut Vec<RuleViolation>,
    ) {
        let Some(args_node) = node.child_by_field_name("arguments") else {
            return;
        };
        let args = self.collect_argument_nodes(&args_node);
        let Some(&query_arg) = args.get(arg_index) else {
            return;
        };

        // String literals are always safe
        if self.is_string_literal(&query_arg) {
            return;
        }

        let arg_text = get_node_text(&query_arg, source);
        let base_var = extract_base_var(arg_text);

        // Only flag if the argument is tainted by external input
        if !tainted.is_tainted(&query_arg, source) {
            return;
        }

        // Cross-function suppression (Juliet helper-sink pattern): see
        // check_command_injection_risk's identical comment.
        if tainted.is_parameter(&query_arg, source)
            && !self.scope_has_taint_source(func_scope, source)
            && self.callers_are_all_clean(func_scope, source)
        {
            return;
        }

        // Intra-function allow-list validation guard: the query variable
        // (`cmd`, `zSql`, ...) is usually a local buffer built by a
        // sprintf/snprintf-family call from the actually-tainted source
        // vars, not the raw tainted var itself. Real-world code (found on
        // hostap's src/eap_server/eap_sim_db.c during an earlier fix) commonly
        // validates those SOURCE vars against a character allow-list
        // (`if (!valid_db_string(pseudonym)) return NULL;`) before the
        // snprintf that builds the query -- an unnamed, project-local
        // sanitizer STR02-C has no way to recognize by function name, but
        // CAN recognize by shape: an `if` whose condition calls a function
        // with the source var as an argument, guarding an early exit,
        // textually before this sink. If every var that fed the query
        // buffer was guarded this way, this is exactly CERT's own
        // "understand the data and validate it" compliant pattern, not a
        // defect.
        if self.query_buffer_inputs_all_validated(func_scope, source, &base_var, node.start_byte())
        {
            return;
        }

        let label = if display_name != resolved_name {
            format!("{} (macro for {})", display_name, resolved_name)
        } else {
            resolved_name.to_string()
        };

        let (message, suggestion) = match interpreter {
            Interpreter::Sql => (
                format!(
                    "Call to {}() with tainted query argument '{}'. Data from external input sources must be sanitized (or passed via a parameterized query) before being used to build a SQL statement.",
                    label, arg_text.trim()
                ),
                format!(
                    "Use a parameterized query (sqlite3_prepare_v2 with a literal statement + sqlite3_bind_*, PQexecParams, or mysql_stmt_prepare+mysql_stmt_bind_param) instead of building the SQL statement passed to {}() from unsanitized input.",
                    resolved_name
                ),
            ),
            Interpreter::Ldap => (
                format!(
                    "Call to {}() with tainted filter argument '{}'. Data from external input sources must be sanitized before being used to build an LDAP search filter.",
                    label, arg_text.trim()
                ),
                format!(
                    "Escape each value placed in the filter passed to {}() (RFC 4515, e.g. ldap_bv2escaped_filter_value), or validate it against an allow-list.",
                    resolved_name
                ),
            ),
        };
        violations.push(RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: self.severity(),
            message,
            file_path: String::new(),
            line: node.start_position().row + 1,
            column: node.start_position().column + 1,
            suggestion: Some(suggestion),
            ..Default::default()
        });
    }

    /// True iff every raw variable that fed `dest_var` (the query buffer)
    /// through the most recent preceding sprintf/snprintf-family call was
    /// guarded by an earlier `if (<call using that var>) { ...early exit... }`
    /// in `func_scope`. Conservative: any propagator call not found, or any
    /// contributing var not validated, returns false (still flagged).
    fn query_buffer_inputs_all_validated(
        &self,
        func_scope: &Node,
        source: &str,
        dest_var: &str,
        before_byte: usize,
    ) -> bool {
        let Some(propagator) =
            self.find_last_propagator_call(func_scope, source, dest_var, before_byte)
        else {
            return false;
        };
        let Some(args_node) = propagator.child_by_field_name("arguments") else {
            return false;
        };
        let args = self.collect_arguments(&args_node, source);
        // Skip the destination (arg 0) and format string (arg 1); check
        // every remaining substituted value.
        let contributors: Vec<String> = args
            .iter()
            .skip(2)
            .map(|a| extract_base_var(a))
            .filter(|v| !v.is_empty())
            .collect();
        if contributors.is_empty() {
            return false;
        }
        contributors.iter().all(|var| {
            self.is_validated_before(func_scope, source, var, before_byte)
                || self.is_char_loop_validated_before(func_scope, source, var, before_byte)
        })
    }

    /// Find the last call to a `TAINT_PROPAGATORS` function (after macro
    /// alias resolution) before `before_byte` whose first argument's base
    /// variable is `dest_var` -- i.e. the call that most recently built
    /// `dest_var` from other values.
    fn find_last_propagator_call<'a>(
        &self,
        func_scope: &Node<'a>,
        source: &str,
        dest_var: &str,
        before_byte: usize,
    ) -> Option<Node<'a>> {
        let mut best: Option<Node<'a>> = None;
        for call in query::find_descendants_of_kind(*func_scope, "call_expression") {
            if call.start_byte() >= before_byte {
                continue;
            }
            let Some(function_node) = call.child_by_field_name("function") else {
                continue;
            };
            let name = get_node_text(&function_node, source);
            let resolved = self.resolve_name(&name);
            if !TAINT_PROPAGATORS.contains(&resolved.as_str()) {
                continue;
            }
            let Some(args_node) = call.child_by_field_name("arguments") else {
                continue;
            };
            let args = self.collect_arguments(&args_node, source);
            let Some(dest_arg) = args.first() else {
                continue;
            };
            if extract_base_var(dest_arg) != dest_var {
                continue;
            }
            if best.is_none_or(|b: Node<'a>| call.start_byte() > b.start_byte()) {
                best = Some(call);
            }
        }
        best
    }

    /// True iff `func_scope` contains an `if` statement, before
    /// `before_byte`, whose condition calls a function with `var` as an
    /// argument, and whose guarded branch contains an early exit
    /// (`return`/`goto`) -- the "validate or bail out" shape.
    fn is_validated_before(
        &self,
        func_scope: &Node,
        source: &str,
        var: &str,
        before_byte: usize,
    ) -> bool {
        for if_stmt in query::find_descendants_of_kind(*func_scope, "if_statement") {
            if if_stmt.start_byte() >= before_byte {
                continue;
            }
            let Some(condition) = if_stmt.child_by_field_name("condition") else {
                continue;
            };
            if !self.condition_calls_with_arg(&condition, source, var) {
                continue;
            }
            let Some(consequence) = if_stmt.child_by_field_name("consequence") else {
                continue;
            };
            let has_early_exit = query::find_first_descendant(consequence, |n| {
                matches!(n.kind(), "return_statement" | "goto_statement")
            })
            .is_some();
            if has_early_exit {
                return true;
            }
        }
        false
    }

    /// True iff any `call_expression` within `condition` has `var` as one
    /// of its arguments' base variable, other than a call that only measures
    /// its length: `if (strlen(name) > 100) return;` bounds the input but
    /// leaves every character an injection needs.
    fn condition_calls_with_arg(&self, condition: &Node, source: &str, var: &str) -> bool {
        for call in query::find_descendants_of_kind(*condition, "call_expression") {
            let measures_length = call.child_by_field_name("function").is_some_and(|f| {
                matches!(
                    self.resolve_name(get_node_text(&f, source)).as_str(),
                    "strlen" | "strnlen" | "wcslen" | "wcsnlen" | "strlen_s" | "wcslen_s"
                )
            });
            if measures_length {
                continue;
            }
            let Some(args_node) = call.child_by_field_name("arguments") else {
                continue;
            };
            let args = self.collect_arguments(&args_node, source);
            if args.iter().any(|a| extract_base_var(a) == var) {
                return true;
            }
        }
        false
    }

    /// True iff `func_scope` contains a `for`/`while` loop, before
    /// `before_byte`, that subscripts `var` by character (`var[i]`) and
    /// denies by default: the loop body's *last* statement is an
    /// unconditional early exit (`return`/`goto`), reached only when none
    /// of the preceding per-character checks decided otherwise (typically
    /// via `continue`). This is the inline char-allowlist validation
    /// shape found on hostap's `eap_user_sqlite_get` --
    /// CERT's own "validate then use" pattern, just spelled as a loop
    /// instead of the single guard call `is_validated_before` recognizes.
    fn is_char_loop_validated_before(
        &self,
        func_scope: &Node,
        source: &str,
        var: &str,
        before_byte: usize,
    ) -> bool {
        for loop_stmt in
            query::find_descendants_of_kinds(*func_scope, &["for_statement", "while_statement"])
        {
            if loop_stmt.start_byte() >= before_byte {
                continue;
            }
            if !Self::loop_subscripts_var(&loop_stmt, source, var) {
                continue;
            }
            let Some(body) = loop_stmt.child_by_field_name("body") else {
                continue;
            };
            if body.kind() != "compound_statement" {
                continue;
            }
            let Some(last) = (0..body.child_count())
                .filter_map(|i| body.child(i))
                .rfind(|c| !matches!(c.kind(), "{" | "}"))
            else {
                continue;
            };
            if matches!(last.kind(), "return_statement" | "goto_statement") {
                return true;
            }
        }
        false
    }

    /// True iff a `subscript_expression` with base `var` (e.g. `var[i]`)
    /// appears anywhere within `loop_stmt`.
    fn loop_subscripts_var(loop_stmt: &Node, source: &str, var: &str) -> bool {
        query::find_descendants_of_kind(*loop_stmt, "subscript_expression")
            .iter()
            .any(|sub| {
                sub.child_by_field_name("argument")
                    .is_some_and(|base| get_node_text(&base, source) == var)
            })
    }

    /// Check system() and popen() calls for command injection risk.
    /// Only flags when the argument is tainted by external input.
    fn check_command_injection_risk<'a>(
        &self,
        node: &Node<'a>,
        source: &str,
        display_name: &str,
        resolved_name: &str,
        tainted: &Taint<'_, 'a>,
        func_scope: &Node,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let Some(args_node) = node.child_by_field_name("arguments") {
            if let Some(first_arg) = self.get_first_argument(&args_node) {
                // String literals are always safe
                if self.is_string_literal(&first_arg) {
                    return;
                }

                let arg_text = get_node_text(&first_arg, source);

                // Only flag if the argument is tainted by external input
                if !tainted.is_tainted(&first_arg, source) {
                    return;
                }

                // Cross-function suppression (Juliet helper-sink pattern):
                // when the tainted arg is this function's parameter AND the
                // function body itself has no direct taint-source call, the
                // only taint path is through the caller. If every transitive
                // caller's prescan summary is clean (no taint source, no
                // returns_tainted), suppress.
                if tainted.is_parameter(&first_arg, source)
                    && !self.scope_has_taint_source(func_scope, source)
                    && self.callers_are_all_clean(func_scope, source)
                {
                    return;
                }

                let label = if display_name != resolved_name {
                    format!("{} (macro for {})", display_name, resolved_name)
                } else {
                    resolved_name.to_string()
                };

                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: self.severity(),
                    message: format!(
                        "Call to {}() with tainted argument '{}'. Data from external input sources must be sanitized before passing to command processors.",
                        label, arg_text.trim()
                    ),
                    file_path: String::new(),
                    line: node.start_position().row + 1,
                    column: node.start_position().column + 1,
                    suggestion: Some(
                        format!(
                            "Sanitize the string argument before passing to {}() by whitelisting acceptable characters, or use exec*() functions instead of system() to avoid shell interpretation.",
                            resolved_name
                        )
                    ),
                    ..Default::default()
                });
            }
        }
    }

    /// Legacy check for bare code (no function context): flag any non-literal
    /// argument to system()/popen(). Used when taint tracking isn't possible.
    fn check_dangerous_function_call_legacy(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        if node.kind() != "call_expression" {
            return;
        }
        if let Some(function_node) = node.child_by_field_name("function") {
            let func_name = get_node_text(&function_node, source);
            let resolved = self.resolve_name(&func_name);
            if is_sink_name(&resolved) && !self.reaches_library(node, &resolved, source) {
                return;
            }

            match resolved.as_str() {
                "system" | "popen" => {
                    if let Some(args_node) = node.child_by_field_name("arguments") {
                        if let Some(first_arg) = self.get_first_argument(&args_node) {
                            if !self.is_string_literal(&first_arg) {
                                let arg_text = get_node_text(&first_arg, source);
                                let label = if func_name != resolved {
                                    format!("{} (macro for {})", func_name, resolved)
                                } else {
                                    resolved.to_string()
                                };
                                violations.push(RuleViolation {
                                    rule_id: self.rule_id().to_string(),
                                    severity: self.severity(),
                                    message: format!(
                                        "Call to {}() with non-literal argument '{}' detected. This may allow command injection if the string contains unsanitized user input or environment variables.",
                                        label, arg_text.trim()
                                    ),
                                    file_path: String::new(),
                                    line: node.start_position().row + 1,
                                    column: node.start_position().column + 1,
                                    suggestion: Some(format!(
                                        "Sanitize the string argument before passing to {}() by whitelisting acceptable characters, or use exec*() functions instead of system() to avoid shell interpretation.",
                                        resolved
                                    )),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
                name if query_sink(name).is_some() => {
                    let (arg_index, interpreter) = query_sink(name).expect("matched above");
                    let what = match interpreter {
                        Interpreter::Sql => "query argument",
                        Interpreter::Ldap => "filter argument",
                    };
                    let risk = match interpreter {
                        Interpreter::Sql => "SQL injection",
                        Interpreter::Ldap => "LDAP injection",
                    };
                    if let Some(args_node) = node.child_by_field_name("arguments") {
                        let args = self.collect_argument_nodes(&args_node);
                        if let Some(&query_arg) = args.get(arg_index) {
                            if !self.is_string_literal(&query_arg) {
                                let arg_text = get_node_text(&query_arg, source);
                                let label = if func_name != resolved {
                                    format!("{} (macro for {})", func_name, resolved)
                                } else {
                                    resolved.to_string()
                                };
                                violations.push(RuleViolation {
                                    rule_id: self.rule_id().to_string(),
                                    severity: self.severity(),
                                    message: format!(
                                        "Call to {}() with non-literal {} '{}' detected. This may allow {} if the string contains unsanitized user input.",
                                        label, what, arg_text.trim(), risk
                                    ),
                                    file_path: String::new(),
                                    line: node.start_position().row + 1,
                                    column: node.start_position().column + 1,
                                    suggestion: Some(match interpreter {
                                        Interpreter::Sql => format!(
                                            "Use a parameterized query (sqlite3_prepare_v2 with a literal statement + sqlite3_bind_*, PQexecParams, or mysql_stmt_prepare+mysql_stmt_bind_param) instead of building the SQL statement passed to {}() from unsanitized input.",
                                            resolved
                                        ),
                                        Interpreter::Ldap => format!(
                                            "Escape each value placed in the filter passed to {}() (RFC 4515, e.g. ldap_bv2escaped_filter_value), or validate it against an allow-list.",
                                            resolved
                                        ),
                                    }),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
                "execl" | "execle" | "execlp" | "execv" | "execvp" | "execve" | "_execl"
                | "_execle" | "_execlp" | "_execv" | "_execvp" | "_execve" => {
                    self.check_exec_family_call(node, source, &func_name, &resolved, violations);
                }
                _ => {}
            }
        }
    }

    /// Check exec*() family calls for command injection risk
    /// exec*() is generally safer than system() because it doesn't invoke the shell
    /// We only flag exec*() when user data is passed in arguments without proper protection
    fn check_exec_family_call(
        &self,
        node: &Node,
        source: &str,
        display_name: &str,
        resolved_name: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        if let Some(args_node) = node.child_by_field_name("arguments") {
            // For exec*() functions, we look for getenv() calls in arguments
            // which indicate potentially unsanitized user/environment data
            let args_text = get_node_text(&args_node, source);

            // Check if getenv() is used in arguments without protection
            // getenv returns environment variables which may be user-controlled
            if args_text.contains("getenv(") {
                // Check if "--" appears BEFORE getenv() in the arguments
                // The "--" argument signals "end of options" to prevent option injection
                if let Some(getenv_pos) = args_text.find("getenv(") {
                    let before_getenv = &args_text[..getenv_pos];
                    // If "--" appears before getenv, the user data cannot be interpreted
                    // as command-line options, which is the proper protection
                    if before_getenv.contains("\"--\"") {
                        return; // Properly protected with end-of-options marker
                    }
                }

                // Check if there's any indication of sanitization in the containing scope
                let scope = self.find_containing_scope(node);
                if let Some(scope) = scope {
                    // Sanitized so a comment/string literal in the scope
                    // can't spoof a sanitization pattern and silently
                    // suppress a genuine command-injection violation.
                    let scope_text = get_sanitized_node_text(&scope, source);
                    // If strspn or similar sanitization is present, it's likely safe
                    if scope_text.contains("strspn(")
                        || scope_text.contains("strcspn(")
                        || scope_text.contains("ok_chars")
                    {
                        return; // Likely sanitized
                    }
                }

                let label = if display_name != resolved_name {
                    format!("{} (macro for {})", display_name, resolved_name)
                } else {
                    resolved_name.to_string()
                };

                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::Medium,
                    message: format!(
                        "Call to {}() with getenv() in arguments without '--' end-of-options marker. Environment variables may contain values that could be interpreted as command options.",
                        label
                    ),
                    file_path: String::new(),
                    line: node.start_position().row + 1,
                    column: node.start_position().column + 1,
                    suggestion: Some(
                        "Add '--' argument before user-controlled data to prevent option injection, or sanitize the data before passing to exec*() functions."
                            .to_string(),
                    ),
                    ..Default::default()
                });
            }
        }
    }

    /// Find the containing function or scope for a node
    fn find_containing_scope<'a>(&self, node: &Node<'a>) -> Option<Node<'a>> {
        let mut current = *node;
        while let Some(parent) = current.parent() {
            if parent.kind() == "function_definition"
                || parent.kind() == "compound_statement"
                || parent.kind() == "translation_unit"
            {
                return Some(parent);
            }
            current = parent;
        }
        None
    }

    /// Collect the argument nodes (in order) from an argument list node.
    fn collect_argument_nodes<'a>(&self, args_node: &Node<'a>) -> Vec<Node<'a>> {
        let mut args = Vec::new();
        for child in args_node.child_nodes() {
            if child.kind() != "(" && child.kind() != ")" && child.kind() != "," {
                args.push(child);
            }
        }
        args
    }

    /// Get the first argument from an argument list node
    fn get_first_argument<'a>(&self, args_node: &Node<'a>) -> Option<Node<'a>> {
        args_node
            .child_nodes()
            .find(|&child| child.kind() != "(" && child.kind() != ")" && child.kind() != ",")
    }

    /// Check if a node represents a string literal
    fn is_string_literal(&self, node: &Node) -> bool {
        node.kind() == "string_literal" || node.kind() == "concatenated_string"
    }

    /// True if any call_expression under `scope` targets a known taint source.
    /// Resolves macro aliases before matching.
    fn scope_has_taint_source(&self, scope: &Node, source: &str) -> bool {
        query::find_first_descendant(*scope, |node| {
            if node.kind() != "call_expression" {
                return false;
            }
            let Some(function) = node.child_by_field_name("function") else {
                return false;
            };
            let raw = get_node_text(&function, source);
            let ident = trailing_identifier(raw);
            let resolved = self.resolve_name(ident);
            TAINT_SOURCES.contains(&resolved.as_str()) || TAINT_SOURCES.contains(&ident)
        })
        .is_some()
    }

    /// Walk the reverse call graph: returns true when every transitive
    /// caller of `scope`'s function has a prescan summary showing no direct
    /// taint source and no transitively-tainted return value, with no caller
    /// outside the scanned source able to reach it (`every_caller_is_clean`,
    /// ADR-0011). Returns false when caller info is missing at any level, or
    /// any caller on the way is tainted or open.
    ///
    /// Multi-level walk matches Juliet's variants 52/53/54 where data is
    /// forwarded through several clean pass-through sinks before reaching
    /// the actual bad source.
    fn callers_are_all_clean(&self, scope: &Node, source: &str) -> bool {
        let Some(name) = cfg::get_function_name(scope, source) else {
            return false;
        };
        crate::analyze::function_summary::every_caller_is_clean(
            name,
            &self.callers.borrow(),
            &*self.function_summaries.borrow(),
            |s| !s.has_env03_taint_source && !s.returns_tainted,
        )
    }
}

/// Take the trailing identifier token from a possibly-qualified name
/// (e.g. `obj->bar`, `POPEN`). Keeps alnum + underscores.
fn trailing_identifier(name: &str) -> &str {
    name.rsplit(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
        .unwrap_or(name)
}

/// Extract the base variable name from an expression.
/// "data" → "data", "&data" → "data", "data + offset" → "data",
/// "data_buf" → "data_buf", "*ptr" → "ptr", "**argv" → "argv",
/// "(char *)(data + dataLen)" → "data"
fn extract_base_var(expr: &str) -> String {
    // Strip every leading & and *: a `char **argv` parameter is `argv`.
    let s = expr
        .trim()
        .trim_start_matches(|c: char| c == '&' || c == '*' || c.is_whitespace());

    // Handle cast expressions: (type)(expr) or (type)expr
    // Skip past (type) prefix(es), then extract from the remaining expression
    let s = strip_casts(s);

    // Take up to first non-identifier character
    s.chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// Strip C cast prefixes like "(char *)", "(int)", etc.
/// Returns the remaining expression after all leading casts are removed.
fn strip_casts(s: &str) -> &str {
    let mut s = s;
    loop {
        let trimmed = s.trim();
        if !trimmed.starts_with('(') {
            return trimmed;
        }
        // Find matching close paren
        if let Some(close) = trimmed.find(')') {
            let inside = &trimmed[1..close];
            // If content looks like a type cast (contains * or is a known type keyword),
            // strip it and continue
            if inside.contains('*')
                || matches!(
                    inside.trim(),
                    "char"
                        | "int"
                        | "long"
                        | "short"
                        | "unsigned"
                        | "signed"
                        | "void"
                        | "size_t"
                        | "ssize_t"
                        | "uint8_t"
                        | "int8_t"
                )
            {
                s = &trimmed[close + 1..];
                continue;
            }
            // Otherwise it's a parenthesized expression like (data + len)
            // — extract from inside
            return inside;
        }
        return trimmed;
    }
}

impl CertRule for Str02C {
    fn reads_header_facts(&self) -> bool {
        true
    }

    fn rule_id(&self) -> &'static str {
        "STR02-C"
    }

    fn description(&self) -> &'static str {
        "Sanitize data passed to complex subsystems"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn cert_id(&self) -> &'static str {
        "STR02-C"
    }

    fn set_project_context(&self, context: &ProjectContext) {
        *self.project_static_macros.borrow_mut() = context.static_macro_names.clone();
        *self.project_aliases.borrow_mut() = context.macro_aliases.clone();
        *self.project_alias_alternatives.borrow_mut() = context.macro_alias_alternatives.clone();
        *self.function_summaries.borrow_mut() = context.function_summaries.clone();

        // Invert the forward call_graph (caller → callees) into a reverse
        // map (callee → callers) for fast caller lookup.
        *self.callers.borrow_mut() = context.callers.clone();
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        *self.static_macros.borrow_mut() =
            static_macro_names_in_scope(source, &self.project_static_macros.borrow());
        // Merge project-level aliases with per-file aliases (per-file wins)
        let mut aliases =
            const_eval::merged_macro_aliases(&self.project_aliases.borrow(), node, source);
        // An alias defined more than one way reaches the callee this rule
        // looks for if any live definition does (ADR-0010 D1).
        let alternatives = const_eval::merged_macro_alias_alternatives(
            &self.project_alias_alternatives.borrow(),
            node,
            source,
        );
        const_eval::with_accusing_alias_targets(&mut aliases, &alternatives, accused_callee);
        for (name, targets) in &alternatives {
            if !aliases.contains_key(name)
                && targets
                    .iter()
                    .all(|t| TAINT_OVERWRITE_PROPAGATORS.contains(&t.as_str()))
            {
                if let Some(first) = targets.first() {
                    aliases.insert(name.clone(), first.clone());
                }
            }
        }
        *self.current_aliases.borrow_mut() = aliases;
        *self.literal_only_params.borrow_mut() =
            self.collect_literal_only_static_params(node, source);

        let mut violations = Vec::new();
        self.check_functions(node, source, &mut violations);
        violations
    }
}
