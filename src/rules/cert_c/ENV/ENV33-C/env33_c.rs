// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! ENV33-C: Do not call system()
//!
//! The C Standard system() function executes a specified command by invoking
//! an implementation-defined command processor, such as a UNIX shell or CMD.EXE
//! in Microsoft Windows. The POSIX popen() and Windows _popen() functions also
//! invoke a command processor but create a pipe between the calling program and
//! the executed command.
//!
//! Use of the system() function can result in exploitable vulnerabilities, in
//! the worst case allowing execution of arbitrary system commands.
//!
//! ## Examples:
//!
//! **Non-compliant:**
//! ```c
//! void process_file(const char *filename) {
//!     char cmd[512];
//!     sprintf(cmd, "process %s", filename);
//!     system(cmd);  // Vulnerable to command injection
//! }
//!
//! FILE *f = popen("ls -la", "r");  // Also vulnerable
//! ```
//!
//! **Compliant:**
//! ```c
//! // Use safer alternatives like exec() family or implement functionality directly
//! void process_file(const char *filename) {
//!     pid_t pid = fork();
//!     if (pid == 0) {
//!         execl("/usr/bin/process", "process", filename, NULL);
//!         _exit(1);
//!     }
//! }
//! ```
//!
//! ## Detection Strategy:
//! - Detect any calls to system(), popen(), or _popen()
//! - Under the pedantic policy, also detects the Windows exec/spawn variants
//!   (_execl, _spawnl, etc.), which run a program without a command processor
//! - Resolves macro aliases (#define SYSTEM system) via project context
//! - These functions are inherently risky and should be avoided
//! - Suggest safer alternatives like exec() family functions
//!
//! ## Presets
//! - `system(NULL)`, which only asks whether a command processor exists, is
//!   never reported (CERT ENV33-C-EX1).
//! - The strict policy reports every other call to a command processor, as
//!   CERT's page is written (ADR-0001). The Windows `_exec*` and `_spawn*`
//!   functions run a program directly, so only the pedantic policy reports
//!   them (`env33_exec_spawn_exempt`).
//! - A POSIX `exec*` or `posix_spawn*` that starts a shell with `-c` (or
//!   `cmd.exe` with `/c` or `/k`) and a command, `execl("/bin/sh", "sh",
//!   "-c", cmd, NULL)`, runs that command through a command processor as
//!   system() does.
//!   CERT's text names system() and the functions that invoke one, so only
//!   the pedantic policy reads this one in (`env33_shell_exec_exempt`).
//! - The default policy also withholds a call whose command no untrusted
//!   input can reach: the named option
//!   `env33_locally_constructed_command_allowed` (ADR-0015 Decision 7;
//!   `docs/options.rst`).

use super::super::{CertRule, RuleViolation};
use crate::analyze::cfg;
use crate::analyze::check_macros::ObjectMacroTimeline;
use crate::analyze::const_eval;
use crate::analyze::context::ProjectContext;
use crate::analyze::context::ScopedTable;
use crate::analyze::function_summary::FunctionSummary;
use crate::manifest::Severity;
use crate::settings::AnalysisSettings;
use crate::utility::cert_c::ast_utils::{get_node_text, ScopeDeclarations};
use crate::utility::cert_c::node_children::NodeChildren;
use lang_parsing_substrate::query;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tree_sitter::Node;

pub struct Env33C {
    project_aliases: RefCell<Arc<HashMap<String, String>>>,
    /// Every live target of each project alias
    /// (`ProjectContext::macro_alias_alternatives`), for the names an alias
    /// accuses through in some build.
    project_alias_alternatives: RefCell<Arc<HashMap<String, Vec<String>>>>,
    current_aliases: RefCell<HashMap<String, String>>,
    /// Every target this file's own `#define`s give each name: left out of
    /// what a name inherits from before the file.
    file_alias_targets: RefCell<HashMap<String, Vec<String>>>,
    function_summaries: RefCell<ScopedTable<FunctionSummary>>,
    /// Reverse call graph: callee_name → caller names.
    callers: RefCell<Arc<HashMap<String, HashSet<String>>>>,
    /// `env33_locally_constructed_command_allowed` decides whether a command
    /// no untrusted input reaches is reported.
    settings: RefCell<Arc<AnalysisSettings>>,
}

/// The option that withholds a report on a command no untrusted input
/// reaches (`settings::OPTIONS`).
const LOCALLY_CONSTRUCTED_OPTION: &str = "env33_locally_constructed_command_allowed";

/// The option that exempts the Windows `_exec*` and `_spawn*` functions.
const EXEC_SPAWN_OPTION: &str = "env33_exec_spawn_exempt";

/// The option that exempts an `exec*` or `posix_spawn*` of a shell with `-c`.
const SHELL_EXEC_OPTION: &str = "env33_shell_exec_exempt";

/// POSIX-style shells whose `-c` runs their first operand as a command.
/// Matched by exact name: file names are case-sensitive there.
const SHELLS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "ash", "mksh",
];

/// Whether `program` names Windows' command processor, whose `/c` or `/k`
/// runs the rest of the line as a command: `cmd.exe` by any path, or `cmd`
/// bare or by a Windows path, without regard to case. `/usr/bin/cmd` is
/// some other program.
fn is_command_prompt(program: &str) -> bool {
    let name = program.rsplit(['/', '\\']).next().unwrap_or_default();
    name.eq_ignore_ascii_case("cmd.exe")
        || (name.eq_ignore_ascii_case("cmd") && !program.contains('/'))
}

/// The most builds of one call's arguments read: the `#if` arms of the
/// macros it names, combined. The combinations past it are dropped in the
/// order the call names its macros, so the cap can only miss a finding,
/// never make one.
const MAX_BUILDS: usize = 64;

/// The most `#define`s followed from a callee to the function it stands
/// for.
const MAX_ALIAS_CHAIN: usize = 8;

/// The most names one callee walk visits, over every build: a walk cut
/// short reaches fewer callees, so the cap can only miss a finding.
const MAX_ALIAS_STEPS: usize = 256;

/// The bound on one name's stacked alternatives read at one line: fewer
/// than this many are read. A file defining one name in thousands of `#if`
/// arms, with a call after each, would otherwise read them all at every
/// call. Past it, a callee is resolved through the file's merged aliases,
/// as before the file's directives were placed, except that a name the
/// file aliases to a POSIX `exec*` or `posix_spawn*` stays as spelled,
/// since only the reading of its arms would place that alias; a name this
/// rule reports itself (`#define system execl`) still takes its alias, so
/// the call is never accused under its own spelling. A macro argument is
/// not a known string there.
const MAX_ALTERNATIVES_READ: usize = 256;

/// [`ShellContext::callees_at`]'s key: a callee's name, the line's place
/// among the file's directives, and the `#if` arms the line sits in.
type CalleeKey = (String, usize, Vec<usize>);

/// A function a call may reach through the file's `#define`s
/// ([`ShellContext::callees_at`]).
#[derive(Clone, PartialEq)]
struct Callee {
    name: String,
    /// Reached in a build where none of the file's directives of `name`
    /// applies, so whatever an included header defines it as stands.
    inherited: bool,
}

/// What the shell-exec reading needs from the whole file, built once and
/// only when a file has a candidate call: its object-like `#define`s and
/// `#undef`s in order, with the `#if` arms they sit in (ADR-0010 Decision
/// 1), and the functions the file defines, which are its own and not the
/// library's.
struct ShellContext {
    macros: ObjectMacroTimeline,
    /// The functions the file defines, outside the regions it proves dead
    /// (`#if 0`), which no build compiles.
    defined_functions: HashMap<String, Definitions>,
    /// [`Self::callees_at`] by name, place among the file's directives and
    /// the `#if` arms of the line: calls between the same two directives
    /// in the same arms reach the same functions.
    callees: RefCell<HashMap<CalleeKey, Option<Vec<Callee>>>>,
}

/// Where the file defines one function name, for
/// [`ShellContext::owns_function_at`] to answer without reading each
/// definition at each call.
#[derive(Default)]
struct Definitions {
    /// How many directives of the name come before a definition, with the
    /// `#if` arms it sits in.
    placed: HashSet<(usize, Vec<usize>)>,
    /// The first line (from 1) of a definition in each arm path.
    first: HashMap<Vec<usize>, usize>,
}

impl ShellContext {
    fn of(root: &Node, source: &str) -> Self {
        let macros = ObjectMacroTimeline::of(source);
        let dead = lang_parsing_substrate::dead_code_ranges(source);
        let mut defined_functions: HashMap<String, Definitions> = HashMap::new();
        for f in query::find_descendants_of_kind(*root, "function_definition") {
            let line = f.start_position().row + 1;
            if dead
                .iter()
                .any(|r| line >= r.start_line && line <= r.end_line)
            {
                continue;
            }
            if let Some(name) = Self::defined_name(&f, source) {
                let arms = macros.arms_at(line).to_vec();
                let placed = macros.directives_before(&name, line);
                let definitions = defined_functions.entry(name).or_default();
                definitions.placed.insert((placed, arms.clone()));
                definitions.first.entry(arms).or_insert(line);
            }
        }
        Self {
            macros,
            defined_functions,
            callees: RefCell::new(HashMap::new()),
        }
    }

    /// The name a function definition gives its function, through pointer,
    /// parenthesized (`int (run)(...)`) and K&R declarators.
    fn defined_name(definition: &Node, source: &str) -> Option<String> {
        let mut d = definition.child_by_field_name("declarator")?;
        while d.kind() != "function_declarator" {
            d = match d.child_by_field_name("declarator") {
                Some(inner) => inner,
                None if d.kind() == "parenthesized_declarator" => d.named_child(0)?,
                None => return None,
            };
        }
        let mut name = d.child_by_field_name("declarator")?;
        while name.kind() == "parenthesized_declarator" {
            name = name.named_child(0)?;
        }
        (name.kind() == "identifier").then(|| get_node_text(&name, source).to_string())
    }

    /// Whether every build that compiles `line` (from 1) also compiles a
    /// definition the file gives a function `name` (one outside any `#if`
    /// arm, or in arms the line itself sits in) in the same state of the
    /// file's directives of `name`: none of them comes between the two.
    /// There the name is the file's own function, whatever a `#define` of
    /// it from elsewhere says (were it in force, the definition would be
    /// renamed too, and still not be the library's). A mock defined under
    /// `#ifdef UNIT_TEST` leaves a call outside that arm to the builds
    /// without it, where a header's alias stands (ADR-0010 D1); one defined
    /// after an `#undef` of the name leaves a call before the `#undef` to
    /// the alias.
    ///
    /// `inherited` asks for a build where none of the file's directives of
    /// `name` applies before the line, as [`Callee::inherited`] marks: one
    /// earlier in the file is in that same state whatever comes between.
    fn owns_function_at(&self, name: &str, line: usize, inherited: bool) -> bool {
        let Some(definitions) = self.defined_functions.get(name) else {
            return false;
        };
        let path = self.macros.arms_at(line);
        let placed = self.macros.directives_before(name, line);
        (0..=path.len()).any(|depth| {
            let arms = &path[..depth];
            definitions.placed.contains(&(placed, arms.to_vec()))
                || (inherited && definitions.first.get(arms).is_some_and(|&d| d < line))
        })
    }

    /// The values `args` have together in each build that reaches `line`
    /// (from 1): a string literal's text, or the string a macro it names
    /// stands for there. Only the definitions in force on `line` count
    /// (one `#undef`ed or replaced before it does not, nor one after it),
    /// and a build takes one arm of each `#if` group, so two macros from
    /// different arms of one group never meet, and a call inside one arm
    /// sees no definition from a sibling arm. `None` for an argument whose
    /// value is not a known string in that build.
    fn builds(&self, args: &[Node], line: usize, source: &str) -> Vec<Vec<Option<String>>> {
        let args: Vec<Node> = args
            .iter()
            .map(|a| crate::analyze::init_state::strip_arg_casts(a))
            .collect();
        let mut names: Vec<&str> = Vec::new();
        for arg in &args {
            if arg.kind() == "identifier" {
                let name = get_node_text(arg, source);
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        // Each build so far: the value it gives each name, and the arms it
        // is in.
        let mut partial: Vec<(Vec<Option<String>>, Vec<usize>)> =
            vec![(Vec::new(), self.macros.arms_at(line).to_vec())];
        for name in &names {
            let choices = self
                .macros
                .alternatives_in_force_where_compiled_within(name, line, MAX_ALTERNATIVES_READ)
                .unwrap_or_default();
            let mut next = Vec::new();
            for (values, arms) in &partial {
                if choices.is_empty() {
                    let mut values = values.clone();
                    values.push(None);
                    next.push((values, arms.clone()));
                    continue;
                }
                for (raw, at) in &choices {
                    if !self.macros.arms_compatible(arms, at) {
                        continue;
                    }
                    let mut values = values.clone();
                    values.push(string_literal_body(raw));
                    let mut arms = arms.clone();
                    arms.extend_from_slice(at);
                    next.push((values, arms));
                }
            }
            next.truncate(MAX_BUILDS);
            partial = next;
        }
        partial
            .into_iter()
            .map(|(values, _)| {
                args.iter()
                    .map(|arg| {
                        if let Some(text) =
                            crate::utility::cert_c::format_slots::string_literal_text(arg, source)
                        {
                            return Some(text);
                        }
                        let name =
                            (arg.kind() == "identifier").then(|| get_node_text(arg, source))?;
                        let at = names.iter().position(|n| *n == name)?;
                        values[at].clone()
                    })
                    .collect()
            })
            .collect()
    }

    /// The functions a call of `name` on `line` (from 1) may call when the
    /// file defines or undefines `name`: in each build that compiles the
    /// line, what the `#define` in force there stands for, followed through
    /// further `#define`s of one identifier, or `name` itself where it is
    /// undefined or no `#define` of the file applies (then marked
    /// `inherited`: a header's definition stands). `None` when the file
    /// leaves `name` alone, or stacks [`MAX_ALTERNATIVES_READ`] or more
    /// alternatives of a name on the way, so the merged aliases decide.
    fn callees_at(&self, name: &str, line: usize) -> Option<Vec<Callee>> {
        if !self.macros.defines(name) {
            return None;
        }
        let arms = self.macros.arms_at(line).to_vec();
        let key = (name.to_string(), self.macros.position(line), arms.clone());
        if let Some(found) = self.callees.borrow().get(&key) {
            return found.clone();
        }
        let mut out: Vec<Callee> = Vec::new();
        let mut add = |name: &str, inherited: bool| {
            let callee = Callee {
                name: name.to_string(),
                inherited,
            };
            if !out.contains(&callee) {
                out.push(callee);
            }
        };
        let mut pending = vec![(name.to_string(), arms, 0)];
        let mut steps = 0;
        while let Some((name, arms, depth)) = pending.pop() {
            steps += 1;
            if steps > MAX_ALIAS_STEPS {
                break;
            }
            if depth >= MAX_ALIAS_CHAIN || !self.macros.defines(&name) {
                add(&name, false);
                continue;
            }
            let (Some(alternatives), Some(in_force)) = (
                self.macros.alternatives_in_force_where_compiled_within(
                    &name,
                    line,
                    MAX_ALTERNATIVES_READ,
                ),
                self.macros
                    .in_force_where_compiled_within(&name, line, MAX_ALTERNATIVES_READ),
            ) else {
                self.callees.borrow_mut().insert(key, None);
                return None;
            };
            let mut stands_for: Vec<(String, Vec<usize>, usize)> = Vec::new();
            for (raw, at) in alternatives {
                let target = raw.trim();
                let is_identifier = target
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && target
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_');
                if !is_identifier || !self.macros.arms_compatible(&arms, at) {
                    continue;
                }
                // One target reached under many arms is followed once,
                // unless the file defines it further.
                if !self.macros.defines(target) && stands_for.iter().any(|(t, _, _)| t == target) {
                    continue;
                }
                let mut arms = arms.clone();
                arms.extend_from_slice(at);
                stands_for.push((target.to_string(), arms, depth + 1));
            }
            // A build with no `#define` of the file applying calls `name`
            // as whatever came before the file; one where it is undefined,
            // or defined only as something else, calls `name` itself.
            if in_force.inherits {
                add(&name, true);
            } else if stands_for.is_empty() {
                add(&name, false);
            }
            pending.extend(stands_for);
        }
        self.callees.borrow_mut().insert(key, Some(out.clone()));
        Some(out)
    }
}

/// The text of a replacement list that is one string literal
/// (`"/bin/sh"`, or a wide or Unicode one, `L"/bin/sh"`), as written
/// between its quotes.
fn string_literal_body(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let raw = ["u8", "L", "u", "U"]
        .iter()
        .find_map(|prefix| raw.strip_prefix(prefix).filter(|r| r.starts_with('"')))
        .unwrap_or(raw);
    let inner = raw.strip_prefix('"')?;
    let mut escaped = false;
    for (at, c) in inner.char_indices() {
        match (escaped, c) {
            (false, '\\') => escaped = true,
            (false, '"') => {
                return only_comments(&inner[at + 1..]).then(|| inner[..at].to_string());
            }
            _ => escaped = false,
        }
    }
    None
}

/// Whether `rest`, what follows a replacement list's literal, is only
/// blanks and comments (`"/bin/sh" /* shell */`, `"/bin/sh" // shell`).
fn only_comments(rest: &str) -> bool {
    let mut rest = rest.trim_start();
    loop {
        if rest.is_empty() || rest.starts_with("//") {
            return true;
        }
        let Some(after) = rest.strip_prefix("/*") else {
            return false;
        };
        let Some(end) = after.find("*/") else {
            return false;
        };
        rest = after[end + 2..].trim_start();
    }
}

impl Env33C {
    pub fn new() -> Self {
        Self {
            project_aliases: RefCell::new(Arc::new(HashMap::new())),
            project_alias_alternatives: RefCell::new(Arc::new(HashMap::new())),
            current_aliases: RefCell::new(HashMap::new()),
            file_alias_targets: RefCell::new(HashMap::new()),
            function_summaries: RefCell::default(),
            callers: RefCell::default(),
            settings: RefCell::new(Arc::new(AnalysisSettings::default())),
        }
    }
}

impl Default for Env33C {
    fn default() -> Self {
        Self::new()
    }
}

impl CertRule for Env33C {
    fn reads_header_facts(&self) -> bool {
        true
    }

    fn rule_id(&self) -> &'static str {
        "ENV33-C"
    }

    fn description(&self) -> &'static str {
        "Do not call system()"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn cert_id(&self) -> &'static str {
        "ENV33-C"
    }

    fn set_project_context(&self, context: &ProjectContext) {
        *self.project_aliases.borrow_mut() = context.macro_aliases.clone();
        *self.project_alias_alternatives.borrow_mut() = context.macro_alias_alternatives.clone();
        *self.function_summaries.borrow_mut() = context.function_summaries.clone();

        *self.callers.borrow_mut() = context.callers.clone();
    }

    fn set_analysis_settings(&self, settings: &Arc<AnalysisSettings>) {
        *self.settings.borrow_mut() = Arc::clone(settings);
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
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
        // An exec in one build is read too, under pedantic it may start a
        // shell with a command, but only for a name no build makes a
        // `system` or `popen`: that one is reported in every preset.
        const_eval::with_accusing_alias_targets(&mut aliases, &alternatives, Self::accused_callee);
        const_eval::with_accusing_alias_targets(&mut aliases, &alternatives, |t| {
            Self::exec_shape(t).is_some()
        });
        *self.current_aliases.borrow_mut() = aliases;
        *self.file_alias_targets.borrow_mut() =
            const_eval::collect_macro_alias_alternatives(node, source);

        let mut violations = Vec::new();
        self.check_node(node, source, &mut violations);
        violations
    }
}

/// Functions that introduce external/untrusted input into a program.
/// If a containing function calls any of these, data passed to system()/popen()
/// may be tainted and the call should remain flagged.
const TAINTED_SOURCE_FUNCTIONS: &[&str] = &[
    // Network I/O
    "recv", "recvfrom", "recvmsg", // Console/file input
    "fgets", "gets", "gets_s", "scanf", "fscanf", "sscanf", "wscanf", "fwscanf", "fread", "fgetc",
    "fgetwc", "getchar", "getwchar", "getc", "getwc", "fgetws", // Environment
    "getenv", "_wgetenv", // POSIX
    "read", "pread",
];

/// Where an `exec*` or `posix_spawn*` call carries the new program's
/// arguments: as its own trailing arguments, or as an array at this index.
enum ArgvShape {
    List,
    Array(usize),
}

impl Env33C {
    /// Resolve a function name through macro aliases.
    /// If `name` is a macro alias for a dangerous function, returns the target.
    fn resolve_name(&self, name: &str) -> String {
        let aliases = self.current_aliases.borrow();
        if let Some(target) = aliases.get(name) {
            target.clone()
        } else {
            name.to_string()
        }
    }

    /// The function a call spelled `name` on `line` reaches through the
    /// `#define`s of one identifier: those of the file in force on the
    /// line, in the builds that compile it (a `#define go execl` that is
    /// `#undef`ed before the call, or made after it, does not apply), then
    /// the project's for a name the file leaves alone, or for one reached
    /// in a build where none of the file's directives of it applies (a
    /// header's `#define hrun system`, before the file's `#undef hrun`).
    /// Neither applies to a name the file defines a function under in
    /// every build of the call ([`ShellContext::owns_function_at`]).
    /// Of the functions some build reaches, one this rule accuses is taken
    /// (ADR-0010 D1): a `system` or `popen`, reported in every preset,
    /// before an `exec*` that only pedantic reads, and the first in file
    /// order among each.
    fn resolve_callee_at(&self, name: &str, line: usize, context: &ShellContext) -> String {
        let Some(callees) = context.callees_at(name, line) else {
            if context.owns_function_at(name, line, true) {
                return name.to_string();
            }
            // Past the bound, which of the file's own definitions apply was
            // not read, so an `exec*` alias, which only that reading
            // places, is not taken: the call stays as spelled, unless that
            // spelling is itself one this rule reports.
            let merged = self.resolve_name(name);
            return if context.macros.defines(name)
                && Self::exec_shape(&merged).is_some()
                && !Self::dangerous_function(name)
                && Self::exec_shape(name).is_none()
            {
                name.to_string()
            } else {
                merged
            };
        };
        let mut reached: Vec<String> = Vec::new();
        for callee in callees {
            if (callee.inherited || !context.macros.defines(&callee.name))
                && context.owns_function_at(&callee.name, line, callee.inherited)
            {
                reached.push(callee.name);
            } else if !context.macros.defines(&callee.name) {
                reached.push(self.resolve_name(&callee.name));
            } else if callee.inherited {
                let before = self.inherited_targets(&callee.name, line, context);
                if before.is_empty() {
                    reached.push(callee.name);
                } else {
                    reached.extend(before);
                }
            } else {
                reached.push(callee.name);
            }
        }
        reached
            .iter()
            .find(|c| Self::dangerous_function(c))
            .or_else(|| reached.iter().find(|c| Self::exec_shape(c).is_some()))
            .or(reached.first())
            .cloned()
            .unwrap_or_else(|| name.to_string())
    }

    /// What the scanned headers and files other than this one define
    /// `name` as, at a call on `line` that none of the file's own
    /// directives of it reaches: every target of the project's aliases of
    /// it. Which file an alias comes from is not known, so for a name the
    /// file itself `#define`s, another file's private alias cannot be told
    /// from a header's; there the call takes the file's merged alias of
    /// the name, as every call of it did before the file's directives were
    /// placed, except one of the file's own targets that the file's
    /// directives place elsewhere: one before the call, or one not of the
    /// `system` family.
    fn inherited_targets(&self, name: &str, line: usize, context: &ShellContext) -> Vec<String> {
        if let Some(own) = self.file_alias_targets.borrow().get(name) {
            let merged = self.resolve_name(name);
            let placed = own.contains(&merged)
                && (context.macros.directives_before(name, line) > 0
                    || !Self::dangerous_function(&merged));
            return if merged == name || placed {
                Vec::new()
            } else {
                vec![merged]
            };
        }
        let project: Vec<String> = match self.project_alias_alternatives.borrow().get(name) {
            Some(targets) => targets.clone(),
            None => self
                .project_aliases
                .borrow()
                .get(name)
                .cloned()
                .into_iter()
                .collect(),
        };
        project.into_iter().filter(|t| t != name).collect()
    }

    /// Check nodes for dangerous function calls
    fn check_node<'t>(&self, node: &Node<'t>, source: &str, violations: &mut Vec<RuleViolation>) {
        let mut shell_context: Option<ShellContext> = None;
        // Asked at each call an alias or an exec names: built once, since
        // resolving each against the file's top level anew is quadratic in
        // a file with thousands of top-level items.
        let declarations: std::cell::OnceCell<ScopeDeclarations<'t>> = std::cell::OnceCell::new();
        // A local or parameter function pointer spelled like an alias or an
        // exec is that object, whatever any `#define` of the name says
        // (ADR-0006).
        let designates_object = |function: &Node<'t>| {
            function.kind() == "identifier"
                && crate::analyze::side_effects::designates_object_in(
                    node,
                    function,
                    source,
                    declarations.get_or_init(|| ScopeDeclarations::indexed(*node)),
                )
        };
        for call in query::find_descendants_of_kind(*node, "call_expression") {
            if let Some(function) = call.child_by_field_name("function") {
                let func_name = get_node_text(&function, source);
                let resolved = if self.current_aliases.borrow().contains_key(func_name)
                    && !designates_object(&function)
                {
                    let context =
                        shell_context.get_or_insert_with(|| ShellContext::of(node, source));
                    self.resolve_callee_at(func_name, call.start_position().row + 1, context)
                } else {
                    func_name.to_string()
                };

                if !self.settings.borrow().flag(SHELL_EXEC_OPTION)
                    && Self::exec_shape(&resolved).is_some()
                {
                    let context =
                        shell_context.get_or_insert_with(|| ShellContext::of(node, source));
                    if let Some(shell) = (!designates_object(&function))
                        .then(|| {
                            Self::starts_shell_command(&call, func_name, &resolved, context, source)
                        })
                        .flatten()
                    {
                        violations.push(self.shell_exec_violation(&call, &func_name, &shell));
                        continue;
                    }
                }

                if self.is_dangerous_function(&resolved) {
                    // `system(NULL)` only asks whether a command processor
                    // exists (CERT ENV33-C-EX1): never reported.
                    // A command no untrusted input reaches is reported only
                    // when `env33_locally_constructed_command_allowed` is
                    // off, as under the strict policy (ADR-0001).
                    let withheld = Self::asks_for_command_processor(&resolved, &call, source)
                        || (self.settings.borrow().flag(LOCALLY_CONSTRUCTED_OPTION)
                            && self.is_safe_command_call(&call, source));
                    if !withheld {
                        let suggestion = match resolved.as_str() {
                            "system" => "Use the exec() family of functions (execl, execv, etc.) instead, which provide better control and security",
                            "popen" | "_popen" => "Use pipe() and fork() with exec() family functions for better security",
                            _ => "Use safer alternatives like the exec() family of functions"
                        };

                        let display_name = if func_name != resolved {
                            format!("{} (macro for {})", func_name, resolved)
                        } else {
                            func_name.to_string()
                        };

                        violations.push(RuleViolation {
                            rule_id: self.rule_id().to_string(),
                            message: format!(
                                "Call to '{}' is prohibited. This function invokes a command \
                                 processor which can lead to command injection vulnerabilities. \
                                 The function executes arbitrary shell commands and is inherently \
                                 dangerous when user input is involved.",
                                display_name
                            ),
                            severity: self.severity(),
                            line: call.start_position().row + 1,
                            column: call.start_position().column + 1,
                            file_path: String::new(),
                            suggestion: Some(suggestion.to_string()),
                            requires_manual_review: None,
                        });
                    }
                }
            }
        }
    }

    /// The finding for an `exec*` or `posix_spawn*` of `shell` with `-c`.
    fn shell_exec_violation(&self, call: &Node, func_name: &str, shell: &str) -> RuleViolation {
        RuleViolation {
            rule_id: self.rule_id().to_string(),
            message: format!(
                "Call to '{}' starts the command processor '{}' with a command to run: \
                 the shell interprets the command string as system() would, which can \
                 lead to command injection.",
                func_name,
                shell.replace("\\\\", "\\")
            ),
            severity: self.severity(),
            line: call.start_position().row + 1,
            column: call.start_position().column + 1,
            file_path: String::new(),
            suggestion: Some(
                "Run the program itself with exec*() and pass its arguments separately, \
                 without a shell"
                    .to_string(),
            ),
            requires_manual_review: None,
        }
    }

    /// Where an `exec*` or `posix_spawn*` call names its program and carries
    /// its argument vector.
    fn exec_shape(resolved: &str) -> Option<(usize, ArgvShape)> {
        match resolved {
            "execl" | "execlp" | "execle" => Some((0, ArgvShape::List)),
            "execv" | "execvp" | "execve" | "execvpe" => Some((0, ArgvShape::Array(1))),
            "posix_spawn" | "posix_spawnp" => Some((1, ArgvShape::Array(4))),
            _ => None,
        }
    }

    /// The shell a POSIX `exec*` or `posix_spawn*` call starts with a
    /// command: its program is a known shell (a literal, or any `#if` arm's
    /// `#define` of one, by its last path component) and its arguments, read
    /// as that shell reads them, ask it to run a command. The callee is
    /// resolved by declaration: a function the file itself defines under
    /// that name is not the library's, nor is a local or parameter function
    /// pointer spelled `execl`, which the caller sets aside (ADR-0006).
    fn starts_shell_command(
        call: &Node,
        func_name: &str,
        resolved: &str,
        context: &ShellContext,
        source: &str,
    ) -> Option<String> {
        let (program_at, list) = Self::exec_shape(resolved)?;
        let call_line = call.start_position().row + 1;
        if context.owns_function_at(func_name, call_line, false)
            || context.owns_function_at(resolved, call_line, false)
        {
            return None;
        }
        let args = crate::analyze::macro_semantics::positional_args(call);
        let argv: Vec<Node> = match list {
            ArgvShape::List => args.get(program_at + 1..)?.to_vec(),
            ArgvShape::Array(at) => Self::array_elements(args.get(at)?, source)?,
        };
        let mut read = vec![*args.get(program_at)?];
        read.extend(argv.iter().copied());
        let line = call.start_position().row + 1;
        context
            .builds(&read, line, source)
            .into_iter()
            .find_map(|build| {
                let program = build.first()?.clone()?;
                let values = &build[1..];
                let runs = if is_command_prompt(&program) {
                    Self::cmd_runs_command(&argv, values, source)
                } else {
                    let name = program.rsplit('/').next().unwrap_or_default();
                    SHELLS.contains(&name) && Self::posix_shell_runs_command(&argv, values, source)
                };
                runs.then_some(program)
            })
    }

    /// `argv` (with `argv[0]` the shell's own name), whose values in one
    /// build are `values`, asks a POSIX shell to run a command, read as the
    /// shell reads it: options run up to `--` or `-` (both consumed), or the
    /// first operand; long options (`--norc`, `--login`) come first, and
    /// `--rcfile` and `--init-file` take the next argument; `-o`/`-O` (or
    /// `+o`/`+O`) take the next argument; one of them is `c` (alone or
    /// combined, `-ec`); and a non-null operand follows. An argument whose
    /// value is unknown ends the options as an operand would.
    fn posix_shell_runs_command(argv: &[Node], values: &[Option<String>], source: &str) -> bool {
        let mut at = 1;
        let mut command = false;
        while let Some(Some(value)) = values.get(at) {
            if value == "--" || value == "-" {
                at += 1;
                break;
            }
            if let Some(long) = value.strip_prefix("--") {
                let (option, inline) = match long.split_once('=') {
                    Some((option, _)) => (option, true),
                    None => (long, false),
                };
                if option.is_empty()
                    || !option
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-')
                {
                    break;
                }
                at += 1;
                if !inline && matches!(option, "rcfile" | "init-file") {
                    at += 1;
                }
                continue;
            }
            let Some(letters) = value.strip_prefix(['-', '+']) else {
                break;
            };
            if letters.is_empty() || !letters.chars().all(|c| c.is_ascii_alphabetic()) {
                break;
            }
            at += 1;
            if value.starts_with('-') && letters.contains('c') {
                command = true;
            }
            if letters.contains(['o', 'O']) {
                at += 1;
            }
        }
        command
            && argv.get(at).is_some_and(|operand| {
                !crate::analyze::side_effects::is_null_pointer_constant(operand, source)
            })
    }

    /// `argv`, whose values in one build are `values`, asks `cmd` to run a
    /// command: a `/c` or `/k` switch followed by a non-null argument.
    fn cmd_runs_command(argv: &[Node], values: &[Option<String>], source: &str) -> bool {
        (1..argv.len().saturating_sub(1)).any(|i| {
            values
                .get(i)
                .cloned()
                .flatten()
                .is_some_and(|v| v.eq_ignore_ascii_case("/c") || v.eq_ignore_ascii_case("/k"))
                && !crate::analyze::side_effects::is_null_pointer_constant(&argv[i + 1], source)
        })
    }

    /// The elements of an argument vector: a compound literal's, or the
    /// initializer of the array a name declares (`char *argv[] = {"sh",
    /// "-c", cmd, NULL};`). `None` for anything else.
    fn array_elements<'t>(arg: &Node<'t>, source: &str) -> Option<Vec<Node<'t>>> {
        let arg = crate::analyze::init_state::strip_arg_casts(arg);
        let list = match arg.kind() {
            "compound_literal_expression" => arg.child_by_field_name("value")?,
            "identifier" => {
                let name = get_node_text(&arg, source);
                let (_, declarator) =
                    crate::utility::cert_c::ast_utils::resolve_identifier_declarator(
                        &arg, &name, source,
                    )?;
                let mut up = declarator.parent();
                while let Some(n) = up {
                    if n.kind() == "init_declarator" {
                        break;
                    }
                    if !n.kind().ends_with("declarator") {
                        return None;
                    }
                    up = n.parent();
                }
                up?.child_by_field_name("value")?
            }
            _ => return None,
        };
        (list.kind() == "initializer_list").then(|| {
            list.named_child_nodes()
                .filter(|c| c.kind() != "comment")
                .collect()
        })
    }

    /// `system(NULL)`, or with any other null pointer constant: the call
    /// that only asks whether a command processor is available (CERT
    /// ENV33-C-EX1). `popen` has no such form.
    fn asks_for_command_processor(resolved: &str, call: &Node, source: &str) -> bool {
        resolved == "system"
            && call
                .child_by_field_name("arguments")
                .and_then(|args| {
                    let mut cursor = args.walk();
                    let first = args
                        .named_children(&mut cursor)
                        .find(|a| a.kind() != "comment");
                    first
                })
                .is_some_and(|arg| {
                    crate::analyze::side_effects::is_null_pointer_constant(&arg, source)
                })
    }

    /// Check if a system()/popen() call is safe (no tainted input flows to the command).
    /// Consulted only under `env33_locally_constructed_command_allowed`.
    ///
    /// Returns true (safe, suppress) when the argument is a local variable in a
    /// function that has no tainted input sources AND no pointer/string parameters
    /// that could carry untrusted data from callers.
    ///
    /// Returns false (keep flagging) when:
    /// - The argument is a function parameter
    /// - The function has pointer/string parameters (data may flow through them)
    /// - The containing function reads external input (recv, fgets, getenv, etc.)
    /// - The argument is a string literal (still a violation: PATH/shell risks)
    fn is_safe_command_call(&self, call_node: &Node, source: &str) -> bool {
        // If the first argument is a direct string literal, always flag —
        // system("cmd") is still an ENV33-C violation (PATH/shell risks)
        if let Some(args) = call_node.child_by_field_name("arguments") {
            for i in 0..args.child_count() {
                if let Some(child) = args.child(i) {
                    let kind = child.kind();
                    if kind != "(" && kind != ")" && kind != "," {
                        // First real argument
                        if kind == "string_literal" {
                            return false; // Keep flagging string literal commands
                        }
                        break;
                    }
                }
            }
        }

        // Find the containing function
        let func_node = match Self::find_containing_function(call_node) {
            Some(f) => f,
            None => return false,
        };

        // Direct taint-source call in this scope (e.g. fgets, recv, getenv)
        // means whatever the command var holds could be externally controlled.
        if self.function_has_tainted_source(&func_node, source) {
            return false;
        }

        // Helper-sink pattern: the function takes a pointer/string param that
        // could carry untrusted data from callers. Defer to callers: suppress
        // only when every caller's prescan summary shows no taint source and
        // no transitive return-tainted path. Unknown callers stay flagging.
        if Self::has_pointer_parameters(&func_node, source) {
            return self.callers_are_all_clean(&func_node, source);
        }

        // No pointer params and no tainted sources → data is locally-constructed
        true
    }

    /// Return true when we can prove every transitive caller of
    /// `func_node`'s function has no direct taint source and no tainted
    /// return, with no caller outside the scanned source able to reach it
    /// (`every_caller_is_clean`, ADR-0011). False when caller info is
    /// missing at any level, or any caller on the way is tainted or open.
    ///
    /// Multi-level because Juliet's variants 52/53/54 route data through
    /// clean pass-through sinks before reaching the actual bad source.
    fn callers_are_all_clean(&self, func_node: &Node, source: &str) -> bool {
        let Some(name) = cfg::get_function_name(func_node, source) else {
            return false;
        };
        crate::analyze::function_summary::every_caller_is_clean(
            name,
            &self.callers.borrow(),
            &*self.function_summaries.borrow(),
            |s| !s.has_env03_taint_source && !s.returns_tainted,
        )
    }

    /// Walk up the AST to find the containing function_definition.
    fn find_containing_function<'a>(node: &Node<'a>) -> Option<Node<'a>> {
        let mut current = node.parent();
        while let Some(n) = current {
            if n.kind() == "function_definition" {
                return Some(n);
            }
            current = n.parent();
        }
        None
    }

    /// Check if a function_definition has any pointer or array parameters.
    /// Functions with pointer params may receive tainted data from callers.
    fn has_pointer_parameters(func_node: &Node, source: &str) -> bool {
        if let Some(declarator) = func_node.child_by_field_name("declarator") {
            Self::find_pointer_params_in_subtree(&declarator, source)
        } else {
            false
        }
    }

    fn find_pointer_params_in_subtree(node: &Node, source: &str) -> bool {
        let Some(param_list) =
            query::find_first_descendant(*node, |n| n.kind() == "parameter_list")
        else {
            return false;
        };

        for i in 0..param_list.child_count() {
            if let Some(param) = param_list.child(i) {
                if param.kind() == "parameter_declaration" {
                    let param_text = get_node_text(&param, source);
                    // Skip (void) parameter
                    if param_text.trim() == "void" {
                        continue;
                    }
                    // Check if parameter type contains pointer/array indicators
                    if param_text.contains('*') || param_text.contains('[') {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Check if a function body calls any tainted input source functions.
    fn function_has_tainted_source(&self, func_node: &Node, source: &str) -> bool {
        self.scan_for_tainted_calls(func_node, source)
    }

    fn scan_for_tainted_calls(&self, node: &Node, source: &str) -> bool {
        query::find_first_descendant(*node, |n| {
            if n.kind() != "call_expression" {
                return false;
            }
            let Some(function) = n.child_by_field_name("function") else {
                return false;
            };
            let name = get_node_text(&function, source);
            // Resolve through macro aliases (e.g., GETENV → getenv)
            let resolved = self.resolve_name(&name);
            if TAINTED_SOURCE_FUNCTIONS.contains(&resolved.as_str()) {
                return true;
            }
            // Also check the original name (in case alias resolution fails)
            TAINTED_SOURCE_FUNCTIONS.contains(&name)
        })
        .is_some()
    }

    /// Check if function is a dangerous command processor invocation
    /// A callee an alias can reach for this rule to report: a command
    /// runner, or a source of the data it tracks.
    fn accused_callee(name: &str) -> bool {
        Self::dangerous_function(name) || TAINTED_SOURCE_FUNCTIONS.contains(&name)
    }

    /// Whether this run reports a call to `name`: a Windows `_exec*` or
    /// `_spawn*` runs a program without a command processor, so it is
    /// reported only when `env33_exec_spawn_exempt` is off.
    fn is_dangerous_function(&self, name: &str) -> bool {
        Self::dangerous_function(name)
            && !(Self::exec_or_spawn(name) && self.settings.borrow().flag(EXEC_SPAWN_OPTION))
    }

    fn dangerous_function(name: &str) -> bool {
        matches!(name, "system" | "popen" | "_popen") || Self::exec_or_spawn(name)
    }

    /// The Windows CRT functions that run a program directly.
    fn exec_or_spawn(name: &str) -> bool {
        matches!(
            name,
            "_execl"
                | "_execle"
                | "_execlp"
                | "_execv"
                | "_execve"
                | "_execvp"
                | "_spawnl"
                | "_spawnle"
                | "_spawnlp"
                | "_spawnv"
                | "_spawnve"
                | "_spawnvp"
        )
    }
}
