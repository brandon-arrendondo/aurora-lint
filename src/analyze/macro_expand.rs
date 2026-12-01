//! Textual expansion of function-like C macros — Phase 2 of the macro-expansion
//! plan (`docs/design/macro-expansion.md`).
//!
//! aurora-lint has no preprocessor, so function-like macro *invocations* are opaque to
//! dataflow. This module collects function-like macro *definitions* from the
//! parsed source (the prescan pre-pass crosses headers, so vendored/project
//! macros are visible) and expands an invocation on demand via token-aware
//! parameter substitution plus recursive rescanning (C11 6.10.3). Wiring the
//! expanded text into the CFG/dataflow is increment 2b; this module is the
//! engine + the collector, independently unit-tested.
//!
//! Out of scope (intentionally left unexpanded — safe, same as today):
//!   * macros using `#` (stringize) or `##` (token paste) — need real cpp
//!     semantics and are rare (<1% in the surveyed codebases);
//!   * variadic macros (`...` / `__VA_ARGS__`);
//!   * object-like macros — handled separately by `const_eval`.
//
// Increment 2a delivered the collector + engine. Increment 2b wired
// `collect_function_macros` into the prescan pre-pass / `ProjectContext` (so
// definitions are cached and available cross-file). The expander
// (`expand_invocation`) is consumed by the dataflow rules:
//   * 2c-ii — `macro_output_param_indices` feeds EXP33-C's read-checker and the
//     init-state transfer to recognize macro output arguments (`CF_DATA_SAVE`);
//   * 2c-iii — `macro_nulls_param_indices` feeds MEM30-C to recognize "safe
//     free" macros that free AND null their argument (`Curl_safefree`).

use super::dead_regions::DeadRegions;
use crate::utility::cert_c::node_children::NodeChildren;
use crate::utility::cert_c::pp_tokens::{parse_define_directive, PpKind};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// A collected function-like macro definition.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FunctionMacro {
    /// Parameter names in order, e.g. `["x", "y"]`.
    pub params: Vec<String>,
    /// Raw replacement-list text, e.g. `(((x) < (y)) ? (x) : (y))`.
    pub body: String,
    /// Every live definition of this name, when there is more than one:
    /// `#ifdef` arms the platform profile cannot settle, or different bodies
    /// in different files. `None` is a definition the expander cannot read
    /// (variadic, `#`/`##`, an unclosed parameter list). Empty when this
    /// definition is the only one.
    ///
    /// `params`/`body` stay the one definition an expansion uses. The
    /// parameter facts ([`macro_frees_param_indices`] and its siblings) are
    /// instead evaluated over every alternative and merged toward the
    /// finding (ADR-0010 D1), so which definition was met first no longer
    /// decides whether a caller's pointer is freed or nulled.
    #[serde(default)]
    pub alternatives: Vec<Option<FunctionMacro>>,
}

impl FunctionMacro {
    /// Whether two definitions expand every invocation identically: same
    /// arity and the same body once parameter names are replaced by their
    /// positions. `#define f(a, b)` and `#define f(x, y)` with empty bodies
    /// (mosquitto's `metrics__int_inc` stubs in two files) are the same
    /// macro, not a conflict.
    pub fn same_expansion(&self, other: &FunctionMacro) -> bool {
        self.params.len() == other.params.len() && self.positional_body() == other.positional_body()
    }

    /// Fold another definition of the same name into this one's
    /// alternatives, keeping `params`/`body` as they are. Order-independent
    /// as a set, and collapses back to no alternatives when every
    /// definition expands alike.
    pub fn absorb(&mut self, other: FunctionMacro) {
        if self.alternatives.is_empty() {
            self.alternatives.push(Some(self.definition_only()));
        }
        let incoming = if other.alternatives.is_empty() {
            vec![Some(other)]
        } else {
            other.alternatives
        };
        for alt in incoming {
            push_alternative(&mut self.alternatives, alt);
        }
        if self.alternatives.len() == 1 && self.alternatives[0].is_some() {
            self.alternatives.clear();
        }
    }

    fn definition_only(&self) -> FunctionMacro {
        FunctionMacro {
            params: self.params.clone(),
            body: self.body.clone(),
            alternatives: Vec::new(),
        }
    }

    fn positional_body(&self) -> String {
        let map: HashMap<String, String> = self
            .params
            .iter()
            .enumerate()
            .map(|(i, p)| (p.clone(), format!("__param{i}__")))
            .collect();
        substitute_params(&self.body, &map)
    }
}

/// Add `alt` to `alts` unless an alternative that expands alike is there.
fn push_alternative(alts: &mut Vec<Option<FunctionMacro>>, alt: Option<FunctionMacro>) {
    let present = alts.iter().any(|a| match (a, &alt) {
        (Some(a), Some(b)) => a.same_expansion(b),
        (None, None) => true,
        _ => false,
    });
    if !present {
        alts.push(alt);
    }
}

/// Where the expander finds a macro's definition by name.
trait MacroLookup {
    fn lookup(&self, name: &str) -> Option<&FunctionMacro>;
}

impl MacroLookup for HashMap<String, FunctionMacro> {
    fn lookup(&self, name: &str) -> Option<&FunctionMacro> {
        self.get(name)
    }
}

/// A table in which one name resolves to one chosen alternative; every other
/// name, including those the alternative's body invokes, resolves as before.
struct WithDefinition<'a> {
    table: &'a HashMap<String, FunctionMacro>,
    name: &'a str,
    definition: &'a FunctionMacro,
}

impl MacroLookup for WithDefinition<'_> {
    fn lookup(&self, name: &str) -> Option<&FunctionMacro> {
        if name == self.name {
            Some(self.definition)
        } else {
            self.table.get(name)
        }
    }
}

/// A table in which some names resolve to a chosen definition and the names
/// in any of the `hidden` sets to none at all (left as calls in an
/// expansion); every other name resolves as before.
struct WithDefinitions<'a> {
    table: &'a HashMap<String, FunctionMacro>,
    chosen: HashMap<&'a str, &'a FunctionMacro>,
    hidden: &'a [&'a HashSet<String>],
}

impl MacroLookup for WithDefinitions<'_> {
    fn lookup(&self, name: &str) -> Option<&FunctionMacro> {
        if let Some(d) = self.chosen.get(name) {
            return Some(d);
        }
        if self.hidden.iter().any(|h| h.contains(name)) {
            return None;
        }
        self.table.get(name)
    }
}

/// Most combinations of nested macros' definitions an intersected fact is
/// evaluated over; past it the fact is not trusted.
const MAX_NESTED_BUILDS: usize = 32;

/// The macros with more than one live definition that `definition`
/// expands through, at any depth and through any of their definitions,
/// outside `hidden`; and every combination of their definitions, one empty
/// combination when there are none. The combinations are `None` when one of
/// those macros has a definition the expander cannot read, or there are
/// more than [`MAX_NESTED_BUILDS`] of them: an expansion that picks one
/// definition of a nested macro holds in that build alone.
type NestedBuilds<'a> = (
    HashSet<String>,
    Option<Vec<HashMap<&'a str, &'a FunctionMacro>>>,
);

fn nested_builds<'a>(
    table: &'a HashMap<String, FunctionMacro>,
    name: &str,
    definition: &'a FunctionMacro,
    hidden: &[&HashSet<String>],
) -> NestedBuilds<'a> {
    let mut seen: HashSet<&str> = HashSet::from([name]);
    let mut multi: Vec<(&'a str, Vec<&'a FunctionMacro>)> = Vec::new();
    let mut readable = true;
    let mut stack: Vec<&'a FunctionMacro> = vec![definition];
    while let Some(d) = stack.pop() {
        for ident in identifiers_in(&d.body) {
            let Some((key, inner)) = table.get_key_value(ident) else {
                continue;
            };
            if hidden.iter().any(|h| h.contains(ident)) || !seen.insert(key.as_str()) {
                continue;
            }
            if inner.alternatives.is_empty() {
                stack.push(inner);
                continue;
            }
            let mut defs = Vec::new();
            for alt in &inner.alternatives {
                match alt
                    .as_ref()
                    .filter(|a| a.params.len() == inner.params.len())
                {
                    Some(alt) => {
                        defs.push(alt);
                        stack.push(alt);
                    }
                    None => readable = false,
                }
            }
            multi.push((key.as_str(), defs));
        }
    }
    let names = multi.iter().map(|(n, _)| n.to_string()).collect();
    if !readable {
        return (names, None);
    }
    let mut builds: Vec<HashMap<&'a str, &'a FunctionMacro>> = vec![HashMap::new()];
    for (inner, defs) in multi {
        if builds.len() * defs.len() > MAX_NESTED_BUILDS {
            return (names, None);
        }
        builds = builds
            .iter()
            .flat_map(|b| {
                defs.iter().map(move |d| {
                    let mut b = b.clone();
                    b.insert(inner, *d);
                    b
                })
            })
            .collect();
    }
    (names, Some(builds))
}

/// The identifiers in `text`, in order, each once per occurrence.
fn identifiers_in(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if is_ident_start(c) && (i == 0 || !is_ident_char(bytes[i - 1] as char)) {
            let start = i;
            while i < bytes.len() && is_ident_char(bytes[i] as char) {
                i += 1;
            }
            out.push(&text[start..i]);
        } else {
            i += 1;
        }
    }
    out
}

/// Which live definitions of a macro a consumer needs to agree before it
/// acts on a parameter fact (ADR-0010 D1, merged toward the finding per
/// consumer). A consumer the fact ACCUSES through -- EXP34-C reading a
/// null as the start of a dereference finding -- asks for `Any`: one build
/// is enough. A consumer the fact SUPPRESSES -- MEM31-C crediting a free
/// against a leak, EXP33-C an output against an uninitialized read -- asks
/// for `All`: every build must do it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Live {
    /// The fact holds if some live definition has it.
    Any,
    /// The fact holds only if every live definition has it.
    All,
}

/// How a parameter fact is merged across a macro's live definitions. Each
/// definition is a configuration some build compiles, and a violation any
/// configuration produces is reported (ADR-0010 D1), so the merge goes
/// toward the finding.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Merge {
    /// Union ([`Live::Any`]). A definition the expander cannot read adds
    /// nothing.
    Union,
    /// Intersection over every definition ([`Live::All`] for a free or a
    /// clear): a build whose definition leaves the argument alone neither
    /// frees nor clears it. A definition the expander cannot read proves
    /// nothing, so the fact is empty.
    Intersect,
    /// Intersection ([`Live::All`] for a write or a null), except over a
    /// definition that never mentions the parameter AND expands to a
    /// constant-false statement header (hostap's `for_each_mld_link(partner,
    /// self)` is `if (false)` without CONFIG_IEEE80211BE). The caller's
    /// statement under that header is dead in that build, so the reads of
    /// the argument it holds are not reads there. A definition that merely
    /// drops the argument (`#define GET(v) 0`) still leaves it unwritten for
    /// what follows, and counts. An unreadable definition still empties the
    /// fact.
    IntersectExceptDeadHeader,
}

/// Whether a replacement list is nothing but an `if`/`while`/`for` header
/// whose condition is constant false (`if (false)`, `while (0)`,
/// `for (;0;)`): the statement written after the invocation is then never
/// executed.
fn is_constant_false_header(body: &str) -> bool {
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let is_false = |cond: &str| matches!(cond, "0" | "false" | "0L" | "0U" | "(0)" | "(false)");
    let inner = |prefix: &str| {
        compact
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(')'))
            .map(str::to_string)
    };
    if let Some(cond) = inner("if(").or_else(|| inner("while(")) {
        return is_false(&cond);
    }
    if let Some(header) = inner("for(") {
        let parts: Vec<&str> = header.split(';').collect();
        return parts.len() == 3 && is_false(parts[1]);
    }
    false
}

/// `fact` of `name`, over every live definition `table` holds for it,
/// merged in the direction `merge` names; `fact` alone when there is only
/// one definition.
fn over_live_definitions(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    merge: Merge,
    fact: impl Fn(&dyn MacroLookup, &str) -> Vec<usize>,
) -> Vec<usize> {
    use std::collections::BTreeSet;
    let Some(m) = table.get(name) else {
        return Vec::new();
    };
    if merge == Merge::Union && m.alternatives.is_empty() {
        return fact(table, name);
    }
    let arity = m.params.len();
    let own = [Some(m.clone())];
    let definitions: &[Option<FunctionMacro>] = if m.alternatives.is_empty() {
        &own
    } else {
        &m.alternatives
    };
    let none = HashSet::new();
    // Per index: whether every definition that counts for it has the fact,
    // and whether any definition counted at all.
    let mut holds = vec![true; arity];
    let mut voted = vec![false; arity];
    let mut union: BTreeSet<usize> = BTreeSet::new();
    for alt in definitions {
        let definition = match alt {
            Some(d) if d.params.len() == arity => d,
            _ => match merge {
                Merge::Union => continue,
                Merge::Intersect | Merge::IntersectExceptDeadHeader => return Vec::new(),
            },
        };
        if merge == Merge::Union {
            let view = WithDefinition {
                table,
                name,
                definition,
            };
            union.extend(fact(&view, name));
            continue;
        }
        // Every build must agree, including every build of a macro this one
        // expands through; an expansion otherwise sees only its first. A fact
        // is one matching occurrence, which another build of a nested macro
        // can add to but not take away, so what holds with those macros left
        // unexpanded holds in all of them. The rest must hold in each
        // combination of their definitions.
        let (nested, builds) = nested_builds(table, name, definition, &[&none]);
        let view = |chosen: HashMap<&str, &FunctionMacro>, hidden: &HashSet<String>| {
            let mut chosen = chosen;
            chosen.insert(name, definition);
            let view = WithDefinitions {
                table,
                chosen,
                hidden: &[hidden],
            };
            fact(&view, name).into_iter().collect::<BTreeSet<usize>>()
        };
        let own = view(HashMap::new(), &nested);
        let in_every_build = |i: usize| {
            own.contains(&i)
                || builds
                    .as_ref()
                    .is_some_and(|bs| bs.iter().all(|b| view(b.clone(), &none).contains(&i)))
        };
        let skips_header = |i: usize| {
            merge == Merge::IntersectExceptDeadHeader
                && !contains_whole_ident(&definition.body, &definition.params[i])
                && is_constant_false_header(&definition.body)
        };
        for i in (0..arity).filter(|&i| !skips_header(i)) {
            voted[i] = true;
            holds[i] &= in_every_build(i);
        }
    }
    if merge == Merge::Union {
        return union.into_iter().collect();
    }
    (0..arity).filter(|&i| voted[i] && holds[i]).collect()
}

/// Maximum recursive-rescan depth (defense against pathological input; real
/// macro nesting is shallow).
const MAX_EXPAND_DEPTH: usize = 32;

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}
fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Collect function-like macro definitions from a parsed translation unit.
/// Skips macros that use `#`/`##` or are variadic (left unexpanded downstream).
///
/// Two passes: (1) a precise AST pass over `preproc_function_def` nodes; (2) a
/// textual error-correcting pass over the raw source that recovers definitions
/// tree-sitter buried in `ERROR` recovery regions (e.g. curl's `curl_setup.h`,
/// 1480 lines of nested `#if`, where `#define curlx_free(ptr) …` is misparsed
/// as `ERROR(#define) + call_expression` and never emitted as a
/// `preproc_function_def`). The AST pass is authoritative; the textual pass only
/// fills names the AST missed (`or_insert`), so clean files are unaffected.
///
/// Both passes skip a definition inside a branch the assumed platform never
/// compiles ([`DeadRegions`]), so first-wins arbitrates only among
/// the definitions that could actually be live: hostap's `os.h` defines
/// `os_strdup(s)` as `_strdup(s)` under `_MSC_VER` and as `strdup(s)` in the
/// `#else`, and the Windows body used to win.
pub fn collect_function_macros(root: &Node, source: &str) -> HashMap<String, FunctionMacro> {
    let dead = DeadRegions::of(source);
    let mut out = HashMap::new();
    collect_rec(root, source, &dead, &mut out);
    for (name, m) in collect_function_macros_textual_outside(source, &dead) {
        out.entry(name).or_insert(m);
    }
    let arity: HashMap<String, usize> = out
        .iter()
        .map(|(name, m)| (name.clone(), m.params.len()))
        .collect();
    for (name, alternatives) in live_alternatives(source, &dead, &arity) {
        if let Some(m) = out.get_mut(&name) {
            m.alternatives = alternatives;
        }
    }
    out
}

/// Each name with more than one live function-like definition in `source`,
/// with all of them: every `#define` outside a region `dead` rules out,
/// deduplicated by expansion, an unreadable one as `None`. Line-oriented, so
/// it sees every arm, including those tree-sitter buried in error recovery.
///
/// An object-like arm that renames the macro to another identifier is read
/// as the call it makes, at the arity `arity` gives the name: under
/// `#define curlx_free Curl_cfree`, `curlx_free(p)` is `Curl_cfree(p)`. So
/// curl's `Curl_safefree`, which frees through `curlx_free`, frees in that
/// build as it does in the one where `curlx_free(ptr)` is
/// `curl_dbg_free(ptr, ...)`. Any other object-like arm stays unreadable.
fn live_alternatives(
    source: &str,
    dead: &DeadRegions,
    arity: &HashMap<String, usize>,
) -> HashMap<String, Vec<Option<FunctionMacro>>> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out: HashMap<String, Vec<Option<FunctionMacro>>> = HashMap::new();
    let mut i = 0;
    while i < lines.len() {
        let (logical, next) = join_continuation(&lines, i);
        let first_line = i + 1;
        i = next;
        if dead.contains_line(first_line) {
            continue;
        }
        if let Some((name, outcome)) = classify_define_line(&logical) {
            push_alternative(out.entry(name).or_default(), outcome.ok());
        } else if let Some((name, body)) = object_like_define(&logical) {
            // `#else #define RELEASE my_release`: the name is a macro there
            // too, one the expander reads only as a rename.
            let renamed = arity
                .get(&name)
                .and_then(|&n| renaming_definition(&name, &body, n));
            push_alternative(out.entry(name).or_default(), renamed);
        }
    }
    out.retain(|_, alts| alts.len() > 1 && alts.iter().any(Option::is_some));
    out
}

/// `name(a0, …)` as `body(a0, …)` when the object-like body is one
/// identifier other than `name`: what an invocation of a renamed
/// function-like macro becomes in that build.
fn renaming_definition(name: &str, body: &str, arity: usize) -> Option<FunctionMacro> {
    let is_identifier = body.starts_with(is_ident_start) && body.chars().all(is_ident_char);
    if !is_identifier || body == name {
        return None;
    }
    let params: Vec<String> = (0..arity).map(|i| format!("__renamed_arg{i}__")).collect();
    Some(FunctionMacro {
        body: format!("{body}({})", params.join(", ")),
        params,
        alternatives: Vec::new(),
    })
}

/// Secondary, error-correcting collector: scans raw source line-by-line for
/// function-like `#define NAME(params) body` directives. Because the C
/// preprocessor is line-oriented, this is immune to however tree-sitter mangles
/// the surrounding C in error-recovery regions. Applies the same exclusions as
/// the AST pass (`#`/`##`, variadic) so the expander sees a consistent set.
///
/// Sees every preprocessor branch; [`collect_function_macros`] is the entry
/// point that additionally drops platform-dead definitions.
#[cfg(test)]
pub fn collect_function_macros_textual(source: &str) -> HashMap<String, FunctionMacro> {
    collect_function_macros_textual_outside(source, &DeadRegions::default())
}

fn collect_function_macros_textual_outside(
    source: &str,
    dead: &DeadRegions,
) -> HashMap<String, FunctionMacro> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = HashMap::new();
    let mut i = 0;
    while i < lines.len() {
        let (logical, next) = join_continuation(&lines, i);
        // The directive's first physical line (1-based) decides which
        // preprocessor branch it belongs to.
        let first_line = i + 1;
        i = next;
        if dead.contains_line(first_line) {
            continue;
        }
        if let Some((name, m)) = parse_define_line(&logical) {
            // First definition wins (mirrors the AST pass): redefinitions across
            // `#ifdef` branches the platform profile cannot settle are
            // ambiguous, so keep the first.
            out.entry(name).or_insert(m);
        }
    }
    out
}

/// Every function-like definition found in `source`, keyed by macro name and
/// keeping **all** definitions of a name rather than only the first.
///
/// [`collect_function_macros`] deliberately keeps one body per name: an
/// expander has to pick a branch, and picking the first is as defensible as
/// any. A caller asking the different question "could a call to this macro
/// touch a variable named `x` in my scope?" cannot pick — the alternatives
/// live in mutually exclusive `#ifdef` branches, and the one that matters is
/// not usually the first. sqlite's `complete.c` is the shape: `IdChar(C)` is
/// defined twice, `#ifdef SQLITE_ASCII` as a pure table lookup and `#ifdef
/// SQLITE_EBCDIC` as `(((c=C)>=0x42 && …))`, which assigns and reads a
/// caller-scope `c`. Only the second definition explains the `unsigned char
/// c;` sitting under the matching `#ifdef` in the caller.
///
/// Textual scan only (no AST pass): the point here is coverage of every
/// preprocessor branch, and the line-oriented scanner already sees all of
/// them.
pub fn collect_function_macro_alternatives(source: &str) -> HashMap<String, Vec<FunctionMacro>> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out: HashMap<String, Vec<FunctionMacro>> = HashMap::new();
    let mut i = 0;
    while i < lines.len() {
        let (logical, next) = join_continuation(&lines, i);
        i = next;
        if let Some((name, m)) = parse_define_line(&logical) {
            let alts = out.entry(name).or_default();
            if !alts.contains(&m) {
                alts.push(m);
            }
        }
    }
    out
}

/// One preprocessor arm's definition of a function-like macro, including the
/// shapes the expansion tables skip: variadic parameter lists and bodies
/// that use `#`/`##`. A question about how often a macro evaluates an
/// argument must see those arms too, since `#define LOG(...)` in a release
/// branch is exactly the arm that drops the argument.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MacroArm {
    /// Named parameters in order, not counting the variadic one.
    pub params: Vec<String>,
    /// When the macro is variadic: the position its variadic arguments start
    /// at, and how the body spells them (`__VA_ARGS__`, or `args` for the
    /// GNU `args...` form).
    pub variadic: Option<(usize, String)>,
    /// Replacement-list text, comments removed.
    pub body: String,
}

impl From<&FunctionMacro> for MacroArm {
    /// Lift a definition from the AST collector, whose body is the raw
    /// `preproc_arg` text: splice its line continuations, or a `\` between
    /// an `if (...)` and its `{` hides the block the condition governs.
    fn from(m: &FunctionMacro) -> Self {
        Self {
            params: m.params.clone(),
            variadic: None,
            body: m.body.replace("\\\r\n", " ").replace("\\\n", " "),
        }
    }
}

/// How many times a macro arm's expansion evaluates one argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgEvaluation {
    /// Never: the parameter is absent, or used only as a `#`/`##` operand
    /// (but see [`Pasting::CallKeepsArguments`]) or inside an operand C11
    /// leaves unevaluated (`sizeof`, `_Alignof`,
    /// `typeof`, a `_Generic` controlling expression).
    Never,
    /// Exactly once, on every path through the expansion: one arm of a
    /// `?:` whose arms each evaluate it once counts once.
    Once,
    /// More than once on some path, not at all on some path (one `?:` arm
    /// only, right of `&&`/`||`), or under an `if`/`else` branch or a loop.
    Unpredictable,
}

/// Every arm's definition of every function-like macro in `source`, one per
/// preprocessor branch the file does not prove dead (`arm_dead_regions`),
/// variadic and `#`/`##` arms included (compare [`collect_function_macro_alternatives`], which
/// skips them).
pub fn collect_function_macro_arms(source: &str) -> HashMap<String, Vec<MacroArm>> {
    let mut out = HashMap::new();
    each_function_macro_arm(source, |name, arm, _, _| push_arm(&mut out, name, arm));
    out
}

/// Where one `#define` making an arm sits: its byte offset, and the macro
/// states the arms enclosing it fix
/// ([`crate::analyze::dead_regions::arm_assumptions`]; empty for a
/// `#define` the parser did not read as one, or under no condition it can
/// express).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmSite {
    /// Byte offset of the line the `#define` starts on.
    pub offset: usize,
    /// The macro states it is made under, as
    /// [`ProjectMacroArm::conditions`] reads them.
    pub conditions: Vec<(String, bool)>,
    /// Whether an `#undef` of its name that every build of the file
    /// compiles comes before it ([`ProjectMacroArm::replacing`]).
    pub after_undef: bool,
}

/// [`collect_function_macro_arms`] with every `#define` that makes each arm,
/// for pairing a definition with the calls it can compile with (ADR-0010
/// D4).
pub fn collect_function_macro_arm_sites(
    root: &tree_sitter::Node,
    source: &str,
) -> HashMap<String, Vec<(MacroArm, Vec<ArmSite>)>> {
    let conditions: HashMap<usize, Vec<(String, bool)>> =
        lang_parsing_substrate::query::find_descendants_of_kind(*root, "preproc_function_def")
            .into_iter()
            .map(|d| {
                (
                    d.start_position().row + 1,
                    crate::analyze::dead_regions::marked_arm_assumptions(&d, source),
                )
            })
            .collect();
    // Where each name is first `#undef`ed under no conditional but the
    // include guard.
    let mut undone: HashMap<String, usize> = HashMap::new();
    for call in lang_parsing_substrate::query::find_descendants_of_kind(*root, "preproc_call") {
        let directive = call.child_by_field_name("directive").map(|d| {
            crate::utility::cert_c::ast_utils::get_node_text(&d, source)
                .replace(char::is_whitespace, "")
        });
        let argument = call.child_by_field_name("argument").map(|a| {
            crate::utility::cert_c::ast_utils::get_node_text(&a, source)
                .trim()
                .to_string()
        });
        if let (Some("#undef"), Some(name)) = (directive.as_deref(), argument) {
            if !crate::analyze::dead_regions::under_a_conditional(&call, source) {
                undone.entry(name).or_insert(call.start_byte());
            }
        }
    }
    let mut out: HashMap<String, Vec<(MacroArm, Vec<ArmSite>)>> = HashMap::new();
    each_function_macro_arm(source, |name, arm, line, offset| {
        let site = ArmSite {
            offset,
            conditions: conditions.get(&line).cloned().unwrap_or_default(),
            after_undef: undone.get(&name).is_some_and(|&u| u < offset),
        };
        let arms = out.entry(name).or_default();
        match arms.iter_mut().find(|(a, _)| *a == arm) {
            Some((_, sites)) => sites.push(site),
            None => arms.push((arm, vec![site])),
        }
    });
    out
}

/// One file's arms for the project-wide table, each with every distinct set
/// of macro states a `#define` making it sits under: how the prescan builds
/// `ProjectContext::function_macro_arms`.
pub fn collect_conditioned_macro_arms(
    root: &tree_sitter::Node,
    source: &str,
) -> HashMap<String, Vec<ConditionedArm>> {
    collect_function_macro_arm_sites(root, source)
        .into_iter()
        .map(|(name, arms)| {
            let mut out: Vec<ConditionedArm> = Vec::new();
            for (arm, sites) in arms {
                for site in sites {
                    let entry = (arm.clone(), site.conditions, site.after_undef);
                    if !out.contains(&entry) {
                        out.push(entry);
                    }
                }
            }
            (name, out)
        })
        .collect()
}

/// Whether a call compiles under one set of `(macro, defined)` states.
pub type Admits<'a> = &'a dyn Fn(&[(String, bool)]) -> bool;

/// A definition, the macro states its `#define` sits under, and whether an
/// unconditional `#undef` of its name comes before it in the file
/// ([`ArmSite::after_undef`]).
pub type ConditionedArm = (MacroArm, Vec<(String, bool)>, bool);

/// Every function-like `#define` in `source` as `(name, arm, first line,
/// byte offset of that line)`. An arm in a region the file itself proves
/// dead (`#if 0`) is no build's, and is skipped.
fn each_function_macro_arm(source: &str, mut f: impl FnMut(String, MacroArm, usize, usize)) {
    let dead = arm_dead_regions(source);
    let lines: Vec<&str> = source.lines().collect();
    let starts: Vec<usize> = std::iter::once(0)
        .chain(source.match_indices('\n').map(|(k, _)| k + 1))
        .collect();
    let mut i = 0;
    while i < lines.len() {
        let first_line = i + 1;
        let offset = starts.get(i).copied().unwrap_or(source.len());
        let (logical, next) = join_continuation(&lines, i);
        i = next;
        if dead
            .iter()
            .any(|&(start, end)| first_line >= start && first_line <= end)
        {
            continue;
        }
        if let Some((name, arm)) = parse_define_arm(&logical) {
            f(name, arm, first_line, offset);
        }
    }
}

/// The line ranges no build compiles, for the arm collectors: the
/// substrate's dead regions, which follow each `#define` and `#undef` along
/// the paths through the file's conditionals.
fn arm_dead_regions(source: &str) -> Vec<(usize, usize)> {
    lang_parsing_substrate::dead_code_ranges(source)
        .iter()
        .map(|r| (r.start_line, r.end_line))
        .collect()
}

/// One definition in `ProjectContext::function_macro_arms`, with the files
/// that make it (their real paths). Two unrelated headers may define one name
/// two ways; a call is compiled with whichever its translation unit includes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProjectMacroArm {
    /// The definition.
    pub arm: MacroArm,
    /// Real paths of the files that define it this way.
    pub files: Vec<String>,
    /// The macro states each `#define` making it sits under, each distinct
    /// set once ([`marked_arm_assumptions`](crate::analyze::dead_regions::marked_arm_assumptions)):
    /// an empty set is a definition every build makes, and one under a
    /// condition nothing reads carries `UNREAD_CONDITION`.
    pub conditions: Vec<Vec<(String, bool)>>,
    /// Real paths of the files that make it after an `#undef` of its name
    /// every build of theirs compiles: past such a file no definition made
    /// before it is in force, whatever conditions its own `#define`s sit
    /// under (`#undef assert`, then one definition in each arm of an `#if`).
    #[serde(default)]
    pub replacing: Vec<String>,
}

/// Fold `file`'s arms into the project-wide table, keeping each distinct
/// definition of a name once, with every file that makes it and every set of
/// macro states it is made under.
pub fn merge_function_macro_arms(
    into: &mut HashMap<String, Vec<ProjectMacroArm>>,
    from: HashMap<String, Vec<ConditionedArm>>,
    file: &str,
) {
    for (name, arms) in from {
        let entries = into.entry(name).or_default();
        for (arm, condition, after_undef) in arms {
            let e = match entries.iter_mut().position(|e| e.arm == arm) {
                Some(k) => &mut entries[k],
                None => {
                    entries.push(ProjectMacroArm {
                        arm,
                        files: Vec::new(),
                        conditions: Vec::new(),
                        replacing: Vec::new(),
                    });
                    entries.last_mut().unwrap()
                }
            };
            if !e.files.iter().any(|f| f == file) {
                e.files.push(file.to_string());
            }
            if !e.conditions.contains(&condition) {
                e.conditions.push(condition);
            }
            if after_undef && !e.replacing.iter().any(|f| f == file) {
                e.replacing.push(file.to_string());
            }
        }
    }
}

/// The arms of `name` a file whose include closure is `reachable` can be
/// compiled with: those some file it may include defines. Every arm when the
/// closure is unknown or reaches no definition, since the name then comes
/// through an include the prescan could not follow.
pub fn reachable_arms(
    table: &HashMap<String, Vec<ProjectMacroArm>>,
    name: &str,
    reachable: Option<&crate::analyze::context::IncludeClosure>,
) -> Vec<MacroArm> {
    reachable_arms_admitted(table, name, reachable, &|_| true)
}

/// [`reachable_arms`], less the arms no `#define` of which can compile with
/// the call: `admits` says whether the call compiles under one set of macro
/// states an arm is made under (ADR-0010 D4, arms are alternatives; a call
/// inside `#ifndef OMIT_GET` never meets the arm defined under `#ifdef
/// OMIT_GET`). Positive-only: an arm goes only on proof, so one made under
/// no condition `admits` can read stays. Empty when every arm goes: no
/// definition of `name` is in force where the call compiles.
pub fn reachable_arms_admitted(
    table: &HashMap<String, Vec<ProjectMacroArm>>,
    name: &str,
    reachable: Option<&crate::analyze::context::IncludeClosure>,
    admits: Admits<'_>,
) -> Vec<MacroArm> {
    let Some(entries) = table.get(name) else {
        return Vec::new();
    };
    let mut seen: Vec<&ProjectMacroArm> = match reachable {
        Some(closure) => entries
            .iter()
            .filter(|e| e.files.iter().any(|f| closure.may_include(f)))
            .collect(),
        None => Vec::new(),
    };
    if seen.is_empty() {
        seen = entries.iter().collect();
    }
    seen.into_iter()
        .filter(|e| {
            e.conditions.is_empty() || e.conditions.iter().any(|c| c.is_empty() || admits(c))
        })
        .map(|e| e.arm.clone())
        .collect()
}

fn push_arm(out: &mut HashMap<String, Vec<MacroArm>>, name: String, arm: MacroArm) {
    let arms = out.entry(name).or_default();
    if !arms.contains(&arm) {
        arms.push(arm);
    }
}

/// Parse one logical line as a function-like `#define`, keeping variadic
/// and `#`/`##` definitions.
fn parse_define_arm(line: &str) -> Option<(String, MacroArm)> {
    let s = line.trim_start().strip_prefix('#')?.trim_start();
    let s = s.strip_prefix("define")?;
    if !s.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    let chars: Vec<char> = s.trim_start().chars().collect();
    if chars.is_empty() || !is_ident_start(chars[0]) {
        return None;
    }
    let mut k = 0;
    while k < chars.len() && is_ident_char(chars[k]) {
        k += 1;
    }
    let name: String = chars[..k].iter().collect();
    if chars.get(k) != Some(&'(') {
        return None;
    }
    let close = k + chars[k..].iter().position(|&c| c == ')')?;
    let list: String = chars[k + 1..close].iter().collect();
    let mut params = Vec::new();
    let mut variadic = None;
    for p in list.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if let Some(named) = p.strip_suffix("...") {
            let spelling = match named.trim() {
                "" => "__VA_ARGS__".to_string(),
                n => n.to_string(),
            };
            variadic = Some((params.len(), spelling));
        } else {
            params.push(p.to_string());
        }
    }
    let body_raw: String = chars[close + 1..].iter().collect();
    let body = strip_comments(&body_raw).trim().to_string();
    Some((
        name,
        MacroArm {
            params,
            variadic,
            body,
        },
    ))
}

/// Operators whose operand C11 does not evaluate (6.5.3.4p2, 6.7.2.5 in C23
/// for `typeof`), plus their GNU spellings. A VLA operand of `sizeof` is the
/// one exception; a macro parameter used as one is not worth modelling.
const UNEVALUATED_OPERATORS: &[&str] = &[
    "sizeof",
    "_Alignof",
    "alignof",
    "__alignof__",
    "__alignof",
    "typeof",
    "__typeof__",
    "__typeof",
    "typeof_unqual",
    "__typeof_unqual__",
    // GCC's operands are types (`typeof(x)` at most), never evaluated.
    "__builtin_types_compatible_p",
];

/// One preprocessing token of a macro body, by position in its characters.
struct BodyToken {
    text: String,
    start: usize,
}

/// Split a replacement list into identifiers, pp-numbers and punctuators,
/// with string and character literals dropped (a parameter spelled inside a
/// literal is not a use of it).
fn tokenize_body(chars: &[char]) -> Vec<BodyToken> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '"' || c == '\'' {
            i += 1;
            while i < chars.len() && chars[i] != c {
                if chars[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
        } else if is_ident_start(c) || c.is_ascii_digit() {
            // Only a pp-number absorbs `.` (`1.5e3`); `s.x` is three tokens.
            let number = c.is_ascii_digit();
            let start = i;
            while i < chars.len() && (is_ident_char(chars[i]) || (number && chars[i] == '.')) {
                i += 1;
            }
            out.push(BodyToken {
                text: chars[start..i].iter().collect(),
                start,
            });
        } else {
            let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
            let len = if matches!(two.as_str(), "##" | "&&" | "||" | "++" | "--" | "->") {
                2
            } else {
                1
            };
            out.push(BodyToken {
                text: chars[i..i + len].iter().collect(),
                start: i,
            });
            i += len;
        }
    }
    out
}

/// Index of the token closing the bracket opened at `open`.
fn matching_close(tokens: &[BodyToken], open: usize) -> usize {
    let mut depth = 0i32;
    for (j, t) in tokens.iter().enumerate().skip(open) {
        match t.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                depth -= 1;
                if depth == 0 {
                    return j;
                }
            }
            _ => {}
        }
    }
    tokens.len().saturating_sub(1)
}

/// How many times `arm` evaluates the argument at position `arg` (PRE31-C's
/// question: an unsafe macro evaluates one "more than once or not at all").
/// An argument past the arm's arity, with no variadic parameter to absorb
/// it, cannot be judged and comes back [`ArgEvaluation::Unpredictable`].
pub fn argument_evaluation(arm: &MacroArm, arg: usize) -> ArgEvaluation {
    argument_evaluation_through(arm, arg, &|_| Vec::new())
}

/// [`argument_evaluation`], following the argument into the function-like
/// macros the body passes it to: `definitions` gives a name's arms (empty
/// for anything that is not a function-like macro). An occurrence inside
/// argument `p` of such a call is evaluated as that macro evaluates `p`, so
/// `#define W(lvl, ...) LOG(lvl, "w: " __VA_ARGS__)` skips its arguments
/// whenever `LOG` does.
pub fn argument_evaluation_through(
    arm: &MacroArm,
    arg: usize,
    definitions: &dyn Fn(&str) -> Vec<MacroArm>,
) -> ArgEvaluation {
    argument_evaluation_pasting(arm, arg, definitions, Pasting::ConsumesArgument)
}

/// What a `##` does to the argument an invocation passes for a parameter it
/// pastes.
#[derive(Clone, Copy)]
pub enum Pasting<'a> {
    /// The paste takes the whole argument: an identifier, or anything whose
    /// effect rides on its first token (`n++` pasted after `id_` is
    /// `id_n++`, which never touches `n`).
    ConsumesArgument,
    /// The argument is a call `callee(a, b)`. `prefix ## P` pastes only its
    /// first token, `##` operands are not expanded, and the rescan sees
    /// `prefix_callee(a, b)`: the call's arguments are evaluated as that
    /// pasted name evaluates them, which `judge` answers given the name
    /// (once for a function; a function-like macro by its own arms).
    CallKeepsArguments {
        /// The call's callee, the token the paste takes.
        callee: &'a str,
        /// How a call to the pasted name evaluates its arguments.
        judge: &'a dyn Fn(&str) -> ArgEvaluation,
    },
}

/// [`argument_evaluation_through`], told what the invocation passes: under
/// [`Pasting::CallKeepsArguments`] a parameter that is the right operand of
/// `##` after an identifier, and no left operand of another, is evaluated
/// as the pasted call evaluates its arguments.
pub fn argument_evaluation_pasting(
    arm: &MacroArm,
    arg: usize,
    definitions: &dyn Fn(&str) -> Vec<MacroArm>,
    pasting: Pasting,
) -> ArgEvaluation {
    evaluation_at_depth(arm, arg, definitions, pasting, 0)
}

/// How deep [`argument_evaluation_through`] follows macros into macros.
const MAX_MACRO_FORWARDING: usize = 4;

fn evaluation_at_depth(
    arm: &MacroArm,
    arg: usize,
    definitions: &dyn Fn(&str) -> Vec<MacroArm>,
    pasting: Pasting,
    depth: usize,
) -> ArgEvaluation {
    let target = match &arm.variadic {
        Some((at, spelling)) if arg >= *at => spelling.as_str(),
        _ => match arm.params.get(arg) {
            Some(p) => p.as_str(),
            None => return ArgEvaluation::Unpredictable,
        },
    };
    let chars: Vec<char> = arm.body.chars().collect();
    let governed = conditional_regions(&chars);
    let tokens = tokenize_body(&chars);
    let n = tokens.len();

    // Tokens C11 does not evaluate, and tokens a loop may evaluate
    // repeatedly (a `while`/`for` header; `while (0)` holds no parameter).
    let mut unevaluated = vec![false; n];
    let mut looped = vec![false; n];
    for j in 0..n {
        let next_is_open = tokens.get(j + 1).is_some_and(|t| t.text == "(");
        let word = tokens[j].text.as_str();
        if UNEVALUATED_OPERATORS.contains(&word) {
            if next_is_open {
                let close = matching_close(&tokens, j + 1);
                unevaluated[j + 1..=close]
                    .iter_mut()
                    .for_each(|u| *u = true);
            } else if j + 1 < n {
                unevaluated[j + 1] = true;
            }
        } else if word == "_Generic" && next_is_open {
            // The controlling expression runs to the first top-level comma.
            let close = matching_close(&tokens, j + 1);
            let mut depth = 0i32;
            for k in j + 2..close {
                match tokens[k].text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth -= 1,
                    "," if depth == 0 => break,
                    _ => {}
                }
                unevaluated[k] = true;
            }
        } else if matches!(word, "while" | "for") && next_is_open {
            let close = matching_close(&tokens, j + 1);
            looped[j + 1..=close].iter_mut().for_each(|l| *l = true);
        }
    }

    // How the macros the body calls evaluate each occurrence of the target
    // passed to them, folded over every call enclosing it.
    let mut forwarded: Vec<Option<ArgEvaluation>> = vec![None; n];
    if depth < MAX_MACRO_FORWARDING {
        for j in 0..n {
            if tokens.get(j + 1).is_none_or(|t| t.text != "(")
                || !tokens[j].text.starts_with(|c: char| is_ident_start(c))
                || (j > 0 && matches!(tokens[j - 1].text.as_str(), "#" | "##"))
            {
                continue;
            }
            // A call left unclosed (`show(` with nothing after it) has no
            // argument tokens: `matching_close` then answers the last token,
            // which is the `(` itself, and the range is empty or inverted.
            let close = matching_close(&tokens, j + 1);
            let Some(args) = tokens.get(j + 2..close) else {
                continue;
            };
            if !args.iter().any(|t| t.text == target) {
                continue;
            }
            let callee = definitions(&tokens[j].text);
            if callee.is_empty() {
                continue;
            }
            let (mut position, mut level) = (0usize, 0i32);
            for k in j + 2..close {
                match tokens[k].text.as_str() {
                    "(" | "[" | "{" => level += 1,
                    ")" | "]" | "}" => level -= 1,
                    "," if level == 0 => position += 1,
                    t if t == target => {
                        // The variadic arguments fill the callee's positions
                        // from where `__VA_ARGS__` stands, in order.
                        let inner = match &arm.variadic {
                            Some((at, _)) if arg >= *at => position + (arg - at),
                            _ => position,
                        };
                        let verdict = fold_arms(callee.iter().map(|c| {
                            evaluation_at_depth(c, inner, definitions, pasting, depth + 1)
                        }));
                        forwarded[k] = Some(match forwarded[k] {
                            Some(prior) => nest(prior, verdict),
                            None => verdict,
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    // Count the evaluations on every path through the body as a range:
    // the arms of `?:` are alternatives, and the right operand of `&&`/`||`
    // may not run. So `sizeof(x) == sizeof(float) ? f(x) : g(x)`, the shape
    // of the C library's type-generic classification macros, evaluates `x`
    // exactly once. An occurrence an `if`/`else` governs, a loop header
    // holds, or a macro it is passed to evaluates unpredictably makes the
    // whole count unpredictable.
    let hazard = std::cell::Cell::new(false);
    let occurrence = |j: usize| -> PathCount {
        let stringized = j > 0 && tokens[j - 1].text == "#";
        let pasted_before = tokens.get(j + 1).is_some_and(|t| t.text == "##");
        let pasted_after = j > 0 && tokens[j - 1].text == "##";
        let pasted_call = pasted_call_evaluation(&tokens, j, pasting);
        let pasted = pasted_before || (pasted_after && pasted_call.is_none());
        let through = pasted_call.or(forwarded[j]);
        if stringized || pasted || unevaluated[j] || through == Some(ArgEvaluation::Never) {
            return PathCount::NONE;
        }
        if governed[tokens[j].start] || looped[j] || through == Some(ArgEvaluation::Unpredictable) {
            hazard.set(true);
        }
        PathCount::ONCE
    };
    let paths = PathCounter {
        tokens: &tokens,
        target,
        partner: bracket_partners(&tokens),
        occurrence: &occurrence,
    };
    match paths.list(0, n) {
        PathCount { max: 0, .. } => ArgEvaluation::Never,
        PathCount { min: 1, max: 1 } if !hazard.get() => ArgEvaluation::Once,
        _ => ArgEvaluation::Unpredictable,
    }
}

/// How many times the paths through some tokens evaluate an argument: at
/// least `min`, at most `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathCount {
    min: usize,
    max: usize,
}

impl PathCount {
    const NONE: Self = Self { min: 0, max: 0 };
    const ONCE: Self = Self { min: 1, max: 1 };

    /// One part after the other.
    fn then(self, next: Self) -> Self {
        Self {
            min: self.min.saturating_add(next.min),
            max: self.max.saturating_add(next.max),
        }
    }

    /// One part or the other.
    fn either(self, other: Self) -> Self {
        Self {
            min: self.min.min(other.min),
            max: self.max.max(other.max),
        }
    }

    /// The part, or nothing.
    fn maybe(self) -> Self {
        Self {
            min: 0,
            max: self.max,
        }
    }
}

/// The index of the bracket matching each opening one (`tokens.len()` when
/// it never closes), and of nothing else.
fn bracket_partners(tokens: &[BodyToken]) -> Vec<usize> {
    let mut partner = vec![tokens.len(); tokens.len()];
    let mut open = Vec::new();
    for (j, t) in tokens.iter().enumerate() {
        match t.text.as_str() {
            "(" | "[" | "{" => open.push(j),
            ")" | "]" | "}" => {
                if let Some(o) = open.pop() {
                    partner[o] = j;
                }
            }
            _ => {}
        }
    }
    partner
}

/// [`evaluation_at_depth`]'s count over a macro body's tokens, read as C
/// reads an expression: comma- and semicolon-separated parts in sequence,
/// a `?:` as its condition then one of its arms, `&&`/`||` as the left
/// operand then perhaps the right.
struct PathCounter<'t> {
    tokens: &'t [BodyToken],
    target: &'t str,
    partner: Vec<usize>,
    /// What one occurrence of the target contributes.
    occurrence: &'t dyn Fn(usize) -> PathCount,
}

impl PathCounter<'_> {
    /// The tokens `lo..hi`, split at top-level `,` and `;`.
    fn list(&self, lo: usize, hi: usize) -> PathCount {
        let mut total = PathCount::NONE;
        let mut start = lo;
        let mut j = lo;
        while j < hi {
            match self.tokens[j].text.as_str() {
                "(" | "[" | "{" => j = self.partner[j],
                "," | ";" => {
                    total = total.then(self.operand(start, j));
                    start = j + 1;
                }
                _ => {}
            }
            j += 1;
        }
        total.then(self.operand(start, hi.min(self.tokens.len())))
    }

    /// One operand, `lo..hi`, holding no top-level `,` or `;`.
    fn operand(&self, lo: usize, hi: usize) -> PathCount {
        let question = self.top_level(lo, hi, |t| t == "?");
        if let Some(q) = question {
            let mut nested = 0usize;
            let mut colon = None;
            let mut k = q + 1;
            while k < hi {
                match self.tokens[k].text.as_str() {
                    "(" | "[" | "{" => k = self.partner[k],
                    "?" => nested += 1,
                    ":" if nested == 0 => {
                        colon = Some(k);
                        break;
                    }
                    ":" => nested -= 1,
                    _ => {}
                }
                k += 1;
            }
            if let Some(c) = colon {
                return self
                    .operand(lo, q)
                    .then(self.list(q + 1, c).either(self.operand(c + 1, hi)));
            }
        }
        if let Some(p) = self.top_level(lo, hi, |t| t == "&&" || t == "||") {
            return self.sequence(lo, p).then(self.operand(p + 1, hi).maybe());
        }
        self.sequence(lo, hi)
    }

    /// Tokens evaluated one after another, brackets read as lists.
    fn sequence(&self, lo: usize, hi: usize) -> PathCount {
        let mut total = PathCount::NONE;
        let mut j = lo;
        while j < hi {
            let text = self.tokens[j].text.as_str();
            if matches!(text, "(" | "[" | "{") {
                let close = self.partner[j];
                total = total.then(self.list(j + 1, close.min(hi)));
                j = close;
            } else if text == self.target {
                total = total.then((self.occurrence)(j));
            }
            j += 1;
        }
        total
    }

    /// The first token in `lo..hi`, outside any bracket, that `is` accepts.
    fn top_level(&self, lo: usize, hi: usize, is: impl Fn(&str) -> bool) -> Option<usize> {
        let mut j = lo;
        while j < hi {
            let text = self.tokens[j].text.as_str();
            if matches!(text, "(" | "[" | "{") {
                j = self.partner[j];
            } else if is(text) {
                return Some(j);
            }
            j += 1;
        }
        None
    }
}

/// How the occurrence at `j`, the right operand of `prefix ##` and no left
/// operand of another `##`, is evaluated when the invocation passes a call:
/// as the pasted name `prefixcallee` evaluates the call's arguments. `None`
/// when the paste consumes the argument instead.
fn pasted_call_evaluation(
    tokens: &[BodyToken],
    j: usize,
    pasting: Pasting,
) -> Option<ArgEvaluation> {
    let Pasting::CallKeepsArguments { callee, judge } = pasting else {
        return None;
    };
    if j < 2 || tokens[j - 1].text != "##" || tokens.get(j + 1).is_some_and(|t| t.text == "##") {
        return None;
    }
    let prefix = tokens[j - 2].text.as_str();
    prefix
        .starts_with(is_ident_char)
        .then(|| judge(&format!("{prefix}{callee}")))
}

/// One verdict over several arms of a macro: agreed, or else it depends on
/// which arm is compiled.
fn fold_arms(verdicts: impl Iterator<Item = ArgEvaluation>) -> ArgEvaluation {
    let mut folded = None;
    for v in verdicts {
        folded = match folded {
            None => Some(v),
            Some(f) if f == v => Some(f),
            Some(_) => return ArgEvaluation::Unpredictable,
        };
    }
    folded.unwrap_or(ArgEvaluation::Unpredictable)
}

/// The evaluation of text inside a call nested in another: never evaluated
/// if either skips it, exactly once only if both evaluate it once.
fn nest(outer: ArgEvaluation, inner: ArgEvaluation) -> ArgEvaluation {
    match (outer, inner) {
        (ArgEvaluation::Never, _) | (_, ArgEvaluation::Never) => ArgEvaluation::Never,
        (ArgEvaluation::Once, ArgEvaluation::Once) => ArgEvaluation::Once,
        _ => ArgEvaluation::Unpredictable,
    }
}

/// What a macro arm's body does by itself, apart from its parameters: whether
/// it writes (`=`, a compound assignment, `++`/`--`) and which names it calls
/// (`name(`, not a parameter and not an unevaluated operator). Lets a rule
/// judge a macro invoked inside another macro's argument, where the body is
/// the only definition there is. [`macro_body_calls`] also reports the calls
/// this leaves out.
pub fn macro_body_effects(arm: &MacroArm) -> (bool, Vec<String>) {
    let calls = macro_body_calls(arm);
    (
        calls.writes || !calls.written_params.is_empty(),
        calls.callees,
    )
}

/// What a macro body writes and calls, every kind of call included.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacroBodyCalls {
    /// The body writes (`=`, a compound assignment, `++`/`--`) something
    /// other than one of its parameters.
    pub writes: bool,
    /// Positions of parameters the body assigns as a whole (`_elem = x`,
    /// `(pos)++`), as an iterator macro steps its cursor: what is written is
    /// whatever the invocation passes there.
    pub written_params: Vec<usize>,
    /// Names called directly (`name(`).
    pub callees: Vec<String>,
    /// Positions of parameters the body calls (`fn(x)` in
    /// `#define APPLY(fn, x) fn(x)`): the callee is whatever the invocation
    /// passes there.
    pub param_calls: Vec<usize>,
    /// Positions of parameters the body calls parenthesized (`(fn)(x)`),
    /// which is a call of what the invocation passes there when that names
    /// a function, and otherwise usually a cast (`#define cast(t, exp)
    /// ((t)(exp))`).
    pub paren_param_calls: Vec<usize>,
    /// A call through something no name designates: a member
    /// (`o->vt->run(o)`, `ops.f(x)`) or a parenthesized pointer
    /// (`(*fp)(x)`, `(o->fn)(x)`).
    pub indirect: bool,
    /// Calls that pass one of the body's own parameters whole
    /// (`for_each_element(element, data, len)` inside
    /// `for_each_element_id`), with, per argument, the parameter it is:
    /// whatever the callee does to that argument, it does to what the
    /// invocation passed.
    pub forwarded: Vec<(String, Vec<Option<usize>>)>,
}

/// [`macro_body_effects`], with the calls through parameters, members and
/// pointers reported instead of dropped.
pub fn macro_body_calls(arm: &MacroArm) -> MacroBodyCalls {
    let chars: Vec<char> = arm.body.chars().collect();
    let tokens = tokenize_body(&chars);
    let mut out = MacroBodyCalls::default();
    for (j, t) in tokens.iter().enumerate() {
        let next = tokens.get(j + 1).map(|t| t.text.as_str());
        let after_member = j > 0 && matches!(tokens[j - 1].text.as_str(), "." | "->");
        match t.text.as_str() {
            "++" | "--" => match update_target(&tokens, j, &arm.params) {
                Some(k) => push_unique(&mut out.written_params, k),
                None => out.writes = true,
            },
            "=" => {
                // `==`, `<=`, `>=`, `!=` tokenize as two single characters;
                // `<<=`/`>>=` (a write) as three.
                let glued = |k: usize| tokens[k].start + 1 == tokens[k + 1].start;
                let prev = j
                    .checked_sub(1)
                    .filter(|&p| glued(p))
                    .map(|p| tokens[p].text.as_str());
                let shift = j >= 2
                    && glued(j - 2)
                    && prev.is_some_and(|p| matches!(p, "<" | ">") && tokens[j - 2].text == p);
                let comparison = matches!(prev, Some("=" | "<" | ">" | "!")) && !shift;
                let equality_next = next == Some("=") && glued(j);
                // `T name = init`, `T *name = init`, `T name[N] = {...}` and
                // `__typeof(x) name = init` declare an object the body owns:
                // an initializer, not a write.
                let initializer = declares_before(&tokens, j);
                if !comparison && !equality_next && !initializer {
                    // The lvalue ends before a compound operator's own
                    // characters (`+=`, `<<=`).
                    let operator = if shift {
                        2
                    } else {
                        usize::from(prev.is_some_and(|p| "+-*/%&|^".contains(p)))
                    };
                    let target = j
                        .checked_sub(operator + 1)
                        .and_then(|end| assigned_parameter(&tokens, end, &arm.params));
                    match target {
                        Some(k) => push_unique(&mut out.written_params, k),
                        None => out.writes = true,
                    }
                }
            }
            // `handlers[i](0)`: in an expression, `](` can only be a call
            // through an array element.
            "]" if next == Some("(") => out.indirect = true,
            ")" if next == Some("(") => {
                // `(*fp)(x)`, `(o->fn)(x)`: a call through what the
                // parentheses hold. A cast (`(T *)(x)`) holds a type instead.
                let Some(open) = matching_open(&tokens, j) else {
                    continue;
                };
                // `f(a)(b)`: the parentheses are a call's arguments, not the
                // callee's.
                let call_arguments = open.checked_sub(1).is_some_and(|p| {
                    let before = tokens[p].text.as_str();
                    matches!(before, ")" | "]")
                        || (is_ident_start(before.chars().next().unwrap_or(' '))
                            && !matches!(before, "return" | "case" | "sizeof" | "else" | "do"))
                });
                let inner = &tokens[open + 1..j];
                let through_pointer = inner.first().is_some_and(|t| t.text == "*")
                    || inner.iter().any(|t| matches!(t.text.as_str(), "->" | "."));
                if through_pointer {
                    out.indirect = true;
                } else if let [only] = inner {
                    // `(fn)(x)` calls the one name the parentheses hold, a
                    // parameter's argument or a function; `(T)(x)` is a cast,
                    // which the consumer tells apart by knowing `T` a type.
                    let w = only.text.as_str();
                    if call_arguments || !is_ident_start(w.chars().next().unwrap_or(' ')) {
                        continue;
                    }
                    if let Some(k) = arm.params.iter().position(|p| p == w) {
                        out.paren_param_calls.push(k);
                    } else {
                        out.callees.push(w.to_string());
                    }
                }
            }
            w if next == Some("(")
                && is_ident_start(w.chars().next().unwrap_or(' '))
                && !UNEVALUATED_OPERATORS.contains(&w)
                && !matches!(
                    w,
                    "if" | "while"
                        | "for"
                        | "switch"
                        | "return"
                        | "_Generic"
                        | "__extension__"
                        | "__attribute__"
                ) =>
            {
                let pasted = j > 0 && tokens[j - 1].text == "##";
                if after_member {
                    // `ops.strlen(x)` / `p->run(x)` calls through a member.
                    out.indirect = true;
                } else if pasted {
                    // `do_##n(0)`: the callee is the pasted token, which no
                    // spelling in the body names.
                    out.indirect = true;
                } else if let Some(k) = arm.params.iter().position(|p| p == w) {
                    out.param_calls.push(k);
                } else {
                    out.callees.push(w.to_string());
                }
            }
            _ => {}
        }
    }
    for (callee, args) in calls_in(&arm.body) {
        let passed: Vec<Option<usize>> = args
            .iter()
            .map(|a| whole_parameter(a, &arm.params))
            .collect();
        if passed.iter().any(Option::is_some) {
            out.forwarded.push((callee, passed));
        }
    }
    out
}

/// The parameter an argument's text is as a whole, parentheses aside.
fn whole_parameter(text: &str, params: &[String]) -> Option<usize> {
    let mut text = text.trim();
    while let Some(inner) = text.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
        text = inner.trim();
    }
    params.iter().position(|p| p == text)
}

/// The identifiers in a replacement list, in order, string and character
/// literals dropped.
pub fn body_identifiers(body: &str) -> Vec<String> {
    let chars: Vec<char> = body.chars().collect();
    tokenize_body(&chars)
        .into_iter()
        .filter(|t| t.text.chars().next().is_some_and(is_ident_start))
        .map(|t| t.text)
        .collect()
}

/// The `(` a `)` at `close` closes, in the same token list.
/// The parameter an lvalue ending at token `end` is, when the lvalue is that
/// parameter as a whole (`_elem`, `(_elem)`), not something reached through
/// it (`*_elem`, `o->_elem`, `_elem[i]`).
fn assigned_parameter(tokens: &[BodyToken], end: usize, params: &[String]) -> Option<usize> {
    let (name, start) = if tokens[end].text == ")" {
        let open = matching_open(tokens, end)?;
        if end != open + 2 {
            return None;
        }
        (tokens[open + 1].text.as_str(), open)
    } else {
        (tokens[end].text.as_str(), end)
    };
    let k = params.iter().position(|p| p == name)?;
    // Only a token that ends an expression or a statement may come first:
    // `*`, `&`, `.`, `->` and `##` would make the parameter part of a
    // larger lvalue or another token.
    let whole = start.checked_sub(1).is_none_or(|p| {
        matches!(
            tokens[p].text.as_str(),
            "(" | ")" | ";" | "," | "{" | "}" | "?" | ":" | "=" | "do" | "else" | "return"
        )
    });
    whole.then_some(k)
}

/// The parameter a `++`/`--` at token `j` updates as a whole, postfix
/// (`pos++`) or prefix (`++pos`).
fn update_target(tokens: &[BodyToken], j: usize, params: &[String]) -> Option<usize> {
    if let Some(k) = j
        .checked_sub(1)
        .and_then(|end| assigned_parameter(tokens, end, params))
    {
        return Some(k);
    }
    let operand_before = j.checked_sub(1).is_some_and(|p| {
        let t = tokens[p].text.as_str();
        matches!(t, ")" | "]")
            || t.chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
    });
    if operand_before {
        return None;
    }
    let next = tokens.get(j + 1)?;
    let k = params.iter().position(|p| *p == next.text)?;
    let continues = tokens
        .get(j + 2)
        .is_some_and(|t| matches!(t.text.as_str(), "[" | "." | "->" | "(" | "##"));
    (!continues).then_some(k)
}

fn push_unique(list: &mut Vec<usize>, k: usize) {
    if !list.contains(&k) {
        list.push(k);
    }
}

fn matching_open(tokens: &[BodyToken], close: usize) -> Option<usize> {
    let mut depth = 0i32;
    for k in (0..=close).rev() {
        match tokens[k].text.as_str() {
            ")" => depth += 1,
            "(" => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether the tokens before the `=` at `eq` are a declarator preceded by a
/// type: `T name`, `T *name`, `T name[N]`, `__typeof(x) name`. An assignment
/// target is preceded by `;`, `{`, `(`, `,` or an operator instead.
fn declares_before(tokens: &[BodyToken], eq: usize) -> bool {
    let is_ident = |k: usize| tokens[k].text.chars().next().is_some_and(is_ident_start);
    let mut k = eq;
    // Array bounds: `name[N]`.
    while k > 0 && tokens[k - 1].text == "]" {
        let mut depth = 0i32;
        let mut open = None;
        for m in (0..k).rev() {
            match tokens[m].text.as_str() {
                "]" => depth += 1,
                "[" => {
                    depth -= 1;
                    if depth == 0 {
                        open = Some(m);
                        break;
                    }
                }
                _ => {}
            }
        }
        match open {
            Some(m) => k = m,
            None => return false,
        }
    }
    // The declared name.
    if k == 0 || !is_ident(k - 1) {
        return false;
    }
    k -= 1;
    // Pointer stars and their qualifiers. `*p = x` after `;` or `{` is a
    // write through p; only a type word before the stars makes it a
    // declaration.
    while k > 0
        && matches!(
            tokens[k - 1].text.as_str(),
            "*" | "const" | "volatile" | "restrict"
        )
    {
        k -= 1;
    }
    if k == 0 {
        return false;
    }
    let before = &tokens[k - 1].text;
    let type_word = is_ident(k - 1)
        && !matches!(
            before.as_str(),
            "return" | "case" | "else" | "do" | "sizeof"
        );
    type_word || closes_typeof(tokens, k - 1)
}

/// Whether `tokens[close]` is the `)` of a `typeof(...)`-family operator.
fn closes_typeof(tokens: &[BodyToken], close: usize) -> bool {
    if tokens[close].text != ")" {
        return false;
    }
    let mut depth = 0i32;
    for k in (0..=close).rev() {
        match tokens[k].text.as_str() {
            ")" | "]" | "}" => depth += 1,
            "(" | "[" | "{" => {
                depth -= 1;
                if depth == 0 {
                    return k > 0
                        && matches!(
                            tokens[k - 1].text.as_str(),
                            "typeof"
                                | "__typeof__"
                                | "__typeof"
                                | "typeof_unqual"
                                | "__typeof_unqual__"
                        );
                }
            }
            _ => {}
        }
    }
    false
}

/// Add the name of every function-like `#define` in `source` to `out`, in
/// every preprocessor branch, including the ones the expansion tables skip
/// (variadic, `#`/`##`).
///
/// This answers "is a call to `name` a macro invocation?", which a spelling
/// guess cannot: an ALL_CAPS name can be a real function (`int FOO(int);`)
/// and a lowercase one a macro. A branch is not settled here because a name
/// defined as a macro in any configuration is a macro in that
/// configuration. Merged project-wide into
/// `ProjectContext::function_macro_names`, since the `#define` usually lives
/// in a header; ask through [`FunctionMacroNames`].
pub fn collect_function_macro_names(source: &str, out: &mut HashSet<String>) {
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let (logical, next) = join_continuation(&lines, i);
        i = next;
        if let Some((name, _)) = classify_define_line(&logical) {
            out.insert(name);
        }
    }
}

/// Which parameters of a function-like macro are operands of `#` or `##`,
/// and so reach the replacement unexpanded (C11 6.10.3.1): an argument that
/// is itself a macro name is stringized or pasted as its own spelling.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OperandParams {
    /// Positions of the parameters that are `#`/`##` operands.
    pub indices: Vec<usize>,
    /// Position of the `...` parameter, when the macro is variadic: every
    /// argument from there on is part of `__VA_ARGS__`.
    pub variadic_at: Option<usize>,
}

impl OperandParams {
    /// Whether the argument at position `arg` lands in an operand parameter.
    pub fn covers_argument(&self, arg: usize) -> bool {
        let param = match self.variadic_at {
            Some(v) if arg >= v => v,
            _ => arg,
        };
        self.indices.contains(&param)
    }
}

/// Add to `out`, for every function-like `#define` in `source` that applies
/// `#` or `##` to a parameter, which parameters those are. Only a parameter
/// used exclusively as an operand counts: one that the same definition also
/// uses plainly (glibc's `assert(expr)`, which evaluates `expr` and prints
/// `#expr`) is fully expanded where it is evaluated, and its `#` only prints
/// the source text. That is decided per definition; every branch counts, and
/// a name defined in several branches gets the union: any of them may be the
/// one compiled. Variadic macros are included (`#__VA_ARGS__`). Merged
/// project-wide into `ProjectContext::macro_operand_params`. PRE05-C reads
/// it.
pub fn collect_macro_operand_params(source: &str, out: &mut HashMap<String, OperandParams>) {
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let (logical, next) = join_continuation(&lines, i);
        i = next;
        let Some(define) = parse_define_directive(&logical) else {
            continue;
        };
        let Some(params) = &define.params else {
            continue;
        };
        let variadic_at = params.iter().position(|p| p.ends_with("..."));
        let param_index = |token: &str| -> Option<usize> {
            if token == "__VA_ARGS__" {
                return variadic_at;
            }
            params
                .iter()
                .position(|p| p.trim_end_matches("...").trim() == token)
        };
        let tokens = define.tokens();
        let mut operands = Vec::new();
        let mut plain = HashSet::new();
        for (k, token) in tokens.iter().enumerate() {
            if token.kind != PpKind::Identifier {
                continue;
            }
            let Some(index) = param_index(&token.text) else {
                continue;
            };
            // `, ## __VA_ARGS__` (or `, ## args` for `args...`) is GNU's
            // comma swallow, which still expands the arguments; any other
            // `, ## x` pastes.
            let comma_swallow = k >= 2
                && tokens[k - 1].is("##")
                && tokens[k - 2].is(",")
                && !tokens.get(k + 1).is_some_and(|t| t.is("##"));
            if comma_swallow && Some(index) == variadic_at {
                plain.insert(index);
            } else if token.stringized || token.pasted {
                operands.push(index);
            } else {
                plain.insert(index);
            }
        }
        let indices: Vec<usize> = operands
            .into_iter()
            .filter(|index| !plain.contains(index))
            .collect();
        if indices.is_empty() {
            continue;
        }
        merge_operand_params(
            out,
            define.name.to_string(),
            OperandParams {
                indices,
                variadic_at,
            },
        );
    }
}

/// The operand parameters a file sees: `project`'s (from
/// `ProjectContext::macro_operand_params`) with the file's own merged in.
pub fn operand_params_in_scope(
    project: &HashMap<String, OperandParams>,
    source: &str,
) -> HashMap<String, OperandParams> {
    let mut params = project.clone();
    let mut local = HashMap::new();
    collect_macro_operand_params(source, &mut local);
    for (name, p) in local {
        merge_operand_params(&mut params, name, p);
    }
    params
}

/// Merge one file's [`OperandParams`] for `name` into `out`: the union of
/// operand positions, as [`collect_macro_operand_params`] does across
/// branches within a file.
pub fn merge_operand_params(
    out: &mut HashMap<String, OperandParams>,
    name: String,
    params: OperandParams,
) {
    let entry = out.entry(name).or_default();
    entry.variadic_at = entry.variadic_at.or(params.variadic_at);
    for index in params.indices {
        if !entry.indices.contains(&index) {
            entry.indices.push(index);
        }
    }
    entry.indices.sort_unstable();
}

/// The function-like macro names in scope for one file: every scanned
/// file's (`project`, `ProjectContext::function_macro_names`) plus this
/// file's own. Build once per file; [`Self::contains`] is then what says a
/// call is a macro invocation.
pub struct FunctionMacroNames<'a> {
    project: &'a HashSet<String>,
    local: HashSet<String>,
}

impl<'a> FunctionMacroNames<'a> {
    /// The names in scope for `source`, given the project-wide set.
    pub fn new(source: &str, project: &'a HashSet<String>) -> Self {
        let mut local = HashSet::new();
        collect_function_macro_names(source, &mut local);
        Self { project, local }
    }

    /// Whether some branch of this file or of any scanned file defines
    /// `name` as a function-like macro.
    pub fn contains(&self, name: &str) -> bool {
        self.local.contains(name) || self.project.contains(name)
    }
}

/// C library names a macro implementation may evaluate an argument of more
/// than once: `getc`, `putc`, `getwc` and `putwc` may evaluate their stream
/// argument more than once (C11 7.21.7.5, 7.21.7.8, 7.29.3.6, 7.29.3.9),
/// and `assert` is always a macro whose argument is not evaluated at all
/// under `NDEBUG` (7.2). C11 7.1.4 requires every other library function
/// implemented as a macro to evaluate each argument exactly once.
pub const LIBRARY_MACROS_WITH_UNSAFE_ARGUMENTS: &[&str] =
    &["assert", "getc", "putc", "getwc", "putwc"];

/// One occurrence of a free identifier in a macro's replacement list.
struct FreeIdentOccurrence {
    name: String,
    /// The occurrence is the left operand of a *simple* assignment (`=`,
    /// not `==`/`+=`/`<=`), so it writes the caller's variable without
    /// reading it.
    is_write: bool,
    /// The occurrence sits in the statement an `if`/`else`/`for`/`while`
    /// governs -- `if (x) { status = ERR; goto exit; }` -- so whether it
    /// executes depends on the condition. An occurrence in the condition
    /// itself (`if ((ret = (f)) != 0)`) is not conditional: it runs on every
    /// path through the macro.
    is_conditional: bool,
    /// Byte index of the occurrence's first character in the body.
    pos: usize,
}

/// For every byte of `chars`, whether it lies in the statement governed by an
/// `if`/`else`/`for`/`while` -- the braced block or single statement that
/// follows the keyword and its `(...)`. The condition inside the parentheses
/// is NOT governed (it always executes), and neither is the `do { }` body
/// or the `while (0)` of the `do { ... } while (0)` wrapper.
fn conditional_regions(chars: &[char]) -> Vec<bool> {
    let n = chars.len();
    let mut cond = vec![false; n];
    let mut i = 0;
    while i < n {
        if !is_ident_start(chars[i]) || (i > 0 && is_ident_char(chars[i - 1])) {
            i += 1;
            continue;
        }
        let start = i;
        while i < n && is_ident_char(chars[i]) {
            i += 1;
        }
        let word: String = chars[start..i].iter().collect();
        let mut j = i;
        let governs = match word.as_str() {
            "if" | "for" | "while" => {
                // skip the parenthesised condition
                let Some(open) = next_non_space(chars, j) else {
                    continue;
                };
                if chars[open] != '(' {
                    continue;
                }
                let mut depth = 0i32;
                let mut k = open;
                while k < n {
                    match chars[k] {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    k += 1;
                }
                // A condition that never closes (a malformed body) runs to
                // the end of the macro and governs nothing.
                if k >= n {
                    continue;
                }
                j = k + 1;
                true
            }
            "else" => true,
            _ => false,
        };
        if !governs {
            continue;
        }
        // the governed statement: a balanced `{ ... }` block, or up to `;`
        let Some(first) = next_non_space(chars, j) else {
            continue;
        };
        let end = if chars[first] == '{' {
            let mut depth = 0i32;
            let mut k = first;
            while k < n {
                match chars[k] {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            k
        } else if chars[first] == ';' {
            // `while (0);` -- nothing governed
            first
        } else {
            chars[first..]
                .iter()
                .position(|&c| c == ';')
                .map_or(n - 1, |off| first + off)
        };
        for flag in cond.iter_mut().take((end + 1).min(n)).skip(first) {
            *flag = true;
        }
        // An `if`/`else` whose statement can leave the enclosing block
        // (`if (lvl < min) break;` inside a `do { } while (0)`) makes
        // everything after it in that block conditional too: serverLog's
        // arguments are evaluated only when the level passes. A loop's
        // own `break` or `continue` leaves only the loop.
        if matches!(word.as_str(), "if" | "else") && contains_exit(&chars[first..=end.min(n - 1)]) {
            let close = enclosing_block_end(chars, start);
            for flag in cond.iter_mut().take((close + 1).min(n)).skip(end + 1) {
                *flag = true;
            }
        }
    }
    cond
}

/// Whether `chars` holds a `break`, `continue`, `return` or `goto` as a
/// whole word.
fn contains_exit(chars: &[char]) -> bool {
    let mut i = 0;
    while i < chars.len() {
        if !is_ident_start(chars[i]) || (i > 0 && is_ident_char(chars[i - 1])) {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && is_ident_char(chars[i]) {
            i += 1;
        }
        let word: String = chars[start..i].iter().collect();
        if matches!(word.as_str(), "break" | "continue" | "return" | "goto") {
            return true;
        }
    }
    false
}

/// The index of the `}` closing the innermost `{` that encloses `at`, or
/// the last index when no brace encloses it.
fn enclosing_block_end(chars: &[char], at: usize) -> usize {
    let mut depth = 0i32;
    let mut open = None;
    for k in (0..at).rev() {
        match chars[k] {
            '}' => depth += 1,
            '{' if depth == 0 => {
                open = Some(k);
                break;
            }
            '{' => depth -= 1,
            _ => {}
        }
    }
    let Some(open) = open else {
        return chars.len().saturating_sub(1);
    };
    let mut depth = 0i32;
    for (k, &c) in chars.iter().enumerate().skip(open) {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return k;
                }
            }
            _ => {}
        }
    }
    chars.len().saturating_sub(1)
}

/// Every occurrence of a *free* identifier in `m`'s replacement list — one
/// that is not among the macro's own parameters, and so binds to whatever
/// that name means at the call site.
///
/// This is C semantics, not a heuristic: a macro is textual substitution, so
/// a free `c` in the replacement list really does read (or write) the `c` in
/// scope where the macro is invoked. Identifiers are matched whole-token, so
/// `c` does not match `cnt` or `pc`.
///
/// Two positions are excluded because the token there is not a variable
/// reference at all and so cannot bind to a same-named local at the call
/// site:
///
///   - after `.` or `->`, where it names a struct member. curl's
///     `CONN_IS_PROXIED(x)` → `(x)->bits.proxy` does not touch a caller's
///     `char *proxy`.
///   - as the type of a cast. seL4's `pptr_of_cap(cap)` →
///     `((pptr_t)cap_get_capPtr(cap))` does not touch anything named
///     `pptr_t`.
///
/// Matching either would report a read the macro never performs, which for
/// MSC13-C means silently suppressing a real finding.
fn free_identifier_occurrences(m: &FunctionMacro) -> Vec<FreeIdentOccurrence> {
    let chars: Vec<char> = m.body.chars().collect();
    let conditional = conditional_regions(&chars);
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if !is_ident_start(chars[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && is_ident_char(chars[i]) {
            i += 1;
        }
        let tok: String = chars[start..i].iter().collect();
        if m.params.contains(&tok) {
            continue;
        }
        if follows_member_access(&chars, start) || is_cast_type_position(&chars, start, i) {
            continue;
        }
        out.push(FreeIdentOccurrence {
            name: tok,
            is_write: is_simple_assignment_target(&chars, i),
            is_conditional: conditional[start],
            pos: start,
        });
    }
    out
}

/// Index of the last non-whitespace character before `at`, if any.
fn prev_non_space(chars: &[char], at: usize) -> Option<usize> {
    chars[..at].iter().rposition(|c| !c.is_whitespace())
}

/// Index of the first non-whitespace character at or after `from`, if any;
/// `None` when `from` is past the end.
fn next_non_space(chars: &[char], from: usize) -> Option<usize> {
    chars
        .get(from..)?
        .iter()
        .position(|c| !c.is_whitespace())
        .map(|off| from + off)
}

/// True if the token starting at `start` is preceded by `.` or `->`, i.e. it
/// names a struct member (or a designated initializer's field) rather than a
/// variable.
fn follows_member_access(chars: &[char], start: usize) -> bool {
    let Some(p) = prev_non_space(chars, start) else {
        return false;
    };
    if chars[p] == '>' {
        return p > 0 && chars[p - 1] == '-';
    }
    // A `.` here is member access, not a float: `1.foo` is not C, and a
    // float's fractional part never begins with an identifier character.
    chars[p] == '.'
}

/// True if the token spanning `start..end` is the type in a cast: it is the
/// entire content of a parenthesised group, and something a cast can apply
/// to follows the closing paren.
///
/// Deliberately tight. Widening it would drop genuine free identifiers,
/// which is the opposite error — an unseen read reported as a dead store.
fn is_cast_type_position(chars: &[char], start: usize, end: usize) -> bool {
    let Some(open) = prev_non_space(chars, start) else {
        return false;
    };
    if chars[open] != '(' {
        return false;
    }
    let Some(close) = next_non_space(chars, end) else {
        return false;
    };
    if chars[close] != ')' {
        return false;
    }
    let Some(after) = next_non_space(chars, close + 1) else {
        return false;
    };
    // `*` and `&` are deliberately absent: `(T)*p` and `(T)&x` are casts,
    // but `(a) * (b)` and `(a) & (b)` are multiplication and bitwise-and,
    // and in a macro body the operators are far commoner than the casts.
    // Treating those as casts would drop a genuine free identifier, so the
    // ambiguity resolves toward keeping it.
    let c = chars[after];
    is_ident_start(c) || c.is_ascii_digit() || matches!(c, '(' | '~' | '!')
}

/// True if the token ending at `end` is the left operand of a simple
/// assignment: the next non-whitespace character is `=`, and it is neither
/// half of a comparison (`==`, `<=`, `>=`, `!=`) nor a compound assignment
/// (`+=`, `&=`, …), both of which read the old value.
fn is_simple_assignment_target(chars: &[char], end: usize) -> bool {
    let Some(eq) = next_non_space(chars, end) else {
        return false;
    };
    if chars[eq] != '=' {
        return false;
    }
    if chars.get(eq + 1) == Some(&'=') {
        return false;
    }
    // A compound-assignment operator's first character sits immediately
    // before the `=`, with no space (`x += 1`, never `x + = 1`).
    !matches!(
        chars.get(eq.wrapping_sub(1)),
        Some('=')
            | Some('!')
            | Some('<')
            | Some('>')
            | Some('+')
            | Some('-')
            | Some('*')
            | Some('/')
            | Some('%')
            | Some('&')
            | Some('|')
            | Some('^')
    )
}

/// True if `m`'s replacement list mentions `var` as a *free* identifier —
/// one that is not one of the macro's own parameters, and so binds to
/// whatever `var` names at the call site. Write occurrences count: for the
/// "is this variable used at all" question a write through a macro is still
/// a use of the caller's variable.
pub fn macro_references_free_identifier(m: &FunctionMacro, var: &str) -> bool {
    if var.is_empty() || m.params.iter().any(|p| p == var) {
        return false;
    }
    free_identifier_occurrences(m)
        .iter()
        .any(|occ| occ.name == var)
}

/// The free identifiers in `m`'s replacement list that the macro actually
/// *reads*: every one except those appearing only as the left operand of a
/// simple assignment.
///
/// The distinction matters for liveness. Only a read makes a
/// previously-active definition live, so a macro that assigns to a
/// caller-scope variable and never reads it must not resurrect a genuinely
/// dead store — mosquitto's
/// `#define read_e(f, b, c) if(fread(b,1,c,f) != c){ rc = MOSQ_ERR_UNKNOWN; goto error; }`
/// only ever writes `rc`, so the caller's `int rc = MOSQ_ERR_UNKNOWN;` really
/// is dead and counting the macro's `rc` as a read would suppress a true
/// positive.
///
/// The unused-variable question is different and keeps taking the union:
/// a variable a macro only writes is still *used*.
/// The free identifiers `m` assigns (simple `=`) textually BEFORE its first
/// `goto`/`return`: what the macro has written by the time it jumps
/// (`{ rc = MOSQ_ERR_UNKNOWN; goto error; }`, mosquitto's `read_e`). On the
/// jump path those stores have happened whatever governed them; on the
/// fallthrough path only the must-writes have.
pub fn macro_writes_before_jump(m: &FunctionMacro) -> HashSet<String> {
    let chars: Vec<char> = m.body.chars().collect();
    let jump_at = ["goto", "return"]
        .iter()
        .filter_map(|kw| keyword_position(&chars, kw))
        .min()
        .unwrap_or(chars.len());
    free_identifier_occurrences(m)
        .into_iter()
        .filter(|occ| occ.is_write && occ.pos < jump_at)
        .map(|occ| occ.name)
        .collect()
}

/// Index of the first whole-token occurrence of `kw` in `chars`.
fn keyword_position(chars: &[char], kw: &str) -> Option<usize> {
    let kw: Vec<char> = kw.chars().collect();
    (0..chars.len()).find(|&i| {
        chars[i..].starts_with(&kw)
            && (i == 0 || !is_ident_char(chars[i - 1]))
            && chars.get(i + kw.len()).is_none_or(|c| !is_ident_char(*c))
    })
}

/// The free identifiers `m` writes on EVERY path through its body: a simple
/// assignment that is not inside the statement an `if`/`else`/`for`/`while`
/// governs. `MBEDTLS_MPI_CHK(f)`'s `if ((ret = (f)) != 0) goto cleanup;`
/// writes `ret` in the condition, so always; `PSA_THREADING_CHK_GOTO_EXIT`'s
/// `if ((expr) != 0) { status = ERR; goto exit; }` writes `status` only when
/// the condition holds and is NOT in this set. A must-write kills the
/// definitions that reach the invocation; a may-write does not.
pub fn macro_free_identifier_must_writes(m: &FunctionMacro) -> HashSet<String> {
    free_identifier_occurrences(m)
        .into_iter()
        .filter(|occ| occ.is_write && !occ.is_conditional)
        .map(|occ| occ.name)
        .collect()
}

/// The free identifiers whose FIRST occurrence in `m`'s replacement list is
/// a simple-assignment target: the macro writes them before it reads them
/// (`MBEDTLS_ASN1_CHK_ADD(g, f)` is `if ((ret = (f)) < 0) return ret; else
/// (g) += ret;`), so its later reads are of its own store, not of whatever
/// definition reached the invocation.
pub fn macro_free_identifiers_written_first(m: &FunctionMacro) -> HashSet<String> {
    let chars: Vec<char> = m.body.chars().collect();
    let occurrences = free_identifier_occurrences(m);
    let mut seen = HashSet::new();
    let mut out = HashSet::new();
    for (k, occ) in occurrences.iter().enumerate() {
        if !seen.insert(occ.name.clone()) || !occ.is_write {
            continue;
        }
        // `ret = ret + (v)`: the right-hand side is evaluated before the
        // store, so a read of the same name inside this assignment's own
        // expression comes first in time even though the target is first
        // in the text. The expression ends at the next `;`, or at the `)`
        // that closes a condition the assignment sits in.
        let end = assignment_expression_end(&chars, occ.pos);
        let read_inside = occurrences[k + 1..]
            .iter()
            .any(|o| o.name == occ.name && !o.is_write && o.pos < end);
        if !read_inside {
            out.insert(occ.name.clone());
        }
    }
    out
}

/// Index just past the assignment expression that starts at `from`: the
/// first `;` at the same parenthesis depth, or the `)` that closes an
/// enclosing parenthesis, or the end of the body.
fn assignment_expression_end(chars: &[char], from: usize) -> usize {
    let mut depth = 0i32;
    let mut i = from;
    while i < chars.len() {
        match chars[i] {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return i;
                }
                depth -= 1;
            }
            ';' if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    chars.len()
}

/// The free identifiers `m`'s replacement list reads -- every occurrence
/// that is not a simple-assignment target.
pub fn macro_free_identifier_reads(m: &FunctionMacro) -> HashSet<String> {
    free_identifier_occurrences(m)
        .into_iter()
        .filter(|occ| !occ.is_write)
        .map(|occ| occ.name)
        .collect()
}

/// Join a backslash-continued logical line starting at `start`. Returns the
/// spliced text (continuation backslashes removed, joined with a space) and the
/// index of the next unconsumed physical line.
fn join_continuation(lines: &[&str], start: usize) -> (String, usize) {
    let mut buf = String::new();
    let mut i = start;
    while i < lines.len() {
        let line = lines[i];
        let te = line.trim_end();
        if let Some(stripped) = te.strip_suffix('\\') {
            buf.push_str(stripped);
            buf.push(' ');
            i += 1;
        } else {
            buf.push_str(line);
            i += 1;
            break;
        }
    }
    (buf, i)
}

/// Why the collector left a function-like `#define` out of the expansion
/// table. Every invocation of such a macro stays opaque to dataflow, which
/// is exactly what `--report-macro-gaps` exists to surface; the
/// variants are the module-doc "out of scope" list, one per reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum DefineSkip {
    /// `#define M(a, ...)` — variadic; `__VA_ARGS__` needs real cpp semantics.
    Variadic,
    /// The replacement list uses `#` (stringize) or `##` (token paste).
    PasteOrStringize,
    /// The parameter list never closes on its logical line.
    Malformed,
}

impl DefineSkip {
    /// One-line explanation for a report.
    pub fn describe(self) -> &'static str {
        match self {
            DefineSkip::Variadic => "variadic macro (`...`/`__VA_ARGS__`) — not expanded",
            DefineSkip::PasteOrStringize => {
                "uses `#` (stringize) or `##` (token paste) — not expanded"
            }
            DefineSkip::Malformed => "parameter list never closes — not expanded",
        }
    }
}

/// One function-like `#define` as the line-oriented scanner saw it, before
/// any platform-dead filtering: the name, its first physical line (1-based),
/// and either the definition the expander would use or why it was skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedDefine {
    /// The macro name.
    pub name: String,
    /// First physical line of the directive, 1-based.
    pub line: usize,
    /// The definition the expander would hold, or why it holds none.
    pub outcome: Result<FunctionMacro, DefineSkip>,
}

/// Every function-like `#define` in `source`, in file order, across every
/// preprocessor branch, with the collector's own accept/skip verdict on each.
///
/// This is the same line scan [`collect_function_macros`] runs; it differs
/// only in keeping the skipped definitions and their reasons, so a report can
/// say "this macro exists but the engine will never expand it" from the same
/// decision the engine actually made, rather than from a second heuristic.
pub fn scan_function_macro_defines(source: &str) -> Vec<ScannedDefine> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let (logical, next) = join_continuation(&lines, i);
        let line = i + 1;
        i = next;
        if let Some((name, outcome)) = classify_define_line(&logical) {
            out.push(ScannedDefine {
                name,
                line,
                outcome,
            });
        }
    }
    out
}

/// The name an object-like `#define NAME body` defines and its body, comments
/// removed and trimmed, if `line` is one.
fn object_like_define(line: &str) -> Option<(String, String)> {
    let s = line.trim_start().strip_prefix('#')?;
    let s = s.trim_start().strip_prefix("define")?;
    if !s.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    let s = s.trim_start();
    let end = s.find(|c: char| !is_ident_char(c)).unwrap_or(s.len());
    let name = &s[..end];
    if name.is_empty() || !name.starts_with(is_ident_start) || s[end..].starts_with('(') {
        return None;
    }
    let body = strip_comments(&s[end..]).trim().to_string();
    Some((name.to_string(), body))
}

/// Parse one logical line as a function-like `#define`. Returns `None` for
/// non-directives, object-like macros, variadic macros, and macros using
/// `#`/`##`.
fn parse_define_line(line: &str) -> Option<(String, FunctionMacro)> {
    let (name, outcome) = classify_define_line(line)?;
    outcome.ok().map(|m| (name, m))
}

/// Recognize one logical line as a function-like `#define`, returning the
/// macro name and either its definition or the reason the collector skips
/// it. `None` means the line is not a function-like `#define` at all
/// (non-directive, or object-like — `#define NAME (x)` with a space is an
/// object-like macro whose body is `(x)`).
fn classify_define_line(line: &str) -> Option<(String, Result<FunctionMacro, DefineSkip>)> {
    let s = line.trim_start();
    let s = s.strip_prefix('#')?;
    let s = s.trim_start().strip_prefix("define")?;
    // `define` must be a whole token (followed by whitespace), not a prefix
    // like `defined` or `definex`.
    if !s.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    let s = s.trim_start();

    // Macro name.
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() || !is_ident_start(chars[0]) {
        return None;
    }
    let mut k = 0;
    while k < chars.len() && is_ident_char(chars[k]) {
        k += 1;
    }
    let name: String = chars[..k].iter().collect();

    // Function-like requires '(' *immediately* after the name (no whitespace);
    // `#define NAME (x)` is object-like with body `(x)`.
    if k >= chars.len() || chars[k] != '(' {
        return None;
    }

    // Parse parameter list up to the matching ')'.
    let (params, body_start) = match parse_param_list(&chars, k) {
        Ok(v) => v,
        Err(skip) => return Some((name, Err(skip))),
    };
    let body_raw: String = chars[body_start..].iter().collect();
    let body = strip_comments(&body_raw).trim().to_string();

    if body_uses_paste_or_stringize(&body) {
        return Some((name, Err(DefineSkip::PasteOrStringize)));
    }
    Some((
        name,
        Ok(FunctionMacro {
            params,
            body,
            alternatives: Vec::new(),
        }),
    ))
}

/// Parse `(p1, p2, …)` starting at `open` (an index of `'('`). Returns the
/// parameter names and the index just past the closing `')'`, or the reason
/// the list cannot be used: variadic (`...`) or never closed.
fn parse_param_list(chars: &[char], open: usize) -> Result<(Vec<String>, usize), DefineSkip> {
    debug_assert_eq!(chars[open], '(');
    let mut params = Vec::new();
    let mut cur = String::new();
    let mut i = open + 1;
    let mut depth = 1i32;
    while i < chars.len() {
        match chars[i] {
            '(' => {
                depth += 1;
                cur.push('(');
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let t = cur.trim();
                    if !t.is_empty() {
                        params.push(t.to_string());
                    }
                    // Variadic param → unsupported.
                    if params.iter().any(|p| p.contains("...")) {
                        return Err(DefineSkip::Variadic);
                    }
                    return Ok((params, i + 1));
                }
                cur.push(')');
            }
            ',' if depth == 1 => {
                params.push(cur.trim().to_string());
                cur.clear();
            }
            c => cur.push(c),
        }
        i += 1;
    }
    Err(DefineSkip::Malformed) // unbalanced
}

/// Remove `/* … */` and `// …` comments from a macro replacement list, so the
/// textual body matches what the AST pass's `preproc_arg` yields. A string or
/// character literal is copied whole: the `//` in `"http://example.org"`
/// starts no comment.
fn strip_comments(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '"' || chars[i] == '\'' {
            let quote = chars[i];
            out.push(quote);
            i += 1;
            while i < chars.len() && chars[i] != quote {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    out.push(chars[i]);
                    i += 1;
                }
                out.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                out.push(quote);
                i += 1;
            }
        } else if chars[i] == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            out.push(' ');
        } else if chars[i] == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            break;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn collect_rec(
    node: &Node,
    source: &str,
    dead: &DeadRegions,
    out: &mut HashMap<String, FunctionMacro>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "preproc_function_def" => {
                if dead.contains_node(&child) {
                    continue;
                }
                if let Some((name, m)) = parse_function_def(&child, source) {
                    // First definition wins; redefinitions under a
                    // build-config `#ifdef` the platform profile cannot
                    // settle are ambiguous, so keep the first.
                    out.entry(name).or_insert(m);
                }
            }
            kind if kind.starts_with("preproc_") => collect_rec(&child, source, dead, out),
            _ => {}
        }
    }
}

fn parse_function_def(node: &Node, source: &str) -> Option<(String, FunctionMacro)> {
    let name = node
        .child_by_field_name("name")?
        .utf8_text(source.as_bytes())
        .ok()?
        .to_string();

    let params_node = node.child_by_field_name("parameters")?;
    let mut params = Vec::new();
    for p in params_node.child_nodes() {
        match p.kind() {
            "identifier" => params.push(p.utf8_text(source.as_bytes()).ok()?.to_string()),
            // variadic param: bail (unsupported)
            "..." => return None,
            _ => {}
        }
    }

    let body = node
        .child_by_field_name("value")
        .and_then(|v| v.utf8_text(source.as_bytes()).ok())
        .unwrap_or("")
        .trim()
        .to_string();

    // Skip stringize / token-paste — require real preprocessor semantics.
    if body_uses_paste_or_stringize(&body) {
        return None;
    }

    Some((
        name,
        FunctionMacro {
            params,
            body,
            alternatives: Vec::new(),
        },
    ))
}

/// Detect `#`/`##` operators in a replacement list, ignoring occurrences inside
/// string/char literals.
fn body_uses_paste_or_stringize(body: &str) -> bool {
    let bytes: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            '"' | '\'' => {
                let quote = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    if bytes[i] == '\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            '#' => return true,
            _ => i += 1,
        }
    }
    false
}

/// Expand a single function-like macro invocation `name(args...)` using `table`,
/// recursively rescanning the result. Returns `None` if `name` is not a known
/// function-like macro or the argument count does not match the parameters.
pub fn expand_invocation(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    args: &[String],
) -> Option<String> {
    expand_in(table, name, args)
}

fn expand_in(table: &dyn MacroLookup, name: &str, args: &[String]) -> Option<String> {
    let mut active = HashSet::new();
    expand_named(table, name, args, &mut active, 0)
}

fn expand_named(
    table: &dyn MacroLookup,
    name: &str,
    args: &[String],
    active: &mut HashSet<String>,
    depth: usize,
) -> Option<String> {
    if depth >= MAX_EXPAND_DEPTH || active.contains(name) {
        return None;
    }
    let m = table.lookup(name)?;
    if m.params.len() != args.len() {
        return None; // arity mismatch — do not expand
    }
    let mut map = HashMap::new();
    for (p, a) in m.params.iter().zip(args.iter()) {
        map.insert(p.clone(), a.clone());
    }
    let substituted = substitute_params(&m.body, &map);
    active.insert(name.to_string());
    let rescanned = rescan(table, &substituted, active, depth + 1);
    active.remove(name);
    Some(rescanned)
}

/// Replace whole-identifier occurrences of parameter names in `body` with their
/// argument text. Skips identifiers inside string/char literals.
fn substitute_params(body: &str, map: &HashMap<String, String>) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            let quote = c;
            out.push(c);
            i += 1;
            while i < chars.len() {
                out.push(chars[i]);
                if chars[i] == '\\' && i + 1 < chars.len() {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if is_ident_start(c) {
            let start = i;
            while i < chars.len() && is_ident_char(chars[i]) {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            if let Some(repl) = map.get(&ident) {
                out.push_str(repl);
            } else {
                out.push_str(&ident);
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Rescan expanded text, expanding any further function-like macro invocations.
fn rescan(
    table: &dyn MacroLookup,
    text: &str,
    active: &mut HashSet<String>,
    depth: usize,
) -> String {
    crate::analyze::containment::checkpoint();
    if depth >= MAX_EXPAND_DEPTH {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            let quote = c;
            out.push(c);
            i += 1;
            while i < chars.len() {
                out.push(chars[i]);
                if chars[i] == '\\' && i + 1 < chars.len() {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if is_ident_start(c) {
            let start = i;
            while i < chars.len() && is_ident_char(chars[i]) {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            // Is this a function-like macro invocation? Look for a '(' after
            // optional whitespace.
            let mut j = i;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if table.lookup(&ident).is_some()
                && !active.contains(&ident)
                && j < chars.len()
                && chars[j] == '('
            {
                if let Some((args, end)) = parse_call_args(&chars, j) {
                    if let Some(expanded) = expand_named(table, &ident, &args, active, depth) {
                        out.push_str(&expanded);
                        i = end;
                        continue;
                    }
                }
            }
            out.push_str(&ident);
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Parse a parenthesized, comma-separated argument list starting at `open`
/// (which must index a `'('`). Returns the argument texts (trimmed) and the
/// index just past the closing `')'`. Respects nested parens/brackets/braces
/// and string/char literals.
pub(crate) fn parse_call_args(chars: &[char], open: usize) -> Option<(Vec<String>, usize)> {
    debug_assert_eq!(chars[open], '(');
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut i = open;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '"' | '\'' => {
                let quote = c;
                cur.push(c);
                i += 1;
                while i < chars.len() {
                    cur.push(chars[i]);
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        cur.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    if chars[i] == quote {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            '(' | '[' | '{' => {
                depth += 1;
                if depth > 1 {
                    cur.push(c);
                }
                i += 1;
            }
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    // end of arg list
                    let trimmed = cur.trim();
                    // An empty `()` call has zero args, not one empty arg.
                    if !(args.is_empty() && trimmed.is_empty()) {
                        args.push(trimmed.to_string());
                    }
                    return Some((args, i + 1));
                }
                cur.push(c);
                i += 1;
            }
            ',' if depth == 1 => {
                args.push(cur.trim().to_string());
                cur.clear();
                i += 1;
            }
            _ => {
                cur.push(c);
                i += 1;
            }
        }
    }
    None // unbalanced
}

/// Parameter indices that a function-like macro *writes* — i.e. the macro body
/// assigns to the (whole) parameter, directly or after expanding nested macros
/// drawn from `table`. Such positions are macro **output arguments**: a
/// bare-identifier argument there is being written by the macro, not read, so it
/// is not a use of uninitialized memory and is initialized afterwards.
///
/// Example: curl's `CF_DATA_SAVE(save, cf, data)` expands to
/// `do { (save) = …; … } while(0)`, so index 0 (`save`) is an output. The other
/// args (`cf`, `data`) only appear as reads, so they are not outputs.
///
/// Detection is deliberately conservative — only *whole-object* assignment
/// (`(param) = …`) counts. Field/element/deref writes (`param->f = …`,
/// `param[i] = …`, `*param = …`) read `param` first and so are NOT outputs.
pub fn macro_output_param_indices(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    live: Live,
) -> Vec<usize> {
    let merge = match live {
        Live::Any => Merge::Union,
        Live::All => Merge::IntersectExceptDeadHeader,
    };
    over_live_definitions(table, name, merge, output_param_indices_in)
}

fn output_param_indices_in(table: &dyn MacroLookup, name: &str) -> Vec<usize> {
    let m = match table.lookup(name) {
        Some(m) => m,
        None => return Vec::new(),
    };
    if m.params.is_empty() {
        return Vec::new();
    }
    // Substitute each parameter with a unique sentinel, then fully expand (so
    // nested macros from the same body — `CF_CTX_CALL_DATA`, `CURL_UNCONST` —
    // resolve and we see the real lvalue context of each parameter).
    let sentinels: Vec<String> = (0..m.params.len())
        .map(|i| format!("__SQC_MOUT_{i}__"))
        .collect();
    let expanded = match expand_in(table, name, &sentinels) {
        Some(e) => e,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for (i, sent) in sentinels.iter().enumerate() {
        if is_whole_assignment_target(&expanded, sent) {
            out.push(i);
        }
    }
    out
}

/// Parameter indices of `name` that some live definition drops -- its full
/// expansion never mentions the argument -- while every other live definition
/// either drops it too or only assigns it whole, never reading it (`(v) =
/// g(v)` reads it). At the invocation such an argument is untouched: no build
/// reads it there, and not every build writes it. A read of the variable
/// later is where an uninitialized use shows (EXP33-C reports `use(v)` after
/// `GET(v)`, not `GET(v)`, when one build's `GET` is `0`).
///
/// Every doubt keeps the invocation a read: a definition that reads the
/// argument or that the expander cannot read, a name in `conditional` (some
/// build does not define it as a macro, and a real function there reads its
/// arguments), and a definition that passes the argument to a macro it
/// expands through that is conditional or has several definitions.
pub fn macro_untouched_param_indices(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    conditional: &HashSet<String>,
) -> Vec<usize> {
    macro_untouched_param_indices_among(table, name, &[conditional])
}

/// [`macro_untouched_param_indices`] with the conditional names given as
/// several sets, a name in any of them conditional: a caller with a
/// project's set and a file's own reads both without merging them.
pub fn macro_untouched_param_indices_among(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    conditional: &[&HashSet<String>],
) -> Vec<usize> {
    // A name some build leaves undefined may be a real function there, which
    // reads its arguments.
    if conditional.iter().any(|c| c.contains(name)) {
        return Vec::new();
    }
    let Some(m) = table.get(name) else {
        return Vec::new();
    };
    let arity = m.params.len();
    if arity == 0 {
        return Vec::new();
    }
    let definitions: Vec<Option<&FunctionMacro>> = if m.alternatives.is_empty() {
        vec![Some(m)]
    } else {
        m.alternatives.iter().map(Option::as_ref).collect()
    };
    let sentinels: Vec<String> = (0..arity).map(|i| format!("__SQC_MUNT_{i}__")).collect();
    let mut dropped = vec![false; arity];
    let mut settled = vec![true; arity];
    for definition in definitions {
        let Some(definition) = definition.filter(|d| d.params.len() == arity) else {
            return Vec::new();
        };
        // A macro this one expands through that is conditional or has
        // several definitions stays a call: passing it the argument is
        // then a read, whatever its builds do.
        let (nested, _) = nested_builds(table, name, definition, conditional);
        let hidden: Vec<&HashSet<String>> = std::iter::once(&nested)
            .chain(conditional.iter().copied())
            .collect();
        let view = WithDefinitions {
            table,
            chosen: HashMap::from([(name, definition)]),
            hidden: &hidden,
        };
        let Some(expanded) = expand_in(&view, name, &sentinels) else {
            return Vec::new();
        };
        for (i, sent) in sentinels.iter().enumerate() {
            if !contains_whole_ident(&expanded, sent) {
                dropped[i] = true;
            } else if !only_assigned_whole(&expanded, sent) {
                settled[i] = false;
            }
        }
    }
    (0..arity).filter(|&i| dropped[i] && settled[i]).collect()
}

/// True if a function-like macro's replacement list begins with a `case`
/// label — e.g. sqlite's `#define CASE(i,str) case i: assert(...);`, invoked
/// as `CASE(0, "xColumnCount") { ... }`. Tree-sitter parses the invocation as
/// an ordinary `call_expression` (the real `case` label is hidden inside the
/// macro body it can't see), so a switch-statement structural check walking
/// the AST directly would misread the invocation as a plain statement
/// preceding the first visible label. Callers use this to recognize such an
/// invocation as itself being the case label.
///
/// No parameter substitution is needed: the leading `case` token is a literal
/// keyword in the replacement list, never a parameter, so it is visible
/// before expansion.
pub fn macro_expands_to_case_label(table: &HashMap<String, FunctionMacro>, name: &str) -> bool {
    let m = match table.get(name) {
        Some(m) => m,
        None => return false,
    };
    let body = m.body.trim_start();
    match body.strip_prefix("case") {
        Some(rest) => !rest.starts_with(|c: char| is_ident_char(c)),
        None => false,
    }
}

/// Parameter indices that a function-like macro frees-and-nulls: the body
/// assigns the (whole) parameter the null pointer constant (`(param) = NULL`),
/// directly or after expanding nested macros from `table`. This is the
/// "safe free" idiom — curl `Curl_safefree(ptr)` expands to
/// `do { curlx_free(ptr); (ptr) = NULL; } while(0)`, so index 0 is reported.
///
/// MEM30-C already treats such macros as a free (the name contains `FREE`), but
/// cannot see the `= NULL`; consuming this list lets it clear the argument's
/// freed state — exactly as if the caller had written `free(p); p = NULL;` —
/// removing use-after-free / double-free false positives on safe-free wrappers.
/// (mosquitto `mosquitto_FREE`, `SAFE_FREE` share the idiom — engine, not
/// allowlist.)
pub fn macro_nulls_param_indices(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    live: Live,
) -> Vec<usize> {
    let merge = match live {
        Live::Any => Merge::Union,
        Live::All => Merge::IntersectExceptDeadHeader,
    };
    over_live_definitions(table, name, merge, nulls_param_indices_in)
}

fn nulls_param_indices_in(table: &dyn MacroLookup, name: &str) -> Vec<usize> {
    let m = match table.lookup(name) {
        Some(m) => m,
        None => return Vec::new(),
    };
    if m.params.is_empty() {
        return Vec::new();
    }
    let sentinels: Vec<String> = (0..m.params.len())
        .map(|i| format!("__SQC_MNULL_{i}__"))
        .collect();
    let expanded = match expand_in(table, name, &sentinels) {
        Some(e) => e,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for (i, sent) in sentinels.iter().enumerate() {
        if is_null_assignment_target(&expanded, sent) {
            out.push(i);
        }
    }
    out
}

/// Parameter indices a function-like macro does nothing to but assign the
/// null pointer constant: its WHOLE expansion, once wrapping parens, braces,
/// a `do { } while (0)` and a trailing `;` are stripped, is exactly
/// `(param) = NULL` (or `0`), so the parameter appears nowhere else and
/// nothing decides whether the assignment happens. `#define CLEAR(x) ((x) =
/// NULL)` and a macro that expands to it qualify. `#define MAYBE(x) if (f)
/// x = NULL`, `(f ? (x) = NULL : 0)` and `(puts(x), (x) = NULL)` do not:
/// the first two may leave the argument as it was, and the last reads it
/// first. Unlike [`macro_nulls_param_indices`], which finds the null
/// assignment anywhere in a macro already read as a release, this is what
/// lets a call to the macro be read as that assignment and nothing else.
pub fn macro_only_nulls_param_indices(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    live: Live,
) -> Vec<usize> {
    let merge = match live {
        Live::Any => Merge::Union,
        Live::All => Merge::Intersect,
    };
    over_live_definitions(table, name, merge, only_nulls_param_indices_in)
}

fn only_nulls_param_indices_in(table: &dyn MacroLookup, name: &str) -> Vec<usize> {
    let m = match table.lookup(name) {
        Some(m) => m,
        None => return Vec::new(),
    };
    if m.params.is_empty() {
        return Vec::new();
    }
    let sentinels: Vec<String> = (0..m.params.len())
        .map(|i| format!("__SQC_MONLYNULL_{i}__"))
        .collect();
    let Some(expanded) = expand_in(table, name, &sentinels) else {
        return Vec::new();
    };
    let Some((lhs, rhs)) = sole_assignment(&expanded) else {
        return Vec::new();
    };
    if !is_null_constant_text(unwrap_cast_and_parens(rhs)) {
        return Vec::new();
    }
    let target = unwrap_cast_and_parens(lhs);
    sentinels
        .iter()
        .position(|s| s == target)
        .into_iter()
        .collect()
}

/// The two sides of `text` when, with its wrapping parens, braces,
/// `do { } while (0)` and trailing `;` stripped, it is one simple
/// assignment `lhs = rhs`: split at the first `=` outside any group,
/// refused when that `=` is part of `==`, `<=`, `>=`, `!=` or a compound
/// assignment. Whether the sides are all of it is the caller's to decide
/// from what they hold.
fn sole_assignment(text: &str) -> Option<(&str, &str)> {
    let mut s = text.trim();
    loop {
        let before = s;
        s = s.trim_end_matches(|c: char| c == ';' || c.is_whitespace());
        if let Some(rest) = s.strip_prefix("do") {
            if rest.starts_with(|c: char| c == '{' || c.is_whitespace()) {
                if let Some(body) = strip_while_zero(rest) {
                    s = body.trim();
                }
            }
        }
        if let Some(inner) = single_group(s, '{', '}') {
            s = inner.trim();
        }
        if let Some(inner) = single_group(s, '(', ')') {
            s = inner.trim();
        }
        if s == before {
            break;
        }
    }
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'=' if depth == 0 => {
                let prev = if i > 0 { bytes[i - 1] } else { b' ' };
                let next = bytes.get(i + 1).copied().unwrap_or(b' ');
                if next == b'=' || b"=<>!+-*/%&|^".contains(&prev) {
                    return None;
                }
                return Some((&s[..i], &s[i + 1..]));
            }
            _ => {}
        }
    }
    None
}

/// The body of a `do` statement whose tail is exactly `while (0)`, given
/// the text after `do`.
fn strip_while_zero(rest: &str) -> Option<&str> {
    let t = rest.trim_end();
    let t = t.strip_suffix(')')?.trim_end();
    let t = t.strip_suffix('0')?.trim_end();
    let t = t.strip_suffix('(')?.trim_end();
    t.strip_suffix("while")
}

/// The text inside `s` when all of `s` is one `open`..`close` group.
fn single_group(s: &str, open: char, close: char) -> Option<&str> {
    if !s.starts_with(open) || !s.ends_with(close) || !s.is_ascii() {
        return None;
    }
    let mut depth = 0i32;
    for (i, c) in s.char_indices() {
        if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return (i == s.len() - 1).then(|| &s[1..i]);
            }
        }
    }
    None
}

/// Whether `s` is exactly the null pointer constant: `NULL`, or a zero
/// literal with at most integer suffixes (`0`, `0L`, `0UL`).
fn is_null_constant_text(s: &str) -> bool {
    s == "NULL"
        || s.strip_prefix('0')
            .is_some_and(|tail| tail.chars().all(|c| matches!(c, 'u' | 'U' | 'l' | 'L')))
}

/// Parameter indices that a function-like macro **writes through**: either a
/// whole-object assignment (`(param) = …`, same as
/// [`macro_output_param_indices`]), a whole-object read-modify-write
/// (`param += …`, `param ^= …`, `param++` — `is_compound_assignment_target`;
/// pure-ftpd's `CHACHA20_QUARTERROUND(A,B,C,D)` touches `A` and `C` only this
/// way), or a write through the pointer/array itself
/// — `param->field = …`, `param[i] = …`, `*param = …`. The latter forms are
/// deliberately *excluded* from `macro_output_param_indices` because they
/// presuppose `param` already holds a valid address (relevant to EXP33-C's
/// uninitialized-*scalar* question). With an `&v` argument they are stores
/// into `v`, the same idiom `function_summary.rs::modifies_params` tracks
/// for real (non-macro) functions via `line_has_arrow_or_subscript_write`.
/// With a plain pointer argument they are dereferences of it, which prove
/// nothing about whether it is null: see
/// [`macro_writes_through_param_indices`].
///
/// Example: sqlite's `fts3GetVarint32(p, piVal)` expands with a deref write
/// `*piVal = *(u8*)(p)`, so index 1 (`piVal`) is reported.
pub fn macro_writes_param_indices(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    live: Live,
) -> Vec<usize> {
    let merge = match live {
        Live::Any => Merge::Union,
        Live::All => Merge::IntersectExceptDeadHeader,
    };
    over_live_definitions(table, name, merge, writes_param_indices_in)
}

fn writes_param_indices_in(table: &dyn MacroLookup, name: &str) -> Vec<usize> {
    let m = match table.lookup(name) {
        Some(m) => m,
        None => return Vec::new(),
    };
    if m.params.is_empty() {
        return Vec::new();
    }
    let sentinels: Vec<String> = (0..m.params.len())
        .map(|i| format!("__SQC_MWR_{i}__"))
        .collect();
    let expanded = match expand_in(table, name, &sentinels) {
        Some(e) => e,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for (i, sent) in sentinels.iter().enumerate() {
        if is_whole_assignment_target(&expanded, sent)
            || is_compound_assignment_target(&expanded, sent)
            || writes_through_pointer(&expanded, sent)
        {
            out.push(i);
        }
    }
    out
}

/// The identifiers a replacement list takes the address of: `&x`, `&(x)`,
/// and the root of `&s.x` or `&(p->x)`. A binary `a & x` reads the same and
/// counts too, so the answer may name more than the body points at, never
/// less.
pub fn address_taken_identifiers(body: &str) -> Vec<String> {
    let chars: Vec<char> = body.chars().collect();
    let tokens = tokenize_body(&chars);
    let mut out = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        if t.text != "&" {
            continue;
        }
        let operand = tokens[i + 1..].iter().find(|t| t.text != "(");
        if let Some(op) = operand.filter(|t| t.text.chars().next().is_some_and(is_ident_start)) {
            out.push(op.text.clone());
        }
    }
    out
}

/// The identifiers in the arguments of each call in `text` to a name that
/// `lookup` does not define and `unknown` says may be a macro: a macro from
/// a header the scan does not read may do anything with them, take their
/// address included.
fn unknown_call_arguments(
    text: &str,
    lookup: &dyn MacroLookup,
    unknown: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let tokens = tokenize_body(&chars);
    let mut out = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        let is_call = tokens.get(i + 1).is_some_and(|n| n.text == "(");
        if !is_call
            || !t.text.chars().next().is_some_and(is_ident_start)
            || lookup.lookup(&t.text).is_some()
            || !unknown(&t.text)
        {
            continue;
        }
        let close = matching_close(&tokens, i + 1);
        out.extend(
            tokens[i + 2..close.max(i + 2)]
                .iter()
                .filter(|a| a.text.chars().next().is_some_and(is_ident_start))
                .map(|a| a.text.clone()),
        );
    }
    out
}

/// What a function-like macro takes the address of once nested macros
/// expand, over every live definition: the parameter positions
/// (`#define REG(x) reg(&(x))` takes its argument's), and the identifiers
/// that are no parameter (`#define REG_RC() reg(&rc)` takes the caller's
/// `rc`). What the expansion hands to a call of a name `unknown` says may
/// be a macro the table does not define (`#define REG(x) LIB_REG(x)`)
/// counts as well, and so does every position of a definition whose
/// expansion cannot be read: the address may be taken there. A parameter
/// pasted into a longer name (`&x##_rc`) marks its position.
pub fn macro_address_taken(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    unknown: &dyn Fn(&str) -> bool,
) -> (Vec<usize>, Vec<String>) {
    use std::collections::BTreeSet;
    let Some(m) = table.get(name) else {
        return (Vec::new(), Vec::new());
    };
    let arity = m.params.len();
    let own = [Some(m.clone())];
    let definitions: &[Option<FunctionMacro>] = if m.alternatives.is_empty() {
        &own
    } else {
        &m.alternatives
    };
    let sentinels: Vec<String> = (0..arity).map(|i| format!("__SQC_MAD_{i}__")).collect();
    let mut indices = BTreeSet::new();
    let mut free = Vec::new();
    for definition in definitions.iter().flatten() {
        if definition.params.len() != arity {
            continue;
        }
        let view = WithDefinition {
            table,
            name,
            definition,
        };
        let Some(expanded) = expand_in(&view, name, &sentinels) else {
            indices.extend(0..arity);
            free.extend(
                address_taken_identifiers(&definition.body)
                    .into_iter()
                    .filter(|id| !definition.params.contains(id)),
            );
            continue;
        };
        let mut reached = address_taken_identifiers(&expanded);
        reached.extend(unknown_call_arguments(&expanded, &view, unknown));
        for id in reached {
            match sentinels.iter().position(|s| id.contains(s.as_str())) {
                Some(i) => {
                    indices.insert(i);
                }
                None if !definition.params.contains(&id) && !free.contains(&id) => free.push(id),
                None => {}
            }
        }
    }
    (indices.into_iter().collect(), free)
}

/// Parameter indices that a function-like macro writes THROUGH, as a
/// pointer: `param->field = …`, `param[i] = …`, `*param = …` -- the subset of
/// [`macro_writes_param_indices`] that is not a write of the argument
/// itself.
///
/// For an argument spelled as a plain pointer (`INIT_V(p)` over
/// `(q)->x = 0`), each of these is a dereference of that pointer at the
/// invocation, which no callee body will ever report, because the macro has
/// none. Writing through a pointer does not prove it non-null; it is the
/// site to check (EXP34-C). An `&v` argument makes the same write a store
/// into `v`, which is what the output-parameter credit reads.
pub fn macro_writes_through_param_indices(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    live: Live,
) -> Vec<usize> {
    let merge = match live {
        Live::Any => Merge::Union,
        Live::All => Merge::IntersectExceptDeadHeader,
    };
    over_live_definitions(table, name, merge, |table, name| {
        let Some(m) = table.lookup(name) else {
            return Vec::new();
        };
        let sentinels: Vec<String> = (0..m.params.len())
            .map(|i| format!("__SQC_MWT_{i}__"))
            .collect();
        let Some(expanded) = expand_in(table, name, &sentinels) else {
            return Vec::new();
        };
        sentinels
            .iter()
            .enumerate()
            .filter(|(_, sent)| writes_through_pointer(&expanded, sent))
            .map(|(i, _)| i)
            .collect()
    })
}

/// Whether some live definition of the function-like macro `name` can leave
/// the statement it is invoked in: its expansion holds a `return`, `goto`,
/// `break` or `continue` (`RET_OK_IF(c)` over `if (c) return OK`). A
/// reading of the invocation as a plain call misses that path. A `break`
/// or `continue` the macro's own loop consumes (`do { ... } while (0)`)
/// also counts, which only ever withholds a proof.
pub fn macro_may_jump(table: &HashMap<String, FunctionMacro>, name: &str) -> bool {
    !over_live_definitions(table, name, Merge::Union, |table, name| {
        let Some(m) = table.lookup(name) else {
            return Vec::new();
        };
        let Some(expanded) = expand_in(table, name, &m.params) else {
            return Vec::new();
        };
        let chars: Vec<char> = expanded.chars().collect();
        let jumps = ["return", "goto", "break", "continue"]
            .iter()
            .any(|kw| keyword_position(&chars, kw).is_some());
        if jumps {
            vec![0]
        } else {
            Vec::new()
        }
    })
    .is_empty()
}

/// True if `ident` is written through a pointer/array access in `text`:
/// `ident->field = …`, `ident[i] = …`, or a dereference write `*ident = …` /
/// `*(ident) = …`. Mirrors `function_summary.rs::line_has_arrow_or_subscript_write`
/// (arrow/subscript half) plus a deref-write check for the `*ident =` form,
/// which real-function analysis doesn't need separately (a function body's
/// `*param = x` is textually indistinguishable from other dereferences there,
/// but here we search the fully-expanded, sentinel-substituted macro body so
/// a direct char scan is precise). See [`macro_writes_param_indices`].
fn writes_through_pointer(text: &str, ident: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let id: Vec<char> = ident.chars().collect();
    let (n, m) = (chars.len(), id.len());
    if m == 0 {
        return false;
    }
    let mut i = 0;
    while i + m <= n {
        if chars[i..i + m] == id[..] {
            let prev_ok = i == 0 || !is_ident_char(chars[i - 1]);
            let next_ok = i + m >= n || !is_ident_char(chars[i + m]);
            if prev_ok && next_ok {
                // Arrow/subscript write: skip wrapping `)`/whitespace after the
                // identifier (handles `(ident)->f` / `(ident)[0]`), then check
                // for `->`/`[` followed eventually by a genuine `=`.
                let mut j = i + m;
                while j < n && (chars[j].is_whitespace() || chars[j] == ')') {
                    j += 1;
                }
                let is_arrow = j + 1 < n && chars[j] == '-' && chars[j + 1] == '>';
                let is_subscript = j < n && chars[j] == '[';
                if is_arrow || is_subscript {
                    if let Some(eq_pos) = find_genuine_eq_after(&chars, j) {
                        let _ = eq_pos;
                        return true;
                    }
                }
                // Deref write: `*ident =` or `*(ident) =` (wrapping parens
                // between the `*` and the identifier).
                let mut b = i;
                while b > 0 && (chars[b - 1].is_whitespace() || chars[b - 1] == '(') {
                    b -= 1;
                }
                if b > 0 && chars[b - 1] == '*' {
                    let mut k = i + m;
                    while k < n && (chars[k].is_whitespace() || chars[k] == ')') {
                        k += 1;
                    }
                    if k < n && chars[k] == '=' && (k + 1 >= n || chars[k + 1] != '=') {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Starting from `from` (index of `-`/`[`), find the next genuine assignment
/// `=` (excluding `==`/`!=`/`<=`/`>=`) at or after this access, returning its
/// index. Bounded to the same textual "access chain" by simply scanning
/// forward — good enough for the short, sentinel-substituted macro bodies
/// this operates on.
fn find_genuine_eq_after(chars: &[char], from: usize) -> Option<usize> {
    let n = chars.len();
    let mut search_from = from;
    while search_from < n {
        if chars[search_from] == '=' {
            let before = if search_from > 0 {
                chars[search_from - 1]
            } else {
                ' '
            };
            let after = if search_from + 1 < n {
                chars[search_from + 1]
            } else {
                ' '
            };
            let is_comparison =
                before == '!' || before == '<' || before == '>' || before == '=' || after == '=';
            if !is_comparison {
                return Some(search_from);
            }
        }
        search_from += 1;
    }
    None
}

/// A "pure forwarding" macro: one whose entire body is a single call to
/// another (real, non-macro) function, passing each of its own parameters
/// through -- verbatim or wrapped in casts/parens -- as call arguments,
/// possibly interleaved with extra literal arguments the macro adds itself.
/// curl's `#define Curl_rand(a, b, c) Curl_rand_bytes(a, TRUE, b, c)` is the
/// motivating case: the macro's own body has no assignment for
/// [`macro_output_param_indices`] to see, but the forwarded function
/// (`Curl_rand_bytes`) genuinely writes through one of those args, per its
/// `FunctionSummary::modifies_params`. Callers resolve output-param indices
/// for a forwarding macro by mapping the forwarded function's
/// `modifies_params` (callee-argument-position-indexed) back through
/// `param_map` to the macro's own parameter indices.
///
/// Returns `(forwarded_function_name, param_map)` where `param_map[i]` is
/// `Some(j)` when the callee's `i`-th argument is (after stripping
/// casts/grouping parens) exactly the macro's `j`-th own parameter,
/// unmodified -- and `None` when that argument position is something else
/// (a literal, an expression combining/transforming params, etc). This is
/// deliberately conservative: a macro that recombines or drops a parameter
/// before forwarding does not get positional credit for that argument, so a
/// caller can never misattribute a write to the wrong macro parameter.
pub fn macro_forwarding_target(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
) -> Option<(String, Vec<Option<usize>>)> {
    let m = table.get(name)?;
    if m.params.is_empty() {
        return None;
    }
    let sentinels: Vec<String> = (0..m.params.len())
        .map(|i| format!("__SQC_MFWD_{i}__"))
        .collect();
    let expanded = expand_invocation(table, name, &sentinels)?;
    let body = expanded.trim().trim_end_matches(';').trim();

    // Must be exactly one call expression: NAME(args), nothing else around it.
    let open = body.find('(')?;
    if !body.ends_with(')') {
        return None;
    }
    let callee = body[..open].trim();
    if callee.is_empty()
        || !callee.starts_with(is_ident_start)
        || !callee.chars().all(is_ident_char)
    {
        return None;
    }
    // Refuse chains into another macro -- callers resolve one hop via a real
    // FunctionSummary, not another expansion.
    if table.contains_key(callee) {
        return None;
    }

    let args_text = &body[open + 1..body.len() - 1];
    let args = split_top_level_commas(args_text);
    let param_map = args
        .iter()
        .map(|arg| {
            let unwrapped = unwrap_cast_and_parens(arg.trim());
            sentinels.iter().position(|s| s == unwrapped)
        })
        .collect();
    Some((callee.to_string(), param_map))
}

/// Split `text` on top-level commas (depth 0 parens), trimming nothing --
/// callers trim each piece themselves. Empty input yields an empty `Vec`
/// (zero arguments), matching a niladic call `f()`.
fn split_top_level_commas(text: &str) -> Vec<&str> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b',' if depth == 0 => {
                out.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&text[start..]);
    out
}

/// Strip outer grouping parens and cast expressions from `s`, repeatedly:
/// `(rnd)` -> `rnd`, `(unsigned char *)rnd` -> `rnd`,
/// `((unsigned char *)(rnd))` -> `rnd`. Anything else (an operator, a
/// function call, more than one token left after stripping a leading
/// parenthesized group) is left as-is, since it can no longer be a bare
/// parameter reference.
fn unwrap_cast_and_parens(s: &str) -> &str {
    let mut s = s.trim();
    if !s.is_ascii() {
        // Byte offsets below are computed over `chars()`; only valid to
        // slice `s` with them when every char is one byte. Non-ASCII text
        // in this position is not a bare parameter reference anyway.
        return s;
    }
    loop {
        if !s.starts_with('(') {
            return s;
        }
        let chars: Vec<char> = s.chars().collect();
        let mut depth = 0i32;
        let mut close = None;
        for (i, &c) in chars.iter().enumerate() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else { return s };
        if close == chars.len() - 1 {
            // The whole string is one parenthesized group: `(rnd)`.
            s = s[1..s.len() - 1].trim();
        } else {
            // A leading group followed by more text: a cast, `(T)rest`.
            let rest = s[close + 1..].trim();
            if rest.is_empty() {
                return s;
            }
            s = rest;
        }
    }
}

/// Deallocation functions recognized by [`macro_frees_param_indices`].
const DEALLOC_FUNCTIONS: &[&str] = &["free", "fclose", "close"];

/// Parameter indices that a function-like macro releases: the body calls one
/// of `free`/`fclose`/`close` with the (possibly wrapped) parameter as an
/// argument, directly or after expanding nested macros from `table`. Unlike
/// [`macro_nulls_param_indices`] this does not require the macro to also null
/// the pointer — callers that only need to know the resource was released
/// (e.g. MEM12-C's early-return leak check) don't need the null-clearing
/// signal.
pub fn macro_frees_param_indices(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    live: Live,
) -> Vec<usize> {
    let merge = match live {
        Live::Any => Merge::Union,
        Live::All => Merge::Intersect,
    };
    over_live_definitions(table, name, merge, frees_param_indices_in)
}

fn frees_param_indices_in(table: &dyn MacroLookup, name: &str) -> Vec<usize> {
    let m = match table.lookup(name) {
        Some(m) => m,
        None => return Vec::new(),
    };
    if m.params.is_empty() {
        return Vec::new();
    }
    let sentinels: Vec<String> = (0..m.params.len())
        .map(|i| format!("__SQC_MFREE_{i}__"))
        .collect();
    let expanded = match expand_in(table, name, &sentinels) {
        Some(e) => e,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for (i, sent) in sentinels.iter().enumerate() {
        if calls_dealloc_fn_with_arg(&expanded, sent) {
            out.push(i);
        }
    }
    out
}

/// Parameter indices a function-like macro clears: after expansion the body
/// calls one of `call_roles::MEMORY_CLEARING_FUNCS` with the (possibly
/// wrapped) parameter as the FIRST argument -- the destination. hostap's
/// `#define os_memset(s, c, n) memset(s, c, n)` is this shape; MEM03-C
/// credits its callers with the clear the same way it credits a wrapper
/// function's.
pub fn macro_clears_param_indices(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    live: Live,
) -> Vec<usize> {
    let merge = match live {
        Live::Any => Merge::Union,
        Live::All => Merge::Intersect,
    };
    over_live_definitions(table, name, merge, clears_param_indices_in)
}

fn clears_param_indices_in(table: &dyn MacroLookup, name: &str) -> Vec<usize> {
    let m = match table.lookup(name) {
        Some(m) => m,
        None => return Vec::new(),
    };
    if m.params.is_empty() {
        return Vec::new();
    }
    let sentinels: Vec<String> = (0..m.params.len())
        .map(|i| format!("__SQC_MCLEAR_{i}__"))
        .collect();
    let expanded = match expand_in(table, name, &sentinels) {
        Some(e) => e,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for (i, sent) in sentinels.iter().enumerate() {
        if calls_fn_with_arg(
            &expanded,
            crate::utility::cert_c::call_roles::MEMORY_CLEARING_FUNCS,
            sent,
            true,
        ) {
            out.push(i);
        }
    }
    out
}

/// Parameter indices a function-like macro hands to a callee `releases`
/// accepts, as an argument at any position. The fixed-list form
/// ([`macro_frees_param_indices`]) knows `free`/`fclose`/`close` by
/// spelling, which misses a project's own: curl's `Curl_safefree(ptr)`
/// frees through `curlx_free`, and `mosquitto_FREE(A)` through
/// `mosquitto_free`, each a free by alias or by a wrapper's body. A rule that
/// already classifies a direct call by such a predicate passes the same
/// one here, so a macro invocation and the call it expands to are read
/// alike.
///
/// Expansion is one level at a time, asking `releases` about each callee
/// BEFORE rescanning it, because the spelling that identifies a free can
/// be an intermediate macro's name: an object-like alias of `free` spelled
/// as a macro the predicate resolves, which a fully rescanned text would
/// replace with whatever the alias's own definition says. A callee the
/// predicate rejects that is a macro is recursed into and its released
/// parameters mapped back onto the arguments it was given.
pub fn macro_param_indices_released_by(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    releases: impl Fn(&str) -> bool,
    live: Live,
) -> Vec<usize> {
    macro_param_indices_released_at(table, name, |callee, _| releases(callee), live)
}

/// [`macro_param_indices_released_by`] for a predicate that knows which
/// argument a callee releases: `releases(callee, k)` is whether a call to
/// `callee` releases its argument `k` (0-based) -- `free`'s one argument,
/// the argument a declared deallocator names (`settings::memory`), or one a
/// wrapper's summary shows its body freeing. A callee it accepts at no
/// position is not a release; one that is a macro is recursed into.
pub fn macro_param_indices_released_at(
    table: &HashMap<String, FunctionMacro>,
    name: &str,
    releases: impl Fn(&str, usize) -> bool,
    live: Live,
) -> Vec<usize> {
    let merge = match live {
        Live::Any => Merge::Union,
        Live::All => Merge::Intersect,
    };
    over_live_definitions(table, name, merge, |table, name| {
        let mut active = HashSet::new();
        released_param_indices(table, name, &releases, &mut active, 0)
    })
}

fn released_param_indices(
    table: &dyn MacroLookup,
    name: &str,
    releases: &impl Fn(&str, usize) -> bool,
    active: &mut HashSet<String>,
    depth: usize,
) -> Vec<usize> {
    if depth >= MAX_EXPAND_DEPTH || active.contains(name) {
        return Vec::new();
    }
    let Some(m) = table.lookup(name) else {
        return Vec::new();
    };
    if m.params.is_empty() {
        return Vec::new();
    }
    let sentinels: Vec<String> = (0..m.params.len())
        .map(|i| format!("__SQC_MREL_{i}__"))
        .collect();
    let map: HashMap<String, String> = m
        .params
        .iter()
        .cloned()
        .zip(sentinels.iter().cloned())
        .collect();
    let body = substitute_params(&m.body, &map);
    // The argument must BE the parameter, not merely mention it: uthash's
    // HASH_ADD frees `(add)->hh.tbl` on its out-of-memory path, which
    // releases a table the element owns and not the element itself.
    let sentinel_indices_in = |arg: &str| -> Vec<usize> {
        let bare = strip_parens_and_casts(arg);
        sentinels
            .iter()
            .enumerate()
            .filter(|(_, s)| bare == s.as_str())
            .map(|(i, _)| i)
            .collect()
    };

    active.insert(name.to_string());
    let mut out = Vec::new();
    for (callee, args) in calls_in(&body) {
        let released: Vec<usize> = (0..args.len()).filter(|&k| releases(&callee, k)).collect();
        if !released.is_empty() {
            for k in released {
                out.extend(sentinel_indices_in(&args[k]));
            }
        } else if table.lookup(&callee).is_some() {
            for j in released_param_indices(table, &callee, releases, active, depth + 1) {
                if let Some(arg) = args.get(j) {
                    out.extend(sentinel_indices_in(arg));
                }
            }
        }
    }
    active.remove(name);
    out.sort_unstable();
    out.dedup();
    out
}

/// The identifiers a replacement list may write as it is written, before
/// any macro it uses expands: the operand of `++` or `--` (`q++`,
/// `*q++`), the left operand of `=` or a compound assignment, a pointer
/// written through (`*q = 0`, `q[i] = 0`, `q->f = 0`), and an identifier
/// whose address is taken (`step(&q)`), and the root of a member so
/// written (`s` of `s.v++`). A read (`(void)q`, `q != NULL`) is none, and
/// neither is a member name (`q` of `s.q`, `s->q`).
pub fn identifiers_body_may_write(body: &str) -> Vec<String> {
    let addressed = address_taken_identifiers(body);
    let mut out: Vec<String> = body_identifiers(body)
        .into_iter()
        .filter(|id| {
            addressed.contains(id)
                || writes_through_pointer(body, id)
                || is_stepped_or_assigned(body, id)
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether some occurrence of `ident` in `text` that is not a member name
/// is the operand of `++`/`--` or the left operand of an assignment.
fn is_stepped_or_assigned(text: &str, ident: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let id: Vec<char> = ident.chars().collect();
    let (n, m) = (chars.len(), id.len());
    if m == 0 {
        return false;
    }
    let mut i = 0;
    while i + m <= n {
        let whole = chars[i..i + m] == id[..]
            && (i == 0 || !is_ident_char(chars[i - 1]))
            && (i + m >= n || !is_ident_char(chars[i + m]));
        if !whole {
            i += 1;
            continue;
        }
        let mut b = i;
        while b > 0 && chars[b - 1].is_whitespace() {
            b -= 1;
        }
        let member = (b > 0 && chars[b - 1] == '.') || (b >= 2 && chars[b - 2..b] == ['-', '>']);
        let mut before = b;
        while before > 0 && (chars[before - 1].is_whitespace() || chars[before - 1] == '(') {
            before -= 1;
        }
        let prefix_step =
            before >= 2 && matches!(chars[before - 2..before], ['+', '+'] | ['-', '-']);
        let mut j = i + m;
        loop {
            while j < n && (chars[j].is_whitespace() || chars[j] == ')') {
                j += 1;
            }
            // A member of it stepped or assigned (`s.v++`, `s->v = r`)
            // writes what it holds.
            let member_at = if j < n && chars[j] == '.' {
                Some(j + 1)
            } else if j + 1 < n && chars[j] == '-' && chars[j + 1] == '>' {
                Some(j + 2)
            } else {
                None
            };
            let Some(mut k) = member_at else { break };
            while k < n && chars[k].is_whitespace() {
                k += 1;
            }
            if k >= n || !is_ident_start(chars[k]) {
                break;
            }
            while k < n && is_ident_char(chars[k]) {
                k += 1;
            }
            j = k;
        }
        let rest: String = chars[j..(j + 3).min(n)].iter().collect();
        let postfix_step = rest.starts_with("++") || rest.starts_with("--");
        let assigned = (rest.starts_with('=') && !rest.starts_with("=="))
            || rest.starts_with("<<=")
            || rest.starts_with(">>=")
            || ["+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="]
                .iter()
                .any(|op| rest.starts_with(op));
        if !member && (prefix_step || postfix_step || assigned) {
            return true;
        }
        i += m;
    }
    false
}

/// Every `IDENT(args...)` in a replacement list as written, with the
/// argument list split at top-level commas, nested calls included.
pub fn calls_in_body(body: &str) -> Vec<(String, Vec<String>)> {
    calls_in(body)
}

/// Every `IDENT(args...)` in `text`, with the argument list split at
/// top-level commas. Calls nested inside another call's arguments are
/// listed too, in textual order.
fn calls_in(text: &str) -> Vec<(String, Vec<String>)> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        if !is_ident_start(chars[i]) || (i > 0 && is_ident_char(chars[i - 1])) {
            i += 1;
            continue;
        }
        let start = i;
        while i < n && is_ident_char(chars[i]) {
            i += 1;
        }
        let callee: String = chars[start..i].iter().collect();
        let mut j = i;
        while j < n && chars[j].is_whitespace() {
            j += 1;
        }
        if j >= n || chars[j] != '(' {
            continue;
        }
        let mut depth = 0i32;
        let mut k = j;
        while k < n {
            match chars[k] {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            k += 1;
        }
        if k < n {
            let arg_text: String = chars[j + 1..k].iter().collect();
            out.push((callee, split_top_level_args(&arg_text)));
        }
    }
    out
}

/// `expr` without surrounding whitespace, enclosing parentheses and
/// leading casts: `(void *)(p)` and `((p))` both yield `p`. A cast is a
/// parenthesized group that is followed by more expression; enclosing
/// parentheses are a group that is the whole expression.
fn strip_parens_and_casts(expr: &str) -> &str {
    let mut e = expr.trim();
    loop {
        if !e.starts_with('(') {
            return e;
        }
        let Some(close) = matching_close_paren(e) else {
            return e;
        };
        let rest = e[close + 1..].trim();
        e = if rest.is_empty() {
            e[1..close].trim()
        } else {
            rest
        };
    }
}

/// Index of the `)` matching the `(` at the start of `s`, if any.
fn matching_close_paren(s: &str) -> Option<usize> {
    let mut depth = 0i32;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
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

/// `args` split at commas outside any bracket, each piece trimmed.
fn split_top_level_args(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut last = 0;
    for (i, c) in args.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(args[last..i].trim().to_string());
                last = i + 1;
            }
            _ => {}
        }
    }
    out.push(args[last..].trim().to_string());
    out
}

/// True if `text` contains a call to one of [`DEALLOC_FUNCTIONS`] with `ident`
/// appearing as one of its arguments.
fn calls_dealloc_fn_with_arg(text: &str, ident: &str) -> bool {
    calls_fn_with_arg(text, DEALLOC_FUNCTIONS, ident, false)
}

/// True if `text` contains a call to one of `fns` with `ident` appearing as
/// a whole token among its arguments -- in the first argument only when
/// `first_arg_only`, anywhere in the argument list otherwise.
fn calls_fn_with_arg(text: &str, fns: &[&str], ident: &str, first_arg_only: bool) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    for &fn_name in fns {
        let fname: Vec<char> = fn_name.chars().collect();
        let flen = fname.len();
        let mut i = 0;
        while i + flen <= n {
            if chars[i..i + flen] == fname[..] {
                let prev_ok = i == 0 || !is_ident_char(chars[i - 1]);
                let mut j = i + flen;
                while j < n && chars[j].is_whitespace() {
                    j += 1;
                }
                if prev_ok && j < n && chars[j] == '(' {
                    // Find the matching close paren, then check whether
                    // `ident` occurs (as a whole token) inside the argument
                    // list.
                    let mut depth = 0i32;
                    let mut k = j;
                    let mut close = None;
                    while k < n {
                        match chars[k] {
                            '(' => depth += 1,
                            ')' => {
                                depth -= 1;
                                if depth == 0 {
                                    close = Some(k);
                                    break;
                                }
                            }
                            _ => {}
                        }
                        k += 1;
                    }
                    if let Some(close) = close {
                        let arg_text: String = chars[j + 1..close].iter().collect();
                        let scope = if first_arg_only {
                            first_top_level_argument(&arg_text)
                        } else {
                            arg_text.as_str()
                        };
                        if contains_whole_ident(scope, ident) {
                            return true;
                        }
                    }
                }
            }
            i += 1;
        }
    }
    false
}

/// The text of the first comma-separated argument in `args`, respecting
/// nested parentheses so `f((a, b), c)` yields `(a, b)`.
fn first_top_level_argument(args: &str) -> &str {
    let mut depth = 0i32;
    for (i, c) in args.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => return &args[..i],
            _ => {}
        }
    }
    args
}

/// True if `ident` appears anywhere in `text` as a whole token (not a
/// substring of a longer identifier).
fn contains_whole_ident(text: &str, ident: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let id: Vec<char> = ident.chars().collect();
    let (n, m) = (chars.len(), id.len());
    if m == 0 {
        return false;
    }
    let mut i = 0;
    while i + m <= n {
        if chars[i..i + m] == id[..] {
            let prev_ok = i == 0 || !is_ident_char(chars[i - 1]);
            let next_ok = i + m >= n || !is_ident_char(chars[i + m]);
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// True if the token starting at `start` (after skipping whitespace and an
/// optional opening paren of a cast we don't model) is the null pointer
/// constant `NULL` or `0`, terminated by a non-identifier/non-digit char.
fn rhs_is_null_constant(chars: &[char], start: usize) -> bool {
    let n = chars.len();
    let mut j = start;
    while j < n && chars[j].is_whitespace() {
        j += 1;
    }
    // `NULL`
    let null_kw = ['N', 'U', 'L', 'L'];
    if j + 4 <= n && chars[j..j + 4] == null_kw && (j + 4 >= n || !is_ident_char(chars[j + 4])) {
        return true;
    }
    // `0` (or `0L`, `0u`… ) — a bare zero literal, not `0x..`/`0.5`/`01`.
    if j < n && chars[j] == '0' {
        let after = if j + 1 < n { chars[j + 1] } else { ' ' };
        if !after.is_ascii_digit() && after != '.' && after != 'x' && after != 'X' {
            return true;
        }
    }
    false
}

/// True if `ident` occurs in `text` and every occurrence is a whole-object
/// assignment target: the text writes it and never reads it. `(v) = g(v)`
/// reads `v` before writing it, so it does not qualify.
fn only_assigned_whole(text: &str, ident: &str) -> bool {
    let occurrences = count_whole_ident(text, ident);
    occurrences > 0 && count_assignment_targets(text, ident, |_| true) == occurrences
}

/// How many times `ident` appears in `text` as a whole token.
fn count_whole_ident(text: &str, ident: &str) -> usize {
    let chars: Vec<char> = text.chars().collect();
    let id: Vec<char> = ident.chars().collect();
    let (n, m) = (chars.len(), id.len());
    if m == 0 {
        return 0;
    }
    (0..=n.saturating_sub(m))
        .filter(|&i| {
            i + m <= n
                && chars[i..i + m] == id[..]
                && (i == 0 || !is_ident_char(chars[i - 1]))
                && (i + m >= n || !is_ident_char(chars[i + m]))
        })
        .count()
}

/// True if identifier `ident` appears in `text` as the target of a whole-object
/// assignment: `ident =` or `(ident) =` (any number of wrapping parens),
/// excluding compound assignment (`+=`/`==`/…), field/element/deref writes, and
/// member/arrow access. See [`macro_output_param_indices`].
fn is_whole_assignment_target(text: &str, ident: &str) -> bool {
    find_assignment_targets(text, ident, |_| true)
}

/// True if `ident` appears in `text` as the whole-object target of a compound
/// assignment or an increment/decrement: `ident += …`, `(ident) <<= …`,
/// `ident++`, `--ident`. Deliberately a separate predicate from
/// [`is_whole_assignment_target`] rather than a widening of it:
/// [`macro_output_param_indices`] uses that one to prove an argument is *only
/// written* (so an uninitialized scalar may be passed there), and a
/// read-modify-write reads the object first. Deref/field/subscript forms
/// (`*ident += …`, `ident->f++`, `ident[i] |= …`) are excluded by the same
/// look-back as the plain-assignment scan; [`writes_through_pointer`] owns
/// those.
fn is_compound_assignment_target(text: &str, ident: &str) -> bool {
    const COMPOUND_OPS: [&str; 10] = ["+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="];
    let chars: Vec<char> = text.chars().collect();
    let id: Vec<char> = ident.chars().collect();
    let (n, m) = (chars.len(), id.len());
    if m == 0 {
        return false;
    }
    let mut i = 0;
    while i + m <= n {
        if chars[i..i + m] == id[..] {
            let prev_ok = i == 0 || !is_ident_char(chars[i - 1]);
            let next_ok = i + m >= n || !is_ident_char(chars[i + m]);
            // Same look-back as `find_assignment_targets`: a `*`, `.` or `->`
            // just before the (possibly parenthesized) identifier makes this a
            // deref/field access, which reads `ident` rather than assigning it.
            let mut b = i;
            while b > 0 && (chars[b - 1].is_whitespace() || chars[b - 1] == '(') {
                b -= 1;
            }
            let prev_c = if b > 0 { chars[b - 1] } else { ' ' };
            let arrow = b >= 2 && chars[b - 1] == '>' && chars[b - 2] == '-';
            if prev_ok && next_ok && prev_c != '.' && prev_c != '*' && !arrow {
                // Prefix increment/decrement: `++ident` / `--(ident)`.
                if b >= 2
                    && ((chars[b - 1] == '+' && chars[b - 2] == '+')
                        || (chars[b - 1] == '-' && chars[b - 2] == '-'))
                {
                    return true;
                }
                let mut j = i + m;
                while j < n && (chars[j].is_whitespace() || chars[j] == ')') {
                    j += 1;
                }
                let rest: String = chars[j..(j + 3).min(n)].iter().collect();
                if rest.starts_with("++") || rest.starts_with("--") {
                    return true;
                }
                if COMPOUND_OPS.iter().any(|op| rest.starts_with(op)) {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// True if `ident` appears in `text` as a whole-object assignment whose
/// right-hand side is the null pointer constant (`NULL` or `0`) — i.e.
/// `ident = NULL` / `(ident) = 0`. See [`macro_nulls_param_indices`].
fn is_null_assignment_target(text: &str, ident: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    find_assignment_targets(text, ident, |rhs_start| {
        rhs_is_null_constant(&chars, rhs_start)
    })
}

/// Scan `text` for whole-object assignment targets named `ident` (handling
/// wrapping parens and excluding deref/field/compound/comparison forms — see
/// [`is_whole_assignment_target`]). For each candidate, call `rhs_ok` with the
/// char index just past the `=`; return true on the first that passes.
fn find_assignment_targets(text: &str, ident: &str, rhs_ok: impl Fn(usize) -> bool) -> bool {
    count_assignment_targets(text, ident, rhs_ok) > 0
}

/// How many whole-token occurrences of `ident` in `text` are whole-object
/// assignment targets whose right-hand side starts where `rhs_ok` accepts.
fn count_assignment_targets(text: &str, ident: &str, rhs_ok: impl Fn(usize) -> bool) -> usize {
    let mut found = 0;
    let chars: Vec<char> = text.chars().collect();
    let id: Vec<char> = ident.chars().collect();
    let (n, m) = (chars.len(), id.len());
    if m == 0 {
        return 0;
    }
    let mut i = 0;
    while i + m <= n {
        if chars[i..i + m] == id[..] {
            // Whole-token match: boundaries must not be identifier chars.
            let prev_ok = i == 0 || !is_ident_char(chars[i - 1]);
            let next_ok = i + m >= n || !is_ident_char(chars[i + m]);
            // Look back past wrapping `(` and whitespace for the first
            // significant char. `*`/`.`/`->` there means a deref/field write
            // (`*(p) =`, `(*p) =`, `obj.ident`) which READS the identifier.
            let mut b = i;
            while b > 0 && (chars[b - 1].is_whitespace() || chars[b - 1] == '(') {
                b -= 1;
            }
            let prev_c = if b > 0 { chars[b - 1] } else { ' ' };
            let arrow = b >= 2 && chars[b - 1] == '>' && chars[b - 2] == '-';
            if prev_ok && next_ok && prev_c != '.' && prev_c != '*' && !arrow {
                // Skip whitespace and closing parens after the identifier.
                let mut j = i + m;
                while j < n && (chars[j].is_whitespace() || chars[j] == ')') {
                    j += 1;
                }
                // A single `=` (not `==`) immediately follows → assignment target.
                if j < n && chars[j] == '=' && (j + 1 >= n || chars[j + 1] != '=') && rhs_ok(j + 1)
                {
                    found += 1;
                }
            }
        }
        i += 1;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::context::IncludeClosure;

    /// `collect_conditioned_macro_arms` over `src`, parsed.
    fn conditioned(src: &str) -> HashMap<String, Vec<ConditionedArm>> {
        let mut p = crate::parser::CParser::new().unwrap();
        let (tree, src) = p.parse_source(src).unwrap();
        collect_conditioned_macro_arms(&tree.root_node(), &src)
    }

    #[test]
    fn a_definition_after_an_unconditional_undef_is_replacing() {
        let header = "#ifndef H\n#define H\n\
                      #define EARLY(e) first(e)\n\
                      #ifdef WIN\n#undef LATE\n#endif\n\
                      #undef assert\n#undef EARLY\n\
                      #if LEVEL > 0\n#define assert(e) check(e)\n\
                      #else\n#define assert(e) ((void)(e))\n#endif\n\
                      #define LATE(e) late(e)\n#endif\n";
        let mut project = HashMap::new();
        merge_function_macro_arms(&mut project, conditioned(header), "/p/a.h");
        let replacing = |name: &str| -> Vec<bool> {
            project[name]
                .iter()
                .map(|a| a.replacing == ["/p/a.h"])
                .collect()
        };
        // Both arms follow `#undef assert`, which every build compiles.
        assert_eq!(replacing("assert"), [true, true]);
        // Made before its `#undef`.
        assert_eq!(replacing("EARLY"), [false]);
        // Its `#undef` is one only `WIN` builds compile.
        assert_eq!(replacing("LATE"), [false]);
    }

    #[test]
    fn function_macro_arms_merge_across_files_once_each() {
        let header = "#ifndef NDEBUG\n\
                      #define DBG(x) record(x)\n\
                      #else\n\
                      #define DBG(x) ((void)0)\n\
                      #endif\n\
                      #define LOG(fmt, ...) log_(#fmt, __VA_ARGS__)\n";
        let other = "#define DBG(x) record(x)\n#define DBG(y) note(y)\n\
                     #if 0\n#define DBG(z) never(z)\n#endif\n";
        let mut project = HashMap::new();
        merge_function_macro_arms(&mut project, conditioned(header), "/p/a.h");
        merge_function_macro_arms(&mut project, conditioned(other), "/p/b.h");
        let bodies: Vec<&str> = project["DBG"].iter().map(|a| a.arm.body.as_str()).collect();
        // An `#if 0` arm is no build's.
        assert_eq!(bodies, ["record(x)", "((void)0)", "note(y)"]);
        // A definition two files make is one arm, made by both, under each
        // file's conditions.
        assert_eq!(project["DBG"][0].files, ["/p/a.h", "/p/b.h"]);
        assert_eq!(
            project["DBG"][0].conditions,
            [vec![("NDEBUG".to_string(), false)], vec![]]
        );
        assert_eq!(
            project["DBG"][1].conditions,
            [vec![("NDEBUG".to_string(), true)]]
        );
        assert_eq!(
            project["LOG"][0].arm.variadic,
            Some((1, "__VA_ARGS__".to_string()))
        );
    }

    #[test]
    fn an_arm_under_a_guard_some_builds_define_is_kept() {
        let bodies = |src: &str| -> Vec<String> {
            collect_function_macro_arms(src)
                .get("conv")
                .map(|arms| arms.iter().map(|a| a.body.clone()).collect())
                .unwrap_or_default()
        };
        // Only a WIN build defines USE_FN, so every other build compiles the
        // arm.
        let conditional = "#if defined(WIN)\n#define USE_FN\n#endif\n\
                           #if !defined(USE_FN)\n#define conv(n) use_once((n))\n#endif\n";
        assert_eq!(bodies(conditional), ["use_once((n))"]);
        // The same under `#ifdef`, and in the `#else` of a guard.
        let ifdef = "#ifdef WIN\n#define USE_FN 1\n#endif\n\
                     #ifndef USE_FN\n#define conv(n) one(n)\n#endif\n";
        assert_eq!(bodies(ifdef), ["one(n)"]);
        let in_else = "#ifdef WIN\n#define USE_FN\n#endif\n\
                       #ifdef USE_FN\nint f(int);\n#else\n#define conv(n) two(n)\n#endif\n";
        assert_eq!(bodies(in_else), ["two(n)"]);
        // Defined in every build: the arm is no build's.
        let always = "#define USE_FN\n#if !defined(USE_FN)\n#define conv(n) dead(n)\n#endif\n";
        assert!(bodies(always).is_empty());
        // Mentioned only in a comment: the build can still define USE_FN
        // (`-DUSE_FN`), so the arm is some build's.
        let commented = "/* #define USE_FN */\n#ifdef USE_FN\n#define conv(n) maybe(n)\n#endif\n";
        assert_eq!(bodies(commented), ["maybe(n)"]);
    }

    #[test]
    fn an_arm_under_a_default_value_guard_is_dropped() {
        let bodies = |src: &str| -> Vec<String> {
            let mut out: Vec<String> = collect_function_macro_arms(src)
                .get("sq")
                .map(|arms| arms.iter().map(|a| a.body.clone()).collect())
                .unwrap_or_default();
            out.sort();
            out
        };
        let arms =
            "#ifdef FAST\n#define sq(x) sq_fn(x)\n#else\n#define sq(x) ((x) * (x))\n#endif\n";
        // A default value leaves FAST defined in every build.
        for default in [
            "#ifndef FAST\n#define FAST 1\n#endif\n",
            "#if !defined(FAST)\n#define FAST\n#endif\n",
            "#if ! defined FAST /* default */\n#define FAST 1\n#endif\n",
            "#ifndef FAST\n#define FAST 1\n#endif\n#ifndef FAST\n#define FAST 2\n#endif\n",
            "#ifdef WIN\n#define FAST 1\n#endif\n#ifndef FAST\n#define FAST 1\n#endif\n",
            "#define FAST 2\n#ifndef FAST\n#define FAST 1\n#endif\n",
            // In the `#else` of `#if 0`, which every build compiles.
            "#if 0\n#define OLD 1\n#else\n#ifndef FAST\n#define FAST 1\n#endif\n#endif\n",
            // Undefined only to be defined again.
            "#ifndef FAST\n#define FAST 1\n#endif\n#ifdef WIN\n#undef FAST\n#define FAST 2\n#endif\n",
        ] {
            assert_eq!(
                bodies(&format!("{default}{arms}")),
                ["sq_fn(x)"],
                "{default}"
            );
        }
        // The same inside the file's include guard.
        let guarded = format!(
            "#ifndef SQ_H\n#define SQ_H\n#ifndef FAST\n#define FAST 1\n#endif\n{arms}#endif\n"
        );
        assert_eq!(bodies(&guarded), ["sq_fn(x)"]);
        // Not a default: some build still lacks FAST, so both arms stay.
        for build_dependent in [
            "#if !defined(FAST) && !defined(SLOW)\n#define FAST 1\n#endif\n",
            "#ifdef WIN\n#ifndef FAST\n#define FAST 1\n#endif\n#endif\n",
            "#ifndef FAST\n#define FAST 1\n#endif\n#ifdef WIN\n#undef FAST\n#endif\n",
            "#ifndef FAST\nint f(int);\n#else\n#define FAST 1\n#endif\n",
            "#ifndef FAST\n#ifdef WIN\n#define FAST 1\n#endif\n#endif\n",
            "#if 1\n#else\n#ifndef FAST\n#define FAST 1\n#endif\n#endif\n",
            "#ifndef FAST\n#define FAST 1\n#endif\n#ifdef WIN\n#undef FAST\n\
             #ifdef WIN_FAST\n#define FAST 2\n#endif\n#endif\n",
        ] {
            assert_eq!(
                bodies(&format!("{build_dependent}{arms}")),
                ["((x) * (x))", "sq_fn(x)"],
                "{build_dependent}"
            );
        }
    }

    #[test]
    fn a_comment_opener_inside_a_literal_does_not_cut_the_body() {
        let src = "#define SHOW(p) show(\"http://example.org\", #p) // note\n\
                   #define SEP(x) f('/', x) /* a */ + 1\n\
                   #define ESC(x) g(\"\\\"//\", x)\n";
        let arms = collect_function_macro_arms(src);
        assert_eq!(arms["SHOW"][0].body, "show(\"http://example.org\", #p)");
        assert_eq!(arms["SEP"][0].body, "f('/', x)   + 1");
        assert_eq!(arms["ESC"][0].body, "g(\"\\\"//\", x)");
    }

    #[test]
    fn an_arm_no_definition_of_which_compiles_with_the_call_is_not_reachable() {
        let header = "#ifndef OPT_H\n#define OPT_H\n\
                      #ifdef OMIT_GET\n#define get_opt(X) ((void*)0)\n\
                      #else\n#define get_opt(X) get_opt_fn(X)\n#endif\n#endif\n";
        let mut project = HashMap::new();
        merge_function_macro_arms(&mut project, conditioned(header), "/p/opt.h");
        // The include guard is no condition.
        assert_eq!(
            project["get_opt"][0].conditions,
            [vec![("OMIT_GET".to_string(), true)]]
        );
        let bodies = |admits: Admits| -> Vec<String> {
            reachable_arms_admitted(&project, "get_opt", None, admits)
                .into_iter()
                .map(|a| a.body)
                .collect()
        };
        // A call inside `#ifndef OMIT_GET` compiles only where it is undefined.
        let caller = "#ifndef OMIT_GET\nvoid g(int i) { get_opt(i++); }\n#endif\n";
        let under =
            |c: &[(String, bool)]| crate::analyze::dead_regions::line_compiles_under(caller, 2, c);
        assert_eq!(bodies(&under), ["get_opt_fn(X)"]);
        // A call under no condition meets both.
        assert_eq!(bodies(&|_| true).len(), 2);
        // Where no arm compiles with the call, no definition is in force.
        assert!(bodies(&|_| false).is_empty());
    }

    #[test]
    fn reachable_arms_are_the_ones_the_include_closure_defines() {
        let mut project = HashMap::new();
        merge_function_macro_arms(
            &mut project,
            conditioned("#define SQ(x) ((x) * (x))\n"),
            "/p/math_util.h",
        );
        merge_function_macro_arms(
            &mut project,
            conditioned("#define SQ(x) square(x)\n"),
            "/p/shapes.h",
        );
        let bodies = |r: Option<&IncludeClosure>| -> Vec<String> {
            reachable_arms(&project, "SQ", r)
                .into_iter()
                .map(|a| a.body)
                .collect()
        };
        let closure = |files: &[&str], unresolved: &[&str]| IncludeClosure {
            files: files.iter().map(|f| f.to_string()).collect(),
            unresolved: unresolved.iter().map(|f| f.to_string()).collect(),
            any: false,
        };
        let shapes = closure(&["/p/main.c", "/p/shapes.h"], &[]);
        assert_eq!(bodies(Some(&shapes)), ["square(x)"]);
        // An include that resolved to nothing may be the header that makes
        // the other definition; a spelling only some other path ends with
        // may not.
        let partial = closure(&["/p/main.c", "/p/shapes.h"], &["math_util.h"]);
        assert_eq!(bodies(Some(&partial)).len(), 2);
        let elsewhere = closure(&["/p/main.c", "/p/shapes.h"], &["util.h"]);
        assert_eq!(bodies(Some(&elsewhere)), ["square(x)"]);
        // A computed include may be any header.
        let computed = IncludeClosure {
            any: true,
            ..closure(&["/p/main.c", "/p/shapes.h"], &[])
        };
        assert_eq!(bodies(Some(&computed)).len(), 2);
        // A closure with no definition of the name, or none at all: every arm.
        let neither = closure(&["/p/main.c"], &[]);
        assert_eq!(bodies(Some(&neither)).len(), 2);
        assert_eq!(bodies(None).len(), 2);
    }

    #[test]
    fn operand_params_are_the_stringized_and_pasted_ones() {
        let src = "#define str(s) #s\n\
                   #define JOIN(x, y) x ## y\n\
                   #define FIELD(p, n, t) t p##_##n\n\
                   #define LOG(fmt, ...) log_(#fmt, __VA_ARGS__)\n\
                   #define ARGS(...) f(#__VA_ARGS__)\n\
                   #define QUOTED(x) \"#x\" (x)\n\
                   #define PLAIN(x) (x)\n\
                   #ifdef A\n\
                   #define TWO(a, b) a\n\
                   #else\n\
                   #define TWO(a, b) #b\n\
                   #endif\n\
                   #define CHECK(e) ((e) ? (void)0 : fail(#e, __FILE__))\n\
                   #define NAMED(v, s) case v: return #v; case s: return #s\n\
                   #define HALF(a, b) (a) + (b ## _n)\n\
                   #define VA(fmt, ...) f(#__VA_ARGS__, __VA_ARGS__)\n\
                   #define GNU(fmt, ...) g(fmt, ##__VA_ARGS__)\n\
                   #define GNU_NAMED(fmt, args...) g(#fmt, ## args)\n\
                   #define COMMA_FIXED(a, b) f(a, ## b)\n\
                   #define HEXED(x10) (0x10 + #x10)\n\
                   #define URL(p) f(\"http://host\", #p)\n\
                   #ifdef B\n\
                   #define ARM(call) ((call) < 0)\n\
                   #else\n\
                   #define ARM(call) (workaround_ ## call)\n\
                   #endif\n";
        let mut out = HashMap::new();
        collect_macro_operand_params(src, &mut out);
        let get = |name: &str| out.get(name).map(|p| (p.indices.clone(), p.variadic_at));
        assert_eq!(get("str"), Some((vec![0], None)));
        assert_eq!(get("JOIN"), Some((vec![0, 1], None)));
        assert_eq!(get("FIELD"), Some((vec![0, 1], None)));
        assert_eq!(get("LOG"), Some((vec![0], Some(1))));
        assert_eq!(get("ARGS"), Some((vec![0], Some(0))));
        assert_eq!(get("TWO"), Some((vec![1], None)));
        assert_eq!(get("QUOTED"), None);
        assert_eq!(get("PLAIN"), None);
        // A parameter the same definition also evaluates is expanded there.
        assert_eq!(get("CHECK"), None);
        assert_eq!(get("NAMED"), None);
        assert_eq!(get("HALF"), Some((vec![1], None)));
        assert_eq!(get("VA"), None);
        // GNU's `, ##` before the variable arguments pastes nothing.
        assert_eq!(get("GNU"), None);
        assert_eq!(get("GNU_NAMED"), Some((vec![0], Some(1))));
        // ...but only before the variadic parameter.
        assert_eq!(get("COMMA_FIXED"), Some((vec![1], None)));
        // A number's suffix is not a parameter, and `//` in a string is
        // not a comment.
        assert_eq!(get("HEXED"), Some((vec![0], None)));
        assert_eq!(get("URL"), Some((vec![0], None)));
        // Decided per definition: the pasting branch alone makes it one.
        assert_eq!(get("ARM"), Some((vec![0], None)));
        let args = out["ARGS"].clone();
        assert!(args.covers_argument(0) && args.covers_argument(3));
    }

    #[test]
    fn function_macro_names_cover_every_branch_and_shape() {
        let src = "#ifdef A\n\
                   #define one(x) (x)\n\
                   #else\n\
                   #define one(x) ((x) + 0)\n\
                   #endif\n\
                   #define LOG(fmt, ...) printf(fmt, __VA_ARGS__)\n\
                   #define CAT(a, b) a##b\n\
                   #define OBJECT (1)\n\
                   #define SPLIT(a, \\\n    b) ((a) + (b))\n\
                   int FOO(int);\n";
        let mut names = HashSet::new();
        collect_function_macro_names(src, &mut names);
        let mut names: Vec<_> = names.into_iter().collect();
        names.sort();
        assert_eq!(names, ["CAT", "LOG", "SPLIT", "one"]);

        let project: HashSet<String> = ["HEADER_MACRO".to_string()].into();
        let scope = FunctionMacroNames::new(src, &project);
        assert!(scope.contains("one") && scope.contains("HEADER_MACRO"));
        assert!(!scope.contains("FOO") && !scope.contains("OBJECT"));
    }
    use crate::parser::CParser;

    fn table(src: &str) -> HashMap<String, FunctionMacro> {
        let mut p = CParser::new().unwrap();
        let (tree, src) = p.parse_source(src).unwrap();
        collect_function_macros(&tree.root_node(), &src)
    }

    #[test]
    fn writes_param_indices_sees_compound_assignment_and_increment() {
        // pure-ftpd alt_arc4random.c: A and C are only ever
        // read-modify-written; B and D get a plain assignment as well.
        let t = table(concat!(
            "#define ROTL32(x, b) (uint32_t)(((x) << (b)) | ((x) >> (32 - (b))))\n",
            "#define CHACHA20_QUARTERROUND(A, B, C, D) \\\n",
            "    A += B;                               \\\n",
            "    D = ROTL32(D ^ A, 16);                \\\n",
            "    C += D;                               \\\n",
            "    B = ROTL32(B ^ C, 12)\n",
            "#define BUMP(n) ((n)++)\n",
            "#define PRE(n) (--n)\n",
            "#define READS(n) ((n) + 1)\n",
        ));
        assert_eq!(
            macro_writes_param_indices(&t, "CHACHA20_QUARTERROUND", Live::All),
            vec![0, 1, 2, 3]
        );
        assert_eq!(macro_writes_param_indices(&t, "BUMP", Live::All), vec![0]);
        assert_eq!(macro_writes_param_indices(&t, "PRE", Live::All), vec![0]);
        assert!(macro_writes_param_indices(&t, "READS", Live::All).is_empty());
        // `*(p) += 1` writes THROUGH p (writes_through_pointer's business), and
        // must not be reported as a whole-object compound write of p itself.
        assert!(!is_compound_assignment_target("(*(p) += 1)", "p"));
        // The output-argument predicate must stay strict: a compound
        // assignment reads its target first.
        assert_eq!(
            macro_output_param_indices(&t, "CHACHA20_QUARTERROUND", Live::All),
            vec![1, 3]
        );
    }

    #[test]
    fn collects_simple_function_macro() {
        let t = table("#define MIN(x,y) (((x) < (y)) ? (x) : (y))\n");
        let m = t.get("MIN").expect("MIN collected");
        assert_eq!(m.params, vec!["x", "y"]);
        assert!(m.body.contains("(x) < (y)"));
    }

    #[test]
    fn skips_stringize_and_paste() {
        let t = table("#define STR(x) #x\n#define CAT(a,b) a##b\n#define OK(a) ((a)+1)\n");
        assert!(!t.contains_key("STR"));
        assert!(!t.contains_key("CAT"));
        assert!(t.contains_key("OK"));
    }

    #[test]
    fn skips_variadic() {
        let t = table("#define LOG(fmt, ...) printf(fmt, __VA_ARGS__)\n");
        assert!(!t.contains_key("LOG"));
    }

    #[test]
    fn expands_simple() {
        let t = table("#define MIN(x,y) (((x) < (y)) ? (x) : (y))\n");
        let out = expand_invocation(&t, "MIN", &["a".into(), "b+1".into()]).unwrap();
        assert_eq!(out, "(((a) < (b+1)) ? (a) : (b+1))");
    }

    #[test]
    fn expands_deref_macro() {
        let t = table("#define ORIGVFS(p) ((sqlite3_vfs*)((p)->pAppData))\n");
        let out = expand_invocation(&t, "ORIGVFS", &["pFile".into()]).unwrap();
        assert_eq!(out, "((sqlite3_vfs*)((pFile)->pAppData))");
    }

    #[test]
    fn arity_mismatch_returns_none() {
        let t = table("#define MIN(x,y) ((x)<(y)?(x):(y))\n");
        assert!(expand_invocation(&t, "MIN", &["a".into()]).is_none());
    }

    #[test]
    fn does_not_substitute_inside_string() {
        let t = table("#define TAG(x) \"x is here\" x\n");
        // The "x" inside the string literal must not be replaced.
        let out = expand_invocation(&t, "TAG", &["v".into()]).unwrap();
        assert_eq!(out, "\"x is here\" v");
    }

    #[test]
    fn recursive_rescan_nested_macro() {
        let t = table("#define SQUARE(z) ((z)*(z))\n#define DIST(a) SQUARE(a)\n");
        let out = expand_invocation(&t, "DIST", &["n+1".into()]).unwrap();
        assert_eq!(out, "((n+1)*(n+1))");
    }

    #[test]
    fn self_reference_does_not_loop() {
        // `#define A(x) A(x)` must not infinitely recurse; the inner A is left
        // unexpanded once A is active.
        let t = table("#define A(x) A((x)+1)\n");
        let out = expand_invocation(&t, "A", &["v".into()]).unwrap();
        assert_eq!(out, "A((v)+1)");
    }

    #[test]
    fn nested_call_args_with_commas() {
        let t = table("#define ADD(a,b) ((a)+(b))\n#define ID(x) (x)\n");
        // ID(ADD(1,2)) — the comma is inside a nested call, one arg to ID.
        let out = expand_invocation(&t, "ID", &["ADD(1,2)".into()]).unwrap();
        assert_eq!(out, "(((1)+(2)))");
    }

    // ── Textual error-correcting collector ──────────────────────────────────

    #[test]
    fn textual_collects_function_like() {
        let t = collect_function_macros_textual(
            "#define curlx_free(ptr) curl_dbg_free(ptr, __LINE__, __FILE__)\n",
        );
        let m = t.get("curlx_free").expect("curlx_free collected");
        assert_eq!(m.params, vec!["ptr"]);
        assert_eq!(m.body, "curl_dbg_free(ptr, __LINE__, __FILE__)");
    }

    #[test]
    fn textual_skips_object_like() {
        // Space before '(' → object-like alias, not a function-like macro.
        let t = collect_function_macros_textual("#define curlx_free Curl_cfree\n");
        assert!(!t.contains_key("curlx_free"));
        let t2 = collect_function_macros_textual("#define PAREN (1 + 2)\n");
        assert!(!t2.contains_key("PAREN"));
    }

    #[test]
    fn textual_skips_variadic_and_paste() {
        let t = collect_function_macros_textual(
            "#define LOG(fmt, ...) printf(fmt, __VA_ARGS__)\n#define CAT(a,b) a##b\n",
        );
        assert!(!t.contains_key("LOG"));
        assert!(!t.contains_key("CAT"));
    }

    #[test]
    fn textual_joins_continuation() {
        let t = collect_function_macros_textual(
            "#define curlx_calloc(nbelem, size) \\\n  curl_dbg_calloc(nbelem, size, __LINE__, __FILE__)\n",
        );
        let m = t
            .get("curlx_calloc")
            .expect("collected across continuation");
        assert_eq!(m.params, vec!["nbelem", "size"]);
        assert!(m.body.contains("curl_dbg_calloc(nbelem, size"));
    }

    #[test]
    fn textual_strips_comments() {
        let t = collect_function_macros_textual("#define WRAP(x) real(x) /* trailing */\n");
        assert_eq!(t.get("WRAP").unwrap().body, "real(x)");
    }

    #[test]
    fn textual_indented_define_with_space_after_hash() {
        let t = collect_function_macros_textual("  #  define INDENT(x) ((x)+1)\n");
        assert!(t.contains_key("INDENT"));
    }

    #[test]
    fn does_not_match_defined_operator() {
        let t = collect_function_macros_textual("#if defined(FOO)\n#endif\n");
        assert!(t.is_empty());
    }

    // ── Macro output-parameter detection ────────────────────────────────────

    #[test]
    fn output_param_simple_assignment() {
        // The first parameter is assigned; the others are only read.
        let t = table("#define SAVE(out, a, b) do { (out) = (a) + (b); } while(0)\n");
        assert_eq!(macro_output_param_indices(&t, "SAVE", Live::All), vec![0]);
    }

    #[test]
    fn output_param_cf_data_save_shape() {
        // curl's CF_DATA_SAVE pattern (with the nested CF_CTX_CALL_DATA macro
        // resolving through the table). save (arg 0) is assigned; cf/data are read.
        let t = table(
            "#define CF_CTX_CALL_DATA(cf) ((cf)->ctx->call_data)\n\
             #define CF_DATA_SAVE(save, cf, data) do { (save) = CF_CTX_CALL_DATA(cf); CF_CTX_CALL_DATA(cf).data = (data); } while(0)\n",
        );
        assert_eq!(
            macro_output_param_indices(&t, "CF_DATA_SAVE", Live::All),
            vec![0]
        );
    }

    #[test]
    fn output_param_excludes_field_and_deref_writes() {
        // Field write (p->f =), element write (p[i] =), and deref write (*p =)
        // all READ the pointer first — they are not whole-object outputs.
        let t = table(
            "#define FW(p) do { (p)->f = 1; } while(0)\n\
             #define EW(p) do { (p)[0] = 1; } while(0)\n\
             #define DW(p) do { *(p) = 1; } while(0)\n",
        );
        assert!(macro_output_param_indices(&t, "FW", Live::All).is_empty());
        assert!(macro_output_param_indices(&t, "EW", Live::All).is_empty());
        assert!(macro_output_param_indices(&t, "DW", Live::All).is_empty());
    }

    #[test]
    fn output_param_excludes_compound_and_comparison() {
        // `+=` reads first; `==` is a comparison, not an assignment.
        let t = table(
            "#define ADDEQ(x, y) do { (x) += (y); } while(0)\n\
             #define CMP(x, y) ((x) == (y))\n",
        );
        assert!(macro_output_param_indices(&t, "ADDEQ", Live::All).is_empty());
        assert!(macro_output_param_indices(&t, "CMP", Live::All).is_empty());
    }

    #[test]
    fn output_param_multiple_outputs() {
        let t = table("#define BOTH(a, b, c) do { a = 1; b = 2; (void)c; } while(0)\n");
        assert_eq!(
            macro_output_param_indices(&t, "BOTH", Live::All),
            vec![0, 1]
        );
    }

    #[test]
    fn output_param_unknown_macro_is_empty() {
        let t = table("#define X(a) (a)\n");
        assert!(macro_output_param_indices(&t, "NOPE", Live::All).is_empty());
    }

    // ── Macro write-through-pointer detection (EXP34-C/ARR00-C) ────────────

    #[test]
    fn writes_param_includes_field_and_deref_and_subscript() {
        // Unlike macro_output_param_indices, these ARE reported: writing
        // through the pointer proves it's non-null / in-bounds.
        let t = table(
            "#define FW(p) do { (p)->f = 1; } while(0)\n\
             #define EW(p) do { (p)[0] = 1; } while(0)\n\
             #define DW(p) do { *(p) = 1; } while(0)\n",
        );
        assert_eq!(macro_writes_param_indices(&t, "FW", Live::All), vec![0]);
        assert_eq!(macro_writes_param_indices(&t, "EW", Live::All), vec![0]);
        assert_eq!(macro_writes_param_indices(&t, "DW", Live::All), vec![0]);
    }

    #[test]
    fn writes_param_still_includes_whole_object_assignment() {
        let t = table("#define SAVE(out, a, b) do { (out) = (a) + (b); } while(0)\n");
        assert_eq!(macro_writes_param_indices(&t, "SAVE", Live::All), vec![0]);
    }

    #[test]
    fn writes_param_fts3_getvarint32_shape() {
        // sqlite's fts3GetVarint32(p, piVal): *piVal = *(u8*)(p) -- a deref
        // write to the second (output) parameter.
        let t = table("#define fts3GetVarint32(p, piVal) (*(piVal) = *(unsigned char*)(p))\n");
        assert_eq!(
            macro_writes_param_indices(&t, "fts3GetVarint32", Live::All),
            vec![1]
        );
    }

    #[test]
    fn writes_param_excludes_read_only_and_comparison() {
        let t = table(
            "#define READ(p) ((p)->f)\n\
             #define CMP(p) ((p)->f == 1)\n",
        );
        assert!(macro_writes_param_indices(&t, "READ", Live::All).is_empty());
        assert!(macro_writes_param_indices(&t, "CMP", Live::All).is_empty());
    }

    #[test]
    fn writes_param_unknown_macro_is_empty() {
        let t = table("#define X(a) (a)\n");
        assert!(macro_writes_param_indices(&t, "NOPE", Live::All).is_empty());
    }

    // ── Free-and-null (safe-free) macro detection ───────────────────────────

    #[test]
    fn nulls_param_curl_safefree_shape() {
        // curl Curl_safefree expands free(ptr) then (ptr)=NULL through the
        // nested curlx_free wrapper.
        let t = table(
            "#define curlx_free(p) free(p)\n\
             #define Curl_safefree(ptr) do { curlx_free(ptr); (ptr) = NULL; } while(0)\n",
        );
        assert_eq!(
            macro_nulls_param_indices(&t, "Curl_safefree", Live::All),
            vec![0]
        );
    }

    #[test]
    fn a_free_in_any_live_definition_is_a_free() {
        // The first arm is a no-op, so first-wins said nothing is freed.
        let t = table(concat!(
            "#ifdef NO_OWNERSHIP\n",
            "#define RELEASE(p) ((void)(p))\n",
            "#else\n",
            "#define RELEASE(p) free(p)\n",
            "#endif\n",
        ));
        assert_eq!(macro_frees_param_indices(&t, "RELEASE", Live::Any), vec![0]);
        assert!(macro_frees_param_indices(&t, "RELEASE", Live::All).is_empty());
        assert_eq!(
            macro_param_indices_released_by(&t, "RELEASE", |c| c == "free", Live::Any),
            vec![0]
        );
    }

    #[test]
    fn a_null_holds_only_when_every_live_definition_nulls() {
        let t = table(concat!(
            "#ifdef TRACK\n",
            "#define SAFE_FREE(x) do { free(x); (x) = NULL; } while(0)\n",
            "#else\n",
            "#define SAFE_FREE(x) free(x)\n",
            "#endif\n",
        ));
        assert!(macro_nulls_param_indices(&t, "SAFE_FREE", Live::All).is_empty());
        assert_eq!(
            macro_frees_param_indices(&t, "SAFE_FREE", Live::All),
            vec![0]
        );
        assert_eq!(
            macro_nulls_param_indices(&t, "SAFE_FREE", Live::Any),
            vec![0]
        );
        let both = table(concat!(
            "#ifdef TRACK\n",
            "#define SAFE_FREE(x) do { trace(x); free(x); (x) = NULL; } while(0)\n",
            "#else\n",
            "#define SAFE_FREE(x) do { free(x); (x) = NULL; } while(0)\n",
            "#endif\n",
        ));
        assert_eq!(
            macro_nulls_param_indices(&both, "SAFE_FREE", Live::All),
            vec![0]
        );
    }

    #[test]
    fn a_constant_false_header_that_drops_the_argument_does_not_undo_a_write() {
        // hostap's for_each_mld_link: a list walk that assigns `partner`
        // with CONFIG_IEEE80211BE, `if (false)` without it.
        let t = table(concat!(
            "#ifdef CONFIG_IEEE80211BE\n",
            "#define for_each_link(partner, self) for ((partner) = (self)->first; (partner); (partner) = (partner)->next)\n",
            "#else\n",
            "#define for_each_link(partner, self) if (0)\n",
            "#endif\n",
        ));
        assert_eq!(
            macro_output_param_indices(&t, "for_each_link", Live::All),
            vec![0]
        );
        // A definition that only drops the argument leaves it unwritten
        // for what follows: no output every build agrees on.
        let drops = table(concat!(
            "#ifdef X\n",
            "#define GET(v) ((v) = f())\n",
            "#else\n",
            "#define GET(v) 0\n",
            "#endif\n",
        ));
        assert!(macro_output_param_indices(&drops, "GET", Live::All).is_empty());
        // A definition that reads the argument instead still undoes it.
        let reads = table(concat!(
            "#ifdef FAST\n",
            "#define FETCH(out, v) ((out) = (v))\n",
            "#else\n",
            "#define FETCH(out, v) log_value((out), (v))\n",
            "#endif\n",
        ));
        assert!(macro_output_param_indices(&reads, "FETCH", Live::All).is_empty());
    }

    #[test]
    fn a_fact_through_a_nested_macro_with_two_definitions_holds_in_one_build_only() {
        let t = table(concat!(
            "#ifdef X\n",
            "#define INNER(v) ((v) = 1)\n",
            "#else\n",
            "#define INNER(v) log_value(v)\n",
            "#endif\n",
            "#define OUTER(v) INNER(v)\n",
        ));
        assert!(macro_output_param_indices(&t, "OUTER", Live::All).is_empty());
        assert!(macro_writes_param_indices(&t, "OUTER", Live::All).is_empty());
        // Accusing consumers keep what the expanded build shows.
        assert_eq!(macro_output_param_indices(&t, "OUTER", Live::Any), vec![0]);

        // A write the outer body makes itself holds in every build of a
        // nested macro, even one the argument is passed to (curl's
        // CF_DATA_SAVE and its DEBUGASSERT).
        let save = table(concat!(
            "#ifdef DEBUGBUILD\n",
            "#define CHECK(x) assert(x)\n",
            "#else\n",
            "#define CHECK(x) do {} while(0)\n",
            "#endif\n",
            "#define SAVE(s, c) do { (s) = (c); CHECK((s).depth > 0); } while(0)\n",
        ));
        assert_eq!(
            macro_output_param_indices(&save, "SAVE", Live::All),
            vec![0]
        );
        // So it does when a nested macro has a definition the expander
        // cannot read.
        let unreadable = table(concat!(
            "#ifdef DEBUGBUILD\n",
            "#define CHECK(x, ...) assert(x)\n",
            "#else\n",
            "#define CHECK(x) do {} while(0)\n",
            "#endif\n",
            "#define SAVE(s, c) do { (s) = (c); CHECK((s).depth > 0); } while(0)\n",
        ));
        assert_eq!(
            macro_output_param_indices(&unreadable, "SAVE", Live::All),
            vec![0]
        );
    }

    #[test]
    fn an_argument_one_build_drops_and_the_other_writes_is_untouched() {
        let none = HashSet::new();
        let drops = table(concat!(
            "#ifdef X\n",
            "#define GET(v) ((v) = f())\n",
            "#else\n",
            "#define GET(v) 0\n",
            "#endif\n",
        ));
        assert_eq!(macro_untouched_param_indices(&drops, "GET", &none), vec![0]);
        // One definition, and it drops the argument.
        let only = table("#define IGNORE(v) 0\n");
        assert_eq!(
            macro_untouched_param_indices(&only, "IGNORE", &none),
            vec![0]
        );
        // A build that reads the argument keeps the invocation a read.
        let reads = table(concat!(
            "#ifdef X\n",
            "#define LOG(v) log_value(v)\n",
            "#else\n",
            "#define LOG(v) 0\n",
            "#endif\n",
        ));
        assert!(macro_untouched_param_indices(&reads, "LOG", &none).is_empty());
        // Every build writes it: an output, not untouched.
        let writes = table("#define SET(v) ((v) = 1)\n");
        assert!(macro_untouched_param_indices(&writes, "SET", &none).is_empty());
        // A build the expander cannot read proves nothing.
        let unreadable = table(concat!(
            "#ifdef X\n",
            "#define GET2(v) v##_tmp\n",
            "#else\n",
            "#define GET2(v) 0\n",
            "#endif\n",
        ));
        assert!(macro_untouched_param_indices(&unreadable, "GET2", &none).is_empty());
        // A build that reads the argument before assigning it reads it.
        let bumps = table(concat!(
            "#ifdef X\n",
            "#define BUMP(v) ((v) = g(v))\n",
            "#else\n",
            "#define BUMP(v) 0\n",
            "#endif\n",
        ));
        assert!(macro_untouched_param_indices(&bumps, "BUMP", &none).is_empty());
        // A name some build does not define may be a function that reads it.
        let conditional = HashSet::from(["IGNORE".to_string()]);
        assert!(macro_untouched_param_indices(&only, "IGNORE", &conditional).is_empty());
        // Expanding through a macro with two definitions sees only the first.
        let nested = table(concat!(
            "#ifdef X\n",
            "#define INNER(v) 0\n",
            "#else\n",
            "#define INNER(v) log_value(v)\n",
            "#endif\n",
            "#define OUTER(v) INNER(v)\n",
        ));
        assert!(macro_untouched_param_indices(&nested, "OUTER", &none).is_empty());
        // Passing it to a macro some build leaves undefined is a read there.
        let through = table(concat!(
            "#define LOGV(v) 0\n",
            "#define OUTER2(v) LOGV(v)\n",
            "#define OUTER3(v, w) LOGV(w)\n",
        ));
        let logv = HashSet::from(["LOGV".to_string()]);
        assert!(macro_untouched_param_indices(&through, "OUTER2", &logv).is_empty());
        assert_eq!(
            macro_untouched_param_indices(&through, "OUTER3", &logv),
            vec![0]
        );
    }

    #[test]
    fn an_unreadable_definition_proves_no_write_and_adds_no_free() {
        let t = table(concat!(
            "#ifdef PASTE\n",
            "#define SET(out, v) out##_tmp = (v)\n",
            "#else\n",
            "#define SET(out, v) ((out) = (v))\n",
            "#endif\n",
        ));
        assert!(macro_output_param_indices(&t, "SET", Live::All).is_empty());
        assert!(macro_writes_param_indices(&t, "SET", Live::All).is_empty());
        let frees = table(concat!(
            "#ifdef VARIADIC\n",
            "#define DROP(p, ...) free(p)\n",
            "#else\n",
            "#define DROP(p) free(p)\n",
            "#endif\n",
        ));
        assert_eq!(
            macro_frees_param_indices(&frees, "DROP", Live::Any),
            vec![0]
        );
        assert!(macro_frees_param_indices(&frees, "DROP", Live::All).is_empty());
    }

    #[test]
    fn an_object_like_definition_in_another_arm_is_the_call_it_renames() {
        // In the #else build `SAFE_FREE(p)` is `my_safe_free(p)`, which
        // nulls nothing, so the null holds in one build only.
        let t = table(concat!(
            "#ifdef TRACK\n",
            "#define SAFE_FREE(x) do { free(x); (x) = NULL; } while(0)\n",
            "#else\n",
            "#define SAFE_FREE my_safe_free\n",
            "#endif\n",
        ));
        assert_eq!(
            t["SAFE_FREE"].alternatives[1]
                .as_ref()
                .map(|m| m.body.as_str()),
            Some("my_safe_free(__renamed_arg0__)")
        );
        assert!(macro_nulls_param_indices(&t, "SAFE_FREE", Live::All).is_empty());
        assert_eq!(
            macro_nulls_param_indices(&t, "SAFE_FREE", Live::Any),
            vec![0]
        );
        // A body that is not one identifier is still unreadable.
        let t = table(concat!(
            "#ifdef TRACK\n",
            "#define RELEASE(x) free(x)\n",
            "#else\n",
            "#define RELEASE (void)\n",
            "#endif\n",
        ));
        assert!(t["RELEASE"].alternatives[1].is_none());
    }

    #[test]
    fn a_free_through_renaming_arms_holds_in_every_build() {
        // curl's shape: `Curl_safefree` frees through `curlx_free`, a
        // function-like macro in the debug build and a rename of a
        // deallocator in each of the others.
        let t = table(concat!(
            "#ifdef DEBUGBUILD\n",
            "#define curlx_free(ptr) curl_dbg_free(ptr, __LINE__, __FILE__)\n",
            "#else\n",
            "#ifdef BUILDING_LIBCURL\n",
            "#define curlx_free Curl_cfree\n",
            "#else\n",
            "#define curlx_free free\n",
            "#endif\n",
            "#endif\n",
            "#define Curl_safefree(ptr) do { curlx_free(ptr); (ptr) = NULL; } while(0)\n",
        ));
        let frees = |callee: &str, k: usize| {
            k == 0 && matches!(callee, "curl_dbg_free" | "Curl_cfree" | "free")
        };
        assert_eq!(
            macro_param_indices_released_at(&t, "Curl_safefree", frees, Live::All),
            vec![0]
        );
        let no_cfree =
            |callee: &str, k: usize| k == 0 && matches!(callee, "curl_dbg_free" | "free");
        assert!(
            macro_param_indices_released_at(&t, "Curl_safefree", no_cfree, Live::All).is_empty()
        );
    }

    #[test]
    fn a_platform_dead_definition_is_not_an_alternative() {
        // `_WIN32` is dead under the default profile, so only the POSIX
        // body is live and its null stands.
        let t = table(concat!(
            "#ifdef _WIN32\n",
            "#define SAFE_FREE(x) free(x)\n",
            "#else\n",
            "#define SAFE_FREE(x) do { free(x); (x) = NULL; } while(0)\n",
            "#endif\n",
        ));
        assert!(t["SAFE_FREE"].alternatives.is_empty());
        assert_eq!(
            macro_nulls_param_indices(&t, "SAFE_FREE", Live::All),
            vec![0]
        );
    }

    #[test]
    fn absorbing_another_files_definition_is_order_independent() {
        let m = |params: &[&str], body: &str| FunctionMacro {
            params: params.iter().map(|p| p.to_string()).collect(),
            body: body.to_string(),
            alternatives: Vec::new(),
        };
        let nulls = m(&["x"], "do { free(x); (x) = NULL; } while(0)");
        let frees = m(&["x"], "free(x)");
        let mut a = nulls.clone();
        a.absorb(frees.clone());
        let mut b = frees.clone();
        b.absorb(nulls.clone());
        for merged in [a, b] {
            let t: HashMap<String, FunctionMacro> = [("F".to_string(), merged)].into();
            assert!(macro_nulls_param_indices(&t, "F", Live::All).is_empty());
            assert_eq!(macro_frees_param_indices(&t, "F", Live::Any), vec![0]);
        }
        let mut same = frees.clone();
        same.absorb(m(&["y"], "free(y)"));
        assert!(same.alternatives.is_empty());
    }

    #[test]
    fn nulls_param_zero_literal() {
        let t = table("#define SAFE_FREE(x) do { free(x); (x) = 0; } while(0)\n");
        assert_eq!(
            macro_nulls_param_indices(&t, "SAFE_FREE", Live::All),
            vec![0]
        );
    }

    #[test]
    fn nulls_param_excludes_plain_free_no_null() {
        // A free wrapper that does NOT null its arg must not be reported.
        let t = table("#define just_free(p) free(p)\n");
        assert!(macro_nulls_param_indices(&t, "just_free", Live::All).is_empty());
    }

    #[test]
    fn nulls_param_excludes_nonzero_and_field_assign() {
        // RHS is not the null constant; and a field write is not whole-object.
        let t = table(
            "#define SETONE(x) do { (x) = 1; } while(0)\n\
             #define CLEARF(p) do { (p)->next = NULL; } while(0)\n",
        );
        assert!(macro_nulls_param_indices(&t, "SETONE", Live::All).is_empty());
        assert!(macro_nulls_param_indices(&t, "CLEARF", Live::All).is_empty());
    }

    #[test]
    fn nulls_param_only_nulled_arg() {
        // Frees a, nulls b — only b is the nulled param.
        let t = table("#define FN(a, b) do { free(a); (b) = NULL; } while(0)\n");
        assert_eq!(macro_nulls_param_indices(&t, "FN", Live::All), vec![1]);
    }

    #[test]
    fn only_nulls_param_needs_the_whole_expansion_to_be_the_assignment() {
        let t = table(
            "#define CLEAR(x) ((x) = NULL)\n\
             #define CLR2(x) CLEAR(x)\n\
             #define SETB(q, p) do { (p) = 0; } while (0)\n\
             #define VOIDZ(x) { x = ((void *)0); }\n\
             #define MAYBE(x) if (f) x = NULL\n\
             #define PICK(x) (f ? (x) = NULL : 0)\n\
             #define BOTH(x) (f && ((x) = NULL))\n\
             #define EITHER(x) (f || ((x) = NULL))\n\
             #define DO_IF(x) do { if (f) (x) = NULL; } while (0)\n\
             #define USE_CLR(x) (puts(x), (x) = NULL)\n\
             #define TWICE(x) do { (x) = NULL; (x) = NULL; } while (0)\n\
             #define SELF(x) ((x) = (x))\n\
             #define EQ(x) ((x) == NULL)\n\
             #define ONE(x) ((x) = 1)\n\
             #define FIELD(x) ((x)->next = NULL)\n\
             #define CHAIN(a, b) ((a) = (b) = NULL)\n",
        );
        let only = |name: &str| macro_only_nulls_param_indices(&t, name, Live::All);
        assert_eq!(only("CLEAR"), vec![0]);
        assert_eq!(only("CLR2"), vec![0]);
        assert_eq!(only("SETB"), vec![1]);
        assert_eq!(only("VOIDZ"), vec![0]);
        for name in [
            "MAYBE", "PICK", "BOTH", "EITHER", "DO_IF", "USE_CLR", "TWICE", "SELF", "EQ", "ONE",
            "FIELD", "CHAIN",
        ] {
            assert!(
                only(name).is_empty(),
                "{name} must not read as a sole null assignment"
            );
        }
    }

    #[test]
    fn only_nulls_param_needs_every_live_definition() {
        let t = table(
            "#ifdef A\n#define CLEAR(x) ((x) = NULL)\n#else\n#define CLEAR(x) if (f) x = NULL\n#endif\n",
        );
        assert!(macro_only_nulls_param_indices(&t, "CLEAR", Live::All).is_empty());
        assert_eq!(
            macro_only_nulls_param_indices(&t, "CLEAR", Live::Any),
            vec![0]
        );
    }

    // ── Case-label macro detection ──────────────────────────────────────────

    #[test]
    fn expands_to_case_label_sqlite_shape() {
        let t = table("#define CASE(i,str) case i: assert( strcmp(aSub[i].zName, str)==0 );\n");
        assert!(macro_expands_to_case_label(&t, "CASE"));
    }

    #[test]
    fn expands_to_case_label_rejects_non_case_body() {
        let t = table("#define FOO(i) do_something(i);\n");
        assert!(!macro_expands_to_case_label(&t, "FOO"));
    }

    #[test]
    fn expands_to_case_label_rejects_prefix_match() {
        // "casement(i)" must not be mistaken for the "case" keyword.
        let t = table("#define WEIRD(i) casement(i);\n");
        assert!(!macro_expands_to_case_label(&t, "WEIRD"));
    }

    #[test]
    fn expands_to_case_label_unknown_macro_is_false() {
        let t = table("#define X(a) (a)\n");
        assert!(!macro_expands_to_case_label(&t, "NOPE"));
    }

    // ── Deallocation (frees) macro detection ────────────────────────────────

    #[test]
    fn frees_param_simple_fclose_wrapper() {
        let t = table("#define SAFE_FCLOSE(f) fclose(f)\n");
        assert_eq!(
            macro_frees_param_indices(&t, "SAFE_FCLOSE", Live::All),
            vec![0]
        );
    }

    #[test]
    fn frees_param_safe_free_shape() {
        let t = table("#define SAFE_FREE(x) do { free(x); (x) = NULL; } while(0)\n");
        assert_eq!(
            macro_frees_param_indices(&t, "SAFE_FREE", Live::All),
            vec![0]
        );
        assert_eq!(
            macro_nulls_param_indices(&t, "SAFE_FREE", Live::Any),
            vec![0]
        );
    }

    #[test]
    fn frees_param_unrelated_macro_is_empty() {
        let t = table("#define MIN(x,y) (((x) < (y)) ? (x) : (y))\n");
        assert!(macro_frees_param_indices(&t, "MIN", Live::All).is_empty());
    }

    /// curl's `Curl_safefree` frees through `curlx_free`, a name the fixed
    /// list cannot know and itself a macro for a `curl_dbg_free` call whose
    /// body no predicate would accept. The caller's predicate is asked
    /// about `curlx_free` before it is rescanned away. Only the parameter
    /// handed to the accepted callee is reported, through a macro that
    /// merely forwards it too.
    #[test]
    fn released_by_predicate_sees_project_spelling() {
        let t = table(
            "#define curlx_free(ptr) curl_dbg_free(ptr, __LINE__, __FILE__)\n\
             #define Curl_safefree(ptr) do { curlx_free(ptr); (ptr) = NULL; } while(0)\n\
             #define PAIR_FREE(a, b) do { keep(a); Curl_safefree(b); } while(0)\n\
             #define SWAP_FREE(a, b) PAIR_FREE(b, a)\n\
             #define CAST_FREE(p) free((void *)(p))\n\
             #define TABLE_FREE(e) do { free((e)->tbl); (e)->tbl = NULL; } while(0)\n",
        );
        let is_free = |name: &str| name == "curlx_free" || name == "free";
        assert_eq!(
            macro_param_indices_released_by(&t, "CAST_FREE", is_free, Live::All),
            vec![0]
        );
        assert!(macro_param_indices_released_by(&t, "TABLE_FREE", is_free, Live::All).is_empty());
        assert!(macro_frees_param_indices(&t, "Curl_safefree", Live::All).is_empty());
        assert_eq!(
            macro_param_indices_released_by(&t, "Curl_safefree", is_free, Live::All),
            vec![0]
        );
        assert_eq!(
            macro_param_indices_released_by(&t, "PAIR_FREE", is_free, Live::All),
            vec![1]
        );
        assert_eq!(
            macro_param_indices_released_by(&t, "SWAP_FREE", is_free, Live::All),
            vec![0]
        );
        assert!(
            macro_param_indices_released_by(&t, "Curl_safefree", |_| false, Live::All).is_empty()
        );
        assert!(macro_param_indices_released_by(&t, "NOPE", is_free, Live::All).is_empty());
    }

    /// hostap's `os_memset` shape: the destination parameter, and only it,
    /// is cleared. A parameter that is the fill value or the length, or one
    /// handed to memset as anything but its first argument, is not
    /// .
    #[test]
    fn clears_param_only_the_destination() {
        let t = table("#define os_memset(s, c, n) memset(s, c, n)\n");
        assert_eq!(
            macro_clears_param_indices(&t, "os_memset", Live::All),
            vec![0]
        );
        let t = table("#define ZERO_INTO(dst, src, n) memset((void *)(dst), 0, (n))\n");
        assert_eq!(
            macro_clears_param_indices(&t, "ZERO_INTO", Live::All),
            vec![0]
        );
        let t = table("#define COPY(dst, src, n) memcpy(dst, src, n)\n");
        assert!(macro_clears_param_indices(&t, "COPY", Live::All).is_empty());
        let t = table("#define ZERO_LEN(buf, n) memset(scratch, 0, n)\n");
        assert!(macro_clears_param_indices(&t, "ZERO_LEN", Live::All).is_empty());
    }

    #[test]
    fn forwarding_target_curl_rand_shape() {
        // curl's real (non-DEBUGBUILD) shape:
        // #define Curl_rand(a, b, c) Curl_rand_bytes(a, b, c)
        let t = table("#define Curl_rand(a, b, c) Curl_rand_bytes(a, b, c)\n");
        let (callee, map) = macro_forwarding_target(&t, "Curl_rand").expect("forwarding");
        assert_eq!(callee, "Curl_rand_bytes");
        assert_eq!(map, vec![Some(0), Some(1), Some(2)]);
    }

    #[test]
    fn forwarding_target_curl_rand_debug_shape_with_literal_and_cast() {
        // curl's DEBUGBUILD shape adds a literal arg and the real call site
        // wraps the buffer arg in a cast: Curl_rand(data, (unsigned char *)rnd, rnd_size)
        let t = table("#define Curl_rand(a, b, c) Curl_rand_bytes(a, TRUE, b, c)\n");
        let (callee, map) = macro_forwarding_target(&t, "Curl_rand").expect("forwarding");
        assert_eq!(callee, "Curl_rand_bytes");
        // arg0 -> macro param 0 (a), arg1 is the literal TRUE (no mapping),
        // arg2 -> macro param 1 (b), arg3 -> macro param 2 (c).
        assert_eq!(map, vec![Some(0), None, Some(1), Some(2)]);
    }

    #[test]
    fn forwarding_target_rejects_transformed_param() {
        // Not a pure passthrough: the callee sees `a+1`, not the bare param.
        let t = table("#define BUMP_CALL(a) real_fn(a+1)\n");
        let (callee, map) = macro_forwarding_target(&t, "BUMP_CALL").expect("forwarding");
        assert_eq!(callee, "real_fn");
        assert_eq!(map, vec![None]);
    }

    #[test]
    fn forwarding_target_none_for_non_call_body() {
        let t = table("#define MIN(x,y) (((x) < (y)) ? (x) : (y))\n");
        assert!(macro_forwarding_target(&t, "MIN").is_none());
    }

    #[test]
    fn forwarding_target_none_when_callee_is_itself_a_macro() {
        let t = table("#define INNER(a) real_fn(a)\n#define OUTER(a) INNER(a)\n");
        // OUTER expands (via rescan) all the way through INNER to real_fn, so
        // this should resolve straight to the real function, not stop at the
        // intermediate macro name.
        let (callee, map) = macro_forwarding_target(&t, "OUTER").expect("forwarding");
        assert_eq!(callee, "real_fn");
        assert_eq!(map, vec![Some(0)]);
    }

    #[test]
    fn merge_recovers_macro_in_error_region() {
        // A torture-header shape: a malformed construct forces tree-sitter into
        // ERROR recovery, so the following `#define` is NOT emitted as a
        // preproc_function_def — only the textual pass recovers it.
        let src = "#define BROKEN(a) a +++ ++ +\n\
                   int f(void) { return 1 } }\n\
                   #define recovered_free(ptr) free(ptr)\n";
        let mut p = CParser::new().unwrap();
        let (tree, src) = p.parse_source(src).unwrap();
        let ast_only = {
            let mut out = HashMap::new();
            collect_rec(&tree.root_node(), &src, &DeadRegions::default(), &mut out);
            out
        };
        let merged = collect_function_macros(&tree.root_node(), &src);
        // Whatever the AST pass managed, the merged set must contain the wrapper.
        assert!(
            merged.contains_key("recovered_free"),
            "textual pass should recover recovered_free; ast_only={:?}",
            ast_only.keys().collect::<Vec<_>>()
        );
        assert_eq!(merged["recovered_free"].body, "free(ptr)");
    }

    #[test]
    fn platform_dead_definition_does_not_win_first() {
        // hostap os.h's shape: the `_MSC_VER` body comes first, so
        // first-wins used to hand every consumer `_strdup`, a name no POSIX
        // build ever has. The AST pass and the textual pass must agree.
        let src = "#ifndef os_strdup
                   #ifdef _MSC_VER
                   #define os_strdup(s) _strdup(s)
                   #else
                   #define os_strdup(s) strdup(s)
                   #endif
                   #endif
";
        let mut p = CParser::new().unwrap();
        let (tree, src) = p.parse_source(src).unwrap();
        let macros = collect_function_macros(&tree.root_node(), &src);
        assert_eq!(macros["os_strdup"].body, "strdup(s)");

        // A build-config guard the platform profile has no opinion about
        // still resolves first-wins, exactly as before.
        let src = "#ifdef WPA_TRACE
                   #define os_strdup(s) trace_strdup(s)
                   #else
                   #define os_strdup(s) strdup(s)
                   #endif
";
        let (tree, src) = p.parse_source(src).unwrap();
        let macros = collect_function_macros(&tree.root_node(), &src);
        assert_eq!(macros["os_strdup"].body, "trace_strdup(s)");

        // A definition only the dead platform has is dropped, not kept.
        let src = "#ifdef _WIN32
#define ONLY_WIN(x) win(x)
#endif
#define BOTH(x) x
";
        let (tree, src) = p.parse_source(src).unwrap();
        let macros = collect_function_macros(&tree.root_node(), &src);
        assert!(!macros.contains_key("ONLY_WIN"), "{:?}", macros.keys());
        assert!(macros.contains_key("BOTH"));
    }

    #[test]
    fn alternatives_keep_every_preprocessor_branch_of_one_name() {
        // sqlite complete.c's shape, reduced: two mutually exclusive
        // definitions of one name, only the second of which touches a
        // caller-scope `c`.
        let src = "#ifdef SQLITE_ASCII\n                   #define IdChar(C)  ((sqlite3CtypeMap[(unsigned char)C]&0x46)!=0)\n                   #endif\n                   #ifdef SQLITE_EBCDIC\n                   #define IdChar(C)  (((c=C)>=0x42 && sqlite3IsEbcdicIdChar[c-0x40]))\n                   #endif\n";
        let alts = collect_function_macro_alternatives(src);
        let idchar = alts.get("IdChar").expect("IdChar collected");
        assert_eq!(idchar.len(), 2, "both branches kept: {:?}", idchar);

        // collect_function_macros keeps only the first, which is exactly why
        // the alternatives collector exists.
        assert!(!idchar
            .iter()
            .all(|m| macro_references_free_identifier(m, "c")));
        assert!(idchar
            .iter()
            .any(|m| macro_references_free_identifier(m, "c")));
    }

    #[test]
    fn free_identifier_check_ignores_parameters_and_substrings() {
        let alts = collect_function_macro_alternatives(
            "#define SQUARE(x) ((x) * (x))\n#define BUMP(n) (cnt += (n))\n",
        );
        let square = &alts["SQUARE"][0];
        let bump = &alts["BUMP"][0];

        // A macro's own parameter is bound by the macro, not by the caller.
        assert!(!macro_references_free_identifier(square, "x"));
        // Whole-token matching: `cnt` is free, but `c` and `nt` are not in it.
        assert!(macro_references_free_identifier(bump, "cnt"));
        assert!(!macro_references_free_identifier(bump, "c"));
        assert!(!macro_references_free_identifier(bump, "nt"));
        assert!(!macro_references_free_identifier(bump, ""));
    }

    fn one(src: &str, name: &str) -> FunctionMacro {
        collect_function_macro_alternatives(src)
            .remove(name)
            .and_then(|mut v| {
                if v.is_empty() {
                    None
                } else {
                    Some(v.remove(0))
                }
            })
            .unwrap_or_else(|| panic!("{name} collected"))
    }

    #[test]
    fn free_identifier_scan_skips_struct_members() {
        // curl lib/urldata.h: `proxy` here is a member of `bits`, not the
        // caller's `char *proxy = NULL;` in lib/url.c.
        let m = one(
            "#define CONN_IS_PROXIED(x) ((x)->bits.proxy)\n",
            "CONN_IS_PROXIED",
        );
        assert!(!macro_references_free_identifier(&m, "proxy"));
        assert!(!macro_references_free_identifier(&m, "bits"));

        // sqlite src/sqliteInt.h: `eDest` is a member of the parameter.
        let m = one(
            "#define IgnorableOrderby(X) ((X->eDest)<=SRT_Fifo)\n",
            "IgnorableOrderby",
        );
        assert!(!macro_references_free_identifier(&m, "eDest"));
        assert!(macro_references_free_identifier(&m, "SRT_Fifo"));
    }

    #[test]
    fn free_identifier_scan_skips_cast_type_names() {
        // seL4 include/kernel/boot.h: `pptr_t` is the cast's type.
        let m = one(
            "#define pptr_of_cap(cap) ((pptr_t)cap_get_capPtr(cap))\n",
            "pptr_of_cap",
        );
        assert!(!macro_references_free_identifier(&m, "pptr_t"));
        assert!(macro_references_free_identifier(&m, "cap_get_capPtr"));

        // A parenthesised identifier followed by a binary operator stays a
        // reference -- `(flags) & (f)` is bitwise-and, not a cast to
        // `flags` of `&(f)`.
        let m = one("#define IS_SET(f) ((flags) & (f))\n", "IS_SET");
        assert!(macro_references_free_identifier(&m, "flags"));
    }

    #[test]
    fn free_identifier_reads_exclude_write_only_targets() {
        // mosquitto src/persist.h: read_e only ever WRITES rc, so the
        // caller's `int rc = MOSQ_ERR_UNKNOWN;` stays dead.
        let m = one(
            "#define read_e(f, b, c) if(fread(b,1,c,f) != c){ rc = MOSQ_ERR_UNKNOWN; goto error; }\n",
            "read_e",
        );
        let reads = macro_free_identifier_reads(&m);
        assert!(
            !reads.contains("rc"),
            "write-only target is not a read: {reads:?}"
        );
        assert!(reads.contains("fread"));
        assert!(reads.contains("MOSQ_ERR_UNKNOWN"));

        // But the unused-variable question still counts it: a write through
        // a macro is a use of the caller's variable.
        assert!(macro_references_free_identifier(&m, "rc"));
    }

    #[test]
    fn free_identifier_reads_keep_compound_and_comparison_operands() {
        // `+=` and `==` both read the old value; only a bare `=` does not.
        let m = one("#define BUMP(n) (cnt += (n))\n", "BUMP");
        assert!(macro_free_identifier_reads(&m).contains("cnt"));

        let m = one("#define AT_END(n) (pos == (n))\n", "AT_END");
        assert!(macro_free_identifier_reads(&m).contains("pos"));

        // A variable both written once and read once elsewhere is a read.
        let m = one(
            "#define SWAP_IN(v) do { tmp = (v); use(tmp); } while (0)\n",
            "SWAP_IN",
        );
        assert!(macro_free_identifier_reads(&m).contains("tmp"));
    }
}

#[cfg(test)]
mod macro_write_tests {
    use super::*;

    fn m(params: &[&str], body: &str) -> FunctionMacro {
        FunctionMacro {
            params: params.iter().map(|p| p.to_string()).collect(),
            body: body.to_string(),
            alternatives: Vec::new(),
        }
    }

    #[test]
    fn write_in_if_condition_is_a_must_write() {
        let chk = m(
            &["f"],
            "do { if ((ret = (f)) != 0) goto cleanup; } while (0)",
        );
        assert!(macro_free_identifier_must_writes(&chk).contains("ret"));
        assert!(macro_free_identifiers_written_first(&chk).contains("ret"));
    }

    #[test]
    fn identifiers_a_body_may_write() {
        let w = |b: &str| identifiers_body_may_write(b);
        assert_eq!(w("(q++)"), vec!["q"]);
        assert_eq!(w("(*q++)"), vec!["q"]);
        assert_eq!(w("(++(q))"), vec!["q"]);
        assert_eq!(w("(q += 2)"), vec!["q"]);
        assert_eq!(w("(q = r)"), vec!["q"]);
        assert_eq!(w("(*q = 0)"), vec!["q"]);
        assert_eq!(w("step(&q)"), vec!["q"]);
        assert_eq!(w("(s.v++)"), vec!["s"]);
        assert_eq!(w("(s->v = r)"), vec!["s"]);
        assert!(w("((void)q)").is_empty());
        assert!(w("(q != NULL)").is_empty());
        assert!(w("(q == r)").is_empty());
        assert!(w("(q <= r)").is_empty());
        assert!(w("(s.q++)").iter().all(|id| id != "q"));
        assert!(w("(s->q = 0)").iter().all(|id| id != "q"));
    }

    #[test]
    fn write_in_if_body_is_conditional() {
        let chk = m(
            &["expr"],
            "do { if ((expr) != 0) { status = PSA_ERROR_GENERIC_ERROR; goto exit; } } while (0)",
        );
        assert!(!macro_free_identifier_must_writes(&chk).contains("status"));
        // still a write-before-read for the self-read rule
        assert!(macro_free_identifiers_written_first(&chk).contains("status"));
    }

    #[test]
    fn write_then_read_is_written_first_and_read() {
        let add = m(
            &["g", "f"],
            "do { if ((ret = (f)) < 0) return ret; else (g) += ret; } while (0)",
        );
        assert!(macro_free_identifier_must_writes(&add).contains("ret"));
        assert!(macro_free_identifiers_written_first(&add).contains("ret"));
        assert!(macro_free_identifier_reads(&add).contains("ret"));
    }

    #[test]
    fn read_then_write_is_not_written_first() {
        let acc = m(&["v"], "ret = ret + (v)");
        assert!(!macro_free_identifiers_written_first(&acc).contains("ret"));
        assert!(macro_free_identifier_must_writes(&acc).contains("ret"));
    }

    #[test]
    fn writes_before_the_jump_are_on_the_jump_path() {
        let read_e = m(
            &["f", "b", "c"],
            "if(fread(b,1,c,f) != c){ rc = MOSQ_ERR_UNKNOWN; goto error; }",
        );
        assert!(macro_writes_before_jump(&read_e).contains("rc"));
        assert!(!macro_free_identifier_must_writes(&read_e).contains("rc"));
        let after = m(&["c"], "do { if (c) goto out; rc = 1; } while (0)");
        assert!(!macro_writes_before_jump(&after).contains("rc"));
    }

    #[test]
    fn else_body_and_single_statement_bodies_are_conditional() {
        let e = m(&["c"], "if (c) x = 1; else y = 2;");
        let must = macro_free_identifier_must_writes(&e);
        assert!(!must.contains("x") && !must.contains("y"));
    }

    fn arm(params: &[&str], body: &str) -> MacroArm {
        MacroArm::from(&m(params, body))
    }

    #[test]
    fn an_early_exit_makes_the_rest_of_its_block_conditional() {
        // valkey's serverLog: the arguments are evaluated only when the
        // level passes.
        let log = MacroArm {
            params: vec!["level".to_string()],
            variadic: Some((1, "__VA_ARGS__".to_string())),
            body: "do { if (((level) & 0xff) < server.verbosity) break; \
                   _serverLog(level, __VA_ARGS__); } while (0)"
                .to_string(),
        };
        assert_eq!(argument_evaluation(&log, 1), ArgEvaluation::Unpredictable);
        let ret = arm(&["x"], "{ if (!ready) return; use(x); }");
        assert_eq!(argument_evaluation(&ret, 0), ArgEvaluation::Unpredictable);
        // A loop's own break leaves only the loop.
        let looped = arm(
            &["x"],
            "{ for (i = 0; i < n; i++) { if (a[i]) break; } use(x); }",
        );
        assert_eq!(argument_evaluation(&looped, 0), ArgEvaluation::Once);
        // After the block the exit leaves, evaluation is unconditional again.
        let after = arm(&["x"], "{ { if (a) break; } use(x); }");
        assert_eq!(argument_evaluation(&after, 0), ArgEvaluation::Once);
    }

    #[test]
    fn an_argument_forwarded_to_a_macro_is_evaluated_as_that_macro_does() {
        // valkey's dualChannelServerLog hands its arguments to serverLog.
        let log = MacroArm {
            params: vec!["level".to_string()],
            variadic: Some((1, "__VA_ARGS__".to_string())),
            body: "do { if ((level) < verbosity) break; _log(level, __VA_ARGS__); } while (0)"
                .to_string(),
        };
        let wrapper = MacroArm {
            params: vec!["level".to_string()],
            variadic: Some((1, "__VA_ARGS__".to_string())),
            body: "LOG(level, \"dual: \" __VA_ARGS__)".to_string(),
        };
        let logs = |name: &str| {
            if name == "LOG" {
                vec![log.clone()]
            } else {
                Vec::new()
            }
        };
        assert_eq!(argument_evaluation(&wrapper, 2), ArgEvaluation::Once);
        assert_eq!(
            argument_evaluation_through(&wrapper, 2, &logs),
            ArgEvaluation::Unpredictable
        );
        // LOG reads the level in its guard and again in the call.
        assert_eq!(
            argument_evaluation_through(&wrapper, 0, &logs),
            ArgEvaluation::Unpredictable
        );
        // A macro that only stringizes its argument never evaluates it.
        let name = arm(&["x"], "#x");
        let show = arm(&["x"], "puts(NAME(x))");
        let names = |n: &str| {
            if n == "NAME" {
                vec![name.clone()]
            } else {
                Vec::new()
            }
        };
        assert_eq!(
            argument_evaluation_through(&show, 0, &names),
            ArgEvaluation::Never
        );
    }

    #[test]
    fn argument_governed_by_if_across_continuations_is_unpredictable() {
        // The AST collector's body keeps backslash-newlines (sqlite's
        // SimulateIOError in os_common.h).
        let a = arm(
            &["CODE"],
            "if( a \\\n || b-- == 1 ) \\\n { local_ioerr(); CODE; }",
        );
        assert_eq!(argument_evaluation(&a, 0), ArgEvaluation::Unpredictable);
    }

    #[test]
    fn argument_evaluation_counts_per_occurrence() {
        let range = arm(&["x", "low", "high"], "((x) >= (low) && (x) <= (high))");
        assert_eq!(argument_evaluation(&range, 0), ArgEvaluation::Unpredictable);
        assert_eq!(argument_evaluation(&range, 1), ArgEvaluation::Once);
        assert_eq!(argument_evaluation(&range, 2), ArgEvaluation::Unpredictable);
        let generic = arm(&["v"], "_Generic(v, int : iabs, long : labs)(v)");
        assert_eq!(argument_evaluation(&generic, 0), ArgEvaluation::Once);
        let stringize = arm(&["x"], "puts(#x)");
        assert_eq!(argument_evaluation(&stringize, 0), ArgEvaluation::Never);
        let empty = arm(&["x"], "");
        assert_eq!(argument_evaluation(&empty, 0), ArgEvaluation::Never);
    }

    #[test]
    fn argument_evaluation_counts_each_path_through_a_conditional() {
        // The arms of `?:` are alternatives: a type dispatch whose condition
        // is unevaluated evaluates the argument once, however deep it nests.
        let dispatch = arm(&["x"], "(sizeof(x) == sizeof(float) ? f4(x) : f8(x))");
        assert_eq!(argument_evaluation(&dispatch, 0), ArgEvaluation::Once);
        let nested = arm(
            &["x"],
            "(sizeof (x) == sizeof (float) ? __isnanf ((float)(x)) \
             : sizeof (x) == sizeof (double) ? __isnan ((double)(x)) \
             : __isnanl ((long double)(x)))",
        );
        assert_eq!(argument_evaluation(&nested, 0), ArgEvaluation::Once);
        let builtin = arm(
            &["x"],
            "(__builtin_types_compatible_p(typeof(x), float) ? f4(x) : f8(x))",
        );
        assert_eq!(argument_evaluation(&builtin, 0), ArgEvaluation::Once);
        // A then-arm nested inside another: still one of three paths.
        let inner = arm(&["c", "x"], "((c) ? (c) > 1 ? g(x) : h(x) : k(x))");
        assert_eq!(argument_evaluation(&inner, 1), ArgEvaluation::Once);
        assert_eq!(argument_evaluation(&inner, 0), ArgEvaluation::Unpredictable);
        // GNU `a ?: b` evaluates `a` once and `b` maybe.
        let elvis = arm(&["a", "b"], "((a) ?: (b))");
        assert_eq!(argument_evaluation(&elvis, 0), ArgEvaluation::Once);
        assert_eq!(argument_evaluation(&elvis, 1), ArgEvaluation::Unpredictable);
        // A runtime condition that reads the argument adds to every path.
        let runtime = arm(&["x"], "((x) > 0 ? f(x) : g(x))");
        assert_eq!(
            argument_evaluation(&runtime, 0),
            ArgEvaluation::Unpredictable
        );
        // Present in one arm only: some path skips it.
        let one_arm = arm(&["x"], "(sizeof(x) > 4 ? f(x) : 0)");
        assert_eq!(
            argument_evaluation(&one_arm, 0),
            ArgEvaluation::Unpredictable
        );
        // Twice in one arm: some path evaluates it twice.
        let twice = arm(&["x"], "(sizeof(x) > 4 ? f(x) + f(x) : g(x))");
        assert_eq!(argument_evaluation(&twice, 0), ArgEvaluation::Unpredictable);
        // The right operand of `&&`/`||` may not run, in either arm.
        let guarded = arm(&["c", "x"], "(sizeof(x) > 4 ? (c) && f(x) : g(x))");
        assert_eq!(
            argument_evaluation(&guarded, 1),
            ArgEvaluation::Unpredictable
        );
        // A comma in an arm is a sequence inside that arm.
        let comma = arm(&["x"], "(sizeof(x) > 4 ? (log(), f(x)) : g(x))");
        assert_eq!(argument_evaluation(&comma, 0), ArgEvaluation::Once);
        // An `if` governs its body whatever the `?:` count says.
        let governed = arm(&["c", "x"], "do { if (c) f(sizeof(x) ? x : x); } while (0)");
        assert_eq!(
            argument_evaluation(&governed, 1),
            ArgEvaluation::Unpredictable
        );
    }

    #[test]
    fn a_pasted_call_still_evaluates_its_arguments() {
        let none = |_: &str| Vec::new();
        let function = |_: &str| ArgEvaluation::Once;
        let call = Pasting::CallKeepsArguments {
            callee: "snprintf",
            judge: &function,
        };
        let check = arm(&["CALL", "SIZE"], "(workaround_ ## CALL)");
        assert_eq!(argument_evaluation(&check, 0), ArgEvaluation::Never);
        assert_eq!(
            argument_evaluation_pasting(&check, 0, &none, call),
            ArgEvaluation::Once
        );
        // The pasted name is what gets called.
        let asked = std::cell::RefCell::new(String::new());
        let twice_macro = |name: &str| {
            *asked.borrow_mut() = name.to_string();
            ArgEvaluation::Unpredictable
        };
        let to_macro = Pasting::CallKeepsArguments {
            callee: "snprintf",
            judge: &twice_macro,
        };
        assert_eq!(
            argument_evaluation_pasting(&check, 0, &none, to_macro),
            ArgEvaluation::Unpredictable
        );
        assert_eq!(asked.borrow().as_str(), "workaround_snprintf");
        // A parameter pasted on its right as well is consumed either way.
        let both = arm(&["x"], "pre_ ## x ## _post");
        assert_eq!(
            argument_evaluation_pasting(&both, 0, &none, call),
            ArgEvaluation::Never
        );
        let twice = arm(&["x"], "(x) + (w_ ## x)");
        assert_eq!(
            argument_evaluation_pasting(&twice, 0, &none, call),
            ArgEvaluation::Unpredictable
        );
    }

    #[test]
    fn macro_body_effects_tells_initializers_from_writes() {
        let local = arm(&["x"], "({ __typeof(x) x_a = (x); x_a != x_a; })");
        assert!(!macro_body_effects(&local).0);
        let guarded = arm(&["v"], "({ if (v) last = (v); (v); })");
        assert!(macro_body_effects(&guarded).0);
        let shift = arm(&["v"], "(acc <<= (v))");
        assert!(macro_body_effects(&shift).0);
        let compare = arm(&["a", "b"], "((a) <= (b) && (a) != 0)");
        assert!(!macro_body_effects(&compare).0);
    }

    #[test]
    fn member_access_in_body_is_an_evaluation() {
        let getx = arm(&["s"], "s.x");
        assert_eq!(argument_evaluation(&getx, 0), ArgEvaluation::Once);
        let number = arm(&["v"], "((v) * 1.5e3)");
        assert_eq!(argument_evaluation(&number, 0), ArgEvaluation::Once);
    }

    #[test]
    fn pointer_and_array_declarations_are_initializers() {
        let ptr = arm(&["x"], "({ const int *q_ = &(x); *q_; })");
        assert!(!macro_body_effects(&ptr).0);
        let array = arm(&["x"], "({ int a_[2] = { (x), (x) }; a_[0]; })");
        assert!(!macro_body_effects(&array).0);
        let deref_write = arm(&["p"], "do { *p = 0; } while (0)");
        assert!(macro_body_effects(&deref_write).0);
        let element_write = arm(&["i"], "do { buf[i] = 0; } while (0)");
        assert!(macro_body_effects(&element_write).0);
    }

    #[test]
    fn member_call_in_body_is_not_a_named_callee() {
        let a = arm(&["x"], "(ops.strlen(x) + p->len(x) + strlen(x))");
        assert_eq!(macro_body_effects(&a).1, vec!["strlen".to_string()]);
    }

    #[test]
    fn body_call_shapes() {
        let calls = |params: &[&str], body: &str| macro_body_calls(&arm(params, body));
        // A pasted callee is named by no token: opaque, not the parameter's
        // argument and not the suffix's spelling.
        let c = calls(&["n"], "do_##n(0) + n##_init(0)");
        assert!(c.indirect && c.param_calls.is_empty() && c.callees.is_empty());
        // A call through an array element.
        assert!(calls(&["i"], "handlers[i](0)").indirect);
        // A parenthesized parameter or name is the callee, or a cast the
        // consumer recognises by its type.
        let c = calls(&["fn", "x"], "(fn)(x) + (run)(x)");
        assert_eq!(c.paren_param_calls, vec![0]);
        assert!(c.param_calls.is_empty());
        assert_eq!(c.callees, vec!["run".to_string()]);
        assert!(!c.indirect);
        // `f(a)(b)`: `(a)` is f's argument list, not a callee.
        let c = calls(&["a"], "f(a)(1)");
        assert_eq!(c.callees, vec!["f".to_string()]);
        assert!(c.param_calls.is_empty());
    }

    #[test]
    fn body_writes_to_whole_parameters() {
        let calls = |params: &[&str], body: &str| macro_body_calls(&arm(params, body));
        // An iterator steps its cursor parameter: the argument is written.
        let c = calls(
            &["e", "d", "n"],
            "for (e = (T *)(d); e < (T *)(d) + (n); e = e->next)",
        );
        assert_eq!(c.written_params, vec![0]);
        assert!(!c.writes);
        // Parenthesized, compound, shift-compound, prefix and postfix.
        for body in ["(p) = 0", "p += 2", "p <<= 1", "++p", "p--", "q = p = 0"] {
            let c = calls(&["p", "q"], body);
            assert!(c.written_params.contains(&0) && !c.writes, "{body}");
        }
        // Something reached through the parameter is not the parameter.
        for body in [
            "*p = 0", "p[0] = 0", "p->n = 0", "o.p = 0", "(*p)++", "++p->n", "g = 0",
        ] {
            let c = calls(&["p"], body);
            assert!(c.written_params.is_empty() && c.writes, "{body}");
        }
        // A comparison or an initializer writes nothing.
        let c = calls(&["p"], "p == 0 || ({ int t = p; t; })");
        assert!(c.written_params.is_empty() && !c.writes);
        // `macro_body_effects` still counts the parameter write.
        assert!(macro_body_effects(&arm(&["p"], "p = 0")).0);
    }

    #[test]
    fn body_calls_that_hand_on_a_parameter() {
        let calls = |params: &[&str], body: &str| macro_body_calls(&arm(params, body));
        let c = calls(
            &["element", "_id", "data", "datalen"],
            "for_each_element(element, data, datalen) if (element->id == (_id))",
        );
        assert_eq!(
            c.forwarded,
            vec![(
                "for_each_element".to_string(),
                vec![Some(0), Some(2), Some(3)]
            )]
        );
        // Parenthesized counts; an expression built from it does not.
        let c = calls(&["p"], "f((p), p + 1, *p)");
        assert_eq!(
            c.forwarded,
            vec![("f".to_string(), vec![Some(0), None, None])]
        );
        assert!(calls(&["p"], "f(p->n)").forwarded.is_empty());
    }
}

/// Storage-class specifiers and qualifiers a declaration-wrapper macro may put
/// in front of the declaration it is handed.
const DECLARATION_PREFIXES: &[&str] = &[
    "extern",
    "static",
    "const",
    "volatile",
    "register",
    "_Thread_local",
    "thread_local",
    "__thread",
];

/// The index of the parameter `m` declares, when `m` is a declaration wrapper:
/// a body of nothing but storage-class specifiers and qualifiers, one
/// parameter, and at most an initializer (`extern A`, `A`, `static const A`,
/// `A = B`). pure-ftpd's `GLOBAL0(char cmd[N]);` is `extern A` in a header
/// and `A` where the globals are defined. Name-independent: the body decides.
pub fn declaration_wrapper_param(m: &FunctionMacro) -> Option<usize> {
    let mut rest = m.body.trim();
    loop {
        let word_end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let word = rest.get(..word_end)?;
        if DECLARATION_PREFIXES.contains(&word) {
            rest = rest.get(word_end..)?.trim_start();
            continue;
        }
        let index = m.params.iter().position(|p| p == word)?;
        let after = rest.get(word_end..)?.trim_start();
        let initialized = after.starts_with('=') && !after.starts_with("==");
        return (after.is_empty() || initialized).then_some(index);
    }
}

/// Whether any definition in `macros` is a declaration wrapper
/// ([`declaration_wrapper_param`]): the cheap test that decides whether a file
/// needs its invocations looked for at all.
pub fn has_declaration_wrapper(macros: &HashMap<String, FunctionMacro>) -> bool {
    macros.values().any(|m| {
        declaration_wrapper_param(m).is_some()
            || m.alternatives
                .iter()
                .flatten()
                .any(|a| declaration_wrapper_param(a).is_some())
    })
}

/// The declarations the file-scope invocations of declaration-wrapper macros
/// stand for, each expanded to the text of one declaration
/// (`extern char cmd[PATH_MAX + 32U];`), one per live definition of the macro:
/// a macro defined `A` in one arm and `extern A` in another declares the same
/// object either way.
///
/// `macros` is the table of the file the invocations are in, so a name is
/// read through the definitions that file itself holds. An invocation whose
/// argument list never closes, or whose argument count does not match, is
/// skipped. The caller parses each text and keeps one that is a single
/// well-formed declaration: what the tool cannot read as a declaration it
/// does not declare (ADR-0006).
pub fn declaration_macro_expansions(
    root: &Node,
    source: &str,
    macros: &HashMap<String, FunctionMacro>,
) -> Vec<String> {
    let wrappers: HashMap<&str, Vec<(&FunctionMacro, usize)>> = macros
        .iter()
        .filter_map(|(name, m)| {
            let defs: Vec<&FunctionMacro> = if m.alternatives.is_empty() {
                vec![m]
            } else {
                m.alternatives.iter().flatten().collect()
            };
            let wrapping: Vec<(&FunctionMacro, usize)> = defs
                .into_iter()
                .filter_map(|d| declaration_wrapper_param(d).map(|k| (d, k)))
                .collect();
            (!wrapping.is_empty()).then_some((name.as_str(), wrapping))
        })
        .collect();
    if wrappers.is_empty() {
        return Vec::new();
    }

    let mut out: Vec<String> = Vec::new();
    let mut stack = vec![*root];
    while let Some(scope) = stack.pop() {
        let mut cursor = scope.walk();
        let children: Vec<Node> = scope.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            match child.kind() {
                "function_definition"
                | "type_definition"
                | "preproc_function_def"
                | "preproc_def"
                | "preproc_include"
                | "preproc_call" => {}
                k if k.starts_with("preproc_")
                    || matches!(k, "ERROR" | "linkage_specification" | "declaration_list") =>
                {
                    stack.push(child);
                    // A directive or an `ERROR` is no invocation itself, but
                    // an invocation can begin an `ERROR` that holds it whole.
                    if k == "ERROR" {
                        out.extend(wrapper_invocation(&child, source, &wrappers));
                    }
                }
                _ => out.extend(wrapper_invocation(&child, source, &wrappers)),
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The wrapper-macro invocation `node` begins, expanded once per definition.
/// Looks at no more than the next `INVOCATION_WINDOW` characters, so an
/// argument list longer than that is not read.
fn wrapper_invocation(
    node: &Node,
    source: &str,
    wrappers: &HashMap<&str, Vec<(&FunctionMacro, usize)>>,
) -> Vec<String> {
    const INVOCATION_WINDOW: usize = 4096;
    let Some(text) = source.get(node.start_byte()..) else {
        return Vec::new();
    };
    // The leading identifier is read off the `&str` itself, so a node that
    // does not begin with a wrapper's name never pays for the window.
    let name: String = text
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let Some(defs) = wrappers.get(name.as_str()) else {
        return Vec::new();
    };
    let name_len = name.len();
    let chars: Vec<char> = text.chars().take(INVOCATION_WINDOW).collect();
    let Some(open) = chars
        .iter()
        .skip(name_len)
        .position(|c| !c.is_whitespace())
        .map(|p| p + name_len)
        .filter(|&i| chars.get(i) == Some(&'('))
    else {
        return Vec::new();
    };
    let Some((args, _)) = parse_call_args(&chars, open) else {
        return Vec::new();
    };
    defs.iter()
        .filter_map(|(def, _)| {
            let table = HashMap::from([(name.clone(), (*def).clone())]);
            expand_invocation(&table, &name, &args).map(|text| format!("{text};"))
        })
        .collect()
}

#[cfg(test)]
mod declaration_wrapper_tests {
    use super::*;

    fn wrapper(params: &[&str], body: &str) -> Option<usize> {
        declaration_wrapper_param(&FunctionMacro {
            params: params.iter().map(|p| p.to_string()).collect(),
            body: body.to_string(),
            alternatives: Vec::new(),
        })
    }

    #[test]
    fn a_body_of_qualifiers_and_the_parameter_is_a_wrapper() {
        assert_eq!(wrapper(&["A"], "extern A"), Some(0));
        assert_eq!(wrapper(&["A"], "A"), Some(0));
        assert_eq!(wrapper(&["A"], "static const A"), Some(0));
        assert_eq!(wrapper(&["T", "A"], "extern A"), Some(1));
    }

    #[test]
    fn an_initializer_after_the_parameter_is_allowed() {
        assert_eq!(wrapper(&["A", "B"], "A = B"), Some(0));
        assert_eq!(wrapper(&["A", "B"], "A=B"), Some(0));
    }

    #[test]
    fn anything_else_in_the_body_is_not_a_wrapper() {
        assert_eq!(wrapper(&["A"], "register_object(A)"), None);
        assert_eq!(wrapper(&["A"], "A + 1"), None);
        assert_eq!(wrapper(&["A"], "A == 1"), None);
        assert_eq!(wrapper(&["A"], "extern B"), None);
        assert_eq!(wrapper(&["A"], "extern"), None);
        assert_eq!(wrapper(&["A"], ""), None);
        assert_eq!(wrapper(&["A"], "do { A } while (0)"), None);
    }

    fn expansions(source: &str) -> Vec<String> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&crate::parser::c_language())
            .expect("the C grammar loads");
        let tree = parser.parse(source, None).expect("source parses");
        let root = tree.root_node();
        let macros = collect_function_macros(&root, source);
        declaration_macro_expansions(&root, source, &macros)
    }

    #[test]
    fn an_invocation_expands_once_per_definition() {
        let source = "#ifdef DEFINE\n#define G(A) A\n#else\n#define G(A) extern A\n#endif\n\
                      G(char cmd[8]);\n";
        let found = expansions(source);
        assert!(found.contains(&"char cmd[8];".to_string()), "{found:?}");
        assert!(
            found.contains(&"extern char cmd[8];".to_string()),
            "{found:?}"
        );
    }

    #[test]
    fn an_unterminated_or_misnumbered_invocation_expands_to_nothing() {
        assert!(expansions("#define G(A) extern A\nG(char junk[8]\n").is_empty());
        assert!(expansions("#define G(A) extern A\nG(char a, char b);\n").is_empty());
    }

    #[test]
    fn a_call_inside_a_function_is_not_a_declaration() {
        let source = "#define G(A) extern A\nvoid f(void) { G(int x); }\n";
        assert!(expansions(source).is_empty());
    }
}
