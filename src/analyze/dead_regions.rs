//! Preprocessor-dead line ranges under the ONE platform profile a scan
//! assumes, for collectors that must keep a single definition per name.
//!
//! aurora-lint has no preprocessor, so a per-file collector building a flat
//! `name -> fact` table (`ProjectContext::typedef_types`, `function_macros`,
//! `macro_constants`, ...) sees every conditional (re)definition of a name in
//! file order and has to pick one. "First wins" or "last wins" is a coin
//! flip against a platform split: hostap's `src/utils/common.h` defines
//! `u16` three times -- `#ifdef _MSC_VER` (`UINT16`), `#ifdef __vxworks`
//! (`UINT16`), `#ifndef WPA_TYPES_DEFINED` (`uint16_t`) -- and first-wins
//! kept the Windows one, a type nothing in a POSIX corpus ever defines, so
//! every width-sensitive rule saw `u16` as unresolvable (an earlier fix: EXP14-C
//! alone lost 59 of 62 labeled hostap TPs to this).
//!
//! `lang_parsing_substrate::dead_code_ranges` cannot settle that on its own:
//! it classifies a branch dead only on evidence the file itself contains, and
//! no portable file ever `#define`s `_MSC_VER`. The seeded variant used here,
//! [`lang_parsing_substrate::dead_code_ranges_with_assumptions`], takes the
//! caller's word for exactly that category of compiler-predefined platform
//! macro. A collector then skips any definition landing in a dead region and
//! keeps its existing tie-break for the rest -- a redefinition under a
//! build-config macro the profile has no opinion about (`#ifdef WPA_TRACE`,
//! `#if __BYTE_ORDER == ...`) stays Neutral and is picked exactly as before.
//!
//! **One profile per scan, POSIX by default.** The suite's real-world
//! oracles are single-platform per codebase, and a platform-visibility gap is
//! answered by onboarding a codebase for that platform (ventoy is the Win32
//! one), not by scanning one tree under several assumption tables. The
//! profile is a single choke point ([`dead_regions::platform_assumptions`]).
//! Struct-bodied collectors deliberately do NOT consult this: ventoy's
//! `process.h` wraps whole struct typedefs in `#if defined(_MSC_VER)`, and
//! dropping those under the POSIX default would trade a hostap fix for a
//! ventoy regression, while no corpus file has a same-file conditional
//! struct redefinition for the filter to arbitrate.
//!
//! Finding suppression (`suppression.rs`) still uses the UNSEEDED
//! `dead_code_ranges` on purpose: silencing every finding inside an
//! `#ifdef _WIN32` block corpus-wide is a separate policy decision from
//! which of several typedefs a name resolves to.
//!
//! # Declaring the profile instead of assuming it
//!
//! POSIX-by-default is a guess about the *platform*, and a guess is all it can
//! be with no build system in sight. But the axis that actually decides which
//! definition of a name wins is usually not the platform: measured over the
//! twelve pinned corpora, of 660 names with several live conditional
//! definitions, a compiler-predefined platform macro separates the arms for
//! ~176 of them and the project's own build configuration (`NDEBUG`,
//! `SQLITE_OMIT_*`, `CONFIG_*`, `HAVE_*`) for ~451
//! (`docs/design/multi-configuration-scanning.md` §6). sqlite's `ALWAYS(X)` is
//! the shape: three definitions over `SQLITE_OMIT_AUXILIARY_SAFETY_CHECKS` and
//! `NDEBUG`, none of them a platform, and first-wins keeps the
//! omit-safety-checks constant `(1)`.
//!
//! When the caller can say what the build actually defines, guessing is
//! unnecessary. [`dead_regions::declare_scan_profile`] installs that declaration once per
//! process, overlaid on the POSIX base so unlisted names keep their default;
//! `--compile-commands` supplies it from the database's own `-D`/`-U` state
//! ([`compile_commands::CompileDb::declared_macro_state`]). Absent that
//! flag nothing is declared and the table is exactly the POSIX default it has
//! always been, so the no-build-system path is unchanged.
//!
//! This is **name resolution only** (ADR-0010 Decision 3): a declared profile
//! changes which conditional definition of a name a collector keeps, and never
//! whether a finding is emitted. It is emphatically not a
//! `--assume-defined`-style suppression switch, which ADR-0010's Consequences
//! call a proposal to revisit the ADR rather than a feature.

use lang_parsing_substrate::{
    dead_code_ranges, dead_code_ranges_with_assumptions, posix_default_assumptions, DeadCodeReason,
    PlatformAssumptions,
};
use std::sync::OnceLock;
use tree_sitter::Node;

/// The profile in force for this process, once a caller has declared one.
/// Unset means "nobody declared anything", which reads as the POSIX default.
static SCAN_PROFILE: OnceLock<PlatformAssumptions> = OnceLock::new();

/// The macro state every collector in this scan assumes: the POSIX default,
/// or whatever [`declare_scan_profile`] installed over it. See the module doc
/// for why this is one table per scan, not a per-file or per-rule choice.
pub fn platform_assumptions() -> &'static PlatformAssumptions {
    SCAN_PROFILE.get_or_init(posix_default_assumptions)
}

/// Declare the build configuration this scan is analysing, as `name ->
/// defined`, overlaid on the POSIX default so a name the declaration does not
/// mention keeps its default treatment.
///
/// Call once, **before any collector runs** — the profile decides which
/// conditional definitions prescan keeps, so a declaration made afterwards
/// would apply to some tables and not others. `load_project_context` is the
/// one caller and does it ahead of prescan.
///
/// A declaration is *not* stronger than the file it is applied to: the
/// substrate lets a local `#define`/`#undef` override a seeded assumption from
/// the point it takes effect, which is the same direction as the compile
/// database's own "gap-filling, never overriding" rule for macro tables — real
/// source wins over a build flag either way.
///
/// # Errors
///
/// If a *different* profile is already in force. One process scans one
/// configuration (see the module doc); two declarations that disagree mean the
/// caller has mixed two scans, and silently honouring the first would leave
/// half the tables built under the other. Re-declaring the identical table is
/// fine.
pub fn declare_scan_profile(declared: PlatformAssumptions) -> Result<(), String> {
    let mut table = posix_default_assumptions();
    // The declaration wins over the default: a build that says `-U__linux__`
    // or `-D_WIN32` knows better than our guess.
    table.extend(declared);
    match SCAN_PROFILE.set(table) {
        Ok(()) => Ok(()),
        Err(rejected) => {
            if SCAN_PROFILE.get() == Some(&rejected) {
                Ok(())
            } else {
                Err(
                    "a different scan profile is already in force for this process; \
                     one process analyses one build configuration"
                        .to_string(),
                )
            }
        }
    }
}

/// What made a region dead: the file's own text, or the configuration the
/// scan assumed.
///
/// The substrate's [`DeadCodeReason`] cannot answer this by itself.
/// `AlwaysDefined`/`NeverDefined` are each produced by *two* causes — a local
/// `#define`/`#undef`, or a caller assumption about a macro the file never
/// mentions — and only the second is the profile's doing. Distinguishing them
/// is the whole point of ADR-0010 Decision 2 ("dead means provable from the
/// file itself"), so the distinction is measured rather than inferred from the
/// reason: a region that is dead with the assumption table *removed* is dead
/// on the file's own evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadEvidence {
    /// The file itself proves the arm dead — `#if 0`, a `__cplusplus` arm in a
    /// C translation unit, or a macro this file unconditionally `#define`s or
    /// `#undef`s. True under every configuration; no assumption involved.
    FileProven,
    /// The arm is dead only because the scan assumed a configuration:
    /// `#ifdef _WIN32` under the POSIX default, or an arm a
    /// `--compile-commands` declaration rules out. Right for the configuration
    /// assumed; says nothing about any other.
    AssumedConfiguration,
}

/// One dead range, with why it is dead and what decided it.
#[derive(Debug, Clone, Copy)]
struct DeadRegion {
    start: usize,
    end: usize,
    reason: DeadCodeReason,
    /// `None` until [`DeadRegions::attributed`] has measured it — the hot
    /// path does not pay for the second pass.
    evidence: Option<DeadEvidence>,
}

/// 1-based inclusive line ranges of `source` that the assumed platform's
/// preprocessor would strip. Cheap to build (one line-oriented pass) and
/// meant to be built once per file per collector, not per node.
#[derive(Debug, Clone, Default)]
pub struct DeadRegions {
    regions: Vec<DeadRegion>,
}

impl DeadRegions {
    /// Dead regions of `source` under [`platform_assumptions`].
    pub fn of(source: &str) -> Self {
        Self::under(source, platform_assumptions())
    }

    /// Dead regions of `source` under an explicitly supplied table, bypassing
    /// the process-wide profile. Exists so a caller (and a test) can ask about
    /// a configuration other than the one in force.
    pub fn under(source: &str, assumptions: &PlatformAssumptions) -> Self {
        let regions = dead_code_ranges_with_assumptions(source, assumptions)
            .into_iter()
            .map(|r| DeadRegion {
                start: r.start_line,
                end: r.end_line,
                reason: r.reason,
                evidence: None,
            })
            .collect();
        Self { regions }
    }

    /// Like [`DeadRegions::of`], and additionally attributes each region to
    /// the file or to the assumed configuration ([`DeadEvidence`]).
    ///
    /// Costs a second line-oriented pass, so it is opt-in: only reporting
    /// wants the attribution, and the collectors that run over every prescanned
    /// file do not. Nothing about which regions are dead changes.
    pub fn attributed(source: &str) -> Self {
        Self::attributed_under(source, platform_assumptions())
    }

    /// [`DeadRegions::attributed`] against an explicitly supplied table.
    pub fn attributed_under(source: &str, assumptions: &PlatformAssumptions) -> Self {
        let mut regions = Self::under(source, assumptions).regions;
        // The same file with no assumptions seeded: whatever is still dead is
        // dead on the file's own evidence. `#if 0` and `__cplusplus` need no
        // check — no assumption table can produce either.
        let file_proven: Vec<(usize, usize)> = dead_code_ranges(source)
            .into_iter()
            .map(|r| (r.start_line, r.end_line))
            .collect();
        for region in &mut regions {
            let proven = matches!(
                region.reason,
                DeadCodeReason::IfZero | DeadCodeReason::CppOnly
            ) || file_proven
                .iter()
                .any(|&(start, end)| region.start >= start && region.start <= end);
            region.evidence = Some(if proven {
                DeadEvidence::FileProven
            } else {
                DeadEvidence::AssumedConfiguration
            });
        }
        Self { regions }
    }

    /// Why 1-based `line` is dead, and what decided it — `None` if the line is
    /// live, or if this table was not built by [`DeadRegions::attributed`].
    pub fn evidence_for_line(&self, line: usize) -> Option<(DeadCodeReason, DeadEvidence)> {
        self.regions
            .iter()
            .find(|r| line >= r.start && line <= r.end)
            .and_then(|r| r.evidence.map(|e| (r.reason, e)))
    }

    /// Whether 1-based `line` falls inside a dead region.
    pub fn contains_line(&self, line: usize) -> bool {
        self.regions
            .iter()
            .any(|r| line >= r.start && line <= r.end)
    }

    /// Whether `node` starts inside a dead region. A definition is one
    /// directive or one declaration, so its first line decides.
    pub fn contains_node(&self, node: &Node) -> bool {
        self.contains_line(node.start_position().row + 1)
    }
}

/// The macro states the preprocessor arms enclosing `node` fix: `(name,
/// defined)` for each `#ifdef X` / `#ifndef X` / `defined(X)` /
/// `!defined(X)` term of an arm's condition (every term of an `&&`
/// conjunction), and for an `#else`/`#elif` the negation of a single-term
/// condition it is the alternative to. Anything else (`#if X > 2`, an `||`,
/// the else of a conjunction) fixes nothing and contributes nothing; a file
/// include guard is not a configuration and is skipped. Empty means `node`
/// compiles under every configuration its arms can express.
///
/// For pairing a definition with its callers (ADR-0010 D4, arms are
/// alternatives): hostap's `eapol_supp_sm.h` defines a stub `eapol_sm_init`
/// that frees its argument in the `#else` of `#ifdef IEEE8021X_EAPOL`, which
/// fixes `IEEE8021X_EAPOL` undefined; `preauth.c` calls it only inside
/// `#if defined(IEEE8021X_EAPOL) && ...`, so [`line_compiles_under`] with
/// that state says the two never meet. Name resolution, like the rest of
/// this module: it picks which definition a call can link against.
pub fn arm_assumptions(node: &Node, source: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut child = *node;
    while let Some(parent) = child.parent() {
        if matches!(
            parent.kind(),
            "preproc_ifdef" | "preproc_if" | "preproc_elif" | "preproc_elifdef"
        ) && !crate::utility::cert_c::ast_utils::is_include_guard(&parent, source)
        {
            let terms = condition_terms(&parent, source);
            let in_alternative = parent
                .child_by_field_name("alternative")
                .is_some_and(|a| a.id() == child.id());
            match (in_alternative, terms) {
                (false, Some(terms)) => out.extend(terms),
                (true, Some(terms)) if terms.len() == 1 => {
                    let (name, defined) = terms.into_iter().next().unwrap();
                    out.push((name, !defined));
                }
                _ => {}
            }
        }
        child = parent;
    }
    out.sort();
    out.dedup();
    out
}

/// One preprocessor conditional group enclosing a node ([`enclosing_arms`]).
#[derive(Debug, Clone)]
pub struct EnclosingArm<'t> {
    /// The `preproc_if`/`preproc_ifdef` opening the group.
    pub group: Node<'t>,
    /// The arm of the group holding the node: the group itself for its
    /// first arm, else the `#elif`/`#else` whose own items hold it.
    pub arm: Node<'t>,
    /// The `(name, defined)` terms the arm fixes, as [`arm_assumptions`]
    /// reads them (an `#else`/`#elif` adds the negation of a single-term
    /// condition before it), or `None` when the arm asserts something they
    /// cannot express (`#if X > 2`, an `||`, the else of a conjunction).
    pub terms: Option<Vec<(String, bool)>>,
    /// The terms that hold wherever the arm is compiled, read even from a
    /// condition [`Self::terms`] gives up on: each `defined(X)` /
    /// `!defined(X)` conjunct of an `&&` (`defined(A) && LEVEL > 2` still
    /// needs `A`), and for an `#elif`/`#else` the negation of each
    /// single-term condition before it. A subset of what the arm asserts,
    /// never more, so a build that breaks one of them cannot compile the arm.
    pub required: Vec<(String, bool)>,
    /// For a first arm whose condition no term expresses, its condition
    /// text, whitespace collapsed: two groups spelling the same `#if`
    /// condition are taken together, whether or not a term can say what it
    /// fixes. Matched by text alone, also across files: two files spelling
    /// `#if LEVEL > 2` are read as one condition even if each sets `LEVEL`
    /// differently, which only a file defining the macro itself can do.
    pub condition: Option<String>,
}

/// The conditional groups enclosing `node`, innermost first, each with the
/// arm holding `node` ([`EnclosingArm`]). A file include guard is not a
/// configuration and is skipped, as in [`arm_assumptions`], whose terms are
/// these arms' terms together.
///
/// For asking whether a definition is compiled in every build that compiles
/// a call: a group holding both in one arm cannot split those builds, an arm
/// whose terms the call's own arms already fix cannot either, and a group
/// whose condition nothing reads can split them unless the call sits under
/// the same condition.
pub fn enclosing_arms<'t>(node: &Node<'t>, source: &str) -> Vec<EnclosingArm<'t>> {
    let mut out = Vec::new();
    let mut arm: Option<Node<'t>> = None;
    let mut terms: Option<Vec<(String, bool)>> = Some(Vec::new());
    let mut required: Vec<(String, bool)> = Vec::new();
    let mut child = *node;
    while let Some(parent) = child.parent() {
        let kind = parent.kind();
        let opens_group = matches!(kind, "preproc_ifdef" | "preproc_if");
        if !matches!(
            kind,
            "preproc_ifdef" | "preproc_if" | "preproc_elif" | "preproc_elifdef" | "preproc_else"
        ) || (opens_group
            && crate::utility::cert_c::ast_utils::is_include_guard(&parent, source))
        {
            child = parent;
            continue;
        }
        let in_alternative = parent
            .child_by_field_name("alternative")
            .is_some_and(|a| a.id() == child.id());
        if arm.is_none() && !in_alternative {
            arm = Some(parent);
        }
        if kind != "preproc_else" {
            if in_alternative {
                if let Some([(name, defined)]) = condition_terms(&parent, source).as_deref() {
                    required.push((name.clone(), !defined));
                }
            } else {
                required.extend(required_terms(&parent, source));
            }
            let fixed = match (in_alternative, condition_terms(&parent, source)) {
                (false, Some(fixed)) => Some(fixed),
                (true, Some(fixed)) if fixed.len() == 1 => {
                    let (name, defined) = fixed.into_iter().next().unwrap();
                    Some(vec![(name, !defined)])
                }
                _ => None,
            };
            terms = match (terms, fixed) {
                (Some(mut terms), Some(fixed)) => {
                    terms.extend(fixed);
                    Some(terms)
                }
                _ => None,
            };
        }
        if opens_group {
            let arm = arm.take().unwrap_or(parent);
            let condition = (terms.is_none() && arm.id() == parent.id())
                .then(|| parent.child_by_field_name("condition"))
                .flatten()
                .map(|c| {
                    c.utf8_text(source.as_bytes())
                        .unwrap_or("")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                });
            required.sort();
            required.dedup();
            out.push(EnclosingArm {
                group: parent,
                arm,
                terms: terms.take(),
                required: std::mem::take(&mut required),
                condition,
            });
            terms = Some(Vec::new());
        }
        child = parent;
    }
    out
}

/// The conditions of the groups enclosing `node` that no term expresses
/// ([`EnclosingArm`]): a first arm's condition text, or [`UNREAD_CONDITION`]
/// for an `#elif`/`#else` arm, whose builds depend on the arms before it.
/// Empty when [`arm_assumptions`] says everything the arms fix.
pub fn unread_conditions(node: &Node, source: &str) -> Vec<String> {
    enclosing_arms(node, source)
        .into_iter()
        .filter(|level| level.terms.is_none())
        .map(|level| {
            level
                .condition
                .unwrap_or_else(|| UNREAD_CONDITION.to_string())
        })
        .collect()
}

/// The term [`marked_arm_assumptions`] adds for a condition nothing reads.
/// No identifier is spelled this way, so no build flag matches it.
pub const UNREAD_CONDITION: &str = "#unread";

/// Whether some build may skip `node`: it sits in an arm of a preprocessor
/// conditional other than a file include guard, whatever that conditional
/// tests (`#if X > 0` and an `||` as much as `#ifdef X`).
pub fn under_a_conditional(node: &Node, source: &str) -> bool {
    under_a_conditional_apart_from(node, source, None)
}

/// [`under_a_conditional`], not counting a conditional that holds the byte
/// at `with` in the same arm as `node`: every build compiling that byte
/// compiles `node` too, so such a conditional cannot split those builds (an
/// `#include` and the call after it, both inside `#ifdef USE_MYASSERT`, or a
/// whole file wrapped in `#ifdef CONFIG_FEATURE`).
pub fn under_a_conditional_apart_from(node: &Node, source: &str, with: Option<usize>) -> bool {
    // The arm of `conditional` holding `byte`: the conditional itself for
    // its first group, else the `#elif`/`#else` alternative whose own group
    // holds it.
    let arm_holding = |conditional: Node, byte: usize| {
        if byte < conditional.start_byte() || byte >= conditional.end_byte() {
            return None;
        }
        let mut arm = conditional;
        while let Some(alternative) = arm
            .child_by_field_name("alternative")
            .filter(|a| a.start_byte() <= byte && byte < a.end_byte())
        {
            arm = alternative;
        }
        Some(arm.id())
    };
    let mut child = *node;
    while let Some(parent) = child.parent() {
        if matches!(parent.kind(), "preproc_ifdef" | "preproc_if")
            && !crate::utility::cert_c::ast_utils::is_include_guard(&parent, source)
            && with.is_none_or(|with| {
                arm_holding(parent, with) != arm_holding(parent, node.start_byte())
            })
        {
            return true;
        }
        child = parent;
    }
    false
}

/// [`arm_assumptions`], with `(UNREAD_CONDITION, true)` in place of the empty
/// set when `node` sits under a conditional it cannot read
/// ([`under_a_conditional`]): empty then means only that `node` is compiled
/// in every build, so a reader asking whether a definition is unconditional
/// is not told so of one under `#if MY_ASSERT_LEVEL > 0`. A reader pairing
/// definitions with calls drops the term, which fixes nothing.
pub fn marked_arm_assumptions(node: &Node, source: &str) -> Vec<(String, bool)> {
    let out = arm_assumptions(node, source);
    if out.is_empty() && under_a_conditional(node, source) {
        return vec![(UNREAD_CONDITION.to_string(), true)];
    }
    out
}

/// Whether 1-based `line` of `source` survives preprocessing with the macros
/// in `assumptions` fixed. See [`arm_assumptions`].
///
/// A rule asks this for many calls in one file under a handful of
/// assumption sets, so the regions are computed once per (file contents,
/// assumption set) and kept per thread until a different file is asked
/// about.
pub fn line_compiles_under(source: &str, line: usize, assumptions: &[(String, bool)]) -> bool {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::hash::{Hash, Hasher};
    /// The file the regions were computed for (hash, length), and the
    /// regions per assumption set.
    type Cache = (u64, usize, HashMap<Vec<(String, bool)>, DeadRegions>);
    thread_local! {
        static CACHE: RefCell<Cache> = RefCell::new((0, 0, HashMap::new()));
    }
    if assumptions.is_empty() {
        return true;
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    source.hash(&mut hasher);
    let key = (hasher.finish(), source.len());
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if (cache.0, cache.1) != key {
            *cache = (key.0, key.1, HashMap::new());
        }
        let regions = cache.2.entry(assumptions.to_vec()).or_insert_with(|| {
            let table: PlatformAssumptions = assumptions.iter().cloned().collect();
            DeadRegions::under(source, &table)
        });
        !regions.contains_line(line)
    })
}

/// [`line_compiles_under`] for many lines of one file, the regions kept per
/// assumption set: built once per file, so a lookup costs no hash of the
/// source (a rule asking at every call in a large file made that quadratic).
pub struct ConfiguredLines<'s> {
    source: &'s str,
    regions: std::cell::RefCell<std::collections::HashMap<Vec<(String, bool)>, DeadRegions>>,
}

impl<'s> ConfiguredLines<'s> {
    /// The lines of `source`, no assumption set read yet.
    pub fn of(source: &'s str) -> Self {
        Self {
            source,
            regions: Default::default(),
        }
    }

    /// Whether 1-based `line` survives preprocessing with the macros in
    /// `assumptions` fixed.
    pub fn compiles_under(&self, line: usize, assumptions: &[(String, bool)]) -> bool {
        if assumptions.is_empty() {
            return true;
        }
        let mut regions = self.regions.borrow_mut();
        let dead = regions.entry(assumptions.to_vec()).or_insert_with(|| {
            let table: PlatformAssumptions = assumptions.iter().cloned().collect();
            DeadRegions::under(self.source, &table)
        });
        !dead.contains_line(line)
    }
}

/// The `(name, defined)` terms a conditional's own condition asserts when
/// its then-arm is taken, or `None` when it asserts something this cannot
/// express.
fn condition_terms(cond_node: &Node, source: &str) -> Option<Vec<(String, bool)>> {
    let text = |n: Node| n.utf8_text(source.as_bytes()).unwrap_or("").to_string();
    if matches!(cond_node.kind(), "preproc_ifdef" | "preproc_elifdef") {
        let name = text(cond_node.child_by_field_name("name")?);
        let directive = text(cond_node.child(0)?);
        return Some(vec![(name, !directive.ends_with("ndef"))]);
    }
    let mut terms = Vec::new();
    conjunction_terms(
        cond_node.child_by_field_name("condition")?,
        source,
        &mut terms,
    )?;
    Some(terms)
}

/// The `(name, defined)` conjuncts of a conditional's own condition that
/// hold whenever its then-arm is taken, skipping a conjunct they cannot
/// express rather than giving up on the whole condition: `defined(A) &&
/// LEVEL > 2` gives `A` defined. Nothing from an `||` or any other operator.
fn required_terms(cond_node: &Node, source: &str) -> Vec<(String, bool)> {
    if let Some(terms) = condition_terms(cond_node, source) {
        return terms;
    }
    let mut out = Vec::new();
    if let Some(condition) = cond_node.child_by_field_name("condition") {
        readable_conjuncts(condition, source, &mut out);
    }
    out
}

/// [`conjunction_terms`] that keeps the conjuncts it can read and skips the
/// rest.
fn readable_conjuncts(expr: Node, source: &str, out: &mut Vec<(String, bool)>) {
    let text = |n: Node| n.utf8_text(source.as_bytes()).unwrap_or("").to_string();
    match expr.kind() {
        "parenthesized_expression" => {
            if let Some(inner) = expr.named_child(0) {
                readable_conjuncts(inner, source, out);
            }
        }
        "binary_expression"
            if expr
                .child_by_field_name("operator")
                .is_some_and(|o| text(o) == "&&") =>
        {
            for side in ["left", "right"] {
                if let Some(operand) = expr.child_by_field_name(side) {
                    readable_conjuncts(operand, source, out);
                }
            }
        }
        _ => {
            let mut term = Vec::new();
            if conjunction_terms(expr, source, &mut term).is_some() {
                out.extend(term);
            }
        }
    }
}

fn conjunction_terms(expr: Node, source: &str, out: &mut Vec<(String, bool)>) -> Option<()> {
    let text = |n: Node| n.utf8_text(source.as_bytes()).unwrap_or("").to_string();
    match expr.kind() {
        "parenthesized_expression" => conjunction_terms(expr.named_child(0)?, source, out),
        "binary_expression" if text(expr.child_by_field_name("operator")?) == "&&" => {
            conjunction_terms(expr.child_by_field_name("left")?, source, out)?;
            conjunction_terms(expr.child_by_field_name("right")?, source, out)
        }
        "preproc_defined" => {
            out.push((text(expr.named_child(0)?), true));
            Some(())
        }
        "unary_expression" if text(expr.child_by_field_name("operator")?) == "!" => {
            let arg = expr.child_by_field_name("argument")?;
            let arg = if arg.kind() == "parenthesized_expression" {
                arg.named_child(0)?
            } else {
                arg
            };
            (arg.kind() == "preproc_defined").then_some(())?;
            out.push((text(arg.named_child(0)?), false));
            Some(())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arms_of_function(src: &str, name: &str) -> Vec<(String, bool)> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(src, None).unwrap();
        let root = tree.root_node();
        let f = lang_parsing_substrate::query::find_descendants(root, |n| {
            n.kind() == "function_definition"
                && n.utf8_text(src.as_bytes()).unwrap_or("").contains(name)
        })
        .into_iter()
        .next()
        .expect("function");
        arm_assumptions(&f, src)
    }

    #[test]
    fn else_of_ifdef_fixes_the_macro_undefined() {
        let src =
            "#ifdef EAPOL\nint init(int *c);\n#else\nint init_stub(int *c) { return 0; }\n#endif\n";
        assert_eq!(
            arms_of_function(src, "init_stub"),
            vec![("EAPOL".to_string(), false)]
        );
    }

    #[test]
    fn conjunction_of_defined_terms_fixes_each() {
        let src = "#if defined(A) && !defined(B)\nint f(void) { return 0; }\n#endif\n";
        assert_eq!(
            arms_of_function(src, "f(void)"),
            vec![("A".to_string(), true), ("B".to_string(), false)]
        );
    }

    #[test]
    fn a_value_test_or_an_include_guard_fixes_nothing() {
        assert!(arms_of_function(
            "#if VERSION > 2\nint f(void) { return 0; }\n#endif\n",
            "f(void)"
        )
        .is_empty());
        assert!(arms_of_function(
            "#ifndef H_H\n#define H_H\nint f(void) { return 0; }\n#endif\n",
            "f(void)"
        )
        .is_empty());
    }

    #[test]
    fn a_call_in_the_exclusive_arm_does_not_compile_with_it() {
        let caller = "#if defined(EAPOL) && !defined(NO_WPA)\nvoid g(int *c) { init(c); }\n#endif\nvoid h(int *c) { init(c); }\n";
        let stub = vec![("EAPOL".to_string(), false)];
        assert!(!line_compiles_under(caller, 2, &stub));
        assert!(line_compiles_under(caller, 4, &stub));
    }

    const HOSTAP_COMMON_H: &str = "\
#ifdef _MSC_VER
typedef UINT16 u16;
#define WPA_TYPES_DEFINED
#endif /* _MSC_VER */

#ifdef __vxworks
typedef UINT16 u16;
#define WPA_TYPES_DEFINED
#endif /* __vxworks */

#ifndef WPA_TYPES_DEFINED
typedef uint16_t u16;
#define WPA_TYPES_DEFINED
#endif /* !WPA_TYPES_DEFINED */
";

    #[test]
    fn posix_profile_kills_msc_and_vxworks_arms_but_not_the_fallback() {
        let dead = DeadRegions::of(HOSTAP_COMMON_H);
        assert!(dead.contains_line(2), "_MSC_VER arm is dead");
        assert!(dead.contains_line(7), "__vxworks arm is dead");
        // A `#define WPA_TYPES_DEFINED` inside a dead arm must not count as
        // evidence, or the real fallback arm would read as dead too.
        assert!(
            !dead.contains_line(12),
            "the #ifndef WPA_TYPES_DEFINED arm is the live one"
        );
    }

    #[test]
    fn attribution_separates_the_profile_from_the_file() {
        // Three dead arms, one per cause: the profile's (_MSC_VER), the
        // file's own unconditional #define, and #if 0.
        let src = "\
#ifdef _MSC_VER
typedef UINT16 u16;
#endif
#define HAVE_IT
#ifndef HAVE_IT
int local_dead;
#endif
#if 0
int never;
#endif
";
        let dead = DeadRegions::attributed(src);
        assert_eq!(
            dead.evidence_for_line(2).map(|(_, e)| e),
            Some(DeadEvidence::AssumedConfiguration),
            "no file defines _MSC_VER; only the POSIX profile kills this arm"
        );
        assert_eq!(
            dead.evidence_for_line(6).map(|(_, e)| e),
            Some(DeadEvidence::FileProven),
            "the unconditional #define above the test is local proof"
        );
        assert_eq!(
            dead.evidence_for_line(9),
            Some((DeadCodeReason::IfZero, DeadEvidence::FileProven))
        );
        assert_eq!(dead.evidence_for_line(4), None, "live line has no evidence");
    }

    #[test]
    fn of_does_not_pay_for_attribution() {
        // `of` is the collector path: same ranges, evidence deliberately unset
        // rather than guessed, so a caller cannot read an attribution that was
        // never measured.
        let src = "#ifdef _MSC_VER
typedef UINT16 u16;
#endif
";
        let plain = DeadRegions::of(src);
        assert!(plain.contains_line(2));
        assert_eq!(plain.evidence_for_line(2), None);
        assert!(DeadRegions::attributed(src).evidence_for_line(2).is_some());
    }

    #[test]
    fn build_config_macro_stays_neutral() {
        let dead = DeadRegions::of(
            "#ifdef WPA_TRACE\n#define os_strdup(s) trace_strdup(s)\n#else\n#define os_strdup(s) strdup(s)\n#endif\n",
        );
        assert!(
            dead.regions.is_empty(),
            "no opinion on WPA_TRACE: {:?}",
            dead
        );
    }

    /// The declared-configuration cases go through `under`, not the global
    /// profile: `OnceLock` is per-process and the test binary runs them all in
    /// one, so a test that installed a profile would decide what every other
    /// test sees. `declare_scan_profile` itself is only the overlay + set, and
    /// the overlay is what these pin down.
    fn declared(pairs: &[(&str, bool)]) -> PlatformAssumptions {
        let mut table = posix_default_assumptions();
        table.extend(pairs.iter().map(|(n, v)| (n.to_string(), *v)));
        table
    }

    #[test]
    fn a_declared_define_kills_an_arm_a_default_scan_cannot_judge() {
        // A build-config axis: no platform macro appears, so the POSIX default
        // has no opinion and both arms stay live for first-wins to arbitrate.
        // The build saying -DWITH_TLS is what settles it.
        const SRC: &str = "\
#ifdef WITH_TLS
#define net_read(s) tls_read(s)
#else
#define net_read(s) read(s)
#endif
";
        let default = DeadRegions::of(SRC);
        assert!(
            !default.contains_line(2) && !default.contains_line(4),
            "no declaration: both arms live, first wins (unchanged behaviour)"
        );

        let declared_on = DeadRegions::under(SRC, &declared(&[("WITH_TLS", true)]));
        assert!(!declared_on.contains_line(2), "the declared arm is live");
        assert!(declared_on.contains_line(4), "its #else is dead");
    }

    /// The mechanism's ceiling, pinned deliberately: the substrate's scanner
    /// classifies `#if`/`#ifdef`/`#ifndef` and the matching `#else`, but an
    /// `#elif` condition is never evaluated -- it only closes a region the
    /// opening `#if` started. So sqlite's `ALWAYS(X)`, whose second definition
    /// sits in an `#elif !defined(NDEBUG)` arm, is NOT resolved by declaring
    /// `-DNDEBUG`, and no amount of declaration will do it until the substrate
    /// learns `#elif`. If this test starts failing because the arm became dead,
    /// that is the substrate gaining the capability -- widen the declaration's
    /// reach here and in `docs/design/multi-configuration-scanning.md` §7.
    #[test]
    fn an_elif_arm_is_beyond_what_a_declaration_can_settle() {
        const SRC: &str = "\
#if defined(SQLITE_OMIT_AUXILIARY_SAFETY_CHECKS)
# define ALWAYS(X) (1)
#elif !defined(NDEBUG)
# define ALWAYS(X) ((X)?1:(assert(0),0))
#else
# define ALWAYS(X) (X)
#endif
";
        let table = declared(&[
            ("NDEBUG", true),
            ("SQLITE_OMIT_AUXILIARY_SAFETY_CHECKS", false),
        ]);
        let dead = DeadRegions::under(SRC, &table);
        assert!(
            dead.contains_line(2),
            "the opening #if IS settled by the declaration"
        );
        assert!(
            !dead.contains_line(4),
            "but the #elif arm is not evaluated, so -DNDEBUG does not kill it"
        );
    }

    #[test]
    fn a_declared_undefine_kills_the_then_arm() {
        // -UCONFIG_SAE is a positive fact: the #ifdef arm cannot compile.
        let dead = DeadRegions::under(
            "#ifdef CONFIG_SAE\nint sae;\n#else\nint stub;\n#endif\n",
            &declared(&[("CONFIG_SAE", false)]),
        );
        assert!(dead.contains_line(2), "the -U'd arm is dead");
        assert!(!dead.contains_line(4), "its #else is the live one");
    }

    #[test]
    fn the_declaration_overrides_the_posix_default() {
        // A Windows build's database is the better authority on _WIN32 than our
        // POSIX guess, which would call this arm dead.
        let dead = DeadRegions::under(
            "#ifdef _WIN32\nint win;\n#else\nint posix;\n#endif\n",
            &declared(&[("_WIN32", true)]),
        );
        assert!(!dead.contains_line(2), "declared _WIN32 arm is live");
        assert!(dead.contains_line(4), "and the POSIX arm is the dead one");
    }

    #[test]
    fn a_name_the_declaration_does_not_mention_keeps_its_default() {
        let table = declared(&[("CONFIG_SAE", true)]);
        let dead = DeadRegions::under(
            "#ifdef _MSC_VER\nint msc;\n#endif\n#ifdef WPA_TRACE\nint trace;\n#endif\n",
            &table,
        );
        assert!(dead.contains_line(2), "_MSC_VER still undefined by default");
        assert!(
            !dead.contains_line(5),
            "WPA_TRACE is unmentioned either way, so it stays Neutral"
        );
    }

    #[test]
    fn local_define_overrides_the_assumption() {
        // Local evidence wins over the seeded table (substrate contract).
        let dead =
            DeadRegions::of("#define _WIN32 1\n#ifdef _WIN32\nint a;\n#else\nint b;\n#endif\n");
        assert!(!dead.contains_line(3));
        assert!(dead.contains_line(5));
    }
}
