//! Analysis settings: the policy and environment axes of ADR-0015, the
//! `default` and `strict` presets over them, and the one table of named
//! options every relaxation must appear in.
//!
//! **Policy** says what the rules require of the code (which findings are
//! reported). **Environment** says what the analyzer believes about the
//! platform the code runs on (which library and startup contracts hold).
//! The two never fold into one switch: an embedded team on a libc that
//! honors `free(NULL)` can still want the strict policy.
//!
//! [`OPTIONS`] is the record of what the default preset relaxes. The
//! `--list-options` listing and `docs/options.rst` are both rendered from it,
//! so neither can disagree with the tool. Adding a relaxation means adding a
//! row here (with its basis) and reading it through
//! [`AnalysisSettings::flag`]; nothing else needs wiring.

pub mod closure;
pub mod memory;
pub mod threads;

pub use crate::utility::cert_c::data_model::{DataModel, Fact, FactSource, IntFacts};
use anyhow::{bail, Result};
pub use memory::{AllocatorContract, MemoryDeclarations};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
pub use threads::{ThreadDeclarations, ThreadsConfig};

/// A named preset: a value for both axes at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    /// Default policy, hosted environment: the average codebase.
    Default,
    /// Strict policy, hosted environment: each rule as written, trusting the
    /// ISO C library, and the POSIX contracts only where POSIX is declared.
    Strict,
    /// Pedantic policy, hosted environment: a closed-form reading beyond
    /// each rule's text (ADR-0015, 2026-10-07 amendment). No library
    /// contract is trusted unless a `libc` is declared.
    Pedantic,
}

impl Preset {
    /// Every preset, in the order of the axis ADR-0015 orders them on.
    pub const ALL: [Preset; 3] = [Preset::Default, Preset::Strict, Preset::Pedantic];

    /// The policy and environment this preset names.
    pub fn axes(self) -> (Policy, EnvironmentKind) {
        match self {
            Preset::Default => (Policy::Default, EnvironmentKind::Hosted),
            Preset::Strict => (Policy::Strict, EnvironmentKind::Hosted),
            Preset::Pedantic => (Policy::Pedantic, EnvironmentKind::Hosted),
        }
    }

    /// Whether this preset trusts a library only when one is declared:
    /// otherwise a hosted environment implies the ISO C and POSIX model.
    pub fn requires_libc_declaration(self) -> bool {
        self == Preset::Pedantic
    }

    /// The data model this preset assumes on a hosted target when none is
    /// declared: `default`, the relaxed preset, assumes the common hosted
    /// model (LP64), as a developer expects; `strict` credits only what ISO
    /// C guarantees, and `pedantic` needs one declared and says so.
    pub fn assumed_data_model(self) -> Option<DataModel> {
        (self == Preset::Default).then_some(DataModel::Lp64)
    }

    /// Whether this preset needs the data model declared: undeclared, the
    /// scan credits only ISO C's minimums and says so.
    pub fn requires_data_model_declaration(self) -> bool {
        self == Preset::Pedantic
    }

    /// The preset whose policy is `policy`.
    pub fn of_policy(policy: Policy) -> Self {
        match policy {
            Policy::Default => Preset::Default,
            Policy::Strict => Preset::Strict,
            Policy::Pedantic => Preset::Pedantic,
        }
    }
}

/// What the rules require of the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    /// Strict minus the relaxations [`OPTIONS`] names.
    Default,
    /// Every violating line reported; no assumption credited.
    Strict,
    /// Beyond the text where a rule's pedantic reading says so; otherwise
    /// the strict policy. A rule reads it through
    /// [`AnalysisSettings::policy`], and a rule's [`PRESET_TABLE`] row may
    /// decline it outright.
    Pedantic,
}

impl Policy {
    /// Every policy, in the order of the axis ADR-0015 orders them on.
    pub const ALL: [Policy; 3] = [Policy::Default, Policy::Strict, Policy::Pedantic];

    /// The policy's place in [`Policy::ALL`].
    pub const fn index(self) -> usize {
        match self {
            Policy::Default => 0,
            Policy::Strict => 1,
            Policy::Pedantic => 2,
        }
    }
}

/// Whether the code runs under a hosted or a freestanding implementation
/// (C11 5.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvironmentKind {
    /// A hosted implementation: the full library and `main`'s guarantees.
    Hosted,
    /// A freestanding implementation: no library semantics beyond the
    /// language.
    Freestanding,
}

/// The C library model whose documented contracts the analyzer may trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Libc {
    /// The ISO C and POSIX contracts, and nothing one libc adds. The model
    /// published benchmark figures use.
    IsoPosix,
    /// GNU C library.
    Glibc,
    /// musl libc.
    Musl,
    /// newlib.
    Newlib,
    /// newlib built with nano-malloc and nano formatted I/O, which replace only
    /// the allocator and the formatted I/O functions (newlib's README,
    /// `--enable-newlib-nano-malloc`, `--enable-newlib-nano-formatted-io`).
    /// Its `free(NULL)` returns at once and its `realloc(NULL, n)` calls
    /// malloc (newlib-cygwin 06add56f, `newlib/libc/stdlib/nano-mallocr.c`,
    /// `nano_free` and `nano_realloc`).
    NewlibNano,
    /// picolibc.
    Picolibc,
    /// An in-house library: no contract is trusted until an override
    /// states it.
    Custom,
}

/// How an `#include` name is matched against the files on disk: a fact about
/// the toolchain that builds the code, not a contract the rules trust, so it
/// is a field of the environment rather than a row of [`OPTIONS`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IncludeNames {
    /// Byte-for-byte, as GCC and Clang on a POSIX file system see it.
    #[default]
    Exact,
    /// Ignoring case, as cl sees it: Windows looks a file name up
    /// case-insensitively unless a directory has been marked case-sensitive
    /// (Microsoft Learn, "Case sensitivity"). An exact-case entry still wins.
    CaseInsensitive,
}

/// The edition of ISO C the code is written for: a fact a project declares,
/// never inferred. Unset, no edition-specific reading is credited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CStandard {
    /// ISO/IEC 9899:1990 (ANSI C89).
    C89,
    /// ISO/IEC 9899:1999.
    C99,
    /// ISO/IEC 9899:2011.
    C11,
    /// ISO/IEC 9899:2018.
    C17,
    /// ISO/IEC 9899:2024.
    C23,
}

/// The edition of POSIX the code is built against: a fact a project
/// declares, never inferred. Unset, no edition-specific reading is credited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PosixVersion {
    /// Not a POSIX system.
    #[serde(rename = "none")]
    None,
    /// POSIX of an edition older than POSIX.1-2001 (POSIX.1-1990 or -1996,
    /// XPG4 or SUSv2): declared, but no edition-specific reading is credited.
    /// What `-D_POSIX_C_SOURCE=1`, `=199506L` or `-D_XOPEN_SOURCE=500` says.
    #[serde(rename = "pre2001")]
    Pre2001,
    /// POSIX.1-2001.
    #[serde(rename = "2001")]
    Posix2001,
    /// POSIX.1-2008.
    #[serde(rename = "2008")]
    Posix2008,
    /// POSIX.1-2017.
    #[serde(rename = "2017")]
    Posix2017,
    /// POSIX.1-2024.
    #[serde(rename = "2024")]
    Posix2024,
}

/// Where a declared edition fact came from. Facts come from the project's
/// configuration or from a compile database it passes, never from the host
/// that runs the scan (ADR-0015, 2026-10-08 amendment, Decision 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum EditionSource {
    /// `--set` or a dedicated flag.
    Cli,
    /// The project's `[environment]`.
    Config,
    /// A compile database's command for the translation unit.
    CompileDb,
}

impl EditionSource {
    /// The word a report shows.
    pub fn label(self) -> &'static str {
        match self {
            EditionSource::Cli => "cli",
            EditionSource::Config => "config",
            EditionSource::CompileDb => "compile database",
        }
    }
}

/// Where the data model in force came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DataModelSource {
    /// The command line, the project's `[environment]` or a compile
    /// database declared it.
    Declared(EditionSource),
    /// Nothing declared one, and the preset assumes it
    /// ([`Preset::assumed_data_model`]).
    Preset,
    /// Nothing declared one, and the preset assumes none: only what ISO C
    /// guarantees is credited.
    Undeclared,
}

impl DataModelSource {
    /// The words a report shows.
    pub fn label(self) -> &'static str {
        match self {
            DataModelSource::Declared(source) => source.label(),
            DataModelSource::Preset => "assumed by the preset",
            DataModelSource::Undeclared => "undeclared",
        }
    }
}

/// The edition and target facts one compile command states. A compile
/// database is a declaration, so each field is a declared fact, and only a
/// flag that says so sets one: nothing is inferred from the compiler's
/// defaults or from the host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TuFacts {
    /// The edition of ISO C a `-std=` flag names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_standard: Option<CStandard>,
    /// The edition of POSIX a `-D_POSIX_C_SOURCE=` or `-D_XOPEN_SOURCE=` flag
    /// names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posix_version: Option<PosixVersion>,
    /// The data model `-m32` or `-m64` selects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_model: Option<DataModel>,
}

impl TuFacts {
    /// Whether the command states no fact.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The facts a compile database declares, per translation unit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompileFacts {
    /// The directory the database's units share, which the settings hash
    /// strips from each unit's path so equal declarations on two machines
    /// hash alike. Empty when the database compiles no unit.
    pub root: String,
    /// The facts each unit's command states, by the path the file system
    /// resolves the unit to. A unit that states none is absent.
    pub per_tu: BTreeMap<String, TuFacts>,
    /// How many units the database compiles.
    pub unit_count: usize,
    /// The edition declarations the database makes that name no edition the
    /// tool knows (`unit: flag`): none is read as a fact.
    pub unrecognized: Vec<String>,
}

impl CompileFacts {
    /// The facts of the file at `path`, if its command states any. `path` is
    /// spelled as the scan walk spelled it, relative to the working directory
    /// when the scan was given a relative path, so it is resolved the way
    /// the units were before it is looked up.
    pub fn of(&self, path: &str) -> Option<&TuFacts> {
        self.per_tu.get(path).or_else(|| {
            self.per_tu
                .get(&crate::analyze::compile_commands::real_path(
                    std::path::Path::new(path),
                ))
        })
    }

    /// Whether every compiled unit's command states `pick`'s fact.
    fn covers_every_unit(&self, pick: impl Fn(&TuFacts) -> bool) -> bool {
        self.unit_count > 0
            && self.per_tu.len() == self.unit_count
            && self.per_tu.values().all(pick)
    }

    /// The data model every compiled unit states, when they all state the
    /// same one. A unit that states none makes the model unknown for the
    /// project: it is not inferred from the units that do.
    fn unanimous_data_model(&self) -> Option<DataModel> {
        if !self.covers_every_unit(|t| t.data_model.is_some()) {
            return None;
        }
        let mut models = self.per_tu.values().filter_map(|f| f.data_model);
        let first = models.next()?;
        models.all(|m| m == first).then_some(first)
    }

    fn relative<'a>(&self, path: &'a str) -> &'a str {
        path.strip_prefix(&self.root)
            .map(|p| p.trim_start_matches('/'))
            .unwrap_or(path)
    }
}

/// Whether POSIX holds, and where that came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PosixState {
    /// A project declared an edition of POSIX, or `none`.
    Declared(PosixVersion, EditionSource),
    /// Nothing is declared and the preset assumes POSIX with no edition.
    Assumed,
    /// Nothing is declared and the preset assumes none.
    Unknown,
}

impl PosixState {
    /// Whether the POSIX contracts and exemptions apply.
    pub fn holds(self) -> bool {
        match self {
            PosixState::Declared(v, _) => v != PosixVersion::None,
            PosixState::Assumed => true,
            PosixState::Unknown => false,
        }
    }
}

/// A fact the configuration and a compile database state differently for one
/// translation unit. The configuration wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditionConflict {
    /// The unit's path.
    pub file: String,
    /// The fact's key.
    pub fact: &'static str,
    /// What the configuration declares, and which layer wrote it.
    pub config: String,
    /// What the compile database declares for the unit.
    pub compile_db: String,
}

impl fmt::Display for EditionConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} is {} in the configuration and {} in the compile database; the configuration wins",
            self.file, self.fact, self.config, self.compile_db
        )
    }
}

/// The rules whose findings depend on POSIX being declared: under `strict`
/// or `pedantic` with `posix_version` unknown, none of them credits it. The
/// first three read a POSIX-only entry of a library contract today (`_exit`
/// ends a path; a POSIX call's side effects); FIO14-C exempts its
/// constructs when POSIX holds; FIO46-C reports a second `close` of a
/// descriptor only then; MSC32-C reads the POSIX generators only then; the
/// others are ruled to exempt a construct under POSIX and do not read the
/// fact yet.
pub static POSIX_DEPENDENT_RULES: &[&str] = &[
    "API00-C", "CON37-C", "FIO08-C", "FIO14-C", "FIO19-C", "FIO24-C", "FIO46-C", "MSC05-C",
    "MSC32-C", "MSC37-C", "PRE31-C", "SIG30-C",
];

/// Which axis an option belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Axis {
    /// Set by the policy.
    Policy,
    /// Set by the environment.
    Environment,
}

/// How widely an option applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// A policy relaxation many rules honor. Adding one amends ADR-0015.
    CrossCutting,
    /// A policy relaxation of one rule's checkable form.
    RuleSpecific(&'static str),
    /// A contract of the environment the code runs in.
    Contract,
}

/// Where an option's value comes from before any override.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A policy option: its value under each policy.
    Policy {
        /// Value under the default policy.
        default: bool,
        /// Value under the strict policy.
        strict: bool,
        /// Value under the pedantic policy.
        pedantic: bool,
    },
    /// Holds only in a hosted environment.
    Hosted,
    /// A library contract: holds when the declared libc model documents it.
    Library(&'static [Libc]),
    /// A language guarantee that only a nonconforming environment breaks:
    /// holds unless overridden.
    Language,
    /// A fact about the scanned program that only its user can declare,
    /// under either preset: false unless overridden.
    Declared,
    /// A fact about the target platform that most hosted targets share, as
    /// the data model is: the default preset assumes it for a hosted
    /// environment, as it assumes LP64; the stricter presets hold it only
    /// when the declared libc model documents it.
    Platform(&'static [Libc]),
}

/// One named option: a relaxation or a contract the analyzer may assume.
#[derive(Debug, Clone, Copy)]
pub struct OptionSpec {
    /// Stable key, as written in the manifest and `--set`.
    pub name: &'static str,
    /// The axis it belongs to.
    pub axis: Axis,
    /// How widely it applies.
    pub scope: Scope,
    /// Where its value comes from.
    pub source: Source,
    /// The oracle tag on rows this option affects (ADR-0015 Decision 5).
    pub oracle_tag: &'static str,
    /// One line on what `true` lets the analyzer assume.
    pub summary: &'static str,
    /// The evidence for it: analyzers that make the same assumption, or the
    /// clause of the standard or library documentation a contract rests on.
    pub basis: &'static str,
}

/// Every libc model that documents the ISO C allocation contracts.
const CONFORMING_LIBCS: &[Libc] = &[
    Libc::IsoPosix,
    Libc::Glibc,
    Libc::Musl,
    Libc::Newlib,
    Libc::NewlibNano,
    Libc::Picolibc,
];

/// Options that enter the settings hash only when overridden away from the
/// value their source derives. Each was added after runs had already been
/// recorded, so settings that merely take the implied value keep the hash
/// those runs carry.
const HASHED_ONLY_WHEN_OVERRIDDEN: &[&str] = &[
    "library_macros_evaluate_once",
    "env33_locally_constructed_command_allowed",
    "env33_exec_spawn_exempt",
    "env33_shell_exec_exempt",
    "fio21_tmpfile_exempt_under_posix",
    "pos34_main_frame_exempt",
    "pos34_exit_path_exempt",
    "msc37_attribute_noreturn",
    "flp36_constant_assert_is_guard",
    "flp00_exact_zero_comparison_exempt",
    "pre31_listed_library_calls_pure",
    "signal_handlers_persistent",
    "iec_60559_sqrt",
];

/// The libc models whose documentation makes `sqrt` correctly rounded in
/// binary64 on every target they support.
const IEC_60559_SQRT_LIBCS: &[Libc] = &[Libc::Glibc, Libc::Musl];

/// The value `o` takes from its source before any override.
fn derived_value(
    o: &OptionSpec,
    policy: Policy,
    environment: EnvironmentKind,
    libc: Option<Libc>,
) -> bool {
    match o.source {
        Source::Policy {
            default,
            strict,
            pedantic,
        } => match policy {
            Policy::Default => default,
            Policy::Strict => strict,
            Policy::Pedantic => pedantic,
        },
        Source::Hosted => environment == EnvironmentKind::Hosted,
        Source::Library(libcs) => libc.is_some_and(|l| libcs.contains(&l)),
        Source::Language => true,
        Source::Declared => false,
        Source::Platform(libcs) => {
            libc.is_some_and(|l| libcs.contains(&l))
                || (policy == Policy::Default && environment == EnvironmentKind::Hosted)
        }
    }
}

/// Every option the tool supports. The listing and the generated
/// documentation are rendered from this table.
pub static OPTIONS: &[OptionSpec] = &[
    OptionSpec {
        name: "assert_is_guard",
        axis: Axis::Policy,
        scope: Scope::CrossCutting,
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "assert-dominated",
        summary: "A dominating assert whose condition establishes the property is a guard, \
                  even if NDEBUG can strip it.",
        basis: "The Clang Static Analyzer, Polyspace and Coverity's models treat a live \
                assert as an assumption; CERT's EXP34-C compliant solution uses one.",
    },
    OptionSpec {
        name: "first_site_only",
        axis: Axis::Policy,
        scope: Scope::CrossCutting,
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "dependent-site",
        summary: "In a proof chain, only the first failing site is reported, not the sites \
                  that depend on the same missing check.",
        basis: "Mainstream path-sensitive analyzers report one missing check once.",
    },
    OptionSpec {
        name: "trust_noreturn_keyword",
        axis: Axis::Policy,
        scope: Scope::CrossCutting,
        source: Source::Policy {
            default: true,
            strict: true,
            pedantic: false,
        },
        oracle_tag: "noreturn-trusted",
        summary: "A function declared _Noreturn (or <stdnoreturn.h> noreturn, or C23 \
                  [[noreturn]]) is trusted not to return; otherwise only a body verified \
                  never to return proves it.",
        basis: "C11 6.7.4p8, 7.23; C23 6.7.13.7. CERT MSC37-C-EX2 exempts a path that \
                calls a function marked _Noreturn. A GNU noreturn attribute, [[gnu::noreturn]] \
                included, is not proof under this option; only MSC37-C credits it, through \
                its own option msc37_attribute_noreturn.",
    },
    OptionSpec {
        name: "msc12_dead_callers",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("MSC12-C"),
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "dead-callers",
        summary: "MSC12-C: a static function whose only callers are themselves never \
                  executed (the leaf of a chain of uncalled statics, or a cycle of statics \
                  nothing else calls) is reported as called only from code that never runs. \
                  Withdrawn, only a static with no caller but itself is reported, as the \
                  rule's text reads \"no caller\".",
        basis: "MSC12-C asks for code that is never executed to be removed; a function only \
                such code calls is never executed. The strict and pedantic policies keep \
                the literal reading, a function with no caller (MSC12-C/2026-11-24/dead-callers).",
    },
    OptionSpec {
        name: "pre31_unknown_call_pure",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("PRE31-C"),
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "call-side-effect-unproven",
        summary: "PRE31-C: an unproven call, in an argument an unsafe macro may evaluate other \
                  than once, is not treated as a side effect: a call to a function with no \
                  definition in the scanned files and no library contract, a call through a \
                  pointer, strerror, inet_ntoa, strsignal, gai_strerror, getenv, gmtime and \
                  asctime (whose only effect is the static buffer they return), or a call to \
                  a scanned function that reaches one of these and nothing shown to have a \
                  side effect. A callee shown to have a side effect, in whichever scanned \
                  file it is defined, is reported either way.",
        basis: "C11 5.1.2.3p2 (which CERT quotes) makes a call a side effect only when the \
                function does one. cppcheck's assertWithSideEffect and Polyspace's MISRA C:2012 \
                Rule 13.5 flag only callees they can show are impure. clang-tidy's \
                bugprone-assert-side-effect ignores calls by default. PC-lint and Parasoft's \
                CERT_C-PRE31-c count every call, as the strict policy does.",
    },
    OptionSpec {
        name: "pre31_listed_library_calls_pure",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("PRE31-C"),
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "library-call-errno-unproven",
        summary: "PRE31-C: a call to an ISO C or POSIX function the stdlib_call_effects \
                  contract lists as free of side effects (strlen, memcmp, isdigit, fabs, \
                  ntohs, ...) is not a side effect. Off, such a call is an unproven one, \
                  like a call to a function the scan has no body for.",
        basis: "Those functions modify no object (C11 7.24 and 7.4), and analyzers that \
                exempt calls they can show are pure treat them so. CERT PRE31-C-EX1 counts \
                \"even changing errno\" as a side effect, and C11 7.5p3 lets any library \
                function set errno unless its description says otherwise, so the strict \
                policy does not credit them.",
    },
    OptionSpec {
        name: "env33_locally_constructed_command_allowed",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("ENV33-C"),
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "command-untainted",
        summary: "ENV33-C: a call to system(), popen() or an equivalent is not reported when \
                  the command is not a string literal and no untrusted input can reach it: \
                  the calling function reads none (no recv, fgets, getenv, read and the like) \
                  and either takes no pointer or array parameter, or is static with its \
                  address never taken and every caller, up to ones taking no parameters, \
                  reads none and returns no tainted value (closed_program does not widen \
                  this: ADR-0011). Off, every call is reported as CERT's page is written. \
                  system(NULL) (CERT EX1) is not reported under either value.",
        basis: "Taint-tracking command-injection checkers report a command only when untrusted \
                data reaches it: CodeQL's cpp/command-line-injection. clang-tidy's \
                cert-env33-c reports every call except system(NULL), as the strict policy \
                does (ADR-0001).",
    },
    OptionSpec {
        name: "env33_exec_spawn_exempt",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("ENV33-C"),
        source: Source::Policy {
            default: true,
            strict: true,
            pedantic: false,
        },
        oracle_tag: "exec-spawn-not-command-processor",
        summary: "ENV33-C: a call to a Windows _exec* or _spawn* function is not reported: it \
                  runs a program directly, not through a command processor. Off, each is \
                  reported like system().",
        basis: "CERT ENV33-C: \"Do not invoke a command processor via system() or equivalent \
                functions\"; its compliant solutions call execve() and CreateProcess(), which \
                run a program the same way _exec* and _spawn* do.",
    },
    OptionSpec {
        name: "env33_shell_exec_exempt",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("ENV33-C"),
        source: Source::Policy {
            default: true,
            strict: true,
            pedantic: false,
        },
        oracle_tag: "shell-exec-not-named",
        summary: "ENV33-C: a POSIX exec* or posix_spawn* call that starts a shell (sh, bash, \
                  dash, zsh, ksh, csh and the like, or cmd.exe) with -c (/c or /k) and a command is \
                  not reported: CERT's text names system() and the functions that invoke a \
                  command processor. Off, it is reported like system(), since the shell runs \
                  the command string as system() does.",
        basis: "CERT ENV33-C: \"Do not invoke a command processor via system() or equivalent \
                functions\"; its compliant POSIX solution is an execve() of the program itself \
                with no shell. An exec of a shell with -c is that command processor reached \
                another way: a reading further into the rule, so pedantic only \
                (ENV33-C/2026-10-07/3).",
    },
    OptionSpec {
        name: "fio21_tmpfile_exempt_under_posix",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("FIO21-C"),
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "tmpfile-removed-under-posix",
        summary: "FIO21-C: a call to tmpfile() is not reported where POSIX holds \
                  (posix_version, or the default preset's assumption): POSIX removes the file \
                  it creates when the stream is closed or the process ends. Off, every call is \
                  reported as CERT's page is written. tmpnam(), tempnam() and mktemp() are \
                  reported under either value.",
        basis: "FIO21-C/2026-10-07/presets: a listed contributor noted on CERT's page that \
                POSIX guarantees the file's removal (Gwyn, 2008). CERT's own table marks \
                tmpfile's removal as guaranteed except on abnormal termination, and still lists \
                it as noncompliant, as the strict policy does (ADR-0001).",
    },
    OptionSpec {
        name: "pos34_main_frame_exempt",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("POS34-C"),
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "putenv-main-frame",
        summary: "POS34-C: putenv() of an automatic object in main's own frame is not reported: main's \
                  automatic objects live until the program ends, so the environment entry \
                  does not dangle unless main is called recursively. Off, it is reported as \
                  CERT's rule is written.",
        basis: "The Clang Static Analyzer's security.PutenvStackArray skips main. CERT \
                POS34-C states the rule for any function and gives no exemption; C23 \
                6.2.4p2 ends an automatic object's lifetime when its block ends, and \
                main's block ends when main returns.",
    },
    OptionSpec {
        name: "pos34_exit_path_exempt",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("POS34-C"),
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "putenv-exit-path",
        summary: "POS34-C: putenv() of an automatic object is not reported when \
                  every path after the call ends in exit(), _exit(), _Exit(), \
                  quick_exit() or abort(), so the entry is never live in a returning \
                  function. An exec* call counts only where an exit follows it on every \
                  path (execv(...); _exit(127);), because exec returns when it fails. \
                  Off, it is reported as CERT's rule is written.",
        basis: "Clang's security.PutenvStackArray documents the exit and exec path as a \
                known false positive. CERT POS34-C gives no such exemption.",
    },
    OptionSpec {
        name: "msc37_attribute_noreturn",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("MSC37-C"),
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "noreturn-attribute",
        summary: "MSC37-C: a call to a function declared noreturn by a GNU attribute \
                  (__attribute__((noreturn)), [[gnu::noreturn]], or a macro defined as \
                  one) ends a path the way a return does, as does a function-like macro \
                  whose every definition is such a call. The declaration must be in a \
                  file the scan reads or a header the prescan reads. The ISO \
                  spellings (_Noreturn, [[noreturn]]), written directly or through a \
                  macro, are credited by trust_noreturn_keyword, not by this option. Off, \
                  only they and verified bodies do, as everywhere else.",
        basis: "CERT MSC37-C-EX2 exempts a path that calls a function marked _Noreturn; \
                GCC and Clang give the GNU attribute the same meaning, and kernels and \
                runtimes use it where C11 is unavailable. It is a promise the compiler \
                does not check, so no stricter policy accepts it.",
    },
    OptionSpec {
        name: "flp00_exact_zero_comparison_exempt",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("FLP00-C"),
        source: Source::Policy {
            default: true,
            strict: false,
            pedantic: false,
        },
        oracle_tag: "exact-zero-comparison",
        summary: "FLP00-C: a floating-point == or != with an exact zero as one operand (0.0, \
                  0.0f, -0.0, 0, the null character, a cast of one to an arithmetic type, or an \
                  object-like macro that is one in every build that reaches the comparison) \
                  is not reported: zero is exactly representable, and a test \
                  against it is a common, legitimate idiom. Off, it is reported like any \
                  other floating-point comparison.",
        basis: "FLP00-C/2026-10-07/zero: Polyspace exempts a comparison with zero unless \
                asked not to, as does PVS-Studio, and CERT's own compliant code tests a \
                float against 0.0f.",
    },
    OptionSpec {
        name: "flp36_constant_assert_is_guard",
        axis: Axis::Policy,
        scope: Scope::RuleSpecific("FLP36-C"),
        source: Source::Policy {
            default: true,
            strict: true,
            pedantic: false,
        },
        oracle_tag: "platform-constant-assert",
        summary: "FLP36-C: an assert whose condition compares constants the file can see, \
                  among them a standard integer limit or floating-point precision (LONG_MAX, \
                  DBL_MANT_DIG and the like), checks the platform, so it counts as a \
                  precision check even though NDEBUG can strip it.",
        basis: "In the spirit of CERT FLP36-C's compliant solution, which asserts the \
                precision of LONG_MAX against the float's (through popcount() and log2(), so \
                not itself a constant). A comparison of constants has the same value in \
                every build for one target, so a build that strips it is no less safe than \
                the build that checked it.",
    },
    OptionSpec {
        name: "closed_program",
        axis: Axis::Environment,
        scope: Scope::Contract,
        source: Source::Declared,
        oracle_tag: "contract:closed_program",
        summary: "The scanned files are the whole program: nothing outside them links \
                  against it, dlopens it, or loads into it. Then a non-static function's \
                  call sites in the scanned files are all of its call sites, so what every \
                  one of them passes proves a fact about its parameter, as it does for a \
                  static function: a value range, a buffer size, a non-null pointer, an \
                  untainted or range-checked argument. As for a static function, the proof \
                  needs at least one call site and no use of the function's address anywhere \
                  in the scanned files, and main stays open. A proof that accepts a caller \
                  only because its body reads no untrusted input, whatever value it passes \
                  (ENV03-C, ENV33-C and STR02-C), still holds for static functions only, \
                  as does the INT30-C to INT32-C test of whether a parameter can receive \
                  untrusted or full-range input (the value range every caller passes does \
                  count for them). And a non-static, non-const global \
                  that no scanned file writes, and a non-static function that only returns \
                  a literal, are constants EXP33-C may fold to prune a branch. Undeclared, \
                  another translation unit may call the function, write the global or \
                  interpose the function, so none of this holds.",
        basis: "ADR-0011: libraries count as external, and an executable that exports its \
                symbols (-rdynamic, dlopen'ed plugins) is a library too, so in-tree callers \
                and writes prove nothing about a function or global with external linkage; \
                a closed set of call sites, all passing a safe argument, is proof (basis 3). \
                C11 6.2.2p2: every \
                declaration of an identifier with external linkage, in any translation \
                unit, denotes the same object. Declared by the user, never assumed: a \
                Juliet testcase set is a closed program; a library is not.",
    },
    OptionSpec {
        name: "signal_handlers_persistent",
        axis: Axis::Environment,
        scope: Scope::Contract,
        source: Source::Declared,
        oracle_tag: "contract:signal_handlers_persistent",
        summary: "A handler installed with signal() stays installed while it runs: the \
                  implementation does not reset the signal's disposition to SIG_DFL before \
                  calling it. Then a handler may call signal() on its own signal (SIG34-C \
                  EX1). Undeclared, the reset is assumed under every preset, and that call \
                  reopens the window in which a second signal takes the default action.",
        basis: "CERT SIG34-C EX1 (\"implementations with persistent signal handlers\") and \
                SIG01-C. C11 7.14.1.1p3: whether the equivalent of signal(sig, SIG_DFL) is \
                executed before a handler is called is implementation-defined, and \
                POSIX.1-2024's signal() leaves it implementation-defined too, so neither a \
                POSIX environment nor the scanning host establishes it. Declared by the \
                user, never assumed.",
    },
    OptionSpec {
        name: "free_null_is_noop",
        axis: Axis::Environment,
        scope: Scope::Contract,
        source: Source::Library(CONFORMING_LIBCS),
        oracle_tag: "contract:free_null_is_noop",
        summary: "free(NULL) does nothing.",
        basis: "C11 7.22.3.3p2.",
    },
    OptionSpec {
        name: "realloc_null_is_malloc",
        axis: Axis::Environment,
        scope: Scope::Contract,
        source: Source::Library(CONFORMING_LIBCS),
        oracle_tag: "contract:realloc_null_is_malloc",
        summary: "realloc(NULL, size) behaves like malloc(size).",
        basis: "C11 7.22.3.5p3.",
    },
    OptionSpec {
        name: "stdlib_noreturn",
        axis: Axis::Environment,
        scope: Scope::Contract,
        source: Source::Library(CONFORMING_LIBCS),
        oracle_tag: "contract:stdlib_noreturn",
        summary: "abort, exit, _Exit, quick_exit, longjmp and thrd_exit never return to their \
                  caller, and so does POSIX _exit where POSIX holds (posix_version).",
        basis: "C11 7.22.4.1, 7.22.4.4, 7.22.4.5, 7.22.4.7, 7.13.2.1 and 7.26.5.5; \
                POSIX.1-2024 _exit(). A freestanding implementation need not provide \
                <stdlib.h>, <setjmp.h> or <threads.h> at all. Known limitation: three \
                cross-file summaries built by the prescan (a parameter's null state after \
                `if (!p) exit(1);`, whether a function never returns, and what a function \
                leaves in an out-parameter) still credit these calls, _exit included, \
                whatever this option and posix_version say.",
    },
    OptionSpec {
        name: "stdlib_call_effects",
        axis: Axis::Environment,
        scope: Scope::Contract,
        source: Source::Library(CONFORMING_LIBCS),
        oracle_tag: "contract:stdlib_call_effects",
        summary: "Every ISO C function, and every POSIX function where POSIX holds \
                  (posix_version), the tool knows to have a side effect has one \
                  (it sets errno, touches a stream, allocates, or keeps hidden state), and the \
                  ones it lists as free of side effects (strlen, memcmp, isdigit, fabs, ntohs, \
                  ...) modify no object; whether that makes a call pure is the policy's \
                  pre31_listed_library_calls_pure. Withdrawn, a library call is a call to an \
                  unknown function.",
        basis: "C11 7.24 and 7.4: memcmp, strcmp, strncmp, memchr, strchr, \
                strcspn, strpbrk, strrchr, strspn, strstr, strlen and the character \
                classification and case mapping functions modify no object; 7.22.1.4p8 and 7.12.1 (strtol and math functions report \
                errors through errno); CERT PRE31-C-EX1: \"even changing errno is a side \
                effect\". Known limitation: the cross-file effect summaries of scanned \
                callees still credit a POSIX callee whatever posix_version says.",
    },
    OptionSpec {
        name: "library_macros_evaluate_once",
        axis: Axis::Environment,
        scope: Scope::Contract,
        source: Source::Library(CONFORMING_LIBCS),
        oracle_tag: "contract:library_macros_evaluate_once",
        summary: "A C library function the implementation's headers define as a macro \
                  (glibc's tolower) evaluates each argument exactly once, whatever its \
                  replacement list looks like, including when a project macro hands it \
                  an argument. \"The implementation's headers\" are any defining the \
                  name outside the scanned project, so a third-party library on the \
                  search path that redefines a standard name is trusted too (a \
                  redefinition C11 7.1.3 already makes undefined). Withdrawn, such a \
                  macro is judged by its definition like any other.",
        basis: "C11 7.1.4p1: \"Any invocation of a library function that is implemented \
                as a macro shall expand to code that evaluates each of its arguments \
                exactly once\". The standard's own exceptions (the stream argument of \
                getc, putc, getwc and putwc, and assert) stay unsafe.",
    },
    OptionSpec {
        name: "iec_60559_sqrt",
        axis: Axis::Environment,
        scope: Scope::Contract,
        source: Source::Platform(IEC_60559_SQRT_LIBCS),
        oracle_tag: "contract:iec_60559_sqrt",
        summary: "double is IEC 60559 binary64 and sqrt is correctly rounded. Then a \
                  guard bound written as an integer cast of sqrt of an integer constant, \
                  (long)sqrt((double)SHRT_MAX), has the value the scan computes, and the \
                  guard bounds what it compares. sqrt of a variable is never credited. \
                  Assumed by the default preset for a hosted target, as LP64 is; the \
                  strict and pedantic presets hold it only when it is declared, or when \
                  libc is glibc or musl.",
        basis: "C11 Annex F: F.2 makes double binary64, and F.10.4.5 makes sqrt the \
                IEC 60559 square root, which is correctly rounded. Without Annex F \
                (__STDC_IEC_559__ undefined) the accuracy of sqrt is \
                implementation-defined (C11 5.2.4.2.2p6), so the bound is not known. \
                A double converted to an integer type is truncated toward zero (C11 \
                6.3.1.4p1).",
    },
    OptionSpec {
        name: "main_argv_guarantees",
        axis: Axis::Environment,
        scope: Scope::Contract,
        source: Source::Hosted,
        oracle_tag: "contract:main_argv_guarantees",
        summary: "main's argc is nonnegative, argv[argc] is a null pointer, and \
                  argv[0..argc) point to strings.",
        basis: "C11 5.1.2.2.1p2, which binds hosted environments only.",
    },
    OptionSpec {
        name: "static_zero_init",
        axis: Axis::Environment,
        scope: Scope::Contract,
        source: Source::Language,
        oracle_tag: "contract:static_zero_init",
        summary: "Objects with static storage duration and no initializer are zeroed \
                  before main runs.",
        basis: "C11 6.7.9p10. Startup code that skips clearing .bss breaks it. Withdrawn, \
                a block-scope static read before its function writes it is indeterminate; \
                file-scope objects, which any function may write first, are not tracked.",
    },
];

/// One rule's row of the per-rule preset table: how each policy reads the
/// rule, relative to its text, from the `[presets]` block of the rule's TOML
/// (ADR-0015, 2026-10-07 amendment). `docs/rule-presets.rst` and
/// `rules_templates/rule-presets.json` are generated from the same blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetRow {
    /// The rule id.
    pub rule: &'static str,
    /// The cell under each policy, in [`Policy::ALL`] order: `as_written`,
    /// `narrowed`, `widened`, `stricter` or `not_enforced`.
    pub cells: [&'static str; 3],
    /// Why: the block's `basis`, naming its rulings.
    pub reason: &'static str,
}

impl PresetRow {
    /// The cell `policy` reads the rule with.
    pub fn cell(&self, policy: Policy) -> &'static str {
        self.cells[policy.index()]
    }

    /// Whether `policy` declines the rule, so a scan under it does not run
    /// it. The presets are not nested (ADR-0015, 2026-10-07 amendment,
    /// Decision 3): any of them may take a rule out of play rather than run
    /// a weaker form of it. A rule every preset declines is a decided cut,
    /// not a preset's choice: removing the rule (ADR-0013 Decision 4) is how
    /// it stops, and until then it runs under each of them.
    pub fn declined_under(&self, policy: Policy) -> bool {
        self.cell(policy) == NOT_ENFORCED && self.cells.iter().any(|c| *c != NOT_ENFORCED)
    }
}

/// The cell of a policy that declines a rule.
const NOT_ENFORCED: &str = "not_enforced";

/// Every rule's row of the per-rule preset table, sorted by rule id; built by
/// `build.rs` from the rules' `[presets]` blocks. A declined rule does not
/// run, whatever the manifest enables (`analyze_project` and the interactive
/// scan withhold it), and the settings name it and hash the policy's column,
/// so a changed cell moves the hash of the settings it reads. A rule that
/// only reads differently under a policy branches on
/// [`AnalysisSettings::policy`].
pub static PRESET_TABLE: &[PresetRow] = include!(concat!(env!("OUT_DIR"), "/preset_table.rs"));

/// The rules whose findings a library contract can change: those that read
/// `free_null_is_noop`, `realloc_null_is_malloc`, `stdlib_noreturn`,
/// `stdlib_call_effects` or `library_macros_evaluate_once` themselves, and
/// those whose control-flow graph or noreturn set the `stdlib_noreturn`
/// contract shapes. When the pedantic preset withholds every contract, these
/// are the rules a project can disable instead of declaring its library.
pub static LIBRARY_CONTRACT_READERS: &[&str] = &[
    "API00-C", "ARR30-C", "ARR38-C", "EXP33-C", "EXP34-C", "INT08-C", "INT10-C", "INT16-C",
    "INT30-C", "INT31-C", "INT32-C", "INT33-C", "INT34-C", "MEM01-C", "MEM30-C", "MEM31-C",
    "MSC07-C", "MSC37-C", "PRE31-C",
];

/// Whether `table` declines `rule_id` under `policy`.
fn declined_in(table: &[PresetRow], policy: Policy, rule_id: &str) -> bool {
    table
        .iter()
        .any(|row| row.rule == rule_id && row.declined_under(policy))
}

/// Look up an option by name.
pub fn option(name: &str) -> Option<&'static OptionSpec> {
    OPTIONS.iter().find(|o| o.name == name)
}

fn allowed_names(axis: Axis) -> String {
    OPTIONS
        .iter()
        .filter(|o| o.axis == axis)
        .map(|o| o.name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The settings as a user writes them, from the manifest and the command
/// line. Every field is optional; [`AnalysisSettings::resolve`] turns it into
/// concrete values.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsConfig {
    /// A preset setting both axes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Preset>,
    /// The policy axis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyConfig>,
    /// The environment axis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<EnvironmentConfig>,
    /// The facts a compile database passed with `--compile-commands`
    /// declares. Not part of a manifest.
    #[serde(skip)]
    pub compile_facts: Option<CompileFacts>,
}

/// The `[policy]` table.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Overrides the preset's policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Policy>,
    /// Per-option overrides of policy options.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub overrides: BTreeMap<String, bool>,
}

/// The `[environment]` table.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentConfig {
    /// Overrides the preset's environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<EnvironmentKind>,
    /// The libc model whose contracts are trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub libc: Option<Libc>,
    /// The declared library's version, as the project names it. Recorded
    /// and hashed; it grants no contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub libc_version: Option<String>,
    /// The edition of ISO C the code is written for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_standard: Option<CStandard>,
    /// The edition of POSIX the code is built against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posix_version: Option<PosixVersion>,
    /// How `#include` names match files. Unset, an MSVC compile database
    /// makes it case-insensitive and anything else exact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_names: Option<IncludeNames>,
    /// The integer data model the target is built for. Unset, only what ISO
    /// C guarantees about integer widths is credited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_model: Option<DataModel>,
    /// `CHAR_BIT`, the bits in a `char`: overrides the data model's value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub char_bits: Option<u32>,
    /// Bits in a `short`: overrides the data model's value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_bits: Option<u32>,
    /// Bits in an `int`: overrides the data model's value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub int_bits: Option<u32>,
    /// Bits in a `long`: overrides the data model's value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_bits: Option<u32>,
    /// Bits in a `long long`: overrides the data model's value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_long_bits: Option<u32>,
    /// Bits in a pointer, `size_t`, `ptrdiff_t` and `intptr_t`: overrides the
    /// data model's value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer_bits: Option<u32>,
    /// Bits in a `wchar_t`. No data model but the Windows-only `llp64` sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wchar_t_bits: Option<u32>,
    /// Whether plain `char` is signed. No data model sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub char_signed: Option<bool>,
    /// `sizeof(float)`, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub float_bytes: Option<u32>,
    /// `sizeof(double)`, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub double_bytes: Option<u32>,
    /// `sizeof(long double)`, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_double_bytes: Option<u32>,
    /// `sizeof(time_t)`, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_t_bytes: Option<u32>,
    /// `sizeof(off_t)`, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub off_t_bytes: Option<u32>,
    /// The environment keys the command line set, for [`FactSource::Cli`]. Not
    /// part of a manifest.
    #[serde(skip)]
    pub cli: std::collections::BTreeSet<String>,
    /// The data model the file itself named, when the command line named
    /// another: the bundle a file's own repeated lines are judged against.
    /// Not part of a manifest.
    #[serde(skip)]
    pub file_data_model: Option<DataModel>,
    /// Declared allocators: `name = "malloc"` (or another standard
    /// allocator whose contract the function follows). See [`memory`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub allocators: BTreeMap<String, AllocatorContract>,
    /// Declared deallocators: `name = ARG`, the 1-based position of the
    /// argument it frees. See [`memory`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deallocators: BTreeMap<String, usize>,
    /// Declared thread-API families: shipped profiles by name, and the
    /// project's own functions and types. See [`threads`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<ThreadsConfig>,
    /// Per-contract overrides.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub overrides: BTreeMap<String, bool>,
}

impl EnvironmentConfig {
    /// The value a project wrote for `fact`, if any. A yes/no fact reads as
    /// 1 or 0.
    pub fn fact(&self, fact: Fact) -> Option<u32> {
        match fact {
            Fact::ShortBits => self.short_bits,
            Fact::IntBits => self.int_bits,
            Fact::LongBits => self.long_bits,
            Fact::LongLongBits => self.long_long_bits,
            Fact::PointerBits => self.pointer_bits,
            Fact::WcharBits => self.wchar_t_bits,
            Fact::CharSigned => self.char_signed.map(u32::from),
            Fact::CharBits => self.char_bits,
            Fact::FloatBytes => self.float_bytes,
            Fact::DoubleBytes => self.double_bytes,
            Fact::LongDoubleBytes => self.long_double_bytes,
            Fact::TimeTBytes => self.time_t_bytes,
            Fact::OffTBytes => self.off_t_bytes,
        }
    }

    /// Record a project-written `value` for `fact`.
    pub fn set_fact(&mut self, fact: Fact, value: u32) {
        match fact {
            Fact::ShortBits => self.short_bits = Some(value),
            Fact::IntBits => self.int_bits = Some(value),
            Fact::LongBits => self.long_bits = Some(value),
            Fact::LongLongBits => self.long_long_bits = Some(value),
            Fact::PointerBits => self.pointer_bits = Some(value),
            Fact::WcharBits => self.wchar_t_bits = Some(value),
            Fact::CharSigned => self.char_signed = Some(value != 0),
            Fact::CharBits => self.char_bits = Some(value),
            Fact::FloatBytes => self.float_bytes = Some(value),
            Fact::DoubleBytes => self.double_bytes = Some(value),
            Fact::LongDoubleBytes => self.long_double_bytes = Some(value),
            Fact::TimeTBytes => self.time_t_bytes = Some(value),
            Fact::OffTBytes => self.off_t_bytes = Some(value),
        }
    }

    /// Whether this table writes any integer fact.
    pub fn writes_a_fact(&self) -> bool {
        Fact::ALL.into_iter().any(|f| self.fact(f).is_some())
    }
}

impl SettingsConfig {
    /// Only what these settings say about the project itself rather than
    /// which preset or options it wants: its declared allocators,
    /// deallocators and thread-API families, and its target's data model, C library and editions. A `--profile`
    /// restarts from its preset and keeps these, since a preset chooses
    /// policy and never erases what a project's own functions do or what it
    /// is built for.
    pub fn project_facts(&self) -> SettingsConfig {
        let Some(env) = &self.environment else {
            return SettingsConfig::default();
        };
        if env.allocators.is_empty()
            && env.deallocators.is_empty()
            && env.threads.as_ref().is_none_or(ThreadsConfig::is_empty)
            && env.data_model.is_none()
            && env.libc.is_none()
            && env.libc_version.is_none()
            && env.c_standard.is_none()
            && env.posix_version.is_none()
            && !env.writes_a_fact()
        {
            return SettingsConfig::default();
        }
        let mut kept = EnvironmentConfig {
            allocators: env.allocators.clone(),
            deallocators: env.deallocators.clone(),
            threads: env.threads.clone(),
            data_model: env.data_model,
            libc: env.libc,
            libc_version: env.libc_version.clone(),
            c_standard: env.c_standard,
            posix_version: env.posix_version,
            ..Default::default()
        };
        for fact in Fact::ALL {
            if let Some(value) = env.fact(fact) {
                kept.set_fact(fact, value);
            }
        }
        SettingsConfig {
            environment: Some(kept),
            ..Default::default()
        }
    }

    /// Use `names` for `#include` matching unless a value is already set:
    /// what a compile database's compiler implies, which an explicit
    /// setting overrides.
    pub fn default_include_names(&mut self, names: IncludeNames) {
        self.environment
            .get_or_insert_with(Default::default)
            .include_names
            .get_or_insert(names);
    }

    /// Layer `other` over `self`: every value `other` sets wins.
    pub fn overlay(&mut self, other: &SettingsConfig) {
        if other.profile.is_some() {
            self.profile = other.profile;
        }
        if let Some(p) = &other.policy {
            let mine = self.policy.get_or_insert_with(Default::default);
            if p.level.is_some() {
                mine.level = p.level;
            }
            mine.overrides
                .extend(p.overrides.iter().map(|(k, v)| (k.clone(), *v)));
        }
        if let Some(e) = &other.environment {
            let mine = self.environment.get_or_insert_with(Default::default);
            if e.kind.is_some() {
                mine.kind = e.kind;
            }
            if e.libc.is_some() {
                mine.libc = e.libc;
            }
            if e.libc_version.is_some() {
                mine.libc_version = e.libc_version.clone();
            }
            if e.c_standard.is_some() {
                mine.c_standard = e.c_standard;
                mine.cli.insert("c_standard".to_string());
            }
            if e.posix_version.is_some() {
                mine.posix_version = e.posix_version;
                mine.cli.insert("posix_version".to_string());
            }
            if e.include_names.is_some() {
                mine.include_names = e.include_names;
            }
            if e.data_model.is_some() {
                if !mine.cli.contains("data_model") {
                    mine.file_data_model = mine.data_model;
                }
                mine.data_model = e.data_model;
                mine.cli.insert("data_model".to_string());
            }
            // `other` is the layer above: whatever it writes is the command
            // line's when it is the CLI's own settings, and `cli` remembers
            // which keys those were.
            for fact in Fact::ALL {
                if let Some(value) = e.fact(fact) {
                    mine.set_fact(fact, value);
                    mine.cli.insert(fact.key().to_string());
                }
            }
            mine.cli.extend(e.cli.iter().cloned());
            mine.allocators
                .extend(e.allocators.iter().map(|(k, v)| (k.clone(), *v)));
            mine.deallocators
                .extend(e.deallocators.iter().map(|(k, v)| (k.clone(), *v)));
            if let Some(threads) = &e.threads {
                mine.threads
                    .get_or_insert_with(Default::default)
                    .overlay(threads);
            }
            mine.overrides
                .extend(e.overrides.iter().map(|(k, v)| (k.clone(), *v)));
        }
    }

    /// Record a `NAME=VALUE` override, routed to the axis `NAME` belongs to.
    /// `libc=MODEL` declares the C library, `data_model=MODEL` the environment's
    /// data model, and
    /// `int_bits=16`, `char_signed=true` and the other integer facts override
    /// what it loads.
    pub fn set(&mut self, assignment: &str) -> Result<()> {
        let Some((name, value)) = assignment.split_once('=') else {
            bail!("expected NAME=VALUE, got '{assignment}'");
        };
        let (name, value) = (name.trim(), value.trim());
        if name == "data_model" {
            let model = value
                .parse()
                .map_err(|e: String| anyhow::anyhow!("data_model: {e}"))?;
            self.environment
                .get_or_insert_with(Default::default)
                .data_model = Some(model);
            return Ok(());
        }
        match name {
            "libc" => {
                let v = value
                    .parse()
                    .map_err(|e: String| anyhow::anyhow!("libc: {e}"))?;
                self.environment.get_or_insert_with(Default::default).libc = Some(v);
                return Ok(());
            }
            "libc_version" => {
                self.environment
                    .get_or_insert_with(Default::default)
                    .libc_version = Some(value.to_string());
                return Ok(());
            }
            "c_standard" => {
                let v = value
                    .parse()
                    .map_err(|e: String| anyhow::anyhow!("c_standard: {e}"))?;
                self.environment
                    .get_or_insert_with(Default::default)
                    .c_standard = Some(v);
                return Ok(());
            }
            "posix_version" => {
                let v = value
                    .parse()
                    .map_err(|e: String| anyhow::anyhow!("posix_version: {e}"))?;
                self.environment
                    .get_or_insert_with(Default::default)
                    .posix_version = Some(v);
                return Ok(());
            }
            _ => {}
        }
        if let Some(fact) = Fact::from_key(name) {
            let number = if fact.is_flag() {
                match value {
                    "true" => 1,
                    "false" => 0,
                    _ => bail!("{name} takes true or false, got '{value}'"),
                }
            } else {
                value
                    .parse::<u32>()
                    .map_err(|_| anyhow::anyhow!("{name} takes a number of bits, got '{value}'"))?
            };
            self.environment
                .get_or_insert_with(Default::default)
                .set_fact(fact, number);
            return Ok(());
        }
        let Some(spec) = option(name) else {
            bail!(
                "unknown option '{name}'; run --list-options for the supported set ({}, and \
                 the integer facts {}, data_model, libc_version, c_standard, posix_version)",
                OPTIONS
                    .iter()
                    .map(|o| o.name)
                    .collect::<Vec<_>>()
                    .join(", "),
                Fact::ALL
                    .into_iter()
                    .map(|f| f.key())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        };
        let value: bool = match value {
            "true" => true,
            "false" => false,
            _ => bail!("option '{name}' takes true or false, got '{value}'"),
        };
        let overrides = match spec.axis {
            Axis::Policy => &mut self.policy.get_or_insert_with(Default::default).overrides,
            Axis::Environment => {
                &mut self
                    .environment
                    .get_or_insert_with(Default::default)
                    .overrides
            }
        };
        overrides.insert(name.to_string(), value);
        Ok(())
    }
}

/// Resolved settings: one concrete value per option. Built once per run and
/// passed by reference to whatever applies an assumption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisSettings {
    /// The policy in force.
    pub policy: Policy,
    /// The environment in force.
    pub environment: EnvironmentKind,
    /// The libc model, `None` when none is declared and the preset implies
    /// none (a freestanding environment, or the pedantic preset).
    pub libc: Option<Libc>,
    /// Whether the project declared `libc`, rather than taking the one the
    /// preset implies.
    pub libc_declared: bool,
    /// The pedantic preset trusts a library only when one is declared, and
    /// none was: every library contract is withheld, and the scan says so.
    pub libc_declaration_missing: bool,
    /// The declared library version, if any.
    pub libc_version: Option<String>,
    /// The declared edition of ISO C, if any.
    pub c_standard: Option<CStandard>,
    /// The declared edition of POSIX, if any.
    pub posix_version: Option<PosixVersion>,
    /// Which layer declared `c_standard`, when the project-wide fact is
    /// declared.
    pub c_standard_source: Option<EditionSource>,
    /// Which layer declared `posix_version`, when the project-wide fact is
    /// declared.
    pub posix_version_source: Option<EditionSource>,
    /// Whether the preset assumes POSIX when `posix_version` is undeclared:
    /// only `default` does (ADR-0015, 2026-10-08 amendment, Decision 1).
    pub posix_assumed_by_preset: bool,
    /// The facts a compile database declares, per translation unit.
    pub compile_facts: CompileFacts,
    /// Where the compile database's data model supplied the project's.
    pub data_model_from_compile_db: bool,
    /// Where the data model in force came from.
    pub data_model_source: DataModelSource,
    /// The preset needs a data model declared, and none was: the scan
    /// credits ISO C's minimums and says so.
    pub data_model_declaration_missing: bool,
    /// Each fact the configuration and the compile database state
    /// differently, which the configuration wins.
    pub edition_conflicts: Vec<EditionConflict>,
    /// How `#include` names match files.
    pub include_names: IncludeNames,
    /// The data model selected: the declared one, else the one the preset
    /// assumes on a hosted target, else `DataModel::Iso`.
    pub data_model: DataModel,
    /// The resolved integer facts: the data model's bundle under the project's
    /// own keys under the command line. What the analyses query.
    pub facts: IntFacts,
    /// The project's declared allocators and deallocators.
    pub memory: MemoryDeclarations,
    /// The thread-API families in force (`threads`).
    pub threads: ThreadDeclarations,
    /// The path globs whose files the cross-file prescan does not read
    /// (`--exclude-all` and `--prescan-exclude`, with their manifest keys),
    /// sorted and deduplicated. What a summary, a macro's alternatives or a
    /// noreturn set can hold depends on them.
    pub prescan_scope: Vec<String>,
    values: BTreeMap<&'static str, bool>,
}

impl Default for AnalysisSettings {
    fn default() -> Self {
        Self::preset(Preset::Default)
    }
}

impl AnalysisSettings {
    /// The settings a preset names, with no overrides.
    pub fn preset(preset: Preset) -> Self {
        Self::resolve(&SettingsConfig {
            profile: Some(preset),
            ..Default::default()
        })
        .expect("a bare preset always resolves")
    }

    /// Resolve `config`: the preset, then each axis's own setting, then the
    /// libc model's contracts, then per-option overrides. An override naming
    /// an unknown option, or an option of the other axis, is refused by name.
    pub fn resolve(config: &SettingsConfig) -> Result<Self> {
        let preset = config.profile.unwrap_or(Preset::Default);
        let (mut policy, mut environment) = preset.axes();
        let mut libc = None;
        let mut libc_version = None;
        let mut c_standard = None;
        let mut posix_version = None;
        let mut include_names = IncludeNames::default();
        let mut data_model = DataModel::default();
        let mut facts_config: Option<&EnvironmentConfig> = None;
        let mut memory = MemoryDeclarations::default();
        let mut c_standard_source = None;
        let mut posix_version_source = None;
        if let Some(p) = &config.policy {
            policy = p.level.unwrap_or(policy);
        }
        if let Some(e) = &config.environment {
            environment = e.kind.unwrap_or(environment);
            libc = e.libc;
            libc_version = e.libc_version.clone();
            c_standard = e.c_standard;
            posix_version = e.posix_version;
            let layer = |key: &str| {
                if e.cli.contains(key) {
                    EditionSource::Cli
                } else {
                    EditionSource::Config
                }
            };
            c_standard_source = c_standard.map(|_| layer("c_standard"));
            posix_version_source = posix_version.map(|_| layer("posix_version"));
            include_names = e.include_names.unwrap_or_default();
            data_model = e.data_model.unwrap_or_default();
            facts_config = Some(e);
            memory = MemoryDeclarations {
                allocators: e.allocators.clone(),
                deallocators: e.deallocators.clone(),
            };
            memory.validate()?;
        }
        let threads = ThreadDeclarations::resolve(
            config.environment.as_ref().and_then(|e| e.threads.as_ref()),
            posix_version,
        )?;
        // A hosted implementation provides the standard library, so its
        // contracts hold unless a model says otherwise; a freestanding one
        // provides none unless a library is declared. The pedantic preset
        // trusts only a declared library: small targets often link a reduced
        // one, so a full ISO C library is not assumed.
        let libc_declared = libc.is_some();
        let libc_declaration_missing = !libc_declared
            && environment == EnvironmentKind::Hosted
            && preset.requires_libc_declaration();
        if !libc_declared
            && environment == EnvironmentKind::Hosted
            && !preset.requires_libc_declaration()
        {
            libc = Some(Libc::IsoPosix);
        }

        let mut values = BTreeMap::new();
        for o in OPTIONS {
            values.insert(o.name, derived_value(o, policy, environment, libc));
        }

        let overrides = [
            (
                Axis::Policy,
                "[policy.overrides]",
                config.policy.as_ref().map(|p| &p.overrides),
            ),
            (
                Axis::Environment,
                "[environment.overrides]",
                config.environment.as_ref().map(|e| &e.overrides),
            ),
        ];
        for (axis, table, map) in overrides {
            for (name, value) in map.into_iter().flatten() {
                match option(name) {
                    Some(spec) if spec.axis == axis => {
                        values.insert(spec.name, *value);
                    }
                    Some(_) => bail!(
                        "option '{name}' does not belong in {table}; that table takes: {}",
                        allowed_names(axis)
                    ),
                    None => bail!(
                        "unknown option '{name}' in {table}; allowed: {}",
                        allowed_names(axis)
                    ),
                }
            }
        }

        // The data model's bundle, then each fact the project wrote, then each
        // the command line wrote: a higher layer replaces a lower one
        // whatever the order of the lines. A project line that only repeats
        // the bundle of the data model its own file names says nothing the
        // model does not: when the command line names another model, that
        // model's bundle replaces the whole of it, the repeated lines too.
        // A compile database that compiles for one data model declares it,
        // unless the project does: the configuration wins.
        let compile_facts = config.compile_facts.clone().unwrap_or_default();
        let mut data_model_from_compile_db = false;
        if facts_config.is_none_or(|e| e.data_model.is_none()) {
            if let Some(m) = compile_facts.unanimous_data_model() {
                data_model = m;
                data_model_from_compile_db = true;
            }
        }
        // Declared by nothing, the model is the preset's assumption about a
        // hosted target, where there is one; a freestanding target has no
        // common model to assume.
        let data_model_source = match facts_config.filter(|e| e.data_model.is_some()) {
            Some(e) if e.cli.contains("data_model") => {
                DataModelSource::Declared(EditionSource::Cli)
            }
            Some(_) => DataModelSource::Declared(EditionSource::Config),
            None if data_model_from_compile_db => {
                DataModelSource::Declared(EditionSource::CompileDb)
            }
            None => match preset.assumed_data_model() {
                Some(m) if environment == EnvironmentKind::Hosted => {
                    data_model = m;
                    DataModelSource::Preset
                }
                _ => DataModelSource::Undeclared,
            },
        };
        let data_model_declaration_missing = data_model_source == DataModelSource::Undeclared
            && preset.requires_data_model_declaration();
        let mut edition_conflicts = Vec::new();
        for (file, tu) in &compile_facts.per_tu {
            let file = compile_facts.relative(file).to_string();
            if let (Some(cfg), Some(db)) = (c_standard, tu.c_standard) {
                if cfg != db {
                    edition_conflicts.push(EditionConflict {
                        file: file.clone(),
                        fact: "c_standard",
                        config: cfg.to_string(),
                        compile_db: db.to_string(),
                    });
                }
            }
            if let (Some(cfg), Some(db)) = (posix_version, tu.posix_version) {
                if cfg != db {
                    edition_conflicts.push(EditionConflict {
                        file: file.clone(),
                        fact: "posix_version",
                        config: cfg.to_string(),
                        compile_db: db.to_string(),
                    });
                }
            }
            if let (Some(cfg), Some(db)) = (facts_config.and_then(|e| e.data_model), tu.data_model)
            {
                if cfg != db {
                    edition_conflicts.push(EditionConflict {
                        file,
                        fact: "data_model",
                        config: cfg.to_string(),
                        compile_db: db.to_string(),
                    });
                }
            }
        }
        let mut facts = IntFacts::from_model(data_model);
        if let Some(e) = facts_config {
            let file_model = if e.cli.contains("data_model") {
                e.file_data_model.unwrap_or_default()
            } else {
                data_model
            };
            for fact in Fact::ALL {
                if let Some(value) = e.fact(fact) {
                    let source = if e.cli.contains(fact.key()) {
                        FactSource::Cli
                    } else if file_model != data_model
                        && file_model
                            .bundle()
                            .iter()
                            .any(|(f, v)| *f == fact && *v == value)
                    {
                        continue;
                    } else {
                        FactSource::Config
                    };
                    facts.set(fact, value, source);
                }
            }
        }
        let problems = facts.problems();
        if !problems.is_empty() {
            bail!("{}", problems.join("\n"));
        }

        Ok(Self {
            policy,
            environment,
            libc,
            libc_declared,
            libc_declaration_missing,
            libc_version,
            c_standard,
            posix_version,
            c_standard_source,
            posix_version_source,
            posix_assumed_by_preset: preset == Preset::Default,
            compile_facts,
            data_model_from_compile_db,
            data_model_source,
            data_model_declaration_missing,
            edition_conflicts,
            include_names,
            data_model,
            facts,
            memory,
            threads,
            prescan_scope: Vec::new(),
            values,
        })
    }

    /// Record the path globs the prescan leaves out, sorted and
    /// deduplicated so the same scope always names the same settings.
    pub fn set_prescan_scope(&mut self, globs: impl IntoIterator<Item = String>) {
        let mut scope: Vec<String> = globs.into_iter().collect();
        scope.sort();
        scope.dedup();
        self.prescan_scope = scope;
    }

    /// The value of the option `name`.
    ///
    /// # Panics
    /// If `name` is not in [`OPTIONS`]: a consumer reading an option the
    /// table does not declare is a bug, never a configuration error.
    pub fn flag(&self, name: &str) -> bool {
        match self.values.get(name) {
            Some(v) => *v,
            None => panic!("option '{name}' is not declared in settings::OPTIONS"),
        }
    }

    /// Whether the policy in force declines `rule_id` ([`PRESET_TABLE`]).
    pub fn declines(&self, rule_id: &str) -> bool {
        declined_in(PRESET_TABLE, self.policy, rule_id)
    }

    /// Why the policy in force declines `rule_id`, when it does.
    pub fn decline_reason(&self, rule_id: &str) -> Option<&'static str> {
        PRESET_TABLE
            .iter()
            .find(|row| row.rule == rule_id && row.declined_under(self.policy))
            .map(|row| row.reason)
    }

    /// SHA-256 (hex) of the policy in force's column of [`PRESET_TABLE`]:
    /// each rule's id and cell, one `RULE=cell` line each, in id order. Part
    /// of the settings' identity, so a changed cell moves the hash of every
    /// run that reads under that policy.
    pub fn preset_table_hash(&self) -> String {
        let column: String = PRESET_TABLE
            .iter()
            .map(|row| format!("{}={}\n", row.rule, row.cell(self.policy)))
            .collect();
        crate::utility::hash::sha256_hex(column.as_bytes())
    }

    /// When the preset needs the data model declared and none is: the notice
    /// a scan prints, naming the widths it credits instead and how to
    /// declare one.
    pub fn data_model_notice(&self) -> Option<String> {
        if !self.data_model_declaration_missing {
            return None;
        }
        Some(
            "the pedantic preset assumes no data model, and none is declared, so integer \
             widths are only ISO C's minimums (int 16 bits, long 32); declare one with \
             [environment] data_model = \"lp64\" (or ilp32, llp64), --set data_model=lp64, or a \
             compile database that passes -m32 or -m64 for every unit."
                .to_string(),
        )
    }

    /// The text a scan prints for each rule the policy in force declines and
    /// the manifest enables (`enabled`): the rule, the policy and why.
    pub fn decline_notices(&self, enabled: impl Fn(&str) -> bool) -> Vec<String> {
        self.declined_rules()
            .into_iter()
            .filter(|id| enabled(id))
            .map(|id| {
                format!(
                    "the {} policy declines {id}, which does not run: {}",
                    self.policy,
                    self.decline_reason(id).unwrap_or_default()
                )
            })
            .collect()
    }

    /// When the preset trusts only a declared C library and none is declared:
    /// the notice a scan prints, naming both remedies, the `libc` key to
    /// declare and the enabled rules (those `enabled` accepts) a project
    /// could disable instead.
    pub fn libc_notice(&self, enabled: impl Fn(&str) -> bool) -> Option<String> {
        if !self.libc_declaration_missing {
            return None;
        }
        let rules: Vec<&str> = LIBRARY_CONTRACT_READERS
            .iter()
            .copied()
            .filter(|r| enabled(r))
            .collect();
        let mut text = String::from(
            "the pedantic preset trusts only a declared C library, and none is declared, so no \
             library contract holds: free(NULL) and realloc(NULL, n) are not credited, and exit, \
             abort and longjmp are not trusted to end a path. Declare the library with \
             [environment] libc = \"glibc\" (or musl, newlib, newlib-nano, picolibc, iso-posix, \
             or custom with per-contract overrides) or --libc",
        );
        if rules.is_empty() {
            text.push('.');
        } else {
            text.push_str(&format!(
                ", or disable the rules whose findings depend on it: {}.",
                rules.join(", ")
            ));
        }
        Some(text)
    }

    /// The edition of ISO C declared for the file at `path`: by the
    /// configuration, which wins, or by the compile database's entry for it.
    /// `None` when neither declares one.
    pub fn declared_c_standard(&self, path: &str) -> Option<CStandard> {
        self.c_standard.or_else(|| {
            self.compile_facts
                .of(path)
                .and_then(|facts| facts.c_standard)
        })
    }

    /// The warnings a scan prints about the editions it was given: edition
    /// declarations in a compile database that name no known edition, and
    /// each conflict the configuration won, summarized past the first few so
    /// a large database does not flood stderr.
    pub fn edition_warnings(&self) -> Vec<String> {
        const SHOWN: usize = 3;
        let mut out = Vec::new();
        let u = &self.compile_facts.unrecognized;
        if !u.is_empty() {
            out.push(format!(
                "{} edition declaration(s) in the compile database name no edition known to \
                 aurora-lint and are treated as undeclared (first: {})",
                u.len(),
                u.iter().take(SHOWN).cloned().collect::<Vec<_>>().join("; ")
            ));
        }
        out.extend(
            self.edition_conflicts
                .iter()
                .take(SHOWN)
                .map(|c| c.to_string()),
        );
        if self.edition_conflicts.len() > SHOWN {
            out.push(format!(
                "and {} more units where the configuration wins over the compile database",
                self.edition_conflicts.len() - SHOWN
            ));
        }
        out
    }

    /// Whether POSIX holds for the translation unit at `file`, or for the
    /// project when `file` is `None`, and why. The configuration's
    /// `posix_version` holds for the whole project and wins over a compile
    /// database; a compile database's fact may differ by unit; with neither,
    /// only a preset that assumes POSIX (`default`) credits it, and a unit
    /// whose fact is unknown gets no exemption that depends on it.
    pub fn posix_for(&self, file: Option<&str>) -> PosixState {
        if let (Some(v), Some(src)) = (self.posix_version, self.posix_version_source) {
            return PosixState::Declared(v, src);
        }
        if let Some(v) = file
            .and_then(|f| self.compile_facts.of(f))
            .and_then(|t| t.posix_version)
        {
            return PosixState::Declared(v, EditionSource::CompileDb);
        }
        if self.posix_assumed_by_preset {
            PosixState::Assumed
        } else {
            PosixState::Unknown
        }
    }

    /// Whether a POSIX edition before `edition` is declared for the whole
    /// project: by the configuration's `posix_version`, or else by every
    /// compiled unit's command. The default preset's assumption names no
    /// edition, so it never answers yes.
    pub fn posix_declared_before(&self, edition: PosixVersion) -> bool {
        match self.posix_for(None) {
            PosixState::Declared(v, _) => v != PosixVersion::None && v < edition,
            _ => self.compile_facts.covers_every_unit(|t| {
                t.posix_version
                    .is_some_and(|v| v != PosixVersion::None && v < edition)
            }),
        }
    }

    /// Whether POSIX holds for the unit at `file` (see [`posix_for`](Self::posix_for)).
    /// Used by tests: the rules read [`posix_holds_project`](Self::posix_holds_project)
    /// until they are wired to a per-file answer.
    pub fn posix_holds(&self, file: &str) -> bool {
        self.posix_for(Some(file)).holds()
    }

    /// Whether POSIX holds for the whole project: what a contract that is
    /// not read per unit credits. With no project-wide declaration it holds
    /// only when the preset assumes it, or every unit the compile database
    /// compiles declares an edition of POSIX.
    pub fn posix_holds_project(&self) -> bool {
        match self.posix_for(None) {
            PosixState::Unknown => self
                .compile_facts
                .covers_every_unit(|t| t.posix_version.is_some_and(|v| v != PosixVersion::None)),
            state => state.holds(),
        }
    }

    /// When the preset assumes no POSIX and the project declares none (not
    /// in the configuration, nor in a compile database that states it for
    /// every unit): the notice a scan prints, naming the `posix_version` key
    /// and the enabled rules (those `enabled` accepts) whose reading waits on
    /// it: an exemption it would credit, or a finding it would give grounds
    /// for. Silent when none is enabled.
    pub fn posix_notice(&self, enabled: impl Fn(&str) -> bool) -> Option<String> {
        if self.environment != EnvironmentKind::Hosted
            || self.posix_assumed_by_preset
            || self.posix_version.is_some()
            || self.posix_holds_project()
        {
            return None;
        }
        let rules: Vec<&str> = POSIX_DEPENDENT_RULES
            .iter()
            .copied()
            .filter(|r| enabled(r))
            .collect();
        // With none of them enabled nothing waits on the fact.
        if rules.is_empty() {
            return None;
        }
        Some(format!(
            "POSIX is not declared, so nothing that depends on it is credited: no exemption that \
             rests on it applies, and no finding only POSIX gives grounds for is reported. \
             Declaring it can remove findings or add them. Declare it with \
             [environment] posix_version = \"2008\" (or pre2001, 2001, 2017, 2024, none), --set \
             posix_version=2008, or a compile database that defines _POSIX_C_SOURCE for every \
             unit. Rules that depend on it: {}.",
            rules.join(", ")
        ))
    }

    /// Every rule the policy in force declines, sorted.
    pub fn declined_rules(&self) -> Vec<&'static str> {
        let mut ids: Vec<&'static str> = PRESET_TABLE
            .iter()
            .filter(|row| row.declined_under(self.policy))
            .map(|row| row.rule)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// The preset these settings equal, if any. A preset says nothing about
    /// how `#include` names match, the data model, which C library and
    /// editions the target has, which functions a project declares or which
    /// files the prescan reads, so those fields are not compared.
    pub fn matching_preset(&self) -> Option<Preset> {
        Preset::ALL.into_iter().find(|p| {
            // The preset as it resolves with the library this project
            // declared, if any: a declared library describes the target,
            // like the facts below, and is not a departure from the preset.
            let base = Self::resolve(&SettingsConfig {
                profile: Some(*p),
                environment: self.libc_declared.then(|| EnvironmentConfig {
                    libc: self.libc,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .expect("a preset with a library model always resolves");
            *self
                == Self {
                    include_names: self.include_names,
                    data_model: self.data_model,
                    facts: self.facts,
                    memory: self.memory.clone(),
                    prescan_scope: self.prescan_scope.clone(),
                    libc_version: self.libc_version.clone(),
                    c_standard: self.c_standard,
                    posix_version: self.posix_version,
                    c_standard_source: self.c_standard_source,
                    posix_version_source: self.posix_version_source,
                    compile_facts: self.compile_facts.clone(),
                    data_model_from_compile_db: self.data_model_from_compile_db,
                    data_model_source: self.data_model_source,
                    data_model_declaration_missing: self.data_model_declaration_missing,
                    edition_conflicts: self.edition_conflicts.clone(),
                    ..base
                }
        })
    }

    /// Every option's resolved value, in table order.
    pub fn values(&self) -> impl Iterator<Item = (&'static str, bool)> + '_ {
        OPTIONS.iter().map(|o| (o.name, self.values[o.name]))
    }

    /// The settings as a JSON object, for a report's run metadata: the
    /// resolved values plus their [`settings_hash`](Self::settings_hash).
    pub fn to_json(&self) -> serde_json::Value {
        let mut v = self.identity_json();
        v["hash"] = serde_json::Value::String(self.settings_hash());
        // What a reader needs and the hash already covers: the data model in
        // force and where it came from, and why each declined rule is.
        v["data_model_in_force"] = serde_json::json!({
            "model": self.data_model,
            "source": self.data_model_source.label(),
        });
        let declined: Vec<serde_json::Value> = self
            .declined_rules()
            .into_iter()
            .map(|id| {
                serde_json::json!({
                    "rule": id,
                    "reason": self.decline_reason(id).unwrap_or_default(),
                })
            })
            .collect();
        if !declined.is_empty() {
            v["declined"] = serde_json::Value::Array(declined);
        }
        v
    }

    /// The settings as canonical JSON: every object's keys sorted, no
    /// whitespace. Stable across builds and serde feature sets, so equal
    /// settings always serialize to equal bytes.
    pub fn canonical_json(&self) -> String {
        canonical(&self.identity_json())
    }

    /// SHA-256 (hex) of [`canonical_json`](Self::canonical_json). Names the
    /// settings a run scanned under: benchmark run ids carry its first 12
    /// characters, and a report carries all of it. Every option the table
    /// knows is part of it, so adding an option changes every hash, except
    /// one in [`HASHED_ONLY_WHEN_OVERRIDDEN`], which counts only when an
    /// override departs from what the preset, policy, environment and libc
    /// imply.
    pub fn settings_hash(&self) -> String {
        crate::utility::hash::sha256_hex(self.canonical_json().as_bytes())
    }

    fn identity_json(&self) -> serde_json::Value {
        let options: serde_json::Map<String, serde_json::Value> = OPTIONS
            .iter()
            .filter(|o| {
                !HASHED_ONLY_WHEN_OVERRIDDEN.contains(&o.name)
                    || self.values[o.name]
                        != derived_value(o, self.policy, self.environment, self.libc)
            })
            .map(|o| {
                (
                    o.name.to_string(),
                    serde_json::Value::Bool(self.values[o.name]),
                )
            })
            .collect();
        let mut identity = serde_json::json!({
            "preset": self.matching_preset(),
            "policy": self.policy,
            "environment": self.environment,
            "libc": self.libc,
            "options": options,
        });
        // Present only when it departs from exact matching, so the settings
        // every run scanned under before the field existed keep their hash.
        if self.include_names != IncludeNames::Exact {
            identity["include_names"] = serde_json::json!(self.include_names);
        }
        // Likewise only when declared.
        if let Some(v) = &self.libc_version {
            identity["libc_version"] = serde_json::json!(v);
        }
        if let Some(v) = self.c_standard {
            identity["c_standard"] = serde_json::json!(v);
        }
        if let Some(v) = self.posix_version {
            identity["posix_version"] = serde_json::json!(v);
        }
        // Where each declared edition fact came from, so two runs that agree
        // on a value but not on who declared it are not the same settings.
        let mut sources = serde_json::Map::new();
        if let Some(src) = self.c_standard_source {
            sources.insert("c_standard".into(), src.label().into());
        }
        if let Some(src) = self.posix_version_source {
            sources.insert("posix_version".into(), src.label().into());
        }
        if self.data_model_from_compile_db {
            sources.insert("data_model".into(), EditionSource::CompileDb.label().into());
        }
        // A model the preset assumed is not one the project declared.
        if self.data_model_source == DataModelSource::Preset {
            sources.insert("data_model".into(), "preset".into());
        }
        if !sources.is_empty() {
            identity["fact_sources"] = serde_json::Value::Object(sources);
        }
        // The compile database's per-unit facts, by path under the units'
        // common directory.
        if !self.compile_facts.per_tu.is_empty() {
            let per_tu: serde_json::Map<String, serde_json::Value> = self
                .compile_facts
                .per_tu
                .iter()
                .map(|(file, facts)| {
                    (
                        self.compile_facts.relative(file).to_string(),
                        serde_json::json!(facts),
                    )
                })
                .collect();
            identity["compile_db_facts"] = serde_json::Value::Object(per_tu);
        }
        // Present only when the preset needed a library declaration and got
        // none, so a report says its library contracts were withheld.
        if self.libc_declaration_missing {
            identity["libc_declared"] = serde_json::json!(false);
        }
        // Likewise only when a model is declared or the preset assumes one;
        // and, as with the library, say when the preset needed one declared.
        if self.data_model_declaration_missing {
            identity["data_model_declared"] = serde_json::json!(false);
        }
        if self.data_model != DataModel::Iso {
            identity["data_model"] = serde_json::json!(self.data_model);
        }
        // Every fact the project or the command line declared, under its own
        // key; a data model's bundle is already named by `data_model`.
        for (fact, value) in self.facts.declared() {
            identity[fact.key()] = if fact.is_flag() {
                serde_json::json!(value != 0)
            } else {
                serde_json::json!(value)
            };
        }
        // Likewise present only when something is declared.
        if !self.memory.allocators.is_empty() {
            identity["allocators"] = serde_json::json!(self.memory.allocators);
        }
        if !self.memory.deallocators.is_empty() {
            identity["deallocators"] = serde_json::json!(self.memory.deallocators);
        }
        if !self.threads.is_default() {
            identity["threads"] = serde_json::json!(self.threads);
        }
        // Likewise present only when the prescan leaves files out.
        if !self.prescan_scope.is_empty() {
            identity["prescan_scope"] = serde_json::json!(self.prescan_scope);
        }
        // Likewise present only when the policy in force declines a rule, so
        // a report's settings name what did not run.
        let declined = self.declined_rules();
        if !declined.is_empty() {
            identity["declined_rules"] = serde_json::json!(declined);
        }
        // How the policy in force reads every rule, so a changed cell of the
        // table moves the hash of the settings that read with it.
        identity["preset_table"] = serde_json::json!(self.preset_table_hash());
        identity
    }
}

macro_rules! display_via_serde {
    ($($t:ty),*) => {$(
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match serde_json::to_value(self) {
                    Ok(serde_json::Value::String(s)) => f.write_str(&s),
                    _ => Err(fmt::Error),
                }
            }
        }

        impl FromStr for $t {
            type Err = String;

            fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
                serde_json::from_value(serde_json::Value::String(s.to_string()))
                    .map_err(|_| format!("invalid value '{s}'"))
            }
        }
    )*};
}

display_via_serde!(
    Preset,
    Policy,
    EnvironmentKind,
    Libc,
    IncludeNames,
    DataModel,
    CStandard,
    PosixVersion
);

/// `v` serialized with every object's keys in sorted order and no
/// whitespace, whatever order the map preserved.
fn canonical(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let fields: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::Value::String(k.clone()),
                        canonical(&map[k])
                    )
                })
                .collect();
            format!("{{{}}}", fields.join(","))
        }
        serde_json::Value::Array(items) => {
            format!(
                "[{}]",
                items.iter().map(canonical).collect::<Vec<_>>().join(",")
            )
        }
        other => other.to_string(),
    }
}

fn scope_label(scope: Scope) -> String {
    match scope {
        Scope::CrossCutting => "cross-cutting".to_string(),
        Scope::RuleSpecific(rule) => rule.to_string(),
        Scope::Contract => "contract".to_string(),
    }
}

fn axis_label(axis: Axis) -> &'static str {
    match axis {
        Axis::Policy => "policy",
        Axis::Environment => "environment",
    }
}

/// One line of a generated configuration: `key = value`, commented out when
/// it is the built-in default, with `note` after it.
fn config_entry(out: &mut String, active: bool, key: &str, value: &str, note: &str) {
    if !active {
        out.push_str("# ");
    }
    out.push_str(&format!("{key} = {value}"));
    if !note.is_empty() {
        out.push_str(&format!("  # {note}"));
    }
    out.push('\n');
}

/// The value a commented-out example for `fact` shows: the first data model that
/// loads it, or the ISO minimum.
fn example_fact_value(fact: Fact) -> String {
    let loaded = DataModel::ALL
        .into_iter()
        .find_map(|m| m.bundle().iter().find(|(f, _)| *f == fact).map(|(_, v)| *v));
    match (loaded, fact.is_flag()) {
        (_, true) => "true".to_string(),
        (Some(v), false) => v.to_string(),
        (None, false) => fact.minimum_bits().unwrap_or(0).to_string(),
    }
}

/// The settings half of a generated configuration (`--write-config`): the
/// `profile` key and the `[policy]` and `[environment]` tables, every key
/// with a one-line description. A key at its built-in default is commented
/// out; one that departs from it is an active line, and a fact a data-model
/// data model loads says which. Built from the same tables as `--list-options`
/// and validation ([`OPTIONS`], [`Fact::ALL`], [`DataModel::bundle`]), so it
/// cannot drift from them, and it resolves to exactly `current`.
pub fn render_config_settings(current: &AnalysisSettings) -> String {
    // A data model a compile database supplied is that database's declaration,
    // not the project's: it is not written, so the file does not turn one
    // source's fact into another's. Pass `--compile-commands` again. One the
    // preset assumed is not the project's either: the file restates it by
    // naming the preset, and a project that declares it writes the line.
    let without_compile_db_model;
    let current = if current.data_model_from_compile_db
        || current.data_model_source == DataModelSource::Preset
    {
        let mut c = current.clone();
        c.data_model = DataModel::Iso;
        c.facts = IntFacts::from_model(DataModel::Iso);
        for (fact, value) in current.facts.declared() {
            c.facts.set(fact, value, current.facts.source(fact));
        }
        c.data_model_from_compile_db = false;
        without_compile_db_model = c;
        &without_compile_db_model
    } else {
        current
    };
    let profile = Preset::of_policy(current.policy);
    let (base_policy, base_environment) = profile.axes();
    let mut out = String::new();
    out.push_str("# A preset that sets both axes: \"default\", \"strict\" or \"pedantic\".\n");
    config_entry(
        &mut out,
        profile != Preset::Default,
        "profile",
        &format!("\"{profile}\""),
        "",
    );

    out.push_str("\n[policy]\n# What the rules require of the code: \"default\", \"strict\" or \"pedantic\".\n");
    config_entry(
        &mut out,
        current.policy != base_policy,
        "level",
        &format!("\"{}\"", current.policy),
        "",
    );
    let option_table = |out: &mut String, axis: Axis| {
        for o in OPTIONS.iter().filter(|o| o.axis == axis) {
            let value = current.flag(o.name);
            let departs =
                value != derived_value(o, current.policy, current.environment, current.libc);
            out.push_str(&format!("# {}\n", o.summary));
            config_entry(out, departs, o.name, &value.to_string(), "");
        }
    };
    out.push_str("\n[policy.overrides]\n");
    option_table(&mut out, Axis::Policy);

    out.push_str(
        "\n[environment]\n# \"hosted\" (the full standard library) or \"freestanding\".\n",
    );
    config_entry(
        &mut out,
        current.environment != base_environment,
        "kind",
        &format!("\"{}\"", current.environment),
        "",
    );
    out.push_str(
        "# The C library whose documented contracts are trusted: iso-posix, glibc, musl, newlib,\n\
         # newlib-nano, picolibc or custom. Unset: iso-posix when hosted (none under the pedantic\n\
         # preset, which trusts only a declared library), none when freestanding.\n",
    );
    config_entry(
        &mut out,
        current.libc_declared,
        "libc",
        &format!("\"{}\"", current.libc.unwrap_or(Libc::IsoPosix)),
        "",
    );
    out.push_str(
        "# The declared library's version, as the project names it. Grants no contract.\n",
    );
    config_entry(
        &mut out,
        current.libc_version.is_some(),
        "libc_version",
        &format!("{:?}", current.libc_version.as_deref().unwrap_or("1.0")),
        "",
    );
    out.push_str("# The edition of ISO C the code is written for: c89, c99, c11, c17 or c23.\n");
    config_entry(
        &mut out,
        current.c_standard.is_some(),
        "c_standard",
        &format!("\"{}\"", current.c_standard.unwrap_or(CStandard::C11)),
        "unknown unless declared",
    );
    out.push_str(
        "# The edition of POSIX the code is built against: none, pre2001, 2001, 2008, 2017 or 2024.\n",
    );
    config_entry(
        &mut out,
        current.posix_version.is_some(),
        "posix_version",
        &format!(
            "\"{}\"",
            current.posix_version.unwrap_or(PosixVersion::Posix2008)
        ),
        "unknown unless declared",
    );
    out.push_str("# How #include names match files: \"exact\" or \"case-insensitive\".\n");
    config_entry(
        &mut out,
        current.include_names != IncludeNames::Exact,
        "include_names",
        &format!("\"{}\"", current.include_names),
        "",
    );
    out.push_str(&format!(
        "# The integer data model: {}. Unset, the default preset assumes lp64 on a hosted target;\n\
         # strict and pedantic credit only what ISO C guarantees (iso), and pedantic says so.\n",
        DataModel::ALL.map(|m| m.name()).join(", ")
    ));
    // A model the project or the command line declared is written, iso too
    // where the preset would otherwise assume one; an assumed one is not.
    let declared_model = matches!(
        current.data_model_source,
        DataModelSource::Declared(EditionSource::Cli | EditionSource::Config)
    ) && (current.data_model != DataModel::Iso
        || profile.assumed_data_model().is_some());
    // Commented out, the line shows the model the file resolves to and why,
    // so it states the preset's assumption without declaring it: an assumed
    // and a declared lp64 hash differently.
    let assumed = profile
        .assumed_data_model()
        .filter(|_| current.environment == EnvironmentKind::Hosted);
    let (shown, note) = match assumed {
        _ if declared_model => (current.data_model, String::new()),
        Some(model) => (
            model,
            format!("assumed by the {profile} preset; declare it to make it yours"),
        ),
        None if profile.requires_data_model_declaration() => (
            DataModel::Iso,
            format!(
                "undeclared: the {profile} preset credits only ISO C's minimums and reports it; declare one"
            ),
        ),
        None => (
            DataModel::Iso,
            format!("undeclared: the {profile} preset credits only ISO C's minimums"),
        ),
    };
    config_entry(
        &mut out,
        declared_model,
        "data_model",
        &format!("\"{shown}\""),
        &note,
    );
    out.push_str(
        "# Integer facts: the data model loads some; a key here overrides it (and must stay at or\n\
         # above the ISO minimum and in rank order). Unset facts are unknown to the analysis.\n",
    );
    for fact in Fact::ALL.into_iter() {
        out.push_str(&format!("# {}\n", fact.description()));
        let value = current.facts.get(fact);
        let text = value.map(|v| {
            if fact.is_flag() {
                (v != 0).to_string()
            } else {
                v.to_string()
            }
        });
        match (text, current.facts.is_declared(fact)) {
            (Some(text), false) => {
                config_entry(
                    &mut out,
                    true,
                    fact.key(),
                    &text,
                    &format!("from data model: {}", current.data_model.name()),
                );
            }
            (Some(text), true) if current.facts.source(fact) == FactSource::Cli => {
                config_entry(&mut out, true, fact.key(), &text, "set on the command line");
            }
            (Some(text), true) => config_entry(&mut out, true, fact.key(), &text, "declared"),
            (None, _) => {
                let note = match (fact, fact.minimum_bits().filter(|_| fact.has_floor())) {
                    // The width differs by platform, so no one value is an example.
                    (Fact::WcharBits, _) => {
                        "unknown unless declared (16 on Windows, 32 on Linux)".to_string()
                    }
                    (_, Some(min)) => {
                        format!("unknown unless declared (ISO guarantees at least {min} bits)")
                    }
                    (_, None) => "unknown unless declared".to_string(),
                };
                config_entry(
                    &mut out,
                    false,
                    fact.key(),
                    &example_fact_value(fact),
                    &note,
                );
            }
        }
    }

    out.push_str("\n[environment.overrides]\n");
    option_table(&mut out, Axis::Environment);

    out.push_str(
        "\n# Functions that allocate: NAME = \"malloc\" (or calloc, realloc, ...).\n[environment.allocators]\n",
    );
    if current.memory.allocators.is_empty() {
        out.push_str("# my_alloc = \"malloc\"\n");
    }
    for (name, contract) in &current.memory.allocators {
        out.push_str(&format!("{name:?} = \"{contract}\"\n"));
    }
    out.push_str(
        "\n# Functions that free: NAME = ARG, the 1-based position of the freed argument.\n[environment.deallocators]\n",
    );
    if current.memory.deallocators.is_empty() {
        out.push_str("# my_free = 1\n");
    }
    for (name, arg) in &current.memory.deallocators {
        out.push_str(&format!("{name:?} = {arg}\n"));
    }
    out.push_str(&threads_table(&current.threads));
    out
}

/// The `[environment.threads]` part of a written config: the declarations in
/// force, or a commented example when there are none.
fn threads_table(threads: &ThreadDeclarations) -> String {
    let config = threads.to_config();
    let mut out = String::from(
        "\n# Thread-API families: shipped RTOS profiles to read, whether POSIX threads are read\n\
         # (\"off\" for a target that is not POSIX), and the project's own thread functions and types.\n\
         [environment.threads]\n",
    );
    if config.families.is_empty() {
        out.push_str("# families = [\"freertos\"]\n");
    } else {
        let names: Vec<String> = config
            .families
            .iter()
            .map(|p| format!("{:?}", p.name()))
            .collect();
        out.push_str(&format!("families = [{}]\n", names.join(", ")));
    }
    if config.posix == Some(threads::PosixFamily::Off) {
        out.push_str("posix = \"off\"\n");
    }
    out.push_str("\n[environment.threads.functions]\n");
    if config.functions.is_empty() {
        out.push_str(
            "# os_cond_wait = { op = \"cond_wait\", cond = 1, mutex = 2, spurious = true }\n",
        );
    }
    for (name, op) in &config.functions {
        let fields = toml::Value::try_from(op)
            .ok()
            .and_then(|v| v.as_table().cloned())
            .unwrap_or_default();
        // `op` first, as a declaration reads.
        let fields: Vec<String> = std::iter::once(format!("op = \"{}\"", op.op))
            .chain(
                fields
                    .iter()
                    .filter(|(k, _)| k.as_str() != "op")
                    .map(|(k, v)| format!("{k} = {v}")),
            )
            .collect();
        out.push_str(&format!("{name:?} = {{ {} }}\n", fields.join(", ")));
    }
    out.push_str("\n[environment.threads.types]\n");
    if config.types.is_empty() {
        out.push_str("# os_mutex_t = \"mutex\"\n");
    }
    for (name, kind) in &config.types {
        let kind = toml::Value::try_from(kind)
            .map(|v| v.to_string())
            .unwrap_or_default();
        out.push_str(&format!("{name:?} = {kind}\n"));
    }
    out
}

/// One resolved integer fact as `--list-options` shows it.
pub struct FactRow {
    /// The `[environment]` key.
    pub key: &'static str,
    /// The value, `>= N` for a fact only the ISO floor bounds, or `unknown`.
    pub value: String,
    /// `cli`, `config`, `data-model:NAME`, `iso-floor` or `unknown`.
    pub source: String,
    /// What the fact is.
    pub description: &'static str,
}

/// Every integer fact with its value and where it came from, in listing
/// order: what a scan under `current` will credit, line by line.
pub fn fact_rows(current: &AnalysisSettings) -> Vec<FactRow> {
    Fact::ALL
        .into_iter()
        .map(|fact| {
            let (value, source) = match current.facts.get(fact) {
                Some(v) if fact.is_flag() => {
                    ((v != 0).to_string(), current.facts.source(fact).label())
                }
                Some(v) => (v.to_string(), current.facts.source(fact).label()),
                None if fact.has_floor() => (
                    format!(">= {}", fact.minimum_bits().unwrap_or(0)),
                    "iso-floor".to_string(),
                ),
                None => ("unknown".to_string(), "unknown".to_string()),
            };
            FactRow {
                key: fact.key(),
                value,
                source,
                description: fact.description(),
            }
        })
        .collect()
}

/// The option listing as plain text, with each preset's value and the
/// value `current` resolves to.
pub fn render_text(current: &AnalysisSettings) -> String {
    let default = AnalysisSettings::preset(Preset::Default);
    let strict = AnalysisSettings::preset(Preset::Strict);
    let pedantic = AnalysisSettings::preset(Preset::Pedantic);
    let mut out = format!(
        "Current: policy={}, environment={}, libc={}, include_names={}, data_model={} ({})\n\n",
        current.policy,
        current.environment,
        current.libc.map_or_else(
            || {
                if current.libc_declaration_missing {
                    "none (undeclared)".to_string()
                } else {
                    "none".to_string()
                }
            },
            |l| l.to_string()
        ),
        current.include_names,
        current.data_model,
        current.data_model_source.label(),
    );
    for (key, value) in [
        ("libc_version", current.libc_version.clone()),
        (
            "c_standard",
            current.c_standard.map(|v| {
                let src = current.c_standard_source.map_or("", EditionSource::label);
                format!("{v} ({src})")
            }),
        ),
        (
            "posix_version",
            current.posix_version.map(|v| {
                let src = current
                    .posix_version_source
                    .map_or("", EditionSource::label);
                format!("{v} ({src})")
            }),
        ),
    ] {
        if let Some(value) = value {
            out.pop();
            out.pop();
            out.push_str(&format!(", {key}={value}\n\n"));
        }
    }
    // What POSIX rests on when no edition is declared project-wide, and any
    // fact a compile database declares for some units only.
    if current.posix_version.is_none() {
        let line = match current.posix_for(None) {
            PosixState::Assumed => "POSIX: assumed by the default preset, no edition declared",
            _ => "POSIX: not declared, so nothing that depends on it is credited",
        };
        out.pop();
        out.push_str(&format!("{line}\n\n"));
    }
    if !current.compile_facts.per_tu.is_empty() {
        out.pop();
        out.push_str(&format!(
            "Compile database facts: {} of {} units declare an edition or target fact\n\n",
            current.compile_facts.per_tu.len(),
            current.compile_facts.unit_count
        ));
    }
    for conflict in &current.edition_conflicts {
        out.pop();
        out.push_str(&format!("Conflict: {conflict}\n\n"));
    }
    // Each integer fact the project or the command line declared on top of
    // the preset, so the line names everything that is not a default.
    let declared: Vec<String> = current
        .facts
        .declared()
        .map(|(fact, value)| {
            if fact.is_flag() {
                format!("{}={}", fact.key(), value != 0)
            } else {
                format!("{}={value}", fact.key())
            }
        })
        .collect();
    if !declared.is_empty() {
        out.pop();
        out.pop();
        out.push_str(&format!(", {}\n\n", declared.join(", ")));
    }
    for (name, contract) in &current.memory.allocators {
        out.push_str(&format!("Declared allocator: {name} (as {contract})\n"));
    }
    for (name, arg) in &current.memory.deallocators {
        out.push_str(&format!(
            "Declared deallocator: {name} (frees argument {arg})\n"
        ));
    }
    if !current.memory.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "{:<24} {:<12} {:<14} {:>7} {:>7} {:>8} {:>7}\n",
        "OPTION", "AXIS", "SCOPE", "default", "strict", "pedantic", "current"
    ));
    for o in OPTIONS {
        out.push_str(&format!(
            "{:<24} {:<12} {:<14} {:>7} {:>7} {:>8} {:>7}\n    {}\n    Basis: {}\n",
            o.name,
            axis_label(o.axis),
            scope_label(o.scope),
            default.flag(o.name),
            strict.flag(o.name),
            pedantic.flag(o.name),
            current.flag(o.name),
            o.summary,
            o.basis,
        ));
    }
    out.push_str(&format!(
        "\nINTEGER FACTS (data model {}; precedence: cli, config, data model, iso-floor)\n",
        current.data_model
    ));
    out.push_str(&format!(
        "{:<20} {:<9} {:<14} {}\n",
        "FACT", "VALUE", "SOURCE", ""
    ));
    for row in fact_rows(current) {
        out.push_str(&format!(
            "{:<20} {:<9} {:<14} {}\n",
            row.key, row.value, row.source, row.description,
        ));
    }
    out
}

/// The option listing as JSON, with each preset's value and the value
/// `current` resolves to.
pub fn render_json(current: &AnalysisSettings) -> serde_json::Value {
    let default = AnalysisSettings::preset(Preset::Default);
    let strict = AnalysisSettings::preset(Preset::Strict);
    let pedantic = AnalysisSettings::preset(Preset::Pedantic);
    let options: Vec<serde_json::Value> = OPTIONS
        .iter()
        .map(|o| {
            serde_json::json!({
                "name": o.name,
                "axis": axis_label(o.axis),
                "scope": scope_label(o.scope),
                "oracle_tag": o.oracle_tag,
                "default": default.flag(o.name),
                "strict": strict.flag(o.name),
                "pedantic": pedantic.flag(o.name),
                "current": current.flag(o.name),
                "summary": o.summary,
                "basis": o.basis,
            })
        })
        .collect();
    let facts: Vec<serde_json::Value> = fact_rows(current)
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "key": r.key,
                "value": r.value,
                "source": r.source,
                "description": r.description,
            })
        })
        .collect();
    serde_json::json!({ "current": current.to_json(), "options": options, "facts": facts })
}

/// `docs/options.rst`, generated. A test fails when the committed file
/// differs, so the documentation cannot drift from the table.
pub fn render_rst() -> String {
    let default = AnalysisSettings::preset(Preset::Default);
    let strict = AnalysisSettings::preset(Preset::Strict);
    let pedantic = AnalysisSettings::preset(Preset::Pedantic);
    let mut out = String::from(
        "..\n   Generated by `aurora-lint --list-options rst`. Do not edit by hand:\n   \
         change the table in src/settings/mod.rs and regenerate.\n\n\
         Policy and Environment Options\n\
         ==============================\n\n\
         Every assumption the analyzer can be told to make or drop is a named option\n\
         below, with its value under each preset. This list is the complete record of\n\
         what the default preset relaxes. See :doc:`configuration` for how to set\n\
         them.\n\n\
         - The **default** preset is ``policy = default`` with a ``hosted``\n  \
         environment, the ISO C + POSIX library model, and POSIX assumed with no\n  \
         edition declared.\n\
         - The **strict** preset is ``policy = strict`` with a ``hosted``\n  \
         environment and the ISO C library model. POSIX contracts and exemptions\n  \
         apply only where POSIX is declared (``posix_version``).\n\
         - The **pedantic** preset is ``policy = pedantic`` with a ``hosted``\n  \
         environment and only the library model a project declares (``libc``);\n  \
         with none declared, no library contract below holds. It reads a rule\n  \
         beyond its text where that rule has a pedantic reading, and may decline\n  \
         a rule outright.\n\n",
    );
    for (axis, title) in [
        (Axis::Policy, "Policy options"),
        (Axis::Environment, "Environment contracts"),
    ] {
        out.push_str(title);
        out.push('\n');
        out.push_str(&"-".repeat(title.len()));
        out.push_str("\n\n");
        for o in OPTIONS.iter().filter(|o| o.axis == axis) {
            out.push_str(&format!("``{}``\n", o.name));
            out.push_str(&format!("   {}\n\n", o.summary));
            out.push_str(&format!(
                "   - Default preset: ``{}``; strict preset: ``{}``; pedantic preset: ``{}``\n",
                default.flag(o.name),
                strict.flag(o.name),
                pedantic.flag(o.name)
            ));
            out.push_str(&format!("   - Scope: {}\n", scope_label(o.scope)));
            out.push_str(&format!("   - Oracle tag: ``{}``\n", o.oracle_tag));
            out.push_str(&format!("   - Basis: {}\n\n", o.basis));
        }
    }
    out.push_str(
        "Toolchain\n\
         ---------\n\n\
         ``include_names``\n   \
         How an ``#include`` name is matched against the files on disk: ``exact``, or\n   \
         ``case-insensitive`` as cl does on Windows, where an exact-case entry still\n   \
         wins. It is a fact about the toolchain rather than an assumption the rules\n   \
         trust, so neither preset sets it and it carries no oracle tag. Unset, it is\n   \
         ``case-insensitive`` when ``--compile-commands`` names a cl or clang-cl build\n   \
         and ``exact`` otherwise; the scanning host's own file system never decides it.\n\n   \
         - Set with ``[environment] include_names`` or ``--include-names``\n   \
         - Part of the settings hash only when ``case-insensitive``\n   \
         - Basis: Windows looks file names up case-insensitively unless a directory\n     \
         is marked case-sensitive (Microsoft Learn, \"Case sensitivity\").\n\n\
         ``data_model``\n   \
         How wide the integer types are: ``iso`` credits only what ISO C guarantees\n   \
         (``CHAR_BIT`` at least 8, ``short`` and ``int`` at least 16 bits, ``long`` at\n   \
         least 32, ``long long`` at least 64, and the exact width of ``int32_t`` and its\n   \
         kind); ``ilp32``, ``lp64`` or ``llp64`` declares the target's model, so\n   \
         ``INT_MAX``, ``sizeof(long)`` and the like have their values there. Under\n   \
         ``iso`` a limit such as ``INT_MAX`` is unknown, a value is proven to fit a type\n   \
         only within the guaranteed range, and a defect that occurs on some conforming\n   \
         width is reported. Undeclared, the default preset assumes ``lp64`` on a hosted\n   \
         target; strict and pedantic take ``iso``, and pedantic says it is missing.\n   \
         Declaring a single integer fact (``--set int_bits=16``) does not declare a\n   \
         data model: under the default preset the fact overrides one key of the\n   \
         assumed ``lp64`` bundle and the model's source still reads ``assumed by the\n   \
         preset``, and under pedantic the other widths stay at ISO C's minimums and\n   \
         the scan still warns that no data model is declared.\n\n   \
         - Set with ``[environment] data_model`` or ``--data-model``\n   \
         - Part of the settings hash when not ``iso``, with ``preset`` as its source\n     \
         when the preset assumed it. So an assumed ``lp64`` and a declared one have\n     \
         different settings hashes although they credit the same widths and give\n     \
         the same findings: the hash records who chose the model\n   \
         - Basis: C11 5.2.4.2.1 (minimum magnitudes), 6.3.1.1 (rank order) and\n     \
         7.20.1.1 (exact-width types); integer widths are otherwise\n     \
         implementation-defined.\n\n\
         ``libc``, ``libc_version``, ``c_standard`` and ``posix_version``\n   \
         The C library the target links, its version, and the editions of ISO C and\n   \
         POSIX the code is written for. Like the data model they describe the target,\n   \
         so a ``--profile`` keeps them. ``libc`` selects which library contracts\n   \
         above hold (``custom`` trusts none until an override states it); the\n   \
         other three grant nothing and are recorded for rules whose reading depends\n   \
         on an edition. None is inferred from the machine running the scan, each is\n   \
         unknown unless declared, and each enters the settings hash only when\n   \
         declared. ``c_standard``, ``posix_version`` and the data model are facts of\n   \
         the project's own declaration: the configuration, or a compile database\n   \
         passed with ``--compile-commands`` (``-std=``, ``-D_POSIX_C_SOURCE=``,\n   \
         ``-D_XOPEN_SOURCE=``, ``-m32`` and ``-m64``). A compile database's facts\n   \
         are recorded per translation unit, but the rules read one project-wide\n   \
         answer (see :doc:`configuration`); the configuration holds for the whole\n   \
         project and wins a disagreement, which the scan reports. Each declared\n   \
         fact's source (``cli``, ``config`` or ``compile database``) is part of\n   \
         the settings hash. When a fact is unknown, nothing that depends on it is\n   \
         credited: no exemption that rests on it applies, and no finding only it\n   \
         gives grounds for is reported. The default preset is the exception: it\n   \
         assumes POSIX with no edition. Under ``strict`` and ``pedantic`` the scan\n   \
         names the missing ``posix_version`` and the enabled rules whose reading\n   \
         waits on it (``--check-config`` warns the same way).\n\n   \
         - Set with ``[environment]`` keys, ``--libc``, or ``--set c_standard=c99``\n     \
         (also ``posix_version``, ``libc_version``), or with a compile database\n   \
         - ``newlib-nano``: newlib with nano-malloc, whose ``free(NULL)`` returns at\n     \
         once and whose ``realloc(NULL, n)`` calls ``malloc`` (newlib's\n     \
         ``nano-mallocr.c``)\n",
    );
    out.push_str(
        "\nDeclared memory functions\n\
         -------------------------\n\n\
         ``allocators`` and ``deallocators``\n   \
         A function the scan has no body for (a platform hook supplied at build time,\n   \
         or a library outside the scanned tree) cannot be proven to allocate or to\n   \
         free. A project declares what such a function does: a deallocator frees\n   \
         the argument its position names (counting from 1), and an allocator\n   \
         returns fresh memory under the contract of the standard\n   \
         allocator it names (``malloc``, ``calloc``, ``realloc``, ``aligned_alloc``,\n   \
         ``strdup`` or ``strndup``). A ``realloc``-like allocator also releases the\n   \
         block its first argument points at. The memory-lifetime rules (MEM00-C,\n   \
         MEM01-C, MEM03-C, MEM30-C, MEM31-C, MEM34-C) and the function summaries\n   \
         that credit a wrapper with what it frees read the declarations, whichever\n   \
         way they cut: a free through a declared hook excuses a leak and makes a\n   \
         second free a double free. A rule that only asks whether a call allocates\n   \
         at all counts a declared allocator too. Null-state, unchecked-result and\n   \
         allocation-size checks still recognize the standard names only. A function\n   \
         whose body the scan reads needs no declaration, and a C library function\n   \
         cannot be declared, since its contract is the library's.\n\n   \
         - Set with ``[environment.allocators]`` ``NAME = \"CONTRACT\"`` and\n     \
         ``[environment.deallocators]`` ``NAME = ARG``, or ``--allocator\n     \
         NAME[=CONTRACT]`` (default ``malloc``) and ``--deallocator NAME[=ARG]``\n     \
         (default 1)\n   \
         - Part of the settings hash only when something is declared\n   \
         - Basis: the project's own statement of its environment (ADR-0001, ADR-0015)\n",
    );
    out.push_str(
        "\nDeclared thread-API families\n\
         ----------------------------\n\n\
         ``threads``\n   \
         The concurrency rules read a hazard, not one API's spelling: CON30-C and\n   \
         CON36-C ask which thread operation a call performs (create, lock, wait,\n   \
         store thread-specific data, ...). C11 ``<threads.h>`` is always read.\n   \
         POSIX threads are read unless ``posix_version = \"none\"`` or\n   \
         ``posix = \"off\"`` says the target is not POSIX. A call counts when its\n   \
         callee resolves to the function, not to an object of the same name. An\n   \
         RTOS's API is read only when declared: ``families`` selects a shipped\n   \
         profile (``freertos``, checked against FreeRTOS-Kernel V11.2.0), and\n   \
         ``functions`` gives the project's own, each as ``{ op = \"KIND\", ROLE = N }``\n   \
         with 1-based argument positions. A C11 or POSIX function cannot be\n   \
         declared, since its contract is the library's.\n\n   \
         - Set with ``[environment.threads]`` (``families``, ``posix``) and\n     \
         ``[environment.threads.functions]`` / ``[environment.threads.types]``\n   \
         - Part of the settings hash only when something differs from the default\n   \
         - Basis: ``docs/design/thread-api-families.md`` (ADR-0006, ADR-0015)\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_names(preset: Preset, names: Option<IncludeNames>) -> AnalysisSettings {
        AnalysisSettings::resolve(&SettingsConfig {
            profile: Some(preset),
            environment: names.map(|n| EnvironmentConfig {
                include_names: Some(n),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap()
    }

    fn with_memory(toml_env: &str) -> Result<AnalysisSettings> {
        let config: SettingsConfig = toml::from_str(toml_env).unwrap();
        AnalysisSettings::resolve(&config)
    }

    #[test]
    fn no_declarations_leave_the_preset_hash_and_one_moves_it() {
        let none = with_memory("[environment]\n").unwrap();
        assert_eq!(
            none.settings_hash(),
            AnalysisSettings::preset(Preset::Default).settings_hash()
        );
        assert!(none.to_json()["deallocators"].is_null());
        let hook = with_memory(
            "[environment.deallocators]\nMBEDTLS_PLATFORM_FREE_MACRO = 1\n\
             [environment.allocators]\nMBEDTLS_PLATFORM_CALLOC_MACRO = \"calloc\"\n",
        )
        .unwrap();
        assert_ne!(hook.settings_hash(), none.settings_hash());
        assert_eq!(
            hook.to_json()["deallocators"]["MBEDTLS_PLATFORM_FREE_MACRO"],
            1
        );
        assert_eq!(
            hook.to_json()["allocators"]["MBEDTLS_PLATFORM_CALLOC_MACRO"],
            "calloc"
        );
        // A declaration is a project fact, not a departure from the preset.
        assert_eq!(hook.matching_preset(), Some(Preset::Default));
        let other =
            with_memory("[environment.deallocators]\nMBEDTLS_PLATFORM_FREE_MACRO = 2\n").unwrap();
        assert_ne!(other.settings_hash(), hook.settings_hash());
    }

    #[test]
    fn an_invalid_declaration_is_refused_by_resolve() {
        assert!(with_memory("[environment.deallocators]\nfree = 1\n").is_err());
        assert!(
            toml::from_str::<SettingsConfig>("[environment.allocators]\nhook = \"new\"\n").is_err()
        );
    }

    #[test]
    fn declarations_overlay_by_name() {
        let mut base: SettingsConfig =
            toml::from_str("[environment.deallocators]\na_put = 1\nb_put = 1\n").unwrap();
        let cli: SettingsConfig =
            toml::from_str("[environment.deallocators]\nb_put = 2\n").unwrap();
        base.overlay(&cli);
        let s = AnalysisSettings::resolve(&base).unwrap();
        assert_eq!(s.memory.deallocators["a_put"], 1);
        assert_eq!(s.memory.deallocators["b_put"], 2);
    }

    #[test]
    fn a_profile_keeps_the_projects_declarations_and_target_facts_and_nothing_else() {
        let manifest: SettingsConfig = toml::from_str(
            "[policy]\nlevel = \"strict\"\n\
             [environment]\nlibc = \"musl\"\n\
             [environment.deallocators]\nhook_put = 2\n\
             [environment.allocators]\nhook_take = \"calloc\"\n",
        )
        .unwrap();
        let facts = manifest.project_facts();
        assert!(facts.profile.is_none() && facts.policy.is_none());
        let env = facts.environment.unwrap();
        // The C library describes the target, like the data model.
        assert_eq!(env.libc, Some(Libc::Musl));
        assert_eq!(env.deallocators["hook_put"], 2);
        assert_eq!(env.allocators["hook_take"], AllocatorContract::Calloc);
        let bare: SettingsConfig =
            toml::from_str("[environment]\nkind = \"freestanding\"\n").unwrap();
        assert_eq!(bare.project_facts(), SettingsConfig::default());
        let target: SettingsConfig = toml::from_str(
            "[environment]\nkind = \"freestanding\"\nlibc = \"musl\"\nlibc_version = \"1.2.5\"\n\
             c_standard = \"c99\"\nposix_version = \"2008\"\ndata_model = \"lp64\"\n",
        )
        .unwrap();
        let facts = target.project_facts().environment.unwrap();
        assert_eq!(facts.data_model, Some(DataModel::Lp64));
        assert_eq!(facts.libc, Some(Libc::Musl));
        assert_eq!(facts.libc_version.as_deref(), Some("1.2.5"));
        assert_eq!(facts.c_standard, Some(CStandard::C99));
        assert_eq!(facts.posix_version, Some(PosixVersion::Posix2008));
        assert_eq!(
            facts.kind, None,
            "the environment kind is the preset's choice"
        );
    }

    #[test]
    fn exact_include_names_leave_every_preset_hash_as_it_was() {
        // The presets' hashes with the current option table and preset table
        // (each policy's column of the table, and the default preset's
        // assumed data model, moved all three once, and so does removing a
        // rule the table lists). Benchmark run ids carry
        // them, so exact include-name matching must not move them.
        assert_eq!(
            AnalysisSettings::preset(Preset::Default).settings_hash(),
            "5e9c9d06217528d12cf31fb4ee5de460f9a13df02d009ee26fe296ce61252f6f"
        );
        assert_eq!(
            AnalysisSettings::preset(Preset::Strict).settings_hash(),
            "b1253cafedd43a455d16f3583c4256174859ddaf41b4e1a767224cd1632dcee1"
        );
        assert_eq!(
            AnalysisSettings::preset(Preset::Pedantic).settings_hash(),
            "16721d0bb39f243fb60336e882419c8b85f7bd08206108a55293e25ec804461a"
        );
        assert_eq!(
            with_names(Preset::Default, Some(IncludeNames::Exact)).settings_hash(),
            AnalysisSettings::preset(Preset::Default).settings_hash()
        );
    }

    #[test]
    fn each_preset_names_its_own_axes_and_is_recognized() {
        for preset in Preset::ALL {
            let s = AnalysisSettings::preset(preset);
            assert_eq!((s.policy, s.environment), preset.axes());
            assert_eq!(s.matching_preset(), Some(preset));
            assert_eq!(Preset::of_policy(s.policy), preset);
            assert_eq!(preset.to_string().parse::<Preset>(), Ok(preset));
        }
        let hashes: std::collections::BTreeSet<String> = Preset::ALL
            .into_iter()
            .map(|p| AnalysisSettings::preset(p).settings_hash())
            .collect();
        assert_eq!(hashes.len(), Preset::ALL.len());
    }

    #[test]
    fn strict_trusts_the_hosted_library_and_pedantic_only_a_declared_one() {
        let library = [
            "free_null_is_noop",
            "realloc_null_is_malloc",
            "stdlib_noreturn",
            "stdlib_call_effects",
            "library_macros_evaluate_once",
        ];
        let strict = AnalysisSettings::preset(Preset::Strict);
        assert_eq!(strict.libc, Some(Libc::IsoPosix));
        assert!(!strict.libc_declaration_missing);
        assert!(library.iter().all(|o| strict.flag(o)));

        let pedantic = AnalysisSettings::preset(Preset::Pedantic);
        assert_eq!(pedantic.environment, EnvironmentKind::Hosted);
        assert_eq!(pedantic.libc, None);
        assert!(pedantic.libc_declaration_missing);
        assert!(library.iter().all(|o| !pedantic.flag(o)));
        assert!(pedantic.flag("main_argv_guarantees"), "still hosted");
        assert_eq!(pedantic.to_json()["libc_declared"], false);
        assert!(strict.to_json()["libc_declared"].is_null());

        let mut declared = SettingsConfig {
            profile: Some(Preset::Pedantic),
            ..Default::default()
        };
        declared.environment = Some(EnvironmentConfig {
            libc: Some(Libc::NewlibNano),
            ..Default::default()
        });
        let declared = AnalysisSettings::resolve(&declared).unwrap();
        assert!(!declared.libc_declaration_missing);
        assert!(library.iter().all(|o| declared.flag(o)));
        // A declared library describes the target; it is still the preset.
        assert_eq!(declared.matching_preset(), Some(Preset::Pedantic));
        assert!(declared.libc_notice(|_| true).is_none());
    }

    #[test]
    fn the_missing_library_notice_names_the_key_and_the_enabled_readers() {
        let pedantic = AnalysisSettings::preset(Preset::Pedantic);
        let notice = pedantic
            .libc_notice(|r| r == "EXP34-C" || r == "MSC37-C")
            .unwrap();
        assert!(notice.contains("[environment] libc"), "{notice}");
        assert!(notice.contains("EXP34-C, MSC37-C"), "{notice}");
        assert!(!notice.contains("PRE31-C"), "{notice}");
        let none = pedantic.libc_notice(|_| false).unwrap();
        assert!(!none.contains("disable"), "{none}");
        assert!(AnalysisSettings::preset(Preset::Strict)
            .libc_notice(|_| true)
            .is_none());
        let registry = crate::rules::RuleRegistry::new();
        for id in LIBRARY_CONTRACT_READERS {
            assert!(registry.get_rule(id).is_some(), "{id} is not a rule");
        }
    }

    #[test]
    fn edition_facts_are_set_named_and_hashed_only_when_declared() {
        let base = AnalysisSettings::preset(Preset::Default);
        let mut config = SettingsConfig::default();
        config.set("c_standard=c99").unwrap();
        config.set("posix_version=2008").unwrap();
        config.set("libc_version=2.39").unwrap();
        assert!(config.set("c_standard=c42").is_err());
        assert!(config.set("posix_version=1988").is_err());
        let s = AnalysisSettings::resolve(&config).unwrap();
        assert_eq!(s.c_standard, Some(CStandard::C99));
        assert_eq!(s.posix_version, Some(PosixVersion::Posix2008));
        assert_eq!(s.matching_preset(), Some(Preset::Default));
        let json = s.to_json();
        assert_eq!(json["c_standard"], "c99");
        assert_eq!(json["posix_version"], "2008");
        assert_eq!(json["libc_version"], "2.39");
        assert_ne!(s.settings_hash(), base.settings_hash());
        assert!(base.to_json()["c_standard"].is_null());
    }

    #[test]
    fn a_unit_s_edition_is_found_however_the_scan_spells_its_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let unit = dir.path().join("a.c");
        std::fs::write(&unit, "").unwrap();
        let key = crate::analyze::compile_commands::real_path(&unit);
        let mut s = AnalysisSettings::preset(Preset::Default);
        s.compile_facts.per_tu.insert(
            key.clone(),
            TuFacts {
                c_standard: Some(CStandard::C99),
                ..Default::default()
            },
        );
        let detour = dir.path().join("sub").join("..").join("a.c");
        // The unit as written (a symlinked temporary directory on macOS), and
        // with a detour through a subdirectory.
        for spelling in [
            key,
            unit.to_string_lossy().into_owned(),
            detour.to_string_lossy().into_owned(),
        ] {
            assert_eq!(
                s.declared_c_standard(&spelling),
                Some(CStandard::C99),
                "{spelling}"
            );
        }
        assert_eq!(
            s.declared_c_standard(&dir.path().join("b.c").to_string_lossy()),
            None
        );
        // The configuration's edition wins over the unit's.
        s.c_standard = Some(CStandard::C89);
        assert_eq!(
            s.declared_c_standard(&unit.to_string_lossy()),
            Some(CStandard::C89)
        );
    }

    #[test]
    fn a_policy_declines_only_the_rules_its_row_names() {
        let table = &[PresetRow {
            rule: "MSC04-C",
            cells: ["not_enforced", "as_written", "not_enforced"],
            reason: "",
        }];
        assert!(declined_in(table, Policy::Default, "MSC04-C"));
        assert!(!declined_in(table, Policy::Strict, "MSC04-C"));
        assert!(declined_in(table, Policy::Pedantic, "MSC04-C"));
        assert!(!declined_in(table, Policy::Pedantic, "MSC05-C"));
    }

    #[test]
    fn a_rule_every_policy_declines_still_runs_until_it_is_removed() {
        // A decided cut, which the rule's removal stops, not a preset.
        let table = &[PresetRow {
            rule: "MSC04-C",
            cells: ["not_enforced"; 3],
            reason: "",
        }];
        for policy in Policy::ALL {
            assert!(!declined_in(table, policy, "MSC04-C"), "{policy}");
        }
    }

    #[test]
    fn every_declined_rule_is_a_known_rule_with_a_reason() {
        let registry = crate::rules::RuleRegistry::new();
        for row in PRESET_TABLE {
            if Policy::ALL.iter().any(|p| row.declined_under(*p)) {
                assert!(
                    registry.get_rule(row.rule).is_some(),
                    "{} is not a rule",
                    row.rule
                );
                assert!(!row.reason.is_empty(), "{} gives no reason", row.rule);
            }
        }
    }

    #[test]
    fn the_runtime_declines_are_the_generated_tables_partial_declines() {
        // bench reads rules_templates/rule-presets.json; the binary reads the
        // same blocks through PRESET_TABLE. Both decline a rule under a
        // preset exactly when its cell is not_enforced and another preset's
        // is not (bench/rule_presets.py, `runtime_declined_rules`).
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../../rules_templates/rule-presets.json")).unwrap();
        let rules = json["rules"].as_object().unwrap();
        assert_eq!(rules.len(), PRESET_TABLE.len());
        for preset in Preset::ALL {
            let name = preset.to_string();
            let mut from_json: Vec<&str> = rules
                .iter()
                .filter(|(_, cells)| {
                    cells[&name] == "not_enforced"
                        && Preset::ALL
                            .iter()
                            .any(|p| cells[&p.to_string()] != "not_enforced")
                })
                .map(|(id, _)| id.as_str())
                .collect();
            from_json.sort_unstable();
            assert_eq!(
                AnalysisSettings::preset(preset).declined_rules(),
                from_json,
                "{name}"
            );
        }
    }

    #[test]
    fn the_pedantic_preset_declines_the_rules_its_cells_decline() {
        let pedantic = AnalysisSettings::preset(Preset::Pedantic);
        assert!(pedantic.declines("ERR33-C"));
        assert!(pedantic.decline_reason("ERR33-C").is_some());
        let default = AnalysisSettings::preset(Preset::Default);
        assert!(!default.declines("ERR33-C"));
        assert!(default.decline_reason("ERR33-C").is_none());
        // Declined under every preset, so a decided cut: it still runs.
        assert!(!pedantic.declines("API03-C"));
    }

    #[test]
    fn the_preset_tables_column_is_part_of_the_settings() {
        let default = AnalysisSettings::preset(Preset::Default);
        let strict = AnalysisSettings::preset(Preset::Strict);
        assert_eq!(
            default.to_json()["preset_table"],
            serde_json::json!(default.preset_table_hash())
        );
        assert_ne!(default.preset_table_hash(), strict.preset_table_hash());
    }

    #[test]
    fn a_late_option_moves_the_hash_only_when_overridden() {
        let with = |preset: Preset, value: bool| {
            let mut config = SettingsConfig {
                profile: Some(preset),
                ..Default::default()
            };
            config
                .set(&format!("library_macros_evaluate_once={value}"))
                .unwrap();
            AnalysisSettings::resolve(&config).unwrap()
        };
        for preset in Preset::ALL {
            let base = AnalysisSettings::preset(preset);
            let implied = base.flag("library_macros_evaluate_once");
            assert_eq!(with(preset, implied).settings_hash(), base.settings_hash());
            let overridden = with(preset, !implied);
            assert_ne!(overridden.settings_hash(), base.settings_hash());
            assert_eq!(
                overridden.to_json()["options"]["library_macros_evaluate_once"],
                !implied
            );
        }
    }

    #[test]
    fn case_insensitive_include_names_are_named_and_hashed_but_keep_the_preset() {
        let s = with_names(Preset::Default, Some(IncludeNames::CaseInsensitive));
        assert_eq!(s.include_names, IncludeNames::CaseInsensitive);
        assert_eq!(s.matching_preset(), Some(Preset::Default));
        assert_ne!(
            s.settings_hash(),
            AnalysisSettings::preset(Preset::Default).settings_hash()
        );
        assert_eq!(s.to_json()["include_names"], "case-insensitive");
        assert!(AnalysisSettings::preset(Preset::Default).to_json()["include_names"].is_null());
    }

    #[test]
    fn a_prescan_scope_is_named_and_hashed_but_keeps_the_preset() {
        let mut s = AnalysisSettings::preset(Preset::Default);
        let before = s.settings_hash();
        s.set_prescan_scope(Vec::new());
        assert_eq!(s.settings_hash(), before);
        assert!(s.to_json()["prescan_scope"].is_null());

        s.set_prescan_scope([
            "tests/**".to_string(),
            "docs/**".to_string(),
            "tests/**".to_string(),
        ]);
        assert_eq!(s.prescan_scope, ["docs/**", "tests/**"]);
        assert_eq!(s.matching_preset(), Some(Preset::Default));
        assert_ne!(s.settings_hash(), before);
        assert_eq!(s.to_json()["prescan_scope"][1], "tests/**");
    }

    #[test]
    fn a_compile_database_default_yields_to_an_explicit_setting() {
        let mut implied = SettingsConfig::default();
        implied.default_include_names(IncludeNames::CaseInsensitive);
        assert_eq!(
            AnalysisSettings::resolve(&implied).unwrap().include_names,
            IncludeNames::CaseInsensitive
        );

        let mut explicit = SettingsConfig {
            environment: Some(EnvironmentConfig {
                include_names: Some(IncludeNames::Exact),
                ..Default::default()
            }),
            ..Default::default()
        };
        explicit.default_include_names(IncludeNames::CaseInsensitive);
        assert_eq!(
            AnalysisSettings::resolve(&explicit).unwrap().include_names,
            IncludeNames::Exact
        );
    }

    #[test]
    fn include_names_parse_from_the_manifest_and_overlay() {
        let config: SettingsConfig =
            toml::from_str("[environment]\ninclude_names = \"case-insensitive\"\n").unwrap();
        assert_eq!(
            AnalysisSettings::resolve(&config).unwrap().include_names,
            IncludeNames::CaseInsensitive
        );
        let mut base = config.clone();
        base.overlay(&SettingsConfig {
            environment: Some(EnvironmentConfig {
                include_names: Some(IncludeNames::Exact),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(
            AnalysisSettings::resolve(&base).unwrap().include_names,
            IncludeNames::Exact
        );
        assert!("exact".parse::<IncludeNames>().is_ok());
        assert!("insensitive".parse::<IncludeNames>().is_err());
    }

    #[test]
    fn a_data_model_is_named_and_hashed_with_where_it_came_from() {
        let with = |preset: Preset, model: Option<DataModel>| {
            AnalysisSettings::resolve(&SettingsConfig {
                profile: Some(preset),
                environment: Some(EnvironmentConfig {
                    data_model: model,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap()
        };
        // Strict credits only ISO C's minimums: declaring iso says nothing.
        let strict = AnalysisSettings::preset(Preset::Strict);
        assert_eq!(strict.data_model, DataModel::Iso);
        assert_eq!(strict.data_model_source, DataModelSource::Undeclared);
        let iso = with(Preset::Strict, Some(DataModel::Iso));
        assert_eq!(iso.settings_hash(), strict.settings_hash());
        assert!(iso.to_json()["data_model"].is_null());
        // Default assumes lp64, and says the preset did; a project that
        // declares lp64 reads the same widths under other settings.
        let base = AnalysisSettings::preset(Preset::Default);
        assert_eq!(base.data_model, DataModel::Lp64);
        assert_eq!(base.data_model_source, DataModelSource::Preset);
        assert_eq!(base.to_json()["fact_sources"]["data_model"], "preset");
        assert_eq!(
            base.to_json()["data_model_in_force"],
            serde_json::json!({"model": "lp64", "source": "assumed by the preset"})
        );
        let lp64 = with(Preset::Default, Some(DataModel::Lp64));
        assert_eq!(lp64.facts, base.facts);
        assert_eq!(lp64.matching_preset(), Some(Preset::Default));
        assert_ne!(lp64.settings_hash(), base.settings_hash());
        assert_eq!(lp64.to_json()["data_model"], "lp64");
        assert!(lp64.to_json().get("fact_sources").is_none());
        // A declared iso wins over the assumption.
        let declared_iso = with(Preset::Default, Some(DataModel::Iso));
        assert_eq!(declared_iso.data_model, DataModel::Iso);
        assert_eq!(
            declared_iso.data_model_source,
            DataModelSource::Declared(EditionSource::Config)
        );
        let config: SettingsConfig =
            toml::from_str("[environment]\ndata_model = \"llp64\"\n").unwrap();
        assert_eq!(
            AnalysisSettings::resolve(&config).unwrap().data_model,
            DataModel::Llp64
        );
        let mut set = SettingsConfig::default();
        set.set("data_model=lp64").unwrap();
        assert_eq!(
            AnalysisSettings::resolve(&set).unwrap().data_model,
            DataModel::Lp64
        );
        assert!(set.set("data_model=ilp64").is_err());
        assert!("ilp32".parse::<DataModel>().is_ok());
        assert!("ilp64".parse::<DataModel>().is_err());
    }

    // ---- POSIX and the editions are declared facts -------------------------

    /// `profile` with each `key=value` written as `--set` writes it: in the
    /// command line's layer.
    fn config_with(profile: Preset, set: &[&str]) -> SettingsConfig {
        let mut cli = SettingsConfig::default();
        for kv in set {
            cli.set(kv).unwrap();
        }
        let mut config = SettingsConfig {
            profile: Some(profile),
            ..Default::default()
        };
        config.overlay(&cli);
        config
    }

    fn compile_facts(units: &[(&str, TuFacts)], unit_count: usize) -> CompileFacts {
        CompileFacts {
            root: "/proj".into(),
            per_tu: units.iter().map(|(f, t)| (f.to_string(), *t)).collect(),
            unit_count,
            ..Default::default()
        }
    }

    fn posix(v: PosixVersion) -> TuFacts {
        TuFacts {
            posix_version: Some(v),
            ..Default::default()
        }
    }

    #[test]
    fn only_default_assumes_posix_with_nothing_declared() {
        for (preset, holds) in [
            (Preset::Default, true),
            (Preset::Strict, false),
            (Preset::Pedantic, false),
        ] {
            let s = AnalysisSettings::preset(preset);
            assert_eq!(s.posix_for(None).holds(), holds, "{preset}");
            assert_eq!(s.posix_holds_project(), holds, "{preset}");
            assert_eq!(s.posix_holds("/proj/a.c"), holds, "{preset}");
        }
        // Default assumes POSIX but no edition of it.
        assert_eq!(
            AnalysisSettings::preset(Preset::Default).posix_version,
            None
        );
    }

    #[test]
    fn a_config_declaration_holds_for_every_preset_and_none_withdraws_it() {
        for preset in Preset::ALL {
            let s =
                AnalysisSettings::resolve(&config_with(preset, &["posix_version=2008"])).unwrap();
            assert!(s.posix_holds_project(), "{preset}");
            assert_eq!(
                s.posix_for(None),
                PosixState::Declared(PosixVersion::Posix2008, EditionSource::Cli)
            );
            let none =
                AnalysisSettings::resolve(&config_with(preset, &["posix_version=none"])).unwrap();
            assert!(!none.posix_holds_project(), "{preset}");
        }
    }

    #[test]
    fn a_compile_database_declares_posix_per_unit() {
        let mut config = config_with(Preset::Strict, &[]);
        config.compile_facts = Some(compile_facts(
            &[
                ("/proj/a.c", posix(PosixVersion::Posix2008)),
                ("/proj/b.c", posix(PosixVersion::None)),
            ],
            3,
        ));
        let s = AnalysisSettings::resolve(&config).unwrap();
        assert!(s.posix_holds("/proj/a.c"));
        assert!(!s.posix_holds("/proj/b.c"));
        // c.c states nothing, so strict credits nothing.
        assert!(!s.posix_holds("/proj/c.c"));
        assert_eq!(
            s.posix_for(Some("/proj/a.c")),
            PosixState::Declared(PosixVersion::Posix2008, EditionSource::CompileDb)
        );
        // Not every unit declares it, so a project-wide contract is withheld.
        assert!(!s.posix_holds_project());
        assert!(s.edition_conflicts.is_empty());
    }

    #[test]
    fn a_compile_database_declaring_every_unit_holds_for_the_project() {
        let mut config = config_with(Preset::Pedantic, &[]);
        config.compile_facts = Some(compile_facts(
            &[
                ("/proj/a.c", posix(PosixVersion::Posix2008)),
                ("/proj/b.c", posix(PosixVersion::Posix2001)),
            ],
            2,
        ));
        let s = AnalysisSettings::resolve(&config).unwrap();
        assert!(s.posix_holds_project());
        assert!(s.posix_notice(|_| true).is_none());
    }

    #[test]
    fn the_config_wins_a_conflict_and_the_scan_reports_it() {
        let mut config = config_with(Preset::Strict, &["posix_version=2008", "c_standard=c11"]);
        config.compile_facts = Some(compile_facts(
            &[
                (
                    "/proj/src/a.c",
                    TuFacts {
                        c_standard: Some(CStandard::C99),
                        posix_version: Some(PosixVersion::None),
                        data_model: None,
                    },
                ),
                ("/proj/src/b.c", posix(PosixVersion::Posix2008)),
            ],
            2,
        ));
        let s = AnalysisSettings::resolve(&config).unwrap();
        assert!(s.posix_holds("/proj/src/a.c"));
        let conflicts: Vec<String> = s.edition_conflicts.iter().map(|c| c.to_string()).collect();
        assert_eq!(conflicts.len(), 2, "{conflicts:?}");
        assert!(conflicts
            .iter()
            .any(|c| c.contains("src/a.c: c_standard is c11 in the configuration and c99")));
        assert!(conflicts
            .iter()
            .any(|c| c.contains("posix_version is 2008 in the configuration and none")));
    }

    #[test]
    fn a_data_model_comes_from_the_compile_database_unless_the_config_declares_one() {
        let ilp32 = TuFacts {
            data_model: Some(DataModel::Ilp32),
            ..Default::default()
        };
        let mut config = config_with(Preset::Default, &[]);
        config.compile_facts = Some(compile_facts(
            &[("/proj/a.c", ilp32), ("/proj/b.c", ilp32)],
            2,
        ));
        let s = AnalysisSettings::resolve(&config).unwrap();
        assert_eq!(s.data_model, DataModel::Ilp32);
        assert!(s.data_model_from_compile_db);

        let mut config = config_with(Preset::Default, &["data_model=lp64"]);
        config.compile_facts = Some(compile_facts(&[("/proj/a.c", ilp32)], 1));
        let s = AnalysisSettings::resolve(&config).unwrap();
        assert_eq!(s.data_model, DataModel::Lp64);
        assert_eq!(s.edition_conflicts.len(), 1);

        // Units that disagree declare no project-wide model.
        let lp64 = TuFacts {
            data_model: Some(DataModel::Lp64),
            ..Default::default()
        };
        // Units that disagree declare no project-wide model, so the
        // preset's assumption stands.
        for (preset, model) in [
            (Preset::Default, DataModel::Lp64),
            (Preset::Strict, DataModel::Iso),
        ] {
            let mut config = config_with(preset, &[]);
            config.compile_facts = Some(compile_facts(
                &[("/proj/a.c", ilp32), ("/proj/b.c", lp64)],
                2,
            ));
            assert_eq!(
                AnalysisSettings::resolve(&config).unwrap().data_model,
                model,
                "{preset}"
            );
        }
    }

    #[test]
    fn a_correctly_rounded_sqrt_is_assumed_as_the_data_model_is() {
        let flag = |profile, set: &[&str]| {
            AnalysisSettings::resolve(&config_with(profile, set))
                .unwrap()
                .flag("iec_60559_sqrt")
        };
        assert!(flag(Preset::Default, &[]));
        assert!(!flag(Preset::Strict, &[]));
        assert!(!flag(Preset::Pedantic, &[]));
        for libc in ["libc=glibc", "libc=musl"] {
            assert!(flag(Preset::Strict, &[libc]), "{libc}");
            assert!(flag(Preset::Pedantic, &[libc]), "{libc}");
        }
        assert!(!flag(Preset::Strict, &["libc=newlib"]));
        assert!(flag(Preset::Strict, &["iec_60559_sqrt=true"]));
        assert!(!flag(Preset::Default, &["iec_60559_sqrt=false"]));
        let freestanding = AnalysisSettings::resolve(&SettingsConfig {
            environment: Some(EnvironmentConfig {
                kind: Some(EnvironmentKind::Freestanding),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
        assert!(!freestanding.flag("iec_60559_sqrt"));
        // Taking the value its source derives leaves the settings hash as
        // runs recorded before the option existed carry it.
        assert_eq!(
            AnalysisSettings::resolve(&config_with(Preset::Strict, &["libc=glibc"]))
                .unwrap()
                .settings_hash(),
            AnalysisSettings::resolve(&config_with(
                Preset::Strict,
                &["libc=glibc", "iec_60559_sqrt=true"]
            ))
            .unwrap()
            .settings_hash()
        );
    }

    #[test]
    fn the_default_preset_assumes_lp64_only_on_a_hosted_target() {
        let freestanding = AnalysisSettings::resolve(&SettingsConfig {
            environment: Some(EnvironmentConfig {
                kind: Some(EnvironmentKind::Freestanding),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(freestanding.data_model, DataModel::Iso);
        assert_eq!(freestanding.data_model_source, DataModelSource::Undeclared);
        assert!(freestanding.data_model_notice().is_none());
    }

    #[test]
    fn only_the_pedantic_preset_asks_for_an_undeclared_data_model() {
        let pedantic = AnalysisSettings::preset(Preset::Pedantic);
        assert_eq!(pedantic.data_model, DataModel::Iso);
        let notice = pedantic.data_model_notice().unwrap();
        assert!(notice.contains("data_model"), "{notice}");
        assert_eq!(pedantic.to_json()["data_model_declared"], false);
        for preset in [Preset::Default, Preset::Strict] {
            let s = AnalysisSettings::preset(preset);
            assert!(s.data_model_notice().is_none(), "{preset}");
            assert!(s.to_json().get("data_model_declared").is_none(), "{preset}");
        }
        let mut declared = config_with(Preset::Pedantic, &["data_model=ilp32"]);
        declared.compile_facts = None;
        let declared = AnalysisSettings::resolve(&declared).unwrap();
        assert!(declared.data_model_notice().is_none());
        assert_eq!(declared.data_model, DataModel::Ilp32);
    }

    #[test]
    fn a_written_configuration_does_not_declare_the_assumed_data_model() {
        let text = render_config_settings(&AnalysisSettings::preset(Preset::Default));
        assert!(!text.lines().any(|l| l.starts_with("data_model")), "{text}");
    }

    #[test]
    fn no_build_inputs_keep_every_presets_settings_hash() {
        // A scan that declares nothing and passes no compile database hashes
        // as it did before the facts carried a source.
        // The default preset's assumed data model is the one source named.
        for preset in Preset::ALL {
            let s = AnalysisSettings::preset(preset);
            let json = s.to_json();
            if preset == Preset::Default {
                assert_eq!(
                    json["fact_sources"],
                    serde_json::json!({"data_model": "preset"})
                );
            } else {
                assert!(json.get("fact_sources").is_none(), "{preset}");
            }
            assert!(json.get("compile_db_facts").is_none(), "{preset}");
            assert!(json.get("posix_version").is_none(), "{preset}");
        }
        // An empty compile database changes nothing either.
        let mut config = config_with(Preset::Strict, &[]);
        config.compile_facts = Some(compile_facts(&[], 4));
        assert_eq!(
            AnalysisSettings::resolve(&config).unwrap().settings_hash(),
            AnalysisSettings::preset(Preset::Strict).settings_hash()
        );
    }

    #[test]
    fn each_fact_source_enters_the_settings_hash() {
        let from_cli =
            AnalysisSettings::resolve(&config_with(Preset::Strict, &["posix_version=2008"]))
                .unwrap();
        let mut file_config = SettingsConfig {
            profile: Some(Preset::Strict),
            environment: Some(EnvironmentConfig {
                posix_version: Some(PosixVersion::Posix2008),
                ..Default::default()
            }),
            ..Default::default()
        };
        let from_file = AnalysisSettings::resolve(&file_config).unwrap();
        assert_eq!(from_cli.to_json()["fact_sources"]["posix_version"], "cli");
        assert_eq!(
            from_file.to_json()["fact_sources"]["posix_version"],
            "config"
        );
        assert_ne!(from_cli.settings_hash(), from_file.settings_hash());

        file_config.environment = None;
        file_config.compile_facts = Some(compile_facts(
            &[("/proj/a.c", posix(PosixVersion::Posix2008))],
            1,
        ));
        let from_db = AnalysisSettings::resolve(&file_config).unwrap();
        assert_eq!(
            from_db.to_json()["compile_db_facts"]["a.c"]["posix_version"],
            "2008"
        );
        assert_ne!(
            from_db.settings_hash(),
            AnalysisSettings::preset(Preset::Strict).settings_hash()
        );
    }

    #[test]
    fn the_same_declarations_on_two_machines_hash_alike() {
        let at = |root: &str| {
            let mut config = config_with(Preset::Strict, &[]);
            config.compile_facts = Some(CompileFacts {
                root: root.into(),
                per_tu: [(format!("{root}/a.c"), posix(PosixVersion::Posix2008))]
                    .into_iter()
                    .collect(),
                unit_count: 1,
                ..Default::default()
            });
            AnalysisSettings::resolve(&config).unwrap().settings_hash()
        };
        assert_eq!(at("/home/x/proj"), at("/srv/y/proj"));
    }

    #[test]
    fn the_notice_names_the_key_and_the_rules_that_wait_on_it() {
        assert!(AnalysisSettings::preset(Preset::Default)
            .posix_notice(|_| true)
            .is_none());
        let strict = AnalysisSettings::preset(Preset::Strict);
        let text = strict
            .posix_notice(|r| r == "FIO19-C" || r == "MSC05-C")
            .unwrap();
        assert!(text.contains("posix_version"), "{text}");
        assert!(text.contains("FIO19-C, MSC05-C"), "{text}");
        assert!(!text.contains("CON37-C"), "{text}");
        let declared =
            AnalysisSettings::resolve(&config_with(Preset::Pedantic, &["posix_version=2017"]))
                .unwrap();
        assert!(declared.posix_notice(|_| true).is_none());
    }

    #[test]
    fn write_config_does_not_turn_a_compile_database_model_into_the_projects() {
        let ilp32 = TuFacts {
            data_model: Some(DataModel::Ilp32),
            ..Default::default()
        };
        let mut config = config_with(Preset::Default, &[]);
        config.compile_facts = Some(compile_facts(&[("/proj/a.c", ilp32)], 1));
        let s = AnalysisSettings::resolve(&config).unwrap();
        assert_eq!(s.data_model, DataModel::Ilp32);
        let text = render_config_settings(&s);
        assert!(!text.contains("\ndata_model ="), "{text}");
        assert_eq!(
            text,
            render_config_settings(&AnalysisSettings::preset(Preset::Default))
        );
    }

    #[test]
    fn set_declares_the_library_like_the_libc_flag() {
        let mut config = SettingsConfig::default();
        config.set("libc=iso-posix").unwrap();
        assert!(config.set("libc=bionic").is_err());
        let s = AnalysisSettings::resolve(&config).unwrap();
        assert_eq!(s.libc, Some(Libc::IsoPosix));
        assert!(s.libc_declared);
    }

    #[test]
    fn many_conflicts_are_summarized_and_unrecognized_declarations_reported() {
        let units: Vec<(String, TuFacts)> = (0..10)
            .map(|i| (format!("/proj/u{i}.c"), posix(PosixVersion::None)))
            .collect();
        let refs: Vec<(&str, TuFacts)> = units.iter().map(|(f, t)| (f.as_str(), *t)).collect();
        let mut config = config_with(Preset::Strict, &["posix_version=2008"]);
        let mut facts = compile_facts(&refs, 10);
        facts.unrecognized = vec!["/proj/u1.c: -std=c2y".into()];
        config.compile_facts = Some(facts);
        let s = AnalysisSettings::resolve(&config).unwrap();
        assert_eq!(s.edition_conflicts.len(), 10);
        let warnings = s.edition_warnings();
        assert_eq!(warnings.len(), 1 + 3 + 1, "{warnings:?}");
        assert!(warnings[0].contains("-std=c2y"), "{warnings:?}");
        assert!(warnings[4].contains("and 7 more units"), "{warnings:?}");
    }

    #[test]
    fn pre2001_posix_is_declared_posix() {
        let mut config = config_with(Preset::Strict, &[]);
        config.compile_facts = Some(compile_facts(
            &[("/proj/a.c", posix(PosixVersion::Pre2001))],
            1,
        ));
        let s = AnalysisSettings::resolve(&config).unwrap();
        assert!(s.posix_holds("/proj/a.c"));
        assert!(s.posix_holds_project());
        assert_eq!(
            config_with(Preset::Strict, &["posix_version=pre2001"])
                .environment
                .unwrap()
                .posix_version,
            Some(PosixVersion::Pre2001)
        );
    }

    /// A rule that reads a policy option whose value differs between default
    /// and strict reads the rule differently under them, so its preset block
    /// must say so and name the option. The table is reviewed prose; this
    /// ties it to the code for every direct reader.
    #[test]
    fn a_rule_reading_a_differing_policy_option_says_so_in_its_preset_block() {
        let differing: Vec<&str> = OPTIONS
            .iter()
            .filter(|o| {
                matches!(
                    o.source,
                    Source::Policy { default, strict, .. } if default != strict
                )
            })
            .map(|o| o.name)
            .collect();
        assert!(!differing.is_empty());
        let mut checked = 0;
        for entry in walkdir::WalkDir::new("src/rules/cert_c")
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "rs"))
        {
            let source = std::fs::read_to_string(entry.path()).unwrap();
            let Some(dir) = entry.path().parent() else {
                continue;
            };
            let Some(rule) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let toml = dir.join(format!("{rule}.toml"));
            let Ok(text) = std::fs::read_to_string(&toml) else {
                continue;
            };
            for name in &differing {
                if !source.contains(&format!("flag(\"{name}\")")) {
                    continue;
                }
                let block = crate::preset_table::parse(&text)
                    .unwrap()
                    .unwrap_or_else(|| panic!("{rule} has no [presets] block"));
                checked += 1;
                if block.code_lags.is_some() {
                    continue;
                }
                assert_ne!(
                    block.default, block.strict,
                    "{rule} reads {name}, whose default and strict values differ, \
                     but its preset block reads it the same under both"
                );
                assert!(
                    block.options.iter().any(|o| o == name),
                    "{rule} reads {name} but its preset block's options omit it"
                );
            }
        }
        assert!(checked >= 4, "found only {checked} direct readers");
    }
}
