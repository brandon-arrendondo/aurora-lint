#![allow(clippy::only_used_in_recursion)]
#![allow(clippy::needless_borrow)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::collapsible_if)]

// The CLI is a thin wrapper over the `aurora_lint` library crate. Declaring
// the modules here again (`mod rules;` etc.) would compile the whole engine a
// second time, and `cargo test` would build and run every test twice.
#[cfg(feature = "tui")]
use aurora_lint::ui;
use aurora_lint::{analyze, export, files, manifest, progress, settings};

use anyhow::Context;
use aurora_lint::prelude::*;
use clap::{Arg, Command};
use manifest::Severity;
use settings::{AnalysisSettings, SettingsConfig};

use analyze::{analyze_project, handle_generate_suppression};
use export::export_all_violations;
use files::ProjectSource;
use progress::CLIProgressReporter;
#[cfg(feature = "tui")]
use ui::TerminalUI;

use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Embedded at compile time so `aurora-lint` works when installed outside the repo
/// checkout (e.g. via `cargo install`), where `rules_templates/rules-all.toml`
/// doesn't exist on disk relative to the binary.
const DEFAULT_MANIFEST_TOML: &str = include_str!("../rules_templates/rules-all.toml");

fn load_manifest(manifest_path: Option<&String>) -> Result<RuleManifest> {
    match manifest_path {
        Some(path) => RuleManifest::load(path),
        None => RuleManifest::from_toml_str(DEFAULT_MANIFEST_TOML)
            .context("Failed to parse built-in default manifest"),
    }
}

/// Which files the scan leaves out: the command line's `--exclude-all`,
/// `--report-exclude` and `--prescan-exclude`, plus the manifest's `[scope]`.
/// The deprecated `--exclude` keeps the meaning it always had, which is
/// `--report-exclude`'s, so no existing command line changes its findings.
fn scan_scope(matches: &clap::ArgMatches, manifest: &RuleManifest) -> analyze::ScanScope {
    let cli = |id: &str| -> Vec<String> {
        matches
            .get_many::<String>(id)
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    };
    let deprecated = cli("exclude");
    if !deprecated.is_empty() {
        eprintln!(
            "Warning: --exclude is deprecated; it means --report-exclude (no findings, still \
             read for cross-file facts). Use --report-exclude, or --exclude-all to leave files \
             out of everything."
        );
    }
    let with = |mut globs: Vec<String>, from_manifest: &[String]| {
        globs.extend(from_manifest.iter().cloned());
        globs
    };
    analyze::ScanScope {
        exclude_all: with(cli("exclude_all"), &manifest.scope.exclude_all),
        report_exclude: with(
            [deprecated, cli("report_exclude")].concat(),
            &manifest.scope.report_exclude,
        ),
        prescan_exclude: with(cli("prescan_exclude"), &manifest.scope.prescan_exclude),
    }
}

/// The settings the command line states, to layer over the manifest's, and
/// one message per flag that does not parse. Every flag is read even after a
/// bad one, so `--check-config` can name each problem.
fn parse_settings_from_cli(matches: &clap::ArgMatches) -> (SettingsConfig, Vec<String>) {
    let parse = |id: &str| matches.get_one::<String>(id).map(String::as_str);
    let mut problems: Vec<String> = Vec::new();
    let mut config = SettingsConfig::default();
    let mut note = |what: &str, e: String| problems.push(format!("{what}: {e}"));
    if let Some(value) = parse("profile") {
        match value.parse() {
            Ok(p) => config.profile = Some(p),
            Err(e) => note("--profile", e),
        }
    }
    if let Some(value) = parse("policy") {
        match value.parse() {
            Ok(level) => config.policy.get_or_insert_with(Default::default).level = Some(level),
            Err(e) => note("--policy", e),
        }
    }
    if let Some(value) = parse("environment") {
        match value.parse() {
            Ok(kind) => config.environment.get_or_insert_with(Default::default).kind = Some(kind),
            Err(e) => note("--environment", e),
        }
    }
    if let Some(value) = parse("libc") {
        match value.parse() {
            Ok(libc) => config.environment.get_or_insert_with(Default::default).libc = Some(libc),
            Err(e) => note("--libc", e),
        }
    }
    if let Some(value) = parse("include_names") {
        match value.parse() {
            Ok(names) => {
                config
                    .environment
                    .get_or_insert_with(Default::default)
                    .include_names = Some(names)
            }
            Err(e) => note("--include-names", e),
        }
    }
    if let Some(value) = parse("data_model") {
        match value.parse() {
            Ok(model) => {
                config
                    .environment
                    .get_or_insert_with(Default::default)
                    .data_model = Some(model)
            }
            Err(e) => note("--data-model", e),
        }
    }
    for assignment in matches.get_many::<String>("set").into_iter().flatten() {
        if let Err(e) = config.set(assignment) {
            note("--set", format!("{e:#}"));
        }
    }
    for value in matches
        .get_many::<String>("allocator")
        .into_iter()
        .flatten()
    {
        match settings::memory::parse_allocator_flag(value) {
            Ok((name, contract)) => {
                config
                    .environment
                    .get_or_insert_with(Default::default)
                    .allocators
                    .insert(name, contract);
            }
            Err(e) => note("--allocator", format!("{e:#}")),
        }
    }
    for value in matches
        .get_many::<String>("deallocator")
        .into_iter()
        .flatten()
    {
        match settings::memory::parse_deallocator_flag(value) {
            Ok((name, arg)) => {
                config
                    .environment
                    .get_or_insert_with(Default::default)
                    .deallocators
                    .insert(name, arg);
            }
            Err(e) => note("--deallocator", format!("{e:#}")),
        }
    }
    (config, problems)
}

/// The settings the command line states, refused when any flag does not parse.
fn settings_from_cli(matches: &clap::ArgMatches) -> Result<SettingsConfig> {
    let (config, problems) = parse_settings_from_cli(matches);
    if problems.is_empty() {
        Ok(config)
    } else {
        anyhow::bail!("{}", problems.join("\n"))
    }
}

/// Whether the manifest enables `rule_id`.
fn rule_enabled(manifest: &RuleManifest, rule_id: &str) -> bool {
    manifest.get_rule(rule_id).is_some_and(|c| c.enabled)
}

/// The shipped rules `manifest` disables, each with its `disabled_reason`.
/// A disabled block for a rule with no code is left out: it is tracked but
/// not implemented, and enabling it would run nothing.
fn disabled_rules(
    manifest: &RuleManifest,
    registry: &aurora_lint::rules::RuleRegistry,
) -> Vec<manifest::DisabledRule> {
    manifest.disabled_rules(|id| registry.get_rule(id).is_some())
}

/// The `--policy` choices under which `rule_id` runs, for a warning that the
/// policy in force declines it.
fn policies_running(rule_id: &str) -> Vec<String> {
    let row = settings::PRESET_TABLE.iter().find(|r| r.rule == rule_id);
    settings::Policy::ALL
        .into_iter()
        .filter(|p| row.is_none_or(|r| !r.declined_under(*p)))
        .map(|p| format!("--policy {p}"))
        .collect()
}

/// The manifest's settings with the command line's layered over them, before
/// anything is resolved. A scan resolves these; `--detect-relevance` writes
/// them out, so the manifest it generates scans the way this run would have.
fn layered_settings(manifest: &RuleManifest, cli: &SettingsConfig) -> SettingsConfig {
    let mut config = if cli.profile.is_some() {
        manifest.settings_config().project_facts()
    } else {
        manifest.settings_config()
    };
    config.overlay(cli);
    config
}

/// The long names of the settings flags this run was given, in the order the
/// help lists them.
fn settings_flags_given(matches: &clap::ArgMatches) -> Vec<String> {
    [
        ("profile", "--profile"),
        ("policy", "--policy"),
        ("environment", "--environment"),
        ("libc", "--libc"),
        ("include_names", "--include-names"),
        ("data_model", "--data-model"),
        ("set", "--set"),
        ("allocator", "--allocator"),
        ("deallocator", "--deallocator"),
    ]
    .into_iter()
    .filter(|(id, _)| matches.contains_id(id))
    .map(|(_, flag)| flag.to_string())
    .collect()
}

/// The manifest's settings with the command line's layered over them.
///
/// A `--profile` on the command line restarts from that preset: the
/// manifest's own axis settings and overrides would otherwise silently
/// survive a request for the strict preset. The manifest's declared
/// allocators and deallocators are facts about the project, not a policy
/// choice, and survive it (`SettingsConfig::project_facts`).
///
/// A compile database written for cl (`msvc_db`) declares a toolchain that
/// matches `#include` names case-insensitively; an explicit `include_names`
/// in either layer still wins.
fn resolve_settings(
    manifest: &RuleManifest,
    cli: &SettingsConfig,
    compile_db: Option<&analyze::compile_commands::CompileDb>,
) -> Result<AnalysisSettings> {
    let mut config = layered_settings(manifest, cli);
    if compile_db.is_some_and(|db| db.msvc) {
        config.default_include_names(settings::IncludeNames::CaseInsensitive);
    }
    config.compile_facts = compile_db.map(|db| db.facts());
    AnalysisSettings::resolve(&config).context("invalid policy/environment settings")
}

fn main() {
    // rayon's global pool runs the cross-file prescan and the macro-gap
    // audit, whose walks recurse once per AST nesting level; with the 2 MiB
    // default stack a deeply nested file aborted any multi-file scan. Give it
    // the scan pool's stack, before anything can start the pool.
    if let Err(e) = rayon::ThreadPoolBuilder::new()
        .stack_size(analyze::WORKER_STACK_BYTES)
        .build_global()
    {
        eprintln!(
            "Warning: rayon's global thread pool was already started ({e}); \
             deeply nested sources may overflow its default stack"
        );
    }
    // The main thread's 8 MiB is less than the pools get, and a single-file
    // or `--jobs 1` scan runs its prescan and rules on whichever thread
    // calls `run`, so run it on a thread with the pools' stack.
    let result = std::thread::Builder::new()
        .name("scan".into())
        .stack_size(analyze::WORKER_STACK_BYTES)
        .spawn(run)
        .expect("failed to start the scan thread")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    match result {
        Ok(exit_code) => std::process::exit(exit_code),
        Err(e) => {
            eprintln!("Error: {:#}", e);
            std::process::exit(2);
        }
    }
}

fn run() -> Result<i32> {
    let matches = Command::new("aurora-lint")
        .about("aurora-lint - a fast CERT C static analyzer")
        .version(env!("AURORA_LINT_VERSION"))
        .arg(
            Arg::new("path")
                .help("Path to the file, directory, or git repository to analyze")
                .value_name("PATH")
                .default_value(".")
                .index(1),
        )
        .arg(
            Arg::new("manifest")
                .long("manifest")
                .short('m')
                .help("Path to the rules manifest file (defaults to the built-in manifest)")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("interactive")
                .long("interactive")
                .short('i')
                .help("Run in interactive terminal UI mode (requires building with `--features tui`)")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("export")
                .long("export")
                .short('e')
                .help("Export violations to file: .sarif (SARIF 2.1.0) or .json")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("allow_empty")
                .long("allow-empty")
                .help("Accept a scan that selects no files: exit 0 instead of 3. Without it, a path with no .c or .h files in it, or with all of them excluded, is an incomplete scan rather than a clean one. A --diff scan where no C file changed needs no flag")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("generate_suppression")
                .long("generate-suppression")
                .help("Generate suppression comment for a specific file:line:rule")
                .value_name("FILE:LINE:RULE")
                .conflicts_with("interactive")
                .conflicts_with("export"),
        )
        .arg(
            Arg::new("directories")
                .long("directories")
                .short('d')
                .help("Additional directories to pre-scan for function definitions (cross-file context)")
                .value_name("DIR")
                .action(clap::ArgAction::Append),
        )
        .arg(
            Arg::new("include_paths")
                .long("include-path")
                .short('I')
                .help("Include search paths for resolving #include directives (like compiler -I flag)")
                .value_name("DIR")
                .action(clap::ArgAction::Append),
        )
        .arg(
            Arg::new("generated_includes")
                .long("generated-include")
                .help("Declare DIR a build tree whose headers the build generated for one configuration (repeatable). Their declarations, macro values and function bodies are applied only to the .c files that configuration compiles, as the compile database names them; every other file is analysed as if those headers were missing. Headers are still found through -I or the database; a database's own build-tree include directories outside the scanned tree are recognised without this flag")
                .value_name("DIR")
                .action(clap::ArgAction::Append),
        )
        .arg(
            Arg::new("compile_commands")
                .long("compile-commands")
                .help("Read include search paths, -D macros and the build's declared macro state from a compile_commands.json (optional; improves cross-file macro/header coverage, and resolves a name defined in several #if arms to the one this build compiles). Never suppresses findings by configuration")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("system_includes")
                .long("system-includes")
                .help("Also search the compiler's own built-in system header directories, found by asking it (cc -E -Wp,-v -). Off by default: it spawns a compiler. Works with or without --compile-commands, which can never contain these paths")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("report_headers")
                .long("report-headers")
                .help("Write what #include resolution could and could not see to FILE as JSON: the header search path, every #include that resolved to no file (includer, line, whether in a never-compiled arm or named only by a system header), every header read from outside the project with its SHA-256, and every input refused with its cause, so two hosts' reports diff to the cause of a header-driven difference. Never changes a finding")
                .value_name("JSON_FILE"),
        )
        .arg(
            Arg::new("report_macro_gaps")
                .long("report-macro-gaps")
                .help("After the scan, report where the macro-expansion engine was blind: macro definitions it skipped (variadic, #/##, platform-dead, ambiguous or conflicting), #includes it could not resolve, and calls it could not expand or attribute. Prints a summary to stdout; --report-macro-gaps=FILE also writes every row as JSON. Never changes a finding")
                .value_name("JSON_FILE")
                .num_args(0..=1)
                .default_missing_value("")
                .require_equals(true),
        )
        .arg(
            Arg::new("exclude_all")
                .long("exclude-all")
                .help("Leave files matching this path glob out of everything: not scanned, not reported, and not read for cross-file facts (repeatable, e.g. --exclude-all '**/onelua.c' --exclude-all 'testes/**')")
                .value_name("GLOB")
                .action(clap::ArgAction::Append),
        )
        .arg(
            Arg::new("report_deallocator_candidates")
                .long("report-deallocator-candidates")
                .help("After the scan, list callees worth declaring as deallocators: each is shaped like one by name (*_free, destroy_*, ...), nothing in the scan shows it freeing anything, and an allocation handed to it was reported leaked by MEM31-C. Declare the real ones under [environment.deallocators] or with --deallocator. Prints a summary to stdout; --report-deallocator-candidates=FILE also writes every row as JSON. Never changes a finding")
                .value_name("JSON_FILE")
                .num_args(0..=1)
                .default_missing_value("")
                .require_equals(true),
        )
        .arg(
            Arg::new("exclude")
                .long("exclude")
                .help("Deprecated: same as --report-exclude. Use --report-exclude, or --exclude-all to leave files out of everything (repeatable)")
                .value_name("GLOB")
                .action(clap::ArgAction::Append),
        )
        .arg(
            Arg::new("report_exclude")
                .long("report-exclude")
                .help("Report nothing in files matching this path glob, but still read them for cross-file facts: vendored code the product links (repeatable)")
                .value_name("GLOB")
                .action(clap::ArgAction::Append),
        )
        .arg(
            Arg::new("prescan_exclude")
                .long("prescan-exclude")
                .help("Scan and report files matching this path glob, but do not read them for cross-file facts: stubs and alternate-platform files that do not link into the product (repeatable)")
                .value_name("GLOB")
                .action(clap::ArgAction::Append),
        )
        .arg(
            Arg::new("fail_on_violation")
                .long("fail-on-violation")
                .help("Exit with code 1 if any violations are found")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("fail_on_severity")
                .long("fail-on-severity")
                .help("Exit with code 1 if any violation meets or exceeds this severity")
                .value_name("LEVEL")
                .value_parser(["Low", "Medium", "High", "Critical"]),
        )
        .arg(
            Arg::new("min_severity")
                .long("min-severity")
                .help("Only report violations at or above this severity")
                .value_name("LEVEL")
                .value_parser(["Low", "Medium", "High", "Critical"]),
        )
        .arg(
            Arg::new("rules")
                .long("rules")
                .help("Only report violations from these rules (comma-separated)")
                .value_name("RULE1,RULE2,..."),
        )
        .arg(
            Arg::new("diff")
                .long("diff")
                .help("Only analyze C files with uncommitted changes, staged or not, and untracked ones (git status). PATH must be the root of a git repository. A CI checkout has no uncommitted changes: use --diff-base there")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("diff_base")
                .long("diff-base")
                .help("Only analyze C files changed between the merge base of REF and HEAD, plus those --diff alone finds; implies --diff. For a pull-request job, e.g. --diff-base origin/main. The checkout needs REF and the history back to the merge base (a shallow clone needs fetch-depth: 0)")
                .value_name("REF"),
        )
        .arg(
            Arg::new("suppress_file")
                .long("suppress-file")
                .help("Path to suppress.toml file (auto-detected in project root as suppress.toml, then the legacy .aurora-lint-suppress.toml / .sqc-suppress.toml, if not specified)")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("verbose")
                .long("verbose")
                .short('v')
                .help("Increase output verbosity (-v: per-rule scanning progress)")
                .action(clap::ArgAction::Count),
        )
        .arg(
            Arg::new("save_prescan")
                .long("save-prescan")
                .help("Save prescan context to a binary cache file (for CI/CD caching)")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("load_prescan")
                .long("load-prescan")
                .help("Load prescan context from cache instead of scanning -d directories")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("rule_step_limit")
                .long("rule-step-limit")
                .help(
                    "Steps one rule's check of one file (or one file's analysis) may take \
                     before it is stopped and reported, exit 3 (0 = no limit). Deterministic; \
                     see docs/error-handling.rst",
                )
                .value_name("N")
                .default_value(analyze::containment::DEFAULT_STEP_LIMIT_ARG)
                .value_parser(clap::value_parser!(u64)),
        )
        .arg(
            Arg::new("rule_time_limit")
                .long("rule-time-limit")
                .help(
                    "Seconds one rule's check of one file (or one file's analysis) may run \
                     before it is stopped and reported, exit 3 (0 = no limit). The last \
                     resort against a hang; see docs/error-handling.rst",
                )
                .value_name("SECS")
                .default_value(analyze::containment::DEFAULT_TIME_LIMIT_ARG)
                .value_parser(clap::value_parser!(u64)),
        )
        .arg(
            Arg::new("max_file_size")
                .long("max-file-size")
                .help(
                    "Skip, and report (exit 3), any input file larger than this many MiB \
                     instead of parsing it (0 = no limit). See docs/error-handling.rst",
                )
                .value_name("MIB")
                .default_value(analyze::input_guard::DEFAULT_MAX_FILE_MIB_ARG)
                .value_parser(clap::value_parser!(u64)),
        )
        .arg(
            Arg::new("max_nesting_depth")
                .long("max-nesting-depth")
                .help(
                    "Skip, and report (exit 3), any input file whose syntax tree nests deeper \
                     than this many levels, which the analyses cannot walk without risking a \
                     stack overflow (0 = no limit). See docs/error-handling.rst",
                )
                .value_name("LEVELS")
                .default_value(analyze::input_guard::DEFAULT_MAX_NESTING_DEPTH_ARG)
                .value_parser(clap::value_parser!(usize)),
        )
        .arg(
            Arg::new("max_parse_steps_per_kib")
                .long("max-parse-steps-per-kib")
                .help(
                    "Skip, and report (exit 3), any input file whose parse takes more than \
                     2000 steps plus this many per KiB, as the parser's error recovery can on \
                     some malformed input (0 = no limit). See docs/error-handling.rst",
                )
                .value_name("STEPS")
                .default_value(analyze::input_guard::DEFAULT_PARSE_STEPS_PER_KIB_ARG)
                .value_parser(clap::value_parser!(u64)),
        )
        .arg(
            Arg::new("jobs")
                .long("jobs")
                .short('j')
                .help("Number of parallel analysis threads (0 = auto-detect, 1 = sequential)")
                .value_name("N")
                .default_value("0")
                .value_parser(clap::value_parser!(usize)),
        )
        .arg(
            Arg::new("profile")
                .long("profile")
                .help("Preset for both settings axes: default (default policy, hosted, assuming the LP64 data model unless one is declared), strict (strict policy, hosted, crediting only the integer widths ISO C guarantees unless a data model is declared) or pedantic (pedantic policy, hosted, trusting only a declared --libc and data model). Overrides the manifest's `profile`")
                .value_name("PRESET")
                .value_parser(["default", "strict", "pedantic"]),
        )
        .arg(
            Arg::new("policy")
                .long("policy")
                .help("Policy axis: which findings are reported (overrides the preset)")
                .value_name("POLICY")
                .value_parser(["default", "strict", "pedantic"]),
        )
        .arg(
            Arg::new("environment")
                .long("environment")
                .help("Environment axis: the implementation the code runs under (overrides the preset). Declared, never inferred from the scanning host")
                .value_name("KIND")
                .value_parser(["hosted", "freestanding"]),
        )
        .arg(
            Arg::new("libc")
                .long("libc")
                .help("C library model whose documented contracts are trusted")
                .value_name("MODEL")
                .value_parser(["iso-posix", "glibc", "musl", "newlib", "newlib-nano", "picolibc", "custom"]),
        )
        .arg(
            Arg::new("include_names")
                .long("include-names")
                .help("How #include names match files: exact, or case-insensitive as cl does on Windows. Default: case-insensitive with an MSVC --compile-commands database, exact otherwise; never taken from the scanning host")
                .value_name("MODE")
                .value_parser(["exact", "case-insensitive"]),
        )
        .arg(
            Arg::new("data_model")
                .long("data-model")
                .help("The data model: the bundle of integer facts the code is built for: iso (loads nothing, so only the widths ISO C guarantees are credited and limit macros such as INT_MAX are unknown), ilp32, lp64 or llp64; undeclared, the default preset assumes lp64 on a hosted target and strict and pedantic take iso; override one fact with --set int_bits=16 (also char_bits, short_bits, long_bits, long_long_bits, pointer_bits, wchar_t_bits, char_signed, float_bytes, double_bytes, long_double_bytes, time_t_bytes, off_t_bytes)")
                .value_name("MODEL")
                .value_parser(["iso", "ilp32", "lp64", "llp64"]),
        )
        .arg(
            Arg::new("allocator")
                .long("allocator")
                .help("Declare a function the scan cannot see into as an allocator following the named standard allocator's contract (malloc, calloc, realloc, aligned_alloc, strdup, strndup; default malloc). Repeatable; same as [environment.allocators] in the manifest")
                .value_name("NAME[=CONTRACT]")
                .action(clap::ArgAction::Append),
        )
        .arg(
            Arg::new("deallocator")
                .long("deallocator")
                .help("Declare a function the scan cannot see into as freeing its ARG-th argument (default 1). Repeatable; same as [environment.deallocators] in the manifest")
                .value_name("NAME[=ARG]")
                .action(clap::ArgAction::Append),
        )
        .arg(
            Arg::new("set")
                .long("set")
                .help("Override one named option (repeatable); see --list-options")
                .value_name("NAME=VALUE")
                .action(clap::ArgAction::Append),
        )
        .arg(
            Arg::new("check_config")
                .long("check-config")
                .action(clap::ArgAction::SetTrue)
                .help(
                    "Resolve the settings from the manifest and the command line exactly as a \
                     scan would, validate them, and exit: 0 when valid, printing \
                     `configuration ok`, the data model in force and where it came from, and \
                     one line per enabled rule the policy declines; nonzero with one error per \
                     problem otherwise. Warnings go to stderr. Scans no files",
                ),
        )
        .arg(
            Arg::new("write_config")
                .long("write-config")
                .help(
                    "Write a complete, commented configuration file for the current settings \
                     (the manifest, --data-model and --set applied) and exit: every key with a \
                     one-line description, a key at its default commented out. Refuses to \
                     overwrite FILE unless --overwrite is given; '-' writes to stdout",
                )
                .value_name("FILE"),
        )
        .arg(
            Arg::new("overwrite")
                .long("overwrite")
                .help("With --write-config: replace FILE if it exists")
                .action(clap::ArgAction::SetTrue)
                .requires("write_config"),
        )
        .arg(
            Arg::new("list_options")
                .long("list-options")
                .help("List every policy and environment option with its value under each preset and the current settings, then exit")
                .value_name("FORMAT")
                .num_args(0..=1)
                .default_missing_value("text")
                .value_parser(["text", "json", "rst"]),
        )
        .arg(
            Arg::new("list_rules")
                .long("list-rules")
                .help("List every rule the tool ships and whether the configuration enables it, then the rules it no longer ships and why, then exit")
                .value_name("FORMAT")
                .num_args(0..=1)
                .default_missing_value("text")
                .value_parser(["text", "json"]),
        )
        .arg(
            Arg::new("detect_relevance")
                .long("detect-relevance")
                .help("Detect categorically-inapplicable rule classes (CON*/WIN*) in PATH and -d directories, then write a relevance-gated manifest with --write-manifest. Does not run an analysis.")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("write_manifest")
                .long("write-manifest")
                .help("With --detect-relevance: write the generated manifest here (requires --detect-relevance)")
                .value_name("FILE")
                .requires("detect_relevance"),
        )
        .get_matches();

    let path = matches.get_one::<String>("path").unwrap();
    let manifest_path = matches.get_one::<String>("manifest");
    let interactive = matches.get_flag("interactive");
    let export_file = matches.get_one::<String>("export");
    let generate_suppression = matches.get_one::<String>("generate_suppression");
    let directories: Vec<String> = matches
        .get_many::<String>("directories")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    let mut include_paths: Vec<String> = matches
        .get_many::<String>("include_paths")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    let generated_includes: Vec<String> = matches
        .get_many::<String>("generated_includes")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    // A compile database contributes its build's search paths *after* any
    // explicit -I, so a hand-passed path keeps priority in the search order.
    let compile_db = match matches.get_one::<String>("compile_commands") {
        Some(db_path) => {
            let db = analyze::compile_commands::CompileDb::load(std::path::Path::new(db_path))?;
            eprintln!(
                "Loaded compile database: {} {}, {} include paths, {} macro definitions ({})",
                db.entry_count,
                if db.entry_count == 1 {
                    "entry"
                } else {
                    "entries"
                },
                db.include_paths.len(),
                db.defines.len(),
                db_path,
            );
            if !db.forced_includes.is_empty() {
                eprintln!(
                    "  plus {} forced include(s) (/FI), resolved before the headers sources include",
                    db.forced_includes.len(),
                );
            }
            // A compile database stores absolute paths from the machine that
            // built the project. If it was generated elsewhere, those paths are
            // not here, and resolve_includes would silently skip every header
            // rather than fail — an expensive no-op that still looks like it
            // worked. Say so loudly instead.
            let missing = db.missing_include_paths();
            if !missing.is_empty() {
                eprintln!(
                    "Warning: {} of {} compile-database include paths do not exist on this \
                     machine (e.g. {}). If this database was generated on another host or in a \
                     container, its paths need remapping — header resolution will silently skip \
                     them.",
                    missing.len(),
                    db.include_paths.len(),
                    missing[0],
                );
            }
            for p in &db.include_paths {
                if !include_paths.contains(p) {
                    include_paths.push(p.clone());
                }
            }
            Some(db)
        }
        None => None,
    };
    // The compiler's built-in directories go last: they are the lowest-priority
    // half of a real compiler's search order, and anything the user or the
    // build named explicitly should still win.
    if matches.get_flag("system_includes") {
        // A compile database records which compiler built each file, which is
        // the right one to ask. Without one there is nothing to go on but the
        // platform default.
        let compilers: Vec<String> = match &compile_db {
            Some(db) if !db.compilers.is_empty() => db.compilers.clone(),
            _ => vec![analyze::system_includes::DEFAULT_COMPILER.to_string()],
        };
        let sys = analyze::system_includes::query(&compilers);
        let mut added = 0usize;
        for p in &sys.paths {
            if !include_paths.contains(p) {
                include_paths.push(p.clone());
                added += 1;
            }
        }
        eprintln!(
            "System include directories: {} from {} ({})",
            added,
            if sys.queried.len() == 1 {
                "compiler".to_string()
            } else {
                format!("{} compilers", sys.queried.len())
            },
            if sys.queried.is_empty() {
                "none answered".to_string()
            } else {
                sys.queried.join(", ")
            },
        );
        // A compiler that could not be asked is reported rather than swallowed:
        // otherwise a cross-compiler missing from the analysis host looks
        // identical to one that genuinely has no system directories.
        for (compiler, reason) in &sys.failed {
            eprintln!("Warning: could not query '{compiler}' for its system include directories ({reason}); its built-in headers stay out of reach.");
        }
    }
    // Some(path) when the flag was given; the path is empty for the bare
    // flag (summary only) and a file name when the user wants the JSON too.
    let report_macro_gaps: Option<String> = matches.get_one::<String>("report_macro_gaps").cloned();
    let report_headers: Option<String> = matches.get_one::<String>("report_headers").cloned();
    let report_deallocator_candidates: Option<String> = matches
        .get_one::<String>("report_deallocator_candidates")
        .cloned();
    if report_deallocator_candidates.is_some() {
        analyze::deallocator_candidates::enable();
    }
    let fail_on_violation = matches.get_flag("fail_on_violation");
    let fail_on_severity: Option<Severity> = matches
        .get_one::<String>("fail_on_severity")
        .map(|s| s.parse().expect("clap validated severity"));
    let min_severity: Option<Severity> = matches
        .get_one::<String>("min_severity")
        .map(|s| s.parse().expect("clap validated severity"));
    let rule_filter: Option<HashSet<String>> = matches
        .get_one::<String>("rules")
        .map(|s| s.split(',').map(|r| r.trim().to_string()).collect());
    let diff_base = matches.get_one::<String>("diff_base");
    let diff_only = matches.get_flag("diff") || diff_base.is_some();
    let suppress_file = matches.get_one::<String>("suppress_file");
    let verbosity = matches.get_count("verbose");
    let save_prescan = matches.get_one::<String>("save_prescan");
    let load_prescan = matches.get_one::<String>("load_prescan");
    let jobs = *matches.get_one::<usize>("jobs").unwrap();
    // The bounds every unit of work runs under (ADR-0017).
    let nonzero = |v: u64| (v > 0).then_some(v);
    analyze::input_guard::set_max_file_mib(nonzero(
        *matches.get_one::<u64>("max_file_size").unwrap(),
    ));
    analyze::input_guard::set_max_nesting_depth(
        Some(*matches.get_one::<usize>("max_nesting_depth").unwrap()).filter(|&d| d > 0),
    );
    analyze::input_guard::set_parse_steps_per_kib(nonzero(
        *matches.get_one::<u64>("max_parse_steps_per_kib").unwrap(),
    ));
    analyze::containment::set_limits(analyze::containment::Limits {
        steps: nonzero(*matches.get_one::<u64>("rule_step_limit").unwrap()),
        time: nonzero(*matches.get_one::<u64>("rule_time_limit").unwrap())
            .map(std::time::Duration::from_secs),
    });
    let detect_relevance = matches.get_flag("detect_relevance");
    let write_manifest = matches.get_one::<String>("write_manifest");

    if matches.get_flag("check_config") {
        // The same parsing, loading and resolution a scan runs, so the two
        // cannot disagree about what is valid. Nothing is scanned. Every
        // command-line flag is read, and the manifest checked against the
        // ones that parsed, so each problem is named once.
        let (settings_cli, mut problems) = parse_settings_from_cli(&matches);
        // What the configuration means, printed under "configuration ok".
        let mut meaning = Vec::new();
        let checked = load_manifest(manifest_path).and_then(|manifest| {
            let settings = resolve_settings(&manifest, &settings_cli, compile_db.as_ref())?;
            // Valid, but the scan would trust no library: say so, and pass.
            if let Some(notice) = settings.libc_notice(|r| rule_enabled(&manifest, r)) {
                eprintln!("warning: {notice}");
            }
            if let Some(notice) = settings.data_model_notice() {
                eprintln!("warning: {notice}");
            }
            meaning.push(format!(
                "data model: {} ({})",
                settings.data_model,
                settings.data_model_source.label()
            ));
            // Valid, and each rule the policy declines would not run.
            meaning.extend(settings.decline_notices(|r| rule_enabled(&manifest, r)));
            // And each rule the manifest itself disables.
            meaning.extend(
                disabled_rules(&manifest, &aurora_lint::rules::RuleRegistry::new())
                    .iter()
                    .map(|d| {
                        format!(
                            "this configuration disables {}, which does not run: {}",
                            d.id,
                            d.reason_text()
                        )
                    }),
            );
            if let Some(notice) = settings.posix_notice(|r| rule_enabled(&manifest, r)) {
                eprintln!("warning: {notice}");
            }
            for warning in settings.edition_warnings() {
                eprintln!("warning: {warning}");
            }
            Ok(())
        });
        if let Err(e) = checked {
            let text = format!("{e:#}");
            if text.contains("TOML parse error") {
                // A parse error is one problem, however many lines the
                // diagnostic spans.
                problems.push(text.trim().replace('\n', "\n       "));
            } else {
                // The resolver names each problem on a line of its own.
                problems.extend(
                    text.lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(|l| l.trim().to_string()),
                );
            }
        }
        if problems.is_empty() {
            println!("configuration ok");
            for line in meaning {
                println!("{line}");
            }
            return Ok(0);
        }
        for problem in problems {
            eprintln!("error: {problem}");
        }
        return Ok(1);
    }

    let settings_cli = settings_from_cli(&matches)?;

    if let Some(target) = matches.get_one::<String>("write_config") {
        let manifest = load_manifest(manifest_path)?;
        let settings = resolve_settings(&manifest, &settings_cli, compile_db.as_ref())?;
        let text = manifest.render_config(&settings);
        if target == "-" {
            print!("{text}");
        } else {
            let mut file = fs::OpenOptions::new();
            file.write(true);
            if matches.get_flag("overwrite") {
                file.create(true).truncate(true);
            } else {
                file.create_new(true);
            }
            let mut file = file.open(target).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    anyhow::anyhow!("{target} exists; pass --overwrite to replace it")
                } else {
                    anyhow::anyhow!("cannot write {target}: {e}")
                }
            })?;
            std::io::Write::write_all(&mut file, text.as_bytes())?;
            println!("Wrote configuration to: {target}");
        }
        return Ok(0);
    }

    if let Some(format) = matches.get_one::<String>("list_rules") {
        let manifest = load_manifest(manifest_path)?;
        let registry = aurora_lint::rules::RuleRegistry::new();
        let removed = manifest::removed::removed_rules();
        match format.as_str() {
            "json" => println!(
                "{}",
                serde_json::to_string_pretty(&aurora_lint::rules::listing::render_json(
                    &registry, &manifest, removed
                ))?
            ),
            _ => print!(
                "{}",
                aurora_lint::rules::listing::render_text(&registry, &manifest, removed)
            ),
        }
        return Ok(0);
    }

    if let Some(format) = matches.get_one::<String>("list_options") {
        let settings = resolve_settings(
            &load_manifest(manifest_path)?,
            &settings_cli,
            compile_db.as_ref(),
        )?;
        match format.as_str() {
            "json" => println!(
                "{}",
                serde_json::to_string_pretty(&settings::render_json(&settings))?
            ),
            "rst" => print!("{}", settings::render_rst()),
            _ => print!("{}", settings::render_text(&settings)),
        }
        return Ok(0);
    }

    if detect_relevance {
        let mut corpus = vec![path.clone()];
        corpus.extend(directories.iter().cloned());
        let base_manifest = load_manifest(manifest_path)?;
        // The settings are only written out, never run, so an invalid
        // combination would otherwise surface in the later scan that reads
        // the manifest. Refuse it here, as that scan would.
        let resolved = resolve_settings(&base_manifest, &settings_cli, compile_db.as_ref())?;
        // Threading evidence is a call or name of a thread-API family that
        // scan would read.
        let profile = analyze::relevance::detect(&corpus, &resolved.threads)?;
        println!(
            "Detected: threading={} (thread or atomic APIs only; interrupt or signal handlers \
             are not detected), windows={}, max_c_standard={:?}",
            profile.has_threading, profile.has_windows, profile.max_c_standard
        );

        let generated = analyze::relevance::generate_manifest_toml(
            &base_manifest,
            &profile,
            &layered_settings(&base_manifest, &settings_cli),
            &settings_flags_given(&matches),
        );

        match write_manifest {
            Some(out_path) => {
                fs::write(out_path, &generated)?;
                println!("Wrote relevance-gated manifest to: {}", out_path);
            }
            None => print!("{}", generated),
        }
        return Ok(0);
    }

    // Verify the path and determine source type
    let project_source = if diff_only {
        ProjectSource::open_for_diff(path, diff_base.map(String::as_str))?
    } else {
        ProjectSource::open(path)?
    };
    println!("Detected {} at: {}", project_source.source_type(), path);

    let mut manifest = load_manifest(manifest_path)?;
    // Before --rules narrows the manifest: what the configuration disables.
    let registry = aurora_lint::rules::RuleRegistry::new();
    let disabled = disabled_rules(&manifest, &registry);
    // Resolved before --rules narrows the manifest, which the settings do
    // not read, so a warning can say which policy declines a named rule.
    let mut analysis_settings = resolve_settings(&manifest, &settings_cli, compile_db.as_ref())?;
    if let Some(ref rules) = rule_filter {
        // A removed id would silently cut the scan to nothing, and a
        // disabled or declined one would read as a clean report.
        let mut ids: Vec<&String> = rules.iter().collect();
        ids.sort();
        for id in ids {
            manifest::removed::warn_if_removed(id, "--rules");
            if let Some(rule) = disabled.iter().find(|d| &d.id == id) {
                let family = manifest.rules.family_of(id).unwrap_or("cert_c");
                eprintln!(
                    "Warning: --rules names {id}, which this configuration disables, so it \
                     does not run: {}. To enable it, set `enabled = true` in its \
                     [rules.{family}.{id}] block in a manifest passed with --manifest \
                     (--write-config writes this configuration out to start from).",
                    rule.reason_text()
                );
            }
            // A tracked rule with no code runs under no policy.
            if analysis_settings.declines(id) && registry.get_rule(id).is_some() {
                eprintln!(
                    "Warning: --rules names {id}, which the {} policy declines, so it \
                     does not run: {}. To run it, scan with {}.",
                    analysis_settings.policy,
                    analysis_settings
                        .decline_reason(id)
                        .unwrap_or_default()
                        .trim_end_matches('.'),
                    policies_running(id).join(" or ")
                );
            }
        }
        manifest.restrict_to(rules);
    }
    let scope = scan_scope(&matches, &manifest);
    analysis_settings.set_prescan_scope(scope.prescan_scope());
    let declined = manifest.declined_rules(|id| analysis_settings.declines(id));
    // What a SARIF export lists as not run: each rule the configuration
    // disables, and each the policy declines that would otherwise have run.
    let mut not_run = disabled;
    not_run.extend(declined.iter().map(|id| manifest::DisabledRule {
        id: id.clone(),
        reason: Some(format!(
            "the {} policy declines {id}: {}",
            analysis_settings.policy,
            analysis_settings.decline_reason(id).unwrap_or_default()
        )),
    }));
    not_run.sort_by(|a, b| a.id.cmp(&b.id));
    if let Some(notice) = analysis_settings.libc_notice(|r| rule_enabled(&manifest, r)) {
        eprintln!("warning: {notice}");
    }
    if let Some(notice) = analysis_settings.data_model_notice() {
        eprintln!("warning: {notice}");
    }
    if let Some(notice) = analysis_settings.posix_notice(|r| rule_enabled(&manifest, r)) {
        eprintln!("warning: {notice}");
    }
    for warning in analysis_settings.edition_warnings() {
        eprintln!("warning: {warning}");
    }

    // Handle suppression generation
    if let Some(gen_spec) = generate_suppression {
        handle_generate_suppression(gen_spec)?;
        return Ok(0);
    }

    if interactive {
        #[cfg(feature = "tui")]
        {
            let mut ui = TerminalUI::new(
                path,
                manifest,
                analysis_settings.clone(),
                &directories,
                &include_paths,
            )?;
            ui.run()?;
            return Ok(0);
        }
        #[cfg(not(feature = "tui"))]
        {
            anyhow::bail!(
                "aurora-lint was built without the `tui` feature; rebuild with `cargo build --features tui` to use --interactive"
            );
        }
    }

    println!("Analyzing {} at: {}", project_source.source_type(), path);
    println!(
        "Using manifest: {}",
        manifest_path
            .map(String::as_str)
            .unwrap_or("<built-in default>")
    );

    println!(
        "Settings: {} (policy={}, environment={})",
        analysis_settings
            .matching_preset()
            .map_or_else(|| "custom".to_string(), |p| format!("{p} preset")),
        analysis_settings.policy,
        analysis_settings.environment,
    );
    println!(
        "Data model: {} ({})",
        analysis_settings.data_model,
        analysis_settings.data_model_source.label()
    );
    if !declined.is_empty() {
        println!(
            "Declined by the {} policy, so not run: {}",
            analysis_settings.policy,
            declined.join(", ")
        );
        for id in &declined {
            println!(
                "  {id}: {}",
                analysis_settings.decline_reason(id).unwrap_or_default()
            );
        }
    }

    match diff_base {
        Some(base) => println!(
            "Mode: diff-only (analyzing files changed since the merge base with {base}, and uncommitted ones)"
        ),
        None if diff_only => println!("Mode: diff-only (analyzing uncommitted and untracked files)"),
        None => {}
    }
    // Create progress reporter for CLI
    let progress_reporter = CLIProgressReporter::new(verbosity);

    // Perform analysis with progress reporting
    // The last resort against a hang no checkpoint sees (ADR-0017).
    analyze::containment::start_watchdog();
    let results = analyze_project(
        &project_source,
        &manifest,
        Some(&progress_reporter),
        &directories,
        &include_paths,
        &scope,
        diff_only,
        suppress_file.map(|s| s.as_str()),
        save_prescan.map(|s| s.as_str()),
        load_prescan.map(|s| s.as_str()),
        compile_db.as_ref(),
        jobs,
        report_macro_gaps.is_some(),
        &analysis_settings,
        &generated_includes,
    )?;

    if std::env::var_os("AURORA_LINT_STEP_STATS").is_some() {
        // How far the busiest unit of work is from the step budget
        // (ADR-0017 records the measurement behind the default).
        let (steps, label) = analyze::containment::max_steps_seen();
        eprintln!("step stats: busiest unit of work took {steps} steps: {label}");
    }
    let mut violations = results.violations;
    let suppressed = results.suppressed;
    let macro_gap_report = results.macro_gaps;
    let abandoned_rules = results.abandoned_rules;
    let not_converged = results.not_converged;
    let bounds_reached = results.bounds_reached;
    let header_dependence = results.header_dependence;
    let coverage = results.coverage;
    let empty_selection = coverage.empty_selection(matches.get_flag("allow_empty"));
    // Otherwise "Found 0 violations" reads the same as a clean scan.
    if empty_selection == Some(analyze::EmptySelection::NothingChanged) {
        println!("{}", export::EMPTY_NOTHING_CHANGED);
    }
    let cwd = std::env::current_dir().unwrap_or_default();
    // Paths under the current directory are shown relative to it, as text
    // output shows finding paths, so a report does not depend on where the
    // tree is checked out. A header the scan refused is named by the path it
    // was found at, under an absolute `-I` too.
    let shown = analyze::context::ShownPaths::under(&cwd);
    let failures: Vec<_> = results
        .failures
        .into_iter()
        .map(|mut f| {
            f.file = shown.show(&f.file);
            f
        })
        .collect();
    let include_report = results
        .include_report
        .relative_to(&cwd)
        .without_reported(&failures);

    // Headers the scan could not find change what rules can see, so they are
    // loud: one stderr line whenever a live #include did not resolve, every
    // row with -v, all of it (with each outside header's hash) on request.
    if let Some(line) = include_report.summary_line() {
        eprintln!("{line}");
    }
    // An excluded file an #include reached but that is not source: the scan
    // is complete, yet the includer's analysis lacks what it declares.
    for refusal in &include_report.excluded_refused {
        eprintln!("Note: {}", refusal.render());
    }
    if verbosity >= 1 {
        eprint!("{}", include_report.render_verbose());
    }
    if let Some(json_path) = &report_headers {
        let json = serde_json::to_string_pretty(&include_report.to_json_with_hashes(&failures))?;
        fs::write(json_path, json)
            .with_context(|| format!("Failed to write header report to {json_path}"))?;
        eprintln!("Wrote header report to: {json_path}");
    }

    // Post-analysis filtering
    if let Some(ref min_sev) = min_severity {
        violations.retain(|v| v.severity >= *min_sev);
    }

    // Print violations to stdout
    for v in &violations {
        let display_path = Path::new(&v.file_path)
            .strip_prefix(&cwd)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| v.file_path.clone());
        let sev = if v.needs_manual_review() {
            format!("{}?", v.severity.to_string().to_lowercase())
        } else {
            v.severity.to_string().to_lowercase()
        };
        println!(
            "{}:{}:{}: [{}] {}: {}",
            display_path, v.line, v.column, sev, v.rule_id, v.message
        );
        if let Some(ref hint) = v.suggestion {
            println!("  note: {}", hint);
        }
        if verbosity >= 1 {
            if let Some(missing) = header_dependence.of(&v.rule_id, &v.file_path) {
                println!(
                    "  note: may depend on header(s) the scan could not find: {}",
                    missing.join(", ")
                );
            }
            if let Some(macros) = header_dependence.harvested_at(&v.rule_id, &v.file_path, v.line) {
                println!(
                    "  note: uses macro(s) defined only outside the project: {}",
                    macros.join(", ")
                );
            }
        }
    }

    // Export to file if requested (includes both active and suppressed violations)
    if let Some(export_path) = export_file {
        export_all_violations(
            &violations,
            &suppressed,
            export_path,
            &analysis_settings,
            export::Incomplete {
                failures: &failures,
                abandoned_rules: &abandoned_rules,
                not_converged: &not_converged,
                bounds_reached: &bounds_reached,
            },
            export::Headers {
                report: Some(&include_report),
                dependence: Some(&header_dependence),
            },
            &not_run,
            Some(export::Coverage {
                files_scanned: coverage.files_scanned,
                empty_selection,
            }),
        )?;
        println!(
            "Exported {} violations ({} suppressed) to: {}",
            violations.len(),
            suppressed.len(),
            export_path
        );
    }

    // Print summary
    let not_scanned = coverage.files_selected - coverage.files_scanned;
    if not_scanned == 0 {
        println!("Files scanned: {}", coverage.files_scanned);
    } else {
        println!(
            "Files scanned: {} ({not_scanned} more selected but failed or skipped)",
            coverage.files_scanned
        );
    }
    println!(
        "Total violations: {} ({} suppressed)",
        violations.len(),
        suppressed.len()
    );

    // The macro-gap report goes after the findings so a CI log reads
    // "here is what we found, and here is where we could not look".
    if let (Some(json_path), Some(report)) = (&report_macro_gaps, &macro_gap_report) {
        const ROWS_PER_KIND: usize = 25;
        println!();
        print!("{}", report.render_text(ROWS_PER_KIND));
        if !json_path.is_empty() {
            let json = serde_json::to_string_pretty(report)?;
            fs::write(json_path, json)
                .with_context(|| format!("Failed to write macro-gap report to {json_path}"))?;
            println!(
                "Wrote macro-gap report ({} rows) to: {}",
                report.gaps.len(),
                json_path
            );
        }
    }

    if let Some(json_path) = &report_deallocator_candidates {
        const ROWS: usize = 25;
        let report = analyze::deallocator_candidates::take_report();
        println!();
        print!("{}", report.render_text(ROWS));
        if !json_path.is_empty() {
            let json = serde_json::to_string_pretty(&report)?;
            fs::write(json_path, json).with_context(|| {
                format!("Failed to write deallocator-candidate report to {json_path}")
            })?;
            println!(
                "Wrote deallocator-candidate report ({} rows) to: {}",
                report.candidates.len(),
                json_path
            );
        }
    }

    // Known non-convergence (ADR-0017): not an incomplete scan, but never
    // silent either.
    for (what, n) in &not_converged {
        eprintln!(
            "Warning: {what} did not converge {n} time(s); results there may be incomplete \
             (a known issue, see docs/error-handling.rst)"
        );
    }

    for message in &bounds_reached {
        eprintln!("Warning: {message}");
    }

    // Scanning nothing shows nothing about the code, so it does not read as a
    // clean result unless the user said to expect it (ADR-0017).
    let nothing_selected = empty_selection == Some(analyze::EmptySelection::Refused);
    match empty_selection {
        Some(analyze::EmptySelection::Refused) => eprintln!("Error: {}", export::EMPTY_REFUSED),
        Some(analyze::EmptySelection::Allowed) => eprintln!("Note: {}", export::EMPTY_ALLOWED),
        Some(analyze::EmptySelection::NothingChanged) | None => {}
    }

    // A crash or a bound (analyze::containment, ADR-0017) leaves every other
    // finding in place, so the output above stands -- but it is incomplete,
    // and that outranks any findings-based verdict: a CI gate must not read a
    // scan with a rule missing as a clean one.
    if !failures.is_empty() || !abandoned_rules.is_empty() {
        for f in &failures {
            eprintln!("Error: {}", f.render());
        }
        for rule in &abandoned_rules {
            eprintln!(
                "Error: rule abandoned: {rule}: failed on {} or more files; none of its \
                 findings are reported",
                analyze::containment::ABANDON_AFTER_FILES
            );
        }
        let rules: std::collections::BTreeSet<_> = failures
            .iter()
            .filter_map(|f| f.rule_id.as_deref())
            .collect();
        let files: std::collections::BTreeSet<_> = failures.iter().map(|f| &f.file).collect();
        eprintln!(
            "Error: scan INCOMPLETE: {} unit(s) of work did not finish in {} file(s){}; the \
             findings above omit what they would have found. A crash is an aurora-lint \
             bug; please report it.",
            failures.len(),
            files.len(),
            if rules.is_empty() {
                String::new()
            } else {
                format!(
                    " (rule{} {})",
                    if rules.len() == 1 { "" } else { "s" },
                    rules.into_iter().collect::<Vec<_>>().join(", ")
                )
            },
        );
        use analyze::containment::Cause;
        if failures.iter().any(|f| {
            matches!(
                f.cause,
                Cause::StepLimit | Cause::TimeLimit | Cause::TooLarge
            )
        }) {
            eprintln!(
                "  note: a step, time or size limit stops work that may only be unusually \
                 large; --rule-step-limit / --rule-time-limit / --max-file-size raise them \
                 (0 = no limit). See docs/error-handling.rst."
            );
        }
        if failures.iter().any(|f| f.cause == Cause::TooDeep) {
            eprintln!(
                "  note: a file nested deeper than the analyses can walk was skipped; \
                 --max-nesting-depth raises the limit, at the risk of a stack overflow \
                 that ends the scan. See docs/error-handling.rst."
            );
        }
        if failures.iter().any(|f| f.cause == Cause::OverBudget) {
            eprintln!(
                "  note: a file whose parse ran past its work budget was skipped; the parser's \
                 error recovery is quadratic on some malformed input; --max-parse-steps-per-kib \
                 raises the budget (0 = no limit). See docs/error-handling.rst."
            );
        }
        if failures.iter().any(|f| f.cause == Cause::NotText) {
            eprintln!(
                "  note: a file that is not C source was skipped; if it belongs in the tree, \
                 leave it out of the scan with --exclude-all."
            );
        }
        return Ok(analyze::containment::EXIT_INCOMPLETE);
    }

    if nothing_selected {
        return Ok(analyze::containment::EXIT_INCOMPLETE);
    }

    // Determine exit code (only unsuppressed violations count)
    if fail_on_violation && !violations.is_empty() {
        return Ok(1);
    }
    if let Some(ref threshold) = fail_on_severity {
        if violations.iter().any(|v| v.severity >= *threshold) {
            return Ok(1);
        }
    }

    Ok(0)
}
