/// Which locals of a function a write through a pointer, or a call handed
/// one, may change: the address-taken facts value-range analysis applies.
pub mod address_taken;
/// Which storage object a call argument names, in the caller's frame
/// .
pub mod arg_origin;
pub mod argument_objects;
/// Shared AST-based fixed-array-declaration size resolution.
pub mod array_size;
pub mod buffer_size;
pub mod cfg;
/// Assert-style macros that cannot be compiled out (ADR-0011 basis 3), found
/// by what every definition expands to.
pub mod check_macros;
/// Optional `compile_commands.json` ingestion: feeds a build's include search
/// paths and `-D` macro state into the existing prescan/expansion pipeline.
pub mod compile_commands;
pub mod concurrency_roots;
/// Which lines of a file the build configuration compiles, under its macro
/// state: the arms that see build-generated facts.
pub mod configuration_arms;
pub mod const_eval;
pub mod containment;
/// Cross-file project context ([`context::ProjectContext`]) gathered by the
/// pre-scan phase and injected into rules that need whole-project data.
pub mod context;
/// Pre-parse repair for a preprocessor guard that falls between a control-flow
/// header (`if`/`while`/`for`) and the body it governs -- `tree-sitter-c`
/// synthesizes an empty consequence, which reads as an unbraced body.
pub mod control_header_preproc_guard;
pub mod dataflow;
/// Preprocessor-dead line ranges under the assumed platform profile, for
/// collectors that must keep one of several same-named conditional
/// definitions.
pub mod dead_regions;
pub mod deallocator_candidates;
pub mod define_comment_blank;
pub mod directive_comment_blank;
pub mod directive_text_repair;
pub mod else_braced_arms;
pub mod embedded_js_blank;
pub mod empty_macro_blank;
pub mod file_types;
pub mod function_summary;
/// Build-generated headers, and which `.c` files their configuration
/// compiles: the two inputs that split a scan's context around them.
pub mod generated_headers;
pub mod has_include_angle;
pub mod include_names;
pub mod init_state;
pub mod initializer_preproc_guard;
pub mod input_guard;
/// Pre-parse repair for a label immediately followed by an `#ifdef`/`#if`
/// block -- `tree-sitter-c`'s `labeled_statement` can't parse that shape.
pub mod label_preproc_guard;
pub mod macro_declarations;
pub mod macro_expand;
pub mod macro_gaps;
pub mod macro_semantics;
pub mod name_writes;
/// Noreturn-function detection shared by CFG construction.
pub mod noreturn;
pub mod null_state;
pub mod out_param_nonnull;
pub mod paren_preproc_guard;
/// Points-to/alias analysis: resolving an lvalue expression to the set of
/// storage locations it may refer to.
pub mod points_to;
pub mod preproc_arm_choice;
/// Which byte offsets a preprocessor conditional puts in mutually exclusive
/// arms, so a positional lookup does not answer with a record from a branch
/// this position cannot coexist with.
pub mod preproc_arms;
pub(crate) mod preproc_conditionals;
pub mod preproc_dangling_else;
pub mod preproc_split_chain;
/// The pre-scan phase: a first pass over the project (and sibling headers)
/// that builds the [`context::ProjectContext`] later rule passes consume.
pub mod prescan;
pub(crate) mod range_min;
pub mod relevance;
pub mod shadowed_names;
/// Per-function mod/ref summaries: what calling a function can write or
/// read, closed over the call graph of the scanned set.
pub mod side_effects;
pub mod source_identity;
pub mod storage_class_macro;
/// Inline `AURORA-SUPPRESS` comment parsing and suppression-file matching.
pub mod suppression;
/// Whether some `-d` directory reaches beyond the scan target `root`: a
/// directory that is neither `root` nor inside it, so the prescan read files
/// whose `#include` lines include resolution, seeded from the target, never
/// reads. A file target is narrower than any directory.
fn seeds_narrower_than(root: &str, directories: &[String]) -> bool {
    let canonical = |p: &str| std::fs::canonicalize(p).unwrap_or_else(|_| p.into());
    let root = canonical(root);
    directories
        .iter()
        .any(|dir| !canonical(dir).starts_with(&root) || root.is_file())
}

/// Recovering the compiler's *implicit* system header directories
/// (`cc -E -Wp,-v -`), which a `compile_commands.json` can never contain.
pub mod system_includes;
pub mod thread_local_keyword;
pub mod trailing_attribute;
pub mod unclosed_conditional_blank;
pub mod unknown_identifier_recovery;
pub mod value_range;
pub mod vra_access;

use super::files::ProjectSource;
use super::manifest::RuleManifest;
use super::parser::CParser;
use super::progress::ProgressReporter;
use super::rules::{RuleRegistry, RuleViolation};
use suppression::SuppressionManager;

use crate::utility::cert_c::node_children::NodeChildren;
use anyhow::Result;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// A violation that was suppressed by an inline AURORA-SUPPRESS comment.
pub struct SuppressedViolation {
    /// The violation that would have fired without the suppression.
    pub violation: RuleViolation,
    /// The justification text from the suppression comment/file.
    pub justification: String,
}

/// Results from project analysis, containing both active and suppressed violations.
pub struct AnalysisResults {
    /// Violations that were not suppressed.
    pub violations: Vec<RuleViolation>,
    /// Violations suppressed by an inline comment or suppression file.
    pub suppressed: Vec<SuppressedViolation>,
    /// Where the macro-expansion engine was blind during this scan; built
    /// only when `report_macro_gaps` was requested.
    pub macro_gaps: Option<macro_gaps::MacroGapReport>,
    /// Units of work that crashed or ran out of budget (`containment`),
    /// sorted. Non-empty means the findings above are real but incomplete.
    pub failures: Vec<containment::ScanFailure>,
    /// Rules abandoned for the scan after failing on
    /// [`containment::ABANDON_AFTER_FILES`] files; none of their findings are
    /// in `violations` or `suppressed`.
    pub abandoned_rules: Vec<String>,
    /// Analyses known not to converge on some code that stopped short in
    /// this scan, with how often ([`containment::not_converged`]): reported
    /// as warnings, not as an incomplete scan.
    pub not_converged: Vec<(String, u64)>,
    /// What analyses left unchecked at a bound, one message each
    /// ([`containment::bound_reached`]): reported as warnings, not as an
    /// incomplete scan.
    pub bounds_reached: Vec<String>,
    /// What `#include` resolution could and could not see
    /// ([`context::IncludeReport`]): reported, never a finding.
    pub include_report: std::sync::Arc<context::IncludeReport>,
    /// Which findings may depend on a header the scan could not find.
    pub header_dependence: context::HeaderDependence,
    /// How many files the scan selected and how many it got through.
    pub coverage: ScanCoverage,
}

/// How much of the tree a scan covered, so "scanned 400 files, clean" and
/// "scanned nothing" do not read the same (ADR-0017).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanCoverage {
    /// The files the scan set out to analyse: C sources and headers under the
    /// path, less the exclusions, and on a diff-only scan only the changed ones.
    pub files_selected: usize,
    /// Those it analysed. A file on which one rule failed is scanned, and the
    /// failure is reported on its own. These are not:
    /// - a file refused or failed before any rule's results could stand,
    ///   which is reported as a failure;
    /// - a file skipped because it is not C after all ([`containment::note_skipped`]).
    pub files_scanned: usize,
    /// How many selected files are the second kind: they make a scan no less
    /// complete, but nothing was scanned if they are all there was.
    pub files_skipped: usize,
    /// Whether the selection would hold a file to scan if every file counted
    /// as changed. Only a diff-only scan with nothing to scan asks.
    pub tree_has_scannable_file: bool,
}

impl ScanCoverage {
    fn of(
        selected: &[String],
        skipped: &HashSet<String>,
        failures: &[containment::ScanFailure],
        tree_has_scannable_file: impl FnOnce() -> Result<bool>,
    ) -> Result<ScanCoverage> {
        let failed: HashSet<&str> = failures
            .iter()
            .filter(|f| {
                matches!(
                    f.stage,
                    containment::Stage::Input | containment::Stage::File
                )
            })
            .map(|f| f.file.as_str())
            .collect();
        let is_skipped = |f: &&String| skipped.contains(f.as_str());
        let files_skipped = selected.iter().filter(is_skipped).count();
        let files_scanned = selected
            .iter()
            .filter(|f| !is_skipped(f) && !failed.contains(f.as_str()))
            .count();
        Ok(ScanCoverage {
            files_selected: selected.len(),
            files_scanned,
            files_skipped,
            tree_has_scannable_file: selected.len() == files_skipped && tree_has_scannable_file()?,
        })
    }

    /// What an empty selection means for this scan, or `None` if it has files.
    ///
    /// A diff-only scan of a tree with C files in it, none of them changed,
    /// has done its whole job, as on a pull request that touches only
    /// documentation. A tree with nothing to select has not: the path or the
    /// exclusions are wrong, and a clean result would hide that on every run.
    pub fn empty_selection(&self, allow_empty: bool) -> Option<EmptySelection> {
        if self.files_selected > self.files_skipped {
            None
        } else if self.tree_has_scannable_file {
            Some(EmptySelection::NothingChanged)
        } else if allow_empty {
            Some(EmptySelection::Allowed)
        } else {
            Some(EmptySelection::Refused)
        }
    }
}

/// What a scan that selected no files amounts to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptySelection {
    /// Nothing to select, and nobody said that was expected: the scan is
    /// incomplete (exit 3).
    Refused,
    /// Nothing to select, accepted by `--allow-empty`.
    Allowed,
    /// A diff-only scan where no C file in scope changed, or only files it
    /// would skip.
    NothingChanged,
}

/// Which files a scan leaves out, as path globs relative to the scanned root
/// (a `-d` directory outside it matches relative to itself). `toolchain.toml`'s
/// `[ignore].paths` count as `report_exclude`, the meaning they always had.
#[derive(Debug, Clone, Default)]
pub struct ScanScope {
    /// Left out of everything: not scanned, not reported, not read by the
    /// prescan.
    pub exclude_all: Vec<String>,
    /// Not scanned or reported, but still read by the prescan.
    pub report_exclude: Vec<String>,
    /// Scanned and reported, but not read by the prescan.
    pub prescan_exclude: Vec<String>,
}

impl ScanScope {
    /// The globs whose files get no findings.
    fn report_globs(&self) -> Vec<String> {
        self.exclude_all
            .iter()
            .chain(&self.report_exclude)
            .cloned()
            .collect()
    }

    /// The globs whose files the prescan does not read.
    fn prescan_globs(&self) -> Vec<String> {
        self.exclude_all
            .iter()
            .chain(&self.prescan_exclude)
            .cloned()
            .collect()
    }

    /// The prescan's scope as both the settings identity and a prescan cache
    /// record it: [`Self::prescan_globs`], sorted and deduplicated. One
    /// function for both, so whatever narrows the prescan also moves the hash.
    pub fn prescan_scope(&self) -> Vec<String> {
        let mut scope = self.prescan_globs();
        scope.sort();
        scope.dedup();
        scope
    }
}

/// Stack for every rayon worker thread: the scan pool built here and, set
/// once at startup by the binary, rayon's global pool. Several analyses
/// recurse once per AST nesting level -- the scan's rules, and on the global
/// pool the cross-file prescan (`function_summary`'s walks) and the macro-gap
/// audit -- and real C reaches thousands of levels, which overflows the
/// 2 MiB a spawned thread gets on Linux and aborts the whole process on input
/// a single-file run, on the 8 MiB main thread, completes.
pub const WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;

/// Run every enabled rule over `project_source`, returning active and
/// suppressed violations. `directories`/`include_paths`/`scope` decide
/// which files are analyzed and which feed the cross-file context; `diff_only` limits analysis to changed files;
/// `save_prescan`/`load_prescan` cache the cross-file pre-scan phase across
/// runs; `jobs` bounds parallelism. `compile_db`, when supplied, contributes
/// the build's `-D` macro state to the cross-file context (its include paths
/// are expected to be already merged into `include_paths` by the caller).
/// `report_macro_gaps` adds a parse-only audit pass that fills
/// `AnalysisResults::macro_gaps`; it never changes a finding.
pub fn analyze_project(
    project_source: &ProjectSource,
    manifest: &RuleManifest,
    progress: Option<&dyn ProgressReporter>,
    directories: &[String],
    include_paths: &[String],
    scope: &ScanScope,
    diff_only: bool,
    suppress_file: Option<&str>,
    save_prescan: Option<&str>,
    load_prescan: Option<&str>,
    compile_db: Option<&compile_commands::CompileDb>,
    jobs: usize,
    report_macro_gaps: bool,
    settings: &crate::settings::AnalysisSettings,
    generated_includes: &[String],
) -> Result<AnalysisResults> {
    // A rule the policy in force declines never runs, whatever the
    // manifest enables (`settings::PRESET_TABLE`).
    let withheld;
    let declines = |id: &str| settings.declines(id);
    let manifest = if manifest.declined_rules(declines).is_empty() {
        manifest
    } else {
        let mut m = manifest.clone();
        m.withhold_declined(declines);
        withheld = m;
        &withheld
    };
    let mut violations = Vec::new();
    let mut suppressed = Vec::new();
    let registry = RuleRegistry::new();

    // Pre-compute whether any enabled rule needs VRA (used by prescan + per-file analysis)
    let needs_vra = manifest
        .enabled_rules()
        .any(|(rule_id, _)| registry.get_rule(rule_id).is_some_and(|r| r.needs_vra()));

    // One lookup for the whole scan, so each directory an `#include` search
    // passes through is read once whichever pass asks.
    let header_lookup = include_names::HeaderLookup::new(settings.include_names);

    // A suppression file the tool cannot read in full stops the scan before
    // the prescan spends minutes on a run whose report would be wrong.
    let mut suppression_manager = build_suppression_manager(suppress_file, project_source)?;

    // Declared allocators and deallocators reach the function summaries
    // prescan builds, so they are installed first.
    crate::settings::memory::declare(settings.memory.clone())?;
    // The thread-API families the concurrency rules read.
    crate::settings::threads::declare(settings.threads.clone())?;
    // So does a declared closed program, which closes caller sets there.
    crate::settings::closure::declare(settings.flag("closed_program"))?;

    // A fresh count of analyses that stop short (`containment::not_converged`).
    let _ = containment::take_not_converged();
    let _ = containment::take_bounds_reached();
    let _ = containment::take_skipped();

    // Build-generated headers, recognised from what the user and the
    // database declare (`generated_headers`). Their facts reach only the
    // files the configuration compiles.
    let project_roots: Vec<String> = std::iter::once(project_source.get_root_path().to_string())
        .chain(directories.iter().cloned())
        .collect();
    let generated = generated_headers::GeneratedHeaders::recognise(
        generated_includes,
        compile_db,
        &project_roots,
    )?;

    // Load or compute cross-file context (prescan, includes, optional cache save)
    let (mut context, membership) = load_project_context(
        project_source,
        progress,
        directories,
        include_paths,
        diff_only,
        save_prescan,
        load_prescan,
        compile_db,
        &header_lookup,
        scope,
        settings.facts,
        generated.as_ref(),
    )?;
    context.settings = std::sync::Arc::new(settings.clone());
    if let Some(outside) = context.outside_configuration.as_mut() {
        Arc::make_mut(outside).settings = Arc::clone(&context.settings);
    }
    // The context a file is analysed against: the full one for a file the
    // configuration compiles, the one without generated headers otherwise.
    let context_for = |file_path: &str| -> &context::ProjectContext {
        match (&membership, &context.outside_configuration) {
            (Some(members), Some(outside))
                if !members.contains(std::path::Path::new(file_path)) =>
            {
                outside
            }
            _ => &context,
        }
    };

    set_project_context_for_enabled(&registry, manifest, &context);

    // The parse-repair pass consults the prescan's macro table to blank a
    // stranded declaration's *macro* rather than its real type or declarator
    // . Built once and shared: parallel mode makes one parser per
    // file.
    let repair_macros = std::sync::Arc::new(
        unknown_identifier_recovery::RepairMacros::from_context(&context),
    );
    // A file outside the configuration is repaired with the macro names it
    // can see: those of its own context.
    let outside_repair_macros = context.outside_configuration.as_deref().map(|outside| {
        std::sync::Arc::new(unknown_identifier_recovery::RepairMacros::from_context(
            outside,
        ))
    });
    let repair_macros_for = |file_path: &str| match &outside_repair_macros {
        Some(outside) if !std::ptr::eq(context_for(file_path), &context) => outside,
        _ => &repair_macros,
    };
    // A member file whose excluded arms could read generated facts is
    // analysed against both contexts: its compiled lines keep the full
    // context's findings, every other line takes the second's (§4.2, M2).
    let split_for = |file_path: &str| {
        let compiled = membership
            .as_ref()?
            .arms_of(std::path::Path::new(file_path))?;
        let outside = context.outside_configuration.as_deref()?;
        let repair = outside_repair_macros.as_ref()?;
        Some((Arc::clone(compiled), outside, repair))
    };

    warn_unimplemented_rules(manifest, &registry);

    let c_files = collect_c_files(project_source, diff_only, &scope.report_globs())?;
    let total_files = c_files.len();
    // Whether a tree that left a diff-only scan nothing has anything at all. A
    // full scan of a tree of nothing but files it skips has nothing either.
    let tree_has_scannable_file = || -> Result<bool> {
        if !diff_only {
            return Ok(false);
        }
        let mut all = project_source.get_c_files()?;
        drop_ignored(project_source, &mut all, &scope.report_globs())?;
        Ok(all.iter().any(|f| !skipped_as_not_c(f)))
    };
    // A rule that stands down says so per context: a file outside the
    // configuration is judged against the context it is analysed with.
    let (inside, outside): (Vec<String>, Vec<String>) = c_files
        .iter()
        .cloned()
        .partition(|f| std::ptr::eq(context_for(f), &context));
    warn_stand_downs(
        &registry,
        manifest,
        &context,
        project_source.get_root_path(),
        &inside,
    );
    if let Some(generated) = &generated {
        let sources = |files: &[String]| {
            files
                .iter()
                .filter(|f| crate::files::is_c_translation_unit(f))
                .count()
        };
        eprintln!(
            "Note: {} build-generated header(s) recognised; {} of {} scanned .c files are \
             not compiled by the build configuration that generated them, and are analysed \
             as if those headers were missing; {} more hold arms it does not compile, \
             which are.",
            generated.files.len(),
            sources(&outside),
            sources(&c_files),
            membership.as_ref().map_or(0, |m| m.arms_len()),
        );
    }
    if let Some(outside_context) = context.outside_configuration.as_deref() {
        warn_stand_downs(
            &registry,
            manifest,
            outside_context,
            project_source.get_root_path(),
            &outside,
        );
    }

    // What did not complete (`containment`, ADR-0017): the prescan's failures
    // first, then the per-file ones. One escalation record per scan, shared
    // by every worker.
    let mut failures = context.prescan_failures.clone();
    let escalation = containment::Escalation::new();

    // A declaration is per scan; a database is per translation unit. Sources
    // the build does not compile are still scanned (ADR-0010 Decision 1) but
    // get their names resolved under a configuration that excludes them, which
    // can leave a name defined only in a ruled-out arm resolving to nothing.
    // Say so rather than let it look like ordinary imprecision; scoping the
    // declaration per TU is an earlier fix.
    if let Some(db) = compile_db {
        let uncovered = db.uncovered_sources(&c_files);
        if !uncovered.is_empty() && !db.declared_macro_state().is_empty() {
            eprintln!(
                "Warning: {} of {} scanned .c files are not compiled by the database's \
                 configuration (e.g. {}). They are still analysed, but their conditional \
                 definitions resolve under a configuration that excludes them, so a macro \
                 defined only in an arm that configuration rules out will not resolve at all.",
                uncovered.len(),
                c_files
                    .iter()
                    .filter(|p| crate::files::is_c_translation_unit(p))
                    .count(),
                uncovered[0],
            );
        }
    }

    // Independent of the rules: it reads the same files and context, so it
    // can run first and the findings loop below stays untouched.
    let macro_gaps = report_macro_gaps.then(|| {
        // A file outside the configuration is audited against the context
        // it is analysed with, its headers looked up as that context did.
        let (inside, outside): (Vec<String>, Vec<String>) = c_files
            .iter()
            .cloned()
            .partition(|f| std::ptr::eq(context_for(f), &context));
        let report = macro_gaps::build_report(
            &inside,
            &context,
            directories,
            include_paths,
            &header_lookup,
        );
        match (context.outside_configuration.as_deref(), &generated) {
            (Some(outside_context), Some(generated)) if !outside.is_empty() => {
                let withholding = header_lookup.withholding(Arc::clone(&generated.files));
                report.merge(macro_gaps::build_report(
                    &outside,
                    outside_context,
                    directories,
                    include_paths,
                    &withholding,
                ))
            }
            _ => report,
        }
    });

    // Determine effective parallelism
    let effective_jobs = if jobs == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        jobs
    };

    if effective_jobs > 1 && total_files > 1 {
        // Parallel analysis with rayon — per-file parser and rule registry.
        // Worker threads get WORKER_STACK_BYTES, not the 2 MiB default.
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(effective_jobs)
            .stack_size(WORKER_STACK_BYTES)
            .build()?;
        let file_counter = AtomicUsize::new(0);

        // A member file split by arm has its second pass as a work item of
        // its own, next to its first, so a large one does not run both in
        // one worker; the two are merged below.
        let items: Vec<(&String, bool)> = c_files
            .iter()
            .flat_map(|f| {
                let second = split_for(f).is_some();
                std::iter::once((f, false)).chain(second.then_some((f, true)))
            })
            .collect();
        let results: Vec<_> = pool.install(|| {
            items
                .iter()
                .par_bridge()
                .map(|&(file_path, second_pass)| {
                    if second_pass {
                        let (result, counts) = containment::counting_not_converged(|| {
                            split_for(file_path).map_or_else(
                                || (Vec::new(), Vec::new(), Vec::new()),
                                |(_, outside, repair)| {
                                    second_pass_item(
                                        file_path,
                                        progress,
                                        repair,
                                        manifest,
                                        outside,
                                        needs_vra,
                                        &suppression_manager,
                                        &escalation,
                                        total_files,
                                    )
                                },
                            )
                        });
                        return (file_path, true, result, Some(counts));
                    }
                    let first = || {
                        first_pass_item(
                            file_path,
                            progress,
                            repair_macros_for(file_path),
                            context_for(file_path),
                            manifest,
                            needs_vra,
                            &suppression_manager,
                            &escalation,
                            total_files,
                            &file_counter,
                        )
                    };
                    // A split file's two passes are counted once, in
                    // `pair_passes`.
                    if split_for(file_path).is_some() {
                        let (result, counts) = containment::counting_not_converged(first);
                        (file_path, false, result, Some(counts))
                    } else {
                        (file_path, false, first(), None)
                    }
                })
                .collect()
        });

        let results = pair_passes(results, &|f| split_for(f).map(|(compiled, _, _)| compiled));

        for (v, s, f) in results {
            violations.extend(v);
            suppressed.extend(s);
            failures.extend(f);
        }

        let abandoned_rules =
            withhold_abandoned(&escalation, &mut violations, &mut suppressed, &mut failures);
        sort_for_deterministic_output(&mut violations, &mut suppressed);
        failures.sort();
        failures.dedup();
        let skipped = containment::take_skipped();
        let coverage = ScanCoverage::of(&c_files, &skipped, &failures, tree_has_scannable_file)?;
        containment::one_refusal_per_file(&mut failures);

        if let Some(reporter) = progress {
            reporter.report_complete(violations.len());
        }

        let header_dependence = header_dependence_split(
            &registry,
            manifest,
            &context,
            &context_for,
            &violations,
            &suppressed,
        );
        return Ok(AnalysisResults {
            violations,
            suppressed,
            macro_gaps,
            failures,
            abandoned_rules,
            not_converged: containment::take_not_converged(),
            bounds_reached: containment::take_bounds_reached(),
            include_report: include_report_split(&context, &context_for, &c_files),
            header_dependence,
            coverage,
        });
    }

    // Sequential analysis (single-threaded)
    // Fresh registry per file to prevent cross-file state leakage from RefCell fields
    let mut parser = CParser::new()?;
    parser.set_repair_macros(std::sync::Arc::clone(&repair_macros));

    for (file_idx, file_path) in c_files.iter().enumerate() {
        // Check for cancellation before processing each file
        if let Some(reporter) = progress {
            if reporter.is_cancelled() {
                // Return partial results collected so far
                break;
            }
        }

        if let Err(refusal) = input_guard::admit(std::path::Path::new(file_path)) {
            failures.push(containment::ScanFailure::refused(file_path, &refusal));
            continue;
        }

        // Create fresh rule instances per file (matches parallel mode behavior)
        let file_registry = RuleRegistry::new();
        let base = context_for(file_path);
        let local = base.as_seen_from(std::path::Path::new(file_path));
        let file_context = local.as_ref().unwrap_or(base);
        set_project_context_for_enabled(&file_registry, manifest, file_context);
        if outside_repair_macros.is_some() {
            parser.set_repair_macros(std::sync::Arc::clone(repair_macros_for(file_path)));
        }

        let split = split_for(file_path);
        let mut first = || {
            analyze_one_file_contained(
                file_path,
                &mut parser,
                &file_registry,
                manifest,
                file_context,
                needs_vra,
                &mut suppression_manager,
                &escalation,
                progress,
                file_idx,
                total_files,
                true,
            )
        };
        let (file_violations, file_suppressed, file_failures) = match split {
            Some((compiled, outside, repair)) => {
                let (result, first_counts) = containment::counting_not_converged(first);
                let (merged, second_counts) = if progress.is_some_and(|r| r.is_cancelled()) {
                    (result, containment::NotConverged::new())
                } else {
                    parser.set_repair_macros(Arc::clone(repair));
                    containment::counting_not_converged(|| {
                        let other = analyze_outside_arms(
                            file_path,
                            &mut parser,
                            manifest,
                            outside,
                            needs_vra,
                            &suppression_manager,
                            &escalation,
                            total_files,
                        );
                        merge_by_arms(file_path, result, other, &compiled)
                    })
                };
                containment::add_not_converged(&once_per_file(first_counts, second_counts));
                merged
            }
            None => first(),
        };
        violations.extend(file_violations);
        suppressed.extend(file_suppressed);
        if file_failures
            .iter()
            .any(|f| f.stage == containment::Stage::File)
        {
            // A panic outside any rule may have left the parser mid-file.
            parser = CParser::new()?;
            parser.set_repair_macros(std::sync::Arc::clone(&repair_macros));
        }
        failures.extend(file_failures);
    }

    let abandoned_rules =
        withhold_abandoned(&escalation, &mut violations, &mut suppressed, &mut failures);
    sort_for_deterministic_output(&mut violations, &mut suppressed);
    failures.sort();
    failures.dedup();
    let skipped = containment::take_skipped();
    let coverage = ScanCoverage::of(&c_files, &skipped, &failures, tree_has_scannable_file)?;
    containment::one_refusal_per_file(&mut failures);

    // Report completion
    if let Some(reporter) = progress {
        reporter.report_complete(violations.len());
    }

    let header_dependence = header_dependence_split(
        &registry,
        manifest,
        &context,
        &context_for,
        &violations,
        &suppressed,
    );
    Ok(AnalysisResults {
        violations,
        suppressed,
        macro_gaps,
        failures,
        abandoned_rules,
        not_converged: containment::take_not_converged(),
        bounds_reached: containment::take_bounds_reached(),
        include_report: include_report_split(&context, &context_for, &c_files),
        header_dependence,
        coverage,
    })
}

/// [`context::HeaderDependence`] for this scan: the enabled rules that read
/// header-supplied facts, and the files their findings are in.
fn header_dependence(
    registry: &RuleRegistry,
    manifest: &RuleManifest,
    context: &context::ProjectContext,
    violations: &[RuleViolation],
    suppressed: &[SuppressedViolation],
    keep: &dyn Fn(&str) -> bool,
) -> context::HeaderDependence {
    let rules: std::collections::BTreeSet<String> = manifest
        .enabled_rules()
        .filter(|(rule_id, _)| {
            registry
                .get_rule(rule_id)
                .is_some_and(|r| r.reads_header_facts())
        })
        .map(|(rule_id, _)| rule_id.to_string())
        .collect();
    let findings = violations
        .iter()
        .chain(suppressed.iter().map(|s| &s.violation))
        .filter(|v| rules.contains(&v.rule_id) && keep(&v.file_path))
        .map(|v| (v.file_path.as_str(), v.line));
    context::HeaderDependence::build(
        rules.clone(),
        findings,
        &context.include_report,
        &[
            &context.include_edges,
            &context.include_edges_beyond_search_path,
        ],
        &context.outside_macro_origins,
    )
}

/// [`header_dependence`] per context: a finding in a file outside the build
/// configuration depends on the headers missing from the context it was
/// analysed with, not on those missing from the full one.
fn header_dependence_split<'a>(
    registry: &RuleRegistry,
    manifest: &RuleManifest,
    context: &'a context::ProjectContext,
    context_for: &dyn Fn(&str) -> &'a context::ProjectContext,
    violations: &[RuleViolation],
    suppressed: &[SuppressedViolation],
) -> context::HeaderDependence {
    let Some(outside) = context.outside_configuration.as_deref() else {
        return header_dependence(registry, manifest, context, violations, suppressed, &|_| {
            true
        });
    };
    let is_outside = |file: &str| std::ptr::eq(context_for(file), outside);
    let mut merged = header_dependence(registry, manifest, context, violations, suppressed, &|f| {
        !is_outside(f)
    });
    let theirs = header_dependence(
        registry,
        manifest,
        outside,
        violations,
        suppressed,
        &is_outside,
    );
    merged.by_file.extend(theirs.by_file);
    merged.harvested.extend(theirs.harvested);
    merged
}

/// The include report, with the `#include`s left unresolved for the files
/// outside the build configuration added, from them or any header they
/// reach: those files were analysed as if the generated headers were
/// missing, so for them they are.
fn include_report_split<'a>(
    context: &'a context::ProjectContext,
    context_for: &dyn Fn(&str) -> &'a context::ProjectContext,
    c_files: &[String],
) -> std::sync::Arc<context::IncludeReport> {
    let Some(outside) = context.outside_configuration.as_deref() else {
        return std::sync::Arc::clone(&context.include_report);
    };
    // Every file those sources reach in their own context: a generated
    // header is usually included by a project header (outside.c -> common.h
    // -> config.h), whose row names common.h.
    let mut reached: std::collections::HashSet<String> = c_files
        .iter()
        .filter(|f| std::ptr::eq(context_for(f), outside))
        .map(|f| compile_commands::real_path(std::path::Path::new(f)))
        .collect();
    if reached.is_empty() {
        return std::sync::Arc::clone(&context.include_report);
    }
    let mut stack: Vec<String> = reached.iter().cloned().collect();
    while let Some(file) = stack.pop() {
        for next in outside.include_edges.get(&file).into_iter().flatten() {
            if reached.insert(next.clone()) {
                stack.push(next.clone());
            }
        }
    }
    let outside_sources = reached;
    let mut report = (*context.include_report).clone();
    report.unresolved.extend(
        outside
            .include_report
            .unresolved
            .iter()
            .filter(|row| outside_sources.contains(&row.includer))
            .cloned(),
    );
    report.unresolved.sort();
    report.unresolved.dedup();
    report
        .excluded_refused
        .extend(outside.include_report.excluded_refused.iter().cloned());
    report.excluded_refused.sort();
    report.excluded_refused.dedup_by(|a, b| a.path == b.path);
    std::sync::Arc::new(report)
}

/// Tell `rule` which rules this scan runs on the file at hand: those the
/// manifest enables, less any abandoned for the scan
/// (`CertRule::set_enabled_rules`).
fn tell_running_rules<R: crate::rules::CertRule + ?Sized>(
    rule: &R,
    manifest: &RuleManifest,
    escalation: &containment::Escalation,
) {
    rule.set_enabled_rules(&|id| manifest.is_enabled(id) && !escalation.abandoned(id));
}

/// Drop every finding of a rule the scan abandoned (`containment`), active
/// and suppressed alike, and return those rules. All of them, not only the
/// ones after the decision, so parallel scheduling cannot change the output.
///
/// The abandoned rule's per-file failures go too: which of its files were
/// reached before the decision depends on scheduling, so the one
/// "abandoned" entry stands for them, and the reported set is the same on
/// every run. MEM31-C's deallocator-candidate rows are part of its output
/// and are withheld with it.
fn withhold_abandoned(
    escalation: &containment::Escalation,
    violations: &mut Vec<RuleViolation>,
    suppressed: &mut Vec<SuppressedViolation>,
    failures: &mut Vec<containment::ScanFailure>,
) -> Vec<String> {
    let abandoned = escalation.abandoned_rules();
    if !abandoned.is_empty() {
        violations.retain(|v| !abandoned.contains(&v.rule_id));
        suppressed.retain(|s| !abandoned.contains(&s.violation.rule_id));
        failures.retain(|f| {
            f.rule_id
                .as_ref()
                .is_none_or(|rule| !abandoned.contains(rule))
        });
        if abandoned.iter().any(|r| r == "MEM31-C") {
            deallocator_candidates::discard_all();
        }
    }
    abandoned
}

/// Load or compute the cross-file project context: prescan cache, directory
/// prescan or sibling-header scan, #include resolution, and optional cache save.
#[allow(clippy::too_many_arguments)]
fn load_project_context(
    project_source: &ProjectSource,
    progress: Option<&dyn ProgressReporter>,
    directories: &[String],
    include_paths: &[String],
    diff_only: bool,
    save_prescan: Option<&str>,
    load_prescan: Option<&str>,
    compile_db: Option<&compile_commands::CompileDb>,
    header_lookup: &include_names::HeaderLookup,
    scope: &ScanScope,
    data_model: crate::settings::IntFacts,
    generated: Option<&generated_headers::GeneratedHeaders>,
) -> Result<(
    context::ProjectContext,
    Option<generated_headers::Membership>,
)> {
    // The globs the prescan leaves out, as a cache records them, and the
    // ignore built from exactly those: a context built without them holds
    // other definitions. toolchain.toml's ignores are report-only.
    let prescan_scope = scope.prescan_scope();
    let prescan_scope_key = if prescan_scope.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&prescan_scope)?
    };
    let prescan_ignore = path_ignore(prescan_scope)?;
    let root = project_source.get_root_path().to_string();
    let scoped_out = |path: &std::path::Path, base: &str| {
        prescan::is_scoped_out(&prescan_ignore, &root, base, path)
    };
    // A declared build configuration decides which conditional definitions the
    // collectors below may keep, so it has to be in force BEFORE prescan runs
    // -- unlike the `-D` macro *values*, which are folded in at the end because
    // real source must win over a build flag. Same database, two questions, two
    // orderings: see `dead_regions::declare_scan_profile`. A context restored
    // with --load-prescan was built under whatever profile the saving run
    // declared; the declaration here still governs the per-file collection the
    // rules do, which is the same split --load-prescan already lives with.
    if let Some(db) = compile_db {
        let declared = db.declared_macro_state();
        if !declared.is_empty() {
            dead_regions::declare_scan_profile(declared).map_err(|e| anyhow::anyhow!(e))?;
        }
    }

    // The settings the facts collected below depend on: a cache records them
    // and is refused under different ones. `prescan_scope` is always supplied,
    // "" when the prescan leaves nothing out, since only the keys given here
    // are compared: a cache built leaving files out must be refused by a run
    // that leaves nothing out, and the reverse. A glob may hold a comma, so
    // the list is encoded as JSON.
    let built_under = std::collections::BTreeMap::from([
        (
            "include_names".to_string(),
            header_lookup.mode().to_string(),
        ),
        ("prescan_scope".to_string(), prescan_scope_key),
        // The limit macros and sizeof the macro constants are resolved with:
        // every integer fact, not a data model's name, since a project may override
        // any of them. No implicit value is registered, so a cache built when
        // the data model alone decided them is refused rather than guessed.
        ("int_facts".to_string(), data_model.fingerprint()),
        // A declared closed program closes caller sets, which the caller-set
        // proofs aggregated into the summaries read.
        (
            "closed_program".to_string(),
            crate::settings::closure::declared().to_string(),
        ),
        // A context split around one set of generated headers is not the
        // context for another, nor for none.
        (
            "generated_headers".to_string(),
            generated.map_or_else(String::new, |g| g.fingerprint()),
        ),
        // A file the input guard refuses contributes no facts, so the limits
        // it refuses by decide what the context holds.
        (
            "max_file_size".to_string(),
            input_guard::max_file_size_key(),
        ),
        (
            "max_nesting_depth".to_string(),
            input_guard::max_nesting_depth_key(),
        ),
        ("parse_budget".to_string(), input_guard::parse_budget_key()),
        // A selected thread-API profile brings its kernel's heap
        // (`thread_api::profile_deallocator`), which the summaries' frees
        // are proved with, as the memory declarations below are.
        (
            "thread_profiles".to_string(),
            crate::settings::threads::declared().profile_key(),
        ),
        // The thread-creation functions in force decide which entry
        // functions root the concurrency-reachable set.
        (
            "thread_spawns".to_string(),
            crate::settings::threads::declared().spawn_key(),
        ),
    ]);

    let mut context = if let Some(cache_path) = load_prescan {
        let path = std::path::Path::new(cache_path);
        if path.exists() {
            if let Some(reporter) = progress {
                reporter.report_prescan_start(0);
            }
            let mut ctx = context::ProjectContext::load_from_file(path)?;
            ctx.check_built_under(&built_under, path)?;
            // The cache's include report describes the host that saved it;
            // this run reports its own resolution, or none.
            ctx.include_report = Default::default();
            let declared = crate::settings::memory::declared();
            if ctx.memory_declarations != *declared {
                anyhow::bail!(
                    "prescan cache {} was built under allocator/deallocator declarations \
                     {:?}, and this run declares {:?}; re-create it with --save-prescan",
                    cache_path,
                    ctx.memory_declarations,
                    declared
                );
            }
            if let Some(reporter) = progress {
                reporter.report_prescan_complete(ctx.known_functions.len());
            }
            ctx
        } else {
            anyhow::bail!("Prescan cache file not found: {}", cache_path);
        }
    } else if directories.is_empty() {
        // No -d: the target is its own context. Prescan the scan set itself
        // (every C file in the target, not the --diff subset -- unmodified
        // files are exactly the context a diff needs) as if `-d <target>`
        // had been given, so a first-touch `aurora-lint foo.c` has seen the
        // definitions in the file it is about to analyse. Before this, a
        // single-file target got only its sibling headers' declarations and
        // a directory target nothing at all, producing findings that
        // vanished the moment the same directory was named with -d. -d remains
        // the way to add context from OUTSIDE the target.
        let mut files: Vec<std::path::PathBuf> = project_source
            .get_c_files()?
            .into_iter()
            .map(std::path::PathBuf::from)
            .collect();
        if let Some(dir) = project_source.prescan_dir() {
            files.extend(prescan::sibling_headers(&dir));
        }
        files.retain(|f| !scoped_out(f, &root));
        prescan::prescan_files(files, progress, data_model)?
    } else {
        prescan::prescan_directories(directories, progress, &scoped_out, data_model)?
    };

    // Stamp only a context built here. A loaded one keeps the record it was
    // saved with (already checked above), so re-saving it never claims
    // settings it was not built under.
    if load_prescan.is_none() {
        context.built_under = built_under;
    }

    // With build-generated headers, the same prescan yields two contexts: this
    // one, which resolves every header, for the files the build configuration
    // compiles, and one with the generated headers withheld for every other
    // file -- the context it would have had if they were missing
    // (`generated_headers`). A cache saved split carries both.
    // The copy is cheap (the tables are shared until written); the second
    // resolution below runs only if some scanned file needs it.
    let mut outside = match generated {
        None => None,
        Some(_) if load_prescan.is_none() => Some(context.clone()),
        Some(_) => context
            .outside_configuration
            .take()
            .map(Arc::unwrap_or_clone),
    };
    let withholding = generated.map(|g| header_lookup.withholding(Arc::clone(&g.files)));
    let mut members: Option<generated_headers::Membership> = None;

    // Resolve #include directives: a "quoted" one against its includer's
    // directory, then the search paths, and the build's forced includes.
    // Always, since the includer's directory needs no flag: a plain scan of
    // a directory still knows which of its headers each file reaches.
    let forced_includes: &[String] = compile_db.map_or(&[], |db| &db.forced_includes);
    {
        let mut c_files = if diff_only {
            project_source.get_modified_c_files()?
        } else {
            project_source.get_c_files()?
        };
        // A file the scope leaves out of the prescan is no includer either:
        // resolving its #includes would fold in the headers only it reads,
        // and their definitions would stand for the functions other files
        // call. A header an in-scope file includes is still read.
        c_files.retain(|f| !scoped_out(std::path::Path::new(f), &root));
        // The project is the tree being scanned plus any -d directory: a
        // search root outside it cannot make an unresolvable include a
        // *project* header.
        let mut project_roots: Vec<String> = vec![project_source.get_root_path().to_string()];
        project_roots.extend(directories.iter().cloned());
        // Only the scan set's #includes are resolved: a -d directory the
        // target does not cover holds files whose own #includes stay
        // unread, and so may hold an includer the graph never records.
        let partial = diff_only || seeds_narrower_than(project_source.get_root_path(), directories);
        context.include_graph_partial = partial;
        if let Some(outside) = outside.as_mut() {
            outside.include_graph_partial = partial;
        }
        prescan::resolve_includes_scoped(
            &c_files,
            forced_includes,
            include_paths,
            &project_roots,
            &mut context,
            progress,
            data_model,
            header_lookup,
            &scoped_out,
        )?;
        // Only a file the configuration does not compile reads the second
        // context; when every scanned source is compiled, there is none.
        if let Some(gen) = generated {
            let membership = membership_of(compile_db, &context).with_arms(
                compile_db,
                gen,
                &context.include_edges,
                &context.include_report.outside_headers,
                &c_files,
            );
            let needed = membership.has_arms()
                || c_files.iter().any(|f| {
                    crate::files::is_c_translation_unit(f)
                        && !membership.contains(std::path::Path::new(f))
                });
            members = Some(membership);
            if !needed {
                outside = None;
            } else if outside.is_none() {
                anyhow::bail!(
                    "prescan cache {} holds no context for files outside the build \
                     configuration; re-create it with --save-prescan",
                    load_prescan.unwrap_or_default()
                );
            }
        }
        if let (Some(outside), Some(lookup)) = (outside.as_mut(), withholding.as_ref()) {
            prescan::resolve_includes_scoped(
                &c_files,
                forced_includes,
                include_paths,
                &project_roots,
                outside,
                None,
                data_model,
                lookup,
                &scoped_out,
            )?;
        }
    }

    // Fold in the build's `-D` macro state last, so that any macro the real
    // source already defined wins over a command-line flag of the same name
    // (see `compile_commands`' gap-filling invariant). Runs before the cache
    // save so a saved prescan carries the same context a live run would build.
    if let Some(db) = compile_db {
        db.merge_defines_into(&mut context, data_model)?;
        if let Some(outside) = outside.as_mut() {
            db.merge_defines_into(outside, data_model)?;
        }
    }

    // Every alias is known now: keep only the call counts that can rule one
    // out (`ProjectContext::as_seen_from`).
    context.retain_alias_call_arities();
    if let Some(mut outside) = outside {
        outside.retain_alias_call_arities();
        // The second context resolves includes too. A header it could not
        // read is this scan's to report (ADR-0017), and, like any other
        // prescan failure, keeps the cache from being saved.
        context
            .prescan_failures
            .append(&mut outside.prescan_failures);
        context.prescan_failures.sort();
        context.prescan_failures.dedup();
        context.outside_configuration = Some(Arc::new(outside));
    }

    // Save prescan cache if requested (after prescan + include resolution).
    // Not when the prescan is incomplete: a later scan loading the cache
    // would inherit the missing facts without knowing (ADR-0017). This scan
    // reports the failures and exits 3; the cache simply does not exist.
    if let Some(cache_path) = save_prescan.filter(|_| !context.prescan_failures.is_empty()) {
        eprintln!(
            "Warning: not saving the prescan cache to {cache_path}: the prescan of {} file(s) \
             did not complete",
            context.prescan_failures.len()
        );
    } else if let Some(cache_path) = save_prescan {
        context.save_to_file(std::path::Path::new(cache_path))?;
        eprintln!(
            "Saved prescan cache ({} functions, {} summaries) to: {}",
            context.known_functions.len(),
            context.function_summaries.len(),
            cache_path,
        );
    }

    // Without include resolution the two contexts are one: membership still
    // says which files read which.
    if generated.is_some() && members.is_none() {
        members = Some(membership_of(compile_db, &context));
    }
    Ok((context, members))
}

/// The `.c` files the database's configuration compiles; with no database,
/// none, so every file reads the context without generated headers.
fn membership_of(
    compile_db: Option<&compile_commands::CompileDb>,
    context: &context::ProjectContext,
) -> generated_headers::Membership {
    compile_db.map_or_else(generated_headers::Membership::default, |db| {
        generated_headers::Membership::of(db, &context.include_edges)
    })
}

/// Hand the cross-file context to the rules this scan will actually run.
///
/// Every file gets a fresh registry (see the per-file loops above), and most
/// rules take the context by deep-copying the parts they read -- function
/// summaries, macro tables, an inverted call graph -- into their own cells.
/// Offering it to all ~300 registered rules made that copy the dominant cost
/// of a scan: on a Juliet CWE directory it outweighed parsing, CFG/VRA and
/// the enabled rules' own checks combined by an order of magnitude, and it
/// grew with every rule that learned to read a new context table. Only a
/// rule the manifest enables is ever asked to check a file, so only those
/// receive the context.
///
/// The settings go to every enabled rule unconditionally; the context only
/// when the pre-scan found cross-file data, since some rules read "a context
/// was set" as "the project's function set is known".
fn set_project_context_for_enabled(
    registry: &RuleRegistry,
    manifest: &RuleManifest,
    context: &context::ProjectContext,
) {
    let has_cross_file_data = context.has_cross_file_data();
    for (rule_id, _) in manifest.enabled_rules() {
        if let Some(rule) = registry.get_rule(rule_id) {
            rule.set_analysis_settings(&context.settings);
            if has_cross_file_data {
                rule.set_project_context(context);
            }
        }
    }
}

/// Name each enabled rule that stands down in some of the scanned files, with
/// the project, where and why. A rule only sees the context when the prescan
/// found cross-file data (`set_project_context_for_enabled`), so only then
/// can it have switched itself off.
fn warn_stand_downs(
    registry: &RuleRegistry,
    manifest: &RuleManifest,
    context: &context::ProjectContext,
    project: &str,
    files: &[String],
) {
    if !context.has_cross_file_data() {
        return;
    }
    for (rule_id, _) in manifest.enabled_rules() {
        if let Some(reason) = registry
            .get_rule(rule_id)
            .and_then(|rule| rule.stand_down_report(context, files))
        {
            eprintln!("Warning: {rule_id} in {project}: {reason}");
        }
    }
}

/// Warn about rules that are enabled in the manifest but have no implementation.
fn warn_unimplemented_rules(manifest: &RuleManifest, registry: &RuleRegistry) {
    let mut unimplemented_rules = Vec::new();
    for (rule_id, _) in manifest.enabled_rules() {
        if registry.get_rule(rule_id).is_none() {
            unimplemented_rules.push(rule_id.clone());
        }
    }

    if !unimplemented_rules.is_empty() {
        eprintln!("Warning: The following rules are enabled in manifest but not implemented:");
        for rule_id in &unimplemented_rules {
            eprintln!("  - {}", rule_id);
        }
        eprintln!("These rules will be skipped during analysis.\n");
    }
}

/// Collect the C files to analyze: gather (all or modified), drop ignored
/// matches (`toolchain.toml` `[ignore].paths` plus `excludes`, the globs
/// whose files get no findings), then sort by size descending for LPT
/// scheduling.
fn collect_c_files(
    project_source: &ProjectSource,
    diff_only: bool,
    excludes: &[String],
) -> Result<Vec<String>> {
    let mut c_files = if diff_only {
        project_source.get_modified_c_files()?
    } else {
        project_source.get_c_files()?
    };

    let removed = drop_ignored(project_source, &mut c_files, excludes)?;
    if removed > 0 {
        eprintln!("Excluded {} file(s) matching ignore patterns", removed);
    }

    // LPT scheduling: sort files by size descending so largest files are dispatched first.
    // Combined with par_bridge() demand-driven dispatch, this follows Graham's LPT
    // heuristic (1969) for makespan minimization. File size is only a proxy for a file's
    // processing time, so LPT's (4/3 - 1/3m) bound does not carry over; what holds is list
    // scheduling's 2 - 1/m, which any dispatch order achieves.
    c_files
        .sort_by_cached_key(|f| std::cmp::Reverse(fs::metadata(f).map(|m| m.len()).unwrap_or(0)));

    Ok(c_files)
}

/// Drop files matching a project-wide `toolchain.toml` ignore or an
/// --exclude/--report-exclude path glob (e.g. checked-in amalgamations or
/// test harnesses), returning how many went. Whether they still feed the
/// cross-file prescan is the scope's other half (`ScanScope::prescan_globs`).
fn drop_ignored(
    project_source: &ProjectSource,
    c_files: &mut Vec<String>,
    excludes: &[String],
) -> Result<usize> {
    let ignore = build_path_ignore(project_source, excludes)?;
    let root = project_source.get_root_path();
    let before = c_files.len();
    c_files.retain(|f| !ignore.is_ignored(std::path::Path::new(&relative_to_root(f, root))));
    Ok(before - c_files.len())
}

/// Builds the combined ignore matcher from `toolchain.toml`'s shared
/// `[ignore].paths` (discovered by walking up from the project root) and the
/// CLI's report-excluding globs, so a project's file/directory ignores can be
/// expressed once instead of only via the command line on every invocation.
fn build_path_ignore(
    project_source: &ProjectSource,
    excludes: &[String],
) -> Result<lang_parsing_substrate::PathIgnore> {
    let mut patterns: Vec<String> = Vec::new();
    let root = std::path::Path::new(project_source.get_root_path());
    if let Some(toolchain) = crate::toolchain::ToolchainConfig::discover(root)? {
        patterns.extend(toolchain.ignore.paths);
    }
    patterns.extend(excludes.iter().cloned());
    path_ignore(patterns)
}

/// The ignore matcher for `patterns`, skipping (with a warning) any that is
/// not a valid glob. A pattern's file extension matches in any case, as
/// discovery already does, so `*.c` also ignores `A.C`; directory names and
/// the rest of the file name stay case-sensitive.
fn path_ignore(patterns: Vec<String>) -> Result<lang_parsing_substrate::PathIgnore> {
    // Validate patterns individually so one bad glob doesn't discard every
    // other ignore pattern (toolchain.toml's included).
    let valid: Vec<String> = patterns
        .into_iter()
        .filter(|p| {
            let ok = lang_parsing_substrate::PathIgnore::with_extension_case_folded([p.as_str()])
                .is_ok();
            if !ok {
                eprintln!("Warning: invalid ignore glob '{}'", p);
            }
            ok
        })
        .collect();

    lang_parsing_substrate::PathIgnore::with_extension_case_folded(&valid)
        .map_err(|e| anyhow::anyhow!("Invalid ignore glob pattern: {e}"))
}

/// Strips `root` (and a leading path separator) from `path`, and normalizes
/// to `/` separators, so a pattern like `"vendor/**"` in `toolchain.toml`
/// matches regardless of whether the project was opened with an absolute or
/// relative path — glob patterns anchor to the start of the matched string.
fn relative_to_root(path: &str, root: &str) -> String {
    let normalized = path.replace('\\', "/");
    let root_normalized = root.replace('\\', "/");
    normalized
        .strip_prefix(&root_normalized)
        .map(|s| s.trim_start_matches('/').to_string())
        .unwrap_or(normalized)
}

/// Build a suppression manager, loading the TOML suppression file if provided
/// or auto-detected at `<root>/suppress.toml` — the shared, all-tools file
/// from `lang_parsing_substrate/docs/unified-config-spec.md` — falling back
/// to the legacy `<root>/.aurora-lint-suppress.toml` and `<root>/.sqc-suppress.toml`
/// names if `suppress.toml` isn't present (all are parsed with the same
/// `[[suppress]]` schema).
fn build_suppression_manager(
    suppress_file: Option<&str>,
    project_source: &ProjectSource,
) -> Result<SuppressionManager> {
    let mut suppression_manager = SuppressionManager::new();

    let toml_path = suppress_file.map(String::from).or_else(|| {
        let root = std::path::Path::new(project_source.get_root_path());
        [
            root.join("suppress.toml"),
            root.join(".aurora-lint-suppress.toml"),
            root.join(".sqc-suppress.toml"),
        ]
        .into_iter()
        .find(|p| p.exists())
        .and_then(|p| p.to_str().map(String::from))
    });
    if let Some(ref path) = toml_path {
        match suppression_manager.load_from_toml(path) {
            Ok(count) => {
                let wc = suppression_manager.wildcard_count();
                if wc > 0 {
                    eprintln!(
                        "Loaded {} suppressions ({} wildcard) from {}",
                        count, wc, path
                    );
                } else {
                    eprintln!("Loaded {} suppressions from {}", count, path);
                }
            }
            Err(e) => anyhow::bail!(e),
        }
    }

    Ok(suppression_manager)
}

/// Total order on violations, so two runs of one binary over one tree
/// export byte-identical files. `(file, line, column, rule_id)` alone is
/// not total: a rule that reports two messages at one site, or emits the
/// same finding twice, leaves those records in whatever order the worker
/// threads finished, and a `cmp` of two exports fails on every pair of
/// runs even when nothing changed. Records equal on every field
/// here are indistinguishable in any export, so their relative order does
/// not matter.
fn violation_order(a: &RuleViolation, b: &RuleViolation) -> std::cmp::Ordering {
    a.file_path
        .cmp(&b.file_path)
        .then(a.line.cmp(&b.line))
        .then(a.column.cmp(&b.column))
        .then(a.rule_id.cmp(&b.rule_id))
        .then(a.message.cmp(&b.message))
        .then(a.suggestion.cmp(&b.suggestion))
        .then(a.requires_manual_review.cmp(&b.requires_manual_review))
}

/// Order both result vectors by [`violation_order`]. Called on the
/// sequential path as well as the parallel one, so `-j 1` and `-j N`
/// produce the same bytes, and on `suppressed` too, since SARIF exports
/// it alongside the active findings.
fn sort_for_deterministic_output(
    violations: &mut [RuleViolation],
    suppressed: &mut [SuppressedViolation],
) {
    violations.sort_by(violation_order);
    suppressed.sort_by(|a, b| {
        violation_order(&a.violation, &b.violation).then(a.justification.cmp(&b.justification))
    });
}

/// Whether a scan would have nothing to analyse in this file: it is a header
/// written in C++, which [`analyze_one_file`] skips as not being C. A file
/// that cannot be read as source is not skipped: it is a selected file, and
/// the scan refuses it (ADR-0017 decision 9).
///
/// A header whose C++ parse reaches its budget is not skipped either: it is
/// undecided, and [`analyze_one_file`] refuses it.
fn skipped_as_not_c(file_path: &str) -> bool {
    crate::files::is_c_header(file_path)
        && crate::parser::read_source_or_transcode(file_path).is_ok_and(|source| {
            lang_parsing_substrate::sniff_header_with_budget(
                source.as_bytes(),
                input_guard::parse_budget(),
            ) == lang_parsing_substrate::HeaderSniff::Cpp
        })
}

/// Parse and run all enabled rules over a single file, partitioning findings
/// into active and suppressed. Shared by the parallel and sequential drivers.
///
/// When `per_rule_progress` is set (sequential mode), cancellation is checked
/// and progress reported before each rule; parallel mode reports once per file
/// in the caller instead.
#[allow(clippy::too_many_arguments)]
fn analyze_one_file(
    file_path: &str,
    parser: &mut CParser,
    file_registry: &RuleRegistry,
    manifest: &RuleManifest,
    context: &context::ProjectContext,
    needs_vra: bool,
    suppression_manager: &mut SuppressionManager,
    escalation: &containment::Escalation,
    progress: Option<&dyn ProgressReporter>,
    file_idx: usize,
    total_files: usize,
    per_rule_progress: bool,
) -> (
    Vec<RuleViolation>,
    Vec<SuppressedViolation>,
    Vec<containment::ScanFailure>,
) {
    let mut file_violations = Vec::new();
    let mut file_suppressed = Vec::new();
    let mut file_failures = Vec::new();

    let parsed = match parser.parse_file_with_original(file_path) {
        Ok(parsed) => Some(parsed),
        // Parsed but refused (ADR-0017): reported like a refusal before it.
        Err(e) if e.downcast_ref::<input_guard::Refusal>().is_some() => {
            if let Some(refusal) = e.downcast_ref::<input_guard::Refusal>() {
                file_failures.push(containment::ScanFailure::refused(file_path, refusal));
            }
            None
        }
        Err(e) => {
            // Read and decode failures arrive as refusals above. What is left
            // is the parser producing no tree at all, which it does only on a
            // timeout or cancellation the scan never sets: an internal error.
            // The file contributes nothing, and that is reported as a failed
            // file (ADR-0017 decision 1), never as a warning beside a clean
            // exit.
            file_failures.push(containment::ScanFailure::new(
                containment::Stage::File,
                file_path,
                None,
                containment::Failure {
                    cause: containment::Cause::Panic,
                    message: format!("{:#}", e),
                    location: None,
                },
            ));
            None
        }
    };
    if let Some((tree, source, original)) = parsed {
        // Where the parser respelled `_Thread_local`, a message quoting the
        // line is given the user's spelling back.
        let respelled = thread_local_keyword::respelled_sites(&original, &source);
        // Where the parser moved a trailing attribute in front of its
        // declarator, a finding's column and quoted text are put back.
        let moved_attributes = trailing_attribute::rewritten_sites(&original, &source);
        // A `.h` file is ambiguous between C and C++ by extension alone; a
        // header written entirely in C++ (a vendored C++ wrapper API
        // shipped alongside a C library, e.g. mosquitto's
        // libmosquittopp.h) parses under tree-sitter-c anyway, producing
        // ERROR-node garbage that several independent C-oriented rules
        // (DCL15-C, DCL19-C, DCL20-C, MSC13-C, WIN04-C, API02-C, EXP37-C)
        // have each misread as real C declarations. Detect and
        // skip such files entirely rather than analyzing nonsense --
        // aurora-lint is CERT-C only, so a file that can only be C++ is out
        // of scope, not a source of findings.
        if crate::files::is_c_header(file_path) {
            match lang_parsing_substrate::sniff_header_with_budget(
                source.as_bytes(),
                input_guard::parse_budget(),
            ) {
                lang_parsing_substrate::HeaderSniff::C => {}
                // The C++ parse reached its budget, so whether the header is
                // C was not decided: refused, never guessed (ADR-0017).
                lang_parsing_substrate::HeaderSniff::Undecided(exceeded) => {
                    file_failures.push(containment::ScanFailure::refused(
                        file_path,
                        &input_guard::over_budget(exceeded),
                    ));
                    return (file_violations, file_suppressed, file_failures);
                }
                _ => {
                    containment::note_skipped(file_path);
                    return (file_violations, file_suppressed, file_failures);
                }
            }
        }

        let root_node = tree.root_node();

        // CFGs for every function definition in this file, plus VRA if any
        // enabled rule needs it. The generated fixture tests build their state
        // through this same call (this repo).
        let analysis = build_file_analysis(
            std::path::Path::new(file_path),
            &root_node,
            &source,
            context,
            needs_vra,
        );

        // Extract suppressions from the current file. The inactive-branch
        // ranges come from the text the rules read. The comments come from
        // the file's own text, and matching a suppression's hash below reads
        // it too, as the suppression writers hash it: a repair pass keeps
        // lines and length but not always content.
        suppression_manager.extract_from_source(file_path, &source, &original);

        for (rule_id, rule_config) in manifest.enabled_rules() {
            // Sequential mode: check cancellation and report progress per rule
            if per_rule_progress {
                if let Some(reporter) = progress {
                    if reporter.is_cancelled() {
                        break;
                    }
                    reporter.report_file(file_idx + 1, total_files, file_path, rule_id);
                }
            }

            // Check if rule is implemented
            if let Some(rule) = file_registry.get_rule(rule_id) {
                // Skip rules that don't apply to this file type (e.g. header-only rules)
                if !rule.applies_to_file(file_path) {
                    continue;
                }
                // Provide CFGs for flow-sensitive rules (e.g. EXP34-C) and
                // VRA results for integer-range-sensitive ones.
                // A rule that has failed on enough files is abandoned for
                // the scan (`containment::Escalation`).
                if escalation.abandoned(rule_id) {
                    continue;
                }
                analysis.apply_to(rule);
                tell_running_rules(rule, manifest, escalation);
                // A crash or a runaway in one rule costs that rule's findings
                // for this file, not the scan (`containment`, ADR-0017).
                let rollback = deallocator_candidates::pending_len();
                let label = format!("{rule_id} on {file_path}");
                let mut rule_violations = match containment::contain(&label, || {
                    test_failure_hook(rule_id);
                    rule.check(&root_node, &source)
                }) {
                    Ok(found) => found,
                    Err(failure) => {
                        deallocator_candidates::truncate_pending(rollback);
                        escalation.record(rule_id, file_path);
                        file_failures.push(containment::ScanFailure::new(
                            containment::Stage::Rule,
                            file_path,
                            Some(rule_id),
                            failure,
                        ));
                        continue;
                    }
                };

                // Set file path and severity on all violations
                for v in &mut rule_violations {
                    v.file_path = file_path.to_string();
                    v.debug_assert_located();
                    thread_local_keyword::restore_in_finding(v, &original, &source, &respelled);
                    trailing_attribute::restore_in_finding(
                        v,
                        &original,
                        &source,
                        &moved_attributes,
                    );
                    v.severity = rule_config
                        .severity
                        .clone()
                        .unwrap_or_else(|| rule.severity());
                }

                // Partition into active and suppressed violations
                for v in rule_violations {
                    if let Some(j) = suppression_manager
                        .should_suppress(file_path, rule_id, v.line, &original, &v.message)
                    {
                        file_suppressed.push(SuppressedViolation {
                            justification: j.to_string(),
                            violation: v,
                        });
                    } else {
                        file_violations.push(v);
                    }
                }
            }
        }
        for (rule_id, _) in manifest.enabled_rules() {
            if let Some(rule) = file_registry.get_rule(rule_id) {
                FileAnalysis::release_from(rule);
            }
        }
        deallocator_candidates::flush_file(file_path);
    }

    (file_violations, file_suppressed, file_failures)
}

/// The findings `file_path` would have against `outside`, the context
/// without generated headers, for the lines of a member file its
/// configuration does not compile. A second pass over the same file: its
/// suppression bookkeeping and deallocator candidates are discarded, since
/// the first pass already recorded the file.
#[allow(clippy::too_many_arguments)]
fn analyze_outside_arms(
    file_path: &str,
    parser: &mut CParser,
    manifest: &RuleManifest,
    outside: &context::ProjectContext,
    needs_vra: bool,
    suppression_manager: &SuppressionManager,
    escalation: &containment::Escalation,
    total_files: usize,
) -> (
    Vec<RuleViolation>,
    Vec<SuppressedViolation>,
    Vec<containment::ScanFailure>,
) {
    let registry = RuleRegistry::new();
    let local = outside.as_seen_from(std::path::Path::new(file_path));
    let file_context = local.as_ref().unwrap_or(outside);
    set_project_context_for_enabled(&registry, manifest, file_context);
    let mut supp = suppression_manager.clone();
    deallocator_candidates::discarding(|| {
        analyze_one_file_contained(
            file_path,
            parser,
            &registry,
            manifest,
            file_context,
            needs_vra,
            &mut supp,
            escalation,
            None,
            0,
            total_files,
            false,
        )
    })
}

/// One file's (first) pass in a parallel scan: refused input reported, a
/// parser and rule registry of its own, analysed against `base` (narrowed to
/// what the file can see), progress reported.
#[allow(clippy::too_many_arguments)]
fn first_pass_item(
    file_path: &str,
    progress: Option<&dyn ProgressReporter>,
    repair: &Arc<unknown_identifier_recovery::RepairMacros>,
    base: &context::ProjectContext,
    manifest: &RuleManifest,
    needs_vra: bool,
    suppression_manager: &SuppressionManager,
    escalation: &containment::Escalation,
    total_files: usize,
    file_counter: &AtomicUsize,
) -> FileResult {
    if progress.is_some_and(|r| r.is_cancelled()) {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    // Not source text, or too large: skipped and reported, never parsed
    // (ADR-0017).
    if let Err(refusal) = input_guard::admit(std::path::Path::new(file_path)) {
        let failure = containment::ScanFailure::refused(file_path, &refusal);
        return (Vec::new(), Vec::new(), vec![failure]);
    }
    let _permit = input_guard::large_file_permit(std::path::Path::new(file_path));
    let Ok(mut parser) = CParser::new() else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    parser.set_repair_macros(Arc::clone(repair));
    let file_registry = RuleRegistry::new();
    // The context this file may use, which is the shared one unless the file
    // defines a name some other file also defines `static`.
    let local = base.as_seen_from(std::path::Path::new(file_path));
    let file_context = local.as_ref().unwrap_or(base);
    set_project_context_for_enabled(&file_registry, manifest, file_context);
    let mut file_supp = suppression_manager.clone();
    let result = analyze_one_file_contained(
        file_path,
        &mut parser,
        &file_registry,
        manifest,
        file_context,
        needs_vra,
        &mut file_supp,
        escalation,
        None,
        0,
        total_files,
        false,
    );
    let completed = file_counter.fetch_add(1, Ordering::Relaxed) + 1;
    if let Some(reporter) = progress {
        reporter.report_file(completed, total_files, file_path, "");
    }
    result
}

/// A member file's second pass as a work item of its own: a parser of its
/// own with the second context's repair macros, under the same input guard
/// as the first (ADR-0017). A file the guard refuses is reported by its
/// first pass and never parsed.
#[allow(clippy::too_many_arguments)]
fn second_pass_item(
    file_path: &str,
    progress: Option<&dyn ProgressReporter>,
    repair: &Arc<unknown_identifier_recovery::RepairMacros>,
    manifest: &RuleManifest,
    outside: &context::ProjectContext,
    needs_vra: bool,
    suppression_manager: &SuppressionManager,
    escalation: &containment::Escalation,
    total_files: usize,
) -> FileResult {
    if progress.is_some_and(|r| r.is_cancelled())
        || input_guard::admit(std::path::Path::new(file_path)).is_err()
    {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let _permit = input_guard::large_file_permit(std::path::Path::new(file_path));
    let Ok(mut parser) = CParser::new() else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    parser.set_repair_macros(Arc::clone(repair));
    analyze_outside_arms(
        file_path,
        &mut parser,
        manifest,
        outside,
        needs_vra,
        suppression_manager,
        escalation,
        total_files,
    )
}

/// One file's findings, suppressed findings and failures.
type FileResult = (
    Vec<RuleViolation>,
    Vec<SuppressedViolation>,
    Vec<containment::ScanFailure>,
);

/// The per-file results of a parallel scan, with each split file's two
/// passes paired and merged by line (`compiled_of` gives its compiled
/// lines); `(file, second_pass, result, not-converged counts)` in, one
/// result per file out. A split file's passes add their counts to the scan's
/// once ([`once_per_file`]).
fn pair_passes(
    results: Vec<(&String, bool, FileResult, Option<containment::NotConverged>)>,
    compiled_of: &dyn Fn(&str) -> Option<Arc<Vec<bool>>>,
) -> Vec<FileResult> {
    type Pass = (FileResult, Option<containment::NotConverged>);
    let mut seconds: HashMap<String, Pass> = HashMap::new();
    let mut firsts = Vec::with_capacity(results.len());
    for (file_path, second_pass, result, counts) in results {
        if second_pass {
            seconds.insert(file_path.clone(), (result, counts));
        } else {
            firsts.push((file_path, (result, counts)));
        }
    }
    firsts
        .into_iter()
        .map(|(file_path, (result, counts))| {
            let second = seconds.remove(file_path.as_str());
            let second_counts = second.as_ref().and_then(|(_, c)| c.clone());
            containment::add_not_converged(&once_per_file(
                counts.unwrap_or_default(),
                second_counts.unwrap_or_default(),
            ));
            match (compiled_of(file_path), second) {
                (Some(compiled), Some((other, _))) => {
                    merge_by_arms(file_path, result, other, &compiled)
                }
                _ => result,
            }
        })
        .collect()
}

/// One file's not-converged counts from its two passes: each analysis as
/// often as the pass that stopped short more often, since both passes read
/// the same functions.
fn once_per_file(
    first: containment::NotConverged,
    second: containment::NotConverged,
) -> containment::NotConverged {
    let mut out = first;
    for (what, n) in second {
        let at = out.entry(what).or_insert(0);
        *at = (*at).max(n);
    }
    out
}

/// One file's findings from its two passes: `inside`'s on the lines its
/// configuration compiles (`compiled`, indexed from 1), `outside`'s on the
/// rest. A finding located in another file keeps the first pass's. A
/// failure is reported once per stage and rule: the second pass's only when
/// the first did not have it.
fn merge_by_arms(
    file_path: &str,
    inside: (
        Vec<RuleViolation>,
        Vec<SuppressedViolation>,
        Vec<containment::ScanFailure>,
    ),
    outside: (
        Vec<RuleViolation>,
        Vec<SuppressedViolation>,
        Vec<containment::ScanFailure>,
    ),
    compiled: &[bool],
) -> (
    Vec<RuleViolation>,
    Vec<SuppressedViolation>,
    Vec<containment::ScanFailure>,
) {
    let compiled_at = |v: &RuleViolation| {
        v.file_path != file_path || compiled.get(v.line).copied().unwrap_or(true)
    };
    let (mut violations, mut suppressed, mut failures) = inside;
    violations.retain(|v| compiled_at(v));
    suppressed.retain(|s| compiled_at(&s.violation));
    violations.extend(outside.0.into_iter().filter(|v| !compiled_at(v)));
    suppressed.extend(outside.1.into_iter().filter(|s| !compiled_at(&s.violation)));
    let seen: std::collections::HashSet<(containment::Stage, String, Option<String>)> = failures
        .iter()
        .map(|f| (f.stage, f.file.clone(), f.rule_id.clone()))
        .collect();
    failures.extend(
        outside
            .2
            .into_iter()
            .filter(|f| !seen.contains(&(f.stage, f.file.clone(), f.rule_id.clone()))),
    );
    (violations, suppressed, failures)
}

/// [`analyze_one_file`], with a panic outside any one rule's check (reading,
/// parsing, building the file's CFGs and value ranges) contained to the file:
/// it then contributes no findings and one [`containment::Stage::File`]
/// failure.
#[allow(clippy::too_many_arguments)]
fn analyze_one_file_contained(
    file_path: &str,
    parser: &mut CParser,
    file_registry: &RuleRegistry,
    manifest: &RuleManifest,
    context: &context::ProjectContext,
    needs_vra: bool,
    suppression_manager: &mut SuppressionManager,
    escalation: &containment::Escalation,
    progress: Option<&dyn ProgressReporter>,
    file_idx: usize,
    total_files: usize,
    per_rule_progress: bool,
) -> (
    Vec<RuleViolation>,
    Vec<SuppressedViolation>,
    Vec<containment::ScanFailure>,
) {
    let rollback = deallocator_candidates::pending_len();
    containment::contain(file_path, || {
        analyze_one_file(
            file_path,
            parser,
            file_registry,
            manifest,
            context,
            needs_vra,
            suppression_manager,
            escalation,
            progress,
            file_idx,
            total_files,
            per_rule_progress,
        )
    })
    .unwrap_or_else(|failure| {
        deallocator_candidates::truncate_pending(rollback);
        let failure =
            containment::ScanFailure::new(containment::Stage::File, file_path, None, failure);
        (Vec::new(), Vec::new(), vec![failure])
    })
}

/// Test hook, debug builds only: `AURORA_LINT_TEST_FAIL=RULE:panic` makes
/// RULE's check panic, and `RULE:spin` makes it loop through checkpoints
/// until its step budget stops it; `prescan:panic` does the same to each
/// file's prescan, and `header-read:panic` to each parse that resolves a
/// file's includes. How the CLI tests exercise containment without a buggy
/// rule to hand.
#[cfg(debug_assertions)]
pub(crate) fn test_failure_hook(rule_id: &str) {
    let Ok(spec) = std::env::var("AURORA_LINT_TEST_FAIL") else {
        return;
    };
    for item in spec.split(',') {
        match item.split_once(':') {
            Some((rule, "panic")) if rule == rule_id => {
                panic!("AURORA_LINT_TEST_FAIL panic in {rule_id}")
            }
            Some((rule, "spin")) if rule == rule_id => loop {
                containment::checkpoint();
            },
            _ => {}
        }
    }
}

#[cfg(not(debug_assertions))]
#[inline(always)]
pub(crate) fn test_failure_hook(_rule_id: &str) {}

/// Print a suppression-comment snippet for `spec` (`FILE:LINE:RULE`), for a
/// user to paste inline rather than hand-writing the comment syntax.
pub fn handle_generate_suppression(spec: &str) -> Result<()> {
    // Parse the specification: FILE:LINE:RULE
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    if parts.len() != 3 {
        eprintln!("Error: Invalid format. Use FILE:LINE:RULE");
        eprintln!("Example: src/main.c:42:ARR30-C");
        return Ok(());
    }

    let file_path = parts[0];
    let rule_id = parts[2];

    let line: usize = match parts[1].parse() {
        Ok(n) if n > 0 => n,
        _ => {
            eprintln!("Error: Invalid line number");
            return Ok(());
        }
    };

    // Read the source file as the scan reads it, so the hash is the one the
    // scan computes for the line
    let source = match crate::parser::read_source_or_transcode(file_path) {
        Ok(content) => content,
        Err(e) => {
            eprintln!("Error: Cannot read file '{}': {}", file_path, e);
            return Ok(());
        }
    };

    let lines: Vec<&str> = source.lines().collect();
    if line > lines.len() {
        eprintln!(
            "Error: Line {} exceeds file length ({} lines)",
            line,
            lines.len()
        );
        return Ok(());
    }

    // The hash covers only the code portion of the line, without any
    // existing suppress comment (either spelling).
    let raw_line = lines[line - 1];
    let hash = SuppressionManager::line_hash(rule_id, &source, line);

    println!(
        "Generated suppression for {}:{}:{}",
        file_path, line, rule_id
    );
    println!();
    println!("Code:");
    println!("{:4}: {}", line, raw_line);
    println!();
    let filename = std::path::Path::new(file_path)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or(file_path);

    println!("Add on the line before (standalone comment):");
    println!(
        "// tools:suppress aurora-lint:{} HASH:{} JUSTIFICATION:\"TODO: Add justification\"",
        rule_id, hash
    );
    println!();
    println!("Native form (also accepted; standalone or inline):");
    println!(
        "// AURORA-SUPPRESS: {} HASH:{} JUSTIFICATION: \"TODO: Add justification\"",
        rule_id, hash
    );
    println!();
    println!("Or add to suppress.toml (for read-only codebases):");
    println!("[[suppress]]");
    println!("name = \"TODO-unique-name\"");
    println!("tool = \"aurora-lint\"");
    println!("file = \"{}\"", filename);
    println!("rule = \"{}\"", rule_id);
    println!("hash = \"{}\"", hash);
    println!("justification = \"TODO: Add justification\"");

    Ok(())
}

/// The per-file analysis state a scan hands to every rule: control-flow graphs
/// for each function definition, plus value ranges when some enabled rule asks
/// for them.
///
/// Both `analyze_one_file` and the fixture tests `build.rs` generates go
/// through [`build_file_analysis`] and [`FileAnalysis::apply_to`], so a rule
/// can never be exercised in tests under a context the shipped scan does not
/// build (this repo).
pub(crate) struct FileAnalysis {
    pub(crate) function_cfgs: Arc<HashMap<usize, cfg::FunctionCfg>>,
    pub(crate) vra_results: Arc<HashMap<usize, value_range::RangeAnalysisResult>>,
    pub(crate) visible_types: context::VisibleTypes,
    pub(crate) file_path: std::path::PathBuf,
}

/// The file's analysis is done: what [`file_types::enter`] recorded for it on
/// this thread, a copy of its text included, goes with it.
impl Drop for FileAnalysis {
    fn drop(&mut self) {
        file_types::forget();
    }
}

impl FileAnalysis {
    /// Hand this file's state to `rule` the way a scan does -- VRA only when
    /// there is any, matching the shipped gate.
    pub(crate) fn apply_to<R: crate::rules::CertRule + ?Sized>(&self, rule: &R) {
        rule.set_function_cfgs(&self.function_cfgs);
        rule.set_visible_types(&self.visible_types);
        rule.set_file_path(&self.file_path);
        if !self.vra_results.is_empty() {
            rule.set_vra_results(&self.vra_results);
        }
    }

    /// Take back what [`apply_to`](Self::apply_to) handed `rule`, so the
    /// file's CFGs and value ranges are freed when the file is done, not
    /// when the next file replaces them.
    pub(crate) fn release_from<R: crate::rules::CertRule + ?Sized>(rule: &R) {
        rule.set_function_cfgs(&Arc::default());
        rule.set_vra_results(&Arc::default());
    }
}

/// Build the per-file analysis state for one already-parsed file.
pub(crate) fn build_file_analysis(
    file_path: &std::path::Path,
    root_node: &tree_sitter::Node,
    source: &str,
    context: &context::ProjectContext,
    needs_vra: bool,
) -> FileAnalysis {
    let mut function_cfgs: HashMap<usize, cfg::FunctionCfg> = HashMap::new();
    collect_function_cfgs(root_node, source, &mut function_cfgs, &context.settings);

    let visible_types = context::VisibleTypes::for_file(context, file_path, root_node, source);
    // Before any value range is computed or rule run: constant evaluation
    // reads the types the file sees from here.
    file_types::enter(context, &visible_types, file_path, root_node, source);
    let vra_results = compute_vra_if_needed(
        needs_vra,
        &function_cfgs,
        root_node,
        source,
        &context.function_summaries,
        &context.macro_constants,
        Some(context),
        Some(&visible_types),
        context.settings.facts,
        context.settings.flag("iec_60559_sqrt"),
        crate::files::is_c_header(file_path),
        Some(file_path),
    );

    FileAnalysis {
        function_cfgs: Arc::new(function_cfgs),
        vra_results: Arc::new(vra_results),
        visible_types,
        file_path: file_path.to_path_buf(),
    }
}

/// Compute VRA for all functions if any enabled rule needs it.
///
/// `pub(crate)` so the generated rule tests in
/// `src/rules/cert_c/integration/` can build the same VRA state the real
/// scan does -- a rule whose FP suppression depends on value ranges is
/// otherwise untestable from a `.c` fixture.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_vra_if_needed(
    needs_vra: bool,
    function_cfgs: &HashMap<usize, cfg::FunctionCfg>,
    root_node: &tree_sitter::Node,
    source: &str,
    prescan_summaries: &(impl crate::analyze::context::SummaryLookup + ?Sized),
    project_macros: &const_eval::MacroConstantMap,
    project: Option<&context::ProjectContext>,
    visible_types: Option<&context::VisibleTypes>,
    data_model: crate::settings::IntFacts,
    iec_60559_sqrt: bool,
    in_header: bool,
    file_path: Option<&std::path::Path>,
) -> HashMap<usize, value_range::RangeAnalysisResult> {
    if !needs_vra || function_cfgs.is_empty() {
        return HashMap::new();
    }

    // Only compute macros and same-file summaries when VRA is actually needed.
    // Project-wide macros (from prescan) are merged under the current file's
    // own `#define`s, which win on collision. Without the project half, a
    // guard written against a header-defined constant -- `if (irq <
    // NORMAL_IRQ_OFFSET) return;` where that macro lives in a driver header
    // -- refined nothing, so every variable derived from the guarded one
    // stayed at its full type range for the rest of the function.
    let macros = const_eval::merged_macro_constants(project_macros, root_node, source, data_model);
    let mut file_summaries = function_summary::compute_summaries(
        root_node,
        source,
        &macros,
        true,
        &[],
        &std::collections::HashMap::new(),
        &std::collections::HashMap::new(),
    );

    // Augment same-file summaries with caller constant arg propagation so that
    // VRA can narrow parameter ranges (e.g. goodG2B passes data=2 to goodG2BSink).
    // Only a function whose caller set is closed is narrowed
    // (`FunctionSummary::caller_set_is_closed`), so these fresh summaries need
    // the address-escape half of that too: from this file's own value-position
    // names, and from the prescan's project-wide verdict, which also sees a
    // header's `static inline` referenced from the files that include it.
    {
        let mut value_position_identifiers = std::collections::HashSet::new();
        let own_renames = prescan::collect_value_positions_and_renames(
            root_node,
            source,
            &mut value_position_identifiers,
        );
        if crate::settings::closure::declared() {
            function_summary::close_declared_caller_sets(&mut file_summaries);
        }
        prescan::mark_address_taken(&mut file_summaries, &value_position_identifiers);
        for (name, summary) in file_summaries.iter_mut() {
            if prescan_summaries.get(name).is_some_and(|s| s.address_taken) {
                summary.address_taken = true;
            }
        }
        let mut callsite_int_args = std::collections::HashMap::new();
        let name_tables = project.map(name_writes::ProjectNameTables::of);
        // The file's own every-configuration constants, as the prescan
        // folds them: not the project-wide map, where another file's macro
        // of the same name could stand in for this file's.
        prescan::collect_callsite_int_args_from_tree(
            root_node,
            source,
            &const_eval::cfg_prunable_constants(root_node, source, data_model),
            &prescan::LoopBounds {
                constants: &macros,
                admits: &|name| project.is_some_and(|p| p.has_one_project_value(name)),
                names: name_tables.as_ref(),
            },
            &mut callsite_int_args,
        );
        // A call through a rename is a call to its target: by the renames
        // the prescan found the file's translation unit sees, or by the
        // file's own when the prescan did not read it. A rename defined
        // only in a file this one does not include is not one of them.
        let seen_renames = project
            .filter(|p| !p.call_renames_by_file.is_empty())
            .zip(file_path)
            .and_then(|(p, path)| {
                p.call_renames_by_file
                    .get(&crate::analyze::compile_commands::real_path(path))
            });
        let renames = prescan::renames_reached(
            callsite_int_args.keys(),
            &own_renames.call_renames(),
            seen_renames,
            |name| match project {
                Some(p) => p.known_functions.contains(name),
                None => file_summaries.contains_key(name),
            },
        );
        prescan::file_sites_under_rename_targets(
            &mut callsite_int_args,
            &renames,
            &prescan::object_call_masks(&own_renames.object_calls),
            true,
        );
        prescan::aggregate_callsite_int_args(
            &callsite_int_args,
            &mut file_summaries,
            &std::collections::HashSet::new(),
        );
        // A function a header defines, even `static`, has another set of
        // callers in every file that includes the header: the calls the
        // header makes itself do not close it (ADR-0011).
        if in_header {
            for summary in file_summaries.values_mut() {
                summary.callsite_param_int_range.clear();
            }
        }
    }

    // Same-file summaries in front of the prescan's (cross-file) ones, by
    // reference: a same-file definition answers for its own name.
    let summaries = crate::analyze::context::SummaryOverlay {
        first: &file_summaries,
        then: prescan_summaries,
    };

    // Every function of the file replays calls against the same summaries,
    // so their return-range-only form is built once here.
    let replay = value_range::replay_summaries_of(&summaries);
    let no_types;
    let visible_types = match visible_types {
        Some(types) => types,
        None => {
            no_types = context::VisibleTypes::default();
            &no_types
        }
    };
    let constant_tables = std::cell::OnceCell::new();
    let library = value_range::LibraryCalls::of_file(
        root_node,
        source,
        &summaries,
        project,
        visible_types,
        &constant_tables,
        data_model,
        iec_60559_sqrt,
        file_path,
    );
    let functions = function_definitions_by_start(root_node);
    let mut results = HashMap::new();
    for (&start_byte, func_cfg) in function_cfgs {
        if let Some(&func_node) = functions.get(&start_byte) {
            results.insert(
                start_byte,
                value_range::analyze_value_ranges_with_replay(
                    func_cfg, &func_node, source, &macros, &summaries, &replay, &library,
                ),
            );
        }
    }
    results
}

/// Every function_definition node in the tree under `root`, by start byte,
/// in one walk. Where two start at the same byte the one met first in a
/// preorder walk is kept, which is the one [`find_function_at_byte`] returns:
/// its pruning only skips subtrees that cannot hold a node starting there,
/// so it meets the candidates in the same order.
fn function_definitions_by_start<'a>(
    root: &tree_sitter::Node<'a>,
) -> HashMap<usize, tree_sitter::Node<'a>> {
    let mut found = HashMap::new();
    let mut stack = vec![*root];
    while let Some(node) = stack.pop() {
        if node.kind() == "function_definition" {
            found.entry(node.start_byte()).or_insert(node);
        }
        let children: Vec<_> = node.child_nodes().collect();
        stack.extend(children.into_iter().rev());
    }
    found
}

/// Find the function_definition node at a given start byte: the reference
/// [`function_definitions_by_start`] is checked against, one search per call.
#[cfg(test)]
fn find_function_at_byte<'a>(
    node: &tree_sitter::Node<'a>,
    start_byte: usize,
) -> Option<tree_sitter::Node<'a>> {
    if node.kind() == "function_definition" && node.start_byte() == start_byte {
        return Some(*node);
    }
    for child in node.child_nodes() {
        // Prune: only descend into children whose range contains start_byte.
        if child.start_byte() <= start_byte && child.end_byte() >= start_byte {
            if let Some(found) = find_function_at_byte(&child, start_byte) {
                return Some(found);
            }
        }
    }
    None
}

/// Collect CFGs for all function_definition nodes in the AST.
/// Keyed by the function's start byte offset.
/// Uses file-level constants for dead-branch pruning in conditions.
pub fn collect_function_cfgs(
    node: &tree_sitter::Node,
    source: &str,
    cfgs: &mut HashMap<usize, cfg::FunctionCfg>,
    settings: &crate::settings::AnalysisSettings,
) {
    // Only values fixed in every configuration may prove a branch dead.
    let constants = const_eval::cfg_prunable_constants(node, source, settings.facts);
    let noreturn_names = noreturn::collect_noreturn_function_names(node, source, settings);
    collect_function_cfgs_with_constants(node, source, cfgs, &constants, &noreturn_names);
}

fn collect_function_cfgs_with_constants(
    node: &tree_sitter::Node,
    source: &str,
    cfgs: &mut HashMap<usize, cfg::FunctionCfg>,
    constants: &const_eval::MacroConstantMap,
    noreturn_names: &std::collections::HashSet<String>,
) {
    if node.kind() == "function_definition" {
        if let Some(function_cfg) = cfg::build_function_cfg_with_constants_and_noreturn(
            node,
            source,
            constants,
            noreturn_names,
        ) {
            cfgs.insert(node.start_byte(), function_cfg);
        }
    }
    for child in node.child_nodes() {
        collect_function_cfgs_with_constants(&child, source, cfgs, constants, noreturn_names);
    }
}

/// The trimmed source text of `line_number` in `file_path`, or a placeholder
/// string if the line is out of range.
pub fn get_code_snippet(file_path: &str, line_number: usize) -> Result<String> {
    let content = crate::parser::read_source_or_transcode(file_path)?;
    let lines: Vec<&str> = content.lines().collect();

    if line_number > 0 && line_number <= lines.len() {
        let line = lines[line_number - 1].trim();
        Ok(line.to_string())
    } else {
        Ok("(line not found)".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_c(code: &str) -> (tree_sitter::Tree, String) {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        (tree, code.to_string())
    }

    // -- collect_c_files / build_path_ignore --

    #[test]
    fn collect_c_files_respects_toolchain_toml_ignore() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("toolchain.toml"),
            "[ignore]\npaths = [\"vendor/**\"]\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("vendor")).unwrap();
        fs::write(dir.path().join("vendor").join("lib.c"), "int x;\n").unwrap();
        fs::write(dir.path().join("main.c"), "int y;\n").unwrap();

        let project_source = ProjectSource::open(dir.path().to_str().unwrap()).unwrap();
        let c_files = collect_c_files(&project_source, false, &[]).unwrap();

        assert!(c_files.iter().any(|f| f.ends_with("main.c")));
        assert!(!c_files.iter().any(|f| f.contains("vendor")));
    }

    #[test]
    fn collect_c_files_merges_toolchain_and_cli_excludes() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("toolchain.toml"),
            "[ignore]\npaths = [\"vendor/**\"]\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("vendor")).unwrap();
        fs::write(dir.path().join("vendor").join("lib.c"), "int x;\n").unwrap();
        fs::write(dir.path().join("generated.c"), "int z;\n").unwrap();
        fs::write(dir.path().join("main.c"), "int y;\n").unwrap();

        let project_source = ProjectSource::open(dir.path().to_str().unwrap()).unwrap();
        let c_files =
            collect_c_files(&project_source, false, &["**/generated.c".to_string()]).unwrap();

        assert!(c_files.iter().any(|f| f.ends_with("main.c")));
        assert!(!c_files.iter().any(|f| f.contains("vendor")));
        assert!(!c_files.iter().any(|f| f.ends_with("generated.c")));
    }

    #[test]
    fn build_path_ignore_skips_invalid_pattern_but_keeps_valid_ones() {
        let dir = tempfile::tempdir().unwrap();
        let project_source = ProjectSource::open(dir.path().to_str().unwrap()).unwrap();
        let ignore =
            build_path_ignore(&project_source, &["[".to_string(), "vendor/**".to_string()])
                .unwrap();
        assert!(ignore.is_ignored(std::path::Path::new("vendor/lib.c")));
        assert!(!ignore.is_ignored(std::path::Path::new("src/main.c")));
    }

    #[test]
    fn build_path_ignore_matches_a_pattern_extension_in_any_case() {
        // Discovery takes `A.C` for C, so a `*.c` ignore must leave it out
        // too; the directory part of a pattern stays case-sensitive.
        let dir = tempfile::tempdir().unwrap();
        let project_source = ProjectSource::open(dir.path().to_str().unwrap()).unwrap();
        let ignore = build_path_ignore(
            &project_source,
            &["gen/*.c".to_string(), "vendor/**".to_string()],
        )
        .unwrap();
        for path in ["gen/a.c", "gen/A.C", "gen/b.C"] {
            assert!(ignore.is_ignored(std::path::Path::new(path)), "{path}");
        }
        for path in ["gen/a.h", "Gen/a.c", "Vendor/v.c"] {
            assert!(!ignore.is_ignored(std::path::Path::new(path)), "{path}");
        }
    }

    // -- collect_function_cfgs --

    #[test]
    fn test_collect_function_cfgs_basic() {
        let code = "void foo(void) { int x = 1; } void bar(int n) { return; }";
        let (tree, source) = parse_c(code);
        let mut cfgs = HashMap::new();
        collect_function_cfgs(&tree.root_node(), &source, &mut cfgs, &Default::default());
        assert_eq!(cfgs.len(), 2);
    }

    #[test]
    fn test_collect_function_cfgs_empty_source() {
        let code = "int x = 42;"; // no functions
        let (tree, source) = parse_c(code);
        let mut cfgs = HashMap::new();
        collect_function_cfgs(&tree.root_node(), &source, &mut cfgs, &Default::default());
        assert!(cfgs.is_empty());
    }

    // -- find_function_at_byte --

    #[test]
    fn test_find_function_at_byte_found() {
        let code = "void foo(void) { }";
        let (tree, _source) = parse_c(code);
        let root = tree.root_node();
        let func = root.child(0).unwrap();
        let start = func.start_byte();
        let found = find_function_at_byte(&root, start);
        assert!(found.is_some());
        assert_eq!(found.unwrap().kind(), "function_definition");
    }

    #[test]
    fn test_find_function_at_byte_not_found() {
        let code = "void foo(void) { }";
        let (tree, _source) = parse_c(code);
        let found = find_function_at_byte(&tree.root_node(), 9999);
        assert!(found.is_none());
    }

    #[test]
    fn test_find_function_at_byte_multiple() {
        let code = "void a(void) {} void b(void) {}";
        let (tree, _source) = parse_c(code);
        let root = tree.root_node();
        // Find second function
        let second_func = root.child(1).unwrap();
        let start = second_func.start_byte();
        let found = find_function_at_byte(&root, start);
        assert!(found.is_some());
    }

    #[test]
    fn function_definitions_by_start_agrees_with_find_function_at_byte() {
        // Plain, K&R, nested in a preprocessor branch, and code tree-sitter
        // recovers with ERROR nodes around or inside a definition.
        let code = "int a(void) { return 1; }\n\
                    int b(x) int x; { return x; }\n\
                    #ifdef X\nstatic void c(void) {}\n#endif\n\
                    MACRO(int d(void) { return 2; })\n\
                    void e(void) { int f(void) { return 3; } }\n\
                    struct s { int g(void) { } };\n\
                    int h(void) { ) }\n";
        let (tree, _source) = parse_c(code);
        let root = tree.root_node();
        let index = function_definitions_by_start(&root);
        assert!(
            index.len() >= 4,
            "too few definitions parsed: {}",
            index.len()
        );
        for byte in 0..=code.len() {
            assert_eq!(
                index.get(&byte).map(|n| n.id()),
                find_function_at_byte(&root, byte).map(|n| n.id()),
                "disagree at byte {byte}"
            );
        }
    }

    // -- get_code_snippet --

    #[test]
    fn test_get_code_snippet() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("test.c");
        std::fs::write(&file, "int x = 1;\nint y = 2;\nint z = 3;\n").unwrap();
        let path = file.to_string_lossy().to_string();

        assert_eq!(get_code_snippet(&path, 1).unwrap(), "int x = 1;");
        assert_eq!(get_code_snippet(&path, 2).unwrap(), "int y = 2;");
        assert_eq!(get_code_snippet(&path, 3).unwrap(), "int z = 3;");
        assert_eq!(get_code_snippet(&path, 99).unwrap(), "(line not found)");
    }

    #[test]
    fn test_get_code_snippet_trims_whitespace() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("test.c");
        std::fs::write(&file, "    int x = 1;\n").unwrap();
        let path = file.to_string_lossy().to_string();
        assert_eq!(get_code_snippet(&path, 1).unwrap(), "int x = 1;");
    }

    // -- compute_vra_if_needed --

    #[test]
    fn test_compute_vra_not_needed() {
        let cfgs = HashMap::new();
        let code = "void f(void) {}";
        let (tree, source) = parse_c(code);
        let summaries = HashMap::new();
        let results = compute_vra_if_needed(
            false,
            &cfgs,
            &tree.root_node(),
            &source,
            &summaries,
            &const_eval::MacroConstantMap::new(),
            None,
            None,
            Default::default(),
            false,
            false,
            None,
        );
        assert!(results.is_empty());
    }

    #[test]
    fn test_compute_vra_empty_cfgs() {
        let cfgs = HashMap::new();
        let code = "void f(void) {}";
        let (tree, source) = parse_c(code);
        let summaries = HashMap::new();
        let results = compute_vra_if_needed(
            true,
            &cfgs,
            &tree.root_node(),
            &source,
            &summaries,
            &const_eval::MacroConstantMap::new(),
            None,
            None,
            Default::default(),
            false,
            false,
            None,
        );
        assert!(results.is_empty());
    }

    // -- AnalysisResults / SuppressedViolation construction --

    #[test]
    fn test_analysis_results_struct() {
        let results = AnalysisResults {
            violations: vec![],
            suppressed: vec![],
            macro_gaps: None,
            failures: vec![],
            abandoned_rules: vec![],
            not_converged: vec![],
            bounds_reached: vec![],
            include_report: Default::default(),
            header_dependence: Default::default(),
            coverage: Default::default(),
        };
        assert!(results.violations.is_empty());
        assert!(results.suppressed.is_empty());
    }

    // -- a member file split by arm --

    fn rule_failure(file: &str, rule: &str, message: &str) -> containment::ScanFailure {
        containment::ScanFailure {
            stage: containment::Stage::Rule,
            file: file.to_string(),
            rule_id: Some(rule.to_string()),
            cause: containment::Cause::Panic,
            message: message.to_string(),
            location: None,
        }
    }

    #[test]
    fn a_split_file_reports_a_rule_failure_once() {
        // The two passes read different contexts, so the same rule failing
        // in both can carry different messages; it is still one loss.
        let first = (
            Vec::new(),
            Vec::new(),
            vec![rule_failure("a.c", "ARR30-C", "first context")],
        );
        let second = (
            Vec::new(),
            Vec::new(),
            vec![
                rule_failure("a.c", "ARR30-C", "second context"),
                rule_failure("a.c", "INT30-C", "only here"),
            ],
        );
        let (_, _, failures) = merge_by_arms("a.c", first, second, &[true, true]);
        let rules: Vec<_> = failures
            .iter()
            .map(|f| f.rule_id.clone().unwrap())
            .collect();
        assert_eq!(rules, ["ARR30-C", "INT30-C"]);
    }

    #[test]
    fn a_split_file_counts_each_analysis_that_stopped_short_once() {
        let first = containment::NotConverged::from([("value-range analysis", 2)]);
        let second = containment::NotConverged::from([("value-range analysis", 1), ("other", 1)]);
        let out = once_per_file(first, second);
        assert_eq!(out.get("value-range analysis"), Some(&2));
        assert_eq!(out.get("other"), Some(&1));
    }

    #[test]
    fn not_converged_counted_in_a_pass_does_not_reach_the_scan_until_added() {
        let ((), counts) = containment::counting_not_converged(|| {
            containment::not_converged("value-range analysis");
            containment::not_converged("value-range analysis");
        });
        assert_eq!(counts.get("value-range analysis"), Some(&2));
    }
}
