// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! EXP33-C: Do not read uninitialized memory
//!
//! Detects reads of local variables that may not have been initialized.
//! Uses CFG-based forward dataflow analysis to track initialization state
//! across branches, loops, and early returns.

use super::super::{CertRule, RuleViolation};
use crate::analyze::cfg::{self as cfg_mod, FunctionCfg};
use crate::analyze::context::ScopedTable;
use crate::analyze::context::SummaryLookup;
use crate::analyze::context::{ProjectContext, VisibleTypes};
use crate::analyze::dataflow::StatementLookup;
use crate::analyze::function_summary::FunctionSummary;
use crate::analyze::init_state::{self, InitAnalysisResult, InitState, InitStateMap};
use crate::analyze::value_range::{self, RangeAnalysisResult};
use crate::analyze::{const_eval, vra_access};
use crate::manifest::Severity;
use crate::settings::AnalysisSettings;
use crate::utility::cert_c::absolute_value::ProjectLibraryMacros;
use crate::utility::cert_c::ast_utils::{self, get_identifier_from_declarator, get_node_text};
use crate::utility::cert_c::constant_expression::ProjectTables;
use crate::utility::cert_c::format_slots;
use crate::utility::cert_c::guard_dominance;
use crate::utility::cert_c::node_index::NodeIndex;
use lang_parsing_substrate::query;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use tree_sitter::Node;

/// Callee name to the parameter indices it dereferences without writing.
type ReadOnlyDerefFns = HashMap<String, HashSet<usize>>;

pub struct Exp33C {
    function_cfgs: RefCell<Arc<HashMap<usize, FunctionCfg>>>,
    /// Value-range results per function, which bound a variable index
    /// into a buffer written only at constant offsets.
    vra_results: RefCell<Arc<HashMap<usize, RangeAnalysisResult>>>,
    /// File-scope static variable init states (collected at translation_unit level).
    file_scope_statics: RefCell<InitStateMap>,
    /// Functions with pointer params that are only conditionally initialized.
    /// Maps function name → set of pointer parameter indices that are conditional.
    conditionally_init_fns: RefCell<HashMap<String, HashSet<usize>>>,
    /// Cross-file function summaries from prescan (for inter-procedural init tracking).
    cross_file_summaries: RefCell<ScopedTable<FunctionSummary>>,
    /// File-scope constants for dead-branch elimination in init-state analysis,
    /// over the project's.
    file_scope_constants: RefCell<init_state::FileConstants>,
    /// Cross-file function-like macro definitions (from the prescan / macro
    /// engine). Used to recognize macro output arguments (e.g. `CF_DATA_SAVE`).
    function_macros: RefCell<Arc<HashMap<String, crate::analyze::macro_expand::FunctionMacro>>>,
    /// Output-parameter indices for macros actually invoked in the current file
    /// (computed once per file from `function_macros`). Feeds the init-state
    /// transfer and the read-checker so macro-written args are not flagged.
    macro_output_params: RefCell<HashMap<String, Vec<usize>>>,
    /// Invoked macros' argument indices that no build reads at the invocation.
    macro_untouched_params: RefCell<HashMap<String, Vec<usize>>>,
    /// Names some configuration leaves without a macro definition
    /// (`ProjectContext::conditional_macro_names`).
    conditional_macro_names: RefCell<Arc<HashSet<String>>>,
    /// The project's settled `#define ALIAS target` renamings, and every
    /// live target of each (`ProjectContext::macro_aliases`,
    /// `macro_alias_alternatives`).
    project_aliases: RefCell<Arc<HashMap<String, String>>>,
    project_alias_alternatives: RefCell<Arc<HashMap<String, Vec<String>>>>,
    /// This file's alias map, an allocator in some build mapped to it, and
    /// its function-like macros (the project's, its own winning): what an
    /// initializer's callee is classified through.
    file_macro_aliases: RefCell<Arc<HashMap<String, String>>>,
    file_function_macros:
        RefCell<Arc<HashMap<String, crate::analyze::macro_expand::FunctionMacro>>>,
    /// The run's policy and environment settings: whether static storage is
    /// zeroed before `main` (`static_zero_init`), and whether the scan is a
    /// closed program (`closed_program`).
    settings: RefCell<Arc<AnalysisSettings>>,
    /// Names that are constants only in a closed program (prescan's
    /// `closure_dependent_constants`): withheld from folding otherwise, in
    /// this file's own constant functions as well as the project's.
    closure_dependent_constants: RefCell<Arc<HashSet<String>>>,
    /// The types the file sees, its path, and the project's macros and
    /// constant tables: what the scan reads library calls and types through
    /// in value ranges ([`value_range::LibraryCalls`]), kept for the ranges
    /// analyzed here when the scan computed none.
    visible_types: RefCell<VisibleTypes>,
    /// The structures the file defines, by tag and typedef name.
    structure_layouts: RefCell<Arc<init_state::StructureLayouts>>,
    /// The project's character-constant macros, from the project context.
    char_macro_constants: RefCell<Arc<HashMap<String, crate::analyze::const_eval::CharMacro>>>,
    file_path: RefCell<Option<std::path::PathBuf>>,
    library_macros: RefCell<ProjectLibraryMacros>,
    constant_tables: RefCell<ProjectTables>,
}

impl Exp33C {
    /// Unless the scan is a declared closed program, drop from this file's
    /// literal-returning functions every one with external linkage, which
    /// another translation unit may interpose (ADR-0011). Read off the
    /// file's own definitions as well as the prescan's list: the checked
    /// file need not be in the prescan set (`-d` elsewhere, a foreign cache).
    fn withhold_open_constant_functions(
        &self,
        root: &Node,
        source: &str,
        fn_constants: &mut HashMap<String, i64>,
    ) {
        if self.settings.borrow().flag("closed_program") {
            return;
        }
        for f in query::find_descendants_of_kind(*root, "function_definition") {
            let is_static = crate::utility::cert_c::ast_utils::declaration_has_storage_class(
                &f, "static", source,
            );
            if let Some(name) = cfg_mod::get_function_name(&f, source).filter(|_| !is_static) {
                fn_constants.remove(name);
            }
        }
        let open = self.closure_dependent_constants.borrow();
        fn_constants.retain(|name, _| !open.contains(name));
    }

    pub fn new() -> Self {
        Self {
            function_cfgs: RefCell::new(Arc::default()),
            vra_results: RefCell::new(Arc::default()),
            file_scope_statics: RefCell::new(InitStateMap::new()),
            conditionally_init_fns: RefCell::new(HashMap::new()),
            cross_file_summaries: RefCell::default(),
            file_scope_constants: RefCell::default(),
            function_macros: RefCell::new(Arc::new(HashMap::new())),
            macro_output_params: RefCell::new(HashMap::new()),
            macro_untouched_params: RefCell::new(HashMap::new()),
            conditional_macro_names: RefCell::default(),
            project_aliases: RefCell::default(),
            project_alias_alternatives: RefCell::default(),
            file_macro_aliases: RefCell::default(),
            file_function_macros: RefCell::default(),
            settings: RefCell::default(),
            closure_dependent_constants: RefCell::default(),
            visible_types: RefCell::default(),
            structure_layouts: RefCell::default(),
            char_macro_constants: RefCell::default(),
            file_path: RefCell::default(),
            library_macros: RefCell::default(),
            constant_tables: RefCell::default(),
        }
    }

    /// The function-like macros a file's invocations expand: the project's,
    /// with the file's own definitions winning over another file's of the
    /// same name.
    fn file_function_macros(
        &self,
        node: &Node,
        source: &str,
    ) -> HashMap<String, crate::analyze::macro_expand::FunctionMacro> {
        let mut macros = HashMap::clone(&self.function_macros.borrow());
        macros.extend(crate::analyze::macro_expand::collect_function_macros(
            node, source,
        ));
        macros
    }

    /// The alias map an initializer's callee resolves through: the settled
    /// aliases, plus each alias some build makes an allocator, mapped to it.
    /// An allocation starts an uninitialized-read finding, so one build that
    /// allocates is enough (ADR-0010 D1), and an uninitializing allocator is
    /// preferred over a zeroing one where the builds differ.
    fn allocation_aliases(&self, node: &Node, source: &str) -> HashMap<String, String> {
        use crate::analyze::const_eval;
        use crate::settings::AllocatorContract as C;
        use crate::utility::cert_c::call_roles::allocator_contract;
        let mut aliases =
            const_eval::merged_macro_aliases(&self.project_aliases.borrow(), node, source);
        let alternatives = const_eval::merged_macro_alias_alternatives(
            &self.project_alias_alternatives.borrow(),
            node,
            source,
        );
        const_eval::with_accusing_alias_targets(&mut aliases, &alternatives, |t| {
            t == "alloca"
                || matches!(
                    allocator_contract(t),
                    Some(C::Malloc | C::AlignedAlloc | C::Realloc)
                )
        });
        const_eval::with_accusing_alias_targets(&mut aliases, &alternatives, |t| {
            allocator_contract(t).is_some()
        });
        aliases
    }

    /// Invoked macros' arguments no build reads at the invocation. A name
    /// the project or the file defines conditionally keeps its reads.
    fn untouched_macro_params(
        &self,
        node: &Node,
        source: &str,
        macros: &HashMap<String, crate::analyze::macro_expand::FunctionMacro>,
    ) -> HashMap<String, Vec<usize>> {
        let project = Arc::clone(&self.conditional_macro_names.borrow());
        let file = crate::analyze::check_macros::collect_conditional_macro_names(source);
        let conditional = [&*project, &file];
        let mut invoked = HashSet::new();
        collect_invoked_macro_names(node, source, macros, &mut invoked);
        invoked
            .into_iter()
            .filter_map(|name| {
                let untouched = crate::analyze::macro_expand::macro_untouched_param_indices_among(
                    macros,
                    &name,
                    &conditional,
                );
                (!untouched.is_empty()).then_some((name, untouched))
            })
            .collect()
    }

    /// The init-state configuration every function of the current file is
    /// analysed with, and the read-only-dereference map it carries: built
    /// from the per-file state `check` sets at the translation unit and the
    /// project's summaries.
    fn file_init_config(&self) -> (init_state::InitAnalysisConfig, ReadOnlyDerefFns) {
        let read_only_fns = self.build_read_only_deref_fns();
        let config = init_state::InitAnalysisConfig {
            conditionally_init_fns: self.conditionally_init_fns.borrow().clone(),
            read_only_deref_fns: read_only_fns.clone(),
            file_scope_constants: self.file_scope_constants.borrow().clone(),
            macro_output_params: self.macro_output_params.borrow().clone(),
            macro_untouched_params: self.macro_untouched_params.borrow().clone(),
            cross_file_output_params: self.build_cross_file_output_params(),
            cross_file_conditional_output_params: self.build_cross_file_conditional_output_params(),
            cross_file_conditional_output_return_correlation: self
                .build_cross_file_conditional_output_return_correlation(),
            static_storage_not_zeroed: !self.settings.borrow().flag("static_zero_init"),
            macro_aliases: Arc::clone(&self.file_macro_aliases.borrow()),
            function_macros: Arc::clone(&self.file_function_macros.borrow()),
            structure_layouts: Arc::clone(&self.structure_layouts.borrow()),
            memo: init_state::TransferMemo::default(),
            char_macro_constants: Arc::clone(&self.char_macro_constants.borrow()),
            file_macro_bodies: std::cell::OnceCell::new(),
        };
        (config, read_only_fns)
    }

    /// Build the read-only dereference map from cross-file summaries.
    /// Returns functions that dereference a pointer param without modifying it.
    ///
    /// `modifies_params` alone understates what's known: `credit_modifies_params`
    /// deliberately withholds a parameter from that MAY set while its forwarding
    /// obligation to another callee is still unresolved (`modifies_params_pending`)
    /// -- entering it early would let `propagate_transitive_modifies` find a stale
    /// answer already claimed. That means a merely-pending parameter looks
    /// identical here to one proven never written, and this is exactly the
    /// consumer `credit_modifies_params`'s own comment calls out: crediting it as
    /// read-only turns an open question into an asserted violation (see
    /// piece (a) of docs/design/exp33-c-cross-file-uninit-architecture.md).
    /// Excluding still-pending parameters here means "not proven to write" no
    /// longer doubles as "proven not to write."
    ///
    /// Three-state classification (piece (b)): a parameter
    /// is ProvenReadOnly only once neither a MAY-write, a still-pending
    /// obligation, NOR `forwards_to_indirect_call` accounts for it.
    /// `forwards_to_indirect_call` is the "Unknown-due-to-indirection" state
    /// the design doc calls for -- a callee that hands the parameter to a
    /// call through a function pointer or driver-ops-style struct field
    /// (`hapd->driver->read_sta_data(...)`) can never be proven to write OR
    /// not write it, so the honest answer is neither ProvenReadOnly nor
    /// ProvenWrites, and this check must suppress rather than assert either
    /// way (ADR-0001). Resolving what the indirect target actually is would
    /// be general points-to/alias analysis for function pointers, which the
    /// design doc explicitly declines (piece (c), same precedent as
    /// `docs/design/cfg-substrate-adoption-decision.md`).
    fn build_read_only_deref_fns(&self) -> ReadOnlyDerefFns {
        let summaries = self.cross_file_summaries.borrow();
        let mut result = HashMap::new();
        for (name, summary) in summaries.iter() {
            let read_only: HashSet<usize> = summary
                .dereferences_params
                .iter()
                .filter(|idx| !summary.modifies_params.contains(idx))
                .filter(|idx| !summary.modifies_params_pending.contains_key(idx))
                .filter(|idx| !summary.forwards_to_indirect_call.contains(idx))
                .copied()
                .collect();
            if !read_only.is_empty() {
                result.insert(name.clone(), read_only);
            }
        }
        result
    }

    /// Build the cross-file output-param map from prescan summaries: functions
    /// that write through a pointer param, per
    /// `FunctionSummary::unconditional_modifies_params`.
    /// Complements `build_read_only_deref_fns` — where that returns the read-only
    /// complement, this returns the write set directly (a follow-on).
    ///
    /// The MUST set, not `modifies_params`: this map clears a variable's
    /// uninitialised state, so a callee that writes the output parameter on
    /// only some of its paths must not clear it. `set_flag(n, &sign)` leaves
    /// `sign` untouched when `n == 0`.
    fn build_cross_file_output_params(&self) -> HashMap<String, HashSet<usize>> {
        let summaries = self.cross_file_summaries.borrow();
        let mut result = HashMap::new();
        for (name, summary) in summaries.iter() {
            // Subtracted rather than assumed disjoint: prescan unions both
            // sets across every definition linked under one name, so a project
            // shipping two variants -- one writing on every path, one able to
            // return without writing -- can put the same index in both. The
            // variant that can skip the write is the one a caller has to be
            // prepared for.
            let must: HashSet<usize> = summary
                .unconditional_modifies_params
                .difference(&summary.conditional_modifies_params)
                .copied()
                .collect();
            if !must.is_empty() {
                result.insert(name.clone(), must);
            }
        }
        result
    }

    /// The cross-file counterpart of `scan_conditionally_init_functions`,
    /// which only ever sees callees defined in the file being analysed. A
    /// conditional writer defined elsewhere reached
    /// `process_unknown_function_call`'s "assume `&var` initializes" default
    /// instead, and had its conditional write credited as a full one: curl's
    /// `Curl_sasl_decode_mech` writes `*len` only on a table match, and
    /// `openldap.c:730` compares `llen` on the no-match path (a real-world
    /// bug).
    ///
    /// Sourced from `FunctionSummary::conditional_modifies_params`, which is
    /// PROOF of an unwritten returning path, not the MAY-minus-MUST
    /// difference. The MUST set's incompleteness is not evidence of anything:
    /// `Curl_conn_get_current_host` fills both outputs on every path, one of
    /// them through a function pointer, and withholding credit from its
    /// callers on "absent from MUST" alone reports every one of them.
    fn build_cross_file_conditional_output_params(&self) -> HashMap<String, HashSet<usize>> {
        let summaries = self.cross_file_summaries.borrow();
        let mut result = HashMap::new();
        for (name, summary) in summaries.iter() {
            if !summary.conditional_modifies_params.is_empty() {
                result.insert(name.clone(), summary.conditional_modifies_params.clone());
            }
        }
        result
    }

    /// The proven-correlation companion to `build_cross_file_conditional_output_params`:
    /// for the subset of conditional writers where
    /// `FunctionSummary::conditional_write_return_correlation` could prove the
    /// write lines up with the function's own return value, lets the init-state
    /// dataflow promote `&var` to `Initialized` (not just `MaybeUninitialized`)
    /// on the CFG edge where a caller's guard on that return value proves which
    /// outcome happened -- e.g. lua's `if (!lua_getstack(L, level, &ar)) return;`.
    fn build_cross_file_conditional_output_return_correlation(
        &self,
    ) -> HashMap<String, HashMap<usize, init_state::ReturnCorrelation>> {
        let summaries = self.cross_file_summaries.borrow();
        let mut result = HashMap::new();
        for (name, summary) in summaries.iter() {
            if !summary.conditional_write_return_correlation.is_empty() {
                result.insert(
                    name.clone(),
                    summary.conditional_write_return_correlation.clone(),
                );
            }
        }
        result
    }
}

impl CertRule for Exp33C {
    fn reads_header_facts(&self) -> bool {
        true
    }

    fn rule_id(&self) -> &'static str {
        "EXP33-C"
    }

    fn description(&self) -> &'static str {
        "Do not read uninitialized memory"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn cert_id(&self) -> &'static str {
        "EXP33-C"
    }

    fn set_analysis_settings(&self, settings: &Arc<AnalysisSettings>) {
        *self.settings.borrow_mut() = Arc::clone(settings);
    }

    fn set_project_context(&self, context: &ProjectContext) {
        *self.cross_file_summaries.borrow_mut() = context.function_summaries.clone();
        // Prescan global constants, then prescan macro constants, under the
        // file-scope constants (set later during check()), read in place.
        let mut constants = self.file_scope_constants.borrow_mut();
        // A non-const global or a literal-returning function is a constant
        // only when the user declares the scan a closed program (ADR-0011).
        let closed = self.settings.borrow().flag("closed_program");
        *self.closure_dependent_constants.borrow_mut() =
            Arc::clone(&context.closure_dependent_constants);
        constants.globals = Arc::clone(&context.global_constants);
        constants.withheld_globals = if closed {
            Arc::default()
        } else {
            Arc::clone(&context.closure_dependent_constants)
        };
        // Macro constants (from #define directives) less any whose value
        // some configuration changes: these prune branches, and pruning is a
        // proof (ADR-0010 D8).
        constants.macros = Arc::clone(&context.macro_constants);
        constants.withheld_macros = Arc::clone(&context.config_dependent_constants);
        drop(constants);
        // Function-like macro definitions (for macro output-arg recognition).
        *self.function_macros.borrow_mut() = context.function_macros.clone();
        *self.char_macro_constants.borrow_mut() = Arc::clone(&context.char_macro_constants);
        *self.conditional_macro_names.borrow_mut() = context.conditional_macro_names.clone();
        *self.project_aliases.borrow_mut() = context.macro_aliases.clone();
        *self.project_alias_alternatives.borrow_mut() = context.macro_alias_alternatives.clone();
        *self.library_macros.borrow_mut() = ProjectLibraryMacros::of(context);
        *self.constant_tables.borrow_mut() = ProjectTables::from_context(context);
    }

    fn set_visible_types(&self, types: &VisibleTypes) {
        *self.visible_types.borrow_mut() = types.clone();
    }

    fn set_file_path(&self, path: &std::path::Path) {
        *self.file_path.borrow_mut() = Some(path.to_path_buf());
    }

    fn set_function_cfgs(&self, cfgs: &Arc<HashMap<usize, FunctionCfg>>) {
        *self.function_cfgs.borrow_mut() = Arc::clone(cfgs);
    }

    fn set_vra_results(&self, results: &Arc<HashMap<usize, RangeAnalysisResult>>) {
        *self.vra_results.borrow_mut() = Arc::clone(results);
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        let mut violations = Vec::new();
        let cfgs = self.function_cfgs.borrow();

        let root = *node;
        // What every function of the file is analysed with: built from the
        // per-file state the translation_unit branch sets and the project's
        // summaries, neither of which changes between two functions, so it
        // is built at the first function after that branch and reused.
        let mut file_config: Option<(init_state::InitAnalysisConfig, ReadOnlyDerefFns)> = None;
        // Built at the file's first function: every read of every function
        // steps to its parents and resolves its identifier through it.
        let mut file_index: Option<Rc<ast_utils::ScopeIndex>> = None;
        // What the value ranges analyzed here read library calls and types
        // through, as the scan's do: built at the first range asked for.
        let visible_types = self.visible_types.borrow();
        let library_macros = self.library_macros.borrow();
        let constant_tables = std::cell::OnceCell::from(self.constant_tables.borrow().clone());
        let summaries = self.cross_file_summaries.borrow().clone();
        let file_path = self.file_path.borrow().clone();
        let settings = Arc::clone(&self.settings.borrow());
        let library = FileLibrary {
            summaries: &summaries,
            build: Box::new(|| FileRangeContext {
                calls: value_range::LibraryCalls::of_file_with(
                    &root,
                    source,
                    &summaries,
                    &library_macros,
                    None,
                    &visible_types,
                    &constant_tables,
                    settings.facts,
                    settings.flag("iec_60559_sqrt"),
                    file_path.as_deref(),
                ),
                replay: value_range::replay_summaries_of(&summaries),
                macros: const_eval::merged_macro_constants(
                    &self.file_scope_constants.borrow().macros,
                    &root,
                    source,
                    settings.facts,
                ),
            }),
            built: std::cell::OnceCell::new(),
        };
        let mut file_scopes: Option<ast_utils::ScopeDeclarations> = None;
        for n in
            query::find_descendants_of_kinds(*node, &["translation_unit", "function_definition"])
        {
            let node = &n;
            // At translation_unit level: collect file-scope statics and pre-scan functions
            if node.kind() == "translation_unit" {
                file_config = None;
                let statics = init_state::collect_file_scope_statics(node, source);
                *self.structure_layouts.borrow_mut() =
                    Arc::new(init_state::structure_layouts(node, source));
                *self.file_scope_statics.borrow_mut() = statics;

                // Collect file-scope constants for dead-branch elimination.
                // Merge with prescan global constants (file-scope wins on conflict).
                let file_constants = init_state::collect_file_scope_constants(node, source);
                // Also collect zero-arg constant-return functions (e.g., staticReturnsTrue()).
                let mut fn_constants = init_state::collect_constant_functions(node, source);
                self.withhold_open_constant_functions(node, source, &mut fn_constants);
                {
                    let mut constants = self.file_scope_constants.borrow_mut();
                    // File-scope constants and constant functions override prescan globals
                    constants.own.extend(file_constants);
                    constants.own.extend(fn_constants);
                }

                // Pre-scan for functions that conditionally initialize pointer params
                let mut cond_init = HashMap::new();
                {
                    let summaries = self.cross_file_summaries.borrow();
                    scan_conditionally_init_functions(node, source, &summaries, &mut cond_init);
                }
                *self.conditionally_init_fns.borrow_mut() = cond_init;

                // Precompute output-parameter indices for the function-like macros
                // actually invoked in this file (cheap: only invoked names, once per
                // file). Macros whose body assigns a parameter (e.g. CF_DATA_SAVE)
                // write that argument — feeds the init-state transfer + read-checker.
                let macros = self.file_function_macros(node, source);
                *self.file_macro_aliases.borrow_mut() =
                    Arc::new(self.allocation_aliases(node, source));
                // A file with no function-like macros must not keep the
                // previous file's output arguments.
                self.macro_output_params.borrow_mut().clear();
                if !macros.is_empty() {
                    let mut invoked = HashSet::new();
                    collect_invoked_macro_names(node, source, &macros, &mut invoked);
                    let mut out_params = HashMap::new();
                    let cross_file_summaries = self.cross_file_summaries.borrow();
                    for name in invoked {
                        let mut idx = crate::analyze::macro_expand::macro_output_param_indices(
                            &macros,
                            &name,
                            crate::analyze::macro_expand::Live::All,
                        );
                        // No output arg from the macro's own body text? It may
                        // still be a "pure forwarding" macro (curl's
                        // `Curl_rand(a,b,c)` -> `Curl_rand_bytes(a,b,c)`) whose
                        // forwarded function genuinely writes through one of
                        // those args, per its own (already-computed)
                        // FunctionSummary -- an earlier fix.
                        if idx.is_empty() {
                            if let Some((callee, param_map)) =
                                crate::analyze::macro_expand::macro_forwarding_target(
                                    &macros, &name,
                                )
                            {
                                if let Some(summary) = cross_file_summaries.get(&callee) {
                                    let mut mapped: Vec<usize> = summary
                                        .unconditional_modifies_params
                                        .iter()
                                        .filter_map(|&callee_idx| {
                                            param_map.get(callee_idx).copied().flatten()
                                        })
                                        .collect();
                                    mapped.sort_unstable();
                                    idx = mapped;
                                }
                            }
                        }
                        if !idx.is_empty() {
                            out_params.insert(name, idx);
                        }
                    }
                    drop(cross_file_summaries);
                    *self.macro_output_params.borrow_mut() = out_params;
                }

                *self.macro_untouched_params.borrow_mut() =
                    self.untouched_macro_params(node, source, &macros);
                *self.file_function_macros.borrow_mut() = Arc::new(macros);
            }

            if node.kind() == "function_definition" {
                if let Some(body) = node.child_by_field_name("body") {
                    // Get pre-built CFG or build one on the fly
                    let inline_cfg;
                    let cfg = if let Some(c) = cfgs.get(&node.start_byte()) {
                        c
                    } else if let Some(c) = cfg_mod::build_function_cfg(node, source) {
                        inline_cfg = c;
                        &inline_cfg
                    } else {
                        continue;
                    };

                    // Run CFG-based init-state dataflow
                    let statics = self.file_scope_statics.borrow();
                    let (config, read_only_fns) =
                        &*file_config.get_or_insert_with(|| self.file_init_config());
                    let file_index =
                        file_index.get_or_insert_with(|| Rc::new(ast_utils::ScopeIndex::new(root)));
                    // One resolver for the file, so the dataflow's every
                    // condition reads the file's scopes as already gathered.
                    let file_scopes = file_scopes.get_or_insert_with(|| {
                        ast_utils::ScopeDeclarations::over(Rc::clone(file_index))
                    });
                    let analysis = init_state::analyze_init_states_in(
                        cfg,
                        node,
                        source,
                        &statics,
                        config,
                        file_scopes,
                    );

                    // Walk AST for read sites and check each against dataflow result
                    let mut reported: HashSet<String> = HashSet::new();
                    let lookups = FunctionLookups::new(
                        &body,
                        file_index,
                        IndexRanges {
                            cfgs: Arc::clone(&cfgs),
                            vra: Arc::clone(&self.vra_results.borrow()),
                            macros: Arc::clone(&self.file_scope_constants.borrow().macros),
                            lazy: &library,
                            computed: RefCell::default(),
                        },
                    );
                    check_reads(
                        &root,
                        &body,
                        source,
                        &analysis,
                        cfg,
                        &body,
                        &lookups,
                        &mut violations,
                        &mut reported,
                        config,
                    );

                    check_append_call_reads(
                        &body,
                        source,
                        &analysis,
                        cfg,
                        &lookups,
                        &mut violations,
                        &mut reported,
                        config,
                    );

                    // Check for cross-file calls passing &uninit_var to functions
                    // that read through the pointer (variant 63/64 pattern).
                    if !read_only_fns.is_empty() {
                        check_cross_file_uninit_calls(
                            &body,
                            source,
                            &analysis,
                            cfg,
                            &body,
                            read_only_fns,
                            &mut violations,
                            &mut reported,
                        );
                    }
                }
            }
        }

        violations
    }
}

// ---------------------------------------------------------------------------
// AST walk for read sites
// ---------------------------------------------------------------------------

/// What a variable index into a buffer is bounded by where it is read:
/// the value ranges of the function it is in. The scan's own results are
/// read when another enabled rule had it compute them; otherwise only a
/// function holding such a read is analyzed, once, when the read is met.
/// Asking the scan for value ranges instead ran the analysis over every
/// function of every file, which on a 9 MB amalgamation outlasts the time
/// a file's analysis is given, for the few reads that need it.
///
/// That analysis reads library calls and types as the scan's does, from
/// the same tables ([`value_range::LibraryCalls`]): which `abs` and `sqrt`
/// a guard may be read through, and which comparisons convert a signed
/// operand to an unsigned type (`x >= 0u`), which narrow nothing. Without
/// the types it would narrow on those, and find in bounds a read the scan
/// does not. It reads the file's own `#define` constants over the
/// project's, as the scan does. What it lacks are the summaries the scan
/// derives for this file: the ranges its own calls pass each parameter. That
/// is a bound it does not apply, so a parameter keeps its type's whole
/// range, and its ranges can only be wider than the scan's: a read it finds
/// in bounds the scan would find in bounds too.
struct IndexRanges<'l> {
    cfgs: Arc<HashMap<usize, FunctionCfg>>,
    vra: Arc<HashMap<usize, RangeAnalysisResult>>,
    macros: Arc<HashMap<String, i64>>,
    /// What a function is analyzed with when the scan computed no ranges.
    lazy: &'l dyn LazyRanges,
    /// The functions analyzed here, by start byte, when the scan computed
    /// none.
    computed: RefCell<HashMap<usize, Option<RangeAnalysisResult>>>,
}

/// What [`IndexRanges`] analyzes a function with when the scan computed no
/// ranges ([`FileLibrary`]).
trait LazyRanges {
    /// The value ranges of `func`, whose CFG is `cfg`.
    fn analyze(&self, cfg: &FunctionCfg, func: &Node, source: &str) -> RangeAnalysisResult;
    /// The macro constants they were analyzed with.
    fn macros(&self) -> &HashMap<String, i64>;
}

/// What the scan analyzes a file's functions with, less the summaries it
/// derives for the file: its library calls and types, the replay summaries,
/// and the file's own `#define` constants over the project's.
struct FileRangeContext<'a> {
    calls: value_range::LibraryCalls<'a>,
    replay: Arc<HashMap<String, FunctionSummary>>,
    macros: HashMap<String, i64>,
}

/// A file's [`FileRangeContext`], built the first time a range is asked
/// for: most files have no read that needs one.
struct FileLibrary<'a> {
    summaries: &'a ScopedTable<FunctionSummary>,
    build: Box<dyn Fn() -> FileRangeContext<'a> + 'a>,
    built: std::cell::OnceCell<FileRangeContext<'a>>,
}

impl<'a> FileLibrary<'a> {
    fn context(&self) -> &FileRangeContext<'a> {
        self.built.get_or_init(|| (self.build)())
    }
}

impl LazyRanges for FileLibrary<'_> {
    fn analyze(&self, cfg: &FunctionCfg, func: &Node, source: &str) -> RangeAnalysisResult {
        let context = self.context();
        value_range::analyze_value_ranges_with_replay(
            cfg,
            func,
            source,
            &context.macros,
            self.summaries,
            &context.replay,
            &context.calls,
        )
    }

    fn macros(&self) -> &HashMap<String, i64> {
        &self.context().macros
    }
}

impl IndexRanges<'_> {
    /// The inclusive range of the offset expression `index` where it
    /// stands, when value-range analysis bounds it.
    fn of(&self, index: &Node, source: &str) -> Option<(i64, i64)> {
        let func = ast_utils::find_containing_function(index)?;
        let ranges = if self.vra.is_empty() {
            let start = func.start_byte();
            let cfg = self.cfgs.get(&start)?;
            let mut computed = self.computed.borrow_mut();
            let result = computed
                .entry(start)
                .or_insert_with(|| Some(self.lazy.analyze(cfg, &func, source)));
            let body = func.child_by_field_name("body")?;
            let macros = self.lazy.macros();
            let ranges = value_range::get_all_var_ranges_at(
                result.as_ref()?,
                cfg,
                &body,
                source,
                macros,
                index.start_byte(),
            )?;
            return const_eval::try_evaluate_range(index, source, macros, &ranges)
                .map(|range| (range.min, range.max));
        } else {
            vra_access::var_ranges_replay_in(
                &self.cfgs,
                &self.vra,
                &func,
                index,
                source,
                &self.macros,
            )?
        };
        const_eval::try_evaluate_range(index, source, &self.macros, &ranges)
            .map(|range| (range.min, range.max))
    }
}

/// Walk the AST looking for reads of tracked variables.
/// What every read of one function asks through, built once for the
/// function: its statements by byte range and each block's declarations.
/// Built again at each read, each was a pass over the body, so checking
/// the reads of a long function cost the square of its length.
struct FunctionLookups<'t, 'l> {
    statements: StatementLookup<'t>,
    /// Bounds on a variable index, for [`init_state::reads_unwritten_element`].
    index_ranges: IndexRanges<'l>,
    declarations: ast_utils::ScopeDeclarations<'t>,
    /// The file's index, which resolves each read's identifier and gives
    /// the parents the read predicates step through.
    file: Rc<ast_utils::ScopeIndex<'t>>,
}

impl<'t, 'l> FunctionLookups<'t, 'l> {
    fn new(
        body: &Node<'t>,
        file: &Rc<ast_utils::ScopeIndex<'t>>,
        index_ranges: IndexRanges<'l>,
    ) -> Self {
        Self {
            statements: StatementLookup::new(body),
            index_ranges,
            declarations: ast_utils::ScopeDeclarations::over(file.clone()),
            file: file.clone(),
        }
    }

    /// The file's nodes and their parents.
    fn tree(&self) -> &NodeIndex<'t> {
        self.file.nodes()
    }

    /// [`init_state::get_var_info_at_with_config`] over this function's body.
    fn var_info_at(
        &self,
        analysis: &InitAnalysisResult,
        cfg: &FunctionCfg,
        source: &str,
        var_name: &str,
        byte_offset: usize,
        config: &init_state::InitAnalysisConfig,
    ) -> Option<init_state::VarInfo> {
        init_state::get_var_info_at_in(
            analysis,
            cfg,
            &self.statements,
            source,
            var_name,
            byte_offset,
            config,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn check_reads<'t>(
    root: &Node<'t>,
    node: &Node<'t>,
    source: &str,
    analysis: &InitAnalysisResult,
    cfg: &FunctionCfg,
    body: &Node,
    lookups: &FunctionLookups<'t, '_>,
    violations: &mut Vec<RuleViolation>,
    reported: &mut HashSet<String>,
    config: &init_state::InitAnalysisConfig,
) {
    let asm_ranges = asm_call_ranges(body, source);

    for n in query::find_descendants_of_kinds(
        *node,
        &["identifier", "pointer_expression", "subscript_expression"],
    ) {
        match n.kind() {
            "identifier" => {
                check_identifier_read(
                    root,
                    &n,
                    source,
                    analysis,
                    cfg,
                    body,
                    lookups,
                    violations,
                    reported,
                    config,
                    &asm_ranges,
                );
            }
            "pointer_expression" => {
                // *ptr — check if ptr content is uninitialized
                let text = get_node_text(&n, source);
                if text.starts_with('*') {
                    check_deref_read(
                        &n, source, analysis, cfg, lookups, violations, reported, config,
                    );
                }
            }
            "subscript_expression" => {
                check_subscript_read(
                    &n, source, analysis, cfg, lookups, violations, reported, config,
                );
            }
            _ => {}
        }
    }
}

/// Collect the names of function-like macros (present in `macros`) that are
/// invoked as `call_expression`s anywhere under `node`. Used to limit the
/// (slightly costly) output-param computation to macros actually used in the
/// file, rather than the whole cross-file macro table.
fn collect_invoked_macro_names(
    node: &Node,
    source: &str,
    macros: &HashMap<String, crate::analyze::macro_expand::FunctionMacro>,
    out: &mut HashSet<String>,
) {
    for call in query::find_descendants_of_kind(*node, "call_expression") {
        if let Some(func) = call.child_by_field_name("function") {
            if func.kind() == "identifier" {
                let name = get_node_text(&func, source);
                if macros.contains_key(name) {
                    out.insert(name.to_string());
                }
            }
        }
    }
}

/// True if `node` is a bare-identifier argument occupying an *output* position
/// (per `macro_output_params`) of a function-like macro invocation — i.e. the
/// macro writes this argument, so reading it there is not a use of an
/// uninitialized value. Mirrors `macro_semantics::is_macro_output_arg` for
/// expansion-derived (rather than registry) macros.
fn is_function_macro_output_arg<'t>(
    node: &Node<'t>,
    tree: &NodeIndex<'t>,
    source: &str,
    macro_output_params: &HashMap<String, Vec<usize>>,
) -> bool {
    if node.kind() != "identifier" {
        return false;
    }
    // identifier -> argument_list -> call_expression
    let arg_list = match tree.parent_or_climb(node) {
        Some(p) if p.kind() == "argument_list" => p,
        _ => return false,
    };
    let call = match tree.parent_or_climb(&arg_list) {
        Some(c) if c.kind() == "call_expression" => c,
        _ => return false,
    };
    let func_name = match call.child_by_field_name("function") {
        Some(f) => get_node_text(&f, source),
        None => return false,
    };
    let out_indices = match macro_output_params.get(func_name) {
        Some(v) => v,
        None => return false,
    };
    let args = crate::analyze::macro_semantics::positional_args(&call);
    let target = node.id();
    for (pos, arg) in args.into_iter().enumerate() {
        if arg.id() == target {
            return out_indices.contains(&pos);
        }
    }
    false
}

/// The nearest enclosing `#ifdef`/`#ifndef` guard around `node`, as a key
/// combining the directive spelling and the guarded macro name (e.g.
/// `"#ifdef:CONFIG_ELOOP_SELECT"`) so `#ifdef X` and `#ifndef X` -- opposite
/// conditions -- never compare equal. `tree-sitter-c` parses both directives
/// as the same `preproc_ifdef` node kind (field `name` for the macro,
/// `alternative` for a trailing `#else`/`#elif`), distinguished only by the
/// literal leading token. Returns `None` when `node` is in the `#else`/`#elif`
/// alternative of the nearest conditional (a different, unrelated branch) or
/// there is no enclosing conditional before `boundary` (the function body).
/// See [`all_write_sites_ifdef_correlated`] for why this matters.
fn enclosing_ifdef_guard_key(node: &Node, boundary: &Node, source: &str) -> Option<String> {
    let mut current = *node;
    while current.id() != boundary.id() {
        let Some(parent) = current.parent() else {
            // No `preproc_ifdef` ancestor found before running out of tree
            // -- same "give up" case as reaching `boundary` below.
            return blanked_label_guard_key(node, boundary, source);
        };
        if parent.kind() == "preproc_ifdef" {
            let is_alt = parent
                .child_by_field_name("alternative")
                .is_some_and(|alt| alt.id() == current.id());
            if is_alt {
                return None;
            }
            let directive = parent.child(0).map(|c| get_node_text(&c, source))?;
            let name = parent.child_by_field_name("name")?;
            return Some(format!("{directive}:{}", get_node_text(&name, source)));
        }
        if parent.id() == boundary.id() {
            // No real `preproc_ifdef` ancestor -- fall back to the
            // text-level marker `label_preproc_guard::blank_label_guarded_preproc`
            // leaves behind when it removes a label-adjacent
            // `#ifdef`/`#ifndef` guard's AST node entirely.
            // Without this, a read site inside such a guard reports `None`
            // even though a real, unblanked occurrence of the identical
            // macro elsewhere in the function correctly resolves via the
            // path above -- defeating `all_write_sites_ifdef_correlated`
            // purely because of *how* the read's guard happened to parse.
            return blanked_label_guard_key(node, boundary, source);
        }
        current = parent;
    }
    None
}

/// Text-level fallback for [`enclosing_ifdef_guard_key`]: scan `source`
/// backward, line by line, from `node`'s own line up to (not past)
/// `boundary`'s start line, looking for a marker left by
/// `label_preproc_guard::blank_label_guarded_preproc` (an earlier fix -- kept
/// manually in sync with that module's `open_marker`/`CLOSE_MARKER`
/// formats: `"/*G{d|n}:{NAME}*/"` opening, `"/*E*/"` closing).
///
/// The first marker encountered going backward decides the answer: an open
/// marker means `node` is still inside that guard (return its key, in the
/// same `"{directive}:{name}"` format the AST-based path above produces, so
/// it compares equal to a real, unblanked occurrence of the same macro); a
/// close marker means `node` is past an unrelated, already-closed guard
/// (return `None` rather than incorrectly matching something earlier).
/// Reaching `boundary` without finding either also returns `None`.
fn blanked_label_guard_key(node: &Node, boundary: &Node, source: &str) -> Option<String> {
    let node_line = node.start_position().row;
    let boundary_line = boundary.start_position().row;
    if node_line <= boundary_line {
        return None;
    }
    let lines: Vec<&str> = source.lines().collect();
    for line in lines.get(boundary_line..node_line)?.iter().rev() {
        let trimmed = line.trim();
        if trimmed == "/*E*/" {
            return None;
        }
        if let Some(rest) = trimmed.strip_prefix("/*G") {
            let Some(rest) = rest.strip_suffix("*/") else {
                continue;
            };
            let mut parts = rest.splitn(2, ':');
            let (Some(sigil), Some(name)) = (parts.next(), parts.next()) else {
                continue;
            };
            let directive = match sigil {
                "d" => "#ifdef",
                "n" => "#ifndef",
                _ => continue,
            };
            return Some(format!("{directive}:{name}"));
        }
    }
    None
}

/// True if `var_name` has at least one write site in `body` (a plain
/// `var = …` assignment, or `var = …` as part of its own declaration) and
/// EVERY such write site sits under the identical `#ifdef`/`#ifndef` guard
/// as `read_guard_key` (from [`enclosing_ifdef_guard_key`] at the read site).
///
/// Motivation: aurora-lint has no preprocessor, so
/// `cfg::process_preproc_conditional` models each `#ifdef GUARD ... #endif`
/// occurrence as an independent "maybe compiled, maybe not" branch+join.
/// When a variable's only writes AND the read in question are all under the
/// textually identical guard, that independence assumption is wrong -- one
/// macro's defined-ness is a single fixed fact for the whole translation
/// unit, so every occurrence of `GUARD` resolves the same way, and the
/// dataflow's MaybeUninitialized is a modeling artifact, not a real risk.
/// Conservative by construction: any write with no guard at all, a
/// DIFFERENT guard, or zero writes found at all, returns `false` (keep
/// flagging as before) -- this only suppresses the exact correlated shape.
fn all_write_sites_ifdef_correlated(
    body: &Node,
    var_name: &str,
    read_guard_key: &str,
    source: &str,
) -> bool {
    let mut found_any = false;
    for assign in query::find_descendants_of_kind(*body, "assignment_expression") {
        let Some(left) = assign.child_by_field_name("left") else {
            continue;
        };
        if left.kind() != "identifier" || get_node_text(&left, source) != var_name {
            continue;
        }
        found_any = true;
        match enclosing_ifdef_guard_key(&assign, body, source) {
            Some(key) if key == read_guard_key => {}
            _ => return false,
        }
    }
    for init_decl in query::find_descendants_of_kind(*body, "init_declarator") {
        let Some(declarator) = init_decl.child_by_field_name("declarator") else {
            continue;
        };
        if get_identifier_from_declarator(&declarator, source) != var_name {
            continue;
        }
        found_any = true;
        match enclosing_ifdef_guard_key(&init_decl, body, source) {
            Some(key) if key == read_guard_key => {}
            _ => return false,
        }
    }
    found_any
}

/// True if `body` contains an object-like `#define var_name ...`
/// (`preproc_def` whose `name` field spells `var_name`) anywhere. This is
/// almost always the alternative branch of an `#ifdef`/`#ifndef` whose
/// other branch assigns a same-named real variable, e.g. sqlite's
/// `#ifndef SQLITE_OMIT_TRIGGER pTrigger = sqlite3TriggersExist(...); #else
/// # define pTrigger 0 #endif`. aurora-lint has no preprocessor, so a later,
/// unconditional read of `var_name` after the `#endif` looks like a join of
/// "assigned in one branch, untouched in the other" -- MaybeUninitialized.
/// But that's not a real risk in any actually-compiled configuration:
/// whichever branch's guard condition holds, either the variable is
/// assigned directly, or it is `#define`d to a constant that the
/// preprocessor substitutes at every later use (including this read) for
/// the rest of the translation unit -- so in that configuration this
/// "read" is never actually of the declared variable at all (an earlier fix
/// category 5; sqlite's insert.c/delete.c/update.c pTrigger/tmask/isView).
fn has_macro_shadow_definition(body: &Node, var_name: &str, source: &str) -> bool {
    query::find_descendants_of_kind(*body, "preproc_def")
        .iter()
        .any(|def| {
            def.child_by_field_name("name")
                .is_some_and(|n| get_node_text(&n, source) == var_name)
        })
}

/// Append-style functions that both read (find the existing null terminator)
/// and write their first argument. `get_output_arg_indices` models arg 0 as
/// pure output so ordinary reads of it don't false-positive elsewhere; this
/// check restores the read half specifically for the case that matters:
/// content that is still unsafe (e.g. `dst = uninit_array;` decay, or
/// `malloc` without a subsequent write) at the point it's appended to.
const APPEND_FUNCTIONS: &[&str] = &["strcat", "strncat", "wcscat", "wcsncat"];

/// Check calls to append-style functions (`strcat(dst, src)`) whose
/// destination argument is still content-unsafe — the append needs an
/// existing null terminator that was never written.
fn check_append_call_reads(
    node: &Node,
    source: &str,
    analysis: &InitAnalysisResult,
    cfg: &FunctionCfg,
    lookups: &FunctionLookups,
    violations: &mut Vec<RuleViolation>,
    reported: &mut HashSet<String>,
    config: &init_state::InitAnalysisConfig,
) {
    for call in query::find_descendants_of_kind(*node, "call_expression") {
        let Some(func) = call.child_by_field_name("function") else {
            continue;
        };
        if func.kind() != "identifier" {
            continue;
        }
        let func_name = get_node_text(&func, source);
        if !APPEND_FUNCTIONS.contains(&func_name) {
            continue;
        }
        let Some(args) = call.child_by_field_name("arguments") else {
            continue;
        };
        let Some(first_arg) = (0..args.child_count())
            .filter_map(|i| args.child(i))
            .find(|c| !matches!(c.kind(), "," | "(" | ")"))
        else {
            continue;
        };
        if first_arg.kind() != "identifier" {
            continue;
        }
        let var_name = get_node_text(&first_arg, source).to_string();
        if !analysis.tracked_vars.contains(&var_name) || reported.contains(&var_name) {
            continue;
        }
        let Some(info) =
            lookups.var_info_at(analysis, cfg, source, &var_name, call.start_byte(), config)
        else {
            continue;
        };
        if matches!(info.state, InitState::MallocUninitialized) && !info.is_unsigned_char {
            reported.insert(var_name.clone());
            violations.push(RuleViolation {
                rule_id: "EXP33-C".to_string(),
                severity: Severity::High,
                message: format!(
                    "'{}' passed to '{}' without prior initialization (append requires an existing null terminator)",
                    var_name, func_name
                ),
                file_path: String::new(),
                line: call.start_position().row + 1,
                column: call.start_position().column + 1,
                suggestion: Some(format!(
                    "Initialize '{}' (e.g., null-terminate it) before appending to it",
                    var_name
                )),
                ..Default::default()
            });
        }
    }
}

/// Check for calls that pass `&uninit_var` to cross-file functions that read
/// through the pointer without writing first (variant 63/64 pattern).
fn check_cross_file_uninit_calls(
    node: &Node,
    source: &str,
    analysis: &InitAnalysisResult,
    cfg: &FunctionCfg,
    body: &Node,
    read_only_fns: &HashMap<String, HashSet<usize>>,
    violations: &mut Vec<RuleViolation>,
    reported: &mut HashSet<String>,
) {
    for call in query::find_descendants_of_kind(*node, "call_expression") {
        if let Some(func) = call.child_by_field_name("function") {
            let func_name = get_node_text(&func, source).to_string();
            if let Some(read_only_params) = read_only_fns.get(&func_name) {
                if let Some(args) = call.child_by_field_name("arguments") {
                    let mut arg_idx: usize = 0;
                    for i in 0..args.child_count() {
                        if let Some(arg) = args.child(i) {
                            if arg.kind() == "," || arg.kind() == "(" || arg.kind() == ")" {
                                continue;
                            }
                            if read_only_params.contains(&arg_idx) {
                                // Check if arg is &var where var is uninitialized
                                let var_name = extract_addr_of_var(&arg, source);
                                if !var_name.is_empty()
                                    && analysis.tracked_vars.contains(&var_name)
                                    && !reported.contains(&var_name)
                                {
                                    if let Some(info) = init_state::get_var_info_at_with_config(
                                        analysis,
                                        cfg,
                                        body,
                                        source,
                                        &var_name,
                                        call.start_byte(),
                                        &init_state::InitAnalysisConfig::default(),
                                    ) {
                                        if info.state.is_unsafe() && !info.is_unsigned_char {
                                            reported.insert(var_name.clone());
                                            violations.push(RuleViolation {
                                                rule_id: "EXP33-C".to_string(),
                                                severity: Severity::High,
                                                message: format!(
                                                    "Passing pointer to uninitialized variable '{}' to '{}' which reads the value",
                                                    var_name, func_name
                                                ),
                                                file_path: String::new(),
                                                line: call.start_position().row + 1,
                                                column: call.start_position().column + 1,
                                                suggestion: Some(format!(
                                                    "Initialize '{}' before passing its address to '{}'",
                                                    var_name, func_name
                                                )),
                                                ..Default::default()
                                            });
                                        }
                                    }
                                }
                            }
                            arg_idx += 1;
                        }
                    }
                }
            }
        }
    }
}

/// Extract the variable name from an `&var` expression. Returns empty string if not `&var`.
fn extract_addr_of_var(node: &Node, source: &str) -> String {
    // Direct &var: pointer_expression with & operator
    if node.kind() == "pointer_expression" {
        let text = get_node_text(node, source);
        if text.starts_with('&') {
            if let Some(arg) = node.child_by_field_name("argument") {
                if arg.kind() == "identifier" {
                    return get_node_text(&arg, source).to_string();
                }
            }
        }
    }
    // Parenthesized: (&var)
    if node.kind() == "parenthesized_expression" {
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                let result = extract_addr_of_var(&child, source);
                if !result.is_empty() {
                    return result;
                }
            }
        }
    }
    String::new()
}

/// Check if an identifier read is of an uninitialized variable.
#[allow(clippy::too_many_arguments)]
fn check_identifier_read<'t>(
    root: &Node<'t>,
    node: &Node<'t>,
    source: &str,
    analysis: &InitAnalysisResult,
    cfg: &FunctionCfg,
    body: &Node,
    lookups: &FunctionLookups<'t, '_>,
    violations: &mut Vec<RuleViolation>,
    reported: &mut HashSet<String>,
    config: &init_state::InitAnalysisConfig,
    asm_ranges: &[(usize, usize)],
) {
    let var_name = get_node_text(node, source).to_string();

    // Skip if not tracked
    if !analysis.tracked_vars.contains(&var_name) {
        return;
    }

    // Skip if already reported
    if reported.contains(&var_name) {
        return;
    }

    // Skip if this is NOT a read context
    let tree = lookups.tree();
    if !is_read_context(
        node,
        tree,
        source,
        &config.cross_file_output_params,
        asm_ranges,
    ) {
        return;
    }

    // The state is tracked per NAME, so a variable declared in an inner block
    // outlives its scope in the table. An occurrence no declaration in scope
    // binds is not that variable (ADR-0006): valkey evict.c declares
    // `serverDb *db` inside its eviction loop, and after the loop
    // `latencyTraceIfNeeded(db, ...)` passes `db` as a macro's type token,
    // which read as that variable "maybe uninitialized".
    if lookups
        .declarations
        .resolve_identifier_declarator_in(root, node, &var_name, source)
        .is_none()
    {
        return;
    }

    // Skip identifiers that are the iterator/temp/out argument of a known
    // iterator/find macro (utlist/uthash/BSD-queue). The macro *writes* these
    // args, so their appearance in the invocation is not a use of an
    // uninitialized value. See crate::analyze::macro_semantics (Phase 1 of
    // docs/design/macro-expansion.md).
    if crate::analyze::macro_semantics::is_macro_output_arg(node, tree, source) {
        return;
    }

    // Skip identifiers that are the *output* argument of a function-like macro
    // whose body assigns them (e.g. curl's `CF_DATA_SAVE(save, …)`). The macro
    // writes this arg, so its appearance in the invocation is not a read of an
    // uninitialized value. Phase 2c-ii of docs/design/macro-expansion.md.
    if is_function_macro_output_arg(node, tree, source, &config.macro_output_params) {
        return;
    }

    // Skip an argument some build's definition drops and no build reads
    // (`GET(v)` that is `((v) = f())` in one build and `0` in the other).
    // Nothing reads it here; if no build wrote it, the next use is where
    // the uninitialized value shows.
    if is_function_macro_output_arg(node, tree, source, &config.macro_untouched_params) {
        return;
    }

    // Query init state at this point

    let info =
        match lookups.var_info_at(analysis, cfg, source, &var_name, node.start_byte(), config) {
            Some(i) => i,
            None => return,
        };

    // EXP33-C exception: reading uninitialized unsigned char is permitted
    if info.is_unsigned_char {
        return;
    }

    // A structure written member by member: a read of a member none of
    // those writes covers on every path reads an indeterminate value,
    // though the structure counts as written.
    if let Some(member) = unwritten_member_read(node, body, &var_name, &info, tree, source, config)
    {
        reported.insert(var_name.clone());
        violations.push(RuleViolation {
            rule_id: "EXP33-C".to_string(),
            severity: Severity::High,
            message: format!(
                "Member '{var_name}.{member}' may be read before it is written: the writes \
                 to '{var_name}' before this read cover only its other members"
            ),
            file_path: String::new(),
            line: node.start_position().row + 1,
            column: node.start_position().column + 1,
            suggestion: Some(format!(
                "Write '{var_name}.{member}' before reading it, or initialize '{var_name}' \
                 whole (`= {{0}}` or memset)"
            )),
            ..Default::default()
        });
        return;
    }

    // A string read of a buffer a copy loop filled sees the state before
    // the loop when the store after it wrote no terminator: the reader runs
    // past the store. A read that takes a count of elements sees them all
    // written.
    let mut info = info;
    let mut unterminated = false;
    if let Some(before) = info
        .unterminated
        .filter(|_| info.state == InitState::Initialized && reads_to_terminator(node, source))
    {
        info.state = before;
        unterminated = true;
    }

    // Only flag truly uninitialized or maybe-uninitialized reads
    if !info.state.is_unsafe() {
        return;
    }

    if info.is_array && array_name_decays_unread(node, tree, source) {
        return;
    }

    // aurora-lint has no preprocessor, so an `#ifdef GUARD ... #endif` block is
    // modeled as possibly-compiled-or-possibly-skipped, independently at
    // each occurrence (see `cfg::process_preproc_conditional`). When a
    // variable is written ONLY inside one or more `#ifdef`/`#ifndef` blocks
    // and this read sits inside a block with the textually IDENTICAL guard
    // (same directive, same macro name), the two are not actually
    // independent: `GUARD`'s defined-ness is one fixed fact for the whole
    // translation unit, so in every real compiled configuration the write
    // and this read either both happen or both don't. Flagging
    // MaybeUninitialized here is an artifact of modeling each occurrence as
    // an independent coin flip, not a real risk (hostap's
    // eloop_run: `rfds` is declared+malloc'd only under
    // `#ifdef CONFIG_ELOOP_SELECT` and read here under the identical
    // guard). Scoped to MaybeUninitialized only -- a bare Uninitialized
    // read (no write anywhere) is unaffected by this and still flagged.
    if matches!(info.state, InitState::MaybeUninitialized)
        && maybe_uninitialized_read_is_correlated(node, body, &var_name, source, config)
    {
        return;
    }

    reported.insert(var_name.clone());

    let message = if unterminated {
        format!(
            "Variable '{var_name}' may be read past the elements written: the store after \
             the copy loop that filled it may not write a terminator"
        )
    } else if matches!(info.state, InitState::MaybeUninitialized) {
        format!(
            "Variable '{}' may be used uninitialized (not assigned on all paths)",
            var_name
        )
    } else {
        format!("Variable '{}' is used uninitialized", var_name)
    };

    violations.push(RuleViolation {
        rule_id: "EXP33-C".to_string(),
        severity: Severity::High,
        message,
        file_path: String::new(),
        line: node.start_position().row + 1,
        column: node.start_position().column + 1,
        suggestion: Some(format!(
            "Initialize '{}' before use, e.g., at its declaration",
            var_name
        )),
        ..Default::default()
    });
}

/// Whether `node` is an argument a call reads up to its terminator: a
/// string argument of a `<string.h>` reader or converter (`strlen(d)`,
/// `strcmp(d, s)`, the source of `strcpy`), of `puts`/`fputs`, or one a
/// printf-family format reads with a `%s` that sets no precision. A read
/// bounded by a count (`memcmp`, `strncmp`, `%.4s`) is not one.
fn reads_to_terminator(node: &Node, source: &str) -> bool {
    let mut arg = *node;
    while let Some(parent) = arg
        .parent()
        .filter(|p| matches!(p.kind(), "parenthesized_expression" | "cast_expression"))
    {
        arg = parent;
    }
    let Some(list) = arg.parent().filter(|p| p.kind() == "argument_list") else {
        return false;
    };
    let Some(call) = list.parent().filter(|c| c.kind() == "call_expression") else {
        return false;
    };
    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    let args: Vec<Node> = (0..list.named_child_count())
        .filter_map(|i| list.named_child(i))
        .filter(|a| a.kind() != "comment")
        .collect();
    let Some(index) = args.iter().position(|a| a.id() == arg.id()) else {
        return false;
    };
    let name = get_node_text(&func, source);
    let string_args: &[usize] = match name {
        "strlen" | "wcslen" | "strdup" | "wcsdup" | "puts" | "fputs" | "fputws" | "atoi"
        | "atol" | "atoll" | "atof" | "strtol" | "strtoll" | "strtoul" | "strtoull" | "strtod"
        | "strtof" | "strtold" | "strchr" | "strrchr" | "wcschr" | "wcsrchr" => &[0],
        "strcmp" | "wcscmp" | "strcoll" | "strstr" | "wcsstr" | "strpbrk" | "wcspbrk"
        | "strspn" | "wcsspn" | "strcspn" | "wcscspn" | "strcasecmp" => &[0, 1],
        "strcpy" | "wcscpy" | "strcat" | "wcscat" => &[1],
        _ => {
            let format_index = match name {
                "printf" | "wprintf" => 0,
                "fprintf" | "sprintf" | "dprintf" | "fwprintf" => 1,
                "snprintf" | "swprintf" => 2,
                _ => return false,
            };
            let Some(format) = args
                .get(format_index)
                .and_then(|f| format_slots::string_literal_text(f, source))
            else {
                return false;
            };
            return index > format_index
                && format_slots::printf_reading(&format)
                    .spec(index - format_index - 1)
                    .is_some_and(|spec| spec.ends_with('s') && !spec.contains('.'));
        }
    };
    string_args.contains(&index)
}

/// `node` under any parentheses and casts.
fn strip_value(mut node: Node<'_>) -> Node<'_> {
    while matches!(node.kind(), "parenthesized_expression" | "cast_expression") {
        let inner = if node.kind() == "cast_expression" {
            node.child_by_field_name("value")
        } else {
            node.named_child(0)
        };
        match inner {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

/// The member a read of the structure variable `var_name` at `node` takes
/// without its writes having covered it on every path: `b` in `s.b` after
/// only `s.a = 1`. The storage a member shares in an anonymous union counts
/// as written by a write to any member of it. `None` where the
/// plain-variable path would not report either, or where the structure's
/// writes may not all be counted:
/// - the member name is not one the structure's definitions declare (a
///   macro for another member path, `#define alias when.sec`), so the
///   storage it reads is not known;
/// - the read is unevaluated (`__typeof__(s.b)`; `sizeof` never reaches
///   here, since `is_read_context` already leaves it out);
/// - an array member used whole decays to a pointer, as a plain array
///   handed to a call does (`fill(s.buf)`, `p = s.buf`);
/// - every write of the member sits under the `#ifdef` guard the read sits
///   under ([`all_write_sites_ifdef_correlated`] for a member);
/// - the structure escapes ([`structure_escapes`]).
fn unwritten_member_read<'t>(
    node: &Node<'t>,
    body: &Node,
    var_name: &str,
    info: &init_state::VarInfo,
    tree: &NodeIndex<'t>,
    source: &str,
    config: &init_state::InitAnalysisConfig,
) -> Option<String> {
    let layout = info.structure.as_deref()?;
    let member = member_read(node, tree, source, layout).filter(|m| layout.declares(m))?;
    let storage = layout.storage_of(&member);
    if !info.member_unwritten(&storage) {
        return None;
    }
    let access = tree.parent_or_climb(node)?;
    let mut access = access;
    while access.kind() != "field_expression" {
        access = tree.parent_or_climb(&access)?;
    }
    if in_typeof(&access, tree, source) {
        return None;
    }
    // The member path the access reads at its end (`in.arr` in
    // `s.in.arr`), and the node that ends it.
    let mut path = member.clone();
    let mut end = access;
    while let Some(parent) = tree.parent_or_climb(&end).filter(|p| {
        p.kind() == "field_expression"
            && p.child_by_field_name("operator")
                .is_some_and(|op| get_node_text(&op, source) == ".")
            && p.child_by_field_name("argument")
                .is_some_and(|a| a.id() == end.id())
    }) {
        let Some(field) = parent.child_by_field_name("field") else {
            break;
        };
        path = format!("{path}.{}", get_node_text(&field, source));
        end = parent;
    }
    if layout.may_be_array(&path) && member_array_decays_unread(&end, tree, source) {
        return None;
    }
    if enclosing_ifdef_guard_key(&access, body, source).is_some_and(|guard| {
        member_writes_all_under(body, var_name, &storage, layout, &guard, source)
    }) {
        return None;
    }
    if structure_escapes(body, var_name, &storage, layout, node, source, config) {
        return None;
    }
    Some(member)
}

/// Whether `node` sits in the operand of `typeof` (`__typeof__`,
/// `__typeof`, `typeof_unqual`), which is not evaluated.
fn in_typeof<'t>(node: &Node<'t>, tree: &NodeIndex<'t>, source: &str) -> bool {
    let mut current = *node;
    while let Some(parent) = tree.parent_or_climb(&current) {
        if matches!(
            parent.kind(),
            "expression_statement" | "declaration" | "compound_statement" | "function_definition"
        ) {
            return false;
        }
        let head = parent
            .child(0)
            .map(|c| get_node_text(&c, source).trim().to_string())
            .unwrap_or_default();
        if matches!(
            head.as_str(),
            "typeof" | "__typeof__" | "__typeof" | "typeof_unqual" | "__typeof_unqual__"
        ) {
            return true;
        }
        current = parent;
    }
    false
}

/// Whether an array member used whole at `access` (`s.buf`, `s.in.arr`)
/// decays there to a pointer no element is read through yet, as a plain
/// array does ([`array_name_decays_unread`]): stored by an assignment or an
/// initializer, an operand of a binary operator, or handed to a function
/// not known to read it. A known reader (`puts(s.name)`, `strlen(s.name)`)
/// reads its elements.
fn member_array_decays_unread<'t>(access: &Node<'t>, tree: &NodeIndex<'t>, source: &str) -> bool {
    let mut child = *access;
    let mut parent = tree.parent_or_climb(access);
    while let Some(p) = parent.filter(|p| p.kind() == "parenthesized_expression") {
        child = p;
        parent = tree.parent_or_climb(&p);
    }
    let Some(parent) = parent else {
        return false;
    };
    let is_field = |field: &str| {
        parent
            .child_by_field_name(field)
            .is_some_and(|c| c.id() == child.id())
    };
    match parent.kind() {
        "assignment_expression" => is_field("right"),
        "init_declarator" => is_field("value"),
        "binary_expression" => true,
        "argument_list" => tree
            .parent_or_climb(&parent)
            .filter(|call| call.kind() == "call_expression")
            .and_then(|call| call.child_by_field_name("function"))
            .is_some_and(|f| !init_state::is_non_initializing_function(get_node_text(&f, source))),
        _ => false,
    }
}

/// Whether the function writes the storage `storage` of `var_name`
/// somewhere, and only under the `#ifdef` guard `guard`: the write and the
/// read are in the same builds ([`all_write_sites_ifdef_correlated`]).
fn member_writes_all_under(
    body: &Node,
    var_name: &str,
    storage: &str,
    layout: &init_state::StructureLayout,
    guard: &str,
    source: &str,
) -> bool {
    let mut found_any = false;
    for assign in query::find_descendants_of_kind(*body, "assignment_expression") {
        let Some(left) = assign.child_by_field_name("left") else {
            continue;
        };
        let Some((variable, member)) =
            init_state::member_write_target(&left, source).or_else(|| {
                init_state::member_deref_targets(&left, source)
                    .into_iter()
                    .find(|(variable, path)| variable == var_name && layout.may_be_array(path))
                    .map(|(variable, path)| {
                        let member = path.split('.').next().unwrap_or(&path).to_string();
                        (variable, member)
                    })
            })
        else {
            continue;
        };
        if variable != var_name
            || !layout
                .written_storages(&member)
                .is_some_and(|storages| storages.contains(storage))
        {
            continue;
        }
        found_any = true;
        if enclosing_ifdef_guard_key(&assign, body, source).as_deref() != Some(guard) {
            return false;
        }
    }
    found_any
}

/// Whether a structure variable `name`, read at `read` as its `member`,
/// may have been written where its member writes are not counted: the
/// function takes its address or a member's anywhere (`&s`, `&s.a`,
/// `&s.a[1]`), hands it or a member of it to a function-like macro, which
/// may assign it (`SET(s.b)`, `CLR(s)`), or uses `s.member`
/// whole as a call argument or a value stored before the read, where an
/// array member decays to a pointer (`memcpy(s.buf, ...)`, `q = s.buf`).
fn structure_escapes(
    body: &Node,
    name: &str,
    member: &str,
    layout: &init_state::StructureLayout,
    read: &Node,
    source: &str,
    config: &init_state::InitAnalysisConfig,
) -> bool {
    let strip = strip_value;
    // The variable an lvalue chain of `.` members and elements starts at.
    let root_is_name = |node: Node<'_>| -> bool {
        let mut node = strip(node);
        loop {
            match node.kind() {
                "identifier" => return get_node_text(&node, source) == name,
                "subscript_expression" => match node.child_by_field_name("argument") {
                    Some(inner) => node = strip(inner),
                    None => return false,
                },
                "field_expression" => {
                    if node
                        .child_by_field_name("operator")
                        .is_none_or(|op| get_node_text(&op, source) != ".")
                    {
                        return false;
                    }
                    match node.child_by_field_name("argument") {
                        Some(inner) => node = strip(inner),
                        None => return false,
                    }
                }
                _ => return false,
            }
        }
    };
    let is_member = |node: Node<'_>| -> bool {
        node.kind() == "field_expression"
            && node
                .child_by_field_name("operator")
                .is_some_and(|op| get_node_text(&op, source) == ".")
            && node
                .child_by_field_name("argument")
                .is_some_and(|arg| strip(arg).kind() == "identifier" && root_is_name(arg))
            && node
                .child_by_field_name("field")
                .is_some_and(|field| layout.storage_of(get_node_text(&field, source)) == member)
    };
    let nodes = query::find_descendants_of_kinds(
        *body,
        &["pointer_expression", "call_expression", "field_expression"],
    );
    nodes.into_iter().any(|node| match node.kind() {
        "pointer_expression" => {
            node.child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "&")
                && node
                    .child_by_field_name("argument")
                    .is_some_and(&root_is_name)
        }
        "call_expression" => {
            let is_macro = node.child_by_field_name("function").is_some_and(|f| {
                config
                    .function_macros
                    .contains_key(get_node_text(&f, source))
            });
            is_macro
                && node.child_by_field_name("arguments").is_some_and(|args| {
                    let mut cursor = args.walk();
                    let found = args.named_children(&mut cursor).any(&root_is_name);
                    found
                })
        }
        _ => {
            if node.start_byte() >= read.start_byte() || !is_member(node) {
                return false;
            }
            // `s.member`, or a member below it (`s.in.arr`), used whole as
            // a value handed on: an argument, an initializer, or the right
            // side of an assignment. The outermost `.` access of the chain
            // is what is handed on.
            let mut outer = node;
            let mut parent = node.parent();
            while let Some(p) = parent {
                let continues = match p.kind() {
                    "parenthesized_expression" => true,
                    "field_expression" => {
                        p.child_by_field_name("operator")
                            .is_some_and(|op| get_node_text(&op, source) == ".")
                            && p.child_by_field_name("argument")
                                .is_some_and(|a| a.id() == outer.id())
                    }
                    _ => false,
                };
                if !continues {
                    break;
                }
                outer = p;
                parent = p.parent();
            }
            let Some(parent) = parent else {
                return false;
            };
            match parent.kind() {
                "argument_list" | "init_declarator" => true,
                "assignment_expression" => parent
                    .child_by_field_name("right")
                    .is_some_and(|right| right.id() == outer.id()),
                _ => false,
            }
        }
    })
}

/// The member a structure variable's occurrence `node` reads with `.`:
/// `b` in `s.b`, `s.b.c` and `s.b[1]`. `None` when the occurrence is not the
/// argument of a `.` member access, or is the left side of a plain
/// assignment the transfer counts as a write of the member
/// ([`init_state::member_write_target`], [`init_state::member_deref_targets`]).
fn member_read<'t>(
    node: &Node<'t>,
    tree: &NodeIndex<'t>,
    source: &str,
    layout: &init_state::StructureLayout,
) -> Option<String> {
    let mut child = *node;
    let mut parent = tree.parent_or_climb(node)?;
    while parent.kind() == "parenthesized_expression" {
        child = parent;
        parent = tree.parent_or_climb(&parent)?;
    }
    if parent.kind() != "field_expression"
        || parent.child_by_field_name("argument").map(|a| a.id()) != Some(child.id())
        || parent
            .child_by_field_name("operator")
            .is_none_or(|op| get_node_text(&op, source) != ".")
    {
        return None;
    }
    // `(void)s.b` discards the member unread, as `(void)x` does a variable.
    let mut access = parent;
    let mut above = tree.parent_or_climb(&access);
    while let Some(outer) = above.filter(|p| p.kind() == "parenthesized_expression") {
        access = outer;
        above = tree.parent_or_climb(&outer);
    }
    // `(s).b = 2` writes the member, as `s.b = 2` does, `(s.in).x = 2`
    // writes into `s.in`, and `(s.arr)[0] = 1` an element of `s.arr`: the
    // left side of a plain assignment, reached through `.` member accesses
    // and subscripts, is no read, whatever parentheses are around each
    // level, as the transfer counts it a write (`member_write_target`).
    let mut target = access;
    let mut over = above;
    while let Some(outer) = over.filter(|o| {
        let on_target = |field: &str| {
            o.child_by_field_name(field)
                .is_some_and(|a| a.id() == target.id())
        };
        (o.kind() == "field_expression"
            && on_target("argument")
            && o.child_by_field_name("operator")
                .is_some_and(|op| get_node_text(&op, source) == "."))
            || o.kind() == "parenthesized_expression"
            || (o.kind() == "subscript_expression" && on_target("argument"))
    }) {
        target = outer;
        over = tree.parent_or_climb(&outer);
    }
    // `*s.arr = 1`, `*(s.arr + n - 1) = 1` and `*(1 + s.arr) = 1` write an
    // element of an array member as `s.arr[1] = 1` does, and `*s.ins[0].v`
    // one of `s.ins` (`member_deref_targets`); through a member holding a
    // pointer (`*s.p = 1`) they read the pointer. The climb is the walk
    // `member_deref_targets` makes down from the `*`: parentheses, either
    // operand of `+` and the left one of `-`.
    let own_path = init_state::member_path(&target, source);
    if let Some((_, own)) = own_path.as_ref().filter(|(_, p)| layout.may_be_array(p)) {
        let mut operand = target;
        let mut up = over;
        while let Some(u) = up {
            let on_spine = match u.kind() {
                "parenthesized_expression" => true,
                "binary_expression" => {
                    let is = |field: &str| {
                        u.child_by_field_name(field)
                            .is_some_and(|c| c.id() == operand.id())
                    };
                    match u.child_by_field_name("operator").map(|op| op.kind()) {
                        Some("+") => is("left") || is("right"),
                        Some("-") => is("left"),
                        _ => false,
                    }
                }
                _ => false,
            };
            if !on_spine {
                break;
            }
            operand = u;
            up = tree.parent_or_climb(&u);
        }
        if let Some(deref) = up.filter(|u| {
            u.kind() == "pointer_expression"
                && u.child_by_field_name("operator")
                    .is_some_and(|op| get_node_text(&op, source) == "*")
                && u.child_by_field_name("argument")
                    .is_some_and(|a| a.id() == operand.id())
                && init_state::member_deref_targets(u, source)
                    .iter()
                    .any(|(_, path)| path == own)
        }) {
            target = deref;
            over = tree.parent_or_climb(&deref);
            while let Some(p) = over.filter(|p| p.kind() == "parenthesized_expression") {
                target = p;
                over = tree.parent_or_climb(&p);
            }
        }
    }
    if over.is_some_and(|assignment| {
        assignment.kind() == "assignment_expression"
            && assignment
                .child_by_field_name("left")
                .is_some_and(|left| left.id() == target.id())
            && assignment
                .child_by_field_name("operator")
                .is_some_and(|op| get_node_text(&op, source) == "=")
    }) {
        return None;
    }
    if above.is_some_and(|cast| {
        cast.kind() == "cast_expression" && is_void_discard_cast(&cast, &access, source)
    }) {
        return None;
    }
    Some(get_node_text(&parent.child_by_field_name("field")?, source).to_string())
}

/// Whether an occurrence of an array's name decays to its address without
/// reading an element.
///
/// Arrays passed by name to unknown function calls decay to pointers.
/// The init-state transfer function treats such arrays as initialized
/// (assumes the function writes to them). Skip the read-check here
/// for consistency, but only for truly unknown functions — not for
/// known read-only or known initializing functions (handled separately).
fn array_name_decays_unread<'t>(node: &Node<'t>, tree: &NodeIndex<'t>, source: &str) -> bool {
    let Some(parent) = tree.parent_or_climb(node) else {
        return false;
    };
    // Array-to-pointer decay: `ptr = arr` where arr is on the RHS.
    // Taking the address of an array (char or not) is not itself a
    // content read — suppress here and detect later at the actual
    // use site (subscript access, dereference, or an append-style
    // call like strcat/wcscat via check_append_call_reads).
    if parent.kind() == "assignment_expression"
        && parent
            .child_by_field_name("right")
            .is_some_and(|right| right.id() == node.id())
    {
        return true;
    }
    // An array name as an operand of any binary operator has
    // decayed to its address: `p != buf` and `buf + sizeof(buf) - 1`
    // compare and offset pointers and read no element (valkey-cli.c's
    // byte-at-a-time read loop).
    if parent.kind() == "binary_expression" {
        return true;
    }
    if parent.kind() != "argument_list" {
        return false;
    }
    let Some(func) = tree
        .parent_or_climb(&parent)
        .filter(|call_expr| call_expr.kind() == "call_expression")
        .and_then(|call_expr| call_expr.child_by_field_name("function"))
    else {
        return false;
    };
    let fname = get_node_text(&func, source).to_string();
    // Known functions are already handled by is_read_in_argument_list.
    // Only suppress for truly unknown functions (not non-initializing).
    init_state::match_initializing_function(&fname).is_none()
        && !init_state::is_non_initializing_function(&fname)
}

/// Whether a maybe-uninitialized read is one the write it may miss is
/// correlated with: under the same `#ifdef` guard as every write, behind a
/// macro of the variable's name, or after the caller consulted the result
/// of a call that writes it only conditionally.
fn maybe_uninitialized_read_is_correlated(
    node: &Node,
    body: &Node,
    var_name: &str,
    source: &str,
    config: &init_state::InitAnalysisConfig,
) -> bool {
    if enclosing_ifdef_guard_key(node, body, source).is_some_and(|read_guard| {
        all_write_sites_ifdef_correlated(body, var_name, &read_guard, source)
    }) {
        return true;
    }
    has_macro_shadow_definition(body, var_name, source)
        || conditional_output_is_return_guarded(
            var_name,
            node,
            body,
            source,
            &config.cross_file_conditional_output_params,
        )
}

/// Whether the callee that left `var_name` possibly-unwritten also told the
/// caller so, and the caller listened.
///
/// `Curl_sasl_decode_mech` writes `*len` exactly when it returns a nonzero
/// mechanism bit, so pop3, smtp, imap and `curl_sasl.c` itself all read the
/// length safely:
///
/// ```c
/// mechbit = Curl_sasl_decode_mech(line, wordlen, &llen);
/// if(mechbit && llen == wordlen)      /* llen is written wherever this runs */
/// ```
///
/// `openldap.c` is the same call with the test dropped -- it compares `llen`
/// having only stored the returned bit for later -- which is the whole
/// difference between the four safe call sites and the defect (a
/// real-world bug).
///
/// The correlation itself is not proven here, and cannot be by this rule: that
/// the write and the nonzero return happen together is a fact about the
/// callee's body. What is checked is the caller-side half -- that the result
/// was consulted on the way to this read -- and the credit is given on the
/// same reasoning `is_unconditionally_reached_modulo_null_guard` already
/// applies to the optional-output idiom: a caller who tests the result before
/// reading the output is the caller the conditional write was written for.
///
/// Neither the polarity of the test nor whether its arm diverges is examined,
/// deliberately. `if(mechbit && llen == wordlen)` trusts a true result and
/// `if(!Curl_cf_socket_peek(cf, data, NULL, NULL, &ip)) failf(…, ip.remote_ip)`
/// trusts a zero one, both correctly, because which value means "wrote it" is
/// the callee's business; deciding it here from the caller's spelling would be
/// guessing. The signal taken is only that the caller consulted the result --
/// the same policy `call_return_is_consumed` applies to the scanf family.
///
/// So both spellings of consulting it count: the result stored in a variable a
/// later condition tests, and the call sitting in that condition itself.
fn conditional_output_is_return_guarded(
    var_name: &str,
    site: &Node,
    body: &Node,
    source: &str,
    cond_fns: &HashMap<String, HashSet<usize>>,
) -> bool {
    if cond_fns.is_empty() {
        return false;
    }
    // `dominating_conditions`, not `conditions_known_true_at`: the bail-out
    // spelling puts the test in a PRECEDING `if` rather than an enclosing one
    // (`result = Curl_get_line(&buf, f, &eof); if(result) break; … while(!eof);`),
    // and that caller consulted the result just as much as the one who wrapped
    // the read in it.
    let guards = guard_dominance::dominating_conditions(site);
    if guards.is_empty() {
        return false;
    }
    for call in query::find_descendants_of_kind(*body, "call_expression") {
        if call.start_byte() > site.start_byte() {
            continue;
        }
        let Some(func) = call.child_by_field_name("function") else {
            continue;
        };
        let Some(indices) = cond_fns.get(get_node_text(&func, source)) else {
            continue;
        };
        if !call_passes_addr_of(&call, source, var_name, indices) {
            continue;
        }
        let result = call_result_variable(&call, source);
        let consulted = guards.iter().any(|cond| {
            contains_node(cond, &call)
                || result
                    .as_deref()
                    .is_some_and(|name| guard_dominance::mentions_var(cond, name, source))
        });
        if consulted {
            return true;
        }
    }
    false
}

/// Whether `call` hands `&var_name` to one of `indices`.
fn call_passes_addr_of(
    call: &Node,
    source: &str,
    var_name: &str,
    indices: &HashSet<usize>,
) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut arg_idx = 0;
    for i in 0..args.child_count() {
        let Some(arg) = args.child(i) else { continue };
        if matches!(arg.kind(), "," | "(" | ")") {
            continue;
        }
        let this_idx = arg_idx;
        arg_idx += 1;
        if indices.contains(&this_idx) && extract_addr_of_var(&arg, source) == var_name {
            return true;
        }
    }
    false
}

/// The variable a call's return value is stored into: `x = f(…)` or
/// `T x = f(…)`. `None` when the result is discarded or consumed in place --
/// there is then no name a later condition could be testing.
fn call_result_variable(call: &Node, source: &str) -> Option<String> {
    let mut current = *call;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "parenthesized_expression" | "cast_expression" => current = parent,
            "assignment_expression" => {
                let right = parent.child_by_field_name("right")?;
                if right.id() != current.id() {
                    return None;
                }
                let left = parent.child_by_field_name("left")?;
                if left.kind() != "identifier" {
                    return None;
                }
                return Some(get_node_text(&left, source).to_string());
            }
            "init_declarator" => {
                let value = parent.child_by_field_name("value")?;
                if value.id() != current.id() {
                    return None;
                }
                let declarator = parent.child_by_field_name("declarator")?;
                let name = get_identifier_from_declarator(&declarator, source);
                return if name.is_empty() { None } else { Some(name) };
            }
            _ => return None,
        }
    }
    None
}

/// Check if a dereference (*ptr) reads uninitialized content.
fn check_deref_read<'t>(
    node: &Node<'t>,
    source: &str,
    analysis: &InitAnalysisResult,
    cfg: &FunctionCfg,
    lookups: &FunctionLookups<'t, '_>,
    violations: &mut Vec<RuleViolation>,
    reported: &mut HashSet<String>,
    config: &init_state::InitAnalysisConfig,
) {
    // Extract the pointer variable being dereferenced: `*p`, or the
    // pointer of a sum, `*(p + 1)` or `*(1 + p)`, whose element offsets
    // the writes are counted in as well.
    let Some(var_name) = node
        .child_by_field_name("argument")
        .and_then(|arg| dereferenced_variable(&arg, source, analysis))
    else {
        return;
    };

    if reported.contains(&var_name) {
        return;
    }

    // Skip non-read contexts (e.g., *ptr = value is a write)
    let tree = lookups.tree();
    if !is_deref_read_context(node, tree) {
        return;
    }

    // `sizeof(*ptr)` — the operand of sizeof is unevaluated per C11 6.5.3.4,
    // so this is not a dereference of ptr's (possibly not-yet-set) value,
    // just a compile-time size computation from ptr's static pointee type.
    // check_identifier_read/is_read_context already exempts sizeof via
    // has_sizeof_or_alignof_ancestor, but that path is never reached here:
    // check_reads visits `*ptr` itself as its own pointer_expression node
    // (real-world FPs: sqlite's `pRhs = sqlite3_malloc64(sizeof(*pRhs))`,
    // hostap's `vhdr` in `while (left >= sizeof(*vhdr))`).
    if let Some(parent) = tree.parent_or_climb(node) {
        if has_sizeof_or_alignof_ancestor(parent, tree) {
            return;
        }
    }

    let info =
        match lookups.var_info_at(analysis, cfg, source, &var_name, node.start_byte(), config) {
            Some(i) => i,
            None => return,
        };

    // A static/thread-local pointer with no explicit initializer is
    // zero-initialized (NULL) per C11 6.7.9p10 -- its value is determinate,
    // just not what the programmer probably intended. Dereferencing it is a
    // null-pointer-deref concern, not "uninitialized/indeterminate content"
    // -- EXP33-C's own domain. Unless the environment is declared not to
    // zero static storage (`static_zero_init`).
    if info.is_static && !config.static_storage_not_zeroed {
        return;
    }

    // Check both pointer and content state
    if info.state.is_unsafe() {
        // Pointer itself is uninitialized
        reported.insert(var_name.clone());
        violations.push(RuleViolation {
            rule_id: "EXP33-C".to_string(),
            severity: Severity::High,
            message: format!("Dereference of uninitialized pointer '{}'", var_name),
            file_path: String::new(),
            line: node.start_position().row + 1,
            column: node.start_position().column + 1,
            suggestion: Some(format!(
                "Initialize pointer '{}' before dereferencing",
                var_name
            )),
            ..Default::default()
        });
    } else if info.state.is_content_unsafe()
        || init_state::reads_unwritten_element(node, source, &info, &|index| {
            lookups.index_ranges.of(index, source)
        })
    {
        // Pointer is set but content is uninitialized (malloc without
        // memset), or written only at elements this read does not take.
        reported.insert(var_name.clone());
        violations.push(RuleViolation {
            rule_id: "EXP33-C".to_string(),
            severity: Severity::High,
            message: format!(
                "Reading from '{}' which points to uninitialized memory (allocated without initialization)",
                var_name
            ),
            file_path: String::new(),
            line: node.start_position().row + 1,
            column: node.start_position().column + 1,
            suggestion: Some(
                "Use calloc() instead of malloc(), or memset() after allocation".to_string(),
            ),
            ..Default::default()
        });
    }
}

/// The tracked variable a dereference's operand `arg` points through: the
/// operand itself when it names one, or for a pointer sum (`p + n`,
/// `n + p`, `p - n`, in parentheses) the operand that names one.
fn dereferenced_variable(
    arg: &Node,
    source: &str,
    analysis: &InitAnalysisResult,
) -> Option<String> {
    let tracked = |n: &Node| {
        let name = get_node_text(n, source);
        (n.kind() == "identifier" && analysis.tracked_vars.contains(name)).then(|| name.to_string())
    };
    let mut node = *arg;
    while node.kind() == "parenthesized_expression" {
        node = node.named_child(0)?;
    }
    if node.kind() != "binary_expression" {
        return tracked(&node);
    }
    let operands: &[&str] = match get_node_text(&node.child_by_field_name("operator")?, source) {
        "+" => &["left", "right"],
        "-" => &["left"],
        _ => return None,
    };
    operands
        .iter()
        .filter_map(|field| node.child_by_field_name(field))
        .find_map(|operand| tracked(&operand))
}

/// Check if a subscript access (arr[i]) reads uninitialized content.
fn check_subscript_read<'t>(
    node: &Node<'t>,
    source: &str,
    analysis: &InitAnalysisResult,
    cfg: &FunctionCfg,
    lookups: &FunctionLookups<'t, '_>,
    violations: &mut Vec<RuleViolation>,
    reported: &mut HashSet<String>,
    config: &init_state::InitAnalysisConfig,
) {
    // Extract base variable (handles arr[i], arr->field[i], etc.)
    let var_name = {
        let mut name = String::new();
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                if child.kind() == "identifier" {
                    name = get_node_text(&child, source).to_string();
                    break;
                }
                // Handle arr->data[i] — subscript base is a field_expression
                if child.kind() == "field_expression" {
                    name = extract_root_identifier(&child, source);
                    break;
                }
            }
        }
        name
    };

    if var_name.is_empty()
        || !analysis.tracked_vars.contains(&var_name)
        || reported.contains(&var_name)
    {
        return;
    }

    // Skip non-read contexts
    let tree = lookups.tree();
    if !is_subscript_read_context(node, tree, source, &config.cross_file_output_params) {
        return;
    }

    // `sizeof(arr[i])` — the operand of sizeof is unevaluated per C11
    // 6.5.3.4; the subscript access itself is not actually performed.
    if let Some(parent) = tree.parent_or_climb(node) {
        if has_sizeof_or_alignof_ancestor(parent, tree) {
            return;
        }
    }

    let info =
        match lookups.var_info_at(analysis, cfg, source, &var_name, node.start_byte(), config) {
            Some(i) => i,
            None => return,
        };

    // EXP33-C exception: unsigned char content reads are permitted
    if info.is_unsigned_char {
        return;
    }

    // A static/thread-local array with no explicit initializer is
    // zero-initialized per C11 6.7.9p10 -- its elements are determinate
    // (just possibly not what the programmer intended), not indeterminate
    // content the way an uninitialized auto array's would be. Unless the
    // environment is declared not to zero static storage (`static_zero_init`).
    if info.is_static && !config.static_storage_not_zeroed {
        return;
    }

    // For subscript reads, only flag definitely-uninitialized content.
    // MaybeUninitialized often results from loop-based array initialization
    // where the loop join produces a conservative MaybeUninitialized.
    let content_unsafe = matches!(
        info.state,
        InitState::Uninitialized | InitState::MallocUninitialized
    ) || init_state::reads_unwritten_element(node, source, &info, &|index| {
        lookups.index_ranges.of(index, source)
    });

    if content_unsafe {
        reported.insert(var_name.clone());
        violations.push(RuleViolation {
            rule_id: "EXP33-C".to_string(),
            severity: Severity::High,
            message: format!(
                "Reading from '{}' which may contain uninitialized data",
                var_name
            ),
            file_path: String::new(),
            line: node.start_position().row + 1,
            column: node.start_position().column + 1,
            suggestion: Some(format!(
                "Initialize the contents of '{}' before reading",
                var_name
            )),
            ..Default::default()
        });
    }
}

// ---------------------------------------------------------------------------
// Read-context detection
// ---------------------------------------------------------------------------

/// Check if an identifier node is in a read context (not a write target).
/// True if `node` lies inside the argument subtree of a `call_expression` whose
/// callee is a GNU asm keyword (`asm`, `__asm`, `__asm__`, any case).
///
/// tree-sitter-c misparses the `__asm("..." : "=r"(v) ...)` call forms, and the
/// *shape* of that misparse differs across grammar versions (e.g. 0.21 nested
/// the output operand as `call_expression("=r", [v])`, while 0.24 collapses the
/// operands into an `ERROR`/`concatenated_string` that can even swallow the
/// following statement). Rather than match one specific broken shape, treat
/// every identifier inside such an asm-keyword call as asm-opaque — never a
/// genuine uninitialized read. Properly-parsed `__asm__` uses `gnu_asm_*` nodes
/// and is handled by the match in `is_read_context`.
/// Byte ranges of the `asm(...)` / `__asm(...)` / `__asm__(...)` calls in
/// `body`, collected once per function.
///
/// The containment test this feeds replaces an ancestor walk per identifier.
/// `Node::parent()` is not a pointer hop -- tree-sitter recovers a parent by
/// descending from the tree root, so it costs O(depth) -- and walking from
/// every identifier up to its function therefore cost O(depth^2) each,
/// O(depth^3) over a file whose node count grows with its nesting depth. 800
/// nested `if`s took this rule 12 s before the change (this repo).
/// Nearly all C has no inline asm at all, so the usual result is an empty
/// slice and no test at all.
fn asm_call_ranges(body: &Node, source: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    for call in query::find_descendants_of_kind(*body, "call_expression") {
        let Some(func) = call.child_by_field_name("function") else {
            continue;
        };
        if func.kind() != "identifier" {
            continue;
        }
        let name = get_node_text(&func, source).to_ascii_lowercase();
        if name == "asm" || name == "__asm" || name == "__asm__" {
            ranges.push((call.start_byte(), call.end_byte()));
        }
    }
    ranges
}

fn is_in_asm_call(node: &Node, asm_ranges: &[(usize, usize)]) -> bool {
    let start = node.start_byte();
    asm_ranges
        .iter()
        .any(|&(from, to)| start >= from && start < to)
}

fn is_read_context<'t>(
    node: &Node<'t>,
    tree: &NodeIndex<'t>,
    source: &str,
    cross_file_output_params: &HashMap<String, HashSet<usize>>,
    asm_ranges: &[(usize, usize)],
) -> bool {
    // GNU asm is opaque to uninitialized analysis, and tree-sitter-c misparses
    // the __asm(...) / __ASM(...) call forms differently across grammar
    // versions. Any identifier inside such an asm-keyword call is asm-related,
    // not a real read — short-circuit before the shape-specific logic below.
    if is_in_asm_call(node, asm_ranges) {
        return false;
    }

    // Preprocessor-directive name identifiers are not C-expression reads at
    // all: `# define pTrigger 0` inside a conditionally-compiled `#else`
    // branch parses to a `preproc_def` whose `name` field is an `identifier`
    // node holding the same text as an unrelated tracked variable declared
    // in the surrounding function. aurora-lint has no preprocessor, so this
    // directive's tokens land as ordinary descendants of the function body
    // and fell through to the catch-all `_ => true` below, misflagging the
    // `#define` line itself as a read of that variable (an earlier fix category
    // 5 -- real-world sqlite insert.c/delete.c/update.c: `#ifndef
    // SQLITE_OMIT_TRIGGER ... #else # define pTrigger 0 ... #endif`).
    // Function-like macros (`preproc_function_def`) and their parameter
    // list (`preproc_params`), and `#undef NAME`, have the same shape.
    if let Some(parent) = tree.parent_or_climb(node) {
        if matches!(
            parent.kind(),
            "preproc_def" | "preproc_function_def" | "preproc_params" | "preproc_undef"
        ) {
            return false;
        }
    }

    // The declared name of a declaration is never itself a read, whether or
    // not it has an initializer — `Foo *pCaller;` and `Mem *pMem = expr;`
    // both just bring storage into existence at that point. The direct
    // "declaration" | "init_declarator" arm below only catches unwrapped
    // scalars (`int x;`); a pointer or array declarator wraps the identifier
    // one or more levels deeper (`pointer_declarator`/`array_declarator`),
    // which fell through to the catch-all `_ => true` and misflagged the
    // declaration line itself as a read (an earlier fix's "plain declaration
    // statements misflagged as reads" category — real-world sqlite examples:
    // vdbe.c `VdbeOp *pCaller;` and `Mem *pMem = p->pResultRow;`).
    if is_declarator_name_of_declaration(node, tree) {
        return false;
    }

    let parent = match tree.parent_or_climb(node) {
        Some(p) => p,
        None => return true,
    };

    // Walk up ancestors to check context
    // Some non-read contexts are nested: sizeof(x) → sizeof_expression > parenthesized_expression > identifier
    if has_sizeof_or_alignof_ancestor(parent, tree) {
        return false;
    }

    match parent.kind() {
        // LHS of assignment
        "assignment_expression" => is_read_in_assignment(&parent, node, source),
        // Compound assignment (+=, -=, etc.) — both read and write
        "augmented_assignment_expression" => true,
        // Declaration — not a read
        "declaration" | "init_declarator" => false,
        // sizeof(x) — not a read
        "sizeof_expression" => false,
        // &x — address-of. Generally not a read, BUT if &x is passed to a
        // non-initializing function (one that reads from the pointer), it IS a read.
        "pointer_expression" => is_read_in_pointer_expression(&parent, tree, source),
        // Update expression (i++, ++i) — both read and write, but we don't flag these
        "update_expression" => false,
        // Field expression LHS — writing to a field is NOT reading the base
        "field_expression" => {
            // `&s.f` — the address handed to the callee lies inside `s`'s own
            // storage, so this is the address-of case, not a content read
            // .
            if is_addressed_subobject_root(node, &parent, tree, source) {
                return false;
            }
            // `memset(u.tmpSpace, 0, sizeof(u.tmpSpace))` — the field access is
            // the whole argument, and it sits at an output position, so the
            // call fills that storage rather than reading it.
            if let Some(verdict) =
                output_arg_read_verdict(node, tree, source, cross_file_output_params)
            {
                return verdict;
            }
            is_read_in_field_expression(&parent, tree)
        }
        // Subscript base (arr[i]) — the base identifier provides the address,
        // not a value read. Content reads are handled by check_subscript_read.
        "subscript_expression" => false,
        // Parameter declaration — not a read
        "parameter_declaration" => false,
        // `&(x)` — a redundant parenthesis inside an address-of. The address
        // still lies in `x`'s own storage, so this is the address-of case and
        // not a content read; without this arm it fell to the catch-all below
        // and reported `x` read at the very call that fills it.
        "parenthesized_expression" => {
            if is_addressed_subobject_root(node, &parent, tree, source) {
                return false;
            }
            // `memset((buf), 0, n)` — a redundant parenthesis must not hide the
            // output position from the argument-list check either.
            output_arg_read_verdict(node, tree, source, cross_file_output_params).unwrap_or(true)
        }
        // Cast expression — reading the value, EXCEPT the `(void)x;`
        // discard idiom (a bare identifier cast straight to `void`): the
        // standard "suppress unused-variable warning" convention, which
        // GCC/Clang special-case to never actually load the operand's
        // value when it's a plain identifier -- so this is not a real
        // content read regardless of what follows (an earlier fix category 10;
        // curl's ldap.c/mbedtls.c `(void)ldap_option;` / `(void)ldap_ca;`
        // on an `#else` branch that never assigned them, immediately
        // before an error-return path).
        "cast_expression" => !is_void_discard_cast(&parent, node, source),
        // Condition expressions — reading
        "binary_expression" | "unary_expression" | "conditional_expression" => true,
        // Function call argument — usually a read, but check for output args
        // of known initializing functions (e.g., fgets(input, ...) is a write to input)
        "argument_list" => {
            if is_misparsed_asm_output_operand(&parent, tree, source) {
                return false;
            }
            is_read_in_argument_list(node, &parent, tree, source, cross_file_output_params)
        }
        // Return statement — reading
        "return_statement" => true,
        // Comma expression
        "comma_expression" => true,
        // GNU asm output operands are writes ("=r"(var)) — not reads
        "gnu_asm_output_operand" => false,
        _ => true,
    }
}

/// True if `node` is the declared identifier of a declaration statement —
/// reached from the identifier by walking up through zero or more
/// `pointer_declarator`/`array_declarator` wrapping layers (each followed
/// only via its own `declarator` field, so an array's `size` expression is
/// never mistaken for the declared name) to a `declaration` (no initializer)
/// or `init_declarator` (has one) node. Either way, the identifier there
/// names storage coming into existence, not a value being read.
fn is_declarator_name_of_declaration<'t>(node: &Node<'t>, tree: &NodeIndex<'t>) -> bool {
    let mut cur = *node;
    loop {
        let Some(parent) = tree.parent_or_climb(&cur) else {
            return false;
        };
        match parent.kind() {
            "pointer_declarator" | "array_declarator" => {
                if parent.child_by_field_name("declarator").map(|d| d.id()) != Some(cur.id()) {
                    return false; // e.g. an array_declarator's `size` field
                }
                cur = parent;
            }
            "declaration" | "init_declarator" => return true,
            _ => return false,
        }
    }
}

/// Walk up through wrapping-expression ancestors (max 5 hops) to check
/// whether the nearest "real" ancestor is a `sizeof`/`_Alignof` context:
/// `sizeof(x)` → `sizeof_expression` > `parenthesized_expression` > `identifier`.
/// Also passes through `pointer_expression`/`subscript_expression`/
/// `field_expression` wrapping, so `sizeof(*p)`, `sizeof(arr[i])`, and
/// `sizeof(p->field)` are recognized too — the identifier read one of these
/// composes (`p`, `i`, `p`) is just as unevaluated as a bare `sizeof(x)`,
/// since sizeof's whole operand is unevaluated per C11 6.5.3.4.
fn has_sizeof_or_alignof_ancestor<'t>(parent: Node<'t>, tree: &NodeIndex<'t>) -> bool {
    let mut ancestor = Some(parent);
    let mut depth = 0;
    while let Some(anc) = ancestor {
        depth += 1;
        if depth > 5 {
            return false;
        }
        match anc.kind() {
            "sizeof_expression" | "_Alignof" => return true,
            "parenthesized_expression"
            | "pointer_expression"
            | "subscript_expression"
            | "field_expression" => {
                ancestor = tree.parent_or_climb(&anc);
                continue;
            }
            _ => return false,
        }
    }
    false
}

/// LHS of a plain assignment is a write only; LHS of a compound assignment
/// (`+=`, `-=`, ...) both reads and writes. The RHS is always a read.
fn is_read_in_assignment(parent: &Node, node: &Node, source: &str) -> bool {
    let Some(left) = parent.child_by_field_name("left") else {
        return true; // RHS is a read
    };
    if left.id() != node.id() {
        return true; // RHS is a read
    }
    for i in 0..parent.child_count() {
        if let Some(op) = parent.child(i) {
            let op_text = get_node_text(&op, source);
            if matches!(
                op_text,
                "+=" | "-=" | "*=" | "/=" | "%=" | "<<=" | ">>=" | "&=" | "|=" | "^="
            ) {
                return true; // Compound assignment reads the LHS
            }
        }
    }
    false // Simple assignment (=) — write only
}

/// True if `cast` is exactly `(void)node` -- `node` is the cast's bare
/// `value` operand and the cast's type is plain `void` (no pointer/array
/// wrapping, e.g. NOT `(void *)x`). This is the standard idiom for
/// silencing an "unused variable" warning without reading it: GCC/Clang
/// special-case a plain-identifier operand here to skip emitting a load,
/// so per real compiler behavior (not just intent) this never actually
/// reads the variable's content.
fn is_void_discard_cast(cast: &Node, node: &Node, source: &str) -> bool {
    let Some(value) = cast.child_by_field_name("value") else {
        return false;
    };
    if value.id() != node.id() {
        return false;
    }
    let Some(type_node) = cast.child_by_field_name("type") else {
        return false;
    };
    get_node_text(&type_node, source).trim() == "void"
}

/// `*x` is always a dereference read. `&var` is a read only when passed to a
/// non-initializing function (one that reads from the pointer).
fn is_read_in_pointer_expression<'t>(
    parent: &Node<'t>,
    tree: &NodeIndex<'t>,
    source: &str,
) -> bool {
    let text = get_node_text(parent, source);
    if !text.starts_with('&') {
        return true; // *x — dereference read
    }
    is_address_of_read(parent, tree, source)
}

/// Whether the `&lvalue` at `pointer_expr` is a CONTENT read of the object the
/// address points into.
///
/// It is not, as a rule: handing a callee an address is handing it somewhere to
/// write. The exception is a callee known to only read through the pointer
/// . Anywhere other than a call argument, taking an address reads
/// nothing at all.
///
/// One function because the answer must not depend on the lvalue's shape.
/// `&var` and `&arr[i]` each carried their own copy of this and `&var.field`
/// carried none, which is why `recvfrom(..., &from.ss, &fromlen)` reported
/// `from` read-uninitialised at the very call that fills it.
fn is_address_of_read<'t>(pointer_expr: &Node<'t>, tree: &NodeIndex<'t>, source: &str) -> bool {
    let Some(arg_list) = tree.parent_or_climb(pointer_expr) else {
        return false;
    };
    if arg_list.kind() != "argument_list" {
        return false;
    }
    let Some(call) = tree.parent_or_climb(&arg_list) else {
        return false;
    };
    if call.kind() != "call_expression" {
        return false;
    }
    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    let func_name = get_node_text(&func, source);
    init_state::is_non_initializing_function(&func_name) // &var read by callee
}

/// Whether `node` is the root identifier of an `&subobject` expression whose
/// address therefore lies inside `node`'s own storage — `&s.f`, `&s.a[i].g`,
/// `&(s.f)` — and is not read by the callee it is handed to.
///
/// `&p->f` is deliberately NOT this shape: computing that address reads `p`'s
/// value, so `p` stays a read. `init_state::addressed_object_root` is what
/// draws that line, and asking it (rather than re-walking down) keeps the
/// credit funnel and this read predicate answering from one traversal — they
/// disagreed before, which is how `recvfrom(..., &from.ss, &fromlen)` reported
/// `from` uninitialised at the call that fills it.
fn is_addressed_subobject_root<'t>(
    node: &Node<'t>,
    parent: &Node<'t>,
    tree: &NodeIndex<'t>,
    source: &str,
) -> bool {
    let mut outer = *parent;
    while let Some(next) = tree.parent_or_climb(&outer) {
        if !matches!(
            next.kind(),
            "field_expression" | "subscript_expression" | "parenthesized_expression"
        ) {
            break;
        }
        outer = next;
    }
    let Some(addr) = tree.parent_or_climb(&outer) else {
        return false;
    };
    if addr.kind() != "pointer_expression" || !get_node_text(&addr, source).starts_with('&') {
        return false;
    }
    let Some(inner) = addr.child_by_field_name("argument") else {
        return false;
    };
    let Some(root) = init_state::addressed_object_root(&inner) else {
        return false;
    };
    root.id() == node.id() && !is_address_of_read(&addr, tree, source)
}

/// The outermost lvalue containing `node`, reached by walking up through the
/// wrapping layers that keep the whole expression a single call argument —
/// `obj.f`, `arr[i]`, `(x)` and any chain of them.
///
/// Only the *base* side of a field or subscript is followed, so the `i` in
/// `f(arr[i])` and a field name are never mistaken for the object being passed:
/// they are their own outermost lvalue and keep whatever verdict they had.
fn outermost_lvalue<'t>(node: &Node<'t>, tree: &NodeIndex<'t>) -> Node<'t> {
    let mut outer = *node;
    while let Some(next) = tree.parent_or_climb(&outer) {
        let follows_base = match next.kind() {
            "field_expression" | "subscript_expression" => {
                next.child_by_field_name("argument").map(|a| a.id()) == Some(outer.id())
            }
            "parenthesized_expression" => true,
            _ => false,
        };
        if !follows_base {
            break;
        }
        outer = next;
    }
    outer
}

/// The argument-list read verdict for `node` when the whole lvalue containing
/// it — `u.buf`, `s.a[i].buf`, `(buf)` — is itself a call argument; `None` when
/// it is not, leaving the caller's own answer in place.
///
/// `is_read_in_context` dispatches on the identifier's DIRECT parent, so its
/// `argument_list` arm — the only one that knows about output positions — fired
/// only when the argument was a BARE identifier. With a `field_expression` in
/// between, `memset`'s own destination read as a use of the object it clears
/// (sqlite's `memset(uFts.tmpSpace, 0, sizeof(uFts.tmpSpace))`). Same principle
/// as an earlier fix: the read predicate and the credit funnel have to agree about
/// argument shapes, so consult the outermost lvalue rather than the identifier.
fn output_arg_read_verdict<'t>(
    node: &Node<'t>,
    tree: &NodeIndex<'t>,
    source: &str,
    cross_file_output_params: &HashMap<String, HashSet<usize>>,
) -> Option<bool> {
    let outer = outermost_lvalue(node, tree);
    if outer.id() == node.id() {
        return None; // bare identifier — `is_read_in_context`'s own arm has it
    }
    let arg_list = tree.parent_or_climb(&outer)?;
    if arg_list.kind() != "argument_list" {
        return None;
    }
    if is_misparsed_asm_output_operand(&arg_list, tree, source) {
        return Some(false);
    }
    Some(is_read_in_argument_list(
        node,
        &arg_list,
        tree,
        source,
        cross_file_output_params,
    ))
}

/// `obj.field` is not a read of `obj` when it is the LHS of an assignment.
/// Walks up through chained field expressions (`a.b.c = val` — `a`'s
/// immediate parent is `a.b`, not `a.b.c`) to find the outermost field
/// access, since only that one can be the assignment's actual LHS.
fn is_read_in_field_expression<'t>(parent: &Node<'t>, tree: &NodeIndex<'t>) -> bool {
    let mut outer = *parent;
    while let Some(next) = tree.parent_or_climb(&outer) {
        // `obj.field[i] = val` / `obj.field[i].g[j] = val` — the assignment's
        // LHS is the subscript_expression wrapping the field access, not the
        // field access itself. Keep rebasing `outer` through subscript and
        // field wrapping (mirrors is_subscript_read_context's walk in the
        // other direction) so the assignment-LHS check below compares
        // against the actual outermost lvalue node, not just the last
        // field_expression seen.
        if next.kind() != "field_expression" && next.kind() != "subscript_expression" {
            break;
        }
        outer = next;
    }
    let Some(grandparent) = tree.parent_or_climb(&outer) else {
        return true;
    };
    if grandparent.kind() != "assignment_expression" {
        return true;
    }
    let Some(left) = grandparent.child_by_field_name("left") else {
        return true;
    };
    left.id() != outer.id() // obj.field = val / obj.field[i] = val — obj is not "read"
}

/// `__asm("..." : "=r"(var) ...)` is misparsed by tree-sitter as
/// `call_expression("__asm", [ERROR, "=r"(var), ...])`. The output operand
/// `"=r"(var)` becomes `call_expression("=r", [var])`. Detect this: an
/// identifier inside an `argument_list` of a call whose function is a
/// string_literal with "=" (output constraint).
fn is_misparsed_asm_output_operand<'t>(
    arg_list: &Node<'t>,
    tree: &NodeIndex<'t>,
    source: &str,
) -> bool {
    let Some(call_gp) = tree.parent_or_climb(arg_list) else {
        return false;
    };
    if call_gp.kind() != "call_expression" {
        return false;
    }
    let Some(func) = call_gp.child_by_field_name("function") else {
        return false;
    };
    if func.kind() != "string_literal" {
        return false;
    }
    get_node_text(&func, source).contains('=')
}

/// Check if an identifier in an argument_list is being read (vs. being an output arg).
fn is_read_in_argument_list<'t>(
    node: &Node<'t>,
    arg_list: &Node<'t>,
    tree: &NodeIndex<'t>,
    source: &str,
    cross_file_output_params: &HashMap<String, HashSet<usize>>,
) -> bool {
    // Find the parent call_expression
    let call_expr = match tree.parent_or_climb(arg_list) {
        Some(c) if c.kind() == "call_expression" => c,
        _ => return true,
    };

    // Get function name
    let func_name = match call_expr.child_by_field_name("function") {
        Some(f) => get_node_text(&f, source).to_string(),
        None => return true,
    };

    // va_start/va_copy: first arg is output (initializes the va_list)
    if func_name == "va_start" || func_name == "va_copy" {
        // First non-punctuation arg is the output va_list
        if let Some(first_arg) = call_expr.child_by_field_name("arguments").and_then(|args| {
            for i in 0..args.child_count() {
                if let Some(c) = args.child(i) {
                    if c.kind() != "(" && c.kind() != ")" && c.kind() != "," {
                        return Some(c);
                    }
                }
            }
            None
        }) {
            if contains_node(&first_arg, node) {
                return false; // Output arg — not a read
            }
        }
        return true;
    }

    // Check if this is a known initializing function (exact or suffix match).
    // `variadic_from` carries the scanf family, whose outputs are "every
    // argument past the format string" and so have no fixed index to list
    // -- without it `sscanf(s, "%s", name)` reads as a
    // content read of the buffer the call is about to fill.
    let mut variadic_from: Option<usize> = None;
    let output_indices: HashSet<usize> = match init_state::match_initializing_function(&func_name) {
        Some(base_name) => {
            variadic_from = init_state::variadic_output_from_index(base_name);
            init_state::get_output_arg_indices(base_name)
                .into_iter()
                .collect()
        }
        None => {
            // Not a built-in-registry initializer. Fall back to whether a
            // (same-file or cross-file) FunctionSummary found this function
            // writes through one of its pointer params —
            // e.g. eloop_sock_table_set_fds(table, fd_set *fds) writing
            // `fds` via FD_ZERO/FD_SET. Without this, a bare pointer
            // variable passed by value (not `&var`, not an array) to such a
            // function was always treated as a read here, regardless of
            // what process_unknown_function_call's state transfer decided
            // afterward — the finding fires at the call site itself, before
            // any post-call state update is even consulted.
            match cross_file_output_params.get(&func_name) {
                Some(indices) if !indices.is_empty() => indices.clone(),
                _ => return true,
            }
        }
    };

    if output_indices.is_empty() && variadic_from.is_none() {
        return true; // No output args — this is a read
    }

    let mut arg_idx = 0;
    for i in 0..arg_list.child_count() {
        if let Some(child) = arg_list.child(i) {
            if child.kind() == "," || child.kind() == "(" || child.kind() == ")" {
                continue;
            }
            // Check if this argument contains our identifier node
            if contains_node(&child, node) {
                if variadic_from.is_some_and(|first| arg_idx >= first) {
                    return false; // scanf-family output argument
                }
                return !output_indices.contains(&arg_idx);
            }
            arg_idx += 1;
        }
    }
    true // Couldn't determine position — assume read
}

/// Check if a node contains a specific descendant (by ID).
fn contains_node(haystack: &Node, needle: &Node) -> bool {
    let needle_id = needle.id();
    query::find_first_descendant(*haystack, |n| n.id() == needle_id).is_some()
}

/// Check if a dereference (*ptr) is in a read context.
fn is_deref_read_context<'t>(node: &Node<'t>, tree: &NodeIndex<'t>) -> bool {
    let parent = match tree.parent_or_climb(node) {
        Some(p) => p,
        None => return true,
    };
    match parent.kind() {
        // *ptr = value is a write
        "assignment_expression" => {
            if let Some(left) = parent.child_by_field_name("left") {
                left.id() != node.id()
            } else {
                true
            }
        }
        _ => true,
    }
}

/// Check if a subscript access (arr[i]) is in a read context.
fn is_subscript_read_context<'t>(
    node: &Node<'t>,
    tree: &NodeIndex<'t>,
    source: &str,
    cross_file_output_params: &HashMap<String, HashSet<usize>>,
) -> bool {
    // Walk up ancestors to find if this subscript is ultimately on the LHS of an assignment
    let mut current = *node;
    for _ in 0..5 {
        let parent = match tree.parent_or_climb(&current) {
            Some(p) => p,
            None => return true,
        };
        match parent.kind() {
            "assignment_expression" => {
                if let Some(left) = parent.child_by_field_name("left") {
                    // If the subscript (or its field_expression ancestor) is on the LHS → write
                    return left.id() != current.id();
                }
                return true;
            }
            // arr[0].field — subscript is inside field_expression, keep walking up
            "field_expression" => {
                current = parent;
                continue;
            }
            // &arr[i] — address-of a subscript element (e.g. an output-param
            // pointer into an array, curl's `&mime->boundary[N]` passed to
            // Curl_rand_alnum) is not itself a content read, same as
            // is_read_in_pointer_expression's identical exception for &var
            // -- unless that address is then handed to a function
            // known to only read through it.
            "pointer_expression" => {
                let text = get_node_text(&parent, source);
                if !text.starts_with('&') {
                    return true;
                }
                return is_address_of_read(&parent, tree, source);
            }
            // `memset(arr[i], 0, n)` / `memset(s.a[i].buf, 0, n)` — the element
            // (or the field reached through it) is the whole argument and sits
            // at an output position, so the call fills it rather than reading
            // it. Without this arm the walk fell to the catch-all below and the
            // element read as a use of its own uninitialized content, the same
            // dispatch gap the identifier path had.
            "argument_list" => {
                if is_misparsed_asm_output_operand(&parent, tree, source) {
                    return false;
                }
                return is_read_in_argument_list(
                    &current,
                    &parent,
                    tree,
                    source,
                    cross_file_output_params,
                );
            }
            _ => return true,
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Interprocedural pre-scan
// ---------------------------------------------------------------------------

/// Scan for functions that only conditionally initialize pointer params.
/// e.g., void set_flag(int n, int *flag) { if (n > 0) *flag = 1; }
/// — doesn't init *flag on all paths.
/// Pre-scan the file for functions that only conditionally initialise a
/// pointer parameter, for callees prescan produced no summary for.
///
/// Skips any function that HAS a summary, because this heuristic is the
/// cruder of the two answers and used to win by running second. It accepts a
/// parameter as unconditionally written only on a `*p = …` at the body's top
/// level, so a function that fills its outputs on every path through an
/// `if`/`else`, a `switch` with a `default`, or a call it cannot see through
/// is classed conditional and every caller is reported. Prescan's
/// `conditional_modifies_params` asks for a proven unwritten returning path
/// instead, and `build_read_only_deref_fns` covers the parameter prescan saw
/// no write through at all.
///
/// The fallback still matters: a scan with no `-d` and no prescan of its own
/// targets summarises almost nothing, and there the local read is the only
/// answer available.
fn scan_conditionally_init_functions(
    node: &Node,
    source: &str,
    summarised: &(impl SummaryLookup + ?Sized),
    result: &mut HashMap<String, HashSet<usize>>,
) {
    for func_def in query::find_descendants_of_kind(*node, "function_definition") {
        let Some(declarator) = func_def.child_by_field_name("declarator") else {
            continue;
        };
        let name = get_func_name(&declarator, source);
        if name.is_empty() {
            continue;
        }
        // Prescan already answered this question about this function, and
        // answered it better -- see the doc comment above.
        if summarised.contains_key(&name) {
            continue;
        }
        let cond_indices = get_conditional_init_param_indices(&func_def, source);
        if !cond_indices.is_empty() {
            result.insert(name, cond_indices);
        }
    }
}

/// Get the set of pointer parameter indices that are only conditionally initialized.
/// Returns indices into the full parameter list (including non-pointer params).
fn get_conditional_init_param_indices(func_node: &Node, source: &str) -> HashSet<usize> {
    let mut result = HashSet::new();
    let body = match func_node.child_by_field_name("body") {
        Some(b) => b,
        None => return result,
    };

    // Collect all parameter names with their indices in the parameter list
    let mut all_params: Vec<(usize, String, bool)> = Vec::new(); // (index, name, is_pointer)
    collect_param_list_with_indices(func_node, source, &mut all_params);

    // Whether `node` is `*param_name` — a genuine pointer dereference of the
    // given parameter, matched against the pointer_expression's own operand
    // nodes rather than raw text, so a comment or string literal mentioning
    // "*param_name" can't fake a dereference that isn't actually there.
    let is_param_deref = |node: &Node, param_name: &str| {
        node.kind() == "pointer_expression"
            && node
                .child_by_field_name("operator")
                .is_some_and(|o| get_node_text(&o, source) == "*")
            && node.child_by_field_name("argument").is_some_and(|a| {
                a.kind() == "identifier" && get_node_text(&a, source) == param_name
            })
    };

    for (idx, param_name, is_pointer) in &all_params {
        if !is_pointer {
            continue;
        }

        // Cheap pre-filter: is the param dereferenced anywhere in the body at all?
        let derefs_param = query::find_descendants_of_kind(body, "pointer_expression")
            .iter()
            .any(|p| is_param_deref(p, param_name));
        if !derefs_param {
            continue; // Param not written through at all
        }

        // Precise check: does `*param = ...` appear as an assignment at
        // compound_statement top level (i.e. unconditionally, not nested
        // inside an `if`)?
        let has_unconditional_write =
            (0..body.child_count())
                .filter_map(|i| body.child(i))
                .any(|child| {
                    if child.kind() != "expression_statement" {
                        return false;
                    }
                    let Some(expr) = child.named_child(0) else {
                        return false;
                    };
                    expr.kind() == "assignment_expression"
                        && expr
                            .child_by_field_name("left")
                            .is_some_and(|left| is_param_deref(&left, param_name))
                });

        if !has_unconditional_write {
            result.insert(*idx);
        }
    }

    result
}

/// Collect all parameters with their indices, names, and whether they're pointers.
fn collect_param_list_with_indices(
    func_node: &Node,
    source: &str,
    params: &mut Vec<(usize, String, bool)>,
) {
    let declarator = match func_node.child_by_field_name("declarator") {
        Some(d) => d,
        None => return,
    };
    let func_decl = match find_function_declarator_node(&declarator) {
        Some(d) => d,
        None => return,
    };

    for i in 0..func_decl.child_count() {
        if let Some(child) = func_decl.child(i) {
            if child.kind() == "parameter_list" {
                let mut param_idx = 0;
                for j in 0..child.child_count() {
                    if let Some(param) = child.child(j) {
                        if param.kind() == "parameter_declaration" {
                            let param_text = get_node_text(&param, source);
                            let is_pointer = param_text.contains('*');
                            let name = get_declarator_name_from(&param, source);
                            if !name.is_empty() {
                                params.push((param_idx, name, is_pointer));
                            }
                            param_idx += 1;
                        }
                    }
                }
            }
        }
    }
}

fn find_function_declarator_node<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    query::find_first_descendant(*node, |n| n.kind() == "function_declarator")
}

fn get_declarator_name_from(node: &Node, source: &str) -> String {
    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            if child.kind() == "identifier" {
                return get_node_text(&child, source).to_string();
            }
            if child.kind() == "pointer_declarator" {
                return get_declarator_name_from(&child, source);
            }
        }
    }
    String::new()
}

/// Walk down a field_expression / subscript_expression chain to find the root identifier.
/// e.g., arr->data → "arr", ptr->field[i] → "ptr"
fn extract_root_identifier(node: &Node, source: &str) -> String {
    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            if child.kind() == "identifier" {
                return get_node_text(&child, source).to_string();
            }
            if child.kind() == "field_expression" || child.kind() == "subscript_expression" {
                return extract_root_identifier(&child, source);
            }
        }
    }
    String::new()
}

fn get_func_name(declarator: &Node, source: &str) -> String {
    match declarator.kind() {
        "identifier" => get_node_text(declarator, source).to_string(),
        "function_declarator" | "pointer_declarator" => {
            if let Some(inner) = declarator.child_by_field_name("declarator") {
                get_func_name(&inner, source)
            } else {
                for i in 0..declarator.child_count() {
                    if let Some(child) = declarator.child(i) {
                        if child.kind() == "identifier" {
                            return get_node_text(&child, source).to_string();
                        }
                    }
                }
                String::new()
            }
        }
        _ => String::new(),
    }
}
