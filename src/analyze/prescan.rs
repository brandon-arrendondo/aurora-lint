use super::argument_objects::{self, ObjectFrame};
use super::const_eval;
use super::containment::{self, ScanFailure};
use super::context::ProjectContext;
use super::dead_regions::DeadRegions;
use super::function_summary::{self, FunctionSummary};
use super::include_names::{HeaderLookup, HeaderMatch};
use super::name_writes;
use crate::analyze::null_state::NullState;
use crate::parser::CParser;
use crate::progress::ProgressReporter;
use crate::settings::IncludeNames;
use crate::settings::IntFacts;
use crate::utility::cert_c::ast_utils;
use crate::utility::cert_c::ast_utils::get_node_text;
use crate::utility::cert_c::declarator_utils;
use crate::utility::cert_c::expr_type;
use crate::utility::cert_c::guard_dominance;
use crate::utility::cert_c::loop_counter::{self, local_declaration_id};
use crate::utility::cert_c::node_children::NodeChildren;

use anyhow::Result;
use lang_parsing_substrate::query;
use rayon::prelude::*;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tree_sitter::Node;
use walkdir::WalkDir;

/// All data collected from a single file during the parallel prescan phase.
struct FilePrescanResult {
    known_functions: HashSet<String>,
    header_declared_functions: HashSet<String>,
    function_summaries: HashMap<String, FunctionSummary>,
    call_graph: HashMap<String, HashSet<String>>,
    ambiguous_call_targets: HashSet<String>,
    /// Names of `static`-qualified function *definitions* in this file:
    /// used at merge time to detect the same bare name defined
    /// as two unrelated internal-linkage functions in different files.
    local_static_functions: HashSet<String>,
    macro_constants: HashMap<String, i64>,
    macro_aliases: HashMap<String, String>,
    /// Every live target of each object-like alias this file defines
    /// (`const_eval::collect_macro_alias_alternatives`).
    macro_alias_alternatives: HashMap<String, Vec<String>>,
    /// `const_eval::fixed_arities` of this file.
    fixed_arities: HashMap<String, Vec<const_eval::Arity>>,
    /// `const_eval::call_arities` of this file.
    call_arities: HashMap<String, Vec<usize>>,
    function_macros: HashMap<String, crate::analyze::macro_expand::FunctionMacro>,
    /// Every `#define` in this file, all arms (see
    /// `ProjectContext::macro_definitions`).
    macro_definitions: HashMap<String, Vec<crate::analyze::check_macros::MacroDefinition>>,
    /// This file's `#define`s that paste tokens (see
    /// `ProjectContext::pasting_macro_definitions`).
    pasting_macro_definitions: HashMap<String, Vec<crate::analyze::check_macros::MacroDefinition>>,
    /// Names this file `#define`s inside a live conditional arm (see
    /// `ProjectContext::conditional_macro_names`).
    conditional_macro_names: HashSet<String>,
    /// This file's verdict on each name it `#define`s, for
    /// `ProjectContext::storage_class_macros`
    /// (`storage_class_macro::file_storage_classes`).
    storage_classes: HashMap<String, Option<&'static str>>,
    /// See `ProjectContext::config_dependent_constants`.
    config_dependent_constants: HashSet<String>,
    /// See `ProjectContext::char_macro_constants`.
    char_macro_constants: HashMap<String, const_eval::CharMacro>,
    /// Function-like `#define`s in this file the collector skipped or had
    /// to arbitrate, and the line of the definition it kept per name — the
    /// raw material for `--report-macro-gaps`.
    macro_definition_audit: crate::analyze::macro_gaps::DefinitionAudit,
    /// `function -> restrict-qualified parameter indices` for the functions
    /// this file defines or declares with one.
    restrict_params: HashMap<String, Vec<usize>>,
    /// `function -> pointer-to-const parameter indices` for every function
    /// this file defines or declares, an empty list for one with none.
    const_pointee_params: HashMap<String, Vec<usize>>,
    /// This file's object-like macros of string literals and names.
    string_literal_macros: HashMap<String, Vec<String>>,
    /// The file this result came from, header or not (`source_path` is
    /// `.c`-only by design), for naming the origin of a macro definition.
    display_path: String,
    struct_field_types: HashMap<String, HashMap<String, String>>,
    struct_field_shapes: HashMap<String, HashMap<String, String>>,
    struct_typedef_aliases: HashMap<String, String>,
    typedef_types: HashMap<String, String>,
    typedef_arms: HashMap<String, Vec<String>>,
    /// Every declaration of each record's members here
    /// (`collect_record_member_arms`).
    record_member_arms: RecordMemberArms,
    /// The layouts of the records defined here at file scope
    /// (`init_state::file_scope_layouts`).
    record_layouts: crate::analyze::context::RecordLayoutsOfFile,
    /// Every `typedef struct tag alias;` here, each alias to every tag it
    /// names in some arm (`collect_struct_alias_arms`).
    struct_alias_arms: HashMap<String, Vec<String>>,
    /// This file's array typedefs (`collect_array_typedefs`).
    array_typedefs: HashMap<String, Vec<crate::analyze::context::ArrayTypedef>>,
    /// The type names this file's `#define`s leave in force at its end
    /// (`type_macros_left_in_force`).
    type_macros: HashMap<String, crate::analyze::check_macros::MacroLeftInForce>,
    /// This file's `#include` lines and their arms, when one is conditional
    /// (`include_line_arms`).
    include_arms: Vec<crate::analyze::context::IncludeArms>,
    /// Every name a file-scope `typedef` here declares
    /// (`typedef_names_declared`).
    typedef_names: HashSet<String>,
    function_pointer_typedef_names: HashSet<String>,
    function_typedef_names: HashSet<String>,
    pointer_typedef_names: HashSet<String>,
    packed_structs: HashSet<String>,
    /// Signal handlers this file registers without defining them.
    signal_handlers_defined_elsewhere: HashSet<String>,
    noreturn_functions: crate::analyze::noreturn::NoreturnNames,
    /// Functions this file defines with a body that can return
    /// (`noreturn::collect_returning_definitions`).
    returning_functions: crate::analyze::noreturn::NoreturnNames,
    /// Functions this file declares noreturn with an ISO keyword.
    keyword_noreturn: HashSet<String>,
    packed_struct_candidates: Vec<(String, String)>,
    packed_macro_names: HashSet<String>,
    defined_macro_names: HashSet<String>,
    undefined_macro_names: HashSet<String>,
    function_macro_names: HashSet<String>,
    static_macro_names: HashSet<String>,
    macro_operand_params: HashMap<String, crate::analyze::macro_expand::OperandParams>,
    function_macro_arms: HashMap<String, Vec<crate::analyze::macro_expand::ConditionedArm>>,
    unused_attribute_macros: HashSet<String>,
    /// Object-like macros this file defines as the GNU noreturn attribute.
    attribute_noreturn_macros: HashSet<String>,
    /// Object-like macros this file defines as an ISO noreturn
    /// (`#define NR [[noreturn]]`).
    keyword_noreturn_macros: HashSet<String>,
    /// Each function this file declares or defines, with the identifier
    /// tokens of its declaration (`noreturn::collect_attribute_candidates`).
    attribute_candidates: HashMap<String, HashSet<String>>,
    initializer_function_refs: HashSet<String>,
    value_position_identifiers: HashSet<String>,
    /// The file's live object-like renames, `(name, target)`
    /// ([`collect_value_positions_and_renames`]).
    define_renames: Vec<(String, String)>,
    /// The names the file leaves `#undef`'d ([`FileRenames::undefs`]).
    rename_undefs: Vec<String>,
    /// The file's calls through an object ([`FileRenames::object_calls`]):
    /// such a call is through the object, not through a rename of its name.
    object_calls: Vec<(String, Vec<bool>)>,
    /// The spelling of each `#include` outside an arm the file proves is
    /// never compiled, which [`scanned_include_edges`] resolves.
    live_includes: Vec<String>,
    /// File names of `.c` files this file `#include`s -- a static defined in
    /// one of those is visible to the includer too.
    included_c_files: HashSet<String>,
    /// Every `(name, value)` this file offers as a global constant, one per
    /// definition or arm: two different values for one name are a conflict
    /// the merge resolves by dropping the name.
    global_constants: Vec<(String, i64)>,
    /// The subset of `global_constants` that is a constant only in a closed
    /// program: a non-`const` object, or a function returning a literal.
    closure_dependent_constants: HashSet<String>,
    /// Every name this file may write as a file-scope object
    /// (`const_eval::file_scope_written_names`).
    file_scope_writes: HashSet<String>,
    /// Names with a definition here (in any #if arm) that offers no constant:
    /// a computed initializer, a tentative `int g;`, or a function that does
    /// more than return a literal. Such a name has no one value to fold.
    constant_disqualified: HashSet<String>,
    /// For a header, the names it declares `static` at file scope: each
    /// includer compiles its own copy, which that includer may write.
    header_statics: HashSet<String>,
    global_var_null_states: HashMap<String, NullState>,
    global_writers: HashMap<String, HashSet<String>>,
    callsite_args: HashMap<String, Vec<Vec<NullState>>>,
    callsite_field_args: HashMap<String, Vec<Vec<HashMap<String, NullState>>>>,
    callsite_pointee_args: HashMap<String, Vec<Vec<NullState>>>,
    callsite_int_args: CallsiteIntRanges,
    callsite_buf_args: HashMap<String, Vec<Vec<Option<usize>>>>,
    callsite_field_buf_args: HashMap<String, Vec<Vec<HashMap<String, usize>>>>,
    callsite_taint_args: HashMap<String, Vec<Vec<bool>>>,
    /// Per callee name, each direct call site's caller and argument origins
    /// (`arg_origin`).
    callsite_arg_origins: HashMap<String, Vec<super::arg_origin::CallSiteOrigins>>,
    /// Per callee name, the argument-position pairs at which a call site in
    /// this file hands the callee two DIFFERENT named storage objects
    /// .
    callsite_distinct_objects: HashMap<String, HashSet<(usize, usize)>>,
    callsite_validated_args: HashMap<String, Vec<Vec<bool>>>,
    source_path: Option<PathBuf>,
    /// File-scope variable names declared here with a plain (non-pointer,
    /// non-array, non-function) declarator -- candidates for
    /// `ProjectContext::value_only_globals`. Merged across all files, then
    /// reconciled against `pointer_named_globals` (see that field).
    value_only_global_candidates: HashSet<String>,
    /// File-scope variable names declared here with a pointer or array
    /// declarator, anywhere in the project -- disqualifies the name from
    /// `value_only_global_candidates` project-wide.
    pointer_named_globals: HashSet<String>,
    /// File-scope objects and enumeration constants (`#if` arms included).
    file_scope_names: HashSet<String>,
    /// The identifiers that begin a file-scope item, for the objects a macro
    /// may declare (`macro_declarations::file_scope_macro_items`); the file
    /// is filled in by the merge.
    file_scope_macro_items: Vec<crate::analyze::macro_declarations::FileScopeMacroItem>,
    /// File-scope objects declared `volatile` (`#if` arms included).
    volatile_globals: HashSet<String>,
    /// File-scope objects declared without `volatile`.
    non_volatile_globals: HashSet<String>,
    /// File-scope objects declared with an array declarator.
    array_globals: HashSet<String>,
    /// File-scope objects declared without one.
    non_array_globals: HashSet<String>,
    /// File-scope objects declared with only pointer derivations, with
    /// their type spelling.
    pointer_globals: HashMap<String, String>,
    /// File-scope objects declared otherwise, or spelled two ways.
    non_pointer_globals: HashSet<String>,
    /// Typedef names defined with `volatile`.
    volatile_typedefs: HashSet<String>,
}

impl FilePrescanResult {
    /// Every callee name the file's call-site tables hold.
    fn callsite_names(&self) -> impl Iterator<Item = &String> {
        self.callsite_args
            .keys()
            .chain(self.callsite_field_args.keys())
            .chain(self.callsite_pointee_args.keys())
            .chain(self.callsite_int_args.keys())
            .chain(self.callsite_buf_args.keys())
            .chain(self.callsite_field_buf_args.keys())
            .chain(self.callsite_taint_args.keys())
            .chain(self.callsite_arg_origins.keys())
            .chain(self.callsite_distinct_objects.keys())
            .chain(self.callsite_validated_args.keys())
    }

    fn empty() -> Self {
        Self {
            known_functions: HashSet::new(),
            header_declared_functions: HashSet::new(),
            function_summaries: HashMap::new(),
            call_graph: HashMap::new(),
            ambiguous_call_targets: HashSet::new(),
            local_static_functions: HashSet::new(),
            macro_constants: HashMap::new(),
            macro_aliases: HashMap::new(),
            macro_alias_alternatives: HashMap::new(),
            fixed_arities: HashMap::new(),
            call_arities: HashMap::new(),
            function_macros: HashMap::new(),
            macro_definitions: HashMap::new(),
            pasting_macro_definitions: HashMap::new(),
            conditional_macro_names: HashSet::new(),
            storage_classes: HashMap::new(),
            config_dependent_constants: HashSet::new(),
            char_macro_constants: HashMap::new(),
            macro_definition_audit: Default::default(),
            restrict_params: HashMap::new(),
            const_pointee_params: HashMap::new(),
            string_literal_macros: HashMap::new(),
            display_path: String::new(),
            struct_field_types: HashMap::new(),
            struct_field_shapes: HashMap::new(),
            struct_typedef_aliases: HashMap::new(),
            typedef_types: HashMap::new(),
            typedef_arms: HashMap::new(),
            record_member_arms: RecordMemberArms::new(),
            record_layouts: HashMap::new(),
            struct_alias_arms: HashMap::new(),
            array_typedefs: HashMap::new(),
            type_macros: HashMap::new(),
            include_arms: Vec::new(),
            typedef_names: HashSet::new(),
            function_pointer_typedef_names: HashSet::new(),
            function_typedef_names: HashSet::new(),
            pointer_typedef_names: HashSet::new(),
            packed_structs: HashSet::new(),
            signal_handlers_defined_elsewhere: HashSet::new(),
            noreturn_functions: Default::default(),
            returning_functions: Default::default(),
            keyword_noreturn: HashSet::new(),
            packed_struct_candidates: Vec::new(),
            packed_macro_names: HashSet::new(),
            defined_macro_names: HashSet::new(),
            undefined_macro_names: HashSet::new(),
            function_macro_names: HashSet::new(),
            static_macro_names: HashSet::new(),
            macro_operand_params: HashMap::new(),
            function_macro_arms: HashMap::new(),
            unused_attribute_macros: HashSet::new(),
            attribute_noreturn_macros: HashSet::new(),
            keyword_noreturn_macros: HashSet::new(),
            attribute_candidates: HashMap::new(),
            initializer_function_refs: HashSet::new(),
            value_position_identifiers: HashSet::new(),
            define_renames: Vec::new(),
            rename_undefs: Vec::new(),
            object_calls: Vec::new(),
            live_includes: Vec::new(),
            included_c_files: HashSet::new(),
            global_constants: Vec::new(),
            closure_dependent_constants: HashSet::new(),
            file_scope_writes: HashSet::new(),
            constant_disqualified: HashSet::new(),
            header_statics: HashSet::new(),
            global_var_null_states: HashMap::new(),
            global_writers: HashMap::new(),
            callsite_args: HashMap::new(),
            callsite_field_args: HashMap::new(),
            callsite_pointee_args: HashMap::new(),
            callsite_int_args: HashMap::new(),
            callsite_buf_args: HashMap::new(),
            callsite_field_buf_args: HashMap::new(),
            callsite_taint_args: HashMap::new(),
            callsite_arg_origins: HashMap::new(),
            callsite_distinct_objects: HashMap::new(),
            callsite_validated_args: HashMap::new(),
            source_path: None,
            value_only_global_candidates: HashSet::new(),
            pointer_named_globals: HashSet::new(),
            file_scope_names: HashSet::new(),
            file_scope_macro_items: Vec::new(),
            volatile_globals: HashSet::new(),
            non_volatile_globals: HashSet::new(),
            array_globals: HashSet::new(),
            non_array_globals: HashSet::new(),
            pointer_globals: HashMap::new(),
            non_pointer_globals: HashSet::new(),
            volatile_typedefs: HashSet::new(),
        }
    }
}

fn process_file(
    file_path: &Path,
    is_header: bool,
    model: IntFacts,
) -> std::result::Result<FilePrescanResult, super::input_guard::Refusal> {
    let mut result = FilePrescanResult::empty();
    result.display_path = file_path.to_string_lossy().to_string();

    let mut parser = match CParser::new() {
        Ok(p) => p,
        Err(_) => return Ok(result),
    };

    let parsed = match parser.parse_file(&file_path.to_string_lossy()) {
        Ok(parsed) => Some(parsed),
        // Refused once parsed (nested too deep): it contributes no facts,
        // and the refusal is reported (ADR-0017).
        Err(e) => match e.downcast::<super::input_guard::Refusal>() {
            Ok(refusal) => return Err(refusal),
            Err(_) => None,
        },
    };
    if let Some((tree, source)) = parsed {
        // Skip a header that can only be C++ -- its declarations
        // (default-argument prototypes, namespaced names, ...) are not real
        // C API surface and must not pollute cross-file summaries any more
        // than they should generate direct C-rule findings (the same check
        // in analyze_one_file).
        if is_header {
            match lang_parsing_substrate::sniff_header_with_budget(
                source.as_bytes(),
                super::input_guard::parse_budget(),
            ) {
                lang_parsing_substrate::HeaderSniff::C => {}
                // The C++ parse reached its budget, so the header was not
                // read: refused, not taken for C (ADR-0017).
                lang_parsing_substrate::HeaderSniff::Undecided(exceeded) => {
                    return Err(super::input_guard::over_budget(exceeded));
                }
                _ => return Ok(result),
            }
        }

        let root = tree.root_node();

        collect_function_names(&root, &source, &mut result.known_functions);
        collect_initializer_function_refs(&root, &source, &mut result.initializer_function_refs);
        let mut file_renames = collect_value_positions_and_renames(
            &root,
            &source,
            &mut result.value_position_identifiers,
        );
        result.define_renames = std::mem::take(&mut file_renames.renames);
        result.rename_undefs = std::mem::take(&mut file_renames.undefs);
        result.object_calls = std::mem::take(&mut file_renames.object_calls);
        let includes = extract_include_directives_with_liveness(&root, &source);
        result.included_c_files = includes
            .iter()
            .filter(|d| crate::files::is_c_translation_unit(&d.path))
            .map(|d| file_name_of(&d.path).to_string())
            .collect();
        result.live_includes = includes
            .into_iter()
            .filter(|d| !d.in_dead_arm)
            .map(|d| d.path)
            .collect();

        if is_header {
            collect_header_declarations(&root, &source, &mut result.header_declared_functions);
        }

        let file_macros = const_eval::collect_macro_constants(&root, &source, model);
        // A `.c` file's own statics are its alone: exported project-wide they
        // would fold a same-named, written static in another file (ADR-0006).
        // A header's statics are compiled into every includer, so they stay.
        let file_statics = const_eval::file_scope_static_names(&root, &source);
        let own_statics = if is_header {
            result.header_statics = file_statics;
            HashSet::new()
        } else {
            file_statics
        };
        result.macro_constants.extend(
            file_macros
                .iter()
                .filter(|(name, _)| !names_a_static(name, &own_statics))
                .map(|(k, v)| (k.clone(), *v)),
        );

        result.macro_alias_alternatives =
            const_eval::collect_macro_alias_alternatives(&root, &source);
        result.fixed_arities = const_eval::fixed_arities(&root, &source);
        result.call_arities = const_eval::call_arities(&root, &source)
            .into_iter()
            .map(|(name, counts)| {
                let mut counts: Vec<usize> = counts.into_iter().collect();
                counts.sort_unstable();
                (name, counts)
            })
            .collect();
        let file_aliases = const_eval::settled_aliases(&result.macro_alias_alternatives);
        let file_taint_aliases: Vec<String> = file_aliases
            .iter()
            .filter(|(_, target)| {
                function_summary::ENV03_TAINT_SOURCE_FUNCTIONS.contains(&target.as_str())
            })
            .map(|(alias, _)| alias.clone())
            .collect();

        let file_string_macros = const_eval::collect_string_literal_macros(&root, &source);

        result.function_macros =
            crate::analyze::macro_expand::collect_function_macros(&root, &source);
        result.macro_definitions = crate::analyze::check_macros::collect_macro_definitions(&source);
        result.pasting_macro_definitions =
            crate::analyze::check_macros::collect_pasting_macro_definitions(&source);
        result.conditional_macro_names =
            crate::analyze::check_macros::collect_conditional_macro_names(&source);
        result.storage_classes = crate::analyze::storage_class_macro::file_storage_classes(
            &source,
            &result.macro_definitions,
            &result.conditional_macro_names,
        );
        result.config_dependent_constants =
            const_eval::config_dependent_constant_names(&root, &source);
        result.char_macro_constants = const_eval::collect_char_constants(&root, &source);
        result.macro_definition_audit =
            crate::analyze::macro_gaps::audit_definitions(&source, &file_path.to_string_lossy());
        // A `static` function in a header is every includer's; one in a
        // `.c` file is that file's own, read from the file itself.
        (result.restrict_params, result.const_pointee_params) =
            ast_utils::prototype_parameter_tables(
                &root,
                &source,
                if is_header {
                    ast_utils::PrototypeScope::Visible
                } else {
                    ast_utils::PrototypeScope::Exported
                },
            );
        result.string_literal_macros =
            crate::utility::cert_c::format_slots::string_literal_macros(&root, &source);

        result.function_summaries = function_summary::compute_summaries(
            &root,
            &source,
            &file_macros,
            PRESCAN_RETURN_RANGES,
            &file_taint_aliases,
            &file_string_macros,
            &result.function_macros,
        );
        let real = crate::analyze::compile_commands::real_path(file_path);
        let in_header = file_path.extension().is_some_and(|e| e == "h");
        for summary in result.function_summaries.values_mut() {
            summary.effects.files.insert(real.clone());
            for definition in &mut summary.definitions {
                definition.in_header = in_header;
                definition.file = real.clone();
            }
        }

        collect_call_graph(&root, &source, &mut result.call_graph);
        collect_ambiguous_call_targets(&root, &source, &mut result.ambiguous_call_targets);
        collect_static_function_names(&root, &source, &mut result.local_static_functions);

        result.macro_aliases.extend(file_aliases);

        collect_struct_tables(
            &root,
            &source,
            &mut result.struct_field_types,
            &mut result.struct_field_shapes,
        );
        collect_struct_typedef_aliases(&root, &source, &mut result.struct_typedef_aliases);
        collect_typedef_aliases(&root, &source, &mut result.typedef_types);
        collect_typedef_arms(&root, &source, &mut result.typedef_arms);
        collect_record_member_arms(&root, &source, &mut result.record_member_arms);
        result.record_layouts = crate::analyze::init_state::file_scope_layouts(&root, &source);
        collect_struct_alias_arms(&root, &source, &mut result.struct_alias_arms);
        collect_array_typedefs(&root, &source, &mut result.array_typedefs);
        result.type_macros =
            crate::analyze::check_macros::type_macros_left_in_force(&root, &source);
        result.include_arms = include_line_arms(&root, &source);
        result.typedef_names =
            crate::utility::cert_c::declarator_utils::typedef_names_declared(&root, &source);
        collect_function_pointer_typedef_names(
            &root,
            &source,
            &mut result.function_pointer_typedef_names,
        );
        collect_function_typedef_names(&root, &source, &mut result.function_typedef_names);
        collect_pointer_typedef_names(&root, &source, &mut result.pointer_typedef_names);
        collect_packed_structs(
            &root,
            &source,
            &mut result.packed_structs,
            &mut result.packed_struct_candidates,
        );
        result.noreturn_functions =
            crate::analyze::noreturn::collect_noreturn_names(&root, &source);
        result.keyword_noreturn =
            crate::analyze::noreturn::collect_keyword_noreturn_names(&root, &source);
        crate::analyze::noreturn::collect_attribute_noreturn_macro_names(
            &source,
            &mut result.attribute_noreturn_macros,
        );
        crate::analyze::noreturn::collect_keyword_noreturn_macro_names(
            &source,
            &mut result.keyword_noreturn_macros,
        );
        result.attribute_candidates = crate::analyze::noreturn::collect_attribute_candidates(
            &root,
            &source,
            &crate::analyze::noreturn::raw_text_or(&result.display_path, &source),
        );
        result.returning_functions = crate::analyze::noreturn::collect_returning_definitions(
            &root,
            &source,
            &result.noreturn_functions,
        );
        result.signal_handlers_defined_elsewhere =
            crate::utility::cert_c::signal_handlers::RegisteredHandlers::signal_handlers_defined_elsewhere(
                &root, &source,
            );
        crate::utility::cert_c::ast_utils::collect_packed_macro_names(
            &source,
            &mut result.packed_macro_names,
        );
        crate::utility::cert_c::ast_utils::collect_defined_macro_names(
            &source,
            &mut result.defined_macro_names,
        );
        crate::utility::cert_c::ast_utils::collect_undefined_macro_names(
            &source,
            &mut result.undefined_macro_names,
        );
        crate::analyze::macro_expand::collect_function_macro_names(
            &source,
            &mut result.function_macro_names,
        );
        crate::utility::cert_c::ast_utils::collect_static_macro_names(
            &source,
            &mut result.static_macro_names,
        );
        crate::analyze::macro_expand::collect_macro_operand_params(
            &source,
            &mut result.macro_operand_params,
        );
        result.function_macro_arms =
            crate::analyze::macro_expand::collect_conditioned_macro_arms(&root, &source);
        crate::utility::cert_c::ast_utils::collect_unused_attribute_macro_names(
            &source,
            &mut result.unused_attribute_macros,
        );

        let dead = crate::analyze::init_state::file_proven_dead_lines(&source);
        collect_global_constants(
            &root,
            &source,
            &dead,
            &mut result.global_constants,
            &mut result.closure_dependent_constants,
            &mut result.constant_disqualified,
        );
        // Another translation unit may interpose a non-static function, so a
        // literal-returning one is a constant only in a closed program too.
        let mut returning: Vec<(String, i64)> = Vec::new();
        collect_constant_return_functions(
            &root,
            &source,
            &dead,
            &mut returning,
            &mut result.constant_disqualified,
        );
        result
            .closure_dependent_constants
            .extend(returning.iter().map(|(n, _)| n.clone()));
        result.global_constants.extend(returning);
        result.file_scope_writes = const_eval::file_scope_written_names(&root, &source);

        // Runs for both headers and .c files: an extern forward-declaration
        // (typically in a header) and the real definition (typically in a
        // .c file) both need to be seen to resolve a global's declared
        // shape.
        collect_value_only_global_candidates(
            &root,
            &source,
            &mut result.value_only_global_candidates,
            &mut result.pointer_named_globals,
        );
        let original = original_for_wrapper_macros(&result.function_macros, file_path);
        let objects = crate::analyze::side_effects::file_scope_objects(
            &root,
            &source,
            is_header,
            &result.function_macros,
            original.as_deref(),
        );
        result.file_scope_names = objects.names;
        result.file_scope_macro_items =
            crate::analyze::macro_declarations::file_scope_macro_items(&root, &source, "");
        result.volatile_globals = objects.volatile;
        result.non_volatile_globals = objects.non_volatile;
        result.array_globals = objects.array;
        result.non_array_globals = objects.non_array;
        result.pointer_globals = objects.pointer;
        result.non_pointer_globals = objects.non_pointer;
        result.volatile_typedefs = crate::analyze::side_effects::volatile_typedefs(&root, &source);

        if !is_header {
            collect_global_var_null_states(&root, &source, &mut result.global_var_null_states);

            let mut file_statics: HashSet<String> = HashSet::new();
            collect_static_pointer_globals(&root, &source, &mut file_statics);
            collect_global_writers(&root, &source, &file_statics, &mut result.global_writers);

            collect_callsite_args_from_tree(
                &root,
                &source,
                &mut result.callsite_args,
                &mut result.callsite_field_args,
                &mut result.callsite_pointee_args,
            );
            // Only the constants this file fixes in every configuration fold
            // into a call-site value: a value is a proof about the parameter,
            // and a macro defined differently across #if arms, or only as an
            // #ifndef default a -D overrides, has no one value (ADR-0010,
            // ADR-0011). Another file's macros never reach this file's calls.
            collect_callsite_int_args_from_tree(
                &root,
                &source,
                &const_eval::cfg_prunable_constants(&root, &source, model),
                &LoopBounds::file_only(),
                &mut result.callsite_int_args,
            );
            collect_callsite_buf_args_from_tree(
                &root,
                &source,
                &mut result.callsite_buf_args,
                &mut result.callsite_field_buf_args,
            );
            collect_callsite_taint_args_from_tree(
                &root,
                &source,
                &result.macro_aliases,
                &mut result.callsite_taint_args,
            );
            super::arg_origin::collect_callsite_arg_origins_from_tree(
                &root,
                &source,
                &mut result.callsite_arg_origins,
            );
            collect_callsite_distinct_objects_from_tree(
                &root,
                &source,
                &result.struct_field_types,
                &mut result.callsite_distinct_objects,
            );
            guard_dominance::collect_call_arg_guards(
                &root,
                &source,
                &mut result.callsite_validated_args,
            );
            result.source_path = Some(file_path.to_path_buf());
        }
    }

    Ok(result)
}

/// Pre-scan the given directories to collect function names and summaries from `.c`/`.h` files.
///
/// This provides cross-file context so that rules like DCL31-C and DCL07-C
/// can suppress false positives for functions defined in other translation units.
/// Function summaries enable inter-procedural analysis (e.g., knowing if a callee
/// can return NULL, frees a parameter, or never returns).
pub fn prescan_directories(
    dirs: &[String],
    progress: Option<&dyn ProgressReporter>,
    scoped_out: &dyn Fn(&Path, &str) -> bool,
    model: IntFacts,
) -> Result<ProjectContext> {
    // Phase 1: collect all file paths (sequential — WalkDir is not parallel-safe).
    //
    // The walk is sorted because the merge below is order-sensitive: a name
    // defined in more than one scanned file (hostap's crypto_* backends,
    // sel4's per-architecture IDX_TO_IRQT) keeps whichever definition the
    // walk reaches last for every field that is not unioned. An unsorted
    // walk visits siblings in directory-entry order, which is whatever the
    // filesystem happened to allocate — so a `cp`, `rsync` or re-clone of
    // the same tree changed the finding set. Sorting makes the
    // pick a function of the tree's content; which definition *should* win
    // is a separate question (a conflict marker, as function_macros has).
    let mut all_files: Vec<(PathBuf, bool)> = Vec::new();
    for dir in dirs {
        for entry in WalkDir::new(dir)
            .sort_by_file_name()
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| crate::files::is_c_file(e.path()))
            // A file the scope leaves out of the prescan does not stand for
            // the functions and macros other files see. A header of it that
            // a scanned file includes is still read, by include resolution:
            // it is part of that file's translation unit.
            .filter(|e| !scoped_out(e.path(), dir))
        {
            let is_header = crate::files::is_c_header(entry.path());
            all_files.push((entry.path().to_path_buf(), is_header));
        }
    }

    prescan_file_list(all_files, dirs.len(), progress, model)
}

/// Whether `ignore` leaves `path` out of the prescan. The globs are relative
/// to the scanned `root`; a file outside it (from a `-d` directory elsewhere)
/// is matched relative to `base`, the directory it was found under. The path
/// is matched as written with `.` and `..` resolved, so an include spelled
/// `gen/../other/b.h` is `other/b.h` and `src/../gen/a.h` is `gen/a.h`.
pub fn is_scoped_out(
    ignore: &lang_parsing_substrate::PathIgnore,
    root: &str,
    base: &str,
    path: &Path,
) -> bool {
    let text = lexically_normal(&path.to_string_lossy());
    let relative = |prefix: &str| {
        let prefix = lexically_normal(prefix);
        if prefix == "." {
            return (!text.starts_with('/') && !text.starts_with("../") && text != "..")
                .then(|| text.clone());
        }
        let prefix = prefix.trim_end_matches('/');
        text.strip_prefix(prefix)
            .filter(|rest| rest.starts_with('/'))
            .map(|rest| rest.trim_start_matches('/').to_string())
    };
    let rel = relative(root)
        .or_else(|| relative(base))
        .unwrap_or_else(|| text.clone());
    ignore.is_ignored(Path::new(&rel))
}

/// `path` with `/` separators and its `.` and `..` components resolved from
/// the text alone, without the file system: `a/./b/../c` is `a/c`. A `..` that
/// climbs past the start of a relative path is kept, and one past the root of
/// an absolute path or a drive is dropped. An empty result is `.`.
fn lexically_normal(path: &str) -> String {
    let text = path.replace('\\', "/");
    let absolute = text.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in text.split('/') {
        match part {
            "" | "." => {}
            ".." => match parts.last() {
                Some(&last) if last != ".." && !last.ends_with(':') => {
                    parts.pop();
                }
                Some(&last) if last.ends_with(':') => {}
                None if absolute => {}
                _ => parts.push(".."),
            },
            _ => parts.push(part),
        }
    }
    let joined = parts.join("/");
    match (absolute, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".to_string(),
        (false, false) => joined,
    }
}

/// Whether the macro-constants key `key` belongs to a name in `statics`. A
/// constant recorded as a range is `NAME[min]` and `NAME[max]`, so the test is
/// on the name, not the key.
fn names_a_static(key: &str, statics: &HashSet<String>) -> bool {
    statics.contains(const_eval::macro_key_name(key))
}

/// [`names_a_static`] for a header static some file also writes: no constant
/// for any includer, whichever key carries it.
fn names_a_written_static(
    key: &str,
    header_statics: &HashSet<String>,
    written: &HashSet<String>,
) -> bool {
    let name = const_eval::macro_key_name(key);
    header_statics.contains(name) && written.contains(name)
}

/// Build a [`ProjectContext`] for one file, exactly as a `-d` prescan of a
/// directory holding only that file would.
///
/// Used by the generated rule fixture tests so that a green test means the
/// shipped analysis is clean on that input, rather than a test-only
/// reimplementation of it being clean (this repo).
#[cfg(test)]
pub fn prescan_single_file(path: &Path, model: IntFacts) -> Result<ProjectContext> {
    prescan_files(vec![path.to_path_buf()], None, model)
}

/// Build a [`ProjectContext`] from an explicit list of `.c`/`.h` files,
/// exactly as a `-d` prescan of a directory holding those files would.
///
/// This is what a scan with no `-d` runs over its own target: the scan set
/// itself (plus, for a single-file target, its sibling headers — see
/// [`sibling_headers`]), so the analysis has seen the definitions in the very
/// files it is about to check. Before this, a no-`-d` run built no context at
/// all for its target and flagged constructs that were clean the moment the
/// same directory was named with `-d`. `-d` stays what it is: a way
/// to add context from *outside* the target.
pub fn prescan_files(
    files: Vec<PathBuf>,
    progress: Option<&dyn ProgressReporter>,
    model: IntFacts,
) -> Result<ProjectContext> {
    // A `.h` target names itself twice (once as the scan set, once among its
    // own sibling headers, spelled `foo.h` vs `./foo.h`); prescanning it twice
    // would double every call-site vote it holds. Dedupe on the resolved path
    // and keep the first spelling.
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let all_files: Vec<(PathBuf, bool)> = files
        .into_iter()
        .filter(|p| seen.insert(std::fs::canonicalize(p).unwrap_or_else(|_| p.clone())))
        .map(|p| {
            let is_header = crate::files::is_c_header(&p);
            (p, is_header)
        })
        .collect();
    prescan_file_list(all_files, 1, progress, model)
}

/// Whether the prescan's function summaries carry return-value ranges. Always:
/// the prescan is the same whichever rules a scan enables, so a cache saved
/// under one rule set serves a scan under any other exactly as a fresh
/// prescan would. Gating the ranges on whether an enabled rule reads them
/// made a cache saved without such a rule silently drop every callee's range
/// for the scan that loaded it.
const PRESCAN_RETURN_RANGES: bool = true;

/// Shared by [`prescan_directories`] and [`prescan_single_file`] so that a
/// single-file context can never drift from a directory one.
///
///
/// - `all_files`: each file to read, and whether it is a header.
/// - `unit_count`: what the progress report counts (directories or files).
/// - `model`: the data model the macro constants are resolved under, so a
///   project `#define` written in terms of `INT_MAX` or `sizeof(long)` has
///   the value the scan's settings give it.
fn prescan_file_list(
    all_files: Vec<(PathBuf, bool)>,
    unit_count: usize,
    progress: Option<&dyn ProgressReporter>,
    model: IntFacts,
) -> Result<ProjectContext> {
    if let Some(reporter) = progress {
        reporter.report_prescan_start(unit_count);
    }

    // Phase 2: parse and collect per-file data in parallel
    // A file whose prescan crashes or runs out of budget contributes no
    // facts and one reported failure, instead of ending the scan
    // (`containment`, ADR-0017).
    let (file_results, prescan_failures): (Vec<FilePrescanResult>, Vec<Option<ScanFailure>>) =
        all_files
            .par_iter()
            .map(|(path, is_header)| {
                if let Err(refusal) = super::input_guard::admit(path) {
                    return (
                        FilePrescanResult::empty(),
                        Some(ScanFailure::refused(&path.to_string_lossy(), &refusal)),
                    );
                }
                let _permit = super::input_guard::large_file_permit(path);
                let label = format!("prescan of {}", path.display());
                match containment::contain(&label, || {
                    super::test_failure_hook("prescan");
                    process_file(path, *is_header, model)
                }) {
                    Ok(Ok(result)) => (result, None),
                    Ok(Err(refusal)) => (
                        FilePrescanResult::empty(),
                        Some(ScanFailure::refused(&path.to_string_lossy(), &refusal)),
                    ),
                    Err(failure) => (
                        FilePrescanResult::empty(),
                        Some(ScanFailure::new(
                            containment::Stage::Prescan,
                            &path.to_string_lossy(),
                            None,
                            failure,
                        )),
                    ),
                }
            })
            .unzip();
    let mut prescan_failures: Vec<ScanFailure> = prescan_failures.into_iter().flatten().collect();
    prescan_failures.sort();

    // Which names are defined `static` in more than one file, known before
    // the fold because the fold needs it: two internal-linkage definitions of
    // one bare name are two unrelated functions, and neither one answers for
    // a caller outside the file that defines it. Cheap -- it
    // reads two small sets per file, no summaries.
    let mut static_definers: HashMap<&str, HashSet<&Path>> = HashMap::new();
    for r in &file_results {
        if let Some(path) = &r.source_path {
            for name in &r.local_static_functions {
                static_definers
                    .entry(name.as_str())
                    .or_default()
                    .insert(path.as_path());
            }
        }
    }
    let ambiguous_statics: HashSet<String> = static_definers
        .iter()
        .filter(|(_, files)| files.len() > 1)
        .map(|(name, _)| (*name).to_string())
        .collect();
    drop(static_definers);
    // `file -> name -> that file's own definition`, for those names only,
    // drained out of `function_summaries` once phase 4 has run.
    // Ambiguous-static names that some file also defines with external
    // linkage. One that no file does has no legal caller outside the files
    // that define it, so its bare-name entry is dropped after phase 4 rather
    // than left as a shell the aggregation passes filled in.
    let mut defined_bare: HashSet<String> = HashSet::new();
    // `file -> the names that file scopes`, the (file, name) key in the form
    // the phase 4 passes need it: they re-parse source and re-derive call
    // sites, so they have to resolve names the same way the fold did.
    let mut scoped_by_file: HashMap<String, HashSet<String>> = HashMap::new();
    let mut static_functions_by_file: HashMap<String, Arc<HashSet<String>>> = HashMap::new();

    // Phase 3: merge results sequentially
    let mut known_functions: HashSet<String> = HashSet::new();
    let mut header_declared_functions: HashSet<String> = HashSet::new();
    let mut function_summaries: HashMap<String, FunctionSummary> = HashMap::new();
    let mut call_graph: HashMap<String, HashSet<String>> = HashMap::new();
    let mut scoped_call_graph: HashMap<String, HashSet<String>> = HashMap::new();
    let mut ambiguous_call_targets: HashSet<String> = HashSet::new();
    let mut static_defining_files: HashMap<String, HashSet<PathBuf>> = HashMap::new();
    let mut macro_constants: HashMap<String, i64> = HashMap::new();
    let mut macro_alias_alternatives: HashMap<String, Vec<String>> = HashMap::new();
    let mut function_arities: HashMap<String, Vec<const_eval::Arity>> = HashMap::new();
    let mut alias_call_arities: HashMap<String, HashMap<String, Vec<usize>>> = HashMap::new();
    // Whether the kept aliases of a name came from a header.
    let mut macro_alias_from_header: HashMap<String, bool> = HashMap::new();
    let mut function_macros: HashMap<String, crate::analyze::macro_expand::FunctionMacro> =
        HashMap::new();
    let mut macro_definitions: HashMap<String, Vec<crate::analyze::check_macros::MacroDefinition>> =
        HashMap::new();
    let mut pasting_macro_definitions: HashMap<
        String,
        Vec<crate::analyze::check_macros::MacroDefinition>,
    > = HashMap::new();
    let mut conditional_macro_names: HashSet<String> = HashSet::new();
    let mut config_dependent_constants: HashSet<String> = HashSet::new();
    let mut char_macro_constants: HashMap<String, const_eval::CharMacro> = HashMap::new();
    // Which file's definition `function_macros` holds per name, so a later
    // file defining the same name differently is recorded as a conflict
    // rather than silently losing.
    let mut function_macro_origin: HashMap<String, String> = HashMap::new();
    let mut macro_gaps: Vec<crate::analyze::macro_gaps::MacroGap> = Vec::new();
    let mut restrict_params: HashMap<String, Vec<usize>> = HashMap::new();
    let mut const_pointee_params: HashMap<String, super::context::ConstPointeeParams> =
        HashMap::new();
    let mut string_literal_macros: HashMap<String, Vec<String>> = HashMap::new();
    let mut struct_field_types: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut struct_field_shapes: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut struct_typedef_aliases: HashMap<String, String> = HashMap::new();
    let mut typedef_types: HashMap<String, String> = HashMap::new();
    let mut typedef_arms: HashMap<String, Vec<String>> = HashMap::new();
    let mut record_member_arms_by_file: HashMap<String, RecordMemberArms> = HashMap::new();
    let mut record_layouts_by_file: HashMap<String, crate::analyze::context::RecordLayoutsOfFile> =
        HashMap::new();
    let mut struct_alias_arms_by_file: HashMap<String, HashMap<String, Vec<String>>> =
        HashMap::new();
    let mut typedef_arms_by_file: HashMap<String, HashMap<String, Vec<String>>> = HashMap::new();
    let mut array_typedefs_by_file = crate::analyze::context::ArrayTypedefsByFile::new();
    let mut type_macros_by_file: HashMap<
        String,
        HashMap<String, crate::analyze::check_macros::MacroLeftInForce>,
    > = HashMap::new();
    let mut include_arms_by_file: HashMap<String, Vec<crate::analyze::context::IncludeArms>> =
        HashMap::new();
    let mut typedef_names_by_file: HashMap<String, HashSet<String>> = HashMap::new();
    let mut any_header_typedef_names: HashSet<String> = HashSet::new();
    let mut function_pointer_typedef_names: HashSet<String> = HashSet::new();
    let mut function_typedef_names: HashSet<String> = HashSet::new();
    let mut pointer_typedef_names: HashSet<String> = HashSet::new();
    let mut packed_structs: HashSet<String> = HashSet::new();
    let mut signal_handlers_registered_elsewhere: HashSet<String> = HashSet::new();
    let mut noreturn_functions = crate::analyze::noreturn::NoreturnNames::default();
    let mut returning_functions = crate::analyze::noreturn::NoreturnNames::default();
    let mut keyword_noreturn: HashSet<String> = HashSet::new();
    let mut c_file_static_noreturn: Vec<(String, crate::analyze::noreturn::NoreturnNames)> =
        Vec::new();
    let mut packed_struct_candidates: Vec<(String, String)> = Vec::new();
    let mut packed_macro_names: HashSet<String> = HashSet::new();
    let mut defined_macro_names: HashSet<String> = HashSet::new();
    let mut undefined_macro_names: HashSet<String> = HashSet::new();
    let mut function_macro_names: HashSet<String> = HashSet::new();
    let mut static_macro_names: HashSet<String> = HashSet::new();
    let mut storage_class_macros = crate::analyze::storage_class_macro::StorageClassTable::new();
    let mut macro_operand_params: HashMap<String, crate::analyze::macro_expand::OperandParams> =
        HashMap::new();
    let mut function_macro_arms: HashMap<
        String,
        Vec<crate::analyze::macro_expand::ProjectMacroArm>,
    > = HashMap::new();
    // (file name, real path, arms) of each .c file.
    let mut c_file_macro_arms: Vec<(
        String,
        String,
        HashMap<String, Vec<crate::analyze::macro_expand::ConditionedArm>>,
    )> = Vec::new();
    let mut unused_attribute_macros: HashSet<String> = HashSet::new();
    let mut attribute_noreturn_macros: HashSet<String> = HashSet::new();
    let mut keyword_noreturn_macros: HashSet<String> = HashSet::new();
    let mut attribute_candidates: HashMap<String, HashSet<String>> = HashMap::new();
    let mut initializer_function_refs: HashSet<String> = HashSet::new();
    let mut value_position_identifiers: HashSet<String> = HashSet::new();
    let mut value_positions_by_file: HashMap<String, HashSet<String>> = HashMap::new();
    let mut included_c_files: HashSet<String> = HashSet::new();
    let mut global_constants: HashMap<String, i64> = HashMap::new();
    let mut global_constant_conflicts: HashSet<String> = HashSet::new();
    let mut closure_dependent_constants: HashSet<String> = HashSet::new();
    let mut header_statics: HashSet<String> = HashSet::new();
    let mut file_scope_writes: HashSet<String> = HashSet::new();
    let mut global_var_null_states: HashMap<String, NullState> = HashMap::new();
    let mut global_writers: HashMap<String, HashSet<String>> = HashMap::new();
    let mut callsite_args: HashMap<String, Vec<Vec<NullState>>> = HashMap::new();
    let mut callsite_field_args: HashMap<String, Vec<Vec<HashMap<String, NullState>>>> =
        HashMap::new();
    let mut callsite_pointee_args: HashMap<String, Vec<Vec<NullState>>> = HashMap::new();
    let mut callsite_int_args: CallsiteIntRanges = HashMap::new();
    let mut callsite_buf_args: HashMap<String, Vec<Vec<Option<usize>>>> = HashMap::new();
    let mut callsite_field_buf_args: HashMap<String, Vec<Vec<HashMap<String, usize>>>> =
        HashMap::new();
    let mut callsite_taint_args: HashMap<String, Vec<Vec<bool>>> = HashMap::new();
    let mut callsite_arg_origins: HashMap<String, Vec<super::arg_origin::CallSiteOrigins>> =
        HashMap::new();
    let mut callsite_distinct_objects: HashMap<String, HashSet<(usize, usize)>> = HashMap::new();
    let mut callsite_validated_args: HashMap<String, Vec<Vec<bool>>> = HashMap::new();
    let mut source_files: Vec<PathBuf> = Vec::new();
    let mut file_functions: HashMap<PathBuf, Vec<String>> = HashMap::new();
    let mut value_only_global_candidates: HashSet<String> = HashSet::new();
    let mut pointer_named_globals: HashSet<String> = HashSet::new();
    let mut file_scope_names: HashSet<String> = HashSet::new();
    let mut file_scope_macro_items: Vec<crate::analyze::macro_declarations::FileScopeMacroItem> =
        Vec::new();
    let mut volatile_globals: HashSet<String> = HashSet::new();
    let mut non_volatile_globals: HashSet<String> = HashSet::new();
    let mut array_globals: HashSet<String> = HashSet::new();
    let mut non_array_globals: HashSet<String> = HashSet::new();
    let mut pointer_globals: HashMap<String, String> = HashMap::new();
    let mut non_pointer_globals: HashSet<String> = HashSet::new();
    let mut volatile_typedefs: HashSet<String> = HashSet::new();

    // What each file's translation unit sees through its `#include`s: the
    // renames a call or a value goes through, and, for a file whose statics
    // are judged by its own names, its closure's uses of them. Answered one
    // file at a time inside the merge, from an index by name.
    let mut closure_index = ClosureIndex::new(&file_results, &ambiguous_statics);
    let included_c_paths = std::mem::take(&mut closure_index.included_c_paths);
    let scanned_header_paths = std::mem::take(&mut closure_index.scanned_header_paths);
    let mut call_renames_by_file: HashMap<String, HashMap<String, Vec<String>>> = HashMap::new();

    for (file_index, mut r) in file_results.into_iter().enumerate() {
        let closure = closure_index.facts_for(file_index, &r);
        // A call through a rename is a call to its target.
        if !closure.call_renames.is_empty() {
            let renames = &closure.call_renames;
            let masks = object_call_masks(&r.object_calls);
            let m = &masks;
            file_sites_under_rename_targets(&mut r.callsite_args, renames, m, true);
            file_sites_under_rename_targets(&mut r.callsite_field_args, renames, m, true);
            file_sites_under_rename_targets(&mut r.callsite_pointee_args, renames, m, true);
            file_sites_under_rename_targets(&mut r.callsite_int_args, renames, m, true);
            file_sites_under_rename_targets(&mut r.callsite_buf_args, renames, m, true);
            file_sites_under_rename_targets(&mut r.callsite_field_buf_args, renames, m, true);
            file_sites_under_rename_targets(&mut r.callsite_taint_args, renames, m, true);
            file_sites_under_rename_targets(&mut r.callsite_arg_origins, renames, m, true);
            // A set of argument pairs, not one entry per call.
            file_sites_under_rename_targets(&mut r.callsite_distinct_objects, renames, m, false);
            file_sites_under_rename_targets(&mut r.callsite_validated_args, renames, m, true);
            // Not `call_graph`: an extra edge there can close a cycle
            // between a call and a rename in arms no one build compiles
            // together (a dispatcher calling the portable variant, which
            // another arm renames to the dispatcher's own name), and a
            // recursion check reads the cycle.
            if let Some(path) = &r.source_path {
                call_renames_by_file.insert(
                    crate::analyze::compile_commands::real_path(path),
                    closure.call_renames.clone(),
                );
            }
        }
        known_functions.extend(r.known_functions);
        header_declared_functions.extend(r.header_declared_functions);

        if let Some(path) = &r.source_path {
            file_functions
                .entry(path.clone())
                .or_default()
                .extend(r.function_summaries.keys().cloned());
        }

        // The names this file defines `static` that some other file also
        // defines `static`: two unrelated functions sharing a spelling, so
        // neither this file's definition nor its call sites belong in a
        // table keyed by the bare name.
        let file_key: Option<String> = r
            .source_path
            .as_ref()
            .map(|p| crate::analyze::compile_commands::real_path(p));
        let scoped_names: HashSet<String> = match file_key {
            Some(_) => r
                .local_static_functions
                .iter()
                .filter(|n| ambiguous_statics.contains(*n))
                .cloned()
                .collect(),
            None => HashSet::new(),
        };

        if let (Some(key), false) = (file_key.as_ref(), scoped_names.is_empty()) {
            scoped_by_file.insert(key.clone(), scoped_names.clone());
        }
        // By the display path, which a header has too (`source_path` is a
        // `.c` file's alone): a header's `static inline` definitions are
        // what an includer may call.
        if !r.local_static_functions.is_empty() && !r.display_path.is_empty() {
            static_functions_by_file
                .entry(crate::analyze::compile_commands::real_path(Path::new(
                    &r.display_path,
                )))
                .and_modify(|names| {
                    let mut all = (**names).clone();
                    all.extend(r.local_static_functions.iter().cloned());
                    *names = Arc::new(all);
                })
                .or_insert_with(|| Arc::new(r.local_static_functions.iter().cloned().collect()));
        }

        // OR-merge taint/summary bits and free/close detection facts; first
        // definition wins for all other fields.
        //
        // Free/close facts are unioned (not "first wins") because a function
        // like hostap's os_free() has multiple platform-variant bodies
        // (os_unix.c / os_internal.c / os_none.c, ifdef-selected at build
        // time) — aurora-lint has no preprocessor, so it scans ALL of them under -d,
        // and "first wins" would let an arbitrary parallel-processing-order
        // pick of the WRONG variant (e.g. os_unix.c's debug-tracing body,
        // which frees a locally-derived pointer rather than the parameter
        // itself) silently blind every rule that consults frees_params for
        // this function name across the entire codebase — a much larger
        // regression than the false positive the union avoids.
        // The fields `merge_summary_variant` does NOT merge -- what the body
        // checks, dereferences or returns -- are governed by whichever
        // definition is folded into the other, and that used to be whichever
        // file the sorted walk reached first (4ac5710f). Between a `static`
        // definition and an externally-linked one of the same name, that pick
        // is not arbitrary: a caller in any other translation unit links the
        // external definition, and the static one is invisible to it. So an
        // external definition displaces a held static one as the base and the
        // static one is folded into it, which also stops
        // `has_internal_linkage` being claimed for a name whose real
        // definition is external -- a claim `collect_proven_nonnull_params`
        // reads as "every call site is in the scanned set" (
        // aurora_lint; raylib's SaveFileText, `static` in raudio.c and
        // external in rcore.c, is the labeled TP this lost).
        //
        // It does NOT decide a pick between two external definitions, which
        // is the build-configuration question (hostap's os_* layer, the TLS
        // and crypto backends).
        //
        // Two `static` definitions in different files are handled before
        // that, and differently: they are two unrelated functions, so neither
        // belongs in a table keyed by the bare name. Each goes to its own
        // file's table instead, where only that file's callers can reach it
        // (mbedtls' two `psa_aead_setup`, sqlite's three `SHA3Update`). A
        // name left with no project-wide entry is the sound answer for a
        // caller in neither file: it cannot legally call either definition,
        // and the rules' no-context behaviour is what "unknown callee" means
        // everywhere else.
        for (name, mut summary) in r.function_summaries {
            if !scoped_names.is_empty() {
                scope_summary_callees(&mut summary, &scoped_names, file_key.as_deref());
            }
            if scoped_names.contains(&name) {
                // Keyed by file for the length of the fold, so phase 4 below
                // aggregates this definition from its OWN file's call sites
                // rather than from every same-named static's. The key stays:
                // a consumer reads it through `ProjectContext::as_seen_from`,
                // which resolves the defining file's own spelling to it.
                function_summaries.insert(qualified_key(file_key.as_deref(), &name), summary);
                continue;
            }
            defined_bare.insert(name.clone());
            match function_summaries.get_mut(&name) {
                Some(existing) => {
                    if existing.has_internal_linkage && !summary.has_internal_linkage {
                        let displaced = std::mem::replace(existing, summary);
                        function_summary::merge_summary_variant(existing, displaced);
                    } else {
                        function_summary::merge_summary_variant(existing, summary);
                    }
                }
                None => {
                    function_summaries.insert(name, summary);
                }
            }
        }

        // The same edges again, with each end keyed the way the fold keyed
        // the definitions: a caller or callee this file scopes is this
        // file's own function. Only the reverse graph is built from these.
        // `call_graph` itself stays bare, for the reachability consumers
        // that `ambiguous_call_targets` already guards.
        for (caller, callees) in &r.call_graph {
            scoped_call_graph
                .entry(scoped_callee(
                    &scoped_names,
                    file_key.as_deref(),
                    caller.clone(),
                ))
                .or_default()
                .extend(
                    callees
                        .iter()
                        .map(|c| scoped_callee(&scoped_names, file_key.as_deref(), c.clone())),
                );
        }
        for (caller, callees) in r.call_graph {
            call_graph.entry(caller).or_default().extend(callees);
        }
        ambiguous_call_targets.extend(r.ambiguous_call_targets);
        if let Some(path) = &r.source_path {
            for name in &r.local_static_functions {
                static_defining_files
                    .entry(name.clone())
                    .or_default()
                    .insert(path.clone());
            }
        }

        macro_constants.extend(r.macro_constants);
        let file_display = r.display_path.clone();
        // As for function-like macros below: only headers are shared, a
        // header's aliases replace a .c file's, and two headers' definitions
        // of one name are alternatives.
        let from_header = is_header_path(&file_display);
        const_eval::merge_fixed_arities(&mut function_arities, r.fixed_arities);
        if !r.call_arities.is_empty() {
            alias_call_arities.insert(
                crate::analyze::compile_commands::real_path(Path::new(&file_display)),
                r.call_arities,
            );
        }
        for (name, targets) in r.macro_alias_alternatives {
            match macro_alias_from_header.get(&name) {
                None => {
                    macro_alias_from_header.insert(name.clone(), from_header);
                    macro_alias_alternatives.insert(name, targets);
                }
                Some(false) if from_header => {
                    macro_alias_from_header.insert(name.clone(), true);
                    macro_alias_alternatives.insert(name, targets);
                }
                Some(true) if from_header => {
                    const_eval::merge_macro_alias_alternatives(
                        &mut macro_alias_alternatives,
                        HashMap::from([(name, targets)]),
                    );
                }
                Some(_) => {}
            }
        }
        for (name, m) in r.function_macros {
            match function_macros.entry(name) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    function_macro_origin.insert(e.key().clone(), file_display.clone());
                    e.insert(m);
                }
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    if !e.get().same_expansion(&m) {
                        let line = r
                            .macro_definition_audit
                            .kept_lines
                            .get(e.key())
                            .copied()
                            .unwrap_or(0);
                        macro_gaps.push(crate::analyze::macro_gaps::conflicting_definition(
                            e.key(),
                            &file_display,
                            line,
                            function_macro_origin
                                .get(e.key())
                                .map(String::as_str)
                                .unwrap_or("another file"),
                        ));
                    }
                    // Only headers are shared: two .c files that each
                    // privately define a name are two programs' macros, not
                    // two builds of one. A header's definition is what every
                    // other file sees, so it replaces a .c file's; two
                    // headers' definitions are alternatives, whose parameter
                    // facts see both (the expansion keeps the first body).
                    let kept_in_header = function_macro_origin
                        .get(e.key())
                        .is_some_and(|origin| is_header_path(origin));
                    if is_header_path(&file_display) {
                        if kept_in_header {
                            e.get_mut().absorb(m);
                        } else {
                            function_macro_origin.insert(e.key().clone(), file_display.clone());
                            e.insert(m);
                        }
                    }
                }
            }
        }
        macro_gaps.extend(r.macro_definition_audit.gaps);
        crate::analyze::storage_class_macro::fold_file_storage_classes(
            &mut storage_class_macros,
            &crate::analyze::compile_commands::real_path(Path::new(&r.display_path)),
            r.storage_classes,
        );
        crate::analyze::check_macros::merge_macro_definitions(
            &mut macro_definitions,
            r.macro_definitions,
        );
        crate::analyze::check_macros::merge_macro_definitions(
            &mut pasting_macro_definitions,
            r.pasting_macro_definitions,
        );
        conditional_macro_names.extend(r.conditional_macro_names);
        config_dependent_constants.extend(r.config_dependent_constants);
        const_eval::merge_char_macro_constants(&mut char_macro_constants, r.char_macro_constants);
        for (name, indices) in r.restrict_params {
            restrict_params.entry(name).or_insert(indices);
        }
        for (name, indices) in r.const_pointee_params {
            const_pointee_params
                .entry(name)
                .or_default()
                .merge(&indices, true);
        }
        for (name, bodies) in r.string_literal_macros {
            add_distinct(string_literal_macros.entry(name).or_default(), bodies);
        }
        merge_record_tables(
            &mut struct_field_types,
            &mut struct_field_shapes,
            r.struct_field_types,
            r.struct_field_shapes,
        );
        struct_typedef_aliases.extend(r.struct_typedef_aliases);
        typedef_types.extend(r.typedef_types);
        if !r.typedef_arms.is_empty() {
            let file_arms = typedef_arms_by_file
                .entry(crate::analyze::compile_commands::real_path(Path::new(
                    &r.display_path,
                )))
                .or_default();
            merge_typedef_arms(file_arms, r.typedef_arms.clone());
        }
        merge_typedef_arms(&mut typedef_arms, r.typedef_arms);
        if !r.struct_alias_arms.is_empty() {
            merge_typedef_arms(
                struct_alias_arms_by_file
                    .entry(crate::analyze::compile_commands::real_path(Path::new(
                        &r.display_path,
                    )))
                    .or_default(),
                r.struct_alias_arms,
            );
        }
        if !r.record_layouts.is_empty() {
            merge_record_layouts(
                record_layouts_by_file
                    .entry(crate::analyze::compile_commands::real_path(Path::new(
                        &r.display_path,
                    )))
                    .or_default(),
                r.record_layouts,
            );
        }
        if !r.record_member_arms.is_empty() {
            merge_record_member_arms(
                record_member_arms_by_file
                    .entry(crate::analyze::compile_commands::real_path(Path::new(
                        &r.display_path,
                    )))
                    .or_default(),
                r.record_member_arms,
            );
        }
        if !r.array_typedefs.is_empty() {
            merge_array_typedefs(
                array_typedefs_by_file
                    .entry(crate::analyze::compile_commands::real_path(Path::new(
                        &r.display_path,
                    )))
                    .or_default(),
                r.array_typedefs,
            );
        }
        if !r.type_macros.is_empty() {
            type_macros_by_file
                .entry(crate::analyze::compile_commands::real_path(Path::new(
                    &r.display_path,
                )))
                .or_default()
                .extend(r.type_macros);
        }
        if !r.include_arms.is_empty() {
            include_arms_by_file.insert(
                crate::analyze::compile_commands::real_path(Path::new(&r.display_path)),
                r.include_arms,
            );
        }
        // A typedef in a .c file is visible only in that translation unit
        // (and one that #includes the file), which its closure decides.
        if !r.typedef_names.is_empty() {
            if !r
                .source_path
                .as_ref()
                .is_some_and(crate::files::is_c_translation_unit)
            {
                any_header_typedef_names.extend(r.typedef_names.iter().cloned());
            }
            typedef_names_by_file
                .entry(crate::analyze::compile_commands::real_path(Path::new(
                    &r.display_path,
                )))
                .or_default()
                .extend(r.typedef_names);
        }
        function_pointer_typedef_names.extend(r.function_pointer_typedef_names);
        function_typedef_names.extend(r.function_typedef_names);
        pointer_typedef_names.extend(r.pointer_typedef_names);
        packed_structs.extend(r.packed_structs);
        signal_handlers_registered_elsewhere.extend(r.signal_handlers_defined_elsewhere);
        // A `static` function defined in a .c file is that file's own: its
        // name in another file is another function, or nothing. So a .c
        // file's static noreturn helpers stay out of the project-wide set --
        // each file adds its own when it is checked -- unless another .c file
        // #includes this one, which is resolved after the loop. A static in a
        // header is visible to every file that includes it, and stays.
        let is_c_file = r
            .source_path
            .as_ref()
            .is_some_and(crate::files::is_c_translation_unit);
        if is_c_file {
            let statics = &r.local_static_functions;
            let own = r
                .noreturn_functions
                .map(|names| names.intersection(statics).cloned().collect::<HashSet<_>>());
            let shared = r
                .noreturn_functions
                .map(|names| names.difference(statics).cloned().collect::<HashSet<_>>());
            if let Some(path) = &r.source_path {
                c_file_static_noreturn
                    .push((file_name_of(&path.to_string_lossy()).to_string(), own));
            }
            noreturn_functions.extend(shared);
            returning_functions.extend(
                r.returning_functions
                    .map(|names| names.difference(statics).cloned().collect()),
            );
        } else {
            noreturn_functions.extend(r.noreturn_functions);
            returning_functions.extend(r.returning_functions);
        }
        keyword_noreturn.extend(r.keyword_noreturn);
        packed_struct_candidates.extend(r.packed_struct_candidates);
        packed_macro_names.extend(r.packed_macro_names);
        defined_macro_names.extend(r.defined_macro_names);
        undefined_macro_names.extend(r.undefined_macro_names);
        function_macro_names.extend(r.function_macro_names);
        static_macro_names.extend(r.static_macro_names);
        for (name, params) in r.macro_operand_params {
            crate::analyze::macro_expand::merge_operand_params(
                &mut macro_operand_params,
                name,
                params,
            );
        }
        // A `#define` in a .c file is live only in that translation unit,
        // so its arms stay out of the project-wide table unless another file
        // #includes the .c file, which is resolved after the loop.
        let arm_file = crate::analyze::compile_commands::real_path(Path::new(&r.display_path));
        match (is_c_file, &r.source_path) {
            (true, Some(path)) => c_file_macro_arms.push((
                file_name_of(&path.to_string_lossy()).to_string(),
                arm_file,
                r.function_macro_arms,
            )),
            (true, None) => {}
            (false, _) => crate::analyze::macro_expand::merge_function_macro_arms(
                &mut function_macro_arms,
                r.function_macro_arms,
                &arm_file,
            ),
        }
        unused_attribute_macros.extend(r.unused_attribute_macros);
        attribute_noreturn_macros.extend(r.attribute_noreturn_macros);
        keyword_noreturn_macros.extend(r.keyword_noreturn_macros);
        for (name, tokens) in r.attribute_candidates {
            // A `.c` file's `static` function is that file's own; each file
            // adds its own when it is checked.
            if is_c_file && r.local_static_functions.contains(&name) {
                continue;
            }
            attribute_candidates.entry(name).or_default().extend(tokens);
        }
        initializer_function_refs.extend(r.initializer_function_refs);
        if let Some(key) = &file_key {
            let names = value_positions_by_file.entry(key.clone()).or_default();
            names.extend(r.value_position_identifiers.iter().cloned());
            names.extend(closure.judged_statics);
        }
        value_position_identifiers.extend(r.value_position_identifiers);
        value_position_identifiers.extend(closure.new_escapes);
        included_c_files.extend(r.included_c_files);
        // One object per name: two definitions (files, or #if arms) giving
        // different values do not agree on a constant, so the name folds to
        // nothing rather than to whichever file merged last.
        for (name, value) in r.global_constants {
            match global_constants.get(&name) {
                Some(v) if *v != value => {
                    global_constant_conflicts.insert(name);
                }
                Some(_) => {}
                None => {
                    global_constants.insert(name, value);
                }
            }
        }
        file_scope_writes.extend(r.file_scope_writes);
        global_constant_conflicts.extend(r.constant_disqualified);
        closure_dependent_constants.extend(r.closure_dependent_constants);
        header_statics.extend(r.header_statics);
        // One object per name: these are the non-static pointer globals, so
        // a name defined in several files is one variable, and its states
        // are joined as converging paths would be. Keeping the last file's
        // alone let one definition's NULL hide another's allocation, or the
        // reverse. A file that only declares the global `extern` and
        // assigns it contributes nothing here.
        for (name, state) in r.global_var_null_states {
            let entry = global_var_null_states
                .entry(name)
                .or_insert(crate::analyze::null_state::NullState::Unknown);
            *entry = entry.join(state);
        }

        // A writer this file scopes is named by its (file, name) key, as a
        // caller is in `callers`: ENV03-C and the INT3x taint check read each
        // writer's summary, and from the file that reads the global a bare
        // name would not reach a static writer defined elsewhere.
        for (var, writers) in r.global_writers {
            global_writers.entry(var).or_default().extend(
                writers
                    .into_iter()
                    .map(|w| scoped_callee(&scoped_names, file_key.as_deref(), w)),
            );
        }
        for (callee, args) in r.callsite_args {
            callsite_args
                .entry(scoped_callee(&scoped_names, file_key.as_deref(), callee))
                .or_default()
                .extend(args);
        }
        for (callee, args) in r.callsite_field_args {
            callsite_field_args
                .entry(scoped_callee(&scoped_names, file_key.as_deref(), callee))
                .or_default()
                .extend(args);
        }
        for (callee, pairs) in r.callsite_distinct_objects {
            callsite_distinct_objects
                .entry(scoped_callee(&scoped_names, file_key.as_deref(), callee))
                .or_default()
                .extend(pairs);
        }
        for (callee, args) in r.callsite_pointee_args {
            callsite_pointee_args
                .entry(scoped_callee(&scoped_names, file_key.as_deref(), callee))
                .or_default()
                .extend(args);
        }
        for (callee, args) in r.callsite_int_args {
            callsite_int_args
                .entry(scoped_callee(&scoped_names, file_key.as_deref(), callee))
                .or_default()
                .extend(args);
        }
        for (callee, args) in r.callsite_buf_args {
            callsite_buf_args
                .entry(scoped_callee(&scoped_names, file_key.as_deref(), callee))
                .or_default()
                .extend(args);
        }
        for (callee, args) in r.callsite_field_buf_args {
            callsite_field_buf_args
                .entry(scoped_callee(&scoped_names, file_key.as_deref(), callee))
                .or_default()
                .extend(args);
        }
        for (callee, args) in r.callsite_taint_args {
            callsite_taint_args
                .entry(scoped_callee(&scoped_names, file_key.as_deref(), callee))
                .or_default()
                .extend(args);
        }
        // Both ends keyed as the scoped call graph keys them, so a caller
        // here is the caller `callers` names.
        for (callee, sites) in r.callsite_arg_origins {
            callsite_arg_origins
                .entry(scoped_callee(&scoped_names, file_key.as_deref(), callee))
                .or_default()
                .extend(sites.into_iter().map(|(caller, args)| {
                    (
                        scoped_callee(&scoped_names, file_key.as_deref(), caller),
                        args,
                    )
                }));
        }
        for (callee, args) in r.callsite_validated_args {
            callsite_validated_args
                .entry(scoped_callee(&scoped_names, file_key.as_deref(), callee))
                .or_default()
                .extend(args);
        }

        if let Some(path) = r.source_path {
            source_files.push(path);
        }

        value_only_global_candidates.extend(r.value_only_global_candidates);
        pointer_named_globals.extend(r.pointer_named_globals);
        file_scope_names.extend(r.file_scope_names);
        let item_file = crate::analyze::compile_commands::real_path(Path::new(&r.display_path));
        file_scope_macro_items.extend(r.file_scope_macro_items.into_iter().map(|mut item| {
            item.file = item_file.clone();
            item
        }));
        volatile_globals.extend(r.volatile_globals);
        non_volatile_globals.extend(r.non_volatile_globals);
        array_globals.extend(r.array_globals);
        non_array_globals.extend(r.non_array_globals);
        non_pointer_globals.extend(r.non_pointer_globals);
        crate::analyze::side_effects::merge_pointer_globals(
            &mut pointer_globals,
            &mut non_pointer_globals,
            r.pointer_globals,
        );
        volatile_typedefs.extend(r.volatile_typedefs);
    }

    // A `static` function has internal linkage: it cannot be called from a
    // different translation unit, so two files defining a same-named static
    // are two unrelated functions, not the same node. Unioning their callee
    // sets under one bare-name key (the loop above) fabricates cross-file
    // call edges that don't exist -- e.g. curl's docs/examples/ each define
    // their own `static void timer_cb(...)` (surfaced when a call-graph
    // migration found more of these collisions than the
    // old hand-rolled walk did). Mark any name defined `static` in more
    // than one file ambiguous, so consumers (MSC04-C's cycle DFS,
    // concurrency reachability) stop trusting edges *into* it -- the same
    // treatment an earlier fix already gives callback/field-dispatch ambiguity.
    //
    // Marking is the whole fix; the merged entry itself stays. Deleting it
    // (`call_graph.remove(name)`) also erased the colliding name's outgoing
    // edges, and those are exactly what every reverse-graph consumer reads
    // to answer "who calls me": ENV33-C, ENV03-C and STR02-C invert
    // `call_graph` and suppress a system()/popen() call only when they can
    // prove every transitive caller taint-free, so a callee whose only
    // caller was a colliding static suddenly had *no* known callers and
    // went from suppressed to flagged. Absence is not "no callers" to those
    // rules, it is "unknown callers", which they must treat as unsafe. An
    // over-approximate caller set is the safe error here (more functions to
    // prove clean); a missing one is not. The fabricated edges the union
    // does introduce cannot hurt the DFS consumers, because the ambiguous
    // marking already stops them reaching the node -- and MSC04-C, which
    // seeds its DFS at the function under check, overrides the merged entry
    // with callees collected from that file's own body.
    for (name, files) in &static_defining_files {
        if files.len() > 1 {
            ambiguous_call_targets.insert(name.clone());
        }
    }

    // A name only qualifies project-wide if it was never seen with a
    // pointer/array declarator anywhere -- a plain declaration in one file
    // and a pointer one in another would mean two unrelated things sharing
    // a name (e.g. a `static` local elsewhere), not the same global.
    let value_only_globals: HashSet<String> = value_only_global_candidates
        .difference(&pointer_named_globals)
        .cloned()
        .collect();

    // Phase 4: post-processing passes (require fully-merged data, stay sequential)

    // `has_internal_linkage` says every caller is in this translation unit,
    // which is what lets `callsite_param_proven_nonnull` read the collected
    // call sites as the complete set. That holds only while every call is
    // spelled `f(...)`. A static function whose address is also stored
    // somewhere is called through the pointer by code that never names it, so
    // its collected sites are a subset and a proof drawn from them is not one.
    // Withdrawn here, once, before any aggregation reads it -- the propagation
    // loop re-aggregates and clears the proof set each pass, but never this
    // flag.
    //
    // Over the WHOLE scanned set rather than the defining file alone. A static
    // function's address can only be taken in its own translation unit, so the
    // defining file looks like the exact answer -- except that a `static
    // inline` lives in a header and is referenced from the `.c` files that
    // include it, which puts the definition and the reference in different
    // files. Both scopes were measured across the twelve pinned corpora: the
    // wider one withdraws a few more proofs (hostap 56 against 39 of 3373) and
    // changes not one finding either way, so it is taken for the gap it closes
    // at no measured cost.
    //
    // It must not pool two same-named statics in different `.c` files,
    // though: once every caller-set proof goes through this flag, one file
    // taking the address of its own `goodG2BSink` withdrew the proof from
    // every other file's -- Juliet defines a static of that name in hundreds
    // of files, and its function-pointer variants take the address of theirs.
    // A static defined in a `.c` file is visible only to its own translation
    // unit, so a file-qualified one is judged by its own file's references,
    // unless some file `#include`s that `.c` file. A header's static and a
    // bare-keyed one keep the pooled set.
    // A declared closed program closes every external function's caller set
    // too (`closed_program`), before the address-escape half withdraws it
    // from the ones whose address is taken.
    // A macro some scanned file sets by a directive is not a build flag: a
    // definition under `#ifdef USE_SHIM` is not shown left out of any build
    // when a config header defines `USE_SHIM`.
    for summary in function_summaries.values_mut() {
        for definition in &mut summary.definitions {
            definition.exclusions.retain(|(name, _)| {
                !defined_macro_names.contains(name) && !undefined_macro_names.contains(name)
            });
        }
    }
    if crate::settings::closure::declared() {
        function_summary::close_declared_caller_sets(&mut function_summaries);
    }
    mark_address_taken_scoped(
        &mut function_summaries,
        &value_position_identifiers,
        &value_positions_by_file,
        &included_c_files,
    );

    aggregate_callsite_null_states(
        &callsite_args,
        &mut function_summaries,
        &header_declared_functions,
    );

    aggregate_callsite_field_null_states(&callsite_field_args, &mut function_summaries);

    for (callee, pairs) in callsite_distinct_objects {
        if let Some(summary) = function_summaries.get_mut(&callee) {
            summary.distinct_object_param_pairs.extend(pairs);
        }
    }

    aggregate_callsite_pointee_null_states(&callsite_pointee_args, &mut function_summaries);

    aggregate_callsite_int_args(
        &callsite_int_args,
        &mut function_summaries,
        &header_declared_functions,
    );

    aggregate_callsite_buf_args(
        &callsite_buf_args,
        &mut function_summaries,
        &header_declared_functions,
    );

    aggregate_callsite_field_buffer_sizes(
        &callsite_field_buf_args,
        &mut function_summaries,
        &header_declared_functions,
    );

    aggregate_callsite_taint_args(
        &callsite_taint_args,
        &mut function_summaries,
        &header_declared_functions,
    );
    aggregate_callsite_validated_args(&callsite_validated_args, &mut function_summaries);
    {
        // The call graph inverted WITHOUT `invert_call_graph`'s pooling of
        // same-named statics under the bare name: each definition's own
        // callers, so a caller missing from the origin record is a real gap.
        let mut exact_callers: HashMap<String, HashSet<String>> = HashMap::new();
        for (caller, callees) in &scoped_call_graph {
            for callee in callees {
                exact_callers
                    .entry(callee.clone())
                    .or_default()
                    .insert(caller.clone());
            }
        }
        super::arg_origin::aggregate(
            &callsite_arg_origins,
            &exact_callers,
            &mut function_summaries,
        );
    }
    function_summary::propagate_transitive_param_taint(
        &mut function_summaries,
        &header_declared_functions,
    );
    // Before the call-site null states, whose caller dataflow reads what an
    // out-parameter holds after the call.
    function_summary::apply_macro_jumps_to_out_param_facts(
        &mut function_summaries,
        &function_macros,
    );
    function_summary::propagate_may_leave_null(&mut function_summaries);
    function_summary::propagate_iso_format_params(&mut function_summaries);
    // Before the call-site null states too, which read what a callee returns.
    function_summary::propagate_nonnull_returns(&mut function_summaries, &function_macros);
    let mut parser = CParser::new()?;
    propagate_param_null_states(
        &source_files,
        &mut parser,
        &mut function_summaries,
        &mut callsite_args,
        &header_declared_functions,
        &scoped_by_file,
    );
    propagate_param_buffer_sizes(
        &source_files,
        &file_functions,
        &mut parser,
        &mut function_summaries,
        &header_declared_functions,
        &scoped_by_file,
    );

    function_summary::propagate_transitive_modifies(&mut function_summaries);
    function_summary::propagate_forwards_to_indirect_call(&mut function_summaries);
    // An alias the project defines more than one way is not settled: it
    // resolves to itself, and a consumer it accuses through asks the
    // alternatives (`const_eval::resolve_macro_alias_where`).
    let macro_aliases = const_eval::settled_aliases(&macro_alias_alternatives);
    let free_aliases = aliases_for_frees(&macro_aliases, &macro_alias_alternatives);
    function_summary::propagate_transitive_frees(&mut function_summaries, &free_aliases);
    function_summary::propagate_transitive_stores(&mut function_summaries, &macro_aliases);
    function_summary::propagate_returns_allocation(&mut function_summaries);
    function_summary::propagate_returned_value_escapes(&mut function_summaries, &macro_aliases);
    function_summary::resolve_field_free_edges(&mut function_summaries, &free_aliases);
    function_summary::resolve_reallocating(
        &mut function_summaries,
        &free_aliases,
        &function_macros,
    );
    function_summary::propagate_transitive_frees_param_fields(&mut function_summaries);
    function_summary::propagate_transitive_frees_param_pointees(&mut function_summaries);
    function_summary::propagate_transitive_closes(&mut function_summaries);
    function_summary::propagate_transitive_clears(&mut function_summaries, &macro_aliases);
    function_summary::propagate_transitive_credential_facts(
        &mut function_summaries,
        &macro_aliases,
    );
    function_summary::propagate_return_taint(&mut function_summaries);
    // Through the free passes' aliases: a definition forwarding to an alias
    // whose every configuration frees must be credited as the union was.
    function_summary::settle_definition_facts(&mut function_summaries, &free_aliases);

    // CON03-C/CON07-C reachability gate: needs the fully merged,
    // cross-file `function_macros` table to resolve macro-forwarded
    // thread-spawn calls (e.g. mosquitto's COMPAT_pthread_create ->
    // pthread_create — see docs/design/con03-con07-isr-thread-reachability.md),
    // so root collection re-parses each file here rather than running during
    // the per-file Phase 2 pass, same reason propagate_param_null_states
    // above does.
    let concurrency_reachable = compute_concurrency_reachable(
        &source_files,
        &mut parser,
        &function_macros,
        &call_graph,
        &ambiguous_call_targets,
        &function_summaries,
    );

    // Resolve trailing-macro packed-struct candidates against the
    // project-wide macro-name set now that every file has been scanned —
    // the struct definition and the macro's #define commonly live in
    // different headers.
    for (struct_name, macro_name) in packed_struct_candidates {
        if packed_macro_names.contains(&macro_name) {
            packed_structs.insert(struct_name);
        }
    }

    // A function registered in a dispatch-table initializer (an earlier fix's
    // pattern: `{ ..., pw_mysql_check, ... }` / `.check = pw_mysql_check`)
    // is treated as reachable only through that indirect call when it is
    // never also invoked by a direct `identifier(...)` call anywhere in the
    // project. Direct calls are tracked as call_graph edges (by name), so a
    // single reverse-index pass over the callee sets tells them apart from
    // a function that's both registered *and* called directly elsewhere
    // (which keeps the normal API00-C validation path, since its contract
    // isn't purely established at registration).
    let directly_called: HashSet<&str> = call_graph
        .values()
        .flat_map(|callees| callees.iter().map(|s| s.as_str()))
        .collect();
    let dispatch_table_callbacks: HashSet<String> = initializer_function_refs
        .into_iter()
        .filter(|name| known_functions.contains(name) && !directly_called.contains(name.as_str()))
        .collect();

    // Phase 5: drop the bare-name shell of any ambiguous static no file
    // defines externally -- nothing outside the defining files can legally
    // call one, so an entry under the bare name would answer a question no
    // caller may ask. The file-scoped definitions stay under their
    // qualified keys, which only a scoped view or a scoped caller edge
    // resolves to.
    for name in &ambiguous_statics {
        if !defined_bare.contains(name) {
            function_summaries.remove(name);
        }
    }

    if let Some(reporter) = progress {
        reporter.report_prescan_complete(known_functions.len());
    }

    // Built from the scoped edges, unlike `call_graph`: a callers walk that
    // climbs from a sink to a `static` caller in another file must be able
    // to read THAT definition's summary, and a bare name no longer finds
    // it. Absence is "unknown callers" to ENV33-C, ENV03-C, STR02-C and the
    // INT3x parameter arm, which then flag -- the same failure the
    // ambiguity comment above records for a deleted edge.
    let callers = invert_call_graph(&scoped_call_graph);
    let scoped_names_by_file: HashMap<String, Arc<HashSet<String>>> = scoped_by_file
        .into_iter()
        .map(|(file, names)| (file, Arc::new(names)))
        .collect();

    // A .c file another .c file #includes is compiled as part of its
    // includer, so its static noreturn helpers are visible there.
    //
    // The abort-check-macro table is project-wide and keyed by macro name,
    // and no rule rebuilds it per file, so it keeps every .c file's own
    // static noreturn names too: a file-local `REQUIRE(x)` whose failure
    // path calls that file's `static void die(...)` is still a guard.
    // A name is noreturn only if no file defines it with a body that can
    // come back: a terminating definition in one file and a returning one in
    // another are two builds, and the one that returns keeps the paths.
    // A keyword declaration is the project's own statement that the
    // function never returns; a definition elsewhere does not overrule it.
    noreturn_functions.remove_all(
        &returning_functions.map(|names| names.difference(&keyword_noreturn).cloned().collect()),
    );

    for (file_name, arm_file, arms) in c_file_macro_arms {
        if included_c_files.contains(&file_name) {
            crate::analyze::macro_expand::merge_function_macro_arms(
                &mut function_macro_arms,
                arms,
                &arm_file,
            );
        }
    }
    let mut abort_check_noreturn = noreturn_functions.clone();
    for (file_name, names) in c_file_static_noreturn {
        if included_c_files.contains(&file_name) {
            noreturn_functions.extend(names.clone());
        }
        abort_check_noreturn.extend(names);
    }

    // A non-static global is a constant only if no scanned file writes it
    // (ADR-0011: proof in the scanned source) and every definition agrees
    // on its value.
    // A header's static is compiled into each includer, which may write
    // its copy: one written anywhere is no constant for any of them.
    macro_constants
        .retain(|key, _| !names_a_written_static(key, &header_statics, &file_scope_writes));
    global_constants.retain(|name, _| {
        !global_constant_conflicts.contains(name) && !file_scope_writes.contains(name)
    });

    let attribute_noreturn_functions = crate::analyze::noreturn::attribute_noreturn_declared_in(
        &attribute_candidates,
        &attribute_noreturn_macros,
    );
    let keyword_noreturn_functions = crate::analyze::noreturn::keyword_noreturn_declared_in(
        &attribute_candidates,
        &keyword_noreturn_macros,
    );

    crate::analyze::storage_class_macro::retain_storage_classes(&mut storage_class_macros);
    let abort_check_macros = abort_check_noreturn.map(|names| {
        Arc::new(crate::analyze::check_macros::abort_check_macros(
            &macro_definitions,
            names,
        ))
    });

    // A registering file's unresolved name counts once some scanned file
    // defines a function by it (what `RegisteredHandlers::collect_in` asks
    // of the project, deferred to here).
    signal_handlers_registered_elsewhere.retain(|name| known_functions.contains(name));

    let mut context = ProjectContext {
        prescan_failures,
        // Set by the caller, which knows the scope.
        settings: Default::default(),
        built_under: Default::default(),
        memory_declarations: crate::settings::memory::declared().clone(),
        side_effects: Default::default(),
        global_object_names: Arc::new(file_scope_names),
        volatile_globals: Arc::new(volatile_globals),
        non_volatile_globals: Arc::new(non_volatile_globals),
        array_globals: Arc::new(array_globals),
        non_array_globals: Arc::new(non_array_globals),
        pointer_globals: Arc::new(pointer_globals),
        non_pointer_globals: Arc::new(non_pointer_globals),
        volatile_typedefs: Arc::new(volatile_typedefs),
        known_functions: Arc::new(known_functions),
        header_declared_functions: Arc::new(header_declared_functions),
        scanned_header_paths: Arc::new(scanned_header_paths),
        function_summaries: function_summaries.into(),
        scoped_names_by_file: Arc::new(scoped_names_by_file),
        static_functions_by_file: Arc::new(static_functions_by_file),
        call_graph: Arc::new(call_graph),
        callers: Arc::new(callers),
        ambiguous_call_targets: Arc::new(ambiguous_call_targets),
        macro_constants: Arc::new(macro_constants),
        macro_aliases: Arc::new(macro_aliases),
        macro_alias_alternatives: Arc::new(macro_alias_alternatives),
        call_renames_by_file: Arc::new(call_renames_by_file),
        function_arities: Arc::new(function_arities),
        alias_call_arities: Arc::new(alias_call_arities),
        include_report: Arc::new(Default::default()),
        outside_macro_origins: Arc::new(Default::default()),
        function_macros: Arc::new(function_macros),
        macro_definitions: Arc::new(macro_definitions),
        pasting_macro_definitions: Arc::new(pasting_macro_definitions),
        // Filled by `resolve_includes`: every file scanned here is the project's.
        macros_defined_outside_project: Arc::default(),
        conditional_macro_names: Arc::new(conditional_macro_names),
        config_dependent_constants: Arc::new(config_dependent_constants),
        char_macro_constants: Arc::new(char_macro_constants),
        abort_check_macros,
        struct_field_types: Arc::new(struct_field_types),
        struct_field_shapes: Arc::new(struct_field_shapes),
        struct_typedef_aliases: Arc::new(struct_typedef_aliases),
        typedef_types: Arc::new(typedef_types),
        typedef_arms: Arc::new(typedef_arms),
        record_member_arms_by_file: Arc::new(record_member_arms_by_file),
        record_layouts_by_file: Arc::new(record_layouts_by_file),
        struct_alias_arms_by_file: Arc::new(struct_alias_arms_by_file),
        typedef_arms_by_file: Arc::new(typedef_arms_by_file),
        array_typedefs_by_file: Arc::new(array_typedefs_by_file),
        type_macros_by_file: Arc::new(type_macros_by_file),
        include_arms_by_file: Arc::new(include_arms_by_file),
        function_pointer_typedef_names: Arc::new(function_pointer_typedef_names),
        function_typedef_names: Arc::new(function_typedef_names),
        pointer_typedef_names: Arc::new(pointer_typedef_names),
        typedef_names_by_file: Arc::new(typedef_names_by_file),
        any_header_typedef_names: Arc::new(any_header_typedef_names),
        packed_structs: Arc::new(packed_structs),
        signal_handlers_registered_elsewhere: Arc::new(signal_handlers_registered_elsewhere),
        noreturn_functions: noreturn_functions.map(|names| Arc::new(names.clone())),
        abort_check_noreturn_functions: abort_check_noreturn.map(|names| Arc::new(names.clone())),
        defined_macro_names: Arc::new(defined_macro_names),
        undefined_macro_names: Arc::new(undefined_macro_names),
        function_macro_names: Arc::new(function_macro_names),
        static_macro_names: Arc::new(static_macro_names),
        storage_class_macros: Arc::new(storage_class_macros),
        macro_operand_params: Arc::new(macro_operand_params),
        function_macro_arms: Arc::new(function_macro_arms),
        include_edges: Arc::new(HashMap::new()),
        outside_configuration: None,
        include_edges_beyond_search_path: Arc::new(HashMap::new()),
        included_c_paths: Arc::new(included_c_paths),
        include_graph_partial: false,
        unused_attribute_macros: Arc::new(unused_attribute_macros),
        attribute_noreturn_macros: Arc::new(attribute_noreturn_macros),
        attribute_noreturn_functions: Arc::new(attribute_noreturn_functions),
        keyword_noreturn_macros: Arc::new(keyword_noreturn_macros),
        keyword_noreturn_functions: Arc::new(keyword_noreturn_functions),
        global_constants: Arc::new(global_constants),
        closure_dependent_constants: Arc::new(closure_dependent_constants),
        global_var_null_states: Arc::new(global_var_null_states),
        global_writers: Arc::new(global_writers),
        dispatch_table_callbacks,
        // Populated later by `resolve_includes`, which is the pass that
        // actually walks `#include` directives against the `-I` search path.
        unresolved_project_headers: HashSet::new(),
        macro_gaps,
        restrict_params,
        const_pointee_params: Arc::new(const_pointee_params),
        string_literal_macros: Arc::new(string_literal_macros),
        concurrency_reachable: Arc::new(concurrency_reachable),
        value_only_globals: Arc::new(value_only_globals),
        file_scope_macro_items: Arc::new(file_scope_macro_items),
        macro_declared_objects: Default::default(),
        macro_declared_typedef_names: Default::default(),
    };
    crate::analyze::macro_declarations::declare_macro_objects(&mut context);
    Ok(context)
}

/// `callee -> {callers}` for every edge in `call_graph`, whose ends are keyed
/// as the fold keys definitions.
///
/// A caller keeps its key: a scoped static caller is named by its (file,
/// name) key, which is what lets a walk read that definition's summary and
/// climb on to ITS callers from any file. A scoped callee is filed under its
/// key AND under the bare name. The bare entry is the union over every
/// same-named static, as it was before statics were scoped, and it is what
/// a rule asking about the function it is checking reads. For "is every
/// caller clean", an over-approximate caller set is the safe error; a
/// narrower one withdraws findings, which a scoping change should not do on
/// its own.
fn invert_call_graph(
    call_graph: &HashMap<String, HashSet<String>>,
) -> HashMap<String, HashSet<String>> {
    let mut callers: HashMap<String, HashSet<String>> = HashMap::new();
    for (caller, callees) in call_graph {
        for callee in callees {
            callers
                .entry(callee.clone())
                .or_default()
                .insert(caller.clone());
            if let Some((_, bare)) = callee.split_once('\0') {
                callers
                    .entry(bare.to_string())
                    .or_default()
                    .insert(caller.clone());
            }
        }
    }
    callers
}

/// Forward-reachability set from every concurrency root (an ISR handler, a
/// thread-spawn entry point, or a `signal()`-registered handler — see
/// `concurrency_roots`) over `call_graph`, with edges into
/// `ambiguous_call_targets` stripped first: a callee resolved only by
/// coincidental name-matching through a struct field or a
/// parameter-shadowed identifier must not be chased (same reasoning as
/// an earlier fix's MSC04-C fix, applied here to a reachability walk instead of a
/// cycle-detection DFS). Includes the roots themselves. Empty when no root
/// is found anywhere in the scanned project (e.g. a single-threaded
/// codebase with no `pthread_create`/ISR/`signal()` anywhere) — see
/// `docs/design/con03-con07-isr-thread-reachability.md`.
///
/// Every function whose caller set is open is a root as well
/// (`concurrency_roots::open_caller_set_roots`): code outside the scanned
/// source calls it, from whatever thread it likes, so "nothing in the tree
/// reaches it from a thread root" proves nothing about it (ADR-0011).
fn compute_concurrency_reachable(
    source_files: &[PathBuf],
    parser: &mut CParser,
    function_macros: &HashMap<String, crate::analyze::macro_expand::FunctionMacro>,
    call_graph: &HashMap<String, HashSet<String>>,
    ambiguous_call_targets: &HashSet<String>,
    function_summaries: &HashMap<String, FunctionSummary>,
) -> HashSet<String> {
    let mut roots: HashSet<String> =
        crate::analyze::concurrency_roots::open_caller_set_roots(function_summaries.iter());
    // A root is a name, so a second path to one file adds none.
    let mut seen: HashSet<String> = HashSet::new();
    for file_path in source_files {
        if !seen.insert(crate::analyze::compile_commands::real_path(file_path)) {
            continue;
        }
        if let Ok((tree, source)) = parser.parse_file(&file_path.to_string_lossy()) {
            crate::analyze::concurrency_roots::collect_concurrency_roots(
                &tree.root_node(),
                &source,
                function_macros,
                &mut roots,
            );
        }
    }

    crate::analyze::concurrency_roots::reachable_from_roots(
        &roots,
        call_graph,
        ambiguous_call_targets,
    )
}

/// Every `.h` file under `parent_dir`, for a single-file target's prescan.
///
/// A lone `.c` file almost never stands without the headers beside it, so a
/// no-`-d` scan of one file prescans those headers alongside the file itself
/// (via [`prescan_files`]). Populating `header_declared_functions` is what
/// lets DCL15-C and DCL19-C tell intentionally-public API from internal
/// helpers; the rest of the header context (typedefs, macros, struct fields)
/// comes along on the same pipeline a `-d` prescan uses, so the two can never
/// drift. A header that can only be C++ is dropped later by `process_file`
/// .
pub fn sibling_headers(parent_dir: &str) -> Vec<PathBuf> {
    WalkDir::new(parent_dir)
        .sort_by_file_name()
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| crate::files::is_c_header(e.path()))
        .map(|e| e.path().to_path_buf())
        .collect()
}

/// Collect function declarations (prototypes) from a header file.
/// These represent public API functions with intentional external linkage.
fn collect_header_declarations(node: &Node, source: &str, names: &mut HashSet<String>) {
    for child in node.child_nodes() {
        match child.kind() {
            "declaration"
                // Only collect non-static function prototypes
                if !has_static_specifier(&child, source) => {
                    if let Some(name) = extract_function_name_from_declaration(&child, source) {
                        names.insert(name);
                    }
                }
            // An `ERROR` node here is not a dead end. Recovery keeps
            // real `declaration` nodes inside it -- raylib's
            // `rgestures.h` holds ten prototypes under a
            // `linkage_specification` nested in one -- and this walk
            // stopped at the `ERROR` and never saw them, so every
            // prototype in the file read as undeclared. Read the loose
            // specifier-run declarations back out, then recurse for the
            // structured ones.
            "ERROR" => {
                for decl in ast_utils::error_declarations(&child, source) {
                    names.insert(decl.name);
                }
                collect_header_declarations(&child, source, names);
            }
            kind if kind.starts_with("preproc_")
                || kind == "linkage_specification"
                || kind == "declaration_list" =>
            {
                collect_header_declarations(&child, source, names);
            }
            _ => {}
        }
    }
}

/// The key a definition or call site scoped to one file is folded under, so
/// phase 4 aggregates it from that file alone. It is the key the finished
/// context keeps it under too ([`crate::analyze::context::qualified_key`]).
fn qualified_key(file: Option<&str>, name: &str) -> String {
    crate::analyze::context::qualified_key(file.unwrap_or(""), name)
}

/// How one file's scoped names are addressed during the fold and the phase 4
/// passes: the file's canonical path, plus the names it defines `static` that
/// another file also does. `None` for the great majority of files, which
/// scope nothing and pay nothing.
type FileScope<'a> = Option<(&'a str, &'a HashSet<String>)>;

/// The key a name resolves to when read from inside `scope`'s file: that
/// file's own definition when the name is one it scopes, the bare name
/// otherwise. This is the whole of the (file, name) key -- every stage of the
/// prescan that resolves a callee or an enclosing function by name has to go
/// through it, or it silently re-pools the definitions the fold separated
/// (an earlier fix: the propagation passes re-parse every file and re-derive call
/// sites, which is how a half-threaded key loses a caller and callee that sit
/// in the same file).
fn scoped_name(scope: FileScope<'_>, name: &str) -> String {
    match scope {
        Some((file, names)) if names.contains(name) => qualified_key(Some(file), name),
        _ => name.to_string(),
    }
}

/// The key a call site's callee is folded under: this file's own, when this
/// file defines that name `static` and some other file does too.
fn scoped_callee(scoped: &HashSet<String>, file: Option<&str>, callee: String) -> String {
    if scoped.contains(&callee) {
        qualified_key(file, &callee)
    } else {
        callee
    }
}

/// The alias map the free passes resolve callees through: every settled
/// alias, plus an alias the project defines more than one way whose every
/// definition frees the same argument -- `free`, or a declared deallocator
/// (`const_eval::with_agreeing_alias_targets`). mbedtls's `mbedtls_free` is
/// `free` in one configuration and `MBEDTLS_PLATFORM_FREE_MACRO` in the
/// other; declared, the second frees its argument too, so a wrapper calling
/// `mbedtls_free(buf)` frees `buf` in every build. A settled free is one
/// every build performs, which is what an accusing consumer needs as well.
fn aliases_for_frees(
    settled: &HashMap<String, String>,
    alternatives: &HashMap<String, Vec<String>>,
) -> HashMap<String, String> {
    let mut aliases = settled.clone();
    const_eval::with_agreeing_alias_targets(
        &mut aliases,
        alternatives,
        crate::utility::cert_c::call_roles::frees_argument,
    );
    aliases
}

/// Key the callees a summary names the way the fold keys their definitions,
/// so the phase 4 passes that follow a summary's own edges to another
/// summary -- the passthrough chains, each definition's own forwards, the
/// returned-callee and field-free edge resolutions -- reach this file's
/// scoped static rather than a bare
/// entry the fold never made. Without it, a static wrapper forwarding to a
/// static sink that another file also defines (Juliet's `badSink` ->
/// `badVaSink`, in every file of a CWE directory) has an edge to nothing,
/// and whatever the chain carries -- taint, frees, stores -- stops there.
fn scope_summary_callees(
    summary: &mut FunctionSummary,
    scoped: &HashSet<String>,
    file: Option<&str>,
) {
    let key = |callee: &mut String| {
        if scoped.contains(callee.as_str()) {
            *callee = qualified_key(file, callee);
        }
    };
    for edges in summary
        .param_passthroughs
        .values_mut()
        .chain(summary.unconditional_param_passthroughs.values_mut())
        .chain(summary.modifies_params_pending.values_mut())
    {
        for (callee, _) in edges.iter_mut() {
            key(callee);
        }
    }
    for callee in summary.realloc_candidates.iter_mut() {
        key(callee);
    }
    for edges in summary.field_free_edges.values_mut() {
        for (_, callee, _) in edges.iter_mut() {
            key(callee);
        }
    }
    for def in summary.definitions.iter_mut() {
        for callee in def.forward_callees_mut() {
            key(callee);
        }
    }
    for clause in summary.lock_param_obligations.values_mut().flatten() {
        for (callee, _) in clause.iter_mut() {
            key(callee);
        }
    }
    for clause in summary.returns_locked_obligations.iter_mut() {
        for (callee, _) in clause.iter_mut() {
            key(callee);
        }
    }
    for callee in summary.protects_process_obligations.iter_mut().flatten() {
        key(callee);
    }
    for set in [
        &mut summary.returned_callees,
        &mut summary.returns_from_callees,
    ] {
        *set = std::mem::take(set)
            .into_iter()
            .map(|c| scoped_callee(scoped, file, c))
            .collect();
    }
    summary.returned_value_passthroughs = std::mem::take(&mut summary.returned_value_passthroughs)
        .into_iter()
        .map(|(c, i)| (scoped_callee(scoped, file, c), i))
        .collect();
    summary.effects.calls = std::mem::take(&mut summary.effects.calls)
        .into_iter()
        .map(|mut call| {
            for name in call
                .callee
                .iter_mut()
                .chain(call.arg_functions.iter_mut().flatten())
            {
                key(name);
            }
            call
        })
        .collect();
}

/// Check if a declaration node has a `static` storage class specifier.
fn has_static_specifier(node: &Node, source: &str) -> bool {
    for child in node.child_nodes() {
        if child.kind() == "storage_class_specifier" {
            if let Ok(text) = child.utf8_text(source.as_bytes()) {
                if text == "static" {
                    return true;
                }
            }
        }
    }
    false
}

/// Collect the names of every `static`-qualified function *definition* in
/// this file (not prototypes) -- used at cross-file merge time to detect the
/// same bare name defined as two unrelated internal-linkage functions in
/// different files.
pub(crate) fn collect_static_function_names(
    node: &Node,
    source: &str,
    names: &mut HashSet<String>,
) {
    for child in node.child_nodes() {
        if child.kind() == "function_definition" {
            if has_static_specifier(&child, source) {
                if let Some(name) = extract_function_name_from_declarator(&child, source) {
                    names.insert(name);
                }
            }
        } else {
            collect_static_function_names(&child, source, names);
        }
    }
}

/// Extract function names from `function_definition` and `declaration` nodes.
///
/// Recurses into all child nodes — not just `preproc_*` blocks — because
/// tree-sitter may misparse files with complex macros (e.g., sqlite's
/// `sqliteInt.h`), burying function definitions inside `ERROR` or
/// `compound_statement` nodes at the top level. Even inside error recovery,
/// tree-sitter correctly identifies `function_definition` nodes.
fn collect_function_names(node: &Node, source: &str, names: &mut HashSet<String>) {
    for child in node.child_nodes() {
        match child.kind() {
            "function_definition" => {
                if let Some(name) = extract_function_name_from_declarator(&child, source) {
                    names.insert(name);
                }
            }
            "declaration" => {
                // Only collect if it contains a function_declarator (i.e. a prototype)
                if let Some(name) = extract_function_name_from_declaration(&child, source) {
                    names.insert(name);
                }
            }
            "preproc_function_def" => {
                // Collect function-like macro names so DCL07-C/DCL31-C
                // don't flag macro invocations as undeclared functions.
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = name_node
                        .utf8_text(source.as_bytes())
                        .unwrap_or("")
                        .to_string();
                    if !name.is_empty() {
                        names.insert(name);
                    }
                }
                collect_function_names(&child, source, names);
            }
            "ERROR" => {
                // An `ERROR` node can *be* a declaration tree-sitter could
                // not finish -- a prototype with a trailing `__THROW`, or a
                // definition whose declarator is split by an `#if`. Read the
                // name back out before recursing, since the subtree holds no
                // `declaration`/`function_definition` node to find.
                for decl in ast_utils::error_declarations(&child, source) {
                    names.insert(decl.name);
                }
                collect_function_names(&child, source, names);
            }
            _ => {
                // Recurse into all other nodes (preproc_*, linkage_specification,
                // compound_statement, etc.) to find buried definitions.
                collect_function_names(&child, source, names);
            }
        }
    }
}

/// Unwrap `cast_expression` (and `parenthesized_expression`) layers to reach
/// the underlying identifier, if any. A dispatch table registered through a
/// function-pointer-typed cast — `(WPADBusMethodHandler)
/// wpas_dbus_handler_create_interface` (hostap's dbus method table) — parses
/// as `cast_expression` wrapping the identifier, not a bare `identifier`;
/// without unwrapping, every such registration is invisible to
/// `dispatch_table_callbacks` and API00-C keeps validating the callback as
/// if it were a normal, externally-reachable function.
fn unwrap_to_identifier(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node;
    loop {
        match current.kind() {
            "identifier" => return Some(current),
            "cast_expression" => current = current.child_by_field_name("value")?,
            "parenthesized_expression" => current = current.named_child(0)?,
            _ => return None,
        }
    }
}

/// Set `address_taken` on every summary with a closed caller set (internal
/// linkage, or closed by declaration: [`function_summary::close_declared_caller_sets`])
/// whose name `value_position_identifiers` (from
/// [`collect_value_position_identifiers`]) mentions as a value, so [`FunctionSummary::caller_set_is_closed`] stops
/// treating its collected call sites as all of them. A key qualified by its
/// defining file is matched on its bare name.
pub(crate) fn mark_address_taken(
    summaries: &mut HashMap<String, FunctionSummary>,
    value_position_identifiers: &HashSet<String>,
) {
    mark_address_taken_scoped(
        summaries,
        value_position_identifiers,
        &HashMap::new(),
        &HashSet::new(),
    );
}

/// [`mark_address_taken`], with a file-qualified static defined in a `.c`
/// file judged only by the value-position names of its own file
/// (`by_file`, keyed like the qualified keys). A `.c` file named in
/// `included_c_files` -- `#include`d by some other file -- and any other key
/// fall back to the pooled `value_position_identifiers`.
pub(crate) fn mark_address_taken_scoped(
    summaries: &mut HashMap<String, FunctionSummary>,
    value_position_identifiers: &HashSet<String>,
    by_file: &HashMap<String, HashSet<String>>,
    included_c_files: &HashSet<String>,
) {
    for (key, summary) in summaries.iter_mut() {
        // Only a closed caller set has anything to withdraw: a `static`
        // function's, or, in a declared closed program, an external one's.
        // Such a function has a bare key, and any file may take its address,
        // so it is judged by the pooled names.
        if !summary.has_internal_linkage && !summary.caller_set_closed_by_declaration {
            continue;
        }
        let (file, bare) = match key.split_once('\0') {
            Some((file, name)) => (Some(file), name),
            None => (None, key.as_str()),
        };
        let own_file_only = file.and_then(|f| {
            (crate::files::is_c_translation_unit(f) && !included_c_files.contains(file_name_of(f)))
                .then(|| by_file.get(f))
                .flatten()
        });
        let names = own_file_only.unwrap_or(value_position_identifiers);
        if names.contains(bare) {
            summary.address_taken = true;
        }
    }
}

/// `path` with `.` dropped and each `..` taking back the segment before it,
/// `/`-separated: a lexical form two spellings of one file share.
fn lexical_path(path: &Path) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut rooted = false;
    for c in path.components() {
        match c {
            std::path::Component::RootDir => rooted = true,
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if out.pop().is_none() && !rooted {
                    out.push("..".to_string());
                }
            }
            other => out.push(other.as_os_str().to_string_lossy().into_owned()),
        }
    }
    let joined = out.join("/");
    if rooted {
        format!("/{joined}")
    } else {
        joined
    }
}

/// For each of `files` (paths, in order), the indices of the other scanned
/// files its live `#include` spellings (`includes`) name directly. The
/// prescan runs before includes are resolved against the search paths, so
/// a spelling resolves among the scanned files alone: against the
/// includer's directory when that names one, else to every scanned file
/// whose path ends with the spelling (`.` and `..` segments dropped), as
/// [`IncludeClosure`](super::context::IncludeClosure) reads an unresolved
/// one. A spelling that matches several files reaches them all, which only
/// widens what the closure sees.
fn scanned_include_edges(files: &[Option<&Path>], includes: &[&[String]]) -> Vec<Vec<usize>> {
    let lexical: Vec<Option<String>> = files.iter().map(|p| p.map(lexical_path)).collect();
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, path) in lexical.iter().enumerate() {
        if let Some(path) = path {
            by_name.entry(file_name_of(path)).or_default().push(i);
        }
    }
    (0..files.len())
        .map(|i| {
            let Some(from) = files[i] else {
                return Vec::new();
            };
            let mut out: Vec<usize> = Vec::new();
            for spelling in includes[i] {
                let tail = spelling
                    .split(['/', '\\'])
                    .filter(|segment| !matches!(*segment, "" | "." | ".."))
                    .collect::<Vec<_>>()
                    .join("/");
                let Some(candidates) = by_name.get(file_name_of(&tail)) else {
                    continue;
                };
                let beside = from.parent().map(|dir| lexical_path(&dir.join(spelling)));
                let exact: Vec<usize> = candidates
                    .iter()
                    .copied()
                    .filter(|&k| beside.is_some() && lexical[k] == beside)
                    .collect();
                let reached = if exact.is_empty() {
                    candidates
                        .iter()
                        .copied()
                        .filter(|&k| {
                            lexical[k].as_deref().is_some_and(|p| {
                                p == tail
                                    || p.strip_suffix(tail.as_str())
                                        .is_some_and(|dir| dir.ends_with('/'))
                            })
                        })
                        .collect()
                } else {
                    exact
                };
                out.extend(reached.into_iter().filter(|&k| k != i));
            }
            out.sort_unstable();
            out.dedup();
            out
        })
        .collect()
}

/// The scanned files the translation unit of file `i` reaches through
/// `edges` ([`scanned_include_edges`]), transitively, `i` itself first.
/// `mark` is a stamp per file, reused across calls so that each costs the
/// closure's size and not the project's: on return the closure's files hold
/// `stamp`, and a caller tests membership by comparing.
fn walk_include_closure(
    edges: &[Vec<usize>],
    i: usize,
    mark: &mut [u32],
    stamp: u32,
    out: &mut Vec<usize>,
) {
    out.clear();
    mark[i] = stamp;
    out.push(i);
    let mut next = 0;
    while next < out.len() {
        let k = out[next];
        next += 1;
        for &j in &edges[k] {
            if mark[j] != stamp {
                mark[j] = stamp;
                out.push(j);
            }
        }
    }
}

/// [`scanned_include_edges`] closed transitively, each file's closure
/// without itself, sorted.
#[cfg(test)]
fn scanned_include_closures(files: &[Option<&Path>], includes: &[&[String]]) -> Vec<Vec<usize>> {
    let edges = scanned_include_edges(files, includes);
    let mut mark = vec![0u32; files.len()];
    let mut out = Vec::new();
    (0..files.len())
        .map(|i| {
            walk_include_closure(&edges, i, &mut mark, i as u32 + 1, &mut out);
            let mut closure = out[1..].to_vec();
            closure.sort_unstable();
            closure
        })
        .collect()
}

/// What the merge reads of every scanned file to answer, for one file at a
/// time, what its include closure adds ([`ClosureIndex::facts_for`]),
/// taken from the per-file results before the merge consumes them. Each
/// table is indexed by name, so a file's answer costs the names it uses
/// and the size of its closure, not every rename its headers define.
///
/// What a closure contributes depends only on which of its files hold a
/// rename, an `#undef` or a value use of a rename's name (`relevant`), so
/// files whose closures agree on those share one [`ClosureMemo`]: an
/// umbrella header every file includes is walked once, not once per file.
/// Only function names are kept as targets, so a rename cycle or a chain
/// of renames through macro names holds nothing per file.
struct ClosureIndex {
    /// [`scanned_include_edges`].
    edges: Vec<Vec<usize>>,
    /// Each rename's name -> `(defining file, target)`.
    renames: HashMap<String, Vec<(usize, String)>>,
    /// Each name some file leaves `#undef`'d -> those files.
    undefs: HashMap<String, Vec<usize>>,
    /// Per file, the names it uses as values that some file renames: where
    /// a rename's target can escape through a use in another file.
    valued_renames: Vec<Vec<String>>,
    /// Per file, whether it holds a rename, an `#undef` or one of
    /// `valued_renames`: the files a closure's facts depend on.
    relevant: Vec<bool>,
    /// Every function name some scanned file defines or declares: the only
    /// targets a call site or an escape is kept for.
    functions: HashSet<String>,
    /// Each static judged by its own file's names
    /// ([`mark_address_taken_scoped`]) -> the files that use it as a value.
    judged_statics_valued: HashMap<String, Vec<usize>>,
    /// The statics judged by their own file's names.
    judged_statics: HashSet<String>,
    /// The real path of every scanned `.c` file another scanned file's live
    /// `#include` reaches ([`ProjectContext::included_c_paths`]).
    included_c_paths: HashSet<String>,
    /// The real path of every scanned file that is not a `.c` file
    /// ([`ProjectContext::scanned_header_paths`]).
    scanned_header_paths: HashSet<String>,
    /// One [`ClosureMemo`] per distinct set of relevant closure files, by
    /// [`closure_key`]; sets that share a key, by a coincidence a crafted
    /// tree can force, each keep their own.
    memo: HashMap<(usize, u64, u64), Vec<ClosureMemo>>,
    /// The per-file stamps [`walk_include_closure`] marks, and the closure
    /// it last walked.
    mark: Vec<u32>,
    closure: Vec<usize>,
}

/// What a set of relevant closure files ([`ClosureIndex`]) yields, shared by
/// every file whose closure has that set.
#[derive(Default)]
struct ClosureMemo {
    /// The relevant closure files the memo is for, checked on every hit: a
    /// [`closure_key`] names the set, this proves it.
    files: Vec<u32>,
    /// The judged statics an escape through the closure's renames reaches.
    escaping_statics: HashSet<String>,
    /// Each name a file has called through the closure's renames -> the
    /// functions the call reaches, filled as files ask, for a walk whose
    /// answer is the same for every file with this set: one that meets no
    /// `#undef`, which the calling file's own renames can override.
    calls: HashMap<String, Vec<String>>,
}

/// What one scanned file's include closure adds to its own facts
/// ([`ClosureIndex::facts_for`]).
#[derive(Default)]
struct ClosureFacts {
    /// The functions a call the file makes reaches through renames,
    /// `name -> targets`, for only the names it calls: its own renames and
    /// its closure's, followed transitively, less a link the translation
    /// unit leaves `#undef`'d or a called name the file declares as an
    /// object in a function that calls it.
    call_renames: HashMap<String, Vec<String>>,
    /// Functions that escape through a rename whose name is a value
    /// somewhere the translation unit sees, reported the first time a
    /// closure's facts are computed: they go into the project-wide set
    /// once, not once per file.
    new_escapes: Vec<String>,
    /// The file's own statics judged by its own names that escape through
    /// its closure's renames, or that another file of its closure uses as a
    /// value.
    judged_statics: Vec<String>,
}

impl ClosureIndex {
    /// The index over `results`. `judged_statics` are the names a file's
    /// static is judged by its own translation unit's values for.
    fn new(results: &[FilePrescanResult], judged_statics: &HashSet<String>) -> Self {
        // `display_path` is every file's own path; `source_path` only a `.c`
        // file's. An empty one is a file that contributed nothing.
        let files: Vec<Option<&Path>> = results
            .iter()
            .map(|r| (!r.display_path.is_empty()).then(|| Path::new(r.display_path.as_str())))
            .collect();
        let includes: Vec<&[String]> = results.iter().map(|r| r.live_includes.as_slice()).collect();
        let edges = scanned_include_edges(&files, &includes);
        let scanned_header_paths: HashSet<String> = files
            .iter()
            .flatten()
            .filter(|p| !crate::files::is_c_translation_unit(p))
            .map(|p| crate::analyze::compile_commands::real_path(p))
            .collect();
        let included_c_paths: HashSet<String> = edges
            .iter()
            .flatten()
            .filter_map(|&k| files[k])
            .filter(|p| crate::files::is_c_translation_unit(p))
            .map(crate::analyze::compile_commands::real_path)
            .collect();
        let mut renames: HashMap<String, Vec<(usize, String)>> = HashMap::new();
        let mut undefs: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, r) in results.iter().enumerate() {
            for (name, target) in &r.define_renames {
                renames
                    .entry(name.clone())
                    .or_default()
                    .push((i, target.clone()));
            }
            for name in &r.rename_undefs {
                undefs.entry(name.clone()).or_default().push(i);
            }
        }
        let functions: HashSet<String> = if renames.is_empty() {
            HashSet::new()
        } else {
            results
                .iter()
                .flat_map(|r| r.known_functions.iter().cloned())
                .collect()
        };
        let mut judged_statics_valued: HashMap<String, Vec<usize>> = HashMap::new();
        let valued_renames: Vec<Vec<String>> = results
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let mut out = Vec::new();
                for name in &r.value_position_identifiers {
                    if renames.contains_key(name) {
                        out.push(name.clone());
                    }
                    if judged_statics.contains(name) {
                        judged_statics_valued
                            .entry(name.clone())
                            .or_default()
                            .push(i);
                    }
                }
                out
            })
            .collect();
        let relevant = results
            .iter()
            .zip(&valued_renames)
            .map(|(r, valued)| {
                !r.define_renames.is_empty() || !r.rename_undefs.is_empty() || !valued.is_empty()
            })
            .collect();
        Self {
            mark: vec![0; results.len()],
            closure: Vec::new(),
            memo: HashMap::new(),
            judged_statics: judged_statics.clone(),
            edges,
            renames,
            undefs,
            valued_renames,
            relevant,
            functions,
            judged_statics_valued,
            included_c_paths,
            scanned_header_paths,
        }
    }

    /// [`ClosureFacts`] for file `i`, whose result is `r`. Call it once per
    /// file, with `i` in order.
    fn facts_for(&mut self, i: usize, r: &FilePrescanResult) -> ClosureFacts {
        let stamp = i as u32 + 1;
        walk_include_closure(&self.edges, i, &mut self.mark, stamp, &mut self.closure);
        let mut facts = ClosureFacts::default();

        if self.closure.len() > 1 {
            for name in &r.local_static_functions {
                if self
                    .judged_statics_valued
                    .get(name)
                    .is_some_and(|files| files.iter().any(|&k| k != i && self.mark[k] == stamp))
                {
                    facts.judged_statics.push(name.clone());
                }
            }
        }
        if self.renames.is_empty() {
            return facts;
        }

        let key = closure_key(self.closure.iter().copied().filter(|&k| self.relevant[k]));
        if key.0 == 0 {
            return facts;
        }
        let mut bucket = self.memo.remove(&key).unwrap_or_default();
        let known = bucket
            .iter()
            .position(|m| {
                m.files.len() == key.0 && m.files.iter().all(|&k| self.mark[k as usize] == stamp)
            })
            .map(|at| bucket.swap_remove(at));
        let view = ClosureView {
            index: self,
            file: i,
            stamp,
            own_renames: &r.define_renames,
        };
        let mut memo = match known {
            Some(memo) => memo,
            None => {
                let (escapes, mut memo) = view.escapes();
                facts.new_escapes = escapes;
                memo.files = self
                    .closure
                    .iter()
                    .filter(|&&k| self.relevant[k])
                    .map(|&k| k as u32)
                    .collect();
                memo
            }
        };
        for name in r.callsite_names() {
            if facts.call_renames.contains_key(name)
                || !self.renames.contains_key(name)
                || only_object_calls(&r.object_calls, name)
            {
                continue;
            }
            let targets = match memo.calls.get(name) {
                Some(targets) => targets.clone(),
                None => {
                    let (targets, file_dependent) = view.call_targets(name);
                    if !file_dependent {
                        memo.calls.insert(name.clone(), targets.clone());
                    }
                    targets
                }
            };
            if !targets.is_empty() {
                facts.call_renames.insert(name.clone(), targets);
            }
        }
        for name in &r.local_static_functions {
            if memo.escaping_statics.contains(name) && !facts.judged_statics.contains(name) {
                facts.judged_statics.push(name.clone());
            }
        }
        bucket.push(memo);
        self.memo.insert(key, bucket);
        facts
    }
}

/// A fixed-size name for a set of file indices, whatever order they come
/// in: the count and two sums of independently mixed indices. Two sets get
/// the same key only by a 128-bit coincidence, and a closure of thousands
/// of headers costs its walk, not a sorted copy of its indices per file.
fn closure_key(files: impl Iterator<Item = usize>) -> (usize, u64, u64) {
    fn mix(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    let (mut count, mut a, mut b) = (0usize, 0u64, 0u64);
    for k in files {
        let k = k as u64;
        count += 1;
        a = a.wrapping_add(mix(k.wrapping_add(0x9e37_79b9_7f4a_7c15)));
        b = b.wrapping_add(mix(k ^ 0xd6e8_feb8_6659_fd93).rotate_left(17));
    }
    (count, a, b)
}

/// How many rename links [`ClosureView::call_targets`] reads for one call.
/// A rename written to be called goes through a link or two; the bound is
/// for a generated cycle or chain, which every calling file would otherwise
/// walk to its end.
const MAX_RENAME_LINKS: usize = 64;

/// [`ClosureIndex`] as one file's closure sees it: a file holds the current
/// `stamp` exactly when the closure reaches it.
struct ClosureView<'a> {
    index: &'a ClosureIndex,
    /// The file the closure is of.
    file: usize,
    stamp: u32,
    /// The file's own renames: a name it defines itself is not undone by
    /// another file's `#undef`.
    own_renames: &'a [(String, String)],
}

impl<'a> ClosureView<'a> {
    fn seen(&self, k: usize) -> bool {
        self.index.mark[k] == self.stamp
    }

    /// The targets of `name`'s renames the closure holds.
    fn targets_of(&self, name: &str) -> impl Iterator<Item = &'a str> + '_ {
        self.index
            .renames
            .get(name)
            .into_iter()
            .flatten()
            .filter(|(k, _)| self.seen(*k))
            .map(|(_, target)| target.as_str())
    }

    /// Whether a call spelled `name` is not through a rename here: the
    /// file leaves it `#undef`'d, or another file of the closure does and
    /// the file does not define it itself.
    fn undefined(&self, name: &str) -> bool {
        let Some(files) = self.index.undefs.get(name) else {
            return false;
        };
        files.contains(&self.file)
            || files.iter().any(|&k| self.seen(k))
                && !self.own_renames.iter().any(|(n, _)| n == name)
    }

    /// The functions a call spelled `name` reaches through the closure's
    /// renames, link by link, each once: a cycle ends, and a link the
    /// closure leaves `#undef`'d is called as written. At most
    /// [`MAX_RENAME_LINKS`] links are read, so a call through a long cycle
    /// or chain costs a bounded walk in each file that makes one; past
    /// that, the call reaches only what the links read so far name.
    ///
    /// Also says whether the answer depends on the calling file and not
    /// only on the closure: the walk met a name some closure file leaves
    /// `#undef`'d, which the file's own renames decide.
    fn call_targets(&self, name: &str) -> (Vec<String>, bool) {
        let mut out: Vec<String> = Vec::new();
        let mut done: HashSet<&str> = HashSet::from([name]);
        let mut stack: Vec<&str> = vec![name];
        let mut file_dependent = false;
        // The called name, then one pop per link followed.
        let mut read = 0;
        while let Some(link) = stack.pop() {
            read += 1;
            if read > MAX_RENAME_LINKS + 1 {
                break;
            }
            if link != name && self.index.functions.contains(link) && !out.iter().any(|t| t == link)
            {
                out.push(link.to_string());
            }
            file_dependent |= self.index.undefs.contains_key(link);
            if self.undefined(link) {
                continue;
            }
            for target in self.targets_of(link) {
                if done.insert(target) {
                    stack.push(target);
                }
            }
        }
        (out, file_dependent)
    }

    /// The functions that escape because a rename's name is a value
    /// somewhere the closure holds, chains followed link by link, and the
    /// memo that keeps the judged statics among them.
    fn escapes(&self) -> (Vec<String>, ClosureMemo) {
        let mut done: HashSet<&str> = HashSet::new();
        let mut stack: Vec<&str> = self
            .index
            .closure
            .iter()
            .flat_map(|&k| self.index.valued_renames[k].iter().map(String::as_str))
            .collect();
        let mut escapes: Vec<String> = Vec::new();
        let mut memo = ClosureMemo::default();
        while let Some(name) = stack.pop() {
            if !done.insert(name) {
                continue;
            }
            for target in self.targets_of(name) {
                if self.index.functions.contains(target) {
                    escapes.push(target.to_string());
                    if self.index.judged_statics.contains(target) {
                        memo.escaping_statics.insert(target.to_string());
                    }
                }
                if !done.contains(target) {
                    stack.push(target);
                }
            }
        }
        escapes.sort_unstable();
        escapes.dedup();
        (escapes, memo)
    }
}

/// Every name `name` renames to, through `renames` (`name -> targets`),
/// transitively; not `name` itself.
fn rename_targets(renames: &HashMap<String, Vec<String>>, name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut done: HashSet<&str> = HashSet::from([name]);
    let mut stack: Vec<&str> = vec![name];
    while let Some(n) = stack.pop() {
        for t in renames.get(n).into_iter().flatten() {
            if done.insert(t) {
                out.push(t.clone());
                stack.push(t);
            }
        }
    }
    out
}

/// File each call site in `sites` (callee -> sites) that names a rename
/// under every target the rename reaches too ([`rename_targets`]): a call
/// `write_all(4, 0)` after `#define write_all write_some` calls
/// `write_some`. The rename's own key stays, so a name that is a function
/// in some other configuration keeps its sites. The call graph is left as
/// written: there an extra edge can close a cycle across arms no one build
/// compiles together.
///
/// A target's caller set grows by the calls through the rename, but it is
/// only as complete as the calls the tables hold: a header's calls are not
/// collected, so a static with no other recorded caller goes from none,
/// which bounds nothing, to the calls through the rename, which bound it
/// (a header template calling it through another rename is still missed).
/// A rename is read as in force for every call of its name the file makes:
/// a call written before the `#define` reaches the target too, and a
/// function-like wrapper (`#define g(x) f(x)`) is not a rename at all. A
/// name the translation unit `#undef`s, or the file declares as an object
/// (`int (*g)(int)`), is not followed ([`FileRenames`]).
///
/// Known limit: the phase-4 passes that re-derive call sites from the
/// source (`propagate_param_null_states`, `propagate_param_buffer_sizes`
/// and the others keyed by `scoped_by_file`) do not read renames, so a call
/// through one is still missing from what they collect.
///
/// `object_calls` ([`object_call_masks`]) flags, per call of a name in
/// source order, the calls through an object of that name: those are left
/// out. A table whose sites of the name are not one per call in order (a
/// set, or a collector that skipped some) cannot be lined up with the
/// flags, so `ordered` false, or a count that differs, files none of that
/// name's sites under the targets.
pub(crate) fn file_sites_under_rename_targets<C>(
    sites: &mut HashMap<String, C>,
    renames: &HashMap<String, Vec<String>>,
    object_calls: &HashMap<String, Vec<bool>>,
    ordered: bool,
) where
    C: Clone + Default + IntoIterator + Extend<<C as IntoIterator>::Item>,
{
    if renames.is_empty() {
        return;
    }
    let moved: Vec<(String, C)> = renames
        .keys()
        .filter_map(|name| {
            let calls = sites.get(name)?;
            let Some(flags) = object_calls.get(name) else {
                return Some((name.clone(), calls.clone()));
            };
            let all: Vec<_> = calls.clone().into_iter().collect();
            if !ordered || all.len() != flags.len() {
                return None;
            }
            let mut kept = C::default();
            kept.extend(
                all.into_iter()
                    .zip(flags)
                    .filter(|(_, &object)| !object)
                    .map(|(site, _)| site),
            );
            Some((name.clone(), kept))
        })
        .collect();
    for (name, calls) in moved {
        for target in rename_targets(renames, &name) {
            sites.entry(target).or_default().extend(calls.clone());
        }
    }
}

/// The functions each of the `called` names reaches through renames,
/// `name -> targets`, by `own` (a file's renames) and `seen` (the renames
/// the file's translation unit sees, [`ProjectContext::call_renames_by_file`]):
/// only names `is_function` accepts are kept as targets, and each call
/// reads at most [`MAX_RENAME_LINKS`] links, as the prescan's walk
/// ([`ClosureView::call_targets`]) does, so a cycle or chain of renames in
/// one file costs a bounded walk per called name.
pub(crate) fn renames_reached<'a>(
    called: impl Iterator<Item = &'a String>,
    own: &[(String, String)],
    seen: Option<&HashMap<String, Vec<String>>>,
    is_function: impl Fn(&str) -> bool,
) -> HashMap<String, Vec<String>> {
    let mut by_name: HashMap<&str, Vec<&str>> = HashMap::new();
    for (name, target) in own {
        by_name
            .entry(name.as_str())
            .or_default()
            .push(target.as_str());
    }
    let targets_of = |name: &str| -> Vec<&str> {
        let mut out: Vec<&str> = by_name.get(name).cloned().unwrap_or_default();
        out.extend(
            seen.and_then(|p| p.get(name))
                .into_iter()
                .flatten()
                .map(String::as_str),
        );
        out
    };
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for name in called {
        if out.contains_key(name)
            || (!by_name.contains_key(name.as_str()) && seen.is_none_or(|p| !p.contains_key(name)))
        {
            continue;
        }
        let mut targets: Vec<String> = Vec::new();
        let mut done: HashSet<&str> = HashSet::from([name.as_str()]);
        let mut stack: Vec<&str> = vec![name.as_str()];
        // The called name, then one pop per link followed.
        let mut read = 0;
        while let Some(link) = stack.pop() {
            read += 1;
            if read > MAX_RENAME_LINKS + 1 {
                break;
            }
            if link != name && is_function(link) && !targets.iter().any(|t| t == link) {
                targets.push(link.to_string());
            }
            for target in targets_of(link) {
                if done.insert(target) {
                    stack.push(target);
                }
            }
        }
        if !targets.is_empty() {
            out.insert(name.clone(), targets);
        }
    }
    out
}

/// Whether `path` names a header, whose definitions every file that
/// includes it sees.
fn is_header_path(path: &str) -> bool {
    crate::files::is_any_header(path)
}

/// The last path component of `path`, `/` or `\\` separated.
fn file_name_of(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Collect every bare identifier that appears as a value inside an
/// `initializer_list` (aggregate initializer) anywhere in the tree — the
/// dispatch-table registration idiom, e.g.
/// `{ "mysql", pw_mysql_parse, pw_mysql_check, pw_mysql_exit }`, a
/// designated `.check = pw_mysql_check`, or the same shape through a
/// function-pointer cast (`(WPADBusMethodHandler)
/// wpas_dbus_handler_create_interface`). A function's address
/// decays implicitly from its bare name, so no `&` is needed for this to be
/// a function-pointer registration.
///
/// This over-collects (a plain identifier constant sitting in a struct
/// literal isn't necessarily a function), which is fine: the caller
/// intersects the result against `known_functions` before treating a name
/// as a registered callback.
/// Every identifier this file uses as a VALUE -- i.e. every one that is
/// neither the target of a direct `identifier(...)` call nor the name being
/// declared in a declarator.
///
/// Intersected project-wide with `known_functions`, this is the set of
/// functions whose address is taken somewhere: `&handler`,
/// `static ops_t ops = {.cb = handler}`, `aeCreateFileEvent(..., handler, ...)`,
/// `void (*f)(int *) = handler`. The intersection is done at the merge, not
/// here, because a `static inline` defined in a header is referenced from the
/// `.c` files that include it, and neither file alone sees both halves.
///
/// Collecting every value-position identifier rather than enumerating the
/// contexts that can take an address is the deliberate choice: a missed
/// context would leave a static callee looking as though every call site had
/// been seen, which is the unsound direction. A cast, a ternary, a comparison
/// or an array element read all pass a function pointer along just as well as
/// `&f` does, and the surplus names cost nothing -- only a name that is also a
/// function's is ever looked up.
///
/// A `#define`'s replacement list is read too
/// ([`collect_define_value_identifiers`]): tree-sitter keeps it as one
/// token, so without that a static stored only through a macro
/// (`#define IOMETHODS(...) { ..., unixWrite, ... }`) would look as though
/// its address never escaped.
pub(crate) fn collect_value_position_identifiers(
    node: &Node,
    source: &str,
    out: &mut HashSet<String>,
) {
    collect_value_position_identifiers_under(node, node.parent(), source, out, None);
    let renames = collect_define_value_identifiers(node, source, out);
    resolve_value_renames(&renames, out, |_| false);
}

/// What [`collect_value_positions_and_renames`] reads of a file besides
/// its values: its renames, and what keeps a call from going through one.
#[derive(Default)]
pub(crate) struct FileRenames {
    /// The file's live object-like renames, `(name, target)`
    /// (`#define getpwuid vms_getpwuid`).
    pub(crate) renames: Vec<(String, String)>,
    /// The names whose last live `#define` or `#undef` in the file is an
    /// `#undef` ([`left_undefined`]): a call after it is not through a
    /// rename. A call is not placed against the directives, so every call
    /// of the name is read as written.
    pub(crate) undefs: Vec<String>,
    /// Each name the file calls at least once as an object, a variable or
    /// a parameter (`int (*g)(int)`) declared in the calling function or at
    /// file scope, with one flag per call of the name in source order, set
    /// for a call through the object ([`ObjectScan::object_calls`]). Such a
    /// call is through the object, which a rename of the name, if any is in
    /// force there, renames too, so it is no call to the rename's target.
    pub(crate) object_calls: Vec<(String, Vec<bool>)>,
}

impl FileRenames {
    /// The renames a call this file makes goes through by the file alone:
    /// those whose name it neither leaves `#undef`'d nor calls as an
    /// object.
    pub(crate) fn call_renames(&self) -> Vec<(String, String)> {
        self.renames
            .iter()
            .filter(|(name, _)| {
                !self.undefs.contains(name) && !only_object_calls(&self.object_calls, name)
            })
            .cloned()
            .collect()
    }
}

/// Whether every call of `name` that `object_calls`
/// ([`FileRenames::object_calls`]) records is through an object.
fn only_object_calls(object_calls: &[(String, Vec<bool>)], name: &str) -> bool {
    object_calls
        .iter()
        .any(|(n, calls)| n == name && calls.iter().all(|&object| object))
}

/// The per-call object flags of the names in `object_calls`
/// ([`FileRenames::object_calls`]) that some calls reach not through an
/// object: what [`file_sites_under_rename_targets`] leaves out.
pub(crate) fn object_call_masks(
    object_calls: &[(String, Vec<bool>)],
) -> HashMap<String, Vec<bool>> {
    object_calls
        .iter()
        .filter(|(_, calls)| calls.iter().any(|&object| !object))
        .cloned()
        .collect()
}

/// [`collect_value_position_identifiers`], returning the file's renames
/// (`#define getpwuid vms_getpwuid`, `(name, target)`) as well, with what
/// keeps a call from going through one ([`FileRenames`]), so a rename
/// another file uses, or a use of a rename another file defines, can be
/// resolved across an include closure ([`ClosureIndex`]).
pub(crate) fn collect_value_positions_and_renames(
    node: &Node,
    source: &str,
    out: &mut HashSet<String>,
) -> FileRenames {
    let mut scan = ObjectScan::default();
    collect_value_position_identifiers_under(node, node.parent(), source, out, Some(&mut scan));
    let renames = collect_define_value_identifiers(node, source, out);
    resolve_value_renames(&renames, out, |_| false);
    FileRenames {
        undefs: left_undefined(source),
        object_calls: scan.object_calls(),
        renames,
    }
}

/// What the value walk ([`collect_value_position_identifiers_under`])
/// records for [`FileRenames::object_calls`]: each object declared and
/// each direct callee in the order the walk meets it, with the function it
/// is in (by a number per definition, `None` at file scope).
#[derive(Default)]
struct ObjectScan<'s> {
    objects: HashSet<(&'s str, Option<usize>)>,
    calls: Vec<(&'s str, Option<usize>)>,
    scope: Option<usize>,
    next_scope: usize,
    /// The parameter list of the function definition the walk is in, whose
    /// parameters are that function's objects; any other parameter list (a
    /// prototype's, or one inside a parameter's own type) gets a scope of
    /// its own, which no call is in.
    definition_parameters: Option<usize>,
}

impl ObjectScan<'_> {
    /// [`FileRenames::object_calls`]: for each name called at least once
    /// where it is declared as an object (in the calling function, or at
    /// file scope), whether each of its calls is, in source order. The
    /// call-site collectors walk the functions in the same order, so the
    /// flags line up with a table's sites of the name.
    fn object_calls(&self) -> Vec<(String, Vec<bool>)> {
        let mut by_name: HashMap<&str, Vec<bool>> = HashMap::new();
        for &(name, scope) in &self.calls {
            let object = self.objects.contains(&(name, None))
                || scope.is_some() && self.objects.contains(&(name, scope));
            by_name.entry(name).or_default().push(object);
        }
        let mut out: Vec<(String, Vec<bool>)> = by_name
            .into_iter()
            .filter(|(_, calls)| calls.iter().any(|&object| object))
            .map(|(name, calls)| (name.to_string(), calls))
            .collect();
        out.sort_unstable();
        out
    }
}

/// The names whose last `#define` or `#undef` line in `source`, outside an
/// arm the file proves is never compiled, is an `#undef`, once each, by the
/// lines' text: `#define g f` / `#undef g` / `#define g f` leaves `g` a
/// rename. A directive inside a comment counts too, which only keeps a call
/// from going through a rename.
fn left_undefined(source: &str) -> Vec<String> {
    if !source.contains("undef") {
        return Vec::new();
    }
    let dead = crate::analyze::init_state::file_proven_dead_lines(source);
    let mut last: HashMap<String, bool> = HashMap::new();
    for (k, line) in source.lines().enumerate() {
        let Some(rest) = line.trim_start().strip_prefix('#') else {
            continue;
        };
        let rest = rest.trim_start();
        let (undef, rest) = if let Some(rest) = rest.strip_prefix("undef") {
            (true, rest)
        } else if let Some(rest) = rest.strip_prefix("define") {
            (false, rest)
        } else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let number = k + 1;
        if dead.iter().any(|&(s, e)| number >= s && number <= e) {
            continue;
        }
        let name: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            last.insert(name, undef);
        }
    }
    let mut out: Vec<String> = last
        .into_iter()
        .filter(|(_, undef)| *undef)
        .map(|(name, _)| name)
        .collect();
    out.sort_unstable();
    out
}

/// Add to `out` the target of each rename in `renames` whose own name is a
/// value: in `out`, or where `valued_elsewhere` says (another file's values,
/// read without copying them). A rename chain (`A` -> `B` -> `f`) resolves
/// one link per round.
pub(crate) fn resolve_value_renames(
    renames: &[(String, String)],
    out: &mut HashSet<String>,
    valued_elsewhere: impl Fn(&str) -> bool,
) {
    loop {
        let before = out.len();
        for (name, target) in renames {
            if !out.contains(target) && (out.contains(name) || valued_elsewhere(name)) {
                out.insert(target.clone());
            }
        }
        if out.len() == before {
            break;
        }
    }
}

/// Every identifier a `#define` under `node` uses as a value in its
/// replacement list: not a parameter of the macro, not stringized or pasted
/// (`#x` is a string, `a ## b` names neither `a` nor `b`), and not followed
/// by `(`, which makes it the callee of a direct call, as
/// [`is_direct_call_target`] reads one in code. A name followed by one of
/// the macro's parameters is a callee too (`#define TRACE(x) trace_low x`,
/// used as `TRACE(("%d", n))`): the argument brings the parentheses. An
/// object-like macro whose list is one identifier is a rename
/// (`#define getpwuid vms_getpwuid`), so what its uses do decides: the
/// target escapes only once the macro's own name is a value, here or in
/// another replacement list. A replacement list has no
/// scope to resolve a name in, so this is by name, which errs toward an
/// escaped address, the sound direction. A `#define` in an arm the file
/// proves is never compiled (`#if 0`, ADR-0010 D2) is skipped: it stores
/// nothing in any build. Returns the renames, which the caller resolves.
fn collect_define_value_identifiers(
    node: &Node,
    source: &str,
    out: &mut HashSet<String>,
) -> Vec<(String, String)> {
    let defines = crate::utility::cert_c::pp_tokens::define_directives(node, source);
    if defines.is_empty() {
        return Vec::new();
    }
    let dead = crate::analyze::init_state::file_proven_dead_lines(source);
    let mut renames: Vec<(String, String)> = Vec::new();
    let (mut line, mut at) = (1, 0);
    for (range, define) in defines {
        line += source.as_bytes()[at..range.start]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        at = range.start;
        if dead.iter().any(|&(s, e)| line >= s && line <= e) {
            continue;
        }
        let params = define.params.as_deref().unwrap_or(&[]);
        let is_param = |text: &str| {
            text == "__VA_ARGS__" || params.iter().any(|p| p.trim_end_matches("...") == text)
        };
        let tokens = define.tokens();
        if let [only] = tokens.as_slice() {
            if define.params.is_none()
                && only.kind == crate::utility::cert_c::pp_tokens::PpKind::Identifier
            {
                renames.push((define.name.to_string(), only.text.to_string()));
                continue;
            }
        }
        for (k, t) in tokens.iter().enumerate() {
            if t.kind != crate::utility::cert_c::pp_tokens::PpKind::Identifier
                || t.stringized
                || t.pasted
                || is_param(&t.text)
                || tokens
                    .get(k + 1)
                    .is_some_and(|next| next.is("(") || (!next.pasted && is_param(&next.text)))
            {
                continue;
            }
            out.insert(t.text.to_string());
        }
    }
    renames
}

/// [`collect_value_position_identifiers`] with `node`'s parent in hand. The
/// walk passes each child its parent rather than asking `Node::parent()`,
/// which costs the node's depth, of every identifier: on an `else if` ladder
/// that made the prescan quadratic in the ladder's length.
///
/// `scan`, when given, records each object's declarator name
/// ([`is_object_declarator_name`]) and each direct callee, with the
/// function definition it is in ([`ObjectScan`]).
fn collect_value_position_identifiers_under<'s>(
    node: &Node,
    parent: Option<Node>,
    source: &'s str,
    out: &mut HashSet<String>,
    mut scan: Option<&mut ObjectScan<'s>>,
) {
    if node.kind() == "identifier" {
        let call = is_direct_call_target(node, parent);
        if !call && !is_declarator_name(node, parent) {
            if let Ok(name) = node.utf8_text(source.as_bytes()) {
                out.insert(name.to_string());
            }
        }
        if let Some(scan) = scan.as_deref_mut() {
            if let Ok(name) = node.utf8_text(source.as_bytes()) {
                if call {
                    scan.calls.push((name, scan.scope));
                } else if is_object_declarator_name(node, parent) {
                    scan.objects.insert((name, scan.scope));
                }
            }
        }
    }

    if node.kind() == "parameter_declaration" {
        if let (Some(scan), Some(name)) = (scan.as_deref_mut(), parenthesized_parameter_name(node))
        {
            if let Ok(name) = name.utf8_text(source.as_bytes()) {
                scan.objects.insert((name, scan.scope));
            }
        }
    }

    let outer = match scan.as_deref_mut() {
        Some(scan) if node.kind() == "function_definition" => {
            let outer = (scan.scope, scan.definition_parameters);
            scan.scope = Some(scan.next_scope);
            scan.next_scope += 1;
            scan.definition_parameters = definition_parameter_list(node).map(|p| p.id());
            Some(outer)
        }
        Some(scan)
            if node.kind() == "parameter_list" && scan.definition_parameters != Some(node.id()) =>
        {
            let outer = (scan.scope, scan.definition_parameters);
            scan.scope = Some(scan.next_scope);
            scan.next_scope += 1;
            Some(outer)
        }
        _ => None,
    };
    for child in node.child_nodes() {
        collect_value_position_identifiers_under(
            &child,
            Some(*node),
            source,
            out,
            scan.as_deref_mut(),
        );
    }
    if let (Some((scope, parameters)), Some(scan)) = (outer, scan) {
        scan.scope = scope;
        scan.definition_parameters = parameters;
    }
}

/// The name of a parameter declared with a parenthesized function type,
/// `int (g)(int, int)`, which the parser reads as an unnamed function
/// type whose own parameter list holds one parameter of a type named `g`:
/// `abstract_function_declarator` of an `abstract_function_declarator`
/// with no declarator, whose list is a lone `type_identifier`.
fn parenthesized_parameter_name<'t>(parameter: &Node<'t>) -> Option<Node<'t>> {
    let outer = parameter.child_by_field_name("declarator")?;
    if outer.kind() != "abstract_function_declarator" {
        return None;
    }
    let inner = outer.child_by_field_name("declarator")?;
    if inner.kind() != "abstract_function_declarator"
        || inner.child_by_field_name("declarator").is_some()
    {
        return None;
    }
    let list = inner.child_by_field_name("parameters")?;
    let [only] = list.named_children(&mut list.walk()).collect::<Vec<_>>()[..] else {
        return None;
    };
    if only.kind() != "parameter_declaration" || only.child_by_field_name("declarator").is_some() {
        return None;
    }
    only.child_by_field_name("type")
        .filter(|t| t.kind() == "type_identifier")
}

/// The parameter list of the function a `function_definition` defines:
/// that of the function declarator nearest the name, through any pointer
/// or parentheses around it (`int (*pick(int x))(int)` takes `x`).
fn definition_parameter_list<'t>(definition: &Node<'t>) -> Option<Node<'t>> {
    let mut d = definition.child_by_field_name("declarator")?;
    let mut parameters = None;
    loop {
        match d.kind() {
            "function_declarator" => {
                parameters = d.child_by_field_name("parameters").or(parameters);
                d = d.child_by_field_name("declarator")?;
            }
            "pointer_declarator" | "attributed_declarator" => {
                d = d.child_by_field_name("declarator")?;
            }
            "parenthesized_declarator" => d = d.named_child(0)?,
            _ => return parameters,
        }
    }
}

/// Is this identifier the name an object's declarator declares, a
/// variable's or a parameter's, a function pointer's among them
/// (`int (*g)(int)`, `int g = 0;`), rather than a function's? `parent` is
/// the identifier's parent. A parameter declared with a function type
/// (`int g(int, int)`, `int (g)(int, int)`) is one too: C adjusts it to a
/// pointer. A function declarator anywhere else declares a function.
fn is_object_declarator_name(node: &Node, parent: Option<Node>) -> bool {
    let Some(parent) = parent else {
        return false;
    };
    let declares = |holder: &Node, inner: &Node| {
        holder
            .child_by_field_name("declarator")
            .is_some_and(|d| d.id() == inner.id())
    };
    match parent.kind() {
        "pointer_declarator"
        | "array_declarator"
        | "init_declarator"
        | "parameter_declaration"
        | "declaration" => declares(&parent, node),
        "function_declarator" | "parenthesized_declarator" => {
            // Up through the declarators wrapping the name, to what holds
            // them: a parameter's is a parameter_declaration.
            let (mut inner, mut holder) = (*node, parent);
            loop {
                let wraps = match holder.kind() {
                    "parenthesized_declarator" => true,
                    "function_declarator" | "pointer_declarator" | "array_declarator" => {
                        declares(&holder, &inner)
                    }
                    "parameter_declaration" => return declares(&holder, &inner),
                    _ => return false,
                };
                if !wraps {
                    return false;
                }
                let Some(up) = holder.parent() else {
                    return false;
                };
                inner = holder;
                holder = up;
            }
        }
        _ => false,
    }
}

/// Is this identifier the callee of a direct call -- the `f` of `f(x)`?
/// `parent` is the identifier's parent.
///
/// A call through a stored pointer (`ops->cb(x)`, `table[i](x)`) is not one:
/// its `function` field is a `field_expression` or a `subscript_expression`,
/// so the identifier inside it is reached as a value, which is exactly right.
fn is_direct_call_target(node: &Node, parent: Option<Node>) -> bool {
    parent.is_some_and(|parent| {
        parent.kind() == "call_expression"
            && parent
                .child_by_field_name("function")
                .is_some_and(|f| f.id() == node.id())
    })
}

/// Is this identifier the name being declared, rather than a use of one?
/// `parent` is the identifier's parent.
///
/// Covers a function definition's own name and every prototype
/// (`function_declarator`), plus a variable's declarator
/// (`int x;` / `int *p;` / `int a[4];`) -- but NOT an `init_declarator`'s
/// value, which is a use. A `#define`'s own name is one too: it names the
/// macro, so a rename (`#define getpwuid vms_getpwuid`) reads as a value
/// only where its name is used as one.
fn is_declarator_name(node: &Node, parent: Option<Node>) -> bool {
    parent.is_some_and(|parent| {
        matches!(parent.kind(), "preproc_def" | "preproc_function_def")
            && parent
                .child_by_field_name("name")
                .is_some_and(|n| n.id() == node.id())
            || matches!(
                parent.kind(),
                "function_declarator" | "array_declarator" | "pointer_declarator"
            ) && parent
                .child_by_field_name("declarator")
                .is_some_and(|d| d.id() == node.id())
            || parent.kind() == "declaration"
                && parent
                    .child_by_field_name("declarator")
                    .is_some_and(|d| d.id() == node.id())
    })
}

fn collect_initializer_function_refs(node: &Node, source: &str, out: &mut HashSet<String>) {
    if node.kind() == "initializer_list" {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            let value = match child.kind() {
                "initializer_pair" => child.child_by_field_name("value"),
                _ => Some(child),
            };
            if let Some(ident) = value.and_then(unwrap_to_identifier) {
                if let Ok(name) = ident.utf8_text(source.as_bytes()) {
                    out.insert(name.to_string());
                }
            }
        }
    }

    for child in node.child_nodes() {
        collect_initializer_function_refs(&child, source, out);
    }
}

/// Extract function name from a `function_definition` node's declarator.
fn extract_function_name_from_declarator(node: &Node, source: &str) -> Option<String> {
    let declarator = node.child_by_field_name("declarator")?;
    extract_identifier_from_declarator(&declarator, source)
}

/// Extract function name from a `declaration` node if it's a function prototype.
///
/// Handles both direct function declarators (`void foo(...)`) and
/// pointer-returning declarators (`int *foo(...)`) where tree-sitter
/// wraps the function_declarator inside a pointer_declarator.
fn extract_function_name_from_declaration(node: &Node, source: &str) -> Option<String> {
    for child in node.child_nodes() {
        match child.kind() {
            "function_declarator" => {
                return extract_identifier_from_declarator(&child, source);
            }
            "pointer_declarator" => {
                // e.g. `ArrayList *ArrayList_New(int a, int b);`
                // pointer_declarator wraps the function_declarator
                return extract_func_name_from_nested_declarator(&child, source);
            }
            "init_declarator" => {
                for grandchild in child.child_nodes() {
                    if grandchild.kind() == "function_declarator" {
                        return extract_identifier_from_declarator(&grandchild, source);
                    }
                    if grandchild.kind() == "pointer_declarator" {
                        return extract_func_name_from_nested_declarator(&grandchild, source);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Recursively search a declarator subtree for a function_declarator
/// and extract its identifier.  Handles chains like
/// `pointer_declarator -> function_declarator -> identifier`.
fn extract_func_name_from_nested_declarator(node: &Node, source: &str) -> Option<String> {
    for child in node.child_nodes() {
        match child.kind() {
            "function_declarator" => {
                return extract_identifier_from_declarator(&child, source);
            }
            "pointer_declarator" => {
                return extract_func_name_from_nested_declarator(&child, source);
            }
            _ => {}
        }
    }
    None
}

/// Name of the function declared by the macro-prefixed *parenthesized*
/// declarator idiom, `LUA_API lua_Unsigned (lua_rawlen) (lua_State *L);`.
///
/// lua wraps every public name in parentheses to keep it out of macro
/// expansion. With the return type spelled as two identifiers -- an export
/// macro plus the real type -- tree-sitter cannot tell that parenthesized
/// declarator from a parameter list, so it reads the *type* as the declared
/// name and the real name as that "function"'s only parameter:
///
/// ```text
/// function_declarator                    <- the real parameter list
///   function_declarator
///     identifier 'lua_Unsigned'          <- actually the return type
///     parameter_list ( 'lua_rawlen' )    <- actually the declarator
/// ```
///
/// The tell is that inner parameter list: exactly one `parameter_declaration`
/// that is a lone type name with no declarator of its own. No valid C
/// prototype declares a function *returning a function*, so nothing else
/// produces two directly-nested `function_declarator`s.
fn macro_wrapped_declarator_name(node: &Node, source: &str) -> Option<String> {
    let inner = node.child_by_field_name("declarator")?;
    if inner.kind() != "function_declarator" {
        return None;
    }
    let params = inner.child_by_field_name("parameters")?;
    let mut only: Option<Node> = None;
    for child in params.named_child_nodes() {
        if child.kind() != "parameter_declaration" {
            return None;
        }
        if only.is_some() {
            return None;
        }
        only = Some(child);
    }
    let param = only?;
    if param.named_child_count() != 1 {
        return None;
    }
    let name_node = param.named_child(0)?;
    if name_node.kind() != "type_identifier" {
        return None;
    }
    let name = name_node
        .utf8_text(source.as_bytes())
        .unwrap_or("")
        .to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Drill into a declarator tree to find the leaf `identifier`.
fn extract_identifier_from_declarator(node: &Node, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" => {
            let name = node.utf8_text(source.as_bytes()).unwrap_or("").to_string();
            if name.is_empty() {
                None
            } else {
                Some(name)
            }
        }
        "function_declarator" | "pointer_declarator" => {
            if node.kind() == "function_declarator" {
                if let Some(name) = macro_wrapped_declarator_name(node, source) {
                    return Some(name);
                }
            }
            let inner = node.child_by_field_name("declarator")?;
            extract_identifier_from_declarator(&inner, source)
        }
        _ => {
            // Fallback: search children for an identifier
            for child in node.child_nodes() {
                if child.kind() == "identifier" {
                    let name = child.utf8_text(source.as_bytes()).unwrap_or("").to_string();
                    if !name.is_empty() {
                        return Some(name);
                    }
                }
            }
            None
        }
    }
}

/// Build a call graph by walking function definitions and recording call
/// expressions. Delegates to `lang_parsing_substrate::calls`, which handles
/// function-pointer alias resolution (Juliet v65a/b patterns) and the
/// has_error()-gated corruption guard generically — see that
/// crate's `calls` module docs for the full rationale.
fn collect_call_graph(
    node: &Node,
    source: &str,
    call_graph: &mut HashMap<String, HashSet<String>>,
) {
    for edge in lang_parsing_substrate::calls::call_edges(*node, source) {
        call_graph
            .entry(edge.caller)
            .or_default()
            .insert(edge.callee);
    }
}

/// Collect callee names that a name-matching call graph must never resolve
/// to a specific same-named function definition — see an earlier fix (MSC04-C
/// fabricating spurious recursion cycles through function-pointer/callback
/// dispatch).
///
/// Two cases, both backed by real C semantics rather than a heuristic:
///
/// - A call through a `field_expression` (`obj->cb(...)`, `obj.cb(...)`) is
///   always an indirect call through whatever the struct field currently
///   holds; the field *name* has no relationship to any global function of
///   the same name, so `lang_parsing_substrate::calls::call_edges` recording
///   the bare field name as a callee is a coincidental string match, not a
///   real call target.
/// - A call through a plain identifier that is also a parameter name, or a
///   locally-declared variable name, of the enclosing function is, by C
///   scoping rules, always a call through that binding's value (typically a
///   callback loaded from a struct field, e.g. mosquitto's
///   `on_publish = mosq->on_publish; ...; on_publish(...)`), never a call
///   to a same-named global function -- the local binding unconditionally
///   shadows the file-scope name for the rest of its scope.
///   `collect_fn_ptr_aliases` in the substrate crate only resolves a local
///   alias whose initializer/assignment RHS is a bare (possibly
///   address-of'd) identifier; a RHS that is itself a `field_expression`
///   (as in the mosquitto example) is left unresolved, so the raw local
///   name leaks through as the callee. Marking every locally-declared name
///   ambiguous is safe even when substrate *does* resolve the alias: a
///   resolved alias's callee is recorded under the *target* function's
///   name, never under the local variable's own name, so that edge is
///   never affected by this filter.
fn collect_ambiguous_call_targets(node: &Node, source: &str, out: &mut HashSet<String>) {
    for func in query::find_descendants_of_kind(*node, "function_definition") {
        let Some(body) = func.child_by_field_name("body") else {
            continue;
        };
        let mut locals = collect_parameter_names(&func, source);
        collect_local_declared_names(&body, source, &mut locals);
        for call in query::find_descendants_of_kind(body, "call_expression") {
            let Some(function) = call.child_by_field_name("function") else {
                continue;
            };
            match function.kind() {
                "field_expression" => {
                    if let Some(field) = function.child_by_field_name("field") {
                        let name = get_node_text(&field, source);
                        if !name.is_empty() {
                            out.insert(name.to_string());
                        }
                    }
                }
                "identifier" => {
                    let name = get_node_text(&function, source);
                    if locals.contains(name) {
                        out.insert(name.to_string());
                    }
                }
                _ => {}
            }
        }
    }
}

/// Collect every name declared by a local `declaration` statement within
/// `node`'s subtree (a function body). Includes plain declarations
/// (`T name;`) and initialized ones (`T name = ...;`), regardless of type --
/// over-including a non-function-pointer local is harmless here since the
/// result only ever suppresses a call-graph edge whose callee shares that
/// name (see `collect_ambiguous_call_targets`).
fn collect_local_declared_names(node: &Node, source: &str, out: &mut HashSet<String>) {
    if node.kind() == "declaration" {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            let declarator = if child.kind() == "init_declarator" {
                child.child_by_field_name("declarator")
            } else if matches!(
                child.kind(),
                "identifier" | "pointer_declarator" | "array_declarator" | "function_declarator"
            ) {
                Some(child)
            } else {
                None
            };
            if let Some(d) = declarator {
                if let Some(name) = innermost_declarator_identifier(&d, source) {
                    out.insert(name);
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_local_declared_names(&child, source, out);
    }
}

/// Collect the declared parameter names of a `function_definition` node.
fn collect_parameter_names(func_node: &Node, source: &str) -> HashSet<String> {
    let mut params = HashSet::new();
    let Some(declarator) = func_node.child_by_field_name("declarator") else {
        return params;
    };
    for param in query::find_descendants_of_kind(declarator, "parameter_declaration") {
        let Some(decl) = param.child_by_field_name("declarator") else {
            continue;
        };
        if let Some(name) = innermost_declarator_identifier(&decl, source) {
            params.insert(name);
        }
    }
    params
}

/// Find the deepest identifier under a declarator chain (mirrors MSC04-C's
/// own `find_identifier_in_declarator`, duplicated here to keep this
/// prescan-phase helper free of a dependency on rule code).
fn innermost_declarator_identifier(node: &Node, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" => {
            let name = get_node_text(node, source);
            if name.is_empty() {
                None
            } else {
                Some(name.to_string())
            }
        }
        "function_declarator" | "pointer_declarator" | "array_declarator" => {
            let inner = node.child_by_field_name("declarator")?;
            innermost_declarator_identifier(&inner, source)
        }
        "parenthesized_declarator" => {
            // `(*name)` -- the wrapped declarator is an unnamed child, not
            // under a "declarator" field.
            let inner = node.named_child(0)?;
            innermost_declarator_identifier(&inner, source)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Second pass: call-site argument null state collection
// ---------------------------------------------------------------------------

/// Aggregate pre-collected callsite argument null states into callee summaries.
///
/// For each callee, joins per-param states across all call sites:
/// - all NotNull → NotNull (safe to skip null check)
/// - any DefinitelyNull → PossiblyNull (mixed callers)
/// - any Unknown → leaves as Unknown (will default to PossiblyNull in analysis)
///
/// Functions declared in headers get an implicit Unknown caller to prevent
/// false NotNull seeding for externally-visible functions.
fn aggregate_callsite_null_states(
    callsite_args: &HashMap<String, Vec<Vec<NullState>>>,
    summaries: &mut HashMap<String, FunctionSummary>,
    header_declared: &HashSet<String>,
) {
    // For header-declared functions, we need a mutable copy to add implicit Unknown entries
    let mut callsite_args = callsite_args.clone();

    // For header-declared functions, add an implicit Unknown arg vector.
    // This prevents false NotNull seeding for externally-visible functions
    // that may be called from code we don't scan.
    for func_name in header_declared {
        if let Some(summary) = summaries.get(func_name) {
            // Count how many params this function has from its summary
            let max_param = summary
                .dereferences_params
                .iter()
                .chain(summary.checks_null_params.iter())
                .chain(summary.frees_params.iter())
                .chain(summary.modifies_params.iter())
                .max()
                .copied()
                .unwrap_or(0);
            if max_param > 0 || !summary.dereferences_params.is_empty() {
                let unknown_args = vec![NullState::Unknown; max_param + 1];
                callsite_args
                    .entry(func_name.clone())
                    .or_default()
                    .push(unknown_args);
            }
        }
    }

    // Count-based aggregation per-callee per-param.
    //
    // Brandon's ruling 2026-09-21: a caller passing a
    // possibly-null pointer into a callee never violates by itself -- C has
    // no contract semantics, so an unguarded dereference in the CALLEE is
    // the only violation site. That makes this map load-bearing for
    // reporting (it seeds the callee's own parameter state), not just a
    // noise filter, so any known caller that can hand this parameter a null
    // wins outright: no majority vote lets a pile of NotNull callers outvote
    // the one caller that actually proves the hazard exists.
    //   a) Any DefinitelyNull or PossiblyNull caller → PossiblyNull
    //   b) Otherwise (every known caller NotNull) → NotNull
    // `Unknown` callers still abstain -- they are unanswered questions, not
    // evidence either way. This does not by itself make an exported
    // function's caller set complete; see `has_internal_linkage` and the
    // header-declared implicit-Unknown entry below, a settled decision not
    // relitigated here.
    for (callee_name, arg_vectors) in &callsite_args {
        if let Some(summary) = summaries.get_mut(callee_name) {
            // Read before the mutable borrow below, and only the PROOF reads
            // it: the vote keeps every call site it has, since an unseen
            // caller cannot make a seen one's argument any less null.
            let address_taken = summary.address_taken;
            let max_params = arg_vectors.iter().map(|v| v.len()).max().unwrap_or(0);
            for param_idx in 0..max_params {
                let mut null_count: usize = 0;
                let mut possibly_count: usize = 0;
                let mut not_null_count: usize = 0;
                for args in arg_vectors {
                    if let Some(&state) = args.get(param_idx) {
                        match state {
                            NullState::DefinitelyNull => null_count += 1,
                            NullState::PossiblyNull => possibly_count += 1,
                            NullState::NotNull => not_null_count += 1,
                            NullState::Unknown => {} // no contribution
                        }
                    }
                }
                let total_known = null_count + possibly_count + not_null_count;
                if total_known > 0 {
                    let aggregated = if null_count > 0 || possibly_count > 0 {
                        NullState::PossiblyNull
                    } else {
                        NullState::NotNull
                    };
                    summary
                        .callsite_param_null_states
                        .insert(param_idx, aggregated);
                }

                // The proof, as opposed to the vote above. Every call site that
                // supplies this argument must have proved it non-null: an
                // `Unknown` caller is an unanswered question, not an abstention,
                // so `sites_supplying` counts it and it breaks the proof. A
                // parameter no call site supplies at all proves nothing either.
                // And a function whose address is taken has call sites nothing
                // collected, so no count over the ones it has is a proof --
                // see `FunctionSummary::address_taken`.
                let sites_supplying = arg_vectors
                    .iter()
                    .filter(|args| args.get(param_idx).is_some())
                    .count();
                if sites_supplying > 0 && not_null_count == sites_supplying && !address_taken {
                    summary.callsite_param_proven_nonnull.insert(param_idx);
                }
            }
        }
    }
}

/// Aggregate struct field null states from call sites into function summaries.
///
/// For each callee, aggregates per-field null states across all call sites using
/// the same scheme as `aggregate_callsite_null_states`: any DefinitelyNull or
/// PossiblyNull caller → PossiblyNull, otherwise (every known caller NotNull)
/// NotNull. This replaced an earlier majority vote, under which a pile of
/// NotNull callers could outvote the one caller that can pass a null field;
/// now that single null-passing caller wins outright.
fn aggregate_callsite_field_null_states(
    callsite_field_args: &HashMap<String, Vec<Vec<HashMap<String, NullState>>>>,
    summaries: &mut HashMap<String, FunctionSummary>,
) {
    for (callee_name, call_sites) in callsite_field_args {
        if let Some(summary) = summaries.get_mut(callee_name) {
            // Determine max params across all call sites
            let max_params = call_sites.iter().map(|v| v.len()).max().unwrap_or(0);
            for param_idx in 0..max_params {
                // Collect all field names seen across call sites for this param
                let mut field_counts: HashMap<String, (usize, usize, usize)> = HashMap::new();
                for site in call_sites {
                    if let Some(fields) = site.get(param_idx) {
                        for (field_name, &state) in fields {
                            let entry = field_counts.entry(field_name.clone()).or_insert((0, 0, 0));
                            match state {
                                NullState::DefinitelyNull => entry.0 += 1,
                                NullState::PossiblyNull => entry.1 += 1,
                                NullState::NotNull => entry.2 += 1,
                                NullState::Unknown => {}
                            }
                        }
                    }
                }
                // Aggregate each field
                let mut field_states = HashMap::new();
                for (field_name, (null_count, possibly_count, not_null_count)) in &field_counts {
                    let total = null_count + possibly_count + not_null_count;
                    if total > 0 {
                        // Any caller that can hand this field a null wins, as for
                        // the parameter itself (`aggregate_callsite_null_states`):
                        // a count of NotNull callers is a description of the
                        // others, not a proof about this one.
                        let aggregated = if *null_count > 0 || *possibly_count > 0 {
                            NullState::PossiblyNull
                        } else {
                            NullState::NotNull
                        };
                        field_states.insert(field_name.clone(), aggregated);
                    }
                }
                if !field_states.is_empty() {
                    summary
                        .callsite_param_field_null_states
                        .insert(param_idx, field_states);
                }
            }
        }
    }
}

/// Aggregate pointee null states from address-of arguments at call sites.
///
/// When a caller passes `&data` where `data = NULL`, the pointed-to value is NULL.
/// This function aggregates those pointee states across all call sites using the same
/// voting scheme as `aggregate_callsite_null_states`.
/// Used for variant 63 pointer-to-pointer null propagation across functions.
fn aggregate_callsite_pointee_null_states(
    callsite_pointee_args: &HashMap<String, Vec<Vec<NullState>>>,
    summaries: &mut HashMap<String, FunctionSummary>,
) {
    for (callee_name, call_sites) in callsite_pointee_args {
        if let Some(summary) = summaries.get_mut(callee_name) {
            let max_params = call_sites.iter().map(|v| v.len()).max().unwrap_or(0);
            for param_idx in 0..max_params {
                let mut null_count: usize = 0;
                let mut possibly_count: usize = 0;
                let mut not_null_count: usize = 0;
                for site in call_sites {
                    if let Some(&state) = site.get(param_idx) {
                        match state {
                            NullState::DefinitelyNull => null_count += 1,
                            NullState::PossiblyNull => possibly_count += 1,
                            NullState::NotNull => not_null_count += 1,
                            NullState::Unknown => {}
                        }
                    }
                }
                let total_known = null_count + possibly_count + not_null_count;
                if total_known > 0 {
                    // Any caller that can pass a null pointee wins, as above.
                    let aggregated = if null_count > 0 || possibly_count > 0 {
                        NullState::PossiblyNull
                    } else {
                        NullState::NotNull
                    };
                    summary
                        .callsite_param_pointee_null_states
                        .insert(param_idx, aggregated);
                }
            }
        }
    }
}

/// Aggregate integer call-site args into `callsite_param_int_range`.
///
/// For each parameter index, if every call site within the project passes an
/// argument with a known range (a constant, or a counter its own loop bounds),
/// the hull of those ranges is stored so VRA can narrow the parameter's entry
/// range. Only for a function whose caller set is closed
/// (`FunctionSummary::caller_set_is_closed`): an exported function, or a static
/// one whose address escapes, has callers nothing collected, so the constant
/// the visible ones agree on says nothing about what the others pass
/// (ADR-0011). Header-declared functions are skipped as well.
pub(crate) fn aggregate_callsite_int_args(
    callsite_int_args: &CallsiteIntRanges,
    summaries: &mut HashMap<String, FunctionSummary>,
    header_declared: &HashSet<String>,
) {
    for (callee_name, call_sites) in callsite_int_args {
        if header_declared.contains(callee_name) {
            continue;
        }
        if let Some(summary) = summaries.get_mut(callee_name) {
            if !summary.caller_set_is_closed() {
                continue;
            }
            let max_params = call_sites.iter().map(|v| v.len()).max().unwrap_or(0);
            for param_idx in 0..max_params {
                let mut hull: Option<(i64, i64)> = None;
                let mut unknown = false;
                for site in call_sites {
                    match site.get(param_idx) {
                        Some(Some((lo, hi))) => {
                            hull = Some(match hull {
                                None => (*lo, *hi),
                                Some((min, max)) => (min.min(*lo), max.max(*hi)),
                            });
                        }
                        Some(None) => {
                            // An argument with no known range: no bound at all.
                            unknown = true;
                            break;
                        }
                        None => {}
                    }
                }
                if !unknown {
                    if let Some(range) = hull {
                        summary.callsite_param_int_range.insert(param_idx, range);
                    }
                }
            }
        }
    }
}

/// Record, for every direct call in this translation unit, the argument
/// positions at which the CALLER hands the callee two named, DIFFERENT
/// storage objects.
///
/// The cross-file half of ARR36-C's parameter model. The rule
/// itself reads only the call sites in the file under check, so a function
/// whose every caller lives in another translation unit has no proof
/// available and its parameter pair stays assumed to share an object. This
/// runs the same predicate -- `ObjectFrame::argument_object_base`, the code
/// the rule uses -- over every file, and the result is aggregated onto
/// `FunctionSummary::distinct_object_param_pairs`.
///
/// Each call site is reduced to its proven pairs on the spot rather than
/// kept as a vector of bases: distinctness is a per-call-site fact, so
/// nothing outside one argument list is ever compared, and what survives to
/// the merge is a handful of index pairs per callee instead of every
/// argument spelling in the project.
///
/// `struct_field_types` is this FILE's own struct declarations -- the merged
/// project map does not exist yet at this point in the prescan -- so a
/// member declared in a header this file does not itself declare stays
/// unresolved and keeps naming storage, exactly as the rule behaves on a run
/// with no `-d`.
pub(crate) fn collect_callsite_distinct_objects_from_tree(
    node: &Node,
    source: &str,
    struct_field_types: &HashMap<String, HashMap<String, String>>,
    callsite_distinct_objects: &mut HashMap<String, HashSet<(usize, usize)>>,
) {
    let mut file_scope = ObjectFrame::new();
    file_scope.collect_file_scope(node, source);

    for func in query::find_descendants_of_kind(*node, "function_definition") {
        // Only a name resolves to a definition; `obj->cb(...)` is opaque. A
        // one-argument call can never carry a pair. Gathered before any frame
        // is built so a function that makes no such call costs one walk.
        let calls: Vec<(Node, Vec<Node>)> =
            query::find_descendants_of_kind(func, "call_expression")
                .into_iter()
                .filter_map(|call| {
                    let callee = call.child_by_field_name("function")?;
                    let args = call.child_by_field_name("arguments")?;
                    if callee.kind() != "identifier" {
                        return None;
                    }
                    let args = argument_objects::argument_nodes(&args);
                    (args.len() >= 2).then_some((callee, args))
                })
                .collect();
        if calls.is_empty() {
            continue;
        }

        let mut frame = file_scope.clone();
        frame.collect_function(&func, source);
        // `pointer_members` is read only for an `&`-of-field argument, and
        // resolving every field type in the function is the expensive half of
        // the frame, so it is skipped when no argument mentions a field at
        // all.
        if calls.iter().any(|(_, args)| {
            args.iter()
                .any(|arg| !query::find_descendants_of_kind(*arg, "field_expression").is_empty())
        }) {
            frame.record_pointer_members(&func, source, struct_field_types);
        }

        for (callee, args) in calls {
            let pairs = argument_objects::distinct_object_pairs(&frame, &args, source);
            if pairs.is_empty() {
                continue;
            }
            callsite_distinct_objects
                .entry(get_node_text(&callee, source).to_string())
                .or_default()
                .extend(pairs);
        }
    }
}

/// True for a node a top-level walk must descend **through** to reach the
/// `function_definition`s inside it: a preprocessor wrapper, or an `ERROR` the
/// parser wrapped around otherwise well-formed definitions.
///
/// The `ERROR` half is load-bearing for recall, not defensive coding. A macro
/// that expands to a `case` label is not parseable as a C statement -- hostap's
/// `#define C2S(x) case x: return #x;`, used as bare `C2S(NL80211_CMD_UNSPEC)`
/// statements inside a `switch` -- and tree-sitter's recovery wraps everything
/// from that point to end of file in ONE `ERROR` node. The definitions after it
/// are still there and still parsed correctly as its `function_definition`
/// children; only the walk stopped at the wrapper. Measured over hostap: 34 of
/// 504 files, hiding 245 function definitions, concentrated in `wpa_auth.c`
/// (110) and `driver_nl80211_event.c` (57).
///
/// Skipping them costs more than those functions' own call sites. Every callee
/// they call loses a caller, and `null_state::collect_param_pointer_state`
/// reads a parameter with no call-site entry as `NotNull` ("callers are
/// responsible"), so a missing caller is silently promoted to a *proof* of
/// non-nullity rather than left unknown. That is why the gap suppressed
/// findings in files that parse perfectly.
///
/// Consistent with ADR-0008: the test is not "does this node sit under an
/// `ERROR`", which predicts nothing about correctness, but "is this node a
/// `function_definition`" -- asked at every depth the walk can reach.
pub(crate) fn wraps_definitions(kind: &str) -> bool {
    kind.starts_with("preproc_") || kind == "ERROR"
}

/// Per callee, each call site's argument ranges, in argument order: `None`
/// for an argument with no known range.
pub(crate) type CallsiteIntRanges = HashMap<String, Vec<Vec<Option<(i64, i64)>>>>;

/// Collect integer call-site argument ranges from a translation unit.
///
/// For each function call, records the range (if determinable) of each
/// argument: a constant, a local the body last set to one (`data = 2`), or a
/// `for` loop's counter over the values the loop proves (`loop_counter_range`).
///
/// A loop's bounds may also name a constant the file does not define, read
/// from `loop_bounds`: one `admits` accepts, which the caller does only for a
/// name that has the one value everywhere it could come from (a header's
/// `#define`, defined once in the whole project).
pub(crate) fn collect_callsite_int_args_from_tree(
    node: &Node,
    source: &str,
    macros: &const_eval::MacroConstantMap,
    loop_bounds: &LoopBounds,
    callsite_int_args: &mut CallsiteIntRanges,
) {
    let scope = name_writes::NameScope::of_file(node, source, loop_bounds.names);
    collect_callsite_int_args_in(node, source, macros, loop_bounds, &scope, callsite_int_args);
}

/// The project constants a loop bound may name besides the file's own:
/// `constants` to fold them, and `admits` to say which may be relied on.
pub(crate) struct LoopBounds<'a> {
    pub(crate) constants: &'a const_eval::MacroConstantMap,
    pub(crate) admits: &'a dyn Fn(&str) -> bool,
    /// The scan's macros and functions, which classify the names a loop body
    /// uses (`name_writes`); without them only the file's own are known.
    pub(crate) names: Option<&'a name_writes::ProjectNameTables>,
}

impl LoopBounds<'_> {
    /// Only the file's own constants.
    pub(crate) fn file_only() -> LoopBounds<'static> {
        static EMPTY: std::sync::LazyLock<const_eval::MacroConstantMap> =
            std::sync::LazyLock::new(Default::default);
        LoopBounds {
            constants: &EMPTY,
            admits: &|_| false,
            names: None,
        }
    }
}

fn collect_callsite_int_args_in(
    node: &Node,
    source: &str,
    macros: &const_eval::MacroConstantMap,
    loop_bounds: &LoopBounds,
    scope: &name_writes::NameScope,
    callsite_int_args: &mut CallsiteIntRanges,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "function_definition" => {
                if let Some(body) = child.child_by_field_name("body") {
                    let local_ints = collect_local_var_int_values(&body, source, macros);
                    let mut walk = IntCallWalk {
                        source,
                        macros,
                        loop_bounds,
                        scope,
                        function: child,
                        local_ints: &local_ints,
                        loop_ranges: HashMap::new(),
                    };
                    walk.collect(&body, callsite_int_args);
                }
            }
            kind if wraps_definitions(kind) => {
                collect_callsite_int_args_in(
                    &child,
                    source,
                    macros,
                    loop_bounds,
                    scope,
                    callsite_int_args,
                );
            }
            _ => {}
        }
    }
}

/// Collect the last constant integer assignment to each local variable in a function body.
/// Variables passed by address to any call are invalidated (fscanf-style side effects), and
/// so are variables any statement steps (`i++`, `n += k`): the last constant assigned is not
/// what such a variable holds everywhere after it.
fn collect_local_var_int_values(
    body: &Node,
    source: &str,
    macros: &const_eval::MacroConstantMap,
) -> HashMap<String, i64> {
    let mut result = HashMap::new();
    collect_int_assignments_in_node(body, source, macros, &mut result);
    // Invalidate any variable that appears as &var in a call — it may be written via pointer.
    invalidate_address_taken_vars(body, source, &mut result);
    invalidate_stepped_vars(body, source, &mut result);
    result
}

/// Remove from `vals` any variable an increment, decrement or compound
/// assignment writes.
fn invalidate_stepped_vars(node: &Node, source: &str, vals: &mut HashMap<String, i64>) {
    let stepped = match node.kind() {
        "update_expression" => node.child_by_field_name("argument"),
        "assignment_expression"
            if node
                .child_by_field_name("operator")
                .is_some_and(|op| get_node_text(&op, source) != "=") =>
        {
            node.child_by_field_name("left")
        }
        _ => None,
    };
    if let Some(target) = stepped.filter(|t| t.kind() == "identifier") {
        vals.remove(get_node_text(&target, source));
    }
    for child in node.child_nodes() {
        invalidate_stepped_vars(&child, source, vals);
    }
}

/// Remove from `vals` any variable whose address is taken in a call expression (&var).
fn invalidate_address_taken_vars(node: &Node, source: &str, vals: &mut HashMap<String, i64>) {
    if node.kind() == "call_expression" {
        if let Some(args_node) = node.child_by_field_name("arguments") {
            for arg in args_node.child_nodes() {
                // tree-sitter-c uses "pointer_expression" for &var and *var
                if arg.kind() == "pointer_expression" {
                    let op = arg
                        .child_by_field_name("operator")
                        .or_else(|| arg.child(0))
                        .and_then(|n| n.utf8_text(source.as_bytes()).ok());
                    if op == Some("&") {
                        let operand = arg.child_by_field_name("argument").or_else(|| arg.child(1));
                        if let Some(operand) = operand {
                            if operand.kind() == "identifier" {
                                let name = operand.utf8_text(source.as_bytes()).unwrap_or("");
                                vals.remove(name);
                            }
                        }
                    }
                }
            }
        }
    }
    for child in node.child_nodes() {
        invalidate_address_taken_vars(&child, source, vals);
    }
}

/// An integer constant `node` folds to: a literal, or an expression over
/// `macros`, which callers give as the file's own constants that hold in
/// every configuration (`const_eval::cfg_prunable_constants`): a `#define`
/// with one value, or a limit macro such as `UINT_MAX` that the declared data
/// model gives a value.
fn constant_int(node: &Node, source: &str, macros: &const_eval::MacroConstantMap) -> Option<i64> {
    parse_int_literal(node, source).or_else(|| const_eval::try_evaluate_expr(node, source, macros))
}

fn collect_int_assignments_in_node(
    node: &Node,
    source: &str,
    macros: &const_eval::MacroConstantMap,
    vals: &mut HashMap<String, i64>,
) {
    match node.kind() {
        "assignment_expression" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                if left.kind() == "identifier" {
                    let name = left.utf8_text(source.as_bytes()).unwrap_or("");
                    match constant_int(&right, source, macros) {
                        Some(v) => {
                            vals.insert(name.to_string(), v);
                        }
                        None => {
                            // Non-constant RHS (rand(), an fscanf result, a limit macro
                            // the data model leaves open): invalidate any earlier
                            // constant we tracked for this variable.
                            vals.remove(name);
                        }
                    }
                }
            }
            // Also recurse into RHS
            for child in node.child_nodes() {
                collect_int_assignments_in_node(&child, source, macros, vals);
            }
        }
        "init_declarator" => {
            if let (Some(decl), Some(val_node)) = (
                node.child_by_field_name("declarator"),
                node.child_by_field_name("value"),
            ) {
                let name = extract_init_decl_name(&decl, source);
                if !name.is_empty() {
                    if let Some(v) = constant_int(&val_node, source, macros) {
                        vals.insert(name, v);
                    }
                }
            }
        }
        _ => {
            for child in node.child_nodes() {
                collect_int_assignments_in_node(&child, source, macros, vals);
            }
        }
    }
}

/// Parse a tree-sitter node as an integer literal, handling negation.
fn parse_int_literal(node: &Node, source: &str) -> Option<i64> {
    match node.kind() {
        "number_literal" => {
            let text = node.utf8_text(source.as_bytes()).ok()?.trim();
            // Strip common suffixes (UL, LL, U, L)
            let text = text.trim_end_matches(['u', 'U', 'l', 'L']);
            text.parse::<i64>().ok()
        }
        "unary_expression" => {
            // Handle negation: -2
            let op = node
                .child(0)
                .map(|n| n.utf8_text(source.as_bytes()).unwrap_or(""));
            if op == Some("-") {
                if let Some(operand) = node.child(1) {
                    return parse_int_literal(&operand, source).map(|v| -v);
                }
            }
            None
        }
        _ => None,
    }
}

/// Extract the simple identifier name from a declarator node (for init_declarator).
fn extract_init_decl_name(node: &Node, source: &str) -> String {
    match node.kind() {
        "identifier" => node.utf8_text(source.as_bytes()).unwrap_or("").to_string(),
        "pointer_declarator" | "array_declarator" | "function_declarator" => {
            if let Some(inner) = node.child_by_field_name("declarator") {
                extract_init_decl_name(&inner, source)
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

/// A loop counter's proved range, and the id of the declaration it names.
type ProvedCounter = ((i64, i64), usize);

/// One function body's walk for `collect_callsite_int_args_from_tree`.
struct IntCallWalk<'s, 't> {
    source: &'s str,
    macros: &'s const_eval::MacroConstantMap,
    loop_bounds: &'s LoopBounds<'s>,
    scope: &'s name_writes::NameScope<'s>,
    function: Node<'t>,
    local_ints: &'s HashMap<String, i64>,
    /// `loop_counter_range` per `(loop, name)`, proved once per loop however
    /// many calls it holds.
    loop_ranges: HashMap<(usize, String), Option<ProvedCounter>>,
}

impl<'t> IntCallWalk<'_, 't> {
    /// A loop bound's value: a constant over the file's own macros, or over
    /// project constants `loop_bounds` admits as well.
    fn bound_int(&self, node: &Node) -> Option<i64> {
        if let Some(v) = constant_int(node, self.source, self.macros) {
            return Some(v);
        }
        let mut names = Vec::new();
        collect_identifier_texts(node, self.source, &mut names);
        if !names
            .iter()
            .all(|n| self.macros.contains_key(*n) || (self.loop_bounds.admits)(n))
        {
            return None;
        }
        const_eval::try_evaluate_expr(node, self.source, self.loop_bounds.constants)
    }

    /// Record the argument ranges of every call under `node`.
    fn collect(&mut self, node: &Node<'t>, callsite_int_args: &mut CallsiteIntRanges) {
        if node.kind() == "call_expression" {
            let callee = node
                .child_by_field_name("function")
                .filter(|f| f.kind() == "identifier")
                .map(|f| get_node_text(&f, self.source));
            if let (Some(callee), Some(args_node)) = (callee, node.child_by_field_name("arguments"))
            {
                let arg_vals: Vec<Option<(i64, i64)>> = args_node
                    .child_nodes()
                    .filter(|arg| !matches!(arg.kind(), "," | "(" | ")"))
                    .map(|arg| self.arg_range(&arg))
                    .collect();
                if !callee.is_empty() && !arg_vals.is_empty() {
                    callsite_int_args
                        .entry(callee.to_string())
                        .or_default()
                        .push(arg_vals);
                }
            }
        }
        for child in node.child_nodes() {
            self.collect(&child, callsite_int_args);
        }
    }

    /// The values one argument can hold. A `for` loop's counter holds what its
    /// loop proves; a local the body last set to a constant reads as that
    /// constant; anything else folds only over the macro constants, so a local
    /// the body set otherwise stays unknown.
    fn arg_range(&mut self, arg: &Node<'t>) -> Option<(i64, i64)> {
        if arg.kind() != "identifier" {
            return constant_int(arg, self.source, self.macros).map(|v| (v, v));
        }
        let name = get_node_text(arg, self.source);
        self.loop_counter_range(arg, name)
            .or_else(|| self.local_ints.get(name).map(|&v| (v, v)))
            .or_else(|| {
                self.macros
                    .contains_key(name)
                    .then(|| constant_int(arg, self.source, self.macros))
                    .flatten()
                    .map(|v| (v, v))
            })
    }

    /// The values `ident` (an occurrence of `name`) holds when it is the
    /// counter of a `for` loop whose body it sits in, and the loop proves them
    /// (`prove_loop_counter`). The nearest such loop decides: an inner loop
    /// over another counter is passed over, and the outer loop's body holds
    /// the inner one, so its writes are seen.
    fn loop_counter_range(&mut self, ident: &Node<'t>, name: &str) -> Option<(i64, i64)> {
        let mut inner = *ident;
        // One descent for the whole chain; a climb costs the depth a step.
        for node in ast_utils::ancestors(ident) {
            if node.id() == self.function.id() {
                return None;
            }
            if node.kind() == "for_statement"
                && node
                    .child_by_field_name("body")
                    .is_some_and(|b| b.id() == inner.id())
            {
                let key = (node.id(), name.to_string());
                let proved = match self.loop_ranges.get(&key) {
                    Some(proved) => *proved,
                    None => {
                        let proved = self.prove_loop_counter(&node, name);
                        self.loop_ranges.insert(key, proved);
                        proved
                    }
                };
                if let Some((range, decl)) = proved {
                    return (local_declaration_id(ident, name, self.source) == Some(decl))
                        .then_some(range);
                }
            }
            inner = node;
        }
        None
    }

    /// The range `for (v = A; v < B; v++) body` proves for `v` inside `body`,
    /// with the declaration `v` names: `[A, B - 1]` (`[A, B]` for `<=`).
    ///
    /// Proved only when every iteration starts from the initializer and only
    /// the update steps the counter upward: `A` and `B` are constants, the
    /// initializer is `v = A` or `T v = A`, the condition compares `v` with
    /// `B` and nothing else, the update is `v++`, `++v` or `v += c` with
    /// `c > 0`, `v`'s declared type holds `A` through `B + c` in every
    /// implementation the facts allow, `v` is a non-`static` local whose
    /// address the function never
    /// takes, and the body neither writes `v` nor holds a label a `goto` could
    /// enter by. A call can write `v` only as a macro, so the body may not
    /// pass `v` to a callee this file does not declare as a function, nor use
    /// a macro this file defines whose replacement names `v`. A loop that
    /// never runs proves nothing.
    fn prove_loop_counter(&self, for_node: &Node<'t>, name: &str) -> Option<ProvedCounter> {
        let source = self.source;
        let counter = loop_counter::counting_loop(
            for_node,
            name,
            &self.function,
            self.scope,
            source,
            &|n| self.bound_int(n),
        )?;
        let bound = self.bound_int(&counter.limit)?;
        let high = if counter.inclusive {
            bound
        } else {
            bound.checked_sub(1)?
        };
        if counter.low > high {
            return None;
        }
        // The counter's type must hold every value it takes, the one that ends
        // the loop included: `char i; i < 300` wraps and never ends.
        let counter_type =
            super::value_range::declaration_guaranteed_range(&counter.decl, source, self.macros)?;
        if counter.low < counter_type.min || high.checked_add(counter.step)? > counter_type.max {
            return None;
        }
        Some(((counter.low, high), counter.decl.id()))
    }
}

/// The text of every identifier under `node`.
fn collect_identifier_texts<'s>(node: &Node, source: &'s str, out: &mut Vec<&'s str>) {
    if node.kind() == "identifier" {
        out.push(get_node_text(node, source));
    }
    for child in node.child_nodes() {
        collect_identifier_texts(&child, source, out);
    }
}

/// Aggregate per-call-site buffer-size args into `callsite_param_buffer_size`.
///
/// For each parameter index, the summary records the MINIMUM element-count
/// buffer size only when *every* call site passes a pointer to a statically
/// sized buffer. If any call site passes an unresolvable buffer (a different
/// parameter, a non-constant allocation, an opaque expression) the parameter is
/// left unrecorded so the consuming rule stays conservative. Only a function
/// whose caller set is closed (`FunctionSummary::caller_set_is_closed`) is
/// recorded: an exported function, or a static one whose address escapes, has
/// callers the scan never collected, so we cannot prove the minimum over *all*
/// callers (ADR-0011). Header-declared functions are skipped as well.
pub(crate) fn aggregate_callsite_buf_args(
    callsite_buf_args: &HashMap<String, Vec<Vec<Option<usize>>>>,
    summaries: &mut HashMap<String, FunctionSummary>,
    header_declared: &HashSet<String>,
) {
    for (callee_name, call_sites) in callsite_buf_args {
        if header_declared.contains(callee_name) {
            continue;
        }
        if let Some(summary) = summaries.get_mut(callee_name) {
            if !summary.caller_set_is_closed() {
                continue;
            }
            let max_params = call_sites.iter().map(|v| v.len()).max().unwrap_or(0);
            for param_idx in 0..max_params {
                let mut min_size: Option<usize> = None;
                let mut any_site = false;
                let mut unresolved = false;
                for site in call_sites {
                    match site.get(param_idx) {
                        Some(Some(sz)) => {
                            any_site = true;
                            min_size = Some(min_size.map_or(*sz, |m: usize| m.min(*sz)));
                        }
                        // A call site that passes a non-buffer/unresolvable
                        // argument here means we can't bound this parameter.
                        Some(None) => {
                            unresolved = true;
                            break;
                        }
                        None => {}
                    }
                }
                if !unresolved && any_site {
                    if let Some(sz) = min_size {
                        summary.callsite_param_buffer_size.insert(param_idx, sz);
                    }
                }
            }
        }
    }
}

/// Aggregate per-call-site struct-field buffer sizes into
/// `callsite_param_field_buffer_size`.
///
/// For each parameter index, a field is recorded (with the MINIMUM
/// element-count size observed) only when *every* call site whose argument
/// at that position we could inspect resolved that specific field to a
/// known static buffer size. A call site whose argument isn't a plain
/// identifier, or whose identifier's field tracking never pinned this exact
/// field down, disqualifies the field entirely — the same "trust only when
/// every observed caller resolves" discipline as `aggregate_callsite_buf_args`,
/// just applied per field instead of per parameter. This is deliberately
/// stricter than `aggregate_callsite_field_null_states`'s voting scheme:
/// null-state suppression is lower-stakes, but a wrong buffer-size bound
/// here would silently suppress a real overflow (the exact risk class
/// commit 18cbff53 fixed for ARR30-C). And, like that aggregation, only for a
/// function whose caller set is closed (`FunctionSummary::caller_set_is_closed`).
pub(crate) fn aggregate_callsite_field_buffer_sizes(
    callsite_field_buf_args: &HashMap<String, Vec<Vec<HashMap<String, usize>>>>,
    summaries: &mut HashMap<String, FunctionSummary>,
    header_declared: &HashSet<String>,
) {
    for (callee_name, call_sites) in callsite_field_buf_args {
        if header_declared.contains(callee_name) {
            continue;
        }
        let Some(summary) = summaries.get_mut(callee_name) else {
            continue;
        };
        if !summary.caller_set_is_closed() {
            continue;
        }
        let max_params = call_sites.iter().map(|v| v.len()).max().unwrap_or(0);
        for param_idx in 0..max_params {
            // Union of field names ever reported at this param position,
            // across every call site.
            let mut field_names: HashSet<&str> = HashSet::new();
            for site in call_sites {
                if let Some(fields) = site.get(param_idx) {
                    field_names.extend(fields.keys().map(String::as_str));
                }
            }
            if field_names.is_empty() {
                continue;
            }

            let mut resolved: HashMap<String, usize> = HashMap::new();
            for field_name in field_names {
                let mut min_size: Option<usize> = None;
                let mut disqualified = false;
                for site in call_sites {
                    // A call with fewer args than max_params never provided
                    // anything at this position -- no bearing either way.
                    let Some(fields) = site.get(param_idx) else {
                        continue;
                    };
                    match fields.get(field_name) {
                        Some(&sz) => {
                            min_size = Some(min_size.map_or(sz, |m: usize| m.min(sz)));
                        }
                        // This call passed something at this position but
                        // didn't resolve this field -- disqualify.
                        None => {
                            disqualified = true;
                            break;
                        }
                    }
                }
                if !disqualified {
                    if let Some(sz) = min_size {
                        resolved.insert(field_name.to_string(), sz);
                    }
                }
            }
            if !resolved.is_empty() {
                summary
                    .callsite_param_field_buffer_size
                    .insert(param_idx, resolved);
            }
        }
    }
}

/// Aggregate per-call-site taint facts into `callsite_param_tainted` /
/// `callsite_param_taint_observed`.
///
/// For each parameter index, `callsite_param_taint_observed` is set whenever
/// at least one call site within the project passed an argument at that
/// position (regardless of taintedness); `callsite_param_tainted` is set
/// additionally when ANY such call site's argument was recognized as
/// tainted. Consulting both lets a rule tell "every observed caller passed
/// clean data" apart from "no caller was ever observed" — the latter must
/// stay conservative (e.g. a function only reachable through a function
/// pointer, or one with no callers visible in the scanned directories).
/// Header-declared functions are skipped, matching the other `callsite_*`
/// aggregations: external callers are unknowable.
///
/// "Every observed caller passed clean data" is a proof only over a closed
/// caller set (`FunctionSummary::caller_set_is_closed`, ADR-0011). For any
/// other function the visible callers are a sample, so the clean verdict is
/// never recorded; a tainted caller still is, since an unseen caller cannot
/// make a seen one's argument any less tainted. For such a function the two
/// sets are therefore equal, and "observed" reads as "observed tainted".
pub(crate) fn aggregate_callsite_taint_args(
    callsite_taint_args: &HashMap<String, Vec<Vec<bool>>>,
    summaries: &mut HashMap<String, FunctionSummary>,
    header_declared: &HashSet<String>,
) {
    for (callee_name, call_sites) in callsite_taint_args {
        if header_declared.contains(callee_name) {
            continue;
        }
        if let Some(summary) = summaries.get_mut(callee_name) {
            let closed = summary.caller_set_is_closed();
            let max_params = call_sites.iter().map(|v| v.len()).max().unwrap_or(0);
            for param_idx in 0..max_params {
                let mut any_site = false;
                let mut any_tainted = false;
                for site in call_sites {
                    if let Some(&tainted) = site.get(param_idx) {
                        any_site = true;
                        any_tainted |= tainted;
                    }
                }
                if any_site && (closed || any_tainted) {
                    summary.callsite_param_taint_observed.insert(param_idx);
                    if any_tainted {
                        summary.callsite_param_tainted.insert(param_idx);
                    }
                }
            }
        }
    }
}

/// Aggregate per-call-site argument-validation facts into
/// `callsite_param_validated`.
///
/// A parameter index is recorded only when every call site observed anywhere in
/// the scanned project guards the argument it passes there with a dominating
/// comparison, and at least one call site was observed. One unguarded site — or
/// one passing something other than a bare variable — disqualifies the position.
///
/// Only for a function whose caller set is closed
/// (`FunctionSummary::caller_set_is_closed`). This used to be a documented
/// exception that credited an exported function's in-tree callers too, for
/// seL4's validate-then-act pairs, which are declared in headers so the
/// `decode` half can reach the `invoke` half across a file boundary. ADR-0011
/// settles it the other way: checks made by every caller count only when no
/// caller can sit outside the scanned source, so an exported `invoke` is
/// reported on its own body.
pub(crate) fn aggregate_callsite_validated_args(
    callsite_validated_args: &HashMap<String, Vec<Vec<bool>>>,
    summaries: &mut HashMap<String, FunctionSummary>,
) {
    for (callee_name, call_sites) in callsite_validated_args {
        let Some(summary) = summaries.get_mut(callee_name) else {
            continue;
        };
        if !summary.caller_set_is_closed() {
            continue;
        }
        let max_params = call_sites.iter().map(|v| v.len()).max().unwrap_or(0);
        for param_idx in 0..max_params {
            let mut any_site = false;
            let mut all_guarded = true;
            for site in call_sites {
                // A call with fewer arguments than the widest site passed
                // nothing here, so it has no bearing either way.
                if let Some(&guarded) = site.get(param_idx) {
                    any_site = true;
                    all_guarded &= guarded;
                }
            }
            if any_site && all_guarded {
                summary.callsite_param_validated.insert(param_idx);
            }
        }
    }
}

/// Real (non-punctuation) arguments of a call's `arguments` node, in order.
fn real_call_args<'a>(arguments: &Node<'a>) -> Vec<Node<'a>> {
    arguments
        .child_nodes()
        .filter(|a| !matches!(a.kind(), "," | "(" | ")"))
        .collect()
}

/// Extract the base variable name from a destination expression, unwrapping
/// casts/parens/binary-offset/address-of/deref — mirrors
/// `fio30_c::FormatStringAnalyzer::get_base_variable`, needed here because
/// prescan has no access to that per-rule analyzer.
fn taint_dest_base_var(node: &Node, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" => Some(node.utf8_text(source.as_bytes()).unwrap_or("").to_string()),
        "cast_expression" => node
            .child_by_field_name("value")
            .and_then(|v| taint_dest_base_var(&v, source)),
        "parenthesized_expression" => {
            for child in node.child_nodes() {
                if !matches!(child.kind(), "(" | ")") {
                    return taint_dest_base_var(&child, source);
                }
            }
            None
        }
        "binary_expression" => node
            .child_by_field_name("left")
            .and_then(|l| taint_dest_base_var(&l, source)),
        "subscript_expression" | "pointer_expression" | "unary_expression" => {
            if let Some(base) = node.child(0) {
                if base.kind() == "&" || base.kind() == "*" {
                    if let Some(actual) = node.child(1) {
                        return taint_dest_base_var(&actual, source);
                    }
                }
                taint_dest_base_var(&base, source)
            } else if let Some(arg) = node.child_by_field_name("argument") {
                taint_dest_base_var(&arg, source)
            } else {
                None
            }
        }
        _ => {
            for child in node.child_nodes() {
                if child.kind() == "identifier" {
                    return Some(child.utf8_text(source.as_bytes()).unwrap_or("").to_string());
                }
            }
            None
        }
    }
}

/// Resolve a function name through file-scope macro aliases (e.g.
/// `#define GETENV getenv`), matching `fio30_c::FormatStringAnalyzer::
/// resolve_func_name`. Without this, Juliet's `GETENV`-aliased taint sources
/// (used throughout the CWE-134 "environment" source variants) never match
/// `ENV03_TAINT_SOURCE_FUNCTIONS`, silently losing taint at the source.
fn resolve_taint_func_name<'a>(name: &'a str, aliases: &'a HashMap<String, String>) -> &'a str {
    aliases.get(name).map(|s| s.as_str()).unwrap_or(name)
}

/// True if `node` resolves to data tracked as tainted: a variable already in
/// `tainted`, the literal `argv` array/identifier, or a direct call to a
/// known taint-source function (resolved through `aliases`). Recurses into
/// other expression shapes to find a tainted sub-expression.
fn taint_arg_is_tainted(
    node: &Node,
    source: &str,
    aliases: &HashMap<String, String>,
    tainted: &HashSet<String>,
) -> bool {
    match node.kind() {
        "identifier" => {
            let name = node.utf8_text(source.as_bytes()).unwrap_or("");
            tainted.contains(name) || name == "argv"
        }
        "call_expression" => node
            .child_by_field_name("function")
            .map(|f| {
                let raw = f.utf8_text(source.as_bytes()).unwrap_or("");
                let name = resolve_taint_func_name(raw, aliases);
                function_summary::ENV03_TAINT_SOURCE_FUNCTIONS.contains(&name)
            })
            .unwrap_or(false),
        "subscript_expression" => {
            if let Some(base) = node.child(0) {
                if base.kind() == "identifier" {
                    let name = base.utf8_text(source.as_bytes()).unwrap_or("");
                    return tainted.contains(name) || name == "argv";
                }
            }
            false
        }
        _ => {
            for child in node.child_nodes() {
                if taint_arg_is_tainted(&child, source, aliases, tainted) {
                    return true;
                }
            }
            false
        }
    }
}

/// Record taint facts implied by a single call expression into `tainted`:
/// input functions that write through a destination argument (fgets/recv/
/// scanf family), and string-copy/format functions that propagate taint from
/// a source argument into the destination. Mirrors
/// `fio30_c::FormatStringAnalyzer::process_string_manipulation_call`.
fn mark_taint_from_call(
    call: &Node,
    source: &str,
    aliases: &HashMap<String, String>,
    tainted: &mut HashSet<String>,
) {
    let Some(function) = call.child_by_field_name("function") else {
        return;
    };
    if function.kind() != "identifier" {
        return;
    }
    let raw_name = function.utf8_text(source.as_bytes()).unwrap_or("");
    let func_name = resolve_taint_func_name(raw_name, aliases);
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return;
    };
    let args = real_call_args(&arguments);

    match func_name {
        "fgets" | "fgetws" | "gets" | "getline" | "fread" | "read" => {
            if let Some(dest) = args.first() {
                if let Some(name) = taint_dest_base_var(dest, source) {
                    tainted.insert(name);
                }
            }
        }
        "recv" | "recvfrom" | "recvmsg" => {
            if let Some(dest) = args.get(1) {
                if let Some(name) = taint_dest_base_var(dest, source) {
                    tainted.insert(name);
                }
            }
        }
        "scanf" | "fscanf" | "sscanf" | "wscanf" | "fwscanf" | "swscanf" => {
            let start = if matches!(func_name, "sscanf" | "swscanf") {
                2
            } else {
                1
            };
            for arg in args.iter().skip(start) {
                if let Some(name) = taint_dest_base_var(arg, source) {
                    tainted.insert(name);
                }
            }
        }
        "strcpy" | "strcat" | "sprintf" | "snprintf" | "strncpy" | "strncat" | "wcscpy"
        | "wcscat" | "wcsncpy" | "wcsncat" | "swprintf" | "_snwprintf"
            if !args.is_empty() =>
        {
            let any_source_tainted = args
                .iter()
                .skip(1)
                .any(|a| taint_arg_is_tainted(a, source, aliases, tainted));
            if any_source_tainted {
                if let Some(name) = taint_dest_base_var(&args[0], source) {
                    tainted.insert(name);
                }
            }
        }
        _ => {}
    }
}

/// Record taint implied by a plain assignment/initialization: if the RHS is
/// itself tainted (per `taint_arg_is_tainted`), the LHS variable becomes
/// tainted too. Handles both `assignment_expression` and `init_declarator`.
fn mark_taint_from_assignment_like(
    node: &Node,
    source: &str,
    aliases: &HashMap<String, String>,
    tainted: &mut HashSet<String>,
) {
    let (lhs, rhs) = match node.kind() {
        "assignment_expression" => (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ),
        "init_declarator" => (
            node.child_by_field_name("declarator"),
            node.child_by_field_name("value"),
        ),
        _ => return,
    };
    let (Some(lhs), Some(rhs)) = (lhs, rhs) else {
        return;
    };
    let Some(name) = taint_dest_base_var(&lhs, source) else {
        return;
    };
    if taint_arg_is_tainted(&rhs, source, aliases, tainted) {
        tainted.insert(name);
    }
}

/// Single traversal pass recording every taint fact directly visible in
/// `node`'s subtree into `tainted`. Not flow-sensitive (matches the rest of
/// prescan's local-variable heuristics, e.g. `collect_local_var_int_values`):
/// facts are gathered regardless of statement order, then
/// `collect_local_tainted_vars` reruns this to a fixpoint so a chain
/// (`x = fgets(...); y = x; sink(y);`) resolves however it is ordered.
fn collect_taint_pass(
    node: &Node,
    source: &str,
    aliases: &HashMap<String, String>,
    tainted: &mut HashSet<String>,
) {
    match node.kind() {
        "call_expression" => mark_taint_from_call(node, source, aliases, tainted),
        "assignment_expression" | "init_declarator" => {
            mark_taint_from_assignment_like(node, source, aliases, tainted)
        }
        _ => {}
    }
    for child in node.child_nodes() {
        collect_taint_pass(&child, source, aliases, tainted);
    }
}

/// Compute the set of local variable names within `body` that are tainted by
/// a known taint source (fgets/recv/scanf/getenv/... or `argv`), including
/// propagation chains through plain assignment and string-copy/format
/// calls. Scoped to a single function body — this feeds
/// `collect_callsite_taint_args_from_tree`'s per-call-site taint check, not a
/// standalone taint model.
fn collect_local_tainted_vars(
    body: &Node,
    source: &str,
    aliases: &HashMap<String, String>,
) -> HashSet<String> {
    let mut tainted = HashSet::new();
    // Until the set stops growing, not for a fixed count: a pass only adds
    // names, so this ends within one pass per name in the body, and stopping
    // early would leave the tail of a chain untainted, its call site
    // recorded as passing clean data.
    loop {
        let before = tainted.len();
        collect_taint_pass(body, source, aliases, &mut tainted);
        if tainted.len() == before {
            break;
        }
    }
    tainted
}

/// Walk call expressions in a function body, recording per-argument taint
/// facts (via `tainted_vars`, already resolved for this function) keyed by
/// callee name. Mirrors `collect_int_calls_in_node`/`collect_buf_calls_in_node`,
/// including the call through a local function pointer, recorded under the
/// function bound to it (`funcptr_bindings`): without it, Juliet's variant-44
/// sink, reached only as `funcPtr(data)`, has no observed call site at all.
fn collect_taint_calls_in_node(
    node: &Node,
    source: &str,
    aliases: &HashMap<String, String>,
    tainted_vars: &HashSet<String>,
    funcptr_bindings: &HashMap<String, String>,
    callsite_taint_args: &mut HashMap<String, Vec<Vec<bool>>>,
) {
    if node.kind() == "call_expression" {
        if let Some(function) = node.child_by_field_name("function") {
            if function.kind() == "identifier" {
                let raw_callee = function.utf8_text(source.as_bytes()).unwrap_or("");
                let callee = funcptr_bindings
                    .get(raw_callee)
                    .map(String::as_str)
                    .unwrap_or(raw_callee);
                if !callee.is_empty() {
                    if let Some(args_node) = node.child_by_field_name("arguments") {
                        let args = real_call_args(&args_node);
                        if !args.is_empty() {
                            let arg_taint: Vec<bool> = args
                                .iter()
                                .map(|a| taint_arg_is_tainted(a, source, aliases, tainted_vars))
                                .collect();
                            callsite_taint_args
                                .entry(callee.to_string())
                                .or_default()
                                .push(arg_taint);
                        }
                    }
                }
            }
        }
    }
    for child in node.child_nodes() {
        collect_taint_calls_in_node(
            &child,
            source,
            aliases,
            tainted_vars,
            funcptr_bindings,
            callsite_taint_args,
        );
    }
}

/// Collect per-call-site taint facts from a translation unit, keyed by callee
/// name. Mirrors `collect_callsite_int_args_from_tree`: for each function
/// definition, resolves the function's own locally-tainted variables first
/// (`collect_local_tainted_vars`), then walks its calls recording, for each
/// argument, whether it resolves to tainted data. `aliases` resolves
/// file-scope macro function aliases (e.g. `#define GETENV getenv`) so
/// macro-wrapped taint sources are still recognized.
pub(crate) fn collect_callsite_taint_args_from_tree(
    node: &Node,
    source: &str,
    aliases: &HashMap<String, String>,
    callsite_taint_args: &mut HashMap<String, Vec<Vec<bool>>>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "function_definition" => {
                if let Some(body) = child.child_by_field_name("body") {
                    let tainted_vars = collect_local_tainted_vars(&body, source, aliases);
                    let funcptr_bindings = collect_funcptr_bindings(&body, source);
                    collect_taint_calls_in_node(
                        &body,
                        source,
                        aliases,
                        &tainted_vars,
                        &funcptr_bindings,
                        callsite_taint_args,
                    );
                }
            }
            kind if wraps_definitions(kind) => {
                collect_callsite_taint_args_from_tree(&child, source, aliases, callsite_taint_args);
            }
            _ => {}
        }
    }
}

/// Maximum buffer-size propagation passes. Each pass resolves one additional
/// forwarding hop (`a → b → c …`); Juliet's deepest chain is 5 (variant 54).
const MAX_BUFFER_PROP_PASSES: usize = 6;

/// Per-callee call-site buffer-size arguments, keyed by callee name.
type CalleeBufArgs = HashMap<String, Vec<Vec<Option<usize>>>>;

/// Propagate parameter buffer sizes through forwarding chains.
///
/// The first aggregation only resolves parameters whose callers pass a *local*
/// buffer. Relay functions (`void mid(char *p) { low(p); }`) forward a parameter
/// whose size is unknown until `mid`'s own callers are resolved. This pass
/// re-collects call-site buffer args with each function's parameters seeded from
/// the sizes proven so far, then re-aggregates — repeating until the bounds
/// stop changing. A fresh re-collection each pass (rather than accumulating)
/// keeps the sound "every caller passes a known buffer" invariant intact.
fn propagate_param_buffer_sizes(
    source_files: &[PathBuf],
    file_functions: &HashMap<PathBuf, Vec<String>>,
    parser: &mut CParser,
    summaries: &mut HashMap<String, FunctionSummary>,
    header_declared: &HashSet<String>,
    scoped_by_file: &HashMap<String, HashSet<String>>,
) {
    // This pass only ever creates a new bound by forwarding an already-bounded
    // parameter onward, so the first propagating edge must already exist: a
    // function whose buffer-bounded parameter index is also a key in its
    // param_passthroughs. If none exists, no later pass can add anything either
    // (new bounds arise only from such edges), so skip the (per-pass, all-files)
    // re-parse entirely. Gating on bare param-forwarding was too broad — most
    // CWE dirs forward *some* parameter, so non-buffer CWEs paid the re-parse
    // for nothing (observed via a timing metric: non-buffer CWE-78
    // +163s / CWE-190 +54s with zero FP change).
    let has_forwardable_buffer = summaries.values().any(|s| {
        s.callsite_param_buffer_size
            .keys()
            .any(|p| s.param_passthroughs.contains_key(p))
    });
    if !has_forwardable_buffer {
        return;
    }

    // Per-file cache of collected callsite buffer args. A file's collected
    // result only changes once one of ITS OWN functions gets newly seeded
    // (its body can then resolve a forwarded parameter it couldn't before);
    // otherwise re-parsing it re-derives the same result already cached. The
    // full `fresh` map merges every file's cached result each pass, not just
    // the ones re-parsed this pass -- re-parsing only a subset must never
    // drop a still-valid contribution from an untouched file (an earlier fix did,
    // regressing STR31-C: functions bound only via a direct-buffer call in a
    // non-forwarder file lost that bound the first time their file wasn't
    // reprocessed).
    let mut per_file_cache: HashMap<PathBuf, CalleeBufArgs> = HashMap::new();

    for _pass in 0..MAX_BUFFER_PROP_PASSES {
        let seeds: HashMap<String, HashMap<usize, usize>> = summaries
            .iter()
            .filter(|(_, s)| !s.callsite_param_buffer_size.is_empty())
            .map(|(name, s)| (name.clone(), s.callsite_param_buffer_size.clone()))
            .collect();
        if seeds.is_empty() {
            return;
        }

        // On the first pass every file is unresolved-relative-to-seeds, so
        // parse them all. Afterward, only files defining a seeded (forwarder)
        // function can produce a *different* result than what's cached.
        let relevant_files: Vec<&PathBuf> = if per_file_cache.is_empty() {
            source_files.iter().collect()
        } else {
            source_files
                .iter()
                .filter(|f| {
                    // A file-scoped function is seeded under its own file's
                    // key, so ask for both spellings or the file that forwards
                    // it never gets re-parsed.
                    let file_key = crate::analyze::compile_commands::real_path(f);
                    let scope: FileScope<'_> = scoped_by_file
                        .get(&file_key)
                        .map(|names| (file_key.as_str(), names));
                    file_functions.get(f.as_path()).is_some_and(|fns| {
                        fns.iter()
                            .any(|n| seeds.contains_key(&scoped_name(scope, n)))
                    })
                })
                .collect()
        };

        // Every path to one file (a tree that links one amalgamation into each
        // of its examples) collects the same sites under the same seeds, so a
        // pass parses it once and gives each path its own copy, which keeps
        // each path's call sites counted as before.
        let mut collected_this_pass: HashMap<String, Option<CalleeBufArgs>> = HashMap::new();
        for file_path in relevant_files {
            let file_key = crate::analyze::compile_commands::real_path(file_path);
            if let Some(collected) = collected_this_pass.get(&file_key) {
                if let Some(file_fresh) = collected {
                    per_file_cache.insert(file_path.clone(), file_fresh.clone());
                }
                continue;
            }
            #[cfg(test)]
            BUFFER_ARG_COLLECTIONS.with(|c| c.borrow_mut().push(file_key.clone()));
            let Ok((tree, source)) = parser.parse_file(&file_path.to_string_lossy()) else {
                collected_this_pass.insert(file_key, None);
                continue;
            };
            {
                let root = tree.root_node();
                let scope: FileScope<'_> = scoped_by_file
                    .get(&file_key)
                    .map(|names| (file_key.as_str(), names));
                let mut file_fresh = HashMap::new();
                collect_callsite_buf_args_with_param_sizes(
                    &root,
                    &source,
                    &seeds,
                    scope,
                    &mut file_fresh,
                );
                if let Some((_, names)) = scope {
                    file_fresh = file_fresh
                        .into_iter()
                        .map(|(callee, sites)| {
                            (scoped_callee(names, Some(file_key.as_str()), callee), sites)
                        })
                        .collect();
                }
                collected_this_pass.insert(file_key.clone(), Some(file_fresh.clone()));
                per_file_cache.insert(file_path.clone(), file_fresh);
            }
        }

        let mut fresh: HashMap<String, Vec<Vec<Option<usize>>>> = HashMap::new();
        for file_map in per_file_cache.values() {
            for (callee, sites) in file_map {
                fresh
                    .entry(callee.clone())
                    .or_default()
                    .extend(sites.iter().cloned());
            }
        }

        for summary in summaries.values_mut() {
            summary.callsite_param_buffer_size.clear();
        }
        aggregate_callsite_buf_args(&fresh, summaries, header_declared);

        let converged = summaries.iter().all(|(name, s)| {
            seeds
                .get(name)
                .map(|m| m == &s.callsite_param_buffer_size)
                .unwrap_or(s.callsite_param_buffer_size.is_empty())
        });
        if converged {
            return;
        }
    }
}

/// Like [`collect_callsite_buf_args_from_tree`], but seeds each function's
/// parameters with the buffer sizes proven by a prior pass, so a forwarded
/// parameter (`low(p)`) resolves to the size flowing into `p`.
fn collect_callsite_buf_args_with_param_sizes(
    node: &Node,
    source: &str,
    param_sizes: &HashMap<String, HashMap<usize, usize>>,
    scope: FileScope<'_>,
    callsite_buf_args: &mut HashMap<String, Vec<Vec<Option<usize>>>>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "function_definition" => {
                if let Some(body) = child.child_by_field_name("body") {
                    let mut local_bufs = collect_local_buffer_sizes(&body, source);
                    if let Some(func_name) = extract_function_name(&child, source) {
                        if let Some(param_map) = param_sizes.get(&scoped_name(scope, &func_name)) {
                            let param_names = function_summary::collect_param_names(&child, source);
                            for (idx, name) in param_names.iter().enumerate() {
                                if let Some(sz) = param_map.get(&idx) {
                                    // A local declaration/reassignment of the
                                    // same name takes precedence over the seed.
                                    local_bufs.entry(name.clone()).or_insert(*sz);
                                }
                            }
                        }
                    }
                    // This relay pass only propagates scalar buffer
                    // sizes forwarded through a parameter; field sizes
                    // aren't threaded through it, so the
                    // collected field data (and its strict input map)
                    // is discarded here.
                    let mut unused_field_buf_args = HashMap::new();
                    collect_buf_calls_in_node(
                        &body,
                        source,
                        &local_bufs,
                        &HashMap::new(),
                        callsite_buf_args,
                        &mut unused_field_buf_args,
                    );
                }
            }
            kind if wraps_definitions(kind) => {
                collect_callsite_buf_args_with_param_sizes(
                    &child,
                    source,
                    param_sizes,
                    scope,
                    callsite_buf_args,
                );
            }
            _ => {}
        }
    }
}

/// Collect per-call-site buffer-size arguments from a translation unit, keyed
/// by callee name. Mirrors [`collect_callsite_int_args_from_tree`] but resolves
/// each argument to the element-count size of the buffer it points at (when
/// known), tracking local array declarations, allocations and pointer aliases.
pub(crate) fn collect_callsite_buf_args_from_tree(
    node: &Node,
    source: &str,
    callsite_buf_args: &mut HashMap<String, Vec<Vec<Option<usize>>>>,
    callsite_field_buf_args: &mut HashMap<String, Vec<Vec<HashMap<String, usize>>>>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "function_definition" => {
                if let Some(body) = child.child_by_field_name("body") {
                    let local_bufs = collect_local_buffer_sizes(&body, source);
                    let strict_local_bufs = collect_local_buffer_sizes_strict(&body, source);
                    collect_buf_calls_in_node(
                        &body,
                        source,
                        &local_bufs,
                        &strict_local_bufs,
                        callsite_buf_args,
                        callsite_field_buf_args,
                    );
                }
            }
            kind if wraps_definitions(kind) => {
                collect_callsite_buf_args_from_tree(
                    &child,
                    source,
                    callsite_buf_args,
                    callsite_field_buf_args,
                );
            }
            _ => {}
        }
    }
}

/// Build a map of local variable → element-count buffer size for a function
/// body, processing declarations, allocations and pointer aliases in source
/// order (last write wins). Resolves the Juliet caller pattern
/// `p = (char*)ALLOCA(N*sizeof(char)); data = p; sink(data);`.
fn collect_local_buffer_sizes(body: &Node, source: &str) -> HashMap<String, usize> {
    let mut sizes = HashMap::new();
    collect_buf_sizes_in_node(body, source, &mut sizes, false);
    sizes
}

/// Like [`collect_local_buffer_sizes`], but in `strict` mode: rejects an
/// allocation call whose argument has no `sizeof` in it at all.
/// A bare `ALLOCA(10)`/`malloc(10)` is a byte count; treating it as an
/// element count (as the default, non-strict mode does, for a destination
/// this codebase's other consumers already trust) is correct only when the
/// pointee is exactly 1 byte wide. Used exclusively to populate struct-field
/// buffer sizes (`myStruct.field = data;`), because a struct field's pointee
/// can be any type -- accepting that ambiguity there would let CWE-131's own
/// bug class ("Incorrect Calculation of Buffer Size": `int *p = (int
/// *)ALLOCA(10);` allocates 10 BYTES, not 10 ints) prove a genuinely
/// undersized buffer "safe". Kept as a fully separate map/pass rather than
/// tightening `resolve_buffer_size_expr` itself, so the existing (already
/// benchmarked) direct-parameter buffer-size consumers are untouched.
fn collect_local_buffer_sizes_strict(body: &Node, source: &str) -> HashMap<String, usize> {
    let mut sizes = HashMap::new();
    collect_buf_sizes_in_node(body, source, &mut sizes, true);
    sizes
}

fn collect_buf_sizes_in_node(
    node: &Node,
    source: &str,
    sizes: &mut HashMap<String, usize>,
    strict: bool,
) {
    match node.kind() {
        "declaration" => collect_buf_sizes_from_declaration(node, source, sizes, strict),
        "assignment_expression" => {
            collect_buf_sizes_from_assignment(node, source, sizes, strict);
            for child in node.child_nodes() {
                collect_buf_sizes_in_node(&child, source, sizes, strict);
            }
        }
        _ => {
            for child in node.child_nodes() {
                collect_buf_sizes_in_node(&child, source, sizes, strict);
            }
        }
    }
}

/// Handles `char buf[100];` and `char *p = alloc(...);`-style declarations
/// for [`collect_buf_sizes_in_node`].
fn collect_buf_sizes_from_declaration(
    node: &Node,
    source: &str,
    sizes: &mut HashMap<String, usize>,
    strict: bool,
) {
    for child in node.child_nodes() {
        match child.kind() {
            // `char buf[100];` (no initializer)
            "array_declarator" => {
                if let (Some(name), Some(sz)) = (
                    array_declarator_name(&child, source),
                    array_declarator_size(&child, source),
                ) {
                    sizes.insert(name, sz);
                }
            }
            // `char *p = alloc(...);` or `char buf[100] = "";`
            "init_declarator" => {
                let Some(decl) = child.child_by_field_name("declarator") else {
                    continue;
                };
                let name = extract_init_decl_name(&decl, source);
                if name.is_empty() {
                    continue;
                }
                let from_array = array_declarator_size(&decl, source);
                let from_value = child
                    .child_by_field_name("value")
                    .and_then(|v| resolve_buffer_size_expr(&v, source, sizes, strict));
                if let Some(sz) = from_array.or(from_value) {
                    sizes.insert(name, sz);
                }
            }
            _ => {}
        }
    }
}

/// Handles `data = expr;` and `myStruct.field = expr;`-style assignments
/// for [`collect_buf_sizes_in_node`]. The field-expression case is stored
/// under the dotted key "myStruct.field" (reuses the null-state dotted-key
/// convention, see `assign_field_state`) so a later call passing `myStruct`
/// by value can recover the field's buffer size even though the sink
/// function's own body never sees this assignment (Juliet flow
/// variant 67: struct passed across files).
fn collect_buf_sizes_from_assignment(
    node: &Node,
    source: &str,
    sizes: &mut HashMap<String, usize>,
    strict: bool,
) {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };

    let key = match left.kind() {
        "identifier" => left.utf8_text(source.as_bytes()).unwrap_or("").to_string(),
        "field_expression" => {
            let (Some(base), Some(field)) = (
                left.child_by_field_name("argument"),
                left.child_by_field_name("field"),
            ) else {
                return;
            };
            if base.kind() != "identifier" {
                return;
            }
            let base_name = base.utf8_text(source.as_bytes()).unwrap_or("");
            let field_name = field.utf8_text(source.as_bytes()).unwrap_or("");
            if base_name.is_empty() || field_name.is_empty() {
                return;
            }
            format!("{}.{}", base_name, field_name)
        }
        _ => return,
    };
    if key.is_empty() {
        return;
    }

    match resolve_buffer_size_expr(&right, source, sizes, strict) {
        Some(sz) => {
            sizes.insert(key, sz);
        }
        // Reassigned from an unknown buffer — drop the alias.
        None => {
            sizes.remove(&key);
        }
    }
}

/// Resolve an expression to the element-count size of the buffer it denotes:
/// an allocation call, a pointer alias to a known buffer, or a cast/paren
/// wrapper around either. `strict` rejects an allocation call whose
/// argument has no `sizeof` in it (see `collect_local_buffer_sizes_strict`).
fn resolve_buffer_size_expr(
    node: &Node,
    source: &str,
    sizes: &HashMap<String, usize>,
    strict: bool,
) -> Option<usize> {
    match node.kind() {
        "identifier" => {
            let name = node.utf8_text(source.as_bytes()).ok()?;
            sizes.get(name).copied()
        }
        "cast_expression" => {
            let value = node.child_by_field_name("value")?;
            resolve_buffer_size_expr(&value, source, sizes, strict)
        }
        "parenthesized_expression" => {
            for child in node.child_nodes() {
                if !matches!(child.kind(), "(" | ")") {
                    return resolve_buffer_size_expr(&child, source, sizes, strict);
                }
            }
            None
        }
        "call_expression" => {
            let function = node.child_by_field_name("function")?;
            if function.kind() != "identifier" {
                return None;
            }
            let callee = function.utf8_text(source.as_bytes()).ok()?;
            if !crate::analyze::buffer_size::ALLOC_FUNCTIONS.contains(&callee) {
                return None;
            }
            let args = node.child_by_field_name("arguments")?;
            // Inner text of the argument list, minus the enclosing parentheses.
            let args_text = args.utf8_text(source.as_bytes()).ok()?;
            let inner = args_text
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
                .unwrap_or(args_text);
            // In strict mode, a bare byte count with no `sizeof`
            // at all is ambiguous for an arbitrary-typed pointee -- see
            // `collect_local_buffer_sizes_strict`.
            if strict && !inner.contains("sizeof") {
                return None;
            }
            crate::analyze::buffer_size::alloc_call_element_count(callee, inner)
        }
        _ => None,
    }
}

/// Extract the variable name from an `array_declarator` (`buf` in `buf[100]`).
fn array_declarator_name(node: &Node, source: &str) -> Option<String> {
    let inner = node.child_by_field_name("declarator")?;
    if inner.kind() == "identifier" {
        Some(inner.utf8_text(source.as_bytes()).ok()?.to_string())
    } else {
        Some(extract_init_decl_name(&inner, source)).filter(|s| !s.is_empty())
    }
}

/// Extract the constant element count from an `array_declarator` size, if the
/// declarator is an array with a compile-time-constant dimension.
fn array_declarator_size(node: &Node, source: &str) -> Option<usize> {
    if node.kind() != "array_declarator" {
        return None;
    }
    let size = node.child_by_field_name("size")?;
    let text = size.utf8_text(source.as_bytes()).ok()?;
    crate::analyze::buffer_size::extract_numeric_value(text)
}

/// Walk call expressions in a function body, recording the element-count buffer
/// size of each pointer argument (or `None` when it cannot be resolved), plus
/// any struct-field buffer sizes reachable through each identifier
/// argument.
fn collect_buf_calls_in_node(
    node: &Node,
    source: &str,
    local_bufs: &HashMap<String, usize>,
    strict_local_bufs: &HashMap<String, usize>,
    callsite_buf_args: &mut HashMap<String, Vec<Vec<Option<usize>>>>,
    callsite_field_buf_args: &mut HashMap<String, Vec<Vec<HashMap<String, usize>>>>,
) {
    let funcptr_bindings = collect_funcptr_bindings(node, source);
    collect_buf_calls_in_node_with_bindings(
        node,
        source,
        local_bufs,
        strict_local_bufs,
        &funcptr_bindings,
        callsite_buf_args,
        callsite_field_buf_args,
    );
}

/// Collect known struct-field buffer sizes (`arg.field`) for an identifier
/// argument, keyed by bare field name -- the buffer-size analog of
/// `collect_arg_field_states`.
fn collect_arg_buf_field_sizes(
    arg: &Node,
    source: &str,
    local_bufs: &HashMap<String, usize>,
) -> HashMap<String, usize> {
    let mut fields = HashMap::new();
    if arg.kind() == "identifier" {
        let arg_name = arg.utf8_text(source.as_bytes()).unwrap_or("");
        let prefix = format!("{}.", arg_name);
        for (key, &sz) in local_bufs {
            if let Some(field_name) = key.strip_prefix(&prefix) {
                fields.insert(field_name.to_string(), sz);
            }
        }
    }
    fields
}

/// Build a map of local variable → function name for variables bound to a
/// function (via declaration initializer or plain assignment), so a call
/// through a function pointer (`funcPtr(data)` after `funcPtr = badSink;`)
/// resolves to the real callee name instead of the pointer variable's own
/// name. Juliet flow variant 44 routes sink invocation through exactly this
/// pattern; without it, the call is recorded under "funcPtr" and never
/// merges into the real sink's `callsite_param_buffer_size`.
fn collect_funcptr_bindings(node: &Node, source: &str) -> HashMap<String, String> {
    let mut bindings = HashMap::new();
    collect_funcptr_bindings_in_node(node, source, &mut bindings);
    bindings
}

fn collect_funcptr_bindings_in_node(
    node: &Node,
    source: &str,
    bindings: &mut HashMap<String, String>,
) {
    match node.kind() {
        "init_declarator" => {
            if let (Some(decl), Some(value)) = (
                node.child_by_field_name("declarator"),
                node.child_by_field_name("value"),
            ) {
                if value.kind() == "identifier" {
                    let name = ast_utils::get_identifier_from_declarator(&decl, source);
                    let target = value.utf8_text(source.as_bytes()).unwrap_or("");
                    if !name.is_empty() && !target.is_empty() {
                        bindings.insert(name, target.to_string());
                    }
                }
            }
        }
        "assignment_expression" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                if left.kind() == "identifier" && right.kind() == "identifier" {
                    let name = left.utf8_text(source.as_bytes()).unwrap_or("");
                    let target = right.utf8_text(source.as_bytes()).unwrap_or("");
                    if !name.is_empty() && !target.is_empty() {
                        bindings.insert(name.to_string(), target.to_string());
                    }
                }
            }
        }
        _ => {}
    }
    for child in node.child_nodes() {
        collect_funcptr_bindings_in_node(&child, source, bindings);
    }
}

fn collect_buf_calls_in_node_with_bindings(
    node: &Node,
    source: &str,
    local_bufs: &HashMap<String, usize>,
    strict_local_bufs: &HashMap<String, usize>,
    funcptr_bindings: &HashMap<String, String>,
    callsite_buf_args: &mut HashMap<String, Vec<Vec<Option<usize>>>>,
    callsite_field_buf_args: &mut HashMap<String, Vec<Vec<HashMap<String, usize>>>>,
) {
    if node.kind() == "call_expression" {
        if let Some(function) = node.child_by_field_name("function") {
            if function.kind() == "identifier" {
                let raw_callee = function.utf8_text(source.as_bytes()).unwrap_or("");
                let callee = funcptr_bindings
                    .get(raw_callee)
                    .map(String::as_str)
                    .unwrap_or(raw_callee);
                if !callee.is_empty() {
                    if let Some(args_node) = node.child_by_field_name("arguments") {
                        let mut arg_sizes = Vec::new();
                        let mut arg_field_sizes = Vec::new();
                        let mut has_field_sizes = false;
                        for arg in args_node.child_nodes() {
                            if matches!(arg.kind(), "," | "(" | ")") {
                                continue;
                            }
                            let sz = if arg.kind() == "identifier" {
                                let name = arg.utf8_text(source.as_bytes()).unwrap_or("");
                                local_bufs.get(name).copied()
                            } else {
                                None
                            };
                            arg_sizes.push(sz);

                            let fields =
                                collect_arg_buf_field_sizes(&arg, source, strict_local_bufs);
                            has_field_sizes |= !fields.is_empty();
                            arg_field_sizes.push(fields);
                        }
                        if !arg_sizes.is_empty() {
                            callsite_buf_args
                                .entry(callee.to_string())
                                .or_default()
                                .push(arg_sizes);
                        }
                        if has_field_sizes {
                            callsite_field_buf_args
                                .entry(callee.to_string())
                                .or_default()
                                .push(arg_field_sizes);
                        }
                    }
                }
            }
        }
    }
    for child in node.child_nodes() {
        collect_buf_calls_in_node_with_bindings(
            &child,
            source,
            local_bufs,
            strict_local_bufs,
            funcptr_bindings,
            callsite_buf_args,
            callsite_field_buf_args,
        );
    }
}

/// Second pass: propagate parameter null states through relay functions.
///
/// After the first aggregation, each function has `callsite_param_null_states` derived
/// from its direct callers. However, relay functions (which forward parameters to callees
/// without modification) produce Unknown at those call sites because function parameters
/// aren't in `local_states`.
///
/// This pass re-parses source files, seeds each function's parameter names with their
/// aggregated null states, and re-collects callsite args. Then re-aggregates to propagate
/// the states one level deeper through the call chain.
/// Safety bound on propagation passes. **Not** the stopping rule -- the loop
/// below stops when a pass changes nothing, and this only exists so a future
/// non-monotonicity cannot spin forever.
///
/// It used to be 3, chosen on the reasoning that "most real-world code has at
/// most 2-3 relay hops". Each pass resolves one more hop, so that silently
/// truncated every deeper chain: the loop hit the bound with work still
/// outstanding and the convergence check never got to fire, leaving parameter
/// states describing where the loop stopped rather than what the analyzer can
/// prove. Measured passes-to-convergence over the twelve pinned corpora: lua
/// 19, valkey 13, curl 12, hostap 12, sqlite 10, pureftpd 7, mbedtls 7, raylib
/// 7, mosquitto 6, ventoy 5 (libcrc and sel4 return earlier still). At 3,
/// sqlite stopped with 172 functions still changing and 563 parameter states
/// undiscovered. So 2-3 hops was wrong by a factor of six on real code.
///
/// 64 is deliberately far above the worst observed (19) rather than tuned to
/// it: the cost of a too-generous bound is nothing, because convergence ends
/// the loop, while the cost of a too-tight one is exactly the silent
/// truncation above. Reaching it means the loop is no longer monotone, which
/// is a bug -- see the warning where it is exhausted.
///
/// The propagation is monotone today and was measured to be, not assumed:
/// instrumented over all twelve corpora, no pass ever retracted a parameter
/// state (`PossiblyNull` -> `NotNull`/absent), and every corpus converged well
/// inside the bound. That is what distinguishes this from an earlier fix,
/// where VRA's loop genuinely could not converge and burning its (generous)
/// cap was the symptom rather than the cause.
const MAX_PROPAGATION_PASSES: usize = 64;

/// The aggregated parameter states of `summary` that may be seeded into its own
/// body, as call-site evidence for whatever it forwards.
///
/// A `NotNull` in `callsite_param_null_states` is a majority **vote**, and it
/// says only "no caller I collected passes a null here". Seeded into the body it
/// becomes the parameter's state, so a call forwarding that parameter records it
/// as an argument's state, and `aggregate_callsite_null_states` counts that
/// toward the inner callee's `callsite_param_proven_nonnull`. An assumption
/// about one function's callers then licenses discarding a null in the next one
/// -- which is the same "the collected sites are not provably all of them" hole
/// `address_taken` closes one hop down, reached through the seeding instead.
///
/// So a `NotNull` seed is withheld unless that non-nullness is actually proven:
/// the predicate `collect_proven_nonnull_params` applies on the reporting side,
/// internal linkage together with the proof set (which `address_taken` has
/// already been subtracted from). Both ways a caller set is open are covered,
/// the relay whose address is taken and the exported relay whose callers can sit
/// in a translation unit nothing scanned.
///
/// `PossiblyNull` and `DefinitelyNull` seeds are kept exactly as they were: they
/// only ever add a null disjunct, never discard one, so propagating them cannot
/// manufacture a proof. Nothing is asserted here and no parameter becomes more
/// suspicious than its `NotNull` default -- a withheld seed leaves the argument
/// `Unknown`, and `Unknown` breaks a proof without licensing a report.
fn seedable_param_states(summary: &FunctionSummary) -> HashMap<usize, NullState> {
    summary
        .callsite_param_null_states
        .iter()
        .filter(|(idx, state)| {
            **state != NullState::NotNull
                || (summary.caller_set_is_closed()
                    && summary.callsite_param_proven_nonnull.contains(*idx))
        })
        .map(|(idx, state)| (*idx, *state))
        .collect()
}

fn propagate_param_null_states(
    source_files: &[PathBuf],
    parser: &mut CParser,
    summaries: &mut HashMap<String, FunctionSummary>,
    callsite_args: &mut HashMap<String, Vec<Vec<NullState>>>,
    header_declared: &HashSet<String>,
    scoped_by_file: &HashMap<String, HashSet<String>>,
) {
    // Each file's call sites from the last pass that collected them, by real
    // path. A file's collection reads nothing of the snapshot but the seeds
    // of the functions it defines, so a pass whose seeds for those are
    // unchanged gets the same call sites back without parsing the file
    // again; and every path to one file (a tree that links one amalgamation
    // into each of its examples) parses once a pass, not once per path.
    // The cache lives for the whole propagation: one set of call sites per
    // real file, plus a copy of the seeds each file read, so peak memory
    // grows by about one tree's call sites.
    let mut per_file_cache: HashMap<String, FileCallSites> = HashMap::new();
    for _pass in 0..MAX_PROPAGATION_PASSES {
        // Snapshot the states that may be seeded, before re-collection. Not the
        // whole aggregate: see `seedable_param_states`.
        let param_states_snapshot: HashMap<String, HashMap<usize, NullState>> = summaries
            .iter()
            .filter(|(_, s)| !s.callsite_param_null_states.is_empty())
            .map(|(name, s)| (name.clone(), seedable_param_states(s)))
            .filter(|(_, states)| !states.is_empty())
            .collect();

        // If no functions have param states, nothing to propagate
        if param_states_snapshot.is_empty() {
            return;
        }

        // Re-collect callsite args with parameter state awareness
        let mut new_callsite_args: HashMap<String, Vec<Vec<NullState>>> = HashMap::new();
        let mut new_callsite_field_args: HashMap<String, Vec<Vec<HashMap<String, NullState>>>> =
            HashMap::new();
        let mut new_callsite_pointee_args: HashMap<String, Vec<Vec<NullState>>> = HashMap::new();

        for file_path in source_files {
            let file_key = crate::analyze::compile_commands::real_path(file_path);
            let reusable = per_file_cache
                .get(&file_key)
                .is_some_and(|cached| cached.reads_the_same_seeds(&param_states_snapshot));
            if !reusable {
                let collected = collect_file_call_sites(
                    file_path,
                    &file_key,
                    parser,
                    &param_states_snapshot,
                    scoped_by_file,
                );
                per_file_cache.insert(file_key.clone(), collected);
            }
            let cached = &per_file_cache[&file_key];
            for (callee, arg_vecs) in &cached.args {
                new_callsite_args
                    .entry(callee.clone())
                    .or_default()
                    .extend(arg_vecs.iter().cloned());
            }
            for (callee, arg_vecs) in &cached.field_args {
                new_callsite_field_args
                    .entry(callee.clone())
                    .or_default()
                    .extend(arg_vecs.iter().cloned());
            }
            for (callee, arg_vecs) in &cached.pointee_args {
                new_callsite_pointee_args
                    .entry(callee.clone())
                    .or_default()
                    .extend(arg_vecs.iter().cloned());
            }
        }

        // Only proceed if this pass found any new information
        if new_callsite_args.is_empty() {
            return;
        }

        // REPLACE rather than merge. Each pass re-reads every call site in the
        // tree with the current parameter seeds, so the new map is a strictly
        // better reading of exactly the same call sites -- appending kept a
        // stale copy of each one from every previous pass. That grew
        // `callsite_args` by a full re-collection per pass (sqlite: +66,759
        // vectors each, 734,349 by convergence against 66,759 real call sites)
        // and `aggregate_callsite_null_states` clones the whole map every pass.
        //
        // Checked before removing it, because retaining old vectors could have
        // been what made the aggregate monotone ("any PossiblyNull caller wins"
        // cannot retract if the old evidence is never dropped): replacing gives
        // a pass-for-pass identical trajectory -- same state count, same
        // functions changed, same convergence pass, still zero retractions --
        // and an identical final finding set. Monotonicity comes from the
        // seeding being monotone, not from hoarding vectors.
        *callsite_args = new_callsite_args;

        // Clear old aggregated states and re-aggregate with the merged data
        let prev_states: HashMap<String, HashMap<usize, NullState>> = summaries
            .iter()
            .filter(|(_, s)| !s.callsite_param_null_states.is_empty())
            .map(|(name, s)| (name.clone(), s.callsite_param_null_states.clone()))
            .collect();

        for summary in summaries.values_mut() {
            summary.callsite_param_null_states.clear();
            // Cleared with its sibling: this set is insert-only per pass, so a
            // parameter proven non-null in an earlier pass would survive a
            // later pass that no longer proves it.
            summary.callsite_param_proven_nonnull.clear();
        }
        aggregate_callsite_null_states(callsite_args, summaries, header_declared);

        // Check for convergence: if no param states changed, stop early
        let converged = summaries.iter().all(|(name, s)| {
            let prev = prev_states.get(name);
            match prev {
                Some(prev_map) => *prev_map == s.callsite_param_null_states,
                None => s.callsite_param_null_states.is_empty(),
            }
        });
        if converged {
            return;
        }
    }
    // Falling out of the loop means the bound was exhausted with a pass still
    // changing something, i.e. the propagation stopped short of a fixpoint.
    // Silence is what made the old bound of 3 hard to notice at all -- the
    // output looked settled and was not -- so say it out loud.
    eprintln!(
        "Warning: null-state propagation did not converge within {} passes. \
         Parameter null states describe where the loop stopped, not what the \
         analyzer can prove, so findings that depend on them may be \
         incomplete or irreproducible. This is a bug in the propagation's \
         monotonicity; please report it.",
        MAX_PROPAGATION_PASSES
    );
}

#[cfg(test)]
thread_local! {
    /// The real path of each file [`collect_file_call_sites`] parsed on this
    /// thread, for the tests that count work rather than time it.
    static CALL_SITE_COLLECTIONS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The same for the buffer-size propagation's parses.
    static BUFFER_ARG_COLLECTIONS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The seeds one file's collection looked up, by scoped function name, with
/// what it found (`None`: no seed).
type SeedsRead = Vec<(String, Option<HashMap<usize, NullState>>)>;

/// One file's call sites as [`propagate_param_null_states`] collects them,
/// callee keys already scoped, with the seeds the collection read.
struct FileCallSites {
    seeds_read: SeedsRead,
    args: HashMap<String, Vec<Vec<NullState>>>,
    field_args: HashMap<String, Vec<Vec<HashMap<String, NullState>>>>,
    pointee_args: HashMap<String, Vec<Vec<NullState>>>,
}

impl FileCallSites {
    /// Whether collecting under `snapshot` would read every seed this
    /// collection read with the same value, and so collect the same sites.
    fn reads_the_same_seeds(&self, snapshot: &HashMap<String, HashMap<usize, NullState>>) -> bool {
        self.seeds_read
            .iter()
            .all(|(key, seeds)| snapshot.get(key) == seeds.as_ref())
    }
}

/// Parse `file_path` and collect its call sites under `snapshot`. A file that
/// scopes names has its callee keys scoped on the way out, so a call to its
/// own `static` is not pooled with a same-named static elsewhere -- and the
/// seeding, which reads the ENCLOSING function's states, finds that file's
/// definition rather than another file's. A file that does not parse
/// contributes nothing.
fn collect_file_call_sites(
    file_path: &Path,
    file_key: &str,
    parser: &mut CParser,
    snapshot: &HashMap<String, HashMap<usize, NullState>>,
    scoped_by_file: &HashMap<String, HashSet<String>>,
) -> FileCallSites {
    #[cfg(test)]
    CALL_SITE_COLLECTIONS.with(|c| c.borrow_mut().push(file_key.to_string()));
    let mut sites = FileCallSites {
        seeds_read: Vec::new(),
        args: HashMap::new(),
        field_args: HashMap::new(),
        pointee_args: HashMap::new(),
    };
    let Ok((tree, source)) = parser.parse_file(&file_path.to_string_lossy()) else {
        return sites;
    };
    let scope: FileScope<'_> = scoped_by_file.get(file_key).map(|names| (file_key, names));
    collect_callsite_args_with_param_states(
        &tree.root_node(),
        &source,
        snapshot,
        scope,
        &mut sites.seeds_read,
        &mut sites.args,
        &mut sites.field_args,
        &mut sites.pointee_args,
    );
    if let Some((_, names)) = scope {
        let mut scoped: HashMap<String, Vec<Vec<NullState>>> = HashMap::new();
        for (callee, arg_vecs) in std::mem::take(&mut sites.args) {
            scoped
                .entry(scoped_callee(names, Some(file_key), callee))
                .or_default()
                .extend(arg_vecs);
        }
        sites.args = scoped;
    }
    sites
}

/// Like `collect_callsite_args_from_tree`, but also seeds function parameters
/// with their aggregated null states from the first pass. This resolves
/// parameter forwarding patterns like `void mid(int *p) { low(p); }`.
fn collect_callsite_args_with_param_states(
    node: &Node,
    source: &str,
    param_states: &HashMap<String, HashMap<usize, NullState>>,
    scope: FileScope<'_>,
    seeds_read: &mut SeedsRead,
    callsite_args: &mut HashMap<String, Vec<Vec<NullState>>>,
    callsite_field_args: &mut HashMap<String, Vec<Vec<HashMap<String, NullState>>>>,
    callsite_pointee_args: &mut HashMap<String, Vec<Vec<NullState>>>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "function_definition" => {
                if let Some(body) = child.child_by_field_name("body") {
                    let mut local_states = collect_local_var_states(&body, source);
                    collect_early_return_null_guards(&body, source, &mut local_states);

                    // Extract function name and seed parameter states
                    let func_name = extract_function_name(&child, source);
                    if let Some(func_name) = func_name {
                        let key = scoped_name(scope, &func_name);
                        let seeds = param_states.get(&key);
                        seeds_read.push((key, seeds.cloned()));
                        if let Some(func_param_states) = seeds {
                            // Get parameter names for this function
                            let param_names = function_summary::collect_param_names(&child, source);
                            for (idx, name) in param_names.iter().enumerate() {
                                if !name.is_empty() && !local_states.contains_key(name.as_str()) {
                                    // Only seed if the param isn't already in local_states
                                    // (guards and assignments take priority)
                                    if let Some(&state) = func_param_states.get(&idx) {
                                        local_states.insert(name.clone(), state);
                                    }
                                }
                            }
                        }
                    }

                    collect_calls_with_locals(
                        &body,
                        source,
                        &local_states,
                        &guard_dominance::WriteIndex::new(&body, source),
                        callsite_args,
                        callsite_field_args,
                        callsite_pointee_args,
                    );
                }
            }
            kind if wraps_definitions(kind) => {
                collect_callsite_args_with_param_states(
                    &child,
                    source,
                    param_states,
                    scope,
                    seeds_read,
                    callsite_args,
                    callsite_field_args,
                    callsite_pointee_args,
                );
            }
            "linkage_specification" => {
                collect_callsite_args_with_param_states(
                    &child,
                    source,
                    param_states,
                    scope,
                    seeds_read,
                    callsite_args,
                    callsite_field_args,
                    callsite_pointee_args,
                );
            }
            "declaration_list" => {
                collect_callsite_args_with_param_states(
                    &child,
                    source,
                    param_states,
                    scope,
                    seeds_read,
                    callsite_args,
                    callsite_field_args,
                    callsite_pointee_args,
                );
            }
            _ => {}
        }
    }
}

/// Extract the function name from a function_definition node.
fn extract_function_name(func_node: &Node, source: &str) -> Option<String> {
    let declarator = func_node.child_by_field_name("declarator")?;
    extract_func_name_recursive(&declarator, source)
}

fn extract_func_name_recursive(node: &Node, source: &str) -> Option<String> {
    match node.kind() {
        "function_declarator" => {
            if let Some(declarator) = node.child_by_field_name("declarator") {
                let name = declarator.utf8_text(source.as_bytes()).ok()?;
                let name = name.trim();
                // Handle pointer declarators: strip leading *
                let name = name.trim_start_matches('*');
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
            None
        }
        "pointer_declarator" => {
            if let Some(inner) = node.child_by_field_name("declarator") {
                extract_func_name_recursive(&inner, source)
            } else {
                None
            }
        }
        "identifier" => {
            let name = node.utf8_text(source.as_bytes()).ok()?;
            Some(name.trim().to_string())
        }
        _ => {
            for child in node.child_nodes() {
                if let Some(name) = extract_func_name_recursive(&child, source) {
                    return Some(name);
                }
            }
            None
        }
    }
}

/// Walk an AST tree collecting call-site argument null states.
/// For each function definition, first collects local variable assignments
/// to resolve identifier arguments (e.g., `data = NULL; sink(data)` → DefinitelyNull).
fn collect_callsite_args_from_tree(
    node: &Node,
    source: &str,
    callsite_args: &mut HashMap<String, Vec<Vec<NullState>>>,
    callsite_field_args: &mut HashMap<String, Vec<Vec<HashMap<String, NullState>>>>,
    callsite_pointee_args: &mut HashMap<String, Vec<Vec<NullState>>>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "function_definition" => {
                // Collect local variable states within this function
                if let Some(body) = child.child_by_field_name("body") {
                    let mut local_states = collect_local_var_states(&body, source);
                    // Detect early-return null guards: `if (p == NULL) return;`
                    // After the guard, p is guaranteed NotNull.
                    collect_early_return_null_guards(&body, source, &mut local_states);
                    collect_calls_with_locals(
                        &body,
                        source,
                        &local_states,
                        &guard_dominance::WriteIndex::new(&body, source),
                        callsite_args,
                        callsite_field_args,
                        callsite_pointee_args,
                    );
                }
            }
            kind if wraps_definitions(kind) => {
                collect_callsite_args_from_tree(
                    &child,
                    source,
                    callsite_args,
                    callsite_field_args,
                    callsite_pointee_args,
                );
            }
            _ => {}
        }
    }
}

/// Collect simple local variable assignments within a function body.
/// Tracks the *last* assignment to each variable (flow-insensitive, conservative).
/// Only tracks simple patterns: `var = NULL`, `var = "string"`, `var = &x`, `var = func()`.
fn collect_local_var_states(body: &Node, source: &str) -> HashMap<String, NullState> {
    let mut states = HashMap::new();
    collect_assignments_recursive(body, source, &mut states);
    states
}

/// Detect early-return null guard patterns in the function body.
/// Pattern: `if (var == NULL) return;` or `if (!var) return;` — after the guard,
/// var is guaranteed NotNull for the rest of the function.
/// Inserts guarded variables as NotNull into the states map.
fn collect_early_return_null_guards(
    body: &Node,
    source: &str,
    states: &mut HashMap<String, NullState>,
) {
    for child in body.child_nodes() {
        if child.kind() == "if_statement" {
            if let Some(condition) = child.child_by_field_name("condition") {
                // Check if consequence contains a return statement (early exit)
                if has_early_return_consequence(&child) {
                    let consequence = child.child_by_field_name("consequence");
                    // Extract variable names from null-check condition
                    for var_name in extract_null_checked_vars(&condition, source) {
                        // `states` is a flat, whole-function map that
                        // `collect_calls_with_locals` applies uniformly to every
                        // call site in the body, including ones inside this very
                        // branch. If the early-return branch itself uses the
                        // guarded variable (`if (!p) return f(p);`), that use is
                        // evaluated while p may still be null, so crediting
                        // NotNull here would leak the wrong state into it.
                        let used_in_branch = consequence
                            .map(|c| node_references_identifier(&c, source, &var_name))
                            .unwrap_or(false);
                        if !used_in_branch {
                            states.insert(var_name, NullState::NotNull);
                        }
                    }
                }
            }
        }
    }
}

/// Check if an if_statement's consequence contains a return/goto/exit.
fn has_early_return_consequence(if_node: &Node) -> bool {
    if let Some(consequence) = if_node.child_by_field_name("consequence") {
        return node_contains_return(&consequence);
    }
    false
}

fn node_contains_return(node: &Node) -> bool {
    if matches!(node.kind(), "return_statement" | "goto_statement") {
        return true;
    }
    for child in node.child_nodes() {
        if node_contains_return(&child) {
            return true;
        }
    }
    false
}

/// True if `node`'s subtree contains an identifier equal to `var_name`.
fn node_references_identifier(node: &Node, source: &str, var_name: &str) -> bool {
    if node.kind() == "identifier" {
        if let Ok(text) = node.utf8_text(source.as_bytes()) {
            if text == var_name {
                return true;
            }
        }
    }
    for child in node.child_nodes() {
        if node_references_identifier(&child, source, var_name) {
            return true;
        }
    }
    false
}

/// Extract variable names from a null-check condition.
/// Recognizes: `var == NULL`, `NULL == var`, `!var`, `var == 0`, `0 == var`.
fn extract_null_checked_vars(condition: &Node, source: &str) -> Vec<String> {
    let mut vars = Vec::new();
    let cond_text = condition
        .utf8_text(source.as_bytes())
        .unwrap_or("")
        .trim()
        .to_string();
    // Strip outer parens from parenthesized_expression
    let cond_text = if cond_text.starts_with('(') && cond_text.ends_with(')') {
        &cond_text[1..cond_text.len() - 1]
    } else {
        &cond_text
    };

    // Split on || for compound conditions: `if (!a || !b) return;`
    for part in cond_text.split("||") {
        let part = part.trim();
        // Pattern: !var
        if let Some(var) = part.strip_prefix('!') {
            let var = var.trim();
            if is_simple_identifier(var) {
                vars.push(var.to_string());
            }
        }
        // Pattern: var == NULL or var == 0
        else if let Some(pos) = part.find("==") {
            let left = part[..pos].trim();
            let right = part[pos + 2..].trim();
            if (right == "NULL" || right == "0") && is_simple_identifier(left) {
                vars.push(left.to_string());
            } else if (left == "NULL" || left == "0") && is_simple_identifier(right) {
                vars.push(right.to_string());
            }
        }
    }
    vars
}

/// Check if a string is a simple C identifier (no operators, no spaces).
fn is_simple_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_alphanumeric() || c == '_')
        && s.chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
}

/// True when `stmt` is immediately followed (skipping comments) by an
/// unconditional control-flow divergence — `goto`, `return`, `break`, or
/// `continue`. Such a statement's effect does not fall through to the next
/// straight-line statement, so a NULL assignment here is an error/cleanup sink
/// rather than a value that reaches downstream call sites.
fn stmt_diverges_after(stmt: &Node) -> bool {
    let mut sib = stmt.next_sibling();
    while let Some(n) = sib {
        match n.kind() {
            "comment" => sib = n.next_sibling(),
            "goto_statement" | "return_statement" | "break_statement" | "continue_statement" => {
                return true
            }
            _ => return false,
        }
    }
    false
}

/// True when `stmt` is immediately followed (skipping comments) by an `if`
/// that null-checks `var` and whose consequence always diverges — the checked
/// allocation, written the way hostap writes it:
///
/// ```c
///     sta = ap_sta_add(hapd, sa);
///     if (!sta) {
///         wpa_printf(MSG_DEBUG, "ap_sta_add() failed");
///         goto fail;
///     }
/// ```
///
/// Control cannot reach the guard's successor with `var` null, so the
/// flow-insensitive last-write must record NotNull rather than the
/// allocator's PossiblyNull. Recording PossiblyNull instead makes the call
/// site cast a PossiblyNull vote, `aggregate_callsite_null_states` turns that
/// into a PossiblyNull *parameter* for every callee `var` is passed to, and
/// each callee's first dereference of that parameter is then reported — a
/// parameter deref the no-callsite-data path deliberately treats as the
/// caller's responsibility.
///
/// Block-local and straight-line on purpose: it never reasons about
/// dominance, so a guard sitting in some other branch cannot mark `var`
/// non-null here. `p = malloc(n); sink(p);` has no guard and is untouched, so
/// the unguarded-malloc null-deref FN is preserved. Polarity matters, which is
/// why this uses `extract_null_checked_vars` rather than the deliberately
/// polarity-agnostic `null_state::condition_tests_null`: `if (p) return;`
/// leaves `p` null and must not credit anything.
fn guarded_nonnull_after(stmt: &Node, var: &str, source: &str) -> bool {
    let mut sib = stmt.next_sibling();
    let guard = loop {
        match sib {
            Some(n) if n.kind() == "comment" => sib = n.next_sibling(),
            Some(n) if n.kind() == "if_statement" => break n,
            _ => return false,
        }
    };
    let Some(condition) = guard.child_by_field_name("condition") else {
        return false;
    };
    if !extract_null_checked_vars(&condition, source)
        .iter()
        .any(|v| v == var)
    {
        return false;
    }
    let Some(consequence) = guard.child_by_field_name("consequence") else {
        return false;
    };
    // The diverging branch's own expression can still use `var` while it is
    // still null (`if (!p) return f(p);`) -- crediting NotNull here would
    // leak into that same still-null use, since this flat, whole-function
    // state is applied uniformly to every call site in the body, including
    // ones inside the branch itself.
    if node_references_identifier(&consequence, source, var) {
        return false;
    }
    guard_dominance::always_diverges(&consequence)
        || ends_in_stdlib_noreturn_call(&consequence, source)
}

/// True when `branch` is, or is a block ending in, a call to a standard
/// noreturn function: `if (!p) { exit(1); }` leaves as surely as a `return`.
///
/// Known limitation: this runs in the prescan, so it credits the standard
/// list whatever the run's `stdlib_noreturn` contract says, and a call-site
/// summary built on it is the same under every setting. The out-parameter
/// walk (`out_param_nonnull`) credits `exit()` the same way. Honoring the
/// contract at either site would need the summaries kept per setting.
fn ends_in_stdlib_noreturn_call(branch: &Node, source: &str) -> bool {
    let last = if branch.kind() == "compound_statement" {
        let mut cursor = branch.walk();
        branch
            .named_children(&mut cursor)
            .filter(|c| c.kind() != "comment")
            .last()
    } else {
        Some(*branch)
    };
    last.is_some_and(|stmt| {
        crate::analyze::noreturn::is_stdlib_noreturn_call_statement(&stmt, source)
    })
}

/// True when `condition` evaluating TRUE implies `var` is non-null: a bare
/// truthiness test (`p`) or an explicit `p != NULL` / `p != 0`, at any depth
/// through `&&` (every conjunct must hold for the whole to be true).
///
/// The mirror of `extract_null_checked_vars`, which answers the same question
/// for the FALSE branch and splits on `||` for that reason.
fn condition_true_implies_nonnull(condition: &Node, var: &str, source: &str) -> bool {
    let text = condition.utf8_text(source.as_bytes()).unwrap_or("").trim();
    let text = text
        .strip_prefix('(')
        .and_then(|t| t.strip_suffix(')'))
        .unwrap_or(text);
    text.split("&&").any(|part| {
        let part = part.trim();
        if part == var {
            return true;
        }
        match part.find("!=") {
            Some(pos) => {
                let (left, right) = (part[..pos].trim(), part[pos + 2..].trim());
                (left == var && (right == "NULL" || right == "0"))
                    || (right == var && (left == "NULL" || left == "0"))
            }
            None => false,
        }
    })
}

/// True when a null guard already evaluated at `site` implies `var` is
/// non-null there.
///
/// This is the per-site question `guarded_nonnull_after` answers only for the
/// immediately-adjacent case. The flow-insensitive `local_states` table holds
/// one state per variable for a whole function, so it cannot express "guarded
/// here, not there"; asking at the argument's own node can.
///
/// Public because EXP34-C's call-site check needs the identical question once
/// it reports a merely-possibly-null argument: the prescan and the rule must
/// agree on what counts as guarded, or the rule re-reports what the prescan
/// already discounted.
pub fn guarded_nonnull_at(site: &Node, var: &str, source: &str) -> bool {
    guarded_nonnull_in(
        &guard_dominance::dominating_conditions_with_branches(site),
        var,
        source,
    )
}

/// [`guarded_nonnull_at`] over a site's dominating conditions and their
/// branches, already collected with
/// [`guard_dominance::dominating_conditions_with_branches`]. The collection
/// is the expensive half and depends only on the site, so the call-site
/// collector below gathers it once per call and asks about each argument.
fn guarded_nonnull_in(dominators: &[(Node, Option<bool>)], var: &str, source: &str) -> bool {
    dominators.iter().any(|(cond, branch)| match branch {
        Some(true) => condition_true_implies_nonnull(cond, var, source),
        Some(false) => extract_null_checked_vars(cond, source)
            .iter()
            .any(|v| v == var),
        None => false,
    })
}

fn collect_assignments_recursive(
    node: &Node,
    source: &str,
    states: &mut HashMap<String, NullState>,
) {
    match node.kind() {
        "expression_statement" => collect_assignment_statement(node, source, states),
        "declaration" => collect_declaration_states(node, source, states),
        _ => {}
    }

    for child in node.child_nodes() {
        collect_assignments_recursive(&child, source, states);
    }
}

/// Handle an `expression_statement` wrapping an assignment: dispatches on the
/// LHS shape (`var = expr`, `s.field = expr`, `arr[N] = expr`).
fn collect_assignment_statement(
    stmt: &Node,
    source: &str,
    states: &mut HashMap<String, NullState>,
) {
    for child in stmt.child_nodes() {
        if child.kind() != "assignment_expression" {
            continue;
        }
        let (Some(left), Some(right)) = (
            child.child_by_field_name("left"),
            child.child_by_field_name("right"),
        ) else {
            continue;
        };
        match left.kind() {
            "identifier" => assign_identifier_state(&left, &right, stmt, source, states),
            "field_expression" => assign_field_state(&left, &right, source, states),
            "subscript_expression" => assign_subscript_state(&left, &right, source, states),
            _ => {}
        }
    }
}

/// Track plain-variable assignments: `var = expr`.
fn assign_identifier_state(
    left: &Node,
    right: &Node,
    stmt: &Node,
    source: &str,
    states: &mut HashMap<String, NullState>,
) {
    let var_name = left.utf8_text(source.as_bytes()).unwrap_or("").to_string();
    if var_name.is_empty() {
        return;
    }
    let state = infer_rhs_null_state(right, source);
    // A checked allocation (`p = f(); if (!p) goto err;`) is non-null on every
    // path that reaches the guard's successor, whatever the RHS says — record
    // that even when the RHS was Unknown, since a NotNull vote is what keeps
    // one PossiblyNull caller from deciding the parameter for all the others.
    if guarded_nonnull_after(stmt, &var_name, source) {
        states.insert(var_name, NullState::NotNull);
        return;
    }
    // An error/cleanup assignment to NULL whose statement is immediately
    // followed by a divergent jump (`x = 0; goto err;`) never falls through
    // to subsequent call sites. Recording it would let the flow-insensitive
    // last-write poison a callee parameter that all reachable callers
    // actually pass non-null (e.g. sqlite whereOmitNoopJoin / growOp3). The
    // malloc-then-deref FN (`p = malloc(); sink(p);`) has no trailing jump,
    // so it is unaffected.
    let is_dead_end_null = matches!(state, NullState::DefinitelyNull | NullState::PossiblyNull)
        && stmt_diverges_after(stmt);
    if state != NullState::Unknown && !is_dead_end_null {
        states.insert(var_name, state);
    }
}

/// Track struct field assignments: `myStruct.field = expr` (variant 67
/// cross-function struct field null propagation), including identifier
/// relays (`myStruct.field = data`).
fn assign_field_state(
    left: &Node,
    right: &Node,
    source: &str,
    states: &mut HashMap<String, NullState>,
) {
    let (Some(base), Some(field)) = (
        left.child_by_field_name("argument"),
        left.child_by_field_name("field"),
    ) else {
        return;
    };
    if base.kind() != "identifier" {
        return;
    }
    let base_name = base.utf8_text(source.as_bytes()).unwrap_or("");
    let field_name = field.utf8_text(source.as_bytes()).unwrap_or("");
    if base_name.is_empty() || field_name.is_empty() {
        return;
    }
    let key = format!("{}.{}", base_name, field_name);
    insert_state_or_relay(&key, right, source, states);
}

/// Track array element assignments: `arr[idx] = expr` (variant 66
/// cross-function array element null propagation). Stored as "arr.idx" in
/// `states` (reuses the field dotted-key mechanism).
fn assign_subscript_state(
    left: &Node,
    right: &Node,
    source: &str,
    states: &mut HashMap<String, NullState>,
) {
    let (Some(arg), Some(idx)) = (
        left.child_by_field_name("argument"),
        left.child_by_field_name("index"),
    ) else {
        return;
    };
    if arg.kind() != "identifier" || idx.kind() != "number_literal" {
        return;
    }
    let arr_name = arg.utf8_text(source.as_bytes()).unwrap_or("");
    let idx_text = idx.utf8_text(source.as_bytes()).unwrap_or("");
    if arr_name.is_empty() || idx_text.is_empty() {
        return;
    }
    let key = format!("{}.{}", arr_name, idx_text);
    insert_state_or_relay(&key, right, source, states);
}

/// Insert the RHS-inferred null state under `key`, or (if the RHS is itself
/// an already-tracked identifier) relay that identifier's known state.
fn insert_state_or_relay(
    key: &str,
    right: &Node,
    source: &str,
    states: &mut HashMap<String, NullState>,
) {
    let state = infer_rhs_null_state(right, source);
    if state != NullState::Unknown {
        states.insert(key.to_string(), state);
    } else if right.kind() == "identifier" {
        let rhs_name = right.utf8_text(source.as_bytes()).unwrap_or("");
        if let Some(&local_state) = states.get(rhs_name) {
            states.insert(key.to_string(), local_state);
        }
    }
}

/// Handle a `declaration` node: init declarators and stack-array
/// declarations (which can never be null).
fn collect_declaration_states(node: &Node, source: &str, states: &mut HashMap<String, NullState>) {
    // Handle `type *var = expr;` init declarations
    if let Some(decl) = node.child_by_field_name("declarator") {
        extract_init_state(&decl, node, source, states);
    }
    // Also check for multiple declarators and array declarations
    for child in node.child_nodes() {
        if child.kind() == "init_declarator" {
            extract_init_state(&child, node, source, states);
        }
        // Stack arrays can never be null — mark as NotNull
        if child.kind() == "array_declarator" {
            let var_name = extract_leaf_id(&child, source);
            if !var_name.is_empty() {
                states.insert(var_name, NullState::NotNull);
            }
        }
    }
}

/// Extract null state from an init_declarator: `*var = expr` or `var = expr`.
/// `stmt` is the enclosing `declaration`, needed to see a guard following it.
fn extract_init_state(
    decl: &Node,
    stmt: &Node,
    source: &str,
    states: &mut HashMap<String, NullState>,
) {
    if let Some(value) = decl.child_by_field_name("value") {
        // Find the variable name in the declarator
        let name_node = decl.child_by_field_name("declarator").unwrap_or(*decl);
        let var_name = extract_leaf_id(&name_node, source);
        if !var_name.is_empty() {
            // Same checked-allocation guard as the assignment path, for
            // `T *p = f(); if (!p) goto err;`.
            if guarded_nonnull_after(stmt, &var_name, source) {
                states.insert(var_name, NullState::NotNull);
                return;
            }
            let state = infer_rhs_null_state(&value, source);
            if state != NullState::Unknown {
                states.insert(var_name, state);
            }
        }
    }
}

/// Extract the leaf identifier from a declarator chain.
fn extract_leaf_id(node: &Node, source: &str) -> String {
    match node.kind() {
        "identifier" => node.utf8_text(source.as_bytes()).unwrap_or("").to_string(),
        "pointer_declarator" | "array_declarator" => {
            if let Some(inner) = node.child_by_field_name("declarator") {
                extract_leaf_id(&inner, source)
            } else {
                String::new()
            }
        }
        _ => {
            for child in node.child_nodes() {
                if child.kind() == "identifier" {
                    return child.utf8_text(source.as_bytes()).unwrap_or("").to_string();
                }
            }
            String::new()
        }
    }
}

/// Infer null state of a right-hand-side expression in an assignment.
fn infer_rhs_null_state(node: &Node, source: &str) -> NullState {
    // Delegate to the existing literal-level inference first
    let literal_state = function_summary::infer_arg_null_state(node, source);
    if literal_state != NullState::Unknown {
        return literal_state;
    }

    // Additional patterns for RHS:
    match node.kind() {
        "call_expression" => {
            // malloc/calloc/realloc can return NULL → PossiblyNull
            if let Some(func) = node.child_by_field_name("function") {
                let func_name = func.utf8_text(source.as_bytes()).unwrap_or("");
                if matches!(
                    func_name,
                    "malloc" | "calloc" | "realloc" | "aligned_alloc" | "strdup" | "strndup"
                ) {
                    return NullState::PossiblyNull;
                }
            }
            NullState::Unknown
        }
        _ => NullState::Unknown,
    }
}

/// Walk call expressions within a function body, using local variable states
/// to resolve identifier arguments.
fn collect_calls_with_locals(
    node: &Node,
    source: &str,
    local_states: &HashMap<String, NullState>,
    writes: &guard_dominance::WriteIndex,
    callsite_args: &mut HashMap<String, Vec<Vec<NullState>>>,
    callsite_field_args: &mut HashMap<String, Vec<Vec<HashMap<String, NullState>>>>,
    callsite_pointee_args: &mut HashMap<String, Vec<Vec<NullState>>>,
) {
    collect_calls_with_locals_under(
        node,
        &mut Vec::new(),
        source,
        local_states,
        writes,
        &guard_dominance::PrecedingConditions::default(),
        callsite_args,
        callsite_field_args,
        callsite_pointee_args,
    );
}

/// [`collect_calls_with_locals`] carrying the walk's own ancestors, outermost
/// first, so a call's dominating conditions come from that stack instead of a
/// `parent()` climb per call (see [`guard_dominance::SiteAncestors`]).
#[allow(clippy::too_many_arguments)]
fn collect_calls_with_locals_under<'a>(
    node: &Node<'a>,
    stack: &mut Vec<Node<'a>>,
    source: &str,
    local_states: &HashMap<String, NullState>,
    writes: &guard_dominance::WriteIndex,
    conditions: &guard_dominance::PrecedingConditions<'a>,
    callsite_args: &mut HashMap<String, Vec<Vec<NullState>>>,
    callsite_field_args: &mut HashMap<String, Vec<Vec<HashMap<String, NullState>>>>,
    callsite_pointee_args: &mut HashMap<String, Vec<Vec<NullState>>>,
) {
    if node.kind() == "call_expression" {
        let site = guard_dominance::SiteAncestors::from_chain(
            *node,
            stack.iter().rev().copied().collect(),
        );
        collect_call_expression_locals(
            &site,
            source,
            local_states,
            writes,
            conditions,
            callsite_args,
            callsite_field_args,
            callsite_pointee_args,
        );
    }

    stack.push(*node);
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_calls_with_locals_under(
            &child,
            stack,
            source,
            local_states,
            writes,
            conditions,
            callsite_args,
            callsite_field_args,
            callsite_pointee_args,
        );
    }
    stack.pop();
}

/// Record per-argument null/field/pointee states for a single call site,
/// keyed by callee name.
#[allow(clippy::too_many_arguments)]
fn collect_call_expression_locals<'a>(
    site: &guard_dominance::SiteAncestors<'a>,
    source: &str,
    local_states: &HashMap<String, NullState>,
    writes: &guard_dominance::WriteIndex,
    conditions: &guard_dominance::PrecedingConditions<'a>,
    callsite_args: &mut HashMap<String, Vec<Vec<NullState>>>,
    callsite_field_args: &mut HashMap<String, Vec<Vec<HashMap<String, NullState>>>>,
    callsite_pointee_args: &mut HashMap<String, Vec<Vec<NullState>>>,
) {
    let call = site.site();
    let Some(function) = call.child_by_field_name("function") else {
        return;
    };
    if function.kind() != "identifier" {
        return;
    }
    let callee_name = function.utf8_text(source.as_bytes()).unwrap_or("");
    if callee_name.is_empty() {
        return;
    }
    let Some(args_node) = call.child_by_field_name("arguments") else {
        return;
    };

    let mut arg_states = Vec::new();
    let mut arg_field_states = Vec::new();
    let mut arg_pointee_states = Vec::new();
    let mut has_field_states = false;
    let mut has_pointee_states = false;
    // The conditions dominating this call, collected once for all of its
    // arguments and only if one of them asks (see `infer_call_arg_state`).
    // Every argument sits inside the call, so the set is the same whichever
    // argument is the site.
    let mut dominators: Option<Vec<(Node, Option<bool>)>> = None;
    let args_site = site.child(args_node);
    let mut cursor = args_node.walk();
    for arg in args_node.children(&mut cursor) {
        if matches!(arg.kind(), "," | "(" | ")") {
            continue;
        }
        arg_states.push(infer_call_arg_state(
            &args_site.child(arg),
            source,
            local_states,
            &mut dominators,
            writes,
            conditions,
        ));

        // Collect struct field null states for this argument
        let fields = collect_arg_field_states(&arg, source, local_states);
        has_field_states |= !fields.is_empty();
        arg_field_states.push(fields);

        // Track pointee null state for &var arguments (variant 63).
        // When caller passes &data where data=NULL, the pointee is NULL.
        let pointee = extract_address_of_pointee_state(&arg, source, local_states);
        has_pointee_states |= pointee != NullState::Unknown;
        arg_pointee_states.push(pointee);
    }
    if !arg_states.is_empty() {
        callsite_args
            .entry(callee_name.to_string())
            .or_default()
            .push(arg_states);
    }
    if has_field_states {
        callsite_field_args
            .entry(callee_name.to_string())
            .or_default()
            .push(arg_field_states);
    }
    if has_pointee_states {
        callsite_pointee_args
            .entry(callee_name.to_string())
            .or_default()
            .push(arg_pointee_states);
    }
}

/// Infer a call argument's null state: literal-level inference first, then
/// fall back to the local-variable state table for plain identifiers.
fn infer_call_arg_state<'a>(
    site: &guard_dominance::SiteAncestors<'a>,
    source: &str,
    local_states: &HashMap<String, NullState>,
    dominators: &mut Option<Vec<(Node<'a>, Option<bool>)>>,
    writes: &guard_dominance::WriteIndex,
    conditions: &guard_dominance::PrecedingConditions<'a>,
) -> NullState {
    let arg = &site.site();
    let state = function_summary::infer_arg_null_state(arg, source);
    if state != NullState::Unknown {
        return state;
    }
    if arg.kind() == "identifier" {
        let name = arg.utf8_text(source.as_bytes()).unwrap_or("");
        // `local_states` holds one state per variable for the whole function,
        // and drops a write whose value it cannot classify, so
        // `it = NULL; ... it = iter_init(); release(it);` reads NULL there.
        // The assignment dominating this argument, when there is one, is the
        // value actually passed -- Unknown included.
        let reaching = guard_dominance::dominating_assignment_in(name, site, source, writes);
        let tabled = match reaching {
            Some(write) => dominating_assignment_state(&write, name, source),
            None => local_states
                .get(name)
                .copied()
                .unwrap_or(NullState::Unknown),
        };
        // Neither source distinguishes a guarded read from an unguarded one.
        // Ask at this argument's own position before letting a maybe-null
        // state vote, counting only guards evaluated after the write.
        if tabled != NullState::NotNull {
            let dominators = dominators.get_or_insert_with(|| {
                guard_dominance::dominating_conditions_with_branches_cached(site, conditions)
            });
            let after_write = reaching.map_or(0, |w| w.statement.end_byte());
            let later: Vec<(Node, Option<bool>)> = dominators
                .iter()
                .filter(|(cond, _)| cond.start_byte() >= after_write)
                .copied()
                .collect();
            if guarded_nonnull_in(&later, name, source) {
                return NullState::NotNull;
            }
        }
        return tabled;
    }
    NullState::Unknown
}

/// The null state `var` leaves `write` with, judged the way the
/// whole-function table judges one write: a checked allocation
/// (`p = f(); if (!p) goto err;`) is non-null past its guard, anything else
/// is what its value says.
fn dominating_assignment_state(
    write: &guard_dominance::DominatingAssignment,
    var: &str,
    source: &str,
) -> NullState {
    if guarded_nonnull_after(&write.statement, var, source) {
        return NullState::NotNull;
    }
    let state = infer_rhs_null_state(&write.value, source);
    if state != NullState::Unknown {
        return state;
    }
    // A call that may return NULL (`fopen`, `getenv`, `strchr`, ...), seen
    // through the casts and parentheses around it: `(char *)calloc(n, 1)` is
    // still `calloc`'s result. Asked only of the write that reaches this call.
    // The whole-function table keeps its narrower allocator list, since a
    // PossiblyNull there is applied to every call in the function, including
    // ones this write never reaches.
    let call = guard_dominance::strip_arg_wrappers(&write.value);
    let nullable = call.kind() == "call_expression"
        && call.child_by_field_name("function").is_some_and(|func| {
            let name = func.utf8_text(source.as_bytes()).unwrap_or("");
            let no_summaries: HashMap<String, FunctionSummary> = HashMap::new();
            name == "aligned_alloc"
                || crate::analyze::null_state::is_nullable_function(name, &no_summaries)
        });
    if nullable {
        NullState::PossiblyNull
    } else {
        NullState::Unknown
    }
}

/// Collect known struct-field null states (`arg.field`) for an identifier
/// argument, keyed by bare field name.
fn collect_arg_field_states(
    arg: &Node,
    source: &str,
    local_states: &HashMap<String, NullState>,
) -> HashMap<String, NullState> {
    let mut fields = HashMap::new();
    if arg.kind() == "identifier" {
        let arg_name = arg.utf8_text(source.as_bytes()).unwrap_or("");
        let prefix = format!("{}.", arg_name);
        for (key, &st) in local_states {
            if let Some(field_name) = key.strip_prefix(&prefix) {
                fields.insert(field_name.to_string(), st);
            }
        }
    }
    fields
}

/// Extract pointee null state from an address-of argument.
/// For `&data`, looks up `data` in local_states and returns its null state.
/// Returns Unknown if the argument is not an address-of expression.
fn extract_address_of_pointee_state(
    arg: &Node,
    source: &str,
    local_states: &HashMap<String, NullState>,
) -> NullState {
    // tree-sitter-c represents &x as pointer_expression or unary_expression
    let is_addr_of = (arg.kind() == "pointer_expression" || arg.kind() == "unary_expression")
        && arg
            .child_by_field_name("operator")
            .map(|op| op.utf8_text(source.as_bytes()).unwrap_or("") == "&")
            .unwrap_or(false);
    if !is_addr_of {
        return NullState::Unknown;
    }
    if let Some(inner) = arg.child_by_field_name("argument") {
        if inner.kind() == "identifier" {
            let inner_name = inner.utf8_text(source.as_bytes()).unwrap_or("");
            if let Some(&state) = local_states.get(inner_name) {
                return state;
            }
        }
    }
    // For unary_expression, the operand field may be named differently
    if arg.kind() == "unary_expression" {
        if let Some(inner) = arg.child(1) {
            if inner.kind() == "identifier" {
                let inner_name = inner.utf8_text(source.as_bytes()).unwrap_or("");
                if let Some(&state) = local_states.get(inner_name) {
                    return state;
                }
            }
        }
    }
    NullState::Unknown
}

// ---------------------------------------------------------------------------
// Struct field type collection
// ---------------------------------------------------------------------------

/// Collect null states for file-scope non-static, non-extern pointer globals.
///
/// Finds declarations like `char *globalData;` or `char *globalData = NULL;`
/// at file scope, then walks all function bodies for assignments to those
/// globals. Tracks the common Juliet pattern: `data = NULL; globalVar = data;`.
///
/// Results are joined into the provided `states` map across all files.
/// Used by EXP34-C for cross-file variant 68 detection.
fn collect_global_var_null_states(
    root: &Node,
    source: &str,
    states: &mut HashMap<String, NullState>,
) {
    use crate::analyze::null_state;

    // Step 1: Find file-scope pointer globals (non-static, non-extern).
    let mut global_vars: HashSet<String> = HashSet::new();
    collect_prescan_pointer_globals(root, source, &mut global_vars, states);

    if global_vars.is_empty() {
        return;
    }

    // Step 2: Walk function bodies for assignments to these globals.
    for item in ast_utils::top_level_items(*root) {
        if item.kind() == "function_definition" {
            if let Some(body) = item.child_by_field_name("body") {
                scan_global_var_assignments(&body, source, &global_vars, states);
            }
        }
    }

    /// Classify an RHS expression as a NullState for prescan purposes.
    fn classify_rhs(node: &Node, source: &str) -> NullState {
        let text = node
            .utf8_text(source.as_bytes())
            .unwrap_or("")
            .trim()
            .to_string();
        if null_state::is_null_value(&text) {
            return NullState::DefinitelyNull;
        }
        // Cast to NULL: (type*)NULL or (type*)0
        if node.kind() == "cast_expression" {
            if let Some(value) = node.child_by_field_name("value") {
                let vt = value
                    .utf8_text(source.as_bytes())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if null_state::is_null_value(&vt) {
                    return NullState::DefinitelyNull;
                }
            }
        }
        // String literal → NotNull
        if node.kind() == "string_literal" {
            return NullState::NotNull;
        }
        // Address-of → NotNull
        if node.kind() == "pointer_expression" {
            if let Some(op) = node.child_by_field_name("operator") {
                if op.utf8_text(source.as_bytes()).unwrap_or("") == "&" {
                    return NullState::NotNull;
                }
            }
        }
        NullState::NotNull
    }

    /// Recursively scan a function body for assignments to global pointer vars.
    /// Handles `data = NULL; globalVar = data;` relay pattern.
    fn scan_global_var_assignments(
        node: &Node,
        source: &str,
        global_vars: &HashSet<String>,
        states: &mut HashMap<String, NullState>,
    ) {
        if node.kind() == "assignment_expression" {
            if let Some(left) = node.child_by_field_name("left") {
                let var_name = left.utf8_text(source.as_bytes()).unwrap_or("").to_string();
                if global_vars.contains(&var_name) {
                    if let Some(right) = node.child_by_field_name("right") {
                        let new_state = if right.kind() == "identifier" {
                            let rhs_text =
                                right.utf8_text(source.as_bytes()).unwrap_or("").to_string();
                            if null_state::is_null_value(&rhs_text) {
                                NullState::DefinitelyNull
                            } else {
                                // Check preceding statement for relay pattern:
                                //   data = NULL; globalVar = data;
                                check_preceding_assign_state(node, &rhs_text, source)
                            }
                        } else {
                            classify_rhs(&right, source)
                        };
                        let existing = states.get(&var_name).copied().unwrap_or(NullState::Unknown);
                        states.insert(var_name, existing.join(new_state));
                    }
                }
            }
        }
        for child in node.child_nodes() {
            scan_global_var_assignments(&child, source, global_vars, states);
        }
    }

    /// Check the preceding statement for a null/non-null assignment to the
    /// relay variable. Handles: `data = NULL; globalVar = data;`
    fn check_preceding_assign_state(
        assignment_node: &Node,
        var_name: &str,
        source: &str,
    ) -> NullState {
        let expr_stmt = match assignment_node.parent() {
            Some(p) if p.kind() == "expression_statement" => p,
            _ => return NullState::Unknown,
        };
        if let Some(prev) = expr_stmt.prev_sibling() {
            // Check expression_statement: `var = EXPR;`
            if prev.kind() == "expression_statement" {
                if let Some(expr) = prev.child(0) {
                    if expr.kind() == "assignment_expression" {
                        if let Some(left) = expr.child_by_field_name("left") {
                            if left.utf8_text(source.as_bytes()).unwrap_or("") == var_name {
                                if let Some(right) = expr.child_by_field_name("right") {
                                    return classify_rhs(&right, source);
                                }
                            }
                        }
                    }
                }
            }
            // Check declaration: `TYPE *var = EXPR;`
            if prev.kind() == "declaration" {
                for child in prev.child_nodes() {
                    if child.kind() == "init_declarator" {
                        let name = extract_declarator_name(&child, source);
                        if name == var_name {
                            if let Some(value) = child.child_by_field_name("value") {
                                return classify_rhs(&value, source);
                            }
                        }
                    }
                }
            }
        }
        NullState::Unknown
    }
}

/// Find file-scope non-static, non-extern pointer declarations.
/// Collect file-scope variable declarations (translation-unit-level, `extern`
/// included) into `candidates` (plain, non-pointer/non-array declarator) or
/// `pointer_named` (pointer or array declarator) by name. Runs on both `.c`
/// and `.h` files -- an `extern TYPE name;` forward declaration commonly
/// lives in a header while the real `TYPE name;` definition lives in a `.c`
/// file, and either occurrence alone establishes the declared shape. Feeds
/// `ProjectContext::value_only_globals` after cross-file reconciliation in
/// `prescan_directories`.
///
/// A `typedef`, `struct`/`union`/`enum` tag declaration, or function
/// prototype has no matching declarator kind here and is silently skipped --
/// only real variable declarators (`identifier`, `pointer_declarator`,
/// `array_declarator`, or the declarator field of an `init_declarator`) are
/// considered.
fn collect_value_only_global_candidates(
    node: &Node,
    source: &str,
    candidates: &mut HashSet<String>,
    pointer_named: &mut HashSet<String>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "declaration" => {
                let mut cursor = child.walk();
                for gc in child.children(&mut cursor) {
                    let declarator = match gc.kind() {
                        "init_declarator" => gc.child_by_field_name("declarator"),
                        "pointer_declarator" | "identifier" | "array_declarator" => Some(gc),
                        _ => None,
                    };
                    let Some(d) = declarator else { continue };
                    let name = ast_utils::get_identifier_from_declarator(&d, source);
                    if name.is_empty() {
                        continue;
                    }
                    if declarator_utils::is_pointer_declarator(&d)
                        || declarator_utils::is_array_declarator(&d)
                    {
                        pointer_named.insert(name);
                    } else {
                        candidates.insert(name);
                    }
                }
            }
            k if k.starts_with("preproc_") => {
                collect_value_only_global_candidates(&child, source, candidates, pointer_named);
            }
            _ => {}
        }
    }
}

/// `has_extern`/`has_static`/`has_pointer` for a `declaration` node's direct
/// children, as used by [`collect_prescan_pointer_globals`] to decide
/// whether it names a candidate file-scope pointer definition (skip
/// `extern` — defined elsewhere — and `static` — file-local).
fn declaration_storage_flags(decl: &Node, source: &str) -> (bool, bool, bool) {
    let mut has_extern = false;
    let mut has_static = false;
    let mut has_pointer = false;
    for tc in decl.child_nodes() {
        if tc.kind() == "storage_class_specifier" {
            let text = tc.utf8_text(source.as_bytes()).unwrap_or("");
            if text == "extern" {
                has_extern = true;
            }
            if text == "static" {
                has_static = true;
            }
        }
        if tc.kind() == "pointer_declarator" || tc.kind() == "init_declarator" {
            has_pointer = true;
        }
    }
    (has_extern, has_static, has_pointer)
}

/// Record one `init_declarator`/`pointer_declarator` child of a
/// [`collect_prescan_pointer_globals`]-candidate `declaration` into
/// `global_vars`/`states`, if it's actually a pointer declarator.
fn record_pointer_global_declarator(
    decl: &Node,
    source: &str,
    global_vars: &mut HashSet<String>,
    states: &mut HashMap<String, NullState>,
) {
    use crate::analyze::null_state;

    match decl.kind() {
        "init_declarator" => {
            if !has_pointer_in_declarator(decl) {
                return;
            }
            let name = extract_declarator_name(decl, source);
            if name.is_empty() {
                return;
            }
            global_vars.insert(name.clone());
            let Some(value) = decl.child_by_field_name("value") else {
                return;
            };
            let vtext = value
                .utf8_text(source.as_bytes())
                .unwrap_or("")
                .trim()
                .to_string();
            let state = if null_state::is_null_value(&vtext) {
                NullState::DefinitelyNull
            } else {
                NullState::NotNull
            };
            let existing = states.get(&name).copied().unwrap_or(NullState::Unknown);
            states.insert(name, existing.join(state));
        }
        "pointer_declarator" => {
            // Bare pointer declarator without init — no initializer, leave
            // its NullState as Unknown.
            let name = extract_declarator_name(decl, source);
            if !name.is_empty() {
                global_vars.insert(name);
            }
        }
        _ => {}
    }
}

fn collect_prescan_pointer_globals(
    node: &Node,
    source: &str,
    global_vars: &mut HashSet<String>,
    states: &mut HashMap<String, NullState>,
) {
    for item in ast_utils::top_level_items(*node) {
        if item.kind() != "declaration" {
            continue;
        }
        let (has_extern, has_static, has_pointer) = declaration_storage_flags(&item, source);
        if has_extern || has_static || !has_pointer {
            continue;
        }
        for decl in item.child_nodes() {
            record_pointer_global_declarator(&decl, source, global_vars, states);
        }
    }
}

/// Collect names of file-scope `static <type> *<name>[ = ...];` declarations.
/// Narrowed to pointer types because they are the taint-relevant read-site
/// pattern that ENV03-C/ENV33-C watch for (`char *data = g_static;`).
fn collect_static_pointer_globals(node: &Node, source: &str, out: &mut HashSet<String>) {
    for child in node.child_nodes() {
        match child.kind() {
            "declaration" => {
                let mut has_extern = false;
                for tc in child.child_nodes() {
                    if tc.kind() == "storage_class_specifier"
                        && tc.utf8_text(source.as_bytes()).unwrap_or("") == "extern"
                    {
                        has_extern = true;
                        break;
                    }
                }
                // Collect file-scope pointer definitions: static (internal linkage) and
                // implicitly-extern (no storage class, external linkage). Skip extern
                // declarations (forward declarations without storage) — they are not
                // definitions, so no writers live in the same TU. This handles both the
                // Juliet v45 pattern (static globals) and the v68 pattern (extern-linkage
                // globals defined in one file and read as extern in another).
                if has_extern {
                    continue;
                }
                for decl in child.child_nodes() {
                    match decl.kind() {
                        "init_declarator" => {
                            if let Some(inner) = decl.child_by_field_name("declarator") {
                                if inner.kind() == "pointer_declarator" {
                                    let name = extract_declarator_name(&inner, source);
                                    if !name.is_empty() {
                                        out.insert(name);
                                    }
                                }
                            }
                        }
                        "pointer_declarator" => {
                            let name = extract_declarator_name(&decl, source);
                            if !name.is_empty() {
                                out.insert(name);
                            }
                        }
                        _ => {}
                    }
                }
            }
            k if k.starts_with("preproc_") => {
                collect_static_pointer_globals(&child, source, out);
            }
            _ => {}
        }
    }
}

/// For each function definition in `node`, record the function name as a
/// writer of any file-scope static global in `file_globals` that it assigns
/// to (plain `=` assignment with an identifier LHS). Feeds
/// [`ProjectContext::global_writers`] so consumers (ENV03-C) can decide
/// whether a read from the global brings in taint.
fn collect_global_writers(
    node: &Node,
    source: &str,
    file_globals: &HashSet<String>,
    writers: &mut HashMap<String, HashSet<String>>,
) {
    if file_globals.is_empty() {
        return;
    }
    for child in node.child_nodes() {
        match child.kind() {
            "function_definition" => {
                if let Some(func_name) = extract_function_name(&child, source) {
                    if let Some(body) = child.child_by_field_name("body") {
                        scan_body_for_global_writes(
                            &body,
                            source,
                            &func_name,
                            file_globals,
                            writers,
                        );
                    }
                }
            }
            k if k.starts_with("preproc_") => {
                collect_global_writers(&child, source, file_globals, writers);
            }
            _ => {}
        }
    }
}

fn scan_body_for_global_writes(
    node: &Node,
    source: &str,
    func_name: &str,
    file_globals: &HashSet<String>,
    writers: &mut HashMap<String, HashSet<String>>,
) {
    if node.kind() == "assignment_expression" {
        if let Some(left) = node.child_by_field_name("left") {
            if left.kind() == "identifier" {
                let name = left.utf8_text(source.as_bytes()).unwrap_or("");
                if file_globals.contains(name) {
                    writers
                        .entry(name.to_string())
                        .or_default()
                        .insert(func_name.to_string());
                }
            }
        }
    }
    for child in node.child_nodes() {
        scan_body_for_global_writes(&child, source, func_name, file_globals, writers);
    }
}

/// Check if a declarator node contains a pointer indicator (`*`).
fn has_pointer_in_declarator(node: &Node) -> bool {
    for child in node.child_nodes() {
        if child.kind() == "pointer_declarator" {
            return true;
        }
    }
    false
}

/// Collect global constants (`[const] TYPE NAME = VALUE;`) from file-scope declarations.
/// Only collects non-static constants (static ones are file-local and handled by
/// `init_state::collect_file_scope_constants` within each file).
fn collect_global_constants(
    root: &Node,
    source: &str,
    dead: &[(usize, usize)],
    constants: &mut Vec<(String, i64)>,
    closure_dependent: &mut HashSet<String>,
    disqualified: &mut HashSet<String>,
) {
    for child in ast_utils::top_level_items(*root) {
        match child.kind() {
            // An arm the file proves dead is no configuration (ADR-0010 D2).
            "declaration" if crate::analyze::init_state::starts_in_dead_lines(&child, dead) => {}
            "declaration" => {
                let type_text = {
                    let mut text = String::new();
                    for tc in child.child_nodes() {
                        if tc.kind() == "storage_class_specifier"
                            || tc.kind() == "type_qualifier"
                            || tc.kind() == "primitive_type"
                            || tc.kind() == "sized_type_specifier"
                        {
                            if let Ok(t) = tc.utf8_text(source.as_bytes()) {
                                text.push_str(t);
                                text.push(' ');
                            }
                        }
                    }
                    text
                };
                // Skip static declarations (handled per-file in init_state),
                // and volatile ones, which may change unseen (C11 6.7.3p7).
                if type_text.contains("static") || type_text.contains("volatile") {
                    continue;
                }
                // Accept: const TYPE NAME = VALUE; or TYPE NAME = VALUE;
                // (non-const globals are included for benchmark support)
                for decl in child.child_nodes() {
                    if decl.kind() == "init_declarator" {
                        // Only a plain object: `int *p = 0;` is a
                        // pointer and `int a[2] = {0}` an array, not
                        // the integer constant 0.
                        if decl
                            .child_by_field_name("declarator")
                            .is_some_and(|d| d.kind() != "identifier")
                        {
                            continue;
                        }
                        let name = extract_declarator_name(&decl, source);
                        if name.is_empty() {
                            continue;
                        }
                        let empty_macros: HashMap<String, i64> = HashMap::new();
                        let val = decl.child_by_field_name("value").and_then(|value| {
                            const_eval::try_evaluate_expr(&value, source, &empty_macros)
                        });
                        match val {
                            Some(val) => {
                                // A `const` object cannot be written by
                                // any translation unit; a plain one can.
                                if !type_text.contains("const") {
                                    closure_dependent.insert(name.clone());
                                }
                                constants.push((name, val));
                            }
                            // A definition whose value is not a constant
                            // (in any arm) leaves the name no one value.
                            None => {
                                disqualified.insert(name);
                            }
                        }
                    } else if decl.kind() == "identifier" && !type_text.contains("extern") {
                        // A tentative definition, `int g;`: in the
                        // configuration that compiles it, g is not the
                        // value another arm initializes it to. This
                        // also withholds `int g;` followed by
                        // `int g = 1;` in one configuration, which only
                        // loses pruning.
                        if let Ok(name) = decl.utf8_text(source.as_bytes()) {
                            disqualified.insert(name.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Collect non-static zero-argument functions with a single `return LITERAL;` body
/// into the constants map. This enables dead-branch elimination for patterns like
/// `if(globalReturnsTrue())` and `if(globalReturnsFalse())`.
fn collect_constant_return_functions(
    root: &Node,
    source: &str,
    dead: &[(usize, usize)],
    constants: &mut Vec<(String, i64)>,
    disqualified: &mut HashSet<String>,
) {
    for child in ast_utils::top_level_items(*root) {
        match child.kind() {
            "function_definition"
                if crate::analyze::init_state::starts_in_dead_lines(&child, dead) => {}
            "function_definition" => {
                let before = constants.len();
                collect_one_constant_function(&child, source, constants);
                // A non-static definition that computes its value (in any
                // #if arm) leaves the name no one constant, whatever
                // another arm's definition returns (ADR-0010).
                let is_static = crate::utility::cert_c::ast_utils::declaration_has_storage_class(
                    &child, "static", source,
                );
                if constants.len() == before && !is_static {
                    if let Some(name) = crate::analyze::cfg::get_function_name(&child, source) {
                        disqualified.insert(name.to_string());
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_one_constant_function(
    func_node: &Node,
    source: &str,
    constants: &mut Vec<(String, i64)>,
) {
    // Skip static functions (handled per-file by init_state)
    if let Some(type_node) = func_node.child_by_field_name("type") {
        let type_text = type_node.utf8_text(source.as_bytes()).unwrap_or("");
        if type_text.contains("static") {
            return;
        }
    }
    // Check storage class in the declaration specifiers
    for child in func_node.child_nodes() {
        if child.kind() == "storage_class_specifier" {
            let text = child.utf8_text(source.as_bytes()).unwrap_or("");
            if text == "static" {
                return;
            }
        }
    }

    let declarator = match func_node.child_by_field_name("declarator") {
        Some(d) => d,
        None => return,
    };
    let func_decl = match find_func_declarator(&declarator) {
        Some(d) => d,
        None => return,
    };

    // Params must be empty or just "void"
    let params = match func_decl.child_by_field_name("parameters") {
        Some(p) => p,
        None => return,
    };
    let named_count = params.named_child_count();
    if named_count > 1 {
        return;
    }
    if named_count == 1 {
        if let Some(p) = params.named_child(0) {
            let text = p.utf8_text(source.as_bytes()).unwrap_or("");
            if text != "void" {
                return;
            }
        }
    }

    // Get function name
    let name = extract_func_name(&func_decl, source);
    if name.is_empty() {
        return;
    }

    // Body must have exactly one return_statement with a literal value
    let body = match func_node.child_by_field_name("body") {
        Some(b) => b,
        None => return,
    };
    let mut return_val: Option<i64> = None;
    let mut non_return_stmts = 0usize;
    for stmt in body.child_nodes() {
        match stmt.kind() {
            "{" | "}" => {}
            "return_statement" => {
                for child in stmt.child_nodes() {
                    if child.kind() != "return" && child.kind() != ";" {
                        let empty: HashMap<String, i64> = HashMap::new();
                        return_val = const_eval::try_evaluate_expr(&child, source, &empty);
                    }
                }
            }
            _ => {
                non_return_stmts += 1;
            }
        }
    }

    if non_return_stmts == 0 {
        if let Some(val) = return_val {
            constants.push((name, val));
        }
    }
}

fn find_func_declarator<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    if node.kind() == "function_declarator" {
        return Some(*node);
    }
    for child in node.child_nodes() {
        if let Some(found) = find_func_declarator(&child) {
            return Some(found);
        }
    }
    None
}

fn extract_func_name(func_decl: &Node, source: &str) -> String {
    for child in func_decl.child_nodes() {
        match child.kind() {
            "identifier" => {
                return child.utf8_text(source.as_bytes()).unwrap_or("").to_string();
            }
            "pointer_declarator" => {
                return extract_func_name(&child, source);
            }
            _ => {}
        }
    }
    String::new()
}

/// Extract declarator name from an init_declarator node.
fn extract_declarator_name(decl: &Node, source: &str) -> String {
    for child in decl.child_nodes() {
        match child.kind() {
            "identifier" => {
                return child.utf8_text(source.as_bytes()).unwrap_or("").to_string();
            }
            "pointer_declarator" => {
                return extract_declarator_name(&child, source);
            }
            _ => {}
        }
    }
    String::new()
}

/// `struct tag or typedef name -> field -> text`: a field's type spelling in
/// `struct_field_types`, its declarator shape in `struct_field_shapes`.
type FieldTable = HashMap<String, HashMap<String, String>>;

/// Collect struct field types from struct definitions and typedefs.
///
/// Handles three patterns, each also spelled with `union`:
/// 1. `struct Name { type field; ... };`
/// 2. `typedef struct { type field; ... } Name;`
/// 3. `typedef struct Name { type field; ... } Name;` (or alias)
///
/// Visible to rules so one can collect the file it is scanning, which is the
/// half of the answer that survives a run with no `-d` (ARR36-C).
pub(crate) fn collect_struct_definitions(
    node: &Node,
    source: &str,
    struct_field_types: &mut FieldTable,
) {
    collect_struct_tables(node, source, struct_field_types, &mut HashMap::new());
}

/// [`collect_struct_definitions`], also filing each field's declarator shape
/// ([`expr_type::declarator_shape`]) under the same name in `shapes`. The two
/// tables are filled by one traversal, so a name redefined later in the file
/// replaces its entry in both, and every field `struct_field_types` holds has
/// a shape. The shapes table holds more: members inside the body's
/// preprocessor blocks, and the dotted paths of an anonymous struct's members
/// ([`file_guarded_and_nested_member_shapes`]), which `struct_field_types`
/// deliberately does not.
pub(crate) fn collect_struct_tables(
    node: &Node,
    source: &str,
    struct_field_types: &mut FieldTable,
    shapes: &mut FieldTable,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "struct_specifier" | "union_specifier" => {
                // Pattern 1: `struct Name { ... };` (top-level or inside declaration)
                collect_from_struct_specifier(&child, source, struct_field_types, shapes);
            }
            "type_definition" => {
                // Pattern 2/3: `typedef struct { ... } Name;`
                collect_from_typedef(&child, source, struct_field_types, shapes);
            }
            "declaration" => {
                // Struct definitions can appear inside declarations:
                // `struct Name { ... } var;`
                for gc in child.child_nodes() {
                    if matches!(gc.kind(), "struct_specifier" | "union_specifier") {
                        collect_from_struct_specifier(&gc, source, struct_field_types, shapes);
                    }
                }
            }
            kind if kind.starts_with("preproc_")
                || kind == "linkage_specification"
                || kind == "declaration_list" =>
            {
                collect_struct_tables(&child, source, struct_field_types, shapes);
            }
            _ => {}
        }
    }
}

/// `record name -> member -> every declaration of it`, each an
/// [`member_arm`], for one file: see
/// [`ProjectContext::record_member_arms_by_file`].
///
/// [`ProjectContext::record_member_arms_by_file`]: crate::analyze::context::ProjectContext::record_member_arms_by_file
pub(crate) type RecordMemberArms = HashMap<String, HashMap<String, Vec<String>>>;

/// How [`RecordMemberArms`] spells one declaration of a member: its type as
/// `struct_field_types` spells it and its shape as `struct_field_shapes`
/// does, so a reader can ask whether the declaration those tables kept is
/// the only one.
pub(crate) fn member_arm(spelling: &str, shape: &str) -> String {
    format!("{spelling}\u{1f}{shape}")
}

/// Every declaration of every member of every structure and union `root`
/// defines, wherever it is and whatever preprocessor arm it is in, filed
/// under the record's tag and under each name a `typedef` of the definition
/// declares. Tags and typedef names share the one table, so `struct S {
/// uint8_t x; }` and `typedef struct { int x; } S;` file their members
/// together, which can only make them disagree and cost a bound. The tables a member is typed from keep one definition of a
/// record, the last one read, and one declaration of a member; this keeps
/// them all, so a reader can tell a record whose definitions agree on a
/// member from one defined differently in some configuration (ADR-0010).
/// The members of an anonymous structure or union member are the owner's.
pub(crate) fn collect_record_member_arms(root: &Node, source: &str, arms: &mut RecordMemberArms) {
    let mut stack = vec![*root];
    while let Some(node) = stack.pop() {
        stack.extend(node.child_nodes());
        if !matches!(node.kind(), "struct_specifier" | "union_specifier") {
            continue;
        }
        let Some(body) = node.child_by_field_name("body") else {
            continue;
        };
        let mut names: Vec<String> = node
            .child_by_field_name("name")
            .map(|n| get_node_text(&n, source).to_string())
            .into_iter()
            .collect();
        if let Some(typedef) = node.parent().filter(|p| p.kind() == "type_definition") {
            let mut cursor = typedef.walk();
            names.extend(
                typedef
                    .children_by_field_name("declarator", &mut cursor)
                    .filter(|d| d.kind() == "type_identifier")
                    .map(|d| get_node_text(&d, source).to_string()),
            );
        }
        if names.is_empty() {
            continue;
        }
        let mut members: Vec<(String, String)> = Vec::new();
        collect_member_arms_of(&body, source, &mut members);
        for name in names {
            let table = arms.entry(name).or_default();
            for (member, arm) in &members {
                table.entry(member.clone()).or_default().push(arm.clone());
            }
        }
    }
    for table in arms.values_mut() {
        for declarations in table.values_mut() {
            declarations.sort();
            declarations.dedup();
        }
    }
}

fn collect_member_arms_of(body: &Node, source: &str, members: &mut Vec<(String, String)>) {
    for declaration in member_declarations(body) {
        if let Some((name, spelling, shape)) = extract_field_decl(&declaration, source) {
            members.push((name, member_arm(&spelling, &shape)));
        } else if let Some(inner) = find_anonymous_inner_body(&declaration) {
            collect_member_arms_of(&inner, source, members);
        }
    }
}

/// Adds `layouts` to `all`, a record read twice merged into one.
fn merge_record_layouts(
    all: &mut crate::analyze::context::RecordLayoutsOfFile,
    layouts: crate::analyze::context::RecordLayoutsOfFile,
) {
    for (key, layout) in layouts {
        all.entry(key).or_default().merge(&layout);
    }
}

/// Adds `arms` to `all`, each member's declarations kept sorted and without
/// repeats.
fn merge_record_member_arms(all: &mut RecordMemberArms, arms: RecordMemberArms) {
    for (record, members) in arms {
        let table = all.entry(record).or_default();
        for (member, declarations) in members {
            let held = table.entry(member).or_default();
            held.extend(declarations);
            held.sort();
            held.dedup();
        }
    }
}

/// Extract fields from a `struct_specifier` node with a name and body.
fn collect_from_struct_specifier(
    node: &Node,
    source: &str,
    struct_field_types: &mut FieldTable,
    shapes: &mut FieldTable,
) {
    let name = match node.child_by_field_name("name") {
        Some(n) => n.utf8_text(source.as_bytes()).unwrap_or("").to_string(),
        None => return, // Anonymous struct without typedef — can't reference by name
    };
    if name.is_empty() {
        return;
    }
    if let Some(body) = node.child_by_field_name("body") {
        let (fields, field_shapes) = extract_struct_fields(&body, source);
        if !fields.is_empty() {
            struct_field_types.insert(name.clone(), fields);
        }
        // Filed even when empty: a definition whose members are all guarded
        // or anonymous-nested still REPLACES another definition's table, so
        // none of that one's members can answer for this one.
        shapes.insert(name.clone(), field_shapes);
        file_guarded_and_nested_member_shapes(&body, source, &name, shapes);
        mark_union_members(node, &name, shapes);
    }
}

/// The key a struct's shape table files when the struct has an anonymous union
/// member with no name of its own ([`file_guarded_and_nested_member_shapes`]):
/// that union's members are filed as the struct's own, so without it nothing
/// says that two of them share storage.
pub(crate) const ANONYMOUS_UNION_KEY: &str = "(union)";

/// The key a union's own shape table files, besides [`ANONYMOUS_UNION_KEY`],
/// so that merging the files' tables can tell a union from a struct of the
/// same name ([`merge_record_tables`]). Like that key it collides with no
/// member or path.
pub(crate) const UNION_RECORD_KEY: &str = "(union record)";

/// File the member shapes `extract_struct_fields` does not reach, in `shapes`
/// only -- `struct_field_types` and what reads it stay as they were:
///
/// * a member inside a preprocessor block of the body (`#ifdef CONFIG_SME`
///   around `u8 ie[1500];`) is filed under its own name;
/// * the members of an anonymous struct or union that is itself a named
///   member (`struct { u8 ie[1500]; } sme;`) are filed in the SAME owner's
///   table under the dotted path, `"sme.ie"`, and so on for each level, so
///   `wpa_s->sme.ie` resolves to a shape without the anonymous struct having
///   a name. A field name never contains a `.`, so a path cannot collide with
///   a member; and because the path lives in the owner's own table, whatever
///   replaces the owner (a later definition, the file's own over the
///   project's) replaces its nested members with it -- nothing of another
///   definition's `sme` can survive under a definition that has none.
///
/// * an anonymous union with no name of its own, whose members are filed as
///   the owner's, also files [`ANONYMOUS_UNION_KEY`] at its level (`"(union)"`
///   or `"sme.(union)"`), so a reader can tell that two of the owner's
///   members may share storage. Neither a field name nor a path contains a
///   `(`, so the key collides with neither.
///
/// A member whose declarations disagree between the arms of a preprocessor
/// conditional gets the shape `"?"`, which says nothing about the member: the
/// reader must not pick an arm. So does every path under a member declared
/// more than once, whose arms may not agree on what `sme` is.
fn file_guarded_and_nested_member_shapes(
    body: &Node,
    source: &str,
    owner: &str,
    shapes: &mut FieldTable,
) {
    let mut table = shapes.remove(owner).unwrap_or_default();
    file_member_paths(body, source, "", &mut table);
    shapes.insert(owner.to_string(), table);
}

fn file_member_paths(body: &Node, source: &str, prefix: &str, table: &mut HashMap<String, String>) {
    let mut declared_here: HashSet<String> = HashSet::new();
    for decl in member_declarations(body) {
        if let Some((name, _, shape)) = extract_field_decl(&decl, source) {
            let path = format!("{prefix}{name}");
            let repeated = !declared_here.insert(path.clone());
            match table.get(&path) {
                Some(existing) if *existing != shape => {
                    table.insert(path.clone(), "?".to_string());
                }
                Some(_) => {}
                None => {
                    table.insert(path.clone(), shape.clone());
                }
            }
            if matches!(shape.as_str(), "" | "*") {
                if let Some(inner) = find_anonymous_inner_body(&decl) {
                    file_member_paths(&inner, source, &format!("{path}."), table);
                }
            }
            // After the recursion, so the paths this declaration's own arm
            // just filed are poisoned too, whichever arm came first.
            if repeated {
                let below = format!("{path}.");
                for (k, v) in table.iter_mut() {
                    if k.starts_with(&below) {
                        *v = "?".to_string();
                    }
                }
            }
        } else if let Some(inner) = find_anonymous_inner_body(&decl) {
            // An anonymous member with no name of its own: its members are
            // the enclosing struct's.
            if inner
                .parent()
                .is_some_and(|s| s.kind() == "union_specifier")
            {
                table.insert(format!("{prefix}{ANONYMOUS_UNION_KEY}"), "?".to_string());
            }
            file_member_paths(&inner, source, prefix, table);
        }
    }
}

/// Every `field_declaration` of a struct body, those inside the body's
/// preprocessor blocks (`#ifdef`/`#if`/`#else` arms, nested) included.
fn member_declarations<'t>(body: &Node<'t>) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut cursor = body.walk();
    for child in body.children(&mut cursor) {
        match child.kind() {
            "field_declaration" => out.push(child),
            k if k.starts_with("preproc_") => out.extend(member_declarations(&child)),
            _ => {}
        }
    }
    out
}

/// A union's members all share its storage: its shape table files
/// [`ANONYMOUS_UNION_KEY`] at the top level, as a struct's does for an
/// anonymous union member, so a reader that assumes distinct members can
/// tell they are not.
fn mark_union_members(specifier: &Node, owner: &str, shapes: &mut FieldTable) {
    if specifier.kind() == "union_specifier" {
        let table = shapes.entry(owner.to_string()).or_default();
        table.insert(ANONYMOUS_UNION_KEY.to_string(), "?".to_string());
        table.insert(UNION_RECORD_KEY.to_string(), "?".to_string());
    }
}

/// Merge one file's struct and union tables into the project's, a later
/// file's definition of a name replacing an earlier one's, except that a
/// union never replaces a struct. A struct tag and a union tag of the same
/// spelling are different types in different translation units (`struct u`
/// in one header, `union u` in another), and the tables key both by the
/// bare name: the struct keeps the entry, so no file that sees only the
/// struct reads the union's members, as before unions were filed. A file
/// that defines the union itself reads its own definition
/// (`VisibleTypes::for_file`).
fn merge_record_tables(
    types: &mut FieldTable,
    shapes: &mut FieldTable,
    file_types: FieldTable,
    file_shapes: FieldTable,
) {
    let is_union = |table: Option<&HashMap<String, String>>| {
        table.is_some_and(|t| t.contains_key(UNION_RECORD_KEY))
    };
    let kept: HashSet<String> = file_shapes
        .iter()
        .filter(|(name, table)| {
            is_union(Some(table)) && shapes.get(*name).is_some_and(|held| !is_union(Some(held)))
        })
        .map(|(name, _)| name.clone())
        .collect();
    types.extend(
        file_types
            .into_iter()
            .filter(|(name, _)| !kept.contains(name)),
    );
    shapes.extend(
        file_shapes
            .into_iter()
            .filter(|(name, _)| !kept.contains(name)),
    );
}

/// Extract fields from a `type_definition` containing a struct specifier.
/// Handles: `typedef struct [Name] { ... } Alias;`
fn collect_from_typedef(
    node: &Node,
    source: &str,
    struct_field_types: &mut FieldTable,
    shapes: &mut FieldTable,
) {
    let mut struct_spec = None;
    let mut typedef_name = None;

    for child in node.child_nodes() {
        if matches!(child.kind(), "struct_specifier" | "union_specifier") {
            struct_spec = Some(child);
        }
        // The typedef alias is a type_identifier at the end
        if child.kind() == "type_identifier" {
            typedef_name = Some(child.utf8_text(source.as_bytes()).unwrap_or("").to_string());
        }
        // Handle pointer typedefs: `typedef struct Foo *FooPtr;`
        if child.kind() == "pointer_declarator" {
            if let Some(inner) = child.child_by_field_name("declarator") {
                if inner.kind() == "type_identifier" {
                    // Skip pointer typedefs — we want value types only
                }
            }
        }
    }

    if let Some(spec) = struct_spec {
        // First, collect under the struct's own name (if it has one)
        collect_from_struct_specifier(&spec, source, struct_field_types, shapes);

        // Then, also register under the typedef alias -- unless the parse
        // swallowed the typedef's head, when the struct body it holds is
        // still a struct but the names after it are not this typedef's.
        let typedef_name =
            typedef_name.filter(|_| !declarator_utils::typedef_head_was_swallowed(node));
        if let Some(alias) = typedef_name {
            if !alias.is_empty() {
                if let Some(body) = spec.child_by_field_name("body") {
                    let (fields, field_shapes) = extract_struct_fields(&body, source);
                    if !fields.is_empty() {
                        struct_field_types.insert(alias.clone(), fields);
                    }
                    shapes.insert(alias.clone(), field_shapes);
                    file_guarded_and_nested_member_shapes(&body, source, &alias, shapes);
                    mark_union_members(&spec, &alias, shapes);
                }
            }
        }
    }
}

/// Collect `typedef struct Tag Alias;` (and the `union` spelling), mapping
/// `Alias -> Tag` -- the tag name whose fields `struct_field_types` files.
///
/// `collect_from_typedef` already files a BODIED typedef under both names, so
/// the entry this adds for that spelling is redundant; it is recorded anyway
/// rather than testing for a body, because skipping it would encode a fact
/// about the other collector instead of a fact about C. What it exists for is
/// the bodyless spelling, which every existing collector drops: prescan's
/// `collect_typedef_aliases` takes only a primitive/sized/named RHS, and
/// INT33-C's `register_typedef_aliases` is a text scan requiring exactly two
/// tokens after `typedef` -- `typedef struct sqlite3_value Mem;` is three
/// .
///
/// Mirrors `collect_struct_definitions`'s traversal so the two run over the
/// same top-level declaration set.
pub(crate) fn collect_struct_typedef_aliases(
    node: &Node,
    source: &str,
    struct_typedef_aliases: &mut HashMap<String, String>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "type_definition" => {
                collect_from_struct_tag_typedef(&child, source, struct_typedef_aliases);
            }
            kind if kind.starts_with("preproc_")
                || kind == "linkage_specification"
                || kind == "declaration_list" =>
            {
                collect_struct_typedef_aliases(&child, source, struct_typedef_aliases);
            }
            _ => {}
        }
    }
}

/// Every `typedef struct tag alias;` of `node`, each alias to every tag it
/// names, sorted: [`collect_struct_typedef_aliases`] keeps one per alias,
/// the last read, so an alias that names one tag in one `#if` arm and
/// another in the other needs this to ask whether they agree. A typedef
/// name that is its record's own (`typedef struct R R;`, `typedef struct
/// { ... } R;`) is filed as naming itself
/// ([`collect_own_record_typedef_names`]).
pub(crate) fn collect_struct_alias_arms(
    node: &Node,
    source: &str,
    arms: &mut HashMap<String, Vec<String>>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "type_definition" => {
                let mut one = HashMap::new();
                collect_from_struct_tag_typedef(&child, source, &mut one);
                collect_own_record_typedef_names(&child, source, &mut one);
                for (alias, tag) in one {
                    let tags = arms.entry(alias).or_default();
                    if !tags.contains(&tag) {
                        tags.push(tag);
                        tags.sort();
                    }
                }
            }
            kind if kind.starts_with("preproc_")
                || kind == "linkage_specification"
                || kind == "declaration_list" =>
            {
                collect_struct_alias_arms(&child, source, arms);
            }
            _ => {}
        }
    }
}

/// The plain names a `type_definition` gives a record that are that
/// record's own, each mapped to itself: `R` in `typedef struct R R;`, and
/// in `typedef struct { ... } R;`, whose members the prescan files under
/// `R`. So a reader of `collect_struct_alias_arms` tells a typedef name
/// for the record of that name from one for another record, or for a
/// pointer or array (which records nothing).
fn collect_own_record_typedef_names(
    node: &Node,
    source: &str,
    names: &mut HashMap<String, String>,
) {
    if declarator_utils::typedef_head_was_swallowed(node) {
        return;
    }
    let Some(type_node) = node.child_by_field_name("type") else {
        return;
    };
    if !matches!(type_node.kind(), "struct_specifier" | "union_specifier") {
        return;
    }
    let tag = type_node
        .child_by_field_name("name")
        .map(|tag| get_node_text(&tag, source).trim().to_string());
    let anonymous = tag.is_none() && type_node.child_by_field_name("body").is_some();
    let mut cursor = node.walk();
    for declarator in node.children_by_field_name("declarator", &mut cursor) {
        if declarator.kind() != "type_identifier" {
            continue;
        }
        let name = get_node_text(&declarator, source).trim().to_string();
        if !name.is_empty() && (anonymous || tag.as_deref() == Some(name.as_str())) {
            names.insert(name.clone(), name);
        }
    }
}

/// A `type_definition` whose right-hand type is a NAMED struct or union and
/// whose declarator is a plain alias name. A pointer/array/function typedef
/// is skipped: `typedef struct Foo *FooPtr;` makes `FooPtr` a pointer type,
/// not another name for the struct, so resolving a member through it would be
/// wrong.
fn collect_from_struct_tag_typedef(
    node: &Node,
    source: &str,
    struct_typedef_aliases: &mut HashMap<String, String>,
) {
    if declarator_utils::typedef_head_was_swallowed(node) {
        return;
    }
    let Some(type_node) = node.child_by_field_name("type") else {
        return;
    };
    if !matches!(type_node.kind(), "struct_specifier" | "union_specifier") {
        return;
    }
    let Some(tag) = type_node.child_by_field_name("name") else {
        return;
    };
    let tag = get_node_text(&tag, source).trim().to_string();
    if tag.is_empty() {
        return;
    }

    let mut cursor = node.walk();
    for declarator in node.children_by_field_name("declarator", &mut cursor) {
        if declarator.kind() != "type_identifier" {
            continue;
        }
        let alias = get_node_text(&declarator, source).trim().to_string();
        if alias.is_empty() || alias == tag {
            continue;
        }
        struct_typedef_aliases.insert(alias, tag.clone());
    }
}

/// Collect simple scalar `typedef` aliases: `typedef <type> <name>;`, mapping
/// `name -> <type>`'s text exactly as written (one level). Mirrors
/// `collect_struct_definitions`'s traversal shape so the two run over the
/// same top-level declaration set. Struct/union/enum-bodied typedefs are
/// deliberately excluded here (`collect_struct_definitions`/
/// `collect_from_typedef` already handle those); this only feeds the scalar
/// signedness chain a name like `word_t` or `paddr_t` actually walks
/// (see `ProjectContext::typedef_types` and
/// `overflow_helpers::typedef_chain_is_unsigned`).
///
/// A typedef inside a branch the assumed platform never compiles is skipped
/// (`dead_regions`): hostap redefines `u8`..`u64` under
/// `_MSC_VER` and `__vxworks` before the real `#ifndef WPA_TYPES_DEFINED`
/// arm, and first-wins used to keep the Windows spelling.
pub(crate) fn collect_typedef_aliases(
    node: &Node,
    source: &str,
    typedef_types: &mut HashMap<String, String>,
) {
    let dead = DeadRegions::of(source);
    collect_typedef_aliases_rec(node, source, &dead, typedef_types);
}

fn collect_typedef_aliases_rec(
    node: &Node,
    source: &str,
    dead: &DeadRegions,
    typedef_types: &mut HashMap<String, String>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "type_definition" if !dead.contains_node(&child) => {
                collect_from_simple_typedef(&child, source, typedef_types);
            }
            kind if kind.starts_with("preproc_")
                || kind == "linkage_specification"
                || kind == "declaration_list" =>
            {
                collect_typedef_aliases_rec(&child, source, dead, typedef_types);
            }
            _ => {}
        }
    }
}

/// The typedef arms of a header an `#include` resolved to, under its key in
/// [`ProjectContext::typedef_arms_by_file`]. Only a header inside the
/// project is recorded: the caller skips one outside it, since what an SDK
/// or C library header defines is what the alias vocabulary models.
fn record_header_typedef_arms(
    context: &mut ProjectContext,
    root: &Node,
    source: &str,
    header_key: &str,
) {
    let mut arms = HashMap::new();
    collect_typedef_arms(root, source, &mut arms);
    if arms.is_empty() {
        return;
    }
    let file_arms = Arc::make_mut(&mut context.typedef_arms_by_file)
        .entry(header_key.to_string())
        .or_default();
    merge_typedef_arms(file_arms, arms);
}

/// The array typedefs of a header an `#include` resolved to, under its key
/// in [`ProjectContext::array_typedefs_by_file`], for a header inside the
/// project, as [`record_header_typedef_arms`] records its arms.
fn record_header_array_typedefs(
    context: &mut ProjectContext,
    root: &Node,
    source: &str,
    header_key: &str,
) {
    let mut definitions = HashMap::new();
    collect_array_typedefs(root, source, &mut definitions);
    if definitions.is_empty() {
        return;
    }
    merge_array_typedefs(
        Arc::make_mut(&mut context.array_typedefs_by_file)
            .entry(header_key.to_string())
            .or_default(),
        definitions,
    );
}

/// Adds `definitions` to one file's array typedefs, each name's kept
/// sorted and without repeats.
fn merge_array_typedefs(
    file_definitions: &mut HashMap<String, Vec<crate::analyze::context::ArrayTypedef>>,
    definitions: HashMap<String, Vec<crate::analyze::context::ArrayTypedef>>,
) {
    for (name, found) in definitions {
        let all = file_definitions.entry(name).or_default();
        all.extend(found);
        all.sort();
        all.dedup();
    }
}

/// Every live file-scope typedef that declares an array type
/// (`typedef int M[3][4];`, `typedef char *Names[3][8];`), or whose
/// specifiers name another typedef, which may be one (`typedef M MM;`),
/// for [`ProjectContext::array_typedefs_by_file`]: per name, each
/// definition's layers read outward from the name, and the typedef it is
/// declared through. A typedef in a block belongs to that block, and one in
/// a platform-dead branch is skipped, as in [`collect_typedef_arms`].
pub(crate) fn collect_array_typedefs(
    node: &Node,
    source: &str,
    out: &mut HashMap<String, Vec<crate::analyze::context::ArrayTypedef>>,
) {
    let dead = DeadRegions::of(source);
    collect_array_typedefs_rec(node, source, &dead, out);
    for definitions in out.values_mut() {
        definitions.sort();
        definitions.dedup();
    }
}

fn collect_array_typedefs_rec(
    node: &Node,
    source: &str,
    dead: &DeadRegions,
    out: &mut HashMap<String, Vec<crate::analyze::context::ArrayTypedef>>,
) {
    use crate::analyze::context::{ArrayTypedef, TypedefLayer};
    for child in node.child_nodes() {
        match child.kind() {
            "type_definition"
                if !dead.contains_node(&child)
                    && !declarator_utils::typedef_head_was_swallowed(&child) =>
            {
                let through = child
                    .child_by_field_name("type")
                    .filter(|t| t.kind() == "type_identifier")
                    .map(|t| get_node_text(&t, source).to_string());
                let mut cursor = child.walk();
                for declarator in child.children_by_field_name("declarator", &mut cursor) {
                    let Some((name, layers)) = typedef_declarator_layers(&declarator, source)
                    else {
                        continue;
                    };
                    if through.is_some()
                        || layers.iter().any(|l| matches!(l, TypedefLayer::Array(_)))
                    {
                        out.entry(name).or_default().push(ArrayTypedef {
                            layers,
                            through: through.clone(),
                        });
                    }
                }
            }
            kind if kind.starts_with("preproc_")
                || kind == "linkage_specification"
                || kind == "declaration_list" =>
            {
                collect_array_typedefs_rec(&child, source, dead, out);
            }
            _ => {}
        }
    }
}

/// The name a typedef declarator defines and the layers of the type it
/// spells, read outward from that name: `M[3][4]` is two arrays,
/// `*Names[3][8]` two arrays and then a pointer. `None` for a function
/// declarator, or any other this does not read.
fn typedef_declarator_layers(
    declarator: &Node,
    source: &str,
) -> Option<(String, Vec<crate::analyze::context::TypedefLayer>)> {
    use crate::analyze::context::{TypedefLayer, TypedefSize};
    match declarator.kind() {
        "type_identifier" => Some((get_node_text(declarator, source).to_string(), Vec::new())),
        "parenthesized_declarator" => {
            let inner = declarator
                .child_by_field_name("declarator")
                .or_else(|| declarator.named_child(0))?;
            typedef_declarator_layers(&inner, source)
        }
        "array_declarator" => {
            let inner = declarator.child_by_field_name("declarator")?;
            let (name, mut layers) = typedef_declarator_layers(&inner, source)?;
            let size = match declarator.child_by_field_name("size") {
                Some(n) if n.kind() == "identifier" => {
                    TypedefSize::Name(get_node_text(&n, source).to_string())
                }
                // A size of literals alone, read as C reads them: `010` is
                // eight and `0x8 / 4u` two.
                Some(n) => crate::analyze::const_eval::literal_constant_value(&n, source)
                    .and_then(|v| u64::try_from(v).ok())
                    .map_or(TypedefSize::Unread, TypedefSize::Static),
                None => TypedefSize::Unread,
            };
            layers.push(TypedefLayer::Array(size));
            Some((name, layers))
        }
        "pointer_declarator" => {
            let inner = declarator.child_by_field_name("declarator")?;
            let (name, mut layers) = typedef_declarator_layers(&inner, source)?;
            layers.push(TypedefLayer::Pointer);
            Some((name, layers))
        }
        _ => None,
    }
}

/// The type names a header an `#include` resolved to leaves `#define`d,
/// under its key in [`ProjectContext::type_macros_by_file`], for a header
/// inside the project as [`record_header_typedef_arms`] records its
/// typedefs.
fn record_header_type_macros(
    context: &mut ProjectContext,
    root: &Node,
    source: &str,
    header_key: &str,
) {
    let include_arms = include_line_arms(root, source);
    if !include_arms.is_empty() {
        Arc::make_mut(&mut context.include_arms_by_file)
            .insert(header_key.to_string(), include_arms);
    }
    let type_macros = crate::analyze::check_macros::type_macros_left_in_force(root, source);
    if type_macros.is_empty() {
        return;
    }
    Arc::make_mut(&mut context.type_macros_by_file)
        .entry(header_key.to_string())
        .or_default()
        .extend(type_macros);
}

/// Each `#include` line of `source` with a literal header name, with the
/// macro states its arms fix
/// ([`crate::analyze::dead_regions::marked_arm_assumptions`]), when some
/// line is in a conditional arm; empty when none is, as every build reading
/// the file then includes each header it names
/// ([`ProjectContext::include_arms_by_file`]).
fn include_line_arms(root: &Node, source: &str) -> Vec<crate::analyze::context::IncludeArms> {
    if !source.contains("include") {
        return Vec::new();
    }
    let lines: Vec<crate::analyze::context::IncludeArms> =
        query::find_descendants_of_kind(*root, "preproc_include")
            .into_iter()
            .filter_map(|include| {
                let path = include.child_by_field_name("path")?;
                if !matches!(path.kind(), "string_literal" | "system_lib_string") {
                    return None;
                }
                let text = path.utf8_text(source.as_bytes()).ok()?;
                let spelling = text.get(1..text.len().checked_sub(1)?)?.to_string();
                Some(crate::analyze::context::IncludeArms {
                    line: include.start_position().row + 1,
                    spelling,
                    quoted: path.kind() == "string_literal",
                    arms: crate::analyze::dead_regions::marked_arm_assumptions(&include, source),
                })
            })
            .collect();
    if lines.iter().all(|line| line.arms.is_empty()) {
        return Vec::new();
    }
    lines
}

/// Adds `arms` to one file's typedef arms, each name's kept sorted and
/// without repeats, so a header read again, or both scanned and resolved,
/// adds nothing.
fn merge_typedef_arms(
    file_arms: &mut HashMap<String, Vec<String>>,
    arms: impl IntoIterator<Item = (String, Vec<String>)>,
) {
    for (name, definitions) in arms {
        let all = file_arms.entry(name).or_default();
        all.extend(definitions);
        all.sort();
        all.dedup();
    }
}

/// Every live definition of each typedef name, one entry per arm: the
/// aliased type's text for a simple scalar typedef (`typedef long T;`,
/// `typedef MACRO T;`), and an empty string for any other (a pointer,
/// array, function, struct, union or enum), which is no integer type a
/// caller can read. `collect_typedef_aliases` keeps one definition per name
/// (the first), so a name defined differently in `#if` arms, such as
/// sqlite's `sqlite_int64` (`SQLITE_INT64_TYPE`, `__int64` or `long long
/// int`), needs this to ask whether the arms agree. A typedef in a
/// platform-dead branch is skipped, as there.
pub(crate) fn collect_typedef_arms(
    node: &Node,
    source: &str,
    arms: &mut HashMap<String, Vec<String>>,
) {
    let dead = DeadRegions::of(source);
    collect_typedef_arms_rec(node, source, &dead, arms);
    for definitions in arms.values_mut() {
        definitions.sort();
        definitions.dedup();
    }
}

/// The qualifiers a typedef arm can carry ahead of its type
/// ([`simple_typedef_arm`]).
const ARM_QUALIFIERS: [&str; 4] = ["const", "volatile", "restrict", "_Atomic"];

/// The arm of `typedef`, a `type_definition`, when it aliases a simple
/// scalar type: the type's text, preceded by the qualifiers the typedef
/// itself gives it, in source order (`typedef _Atomic int a_t;` is
/// `_Atomic int`, `typedef const volatile u32 r_t;` is
/// `const volatile u32`). `_Atomic(T)` is the same type as `_Atomic T`:
/// tree-sitter reads it as an `_Atomic` qualifier and a macro type
/// specifier with no name around `T`, so that is unwrapped, with any
/// qualifiers inside it. Every qualifier comes from the tree, never from the
/// name's spelling. `None` for any other kind of typedef.
fn simple_typedef_arm(typedef: &Node, source: &str) -> Option<String> {
    let simple = |n: &Node| {
        matches!(
            n.kind(),
            "primitive_type" | "sized_type_specifier" | "type_identifier"
        )
    };
    let qualifiers_of = |n: &Node| -> Vec<String> {
        n.child_nodes()
            .filter(|c| c.kind() == "type_qualifier")
            .map(|c| get_node_text(&c, source).trim().to_string())
            .filter(|q| ARM_QUALIFIERS.contains(&q.as_str()))
            .collect()
    };
    let ty = typedef.child_by_field_name("type")?;
    let mut qualifiers = qualifiers_of(typedef);
    let core = if simple(&ty) {
        ty
    } else if ty.kind() == "macro_type_specifier"
        && ty
            .child_by_field_name("name")
            .is_none_or(|n| n.is_missing())
        && qualifiers.iter().any(|q| q == "_Atomic")
    {
        let descriptor = ty.child_by_field_name("type")?;
        if descriptor.child_by_field_name("declarator").is_some() {
            // `_Atomic(int *)` is an atomic pointer, no scalar arm.
            return None;
        }
        let inner = descriptor
            .child_by_field_name("type")
            .filter(|t| simple(t))?;
        qualifiers.extend(qualifiers_of(&descriptor));
        inner
    } else {
        return None;
    };
    let mut seen: Vec<String> = Vec::new();
    for q in qualifiers {
        if !seen.contains(&q) {
            seen.push(q);
        }
    }
    seen.push(get_node_text(&core, source).trim().to_string());
    Some(seen.join(" "))
}

/// A typedef arm with the qualifiers [`simple_typedef_arm`] put ahead of
/// its type removed: the type itself, for a reader that asks about an
/// integer type's width or signedness, which a qualifier does not change.
pub(crate) fn unqualified_arm(arm: &str) -> &str {
    let mut rest = arm.trim_start();
    while let Some((head, tail)) = rest.split_once(' ') {
        if !ARM_QUALIFIERS.contains(&head) {
            break;
        }
        rest = tail.trim_start();
    }
    rest
}

fn collect_typedef_arms_rec(
    node: &Node,
    source: &str,
    dead: &DeadRegions,
    arms: &mut HashMap<String, Vec<String>>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "type_definition"
                if !dead.contains_node(&child)
                    && !declarator_utils::typedef_head_was_swallowed(&child) =>
            {
                let simple = simple_typedef_arm(&child, source);
                let mut cursor = child.walk();
                for declarator in child.children_by_field_name("declarator", &mut cursor) {
                    // The name the typedef defines, at the end of its
                    // declarator chain: in `typedef BOOL (WINAPI *F)(DWORD);`
                    // the first name in the subtree is a parameter's type.
                    let Some(name) = declarator_utils::TypedefShape::of(&declarator, source).name
                    else {
                        continue;
                    };
                    let aliased = match &simple {
                        Some(arm) if declarator.kind() == "type_identifier" => arm.clone(),
                        _ => String::new(),
                    };
                    arms.entry(name).or_default().push(aliased);
                }
            }
            kind if kind.starts_with("preproc_")
                || kind == "linkage_specification"
                || kind == "declaration_list" =>
            {
                collect_typedef_arms_rec(&child, source, dead, arms);
            }
            _ => {}
        }
    }
}

/// Names of typedefs whose declarator carries a `function_declarator`, i.e.
/// function-pointer typedefs (sqlite's `typedef int (*RecordCompare)(void
/// *, int);` in `sqliteInt.h` and every callback-type alias like it).
/// Sibling collector to `collect_typedef_aliases`; the alias-map collector
/// deliberately skips these (they don't participate in a scalar
/// signedness chain), so DCL31-C's "is this parameter a callable
/// function pointer?" question cannot be answered from `typedef_types`
/// alone.
fn collect_function_pointer_typedef_names(node: &Node, source: &str, names: &mut HashSet<String>) {
    for child in node.child_nodes() {
        match child.kind() {
            "type_definition" if !declarator_utils::typedef_head_was_swallowed(&child) => {
                if let Some(declarator) = child.child_by_field_name("declarator") {
                    if crate::utility::cert_c::declarator_utils::is_function_declarator(&declarator)
                    {
                        // In a typedef, the being-declared name is a
                        // `type_identifier` (tree-sitter-c's C scanner
                        // installs it as such because the surrounding
                        // `typedef` keyword marks it as introducing a
                        // type name), not a plain `identifier` -- so a
                        // walker keyed only on `identifier` misses it.
                        if let Some(name) = find_type_or_ident_in_declarator(&declarator, source) {
                            names.insert(name);
                        }
                    }
                }
            }
            "preproc_ifdef"
            | "preproc_if"
            | "preproc_else"
            | "preproc_elif"
            | "linkage_specification" => {
                collect_function_pointer_typedef_names(&child, source, names);
            }
            _ => {}
        }
    }
}

/// Names of typedefs that name a function type itself rather than a pointer
/// to one: curl's `typedef CURLcode (Curl_recv)(struct Curl_easy *, ...);`.
/// A declaration through one, `static Curl_recv scp_recv;`, declares a
/// function, which nothing in the declaration's own syntax shows. A subset
/// of `collect_function_pointer_typedef_names`' names, classified by
/// `declarator_utils::declares_function`.
///
/// A `*` that only a macro supplies is invisible here: in
/// `typedef void (GL_APIENTRYP PFNGLFOOPROC)(...)` the parse repair blanks
/// the unknown `GL_APIENTRYP` (length-preserving), and the name reads as a
/// function type. A consumer that sees an initializer knows it has an
/// object, since a function cannot be initialized; without one, which the
/// name declares is unknown (ADR-0006).
fn collect_function_typedef_names(node: &Node, source: &str, names: &mut HashSet<String>) {
    for child in node.child_nodes() {
        match child.kind() {
            "type_definition" if !declarator_utils::typedef_head_was_swallowed(&child) => {
                let mut cursor = child.walk();
                for declarator in child.children_by_field_name("declarator", &mut cursor) {
                    if crate::utility::cert_c::declarator_utils::declares_function(&declarator) {
                        if let Some(name) = find_type_or_ident_in_declarator(&declarator, source) {
                            names.insert(name);
                        }
                    }
                }
            }
            "preproc_ifdef"
            | "preproc_if"
            | "preproc_else"
            | "preproc_elif"
            | "linkage_specification" => {
                collect_function_typedef_names(&child, source, names);
            }
            _ => {}
        }
    }
}

/// Names of typedefs that hide a pointer in DCL05-C's sense, one entry per
/// `*Name` declarator (`typedef struct tagPOINT { ... } POINT, *LPPOINT;`
/// records `LPPOINT` only). Same traversal as
/// `collect_function_pointer_typedef_names`; the classification is the
/// rule's own, shared through `declarator_utils::pointer_typedef_names_in`
/// so the prescan and the in-file check can never disagree about what a
/// pointer typedef is.
fn collect_pointer_typedef_names(node: &Node, source: &str, names: &mut HashSet<String>) {
    for child in node.child_nodes() {
        match child.kind() {
            "type_definition" => {
                names.extend(
                    crate::utility::cert_c::declarator_utils::pointer_typedef_names_in(
                        &child, source,
                    ),
                );
            }
            "preproc_ifdef"
            | "preproc_if"
            | "preproc_else"
            | "preproc_elif"
            | "linkage_specification" => {
                collect_pointer_typedef_names(&child, source, names);
            }
            _ => {}
        }
    }
}

/// Recursively look for the innermost declared name in a declarator
/// subtree, accepting either `identifier` (the ordinary case) or
/// `type_identifier` (the typedef case, where tree-sitter-c's scanner
/// marks the being-declared name).
fn find_type_or_ident_in_declarator(node: &Node, source: &str) -> Option<String> {
    if matches!(node.kind(), "identifier" | "type_identifier") {
        return Some(get_node_text(node, source).to_string());
    }
    for child in node.child_nodes() {
        if let Some(name) = find_type_or_ident_in_declarator(&child, source) {
            return Some(name);
        }
    }
    None
}

/// A `type_definition` whose right-hand type is a bare primitive/sized/named
/// type (not a struct/union/enum body) and whose declarator is a plain alias
/// name (not a pointer/array/function typedef, which don't participate in a
/// scalar signedness chain and are intentionally skipped, same as
/// `collect_from_typedef`'s struct-pointer case).
fn collect_from_simple_typedef(
    node: &Node,
    source: &str,
    typedef_types: &mut HashMap<String, String>,
) {
    if declarator_utils::typedef_head_was_swallowed(node) {
        return;
    }
    let Some(type_node) = node.child_by_field_name("type") else {
        return;
    };
    if !matches!(
        type_node.kind(),
        "primitive_type" | "sized_type_specifier" | "type_identifier"
    ) {
        return;
    }
    let type_text = get_node_text(&type_node, source).trim().to_string();
    if type_text.is_empty() {
        return;
    }

    let mut cursor = node.walk();
    for declarator in node.children_by_field_name("declarator", &mut cursor) {
        // A simple typedef's alias name is lexed as `type_identifier` (the C
        // grammar tracks known typedef names); pointer/array/function
        // declarators wrap it in another node kind and are skipped.
        if declarator.kind() == "type_identifier" {
            let name = get_node_text(&declarator, source).to_string();
            if !name.is_empty() {
                typedef_types
                    .entry(name)
                    .or_insert_with(|| type_text.clone());
            }
        }
    }
}

/// Walk `node` recording every struct (and typedef alias) definition's
/// packed-attribute signal — mirrors `collect_struct_definitions`'
/// traversal shape but only cares about packed-ness (an earlier fix: EXP36-C
/// needs this cross-file since the struct definition is usually in a
/// header, not the file containing the cast).
///
/// `packed` receives names resolved directly from this file alone (a real
/// `__attribute__((packed))`). `candidates` receives `(struct_name,
/// macro_name)` pairs for the trailing-bare-identifier case (e.g. hostap's
/// `STRUCT_PACKED`), since that macro's `#define` may live in a different
/// file than the struct — the caller resolves these against a project-wide
/// packed-macro-name set once all files have been scanned.
pub(crate) fn collect_packed_structs(
    node: &Node,
    source: &str,
    packed: &mut HashSet<String>,
    candidates: &mut Vec<(String, String)>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "struct_specifier" => {
                record_packed_signal(&child, source, packed, candidates);
            }
            "type_definition" => {
                let mut struct_spec = None;
                let mut typedef_name = None;
                for gc in child.child_nodes() {
                    if gc.kind() == "struct_specifier" {
                        struct_spec = Some(gc);
                    }
                    if gc.kind() == "type_identifier" {
                        typedef_name =
                            Some(gc.utf8_text(source.as_bytes()).unwrap_or("").to_string());
                    }
                }
                // A swallowed head leaves the struct a struct, but the
                // names after it are not this typedef's.
                if declarator_utils::typedef_head_was_swallowed(&child) {
                    typedef_name = None;
                }
                if let Some(spec) = struct_spec {
                    let names: Vec<String> = spec
                        .child_by_field_name("name")
                        .map(|n| n.utf8_text(source.as_bytes()).unwrap_or("").to_string())
                        .into_iter()
                        .chain(typedef_name)
                        .filter(|n| !n.is_empty())
                        .collect();
                    match crate::utility::cert_c::ast_utils::struct_specifier_packed_signal(
                        &spec, source,
                    ) {
                        crate::utility::cert_c::ast_utils::PackedSignal::Direct => {
                            packed.extend(names);
                        }
                        crate::utility::cert_c::ast_utils::PackedSignal::MacroCandidate(m) => {
                            for n in names {
                                candidates.push((n, m.clone()));
                            }
                        }
                        crate::utility::cert_c::ast_utils::PackedSignal::No => {}
                    }
                }
            }
            "declaration" => {
                for gc in child.child_nodes() {
                    if gc.kind() == "struct_specifier" {
                        record_packed_signal(&gc, source, packed, candidates);
                    }
                }
            }
            kind if kind.starts_with("preproc_")
                || kind == "linkage_specification"
                || kind == "declaration_list" =>
            {
                collect_packed_structs(&child, source, packed, candidates);
            }
            _ => {}
        }
    }
}

fn record_packed_signal(
    struct_specifier: &Node,
    source: &str,
    packed: &mut HashSet<String>,
    candidates: &mut Vec<(String, String)>,
) {
    if struct_specifier.child_by_field_name("body").is_none() {
        return;
    }
    let Some(name_node) = struct_specifier.child_by_field_name("name") else {
        return;
    };
    let name = name_node.utf8_text(source.as_bytes()).unwrap_or("");
    if name.is_empty() {
        return;
    }
    match crate::utility::cert_c::ast_utils::struct_specifier_packed_signal(
        struct_specifier,
        source,
    ) {
        crate::utility::cert_c::ast_utils::PackedSignal::Direct => {
            packed.insert(name.to_string());
        }
        crate::utility::cert_c::ast_utils::PackedSignal::MacroCandidate(m) => {
            candidates.push((name.to_string(), m));
        }
        crate::utility::cert_c::ast_utils::PackedSignal::No => {}
    }
}

/// Extract field name → type text from a `field_declaration_list` node.
///
/// Anonymous `struct`/`union` members inside the body have their inner fields
/// flattened into the parent, matching C's transparent-access semantics.
fn extract_struct_fields(
    body: &Node,
    source: &str,
) -> (HashMap<String, String>, HashMap<String, String>) {
    let mut fields = HashMap::new();
    let mut shapes = HashMap::new();
    for child in body.child_nodes() {
        if child.kind() == "field_declaration" {
            if let Some((field_name, type_text, shape)) = extract_field_decl(&child, source) {
                fields.insert(field_name.clone(), type_text);
                shapes.insert(field_name, shape);
            } else if let Some(inner) = find_anonymous_inner_body(&child) {
                let (inner_fields, inner_shapes) = extract_struct_fields(&inner, source);
                fields.extend(inner_fields);
                shapes.extend(inner_shapes);
            }
        }
    }
    (fields, shapes)
}

/// For an anonymous `union`/`struct` inside a `field_declaration`, return the
/// inner `field_declaration_list`. Returns `None` for named or non-anonymous
/// specifiers — those are treated as typed fields, not flattened.
fn find_anonymous_inner_body<'a>(field_decl: &Node<'a>) -> Option<Node<'a>> {
    for child in field_decl.child_nodes() {
        if matches!(child.kind(), "union_specifier" | "struct_specifier")
            && child.child_by_field_name("name").is_none()
        {
            if let Some(body) = child.child_by_field_name("body") {
                return Some(body);
            }
        }
    }
    None
}

/// Extract (field_name, type_text, shape) from a single `field_declaration`
/// node.
///
/// A field_declaration looks like: `type_specifiers declarator ;`
/// e.g., `unsigned int flags;` or `char *name;` or `struct Inner *inner;`
///
/// `type_text` is the specifiers, with ` *` appended when any declarator in
/// the declaration is a pointer, and is what other rules read, so it keeps
/// that spelling. It is lossy: `double v[4]` is `"double"` and `double **p` is
/// `"double *"`. `shape` is the exact [`expr_type::declarator_shape`] of the
/// declarator the field is named by, so the specifiers and the shape together
/// give the field's type; a bit-field's shape is `:` and its width as written
/// (`":4"`, `":LRU_BITS"`).
fn extract_field_decl(node: &Node, source: &str) -> Option<(String, String, String)> {
    // Collect type specifier text (everything before the declarator)
    let mut type_parts = Vec::new();
    let mut field_name = None;
    let mut has_pointer = false;
    let mut shape = String::new();

    for child in node.child_nodes() {
        match child.kind() {
            "type_qualifier"
            | "primitive_type"
            | "sized_type_specifier"
            | "struct_specifier"
            | "enum_specifier"
            | "union_specifier"
            | "type_identifier" => {
                type_parts.push(child.utf8_text(source.as_bytes()).unwrap_or("").to_string());
            }
            "field_identifier" => {
                field_name = Some(child.utf8_text(source.as_bytes()).unwrap_or("").to_string());
                shape.clear();
            }
            "pointer_declarator" => {
                has_pointer = true;
                // Extract field_identifier from inside pointer_declarator
                field_name = extract_field_id_from_declarator(&child, source);
                shape = expr_type::declarator_shape(&child);
            }
            "array_declarator" => {
                // e.g., `char name[64];` — extract field_identifier
                field_name = extract_field_id_from_declarator(&child, source);
                shape = expr_type::declarator_shape(&child);
            }
            "bitfield_clause" => {
                // `unsigned type : 4;` -- the width, after the name.
                let width = child
                    .named_child(0)
                    .and_then(|w| w.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("");
                shape = format!(":{}", width.trim());
            }
            "function_declarator" => {
                // Function pointer fields — skip for type resolution purposes
                return None;
            }
            _ => {}
        }
    }

    let name = field_name?;
    if name.is_empty() || type_parts.is_empty() {
        return None;
    }

    let mut type_text = type_parts.join(" ");
    if has_pointer {
        type_text.push_str(" *");
    }

    Some((name, type_text, shape))
}

/// Extract field_identifier from a declarator chain (pointer_declarator, array_declarator).
fn extract_field_id_from_declarator(node: &Node, source: &str) -> Option<String> {
    for child in node.child_nodes() {
        match child.kind() {
            "field_identifier" => {
                return Some(child.utf8_text(source.as_bytes()).unwrap_or("").to_string());
            }
            "pointer_declarator" | "array_declarator" => {
                return extract_field_id_from_declarator(&child, source);
            }
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Include path resolution (-I flag)
// ---------------------------------------------------------------------------

/// The file as written, when `macros` holds a declaration-wrapper macro. The
/// parser's repair pass blanks the declared name beside such an invocation
/// (`GLOBAL0(char cmd[N]);` is not a declaration to it), and reading the
/// declaration back needs the name. Only a file with a wrapper pays the
/// second read.
fn original_for_wrapper_macros(
    macros: &HashMap<String, crate::analyze::macro_expand::FunctionMacro>,
    path: &Path,
) -> Option<String> {
    if !crate::analyze::macro_expand::has_declaration_wrapper(macros) {
        return None;
    }
    crate::parser::read_source_or_transcode(&path.to_string_lossy()).ok()
}

/// One resolved header's macros, aliases, function summaries and macro
/// definitions, merged into `context` (the macro half of `resolve_includes`'
/// per-header harvest). `outside_project` says whether the header lies outside
/// every project root, for `origins`; `written` holds the names the scanned
/// sources write at file scope (`const_eval::file_scope_written_names`).
fn harvest_header_macros(
    context: &mut super::context::ProjectContext,
    root: &tree_sitter::Node,
    hsource: &str,
    header_path: &str,
    model: IntFacts,
    origins: &mut MacroOrigins,
    outside_project: bool,
    written: &HashSet<String>,
) {
    // Collect macro constants and aliases from resolved headers. A header's
    // static is compiled into each includer, which may write its copy: one a
    // scanned file writes is no constant for any of them, as in the prescan.
    let mut header_macros = const_eval::collect_macro_constants(root, hsource, model);
    let statics = const_eval::file_scope_static_names(root, hsource);
    header_macros.retain(|key, _| !names_a_written_static(key, &statics, written));
    Arc::make_mut(&mut context.macro_constants).extend(header_macros.clone());

    const_eval::merge_fixed_arities(
        Arc::make_mut(&mut context.function_arities),
        const_eval::fixed_arities(root, hsource),
    );
    let header_alias_alternatives = const_eval::collect_macro_alias_alternatives(root, hsource);
    let header_aliases = const_eval::settled_aliases(&header_alias_alternatives);
    let header_taint_aliases: Vec<String> = header_aliases
        .iter()
        .filter(|(_, target)| {
            function_summary::ENV03_TAINT_SOURCE_FUNCTIONS.contains(&target.as_str())
        })
        .map(|(alias, _)| alias.clone())
        .collect();

    let header_string_macros = const_eval::collect_string_literal_macros(root, hsource);
    let header_function_macros =
        crate::analyze::macro_expand::collect_function_macros(root, hsource);
    let mut file_summaries = function_summary::compute_summaries(
        root,
        hsource,
        &header_macros,
        PRESCAN_RETURN_RANGES,
        &header_taint_aliases,
        &header_string_macros,
        &header_function_macros,
    );
    // A header's definition is compiled only where something includes it,
    // and a macro some scanned file sets is no build flag (as for the
    // scanned files' own definitions).
    for summary in file_summaries.values_mut() {
        for definition in &mut summary.definitions {
            definition.in_header = true;
            definition.exclusions.retain(|(name, _)| {
                !context.defined_macro_names.contains(name)
                    && !context.undefined_macro_names.contains(name)
            });
        }
    }
    let header_original =
        original_for_wrapper_macros(&header_function_macros, Path::new(header_path));
    fold_header_summaries(
        context,
        file_summaries,
        root,
        hsource,
        &header_function_macros,
        header_original.as_deref(),
    );
    let names: Vec<String> = header_alias_alternatives.keys().cloned().collect();
    const_eval::merge_macro_alias_alternatives(
        Arc::make_mut(&mut context.macro_alias_alternatives),
        header_alias_alternatives,
    );
    for name in names {
        let targets = &context.macro_alias_alternatives[&name];
        let aliases = Arc::make_mut(&mut context.macro_aliases);
        if let [target] = targets.as_slice() {
            aliases.insert(name, target.clone());
        } else {
            aliases.remove(&name);
        }
    }
    let header_audit = crate::analyze::macro_gaps::audit_definitions(hsource, header_path);
    let (header_restrict, header_const_pointee) =
        ast_utils::prototype_parameter_tables(root, hsource, ast_utils::PrototypeScope::Visible);
    for (name, indices) in header_restrict {
        context.restrict_params.entry(name).or_insert(indices);
    }
    for (name, indices) in header_const_pointee {
        Arc::make_mut(&mut context.const_pointee_params)
            .entry(name)
            .or_default()
            .merge(&indices, !outside_project);
    }
    for (name, bodies) in crate::utility::cert_c::format_slots::string_literal_macros(root, hsource)
    {
        add_distinct(
            Arc::make_mut(&mut context.string_literal_macros)
                .entry(name)
                .or_default(),
            bodies,
        );
    }
    for (name, m) in header_function_macros {
        match Arc::make_mut(&mut context.function_macros).entry(name) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(m);
            }
            std::collections::hash_map::Entry::Occupied(mut e) => {
                if !e.get().same_expansion(&m) {
                    let line = header_audit.kept_lines.get(e.key()).copied().unwrap_or(0);
                    context
                        .macro_gaps
                        .push(crate::analyze::macro_gaps::conflicting_definition(
                            e.key(),
                            header_path,
                            line,
                            "a file scanned earlier",
                        ));
                }
                e.get_mut().absorb(m);
            }
        }
    }
    context.macro_gaps.extend(header_audit.gaps);
    let header_definitions = crate::analyze::check_macros::collect_macro_definitions(hsource);
    let header_conditional = crate::analyze::check_macros::collect_conditional_macro_names(hsource);
    let storage_classes = Arc::make_mut(&mut context.storage_class_macros);
    crate::analyze::storage_class_macro::fold_file_storage_classes(
        storage_classes,
        &crate::analyze::compile_commands::real_path(Path::new(header_path)),
        crate::analyze::storage_class_macro::file_storage_classes(
            hsource,
            &header_definitions,
            &header_conditional,
        ),
    );
    crate::analyze::storage_class_macro::retain_storage_classes(storage_classes);
    origins.record(
        outside_project,
        &crate::analyze::compile_commands::real_path(Path::new(header_path)),
        header_definitions.keys(),
    );
    crate::analyze::check_macros::merge_macro_definitions(
        Arc::make_mut(&mut context.macro_definitions),
        header_definitions,
    );
    crate::analyze::check_macros::merge_macro_definitions(
        Arc::make_mut(&mut context.pasting_macro_definitions),
        crate::analyze::check_macros::collect_pasting_macro_definitions(hsource),
    );
    Arc::make_mut(&mut context.conditional_macro_names).extend(header_conditional);
    Arc::make_mut(&mut context.config_dependent_constants)
        .extend(const_eval::config_dependent_constant_names(root, hsource));
    const_eval::merge_char_macro_constants(
        Arc::make_mut(&mut context.char_macro_constants),
        const_eval::collect_char_constants(root, hsource),
    );
}

/// Which `#define`d names come only from headers outside every project root
/// (`ProjectContext::macros_defined_outside_project`), gathered while
/// `resolve_includes` walks the headers.
struct MacroOrigins {
    /// The project roots, canonical. A root that is a file (a single-file
    /// target) stands for the directory holding it. Empty: nothing can be
    /// judged outside.
    roots: Vec<PathBuf>,
    outside: HashSet<String>,
    /// The real paths of the outside headers defining each `outside` name.
    outside_paths: HashMap<String, std::collections::BTreeSet<String>>,
    /// Names the project defines: every name already known, except those an
    /// earlier pass found only outside it -- a context loaded from a prescan
    /// cache (--load-prescan) carries the system headers' definitions too.
    project: HashSet<String>,
}

impl MacroOrigins {
    fn new(project_roots: &[String], context: &super::context::ProjectContext) -> Self {
        let roots = project_roots
            .iter()
            .map(|r| std::fs::canonicalize(r).unwrap_or_else(|_| PathBuf::from(r)))
            .map(|r| match r.parent() {
                Some(dir) if r.is_file() => dir.to_path_buf(),
                _ => r,
            })
            .collect();
        let project = context
            .macro_definitions
            .keys()
            .filter(|name| !context.macros_defined_outside_project.contains(*name))
            .cloned()
            .collect();
        Self {
            roots,
            outside: HashSet::new(),
            outside_paths: HashMap::new(),
            project,
        }
    }

    /// Whether a header at `canonical` is the implementation's.
    fn is_outside(&self, canonical: &Path) -> bool {
        !self.roots.is_empty() && !self.roots.iter().any(|r| canonical.starts_with(r))
    }

    /// The `#define`d `names` of the header at real path `path`.
    fn record<'n>(&mut self, outside: bool, path: &str, names: impl Iterator<Item = &'n String>) {
        if outside {
            for name in names {
                self.outside.insert(name.clone());
                self.outside_paths
                    .entry(name.clone())
                    .or_default()
                    .insert(path.to_string());
            }
        } else {
            self.project.extend(names.cloned());
        }
    }

    /// Fold what was found into `context`: a name the project defines
    /// anywhere is the project's.
    fn finish(self, context: &mut super::context::ProjectContext) {
        let outside = Arc::make_mut(&mut context.macros_defined_outside_project);
        outside.extend(self.outside);
        outside.retain(|name| !self.project.contains(name));
        let origins = Arc::make_mut(&mut context.outside_macro_origins);
        for (name, paths) in self.outside_paths {
            if outside.contains(&name) {
                let slot = origins.entry(name).or_default();
                slot.extend(paths);
                slot.sort();
                slot.dedup();
            }
        }
        origins.retain(|name, _| outside.contains(name));
    }
}

/// Fold a resolved header's summaries and file-scope objects into `context`.
/// A summary replaces an earlier one of the same name, as it always has, but
/// its side effects are the union of both: what calling the name can change
/// is the union over every definition, a header's included.
fn fold_header_summaries(
    context: &mut super::context::ProjectContext,
    file_summaries: HashMap<String, FunctionSummary>,
    root: &Node,
    source: &str,
    function_macros: &HashMap<String, crate::analyze::macro_expand::FunctionMacro>,
    original: Option<&str>,
) {
    let summaries = context.function_summaries.make_mut();
    for (name, mut summary) in file_summaries {
        if let Some(previous) = summaries.get_mut(&name) {
            summary.effects.merge(std::mem::take(&mut previous.effects));
        }
        summaries.insert(name, summary);
    }
    let objects = crate::analyze::side_effects::file_scope_objects(
        root,
        source,
        true,
        function_macros,
        original,
    );
    Arc::make_mut(&mut context.global_object_names).extend(objects.names);
    Arc::make_mut(&mut context.volatile_globals).extend(objects.volatile);
    Arc::make_mut(&mut context.non_volatile_globals).extend(objects.non_volatile);
    Arc::make_mut(&mut context.array_globals).extend(objects.array);
    Arc::make_mut(&mut context.non_array_globals).extend(objects.non_array);
    Arc::make_mut(&mut context.non_pointer_globals).extend(objects.non_pointer);
    crate::analyze::side_effects::merge_pointer_globals(
        Arc::make_mut(&mut context.pointer_globals),
        Arc::make_mut(&mut context.non_pointer_globals),
        objects.pointer,
    );
    Arc::make_mut(&mut context.volatile_typedefs).extend(
        crate::analyze::side_effects::volatile_typedefs(root, source),
    );
}

/// One `#include` waiting in `resolve_includes`' queue.
struct PendingInclude {
    /// The spelling, delimiters stripped.
    path: String,
    /// The directory of the file that names it, searched first.
    source_dir: Option<PathBuf>,
    /// The file whose `#include` this is; `None` for a forced include,
    /// which no file names.
    includer: Option<Arc<str>>,
    /// The `#include` sits in an arm its own file proves is never compiled
    /// (see `extract_include_directives_with_liveness`).
    in_dead_arm: bool,
    /// 1-based line of the directive; 0 for a forced include.
    line: usize,
    form: super::context::IncludeForm,
}

/// Resolve `#include` directives from source files against the given include
/// search paths, parse found headers, and merge declarations into `context`.
///
/// Each resolved header is parsed only once (deduped by canonical path).
/// Both `"quoted.h"` and `<angle.h>` forms are resolved; unfound system
/// headers are silently skipped. Names are matched under `lookup`'s rule; a
/// header found only by ignoring case is recorded as a macro gap against the
/// file that named it, since the build finds it only on a toolchain that
/// ignores case too.
#[allow(clippy::too_many_arguments)]
pub fn resolve_includes(
    source_files: &[String],
    forced_includes: &[String],
    include_paths: &[String],
    project_roots: &[String],
    context: &mut super::context::ProjectContext,
    progress: Option<&dyn ProgressReporter>,
    model: IntFacts,
    lookup: &HeaderLookup,
) -> Result<()> {
    resolve_includes_scoped(
        source_files,
        forced_includes,
        include_paths,
        project_roots,
        context,
        progress,
        model,
        lookup,
        &|_, _| false,
    )
}

/// Parse the header at `resolved` (spelled `header_path`, real path
/// `header_key`) for its declarations and macros, or a source file for the
/// includes it names. Either is read like any prescanned file, so it is
/// admitted and refused the same way (ADR-0017): leaving one out changes what
/// the scanned files' findings rest on, so a refusal joins `failures` (once
/// per file: a file in the scanned tree was already refused under its own
/// path) and the prescan is incomplete. A crash while parsing it is contained
/// the same way: it costs that file's facts and is reported once, never the
/// scan.
fn read_header_for_facts(
    parser: &mut CParser,
    resolved: &Path,
    header_path: &str,
    header_key: &str,
    failures: &mut Vec<ScanFailure>,
) -> Option<(tree_sitter::Tree, String)> {
    let label = format!("prescan of {header_path}");
    let parsed = containment::contain(&label, || {
        super::test_failure_hook("header-read");
        super::input_guard::admit(resolved)
            .map_err(anyhow::Error::from)
            .and_then(|()| parser.parse_file(header_path))
    });
    let err = match parsed {
        Ok(Ok(parsed)) => return Some(parsed),
        Ok(Err(err)) => err,
        Err(failure) => {
            // The parser may have unwound mid-parse; the next file gets a
            // fresh one.
            if let Ok(fresh) = CParser::new() {
                *parser = fresh;
            }
            let reported = failures
                .iter()
                .any(|f| f.stage == containment::Stage::Prescan && f.file == header_path);
            if !reported {
                failures.push(ScanFailure::new(
                    containment::Stage::Prescan,
                    header_path,
                    None,
                    failure,
                ));
            }
            return None;
        }
    };
    let refusal = err.downcast_ref::<super::input_guard::Refusal>()?;
    let reported = failures.iter().any(|f| {
        f.stage == containment::Stage::Input
            && Path::new(&f.file)
                .canonicalize()
                .is_ok_and(|c| c.to_string_lossy() == header_key)
    });
    if !reported {
        failures.push(ScanFailure::refused(header_path, refusal));
    }
    None
}

/// Refusals of included files that no reach so far has made part of the
/// scan: every `#include` that reached the file was in a dead arm, or in a
/// file only dead arms reach, or found it at a path the user excluded from
/// the prescan. A refused file adds no
/// facts whether or not its refusal is reported; it is not reported here,
/// because the user asked for the file to be left out, or no build includes
/// it (ADR-0017 decision 9). A later live, in-scope include of the same real
/// file reports it after all. A crash while reading it is aurora-lint's bug
/// and is reported either way.
#[derive(Default)]
struct HeldRefusals {
    held: HashMap<PathBuf, Vec<ScanFailure>>,
    /// The files a held file's own live includes reached: they are quiet only
    /// because it is, so a live reach of it releases them too.
    through: HashMap<PathBuf, Vec<PathBuf>>,
    /// Headers read only through dead arms so far, by the spelling their own
    /// includes name them with, to their real paths.
    dead_reached: HashMap<Arc<str>, PathBuf>,
    /// For a file a live include reached at an excluded path, every such
    /// includer: a refusal still held at the end is a note.
    excluded_by: HashMap<PathBuf, BTreeSet<Arc<str>>>,
}

/// How one `#include` reached a file: [`HeldRefusals::reach`].
#[derive(Clone, Copy)]
struct Reach {
    /// In a dead arm, or in a file only dead arms reach.
    dead: bool,
    /// Dead, or at an excluded path: a refusal of the file is held.
    quiet: bool,
}

impl HeldRefusals {
    /// Move the input refusals `failures` gained past `reported` into the
    /// holding, under the file's real path.
    fn hold(&mut self, canonical: PathBuf, failures: &mut Vec<ScanFailure>, reported: usize) {
        let mut i = reported;
        while i < failures.len() {
            if failures[i].stage == containment::Stage::Input {
                let refusal = failures.remove(i);
                self.held
                    .entry(canonical.clone())
                    .or_default()
                    .push(refusal);
            } else {
                i += 1;
            }
        }
    }

    /// How an include from `includer` reached the real file `canonical`. One
    /// that is quiet only because its includer is dead is recorded, so that a
    /// live reach of the includer releases it ([`Self::release`]).
    fn reach(
        &mut self,
        includer: Option<&str>,
        in_dead_arm: bool,
        excluded: bool,
        canonical: &Path,
    ) -> Reach {
        let dead_parent = includer.and_then(|i| self.dead_reached.get(i)).cloned();
        let dead = in_dead_arm || dead_parent.is_some();
        if let Some(includer) = includer.filter(|_| excluded && !dead) {
            self.excluded_by
                .entry(canonical.to_path_buf())
                .or_default()
                .insert(Arc::from(includer));
        }
        if let Some(parent) = dead_parent.filter(|_| !in_dead_arm && !excluded) {
            self.through
                .entry(parent)
                .or_default()
                .push(canonical.to_path_buf());
        }
        Reach {
            dead,
            quiet: dead || excluded,
        }
    }

    /// After the first read of `canonical`, spelled `header_path`: hold what
    /// it was refused for if `reach` is quiet, and if dead, make the files it
    /// includes dead too.
    fn after_read(
        &mut self,
        reach: Reach,
        header_path: &str,
        canonical: PathBuf,
        failures: &mut Vec<ScanFailure>,
        reported: usize,
    ) {
        if reach.dead {
            self.dead_reached
                .insert(Arc::from(header_path), canonical.clone());
        }
        if reach.quiet {
            self.hold(canonical, failures, reported);
        }
    }

    /// The refusals still held of files a live include reached at an
    /// excluded path, as notes, one per real file. A file only dead arms
    /// reach gets none: no compiled file includes it, so no analysis lacks
    /// its declarations.
    fn excluded_notes(&self) -> Vec<super::context::ExcludedRefusal> {
        let mut notes: Vec<_> = self
            .held
            .iter()
            .filter_map(|(canonical, refusals)| {
                let includers = self.excluded_by.get(canonical)?;
                let refusal = refusals.first()?;
                Some(super::context::ExcludedRefusal {
                    path: refusal.file.clone(),
                    includers: includers.iter().map(|i| i.to_string()).collect(),
                    cause: refusal.cause,
                    detail: refusal.message.clone(),
                })
            })
            .collect();
        notes.sort();
        notes
    }

    /// Report what is held for `canonical`, now that a live, in-scope
    /// include reached it, and for each file it holds quiet ([`Self::link`]).
    fn release(&mut self, canonical: &Path, failures: &mut Vec<ScanFailure>) {
        let mut pending = vec![canonical.to_path_buf()];
        while let Some(file) = pending.pop() {
            if let Some(refusals) = self.held.remove(&file) {
                failures.extend(refusals);
            }
            pending.extend(self.through.remove(&file).unwrap_or_default());
        }
    }
}

/// [`resolve_includes`] with the prescan scope: `scoped_out(path, root)` is
/// true for a project file the scan leaves out ([`is_scoped_out`]), which then
/// can't stand for a header an include names.
#[allow(clippy::too_many_arguments)]
pub fn resolve_includes_scoped(
    source_files: &[String],
    forced_includes: &[String],
    include_paths: &[String],
    project_roots: &[String],
    context: &mut super::context::ProjectContext,
    progress: Option<&dyn ProgressReporter>,
    model: IntFacts,
    lookup: &HeaderLookup,
    scoped_out: &dyn Fn(&Path, &str) -> bool,
) -> Result<()> {
    if let Some(reporter) = progress {
        reporter.report_include_resolve_start(include_paths.len());
    }
    // The report is this resolution's alone: rows a loaded prescan cache
    // carries came from the host that saved it.
    context.include_report = Default::default();

    // Only search roots inside the project can make an unresolvable include a
    // *project* header. Computed once: the check is filesystem-
    // touching and the answer is the same for every include.
    let mut unresolved = UnresolvedIncludes {
        project_search_paths: project_local_search_paths(include_paths, project_roots),
        ..UnresolvedIncludes::default()
    };
    let mut origins = MacroOrigins::new(project_roots, context);

    let mut parser = CParser::new()?;
    let mut resolved_set: HashSet<PathBuf> = HashSet::new();
    let mut held = HeldRefusals::default();

    // Queue of includes to resolve — supports transitive includes.
    let mut queue: Vec<PendingInclude> = Vec::new();

    let mut includer_real_paths: HashMap<Arc<str>, String> = HashMap::new();
    let mut written: HashSet<String> = HashSet::new();
    // Seed the queue with #include directives from source files. A refused
    // source names no includes: its edges are left out, so a closure stays a
    // lower bound rather than resting on a file the scan did not read.
    for file_path in source_files {
        let key = Path::new(file_path)
            .canonicalize()
            .map_or_else(|_| file_path.clone(), |c| c.to_string_lossy().to_string());
        let parsed = read_header_for_facts(
            &mut parser,
            Path::new(file_path),
            file_path,
            &key,
            &mut context.prescan_failures,
        );
        if let Some((tree, source)) = parsed {
            written.extend(const_eval::file_scope_written_names(
                &tree.root_node(),
                &source,
            ));
            let directives = extract_include_directives_with_liveness(&tree.root_node(), &source);
            let source_dir = Path::new(file_path).parent().map(|p| p.to_path_buf());
            let includer: Arc<str> = Arc::from(file_path.as_str());
            if has_computed_include(&tree.root_node(), &source) {
                add_include_edge(
                    context,
                    &mut includer_real_paths,
                    Some(&includer),
                    super::context::ANY_INCLUDE.to_string(),
                );
            }
            for d in directives {
                queue.push(PendingInclude {
                    path: d.path,
                    source_dir: source_dir.clone(),
                    includer: Some(Arc::clone(&includer)),
                    in_dead_arm: d.in_dead_arm,
                    line: d.line,
                    form: d.form,
                });
            }
        }
    }

    // A forced include (cl's `/FI`) is an `#include` on the first line of
    // every TU, so it is resolved before any header a source names, and in
    // command-line order. The queue pops from the back: pushing the list
    // reversed, after the sources' own includes, pops it first and in order.
    // Like any other header it is looked up on the search paths, unless it is
    // already an absolute path (see `find_header`).
    for header in forced_includes.iter().rev() {
        queue.push(PendingInclude {
            path: header.clone(),
            source_dir: None,
            includer: None,
            in_dead_arm: false,
            line: 0,
            form: super::context::IncludeForm::Quoted,
        });
    }

    let mut packed_struct_candidates: Vec<(String, String)> = Vec::new();
    let mut packed_macro_names: HashSet<String> = HashSet::new();
    // (spelling, includer) pairs already recorded as matched only by case.
    let mut case_seen: HashSet<(String, Option<Arc<str>>)> = HashSet::new();

    // Process queue: resolve each header, parse it, and enqueue its transitive includes
    while let Some(PendingInclude {
        path: include_path,
        source_dir,
        includer,
        in_dead_arm,
        line,
        form,
    }) = queue.pop()
    {
        if let Some(found) = find_header_of_form(
            &include_path,
            form,
            source_dir.as_deref(),
            include_paths,
            lookup,
        ) {
            if found.case_differs && case_seen.insert((include_path.clone(), includer.clone())) {
                context
                    .macro_gaps
                    .extend(crate::analyze::macro_gaps::include_case_gaps(
                        &include_path,
                        includer.as_deref(),
                        &found,
                    ));
            }
            let resolved = found.path;
            let canonical = match resolved.canonicalize() {
                Ok(c) => c,
                Err(_) => resolved.clone(),
            };
            let header_key = canonical.to_string_lossy().to_string();
            // An `#include` in an arm the file proves is never compiled is no
            // edge: a closure through it would make the header's definitions
            // visible to a file no build lets see them. The header is still
            // read below, so a live include of it elsewhere finds its facts.
            if !in_dead_arm {
                add_include_edge(
                    context,
                    &mut includer_real_paths,
                    includer.as_ref(),
                    header_key.clone(),
                );
            }
            // An include in a dead arm, or in a file only dead arms reach, or
            // one that finds an excluded path: a refusal from it is held back
            // (see `HeldRefusals`).
            let excluded = project_roots.iter().any(|r| scoped_out(&resolved, r));
            let reach = held.reach(includer.as_deref(), in_dead_arm, excluded, &canonical);
            if resolved_set.contains(&canonical) {
                if !reach.quiet {
                    held.release(&canonical, &mut context.prescan_failures);
                }
                continue;
            }
            let outside_project = origins.is_outside(&canonical);
            if outside_project {
                Arc::make_mut(&mut context.include_report)
                    .outside_headers
                    .push(header_key.clone());
            }
            resolved_set.insert(canonical.clone());

            let header_path = resolved.to_string_lossy().to_string();
            let reported = context.prescan_failures.len();
            let parsed = read_header_for_facts(
                &mut parser,
                &resolved,
                &header_path,
                &header_key,
                &mut context.prescan_failures,
            );
            held.after_read(
                reach,
                &header_path,
                canonical,
                &mut context.prescan_failures,
                reported,
            );
            if let Some((htree, hsource)) = parsed {
                let root = htree.root_node();
                collect_function_names(
                    &root,
                    &hsource,
                    Arc::make_mut(&mut context.known_functions),
                );
                collect_header_declarations(
                    &root,
                    &hsource,
                    Arc::make_mut(&mut context.header_declared_functions),
                );
                harvest_header_macros(
                    context,
                    &root,
                    &hsource,
                    &header_path,
                    model,
                    &mut origins,
                    outside_project,
                    &written,
                );
                Arc::make_mut(&mut context.file_scope_macro_items).extend(
                    crate::analyze::macro_declarations::file_scope_macro_items(
                        &root,
                        &hsource,
                        &header_key,
                    ),
                );

                // The environment's headers are what the vendor vocabulary
                // models: their `#if` arms (an SDK's `#ifdef` pairs, a
                // libc's `__off_t` chain) are no reading of a name to
                // outrank it.
                if !outside_project {
                    record_header_typedef_arms(context, &root, &hsource, &header_key);
                    record_header_array_typedefs(context, &root, &hsource, &header_key);
                    record_header_type_macros(context, &root, &hsource, &header_key);
                }
                let names = crate::utility::cert_c::declarator_utils::typedef_names_declared(
                    &root, &hsource,
                );
                if !names.is_empty() {
                    Arc::make_mut(&mut context.any_header_typedef_names)
                        .extend(names.iter().cloned());
                    Arc::make_mut(&mut context.typedef_names_by_file)
                        .entry(header_key.clone())
                        .or_default()
                        .extend(names);
                }
                collect_header_tables(
                    context,
                    &root,
                    &hsource,
                    &header_path,
                    &header_key,
                    &mut packed_struct_candidates,
                    &mut packed_macro_names,
                );

                // Enqueue transitive includes from this header
                let header_dir = resolved.parent().map(|p| p.to_path_buf());
                let includer: Arc<str> = Arc::from(header_path.as_str());
                if has_computed_include(&root, &hsource) {
                    add_include_edge(
                        context,
                        &mut includer_real_paths,
                        Some(&includer),
                        super::context::ANY_INCLUDE.to_string(),
                    );
                }
                for d in extract_include_directives_with_liveness(&root, &hsource) {
                    queue.push(PendingInclude {
                        path: d.path,
                        source_dir: header_dir.clone(),
                        includer: Some(Arc::clone(&includer)),
                        in_dead_arm: d.in_dead_arm,
                        line: d.line,
                        form: d.form,
                    });
                }
            }
        } else {
            record_unresolved_include(
                context,
                &mut includer_real_paths,
                &mut unresolved,
                &origins,
                PendingInclude {
                    path: include_path,
                    source_dir,
                    includer,
                    in_dead_arm,
                    line,
                    form,
                },
                project_roots,
                lookup,
                scoped_out,
            );
        }
    }

    origins.finish(context);
    Arc::make_mut(&mut context.include_report).excluded_refused = held.excluded_notes();

    walk_beyond_search_path(
        context,
        &mut parser,
        unresolved.beyond,
        include_paths,
        &unresolved.project_search_paths,
        project_roots,
        &mut unresolved.project_files,
        lookup,
        scoped_out,
    );

    {
        let report = Arc::make_mut(&mut context.include_report);
        report.search_paths = include_paths.to_vec();
        report.forced_includes = forced_includes.to_vec();
        report.unresolved.sort();
        report.unresolved.dedup();
        report.outside_headers.sort();
        report.outside_headers.dedup();
    }

    // Resolve trailing-macro packed-struct candidates against the
    // macro names seen across ALL resolved headers (the macro's #define and
    // the struct's definition may live in different headers, e.g. hostap's
    // STRUCT_PACKED in utils/common.h vs. structs in common/ieee802_11_defs.h).
    for (struct_name, macro_name) in packed_struct_candidates {
        if packed_macro_names.contains(&macro_name) {
            Arc::make_mut(&mut context.packed_structs).insert(struct_name);
        }
    }

    // The alias a pass-through edge needs may live only in a header resolved
    // here (`#define mbedtls_free free` is in include/, while the wrapper
    // that calls it is in library/), so the frees fixpoint runs once more
    // over the now-complete alias map. Monotone, so a rerun is harmless
    // when nothing new resolved.
    let free_aliases = aliases_for_frees(&context.macro_aliases, &context.macro_alias_alternatives);
    function_summary::propagate_transitive_frees(
        context.function_summaries.make_mut(),
        &free_aliases,
    );
    function_summary::propagate_transitive_stores(
        context.function_summaries.make_mut(),
        &context.macro_aliases,
    );
    // A field handed to a wrapper that frees through such an alias is freed
    // only once the rerun above credits the wrapper.
    function_summary::resolve_field_free_edges(
        context.function_summaries.make_mut(),
        &free_aliases,
    );
    function_summary::resolve_reallocating(
        context.function_summaries.make_mut(),
        &free_aliases,
        &context.function_macros,
    );
    function_summary::propagate_transitive_frees_param_fields(
        context.function_summaries.make_mut(),
    );
    // A header can define the callee a wrapper forwards its out-parameter
    // to; monotone, like the reruns around it.
    // A header's macro can hide the `return` a proof must not step over.
    function_summary::apply_macro_jumps_to_out_param_facts(
        context.function_summaries.make_mut(),
        &context.function_macros,
    );
    function_summary::propagate_may_leave_null(context.function_summaries.make_mut());
    function_summary::propagate_iso_format_params(context.function_summaries.make_mut());
    function_summary::propagate_nonnull_returns(
        context.function_summaries.make_mut(),
        &context.function_macros,
    );
    // A pointer-returning wrapper's allocating callee may only resolve once a
    // header defines that callee's own constructor (e.g. a static inline
    // constructor in a header), so this closure needs the same rerun as its
    // siblings above (propagate_returns_allocation is otherwise
    // dark for header-defined constructors here).
    function_summary::propagate_returns_allocation(context.function_summaries.make_mut());
    function_summary::propagate_returned_value_escapes(
        context.function_summaries.make_mut(),
        &context.macro_aliases,
    );
    function_summary::propagate_transitive_clears(
        context.function_summaries.make_mut(),
        &context.macro_aliases,
    );
    function_summary::propagate_transitive_credential_facts(
        context.function_summaries.make_mut(),
        &context.macro_aliases,
    );
    function_summary::settle_definition_facts(context.function_summaries.make_mut(), &free_aliases);
    // Headers resolved here may add a definition of a name, including the
    // `NDEBUG` arm that disqualifies it, so the check table is rebuilt.
    context.abort_check_macros = context.abort_check_noreturn_functions.map(|names| {
        Arc::new(crate::analyze::check_macros::abort_check_macros(
            &context.macro_definitions,
            names,
        ))
    });
    // A resolved header's `#define` may declare an object where a scanned
    // file invokes it, and its own invocations may too.
    crate::analyze::macro_declarations::declare_macro_objects(context);
    // Resolved headers may define functions, and every table the closure
    // reads may have grown.
    context.invalidate_side_effects();

    if let Some(reporter) = progress {
        reporter.report_include_resolve_complete(resolved_set.len());
    }

    Ok(())
}

/// An `#include` no search path resolves: its edge, unless in a dead arm,
/// and its row in the include report.
#[allow(clippy::too_many_arguments)]
fn record_unresolved_include(
    context: &mut super::context::ProjectContext,
    includer_real_paths: &mut HashMap<Arc<str>, String>,
    unresolved: &mut UnresolvedIncludes,
    origins: &MacroOrigins,
    pending: PendingInclude,
    project_roots: &[String],
    lookup: &HeaderLookup,
    scoped_out: &dyn Fn(&Path, &str) -> bool,
) {
    let PendingInclude {
        path: include_path,
        source_dir,
        includer,
        in_dead_arm,
        line,
        form,
    } = pending;
    // It may name a header the prescan read under a search path this
    // run lacks, and a closure that drops it would drop that
    // header's definitions. Not from a dead arm, which no build
    // compiles; the report below still records that row.
    if !in_dead_arm {
        add_include_edge(
            context,
            includer_real_paths,
            includer.as_ref(),
            format!("{}{include_path}", super::context::UNRESOLVED_INCLUDE),
        );
    }
    let (includer_outside, project_header) = unresolved.record(
        context,
        origins,
        include_path.clone(),
        source_dir,
        includer.as_ref(),
        in_dead_arm,
        project_roots,
        lookup,
        scoped_out,
    );
    // Every includer gets its row, so the report names each file a
    // missing header was meant for.
    Arc::make_mut(&mut context.include_report)
        .unresolved
        .push(super::context::UnresolvedInclude {
            spelling: include_path,
            form,
            includer: includer
                .as_ref()
                .map(|i| {
                    includer_real_paths.get(i).cloned().unwrap_or_else(|| {
                        crate::analyze::compile_commands::real_path(Path::new(&**i))
                    })
                })
                .unwrap_or_default(),
            line,
            in_dead_arm,
            includer_outside_project: includer_outside,
            project_header,
        });
}

/// Fold an included header's struct tables, macro-name tables and noreturn
/// declarations into `context`. `packed_struct_candidates` and
/// `packed_macro_names` are settled once every header is read.
fn collect_header_tables(
    context: &mut super::context::ProjectContext,
    root: &tree_sitter::Node,
    hsource: &str,
    header_path: &str,
    header_key: &str,
    packed_struct_candidates: &mut Vec<(String, String)>,
    packed_macro_names: &mut HashSet<String>,
) {
    // Collect struct field types from resolved headers
    let mut header_types = HashMap::new();
    let mut header_shapes = HashMap::new();
    collect_struct_tables(root, hsource, &mut header_types, &mut header_shapes);
    merge_record_tables(
        Arc::make_mut(&mut context.struct_field_types),
        Arc::make_mut(&mut context.struct_field_shapes),
        header_types,
        header_shapes,
    );
    let mut header_aliases = HashMap::new();
    collect_struct_alias_arms(root, hsource, &mut header_aliases);
    if !header_aliases.is_empty() {
        merge_typedef_arms(
            Arc::make_mut(&mut context.struct_alias_arms_by_file)
                .entry(header_key.to_string())
                .or_default(),
            header_aliases,
        );
    }
    let header_layouts = crate::analyze::init_state::file_scope_layouts(root, hsource);
    if !header_layouts.is_empty() {
        merge_record_layouts(
            Arc::make_mut(&mut context.record_layouts_by_file)
                .entry(header_key.to_string())
                .or_default(),
            header_layouts,
        );
    }
    let mut header_arms = RecordMemberArms::new();
    collect_record_member_arms(root, hsource, &mut header_arms);
    if !header_arms.is_empty() {
        merge_record_member_arms(
            Arc::make_mut(&mut context.record_member_arms_by_file)
                .entry(header_key.to_string())
                .or_default(),
            header_arms,
        );
    }
    collect_packed_structs(
        root,
        hsource,
        Arc::make_mut(&mut context.packed_structs),
        packed_struct_candidates,
    );
    crate::utility::cert_c::ast_utils::collect_packed_macro_names(hsource, packed_macro_names);
    crate::utility::cert_c::ast_utils::collect_defined_macro_names(
        hsource,
        Arc::make_mut(&mut context.defined_macro_names),
    );
    crate::utility::cert_c::ast_utils::collect_undefined_macro_names(
        hsource,
        Arc::make_mut(&mut context.undefined_macro_names),
    );
    crate::analyze::macro_expand::collect_function_macro_names(
        hsource,
        Arc::make_mut(&mut context.function_macro_names),
    );
    crate::utility::cert_c::ast_utils::collect_static_macro_names(
        hsource,
        Arc::make_mut(&mut context.static_macro_names),
    );
    crate::analyze::macro_expand::collect_macro_operand_params(
        hsource,
        Arc::make_mut(&mut context.macro_operand_params),
    );
    crate::analyze::macro_expand::merge_function_macro_arms(
        Arc::make_mut(&mut context.function_macro_arms),
        crate::analyze::macro_expand::collect_conditioned_macro_arms(root, hsource),
        header_key,
    );
    crate::utility::cert_c::ast_utils::collect_unused_attribute_macro_names(
        hsource,
        Arc::make_mut(&mut context.unused_attribute_macros),
    );
    // A header outside the scanned set is read once, so its
    // attribute macros are those known when it is reached.
    crate::analyze::noreturn::collect_attribute_noreturn_macro_names(
        hsource,
        Arc::make_mut(&mut context.attribute_noreturn_macros),
    );
    crate::analyze::noreturn::collect_keyword_noreturn_macro_names(
        hsource,
        Arc::make_mut(&mut context.keyword_noreturn_macros),
    );
    let header_candidates = crate::analyze::noreturn::collect_attribute_candidates(
        root,
        hsource,
        &crate::analyze::noreturn::raw_text_or(header_path, hsource),
    );
    let header_keyword_names = crate::analyze::noreturn::keyword_noreturn_declared_in(
        &header_candidates,
        &context.keyword_noreturn_macros,
    );
    Arc::make_mut(&mut context.keyword_noreturn_functions).extend(header_keyword_names);
    let header_attribute_names = crate::analyze::noreturn::attribute_noreturn_declared_in(
        &header_candidates,
        &context.attribute_noreturn_macros,
    );
    Arc::make_mut(&mut context.attribute_noreturn_functions).extend(header_attribute_names);
}

/// File `to` in `include_edges` under the real path of `includer`, or under
/// the empty name for a forced include, which is every file's and which
/// every closure also walks.
/// `real_paths` memoizes each includer's real path.
fn add_include_edge(
    context: &mut super::context::ProjectContext,
    real_paths: &mut HashMap<Arc<str>, String>,
    includer: Option<&Arc<str>>,
    to: String,
) {
    let from = includer.map_or_else(String::new, |f| {
        real_paths
            .entry(Arc::clone(f))
            .or_insert_with(|| crate::analyze::compile_commands::real_path(Path::new(&**f)))
            .clone()
    });
    let edges = Arc::make_mut(&mut context.include_edges)
        .entry(from)
        .or_default();
    if !edges.contains(&to) {
        edges.push(to);
    }
}

/// Whether the file holds a computed `#include` (`#include DEFS_H`), whose
/// header the scan cannot know without expanding the macro: it may be any.
/// Not one in an arm the file proves is never compiled
/// ([`file_proven_dead_lines`](crate::analyze::init_state::file_proven_dead_lines)),
/// which includes nothing in any build.
fn has_computed_include(root: &Node, source: &str) -> bool {
    let computed: Vec<usize> =
        lang_parsing_substrate::query::find_descendants_of_kind(*root, "preproc_include")
            .iter()
            .filter(|inc| {
                inc.child_by_field_name("path")
                    .is_some_and(|p| !matches!(p.kind(), "string_literal" | "system_lib_string"))
            })
            .map(|inc| inc.start_position().row + 1)
            .collect();
    if computed.is_empty() {
        return false;
    }
    let dead = crate::analyze::init_state::file_proven_dead_lines(source);
    computed
        .iter()
        .any(|line| !dead.iter().any(|&(s, e)| (s..=e).contains(line)))
}

/// Extract `#include` directive paths from an AST.
///
/// Walks `preproc_include` nodes and extracts the path string, stripping
/// both `"..."` and `<...>` delimiters. Recurses into `preproc_*` nodes
/// to handle conditional includes.
pub(crate) fn extract_include_directives(node: &Node, source: &str) -> Vec<String> {
    let mut directives = Vec::new();
    extract_includes_recursive(node, source, &mut directives);
    directives.into_iter().map(|(path, _, _)| path).collect()
}

/// [`extract_include_directives`], each path paired with whether its
/// `#include` sits in an arm the file itself proves is never compiled
/// ([`file_proven_dead_lines`](crate::analyze::init_state::file_proven_dead_lines):
/// `#if 0`, `__cplusplus` as C, locally-constant `#define`/`#undef`
/// evidence). A platform-gated arm (`#ifdef NETWARE`) is not dead by that
/// test (ADR-0010 D2) and is reported live.
fn extract_include_directives_with_liveness(node: &Node, source: &str) -> Vec<IncludeDirective> {
    let mut directives = Vec::new();
    extract_includes_recursive(node, source, &mut directives);
    if directives.is_empty() {
        return Vec::new();
    }
    let dead = crate::analyze::init_state::file_proven_dead_lines(source);
    directives
        .into_iter()
        .map(|(path, line, form)| IncludeDirective {
            in_dead_arm: dead.iter().any(|&(s, e)| line >= s && line <= e),
            path,
            line,
            form,
        })
        .collect()
}

/// One `#include` directive: [`extract_include_directives_with_liveness`].
struct IncludeDirective {
    path: String,
    line: usize,
    form: super::context::IncludeForm,
    in_dead_arm: bool,
}

/// Collects each `#include` path with its 1-based line and form.
fn extract_includes_recursive(
    node: &Node,
    source: &str,
    directives: &mut Vec<(String, usize, super::context::IncludeForm)>,
) {
    use super::context::IncludeForm;
    match node.kind() {
        "preproc_include" => {
            // The path child contains the include path (e.g. "foo.h" or <foo.h>)
            if let Some(path_node) = node.child_by_field_name("path") {
                if let Ok(text) = path_node.utf8_text(source.as_bytes()) {
                    let text = text.trim();
                    // Strip delimiters: "foo.h" -> foo.h, <foo.h> -> foo.h
                    let (path, form) =
                        if text.starts_with('"') && text.ends_with('"') && text.len() >= 2 {
                            (&text[1..text.len() - 1], IncludeForm::Quoted)
                        } else if text.starts_with('<') && text.ends_with('>') && text.len() >= 2 {
                            (&text[1..text.len() - 1], IncludeForm::Angle)
                        } else {
                            (text, IncludeForm::Computed)
                        };
                    if !path.is_empty() {
                        directives.push((path.to_string(), node.start_position().row + 1, form));
                    }
                }
            }
        }
        kind if kind.starts_with("preproc_") => {
            // Recurse into conditional compilation blocks
            for child in node.child_nodes() {
                extract_includes_recursive(&child, source, directives);
            }
        }
        _ => {}
    }

    // For non-preproc nodes, walk children (translation_unit, etc.)
    if !node.kind().starts_with("preproc_") {
        for child in node.child_nodes() {
            extract_includes_recursive(&child, source, directives);
        }
    }
}

/// [`find_header`] for an include of `form`. Only a `"quoted"` (or
/// computed) include is looked up in its includer's directory when there is
/// no search path: an `<angle>` include is searched for only on the search
/// paths (C11 6.10.2p2), so with none it resolves to no file unless it is
/// an absolute path. With a search path, both forms try the includer's
/// directory first, as before.
fn find_header_of_form(
    include_path: &str,
    form: super::context::IncludeForm,
    source_dir: Option<&Path>,
    include_search_paths: &[String],
    lookup: &HeaderLookup,
) -> Option<HeaderMatch> {
    if include_search_paths.is_empty()
        && form == super::context::IncludeForm::Angle
        && !Path::new(include_path).is_absolute()
    {
        return None;
    }
    find_header(include_path, source_dir, include_search_paths, lookup)
}

/// Resolve an include path against search directories under `lookup`'s
/// name-matching rule.
///
/// An absolute `include_path` is taken as written. Otherwise the search order
/// is (1) the source file's directory (if available), (2) each `-I` path in
/// order. Returns the first directory holding a matching file: under cl's
/// rule, a case-folded match in an earlier directory beats an exact one in a
/// later directory, as it does for cl.
pub(crate) fn find_header(
    include_path: &str,
    source_dir: Option<&Path>,
    include_search_paths: &[String],
    lookup: &HeaderLookup,
) -> Option<HeaderMatch> {
    // An absolute path names its file outright. Joining it onto a directory
    // below would give the same path, but only when there is a directory to
    // join onto: a forced include has no including file, and a build may pass
    // no search path at all.
    let as_written = Path::new(include_path);
    if as_written.is_absolute() {
        return lookup.find_absolute(as_written);
    }

    // First: try relative to the source file's directory
    if let Some(dir) = source_dir {
        if let Some(found) = lookup.find_in(dir, include_path) {
            return Some(found);
        }
    }

    // Then: try each -I path in order
    include_search_paths
        .iter()
        .find_map(|search_dir| lookup.find_in(Path::new(search_dir), include_path))
}

/// Every in-scope file under the project roots, keyed by its root-relative
/// path under a [`HeaderLookup`]'s rule. Listed the first time an
/// unresolvable include from inside the project asks (which most scans with
/// any such include will), and each spelling's answer is memoized.
#[derive(Default)]
struct ProjectFiles {
    /// (root-relative path key, path on disk), in walk order (sorted by name).
    files: Option<Vec<(String, PathBuf)>>,
    /// Normalized spelling -> its matches.
    memo: HashMap<String, Vec<PathBuf>>,
}

impl ProjectFiles {
    /// The project files whose root-relative path ends in `include_path`,
    /// whole components only (`utils/common.h` matches `src/utils/common.h`
    /// but not `src/myutils/common.h`), in path order. Files the prescan scope
    /// leaves out (`scoped_out`, as for the prescan itself) don't count: a copy
    /// of a generated header under an excluded build tree is never read, so it
    /// can't stand for the missing one. A spelling must have a directory
    /// component: `<stdio.h>` or `"config.h"` would match every shim or
    /// per-directory config of that name. `.` and `..` segments are dropped
    /// first, as `IncludeClosure` drops them.
    fn files_ending_in(
        &mut self,
        include_path: &str,
        project_roots: &[String],
        lookup: &HeaderLookup,
        scoped_out: &dyn Fn(&Path, &str) -> bool,
    ) -> Vec<PathBuf> {
        let Some(spelling) = normalized_include_spelling(include_path) else {
            return Vec::new();
        };
        if let Some(found) = self.memo.get(&spelling) {
            return found.clone();
        }
        let files = self.files.get_or_insert_with(|| {
            let mut files = Vec::new();
            for root in project_roots {
                for entry in WalkDir::new(root)
                    .sort_by_file_name()
                    .into_iter()
                    .filter_map(|e| e.ok())
                {
                    if !entry.file_type().is_file() || scoped_out(entry.path(), root) {
                        continue;
                    }
                    if let Ok(rel) = entry.path().strip_prefix(root) {
                        let key = lookup.key(&rel.to_string_lossy().replace('\\', "/"));
                        files.push((key, entry.path().to_path_buf()));
                    }
                }
            }
            files
        });
        let wanted = lookup.key(&spelling);
        let suffix = format!("/{wanted}");
        let found: Vec<PathBuf> = files
            .iter()
            .filter(|(k, _)| *k == wanted || k.ends_with(&suffix))
            .map(|(_, path)| path.clone())
            .collect();
        self.memo.insert(spelling, found.clone());
        found
    }
}

/// `include_path` with `\\` read as `/` and empty, `.` and `..` segments
/// dropped, or `None` when fewer than two components remain (a bare
/// `"config.h"` names no particular project file).
fn normalized_include_spelling(include_path: &str) -> Option<String> {
    let parts: Vec<&str> = include_path
        .split(['/', '\\'])
        .filter(|segment| !matches!(*segment, "" | "." | ".."))
        .collect();
    (parts.len() >= 2).then(|| parts.join("/"))
}

/// What `resolve_includes` keeps about the includes it can't resolve.
#[derive(Default)]
struct UnresolvedIncludes {
    /// Only search roots inside the project can make an unresolvable include
    /// a *project* header ([`project_local_search_paths`]).
    project_search_paths: Vec<String>,
    project_files: ProjectFiles,
    /// (includer's real path, the include's spelling, a project file whose
    /// path ends in it): where the walk beyond the search path starts.
    beyond: Vec<(String, String, PathBuf)>,
    /// Includes already classified, so the (filesystem-touching)
    /// missing-project-header test runs once per distinct path rather than
    /// once per occurrence (`<stdio.h>` alone recurs in every file of a large
    /// tree). The dead-arm flag is part of the key: an include met first in a
    /// dead arm must not hide a live occurrence of the same spelling. Each
    /// key keeps its (includer outside the project, project header)
    /// classification, for the include report's rows.
    seen: HashMap<(String, Option<PathBuf>, bool), (bool, bool)>,
}

impl UnresolvedIncludes {
    /// Note an include that resolved to no file: queue the project files it
    /// may name for the walk beyond the search path, and record it as a
    /// missing (generated) project header if it is one. Returns the
    /// include's (includer outside the project, project header)
    /// classification, the same for every occurrence of one key.
    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        context: &mut super::context::ProjectContext,
        origins: &MacroOrigins,
        include_path: String,
        source_dir: Option<PathBuf>,
        includer: Option<&Arc<str>>,
        in_dead_arm: bool,
        project_roots: &[String],
        lookup: &HeaderLookup,
        scoped_out: &dyn Fn(&Path, &str) -> bool,
    ) -> (bool, bool) {
        // Only an include the project itself makes can name a header the
        // project is missing. One written inside a header outside every
        // project root is the system's: `/usr/include/ares.h` includes
        // `<sys/bsdskt.h>` for NetWare, and its own directory has a `sys/`,
        // which says nothing about the project. Nor does an include in an arm
        // its file proves is never compiled.
        let includer_outside = source_dir.as_deref().is_some_and(|dir| {
            origins.is_outside(&dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf()))
        });
        // Any include from inside the project that names a project file:
        // seL4's <arch/kernel/apic.h> lives at
        // include/arch/x86/arch/kernel/apic.h. The walk beyond the search
        // path follows it from every includer (not just the first in a
        // directory), since each file's own closure is what decides.
        let elsewhere: Vec<PathBuf> = if !in_dead_arm && !includer_outside {
            self.project_files
                .files_ending_in(&include_path, project_roots, lookup, scoped_out)
        } else {
            Vec::new()
        };
        if let Some(includer) = includer {
            let from = crate::analyze::compile_commands::real_path(Path::new(&**includer));
            for file in &elsewhere {
                self.beyond
                    .push((from.clone(), include_path.clone(), file.clone()));
            }
        }
        let named_elsewhere = !elsewhere.is_empty();
        let key = (include_path.clone(), source_dir.clone(), in_dead_arm);
        if let Some(&class) = self.seen.get(&key) {
            return class;
        }
        // A header the project does have, just not on this run's search path,
        // isn't generated either: wpa_supplicant/*.c includes
        // "utils/common.h", which the real build finds through -I src.
        let looks_missing = !in_dead_arm
            && !includer_outside
            && is_missing_project_header(
                &include_path,
                source_dir.as_deref(),
                &self.project_search_paths,
                lookup,
            );
        let project_header = looks_missing && !named_elsewhere;
        self.seen.insert(key, (includer_outside, project_header));
        context
            .macro_gaps
            .push(crate::analyze::macro_gaps::unresolved_include(
                &include_path,
                None,
                source_dir.as_deref(),
                project_header,
            ));
        if project_header {
            context.unresolved_project_headers.insert(include_path);
        }
        (includer_outside, project_header)
    }
}

/// Follow the project files an unresolvable include names (`beyond`) through
/// their own `#include` lines, recording the edges in
/// `include_edges_beyond_search_path`. Reads include lines only, so no rule
/// sees a new declaration, macro or closure. The one thing it adds outside
/// that field: a missing generated header it finds joins
/// `unresolved_project_headers`, so `--report-macro-gaps` also labels that
/// spelling "project" (a report label, not a finding), and each unresolved
/// include it meets gets its `include_report` row, as in the main pass. Each
/// file is read once
/// (explicit queue plus visited set); a missing header is classified only
/// after the walk, against every search root the matches imply, so the
/// answer doesn't depend on visit order.
#[allow(clippy::too_many_arguments)]
fn walk_beyond_search_path(
    context: &mut super::context::ProjectContext,
    parser: &mut CParser,
    beyond: Vec<(String, String, PathBuf)>,
    include_paths: &[String],
    project_search_paths: &[String],
    project_roots: &[String],
    project_files: &mut ProjectFiles,
    lookup: &HeaderLookup,
    scoped_out: &dyn Fn(&Path, &str) -> bool,
) {
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();
    let mut add = |from: &str, to: String| {
        let list = edges.entry(from.to_string()).or_default();
        if !list.contains(&to) {
            list.push(to);
        }
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut queue: Vec<PathBuf> = Vec::new();
    // The search roots the matches imply: include/arch/x86 when
    // <arch/machine.h> matched include/arch/x86/arch/machine.h. A header
    // missing under one of them is missing from the project, as
    // <arch/object/structures_gen.h> is under include/arch/x86.
    let mut implied_roots: Vec<String> = project_search_paths.to_vec();
    let imply = |spelling: &str, file: &Path, roots: &mut Vec<String>| {
        let Some(normalized) = normalized_include_spelling(spelling) else {
            return;
        };
        let depth = normalized.split('/').count();
        if let Some(root) = file.ancestors().nth(depth) {
            let root = root.to_string_lossy().to_string();
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    };
    for (from, spelling, file) in beyond {
        imply(&spelling, &file, &mut implied_roots);
        let real = crate::analyze::compile_commands::real_path(&file);
        add(&from, real.clone());
        if seen.insert(real) {
            queue.push(file);
        }
    }
    // (spelling, includer's directory, its row in `rows`): unresolved, no
    // project file of that name; classified once the walk has found every
    // implied root.
    let mut unplaced: Vec<(String, Option<PathBuf>, usize)> = Vec::new();
    // Each unresolved include's report row, whether it names a missing
    // project header filled in once `unplaced` is classified.
    let mut rows: Vec<super::context::UnresolvedInclude> = Vec::new();
    while let Some(file) = queue.pop() {
        let from = crate::analyze::compile_commands::real_path(&file);
        // A refused header's include edges are lost, and they decide which
        // files reach a missing generated header: refused out loud.
        let key = file
            .canonicalize()
            .unwrap_or_else(|_| file.clone())
            .to_string_lossy()
            .to_string();
        let Some((tree, source)) = read_header_for_facts(
            parser,
            &file,
            &file.to_string_lossy(),
            &key,
            &mut context.prescan_failures,
        ) else {
            continue;
        };
        let dir = file.parent().map(Path::to_path_buf);
        for directive in extract_include_directives_with_liveness(&tree.root_node(), &source) {
            if directive.in_dead_arm {
                continue;
            }
            let include = directive.path;
            if let Some(found) = find_header_of_form(
                &include,
                directive.form,
                dir.as_deref(),
                include_paths,
                lookup,
            ) {
                let real = crate::analyze::compile_commands::real_path(&found.path);
                add(&from, real.clone());
                // A header the main pass resolved has its own edges there.
                if !context.include_edges.contains_key(&real) && seen.insert(real) {
                    queue.push(found.path);
                }
                continue;
            }
            add(
                &from,
                format!("{}{include}", super::context::UNRESOLVED_INCLUDE),
            );
            // The walk follows project files only, so the includer is the
            // project's.
            rows.push(super::context::UnresolvedInclude {
                spelling: include.clone(),
                form: directive.form,
                includer: from.clone(),
                line: directive.line,
                in_dead_arm: false,
                includer_outside_project: false,
                project_header: false,
            });
            let elsewhere =
                project_files.files_ending_in(&include, project_roots, lookup, scoped_out);
            if elsewhere.is_empty() {
                unplaced.push((include.clone(), dir.clone(), rows.len() - 1));
            }
            for other in elsewhere {
                imply(&include, &other, &mut implied_roots);
                let real = crate::analyze::compile_commands::real_path(&other);
                add(&from, real.clone());
                if seen.insert(real) {
                    queue.push(other);
                }
            }
        }
    }
    for (include, dir, row) in unplaced {
        if is_missing_project_header(&include, dir.as_deref(), &implied_roots, lookup) {
            rows[row].project_header = true;
            context.unresolved_project_headers.insert(include);
        }
    }
    Arc::make_mut(&mut context.include_report)
        .unresolved
        .extend(rows);
    if !edges.is_empty() {
        context.include_edges_beyond_search_path = Arc::new(edges);
    }
}

/// The subset of `include_paths` that lie inside the project being scanned.
///
/// This is the guard that keeps [`is_missing_project_header`] honest. That
/// check asks whether an unresolvable include's *parent directory* exists
/// under some search root — which only says anything about the project if the
/// root itself belongs to the project. Hand `/usr/include` to it and `sys/`,
/// `bits/`, `gnu/` and `linux/` all suddenly exist as parents, so any
/// unresolvable system include starts looking like a missing project header.
///
/// That was not hypothetical: on Debian, `<sys/_types.h>` is referenced
/// conditionally in the glibc graph reachable from `<stdio.h>` and does not
/// exist, and its parent `sys/` does. One such miss set
/// `unresolved_project_headers`, which switched DCL31-C's undeclared-call
/// check off for the *entire* project (see its `set_project_context`) —
/// silently, and in every benchmark project that passed `-I /usr/include`
/// .
///
/// A root with no project root to sit under cannot be judged, so when
/// `project_roots` is empty every path is kept: that preserves the
/// pre-existing behavior for a caller that has nothing to say about its own
/// layout, rather than quietly disabling the seL4 case below.
fn project_local_search_paths(include_paths: &[String], project_roots: &[String]) -> Vec<String> {
    if project_roots.is_empty() {
        return include_paths.to_vec();
    }
    // Best-effort canonicalization: a compile database can name directories
    // that do not exist here, and a path that cannot be canonicalized is
    // compared as written rather than dropped.
    let canon = |p: &str| std::fs::canonicalize(p).unwrap_or_else(|_| PathBuf::from(p));
    let roots: Vec<PathBuf> = project_roots.iter().map(|r| canon(r)).collect();
    include_paths
        .iter()
        .filter(|p| {
            let path = canon(p);
            roots.iter().any(|root| path.starts_with(root))
        })
        .cloned()
        .collect()
}

/// True if an include that `find_header` failed to find is a *project*
/// header rather than a system one: its directory prefix exists under the
/// source file's directory or one of the **project-local** search paths, but
/// the file itself does not.
///
/// `<object/structures_gen.h>` in a tree that has `include/object/` is a
/// header the project is expected to have and doesn't — it is generated by a
/// build step (seL4 runs `tools/bitfield_gen.py` over an `.bf` spec) that a
/// static source checkout never ran. `<sys/socket.h>` is the counter-case:
/// nothing named `sys/` exists under the project, so it's just a system
/// header off the search path, which says nothing about the project's own
/// declarations.
///
/// Pass only project-local roots — see [`project_local_search_paths`] for what
/// happens when a system directory is allowed to answer this question.
///
/// Requiring a directory component is what keeps this conservative: a bare
/// `#include <stdio.h>` or `#include "config.h"` would otherwise match every
/// search root trivially.
///
/// The directory prefix is matched under `lookup`'s rule, so
/// `<Object/gen.h>` finds an `object/` directory when the toolchain ignores
/// case.
pub(crate) fn is_missing_project_header(
    include_path: &str,
    source_dir: Option<&Path>,
    include_search_paths: &[String],
    lookup: &HeaderLookup,
) -> bool {
    // cl also separates components with `\`, which `Path` on a POSIX host
    // does not.
    let include_path = match lookup.mode() {
        IncludeNames::Exact => std::borrow::Cow::Borrowed(include_path),
        IncludeNames::CaseInsensitive => std::borrow::Cow::Owned(include_path.replace('\\', "/")),
    };
    let Some(parent) = Path::new(include_path.as_ref()).parent() else {
        return false;
    };
    if parent.as_os_str().is_empty() {
        return false;
    }

    source_dir
        .into_iter()
        .map(|d| d.to_path_buf())
        .chain(include_search_paths.iter().map(PathBuf::from))
        .any(|root| lookup.dir_exists(&root, parent))
}

/// `more` appended to `into`, each body not already there once.
fn add_distinct(into: &mut Vec<String>, more: Vec<String>) {
    for body in more {
        if !into.contains(&body) {
            into.push(body);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexically_normal_resolves_dot_and_dot_dot_from_the_text() {
        for (path, normal) in [
            ("gen/../other/b.inc", "other/b.inc"),
            ("./src/../gen/a.h", "gen/a.h"),
            ("a/./b//c/", "a/b/c"),
            ("../x/../../y", "../../y"),
            ("/../a/..", "/"),
            ("C:/../a", "C:/a"),
            ("a\\..\\b", "b"),
            ("a/..", "."),
            (".", "."),
        ] {
            assert_eq!(lexically_normal(path), normal, "{path}");
        }
    }

    #[test]
    fn is_scoped_out_matches_the_path_with_dot_dot_resolved() {
        let ignore = lang_parsing_substrate::PathIgnore::new(["gen/**"]).unwrap();
        let out = |root: &str, path: &str| is_scoped_out(&ignore, root, root, Path::new(path));
        assert!(!out("/r", "/r/gen/../other/b.inc"));
        assert!(out("/r", "/r/src/../gen/a.h"));
        assert!(out(".", "./src/../gen/a.h"));
        assert!(!out(".", "./gen/../a.h"));
        assert!(out("./r/", "r/gen/x.h"));
    }

    #[test]
    fn a_typedef_arm_keeps_the_typedefs_own_qualifiers() {
        let (tree, source) = parse_c(
            "typedef _Atomic int a_t;\n\
             typedef _Atomic(unsigned long) b_t;\n\
             typedef const volatile u32 r_t;\n\
             typedef int volatile v_t;\n\
             typedef long plain_t;\n\
             typedef _Atomic(int *) p_t;\n\
             typedef volatile int *vp_t;\n",
        );
        let mut arms = HashMap::new();
        collect_typedef_arms(&tree.root_node(), &source, &mut arms);
        let arm = |name: &str| arms.get(name).cloned().unwrap_or_default();
        assert_eq!(arm("a_t"), ["_Atomic int"]);
        assert_eq!(arm("b_t"), ["_Atomic unsigned long"]);
        assert_eq!(arm("r_t"), ["const volatile u32"]);
        assert_eq!(arm("v_t"), ["volatile int"]);
        assert_eq!(arm("plain_t"), ["long"]);
        // An atomic pointer and a pointer to volatile are no scalar arm.
        assert_eq!(arm("p_t"), [""]);
        assert_eq!(arm("vp_t"), [""]);
        assert_eq!(unqualified_arm("const volatile u32"), "u32");
        assert_eq!(unqualified_arm("_Atomic unsigned long"), "unsigned long");
        assert_eq!(unqualified_arm("long"), "long");
        assert_eq!(unqualified_arm(""), "");
    }

    #[test]
    fn an_array_typedef_is_recorded_with_its_layers_and_the_typedef_it_names() {
        use crate::analyze::context::{ArrayTypedef, TypedefLayer, TypedefSize};
        let (tree, source) = parse_c(
            "typedef int M[3][WIDTH];\n\
             typedef char *Names[2][8];\n\
             typedef M Ms[5];\n\
             typedef M Alias;\n\
             typedef long scalar_t;\n\
             typedef int (*fn_t)(int);\n\
             typedef int Octal[010];\n\
             typedef int Hex[0x8 / 4u];\n\
             typedef int Sum[N + 1];\n\
             #if 0\n\
             typedef int Dead[2][2];\n\
             #endif\n\
             #ifdef WIDE\n\
             typedef int Arms[2][16];\n\
             #else\n\
             typedef int Arms[2][8];\n\
             #endif\n\
             void f(void) { typedef int Local[2][2]; }\n",
        );
        let mut found = HashMap::new();
        collect_array_typedefs(&tree.root_node(), &source, &mut found);
        let array = |size: TypedefSize| TypedefLayer::Array(size);
        assert_eq!(
            found["M"],
            [ArrayTypedef {
                layers: vec![
                    array(TypedefSize::Static(3)),
                    array(TypedefSize::Name("WIDTH".into()))
                ],
                through: None,
            }]
        );
        assert_eq!(
            found["Names"][0].layers,
            [
                array(TypedefSize::Static(2)),
                array(TypedefSize::Static(8)),
                TypedefLayer::Pointer
            ]
        );
        assert_eq!(found["Ms"][0].through.as_deref(), Some("M"));
        assert_eq!(found["Alias"][0].layers, []);
        assert_eq!(found["Arms"].len(), 2);
        // A size of literals is read as C reads them; one with a name in an
        // expression is not read.
        assert_eq!(found["Octal"][0].layers, [array(TypedefSize::Static(8))]);
        assert_eq!(found["Hex"][0].layers, [array(TypedefSize::Static(2))]);
        assert_eq!(found["Sum"][0].layers, [array(TypedefSize::Unread)]);
        for absent in ["scalar_t", "fn_t", "Dead", "Local"] {
            assert!(!found.contains_key(absent), "{absent}");
        }
    }

    fn parse_c(code: &str) -> (tree_sitter::Tree, String) {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        (tree, code.to_string())
    }

    // -- member shapes of a struct redefined into the shared table --

    fn collect_into(code: &str, shapes: &mut FieldTable) {
        let (tree, source) = parse_c(code);
        let mut types = FieldTable::new();
        collect_struct_tables(&tree.root_node(), &source, &mut types, shapes);
    }

    #[test]
    fn redefinition_with_only_guarded_members_replaces_the_earlier_table() {
        // The first definition has an anonymous `sme` with an array `ie`; the
        // second defines the same tag with every member inside #ifdef, so
        // it has no unconditional member. Merging into the shared table must
        // replace the first definition's table, not extend it: its `sme.ie`
        // must not outlive it.
        let mut shapes = FieldTable::new();
        collect_into(
            "struct S { struct { unsigned char ie[8]; } sme; };",
            &mut shapes,
        );
        assert_eq!(shapes["S"].get("sme.ie").map(String::as_str), Some("["));
        collect_into(
            "struct S {\n#ifdef WITH_SME\n    struct sme_t sme;\n#endif\n};",
            &mut shapes,
        );
        assert_eq!(shapes["S"].get("sme.ie"), None, "{:?}", shapes["S"]);
    }

    // -- typedef aliases under platform-conditional redefinition --

    #[test]
    fn typedef_aliases_skip_platform_dead_arms() {
        // hostap src/utils/common.h, reduced: `u16` is defined under
        // `_MSC_VER`, under `__vxworks`, and in the real `#ifndef
        // WPA_TYPES_DEFINED` arm. First-wins kept `UINT16`, a Windows type
        // nothing in a POSIX corpus defines, so every width-sensitive rule
        // saw `u16` as unresolvable. The `#define
        // WPA_TYPES_DEFINED` inside each dead arm must not count as evidence
        // against the live arm.
        let dir = std::env::temp_dir().join("aurora-lint-prescan-platform-typedef-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("common.h"),
            "#ifdef _MSC_VER
             typedef UINT16 u16;
             #define WPA_TYPES_DEFINED
             #endif
             #ifdef __vxworks
             typedef UINT16 u16;
             #define WPA_TYPES_DEFINED
             #endif
             #ifndef WPA_TYPES_DEFINED
             typedef uint16_t u16;
             #define WPA_TYPES_DEFINED
             #endif
             #ifdef CONFIG_WIDE_HANDLE
             typedef unsigned long handle_t;
             #else
             typedef unsigned int handle_t;
             #endif
             #ifdef _WIN32
             typedef unsigned long DWORD_ALIAS;
             #endif
",
        )
        .unwrap();
        std::fs::write(dir.join("use.c"), "#include \"common.h\"\nu16 v;\n").unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            ctx.typedef_types.get("u16").map(String::as_str),
            Some("uint16_t")
        );
        // A build-config guard the profile cannot settle: first-wins as before.
        assert_eq!(
            ctx.typedef_types.get("handle_t").map(String::as_str),
            Some("unsigned long")
        );
        // A name only the dead platform defines is absent, not misresolved.
        assert!(!ctx.typedef_types.contains_key("DWORD_ALIAS"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_typedef_whose_head_the_parse_swallowed_names_no_type() {
        // Cut down from miniaudio: the unknown `WINAPI` sends the parse of
        // the last typedef into recovery, which takes its head into an ERROR
        // and ends it at an invented `;` as
        // `typedef const char *lpSubKey, ulOptions, DWORD`. Read as written,
        // `ulOptions` and `DWORD` become names for `char` in every file.
        let swallowed = r#"    static MA_INLINE ma_uint16 __stdcall ma_atomic_fetch_sub_explicit_16(volatile ma_uint16* dst, ma_uint16 src, ma_atomic_memory_order order)
    {
        #if defined(MA_ATOMIC_IS_LOCK_FREE_16)
            ma_uint16 result = 0;
                    if (order == ma_atomic_memory_order_relaxed) {
            {
            #endif
            {
                {
typedef LONG    (WINAPI * MA_PFN_RegOpenKeyExA)(HKEY hKey, const char* lpSubKey, DWORD ulOptions, DWORD samDesired, HKEY* phkResult);
"#;
        // The same recovery with a struct for the parameter's type: the
        // struct keeps its tag and fields, but the names after it are not
        // aliases of it, and `__attribute__((packed))` makes none of them
        // packed.
        let last = "typedef LONG    (WINAPI * MA_PFN_RegOpenKeyExA)";
        let head = &swallowed[..swallowed.find(last).unwrap()];
        let with_struct = format!(
            "{head}{last}(HKEY hKey, struct tagKey {{ int a; }} * lpSubKey, DWORD ulOptions, DWORD samDesired, HKEY* phkResult);\n"
        );
        let with_packed = format!(
            "{head}typedef LONG    (WINAPI * MA_PFN_X)(HKEY hKey, struct tagPacked {{ int a; }} __attribute__((packed)) lpSubKey, DWORD ulOptions);\n"
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("swallowed.h"), swallowed).unwrap();
        std::fs::write(dir.path().join("with_struct.h"), with_struct).unwrap();
        std::fs::write(dir.path().join("with_packed.h"), with_packed).unwrap();
        std::fs::write(
            dir.path().join("kept.h"),
            "typedef unsigned short WORD;\n\
             typedef WORD DWORD64 DEPRECATED(\"use QWORD\");\n",
        )
        .unwrap();
        let ctx = prescan_directories(
            &[dir.path().to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        for name in ["DWORD", "ulOptions", "samDesired", "lpSubKey", "phkResult"] {
            assert!(!ctx.typedef_types.contains_key(name), "{name}");
            assert!(!ctx.typedef_arms.contains_key(name), "{name}");
            assert!(!ctx.struct_field_types.contains_key(name), "{name}");
            assert!(!ctx.struct_typedef_aliases.contains_key(name), "{name}");
            assert!(!ctx.packed_structs.contains(name), "{name}");
            assert!(!ctx.pointer_typedef_names.contains(name), "{name}");
            assert!(!ctx.any_header_typedef_names.contains(name), "{name}");
        }
        assert!(ctx.struct_field_types.contains_key("tagKey"));
        assert!(ctx.any_header_typedef_names.contains("DWORD64"));
        // A typedef read whole, or repaired only after its name, still
        // names its type.
        assert_eq!(
            ctx.typedef_types.get("WORD").map(String::as_str),
            Some("unsigned short")
        );
        assert_eq!(
            ctx.typedef_types.get("DWORD64").map(String::as_str),
            Some("WORD")
        );
    }

    #[test]
    fn a_union_is_filed_with_its_members_marked_as_sharing_storage() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("cell.h"),
            "union cell { long l; double d; };\n\
             typedef union { int *ip; char *cp; } slot_t;\n\
             struct holder { union { int i; float f; }; int n; };\n",
        )
        .unwrap();
        let ctx = prescan_directories(
            &[dir.path().to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        for name in ["cell", "slot_t"] {
            let shapes = &ctx.struct_field_shapes[name];
            assert!(shapes.contains_key(ANONYMOUS_UNION_KEY), "{name}");
            assert!(shapes.contains_key(UNION_RECORD_KEY), "{name}");
        }
        assert_eq!(
            ctx.struct_field_types["cell"].get("d").map(String::as_str),
            Some("double")
        );
        assert_eq!(
            ctx.struct_field_types["slot_t"]
                .get("ip")
                .map(String::as_str),
            Some("int *")
        );
        // A struct with an anonymous union member says its members share
        // storage, and is still no union.
        let holder = &ctx.struct_field_shapes["holder"];
        assert!(holder.contains_key(ANONYMOUS_UNION_KEY));
        assert!(!holder.contains_key(UNION_RECORD_KEY));
    }

    #[test]
    fn a_union_never_replaces_a_struct_of_the_same_tag() {
        // `struct u` in one header and `union u` in another are different
        // types; each file includes one. Whichever is read last, the struct
        // keeps the bare tag's entry, as it did before unions were filed.
        for union_header in ["0_union.h", "z_union.h"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("m_struct.h"), "struct u { int d; };\n").unwrap();
            std::fs::write(dir.path().join(union_header), "union u { double d; };\n").unwrap();
            std::fs::write(
                dir.path().join("a.c"),
                "#include \"m_struct.h\"\nint f(int y, struct u *x) { return y / x->d; }\n",
            )
            .unwrap();
            std::fs::write(
                dir.path().join("b.c"),
                format!("#include \"{union_header}\"\ndouble g(double y, union u *x) {{ return y / x->d; }}\n"),
            )
            .unwrap();
            let ctx = prescan_directories(
                &[dir.path().to_string_lossy().to_string()],
                None,
                &|_, _| false,
                Default::default(),
            )
            .unwrap();
            assert_eq!(
                ctx.struct_field_types["u"].get("d").map(String::as_str),
                Some("int"),
                "{union_header}"
            );
            assert!(
                !ctx.struct_field_shapes["u"].contains_key(UNION_RECORD_KEY),
                "{union_header}"
            );
        }
    }

    // -- function summary merging across variants --

    #[test]
    fn function_summaries_union_can_return_null_across_variants() {
        // Two definitions of the same function name across two files: one
        // whose body returns an indirect call (so can_return_null is
        // conservatively true) and one whose body returns `&static_var`
        // (so `check_all_returns_nonnull` clears can_return_null). Without
        // the merge, whichever file the prescan processes first wins --
        // when the &-variant wins first, callers of the real nullable
        // variant dereference its return without a null check (hostap
        // eap_teap.c:1387 recall regression, an earlier fix #2).
        let dir = std::env::temp_dir().join("aurora-lint-prescan-variants-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a_real.c"),
            "struct sm { struct { struct cfg *(*g)(void *); } *cb; void *ctx; };\n\
             struct cfg *get_thing(struct sm *sm) {\n\
                 return sm->cb->g(sm->ctx);\n\
             }\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b_stub.c"),
            "struct sm; struct cfg;\n\
             static struct cfg static_cfg;\n\
             struct cfg *get_thing(struct sm *sm) {\n\
                 (void)sm;\n\
                 return &static_cfg;\n\
             }\n",
        )
        .unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let summary = ctx
            .function_summaries
            .get("get_thing")
            .expect("get_thing summary should exist");
        assert!(
            summary.can_return_null,
            "can_return_null must be true when ANY variant of the function may return null"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn function_summaries_merge_output_param_sets_across_variants() {
        // Two definitions of one name, each unconditional about the parameter
        // the other is conditional about. Before an earlier fix none of these sets
        // was merged: whichever file the parallel walk reached first was
        // inserted whole and the other was dropped.
        //
        // The variants are deliberately mirrored so that NEITHER order gives
        // the right answer on its own -- pick either one and MUST comes out
        // non-empty, crediting a caller with a guarantee the other definition
        // does not offer. That is what makes this a regression test rather
        // than a coin flip: the assertions below cannot pass by luck.
        let dir = std::env::temp_dir().join("aurora-lint-prescan-outparam-variants-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a_real.c"),
            "void fill(int flag, int *out, int *always) {\n\
                 if (flag)\n\
                     *out = 1;\n\
                 *always = 2;\n\
             }\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b_stub.c"),
            "void fill(int flag, int *out, int *always) {\n\
                 *out = 7;\n\
                 if (flag)\n\
                     *always = 8;\n\
             }\n",
        )
        .unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let summary = ctx
            .function_summaries
            .get("fill")
            .expect("fill summary should exist");
        assert!(
            summary.modifies_params.contains(&1) && summary.modifies_params.contains(&2),
            "MAY is unioned: both parameters are written by some definition"
        );
        assert!(
            summary.unconditional_modifies_params.is_empty(),
            "MUST is intersected: each variant is conditional about the parameter \
             the other guarantees, so neither guarantee survives -- got {:?}",
            summary.unconditional_modifies_params
        );
        assert!(
            summary.conditional_modifies_params.contains(&1)
                && summary.conditional_modifies_params.contains(&2),
            "both proven unwritten return paths survive the merge -- got {:?}",
            summary.conditional_modifies_params
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- callsite buffer-size collection / aggregation --

    #[test]
    fn test_collect_buf_args_resolves_alloc_and_alias() {
        // `data` aliases an ALLOCA(50) buffer; the call to `sink` should record
        // a 50-element buffer at param 0.
        let code = r#"
            void caller(void) {
                char * data;
                char * buf = (char *)ALLOCA(50 * sizeof(char));
                data = buf;
                sink(data);
            }
        "#;
        let (tree, source) = parse_c(code);
        let mut out = HashMap::new();
        let mut out_fields = HashMap::new();
        collect_callsite_buf_args_from_tree(&tree.root_node(), &source, &mut out, &mut out_fields);
        assert_eq!(out.get("sink"), Some(&vec![vec![Some(50usize)]]));
    }

    #[test]
    fn test_collect_buf_args_resolves_struct_field_size() {
        // `myStruct.structFirst = data;` where `data` aliases a 100-element
        // buffer -- the call to `sink` should record that field's size at
        // param 0 (Juliet flow variant 67).
        let code = r#"
            void caller(void) {
                twoIntsStruct * data;
                twoIntsStruct buf[100];
                myStructType myStruct;
                data = buf;
                myStruct.structFirst = data;
                sink(myStruct);
            }
        "#;
        let (tree, source) = parse_c(code);
        let mut out = HashMap::new();
        let mut out_fields = HashMap::new();
        collect_callsite_buf_args_from_tree(&tree.root_node(), &source, &mut out, &mut out_fields);
        let sites = out_fields.get("sink").expect("sink call recorded");
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0][0].get("structFirst"), Some(&100usize));
    }

    #[test]
    fn test_aggregate_field_buffer_sizes_disqualifies_on_any_unresolved_call() {
        let mut sites: HashMap<String, Vec<Vec<HashMap<String, usize>>>> = HashMap::new();
        // `good`: both call sites resolve `structFirst` -> min(100, 200) = 100.
        let mut a = HashMap::new();
        a.insert("structFirst".to_string(), 100usize);
        let mut b = HashMap::new();
        b.insert("structFirst".to_string(), 200usize);
        sites.insert("good".into(), vec![vec![a], vec![b]]);
        // `mixed`: one call resolves `structFirst`, the other call passes
        // *something* at that position but never resolves it -- disqualified.
        let mut c = HashMap::new();
        c.insert("structFirst".to_string(), 100usize);
        sites.insert("mixed".into(), vec![vec![c], vec![HashMap::new()]]);

        let mut summaries: HashMap<String, FunctionSummary> = HashMap::new();
        summaries.insert("good".into(), closed_summary());
        summaries.insert("mixed".into(), closed_summary());
        aggregate_callsite_field_buffer_sizes(&sites, &mut summaries, &HashSet::new());

        assert_eq!(
            summaries["good"]
                .callsite_param_field_buffer_size
                .get(&0)
                .and_then(|f| f.get("structFirst")),
            Some(&100usize)
        );
        assert!(summaries["mixed"]
            .callsite_param_field_buffer_size
            .is_empty());
    }

    #[test]
    fn test_aggregate_buf_args_takes_min_and_skips_unresolved() {
        let mut sites: HashMap<String, Vec<Vec<Option<usize>>>> = HashMap::new();
        // Two callers of `good` pass 100 and 200 → min 100 recorded.
        sites.insert("good".into(), vec![vec![Some(100)], vec![Some(200)]]);
        // `mixed` has one resolved and one unresolved caller → not recorded.
        sites.insert("mixed".into(), vec![vec![Some(100)], vec![None]]);
        let mut summaries: HashMap<String, FunctionSummary> = HashMap::new();
        summaries.insert("good".into(), closed_summary());
        summaries.insert("mixed".into(), closed_summary());
        aggregate_callsite_buf_args(&sites, &mut summaries, &HashSet::new());
        assert_eq!(
            summaries["good"].callsite_param_buffer_size.get(&0),
            Some(&100usize)
        );
        assert!(summaries["mixed"].callsite_param_buffer_size.is_empty());
    }

    /// A summary whose collected call sites are all of them: `static`, with
    /// its address never taken.
    fn closed_summary() -> FunctionSummary {
        FunctionSummary {
            has_internal_linkage: true,
            ..Default::default()
        }
    }

    /// Every caller-set aggregation records nothing for a function whose
    /// caller set is open, whichever way it is open: external linkage, or a
    /// static whose address is taken (ADR-0011). The taint one keeps a
    /// tainted caller, which an unseen caller cannot make less tainted, and
    /// drops only the clean verdict.
    #[test]
    fn an_open_caller_set_gets_no_caller_side_proof() {
        let exported = FunctionSummary::default();
        let escaping = FunctionSummary {
            has_internal_linkage: true,
            address_taken: true,
            ..Default::default()
        };
        for open in [exported, escaping] {
            assert!(!open.caller_set_is_closed());
            let mut summaries: HashMap<String, FunctionSummary> = HashMap::new();
            summaries.insert("f".into(), open);

            let ints = HashMap::from([("f".to_string(), vec![vec![Some((2i64, 2i64))]])]);
            aggregate_callsite_int_args(&ints, &mut summaries, &HashSet::new());
            let bufs = HashMap::from([("f".to_string(), vec![vec![Some(100usize)]])]);
            aggregate_callsite_buf_args(&bufs, &mut summaries, &HashSet::new());
            let fields = HashMap::from([(
                "f".to_string(),
                vec![vec![HashMap::from([("buf".to_string(), 100usize)])]],
            )]);
            aggregate_callsite_field_buffer_sizes(&fields, &mut summaries, &HashSet::new());
            let validated = HashMap::from([("f".to_string(), vec![vec![true]])]);
            aggregate_callsite_validated_args(&validated, &mut summaries);
            let taint = HashMap::from([("f".to_string(), vec![vec![false, true]])]);
            aggregate_callsite_taint_args(&taint, &mut summaries, &HashSet::new());

            let f = &summaries["f"];
            assert!(f.callsite_param_int_range.is_empty());
            assert!(f.callsite_param_buffer_size.is_empty());
            assert!(f.callsite_param_field_buffer_size.is_empty());
            assert!(f.callsite_param_validated.is_empty());
            assert!(
                !f.callsite_param_taint_observed.contains(&0),
                "no clean verdict"
            );
            assert!(f.callsite_param_tainted.contains(&1));
            assert!(f.callsite_param_taint_observed.contains(&1));
        }
    }

    #[test]
    fn test_aggregate_buf_args_skips_header_declared() {
        let mut sites: HashMap<String, Vec<Vec<Option<usize>>>> = HashMap::new();
        sites.insert("pub_api".into(), vec![vec![Some(100)]]);
        let mut summaries: HashMap<String, FunctionSummary> = HashMap::new();
        summaries.insert("pub_api".into(), FunctionSummary::default());
        let mut headers = HashSet::new();
        headers.insert("pub_api".to_string());
        aggregate_callsite_buf_args(&sites, &mut summaries, &headers);
        // External callers are unknowable → no bound recorded.
        assert!(summaries["pub_api"].callsite_param_buffer_size.is_empty());
    }

    // -- collect_function_names --

    #[test]
    fn test_collect_function_names_definitions() {
        let code = "void foo(void) {} int bar(int x) { return x; }";
        let (tree, source) = parse_c(code);
        let mut names = HashSet::new();
        collect_function_names(&tree.root_node(), &source, &mut names);
        assert!(names.contains("foo"));
        assert!(names.contains("bar"));
    }

    #[test]
    fn test_collect_function_names_declarations() {
        let code = "void foo(void); int bar(int x);";
        let (tree, source) = parse_c(code);
        let mut names = HashSet::new();
        collect_function_names(&tree.root_node(), &source, &mut names);
        assert!(names.contains("foo"));
        assert!(names.contains("bar"));
    }

    #[test]
    fn test_collect_function_names_pointer_return() {
        let code = "char *strdup(const char *s); int *get_ptr(void) { return 0; }";
        let (tree, source) = parse_c(code);
        let mut names = HashSet::new();
        collect_function_names(&tree.root_node(), &source, &mut names);
        assert!(names.contains("strdup"));
        assert!(names.contains("get_ptr"));
    }

    #[test]
    fn test_collect_function_names_inside_ifdef() {
        let code = "#ifdef FEATURE\nvoid guarded(void) {}\n#endif\n";
        let (tree, source) = parse_c(code);
        let mut names = HashSet::new();
        collect_function_names(&tree.root_node(), &source, &mut names);
        assert!(names.contains("guarded"));
    }

    #[test]
    fn test_collect_function_names_macro() {
        let code = "#define MY_FUNC(x) ((x) + 1)\n";
        let (tree, source) = parse_c(code);
        let mut names = HashSet::new();
        collect_function_names(&tree.root_node(), &source, &mut names);
        assert!(names.contains("MY_FUNC"));
    }

    // -- collect_header_declarations --

    #[test]
    fn test_collect_header_declarations_skips_static() {
        let code = "void public_func(int x);\nstatic void internal(void);";
        let (tree, source) = parse_c(code);
        let mut names = HashSet::new();
        collect_header_declarations(&tree.root_node(), &source, &mut names);
        assert!(names.contains("public_func"));
        assert!(!names.contains("internal"));
    }

    // -- collect_call_graph --

    #[test]
    fn test_collect_call_graph() {
        let code = "void a(void) { b(); c(); } void b(void) { c(); }";
        let (tree, source) = parse_c(code);
        let mut graph = HashMap::new();
        collect_call_graph(&tree.root_node(), &source, &mut graph);
        assert!(graph.get("a").unwrap().contains("b"));
        assert!(graph.get("a").unwrap().contains("c"));
        assert!(graph.get("b").unwrap().contains("c"));
    }

    // -- collect_ambiguous_call_targets --

    #[test]
    fn test_collect_ambiguous_call_targets_field_expression() {
        // sqlite3_mem_methods-style vtable dispatch: `db->xFree(...)` must
        // never be trusted to resolve to any same-named global `xFree`.
        let code = "void caller(struct db *db) { db->xFree(db, 0); }";
        let (tree, source) = parse_c(code);
        let mut out = HashSet::new();
        collect_ambiguous_call_targets(&tree.root_node(), &source, &mut out);
        assert!(out.contains("xFree"));
    }

    #[test]
    fn test_collect_ambiguous_call_targets_parameter_shadowed_identifier() {
        // A callback passed by parameter and invoked by its parameter name
        // is never a call to a same-named global function -- C scoping
        // rules make the parameter binding shadow the file-scope name.
        let code = "void dispatch(void (*on_publish)(int), int x) { on_publish(x); }";
        let (tree, source) = parse_c(code);
        let mut out = HashSet::new();
        collect_ambiguous_call_targets(&tree.root_node(), &source, &mut out);
        assert!(out.contains("on_publish"));
    }

    #[test]
    fn test_collect_ambiguous_call_targets_local_var_loaded_from_field() {
        // mosquitto's callback__on_publish pattern: a local
        // variable is loaded from a struct field (not a bare identifier, so
        // the substrate's alias resolution can't follow it) and then
        // invoked by the local variable's own name.
        let code = "void dispatch(struct mosquitto *mosq) {\n\
                        void (*on_publish)(int);\n\
                        on_publish = mosq->on_publish;\n\
                        on_publish(1);\n\
                    }";
        let (tree, source) = parse_c(code);
        let mut out = HashSet::new();
        collect_ambiguous_call_targets(&tree.root_node(), &source, &mut out);
        assert!(out.contains("on_publish"));
    }

    #[test]
    fn test_collect_ambiguous_call_targets_ignores_ordinary_calls() {
        let code = "void b(void) {} void a(void) { b(); }";
        let (tree, source) = parse_c(code);
        let mut out = HashSet::new();
        collect_ambiguous_call_targets(&tree.root_node(), &source, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn test_collect_call_graph_resolves_fn_ptr_alias() {
        // Juliet variant 65a pattern: function pointer assigned to a sink
        // function, then invoked via the pointer. The call graph should
        // record the underlying function as a callee of `caller`.
        let code = "void target(char *d) {}\n\
                    void caller(void) {\n\
                        void (*fp)(char *) = target;\n\
                        char *data = 0;\n\
                        fp(data);\n\
                    }";
        let (tree, source) = parse_c(code);
        let mut graph = HashMap::new();
        collect_call_graph(&tree.root_node(), &source, &mut graph);
        let callees = graph.get("caller").expect("caller present");
        assert!(
            callees.contains("target"),
            "expected 'target' in callees, got {callees:?}"
        );
    }

    #[test]
    fn test_collect_call_graph_resolves_fn_ptr_address_of() {
        // Initializer uses the address-of form `&target`, exercising the
        // unary-argument unwrap in `rhs_target_function_name`.
        let code = "void target(int x) {}\n\
                    void caller(void) {\n\
                        int (*fp)(int) = &target;\n\
                        fp(1);\n\
                    }";
        let (tree, source) = parse_c(code);
        let mut graph = HashMap::new();
        collect_call_graph(&tree.root_node(), &source, &mut graph);
        let callees = graph.get("caller").expect("caller present");
        assert!(
            callees.contains("target"),
            "expected 'target' in callees, got {callees:?}"
        );
    }

    #[test]
    fn test_collect_call_graph_ifdef_spanning_brace_does_not_leak_swallowed_sibling_calls() {
        // Regression for the sqlite3Init/sqlite3InitOne false MSC04-C
        // indirect-recursion cycle, reproduced with the real
        // sqlite3/src/prepare.c source (trimmed to the two functions
        // involved): a brace that opens under `#ifndef
        // SQLITE_OMIT_AUTHORIZATION` and closes under a second, identical
        // guard a few lines later can't be reconciled by tree-sitter-c
        // without a real preprocessor. It emits a local error and
        // sqlite3InitOne's function_definition never closes normally,
        // nesting sqlite3Init as a descendant. Without the has_error()
        // guard, sqlite3InitOne's callee set wrongly absorbed sqlite3Init's
        // calls too -- including a call back to sqlite3InitOne itself,
        // producing a false self-recursion edge that doesn't exist in the
        // source.
        let code = r#"int sqlite3InitOne(sqlite3 *db, int iDb, char **pzErrMsg, u32 mFlags){
  int rc;
  int i;
#ifndef SQLITE_OMIT_DEPRECATED
  int size;
#endif
  Db *pDb;
  char const *azArg[6];
  int meta[5];
  InitData initData;
  const char *zSchemaTabName;
  int openedTransaction = 0;
  int mask = ((db->mDbFlags & DBFLAG_EncodingFixed) | ~DBFLAG_EncodingFixed);

  assert( (db->mDbFlags & DBFLAG_SchemaKnownOk)==0 );
  assert( iDb>=0 && iDb<db->nDb );
  assert( db->aDb[iDb].pSchema );
  assert( sqlite3_mutex_held(db->mutex) );
  assert( iDb==1 || sqlite3BtreeHoldsMutex(db->aDb[iDb].pBt) );

  db->init.busy = 1;

  /* Construct the in-memory representation schema tables (sqlite_schema or
  ** sqlite_temp_schema) by invoking the parser directly.  The appropriate
  ** table name will be inserted automatically by the parser so we can just
  ** use the abbreviation "x" here.  The parser will also automatically tag
  ** the schema table as read-only. */
  azArg[0] = "table";
  azArg[1] = zSchemaTabName = SCHEMA_TABLE(iDb);
  azArg[2] = azArg[1];
  azArg[3] = "1";
  azArg[4] = "CREATE TABLE x(type text,name text,tbl_name text,"
                            "rootpage int,sql text)";
  azArg[5] = 0;
  initData.db = db;
  initData.iDb = iDb;
  initData.rc = SQLITE_OK;
  initData.pzErrMsg = pzErrMsg;
  initData.mInitFlags = mFlags;
  initData.nInitRow = 0;
  initData.mxPage = 0;
  sqlite3InitCallback(&initData, 5, (char **)azArg, 0);
  db->mDbFlags &= mask;
  if( initData.rc ){
    rc = initData.rc;
    goto error_out;
  }

  /* Create a cursor to hold the database open
  */
  pDb = &db->aDb[iDb];
  if( pDb->pBt==0 ){
    assert( iDb==1 );
    DbSetProperty(db, 1, DB_SchemaLoaded);
    rc = SQLITE_OK;
    goto error_out;
  }

  /* If there is not already a read-only (or read-write) transaction opened
  ** on the b-tree database, open one now. If a transaction is opened, it 
  ** will be closed before this function returns.  */
  sqlite3BtreeEnter(pDb->pBt);
  if( sqlite3BtreeTxnState(pDb->pBt)==SQLITE_TXN_NONE ){
    rc = sqlite3BtreeBeginTrans(pDb->pBt, 0, 0);
    if( rc!=SQLITE_OK ){
      sqlite3SetString(pzErrMsg, db, sqlite3ErrStr(rc));
      goto initone_error_out;
    }
    openedTransaction = 1;
  }

  /* Get the database meta information.
  **
  ** Meta values are as follows:
  **    meta[0]   Schema cookie.  Changes with each schema change.
  **    meta[1]   File format of schema layer.
  **    meta[2]   Size of the page cache.
  **    meta[3]   Largest rootpage (auto/incr_vacuum mode)
  **    meta[4]   Db text encoding. 1:UTF-8 2:UTF-16LE 3:UTF-16BE
  **    meta[5]   User version
  **    meta[6]   Incremental vacuum mode
  **    meta[7]   unused
  **    meta[8]   unused
  **    meta[9]   unused
  **
  ** Note: The #defined SQLITE_UTF* symbols in sqliteInt.h correspond to
  ** the possible values of meta[4].
  */
  for(i=0; i<ArraySize(meta); i++){
    sqlite3BtreeGetMeta(pDb->pBt, i+1, (u32 *)&meta[i]);
  }
  if( (db->flags & SQLITE_ResetDatabase)!=0 ){
    memset(meta, 0, sizeof(meta));
  }
  pDb->pSchema->schema_cookie = meta[BTREE_SCHEMA_VERSION-1];

  /* If opening a non-empty database, check the text encoding. For the
  ** main database, set sqlite3.enc to the encoding of the main database.
  ** For an attached db, it is an error if the encoding is not the same
  ** as sqlite3.enc.
  */
  if( meta[BTREE_TEXT_ENCODING-1] ){  /* text encoding */
    if( iDb==0 && (db->mDbFlags & DBFLAG_EncodingFixed)==0 ){
      u8 encoding;
#ifndef SQLITE_OMIT_UTF16
      /* If opening the main database, set ENC(db). */
      encoding = (u8)meta[BTREE_TEXT_ENCODING-1] & 3;
      if( encoding==0 ) encoding = SQLITE_UTF8;
#else
      encoding = SQLITE_UTF8;
#endif
      sqlite3SetTextEncoding(db, encoding);
    }else{
      /* If opening an attached database, the encoding much match ENC(db) */
      if( (meta[BTREE_TEXT_ENCODING-1] & 3)!=ENC(db) ){
        sqlite3SetString(pzErrMsg, db, "attached databases must use the same"
            " text encoding as main database");
        rc = SQLITE_ERROR;
        goto initone_error_out;
      }
    }
  }
  pDb->pSchema->enc = ENC(db);

  if( pDb->pSchema->cache_size==0 ){
#ifndef SQLITE_OMIT_DEPRECATED
    size = sqlite3AbsInt32(meta[BTREE_DEFAULT_CACHE_SIZE-1]);
    if( size==0 ){ size = SQLITE_DEFAULT_CACHE_SIZE; }
    pDb->pSchema->cache_size = size;
#else
    pDb->pSchema->cache_size = SQLITE_DEFAULT_CACHE_SIZE;
#endif
    sqlite3BtreeSetCacheSize(pDb->pBt, pDb->pSchema->cache_size);
  }

  /*
  ** file_format==1    Version 3.0.0.
  ** file_format==2    Version 3.1.3.  // ALTER TABLE ADD COLUMN
  ** file_format==3    Version 3.1.4.  // ditto but with non-NULL defaults
  ** file_format==4    Version 3.3.0.  // DESC indices.  Boolean constants
  */
  pDb->pSchema->file_format = (u8)meta[BTREE_FILE_FORMAT-1];
  if( pDb->pSchema->file_format==0 ){
    pDb->pSchema->file_format = 1;
  }
  if( pDb->pSchema->file_format>SQLITE_MAX_FILE_FORMAT ){
    sqlite3SetString(pzErrMsg, db, "unsupported file format");
    rc = SQLITE_ERROR;
    goto initone_error_out;
  }

  /* Ticket #2804:  When we open a database in the newer file format,
  ** clear the legacy_file_format pragma flag so that a VACUUM will
  ** not downgrade the database and thus invalidate any descending
  ** indices that the user might have created.
  */
  if( iDb==0 && meta[BTREE_FILE_FORMAT-1]>=4 ){
    db->flags &= ~(u64)SQLITE_LegacyFileFmt;
  }

  /* Read the schema information out of the schema tables
  */
  assert( db->init.busy );
  initData.mxPage = sqlite3BtreeLastPage(pDb->pBt);
  {
    char *zSql;
    zSql = sqlite3MPrintf(db, 
        "SELECT*FROM\"%w\".%s ORDER BY rowid",
        db->aDb[iDb].zDbSName, zSchemaTabName);
#ifndef SQLITE_OMIT_AUTHORIZATION
    {
      sqlite3_xauth xAuth;
      xAuth = db->xAuth;
      db->xAuth = 0;
#endif
      rc = sqlite3_exec(db, zSql, sqlite3InitCallback, &initData, 0);
#ifndef SQLITE_OMIT_AUTHORIZATION
      db->xAuth = xAuth;
    }
#endif
    if( rc==SQLITE_OK ) rc = initData.rc;
    sqlite3DbFree(db, zSql);
#ifndef SQLITE_OMIT_ANALYZE
    if( rc==SQLITE_OK ){
      sqlite3AnalysisLoad(db, iDb);
    }
#endif
  }
  assert( pDb == &(db->aDb[iDb]) );
  if( db->mallocFailed ){
    rc = SQLITE_NOMEM_BKPT;
    sqlite3ResetAllSchemasOfConnection(db);
    pDb = &db->aDb[iDb];
  }else
  if( rc==SQLITE_OK || ((db->flags&SQLITE_NoSchemaError) && rc!=SQLITE_NOMEM)){
    /* Hack: If the SQLITE_NoSchemaError flag is set, then consider
    ** the schema loaded, even if errors (other than OOM) occurred. In
    ** this situation the current sqlite3_prepare() operation will fail,
    ** but the following one will attempt to compile the supplied statement
    ** against whatever subset of the schema was loaded before the error
    ** occurred.
    **
    ** The primary purpose of this is to allow access to the sqlite_schema
    ** table even when its contents have been corrupted.
    */
    DbSetProperty(db, iDb, DB_SchemaLoaded);
    rc = SQLITE_OK;
  }

  /* Jump here for an error that occurs after successfully allocating
  ** curMain and calling sqlite3BtreeEnter(). For an error that occurs
  ** before that point, jump to error_out.
  */
initone_error_out:
  if( openedTransaction ){
    sqlite3BtreeCommit(pDb->pBt);
  }
  sqlite3BtreeLeave(pDb->pBt);

error_out:
  if( rc ){
    if( rc==SQLITE_NOMEM || rc==SQLITE_IOERR_NOMEM ){
      sqlite3OomFault(db);
    }
    sqlite3ResetOneSchema(db, iDb);
  }
  db->init.busy = 0;
  return rc;
}

/*
** Initialize all database files - the main database file, the file
** used to store temporary tables, and any additional database files
** created using ATTACH statements.  Return a success code.  If an
** error occurs, write an error message into *pzErrMsg.
**
** After a database is initialized, the DB_SchemaLoaded bit is set
** bit is set in the flags field of the Db structure. 
*/
int sqlite3Init(sqlite3 *db, char **pzErrMsg){
  int i, rc;
  int commit_internal = !(db->mDbFlags&DBFLAG_SchemaChange);
  
  assert( sqlite3_mutex_held(db->mutex) );
  assert( sqlite3BtreeHoldsMutex(db->aDb[0].pBt) );
  assert( db->init.busy==0 );
  ENC(db) = SCHEMA_ENC(db);
  assert( db->nDb>0 );
  /* Do the main schema first */
  if( !DbHasProperty(db, 0, DB_SchemaLoaded) ){
    rc = sqlite3InitOne(db, 0, pzErrMsg, 0);
    if( rc ) return rc;
  }
  /* All other schemas after the main schema. The "temp" schema must be last */
  for(i=db->nDb-1; i>0; i--){
    assert( i==1 || sqlite3BtreeHoldsMutex(db->aDb[i].pBt) );
    if( !DbHasProperty(db, i, DB_SchemaLoaded) ){
      rc = sqlite3InitOne(db, i, pzErrMsg, 0);
      if( rc ) return rc;
    }
  }
  if( commit_internal ){
    sqlite3CommitInternalChanges(db);
  }
  return SQLITE_OK;
}

"#;
        let (tree, source) = parse_c(code);
        let mut graph = HashMap::new();
        collect_call_graph(&tree.root_node(), &source, &mut graph);

        // The real edge must still be found (via sqlite3Init's own,
        // correctly scoped span).
        assert!(
            graph.get("sqlite3Init").unwrap().contains("sqlite3InitOne"),
            "expected sqlite3Init -> sqlite3InitOne, got {:?}",
            graph.get("sqlite3Init")
        );
        // sqlite3InitOne must NOT be credited with calling itself -- that
        // edge only exists because the corrupted span swallowed sqlite3Init
        // (whose real body calls sqlite3InitOne) as a descendant.
        let init_one_callees = graph.get("sqlite3InitOne").cloned().unwrap_or_default();
        assert!(
            !init_one_callees.contains("sqlite3InitOne"),
            "false self-recursion edge leaked into sqlite3InitOne's callees: {init_one_callees:?}"
        );
        // Likewise sqlite3CommitInternalChanges is only ever called from
        // sqlite3Init's real body, never sqlite3InitOne's.
        assert!(
            !init_one_callees.contains("sqlite3CommitInternalChanges"),
            "sqlite3Init's callees leaked into sqlite3InitOne: {init_one_callees:?}"
        );
    }

    #[test]
    fn test_collect_call_graph_mis_parsed_if_does_not_lose_real_calls() {
        // Regression for a second false-negative discovered while validating
        // the has_error() fix above: sqlite3/src/vdbemem.c's valueFromExpr
        // has an unrelated, separate parse error that makes tree-sitter-c
        // mis-parse one of its `if` blocks as a nameless
        // function_definition-shaped node. That node is NOT a real swallowed
        // sibling (extract_function_name_from_declarator returns None for
        // it, so it never gets its own call-graph entry) -- it's debris from
        // error recovery, and the real call to valueFromFunction lives
        // textually inside it. Stopping at every nested function_definition
        // once has_error() is true (the naive version of the fix) silently
        // dropped that real call. The fix must only stop at *nameable*
        // nested nodes.
        let code = r#"static int valueFromExpr(
  sqlite3 *db,                    /* The database connection */
  const Expr *pExpr,              /* The expression to evaluate */
  u8 enc,                         /* Encoding to use */
  u8 affinity,                    /* Affinity to use */
  sqlite3_value **ppVal,          /* Write the new value here */
  struct ValueNewStat4Ctx *pCtx   /* Second argument for valueNew() */
){
  int op;
  char *zVal = 0;
  sqlite3_value *pVal = 0;
  int negInt = 1;
  const char *zNeg = "";
  int rc = SQLITE_OK;

  assert( pExpr!=0 );
  while( (op = pExpr->op)==TK_UPLUS || op==TK_SPAN ) pExpr = pExpr->pLeft;
  if( op==TK_REGISTER ) op = pExpr->op2;

  /* Compressed expressions only appear when parsing the DEFAULT clause
  ** on a table column definition, and hence only when pCtx==0.  This
  ** check ensures that an EP_TokenOnly expression is never passed down
  ** into valueFromFunction(). */
  assert( (pExpr->flags & EP_TokenOnly)==0 || pCtx==0 );

  if( op==TK_CAST ){
    u8 aff;
    assert( !ExprHasProperty(pExpr, EP_IntValue) );
    aff = sqlite3AffinityType(pExpr->u.zToken,0);
    rc = valueFromExpr(db, pExpr->pLeft, enc, aff, ppVal, pCtx);
    testcase( rc!=SQLITE_OK );
    if( *ppVal ){
#ifdef SQLITE_ENABLE_STAT4
      rc = ExpandBlob(*ppVal);
#else
      /* zero-blobs only come from functions, not literal values.  And
      ** functions are only processed under STAT4 */
      assert( (ppVal[0][0].flags & MEM_Zero)==0 );
#endif
      sqlite3VdbeMemCast(*ppVal, aff, enc);
      sqlite3ValueApplyAffinity(*ppVal, affinity, enc);
    }
    return rc;
  }

  /* Handle negative integers in a single step.  This is needed in the
  ** case when the value is -9223372036854775808. Except - do not do this
  ** for hexadecimal literals.  */
  if( op==TK_UMINUS ){
    Expr *pLeft = pExpr->pLeft;
    if( (pLeft->op==TK_INTEGER || pLeft->op==TK_FLOAT) ){
      if( ExprHasProperty(pLeft, EP_IntValue)
       || pLeft->u.zToken[0]!='0' || (pLeft->u.zToken[1] & ~0x20)!='X'
      ){
        pExpr = pLeft;
        op = pExpr->op;
        negInt = -1;
        zNeg = "-";
      }
    }
  }

  if( op==TK_STRING || op==TK_FLOAT || op==TK_INTEGER ){
    pVal = valueNew(db, pCtx);
    if( pVal==0 ) goto no_mem;
    if( ExprHasProperty(pExpr, EP_IntValue) ){
      sqlite3VdbeMemSetInt64(pVal, (i64)pExpr->u.iValue*negInt);
    }else{
      i64 iVal;
      if( op==TK_INTEGER && 0==sqlite3DecOrHexToI64(pExpr->u.zToken, &iVal) ){
        sqlite3VdbeMemSetInt64(pVal, iVal*negInt);
      }else{
        zVal = sqlite3MPrintf(db, "%s%s", zNeg, pExpr->u.zToken);
        if( zVal==0 ) goto no_mem;
        sqlite3ValueSetStr(pVal, -1, zVal, SQLITE_UTF8, SQLITE_DYNAMIC);
      }
    }
    if( affinity==SQLITE_AFF_BLOB ){
      if( op==TK_FLOAT ){
        assert( pVal && pVal->z && pVal->flags==(MEM_Str|MEM_Term) );
        sqlite3AtoF(pVal->z, &pVal->u.r);
        pVal->flags = MEM_Real;
      }else if( op==TK_INTEGER ){
        /* This case is required by -9223372036854775808 and other strings
        ** that look like integers but cannot be handled by the
        ** sqlite3DecOrHexToI64() call above.  */
        sqlite3ValueApplyAffinity(pVal, SQLITE_AFF_NUMERIC, SQLITE_UTF8);
      }
    }else{
      sqlite3ValueApplyAffinity(pVal, affinity, SQLITE_UTF8);
    }
    assert( (pVal->flags & MEM_IntReal)==0 );
    if( pVal->flags & (MEM_Int|MEM_IntReal|MEM_Real) ){
      testcase( pVal->flags & MEM_Int );
      testcase( pVal->flags & MEM_Real );
      pVal->flags &= ~MEM_Str;
    }
    if( enc!=SQLITE_UTF8 ){
      rc = sqlite3VdbeChangeEncoding(pVal, enc);
    }
  }else if( op==TK_UMINUS ) {
    /* This branch happens for multiple negative signs.  Ex: -(-5) */
    if( SQLITE_OK==valueFromExpr(db,pExpr->pLeft,enc,affinity,&pVal,pCtx) 
     && pVal!=0
    ){
      sqlite3VdbeMemNumerify(pVal);
      if( pVal->flags & MEM_Real ){
        pVal->u.r = -pVal->u.r;
      }else if( pVal->u.i==SMALLEST_INT64 ){
#ifndef SQLITE_OMIT_FLOATING_POINT
        pVal->u.r = -(double)SMALLEST_INT64;
#else
        pVal->u.r = LARGEST_INT64;
#endif
        MemSetTypeFlag(pVal, MEM_Real);
      }else{
        pVal->u.i = -pVal->u.i;
      }
      sqlite3ValueApplyAffinity(pVal, affinity, enc);
    }
  }else if( op==TK_NULL ){
    pVal = valueNew(db, pCtx);
    if( pVal==0 ) goto no_mem;
    sqlite3VdbeMemSetNull(pVal);
  }
#ifndef SQLITE_OMIT_BLOB_LITERAL
  else if( op==TK_BLOB ){
    int nVal;
    assert( !ExprHasProperty(pExpr, EP_IntValue) );
    assert( pExpr->u.zToken[0]=='x' || pExpr->u.zToken[0]=='X' );
    assert( pExpr->u.zToken[1]=='\'' );
    pVal = valueNew(db, pCtx);
    if( !pVal ) goto no_mem;
    zVal = &pExpr->u.zToken[2];
    nVal = sqlite3Strlen30(zVal)-1;
    assert( zVal[nVal]=='\'' );
    sqlite3VdbeMemSetStr(pVal, sqlite3HexToBlob(db, zVal, nVal), nVal/2,
                         0, SQLITE_DYNAMIC);
  }
#endif
#ifdef SQLITE_ENABLE_STAT4
  else if( op==TK_FUNCTION && pCtx!=0 ){
    rc = valueFromFunction(db, pExpr, enc, affinity, &pVal, pCtx);
  }
#endif
  else if( op==TK_TRUEFALSE ){
    assert( !ExprHasProperty(pExpr, EP_IntValue) );
    pVal = valueNew(db, pCtx);
    if( pVal ){
      pVal->flags = MEM_Int;
      pVal->u.i = pExpr->u.zToken[4]==0;
      sqlite3ValueApplyAffinity(pVal, affinity, enc);
    }
  }

  *ppVal = pVal;
  return rc;

no_mem:
#ifdef SQLITE_ENABLE_STAT4
  if( pCtx==0 || NEVER(pCtx->pParse->nErr==0) )
#endif
    sqlite3OomFault(db);
  sqlite3DbFree(db, zVal);
  assert( *ppVal==0 );
#ifdef SQLITE_ENABLE_STAT4
  if( pCtx==0 ) sqlite3ValueFree(pVal);
#else
  assert( pCtx==0 ); sqlite3ValueFree(pVal);
#endif
  return SQLITE_NOMEM_BKPT;
}

/*
"#;
        let (tree, source) = parse_c(code);
        let mut graph = HashMap::new();
        collect_call_graph(&tree.root_node(), &source, &mut graph);
        let callees = graph.get("valueFromExpr").cloned().unwrap_or_default();
        assert!(
            callees.contains("valueFromFunction"),
            "real call inside a mis-parsed if-block was dropped: {callees:?}"
        );
    }

    #[test]
    fn test_collect_call_graph_plain_pointer_not_aliased() {
        // A plain pointer assignment `void *p = some_var;` is not a function
        // pointer — make sure we don't pollute the call graph with `some_var`
        // as a callee just because p is later indirected somehow.
        let code = "void caller(void) {\n\
                        int x = 0;\n\
                        int *p = &x;\n\
                        *p = 1;\n\
                    }";
        let (tree, source) = parse_c(code);
        let mut graph = HashMap::new();
        collect_call_graph(&tree.root_node(), &source, &mut graph);
        let callees = graph.get("caller").cloned().unwrap_or_default();
        assert!(
            !callees.contains("x"),
            "plain pointer decl should not produce callee edge: {callees:?}"
        );
    }

    // -- collect_local_var_states --

    #[test]
    fn test_local_var_null() {
        let code = "void f(void) { int *p = NULL; }";
        let (tree, source) = parse_c(code);
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let states = collect_local_var_states(&body, &source);
        assert_eq!(states.get("p"), Some(&NullState::DefinitelyNull));
    }

    #[test]
    fn test_local_var_string_literal() {
        let code = r#"void f(void) { char *s = "hello"; }"#;
        let (tree, source) = parse_c(code);
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let states = collect_local_var_states(&body, &source);
        assert_eq!(states.get("s"), Some(&NullState::NotNull));
    }

    #[test]
    fn test_local_var_malloc() {
        let code = "void f(void) { void *p = malloc(10); }";
        let (tree, source) = parse_c(code);
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let states = collect_local_var_states(&body, &source);
        assert_eq!(states.get("p"), Some(&NullState::PossiblyNull));
    }

    #[test]
    fn test_local_var_stack_array_not_null() {
        // Stack arrays are always non-null
        let code = "void f(void) { char buf[64]; }";
        let (tree, source) = parse_c(code);
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let states = collect_local_var_states(&body, &source);
        assert_eq!(states.get("buf"), Some(&NullState::NotNull));
    }

    // -- collect_early_return_null_guards --

    #[test]
    fn test_early_return_null_guard() {
        let code = "void f(int *p) { if (p == NULL) return; *p = 1; }";
        let (tree, source) = parse_c(code);
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let mut states = HashMap::new();
        collect_early_return_null_guards(&body, &source, &mut states);
        assert_eq!(states.get("p"), Some(&NullState::NotNull));
    }

    #[test]
    fn test_early_return_bang_guard() {
        let code = "void f(int *p) { if (!p) return; *p = 1; }";
        let (tree, source) = parse_c(code);
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let mut states = HashMap::new();
        collect_early_return_null_guards(&body, &source, &mut states);
        assert_eq!(states.get("p"), Some(&NullState::NotNull));
    }

    // -- is_simple_identifier --

    #[test]
    fn test_is_simple_identifier() {
        assert!(is_simple_identifier("foo"));
        assert!(is_simple_identifier("_bar"));
        assert!(is_simple_identifier("baz123"));
        assert!(!is_simple_identifier(""));
        assert!(!is_simple_identifier("123abc"));
        assert!(!is_simple_identifier("a b"));
        assert!(!is_simple_identifier("a+b"));
    }

    // -- collect_struct_definitions --

    #[test]
    fn test_struct_named() {
        let code = "struct Point { int x; int y; };";
        let (tree, source) = parse_c(code);
        let mut fields = HashMap::new();
        collect_struct_definitions(&tree.root_node(), &source, &mut fields);
        let point = fields.get("Point").expect("Point not found");
        assert_eq!(point.get("x"), Some(&"int".to_string()));
        assert_eq!(point.get("y"), Some(&"int".to_string()));
    }

    #[test]
    fn test_struct_typedef() {
        let code = "typedef struct { char *name; int age; } Person;";
        let (tree, source) = parse_c(code);
        let mut fields = HashMap::new();
        collect_struct_definitions(&tree.root_node(), &source, &mut fields);
        let person = fields.get("Person").expect("Person not found");
        assert!(person.contains_key("name"));
        assert!(person.contains_key("age"));
    }

    // -- extract_include_directives --

    #[test]
    fn test_extract_includes() {
        let code = "#include <stdio.h>\n#include \"myheader.h\"\n";
        let (tree, source) = parse_c(code);
        let dirs = extract_include_directives(&tree.root_node(), &source);
        assert!(dirs.contains(&"stdio.h".to_string()));
        assert!(dirs.contains(&"myheader.h".to_string()));
    }

    #[test]
    fn test_extract_includes_conditional() {
        let code = "#ifdef HAVE_FOO\n#include \"foo.h\"\n#endif\n";
        let (tree, source) = parse_c(code);
        let dirs = extract_include_directives(&tree.root_node(), &source);
        assert!(dirs.contains(&"foo.h".to_string()));
    }

    // -- find_header --

    #[test]
    fn test_resolve_header_source_dir() {
        let dir = tempfile::TempDir::new().unwrap();
        let header = dir.path().join("test.h");
        std::fs::File::create(&header).unwrap();
        let result = find_header("test.h", Some(dir.path()), &[], &HeaderLookup::default());
        assert!(result.is_some());
    }

    #[test]
    fn test_resolve_header_include_path() {
        let dir = tempfile::TempDir::new().unwrap();
        let header = dir.path().join("sys.h");
        std::fs::File::create(&header).unwrap();
        let search = vec![dir.path().to_string_lossy().to_string()];
        let result = find_header("sys.h", None, &search, &HeaderLookup::default());
        assert!(result.is_some());
    }

    #[test]
    fn test_resolve_header_not_found() {
        assert!(find_header("nonexistent.h", None, &[], &HeaderLookup::default()).is_none());
    }

    #[test]
    fn a_backslash_name_can_be_a_missing_project_header_under_cl() {
        let root = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(root.path().join("include/Object")).unwrap();
        let search = vec![root.path().join("include").to_string_lossy().to_string()];
        let cl = HeaderLookup::new(IncludeNames::CaseInsensitive);
        assert!(is_missing_project_header(
            "object\\gen.h",
            None,
            &search,
            &cl
        ));
        assert!(!is_missing_project_header(
            "object\\gen.h",
            None,
            &search,
            &HeaderLookup::default()
        ));
    }

    /// An array typedef in a header reached only through another header is
    /// filed under its own header's path, with its layers and the typedef a
    /// typedef of it names, so a translation unit's include closure can
    /// follow the chain from header to header.
    #[test]
    fn an_array_typedef_is_filed_under_each_header_of_a_chain() {
        use crate::analyze::context::{ArrayTypedef, TypedefLayer, TypedefSize};
        let root = tempfile::TempDir::new().unwrap();
        let src = root.path().join("src");
        let include = root.path().join("include");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&include).unwrap();
        std::fs::write(
            include.join("rows.h"),
            "#define WIDTH 4\ntypedef int Grid[3][WIDTH];\n",
        )
        .unwrap();
        std::fs::write(
            include.join("chain.h"),
            "#include \"rows.h\"\ntypedef Grid Grids[2];\n",
        )
        .unwrap();
        let c_file = src.join("use.c");
        std::fs::write(&c_file, "#include <chain.h>\nGrids g;\n").unwrap();
        let mut ctx = ProjectContext::new();
        resolve_includes(
            &[c_file.to_string_lossy().to_string()],
            &[],
            &[include.to_string_lossy().to_string()],
            &[root.path().to_string_lossy().to_string()],
            &mut ctx,
            None,
            Default::default(),
            &HeaderLookup::default(),
        )
        .unwrap();
        let filed = |header: &str, name: &str| {
            let key = crate::analyze::compile_commands::real_path(&include.join(header));
            ctx.array_typedefs_by_file
                .get(&key)
                .and_then(|m| m.get(name))
                .cloned()
                .unwrap_or_default()
        };
        assert_eq!(
            filed("rows.h", "Grid"),
            [ArrayTypedef {
                layers: vec![
                    TypedefLayer::Array(TypedefSize::Static(3)),
                    TypedefLayer::Array(TypedefSize::Name("WIDTH".into())),
                ],
                through: None,
            }]
        );
        assert_eq!(
            filed("chain.h", "Grids"),
            [ArrayTypedef {
                layers: vec![TypedefLayer::Array(TypedefSize::Static(2))],
                through: Some("Grid".into()),
            }]
        );
        // Each typedef is filed under the header that defines it alone.
        assert!(filed("chain.h", "Grid").is_empty());
    }

    /// A Windows source spells the SDK's `ShlObj.h` as `Shlobj.h`. cl finds
    /// it; so does the scan under cl's rule, and it says which spelling
    /// differed. Under exact matching the header is out of reach, as for GCC.
    #[test]
    fn resolve_includes_matches_names_under_the_toolchain_rule() {
        use crate::analyze::macro_gaps::MacroGapKind;
        use crate::settings::IncludeNames;
        let root = tempfile::TempDir::new().unwrap();
        let src = root.path().join("src");
        let sdk = root.path().join("sdk");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&sdk).unwrap();
        std::fs::write(sdk.join("ShlObj.h"), "#define SHL_IDX 8\n").unwrap();
        let c_file = src.join("a.c");
        std::fs::write(&c_file, "#include <Shlobj.h>\nint a;\n").unwrap();
        let sources = [c_file.to_string_lossy().to_string()];
        let search = [sdk.to_string_lossy().to_string()];
        let scan = |mode| {
            let mut ctx = ProjectContext::new();
            resolve_includes(
                &sources,
                &[],
                &search,
                &[root.path().to_string_lossy().to_string()],
                &mut ctx,
                None,
                Default::default(),
                &HeaderLookup::new(mode),
            )
            .unwrap();
            ctx
        };

        // Exact matching takes the file system's answer, which on a
        // case-insensitive one (macOS, drvfs) accepts any spelling.
        if crate::analyze::include_names::temp_fs_ignores_case() {
            eprintln!(
                "resolve_includes_matches_names_under_the_toolchain_rule: exact-mode miss \
                 skipped, the temporary directory's file system ignores case"
            );
        } else {
            let exact = scan(IncludeNames::Exact);
            assert!(!exact.macro_constants.contains_key("SHL_IDX"));
            assert!(exact
                .macro_gaps
                .iter()
                .any(|g| g.kind == MacroGapKind::UnresolvedInclude && g.name == "Shlobj.h"));
        }

        let cl = scan(IncludeNames::CaseInsensitive);
        assert_eq!(cl.macro_constants.get("SHL_IDX"), Some(&8));
        let mismatches: Vec<_> = cl
            .macro_gaps
            .iter()
            .filter(|g| g.kind == MacroGapKind::IncludeCaseMismatch)
            .collect();
        assert_eq!(mismatches.len(), 1, "{:?}", cl.macro_gaps);
        assert_eq!(mismatches[0].name, "Shlobj.h");
        assert_eq!(mismatches[0].file, sources[0]);
        assert!(mismatches[0].detail.contains("ShlObj.h"));
    }

    // -- aggregate_callsite_null_states --

    /// Two summaries that differ only in `address_taken`, over the same
    /// all-NotNull call sites: the vote is NotNull for both, and only the one
    /// whose address nothing takes gets the proof. The vote is deliberately
    /// left alone -- a caller nothing collected cannot make a collected one's
    /// argument less non-null -- so asserting both halves is what pins the
    /// change down to the proof.
    #[test]
    fn an_address_taken_callee_gets_the_vote_but_not_the_proof() {
        for address_taken in [false, true] {
            let mut summaries = HashMap::new();
            summaries.insert(
                "sink".to_string(),
                FunctionSummary {
                    dereferences_params: vec![0].into_iter().collect(),
                    has_internal_linkage: true,
                    address_taken,
                    ..Default::default()
                },
            );
            let callsite_args = HashMap::from([(
                "sink".to_string(),
                vec![vec![NullState::NotNull], vec![NullState::NotNull]],
            )]);
            aggregate_callsite_null_states(&callsite_args, &mut summaries, &HashSet::new());
            let summary = summaries.get("sink").unwrap();
            assert_eq!(
                summary.callsite_param_null_states.get(&0),
                Some(&NullState::NotNull),
                "the vote is unchanged either way (address_taken = {address_taken})"
            );
            assert_eq!(
                summary.callsite_param_proven_nonnull.contains(&0),
                !address_taken,
                "the proof holds only while no call site is unaccounted for \
                 (address_taken = {address_taken})"
            );
        }
    }

    /// A declared closed program closes an external function's caller set,
    /// never `main`'s, and taking the function's address in any file opens
    /// it again. Undeclared, the address pass leaves an external function
    /// alone, as it always did: it was open already.
    #[test]
    fn a_declared_closed_program_closes_external_caller_sets_but_not_mains() {
        let external = || FunctionSummary {
            has_internal_linkage: false,
            ..Default::default()
        };
        let mut summaries = HashMap::from([
            ("called".to_string(), external()),
            ("stored".to_string(), external()),
            ("main".to_string(), external()),
        ]);
        let stored_somewhere = HashSet::from(["stored".to_string()]);

        let mut undeclared = summaries.clone();
        mark_address_taken(&mut undeclared, &stored_somewhere);
        assert!(undeclared.values().all(|s| !s.caller_set_is_closed()));
        assert!(!undeclared["stored"].address_taken);

        function_summary::close_declared_caller_sets(&mut summaries);
        mark_address_taken(&mut summaries, &stored_somewhere);
        assert!(summaries["called"].caller_set_is_closed());
        assert!(summaries["stored"].address_taken);
        assert!(!summaries["stored"].caller_set_is_closed());
        assert!(!summaries["main"].caller_set_is_closed());
    }

    #[test]
    fn test_aggregate_all_not_null() {
        let mut summaries = HashMap::new();
        summaries.insert(
            "sink".to_string(),
            FunctionSummary {
                dereferences_params: vec![0].into_iter().collect(),
                ..Default::default()
            },
        );
        let callsite_args = HashMap::from([(
            "sink".to_string(),
            vec![vec![NullState::NotNull], vec![NullState::NotNull]],
        )]);
        aggregate_callsite_null_states(&callsite_args, &mut summaries, &HashSet::new());
        assert_eq!(
            summaries
                .get("sink")
                .unwrap()
                .callsite_param_null_states
                .get(&0),
            Some(&NullState::NotNull)
        );
    }

    #[test]
    fn test_aggregate_any_null_produces_possibly_null() {
        let mut summaries = HashMap::new();
        summaries.insert(
            "sink".to_string(),
            FunctionSummary {
                dereferences_params: vec![0].into_iter().collect(),
                ..Default::default()
            },
        );
        let callsite_args = HashMap::from([(
            "sink".to_string(),
            vec![vec![NullState::NotNull], vec![NullState::DefinitelyNull]],
        )]);
        aggregate_callsite_null_states(&callsite_args, &mut summaries, &HashSet::new());
        assert_eq!(
            summaries
                .get("sink")
                .unwrap()
                .callsite_param_null_states
                .get(&0),
            Some(&NullState::PossiblyNull)
        );
    }

    // -- collect_callsite_args_from_tree --

    #[test]
    fn test_callsite_args_null() {
        let code = "void caller(void) { sink(NULL); }";
        let (tree, source) = parse_c(code);
        let mut args = HashMap::new();
        let mut field_args = HashMap::new();
        let mut pointee_args = HashMap::new();
        collect_callsite_args_from_tree(
            &tree.root_node(),
            &source,
            &mut args,
            &mut field_args,
            &mut pointee_args,
        );
        assert_eq!(args.get("sink").unwrap()[0][0], NullState::DefinitelyNull);
    }

    #[test]
    fn test_callsite_args_local_var() {
        let code = r#"void caller(void) { char *s = "hi"; sink(s); }"#;
        let (tree, source) = parse_c(code);
        let mut args = HashMap::new();
        let mut field_args = HashMap::new();
        let mut pointee_args = HashMap::new();
        collect_callsite_args_from_tree(
            &tree.root_node(),
            &source,
            &mut args,
            &mut field_args,
            &mut pointee_args,
        );
        assert_eq!(args.get("sink").unwrap()[0][0], NullState::NotNull);
    }

    /// Helper: the null state one call site of `sink` records for param 0.
    fn sink_arg0_state(code: &str) -> NullState {
        let (tree, source) = parse_c(code);
        let mut args = HashMap::new();
        let mut field_args = HashMap::new();
        let mut pointee_args = HashMap::new();
        collect_callsite_args_from_tree(
            &tree.root_node(),
            &source,
            &mut args,
            &mut field_args,
            &mut pointee_args,
        );
        args.get("sink").unwrap()[0][0]
    }

    #[test]
    fn test_checked_alloc_nested_guard_votes_not_null() {
        // hostap's house style: the guard is NESTED (inside `if (flag)`) and
        // diverges by `goto`, so collect_early_return_null_guards -- which
        // only walks direct children of the body and needs the var to still be
        // in scope at top level -- cannot see it. Without the assignment-local
        // check the last write is the allocator's PossiblyNull, which votes a
        // maybe-null parameter onto every callee `data` reaches.
        let code = r#"
void caller(int flag) {
    char *data = 0;
    if (flag) {
        data = get_buf();
        if (!data)
            goto fail;
        sink(data);
    }
fail:
    return;
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::NotNull);
    }

    #[test]
    fn test_checked_alloc_braced_guard_votes_not_null() {
        // Same shape, nested so the top-level walk cannot reach it, with a
        // braced consequence whose LAST statement is what diverges.
        let code = r#"
void caller(int flag) {
    char *data = 0;
    if (flag) {
        data = get_buf();
        if (data == NULL) {
            log_it("failed");
            return;
        }
        sink(data);
    }
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::NotNull);
    }

    #[test]
    fn test_inverted_guard_does_not_vote_not_null() {
        // `if (data) return;` leaves `data` NULL afterwards. Crediting it would
        // mask a real dereference, which is why this path needs a
        // polarity-aware condition test rather than condition_tests_null.
        let code = r#"
void caller(void) {
    char *data = 0;
    if (data)
        return;
    sink(data);
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::DefinitelyNull);
    }

    #[test]
    fn test_non_diverging_guard_does_not_vote_not_null() {
        // The guard body falls through, so `data` really can be NULL at `sink`.
        let code = r#"
void caller(void) {
    char *data = 0;
    if (!data) {
        log_it("null");
    }
    sink(data);
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::DefinitelyNull);
    }

    #[test]
    fn test_unguarded_alloc_still_votes_maybe_null() {
        // The unguarded-malloc FN this whole area must not mask: no guard
        // follows the assignment, so the allocator's state is recorded as-is.
        let code = r#"
void caller(void) {
    char *data = malloc(10);
    sink(data);
}
"#;
        assert_ne!(sink_arg0_state(code), NullState::NotNull);
    }

    #[test]
    fn test_guard_on_other_variable_does_not_vote_not_null() {
        // A guard on a neighbouring pointer is never credited to this one.
        let code = r#"
void caller(void) {
    char *data = 0;
    char *other = get_buf();
    if (!other)
        return;
    sink(data);
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::DefinitelyNull);
    }

    #[test]
    fn test_nested_non_adjacent_guard_votes_not_null() {
        // The shape neither earlier mechanism can reach: the guard is NESTED
        // (so collect_early_return_null_guards, which walks only direct
        // children of the body, misses it) and NOT adjacent to the assignment
        // (so guarded_nonnull_after's next_sibling check misses it too). Only
        // the per-site dominance query finds it.
        let code = r#"
void caller(int flag) {
    char *data = 0;
    if (flag) {
        data = get_buf();
        log_it("got it");
        if (!data)
            return;
        sink(data);
    }
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::NotNull);
    }

    #[test]
    fn test_short_circuit_or_left_disjunct_votes_not_null() {
        // hostap wpa_supplicant/interworking.c:1457 --
        // `if (selected == NULL || is_excluded || cred_prio_cmp(selected, cred) < 0)`.
        // Reaching the later disjunct means the null test was false.
        let code = r#"
void caller(char *cred) {
    char *selected = 0;
    if (selected == NULL || sink(selected) < 0)
        selected = cred;
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::NotNull);
    }

    #[test]
    fn test_short_circuit_and_left_conjunct_votes_not_null() {
        // hostap wpa_supplicant/interworking.c:1798 --
        // `if (cred_rc && (cred == NULL || cred_prio_cmp(cred_rc, cred) >= 0))`.
        let code = r#"
void caller(void) {
    char *cred_rc = 0;
    if (cred_rc && sink(cred_rc) >= 0)
        return;
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::NotNull);
    }

    #[test]
    fn test_enclosing_null_branch_does_not_vote_not_null() {
        // Inside the TRUE branch of `!data` the pointer IS null. Crediting the
        // mere presence of a dominating null test would invert the answer.
        let code = r#"
void caller(void) {
    char *data = 0;
    if (!data) {
        sink(data);
    }
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::DefinitelyNull);
    }

    #[test]
    fn test_early_return_arg_itself_does_not_vote_not_null() {
        // an earlier fix: `if (!data) return sink(data);` -- the risky call
        // is the RETURN STATEMENT'S OWN ARGUMENT, evaluated inside the branch
        // where data is still null, not after the guard.
        // has_early_return_consequence sees a return anywhere in the
        // consequence and used to credit NotNull unconditionally; since
        // `local_states` is a flat, whole-function map applied to every call
        // site in the body, that leaked into this same still-null use.
        let code = r#"
void caller(void) {
    char *data = 0;
    if (!data)
        return sink(data);
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::DefinitelyNull);
    }

    #[test]
    fn test_disjunct_on_other_variable_does_not_vote_not_null() {
        // The dominating condition tests a neighbouring pointer, not this one.
        let code = r#"
void caller(char *other) {
    char *data = 0;
    if (other == NULL || sink(data) < 0)
        return;
}
"#;
        assert_eq!(sink_arg0_state(code), NullState::DefinitelyNull);
    }

    // -- prescan_directories integration --

    #[test]
    fn test_prescan_directories_basic() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.c"), "void func_a(void) { func_b(); }").unwrap();
        std::fs::write(dir.path().join("b.c"), "void func_b(void) {}").unwrap();
        let dirs = vec![dir.path().to_string_lossy().to_string()];
        let ctx = prescan_directories(&dirs, None, &|_, _| false, Default::default()).unwrap();
        assert!(ctx.known_functions.contains("func_a"));
        assert!(ctx.known_functions.contains("func_b"));
        assert!(ctx.call_graph.get("func_a").unwrap().contains("func_b"));
    }

    #[test]
    fn test_prescan_directories_marks_colliding_static_ambiguous() {
        // Two files each define their own unrelated `static timer_cb` (a shape
        // from curl's docs/examples) -- a `static` function has
        // internal linkage, so these are two functions, not one node.
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("a.c"),
            "static void timer_cb(void) { helper_a(); } void run_a(void) { timer_cb(); }",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("b.c"),
            "static void timer_cb(void) { helper_b(); }",
        )
        .unwrap();
        let dirs = vec![dir.path().to_string_lossy().to_string()];
        let ctx = prescan_directories(&dirs, None, &|_, _| false, Default::default()).unwrap();
        assert!(ctx.ambiguous_call_targets.contains("timer_cb"));
        // The edge recording that run_a calls (some) timer_cb is untouched --
        // consumers that must not chase it filter on ambiguous_call_targets.
        assert!(ctx.call_graph.get("run_a").unwrap().contains("timer_cb"));
        // The colliding name keeps its merged callee set: the
        // reverse graph ENV33-C/ENV03-C/STR02-C build reads exactly these
        // outgoing edges to answer "who calls helper_a", and deleting the
        // entry made those callees look uncalled rather than ambiguous.
        let timer_callees = ctx
            .call_graph
            .get("timer_cb")
            .expect("colliding static keeps its merged call-graph entry");
        assert!(timer_callees.contains("helper_a"));
        assert!(timer_callees.contains("helper_b"));
    }

    #[test]
    fn test_prescan_directories_with_header() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("api.h"), "int public_api(int x);").unwrap();
        std::fs::write(
            dir.path().join("impl.c"),
            "int public_api(int x) { return x + 1; }",
        )
        .unwrap();
        let dirs = vec![dir.path().to_string_lossy().to_string()];
        let ctx = prescan_directories(&dirs, None, &|_, _| false, Default::default()).unwrap();
        assert!(ctx.known_functions.contains("public_api"));
        assert!(ctx.header_declared_functions.contains("public_api"));
    }

    /// An annotation whose argument names `return`, written after another
    /// annotation, parsed as the declarator of a function named for the
    /// annotation, and the prototype after it as a call inside that one.
    #[test]
    fn test_prescan_header_prototype_after_annotation_naming_return() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("api.h"),
            "typedef int status_t;\n\
             typedef struct record record;\n\
             \n\
             CHECKED_RESULT\n\
             ON_SUCCESS(return == 0)\n\
             status_t open_record(\n\
             \x20   OUT_PTR_NULL_ON_FAILURE record **out,\n\
             \x20   IN_STRING const char *name\n\
             \x20   );\n\
             \n\
             ON_SUCCESS(return != 0)\n\
             CHECKED_RESULT\n\
             status_t close_record(record *r);\n",
        )
        .unwrap();
        let dirs = vec![dir.path().to_string_lossy().to_string()];
        let ctx = prescan_directories(&dirs, None, &|_, _| false, Default::default()).unwrap();
        assert!(ctx.header_declared_functions.contains("open_record"));
        assert!(ctx.header_declared_functions.contains("close_record"));
        assert!(!ctx.header_declared_functions.contains("ON_SUCCESS"));
    }

    #[test]
    fn test_prescan_directories_struct() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("types.c"),
            "struct Config { int timeout; char *host; };",
        )
        .unwrap();
        let dirs = vec![dir.path().to_string_lossy().to_string()];
        let ctx = prescan_directories(&dirs, None, &|_, _| false, Default::default()).unwrap();
        assert!(ctx
            .struct_field_types
            .get("Config")
            .unwrap()
            .contains_key("timeout"));
    }

    #[test]
    fn test_global_writers_non_static_extern_linkage() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("a.c"),
            "char *g_clean;\nstatic void write_clean(void) {\n    static char buf[64] = \"ls \";\n    g_clean = buf;\n}\n",
        ).unwrap();
        std::fs::write(
            dir.path().join("b.c"),
            "extern char *g_clean;\nvoid sink(void) { char *d = g_clean; system(d); }\n",
        )
        .unwrap();
        let dirs = vec![dir.path().to_string_lossy().to_string()];
        let ctx = prescan_directories(&dirs, None, &|_, _| false, Default::default()).unwrap();
        assert!(
            ctx.global_writers.contains_key("g_clean"),
            "g_clean should be tracked as a file-scope global: {:?}",
            ctx.global_writers.keys().collect::<Vec<_>>()
        );
        let writers = ctx.global_writers.get("g_clean").unwrap();
        assert!(
            writers.contains("write_clean"),
            "write_clean should be a writer of g_clean: {:?}",
            writers
        );
    }

    #[test]
    fn missing_generated_project_header_is_distinguished_from_a_system_header() {
        // Mirrors seL4's layout: `include/object/` exists, but
        // `structures_gen.h` inside it is emitted by tools/bitfield_gen.py at
        // build time and is absent from a source checkout.
        let tmp = tempfile::tempdir().unwrap();
        let include = tmp.path().join("include");
        std::fs::create_dir_all(include.join("object")).unwrap();
        let search = vec![include.to_string_lossy().to_string()];

        assert!(
            is_missing_project_header(
                "object/structures_gen.h",
                None,
                &search,
                &HeaderLookup::default()
            ),
            "a header under a directory the project does have is a missing project header"
        );
        assert!(
            !is_missing_project_header("sys/socket.h", None, &search, &HeaderLookup::default()),
            "no `sys/` directory under the project: just a system header off the -I path"
        );
        assert!(
            !is_missing_project_header("stdio.h", None, &search, &HeaderLookup::default()),
            "a bare header name has no directory component and must never match"
        );
        assert!(
            !is_missing_project_header("config.h", None, &search, &HeaderLookup::default()),
            "an autotools-generated config.h has no directory component either"
        );

        // Once the generated header is actually present it resolves normally
        // and is no longer reported as missing.
        std::fs::write(include.join("object").join("structures_gen.h"), "\n").unwrap();
        assert!(find_header(
            "object/structures_gen.h",
            None,
            &search,
            &HeaderLookup::default()
        )
        .is_some());
    }

    #[test]
    fn a_system_search_root_cannot_make_an_include_a_missing_project_header() {
        // An earlier fix. The real failure: once /usr/include is a search root,
        // `sys/` exists as a parent directory, so <sys/_types.h> -- absent on
        // Debian but referenced conditionally in the glibc graph reachable
        // from <stdio.h> -- was classified as a missing PROJECT header. That
        // set unresolved_project_headers, which switched DCL31-C's
        // undeclared-call check off for the entire project. Measured effect:
        // the check was silently dead in every benchmark project that passed
        // -I /usr/include (sqlite, mosquitto, curl, hostap).
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let system = tmp.path().join("usr").join("include");
        std::fs::create_dir_all(project.join("include")).unwrap();
        std::fs::create_dir_all(system.join("sys")).unwrap();

        let project_root = project.to_string_lossy().to_string();
        let all_paths = vec![
            project.join("include").to_string_lossy().to_string(),
            system.to_string_lossy().to_string(),
        ];

        // With both roots in play, the system root is filtered out...
        let local = project_local_search_paths(&all_paths, std::slice::from_ref(&project_root));
        assert_eq!(local.len(), 1, "only the in-project root should survive");
        assert!(local[0].contains("project"));

        // ...so the unresolvable system header is no longer "the project's".
        assert!(
            !is_missing_project_header("sys/_types.h", None, &local, &HeaderLookup::default()),
            "an unresolvable header under a SYSTEM root must not look project-local"
        );
        // Left unfiltered, it does -- which is exactly the bug.
        assert!(
            is_missing_project_header("sys/_types.h", None, &all_paths, &HeaderLookup::default()),
            "guard removed: the system root answers, reproducing the bug"
        );
    }

    #[test]
    fn a_dead_arm_include_does_not_hide_a_live_one_of_the_same_header() {
        // Both files sit in one directory, so the two occurrences share a
        // (spelling, directory) key; the one in the `#if 0` arm must not
        // stand for the live one, whichever the queue reaches first.
        for live_first in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let src = tmp.path().join("src");
            let include = tmp.path().join("include");
            std::fs::create_dir_all(&src).unwrap();
            std::fs::create_dir_all(include.join("object")).unwrap();
            let dead = "#if 0\n#include <object/gen.h>\n#endif\n";
            let live = "#include <object/gen.h>\n";
            let (a, b) = if live_first {
                (live, dead)
            } else {
                (dead, live)
            };
            std::fs::write(src.join("a.c"), a).unwrap();
            std::fs::write(src.join("b.c"), b).unwrap();
            let sources = ["a.c", "b.c"].map(|f| src.join(f).to_string_lossy().to_string());
            let mut ctx = ProjectContext::new();
            resolve_includes(
                &sources,
                &[],
                &[include.to_string_lossy().to_string()],
                &[tmp.path().to_string_lossy().to_string()],
                &mut ctx,
                None,
                Default::default(),
                &HeaderLookup::default(),
            )
            .unwrap();
            assert!(
                ctx.unresolved_project_headers.contains("object/gen.h"),
                "live_first={live_first}: {:?}",
                ctx.unresolved_project_headers
            );
        }
    }

    /// An `#include` in an arm the file proves is never compiled is no edge
    /// of the include graph, resolved or not, and a computed `#include` there
    /// does not make every header reachable; the live includes keep theirs.
    /// The unresolved one still has its row in the include report.
    #[test]
    fn a_dead_arm_include_adds_no_include_edge() {
        use crate::analyze::context::{ANY_INCLUDE, UNRESOLVED_INCLUDE};
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("dead.h"), "#define DEAD 1\n").unwrap();
        std::fs::write(tmp.path().join("live.h"), "#define LIVE 1\n").unwrap();
        let main = tmp.path().join("main.c");
        std::fs::write(
            &main,
            "#define HAVE_X\n#if 0\n#include \"dead.h\"\n#include DEFS_H\n#endif\n\
             #ifndef HAVE_X\n#include \"gone.h\"\n#endif\n#include \"live.h\"\n",
        )
        .unwrap();
        let main_c = main.to_string_lossy().to_string();
        let mut ctx = ProjectContext::new();
        resolve_includes(
            std::slice::from_ref(&main_c),
            &[],
            &[],
            &[tmp.path().to_string_lossy().to_string()],
            &mut ctx,
            None,
            Default::default(),
            &HeaderLookup::default(),
        )
        .unwrap();
        let from = crate::analyze::compile_commands::real_path(Path::new(&main_c));
        let edges = ctx.include_edges.get(&from).cloned().unwrap_or_default();
        let live = crate::analyze::compile_commands::real_path(&tmp.path().join("live.h"));
        assert_eq!(edges, vec![live], "{edges:?}");
        assert!(!edges.iter().any(|e| e == ANY_INCLUDE), "{edges:?}");
        assert!(
            !edges.iter().any(|e| e.starts_with(UNRESOLVED_INCLUDE)),
            "{edges:?}"
        );
        assert!(
            ctx.include_report
                .unresolved
                .iter()
                .any(|u| u.spelling == "gone.h" && u.in_dead_arm),
            "{:?}",
            ctx.include_report.unresolved
        );
    }

    /// The same includes outside any dead arm are edges: the header, the
    /// unresolved marker, and the computed include's every-header marker.
    #[test]
    fn a_live_include_adds_its_include_edge() {
        use crate::analyze::context::{ANY_INCLUDE, UNRESOLVED_INCLUDE};
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("dead.h"), "#define DEAD 1\n").unwrap();
        let main = tmp.path().join("main.c");
        std::fs::write(
            &main,
            "#include \"dead.h\"\n#include DEFS_H\n#include \"gone.h\"\n",
        )
        .unwrap();
        let main_c = main.to_string_lossy().to_string();
        let mut ctx = ProjectContext::new();
        resolve_includes(
            std::slice::from_ref(&main_c),
            &[],
            &[],
            &[tmp.path().to_string_lossy().to_string()],
            &mut ctx,
            None,
            Default::default(),
            &HeaderLookup::default(),
        )
        .unwrap();
        let from = crate::analyze::compile_commands::real_path(Path::new(&main_c));
        let edges = ctx.include_edges.get(&from).cloned().unwrap_or_default();
        let dead = crate::analyze::compile_commands::real_path(&tmp.path().join("dead.h"));
        assert!(edges.contains(&dead), "{edges:?}");
        assert!(edges.iter().any(|e| e == ANY_INCLUDE), "{edges:?}");
        assert!(
            edges
                .iter()
                .any(|e| e == &format!("{UNRESOLVED_INCLUDE}gone.h")),
            "{edges:?}"
        );
    }

    /// The include report names every unresolved `#include` with its
    /// includer, line and form, tells a system header's own includes and a
    /// never-compiled arm's apart from a project file's, and lists the
    /// headers read from outside the project.
    #[test]
    fn the_include_report_records_each_unresolved_include_and_outside_header() {
        use crate::analyze::context::{IncludeForm, UnresolvedInclude};
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let sys = tmp.path().join("sys");
        std::fs::create_dir_all(proj.join("gen")).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        std::fs::write(
            sys.join("lib.h"),
            "#ifdef NETWARE\n#include <sys/bsdskt.h>\n#endif\nint lib_init(void);\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("main.c"),
            "#include <lib.h>\n#include <missing_dep.h>\n#include \"gen/version.h\"\n\
             #if 0\n#include <never.h>\n#endif\n#include CONFIG_FILE\n",
        )
        .unwrap();
        let main_c = proj.join("main.c").to_string_lossy().to_string();
        let mut ctx = ProjectContext::new();
        let search = vec![sys.to_string_lossy().to_string()];
        resolve_includes(
            std::slice::from_ref(&main_c),
            &[],
            &search,
            &[proj.to_string_lossy().to_string()],
            &mut ctx,
            None,
            Default::default(),
            &HeaderLookup::default(),
        )
        .unwrap();
        let main_real = crate::analyze::compile_commands::real_path(Path::new(&main_c));
        let lib_real = crate::analyze::compile_commands::real_path(&sys.join("lib.h"));
        let row = |spelling: &str, form, includer: &str, line, dead, outside, project| {
            UnresolvedInclude {
                spelling: spelling.to_string(),
                form,
                includer: includer.to_string(),
                line,
                in_dead_arm: dead,
                includer_outside_project: outside,
                project_header: project,
            }
        };
        let report = &ctx.include_report;
        let mut expected = vec![
            row(
                "CONFIG_FILE",
                IncludeForm::Computed,
                &main_real,
                7,
                false,
                false,
                false,
            ),
            row(
                "gen/version.h",
                IncludeForm::Quoted,
                &main_real,
                3,
                false,
                false,
                true,
            ),
            row(
                "missing_dep.h",
                IncludeForm::Angle,
                &main_real,
                2,
                false,
                false,
                false,
            ),
            row(
                "never.h",
                IncludeForm::Angle,
                &main_real,
                5,
                true,
                false,
                false,
            ),
            // A platform arm of a system header: live (ADR-0010 D2), but the
            // system's own include.
            row(
                "sys/bsdskt.h",
                IncludeForm::Angle,
                &lib_real,
                2,
                false,
                true,
                false,
            ),
        ];
        expected.sort();
        assert_eq!(report.unresolved, expected);
        assert_eq!(report.outside_headers, vec![lib_real]);
        assert_eq!(report.search_paths, search);

        let summary = report.summary_line().expect("live includes are missing");
        assert!(
            summary.starts_with(
                "Headers: 4 #include'd header(s) not found (3 named by project files, \
                 1 only by system headers): CONFIG_FILE, gen/version.h, missing_dep.h, ..."
            ),
            "{summary}"
        );
        let verbose = report.render_verbose();
        assert!(verbose.contains(&format!(
            "unresolved #include <missing_dep.h> from {main_real}:2: named by a project file\n"
        )));
        assert!(verbose.contains("(1 more in arms their own file proves are never compiled)"));
    }

    /// Headers from the compiler's built-in and multiarch directories are
    /// counted apart from the headline, and alone get a line of their own.
    #[test]
    fn compiler_directory_headers_are_not_headlined() {
        use crate::analyze::context::{
            in_compiler_directory, IncludeForm, IncludeReport, UnresolvedInclude,
        };
        assert!(in_compiler_directory("bits/wordsize.h"));
        assert!(in_compiler_directory("gnu/stubs.h"));
        assert!(in_compiler_directory("asm/errno.h"));
        assert!(in_compiler_directory("stddef.h"));
        assert!(!in_compiler_directory("stdio.h"));
        assert!(!in_compiler_directory("sys/bits/x.h"));
        assert!(!in_compiler_directory("mybits/x.h"));
        let row = |spelling: &str, outside: bool| UnresolvedInclude {
            spelling: spelling.into(),
            form: IncludeForm::Angle,
            includer: if outside {
                "/usr/include/stdio.h"
            } else {
                "/p/a.c"
            }
            .into(),
            line: 1,
            in_dead_arm: false,
            includer_outside_project: outside,
            project_header: false,
        };
        // A scan with a search path: without one the line also says to pass one.
        let only_compiler = IncludeReport {
            unresolved: vec![row("bits/wordsize.h", true), row("stddef.h", false)],
            search_paths: vec!["/usr/include".into()],
            ..Default::default()
        };
        assert_eq!(
            only_compiler.summary_line().as_deref(),
            Some(
                "Headers: 2 #include'd header(s) not found, all from the compiler's built-in \
                 and multiarch directories, which the scan searches only with \
                 --system-includes: bits/wordsize.h, stddef.h. -v lists each, \
                 --report-headers FILE writes them all."
            )
        );
        let mixed = IncludeReport {
            unresolved: vec![
                row("asm/a.h", true),
                row("bits/b.h", true),
                row("dep.h", false),
                row("gnu/c.h", true),
                row("stdarg.h", false),
            ],
            search_paths: vec!["/usr/include".into()],
            ..Default::default()
        };
        let summary = mixed.summary_line().unwrap();
        assert!(
            summary.starts_with(
                "Headers: 1 #include'd header(s) not found (1 named by project files, 0 only \
                 by system headers): dep.h."
            ),
            "{summary}"
        );
        assert!(
            summary.ends_with(
                " Not counted: 4 from the compiler's built-in and multiarch directories, \
                 which the scan searches only with --system-includes (asm/a.h, bits/b.h, \
                 gnu/c.h, ...)."
            ),
            "{summary}"
        );
        assert!(mixed
            .render_verbose()
            .contains("<stdarg.h> from /p/a.c:1: named by a project file (compiler built-in"));
    }

    /// A header the walk beyond the search path finds missing gets its
    /// report row too, with the walked header as includer (the seL4 shape:
    /// `<arch/machine.h>` lives under include/arch/x86, which `-I` misses,
    /// and includes a generated `<arch/object/structures_gen.h>`).
    #[test]
    fn the_include_report_has_rows_for_what_the_walk_beyond_the_search_path_finds() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let arch = tmp.path().join("include/arch/x86/arch");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(arch.join("object")).unwrap();
        std::fs::write(
            arch.join("machine.h"),
            "#include <arch/object/structures_gen.h>\n",
        )
        .unwrap();
        std::fs::write(src.join("a.c"), "#include <arch/machine.h>\n").unwrap();
        let a_c = src.join("a.c").to_string_lossy().to_string();
        let mut ctx = ProjectContext::new();
        resolve_includes(
            std::slice::from_ref(&a_c),
            &[],
            &[tmp.path().join("include").to_string_lossy().to_string()],
            &[tmp.path().to_string_lossy().to_string()],
            &mut ctx,
            None,
            Default::default(),
            &HeaderLookup::default(),
        )
        .unwrap();
        let machine = crate::analyze::compile_commands::real_path(&arch.join("machine.h"));
        let rows: Vec<(&str, &str, usize, bool)> = ctx
            .include_report
            .unresolved
            .iter()
            .map(|u| {
                (
                    u.spelling.as_str(),
                    u.includer.as_str(),
                    u.line,
                    u.project_header,
                )
            })
            .collect();
        assert!(
            rows.contains(&("arch/object/structures_gen.h", machine.as_str(), 1, true)),
            "{rows:?}"
        );
        assert!(ctx
            .unresolved_project_headers
            .contains("arch/object/structures_gen.h"));

        // A finding in a.c may depend on it: the marker walks the edges
        // beyond the search path too.
        let dependence = crate::analyze::context::HeaderDependence::build(
            ["DCL31-C".to_string()].into(),
            [(a_c.as_str(), 1)],
            &ctx.include_report,
            &[&ctx.include_edges, &ctx.include_edges_beyond_search_path],
            &Default::default(),
        );
        assert_eq!(
            dependence.of("DCL31-C", &a_c),
            Some(
                &[
                    "arch/machine.h".to_string(),
                    "arch/object/structures_gen.h".to_string()
                ][..]
            )
        );
    }

    /// The include report is one resolution's: resolving again (as after
    /// `--load-prescan`) replaces the rows, never adds to them.
    #[test]
    fn resolving_again_replaces_the_include_report() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.c"), "#include <gone_a.h>\n").unwrap();
        std::fs::write(tmp.path().join("b.c"), "#include <gone_b.h>\n").unwrap();
        let mut ctx = ProjectContext::new();
        for file in ["a.c", "b.c"] {
            resolve_includes(
                &[tmp.path().join(file).to_string_lossy().to_string()],
                &[],
                &[tmp.path().join("inc").to_string_lossy().to_string()],
                &[tmp.path().to_string_lossy().to_string()],
                &mut ctx,
                None,
                Default::default(),
                &HeaderLookup::default(),
            )
            .unwrap();
        }
        let spellings: Vec<&str> = ctx
            .include_report
            .unresolved
            .iter()
            .map(|u| u.spelling.as_str())
            .collect();
        assert_eq!(spellings, ["gone_b.h"]);
    }

    /// The marker leaves out the compiler's built-in and multiarch headers a
    /// project file names, but not a missing project header that shares the
    /// name; it counts a forced include that resolved to no file for every
    /// file, edges or not.
    #[test]
    fn the_marker_skips_compiler_headers_and_counts_forced_includes() {
        use crate::analyze::context::{
            HeaderDependence, IncludeForm, IncludeReport, UnresolvedInclude,
        };
        let row = |spelling: &str, includer: &str, project_header| UnresolvedInclude {
            spelling: spelling.into(),
            form: IncludeForm::Angle,
            includer: includer.into(),
            line: 1,
            in_dead_arm: false,
            includer_outside_project: false,
            project_header,
        };
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a.c");
        std::fs::write(&a, "").unwrap();
        let a_real = crate::analyze::compile_commands::real_path(&a);
        let a = a.to_string_lossy().to_string();
        let report = IncludeReport {
            unresolved: vec![
                row("stddef.h", &a_real, false),
                row("asm/generated.h", &a_real, true),
                row("forced.h", "", false),
            ],
            ..Default::default()
        };
        let dependence = HeaderDependence::build(
            ["DCL31-C".to_string()].into(),
            [(a.as_str(), 1)],
            &report,
            &[&HashMap::new()],
            &Default::default(),
        );
        assert_eq!(
            dependence.of("DCL31-C", &a),
            Some(&["asm/generated.h".to_string(), "forced.h".to_string()][..])
        );
        // The generated asm/ header is the project's: headlined.
        assert!(report
            .summary_line()
            .unwrap()
            .contains("not found (2 named by project files"));
    }

    /// A spelling a project file and a system header both name counts once,
    /// as the project's.
    #[test]
    fn a_header_named_by_both_counts_as_the_projects() {
        use crate::analyze::context::{IncludeForm, IncludeReport, UnresolvedInclude};
        let row = |includer: &str, outside| UnresolvedInclude {
            spelling: "dep.h".into(),
            form: IncludeForm::Angle,
            includer: includer.into(),
            line: 1,
            in_dead_arm: false,
            includer_outside_project: outside,
            project_header: false,
        };
        let report = IncludeReport {
            unresolved: vec![row("/p/a.c", false), row("/usr/include/x.h", true)],
            ..Default::default()
        };
        assert!(report.summary_line().unwrap().starts_with(
            "Headers: 1 #include'd header(s) not found (1 named by project files, 0 only by \
             system headers): dep.h."
        ));
    }

    /// Nothing missing, or only a never-compiled arm's include, is no line.
    #[test]
    fn no_live_unresolved_include_is_no_summary() {
        use crate::analyze::context::{IncludeForm, IncludeReport, UnresolvedInclude};
        assert_eq!(IncludeReport::default().summary_line(), None);
        let only_dead = IncludeReport {
            unresolved: vec![UnresolvedInclude {
                spelling: "never.h".into(),
                form: IncludeForm::Angle,
                includer: "/p/a.c".into(),
                line: 2,
                in_dead_arm: true,
                includer_outside_project: false,
                project_header: false,
            }],
            ..Default::default()
        };
        assert_eq!(only_dead.summary_line(), None);
        assert_eq!(only_dead.render_verbose(), "");
    }

    #[test]
    fn a_project_file_is_matched_by_whole_trailing_components_only() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src/utils")).unwrap();
        std::fs::create_dir_all(tmp.path().join("lib/myutils")).unwrap();
        std::fs::write(tmp.path().join("src/utils/common.h"), "").unwrap();
        std::fs::write(tmp.path().join("lib/myutils/other.h"), "").unwrap();
        let roots = [tmp.path().to_string_lossy().to_string()];
        let lookup = HeaderLookup::default();
        let mut files = ProjectFiles::default();
        assert!(!files
            .files_ending_in("utils/common.h", &roots, &lookup, &|_, _| false)
            .is_empty());
        assert!(!files
            .files_ending_in("src/utils/common.h", &roots, &lookup, &|_, _| false)
            .is_empty());
        assert!(files
            .files_ending_in("tils/common.h", &roots, &lookup, &|_, _| false)
            .is_empty());
        assert!(files
            .files_ending_in("utils/other.h", &roots, &lookup, &|_, _| false)
            .is_empty());
        assert!(files
            .files_ending_in("object/structures_gen.h", &roots, &lookup, &|_, _| false)
            .is_empty());

        // A bare file name names no particular project file.
        std::fs::write(tmp.path().join("src/config.h"), "").unwrap();
        assert!(files
            .files_ending_in("config.h", &roots, &lookup, &|_, _| false)
            .is_empty());
        // `.`/`..` segments are dropped before matching.
        assert!(!files
            .files_ending_in("../utils/./common.h", &roots, &lookup, &|_, _| false)
            .is_empty());
        // A file the prescan scope leaves out doesn't count.
        let mut scoped = ProjectFiles::default();
        assert!(scoped
            .files_ending_in("utils/common.h", &roots, &lookup, &|path, _| {
                path.to_string_lossy().contains("/src/")
            })
            .is_empty());
    }

    #[test]
    fn empty_project_roots_keeps_every_search_path() {
        // A caller with nothing to say about its own layout must not silently
        // lose the seL4 generated-header detection; it keeps the prior
        // behavior instead.
        let paths = vec!["/usr/include".to_string(), "/opt/sdk".to_string()];
        assert_eq!(project_local_search_paths(&paths, &[]), paths);
    }

    #[test]
    fn a_project_root_keeps_its_own_subdirectories() {
        let tmp = tempfile::tempdir().unwrap();
        let inc = tmp.path().join("include");
        std::fs::create_dir_all(&inc).unwrap();
        let paths = vec![inc.to_string_lossy().to_string()];
        let roots = vec![tmp.path().to_string_lossy().to_string()];
        assert_eq!(
            project_local_search_paths(&paths, &roots),
            paths,
            "a search root inside the project tree is project-local"
        );
    }

    // -- a static definition in another translation unit --

    /// raylib, reduced: `SaveFileText` is `static` in `raudio.c` (its body
    /// null-checks the text argument) and externally linked in `rcore.c` (it
    /// does not). Callers in every other file link the external one, but the
    /// sorted walk reaches `raudio.c` first, so the static body's
    /// `checks_null_params` used to govern them and exonerate a caller that
    /// hands it a possibly-NULL pointer -- a labeled EXP34-C true positive
    /// lost at 4ac5710f.
    #[test]
    fn an_external_definition_outranks_a_static_one_in_another_file() {
        for reversed in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "aurora-lint-prescan-static-linkage-test-{reversed}"
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            // The names decide the walk order, so run it both ways: the
            // answer must not depend on which file is reached first.
            let (static_file, extern_file) = if reversed {
                ("b_audio.c", "a_core.c")
            } else {
                ("a_audio.c", "b_core.c")
            };
            std::fs::write(
                dir.join(static_file),
                "static int save_file_text(const char *name, char *text) {
                     if (text == NULL) return 0;
                     return write_all(name, text);
                 }
",
            )
            .unwrap();
            std::fs::write(
                dir.join(extern_file),
                "int save_file_text(const char *name, char *text) {
                     return write_all(name, text);
                 }
",
            )
            .unwrap();
            let ctx = prescan_directories(
                &[dir.to_string_lossy().to_string()],
                None,
                &|_, _| false,
                Default::default(),
            )
            .unwrap();
            let summary = ctx.function_summaries.get("save_file_text").unwrap();
            assert!(
                !summary.has_internal_linkage,
                "a name with an external definition is not internal ({static_file} first)"
            );
            assert!(
                !summary.checks_null_params.contains(&1),
                "the static definition's null check must not answer for the \
                 external one ({static_file} first)"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Two external definitions -- the build configuration picks one, and
    /// nothing in the source says which. The pick stays first-wins (sorted,
    /// so at least deterministic); an earlier fix does not claim to settle it.
    #[test]
    fn two_external_definitions_keep_the_deterministic_first_wins_pick() {
        let dir = std::env::temp_dir().join("aurora-lint-prescan-two-external-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a_unix.c"),
            "int os_write(char *buf) { if (buf == NULL) return 0; return put(buf); }\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b_none.c"),
            "int os_write(char *buf) { return put(buf); }\n",
        )
        .unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let summary = ctx.function_summaries.get("os_write").unwrap();
        assert!(summary.checks_null_params.contains(&0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A constant recorded as a range is two keys, `NAME[min]` and
    /// `NAME[max]`; the filters that keep a static out of the project's
    /// constants work by name, so each key has to answer for its name. (No
    /// static is range-valued today, because only a literal initializer is
    /// collected; the filters must be right before one is.)
    #[test]
    fn a_ranges_keys_follow_their_names_through_the_static_filters() {
        let statics: HashSet<String> = ["hdr".to_string()].into();
        for key in ["hdr", "hdr[min]", "hdr[max]"] {
            assert!(names_a_static(key, &statics), "{key}");
        }
        for key in ["other", "other[min]", "hdr_size", "hdr_size[max]"] {
            assert!(!names_a_static(key, &statics), "{key}");
        }
        let written: HashSet<String> = ["hdr".to_string()].into();
        assert!(names_a_written_static("hdr[min]", &statics, &written));
        assert!(!names_a_written_static(
            "hdr[min]",
            &statics,
            &HashSet::new()
        ));
        assert!(!names_a_written_static("other[min]", &statics, &written));
    }

    /// mbedtls' two `psa_aead_setup`, reduced: one `static` definition per
    /// file, no external one anywhere. They are unrelated functions, so
    /// neither may answer for a caller in the other's file, and the bare
    /// name resolves to nothing for a caller in neither.
    #[test]
    fn two_statics_in_different_files_resolve_per_file_and_nowhere_else() {
        let dir = std::env::temp_dir().join("aurora-lint-prescan-two-statics-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a_first.c"),
            "static int aead_setup(char *buf) { if (buf == NULL) return 0; return use(buf); }\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b_second.c"),
            "static int aead_setup(char *buf) { return use(buf); }\n",
        )
        .unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();

        assert!(
            !ctx.function_summaries.contains_key("aead_setup"),
            "a name only two unrelated statics define answers for no caller project-wide"
        );

        let first = ctx.as_seen_from(&dir.join("a_first.c")).expect("a view");
        assert!(
            first
                .function_summaries
                .get("aead_setup")
                .unwrap()
                .checks_null_params
                .contains(&0),
            "the defining file sees its own definition"
        );
        let second = ctx.as_seen_from(&dir.join("b_second.c")).expect("a view");
        assert!(
            !second
                .function_summaries
                .get("aead_setup")
                .unwrap()
                .checks_null_params
                .contains(&0),
            "and the other file sees its own, not the first file's"
        );
        assert!(
            ctx.as_seen_from(&dir.join("c_neither.c")).is_none(),
            "a file defining none of them keeps the shared context, at no cost"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An alias defined in one file is not in force in another that calls
    /// it with arguments its target cannot take: `#define XFREE free` and
    /// `#define XFREE os_free` (one-argument, by its prototype) do not make
    /// a file's three-argument `XFREE(p, heap, type)` a free, while a file
    /// calling `XFREE(p)` keeps both.
    #[test]
    fn an_alias_a_file_calls_with_the_wrong_argument_count_is_not_in_force_there() {
        let dir = std::env::temp_dir().join("aurora-lint-prescan-alias-arity-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tom.h"), "#define XFREE free\n").unwrap();
        std::fs::write(
            dir.join("tommath.h"),
            "void os_free(void *ptr);\n#define XFREE os_free\n",
        )
        .unwrap();
        std::fs::write(dir.join("wolf.c"), "void f(void *p) { XFREE(p, 0, 38); }\n").unwrap();
        std::fs::write(dir.join("tomglue.c"), "void g(void *p) { XFREE(p); }\n").unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let mut both = ctx.macro_alias_alternatives["XFREE"].clone();
        both.sort();
        assert_eq!(both, ["free", "os_free"]);

        let wolf = ctx.as_seen_from(&dir.join("wolf.c")).expect("a view");
        assert!(!wolf.macro_alias_alternatives.contains_key("XFREE"));
        assert!(!wolf.macro_aliases.contains_key("XFREE"));
        assert!(
            ctx.as_seen_from(&dir.join("tomglue.c")).is_none(),
            "a call either target takes rules nothing out"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One `static` definition is not ambiguous: it stays in the
    /// project-wide table exactly as before, and no per-file view is built.
    #[test]
    fn a_single_static_definition_is_not_scoped_per_file() {
        let dir = std::env::temp_dir().join("aurora-lint-prescan-one-static-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("only.c"),
            "static int helper(char *buf) { if (buf == NULL) return 0; return use(buf); }\n",
        )
        .unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        assert!(ctx.function_summaries.contains_key("helper"));
        assert!(ctx.scoped_names_by_file.is_empty());
        assert!(ctx.as_seen_from(&dir.join("only.c")).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The point of scoping a `static` per file is not only which body
    /// answers, but which CALL SITES it is aggregated from: phase 4 pools
    /// the null states of every argument passed to a name, and pooling two
    /// unrelated functions' call sites is how a caller that always passes a
    /// valid pointer inherits another tool's possibly-NULL one. Each file's
    /// definition must carry its own file's call sites and no others.
    #[test]
    fn a_file_scoped_static_is_aggregated_from_its_own_call_sites() {
        let dir = std::env::temp_dir().join("aurora-lint-prescan-scoped-callsites-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a_one.c"),
            "static void report(char *a) { emit(a); }
             void a_caller(void) { char *p = maybe(); report(p); }
",
        )
        .unwrap();
        std::fs::write(
            dir.join("b_two.c"),
            "static void report(char *a) { emit(a); }
             void b_caller(void) { char buf[8]; report(buf); }
",
        )
        .unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let one = ctx.as_seen_from(&dir.join("a_one.c")).expect("a view");
        let two = ctx.as_seen_from(&dir.join("b_two.c")).expect("a view");
        let states = |c: &ProjectContext| {
            c.function_summaries
                .get("report")
                .unwrap()
                .callsite_param_null_states
                .get(&0)
                .copied()
        };
        assert_eq!(
            states(&two),
            Some(NullState::NotNull),
            "b_two's `report` is only ever handed an array, so its own call \
             sites prove the parameter non-NULL"
        );
        assert_ne!(
            states(&one),
            states(&two),
            "and a_one's `report` does not inherit that proof from b_two's \
             unrelated function of the same name"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A relay chain deeper than the old bound of 3. `entry` hands NULL to
    /// `r1`, which forwards to `r2` ... through to `sink`, and each propagation
    /// pass resolves exactly one more hop -- so the state only reaches `sink`
    /// on pass 6. At the old fixed bound of 3 the loop stopped there with work
    /// still outstanding, the convergence check never fired, and `sink`'s
    /// parameter kept a state that described where the loop stopped rather than
    /// what the chain proves.
    ///
    /// Six hops is chosen to sit just past the old bound while staying far
    /// inside the new one; real code goes much deeper (measured
    /// passes-to-convergence: lua 19, valkey 13, curl 12, hostap 12,
    /// sqlite 10).
    #[test]
    fn a_relay_chain_deeper_than_three_hops_still_reaches_the_end() {
        const HOPS: usize = 6;
        let mut src = String::from("static void sink(char *p) { emit(p[0]); }\n");
        // r1 calls sink; r2 calls r1; ... so entry -> rN -> ... -> r1 -> sink.
        src.push_str("static void r1(char *p) { sink(p); }\n");
        for i in 2..HOPS {
            src.push_str(&format!(
                "static void r{}(char *p) {{ r{}(p); }}\n",
                i,
                i - 1
            ));
        }
        src.push_str(&format!(
            "void entry(void) {{ char *q = NULL; r{}(q); }}\n",
            HOPS - 1
        ));

        let dir = std::env::temp_dir().join("aurora-lint-prescan-deep-relay-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("chain.c"), &src).unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            ctx.function_summaries
                .get("sink")
                .expect("`sink` is defined")
                .callsite_param_null_states
                .get(&0)
                .copied(),
            Some(NullState::PossiblyNull),
            "the NULL `entry` creates is {} forwarding hops from `sink`, so the \
             propagation has to keep going until nothing changes rather than \
             stopping at a fixed pass count",
            HOPS
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// hostap's `driver_nl80211_event.c`, reduced: a macro that expands to a
    /// `case` label (`#define C2S(x) case x: return #x;`, invoked as a bare
    /// `C2S(FOO)` with no semicolon) is not parseable as a C statement, and
    /// past a handful of them tree-sitter stops recovering locally and wraps
    /// everything from that point to end of file in ONE top-level `ERROR`
    /// node. The real file leaves 57 function definitions inside that wrapper,
    /// `src/ap/wpa_auth.c` 110; over hostap, 34 of 504 files and 245
    /// definitions.
    ///
    /// Those definitions are still parsed correctly as `function_definition`
    /// children of the wrapper -- here `entry`, the caller. What used to stop
    /// at the wrapper was the walk: every call-site collector matched
    /// `function_definition` and `preproc_*` and nothing else, so `entry`'s
    /// call was never recorded. `handler` then had NO call-site entry for
    /// parameter 0, which `null_state::collect_param_pointer_state` reads as
    /// NotNull ("callers are responsible") -- an absent caller silently
    /// promoted to a proof of non-nullity rather than left unknown -- so every
    /// finding that depended on that seed went quiet, including in files that
    /// parse perfectly.
    ///
    /// Two details are load-bearing, not incidental. The case count: recovery
    /// is not monotonic in it (four cases still parse cleanly, five do not, six
    /// through twelve do), so the fixture sits well inside the range where the
    /// whole-file wrapper forms instead of on its edge. And `handler` is
    /// defined BEFORE the macro block: recovery mis-parses the run of `C2S`
    /// lines together with whatever definition follows it as one bogus
    /// `function_definition`, so a callee placed after the block has no
    /// summary to seed and the test would pass for the wrong reason.
    #[test]
    fn a_call_site_inside_an_error_wrapper_still_reaches_the_callee() {
        let mut src = String::from(
            "static void handler(char *data)\n{\n\temit(data[0]);\n}\n\n\
             #define C2S(x) case x: return #x;\n\
             static const char * to_string(int cmd)\n{\n\tswitch (cmd) {\n",
        );
        for i in 0..24 {
            src.push_str(&format!("\tC2S(CMD_{})\n", i));
        }
        src.push_str(
            "\t}\n\treturn \"unknown\";\n}\n\n\
             void entry(int have)\n{\n\tchar *data = NULL;\n\
             \tif (have)\n\t\tdata = pick();\n\thandler(data);\n}\n",
        );

        let dir = std::env::temp_dir().join("aurora-lint-prescan-error-wrapper-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("events.c"), &src).unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            ctx.function_summaries
                .get("handler")
                .expect("`handler` is defined before the wrapper, so it has a summary")
                .callsite_param_null_states
                .get(&0)
                .copied(),
            Some(NullState::PossiblyNull),
            "`entry` is the only caller, it hands `handler` a \
             conditionally-assigned pointer, and it sits inside the ERROR node \
             the case-label macro created -- so the walk has to descend through \
             that node to see the call at all"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `items` placed after a run of case-label macro statements long enough
    /// that tree-sitter's recovery wraps the rest of the file in ONE `ERROR`.
    /// Recovery reads the case run and the definition right after it as one
    /// bogus `function_definition`, so `absorbed` is there to be eaten and
    /// `items` reach the wrapper intact, as its own children.
    fn framed_by_error(items: &str) -> String {
        let mut src = String::from(
            "#define C2S(x) case x: return #x;\n\n\
             static const char *cmd_name(int cmd)\n{\n\tswitch (cmd) {\n",
        );
        for i in 0..24 {
            src.push_str(&format!("\tC2S(CMD_{})\n", i));
        }
        src.push_str("\t}\n\treturn \"unknown\";\n}\n\n");
        src.push_str("static int absorbed(void)\n{\n\treturn 0;\n}\n\n");
        src.push_str(items);
        src
    }

    /// Parse [`framed_by_error`] and check the shape the tests rely on.
    fn parse_framed(code: &str) -> (tree_sitter::Tree, String) {
        let (tree, source) = parse_c(code);
        let error = tree
            .root_node()
            .child_nodes()
            .find(|c| c.kind() == "ERROR")
            .expect("the case-label run wraps the rest of the file in an ERROR");
        assert!(
            error.child_nodes().any(|c| c.kind() == "declaration"),
            "the items after the absorbed definition are the ERROR's children"
        );
        (tree, source)
    }

    #[test]
    fn global_constants_inside_a_framing_error_are_collected() {
        let (tree, source) = parse_framed(&framed_by_error(
            "const int limit = 7;\n\nint always_one(void)\n{\n\treturn 1;\n}\n",
        ));
        let root = tree.root_node();
        let (mut constants, mut closure, mut disqualified) =
            (Vec::new(), HashSet::new(), HashSet::new());
        collect_global_constants(
            &root,
            &source,
            &[],
            &mut constants,
            &mut closure,
            &mut disqualified,
        );
        assert!(constants.contains(&("limit".to_string(), 7)));
        let mut returning = Vec::new();
        collect_constant_return_functions(&root, &source, &[], &mut returning, &mut disqualified);
        assert!(returning.contains(&("always_one".to_string(), 1)));
    }

    #[test]
    fn global_null_states_reach_into_a_framing_error() {
        let src = format!(
            "char *g_name = \"x\";\n\n{}",
            framed_by_error(
                "char *g_inner = NULL;\n\n\
                 void reset(void)\n{\n\tg_name = NULL;\n}\n"
            )
        );
        let (tree, source) = parse_framed(&src);
        let mut states = HashMap::new();
        collect_global_var_null_states(&tree.root_node(), &source, &mut states);
        assert_eq!(
            states.get("g_name").copied(),
            Some(NullState::PossiblyNull),
            "`reset` sits inside the ERROR and stores NULL into the global"
        );
        assert_eq!(
            states.get("g_inner").copied(),
            Some(NullState::DefinitelyNull),
            "a pointer global declared inside the ERROR is a global too"
        );
    }

    /// pure-ftpd's `sqlsubst`, reduced: `static` in two files, and in each
    /// one a same-file caller forwards its OWN parameter into it. That
    /// forwarding is what `propagate_param_null_states` resolves, and it
    /// re-parses every file and re-derives call sites by name -- so a key
    /// scoped only in the fold loses it, and the callee's parameter goes from
    /// PossiblyNull to no state at all even though caller and callee sit in
    /// the same file (stage 3).
    #[test]
    fn propagation_reaches_a_file_scoped_static_from_its_own_file() {
        let dir = std::env::temp_dir().join("aurora-lint-prescan-scoped-propagation-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Each file: a scoped `subst` that dereferences its parameter, and a
        // same-file relay that forwards its own (unproven) parameter in.
        for (file, relay, entry) in [
            ("a_mysql.c", "mysql_relay", "mysql_entry"),
            ("b_pgsql.c", "pgsql_relay", "pgsql_entry"),
        ] {
            std::fs::write(
                dir.join(file),
                format!(
                    "static int subst(char *out, const char *user) {{
                         return copy(out, user);
                     }}
                     static int {relay}(const char *user) {{
                         char out[64];
                         return subst(out, user);
                     }}
                     int {entry}(void) {{
                         return {relay}(NULL);
                     }}
"
                ),
            )
            .unwrap();
        }
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        for file in ["a_mysql.c", "b_pgsql.c"] {
            let view = ctx.as_seen_from(&dir.join(file)).expect("a scoped view");
            let summary = view.function_summaries.get("subst").expect("its own subst");
            assert!(
                summary.callsite_param_null_states.contains_key(&1),
                "{file}: the same-file relay's forwarded parameter must still \
                 reach this file's own definition"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Juliet CWE-134 variant 41, reduced: in each file a `static` relay
    /// forwards its parameter to a `static` sink, and both names are defined
    /// in the other file too. The fold keys both definitions by file, so the
    /// relay's passthrough edge has to be keyed the same way, or the taint
    /// the relay receives from a_bad.c's entry stops at an edge to a bare
    /// `sink` that was never made -- and the sink reads as only ever handed
    /// clean data.
    #[test]
    fn a_passthrough_edge_reaches_the_file_scoped_static_it_names() {
        let dir = std::env::temp_dir().join("aurora-lint-prescan-scoped-passthrough-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, entry, arg) in [
            (
                "a_bad.c",
                "bad_entry(void) { char b[8]; fgets(b, 8, stdin);",
                "b",
            ),
            ("b_good.c", "good_entry(void) {", "\"fixed\""),
        ] {
            std::fs::write(
                dir.join(file),
                format!(
                    "static void sink(char *fmt) {{ printf(fmt); }}
                     static void relay(char *fmt) {{ sink(fmt); }}
                     void {entry} relay({arg}); }}
"
                ),
            )
            .unwrap();
        }
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let tainted = |file: &str| {
            let view = ctx.as_seen_from(&dir.join(file)).expect("a scoped view");
            let summary = view.function_summaries.get("sink").expect("its own sink");
            assert!(summary.callsite_param_taint_observed.contains(&0));
            summary.callsite_param_tainted.contains(&0)
        };
        assert!(
            tainted("a_bad.c"),
            "a_bad.c's relay forwards the fgets buffer to its sink"
        );
        assert!(
            !tainted("b_good.c"),
            "b_good.c's sink only ever sees a literal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two `.c` files each define their own `static` sink. One takes the
    /// address of its own; that says nothing about the other file's, whose
    /// only caller passes a constant, so that one keeps a closed caller set
    /// and the constant.
    #[test]
    fn a_static_address_taken_in_another_file_leaves_this_files_closed() {
        let dir = std::env::temp_dir().join("aurora-lint-prescan-scoped-address-taken");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a_ptr.c"),
            "static void sink(int n) { (void)n; }\nvoid a(void) { void (*f)(int) = sink; f(7); }\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b_direct.c"),
            "static void sink(int n) { (void)n; }\nvoid b(void) { sink(2); }\n",
        )
        .unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let sink_of = |file: &str| {
            let view = ctx.as_seen_from(&dir.join(file)).expect("a scoped view");
            view.function_summaries
                .get("sink")
                .expect("its own sink")
                .clone()
        };
        assert!(sink_of("a_ptr.c").address_taken);
        let b = sink_of("b_direct.c");
        assert!(b.caller_set_is_closed());
        assert_eq!(b.callsite_param_int_range.get(&0), Some(&(2, 2)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Prescan the files `(relative path, text)` under a fresh directory.
    fn prescan_tree(files: &[(&str, &str)]) -> (tempfile::TempDir, ProjectContext) {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let ctx = prescan_directories(
            &[dir.path().to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        (dir, ctx)
    }

    /// The summary of `name` as the file at `file` sees it.
    fn summary_seen_from(
        ctx: &ProjectContext,
        dir: &tempfile::TempDir,
        file: &str,
        name: &str,
    ) -> FunctionSummary {
        match ctx.as_seen_from(&dir.path().join(file)) {
            Some(view) => view.function_summaries.get(name).cloned(),
            None => ctx.function_summaries.get(name).cloned(),
        }
        .unwrap_or_else(|| panic!("{name} in {file}"))
    }

    /// The template pattern: a file names its own static through a rename
    /// and includes a header that stores the rename. The static escapes,
    /// whether its name is the project's only one (judged by every file's
    /// names) or another file has a static of that name too (judged by its
    /// own translation unit's).
    #[test]
    fn a_rename_a_template_header_stores_escapes_its_target() {
        let template = "static int (*const table[])(int) = { FN };\n";
        let user = "#define FN cb\nstatic int cb(int n) { return n; }\n#include \"tmpl.h\"\nint use(void) { return cb(1); }\n";
        let (dir, ctx) = prescan_tree(&[("a.c", user), ("tmpl.h", template)]);
        assert!(summary_seen_from(&ctx, &dir, "a.c", "cb").address_taken);

        let other = "static int cb(int n) { return n; }\nint other(void) { return cb(2); }\n";
        let (dir, ctx) = prescan_tree(&[("a.c", user), ("b.c", other), ("tmpl.h", template)]);
        assert!(summary_seen_from(&ctx, &dir, "a.c", "cb").address_taken);
        let b = summary_seen_from(&ctx, &dir, "b.c", "cb");
        assert!(b.caller_set_is_closed());
        assert_eq!(b.callsite_param_int_range.get(&0), Some(&(2, 2)));
    }

    /// A header's macro that stores a static by name takes the address of
    /// the static of each file that includes the header live, and of no
    /// other file's.
    #[test]
    fn a_header_macro_storing_a_static_reaches_only_its_includers() {
        let reg = "#define REGISTER() register_cb(cb)\nvoid register_cb(int (*)(int));\n";
        let (dir, ctx) = prescan_tree(&[
            ("inc/reg.h", reg),
            (
                "a.c",
                "#include \"inc/reg.h\"\nstatic int cb(int n) { return n; }\nvoid a(void) { REGISTER(); cb(1); }\n",
            ),
            (
                "b.c",
                "static int cb(int n) { return n; }\nint b(void) { return cb(2); }\n",
            ),
            (
                "c.c",
                "#if 0\n#include \"inc/reg.h\"\n#endif\nstatic int cb(int n) { return n; }\nint c(void) { return cb(3); }\n",
            ),
        ]);
        assert!(summary_seen_from(&ctx, &dir, "a.c", "cb").address_taken);
        for (file, n) in [("b.c", 2), ("c.c", 3)] {
            let cb = summary_seen_from(&ctx, &dir, file, "cb");
            assert!(cb.caller_set_is_closed(), "{file}");
            assert_eq!(cb.callsite_param_int_range.get(&0), Some(&(n, n)), "{file}");
        }
    }

    /// A call through a rename, defined in the file or in a header it
    /// includes, is a call to the target: its argument joins the target's
    /// caller-supplied range.
    #[test]
    fn a_call_through_a_rename_is_a_call_to_its_target() {
        let body = "static int write_some(int fd, int n) { return fd + n; }\nint f(void) { return write_all(4, 0) + write_some(5, 0); }\n";
        let in_file = format!("#define write_all write_some\n{body}");
        let in_header = format!("#include \"io.h\"\n{body}");
        for files in [
            vec![("one.c", in_file.as_str())],
            vec![
                ("one.c", in_header.as_str()),
                ("io.h", "#define write_all write_some\n"),
            ],
        ] {
            let (dir, ctx) = prescan_tree(&files);
            let w = summary_seen_from(&ctx, &dir, "one.c", "write_some");
            assert!(w.caller_set_is_closed(), "{files:?}");
            assert_eq!(
                w.callsite_param_int_range.get(&0),
                Some(&(4, 5)),
                "{files:?}"
            );
        }
    }

    /// A rename reaches only the calls of a file that sees it: one an
    /// unrelated file defines, or one the includer's header leaves
    /// `#undef`'d, is not in force where the call is, so the call adds no
    /// caller. An `#undef` the header follows with the `#define` again, or
    /// one in an arm it proves dead, undoes nothing. What the
    /// per-file value-range pass reads (`call_renames_by_file`) says the
    /// same.
    #[test]
    fn a_rename_reaches_only_the_calls_of_a_file_that_sees_it() {
        let user = "extern int g(int);\nstatic int f(int n) { return n + 1; }\nint use(void) { return g(1) + f(2); }\n";
        let (dir, ctx) = prescan_tree(&[("a.c", user), ("b.c", "#define g f\n")]);
        let f = summary_seen_from(&ctx, &dir, "a.c", "f");
        assert_eq!(f.callsite_param_int_range.get(&0), Some(&(2, 2)));
        assert!(ctx.call_renames_by_file.is_empty());

        let included = format!("#include \"r.h\"\n{user}");
        for (header, undefined) in [
            ("#define g f\n", false),
            ("#define g f\n#undef g\n", true),
            ("#define g f\n#undef g\n#define g f\n", false),
            ("#define g f\n#if 0\n#undef g\n#endif\n", false),
        ] {
            let (dir, ctx) = prescan_tree(&[("a.c", included.as_str()), ("r.h", header)]);
            let f = summary_seen_from(&ctx, &dir, "a.c", "f");
            let expected = if undefined { (2, 2) } else { (1, 2) };
            assert_eq!(
                f.callsite_param_int_range.get(&0),
                Some(&expected),
                "{header}"
            );
            assert_eq!(ctx.call_renames_by_file.is_empty(), undefined, "{header}");
        }
    }

    /// What a call through a rename reaches in one file does not depend on
    /// another file's name. b.c defines `write_all` itself after a header
    /// that `#undef`s it, so its own call goes through to `write_some`; a
    /// file that includes b.c shares b.c's closure but not its definition,
    /// and whichever of the two the merge reaches first must leave b.c's
    /// answer alone.
    #[test]
    fn a_rename_one_file_defines_after_an_undef_reaches_its_call_whatever_the_file_order() {
        let b = "#include \"u.h\"\n#include \"d.h\"\n#define write_all MID\n\
                 static int write_some(int amount, int offset) { return amount + offset; }\n\
                 int write_body(int len, int pos) { return write_all(len, pos); }\n\
                 int write_header(void) { return write_some(4, 0); }\n";
        let includer = "#include \"b.c\"\nint use(int a, int c) { return write_all(a, c); }\n";
        for name in ["a.c", "z.c"] {
            let (dir, ctx) = prescan_tree(&[
                ("b.c", b),
                ("u.h", "#undef write_all\n"),
                ("d.h", "#define MID write_some\n"),
                (name, includer),
            ]);
            let w = summary_seen_from(&ctx, &dir, "b.c", "write_some");
            assert_eq!(w.callsite_param_int_range.get(&0), None, "{name}");
        }
    }

    /// A call reads at most `MAX_RENAME_LINKS` renames: a chain of that
    /// many reaches its function, one more does not.
    #[test]
    fn a_call_reads_at_most_the_rename_link_bound() {
        for (links, reaches) in [(MAX_RENAME_LINKS, true), (MAX_RENAME_LINKS + 1, false)] {
            let mut text = String::new();
            for k in 0..links - 1 {
                text.push_str(&format!("#define L{k} L{}\n", k + 1));
            }
            text.push_str(&format!("#define L{} f\n", links - 1));
            text.push_str("static int f(int n) { return n; }\nint use(int y) { return L0(y); }\n");
            let (_dir, ctx) = prescan_tree(&[("one.c", text.as_str())]);
            let reached = ctx
                .call_renames_by_file
                .values()
                .any(|renames| renames.get("L0").is_some_and(|t| t == &["f".to_string()]));
            assert_eq!(reached, reaches, "{links} links");
        }
    }

    /// A prototype's parameter is no object of the file: `int A(int (*g)(int));`
    /// at file scope leaves a call of `g` elsewhere going through the rename.
    #[test]
    fn a_prototype_parameter_named_like_a_rename_does_not_stop_its_calls() {
        let code = "static int f(int n) { return n; }\nint A(int (*g)(int));\n#define g f\n\
                    int use(void) { return g(3) + f(5); }\n";
        let (dir, ctx) = prescan_tree(&[("one.c", code)]);
        let f = summary_seen_from(&ctx, &dir, "one.c", "f");
        assert_eq!(f.callsite_param_int_range.get(&0), Some(&(3, 5)));
    }

    #[test]
    fn an_include_spelling_resolves_beside_its_includer_then_by_suffix() {
        let paths = [
            "/p/src/a.c",
            "/p/src/inc/x.h",
            "/p/other/y.h",
            "/p/src/z.h",
            "/q/z.h",
            "/p/src/lone.h",
        ];
        let files: Vec<Option<&Path>> = paths.iter().map(|p| Some(Path::new(*p))).collect();
        let a = ["inc/x.h".to_string(), "y.h".to_string()];
        let x = ["../z.h".to_string()];
        let includes: Vec<&[String]> = vec![&a, &x, &[], &[], &[], &[]];
        let closures = scanned_include_closures(&files, &includes);
        // Beside the includer wins over a same-named file elsewhere; a
        // spelling nothing sits beside reaches every file it ends.
        assert_eq!(closures[0], vec![1, 2, 3]);
        assert_eq!(closures[1], vec![3]);
        assert!(closures[5].is_empty());
    }

    /// Juliet CWE-134 variant 44, reduced: a sink called only through a local
    /// function pointer. The call is recorded against the function bound to
    /// the pointer, as the buffer-size collector already does, so the sink
    /// has observed call sites and each carries its own argument's taint.
    #[test]
    fn a_call_through_a_local_function_pointer_records_the_bound_callee_taint() {
        let dir = std::env::temp_dir().join("aurora-lint-prescan-funcptr-taint-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("one.c"),
            "static void bad_sink(char *fmt) { printf(fmt); }
             static void good_sink(char *fmt) { printf(fmt); }
             void bad(void) { char b[8]; void (*f)(char *) = bad_sink; fgets(b, 8, stdin); f(b); }
             void good(void) { void (*f)(char *) = good_sink; f(\"fixed\"); }
",
        )
        .unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let bad = ctx.function_summaries.get("bad_sink").unwrap();
        assert!(bad.callsite_param_taint_observed.contains(&0));
        assert!(bad.callsite_param_tainted.contains(&0));
        // Bound to a function pointer, so its address is taken and its
        // caller set is open: the literal the one visible call passes is not
        // a clean verdict (ADR-0011: no function-pointer route in).
        let good = ctx.function_summaries.get("good_sink").unwrap();
        assert!(good.address_taken);
        assert!(!good.callsite_param_taint_observed.contains(&0));
        assert!(!good.callsite_param_tainted.contains(&0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `.c` file another file `#include`s is recorded by its path, so a
    /// file of the same name in another directory, which nothing includes,
    /// is not taken for it.
    #[test]
    fn an_included_c_file_is_recorded_by_its_path() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("impl.c"), "static int helper(void) { return 1; }\n").unwrap();
        std::fs::write(
            a.join("main.c"),
            "#include \"impl.c\"\nint run(void) { return helper(); }\n",
        )
        .unwrap();
        std::fs::write(b.join("impl.c"), "static int other(void) { return 2; }\n").unwrap();
        let ctx = prescan_directories(
            &[tmp.path().to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let real = |p: &Path| crate::analyze::compile_commands::real_path(p);
        assert!(ctx.included_c_paths.contains(&real(&a.join("impl.c"))));
        assert!(!ctx.included_c_paths.contains(&real(&b.join("impl.c"))));
        assert!(!ctx.included_c_paths.contains(&real(&a.join("main.c"))));
    }

    /// Every scanned header is recorded by its real path, and no `.c` file.
    #[test]
    fn a_scanned_header_is_recorded_by_its_path() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("inc")).unwrap();
        std::fs::write(
            tmp.path().join("inc").join("timer.h"),
            "void exported(void);\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("timer.c"), "void exported(void) {}\n").unwrap();
        let ctx = prescan_directories(
            &[tmp.path().to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let real = |p: &Path| crate::analyze::compile_commands::real_path(p);
        assert!(ctx
            .scanned_header_paths
            .contains(&real(&tmp.path().join("inc").join("timer.h"))));
        assert!(!ctx
            .scanned_header_paths
            .contains(&real(&tmp.path().join("timer.c"))));
    }

    fn prescan_one(dir_name: &str, code: &str) -> ProjectContext {
        let dir = std::env::temp_dir().join(dir_name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("one.c"), code).unwrap();
        let ctx = prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        ctx
    }

    /// A local taint chain written against the statement order resolves one
    /// link per pass. Six links reach the call: the passes run until the
    /// tainted set stops growing, so a call fed by a long chain is never
    /// recorded as clean. Its twin over a literal stays clean.
    #[test]
    fn a_long_local_taint_chain_reaches_the_call_site() {
        let ctx = prescan_one(
            "aurora-lint-prescan-long-local-taint-test",
            "static void bad_sink(char *fmt) { printf(fmt); }
             static void good_sink(char *fmt) { printf(fmt); }
             void bad(void) {
                 char a[8]; char *b, *c, *d, *e, *f, *g;
                 for (;;) { bad_sink(g); g = f; f = e; e = d; d = c; c = b; b = a; fgets(a, 8, stdin); }
             }
             void good(void) {
                 char *b, *c, *d, *e, *f, *g;
                 for (;;) { good_sink(g); g = f; f = e; e = d; d = c; c = b; b = \"fixed\"; }
             }
",
        );
        let bad = ctx.function_summaries.get("bad_sink").unwrap();
        assert!(bad.callsite_param_taint_observed.contains(&0));
        assert!(bad.callsite_param_tainted.contains(&0));
        let good = ctx.function_summaries.get("good_sink").unwrap();
        assert!(good.callsite_param_taint_observed.contains(&0));
        assert!(!good.callsite_param_tainted.contains(&0));
    }

    /// A sink reached by a clean caller directly and by tainted data through
    /// twelve forwarding wrappers. The clean call settles it as observed at
    /// once; the taint arrives one hop per pass. Stopping before it arrives
    /// would leave a clean verdict for a sink that is passed tainted data.
    #[test]
    fn taint_through_a_long_forwarding_chain_overrides_an_early_clean_verdict() {
        let mut code = String::from("static void sink(char *fmt) { printf(fmt); }\n");
        code.push_str("static void t11(char *p) { sink(p); }\n");
        for i in (0..11).rev() {
            code.push_str(&format!("static void t{i}(char *p) {{ t{}(p); }}\n", i + 1));
        }
        code.push_str("void good(void) { sink(\"fixed\"); }\n");
        code.push_str("void bad(void) { char b[8]; fgets(b, 8, stdin); t0(b); }\n");
        let ctx = prescan_one("aurora-lint-prescan-long-forwarding-taint-test", &code);
        let sink = ctx.function_summaries.get("sink").unwrap();
        assert!(sink.caller_set_is_closed());
        assert!(sink.callsite_param_taint_observed.contains(&0));
        assert!(sink.callsite_param_tainted.contains(&0));
    }

    /// A file-scope invocation of a macro whose expansion is a declaration
    /// declares its object, with the linkage the expansion gives it; one
    /// that expands to something else declares nothing, and neither does one
    /// in a struct body or a function body.
    #[test]
    fn a_macro_expansion_declares_file_scope_objects() {
        use crate::analyze::macro_declarations::Linkage;
        let code = "struct conn { char *ssl; };\n\
                    #define DECL_STATIC static struct conn *s_conn;\n\
                    #define DECL_EXTERN extern struct conn *e_conn;\n\
                    #define DECL_DEF struct conn *d_conn = 0;\n\
                    #define DECLARE_PTR(T, n) T *n;\n\
                    #define NOT_A_DECL (1 + 2)\n\
                    DECL_STATIC\n\
                    DECL_EXTERN\n\
                    DECL_DEF\n\
                    DECLARE_PTR(struct conn, p_conn);\n\
                    NOT_A_DECL\n\
                    struct holder {\n\
                      DECLARE_PTR(struct conn, member);\n\
                    };\n\
                    void use(void) {\n\
                      DECLARE_PTR(struct conn, local);\n\
                      s_conn = local;\n\
                    }\n";
        let ctx = prescan_one("aurora-lint-prescan-macro-declared-objects-test", code);
        let linkage = |name: &str| -> Vec<Linkage> {
            ctx.macro_declared_objects
                .get(name)
                .map(|objects| objects.iter().map(|o| o.linkage).collect())
                .unwrap_or_default()
        };
        assert_eq!(linkage("s_conn"), [Linkage::Internal]);
        assert_eq!(linkage("e_conn"), [Linkage::Extern]);
        assert_eq!(linkage("d_conn"), [Linkage::External]);
        assert_eq!(linkage("p_conn"), [Linkage::External]);
        for name in ["s_conn", "e_conn", "d_conn", "p_conn"] {
            assert!(ctx.global_object_names.contains(name), "{name}");
        }
        assert_eq!(ctx.macro_declared_objects.len(), 4);
    }

    /// A file-scope invocation whose expansion is a typedef declares the
    /// typedef's name, with or without its own `;`, and no object; one in a
    /// function body, or of a body that pastes tokens, declares nothing.
    #[test]
    fn a_macro_expansion_declares_file_scope_typedef_names() {
        let code = "typedef void *HANDLE;\n\
                    #define DECLARE_HANDLE(name) typedef HANDLE name\n\
                    #define DECLARE_T(n) typedef int n;\n\
                    #define DECLARE_PASTED(n) struct n##__; typedef struct n##__ *n\n\
                    #define DECLARE_STRICT(name) struct name##__ { int unused; }; \\\n\
                        typedef struct name##__ *name\n\
                    #define INNER(n) typedef int n\n\
                    #define OUTER(n) INNER(n)\n\
                    #define DECLARE_COUNTER(n) int n##_count\n\
                    DECLARE_HANDLE(WINDOW);\n\
                    DECLARE_T(count_t)\n\
                    DECLARE_PASTED(PASTED);\n\
                    DECLARE_STRICT(STRICT);\n\
                    OUTER(nested_t);\n\
                    DECLARE_COUNTER(hits);\n\
                    void use(void) {\n\
                      DECLARE_T(local_t)\n\
                    }\n";
        let ctx = prescan_one("aurora-lint-prescan-macro-declared-typedefs-test", code);
        let mut names: Vec<&String> = ctx
            .macro_declared_typedef_names
            .values()
            .flatten()
            .collect();
        names.sort();
        assert_eq!(names, ["PASTED", "STRICT", "WINDOW", "count_t", "nested_t"]);
        // The objects a pasting macro declares stay unread, as before.
        assert!(ctx.macro_declared_objects.is_empty());
    }

    #[test]
    fn a_macro_chain_whose_expansions_all_fail_declares_no_typedef() {
        // M1..M7 with six `#if` arms each, chained Mk(n) -> Mk+1(n), and M7
        // calling the one-parameter M8(n) with two arguments: every branch
        // fails, and the walk of the 6^6 of them reaching M7 stops at the
        // rescan budget instead.
        let mut code = String::new();
        for k in 1..=7 {
            for arm in 0..6 {
                let call = if k == 7 {
                    "M8(n, n)".to_string()
                } else {
                    format!("M{}(n)", k + 1)
                };
                let directive = if arm == 0 { "#if" } else { "#elif" };
                code.push_str(&format!(
                    "{directive} ARM_{k}_{arm}\n#define M{k}(n) {call} ATTR_{arm}\n"
                ));
            }
            code.push_str("#endif\n");
        }
        code.push_str("#define M8(n) typedef int n\n");
        for i in 0..10 {
            code.push_str(&format!("M1(t{i});\n"));
        }
        // The budget's own tests in `macro_declarations` assert how much
        // work the walk does; a wall-clock bound here would trip under load.
        // This one checks that the whole prescan files nothing.
        let ctx = prescan_one("aurora-lint-prescan-macro-chain-budget-test", &code);
        assert!(
            ctx.macro_declared_typedef_names
                .values()
                .all(HashSet::is_empty),
            "{:?}",
            ctx.macro_declared_typedef_names
        );
    }

    // -- caller argument ranges: loop counters and stepped locals --

    /// The argument ranges recorded for `sink` (the callee every snippet
    /// calls), with the file's own constants and no project bounds.
    fn sink_arg_ranges(code: &str) -> Vec<Vec<Option<(i64, i64)>>> {
        let (tree, source) = parse_c(code);
        let root = tree.root_node();
        let macros = const_eval::cfg_prunable_constants(&root, &source, Default::default());
        let mut out = CallsiteIntRanges::new();
        collect_callsite_int_args_from_tree(
            &root,
            &source,
            &macros,
            &LoopBounds::file_only(),
            &mut out,
        );
        out.remove("sink").unwrap_or_default()
    }

    #[test]
    fn a_loop_counter_argument_has_the_range_its_loop_proves() {
        let sites = sink_arg_ranges(
            "#define N 40\nstatic void sink(int k) { (void)k; }\n\
             void f(void) { int i; for (i = 0; i < N; i++) sink(i); }\n\
             void g(void) { for (int j = 2; j <= 9; j += 3) { sink(j); } }\n",
        );
        assert_eq!(sites, vec![vec![Some((0, 39))], vec![Some((2, 9))]]);
    }

    /// Each of these can leave the counter outside `[0, 39]` at the call, so
    /// none proves a range; before, the first read as the constant 0.
    #[test]
    fn a_loop_counter_something_else_writes_has_no_range() {
        for (locals, loop_body) in [
            ("int i;", "{ sink(i); i += 300; }"),
            ("int i;", "{ BUMP(); sink(i); }"),
            ("int i; int *p = &i;", "{ *p = 300; sink(i); }"),
            ("int i;", "{ STEP(i); sink(i); }"),
            ("int i;", "{ again: sink(i); }"),
        ] {
            let code = format!(
                "#define N 40\n#define BUMP() (i = 300)\nstatic void sink(int k) {{ (void)k; }}\n\
                 void f(void) {{ {locals} for (i = 0; i < N; i++) {loop_body} }}\n"
            );
            assert_eq!(sink_arg_ranges(&code), vec![vec![None]], "{loop_body}");
        }
        // The same loop with none of those proves its range.
        let code = "#define N 40\nstatic void sink(int k) { (void)k; }\n\
                    void f(void) { int i; for (i = 0; i < N; i++) { sink(i); } }\n";
        assert_eq!(sink_arg_ranges(code), vec![vec![Some((0, 39))]]);
    }

    #[test]
    fn a_counter_whose_type_cannot_reach_the_bound_has_no_range() {
        let sites = sink_arg_ranges(
            "static void sink(int k) { (void)k; }\n\
             void f(void) { for (signed char c = 0; c < 300; c++) sink(c); }\n\
             void g(void) { for (unsigned char u = 0; u <= 255; u++) sink(u); }\n",
        );
        assert_eq!(sites, vec![vec![None], vec![None]]);
    }

    /// A `case` of a switch outside the loop enters the body without the
    /// initializer (Duff's device); a switch wholly inside the body cannot.
    #[test]
    fn a_case_label_refuses_the_proof_only_when_its_switch_is_outside_the_loop() {
        let sites = sink_arg_ranges(
            "static void sink(int k) { (void)k; }\n\
             void duff(int x) { int i = 1000; switch (x) { case 0: \
             for (i = 0; i < 40; i++) { case 1: sink(i); } } }\n\
             void inner(int x) { int i; for (i = 0; i < 40; i++) { \
             switch (x) { case 1: sink(i); break; default: break; } } }\n",
        );
        assert_eq!(sites, vec![vec![None], vec![Some((0, 39))]]);
    }

    /// The writes a name in the body can expand to, classified with the
    /// scan's macros and functions.
    fn sink_arg_ranges_in_project(
        code: &str,
        macros: &HashMap<String, Vec<crate::analyze::check_macros::MacroDefinition>>,
        functions: &HashSet<String>,
    ) -> Vec<Vec<Option<(i64, i64)>>> {
        let (tree, source) = parse_c(code);
        let root = tree.root_node();
        let file = const_eval::cfg_prunable_constants(&root, &source, Default::default());
        let tables = name_writes::ProjectNameTables {
            macros: std::sync::Arc::new(macros.clone()),
            functions: std::sync::Arc::new(functions.clone()),
            objects: std::sync::Arc::new(HashSet::from(["HDR_ENUM".to_string()])),
            scalar_typedefs: std::sync::Arc::new(HashMap::from([(
                "hdr_word".to_string(),
                "unsigned long".to_string(),
            )])),
            ..Default::default()
        };
        let mut out = CallsiteIntRanges::new();
        collect_callsite_int_args_from_tree(
            &root,
            &source,
            &file,
            &LoopBounds {
                constants: &file,
                admits: &|_| false,
                names: Some(&tables),
            },
            &mut out,
        );
        out.remove("sink").unwrap_or_default()
    }

    #[test]
    fn a_name_the_body_uses_must_be_known_not_to_write_the_counter() {
        use crate::analyze::check_macros::MacroDefinition;
        let macros = HashMap::from([
            (
                "BUMP".to_string(),
                vec![MacroDefinition::Function {
                    params: vec![],
                    body: "(i += 300)".to_string(),
                }],
            ),
            (
                "TICK".to_string(),
                vec![MacroDefinition::Function {
                    params: vec!["i".to_string()],
                    body: "(void)(i)".to_string(),
                }],
            ),
            (
                "INC".to_string(),
                vec![MacroDefinition::Object {
                    body: "BUMP()".to_string(),
                }],
            ),
            ("WIDE".to_string(), vec![MacroDefinition::Opaque]),
        ]);
        let functions = HashSet::from(["log_it".to_string()]);
        let range_with = |stmt: &str| {
            let code = format!(
                "static void sink(int k) {{ (void)k; }}\n\
                 void f(void) {{ int i; for (i = 0; i < 40; i++) {{ {stmt} sink(i); }} }}\n"
            );
            sink_arg_ranges_in_project(&code, &macros, &functions)
        };
        // A header macro naming the counter, directly or through another.
        assert_eq!(range_with("BUMP();"), vec![vec![None]]);
        assert_eq!(range_with("INC;"), vec![vec![None]]);
        // One the scan cannot read, and a name it does not know at all.
        assert_eq!(range_with("WIDE();"), vec![vec![None]]);
        assert_eq!(range_with("UNSEEN();"), vec![vec![None]]);
        // A macro handed the counter can assign it, whatever its body says.
        assert_eq!(range_with("TICK(i);"), vec![vec![None]]);
        // A macro whose `i` is its own parameter, given something else, and
        // a known function given the counter, write nothing.
        assert_eq!(range_with("TICK(0);"), vec![vec![Some((0, 39))]]);
        assert_eq!(range_with("log_it(i);"), vec![vec![Some((0, 39))]]);
        assert_eq!(range_with("printf(\"%d\", i);"), vec![vec![Some((0, 39))]]);
        // An enumerator or object some scanned header declares is no macro.
        assert_eq!(range_with("log_it(HDR_ENUM);"), vec![vec![Some((0, 39))]]);
    }

    /// The rest of the function is scanned for what a name could expand to,
    /// and type names are classified like any other.
    #[test]
    fn a_name_outside_the_loop_or_in_type_position_must_be_known_too() {
        let macros = HashMap::new();
        let functions = HashSet::new();
        let range_with = |before: &str, inside: &str| {
            let code = format!(
                "#define SAVE() (p = &i)\n#define GLUE(a) a ## _x\ntypedef int cnt;\n\
                 static void sink(int k) {{ (void)k; }}\n\
                 void f(void) {{ int i; int *p = 0; {before} \
                 for (i = 0; i < 40; i++) {{ {inside} sink(i); }} }}\n"
            );
            sink_arg_ranges_in_project(&code, &macros, &functions)
        };
        // A macro outside the loop that stashes `&i`, and an unseen name
        // there, which could.
        assert_eq!(range_with("SAVE();", "*p = 300;"), vec![vec![None]]);
        assert_eq!(range_with("STASH();", ""), vec![vec![None]]);
        // A plain assignment before the loop is overwritten by its start.
        assert_eq!(range_with("i = 7;", ""), vec![vec![Some((0, 39))]]);
        // An unseen name in type position may be a macro.
        assert_eq!(range_with("", "BUMPDECL z; (void)z;"), vec![vec![None]]);
        // A typedef of the file's or the scan's, or a `_t` name, is a type.
        assert_eq!(
            range_with("", "cnt z = 0; (void)z;"),
            vec![vec![Some((0, 39))]]
        );
        assert_eq!(
            range_with("", "hdr_word z = 0; (void)z;"),
            vec![vec![Some((0, 39))]]
        );
        assert_eq!(
            range_with("", "size_t z = 0; (void)z;"),
            vec![vec![Some((0, 39))]]
        );
        // A pasting macro is unreadable.
        assert_eq!(range_with("", "GLUE(y);"), vec![vec![None]]);
    }

    #[test]
    fn a_global_or_static_counter_has_no_range() {
        for code in [
            "int i;\nstatic void sink(int k) { (void)k; }\nvoid f(void) { for (i = 0; i < 4; i++) sink(i); }\n",
            "static void sink(int k) { (void)k; }\nvoid f(void) { static int i; for (i = 0; i < 4; i++) sink(i); }\n",
        ] {
            assert_eq!(sink_arg_ranges(code), vec![vec![None]], "{code}");
        }
    }

    #[test]
    fn a_stepped_local_is_not_the_constant_it_started_as() {
        let sites = sink_arg_ranges(
            "static void sink(int k) { (void)k; }\n\
             void f(void) { int n = 0; while (n < 1000) { sink(n); n++; } }\n",
        );
        assert_eq!(sites, vec![vec![None]]);
    }

    /// A bound from a header folds only through a constant the caller admits.
    #[test]
    fn a_loop_bound_from_a_header_needs_an_admitted_constant() {
        let code = "static void sink(int k) { (void)k; }\n\
                    void f(void) { int i; for (i = 0; i < HDR_N; i++) sink(i); }\n";
        let (tree, source) = parse_c(code);
        let root = tree.root_node();
        let file = const_eval::MacroConstantMap::new();
        let project: const_eval::MacroConstantMap = [("HDR_N".to_string(), 40)].into();
        // The scan read the header that defines it, as `has_one_project_value`
        // needs; the names the loop uses are then classified.
        let tables = name_writes::ProjectNameTables {
            macros: std::sync::Arc::new(HashMap::from([(
                "HDR_N".to_string(),
                vec![crate::analyze::check_macros::MacroDefinition::Object {
                    body: "40".to_string(),
                }],
            )])),
            ..Default::default()
        };
        for (admitted, expected) in [(true, Some((0, 39))), (false, None)] {
            let admits = move |_: &str| admitted;
            let mut out = CallsiteIntRanges::new();
            collect_callsite_int_args_from_tree(
                &root,
                &source,
                &file,
                &LoopBounds {
                    constants: &project,
                    admits: &admits,
                    names: Some(&tables),
                },
                &mut out,
            );
            assert_eq!(out["sink"], vec![vec![expected]]);
        }
    }

    #[test]
    fn caller_ranges_aggregate_to_their_hull() {
        let mut summaries: HashMap<String, FunctionSummary> = HashMap::new();
        summaries.insert(
            "f".into(),
            FunctionSummary {
                has_internal_linkage: true,
                ..Default::default()
            },
        );
        let ints = HashMap::from([(
            "f".to_string(),
            vec![vec![Some((0, 39))], vec![Some((50, 50))]],
        )]);
        aggregate_callsite_int_args(&ints, &mut summaries, &HashSet::new());
        assert_eq!(
            summaries["f"].callsite_param_int_range.get(&0),
            Some(&(0, 50))
        );
    }

    // -- the null-state propagation's per-file call sites --

    /// Prescan `dir` and return the real path of each file the null-state
    /// propagation parsed, in order.
    fn call_site_collections(dir: &Path) -> Vec<String> {
        parses_while_prescanning(dir).0
    }

    /// Prescan `dir` and return the real path of each file the null-state
    /// and the buffer-size propagations parsed, in order.
    fn parses_while_prescanning(dir: &Path) -> (Vec<String>, Vec<String>) {
        CALL_SITE_COLLECTIONS.with(|c| c.borrow_mut().clear());
        BUFFER_ARG_COLLECTIONS.with(|c| c.borrow_mut().clear());
        prescan_directories(
            &[dir.to_string_lossy().to_string()],
            None,
            &|_, _| false,
            Default::default(),
        )
        .unwrap();
        (
            CALL_SITE_COLLECTIONS.with(|c| c.take()),
            BUFFER_ARG_COLLECTIONS.with(|c| c.take()),
        )
    }

    /// `chain.c` forwards a null pointer two calls deep, so the propagation
    /// takes more than one pass to settle; `other.c` defines no function
    /// any pass seeds.
    fn write_chain_and_other(dir: &Path) {
        std::fs::write(
            dir.join("chain.c"),
            "void low(int *p) { *p = 1; }\n\
             void mid(int *p) { low(p); }\n\
             void top(int *p) { mid(p); }\n\
             void entry(void) { top(0); }\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("other.c"),
            "void sink(int *q);\nvoid other(int *q) { sink(q); }\n",
        )
        .unwrap();
    }

    #[test]
    fn a_file_whose_seeds_did_not_change_is_not_parsed_again() {
        let dir = tempfile::TempDir::new().unwrap();
        write_chain_and_other(dir.path());
        let parsed = call_site_collections(dir.path());
        let count = |name: &str| parsed.iter().filter(|p| p.ends_with(name)).count();
        assert!(count("chain.c") > 1, "{parsed:?}");
        assert_eq!(count("other.c"), 1, "{parsed:?}");
    }

    #[test]
    #[cfg(unix)]
    fn every_path_to_one_file_is_parsed_once_a_pass() {
        let one = tempfile::TempDir::new().unwrap();
        write_chain_and_other(one.path());
        let alone = call_site_collections(one.path());

        let linked = tempfile::TempDir::new().unwrap();
        write_chain_and_other(linked.path());
        for sub in ["a", "b", "c"] {
            std::fs::create_dir(linked.path().join(sub)).unwrap();
            std::os::unix::fs::symlink(
                linked.path().join("chain.c"),
                linked.path().join(sub).join("chain.c"),
            )
            .unwrap();
        }
        let parsed = call_site_collections(linked.path());
        let chain = |list: &[String]| list.iter().filter(|p| p.ends_with("chain.c")).count();
        assert!(chain(&alone) > 1, "{alone:?}");
        assert_eq!(chain(&parsed), chain(&alone), "{parsed:?}");
    }

    #[test]
    #[cfg(unix)]
    fn every_path_to_one_file_is_parsed_once_a_buffer_size_pass() {
        // mid forwards its parameter to low, and entry passes mid an
        // 8-byte array; both are static, so entry is every caller, and the
        // buffer-size propagation runs.
        let forwarding = "static void low(char *p) { p[0] = 0; }\n\
                          static void mid(char *p) { low(p); }\n\
                          void entry(void) { char buf[8]; mid(buf); }\n";
        let one = tempfile::TempDir::new().unwrap();
        std::fs::write(one.path().join("fwd.c"), forwarding).unwrap();
        let (_, alone) = parses_while_prescanning(one.path());

        let linked = tempfile::TempDir::new().unwrap();
        std::fs::write(linked.path().join("fwd.c"), forwarding).unwrap();
        for sub in ["a", "b", "c"] {
            std::fs::create_dir(linked.path().join(sub)).unwrap();
            std::os::unix::fs::symlink(
                linked.path().join("fwd.c"),
                linked.path().join(sub).join("fwd.c"),
            )
            .unwrap();
        }
        let (_, parsed) = parses_while_prescanning(linked.path());
        assert!(!alone.is_empty(), "the buffer-size propagation did not run");
        assert_eq!(parsed.len(), alone.len(), "{parsed:?}");
    }

    // -- collect_value_position_identifiers: replacement lists --

    fn value_names(src: &str) -> HashSet<String> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(src, None).unwrap();
        let mut out = HashSet::new();
        collect_value_position_identifiers(&tree.root_node(), src, &mut out);
        out
    }

    /// A static stored only through a macro's replacement list escapes like
    /// one stored in code: the sqlite `IOMETHODS` shape, a struct initializer
    /// in a function-like macro, and a rename whose own name is then used as
    /// a value, directly or through another rename.
    #[test]
    fn a_function_named_as_a_value_in_a_replacement_list_is_collected() {
        let names = value_names(
            "static int unix_write(int a);\n\
             static int unix_sleep(int a);\n\
             #define IOMETHODS(NAME, CLOSE) \\\n\
             static const struct io NAME = { CLOSE, unix_write };\n\
             #define SLEEPER unix_sleep\n\
             #define DEFAULT_SLEEPER SLEEPER\n\
             int (*pick(void))(int) { return DEFAULT_SLEEPER; }\n",
        );
        assert!(names.contains("unix_write"), "{names:?}");
        assert!(names.contains("unix_sleep"), "{names:?}");
    }

    /// A rename that is only ever called, and a name an argument list
    /// follows through a parameter, are calls, not stored addresses.
    #[test]
    fn a_called_rename_or_a_callee_before_its_argument_list_is_not_collected() {
        let names = value_names(
            "#define getpwuid vms_getpwuid\n\
             #define TRACE(x) do { trace_low x; } while (0)\n\
             #define LOG(...) log_low __VA_ARGS__\n\
             int f(int uid) { TRACE((\"%d\", uid)); return getpwuid(uid) != 0; }\n",
        );
        for absent in ["vms_getpwuid", "trace_low", "log_low"] {
            assert!(!names.contains(absent), "{absent}: {names:?}");
        }
    }

    /// What a replacement list does not use as a value stays out: a direct
    /// call, a stringized or pasted operand, and any `#define` in an `#if 0`
    /// arm. (A parameter list is tree-sitter nodes, which the walk over code
    /// already collects; a surplus name there costs nothing.)
    #[test]
    fn a_replacement_list_call_paste_or_dead_arm_is_not_collected() {
        let names = value_names(
            "#define CALL(x) unix_write (x)\n\
             #define NAME_OF(f) #f\n\
             #define INIT(sub) restart_ ## sub ## _init(sub)\n\
             #if 0\n\
             #define OLD { unix_sleep }\n\
             #endif\n",
        );
        for absent in ["unix_write", "restart_", "_init", "unix_sleep"] {
            assert!(!names.contains(absent), "{absent}: {names:?}");
        }
    }
}
