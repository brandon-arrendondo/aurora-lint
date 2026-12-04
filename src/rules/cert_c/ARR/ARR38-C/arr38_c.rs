// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

use super::super::{CertRule, RuleViolation};
use crate::analyze::buffer_size;
use crate::analyze::cfg::FunctionCfg;
use crate::analyze::check_macros;
use crate::analyze::const_eval;
use crate::analyze::context::ProjectContext;
use crate::analyze::noreturn::ByNoreturnTrust;
use crate::analyze::value_range::RangeAnalysisResult;
use crate::analyze::vra_access;
use crate::manifest::Severity;
use crate::settings::AnalysisSettings;
use crate::utility::cert_c::ast_utils::{self, find_containing_function, get_node_text};
use crate::utility::cert_c::call_roles;
use crate::utility::cert_c::data_model::Rank;
use crate::utility::cert_c::expr_type::{self, CType, Sign, TypeEnv};
use crate::utility::cert_c::guard_dominance;
use crate::utility::cert_c::node_children::NodeChildren;
use crate::utility::cert_c::overflow_helpers;
use lang_parsing_substrate::query;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use tree_sitter::Node;

/// function name → parameter index → field name → minimum element-count
/// buffer size.
type FieldBufferSizeMap = HashMap<String, HashMap<usize, HashMap<String, usize>>>;

#[derive(Default)]
pub struct Arr38C {
    /// Cross-file struct-field buffer sizes: for each function,
    /// parameter index → field name → minimum element-count buffer size
    /// every observed caller resolved that field to. Seeded from
    /// [`crate::analyze::function_summary::FunctionSummary::callsite_param_field_buffer_size`]
    /// in `set_project_context`. Resolves Juliet flow variant 67 ("struct
    /// passed in a struct from one function to another, often in different
    /// source files"), where the sink function's own body only sees
    /// `data = myStruct.field;` with no idea what the caller set `field` to.
    callsite_param_field_buffer_size: RefCell<FieldBufferSizeMap>,
    /// Assert-style macros no configuration compiles out, with the index of
    /// the parameter each checks (`ProjectContext::abort_check_macros`),
    /// under each noreturn setting (`ByNoreturnTrust`).
    abort_check_macros: RefCell<ByNoreturnTrust<Arc<HashMap<String, usize>>>>,
    /// The run's policy and environment settings: whether an
    /// NDEBUG-strippable assert bounds a copy (`assert_is_guard`).
    settings: RefCell<Arc<AnalysisSettings>>,
    /// Per-function CFGs and value ranges, for the upper bound of a copy's
    /// size at the call.
    function_cfgs: RefCell<Arc<HashMap<usize, FunctionCfg>>>,
    vra_results: RefCell<Arc<HashMap<usize, RangeAnalysisResult>>>,
    /// The checked file's macro constants, collected on first use.
    file_macros: RefCell<Option<Arc<const_eval::MacroConstantMap>>>,
}

/// Information about a buffer size from allocation or declaration
#[allow(dead_code)]
#[derive(Clone, Debug)]
struct BufferInfo {
    /// Size in bytes or elements (if known)
    size: Option<usize>,
    /// Size expression (e.g., "nchars", "sizeof(arr)")
    size_expr: String,
    /// Type of allocation (malloc, calloc, array, etc.)
    alloc_type: String,
}

/// Information about a pointer with an offset from a base buffer
#[allow(dead_code)]
#[derive(Clone, Debug)]
struct PointerOffsetInfo {
    /// Base buffer name
    base_buffer: String,
    /// Offset in bytes/elements (if known); negative means before buffer start
    offset: Option<i64>,
    /// Offset expression (e.g., "15", "-8", "n")
    offset_expr: String,
}

impl CertRule for Arr38C {
    fn reads_header_facts(&self) -> bool {
        true
    }

    fn rule_id(&self) -> &'static str {
        "ARR38-C"
    }

    fn description(&self) -> &'static str {
        "Guarantee that library functions do not form invalid pointers"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn cert_id(&self) -> &'static str {
        "ARR38-C"
    }

    fn set_analysis_settings(&self, settings: &Arc<AnalysisSettings>) {
        *self.settings.borrow_mut() = Arc::clone(settings);
    }

    fn needs_vra(&self) -> bool {
        true
    }

    fn set_function_cfgs(&self, cfgs: &Arc<HashMap<usize, FunctionCfg>>) {
        *self.function_cfgs.borrow_mut() = Arc::clone(cfgs);
    }

    fn set_vra_results(&self, results: &Arc<HashMap<usize, RangeAnalysisResult>>) {
        *self.vra_results.borrow_mut() = Arc::clone(results);
    }

    fn set_project_context(&self, context: &ProjectContext) {
        *self.abort_check_macros.borrow_mut() = context.abort_check_macros.clone();
        let mut map = self.callsite_param_field_buffer_size.borrow_mut();
        map.clear();
        for (name, summary) in context.function_summaries.iter() {
            if !summary.callsite_param_field_buffer_size.is_empty() {
                map.insert(
                    name.clone(),
                    summary.callsite_param_field_buffer_size.clone(),
                );
            }
        }
    }

    fn check(&self, node: &Node, source: &str) -> Vec<RuleViolation> {
        *self.file_macros.borrow_mut() = None;
        let mut violations = Vec::new();
        let mut buffer_info: HashMap<String, BufferInfo> = HashMap::new();
        let mut size_vars: HashMap<String, String> = HashMap::new();
        let mut unused_offsets: HashMap<String, PointerOffsetInfo> = HashMap::new();

        // First pass: collect the file-scope-only buffer allocations and size
        // variable assignments — the safe, collision-free base every
        // function's own tracking is layered onto below. `include_function_bodies
        // = false` means this never descends into a `function_definition`'s body,
        // so two functions that each declare a same-named local buffer of a
        // *different* size (or a same-named local size_t of a different value)
        // never share an entry here, the way the old file-wide single-pass map
        // did (which could cite the wrong function's buffer size for a
        // same-named local, either masking a real overflow or producing a
        // false one).
        self.collect_buffer_info(
            node,
            source,
            &mut buffer_info,
            &mut size_vars,
            &mut unused_offsets,
            false,
        );

        // Second pass: check each function independently with function-scoped resolution.
        // This prevents cross-function contamination where "data = dataBadBuffer - 8" (bad fn)
        // and "data = dataGoodBuffer" (good fn) would share the same offset/alias entry —
        // and where two functions each declaring their own same-named local
        // buffer/size-var would otherwise share the same buffer_info/size_vars entry.
        let functions = self.collect_function_definitions(node);
        for func_node in &functions {
            // Layer this function's own local buffers and size vars on top of
            // the file-scope base, scoped to just this function's own AST
            // subtree so no other function's same-named local can leak in.
            let mut func_buffer_info = buffer_info.clone();
            let mut func_size_vars = size_vars.clone();
            let mut func_own_offsets: HashMap<String, PointerOffsetInfo> = HashMap::new();
            self.collect_buffer_info(
                func_node,
                source,
                &mut func_buffer_info,
                &mut func_size_vars,
                &mut func_own_offsets,
                true,
            );

            let aliases = self.collect_pointer_aliases(func_node, source);
            for (alias, target) in &aliases {
                if let Some(info) = func_buffer_info.get(target).cloned() {
                    func_buffer_info.insert(alias.clone(), info);
                }
            }

            // Collect pointer offsets per-function to avoid cross-function contamination
            let mut func_pointer_offsets: HashMap<String, PointerOffsetInfo> = HashMap::new();
            self.collect_pointer_offsets_in_node(func_node, source, &mut func_pointer_offsets);

            self.check_node(
                func_node,
                source,
                &mut violations,
                &func_buffer_info,
                &func_size_vars,
                &func_pointer_offsets,
            );
        }

        violations
    }
}

impl Arr38C {
    pub fn new() -> Self {
        Self::default()
    }

    /// If `var` was assigned, within the enclosing function, from a
    /// struct-by-value PARAMETER's field -- either `data = myStruct.field;`
    /// or a declaration initializer `T *data = myStruct.field;` (the
    /// shape Juliet's own sink functions actually use) -- return that
    /// parameter's name and the field name.
    fn find_struct_field_param_alias(
        &self,
        func: &Node,
        source: &str,
        var: &str,
    ) -> Option<(String, String)> {
        let params = ast_utils::get_function_parameters(func, source)?;
        let mut candidates: Vec<(Node, Node)> = Vec::new();
        for assign in query::find_descendants_of_kind(*func, "assignment_expression") {
            if let (Some(left), Some(right)) = (
                assign.child_by_field_name("left"),
                assign.child_by_field_name("right"),
            ) {
                candidates.push((left, right));
            }
        }
        for init in query::find_descendants_of_kind(*func, "init_declarator") {
            if let (Some(decl), Some(value)) = (
                init.child_by_field_name("declarator"),
                init.child_by_field_name("value"),
            ) {
                candidates.push((decl, value));
            }
        }
        for (left, right) in candidates {
            let left_name = ast_utils::get_identifier_from_declarator(&left, source);
            if left_name.is_empty() || left_name != var {
                continue;
            }
            if right.kind() != "field_expression" {
                continue;
            }
            let Some(base) = right.child_by_field_name("argument") else {
                continue;
            };
            let Some(field) = right.child_by_field_name("field") else {
                continue;
            };
            if base.kind() != "identifier" {
                continue;
            }
            let base_name = get_node_text(&base, source).to_string();
            let field_name = get_node_text(&field, source).to_string();
            if base_name.is_empty() || field_name.is_empty() {
                continue;
            }
            if params.iter().any(|(name, _)| name == &base_name) {
                return Some((base_name, field_name));
            }
        }
        None
    }

    /// When `var` aliases a struct-by-value parameter's field within the
    /// enclosing function, return the minimum element-count buffer size
    /// every observed caller resolved that field to. Resolves
    /// Juliet flow variant 67 ("struct passed in a struct from one function
    /// to another, often in different source files"). Returns `None` when
    /// `var` isn't such an alias, the enclosing function has no prescan
    /// summary, or the field is unresolved/disqualified (see
    /// `crate::analyze::prescan::aggregate_callsite_field_buffer_sizes`).
    fn caller_min_buffer_for_struct_field(
        &self,
        var: &str,
        node: &Node,
        source: &str,
    ) -> Option<usize> {
        let func = find_containing_function(node)?;
        let (param_name, field_name) = self.find_struct_field_param_alias(&func, source, var)?;
        let declarator = func.child_by_field_name("declarator")?;
        let func_name = ast_utils::get_identifier_from_declarator(&declarator, source);
        if func_name.is_empty() {
            return None;
        }
        let params = ast_utils::get_function_parameters(&func, source)?;
        let param_idx = params.iter().position(|(name, _)| name == &param_name)?;
        let map = self.callsite_param_field_buffer_size.borrow();
        map.get(&func_name)?
            .get(&param_idx)?
            .get(&field_name)
            .copied()
    }

    /// True iff `dest_arg` aliases a struct-by-value parameter's field
    /// whose caller-proven minimum buffer size is at least as
    /// large as `size_arg`'s element count. Conservative: any unresolved
    /// piece (non-identifier destination, no caller-side bound, unparsable
    /// size) returns `false`, leaving the existing heuristics in control.
    fn copy_bounded_by_caller_struct_field(
        &self,
        dest_arg: &str,
        size_arg: &str,
        node: &Node,
        source: &str,
    ) -> bool {
        let dest_var = dest_arg.trim();
        if !self.is_simple_identifier(dest_var) {
            return false;
        }
        let Some(buf_size) = self.caller_min_buffer_for_struct_field(dest_var, node, source) else {
            return false;
        };
        let Some(size_val) = self.try_parse_size(size_arg) else {
            return false;
        };
        let needed = self
            .extract_elem_count_from_byte_expr(size_arg)
            .unwrap_or(size_val);
        needed <= buf_size
    }

    /// First pass: collect buffer allocations, size variable assignments, and
    /// pointer offsets from `declaration`/`expression_statement` nodes under
    /// `node`.
    ///
    /// `include_function_bodies` controls whether this descends into a
    /// `function_definition`'s body at all. Callers building the
    /// shared file-scope base (`check`'s first pass) pass `false` so two
    /// functions' same-named locals never land in the same map; callers
    /// re-scanning a single function's own body (`check`'s per-function
    /// pass, `node` = that function's node) pass `true` — since the walk is
    /// rooted at that one function, it can never see another function's
    /// declarations either way, but the flag still has to be `true` there so
    /// the function's *own* body isn't skipped by the same guard.
    fn collect_buffer_info(
        &self,
        node: &Node,
        source: &str,
        buffer_info: &mut HashMap<String, BufferInfo>,
        size_vars: &mut HashMap<String, String>,
        pointer_offsets: &mut HashMap<String, PointerOffsetInfo>,
        include_function_bodies: bool,
    ) {
        let mut stack = vec![*node];
        while let Some(n) = stack.pop() {
            if !include_function_bodies && n.kind() == "function_definition" {
                continue;
            }
            match n.kind() {
                "declaration" => {
                    self.extract_declaration_info(
                        &n,
                        source,
                        buffer_info,
                        size_vars,
                        pointer_offsets,
                    );
                }
                "expression_statement" => {
                    self.extract_assignment_info(
                        &n,
                        source,
                        buffer_info,
                        size_vars,
                        pointer_offsets,
                    );
                }
                _ => {}
            }
            for child in n.child_nodes().collect::<Vec<_>>().into_iter().rev() {
                stack.push(child);
            }
        }
    }

    /// Find the content size for a variable within the enclosing function by searching
    /// for memset(var_name, ..., N) calls. This is function-scoped to avoid cross-function
    /// contamination (e.g., bad function memset(data, 'A', 99) vs good function memset(data, 'A', 49)).
    /// Also resolves through pointer aliases within the same function.
    fn find_content_size_in_function(
        &self,
        node: &Node,
        var_name: &str,
        source: &str,
    ) -> Option<usize> {
        let func_node = find_containing_function(node)?;
        let func_text = &source[func_node.start_byte()..func_node.end_byte()];

        // Try direct var_name and any simple aliases found in the same function
        // e.g., "data = dataBuffer" means we also check memset(dataBuffer, ...)
        let mut names_to_check = vec![var_name.to_string()];
        let alias_pattern = format!(r"\b{}\s*=\s*(\w+)\s*;", regex::escape(var_name));
        if let Ok(re) = regex::Regex::new(&alias_pattern) {
            for caps in re.captures_iter(func_text) {
                if let Some(m) = caps.get(1) {
                    let target = m.as_str();
                    if self.is_simple_identifier(target) && target != var_name {
                        names_to_check.push(target.to_string());
                    }
                }
            }
        }
        // Also check reverse: if some other var is assigned from this one
        let reverse_pattern = format!(r"\b(\w+)\s*=\s*{}\s*;", regex::escape(var_name));
        if let Ok(re) = regex::Regex::new(&reverse_pattern) {
            for caps in re.captures_iter(func_text) {
                if let Some(m) = caps.get(1) {
                    let alias = m.as_str();
                    if self.is_simple_identifier(alias) && alias != var_name {
                        names_to_check.push(alias.to_string());
                    }
                }
            }
        }

        for name in &names_to_check {
            // Search for memset(name, ..., N) pattern in function text
            let pattern = format!(
                r"memset\s*\(\s*{}\s*,\s*[^,]+\s*,\s*([^)]+)\)",
                regex::escape(name)
            );
            if let Ok(re) = regex::Regex::new(&pattern) {
                if let Some(caps) = re.captures(func_text) {
                    if let Some(size_match) = caps.get(1) {
                        if let Some(size) = self.parse_memset_size_expr(size_match.as_str().trim())
                        {
                            return Some(size);
                        }
                    }
                }
            }
        }
        None
    }

    /// Parse a memset size expression like "50-1" -> 49, "99" -> 99, "100*sizeof(char)" -> 100
    fn parse_memset_size_expr(&self, expr: &str) -> Option<usize> {
        let expr = expr.trim();

        // Try direct number first
        if let Ok(n) = expr.parse::<usize>() {
            return Some(n);
        }

        // Try N-1 pattern (e.g., "50-1", "100-1")
        if let Some(minus_pos) = expr.rfind('-') {
            let left = expr[..minus_pos].trim();
            let right = expr[minus_pos + 1..].trim();
            if let (Ok(l), Ok(r)) = (left.parse::<usize>(), right.parse::<usize>()) {
                return Some(l.saturating_sub(r));
            }
        }

        // Try N*sizeof(char) pattern
        if let Some(size) = self.try_parse_size(expr) {
            return Some(size);
        }

        None
    }

    /// Extract buffer/size info from declarations
    fn extract_declaration_info(
        &self,
        node: &Node,
        source: &str,
        buffer_info: &mut HashMap<String, BufferInfo>,
        size_vars: &mut HashMap<String, String>,
        pointer_offsets: &mut HashMap<String, PointerOffsetInfo>,
    ) {
        let text = get_node_text(node, source);

        // Check for array declarations: char arr[SIZE]
        if text.contains('[') && text.contains(']') {
            if let Some(var_name) = self.extract_array_var_name(&text) {
                if let Some(size) = self.extract_array_size(&text) {
                    buffer_info.insert(
                        var_name.clone(),
                        BufferInfo {
                            size: Some(size),
                            size_expr: size.to_string(),
                            alloc_type: "array".to_string(),
                        },
                    );
                }
            }
            // Also handle multi-declarator declarations: "wchar_t data[150], dest[100]"
            // The first declarator is handled above; pick up subsequent ones here.
            if let Some(comma_pos) = text.find(',') {
                let rest = &text[comma_pos + 1..];
                let fragments: Vec<&str> = rest.split(',').collect();
                for fragment in &fragments {
                    let fragment = fragment.trim().trim_end_matches(';').trim();
                    if !fragment.contains('[') {
                        continue;
                    }
                    if let Some(var_name) = self.extract_array_var_name(fragment) {
                        if let Some(size) = self.extract_array_size(fragment) {
                            buffer_info.insert(
                                var_name.clone(),
                                BufferInfo {
                                    size: Some(size),
                                    size_expr: size.to_string(),
                                    alloc_type: "array".to_string(),
                                },
                            );
                        }
                    }
                }
            }
        }

        // Check for malloc/calloc/aligned_alloc/alloca/ALLOCA assignments
        if text.contains("malloc(")
            || text.contains("calloc(")
            || text.contains("aligned_alloc(")
            || text.contains("ALLOCA(")
            || text.contains("alloca(")
        {
            if let Some(var_name) = self.extract_pointer_var_name(&text) {
                if let Some(size_expr) = self.extract_alloc_size(&text) {
                    let size = self.try_parse_size(&size_expr);
                    buffer_info.insert(
                        var_name.clone(),
                        BufferInfo {
                            size,
                            size_expr: size_expr.clone(),
                            alloc_type: if text.contains("malloc") {
                                "malloc"
                            } else if text.contains("calloc") {
                                "calloc"
                            } else if text.contains("ALLOCA") || text.contains("alloca") {
                                "alloca"
                            } else {
                                "aligned_alloc"
                            }
                            .to_string(),
                        },
                    );
                }
            }
        }

        // Check for size_t variable assignments
        if text.contains("size_t") || text.contains("const size_t") {
            if let Some((var_name, size_expr)) = self.extract_size_var_assignment(&text) {
                size_vars.insert(var_name, size_expr);
            }
        }

        // Check for pointer offset assignments: char *ptr = buffer + offset; or buffer - offset;
        if text.contains('*') && text.contains('=') && (text.contains('+') || text.contains('-')) {
            if let Some((ptr_name, base, offset, negative)) =
                self.extract_pointer_offset_signed(&text)
            {
                let offset_val =
                    self.try_parse_size(&offset).map(
                        |v| {
                            if negative {
                                -(v as i64)
                            } else {
                                v as i64
                            }
                        },
                    );
                pointer_offsets.insert(
                    ptr_name,
                    PointerOffsetInfo {
                        base_buffer: base,
                        offset: offset_val,
                        offset_expr: if negative {
                            format!("-{}", offset)
                        } else {
                            offset
                        },
                    },
                );
            }
        }
    }

    /// Extract assignment info from expression statements
    fn extract_assignment_info(
        &self,
        node: &Node,
        source: &str,
        buffer_info: &mut HashMap<String, BufferInfo>,
        size_vars: &mut HashMap<String, String>,
        pointer_offsets: &mut HashMap<String, PointerOffsetInfo>,
    ) {
        let text = get_node_text(node, source);

        // Check for malloc/calloc/alloca assignments
        if text.contains("malloc(")
            || text.contains("calloc(")
            || text.contains("aligned_alloc(")
            || text.contains("ALLOCA(")
            || text.contains("alloca(")
        {
            if let Some(var_name) = self.extract_assignment_lhs(&text) {
                if let Some(size_expr) = self.extract_alloc_size(&text) {
                    let size = self.try_parse_size(&size_expr);
                    buffer_info.insert(
                        var_name.clone(),
                        BufferInfo {
                            size,
                            size_expr: size_expr.clone(),
                            alloc_type: if text.contains("malloc") {
                                "malloc"
                            } else if text.contains("calloc") {
                                "calloc"
                            } else if text.contains("ALLOCA") || text.contains("alloca") {
                                "alloca"
                            } else {
                                "aligned_alloc"
                            }
                            .to_string(),
                        },
                    );
                }
            }
        }

        // Check for size variable assignments: n = sizeof(p);
        if text.contains("sizeof(") || text.contains("+ 1") {
            if let Some((var_name, size_expr)) = self.extract_simple_assignment(&text) {
                size_vars.insert(var_name, size_expr);
            }
        }

        // Check for pointer offset assignments: ptr = buffer + offset; or buffer - offset;
        if text.contains('=')
            && (text.contains('+') || text.contains('-'))
            && !text.contains("malloc")
        {
            if let Some((ptr_name, base, offset, negative)) =
                self.extract_pointer_offset_signed(&text)
            {
                let offset_val =
                    self.try_parse_size(&offset).map(
                        |v| {
                            if negative {
                                -(v as i64)
                            } else {
                                v as i64
                            }
                        },
                    );
                pointer_offsets.insert(
                    ptr_name,
                    PointerOffsetInfo {
                        base_buffer: base,
                        offset: offset_val,
                        offset_expr: if negative {
                            format!("-{}", offset)
                        } else {
                            offset
                        },
                    },
                );
            }
        }
    }

    fn check_node(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
        pointer_offsets: &HashMap<String, PointerOffsetInfo>,
    ) {
        for call_node in query::find_descendants_of_kind(*node, "call_expression") {
            self.check_library_function_call(
                &call_node,
                source,
                violations,
                buffer_info,
                size_vars,
                pointer_offsets,
            );
        }
    }

    fn check_library_function_call(
        &self,
        node: &Node,
        source: &str,
        violations: &mut Vec<RuleViolation>,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
        pointer_offsets: &HashMap<String, PointerOffsetInfo>,
    ) {
        if let Some(function_node) = node.child_by_field_name("function") {
            let function_name = get_node_text(&function_node, source);

            match function_name {
                "memcpy" | "memmove" | "memset" | "memcmp" | "memchr" => {
                    self.check_memory_function(
                        node,
                        source,
                        function_name,
                        violations,
                        buffer_info,
                        size_vars,
                        pointer_offsets,
                    );
                }
                "strcpy" | "strncpy" | "strcat" | "strncat" | "strcmp" | "strncmp" => {
                    self.check_string_function(
                        node,
                        source,
                        function_name,
                        violations,
                        buffer_info,
                        size_vars,
                        pointer_offsets,
                    );
                }
                "wmemcpy" | "wmemmove" | "wmemset" | "wmemcmp" | "wmemchr" => {
                    self.check_wide_memory_function(
                        node,
                        source,
                        function_name,
                        violations,
                        buffer_info,
                        pointer_offsets,
                    );
                }
                "wcscpy" | "wcsncpy" | "wcscat" | "wcsncat" | "wcscmp" | "wcsncmp" => {
                    self.check_wide_string_function(
                        node,
                        source,
                        function_name,
                        violations,
                        buffer_info,
                        pointer_offsets,
                    );
                }
                "malloc" | "calloc" | "realloc" | "aligned_alloc" => {
                    self.check_allocation_function(node, source, function_name, violations);
                }
                "fread" | "fwrite" => {
                    self.check_io_function(
                        node,
                        source,
                        function_name,
                        violations,
                        buffer_info,
                        size_vars,
                    );
                }
                "fgets" | "snprintf" | "SNPRINTF" | "_snprintf" | "_snwprintf" | "swprintf"
                | "strftime" => {
                    self.check_buffer_function(
                        node,
                        source,
                        function_name,
                        violations,
                        buffer_info,
                        size_vars,
                    );
                }
                "bsearch" | "qsort" => {
                    self.check_array_function(
                        node,
                        source,
                        function_name,
                        violations,
                        buffer_info,
                        size_vars,
                    );
                }
                _ => {}
            }
        }
    }

    fn check_memory_function(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
        pointer_offsets: &HashMap<String, PointerOffsetInfo>,
    ) {
        let args = self.get_function_arguments(node, source);

        match function_name {
            "memcpy" | "memmove" if args.len() >= 3 => {
                // First check for pointer offset issues (destination)
                if let Some(violation) = self.check_pointer_offset_overflow(
                    &args,
                    node,
                    function_name,
                    buffer_info,
                    size_vars,
                    pointer_offsets,
                ) {
                    violations.push(violation);
                    return;
                }

                // Check source pointer offset (buffer underread)
                if let Some(violation) =
                    self.check_source_pointer_offset(&args, 1, node, function_name, pointer_offsets)
                {
                    violations.push(violation);
                    return;
                }

                // Check for buffer/size mismatches
                self.check_buffer_size_mismatch(
                    &args,
                    node,
                    source,
                    function_name,
                    violations,
                    buffer_info,
                    size_vars,
                );
            }
            "memset" if args.len() >= 3 => {
                self.check_buffer_size_mismatch(
                    &args,
                    node,
                    source,
                    function_name,
                    violations,
                    buffer_info,
                    size_vars,
                );
            }
            "memcmp" | "memchr" if args.len() >= 3 => {
                self.check_buffer_size_mismatch(
                    &args,
                    node,
                    source,
                    function_name,
                    violations,
                    buffer_info,
                    size_vars,
                );
            }
            _ => {}
        }
    }

    fn check_string_function(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
        pointer_offsets: &HashMap<String, PointerOffsetInfo>,
    ) {
        let args = self.get_function_arguments(node, source);

        // Check source pointer offset for all string functions (source is arg[1])
        if args.len() >= 2 {
            if let Some(violation) =
                self.check_source_pointer_offset(&args, 1, node, function_name, pointer_offsets)
            {
                violations.push(violation);
                return;
            }
        }

        match function_name {
            "strncpy" | "strncat" | "strncmp" if args.len() >= 3 => {
                self.check_string_size_parameter(
                    &args,
                    node,
                    source,
                    function_name,
                    violations,
                    buffer_info,
                    size_vars,
                );
            }
            "strcpy" | "strcat" if args.len() >= 2 => {
                self.check_unbounded_string_function(&args, node, function_name, violations);
            }
            _ => {}
        }
    }

    fn check_wide_memory_function(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        buffer_info: &HashMap<String, BufferInfo>,
        pointer_offsets: &HashMap<String, PointerOffsetInfo>,
    ) {
        let args = self.get_function_arguments(node, source);

        // Check source pointer offset (buffer underread) — source is arg[1] for wmemcpy/wmemmove
        if args.len() >= 2 {
            if let Some(violation) =
                self.check_source_pointer_offset(&args, 1, node, function_name, pointer_offsets)
            {
                violations.push(violation);
                return;
            }
        }

        if args.len() >= 3 {
            // Wide character functions expect size in terms of wchar_t, not bytes
            let size_arg = &args[2];

            // Check for sizeof (byte count instead of element count)
            if self.is_byte_size_expression(size_arg) {
                let start_point = node.start_position();
                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Function '{}' expects size in wchar_t units, not bytes. Using sizeof() may cause buffer overflow",
                        function_name
                    ),
                    file_path: String::new(),
                    line: start_point.row + 1,
                    column: start_point.column + 1,
                    suggestion: Some("Use element count instead of sizeof() for wide character functions".to_string()),
                    ..Default::default()
                });
                return;
            }

            // Check for hardcoded counts that likely exceed buffer
            if self.is_hardcoded_large_count(size_arg) {
                // Suppress if the element count is provably within the destination buffer.
                // Wide memory functions take a count of wchar_t elements, and the
                // count is compared with buffer_info's size as it is, with no
                // sizeof(wchar_t) on either side. That size is an element count for
                // an array, and a byte count for an allocation (try_parse_size
                // multiplies N*sizeof(T) out), which is never smaller than the
                // allocation's element count, so this comparison can only suppress
                // more for an allocation, never report more.
                let dest_arg = &args[0];
                let count_fits = if let Some(count) = self.try_parse_size(size_arg) {
                    if let Some(buf_info) = buffer_info.get(dest_arg.trim()) {
                        if let Some(buf_elems) = buf_info.size {
                            count <= buf_elems
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                } || self
                    .copy_bounded_by_caller_struct_field(dest_arg, size_arg, node, source);

                if !count_fits {
                    let start_point = node.start_position();
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Function '{}' called with hardcoded count {} that may exceed buffer bounds",
                            function_name, size_arg
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some(
                            "Use array size (e.g., sizeof(dest)/sizeof(wchar_t)) instead"
                                .to_string(),
                        ),
                        ..Default::default()
                    });
                }
            }
        }
    }

    fn check_wide_string_function(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        buffer_info: &HashMap<String, BufferInfo>,
        pointer_offsets: &HashMap<String, PointerOffsetInfo>,
    ) {
        let args = self.get_function_arguments(node, source);

        // Check source pointer offset for all wide string functions (source is arg[1])
        if args.len() >= 2 {
            if let Some(violation) =
                self.check_source_pointer_offset(&args, 1, node, function_name, pointer_offsets)
            {
                violations.push(violation);
                return;
            }
        }

        if function_name.contains("wcsn") && args.len() >= 3 {
            let dest_arg = &args[0];
            let src_arg = &args[1];
            let size_arg = &args[2];

            // Struct-by-value cross-file destination bound --
            // see `check_buffer_size_mismatch`'s identical check for the
            // full rationale.
            if self.copy_bounded_by_caller_struct_field(dest_arg, size_arg, node, source) {
                return;
            }

            // Check for sizeof (byte count instead of character count)
            if self.is_byte_size_expression(size_arg) {
                let start_point = node.start_position();
                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Function '{}' expects character count, not byte count",
                        function_name
                    ),
                    file_path: String::new(),
                    line: start_point.row + 1,
                    column: start_point.column + 1,
                    suggestion: Some(
                        "Use character count instead of sizeof() for wide string functions"
                            .to_string(),
                    ),
                    ..Default::default()
                });
                return;
            }

            // Check for wcslen(src) as size where src > dest
            if let Some(wcslen_arg) = self.extract_wcslen_argument(size_arg) {
                let wcslen_arg = wcslen_arg.trim();
                let src_trimmed = src_arg.trim();
                if wcslen_arg == src_trimmed {
                    // Use content_size if available (from memset in same function), otherwise fall back to buffer alloc size
                    let effective_src_size = self
                        .find_content_size_in_function(node, wcslen_arg, source)
                        .or_else(|| buffer_info.get(wcslen_arg).and_then(|info| info.size));
                    if let Some(src_size) = effective_src_size {
                        if let Some(dest_info) = buffer_info.get(dest_arg.trim()) {
                            if let Some(dest_size) = dest_info.size {
                                if src_size > dest_size {
                                    let start_point = node.start_position();
                                    violations.push(RuleViolation {
                                            rule_id: self.rule_id().to_string(),
                                            severity: Severity::High,
                                            message: format!(
                                                "Function '{}': wcslen({}) (buffer size {}) may exceed destination '{}' size {}",
                                                function_name, wcslen_arg, src_size, dest_arg.trim(), dest_size
                                            ),
                                            file_path: String::new(),
                                            line: start_point.row + 1,
                                            column: start_point.column + 1,
                                            suggestion: Some(format!(
                                                "Use sizeof({})/sizeof(wchar_t) as the size limit",
                                                dest_arg.trim()
                                            )),
                                            ..Default::default()
                                        });
                                    return;
                                }
                            }
                        }
                    }
                }
            }

            // If dest buffer size is known and count fits, skip heuristic checks.
            if self.is_size_within_known_buffer(dest_arg, size_arg, buffer_info, None) {
                return;
            }

            // Check for hardcoded sizes that likely exceed buffer
            if self.is_hardcoded_large_count(size_arg) {
                let start_point = node.start_position();
                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Function '{}' called with hardcoded count {} that may exceed buffer bounds",
                        function_name, size_arg
                    ),
                    file_path: String::new(),
                    line: start_point.row + 1,
                    column: start_point.column + 1,
                    suggestion: Some(
                        "Use array size (e.g., sizeof(dest)/sizeof(wchar_t)) instead".to_string(),
                    ),
                    ..Default::default()
                });
            }
        }
    }

    fn check_allocation_function(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        let args = self.get_function_arguments(node, source);

        match function_name {
            "calloc" if args.len() >= 2 => {
                // calloc(count, size) - check for potential overflow
                let count_arg = &args[0];
                let size_arg = &args[1];

                if self.could_cause_overflow(count_arg, size_arg) {
                    let start_point = node.start_position();
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::Medium,
                        message: "calloc() arguments may cause integer overflow".to_string(),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some(
                            "Check for potential overflow in calloc arguments".to_string(),
                        ),
                        ..Default::default()
                    });
                }
            }
            "realloc" if args.len() >= 2 => {
                let size_arg = &args[1];
                if self.is_dangerous_size_calculation(size_arg) {
                    let start_point = node.start_position();
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: "realloc() called with potentially incorrect size".to_string(),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some(
                            "Verify realloc size is correct for the new allocation".to_string(),
                        ),
                        ..Default::default()
                    });
                }
            }
            "aligned_alloc" if args.len() >= 2 => {
                let size_arg = &args[1];
                if self.is_dangerous_size_calculation(size_arg) {
                    let start_point = node.start_position();
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: "aligned_alloc() called with potentially incorrect size"
                            .to_string(),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some(
                            "Verify aligned_alloc size matches intended allocation".to_string(),
                        ),
                        ..Default::default()
                    });
                }
            }
            _ => {}
        }
    }

    fn check_string_size_parameter(
        &self,
        args: &[String],
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
    ) {
        let dest_arg = &args[0];
        let src_arg = if args.len() >= 2 { &args[1] } else { dest_arg };
        let size_arg = &args[2];

        // Struct-by-value cross-file destination bound -- see
        // `check_buffer_size_mismatch`'s identical check for the full
        // rationale.
        if self.copy_bounded_by_caller_struct_field(dest_arg, size_arg, node, source) {
            return;
        }

        // Check if size exceeds known buffer size
        if let Some(violation) = self.check_size_exceeds_buffer(
            dest_arg,
            size_arg,
            node,
            function_name,
            buffer_info,
            size_vars,
        ) {
            violations.push(violation);
            return;
        }

        // Check for strlen(src) as size argument where src buffer > dest buffer
        // Pattern: strncpy(dest, src, strlen(src)) — size not bounded by dest
        if let Some(strlen_arg) = self.extract_strlen_argument(size_arg) {
            // strlen argument should reference the source (2nd arg) or an alias of it
            let strlen_arg = strlen_arg.trim();
            let src_trimmed = src_arg.trim();
            if strlen_arg == src_trimmed {
                // Use content_size if available (from memset), otherwise fall back to buffer alloc size.
                // strlen() returns the actual string length, not the buffer capacity.
                // If memset(data, 'A', 49) was called, content_size is 49 even if buffer is 100.
                let effective_src_size = self
                    .find_content_size_in_function(node, strlen_arg, source)
                    .or_else(|| buffer_info.get(strlen_arg).and_then(|info| info.size));
                if let Some(src_size) = effective_src_size {
                    if let Some(dest_info) = buffer_info.get(dest_arg.trim()) {
                        if let Some(dest_size) = dest_info.size {
                            if src_size > dest_size {
                                let start_point = node.start_position();
                                violations.push(RuleViolation {
                                        rule_id: self.rule_id().to_string(),
                                        severity: Severity::High,
                                        message: format!(
                                            "Function '{}': strlen({}) (buffer size {}) may exceed destination '{}' size {}",
                                            function_name, strlen_arg, src_size, dest_arg.trim(), dest_size
                                        ),
                                        file_path: String::new(),
                                        line: start_point.row + 1,
                                        column: start_point.column + 1,
                                        suggestion: Some(format!(
                                            "Use sizeof({}) or {} as the size limit",
                                            dest_arg.trim(),
                                            dest_size
                                        )),
                                        ..Default::default()
                                    });
                                return;
                            }
                        }
                    }
                }
            }
        }

        // Check for strlen(src)*sizeof(T) as size argument where src buffer > dest buffer
        if let Some(strlen_arg) = self.extract_strlen_from_sizeof_expr(size_arg) {
            let strlen_arg = strlen_arg.trim();
            let src_trimmed = src_arg.trim();
            if strlen_arg == src_trimmed {
                let effective_src_size = self
                    .find_content_size_in_function(node, strlen_arg, source)
                    .or_else(|| buffer_info.get(strlen_arg).and_then(|info| info.size));
                if let Some(src_size) = effective_src_size {
                    if let Some(dest_info) = buffer_info.get(dest_arg.trim()) {
                        if let Some(dest_size) = dest_info.size {
                            if src_size > dest_size {
                                let start_point = node.start_position();
                                violations.push(RuleViolation {
                                    rule_id: self.rule_id().to_string(),
                                    severity: Severity::High,
                                    message: format!(
                                        "Function '{}': string length of '{}' (buffer size {}) may exceed destination '{}' size {}",
                                        function_name, strlen_arg, src_size, dest_arg.trim(), dest_size
                                    ),
                                    file_path: String::new(),
                                    line: start_point.row + 1,
                                    column: start_point.column + 1,
                                    suggestion: Some(format!(
                                        "Use sizeof({}) as the size limit",
                                        dest_arg.trim()
                                    )),
                                    ..Default::default()
                                });
                                return;
                            }
                        }
                    }
                }
            }
        }

        // If dest buffer size is known and size fits, skip heuristic checks.
        if self.is_size_within_known_buffer(dest_arg, size_arg, buffer_info, Some(size_vars)) {
            return;
        }

        // Check for hardcoded sizes that are suspiciously large
        if self.is_hardcoded_large_size(size_arg) {
            let start_point = node.start_position();
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::Medium,
                message: format!(
                    "Function '{}' called with hardcoded size {} that may exceed buffer bounds",
                    function_name, size_arg
                ),
                file_path: String::new(),
                line: start_point.row + 1,
                column: start_point.column + 1,
                suggestion: Some("Use sizeof(buffer) or a validated size".to_string()),
                ..Default::default()
            });
            return;
        }

        // Use the general dangerous size calculation check
        if self.is_dangerous_size_calculation(size_arg) {
            let start_point = node.start_position();
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::Medium,
                message: format!(
                    "Function '{}' called with potentially invalid size parameter",
                    function_name
                ),
                file_path: String::new(),
                line: start_point.row + 1,
                column: start_point.column + 1,
                suggestion: Some("Verify size parameter is correct for the buffer".to_string()),
                ..Default::default()
            });
        }
    }

    fn check_unbounded_string_function(
        &self,
        _args: &[String],
        _node: &Node,
        _function_name: &str,
        _violations: &mut Vec<RuleViolation>,
    ) {
        // Unbounded string function usage (strcpy/strcat without bounds checking)
        // is already covered by STR31-C. ARR38-C focuses on library functions
        // forming invalid pointers through size mismatches and buffer overflows,
        // not on general unsafe function usage.
        // No-op to avoid duplicate violations with STR31-C.
        //
        // Recorded in this rule's TOML as `[references] related = [...,
        // "STR31-C"]` (cross-rule overlap policy:
        // docs/design/cross-rule-overlap.md). This is a `related` tag, not a
        // validated `defers_to` exception -- an earlier fix found only 8
        // ground-truth-labeled co-located lines for this pair (all agree-FP),
        // far short of the "every labeled instance" subsumption bar. If this
        // no-op is ever implemented, it is a detection-behavior change and
        // needs delta-adjudication before any precision claim.
    }

    fn check_io_function(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        _buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
    ) {
        let args = self.get_function_arguments(node, source);

        // fread/fwrite have signature: (ptr, size, count, file)
        if args.len() >= 4 {
            let buf_arg = &args[0];
            let size_arg = &args[1];
            let count_arg = &args[2];

            // With a one-byte element the count is a byte count, so a count
            // taken from `sizeof` is exactly the right one.
            let byte_elements = node
                .child_by_field_name("arguments")
                .and_then(|arguments| {
                    arguments
                        .named_children(&mut arguments.walk())
                        .filter(|arg| arg.kind() != "comment")
                        .nth(1)
                })
                .is_some_and(|size| Self::element_size_is_one_byte(&size, source, 0));

            // Check if count uses sizeof but size also uses sizeof - indicates total bytes
            // used as count
            if !byte_elements && count_arg.contains("sizeof(") && !count_arg.contains("/") {
                // Resolve count_arg through size_vars if it's a variable
                let resolved_count = size_vars.get(count_arg.trim()).unwrap_or(count_arg);
                if resolved_count.contains("sizeof(") && !resolved_count.contains("/") {
                    let start_point = node.start_position();
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Function '{}' count parameter appears to use total size instead of element count",
                            function_name
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some("Use element count, not total byte size. Example: fread(buf, sizeof(elem), count, file)".to_string()),
                        ..Default::default()
                    });
                    return;
                }
            }

            // Check if count is a variable that was assigned sizeof(buffer) without division
            if let Some(resolved_count) = size_vars.get(count_arg.trim()).filter(|_| !byte_elements)
            {
                if resolved_count.contains("sizeof(") && !resolved_count.contains("/") {
                    let start_point = node.start_position();
                    violations.push(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Function '{}' count parameter '{}' appears to use total size instead of element count",
                            function_name, count_arg
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some("Use element count (sizeof(buf)/sizeof(elem)), not total byte size".to_string()),
                        ..Default::default()
                    });
                    return;
                }
            }

            // Check for hardcoded struct sizes (e.g., using 16 instead of
            // sizeof(struct foo)). The size argument should use sizeof() for
            // struct-based operations.
            let resolved_size = size_vars.get(size_arg.trim()).unwrap_or(size_arg);
            if !resolved_size.contains("sizeof(") {
                // Check if it's a hardcoded number that might be a struct size assumption
                if let Ok(size_val) = resolved_size.trim().parse::<usize>() {
                    // Common struct sizes that indicate hardcoded assumptions
                    if (8..=64).contains(&size_val) && size_val % 4 == 0 {
                        // Likely a hardcoded struct size - check if buffer is struct-based
                        if Self::buffer_is_struct_typed(buf_arg, node, source) {
                            let start_point = node.start_position();
                            violations.push(RuleViolation {
                                rule_id: self.rule_id().to_string(),
                                severity: Severity::Medium,
                                message: format!(
                                    "Function '{}' uses hardcoded size {} which may not match actual struct size with padding",
                                    function_name, size_val
                                ),
                                file_path: String::new(),
                                line: start_point.row + 1,
                                column: start_point.column + 1,
                                suggestion: Some("Use sizeof(struct_type) to ensure correct size on all platforms".to_string()),
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }
    }

    fn check_buffer_function(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
    ) {
        let args = self.get_function_arguments(node, source);

        // These functions have a size parameter that must not exceed buffer size
        // fgets(buf, size, file), snprintf(buf, size, fmt, ...), etc.
        let (buf_idx, size_idx) = match function_name {
            "fgets" => (0, 1),
            "snprintf" | "SNPRINTF" | "_snprintf" | "_snwprintf" | "swprintf" => (0, 1),
            "strftime" => (0, 1),
            _ => return,
        };

        if args.len() > size_idx {
            let buf_arg = &args[buf_idx];
            let size_arg = &args[size_idx];

            // Struct-by-value cross-file destination bound --
            // see `check_buffer_size_mismatch`'s identical check for the
            // full rationale.
            if self.copy_bounded_by_caller_struct_field(buf_arg, size_arg, node, source) {
                return;
            }

            // Check if size exceeds known buffer size
            if let Some(violation) = self.check_size_exceeds_buffer(
                buf_arg,
                size_arg,
                node,
                function_name,
                buffer_info,
                size_vars,
            ) {
                violations.push(violation);
                return;
            }

            // Check for strlen/wcslen(src) as size argument for snprintf/SNPRINTF/swprintf
            // Pattern: snprintf(dest, strlen(data), "%s", data)
            // Pattern: SNPRINTF(dest, wcslen(data), L"%s", data)
            if matches!(
                function_name,
                "snprintf" | "SNPRINTF" | "_snprintf" | "_snwprintf" | "swprintf"
            ) {
                let len_arg = self
                    .extract_strlen_argument(size_arg)
                    .or_else(|| self.extract_wcslen_argument(size_arg));
                if let Some(len_arg) = len_arg {
                    let len_arg = len_arg.trim();
                    // Use content_size if available (from memset), otherwise fall back to buffer alloc size
                    let effective_src_size = self
                        .find_content_size_in_function(node, len_arg, source)
                        .or_else(|| buffer_info.get(len_arg).and_then(|info| info.size));
                    if let Some(src_size) = effective_src_size {
                        if let Some(dest_info) = buffer_info.get(buf_arg.trim()) {
                            if let Some(dest_size) = dest_info.size {
                                if src_size > dest_size {
                                    let start_point = node.start_position();
                                    violations.push(RuleViolation {
                                            rule_id: self.rule_id().to_string(),
                                            severity: Severity::High,
                                            message: format!(
                                                "Function '{}': string length of '{}' (buffer size {}) may exceed destination '{}' size {}",
                                                function_name, len_arg, src_size, buf_arg.trim(), dest_size
                                            ),
                                            file_path: String::new(),
                                            line: start_point.row + 1,
                                            column: start_point.column + 1,
                                            suggestion: Some(format!(
                                                "Use sizeof({}) as the size limit",
                                                buf_arg.trim()
                                            )),
                                            ..Default::default()
                                        });
                                    return;
                                }
                            }
                        }
                    }
                }
            }

            // If dest buffer size is known and size fits, skip heuristic checks.
            if self.is_size_within_known_buffer(buf_arg, size_arg, buffer_info, Some(size_vars)) {
                return;
            }

            // Check for hardcoded sizes that are suspiciously large
            if self.is_hardcoded_large_size(size_arg) {
                let start_point = node.start_position();
                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Function '{}' called with hardcoded size {} that may exceed buffer bounds",
                        function_name, size_arg
                    ),
                    file_path: String::new(),
                    line: start_point.row + 1,
                    column: start_point.column + 1,
                    suggestion: Some("Use sizeof(buffer) or a validated size".to_string()),
                    ..Default::default()
                });
                return;
            }

            if self.is_dangerous_size_calculation(size_arg) {
                let start_point = node.start_position();
                violations.push(RuleViolation {
                    rule_id: self.rule_id().to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Function '{}' called with potentially invalid size parameter",
                        function_name
                    ),
                    file_path: String::new(),
                    line: start_point.row + 1,
                    column: start_point.column + 1,
                    suggestion: Some(
                        "Ensure size parameter does not exceed buffer size".to_string(),
                    ),
                    ..Default::default()
                });
            }
        }
    }

    fn check_array_function(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        buffer_info: &HashMap<String, BufferInfo>,
        _size_vars: &HashMap<String, String>,
    ) {
        let args = self.get_function_arguments(node, source);

        match function_name {
            "bsearch"
                // bsearch(key, base, count, size, compare)
                if args.len() >= 5 => {
                    let base_arg = &args[1];
                    let count_arg = &args[2];

                    // Check if count exceeds known array size
                    if let Some(buf_info) = buffer_info.get(base_arg.trim()) {
                        if let Some(arr_size) = buf_info.size {
                            if let Some(count) = self.try_parse_size(count_arg) {
                                if count > arr_size {
                                    let start_point = node.start_position();
                                    violations.push(RuleViolation {
                                        rule_id: self.rule_id().to_string(),
                                        severity: Severity::High,
                                        message: format!(
                                            "bsearch count {} exceeds array size {}",
                                            count, arr_size
                                        ),
                                        file_path: String::new(),
                                        line: start_point.row + 1,
                                        column: start_point.column + 1,
                                        suggestion: Some(
                                            "Use actual array element count".to_string(),
                                        ),
                                        ..Default::default()
                                    });
                                    return;
                                }
                            }
                        }
                    }

                    // Check for hardcoded count that seems too large
                    if self.is_hardcoded_large_count(count_arg) {
                        let start_point = node.start_position();
                        violations.push(RuleViolation {
                            rule_id: self.rule_id().to_string(),
                            severity: Severity::High,
                            message: format!(
                                "bsearch called with suspicious hardcoded count {}",
                                count_arg
                            ),
                            file_path: String::new(),
                            line: start_point.row + 1,
                            column: start_point.column + 1,
                            suggestion: Some(
                                "Use sizeof(array)/sizeof(array[0]) for element count".to_string(),
                            ),
                            ..Default::default()
                        });
                    }
                }
            "qsort"
                // qsort(base, count, size, compare)
                if args.len() >= 4 => {
                    let base_arg = &args[0];
                    let count_arg = &args[1];
                    let size_arg = &args[2];

                    // Check for type mismatch in element size
                    // e.g., using sizeof(long) for an int array
                    if self.is_type_size_mismatch(base_arg, size_arg, node, source) {
                        let start_point = node.start_position();
                        violations.push(RuleViolation {
                            rule_id: self.rule_id().to_string(),
                            severity: Severity::High,
                            message: format!(
                                "qsort element size '{}' may not match array element type",
                                size_arg
                            ),
                            file_path: String::new(),
                            line: start_point.row + 1,
                            column: start_point.column + 1,
                            suggestion: Some(
                                "Use sizeof(array[0]) or sizeof(*array) for element size"
                                    .to_string(),
                            ),
                            ..Default::default()
                        });
                        return;
                    }

                    // Check if count exceeds known array size
                    if let Some(buf_info) = buffer_info.get(base_arg.trim()) {
                        if let Some(arr_size) = buf_info.size {
                            if let Some(count) = self.try_parse_size(count_arg) {
                                if count > arr_size {
                                    let start_point = node.start_position();
                                    violations.push(RuleViolation {
                                        rule_id: self.rule_id().to_string(),
                                        severity: Severity::High,
                                        message: format!(
                                            "qsort count {} exceeds array size {}",
                                            count, arr_size
                                        ),
                                        file_path: String::new(),
                                        line: start_point.row + 1,
                                        column: start_point.column + 1,
                                        suggestion: Some(
                                            "Use actual array element count".to_string(),
                                        ),
                                        ..Default::default()
                                    });
                                    return;
                                }
                            }
                        }
                    }

                    // Check for hardcoded count that seems too large
                    if self.is_hardcoded_large_count(count_arg) {
                        let start_point = node.start_position();
                        violations.push(RuleViolation {
                            rule_id: self.rule_id().to_string(),
                            severity: Severity::High,
                            message: format!(
                                "qsort called with suspicious hardcoded count {}",
                                count_arg
                            ),
                            file_path: String::new(),
                            line: start_point.row + 1,
                            column: start_point.column + 1,
                            suggestion: Some(
                                "Use sizeof(array)/sizeof(array[0]) for element count".to_string(),
                            ),
                            ..Default::default()
                        });
                    }
                }
            _ => {}
        }
    }

    /// Whether fread/fwrite's element-size argument `size` is one byte in
    /// every C configuration: the constant `1` (through parentheses and
    /// casts), `sizeof` of a character type (or of `int8_t`/`uint8_t`, which
    /// exist only where a byte has 8 bits), or `sizeof` of an object of one of
    /// those types, or of an element (`*buf`, `buf[i]`) of an array or
    /// pointer to one, each resolved by its declaration; a typedef name an
    /// object in scope hides is that object. A name holding the size counts
    /// only when it is `const`, read through its initializer. A declaration
    /// inside a preprocessor conditional's arm is one of several, so it never
    /// counts (ADR-0010 D1). Anything else, `sizeof(wchar_t)` included, may be
    /// wider than a byte.
    fn element_size_is_one_byte(size: &Node, source: &str, depth: usize) -> bool {
        if depth > 4 {
            return false;
        }
        match size.kind() {
            "parenthesized_expression" => size
                .named_child(0)
                .is_some_and(|inner| Self::element_size_is_one_byte(&inner, source, depth + 1)),
            "cast_expression" => size
                .child_by_field_name("value")
                .is_some_and(|value| Self::element_size_is_one_byte(&value, source, depth + 1)),
            "number_literal" => {
                crate::analyze::const_eval::integer_literal_value(size, source) == Some(1)
            }
            "identifier" => {
                let name = get_node_text(size, source);
                ast_utils::resolve_identifier_declarator(size, name, source)
                    .and_then(|(declaration, declarator)| {
                        // Only a `const` object's initializer is its value at
                        // the call: anything else may be assigned in between,
                        // on some path or in some preprocessor arm. A
                        // declaration inside a conditional arm is one of
                        // several, so it is not the only value either
                        // (ADR-0010 D1). The resolver hands back the
                        // declarator inside an `init_declarator`; only a
                        // plain name's initializer is its value.
                        if declarator.kind() != "identifier"
                            || !Self::declares_const(&declaration, source)
                            || Self::in_preprocessor_arm(&declaration)
                        {
                            return None;
                        }
                        declarator
                            .parent()
                            .filter(|p| p.kind() == "init_declarator")?
                            .child_by_field_name("value")
                    })
                    .is_some_and(|value| Self::element_size_is_one_byte(&value, source, depth + 1))
            }
            "sizeof_expression" => {
                if let Some(type_descriptor) = size.child_by_field_name("type") {
                    return Self::is_byte_type(get_node_text(&type_descriptor, source))
                        && !Self::type_name_is_shadowed(&type_descriptor, source);
                }
                size.child_by_field_name("value")
                    .is_some_and(|operand| Self::names_a_byte_object(&operand, source))
            }
            _ => false,
        }
    }

    /// Whether `operand` of a `sizeof` is a one-byte object: a name declared
    /// with a byte type and no declarator around it, or an element (`*p`,
    /// `p[i]`) of a name declared as one array or pointer of a byte type.
    fn names_a_byte_object(operand: &Node, source: &str) -> bool {
        let mut operand = *operand;
        while operand.kind() == "parenthesized_expression" {
            match operand.named_child(0) {
                Some(inner) => operand = inner,
                None => return false,
            }
        }
        let (ident, element) = match operand.kind() {
            "identifier" => (operand, false),
            "pointer_expression" | "subscript_expression" => {
                let is_deref = operand.kind() == "subscript_expression"
                    || operand.child(0).is_some_and(|op| op.kind() == "*");
                match operand.child_by_field_name("argument") {
                    Some(arg) if is_deref && arg.kind() == "identifier" => (arg, true),
                    _ => return false,
                }
            }
            _ => return false,
        };
        let name = get_node_text(&ident, source);
        let Some((declaration, declarator)) =
            ast_utils::resolve_identifier_declarator(&ident, name, source)
        else {
            return false;
        };
        let declarator = if declarator.kind() == "init_declarator" {
            match declarator.child_by_field_name("declarator") {
                Some(inner) => inner,
                None => return false,
            }
        } else {
            declarator
        };
        if Self::in_preprocessor_arm(&declaration) {
            return false;
        }
        let shape_fits = if element {
            matches!(declarator.kind(), "array_declarator" | "pointer_declarator")
                && declarator
                    .child_by_field_name("declarator")
                    .is_some_and(|inner| inner.kind() == "identifier")
        } else {
            declarator.kind() == "identifier"
        };
        shape_fits
            && declaration
                .child_by_field_name("type")
                .is_some_and(|t| Self::is_byte_type(get_node_text(&t, source)))
    }

    /// Whether a declaration carries a `const` qualifier on the declared
    /// object's type.
    fn declares_const(declaration: &Node, source: &str) -> bool {
        declaration
            .children(&mut declaration.walk())
            .any(|c| c.kind() == "type_qualifier" && get_node_text(&c, source) == "const")
    }

    /// Whether `node` sits inside a preprocessor conditional's arm.
    fn in_preprocessor_arm(node: &Node) -> bool {
        let mut current = node.parent();
        while let Some(n) = current {
            if matches!(
                n.kind(),
                "preproc_if"
                    | "preproc_ifdef"
                    | "preproc_else"
                    | "preproc_elif"
                    | "preproc_elifdef"
            ) {
                return true;
            }
            current = n.parent();
        }
        false
    }

    /// Whether a typedef name in a `sizeof` type operand (`int8_t`,
    /// `uint8_t`) is hidden by an object of that name in scope, so that the
    /// operand names that object rather than the type (ADR-0006). Keywords
    /// such as `char` cannot be hidden.
    fn type_name_is_shadowed(type_descriptor: &Node, source: &str) -> bool {
        let mut cursor = type_descriptor.walk();
        let names: Vec<Node> = type_descriptor
            .children(&mut cursor)
            // tree-sitter-c parses the <stdint.h> names as `primitive_type`.
            .filter(|c| {
                matches!(c.kind(), "type_identifier" | "primitive_type")
                    && matches!(get_node_text(c, source), "int8_t" | "uint8_t")
            })
            .collect();
        names.iter().any(|name_node| {
            let name = get_node_text(name_node, source);
            ast_utils::resolve_identifier_declarator(name_node, name, source).is_some()
        })
    }

    /// A character type, or an 8-bit exact-width type, which exists only
    /// where it is a byte. Qualifiers are ignored.
    fn is_byte_type(spelling: &str) -> bool {
        let words: Vec<&str> = spelling
            .split_whitespace()
            .filter(|w| !matches!(*w, "const" | "volatile"))
            .collect();
        matches!(
            words.as_slice(),
            ["char"] | ["signed", "char"] | ["unsigned", "char"] | ["int8_t"] | ["uint8_t"]
        )
    }

    fn get_function_arguments(&self, node: &Node, source: &str) -> Vec<String> {
        let mut args = Vec::new();

        if let Some(arguments) = node.child_by_field_name("arguments") {
            for child in arguments.child_nodes() {
                if child.kind() != "," && child.kind() != "(" && child.kind() != ")" {
                    args.push(get_node_text(&child, source).to_string());
                }
            }
        }

        args
    }

    fn is_byte_size_expression(&self, expr: &str) -> bool {
        expr.contains("sizeof(") && !expr.contains("/ sizeof(")
    }

    fn is_dangerous_size_calculation(&self, size_expr: &str) -> bool {
        // Look for potentially dangerous patterns that indicate incorrect size calculations

        // Allow legitimate patterns first
        // Pattern: strlen(x) + 1 or wcslen(x) + 1 - this is correct for null terminator
        if (size_expr.contains("strlen(") || size_expr.contains("wcslen("))
            && size_expr.contains("+ 1")
        {
            return false;
        }

        // Pattern: strlen(x)*sizeof(T) or wcslen(x)*sizeof(T) — byte count of string content
        if (size_expr.contains("strlen(") || size_expr.contains("wcslen("))
            && size_expr.contains("sizeof(")
        {
            return false;
        }

        // Pattern: sizeof(buffer) - 1 - this is correct for string functions
        if size_expr.contains("sizeof(") && size_expr.contains("- 1") {
            return false;
        }

        // Pattern: sizeof(*ptr) - this is usually correct (dereferenced pointer)
        if size_expr.contains("sizeof(*") {
            return false;
        }

        // Now check for dangerous patterns

        // Pattern 1: sizeof with explicit multiplication (not dereference)
        // e.g., "sizeof(int) * ARR_SIZE" indicates double scaling
        if size_expr.contains("sizeof(")
            && size_expr.contains("*")
            && !size_expr.contains("sizeof(*")
        {
            return true;
        }

        // Pattern 2: Variable + constant patterns (not strlen/wcslen)
        // These indicate adding to an allocation size, which would exceed the buffer
        // e.g., "nchars + 1" when nchars is the allocated size
        // e.g., "n + 50" when n is the VLA size
        if size_expr.contains('+')
            && !size_expr.contains("strlen(")
            && !size_expr.contains("wcslen(")
        {
            // Check if there's a meaningful offset (anything added)
            // Skip if it's sizeof(x) + sizeof(y) which is typically intentional
            let plus_count = size_expr.matches('+').count();
            let sizeof_count = size_expr.matches("sizeof(").count();
            // If we have more + operations than sizeof patterns, likely a problem
            if plus_count > sizeof_count {
                return true;
            }
            // If no sizeof at all and has +, it's suspicious
            if sizeof_count == 0 {
                return true;
            }
        }

        false
    }

    fn could_cause_overflow(&self, count_expr: &str, size_expr: &str) -> bool {
        // Check for potential overflow in calloc
        (count_expr.contains("SIZE_MAX") || count_expr.contains("UINT_MAX"))
            || (size_expr.contains("SIZE_MAX") || size_expr.contains("UINT_MAX"))
    }

    /// Check for buffer/size mismatches in memory functions
    fn check_buffer_size_mismatch(
        &self,
        args: &[String],
        node: &Node,
        source: &str,
        function_name: &str,
        violations: &mut Vec<RuleViolation>,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
    ) {
        let dest_arg = &args[0];
        let size_arg = &args[2];

        // If the destination resolves to a struct-by-value
        // parameter's field whose buffer size every observed caller pins
        // down, and the copy provably fits, this is the Juliet flow
        // variant 67 goodG2BSink pattern -- the caller-side truth is
        // authoritative, same discipline STR31-C uses for direct
        // parameters, so skip every heuristic below entirely.
        if self.copy_bounded_by_caller_struct_field(dest_arg, size_arg, node, source) {
            return;
        }

        // Resolve the size argument to its expression if it's a variable
        let size_arg_owned = size_arg.to_string();
        let resolved_size = size_vars.get(size_arg.trim()).unwrap_or(&size_arg_owned);

        // Check if size exceeds known buffer size
        if let Some(violation) = self.check_size_exceeds_buffer(
            dest_arg,
            size_arg,
            node,
            function_name,
            buffer_info,
            size_vars,
        ) {
            violations.push(violation);
            return;
        }

        // `memcpy` and `memmove` read the whole size from the source whether or
        // not the destination has room for it, so a copy that fits its
        // destination can still read past its source: `memcpy(o256, b16, 200)`.
        if (function_name == "memcpy" || function_name == "memmove") && args.len() >= 3 {
            if let Some(violation) = self.check_source_over_read(node, source, function_name) {
                violations.push(violation);
                return;
            }
        }

        // If the dest buffer has known size and the copy fits, skip heuristic checks.
        // The concrete size comparison above is authoritative; heuristics like
        // is_hardcoded_large_size are only useful when buffer size is unknown.
        if self.is_size_within_known_buffer(dest_arg, size_arg, buffer_info, Some(size_vars)) {
            return;
        }

        // For memcpy/memmove, also check source buffer
        if (function_name == "memcpy" || function_name == "memmove") && args.len() >= 3 {
            let src_arg = &args[1];
            if self.check_memcpy_source_issues(
                dest_arg,
                src_arg,
                size_arg,
                resolved_size,
                node,
                source,
                function_name,
                buffer_info,
                size_vars,
                violations,
            ) {
                return;
            }
        }

        self.check_generic_size_heuristics(
            dest_arg,
            size_arg,
            resolved_size,
            node,
            function_name,
            source,
            violations,
        );
    }

    /// A `memcpy`/`memmove` that reads more bytes from its source than the
    /// source holds, for a source whose size in bytes its declaration gives
    /// ([`Self::source_size_in_bytes`]). The size is the number of bytes a
    /// constant size argument spells, else the upper bound value range
    /// analysis gives the size argument at the call, when something in the
    /// code set that bound: one that is no more than its type's or a library
    /// contract's limit proves nothing about this copy, and neither does the
    /// most the size's own type holds. A variable's initializer is not read
    /// on its own, since a later store replaces it. A copy too large for its
    /// destination as well is reported once, by the destination check that
    /// runs before this one.
    fn check_source_over_read(
        &self,
        node: &Node,
        source: &str,
        function_name: &str,
    ) -> Option<RuleViolation> {
        let args = node.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let arg_nodes: Vec<Node> = args.named_children(&mut cursor).collect();
        let (src_node, size_node) = (arg_nodes.get(1)?, arg_nodes.get(2)?);
        let src_bytes = self.source_size_in_bytes(src_node, node, source)?;
        let size_text = get_node_text(size_node, source);
        let over_read = |size: usize, what: String| {
            let start_point = node.start_position();
            Some(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::High,
                message: format!(
                    "Function '{}': {} exceeds source buffer '{}' size {}",
                    function_name,
                    what,
                    get_node_text(src_node, source).trim(),
                    src_bytes
                ),
                file_path: String::new(),
                line: start_point.row + 1,
                column: start_point.column + 1,
                suggestion: Some("Bound the size by the source buffer's size".to_string()),
                ..Default::default()
            })
            .filter(|_| size > src_bytes)
        };
        if let Some(bytes) = self.try_parse_size(size_text) {
            return over_read(bytes, format!("size {}", bytes));
        }
        let macros = self.file_macros(node, source);
        if let Some(bytes) = const_eval::try_evaluate_expr(size_node, source, &*macros) {
            let shown = if bytes == i64::MAX {
                // Saturated: the constant is wider than the evaluator holds.
                size_text.trim().to_string()
            } else {
                bytes.to_string()
            };
            let bytes = usize::try_from(bytes).ok()?;
            return over_read(bytes, format!("size {}", shown));
        }
        let ranges = vra_access::var_ranges_replay_at(
            &self.function_cfgs.borrow(),
            &self.vra_results.borrow(),
            size_node,
            source,
            &macros,
        )?;
        let range = const_eval::try_evaluate_range(size_node, source, &macros, &ranges)?;
        // The most an `unsigned int` holds on every target (C11 5.2.4.2.1):
        // a larger bound is a wider type's or a contract's limit, not one the
        // code put on the size. So is the most the size's own type holds.
        if range.max > i64::from(i16::MAX) * 2 + 1
            || range.max <= 0
            || self.type_maximum_reached(size_node, source, range.max)
        {
            return None;
        }
        // A test of the size against the source's own length, governing the
        // copy, bounds it where value range analysis may not read the test.
        if self
            .guarded_upper_bound(size_node, src_node, src_bytes, node, source, &macros)
            .is_some_and(|bound| bound <= src_bytes as i64 + 1)
        {
            return None;
        }
        let most = usize::try_from(range.max).ok()?;
        if range.min == range.max {
            return over_read(most, format!("size {}", most));
        }
        over_read(most, format!("size '{}', up to {},", size_text, most))
    }

    /// Whether `max` is the most the type of `size` holds, or the type of
    /// the operand a cast in it converts: a bound value range analysis takes
    /// from the type alone, not one the code set (`uint8_t n` is at most
    /// 255 whatever the caller passes).
    fn type_maximum_reached(&self, size: &Node, source: &str, max: i64) -> bool {
        let facts = self.settings.borrow().facts;
        let empty = HashMap::new();
        let empty_fields = HashMap::new();
        let env = TypeEnv::new(&empty, &empty_fields, &empty_fields, &empty, facts);
        let type_max = |node: &Node| -> Option<i128> {
            match expr_type::expr_type(node, source, &env)? {
                CType::Int { sign, rank } => {
                    let signed = match sign {
                        Sign::Signed => true,
                        Sign::Unsigned => false,
                        Sign::PlainChar => facts.char_signed().unwrap_or(true),
                    };
                    Some(facts.guaranteed_range(signed, rank).1)
                }
                CType::IntOfWidth {
                    sign,
                    min_bits,
                    max_bits,
                } => {
                    let bits = max_bits.unwrap_or(min_bits);
                    let value_bits = if matches!(sign, Sign::Signed) {
                        bits - 1
                    } else {
                        bits
                    };
                    Some((1i128 << value_bits) - 1)
                }
                _ => None,
            }
        };
        let mut node = *size;
        loop {
            if type_max(&node).is_some_and(|most| i128::from(max) >= most) {
                return true;
            }
            node = match node.kind() {
                "parenthesized_expression" => match node.named_child(0) {
                    Some(inner) => inner,
                    None => return false,
                },
                "cast_expression" => match node.child_by_field_name("value") {
                    Some(inner) => inner,
                    None => return false,
                },
                _ => return false,
            };
        }
    }

    /// The exclusive upper bound a condition governing `call` proves for the
    /// size `size` (a variable, possibly cast): `n <= 16` gives 17, as
    /// [`guard_dominance::condition_upper_bound`] reads it. The tightest
    /// one when several do,
    /// with `sizeof src` and a function-like macro of `src` whose body takes
    /// its `sizeof` read as the source's length `src_bytes`. A condition
    /// counts only when no write of the size lies between it and the call,
    /// or after the call in a loop that repeats the call but not the
    /// condition.
    fn guarded_upper_bound(
        &self,
        size: &Node,
        src: &Node,
        src_bytes: usize,
        call: &Node,
        source: &str,
        macros: &const_eval::MacroConstantMap,
    ) -> Option<i64> {
        let size = Self::strip_casts(size);
        if size.kind() != "identifier" {
            return None;
        }
        let var = guard_dominance::binds_as(&size, source);
        let names_source = guard_dominance::binds_as(src, source);
        let sizeof_macros = Self::sizeof_macros(call, source);
        let eval = |n: &Node| -> Option<i64> {
            let n = Self::strip_casts(n);
            let of_source = |operand: Option<Node>| {
                operand
                    .map(|o| Self::strip_casts(&o))
                    .is_some_and(|o| names_source(&o))
            };
            match n.kind() {
                "sizeof_expression" => {
                    let operand = n.child_by_field_name("value").or_else(|| n.named_child(0));
                    if of_source(operand) {
                        return i64::try_from(src_bytes).ok();
                    }
                }
                "call_expression" => {
                    let callee = n.child_by_field_name("function")?;
                    let args = n.child_by_field_name("arguments")?;
                    if args.named_child_count() == 1
                        && sizeof_macros.contains(get_node_text(&callee, source))
                        && of_source(args.named_child(0))
                    {
                        return i64::try_from(src_bytes).ok();
                    }
                }
                _ => {}
            }
            const_eval::try_evaluate_expr(&n, source, macros)
        };
        let function = find_containing_function(call)?;
        let writes = Self::write_offsets(&function, &var, source);
        guard_dominance::dominating_conditions_with_branches(call)
            .iter()
            .filter_map(|(cond, branch)| {
                let known_true = (*branch)?;
                let bound =
                    guard_dominance::condition_upper_bound(cond, &var, known_true, source, &eval)?;
                // A loop around the copy but not the condition carries a
                // write made after the copy back to it.
                let mut loops = Vec::new();
                let mut up = call.parent();
                while let Some(n) = up {
                    if matches!(
                        n.kind(),
                        "for_statement" | "while_statement" | "do_statement"
                    ) && n.start_byte() > cond.start_byte()
                    {
                        loops.push((n.start_byte(), n.end_byte()));
                    }
                    up = n.parent();
                }
                writes
                    .iter()
                    .all(|&at| {
                        (at < cond.start_byte() || at > call.start_byte())
                            && !loops.iter().any(|&(lo, hi)| lo <= at && at < hi)
                    })
                    .then_some(bound)
            })
            .min()
    }

    /// The names of the file's function-like macros whose body takes a
    /// `sizeof` (`ARRAY_SIZE(a)`): of a character array, its length.
    fn sizeof_macros(node: &Node, source: &str) -> std::collections::HashSet<String> {
        let mut names = std::collections::HashSet::new();
        let mut stack = vec![ast_utils::tree_root(node)];
        while let Some(current) = stack.pop() {
            if current.kind() == "preproc_function_def" {
                let body = current.child_by_field_name("value");
                if let (Some(name), Some(body)) = (current.child_by_field_name("name"), body) {
                    if get_node_text(&body, source).contains("sizeof") {
                        names.insert(get_node_text(&name, source).to_string());
                    }
                }
                continue;
            }
            stack.extend(current.named_child_nodes());
        }
        names
    }

    /// The byte offsets in `function` of each write of the variable `var`
    /// names: an assignment to it, an increment or decrement, or taking its
    /// address.
    fn write_offsets(function: &Node, var: &dyn Fn(&Node) -> bool, source: &str) -> Vec<usize> {
        let mut offsets = Vec::new();
        let mut stack = vec![*function];
        while let Some(current) = stack.pop() {
            if var(&current) {
                if let Some(parent) = current.parent() {
                    let writes = match parent.kind() {
                        "assignment_expression" => {
                            parent.child_by_field_name("left").map(|l| l.id()) == Some(current.id())
                        }
                        "update_expression" => true,
                        "pointer_expression" => parent
                            .child_by_field_name("operator")
                            .is_some_and(|op| get_node_text(&op, source) == "&"),
                        _ => false,
                    };
                    if writes {
                        offsets.push(current.start_byte());
                    }
                }
            }
            stack.extend(current.named_child_nodes());
        }
        offsets
    }

    /// The file's macro constants (with the builtin ones), collected once
    /// per file. A name defined differently in different arms is left out:
    /// the copy's size and the source's length may come from arms of one
    /// configuration, and no single value stands for every build.
    fn file_macros(&self, node: &Node, source: &str) -> Arc<const_eval::MacroConstantMap> {
        let mut cached = self.file_macros.borrow_mut();
        Arc::clone(cached.get_or_insert_with(|| {
            Arc::new(const_eval::cfg_prunable_constants(
                &ast_utils::tree_root(node),
                source,
                self.settings.borrow().facts,
            ))
        }))
    }

    /// The size in bytes of the buffer the source argument `src_node` names,
    /// read from the declaration the name resolves to (ADR-0006): an array
    /// of a `char` type with a constant length, or a pointer whose only
    /// store before `call` in its function, its initializer or one
    /// assignment, is an allocation of a constant number of bytes. A pointer
    /// stored to again, incremented, or whose address is taken has no size
    /// here, since the allocation may no longer be what it points to.
    fn source_size_in_bytes(&self, src_node: &Node, call: &Node, source: &str) -> Option<usize> {
        if src_node.kind() != "identifier" {
            return None;
        }
        let name = get_node_text(src_node, source);
        let (decl, declarator) = ast_utils::resolve_identifier_declarator(src_node, name, source)?;
        if decl.kind() != "declaration" {
            return None;
        }
        match declarator.kind() {
            "array_declarator" => {
                let inner = declarator.child_by_field_name("declarator")?;
                if inner.kind() != "identifier" || !self.has_char_elements(src_node, source) {
                    return None;
                }
                let macros = self.file_macros(call, source);
                let length_of = |declarator: &Node| {
                    let length = declarator.child_by_field_name("size")?;
                    let bytes = const_eval::try_evaluate_expr(&length, source, &*macros)?;
                    usize::try_from(bytes).ok().filter(|&b| b > 0)
                };
                let declared = length_of(&declarator)?;
                // A declaration in one arm of a conditional inclusion has
                // its alternatives in the others, and the copy is compiled
                // with each of them: the shortest is the one it may read
                // past (ADR-0010).
                let shortest = Self::alternative_array_declarators(&decl, call, name, source)
                    .iter()
                    .filter_map(length_of)
                    .fold(declared, usize::min);
                Some(shortest)
            }
            "pointer_declarator" => {
                let function = find_containing_function(call)?;
                let initializer = declarator
                    .parent()
                    .filter(|p| p.kind() == "init_declarator")
                    .and_then(|p| p.child_by_field_name("value"));
                let mut stores = Vec::new();
                if !self.collect_stores(&function, &decl, name, source, &mut stores) {
                    return None;
                }
                let allocation = match (initializer, stores.as_slice()) {
                    (Some(value), []) => value,
                    (None, [value]) => *value,
                    (Some(value), [stored]) if Self::is_null_constant(&value, source) => *stored,
                    _ => return None,
                };
                if allocation.start_byte() >= call.start_byte() {
                    return None;
                }
                self.allocation_bytes(&allocation, source)
            }
            _ => None,
        }
    }

    /// The array declarators of `name` in the other arms of the
    /// conditional inclusion (`#if`/`#ifdef` ... `#elif`/`#else`) that holds
    /// `decl` directly, in declarations with the same type specifier, when
    /// `call` follows that conditional rather than sitting in one of its
    /// arms.
    fn alternative_array_declarators<'a>(
        decl: &Node<'a>,
        call: &Node,
        name: &str,
        source: &str,
    ) -> Vec<Node<'a>> {
        const ARMS: &[&str] = &[
            "preproc_if",
            "preproc_ifdef",
            "preproc_elif",
            "preproc_else",
            "preproc_elifdef",
        ];
        let Some(mut top) = decl.parent().filter(|p| ARMS.contains(&p.kind())) else {
            return Vec::new();
        };
        while let Some(parent) = top.parent().filter(|p| ARMS.contains(&p.kind())) {
            top = parent;
        }
        // A copy inside the group is compiled only with its own arm's
        // declaration, the one it resolves to.
        if top.start_byte() <= call.start_byte() && call.end_byte() <= top.end_byte() {
            return Vec::new();
        }
        let specifier = |d: &Node| {
            d.child_by_field_name("type")
                .map(|t| get_node_text(&t, source).to_string())
        };
        let wanted = specifier(decl);
        let mut found = Vec::new();
        let mut arms = vec![top];
        while let Some(arm) = arms.pop() {
            for child in arm.named_child_nodes() {
                if ARMS.contains(&child.kind()) {
                    arms.push(child);
                    continue;
                }
                if child.kind() != "declaration"
                    || child.id() == decl.id()
                    || specifier(&child) != wanted
                {
                    continue;
                }
                if let Some(declarator) =
                    ast_utils::declaration_declarator_for(&child, name, source)
                {
                    if declarator.kind() == "array_declarator"
                        && declarator
                            .child_by_field_name("declarator")
                            .is_some_and(|d| d.kind() == "identifier")
                    {
                        found.push(declarator);
                    }
                }
            }
        }
        found
    }

    /// Whether `src_node` is an array of a `char` type, so its declared
    /// length is its size in bytes.
    fn has_char_elements(&self, src_node: &Node, source: &str) -> bool {
        let empty = HashMap::new();
        let empty_fields = HashMap::new();
        let env = TypeEnv::new(
            &empty,
            &empty_fields,
            &empty_fields,
            &empty,
            self.settings.borrow().facts,
        );
        matches!(
            expr_type::expr_type(src_node, source, &env),
            Some(CType::Array(Some(element)))
                if matches!(*element, CType::Int { rank: Rank::Char, .. })
        )
    }

    /// The values stored to `name`, as declared by `decl`, within `scope`,
    /// pushed onto `stores`; `false` when it is written in a way that does
    /// not leave a value to read (`++`, a compound assignment) or its
    /// address is taken.
    fn collect_stores<'a>(
        &self,
        scope: &Node<'a>,
        decl: &Node<'a>,
        name: &str,
        source: &str,
        stores: &mut Vec<Node<'a>>,
    ) -> bool {
        let mut cursor = scope.walk();
        let mut stack = vec![*scope];
        while let Some(current) = stack.pop() {
            if current.kind() == "identifier"
                && get_node_text(&current, source) == name
                && ast_utils::resolve_identifier_declarator(&current, name, source)
                    .is_some_and(|(d, _)| d.id() == decl.id())
            {
                let Some(parent) = current.parent() else {
                    continue;
                };
                match parent.kind() {
                    "assignment_expression"
                        if parent.child_by_field_name("left").map(|l| l.id())
                            == Some(current.id()) =>
                    {
                        let plain = parent
                            .child_by_field_name("operator")
                            .is_some_and(|op| get_node_text(&op, source) == "=");
                        match parent.child_by_field_name("right") {
                            Some(right) if plain => stores.push(right),
                            _ => return false,
                        }
                    }
                    "update_expression" => return false,
                    "pointer_expression"
                        if parent
                            .child_by_field_name("operator")
                            .is_some_and(|op| get_node_text(&op, source) == "&") =>
                    {
                        return false
                    }
                    _ => {}
                }
            }
            stack.extend(current.named_children(&mut cursor));
        }
        true
    }

    /// Whether `value` is a null pointer constant: `0` or `NULL`, possibly
    /// cast or parenthesized.
    fn is_null_constant(value: &Node, source: &str) -> bool {
        let value = Self::strip_casts(value);
        matches!(get_node_text(&value, source).trim(), "0" | "NULL")
    }

    /// `value` without enclosing parentheses and casts.
    fn strip_casts<'a>(value: &Node<'a>) -> Node<'a> {
        let mut value = *value;
        loop {
            value = match value.kind() {
                "parenthesized_expression" => match value.named_child(0) {
                    Some(inner) => inner,
                    None => return value,
                },
                "cast_expression" => match value.child_by_field_name("value") {
                    Some(inner) => inner,
                    None => return value,
                },
                _ => return value,
            };
        }
    }

    /// The bytes `value` allocates, when it is a call to `malloc`, `alloca`
    /// or `aligned_alloc` with a constant size.
    fn allocation_bytes(&self, value: &Node, source: &str) -> Option<usize> {
        let call = Self::strip_casts(value);
        if call.kind() != "call_expression" {
            return None;
        }
        let callee = get_node_text(&call.child_by_field_name("function")?, source);
        let args = call.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let arg_nodes: Vec<Node> = args.named_children(&mut cursor).collect();
        let size = match (callee, arg_nodes.as_slice()) {
            ("malloc" | "alloca" | "_alloca" | "ALLOCA", [size]) => size,
            ("aligned_alloc", [_, size]) => size,
            _ => return None,
        };
        if let Some(bytes) = buffer_size::calculate_alloc_bytes(get_node_text(size, source)) {
            return Some(bytes).filter(|&b| b > 0);
        }
        let macros = self.file_macros(&call, source);
        let bytes = const_eval::try_evaluate_expr(size, source, &*macros)?;
        usize::try_from(bytes).ok().filter(|&b| b > 0)
    }

    /// `memcpy`/`memmove`-specific source-buffer checks. Returns `true` if a
    /// violation was pushed (caller should stop further checks).
    #[allow(clippy::too_many_arguments)]
    fn check_memcpy_source_issues(
        &self,
        dest_arg: &str,
        src_arg: &str,
        size_arg: &str,
        resolved_size: &str,
        node: &Node,
        source: &str,
        function_name: &str,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
        violations: &mut Vec<RuleViolation>,
    ) -> bool {
        if let Some(violation) = self.check_size_exceeds_buffer(
            src_arg,
            size_arg,
            node,
            function_name,
            buffer_info,
            size_vars,
        ) {
            violations.push(violation);
            return true;
        }
        if self.check_sizeof_src_exceeds_dest(
            dest_arg,
            src_arg,
            size_arg,
            node,
            function_name,
            buffer_info,
            violations,
        ) {
            return true;
        }
        if self.check_strlen_src_exceeds_dest(
            dest_arg,
            src_arg,
            resolved_size,
            node,
            function_name,
            source,
            buffer_info,
            violations,
        ) {
            return true;
        }
        self.check_sizeof_dest_short_string_source(
            dest_arg,
            src_arg,
            resolved_size,
            node,
            function_name,
            source,
            violations,
        )
    }

    /// `memcpy(dest, src, sizeof(src))` when `dest` is a known-smaller buffer.
    #[allow(clippy::too_many_arguments)]
    fn check_sizeof_src_exceeds_dest(
        &self,
        dest_arg: &str,
        src_arg: &str,
        size_arg: &str,
        node: &Node,
        function_name: &str,
        buffer_info: &HashMap<String, BufferInfo>,
        violations: &mut Vec<RuleViolation>,
    ) -> bool {
        if !size_arg.contains("sizeof(") {
            return false;
        }
        // Extract the variable from sizeof(var)
        let Some(sizeof_var) = self.extract_sizeof_var(size_arg) else {
            return false;
        };
        // If sizeof references source but dest is known to be smaller
        if sizeof_var != src_arg.trim() {
            return false;
        }
        let Some(dest_info) = buffer_info.get(dest_arg.trim()) else {
            return false;
        };
        let Some(src_info) = buffer_info.get(src_arg.trim()) else {
            return false;
        };
        let (Some(dest_size), Some(src_size)) = (dest_info.size, src_info.size) else {
            return false;
        };
        if src_size <= dest_size {
            return false;
        }
        let start_point = node.start_position();
        violations.push(RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::High,
            message: format!(
                "Function '{}': sizeof({}) ({} bytes) exceeds destination buffer size ({} bytes)",
                function_name, sizeof_var, src_size, dest_size
            ),
            file_path: String::new(),
            line: start_point.row + 1,
            column: start_point.column + 1,
            suggestion: Some(
                "Use sizeof(dest) or minimum of source and destination sizes".to_string(),
            ),
            ..Default::default()
        });
        true
    }

    /// `strlen(src)*sizeof(T)` where the source buffer's content is larger
    /// than the destination buffer. Recovers TPs from the blanket
    /// strlen*sizeof exemption in `is_dangerous_size_calculation`.
    #[allow(clippy::too_many_arguments)]
    fn check_strlen_src_exceeds_dest(
        &self,
        dest_arg: &str,
        src_arg: &str,
        resolved_size: &str,
        node: &Node,
        function_name: &str,
        source: &str,
        buffer_info: &HashMap<String, BufferInfo>,
        violations: &mut Vec<RuleViolation>,
    ) -> bool {
        let Some(strlen_arg) = self.extract_strlen_from_sizeof_expr(resolved_size) else {
            return false;
        };
        let strlen_arg = strlen_arg.trim();
        if strlen_arg != src_arg.trim() {
            return false;
        }
        let effective_src_size = self
            .find_content_size_in_function(node, strlen_arg, source)
            .or_else(|| buffer_info.get(strlen_arg).and_then(|info| info.size));
        let Some(src_size) = effective_src_size else {
            return false;
        };
        let Some(dest_info) = buffer_info.get(dest_arg.trim()) else {
            return false;
        };
        let Some(dest_size) = dest_info.size else {
            return false;
        };
        if src_size <= dest_size {
            return false;
        }
        let start_point = node.start_position();
        violations.push(RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::High,
            message: format!(
                "Function '{}': string length of '{}' (buffer size {}) may exceed destination '{}' size {}",
                function_name, strlen_arg, src_size, dest_arg.trim(), dest_size
            ),
            file_path: String::new(),
            line: start_point.row + 1,
            column: start_point.column + 1,
            suggestion: Some(format!("Use sizeof({}) as the size limit", dest_arg.trim())),
            ..Default::default()
        });
        true
    }

    /// `sizeof(dest)` used as the copy size when the source is a (shorter)
    /// string literal. Catches patterns like `sizeof(p)` used to copy from
    /// `"Too short"`, but not when a ternary/min check already guards it
    /// (`sizeof(p) < strlen(q) + 1 ? sizeof(p) : strlen(q) + 1`).
    fn check_sizeof_dest_short_string_source(
        &self,
        dest_arg: &str,
        src_arg: &str,
        resolved_size: &str,
        node: &Node,
        function_name: &str,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) -> bool {
        // If sizeof references destination and source is a string literal
        let Some(sizeof_var) = self.extract_sizeof_var(resolved_size) else {
            return false;
        };
        if sizeof_var != dest_arg.trim() {
            return false;
        }
        // Skip if there's already a size validation, e.g. a ternary pattern
        // like "sizeof(p) < strlen(q)"
        if resolved_size.contains("strlen(")
            || resolved_size.contains('?')
            || resolved_size.contains('<')
        {
            return false;
        }
        // Check if source is a string literal or assigned from one
        if !self.is_short_string_source(src_arg, dest_arg, node, source) {
            return false;
        }
        let start_point = node.start_position();
        violations.push(RuleViolation {
            rule_id: self.rule_id().to_string(),
            severity: Severity::High,
            message: format!(
                "Function '{}': sizeof({}) may read past end of source buffer",
                function_name, sizeof_var
            ),
            file_path: String::new(),
            line: start_point.row + 1,
            column: start_point.column + 1,
            suggestion: Some("Use minimum of sizeof(dest) and source size".to_string()),
            ..Default::default()
        });
        true
    }

    /// Generic size-argument heuristics that apply to any size-taking
    /// function once buffer-specific checks have been exhausted: hardcoded
    /// large sizes, user-controlled sizes (Heartbleed-like), and dangerous
    /// type-size-mismatch calculations.
    #[allow(clippy::too_many_arguments)]
    fn check_generic_size_heuristics(
        &self,
        dest_arg: &str,
        size_arg: &str,
        resolved_size: &str,
        node: &Node,
        function_name: &str,
        source: &str,
        violations: &mut Vec<RuleViolation>,
    ) {
        // Check for hardcoded sizes
        if self.is_hardcoded_large_size(size_arg) {
            let start_point = node.start_position();
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::High,
                message: format!(
                    "Function '{}' called with hardcoded size {} that may exceed buffer bounds",
                    function_name, size_arg
                ),
                file_path: String::new(),
                line: start_point.row + 1,
                column: start_point.column + 1,
                suggestion: Some("Use sizeof(buffer) or a validated size".to_string()),
                ..Default::default()
            });
            return;
        }

        // Check for user-controlled sizes (Heartbleed-like vulnerability)
        if self.is_potentially_user_controlled_in_source(size_arg, node, source, dest_arg) {
            let start_point = node.start_position();
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::High,
                message: format!(
                    "Function '{}' called with potentially unvalidated size parameter '{}'",
                    function_name, size_arg
                ),
                file_path: String::new(),
                line: start_point.row + 1,
                column: start_point.column + 1,
                suggestion: Some(
                    "Validate size parameter against actual buffer size before use".to_string(),
                ),
                ..Default::default()
            });
            return;
        }

        // Check for type size mismatches (sizeof(int) for long array)
        // Use resolved size to catch patterns like: const size_t n = sizeof(int) * ARR_SIZE; memset(p, 0, n);
        if self.is_dangerous_size_calculation(resolved_size) {
            let start_point = node.start_position();
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                severity: Severity::High,
                message: format!(
                    "Function '{}' called with potentially invalid size calculation",
                    function_name
                ),
                file_path: String::new(),
                line: start_point.row + 1,
                column: start_point.column + 1,
                suggestion: Some("Ensure size argument does not exceed buffer bounds".to_string()),
                ..Default::default()
            });
        }
    }

    /// Check for overflow when destination is an offset pointer
    /// e.g., char *dest_ptr = buffer + 15; memcpy(dest_ptr, src, sizeof(src));
    fn check_pointer_offset_overflow(
        &self,
        args: &[String],
        node: &Node,
        function_name: &str,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
        pointer_offsets: &HashMap<String, PointerOffsetInfo>,
    ) -> Option<RuleViolation> {
        let dest_arg = args[0].trim();
        let size_arg = args[2].trim();

        // Check if destination is an offset pointer
        if let Some(offset_info) = pointer_offsets.get(dest_arg) {
            // Get the base buffer size
            if let Some(base_info) = buffer_info.get(&offset_info.base_buffer) {
                if let Some(base_size) = base_info.size {
                    // Calculate remaining space after offset
                    if let Some(offset_val) = offset_info.offset {
                        if offset_val < 0 {
                            // Negative offset — pointer is before buffer start
                            let start_point = node.start_position();
                            return Some(RuleViolation {
                                rule_id: self.rule_id().to_string(),
                                severity: Severity::High,
                                message: format!(
                                    "Function '{}': destination '{}' points {} bytes before '{}' buffer start",
                                    function_name, dest_arg, -offset_val, offset_info.base_buffer
                                ),
                                file_path: String::new(),
                                line: start_point.row + 1,
                                column: start_point.column + 1,
                                suggestion: Some("Do not form pointers before the start of allocated memory".to_string()),
                                ..Default::default()
                            });
                        }
                        let remaining = base_size.saturating_sub(offset_val as usize);

                        // Resolve the size argument
                        let size_arg_owned = size_arg.to_string();
                        let resolved_size = size_vars.get(size_arg).unwrap_or(&size_arg_owned);

                        // Try to determine copy size
                        let copy_size =
                            if let Some(sizeof_var) = self.extract_sizeof_var(resolved_size) {
                                // sizeof(some_var) - look up that var's size
                                if let Some(var_info) = buffer_info.get(&sizeof_var) {
                                    var_info.size
                                } else {
                                    self.try_parse_size(resolved_size)
                                }
                            } else {
                                self.try_parse_size(resolved_size)
                            };

                        if let Some(copy_val) = copy_size {
                            if copy_val > remaining {
                                let start_point = node.start_position();
                                return Some(RuleViolation {
                                    rule_id: self.rule_id().to_string(),
                                    severity: Severity::High,
                                    message: format!(
                                        "Function '{}': copying {} bytes to '{}' (offset {} from '{}') exceeds remaining buffer space of {} bytes",
                                        function_name, copy_val, dest_arg, offset_val, offset_info.base_buffer, remaining
                                    ),
                                    file_path: String::new(),
                                    line: start_point.row + 1,
                                    column: start_point.column + 1,
                                    suggestion: Some(format!(
                                        "Reduce copy size to at most {} bytes or increase buffer size",
                                        remaining
                                    )),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Check if source argument has a negative pointer offset (reading before buffer start)
    fn check_source_pointer_offset(
        &self,
        args: &[String],
        src_index: usize,
        node: &Node,
        function_name: &str,
        pointer_offsets: &HashMap<String, PointerOffsetInfo>,
    ) -> Option<RuleViolation> {
        if args.len() <= src_index {
            return None;
        }
        let src_arg = args[src_index].trim();

        if let Some(offset_info) = pointer_offsets.get(src_arg) {
            if let Some(offset_val) = offset_info.offset {
                if offset_val < 0 {
                    let start_point = node.start_position();
                    return Some(RuleViolation {
                        rule_id: self.rule_id().to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Function '{}': source '{}' points {} bytes before '{}' buffer start (buffer underread)",
                            function_name, src_arg, -offset_val, offset_info.base_buffer
                        ),
                        file_path: String::new(),
                        line: start_point.row + 1,
                        column: start_point.column + 1,
                        suggestion: Some(
                            "Do not form pointers before the start of allocated memory"
                                .to_string(),
                        ),
                        ..Default::default()
                    });
                }
            }
        }
        None
    }

    /// Check if size exceeds known buffer size
    fn check_size_exceeds_buffer(
        &self,
        buf_arg: &str,
        size_arg: &str,
        node: &Node,
        function_name: &str,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: &HashMap<String, String>,
    ) -> Option<RuleViolation> {
        let buf_name = buf_arg.trim();

        // Try to get buffer info
        if let Some(buf_info) = buffer_info.get(buf_name) {
            if let Some(buf_size) = buf_info.size {
                // Try to resolve size_arg
                let size_arg_owned = size_arg.to_string();
                let resolved_size = size_vars.get(size_arg.trim()).unwrap_or(&size_arg_owned);

                // Try to parse size as a number.
                // For N*sizeof(T) expressions (byte counts for typed arrays), normalize
                // by dividing out the element size to get an element count for comparison.
                // BufferInfo.size stores element counts, not byte sizes.
                if let Some(size_val) = self.try_parse_size(resolved_size) {
                    let cmp_val = if let Some(elem_count) =
                        self.extract_elem_count_from_byte_expr(resolved_size)
                    {
                        elem_count
                    } else {
                        size_val
                    };
                    if cmp_val > buf_size {
                        let start_point = node.start_position();
                        return Some(RuleViolation {
                            rule_id: self.rule_id().to_string(),
                            severity: Severity::High,
                            message: format!(
                                "Function '{}': size {} exceeds buffer '{}' size {}",
                                function_name, size_val, buf_name, buf_size
                            ),
                            file_path: String::new(),
                            line: start_point.row + 1,
                            column: start_point.column + 1,
                            suggestion: Some("Use sizeof(buffer) or correct size".to_string()),
                            ..Default::default()
                        });
                    }
                }

                // Check if size_arg is sizeof(something_different)
                if let Some(sizeof_var) = self.extract_sizeof_var(size_arg) {
                    if sizeof_var != buf_name {
                        // sizeof() of a different variable - check if it's larger
                        if let Some(other_info) = buffer_info.get(&sizeof_var) {
                            if let Some(other_size) = other_info.size {
                                if other_size > buf_size {
                                    let start_point = node.start_position();
                                    return Some(RuleViolation {
                                        rule_id: self.rule_id().to_string(),
                                        severity: Severity::High,
                                        message: format!(
                                            "Function '{}': sizeof({}) ({} bytes) may exceed buffer '{}' size ({} bytes)",
                                            function_name, sizeof_var, other_size, buf_name, buf_size
                                        ),
                                        file_path: String::new(),
                                        line: start_point.row + 1,
                                        column: start_point.column + 1,
                                        suggestion: Some(format!("Use sizeof({}) instead", buf_name)),
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Check if a size value might be user-controlled (Heartbleed-like)
    /// This is conservative but catches obvious patterns
    fn is_potentially_user_controlled_in_source(
        &self,
        size_arg: &str,
        node: &Node,
        source: &str,
        dest_arg: &str,
    ) -> bool {
        let size_arg = size_arg.trim();

        // An earlier fix: this check never looked at the destination buffer, so it
        // fired on the entire population of (buffer, length) parameter pairs
        // regardless of whether the destination actually has room. When
        // `dest_arg` resolves — through `X->field...` / `&X[...]` — to a
        // variable that is itself allocated or grown, in the SAME function,
        // by a call whose own size expression mentions `size_arg`, the copy
        // provably fits and this is not a Heartbleed-style unvalidated size.
        if self.dest_sized_by_allocation_mentioning(dest_arg, size_arg, node, source) {
            return false;
        }

        // Scope the signature text search below to the enclosing function.
        // `source` is the whole file, and is_unvalidated_function_parameter was
        // reading it as though it were the containing function: it takes
        // `source.find('{')` as "the end of the function signature", which on
        // whole-file input is the FIRST function's opening brace in the file
        // regardless of which function the call site is in. Same scoping
        // is_short_string_source already applies a few dozen lines below, for
        // the same reason. The guard test does NOT want this slice -- see
        // has_size_validation.
        let scoped_source = find_containing_function(node)
            .map(|f| &source[f.start_byte()..f.end_byte()])
            .unwrap_or(source);

        // Check if it's a simple variable (not sizeof, not a calculation)
        if !size_arg.contains("sizeof(")
            && !size_arg.contains('+')
            && !size_arg.contains('-')
            && !size_arg.contains('*')
            && !size_arg.contains('/')
        {
            // Flag obvious patterns that indicate user/external input
            let suspicious_names = [
                "payload",      // classic Heartbleed pattern
                "user_size",    // explicit user-controlled
                "input_size",   // external input
                "client_size",  // network input
                "request_size", // network input
            ];

            // Check for exact match with suspicious names
            for name in &suspicious_names {
                if size_arg == *name {
                    // Check if there's validation in the source
                    if self.has_size_validation(size_arg, node, source) {
                        return false;
                    }
                    return true;
                }
            }

            // Check if size_arg is a function parameter that's used directly
            // Pattern: void func(..., type size_arg) { ... memcpy(..., size_arg); }
            if self.is_unvalidated_function_parameter(size_arg, node, scoped_source, source) {
                return true;
            }
        }

        false
    }

    /// An earlier fix: does `dest_arg` resolve — through a member-access or
    /// array-index shape like `X->field`, `X.field` or `&X[0]` — to a base
    /// variable `X` that is allocated or grown, in the same function, by a
    /// call whose own argument text mentions `size_arg`?
    ///
    /// Worked example (curl `lib/altsvc.c`):
    /// ```c
    /// as = curlx_calloc(1, sizeof(struct altsvc) + (hlen + 1) + (dlen + 1));
    /// as->src.host = (char *)as + sizeof(struct altsvc);
    /// memcpy(as->src.host, srchost, hlen);
    /// ```
    /// `dest_arg` is `as->src.host`, `size_arg` is `hlen`. The base `as` is
    /// sized by a call whose argument text contains `hlen`, so the `hlen`-byte
    /// copy into `as->src.host` provably fits — `hlen` is not "unvalidated"
    /// here, it IS the validation.
    ///
    /// Deliberately name-shape permissive on the callee (not just
    /// `malloc`/`calloc`/`realloc`): real code routes allocation through
    /// project wrappers (`curlx_calloc` above) and through explicit
    /// capacity-growing calls (`realloc`-shaped or `*grow*`/`*resize*`/
    /// `*expand*`-named). A false match here still requires `size_arg` to
    /// appear, as a whole word, in that specific call's own argument text —
    /// an unrelated call assigning to the same base name would not.
    fn dest_sized_by_allocation_mentioning(
        &self,
        dest_arg: &str,
        size_arg: &str,
        node: &Node,
        source: &str,
    ) -> bool {
        let dest = dest_arg
            .trim()
            .trim_start_matches('&')
            .trim_start_matches('*')
            .trim();

        // This class is specifically about a destination reached through a
        // struct field or array index — a bare destination variable is
        // already resolved (or not) via `buffer_info`/`size_vars` upstream.
        if !dest.contains("->") && !dest.contains('.') && !dest.contains('[') {
            return false;
        }

        let base = dest
            .split(['.', '['])
            .next()
            .unwrap_or(dest)
            .split("->")
            .next()
            .unwrap_or(dest)
            .trim();
        if !base
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
        {
            return false;
        }

        let Some((fn_start, fn_end)) = buffer_size::enclosing_function_lines(node) else {
            return false;
        };
        let lines: Vec<&str> = source.lines().collect();
        if lines.is_empty() {
            return false;
        }
        let end = fn_end.min(lines.len() - 1);
        if fn_start > end {
            return false;
        }

        let Ok(assign_re) = regex::Regex::new(&format!(
            r"\b{}\s*=\s*(?:\([^)]*\)\s*)?(\w+)\s*\(([^;]*)\)",
            regex::escape(base)
        )) else {
            return false;
        };
        let Ok(id_re) = regex::Regex::new(&format!(r"\b{}\b", regex::escape(size_arg))) else {
            return false;
        };

        for line in &lines[fn_start..=end] {
            let Some(caps) = assign_re.captures(line) else {
                continue;
            };
            let callee = caps[1].to_lowercase();
            let looks_like_alloc_or_grow = call_roles::is_allocator_call(&caps[1])
                || callee.contains("alloc")
                || callee.contains("grow")
                || callee.contains("resize")
                || callee.contains("expand");
            if looks_like_alloc_or_grow && id_re.is_match(&caps[2]) {
                return true;
            }
        }
        false
    }

    /// True when `buf_arg`'s underlying variable is declared with a struct
    /// type in the function containing `node`.
    ///
    /// Replaces the two weaker tests this used to be:
    ///
    /// - `buf_arg.contains("struct")` read the argument's *name*, not its
    ///   type, so a `char *structured_buf` counted as struct-based.
    /// - `source.contains("struct obj")` was a whole-file literal search for
    ///   one test fixture's type name. It matched nothing at all in Juliet,
    ///   and in the real-world corpus matched only unrelated substrings --
    ///   `struct object##_T` in a Vulkan macro and `struct objc_super` in the
    ///   Obj-C runtime, both in vendored raylib headers -- so it could only
    ///   ever manufacture false positives.
    ///
    /// Resolving the declared type via the shared
    /// `overflow_helpers::collect_variable_types` map keeps the real defect
    /// the fixture encodes (a hardcoded byte count for a struct whose padding
    /// may differ) while dropping both text heuristics.
    ///
    /// A typedef'd struct (`mystruct_t buf;`) resolves to its type_identifier
    /// and reads as non-struct: a deliberate miss rather than a guess, since
    /// nothing here resolves typedefs.
    fn buffer_is_struct_typed(buf_arg: &str, node: &Node, source: &str) -> bool {
        let Some(func) = find_containing_function(node) else {
            return false;
        };
        // Reduce `&objs` / `objs[0]` / `objs` to the bare variable name.
        let Some(name) = buf_arg
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .find(|t| !t.is_empty())
        else {
            return false;
        };
        overflow_helpers::collect_variable_types(&func, source)
            .get(name)
            .is_some_and(|declared_type| declared_type.contains("struct"))
    }

    /// Check if there's validation for a size parameter.
    ///
    /// Structural, not textual: does a comparison on `size_arg`
    /// dominate the copy site? The seven `format!("if ({} <", ...)` substrings
    /// this replaced mistook one canonical spelling for the concept, so they
    /// missed every guard written even slightly differently. The purest case
    /// is sqlite `sessionVarintGetSafe`'s `if( nBuf<5 ){ memcpy(aCopy, aBuf,
    /// nBuf); ... }` -- literally the `if (N <` the pattern set searched for,
    /// missed on the absent spaces alone.
    ///
    /// `source` is the WHOLE file here, and deliberately not the
    /// function-scoped slice the substring search needed: `node`'s byte
    /// offsets index into the whole file, and dominance walks up from the site
    /// and stops at the enclosing `function_definition`, so scoping that used
    /// to be bolted on by the caller is now inherent.
    ///
    /// `ComparisonKind::Any` because this is a SIZE question, where
    /// `nBuf == 5` pins `nBuf` as well as `nBuf < 6` does. (API00-C passes the
    /// narrow kind for its overflow question -- see `ComparisonKind`'s doc
    /// comment for why the two differ.)
    fn has_size_validation(&self, size_arg: &str, node: &Node, source: &str) -> bool {
        guard_dominance::has_dominating_comparison(
            size_arg,
            node,
            source,
            guard_dominance::ComparisonKind::Any,
        ) || self.checked_size_bound(size_arg, node, source)
            || (self.settings.borrow().flag("assert_is_guard")
                && Self::asserted_size_bound(size_arg, node, source))
    }

    /// True when a check macro no configuration compiles out, preceding
    /// `site` in one of its ancestor blocks, tests `size_arg`
    /// (`check_macros::abort_checked_argument`).
    ///
    /// `guard_dominance` does not look at statements like these at all, so
    /// ARR38-C asks here. An `NDEBUG`-strippable `assert(len <= sizeof(buf))`
    /// does not count, whatever the macro is called (`assert`, curl's
    /// `DEBUGASSERT`, hostap's `WPA_ASSERT`): in the release configuration it
    /// is gone and the copy is unchecked (ADR-0010 D5). One that aborts in
    /// every configuration, such as valkey's `serverAssert`, is a check like
    /// any other.
    ///
    /// Only preceding statements are scanned: a check macro is a statement, so
    /// it never encloses the copy site the way an `if` does. An enclosing
    /// preprocessor arm counts as a block, because the check and the copy are
    /// then compiled together.
    fn checked_size_bound(&self, size_arg: &str, site: &Node, source: &str) -> bool {
        const BLOCK_LIKE_KINDS: &[&str] = &[
            "compound_statement",
            "preproc_if",
            "preproc_ifdef",
            "preproc_else",
            "preproc_elif",
        ];

        let checks = Arc::clone(
            self.abort_check_macros
                .borrow()
                .get(&self.settings.borrow()),
        );
        if checks.is_empty() {
            return false;
        }
        let mut current = *site;
        while let Some(parent) = current.parent() {
            if BLOCK_LIKE_KINDS.contains(&parent.kind()) {
                let mut cursor = parent.walk();
                let preceding = parent
                    .named_children(&mut cursor)
                    .take_while(|stmt| stmt.start_byte() < current.start_byte());
                for stmt in preceding {
                    let tests_size = check_macros::abort_checked_argument(&stmt, source, &checks)
                        .is_some_and(|cond| {
                            guard_dominance::condition_compares_var(
                                &cond,
                                size_arg,
                                source,
                                guard_dominance::ComparisonKind::Any,
                            )
                        });
                    if tests_size {
                        return true;
                    }
                }
            }
            if parent.kind() == "function_definition" {
                break;
            }
            current = parent;
        }
        false
    }

    /// True when an `assert`-shaped call preceding `site` in one of its
    /// ancestor blocks tests `size_arg`. Credited only under the default
    /// policy (`assert_is_guard`): `NDEBUG` strips such an assert, and the
    /// strict policy reads the release configuration, where the copy is
    /// unchecked (ADR-0010 D5).
    ///
    /// `guard_dominance` excludes asserts deliberately, and ARR38-C opts back
    /// in here so the choice stays visible at the call site. The question
    /// differs: for API00-C's *overflow* question, an earlier fix found crediting an
    /// assert hid real defects that ship the moment `NDEBUG` is set, whereas
    /// an `assert(len <= sizeof(buf))` before a copy is the author writing
    /// down the capacity contract this rule is asking about -- an earlier fix's
    /// adjudication found six such rows, every one a false positive.
    ///
    /// Only preceding statements are scanned: an assert is a statement, so it
    /// never encloses the copy site the way an `if` does. Preprocessor
    /// wrappers count as blocks for the same reason `guard_dominance` treats
    /// them so -- aurora-lint does not preprocess, and `assert()` under an explicit
    /// `#ifndef NDEBUG` is a common enough spelling that ignoring it would
    /// leave the gap this task is about.
    fn asserted_size_bound(size_arg: &str, site: &Node, source: &str) -> bool {
        const BLOCK_LIKE_KINDS: &[&str] = &[
            "compound_statement",
            "preproc_if",
            "preproc_ifdef",
            "preproc_else",
            "preproc_elif",
        ];

        let mut current = *site;
        while let Some(parent) = current.parent() {
            if BLOCK_LIKE_KINDS.contains(&parent.kind()) {
                let mut cursor = parent.walk();
                let preceding = parent
                    .named_children(&mut cursor)
                    .take_while(|stmt| stmt.start_byte() < current.start_byte());
                for stmt in preceding {
                    if Self::asserts_bound_on(&stmt, size_arg, source) {
                        return true;
                    }
                }
            }
            if parent.kind() == "function_definition" {
                break;
            }
            current = parent;
        }
        false
    }

    /// Whether `stmt` -- or, when it is a preprocessor wrapper, any statement
    /// inside it -- is an assert testing `size_arg`.
    fn asserts_bound_on(stmt: &Node, size_arg: &str, source: &str) -> bool {
        if stmt.kind().starts_with("preproc_") {
            let mut cursor = stmt.walk();
            let mut inner = stmt.named_children(&mut cursor);
            return inner.any(|s| Self::asserts_bound_on(&s, size_arg, source));
        }
        Self::assert_condition(stmt, source).is_some_and(|cond| {
            guard_dominance::condition_compares_var(
                &cond,
                size_arg,
                source,
                guard_dominance::ComparisonKind::Any,
            )
        })
    }

    /// The asserted condition of `stmt`, when `stmt` is an `assert`-shaped
    /// call statement.
    ///
    /// Name-shape matched rather than a fixed list, because every project
    /// spells it its own way (`assert`, curl's `DEBUGASSERT`, hostap's
    /// `WPA_ASSERT`). A call that merely contains "assert" and compares the
    /// size variable is still an author asserting something about that size,
    /// so the generous match errs in the FP-reducing direction on purpose.
    fn assert_condition<'a>(stmt: &Node<'a>, source: &str) -> Option<Node<'a>> {
        let call = if stmt.kind() == "expression_statement" {
            stmt.named_child(0)?
        } else {
            *stmt
        };
        if call.kind() != "call_expression" {
            return None;
        }
        let name = get_node_text(&call.child_by_field_name("function")?, source);
        if !name.to_ascii_lowercase().contains("assert") {
            return None;
        }
        call.child_by_field_name("arguments")?.named_child(0)
    }

    /// Check if a variable is a function parameter used without validation.
    ///
    /// `scoped_source` must already be scoped to the containing function: the
    /// signature lookup below takes the first `{` in it as the end of the
    /// parameter list, which is only that function's opening brace when the
    /// slice is that one function. Callers scope via
    /// `find_containing_function`. `source` is the whole file, for the AST
    /// guard test -- see `has_size_validation`.
    fn is_unvalidated_function_parameter(
        &self,
        size_arg: &str,
        node: &Node,
        scoped_source: &str,
        source: &str,
    ) -> bool {
        // Look for function parameter patterns
        // Pattern: type func(..., unsigned int user_size) or similar
        // Use word boundaries to avoid partial matches (e.g., "n" matching "nchars")
        let param_patterns = [
            format!("int {} ", size_arg), // "int n " - with trailing space
            format!("int {})", size_arg), // "int n)" - at end of params
            format!("int {},", size_arg), // "int n," - followed by comma
            format!("size_t {} ", size_arg),
            format!("size_t {})", size_arg),
            format!("size_t {},", size_arg),
            format!("unsigned {} ", size_arg),
            format!("unsigned {})", size_arg),
            format!("unsigned {},", size_arg),
            format!("uint32_t {} ", size_arg),
            format!("uint32_t {})", size_arg),
            format!("uint32_t {},", size_arg),
        ];

        // First check if size_arg IS directly a parameter
        let mut is_direct_param = false;
        for pattern in &param_patterns {
            // Check if it appears in a function signature (before first {)
            if let Some(brace_pos) = scoped_source.find('{') {
                let header = &scoped_source[..brace_pos];
                if header.contains(pattern.as_str()) && header.contains('(') {
                    is_direct_param = true;
                    break;
                }
            }
        }

        // If size_arg is not directly a parameter, check if it's assigned from one
        // But if it's assigned directly (n = nchars) where nchars is the param AND
        // nchars is also used for allocation (malloc(nchars)), that's safe
        if !is_direct_param {
            // Check if it's a local variable assigned from a param
            // This pattern is typically safe: const size_t n = nchars;
            // We only care about direct parameter use without validation
            return false;
        }

        // Check if there's validation before use
        if !self.has_size_validation(size_arg, node, source) {
            return true;
        }

        false
    }

    /// Check if source is a string literal that's shorter than destination
    fn is_short_string_source(
        &self,
        src_arg: &str,
        dest_arg: &str,
        node: &Node,
        source: &str,
    ) -> bool {
        let src = src_arg.trim();
        let dest = dest_arg.trim();

        // Check if source is directly a string literal
        if src.starts_with('"') && src.ends_with('"') {
            return true;
        }

        // Scope the text search to the enclosing function so a same-named
        // variable/parameter in an unrelated function (or a comment) can't
        // supply the wrong array size or string length.
        let scoped_source = find_containing_function(node)
            .map(|f| &source[f.start_byte()..f.end_byte()])
            .unwrap_or(source);

        // Check if source variable is assigned from a string literal
        // Pattern: const char *q = "Too short";
        // or: char *q = "string";
        let patterns = [format!("*{} = \"", src), format!(" {} = \"", src)];
        for pattern in &patterns {
            if scoped_source.contains(pattern.as_str()) {
                // Found string literal assignment - now check if dest is larger
                // Look for dest array size
                if let Some(dest_size) = self.find_array_size(dest, scoped_source) {
                    // Estimate string length by finding the literal
                    if let Some(literal_len) = self.find_string_literal_length(src, scoped_source) {
                        if dest_size > literal_len {
                            return true;
                        }
                    } else {
                        // Couldn't determine length but it's a string literal assignment
                        // Be conservative and flag it
                        return true;
                    }
                }
            }
        }

        false
    }

    /// Find the size of an array from its declaration. `source` should
    /// already be scoped to the enclosing function to avoid matching a
    /// same-named array declared elsewhere in the file.
    fn find_array_size(&self, var_name: &str, source: &str) -> Option<usize> {
        // Pattern: type var_name[SIZE]
        let pattern = format!(" {}[", var_name);
        if let Some(start) = source.find(&pattern) {
            let rest = &source[start + pattern.len()..];
            if let Some(end) = rest.find(']') {
                let size_str = &rest[..end];
                if let Ok(size) = size_str.trim().parse::<usize>() {
                    return Some(size);
                }
            }
        }
        None
    }

    /// Find the length of a string literal assigned to a variable. `source`
    /// should already be scoped to the enclosing function (see
    /// `find_array_size`).
    fn find_string_literal_length(&self, var_name: &str, source: &str) -> Option<usize> {
        // Look for: *var = "..." or var = "..."
        let patterns = [format!("*{} = \"", var_name), format!(" {} = \"", var_name)];
        for pattern in &patterns {
            if let Some(start) = source.find(pattern.as_str()) {
                let rest = &source[start + pattern.len()..];
                if let Some(end) = rest.find('"') {
                    // Length is end position + 1 for null terminator
                    return Some(end + 1);
                }
            }
        }
        None
    }

    /// Check for type size mismatch (e.g., sizeof(long) for int array).
    ///
    /// The declaration lookup is scoped to the function containing `node`: it
    /// is a substring search for a hardcoded declaration shape, so on
    /// whole-file input a same-named array declared with a different type in
    /// an unrelated function could trigger or suppress the verdict for this
    /// one.
    ///
    /// The pattern set itself remains narrow -- eight `type name[` / `type*name`
    /// spacing variants, so typedef'd element types, multi-declarator lines and
    /// pointer-to-array declarations are all missed. That is pre-existing
    /// brittleness recorded in section 7.1 #2, not addressed here.
    fn is_type_size_mismatch(
        &self,
        array_arg: &str,
        size_arg: &str,
        node: &Node,
        source: &str,
    ) -> bool {
        // Extract the type from sizeof(type)
        if let Some(sizeof_type) = self.extract_sizeof_type(size_arg) {
            // Check if the array was declared with a different type
            let array_name = array_arg.trim();

            // Scope to the enclosing function so an unrelated function's
            // same-named array can't decide this call site's verdict.
            let scoped_source = find_containing_function(node)
                .map(|f| &source[f.start_byte()..f.end_byte()])
                .unwrap_or(source);

            // Look for array declaration in source
            // Pattern: type array_name[
            let patterns = [
                format!("int {}[", array_name),
                format!("int*{}", array_name),
                format!("char {}[", array_name),
                format!("char*{}", array_name),
                format!("short {}[", array_name),
                format!("long {}[", array_name),
                format!("float {}[", array_name),
                format!("double {}[", array_name),
            ];

            for pattern in &patterns {
                if scoped_source.contains(pattern) {
                    // Extract the declared type
                    if let Some(decl_type) = pattern.split_whitespace().next() {
                        // Check if sizeof type differs from declared type
                        if sizeof_type != decl_type
                            && !sizeof_type.contains(array_name)
                            && !sizeof_type.contains("*")
                        {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Extract type from sizeof(type)
    fn extract_sizeof_type(&self, expr: &str) -> Option<String> {
        if let Some(start) = expr.find("sizeof(") {
            let rest = &expr[start + 7..];
            if let Some(end) = rest.find(')') {
                let inner = rest[..end].trim();
                // Check if it's a type (not a variable or dereference)
                if !inner.starts_with('*') && !inner.contains('[') {
                    // Common C types
                    let types = [
                        "int", "char", "short", "long", "float", "double", "void", "size_t",
                        "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t",
                        "uint32_t", "uint64_t", "wchar_t",
                    ];
                    for t in &types {
                        if inner.contains(t) {
                            return Some(inner.to_string());
                        }
                    }
                }
            }
        }
        None
    }

    /// Extract variable name from sizeof(var)
    fn extract_sizeof_var(&self, expr: &str) -> Option<String> {
        if let Some(start) = expr.find("sizeof(") {
            let rest = &expr[start + 7..];
            if let Some(end) = rest.find(')') {
                let var = rest[..end].trim();
                // Handle sizeof(*ptr) - return ptr
                if let Some(stripped) = var.strip_prefix('*') {
                    return Some(stripped.trim().to_string());
                }
                return Some(var.to_string());
            }
        }
        None
    }

    /// Check if a numeric size argument fits within a known buffer.
    /// Returns true if buffer size is known AND the size fits, meaning
    /// heuristic checks (is_hardcoded_large_size) should be skipped.
    fn is_size_within_known_buffer(
        &self,
        buf_arg: &str,
        size_arg: &str,
        buffer_info: &HashMap<String, BufferInfo>,
        size_vars: Option<&HashMap<String, String>>,
    ) -> bool {
        let buf_name = buf_arg.trim();
        if let Some(buf_info) = buffer_info.get(buf_name) {
            if let Some(buf_size) = buf_info.size {
                let resolved = size_vars
                    .and_then(|sv| sv.get(size_arg.trim()))
                    .map(|s| s.as_str())
                    .unwrap_or(size_arg);
                if let Some(size_val) = self.try_parse_size(resolved) {
                    let cmp_val = if let Some(elem_count) =
                        self.extract_elem_count_from_byte_expr(resolved)
                    {
                        elem_count
                    } else {
                        size_val
                    };
                    return cmp_val <= buf_size;
                }
            }
        }
        false
    }

    /// Check if a size is a hardcoded large value
    fn is_hardcoded_large_size(&self, size_arg: &str) -> bool {
        // Try to parse as a number
        if let Some(size) = self.try_parse_size(size_arg) {
            // Suspicious if it's a round number > 20 or any number > 100
            // that doesn't look like it comes from sizeof or a constant
            if size > 100
                || (size > 20 && size % 10 == 0)
                || (size > 10 && !size_arg.contains("sizeof"))
            {
                return true;
            }
        }
        false
    }

    /// Check if count is a suspicious hardcoded value
    fn is_hardcoded_large_count(&self, count_arg: &str) -> bool {
        if let Some(count) = self.try_parse_size(count_arg) {
            // Suspicious if > 20 and doesn't use sizeof
            if count > 20 && !count_arg.contains("sizeof") {
                return true;
            }
        }
        false
    }

    /// Try to parse a size expression as a numeric value
    fn try_parse_size(&self, expr: &str) -> Option<usize> {
        let expr = expr.trim();
        // Direct number
        if let Ok(n) = expr.parse::<usize>() {
            return Some(n);
        }
        // Handle N*sizeof(type) patterns (e.g., "100*sizeof(char)")
        if let Some(star_pos) = expr.find('*') {
            let left = expr[..star_pos].trim();
            let right = expr[star_pos + 1..].trim();
            // Try left * sizeof(type)
            if let Ok(n) = left.parse::<usize>() {
                if right.starts_with("sizeof(") {
                    let type_name = right.trim_start_matches("sizeof(").trim_end_matches(')');
                    if let Some(type_size) = self.sizeof_type(type_name) {
                        return Some(n * type_size);
                    }
                }
            }
            // Try sizeof(type) * N
            if let Ok(n) = right.parse::<usize>() {
                if left.starts_with("sizeof(") {
                    let type_name = left.trim_start_matches("sizeof(").trim_end_matches(')');
                    if let Some(type_size) = self.sizeof_type(type_name) {
                        return Some(n * type_size);
                    }
                }
            }
        }
        None
    }

    /// Get size of common C types. Delegates to the shared canonical table
    /// — this used to be a rule-local reimplementation that
    /// disagreed with `buffer_size::sizeof_type_bytes`/`extract_sizeof_value`
    /// on coverage.
    ///
    /// `twoIntsStruct` is kept as a rule-local override rather than folded
    /// into the shared table: it's a Juliet CWE-121/122 test-suite fixture
    /// (two `int` fields, genuinely 8 bytes), not a real general-purpose
    /// "sizeof" answer, and confirmed via a an earlier fix benchmark run to be
    /// exercised 1,647 times across the corpus — dropping it measurably
    /// changed ARR38-C's TP/FP counts, so it stays here instead.
    fn sizeof_type(&self, type_name: &str) -> Option<usize> {
        if type_name.trim() == "twoIntsStruct" {
            return Some(8);
        }
        buffer_size::sizeof_type_bytes(type_name)
    }

    /// If `expr` is of the form `N*sizeof(T)`, return N (the element count).
    /// Returns None for other expressions (not a typed byte-count pattern).
    fn extract_elem_count_from_byte_expr(&self, expr: &str) -> Option<usize> {
        let expr = expr.trim();
        if let Some(star_pos) = expr.find('*') {
            let left = expr[..star_pos].trim();
            let right = expr[star_pos + 1..].trim();
            // N*sizeof(T) form
            if right.starts_with("sizeof(") {
                if let Ok(n) = left.parse::<usize>() {
                    return Some(n);
                }
            }
            // sizeof(T)*N form
            if left.starts_with("sizeof(") {
                if let Ok(n) = right.parse::<usize>() {
                    return Some(n);
                }
            }
        }
        None
    }

    /// Extract array variable name from declaration
    fn extract_array_var_name(&self, decl: &str) -> Option<String> {
        // Pattern: type var[size] or type *var = ...
        // Find the identifier before [
        if let Some(bracket_pos) = decl.find('[') {
            let before = &decl[..bracket_pos];
            let parts: Vec<&str> = before.split_whitespace().collect();
            if let Some(last) = parts.last() {
                // Remove any * prefix
                let name = last.trim_start_matches('*');
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
        None
    }

    /// Extract array size from declaration like "char arr[40]"
    fn extract_array_size(&self, decl: &str) -> Option<usize> {
        if let Some(start) = decl.find('[') {
            if let Some(end) = decl[start + 1..].find(']') {
                let size_str = decl[start + 1..start + 1 + end].trim();
                if let Ok(size) = size_str.parse::<usize>() {
                    return Some(size);
                }
            }
        }
        None
    }

    /// Extract pointer variable name from declaration with allocation
    fn extract_pointer_var_name(&self, decl: &str) -> Option<String> {
        // Pattern: type *var = malloc(...)
        if let Some(eq_pos) = decl.find('=') {
            let before = &decl[..eq_pos];
            let parts: Vec<&str> = before.split_whitespace().collect();
            if let Some(last) = parts.last() {
                let name = last.trim_start_matches('*').trim_end_matches('*');
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
        None
    }

    /// Extract allocation size from malloc/calloc/aligned_alloc/alloca call
    fn extract_alloc_size(&self, text: &str) -> Option<String> {
        // Find the function call
        for func in &["malloc(", "aligned_alloc(", "ALLOCA(", "alloca("] {
            if let Some(start) = text.find(func) {
                let rest = &text[start + func.len()..];
                // For aligned_alloc, skip the alignment parameter
                let size_start = if *func == "aligned_alloc(" {
                    rest.find(',').map(|p| p + 1).unwrap_or(0)
                } else {
                    0
                };
                let size_part = &rest[size_start..];
                if let Some(end) = size_part.find(')') {
                    let size = size_part[..end].trim();
                    return Some(size.to_string());
                }
            }
        }

        // For calloc, extract count * size
        if let Some(start) = text.find("calloc(") {
            let rest = &text[start + 7..];
            if let Some(end) = rest.find(')') {
                let args = &rest[..end];
                return Some(args.to_string());
            }
        }

        None
    }

    /// Extract size_t variable assignment
    fn extract_size_var_assignment(&self, text: &str) -> Option<(String, String)> {
        // Pattern: size_t n = sizeof(p); or const size_t n = value;
        if let Some(eq_pos) = text.find('=') {
            let before = &text[..eq_pos];
            let after = &text[eq_pos + 1..];

            // Get variable name (last word before =)
            let parts: Vec<&str> = before.split_whitespace().collect();
            if let Some(var_name) = parts.last() {
                let var_name = var_name.trim();
                // Get value (everything after = until ; or end)
                // Don't strip parens as they're part of sizeof() etc.
                let value = after.trim().trim_end_matches(';').trim();
                if !var_name.is_empty() && !value.is_empty() {
                    return Some((var_name.to_string(), value.to_string()));
                }
            }
        }
        None
    }

    /// Extract assignment left-hand side
    fn extract_assignment_lhs(&self, text: &str) -> Option<String> {
        if let Some(eq_pos) = text.find('=') {
            let before = &text[..eq_pos];
            let parts: Vec<&str> = before.split_whitespace().collect();
            if let Some(last) = parts.last() {
                let name = last.trim_start_matches('*').trim_end_matches('*');
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
        None
    }

    /// Extract simple assignment (var = expr)
    fn extract_simple_assignment(&self, text: &str) -> Option<(String, String)> {
        if let Some(eq_pos) = text.find('=') {
            // Make sure it's not == or !=
            if eq_pos > 0 {
                let char_before = text[..eq_pos].chars().next_back();
                if char_before == Some('!') || char_before == Some('=') {
                    return None;
                }
            }
            if text.len() > eq_pos + 1 {
                let char_after = text[eq_pos + 1..].chars().next();
                if char_after == Some('=') {
                    return None;
                }
            }

            let before = &text[..eq_pos];
            let after = &text[eq_pos + 1..];

            let parts: Vec<&str> = before.split_whitespace().collect();
            if let Some(var_name) = parts.last() {
                let value = after.trim().trim_end_matches(';').trim();
                if !var_name.is_empty() && !value.is_empty() {
                    return Some((var_name.to_string(), value.to_string()));
                }
            }
        }
        None
    }

    /// Extract pointer offset from declaration like "char *ptr = buffer + 15;"
    /// Returns (ptr_name, base_buffer, offset_expr)
    #[allow(dead_code)]
    fn extract_pointer_offset(&self, text: &str) -> Option<(String, String, String)> {
        // Pattern: type *ptr = base + offset;
        if let Some(eq_pos) = text.find('=') {
            let before = &text[..eq_pos];
            let after = &text[eq_pos + 1..];

            // Get pointer name (last word before =, with * removed)
            let parts: Vec<&str> = before.split_whitespace().collect();
            if let Some(last) = parts.last() {
                let ptr_name = last.trim_start_matches('*').trim();
                if ptr_name.is_empty() {
                    return None;
                }

                // Parse the right side: base + offset
                let rhs = after.trim().trim_end_matches(';').trim();
                if let Some(plus_pos) = rhs.find('+') {
                    let base = rhs[..plus_pos].trim();
                    let offset = rhs[plus_pos + 1..].trim();

                    if !base.is_empty() && !offset.is_empty() {
                        return Some((ptr_name.to_string(), base.to_string(), offset.to_string()));
                    }
                }
            }
        }
        None
    }

    /// Extract pointer offset with sign: returns (ptr_name, base, offset, is_negative)
    fn extract_pointer_offset_signed(&self, text: &str) -> Option<(String, String, String, bool)> {
        if let Some(eq_pos) = text.find('=') {
            let before = &text[..eq_pos];
            let after = &text[eq_pos + 1..];

            let parts: Vec<&str> = before.split_whitespace().collect();
            if let Some(last) = parts.last() {
                let ptr_name = last.trim_start_matches('*').trim();
                if ptr_name.is_empty() {
                    return None;
                }

                let rhs = after.trim().trim_end_matches(';').trim();

                // Try subtraction first (more specific: avoid matching cast minus like (type*)expr - n)
                // Look for pattern: identifier - number/identifier
                if let Some(minus_pos) = rhs.rfind(" - ") {
                    let base = rhs[..minus_pos].trim();
                    let offset = rhs[minus_pos + 3..].trim();
                    if !base.is_empty()
                        && !offset.is_empty()
                        && !base.contains('(')
                        && base.chars().all(|c| c.is_alphanumeric() || c == '_')
                    {
                        return Some((
                            ptr_name.to_string(),
                            base.to_string(),
                            offset.to_string(),
                            true,
                        ));
                    }
                }

                // Try addition
                if let Some(plus_pos) = rhs.find('+') {
                    let base = rhs[..plus_pos].trim();
                    let offset = rhs[plus_pos + 1..].trim();
                    if !base.is_empty() && !offset.is_empty() {
                        return Some((
                            ptr_name.to_string(),
                            base.to_string(),
                            offset.to_string(),
                            false,
                        ));
                    }
                }
            }
        }
        None
    }

    /// Collect all function_definition nodes from the AST
    fn collect_function_definitions<'a>(&self, node: &Node<'a>) -> Vec<Node<'a>> {
        let mut functions = Vec::new();
        self.collect_function_definitions_recursive(node, &mut functions);
        functions
    }

    /// Uses an explicit stack instead of recursion. The prune at nested
    /// `function_definition` boundaries keeps this shallow in practice, but
    /// depth within a single function body is otherwise unbounded -- the
    /// same hostap-style risk class as the original ARR00-C/MEM33-C bug
    /// .
    fn collect_function_definitions_recursive<'a>(
        &self,
        root: &Node<'a>,
        functions: &mut Vec<Node<'a>>,
    ) {
        let mut stack = vec![*root];
        while let Some(node) = stack.pop() {
            if node.kind() == "function_definition" {
                functions.push(node);
                continue; // Don't recurse into nested function definitions
            }
            for child in node.child_nodes().collect::<Vec<_>>().into_iter().rev() {
                stack.push(child);
            }
        }
    }

    /// Collect simple pointer aliases from assignment statements (e.g., "data = dataBuffer")
    /// Collect pointer offset assignments within a single function node
    /// Uses an explicit stack instead of recursion, preserving document
    /// order (later assignments must be processed after earlier ones, since
    /// a plain reassignment clears a previously tracked offset) -- same
    /// unbounded-depth risk class as [`Self::collect_function_definitions_recursive`].
    fn collect_pointer_offsets_in_node(
        &self,
        root: &Node,
        source: &str,
        offsets: &mut HashMap<String, PointerOffsetInfo>,
    ) {
        let mut stack = vec![*root];
        while let Some(node) = stack.pop() {
            let text = get_node_text(&node, source);

            // Check declarations (init_declarator): char *data = buffer - 8;
            if node.kind() == "declaration" || node.kind() == "init_declarator" {
                if text.contains('=') && (text.contains('+') || text.contains(" - ")) {
                    if let Some((ptr_name, base, offset, negative)) =
                        self.extract_pointer_offset_signed(&text)
                    {
                        let offset_val = self.try_parse_size(&offset).map(|v| {
                            if negative {
                                -(v as i64)
                            } else {
                                v as i64
                            }
                        });
                        offsets.insert(
                            ptr_name,
                            PointerOffsetInfo {
                                base_buffer: base,
                                offset: offset_val,
                                offset_expr: if negative {
                                    format!("-{}", offset)
                                } else {
                                    offset
                                },
                            },
                        );
                        continue;
                    }
                }
            }

            // Check expression statements: data = buffer - 8;
            if node.kind() == "expression_statement" {
                if text.contains('=') && (text.contains('+') || text.contains(" - ")) {
                    if let Some((ptr_name, base, offset, negative)) =
                        self.extract_pointer_offset_signed(&text)
                    {
                        let offset_val = self.try_parse_size(&offset).map(|v| {
                            if negative {
                                -(v as i64)
                            } else {
                                v as i64
                            }
                        });
                        offsets.insert(
                            ptr_name,
                            PointerOffsetInfo {
                                base_buffer: base,
                                offset: offset_val,
                                offset_expr: if negative {
                                    format!("-{}", offset)
                                } else {
                                    offset
                                },
                            },
                        );
                        continue;
                    }
                }
                // Plain assignment (data = buffer) clears any stale offset
                let trimmed = text.trim().trim_end_matches(';').trim();
                if let Some(eq_pos) = trimmed.find('=') {
                    if eq_pos > 0
                        && !matches!(
                            trimmed.as_bytes().get(eq_pos.wrapping_sub(1)),
                            Some(b'!' | b'<' | b'>')
                        )
                        && trimmed.as_bytes().get(eq_pos + 1) != Some(&b'=')
                    {
                        let lhs = trimmed[..eq_pos].trim();
                        // If LHS is a tracked pointer being reassigned without offset, clear it
                        if offsets.contains_key(lhs) {
                            let rhs = trimmed[eq_pos + 1..].trim();
                            if !rhs.contains('+') && !rhs.contains(" - ") {
                                offsets.remove(lhs);
                            }
                        }
                    }
                }
            }

            for child in node.child_nodes().collect::<Vec<_>>().into_iter().rev() {
                stack.push(child);
            }
        }
    }

    fn collect_pointer_aliases(&self, node: &Node, source: &str) -> Vec<(String, String)> {
        let mut aliases = Vec::new();
        for n in query::find_descendants_of_kind(*node, "expression_statement") {
            // Look for expression_statement containing assignment_expression
            let text = get_node_text(&n, source);
            let text = text.trim().trim_end_matches(';').trim();
            // Simple assignment: "data = dataBuffer" (no operators, no function calls)
            if let Some(eq_pos) = text.find('=') {
                // Skip ==, !=, <=, >=
                if eq_pos > 0
                    && !matches!(
                        text.as_bytes().get(eq_pos.wrapping_sub(1)),
                        Some(b'!' | b'<' | b'>')
                    )
                    && text.as_bytes().get(eq_pos + 1) != Some(&b'=')
                {
                    let lhs = text[..eq_pos].trim();
                    let rhs = text[eq_pos + 1..].trim();
                    // Only simple identifiers (no operators, no function calls, no casts)
                    if self.is_simple_identifier(lhs) && self.is_simple_identifier(rhs) {
                        aliases.push((lhs.to_string(), rhs.to_string()));
                    }
                }
            }
        }
        aliases
    }

    /// Check if a string is a simple C identifier
    fn is_simple_identifier(&self, s: &str) -> bool {
        !s.is_empty()
            && s.starts_with(|c: char| c.is_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_alphanumeric() || c == '_')
    }

    /// Extract the argument from a strlen() call
    /// "strlen(data)" → Some("data"), "100" → None
    fn extract_strlen_argument<'a>(&self, expr: &'a str) -> Option<&'a str> {
        let expr = expr.trim();
        if let Some(rest) = expr.strip_prefix("strlen(") {
            if let Some(arg) = rest.strip_suffix(')') {
                let arg = arg.trim();
                if !arg.is_empty() {
                    return Some(arg);
                }
            }
        }
        None
    }

    /// Extract the argument from a wcslen() call
    /// "wcslen(data)" → Some("data"), "100" → None
    fn extract_wcslen_argument<'a>(&self, expr: &'a str) -> Option<&'a str> {
        let expr = expr.trim();
        if let Some(rest) = expr.strip_prefix("wcslen(") {
            if let Some(arg) = rest.strip_suffix(')') {
                let arg = arg.trim();
                if !arg.is_empty() {
                    return Some(arg);
                }
            }
        }
        None
    }

    /// Extract strlen/wcslen argument from `strlen(x)*sizeof(T)` or `sizeof(T)*strlen(x)` patterns.
    /// Returns the inner argument (e.g., "data" from "strlen(data)*sizeof(char)").
    fn extract_strlen_from_sizeof_expr<'a>(&self, expr: &'a str) -> Option<&'a str> {
        if let Some(star_idx) = expr.find('*') {
            let left = expr[..star_idx].trim();
            let right = expr[star_idx + 1..].trim();
            if right.starts_with("sizeof(") {
                return self
                    .extract_strlen_argument(left)
                    .or_else(|| self.extract_wcslen_argument(left));
            }
            if left.starts_with("sizeof(") {
                return self
                    .extract_strlen_argument(right)
                    .or_else(|| self.extract_wcslen_argument(right));
            }
        }
        None
    }
}
