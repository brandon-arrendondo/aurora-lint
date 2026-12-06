//! CFG-based forward value-range analysis.
//!
//! Computes integer value ranges for variables at every point in a function
//! using a worklist algorithm on the CFG. This replaces syntactic ancestor
//! walks (extract_loop_var_ranges, extract_if_condition_ranges) with proper
//! dataflow that handles sequential assignments, conditional narrowing through
//! arbitrary CFG paths, and early-return guard patterns.
//!
//! Follows the same forward-dataflow pattern as `null_state.rs`.
#![allow(dead_code)]

use super::address_taken::{function_locals, store_base, AddressTakenLocals, LocalId};
use super::cfg::{BasicBlock, BlockId, CfgEdge, FunctionCfg};
use super::const_eval::{self, MacroConstantMap, ValueRange, VarRangeMap};
use super::dataflow::{find_node_at_range, StatementLookup};
use super::function_summary::FunctionSummary;
use super::shadowed_names::ShadowedNames;
use crate::analyze::context::SummaryLookup;
use crate::utility::cert_c::nonzero_facts::{self, FileScopeFacts};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tree_sitter::Node;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Type information for a variable (signedness + bit width).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarType {
    /// Whether the type is signed.
    pub is_signed: bool,
    /// Bit width of the type (8/16/32/64), or 0 when the data model leaves
    /// it open, whose range is then unbounded.
    pub bit_width: u32,
}

impl VarType {
    /// Full range for this type.
    pub fn full_range(&self) -> ValueRange {
        if self.is_signed {
            match self.bit_width {
                8 => ValueRange::new(-128, 127),
                16 => ValueRange::new(-32768, 32767),
                32 => ValueRange::new(-2147483648, 2147483647),
                64 => ValueRange::new(i64::MIN, i64::MAX),
                _ => ValueRange::new(i64::MIN, i64::MAX),
            }
        } else {
            match self.bit_width {
                8 => ValueRange::new(0, 255),
                16 => ValueRange::new(0, 65535),
                32 => ValueRange::new(0, 4294967295),
                64 => ValueRange::new(0, i64::MAX), // best we can do with i64
                _ => ValueRange::new(0, i64::MAX),
            }
        }
    }
}

/// A value range with optional type information.
#[derive(Debug, Clone, PartialEq)]
pub struct TypedRange {
    /// The value range itself.
    pub range: ValueRange,
    /// The variable's type, when known.
    pub var_type: Option<VarType>,
}

/// Per-variable range map for a single program point.
pub type RangeMap = HashMap<String, TypedRange>;

/// Result of value-range analysis for one function.
#[derive(Clone)]
pub struct RangeAnalysisResult {
    /// The type of each constant name the analysis read as an operand
    /// ([`ConstantTypes`]), for the intra-block replays, which have no
    /// [`LibraryCalls`], to read it the same way.
    constant_types: Arc<OperandTypes>,
    /// Entry ranges for each block (after joining predecessors + edge refinement).
    pub block_entry_ranges: HashMap<BlockId, RangeMap>,
    /// Exit ranges for each block (after transfer function).
    pub block_exit_ranges: HashMap<BlockId, RangeMap>,
    /// Callee return ranges used during analysis, as return-range-only
    /// summaries (retained for intra-block replay in `get_var_range_at` /
    /// `eval_expr_range_at`). Shared by every function of a file: see
    /// [`replay_summaries_of`].
    replay_summaries: Arc<HashMap<String, FunctionSummary>>,
    /// Per-block running range-map state after each statement, keyed by that
    /// statement's end byte, built once (per block) from the converged entry
    /// state. Lets [`get_all_var_ranges_at`] binary-search for the state at a
    /// given offset instead of replaying the block prefix from scratch on
    /// every query -- the O(n) per-call cost was making any VRA-consuming
    /// rule O(n^2) in statements-per-block. Stored as what each statement
    /// changed (see [`BlockCheckpoints`]), since a full copy per statement is
    /// O(n^2) in memory instead.
    block_checkpoints: HashMap<BlockId, BlockCheckpoints>,
    /// Every statement's byte range across all blocks, sorted by start byte,
    /// for O(log n) "which block contains this offset" lookup in
    /// [`get_all_var_ranges_at`] (replacing a linear scan over every
    /// statement in the function, also part of an earlier fix's O(n) per query).
    statement_index: Vec<(usize, usize, BlockId)>,
    /// Which locals a store through a pointer or a call may write, for the
    /// intra-block replay to apply as the analysis did.
    aliases: Arc<AddressTakenLocals>,
    /// Which file-scope objects a call or a store through a pointer may
    /// write, for the replay likewise.
    file_scope: Arc<FileScopeWrites>,
    /// The names the function declares more than once, whose ranges are
    /// kept per declaration: what turns the state's keys into the names in
    /// scope at a point.
    names: Arc<ShadowedNames>,
}

impl RangeAnalysisResult {
    /// The ranges of `state`, one of this function's range maps, by the
    /// names in scope at `offset`.
    pub(crate) fn ranges_at(&self, state: &RangeMap, offset: usize) -> VarRangeMap {
        extract_var_ranges_from_state(state, &self.names, offset)
    }

    /// The key the range of the parameter `name` is kept under.
    pub(crate) fn parameter_key<'n>(&self, name: &'n str) -> Cow<'n, str> {
        self.names.key_of_parameter(name)
    }
}

// ---------------------------------------------------------------------------
// Lattice operations
// ---------------------------------------------------------------------------

/// Join two ranges (interval hull): [min(a.min, b.min), max(a.max, b.max)].
fn join_range(a: &ValueRange, b: &ValueRange) -> ValueRange {
    ValueRange::new(a.min.min(b.min), a.max.max(b.max))
}

/// Intersect two ranges: [max(a.min, b.min), min(a.max, b.max)].
/// Returns None if the intersection is empty.
fn intersect_range(a: &ValueRange, b: &ValueRange) -> Option<ValueRange> {
    let min = a.min.max(b.min);
    let max = a.max.min(b.max);
    if min <= max {
        Some(ValueRange::new(min, max))
    } else {
        None
    }
}

/// Join two typed ranges, preserving type info if identical.
fn join_typed(a: &TypedRange, b: &TypedRange) -> TypedRange {
    TypedRange {
        range: join_range(&a.range, &b.range),
        var_type: if a.var_type == b.var_type {
            a.var_type.clone()
        } else {
            None
        },
    }
}

/// Join two range maps (union of keys, interval hull per key).
fn join_range_maps(a: &RangeMap, b: &RangeMap) -> RangeMap {
    let mut result = a.clone();
    for (var, tb) in b {
        let entry = result.entry(var.clone()).or_insert_with(|| tb.clone());
        if a.contains_key(var) {
            *entry = join_typed(entry, tb);
        }
    }
    result
}

/// Widen a range: if a dimension grew compared to the old range, push it to
/// the type bound (or i64 extremes if no type is known).
fn widen_typed(old: &TypedRange, new: &TypedRange) -> TypedRange {
    let type_range = old
        .var_type
        .as_ref()
        .map(|t| t.full_range())
        .unwrap_or(ValueRange::new(i64::MIN, i64::MAX));

    let min = if new.range.min < old.range.min {
        type_range.min
    } else {
        new.range.min
    };
    let max = if new.range.max > old.range.max {
        type_range.max
    } else {
        new.range.max
    };

    TypedRange {
        range: ValueRange::new(min, max),
        var_type: old.var_type.clone(),
    }
}

// ---------------------------------------------------------------------------
// Type extraction from AST
// ---------------------------------------------------------------------------

/// Extract type info from a declaration node's type specifiers.
pub(crate) fn extract_var_type_from_declaration(
    decl_node: &Node,
    source: &str,
    macros: &MacroConstantMap,
) -> Option<VarType> {
    let (signed, spelling) = declaration_int_spelling(decl_node, source)?;
    Some(VarType {
        is_signed: signed,
        bit_width: declared_width(&spelling, macros),
    })
}

/// The values a variable of the declaration's integer type holds in every
/// implementation the facts allow: the full range of the width they fix,
/// otherwise the least range C11 5.2.4.2.1 grants the spelling (an `int` holds
/// [-32767, 32767] everywhere, a plain `char` [0, 127]). `None` for a type
/// whose range nothing guarantees here, such as a typedef the scan cannot
/// resolve or `int_least16_t`.
pub(crate) fn declaration_guaranteed_range(
    decl_node: &Node,
    source: &str,
    macros: &MacroConstantMap,
) -> Option<ValueRange> {
    let (signed, spelling) = declaration_int_spelling(decl_node, source)?;
    let bits = declared_width(&spelling, macros);
    if bits != 0 {
        return Some(
            VarType {
                is_signed: signed,
                bit_width: bits,
            }
            .full_range(),
        );
    }
    let words: Vec<&str> = spelling.split_whitespace().collect();
    let least_bits = if words.contains(&"char") {
        if !signed || words.contains(&"signed") {
            8
        } else {
            // Plain `char`: signed or not as the implementation chooses.
            return Some(ValueRange::new(0, 127));
        }
    } else if words.iter().filter(|w| **w == "long").count() >= 2 {
        64
    } else if words.contains(&"long") {
        32
    } else if words.contains(&"short")
        || words.contains(&"int")
        || matches!(spelling.as_str(), "signed" | "unsigned")
        || spelling.starts_with("size_t")
    {
        16
    } else {
        return None;
    };
    let max_unsigned = if least_bits == 64 {
        i64::MAX
    } else {
        (1i64 << least_bits) - 1
    };
    Some(if signed {
        // One's complement and sign-magnitude are excluded only from C23 on.
        let max = max_unsigned >> 1;
        ValueRange::new(-max, max)
    } else {
        ValueRange::new(0, max_unsigned)
    })
}

/// The signedness and the normalized spelling of a declaration's integer
/// type, from its type specifiers.
fn declaration_int_spelling(decl_node: &Node, source: &str) -> Option<(bool, String)> {
    let mut is_unsigned = false;
    let mut is_signed = false;
    let mut base_type: Option<String> = None;

    for i in 0..decl_node.child_count() {
        if let Some(child) = decl_node.child(i) {
            match child.kind() {
                "type_qualifier" => {
                    // const, volatile — doesn't affect range
                }
                "primitive_type" => {
                    let text = child.utf8_text(source.as_bytes()).unwrap_or("").to_string();
                    base_type = Some(text);
                }
                "sized_type_specifier" => {
                    let text = child.utf8_text(source.as_bytes()).unwrap_or("").to_string();
                    // e.g. "unsigned int", "signed long long", "unsigned char"
                    if text.contains("unsigned") {
                        is_unsigned = true;
                    }
                    if text.contains("signed") && !text.contains("unsigned") {
                        is_signed = true;
                    }
                    base_type = Some(text);
                }
                _ => {}
            }
        }
    }

    let type_text = base_type?;
    let t = type_text.split_whitespace().collect::<Vec<_>>().join(" ");
    let t = t.as_str();

    // Signedness from the spelling; the width from what this translation
    // unit's constants say (`declared_width`).
    let signed = match t {
        "char"
        | "signed char"
        | "short"
        | "short int"
        | "signed short"
        | "signed short int"
        | "int"
        | "signed"
        | "signed int"
        | "long"
        | "long int"
        | "signed long"
        | "signed long int"
        | "long long"
        | "long long int"
        | "signed long long"
        | "signed long long int" => true,
        "unsigned char"
        | "unsigned short"
        | "unsigned short int"
        | "unsigned"
        | "unsigned int"
        | "unsigned long"
        | "unsigned long int"
        | "unsigned long long"
        | "unsigned long long int" => false,
        _ if t.starts_with("uint") || t.starts_with("size_t") => false,
        _ if t.starts_with("int") && t.ends_with("_t") => true,
        // Some other spelling with an explicit sign keyword.
        _ if is_unsigned => false,
        _ if is_signed => true,
        _ => return None,
    };
    let known = !(is_unsigned || is_signed)
        || t.split_whitespace()
            .any(|w| matches!(w, "char" | "short" | "int" | "long"))
        || t == "signed"
        || t == "unsigned";
    let spelling = if known {
        t
    } else if is_unsigned {
        "unsigned int"
    } else {
        "int"
    };
    Some((signed, spelling.to_string()))
}

/// The width in bits of the type `spelling` names, as this translation unit's
/// constants fix it, or 0 when they do not: an exact-width `<stdint.h>` type
/// is its width everywhere (C11 7.20.1.1), and any other type is
/// the width the facts fix for it, which only a declared data model or
/// width keys supply
/// ([`crate::analyze::const_eval::builtin_constants`]). Under ISO C's widths
/// an `int` is at least 16 bits and possibly more, so its range here is
/// unbounded rather than a guess. The `least`/`fast` types are never read off
/// their names: glibc's `uint_fast16_t` is 64 bits on x86-64.
fn declared_width(spelling: &str, macros: &MacroConstantMap) -> u32 {
    let exact = match spelling {
        "int8_t" | "uint8_t" => Some(8),
        "int16_t" | "uint16_t" => Some(16),
        "int32_t" | "uint32_t" => Some(32),
        "int64_t" | "uint64_t" => Some(64),
        _ => None,
    };
    if let Some(bits) = exact {
        return bits;
    }
    macros
        .get(&format!("bits({spelling})"))
        .and_then(|bits| u32::try_from(*bits).ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Transfer function
// ---------------------------------------------------------------------------

/// Apply the transfer function for a single block: walk its statements and
/// update variable ranges.
fn apply_range_transfer(
    block: &BasicBlock,
    entry: &RangeMap,
    body: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
    local_types: &HashMap<String, VarType>,
    constants: &dyn ConstantTypes,
    aliases: &AddressTakenLocals,
    file_scope: &FileScopeWrites,
    names: &ShadowedNames,
) -> RangeMap {
    let mut state = entry.clone();
    // Resolve every statement in this block in one linear pass rather than
    // calling `find_node_at_range` (which re-descends from `body`'s root
    // every time) once per statement -- the same O(n^2)-per-block-visit
    // pattern fixed for the query path elsewhere (this is the follow-up).
    for stmt_node in resolve_block_statement_nodes(body, block)
        .into_iter()
        .flatten()
    {
        process_statement_for_ranges(
            &stmt_node,
            source,
            macros,
            summaries,
            &mut state,
            local_types,
            constants,
            aliases,
            file_scope,
            names,
        );
    }
    state
}

/// Process a single statement, updating the range map.
fn process_statement_for_ranges(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
    state: &mut RangeMap,
    local_types: &HashMap<String, VarType>,
    constants: &dyn ConstantTypes,
    aliases: &AddressTakenLocals,
    file_scope: &FileScopeWrites,
    names: &ShadowedNames,
) {
    // A block before the statement that has ended took its own variables
    // with it. Every replay of a block's statements passes here, so none
    // carries an ended block's entries on to the next statement.
    names.forget_ended(state, node.start_byte());
    // Before the statement's own effect: a callee may write through any
    // `&var` it receives, wherever in the statement the call sits. Idempotent,
    // so the bare-call and opaque-region paths below doing it again is fine.
    widen_address_taken_call_args(node, source, state, names);
    file_scope.widen_written(node, source, state);
    if !aliases.is_empty() {
        apply_pointer_writes(node, node.id(), source, macros, state, aliases, names);
    }
    match node.kind() {
        "declaration" => {
            process_declaration_range(
                node,
                source,
                macros,
                summaries,
                state,
                local_types,
                constants,
                names,
            );
        }
        "expression_statement" => {
            if let Some(expr) = node.child(0) {
                process_expression_range(
                    &expr,
                    source,
                    macros,
                    summaries,
                    state,
                    local_types,
                    constants,
                    names,
                );
            }
        }
        "switch_statement" => {
            // The CFG lowers a switch to a single opaque statement, so its
            // internal control flow is unmodeled: any contained modification
            // may or may not execute on a given path.
            process_opaque_region(
                node,
                source,
                macros,
                summaries,
                state,
                local_types,
                constants,
                names,
            );
        }
        // A `for` clause is stored in the CFG as a bare expression node, not
        // wrapped in an `expression_statement`: `process_for` records the
        // initializer's and update's own byte ranges as block statements. So
        // the induction variable's `i = 0` and `i++` arrive here as top-level
        // `assignment_expression` / `update_expression` nodes, which the
        // catch-all arm below never applied -- it only inspects *children*,
        // and neither node has itself as a child. The effect was not mere
        // imprecision: an induction variable declared in the initializer
        // stayed pinned at its initial value in every block of the loop, so
        // `for (int i = 0; i <= 5; i++)` reported `i == [0, 0]` at the
        // subscript instead of `[0, 5]`.
        "assignment_expression" | "update_expression" => {
            process_expression_range(
                node,
                source,
                macros,
                summaries,
                state,
                local_types,
                constants,
                names,
            );
        }
        _ => {
            // Recurse for nested assignments
            for i in 0..node.child_count() {
                if let Some(child) = node.child(i) {
                    if child.kind() == "assignment_expression"
                        || child.kind() == "update_expression"
                    {
                        process_expression_range(
                            &child,
                            source,
                            macros,
                            summaries,
                            state,
                            local_types,
                            constants,
                            names,
                        );
                    }
                }
            }
        }
    }
}

/// Conservatively account for variable modifications inside a region whose
/// internal control flow is not modeled by the CFG (e.g. a switch body).
/// Assignments join their RHS with the current range (the path may or may
/// not execute); increments, compound assignments, and `&var` call arguments
/// widen the variable to its full type range.
fn process_opaque_region(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
    state: &mut RangeMap,
    local_types: &HashMap<String, VarType>,
    constants: &dyn ConstantTypes,
    names: &ShadowedNames,
) {
    let widen = |state: &mut RangeMap, var_name: String| {
        let var_type = state
            .get(&var_name)
            .and_then(|c| c.var_type.clone())
            .or_else(|| local_types.get(&var_name).cloned());
        let range = var_type
            .as_ref()
            .map(|t| t.full_range())
            .unwrap_or(ValueRange::new(i64::MIN, i64::MAX));
        state.insert(var_name, TypedRange { range, var_type });
    };

    match node.kind() {
        "assignment_expression" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                if left.kind() == "identifier" {
                    let var_name = names.key(&left, &get_text(&left, source)).into_owned();
                    let op = get_assignment_operator(node, source);
                    let rhs_range = if op == "=" {
                        let var_ranges =
                            extract_var_ranges_from_state(state, names, right.start_byte());
                        const_eval::try_evaluate_range(&right, source, macros, &var_ranges)
                            .or_else(|| resolve_call_return_range(&right, source, summaries))
                    } else {
                        None // compound assignment: treat as unknown
                    };
                    match rhs_range {
                        Some(r) => {
                            let cur = state.get(&var_name);
                            let var_type = cur
                                .and_then(|c| c.var_type.clone())
                                .or_else(|| local_types.get(&var_name).cloned());
                            let joined = match cur {
                                Some(c) => join_range(&c.range, &r),
                                None => r,
                            };
                            let range = if let Some(vt) = &var_type {
                                apply_unsigned_wrapping(joined, vt)
                            } else {
                                joined
                            };
                            state.insert(var_name, TypedRange { range, var_type });
                        }
                        None => widen(state, var_name),
                    }
                }
            }
        }
        "update_expression" => {
            if let Some(arg) = node.child_by_field_name("argument") {
                if arg.kind() == "identifier" {
                    widen(state, names.key(&arg, &get_text(&arg, source)).into_owned());
                }
            }
        }
        "call_expression" => {
            // Reuse the `&var` argument widening from the exact transfer.
            process_expression_range(
                node,
                source,
                macros,
                summaries,
                state,
                local_types,
                constants,
                names,
            );
        }
        _ => {}
    }
    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            process_opaque_region(
                &child,
                source,
                macros,
                summaries,
                state,
                local_types,
                constants,
                names,
            );
        }
    }
}

/// Wrap a VRA range to fit an unsigned type's actual representation.
///
/// C converts negative signed integer literals to unsigned by wrapping:
/// `unsigned int x = -2` stores `UINT_MAX - 1 = 4294967294`, not -2.
/// VRA evaluates the literal as -2 (signed), then stores it without
/// conversion — so downstream checks see a negative range for an unsigned
/// variable and produce false positives.
///
/// Handles the common all-negative-range case (e.g., `data = -2`).
/// Mixed ranges (spanning 0) are widened to the full unsigned type range.
fn apply_unsigned_wrapping(range: ValueRange, vt: &VarType) -> ValueRange {
    if vt.is_signed || range.min >= 0 {
        return range;
    }
    if vt.bit_width >= 64 || vt.bit_width == 0 {
        // Can't represent wrapped value in i64 (UINT64_MAX overflows), or
        // the width is unknown. Return the full unsigned range i64 holds.
        return ValueRange::new(0, i64::MAX);
    }
    let modulus = 1i64 << vt.bit_width;
    if range.max < 0 {
        // All values negative: wrapping is monotone, preserves order.
        let wrapped_min = ((range.min % modulus) + modulus) % modulus;
        let wrapped_max = ((range.max % modulus) + modulus) % modulus;
        ValueRange::new(wrapped_min, wrapped_max)
    } else {
        // Mixed: negative..non-negative — use full unsigned type range.
        vt.full_range()
    }
}

/// Clip a range computed by raw arithmetic (`add`/`sub`/etc., which are only
/// bounded by i64) back into what `var_type` can actually represent.
///
/// Without this, a range already widened to its type's full bounds (e.g. `i`
/// at `[0, INT_MAX]` after a few loop iterations) drifts one past that bound
/// the next time an unbounded `i++`/`i += n` transfer runs on it (`INT_MAX +
/// 1`), producing a *different* exit state than the type-bounded one
/// `maybe_widen` had just clamped it to. That difference makes the fixed-point
/// convergence check (`old_exit != new_exit`) fail forever: each round trip
/// widens back down and the raw arithmetic pushes back up by exactly the same
/// amount, so the loop never reaches the `max_iterations` -bounded exit any
/// other way, and only the hard cap ends it. Clamping here keeps a
/// type-saturated range a fixed point of the transfer, not just of widening.
///
/// An unsigned type does not saturate: arithmetic past its bounds wraps
/// (C11 6.2.5p9), so `d + 1` for `d` in `[1, UINT_MAX]` may be zero. A range
/// that leaves an unsigned type's bounds becomes the type's full range,
/// which is still a fixed point.
fn clamp_to_type_range(range: ValueRange, var_type: &Option<VarType>) -> ValueRange {
    let Some(vt) = var_type else {
        return range;
    };
    let bounds = vt.full_range();
    if !vt.is_signed && (range.min < bounds.min || range.max > bounds.max) {
        return bounds;
    }
    ValueRange::new(
        range.min.clamp(bounds.min, bounds.max),
        range.max.clamp(bounds.min, bounds.max),
    )
}

/// The range a value in `range` has once an assignment converts it to
/// `vt`: the same range when the type holds it, and otherwise the type's
/// whole range. A conversion to a signed type of a value it does not hold
/// gives an implementation-defined result (C11 6.3.1.3p3), and to an
/// unsigned type a wrapped one, so neither stops at the bound the way
/// [`clamp_to_type_range`]'s saturation, which keeps loop arithmetic a
/// fixed point, reads it: `x = u` for an `unsigned u` above `INT_MAX` may
/// make `x` negative.
fn convert_to_type_range(range: ValueRange, vt: &VarType) -> ValueRange {
    let bounds = vt.full_range();
    if range.min < bounds.min || range.max > bounds.max {
        bounds
    } else {
        range
    }
}

/// The type in which `expr`'s arithmetic is performed (C11 6.3.1.1p2,
/// 6.3.1.8), as far as the scan knows its operands' types: a local's or a
/// parameter's declared type, an enumerator's, a constant macro's or a
/// file-scope object's type (`type_of`, [`typed_operand`]), the target of a
/// cast that keeps every value of its operand's type, an unsuffixed
/// constant `int` holds, each promoted; each binary `+ - * / % & | ^`
/// brought to the common type of its sides, a shift to its left operand's
/// type, and a comparison, `&&`, `||` or `!` an `int`. `None` where a width
/// is left open, or an operand's type is not one of those: a suffixed
/// literal, a call, a member or element access, a `?:`, and a name declared
/// in the function whose type the analysis does not record.
///
/// A signed target whose right-hand side is computed in that same type leaves
/// the type's range only by overflowing (undefined, C11 6.5p5, and reported as
/// such), so the stored value saturates the way [`clamp_to_type_range`] reads
/// loop arithmetic: `y = -y` for an `int y`. Any other right-hand side, such
/// as `x = a * 2` for a `long a`, `x = u * 2u`, or the `int` sum of two
/// `short`s stored back in a `short`, is a conversion, which
/// [`convert_to_type_range`] reads.
fn arithmetic_type(
    expr: &Node,
    source: &str,
    macros: &MacroConstantMap,
    type_of: &dyn Fn(&Node) -> Option<VarType>,
) -> Option<VarType> {
    let int_bits = declared_width("int", macros);
    if int_bits == 0 {
        return None;
    }
    let int = VarType {
        is_signed: true,
        bit_width: int_bits,
    };
    let promote = |t: VarType| promoted(t, int_bits);
    let recurse = |n: &Node| arithmetic_type(n, source, macros, type_of);
    match expr.kind() {
        "parenthesized_expression" => recurse(&expr.named_child(0)?),
        "identifier" => promote(type_of(expr)?),
        "number_literal" => {
            let text = get_text(expr, source);
            if text
                .chars()
                .any(|c| matches!(c, 'u' | 'U' | 'l' | 'L' | '.' | 'p' | 'P'))
                || (!text.starts_with("0x") && !text.starts_with("0X") && text.contains(['e', 'E']))
            {
                return None;
            }
            let value = const_eval::try_evaluate_range(expr, source, macros, &VarRangeMap::new())?;
            let bounds = int.full_range();
            (value.min >= bounds.min && value.max <= bounds.max).then_some(int)
        }
        "char_literal" => Some(int),
        "cast_expression" => {
            let target = expr.child_by_field_name("type")?;
            if target.child_by_field_name("declarator").is_some() {
                return None;
            }
            let (signed, spelling) = declaration_int_spelling(&target, source)?;
            let to = VarType {
                is_signed: signed,
                bit_width: declared_width(&spelling, macros),
            };
            // A cast that may change the value is itself the conversion.
            let from = recurse(&expr.child_by_field_name("value")?)?;
            let keeps = to.bit_width != 0
                && if from.is_signed == to.is_signed {
                    from.bit_width <= to.bit_width
                } else {
                    !from.is_signed && to.is_signed && from.bit_width < to.bit_width
                };
            if keeps {
                promote(to)
            } else {
                None
            }
        }
        "unary_expression" => match expr.child_by_field_name("operator")?.kind() {
            // `!e` is an `int` 0 or 1 (C11 6.5.3.3p5).
            "!" => Some(int),
            "-" | "+" | "~" => recurse(&expr.child_by_field_name("argument")?),
            _ => None,
        },
        "binary_expression" => match expr.child_by_field_name("operator")?.kind() {
            "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" => {
                let left = recurse(&expr.child_by_field_name("left")?)?;
                let right = recurse(&expr.child_by_field_name("right")?)?;
                Some(common_type(left, right))
            }
            // A shift has its promoted left operand's type (6.5.7p3).
            "<<" | ">>" => recurse(&expr.child_by_field_name("left")?),
            // A comparison or a logical operator is an `int` 0 or 1
            // (6.5.8p6, 6.5.9p3, 6.5.13p3, 6.5.14p3).
            "<" | ">" | "<=" | ">=" | "==" | "!=" | "&&" | "||" => Some(int),
            _ => None,
        },
        _ => None,
    }
}

/// `t` after the integer promotions (C11 6.3.1.1p2), for an `int` of
/// `int_bits`: a narrower type becomes `int`. `None` for an open width.
fn promoted(t: VarType, int_bits: u32) -> Option<VarType> {
    match t.bit_width {
        0 => None,
        w if w < int_bits => Some(VarType {
            is_signed: true,
            bit_width: int_bits,
        }),
        _ => Some(t),
    }
}

/// An integer operand's type `ty` as signedness and width, promoted (C11
/// 6.3.1.1p2): a type of lower rank than `int` is an `int`, and an
/// enumeration is one too (6.7.2.2p3). `None` for any other type, and
/// where a width is open.
fn operand_var_type(
    ty: &crate::utility::cert_c::expr_type::CType,
    macros: &MacroConstantMap,
) -> Option<VarType> {
    use crate::utility::cert_c::data_model::Rank;
    use crate::utility::cert_c::expr_type::{CType, Sign};
    let int = (true, declared_width("int", macros));
    let (is_signed, bit_width) = match ty {
        CType::Enum => int,
        CType::Int { sign, rank } => match rank {
            Rank::Bool | Rank::Char | Rank::Short => int,
            Rank::Int => (*sign == Sign::Signed, declared_width("int", macros)),
            Rank::Long => (*sign == Sign::Signed, declared_width("long", macros)),
            Rank::LongLong => (*sign == Sign::Signed, declared_width("long long", macros)),
        },
        CType::IntOfWidth {
            sign,
            max_bits: Some(bits),
            ..
        } => (*sign == Sign::Signed, *bits),
        _ => return None,
    };
    (bit_width != 0).then_some(VarType {
        is_signed,
        bit_width,
    })
}

/// The type of the constant the identifier `ident` names, as an operand
/// ([`LibraryCalls::constant_var_type`]).
trait ConstantTypes {
    fn constant_type_of(
        &self,
        ident: &Node,
        source: &str,
        macros: &MacroConstantMap,
    ) -> Option<VarType>;
}

/// The operand types the analysis read beyond the function's own
/// variables ([`ConstantTypes`]): a constant's by its name, and a
/// file-scope object's by the occurrence it was read at, since a name
/// another function declares again resolves elsewhere.
#[derive(Default)]
struct OperandTypes {
    by_name: HashMap<String, Option<VarType>>,
    by_site: HashMap<usize, Option<VarType>>,
}

/// The file's constant reader, recording each answer for the replays
/// ([`RangeAnalysisResult::constant_types`]).
struct RecordingConstants<'l, 'a> {
    library: &'l LibraryCalls<'a>,
    seen: std::cell::RefCell<OperandTypes>,
}

impl ConstantTypes for RecordingConstants<'_, '_> {
    fn constant_type_of(
        &self,
        ident: &Node,
        source: &str,
        macros: &MacroConstantMap,
    ) -> Option<VarType> {
        let name = get_text(ident, source);
        let cached = self.seen.borrow().by_name.get(name.as_str()).cloned();
        let constant = cached.unwrap_or_else(|| {
            let ty = self.library.constant_var_type(ident, macros);
            self.seen
                .borrow_mut()
                .by_name
                .insert(name.to_string(), ty.clone());
            ty
        });
        if constant.is_some() {
            return constant;
        }
        let site = ident.start_byte();
        if let Some(known) = self.seen.borrow().by_site.get(&site) {
            return known.clone();
        }
        let ty = self.library.file_scope_object_type(ident, source, macros);
        self.seen.borrow_mut().by_site.insert(site, ty.clone());
        ty
    }
}

/// The answers the analysis recorded: what a replay reads.
impl ConstantTypes for OperandTypes {
    fn constant_type_of(
        &self,
        ident: &Node,
        source: &str,
        _macros: &MacroConstantMap,
    ) -> Option<VarType> {
        self.by_name
            .get(get_text(ident, source).as_str())
            .cloned()
            .flatten()
            .or_else(|| self.by_site.get(&ident.start_byte()).cloned().flatten())
    }
}

/// The type of the identifier `ident` as an operand: a local's or a
/// parameter's declared type; for an enumerator or an object-like macro
/// that names a constant, the constant's type
/// ([`LibraryCalls::constant_var_type`]); or a file-scope object's declared
/// type ([`LibraryCalls::file_scope_object_type`]). `None` for anything
/// else, such as a name declared in the function whose type VRA does not
/// record.
fn typed_operand(
    ident: &Node,
    source: &str,
    macros: &MacroConstantMap,
    state: &RangeMap,
    local_types: &HashMap<String, VarType>,
    constants: &dyn ConstantTypes,
    names: &ShadowedNames,
) -> Option<VarType> {
    let key = names.key(ident, &get_text(ident, source)).into_owned();
    state
        .get(&key)
        .and_then(|t| t.var_type.clone())
        .or_else(|| local_types.get(&key).cloned())
        .or_else(|| constants.constant_type_of(ident, source, macros))
}

/// The common type of two promoted integer operands (C11 6.3.1.8p1), for
/// types known by signedness and width alone.
fn common_type(a: VarType, b: VarType) -> VarType {
    if a.is_signed == b.is_signed {
        return if a.bit_width >= b.bit_width { a } else { b };
    }
    let (unsigned, signed) = if a.is_signed { (b, a) } else { (a, b) };
    if unsigned.bit_width >= signed.bit_width {
        unsigned
    } else {
        signed
    }
}

/// The range a variable of `var_type` holds after storing `value`, whose
/// range is `raw`: saturated where `value` is computed in that same signed
/// type ([`arithmetic_type`]), otherwise converted, with an unsigned type
/// wrapping.
#[allow(clippy::too_many_arguments)]
fn stored_range(
    raw: ValueRange,
    var_type: &Option<VarType>,
    value: &Node,
    source: &str,
    macros: &MacroConstantMap,
    state: &RangeMap,
    local_types: &HashMap<String, VarType>,
    constants: &dyn ConstantTypes,
    names: &ShadowedNames,
) -> ValueRange {
    let Some(vt) = var_type else {
        return raw;
    };
    let type_of = |n: &Node| typed_operand(n, source, macros, state, local_types, constants, names);
    if vt.is_signed
        && vt.bit_width != 0
        && arithmetic_type(value, source, macros, &type_of)
            .is_some_and(|t| t.is_signed && t.bit_width == vt.bit_width)
    {
        clamp_to_type_range(raw, var_type)
    } else {
        convert_to_type_range(apply_unsigned_wrapping(raw, vt), vt)
    }
}

/// Process a declaration, extracting type and initial value range.
fn process_declaration_range(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
    state: &mut RangeMap,
    local_types: &HashMap<String, VarType>,
    constants: &dyn ConstantTypes,
    names: &ShadowedNames,
) {
    let var_type = extract_var_type_from_declaration(node, source, macros);

    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            if child.kind() == "init_declarator" {
                if let Some(declarator) = child.child_by_field_name("declarator") {
                    let var_name = get_declarator_name(&declarator, source);
                    if var_name.is_empty() {
                        continue;
                    }
                    let var_name = names.key_of_declarator(&declarator, &var_name).into_owned();
                    // Skip pointer/array declarators — we track integer ranges only
                    if is_pointer_or_array(&declarator) {
                        continue;
                    }

                    if let Some(value) = child.child_by_field_name("value") {
                        // Has initializer: try to evaluate it
                        let var_ranges =
                            extract_var_ranges_from_state(state, names, value.start_byte());
                        if let Some(raw_range) =
                            const_eval::try_evaluate_range(&value, source, macros, &var_ranges)
                        {
                            let range = stored_range(
                                raw_range,
                                &var_type,
                                &value,
                                source,
                                macros,
                                state,
                                local_types,
                                constants,
                                names,
                            );
                            state.insert(
                                var_name,
                                TypedRange {
                                    range,
                                    var_type: var_type.clone(),
                                },
                            );
                        } else if let Some(range) =
                            resolve_call_return_range(&value, source, summaries)
                        {
                            state.insert(
                                var_name,
                                TypedRange {
                                    range,
                                    var_type: var_type.clone(),
                                },
                            );
                        } else {
                            // Can't evaluate — use type range
                            let range = var_type
                                .as_ref()
                                .map(|t| t.full_range())
                                .unwrap_or(ValueRange::new(i64::MIN, i64::MAX));
                            state.insert(
                                var_name,
                                TypedRange {
                                    range,
                                    var_type: var_type.clone(),
                                },
                            );
                        }
                    } else {
                        // Uninitialized — use full type range
                        let range = var_type
                            .as_ref()
                            .map(|t| t.full_range())
                            .unwrap_or(ValueRange::new(i64::MIN, i64::MAX));
                        state.insert(
                            var_name,
                            TypedRange {
                                range,
                                var_type: var_type.clone(),
                            },
                        );
                    }
                }
            } else if is_plain_declarator(child.kind()) {
                // Plain declarator without initializer: `unsigned int data;`
                // tree-sitter C emits just an `identifier` (or `array_declarator`,
                // `pointer_declarator`, etc.) as a direct child of the declaration.
                let var_name = get_declarator_name(&child, source);
                if var_name.is_empty() || is_pointer_or_array(&child) {
                    continue;
                }
                let var_name = names.key_of_declarator(&child, &var_name).into_owned();
                let range = var_type
                    .as_ref()
                    .map(|t| t.full_range())
                    .unwrap_or(ValueRange::new(i64::MIN, i64::MAX));
                state.insert(
                    var_name,
                    TypedRange {
                        range,
                        var_type: var_type.clone(),
                    },
                );
            }
        }
    }
}

/// Returns true if this node kind represents a plain (non-initialized) declarator
/// that is a direct child of a declaration node.
fn is_plain_declarator(kind: &str) -> bool {
    matches!(
        kind,
        "identifier" | "array_declarator" | "pointer_declarator" | "function_declarator"
    )
}

/// Process an expression that may update ranges (assignments, increments).
fn process_expression_range(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
    state: &mut RangeMap,
    local_types: &HashMap<String, VarType>,
    constants: &dyn ConstantTypes,
    names: &ShadowedNames,
) {
    match node.kind() {
        "assignment_expression" => process_assignment_range(
            node,
            source,
            macros,
            summaries,
            state,
            local_types,
            constants,
            names,
        ),
        "update_expression" => process_update_range(node, source, state, names),
        "call_expression" => process_call_arg_widening_range(node, source, state, names),
        _ => {}
    }
}

/// `"assignment_expression"` case of [`process_expression_range`]: dispatch
/// on the assignment operator once the LHS is confirmed to be a plain
/// identifier.
fn process_assignment_range(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
    state: &mut RangeMap,
    local_types: &HashMap<String, VarType>,
    constants: &dyn ConstantTypes,
    names: &ShadowedNames,
) {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    if left.kind() != "identifier" {
        return;
    }
    let var_name = names.key(&left, &get_text(&left, source)).into_owned();
    let op = get_assignment_operator(node, source);
    let var_ranges = extract_var_ranges_from_state(state, names, right.start_byte());

    match op.as_str() {
        "=" => process_simple_assignment_range(
            &var_name,
            &right,
            source,
            macros,
            summaries,
            state,
            local_types,
            constants,
            &var_ranges,
            names,
        ),
        "+=" | "-=" | "*=" | "<<=" | ">>=" => process_compound_assignment_range(
            &var_name,
            &op,
            &right,
            source,
            macros,
            state,
            local_types,
            constants,
            &var_ranges,
            names,
        ),
        _ => {}
    }
}

/// `var = expr` case: evaluate the RHS as a constant range, else resolve a
/// known callee's return range, else widen to the variable's full type
/// range (can't evaluate — conservative fallback).
fn process_simple_assignment_range(
    var_name: &str,
    right: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
    state: &mut RangeMap,
    local_types: &HashMap<String, VarType>,
    constants: &dyn ConstantTypes,
    var_ranges: &VarRangeMap,
    names: &ShadowedNames,
) {
    if let Some(raw_range) = const_eval::try_evaluate_range(right, source, macros, var_ranges) {
        let var_type = state.get(var_name).and_then(|t| t.var_type.clone());
        let range = stored_range(
            raw_range,
            &var_type,
            right,
            source,
            macros,
            state,
            local_types,
            constants,
            names,
        );
        state.insert(var_name.to_string(), TypedRange { range, var_type });
        return;
    }
    if let Some(range) = resolve_call_return_range(right, source, summaries) {
        let var_type = state.get(var_name).and_then(|t| t.var_type.clone());
        state.insert(var_name.to_string(), TypedRange { range, var_type });
        return;
    }
    // Can't evaluate RHS — widen to type range.
    // Look up type from existing state first, then fall back to
    // local_types (for `int data;` without init).
    let existing = state.get(var_name);
    let var_type = existing
        .and_then(|e| e.var_type.clone())
        .or_else(|| local_types.get(var_name).cloned());
    let type_range = var_type
        .as_ref()
        .map(|t| t.full_range())
        .unwrap_or(ValueRange::new(i64::MIN, i64::MAX));
    state.insert(
        var_name.to_string(),
        TypedRange {
            range: type_range,
            var_type,
        },
    );
}

/// `var += expr` (and `-=`/`*=`/`<<=`) case: computed when the variable
/// has a range and the RHS evaluates; an RHS that does not, any other
/// operator, or a result past what i64 holds widens the variable to its
/// type.
#[allow(clippy::too_many_arguments)]
fn process_compound_assignment_range(
    var_name: &str,
    op: &str,
    right: &Node,
    source: &str,
    macros: &MacroConstantMap,
    state: &mut RangeMap,
    local_types: &HashMap<String, VarType>,
    constants: &dyn ConstantTypes,
    var_ranges: &VarRangeMap,
    names: &ShadowedNames,
) {
    let Some(cur) = state.get(var_name) else {
        return;
    };
    let Some(rhs_range) = const_eval::try_evaluate_range(right, source, macros, var_ranges) else {
        let var_type = cur.var_type.clone();
        widen_to_type(state, var_name, var_type);
        return;
    };
    let new_range = match op {
        "+=" => cur.range.add(&rhs_range),
        "-=" => cur.range.sub(&rhs_range),
        "*=" => cur.range.mul(&rhs_range),
        "<<=" => cur.range.shl(&rhs_range),
        _ => None,
    };
    let var_type = cur.var_type.clone();
    match new_range {
        Some(range) => {
            // `x OP= e` is `x = x OP e` with `x` evaluated once (C11
            // 6.5.16.2p3): computed in the common type of `x` and `e`, and
            // stored back into `x`'s type, so it saturates only where that
            // type is `x`'s own ([`stored_range`]).
            let computed_in = var_type.clone().and_then(|vt| {
                let int_bits = declared_width("int", macros);
                let x = promoted(vt, int_bits)?;
                if op == "<<=" {
                    return Some(x);
                }
                let e = arithmetic_type(right, source, macros, &|n| {
                    typed_operand(n, source, macros, state, local_types, constants, names)
                })?;
                Some(common_type(x, e))
            });
            let range = match &var_type {
                Some(vt)
                    if vt.is_signed
                        && vt.bit_width != 0
                        && computed_in
                            .is_some_and(|t| t.is_signed && t.bit_width == vt.bit_width) =>
                {
                    clamp_to_type_range(range, &var_type)
                }
                Some(vt) => convert_to_type_range(apply_unsigned_wrapping(range, vt), vt),
                None => range,
            };
            state.insert(var_name.to_string(), TypedRange { range, var_type });
        }
        // Past what i64 holds, or an operator not modelled (`/=`, `&=`,
        // `>>=`): the old range no longer bounds the value, which may be
        // anything its type holds.
        None => widen_to_type(state, var_name, var_type),
    }
}

/// Forget what is known of `var_name` beyond its type: its type's full
/// range, or every i64 when the type is unknown. Never no entry, which a
/// join would read as "no say" and fill from the other side
/// ([`join_range_maps`]).
fn widen_to_type(state: &mut RangeMap, var_name: &str, var_type: Option<VarType>) {
    let range = var_type
        .as_ref()
        .map_or(ValueRange::new(i64::MIN, i64::MAX), |vt| vt.full_range());
    state.insert(var_name.to_string(), TypedRange { range, var_type });
}

/// `"update_expression"` case of [`process_expression_range`]: `x++` / `x--`
/// / `++x` / `--x`.
fn process_update_range(node: &Node, source: &str, state: &mut RangeMap, names: &ShadowedNames) {
    let (var_node, op_text) = get_update_info(node, source, names);
    let Some(var_name) = var_node else { return };
    let Some(cur) = state.get(&var_name) else {
        return;
    };
    let delta = if op_text == "++" {
        ValueRange::exact(1)
    } else {
        ValueRange::exact(-1)
    };
    let var_type = cur.var_type.clone();
    match cur.range.add(&delta) {
        Some(range) => {
            let range = clamp_to_type_range(range, &var_type);
            state.insert(var_name, TypedRange { range, var_type });
        }
        None => widen_to_type(state, &var_name, var_type),
    }
}

/// Widen every `&var` handed to any call anywhere inside `node`.
///
/// [`process_call_arg_widening_range`] only ever ran for a call that was the
/// whole statement. A call nested in an assignment (`n = sscanf(s, "%d",
/// &x)`), a condition (`if (sscanf(s, "%d", &x) == 1)`) or a compound
/// assignment (`i += getVarint(p, &v)`) left its output arguments untouched,
/// so `x` kept whatever it was initialised to and a consumer proved
/// arithmetic on a file-derived value safe from `x == 0`.
fn widen_address_taken_call_args(
    node: &Node,
    source: &str,
    state: &mut RangeMap,
    names: &ShadowedNames,
) {
    if node.kind() == "call_expression" {
        process_call_arg_widening_range(node, source, state, names);
    }
    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            widen_address_taken_call_args(&child, source, state, names);
        }
    }
}

/// `"call_expression"` case of [`process_expression_range`]: any variable
/// passed as `&var` may be written to by the callee, so widen it to its
/// full type range (conservative).
fn process_call_arg_widening_range(
    node: &Node,
    source: &str,
    state: &mut RangeMap,
    names: &ShadowedNames,
) {
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    for i in 0..args.child_count() {
        let Some(arg) = args.child(i) else { continue };
        if arg.kind() != "pointer_expression" && arg.kind() != "unary_expression" {
            continue;
        }
        // Find the identifier inside &identifier
        for j in 0..arg.child_count() {
            let Some(inner) = arg.child(j) else { continue };
            if inner.kind() != "identifier" {
                continue;
            }
            let var_name = names.key(&inner, &get_text(&inner, source)).into_owned();
            if let Some(existing) = state.get(&var_name) {
                let var_type = existing.var_type.clone();
                let full_range = var_type
                    .as_ref()
                    .map(|t| t.full_range())
                    .unwrap_or(ValueRange::new(i64::MIN, i64::MAX));
                state.insert(
                    var_name,
                    TypedRange {
                        range: full_range,
                        var_type,
                    },
                );
            }
            break;
        }
    }
}

/// The file-scope objects a statement may write without naming them, as
/// [`FileScopeFacts`] reads the file: a call to a function that is not a
/// library function may write any of them, and once the address of one is
/// taken anywhere in the file, any call and any store or step through a
/// pointer may write it. Kept per function, with the keys of the function's
/// own locals that are plain names, which are no file-scope object's. A
/// `static` local outlives each call as a file-scope object does, so a call
/// of the function itself may write it too.
#[derive(Debug, Default)]
pub(crate) struct FileScopeWrites {
    /// The file's facts, read the first time a state holds a file-scope
    /// key: a function that never names one never asks.
    facts: std::sync::OnceLock<Arc<FileScopeFacts>>,
    local_keys: HashSet<String>,
    /// The keys of the function's `static` locals.
    static_keys: HashSet<String>,
    /// The function's start byte, for [`FileScopeFacts::may_write_by_name`].
    func_start: usize,
    /// The function's name, for telling a call of itself.
    func_name: Option<String>,
}

impl FileScopeWrites {
    fn of_function(func: &Node, source: &str, names: &ShadowedNames) -> Self {
        let mut local_keys = HashSet::new();
        let mut static_keys = HashSet::new();
        for (id, name) in function_locals(func, source) {
            let key = names.key_of_local(id, &name).into_owned();
            if declared_static_at(func, id, source) {
                static_keys.insert(key.clone());
            }
            local_keys.insert(key);
        }
        FileScopeWrites {
            facts: std::sync::OnceLock::new(),
            local_keys,
            static_keys,
            func_start: func.start_byte(),
            func_name: lang_parsing_substrate::calls::get_function_name(*func, source),
        }
    }

    /// Whether the state's `key` may be a file-scope object's: a plain name
    /// that is no local of the function.
    fn file_scope(&self, key: &str) -> bool {
        !key.is_empty()
            && !key.starts_with(|c: char| c.is_ascii_digit())
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !self.local_keys.contains(key)
    }

    /// Widen every file-scope object `node` may write without naming it to
    /// its type's range, before the statement's own effect. A `const`
    /// object is left alone.
    fn widen_written(&self, node: &Node, source: &str, state: &mut RangeMap) {
        let holds_static = state.keys().any(|k| self.static_keys.contains(k));
        if !holds_static && !state.keys().any(|k| self.file_scope(k)) {
            return;
        }
        let facts = self
            .facts
            .get_or_init(|| nonzero_facts::file_scope_facts(node, source));
        let writes = facts.writes_under(node, source, self.func_name.as_deref());
        if holds_static && writes.recursive {
            let written: Vec<String> = state
                .keys()
                .filter(|k| self.static_keys.contains(*k))
                .cloned()
                .collect();
            for key in written {
                let var_type = state.get(&key).and_then(|c| c.var_type.clone());
                widen_to_type(state, &key, var_type);
            }
        }
        if !writes.by_name && !writes.through_pointer {
            return;
        }
        let written: Vec<String> = state
            .keys()
            .filter(|k| {
                self.file_scope(k)
                    && !facts.constant.contains(*k)
                    && ((writes.by_name
                        && facts.may_write_by_name(k, self.func_start, writes.recursive))
                        || (writes.through_pointer && facts.addressed.contains(*k)))
            })
            .cloned()
            .collect();
        for key in written {
            let var_type = state.get(&key).and_then(|c| c.var_type.clone());
            widen_to_type(state, &key, var_type);
        }
    }
}

/// Whether the local of `func` whose declared identifier starts at byte `id`
/// is declared with the `static` storage class.
fn declared_static_at(func: &Node, id: usize, source: &str) -> bool {
    let mut node = func.descendant_for_byte_range(id, id);
    while let Some(n) = node {
        if n.kind() == "declaration" {
            return n.children(&mut n.walk()).any(|c| {
                c.kind() == "storage_class_specifier"
                    && c.utf8_text(source.as_bytes()).is_ok_and(|t| t == "static")
            });
        }
        if matches!(n.kind(), "parameter_declaration" | "function_definition") {
            return false;
        }
        node = n.parent();
    }
    false
}

/// Whether `lvalue` is `*p` (under any parentheses): a store to the whole
/// object `p` points at, not an element or a member of it.
fn is_dereference(lvalue: &Node) -> bool {
    let mut n = *lvalue;
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(inner) => n = inner,
            None => return false,
        }
    }
    n.kind() == "pointer_expression"
        && n.child_by_field_name("operator")
            .is_some_and(|op| op.kind() == "*")
}

/// Apply every write `node` makes through a pointer to the locals it may
/// reach ([`AddressTakenLocals`]), before the statement's own effect.
///
/// A name-keyed state changes a variable only where it is assigned by name,
/// so `int *q = &x; *q = read_untrusted();` left `x` at its old value and a
/// consumer proved a division by it safe. A plain store (`*q = v`) through a
/// pointer of the target's own type may or may not reach the target (another
/// path may have pointed `q` elsewhere), so the target keeps its old range
/// joined with the stored value's; any other write (a compound assignment,
/// `++`/`--`, a store through a pointer of another type, a store whose value
/// has no range, a callee handed the pointer) leaves only the type's range.
/// A call also does that to every local whose address escaped.
fn apply_pointer_writes(
    node: &Node,
    statement: usize,
    source: &str,
    macros: &MacroConstantMap,
    state: &mut RangeMap,
    aliases: &AddressTakenLocals,
    names: &ShadowedNames,
) {
    match node.kind() {
        "assignment_expression" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                if let Some(base) = store_base(&left) {
                    let plain = get_assignment_operator(node, source) == "=";
                    // `*q = v` through a pointer that holds one local's
                    // address and nothing else replaces that local's value;
                    // through one that may point elsewhere, it may not.
                    // Only a store that runs whenever the statement does:
                    // the statement's own expression, not one under `&&`,
                    // `?:`, a comma or a statement expression inside it.
                    let whole_statement = node.id() == statement
                        || node.parent().is_some_and(|p| {
                            p.kind() == "expression_statement" && p.id() == statement
                        });
                    let sole = (plain && whole_statement && is_dereference(&left))
                        .then(|| aliases.sole_store_target(&base, source))
                        .flatten();
                    let stored = if plain {
                        let var_ranges =
                            extract_var_ranges_from_state(state, names, right.start_byte());
                        const_eval::try_evaluate_range(&right, source, macros, &var_ranges)
                    } else {
                        None
                    };
                    for local in aliases.store_targets(&base, source) {
                        let target = names.key_of_local(local, aliases.name(local)).into_owned();
                        let Some(cur) = state.get(&target) else {
                            continue;
                        };
                        let var_type = cur.var_type.clone();
                        match stored {
                            Some(r) if aliases.stores_own_type(&base, local) => {
                                let r = match &var_type {
                                    Some(vt) => clamp_to_type_range(
                                        apply_unsigned_wrapping(r, vt),
                                        &var_type,
                                    ),
                                    None => r,
                                };
                                let range = if sole == Some(local) {
                                    r
                                } else {
                                    join_range(&cur.range, &r)
                                };
                                state.insert(target, TypedRange { range, var_type });
                            }
                            _ => widen_to_type(state, &target, var_type),
                        }
                    }
                }
            }
        }
        "update_expression" => {
            if let Some(base) = node
                .child_by_field_name("argument")
                .and_then(|arg| store_base(&arg))
            {
                for local in aliases.store_targets(&base, source) {
                    let target = names.key_of_local(local, aliases.name(local));
                    if let Some(cur) = state.get(target.as_ref()) {
                        let var_type = cur.var_type.clone();
                        widen_to_type(state, &target, var_type);
                    }
                }
            }
        }
        "call_expression" => {
            let mut reached: HashSet<LocalId> = aliases.escaped().collect();
            if let Some(args) = node.child_by_field_name("arguments") {
                for i in 0..args.named_child_count() {
                    if let Some(arg) = args.named_child(i) {
                        reached.extend(aliases.argument_targets(&arg, source));
                    }
                }
            }
            // Each local by its own key: a block's `x` and the `x` it hides
            // are two entries ([`ShadowedNames`]).
            let targets: HashSet<Cow<str>> = reached
                .into_iter()
                .map(|l| names.key_of_local(l, aliases.name(l)))
                .collect();
            for target in targets {
                if let Some(cur) = state.get(target.as_ref()) {
                    let var_type = cur.var_type.clone();
                    widen_to_type(state, &target, var_type);
                }
            }
        }
        _ => {}
    }
    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            apply_pointer_writes(&child, statement, source, macros, state, aliases, names);
        }
    }
}

// ---------------------------------------------------------------------------
// Edge refinement
// ---------------------------------------------------------------------------

/// Information extracted from a condition for range edge refinement.
struct RangeConditionInfo {
    var_name: String,
    true_range: Option<ValueRange>,
    false_range: Option<ValueRange>,
}

/// The predecessor's condition and the truth value it has along `edge_kind`:
/// a `TrueBranch` or `FalseBranch` of an `if`, `while` or `for`, and the back
/// edge of a `do` loop, which the CFG wires from the condition block to the
/// body. `do { ... } while (c)` re-enters the body only when `c` holds, so
/// that edge narrows as `while (c)` narrows on entry. Any other edge has
/// none.
fn edge_condition<'a>(
    pred_id: BlockId,
    edge_kind: &CfgEdge,
    cfg: &FunctionCfg,
    body: &Node<'a>,
) -> Option<(Node<'a>, bool)> {
    let (start, end) = cfg.get_block(pred_id)?.condition_range?;
    let cond_node = find_node_at_range(body, start, end)?;
    match edge_kind {
        CfgEdge::TrueBranch => Some((cond_node, true)),
        CfgEdge::FalseBranch => Some((cond_node, false)),
        // `find_node_at_range` falls back to the nearest enclosing node, so
        // the do loop's own condition is asked for by exact span.
        CfgEdge::BackEdge => {
            let exact = cond_node.start_byte() == start && cond_node.end_byte() == end;
            let loop_node = cond_node.parent().filter(|p| p.kind() == "do_statement")?;
            let own = loop_node.child_by_field_name("condition") == Some(cond_node);
            (exact && own).then_some((cond_node, true))
        }
        _ => None,
    }
}

/// Return true if this branch edge is provably dead because the predecessor's
/// condition evaluates to a compile-time constant that contradicts the edge
/// direction. Uses only macro/literal evaluation (empty VarRangeMap) so that
/// only genuine compile-time constants (e.g. `if(1)`, `if(staticTrue)`) are
/// pruned, not runtime-narrowed ranges.
fn is_dead_constant_edge(
    pred_id: BlockId,
    edge_kind: &CfgEdge,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    macros: &MacroConstantMap,
) -> bool {
    let Some((cond_node, is_true)) = edge_condition(pred_id, edge_kind, cfg, body) else {
        return false;
    };
    let is_false = !is_true;
    // Evaluate with empty var-ranges: only compile-time constants are resolved
    let empty = VarRangeMap::new();
    if let Some(val) = const_eval::try_evaluate_range(&cond_node, source, macros, &empty) {
        // Only act on definite constants (min == max)
        if val.min == val.max {
            let c = val.min;
            if is_true && c == 0 {
                return true; // always-false condition → true branch never taken
            }
            if is_false && c != 0 {
                return true; // always-true condition → false branch never taken
            }
        }
    }
    false
}

/// Apply edge refinement: given a predecessor's exit ranges and the edge type,
/// refine ranges based on the predecessor's condition.
fn apply_range_edge_refinement(
    pred_exit: &RangeMap,
    pred_id: BlockId,
    edge_kind: &CfgEdge,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    macros: &MacroConstantMap,
    names: &ShadowedNames,
    library: &LibraryCalls<'_>,
) -> Option<RangeMap> {
    let mut state = pred_exit.clone();

    let Some((cond_node, is_true)) = edge_condition(pred_id, edge_kind, cfg, body) else {
        return Some(state);
    };

    let infos = parse_range_conditions(&cond_node, source, macros, &state, names, library);

    for info in &infos {
        let refinement = if is_true {
            &info.true_range
        } else {
            &info.false_range
        };

        if let Some(ref_range) = refinement {
            if let Some(existing) = state.get(&info.var_name) {
                match intersect_range(&existing.range, ref_range) {
                    Some(narrowed) => {
                        let mut updated = existing.clone();
                        updated.range = narrowed;
                        state.insert(info.var_name.clone(), updated);
                    }
                    // No value satisfies both the incoming range and this
                    // edge's condition, so the edge cannot be taken. Carrying
                    // the incoming range in would be worse than knowing
                    // nothing: it hands a definite value to a program point
                    // that never executes, and a definite-claim channel then
                    // asserts instead of abstaining.
                    None => return None,
                }
            }
        }
    }

    Some(state)
}

/// Parse a condition AST node and extract range refinement info for all
/// variables mentioned in comparisons.
fn parse_range_conditions(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    state: &RangeMap,
    names: &ShadowedNames,
    library: &LibraryCalls<'_>,
) -> Vec<RangeConditionInfo> {
    match node.kind() {
        "parenthesized_expression" => {
            if let Some(inner) = node.child(1) {
                return parse_range_conditions(&inner, source, macros, state, names, library);
            }
            Vec::new()
        }
        "binary_expression" => {
            let op = get_operator_text(node, source);
            match op.as_str() {
                "&&" => {
                    // A && B: true = intersect(A.true, B.true), false = join(A.false, B.false)
                    let left = node.child_by_field_name("left");
                    let right = node.child_by_field_name("right");
                    let left_infos = left
                        .map(|l| parse_range_conditions(&l, source, macros, state, names, library))
                        .unwrap_or_default();
                    let right_infos = right
                        .map(|r| parse_range_conditions(&r, source, macros, state, names, library))
                        .unwrap_or_default();

                    merge_compound_conditions(&left_infos, &right_infos, true)
                }
                "||" => {
                    // A || B: true = join(A.true, B.true), false = intersect(A.false, B.false)
                    let left = node.child_by_field_name("left");
                    let right = node.child_by_field_name("right");
                    let left_infos = left
                        .map(|l| parse_range_conditions(&l, source, macros, state, names, library))
                        .unwrap_or_default();
                    let right_infos = right
                        .map(|r| parse_range_conditions(&r, source, macros, state, names, library))
                        .unwrap_or_default();

                    merge_compound_conditions(&left_infos, &right_infos, false)
                }
                "<" | "<=" | ">" | ">=" | "==" | "!=" => {
                    parse_comparison_condition(node, source, macros, state, names, library)
                }
                _ => Vec::new(),
            }
        }
        "unary_expression" => {
            // Handle !expr
            let op = node
                .child_by_field_name("operator")
                .or_else(|| node.child(0));
            if let Some(op_node) = op {
                if get_text(&op_node, source) == "!" {
                    if let Some(arg) = node
                        .child_by_field_name("argument")
                        .or_else(|| node.child(1))
                    {
                        // Negate: swap true/false ranges
                        let inner =
                            parse_range_conditions(&arg, source, macros, state, names, library);
                        return inner
                            .into_iter()
                            .map(|info| RangeConditionInfo {
                                var_name: info.var_name,
                                true_range: info.false_range,
                                false_range: info.true_range,
                            })
                            .collect();
                    }
                }
            }
            Vec::new()
        }
        "identifier" => {
            // Bare `if (x)` — means x != 0
            let var_name = names.key(node, &get_text(node, source)).into_owned();
            if state.contains_key(&var_name) {
                let existing = &state[&var_name].range;
                // True branch: x != 0
                let true_range = if existing.min == 0 {
                    Some(ValueRange::new(1, existing.max))
                } else {
                    Some(*existing)
                };
                // False branch: x == 0
                let false_range = Some(ValueRange::exact(0));
                vec![RangeConditionInfo {
                    var_name,
                    true_range,
                    false_range,
                }]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

/// Parse a single comparison (e.g. `x < N`, `x == 0`, `x != 0`).
fn parse_comparison_condition(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    state: &RangeMap,
    names: &ShadowedNames,
    library: &LibraryCalls<'_>,
) -> Vec<RangeConditionInfo> {
    let left = match node.child_by_field_name("left") {
        Some(n) => n,
        None => return Vec::new(),
    };
    let right = match node.child_by_field_name("right") {
        Some(n) => n,
        None => return Vec::new(),
    };
    let op = get_operator_text(node, source);

    let var_ranges = extract_var_ranges_from_state(state, names, node.start_byte());

    // Try both orientations: var OP const and const OP var
    let mut results = Vec::new();

    // Case 1: identifier on left, evaluable expression on right
    // The square-root form first: the evaluator reads a cast of a value it
    // cannot compute as the whole range of the cast's type.
    let bound_of = |side: &Node| {
        truncated_square_root(side, source, macros, library)
            .or_else(|| const_eval::try_evaluate_range(side, source, macros, &var_ranges))
    };
    // A signed variable compared in an unsigned type (`x >= 0u`) is
    // compared as a converted value, which bounds it only as
    // `unsigned_comparison_info` reads.
    let comparison_info = |var: &Node, var_name: String, op: &str, bound: ValueRange| {
        if library.compares_signed_var_unsigned(node, var, source) {
            library
                .keeps_order_against_unsigned(var, bound, source)
                .then(|| unsigned_comparison_info(var_name, op, bound, state))
                .flatten()
        } else {
            make_comparison_info(var_name, op, bound, state, false)
        }
    };
    if let Some(var_name) = extract_simple_var(&left, source, names) {
        if let Some(bound) = bound_of(&right) {
            if let Some(info) = comparison_info(&left, var_name, &op, bound) {
                results.push(info);
            }
        }
    }

    // Case 2: evaluable expression on left, identifier on right (reversed)
    if let Some(var_name) = extract_simple_var(&right, source, names) {
        if let Some(bound) = bound_of(&left) {
            if let Some(info) = comparison_info(&right, var_name, reversed(&op), bound) {
                results.push(info);
            }
        }
    }

    // `abs(v) <= B`, in either operand order: the true edge bounds `v` on
    // both sides. The false edge says only that `v` is outside an interval,
    // which a single range cannot hold, so it narrows nothing.
    for (call, bound_side, op) in [(left, right, op.as_str()), (right, left, reversed(&op))] {
        if !matches!(op, "<=" | "<") {
            continue;
        }
        // The call side first: reading the bound types every part of it,
        // which is wasted on a comparison with no library `abs` in it.
        let Some(var_name) = absolute_value_operand(&call, source, state, names, library) else {
            continue;
        };
        // A bound with a floating operand is not read: the evaluator
        // truncates `0.5 * 400` to 0.
        let Some(bound) =
            truncated_square_root(&bound_side, source, macros, library).or_else(|| {
                free_of_floating(&bound_side, source, library)
                    .then(|| {
                        const_eval::try_evaluate_range(&bound_side, source, macros, &var_ranges)
                    })
                    .flatten()
            })
        else {
            continue;
        };
        let magnitude = match op {
            "<=" => bound.max,
            "<" => bound.max.saturating_sub(1),
            _ => continue,
        };
        if magnitude < 0 {
            continue;
        }
        results.push(RangeConditionInfo {
            var_name,
            true_range: Some(ValueRange::new(-magnitude, magnitude)),
            false_range: None,
        });
    }

    results
}

/// What `var OP K` says of a signed variable when the comparison converts
/// it to an unsigned type, for a constant `K` its type holds
/// ([`LibraryCalls::keeps_order_against_unsigned`]). A negative value
/// converts to one above every such `K` (it gains at least `2^N` and loses
/// at most `2^(N-1)`), so `==` and `!=` mean what they do in the
/// variable's type, `x < K` and `x <= K` hold only for a value in
/// `[0, K)` or `[0, K]`, and the false edges of `>` and `>=` the same;
/// the true edges of `>` and `>=`, and the false edges of `<` and `<=`, are
/// also taken by every negative value, so they narrow nothing.
fn unsigned_comparison_info(
    var_name: String,
    op: &str,
    bound: ValueRange,
    state: &RangeMap,
) -> Option<RangeConditionInfo> {
    let info = make_comparison_info(var_name, op, bound, state, false)?;
    let non_negative = |range: ValueRange| ValueRange::new(range.min.max(0), range.max);
    match op {
        "==" | "!=" => Some(info),
        "<" | "<=" => Some(RangeConditionInfo {
            true_range: info.true_range.map(non_negative),
            false_range: None,
            ..info
        }),
        ">" | ">=" => Some(RangeConditionInfo {
            true_range: None,
            false_range: info.false_range.map(non_negative),
            ..info
        }),
        _ => None,
    }
}

/// The comparison `a OP b` read as `b OP' a`.
fn reversed(op: &str) -> &str {
    match op {
        "<" => ">",
        "<=" => ">=",
        ">" => "<",
        ">=" => "<=",
        other => other,
    }
}

/// The absolute-value functions of `<stdlib.h>` and the type of the
/// parameter each takes (C11 7.22.6.1).
use crate::utility::cert_c::absolute_value::{self, IntegerValues};

/// The spelling of a library absolute-value function's parameter type.
fn parameter_spelling(rank: crate::utility::cert_c::data_model::Rank) -> &'static str {
    use crate::utility::cert_c::data_model::Rank;
    match rank {
        Rank::Long => "long",
        Rank::LongLong => "long long",
        _ => "int",
    }
}

/// Which of [`absolute_value::FUNCTIONS`], and `sqrt`, name the library's
/// function in one file: none whose name the project defines (it has a
/// summary), this file defines or declares `static`, or a `#define` in this
/// file or in any scanned file or header makes a macro. A call still has to
/// resolve, where it stands, to a function or to nothing, never to an
/// object of that name, a pointer to a function among them (ADR-0006).
/// `sqrt` is credited only where the environment makes it the correctly
/// rounded binary64 square root (`iec_60559_sqrt`). Built once per file.
pub(crate) struct LibraryCalls<'a> {
    /// Where `abs`, `labs`, `llabs` and `sqrt` name the library's functions
    /// in the file ([`absolute_value::LibraryNames`]).
    names: absolute_value::LibraryNames,
    /// Whether a `sqrt` the file may call is the library's correctly
    /// rounded one: the environment makes it so and the name is the
    /// library's somewhere.
    sqrt: bool,
    /// The integer facts the types a guard converts through are read with.
    facts: crate::settings::IntFacts,
    /// The types the file sees, which typedef names, enumerations and any
    /// order of type specifiers are read through ([`expr_type`]); `None`
    /// credits nothing that needs a type.
    ///
    /// [`expr_type`]: crate::utility::cert_c::expr_type::expr_type
    types: Option<crate::utility::cert_c::expr_type::TypeEnv<'a>>,
    /// The integer constant expression test for the file, built on first
    /// use from `constant_tables`.
    constants: Option<ConstantReader<'a>>,
    /// The file's scopes, which resolve an identifier to its declaration
    /// through an index of the tree built on the first resolution
    /// ([`Self::file_scope_object_type`]); `None` where no tree was given.
    scopes: Option<crate::utility::cert_c::ast_utils::ScopeDeclarations<'a>>,
}

/// What a `sqrt` operand's integer constant expression test is built
/// from, and the test once built: only a file with a `sqrt` guard pays
/// for it.
struct ConstantReader<'a> {
    root: Node<'a>,
    source: &'a str,
    project: Option<&'a crate::analyze::context::ProjectContext>,
    tables: &'a std::cell::OnceCell<crate::utility::cert_c::constant_expression::ProjectTables>,
    test: std::cell::OnceCell<
        crate::utility::cert_c::constant_expression::ConstantExpressions<'a, 'a>,
    >,
}

impl<'a> ConstantReader<'a> {
    /// Whether `node` may be an integer constant expression (C11 6.6p6):
    /// not when the test finds it is not one. A name nothing in the file or
    /// project defines is unknown to the test, as `<limits.h>`'s `SHRT_MAX`
    /// is; the constant evaluator reads such a name only from the data
    /// model's own limits.
    fn may_be_integer_constant(&self, node: &Node) -> bool {
        use crate::utility::cert_c::constant_expression::Constness;
        self.with_test(node, |test, node| {
            test.integer_constant_expression(&node) != Constness::NotConstant
        })
        .unwrap_or(false)
    }

    /// The type of the integer constant `node` from its spelling, its
    /// enumerator or its macro's replacement list
    /// ([`ConstantExpressions::constant_type`]); `None` for anything else.
    ///
    /// [`ConstantExpressions::constant_type`]: crate::utility::cert_c::constant_expression::ConstantExpressions::constant_type
    fn constant_type(
        &self,
        node: &Node,
        facts: crate::settings::IntFacts,
    ) -> Option<crate::utility::cert_c::expr_type::CType> {
        self.with_test(node, |test, node| test.constant_type(&node, facts))
            .flatten()
    }

    /// `answer` of the file's test and the node of its tree that is `node`.
    fn with_test<T>(
        &self,
        node: &Node,
        answer: impl FnOnce(
            &crate::utility::cert_c::constant_expression::ConstantExpressions<'a, 'a>,
            Node<'a>,
        ) -> T,
    ) -> Option<T> {
        use crate::utility::cert_c::constant_expression::{ConstantExpressions, ProjectTables};
        // The same node, reached from the root the test holds: the test is
        // typed by that tree's lifetime, which the caller's node need not
        // share, so it is found again by its byte range and kind.
        let mut found = self
            .root
            .descendant_for_byte_range(node.start_byte(), node.end_byte());
        while let Some(n) = found {
            if n.kind_id() == node.kind_id() && n.byte_range() == node.byte_range() {
                break;
            }
            found = n.parent().filter(|p| p.byte_range() == node.byte_range());
        }
        let node = found?;
        let test = self.test.get_or_init(|| {
            let tables = self.tables.get_or_init(|| {
                self.project
                    .map(ProjectTables::from_context)
                    .unwrap_or_default()
            });
            ConstantExpressions::new(self.root, self.source, tables)
        });
        Some(answer(test, node))
    }
}

impl<'a> LibraryCalls<'a> {
    /// The type of the integer constant `node` names, an enumerator or an
    /// object-like macro ([`ConstantReader::constant_type`]), as signedness
    /// and width ([`operand_var_type`]): an enumerator is an `int` (C11
    /// 6.7.2.2p3), and a macro has its replacement's type, `10u` unsigned.
    /// `None` where no constant reader was built or the width is open.
    fn constant_var_type(&self, node: &Node, macros: &MacroConstantMap) -> Option<VarType> {
        let ty = self.constants.as_ref()?.constant_type(node, self.facts)?;
        operand_var_type(&ty, macros)
    }

    /// The type of the object the identifier `ident` names, where its
    /// declaration is at file scope (`static const int K = 4;`), as
    /// [`operand_var_type`] reads it. `None` for a name declared in a
    /// function, whose type the function's own analysis records or leaves
    /// out, and where no type environment was built.
    fn file_scope_object_type(
        &self,
        ident: &Node,
        source: &str,
        macros: &MacroConstantMap,
    ) -> Option<VarType> {
        use crate::utility::cert_c::ast_utils;
        let env = self.types.as_ref()?;
        let name = get_text(ident, source);
        // Resolved once, through the file's index where `ident` is in it.
        let (decl, declarator) = match self
            .scopes
            .as_ref()
            .and_then(|s| s.resolve_identifier_declarator_indexed(ident, &name, source))
        {
            Some(resolved) => resolved?,
            None => ast_utils::resolve_identifier_declarator(ident, &name, source)?,
        };
        if decl.kind() != "declaration" || !ast_utils::at_file_scope(&decl) {
            return None;
        }
        let ty =
            crate::utility::cert_c::expr_type::declaration_type(&decl, &declarator, source, env)?;
        operand_var_type(&ty, macros)
    }

    /// Whether the comparison `comparison` converts the signed variable
    /// `var` to an unsigned type before comparing it
    /// ([`absolute_value::compares_in_signed_type`]): `x >= 0u` holds for
    /// every `x`, so it narrows nothing. False where a type is not known,
    /// which narrows as before ([`absolute_value::comparison_signedness`]).
    fn compares_signed_var_unsigned(&self, comparison: &Node, var: &Node, source: &str) -> bool {
        let Some(env) = self.types.as_ref() else {
            return false;
        };
        let values_of = |n: &Node| {
            crate::utility::cert_c::expr_type::expr_type(n, source, env)
                .and_then(|ty| IntegerValues::of(&ty, self.facts))
        };
        // An operand the type reader cannot type may be a macro constant
        // (`#define ULIM 5u`) or an enumerator, typed from what it is.
        let operand_values = |n: &Node| {
            values_of(n).or_else(|| {
                let constants = self.constants.as_ref()?;
                IntegerValues::of(&constants.constant_type(n, self.facts)?, self.facts)
            })
        };
        values_of(var).is_some_and(|v| v.signed == Some(true))
            && absolute_value::comparison_signedness(
                comparison,
                source,
                self.facts,
                &operand_values,
            ) == Some(false)
    }

    /// Whether `bound` is one constant `K` that the type of the signed
    /// variable `var` holds on every implementation the facts allow
    /// (`0 <= K <= max`, [`IntegerValues::guaranteed_bounds`]), so that
    /// comparing `var` with `K` in an unsigned type orders it as
    /// [`unsigned_comparison_info`] reads.
    fn keeps_order_against_unsigned(&self, var: &Node, bound: ValueRange, source: &str) -> bool {
        let Some(env) = self.types.as_ref() else {
            return false;
        };
        let maximum = crate::utility::cert_c::expr_type::expr_type(var, source, env)
            .and_then(|ty| IntegerValues::of(&ty, self.facts))
            .and_then(IntegerValues::guaranteed_bounds)
            .map(|(_, max)| max);
        bound.min == bound.max
            && bound.min >= 0
            && maximum.is_some_and(|max| i128::from(bound.max) <= max)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn of_file(
        root: &Node<'a>,
        source: &'a str,
        summaries: &(impl SummaryLookup + ?Sized),
        project: Option<&'a crate::analyze::context::ProjectContext>,
        visible: &'a crate::analyze::context::VisibleTypes,
        constant_tables: &'a std::cell::OnceCell<
            crate::utility::cert_c::constant_expression::ProjectTables,
        >,
        facts: crate::settings::IntFacts,
        iec_60559_sqrt: bool,
        file_path: Option<&std::path::Path>,
    ) -> Self {
        Self::of_file_with(
            root,
            source,
            summaries,
            &project
                .map(absolute_value::ProjectLibraryMacros::of)
                .unwrap_or_default(),
            project,
            visible,
            constant_tables,
            facts,
            iec_60559_sqrt,
            file_path,
        )
    }

    /// [`Self::of_file`] with the project's library macros given: for a
    /// caller that kept them, and the constant tables (`constant_tables`
    /// already set), from a context it no longer holds, so `project` is
    /// `None`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn of_file_with(
        root: &Node<'a>,
        source: &'a str,
        summaries: &(impl SummaryLookup + ?Sized),
        library_macros: &absolute_value::ProjectLibraryMacros,
        project: Option<&'a crate::analyze::context::ProjectContext>,
        visible: &'a crate::analyze::context::VisibleTypes,
        constant_tables: &'a std::cell::OnceCell<
            crate::utility::cert_c::constant_expression::ProjectTables,
        >,
        facts: crate::settings::IntFacts,
        iec_60559_sqrt: bool,
        file_path: Option<&std::path::Path>,
    ) -> Self {
        let names = absolute_value::LibraryNames::of(
            root,
            source,
            &["abs", "labs", "llabs", "sqrt"],
            |name| {
                summaries
                    .get(name)
                    .is_some_and(|summary| !summary.has_internal_linkage)
            },
            library_macros,
            file_path,
        );
        Self {
            sqrt: iec_60559_sqrt && names.library_somewhere("sqrt"),
            names,
            facts,
            types: Some(crate::utility::cert_c::expr_type::TypeEnv::visible(
                visible, facts,
            )),
            scopes: root
                .parent()
                .is_none()
                .then(|| crate::utility::cert_c::ast_utils::ScopeDeclarations::indexed(*root)),
            constants: Some(ConstantReader {
                root: *root,
                source,
                project,
                tables: constant_tables,
                test: std::cell::OnceCell::new(),
            }),
        }
    }

    /// Credits no library call: for an analysis given no file context.
    fn none(facts: crate::settings::IntFacts) -> Self {
        Self {
            names: absolute_value::LibraryNames::default(),
            sqrt: false,
            facts,
            types: None,
            constants: None,
            scopes: None,
        }
    }

    /// The parameter type of the library's absolute-value function `name`,
    /// when a call of it at byte `at` is the library's.
    fn absolute_value_parameter(&self, name: &str, at: usize) -> Option<&'static str> {
        let rank = absolute_value::parameter_rank(name)?;
        self.names
            .library_at(name, at)
            .then(|| parameter_spelling(rank))
    }

    /// The integer type `spelling` names, with its signedness (`true` for
    /// unsigned), under these facts ([`IntFacts::spelled_width`]). Plain
    /// `char`, whose signedness is the implementation's, is `None`, as is
    /// anything that is not an integer type.
    fn integer_type(&self, spelling: &str) -> Option<IntegerValues> {
        let words: Vec<&str> = spelling
            .split_whitespace()
            .filter(|w| !matches!(*w, "const" | "volatile"))
            .collect();
        let canonical = words.join(" ");
        if canonical == "char" {
            return None;
        }
        self.facts
            .spelled_width(&canonical)
            .map(|(unsigned, width)| IntegerValues {
                signed: Some(!unsigned),
                width,
            })
            .or_else(|| {
                let ty = crate::utility::cert_c::expr_type::classify_spelling(
                    &canonical,
                    self.types.as_ref()?,
                )?;
                self.integer_width(&ty)
            })
    }

    /// The signedness (`true` for unsigned) and width of the integer type
    /// `ty`, under these facts. Plain `char`, an enumeration (whose
    /// compatible type is the implementation's) and any other type are
    /// `None`.
    fn integer_width(
        &self,
        ty: &crate::utility::cert_c::expr_type::CType,
    ) -> Option<IntegerValues> {
        IntegerValues::of(ty, self.facts).filter(|values| values.signed.is_some())
    }

    /// The type of the expression `node`, when the file's types say.
    fn expression_type(
        &self,
        node: &Node,
        source: &str,
    ) -> Option<crate::utility::cert_c::expr_type::CType> {
        crate::utility::cert_c::expr_type::expr_type(node, source, self.types.as_ref()?)
    }

    /// The values every implementation's integer type `spelling` holds, from
    /// the width the facts fix or else the least ISO C allows (C11
    /// 5.2.4.2.1), capped at `i64`. A signed type's range is symmetric about
    /// zero, so its most negative value, whose absolute value may not be
    /// representable (C11 7.22.6.1p2), is left out.
    fn symmetric_range(&self, spelling: &str) -> Option<ValueRange> {
        let values = self.integer_type(spelling)?;
        let bits = values.width.min;
        Some(if values.signed == Some(false) {
            ValueRange::new(
                0,
                if bits >= 63 {
                    i64::MAX
                } else {
                    (1i64 << bits) - 1
                },
            )
        } else {
            let max = if bits >= 64 {
                i64::MAX
            } else {
                (1i64 << (bits - 1)) - 1
            };
            ValueRange::new(-max, max)
        })
    }

    /// The conversion rank of the signed integer type `spelling` (C11
    /// 6.3.1.1p1), when the facts fix it: `None` for an unsigned type.
    fn signed_rank(&self, spelling: &str) -> Option<crate::utility::cert_c::data_model::Rank> {
        let values = self.integer_type(spelling)?;
        if values.signed != Some(true) {
            return None;
        }
        values.width.rank
    }
}

/// The variable `call` takes the absolute value of, when `call` is a call
/// of the library's `abs`, `labs` or `llabs` whose argument is that
/// variable, through parentheses and casts that keep its value. Each cast
/// keeps it when its type is a signed type of no lesser rank than the
/// variable's (C11 6.2.5p8) or holds every value the variable may have
/// here; the function's parameter type must hold every one of them in the
/// symmetric range, since `abs` of the most negative value is undefined
/// (C11 7.22.6.1p2) and an `int` of full range may hold it. A conversion
/// from an unsigned type to a signed one along the way must keep every
/// value of the unsigned type ([`keeps_every_value`]). Only then is
/// `abs(v) <= B` the same as `-B <= v <= B`.
fn absolute_value_operand(
    call: &Node,
    source: &str,
    state: &RangeMap,
    names: &ShadowedNames,
    library: &LibraryCalls<'_>,
) -> Option<String> {
    let call = peel_parentheses(*call)?;
    if call.kind() != "call_expression" {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    if callee.kind() != "identifier" {
        return None;
    }
    let parameter =
        library.absolute_value_parameter(&get_text(&callee, source), callee.start_byte())?;
    let (arg, cast_nodes) = absolute_value::peel_casts(
        absolute_value::sole_argument_of_function_call(&call, &callee, source)?,
    )?;
    let casts = cast_nodes
        .iter()
        .map(|cast| Some(get_text(&cast.child_by_field_name("type")?, source)))
        .collect::<Option<Vec<_>>>()?;
    let var_name = extract_simple_var(&arg, source, names)?;
    let range = state.get(&var_name)?.range;
    let holds = |ty: &str| {
        library
            .symmetric_range(ty)
            .is_some_and(|held| held.min <= range.min && range.max <= held.max)
    };
    if !holds(parameter) {
        return None;
    }
    let declared = library
        .expression_type(&arg, source)
        .and_then(|ty| library.integer_width(&ty));
    // Each conversion, from the variable's type through the casts, innermost
    // first, to the parameter's.
    let mut from = declared;
    for to in casts.iter().rev().map(String::as_str).chain([parameter]) {
        let to = library.integer_type(to);
        if !keeps_every_value(from, to, range) {
            return None;
        }
        from = to;
    }
    // The variable's own signed type, when it has one: a signed type's
    // values are a subrange of those of every signed type of greater or
    // equal rank, whatever widths the facts leave open.
    let declared_rank = declared.and_then(|values| {
        (values.signed == Some(true))
            .then_some(values.width.rank)
            .flatten()
    });
    casts
        .iter()
        .all(|ty| {
            let by_rank = declared_rank
                .zip(library.signed_rank(ty))
                .is_some_and(|(from, to)| from <= to);
            by_rank || holds(ty)
        })
        .then_some(var_name)
}

/// Whether converting a value from the integer type `from` to the integer
/// type `to` keeps it whenever `to` can represent it, so that `holds` may
/// judge the conversion by the variable's range alone. The range caps a
/// 64-bit unsigned type at `i64::MAX`, so the values above that a
/// conversion to a signed type would change (C11 6.3.1.3p3:
/// `ULLONG_MAX` is -1 on two's-complement targets, and `llabs` of it 1)
/// are not in it: such a conversion is read only when `from` is
/// unsigned with a fixed width below the least `to` may have. An unsigned
/// `to` is judged by `holds` itself, a value of a signed `from` is in the
/// range as it is, and a `from` of no known signedness (plain `char`, an
/// enumeration, an unresolved type) only when the range stops below the
/// cap. A `to` that is not an integer type keeps nothing.
fn keeps_every_value(
    from: Option<IntegerValues>,
    to: Option<IntegerValues>,
    range: ValueRange,
) -> bool {
    let Some(to) = to else {
        return false;
    };
    match from {
        _ if to.signed == Some(false) => true,
        Some(from) if from.signed == Some(true) => true,
        Some(from) => from.fit_in(to),
        None => range.max < i64::MAX,
    }
}

/// `node` with its enclosing parentheses removed.
fn peel_parentheses(mut node: Node) -> Option<Node> {
    while node.kind() == "parenthesized_expression" {
        node = node.named_child(0)?;
    }
    Some(node)
}

/// Whether no part of `node` has a floating type: no floating constant,
/// no cast to a floating type and no object of one, whatever typedef or
/// specifier order spells it ([`LibraryCalls::expression_type`]). The
/// constant evaluator truncates a floating constant to an integer, so
/// `0.5 * 400` would read as 0; a bound written that way is not read. The
/// operand of `sizeof` is not evaluated (C11 6.5.3.4p2), so it is not read
/// either. A part of unknown type passes: a floating object-like macro is
/// one the evaluator does not read at all.
fn free_of_floating(node: &Node, source: &str, library: &LibraryCalls<'_>) -> bool {
    if library.types.is_none() {
        return false;
    }
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        if library
            .expression_type(&n, source)
            .is_some_and(|ty| ty.is_float())
        {
            return false;
        }
        if matches!(n.kind(), "sizeof_expression" | "alignof_expression") {
            continue;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    true
}

/// The largest integer `c` whose conversion to double is exact, so that
/// `sqrt((double)c)` is the root of `c` itself: 2^53.
const EXACT_DOUBLE_INTEGER_MAX: i64 = 1 << 53;

/// The value of `node` when it is `(T)sqrt((double)C)`: an integer type
/// `T` that holds the result, the library's `sqrt` where the environment
/// makes it correctly rounded ([`LibraryCalls`]), and an integer constant
/// expression `C` (C11 6.6p6, so no floating constant: [`free_of_floating`])
/// from 0 to 2^53, which converts to double exactly. The result is then the
/// correctly rounded square root of `C` (C11 F.10.4.5), which the scan
/// computes the same way, truncated toward zero by the cast (C11
/// 6.3.1.4p1). Anything else, `sqrt` of a variable among it, is `None`.
fn truncated_square_root(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    library: &LibraryCalls<'_>,
) -> Option<ValueRange> {
    if !library.sqrt {
        return None;
    }
    let cast = peel_parentheses(*node)?;
    if cast.kind() != "cast_expression" {
        return None;
    }
    let target = get_text(&cast.child_by_field_name("type")?, source);
    let call = peel_parentheses(cast.child_by_field_name("value")?)?;
    if call.kind() != "call_expression" {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    if callee.kind() != "identifier"
        || get_text(&callee, source) != "sqrt"
        || !library.names.library_at("sqrt", callee.start_byte())
    {
        return None;
    }
    let to_double = peel_parentheses(absolute_value::sole_argument_of_function_call(
        &call, &callee, source,
    )?)?;
    if to_double.kind() != "cast_expression"
        || get_text(&to_double.child_by_field_name("type")?, source).trim() != "double"
    {
        return None;
    }
    let operand = to_double.child_by_field_name("value")?;
    let constant_expression = library
        .constants
        .as_ref()
        .is_some_and(|test| test.may_be_integer_constant(&operand));
    if !constant_expression || !free_of_floating(&operand, source, library) {
        return None;
    }
    let constant = const_eval::try_evaluate_range(&operand, source, macros, &VarRangeMap::new())?;
    if constant.min != constant.max || !(0..=EXACT_DOUBLE_INTEGER_MAX).contains(&constant.min) {
        return None;
    }
    // Both conversions are exact: the operand is at most 2^53, and its
    // square root at most 2^26.5.
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
    let root = (constant.min as f64).sqrt().trunc() as i64;
    let held = library.symmetric_range(&target)?;
    (held.min <= root && root <= held.max).then(|| ValueRange::new(root, root))
}

/// Build a RangeConditionInfo from a comparison `var OP bound`.
fn make_comparison_info(
    var_name: String,
    op: &str,
    bound: ValueRange,
    state: &RangeMap,
    _reversed: bool,
) -> Option<RangeConditionInfo> {
    // For exact comparisons (== N), bound should be exact (min == max).
    let existing = state.get(&var_name).map(|t| &t.range);
    let full = existing
        .copied()
        .unwrap_or(ValueRange::new(i64::MIN, i64::MAX));

    // `bound` is a RANGE [lo, hi], and the two edges of one comparison read
    // opposite ends of it. `x < B` being true means x < SOME value in
    // [lo, hi], so all it proves is x <= hi-1; being false means x >= some
    // value in it, so x >= lo. Each edge takes the endpoint that keeps every
    // value the condition admits. Both edges once read `lo` (or `hi` for
    // `>`/`>=`) "for safety", which is only safe for one of them: the true
    // edge of `i < n` with an unconstrained `n` came out as i <= INT_MIN-1,
    // contradicting any loop counter, and once an empty intersection meant
    // a dead edge the whole loop body vanished.
    let (lo, hi) = (bound.min, bound.max);

    match op {
        "<" => Some(RangeConditionInfo {
            var_name,
            true_range: Some(ValueRange::new(
                full.min,
                full.max.min(hi.saturating_sub(1)),
            )),
            false_range: Some(ValueRange::new(full.min.max(lo), full.max)),
        }),
        "<=" => Some(RangeConditionInfo {
            var_name,
            true_range: Some(ValueRange::new(full.min, full.max.min(hi))),
            false_range: Some(ValueRange::new(
                full.min.max(lo.saturating_add(1)),
                full.max,
            )),
        }),
        ">" => Some(RangeConditionInfo {
            var_name,
            true_range: Some(ValueRange::new(
                full.min.max(lo.saturating_add(1)),
                full.max,
            )),
            false_range: Some(ValueRange::new(full.min, full.max.min(hi))),
        }),
        ">=" => Some(RangeConditionInfo {
            var_name,
            true_range: Some(ValueRange::new(full.min.max(lo), full.max)),
            false_range: Some(ValueRange::new(
                full.min,
                full.max.min(hi.saturating_sub(1)),
            )),
        }),
        "==" => {
            // x == N: true => [N, N]
            // false (fall-through) => x != N — mirror the != true_range narrowing.
            // When N sits at one endpoint of x's existing range (or N==0 for
            // non-negative x) we can produce a tight single-interval bound;
            // otherwise we conservatively return full (gap is non-contiguous).
            if bound.min == bound.max {
                let n = bound.min;
                let false_range = if n == 0 && full.min == 0 {
                    // x in [0, max] and x != 0 => x in [1, max]
                    Some(ValueRange::new(1, full.max))
                } else if n == 0 && full.max == 0 {
                    // x in [min, 0] and x != 0 => x in [min, -1]
                    Some(ValueRange::new(full.min, -1))
                } else if n == full.min {
                    // N is the lower endpoint => x in [N+1, max]
                    Some(ValueRange::new(n.saturating_add(1), full.max))
                } else if n == full.max {
                    // N is the upper endpoint => x in [min, N-1]
                    Some(ValueRange::new(full.min, n.saturating_sub(1)))
                } else {
                    Some(full) // N in interior; non-contiguous gap
                };
                Some(RangeConditionInfo {
                    var_name,
                    true_range: Some(bound),
                    false_range,
                })
            } else {
                None
            }
        }
        "!=" => {
            if bound.min == bound.max {
                let n = bound.min;
                // x != 0 is special: can tighten min from 0 to 1 when positive
                let false_range = Some(ValueRange::exact(n));
                let true_range = if n == 0 && full.min == 0 {
                    // x != 0 and x was [0, max] => x in [1, max]
                    Some(ValueRange::new(1, full.max))
                } else if n == 0 && full.max == 0 {
                    // x != 0 and x was [min, 0] => x in [min, -1]
                    Some(ValueRange::new(full.min, -1))
                } else if n == full.min {
                    Some(ValueRange::new(n.saturating_add(1), full.max))
                } else if n == full.max {
                    Some(ValueRange::new(full.min, n.saturating_sub(1)))
                } else {
                    Some(full) // Can't represent gap
                };
                Some(RangeConditionInfo {
                    var_name,
                    true_range,
                    false_range,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Merge compound conditions (`A && B` or `A || B`).
///
/// Each edge direction is *conjunctive* for one operator and *disjunctive*
/// for the other: `A && B` is conjunctive when true, and its negation
/// `!A || !B` is disjunctive when false; `A || B` is the mirror.
///
/// The two behave differently for a variable only ONE side constrains, and
/// getting that wrong is not merely imprecise once an empty range prunes an
/// edge:
///
/// * conjunctive -- every operand holds, so a lone constraint still holds
///   and is kept.
/// * disjunctive -- the other operand alone can satisfy the condition, so a
///   lone constraint proves nothing and the variable must be left
///   unconstrained. Keeping it would claim `data < 127` on the true edge of
///   `data < 127 || flag`, which is reachable with `data == 127`.
fn merge_compound_conditions(
    left: &[RangeConditionInfo],
    right: &[RangeConditionInfo],
    is_and: bool,
) -> Vec<RangeConditionInfo> {
    /// Combine one side's constraint for a variable the other side does not
    /// mention, or both sides' when they do.
    fn combine(
        a: Option<ValueRange>,
        b: Option<ValueRange>,
        seen_both: bool,
        conjunctive: bool,
    ) -> Option<ValueRange> {
        match (a, b) {
            (Some(a), Some(b)) => {
                if conjunctive {
                    // An empty intersection is a constraint, not the absence
                    // of one: no value satisfies both operands, so the edge
                    // is dead. `None` here would read downstream as
                    // "unconstrained" and hand the incoming range to a block
                    // that never runs -- and a later conjunct would then
                    // resupply a live range over the top of it. Keep the
                    // empty set as a range so the edge refinement's own
                    // intersection prunes the edge.
                    Some(intersect_range(&a, &b).unwrap_or_else(ValueRange::empty))
                } else {
                    Some(join_range(&a, &b))
                }
            }
            // Only one side constrains this variable.
            (Some(only), None) | (None, Some(only)) => {
                if conjunctive || !seen_both {
                    Some(only)
                } else {
                    None
                }
            }
            (None, None) => None,
        }
    }

    let mut by_var: HashMap<String, (Option<ValueRange>, Option<ValueRange>)> = HashMap::new();
    let mut sides: HashMap<String, (bool, bool)> = HashMap::new();

    for info in left {
        let entry = by_var.entry(info.var_name.clone()).or_insert((None, None));
        entry.0 = info.true_range;
        entry.1 = info.false_range;
        sides
            .entry(info.var_name.clone())
            .or_insert((false, false))
            .0 = true;
    }
    for info in right {
        sides
            .entry(info.var_name.clone())
            .or_insert((false, false))
            .1 = true;
    }

    for info in right {
        let entry = by_var.entry(info.var_name.clone()).or_insert((None, None));
        let (in_left, _) = sides[&info.var_name];
        // `seen_both` decides only the one-sided case, so it asks whether the
        // OTHER side mentioned the variable at all -- not whether that side
        // produced a range for this particular edge direction.
        entry.0 = combine(entry.0, info.true_range, in_left, is_and);
        entry.1 = combine(entry.1, info.false_range, in_left, !is_and);
    }

    // A variable only ONE side mentioned carries a lone constraint that the
    // other side may have satisfied on its own. `combine` cannot drop it --
    // its `seen_both` argument is the other side's membership, which is
    // false for exactly these variables, so the one-sided arm always keeps
    // the range. The correction has to be symmetric: a right-only variable
    // is the mirror of a left-only one, not a different case.
    for (var_name, (in_left, in_right)) in &sides {
        if *in_left != *in_right {
            if let Some(entry) = by_var.get_mut(var_name) {
                if !is_and {
                    entry.0 = None; // `A || B` true: B alone may have satisfied it.
                }
                if is_and {
                    entry.1 = None; // `!(A && B)`: !B alone may have satisfied it.
                }
            }
        }
    }

    by_var
        .into_iter()
        .map(|(var_name, (true_range, false_range))| RangeConditionInfo {
            var_name,
            true_range,
            false_range,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Main analysis
// ---------------------------------------------------------------------------

/// Maximum CFG blocks before skipping VRA to avoid O(N²) worst-case on huge functions.
const VRA_BLOCK_LIMIT: usize = 150;

/// Run forward value-range analysis on a function CFG. Returns an empty
/// result without analyzing when `cfg` exceeds `VRA_BLOCK_LIMIT` blocks.
pub fn analyze_value_ranges(
    cfg: &FunctionCfg,
    func_node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
) -> RangeAnalysisResult {
    let replay = replay_summaries_of(summaries);
    let library = LibraryCalls::none(crate::settings::IntFacts::default());
    analyze_value_ranges_with_replay(cfg, func_node, source, macros, summaries, &replay, &library)
}

/// [`analyze_value_ranges`] with the replay summaries already built from
/// `summaries` by [`replay_summaries_of`]. They depend only on `summaries`,
/// so a caller analysing every function of a file against the same lookup
/// builds them once for the file: building them per function walks every
/// summary in the project once per function. `library` says which calls of
/// `abs` and `sqrt` a guard may be read through ([`LibraryCalls`], built
/// once per file); [`analyze_value_ranges`] credits none.
pub(crate) fn analyze_value_ranges_with_replay(
    cfg: &FunctionCfg,
    func_node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
    replay: &Arc<HashMap<String, FunctionSummary>>,
    library: &LibraryCalls<'_>,
) -> RangeAnalysisResult {
    let max_iterations = 500 * cfg.blocks.len();
    analyze_value_ranges_capped(
        cfg,
        func_node,
        source,
        macros,
        summaries,
        replay,
        max_iterations,
        library,
    )
}

/// The callee return ranges in `summaries`, each as a summary that carries
/// only its return range: what intra-block replay evaluates calls against.
pub fn replay_summaries_of(
    summaries: &(impl SummaryLookup + ?Sized),
) -> Arc<HashMap<String, FunctionSummary>> {
    Arc::new(
        summaries
            .entries()
            .filter_map(|(name, s)| {
                s.return_range.map(|range| {
                    (
                        name.clone(),
                        FunctionSummary {
                            return_range: Some(range),
                            ..FunctionSummary::default()
                        },
                    )
                })
            })
            .collect(),
    )
}

/// [`analyze_value_ranges`] with the worklist's iteration cap given.
fn analyze_value_ranges_capped(
    cfg: &FunctionCfg,
    func_node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
    replay: &Arc<HashMap<String, FunctionSummary>>,
    max_iterations: usize,
    library: &LibraryCalls<'_>,
) -> RangeAnalysisResult {
    // The types of the constants the transfer reads, recorded for the
    // replays to read the same way.
    let recording = RecordingConstants {
        library,
        seen: std::cell::RefCell::default(),
    };
    // Skip VRA for very large functions to bound worst-case runtime.
    if cfg.blocks.len() > VRA_BLOCK_LIMIT {
        return empty_range_result();
    }

    let body = match func_node.child_by_field_name("body") {
        Some(b) => b,
        None => return empty_range_result(),
    };

    let names = Arc::new(ShadowedNames::of_function(func_node, source));
    let initial_state = build_initial_state(func_node, source, macros, summaries, &names);
    let aliases = AddressTakenLocals::of_function(func_node, source);
    let file_scope = Arc::new(FileScopeWrites::of_function(func_node, source, &names));

    // Collect types for uninitialized local declarations (e.g. `int data;`).
    // These are NOT added to the initial state (would cause stale entry ranges),
    // but passed as a fallback type lookup so that assignments like `data = atoi()`
    // use [INT_MIN, INT_MAX] instead of [i64::MIN, i64::MAX].
    let mut local_types: HashMap<String, VarType> = HashMap::new();
    collect_local_decl_types(&body, source, macros, &names, &mut local_types);

    let mut entry_ranges: HashMap<BlockId, RangeMap> = HashMap::new();
    let mut exit_ranges: HashMap<BlockId, RangeMap> = HashMap::new();

    // Initialize all blocks
    for block in &cfg.blocks {
        entry_ranges.insert(block.id, RangeMap::new());
        exit_ranges.insert(block.id, RangeMap::new());
    }

    // Entry block gets initial state
    entry_ranges.insert(cfg.entry, initial_state.clone());
    let entry_exit = apply_range_transfer(
        &cfg.blocks[cfg.entry],
        &initial_state,
        &body,
        source,
        macros,
        summaries,
        &local_types,
        &recording,
        &aliases,
        &file_scope,
        &names,
    );
    exit_ranges.insert(cfg.entry, entry_exit);

    // Worklist — companion set for O(1) membership test instead of O(N) VecDeque::contains.
    let mut worklist: VecDeque<BlockId> = VecDeque::new();
    let mut in_worklist: HashSet<BlockId> = HashSet::new();
    for (succ, _) in cfg.successors(cfg.entry) {
        worklist.push_back(succ);
        in_worklist.insert(succ);
    }

    // Track iteration counts per block for widening
    let mut block_iterations: HashMap<BlockId, usize> = HashMap::new();
    // Where widening applies: the head of every loop. That is a back-edge
    // target, and also the target of a backward `goto` -- a label at or
    // before the jump, `retry: ... goto retry;` -- which closes a loop the
    // CFG records as a Goto edge, not a BackEdge. Without widening there, a
    // counter stepped once per trip (`optind++ ... goto start;`) climbs one
    // value per iteration toward its type bound, which no iteration cap
    // reaches. The CFG's edge kinds stay as they are: the other analyses and
    // the rules read BackEdge as a loop the source wrote.
    //
    // A `do` loop is widened at its condition block, not at the body its back
    // edge enters. Every trip round passes the condition, and widening there
    // leaves the back edge's narrowing between the widened range and the
    // body: `do { i -= 1; x >> i; } while (i)` keeps `i` in [1, 4] on entry,
    // as `while (i)` does, where widening the body pushed `i` to 0 before the
    // step and `i -= 1` then wrapped. A `continue` in the body goes to the
    // condition block, so it passes the widening point and the condition as
    // the fallthrough does. Ranges are intervals with no stride, so a count
    // stepped by more than one (`i -= 8` from 32, `while (i)`) can still
    // reach below zero by interval and wrap: that loop is not proved.
    let mut widening_points: HashSet<BlockId> = HashSet::new();
    for (from, to, e) in &cfg.edges {
        match e {
            CfgEdge::BackEdge if edge_condition(*from, e, cfg, &body).is_some() => {
                widening_points.insert(*from);
            }
            CfgEdge::BackEdge => {
                widening_points.insert(*to);
            }
            CfgEdge::Goto if cfg.blocks[*to].byte_range.0 <= cfg.blocks[*from].byte_range.0 => {
                widening_points.insert(*to);
            }
            _ => {}
        }
    }

    let mut total_iterations = 0;

    while let Some(block_id) = worklist.pop_front() {
        in_worklist.remove(&block_id);
        total_iterations += 1;
        crate::analyze::containment::checkpoint();
        if total_iterations > max_iterations {
            // Not converged. The ranges reached so far can be narrower than
            // the truth, and a range that is too narrow proves things that
            // are false (a bound check "always passes", a divisor "is never
            // zero"). No ranges is the sound answer: what the block limit
            // above gives a function too large to analyse. It costs
            // precision, not completeness, so it is a warning (ADR-0017).
            crate::analyze::containment::not_converged("value-range analysis");
            return empty_range_result();
        }

        // Join predecessor exit states with edge refinement
        let Some(mut new_entry) = join_predecessor_entry(
            block_id,
            cfg,
            &body,
            source,
            macros,
            &exit_ranges,
            &names,
            &library,
        ) else {
            // Unreachable. A block can become unreachable only after a
            // predecessor's ranges sharpen, so drop anything recorded on an
            // earlier iteration -- leaving it would keep serving exactly the
            // stale range this is meant to withdraw -- and revisit the
            // successors that consumed it.
            let had_entry = entry_ranges.remove(&block_id).is_some();
            let had_exit = exit_ranges.remove(&block_id).is_some();
            if had_entry || had_exit {
                for (succ, _) in cfg.successors(block_id) {
                    if in_worklist.insert(succ) {
                        worklist.push_back(succ);
                    }
                }
            }
            continue;
        };

        // A block's own variables are gone once their block has ended.
        names.forget_ended(&mut new_entry, cfg.blocks[block_id].byte_range.0);

        // Apply widening at a loop head after the threshold
        if widening_points.contains(&block_id) {
            new_entry = maybe_widen(block_id, new_entry, &entry_ranges, &mut block_iterations);
        }

        // Compute exit state
        let block = &cfg.blocks[block_id];
        let new_exit = apply_range_transfer(
            block,
            &new_entry,
            &body,
            source,
            macros,
            summaries,
            &local_types,
            &recording,
            &aliases,
            &file_scope,
            &names,
        );

        // Check convergence
        let old_exit = exit_ranges.get(&block_id);
        if old_exit.is_none_or(|old| *old != new_exit) {
            entry_ranges.insert(block_id, new_entry);
            exit_ranges.insert(block_id, new_exit);

            for (succ, _) in cfg.successors(block_id) {
                if in_worklist.insert(succ) {
                    worklist.push_back(succ);
                }
            }
        } else {
            entry_ranges.insert(block_id, new_entry);
        }
    }

    // Build per-block replay checkpoints and the cross-block statement index
    // once here (from the now-converged entry ranges), so point queries in
    // `get_all_var_ranges_at` no longer replay each block prefix from
    // scratch.
    let mut block_checkpoints: HashMap<BlockId, BlockCheckpoints> = HashMap::new();
    let mut statement_index: Vec<(usize, usize, BlockId)> = Vec::new();
    for block in &cfg.blocks {
        let entry = entry_ranges.get(&block.id).cloned().unwrap_or_default();
        let checkpoints = build_block_checkpoints(
            &entry,
            block,
            &body,
            source,
            macros,
            replay,
            &recording,
            &aliases,
            &file_scope,
            &names,
        );
        block_checkpoints.insert(block.id, checkpoints);
        for &(start, end) in &block.statements {
            statement_index.push((start, end, block.id));
        }
    }
    statement_index.sort_by_key(|&(start, _, _)| start);

    RangeAnalysisResult {
        constant_types: Arc::new(recording.seen.into_inner()),
        block_entry_ranges: entry_ranges,
        block_exit_ranges: exit_ranges,
        replay_summaries: Arc::clone(replay),
        block_checkpoints,
        statement_index,
        aliases,
        file_scope,
        names,
    }
}

/// An empty range-analysis result (used for skipped/bodyless functions).
fn empty_range_result() -> RangeAnalysisResult {
    RangeAnalysisResult {
        constant_types: Arc::default(),
        block_entry_ranges: HashMap::new(),
        block_exit_ranges: HashMap::new(),
        replay_summaries: Arc::default(),
        block_checkpoints: HashMap::new(),
        statement_index: Vec::new(),
        aliases: Arc::default(),
        file_scope: Arc::default(),
        names: Arc::default(),
    }
}

/// Build the entry-block state from function parameters, narrowing a parameter to
/// a single constant when every caller passes the same integer literal.
fn build_initial_state(
    func_node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    summaries: &(impl SummaryLookup + ?Sized),
    names: &ShadowedNames,
) -> RangeMap {
    // Build initial state from function parameters
    let mut initial_state = RangeMap::new();
    if let Some(declarator) = func_node.child_by_field_name("declarator") {
        collect_param_ranges(&declarator, source, macros, names, &mut initial_state);
    }
    // Narrow parameter ranges to what every caller passes. This suppresses
    // goodG2B-style FPs where data=2 is always safe but VRA would otherwise
    // assign the full type range (e.g. [INT64_MIN, INT64_MAX]).
    if let Some(func_name) = super::function_summary::extract_function_name(func_node, source) {
        if let Some(summary) = summaries.get(&func_name) {
            if !summary.callsite_param_int_range.is_empty() {
                let param_names = super::function_summary::collect_param_names(func_node, source);
                for (&param_idx, &(min, max)) in &summary.callsite_param_int_range {
                    if let Some(name) = param_names.get(param_idx) {
                        if !name.is_empty() {
                            let key = names.key_of_parameter(name);
                            if let Some(typed_range) = initial_state.get_mut(key.as_ref()) {
                                typed_range.range = ValueRange::new(min, max);
                            }
                        }
                    }
                }
            }
        }
    }
    initial_state
}

/// Join the exit states of a block's live predecessors (skipping provably-dead
/// constant edges and applying edge refinement). Returns `None` if the block has
/// no live predecessors (unreachable).
fn join_predecessor_entry(
    block_id: BlockId,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    macros: &MacroConstantMap,
    exit_ranges: &HashMap<BlockId, RangeMap>,
    names: &ShadowedNames,
    library: &LibraryCalls<'_>,
) -> Option<RangeMap> {
    let preds = cfg.predecessors(block_id);
    let mut new_entry = RangeMap::new();
    let mut first = true;

    for (pred_id, edge_kind) in &preds {
        // Skip branches that are provably dead due to a constant condition
        if is_dead_constant_edge(*pred_id, edge_kind, cfg, body, source, macros) {
            continue;
        }

        // Every block starts with an empty exit state, so the only
        // predecessor WITHOUT one is a block the driver withdrew as
        // unreachable. That used to default to an empty map, which made the
        // successor LIVE with no ranges: a dead block's successors then
        // computed real-looking ranges from `{}`, and a `p = 0` on one arm
        // joined with `{}` on the other came out as a definite p = [0, 0] at
        // a point the analysis had already proved unreachable.
        let Some(pred_exit) = exit_ranges.get(pred_id).cloned() else {
            continue;
        };

        // `None` means the edge's condition contradicts the incoming ranges,
        // so this predecessor cannot reach the block -- same treatment as a
        // constant-false branch above.
        let Some(refined) = apply_range_edge_refinement(
            &pred_exit, *pred_id, edge_kind, cfg, body, source, macros, names, library,
        ) else {
            continue;
        };

        if first {
            new_entry = refined;
            first = false;
        } else {
            new_entry = join_range_maps(&new_entry, &refined);
        }
    }

    if first {
        // Every incoming edge is dead (or there are none): unreachable.
        return None;
    }
    Some(new_entry)
}

/// Apply widening to a back-edge target after its iteration threshold: variables
/// whose range grew are pushed out to their type bounds, ensuring termination.
fn maybe_widen(
    block_id: BlockId,
    new_entry: RangeMap,
    entry_ranges: &HashMap<BlockId, RangeMap>,
    block_iterations: &mut HashMap<BlockId, usize>,
) -> RangeMap {
    let count = block_iterations.entry(block_id).or_insert(0);
    *count += 1;
    if *count <= 3 {
        return new_entry;
    }
    // Widen: for each variable, if the range grew, push to type bounds
    let Some(old_entry) = entry_ranges.get(&block_id) else {
        return new_entry;
    };
    // Widen against join(old, new), not `new` alone. A fresh join can be
    // narrower than the entry this block already committed to last time --
    // e.g. a sibling loop earlier in the same function reuses this block's
    // loop variable and resets it to a small range, so this round's
    // `new_entry` legitimately has a tighter bound than `old_entry` did.
    // Comparing `new` straight to `old` and keeping whichever side "won" per
    // dimension (the pre-existing behavior) can then make the widened result
    // narrower than `old_entry`, which breaks the monotonicity widening is
    // supposed to guarantee: the fixed-point check compares by structural
    // equality, so a result that isn't a superset of every prior entry can
    // cycle between the same few states forever instead of converging, and
    // only the hard `max_iterations` cap ends it. Joining first
    // guarantees the value handed to `widen_typed` is always >= `old_entry`,
    // so the result can only grow or stay put.
    let joined = join_range_maps(old_entry, &new_entry);
    let mut widened = joined.clone();
    for (var, joined_typed) in &joined {
        if let Some(old_typed) = old_entry.get(var) {
            widened.insert(var.clone(), widen_typed(old_typed, joined_typed));
        }
    }
    widened
}

// ---------------------------------------------------------------------------
// Query API
// ---------------------------------------------------------------------------

/// Get the range of a variable at a specific byte offset within a function.
///
/// Finds the block containing the offset, then simulates forward from the
/// block's entry ranges through statements up to that offset.
pub fn get_var_range_at(
    result: &RangeAnalysisResult,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_name: &str,
    byte_offset: usize,
) -> Option<ValueRange> {
    let block = find_block_containing(cfg, byte_offset)?;
    let entry = result.block_entry_ranges.get(&block.id)?;

    // Simulate forward through statements up to (but not past) the offset.
    // Use return ranges stored during the main analysis for intra-block replay.
    let replay_summaries = &*result.replay_summaries;
    let mut state = entry.clone();
    let statements = StatementLookup::new(body);
    for &(start, end) in &block.statements {
        if start >= byte_offset {
            break;
        }
        // One step per replayed statement: a long block replayed for each
        // query in it is quadratic, and the budget must see it.
        super::containment::checkpoint();
        if let Some(stmt_node) = statements.find(start, end) {
            let empty_types = HashMap::new();
            process_statement_for_ranges(
                &stmt_node,
                source,
                macros,
                replay_summaries,
                &mut state,
                &empty_types,
                &*result.constant_types,
                &result.aliases,
                &result.file_scope,
                &result.names,
            );
        }
    }

    result.ranges_at(&state, byte_offset).get(var_name).copied()
}

/// Evaluate an expression's range at its location using VRA-computed variable ranges.
pub fn eval_expr_range_at(
    result: &RangeAnalysisResult,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    macros: &MacroConstantMap,
    expr_node: &Node,
) -> Option<ValueRange> {
    let byte_offset = expr_node.start_byte();
    let block = find_block_containing(cfg, byte_offset)?;
    let entry = result.block_entry_ranges.get(&block.id)?;

    // Simulate forward through statements up to (but not past) the expression.
    // Use return ranges stored during the main analysis for intra-block replay.
    let replay_summaries = &*result.replay_summaries;
    let mut state = entry.clone();
    let empty_types = HashMap::new();
    let statements = StatementLookup::new(body);
    for &(start, end) in &block.statements {
        if start >= byte_offset {
            break;
        }
        super::containment::checkpoint();
        if let Some(stmt_node) = statements.find(start, end) {
            process_statement_for_ranges(
                &stmt_node,
                source,
                macros,
                replay_summaries,
                &mut state,
                &empty_types,
                &*result.constant_types,
                &result.aliases,
                &result.file_scope,
                &result.names,
            );
        }
    }

    let var_ranges = result.ranges_at(&state, byte_offset);
    const_eval::try_evaluate_range(expr_node, source, macros, &var_ranges)
}

/// Get all variable ranges at `byte_offset` using intra-block forward simulation.
///
/// Unlike reading `block_entry_ranges` directly (which reflects only predecessors),
/// this replays statements from the block entry up to—but not including—the offset.
/// This handles single-block functions and intra-block assignments correctly.
pub fn get_all_var_ranges_at(
    result: &RangeAnalysisResult,
    cfg: &FunctionCfg,
    _body: &Node,
    _source: &str,
    _macros: &MacroConstantMap,
    byte_offset: usize,
) -> Option<VarRangeMap> {
    let block_id = find_block_id_containing(result, cfg, byte_offset)?;
    let entry = result.block_entry_ranges.get(&block_id)?;
    // Find the state after the last statement whose end <= byte_offset --
    // i.e. every statement up to but not including the one containing the
    // offset (its own effects, e.g. `data = data + 1`, must not be applied
    // before evaluation). Precomputed once per block in `analyze_value_ranges`
    // instead of replayed here on every call.
    let keyed = match result.block_checkpoints.get(&block_id) {
        Some(checkpoints) => checkpoints.var_ranges_before(entry, byte_offset),
        None => keyed_ranges(entry),
    };
    let ranges = result.names.view(keyed, byte_offset);
    if ranges.is_empty() {
        None
    } else {
        Some(ranges)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The running range-map state after each statement of one block, as what
/// each statement changed, plus a full copy of the state now and then so a
/// query replays a bounded run of changes.
///
/// A full copy after every statement is quadratic: a block of n statements
/// that each bind or set a name holds n states of up to n entries. Here a
/// copy is taken only once the changes since the last one add up to the size
/// of the state itself (and at least [`SNAPSHOT_MIN_CHANGES`]), so every copy
/// is paid for by at least as many stored changes and the whole is linear in
/// the changes. A query starts from the nearest copy before it and replays at
/// most that many changes, no more than the entries the map it returns
/// already costs to build.
#[derive(Clone, Default)]
pub(crate) struct BlockCheckpoints {
    /// End byte of each statement, ascending.
    ends: Vec<usize>,
    /// What each statement changed: every name whose range it set, with the
    /// new range, or `None` for a name it dropped.
    changes: Vec<Vec<(String, Option<TypedRange>)>>,
    /// Full states after some statements, by statement index, ascending.
    snapshots: Vec<(usize, RangeMap)>,
}

/// The fewest changes between two full copies of a block's state, so a block
/// with a small state is not copied at every statement.
const SNAPSHOT_MIN_CHANGES: usize = 64;

impl BlockCheckpoints {
    /// The variable ranges after every statement of the block that ends at or
    /// before `byte_offset`, starting from the block's `entry` state, by key.
    fn var_ranges_before(&self, entry: &RangeMap, byte_offset: usize) -> VarRangeMap {
        let done = self.ends.partition_point(|&end| end <= byte_offset);
        if done == 0 {
            return keyed_ranges(entry);
        }
        let last = done - 1;
        let copy = self.snapshots.partition_point(|&(i, _)| i <= last);
        let (mut ranges, from) = match copy {
            0 => (keyed_ranges(entry), 0),
            _ => {
                let (i, state) = &self.snapshots[copy - 1];
                (keyed_ranges(state), i + 1)
            }
        };
        for change in &self.changes[from..=last] {
            for (name, typed) in change {
                match typed {
                    Some(typed) => ranges.insert(name.clone(), typed.range),
                    None => ranges.remove(name),
                };
            }
        }
        ranges
    }

    /// Entries held: every stored change plus every entry of every copy.
    #[cfg(test)]
    fn stored_entries(&self) -> usize {
        self.changes.iter().map(Vec::len).sum::<usize>()
            + self.snapshots.iter().map(|(_, s)| s.len()).sum::<usize>()
    }
}

/// What `after` changed relative to `before`: each name whose range differs
/// or is new, and each name it no longer has.
fn state_changes(before: &RangeMap, after: &RangeMap) -> Vec<(String, Option<TypedRange>)> {
    let mut kept = 0;
    let mut changes = Vec::new();
    for (name, typed) in after {
        match before.get(name) {
            Some(old) => {
                kept += 1;
                if old != typed {
                    changes.push((name.clone(), Some(typed.clone())));
                }
            }
            None => changes.push((name.clone(), Some(typed.clone()))),
        }
    }
    if kept < before.len() {
        changes.extend(
            before
                .keys()
                .filter(|name| !after.contains_key(*name))
                .map(|name| (name.clone(), None)),
        );
    }
    changes
}

/// Build the running range-map state after each statement in `block`, keyed
/// by that statement's end byte, starting from `entry`. One forward pass per
/// block, done once in `analyze_value_ranges` rather than once per query.
fn build_block_checkpoints(
    entry: &RangeMap,
    block: &BasicBlock,
    body: &Node,
    source: &str,
    macros: &MacroConstantMap,
    replay_summaries: &HashMap<String, FunctionSummary>,
    constants: &dyn ConstantTypes,
    aliases: &AddressTakenLocals,
    file_scope: &FileScopeWrites,
    names: &ShadowedNames,
) -> BlockCheckpoints {
    let mut state = entry.clone();
    let mut before = entry.clone();
    let empty_types = HashMap::new();
    let stmt_nodes = resolve_block_statement_nodes(body, block);
    let mut checkpoints = BlockCheckpoints {
        ends: Vec::with_capacity(block.statements.len()),
        changes: Vec::with_capacity(block.statements.len()),
        snapshots: Vec::new(),
    };
    let mut since_copy = 0;
    for (i, &(_start, end)) in block.statements.iter().enumerate() {
        if let Some(stmt_node) = stmt_nodes[i] {
            process_statement_for_ranges(
                &stmt_node,
                source,
                macros,
                replay_summaries,
                &mut state,
                &empty_types,
                constants,
                aliases,
                file_scope,
                names,
            );
        }
        let changes = state_changes(&before, &state);
        for (name, typed) in &changes {
            match typed {
                Some(typed) => before.insert(name.clone(), typed.clone()),
                None => before.remove(name),
            };
        }
        since_copy += changes.len();
        checkpoints.ends.push(end);
        checkpoints.changes.push(changes);
        if since_copy >= state.len().max(SNAPSHOT_MIN_CHANGES) {
            checkpoints.snapshots.push((i, state.clone()));
            since_copy = 0;
        }
    }
    checkpoints
}

/// Resolve every statement node in `block` in one pass, instead of calling
/// [`find_node_at_range`] once per statement (which re-descends from `body`'s
/// root every time -- O(1)+O(2)+...+O(n) to resolve n siblings, quadratic in
/// statements-per-block on its own regardless of the query-side fix above;
/// an earlier fix).
///
/// A basic block's statements are, by construction, a straight-line run with
/// no branches between them, so they are almost always literal siblings
/// under one enclosing node (e.g. the body of the same `if`/`for`/switch
/// `case`, or the function body itself for a top-level flat run). Resolve
/// just the first statement (one `find_node_at_range` call, O(depth)) and
/// use its actual AST parent as that common scope -- notably NOT the node
/// found by looking up the block's combined first..last byte span, which
/// fails whenever the block's statements are direct children of `body`
/// itself (the plain flat-function case): no single node other than `body`
/// contains that whole combined span, `body`'s own range never matches
/// exactly (it includes the braces), so that lookup always falls through to
/// the O(n) fallback below on precisely the common case this exists to
/// avoid. Then walk the parent's children exactly once, matching them
/// against `block.statements` in order. Any statement that doesn't line up
/// with that single-parent assumption falls back to the original per-node
/// lookup, so correctness never depends on the assumption holding.
fn resolve_block_statement_nodes<'a>(body: &Node<'a>, block: &BasicBlock) -> Vec<Option<Node<'a>>> {
    let n = block.statements.len();
    let mut nodes: Vec<Option<Node<'a>>> = vec![None; n];
    if n == 0 {
        return nodes;
    }
    let (first_start, first_end) = block.statements[0];
    let Some(first_node) = find_node_at_range(body, first_start, first_end) else {
        for (i, &(start, end)) in block.statements.iter().enumerate() {
            nodes[i] = find_node_at_range(body, start, end);
        }
        return nodes;
    };
    let scope = first_node.parent().unwrap_or(*body);

    let mut stmt_idx = 0;
    for i in 0..scope.child_count() {
        if stmt_idx >= n {
            break;
        }
        let Some(child) = scope.child(i) else {
            continue;
        };
        let (start, end) = block.statements[stmt_idx];
        if child.start_byte() == start && child.end_byte() == end {
            nodes[stmt_idx] = Some(child);
            stmt_idx += 1;
        } else if child.start_byte() <= start && child.end_byte() >= end {
            nodes[stmt_idx] = find_node_at_range(&child, start, end);
            stmt_idx += 1;
        }
    }
    // Anything not resolved by the single-pass walk (single-parent assumption
    // didn't hold) falls back to the original, always-correct lookup.
    for (i, &(start, end)) in block.statements.iter().enumerate() {
        if nodes[i].is_none() {
            nodes[i] = find_node_at_range(body, start, end);
        }
    }
    nodes
}

/// Find the id of the block containing a given byte offset, via the
/// function-wide statement index (binary search) with a fallback linear scan
/// over block byte ranges for offsets that fall outside any statement (e.g.
/// an empty block). Semantically equivalent to `find_block_containing` but
/// O(log n) instead of O(n) in statements-per-function.
fn find_block_id_containing(
    result: &RangeAnalysisResult,
    cfg: &FunctionCfg,
    byte_offset: usize,
) -> Option<BlockId> {
    let idx = result
        .statement_index
        .partition_point(|&(start, _, _)| start <= byte_offset);
    if idx > 0 {
        let (start, end, block_id) = result.statement_index[idx - 1];
        if byte_offset >= start && byte_offset < end {
            return Some(block_id);
        }
    }
    cfg.blocks
        .iter()
        .find(|block| {
            block.byte_range.0 > 0
                && byte_offset >= block.byte_range.0
                && byte_offset < block.byte_range.1
        })
        .map(|b| b.id)
}

/// Find the block containing a given byte offset.
fn find_block_containing(cfg: &FunctionCfg, byte_offset: usize) -> Option<&BasicBlock> {
    // First try statement-level containment (more precise)
    for block in &cfg.blocks {
        for &(start, end) in &block.statements {
            if byte_offset >= start && byte_offset < end {
                return Some(block);
            }
        }
    }
    // Fallback to block byte range
    cfg.blocks.iter().find(|block| {
        block.byte_range.0 > 0
            && byte_offset >= block.byte_range.0
            && byte_offset < block.byte_range.1
    })
}

/// The key of the variable an identifier node (possibly parenthesized)
/// names.
fn extract_simple_var(node: &Node, source: &str, names: &ShadowedNames) -> Option<String> {
    if node.kind() == "identifier" {
        Some(names.key(node, &get_text(node, source)).into_owned())
    } else if node.kind() == "parenthesized_expression" {
        node.child(1)
            .and_then(|inner| extract_simple_var(&inner, source, names))
    } else {
        None
    }
}

/// Resolve a call_expression's return range from function summaries.
///
/// If the node is a `call_expression` and the callee has a `return_range`
/// in its summary, return that range. Otherwise return `None`.
fn resolve_call_return_range(
    node: &Node,
    source: &str,
    summaries: &(impl SummaryLookup + ?Sized),
) -> Option<ValueRange> {
    if node.kind() != "call_expression" {
        return None;
    }
    let function_node = node.child_by_field_name("function")?;
    let func_name = function_node
        .utf8_text(source.as_bytes())
        .ok()?
        .trim()
        .to_string();
    let summary = summaries.get(&func_name)?;
    summary.return_range
}

/// The ranges of `state` by the names in scope at `offset`
/// ([`ShadowedNames::view`]).
fn extract_var_ranges_from_state(
    state: &RangeMap,
    names: &ShadowedNames,
    offset: usize,
) -> VarRangeMap {
    names.view(keyed_ranges(state), offset)
}

/// The ranges of `state` by key.
fn keyed_ranges(state: &RangeMap) -> VarRangeMap {
    state
        .iter()
        .map(|(name, typed)| (name.clone(), typed.range))
        .collect()
}

/// Get text content of a node.
fn get_text(node: &Node, source: &str) -> String {
    node.utf8_text(source.as_bytes()).unwrap_or("").to_string()
}

/// Get the name from a declarator node (handles pointer_declarator wrapping).
fn get_declarator_name(node: &Node, source: &str) -> String {
    match node.kind() {
        "identifier" => get_text(node, source),
        "pointer_declarator" => {
            // Skip the * and get the inner declarator
            for i in 0..node.child_count() {
                if let Some(child) = node.child(i) {
                    if child.kind() == "identifier" {
                        return get_text(&child, source);
                    }
                }
            }
            String::new()
        }
        "array_declarator" => {
            if let Some(declarator) = node.child_by_field_name("declarator") {
                get_declarator_name(&declarator, source)
            } else {
                String::new()
            }
        }
        _ => {
            // Try children
            for i in 0..node.child_count() {
                if let Some(child) = node.child(i) {
                    if child.kind() == "identifier" {
                        return get_text(&child, source);
                    }
                }
            }
            String::new()
        }
    }
}

/// Check if a declarator is a pointer or array type.
fn is_pointer_or_array(node: &Node) -> bool {
    match node.kind() {
        "pointer_declarator" => true,
        "array_declarator" => true,
        _ => {
            for i in 0..node.child_count() {
                if let Some(child) = node.child(i) {
                    if child.kind() == "pointer_declarator" || child.kind() == "array_declarator" {
                        return true;
                    }
                }
            }
            false
        }
    }
}

/// Get the operator text from a binary_expression.
fn get_operator_text(node: &Node, source: &str) -> String {
    // Try field name first
    if let Some(op) = node.child_by_field_name("operator") {
        return get_text(&op, source);
    }
    // Fall back to searching unnamed children
    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            let kind = child.kind();
            if matches!(
                kind,
                "<" | "<="
                    | ">"
                    | ">="
                    | "=="
                    | "!="
                    | "&&"
                    | "||"
                    | "+"
                    | "-"
                    | "*"
                    | "/"
                    | "%"
                    | "<<"
                    | ">>"
            ) {
                return kind.to_string();
            }
        }
    }
    String::new()
}

/// Get the assignment operator from an assignment_expression.
fn get_assignment_operator(node: &Node, source: &str) -> String {
    if let Some(op) = node.child_by_field_name("operator") {
        return get_text(&op, source);
    }
    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            let kind = child.kind();
            if matches!(kind, "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "<<=" | ">>=") {
                return kind.to_string();
            }
        }
    }
    "=".to_string()
}

/// Extract var key and operator from update_expression (x++, --x, etc.)
fn get_update_info(node: &Node, source: &str, names: &ShadowedNames) -> (Option<String>, String) {
    let mut var_name = None;
    let mut op = String::new();
    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            if child.kind() == "identifier" {
                var_name = Some(names.key(&child, &get_text(&child, source)).into_owned());
            } else if child.kind() == "++" || child.kind() == "--" {
                op = child.kind().to_string();
            }
        }
    }
    (var_name, op)
}

/// Collect parameter ranges from a function declarator.
fn collect_param_ranges(
    declarator: &Node,
    source: &str,
    macros: &MacroConstantMap,
    names: &ShadowedNames,
    state: &mut RangeMap,
) {
    // Look for parameter_list in the function_declarator
    let func_decl = if declarator.kind() == "function_declarator" {
        Some(*declarator)
    } else {
        // Might be pointer_declarator wrapping a function_declarator
        find_child_of_kind(declarator, "function_declarator")
    };

    let func_decl = match func_decl {
        Some(fd) => fd,
        None => return,
    };

    if let Some(params) = func_decl.child_by_field_name("parameters") {
        for i in 0..params.child_count() {
            if let Some(param) = params.child(i) {
                if param.kind() == "parameter_declaration" {
                    let var_type = extract_var_type_from_declaration(&param, source, macros);
                    if let Some(decl) = param.child_by_field_name("declarator") {
                        let name = get_declarator_name(&decl, source);
                        if !name.is_empty() && !is_pointer_or_array(&decl) {
                            let range = var_type
                                .as_ref()
                                .map(|t| t.full_range())
                                .unwrap_or(ValueRange::new(i64::MIN, i64::MAX));
                            let key = names.key_of_parameter(&name).into_owned();
                            state.insert(key, TypedRange { range, var_type });
                        }
                    }
                }
            }
        }
    }
}

/// Collect types for uninitialized local variable declarations (e.g., `int data;`).
/// The type information is used as a fallback in assignment processing so that
/// `data = atoi(buf)` uses [INT_MIN, INT_MAX] instead of [i64::MIN, i64::MAX].
fn collect_local_decl_types(
    body: &Node,
    source: &str,
    macros: &MacroConstantMap,
    names: &ShadowedNames,
    types: &mut HashMap<String, VarType>,
) {
    for i in 0..body.named_child_count() {
        if let Some(child) = body.named_child(i) {
            if child.kind() == "declaration" {
                if let Some(var_type) = extract_var_type_from_declaration(&child, source, macros) {
                    if let Some(decl) = child.child_by_field_name("declarator") {
                        if !is_pointer_or_array(&decl) {
                            let name = get_declarator_name(&decl, source);
                            if !name.is_empty() {
                                let key = names.key_of_declarator(&decl, &name).into_owned();
                                types.entry(key).or_insert(var_type.clone());
                            }
                        }
                        // Also handle init_declarator
                        if decl.kind() == "init_declarator" {
                            if let Some(inner) = decl.child_by_field_name("declarator") {
                                if !is_pointer_or_array(&inner) {
                                    let name = get_declarator_name(&inner, source);
                                    if !name.is_empty() {
                                        let key =
                                            names.key_of_declarator(&inner, &name).into_owned();
                                        types.entry(key).or_insert(var_type);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if child.kind() == "compound_statement" || child.kind().starts_with("preproc_") {
                collect_local_decl_types(&child, source, macros, names, types);
            }
        }
    }
}

/// Find a direct child of a specific kind.
fn find_child_of_kind<'a>(node: &Node<'a>, kind: &str) -> Option<Node<'a>> {
    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            if child.kind() == kind {
                return Some(child);
            }
            // Recurse one level for wrapper nodes
            if let Some(found) = find_child_of_kind(&child, kind) {
                return Some(found);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::cfg;

    fn parse_and_analyze(code: &str) -> (tree_sitter::Tree, String, Option<RangeAnalysisResult>) {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let source = code.to_string();
        let root = tree.root_node();
        let macros =
            const_eval::collect_macro_constants(&root, &source, crate::settings::IntFacts::LP64);

        // Find function_definition
        let func_node = find_first_function(&root);
        let func_node = match func_node {
            Some(n) => n,
            None => return (tree, source, None),
        };

        let function_cfg = cfg::build_function_cfg(&func_node, &source);
        let function_cfg = match function_cfg {
            Some(c) => c,
            None => return (tree, source, None),
        };

        let empty_summaries = HashMap::new();
        let result = analyze_value_ranges(
            &function_cfg,
            &func_node,
            &source,
            &macros,
            &empty_summaries,
        );
        (tree, source, Some(result))
    }

    fn find_first_function<'a>(node: &Node<'a>) -> Option<Node<'a>> {
        if node.kind() == "function_definition" {
            return Some(*node);
        }
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                if let Some(found) = find_first_function(&child) {
                    return Some(found);
                }
            }
        }
        None
    }

    /// Helper: get range of a variable at a given line (1-based).
    fn get_range_at_line(code: &str, var_name: &str, line: usize) -> Option<ValueRange> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let source = code.to_string();
        let root = tree.root_node();
        let macros =
            const_eval::collect_macro_constants(&root, &source, crate::settings::IntFacts::LP64);

        let func_node = find_first_function(&root)?;
        let function_cfg = cfg::build_function_cfg(&func_node, &source)?;
        let body = func_node.child_by_field_name("body")?;
        let empty_summaries = HashMap::new();
        let result = analyze_value_ranges(
            &function_cfg,
            &func_node,
            &source,
            &macros,
            &empty_summaries,
        );

        // Convert line number to byte offset
        let byte_offset = line_to_byte_offset(&source, line)?;

        get_var_range_at(
            &result,
            &function_cfg,
            &body,
            &source,
            &macros,
            var_name,
            byte_offset,
        )
    }

    fn line_to_byte_offset(source: &str, line: usize) -> Option<usize> {
        let mut current_line = 1;
        for (offset, ch) in source.char_indices() {
            if current_line == line {
                return Some(offset);
            }
            if ch == '\n' {
                current_line += 1;
            }
        }
        if current_line == line {
            Some(source.len())
        } else {
            None
        }
    }

    #[test]
    fn a_backward_goto_loop_widens_to_the_type_bound() {
        // `again:` ... `goto again;` closes a loop the CFG records as a Goto
        // edge, not a BackEdge. Widening at its head takes `i` to INT_MAX;
        // without it `i` crept one value per trip until the iteration cap,
        // and the range at the head stopped near the cap.
        let code = r#"
void f(int *p) {
    int i = 0;
again:
    p[i] = 0;
    i++;
    if (p[i]) goto again;
}
"#;
        // Before `i++`, on each trip round the loop.
        let r = get_range_at_line(code, "i", 6).expect("a range for i in the loop");
        assert_eq!(r.min, 0, "{r:?}");
        assert_eq!(r.max, i64::from(i32::MAX), "{r:?}");
    }

    #[test]
    fn a_capped_analysis_keeps_no_ranges() {
        // Stopped before converging, the ranges reached so far can be too
        // narrow, which is unsound; the analysis then keeps none at all.
        let code = r#"
void f(int *p) {
    int i = 0;
again:
    p[i] = 0;
    i++;
    if (p[i]) goto again;
}
"#;
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let root = tree.root_node();
        let macros =
            const_eval::collect_macro_constants(&root, code, crate::settings::IntFacts::LP64);
        let func = find_first_function(&root).unwrap();
        let fcfg = cfg::build_function_cfg(&func, code).unwrap();
        let empty: HashMap<String, crate::analyze::function_summary::FunctionSummary> =
            HashMap::new();
        let capped = analyze_value_ranges_capped(
            &fcfg,
            &func,
            code,
            &macros,
            &empty,
            &replay_summaries_of(&empty),
            1,
            &LibraryCalls::none(crate::settings::IntFacts::default()),
        );
        assert!(capped.block_entry_ranges.is_empty() && capped.block_exit_ranges.is_empty());
        let full = analyze_value_ranges(&fcfg, &func, code, &macros, &empty);
        assert!(!full.block_entry_ranges.is_empty());
    }

    #[test]
    fn test_simple_assignment() {
        let code = r#"
void f(void) {
    int x = 5;
    int y = x;
}
"#;
        let (_, _, result) = parse_and_analyze(code);
        assert!(result.is_some());
    }

    #[test]
    fn test_if_narrowing() {
        let code = r#"
int f(int x) {
    if (x > 0) {
        return x;
    }
    return 0;
}
"#;
        // After the `if (x > 0)` on the true branch, x should be [1, INT_MAX]
        let (_, _, result) = parse_and_analyze(code);
        assert!(result.is_some());
    }

    #[test]
    fn test_guard_pattern() {
        // if (x == 0) return; — after this, x should be non-zero
        let code = r#"
int f(int x) {
    if (x == 0) return -1;
    return 100 / x;
}
"#;
        let (_, _, result) = parse_and_analyze(code);
        assert!(result.is_some());
    }

    #[test]
    fn test_assignment_propagation() {
        let code = r#"
void f(void) {
    int x = 10;
    int y = x + 5;
    x = 20;
}
"#;
        let range = get_range_at_line(code, "x", 4);
        // After `int x = 10;`, before `int y = x + 5;`, x should be [10, 10]
        assert_eq!(range, Some(ValueRange::exact(10)));
    }

    #[test]
    fn test_loop_convergence() {
        let code = r#"
void f(void) {
    int i = 0;
    while (i < 10) {
        i++;
    }
}
"#;
        let (_, _, result) = parse_and_analyze(code);
        assert!(result.is_some());
        // Should converge without hitting iteration limit
    }

    #[test]
    fn test_compound_and_condition() {
        let code = r#"
int f(int x) {
    if (x >= 0 && x < 100) {
        return x;
    }
    return -1;
}
"#;
        let (_, _, result) = parse_and_analyze(code);
        assert!(result.is_some());
    }

    #[test]
    fn test_unsigned_type_range() {
        let code = r#"
void f(void) {
    unsigned int x = 0;
    x = x + 1;
    int y = x;
}
"#;
        // At line 4 (x = x + 1), x is still [0, 0] — the assignment hasn't run yet
        let range = get_range_at_line(code, "x", 4);
        assert_eq!(range, Some(ValueRange::exact(0)));
        // At line 5 (after x = x + 1 has executed), x should be [1, 1]
        let range = get_range_at_line(code, "x", 5);
        assert_eq!(range, Some(ValueRange::exact(1)));
    }

    #[test]
    fn test_division_guard() {
        // The key pattern: if (divisor == 0) return; — then divisor is safe
        let code = r#"
int safe_div(int a, int b) {
    if (b == 0) return 0;
    return a / b;
}
"#;
        // After the guard, on the false branch of `b == 0`, b should not be [0,0]
        let (_, _, result) = parse_and_analyze(code);
        assert!(result.is_some());
    }

    #[test]
    fn test_eq_zero_guard_narrows_unsigned_fallthrough() {
        // if (b == 0U) return; — on the fall-through path b must be non-zero.
        // For an unsigned int parameter (range [0, UINT32_MAX]), the false branch of
        // `b == 0` should narrow b to [1, UINT32_MAX], not leave it as [0, UINT32_MAX].
        //
        // A dummy statement in the fall-through block before the return ensures that
        // block.byte_range.0 is anchored before the queried line's whitespace.
        // Line numbers: 1=empty, 2=sig, 3=if, 4=dummy, 5=return b, 6=}
        let code = r#"
unsigned int f(unsigned int b) {
    if (b == 0U) return 0U;
    unsigned int keep = b;
    return keep;
}
"#;
        // Line 5 is `    return keep;` — on fall-through b (and keep) should be >= 1
        let range = get_range_at_line(code, "b", 5);
        let r = range.expect("should have range for b at line 5");
        assert!(
            r.min >= 1,
            "b should be >= 1 after == 0 guard, got min={}",
            r.min
        );
    }

    #[test]
    fn test_or_condition_fallthrough_narrows_both_bounds() {
        // if (b == 0U || b >= BITS) return; — rotright pattern.
        // Fall-through: b != 0 AND b < BITS, so b in [1, 31].
        //
        // A dummy statement in the fall-through block before the return ensures
        // block.byte_range.0 is anchored before the queried line's whitespace.
        // Lines: 1=empty, 2=#define, 3=sig, 4=if {, 5=return a, 6=}, 7=dummy, 8=return b, 9=}
        let code = r#"
#define BITS 32U
unsigned int rotright(unsigned int a, unsigned int b) {
    if (b == 0U || b >= BITS) {
        return a;
    }
    unsigned int keep = b;
    return keep;
}
"#;
        // Line 8 is `    return keep;` — after the || guard, b must be in [1, 31]
        let range = get_range_at_line(code, "b", 8);
        let r = range.expect("should have range for b at line 8");
        assert!(
            r.min >= 1,
            "b should be >= 1 after == 0 || >= 32 guard, got min={}",
            r.min
        );
        assert!(
            r.max <= 31,
            "b should be <= 31 after == 0 || >= 32 guard, got max={}",
            r.max
        );
    }

    #[test]
    fn test_negation_condition() {
        let code = r#"
int f(int x) {
    if (!x) return 0;
    return 100 / x;
}
"#;
        let (_, _, result) = parse_and_analyze(code);
        assert!(result.is_some());
    }

    // -----------------------------------------------------------------------
    // Inter-procedural return range tests
    // -----------------------------------------------------------------------

    /// Helper: parse code with multiple functions, compute summaries, and get
    /// the range of a variable at a given line in the LAST function.
    fn get_range_at_line_with_summaries(
        code: &str,
        var_name: &str,
        line: usize,
    ) -> Option<ValueRange> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let source = code.to_string();
        let root = tree.root_node();
        let macros =
            const_eval::collect_macro_constants(&root, &source, crate::settings::IntFacts::LP64);
        let summaries = crate::analyze::function_summary::compute_summaries(
            &root,
            &source,
            &macros,
            true,
            &[],
            &std::collections::HashMap::new(),
            &std::collections::HashMap::new(),
        );

        // Find the last function_definition (the caller)
        fn find_functions<'a>(node: &Node<'a>, out: &mut Vec<Node<'a>>) {
            if node.kind() == "function_definition" {
                out.push(*node);
            }
            for i in 0..node.child_count() {
                if let Some(child) = node.child(i) {
                    find_functions(&child, out);
                }
            }
        }
        let mut funcs = Vec::new();
        find_functions(&root, &mut funcs);
        let func_node = funcs.last().copied()?;
        let function_cfg = cfg::build_function_cfg(&func_node, &source)?;
        let body = func_node.child_by_field_name("body")?;
        let result = analyze_value_ranges(&function_cfg, &func_node, &source, &macros, &summaries);

        let byte_offset = line_to_byte_offset(&source, line)?;
        get_var_range_at(
            &result,
            &function_cfg,
            &body,
            &source,
            &macros,
            var_name,
            byte_offset,
        )
    }

    #[test]
    fn test_call_constant_return() {
        let code = r#"
int get_five(void) { return 5; }
void caller(void) {
    int x = get_five();
    int y = x;
}
"#;
        // After `int x = get_five();`, x should be [5, 5]
        let range = get_range_at_line_with_summaries(code, "x", 5);
        assert_eq!(range, Some(ValueRange::exact(5)));
    }

    #[test]
    fn test_call_multiple_returns() {
        let code = r#"
int get_bounded(int flag) {
    if (flag) return 1;
    return 10;
}
void caller(void) {
    int x = get_bounded(1);
    int y = x;
}
"#;
        // get_bounded returns [1, 10], so x should be [1, 10]
        let range = get_range_at_line_with_summaries(code, "x", 8);
        assert_eq!(range, Some(ValueRange::new(1, 10)));
    }

    #[test]
    fn test_call_assignment_return_range() {
        let code = r#"
int get_nonzero(void) { return 42; }
void caller(void) {
    int x = 0;
    x = get_nonzero();
    int y = x;
}
"#;
        // After `x = get_nonzero();`, x should be [42, 42]
        let range = get_range_at_line_with_summaries(code, "x", 6);
        assert_eq!(range, Some(ValueRange::exact(42)));
    }

    #[test]
    fn test_call_unevaluable_return() {
        let code = r#"
int get_param(int p) { return p; }
void caller(void) {
    int x = get_param(5);
    int y = x;
}
"#;
        // get_param returns its parameter — not a constant, so return_range is None.
        // x should fall back to full int range.
        let range = get_range_at_line_with_summaries(code, "x", 5);
        assert_eq!(range, Some(ValueRange::new(-2147483648, 2147483647)));
    }

    /// The induction variable of a `for` whose initializer *declares* it must
    /// advance across the back edge. `process_for` records the initializer and
    /// the update as bare expression nodes, not `expression_statement`s, so
    /// before the top-level dispatch arm existed neither `i = 0` nor `i++` was
    /// ever applied and `i` stayed pinned at its initial value in every block
    /// of the loop -- which reads as "provably in bounds" to a rule.
    #[test]
    fn test_for_init_declared_induction_var_advances() {
        let code = "\
int f(void) {
    int a[5];
    for (int i = 0; i <= 5; i++) {
a[i] = 0;
    }
    return 0;
}
";
        assert_eq!(get_range_at_line(code, "i", 4), Some(ValueRange::new(0, 5)));
    }

    /// The same loop with a strict bound stops one short, which is what lets a
    /// rule tell the safe walk from the off-by-one one.
    #[test]
    fn test_for_init_declared_induction_var_strict_bound() {
        let code = "\
int f(void) {
    int a[5];
    for (int i = 0; i < 5; i++) {
a[i] = 0;
    }
    return 0;
}
";
        assert_eq!(get_range_at_line(code, "i", 4), Some(ValueRange::new(0, 4)));
    }

    /// A decrementing loop guarded by `i >= 0` reaches zero in its body -- the
    /// range INT33-C reads to know the divisor is not provably non-zero.
    #[test]
    fn test_for_decrementing_induction_var_reaches_zero() {
        let code = "\
int f(void) {
    for (int i = 5; i >= 0; i--) {
int r = 100 / i;
    }
    return 0;
}
";
        assert_eq!(get_range_at_line(code, "i", 3), Some(ValueRange::new(0, 5)));
    }

    /// Query the ranges a *consumer* sees at an expression, via the same
    /// `get_all_var_ranges_at` path `vra_access::var_ranges_replay_at` uses.
    /// Deliberately not `get_range_at_line`: a line-start offset can fall
    /// between statements and read as "no range" for reasons unrelated to
    /// the branch being tested.
    fn range_at_expr(code: &str, var: &str, needle: &str) -> Option<ValueRange> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let source = code.to_string();
        let root = tree.root_node();
        let macros =
            const_eval::collect_macro_constants(&root, &source, crate::settings::IntFacts::LP64);
        let func_node = find_first_function(&root)?;
        let function_cfg = cfg::build_function_cfg(&func_node, &source)?;
        let body = func_node.child_by_field_name("body")?;
        let empty = HashMap::new();
        let result = analyze_value_ranges(&function_cfg, &func_node, &source, &macros, &empty);
        let offset = source.find(needle)?;
        get_all_var_ranges_at(&result, &function_cfg, &body, &source, &macros, offset)?
            .get(var)
            .copied()
    }

    /// `do { ... } while (i)` re-enters the body only when `i` is non-zero,
    /// so the count stepped down by one before the shift stays in [0, 3],
    /// the range `while (i)` gives. Widening the body itself pushed `i` to 0
    /// before the step, and `i -= 1` then wrapped to the full range.
    #[test]
    fn a_do_loop_narrows_its_back_edge_by_its_condition() {
        for cond in ["i", "i != 0", "i > 0"] {
            let code = format!(
                "unsigned f(unsigned x) {{ unsigned i = 4; unsigned r = 0; \
                 do {{ i -= 1; r |= x >> i; }} while ({cond}); return r; }}"
            );
            assert_eq!(
                range_at_expr(&code, "i", "x >> i"),
                Some(ValueRange::new(0, 3)),
                "while ({cond})"
            );
        }
    }

    /// The back edge narrows only by what its condition proves: a condition
    /// on another variable says nothing about `i`, which wraps.
    #[test]
    fn a_do_loop_condition_on_another_variable_narrows_nothing() {
        let code = "unsigned f(unsigned x, unsigned j) { unsigned i = 4; unsigned r = 0; \
                    do { i -= 1; r |= x >> i; } while (j); return r; }";
        assert_eq!(
            range_at_expr(code, "i", "x >> i"),
            Some(ValueRange::new(0, i64::from(u32::MAX)))
        );
    }

    /// A `continue` in a do body reaches the condition block, the loop's
    /// widening point, so the loop still converges.
    #[test]
    fn a_do_body_a_continue_enters_still_converges() {
        let code = "int f(int *p) { int i = 0; \
                    do { if (p[i]) continue; i++; p[i] = 0; } while (i < 100); return i; }";
        let r = range_at_expr(code, "i", "p[i] = 0").expect("the analysis converges");
        assert!(r.min <= 1 && r.max >= 100, "{r:?}");
    }

    /// A branch whose condition contradicts the incoming range cannot execute,
    /// so VRA must abstain there rather than hand out the incoming value.
    /// This is Juliet's standard CWE-190 good-sink shape, so a stale range
    /// makes every value-based rule assert on a point that never runs
    /// .
    #[test]
    fn contradicted_branch_reports_no_range() {
        let code = "
void f(void) {
    char data;
    data = 127;
    if (data < 127) {
        char result = data + 1;
    }
}
";
        assert_eq!(range_at_expr(code, "data", "data + 1"), None);
    }

    /// ...but the branch stays live when a second disjunct can reach it.
    /// Only the first disjunct is contradicted; pruning the edge here would
    /// cost a real finding.
    #[test]
    fn disjunct_keeps_a_contradicted_branch_live() {
        let code = "
void f(int flag) {
    char data;
    data = 127;
    if (data < 127 || flag) {
        char result = data + 1;
    }
}
";
        assert_eq!(
            range_at_expr(code, "data", "data + 1"),
            Some(ValueRange::new(127, 127))
        );
    }

    /// The `&&` mirror: negating `a && b` only requires ONE conjunct to fail,
    /// so the false edge must not carry `!a`'s constraint for a variable the
    /// other conjunct never mentions.
    #[test]
    fn conjunct_keeps_a_contradicted_false_edge_live() {
        let code = "
void f(int flag) {
    char data;
    data = 127;
    if (data >= 127 && flag) {
    } else {
        char result = data + 1;
    }
}
";
        assert_eq!(
            range_at_expr(code, "data", "data + 1"),
            Some(ValueRange::new(127, 127))
        );
    }

    /// Operand order must not matter. The same disjunction with the
    /// constrained variable on the RIGHT is the mirror of
    /// `disjunct_keeps_a_contradicted_branch_live`, and regressed once
    /// because the one-sided correction only ran for left-only variables
    /// .
    #[test]
    fn disjunct_keeps_a_contradicted_branch_live_right_operand() {
        let code = "
void f(int flag) {
    char data;
    data = 127;
    if (flag || data < 127) {
        char result = data + 1;
    }
}
";
        assert_eq!(
            range_at_expr(code, "data", "data + 1"),
            Some(ValueRange::new(127, 127))
        );
    }

    /// The `&&` false-edge mirror, for the same reason: `!(a && b)` needs only
    /// one conjunct to fail, whichever side names the variable.
    #[test]
    fn conjunct_keeps_a_contradicted_false_edge_live_right_operand() {
        let code = "
void f(int flag) {
    char data;
    data = 127;
    if (flag && data >= 127) {
    } else {
        char result = data + 1;
    }
}
";
        assert_eq!(
            range_at_expr(code, "data", "data + 1"),
            Some(ValueRange::new(127, 127))
        );
    }

    /// A satisfiable branch keeps narrowing normally -- the dead-edge rule
    /// must not disturb the ordinary case.
    #[test]
    fn satisfiable_branch_still_narrows() {
        let code = "
void f(void) {
    char data;
    data = 100;
    if (data < 127) {
        char result = data + 1;
    }
}
";
        assert_eq!(
            range_at_expr(code, "data", "data + 1"),
            Some(ValueRange::new(100, 100))
        );
    }

    /// `i < n` against an unconstrained `n` proves only `i <= INT_MAX - 1`
    /// on the true edge. Reading the bound's LOWER end there claimed
    /// `i <= INT_MIN - 1`, which contradicts any counter and -- once an empty
    /// intersection prunes the edge -- makes the whole loop body dead
    /// .
    #[test]
    fn range_bound_true_edge_keeps_loop_body_live() {
        let code = "
void f(int n) {
    int i = 0;
    while (i < n) {
        int result = i + 1;
        i++;
    }
}
";
        let r = range_at_expr(code, "i", "i + 1").expect("loop body must be reachable");
        assert_eq!(r.min, 0);
        assert!(
            r.max >= 0,
            "true edge of `i < n` must admit i = 0, got {:?}",
            r
        );
    }

    /// The mirror: `n > i` with the counter on the right reaches the same
    /// arm through the reversed operator.
    #[test]
    fn range_bound_true_edge_keeps_loop_body_live_reversed() {
        let code = "
void f(int n) {
    int i = 0;
    while (n > i) {
        int result = i + 1;
        i++;
    }
}
";
        let r = range_at_expr(code, "i", "i + 1").expect("loop body must be reachable");
        assert_eq!(r.min, 0);
    }

    /// Every comparison's two edges read opposite ends of a range bound: the
    /// edge that admits MORE values takes the endpoint that keeps them. With
    /// `b` in [10, 20], `x < b` true admits x up to 19 and false admits x
    /// down to 10.
    #[test]
    fn range_bound_edges_use_the_admitting_endpoint() {
        let code = "
void f(int b) {
    int x = 15;
    if (b < 10) return;
    if (b > 20) return;
    if (x < b) {
        int t = x + 1;
    } else {
        int e = x + 2;
    }
}
";
        assert_eq!(
            range_at_expr(code, "x", "x + 1"),
            Some(ValueRange::new(15, 15)),
            "x = 15 satisfies x < b for b in [16, 20]"
        );
        assert_eq!(
            range_at_expr(code, "x", "x + 2"),
            Some(ValueRange::new(15, 15)),
            "x = 15 satisfies x >= b for b in [10, 15]"
        );
    }

    /// A dead block's successors are dead too, not "live with no ranges". A
    /// `p = 0` on one arm below an unreachable test used to join with the
    /// other arm's empty state into a definite p = [0, 0] at a point the
    /// analysis had already proved unreachable, and a consumer then proved
    /// `buf + p` safe on that value.
    #[test]
    fn dead_block_successors_are_dead() {
        let code = "
void g(long long *out);
void f(int flag) {
    long long p;
    char data;
    data = 127;
    if (data < 127) {
        if (flag) { g(&p); } else { p = 0; }
        char buf[10];
        buf[p] = 1;
    }
}
";
        assert_eq!(range_at_expr(code, "p", "buf[p] = 1"), None);
    }

    /// A callee writes through `&x` no matter where in the statement the
    /// call sits: an assignment's RHS and an `if` condition are the two
    /// shapes `sscanf`-style parsing takes in real code, and both left `x`
    /// pinned at its initialiser.
    #[test]
    fn address_taken_arg_of_nested_call_is_widened() {
        let code = "
int sscanf(const char *s, const char *fmt, ...);
void f(const char *s) {
    int x = 0;
    int n = 0;
    n = sscanf(s, \"%d\", &x);
    int a = x + 1;
    if (sscanf(s, \"%d\", &n) == 1) {
        int b = n + 1;
    }
}
";
        assert_eq!(
            range_at_expr(code, "x", "x + 1"),
            Some(ValueRange::new(i32::MIN as i64, i32::MAX as i64))
        );
        assert_eq!(
            range_at_expr(code, "n", "n + 1"),
            Some(ValueRange::new(i32::MIN as i64, i32::MAX as i64))
        );
    }

    /// A conjunction whose operands contradict EACH OTHER is unsatisfiable
    /// no matter what flows in. Intersecting the two constraints gives the
    /// empty set, and an empty set must not degrade to "no constraint": that
    /// hands the incoming value to a branch that never executes -- the same
    /// failure 1014 fixed for a single contradicted comparison, one merge
    /// further up.
    #[test]
    fn self_contradictory_conjunction_reports_no_range() {
        let code = "
void f(void) {
    int x = 10;
    if (x > 5 && x < 3) {
        int result = x + 1;
    }
}
";
        assert_eq!(range_at_expr(code, "x", "x + 1"), None);
    }

    /// A third conjunct must not resurrect an already-empty intersection.
    /// `(a && b) && c` merges left-to-right, so an empty `a && b` that
    /// collapsed to "unconstrained" would let `c` re-supply a live range
    /// .
    #[test]
    fn later_conjunct_does_not_resurrect_an_empty_intersection() {
        let code = "
void f(void) {
    int x = 10;
    if (x > 5 && x < 3 && x == 10) {
        int result = x + 1;
    }
}
";
        assert_eq!(range_at_expr(code, "x", "x + 1"), None);
    }

    /// The `||` mirror: the false edge of `a || b` is `!a && !b`, so a
    /// tautology's else-branch is the same unsatisfiable intersection
    /// .
    #[test]
    fn tautological_disjunction_false_edge_reports_no_range() {
        let code = "
void f(void) {
    int x = 10;
    if (x < 3 || x >= 3) {
    } else {
        int result = x + 1;
    }
}
";
        assert_eq!(range_at_expr(code, "x", "x + 1"), None);
    }

    /// An unsatisfiable conjunct disjoined with a live alternative leaves
    /// exactly the alternative: the empty set is the identity of join, so it
    /// must neither kill the edge nor widen the other operand's range
    /// .
    #[test]
    fn empty_conjunct_is_identity_under_disjunction() {
        let code = "
void f(void) {
    int x = 10;
    if ((x > 5 && x < 3) || x == 10) {
        int result = x + 1;
    }
}
";
        assert_eq!(
            range_at_expr(code, "x", "x + 1"),
            Some(ValueRange::new(10, 10))
        );
    }

    /// A satisfiable conjunction keeps intersecting normally -- the
    /// empty-set rule must not disturb the ordinary narrowing case
    /// .
    #[test]
    fn satisfiable_conjunction_still_narrows() {
        let code = "
void f(int x) {
    if (x > 5 && x < 20) {
        int result = x + 1;
    }
}
";
        assert_eq!(
            range_at_expr(code, "x", "x + 1"),
            Some(ValueRange::new(6, 19))
        );
    }

    /// The range a declaration's type holds everywhere: the data model's
    /// width when one is declared, otherwise C's least range.
    #[test]
    fn a_declarations_guaranteed_range_falls_back_to_cs_least_range() {
        let range_of = |decl: &str, facts| {
            let mut parser = tree_sitter::Parser::new();
            parser.set_language(&crate::parser::c_language()).unwrap();
            let tree = parser.parse(decl, None).unwrap();
            let macros = const_eval::collect_macro_constants(&tree.root_node(), decl, facts);
            let node = tree.root_node().named_child(0).unwrap();
            declaration_guaranteed_range(&node, decl, &macros).map(|r| (r.min, r.max))
        };
        use crate::settings::IntFacts;
        assert_eq!(
            range_of("int i;", IntFacts::LP64),
            Some((i32::MIN as i64, i32::MAX as i64))
        );
        assert_eq!(
            range_of("int i;", IntFacts::default()),
            Some((-32767, 32767))
        );
        assert_eq!(range_of("char c;", IntFacts::default()), Some((0, 127)));
        assert_eq!(
            range_of("unsigned char c;", IntFacts::default()),
            Some((0, 255))
        );
        assert_eq!(
            range_of("long n;", IntFacts::default()),
            Some((-2147483647, 2147483647))
        );
        assert_eq!(range_of("my_index_t i;", IntFacts::default()), None);
    }

    /// The ranges after every statement of `block` that ends at or before
    /// `offset`, replayed from the block's entry the way the full-copy
    /// checkpoints stored them.
    fn replayed_ranges(
        result: &RangeAnalysisResult,
        block: &BasicBlock,
        body: &Node,
        source: &str,
        macros: &MacroConstantMap,
        offset: usize,
    ) -> Option<VarRangeMap> {
        let mut state = result.block_entry_ranges.get(&block.id)?.clone();
        let nodes = resolve_block_statement_nodes(body, block);
        for (i, &(_start, end)) in block.statements.iter().enumerate() {
            if end > offset {
                break;
            }
            if let Some(node) = nodes[i] {
                let empty_types = HashMap::new();
                process_statement_for_ranges(
                    &node,
                    source,
                    macros,
                    &*result.replay_summaries,
                    &mut state,
                    &empty_types,
                    &*result.constant_types,
                    &result.aliases,
                    &result.file_scope,
                    &result.names,
                );
            }
        }
        let ranges = result.ranges_at(&state, offset);
        (!ranges.is_empty()).then_some(ranges)
    }

    /// Every block's answer at every statement boundary, from the stored
    /// changes, against a replay from the block's entry.
    fn assert_checkpoints_replay(code: &str) -> usize {
        let (tree, source, result) = parse_and_analyze(code);
        let result = result.expect("the function analyses");
        let func = find_first_function(&tree.root_node()).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let function_cfg = cfg::build_function_cfg(&func, &source).unwrap();
        let macros = const_eval::collect_macro_constants(
            &tree.root_node(),
            &source,
            crate::settings::IntFacts::LP64,
        );
        let mut queries = 0;
        for block in &function_cfg.blocks {
            let mut offsets: Vec<usize> = block
                .statements
                .iter()
                .flat_map(|&(start, end)| [start, start + 1, end - 1, end])
                .collect();
            offsets.dedup();
            for offset in offsets {
                if find_block_id_containing(&result, &function_cfg, offset) != Some(block.id) {
                    continue;
                }
                let stored =
                    get_all_var_ranges_at(&result, &function_cfg, &body, &source, &macros, offset);
                let replayed = replayed_ranges(&result, block, &body, &source, &macros, offset);
                assert_eq!(stored, replayed, "at byte {offset} of block {:?}", block.id);
                queries += 1;
            }
        }
        queries
    }

    fn chained_locals(n: usize) -> String {
        let mut code = String::from("int chain(int x)\n{\n    int a0 = x;\n");
        for i in 1..n {
            code.push_str(&format!("    int a{i} = a{} + x;\n", i - 1));
        }
        code.push_str(&format!("    return a{};\n}}\n", n - 1));
        code
    }

    fn checkpoint_entries(code: &str) -> usize {
        let (_tree, _source, result) = parse_and_analyze(code);
        result
            .expect("the function analyses")
            .block_checkpoints
            .values()
            .map(BlockCheckpoints::stored_entries)
            .sum()
    }

    #[test]
    fn stored_changes_answer_as_a_replay_from_the_block_entry_does() {
        // Long enough to cross several full copies, with names set again,
        // narrowed by branches, and left alone across blocks.
        let mut code = String::from("int f(int x, unsigned u)\n{\n    int t = 0;\n");
        for i in 0..160 {
            code.push_str(&format!("    int v{i} = x + {i};\n"));
            if i % 7 == 0 {
                code.push_str(&format!("    t = v{i} / 2;\n"));
            }
            if i % 40 == 0 {
                code.push_str(&format!(
                    "    if (u < {i}u) {{ t = (int)u; v{i} = 3; }} else {{ x = 1; }}\n"
                ));
            }
        }
        code.push_str("    for (int k = 0; k < 10; k++) { t += k; }\n    return t;\n}\n");
        assert!(assert_checkpoints_replay(&code) > 600);
        assert!(assert_checkpoints_replay(&chained_locals(200)) > 700);
        assert!(assert_checkpoints_replay("int g(int x) { return x; }\n") > 0);

        // Few names set many times: copies are taken, and answers between
        // them still replay from the copy before.
        let mut code = String::from("int h(int x)\n{\n    int p = 0, q = 1, r = 2;\n");
        for i in 0..120 {
            code.push_str(&format!("    p = {i};\n    q = p + 1;\n    r = q * 2;\n"));
        }
        code.push_str("    return p + q + r;\n}\n");
        let (_tree, _source, result) = parse_and_analyze(&code);
        let copies: usize = result
            .unwrap()
            .block_checkpoints
            .values()
            .map(|c| c.snapshots.len())
            .sum();
        assert!(copies >= 5, "{copies} copies");
        assert!(assert_checkpoints_replay(&code) > 1200);
    }

    #[test]
    fn a_change_that_drops_a_name_replays_as_dropped() {
        let typed = |lo, hi| TypedRange {
            range: ValueRange::new(lo, hi),
            var_type: None,
        };
        let before: RangeMap = [
            ("a".to_string(), typed(0, 1)),
            ("b".to_string(), typed(2, 3)),
        ]
        .into();
        let after: RangeMap = [
            ("b".to_string(), typed(2, 4)),
            ("c".to_string(), typed(5, 5)),
        ]
        .into();
        let mut changes = state_changes(&before, &after);
        changes.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(
            changes,
            vec![
                ("a".to_string(), None),
                ("b".to_string(), Some(typed(2, 4))),
                ("c".to_string(), Some(typed(5, 5))),
            ]
        );
        let checkpoints = BlockCheckpoints {
            ends: vec![10],
            changes: vec![changes],
            snapshots: Vec::new(),
        };
        let ranges = checkpoints.var_ranges_before(&before, 10);
        assert_eq!(ranges, keyed_ranges(&after));
        assert_eq!(
            checkpoints.var_ranges_before(&before, 9),
            keyed_ranges(&before)
        );
    }

    #[test]
    fn a_block_of_n_bindings_stores_linearly_many_entries() {
        // One block binding n names in turn: a full copy per statement held
        // n * (n + 1) / 2 entries (125250 at 500, 500500 at 1000).
        for n in [500, 1000] {
            let entries = checkpoint_entries(&chained_locals(n));
            assert!(entries <= 3 * n, "{n} bindings stored {entries} entries");
        }
        let small = checkpoint_entries(&chained_locals(500));
        let large = checkpoint_entries(&chained_locals(1000));
        assert!(large <= 2 * small + 64, "500 -> {small}, 1000 -> {large}");
    }

    /// The range of `var` just before the first occurrence of `needle`.
    fn range_before(code: &str, var: &str, needle: &str) -> Option<(i64, i64)> {
        range_at_expr(code, var, needle).map(|r| (r.min, r.max))
    }

    const INT_FULL: (i64, i64) = (i32::MIN as i64, i32::MAX as i64);

    #[test]
    fn a_blocks_own_variable_leaves_the_one_it_hides() {
        let code = "
int read_untrusted(void);
int f(void) {
    int x = 1;
    {
        int x = 2;
        x = read_untrusted();
        (void)(x + 0);
    }
    return 100 / x;
}
";
        assert_eq!(range_before(code, "x", "(void)(x +"), Some(INT_FULL));
        assert_eq!(range_before(code, "x", "return"), Some((1, 1)));
    }

    #[test]
    fn a_store_through_a_pointer_to_a_blocks_own_variable_leaves_the_one_it_hides() {
        let code = "
int read_untrusted(void);
int f(void) {
    int x = 1;
    {
        int x = 2;
        int *q = &x;
        *q = read_untrusted();
        (void)(x + 0);
    }
    return 100 / x;
}
";
        assert_eq!(range_before(code, "x", "(void)(x +"), Some(INT_FULL));
        assert_eq!(range_before(code, "x", "return"), Some((1, 1)));
    }

    #[test]
    fn a_call_handed_a_blocks_own_variable_leaves_the_one_it_hides() {
        let code = "
void fill(int *p);
int f(void) {
    int x = 1;
    {
        int x = 2;
        fill(&x);
        (void)(x + 0);
    }
    return 100 / x;
}
";
        assert_eq!(range_before(code, "x", "(void)(x +"), Some(INT_FULL));
        assert_eq!(range_before(code, "x", "return"), Some((1, 1)));
    }

    #[test]
    fn each_nested_block_reads_its_own_variable() {
        let code = "
int f(void) {
    int x = 1;
    {
        int x = 2;
        {
            int x = 3;
            (void)(x + 30);
        }
        (void)(x + 20);
        if (x > 1)
            (void)(x + 21);
    }
    return x + 10;
}
";
        assert_eq!(range_before(code, "x", "(void)(x + 30)"), Some((3, 3)));
        assert_eq!(range_before(code, "x", "(void)(x + 20)"), Some((2, 2)));
        assert_eq!(range_before(code, "x", "(void)(x + 21)"), Some((2, 2)));
        assert_eq!(range_before(code, "x", "return"), Some((1, 1)));
    }

    #[test]
    fn a_loops_own_counter_leaves_the_variable_it_hides() {
        let code = "
int f(void) {
    int i = 7;
    for (int i = 3; i > 0; i--) {
        (void)(i + 0);
    }
    return i;
}
";
        assert_eq!(range_before(code, "i", "(void)(i +"), Some((1, 3)));
        assert_eq!(range_before(code, "i", "return"), Some((7, 7)));
    }

    #[test]
    fn a_name_declared_again_after_a_block_is_a_new_variable() {
        let code = "
int read_untrusted(void);
int f(void) {
    {
        int x = 0;
        (void)(x + 0);
    }
    (void)read_untrusted();
    int x = 5;
    return x;
}
";
        assert_eq!(range_before(code, "x", "(void)(x"), Some((0, 0)));
        // Between the two, neither is in scope.
        assert_eq!(range_before(code, "x", "(void)read"), None);
        assert_eq!(range_before(code, "x", "return"), Some((5, 5)));
    }

    #[test]
    fn a_block_variable_hiding_a_file_scope_object_leaves_the_object() {
        let code = "
int x;
int f(void) {
    x = 1;
    {
        int x = 0;
        (void)(x + 0);
    }
    return x;
}
";
        assert_eq!(range_before(code, "x", "(void)(x +"), Some((0, 0)));
        assert_eq!(range_before(code, "x", "return x"), Some((1, 1)));
    }

    #[test]
    fn a_block_variable_hiding_a_parameter_leaves_the_parameter() {
        let code = "
int f(int p) {
    if (p < 1 || p > 9)
        return 0;
    {
        int p = 0;
        (void)(p + 0);
    }
    return p;
}
";
        assert_eq!(range_before(code, "p", "(void)(p +"), Some((0, 0)));
        assert_eq!(range_before(code, "p", "return p"), Some((1, 9)));
    }

    #[test]
    fn a_name_declared_in_each_preprocessor_arm_joins_both_arms() {
        let code = "
int f(void) {
#ifdef A
    int x = 1;
#else
    int x = 4;
#endif
    return x;
}
";
        assert_eq!(range_before(code, "x", "return x"), Some((1, 4)));
    }

    #[test]
    fn a_declaration_in_one_arm_is_not_in_scope_in_a_later_arm() {
        let code = "
int f(void) {
    int x = 1;
    {
#ifdef A
        int x = 4;
        (void)(x + 0);
#else
        x = 7;
        (void)(x + 1);
#endif
    }
    return x;
}
";
        assert_eq!(range_before(code, "x", "(void)(x + 0"), Some((4, 4)));
        assert_eq!(range_before(code, "x", "(void)(x + 1"), Some((7, 7)));
        assert_eq!(range_before(code, "x", "return x"), Some((1, 7)));
    }

    #[test]
    fn a_block_extern_leaves_the_local_it_hides() {
        let code = "
int x;
int f(void) {
    int x = 1;
    {
        extern int x;
        x = 7;
        (void)(x + 0);
    }
    return x;
}
";
        assert_eq!(range_before(code, "x", "(void)(x +"), Some((7, 7)));
        assert_eq!(range_before(code, "x", "return x"), Some((1, 1)));
    }

    #[test]
    fn a_block_extern_leaves_the_parameter_it_hides() {
        let code = "
int p;
int f(int p) {
    if (p < 1 || p > 9)
        return 0;
    {
        extern int p;
        p = 20;
        (void)(p + 0);
    }
    return p;
}
";
        assert_eq!(range_before(code, "p", "(void)(p +"), Some((20, 20)));
        assert_eq!(range_before(code, "p", "return p"), Some((1, 9)));
    }

    #[test]
    fn sibling_blocks_each_read_their_own_variable() {
        let code = "
int f(void) {
    int s = 0;
    { int x = 1; s += x; }
    { int x = 2; s += x; }
    { int x = 3; (void)(x + 0); }
    return s;
}
";
        assert_eq!(range_before(code, "x", "(void)(x +"), Some((3, 3)));
    }

    #[test]
    fn a_store_through_a_pointer_to_a_local_widens_it() {
        let code = "
int read_untrusted(void);
int f(void) {
    int x = 1;
    int *q = &x;
    *q = read_untrusted();
    return 100 / x;
}
";
        assert_eq!(range_before(code, "x", "return"), Some(INT_FULL));
    }

    #[test]
    fn a_store_of_the_locals_own_type_joins_the_stored_value() {
        // `q` may not point at `x` on every path; when it does, `x` is 5.
        let code = "
int f(int c) {
    int x = 1;
    int *q = &x;
    if (c) *q = 5;
    return 100 / x;
}
";
        assert_eq!(range_before(code, "x", "return"), Some((1, 5)));
    }

    #[test]
    fn a_store_through_a_pointer_of_another_type_widens() {
        // Writing one byte of `x` does not make `x` the byte's value.
        let code = "
int f(void) {
    int x = 1;
    char *c = (char *)&x;
    c[1] = 1;
    return 100 / x;
}
";
        assert_eq!(range_before(code, "x", "return"), Some(INT_FULL));
    }

    #[test]
    fn writes_through_copies_steps_and_callees_widen() {
        let copy = "
int read_untrusted(void);
int f(void) {
    int x = 1;
    int *q = &x;
    int *r = q + 0;
    *r = read_untrusted();
    return x;
}
";
        assert_eq!(range_before(copy, "x", "return"), Some(INT_FULL));
        let step = "
int f(void) {
    int x = 1;
    int *q = &x;
    (*q)--;
    return x;
}
";
        assert_eq!(range_before(step, "x", "return"), Some(INT_FULL));
        let callee = "
void fill(int *out);
int f(void) {
    int x = 1;
    int *q = &x;
    fill(q);
    return x;
}
";
        assert_eq!(range_before(callee, "x", "return"), Some(INT_FULL));
        let double = "
int read_untrusted(void);
int f(void) {
    int x = 1;
    int *q = &x;
    int **pp = &q;
    **pp = read_untrusted();
    return x;
}
";
        assert_eq!(range_before(double, "x", "return"), Some(INT_FULL));
    }

    #[test]
    fn an_escaped_address_is_written_by_any_store_or_call() {
        let store = "
int *g;
int read_untrusted(void);
int f(int *other) {
    int x = 1;
    g = &x;
    *other = read_untrusted();
    return x;
}
";
        assert_eq!(range_before(store, "x", "return"), Some(INT_FULL));
        let call = "
int *g;
void run(void);
int f(void) {
    int x = 1;
    g = &x;
    run();
    return x;
}
";
        assert_eq!(range_before(call, "x", "return"), Some(INT_FULL));
    }

    #[test]
    fn a_store_that_cannot_reach_a_local_leaves_it() {
        // `x`'s address is held only by `q`, which nothing writes through;
        // `other` came from the caller, who never had `&x`.
        let code = "
void run(void);
int f(int *other) {
    int x = 1;
    int *q = &x;
    *other = 0;
    run();
    return x + *q;
}
";
        assert_eq!(range_before(code, "x", "return"), Some((1, 1)));
    }

    #[test]
    fn a_guard_after_a_store_through_a_pointer_still_narrows() {
        let code = "
int read_untrusted(void);
int f(void) {
    int x = 1;
    int *q = &x;
    *q = read_untrusted();
    if (x < 1)
        return 0;
    return 100 / x;
}
";
        assert_eq!(
            range_before(code, "x", "return 100"),
            Some((1, i32::MAX as i64))
        );
    }

    #[test]
    fn a_pointer_advanced_by_a_call_result_does_not_point_at_its_arguments() {
        // `p += read_varint(p, &len)` moves `p` by an integer: it does not
        // make `p` a pointer to `len`, so handing `p` on keeps `len`'s check.
        let code = "
int read_varint(const char *p, int *out);
void require(const char *p, int n);
int f(const char *p) {
    int len = 0;
    p += read_varint(p, &len);
    if (len <= 0)
        return 0;
    require(p, len);
    return len;
}
";
        assert_eq!(
            range_before(code, "len", "return len"),
            Some((1, i32::MAX as i64))
        );
    }
}
