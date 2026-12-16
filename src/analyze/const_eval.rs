//! Lightweight constant evaluation and value-range analysis for macro constants.
//!
//! Resolves `#define` macro constants and propagates value ranges through
//! arithmetic expressions. Used by INT32-C and INT30-C to suppress false
//! positives when expressions provably fit within type limits.
//!
//! This is NOT a full CFG-based dataflow — it's syntactic constant folding
//! plus loop-bound ancestor walks.

use crate::analyze::dead_regions::DeadRegions;
use crate::analyze::macro_expand::{self, FunctionMacro};
use crate::analyze::source_identity::SourceIdentity;
use crate::utility::cert_c::ast_utils;
use crate::utility::cert_c::data_model::{self, Fact, IntFacts, Rank};
use crate::utility::cert_c::node_children::NodeChildren;
use crate::utility::cert_c::nonzero_facts;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::{LazyLock, Mutex};
use tree_sitter::Node;

/// Map of macro name → constant integer value.
pub type MacroConstantMap = HashMap<String, i64>;

/// Where an exact evaluation ([`try_evaluate_expr`]) looks a name up: a
/// [`MacroConstantMap`], or a caller's view over several tables that it
/// does not merge into one.
pub trait ConstantLookup {
    /// The value `name` stands for, if it is a constant.
    fn get(&self, name: &str) -> Option<&i64>;
}

impl ConstantLookup for MacroConstantMap {
    fn get(&self, name: &str) -> Option<&i64> {
        HashMap::get(self, name)
    }
}

impl<T: ConstantLookup + ?Sized> ConstantLookup for &T {
    fn get(&self, name: &str) -> Option<&i64> {
        (**self).get(name)
    }
}

impl<T: ConstantLookup + ?Sized> ConstantLookup for std::sync::Arc<T> {
    fn get(&self, name: &str) -> Option<&i64> {
        (**self).get(name)
    }
}

impl<T: ConstantLookup + ?Sized> ConstantLookup for std::cell::Ref<'_, T> {
    fn get(&self, name: &str) -> Option<&i64> {
        (**self).get(name)
    }
}

impl<T: ConstantLookup + Clone> ConstantLookup for std::borrow::Cow<'_, T> {
    fn get(&self, name: &str) -> Option<&i64> {
        (**self).get(name)
    }
}

/// Map of variable name → value range.
pub type VarRangeMap = HashMap<String, ValueRange>;

/// An integer value range [min, max].
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ValueRange {
    /// Lower bound, inclusive.
    pub min: i64,
    /// Upper bound, inclusive.
    pub max: i64,
}

impl ValueRange {
    /// A range containing exactly one value.
    pub fn exact(val: i64) -> Self {
        Self { min: val, max: val }
    }

    /// A range from `min` to `max`, inclusive.
    pub fn new(min: i64, max: i64) -> Self {
        Self { min, max }
    }

    /// The empty set, spelled as the inverted range `[MAX, MIN]`.
    ///
    /// This is the lattice bottom: intersecting anything with it stays
    /// empty, and joining anything with it gives the other operand back
    /// unchanged -- both fall out of the plain min/max arithmetic, so no
    /// caller needs a special case. It exists so a condition that no value
    /// can satisfy (`x > 5 && x < 3`) keeps a range of its own instead of
    /// collapsing to "no constraint", which is the opposite claim.
    pub fn empty() -> Self {
        Self {
            min: i64::MAX,
            max: i64::MIN,
        }
    }

    /// The range of `self + other`, or `None` on overflow.
    pub fn add(&self, other: &ValueRange) -> Option<Self> {
        let min = self.min.checked_add(other.min)?;
        let max = self.max.checked_add(other.max)?;
        Some(Self { min, max })
    }

    /// The range of `self - other`, or `None` on overflow.
    pub fn sub(&self, other: &ValueRange) -> Option<Self> {
        let min = self.min.checked_sub(other.max)?;
        let max = self.max.checked_sub(other.min)?;
        Some(Self { min, max })
    }

    /// The range of `self * other`, or `None` on overflow.
    pub fn mul(&self, other: &ValueRange) -> Option<Self> {
        // For multiplication, all four corners must be checked
        let corners = [
            self.min.checked_mul(other.min)?,
            self.min.checked_mul(other.max)?,
            self.max.checked_mul(other.min)?,
            self.max.checked_mul(other.max)?,
        ];
        Some(Self {
            min: *corners.iter().min().unwrap(),
            max: *corners.iter().max().unwrap(),
        })
    }

    /// The range of `self << other`, or `None` if the shift amount is out of
    /// range or the result would overflow. Negative shift amounts are
    /// clamped to 0 (a negative shift is UB in C, so unreachable in
    /// correct code).
    ///
    /// Each corner is `x * 2^k`, computed wide and refused when it leaves
    /// `i64`: a shift of an `i64` drops the bits it moves out, so the open
    /// top of an unbounded range (`i64::MAX << 1`) would read as `-2`.
    pub fn shl(&self, other: &ValueRange) -> Option<Self> {
        if other.max > 63 || other.max < 0 {
            return None;
        }
        // Clamp negative lower bound to 0: negative shifts are UB in C,
        // so in correct code only the non-negative range is reachable.
        let shift_min = other.min.max(0);
        let other = ValueRange::new(shift_min, other.max);
        let shifted = |value: i64, amount: i64| i64::try_from(i128::from(value) << amount).ok();
        let corners = [
            shifted(self.min, other.min)?,
            shifted(self.min, other.max)?,
            shifted(self.max, other.min)?,
            shifted(self.max, other.max)?,
        ];
        Some(Self {
            min: *corners.iter().min().unwrap(),
            max: *corners.iter().max().unwrap(),
        })
    }

    /// The range of `self >> other`, or `None` when the bound would not be
    /// sound: either operand possibly negative, or a shift amount that can
    /// reach the width of the value being shifted.
    ///
    /// C leaves `>>` of a negative left operand implementation-defined and a
    /// shift at or past the operand's width undefined, so a range straddling
    /// either boundary carries no usable bound. Over non-negative operands
    /// the result is monotone — rising with the value, falling with the
    /// amount — so the two extremes are the only corners worth taking.
    pub fn shr(&self, other: &ValueRange) -> Option<Self> {
        if self.min < 0 || other.min < 0 || other.max > 63 {
            return None;
        }
        Some(Self {
            min: self.min >> other.max,
            max: self.max >> other.min,
        })
    }

    /// Bitwise AND range: `self & other`.
    ///
    /// For non-negative operands the result is bounded by `min(self.max, other.max)` —
    /// the classical mask-upper-bound approximation.  Returns `None` when either
    /// operand may be negative (signed bitwise AND is implementation-defined in C).
    pub fn bitand(&self, other: &ValueRange) -> Option<Self> {
        if self.min < 0 || other.min < 0 {
            return None;
        }
        Some(Self {
            min: 0,
            max: self.max.min(other.max),
        })
    }

    /// Bitwise OR range: `self | other`. Over non-negative operands no bit
    /// above the larger operand's highest set bit can be set, so the result
    /// is at most every bit through that one, and at least the larger
    /// minimum, whose bits all survive. Nor is it more than the operands'
    /// sum, since `a | b` is `a + b` less the bits they share: an operand up
    /// to 4 or'd with one up to 1 is at most 5, not 7. `None` when either
    /// operand may be negative.
    pub fn bitor(&self, other: &ValueRange) -> Option<Self> {
        if self.min < 0 || other.min < 0 {
            return None;
        }
        Some(Self {
            min: self.min.max(other.min),
            max: Self::bits_through(self.max.max(other.max))
                .min(self.max.saturating_add(other.max)),
        })
    }

    /// Bitwise exclusive OR range: `self ^ other`. As [`Self::bitor`], bounded
    /// above by every bit through the larger operand's highest and by the
    /// operands' sum; equal
    /// operands give zero, the least it can be. `None` when either operand
    /// may be negative.
    pub fn bitxor(&self, other: &ValueRange) -> Option<Self> {
        if self.min < 0 || other.min < 0 {
            return None;
        }
        Some(Self {
            min: 0,
            max: Self::bits_through(self.max.max(other.max))
                .min(self.max.saturating_add(other.max)),
        })
    }

    /// The value with every bit set through the highest set bit of the
    /// non-negative `value`: 255 for anything in 128..=255, 0 for 0.
    fn bits_through(value: i64) -> i64 {
        let bits = 64 - (value as u64).leading_zeros();
        if bits >= 63 {
            i64::MAX
        } else {
            (1i64 << bits) - 1
        }
    }

    /// The range of `self / other`, or `None` when the divisor range spans
    /// zero (a possible division by zero bounds nothing) or a corner overflows
    /// `i64`.
    ///
    /// `a / b` is monotone in each argument once `b` keeps a fixed sign, so —
    /// as with multiplication — the extremes sit at the four corners. Those
    /// corners are what carry `INT_MIN / -1` upward: the quotient 2147483648
    /// leaves the 32-bit signed band, and it is `expression_overflows_signed_vra`,
    /// not this method, that calls that an overflow.
    pub fn div(&self, other: &ValueRange) -> Option<Self> {
        if other.min <= 0 && other.max >= 0 {
            return None;
        }
        let corners = [
            self.min.checked_div(other.min)?,
            self.min.checked_div(other.max)?,
            self.max.checked_div(other.min)?,
            self.max.checked_div(other.max)?,
        ];
        Some(Self {
            min: *corners.iter().min().unwrap(),
            max: *corners.iter().max().unwrap(),
        })
    }

    /// The range of `self % other`, or `None` when the divisor range spans
    /// zero. C truncates toward zero, so the remainder takes the dividend's
    /// sign and its magnitude stays strictly below the largest magnitude the
    /// divisor can take.
    ///
    /// This bounds a `%` result; it cannot itself signal the one case where
    /// `%` is undefined (`INT_MIN % -1`, undefined because the corresponding
    /// division overflows). That signal comes from `div` on the same operands.
    pub fn rem(&self, other: &ValueRange) -> Option<Self> {
        if other.min <= 0 && other.max >= 0 {
            return None;
        }
        let magnitude = other.min.checked_abs()?.max(other.max.checked_abs()?);
        let bound = magnitude.checked_sub(1)?;
        Some(Self {
            min: if self.min < 0 { -bound } else { 0 },
            max: if self.max > 0 { bound } else { 0 },
        })
    }

    /// Returns true if every value in this range fits in a signed integer of the given bit width.
    pub fn fits_in_signed(&self, bits: u32) -> bool {
        if bits == 0 || bits > 64 {
            return false;
        }
        if bits == 64 {
            return true; // i64 always fits in 64-bit signed
        }
        let type_min = -(1i64 << (bits - 1));
        let type_max = (1i64 << (bits - 1)) - 1;
        self.min >= type_min && self.max <= type_max
    }

    /// Returns true if every value in this range fits in an unsigned integer of the given bit width.
    pub fn fits_in_unsigned(&self, bits: u32) -> bool {
        if bits == 0 || bits > 64 {
            return false;
        }
        if self.min < 0 {
            return false;
        }
        if bits >= 64 {
            return true;
        }
        let type_max = (1i64 << bits) - 1;
        self.max <= type_max
    }
}

/// The value range a narrow integer type takes on after C's usual arithmetic
/// conversions promote it to `int` — i.e. its own full representable range,
/// since integer promotion is value-preserving — when `model` fixes it. `None`
/// for anything already `int`-wide or wider, which promotion leaves alone, and
/// for a type whose width `model` leaves open: under ISO C's widths a `short`
/// is at least 16 bits and possibly more, so its range is not known, while an
/// `int16_t` is exactly 16 everywhere.
///
/// Plain `char`'s signedness is implementation-defined, so it is given the
/// union of both interpretations.
///
/// Seeding a [`VarRangeMap`] with these before calling
/// [`try_evaluate_range`] is what lets a rule prove the thing promotion
/// guarantees on a declared model: no `+`, `-` or `*` over two promoted narrow
/// operands can leave a 32-bit `int` (the widest such product, `-32768 *
/// -32768`, is under `INT_MAX`). The range is exact, so it bounds every value
/// the type holds: what a proof that something cannot overflow needs. A rule
/// that wants a witness instead wants [`guaranteed_range_for_type`].
pub fn promoted_range_for_type(type_name: &str, model: IntFacts) -> Option<ValueRange> {
    narrow_range(type_name, model, false)
}

/// The range a narrow integer type holds on every implementation `model`
/// allows: its exact range on a declared model, and under ISO C's widths the
/// C11 5.2.4.2.1 minimum magnitudes (`short` at least `[-32767, 32767]`, plain
/// `char` at least the `[0, 127]` both signednesses share). Every value in it
/// is one the type can hold wherever the code is built, so arithmetic over
/// these ranges that leaves `int` is a witness of overflow on some target.
pub fn guaranteed_range_for_type(type_name: &str, model: IntFacts) -> Option<ValueRange> {
    narrow_range(type_name, model, true)
}

fn narrow_range(type_name: &str, model: IntFacts, guaranteed: bool) -> Option<ValueRange> {
    let t = type_name.trim();
    let range = |r: (i128, i128)| Some(ValueRange::new(r.0 as i64, r.1 as i64));
    let exact_width = |signed: bool, bits: u32| {
        range(if signed {
            (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
        } else {
            (0, (1i128 << bits) - 1)
        })
    };
    let ranked = |signed: bool, rank: Rank| match model.range(signed, rank) {
        Some(r) => range(r),
        None if guaranteed => range(model.guaranteed_range(signed, rank)),
        None => None,
    };
    match t {
        "char" => {
            let (s, u) = (ranked(true, Rank::Char)?, ranked(false, Rank::Char)?);
            Some(if guaranteed {
                ValueRange::new(s.min.max(u.min), s.max.min(u.max))
            } else {
                ValueRange::new(s.min.min(u.min), s.max.max(u.max))
            })
        }
        "signed char" => ranked(true, Rank::Char),
        "unsigned char" => ranked(false, Rank::Char),
        "int8_t" => exact_width(true, 8),
        "uint8_t" => exact_width(false, 8),
        "short" | "signed short" | "short int" | "signed short int" => ranked(true, Rank::Short),
        "unsigned short" | "unsigned short int" => ranked(false, Rank::Short),
        "int16_t" => exact_width(true, 16),
        "uint16_t" => exact_width(false, 16),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Built-in constants: limit macros (<limits.h>, <stdint.h>) and sizeof
// ---------------------------------------------------------------------------

/// The builtin type spellings whose `sizeof` a data model may fix, with what
/// decides each.
const SIZEOF_SPELLINGS: &[(&str, SizeOf)] = &[
    ("char", SizeOf::Char),
    ("signed char", SizeOf::Char),
    ("unsigned char", SizeOf::Char),
    ("int8_t", SizeOf::Char),
    ("uint8_t", SizeOf::Char),
    ("bool", SizeOf::Rank(Rank::Bool)),
    ("_Bool", SizeOf::Rank(Rank::Bool)),
    ("short", SizeOf::Rank(Rank::Short)),
    ("short int", SizeOf::Rank(Rank::Short)),
    ("signed short", SizeOf::Rank(Rank::Short)),
    ("unsigned short", SizeOf::Rank(Rank::Short)),
    ("int16_t", SizeOf::Exact(16)),
    ("uint16_t", SizeOf::Exact(16)),
    ("int", SizeOf::Rank(Rank::Int)),
    ("signed int", SizeOf::Rank(Rank::Int)),
    ("unsigned int", SizeOf::Rank(Rank::Int)),
    ("signed", SizeOf::Rank(Rank::Int)),
    ("unsigned", SizeOf::Rank(Rank::Int)),
    ("int32_t", SizeOf::Exact(32)),
    ("uint32_t", SizeOf::Exact(32)),
    ("long", SizeOf::Rank(Rank::Long)),
    ("signed long", SizeOf::Rank(Rank::Long)),
    ("unsigned long", SizeOf::Rank(Rank::Long)),
    ("long int", SizeOf::Rank(Rank::Long)),
    ("signed long int", SizeOf::Rank(Rank::Long)),
    ("unsigned long int", SizeOf::Rank(Rank::Long)),
    ("long long", SizeOf::Rank(Rank::LongLong)),
    ("signed long long", SizeOf::Rank(Rank::LongLong)),
    ("unsigned long long", SizeOf::Rank(Rank::LongLong)),
    ("long long int", SizeOf::Rank(Rank::LongLong)),
    ("signed long long int", SizeOf::Rank(Rank::LongLong)),
    ("unsigned long long int", SizeOf::Rank(Rank::LongLong)),
    ("int64_t", SizeOf::Exact(64)),
    ("uint64_t", SizeOf::Exact(64)),
    ("size_t", SizeOf::Pointer),
    ("ssize_t", SizeOf::Pointer),
    ("ptrdiff_t", SizeOf::Pointer),
    ("void *", SizeOf::Pointer),
    ("wchar_t", SizeOf::WideChar),
    ("float", SizeOf::Bytes(Fact::FloatBytes)),
    ("double", SizeOf::Bytes(Fact::DoubleBytes)),
    ("long double", SizeOf::Bytes(Fact::LongDoubleBytes)),
    ("time_t", SizeOf::Bytes(Fact::TimeTBytes)),
    ("off_t", SizeOf::Bytes(Fact::OffTBytes)),
];

/// What decides one builtin type's `sizeof`.
#[derive(Clone, Copy)]
enum SizeOf {
    /// 1, by definition (C11 6.5.3.4p4).
    Char,
    /// The facts' size for an integer of this rank.
    Rank(Rank),
    /// An exact-width type: its width over `CHAR_BIT`.
    Exact(u32),
    /// A pointer's size, which `size_t` and `ptrdiff_t` share.
    Pointer,
    /// `wchar_t`: `wchar_t_bits` over `CHAR_BIT`. No data model but the
    /// Windows-only one sets it, so it is unknown unless declared.
    WideChar,
    /// A size a fact states in bytes: `float`, `double`, `long double`,
    /// `time_t` and `off_t`.
    Bytes(Fact),
}

/// `size`'s width in bits under `facts`, or `None` when they leave it open.
/// Read from the width facts themselves: it does not wait on `CHAR_BIT`, which
/// only a `sizeof` needs.
fn width_under(facts: &IntFacts, size: SizeOf) -> Option<i64> {
    let bits = match size {
        SizeOf::Char | SizeOf::Rank(Rank::Bool) => facts.get(Fact::CharBits)?,
        SizeOf::Rank(rank) => facts.exact_width(rank)?,
        SizeOf::Exact(bits) => bits,
        SizeOf::Pointer => facts.pointer_width()?,
        SizeOf::WideChar => facts.wchar_bits()?,
        SizeOf::Bytes(_) => return None,
    };
    Some(i64::from(bits))
}

/// `size`'s bytes under `facts`, or `None` when they leave it open.
fn sizeof_under(facts: &IntFacts, size: SizeOf) -> Option<i64> {
    let char_bits = facts.get(Fact::CharBits);
    let bytes = match size {
        SizeOf::Char => 1,
        SizeOf::Rank(rank) => facts.sizeof_bytes(rank)?.into(),
        SizeOf::Exact(bits) => i64::from(bits / char_bits?),
        SizeOf::Pointer => i64::from(facts.pointer_width()? / char_bits?),
        SizeOf::WideChar => i64::from(facts.wchar_bytes()?),
        SizeOf::Bytes(fact) => i64::from(facts.get(fact)?),
    };
    Some(bytes)
}

/// The `<limits.h>` and `<stdint.h>` macros a data model may fix.
const LIMIT_MACROS: &[&str] = &[
    "CHAR_BIT",
    "CHAR_MAX",
    "CHAR_MIN",
    "SCHAR_MAX",
    "SCHAR_MIN",
    "UCHAR_MAX",
    "SHRT_MAX",
    "SHRT_MIN",
    "USHRT_MAX",
    "INT_MAX",
    "INT_MIN",
    "UINT_MAX",
    "LONG_MAX",
    "LONG_MIN",
    "ULONG_MAX",
    "LLONG_MAX",
    "LLONG_MIN",
    "INT8_MAX",
    "INT8_MIN",
    "INT16_MAX",
    "INT16_MIN",
    "INT32_MAX",
    "INT32_MIN",
    "INT64_MAX",
    "INT64_MIN",
    "UINT8_MAX",
    "UINT16_MAX",
    "UINT32_MAX",
];

/// The constants every translation unit has under `model`: the limit macros
/// it fixes ([`IntFacts::limit_macro`]) and, under `sizeof(T)` keys no C
/// identifier can collide with, the `sizeof` of each builtin type it fixes.
/// Under [`IntFacts::ISO`], the default, that is the exact-width limits
/// (`INT32_MAX`) and `sizeof` the `char` types: `INT_MAX` and `sizeof(long)`
/// are not constants a scan may assume (ADR-0011). Built once per model.
pub fn builtin_constants(facts: IntFacts) -> &'static MacroConstantMap {
    // One table per distinct set of widths, built on first use and kept: a
    // scan resolves its facts once, so there are few of them.
    type Tables = Mutex<HashMap<[Option<u32>; 13], &'static MacroConstantMap>>;
    static TABLES: LazyLock<Tables> = LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut tables = TABLES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(table) = tables.get(&facts.values()) {
        return table;
    }
    let mut m = MacroConstantMap::new();
    for name in LIMIT_MACROS {
        if let Some(v) = facts.limit_macro(name) {
            m.insert((*name).into(), v);
        } else if let Some((min, max)) = facts.limit_macro_bounds(name) {
            // Not fixed, but no less than the guaranteed limit: `UINT_MAX - 1`
            // cannot wrap on any width.
            m.insert(format!("{name}{MACRO_RANGE_MIN}"), min);
            m.insert(format!("{name}{MACRO_RANGE_MAX}"), max);
        }
    }
    for (spelling, size) in SIZEOF_SPELLINGS {
        if let Some(v) = sizeof_under(&facts, *size) {
            m.insert(format!("sizeof({spelling})"), v);
        }
        if let Some(v) = width_under(&facts, *size) {
            m.insert(format!("bits({spelling})"), v);
        }
    }
    // Not known, but bounded: wchar_t is an integer type, so it is no wider
    // than the widest integer type the facts declare.
    if facts.wchar_bytes().is_none() {
        if let Some(widest) = facts.wchar_bytes_bound() {
            m.insert("sizeof_max(wchar_t)".to_string(), i64::from(widest));
        }
    }
    let table: &'static MacroConstantMap = Box::leak(Box::new(m));
    tables.insert(facts.values(), table);
    table
}

// ---------------------------------------------------------------------------
// sizeof resolution
// ---------------------------------------------------------------------------

/// Resolve `sizeof(type)` to a constant from `macros`, where
/// [`builtin_constants`] filed the sizes the data model fixes. The `char`
/// types are 1 everywhere; a pointer type has the size of `void *`. `None`
/// for a type whose size is not fixed or not known.
fn resolve_sizeof_type(type_text: &str, macros: &dyn ConstantLookup) -> Option<i64> {
    let t = type_text.split_whitespace().collect::<Vec<_>>().join(" ");
    if matches!(t.as_str(), "char" | "signed char" | "unsigned char") {
        return Some(1);
    }
    let key = if t.ends_with('*') {
        "sizeof(void *)".to_string()
    } else {
        format!("sizeof({t})")
    };
    macros.get(&key).copied()
}

/// What every conforming implementation guarantees of `sizeof(type)` when
/// [`resolve_sizeof_type`] cannot fix it: an exact-width type has exactly N
/// bits and no padding (C11 7.20.1.1) over a `char` of at least 8 bits
/// (5.2.4.2.1), so its size is between 1 and N/8. `None` for any other type.
///
/// An unknown `wchar_t` is an integer type, so it is no wider than the widest
/// integer type the facts declare: `builtin_constants` files that bound as
/// `sizeof_max(wchar_t)`, and the size lies between 1 and it.
fn sizeof_type_bounds(type_text: &str, macros: &MacroConstantMap) -> Option<ValueRange> {
    let t = type_text.split_whitespace().collect::<Vec<_>>().join(" ");
    if t == "wchar_t" {
        return macros
            .get("sizeof_max(wchar_t)")
            .map(|max| ValueRange::new(1, *max));
    }
    SIZEOF_SPELLINGS.iter().find_map(|(s, size)| match size {
        SizeOf::Exact(bits) if *s == t => Some(ValueRange::new(1, i64::from(bits / 8))),
        _ => None,
    })
}

/// Whether `type_text` names a builtin type whose `sizeof` only the data
/// model can fix, so an unknown answer is not "some object of at least one
/// byte".
fn is_builtin_sized_type(type_text: &str) -> bool {
    let t = type_text.split_whitespace().collect::<Vec<_>>().join(" ");
    SIZEOF_SPELLINGS.iter().any(|(s, _)| *s == t)
}

// ---------------------------------------------------------------------------
// Macro constant collection
// ---------------------------------------------------------------------------

/// Collect `#define NAME "string"` patterns and return a map from name → raw quoted value.
/// Used to check whether a macro expands to an absolute path string.
pub fn collect_string_literal_macros(root: &Node, source: &str) -> HashMap<String, String> {
    let mut raw_defs: Vec<(String, String)> = Vec::new();
    collect_preproc_defs(root, source, &mut raw_defs);

    let mut string_macros = HashMap::new();
    for (name, value) in raw_defs {
        let v = value.trim();
        if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 {
            string_macros.insert(name, v.to_string());
        } else if v.starts_with("L\"") && v.ends_with('"') && v.len() >= 3 {
            // Wide string literal L"..." — strip the L prefix, keep "..."
            string_macros.insert(name, v[1..].to_string());
        }
    }
    string_macros
}

fn is_absolute_path_inner(inner: &str) -> bool {
    inner.starts_with('/')
        || (inner.len() >= 3
            && inner
                .chars()
                .next()
                .map(|c| c.is_ascii_alphabetic())
                .unwrap_or(false)
            && inner.chars().nth(1) == Some(':')
            && (inner.chars().nth(2) == Some('\\') || inner.chars().nth(2) == Some('/')))
        || inner.starts_with("\\\\")
}

/// Return true if `name` is a macro whose value is a relative-path OS command string —
/// non-empty, not starting with a space or dash (argument fragment), and not an absolute path.
/// This distinguishes `BAD_OS_COMMAND = "ls -la"` (relative command) from
/// `SAFE_CMD_ARGS = " -la"` (argument fragment) and `GOOD_OS_COMMAND = "/usr/bin/ls"` (absolute).
pub fn is_relative_command_macro(string_macros: &HashMap<String, String>, name: &str) -> bool {
    let Some(value) = string_macros.get(name) else {
        return false;
    };
    let inner = &value[1..value.len() - 1];
    // Must be non-empty after trimming
    if inner.trim().is_empty() {
        return false;
    }
    // Starts with space or dash → argument fragment, not a standalone command
    if inner.starts_with(' ') || inner.starts_with('-') {
        return false;
    }
    // Absolute path → safe
    !is_absolute_path_inner(inner)
}

/// Return true if `name` is a macro whose string value is safe to use as a
/// `strcpy`/`strcat` source for a command variable. Safe means either an
/// absolute-path macro or an argument-fragment macro (value starts with
/// whitespace or `–` — these are option strings appended to an established path,
/// never standalone relative-command names).
pub fn is_safe_command_macro(string_macros: &HashMap<String, String>, name: &str) -> bool {
    let Some(value) = string_macros.get(name) else {
        return false;
    };
    let inner = &value[1..value.len() - 1];
    // Absolute path → safe
    if is_absolute_path_inner(inner) {
        return true;
    }
    // Empty string → safe (no-op strcat)
    if inner.is_empty() {
        return true;
    }
    // Argument fragment (starts with space or dash) → safe to append
    inner.starts_with(' ') || inner.starts_with('-')
}

/// Collect `#define ALIAS func_name` patterns where the value is a single C identifier.
/// These represent macro aliases for function names (e.g., `#define SYSTEM system`).
/// Returns a map from alias → target identifier.
///
/// Only a SETTLED alias is returned: one every live definition in the file
/// points at the same target. raylib's `CHDIR` is `_chdir` in one arm and
/// `chdir` in the other, and which definition was met last used to decide
/// what every call to it was; such a name is left to resolve to itself, and
/// [`collect_macro_alias_alternatives`] keeps all of its targets.
pub fn collect_macro_aliases(root: &Node, source: &str) -> HashMap<String, String> {
    settled_aliases(&collect_macro_alias_alternatives(root, source))
}

/// Every live target of each `#define ALIAS target` in the file, in file
/// order, each distinct target once. See [`collect_macro_aliases`].
pub fn collect_macro_alias_alternatives(root: &Node, source: &str) -> HashMap<String, Vec<String>> {
    let mut raw_defs: Vec<(String, String)> = Vec::new();
    collect_preproc_defs(root, source, &mut raw_defs);

    let mut aliases: HashMap<String, Vec<String>> = HashMap::new();
    for (name, value) in &raw_defs {
        let v = value.trim();
        // A function alias is a single C identifier (no operators, parens, digits-only, etc.)
        if !v.is_empty()
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !v.chars().next().unwrap_or('0').is_ascii_digit()
            // Skip pure integer strings (they're constants, not function aliases)
            && v.parse::<i64>().is_err()
        {
            let targets = aliases.entry(name.clone()).or_default();
            if !targets.iter().any(|t| t == v) {
                targets.push(v.to_string());
            }
        }
    }
    aliases
}

/// The aliases among `alternatives` that have exactly one target.
pub fn settled_aliases(alternatives: &HashMap<String, Vec<String>>) -> HashMap<String, String> {
    alternatives
        .iter()
        .filter(|(_, targets)| targets.len() == 1)
        .map(|(name, targets)| (name.clone(), targets[0].clone()))
        .collect()
}

/// Fold one file's alias targets into the project-wide alternatives, each
/// distinct target once.
pub fn merge_macro_alias_alternatives(
    into: &mut HashMap<String, Vec<String>>,
    from: HashMap<String, Vec<String>>,
) {
    for (name, targets) in from {
        let slot = into.entry(name).or_default();
        for target in targets {
            if !slot.contains(&target) {
                slot.push(target);
            }
        }
    }
}

/// [`merged_macro_aliases`] for the alternatives: the project's, with each
/// name the current file defines replaced by the file's own targets, less
/// the targets this file's calls rule out ([`rule_out_alternatives_by_arity`]).
pub fn merged_macro_alias_alternatives(
    project: &HashMap<String, Vec<String>>,
    root: &Node,
    source: &str,
) -> HashMap<String, Vec<String>> {
    let mut alternatives = project.clone();
    alternatives.extend(collect_macro_alias_alternatives(root, source));
    rule_out_alternatives_by_arity(
        &mut alternatives,
        &call_arities(root, source),
        &fixed_arities(root, source),
    );
    alternatives
}

/// Every argument count each name is called with in this file's live code,
/// for a name called as a plain identifier (`XFREE(p, heap, type)`).
///
/// An object-like alias puts its target in the call's place, so
/// `#define XFREE free` makes that call `free(p, heap, type)`, which no C
/// build compiles. Where none of a file's calls of a name could compile with
/// an alias's target, that alias is not the definition in force in the file,
/// whichever file it was harvested from: hostap's libtomcrypt glue resolves
/// `tomcrypt_custom.h`'s `#define XFREE free`, and its libtommath copy
/// defines `XFREE` as the one-argument `os_free`, while its wolfSSL glue
/// calls wolfSSL's three-argument `XFREE`.
///
/// A call in an arm the file proves is never compiled (`#if 0`) is left out,
/// and so is one whose argument list the parser could not read (an `ERROR`
/// node in it): neither says anything about the definition in force.
///
/// Leaving calls out only makes [`arity_rules_out`] more aggressive: fewer
/// counts give a target fewer chances to fit one. For a never-compiled call
/// that is exact. For a damaged one it has a cost: a damaged `XFREE(CAST p)`
/// beside live three-argument calls leaves only the three, so `free` is
/// ruled out for the whole file, the damaged call included, even in a build
/// where that call really is `free(p)`, and a rule no longer reads it as a
/// release (a double free there is missed; a leak rule may report the
/// memory it frees). That is acceptable under ADR-0008: the call is skipped
/// because its argument count cannot be read, not because of where it sits,
/// and a count the parser could not read should not decide the alias for
/// every readable call in the file.
pub fn call_arities(root: &Node, source: &str) -> HashMap<String, HashSet<usize>> {
    let mut arities: HashMap<String, HashSet<usize>> = HashMap::new();
    let calls = lang_parsing_substrate::query::find_descendants_of_kind(*root, "call_expression");
    if calls.is_empty() {
        return arities;
    }
    let dead = crate::analyze::init_state::file_proven_dead_lines(source);
    for call in calls {
        let Some(function) = call.child_by_field_name("function") else {
            continue;
        };
        if function.kind() != "identifier" {
            continue;
        }
        let Some(arguments) = call.child_by_field_name("arguments") else {
            continue;
        };
        let line = call.start_position().row + 1;
        if dead.iter().any(|&(s, e)| line >= s && line <= e) {
            continue;
        }
        let args: Vec<Node> = (0..arguments.child_count())
            .filter_map(|i| arguments.child(i))
            .filter(|a| !matches!(a.kind(), "(" | ")" | "," | "comment"))
            .collect();
        if args.iter().any(|a| a.kind() == "ERROR" || a.has_error()) {
            continue;
        }
        arities
            .entry(ast_utils::get_node_text(&function, source).to_string())
            .or_default()
            .insert(args.len());
    }
    arities
}

/// How many arguments a function or function-like macro takes.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum Arity {
    /// Exactly this many.
    Exactly(usize),
    /// This many fixed parameters, then `...`: any count from there up.
    AtLeast(usize),
}

impl Arity {
    /// Whether a call with `count` arguments fits.
    pub fn fits(self, count: usize) -> bool {
        match self {
            Arity::Exactly(n) => count == n,
            Arity::AtLeast(n) => count >= n,
        }
    }
}

/// The [`Arity`] of each function or function-like macro this file defines
/// or prototypes, one entry per distinct arity (preprocessor arms and other
/// files may differ). `f(void)` takes none; an old-style `f()` declares
/// nothing about its parameters and is left out. Only a declarator that
/// names a function counts: not a function pointer's `(*fp)(int)`, a
/// function-typed parameter, or a typedef'd function type.
pub fn fixed_arities(root: &Node, source: &str) -> HashMap<String, Vec<Arity>> {
    let mut arities: HashMap<String, Vec<Arity>> = HashMap::new();
    let mut record = |name: &str, arity: Arity| {
        let slot = arities.entry(name.to_string()).or_default();
        if !slot.contains(&arity) {
            slot.push(arity);
        }
    };
    for def in
        lang_parsing_substrate::query::find_descendants_of_kind(*root, "preproc_function_def")
    {
        let (Some(name), Some(params)) = (
            def.child_by_field_name("name"),
            def.child_by_field_name("parameters"),
        ) else {
            continue;
        };
        let mut count = 0;
        let mut variadic = false;
        for i in 0..params.child_count() {
            match params.child(i).map(|c| c.kind()) {
                Some("identifier") => count += 1,
                Some("...") => variadic = true,
                _ => {}
            }
        }
        record(
            ast_utils::get_node_text(&name, source),
            if variadic {
                Arity::AtLeast(count)
            } else {
                Arity::Exactly(count)
            },
        );
    }
    for declarator in
        lang_parsing_substrate::query::find_descendants_of_kind(*root, "function_declarator")
    {
        let Some(name) = declarator
            .child_by_field_name("declarator")
            .filter(|d| d.kind() == "identifier")
        else {
            continue;
        };
        let mut up = declarator.parent();
        let mut names_a_function = true;
        while let Some(node) = up {
            if matches!(node.kind(), "parameter_declaration" | "type_definition") {
                names_a_function = false;
                break;
            }
            if matches!(node.kind(), "declaration" | "function_definition") {
                break;
            }
            up = node.parent();
        }
        if !names_a_function {
            continue;
        }
        let Some(params) = declarator.child_by_field_name("parameters") else {
            continue;
        };
        let mut count = 0;
        let mut variadic = false;
        let mut only_void = false;
        for i in 0..params.child_count() {
            let Some(child) = params.child(i) else {
                continue;
            };
            match child.kind() {
                "parameter_declaration" => {
                    count += 1;
                    only_void = child.child_by_field_name("declarator").is_none()
                        && ast_utils::get_node_text(&child, source).trim() == "void";
                }
                "variadic_parameter" => variadic = true,
                _ => {}
            }
        }
        if count == 0 && !variadic {
            continue;
        }
        let fixed = if count == 1 && only_void { 0 } else { count };
        record(
            ast_utils::get_node_text(&name, source),
            if variadic {
                Arity::AtLeast(fixed)
            } else {
                Arity::Exactly(fixed)
            },
        );
    }
    arities
}

/// Fold one file's [`fixed_arities`] into a project-wide table.
pub fn merge_fixed_arities(
    into: &mut HashMap<String, Vec<Arity>>,
    from: HashMap<String, Vec<Arity>>,
) {
    for (name, arities) in from {
        let slot = into.entry(name).or_default();
        for arity in arities {
            if !slot.contains(&arity) {
                slot.push(arity);
            }
        }
    }
}

/// Whether a file whose live calls of an alias have the counts `calls`
/// cannot be using it as `target`: none of those counts fits any arity
/// `target` is known to have. A target that fits one call is kept, so a
/// file whose `#ifdef` arms call the alias both ways keeps every target
/// either arm can use (ADR-0010 D4). `calls` leaves out never-compiled and
/// damaged calls ([`call_arities`]), which can only rule out more.
///
/// The first link of `target`'s alias chain (`aliases`) whose arity is
/// known decides: a standard function's, else `known`, a [`fixed_arities`]
/// table. Not the chain's end: a rule classifies a callee by any link of
/// its chain, and hostap's `os.h` aliases `free` itself to a poison name
/// whose arity nothing records.
pub fn arity_rules_out(
    target: &str,
    calls: &HashSet<usize>,
    aliases: &HashMap<String, String>,
    known: &HashMap<String, Vec<Arity>>,
) -> bool {
    if calls.is_empty() {
        return false;
    }
    let mut seen: HashSet<&str> = HashSet::new();
    let mut link = target;
    while seen.insert(link) {
        let standard = crate::utility::cert_c::call_roles::standard_arity(link)
            .map(|n| vec![Arity::Exactly(n)]);
        if let Some(arities) = standard.as_ref().or_else(|| known.get(link)) {
            return !calls
                .iter()
                .any(|&m| arities.iter().any(|arity| arity.fits(m)));
        }
        match aliases.get(link) {
            Some(next) => link = next,
            None => break,
        }
    }
    false
}

/// Drop from `alternatives` each target the file's calls of its alias rule
/// out ([`call_arities`], [`arity_rules_out`]), resolving a target that is
/// itself an alias through the settled ones first; an alias left with no
/// target is dropped. Returns whether anything changed.
pub fn rule_out_alternatives_by_arity(
    alternatives: &mut HashMap<String, Vec<String>>,
    calls: &HashMap<String, HashSet<usize>>,
    known: &HashMap<String, Vec<Arity>>,
) -> bool {
    let settled = settled_aliases(alternatives);
    let mut changed = false;
    for (name, targets) in alternatives.iter_mut() {
        let Some(counts) = calls.get(name) else {
            continue;
        };
        let before = targets.len();
        targets.retain(|t| !arity_rules_out(t, counts, &settled, known));
        changed |= targets.len() != before;
    }
    alternatives.retain(|_, targets| !targets.is_empty());
    changed
}

/// [`rule_out_alternatives_by_arity`] for settled aliases: drop each alias
/// whose target, followed through `aliases`, the file's calls rule out.
pub fn rule_out_aliases_by_arity(
    aliases: &mut HashMap<String, String>,
    calls: &HashMap<String, HashSet<usize>>,
    known: &HashMap<String, Vec<Arity>>,
) -> bool {
    let ruled_out: Vec<String> = aliases
        .keys()
        .filter(|name| {
            calls.get(*name).is_some_and(|counts| {
                aliases
                    .get(*name)
                    .is_some_and(|target| arity_rules_out(target, counts, aliases, known))
            })
        })
        .cloned()
        .collect();
    for name in &ruled_out {
        aliases.remove(name);
    }
    !ruled_out.is_empty()
}

/// Add to `aliases` each name that `alternatives` does not settle but that
/// some live definition resolves to an identifier `accept` takes, mapped to
/// that identifier. For a rule an alias accuses through (ADR-0010 D1, per
/// consumer): it keeps resolving names through its one map, and the build in
/// which the alias IS the callee it looks for still reaches it.
pub fn with_accusing_alias_targets(
    aliases: &mut HashMap<String, String>,
    alternatives: &HashMap<String, Vec<String>>,
    accept: impl Fn(&str) -> bool,
) {
    for (name, targets) in alternatives {
        if targets.len() < 2 || aliases.contains_key(name) {
            continue;
        }
        if let Some(target) = resolve_macro_alias_where(alternatives, name, &accept) {
            if target != *name {
                aliases.insert(name.clone(), target);
            }
        }
    }
}

/// Add to `aliases` each name that `alternatives` does not settle but whose
/// every live target (resolved through `aliases`) has the same `role`, mapped
/// to the first such target. For a rule an alias SUPPRESSES through (ADR-0010
/// D1, per consumer): one arm is not enough, but an alias that is `free` in
/// one build and a declared deallocator of the same argument in the other
/// frees that argument in every build. A target with no role, or two targets
/// whose roles differ, leaves the name unsettled.
pub fn with_agreeing_alias_targets<R: PartialEq>(
    aliases: &mut HashMap<String, String>,
    alternatives: &HashMap<String, Vec<String>>,
    role: impl Fn(&str) -> Option<R>,
) {
    let mut agreed = Vec::new();
    for (name, targets) in alternatives {
        if targets.len() < 2 || aliases.contains_key(name) {
            continue;
        }
        let resolved: Vec<&str> = targets
            .iter()
            .map(|t| resolve_macro_alias(aliases, t))
            .collect();
        let Some(first) = resolved.first().and_then(|t| role(t)) else {
            continue;
        };
        if resolved[1..]
            .iter()
            .all(|t| role(t).is_some_and(|r| r == first))
            && resolved[0] != name.as_str()
        {
            agreed.push((name.clone(), resolved[0].to_string()));
        }
    }
    aliases.extend(agreed);
}

/// The first identifier reachable from `name` through any live alias
/// definition (`alternatives`) that `accept` takes, trying `name` itself
/// first; `None` when no chain reaches one. For a consumer an alias ACCUSES
/// through (ADR-0010 D1, per consumer): a build in which `CHDIR` is `chdir`
/// is enough for a finding about `chdir`, whatever the other arms say.
/// Breadth-first in file order, bounded like [`resolve_macro_alias`].
pub fn resolve_macro_alias_where(
    alternatives: &HashMap<String, Vec<String>>,
    name: &str,
    accept: impl Fn(&str) -> bool,
) -> Option<String> {
    let mut frontier = vec![name.to_string()];
    let mut seen: HashSet<String> = HashSet::new();
    for _ in 0..8 {
        let mut next = Vec::new();
        for current in frontier {
            if !seen.insert(current.clone()) {
                continue;
            }
            if accept(&current) {
                return Some(current);
            }
            if let Some(targets) = alternatives.get(&current) {
                next.extend(targets.iter().cloned());
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    None
}

/// Follow `#define ALIAS target` chains from `name` to the identifier they
/// end at: `mbedtls_calloc` -> `calloc`, or `name` itself when it is not an
/// alias. Bounded, so a `#define a b` / `#define b a` pair terminates.
///
/// An object-like alias is the one way a project renames an allocator that
/// no other engine sees: `macro_expand` handles function-like macros only,
/// and a bare-identifier body is not a constant. A rule that dispatches on
/// callee name (`free`, `calloc`, a summary lookup) should resolve through
/// this first, or every `mbedtls_calloc(...)` in mbedtls is invisible to it
/// while `mbedtls_free(...)` is caught only by a `*_free` name guess
/// .
pub fn resolve_macro_alias<'a>(aliases: &'a HashMap<String, String>, name: &'a str) -> &'a str {
    let mut current = name;
    for _ in 0..8 {
        match aliases.get(current) {
            Some(target) if target != current => current = target.as_str(),
            _ => break,
        }
    }
    current
}

/// The names a call spelled `name` reaches through its `#define` alias
/// chain, one per configuration the chain distinguishes, for a consumer that
/// looks names up in a table keyed by definitions.
///
/// Walking the chain link by link: a link `role` accepts (`free`, a declared
/// deallocator) ends it. So does a link with a body (`known`) whose alias is
/// UNCONDITIONAL -- valkey's `#define zfree valkey_free` renames the very
/// definition the scan read as `void zfree(void *ptr)`, so that body is what
/// every call runs, and a role the renamed name has (a declared
/// `valkey_free`) is its role. A link with a body whose alias is defined only in some
/// configurations (`conditional`) is two builds: the body where the alias is
/// absent, and wherever the rest of the chain leads where it is present --
/// mbedtls's `mbedtls_free` is a function calling a pointer in one
/// configuration and `free` in another. With nothing known, the chain's end.
///
/// A consumer reads the result by its polarity (ADR-0010 D1): an accusing
/// one may act on any of the names, a suppressing one only on what all of
/// them agree on.
pub fn alias_chain_builds<'a>(
    aliases: &'a HashMap<String, String>,
    name: &'a str,
    role: impl Fn(&str) -> bool,
    known: impl Fn(&str) -> bool,
    conditional: impl Fn(&str) -> bool,
) -> Vec<&'a str> {
    let mut builds = Vec::new();
    let mut current = name;
    for _ in 0..8 {
        if role(current) {
            builds.push(current);
            return builds;
        }
        let next = aliases
            .get(current)
            .map(String::as_str)
            .filter(|t| *t != current);
        if known(current) {
            if next.is_some() && !conditional(current) {
                // An unconditional rename: the body read under `current` is
                // the definition every call reaches, spelled with the name
                // the chain ends at. A role that name has (valkey declares
                // `valkey_free`, which `zfree` is renamed to) is this body's.
                let renamed = resolve_macro_alias(aliases, current);
                builds.push(if role(renamed) { renamed } else { current });
                return builds;
            }
            builds.push(current);
            if next.is_none() {
                return builds;
            }
        }
        match next {
            Some(target) => current = target,
            None => break,
        }
    }
    if !builds.contains(&current) {
        builds.push(current);
    }
    builds
}

/// [`alias_chain_builds`] read the way an accusing consumer or a summary's
/// union of facts reads it: the first name `role` accepts, else the first
/// `known` accepts, else the first.
pub fn resolve_macro_alias_preferring<'a>(
    aliases: &'a HashMap<String, String>,
    name: &'a str,
    role: impl Fn(&str) -> bool,
    known: impl Fn(&str) -> bool,
    conditional: impl Fn(&str) -> bool,
) -> &'a str {
    let builds = alias_chain_builds(aliases, name, &role, &known, conditional);
    builds
        .iter()
        .find(|n| role(n))
        .or_else(|| builds.iter().find(|n| known(n)))
        .copied()
        .unwrap_or(name)
}

/// Merge cross-file macro aliases (`project`, from [`super::context::ProjectContext::macro_aliases`])
/// with aliases collected from the current file, with per-file definitions
/// winning on name collisions. This is the common `set_project_context` +
/// `check` idiom shared by rules that consume [`collect_macro_aliases`]
/// (e.g. STR02-C, ERR33-C, ENV03-C, ENV33-C).
pub fn merged_macro_aliases(
    project: &HashMap<String, String>,
    root: &Node,
    source: &str,
) -> HashMap<String, String> {
    let mut aliases = project.clone();
    for (name, targets) in collect_macro_alias_alternatives(root, source) {
        // The file's own definitions decide, and a name it defines more
        // than one way resolves to itself here even when the project
        // settled it.
        if let [target] = targets.as_slice() {
            aliases.insert(name, target.clone());
        } else {
            aliases.remove(&name);
        }
    }
    // An alias whose target this file's own calls of it rule out is not in
    // force here (`call_arities`).
    rule_out_aliases_by_arity(
        &mut aliases,
        &call_arities(root, source),
        &fixed_arities(root, source),
    );
    aliases
}

/// The suffixes under which [`MacroConstantMap`] records a macro whose value
/// is a range rather than one number: `NAME[min]` and `NAME[max]`. No C
/// identifier contains `[`, so these cannot collide with a name, the same
/// device the `sizeof(T)` keys use.
const MACRO_RANGE_MIN: &str = "[min]";
const MACRO_RANGE_MAX: &str = "[max]";

/// The name a [`MacroConstantMap`] key belongs to: `NAME` for `NAME`,
/// `NAME[min]` and `NAME[max]`. For a filter that drops or keeps constants by
/// name, which must treat a range-valued name's two keys as the name.
pub fn macro_key_name(key: &str) -> &str {
    key.strip_suffix(MACRO_RANGE_MIN)
        .or_else(|| key.strip_suffix(MACRO_RANGE_MAX))
        .unwrap_or(key)
}

/// The range of an object-like macro whose body is not one number but is
/// bounded: `#define HEADER (sizeof(uint32_t) * 2 + sizeof(uint16_t))` under
/// ISO C's widths, where an exact-width type's size is only known to lie
/// between 1 and its width over 8. `None` when `macros` records no range for
/// `name`; an exactly-valued macro is read from `macros` itself.
pub fn macro_range(macros: &MacroConstantMap, name: &str) -> Option<ValueRange> {
    let min = *macros.get(&format!("{name}{MACRO_RANGE_MIN}"))?;
    let max = *macros.get(&format!("{name}{MACRO_RANGE_MAX}"))?;
    Some(ValueRange::new(min, max))
}

/// Walk `preproc_def` nodes in the AST to collect `#define NAME value` constants.
/// Handles decimal, hex, octal literals, expressions, and references to other macros.
/// Recurses into `preproc_ifdef/if/ifndef` blocks.
/// Includes the [`builtin_constants`] `model` fixes (`INT_MAX` on a declared
/// model, `sizeof(T)`); a file's own `#define` of such a name wins over the
/// builtin, since that definition is what its code compiles with (ADR-0006).
pub fn collect_macro_constants(root: &Node, source: &str, model: IntFacts) -> MacroConstantMap {
    let mut macros = builtin_constants(model).clone();
    // Two-pass: first collect all raw definitions, then resolve references
    let mut raw_defs: Vec<(String, String)> = Vec::new();
    let dead = DeadRegions::of(source);
    collect_preproc_defs_rec(root, source, &dead, &mut raw_defs);
    // Also collect file-scope `static const int NAME = VALUE;` declarations
    collect_static_const_defs(root, source, &dead, &mut raw_defs);
    // Also collect file-scope `static int NAME = VALUE;` (no const) when never reassigned
    collect_non_const_static_defs(root, source, &dead, &mut raw_defs);
    // Collect `enum { NAME = VALUE, ... }` enumerators as compile-time constants
    collect_enum_constants(root, source, &mut raw_defs);
    for (name, _) in &raw_defs {
        macros.remove(name);
        macros.remove(&format!("{name}{MACRO_RANGE_MIN}"));
        macros.remove(&format!("{name}{MACRO_RANGE_MAX}"));
    }

    // Iteratively resolve — handles forward references and chains. A round
    // settles every definition whose references are settled, so a chain
    // written against file order takes one round per link; rounds run until
    // one settles nothing (each that does settles one more definition).
    let mut changed = true;
    while changed {
        changed = false;
        for (name, value_text) in &raw_defs {
            if macros.contains_key(name) {
                continue;
            }
            if let Some(val) = try_evaluate_text(value_text.trim(), &macros) {
                macros.insert(name.clone(), val);
                changed = true;
            }
        }
    }
    record_macro_ranges(&raw_defs, &mut macros);
    macros
}

/// Record, under [`macro_range`]'s keys, every definition in `raw_defs` that
/// has no exact value but whose body evaluates to a range: the body is
/// parsed as an expression and evaluated by [`try_evaluate_range`]'s rules,
/// so a macro written over other range macros and over `sizeof` of an
/// exact-width type (bounded by [`sizeof_type_bounds`]) is bounded like the
/// expression it stands for.
///
/// Without this a guard written through such a macro narrows nothing, while
/// the same guard written inline does: `if (size < HEADER + END)` over
/// `HEADER` = `sizeof(uint32_t) * 2 + sizeof(uint16_t)` left `size - END`
/// unbounded under ISO C's widths.
fn record_macro_ranges(raw_defs: &[(String, String)], macros: &mut MacroConstantMap) {
    let empty = VarRangeMap::new();
    let mut changed = true;
    while changed {
        changed = false;
        for (name, value_text) in raw_defs {
            if macros.contains_key(name) || macros.contains_key(&format!("{name}{MACRO_RANGE_MIN}"))
            {
                continue;
            }
            let Some(range) = evaluate_snippet_range(value_text.trim(), macros, &empty) else {
                continue;
            };
            if range.min == range.max {
                continue;
            }
            macros.insert(format!("{name}{MACRO_RANGE_MIN}"), range.min);
            macros.insert(format!("{name}{MACRO_RANGE_MAX}"), range.max);
            changed = true;
        }
    }
}

/// Merge cross-file macro constants (`project`, from
/// [`super::context::ProjectContext::macro_constants`]) with constants collected from the
/// current file, with per-file definitions winning on name collisions. This
/// is the common `set_project_context` + `check` idiom shared by rules that
/// consume [`collect_macro_constants`] (e.g. INT30-C, INT32-C, INT34-C,
/// ARR30-C).
pub fn merged_macro_constants(
    project: &MacroConstantMap,
    root: &Node,
    source: &str,
    model: IntFacts,
) -> MacroConstantMap {
    let mut macros = project.clone();
    macros.extend(collect_macro_constants(root, source, model));
    macros
}

/// Collect raw `#define NAME value` pairs from the AST, in file order.
///
/// A definition inside a branch the assumed platform never compiles is
/// skipped ([`DeadRegions`]): the callers otherwise take hostap's
/// `#define close closesocket` (`_MSC_VER` arm of `common.h`) as an alias no
/// POSIX build ever has, and whichever of a `#ifdef _WIN32` / `#else` pair
/// their tie-break favours (aliases: last wins; constants: first wins) is
/// the Windows value half the time.
/// [`collect_macro_constants`] less every name whose value is not fixed in
/// every configuration, for a caller that treats a constant condition as
/// PROOF a branch never runs (the CFG's dead-branch pruning). Name
/// resolution may pick among a macro's live definitions (ADR-0010 D3);
/// pruning a branch on that pick removes code another configuration runs
/// (D1, D8). Left out:
/// - a name whose live definitions disagree across `#if` arms
///   (`#ifdef FAST #define MODE 1 #else #define MODE 0 #endif`);
/// - an overridable default, defined only under `#ifndef NAME` /
///   `#if !defined(NAME)`: a build passing `-DNAME=1` gets another value.
pub fn cfg_prunable_constants(root: &Node, source: &str, model: IntFacts) -> MacroConstantMap {
    let mut constants = collect_macro_constants(root, source, model);
    for name in config_dependent_constant_names(root, source) {
        constants.remove(&name);
    }
    constants
}

/// The names [`cfg_prunable_constants`] leaves out of this file's constants:
/// defined differently across live arms, or only as an overridable default.
/// The prescan unions them project-wide
/// (`ProjectContext::config_dependent_constants`) so a rule pruning branches
/// with the project's macro constants can leave out a header's defaults too.
pub fn config_dependent_constant_names(root: &Node, source: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut raw: Vec<(String, String)> = Vec::new();
    let dead = DeadRegions::of(source);
    collect_preproc_defs_rec(root, source, &dead, &mut raw);
    collect_static_const_defs(root, source, &dead, &mut raw);
    collect_non_const_static_defs(root, source, &dead, &mut raw);
    let mut texts: HashMap<&str, HashSet<&str>> = HashMap::new();
    for (name, value) in &raw {
        texts.entry(name.as_str()).or_default().insert(value.trim());
    }
    for (name, values) in texts {
        if values.len() > 1 {
            out.insert(name.to_string());
        }
    }
    for def in lang_parsing_substrate::query::find_descendants_of_kind(*root, "preproc_def") {
        let Some(name) = def
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
        else {
            continue;
        };
        if is_default_for_itself(&def, name, source) {
            out.insert(name.to_string());
        }
    }
    out
}

/// Whether `def` (a `#define name ...`) sits under `#ifndef name` or
/// `#if !defined(name)`: a default a build can override with `-Dname=...`.
/// Asked directly rather than through `dead_regions::arm_assumptions`, which
/// skips include guards, and `#ifndef TRACE` / `#define TRACE 0` / `#endif`
/// at file scope has exactly an include guard's shape. A real guard macro
/// caught here is harmless: no one tests `if (FOO_H)`.
fn is_default_for_itself(def: &Node, name: &str, source: &str) -> bool {
    let text = |n: Node| n.utf8_text(source.as_bytes()).unwrap_or("").to_string();
    let mut child = *def;
    while let Some(parent) = child.parent() {
        let in_then_arm = parent
            .child_by_field_name("alternative")
            .is_none_or(|a| a.id() != child.id());
        match parent.kind() {
            "preproc_ifdef" if in_then_arm => {
                let ifndef = parent.child(0).is_some_and(|d| text(d).ends_with("ndef"));
                if ifndef
                    && parent
                        .child_by_field_name("name")
                        .is_some_and(|n| text(n) == name)
                {
                    return true;
                }
            }
            "preproc_if" if in_then_arm => {
                let cond = parent
                    .child_by_field_name("condition")
                    .map(|c| text(c).split_whitespace().collect::<String>())
                    .unwrap_or_default();
                if cond == format!("!defined({name})") || cond == format!("!defined{name}") {
                    return true;
                }
            }
            _ => {}
        }
        child = parent;
    }
    false
}

fn collect_preproc_defs(node: &Node, source: &str, defs: &mut Vec<(String, String)>) {
    let dead = DeadRegions::of(source);
    collect_preproc_defs_rec(node, source, &dead, defs);
}

fn collect_preproc_defs_rec(
    node: &Node,
    source: &str,
    dead: &DeadRegions,
    defs: &mut Vec<(String, String)>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "preproc_def" => {
                if dead.contains_node(&child) {
                    continue;
                }
                // preproc_def has children: name (identifier), value (preproc_arg)
                let name = child
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("")
                    .to_string();
                let value = child
                    .child_by_field_name("value")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !name.is_empty() && !value.is_empty() {
                    // Skip function-like macros (have parenthesized params)
                    if !value.starts_with('(')
                        || value.chars().filter(|&c| c == '(').count()
                            == value.chars().filter(|&c| c == ')').count()
                    {
                        defs.push((name, value));
                    }
                }
            }
            // Recurse into nested preproc constructs (#if/#ifdef bodies),
            // ERROR nodes, and extern "C" linkage blocks:
            //
            // - ERROR: a single unrelated syntax error elsewhere in a
            //   large #ifndef-guarded block can make tree-sitter-c fall
            //   back to one giant ERROR node wrapping the rest of the
            //   file -- the `preproc_def` children underneath are still
            //   individually well-formed and worth collecting even
            //   though their ancestor is an error-recovery node.
            // - linkage_specification/declaration_list: the standard
            //   `#ifdef __cplusplus extern "C" { #endif ... }` C/C++
            //   interop idiom (virtually every public C header) parses
            //   as a `linkage_specification` whose body is a
            //   `declaration_list` -- without recursing into these, EVERY
            //   #define inside that near-universal wrapper (i.e. most of
            //   the file, in practice) was invisible to macro-constant
            //   collection (found via curl.h's CURLINFO_*
            //   macros all sitting inside its `extern "C" { ... }` block).
            kind if kind.starts_with("preproc_")
                || kind == "ERROR"
                || kind == "linkage_specification"
                || kind == "declaration_list" =>
            {
                collect_preproc_defs_rec(&child, source, dead, defs);
            }
            _ => {}
        }
    }
}

/// Which file-scope declarations the constant table reads as constants.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConstantDeclaration {
    /// `static const int NAME = VALUE;` and `const int NAME = VALUE;`.
    Const,
    /// `static int NAME = VALUE;` (no `const`), a constant only while
    /// nothing in the file writes it ([`file_static_never_written`]).
    Static,
}

/// The `NAME = literal` pairs of `decl`, a `declaration`, when it has the
/// shape `kind` names; empty otherwise. A `volatile` object may change
/// unseen (C11 6.7.3p7) and is never a constant. `const` and `static` are
/// read as tokens: `static int gs_constant = 40;` is not const.
fn literal_initializers(
    decl: &Node,
    source: &str,
    kind: ConstantDeclaration,
) -> Vec<(String, String)> {
    let decl_text = decl.utf8_text(source.as_bytes()).unwrap_or("");
    if decl.kind() != "declaration" || contains_token(decl_text, "volatile") {
        return Vec::new();
    }
    let shaped = match kind {
        ConstantDeclaration::Const => {
            contains_token(decl_text, "const")
                && (decl_text.contains("int")
                    || decl_text.contains("long")
                    || decl_text.contains("short")
                    || decl_text.contains("char")
                    || decl_text.contains("_Bool"))
        }
        ConstantDeclaration::Static => {
            contains_token(decl_text, "static")
                && !contains_token(decl_text, "const")
                && (decl_text.contains("int")
                    || decl_text.contains("long")
                    || decl_text.contains("short")
                    || decl_text.contains("_Bool"))
        }
    };
    if !shaped {
        return Vec::new();
    }
    let mut out = Vec::new();
    for gc in decl.named_child_nodes() {
        if gc.kind() != "init_declarator" {
            continue;
        }
        let mut name = None;
        let mut value = None;
        for ggc in gc.named_child_nodes() {
            if ggc.kind() == "identifier" && name.is_none() {
                name = ggc.utf8_text(source.as_bytes()).ok().map(|s| s.to_string());
            } else if ggc.kind() == "number_literal" && name.is_some() {
                value = ggc.utf8_text(source.as_bytes()).ok().map(|s| s.to_string());
            }
        }
        if let (Some(n), Some(v)) = (name, value) {
            out.push((n, v));
        }
    }
    out
}

/// Collect file-scope `static const int NAME = VALUE;` and `const int NAME = VALUE;`
/// declarations. These behave as compile-time constants in C. Declarations
/// inside a parser `ERROR` count (ADR-0008); ones in an `#if` arm do not, and
/// one on a line the file proves dead is skipped. A use the resolver binds
/// to one in an arm reads it through [`arm_constant_initializer`].
fn collect_static_const_defs(
    root: &Node,
    source: &str,
    dead: &DeadRegions,
    defs: &mut Vec<(String, String)>,
) {
    for child in ast_utils::top_level_items_outside_arms(*root) {
        if dead.contains_node(&child) {
            continue;
        }
        defs.extend(literal_initializers(
            &child,
            source,
            ConstantDeclaration::Const,
        ));
    }
}

/// Collect file-scope `static int NAME = VALUE;` declarations (no `const`) that
/// are never reassigned in the file. These behave as effective compile-time
/// constants in Juliet and similar controlled test patterns.
fn collect_non_const_static_defs(
    root: &Node,
    source: &str,
    dead: &DeadRegions,
    defs: &mut Vec<(String, String)>,
) {
    let mut candidates: Vec<(String, String)> = Vec::new();
    for child in ast_utils::top_level_items_outside_arms(*root) {
        if dead.contains_node(&child) {
            continue;
        }
        candidates.extend(literal_initializers(
            &child,
            source,
            ConstantDeclaration::Static,
        ));
    }
    let function_macros = function_macro_names(source);
    for (name, value) in candidates {
        if file_static_never_written_among(root, source, &name, &function_macros) {
            defs.push((name, value));
        }
    }
}

/// What one file's `#if` arms declare as constants, read once per file for
/// [`arm_constant_initializer`].
struct ArmConstantFacts {
    /// The names some file-scope declaration in an arm gives a constant's
    /// shape ([`literal_initializers`]). Only these are resolved: the
    /// folder asks about every identifier it meets.
    names: HashSet<String>,
    /// [`function_macro_names`] of the file, read at the first `static`
    /// asked about.
    function_macros: Option<std::rc::Rc<HashSet<String>>>,
    /// [`file_static_never_written_among`] per `static` asked about.
    unwritten: HashMap<String, bool>,
}

thread_local! {
    /// [`ArmConstantFacts`] per source text asked about on this thread: the
    /// file, and a few snippets parsed on their own. A snippet is freed
    /// within the file and another of its length may be allocated where it
    /// was, so each entry keeps the text's [`SourceIdentity`] and answers
    /// only for that text.
    static ARM_CONSTANTS: std::cell::RefCell<Vec<(SourceIdentity, ArmConstantFacts)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Buffers [`ARM_CONSTANTS`] keeps before it starts afresh.
const ARM_CONSTANT_BUFFERS: usize = 16;

/// The names a file-scope declaration in an `#if` arm of `root` gives a
/// constant's shape.
fn arm_constant_names(root: &Node, source: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    for item in ast_utils::top_level_items(*root) {
        if item.kind() != "declaration" || !ast_utils::in_a_file_scope_arm(&item) {
            continue;
        }
        for kind in [ConstantDeclaration::Const, ConstantDeclaration::Static] {
            names.extend(
                literal_initializers(&item, source, kind)
                    .into_iter()
                    .map(|(n, _)| n),
            );
        }
    }
    names
}

/// Run `f` on the [`ArmConstantFacts`] of the file holding `ident`, reading
/// them first if this text has not been asked about. Forgotten before each
/// file is parsed ([`forget_arm_constants`]) as well.
fn with_arm_constants<R>(
    ident: &Node,
    source: &str,
    f: impl FnOnce(&mut ArmConstantFacts) -> R,
) -> R {
    ARM_CONSTANTS.with(|memo| {
        let mut memo = memo.borrow_mut();
        let at = match memo.iter().position(|(of, _)| of.is(source)) {
            Some(at) => at,
            None => {
                if memo.len() >= ARM_CONSTANT_BUFFERS {
                    memo.clear();
                }
                memo.push((
                    SourceIdentity::of(source),
                    ArmConstantFacts {
                        names: arm_constant_names(&ast_utils::tree_root(ident), source),
                        function_macros: None,
                        unwritten: HashMap::new(),
                    },
                ));
                memo.len() - 1
            }
        };
        f(&mut memo[at].1)
    })
}

/// The initializer of the file-scope constant `ident` names when the
/// resolver binds it to a declaration in an `#if` arm, which the constant
/// table leaves out ([`collect_static_const_defs`]): the declaration has
/// the table's shape, and a `static` one is never written. The binding
/// reads only the arms around the use, never a sibling arm (ADR-0010), so
/// the use compiles with this declaration whenever it compiles at all.
/// `None` for any other identifier.
fn arm_constant_initializer(ident: &Node, source: &str) -> Option<String> {
    let name = ast_utils::get_node_text(ident, source);
    if !with_arm_constants(ident, source, |facts| facts.names.contains(name)) {
        return None;
    }
    let Some(ast_utils::IdentifierBinding::Global(decl)) =
        ast_utils::resolve_identifier_binding(ident, name, source)
    else {
        return None;
    };
    if !ast_utils::in_a_file_scope_arm(&decl) {
        return None;
    }
    let named = |kind| {
        literal_initializers(&decl, source, kind)
            .into_iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v)
    };
    if let Some(value) = named(ConstantDeclaration::Const) {
        return Some(value);
    }
    let value = named(ConstantDeclaration::Static)?;
    arm_static_never_written(ident, source, name).then_some(value)
}

/// [`file_static_never_written`] for the file holding `ident`, read once per
/// name and file: it resolves every occurrence of the name, so asking it at
/// each use would cost the square of the uses. The file's function-like
/// macro names are read once too.
fn arm_static_never_written(ident: &Node, source: &str, name: &str) -> bool {
    let (known, function_macros) = with_arm_constants(ident, source, |facts| {
        let known = facts.unwritten.get(name).copied();
        let macros = facts
            .function_macros
            .get_or_insert_with(|| std::rc::Rc::new(function_macro_names(source)))
            .clone();
        (known, macros)
    });
    if let Some(answer) = known {
        return answer;
    }
    // Asked outside the memo's borrow: the walk resolves names, and nothing
    // it calls may find the memo borrowed.
    let root = ast_utils::tree_root(ident);
    let answer = file_static_never_written_among(&root, source, name, &function_macros);
    with_arm_constants(ident, source, |facts| {
        facts.unwritten.insert(name.to_string(), answer);
    });
    answer
}

/// Forget what [`arm_constant_initializer`] and [`bound_from_field_type`]
/// remember on this thread; the
/// parser calls it through `nonzero_facts::forget_function_facts` before
/// each file.
pub fn forget_arm_constants() {
    ARM_CONSTANTS.with(|memo| memo.borrow_mut().clear());
    FIELD_TYPES.with(|memo| memo.borrow_mut().clear());
}

/// The value of the file-scope constant `ident` names from inside the `#if`
/// arm that declares it ([`arm_constant_initializer`]); its initializer is
/// a literal. `None` for any other identifier.
fn arm_constant_value(ident: &Node, source: &str) -> Option<i64> {
    let text = arm_constant_initializer(ident, source)?;
    parse_integer_literal(strip_integer_suffix(text.trim()))
}

/// Whether nothing in the translation unit `root` can change the file-scope
/// object `name` after its initializer: no occurrence that binds to it (a
/// local or parameter of the same name is another object, ADR-0006) is an
/// assignment target, a `++`/`--` operand, or has its address taken with
/// `&` (after which any pointer write may reach it). Only then is a
/// `static int staticFalse = 0;` (Juliet's flow variants) an effective
/// constant (ADR-0011 basis 3: proof in the scanned source). The text scan
/// this replaces saw `x = ` and `x++` but not `++x`, `&x` handed out, or a
/// local `x` shadowing the static, so the CFG pruned branches that run.
/// A non-`static` object has external linkage and another file can write it;
/// callers ask this only of `static` ones.
///
/// Conservative where the parse cannot see: the name anywhere in a
/// `#define` body, or inside the arguments of a function-like macro this
/// file defines, counts as a write, and a block-scope `extern` declaration
/// of the name is the file-scope object, not another one.
pub fn file_static_never_written(root: &Node, source: &str, name: &str) -> bool {
    file_static_never_written_among(root, source, name, &function_macro_names(source))
}

/// The names `source` defines as function-like macros, collected once so a
/// per-identifier question does not rescan the file.
pub fn function_macro_names(source: &str) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    crate::analyze::macro_expand::collect_function_macro_names(source, &mut out);
    out
}

/// [`file_static_never_written`] with the file's function-like macro names
/// ([`function_macro_names`]) already collected, for a caller asking about
/// several names.
pub fn file_static_never_written_among(
    root: &Node,
    source: &str,
    name: &str,
    function_macros: &std::collections::HashSet<String>,
) -> bool {
    use crate::utility::cert_c::ast_utils::{
        declaration_has_storage_class, resolve_identifier_binding, IdentifierBinding,
    };
    // A macro body is one token to the parser, so a write in it is
    // invisible to the walk below: any mention of the name in a `#define`
    // body counts as a write.
    if name_in_a_define_body(source, name) {
        return false;
    }
    let ids = lang_parsing_substrate::query::find_descendants_of_kind(*root, "identifier");
    for id in ids {
        if id.utf8_text(source.as_bytes()).unwrap_or("") != name {
            continue;
        }
        match resolve_identifier_binding(&id, name, source) {
            // A block-scope `extern int x;` names the file-scope object.
            Some(IdentifierBinding::Local(decl))
                if !declaration_has_storage_class(&decl, "extern", source) =>
            {
                continue
            }
            Some(IdentifierBinding::Parameter(_)) => continue,
            _ => {}
        }
        if is_write_context(&id) || is_function_macro_argument(&id, source, function_macros) {
            return false;
        }
    }
    true
}

/// Every name this translation unit may write as a FILE-SCOPE object, by
/// the same evidence [`file_static_never_written`] reads for one name: an
/// occurrence that does not bind to a local or parameter (a block-scope
/// `extern` binds to the file-scope object) standing as an assignment
/// target, a `++`/`--` operand, the operand of `&`, or inside the
/// arguments of a function-like macro this file defines; plus every
/// identifier in any `#define` body, which the parse cannot see into.
///
/// For an object with external linkage the union of this over every
/// scanned file is the whole in-tree write set (ADR-0006: `extern int g;`
/// in another file is the same object), so a name in none of them is never
/// written by the scanned source.
pub fn file_scope_written_names(root: &Node, source: &str) -> std::collections::HashSet<String> {
    use crate::utility::cert_c::ast_utils::{
        declaration_has_storage_class, IdentifierBinding, ScopeDeclarations,
    };
    let mut out = define_body_identifiers(source);
    // Each block's declarations, read once for every written name resolved
    // in it rather than once per name.
    let declarations = ScopeDeclarations::default();
    let function_macros = function_macro_names(source);
    // Whether each identifier is a function-like macro's argument, and
    // whether it stands where it is written, are carried down the walk rather
    // than climbed to per identifier, which costs the cube (the square, for
    // the one-level climb) of an `else if` ladder's length.
    let ids = crate::utility::cert_c::ast_utils::descendants_of_kinds_with(
        *root,
        &["identifier"],
        (MacroArgumentWalk::default(), WriteContextWalk::default()),
        |(walk, write), parent| {
            (
                walk.step(parent, source, &function_macros),
                write.step(parent),
            )
        },
    );
    for (id, (walk, write)) in ids {
        let name = id.utf8_text(source.as_bytes()).unwrap_or("");
        if name.is_empty() || out.contains(name) {
            continue;
        }
        if !write.holds(id) && !walk.in_arguments {
            continue;
        }
        // From the root: a `parent()` climb per identifier is the square
        // of its depth, so a long `else if` ladder of macro calls was cubic.
        match declarations.resolve_identifier_binding_in(root, &id, name, source) {
            Some(IdentifierBinding::Local(decl))
                if !declaration_has_storage_class(&decl, "extern", source) => {}
            Some(IdentifierBinding::Parameter(_)) => {}
            _ => {
                out.insert(name.to_string());
            }
        }
    }
    out
}

/// Names this translation unit declares `static` at file scope (all
/// preprocessor arms): objects and functions with internal linkage, which
/// no other file's code can name.
pub fn file_scope_static_names(root: &Node, source: &str) -> std::collections::HashSet<String> {
    use crate::utility::cert_c::ast_utils::{
        declaration_has_storage_class, get_identifier_from_declarator,
    };
    fn walk(n: &Node, source: &str, out: &mut std::collections::HashSet<String>) {
        for child in n.child_nodes() {
            match child.kind() {
                "declaration" if declaration_has_storage_class(&child, "static", source) => {
                    let mut cursor = child.walk();
                    for d in child.children_by_field_name("declarator", &mut cursor) {
                        // `static int flag = 0;` declares through an init_declarator.
                        let d = if d.kind() == "init_declarator" {
                            d.child_by_field_name("declarator").unwrap_or(d)
                        } else {
                            d
                        };
                        let name = get_identifier_from_declarator(&d, source);
                        if !name.is_empty() {
                            out.insert(name.to_string());
                        }
                    }
                }
                k if k.starts_with("preproc_") => walk(&child, source, out),
                _ => {}
            }
        }
    }
    let mut out = std::collections::HashSet::new();
    walk(root, source, &mut out);
    out
}

/// Every identifier token in the replacement list of any `#define` in
/// `source` (continuation lines joined), in any arm.
fn define_body_identifiers(source: &str) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        let mut text = line.to_string();
        while text.ends_with('\\') {
            text.pop();
            match lines.next() {
                Some(next) => text.push_str(next),
                None => break,
            }
        }
        let Some(rest) = text.trim_start().strip_prefix('#') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix("define") else {
            continue;
        };
        if !rest.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let rest = rest.trim_start();
        let macro_name_len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let body = &rest[macro_name_len..];
        for token in body.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if token.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
                out.insert(token.to_string());
            }
        }
    }
    out
}

/// Whether `name` appears as a whole token in the replacement list of any
/// `#define` in `source` (continuation lines joined), in any arm.
fn name_in_a_define_body(source: &str, name: &str) -> bool {
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        let mut text = line.to_string();
        while text.ends_with('\\') {
            text.pop();
            match lines.next() {
                Some(next) => text.push_str(next),
                None => break,
            }
        }
        let Some(rest) = text.trim_start().strip_prefix('#') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix("define") else {
            continue;
        };
        if !rest.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let rest = rest.trim_start();
        let macro_name_len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let body = &rest[macro_name_len..];
        if contains_token(body, name) {
            return true;
        }
    }
    false
}

/// Whether `text` contains `name` bounded by non-identifier characters.
fn contains_token(text: &str, name: &str) -> bool {
    let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(off) = text[from..].find(name) {
        let start = from + off;
        let end = start + name.len();
        let before_ok = start == 0 || !is_ident(bytes[start - 1]);
        let after_ok = end >= bytes.len() || !is_ident(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        from = end;
    }
    false
}

/// Whether `id` sits inside the arguments of a call to a name this file
/// defines as a function-like macro, which may write it however its body
/// says (`INC(x)` with `#define INC(v) ((v)++)`).
fn is_function_macro_argument(
    id: &Node,
    source: &str,
    function_macros: &std::collections::HashSet<String>,
) -> bool {
    if function_macros.is_empty() {
        return false;
    }
    let mut node = *id;
    while let Some(parent) = node.parent() {
        if parent.kind() == "argument_list" {
            let callee = parent
                .parent()
                .filter(|c| c.kind() == "call_expression")
                .and_then(|c| c.child_by_field_name("function"))
                .filter(|f| f.kind() == "identifier")
                .and_then(|f| f.utf8_text(source.as_bytes()).ok());
            if callee.is_some_and(|c| function_macros.contains(c)) {
                return true;
            }
        }
        if matches!(
            parent.kind(),
            "expression_statement" | "compound_statement" | "function_definition"
        ) {
            break;
        }
        node = parent;
    }
    false
}

/// [`is_function_macro_argument`] carried down a walk: the answer for a node
/// follows from its parent's, so each node pays one step instead of a climb.
#[derive(Clone, Copy, Default)]
struct MacroArgumentWalk {
    /// The answer [`is_function_macro_argument`] gives for this node.
    in_arguments: bool,
    /// This node's parent is a call to a function-like macro.
    parent_is_macro_call: bool,
}

impl MacroArgumentWalk {
    /// The state of a child of `parent`, given `parent`'s own.
    fn step(
        &self,
        parent: Node,
        source: &str,
        function_macros: &std::collections::HashSet<String>,
    ) -> Self {
        match parent.kind() {
            // The climb stops here, so nothing above reaches the child.
            "expression_statement" | "compound_statement" | "function_definition" => {
                Self::default()
            }
            "argument_list" if self.parent_is_macro_call => Self {
                in_arguments: true,
                parent_is_macro_call: false,
            },
            "call_expression" => Self {
                in_arguments: self.in_arguments,
                parent_is_macro_call: parent
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "identifier")
                    .and_then(|f| f.utf8_text(source.as_bytes()).ok())
                    .is_some_and(|c| function_macros.contains(c)),
            },
            _ => Self {
                in_arguments: self.in_arguments,
                parent_is_macro_call: false,
            },
        }
    }
}

/// [`is_write_context`] carried down a walk: start from `default()` at the
/// root, step with [`WriteContextWalk::step`], and ask
/// [`WriteContextWalk::holds`] of a node with the state it was paired with.
#[derive(Clone, Copy, Default)]
struct WriteContextWalk {
    /// Every child of this node's parent stands where it is written.
    all: bool,
    /// The one child of this node's parent that does: an assignment's left.
    child: Option<usize>,
}

impl WriteContextWalk {
    /// The state `parent`'s children inherit, from `parent`'s own.
    fn step(&self, parent: Node) -> Self {
        match parent.kind() {
            // Parentheses are looked through.
            "parenthesized_expression" => Self {
                all: self.holds(parent),
                child: None,
            },
            "assignment_expression" => Self {
                all: false,
                child: parent.child_by_field_name("left").map(|l| l.id()),
            },
            "update_expression" => Self {
                all: true,
                child: None,
            },
            "pointer_expression" => Self {
                all: parent.child(0).is_some_and(|op| op.kind() == "&"),
                child: None,
            },
            _ => Self::default(),
        }
    }

    /// Whether `node`, paired with this state, is written or has its address
    /// taken where it stands.
    fn holds(&self, node: Node) -> bool {
        self.all || self.child == Some(node.id())
    }
}

/// Whether the expression `id` (looking through parentheses) is written or
/// has its address taken where it stands.
fn is_write_context(id: &Node) -> bool {
    let mut node = *id;
    while let Some(parent) = node.parent() {
        if parent.kind() == "parenthesized_expression" {
            node = parent;
            continue;
        }
        return match parent.kind() {
            "assignment_expression" => parent
                .child_by_field_name("left")
                .is_some_and(|l| l.id() == node.id()),
            "update_expression" => true,
            "pointer_expression" => parent.child(0).is_some_and(|op| op.kind() == "&"),
            _ => false,
        };
    }
    false
}

/// Collect enumerator names + value expressions from any `enum { ... }` in the
/// tree. Enumerators without an explicit value inherit `previous + 1` (default
/// C semantics), seeded at `0` at the start of each enum body.
fn collect_enum_constants(root: &Node, source: &str, defs: &mut Vec<(String, String)>) {
    fn walk(node: &Node, source: &str, defs: &mut Vec<(String, String)>) {
        if node.kind() == "enumerator_list" {
            let mut prev_name: Option<String> = None;
            let mut implicit_idx: i64 = 0;
            for e in node.named_child_nodes() {
                if e.kind() != "enumerator" {
                    continue;
                }
                let name = e
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .map(str::to_string);
                let value = e
                    .child_by_field_name("value")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .map(str::to_string);

                if let Some(n) = name {
                    let expr = match value {
                        Some(v) => {
                            implicit_idx = 1;
                            prev_name = Some(n.clone());
                            v.trim().to_string()
                        }
                        None => {
                            let expr = match &prev_name {
                                Some(p) => format!("{} + {}", p, implicit_idx),
                                None => implicit_idx.to_string(),
                            };
                            implicit_idx += 1;
                            expr
                        }
                    };
                    defs.push((n, expr));
                }
            }
        }
        for c in node.child_nodes() {
            walk(&c, source, defs);
        }
    }
    walk(root, source, defs);
}

/// Public wrapper around `try_evaluate_text` for callers that already hold
/// the expression as a textual snippet (e.g., substrings of a condition).
pub fn try_evaluate_text_public(text: &str, macros: &MacroConstantMap) -> Option<i64> {
    try_evaluate_text(text, macros)
}

/// Try to evaluate a text string as an integer constant expression.
/// Handles: decimal, hex, octal literals, macro references, simple arithmetic.
fn try_evaluate_text(text: &str, macros: &MacroConstantMap) -> Option<i64> {
    let text = text.trim();
    // Strip trailing C++ line comments (tree-sitter includes them in preproc_arg)
    let text = if let Some(pos) = text.find("//") {
        text[..pos].trim()
    } else {
        text
    };
    if text.is_empty() {
        return None;
    }
    // Strip trailing type suffixes: U, L, UL, LL, ULL (case-insensitive)
    let text = strip_integer_suffix(text);

    // Strip outer parentheses (handles nested like ((10)))
    let mut text = text;
    loop {
        if text.starts_with('(') && text.ends_with(')') {
            let inner = &text[1..text.len() - 1];
            if parens_balanced(inner) {
                text = inner.trim();
                continue;
            }
        }
        break;
    }

    // Try as a literal
    if let Some(val) = parse_integer_literal(text) {
        return Some(val);
    }

    // Try as a macro reference
    if is_c_identifier(text) {
        return macros.get(text).copied();
    }

    // Try sizeof(type_or_expr) — resolve known types exactly, fall back to
    // conservative minimum of 1 for unknown identifiers (sizeof >= 1 always).
    if let Some(inner) = strip_sizeof_call(text) {
        if let Some(sz) = resolve_sizeof_type(inner, macros) {
            return Some(sz);
        }
        // Unknown type/variable: sizeof(x) >= 1 on all platforms. Not for a
        // builtin type whose size the data model leaves open: `sizeof(long)`
        // is not 1 anywhere.
        if is_c_identifier(inner) && !is_builtin_sized_type(inner) {
            return Some(1);
        }
    }

    // Try simple binary expressions: A op B
    // Search for operator from right to left (respecting precedence: +/- before */<<)
    if let Some(val) = try_evaluate_binary_text(text, macros) {
        return Some(val);
    }

    // Try unary negation
    if let Some(rest) = text.strip_prefix('-') {
        let rest = rest.trim();
        if let Some(val) = try_evaluate_text(rest, macros) {
            return val.checked_neg();
        }
    }

    None
}

/// Extract the inner text from a sizeof(...) call in text form.
fn strip_sizeof_call(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("sizeof")?;
    let rest = rest.trim();
    if rest.starts_with('(') && rest.ends_with(')') {
        Some(rest[1..rest.len() - 1].trim())
    } else {
        None
    }
}

/// Try to evaluate a binary expression in text form.
fn try_evaluate_binary_text(text: &str, macros: &MacroConstantMap) -> Option<i64> {
    // Scan for lowest-precedence operators first (+, -), then (*, /), then (<<, >>)
    // Scan right-to-left for left-associativity
    let bytes = text.as_bytes();
    let mut paren_depth = 0i32;

    // Pass 1: + and - (lowest precedence)
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' => paren_depth += 1,
            b'(' => paren_depth -= 1,
            b'+' | b'-' if paren_depth == 0 && i > 0 => {
                // Make sure it's not part of << or >>
                if bytes[i] == b'-' && i > 0 && bytes[i - 1] == b'>' {
                    continue; // -> operator
                }
                let left = text[..i].trim();
                let right = text[i + 1..].trim();
                if !left.is_empty() && !right.is_empty() {
                    let lv = try_evaluate_text(left, macros)?;
                    let rv = try_evaluate_text(right, macros)?;
                    return if bytes[i] == b'+' {
                        lv.checked_add(rv)
                    } else {
                        lv.checked_sub(rv)
                    };
                }
            }
            _ => {}
        }
    }

    // Pass 2: * and /
    paren_depth = 0;
    i = bytes.len();
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' => paren_depth += 1,
            b'(' => paren_depth -= 1,
            b'*' | b'/' if paren_depth == 0 && i > 0 => {
                let left = text[..i].trim();
                let right = text[i + 1..].trim();
                if !left.is_empty() && !right.is_empty() {
                    let lv = try_evaluate_text(left, macros)?;
                    let rv = try_evaluate_text(right, macros)?;
                    return if bytes[i] == b'*' {
                        lv.checked_mul(rv)
                    } else if rv == 0 {
                        None
                    } else {
                        Some(lv / rv)
                    };
                }
            }
            _ => {}
        }
    }

    // Pass 3: << and >>
    paren_depth = 0;
    i = bytes.len();
    while i > 1 {
        i -= 1;
        match bytes[i] {
            b')' => paren_depth += 1,
            b'(' => paren_depth -= 1,
            b'<' if paren_depth == 0 && i > 0 && bytes[i - 1] == b'<' => {
                let left = text[..i - 1].trim();
                let right = text[i + 1..].trim();
                if !left.is_empty() && !right.is_empty() {
                    let lv = try_evaluate_text(left, macros)?;
                    let rv = try_evaluate_text(right, macros)?;
                    if !(0..=63).contains(&rv) {
                        return None;
                    }
                    return lv.checked_shl(rv as u32);
                }
                i -= 1; // skip the first <
            }
            b'>' if paren_depth == 0 && i > 0 && bytes[i - 1] == b'>' => {
                let left = text[..i - 1].trim();
                let right = text[i + 1..].trim();
                if !left.is_empty() && !right.is_empty() {
                    let lv = try_evaluate_text(left, macros)?;
                    let rv = try_evaluate_text(right, macros)?;
                    if !(0..=63).contains(&rv) {
                        return None;
                    }
                    return Some(lv >> rv);
                }
                i -= 1;
            }
            _ => {}
        }
    }

    None
}

// ---------------------------------------------------------------------------
// AST-based constant folding
// ---------------------------------------------------------------------------

/// Try to evaluate an AST expression node to an exact integer value.
pub fn try_evaluate_expr(node: &Node, source: &str, macros: &dyn ConstantLookup) -> Option<i64> {
    try_evaluate_expr_with(node, source, macros, None)
}

/// A variable-range table's contents, sorted by name: what names it.
type RangeTableContents = Vec<(String, i64, i64)>;

/// For the first children of one block, in order, whether each may write
/// one name ([`ConstMemo::write_sites`]).
type WriteSites = Rc<std::cell::RefCell<Vec<bool>>>;

/// The most table entries a [`ConstMemo`] keeps copies of, about 16 MB.
const RANGE_TABLE_ENTRY_BUDGET: usize = 1 << 18;

/// Facts about the sub-expressions of one tree under one macro table,
/// remembered by node id for a caller that evaluates every operator of an
/// expression: each evaluation otherwise walks its operand's whole subtree
/// again, so a long `1 + 1 + ...` chain costs the square of its length, and
/// [`try_evaluate_range`], which tries [`try_evaluate_expr`] at every level
/// of its own recursion, the cube.
///
/// Ranges are remembered too, per node and per variable-range table: an
/// operator's range is its operands' ranges combined, so a caller asking at
/// every operator of a chain would otherwise re-derive every operand's.
/// The table is identified by its contents, read once per outermost
/// evaluation, so two tables that say the same thing share their ranges.
#[derive(Default)]
pub struct ConstMemo {
    values: std::cell::RefCell<HashMap<usize, Option<i64>>>,
    has_identifier: std::cell::RefCell<HashMap<usize, bool>>,
    /// `(node id, range table id)` -> range.
    ranges: std::cell::RefCell<HashMap<(usize, usize), Option<ValueRange>>>,
    /// `(node id, range table id)` -> lower bound.
    lower_bounds: std::cell::RefCell<HashMap<(usize, usize), Option<i64>>>,
    /// Range tables seen lately, by contents, sorted by name: at most
    /// [`RANGE_TABLE_ENTRY_BUDGET`] entries of them.
    range_tables: std::cell::RefCell<HashMap<RangeTableContents, usize>>,
    /// Entries held in `range_tables`.
    range_table_entries: std::cell::Cell<usize>,
    /// The id the next table read gets. Never reused before
    /// [`ConstMemo::clear`], so forgetting a table's contents leaves every
    /// remembered fact true of the id it was remembered under.
    next_table: std::cell::Cell<usize>,
    /// The table the outermost evaluation in progress was given: its address,
    /// which identifies it while that evaluation borrows it, and its id.
    current_table: std::cell::Cell<Option<(usize, usize)>>,
    /// Tables a caller keeps alive until [`ConstMemo::clear`], by address.
    pinned_tables: std::cell::RefCell<HashMap<usize, usize>>,
    /// `(block node id, name)` -> for the first children of the block, in
    /// order, whether each may write the name ([`stmt_may_write_var`]):
    /// as many as a scan has read.
    write_sites: std::cell::RefCell<HashMap<(usize, String), WriteSites>>,
}

impl ConstMemo {
    /// Forget everything, before asking about another tree or macro table.
    pub fn clear(&self) {
        self.values.borrow_mut().clear();
        self.has_identifier.borrow_mut().clear();
        self.ranges.borrow_mut().clear();
        self.lower_bounds.borrow_mut().clear();
        self.range_tables.borrow_mut().clear();
        self.range_table_entries.set(0);
        self.next_table.set(0);
        self.current_table.set(None);
        self.pinned_tables.borrow_mut().clear();
        self.write_sites.borrow_mut().clear();
    }

    /// Name `var_ranges` once for every evaluation over it, rather than by
    /// reading its contents at each one: a table shared by every operator of
    /// an expression can hold a range for each of its names, and reading
    /// that at each operator costs the square of the expression.
    ///
    /// The caller keeps `var_ranges` alive, at the same address and unchanged,
    /// until it next calls [`ConstMemo::clear`]: until then its address is
    /// its name.
    pub fn pin_table(&self, var_ranges: &VarRangeMap) {
        let address = std::ptr::from_ref(var_ranges) as usize;
        if !self.pinned_tables.borrow().contains_key(&address) {
            let id = self.range_table_id(var_ranges);
            self.pinned_tables.borrow_mut().insert(address, id);
        }
    }

    /// The id of the table that says what `var_ranges` says, if one said it
    /// lately. Each table read keeps a copy of its contents, and a caller
    /// asking at every statement of a long block, over a table of every name
    /// in it, kept the square of the block; past the budget the copies are
    /// forgotten, and a table read again gets a new id, which costs it the
    /// facts remembered under the old one but never a wrong one.
    fn range_table_id(&self, var_ranges: &VarRangeMap) -> usize {
        let mut contents: RangeTableContents = var_ranges
            .iter()
            .map(|(name, r)| (name.clone(), r.min, r.max))
            .collect();
        contents.sort_unstable();
        let mut tables = self.range_tables.borrow_mut();
        if let Some(&id) = tables.get(&contents) {
            return id;
        }
        let held = self.range_table_entries.get() + contents.len();
        if held > RANGE_TABLE_ENTRY_BUDGET {
            tables.clear();
            self.range_table_entries.set(contents.len());
        } else {
            self.range_table_entries.set(held);
        }
        let id = self.next_table.get();
        self.next_table.set(id + 1);
        tables.insert(contents, id);
        id
    }

    /// The id under which to remember a fact about a node evaluated over
    /// `var_ranges`, and the scope that names the table: the outermost
    /// evaluation names the one it was given, and the recursion under it
    /// reuses the name for as long as it hands down that same table. A
    /// nested evaluation over another table gets no id and is evaluated,
    /// not remembered.
    fn table_for(&self, var_ranges: &VarRangeMap) -> (Option<TableScope<'_>>, Option<usize>) {
        let address = std::ptr::from_ref(var_ranges) as usize;
        let scope = self.current_table.get().is_none().then(|| {
            let pinned = self.pinned_tables.borrow().get(&address).copied();
            let id = pinned.unwrap_or_else(|| self.range_table_id(var_ranges));
            self.current_table.set(Some((address, id)));
            TableScope(self)
        });
        let id = match self.current_table.get() {
            Some((table_address, table)) if table_address == address => Some(table),
            _ => None,
        };
        (scope, id)
    }
}

/// While alive, the outermost evaluation in progress over a table; see
/// [`ConstMemo::table_for`].
struct TableScope<'m>(&'m ConstMemo);

impl Drop for TableScope<'_> {
    fn drop(&mut self) {
        self.0.current_table.set(None);
    }
}

impl ConstMemo {
    /// Whether an `identifier` is in `node`'s subtree (or is `node`).
    fn has_identifier(&self, node: &Node) -> bool {
        if let Some(&known) = self.has_identifier.borrow().get(&node.id()) {
            return known;
        }
        let known =
            node.kind() == "identifier" || node.child_nodes().any(|c| self.has_identifier(&c));
        self.has_identifier.borrow_mut().insert(node.id(), known);
        known
    }

    /// Whether each child of `block` may write `var_name`, in order
    /// ([`stmt_may_write_var`]), filled as far as a scan reads: each
    /// statement is read once per block and name, where the scan of
    /// [`resolve_local_var_range_among`] would read every statement before
    /// each use again.
    fn write_sites(&self, block: &Node, var_name: &str) -> WriteSites {
        let key = (block.id(), var_name.to_string());
        Rc::clone(self.write_sites.borrow_mut().entry(key).or_default())
    }
}

/// [`try_evaluate_expr`], remembering each node's value in `memo` when given.
/// The same answer.
pub fn try_evaluate_expr_with(
    node: &Node,
    source: &str,
    macros: &dyn ConstantLookup,
    memo: Option<&ConstMemo>,
) -> Option<i64> {
    if let Some(known) = memo.and_then(|m| m.values.borrow().get(&node.id()).copied()) {
        return known;
    }
    let value = try_evaluate_expr_uncached(node, source, macros, memo);
    if let Some(m) = memo {
        m.values.borrow_mut().insert(node.id(), value);
    }
    value
}

fn try_evaluate_expr_uncached(
    node: &Node,
    source: &str,
    macros: &dyn ConstantLookup,
    memo: Option<&ConstMemo>,
) -> Option<i64> {
    #[cfg(test)]
    EXACT_EVALUATIONS.with(|n| n.set(n.get() + 1));
    match node.kind() {
        "number_literal" => {
            let text = node.utf8_text(source.as_bytes()).ok()?;
            let trimmed = strip_integer_suffix(text.trim());
            parse_integer_literal(trimmed).or_else(|| {
                // Fallback: parse float literals (e.g., 0.0F, 2.0, 1e-40) and truncate to i64.
                // Enables VRA to track float variable assignments for zero-checking.
                let cleaned = trimmed
                    .trim_end_matches('f')
                    .trim_end_matches('F')
                    .trim_end_matches('l')
                    .trim_end_matches('L');
                cleaned.parse::<f64>().ok().map(|f| f as i64)
            })
        }
        "char_literal" => {
            let text = node.utf8_text(source.as_bytes()).ok()?;
            parse_char_literal(text.trim()).map(|c| c as i64)
        }
        // A file-scope constant of the `#if` arm around the use is not in
        // the table, which leaves arms out; its value comes from the
        // declaration the name binds to.
        "identifier" => {
            let name = node.utf8_text(source.as_bytes()).ok()?;
            macros
                .get(name)
                .copied()
                .or_else(|| arm_constant_value(node, source))
        }
        "parenthesized_expression" => {
            let inner = node.child(1)?; // skip '('
            try_evaluate_expr_with(&inner, source, macros, memo)
        }
        "binary_expression" => {
            if let Some(count) = element_count_quotient(node, source, macros) {
                return Some(count);
            }
            let left = node.child_by_field_name("left")?;
            let right = node.child_by_field_name("right")?;
            let op = node.child_by_field_name("operator").or_else(|| {
                // tree-sitter C grammar: operator is sometimes an unnamed child
                for c in node.child_nodes() {
                    let k = c.kind();
                    if matches!(
                        k,
                        "+" | "-"
                            | "*"
                            | "/"
                            | "%"
                            | "<<"
                            | ">>"
                            | "=="
                            | "!="
                            | "<"
                            | ">"
                            | "<="
                            | ">="
                    ) {
                        return Some(c);
                    }
                }
                None
            })?;
            let op_text = op.utf8_text(source.as_bytes()).ok()?;
            let lv = try_evaluate_expr_with(&left, source, macros, memo)?;
            let rv = try_evaluate_expr_with(&right, source, macros, memo)?;
            match op_text {
                "+" => lv.checked_add(rv),
                "-" => lv.checked_sub(rv),
                "*" => lv.checked_mul(rv),
                "/" => {
                    if rv == 0 {
                        None
                    } else {
                        Some(lv / rv)
                    }
                }
                "%" => {
                    if rv == 0 {
                        None
                    } else {
                        Some(lv % rv)
                    }
                }
                "<<" => {
                    if !(0..=63).contains(&rv) {
                        None
                    } else {
                        lv.checked_shl(rv as u32)
                    }
                }
                ">>" => {
                    if !(0..=63).contains(&rv) {
                        None
                    } else {
                        Some(lv >> rv)
                    }
                }
                "==" => Some(if lv == rv { 1 } else { 0 }),
                "!=" => Some(if lv != rv { 1 } else { 0 }),
                "<" => Some(if lv < rv { 1 } else { 0 }),
                ">" => Some(if lv > rv { 1 } else { 0 }),
                "<=" => Some(if lv <= rv { 1 } else { 0 }),
                ">=" => Some(if lv >= rv { 1 } else { 0 }),
                _ => None,
            }
        }
        "unary_expression" => {
            let arg = node.child_by_field_name("argument")?;
            let op = node
                .child_by_field_name("operator")
                .or_else(|| node.child(0))?;
            let op_text = op.utf8_text(source.as_bytes()).ok()?;
            let val = try_evaluate_expr_with(&arg, source, macros, memo)?;
            match op_text {
                "-" => val.checked_neg(),
                "+" => Some(val),
                "~" => Some(!val),
                "!" => Some(if val == 0 { 1 } else { 0 }),
                _ => None,
            }
        }
        "cast_expression" => {
            // (type)expr — evaluate the inner expression
            let value = node.child_by_field_name("value")?;
            try_evaluate_expr_with(&value, source, macros, memo)
        }
        "sizeof_expression" => {
            // sizeof(type) or sizeof(expr)
            resolve_sizeof_node(node, source, macros)
        }
        "call_expression" => {
            // Zero-argument calls to known constant functions (e.g., staticReturnsTrue())
            let func = node.child_by_field_name("function")?;
            if func.kind() != "identifier" {
                return None;
            }
            let name = func.utf8_text(source.as_bytes()).ok()?;
            let args = node.child_by_field_name("arguments")?;
            if args.named_child_count() != 0 {
                return None;
            }
            macros.get(name).copied()
        }
        _ => None,
    }
}

/// Resolve a sizeof_expression AST node to a constant value.
fn resolve_sizeof_node(node: &Node, source: &str, macros: &dyn ConstantLookup) -> Option<i64> {
    sizeof_node_type(node, source)
        .and_then(|t| resolve_sizeof_type(t, macros))
        .or_else(|| char_array_sizeof(node, source, macros))
}

/// `sizeof` of an object declared as a one-dimensional array of a character
/// type with a constant size (`char name[256]; ... sizeof(name)`,
/// `sizeof name`): that size, since each element is one byte on every
/// implementation. The operand is resolved to its declaration (ADR-0006);
/// a parameter declared as an array is a pointer, and any other operand,
/// type or declaration is `None`.
fn char_array_sizeof(node: &Node, source: &str, macros: &dyn ConstantLookup) -> Option<i64> {
    let mut operand = node
        .child_by_field_name("value")
        .or_else(|| node.child_by_field_name("type"))?;
    loop {
        operand = match operand.kind() {
            "parenthesized_expression" | "type_descriptor" if operand.named_child_count() == 1 => {
                operand.named_child(0)?
            }
            _ => break,
        };
    }
    declared_array_len(
        &operand,
        Some(&["char", "signed char", "unsigned char"]),
        source,
        macros,
    )
}

/// The range of `strlen(a)` for `a` an array of `N` characters with a
/// constant size, or of `wcslen(a)` for one of `N` `wchar_t`: `[0, N - 1]`.
fn strlen_of_char_array(
    call: &Node,
    callee: &str,
    source: &str,
    macros: &MacroConstantMap,
) -> Option<ValueRange> {
    let elements: &[&str] = match callee {
        "strlen" => &["char", "signed char", "unsigned char"],
        "wcslen" => &["wchar_t"],
        _ => return None,
    };
    let arguments = call.child_by_field_name("arguments")?;
    if arguments.named_child_count() != 1 {
        return None;
    }
    let mut operand = arguments.named_child(0)?;
    while operand.kind() == "parenthesized_expression" {
        operand = operand.named_child(0)?;
    }
    let size = declared_array_len(&operand, Some(elements), source, macros)?;
    Some(ValueRange::new(0, size - 1))
}

/// The size of the one-dimensional array with a constant size, of one of
/// the element types `elements` spells, that the identifier `operand`
/// names, resolved to its declaration (ADR-0006); `None` for a parameter
/// (a pointer), another type, or a size that does not fold.
fn declared_array_len(
    operand: &Node,
    elements: Option<&[&str]>,
    source: &str,
    macros: &dyn ConstantLookup,
) -> Option<i64> {
    use crate::utility::cert_c::ast_utils::resolve_identifier_declarator;
    if !matches!(operand.kind(), "identifier" | "type_identifier") {
        return None;
    }
    let name = operand.utf8_text(source.as_bytes()).ok()?;
    let (declaration, mut declarator) = resolve_identifier_declarator(operand, name, source)?;
    if declaration.kind() != "declaration" {
        return None;
    }
    let element = declaration
        .child_by_field_name("type")?
        .utf8_text(source.as_bytes())
        .ok()?;
    let element = element.split_whitespace().collect::<Vec<_>>().join(" ");
    if elements.is_some_and(|elements| !elements.contains(&element.as_str())) {
        return None;
    }
    if declarator.kind() == "init_declarator" {
        declarator = declarator.child_by_field_name("declarator")?;
    }
    // A name's scope begins only once its declarator is complete, so an
    // occurrence inside the declarator being sized (`char b[sizeof(b)]`)
    // names an earlier declaration of it, never this one. Reading this
    // one's size would evaluate the same `sizeof` again, without end. At
    // file scope an earlier declaration in the same file is found and read
    // instead; at block scope the declarator's own size is left unknown,
    // even where an outer declaration of the name would give it.
    if declarator.start_byte() <= operand.start_byte()
        && operand.end_byte() <= declarator.end_byte()
    {
        return None;
    }
    if declarator.kind() != "array_declarator"
        || declarator
            .child_by_field_name("declarator")
            .is_none_or(|inner| inner.kind() != "identifier")
    {
        return None;
    }
    let size = declarator.child_by_field_name("size")?;
    let _sizing = SizingArray::enter(declarator.id())?;
    try_evaluate_expr(&size, source, macros).filter(|&n| n > 0)
}

/// How many array sizes `declared_array_len` may be evaluating at once on
/// one thread. A size that reaches another array's `sizeof` nests one
/// level; real code nests a few at most.
const MAX_SIZEOF_DEPTH: usize = 8;

thread_local! {
    /// The declarators whose sizes are being evaluated on this thread,
    /// outermost first.
    static SIZING: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// One array size being evaluated, released when dropped. `None` when that
/// declarator's size is already being evaluated further out (a cycle the
/// scope check misses, such as two arrays each sized by the other) or past
/// [`MAX_SIZEOF_DEPTH`]: either way the size is unknown, and the cycle ends
/// at its first repeat instead of branching until the stack runs out.
struct SizingArray;

impl SizingArray {
    fn enter(declarator: usize) -> Option<Self> {
        SIZING.with(|sizing| {
            let mut sizing = sizing.borrow_mut();
            if sizing.len() >= MAX_SIZEOF_DEPTH || sizing.contains(&declarator) {
                return None;
            }
            sizing.push(declarator);
            Some(SizingArray)
        })
    }
}

impl Drop for SizingArray {
    fn drop(&mut self) {
        SIZING.with(|sizing| {
            sizing.borrow_mut().pop();
        });
    }
}

/// The element-count idiom `sizeof(X) / sizeof(X[0])` (or `sizeof *X`
/// for the element), parentheses aside, for `X` an object declared as a
/// one-dimensional array with a constant size, the same object on both
/// sides by declaration (ADR-0006): its element count, whatever the
/// element type, on every implementation. `None` for any other quotient.
fn element_count_quotient(node: &Node, source: &str, macros: &dyn ConstantLookup) -> Option<i64> {
    use crate::utility::cert_c::ast_utils::resolve_identifier_declarator;
    fn strip(mut n: Node<'_>) -> Option<Node<'_>> {
        while n.kind() == "parenthesized_expression" && n.named_child_count() == 1 {
            n = n.named_child(0)?;
        }
        Some(n)
    }
    let node = strip(*node)?;
    if node.kind() != "binary_expression" || node.child_by_field_name("operator")?.kind() != "/" {
        return None;
    }
    let operand = |side: &str| {
        let size = strip(node.child_by_field_name(side)?)?;
        if size.kind() != "sizeof_expression" {
            return None;
        }
        let mut operand = size
            .child_by_field_name("value")
            .or_else(|| size.child_by_field_name("type"))?;
        while matches!(
            operand.kind(),
            "parenthesized_expression" | "type_descriptor"
        ) && operand.named_child_count() == 1
        {
            operand = operand.named_child(0)?;
        }
        Some(operand)
    };
    let counted = operand("left")?;
    let element = operand("right")?;
    let first = match element.kind() {
        "subscript_expression" => element
            .child_by_field_name("index")
            .filter(|i| integer_literal_value(i, source) == Some(0))
            .and(element.child_by_field_name("argument")),
        "pointer_expression" if element.child_by_field_name("operator")?.kind() == "*" => {
            element.child_by_field_name("argument")
        }
        _ => None,
    }
    .and_then(strip)?;
    if first.kind() != "identifier" || !matches!(counted.kind(), "identifier" | "type_identifier") {
        return None;
    }
    let name = counted.utf8_text(source.as_bytes()).ok()?;
    if first.utf8_text(source.as_bytes()).ok()? != name {
        return None;
    }
    let declared = |n: &Node| resolve_identifier_declarator(n, name, source).map(|(_, d)| d.id());
    if declared(&counted).is_none() || declared(&counted) != declared(&first) {
        return None;
    }
    declared_array_len(&counted, None, source, macros)
}

/// The type a sizeof_expression names: its type_descriptor, or a
/// parenthesized identifier that may be a typedef name (`sizeof(wchar_t)`).
fn sizeof_node_type<'a>(node: &Node, source: &'a str) -> Option<&'a str> {
    for child in node.child_nodes() {
        match child.kind() {
            "type_descriptor" | "primitive_type" | "sized_type_specifier" => {
                return child.utf8_text(source.as_bytes()).ok();
            }
            "parenthesized_expression" => {
                if let Some(inner) = child.child(1) {
                    if inner.kind() == "identifier" {
                        return inner.utf8_text(source.as_bytes()).ok();
                    }
                }
            }
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Compile-time-constant recognition
// ---------------------------------------------------------------------------

/// An empty name set, so [`ConstantNameSets::none`] can hand out references.
static NO_NAMES: LazyLock<HashSet<String>> = LazyLock::new(HashSet::new);

/// The project-wide names [`is_compile_time_constant_expr`] needs to recognize
/// a constant whose definition is not in the file being analyzed.
#[derive(Clone, Copy)]
pub struct ConstantNameSets<'a> {
    /// Object-like `#define` names — `ProjectContext::defined_macro_names`.
    pub object_macros: &'a HashSet<String>,
    /// Function-like `#define` names — `ProjectContext::function_macros`' keys.
    pub function_macros: &'a HashSet<String>,
    /// Names of real functions whose every `return` expression is itself a
    /// compile-time constant, from `FunctionSummary`'s
    /// `returns_only_compile_time_constants`.
    pub constant_returning_functions: &'a HashSet<String>,
    /// The `#define` names of the `source` being asked about, collected once.
    /// `None` scans `source` for each name instead, which is the same answer
    /// but costs a pass over the file per identifier.
    pub file_macros: Option<&'a ast_utils::DefinedMacroNames<'a>>,
}

impl ConstantNameSets<'static> {
    /// No project context: only `source` itself and the AST are consulted.
    pub fn none() -> Self {
        Self {
            object_macros: &NO_NAMES,
            function_macros: &NO_NAMES,
            constant_returning_functions: &NO_NAMES,
            file_macros: None,
        }
    }
}

/// True if `node` is an expression whose value is fixed at compile time:
/// literals, `sizeof`/`alignof`, macro constants and enumerators (whether or
/// not their value can be folded), function-like macro invocations over such
/// operands, and arithmetic/bitwise combinations of any of those.
///
/// This is deliberately weaker than [`try_evaluate_expr`], which needs an
/// actual integer. A shift by `PAGE_BITS` is no more of an INT34-C hazard
/// than a shift by `12`, but sqc has no preprocessor and the header defining
/// `PAGE_BITS` is frequently one it never parsed — so "did it fold?" is a
/// fact about sqc's include coverage, not about the code under analysis.
///
/// `names` carries the project-wide facts that let a constant defined in
/// another file still be recognized; [`ConstantNameSets::none`] is the
/// single-file answer, where the `#define` scan of `source` and the
/// unresolvable-identifier rule below still apply.
pub fn is_compile_time_constant_expr(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    names: ConstantNameSets,
) -> bool {
    let recurse = |n: &Node| is_compile_time_constant_expr(n, source, macros, names);
    let defined_in_file = |name: &str| match names.file_macros {
        Some(index) => {
            debug_assert!(std::ptr::eq(index.source(), source));
            index.contains(name)
        }
        None => ast_utils::is_defined_macro_name(name, source),
    };
    match node.kind() {
        "number_literal" | "char_literal" | "sizeof_expression" | "alignof_expression" => true,
        "parenthesized_expression" => node.named_child(0).is_some_and(|inner| recurse(&inner)),
        "unary_expression" => node
            .child_by_field_name("argument")
            .is_some_and(|arg| recurse(&arg)),
        "binary_expression" => {
            let op = ast_utils::get_binary_operator(node, source).unwrap_or_default();
            if !matches!(
                op,
                "+" | "-" | "*" | "/" | "%" | "<<" | ">>" | "&" | "|" | "^"
            ) {
                return false;
            }
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return false;
            };
            recurse(&left) && recurse(&right)
        }
        "conditional_expression" => node.named_child_nodes().all(|c| recurse(&c)),
        "cast_expression" => node
            .child_by_field_name("value")
            .is_some_and(|v| recurse(&v)),
        // `MASK(n)`, `CBn_MAIRm_ATTR_SHIFT(id)` — a function-like macro over
        // constant arguments is itself a constant, as is a call to a real
        // function whose every `return` is one (seL4's `pageBitsForSize()`).
        // A call to anything else is not: `x << get_amount()` stays open.
        "call_expression" => {
            let Some(callee) = node.child_by_field_name("function") else {
                return false;
            };
            if callee.kind() != "identifier" {
                return false;
            }
            let name = ast_utils::get_node_text(&callee, source);
            if names.constant_returning_functions.contains(name) {
                // The callee's own returns were already checked; its
                // ARGUMENTS are irrelevant, since no return depends on them.
                return true;
            }
            if !names.function_macros.contains(name) && !defined_in_file(name) {
                return false;
            }
            node.child_by_field_name("arguments")
                .map(|args| args.named_child_nodes().all(|a| recurse(&a)))
                .unwrap_or(false)
        }
        "identifier" => {
            let name = ast_utils::get_node_text(node, source);

            // A `#define` or enumerator sqc did fold.
            if macros.contains_key(name) {
                return true;
            }
            // A `#define` sqc saw but could not fold (its replacement names
            // something from a header outside the scan).
            if names.object_macros.contains(name) || defined_in_file(name) {
                return true;
            }
            // No binding anywhere sqc looked: not a local, not a parameter,
            // not a file-scope declaration. C requires every identifier to be
            // declared before use, so this one is a macro or an enumerator
            // from a header that wasn't parsed — seL4's `seL4_PageBits`
            // (generated per architecture) and `ARMSectionBits` (an
            // enumerator in a header outside the scan root) both land here.
            // It cannot be a local whose range we simply failed to compute,
            // which is the case that matters.
            //
            // A file-scope constant in the `#if` arm around the use is one
            // too, though the constant table leaves arms out.
            match ast_utils::resolve_identifier_binding(node, name, source) {
                None => true,
                Some(ast_utils::IdentifierBinding::Global(_)) => {
                    arm_constant_initializer(node, source).is_some()
                }
                Some(_) => false,
            }
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Range evaluation
// ---------------------------------------------------------------------------

/// Evaluate an AST expression node to a value range.
/// Falls back to `var_ranges` for identifiers not in macros.
///
/// Remembers what it learns about each node for the length of this one
/// evaluation: every level of it tries an exact evaluation of its own
/// subtree first, which would otherwise cost the square of the expression.
pub fn try_evaluate_range(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
) -> Option<ValueRange> {
    try_evaluate_range_inner(
        node,
        source,
        macros,
        var_ranges,
        None,
        Some(&ConstMemo::default()),
    )
}

/// [`try_evaluate_range`], remembering each node's exact value in `memo`
/// (see [`ConstMemo`]). The same answer.
pub fn try_evaluate_range_with(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    memo: &ConstMemo,
) -> Option<ValueRange> {
    try_evaluate_range_inner(node, source, macros, var_ranges, None, Some(memo))
}

/// A lower bound on the value of `node`, for the questions that need no upper
/// bound.
///
/// [`try_evaluate_range`] gives up when either end of the range leaves `i64`,
/// which is where a variable of a type whose width the data model leaves open
/// (its range runs to `i64::MAX`) multiplied by a large constant lands. The
/// lower end of such a product is still known: it is the product of the
/// operands' lower ends. Handles the shapes that keep a lower bound
/// non-negative -- a constant, a `sizeof` (at least 1), a variable with a known
/// minimum, parentheses,
/// `+` and `*` over operands whose bounds are all non-negative -- and
/// saturates at `i64::MAX`, which is still a lower bound. Anything else is
/// `None`.
pub fn try_evaluate_lower_bound(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
) -> Option<i64> {
    // One evaluation's own memo, as in `try_evaluate_range`.
    try_evaluate_lower_bound_with(
        node,
        source,
        macros,
        var_ranges,
        Some(&ConstMemo::default()),
    )
}

/// [`try_evaluate_lower_bound`], remembering constant values and each
/// node's bound under each table in `memo` when given. The same answer.
fn try_evaluate_lower_bound_with(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    memo: Option<&ConstMemo>,
) -> Option<i64> {
    let Some(m) = memo else {
        return try_evaluate_lower_bound_uncached(node, source, macros, var_ranges, None);
    };
    let (_scope, table) = m.table_for(var_ranges);
    let key = table.map(|table| (node.id(), table));
    if let Some(known) = key.and_then(|k| m.lower_bounds.borrow().get(&k).copied()) {
        return known;
    }
    let bound = try_evaluate_lower_bound_uncached(node, source, macros, var_ranges, memo);
    if let Some(k) = key {
        m.lower_bounds.borrow_mut().insert(k, bound);
    }
    bound
}

fn try_evaluate_lower_bound_uncached(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    memo: Option<&ConstMemo>,
) -> Option<i64> {
    #[cfg(test)]
    LOWER_BOUND_EVALUATIONS.with(|n| n.set(n.get() + 1));
    let lower = |n: &Node| try_evaluate_lower_bound_with(n, source, macros, var_ranges, memo);
    if let Some(val) = try_evaluate_expr_with(node, source, macros, memo) {
        return Some(val);
    }
    match node.kind() {
        "identifier" => var_ranges
            .get(node.utf8_text(source.as_bytes()).ok()?)
            .map(|range| range.min),
        // A complete type occupies at least one byte, whatever its width.
        "sizeof_expression" => Some(1),
        "parenthesized_expression" => lower(&node.child(1)?),
        // `x += n` and `x *= n` over operands whose lower ends are known.
        "assignment_expression" => {
            let op = assignment_operator_text(node, source);
            let right = lower(&node.child_by_field_name("right")?)?;
            if op == "=" {
                return Some(right);
            }
            let left = lower(&node.child_by_field_name("left")?)?;
            if left < 0 || right < 0 {
                return None;
            }
            match op.as_str() {
                "+=" => Some(left.saturating_add(right)),
                "*=" => Some(left.saturating_mul(right)),
                _ => None,
            }
        }
        "binary_expression" => {
            let op = node.child_by_field_name("operator")?;
            let op = op.utf8_text(source.as_bytes()).ok()?;
            let left = lower(&node.child_by_field_name("left")?)?;
            let right = lower(&node.child_by_field_name("right")?)?;
            if left < 0 || right < 0 {
                return None;
            }
            match op {
                "+" => Some(left.saturating_add(right)),
                "*" => Some(left.saturating_mul(right)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// [`try_evaluate_range`], additionally expanding invocations of the
/// function-like macros in `function_macros` before giving up on them.
///
/// Split from the plain entry point rather than folded into it because the
/// macro table is a *project* fact (`ProjectContext::function_macros`) that
/// most callers do not hold, and because expanding costs a re-parse of the
/// replacement list. A caller that has the table gets `MASK(3)`,
/// `LINEBITS(s)` and `IDR0_NUMSIDB_VAL(reg & IDR0_NUMSIDB)` bounded like the
/// expressions they stand for; every other caller is unaffected.
pub fn try_evaluate_range_expanding(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    function_macros: &HashMap<String, FunctionMacro>,
) -> Option<ValueRange> {
    // One evaluation's own memo, as in `try_evaluate_range`.
    try_evaluate_range_inner(
        node,
        source,
        macros,
        var_ranges,
        Some(function_macros),
        Some(&ConstMemo::default()),
    )
}

/// The range of a value whose one exact reading
/// ([`try_evaluate_expr_with`]) holds only on some implementations, as
/// every implementation may give it; `None` for any other node, which the
/// caller evaluates as before.
///
/// - A floating constant that is no integer (`3.5`) has no integer value;
///   arithmetic on it is not integer arithmetic, so it is unknown here
///   ([`loop_bound_upper`] reads a bound's ceiling itself).
/// - A plain character constant past 127 (`'\xff'`) is the `char` it
///   names converted to `int`: negative where plain `char` is signed
///   (C11 6.4.4.4p10).
/// - A conversion to a character type of a value it may not represent
///   (`(signed char)200`) gives a value the implementation defines for a
///   signed type, at least `CHAR_BIT` bits wide (C11 6.3.1.3p3): any the
///   type holds, or the value itself where the type is wider. To
///   `unsigned char`, the value modulo a power of two that is not fixed,
///   so unknown.
fn implementation_range(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    memo: Option<&ConstMemo>,
) -> Option<Option<ValueRange>> {
    match node.kind() {
        "number_literal" => non_integer_float(node, source).map(|_| None),
        "char_literal" => {
            let text = node.utf8_text(source.as_bytes()).ok()?.trim();
            let value = i64::from(parse_char_literal(text)?);
            (text.starts_with('\'') && value > 127)
                .then(|| Some(ValueRange::new(value - 256, value)))
        }
        "cast_expression" => {
            let spelled = node
                .child_by_field_name("type")?
                .utf8_text(source.as_bytes())
                .ok()?;
            let spelled = spelled.split_whitespace().collect::<Vec<_>>().join(" ");
            let (low, high) = match spelled.as_str() {
                "char" => (0, 127),
                "signed char" => (-127, 127),
                "unsigned char" => (0, 255),
                _ => return None,
            };
            let value = node.child_by_field_name("value")?;
            let inner = try_evaluate_range_inner(&value, source, macros, var_ranges, fmacros, memo);
            Some(match inner {
                Some(r) if r.min >= low && r.max <= high => Some(r),
                Some(r) if spelled == "char" => {
                    Some(ValueRange::new(r.min.min(-128), r.max.max(255)))
                }
                Some(r) if spelled == "signed char" => {
                    Some(ValueRange::new(r.min.min(-128), r.max.max(127)))
                }
                _ => None,
            })
        }
        _ => None,
    }
}

/// The range of `left op right` for a relational, equality or logical
/// operator: the int 0 or 1 (C11 6.5.8p6, 6.5.9p3, 6.5.13p3, 6.5.14p3),
/// whatever the operands are. Its value is known only where both are integer
/// constants: a name holding a float reads here as its truncation.
#[allow(clippy::too_many_arguments)]
fn truth_range(
    op_text: &str,
    left: &Node,
    right: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    memo: Option<&ConstMemo>,
) -> ValueRange {
    let exact_of = |n: &Node| {
        is_integer_constant_expression(n, source)
            .then(|| try_evaluate_range_inner(n, source, macros, var_ranges, fmacros, memo))
            .flatten()
            .filter(|r| r.min == r.max)
            .map(|r| r.min)
    };
    let Some((l, r)) = exact_of(left).zip(exact_of(right)) else {
        return ValueRange::new(0, 1);
    };
    let holds = match op_text {
        "==" => l == r,
        "!=" => l != r,
        "<" => l < r,
        ">" => l > r,
        "<=" => l <= r,
        ">=" => l >= r,
        "&&" => l != 0 && r != 0,
        _ => l != 0 || r != 0,
    };
    ValueRange::exact(i64::from(holds))
}

/// The range of `c ? a : b`: one of its two branches, so their union, or
/// the one a condition built from integer constants alone selects. The
/// branches are not converted to their common type (C11 6.5.15p5), so
/// `c ? -1 : 0u` reads as [-1, 0] rather than {0, UINT_MAX}; the
/// evaluator reads every operator's operands that way.
fn conditional_range(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    memo: Option<&ConstMemo>,
) -> Option<ValueRange> {
    let consequence = node.child_by_field_name("consequence")?;
    let alternative = node.child_by_field_name("alternative")?;
    let condition = node.child_by_field_name("condition")?;
    let branch = |n: &Node| try_evaluate_range_inner(n, source, macros, var_ranges, fmacros, memo);
    if is_integer_constant_expression(&condition, source) {
        if let Some(c) = branch(&condition).filter(|c| c.min == c.max) {
            return branch(if c.min != 0 {
                &consequence
            } else {
                &alternative
            });
        }
    }
    let (a, b) = (branch(&consequence)?, branch(&alternative)?);
    Some(ValueRange::new(a.min.min(b.min), a.max.max(b.max)))
}

fn try_evaluate_range_inner(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    memo: Option<&ConstMemo>,
) -> Option<ValueRange> {
    let Some(m) = memo else {
        return try_evaluate_range_uncached(node, source, macros, var_ranges, fmacros, None);
    };
    let (_scope, table) = m.table_for(var_ranges);
    // A function-macro table is known only by its address, which another
    // table can take once this one is dropped, so expansions are not
    // remembered across evaluations.
    let key = table
        .filter(|_| fmacros.is_none())
        .map(|table| (node.id(), table));
    if let Some(known) = key.and_then(|k| m.ranges.borrow().get(&k).copied()) {
        return known;
    }
    let range = try_evaluate_range_uncached(node, source, macros, var_ranges, fmacros, memo);
    if let Some(k) = key {
        m.ranges.borrow_mut().insert(k, range);
    }
    range
}

fn try_evaluate_range_uncached(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    memo: Option<&ConstMemo>,
) -> Option<ValueRange> {
    #[cfg(test)]
    RANGE_EVALUATIONS.with(|n| n.set(n.get() + 1));
    // A value the implementation decides has a range, not the one value
    // exact evaluation reads it as.
    if let Some(range) = implementation_range(node, source, macros, var_ranges, fmacros, memo) {
        return range;
    }
    // First try exact evaluation
    if let Some(val) = try_evaluate_expr_with(node, source, macros, memo) {
        return Some(ValueRange::exact(val));
    }

    match node.kind() {
        "identifier" => {
            let name = node.utf8_text(source.as_bytes()).ok()?;
            if let Some(&val) = macros.get(name) {
                return Some(ValueRange::exact(val));
            }
            var_ranges
                .get(name)
                .copied()
                .or_else(|| macro_range(macros, name))
        }
        "parenthesized_expression" => {
            let inner = node.child(1)?;
            try_evaluate_range_inner(&inner, source, macros, var_ranges, fmacros, memo)
        }
        "binary_expression" => {
            if let Some(count) = element_count_quotient(node, source, macros) {
                return Some(ValueRange::exact(count));
            }
            let left = node.child_by_field_name("left")?;
            let right = node.child_by_field_name("right")?;
            let op = node.child_by_field_name("operator").or_else(|| {
                for c in node.child_nodes() {
                    let k = c.kind();
                    if matches!(k, "+" | "-" | "*" | "/" | "%" | "<<" | ">>" | "&") {
                        return Some(c);
                    }
                }
                None
            })?;
            let op_text = op.utf8_text(source.as_bytes()).ok()?;

            if matches!(op_text, "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||") {
                return Some(truth_range(
                    op_text, &left, &right, source, macros, var_ranges, fmacros, memo,
                ));
            }

            // Bitwise AND: `expr & MASK` or `MASK & expr`.
            // For a non-negative constant mask M, the result is always in [0, M]
            // regardless of the other operand — even if that operand's range
            // cannot be computed (e.g. overflows in arithmetic).  This lets VRA
            // prove that `(SHA256_WORD_BITS - b) & SHA256_WORD_MASK` ∈ [0, 31]
            // when SHA256_WORD_MASK = 31.
            if op_text == "&" {
                let lr = try_evaluate_range_inner(&left, source, macros, var_ranges, fmacros, memo);
                let rr =
                    try_evaluate_range_inner(&right, source, macros, var_ranges, fmacros, memo);
                // A non-negative constant mask bounds the result whatever
                // the other operand's sign: the mask's sign bit is clear, so
                // the result's is too, and no bit outside the mask survives.
                let mask = |m: ValueRange| {
                    (m.min == m.max && m.min >= 0).then(|| ValueRange::new(0, m.min))
                };
                return match (lr, rr) {
                    (Some(l), Some(r)) => l.bitand(&r).or_else(|| mask(r)).or_else(|| mask(l)),
                    // One side unknown, other is a known non-negative constant mask.
                    (None, Some(r)) if r.min == r.max && r.min >= 0 => {
                        Some(ValueRange::new(0, r.min))
                    }
                    (Some(l), None) if l.min == l.max && l.min >= 0 => {
                        Some(ValueRange::new(0, l.min))
                    }
                    _ => None,
                };
            }

            if op_text == "%" {
                let rr =
                    try_evaluate_range_inner(&right, source, macros, var_ranges, fmacros, memo)?;
                return match try_evaluate_range_inner(
                    &left, source, macros, var_ranges, fmacros, memo,
                ) {
                    Some(lr) => lr.rem(&rr),
                    None => remainder_of_unknown(&left, node, &rr, source),
                };
            }
            let lr = try_evaluate_range_inner(&left, source, macros, var_ranges, fmacros, memo)?;
            let rr = try_evaluate_range_inner(&right, source, macros, var_ranges, fmacros, memo)?;
            match op_text {
                "+" => lr.add(&rr),
                "-" => lr.sub(&rr),
                "*" => lr.mul(&rr),
                "/" => lr.div(&rr),
                "%" => lr.rem(&rr),
                "<<" => lr.shl(&rr),
                ">>" => lr.shr(&rr),
                "|" => lr.bitor(&rr),
                "^" => lr.bitxor(&rr),
                _ => None,
            }
        }
        // `x += 1` evaluates to the value stored, so its range is that of the
        // equivalent binary expression. Without this arm a compound assignment
        // yielded no range at all, which is what hid `value1 += 1` with
        // `value1 == INT_MAX` from the definite-overflow check. A plain `=`
        // evaluates to its RHS.
        "assignment_expression" => {
            let (left, computed, converted) =
                assignment_arithmetic(node, source, macros, var_ranges, memo)?;
            if converted {
                stored_in_narrow_target(&left, computed, source, macros)
            } else {
                Some(computed)
            }
        }
        "unary_expression" => {
            let arg = node.child_by_field_name("argument")?;
            let op = node
                .child_by_field_name("operator")
                .or_else(|| node.child(0))?;
            let op_text = op.utf8_text(source.as_bytes()).ok()?;
            // `!x` is 1 when `x` is 0 and 0 otherwise (C11 6.5.3.3p5), so it
            // lies in [0, 1] whatever `x` is; a known range of `x` narrows it.
            // A float truncates to an integer here, so a name holding `0.5f`
            // reads as 0 while its `!` is 0: only an operand built from
            // integer constants alone is known to be 0 when it reads as 0. A range
            // that excludes 0 does exclude it, whatever the operand's type.
            if op_text == "!" {
                let r = try_evaluate_range_inner(&arg, source, macros, var_ranges, fmacros, memo);
                return Some(match r {
                    Some(r)
                        if r.min == 0
                            && r.max == 0
                            && is_integer_constant_expression(&arg, source) =>
                    {
                        ValueRange::exact(1)
                    }
                    Some(r) if r.min > 0 || r.max < 0 => ValueRange::exact(0),
                    _ => ValueRange::new(0, 1),
                });
            }
            let r = try_evaluate_range_inner(&arg, source, macros, var_ranges, fmacros, memo)?;
            match op_text {
                "-" => Some(ValueRange::new(r.max.checked_neg()?, r.min.checked_neg()?)),
                "+" => Some(r),
                _ => None,
            }
        }
        "cast_expression" => {
            let value = node.child_by_field_name("value")?;
            try_evaluate_range_inner(&value, source, macros, var_ranges, fmacros, memo)
        }
        "conditional_expression" => {
            conditional_range(node, source, macros, var_ranges, fmacros, memo)
        }
        "sizeof_expression" => {
            let type_text = sizeof_node_type(node, source)?;
            resolve_sizeof_type(type_text, macros)
                .map(ValueRange::exact)
                .or_else(|| sizeof_type_bounds(type_text, macros))
        }
        // A function-like macro invocation parses as a call. When the caller
        // supplied the macro table, expand it and bound the replacement list
        // instead of treating it as an opaque call. Failing that, a standard
        // function's return value is bounded by its own contract.
        "call_expression" => fmacros
            .and_then(|fm| range_from_macro_invocation(node, source, macros, var_ranges, fm))
            .or_else(|| {
                let callee = node.child_by_field_name("function")?;
                if callee.kind() != "identifier" {
                    return None;
                }
                let name = callee.utf8_text(source.as_bytes()).ok()?;
                // `strlen` of an array of `N` characters stops at the
                // terminator inside it, so is below `N`; a string with none
                // is the call's own over-read.
                strlen_of_char_array(node, name, source, macros)
                    .or_else(|| contract_return_range(name))
            }),
        // Struct member access, `obj.field` or `obj->field`: bounded by the
        // narrow type the member is declared with.
        "field_expression" => bound_from_field_type(node, source),
        "update_expression" => {
            let (arg, prefix, computed) =
                update_arithmetic(node, source, macros, var_ranges, fmacros, memo)?;
            // `++E` is `E += 1` (C11 6.5.3.1p2), so its value is the one
            // stored in `E`, converted as a compound assignment's is.
            if prefix {
                stored_in_narrow_target(&arg, computed, source, macros)
            } else {
                Some(computed)
            }
        }
        _ => None,
    }
}

/// An assignment's target, the range of the value it computes before that
/// value is converted to the target's type (the right operand of `=`, `E op
/// R` of `E op= R`), and whether that conversion still applies: the
/// remainder of a dividend whose range is unknown is already bounded by
/// what the remainder can be, and is taken as it is.
fn assignment_arithmetic<'t>(
    node: &Node<'t>,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    memo: Option<&ConstMemo>,
) -> Option<(Node<'t>, ValueRange, bool)> {
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    let rr = try_evaluate_range_inner(&right, source, macros, var_ranges, None, memo)?;
    let op_text = assignment_operator_text(node, source);
    if op_text == "=" {
        return Some((left, rr, true));
    }
    let Some(lr) = try_evaluate_range_inner(&left, source, macros, var_ranges, None, memo) else {
        return (op_text == "%=")
            .then(|| remainder_of_unknown(&left, node, &rr, source))
            .flatten()
            .map(|r| (left, r, false));
    };
    let computed = match op_text.as_str() {
        "+=" => lr.add(&rr),
        "-=" => lr.sub(&rr),
        "*=" => lr.mul(&rr),
        "/=" => lr.div(&rr),
        "%=" => lr.rem(&rr),
        "<<=" => lr.shl(&rr),
        "&=" => lr.bitand(&rr),
        "|=" => lr.bitor(&rr),
        "^=" => lr.bitxor(&rr),
        _ => None,
    }?;
    Some((left, computed, true))
}

/// An increment or decrement's operand `E`, whether its operator is a
/// prefix one, and the range of the arithmetic it does, `E + 1` or `E - 1`,
/// before that result is converted back to `E`'s type.
fn update_arithmetic<'t>(
    node: &Node<'t>,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    memo: Option<&ConstMemo>,
) -> Option<(Node<'t>, bool, ValueRange)> {
    let arg = node.child_by_field_name("argument")?;
    // The operator is the first child of `++E` and the last of `E++`.
    let op = node
        .child_by_field_name("operator")
        .or_else(|| node.child_nodes().find(|c| matches!(c.kind(), "++" | "--")))?;
    let r = try_evaluate_range_inner(&arg, source, macros, var_ranges, fmacros, memo)?;
    let one = ValueRange::exact(1);
    let computed = match op.kind() {
        "++" => r.add(&one),
        "--" => r.sub(&one),
        _ => None,
    }?;
    Some((arg, op.start_byte() < arg.start_byte(), computed))
}

/// The range of the arithmetic `node` does, which is what a question of
/// whether it fits a width, or wraps, asks about. That is its value, except
/// for an assignment, increment or decrement: the value of `c += 1` or
/// `++c` is the one stored in `c` (C11 6.5.16p3, 6.5.3.1p2), which a narrow
/// `c` always holds, while the `c + 1` computed before that store may not
/// fit `c`'s type.
fn arithmetic_range(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    memo: Option<&ConstMemo>,
) -> Option<ValueRange> {
    match node.kind() {
        "update_expression" => {
            return update_arithmetic(node, source, macros, var_ranges, None, memo)
                .map(|(_, _, r)| r);
        }
        "assignment_expression" => {
            return assignment_arithmetic(node, source, macros, var_ranges, memo)
                .map(|(_, r, _)| r);
        }
        _ => {}
    }
    try_evaluate_range_inner(node, source, macros, var_ranges, None, memo)
}

/// The range of `x % c`, or of `x %= c`, when the range of `x` is not known
/// but `c` is a positive integer constant: the remainder's magnitude is below
/// the divisor's and it has the sign of the dividend (C11 6.5.5p6, the
/// quotient truncating toward zero), so it is in `[-(c - 1), c - 1]`, and in
/// `[0, c - 1]` when the dividend cannot be negative. That holds when `x`
/// has an unsigned type, or when the operation's type after the usual
/// arithmetic conversions does (`x % 8u` for an `int x`): `whole` is the `%`
/// or `%=` expression. A type is read through the types the file sees
/// ([`file_types`]): its declarations, the typedefs whose every definition
/// it can see agrees, and the members of structures the headers it
/// includes define where every definition it can see agrees on them. An operand whose type is in a header the scan
/// did not read, a typedef defined differently in some `#if` arm, or a plain
/// `char` counts as possibly negative. A `<stdint.h>` name (`uint32_t`) no
/// scanned file defines is read as the standard type: C11 7.1.3 reserves it,
/// so a file's own `typedef int uint32_t;` is outside the language, and is
/// read as that typedef only where the scan sees it. A divisor that may be 0
/// (undefined) or negative, or that is not one constant, gives no bound.
///
/// [`file_types`]: crate::analyze::file_types
fn remainder_of_unknown(
    dividend: &Node,
    whole: &Node,
    divisor: &ValueRange,
    source: &str,
) -> Option<ValueRange> {
    use crate::utility::cert_c::expr_type::{expr_type, TypeEnv};
    if divisor.min != divisor.max || divisor.min <= 0 {
        return None;
    }
    let bound = divisor.min - 1;
    // The types the file sees, when its analysis recorded them: a typedef
    // whose definitions all agree, and a member of a structure whose every
    // definition the file can see agrees, are typed. Otherwise only what the
    // file's own declarations spell.
    let file_types = crate::analyze::file_types::of(source);
    let (typedefs, fields, shapes, aliases) = (
        HashMap::new(),
        HashMap::new(),
        HashMap::new(),
        HashMap::new(),
    );
    let bare = TypeEnv::new(
        &typedefs,
        &fields,
        &shapes,
        &aliases,
        crate::utility::cert_c::data_model::IntFacts::ISO,
    );
    let unsigned = |n: &Node| {
        match &file_types {
            Some(types) => types.type_of(n, source),
            None => expr_type(n, source, &bare),
        }
        .and_then(|t| t.is_unsigned())
            == Some(true)
    };
    let min = if unsigned(dividend) || unsigned(whole) {
        0
    } else {
        -bound
    };
    Some(ValueRange::new(min, bound))
}

/// The value an assignment to `target` has, given the range of the value
/// computed for it: the value stored, which is the computed one converted to
/// `target`'s type (C11 6.5.16p3). Only a type narrower than `int` is
/// converted here: arithmetic on it is done in `int` after promotion and
/// cannot overflow, so a computed value outside the type is converted, and
/// `signed char c; c |= 0x80` stores -128, not 128. A computed range that
/// fits the least range the standard gives the type (C11 5.2.4.2.1) is
/// stored as it is in every implementation; any other converts to a value
/// that depends on the implementation's width or is reduced modulo it: some
/// value of the type, so its full range where the data model fixes the
/// width (the limit macros [`builtin_constants`] files in `macros`,
/// `UCHAR_MAX` and the like), and unknown where it does not. A `_Bool`
/// stores 1 for any nonzero value and 0 for zero (C11 6.3.1.2). The full range
/// is what a later operation on the stored value is checked against: `++c +
/// 1` for an `unsigned char c` is at most `UCHAR_MAX + 1`. A target of `int` or wider keeps the computed range, which is
/// what a check for an assignment that overflows reads. A 16-bit
/// exact-width type converts too: `uint16_t` is promoted like `unsigned
/// short` wherever `int` is wider, and where it is not, the arithmetic
/// wraps or overflows in the type itself. A target declared through this
/// file's typedefs (`typedef signed char s8;`) is typed through them, found
/// by declaration ([`target_typedefs`]); a type a header names stays
/// unknown and keeps the computed range.
fn stored_in_narrow_target(
    target: &Node,
    computed: ValueRange,
    source: &str,
    macros: &MacroConstantMap,
) -> Option<ValueRange> {
    use crate::utility::cert_c::data_model::Rank;
    use crate::utility::cert_c::expr_type::{expr_type, CType, Sign, TypeEnv};
    let typedefs = target_typedefs(target, source);
    let (fields, shapes, aliases) = (HashMap::new(), HashMap::new(), HashMap::new());
    let env = TypeEnv::new(
        &typedefs,
        &fields,
        &shapes,
        &aliases,
        crate::utility::cert_c::data_model::IntFacts::ISO,
    );
    let limit = |name: &str| macros.get(name).copied();
    let limits = |min: Option<i64>, max: &str| Some((min?, limit(max)?));
    // (least range, full range when the data model fixes the width)
    let (least, full) = match expr_type(target, source, &env) {
        Some(CType::Int { rank, sign }) => match (rank, sign) {
            // Any nonzero value converts to 1 and zero to 0 (C11 6.3.1.2).
            (Rank::Bool, _) => {
                let (zero, nonzero) = (
                    computed.min <= 0 && computed.max >= 0,
                    computed.min != 0 || computed.max != 0,
                );
                return Some(match (zero, nonzero) {
                    (true, true) => ValueRange::new(0, 1),
                    (true, false) => ValueRange::exact(0),
                    _ => ValueRange::exact(1),
                });
            }
            (Rank::Char, Sign::Signed) => ((-127, 127), limits(limit("SCHAR_MIN"), "SCHAR_MAX")),
            (Rank::Char, Sign::Unsigned) => ((0, 255), limits(Some(0), "UCHAR_MAX")),
            (Rank::Char, Sign::PlainChar) => (
                (0, 127),
                limits(limit("CHAR_MIN"), "CHAR_MAX")
                    .or_else(|| limits(limit("SCHAR_MIN"), "UCHAR_MAX")),
            ),
            (Rank::Short, Sign::Signed) => {
                ((-32_767, 32_767), limits(limit("SHRT_MIN"), "SHRT_MAX"))
            }
            (Rank::Short, Sign::Unsigned) => ((0, 65_535), limits(Some(0), "USHRT_MAX")),
            _ => return Some(computed),
        },
        Some(CType::IntOfWidth {
            sign,
            max_bits: Some(bits),
            ..
        }) if bits <= 16 => {
            let range = match sign {
                Sign::Unsigned => (0, (1i64 << bits) - 1),
                _ => (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1),
            };
            (range, Some(range))
        }
        _ => return Some(computed),
    };
    if computed.min >= least.0 && computed.max <= least.1 {
        return Some(computed);
    }
    full.map(|(min, max)| ValueRange::new(min, max))
}

/// Whether `target` (an object designated through parentheses, `*` and
/// `[]`) is declared with an unsigned integer type narrower than `int` on
/// every implementation it is checked for: `_Bool`, `unsigned char`,
/// `unsigned short`, or an exact-width type of at most 16 bits, through
/// this file's typedefs ([`target_typedefs`]). Arithmetic on such an
/// object is done in `int` after promotion and stored back by a defined
/// conversion, so an increment of it wraps no unsigned arithmetic.
pub fn declared_narrow_unsigned(target: &Node, source: &str) -> bool {
    use crate::utility::cert_c::data_model::Rank;
    use crate::utility::cert_c::expr_type::{expr_type, CType, Sign, TypeEnv};
    let typedefs = target_typedefs(target, source);
    let (fields, shapes, aliases) = (HashMap::new(), HashMap::new(), HashMap::new());
    let env = TypeEnv::new(
        &typedefs,
        &fields,
        &shapes,
        &aliases,
        crate::utility::cert_c::data_model::IntFacts::ISO,
    );
    match expr_type(target, source, &env) {
        Some(CType::Int {
            rank: Rank::Bool, ..
        }) => true,
        Some(CType::Int {
            rank: Rank::Char | Rank::Short,
            sign: Sign::Unsigned,
        }) => true,
        Some(CType::IntOfWidth {
            sign: Sign::Unsigned,
            max_bits: Some(bits),
            ..
        }) => bits <= 16,
        _ => false,
    }
}

/// The typedefs `target`'s declared type goes through, as `name -> the
/// type it names`, for [`stored_in_narrow_target`]: the object `target`
/// designates (through parentheses, `*` and `[]`) is resolved to its
/// declaration, and each typedef name in the chain from its type to the
/// first that is not one to the `type_definition` in scope where the name is
/// written (ADR-0006). A link whose declarator derives (`typedef char *P;`)
/// ends the chain, as does a name this file does not define.
fn target_typedefs(target: &Node, source: &str) -> HashMap<String, String> {
    use crate::utility::cert_c::ast_utils::{
        resolve_identifier_declarator, typedef_definition_in_scope,
    };
    let mut typedefs = HashMap::new();
    let mut base = *target;
    loop {
        base = match base.kind() {
            "parenthesized_expression" => match base.named_child(0) {
                Some(inner) => inner,
                None => return typedefs,
            },
            "subscript_expression" | "pointer_expression" => {
                match base.child_by_field_name("argument") {
                    Some(inner) => inner,
                    None => return typedefs,
                }
            }
            "identifier" => break,
            _ => return typedefs,
        };
    }
    let Ok(name) = base.utf8_text(source.as_bytes()) else {
        return typedefs;
    };
    let Some((declaration, _)) = resolve_identifier_declarator(&base, name, source) else {
        return typedefs;
    };
    let mut ty = declaration.child_by_field_name("type");
    while let Some(type_node) = ty.filter(|t| t.kind() == "type_identifier") {
        let Ok(alias) = type_node.utf8_text(source.as_bytes()) else {
            break;
        };
        if typedefs.contains_key(alias) {
            break;
        }
        let Some(definition) = typedef_definition_in_scope(&type_node, alias, source) else {
            break;
        };
        let plain = definition
            .children_by_field_name("declarator", &mut definition.walk())
            .any(|d| {
                d.kind() == "type_identifier" && d.utf8_text(source.as_bytes()).ok() == Some(alias)
            });
        let Some(aliased) = definition.child_by_field_name("type").filter(|_| plain) else {
            break;
        };
        let Ok(spelling) = aliased.utf8_text(source.as_bytes()) else {
            break;
        };
        typedefs.insert(alias.to_string(), spelling.to_string());
        ty = Some(aliased);
    }
    typedefs
}

/// The range a standard library function's return value is confined to by
/// its own specification -- what the language guarantees about a call before
/// any code around it is read.
///
/// `rand()` returns an `int` in `[0, RAND_MAX]` (C11 7.22.2.1) and `random()`
/// a `long` in `[0, 2^31 - 1]` (POSIX), so `rand() % 60` is `[0, 59]` and
/// `1 + rand() % 60` cannot overflow, yet both were opaque here: INT10-C
/// reported the modulo's dividend as possibly negative and INT32-C the sum as
/// unbounded -- 128 of one valkey batch's 158 INT10-C findings were this one
/// shape. `RAND_MAX` itself is implementation-defined, so the
/// bound used is `INT_MAX`, the largest it can be; a range must never be
/// narrower than the truth.
///
/// Only functions whose range the standard fixes belong here. A project's
/// own PRNG wrapper is not one of them: `randomULong()` reaches this through
/// the macro table when it is a macro, and a wrapper FUNCTION stays opaque
/// rather than guessed at from its name. The provenance list in
/// `std_functions::is_full_range_return_function` deliberately still names these
/// functions: a range says how large the value can be, provenance says the
/// program does not control it, and `1 + rand()` with no `%` really can
/// overflow.
pub fn contract_return_range(name: &str) -> Option<ValueRange> {
    match name {
        // C11 7.22.2.1: `0 <= rand() <= RAND_MAX`, RAND_MAX an int.
        "rand" | "rand_r" => Some(ValueRange::new(0, i32::MAX as i64)),
        // POSIX random()/lrand48()/nrand48(): "in the range [0, 2^31)".
        "random" | "lrand48" | "nrand48" => Some(ValueRange::new(0, (1i64 << 31) - 1)),
        // arc4random() (BSD, glibc >= 2.36): a uint32_t.
        "arc4random" => Some(ValueRange::new(0, u32::MAX as i64)),
        _ => None,
    }
}

/// Bound a function-like macro invocation by the expression it expands to.
///
/// Macro expansion is textual substitution, so an identifier that survives
/// into the replacement list still names whatever it named at the invocation
/// site — which is why `var_ranges` stays the right environment for the
/// expansion, and why `LINEBITS(s)` bounds exactly as the `((s) & MASK(3)) + 4`
/// a reader sees when they follow the `#define`.
///
/// [`macro_expand::expand_invocation`] rescans its own output, so a nested
/// `MASK(3)` is already gone by the time the expansion gets here and the
/// expansion is evaluated with no macro table of its own. That is also what
/// bounds the work: whatever the expander declined to expand -- a
/// self-referential macro, an arity mismatch -- stays an opaque call and
/// simply fails to evaluate, rather than being handed back to the expander
/// for another round.
fn range_from_macro_invocation(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    fmacros: &HashMap<String, FunctionMacro>,
) -> Option<ValueRange> {
    let callee = node.child_by_field_name("function")?;
    if callee.kind() != "identifier" {
        return None;
    }
    let name = callee.utf8_text(source.as_bytes()).ok()?;
    if !fmacros.contains_key(name) {
        return None;
    }
    let arg_list = node.child_by_field_name("arguments")?;
    let mut cursor = arg_list.walk();
    let args: Vec<String> = arg_list
        .named_children(&mut cursor)
        .map(|arg| arg.utf8_text(source.as_bytes()).unwrap_or("").to_string())
        .collect();
    let expanded = macro_expand::expand_invocation(fmacros, name, &args)?;
    evaluate_snippet_range(&expanded, macros, var_ranges)
}

/// Parse `text` as a standalone expression and evaluate its range.
///
/// Wrapped in an initializer so tree-sitter parses it as an expression rather
/// than guessing at a declaration; a replacement list that does not stand
/// alone as one parses to `ERROR` and simply fails to evaluate.
fn evaluate_snippet_range(
    text: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
) -> Option<ValueRange> {
    let snippet = format!("int _sqc_macro_expansion_ = ({text});");
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&crate::parser::c_language()).ok()?;
    let tree = parser.parse(&snippet, None)?;
    let declarator = tree
        .root_node()
        .named_child(0)?
        .child_by_field_name("declarator")?;
    let value = declarator.child_by_field_name("value")?;
    try_evaluate_range_inner(&value, &snippet, macros, var_ranges, None, None)
}

/// Narrow integer types [`bound_from_field_type`] bounds a field by, with
/// each one's maximum.
const FIELD_TYPE_BOUNDS: &[(&str, i64)] = &[
    ("uint8_t", 255),
    ("int8_t", 127),
    ("uint16_t", 65535),
    ("int16_t", 32767),
];

/// The bounds [`bound_from_field_type`] has found in one source text, by
/// the byte span of the declaration the object was resolved to and the
/// member's name: only those that hold wherever the member is used.
type FieldBounds = HashMap<(usize, usize, String), Option<ValueRange>>;

thread_local! {
    /// [`FieldBounds`] per source text asked about on this thread, each
    /// with its text's [`SourceIdentity`] (see [`ARM_CONSTANTS`]), so that
    /// the record and its members are looked up once per object
    /// declaration and member rather than once per field expression.
    /// Forgotten before each file with [`forget_arm_constants`].
    static FIELD_TYPES: std::cell::RefCell<Vec<(SourceIdentity, FieldBounds)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The range the declared type of the member a `field_expression` reads
/// confines it to, when that type is one of [`FIELD_TYPE_BOUNDS`]:
/// `uint8_t length` is in `[0, 255]`. The member is the one the object's
/// own declaration gives it: the object is resolved, the structure or union
/// its declaration names is found, and that record's member of the name is
/// read (`declarator_utils::field_expression_holder`), so a narrow member
/// of the same name in another structure, a member whose name merely
/// contains it (`header_len` for `len`) or a declaration in an arm no
/// configuration takes never bounds it (ADR-0006). Every declaration of the
/// member some configuration compiling the access reads must give the same
/// bound (ADR-0010): an `int len` in one arm and a `uint8_t len` in another
/// give none. A structure or union the file does not define, as a header
/// does, is read from the types the file sees ([`header_member_bound`]),
/// where every definition of it the file's includes reach declares the
/// member alike. That path bounds by the data model, this one by the names
/// in [`FIELD_TYPE_BOUNDS`], so the two can differ (`uint16_t` under ISO C,
/// `unsigned short` where `int` is 32 bits).
/// `None` when the member is found in neither: an unknown bound, never a
/// guess.
///
/// Which declarations are read depends on where the access is when one of
/// them is in a preprocessor arm, the member's own or one around the
/// structure's definition: an access in a later `#ifdef A` block reads only
/// the `#ifdef A` arm's, and one outside any conditional reads every arm's.
/// So a bound is remembered per object declaration and member
/// ([`FIELD_TYPES`]) only when no declaration of the member is in an arm,
/// and is found again for each access otherwise.
fn bound_from_field_type(field_expression: &Node, source: &str) -> Option<ValueRange> {
    use crate::utility::cert_c::declarator_utils as declarators;
    let field = ast_utils::get_node_text(&field_expression.child_by_field_name("field")?, source);
    let Some(holder) = declarators::field_expression_holder(field_expression, source) else {
        return header_member_bound(field_expression, source);
    };
    let key = (holder.start_byte(), holder.end_byte(), field.to_string());
    let known = FIELD_TYPES.with(|memo| {
        memo.borrow()
            .iter()
            .find(|(of, _)| of.is(source))
            .and_then(|(_, bounds)| bounds.get(&key).copied())
    });
    if let Some(known) = known {
        return known;
    }
    let records = declarators::record_definitions_of(&holder, source);
    if records.is_empty() {
        let bound = header_member_bound(field_expression, source);
        remember_field_bound(source, key, bound);
        return bound;
    }
    let anywhere = records.iter().any(|record| {
        declarators::member_declarations(record, field, source)
            .iter()
            .any(|(declaration, _)| declarators::within_conditional(declaration))
    });
    let members: Vec<(Node, Node)> = records
        .iter()
        .flat_map(|record| {
            declarators::member_declarations_in_effect(record, field, field_expression, source)
        })
        .collect();
    let mut bound: Option<ValueRange> = None;
    for (declaration, declarator) in &members {
        let Some(this) = member_bound(declaration, declarator, source) else {
            bound = None;
            break;
        };
        match bound {
            None => bound = Some(this),
            Some(first) if first == this => {}
            Some(_) => {
                bound = None;
                break;
            }
        }
    }
    if anywhere {
        return bound;
    }
    remember_field_bound(source, key, bound);
    bound
}

/// Remember `bound` for the member and object declaration `key` names in
/// `source` ([`FIELD_TYPES`]).
fn remember_field_bound(source: &str, key: (usize, usize, String), bound: Option<ValueRange>) {
    FIELD_TYPES.with(|memo| {
        let mut memo = memo.borrow_mut();
        let at = match memo.iter().position(|(of, _)| of.is(source)) {
            Some(at) => at,
            None => {
                if memo.len() >= ARM_CONSTANT_BUFFERS {
                    memo.clear();
                }
                memo.push((SourceIdentity::of(source), HashMap::new()));
                memo.len() - 1
            }
        };
        memo[at].1.insert(key, bound);
    });
}

/// The bound of a member of a structure or union this file does not define,
/// as a header does: the range of the member's type as the types the file
/// sees declare it ([`file_types::FileTypes::member_bounds`]), only where
/// every definition of each record on the way the file can see declares the
/// member alike and the type is narrower than `int` under the data model.
/// `None` when the file's analysis
/// recorded no types, as for a lone expression.
///
/// [`file_types::FileTypes::member_bounds`]: crate::analyze::file_types::FileTypes::member_bounds
fn header_member_bound(field_expression: &Node, source: &str) -> Option<ValueRange> {
    let (min, max) =
        crate::analyze::file_types::of(source)?.member_bounds(field_expression, source)?;
    Some(ValueRange::new(
        i64::try_from(min).ok()?,
        i64::try_from(max).ok()?,
    ))
}

/// The bound one member declaration gives its member: the range of its
/// type when that is one of [`FIELD_TYPE_BOUNDS`] and the declarator is
/// the member's name alone, a bit-field's included (`uint8_t f : 3` holds
/// no more than a `uint8_t`). A pointer or array member is no integer of
/// that type. The type is read by its name, trusted to be the `<stdint.h>`
/// type of that name (C11 7.1.3 reserves them): a file's own `typedef int
/// int16_t;` would be misread, and an alias of one (`typedef uint8_t u8;`)
/// is not followed, which only leaves its member unbounded.
fn member_bound(declaration: &Node, declarator: &Node, source: &str) -> Option<ValueRange> {
    if declarator.kind() != "field_identifier" {
        return None;
    }
    let type_name = ast_utils::get_node_text(&declaration.child_by_field_name("type")?, source);
    let (_, max) = FIELD_TYPE_BOUNDS
        .iter()
        .find(|(name, _)| *name == type_name)?;
    let min = if type_name.starts_with('u') {
        0
    } else {
        -max - 1
    };
    Some(ValueRange::new(min, *max))
}

// ---------------------------------------------------------------------------
// Loop-bound extraction
// ---------------------------------------------------------------------------

/// Extract value ranges for variables bounded by enclosing loop conditions.
/// Walks AST ancestors looking for `for`/`while` statements and extracts
/// `var < BOUND` or `var <= BOUND` patterns.
pub fn extract_loop_var_ranges(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
) -> VarRangeMap {
    loop_var_ranges_from(ast_utils::ancestors(node), source, macros)
}

/// [`extract_loop_var_ranges`] over ancestors, innermost first, that the
/// caller has in hand: they may leave out any ancestor that is an
/// expression, since only loops and the function are read.
pub fn loop_var_ranges_among<'a>(
    ancestors: impl Iterator<Item = Node<'a>>,
    source: &str,
    macros: &MacroConstantMap,
) -> VarRangeMap {
    loop_var_ranges_from(ancestors, source, macros)
}

/// [`extract_loop_var_ranges`] for a node whose innermost enclosing loop the
/// caller already knows: `innermost_loop`, the nearest `for`/`while`/`do`
/// ancestor below the node's function, or `None` when there is none. Only
/// loops contribute, so the climb starts there; a caller that carries the
/// loop down its walk pays nothing for a node in no loop, where
/// [`extract_loop_var_ranges`] climbs every level to the function. The same
/// answer.
pub fn loop_var_ranges_within(
    innermost_loop: Option<&Node>,
    source: &str,
    macros: &MacroConstantMap,
) -> VarRangeMap {
    match innermost_loop {
        Some(innermost) => loop_var_ranges_from(
            std::iter::once(*innermost).chain(ast_utils::ancestors(innermost)),
            source,
            macros,
        ),
        None => VarRangeMap::new(),
    }
}

/// The loop ranges `start` and its ancestors contribute, innermost first, up
/// to the function or the translation unit.
///
/// `nodes` is the chain outward, innermost first. It comes from one descent
/// from the root ([`ast_utils::ancestors`]): a `parent()` climb costs
/// O(depth) a step, so O(depth²) out of a deep expression.
fn loop_var_ranges_from<'a>(
    nodes: impl Iterator<Item = Node<'a>>,
    source: &str,
    macros: &MacroConstantMap,
) -> VarRangeMap {
    let mut ranges = VarRangeMap::new();
    for parent in nodes {
        match parent.kind() {
            "while_statement" | "do_statement" => {
                if let Some(condition) = parent.child_by_field_name("condition") {
                    extract_bound_from_condition(&condition, source, macros, &mut ranges);
                }
            }
            "for_statement" => {
                // Extract upper bound from condition
                if let Some(condition) = parent.child_by_field_name("condition") {
                    extract_bound_from_condition(&condition, source, macros, &mut ranges);
                }
                // Extract lower bound from initializer
                if let Some(initializer) = parent.child_by_field_name("initializer") {
                    extract_init_from_for(&initializer, source, macros, &mut ranges);
                }
            }
            "function_definition" | "translation_unit" => break,
            _ => {}
        }
    }
    ranges
}

/// [`try_evaluate_expr`], except that a node whose value the
/// implementation decides, or a floating constant that is no integer
/// ([`implementation_range`]), has no one value: `None` where that range
/// holds more than one.
pub fn try_evaluate_expr_portable(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
) -> Option<i64> {
    match implementation_range(node, source, macros, &VarRangeMap::new(), None, None) {
        Some(range) => range.filter(|r| r.min == r.max).map(|r| r.min),
        None => try_evaluate_expr(node, source, macros),
    }
}

/// The value of a floating constant that is no integer (`3.5`), finite.
fn non_integer_float(node: &Node, source: &str) -> Option<f64> {
    if node.kind() != "number_literal" || integer_literal_value(node, source).is_some() {
        return None;
    }
    let text = node.utf8_text(source.as_bytes()).ok()?.trim();
    let value: f64 = text.trim_end_matches(['f', 'F', 'l', 'L']).parse().ok()?;
    (value.is_finite() && value.fract() != 0.0).then_some(value)
}

/// The largest value a loop bound may have: its value, the integer above a
/// floating constant that is no integer, so that `i < 3.5` lets `i` reach
/// 3, or, where the implementation leaves it a range
/// ([`implementation_range`]), the top of that range.
fn loop_bound_upper(bound: &Node, source: &str, macros: &MacroConstantMap) -> Option<i64> {
    if let Some(value) = non_integer_float(bound, source) {
        return Some(value.ceil() as i64);
    }
    match implementation_range(bound, source, macros, &VarRangeMap::new(), None, None) {
        Some(range) => range.map(|r| r.max),
        None => try_evaluate_expr(bound, source, macros),
    }
}

/// Extract variable bounds from a loop condition expression.
/// Handles: `var < expr`, `var <= expr`, `expr > var`, `expr >= var`.
/// Also handles compound `&&` conditions by extracting bounds from each sub-expression.
fn extract_bound_from_condition(
    condition: &Node,
    source: &str,
    macros: &MacroConstantMap,
    ranges: &mut VarRangeMap,
) {
    // Unwrap parenthesized_expression
    let cond = if condition.kind() == "parenthesized_expression" {
        condition.child(1).unwrap_or(*condition)
    } else {
        *condition
    };

    if cond.kind() != "binary_expression" {
        return;
    }

    // Handle compound && conditions: extract bounds from each side
    let op = get_operator_text(&cond, source);
    if op == "&&" {
        if let Some(left) = cond.child_by_field_name("left") {
            extract_bound_from_condition(&left, source, macros, ranges);
        }
        if let Some(right) = cond.child_by_field_name("right") {
            extract_bound_from_condition(&right, source, macros, ranges);
        }
        return;
    }
    let left = match cond.child_by_field_name("left") {
        Some(n) => n,
        None => return,
    };
    let right = match cond.child_by_field_name("right") {
        Some(n) => n,
        None => return,
    };

    let op = get_operator_text(&cond, source);

    match op.as_str() {
        "<"
            // var < BOUND → var in [0, BOUND-1] (assuming non-negative loop counter)
            if left.kind() == "identifier" => {
                if let Some(bound) = loop_bound_upper(&right, source, macros) {
                    let var_name = left.utf8_text(source.as_bytes()).unwrap_or("");
                    if !var_name.is_empty() {
                        let entry = ranges
                            .entry(var_name.to_string())
                            .or_insert(ValueRange::new(0, bound - 1));
                        // Tighten upper bound if this condition is more restrictive
                        if bound - 1 < entry.max {
                            entry.max = bound - 1;
                        }
                    }
                }
            }
        "<="
            if left.kind() == "identifier" => {
                if let Some(bound) = loop_bound_upper(&right, source, macros) {
                    let var_name = left.utf8_text(source.as_bytes()).unwrap_or("");
                    if !var_name.is_empty() {
                        let entry = ranges
                            .entry(var_name.to_string())
                            .or_insert(ValueRange::new(0, bound));
                        if bound < entry.max {
                            entry.max = bound;
                        }
                    }
                }
            }
        ">"
            // BOUND > var → same as var < BOUND
            if right.kind() == "identifier" => {
                if let Some(bound) = loop_bound_upper(&left, source, macros) {
                    let var_name = right.utf8_text(source.as_bytes()).unwrap_or("");
                    if !var_name.is_empty() {
                        let entry = ranges
                            .entry(var_name.to_string())
                            .or_insert(ValueRange::new(0, bound - 1));
                        if bound - 1 < entry.max {
                            entry.max = bound - 1;
                        }
                    }
                }
            }
        ">="
            if right.kind() == "identifier" => {
                if let Some(bound) = loop_bound_upper(&left, source, macros) {
                    let var_name = right.utf8_text(source.as_bytes()).unwrap_or("");
                    if !var_name.is_empty() {
                        let entry = ranges
                            .entry(var_name.to_string())
                            .or_insert(ValueRange::new(0, bound));
                        if bound < entry.max {
                            entry.max = bound;
                        }
                    }
                }
            }
        _ => {}
    }
}

/// Extract initializer value from a for-loop init clause.
fn extract_init_from_for(
    init: &Node,
    source: &str,
    macros: &MacroConstantMap,
    ranges: &mut VarRangeMap,
) {
    // Handle `int var = expr` (declaration) or `var = expr` (assignment_expression)
    match init.kind() {
        "declaration" => {
            for child in init.child_nodes() {
                if child.kind() == "init_declarator" {
                    if let (Some(declarator), Some(value)) = (
                        child.child_by_field_name("declarator"),
                        child.child_by_field_name("value"),
                    ) {
                        let var_name = declarator
                            .utf8_text(source.as_bytes())
                            .unwrap_or("")
                            .to_string();
                        if !var_name.is_empty() {
                            if let Some(val) = try_evaluate_expr(&value, source, macros) {
                                if let Some(range) = ranges.get_mut(&var_name) {
                                    range.min = val;
                                }
                            }
                        }
                    }
                }
            }
        }
        "assignment_expression" => {
            if let (Some(left), Some(right)) = (
                init.child_by_field_name("left"),
                init.child_by_field_name("right"),
            ) {
                if left.kind() == "identifier" {
                    let var_name = left.utf8_text(source.as_bytes()).unwrap_or("").to_string();
                    if !var_name.is_empty() {
                        if let Some(val) = try_evaluate_expr(&right, source, macros) {
                            if let Some(range) = ranges.get_mut(&var_name) {
                                range.min = val;
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Local variable resolution
// ---------------------------------------------------------------------------

/// Scan backward in the enclosing compound_statement for assignments to `var_name`
/// and try to evaluate the RHS as a range.
pub fn resolve_local_var_range(
    var_name: &str,
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
) -> Option<ValueRange> {
    resolve_local_var_range_depth(var_name, node, source, macros, loop_ranges, None, 0, None)
}

/// [`resolve_local_var_range`], evaluating each candidate RHS with
/// [`try_evaluate_range_expanding`] so a local initialised from a
/// function-like macro (`int lbits = LINEBITS(s);`) is bounded by what that
/// macro expands to.
pub fn resolve_local_var_range_expanding(
    var_name: &str,
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    function_macros: &HashMap<String, FunctionMacro>,
) -> Option<ValueRange> {
    resolve_local_var_range_depth(
        var_name,
        node,
        source,
        macros,
        loop_ranges,
        Some(function_macros),
        0,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_local_var_range_depth(
    var_name: &str,
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    depth: u32,
    memo: Option<&ConstMemo>,
) -> Option<ValueRange> {
    // The ancestors come from one descent from the root: a `Node::parent`
    // climb costs O(depth) a step, so O(depth²) out of a deep expression.
    resolve_local_var_range_among(
        var_name,
        node.start_byte(),
        ast_utils::ancestors(node),
        source,
        macros,
        loop_ranges,
        fmacros,
        depth,
        memo,
    )
}

/// [`resolve_local_var_range`] for an occurrence starting at `node_start`
/// whose ancestors, innermost first, the caller has in hand: `ancestors`
/// may leave out any ancestor that is an expression, since only blocks,
/// loops and the function are read.
///
/// With `memo`, a statement of a block that cannot write `var_name`
/// ([`stmt_may_write_var`]) is passed over without being read, which it
/// leaves the scan as it found it. The same answer: a function of `N`
/// loops each reading a parameter otherwise read `N` statements per use.
#[allow(clippy::too_many_arguments)]
pub fn resolve_local_var_range_among<'a>(
    var_name: &str,
    node_start: usize,
    ancestors: impl Iterator<Item = Node<'a>>,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    depth: u32,
    memo: Option<&ConstMemo>,
) -> Option<ValueRange> {
    #[cfg(test)]
    LOCAL_RANGE_RESOLUTIONS.with(|n| n.set(n.get() + 1));
    let ancestors: Vec<Node<'a>> = ancestors.collect();
    // Find the enclosing compound_statement (function body or block).
    for parent in &ancestors {
        if parent.kind() == "compound_statement" {
            // Scan statements before our node, keeping the LAST assignment
            // (not the first) since later assignments overwrite earlier ones.
            // If the last modification is unevaluable (e.g., data = rand(),
            // or fscanf(stdin, "%d", &data)), return None so callers don't
            // use a stale range from an earlier assignment.
            let mut last: Option<(ValueRange, (usize, usize))> = None;
            let mut invalidated = false;
            let sites = memo.map(|m| m.write_sites(parent, var_name));
            for (index, stmt) in parent.child_nodes().enumerate() {
                if stmt.start_byte() >= node_start {
                    break;
                }
                // The statement holding the use is read as it is, once per
                // use; only the ones wholly before it are remembered.
                if let Some(sites) = sites.as_ref().filter(|_| stmt.end_byte() <= node_start) {
                    let mut sites = sites.borrow_mut();
                    if index == sites.len() {
                        sites.push(stmt_may_write_var(&stmt, var_name, source));
                    }
                    // A statement not yet remembered is read.
                    if sites.get(index) == Some(&false) {
                        continue;
                    }
                }
                #[cfg(test)]
                SCANNED_STATEMENTS.with(|n| n.set(n.get() + 1));
                // Check for evaluable assignment (data = CONST or data = expr)
                if let Some(range) = check_stmt_for_var_assignment(
                    &stmt,
                    var_name,
                    source,
                    macros,
                    loop_ranges,
                    fmacros,
                    depth,
                ) {
                    last = Some((range, (stmt.start_byte(), stmt.end_byte())));
                    invalidated = false;
                } else if stmt_modifies_var(&stmt, var_name, source) {
                    // Assignment found but RHS unevaluable (e.g., rand()),
                    // or variable modified through pointer (e.g., fscanf(&var))
                    last = None;
                    invalidated = true;
                }
            }
            if invalidated {
                return None;
            }
            if let Some((range, origin)) = last {
                // `int s = 3; int *q = &s; *q = v;` leaves `s` holding `v`.
                return (!written_through_pointer_after(
                    var_name, origin, node_start, &ancestors, source,
                ))
                .then_some(range);
            }
        }
        // Leaving a loop: a value stored before it reaches `node` only on
        // the first trip when the loop itself writes the variable.
        // `i = 3; while (k--) { x >> i; if (c) { i = 40; continue; } }`
        // shifts by 40 on a later trip.
        if matches!(
            parent.kind(),
            "while_statement" | "do_statement" | "for_statement"
        ) && subtree_writes_var(parent, var_name, source)
        {
            return None;
        }
        if parent.kind() == "function_definition" {
            break;
        }
    }
    None
}

/// Whether a store through a pointer, or a call that may keep one, can
/// write the local `var_name` means at `node_start` after the statement
/// spanning `origin` assigned it ([`nonzero_facts::pointer_write_reaches`]).
/// `ancestors` holds the occurrence's function, when it has one.
fn written_through_pointer_after(
    var_name: &str,
    origin: (usize, usize),
    node_start: usize,
    ancestors: &[Node],
    source: &str,
) -> bool {
    let Some(site) = ancestors
        .iter()
        .find(|n| n.kind() == "function_definition")
        .and_then(|func| func.descendant_for_byte_range(node_start, node_start))
    else {
        return false;
    };
    nonzero_facts::pointer_write_reaches(var_name, origin, &site, source)
}

/// Whether anything under `node` assigns `var_name` (`=` or a compound
/// operator), steps it (`++`/`--`) or passes its address to a call.
fn subtree_writes_var(node: &Node, var_name: &str, source: &str) -> bool {
    let names_var = |n: Option<Node>| {
        n.is_some_and(|n| {
            n.kind() == "identifier" && n.utf8_text(source.as_bytes()) == Ok(var_name)
        })
    };
    let writes = match node.kind() {
        "assignment_expression" => names_var(node.child_by_field_name("left")),
        "update_expression" => names_var(node.child_by_field_name("argument")),
        "call_expression" => call_takes_address_of(node, var_name, source),
        _ => false,
    };
    writes
        || node
            .child_nodes()
            .any(|child| subtree_writes_var(&child, var_name, source))
}

/// Check a single statement for an assignment to `var_name` and return its range.
/// When the RHS is a bare identifier and `depth < 3`, recursively resolves the
/// identifier's value so that copy chains like `int dataCopy = data; int data = dataCopy`
/// are traced back to their original literal source.
fn check_stmt_for_var_assignment(
    stmt: &Node,
    var_name: &str,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    depth: u32,
) -> Option<ValueRange> {
    match stmt.kind() {
        "expression_statement" => check_assignment_expr_for_var(
            stmt,
            var_name,
            source,
            macros,
            loop_ranges,
            fmacros,
            depth,
        ),
        "declaration" => check_init_declarator_for_var(
            stmt,
            var_name,
            source,
            macros,
            loop_ranges,
            fmacros,
            depth,
        ),
        // Control-flow wrappers: scan the compound body for evaluable assignments.
        // Returns the last evaluable assignment found, or None if the body contains
        // any unevaluable modification (e.g., fscanf(&var)) — which triggers the
        // caller's `stmt_modifies_var` fallback and marks the variable as invalidated.
        // This handles goodG2B patterns like `for(h=0;h<1;h++) { data = 2; }` where
        // stmt_modifies_var correctly recognizes the modification but the loop body
        // contains only a simple literal assignment.
        "for_statement" | "while_statement" | "do_statement" | "if_statement" => {
            check_control_flow_body_for_var(
                stmt,
                var_name,
                source,
                macros,
                loop_ranges,
                fmacros,
                depth,
            )
        }
        _ => None,
    }
}

/// Resolve a candidate RHS expression against a value-tracked variable:
/// evaluate it directly, or (up to depth 3) recurse through a same-named
/// identifier RHS to resolve *its* assigned range.
fn resolve_var_rhs(
    rhs: &Node,
    stmt: &Node,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    depth: u32,
) -> Option<ValueRange> {
    if let Some(r) = try_evaluate_range_inner(rhs, source, macros, loop_ranges, fmacros, None) {
        return Some(r);
    }
    if rhs.kind() == "identifier" && depth < 3 {
        let rhs_name = rhs.utf8_text(source.as_bytes()).unwrap_or("");
        return resolve_local_var_range_depth(
            rhs_name,
            stmt,
            source,
            macros,
            loop_ranges,
            fmacros,
            depth + 1,
            None,
        );
    }
    None
}

/// `"expression_statement"` case of [`check_stmt_for_var_assignment`]: find
/// an `assignment_expression` whose LHS is `var_name` and resolve its RHS.
///
/// Only a plain `=` states the variable's new value. A compound assignment
/// (`msbs -= 8`, `x <<= 1`) says how the value *changes*, so reading its RHS
/// as the new range is simply wrong -- it would put sqlite's `msbs`, which
/// counts 48, 40, ... 0 down a loop, at a flat 8. Declining it here hands the
/// statement to the caller's `stmt_modifies_var` check, which invalidates the
/// variable rather than letting a stale earlier range stand.
fn check_assignment_expr_for_var(
    stmt: &Node,
    var_name: &str,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    depth: u32,
) -> Option<ValueRange> {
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
        if left.kind() != "identifier" {
            continue;
        }
        let plain_assignment = child
            .child_by_field_name("operator")
            .and_then(|op| op.utf8_text(source.as_bytes()).ok())
            .is_some_and(|op| op == "=");
        if !plain_assignment {
            continue;
        }
        let name = left.utf8_text(source.as_bytes()).unwrap_or("");
        if name == var_name {
            return resolve_var_rhs(&right, stmt, source, macros, loop_ranges, fmacros, depth);
        }
    }
    None
}

/// `"declaration"` case of [`check_stmt_for_var_assignment`]: find an
/// `init_declarator` declaring `var_name` and resolve its init value.
fn check_init_declarator_for_var(
    stmt: &Node,
    var_name: &str,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    depth: u32,
) -> Option<ValueRange> {
    for child in stmt.child_nodes() {
        if child.kind() != "init_declarator" {
            continue;
        }
        let (Some(declarator), Some(value)) = (
            child.child_by_field_name("declarator"),
            child.child_by_field_name("value"),
        ) else {
            continue;
        };
        let name = extract_leaf_identifier(&declarator, source);
        if name == var_name {
            return resolve_var_rhs(&value, stmt, source, macros, loop_ranges, fmacros, depth);
        }
    }
    None
}

/// Control-flow-wrapper case of [`check_stmt_for_var_assignment`]: scan a
/// `for`/`while`/`do`/`if` statement's compound body for evaluable
/// assignments to `var_name`, bailing to `None` on an inner-scope shadow or
/// an unevaluable modification.
fn check_control_flow_body_for_var(
    stmt: &Node,
    var_name: &str,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    fmacros: Option<&HashMap<String, FunctionMacro>>,
    depth: u32,
) -> Option<ValueRange> {
    for child in stmt.child_nodes() {
        if child.kind() != "compound_statement" {
            continue;
        }
        if compound_declares_var(&child, var_name, source) {
            return None; // inner-scope shadow — don't evaluate
        }
        let mut last_range: Option<ValueRange> = None;
        for inner in child.child_nodes() {
            if let Some(r) = check_stmt_for_var_assignment(
                &inner,
                var_name,
                source,
                macros,
                loop_ranges,
                fmacros,
                depth,
            ) {
                last_range = Some(r);
            } else if stmt_modifies_var(&inner, var_name, source) {
                return None; // unevaluable modification in body
            }
        }
        return last_range;
    }
    None
}

/// Check if a statement modifies `var_name` in a way that `check_stmt_for_var_assignment`
/// couldn't evaluate. Covers:
/// - Direct assignment with unevaluable RHS: `var = rand();`, `var = RAND32();`
/// - Pointer modification via function call: `fscanf(stdin, "%d", &var);`
/// - Modifications inside control flow wrappers: `if(1) { fscanf(..., &var); }`
fn stmt_modifies_var(stmt: &Node, var_name: &str, source: &str) -> bool {
    match stmt.kind() {
        "expression_statement" => {
            for child in stmt.child_nodes() {
                // Direct assignment: var = <unevaluable>
                if child.kind() == "assignment_expression" {
                    if let Some(left) = child.child_by_field_name("left") {
                        if left.kind() == "identifier" {
                            let name = left.utf8_text(source.as_bytes()).unwrap_or("");
                            if name == var_name {
                                return true;
                            }
                        }
                    }
                }
                // Pointer modification: func(..., &var, ...)
                if child.kind() == "call_expression" {
                    if call_takes_address_of(&child, var_name, source) {
                        return true;
                    }
                }
            }
        }
        "declaration" => {
            for child in stmt.child_nodes() {
                if child.kind() == "init_declarator" {
                    if let Some(declarator) = child.child_by_field_name("declarator") {
                        let name = extract_leaf_identifier(&declarator, source);
                        if name == var_name && child.child_by_field_name("value").is_some() {
                            return true;
                        }
                    }
                }
            }
        }
        // Control-flow wrappers: recurse into bodies so that tainted assignments inside
        // if(1)/while/for blocks are not invisible to the backward scan. This prevents
        // `resolve_local_var_range` from returning a stale pre-taint range.
        // We skip compound_statement bodies that declare var_name (inner scope shadow)
        // so that `int data = dataCopy;` blocks don't invalidate the outer `data`.
        "if_statement" | "while_statement" | "for_statement" | "do_statement"
        | "switch_statement" => {
            for child in stmt.child_nodes() {
                match child.kind() {
                    // Skip if this block declares var_name (shadow)
                    "compound_statement" if !compound_declares_var(&child, var_name, source) => {
                        for inner in child.child_nodes() {
                            if stmt_modifies_var(&inner, var_name, source) {
                                return true;
                            }
                        }
                    }
                    "compound_statement" => {}
                    // Single-statement bodies (no braces): check directly
                    "expression_statement" | "declaration"
                        if stmt_modifies_var(&child, var_name, source) =>
                    {
                        return true;
                    }
                    "expression_statement" | "declaration" => {}
                    // Nested control flow (else-if chains, etc.)
                    "if_statement" | "while_statement" | "for_statement" | "do_statement"
                    | "switch_statement"
                        if stmt_modifies_var(&child, var_name, source) =>
                    {
                        return true;
                    }
                    "if_statement" | "while_statement" | "for_statement" | "do_statement"
                    | "switch_statement" => {}
                    // switch case labels and goto targets
                    "case_statement" | "default_statement" | "labeled_statement" => {
                        for inner in child.child_nodes() {
                            if stmt_modifies_var(&inner, var_name, source) {
                                return true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    false
}

/// Whether `stmt` may write `var_name` as [`check_stmt_for_var_assignment`]
/// or [`stmt_modifies_var`] reads a write: somewhere in it, an assignment
/// to the identifier, a declarator of the name with an initializer, or a
/// call handed `&var_name`. Both read only these, so a statement without
/// one is one neither answers for: no range from it and no modification.
fn stmt_may_write_var(stmt: &Node, var_name: &str, source: &str) -> bool {
    let writes = |n: &Node| match n.kind() {
        "assignment_expression" => n.child_by_field_name("left").is_some_and(|left| {
            left.kind() == "identifier" && left.utf8_text(source.as_bytes()) == Ok(var_name)
        }),
        "init_declarator" => n
            .child_by_field_name("declarator")
            .is_some_and(|d| extract_leaf_identifier(&d, source) == var_name),
        "call_expression" => call_takes_address_of(n, var_name, source),
        _ => false,
    };
    lang_parsing_substrate::query::find_first_descendant(*stmt, |n| writes(&n)).is_some()
}

/// Returns true if the compound_statement has a direct-child declaration of `var_name`,
/// meaning any assignments to `var_name` within it target an inner-scope shadow variable.
fn compound_declares_var(compound: &Node, var_name: &str, source: &str) -> bool {
    for stmt in compound.child_nodes() {
        if stmt.kind() == "declaration" {
            for child in stmt.child_nodes() {
                if child.kind() == "init_declarator" {
                    if let Some(decl) = child.child_by_field_name("declarator") {
                        if extract_leaf_identifier(&decl, source) == var_name {
                            return true;
                        }
                    }
                } else if child.kind() == "identifier" {
                    if child.utf8_text(source.as_bytes()).unwrap_or("") == var_name {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Check if a call expression passes `&var_name` as an argument.
fn call_takes_address_of(call: &Node, var_name: &str, source: &str) -> bool {
    if let Some(args) = call.child_by_field_name("arguments") {
        for arg in args.child_nodes() {
            // Match &var_name (unary_expression with & operator)
            if arg.kind() == "pointer_expression" || arg.kind() == "unary_expression" {
                let text = arg.utf8_text(source.as_bytes()).unwrap_or("");
                if text == format!("&{}", var_name) {
                    return true;
                }
            }
        }
    }
    false
}

/// Extract leaf identifier from a declarator chain (pointer_declarator → identifier).
fn extract_leaf_identifier(node: &Node, source: &str) -> String {
    match node.kind() {
        "identifier" => node.utf8_text(source.as_bytes()).unwrap_or("").to_string(),
        "pointer_declarator" | "array_declarator" => {
            if let Some(inner) = node.child_by_field_name("declarator") {
                extract_leaf_identifier(&inner, source)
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

// ---------------------------------------------------------------------------
// Convenience functions for rule integration
// ---------------------------------------------------------------------------

/// Returns true if the expression provably fits in a signed integer of the given bit width.
/// Combines macro constants, loop-bound extraction, and local variable resolution.
///
/// For left shift operations, also verifies the left operand is non-negative
/// (shifting negative values is UB in C regardless of result).
pub fn expression_fits_in_signed(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
) -> bool {
    let loop_ranges = extract_loop_var_ranges(node, source, macros);
    expression_fits_in_signed_given(node, source, macros, bits, loop_ranges, None)
}

/// [`expression_fits_in_signed`] given the node's loop ranges
/// ([`loop_var_ranges_within`]).
fn expression_fits_in_signed_given(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    loop_ranges: VarRangeMap,
    memo: Option<&ConstMemo>,
) -> bool {
    let range_of = |n: &Node, var_ranges: &VarRangeMap| {
        try_evaluate_range_inner(n, source, macros, var_ranges, None, memo)
    };
    let mut var_ranges = loop_ranges.clone();
    resolve_identifiers_in_expr_with(node, source, macros, &loop_ranges, &mut var_ranges, memo);

    if let Some(range) = arithmetic_range(node, source, macros, &var_ranges, memo) {
        // For left shift: shifting negative values is UB even if result fits
        if node.kind() == "binary_expression" {
            if is_shift_operator(node, source) && range.min < 0 {
                return false;
            }
            // Also check if left operand of shift is negative
            if is_shift_operator(node, source) {
                if let Some(left) = node.child_by_field_name("left") {
                    if let Some(lr) = range_of(&left, &var_ranges) {
                        if lr.min < 0 {
                            return false;
                        }
                    }
                }
            }
        }
        return range.fits_in_signed(bits);
    }
    false
}

/// Returns true if the expression provably fits in an unsigned integer of the given bit width.
pub fn expression_fits_in_unsigned(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
) -> bool {
    expression_fits_in_unsigned_with(node, source, macros, bits, None)
}

/// [`expression_fits_in_unsigned`] through `memo`. The same answer.
fn expression_fits_in_unsigned_with(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    memo: Option<&ConstMemo>,
) -> bool {
    let loop_ranges = extract_loop_var_ranges(node, source, macros);
    let mut var_ranges = loop_ranges.clone();
    resolve_identifiers_in_expr_with(node, source, macros, &loop_ranges, &mut var_ranges, memo);

    if let Some(range) = arithmetic_range(node, source, macros, &var_ranges, memo) {
        return range.fits_in_unsigned(bits);
    }
    false
}

/// VRA-backed version of `expression_fits_in_signed`.
/// Tries CFG-based value-range analysis first, falls back to syntactic analysis.
pub fn expression_fits_in_signed_vra(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    vra_var_ranges: Option<&VarRangeMap>,
) -> bool {
    expression_fits_in_signed_vra_within(node, source, macros, bits, vra_var_ranges, None, || {
        extract_loop_var_ranges(node, source, macros)
    })
}

/// [`expression_fits_in_signed_vra`] for a caller that knows the node's
/// innermost enclosing loop (see [`loop_var_ranges_within`]). The same
/// answer.
pub fn expression_fits_in_signed_vra_at(
    node: &Node,
    innermost_loop: Option<&Node>,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    vra_var_ranges: Option<&VarRangeMap>,
    memo: Option<&ConstMemo>,
) -> bool {
    expression_fits_in_signed_vra_within(node, source, macros, bits, vra_var_ranges, memo, || {
        loop_var_ranges_within(innermost_loop, source, macros)
    })
}

fn expression_fits_in_signed_vra_within(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    vra_var_ranges: Option<&VarRangeMap>,
    memo: Option<&ConstMemo>,
    loop_ranges: impl FnOnce() -> VarRangeMap,
) -> bool {
    // Try VRA-provided ranges first
    if let Some(var_ranges) = vra_var_ranges {
        if let Some(range) = arithmetic_range(node, source, macros, var_ranges, memo) {
            // For left shift: shifting negative values is UB even if result fits
            if node.kind() == "binary_expression" && is_shift_operator(node, source) {
                if range.min < 0 {
                    return false;
                }
                if let Some(left) = node.child_by_field_name("left") {
                    if let Some(lr) =
                        try_evaluate_range_inner(&left, source, macros, var_ranges, None, memo)
                    {
                        if lr.min < 0 {
                            return false;
                        }
                    }
                }
            }
            return range.fits_in_signed(bits);
        }
    }
    // Fallback to syntactic analysis
    expression_fits_in_signed_given(node, source, macros, bits, loop_ranges(), memo)
}

/// Which arithmetic operations [`operations_stay_in_their_types`] checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationsChecked {
    /// Those performed in a signed type, whose overflow is undefined.
    Signed,
    /// Those performed in an unsigned type of fewer than this many bits:
    /// one narrower than the `size_t` its result converts to, where a wrap
    /// gives a wrong size although the conversion is exact.
    UnsignedNarrowerThan(u32),
}

/// Whether every arithmetic operation (`+`, `-`, `*`, `<<`) of `node`, of
/// the kind `checked` names, provably stays in the range of the type it is
/// performed in: its type after the integer promotions and the usual
/// arithmetic conversions (C11 6.3.1.1, 6.3.1.8), as [`expr_type`] reads it
/// under `facts`, on every target the data model allows. An operation's
/// range is what const-eval or VRA gives the operation itself, else its
/// operands' bounds ([`value_bounds`]) combined: an operand no range reaches
/// still holds no more than its type, and a bit-field no more than its width
/// ([`bit_field_width`]). A range the operands do not give is not proven.
/// An operation whose type is not known (a product of two `uint16_t` under
/// ISO C, `int` or `unsigned int` arithmetic by the target), pointer
/// arithmetic, one `excused` proves safe by other means (a subtraction its
/// guard orders), a shift by an amount not known to be less than the
/// width of its type (INT34-C's), or another kind is not checked here, nor is
/// anything inside a `sizeof` or a call's arguments.
///
/// A size computed as `n + 1` from an `int n` is converted to `size_t` only
/// after the addition, so the addition overflows at `INT_MAX` whatever the
/// width of `size_t`: testing the result against `size_t`, or against 64
/// bits, reads every `int` sum as safe on a target with a 64-bit `size_t`.
///
/// [`expr_type`]: crate::utility::cert_c::expr_type::expr_type
/// [`value_bounds`]: crate::utility::cert_c::absolute_value::value_bounds
/// [`bit_field_width`]: crate::utility::cert_c::expr_type::bit_field_width
#[allow(clippy::too_many_arguments)]
pub fn operations_stay_in_their_types(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    vra_var_ranges: Option<&VarRangeMap>,
    env: &crate::utility::cert_c::expr_type::TypeEnv,
    facts: IntFacts,
    checked: OperationsChecked,
    excused: &dyn Fn(&Node) -> bool,
) -> bool {
    operation_outside_its_type(
        node,
        source,
        macros,
        vra_var_ranges,
        env,
        facts,
        checked,
        excused,
    )
    .is_none()
}

/// The first operation [`operations_stay_in_their_types`] does not prove
/// stays in its type, outermost first; `None` when every one does.
#[allow(clippy::too_many_arguments)]
pub fn operation_outside_its_type<'t>(
    node: &Node<'t>,
    source: &str,
    macros: &MacroConstantMap,
    vra_var_ranges: Option<&VarRangeMap>,
    env: &crate::utility::cert_c::expr_type::TypeEnv,
    facts: IntFacts,
    checked: OperationsChecked,
    excused: &dyn Fn(&Node) -> bool,
) -> Option<Node<'t>> {
    let syntactic;
    let var_ranges = match vra_var_ranges {
        Some(ranges) => ranges,
        None => {
            syntactic = syntactic_ranges(node, source, macros);
            &syntactic
        }
    };
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "parenthesized_expression" | "unary_expression" => {
                stack.extend(n.named_children(&mut n.walk()));
                continue;
            }
            "cast_expression" => {
                stack.extend(n.child_by_field_name("value"));
                continue;
            }
            "binary_expression" => {}
            _ => continue,
        }
        stack.extend(n.child_by_field_name("left"));
        stack.extend(n.child_by_field_name("right"));
        if excused(&n) {
            continue;
        }
        if operation_in_its_type(&n, source, macros, var_ranges, env, facts, checked) == Some(false)
        {
            return Some(n);
        }
    }
    None
}

/// Whether the one operation `node` stays in the range of the type it is
/// performed in, as [`operations_stay_in_their_types`] reads each:
/// `Some(true)` proven, `Some(false)` not proven, and `None` when it is not
/// an operation of the kind `checked` names that is checked there (not a
/// `+`, `-`, `*` or `<<`, pointer arithmetic, a type not known, a shift by
/// an amount that may reach the width). So `Some(true)` for a signed
/// operation also proves its value fits any type at least as wide.
pub fn operation_stays_in_its_type(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    vra_var_ranges: Option<&VarRangeMap>,
    env: &crate::utility::cert_c::expr_type::TypeEnv,
    facts: IntFacts,
    checked: OperationsChecked,
) -> Option<bool> {
    let syntactic;
    let var_ranges = match vra_var_ranges {
        Some(ranges) => ranges,
        None => {
            syntactic = syntactic_ranges(node, source, macros);
            &syntactic
        }
    };
    operation_in_its_type(node, source, macros, var_ranges, env, facts, checked)
}

/// The variable ranges loop bounds and local stores give `node`, for a
/// caller with no VRA.
fn syntactic_ranges(node: &Node, source: &str, macros: &MacroConstantMap) -> VarRangeMap {
    let loop_ranges = extract_loop_var_ranges(node, source, macros);
    let mut ranges = loop_ranges.clone();
    resolve_identifiers_in_expr_with(node, source, macros, &loop_ranges, &mut ranges, None);
    ranges
}

/// [`operation_stays_in_its_type`] with the variable ranges resolved.
fn operation_in_its_type(
    n: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    env: &crate::utility::cert_c::expr_type::TypeEnv,
    facts: IntFacts,
    checked: OperationsChecked,
) -> Option<bool> {
    use crate::utility::cert_c::absolute_value::{value_bounds, IntegerValues};
    use crate::utility::cert_c::expr_type::{expr_type, CType};
    if n.kind() != "binary_expression" {
        return None;
    }
    let left = n.child_by_field_name("left")?;
    let right = n.child_by_field_name("right")?;
    let op = ast_utils::get_node_text(&n.child_by_field_name("operator")?, source);
    if !matches!(op, "+" | "-" | "*" | "<<") {
        return None;
    }
    // Pointer arithmetic, and arithmetic on a pointer difference
    // (`end - p + 1`), is bounded by the object the pointers point into.
    let involves_pointer = |operand: Node| {
        let mut stack = vec![operand];
        while let Some(m) = stack.pop() {
            if expr_type(&m, source, env)
                .is_some_and(|t| matches!(t, CType::Pointer(_) | CType::Array(_)))
            {
                return true;
            }
            if matches!(m.kind(), "binary_expression" | "parenthesized_expression") {
                stack.extend(m.named_children(&mut m.walk()));
            }
        }
        false
    };
    if involves_pointer(left) || involves_pointer(right) {
        return None;
    }
    let ty = expr_type(n, source, env)?;
    if !matches!(ty, CType::Int { .. } | CType::IntOfWidth { .. }) {
        return None;
    }
    let values = IntegerValues::of(&ty, facts)?;
    let applies = match (checked, values.signed) {
        (OperationsChecked::Signed, Some(true)) => true,
        (OperationsChecked::UnsignedNarrowerThan(bits), Some(false)) => values.width.min < bits,
        _ => false,
    };
    if !applies {
        return None;
    }
    let values_of = |m: &Node| IntegerValues::of(&expr_type(m, source, env)?, facts);
    let known = |m: &Node| known_bounds(m, source, macros, var_ranges, env);
    let bounds = |m: Node| value_bounds(&m, source, &values_of, &known);
    // A shift by an amount that may reach the width of its type is
    // undefined whatever it shifts: INT34-C's, not a range to bound.
    let shift = if op == "<<" {
        match bounds(right) {
            Some((lo, hi)) if lo >= 0 && hi < i128::from(values.width.min) => Some((lo, hi)),
            _ => return None,
        }
    } else {
        None
    };
    let Some((min, max)) = values.guaranteed_bounds() else {
        return Some(false);
    };
    // What const-eval or VRA gives the operation itself, when it is not
    // open; else its operands' bounds, combined.
    let own = try_evaluate_range_inner(n, source, macros, var_ranges, None, None)
        .filter(|r| !data_model::is_open_bottom(r.min) && !data_model::is_open_top(r.max))
        .map(|r| (i128::from(r.min), i128::from(r.max)));
    let range = own.or_else(|| {
        let (a, b) = bounds(left)?;
        let (c, d) = match shift {
            // `x << k` is `x * 2^k` while it stays in range.
            Some((r0, r1)) => (
                1i128.checked_shl(u32::try_from(r0).ok()?)?,
                1i128.checked_shl(u32::try_from(r1).ok()?)?,
            ),
            None => bounds(right)?,
        };
        match op {
            "+" => Some((a.checked_add(c)?, b.checked_add(d)?)),
            "-" => Some((a.checked_sub(d)?, b.checked_sub(c)?)),
            _ => {
                let products = [
                    a.checked_mul(c)?,
                    a.checked_mul(d)?,
                    b.checked_mul(c)?,
                    b.checked_mul(d)?,
                ];
                Some((*products.iter().min()?, *products.iter().max()?))
            }
        }
    });
    Some(range.is_some_and(|(lo, hi)| lo >= min && hi <= max))
}

/// What [`operation_outside_its_type`] knows of a node by other means than
/// its operands, for [`value_bounds`]: its range by const-eval or VRA, an
/// open end standing for its type's limit, and for a bit-field the values
/// its width holds ([`bit_field_width`]), both where both are known. A
/// plain `int` bit-field may be signed or unsigned (C11 6.7.2p5), so one of
/// width N is bounded by `[-2^(N-1), 2^N - 1]`.
///
/// [`value_bounds`]: crate::utility::cert_c::absolute_value::value_bounds
/// [`bit_field_width`]: crate::utility::cert_c::expr_type::bit_field_width
fn known_bounds(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    env: &crate::utility::cert_c::expr_type::TypeEnv,
) -> Option<(i128, i128)> {
    use crate::utility::cert_c::absolute_value::{OPEN_ABOVE, OPEN_BELOW};
    use crate::utility::cert_c::expr_type::{bit_field_width, Sign};
    let range = try_evaluate_range_inner(node, source, macros, var_ranges, None, None).map(|r| {
        (
            if data_model::is_open_bottom(r.min) {
                OPEN_BELOW
            } else {
                i128::from(r.min)
            },
            if data_model::is_open_top(r.max) {
                OPEN_ABOVE
            } else {
                i128::from(r.max)
            },
        )
    });
    let width = bit_field_width(node, source, env)
        .filter(|(_, width)| (1..=64).contains(width))
        .map(|(sign, width)| match sign {
            Sign::Unsigned => (0, (1i128 << width) - 1),
            _ => (-(1i128 << (width - 1)), (1i128 << width) - 1),
        });
    match (range, width) {
        (Some((a, b)), Some((c, d))) => Some((a.max(c), b.min(d))),
        (range, width) => range.or(width),
    }
}

/// Returns true only when the expression *definitely* overflows the signed
/// bound — i.e. its entire computed value range lies outside the representable
/// band (every value overflows), such as `INT_MAX + 1` → `[INT_MAX+1,
/// INT_MAX+1]` or `SHRT_MAX + 1` (width-sensitive).
///
/// This is deliberately stronger than `!expression_fits_in_signed_vra`: a range
/// that merely *straddles* the bound (e.g. a parameter VRA-defaulted to the full
/// type range `[INT_MIN, INT_MAX]`, whose `+1` is `[INT_MIN+1, INT_MAX+1]`) is a
/// *possible*, not definite, overflow and returns false. The INT32-C provenance
/// gate uses this so constant-MAX overflows still fire while operands with
/// unknown-but-practically-bounded ranges stay suppressed. Returns false
/// whenever the range cannot be computed.
pub fn expression_overflows_signed_vra(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    vra_var_ranges: Option<&VarRangeMap>,
) -> bool {
    expression_overflows_signed_vra_with(node, source, macros, bits, vra_var_ranges, None)
}

/// [`expression_overflows_signed_vra`], remembering constant values in `memo`
/// when given. The same answer.
pub fn expression_overflows_signed_vra_with(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    vra_var_ranges: Option<&VarRangeMap>,
    memo: Option<&ConstMemo>,
) -> bool {
    let range_of = |n: &Node, var_ranges: &VarRangeMap| {
        try_evaluate_range_inner(n, source, macros, var_ranges, None, memo)
    };
    if bits == 0 || bits > 64 {
        return false;
    }
    if let Some(var_ranges) = vra_var_ranges {
        // Left-shifting a definitely-negative value is undefined whatever the
        // result's magnitude, so no overflow-band check can prove it. Requiring
        // the whole left range to be negative keeps this as *definite* as the
        // band check below.
        if node.kind() == "binary_expression" && is_left_shift(node, source) {
            if let Some(left) = node.child_by_field_name("left") {
                if let Some(lr) = range_of(&left, var_ranges) {
                    if lr.max < 0 {
                        return true;
                    }
                }
            }
        }
        // A shift whose corner leaves `i64` has no range ([`ValueRange::shl`]),
        // and a 64-bit type's band cannot be formed in `i64`: a shift whose
        // least value, computed wide, is above `i64::MAX` overflows every
        // signed type up to 64 bits, whatever `bits` says.
        let i64_max = i128::from(i64::MAX);
        if left_shift_least_exceeds(node, source, |n| range_of(n, var_ranges), i64_max) {
            return true;
        }
        // The same for a negative left operand: a shift whose greatest value,
        // computed wide, is below `i64::MIN` (`x <<= 62` with `x` = -3).
        let i64_min = i128::from(i64::MIN);
        if left_shift_greatest_below(node, source, |n| range_of(n, var_ranges), i64_min) {
            return true;
        }
        if bits == 64 {
            return false;
        }
        if let Some(range) = arithmetic_range(node, source, macros, var_ranges, memo) {
            let signed_max = (1i64 << (bits - 1)) - 1;
            let signed_min = -(1i64 << (bits - 1));
            // Definite overflow: the whole range is above max or below min.
            return range.min > signed_max || range.max < signed_min;
        }
        // The range itself left `i64` (a type whose width the data model
        // leaves open), but the question is only whether the LOWER end is
        // already above the maximum.
        if let Some(low) = try_evaluate_lower_bound_with(node, source, macros, var_ranges, memo) {
            return low > (1i64 << (bits - 1)) - 1;
        }
    }
    false
}

/// Whether `node`, `a << k` or `a <<= k`, exceeds `limit` for every value
/// its operands' ranges allow: the left operand's least value is positive
/// and finite, and shifted by the least amount it already passes `limit`.
/// Computed in `i128`, where a shift of a positive `i64` by less than 64
/// cannot wrap: `long x = 3; x << 62` is `3 * 2^62` there, not the `i64`
/// that dropped its top bit, which [`ValueRange::shl`] refuses to form. An
/// open upper end has no bearing, since only the least value is read; an
/// amount that may be negative or reach 64 proves nothing.
fn left_shift_least_exceeds(
    node: &Node,
    source: &str,
    range_of: impl Fn(&Node) -> Option<ValueRange>,
    limit: i128,
) -> bool {
    let shifts = match node.kind() {
        "binary_expression" => is_left_shift(node, source),
        "assignment_expression" => node
            .child_by_field_name("operator")
            .is_some_and(|op| op.kind() == "<<="),
        _ => false,
    };
    if !shifts {
        return false;
    }
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return false;
    };
    let (Some(value), Some(amount)) = (range_of(&left), range_of(&right)) else {
        return false;
    };
    if value.min <= 0 || amount.min < 0 || amount.max > 63 {
        return false;
    }
    (i128::from(value.min) << amount.min) > limit
}

/// [`left_shift_least_exceeds`] with the operands' ranges read from
/// `var_ranges`: whether `a << k` or `a <<= k` surely exceeds `limit`, for
/// a caller whose range of the whole shift came back empty because a
/// corner left `i64`.
pub fn left_shift_surely_exceeds(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    limit: i128,
) -> bool {
    left_shift_least_exceeds(
        node,
        source,
        |n| try_evaluate_range_inner(n, source, macros, var_ranges, None, None),
        limit,
    )
}

/// Whether `node`, `a << k` or `a <<= k`, falls below `limit` for every
/// value its operands' ranges allow: the left operand is negative
/// throughout, and its greatest value shifted by the least amount is already
/// below `limit`. Computed in `i128`, where a shift of an `i64` by less than
/// 64 cannot wrap; the whole shift's range, which would leave `i64`, is not
/// formed. The negative counterpart of [`left_shift_least_exceeds`]. An
/// amount that may be negative or reach 64 proves nothing.
fn left_shift_greatest_below(
    node: &Node,
    source: &str,
    range_of: impl Fn(&Node) -> Option<ValueRange>,
    limit: i128,
) -> bool {
    let shifts = match node.kind() {
        "binary_expression" => is_left_shift(node, source),
        "assignment_expression" => node
            .child_by_field_name("operator")
            .is_some_and(|op| op.kind() == "<<="),
        _ => false,
    };
    if !shifts {
        return false;
    }
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return false;
    };
    let (Some(value), Some(amount)) = (range_of(&left), range_of(&right)) else {
        return false;
    };
    if value.max >= 0 || amount.min < 0 || amount.max > 63 {
        return false;
    }
    (i128::from(value.max) << amount.min) < limit
}

/// [`left_shift_greatest_below`] with the operands' ranges read from
/// `var_ranges`: whether `a << k` or `a <<= k` surely falls below `limit`
/// (`char c = -3; c << 62`), for a caller whose range of the whole shift
/// came back empty because a corner left `i64`.
pub fn negative_left_shift_surely_below(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    var_ranges: &VarRangeMap,
    limit: i128,
) -> bool {
    left_shift_greatest_below(
        node,
        source,
        |n| try_evaluate_range_inner(n, source, macros, var_ranges, None, None),
        limit,
    )
}

/// Unsigned analogue of [`expression_overflows_signed_vra`]: returns true only
/// when the expression *definitely* wraps an unsigned `bits`-wide type — its
/// entire computed range lies above the unsigned max (e.g. `UINT_MAX + 1`) or
/// entirely below zero (a definite underflow/wrap such as `0u - 1`). A range
/// that merely straddles a bound (an unknown-but-bounded operand) is a
/// *possible*, not definite, wrap and returns false, so bounded unsigned
/// counters stay suppressed. Returns false whenever the range cannot be
/// computed.
pub fn expression_overflows_unsigned_vra(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    vra_var_ranges: Option<&VarRangeMap>,
) -> bool {
    expression_overflows_unsigned_vra_with(node, source, macros, bits, vra_var_ranges, None)
}

/// [`expression_overflows_unsigned_vra`] through `memo` (see
/// [`ConstMemo`]). The same answer.
pub fn expression_overflows_unsigned_vra_with(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    vra_var_ranges: Option<&VarRangeMap>,
    memo: Option<&ConstMemo>,
) -> bool {
    if bits == 0 {
        return false;
    }
    if let Some(var_ranges) = vra_var_ranges {
        // A 64-bit shift whose least value is past the type's maximum wraps
        // (`unsigned long x = 7; x << 62`), though its range, which would
        // leave `i64`, is not formed ([`left_shift_least_exceeds`]).
        if bits <= 64 {
            let unsigned_max = (1i128 << bits) - 1;
            let range_of =
                |n: &Node| try_evaluate_range_inner(n, source, macros, var_ranges, None, memo);
            if left_shift_least_exceeds(node, source, range_of, unsigned_max) {
                return true;
            }
        }
        if let Some(range) = arithmetic_range(node, source, macros, var_ranges, memo) {
            // A range entirely below zero wraps whatever the width is: `0u - 1`
            // is as much a wrap in `size_t` as in `unsigned`. Answering this
            // half only for widths under 64 made a caller that correctly
            // reported a 64-bit operation's width lose the definite-underflow
            // channel entirely, which reads as "proven safe".
            if range.max < 0 {
                return true;
            }
            // The other half is only expressible below 63 bits: an `i64` range
            // can never sit entirely above `2^63 - 1`, and forming the bound
            // there would overflow the shift that computes it.
            if bits >= 63 {
                return false;
            }
            let unsigned_max = (1i64 << bits) - 1;
            return range.min > unsigned_max;
        }
        // The range itself left `i64` (an operand no width bounds, times a
        // large constant), but the question is only whether the LOWER end is
        // already above the maximum.
        if bits < 63 {
            if let Some(low) = try_evaluate_lower_bound_with(node, source, macros, var_ranges, memo)
            {
                return low > (1i64 << bits) - 1;
            }
        }
    }
    false
}

/// VRA-backed version of `expression_fits_in_unsigned`.
/// Tries CFG-based value-range analysis first, falls back to syntactic analysis.
pub fn expression_fits_in_unsigned_vra(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    vra_var_ranges: Option<&VarRangeMap>,
) -> bool {
    expression_fits_in_unsigned_vra_with(node, source, macros, bits, vra_var_ranges, None)
}

/// [`expression_fits_in_unsigned_vra`], remembering exact values and which
/// subtrees hold an identifier in `memo` (see [`ConstMemo`]), for a caller
/// that asks at every operator of an expression. The same answer.
pub fn expression_fits_in_unsigned_vra_with(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    vra_var_ranges: Option<&VarRangeMap>,
    memo: Option<&ConstMemo>,
) -> bool {
    // Try VRA-provided ranges first.
    // VRA is used only to PROVE SAFETY (suppress): if VRA says the result fits,
    // return true immediately. If VRA says overflow is possible, fall through to
    // syntactic analysis — VRA's loop widening can be over-conservative (e.g.
    // widening data to UINT_MAX after `data=2` in a bounded loop), and the
    // syntactic path has separate constant-propagation that handles those cases.
    if let Some(var_ranges) = vra_var_ranges {
        if let Some(range) = arithmetic_range(node, source, macros, var_ranges, memo) {
            if range.fits_in_unsigned(bits) {
                return true;
            }
        }
    }
    // Fallback to syntactic analysis
    expression_fits_in_unsigned_with(node, source, macros, bits, memo)
}

/// [`expression_fits_in_unsigned_vra_with`] for a caller that has already
/// built the syntactic fallback's variable ranges for `node`: what
/// [`expression_fits_in_unsigned_with`] builds from the node's loops and
/// [`resolve_identifiers_in_expr`]. Ranges for names `node` does not hold
/// are never read, so a caller may share one table across every
/// expression of a statement. The same answer.
pub fn expression_fits_in_unsigned_vra_given(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    bits: u32,
    vra_var_ranges: Option<&VarRangeMap>,
    syntactic_var_ranges: &VarRangeMap,
    memo: Option<&ConstMemo>,
) -> bool {
    if let Some(var_ranges) = vra_var_ranges {
        if let Some(range) = arithmetic_range(node, source, macros, var_ranges, memo) {
            if range.fits_in_unsigned(bits) {
                return true;
            }
        }
    }
    try_evaluate_range_inner(node, source, macros, syntactic_var_ranges, None, memo)
        .is_some_and(|range| range.fits_in_unsigned(bits))
}

/// Resolve identifiers in an expression by scanning local assignments.
pub fn resolve_identifiers_in_expr(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    var_ranges: &mut VarRangeMap,
) {
    resolve_identifiers_in_expr_with(node, source, macros, loop_ranges, var_ranges, None)
}

/// [`resolve_identifiers_in_expr`] through `memo`, which must be for the
/// tree `node` is in: the statements of a block that may write each name
/// are read once per block and name rather than at every use. The same
/// answer.
pub fn resolve_identifiers_in_expr_memo(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    var_ranges: &mut VarRangeMap,
    memo: Option<&ConstMemo>,
) {
    resolve_identifiers_in_expr_with(node, source, macros, loop_ranges, var_ranges, memo)
}

/// [`resolve_identifiers_in_expr`], skipping a subtree `memo` knows holds no
/// identifier. The same answer.
///
/// Every occurrence of a name in one expression sees the same statements
/// before it, so a name that did not resolve is not tried again, as one
/// that did is not: a parameter used thousands of times in one sum was
/// looked up at every use. An expression holding a block (a GNU statement
/// expression) has occurrences in different blocks, and there each is
/// still tried.
fn resolve_identifiers_in_expr_with(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    var_ranges: &mut VarRangeMap,
    memo: Option<&ConstMemo>,
) {
    let one_block = lang_parsing_substrate::query::find_first_descendant(*node, |n| {
        n.kind() == "compound_statement"
    })
    .is_none();
    let mut unresolved = HashSet::new();
    resolve_identifiers_in_expr_walk(
        node,
        source,
        macros,
        loop_ranges,
        var_ranges,
        memo,
        one_block.then_some(&mut unresolved),
    );
}

fn resolve_identifiers_in_expr_walk(
    node: &Node,
    source: &str,
    macros: &MacroConstantMap,
    loop_ranges: &VarRangeMap,
    var_ranges: &mut VarRangeMap,
    memo: Option<&ConstMemo>,
    mut unresolved: Option<&mut HashSet<String>>,
) {
    if memo.is_some_and(|m| !m.has_identifier(node)) {
        return;
    }
    #[cfg(test)]
    IDENTIFIER_WALK_NODES.with(|n| n.set(n.get() + 1));
    if node.kind() == "identifier" {
        let name = node.utf8_text(source.as_bytes()).unwrap_or("");
        if !name.is_empty()
            && !macros.contains_key(name)
            && !var_ranges.contains_key(name)
            && !unresolved.as_ref().is_some_and(|u| u.contains(name))
        {
            #[cfg(test)]
            LOCAL_RANGE_LOOKUPS.with(|n| n.set(n.get() + 1));
            match resolve_local_var_range_depth(
                name,
                node,
                source,
                macros,
                loop_ranges,
                None,
                0,
                memo,
            ) {
                Some(range) => {
                    var_ranges.insert(name.to_string(), range);
                }
                None => {
                    if let Some(u) = unresolved.as_mut() {
                        u.insert(name.to_string());
                    }
                }
            }
        }
    }
    for child in node.child_nodes() {
        resolve_identifiers_in_expr_walk(
            &child,
            source,
            macros,
            loop_ranges,
            var_ranges,
            memo,
            unresolved.as_deref_mut(),
        );
    }
}

#[cfg(test)]
thread_local! {
    /// How many local-variable range lookups
    /// [`resolve_identifiers_in_expr_with`] made on this thread.
    static LOCAL_RANGE_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many nodes [`try_evaluate_expr_with`] evaluated, rather than
    /// remembered, on this thread.
    static EXACT_EVALUATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many nodes [`try_evaluate_range_inner`] evaluated, rather than
    /// remembered, on this thread.
    static RANGE_EVALUATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many nodes [`try_evaluate_lower_bound_with`] bounded, rather than
    /// remembered, on this thread.
    static LOWER_BOUND_EVALUATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many local-variable ranges [`resolve_local_var_range_among`]
    /// resolved on this thread, each a scan of the blocks around a use.
    static LOCAL_RANGE_RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many nodes [`resolve_identifiers_in_expr_with`] walked on this
    /// thread looking for names to resolve.
    static IDENTIFIER_WALK_NODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many statements [`resolve_local_var_range_among`]'s backward
    /// scan read on this thread for an assignment.
    static SCANNED_STATEMENTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Statements the backward scan read on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_scanned_statements() -> usize {
    SCANNED_STATEMENTS.with(|n| n.replace(0))
}

/// Nodes walked for names to resolve on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_identifier_walk_nodes() -> usize {
    IDENTIFIER_WALK_NODES.with(|n| n.replace(0))
}

/// Local-variable range resolutions on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_local_range_resolutions() -> usize {
    LOCAL_RANGE_RESOLUTIONS.with(|n| n.replace(0))
}

/// Range evaluations on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_range_evaluations() -> usize {
    RANGE_EVALUATIONS.with(|n| n.replace(0))
}

/// Lower-bound evaluations on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_lower_bound_evaluations() -> usize {
    LOWER_BOUND_EVALUATIONS.with(|n| n.replace(0))
}

/// Local-variable range lookups and exact evaluations on this thread since
/// the last call.
#[cfg(test)]
pub(crate) fn take_evaluation_counts() -> (usize, usize) {
    (
        LOCAL_RANGE_LOOKUPS.with(|n| n.replace(0)),
        EXACT_EVALUATIONS.with(|n| n.replace(0)),
    )
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The operator text of an `assignment_expression` (`=`, `+=`, `<<=`, ...).
/// Exposed as the `operator` field by the grammar; the scan is the same
/// fallback `value_range::get_assignment_operator` keeps for older trees.
fn assignment_operator_text(node: &Node, source: &str) -> String {
    if let Some(op) = node.child_by_field_name("operator") {
        if let Ok(text) = op.utf8_text(source.as_bytes()) {
            return text.to_string();
        }
    }
    for child in node.child_nodes() {
        let kind = child.kind();
        if matches!(
            kind,
            "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "<<=" | ">>=" | "&=" | "|=" | "^="
        ) {
            return kind.to_string();
        }
    }
    "=".to_string()
}

/// True when `node` is a `<<` expression specifically (not `>>`).
fn is_left_shift(node: &Node, source: &str) -> bool {
    for child in node.child_nodes() {
        if child.kind() == "<<" {
            return true;
        }
        if let Ok(text) = child.utf8_text(source.as_bytes()) {
            if text == "<<" {
                return true;
            }
        }
    }
    false
}

fn is_shift_operator(node: &Node, source: &str) -> bool {
    for child in node.child_nodes() {
        if child.kind() == "<<" || child.kind() == ">>" {
            return true;
        }
        // Also check text content for operator nodes
        if let Ok(text) = child.utf8_text(source.as_bytes()) {
            if text == "<<" || text == ">>" {
                return true;
            }
        }
    }
    false
}

fn get_operator_text(node: &Node, source: &str) -> String {
    for child in node.child_nodes() {
        let kind = child.kind();
        if matches!(
            kind,
            "<" | "<="
                | ">"
                | ">="
                | "=="
                | "!="
                | "+"
                | "-"
                | "*"
                | "/"
                | "<<"
                | ">>"
                | "&&"
                | "||"
        ) {
            return child.utf8_text(source.as_bytes()).unwrap_or("").to_string();
        }
    }
    String::new()
}

/// A macro's replacement list under its outer parentheses and its casts to
/// a type named by words: `'\0'` in `((char)'\0')`, `0` in `(unsigned
/// char)0`. A comment in it is dropped.
pub fn strip_replacement_parens_and_casts(body: &str) -> String {
    let mut text = body.to_string();
    if let Some(at) = text.find("//") {
        text.truncate(at);
    }
    while let (Some(open), Some(close)) = (text.find("/*"), text.find("*/")) {
        if close < open {
            break;
        }
        text.replace_range(open..close + 2, " ");
    }
    let mut text = text.trim();
    while let Some(inner) = text.strip_prefix('(') {
        let mut depth = 1usize;
        let Some(close) = inner.char_indices().find_map(|(at, c)| {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            (depth == 0).then_some(at)
        }) else {
            break;
        };
        let (within, rest) = (inner[..close].trim(), inner[close + 1..].trim());
        if rest.is_empty() {
            text = within;
        } else if is_type_words(within) {
            text = rest;
        } else {
            break;
        }
    }
    text.to_string()
}

/// Whether `text` names a type by words alone, as a cast does: `char`,
/// `unsigned char`, `uint8_t`.
fn is_type_words(text: &str) -> bool {
    !text.is_empty()
        && text
            .split_whitespace()
            .all(|word| is_c_identifier(word) && !word.starts_with(|c: char| c.is_ascii_digit()))
}

/// The value of a character constant with any encoding prefix (`'\0'`,
/// `L'x'`, `u8'a'`).
pub fn char_literal_value(text: &str) -> Option<i64> {
    let text = text.strip_prefix("u8").unwrap_or(text);
    parse_char_literal(text).map(i64::from)
}

/// The replacement lists of the object-like macros `source` defines, every
/// `#if` arm's included, as written; a function-like definition of the name
/// is `None`. What no build compiles does not count, and what a build may
/// replace is not known:
/// - a definition in an `#if 0` group (up to its `#elif`, `#else` or
///   `#endif`) is left out;
/// - an `#undef` outside every conditional group retires the definitions
///   before it, so `#define N 'x'` / `#undef N` / `#define N '\0'` is only
///   `'\0'`;
/// - an `#undef` inside one adds `None`, since the definitions before it
///   hold in the builds that skip it and those after it in the rest.
pub fn raw_object_macro_bodies(source: &str) -> HashMap<String, Vec<Option<String>>> {
    let events = ObjectMacroEvents::of(source);
    events
        .events
        .keys()
        .filter_map(|name| Some((name.clone(), events.bodies_before(name, usize::MAX)?)))
        .collect()
}

/// One `#define` or `#undef` of an object-like macro name, at a byte offset
/// of the file, inside some conditional group or outside every one.
#[derive(Debug, Clone)]
struct MacroEvent {
    at: usize,
    conditional: bool,
    /// The replacement list a `#define` gives (`None` for a function-like
    /// one), or `None` here for an `#undef`.
    define: Option<Option<String>>,
}

/// The `#define`s and `#undef`s of each name of one file, in order, read as
/// [`raw_object_macro_bodies`] reads them, so the definitions in force at
/// any point of the file can be told apart from those after it.
#[derive(Debug, Default, Clone)]
pub struct ObjectMacroEvents {
    events: HashMap<String, Vec<MacroEvent>>,
}

impl ObjectMacroEvents {
    /// The events of `source`'s own lines.
    pub fn of(source: &str) -> Self {
        let mut events: HashMap<String, Vec<MacroEvent>> = HashMap::new();
        // One entry per open conditional group: whether the arm being read
        // is one no build compiles (`#if 0`).
        let mut groups: Vec<bool> = Vec::new();
        let mut offset = 0;
        for raw in source.split_inclusive('\n') {
            let at = offset;
            offset += raw.len();
            let line = raw.strip_suffix('\n').unwrap_or(raw);
            let line = line.strip_suffix('\r').unwrap_or(line);
            let Some(directive) = line.trim_start().strip_prefix('#') else {
                continue;
            };
            let directive = directive.trim_start();
            let keyword_end = directive
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(directive.len());
            let (keyword, rest) = directive.split_at(keyword_end);
            match keyword {
                "if" => groups.push(is_literal_zero_condition(rest)),
                "ifdef" | "ifndef" => groups.push(false),
                "elif" | "elifdef" | "elifndef" | "else" => {
                    if let Some(dead) = groups.last_mut() {
                        *dead = false;
                    }
                }
                "endif" => {
                    groups.pop();
                }
                _ if groups.iter().any(|&dead| dead) => {}
                "undef" => {
                    let name: String = rest
                        .trim_start()
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if name.is_empty() {
                        continue;
                    }
                    events.entry(name).or_default().push(MacroEvent {
                        at,
                        conditional: !groups.is_empty(),
                        define: None,
                    });
                }
                "define" => {
                    let Some(captures) =
                        crate::utility::cert_c::ast_utils::define_line_re().captures(line)
                    else {
                        continue;
                    };
                    let (Some(name), Some(rest)) = (captures.get(1), captures.get(2)) else {
                        continue;
                    };
                    let rest = rest.as_str();
                    let body = (!rest.starts_with('(')).then(|| rest.trim().to_string());
                    events
                        .entry(name.as_str().to_string())
                        .or_default()
                        .push(MacroEvent {
                            at,
                            conditional: !groups.is_empty(),
                            define: Some(body),
                        });
                }
                _ => {}
            }
        }
        Self { events }
    }

    /// The replacement lists `name` may have at the byte offset `at`, by
    /// the directives before it, read as [`raw_object_macro_bodies`] reads
    /// them all: `None` when none before it defines the name, or an
    /// `#undef` outside every conditional group retired them.
    pub fn bodies_before(&self, name: &str, at: usize) -> Option<Vec<Option<String>>> {
        let mut bodies: Option<Vec<Option<String>>> = None;
        for event in self.events.get(name)?.iter().take_while(|e| e.at < at) {
            match &event.define {
                None if !event.conditional => bodies = None,
                None => {
                    let list = bodies.get_or_insert_with(Vec::new);
                    if !list.contains(&None) {
                        list.push(None);
                    }
                }
                Some(body) => {
                    let list = bodies.get_or_insert_with(Vec::new);
                    if !list.contains(body) {
                        list.push(body.clone());
                    }
                }
            }
        }
        bodies
    }
}

/// Whether an `#if` condition is the literal `0`, under parentheses and
/// with any comment after it: the group no build compiles.
fn is_literal_zero_condition(condition: &str) -> bool {
    let condition = condition
        .split("//")
        .next()
        .unwrap_or("")
        .split("/*")
        .next()
        .unwrap_or("");
    condition
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim()
        == "0"
}

/// One definition of an object-like macro, as
/// [`collect_char_macro_constants`] reads it: under its parentheses and
/// casts, a character constant or an integer literal with its value, a name
/// it stands for (`#define EOS_ALIAS EOS`), or anything else.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum CharMacroBody {
    /// A character constant or an integer literal, with its value.
    Value(i64),
    /// Another name, which a definition elsewhere may give a value.
    Alias(String),
    /// Anything else: an expression, a call, a function-like definition.
    Other,
}

/// What the project's files define one name as
/// ([`collect_char_macro_constants`], [`merge_char_macro_constants`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CharMacro {
    /// Every definition the files that define the name give it, each `#if`
    /// arm's included, the same in every such file.
    Defined(Vec<CharMacroBody>),
    /// Two files define the name differently (an unrelated program in the
    /// tree reusing `EOS`): which one a file sees is not known.
    Conflict,
}

/// The object-like macros `source` defines as a character constant or an
/// integer literal, under parentheses and casts (`#define EOS '\0'`,
/// `#define NUL ((char)0)`), or as another name, with every definition the
/// file gives each, `#if` arms included, in order and once each. A name no
/// definition gives a value or another name is left out. Aliases are kept as
/// names, not settled here: the name an alias stands for may be defined in
/// another file. A project table: the constants [`collect_macro_constants`]
/// reads leave out character constants and casts.
pub fn collect_char_macro_constants(source: &str) -> HashMap<String, CharMacro> {
    raw_object_macro_bodies(source)
        .into_iter()
        .filter_map(|(name, definitions)| {
            let mut bodies: Vec<CharMacroBody> = definitions
                .into_iter()
                .map(|body| {
                    let Some(body) = body else {
                        return CharMacroBody::Other;
                    };
                    let text = strip_replacement_parens_and_casts(&body);
                    match char_literal_value(&text).or_else(|| parse_integer_literal(&text)) {
                        Some(value) => CharMacroBody::Value(value),
                        None if is_c_identifier(&text) && text != name => {
                            CharMacroBody::Alias(text)
                        }
                        None => CharMacroBody::Other,
                    }
                })
                .collect();
            bodies.sort();
            bodies.dedup();
            bodies
                .iter()
                .any(|body| *body != CharMacroBody::Other)
                .then_some((name, CharMacro::Defined(bodies)))
        })
        .collect()
}

/// [`collect_char_macro_constants`] for the file at `root`, with the
/// enumerators it gives a character constant or an integer literal
/// (`enum { END = 'q' };`), which a header's constants do not hold either.
pub fn collect_char_constants(root: &Node, source: &str) -> HashMap<String, CharMacro> {
    let mut found = collect_char_macro_constants(source);
    let mut enumerators: HashMap<String, CharMacro> = HashMap::new();
    for enumerator in lang_parsing_substrate::query::find_descendants_of_kind(*root, "enumerator") {
        let (Some(name), Some(value)) = (
            enumerator.child_by_field_name("name"),
            enumerator.child_by_field_name("value"),
        ) else {
            continue;
        };
        let text =
            strip_replacement_parens_and_casts(value.utf8_text(source.as_bytes()).unwrap_or(""));
        let Some(value) = char_literal_value(&text).or_else(|| parse_integer_literal(&text)) else {
            continue;
        };
        merge_char_macro_constants(
            &mut enumerators,
            HashMap::from([(
                name.utf8_text(source.as_bytes()).unwrap_or("").to_string(),
                CharMacro::Defined(vec![CharMacroBody::Value(value)]),
            )]),
        );
    }
    merge_char_macro_constants(&mut found, enumerators);
    found
}

/// Fold one file's [`collect_char_macro_constants`] into the project's: a
/// name two files define differently is a [`CharMacro::Conflict`].
pub fn merge_char_macro_constants(
    into: &mut HashMap<String, CharMacro>,
    from: HashMap<String, CharMacro>,
) {
    for (name, value) in from {
        into.entry(name)
            .and_modify(|known| {
                if *known != value {
                    *known = CharMacro::Conflict;
                }
            })
            .or_insert(value);
    }
}

/// Parse a C char literal like `' '`, `'a'`, `'\n'`, `'\0'`, `'\x41'` into its integer value.
fn parse_char_literal(text: &str) -> Option<u8> {
    // Expect surrounding single quotes, possibly with L/u/U prefix
    let inner = text.strip_prefix('\'').or_else(|| {
        text.strip_prefix("L'")
            .or_else(|| text.strip_prefix("u'"))
            .or_else(|| text.strip_prefix("U'"))
    })?;
    let inner = inner.strip_suffix('\'')?;

    if let Some(escaped) = inner.strip_prefix('\\') {
        match escaped.as_bytes().first()? {
            b'n' => Some(b'\n'),
            b't' => Some(b'\t'),
            b'r' => Some(b'\r'),
            b'0' if escaped.len() == 1 => Some(0),
            b'\\' => Some(b'\\'),
            b'\'' => Some(b'\''),
            b'"' => Some(b'"'),
            b'a' => Some(7),
            b'b' => Some(8),
            b'f' => Some(12),
            b'v' => Some(11),
            b'x' => u8::from_str_radix(&escaped[1..], 16).ok(),
            d if d.is_ascii_digit() => u8::from_str_radix(escaped, 8).ok(),
            _ => None,
        }
    } else {
        let ch = inner.chars().next()?;
        if ch.is_ascii() {
            Some(ch as u8)
        } else {
            None
        }
    }
}

/// The value of an integer constant written as one token: a `number_literal`
/// that is an integer (decimal, `0x`, `0b` or octal, any suffix) or a
/// `char_literal`. A floating literal is `None`.
pub fn integer_literal_value(node: &Node, source: &str) -> Option<i64> {
    let text = node.utf8_text(source.as_bytes()).ok()?.trim();
    match node.kind() {
        "number_literal" => parse_integer_literal(text),
        "char_literal" => parse_char_literal(text).map(i64::from),
        _ => None,
    }
}

/// The value of an integer constant expression built from integer literals
/// and character constants alone (`010`, `0x8`, `0x8 / 4u`, `'a'`), read as
/// C reads them: octal, hexadecimal and binary prefixes and any suffix.
/// `None` for one holding a name, a call, a cast or a floating literal, whose
/// value depends on more than its text.
pub fn literal_constant_value(node: &Node, source: &str) -> Option<i64> {
    if !is_integer_constant_expression(node, source) {
        return None;
    }
    try_evaluate_expr(node, source, &MacroConstantMap::new())
}

/// Whether `node` is built from integer literals and character constants
/// alone, through operators and parentheses: no name, call, member, cast or
/// floating literal, any of which may hold a value that is not an integer.
fn is_integer_constant_expression(node: &Node, source: &str) -> bool {
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "number_literal" | "char_literal" => {
                if integer_literal_value(&n, source).is_none() {
                    return false;
                }
            }
            "parenthesized_expression"
            | "unary_expression"
            | "binary_expression"
            | "conditional_expression" => {
                let mut cursor = n.walk();
                stack.extend(n.named_children(&mut cursor));
            }
            _ => return false,
        }
    }
    true
}

/// The value of a C integer literal's text: decimal, `0x`, `0b` or octal,
/// with any `u`/`l` suffix, and an optional leading `-`.
pub(crate) fn parse_integer_literal(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    // Handle negative literals
    if let Some(rest) = text.strip_prefix('-') {
        let val = parse_unsigned_literal(rest.trim())?;
        return val.checked_neg();
    }
    parse_unsigned_literal(text)
}

fn parse_unsigned_literal(text: &str) -> Option<i64> {
    let text = strip_integer_suffix(text);
    if text.starts_with("0x") || text.starts_with("0X") {
        i64::from_str_radix(&text[2..], 16).ok()
    } else if text.starts_with("0b") || text.starts_with("0B") {
        i64::from_str_radix(&text[2..], 2).ok()
    } else if text.starts_with('0') && text.len() > 1 && text.chars().all(|c| c.is_ascii_digit()) {
        i64::from_str_radix(&text[1..], 8).ok()
    } else {
        text.parse::<i64>().ok()
    }
}

fn strip_integer_suffix(text: &str) -> &str {
    // Strip trailing: ULL, ull, UL, ul, LL, ll, U, u, L, l
    let suffixes = [
        "ULL", "ull", "Ull", "uLL", "UL", "ul", "Ul", "uL", "LL", "ll", "U", "u", "L", "l",
    ];
    for suffix in &suffixes {
        if let Some(stripped) = text.strip_suffix(suffix) {
            return stripped;
        }
    }
    text
}

fn is_c_identifier(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
        && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

fn parens_balanced(text: &str) -> bool {
    let mut depth = 0i32;
    for ch in text.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utility::cert_c::data_model::FactSource;

    /// The value of the last identifier `name` in `code`, folded with no
    /// macros: only an `#if` arm's constant gives it one.
    fn arm_value_of_last(code: &str, name: &str) -> Option<i64> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let ident =
            lang_parsing_substrate::query::find_descendants_of_kind(tree.root_node(), "identifier")
                .into_iter()
                .filter(|n| ast_utils::get_node_text(n, code) == name)
                .max_by_key(|n| n.start_byte())
                .unwrap();
        try_evaluate_expr(&ident, code, &MacroConstantMap::new())
    }

    /// The bound of the last field expression spelled `text` in `code`.
    fn field_bound_of_last(code: &str, text: &str) -> Option<ValueRange> {
        forget_arm_constants();
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let field = lang_parsing_substrate::query::find_descendants_of_kind(
            tree.root_node(),
            "field_expression",
        )
        .into_iter()
        .filter(|n| ast_utils::get_node_text(n, code) == text)
        .max_by_key(|n| n.start_byte())
        .unwrap();
        bound_from_field_type(&field, code)
    }

    /// A member is bounded by the type its own structure declares it with:
    /// another structure's narrow member of the same name, and a member
    /// whose name contains it, give no bound.
    #[test]
    fn a_member_is_bounded_by_its_own_structures_declaration() {
        let code = "struct wide { int len; };\nstruct narrow { uint8_t len; uint8_t header_len;\n\
                    int16_t delta; uint16_t port : 9; uint8_t *ptr; };\n\
                    int f(struct wide *w, struct narrow *n) { return w->len + n->len\n\
                    + n->delta + n->port + (*n).len; }\n";
        assert_eq!(field_bound_of_last(code, "w->len"), None);
        assert_eq!(
            field_bound_of_last(code, "n->len"),
            Some(ValueRange::new(0, 255))
        );
        assert_eq!(
            field_bound_of_last(code, "n->delta"),
            Some(ValueRange::new(-32768, 32767))
        );
        assert_eq!(
            field_bound_of_last(code, "n->port"),
            Some(ValueRange::new(0, 65535))
        );
        assert_eq!(
            field_bound_of_last(code, "(*n).len"),
            Some(ValueRange::new(0, 255))
        );
        let decoy = "struct s { int len; uint8_t header_len; };\n\
                     int f(struct s *p) { return p->len; }\n";
        assert_eq!(field_bound_of_last(decoy, "p->len"), None);
        let pointer = "struct s { uint8_t *len; };\nint f(struct s *p) { return p->len; }\n";
        assert_eq!(field_bound_of_last(pointer, "p->len"), None);
    }

    /// A member is bounded through a typedef'd pointer and a nested member,
    /// and not when the object or its structure is not in this file.
    #[test]
    fn a_member_is_bounded_through_typedefs_and_nesting_only_when_resolved() {
        let code = "struct in { uint8_t len; };\ntypedef struct out { struct in inner; } *OutP;\n\
                    int f(OutP p, struct hdr *h) { return p->inner.len + h->len + g()->len; }\n";
        assert_eq!(
            field_bound_of_last(code, "p->inner.len"),
            Some(ValueRange::new(0, 255))
        );
        assert_eq!(field_bound_of_last(code, "h->len"), None);
        assert_eq!(field_bound_of_last(code, "g()->len"), None);
    }

    /// Every declaration a configuration reads must agree: an arm that is
    /// never taken does not bound the member, nor widen it.
    #[test]
    fn a_members_arms_must_agree_and_a_dead_arm_is_not_read() {
        let dead_narrow = "struct s {\n#if 0\n  uint8_t len;\n#else\n  int len;\n#endif\n};\n\
                           int f(struct s *p) { return p->len; }\n";
        assert_eq!(field_bound_of_last(dead_narrow, "p->len"), None);
        let dead_wide = "struct s {\n#if 0\n  int len;\n#else\n  uint8_t len;\n#endif\n};\n\
                         int f(struct s *p) { return p->len; }\n";
        assert_eq!(
            field_bound_of_last(dead_wide, "p->len"),
            Some(ValueRange::new(0, 255))
        );
        let disagree = "struct s {\n#ifdef SMALL\n  uint8_t len;\n#else\n  int len;\n#endif\n};\n\
                        int f(struct s *p) { return p->len; }\n";
        assert_eq!(field_bound_of_last(disagree, "p->len"), None);
        let agree = "struct s {\n#ifdef SMALL\n  uint8_t len;\n#else\n  uint8_t len;\n#endif\n};\n\
                     int f(struct s *p) { return p->len; }\n";
        assert_eq!(
            field_bound_of_last(agree, "p->len"),
            Some(ValueRange::new(0, 255))
        );
    }

    /// Another text of the same length in the same buffer reads its own
    /// member declarations, not the bound remembered for the first text.
    #[test]
    fn field_bounds_answer_for_the_text_and_not_the_buffer() {
        let mut code =
            String::from("struct s { uint8_t len; };\nint f(struct s *p) { return p->len; }\n");
        let buffer = code.as_ptr();
        let bound_in = |code: &str| {
            let mut parser = tree_sitter::Parser::new();
            parser.set_language(&crate::parser::c_language()).unwrap();
            let tree = parser.parse(code, None).unwrap();
            let field = lang_parsing_substrate::query::find_descendants_of_kind(
                tree.root_node(),
                "field_expression",
            )[0];
            bound_from_field_type(&field, code)
        };
        forget_arm_constants();
        assert_eq!(bound_in(&code), Some(ValueRange::new(0, 255)));
        let at = code.find("uint8_t").unwrap();
        code.replace_range(at..at + 7, "int16_t");
        assert_eq!(code.as_ptr(), buffer);
        assert_eq!(bound_in(&code), Some(ValueRange::new(-32768, 32767)));
    }

    /// Another text of the same length in the same buffer, as a freed
    /// buffer reused on one thread gives, reads its own arm constants and
    /// not the names the first text's arms declare.
    #[test]
    fn arm_constants_answer_for_the_text_and_not_the_buffer() {
        forget_arm_constants();
        let mut code = String::from(
            "#ifdef WIDE\nstatic const int k = 3;\nint f(void) { return k; }\n#endif\n",
        );
        let buffer = code.as_ptr();
        assert_eq!(arm_value_of_last(&code, "k"), Some(3));
        // The same length at the same address, naming another constant.
        for _ in 0..2 {
            let at = code.find('k').unwrap();
            code.replace_range(at..at + 1, "j");
        }
        assert_eq!(code.as_ptr(), buffer);
        assert_eq!(arm_value_of_last(&code, "j"), Some(3));
    }

    /// Each identifier of `code`'s function `f` resolved by the backward
    /// scan, once through no memo and once through one memo shared by every
    /// occurrence, read in source order and then backward, so the memo's
    /// sites are both filled and reused. Returns the pairs of answers.
    #[allow(clippy::type_complexity)]
    fn local_ranges_with_and_without_memo(
        code: &str,
    ) -> Vec<(String, usize, Option<ValueRange>, Option<ValueRange>)> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let macros = MacroConstantMap::new();
        let mut idents =
            lang_parsing_substrate::query::find_descendants_of_kind(tree.root_node(), "identifier");
        idents.retain(|n| ast_utils::ancestors(n).any(|a| a.kind() == "compound_statement"));
        let memo = ConstMemo::default();
        let mut out = Vec::new();
        for pass in [false, true] {
            let order: Vec<&Node> = if pass {
                idents.iter().rev().collect()
            } else {
                idents.iter().collect()
            };
            for ident in order {
                let name = ast_utils::get_node_text(ident, code).to_string();
                let loops = extract_loop_var_ranges(ident, code, &macros);
                let plain = resolve_local_var_range_depth(
                    &name, ident, code, &macros, &loops, None, 0, None,
                );
                let memoized = resolve_local_var_range_depth(
                    &name,
                    ident,
                    code,
                    &macros,
                    &loops,
                    None,
                    0,
                    Some(&memo),
                );
                out.push((name, ident.start_byte(), plain, memoized));
            }
        }
        out
    }

    /// The memo passes over a statement only where the scan would have
    /// read it to no effect, on every shape a value reaches a use by or is
    /// lost by: declarations with and without a value, plain and compound
    /// assignments, writes in an `if`, a loop body, a `for` header, a
    /// `switch` and a `do`, a shadowing block, `&x` handed to a call, a
    /// store through a pointer, a label a `goto` comes back to, and uses
    /// inside the statement that writes.
    #[test]
    fn memoized_local_ranges_are_the_scan_s_on_every_shape() {
        let code = "void sink(int);\n\
            int scanf(const char *, ...);\n\
            int f(int p, int q) {\n\
              int a = 3, b, c = 7;\n\
              int *ptr = &c;\n\
              b = 4;\n\
              sink(a + b + c);\n\
              for (int i = 0; i < 4; i++) { a = 5; sink(a + i); }\n\
              sink(a + b + c);\n\
              if (p) { b = 9; } else { scanf(\"%d\", &q); }\n\
              sink(b + q);\n\
              int e = 5;\n\
              scanf(\"%d\", &e);\n\
              sink(e);\n\
              int h = 2;\n\
              if (p) { scanf(\"%d\", &h); }\n\
              sink(h);\n\
              if (q) { b = 10; }\n\
              sink(b);\n\
              while (p--) { int a = 1; a = 2; sink(a); }\n\
              sink(a);\n\
              switch (p) { case 1: b = 2; break; default: b = 3; }\n\
              sink(b);\n\
              do { c = 11; } while (0);\n\
              sink(c);\n\
              *ptr = p;\n\
              sink(c);\n\
              for (b = 0; b < 3; b++) sink(b);\n\
              sink(b + a);\n\
              { int d = 8; sink(d); d = q; sink(d); }\n\
              a = q; sink(a);\n\
              a = 6; sink(a);\n\
              a += 1; sink(a);\n\
              b = a = 12; sink(b + a);\n\
              c = 13;\n\
            lbl:\n\
              sink(c);\n\
              c = q;\n\
              if (q) goto lbl;\n\
              return a + b + c;\n\
            }\n";
        let pairs = local_ranges_with_and_without_memo(code);
        for (name, at, plain, memoized) in &pairs {
            assert_eq!(plain, memoized, "`{name}` at byte {at}");
        }
        // Not vacuous: values reach some uses and are lost before others.
        let resolved = pairs.iter().filter(|p| p.2.is_some()).count();
        assert!(resolved >= 20, "{resolved} resolved");
        assert!(pairs.len() - resolved >= 20);
    }

    /// N loops in a row, each reading a parameter: `s += a[i] + k;`.
    fn loops_reading_a_parameter(n: usize) -> String {
        let mut code = String::from("int f(int *a, int k) {\n  int i, s = 0;\n");
        for _ in 0..n {
            code.push_str("  for (i = 0; i < 10; i++) { s += a[i] + k; }\n");
        }
        code.push_str("  return s;\n}\n");
        code
    }

    /// The backward scan through a memo reads each statement of a block
    /// once per name, so a function of N loops that each read a parameter
    /// costs reads linear in N, where without one every use reads every
    /// loop before it again. The answers are the same as without it.
    #[test]
    fn memoized_scan_reads_each_statement_once_per_name() {
        let reads = |n: usize, memoized: bool| {
            let code = loops_reading_a_parameter(n);
            let mut parser = tree_sitter::Parser::new();
            parser.set_language(&crate::parser::c_language()).unwrap();
            let tree = parser.parse(&code, None).unwrap();
            let macros = MacroConstantMap::new();
            let memo = ConstMemo::default();
            take_scanned_statements();
            for rhs in lang_parsing_substrate::query::find_descendants_of_kind(
                tree.root_node(),
                "assignment_expression",
            )
            .iter()
            .filter_map(|a| a.child_by_field_name("right"))
            {
                let loops = extract_loop_var_ranges(&rhs, &code, &macros);
                let mut ranges = loops.clone();
                resolve_identifiers_in_expr_memo(
                    &rhs,
                    &code,
                    &macros,
                    &loops,
                    &mut ranges,
                    memoized.then_some(&memo),
                );
            }
            take_scanned_statements()
        };
        let (small, large) = (reads(100, true), reads(200, true));
        assert!(large <= 2 * small + 16, "{small} -> {large}");
        // Without the memo the same scans grow with the square.
        let (small, large) = (reads(100, false), reads(200, false));
        assert!(large > 3 * small, "{small} -> {large}");
        let pairs = local_ranges_with_and_without_memo(&loops_reading_a_parameter(12));
        assert!(pairs
            .iter()
            .all(|(_, _, plain, memoized)| plain == memoized));
    }

    fn written_names(code: &str) -> std::collections::HashSet<String> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        file_scope_written_names(&tree.root_node(), code)
    }

    #[test]
    fn written_names_holds_every_file_scope_write_and_no_local_one() {
        let w = written_names(
            "int a, b, c, d, e, f;\n\
             void g(int f) { int e; a = 1; ++b; int *p = &c; e = 2; f = 3; }\n\
             void h(void) { extern int d; d = 4; }\n",
        );
        for name in ["a", "b", "c", "d"] {
            assert!(w.contains(name), "{name} is written at file scope");
        }
        // A local and a parameter of the same spelling are other objects.
        assert!(!w.contains("e"));
        assert!(!w.contains("f"));
    }

    #[test]
    fn written_names_counts_macro_bodies_and_function_macro_arguments() {
        let w = written_names(
            "int a, b, c;\n\
             #define BUMP() (a++)\n\
             #define SET(v) ((v) = 1)\n\
             void g(void) { SET(b); (void)c; }\n",
        );
        assert!(w.contains("a"), "named in a #define body");
        assert!(w.contains("b"), "an argument of a function-like macro");
        assert!(!w.contains("c"), "only read");
    }

    fn never_written(code: &str, name: &str) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        file_static_never_written(&tree.root_node(), code, name)
    }

    #[test]
    fn a_static_written_where_the_parse_cannot_see_is_written() {
        assert!(never_written(
            "static int d = 0;\nint f(void) { int d = 1; d = 2; return d; }\n",
            "d"
        ));
        assert!(!never_written(
            "static int v = 0;\n#define SET() (v = 1)\nvoid on(void) { SET(); }\n",
            "v"
        ));
        assert!(!never_written(
            "static int d = 0;\nvoid on(void) { extern int d; d = 1; }\n",
            "d"
        ));
        assert!(!never_written(
            "static int d = 0;\n#define INC(x) ((x)++)\nvoid on(void) { INC(d); }\n",
            "d"
        ));
    }

    #[test]
    fn shr_range_is_monotone_and_refuses_unsound_operands() {
        let ten_to_twenty = ValueRange::new(10, 20);
        assert_eq!(
            ten_to_twenty.shr(&ValueRange::exact(1)),
            Some(ValueRange::new(5, 10))
        );
        // Rising with the value, falling with the amount.
        assert_eq!(
            ValueRange::new(0, 7680).shr(&ValueRange::new(9, 9)),
            Some(ValueRange::new(0, 15))
        );
        assert_eq!(
            ValueRange::new(64, 256).shr(&ValueRange::new(1, 3)),
            Some(ValueRange::new(8, 128))
        );
        // A negative value makes `>>` implementation-defined, a negative or
        // over-wide amount makes it undefined: no bound in either case.
        assert_eq!(ValueRange::new(-1, 8).shr(&ValueRange::exact(1)), None);
        assert_eq!(ten_to_twenty.shr(&ValueRange::new(-1, 2)), None);
        assert_eq!(ten_to_twenty.shr(&ValueRange::new(0, 64)), None);
    }

    #[test]
    fn a_macro_invocation_is_bounded_by_what_it_expands_to() {
        let source = "\
#define MASK(n) ((1ul << (n)) - 1ul)
#define LINEBITS(s) (((s) & MASK(3)) + 4)
int f(unsigned long s) { return LINEBITS(s); }
";
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let fmacros = macro_expand::collect_function_macros(&root, source);
        let macros = collect_macro_constants(&root, source, crate::settings::IntFacts::LP64);
        let var_ranges = VarRangeMap::new();

        let call = lang_parsing_substrate::query::find_descendants_of_kind(root, "call_expression")
            .into_iter()
            .find(|n| ast_utils::get_node_text(n, source).starts_with("LINEBITS"))
            .expect("LINEBITS invocation");

        // Opaque without the table, and `(s & 7) + 4` with it.
        assert_eq!(
            try_evaluate_range(&call, source, &macros, &var_ranges),
            None
        );
        assert_eq!(
            try_evaluate_range_expanding(&call, source, &macros, &var_ranges, &fmacros),
            Some(ValueRange::new(4, 11))
        );
    }

    #[test]
    fn test_parse_integer_literal() {
        assert_eq!(parse_integer_literal("42"), Some(42));
        assert_eq!(parse_integer_literal("0xFF"), Some(255));
        assert_eq!(parse_integer_literal("0x1F"), Some(31));
        assert_eq!(parse_integer_literal("010"), Some(8));
        assert_eq!(parse_integer_literal("0"), Some(0));
        assert_eq!(parse_integer_literal("-1"), Some(-1));
        assert_eq!(parse_integer_literal("50UL"), Some(50));
        assert_eq!(parse_integer_literal("1000LL"), Some(1000));
    }

    #[test]
    fn test_try_evaluate_text_simple() {
        let macros = MacroConstantMap::new();
        assert_eq!(try_evaluate_text("42", &macros), Some(42));
        assert_eq!(try_evaluate_text("(42)", &macros), Some(42));
        assert_eq!(try_evaluate_text("50 * 1000", &macros), Some(50000));
        assert_eq!(try_evaluate_text("250 * 1000", &macros), Some(250000));
    }

    #[test]
    fn test_try_evaluate_text_with_macros() {
        let mut macros = MacroConstantMap::new();
        macros.insert("DELAY_MS".to_string(), 50);
        assert_eq!(try_evaluate_text("DELAY_MS", &macros), Some(50));
        assert_eq!(try_evaluate_text("DELAY_MS * 1000", &macros), Some(50000));
        assert_eq!(try_evaluate_text("(DELAY_MS * 1000)", &macros), Some(50000));
    }

    #[test]
    fn test_try_evaluate_text_shift() {
        let macros = MacroConstantMap::new();
        assert_eq!(try_evaluate_text("1 << 4", &macros), Some(16));
        assert_eq!(try_evaluate_text("500 * (1 << 1)", &macros), Some(1000));
    }

    #[test]
    fn test_collect_macro_constants_chained() {
        let mut macros = MacroConstantMap::new();
        macros.insert("A".to_string(), 10);
        // Simulates A * 5 where A=10
        assert_eq!(try_evaluate_text("A * 5", &macros), Some(50));
    }

    #[test]
    fn test_value_range_fits() {
        let r = ValueRange::new(0, 50000);
        assert!(r.fits_in_signed(32)); // [-2^31, 2^31-1] easily fits 50000
        assert!(r.fits_in_unsigned(16)); // [0, 65535] fits 50000
        assert!(!r.fits_in_unsigned(15)); // [0, 32767] doesn't fit 50000

        let r2 = ValueRange::new(-100, 100);
        assert!(r2.fits_in_signed(8)); // [-128, 127]
        assert!(!r2.fits_in_unsigned(8)); // negative min
    }

    #[test]
    fn test_value_range_mul() {
        let a = ValueRange::new(0, 50);
        let b = ValueRange::exact(1000);
        let result = a.mul(&b).unwrap();
        assert_eq!(result.min, 0);
        assert_eq!(result.max, 50000);
        assert!(result.fits_in_signed(32));
    }

    #[test]
    fn test_value_range_shl() {
        let a = ValueRange::exact(500);
        let b = ValueRange::new(0, 1);
        let result = a.shl(&b).unwrap();
        assert_eq!(result.min, 500);
        assert_eq!(result.max, 1000);
        assert!(result.fits_in_signed(32));
    }

    // --- New tests for uncovered branches ---

    #[test]
    fn test_try_evaluate_text_addition_subtraction() {
        let macros = MacroConstantMap::new();
        assert_eq!(try_evaluate_text("10 + 20", &macros), Some(30));
        assert_eq!(try_evaluate_text("100 - 37", &macros), Some(63));
        assert_eq!(try_evaluate_text("5 + 3 + 2", &macros), Some(10));
    }

    #[test]
    fn test_try_evaluate_text_division() {
        let macros = MacroConstantMap::new();
        assert_eq!(try_evaluate_text("100 / 5", &macros), Some(20));
        assert_eq!(try_evaluate_text("100 / 0", &macros), None); // div by zero
        assert_eq!(try_evaluate_text("7 / 2", &macros), Some(3)); // truncation
    }

    #[test]
    fn test_try_evaluate_text_right_shift() {
        let macros = MacroConstantMap::new();
        assert_eq!(try_evaluate_text("256 >> 4", &macros), Some(16));
        assert_eq!(try_evaluate_text("1 >> 0", &macros), Some(1));
    }

    #[test]
    fn test_try_evaluate_text_precedence() {
        let macros = MacroConstantMap::new();
        // * has higher precedence than +
        assert_eq!(try_evaluate_text("2 + 3 * 4", &macros), Some(14));
        // parens override
        assert_eq!(try_evaluate_text("(2 + 3) * 4", &macros), Some(20));
    }

    #[test]
    fn test_try_evaluate_text_arrow_not_minus() {
        let macros = MacroConstantMap::new();
        // "a->b" should not parse as subtraction; returns None (not a constant)
        assert_eq!(try_evaluate_text("a->b", &macros), None);
    }

    #[test]
    fn test_try_evaluate_text_builtin_macros() {
        let macros = builtin_constants(IntFacts::LP64).clone();
        assert_eq!(try_evaluate_text("INT_MAX", &macros), Some(2147483647));
        assert_eq!(try_evaluate_text("CHAR_BIT", &macros), Some(8));
        assert_eq!(try_evaluate_text("INT_MAX + 1", &macros), Some(2147483648));
    }

    #[test]
    fn test_try_evaluate_text_nested_parens() {
        let macros = MacroConstantMap::new();
        assert_eq!(try_evaluate_text("(10)", &macros), Some(10));
        assert_eq!(try_evaluate_text("(2 + 3) * (4 + 1)", &macros), Some(25));
        assert_eq!(try_evaluate_text("((10))", &macros), Some(10));
        assert_eq!(try_evaluate_text("((2 + 3) * (4 + 1))", &macros), Some(25));
    }

    #[test]
    fn test_parse_integer_literal_binary() {
        assert_eq!(parse_integer_literal("0b1010"), Some(10));
        assert_eq!(parse_integer_literal("0B11"), Some(3));
    }

    #[test]
    fn test_parse_integer_literal_edge_cases() {
        assert_eq!(parse_integer_literal(""), None);
        assert_eq!(parse_integer_literal("0xFFFFFFFF"), Some(4294967295));
        assert_eq!(parse_integer_literal("100ULL"), Some(100));
    }

    #[test]
    fn test_is_c_identifier() {
        assert!(is_c_identifier("foo"));
        assert!(is_c_identifier("_bar"));
        assert!(is_c_identifier("baz123"));
        assert!(!is_c_identifier(""));
        assert!(!is_c_identifier("123abc"));
        assert!(!is_c_identifier("a-b"));
    }

    #[test]
    fn test_parens_balanced() {
        assert!(parens_balanced("()"));
        assert!(parens_balanced("(a + (b * c))"));
        assert!(parens_balanced("no_parens"));
        assert!(!parens_balanced("("));
        assert!(!parens_balanced(")"));
        assert!(!parens_balanced(")("));
        assert!(!parens_balanced("((())"));
    }

    #[test]
    fn test_value_range_add() {
        let a = ValueRange::new(10, 20);
        let b = ValueRange::new(5, 15);
        let result = a.add(&b).unwrap();
        assert_eq!(result.min, 15);
        assert_eq!(result.max, 35);
    }

    #[test]
    fn test_value_range_sub() {
        let a = ValueRange::new(10, 20);
        let b = ValueRange::new(5, 15);
        let result = a.sub(&b).unwrap();
        assert_eq!(result.min, -5); // 10 - 15
        assert_eq!(result.max, 15); // 20 - 5
    }

    #[test]
    fn test_value_range_fits_edge_cases() {
        // 0-bit width
        assert!(!ValueRange::exact(0).fits_in_signed(0));
        assert!(!ValueRange::exact(0).fits_in_unsigned(0));

        // 64-bit always fits for signed
        assert!(ValueRange::new(i64::MIN, i64::MAX).fits_in_signed(64));

        // 64-bit unsigned
        assert!(ValueRange::new(0, i64::MAX).fits_in_unsigned(64));
        assert!(!ValueRange::new(-1, 0).fits_in_unsigned(64));
    }

    #[test]
    fn test_value_range_shl_invalid_shift() {
        let a = ValueRange::exact(1);
        let b = ValueRange::new(0, 100); // max > 63
        assert!(a.shl(&b).is_none());
    }

    #[test]
    fn test_value_range_shl_refuses_bits_shifted_out() {
        let shift = ValueRange::exact(1);
        assert!(ValueRange::new(0, i64::MAX).shl(&shift).is_none());
        assert!(ValueRange::new(i64::MIN, 0).shl(&shift).is_none());
        let top = ValueRange::new(0, i64::MAX / 2).shl(&shift).unwrap();
        assert_eq!(top.max, i64::MAX - 1);
    }

    #[test]
    fn test_collect_macro_constants_from_ast() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "#define MY_CONST 42\n#define DOUBLE_CONST (MY_CONST * 2)\nint x;\n";
        let tree = parser.parse(code, None).unwrap();
        let macros =
            collect_macro_constants(&tree.root_node(), code, crate::settings::IntFacts::LP64);
        assert_eq!(macros.get("MY_CONST"), Some(&42));
        assert_eq!(macros.get("DOUBLE_CONST"), Some(&84));
    }

    #[test]
    fn an_alias_defined_two_ways_is_unsettled_and_keeps_both_targets() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "#ifdef USE_WIDE
                    #define CHDIR _wchdir
                    #else
                    #define CHDIR chdir
                    #endif
                    #define RUN system
";
        let tree = parser.parse(code, None).unwrap();
        let root = tree.root_node();
        let aliases = collect_macro_aliases(&root, code);
        assert_eq!(aliases.get("CHDIR"), None);
        assert_eq!(aliases.get("RUN").map(String::as_str), Some("system"));
        let alternatives = collect_macro_alias_alternatives(&root, code);
        assert_eq!(alternatives["CHDIR"], vec!["_wchdir", "chdir"]);
        assert_eq!(
            resolve_macro_alias_where(&alternatives, "CHDIR", |t| t == "chdir").as_deref(),
            Some("chdir")
        );
        assert_eq!(
            resolve_macro_alias_where(&alternatives, "CHDIR", |t| t == "rmdir"),
            None
        );
        // The file's own definitions override a name the project settled.
        let project: HashMap<String, String> = [("CHDIR".to_string(), "chdir".to_string())].into();
        assert_eq!(
            merged_macro_aliases(&project, &root, code).get("CHDIR"),
            None
        );
        // An accusing consumer maps the unsettled name to the target it
        // looks for.
        let mut accusing = aliases.clone();
        with_accusing_alias_targets(&mut accusing, &alternatives, |t| t == "chdir");
        assert_eq!(accusing.get("CHDIR").map(String::as_str), Some("chdir"));
    }

    #[test]
    fn an_alias_chain_lands_on_a_role_then_on_a_body() {
        let aliases: HashMap<String, String> = [
            ("s_free", "zfree"),
            ("zfree", "valkey_free"),
            ("mbedtls_free", "free"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        let bodies = ["zfree", "mbedtls_free"];
        let conditional = ["mbedtls_free"];
        let builds = |name| {
            alias_chain_builds(
                &aliases,
                name,
                |n| n == "free",
                |n| bodies.contains(&n),
                |n| conditional.contains(&n),
            )
        };
        // valkey: the unconditional rename's body is what every call runs.
        assert_eq!(builds("s_free"), vec!["zfree"]);
        // Declared under the name it is renamed to, the body takes that role.
        assert_eq!(
            alias_chain_builds(
                &aliases,
                "zfree",
                |n| n == "free" || n == "valkey_free",
                |n| bodies.contains(&n),
                |_| false,
            ),
            vec!["valkey_free"]
        );
        // mbedtls: a body in one configuration, `free` in the other.
        assert_eq!(builds("mbedtls_free"), vec!["mbedtls_free", "free"]);
        // Nothing known anywhere: the chain's end, as `resolve_macro_alias`.
        assert_eq!(
            alias_chain_builds(&aliases, "s_free", |_| false, |_| false, |_| false),
            vec!["valkey_free"]
        );
        // An accusing reading takes the build that frees.
        assert_eq!(
            resolve_macro_alias_preferring(
                &aliases,
                "mbedtls_free",
                |n| n == "free",
                |n| bodies.contains(&n),
                |n| conditional.contains(&n),
            ),
            "free"
        );
    }

    #[test]
    fn an_alias_every_target_agrees_on_settles_for_a_suppressing_consumer() {
        let alternatives: HashMap<String, Vec<String>> = [
            (
                "my_free".to_string(),
                vec!["HOOK_FREE".to_string(), "free".to_string()],
            ),
            (
                "odd_free".to_string(),
                vec!["HOOK_PUT".to_string(), "free".to_string()],
            ),
            (
                "maybe_free".to_string(),
                vec!["unknown_hook".to_string(), "free".to_string()],
            ),
            (
                "via".to_string(),
                vec!["my_free".to_string(), "FREE_ALIAS".to_string()],
            ),
        ]
        .into();
        let role = |t: &str| match t {
            "free" | "HOOK_FREE" => Some(0),
            "HOOK_PUT" => Some(1),
            _ => None,
        };
        let mut aliases: HashMap<String, String> =
            [("FREE_ALIAS".to_string(), "free".to_string())].into();
        with_agreeing_alias_targets(&mut aliases, &alternatives, role);
        assert_eq!(
            aliases.get("my_free").map(String::as_str),
            Some("HOOK_FREE")
        );
        // The arms disagree on the argument, or one arm is unknown.
        assert_eq!(aliases.get("odd_free"), None);
        assert_eq!(aliases.get("maybe_free"), None);
        // `my_free` is itself unsettled when `via` is read, and a target is
        // resolved through the settled map only.
        assert_eq!(aliases.get("via"), None);
    }

    #[test]
    fn platform_dead_defines_are_not_collected() {
        // hostap common.h's `_MSC_VER` arm: `#define close closesocket` is an
        // alias no POSIX build has. And a `#ifndef _WIN32` / `#else` split
        // used to hand last-wins the Windows value.
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "#ifdef _MSC_VER
                    #define close closesocket
                    #endif
                    #ifndef _WIN32
                    #define PATH_MAX_LEN 4096
                    #else
                    #define PATH_MAX_LEN 260
                    #endif
                    #ifdef CONFIG_FOO
                    #define TUNABLE 1
                    #else
                    #define TUNABLE 2
                    #endif
";
        let tree = parser.parse(code, None).unwrap();
        let aliases = collect_macro_aliases(&tree.root_node(), code);
        assert!(!aliases.contains_key("close"), "{:?}", aliases);
        let macros =
            collect_macro_constants(&tree.root_node(), code, crate::settings::IntFacts::LP64);
        assert_eq!(macros.get("PATH_MAX_LEN"), Some(&4096));
        // A build-config guard stays unsettled: the constant resolver's
        // first-wins tie-break applies exactly as before.
        assert_eq!(macros.get("TUNABLE"), Some(&1));
    }

    #[test]
    fn test_collect_macro_aliases_from_ast() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "#define SYSTEM system\n#define BUFSIZE 1024\nint x;\n";
        let tree = parser.parse(code, None).unwrap();
        let aliases = collect_macro_aliases(&tree.root_node(), code);
        assert_eq!(aliases.get("SYSTEM"), Some(&"system".to_string()));
        // BUFSIZE is numeric, should NOT be in aliases
        assert!(!aliases.contains_key("BUFSIZE"));
    }

    #[test]
    fn test_merged_macro_constants_per_file_wins() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "#define MY_CONST 42\n#define FILE_ONLY 7\nint x;\n";
        let tree = parser.parse(code, None).unwrap();
        let mut project = MacroConstantMap::new();
        project.insert("MY_CONST".to_string(), 0); // overridden by the file's definition
        project.insert("PROJECT_ONLY".to_string(), 99);
        let merged = merged_macro_constants(
            &project,
            &tree.root_node(),
            code,
            crate::settings::IntFacts::LP64,
        );
        assert_eq!(merged.get("MY_CONST"), Some(&42));
        assert_eq!(merged.get("FILE_ONLY"), Some(&7));
        assert_eq!(merged.get("PROJECT_ONLY"), Some(&99));
    }

    #[test]
    fn test_merged_macro_aliases_per_file_wins() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "#define SYSTEM system\n";
        let tree = parser.parse(code, None).unwrap();
        let mut project = HashMap::new();
        project.insert("SYSTEM".to_string(), "popen".to_string()); // overridden by the file's definition
        project.insert("PROJECT_ONLY".to_string(), "exec".to_string());
        let merged = merged_macro_aliases(&project, &tree.root_node(), code);
        assert_eq!(merged.get("SYSTEM"), Some(&"system".to_string()));
        assert_eq!(merged.get("PROJECT_ONLY"), Some(&"exec".to_string()));
    }

    /// `#define mbedtls_calloc calloc` is the whole mbedtls allocator story:
    /// one hop, a chain, a non-alias, and a cycle must all
    /// resolve without looping.
    #[test]
    fn test_resolve_macro_alias_follows_chains_and_stops_on_cycles() {
        let mut aliases = HashMap::new();
        aliases.insert("mbedtls_calloc".to_string(), "calloc".to_string());
        aliases.insert("port_free".to_string(), "mbedtls_free".to_string());
        aliases.insert("mbedtls_free".to_string(), "free".to_string());
        aliases.insert("ping".to_string(), "pong".to_string());
        aliases.insert("pong".to_string(), "ping".to_string());
        assert_eq!(resolve_macro_alias(&aliases, "mbedtls_calloc"), "calloc");
        assert_eq!(resolve_macro_alias(&aliases, "port_free"), "free");
        assert_eq!(resolve_macro_alias(&aliases, "malloc"), "malloc");
        let looped = resolve_macro_alias(&aliases, "ping");
        assert!(looped == "ping" || looped == "pong");
    }

    #[test]
    fn test_try_evaluate_expr_ast() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "int x = 10 + 20;\n";
        let tree = parser.parse(code, None).unwrap();
        let macros = MacroConstantMap::new();

        // Navigate to the binary expression: translation_unit > declaration > init_declarator > value
        let root = tree.root_node();
        let decl = root.child(0).unwrap();
        let init = decl.child_by_field_name("declarator").unwrap();
        if let Some(value) = init.child_by_field_name("value") {
            let result = try_evaluate_expr(&value, code, &macros);
            assert_eq!(result, Some(30));
        }
    }

    // --- Tests for sizeof resolution ---

    #[test]
    fn test_resolve_sizeof_type_basic() {
        let lp64 = builtin_constants(IntFacts::LP64);
        let size = |t: &str| resolve_sizeof_type(t, lp64);
        assert_eq!(size("char"), Some(1));
        assert_eq!(size("unsigned char"), Some(1));
        assert_eq!(size("int8_t"), Some(1));
        assert_eq!(size("bool"), Some(1));
        assert_eq!(size("_Bool"), Some(1));
        assert_eq!(size("short"), Some(2));
        assert_eq!(size("uint16_t"), Some(2));
        assert_eq!(size("int"), Some(4));
        assert_eq!(size("unsigned int"), Some(4));
        assert_eq!(size("float"), Some(4));
        assert_eq!(size("long"), Some(8));
        assert_eq!(size("double"), Some(8));
        assert_eq!(size("size_t"), Some(8));
        assert_eq!(size("long double"), Some(16));
        let llp64 = builtin_constants(IntFacts::LLP64);
        assert_eq!(resolve_sizeof_type("long", llp64), Some(4));
    }

    #[test]
    fn wchar_t_is_sized_by_its_own_fact_not_by_the_widths() {
        let wchar = |facts: IntFacts| resolve_sizeof_type("wchar_t", builtin_constants(facts));
        // ilp32 and lp64 are Linux and Windows targets alike: unknown.
        assert_eq!(wchar(IntFacts::ISO), None);
        assert_eq!(wchar(IntFacts::ILP32), None);
        assert_eq!(wchar(IntFacts::LP64), None);
        // The Windows-only model loads it.
        assert_eq!(wchar(IntFacts::LLP64), Some(2));
        // A declared width fixes it under any model, and beats the model's.
        for base in [
            IntFacts::ISO,
            IntFacts::ILP32,
            IntFacts::LP64,
            IntFacts::LLP64,
        ] {
            let mut declared = base;
            declared.set(Fact::WcharBits, 32, FactSource::Config);
            assert_eq!(
                wchar(declared),
                if base == IntFacts::ISO { None } else { Some(4) }
            );
        }
        // The rest of the table is the widths', whatever wchar_t is.
        let mut lp64 = IntFacts::LP64;
        lp64.set(Fact::WcharBits, 16, FactSource::Config);
        assert_eq!(
            resolve_sizeof_type("long", builtin_constants(lp64)),
            Some(8)
        );
    }

    #[test]
    fn test_resolve_sizeof_type_pointers() {
        let lp64 = builtin_constants(IntFacts::LP64);
        assert_eq!(resolve_sizeof_type("int *", lp64), Some(8));
        assert_eq!(resolve_sizeof_type("char *", lp64), Some(8));
        assert_eq!(resolve_sizeof_type("void *", lp64), Some(8));
        let ilp32 = builtin_constants(IntFacts::ILP32);
        assert_eq!(resolve_sizeof_type("void *", ilp32), Some(4));
    }

    #[test]
    fn iso_fixes_only_the_char_sizes_and_the_exact_width_limits() {
        let iso = builtin_constants(IntFacts::ISO);
        assert_eq!(resolve_sizeof_type("unsigned char", iso), Some(1));
        assert_eq!(resolve_sizeof_type("int", iso), None);
        assert_eq!(resolve_sizeof_type("void *", iso), None);
        assert_eq!(try_evaluate_text("INT_MAX", iso), None);
        assert_eq!(try_evaluate_text("INT32_MAX", iso), Some(2147483647));
        // sizeof(long) is not "some object of at least one byte".
        assert_eq!(try_evaluate_text("sizeof(long)", iso), None);
        assert_eq!(try_evaluate_text("sizeof(widget)", iso), Some(1));
    }

    #[test]
    fn a_files_own_definition_of_a_limit_wins_over_the_builtin() {
        let code = "#define INT_MAX 32767\n#define HALF (INT_MAX / 2)\n";
        let (tree, source) = crate::parser::CParser::new()
            .unwrap()
            .parse_source(code)
            .unwrap();
        let macros = collect_macro_constants(&tree.root_node(), &source, IntFacts::LP64);
        assert_eq!(macros.get("INT_MAX"), Some(&32767));
        assert_eq!(macros.get("HALF"), Some(&16383));
        let iso = collect_macro_constants(&tree.root_node(), &source, IntFacts::ISO);
        assert_eq!(iso.get("HALF"), Some(&16383));
    }

    #[test]
    fn a_macro_over_an_open_width_sizeof_is_a_range_not_a_number() {
        let code = "#define HDR (sizeof(uint32_t) * 2 + sizeof(uint16_t))\n\
                    #define END (sizeof(uint8_t))\n\
                    #define BOTH (HDR + END)\n";
        let (tree, source) = crate::parser::CParser::new()
            .unwrap()
            .parse_source(code)
            .unwrap();
        let iso = collect_macro_constants(&tree.root_node(), &source, IntFacts::ISO);
        // An exact-width type's size is between one byte and its width over
        // eight, so the header is 2 * 1 + 1 to 2 * 4 + 2.
        assert_eq!(iso.get("HDR"), None);
        assert_eq!(macro_range(&iso, "HDR"), Some(ValueRange::new(3, 10)));
        assert_eq!(macro_range(&iso, "BOTH"), Some(ValueRange::new(4, 11)));
        // A name with an exact value has no range entry to disagree with it.
        assert_eq!(macro_range(&iso, "END"), None);
        let lp64 = collect_macro_constants(&tree.root_node(), &source, IntFacts::LP64);
        assert_eq!(lp64.get("HDR"), Some(&10));
        assert_eq!(macro_range(&lp64, "HDR"), None);
    }

    /// A chain of definitions each naming the one written after it resolves
    /// one link per round, so its depth is the number of rounds it needs.
    /// Seven links resolve as well as one: the rounds run until nothing
    /// changes rather than stopping at a fixed count.
    #[test]
    fn a_definition_chain_written_in_reverse_resolves_to_any_depth() {
        let code = "#define N0 (N1 + 1)\n\
                    #define N1 (N2 + 1)\n\
                    #define N2 (N3 + 1)\n\
                    #define N3 (N4 + 1)\n\
                    #define N4 (N5 + 1)\n\
                    #define N5 (N6 + 1)\n\
                    #define N6 (N7 + 1)\n\
                    #define N7 10\n";
        let (tree, source) = crate::parser::CParser::new()
            .unwrap()
            .parse_source(code)
            .unwrap();
        let macros = collect_macro_constants(&tree.root_node(), &source, IntFacts::LP64);
        assert_eq!(macros.get("N7"), Some(&10));
        assert_eq!(macros.get("N0"), Some(&17));
    }

    /// The same for a range-valued chain: each link is bounded once the one
    /// after it is, however deep the chain is written in reverse.
    #[test]
    fn a_range_chain_written_in_reverse_resolves_to_any_depth() {
        let code = "#define R0 (R1 + 1)\n\
                    #define R1 (R2 + 1)\n\
                    #define R2 (R3 + 1)\n\
                    #define R3 (R4 + 1)\n\
                    #define R4 (R5 + 1)\n\
                    #define R5 (R6 + 1)\n\
                    #define R6 (sizeof(uint32_t) * 2)\n";
        let (tree, source) = crate::parser::CParser::new()
            .unwrap()
            .parse_source(code)
            .unwrap();
        let iso = collect_macro_constants(&tree.root_node(), &source, IntFacts::ISO);
        assert_eq!(macro_range(&iso, "R6"), Some(ValueRange::new(2, 8)));
        assert_eq!(macro_range(&iso, "R0"), Some(ValueRange::new(8, 14)));
    }

    #[test]
    fn test_sizeof_type_bounds_exact_width() {
        let none = MacroConstantMap::new();
        assert_eq!(
            sizeof_type_bounds("uint64_t", &none),
            Some(ValueRange::new(1, 8))
        );
        assert_eq!(
            sizeof_type_bounds("int16_t", &none),
            Some(ValueRange::new(1, 2))
        );
        assert_eq!(sizeof_type_bounds("long", &none), None);
        assert_eq!(sizeof_type_bounds("struct foo", &none), None);
        // An unknown wchar_t is bounded by the widest declared integer type.
        assert_eq!(sizeof_type_bounds("wchar_t", &none), None);
        let lp64 = builtin_constants(IntFacts::LP64);
        assert_eq!(
            sizeof_type_bounds("wchar_t", lp64),
            Some(ValueRange::new(1, 8))
        );
        assert_eq!(
            sizeof_type_bounds("wchar_t", builtin_constants(IntFacts::ISO)),
            None
        );
    }

    #[test]
    fn test_resolve_sizeof_type_unknown() {
        let lp64 = builtin_constants(IntFacts::LP64);
        assert_eq!(resolve_sizeof_type("struct foo", lp64), None);
        assert_eq!(resolve_sizeof_type("my_custom_type", lp64), None);
    }

    #[test]
    fn test_resolve_sizeof_node_ast() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "int x = sizeof(int);\n";
        let tree = parser.parse(code, None).unwrap();
        let root = tree.root_node();
        let decl = root.child(0).unwrap();
        // Navigate to init_declarator → value (sizeof_expression)
        for child in decl.child_nodes() {
            if child.kind() == "init_declarator" {
                if let Some(value) = child.child_by_field_name("value") {
                    let macros = builtin_constants(IntFacts::LP64);
                    let result = try_evaluate_expr(&value, code, macros);
                    assert_eq!(result, Some(4), "sizeof(int) should be 4 on LP64");
                    let iso = builtin_constants(IntFacts::ISO);
                    assert_eq!(try_evaluate_expr(&value, code, iso), None);
                }
            }
        }
    }

    // --- Tests for AST-based try_evaluate_expr branches ---

    #[test]
    fn test_try_evaluate_expr_unary() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "int x = -42;\n";
        let tree = parser.parse(code, None).unwrap();
        let macros = MacroConstantMap::new();
        let root = tree.root_node();
        let decl = root.child(0).unwrap();
        for child in decl.child_nodes() {
            if child.kind() == "init_declarator" {
                if let Some(value) = child.child_by_field_name("value") {
                    assert_eq!(try_evaluate_expr(&value, code, &macros), Some(-42));
                }
            }
        }
    }

    #[test]
    fn test_try_evaluate_expr_cast() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "int x = (int)42;\n";
        let tree = parser.parse(code, None).unwrap();
        let macros = MacroConstantMap::new();
        let root = tree.root_node();
        let decl = root.child(0).unwrap();
        for child in decl.child_nodes() {
            if child.kind() == "init_declarator" {
                if let Some(value) = child.child_by_field_name("value") {
                    assert_eq!(try_evaluate_expr(&value, code, &macros), Some(42));
                }
            }
        }
    }

    #[test]
    fn test_try_evaluate_expr_modulo() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "int x = 17 % 5;\n";
        let tree = parser.parse(code, None).unwrap();
        let macros = MacroConstantMap::new();
        let root = tree.root_node();
        let decl = root.child(0).unwrap();
        for child in decl.child_nodes() {
            if child.kind() == "init_declarator" {
                if let Some(value) = child.child_by_field_name("value") {
                    assert_eq!(try_evaluate_expr(&value, code, &macros), Some(2));
                }
            }
        }
    }

    // --- Tests for try_evaluate_range ---

    #[test]
    fn test_try_evaluate_range_binary_ops() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "int x = a + 10;\n";
        let tree = parser.parse(code, None).unwrap();
        let macros = MacroConstantMap::new();
        let mut var_ranges = VarRangeMap::new();
        var_ranges.insert("a".to_string(), ValueRange::new(0, 50));

        let root = tree.root_node();
        let decl = root.child(0).unwrap();
        for child in decl.child_nodes() {
            if child.kind() == "init_declarator" {
                if let Some(value) = child.child_by_field_name("value") {
                    let range = try_evaluate_range(&value, code, &macros, &var_ranges);
                    assert!(range.is_some());
                    let r = range.unwrap();
                    assert_eq!(r.min, 10);
                    assert_eq!(r.max, 60);
                }
            }
        }
    }

    #[test]
    fn test_try_evaluate_range_unary_neg() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "int x = -a;\n";
        let tree = parser.parse(code, None).unwrap();
        let macros = MacroConstantMap::new();
        let mut var_ranges = VarRangeMap::new();
        var_ranges.insert("a".to_string(), ValueRange::new(5, 10));

        let root = tree.root_node();
        let decl = root.child(0).unwrap();
        for child in decl.child_nodes() {
            if child.kind() == "init_declarator" {
                if let Some(value) = child.child_by_field_name("value") {
                    let range = try_evaluate_range(&value, code, &macros, &var_ranges);
                    assert!(range.is_some());
                    let r = range.unwrap();
                    assert_eq!(r.min, -10);
                    assert_eq!(r.max, -5);
                }
            }
        }
    }

    /// The range of `!` over the initializer of `int x = <expr>;`, with `f`
    /// read as `f_range`.
    fn not_range(expr: &str, f_range: Option<ValueRange>) -> Option<ValueRange> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = format!("int x = {expr};\n");
        let tree = parser.parse(&code, None).unwrap();
        let mut var_ranges = VarRangeMap::new();
        if let Some(r) = f_range {
            var_ranges.insert("f".to_string(), r);
        }
        let decl = tree.root_node().child(0).unwrap();
        let init = decl
            .child_nodes()
            .find(|c| c.kind() == "init_declarator")
            .unwrap();
        let value = init.child_by_field_name("value").unwrap();
        try_evaluate_range(&value, &code, &MacroConstantMap::new(), &var_ranges)
    }

    /// The range of the initializer of `int r = <expr>;`, after the
    /// declarations `decls`, with `c` read as `c_range`.
    fn assignment_value_range(decls: &str, expr: &str, c_range: ValueRange) -> Option<ValueRange> {
        assignment_value_range_under(decls, expr, c_range, &MacroConstantMap::new())
    }

    fn assignment_value_range_under(
        decls: &str,
        expr: &str,
        c_range: ValueRange,
        macros: &MacroConstantMap,
    ) -> Option<ValueRange> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = format!("void f(void) {{ {decls} int r = {expr}; }}\n");
        let tree = parser.parse(&code, None).unwrap();
        let mut var_ranges = VarRangeMap::new();
        var_ranges.insert("c".to_string(), c_range);
        let init = lang_parsing_substrate::query::find_descendants_of_kind(
            tree.root_node(),
            "init_declarator",
        )
        .into_iter()
        .last()
        .unwrap();
        let value = init.child_by_field_name("value").unwrap();
        try_evaluate_range(&value, &code, macros, &var_ranges)
    }

    /// An assignment's value is the value stored (C11 6.5.16p3), so a
    /// target narrower than `int` converts a computed value it cannot hold:
    /// `c |= 0x80` with `c` a `signed char` stores -128 where `c` is 0, not
    /// 128, and that is no range this can give without the width. A value
    /// the type holds in every implementation is stored as computed, and a
    /// target of `int` keeps the computed range, for the overflow checks.
    #[test]
    fn an_assignment_to_a_narrow_target_has_the_value_stored() {
        let c = ValueRange::new(0, 0x7f);
        assert_eq!(
            assignment_value_range("signed char c;", "(c |= 0x80)", c),
            None
        );
        assert_eq!(
            assignment_value_range("signed char c;", "(c ^= 0x80)", c),
            None
        );
        assert_eq!(
            assignment_value_range("signed char c;", "(c += 1)", c),
            None
        );
        assert_eq!(assignment_value_range("short c;", "(c = 40000)", c), None);
        // A `_Bool` stores 1 for any nonzero value, 0 for zero (C11 6.3.1.2).
        assert_eq!(
            assignment_value_range("_Bool c;", "(c |= 2)", c),
            Some(ValueRange::exact(1))
        );
        assert_eq!(
            assignment_value_range("_Bool c;", "(c = 0)", c),
            Some(ValueRange::exact(0))
        );
        assert_eq!(
            assignment_value_range("_Bool c;", "(c -= 1)", c),
            Some(ValueRange::new(0, 1))
        );
        assert_eq!(
            assignment_value_range("signed char c;", "(c &= 0x0f)", c),
            Some(ValueRange::new(0, 0x0f))
        );
        assert_eq!(
            assignment_value_range("unsigned char c;", "(c |= 0x80)", c),
            Some(ValueRange::new(0x80, 0xff))
        );
        assert_eq!(
            assignment_value_range("int c;", "(c |= 0x80)", c),
            Some(ValueRange::new(0x80, 0xff))
        );
        assert_eq!(
            assignment_value_range("int c;", "(c += 0x7fffffff)", ValueRange::exact(1)),
            Some(ValueRange::exact(0x8000_0000))
        );
    }

    /// A 16-bit exact-width target converts like `unsigned short`, a
    /// target declared through this file's typedefs is typed through them,
    /// and `++c` stores what `c += 1` does, while `c++` is not an assignment
    /// value of this kind and keeps its range.
    #[test]
    fn a_narrow_target_is_typed_through_typedefs_and_increments() {
        let max16 = ValueRange::exact(65_535);
        assert_eq!(
            assignment_value_range("uint16_t c;", "(c += 1)", max16),
            Some(ValueRange::new(0, 65_535))
        );
        assert_eq!(
            assignment_value_range("unsigned short c;", "(c += 1)", max16),
            None
        );
        assert_eq!(
            assignment_value_range("uint16_t c;", "(c -= 1)", max16),
            Some(ValueRange::exact(65_534))
        );
        let zero = ValueRange::exact(0);
        assert_eq!(
            assignment_value_range("typedef signed char s8; s8 c;", "(c |= 0x80)", zero),
            None
        );
        assert_eq!(
            assignment_value_range(
                "typedef signed char s8; typedef s8 t8; t8 c;",
                "(c |= 0x80)",
                zero
            ),
            None
        );
        assert_eq!(
            assignment_value_range("typedef int wide; wide c;", "(c |= 0x80)", zero),
            Some(ValueRange::exact(0x80))
        );
        // A local of the typedef's name hides it (ADR-0006): `s8` here is
        // an object, and `c` is declared in another scope with a header
        // type this file does not show.
        assert_eq!(
            assignment_value_range("my_t c; { int s8; }", "(c |= 0x80)", zero),
            Some(ValueRange::exact(0x80))
        );
        let max8 = ValueRange::exact(255);
        assert_eq!(
            assignment_value_range("unsigned char c;", "++c", max8),
            None
        );
        assert_eq!(
            assignment_value_range("unsigned char c;", "--c", max8),
            Some(ValueRange::exact(254))
        );
        assert_eq!(
            assignment_value_range("int c;", "++c", max8),
            Some(ValueRange::exact(256))
        );
    }

    /// A stored value that is not computed exactly is still a value of the
    /// target's type: where the data model fixes the type's width (its limit
    /// macros are in the table), the assignment has the type's full range,
    /// so `++c + 1` on an `unsigned char` is known to fit an `int`. Under
    /// ISO C's widths a `char`'s range is not fixed, and the value is
    /// unknown; an exact-width type's is fixed under every model.
    #[test]
    fn an_inexact_narrow_store_has_the_targets_full_range_under_a_model() {
        let lp64 = builtin_constants(IntFacts::LP64);
        let iso = builtin_constants(IntFacts::ISO);
        let zero = ValueRange::exact(0);
        assert_eq!(
            assignment_value_range_under("signed char c;", "(c |= 0x80)", zero, lp64),
            Some(ValueRange::new(-128, 127))
        );
        assert_eq!(
            assignment_value_range_under("signed char c;", "(c |= 0x80)", zero, iso),
            None
        );
        assert_eq!(
            assignment_value_range_under(
                "typedef unsigned char u8; u8 c;",
                "++c",
                ValueRange::exact(255),
                lp64
            ),
            Some(ValueRange::new(0, 255))
        );
        assert_eq!(
            assignment_value_range_under("short c;", "(c = 40000)", zero, lp64),
            Some(ValueRange::new(-32_768, 32_767))
        );
        assert_eq!(
            assignment_value_range_under("uint8_t c;", "(c += 1)", ValueRange::exact(255), iso),
            Some(ValueRange::new(0, 255))
        );
    }

    /// `a | b` and `a ^ b` are at most `a + b` over non-negative operands,
    /// which can be less than every bit through the larger one's highest.
    #[test]
    fn or_and_xor_are_at_most_the_operands_sum() {
        let (a, b) = (ValueRange::new(0, 4), ValueRange::new(0, 1));
        assert_eq!(a.bitor(&b), Some(ValueRange::new(0, 5)));
        assert_eq!(a.bitxor(&b), Some(ValueRange::new(0, 5)));
        let (a, b) = (ValueRange::new(0, 8), ValueRange::new(0, 7));
        assert_eq!(a.bitor(&b), Some(ValueRange::new(0, 15)));
    }

    #[test]
    fn logical_not_of_an_integer_zero_is_one() {
        assert_eq!(not_range("!0", None), Some(ValueRange::exact(1)));
        assert_eq!(not_range("!(0x0 & 'a')", None), Some(ValueRange::exact(1)));
        assert_eq!(not_range("!3", None), Some(ValueRange::exact(0)));
    }

    /// A name may hold a float the range replay truncated to 0, as `0.5f`
    /// is, so its `!` is not known to be 1.
    #[test]
    fn logical_not_of_what_may_be_a_float_is_zero_or_one() {
        let truncated = Some(ValueRange::exact(0));
        assert_eq!(not_range("!f", truncated), Some(ValueRange::new(0, 1)));
        assert_eq!(not_range("!f", None), Some(ValueRange::new(0, 1)));
        // A range without 0 is nonzero whatever was truncated.
        assert_eq!(
            not_range("!f", Some(ValueRange::new(1, 4))),
            Some(ValueRange::exact(0))
        );
    }

    /// A comparison or a logical operator is 0 or 1 whatever its operands,
    /// and known exactly only where both are integer constants.
    #[test]
    fn a_comparison_is_zero_or_one() {
        for expr in ["f == 3", "f != g", "f < 2", "f >= g", "f && g", "f || 0"] {
            assert_eq!(not_range(expr, None), Some(ValueRange::new(0, 1)), "{expr}");
        }
        assert_eq!(not_range("3 == 3", None), Some(ValueRange::exact(1)));
        assert_eq!(not_range("2 > 0x5", None), Some(ValueRange::exact(0)));
        assert_eq!(not_range("1 && 0", None), Some(ValueRange::exact(0)));
        // `f` read as 0 may be a truncated float, so `f == 0` is not known.
        assert_eq!(
            not_range("f == 0", Some(ValueRange::exact(0))),
            Some(ValueRange::new(0, 1))
        );
    }

    /// A conditional is one of its branches.
    #[test]
    fn a_conditional_is_one_of_its_branches() {
        assert_eq!(not_range("f ? 0 : 1", None), Some(ValueRange::new(0, 1)));
        assert_eq!(not_range("f ? 2 : 7", None), Some(ValueRange::new(2, 7)));
        assert_eq!(not_range("1 ? 2 : 7", None), Some(ValueRange::exact(2)));
        assert_eq!(not_range("0 ? 2 : 7", None), Some(ValueRange::exact(7)));
        // A branch with no range leaves the whole unknown.
        assert_eq!(not_range("f ? g : 1", None), None);
    }

    /// An OR or exclusive OR of non-negative operands sets no bit above the
    /// larger one's highest.
    #[test]
    fn an_or_of_masked_values_stays_within_their_bits() {
        assert_eq!(
            not_range("(n & 0xff) ^ ((c >> 8) & 0xff)", None),
            Some(ValueRange::new(0, 255))
        );
        assert_eq!(
            not_range("(n & 0xf) | 0x10", None),
            Some(ValueRange::new(16, 31))
        );
        assert_eq!(not_range("0 ^ 0", None), Some(ValueRange::new(0, 0)));
        // A possibly negative operand bounds nothing.
        assert_eq!(not_range("(n & 0xff) | -1", None), None);
        let wide = ValueRange::new(0, i64::MAX);
        assert_eq!(wide.bitor(&wide), Some(wide));
    }

    /// The range of the last `return` operand in `code`, with no macros and
    /// no variable ranges: its operands are typed by their declarations.
    fn returned_range(code: &str) -> Option<ValueRange> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let ret = lang_parsing_substrate::query::find_descendants_of_kind(
            tree.root_node(),
            "return_statement",
        )
        .into_iter()
        .max_by_key(|n| n.start_byte())
        .unwrap();
        try_evaluate_range(
            &ret.named_child(0).unwrap(),
            code,
            &MacroConstantMap::new(),
            &VarRangeMap::new(),
        )
    }

    /// A remainder by a positive constant is smaller than it in magnitude,
    /// whatever the dividend, and not negative when the dividend's type or
    /// the operation's is unsigned.
    #[test]
    fn a_remainder_by_a_positive_constant_is_bounded_by_it() {
        let ret = |decls: &str, expr: &str| {
            returned_range(&format!("int f({decls}) {{ return {expr}; }}"))
        };
        assert_eq!(ret("unsigned x", "x % 8"), Some(ValueRange::new(0, 7)));
        assert_eq!(ret("int x", "x % 8"), Some(ValueRange::new(-7, 7)));
        assert_eq!(ret("int x", "x % 8u"), Some(ValueRange::new(0, 7)));
        assert_eq!(ret("unsigned char x", "x % 8"), Some(ValueRange::new(0, 7)));
        assert_eq!(
            ret("unsigned i, int w", "(w * i) % 8"),
            Some(ValueRange::new(0, 7))
        );
        // A dividend of a type this file does not show may be negative.
        assert_eq!(
            ret("struct h *p, unsigned i", "(p->w * i) % 8"),
            Some(ValueRange::new(-7, 7))
        );
        assert_eq!(ret("char x", "x % 8"), Some(ValueRange::new(-7, 7)));
        // No bound by 0 (undefined), a negative constant or a non-constant.
        assert_eq!(ret("unsigned x", "x % 0"), None);
        assert_eq!(ret("unsigned x", "x % -8"), None);
        assert_eq!(ret("unsigned x, unsigned y", "x % y"), None);
        // A known dividend's range is read before its type: a masked
        // `int` is not negative.
        assert_eq!(ret("int x", "(x & 0xff) % 8"), Some(ValueRange::new(0, 7)));
        // `%=` is bounded the same way.
        assert_eq!(ret("unsigned x", "x %= 16"), Some(ValueRange::new(0, 15)));
        assert_eq!(ret("long x", "x %= 16"), Some(ValueRange::new(-15, 15)));
        assert_eq!(ret("long x", "x %= 0"), None);
    }

    // --- Tests for expression_fits_in_signed/unsigned ---

    #[test]
    fn test_expression_fits_in_signed_simple() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "int x = 100 + 200;\n";
        let tree = parser.parse(code, None).unwrap();
        let macros = MacroConstantMap::new();

        let root = tree.root_node();
        let decl = root.child(0).unwrap();
        for child in decl.child_nodes() {
            if child.kind() == "init_declarator" {
                if let Some(value) = child.child_by_field_name("value") {
                    assert!(expression_fits_in_signed(&value, code, &macros, 16));
                    assert!(expression_fits_in_signed(&value, code, &macros, 32));
                }
            }
        }
    }

    #[test]
    fn test_expression_fits_in_unsigned_simple() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = "int x = 100;\n";
        let tree = parser.parse(code, None).unwrap();
        let macros = MacroConstantMap::new();

        let root = tree.root_node();
        let decl = root.child(0).unwrap();
        for child in decl.child_nodes() {
            if child.kind() == "init_declarator" {
                if let Some(value) = child.child_by_field_name("value") {
                    assert!(expression_fits_in_unsigned(&value, code, &macros, 8));
                    assert!(expression_fits_in_unsigned(&value, code, &macros, 16));
                }
            }
        }
    }

    // --- Tests for extract_loop_var_ranges ---

    #[test]
    fn test_extract_loop_var_ranges_for() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let code = r#"
void foo() {
    for (int i = 0; i < 10; i++) {
        int x = i;
    }
}
"#;
        let tree = parser.parse(code, None).unwrap();
        let macros = MacroConstantMap::new();

        // Navigate to the identifier "i" in "int x = i;"
        fn find_identifier<'a>(
            node: &tree_sitter::Node<'a>,
            name: &str,
            source: &str,
        ) -> Option<tree_sitter::Node<'a>> {
            if node.kind() == "identifier" && node.utf8_text(source.as_bytes()).ok() == Some(name) {
                // Check this is an rvalue usage (inside init_declarator value)
                if let Some(parent) = node.parent() {
                    if parent.kind() != "init_declarator"
                        || parent.child_by_field_name("value").map(|v| v.id()) == Some(node.id())
                    {
                        return Some(*node);
                    }
                }
            }
            for child in node.child_nodes() {
                if let Some(found) = find_identifier(&child, name, source) {
                    return Some(found);
                }
            }
            None
        }

        let root = tree.root_node();
        // Find the "i" in the assignment "int x = i"
        if let Some(i_node) = find_identifier(&root, "i", code) {
            let ranges = extract_loop_var_ranges(&i_node, code, &macros);
            if let Some(range) = ranges.get("i") {
                assert!(
                    range.max <= 9,
                    "i should be bounded to < 10, got max={}",
                    range.max
                );
            }
        }
    }

    // --- Tests for strip_integer_suffix ---

    #[test]
    fn test_strip_integer_suffix_cases() {
        assert_eq!(strip_integer_suffix("42ULL"), "42");
        assert_eq!(strip_integer_suffix("42ull"), "42");
        assert_eq!(strip_integer_suffix("42UL"), "42");
        assert_eq!(strip_integer_suffix("42ul"), "42");
        assert_eq!(strip_integer_suffix("42U"), "42");
        assert_eq!(strip_integer_suffix("42u"), "42");
        assert_eq!(strip_integer_suffix("42LL"), "42");
        assert_eq!(strip_integer_suffix("42ll"), "42");
        assert_eq!(strip_integer_suffix("42L"), "42");
        assert_eq!(strip_integer_suffix("42l"), "42");
        assert_eq!(strip_integer_suffix("42"), "42");
    }

    // --- Tests for try_evaluate_text edge cases ---

    #[test]
    fn test_try_evaluate_text_unary_negation() {
        let macros = MacroConstantMap::new();
        assert_eq!(try_evaluate_text("-5", &macros), Some(-5));
        assert_eq!(try_evaluate_text("-0", &macros), Some(0));
    }

    #[test]
    fn test_try_evaluate_text_comment_stripping() {
        let macros = MacroConstantMap::new();
        assert_eq!(try_evaluate_text("42 // comment", &macros), Some(42));
    }

    #[test]
    fn test_try_evaluate_text_suffixed_literal() {
        let macros = MacroConstantMap::new();
        assert_eq!(try_evaluate_text("42ULL", &macros), Some(42));
        assert_eq!(try_evaluate_text("100ul", &macros), Some(100));
    }

    #[test]
    fn test_try_evaluate_text_empty_and_whitespace() {
        let macros = MacroConstantMap::new();
        assert_eq!(try_evaluate_text("", &macros), None);
        assert_eq!(try_evaluate_text("  42  ", &macros), Some(42));
    }

    fn parsed(code: &str) -> (tree_sitter::Tree, String) {
        crate::parser::CParser::new()
            .unwrap()
            .parse_source(code)
            .unwrap()
    }

    /// A variadic function or macro takes any count from its fixed
    /// parameters up; a function-typed parameter and a typedef'd function
    /// type name no function; `f(void)` takes none and `f()` says nothing.
    #[test]
    fn fixed_arities_records_variadic_as_at_least_and_skips_non_functions() {
        let (tree, source) = parsed(
            "void log_free(void *p, ...);\n\
             void pool_free(void *p);\n\
             void reset(void);\n\
             void legacy();\n\
             void walk(int visit(int node));\n\
             typedef int handler_t(int signo);\n\
             #define TRACE(fmt, ...) printf(fmt, __VA_ARGS__)\n\
             #define TWO(a, b) ((a) + (b))\n",
        );
        let a = fixed_arities(&tree.root_node(), &source);
        assert_eq!(a.get("log_free"), Some(&vec![Arity::AtLeast(1)]));
        assert_eq!(a.get("pool_free"), Some(&vec![Arity::Exactly(1)]));
        assert_eq!(a.get("reset"), Some(&vec![Arity::Exactly(0)]));
        assert_eq!(a.get("legacy"), None);
        assert_eq!(a.get("walk"), Some(&vec![Arity::Exactly(1)]));
        assert_eq!(a.get("visit"), None);
        assert_eq!(a.get("handler_t"), None);
        assert_eq!(a.get("TRACE"), Some(&vec![Arity::AtLeast(1)]));
        assert_eq!(a.get("TWO"), Some(&vec![Arity::Exactly(2)]));
    }

    /// A call in a never-compiled arm, or one whose argument list did not
    /// parse, says nothing about the definition in force.
    #[test]
    fn call_arities_skips_dead_arms_and_unparsed_arguments() {
        let (tree, source) = parsed(
            "void f(void *p) {\n\
             #if 0\n    XFREE(p, 0, 1);\n#endif\n\
                 XFREE(p);\n\
                 XMALLOC(4 +, 1);\n\
             }\n",
        );
        let calls = call_arities(&tree.root_node(), &source);
        assert_eq!(calls.get("XFREE"), Some(&HashSet::from([1])));
        assert_eq!(calls.get("XMALLOC"), None);
    }

    /// A target is ruled out only when none of the file's calls fits it, so
    /// arms that call an alias both ways keep it; a variadic target fits
    /// every count from its fixed parameters up.
    #[test]
    fn a_target_is_ruled_out_only_when_no_call_fits_it() {
        let none = HashMap::new();
        let known = HashMap::from([
            ("log_free".to_string(), vec![Arity::AtLeast(1)]),
            ("os_free".to_string(), vec![Arity::Exactly(1)]),
        ]);
        assert!(arity_rules_out("free", &HashSet::from([3]), &none, &known));
        assert!(!arity_rules_out(
            "free",
            &HashSet::from([1, 3]),
            &none,
            &known
        ));
        assert!(arity_rules_out(
            "os_free",
            &HashSet::from([3]),
            &none,
            &known
        ));
        assert!(!arity_rules_out(
            "log_free",
            &HashSet::from([2]),
            &none,
            &known
        ));
        assert!(arity_rules_out(
            "log_free",
            &HashSet::from([0]),
            &none,
            &known
        ));
        assert!(!arity_rules_out(
            "unknown",
            &HashSet::from([3]),
            &none,
            &known
        ));
        assert!(!arity_rules_out("free", &HashSet::new(), &none, &known));
        // The first link with a known arity decides, not the chain's end.
        let aliases = HashMap::from([("free".to_string(), "POISON".to_string())]);
        assert!(arity_rules_out(
            "free",
            &HashSet::from([3]),
            &aliases,
            &known
        ));
    }

    #[test]
    fn range_tables_past_the_budget_are_forgotten_and_answers_do_not_change() {
        let code = "int f(void) { return a + b * 2; }";
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let mut expr = None;
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "binary_expression" && expr.is_none() {
                expr = Some(n);
            }
            stack.extend((0..n.child_count()).filter_map(|i| n.child(i)));
        }
        let expr = expr.unwrap();
        let macros = MacroConstantMap::default();
        let memo = ConstMemo::default();
        // Tables of every name at every point of a 1000-statement block:
        // 500,500 entries in all, twice the budget.
        let table = |i: i64| -> VarRangeMap {
            let mut t: VarRangeMap = (0..i)
                .map(|k| (format!("v{k}"), ValueRange::new(k, k)))
                .collect();
            t.insert("a".to_string(), ValueRange::new(i % 17, i % 17 + 1));
            t.insert("b".to_string(), ValueRange::new(-(i % 5), i % 5));
            t
        };
        let mut most = 0;
        for pass in 0..2 {
            for i in 0..1000 {
                let t = table(i);
                let memoized = try_evaluate_range_with(&expr, code, &macros, &t, &memo);
                assert_eq!(
                    memoized,
                    try_evaluate_range(&expr, code, &macros, &t),
                    "{pass} {i}"
                );
                most = most.max(memo.range_table_entries.get());
            }
        }
        assert!(most <= RANGE_TABLE_ENTRY_BUDGET, "held {most} entries");
        let counted: usize = memo.range_tables.borrow().keys().map(Vec::len).sum();
        assert_eq!(counted, memo.range_table_entries.get());
    }
}
