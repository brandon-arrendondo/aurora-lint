//! The library's absolute-value functions, `abs`, `labs` and `llabs` (C11
//! 7.22.6.1): which calls in a file are calls of them, and what a value's
//! type says about the argument a call of one receives.
//!
//! A call is the library's only when nothing in the project takes the name
//! over where it stands: an external definition, a definition or `static`
//! declaration in the file, a `#define` in force at the call, or an object
//! (a function pointer among them) the call resolves to (ADR-0006). The parameter type is the library's, so the argument
//! converts to it at the call whatever it was cast to (C11 6.5.2.2p7), and
//! the absolute value of that type's most negative value is undefined.

use crate::analyze::check_macros::collect_conditional_macro_names;
use crate::analyze::dead_regions::DeadRegions;
use crate::analyze::noreturn::library_names_redefined_among;
pub use crate::analyze::noreturn::ProjectLibraryMacros;
use crate::utility::cert_c::ast_utils::{get_node_text, resolve_identifier_declarator};
use crate::utility::cert_c::data_model::{IntFacts, IntWidth, Rank};
use crate::utility::cert_c::declarator_utils::declares_function;
use crate::utility::cert_c::expr_type::{CType, Sign};
use lang_parsing_substrate::query;
use std::path::Path;
use tree_sitter::Node;

/// The library's absolute-value functions and the rank of each one's
/// parameter type: `int`, `long` and `long long`.
pub const FUNCTIONS: [(&str, Rank); 3] = [
    ("abs", Rank::Int),
    ("labs", Rank::Long),
    ("llabs", Rank::LongLong),
];

/// The rank of the parameter type of the library's absolute-value
/// function `name`, when `name` is one of [`FUNCTIONS`].
pub fn parameter_rank(name: &str) -> Option<Rank> {
    FUNCTIONS
        .iter()
        .find(|(function, _)| *function == name)
        .map(|(_, rank)| *rank)
}

/// Which of a set of library function names name the library's function
/// in one file, and where (ADR-0006). A name does not anywhere in the file
/// when the project defines a function of that name with external linkage
/// (a `static` one in another file is that file's), or this file defines
/// one or declares one `static`. Otherwise a macro of that name decides,
/// by position: from an unconditional `#define` of it in the file to the
/// next `#undef` of it there, the name is the macro; before the file's
/// first such directive, it is a macro when a project macro replaces it in
/// every configuration ([`ProjectLibraryMacros::replaces`]: one in a header
/// the file's include closure reaches). A definition only in a live `#if`
/// arm leaves the name as it was, since a build without the arm calls the
/// library, and a directive in a region the file proves dead does not
/// count. Build once per file; a call must still resolve to no object
/// where it stands ([`sole_argument_of_function_call`]).
///
/// The test is by spelling over the file's directives and the project's
/// tables, so it over-approximates in two ways: an object-like project
/// macro is taken to reach every file, since the prescan records no file
/// for it, and an `#undef` in a live `#if` arm is taken to undo the macro
/// for every build.
#[derive(Clone, Debug, Default)]
pub struct LibraryNames {
    names: Vec<(&'static str, NameState)>,
}

/// What one candidate name is in a file ([`LibraryNames`]).
#[derive(Clone, Debug)]
enum NameState {
    /// The project's or the file's own function: never the library's.
    Defined,
    /// The library's, except where a macro replaces it: `replaced_first`
    /// before the first of `directives`, the file's `#define` (`true`) and
    /// `#undef` (`false`) of the name in source order, each with its start
    /// byte.
    Library {
        replaced_first: bool,
        directives: Vec<(usize, bool)>,
    },
}

impl LibraryNames {
    /// The names among `candidates` in the file `root`, at `file_path`:
    /// `external_definition` says whether the project defines a function
    /// of the name with external linkage (pass its summaries), `project`
    /// what its macros replace and which files define one with internal
    /// linkage, which takes the name in a file that is one of them or
    /// includes one.
    pub fn of(
        root: &Node,
        source: &str,
        candidates: &[&'static str],
        external_definition: impl Fn(&str) -> bool,
        project: &ProjectLibraryMacros,
        file_path: Option<&Path>,
    ) -> Self {
        let redefined =
            library_names_redefined_among(root, source, |name| candidates.contains(&name));
        let mut directives: Vec<(&str, usize, bool)> = Vec::new();
        if candidates.iter().any(|name| source.contains(name)) && source.contains('#') {
            let dead = DeadRegions::of(source);
            let conditional = collect_conditional_macro_names(source);
            for def in ["preproc_def", "preproc_function_def"]
                .into_iter()
                .flat_map(|kind| query::find_descendants_of_kind(*root, kind))
            {
                let Some(name) = def
                    .child_by_field_name("name")
                    .map(|n| get_node_text(&n, source))
                else {
                    continue;
                };
                if let Some(name) = candidates.iter().find(|c| **c == name) {
                    if !dead.contains_node(&def) && !conditional.contains(*name) {
                        directives.push((name, def.start_byte(), true));
                    }
                }
            }
            for call in query::find_descendants_of_kind(*root, "preproc_call") {
                let is_undef = call
                    .child_by_field_name("directive")
                    .is_some_and(|d| get_node_text(&d, source).trim() == "#undef");
                let Some(name) = call
                    .child_by_field_name("argument")
                    .map(|a| get_node_text(&a, source).trim().to_string())
                else {
                    continue;
                };
                if let Some(name) = candidates.iter().find(|c| **c == name) {
                    if is_undef && !dead.contains_node(&call) {
                        directives.push((name, call.start_byte(), false));
                    }
                }
            }
            directives.sort_by_key(|(_, at, _)| *at);
        }
        let reach = project.in_reach(file_path);
        let names = candidates
            .iter()
            .map(|&name| {
                let state = if external_definition(name)
                    || redefined.contains(name)
                    || reach.defines_static(name)
                {
                    NameState::Defined
                } else {
                    NameState::Library {
                        replaced_first: reach.replaces(name),
                        directives: directives
                            .iter()
                            .filter(|(n, _, _)| *n == name)
                            .map(|(_, at, define)| (*at, *define))
                            .collect(),
                    }
                };
                (name, state)
            })
            .collect();
        Self { names }
    }

    /// Whether `name` names the library's function at byte `at` of the
    /// file.
    pub fn library_at(&self, name: &str, at: usize) -> bool {
        match self.names.iter().find(|(n, _)| *n == name) {
            Some((
                _,
                NameState::Library {
                    replaced_first,
                    directives,
                },
            )) => !directives
                .iter()
                .take_while(|(start, _)| *start < at)
                .last()
                .map_or(*replaced_first, |(_, define)| *define),
            _ => false,
        }
    }

    /// Whether `name` names the library's function somewhere in the file.
    pub fn library_somewhere(&self, name: &str) -> bool {
        match self.names.iter().find(|(n, _)| *n == name) {
            Some((
                _,
                NameState::Library {
                    replaced_first,
                    directives,
                },
            )) => !replaced_first || directives.iter().any(|(_, define)| !define),
            _ => false,
        }
    }
}

/// The one argument of `call`, whose callee `callee` resolves where it
/// stands to a function or to nothing the file declares, never to an
/// object of that name, a pointer to a function included (ADR-0006). A
/// comment in the argument list is not an argument.
pub fn sole_argument_of_function_call<'t>(
    call: &Node<'t>,
    callee: &Node<'t>,
    source: &str,
) -> Option<Node<'t>> {
    let bound_to_object =
        resolve_identifier_declarator(callee, get_node_text(callee, source), source)
            .is_some_and(|(_, declarator)| !declares_function(&declarator));
    if bound_to_object {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let mut args = arguments
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment");
    match (args.next(), args.next()) {
        (Some(arg), None) => Some(arg),
        _ => None,
    }
}

/// `arg` through its parentheses and casts: the operand they enclose, and
/// the casts outermost first, so the operand converts through them in
/// reverse order.
pub fn peel_casts<'t>(mut arg: Node<'t>) -> Option<(Node<'t>, Vec<Node<'t>>)> {
    let mut casts = Vec::new();
    loop {
        match arg.kind() {
            "parenthesized_expression" => arg = arg.named_child(0)?,
            "cast_expression" => {
                casts.push(arg);
                arg = arg.child_by_field_name("value")?;
            }
            _ => return Some((arg, casts)),
        }
    }
}

/// What the values of an integer type are known to be: its signedness
/// (`None` for plain `char`, which may be either) and the widths the data
/// model allows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntegerValues {
    /// `Some(true)` for a signed type, `Some(false)` for an unsigned one.
    pub signed: Option<bool>,
    /// Its widths under the data model.
    pub width: IntWidth,
}

impl IntegerValues {
    /// The values of the integer type `ty` under `facts`; `None` for an
    /// enumeration (whose compatible type is the implementation's), a type
    /// that is not an integer type, or one not known.
    pub fn of(ty: &CType, facts: IntFacts) -> Option<Self> {
        let signed = |sign: &Sign| match sign {
            Sign::Signed => Some(true),
            Sign::Unsigned => Some(false),
            Sign::PlainChar => None,
        };
        match ty {
            CType::Int { sign, rank } => Some(Self {
                signed: signed(sign),
                width: facts.width_of(*rank),
            }),
            CType::IntOfWidth {
                sign,
                min_bits,
                max_bits,
            } => Some(Self {
                signed: signed(sign),
                width: IntWidth {
                    rank: None,
                    min: *min_bits,
                    max: *max_bits,
                },
            }),
            _ => None,
        }
    }

    /// The signed integer type of rank `rank` under `facts`.
    pub fn signed_of_rank(rank: Rank, facts: IntFacts) -> Self {
        Self {
            signed: Some(true),
            width: facts.width_of(rank),
        }
    }

    /// Whether every one of these values is a value of `to` on every
    /// implementation the data model allows, so converting it to `to`
    /// keeps it (C11 6.3.1.3p1): the widest these may be is no wider than
    /// the narrowest `to` may be, and one bit narrower when only `to` has a
    /// sign bit. Plain `char` fits only as an unsigned type would.
    pub fn fit_in(self, to: Self) -> bool {
        let Some(bits) = self.width.max else {
            return false;
        };
        match (self.signed, to.signed) {
            (Some(true), Some(true)) | (Some(false), Some(false)) => bits <= to.width.min,
            (Some(false) | None, Some(true)) => bits < to.width.min,
            _ => false,
        }
    }

    /// Whether none of these values is the most negative value of the
    /// signed type `parameter`, on every implementation the data model
    /// allows: the widest these may be is below the narrowest `parameter`
    /// may be, so even a signed one stops above its minimum.
    pub fn exclude_minimum_of(self, parameter: Self) -> bool {
        self.width
            .max
            .is_some_and(|bits| bits < parameter.width.min)
    }

    /// The least and greatest values every implementation the data model
    /// allows gives the type: the range of the narrowest it may be, with
    /// the C11 5.2.4.2.1 magnitudes for a signed one (`-(2^(n-1) - 1)` up),
    /// and plain `char`'s `[0, 127]`, which both signednesses hold.
    pub fn guaranteed_bounds(self) -> Option<(i128, i128)> {
        let bits = self.width.min;
        if !(1..=64).contains(&bits) {
            return None;
        }
        let half = 1i128 << (bits - 1);
        Some(match self.signed {
            Some(true) => (1 - half, half - 1),
            Some(false) => (0, (half << 1) - 1),
            None => (0, half - 1),
        })
    }

    /// The least and greatest of these values on every implementation the
    /// data model allows, inclusive: the range of the widest the type may
    /// be, both signednesses' for plain `char`. `None` when the data model
    /// leaves that width open.
    pub fn bounds(self) -> Option<(i128, i128)> {
        let bits = self.width.max.filter(|bits| (1..=64).contains(bits))?;
        let half = 1i128 << (bits - 1);
        Some(match self.signed {
            Some(true) => (-half, half - 1),
            Some(false) => (0, (half << 1) - 1),
            None => (-half, (half << 1) - 1),
        })
    }
}

/// Whether the comparison `comparison` (`a < b`, `a != b`, ...) is
/// performed in a signed type: both operands' types, promoted (C11
/// 6.3.1.1p2), are signed, or the unsigned one's values all fit in the
/// signed one's, so the usual arithmetic conversions keep the signed type
/// (6.3.1.8p1). Then a signed operand reaches the comparison unchanged.
/// Otherwise both convert to an unsigned type, where a negative operand is
/// a large value: `x >= 0u` holds for every `x`. `INT_MIN`, `LONG_MIN` and
/// `LLONG_MIN` are signed by definition, which counts where the limit
/// macros have no value, and a negative decimal literal the parser keeps
/// whole has the signed type its suffix names. False when either
/// type is not known: [`comparison_signedness`] tells that case apart.
pub fn compares_in_signed_type(
    comparison: &Node,
    source: &str,
    facts: IntFacts,
    values_of: &dyn Fn(&Node) -> Option<IntegerValues>,
) -> bool {
    comparison_signedness(comparison, source, facts, values_of) == Some(true)
}

/// Whether the comparison `comparison` is performed in a signed type
/// (`Some(true)`, [`compares_in_signed_type`]) or an unsigned one
/// (`Some(false)`); `None` when either operand's type is not known.
pub fn comparison_signedness(
    comparison: &Node,
    source: &str,
    facts: IntFacts,
    values_of: &dyn Fn(&Node) -> Option<IntegerValues>,
) -> Option<bool> {
    let int = IntegerValues::signed_of_rank(Rank::Int, facts);
    let operand = |field: &str| {
        let node = comparison.child_by_field_name(field)?;
        let values = values_of(&node).or_else(|| {
            let mut bare = node;
            while bare.kind() == "parenthesized_expression" {
                bare = bare.named_child(0)?;
            }
            let text = get_node_text(&bare, source);
            // A negative literal the parser keeps whole (`-100`), which the
            // type reader does not take: a decimal constant is signed, of
            // the rank its suffix names at least.
            if bare.kind() == "number_literal" && text.starts_with('-') {
                let suffix = text.trim_start_matches(|c: char| c == '-' || c.is_ascii_digit());
                let lower = suffix.to_ascii_lowercase();
                let rank = match lower.as_str() {
                    "" => Rank::Int,
                    "l" => Rank::Long,
                    "ll" => Rank::LongLong,
                    _ => return None,
                };
                return Some(IntegerValues::signed_of_rank(rank, facts));
            }
            let rank = match text {
                "INT_MIN" => Rank::Int,
                "LONG_MIN" => Rank::Long,
                "LLONG_MIN" => Rank::LongLong,
                _ => return None,
            };
            Some(IntegerValues::signed_of_rank(rank, facts))
        })?;
        Some(if values.fit_in(int) { int } else { values })
    };
    let (a, b) = (operand("left")?, operand("right")?);
    Some(match (a.signed, b.signed) {
        (Some(true), Some(true)) => true,
        (Some(true), _) => b.fit_in(a),
        (_, Some(true)) => a.fit_in(b),
        _ => false,
    })
}

/// The lower end of a range [`value_bounds`] is given that is open: the
/// least value of the node's type, under a data model that leaves its width
/// open. Arithmetic keeps it only where it keeps the value (adding zero,
/// multiplying by one); any other operation overflows `i128` or yields a
/// finite end, which is then held to the type as usual.
pub const OPEN_BELOW: i128 = i128::MIN;

/// The upper end of an open range, as [`OPEN_BELOW`].
pub const OPEN_ABOVE: i128 = i128::MAX;

/// Bounds on the value of the integer expression `node`, inclusive, built
/// up from its operands. `known` gives what is known of a node by other
/// means, such as a constant's value or a variable's range where it stands,
/// and is asked of every node first, its answer held to the node's type as
/// a derived one is. A parenthesized expression is its
/// operand's, and `+`, `-`, `*` and unary `-` combine their operands'
/// bounds. A cast keeps the bounds it receives when its type holds them,
/// and anything else is bounded by the values of its own type (`values_of`,
/// [`IntegerValues::bounds`]), so `a - b` over two `uint8_t` operands
/// stays in `[-255, 255]` though its type is `int`. So does an operation
/// whose operands' bounds leave its own type: the value is then the
/// type's, wrapped or undefined, never more. Where the data model leaves
/// the type's width open, bounds stand only inside the range every
/// implementation's type holds ([`IntegerValues::guaranteed_bounds`]), and
/// there are none past it, though an open end `known` gives
/// ([`OPEN_BELOW`], [`OPEN_ABOVE`]) is the type's own limit and stands.
/// `None` when some part of the expression has
/// neither.
pub fn value_bounds(
    node: &Node,
    source: &str,
    values_of: &dyn Fn(&Node) -> Option<IntegerValues>,
    known: &dyn Fn(&Node) -> Option<(i128, i128)>,
) -> Option<(i128, i128)> {
    let own = || values_of(node).and_then(IntegerValues::bounds);
    let within = |(lo, hi): (i128, i128)| match values_of(node) {
        Some(values) => match values.bounds() {
            Some((min, max)) if lo < min || hi > max => Some((min, max)),
            Some(_) => Some((lo, hi)),
            // Under an open width a value is known only inside the range
            // every implementation's type holds: past it, a conversion may
            // have changed it and an unsigned result wrapped.
            // An open end ([`OPEN_BELOW`], [`OPEN_ABOVE`]) is the type's own
            // limit, whatever the width, so it is never outside it.
            None => values
                .guaranteed_bounds()
                .filter(|(min, max)| {
                    (lo == OPEN_BELOW || lo >= *min) && (hi == OPEN_ABOVE || hi <= *max)
                })
                .map(|_| (lo, hi)),
        },
        None => Some((lo, hi)),
    };
    // What is known of a node is checked against its type like anything
    // derived: a range a variable's value range carries over from a wider
    // value it was set from (`int x = u`), or a constant whose evaluation
    // ignores a narrowing cast (`(int)0x80000000u`), is the type's.
    if let Some(bounds) = known(node) {
        return within(bounds);
    }
    let operand = |field: &str| {
        node.child_by_field_name(field)
            .and_then(|child| value_bounds(&child, source, values_of, known))
    };
    let derived = match node.kind() {
        "parenthesized_expression" => {
            return node
                .named_child(0)
                .and_then(|inner| value_bounds(&inner, source, values_of, known));
        }
        "binary_expression" => {
            let operator = node
                .child_by_field_name("operator")
                .map(|op| get_node_text(&op, source));
            match operator {
                Some(op @ ("+" | "-" | "*")) => {
                    operand("left")
                        .zip(operand("right"))
                        .and_then(|((a, b), (c, d))| {
                            let (lo, hi) = match op {
                                "+" => (a.checked_add(c)?, b.checked_add(d)?),
                                "-" => (a.checked_sub(d)?, b.checked_sub(c)?),
                                _ => {
                                    let products = [
                                        a.checked_mul(c)?,
                                        a.checked_mul(d)?,
                                        b.checked_mul(c)?,
                                        b.checked_mul(d)?,
                                    ];
                                    (*products.iter().min()?, *products.iter().max()?)
                                }
                            };
                            within((lo, hi))
                        })
                }
                Some(op @ ("<<" | ">>")) => operand("left")
                    .zip(operand("right"))
                    .and_then(|(left, amount)| shift_bounds(op, left, amount, values_of(node)?))
                    .and_then(within),
                Some(op @ ("&" | "|" | "^")) => operand("left")
                    .zip(operand("right"))
                    .and_then(|(left, right)| bitwise_bounds(op, left, right))
                    .and_then(within),
                _ => None,
            }
        }
        "unary_expression" => {
            let operator = node
                .child_by_field_name("operator")
                .map(|op| get_node_text(&op, source));
            match operator {
                Some("-") => operand("argument")
                    .and_then(|(lo, hi)| within((hi.checked_neg()?, lo.checked_neg()?))),
                Some("+") => operand("argument").and_then(within),
                _ => None,
            }
        }
        "cast_expression" => operand("value").and_then(|(lo, hi)| {
            // An open end is the operand's type's limit, so it crosses only
            // into a type that holds every value of the operand's.
            let open = lo == OPEN_BELOW || hi == OPEN_ABOVE;
            let widens = || {
                let operand = node.child_by_field_name("value")?;
                let (from, to) = (values_of(&operand)?, values_of(node)?);
                Some(from == to || from.fit_in(to))
            };
            if open && widens() != Some(true) {
                return None;
            }
            within((lo, hi))
        }),
        _ => None,
    };
    derived.or_else(own)
}

/// Bounds on `x << k` or `x >> k`, from `x` in `left` and `k` in `amount`,
/// for a shift whose result, the promoted left operand, has the values
/// `result`. `None` when an amount may be negative or reach the width of
/// that type (undefined, INT34-C's), and for `<<` of a value that may be
/// negative (undefined too, C11 6.5.7p4).
///
/// A left shift of a non-negative value is `x * 2^k` while it stays in
/// range, and is computed as that product, so an open upper end
/// ([`OPEN_ABOVE`]) overflows `i128` and leaves the shift unbounded, as it
/// does a `*`, rather than losing its high bits. Past the type's range the
/// caller (`value_bounds`' `within`) widens the result to the whole type,
/// which is what keeps an overflowing shift from ever reading as in range.
/// A right shift of a non-negative value is `x / 2^k` (6.5.7p5); an open
/// upper end shifted right is a finite value past every type's guaranteed
/// range, which `within` refuses under an open width. Of a negative value it is
/// implementation-defined: the bounds cover both what an arithmetic shift
/// gives (`floor(x / 2^k)`) and what a logical one does (the unsigned
/// pattern shifted, at most `(2^N - 1) >> k`), which needs the type's exact
/// width `N`, so an open width leaves the shift unbounded.
fn shift_bounds(
    op: &str,
    (a, b): (i128, i128),
    (s0, s1): (i128, i128),
    result: IntegerValues,
) -> Option<(i128, i128)> {
    if s0 < 0 || s1 >= i128::from(result.width.min) {
        return None;
    }
    let (s0, s1) = (u32::try_from(s0).ok()?, u32::try_from(s1).ok()?);
    if op == "<<" {
        if a < 0 {
            return None;
        }
        return Some((a.checked_mul(1i128 << s0)?, b.checked_mul(1i128 << s1)?));
    }
    let lo = if a >= 0 { a >> s1 } else { a >> s0 };
    let arithmetic_hi = if b >= 0 { b >> s0 } else { b >> s1 };
    if a >= 0 {
        return Some((lo, arithmetic_hi));
    }
    let width = result.width.max.filter(|max| *max == result.width.min)?;
    let logical_hi = ((1i128 << width) - 1) >> s0;
    Some((lo.min(0), arithmetic_hi.max(logical_hi)))
}

/// Bounds on `x & y`, `x | y` or `x ^ y` when both operands are known to be
/// non-negative: an `&` is no greater than either, and an `|` or `^` sets no
/// bit above the highest either has. `None` when either may be negative,
/// whose bits the representation decides.
fn bitwise_bounds(op: &str, (a, b): (i128, i128), (c, d): (i128, i128)) -> Option<(i128, i128)> {
    if a < 0 || c < 0 {
        return None;
    }
    if op == "&" {
        return Some((0, b.min(d)));
    }
    let highest = b.max(d);
    let mask = if highest == 0 {
        0
    } else {
        let bits = 128 - highest.leading_zeros();
        if bits >= 127 {
            return None;
        }
        (1i128 << bits) - 1
    };
    let lo = if op == "|" { a.max(c) } else { 0 };
    Some((lo, mask))
}

/// How an operand compares with the most negative value of the signed
/// parameter type of rank `rank` under `facts`, for
/// [`guard_dominance::condition_excludes_value`]: `Equal` for that type's
/// `<limits.h>` minimum (`INT_MIN`, `LONG_MIN`, `LLONG_MIN`, which is that
/// value under every data model, C11 5.2.4.2.1), and otherwise by the value
/// `eval` gives the operand. Where the facts leave the minimum open, a value
/// is known to be above it only when it is no lower than the minimum every
/// implementation's type reaches (`IntFacts::guaranteed_range`).
///
/// [`guard_dominance::condition_excludes_value`]: crate::utility::cert_c::guard_dominance::condition_excludes_value
pub fn compare_with_minimum<'e>(
    rank: Rank,
    facts: IntFacts,
    source: &'e str,
    eval: &'e dyn Fn(&Node) -> Option<i64>,
) -> impl Fn(&Node) -> Option<std::cmp::Ordering> + 'e {
    let limit = match rank {
        Rank::Int => "INT_MIN",
        Rank::Long => "LONG_MIN",
        Rank::LongLong => "LLONG_MIN",
        _ => "",
    };
    let exact = facts.range(true, rank).map(|(lo, _)| lo);
    let (guaranteed, _) = facts.guaranteed_range(true, rank);
    move |operand: &Node| {
        if operand.kind() == "identifier" && get_node_text(operand, source) == limit {
            return Some(std::cmp::Ordering::Equal);
        }
        let value = i128::from(eval(operand)?);
        match exact {
            Some(minimum) => Some(value.cmp(&minimum)),
            None => (value >= guaranteed).then_some(std::cmp::Ordering::Greater),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether `abs` names the library's function at each `abs(` call of
    /// `code`, in source order; `external` says whether the project defines
    /// an `abs` with external linkage.
    fn library_at_each_call(code: &str, external: bool) -> Vec<bool> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let names = LibraryNames::of(
            &tree.root_node(),
            code,
            &["abs", "labs"],
            |name| external && name == "abs",
            &ProjectLibraryMacros::default(),
            None,
        );
        query::find_descendants_of_kind(tree.root_node(), "call_expression")
            .into_iter()
            .filter_map(|call| call.child_by_field_name("function"))
            .filter(|callee| get_node_text(callee, code) == "abs")
            .map(|callee| names.library_at("abs", callee.start_byte()))
            .collect()
    }

    #[test]
    fn a_file_macro_replaces_the_name_from_its_define_to_its_undef() {
        let code = "int a(int x) { return abs(x); }\n\
                    #define abs(v) my_abs(v)\n\
                    int b(int x) { return abs(x); }\n\
                    #undef abs\n\
                    int c(int x) { return abs(x); }\n\
                    #define abs my_abs\n\
                    int d(int x) { return abs(x); }\n";
        assert_eq!(
            library_at_each_call(code, false),
            vec![true, false, true, false]
        );
    }

    #[test]
    fn a_dead_or_conditional_definition_leaves_the_library_name() {
        let dead = "#if 0\n#define abs(v) my_abs(v)\n#endif\nint a(int x) { return abs(x); }\n";
        assert_eq!(library_at_each_call(dead, false), vec![true]);
        let conditional =
            "#ifdef OWN\n#define abs(v) my_abs(v)\n#endif\nint a(int x) { return abs(x); }\n";
        assert_eq!(library_at_each_call(conditional, false), vec![true]);
    }

    #[test]
    fn a_function_of_the_name_is_never_the_library_s() {
        let own = "static int abs(int v) { return v; }\nint a(int x) { return abs(x); }\n";
        assert_eq!(library_at_each_call(own, false), vec![false]);
        let plain = "int a(int x) { return abs(x); }\n";
        assert_eq!(library_at_each_call(plain, true), vec![false]);
        assert_eq!(library_at_each_call(plain, false), vec![true]);
    }
}
