//! Whether a guard already evaluated at a `strcpy(dst, src)` proves the copy
//! fits: `if (strlen(src) < sizeof(dst)) strcpy(dst, src);`, or
//! `if (strlen(src) >= sizeof dst) return; strcpy(dst, src);`.
//!
//! The copy writes `strlen(src) + 1` bytes, so a condition known to hold at
//! the call that gives `strlen(src) + 1 <= sizeof(dst)` rules the overflow
//! out. Read only from the AST and only by resolved declaration (ADR-0006):
//!
//! * the guard is one of [`guard_dominance::dominating_conditions_with_branches`]
//!   with the branch the call needs pinned down, a conjunct of it on the true
//!   branch (`a && b`) or a disjunct on the false branch (`if (a || b)
//!   return;`), with `!` read as the negation it is. A lone `if` whose arm
//!   ends in a standard noreturn call (`abort();`, `exit(1);`) is false past
//!   it too, when the settings trust the library's contract;
//! * its operands are `strlen(x)` and `sizeof(y)` / `sizeof y`, each possibly
//!   offset by an integer literal (`strlen(x) + 1 <= sizeof y`,
//!   `strlen(x) <= sizeof(y) - 1`), and the off-by-one forms
//!   (`strlen(x) <= sizeof y`) prove nothing;
//! * `x` names the object the call's source names, and `y` the object its
//!   destination names, which is an array declared in a `declaration` -- an
//!   array parameter is a pointer, whose `sizeof` says nothing about the
//!   buffer;
//! * the offsets cannot have wrapped in `size_t`: none on the length side
//!   is negative, a negative one on the room side needs a literal declared
//!   length that covers it (`char dst[0]` with `sizeof dst - 1` does not),
//!   and none exceeds a small bound;
//! * the guard holds in every configuration the copy is in (no conditional
//!   preprocessor arm holds the guard but not the copy), and no label or
//!   `case` between them lets control reach the copy past the guard;
//! * nothing after the proving comparison, later conjuncts of the same
//!   condition included, and before the call may change either object: a
//!   write that is not to a plain declared variable other than the source,
//!   `&` of either, any call other than `strlen` (a callee may write through
//!   an argument or through an alias of a global), any name that resolves to
//!   no declaration, enumeration constant or standard constant (a macro may
//!   expand to a write: `RESET_SRC;`), a name in type position that is no
//!   typedef in scope, no typedef a header the file can include declares
//!   and no standard type name (`T x;` with `#define T src = big; (void)`),
//!   any such name the file also defines as a macro, or inline asm; and the
//!   function never takes the source's address. A rejecting arm that
//!   control never falls out of (it ends in a `return`, `goto`, `break`,
//!   `continue` or trusted noreturn call that the file does not define as a
//!   macro, and no `break` or `continue` in it lands outside the construct
//!   holding the copy) runs nothing before the copy, so it is left out:
//!   `if (strlen(src) >= sizeof dst) { log(); errno = ERANGE; return -1; }`.
//!
//! Not modelled: a write to the source from outside the function's own code
//! between guard and copy -- another thread, or a signal handler. Every write
//! the function itself makes there is refused unless it is to a plain
//! declared variable other than the source, so a write through an alias of
//! the source pointer or of its buffer, or one spelled through a macro, is
//! refused too. A name is classified by what it is declared as: `strlen` by
//! its spelling, an enumeration constant, standard constant, typedef or
//! standard type name by its declaration or reserved spelling. A macro this
//! file defines by such a name (`#define exit(c) stub_exit(c)`, `#define
//! STATUS_OK (src = big, 0)`) is what it expands to, so it is refused; one
//! only a header defines, and a macro redefining `strlen`, are not
//! modelled. A typedef counts when this file or a header in its include
//! closure declares it ([`HeaderTypedefs`]); a header that also defines a
//! macro by that name is not modelled. `NULL` is read as the null constant
//! the parser makes of it, even where the file redefines it.
//! Conservative: a write to an undeclared name between guard and copy
//! (`errno = 0;` outside a rejecting arm) withdraws the credit, as does a
//! type name no header the file can include declares, or one a `-D` macro
//! supplies.

use super::ast_utils::{self, get_node_text};
use super::expr_type;
use super::guard_dominance;
use super::library_effects;
use super::nonzero_facts::Between;
use crate::analyze::context::{typedef_visible, IncludeClosure, ProjectContext};
use crate::analyze::noreturn;
use crate::settings::AnalysisSettings;
use lang_parsing_substrate::query;
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use tree_sitter::Node;

/// The typedefs the headers a file can include declare, for a rule to keep
/// per scan: give it the project with [`Self::set_project`] and each file
/// with [`Self::set_file`]. A typedef counts by [`typedef_visible`]: in this
/// file or in a header its include closure holds (ADR-0006: a typedef in a
/// header another file includes declares nothing here).
#[derive(Default)]
pub struct HeaderTypedefs {
    by_file: Arc<HashMap<String, HashSet<String>>>,
    edges: Arc<HashMap<String, Vec<String>>>,
    file: Option<(std::path::PathBuf, String)>,
    closure: OnceCell<Option<IncludeClosure>>,
}

impl HeaderTypedefs {
    /// Read the project's typedefs by file and its include graph.
    pub fn set_project(&mut self, context: &ProjectContext) {
        self.by_file = Arc::clone(&context.typedef_names_by_file);
        self.edges = Arc::clone(&context.include_edges);
        self.closure = OnceCell::new();
    }

    /// Start on the file at `path`, whose include closure is walked the
    /// first time a name is asked about.
    pub fn set_file(&mut self, path: &Path) {
        let real = crate::analyze::compile_commands::real_path(path);
        self.file = Some((path.to_path_buf(), real));
        self.closure = OnceCell::new();
    }

    /// Whether this file or a header it can include declares a typedef
    /// `name`; false when the file is unknown.
    fn declares(&self, name: &str) -> bool {
        let Some((path, real)) = &self.file else {
            return false;
        };
        let closure = self
            .closure
            .get_or_init(|| IncludeClosure::of(&self.edges, path))
            .as_ref();
        typedef_visible(&self.by_file, real, closure, name)
    }
}

/// True when `call`, a `strcpy(dst, src)` call expression, is governed by a
/// guard proving `strlen(src) + 1 <= sizeof(dst)` for the same two objects,
/// with neither of them changed between the guard and the call.
///
/// `settings` decides whether a call to a standard noreturn function
/// (`abort()`, `exit(1)`) ends a rejecting arm; without them it does not.
/// `typedefs` holds the typedefs the file's headers declare, so a type name
/// only such a header declares is no macro use; without it such a name is.
pub fn strcpy_fits_by_length_guard(
    call: &Node,
    source: &str,
    settings: Option<&AnalysisSettings>,
    typedefs: Option<&HeaderTypedefs>,
) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let operands: Vec<Node> = args.named_children(&mut cursor).collect();
    let [dst, src] = operands.as_slice() else {
        return false;
    };
    let dst = guard_dominance::strip_arg_wrappers(dst);
    let src = guard_dominance::strip_arg_wrappers(src);
    let (Some(dst_decl), Some(src_decl)) =
        (declarator_id(&dst, source), declarator_id(&src, source))
    else {
        return false;
    };
    let Some(dst_len) = array_object_length(&dst, source) else {
        return false;
    };
    let Some(func) = ast_utils::find_containing_function(call) else {
        return false;
    };
    let objects = Objects {
        dst: dst_decl,
        src: src_decl,
        dst_len,
    };
    if address_of_source_taken(&func, &objects, source) {
        return false;
    }
    // A statement control cannot fall out of because it calls a standard
    // noreturn function, when the settings trust the library's contract.
    let ends_path = |stmt: &Node| {
        settings.is_some()
            && stmt.kind() == "expression_statement"
            && stmt.named_child(0).is_some_and(|e| {
                let e = strip_parens(&e);
                e.kind() == "call_expression"
                    && noreturn::calls_stdlib_noreturn(&e, source, settings)
                    // `#define exit(c) mock_exit(c)`, a test stub, returns.
                    && !e.child_by_field_name("function").is_some_and(|f| {
                        file_defines_macro(&f, get_node_text(&strip_parens(&f), source), source)
                    })
            })
    };
    guard_dominance::dominating_conditions_with_branches(call)
        .into_iter()
        .any(|(cond, branch)| {
            let branch = branch.or_else(|| past_noreturn_exit(&cond, call, &ends_path));
            let Some(proof) =
                branch.and_then(|truth| proving_comparison(&cond, truth, &objects, source))
            else {
                return false;
            };
            let skipped = (branch == Some(false))
                .then(|| exiting_rejection(&cond, call, &ends_path))
                .flatten();
            in_every_configuration_of(&cond, call)
                && !entered_between(&func, &cond, call)
                && !touched_between(&func, &proof, call, skipped, &objects, typedefs, source)
        })
}

/// The declarations the destination and source names resolve to at the call,
/// and the destination's declared length when it is an integer literal.
struct Objects {
    dst: usize,
    src: usize,
    dst_len: Option<i64>,
}

/// The id of the declarator `node`, an identifier, resolves to.
fn declarator_id(node: &Node, source: &str) -> Option<usize> {
    if !matches!(node.kind(), "identifier" | "type_identifier") {
        return None;
    }
    let name = get_node_text(node, source);
    ast_utils::resolve_identifier_declarator(node, name, source).map(|(_, d)| d.id())
}

/// `Some` when the identifier `node` names an array object, so `sizeof` of
/// it is the buffer's size: declared with an array declarator in a
/// `declaration` that is not a parameter's. A parameter is adjusted to a
/// pointer, whether declared in a prototype or in an old-style definition's
/// declaration list (a `declaration` whose parent is the
/// `function_definition`). Inside, the declared length when it is an integer
/// literal: `Some(16)` for `buf[16]`, `None` for `buf[N]` or `buf[]`.
fn array_object_length(node: &Node, source: &str) -> Option<Option<i64>> {
    let name = get_node_text(node, source);
    let (decl, declarator) = ast_utils::resolve_identifier_declarator(node, name, source)?;
    let is_object = decl.kind() == "declaration"
        && decl
            .parent()
            .is_none_or(|p| p.kind() != "function_definition");
    if !is_object {
        return None;
    }
    let array = name_array_declarator(&declarator)?;
    Some(
        array
            .child_by_field_name("size")
            .and_then(|size| integer_literal(&size, source)),
    )
}

/// The array declarator applied to the name itself: `buf[16]` or
/// `buf[16] = "x"`, not `*bufs[4]` (an array of pointers, whose `sizeof` is
/// not a string's room) or `(*p)[16]` (a pointer to an array).
fn name_array_declarator<'a>(declarator: &Node<'a>) -> Option<Node<'a>> {
    let mut d = *declarator;
    if d.kind() == "init_declarator" {
        d = d.child_by_field_name("declarator")?;
    }
    (d.kind() == "array_declarator"
        && d.child_by_field_name("declarator")
            .is_some_and(|inner| inner.kind() == "identifier"))
    .then_some(d)
}

/// The comparison in `cond`, known to have evaluated to `truth` at the call,
/// that gives `strlen(src) + 1 <= sizeof(dst)`, if one does. What runs
/// after that comparison, later in the same condition included, is what may
/// undo it.
fn proving_comparison<'a>(
    cond: &Node<'a>,
    truth: bool,
    objects: &Objects,
    source: &str,
) -> Option<Node<'a>> {
    let cond = guard_dominance::strip_arg_wrappers(cond);
    match cond.kind() {
        "unary_expression" => {
            let is_not = cond
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "!");
            if !is_not {
                return None;
            }
            let arg = cond.child_by_field_name("argument")?;
            proving_comparison(&arg, !truth, objects, source)
        }
        "binary_expression" => {
            let left = cond.child_by_field_name("left")?;
            let op = cond.child_by_field_name("operator")?;
            let right = cond.child_by_field_name("right")?;
            match (op.kind(), truth) {
                ("&&", true) | ("||", false) => proving_comparison(&left, truth, objects, source)
                    .or_else(|| proving_comparison(&right, truth, objects, source)),
                ("<" | "<=" | ">" | ">=", _) => {
                    comparison_proves_fit(&left, op.kind(), &right, truth, objects, source)
                        .then_some(cond)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// One operand of a guard: which of the two lengths it is, plus a literal
/// offset.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Base {
    /// `strlen` of the source.
    Length,
    /// `sizeof` of the destination.
    Room,
}

/// Whether `left op right`, evaluated to `truth`, gives
/// `strlen(src) + 1 <= sizeof(dst)`.
fn comparison_proves_fit(
    left: &Node,
    op: &str,
    right: &Node,
    truth: bool,
    objects: &Objects,
    source: &str,
) -> bool {
    let (Some((lb, lo)), Some((rb, ro))) =
        (term(left, objects, source), term(right, objects, source))
    else {
        return false;
    };
    // Put the length on the left: `sizeof y > strlen(x)` is `strlen(x) < sizeof y`.
    let (op, a, c) = match (lb, rb) {
        (Base::Length, Base::Room) => (op, lo, ro),
        (Base::Room, Base::Length) => (mirror(op), ro, lo),
        _ => return false,
    };
    // The relation that holds at the call: the comparison, or its negation.
    let holds = if truth { op } else { negate(op) };
    // The arithmetic is size_t's. `strlen(s) - k` wraps for a short source,
    // so a length side offset must not be negative. `sizeof d - k` wraps
    // below `k`, so a negative room side offset needs the declared length to
    // be a literal that keeps the room side at least zero, and at least one
    // for `<=`, whose credit below needs `c - a <= -1` and so `c < 0`.
    if a < 0 {
        return false;
    }
    if c < 0 {
        let floor = -c + i64::from(holds == "<=");
        if objects.dst_len.is_none_or(|len| len < floor) {
            return false;
        }
    }
    // strlen + a  holds  sizeof + c. The copy needs strlen + 1 <= sizeof.
    match holds {
        // strlen + 1 <= sizeof + (c - a)
        "<" => c - a <= 0,
        // strlen + 1 <= sizeof + (c - a) + 1
        "<=" => c - a <= -1,
        _ => false,
    }
}

fn mirror(op: &str) -> &'static str {
    match op {
        "<" => ">",
        "<=" => ">=",
        ">" => "<",
        _ => "<=",
    }
}

fn negate(op: &str) -> &'static str {
    match op {
        "<" => ">=",
        "<=" => ">",
        ">" => "<=",
        _ => "<",
    }
}

/// The largest offset a guard term is read with. Far below any `size_t`, so
/// the offset arithmetic, done here in `i64`, cannot have wrapped in the
/// program on a 32-bit target either.
const MAX_OFFSET: i64 = 4096;

/// `strlen(src)` or `sizeof(dst)` plus an integer literal: `strlen(s) + 1`,
/// `1 + strlen(s)`, `sizeof buf - 1`. Offsets past [`MAX_OFFSET`] either way
/// read as no term.
fn term(node: &Node, objects: &Objects, source: &str) -> Option<(Base, i64)> {
    let (base, offset) = term_unbounded(node, objects, source)?;
    (offset.abs() <= MAX_OFFSET).then_some((base, offset))
}

fn term_unbounded(node: &Node, objects: &Objects, source: &str) -> Option<(Base, i64)> {
    let node = strip_parens(node);
    if node.kind() == "binary_expression" {
        let left = node.child_by_field_name("left")?;
        let right = node.child_by_field_name("right")?;
        let op = node.child_by_field_name("operator")?;
        let bounded = |k: i64| (k.abs() <= MAX_OFFSET).then_some(k);
        return match op.kind() {
            "+" => {
                if let Some(k) = integer_literal(&right, source).and_then(bounded) {
                    let (b, o) = term_unbounded(&left, objects, source)?;
                    Some((b, o.checked_add(k)?))
                } else {
                    let k = integer_literal(&left, source).and_then(bounded)?;
                    let (b, o) = term_unbounded(&right, objects, source)?;
                    Some((b, o.checked_add(k)?))
                }
            }
            "-" => {
                let k = integer_literal(&right, source).and_then(bounded)?;
                let (b, o) = term_unbounded(&left, objects, source)?;
                Some((b, o.checked_sub(k)?))
            }
            _ => None,
        };
    }
    if is_strlen_of(&node, objects.src, source) {
        return Some((Base::Length, 0));
    }
    if is_sizeof_of(&node, objects.dst, source) {
        return Some((Base::Room, 0));
    }
    None
}

/// `strlen(x)` where `x` resolves to the declarator `src`.
fn is_strlen_of(node: &Node, src: usize, source: &str) -> bool {
    if node.kind() != "call_expression" {
        return false;
    }
    let callee_is_strlen = node
        .child_by_field_name("function")
        .is_some_and(|f| f.kind() == "identifier" && get_node_text(&f, source) == "strlen");
    if !callee_is_strlen {
        return false;
    }
    let Some(args) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let operands: Vec<Node> = args.named_children(&mut cursor).collect();
    let [arg] = operands.as_slice() else {
        return false;
    };
    declarator_id(&guard_dominance::strip_arg_wrappers(arg), source) == Some(src)
}

/// `sizeof(y)` or `sizeof y` where `y` resolves to the declarator `dst`.
/// `sizeof(y)` may parse as a type name; the name is resolved the same way.
fn is_sizeof_of(node: &Node, dst: usize, source: &str) -> bool {
    if node.kind() != "sizeof_expression" {
        return false;
    }
    let operand = if let Some(value) = node.child_by_field_name("value") {
        strip_parens(&value)
    } else if let Some(ty) = node.child_by_field_name("type") {
        // `sizeof(dst)` read as a type descriptor holding one type_identifier.
        let mut cursor = ty.walk();
        let parts: Vec<Node> = ty.named_children(&mut cursor).collect();
        match parts.as_slice() {
            [only]
                if only.kind() == "type_identifier"
                    && ty.child_by_field_name("declarator").is_none() =>
            {
                *only
            }
            _ => return false,
        }
    } else {
        return false;
    };
    declarator_id(&operand, source) == Some(dst)
}

fn strip_parens<'a>(node: &Node<'a>) -> Node<'a> {
    let mut n = *node;
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(inner) => n = inner,
            None => break,
        }
    }
    n
}

/// A decimal, hex or octal integer literal, suffixes allowed, with the sign
/// tree-sitter may fold into it (`sizeof d + -20`) read before the base:
/// `-012` is -10.
fn integer_literal(node: &Node, source: &str) -> Option<i64> {
    let node = strip_parens(node);
    if node.kind() != "number_literal" {
        return None;
    }
    let text = get_node_text(&node, source)
        .trim()
        .trim_end_matches(['u', 'U', 'l', 'L'])
        .to_ascii_lowercase();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, text.strip_prefix('+').unwrap_or(&text).trim_start()),
    };
    let magnitude = if let Some(hex) = digits.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else if let Some(octal) = digits.strip_prefix('0').filter(|rest| !rest.is_empty()) {
        i64::from_str_radix(octal, 8).ok()
    } else {
        digits.parse::<i64>().ok()
    }?;
    Some(if negative { -magnitude } else { magnitude })
}

/// Whether the guard holds in every configuration the copy is in: each
/// conditional preprocessor arm holding `cond` also holds `call`. A guard
/// only under `#ifdef CHECK` leaves the build without `CHECK` unguarded
/// (ADR-0010).
fn in_every_configuration_of(cond: &Node, call: &Node) -> bool {
    let mut current = *cond;
    while let Some(parent) = current.parent() {
        if parent.kind() == "function_definition" {
            break;
        }
        let is_arm = matches!(
            parent.kind(),
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" | "preproc_else"
        );
        if is_arm && !spans(&parent, call) {
            return false;
        }
        current = parent;
    }
    true
}

/// Whether control can enter between the guard and the call without
/// evaluating the guard: a label or `case` that starts after the guard
/// begins and no later than the call, as one enclosing the call but not the
/// guard does, or one past an exiting guard.
fn entered_between(func: &Node, cond: &Node, call: &Node) -> bool {
    let (from, to) = (cond.start_byte(), call.start_byte());
    query::find_first_descendant(*func, |n| {
        matches!(n.kind(), "labeled_statement" | "case_statement")
            && n.start_byte() > from
            && n.start_byte() <= to
    })
    .is_some()
}

/// Whether the function takes the address of the source, or of part of it,
/// anywhere: `char **pp = &src;` before the guard lets `*pp = other;` after
/// it change what the copy reads, without naming `src`.
fn address_of_source_taken(func: &Node, objects: &Objects, source: &str) -> bool {
    query::find_first_descendant(*func, |n| {
        n.kind() == "pointer_expression"
            && n.child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "&")
            && n.child_by_field_name("argument").is_some_and(|arg| {
                root_identifier(&arg)
                    .is_some_and(|id| declarator_id(&id, source) == Some(objects.src))
            })
    })
    .is_some()
}

/// `Some(false)` for a lone `if` before `call` whose consequence ends in a
/// call `ends_path` accepts (`if (strlen(src) >= sizeof dst) abort();`):
/// [`guard_dominance::dominating_condition_branch`]'s reading of a lone
/// exiting `if`, which counts only jumps as exits, with the noreturn calls
/// the settings trust counted too. Not for an `else if`, which a site after
/// the chain may reach without evaluating.
fn past_noreturn_exit(cond: &Node, call: &Node, ends_path: &dyn Fn(&Node) -> bool) -> Option<bool> {
    let statement = cond.parent()?;
    let lone_if = statement.kind() == "if_statement"
        && statement
            .child_by_field_name("condition")
            .is_some_and(|c| c.id() == cond.id())
        && !statement
            .parent()
            .is_some_and(|g| matches!(g.kind(), "else_clause" | "if_statement"))
        && statement.child_by_field_name("alternative").is_none();
    let arm = statement.child_by_field_name("consequence")?;
    (lone_if && !spans(&arm, call) && guard_dominance::always_diverges_with(&arm, ends_path))
        .then_some(false)
}

/// The byte span of the arm a false guard skips, when control never falls
/// out of that arm: `if (strlen(src) >= sizeof dst) { log(); return
/// -EINVAL; }`. Nothing in it runs before a copy past the `if`, so what it
/// writes or calls cannot change the objects the copy reads. The arm must
/// end in a `return`, `goto`, `break`, `continue` or a call `ends_path`
/// accepts ([`guard_dominance::always_diverges_with`]), and no `break` or
/// `continue` in it may continue at a loop or `switch` that does not hold
/// the copy; a label in it is refused by [`entered_between`] as any label
/// between guard and copy is.
fn exiting_rejection(
    cond: &Node,
    call: &Node,
    ends_path: &dyn Fn(&Node) -> bool,
) -> Option<(usize, usize)> {
    let mut condition = *cond;
    while let Some(parent) = condition.parent() {
        if parent.kind() != "parenthesized_expression" {
            break;
        }
        condition = parent;
    }
    let statement = condition.parent()?;
    let is_condition = statement.kind() == "if_statement"
        && statement
            .child_by_field_name("condition")
            .is_some_and(|c| c.id() == condition.id());
    if !is_condition {
        return None;
    }
    let arm = statement.child_by_field_name("consequence")?;
    (!spans(&arm, call)
        && guard_dominance::always_diverges_with(&arm, ends_path)
        && !escapes(&arm, call))
    .then(|| (arm.start_byte(), arm.end_byte()))
}

/// Whether a `break` or `continue` in `arm` continues outside it at a loop
/// or `switch` that does not hold `call`. One whose target holds the call
/// either skips the call or runs the guard again before it.
fn escapes(arm: &Node, call: &Node) -> bool {
    query::find_first_descendant(*arm, |n| {
        let is_break = n.kind() == "break_statement";
        if !is_break && n.kind() != "continue_statement" {
            return false;
        }
        let mut current = n;
        while let Some(parent) = current.parent() {
            let catches = matches!(
                parent.kind(),
                "while_statement" | "do_statement" | "for_statement"
            ) || (is_break && parent.kind() == "switch_statement");
            if catches {
                return !spans(&arm, &parent) && !spans(&parent, call);
            }
            if parent.kind() == "function_definition" {
                return true;
            }
            current = parent;
        }
        true
    })
    .is_some()
}

fn spans(outer: &Node, inner: &Node) -> bool {
    inner.start_byte() >= outer.start_byte() && inner.end_byte() <= outer.end_byte()
}

/// Whether anything between `proof`, the comparison that proved the fit,
/// and `call` may change the source or the destination: a write that is not
/// to a plain variable other than the source (a write through a pointer or
/// into an element or member may reach the source's buffer through an
/// alias), the address of either taken, or a call other than `strlen`.
fn touched_between(
    func: &Node,
    proof: &Node,
    call: &Node,
    skipped: Option<(usize, usize)>,
    objects: &Objects,
    typedefs: Option<&HeaderTypedefs>,
    source: &str,
) -> bool {
    let between = Between::new(proof, call, source);
    let in_skipped =
        |n: &Node| skipped.is_some_and(|(lo, hi)| n.start_byte() >= lo && n.start_byte() < hi);
    let rooted_at_object = |operand: Option<Node>| {
        operand.is_some_and(|op| {
            root_identifier(&op).is_some_and(|id| {
                let d = declarator_id(&id, source);
                d == Some(objects.src) || d == Some(objects.dst)
            })
        })
    };
    let may_write_source = |operand: Option<Node>| {
        operand.is_some_and(|op| {
            let op = guard_dominance::strip_arg_wrappers(&op);
            op.kind() != "identifier"
                || declarator_id(&op, source).is_none()
                || rooted_at_object(Some(op))
        })
    };
    // A name that resolves to no declaration is a macro or an undeclared
    // library object, and may expand to a write of either object
    // (`#define RESET_SRC (src = big)` used as a statement). Only the
    // `strlen` callee is known. An enumeration constant or standard
    // constant is known too, unless the file defines a macro by its name.
    let macros = OnceCell::new();
    let defines_macro = |n: &Node, name: &str| {
        macros
            .get_or_init(|| file_macro_names(n, source))
            .contains(name)
    };
    let unresolved_name = |n: &Node| {
        let strlen_callee = get_node_text(n, source) == "strlen"
            && n.parent().is_some_and(|p| {
                p.kind() == "call_expression"
                    && p.child_by_field_name("function")
                        .is_some_and(|f| f.id() == n.id())
            });
        let name = get_node_text(n, source);
        !strlen_callee
            && declarator_id(n, source).is_none()
            && ((!ast_utils::enumerator_in_scope(n, name, source)
                && library_effects::standard_object_name(name).is_none())
                || defines_macro(n, name))
    };
    // The same for a name in type position, which a macro may hide a write
    // in (`#define T src = big; (void)` then `T x;`): it must resolve to a
    // typedef in scope or one a header this file can include declares, or
    // be a
    // standard type name, and not be a macro the file defines. A struct,
    // union or enum tag is no macro use.
    let header_typedef = |name: &str| typedefs.is_some_and(|t| t.declares(name));
    let unresolved_type = |n: &Node| {
        let tag = n.parent().is_some_and(|p| {
            matches!(
                p.kind(),
                "struct_specifier" | "union_specifier" | "enum_specifier"
            )
        });
        let name = get_node_text(n, source);
        !tag && declarator_id(n, source).is_none()
            && ((ast_utils::typedef_definition_in_scope(n, name, source).is_none()
                && !header_typedef(name)
                && !standard_type_name(name))
                || defines_macro(n, name))
    };
    query::find_first_descendant(*func, |n| {
        between.holds(&n)
            && !in_skipped(&n)
            && match n.kind() {
                "assignment_expression" => may_write_source(n.child_by_field_name("left")),
                "update_expression" => may_write_source(n.child_by_field_name("argument")),
                "pointer_expression" => {
                    n.child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "&")
                        && rooted_at_object(n.child_by_field_name("argument"))
                }
                "call_expression" => !n.child_by_field_name("function").is_some_and(|f| {
                    f.kind() == "identifier" && get_node_text(&f, source) == "strlen"
                }),
                "identifier" => unresolved_name(&n),
                "type_identifier" => unresolved_type(&n),
                // An output operand or a "memory" clobber writes what the
                // asm names, which the AST does not say.
                "gnu_asm_expression" => true,
                _ => false,
            }
    })
    .is_some()
}

/// A type name the standard headers declare
/// ([`expr_type::is_standard_typedef_name`]), or any `_t` name, a suffix
/// POSIX reserves for types.
fn standard_type_name(name: &str) -> bool {
    name.ends_with("_t") || expr_type::is_standard_typedef_name(name)
}

/// Whether the file holding `node` defines a macro named `name`, in any arm.
fn file_defines_macro(node: &Node, name: &str, source: &str) -> bool {
    let root = ast_utils::tree_root(node);
    query::find_first_descendant(root, |n| {
        matches!(n.kind(), "preproc_def" | "preproc_function_def")
            && n.child_by_field_name("name")
                .is_some_and(|m| get_node_text(&m, source) == name)
    })
    .is_some()
}

/// The names the file holding `node` defines a macro by, in any arm.
fn file_macro_names<'s>(node: &Node, source: &'s str) -> HashSet<&'s str> {
    let mut names = HashSet::new();
    let mut stack = vec![ast_utils::tree_root(node)];
    while let Some(n) = stack.pop() {
        if matches!(n.kind(), "preproc_def" | "preproc_function_def") {
            if let Some(m) = n.child_by_field_name("name") {
                names.insert(get_node_text(&m, source));
            }
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    names
}

/// The identifier an lvalue is rooted at: `buf` for `buf`, `buf[i]`,
/// `*buf`, `buf.f`, `(buf)`, `(char *)buf`.
fn root_identifier<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    let mut n = guard_dominance::strip_arg_wrappers(node);
    loop {
        let next = match n.kind() {
            "identifier" => return Some(n),
            "subscript_expression" => n.child_by_field_name("argument"),
            "field_expression" => n.child_by_field_name("argument"),
            "pointer_expression" => n.child_by_field_name("argument"),
            _ => return None,
        }?;
        n = guard_dominance::strip_arg_wrappers(&next);
    }
}
