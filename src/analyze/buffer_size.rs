//! Shared buffer-size analysis API.
//!
//! Buffer-size reasoning ("how many elements / bytes does this allocation
//! hold?") was historically duplicated across rules: ARR30-C carried an
//! AST-driven [`BufferInfo`]/[`BufferSize`] model plus a family of
//! size-expression parsers, while STR31-C re-implemented overlapping
//! malloc/calloc/alloca arithmetic with its own inline regex blocks. This
//! module is the single home for that machinery so future false-positive
//! work builds on one API instead of accreting into the
//! individual rule files.
//!
//! The parsers here are pure functions over the textual argument of an
//! allocation call (e.g. the `"5 * sizeof(int)"` inside `malloc(...)`). They
//! make the same fixed-width assumptions ARR30-C always has (typical 64-bit
//! Linux: `int` = 4, pointer = 8, …); see [`extract_sizeof_value`].

/// Information about a buffer (array or dynamically allocated memory).
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct BufferInfo {
    /// The buffer's variable name.
    pub name: String,
    /// The buffer's size, in whatever form it could be determined.
    pub size: BufferSize,
    /// Textual element type (e.g. `"int"`).
    pub element_type: String,
    /// Line the buffer was declared/allocated on.
    pub allocation_line: usize,
    /// Raw allocation byte count (for byte-level comparisons).
    pub alloc_bytes: Option<usize>,
}

/// Represents the size of a buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum BufferSize {
    /// `char arr[10]`
    Static(usize),
    /// `malloc(10 * sizeof(int))` — element count
    DynamicCalculated(usize),
    /// `malloc(size)` — variable expression
    Dynamic(String),
    /// VLA: `int arr[n]` — symbolic size
    Symbolic(String),
    /// Size could not be determined.
    Unknown,
}

/// Evaluate a two-operand `A op B` arithmetic expression where `op` is `+`
/// or `-`. Returns `None` for anything more complex (more than two operands,
/// multiplication, leading minus, non-numeric operands).
///
/// Mirrors ARR30-C's historical `evaluate_simple_arithmetic`.
pub fn evaluate_simple_arithmetic(expr: &str) -> Option<isize> {
    let expr = expr.trim();

    // Handle "A - B"
    if expr.contains('-') && !expr.starts_with('-') {
        let parts: Vec<&str> = expr.split('-').collect();
        if parts.len() == 2 {
            let a: isize = parts[0].trim().parse().ok()?;
            let b: isize = parts[1].trim().parse().ok()?;
            return Some(a - b);
        }
    }

    // Handle "A + B"
    if expr.contains('+') {
        let parts: Vec<&str> = expr.split('+').collect();
        if parts.len() == 2 {
            let a: isize = parts[0].trim().parse().ok()?;
            let b: isize = parts[1].trim().parse().ok()?;
            return Some(a + b);
        }
    }

    None
}

/// Extract a non-negative numeric value from a size sub-expression, tolerating
/// surrounding parentheses and simple `A + B`/`A - B` arithmetic.
pub fn extract_numeric_value(s: &str) -> Option<usize> {
    let trimmed = s.trim();
    // Strip outer parentheses: "(10+1)" → "10+1"
    let inner = if trimmed.starts_with('(') && trimmed.ends_with(')') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    // Try direct parse first
    if let Ok(v) = inner.parse() {
        return Some(v);
    }
    // Try evaluating simple arithmetic (e.g., "10+1")
    let result = evaluate_simple_arithmetic(inner)?;
    if result >= 0 {
        Some(result as usize)
    } else {
        None
    }
}

/// Canonical `type name -> byte size` lookup for a single, already-extracted
/// C type name (e.g. `"int"`, `"unsigned long"`, `"int64_t"` — the trimmed
/// inner text of a `sizeof(TYPE)` expression, not the whole expression).
/// A trailing `*` (pointer type) always resolves to 8 regardless of the
/// pointee. Returns `None` for a type this table has no fixed-width answer
/// for (structs, unions, unrecognised typedefs — callers decide their own
/// fallback). Assumes a typical 64-bit Linux target throughout (`long` = 8,
/// pointer = 8, `int` = 4, ...).
///
/// This is the single home for a `type_name -> byte size` table that used
/// to be reimplemented independently by `extract_sizeof_value` (below),
/// ARR38-C's `sizeof_type`, and `size_analysis::find_element_size` — each
/// with slightly different coverage and, in ARR38-C's case, a benchmark-
/// specific `"twoIntsStruct" => 8` entry that has no place in a shared
/// primitive.
pub fn sizeof_type_bytes(type_name: &str) -> Option<usize> {
    let t = type_name.trim();
    if t.ends_with('*') {
        return Some(8);
    }
    match t {
        "int64_t" | "uint64_t" => Some(8),
        "int32_t" | "uint32_t" => Some(4),
        "int16_t" | "uint16_t" => Some(2),
        "int8_t" | "uint8_t" => Some(1),
        "size_t" => Some(8),
        "wchar_t" => Some(4),
        "long long" | "unsigned long long" | "signed long long" => Some(8),
        "long" | "unsigned long" | "signed long" => Some(8),
        "int" | "unsigned int" | "signed int" => Some(4),
        "char" | "unsigned char" | "signed char" => Some(1),
        "short" | "unsigned short" | "signed short" => Some(2),
        "float" => Some(4),
        "double" => Some(8),
        _ => None,
    }
}

/// Ordered so a longer/more-specific type name is checked before a shorter
/// substring it contains (e.g. `"int64_t"` before `"int"`) — needed only by
/// [`extract_sizeof_value`]'s whole-expression substring-scan fallback.
/// [`sizeof_type_bytes`]'s exact-match lookup has no such ordering hazard.
const TYPE_SIZE_SUBSTRING_ORDER: &[(&str, usize)] = &[
    ("int64_t", 8),
    ("uint64_t", 8),
    ("int32_t", 4),
    ("uint32_t", 4),
    ("int16_t", 2),
    ("uint16_t", 2),
    ("int8_t", 1),
    ("uint8_t", 1),
    ("size_t", 8),
    ("wchar_t", 4),
    ("long long", 8),
    ("long", 8),
    ("int", 4),
    ("char", 1),
    ("short", 2),
    ("float", 4),
    ("double", 8),
];

/// Resolve the byte size of a `sizeof(TYPE)` sub-expression using fixed-width
/// assumptions (typical 64-bit Linux). Returns `None` if `s` contains no
/// `sizeof`, and falls back to pointer size (8) for unrecognised types.
pub fn extract_sizeof_value(s: &str) -> Option<usize> {
    if !s.contains("sizeof") {
        return None;
    }

    // Preferred path: extract the exact type text between `sizeof(` and `)`
    // and resolve it via the canonical exact-match table.
    if let Some(after_sizeof) = s.split_once("sizeof(").map(|(_, rest)| rest) {
        if let Some(type_name) = after_sizeof.split(')').next() {
            if let Some(size) = sizeof_type_bytes(type_name) {
                return Some(size);
            }
        }
    }

    // Fallback: whole-expression substring scan, for `sizeof(...)` text the
    // exact-match extraction above didn't handle cleanly (e.g. unusual
    // whitespace around the parentheses).
    for (type_name, size) in TYPE_SIZE_SUBSTRING_ORDER {
        if s.contains(type_name) {
            return Some(*size);
        }
    }

    // Default to pointer size if we can't determine
    Some(8)
}

/// Allocation function names whose first (or count) argument gives an
/// element-count buffer size. Includes the Juliet `ALLOCA` macro alias.
pub const ALLOC_FUNCTIONS: &[&str] =
    &["malloc", "calloc", "realloc", "alloca", "_alloca", "ALLOCA"];

/// Resolve the element-count buffer size of an allocation call from its
/// callee name and raw argument text. `calloc(n, sz)` uses the first argument;
/// every other allocator uses the whole argument expression. Returns `None`
/// when the size is not a compile-time constant element count.
pub fn alloc_call_element_count(func_name: &str, args_text: &str) -> Option<usize> {
    // calloc(nmemb, size): the element count is the first argument.
    let size_expr = if func_name == "calloc" {
        args_text.split(',').next().unwrap_or(args_text)
    } else {
        args_text
    };
    match calculate_malloc_size(size_expr)? {
        BufferSize::Static(n) | BufferSize::DynamicCalculated(n) => Some(n),
        _ => None,
    }
}

/// Calculate the element-count size from a malloc/calloc/realloc argument
/// expression. For `N * sizeof(T)` this returns the element count `N`, not
/// the byte total (see [`calculate_alloc_bytes`] for bytes).
pub fn calculate_malloc_size(malloc_args: &str) -> Option<BufferSize> {
    let trimmed = malloc_args.trim();

    // Pattern 1: Simple number - malloc(100)
    if let Some(size) = extract_numeric_value(trimmed) {
        return Some(BufferSize::DynamicCalculated(size));
    }

    // Pattern 1.5: (A op B) * sizeof(TYPE) — a parenthesized two-operand
    // arithmetic expression immediately multiplied by a sizeof, e.g.
    // malloc((N*M) * sizeof(int)) or malloc((N+1) * sizeof(char)). Handled
    // before Pattern 2's naive split-on-first-'*', which mis-splits on the
    // operator INSIDE the parens when it is itself '*' — this
    // pattern only fires where Pattern 2 would otherwise fall through to
    // `Dynamic` (the '+'/'-' cases already succeed via Pattern 2's
    // extract_numeric_value/evaluate_simple_arithmetic fallback), so it is
    // purely additive.
    if let Some(caps) = regex::Regex::new(r"^\(\s*(\d+)\s*([+*\-])\s*(\d+)\s*\)\s*\*\s*sizeof")
        .ok()
        .and_then(|re| re.captures(trimmed))
    {
        let a = caps[1].parse::<usize>().ok();
        let op = caps.get(2).map(|m| m.as_str());
        let b = caps.get(3).and_then(|m| m.as_str().parse::<usize>().ok());
        if let Some(n) = eval_arith(a, op, b) {
            return Some(BufferSize::DynamicCalculated(n));
        }
    }

    // Pattern 2: COUNT * sizeof(TYPE) - malloc(5 * sizeof(int))
    // Store the COUNT (number of elements), not the byte size
    if trimmed.contains('*') && trimmed.contains("sizeof") {
        // Split only on the first '*' to handle cases like "3 * sizeof(int*)"
        if let Some(mult_pos) = trimmed.find('*') {
            let left = trimmed[..mult_pos].trim();
            let right = trimmed[mult_pos + 1..].trim();

            if let Some(c) = extract_numeric_value(left) {
                // Store element count, not byte count
                return Some(BufferSize::DynamicCalculated(c));
            }
            // Reversed order: sizeof(TYPE) * COUNT - malloc(sizeof(int) * 5)
            // (same shape as the nested-multiply extension elsewhere)
            if left.contains("sizeof") {
                if let Some(c) = extract_numeric_value(right) {
                    return Some(BufferSize::DynamicCalculated(c));
                }
            }
            // Count is a variable (e.g., data*sizeof(char)) — size is unknown
            // Do NOT fall through to pattern 3 which would misinterpret
            // "data*sizeof(char)" as sizeof(char)=1
            return Some(BufferSize::Dynamic(trimmed.to_string()));
        }
    }

    // Pattern 3: Just sizeof(TYPE) - malloc(sizeof(struct foo))
    if let Some(sizeof_val) = extract_sizeof_value(trimmed) {
        return Some(BufferSize::DynamicCalculated(sizeof_val));
    }

    // Pattern 4: Variable expression
    Some(BufferSize::Dynamic(trimmed.to_string()))
}

/// Calculate the raw byte count of a malloc/realloc allocation expression.
/// Unlike [`calculate_malloc_size`], `N * sizeof(T)` yields `N * sizeof(T)`
/// bytes rather than the element count.
pub fn calculate_alloc_bytes(malloc_args: &str) -> Option<usize> {
    let trimmed = malloc_args.trim();

    // Pattern 1: Simple number - malloc(100) → 100 bytes
    if let Some(size) = extract_numeric_value(trimmed) {
        return Some(size);
    }

    // Pattern 2: COUNT * sizeof(TYPE) - malloc(5 * sizeof(int)) → 5 * 4 = 20 bytes
    if trimmed.contains('*') && trimmed.contains("sizeof") {
        if let Some(mult_pos) = trimmed.find('*') {
            let left = trimmed[..mult_pos].trim();
            let right = trimmed[mult_pos + 1..].trim();

            if let (Some(c), Some(s)) = (extract_numeric_value(left), extract_sizeof_value(right)) {
                return Some(c * s);
            }
            // Reversed order: sizeof(TYPE) * COUNT - malloc(sizeof(int) * 5)
            // (same shape as the nested-multiply extension elsewhere)
            if let (Some(s), Some(c)) = (extract_sizeof_value(left), extract_numeric_value(right)) {
                return Some(c * s);
            }
        }
    }

    // Pattern 3: Just sizeof(TYPE) - malloc(sizeof(struct foo))
    if let Some(sizeof_val) = extract_sizeof_value(trimmed) {
        return Some(sizeof_val);
    }

    None
}

/// Parse a simple size expression: a bare `"49"` or an `N-M` subtraction such
/// as `"50-1"` / `"100-1"`. Returns `None` for anything more complex.
/// Subtraction uses `checked_sub`, so an underflow (`"1-5"`) yields `None`.
pub fn parse_simple_size_expr(expr: &str) -> Option<usize> {
    let expr = expr.trim();
    if let Ok(n) = expr.parse::<usize>() {
        return Some(n);
    }
    // N-M pattern (use rfind to handle potential negative results)
    if let Some(pos) = expr.rfind('-') {
        if pos > 0 {
            let left = expr[..pos].trim();
            let right = expr[pos + 1..].trim();
            if let (Ok(l), Ok(r)) = (left.parse::<usize>(), right.parse::<usize>()) {
                return l.checked_sub(r);
            }
        }
    }
    None
}

/// Line range `(start_row, end_row)` of the `function_definition` enclosing
/// `node`, or `None` if `node` is not inside one. Used to scope textual
/// scans to a single function and avoid cross-function pollution (e.g. a
/// bad-section `memset` bleeding into good-section analysis).
pub fn enclosing_function_lines(node: &tree_sitter::Node) -> Option<(usize, usize)> {
    let mut current = node.parent();
    while let Some(n) = current {
        if n.kind() == "function_definition" {
            return Some((n.start_position().row, n.end_position().row));
        }
        current = n.parent();
    }
    None
}

/// Content length of a string buffer initialized by a `memset`/`wmemset`
/// fill immediately followed by an explicit null terminator, scoped to the
/// function enclosing `call_node` and to the lines before the call.
///
/// This is the *actual* string length written into `var_name`, which is more
/// precise than the buffer's declared capacity — the distinction that lets a
/// copy rule keep the bad-section overflow (fill length > destination) while
/// suppressing the good-section copy (fill length fits the destination).
///
/// Matches patterns like:
///   memset(var, 'A', 49);   var\[49\] = '\0';     → 49
///   wmemset(var, L'A', 49);  var\[49\] = L'\0';    → 49
///   memset(var, 'A', 50-1);  var[50-1] = '\0';   → 49
///
/// When several matching fills precede the call (control-flow variants), the
/// largest is returned (worst case).
pub fn memset_content_length(
    var_name: &str,
    source: &str,
    call_node: &tree_sitter::Node,
) -> Option<usize> {
    let (fn_start, fn_end) = enclosing_function_lines(call_node)?;
    let call_line = call_node.start_position().row;
    memset_content_length_in_range(
        var_name,
        source,
        fn_start,
        std::cmp::min(call_line, fn_end + 1),
    )
}

/// Like [`memset_content_length`], but scans an explicit `[start, end)` row
/// range instead of deriving one from a call site. Lets a caller resolve the
/// content length written into `var_name` by a DIFFERENT function than the
/// one performing the copy — a Juliet "source" relay function such as
/// `data = badSource(data)`, where `badSource` memsets its own parameter and
/// returns it, so the fill lives outside the copying function's own range.
pub fn memset_content_length_in_range(
    var_name: &str,
    source: &str,
    start: usize,
    end: usize,
) -> Option<usize> {
    let lines: Vec<&str> = source.lines().collect();
    let upto = end.saturating_add(3).min(lines.len());
    let count = end.min(lines.len()).saturating_sub(start);
    memset_content_length_in_rows(var_name, lines.get(start..upto).unwrap_or_default(), count)
}

/// [`memset_content_length_in_range`] over the range's rows as
/// [`FileLineIndex::rows`] returns them: `rows` runs from the range's first
/// row through up to three rows past its end (the null terminator may
/// follow the last fill), and `count` is how many of them are in the range.
pub fn memset_content_length_in_rows(
    var_name: &str,
    lines: &[&str],
    count: usize,
) -> Option<usize> {
    let mut best_size: Option<usize> = None;

    for i in 0..std::cmp::min(count, lines.len()) {
        let trimmed = lines[i].trim();

        // Find wmemset( or memset( call
        let call_start = if let Some(pos) = trimmed.find("wmemset(") {
            pos + "wmemset(".len()
        } else if let Some(pos) = trimmed.find("memset(") {
            pos + "memset(".len()
        } else {
            continue;
        };

        // Extract arguments between parens
        let after_call = &trimmed[call_start..];
        let close_paren = match after_call.rfind(')') {
            Some(p) => p,
            None => continue,
        };
        let args_str = &after_call[..close_paren];
        let parts: Vec<&str> = args_str.splitn(3, ',').collect();
        if parts.len() != 3 {
            continue;
        }

        // First arg must be exactly our variable name
        if parts[0].trim() != var_name {
            continue;
        }

        // Third arg is the fill count
        let size = match parse_simple_size_expr(parts[2].trim()) {
            Some(s) => s,
            None => continue,
        };

        // Verify null termination follows within next 3 lines
        let null_term_prefix = format!("{}[", var_name);
        let search_end = std::cmp::min(i + 4, lines.len());
        for next_line in lines[(i + 1)..search_end].iter().map(|l| l.trim()) {
            if next_line.contains(&null_term_prefix)
                && (next_line.contains("'\\0'") || next_line.contains("L'\\0'"))
            {
                // Keep the largest content size seen (conservative: if multiple
                // branches set different sizes, use the worst case)
                best_size = Some(match best_size {
                    Some(prev) => std::cmp::max(prev, size),
                    None => size,
                });
                break;
            }
        }
    }
    best_size
}

/// Resolve a simple pointer alias within an explicit `[start, end]` row
/// range: the target of the first `var_name = otherIdentifier;` assignment
/// found (optionally cast), skipping self-assignment, `NULL`, and numeric
/// literals. An arithmetic-offset or call-shaped RHS (`var - 8`,
/// `malloc(...)`) never matches — the pattern requires a bare identifier
/// immediately before the `;`.
pub fn resolve_bare_alias_in_range(
    var_name: &str,
    source: &str,
    start: usize,
    end: usize,
) -> Option<String> {
    let lines: Vec<&str> = source.lines().collect();
    let end = end.min(lines.len().saturating_sub(1));
    resolve_bare_alias_in_rows(var_name, lines.get(start..=end).unwrap_or_default())
}

/// [`resolve_bare_alias_in_range`] over rows already cut to the range, as
/// [`FileLineIndex::rows`] returns them.
///
/// The pattern `\bVAR\s*=\s*(?:\([^)]*\)\s*)?(\w+)\s*;` is not compiled per
/// name: its `VAR` part is a literal, so its leftmost match on a line is
/// the first occurrence of `var_name` at a word boundary from which the
/// fixed remainder matches. Compiling the Unicode `\w` class once per call
/// cost more than the lookup.
pub fn resolve_bare_alias_in_rows(var_name: &str, rows: &[&str]) -> Option<String> {
    static REMAINDER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\A\s*=\s*(?:\([^)]*\)\s*)?(\w+)\s*;").unwrap()
    });
    if var_name.is_empty() {
        // An empty name leaves just `\b`, which no literal search mirrors.
        return bare_alias_by_pattern(var_name, rows);
    }
    for line in rows {
        if let Some(caps) = captures_after_name(line, var_name, &REMAINDER) {
            let target = &caps[1];
            if target == var_name || target == "NULL" || target == "0" {
                continue;
            }
            return Some(target.to_string());
        }
    }
    None
}

/// The leftmost match in `line` of `\b` + the literal `name` + `remainder`,
/// as the captures of `remainder`, which must start with `\A`. This is the
/// match a pattern compiled from `\b{regex::escape(name)}` and the rest
/// would find, without compiling one per name: it is the first occurrence
/// of `name` at a word boundary from which `remainder` matches. `name`
/// must not be empty.
pub fn captures_after_name<'h>(
    line: &'h str,
    name: &str,
    remainder: &regex::Regex,
) -> Option<regex::Captures<'h>> {
    let first = name.chars().next()?;
    let mut from = 0;
    while let Some(at) = line[from..].find(name).map(|i| from + i) {
        let boundary =
            line[..at].chars().next_back().is_some_and(is_word_char) != is_word_char(first);
        if boundary {
            if let Some(caps) = remainder.captures(&line[at + name.len()..]) {
                return Some(caps);
            }
        }
        // Occurrences may overlap, as the pattern's may.
        from = at + first.len_utf8();
    }
    None
}

/// [`resolve_bare_alias_in_rows`] by compiling its pattern for `var_name`.
fn bare_alias_by_pattern(var_name: &str, rows: &[&str]) -> Option<String> {
    let pattern = format!(
        r"\b{}\s*=\s*(?:\([^)]*\)\s*)?(\w+)\s*;",
        regex::escape(var_name)
    );
    let re = regex::Regex::new(&pattern).ok()?;
    for line in rows {
        if let Some(caps) = re.captures(line) {
            let target = &caps[1];
            if target == var_name || target == "NULL" || target == "0" {
                continue;
            }
            return Some(target.to_string());
        }
    }
    None
}

/// Whether `c` is a word character as the regex `\w` and `\b` read it.
fn is_word_char(c: char) -> bool {
    static WORD: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\A\w\z").unwrap());
    let mut buf = [0u8; 4];
    c.is_ascii_alphanumeric()
        || c == '_'
        || (!c.is_ascii() && WORD.is_match(c.encode_utf8(&mut buf)))
}

/// Element-count buffer size of the largest `malloc`/`calloc`/`realloc`/
/// `alloca`-family allocation directly assigned to `var_name` within an
/// explicit `[start, end]` row range (worst case across multiple assignments
/// — e.g. one per dead-code branch). Does not resolve aliases; pair with
/// [`resolve_bare_alias_in_range`] for `var_name = other; other = malloc(...)`.
pub fn resolve_alloc_assigned_in_range(
    var_name: &str,
    source: &str,
    start: usize,
    end: usize,
) -> Option<usize> {
    let lines: Vec<&str> = source.lines().collect();
    let pattern = format!(
        r"\b{}\s*=\s*(?:\([^)]*\)\s*)?({})\s*\(([^;]*)\)",
        regex::escape(var_name),
        ALLOC_FUNCTIONS.join("|")
    );
    let re = regex::Regex::new(&pattern).ok()?;
    let end = end.min(lines.len().saturating_sub(1));
    let mut best: Option<usize> = None;
    for line in lines.get(start..=end).unwrap_or_default() {
        let Some(caps) = re.captures(line) else {
            continue;
        };
        let Some(size) = alloc_call_element_count(&caps[1], &caps[2]) else {
            continue;
        };
        best = Some(best.map_or(size, |b: usize| b.max(size)));
    }
    best
}

/// True if `var_name` was assigned the result of `strlen()` (or `wcslen()`
/// when `wide` is set) anywhere within `lines[fn_start..=fn_end]` — i.e. a
/// second-order "this size variable is itself strlen-derived, so the
/// allocation it sizes is dynamically safe" check, as opposed to
/// [`resolve_alloc_assigned_in_range`]'s first-order "what did this
/// allocation call's own argument say" check.
pub fn resolves_to_strlen_call(
    var_name: &str,
    lines: &[&str],
    fn_start: usize,
    fn_end: usize,
    wide: bool,
) -> bool {
    let pattern = if wide {
        format!(r"\b{}\s*=\s*wcslen\s*\(", regex::escape(var_name))
    } else {
        format!(r"\b{}\s*=\s*(?:w?)strlen\s*\(", regex::escape(var_name))
    };
    let Ok(re) = regex::Regex::new(&pattern) else {
        return false;
    };
    if lines.is_empty() || fn_start >= lines.len() {
        return false;
    }
    let end = fn_end.min(lines.len().saturating_sub(1));
    if fn_start > end {
        return false;
    }
    lines[fn_start..=end].iter().any(|l| re.is_match(l))
}

/// Resolve whether `var_name` is assigned, within `lines[fn_start..=fn_end]`,
/// an allocation provably sized off a `strlen`/`wcslen` call — directly
/// (`data = malloc(strlen(x) + 1)`) or indirectly through an intermediate
/// size variable (`len = strlen(x); data = malloc(len + 1)`, or the
/// `calloc(len + 1, 1)` / `calloc(len + 1, sizeof(char))` /
/// `calloc(len + 1, sizeof(wchar_t))` element-count forms, the last
/// requiring `len` to come from `wcslen` specifically). Such an allocation
/// is provably large enough for its own null-terminated content, so a match
/// returns the `usize::MAX` sentinel ("safe/unbounded") rather than a
/// concrete byte count — there is no fixed size to report.
pub fn resolve_strlen_based_alloc_size(
    var_name: &str,
    lines: &[&str],
    fn_start: usize,
    fn_end: usize,
) -> Option<usize> {
    // The three fixed patterns compile once per process: `\w` is the
    // Unicode class, and compiling it at every call cost more than the scan.
    static CALLOC_NARROW: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| {
            regex::Regex::new(
                r"calloc\s*\(\s*(\w+)\s*\+\s*1\s*,\s*(?:1|sizeof\s*\(\s*char\s*\))\s*\)",
            )
            .ok()
        });
    static CALLOC_WIDE: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| {
            regex::Regex::new(r"calloc\s*\(\s*(\w+)\s*\+\s*1\s*,\s*sizeof\s*\(\s*wchar_t\s*\)\s*\)")
                .ok()
        });
    static MALLOC_INDIRECT: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"malloc\s*\(\s*(\w+)\s*\+\s*1\s*\)").ok());
    let assign_re = regex::Regex::new(&format!(r"\b{}\b\s*=[^=]", regex::escape(var_name))).ok()?;
    let calloc_narrow_re = &*CALLOC_NARROW;
    let calloc_wide_re = &*CALLOC_WIDE;
    let malloc_indirect_re = &*MALLOC_INDIRECT;

    let end = fn_end.min(lines.len().saturating_sub(1));
    if lines.is_empty() || fn_start > end {
        return None;
    }

    for line in &lines[fn_start..=end] {
        let assigns_here = assign_re.is_match(line);
        if !assigns_here {
            continue;
        }
        if (line.contains("malloc") || line.contains("calloc"))
            && line.contains("strlen")
            && line.contains("+ 1")
        {
            return Some(usize::MAX);
        }
        if line.contains("calloc") {
            if let Some(caps) = calloc_narrow_re.as_ref().and_then(|re| re.captures(line)) {
                if resolves_to_strlen_call(&caps[1], lines, fn_start, fn_end, false) {
                    return Some(usize::MAX);
                }
            }
            if let Some(caps) = calloc_wide_re.as_ref().and_then(|re| re.captures(line)) {
                if resolves_to_strlen_call(&caps[1], lines, fn_start, fn_end, true) {
                    return Some(usize::MAX);
                }
            }
        }
        if line.contains("malloc") {
            if let Some(caps) = malloc_indirect_re.as_ref().and_then(|re| re.captures(line)) {
                if resolves_to_strlen_call(&caps[1], lines, fn_start, fn_end, false) {
                    return Some(usize::MAX);
                }
            }
        }
    }
    None
}

/// Evaluate a parenthesised allocation-size arithmetic capture of the form
/// `(N op M)` (or a bare `N`), as produced by the malloc/alloca size regexes.
/// `op` is `Some("+"|"-"|"*")` with both operands present, or `None` for a
/// bare `N` (in which case `b` must also be `None`). All other shapes — a
/// missing left operand, an unrecognised operator, or an operator without a
/// right operand — yield `None`. Overflow saturates to `None` via the
/// `checked_*` operations.
pub fn eval_arith(a: Option<usize>, op: Option<&str>, b: Option<usize>) -> Option<usize> {
    match (a, op, b) {
        (Some(a), Some("+"), Some(b)) => a.checked_add(b),
        (Some(a), Some("-"), Some(b)) => a.checked_sub(b),
        (Some(a), Some("*"), Some(b)) => a.checked_mul(b),
        (Some(a), None, None) => Some(a),
        _ => None,
    }
}

/// Per-file answers to two whole-file line scans STR31-C makes for every
/// string call, built in one pass so each call costs a lookup instead of a
/// pass over the file. Each query returns what its reference scan
/// ([`define_constant_scan`], [`larger_numeric_subscript_scan`]) returns for
/// the same file.
#[derive(Debug, Default)]
pub struct FileLineIndex {
    /// Address and length of the text this was built from, so a query can
    /// tell it is being asked about that text and not another.
    source_id: (usize, usize),
    /// Lines holding `[` and `]` and a token some numeric `#define` names,
    /// in file order, each with the first such token's value.
    define_sized_lines: Vec<(String, usize)>,
    /// For each word, the largest `N` among lines whose first `word[N]` has
    /// a decimal `N` that fits a `usize`.
    largest_numeric_subscript: std::collections::HashMap<String, usize>,
    /// For each word, what [`array_declaration_size_scan`] returns for it,
    /// where that is a size.
    array_declaration_sizes: std::collections::HashMap<String, usize>,
    /// Byte offset of each line `source.lines()` yields.
    row_starts: Vec<usize>,
    /// The only lines each text heuristic below can accept, in file order;
    /// see the scan each answers for what it asks of a line.
    quoted_assignment_lines: Vec<String>,
    safe_realloc_lines: Vec<(usize, String)>,
    string_copy_lines: Vec<(usize, String)>,
    getenv_assignment_lines: Vec<String>,
    argv_lines: Vec<String>,
    /// Every piece [`parameter_list_names_scan`] splits a candidate line's
    /// parameter text into.
    parameter_list_names: std::collections::HashSet<String>,
    /// Every word [`assigned_from_strlen_scan`] accepts.
    strlen_assigned_names: std::collections::HashSet<String>,
}

impl FileLineIndex {
    /// Index `source`.
    pub fn of(source: &str) -> Self {
        static SUBSCRIPT: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"\b(\w+)\s*\[\s*(\d+)\s*\]").unwrap());
        static ARITH_SUBSCRIPT: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| {
                regex::Regex::new(r"\b(\w+)\s*\[\s*(\d+)\s*([*+\-])\s*(\d+)\s*\]").unwrap()
            });
        let defines = numeric_defines(source);
        let mut define_sized_lines = Vec::new();
        let mut largest_numeric_subscript = std::collections::HashMap::new();
        let mut array_declaration_sizes = std::collections::HashMap::new();
        let mut row_starts = Vec::new();
        let mut offset = 0;
        for piece in source.split_inclusive('\n') {
            row_starts.push(offset);
            offset += piece.len();
        }
        let mut quoted_assignment_lines = Vec::new();
        let mut safe_realloc_lines = Vec::new();
        let mut string_copy_lines = Vec::new();
        let mut getenv_assignment_lines = Vec::new();
        let mut argv_lines = Vec::new();
        let mut parameter_list_names = std::collections::HashSet::new();
        let mut strlen_assigned_names = std::collections::HashSet::new();
        for (row, line) in source.lines().enumerate() {
            if is_quoted_assignment_line(line) {
                quoted_assignment_lines.push(line.to_string());
            }
            if is_safe_realloc_line(line) {
                safe_realloc_lines.push((row, line.to_string()));
            }
            if is_string_copy_line(line) {
                string_copy_lines.push((row, line.to_string()));
            }
            if is_getenv_assignment_line(line) {
                getenv_assignment_lines.push(line.to_string());
            }
            if is_argv_line(line) {
                argv_lines.push(line.to_string());
            }
            if let Some(names) = parameter_list_pieces(line) {
                parameter_list_names.extend(names.map(str::to_string));
            }
            if line.contains("strlen") {
                strlen_assigned_names.extend(strlen_assigned_words(line).map(str::to_string));
            }
        }
        for line in source.lines() {
            if line.contains('[') && line.contains(']') {
                if let Some(&value) = first_define_token(line, &defines) {
                    define_sized_lines.push((line.to_string(), value));
                }
            }
            // A word's first `word[N]` and first `word[N op M]` on the line,
            // as the per-word patterns' leftmost matches would find them.
            // Inside either match only a digit run starts a word, and it is
            // never followed by `[`, so no match hides another word's.
            let mut first_numeric: std::collections::HashMap<&str, regex::Captures> =
                std::collections::HashMap::new();
            for caps in SUBSCRIPT.captures_iter(line) {
                let word = caps.get(1).unwrap().as_str();
                first_numeric.entry(word).or_insert(caps);
            }
            let mut first_arith: std::collections::HashMap<&str, regex::Captures> =
                std::collections::HashMap::new();
            for caps in ARITH_SUBSCRIPT.captures_iter(line) {
                let word = caps.get(1).unwrap().as_str();
                first_arith.entry(word).or_insert(caps);
            }
            for (word, caps) in &first_numeric {
                // Only a word's first subscript on a line counts.
                if let Ok(size) = caps[2].parse::<usize>() {
                    let largest = largest_numeric_subscript
                        .entry(word.to_string())
                        .or_insert(size);
                    *largest = (*largest).max(size);
                }
            }
            let words = first_numeric.keys().chain(first_arith.keys()).copied();
            for word in words {
                if array_declaration_sizes.contains_key(word) {
                    continue;
                }
                let size = first_numeric
                    .get(word)
                    .and_then(|caps| numeric_declaration_size(line, caps))
                    .or_else(|| {
                        first_arith
                            .get(word)
                            .and_then(|caps| arith_declaration_size(line, caps))
                    });
                if let Some(size) = size {
                    array_declaration_sizes.insert(word.to_string(), size);
                }
            }
        }
        Self {
            source_id: (source.as_ptr() as usize, source.len()),
            define_sized_lines,
            largest_numeric_subscript,
            array_declaration_sizes,
            row_starts,
            quoted_assignment_lines,
            safe_realloc_lines,
            string_copy_lines,
            getenv_assignment_lines,
            argv_lines,
            parameter_list_names,
            strlen_assigned_names,
        }
    }

    /// [`memset_content_length_in_range`] of the indexed `source`, splitting
    /// only the range and the three rows after it.
    pub fn memset_content_length_in_range(
        &self,
        var_name: &str,
        source: &str,
        start: usize,
        end: usize,
    ) -> Option<usize> {
        let rows = self.rows(source, start, end.saturating_add(2));
        let count = end.min(self.row_starts.len()).saturating_sub(start);
        memset_content_length_in_rows(var_name, &rows, count)
    }

    /// [`quoted_literal_length_scan`] of the indexed file.
    pub fn quoted_literal_length(&self, name: &str) -> Option<usize> {
        self.quoted_assignment_lines
            .iter()
            .filter(|line| line.contains(name))
            .find_map(|line| quoted_literal_length_on(line))
    }

    /// [`prior_safe_realloc_scan`] of the indexed file.
    pub fn prior_safe_realloc(&self, var_name: &str) -> bool {
        let Some(realloc_row) = self
            .safe_realloc_lines
            .iter()
            .find(|(_, line)| line.contains(var_name))
            .map(|&(row, _)| row)
        else {
            return false;
        };
        self.string_copy_lines
            .iter()
            .any(|(row, line)| *row >= realloc_row && line.contains(var_name))
    }

    /// [`assigned_from_getenv_scan`] of the indexed file.
    pub fn assigned_from_getenv(&self, var_name: &str) -> bool {
        self.getenv_assignment_lines
            .iter()
            .any(|line| line.contains(var_name))
    }

    /// [`assigned_from_argv_scan`] of the indexed file.
    pub fn assigned_from_argv(&self, var_name: &str) -> bool {
        self.argv_lines
            .iter()
            .any(|line| names_before_argv(line, var_name))
    }

    /// [`assigned_from_strlen_scan`] of the indexed file.
    pub fn assigned_from_strlen(&self, var_name: &str) -> bool {
        self.strlen_assigned_names.contains(var_name)
    }

    /// [`parameter_list_names_scan`] of the indexed file.
    pub fn parameter_list_names(&self, var_name: &str) -> bool {
        self.parameter_list_names.contains(var_name)
    }

    /// The lines of the indexed `source` from row `start` to row `end`
    /// (clamped to the last row), as `source.lines()` would give them,
    /// without splitting the rest of the file. Empty when `start` is past
    /// `end` or the file.
    pub fn rows<'s>(&self, source: &'s str, start: usize, end: usize) -> Vec<&'s str> {
        let end = end.min(self.row_starts.len().saturating_sub(1));
        if start > end || start >= self.row_starts.len() {
            return Vec::new();
        }
        let from = self.row_starts[start];
        let to = self
            .row_starts
            .get(end + 1)
            .copied()
            .unwrap_or(source.len());
        source[from..to].lines().collect()
    }

    /// [`array_declaration_size_scan`] of the indexed file. A name that is
    /// not a single word is answered by the scan itself over `source`.
    pub fn array_declaration_size(&self, var_name: &str, source: &str) -> Option<usize> {
        static WORD: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"^\w+$").unwrap());
        if WORD.is_match(var_name) {
            self.array_declaration_sizes.get(var_name).copied()
        } else {
            array_declaration_size_scan(var_name, &source.lines().collect::<Vec<_>>())
        }
    }

    /// Whether this index was built from `source`.
    ///
    /// The address and length are enough here, unlike in a per-thread memo
    /// ([`crate::analyze::source_identity`]): the one holder builds the
    /// index at the start of each `check` from that call's own text and
    /// asks it only during that call, while the text is borrowed and so
    /// alive. No other live text can start at the same address with the
    /// same length.
    pub fn is_of(&self, source: &str) -> bool {
        self.source_id == (source.as_ptr() as usize, source.len())
    }

    /// [`define_constant_scan`] of the indexed file.
    pub fn define_constant(&self, var_name: &str) -> Option<usize> {
        self.define_sized_lines
            .iter()
            .find(|(line, _)| line.contains(var_name))
            .map(|&(_, value)| value)
    }

    /// [`larger_numeric_subscript_scan`] of the indexed file. A name that is
    /// not a single word can never be a whole word in the index, so it is
    /// answered by the scan itself over `source`.
    pub fn has_larger_numeric_subscript(&self, var_name: &str, size: usize, source: &str) -> bool {
        static WORD: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"^\w+$").unwrap());
        if WORD.is_match(var_name) {
            self.largest_numeric_subscript
                .get(var_name)
                .is_some_and(|&largest| largest > size)
        } else {
            larger_numeric_subscript_scan(var_name, size, source)
        }
    }
}

/// Every `#define NAME N` in `source` whose third whitespace-separated
/// token parses as a `usize`, the last definition of a name winning.
fn numeric_defines(source: &str) -> std::collections::HashMap<&str, usize> {
    let mut defines = std::collections::HashMap::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("#define") {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                if let Ok(value) = parts[2].parse::<usize>() {
                    defines.insert(parts[1], value);
                }
            }
        }
    }
    defines
}

/// The value of the first identifier token in `line` that `defines` names.
/// A constant counts as a whole identifier and the first in the line wins:
/// matching names as substrings let `BUF` match a line declaring
/// `buf[BUF_LEN]`.
fn first_define_token<'d>(
    line: &str,
    defines: &'d std::collections::HashMap<&str, usize>,
) -> Option<&'d usize> {
    line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .find_map(|token| defines.get(token))
}

/// A line with `=` and `"`: one [`quoted_literal_length_scan`] reads.
fn is_quoted_assignment_line(line: &str) -> bool {
    line.contains('=') && line.contains('"')
}

/// The length of the text between the first and last `"` on `line`.
fn quoted_literal_length_on(line: &str) -> Option<usize> {
    let start = line.find('"')?;
    let end = line.rfind('"')?;
    (end > start).then(|| line[start + 1..end].len())
}

/// The length of the quoted text on the first line of `source` that
/// mentions `name`, holds `=`, and has two `"` to measure between: a crude
/// reading of `char name[] = "string";`. Scans the whole file;
/// [`FileLineIndex`] answers the same from one pass.
pub fn quoted_literal_length_scan(name: &str, source: &str) -> Option<usize> {
    source
        .lines()
        .filter(|line| line.contains(name) && is_quoted_assignment_line(line))
        .find_map(quoted_literal_length_on)
}

/// A `realloc` line sized off `strlen` or a `new_size`.
fn is_safe_realloc_line(line: &str) -> bool {
    line.contains("realloc") && (line.contains("strlen") || line.contains("new_size"))
}

/// A line calling `strcpy` or `strcat`.
fn is_string_copy_line(line: &str) -> bool {
    line.contains("strcpy") || line.contains("strcat")
}

/// Whether, from the first line of `source` that mentions `var_name` in a
/// `strlen`/`new_size`-sized `realloc`, some line on or after it mentions
/// `var_name` in a `strcpy`/`strcat`. Scans the whole file;
/// [`FileLineIndex`] answers the same from one pass.
pub fn prior_safe_realloc_scan(var_name: &str, source: &str) -> bool {
    let mut found_realloc = false;
    for line in source.lines() {
        if line.contains(var_name) && is_safe_realloc_line(line) {
            found_realloc = true;
        }
        if found_realloc && is_string_copy_line(line) && line.contains(var_name) {
            return true;
        }
    }
    false
}

/// A line with `=` and `getenv`.
fn is_getenv_assignment_line(line: &str) -> bool {
    line.contains('=') && line.contains("getenv")
}

/// Whether some line assigns `var_name` straight from `strlen`/`wstrlen`:
/// `var_name = strlen(`, with `var_name` starting at a word boundary.
/// Scans every line; [`FileLineIndex`] answers the same from one pass.
pub fn assigned_from_strlen_scan(var_name: &str, lines: &[&str]) -> bool {
    let pattern = format!(r"\b{}\s*=\s*(?:w?)strlen\s*\(", regex::escape(var_name));
    regex::Regex::new(&pattern).is_ok_and(|re| lines.iter().any(|l| re.is_match(l)))
}

/// The words [`assigned_from_strlen_scan`] would accept on `line`. Such a
/// word is followed by `\s*=`, so it is always a whole word, and two
/// matches cannot overlap.
fn strlen_assigned_words(line: &str) -> impl Iterator<Item = &str> {
    static ASSIGN: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\b(\w+)\s*=\s*(?:w?)strlen\s*\(").unwrap());
    ASSIGN
        .captures_iter(line)
        .map(|caps| caps.get(1).unwrap().as_str())
}

/// Whether some line of `source` mentions `var_name` with `=` and
/// `getenv`. Scans the whole file; [`FileLineIndex`] answers the same from
/// one pass.
pub fn assigned_from_getenv_scan(var_name: &str, source: &str) -> bool {
    source
        .lines()
        .any(|line| line.contains(var_name) && is_getenv_assignment_line(line))
}

/// A line with `argv` and `=` or `?`.
fn is_argv_line(line: &str) -> bool {
    line.contains("argv") && (line.contains('=') || line.contains('?'))
}

/// Whether `var_name` first occurs on `line` before `argv` first does.
fn names_before_argv(line: &str, var_name: &str) -> bool {
    match (line.find(var_name), line.find("argv")) {
        (Some(var_pos), Some(argv_pos)) => var_pos < argv_pos,
        _ => false,
    }
}

/// Whether some `argv` line of `source` with `=` or `?` mentions `var_name`
/// before `argv`, read as `var_name` being assigned from it. Scans the
/// whole file; [`FileLineIndex`] answers the same from one pass.
pub fn assigned_from_argv_scan(var_name: &str, source: &str) -> bool {
    source
        .lines()
        .any(|line| is_argv_line(line) && names_before_argv(line, var_name))
}

/// The pieces of `line`'s text between its first `(` and last `)`, split
/// at every character that is neither alphanumeric nor `_`, when the line
/// looks like a function signature: it has both parentheses, a type-ish
/// token (`void `, `int `, `char `, `const `, `*` or `[]`), and is not a
/// `//` comment.
fn parameter_list_pieces(line: &str) -> Option<impl Iterator<Item = &str>> {
    if !(line.contains('(') && line.contains(')')) {
        return None;
    }
    let typed = line.contains("void ")
        || line.contains("int ")
        || line.contains("char ")
        || line.contains("const ")
        || line.contains('*')
        || line.contains("[]");
    if !typed || line.trim().starts_with("//") {
        return None;
    }
    let start = line.find('(')?;
    let end = line.rfind(')')?;
    (end > start).then(|| line[start + 1..end].split(|c: char| !c.is_alphanumeric() && c != '_'))
}

/// Whether `var_name` is one of the names in the parameter text of some
/// signature-like line of `source` (see [`parameter_list_pieces`]). Scans
/// the whole file; [`FileLineIndex`] answers the same from one pass.
pub fn parameter_list_names_scan(var_name: &str, source: &str) -> bool {
    source.lines().any(|line| {
        line.contains(var_name)
            && parameter_list_pieces(line)
                .is_some_and(|mut pieces| pieces.any(|piece| piece == var_name))
    })
}

/// Whether the text after a `var[...]` match makes it an element
/// assignment rather than a declaration: `=` then a character or wide
/// character literal, a number, or `NULL`/`nullptr`.
fn is_element_assign_rhs(after: &str) -> bool {
    after.starts_with('=') && {
        let rhs = after[1..].trim_start();
        rhs.starts_with('\'')
            || rhs.starts_with("L'")
            || rhs.starts_with("u'")
            || rhs.starts_with("U'")
            || rhs.chars().next().is_some_and(|c| c.is_ascii_digit())
            || rhs.starts_with("NULL")
            || rhs.starts_with("nullptr")
    }
}

/// The size a `var[N]` match on `line` declares, unless it is an element
/// assignment or `N` does not fit a `usize`.
fn numeric_declaration_size(line: &str, caps: &regex::Captures) -> Option<usize> {
    let after = line[caps.get(0)?.end()..].trim_start();
    if is_element_assign_rhs(after) {
        return None;
    }
    caps[caps.len() - 1].parse::<usize>().ok()
}

/// The size a `var[N op M]` match on `line` declares, unless it is an
/// element assignment or the arithmetic does not evaluate.
fn arith_declaration_size(line: &str, caps: &regex::Captures) -> Option<usize> {
    let after = line[caps.get(0)?.end()..].trim_start();
    if is_element_assign_rhs(after) {
        return None;
    }
    let n = caps.len();
    eval_arith(
        caps[n - 3].parse().ok(),
        Some(&caps[n - 2]),
        caps[n - 1].parse().ok(),
    )
}

/// The declared size of array `var_name` from the first of `lines` that
/// declares it as `var_name[N]` or `var_name[N op M]`. A line whose match
/// is an element assignment (`data[0] = '\0'`) is not a declaration.
/// Scans every line; [`FileLineIndex`] answers the same from one pass.
pub fn array_declaration_size_scan(var_name: &str, lines: &[&str]) -> Option<usize> {
    let escaped = regex::escape(var_name);
    let numeric = regex::Regex::new(&format!(r"\b{escaped}\s*\[\s*(\d+)\s*\]")).ok();
    let arith = regex::Regex::new(&format!(
        r"\b{escaped}\s*\[\s*(\d+)\s*([*+\-])\s*(\d+)\s*\]"
    ))
    .ok();
    for line in lines {
        if !(line.contains(var_name) && line.contains('[') && line.contains(']')) {
            continue;
        }
        let size = numeric
            .as_ref()
            .and_then(|re| re.captures(line))
            .and_then(|caps| numeric_declaration_size(line, &caps))
            .or_else(|| {
                arith
                    .as_ref()
                    .and_then(|re| re.captures(line))
                    .and_then(|caps| arith_declaration_size(line, &caps))
            });
        if size.is_some() {
            return size;
        }
    }
    None
}

/// The value of the numeric `#define` used in the first line of `source`
/// that mentions `var_name` between brackets: a size like
/// `char var_name[BUF_LEN]`. Scans the whole file; [`FileLineIndex`]
/// answers the same from one pass.
pub fn define_constant_scan(var_name: &str, source: &str) -> Option<usize> {
    let defines = numeric_defines(source);
    for line in source.lines() {
        if line.contains(var_name) && line.contains('[') && line.contains(']') {
            if let Some(&value) = first_define_token(line, &defines) {
                return Some(value);
            }
        }
    }
    None
}

/// Whether some line of `source` declares `var_name` with a decimal
/// subscript larger than `size`, taking the first `var_name[N]` on each
/// line. Scans the whole file; [`FileLineIndex`] answers the same from one
/// pass.
pub fn larger_numeric_subscript_scan(var_name: &str, size: usize, source: &str) -> bool {
    let pattern = format!(r"\b{}\s*\[\s*(\d+)\s*\]", regex::escape(var_name));
    let Ok(re) = regex::Regex::new(&pattern) else {
        return false;
    };
    source.lines().any(|line| {
        line.contains(var_name)
            && line.contains('[')
            && re
                .captures(line)
                .and_then(|caps| caps[1].parse::<usize>().ok())
                .is_some_and(|found| found > size)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_line_index_agrees_with_the_scans() {
        let source = "#define BUF_LEN 32\n#define SMALL 4\n  #define  SPACED   9 \n\
                      #define NOTNUM foo\n#define BUF_LEN 64\n\
                      char buf[BUF_LEN];\nchar bufx[SMALL];\nint big[100], big[2];\n\
                      int a [ 7 ] ; int b[3]; a[50] = 0;\nint pair[2][300];\n\
                      int huge[99999999999999999999999]; int huge[12];\n\
                      s.in[20]; xin[90]; in [ 30 ];\nchar d\u{e9}j\u{e0}[40];\n\
                      arr[SPACED]; buf[ SMALL ] = 1;\nnone[];\r\nlast[5]\r\n";
        let index = FileLineIndex::of(source);
        assert!(index.is_of(source));
        let names = [
            "buf",
            "bufx",
            "big",
            "a",
            "b",
            "pair",
            "huge",
            "in",
            "xin",
            "s",
            "d\u{e9}j\u{e0}",
            "arr",
            "none",
            "last",
            "SMALL",
            "BUF",
            "uf",
            "s.in",
            "a b",
            "",
            "missing",
        ];
        for name in names {
            assert_eq!(
                index.define_constant(name),
                define_constant_scan(name, source),
                "define_constant({name:?})"
            );
            for size in [
                0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 19, 20, 29, 30, 39, 40, 49, 50, 89, 90, 99, 100,
                299, 300,
            ] {
                assert_eq!(
                    index.has_larger_numeric_subscript(name, size, source),
                    larger_numeric_subscript_scan(name, size, source),
                    "has_larger_numeric_subscript({name:?}, {size})"
                );
            }
        }
    }

    #[test]
    fn file_line_index_array_sizes_agree_with_the_scan() {
        let source = "data[0] = '\\0'; char data[100];\nchar data[7];\n\
                      x[3] = 5; x[2+3];\ny[1-2]; y[ 4 * 2 ]=L'a';\ny[7]\n\
                      z[ 2 * 3 ] = NULL; z[9] = nullptr;\nz[ 8 ]=u'q'; z[4]=U'q';\n\
                      w[3] = -1; w[6]=x;\np[1], q[2*2]; q[5];\n\
                      big[99999999999999999999999]; big[3*99999999999999999999];\nbig[2];\n\
                      k [ 5 ]=x;\ns.in[20]; xin[90]; in [ 30 ];\n\
                      char d\u{e9}j\u{e0}[40];\r\nr[3] =7;\nlast[2-1]";
        let lines: Vec<&str> = source.lines().collect();
        let index = FileLineIndex::of(source);
        let names = [
            "data",
            "x",
            "y",
            "z",
            "w",
            "p",
            "q",
            "big",
            "k",
            "in",
            "xin",
            "s",
            "s.in",
            "d\u{e9}j\u{e0}",
            "r",
            "last",
            "a b",
            "",
            "missing",
        ];
        for name in names {
            assert_eq!(
                index.array_declaration_size(name, source),
                array_declaration_size_scan(name, &lines),
                "array_declaration_size({name:?})"
            );
        }
    }

    #[test]
    fn bare_alias_lookup_agrees_with_its_pattern() {
        let rows = [
            "p = q;",
            "xp = r; p=(char *) s ;",
            "p = p; p = t;",
            "p = NULL;",
            "p = 0;",
            "p = 1;",
            "p == q;",
            "p = q + 1; p = u;",
            "-a-a- = v;",
            "-a- = w;",
            "a.b = x;",
            "d\u{e9}j\u{e0} = y; \u{e9}p = z;",
            "pp = aa; ppp = bb;",
            "*p = c;",
            "p=(int)(x);",
            "p\t=\t( T * )\tdd ;",
            "fp = e; p = f;",
            "p",
            "",
        ];
        for var in [
            "p",
            "xp",
            "pp",
            "ppp",
            "-a-",
            "a",
            "a.b",
            "d\u{e9}j\u{e0}",
            "\u{e9}p",
            "j\u{e0}",
            "*p",
            "fp",
            "q",
            "",
            "zz",
        ] {
            for start in 0..rows.len() {
                assert_eq!(
                    resolve_bare_alias_in_rows(var, &rows[start..]),
                    bare_alias_by_pattern(var, &rows[start..]),
                    "resolve_bare_alias_in_rows({var:?}) from row {start}"
                );
            }
        }
    }

    #[test]
    fn file_line_index_text_heuristics_agree_with_the_scans() {
        let source = "void f(const char *src, int n) {\n\
                      // void g(char *commented)\n\
                      char name[] = \"hello\"; char other = \"x;\n\
                      char *one = \"; char *one2 = \"abc\";\n\
                      buf = realloc(buf, strlen(s) + 1);\n\
                      strcpy(buf, s);\n\
                      strcat(late, s); late = realloc(late, new_size);\n\
                      p = realloc(p, new_size); strcpy(p, q);\n\
                      char *env = getenv(\"HOME\");\n\
                      char *arg = argc > 1 ? argv[1] : def;\n\
                      argv_copy = argv; x = 1 ? argv : y;\n\
                      int main(int argc, char *argv[]) {\n\
                      int h(d\u{e9}j\u{e0} *w_1, char (*fp)(void)) {\n\
                      call(a, b);\n\
                      )( char *backwards\n\
                      }\n";
        let index = FileLineIndex::of(source);
        let names = [
            "name",
            "other",
            "one",
            "one2",
            "buf",
            "late",
            "p",
            "q",
            "env",
            "arg",
            "argv_copy",
            "x",
            "y",
            "src",
            "n",
            "f",
            "commented",
            "argc",
            "argv",
            "w_1",
            "d\u{e9}j\u{e0}",
            "fp",
            "void",
            "a",
            "b",
            "backwards",
            "s",
            "",
            "missing",
        ];
        for name in names {
            assert_eq!(
                index.quoted_literal_length(name),
                quoted_literal_length_scan(name, source),
                "quoted_literal_length({name:?})"
            );
            assert_eq!(
                index.prior_safe_realloc(name),
                prior_safe_realloc_scan(name, source),
                "prior_safe_realloc({name:?})"
            );
            assert_eq!(
                index.assigned_from_getenv(name),
                assigned_from_getenv_scan(name, source),
                "assigned_from_getenv({name:?})"
            );
            assert_eq!(
                index.assigned_from_argv(name),
                assigned_from_argv_scan(name, source),
                "assigned_from_argv({name:?})"
            );
            assert_eq!(
                index.parameter_list_names(name),
                parameter_list_names_scan(name, source),
                "parameter_list_names({name:?})"
            );
        }
    }

    #[test]
    fn file_line_index_strlen_assignments_agree_with_the_scan() {
        let source = "static size_t n;\n\
                      void init(const char *s) { n = strlen(s); }\n\
                      a = b = strlen(t); xlen=wstrlen(w)+1; c == strlen(u);\n\
                      d\u{e9}j\u{e0} = strlen(v); data_len = my_strlen(v);\n\
                      dataLen = strlen (q); y = strlen; z = wcslen(r);\n";
        let index = FileLineIndex::of(source);
        let lines: Vec<&str> = source.lines().collect();
        let names = [
            "n",
            "a",
            "b",
            "xlen",
            "len",
            "c",
            "d\u{e9}j\u{e0}",
            "j\u{e0}",
            "data",
            "data_len",
            "dataLen",
            "Len",
            "y",
            "z",
            "strlen",
            "missing",
        ];
        for name in names {
            assert_eq!(
                index.assigned_from_strlen(name),
                assigned_from_strlen_scan(name, &lines),
                "assigned_from_strlen({name:?})"
            );
        }
        assert!(index.assigned_from_strlen("n"));
        assert!(index.assigned_from_strlen("b"));
        assert!(!index.assigned_from_strlen("a"));
    }

    #[test]
    fn file_line_index_memset_lengths_agree_with_the_scan() {
        let source = "memset(a, 'A', 10);\na[10] = '\\0';\n\
                      memset(b, 'B', 20 - 1);\n\n\nb[19] = '\\0';\n\
                      wmemset(c, L'C', 5);\n\nc[5] = L'\\0';\n\
                      memset(a, 'A', 30);\na[30] = '\\0';\n\
                      memset(b, 'B', 7);\nb[7] = '\\0';";
        let index = FileLineIndex::of(source);
        let rows = source.lines().count();
        for name in ["a", "b", "c", "d", ""] {
            for start in 0..rows + 2 {
                for end in (0..rows + 3).chain([usize::MAX]) {
                    assert_eq!(
                        index.memset_content_length_in_range(name, source, start, end),
                        memset_content_length_in_range(name, source, start, end),
                        "memset_content_length_in_range({name:?}, {start}, {end})"
                    );
                }
            }
        }
    }

    #[test]
    fn name_then_remainder_matches_the_compiled_pattern() {
        let remainder = regex::Regex::new(r"\A\s*=\s*(\w+)\s*\(([^;]*)\)\s*;").unwrap();
        let lines = [
            "data = relay(data);",
            "xdata = a(b); data=src ( x , data ) ;",
            "data = 5; data = f(g(data));",
            "-a-a- = h(i);",
            "d\u{e9}j\u{e0} = k(l); \u{e9}data = m(n);",
            "data == f(x);",
            "data = f(x)",
            "",
        ];
        for name in [
            "data",
            "xdata",
            "-a-",
            "a",
            "d\u{e9}j\u{e0}",
            "\u{e9}data",
            "j\u{e0}",
        ] {
            let pattern = format!(r"\b{}\s*=\s*(\w+)\s*\(([^;]*)\)\s*;", regex::escape(name));
            let compiled = regex::Regex::new(&pattern).unwrap();
            for line in lines {
                let expected = compiled
                    .captures(line)
                    .map(|caps| (caps[1].to_string(), caps[2].to_string()));
                let found = captures_after_name(line, name, &remainder)
                    .map(|caps| (caps[1].to_string(), caps[2].to_string()));
                assert_eq!(found, expected, "captures_after_name({line:?}, {name:?})");
            }
        }
    }

    #[test]
    fn file_line_index_rows_match_split_lines() {
        for source in [
            "",
            "\n",
            "\n\n",
            "a",
            "a\nb",
            "a\nb\n",
            "a\r\nb\r\n\r\nc",
            "one\n\ntwo\r\nthree\n",
            "x\r",
        ] {
            let lines: Vec<&str> = source.lines().collect();
            let index = FileLineIndex::of(source);
            for start in 0..lines.len() + 2 {
                for end in (0..lines.len() + 3).chain([usize::MAX]) {
                    let clamped = end.min(lines.len().saturating_sub(1));
                    let expected = lines.get(start..=clamped).unwrap_or_default();
                    assert_eq!(
                        index.rows(source, start, end),
                        expected,
                        "rows({source:?}, {start}, {end})"
                    );
                }
            }
        }
    }

    #[test]
    fn simple_arithmetic_two_operands_only() {
        assert_eq!(evaluate_simple_arithmetic("10 + 1"), Some(11));
        assert_eq!(evaluate_simple_arithmetic("50 - 1"), Some(49));
        // Three operands and multiplication are out of scope.
        assert_eq!(evaluate_simple_arithmetic("1 + 2 + 3"), None);
        assert_eq!(evaluate_simple_arithmetic("5 * 4"), None);
    }

    #[test]
    fn numeric_value_strips_parens_and_evaluates() {
        assert_eq!(extract_numeric_value("100"), Some(100));
        assert_eq!(extract_numeric_value("(10+1)"), Some(11));
        // Negative results are rejected (the size domain is unsigned).
        assert_eq!(extract_numeric_value("1-5"), None);
    }

    #[test]
    fn sizeof_type_bytes_exact_match_canonical_table() {
        // an earlier fix: single canonical table backing extract_sizeof_value,
        // ARR38-C's former sizeof_type, and size_analysis::find_element_size.
        assert_eq!(sizeof_type_bytes("int"), Some(4));
        assert_eq!(sizeof_type_bytes("unsigned int"), Some(4));
        assert_eq!(sizeof_type_bytes("char"), Some(1));
        assert_eq!(sizeof_type_bytes("long"), Some(8));
        assert_eq!(sizeof_type_bytes("unsigned long"), Some(8));
        assert_eq!(sizeof_type_bytes("int64_t"), Some(8));
        assert_eq!(sizeof_type_bytes("uint64_t"), Some(8));
        assert_eq!(sizeof_type_bytes("int8_t"), Some(1));
        assert_eq!(sizeof_type_bytes("size_t"), Some(8));
        assert_eq!(sizeof_type_bytes("wchar_t"), Some(4));
        assert_eq!(sizeof_type_bytes("float"), Some(4));
        assert_eq!(sizeof_type_bytes("double"), Some(8));
        // Pointer types always resolve to 8 regardless of pointee.
        assert_eq!(sizeof_type_bytes("int *"), Some(8));
        assert_eq!(sizeof_type_bytes("struct foo*"), Some(8));
        // Structs/unions/unrecognised typedefs (incl. the old Juliet-only
        // "twoIntsStruct" hack, deliberately not carried into this table).
        assert_eq!(sizeof_type_bytes("twoIntsStruct"), None);
        assert_eq!(sizeof_type_bytes("struct foo"), None);
    }

    #[test]
    fn sizeof_uses_fixedwidth_table_with_pointer_default() {
        assert_eq!(extract_sizeof_value("sizeof(int)"), Some(4));
        assert_eq!(extract_sizeof_value("sizeof(char)"), Some(1));
        assert_eq!(extract_sizeof_value("sizeof(wchar_t)"), Some(4));
        // Unknown type falls back to pointer size.
        assert_eq!(extract_sizeof_value("sizeof(struct foo)"), Some(8));
        // No sizeof at all → None (distinct from the size-8 fallback).
        assert_eq!(extract_sizeof_value("42"), None);
    }

    #[test]
    fn sizeof_stdint_widths_not_shadowed_by_int_substring() {
        // int64_t/uint64_t used to substring-match "int" (4 bytes) before
        // ever reaching "long" (8 bytes); same root cause affected every
        // other fixed-width stdint type against its containing base name.
        assert_eq!(extract_sizeof_value("sizeof(int64_t)"), Some(8));
        assert_eq!(extract_sizeof_value("sizeof(uint64_t)"), Some(8));
        assert_eq!(extract_sizeof_value("sizeof(int32_t)"), Some(4));
        assert_eq!(extract_sizeof_value("sizeof(uint32_t)"), Some(4));
        assert_eq!(extract_sizeof_value("sizeof(int16_t)"), Some(2));
        assert_eq!(extract_sizeof_value("sizeof(uint16_t)"), Some(2));
        assert_eq!(extract_sizeof_value("sizeof(int8_t)"), Some(1));
        assert_eq!(extract_sizeof_value("sizeof(uint8_t)"), Some(1));
        assert_eq!(extract_sizeof_value("sizeof(size_t)"), Some(8));
        assert_eq!(extract_sizeof_value("sizeof(long long)"), Some(8));
        assert_eq!(extract_sizeof_value("sizeof(unsigned long long)"), Some(8));
    }

    #[test]
    fn sizeof_pointer_types_are_eight_bytes_regardless_of_base_type() {
        // "int*"/"char*"/"wchar_t*" were dead table entries: the bare
        // "int"/"char"/"wchar_t" checks matched first and returned the
        // base type's size instead of the pointer size.
        assert_eq!(extract_sizeof_value("sizeof(int*)"), Some(8));
        assert_eq!(extract_sizeof_value("sizeof(char*)"), Some(8));
        assert_eq!(extract_sizeof_value("sizeof(wchar_t*)"), Some(8));
        assert_eq!(extract_sizeof_value("sizeof(void*)"), Some(8));
        assert_eq!(extract_sizeof_value("sizeof(struct foo*)"), Some(8));
    }

    #[test]
    fn malloc_size_returns_element_count_bytes_returns_total() {
        // N * sizeof(T): element count vs byte total diverge here.
        assert!(matches!(
            calculate_malloc_size("5 * sizeof(int)"),
            Some(BufferSize::DynamicCalculated(5))
        ));
        assert_eq!(calculate_alloc_bytes("5 * sizeof(int)"), Some(20));
        // Variable count → Dynamic, never misread as sizeof(char)=1.
        assert!(matches!(
            calculate_malloc_size("n * sizeof(char)"),
            Some(BufferSize::Dynamic(_))
        ));
    }

    #[test]
    fn malloc_size_handles_nested_paren_arith_before_sizeof() {
        // (N*M) * sizeof(T): the inner '*' used to break Pattern 2's naive
        // split-on-first-'*' — now resolved via Pattern 1.5.
        assert!(matches!(
            calculate_malloc_size("(4*3) * sizeof(int)"),
            Some(BufferSize::DynamicCalculated(12))
        ));
        // (N+M) * sizeof(T) and (N-M) * sizeof(T) already worked via
        // Pattern 2's arithmetic fallback — confirm Pattern 1.5 doesn't
        // change their answer.
        assert!(matches!(
            calculate_malloc_size("(4+3) * sizeof(int)"),
            Some(BufferSize::DynamicCalculated(7))
        ));
        assert!(matches!(
            calculate_malloc_size("(10-2) * sizeof(char)"),
            Some(BufferSize::DynamicCalculated(8))
        ));
    }

    #[test]
    fn malloc_size_handles_reversed_sizeof_times_count_order() {
        // sizeof(T) * COUNT: calculate_malloc_size only tried
        // COUNT * sizeof(T) before; the reversed order used to fall through
        // to Dynamic even though COUNT is a plain number.
        assert!(matches!(
            calculate_malloc_size("sizeof(int) * 5"),
            Some(BufferSize::DynamicCalculated(5))
        ));
        assert_eq!(calculate_alloc_bytes("sizeof(int) * 5"), Some(20));
        // Reversed order with a variable count still falls back to Dynamic
        // for calculate_malloc_size (Pattern 2's explicit early return).
        assert!(matches!(
            calculate_malloc_size("sizeof(char) * n"),
            Some(BufferSize::Dynamic(_))
        ));
        // calculate_alloc_bytes has no such guard and falls through to
        // Pattern 3's whole-string sizeof lookup here — pre-existing
        // behavior, unchanged by this task, same as the forward order
        // ("n * sizeof(char)") already exhibited.
        assert_eq!(calculate_alloc_bytes("sizeof(char) * n"), Some(1));
    }

    #[test]
    fn eval_arith_matches_checked_semantics() {
        assert_eq!(eval_arith(Some(10), Some("+"), Some(1)), Some(11));
        assert_eq!(eval_arith(Some(10), Some("-"), Some(3)), Some(7));
        assert_eq!(eval_arith(Some(4), Some("*"), Some(3)), Some(12));
        // Bare N (no operator) passes through.
        assert_eq!(eval_arith(Some(8), None, None), Some(8));
        // Underflow/overflow and malformed shapes yield None.
        assert_eq!(eval_arith(Some(3), Some("-"), Some(5)), None);
        assert_eq!(eval_arith(Some(usize::MAX), Some("+"), Some(1)), None);
        assert_eq!(eval_arith(None, Some("+"), Some(1)), None);
        assert_eq!(eval_arith(Some(1), Some("/"), Some(1)), None);
    }
}
