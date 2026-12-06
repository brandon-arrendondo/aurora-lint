//! Initialization-state forward dataflow analysis using the CFG.
//!
//! Tracks whether local variables have been initialized at every point in a
//! function. Used by EXP33-C to detect reads of uninitialized memory with
//! proper flow sensitivity through branches, loops, and early returns.

use super::cfg::{BasicBlock, BlockId, CfgEdge, FunctionCfg};
use super::const_eval;
use super::dataflow::{find_node_at_range, StatementLookup};
use super::macro_expand::FunctionMacro;
use super::name_writes::strip_parens;
use crate::utility::cert_c::node_children::NodeChildren;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use tree_sitter::Node;

// ---------------------------------------------------------------------------
// Init lattice
// ---------------------------------------------------------------------------

/// Initialization state for a single variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitState {
    /// Definitely uninitialized on all reaching paths.
    Uninitialized,
    /// Initialized on some paths but not all.
    MaybeUninitialized,
    /// Definitely initialized on all reaching paths.
    Initialized,
    /// Allocated via malloc/alloca — pointer is set but content is uninitialized.
    MallocUninitialized,
    /// Allocated and content written (calloc, memset after malloc, etc.).
    MallocInitialized,
}

impl InitState {
    /// Lattice join: merge two states from converging paths.
    pub fn join(self, other: InitState) -> InitState {
        use InitState::*;
        if self == other {
            return self;
        }
        match (self, other) {
            // MallocUninitialized + MallocInitialized → MallocInitialized
            // If content was initialized on any path, treat as initialized.
            // Catches loop-based initialization patterns (alloc then loop-write).
            (MallocUninitialized, MallocInitialized) | (MallocInitialized, MallocUninitialized) => {
                MallocInitialized
            }
            // Initialized + Uninitialized → MaybeUninitialized
            (Initialized, Uninitialized) | (Uninitialized, Initialized) => MaybeUninitialized,
            // Initialized + Malloc* → Initialized for the pointer itself.
            // The pointer is assigned on all paths; only content differs.
            (Initialized, MallocUninitialized)
            | (MallocUninitialized, Initialized)
            | (Initialized, MallocInitialized)
            | (MallocInitialized, Initialized) => Initialized,
            // MaybeUninitialized absorbs everything
            (MaybeUninitialized, _) | (_, MaybeUninitialized) => MaybeUninitialized,
            // Uninitialized + Malloc* → MaybeUninitialized
            _ => MaybeUninitialized,
        }
    }

    /// Returns true if a read at this state is potentially unsafe.
    pub fn is_unsafe(self) -> bool {
        matches!(
            self,
            InitState::Uninitialized | InitState::MaybeUninitialized
        )
    }

    /// Returns true if content access (dereference/subscript) is unsafe.
    pub fn is_content_unsafe(self) -> bool {
        matches!(
            self,
            InitState::Uninitialized
                | InitState::MaybeUninitialized
                | InitState::MallocUninitialized
        )
    }
}

/// Whether a conditionally-written output parameter (an index in
/// `FunctionSummary::conditional_modifies_params`) has a write that is
/// PROVEN to line up with the function's own return value on every one of
/// its simple, literal-constant returning paths -- e.g. lua's
/// `lua_getstack`, which returns `1` on every path that wrote `*ar` and `0`
/// on every path that did not.
///
/// This is a stronger claim than `conditional_modifies_params` alone: that
/// field only proves a write is not exhaustive, not that a caller can tell
/// which outcome it got. A caller that checks the return value in a
/// diverging guard (`if (!lua_getstack(L, level, &ar)) return;`) has, on the
/// surviving path, proof the write happened -- but only when this
/// correlation itself is proven, never by assuming the common
/// zero-is-failure convention holds.
///
/// Computed once per function body, from returns whose value is a literal
/// integer constant or a local variable holding one (never a general
/// expression) -- see `compute_conditional_write_return_correlation` in
/// `function_summary.rs`. Absent (not `false`) means unproven, which callers
/// must treat as "cannot say", the same discipline
/// `forwards_to_indirect_call` uses for indirection it cannot resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ReturnCorrelation {
    /// The write happened on every path returning non-zero ("truthy" /
    /// success) and on none returning zero.
    WriteOnTruthy,
    /// The reverse: the write happened on every path returning zero and on
    /// none returning non-zero.
    WriteOnFalsy,
}

// ---------------------------------------------------------------------------
// Variable metadata
// ---------------------------------------------------------------------------

/// Per-variable info tracked alongside InitState.
#[derive(Debug, Clone, PartialEq)]
pub struct VarInfo {
    /// This variable's current initialization state.
    pub state: InitState,
    /// Whether the variable's element type is `unsigned char`.
    pub is_unsigned_char: bool,
    /// Whether the variable is an array.
    pub is_array: bool,
    /// Whether the variable has static storage duration.
    pub is_static: bool,
    /// True for `char` or `wchar_t` arrays. Used to distinguish char buffers
    /// (CWE-665: strcat reads from uninit buffer) from int/double/struct arrays
    /// (CWE-457: content read via subscript) for array-decay suppression logic.
    pub is_char_type: bool,
    /// Element count from `malloc(N * sizeof(T))` / `ALLOCA(N * sizeof(T))`.
    /// Used to detect partial initialization loops.
    pub allocation_count: Option<usize>,
    /// The elements of an allocated buffer that the writes to its content
    /// covered, by constant offset, while those writes are all it has had:
    /// `data[0] = '\0'` covers element 0. `Some` only with
    /// [`InitState::MallocInitialized`], which such a write still sets, so a
    /// read of the whole buffer (a string read needing the terminator at
    /// element 0) is judged as before, and only a read of one element asks
    /// whether it was covered ([`VarInfo::element_written`]). `None` there
    /// means the content was written whole, or by a write no offset
    /// describes.
    pub elements_written: Option<BTreeSet<i64>>,
    /// Whether a pointer into the buffer this variable points to has been
    /// stored elsewhere or handed to a call, or the variable stepped, since
    /// the buffer was allocated ([`forget_elements_reached_by`]). Writes
    /// through that copy are not counted from the buffer's start, so once
    /// it is set, no later constant-offset write starts an element set:
    /// `q = p; p[0] = 1; q[3] = 7` writes element 3 too.
    pub elements_escaped: bool,
    /// The layout of the structure type the variable is declared with, when
    /// the file holds the definition in scope at the declaration
    /// ([`StructureLayouts::resolve`]): a structure (not a union, an array or
    /// a pointer) whose members a write to one of them leaves apart. A write
    /// to one member of a union initializes its storage, so a union is never
    /// one.
    pub structure: Option<Arc<StructureLayout>>,
    /// The members of a structure written so far, by name, while writes to
    /// its members (`s.a = 1`, `s.a.x = 1`, `s.a[0] = 1`) are all it has had
    /// on every path: `Some` only with [`InitState::Initialized`], set by the
    /// first such write to an uninitialized structure. A read of a member
    /// outside it reads one never written (`s.a = 1; use(s.b);`). `None`
    /// means the structure was written whole (by an initializer, an
    /// assignment, a copy into it, or a call it is handed to), or is not
    /// tracked by member. The set is a must-set: paths join to the members
    /// both wrote, as an object written on only one path is maybe
    /// uninitialized.
    /// The set holds each storage by its number in the layout
    /// ([`StructureLayout::storage_id`]), sorted, and is shared between the
    /// states it passes through unchanged, copied only when a write changes
    /// it.
    pub members_written: Option<Arc<Vec<u32>>>,
    /// The state a string read sees, when the last write was the store
    /// after a copy loop of a value that may not be zero
    /// ([`stores_after_a_copy_loop`]): the loop and the store wrote every
    /// element up to the store, so the variable counts as written for a
    /// read that takes a count of those elements (`memcmp(d, s, i + 1)`),
    /// but a reader that stops only at a terminator (`strlen(d)`) runs on
    /// past the store into elements nothing wrote. `None` once any other
    /// write reaches the variable, as it may have written a terminator.
    pub unterminated: Option<InitState>,
}

impl VarInfo {
    /// A new variable tracked with the given initial state and every other
    /// flag/count at its default.
    pub fn new(state: InitState) -> Self {
        Self {
            state,
            is_unsigned_char: false,
            is_array: false,
            is_static: false,
            is_char_type: false,
            allocation_count: None,
            elements_written: None,
            elements_escaped: false,
            structure: None,
            members_written: None,
            unterminated: None,
        }
    }

    /// The variable written whole: its state Initialized, and every member
    /// with it.
    pub fn initialize(&mut self) {
        self.state = InitState::Initialized;
        self.members_written = None;
        self.unterminated = None;
    }

    /// Whether `member` of this structure is one its writes so far leave
    /// unwritten on some path ([`VarInfo::members_written`]).
    pub fn member_unwritten(&self, member: &str) -> bool {
        let id = self
            .structure
            .as_ref()
            .and_then(|layout| layout.storage_id(member));
        self.state == InitState::Initialized
            && self
                .members_written
                .as_ref()
                .is_some_and(|written| id.is_none_or(|id| written.binary_search(&id).is_err()))
    }

    /// Whether the element at `offset` of the buffer this variable points to
    /// holds a written value as far as its writes show: every element of a
    /// buffer written whole, and only the covered ones of a buffer written
    /// only at constant offsets.
    pub fn element_written(&self, offset: i64) -> bool {
        self.elements_written
            .as_ref()
            .is_none_or(|written| written.contains(&offset))
    }

    /// Whether the constant-offset writes cover every element the
    /// allocation holds (`allocation_count`), which is the whole buffer.
    fn elements_cover_allocation(&self) -> bool {
        let (Some(written), Some(count)) = (self.elements_written.as_ref(), self.allocation_count)
        else {
            return false;
        };
        i64::try_from(count).is_ok_and(|count| (0..count).all(|k| written.contains(&k)))
    }
}

/// The elements written to a buffer after paths with `a` and `b` join into
/// `state`. The join counts content as written when either path wrote it
/// ([`InitState::join`]), so the elements are those either path wrote, and
/// all of them once either path wrote the whole buffer. This is that
/// may-join, as optimistic as the state it refines: an element in the set
/// was written on some path, not proved written on every one.
fn join_elements(a: &VarInfo, b: &VarInfo, state: InitState) -> Option<BTreeSet<i64>> {
    if state != InitState::MallocInitialized {
        return None;
    }
    fn written(info: &VarInfo) -> Option<Option<&BTreeSet<i64>>> {
        (info.state == InitState::MallocInitialized).then_some(info.elements_written.as_ref())
    }
    match (written(a), written(b)) {
        (Some(None), _) | (_, Some(None)) | (None, None) => None,
        (Some(Some(x)), Some(Some(y))) => Some(x.union(y).copied().collect()),
        (Some(Some(x)), None) | (None, Some(Some(x))) => Some(x.clone()),
    }
}

/// The members of a structure written on both of two joining paths, when
/// the join leaves it Initialized: a path that wrote it whole wrote every
/// member, so the other path's members are those both wrote. A storage
/// holding an array is kept when either path wrote it, as a plain array
/// written on one path is ([`StructureLayout::array_storage_ids`]): an
/// element write in a loop that may not run fills it as far as an
/// element read is concerned.
fn join_members(a: &VarInfo, b: &VarInfo, state: InitState) -> Option<Arc<Vec<u32>>> {
    if state != InitState::Initialized {
        return None;
    }
    let arrays: &[u32] = a
        .structure
        .as_deref()
        .map(|layout| layout.array_storage_ids.as_slice())
        .unwrap_or(&[]);
    let joined = join_member_sets(&a.members_written, &b.members_written);
    if arrays.is_empty() {
        return joined;
    }
    let mut joined = joined?;
    let either = |id: u32| {
        [&a.members_written, &b.members_written]
            .iter()
            .any(|side| side.as_ref().is_none_or(|w| w.binary_search(&id).is_ok()))
    };
    for &id in arrays {
        if either(id) {
            if let Err(at) = joined.binary_search(&id) {
                Arc::make_mut(&mut joined).insert(at, id);
            }
        }
    }
    Some(joined)
}

/// The members both of two sets hold, a missing set holding every member.
fn join_member_sets(a: &Option<Arc<Vec<u32>>>, b: &Option<Arc<Vec<u32>>>) -> Option<Arc<Vec<u32>>> {
    match (a, b) {
        (Some(x), Some(y)) if Arc::ptr_eq(x, y) || x == y => Some(Arc::clone(x)),
        (Some(x), Some(y)) => {
            // Both sorted: walk them side by side.
            let (mut i, mut j, mut both) = (0, 0, Vec::new());
            while i < x.len() && j < y.len() {
                match x[i].cmp(&y[j]) {
                    std::cmp::Ordering::Less => i += 1,
                    std::cmp::Ordering::Greater => j += 1,
                    std::cmp::Ordering::Equal => {
                        both.push(x[i]);
                        i += 1;
                        j += 1;
                    }
                }
            }
            Some(Arc::new(both))
        }
        (Some(x), None) | (None, Some(x)) => Some(x.clone()),
        (None, None) => None,
    }
}

/// What a string read sees after two paths join into `state`: on a path
/// that left the variable unterminated ([`VarInfo::unterminated`]) the
/// read runs into unwritten elements, so the join keeps that path's state,
/// joined with the other's when both did. Only an Initialized join holds
/// one; any other state is reported for every read already.
fn join_unterminated(a: &VarInfo, b: &VarInfo, state: InitState) -> Option<InitState> {
    if state != InitState::Initialized {
        return None;
    }
    match (a.unterminated, b.unterminated) {
        (Some(x), Some(y)) => Some(x.join(y)),
        (Some(x), None) | (None, Some(x)) => Some(x.join(InitState::Initialized)),
        (None, None) => None,
    }
}

/// State map: variable name -> VarInfo.
pub type InitStateMap = HashMap<String, VarInfo>;

/// Whether two facts about one variable track it by the same structure
/// layout.
fn same_structure(a: &Option<Arc<StructureLayout>>, b: &Option<Arc<StructureLayout>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a == b,
        (None, None) => true,
        _ => false,
    }
}

/// Join two state maps (union of keys, lattice join per key).
/// Variables present in one map but not the other are copied as-is from
/// the side that has them. This handles loop-local variables that are
/// only declared inside one branch.
fn join_states(a: &InitStateMap, b: &InitStateMap) -> InitStateMap {
    let mut result = a.clone();
    for (var, info_b) in b {
        let entry = result.entry(var.clone()).or_insert_with(|| info_b.clone());
        let state = entry.state.join(info_b.state);
        entry.elements_written = join_elements(entry, info_b, state);
        entry.elements_escaped |= info_b.elements_escaped;
        entry.members_written = join_members(entry, info_b, state);
        entry.unterminated = join_unterminated(entry, info_b, state);
        if !same_structure(&entry.structure, &info_b.structure) {
            entry.structure = None;
            entry.members_written = None;
        }
        entry.state = state;
    }
    result
}

/// The join of two facts about one variable: the state's lattice join, the
/// type flags OR'd (a name two declarations give different types keeps
/// every reading), and an allocation count kept only when both agree.
fn join_var_info(a: &VarInfo, b: &VarInfo) -> VarInfo {
    let state = a.state.join(b.state);
    VarInfo {
        state,
        elements_written: join_elements(a, b, state),
        elements_escaped: a.elements_escaped || b.elements_escaped,
        members_written: join_members(a, b, state),
        unterminated: join_unterminated(a, b, state),
        structure: a
            .structure
            .clone()
            .filter(|_| same_structure(&a.structure, &b.structure)),
        is_unsigned_char: a.is_unsigned_char || b.is_unsigned_char,
        is_array: a.is_array || b.is_array,
        is_static: a.is_static || b.is_static,
        is_char_type: a.is_char_type || b.is_char_type,
        allocation_count: if a.allocation_count == b.allocation_count {
            a.allocation_count
        } else {
            None
        },
    }
}

/// `old` joined with `new`, variable by variable: a loop head's entry never
/// moves down from one visit to the next (see `analyze_init_states_with_statics`).
fn accumulate(old: &InitStateMap, new: &InitStateMap) -> InitStateMap {
    let mut result = old.clone();
    for (var, info) in new {
        let joined = match result.get(var) {
            Some(prev) => join_var_info(prev, info),
            None => info.clone(),
        };
        result.insert(var.clone(), joined);
    }
    result
}

/// Join with goto-awareness: variables present in `normal_path` but absent
/// in `goto_path` are treated as Uninitialized on the goto path (the goto
/// skipped the declaration).
fn join_with_goto(normal_path: &InitStateMap, goto_path: &InitStateMap) -> InitStateMap {
    let mut result = HashMap::new();
    let all_keys: HashSet<&String> = normal_path.keys().chain(goto_path.keys()).collect();
    for var in all_keys {
        match (normal_path.get(var), goto_path.get(var)) {
            (Some(ia), Some(ib)) => {
                let mut merged = ia.clone();
                merged.state = ia.state.join(ib.state);
                merged.members_written = join_members(ia, ib, merged.state);
                merged.unterminated = join_unterminated(ia, ib, merged.state);
                result.insert(var.clone(), merged);
            }
            (Some(ia), None) => {
                // Variable declared on normal path, skipped by goto
                let mut merged = ia.clone();
                merged.state = ia.state.join(InitState::Uninitialized);
                if merged.state != InitState::Initialized {
                    merged.members_written = None;
                    merged.unterminated = None;
                }
                result.insert(var.clone(), merged);
            }
            (None, Some(ib)) => {
                result.insert(var.clone(), ib.clone());
            }
            (None, None) => unreachable!(),
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Analysis result
// ---------------------------------------------------------------------------

/// Result of init-state analysis for one function.
#[allow(dead_code)]
pub struct InitAnalysisResult {
    /// Init-state map at the entry of each block.
    pub block_entry_states: HashMap<BlockId, InitStateMap>,
    /// Init-state map at the exit of each block.
    pub block_exit_states: HashMap<BlockId, InitStateMap>,
    /// Variables tracked during analysis.
    pub tracked_vars: HashSet<String>,
}

// ---------------------------------------------------------------------------
// Known function behavior
// ---------------------------------------------------------------------------

/// Common C library initializer suffixes. A function whose name ends with one
/// of these (e.g., `os_memset`, `wp_memcpy`) is treated as an initializing function
/// with the same argument semantics as the base function.
const INITIALIZER_SUFFIXES: &[&str] = &[
    "memset", "memcpy", "memmove", "strcpy", "strncpy", "sprintf", "snprintf", "bzero", "strcat",
    "strncat",
];

/// Check if `func_name` is a known initializing function (exact match or suffix wrapper).
/// Returns the canonical base name if matched, or None.
pub fn match_initializing_function(func_name: &str) -> Option<&'static str> {
    if let Some(&entry) = INITIALIZING_FUNCTIONS.iter().find(|&&e| e == func_name) {
        return Some(entry);
    }
    // Suffix match: os_memset → memset, wp_memcpy → memcpy, etc. This
    // assumes the matched wrapper keeps the same argument order as the
    // libc function it's named after -- true for the vast majority of
    // suffix wrappers, but NOT for sqlite3_snprintf, whose destination
    // buffer is argument 1 (size is argument 0), unlike libc snprintf's
    // dest-at-0. That's why it's an exact INITIALIZING_FUNCTIONS entry
    // above rather than falling through to this suffix match,
    // which would otherwise resolve it to plain "snprintf" and get its
    // destination argument index wrong.
    INITIALIZER_SUFFIXES
        .iter()
        .find(|&&suffix| func_name.len() > suffix.len() && func_name.ends_with(suffix))
        .copied()
}

/// Functions that initialize their output arguments.
pub const INITIALIZING_FUNCTIONS: &[&str] = &[
    "memset",
    "memcpy",
    "memmove",
    "strcpy",
    "strncpy",
    "sprintf",
    "snprintf",
    // sqlite3_snprintf(size, dest, fmt, ...) puts its destination buffer at
    // argument 1 (size at 0) -- the reverse of libc snprintf(dest, size,
    // fmt, ...). Listed here as its own exact entry so it never
    // falls through INITIALIZER_SUFFIXES' generic "ends with snprintf"
    // match, which would canonicalize it to plain "snprintf" and get
    // get_output_arg_indices' answer backwards.
    "sqlite3_snprintf",
    "fgets",
    "fread",
    "read",
    "recv",
    "scanf",
    "fscanf",
    "sscanf",
    "gets",
    "bzero",
    "strcat",
    "strncat",
    // POSIX/system functions that initialize via output pointers
    "gettimeofday",
    "getaddrinfo",
    "stat",
    "fstat",
    "lstat",
    "getrusage",
    "getsockname",
    "getpeername",
    "clock_gettime",
    "pthread_attr_init",
    "pthread_mutex_init",
    "pthread_cond_init",
    "regcomp",
    "regexec",
    "sigaction",
    "sigemptyset",
    "sigfillset",
    "mbrlen",
    "mbrtowc",
    "mbsrtowcs",
    "wcrtomb",
    "wcsrtombs",
];

/// Get which argument indices are output (initialized) for known functions.
pub fn get_output_arg_indices(func_name: &str) -> Vec<usize> {
    match func_name {
        "memset" | "memcpy" | "memmove" | "strcpy" | "strncpy" | "sprintf" | "snprintf"
        | "strcat" | "strncat" | "bzero" => vec![0],
        // sqlite3_snprintf(size, dest, fmt, ...) — dest is argument 1, not 0
        // . Must be its own case: the generic "snprintf" arm above
        // is for libc's dest-at-0 order and would get this backwards.
        "sqlite3_snprintf" => vec![1],
        "fgets" | "gets" => vec![0],
        "fread" => vec![0],
        // `read(fd, buf, count)`/`recv(sockfd, buf, len, flags)`: the
        // output buffer is argument 1, not 0 (unlike `fread(ptr, ...)`,
        // whose buffer really is argument 0) -- an earlier fix, hostap's
        // `read(rfkill->fd, &event, sizeof(event))` was never recognized
        // as initializing `event` because `rfkill->fd` (index 0) was
        // checked instead.
        "read" | "recv" => vec![1],
        // The scanf family is variadic: which arguments are outputs
        // depends on the format string, not on a fixed position, so it
        // has no answer to give here. `variadic_output_from_index` is
        // what carries it -- and an empty list on its own used to mean
        // strictly LESS credit than not being listed at all. See the note there.
        "scanf" | "fscanf" | "sscanf" => vec![],
        "gettimeofday" => vec![0],
        "getaddrinfo" => vec![3],
        "stat" | "fstat" | "lstat" => vec![1],
        "getrusage" => vec![1],
        "getsockname" | "getpeername" => vec![1, 2],
        "clock_gettime" => vec![1],
        "pthread_attr_init" | "pthread_mutex_init" | "pthread_cond_init" => vec![0],
        "sigaction" => vec![2],
        "sigemptyset" | "sigfillset" => vec![0],
        "regcomp" => vec![0],
        "mbrlen" | "mbrtowc" | "mbsrtowcs" | "wcrtomb" | "wcsrtombs" => vec![],
        "regexec" => vec![],
        _ => vec![0], // Default: first arg is output
    }
}

/// The first argument index from which EVERY remaining argument is an output,
/// for the variadic scanf family.
///
/// `get_output_arg_indices` returns fixed positions and cannot express "and
/// all the rest", so `scanf`/`fscanf`/`sscanf` sit there as an empty list.
/// That made membership in `INITIALIZING_FUNCTIONS` strictly WORSE than
/// absence: `try_process_known_initializing_function` returned true anyway,
/// short-circuiting the `&var` credit `process_unknown_function_call` gives
/// every unlisted name, so `sscanf(s, "%d", &x)` left `x` uninitialised where
/// an unlisted `getsockopt(..., &x, ...)` did not.
///
/// Modelling the shape rather than falling through keeps argument 0 of
/// `fscanf`/`sscanf` an INPUT, which the fallback would have credited: an
/// unwritten `char buf[64]` handed to `sscanf(buf, ...)` is the defect, not a
/// false positive.
pub fn variadic_output_from_index(func_name: &str) -> Option<usize> {
    match func_name {
        // scanf(fmt, &a, &b, ...)
        "scanf" => Some(1),
        // fscanf(stream, fmt, &a, ...) / sscanf(src, fmt, &a, ...)
        "fscanf" | "sscanf" => Some(2),
        _ => None,
    }
}

/// Functions known to only READ from their pointer arguments (not initialize).
pub fn is_non_initializing_function(func_name: &str) -> bool {
    matches!(
        func_name,
        "mbrlen"
            | "mbrtowc"
            | "mbsrtowcs"
            | "wcrtomb"
            | "wcsrtombs"
            | "regexec"
            | "memcmp"
            | "strcmp"
            | "strncmp"
            | "wmemcmp"
            | "wcscmp"
            | "wcsncmp"
            | "printf"
            | "fprintf"
            | "vprintf"
            | "vfprintf"
            | "puts"
            | "fputs"
            | "putchar"
            | "fputc"
            | "strlen"
            | "wcslen"
            | "strchr"
            | "strrchr"
            | "strstr"
            | "strpbrk"
            | "crc32"
            | "md5"
            | "sha1"
            | "sha256"
            | "fwrite"
            | "write"
            | "send"
            | "sendto"
    )
}
// Iterator/find/output macro semantics now live in
// `crate::analyze::macro_semantics` (positional roles), replacing the former
// first-arg-only FOR_EACH_MACROS list.

// ---------------------------------------------------------------------------
// Analysis configuration
// ---------------------------------------------------------------------------

/// The constants a file's conditions fold through: the file's own, then the
/// project's globals, then its `#define` constants, each project table read
/// in place less the names its filter withholds. The same answers as one map
/// built from them in that order of precedence, without copying the
/// project's tables into every file.
#[derive(Clone, Default)]
pub struct FileConstants {
    /// The file's own file-scope constants and constant functions.
    pub own: HashMap<String, i64>,
    /// The project's global constants, less `withheld_globals`.
    pub globals: Arc<HashMap<String, i64>>,
    /// The globals that are constants only in a closed program, when it is not one.
    pub withheld_globals: Arc<HashSet<String>>,
    /// The project's macro constants, less `withheld_macros`.
    pub macros: Arc<HashMap<String, i64>>,
    /// The macro constants whose value some configuration changes.
    pub withheld_macros: Arc<HashSet<String>>,
}

impl const_eval::ConstantLookup for FileConstants {
    fn get(&self, name: &str) -> Option<&i64> {
        self.own
            .get(name)
            .or_else(|| {
                self.globals
                    .get(name)
                    .filter(|_| !self.withheld_globals.contains(name))
            })
            .or_else(|| {
                self.macros
                    .get(name)
                    .filter(|_| !self.withheld_macros.contains(name))
            })
    }
}

/// Configuration for init-state analysis, carrying interprocedural info.
#[derive(Default)]
pub struct InitAnalysisConfig {
    /// Functions with pointer params that are only conditionally initialized.
    /// Maps function name → set of parameter indices where `*param = ...` only
    /// appears inside conditionals. Other params are assumed initialized normally.
    pub conditionally_init_fns: HashMap<String, HashSet<usize>>,
    /// Cross-file functions that dereference pointer params without modifying them.
    /// Maps function name → set of param indices that are read-only dereferenced.
    /// When `&var` is passed at these positions, var should NOT be marked initialized.
    pub read_only_deref_fns: HashMap<String, HashSet<usize>>,
    /// File-scope constants (static const and static variables with known init values),
    /// over the project's. Used for dead-branch elimination when conditions evaluate
    /// to known constants.
    pub file_scope_constants: FileConstants,
    /// Output-parameter indices for invoked function-like macros (from the
    /// macro-expansion engine, `macro_expand::macro_output_param_indices`). When
    /// a macro at one of these positions takes a bare identifier, the macro
    /// *writes* that variable (e.g. curl's `CF_DATA_SAVE(save, …)` assigns
    /// `save`), so it becomes Initialized — clearing "used uninitialized" FPs on
    /// macro output arguments. Keyed by macro name; only invoked macros present.
    pub macro_output_params: HashMap<String, Vec<usize>>,
    /// Argument indices of invoked function-like macros that some build's
    /// definition drops while every other build drops or assigns them
    /// (`macro_expand::macro_untouched_param_indices`). A bare identifier
    /// there is neither read nor written at the invocation, so a read check
    /// skips it and the variable's state carries on to its next use.
    pub macro_untouched_params: HashMap<String, Vec<usize>>,
    /// Output-parameter indices for cross-file functions, computed from the
    /// prescan's `FunctionSummary::modifies_params` (an earlier fix follow-on to
    /// an earlier fix: un-blinding `#ifdef`-wrapped code to the CFG exposed how many
    /// real, in-repo functions like `erp_parse_tlvs(pos, end, &tlvs, ...)`
    /// write through a non-stdlib, non-macro pointer param that
    /// `get_output_arg_indices`'s hardcoded stdlib table has no entry for).
    /// When `&var` is passed at one of these positions, var is Initialized —
    /// same effect as `macro_output_params`, but sourced from an actual
    /// function body rather than a macro expansion.
    pub cross_file_output_params: HashMap<String, HashSet<usize>>,
    /// Cross-file functions that write through a pointer param on only SOME of
    /// their paths — the prescan's MAY-write set minus its MUST-write set. The
    /// cross-file counterpart of `conditionally_init_fns`, which
    /// `scan_conditionally_init_functions` can only populate for callees
    /// defined in the file under analysis.
    ///
    /// Without this, such a callee fell through to
    /// `process_unknown_function_call`, whose "assume `&var` initializes"
    /// default credited the conditional write as a full one: curl's
    /// `Curl_sasl_decode_mech(ptr, maxlen, &llen)` writes `*len` only when a
    /// mechanism name matches its table, and `openldap.c`'s caller reads
    /// `llen` on the no-match path (a real-world bug).
    ///
    /// Kept disjoint from `cross_file_output_params` by construction, and
    /// deliberately excludes parameters carrying an undischarged
    /// `modifies_params_pending` obligation: those are UNKNOWN coverage, not
    /// known-conditional coverage, and demoting them would act on the absence
    /// of an answer.
    pub cross_file_conditional_output_params: HashMap<String, HashSet<usize>>,
    /// For a subset of `cross_file_conditional_output_params`'s indices, the
    /// PROVEN correlation between the write and the callee's own return
    /// value (`FunctionSummary::conditional_write_return_correlation`).
    ///
    /// Lets the dataflow promote a `&var` argument from `MaybeUninitialized`
    /// straight to `Initialized` along the specific CFG edge where the
    /// caller's own guard proves the callee took the writing path (e.g. the
    /// fallthrough of `if (!lua_getstack(L, level, &ar)) return;`) --
    /// without this, EVERY conditional writer's output stayed
    /// `MaybeUninitialized` even after a guard that, read correctly, settles
    /// it. Absent for a function name/index means unproven, so the edge
    /// refinement leaves the state exactly where
    /// `try_process_cross_file_conditional_output_params` put it.
    pub cross_file_conditional_output_return_correlation:
        HashMap<String, HashMap<usize, ReturnCorrelation>>,
    /// The declared environment does not zero objects of static storage
    /// duration before `main` (the `static_zero_init` contract is off:
    /// bare-metal startup that skips clearing `.bss`). A block-scope
    /// `static` or `_Thread_local` with no initializer then starts
    /// Uninitialized, so a read before this function writes it is a use of
    /// an indeterminate value. File-scope objects are not affected: any
    /// function in the program may write one, and an intraprocedural
    /// analysis cannot order those writes.
    pub static_storage_not_zeroed: bool,
    /// `#define ALIAS target` renamings in force for this file
    /// (`const_eval::merged_macro_aliases`), with an alias that names an
    /// allocator in some build mapped to it. An initializer's callee is
    /// classified as the name this resolves it to: valkey calls
    /// `zrealloc(...)`, `#define zrealloc valkey_realloc`, and it is
    /// `valkey_realloc` the project declares an allocator.
    pub macro_aliases: Arc<HashMap<String, String>>,
    /// Function-like macro definitions in scope for this file. An
    /// initializer that invokes one is classified as its expansion, so
    /// `#define my_malloc(n) malloc(n)` allocates as `malloc` does.
    pub function_macros: Arc<HashMap<String, FunctionMacro>>,
    /// The structures the file defines, by the scope of each definition
    /// ([`structure_layouts`]): a variable declared with one has its members
    /// tracked one by one ([`VarInfo::members_written`]).
    pub structure_layouts: Arc<StructureLayouts>,
    /// What the transfer reads again each time a read replays its block,
    /// kept the first time it is read.
    pub memo: TransferMemo,
    /// The object-like macros the project's files and headers define as a
    /// character constant, an integer literal or another name, with each
    /// definition, or a conflict where two files define a name differently
    /// ([`crate::analyze::context::ProjectContext::char_macro_constants`]).
    pub char_macro_constants: Arc<HashMap<String, crate::analyze::const_eval::CharMacro>>,
    /// The file's own `#define`s and `#undef`s, in order
    /// ([`const_eval::ObjectMacroEvents`]), read the first time a name
    /// needs them.
    pub file_macro_bodies: std::cell::OnceCell<const_eval::ObjectMacroEvents>,
}

// ---------------------------------------------------------------------------
// Transfer function
// ---------------------------------------------------------------------------

/// Apply the transfer function: simulate all statements in a basic block,
/// updating the init-state map.
fn apply_transfer(
    block: &BasicBlock,
    entry_state: &InitStateMap,
    statements: &StatementLookup,
    source: &str,
    tracked_vars: &mut HashSet<String>,
    config: &InitAnalysisConfig,
) -> InitStateMap {
    let mut state = entry_state.clone();
    for &(start, end) in &block.statements {
        if let Some(stmt_node) = statements.find(start, end) {
            process_statement(&stmt_node, source, &mut state, tracked_vars, config);
        }
    }
    state
}

/// Process a single statement for initialization effects.
fn process_statement(
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    tracked_vars: &mut HashSet<String>,
    config: &InitAnalysisConfig,
) {
    match node.kind() {
        "declaration" => process_declaration(node, source, state, tracked_vars, config),
        "expression_statement" => {
            // Unwrap to the actual expression
            for child in node.child_nodes() {
                if child.kind() != ";" {
                    process_expression(&child, source, state, tracked_vars, config);
                }
            }
        }
        "assignment_expression" | "update_expression" | "call_expression" | "comma_expression" => {
            process_expression(node, source, state, tracked_vars, config);
        }
        // For-loop initializer declarations appear directly as nodes
        "init_declarator" => {
            // Part of a declaration processed at the statement level
        }
        // GNU inline assembly: `asm("..." : "=r"(var) : ...)`.
        // Output operands (first `:` list) write into their `value` field
        // identifier, initializing those variables from the caller's
        // perspective. Mark all output-operand identifiers as Initialized
        // so reads after the asm statement do not falsely flag.
        "gnu_asm_expression" => {
            process_gnu_asm(node, source, state);
        }
        _ => {
            // Recursively search for init-relevant expressions in nested nodes
            // (e.g., call inside binary_expression inside parenthesized_expression)
            find_and_process_init_expressions(node, source, state, tracked_vars, config);
        }
    }
    apply_nested_member_writes(node, source, state, None, config);
}

/// The numbers of the storages a member write covers
/// ([`member_storage_ids`]), `None` where they are not known.
type StorageIds = Option<Rc<[u32]>>;

/// A layout's address with an lvalue's node and byte range.
type NodeKey = (usize, usize, usize, usize);

/// The variable and member of each member write a statement nests
/// ([`nested_member_writes`]).
type MemberWrites = Rc<[(String, String)]>;

/// [`StorageIds`] with the layout they number, kept alive so its address
/// names no other layout while the memo lives.
type KeptStorageIds = (Arc<StructureLayout>, StorageIds);

/// What [`process_statement`] would otherwise work out anew each time a
/// read replays a block from its top, which a block of many statements
/// does once per read: per statement, the member writes nested in it
/// ([`apply_nested_member_writes`]), and per structure layout and member,
/// the storages a write to it covers ([`written_storage`]).
#[derive(Default)]
pub struct TransferMemo {
    /// By the statement's node and byte range: an analysis may read more
    /// than one tree of a file.
    nested_member_writes: RefCell<HashMap<(usize, usize, usize), MemberWrites>>,
    /// By the layout's address, which the layout kept beside it holds.
    storage_ids: RefCell<HashMap<(usize, String), KeptStorageIds>>,
    /// [`written_storage`] by the layout's address and the written lvalue's
    /// node and byte range.
    written_storages: RefCell<HashMap<NodeKey, StorageIds>>,
}

/// Whether the expression `write`, inside `statement`, is sequenced before
/// what the statement evaluates at `offset`: a comma operator's left
/// operand, the left operand of `&&` or `||`, or a conditional's condition
/// before the rest, an earlier declarator of a declaration, or an earlier
/// statement of a statement expression. Without one of them between the
/// write and the read (`(s.b = 2) + s.b`), the two are unsequenced and the
/// read may come first.
fn sequenced_before(write: &Node, offset: usize, statement: &Node) -> bool {
    let mut child = *write;
    while child.id() != statement.id() {
        let Some(parent) = child.parent() else {
            return false;
        };
        let after = offset >= child.end_byte() && offset < parent.end_byte();
        let separates = match parent.kind() {
            "comma_expression" | "declaration" | "compound_statement" => true,
            "binary_expression" => parent
                .child_by_field_name("operator")
                .is_some_and(|o| matches!(o.kind(), "&&" | "||")),
            "conditional_expression" => parent
                .child_by_field_name("condition")
                .is_some_and(|c| c.id() == child.id()),
            _ => false,
        };
        if after && separates {
            return true;
        }
        child = parent;
    }
    false
}

/// Count the writes the statement `node` makes to the members of a
/// structure tracked member by member ([`VarInfo::members_written`])
/// wherever in it they are: in a call's or a macro's argument
/// (`check(s.b = 3)`, `CHECK((s.p = malloc(4)) != NULL)`), an initializer
/// (`int r = (s.b = get()) + 1;`), a comma operand or a statement
/// expression (`({ s.b = 2; })`, a block in parentheses to the parser),
/// which the transfer above does not reach.
/// With `before`, only the writes that end before that offset, for a read
/// inside the statement. It only adds members a structure has written, or
/// ends its tracking where the storage written is not known, so it can only
/// end a report. Writes in the arms of a statement nested in it are not
/// the statement's own and are left alone.
fn apply_nested_member_writes(
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    before: Option<usize>,
    config: &InitAnalysisConfig,
) {
    // A write the transfer does not reach sits inside a call, parentheses,
    // a comma or a block: a statement without one (`s.b = 1;`) has none.
    let text = source.get(node.start_byte()..node.end_byte()).unwrap_or("");
    if !text.contains('.') || !text.contains('=') || !text.contains(['(', ',', '{']) {
        return;
    }
    let writes: MemberWrites = match before {
        None => {
            let known = config
                .memo
                .nested_member_writes
                .borrow()
                .get(&(node.id(), node.start_byte(), node.end_byte()))
                .cloned();
            known.unwrap_or_else(|| {
                let found: MemberWrites = nested_member_writes(node, source, None).into();
                config.memo.nested_member_writes.borrow_mut().insert(
                    (node.id(), node.start_byte(), node.end_byte()),
                    Rc::clone(&found),
                );
                found
            })
        }
        Some(_) => nested_member_writes(node, source, before).into(),
    };
    for (variable, member) in writes.iter() {
        let Some(info) = state
            .get_mut(variable)
            .filter(|i| i.state == InitState::Initialized && i.members_written.is_some())
        else {
            continue;
        };
        if let Some(path) = member.strip_prefix('*') {
            apply_member_deref_write(info, path, config);
            continue;
        }
        match member_storage_ids(info, member, config) {
            Some(storages) => {
                if let Some(written) = info.members_written.as_mut() {
                    for &id in storages.iter() {
                        if let Err(at) = written.binary_search(&id) {
                            Arc::make_mut(written).insert(at, id);
                        }
                    }
                }
            }
            None => info.members_written = None,
        }
    }
}

/// The variable and member of each plain assignment `node` holds whose left
/// side writes a member of a variable with `.` ([`member_write_target`]),
/// outside the arms of a statement nested in it; with `before`, only those
/// sequenced before that offset ([`sequenced_before`]).
fn nested_member_writes(node: &Node, source: &str, before: Option<usize>) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        if n.kind() == "assignment_expression"
            && before.is_none_or(|offset| sequenced_before(&n, offset, node))
            && n.child_by_field_name("operator")
                .is_some_and(|o| o.utf8_text(source.as_bytes()).ok() == Some("="))
        {
            if let Some(left) = n.child_by_field_name("left") {
                if let Some(target) = member_write_target(&left, source) {
                    found.push(target);
                } else {
                    // Marked as a store through the member, for the layout
                    // to judge ([`apply_member_deref_write`]).
                    found.extend(
                        member_deref_targets(&left, source)
                            .into_iter()
                            .map(|(variable, path)| (variable, format!("*{path}"))),
                    );
                }
            }
        }
        let mut cursor = n.walk();
        for child in n.named_children(&mut cursor) {
            let own = match child.kind() {
                "function_definition"
                | "if_statement"
                | "while_statement"
                | "for_statement"
                | "do_statement"
                | "switch_statement" => false,
                "compound_statement" => {
                    n.kind() == "parenthesized_expression" || n.id() == node.id()
                }
                // An operand of `sizeof`, `_Alignof` or `typeof` is not
                // evaluated: `sizeof(s.b = 1)` writes nothing.
                "sizeof_expression"
                | "alignof_expression"
                | "macro_type_specifier"
                | "typeof_specifier" => false,
                "call_expression" => !child.child_by_field_name("function").is_some_and(|f| {
                    matches!(
                        f.utf8_text(source.as_bytes()).unwrap_or(""),
                        "typeof"
                            | "__typeof__"
                            | "__typeof"
                            | "typeof_unqual"
                            | "__typeof_unqual__"
                    )
                }),
                _ => true,
            };
            if own {
                stack.push(child);
            }
        }
    }
    found
}

/// The state of a declaration with no initializer. An object with static or
/// thread storage duration (`static`, `_Thread_local`) is zero-initialized
/// when it has none (C11 6.7.9p10), so its value is determinate from the
/// start. Seeding it Uninitialized reported every read of an unwritten
/// `static` counter or buffer as "used without explicit initialization",
/// which EXP33-C, a rule about indeterminate values, never covers. An
/// `extern` declaration defines no object at all -- it names one defined
/// elsewhere (valkey setproctitle.c's block-scope `extern char **environ;`)
/// -- so it has no indeterminate value either.
fn uninitialized_unless_static(is_static: bool) -> InitState {
    if is_static {
        InitState::Initialized
    } else {
        InitState::Uninitialized
    }
}

/// Process a declaration for initialization tracking.
fn process_declaration(
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    tracked_vars: &mut HashSet<String>,
    config: &InitAnalysisConfig,
) {
    // Determine type properties
    let type_text = extract_type_text(node, source);
    let is_unsigned_char = type_text.contains("unsigned char")
        || type_text.contains("uint8_t")
        || type_text.contains("BYTE");
    let is_char_type =
        (type_text.contains("char") || type_text.contains("wchar_t")) && !is_unsigned_char;
    let is_static = type_text.contains("static")
        || crate::utility::cert_c::ast_utils::declaration_is_thread_local(node, source);
    let is_extern =
        crate::utility::cert_c::ast_utils::declaration_has_storage_class(node, "extern", source);

    // Process each declarator
    for child in node.child_nodes() {
        match child.kind() {
            "init_declarator" => {
                let var_name = get_declarator_name(&child, source);
                if var_name.is_empty() {
                    continue;
                }
                tracked_vars.insert(var_name.clone());

                // Has initializer — determine what kind
                if let Some(value) = child.child_by_field_name("value") {
                    // Process the initializer for side effects first (e.g.
                    // `int rc = sqlite3_prepare_v2(db, sql, -1, &pStmt, 0);`
                    // writes through `&pStmt` via the call's output
                    // argument). Mirrors `process_assignment_init`, which
                    // does the same for the RHS of a plain assignment —
                    // without this, a call embedded in a declaration's
                    // initializer was invisible to the output-parameter
                    // write recognition that already existed for
                    // assignment-statement form.
                    process_expression(&value, source, state, tracked_vars, config);
                    forget_elements_reached_by(&value, source, state);
                    let allocation = classify_allocation(&value, source, config);
                    let is_array = is_array_declarator(&child);
                    let mut info = VarInfo::new(allocation.state);
                    info.is_unsigned_char = is_unsigned_char;
                    info.is_char_type = is_char_type;
                    info.is_array = is_array;
                    info.is_static = is_static;
                    if matches!(allocation.state, InitState::MallocUninitialized) {
                        info.allocation_count = allocation.count;
                    }
                    state.insert(var_name, info);
                }
            }
            "identifier" => {
                // Plain declaration without initializer: `int x;`
                let var_name = get_text(node, &child, source);
                if !var_name.is_empty() && !is_type_keyword(&var_name) {
                    tracked_vars.insert(var_name.clone());
                    let init_state = uninitialized_unless_static(
                        (is_static && !config.static_storage_not_zeroed) || is_extern,
                    );
                    let is_array = false;
                    let mut info = VarInfo::new(init_state);
                    info.structure = declared_structure(node, source, config);
                    info.is_unsigned_char = is_unsigned_char;
                    info.is_char_type = is_char_type;
                    info.is_array = is_array;
                    info.is_static = is_static;
                    state.insert(var_name, info);
                }
            }
            "pointer_declarator" | "array_declarator" => {
                // `int *p;` or `int arr[10];` without initializer --
                // but NOT a pointer-returning function prototype
                // (`extern const char *NAME(Params);` also parses as a
                // pointer_declarator, wrapping a function_declarator
                // rather than a plain identifier). See
                // `is_function_declarator_chain`.
                if is_function_declarator_chain(&child) {
                    continue;
                }
                let var_name = get_declarator_name(&child, source);
                if !var_name.is_empty() {
                    tracked_vars.insert(var_name.clone());
                    let init_state = uninitialized_unless_static(
                        (is_static && !config.static_storage_not_zeroed) || is_extern,
                    );
                    let is_array = child.kind() == "array_declarator";
                    let mut info = VarInfo::new(init_state);
                    info.is_unsigned_char = is_unsigned_char;
                    info.is_char_type = is_char_type;
                    info.is_array = is_array;
                    info.is_static = is_static;
                    // Track declared array size (e.g., int arr[10]) so that
                    // array-to-pointer decay propagation can preserve the count
                    // for partial-init detection (MallocUninitialized flow).
                    if is_array {
                        if let Some(size_node) = child.child_by_field_name("size") {
                            let empty: HashMap<String, i64> = HashMap::new();
                            if let Some(sz) =
                                const_eval::try_evaluate_expr(&size_node, source, &empty)
                            {
                                if sz > 0 {
                                    info.allocation_count = Some(sz as usize);
                                }
                            }
                        }
                    }
                    state.insert(var_name, info);
                }
            }
            _ => {}
        }
    }
}

/// What an initializer or assigned value leaves a pointer pointing at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Allocation {
    state: InitState,
    /// Elements allocated, from `N * sizeof(T)`, when the size is that shape
    /// and the state is `MallocUninitialized`.
    count: Option<usize>,
}

impl Allocation {
    const NONE: Allocation = Allocation {
        state: InitState::Initialized,
        count: None,
    };

    /// The value that some configuration produces, toward the finding
    /// (ADR-0010 D1): uninitialized memory in one build is a read of it in
    /// that build. Counts survive only where every uninitialized build
    /// agrees.
    fn either_build(self, other: Allocation) -> Allocation {
        use InitState::*;
        let rank = |s: InitState| match s {
            MallocUninitialized => 2,
            MallocInitialized => 1,
            _ => 0,
        };
        match rank(self.state).cmp(&rank(other.state)) {
            std::cmp::Ordering::Greater => self,
            std::cmp::Ordering::Less => other,
            std::cmp::Ordering::Equal => Allocation {
                state: self.state,
                count: if self.count == other.count {
                    self.count
                } else {
                    None
                },
            },
        }
    }
}

/// How deep one initializer's macro expansions are followed.
const MAX_ALLOCATION_MACRO_DEPTH: usize = 4;

thread_local! {
    /// One C parser per thread for macro expansions.
    static EXPANSION_PARSER: RefCell<Option<tree_sitter::Parser>> = const { RefCell::new(None) };
}

/// Parse a macro expansion wrapped as a function body, on this thread's
/// parser for expansions.
pub(crate) fn parse_expansion(text: &str) -> Option<tree_sitter::Tree> {
    EXPANSION_PARSER.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let mut parser = tree_sitter::Parser::new();
            parser.set_language(&crate::parser::c_language()).ok()?;
            *slot = Some(parser);
        }
        slot.as_mut()?.parse(text, None)
    })
}

/// The name a call's callee is written as, when it is a plain identifier
/// (parentheses around it allowed). A member or computed callee has none.
fn callee_identifier<'s>(call: &Node, source: &'s str) -> Option<&'s str> {
    let mut callee = call.child_by_field_name("function")?;
    while callee.kind() == "parenthesized_expression" {
        callee = callee.named_child(0)?;
    }
    if callee.kind() != "identifier" {
        return None;
    }
    callee.utf8_text(source.as_bytes()).ok()
}

/// A call's arguments, comments left out.
fn call_arguments<'t>(call: &Node<'t>) -> Vec<Node<'t>> {
    call.child_by_field_name("arguments")
        .map(|args| {
            (0..args.named_child_count())
                .filter_map(|i| args.named_child(i))
                .filter(|a| a.kind() != "comment")
                .collect()
        })
        .unwrap_or_default()
}

/// Classify an initializer or assigned value. Only a call whose callee is
/// an allocator allocates: a standard one or one declared in
/// `[environment.allocators]` (`call_roles::allocator_contract`) or
/// `alloca`, reached through any object-like alias (`config.macro_aliases`).
/// A function whose body wraps an allocator is not one until the project
/// declares it: what it returns is the project's contract to state. A
/// function-like macro is
/// classified as its expansion. Parentheses and casts are seen through;
/// a comma expression is its last operand; a conditional is uninitialized
/// memory when one arm is and the other is a null pointer constant (a read
/// through the null arm is a null dereference, not a read of initialized
/// memory). An allocator name inside a string literal or comment is no call.
fn classify_allocation(value: &Node, source: &str, config: &InitAnalysisConfig) -> Allocation {
    classify_allocation_at(value, source, config, 0)
}

fn classify_allocation_at(
    value: &Node,
    source: &str,
    config: &InitAnalysisConfig,
    depth: usize,
) -> Allocation {
    let mut node = *value;
    loop {
        match node.kind() {
            "parenthesized_expression" => {
                let Some(inner) = (0..node.named_child_count())
                    .filter_map(|i| node.named_child(i))
                    .find(|c| c.kind() != "comment")
                else {
                    return Allocation::NONE;
                };
                node = inner;
            }
            "cast_expression" => match node.child_by_field_name("value") {
                Some(inner) => node = inner,
                None => return Allocation::NONE,
            },
            "comma_expression" => match node.child_by_field_name("right") {
                Some(inner) => node = inner,
                None => return Allocation::NONE,
            },
            "conditional_expression" => {
                let arm = |field| {
                    node.child_by_field_name(field)
                        .map(|a| (classify_allocation_at(&a, source, config, depth), a))
                };
                let (Some((then, then_node)), Some((other, other_node))) =
                    (arm("consequence"), arm("alternative"))
                else {
                    return Allocation::NONE;
                };
                let is_null =
                    |n: &Node| crate::analyze::side_effects::is_null_pointer_constant(n, source);
                return match (then.state, other.state) {
                    (InitState::MallocUninitialized, _) if is_null(&other_node) => then,
                    (_, InitState::MallocUninitialized) if is_null(&then_node) => other,
                    _ => Allocation {
                        state: then.state.join(other.state),
                        count: None,
                    },
                };
            }
            "call_expression" => return call_allocation(&node, source, config, depth),
            _ => return Allocation::NONE,
        }
    }
}

fn call_allocation(
    call: &Node,
    source: &str,
    config: &InitAnalysisConfig,
    depth: usize,
) -> Allocation {
    use crate::settings::AllocatorContract as C;
    let Some(spelled) = callee_identifier(call, source) else {
        return Allocation::NONE;
    };
    let name = const_eval::resolve_macro_alias(&config.macro_aliases, spelled);
    // The size argument whose `N * sizeof(T)` gives the element count.
    // `realloc`'s keeps none: its new memory starts with the old contents,
    // so a count of uninitialized elements is not what its size says.
    let (state, size_arg) = match name {
        "alloca" | "__builtin_alloca" | "ALLOCA" => (InitState::MallocUninitialized, Some(0)),
        _ => match crate::utility::cert_c::call_roles::allocator_contract(name) {
            Some(C::Malloc) => (InitState::MallocUninitialized, Some(0)),
            Some(C::AlignedAlloc) => (InitState::MallocUninitialized, Some(1)),
            Some(C::Realloc) => (InitState::MallocUninitialized, None),
            Some(C::Calloc) => (InitState::MallocInitialized, None),
            Some(C::Strdup | C::Strndup) => return Allocation::NONE,
            None => return macro_allocation(call, spelled, name, source, config, depth),
        },
    };
    let count = size_arg
        .and_then(|i| call_arguments(call).get(i).copied())
        .and_then(|arg| element_count(&arg, source));
    Allocation { state, count }
}

/// What an initializer that invokes a function-like macro allocates: its
/// expansion under each live definition (`FunctionMacro::alternatives`),
/// merged toward the finding (ADR-0010 D1). A macro named inside the
/// expansion is classified in turn, a bounded number of levels deep.
fn macro_allocation(
    call: &Node,
    spelled: &str,
    resolved: &str,
    source: &str,
    config: &InitAnalysisConfig,
    depth: usize,
) -> Allocation {
    if depth >= MAX_ALLOCATION_MACRO_DEPTH {
        return Allocation::NONE;
    }
    let Some((name, m)) = [spelled, resolved]
        .into_iter()
        .find_map(|n| config.function_macros.get(n).map(|m| (n, m)))
    else {
        return Allocation::NONE;
    };
    let args: Vec<String> = call_arguments(call)
        .iter()
        .map(|a| a.utf8_text(source.as_bytes()).unwrap_or("").to_string())
        .collect();
    let own = [Some(m.clone())];
    let definitions: &[Option<FunctionMacro>] = if m.alternatives.is_empty() {
        &own
    } else {
        &m.alternatives
    };
    let mut result = Allocation::NONE;
    for definition in definitions.iter().flatten() {
        // This definition alone, so a macro its body names is left for the
        // classification of the expansion to resolve under every one of its
        // own definitions.
        let table = HashMap::from([(
            name.to_string(),
            FunctionMacro {
                params: definition.params.clone(),
                body: definition.body.clone(),
                alternatives: Vec::new(),
            },
        )]);
        let Some(expanded) = crate::analyze::macro_expand::expand_invocation(&table, name, &args)
        else {
            continue;
        };
        let text = format!("void __sqc_expansion(void) {{ __sqc_value = ({expanded}); }}");
        let Some(tree) = parse_expansion(&text) else {
            continue;
        };
        let Some(value) = lang_parsing_substrate::query::find_descendants_of_kind(
            tree.root_node(),
            "assignment_expression",
        )
        .first()
        .and_then(|a| a.child_by_field_name("right")) else {
            continue;
        };
        result = result.either_build(classify_allocation_at(&value, &text, config, depth + 1));
    }
    result
}

/// The element count `N` of an allocation size written `N * sizeof(T)` or
/// `sizeof(T) * N`, when `N` folds to a positive constant.
fn element_count(size: &Node, source: &str) -> Option<usize> {
    if size.kind() != "binary_expression" || find_operator_text(size, source) != "*" {
        return None;
    }
    let left = size.child_by_field_name("left")?;
    let right = size.child_by_field_name("right")?;
    let n = if left.kind() == "sizeof_expression" {
        right
    } else if right.kind() == "sizeof_expression" {
        left
    } else {
        return None;
    };
    let val = const_eval::try_evaluate_expr(&n, source, &HashMap::new())?;
    (val > 0).then_some(val as usize)
}

/// Find the operator text in a binary_expression.
fn find_operator_text<'a>(node: &Node, source: &'a str) -> &'a str {
    for c in node.child_nodes() {
        let k = c.kind();
        if matches!(
            k,
            "+" | "-" | "*" | "/" | "%" | "==" | "!=" | "<" | ">" | "<=" | ">="
        ) {
            return c.utf8_text(source.as_bytes()).unwrap_or("");
        }
    }
    ""
}

/// Check if a subscript write should keep MallocUninitialized (partial init).
/// Returns true if the write `left` sits inside a for-loop whose bound is less
/// than the variable's allocation count, unless every element offset it names
/// is a compile-time constant and the loop leaves the pointer it is taken
/// from where it is. Such a write (`data[0] = '\0'`, `*data`) writes the same
/// element however many times the loop runs, so it is read as one write, the
/// same as outside a loop: that write marks the buffer initialized, which
/// drops a report on a buffer filled only at that element. Any other offset
/// (`data[i]`, `data[m++]`), or a constant one from a pointer the loop
/// advances (`*data = 0; data++;`), writes a different element on each pass
/// and is read as a partial fill, whatever variable it names.
fn is_partial_init_write(alloc_count: usize, left: &Node, source: &str) -> bool {
    // Walk up AST to find enclosing for_statement
    let mut current = left.parent();
    while let Some(n) = current {
        if n.kind() == "for_statement" {
            let Some(condition) = n.child_by_field_name("condition") else {
                return false; // in a for-loop but can't evaluate → safe default
            };
            let Some(bound) = extract_for_upper_bound(&condition, source) else {
                return false;
            };
            return bound < alloc_count
                && (!offsets_are_constant(left, source) || loop_moves_base(&n, left, source));
        }
        // Don't walk past function boundaries
        if n.kind() == "function_definition" {
            break;
        }
        current = n.parent();
    }
    false
}

/// Whether every element offset the lvalue `left` names evaluates to a
/// compile-time constant: each subscript index, and the offset of a
/// dereferenced pointer sum (`*(p + 1)`). A dereference of a bare pointer
/// (`*p`) has offset zero. A store through a pointer sum does not update a
/// buffer's state today, so that case decides nothing yet; it is read here
/// so that the reading stays the same when it does.
fn offsets_are_constant(left: &Node, source: &str) -> bool {
    let empty = HashMap::new();
    let constant = |n: &Node| const_eval::try_evaluate_expr(n, source, &empty).is_some();
    let mut stack = vec![*left];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "subscript_expression" => {
                if !n.child_by_field_name("index").is_some_and(|i| constant(&i)) {
                    return false;
                }
                stack.extend(n.child_by_field_name("argument"));
            }
            "pointer_expression" => stack.extend(n.child_by_field_name("argument")),
            "parenthesized_expression" | "cast_expression" | "field_expression" => {
                stack.extend(n.child_nodes().filter(|c| {
                    c.is_named() && !matches!(c.kind(), "type_descriptor" | "field_identifier")
                }));
            }
            "binary_expression" => {
                // A pointer sum: one side is the pointer, the other the offset.
                let (Some(l), Some(r)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) else {
                    return false;
                };
                if constant(&r) {
                    stack.push(l);
                } else if constant(&l) {
                    stack.push(r);
                } else {
                    return false;
                }
            }
            "identifier" => {}
            _ => return false,
        }
    }
    true
}

/// The element of the buffer a variable points to that the lvalue `left`
/// writes, when the variable is its whole base and the offset is a
/// compile-time constant: `p[3]` and `*(p + 3)` write element 3, `*p`
/// element 0, and `p[3].f` a member of element 3. `None` for any other
/// lvalue, such as `p[i]`, `p->items[0]` or `*(q + 1)` through a cast. A
/// store through a pointer sum does not update a buffer's state today
/// (`extract_assignment_target` resolves only `*p`), so that reading
/// decides nothing for a write yet, as in [`offsets_are_constant`].
pub fn constant_element_offset(left: &Node, source: &str) -> Option<i64> {
    element_offset(left, source).flatten()
}

/// Whether the read `access`, a subscript or dereference of the buffer
/// `info` describes, may read an element its writes did not cover, when
/// the buffer has been written only at constant offsets
/// ([`VarInfo::elements_written`]) that do not cover its whole allocation:
/// one at a constant offset outside them, or at an offset that is not
/// constant (`p[i]`, `*(p + i)`) whose values `index_range` does not keep
/// inside them. `index_range` gives the inclusive range of an offset
/// expression where the read is, or `None` when none is known, which may
/// take any element. False for every other buffer, and for an access whose
/// base is not the variable itself.
pub fn reads_unwritten_element(
    access: &Node,
    source: &str,
    info: &VarInfo,
    index_range: &dyn Fn(&Node) -> Option<(i64, i64)>,
) -> bool {
    /// The most elements a range is read element by element for.
    const SPAN: i64 = 4096;
    if info.state != InitState::MallocInitialized
        || info.elements_written.is_none()
        || info.elements_cover_allocation()
    {
        return false;
    }
    match element_index(access, source) {
        Some(ElementIndex::Constant(offset)) => !info.element_written(offset),
        Some(ElementIndex::Variable(index)) => match index_range(&index) {
            Some((lo, hi)) if lo <= hi && hi.saturating_sub(lo) < SPAN => {
                (lo..=hi).any(|offset| !info.element_written(offset))
            }
            _ => true,
        },
        None => false,
    }
}

/// The offset an element access takes from its base variable.
enum ElementIndex<'t> {
    /// A compile-time constant.
    Constant(i64),
    /// An expression that is not one, such as `i` in `p[i]` or `*(p + i)`.
    Variable(Node<'t>),
}

/// [`constant_element_offset`], telling an lvalue whose base is the
/// variable at an offset that is not constant (`Some(None)`) from one whose
/// base is something else (`None`).
fn element_offset(left: &Node, source: &str) -> Option<Option<i64>> {
    element_index(left, source).map(|index| match index {
        ElementIndex::Constant(offset) => Some(offset),
        ElementIndex::Variable(_) => None,
    })
}

/// The offset `left` takes from its base when the base is a variable
/// itself, as [`element_offset`] reads it, with the offset expression when
/// it is not constant.
fn element_index<'t>(left: &Node<'t>, source: &str) -> Option<ElementIndex<'t>> {
    let empty = HashMap::new();
    let constant = |n: &Node| const_eval::try_evaluate_expr(n, source, &empty);
    fn bare(mut n: Node) -> Option<Node> {
        while n.kind() == "parenthesized_expression" {
            n = n.named_child(0)?;
        }
        Some(n)
    }
    let index = |n: Node<'t>| match constant(&n) {
        Some(offset) => ElementIndex::Constant(offset),
        None => ElementIndex::Variable(n),
    };
    let mut node = bare(*left)?;
    while node.kind() == "field_expression" {
        let argument = node.child_by_field_name("argument")?;
        if node
            .child_by_field_name("operator")
            .is_some_and(|op| op.kind() == "->")
        {
            return None;
        }
        node = bare(argument)?;
    }
    let (base, offset) = match node.kind() {
        "subscript_expression" => (
            node.child_by_field_name("argument")?,
            index(node.child_by_field_name("index")?),
        ),
        "pointer_expression" => {
            if node
                .child_by_field_name("operator")
                .is_none_or(|op| op.kind() != "*")
            {
                return None;
            }
            let target = bare(node.child_by_field_name("argument")?)?;
            if target.kind() == "binary_expression" {
                let op = target.child_by_field_name("operator")?;
                if op.kind() != "+" {
                    return None;
                }
                let (l, r) = (
                    target.child_by_field_name("left")?,
                    target.child_by_field_name("right")?,
                );
                match (constant(&l), constant(&r)) {
                    (None, Some(k)) => (l, ElementIndex::Constant(k)),
                    (Some(k), None) => (r, ElementIndex::Constant(k)),
                    // Neither side constant: whichever is the variable
                    // is read at an offset that is not.
                    (None, None) if bare(l)?.kind() == "identifier" => {
                        (l, ElementIndex::Variable(r))
                    }
                    (None, None) => (r, ElementIndex::Variable(l)),
                    _ => return None,
                }
            } else {
                (target, ElementIndex::Constant(0))
            }
        }
        _ => return None,
    };
    (bare(base)?.kind() == "identifier").then_some(offset)
}

/// Whether the for-loop `for_statement` advances, in its update or its body,
/// the pointer variable the lvalue `left` writes through (`data++`, `data +=
/// 2`, `data = data + 1`), matched by declaration. Setting it from anything
/// else (`data = buf` on every pass) moves it nowhere new.
fn loop_moves_base(for_statement: &Node, left: &Node, source: &str) -> bool {
    use crate::utility::cert_c::ast_utils::resolve_identifier_declarator;
    let mut base = *left;
    loop {
        base = match base.kind() {
            "subscript_expression" | "pointer_expression" | "field_expression" => {
                match base.child_by_field_name("argument") {
                    Some(a) => a,
                    None => return false,
                }
            }
            "parenthesized_expression" => match base.named_child(0) {
                Some(a) => a,
                None => return false,
            },
            "cast_expression" => match base.child_by_field_name("value") {
                Some(a) => a,
                None => return false,
            },
            "identifier" => break,
            _ => return false,
        };
    }
    let name = base.utf8_text(source.as_bytes()).unwrap_or("");
    let decl = resolve_identifier_declarator(&base, name, source).map(|(_, d)| d.id());
    let names_base = |n: Option<Node>| {
        n.is_some_and(|n| {
            n.kind() == "identifier"
                && n.utf8_text(source.as_bytes()).unwrap_or("") == name
                && resolve_identifier_declarator(&n, name, source).map(|(_, d)| d.id()) == decl
        })
    };
    let mut stack: Vec<Node> = ["update", "body"]
        .iter()
        .filter_map(|f| for_statement.child_by_field_name(f))
        .collect();
    while let Some(n) = stack.pop() {
        let moves = match n.kind() {
            "update_expression" => names_base(n.child_by_field_name("argument")),
            "assignment_expression" => {
                names_base(n.child_by_field_name("left"))
                    && (n
                        .child_by_field_name("operator")
                        .is_some_and(|o| o.kind() != "=")
                        || n.child_by_field_name("right").is_some_and(|r| {
                            let mut inner = vec![r];
                            while let Some(m) = inner.pop() {
                                if names_base(Some(m)) {
                                    return true;
                                }
                                inner.extend(m.child_nodes());
                            }
                            false
                        }))
            }
            _ => false,
        };
        if moves {
            return true;
        }
        stack.extend(n.child_nodes());
    }
    false
}

/// Extract the upper bound from a for-loop condition like `i < N` or `i <= N`.
fn extract_for_upper_bound(condition: &Node, source: &str) -> Option<usize> {
    if condition.kind() != "binary_expression" {
        return None;
    }
    let op = find_operator_text(condition, source);
    let right = condition.child_by_field_name("right")?;
    let macros = HashMap::new();
    match op {
        "<" => {
            let val = const_eval::try_evaluate_expr(&right, source, &macros)?;
            if val > 0 {
                Some(val as usize)
            } else {
                None
            }
        }
        "<=" => {
            let val = const_eval::try_evaluate_expr(&right, source, &macros)?;
            if val >= 0 {
                Some((val + 1) as usize)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Process an expression for initialization effects.
fn process_expression(
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    tracked_vars: &mut HashSet<String>,
    config: &InitAnalysisConfig,
) {
    match node.kind() {
        "assignment_expression" => {
            process_assignment_init(node, source, state, tracked_vars, config)
        }
        "update_expression" => {
            // i++ or ++i — the variable is being read AND written. A
            // pointer stepped through a buffer no longer starts where the
            // buffer's element offsets were counted from.
            if let Some(argument) = node.child_by_field_name("argument") {
                forget_elements_reached_by(&argument, source, state);
            }
        }
        "call_expression" => {
            process_call_expression(node, source, state, tracked_vars, config);
        }
        "comma_expression" => {
            for child in node.child_nodes() {
                if child.kind() != "," {
                    process_expression(&child, source, state, tracked_vars, config);
                }
            }
        }
        "cast_expression" => {
            // Unwrap (void)func(...) and similar casts to process the inner expression
            if let Some(value) = node.child_by_field_name("value") {
                process_expression(&value, source, state, tracked_vars, config);
            }
        }
        "parenthesized_expression" => {
            // Unwrap (expr) to process inner expression
            for child in node.child_nodes() {
                if child.kind() != "(" && child.kind() != ")" {
                    process_expression(&child, source, state, tracked_vars, config);
                }
            }
        }
        "gnu_asm_expression" => {
            process_gnu_asm(node, source, state);
        }
        _ => {}
    }
}

/// `"assignment_expression"` case of [`process_expression`]: process the RHS
/// for side effects first, then resolve the LHS target and update its
/// tracked init-state.
fn process_assignment_init(
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    tracked_vars: &mut HashSet<String>,
    config: &InitAnalysisConfig,
) {
    // First, process the RHS for side effects (e.g., function calls
    // that initialize other variables via &output_param)
    if let Some(right) = node.child_by_field_name("right") {
        find_and_process_init_expressions(&right, source, state, tracked_vars, config);
        forget_elements_reached_by(&right, source, state);
    }

    // Then process the LHS assignment
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    let (mut var_name, has_subscript_in_chain) = extract_assignment_target(&left, source);
    if var_name.is_empty() {
        var_name = pointer_sum_store_target(&left, source, state).unwrap_or_default();
    }
    if var_name.is_empty() {
        for (variable, path) in member_deref_targets(&left, source) {
            if let Some(info) = state.get_mut(&variable) {
                apply_member_deref_write(info, &path, config);
            }
        }
        return;
    }

    // Pre-read: check if RHS is an uninitialized array identifier
    // (array-to-pointer decay: ptr = arr; where arr is uninit array).
    // Must read before the mutable borrow of var_name below.
    let array_decay = resolve_array_decay(&left, node, source, state);

    let Some(info) = state.get_mut(&var_name) else {
        return;
    };
    if left.kind() == "identifier" {
        apply_identifier_assignment_state(info, array_decay, node, source, config);
    } else {
        apply_lvalue_assignment_state(info, &left, has_subscript_in_chain, source, config);
    }
}

/// Resolve the assignment LHS to a tracked variable name plus whether the
/// access chain includes a subscript (which counts as a content write, even
/// through a field expression like `arr[0].field = val`).
fn extract_assignment_target(left: &Node, source: &str) -> (String, bool) {
    match left.kind() {
        "identifier" => (
            left.utf8_text(source.as_bytes()).unwrap_or("").to_string(),
            false,
        ),
        "pointer_expression" => (extract_deref_target(left, source), false),
        "subscript_expression" => (extract_subscript_base(left, source), true),
        "field_expression" => extract_nested_base_ex(left, source),
        _ => (String::new(), false),
    }
}

/// For a plain-identifier LHS whose RHS is itself an identifier, check
/// whether the RHS is an uninitialized non-char array (array-to-pointer
/// decay: `ptr = arr;`). Returns the RHS array's allocation count when so.
fn resolve_array_decay(
    left: &Node,
    node: &Node,
    source: &str,
    state: &InitStateMap,
) -> Option<Option<usize>> {
    if left.kind() != "identifier" {
        return None;
    }
    let right = node.child_by_field_name("right")?;
    if right.kind() != "identifier" {
        return None;
    }
    let rhs_name = right.utf8_text(source.as_bytes()).unwrap_or("");
    state.get(rhs_name).and_then(|rhs| {
        // Applies to any uninitialized array (char or not): the decay itself
        // only takes the address, so the pointer's *content* is unsafe until
        // a subsequent write (subscript/memset/strcpy/etc.) initializes it.
        // Content reads are then caught at the actual use site — a subscript
        // read, a dereference, or (for char buffers) an append-style call
        // like strcat/wcscat — not at the decay assignment itself.
        if rhs.is_array && rhs.state.is_unsafe() {
            Some(rhs.allocation_count)
        } else {
            None
        }
    })
}

/// Apply an assignment `var = expr` to a plain-identifier target's tracked state.
fn apply_identifier_assignment_state(
    info: &mut VarInfo,
    array_decay: Option<Option<usize>>,
    node: &Node,
    source: &str,
    config: &InitAnalysisConfig,
) {
    // A new value: whatever pointed into the old buffer does not point
    // into the one the variable now points to.
    info.elements_written = None;
    info.elements_escaped = false;
    info.members_written = None;
    info.unterminated = None;
    if let Some(array_alloc) = array_decay {
        // Array-to-pointer decay: ptr = uninit_array
        // The pointer now points to uninitialized content.
        info.state = InitState::MallocUninitialized;
        info.allocation_count = array_alloc;
        return;
    }
    let Some(right) = node.child_by_field_name("right") else {
        info.initialize();
        info.allocation_count = None;
        return;
    };
    let allocation = classify_allocation(&right, source, config);
    info.state = allocation.state;
    info.allocation_count = if matches!(info.state, InitState::MallocUninitialized) {
        allocation.count
    } else {
        None
    };
}

/// Apply an assignment through a deref/subscript/field LHS (`*p = expr`,
/// `arr[i] = expr`, `s.field = expr`) to the target's tracked state.
fn apply_lvalue_assignment_state(
    info: &mut VarInfo,
    left: &Node,
    has_subscript_in_chain: bool,
    source: &str,
    config: &InitAnalysisConfig,
) {
    // `d[i] = '\0'` right after a loop that wrote `d[i]` for every `i`
    // from 0 up to where it stopped: every element up to and including
    // the store is written, whether the loop ran or not. A store of a value
    // that may not be zero leaves no terminator a string read stops at.
    if info.is_array
        && matches!(
            info.state,
            InitState::Uninitialized | InitState::MaybeUninitialized
        )
        && stores_after_a_copy_loop(left, source, config)
    {
        let terminated = left
            .parent()
            .and_then(|a| a.child_by_field_name("right"))
            .is_some_and(|value| {
                may_be_zero_value(value, source, config)
                    || stores_the_element_the_loop_stopped_on(left, &value, source)
            });
        info.unterminated = (!terminated).then_some(info.state);
        info.state = InitState::Initialized;
        return;
    }
    // Any other write may store the terminator.
    info.unterminated = None;
    match info.state {
        InitState::MallocUninitialized
            // Field writes (ptr->field = val) don't fully initialize
            // malloc'd memory — other fields/flexible array members may
            // remain uninitialized. Only subscript/deref writes upgrade
            // content state. But arr[0].field = val (subscript in chain)
            // should upgrade — it's writing content.
            if (left.kind() != "field_expression" || has_subscript_in_chain) =>
        {
            // Check for partial initialization: if inside a for-loop whose
            // bound < allocation_count, the loop only initializes a
            // fraction of elements.
            let stays_partial = info
                .allocation_count
                .is_some_and(|alloc_count| is_partial_init_write(alloc_count, left, source));
            if !stays_partial {
                info.state = InitState::MallocInitialized;
                info.elements_written = constant_element_offset(left, source)
                    .filter(|_| !info.elements_escaped)
                    .map(|offset| BTreeSet::from([offset]));
            }
            // else: keep MallocUninitialized — partial init
        }
        // A buffer written so far only at constant offsets: one more such
        // write covers its element too, and any other write the whole buffer,
        // as the first write would have.
        InitState::MallocInitialized
            if info.elements_written.is_some()
                && (left.kind() != "field_expression" || has_subscript_in_chain) =>
        {
            match constant_element_offset(left, source) {
                Some(offset) => {
                    if let Some(written) = info.elements_written.as_mut() {
                        written.insert(offset);
                    }
                }
                None => info.elements_written = None,
            }
        }
        // A structure written member by member so far: one more member.
        InitState::Initialized if info.members_written.is_some() => {
            match written_storage(info, left, source, config) {
                Some(storages) => {
                    if let Some(written) = info.members_written.as_mut() {
                        for &id in storages.iter() {
                            if let Err(at) = written.binary_search(&id) {
                                Arc::make_mut(written).insert(at, id);
                            }
                        }
                    }
                }
                None => info.members_written = None,
            }
        }
        InitState::Uninitialized => {
            let member = written_storage(info, left, source, config);
            if left.kind() == "field_expression" && !has_subscript_in_chain {
                // Simple field write: s.field = val → initialized
                info.initialize();
            }
            if left.kind() == "subscript_expression" {
                info.initialize();
            }
            if let Some(storages) = member.filter(|_| info.state == InitState::Initialized) {
                info.members_written = Some(Arc::new(storages.to_vec()));
            }
        }
        _ => {}
    }
}

/// The storage a write to `left` covers in the structure `info` tracks,
/// in some build: the member [`written_member`] names, or the anonymous
/// union holding it, and for a macro the structure's body defines, each
/// member it expands onto ([`StructureLayout::written_storages`]). `None`
/// for a variable tracked whole, and for a name whose storage is not known
/// (a macro the body does not define).
fn written_storage(
    info: &VarInfo,
    left: &Node,
    source: &str,
    config: &InitAnalysisConfig,
) -> Option<Rc<[u32]>> {
    let layout = info.structure.as_ref()?;
    let key = (
        Arc::as_ptr(layout) as usize,
        left.id(),
        left.start_byte(),
        left.end_byte(),
    );
    if let Some(known) = config.memo.written_storages.borrow().get(&key) {
        return known.clone();
    }
    let ids = member_storage_ids(info, &written_member(left, source)?, config);
    config
        .memo
        .written_storages
        .borrow_mut()
        .insert(key, ids.clone());
    ids
}

/// [`written_storage`] for a write to `member`, by the numbers the layout
/// gives its storages, worked out once per layout and member for the file.
fn member_storage_ids(
    info: &VarInfo,
    member: &str,
    config: &InitAnalysisConfig,
) -> Option<Rc<[u32]>> {
    let layout = info.structure.as_ref()?;
    let key = (Arc::as_ptr(layout) as usize, member.to_string());
    if let Some((_, known)) = config.memo.storage_ids.borrow().get(&key) {
        return known.clone();
    }
    let ids: Option<Rc<[u32]>> = layout
        .written_storages(member)
        .and_then(|storages| {
            storages
                .iter()
                .map(|storage| layout.storage_id(storage))
                .collect::<Option<Vec<u32>>>()
        })
        .map(Rc::from);
    config
        .memo
        .storage_ids
        .borrow_mut()
        .insert(key, (Arc::clone(layout), ids.clone()));
    ids
}

/// The member of a structure variable an lvalue writes, through any
/// members and elements below it: `s.a = 1`, `s.a.x = 1` and `s.a[0] = 1`
/// all write `a`. `None` when the lvalue does not name a member of the
/// variable itself with `.` (`p->a`, `arr[0].a`, `*s.p`).
pub fn written_member(left: &Node, source: &str) -> Option<String> {
    member_write_target(left, source).map(|(_, member)| member)
}

/// The variable and the member of it an lvalue writes, as
/// [`written_member`] reads it: `("s", "a")` for `s.a.x = 1`.
pub fn member_write_target(left: &Node, source: &str) -> Option<(String, String)> {
    let text = |n: &Node| n.utf8_text(source.as_bytes()).unwrap_or("").to_string();
    let mut node = *left;
    loop {
        match node.kind() {
            "parenthesized_expression" => node = node.named_child(0)?,
            "subscript_expression" => node = node.child_by_field_name("argument")?,
            "field_expression" => {
                let argument = strip_parens(node.child_by_field_name("argument")?);
                if argument.kind() == "identifier" {
                    let operator = node.child_by_field_name("operator")?;
                    if text(&operator) != "." {
                        return None;
                    }
                    let field = node.child_by_field_name("field")?;
                    return Some((text(&argument), text(&field)));
                }
                node = argument;
            }
            _ => return None,
        }
    }
}

/// The variables and member paths an lvalue may store through when it
/// dereferences a member access with `.`: `("s", "arr")` for `*s.arr = 1`,
/// `*(s.arr + 1) = 1`, `*(1 + s.arr) = 1` and `*(s.arr + n - 1) = 1`,
/// `("s", "in.v")` for `*(s).in.v = 1`, under any parentheses. The pointer
/// a sum dereferences is one of the operands of `+` at any depth, or the
/// left one of `-`; every member path among them is a candidate, since
/// which one is the pointer (`*(s.arr + s.b)`) is the layout's to say.
/// Whether a candidate is an element of the member, or a pointer the
/// member holds (`*s.p = 1`), is the layout's to say too
/// ([`StructureLayout::may_be_array`]).
pub fn member_deref_targets(left: &Node, source: &str) -> Vec<(String, String)> {
    let node = strip_parens(*left);
    let Some(argument) = node
        .child_by_field_name("operator")
        .filter(|o| node.kind() == "pointer_expression" && o.kind() == "*")
        .and_then(|_| node.child_by_field_name("argument"))
    else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut stack = vec![argument];
    while let Some(n) = stack.pop() {
        let n = strip_parens(n);
        let operator = (n.kind() == "binary_expression")
            .then(|| n.child_by_field_name("operator"))
            .flatten()
            .map(|o| o.kind());
        match operator {
            Some("+") => stack.extend(
                [
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ]
                .into_iter()
                .flatten(),
            ),
            Some("-") => stack.extend(n.child_by_field_name("left")),
            _ => found.extend(member_path(&n, source)),
        }
    }
    found
}

/// The variable and the member path a `.` member access names, under any
/// parentheses at each level: `("s", "in.v")` for `(s.in).v`. Through an
/// element of an array member the path stops at that member, whose
/// storage the store is in: `("s", "ins")` for `s.ins[0].v`. `None` for
/// anything else (`p->a`, `s.a[0]`).
pub fn member_path(node: &Node, source: &str) -> Option<(String, String)> {
    let text = |n: &Node| n.utf8_text(source.as_bytes()).unwrap_or("").to_string();
    let mut fields = Vec::new();
    let mut node = strip_parens(*node);
    loop {
        match node.kind() {
            "field_expression" => {
                if text(&node.child_by_field_name("operator")?) != "." {
                    return None;
                }
                fields.push(text(&node.child_by_field_name("field")?));
                node = strip_parens(node.child_by_field_name("argument")?);
            }
            "subscript_expression" if !fields.is_empty() => {
                fields.clear();
                node = strip_parens(node.child_by_field_name("argument")?);
            }
            "identifier" if !fields.is_empty() => {
                fields.reverse();
                return Some((text(&node), fields.join(".")));
            }
            _ => return None,
        }
    }
}

/// A store through `*m` or `*(m + k)`, `m` a member path of a structure
/// tracked member by member ([`member_deref_targets`]): an element write of
/// the member where the layout says it may be an array, as `m[k] = v` is.
/// Through a member that holds a pointer it writes nothing of the
/// structure.
fn apply_member_deref_write(info: &mut VarInfo, path: &str, config: &InitAnalysisConfig) {
    if info.state != InitState::Initialized || info.members_written.is_none() {
        return;
    }
    let Some(layout) = info.structure.as_ref() else {
        return;
    };
    if !layout.may_be_array(path) {
        return;
    }
    let member = path.split('.').next().unwrap_or(path);
    match member_storage_ids(info, member, config) {
        Some(storages) => {
            if let Some(written) = info.members_written.as_mut() {
                for &id in storages.iter() {
                    if let Err(at) = written.binary_search(&id) {
                        Arc::make_mut(written).insert(at, id);
                    }
                }
            }
        }
        None => info.members_written = None,
    }
}

/// How the members of one structure share storage, from its definitions in
/// the file: each member's storage is its own, except that the members of
/// an anonymous union (`struct { int tag; union { int i; float f; }; }`)
/// share one, so a write to `i` covers a read of `f`. Every definition in
/// one scope, each `#if` arm's included, is read into one layout, and a
/// member shares storage with every member it shares it with in any of
/// them: the build that compiles that definition reads the member so.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StructureLayout {
    /// Member name to the storage it shares, for the members of an
    /// anonymous union: the key of its group in `groups`.
    shared: HashMap<String, String>,
    /// The members of each anonymous union's storage, by its key: what
    /// `shared` maps to the key, kept so a merge of two groups reads the
    /// members of each without a scan of every member.
    groups: HashMap<String, BTreeSet<String>>,
    /// The member paths declared as arrays (`buf`, `in.arr`), which decay
    /// to a pointer when used whole.
    arrays: HashSet<String>,
    /// The member paths of a structure or union type the file does not
    /// define, whose members' types are not known.
    opaque: HashSet<String>,
    /// Member paths of a named structure, union or typedef type, with that
    /// type's key, until [`structure_layouts`] resolves them.
    pending: Vec<(String, String)>,
    /// The names the definitions declare as the structure's own members,
    /// those of an anonymous structure or union in it included. A name
    /// outside it (`s.alias`, where `alias` is a macro for `when.sec`)
    /// names no member the layout knows of.
    members: BTreeSet<String>,
    /// The macros a definition's body defines (`# define st_mtime
    /// st_mtim.tv_sec` beside the member it stands for), each with the
    /// member each definition's replacement starts with; an empty name for
    /// a replacement that starts with no member.
    expands: BTreeMap<String, BTreeSet<String>>,
    /// Once resolved ([`StructureLayout::resolved`]), the layout of each
    /// member path's named structure type the file defines, read in place
    /// rather than copied under the path, so a type nested at many paths is
    /// read once.
    #[serde(skip)]
    nested: Vec<(String, Arc<StructureLayout>)>,
    /// Once resolved, the number of each storage of the structure's own
    /// members, in name order: what [`VarInfo::members_written`] holds.
    #[serde(skip)]
    storage_ids: HashMap<String, u32>,
    /// Once resolved, the numbers of the storages holding a member that is,
    /// or has inside it, something that may be an array, sorted: what a
    /// join keeps when either path wrote it ([`join_members`]).
    #[serde(skip)]
    array_storage_ids: Vec<u32>,
}

impl StructureLayout {
    /// Whether a definition declares `member` as one of the structure's own
    /// members, and no build reads the name as a macro for another member:
    /// a read of it is a read of its own storage.
    pub fn declares(&self, member: &str) -> bool {
        self.members.contains(member) && !self.expands.contains_key(member)
    }

    /// The storage a write to `member` covers in some build: its own, and,
    /// for a macro the body defines, that of each member its replacement
    /// starts with (`mtim` for `mtime` in the build that defines `mtime` as
    /// `mtim.tv_sec`). `None` for a name the layout does not declare, or a
    /// macro whose replacement starts with no member it declares.
    pub fn written_storages(&self, member: &str) -> Option<BTreeSet<String>> {
        let mut storages = BTreeSet::new();
        if let Some(heads) = self.expands.get(member) {
            for head in heads {
                if !self.members.contains(head) || self.expands.contains_key(head) {
                    return None;
                }
                storages.insert(self.storage_of(head));
            }
        }
        if self.members.contains(member) {
            storages.insert(self.storage_of(member));
        }
        (!storages.is_empty()).then_some(storages)
    }

    /// The number [`VarInfo::members_written`] holds the storage `storage`
    /// by, once the layout is resolved. `None` for a storage of no member
    /// the layout declares.
    pub fn storage_id(&self, storage: &str) -> Option<u32> {
        self.storage_ids.get(storage).copied()
    }

    /// The storage a write to `member` covers: the anonymous union it is
    /// in, or the member itself.
    pub fn storage_of(&self, member: &str) -> String {
        self.shared
            .get(member)
            .cloned()
            .unwrap_or_else(|| member.to_string())
    }

    /// Whether the member path `path` (`buf`, `in.arr`) may be an array,
    /// which decays to a pointer when used whole: declared as one in some
    /// definition, of a type name whose definition is not read (an array
    /// typedef, `name_t name`), or below a member whose type is not read.
    pub fn may_be_array(&self, path: &str) -> bool {
        self.arrays.contains(path)
            || self.opaque.contains(path)
            || path
                .match_indices('.')
                .any(|(at, _)| self.opaque.contains(&path[..at]))
            || self.nested.iter().any(|(member, inner)| {
                path.strip_prefix(member.as_str())
                    .and_then(|rest| rest.strip_prefix('.'))
                    .is_some_and(|rest| inner.may_be_array(rest))
            })
    }

    /// Whether the member `member` is, or holds at some path below it,
    /// something that may be an array ([`StructureLayout::may_be_array`]).
    fn member_holds_array(&self, member: &str) -> bool {
        let below = |path: &str| {
            path == member
                || path
                    .strip_prefix(member)
                    .is_some_and(|rest| rest.starts_with('.'))
        };
        self.may_be_array(member)
            || self.arrays.iter().any(|path| below(path))
            || self.opaque.iter().any(|path| below(path))
            || self
                .nested
                .iter()
                .any(|(path, inner)| below(path) && inner.may_hold_array())
    }

    /// Whether anything in the structure may be an array.
    fn may_hold_array(&self) -> bool {
        !self.arrays.is_empty()
            || !self.opaque.is_empty()
            || self.nested.iter().any(|(_, inner)| inner.may_hold_array())
    }

    /// Put `names` in one storage, with every member any of them already
    /// shares storage with.
    fn share<'n>(&mut self, names: impl IntoIterator<Item = &'n String>) {
        let mut group: BTreeSet<String> = BTreeSet::new();
        for name in names {
            match self.shared.get(name).cloned() {
                Some(key) => {
                    if let Some(members) = self.groups.remove(&key) {
                        group.extend(members);
                    }
                }
                None => {
                    group.insert(name.clone());
                }
            }
        }
        let Some(first) = group.first() else {
            return;
        };
        let key = format!("union{{{first}}}");
        for member in &group {
            self.shared.insert(member.clone(), key.clone());
        }
        self.groups.insert(key, group);
    }

    /// Read the members of a `field_declaration_list` whose members are at
    /// `prefix` (empty for the structure's own), those of an anonymous
    /// structure or union in it included. Returns the names the list makes
    /// members at its own level, so an anonymous union can group them.
    fn read(&mut self, body: &Node, prefix: &str, source: &str) -> Vec<String> {
        let text = |n: &Node| {
            n.utf8_text(source.as_bytes())
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let mut names = Vec::new();
        let mut cursor = body.walk();
        for field in body.named_children(&mut cursor) {
            if matches!(
                field.kind(),
                "preproc_if"
                    | "preproc_ifdef"
                    | "preproc_else"
                    | "preproc_elif"
                    | "preproc_elifdef"
            ) {
                names.extend(self.read(&field, prefix, source));
                continue;
            }
            if field.kind() == "preproc_def" && prefix.is_empty() {
                if let Some(name) = field.child_by_field_name("name") {
                    let replacement = field
                        .child_by_field_name("value")
                        .map(|v| text(&v))
                        .unwrap_or_default();
                    let head: String = replacement
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    let rest = replacement[head.len()..].trim_start();
                    let head = if head.is_empty()
                        || head.starts_with(|c: char| c.is_ascii_digit())
                        || !(rest.is_empty() || rest.starts_with('.') || rest.starts_with('['))
                    {
                        String::new()
                    } else {
                        head
                    };
                    self.expands.entry(text(&name)).or_default().insert(head);
                }
                continue;
            }
            if field.kind() != "field_declaration" {
                continue;
            }
            let mut declarators = field.walk();
            let declarators: Vec<Node> = field
                .children_by_field_name("declarator", &mut declarators)
                .collect();
            let Some(ty) = field.child_by_field_name("type") else {
                continue;
            };
            if declarators.is_empty() {
                // An anonymous structure or union member.
                let Some(inner) = ty.child_by_field_name("body") else {
                    continue;
                };
                let members = self.read(&inner, prefix, source);
                if ty.kind() == "union_specifier" && prefix.is_empty() {
                    self.share(&members);
                }
                names.extend(members);
                continue;
            }
            for declarator in declarators {
                let name = declarator_name(&declarator, source);
                if name.is_empty() {
                    continue;
                }
                let path = format!("{prefix}{name}");
                if prefix.is_empty() {
                    self.members.insert(name.clone());
                }
                names.push(name);
                match declarator.kind() {
                    "array_declarator" => {
                        self.arrays.insert(path);
                    }
                    "field_identifier" => match (ty.kind(), ty.child_by_field_name("body")) {
                        ("struct_specifier" | "union_specifier", Some(inner)) => {
                            self.read(&inner, &format!("{path}."), source);
                        }
                        ("struct_specifier" | "union_specifier", None) => {
                            if let Some(tag) = ty.child_by_field_name("name") {
                                let kind = &ty.kind()[..ty.kind().len() - "_specifier".len()];
                                self.pending.push((path, format!("{kind} {}", text(&tag))));
                            }
                        }
                        ("type_identifier", _) => self.pending.push((path, text(&ty))),
                        _ => {}
                    },
                    _ => {}
                }
            }
        }
        names
    }

    /// Read every member another layout records into this one.
    pub(crate) fn merge(&mut self, other: &StructureLayout) {
        self.arrays.extend(other.arrays.iter().cloned());
        self.opaque.extend(other.opaque.iter().cloned());
        self.pending.extend(other.pending.iter().cloned());
        self.members.extend(other.members.iter().cloned());
        for (name, heads) in &other.expands {
            self.expands
                .entry(name.clone())
                .or_default()
                .extend(heads.iter().cloned());
        }
        for group in other.groups.values() {
            self.share(group);
        }
    }
}

/// Resolves the named member types of the layouts of one file
/// ([`StructureLayout`]'s `pending`): each member of a structure type the
/// file defines reads that type's layout, resolved once per type and shared
/// by every path that names it, and each member of a type the file does not
/// define is opaque, unless `scalar` knows the type name as a scalar
/// typedef, which is no array. A type that contains itself by value, which
/// no compiled build allows, reads as opaque where it recurs. A member name
/// `macro_name` knows as a macro is not one the layout declares: in some
/// build it expands to another member path (`#define st_mtime
/// st_mtim.tv_sec` in the arm that declares `st_mtim`), whose storage the
/// name does not tell.
struct LayoutResolver<'a> {
    file: &'a HashMap<String, StructureLayout>,
    scalar: &'a dyn Fn(&str) -> bool,
    macro_name: &'a dyn Fn(&str) -> bool,
    resolved: RefCell<HashMap<String, Arc<StructureLayout>>>,
    open: RefCell<HashSet<String>>,
}

impl<'a> LayoutResolver<'a> {
    /// The resolved layout of the type `key` the file defines, or `None`
    /// when it defines none, or the type is being resolved around this
    /// call.
    fn by_key(&self, key: &str) -> Option<Arc<StructureLayout>> {
        if let Some(layout) = self.resolved.borrow().get(key) {
            return Some(Arc::clone(layout));
        }
        let definition = self.file.get(key)?;
        if !self.open.borrow_mut().insert(key.to_string()) {
            return None;
        }
        let layout = Arc::new(self.resolve(definition));
        self.open.borrow_mut().remove(key);
        self.resolved
            .borrow_mut()
            .insert(key.to_string(), Arc::clone(&layout));
        Some(layout)
    }

    /// `layout` with its named member types read.
    fn resolve(&self, layout: &StructureLayout) -> StructureLayout {
        let mut out = layout.clone();
        out.pending.clear();
        let expands = &out.expands;
        let macro_name = self.macro_name;
        out.members
            .retain(|member| !macro_name(member) || expands.contains_key(member));
        for (path, key) in &layout.pending {
            match self.by_key(key) {
                Some(inner) => out.nested.push((path.clone(), inner)),
                None => {
                    if self.open.borrow().contains(key.as_str()) || !(self.scalar)(key) {
                        out.opaque.insert(path.clone());
                    }
                }
            }
        }
        let storages: BTreeSet<String> = out.members.iter().map(|m| out.storage_of(m)).collect();
        out.storage_ids = storages.into_iter().zip(0u32..).collect();
        let mut arrays: Vec<u32> = out
            .members
            .iter()
            .filter(|member| out.member_holds_array(member))
            .filter_map(|member| out.storage_ids.get(&out.storage_of(member)).copied())
            .collect();
        arrays.sort_unstable();
        arrays.dedup();
        out.array_storage_ids = arrays;
        out
    }
}

/// A structure definition in a block: the byte range of the block, where
/// the definition starts, and its layout.
#[derive(Debug, Clone)]
struct BlockStructure {
    scope: std::ops::Range<usize>,
    start: usize,
    layout: Arc<StructureLayout>,
}

/// The layouts of the structures a file defines ([`structure_layouts`]),
/// by the scope each definition is in, so a type name resolves to the
/// definition in scope where a variable is declared (ADR-0006).
#[derive(Debug, Clone, Default)]
pub struct StructureLayouts {
    /// The file-scope definitions: `struct tag`, and typedef names the file
    /// defines at file scope as a structure.
    file: HashMap<String, Arc<StructureLayout>>,
    /// The definitions of `struct tag` in a block.
    blocks: HashMap<String, Vec<BlockStructure>>,
    /// The anonymous structures (`struct { ... } s;`), by where their
    /// specifier starts.
    anonymous: HashMap<usize, Arc<StructureLayout>>,
    /// The typedef names some block defines.
    refuted: HashSet<String>,
}

impl StructureLayouts {
    /// The layout the type `key` (`struct tag`, or a typedef name) names at
    /// byte `at`: a block's definition of the tag, when one in a block
    /// around `at` precedes it (the innermost), or else the file's.
    pub fn resolve(&self, key: &str, at: usize) -> Option<Arc<StructureLayout>> {
        if self.refuted.contains(key) {
            return None;
        }
        let block = self.blocks.get(key).and_then(|definitions| {
            definitions
                .iter()
                .filter(|d| d.scope.contains(&at) && d.start < at)
                .max_by_key(|d| d.scope.start)
        });
        match block {
            Some(definition) => Some(Arc::clone(&definition.layout)),
            None => self.file.get(key).cloned(),
        }
    }
}

/// The layout of the structure a declaration's type names, as the file
/// defines it in scope at the declaration ([`StructureLayouts::resolve`]):
/// `struct tag`, `struct { ... }`, or a typedef name the file defines as a
/// structure. `None` for any other type, a union's included, and for a
/// structure whose definition the file does not hold in that scope.
fn declared_structure(
    declaration: &Node,
    source: &str,
    config: &InitAnalysisConfig,
) -> Option<Arc<StructureLayout>> {
    let ty = declaration.child_by_field_name("type")?;
    let layouts = &config.structure_layouts;
    match ty.kind() {
        "struct_specifier" => match ty.child_by_field_name("name") {
            Some(name) => layouts.resolve(
                &format!("struct {}", name.utf8_text(source.as_bytes()).ok()?),
                declaration.end_byte(),
            ),
            None => layouts.anonymous.get(&ty.start_byte()).cloned(),
        },
        "type_identifier" => layouts.resolve(
            ty.utf8_text(source.as_bytes()).ok()?,
            declaration.end_byte(),
        ),
        _ => None,
    }
}

/// The layouts of the structures the file defines ([`StructureLayout`]),
/// by the scope of each definition ([`StructureLayouts`]):
/// - every `struct tag { ... }` at file scope under `struct tag`, every
///   `#if` arm's definition read into one;
/// - every one a block defines under that block;
/// - every typedef name the file defines at file scope as a structure
///   (`typedef struct { ... } S;`, or `typedef struct tag S;` with that
///   tag's definition at file scope) under the name. A typedef name
///   another `#if` arm makes a union or a pointer is still one: the build
///   that compiles the structure's definition reads its members apart
///   (ADR-0010 Decision 1), and a `.` member access compiles in no build
///   that makes it a pointer. A name a block redefines is none.
///
/// A structure the file names but does not define at file scope is read
/// from the headers its translation unit can see in some configuration
/// ([`crate::analyze::file_types::FileTypes::structure_in_reach`], every
/// definition in reach merged); `typedef struct tag alias;` names the tag's
/// when every definition of the alias in reach names one tag. A structure
/// whose definition nothing in reach holds is not read, so such a variable
/// is tracked whole.
pub fn structure_layouts(root: &Node, source: &str) -> StructureLayouts {
    let StructureDefinitions {
        mut file,
        blocks,
        anonymous,
        aliases,
        refuted,
    } = structure_definitions(root, source);
    for (alias, tag) in aliases {
        if let Some(layout) = file.get(&tag).cloned() {
            file.entry(alias).or_default().merge(&layout);
        }
    }
    let seen = crate::analyze::file_types::of(source);
    if let Some(types) = &seen {
        read_structures_in_reach(
            root,
            source,
            types,
            &mut file,
            &refuted,
            blocks
                .values()
                .map(|(_, layout)| layout)
                .chain(anonymous.values()),
        );
    }
    // A type name every definition of which in reach is a scalar: one of
    // the file's own typedefs, one the file's translation unit sees, or a
    // standard integer alias.
    let mut own_typedefs = HashMap::new();
    crate::analyze::prescan::collect_typedef_arms(root, source, &mut own_typedefs);
    let scalar = |name: &str| -> bool {
        if refuted.contains(name) {
            return false;
        }
        match own_typedefs.get(name) {
            Some(arms) => !arms.is_empty() && arms.iter().all(|arm| !arm.is_empty()),
            None => {
                seen.as_ref().is_some_and(|types| types.names_scalar(name))
                    || crate::utility::cert_c::expr_type::standard_alias(
                        crate::utility::cert_c::data_model::IntFacts::ISO,
                        name,
                    )
                    .is_some()
            }
        }
    };
    // A name the file or any scanned file or header defines as a macro.
    let mut own_macros = HashSet::new();
    crate::utility::cert_c::ast_utils::collect_defined_macro_names(source, &mut own_macros);
    let macro_name = |name: &str| -> bool {
        own_macros.contains(name) || seen.as_ref().is_some_and(|types| types.names_macro(name))
    };
    let resolver = LayoutResolver {
        file: &file,
        scalar: &scalar,
        macro_name: &macro_name,
        resolved: RefCell::default(),
        open: RefCell::default(),
    };
    let mut by_tag: HashMap<String, Vec<BlockStructure>> = HashMap::new();
    for ((key, scope_start, scope_end), (start, layout)) in blocks {
        by_tag.entry(key).or_default().push(BlockStructure {
            scope: scope_start..scope_end,
            start,
            layout: Arc::new(resolver.resolve(&layout)),
        });
    }
    StructureLayouts {
        anonymous: anonymous
            .into_iter()
            .map(|(at, layout)| (at, Arc::new(resolver.resolve(&layout))))
            .collect(),
        file: file
            .keys()
            .filter(|key| !key.starts_with("union "))
            .filter_map(|key| Some((key.clone(), resolver.by_key(key)?)))
            .collect(),
        blocks: by_tag,
        refuted,
    }
}

/// What [`structure_definitions`] reads: the definitions of a file, by
/// scope, before any member type is resolved.
struct StructureDefinitions {
    /// File-scope `struct tag`, `union tag` and typedef-name definitions.
    file: HashMap<String, StructureLayout>,
    /// Block definitions, by key and block range, with where the first
    /// starts.
    blocks: HashMap<(String, usize, usize), (usize, StructureLayout)>,
    /// Anonymous structures, by where their specifier starts.
    anonymous: HashMap<usize, StructureLayout>,
    /// File-scope `typedef struct tag alias;`, alias to `struct tag`.
    aliases: Vec<(String, String)>,
    /// The typedef names some block defines.
    refuted: HashSet<String>,
}

/// Every structure and union definition `root` holds, by scope, and its
/// typedef names ([`structure_layouts`]).
fn structure_definitions(root: &Node, source: &str) -> StructureDefinitions {
    let text = |n: &Node| {
        n.utf8_text(source.as_bytes())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    // The scope a node's definitions are in: the innermost block around it.
    let scope_of = |node: &Node| -> Option<std::ops::Range<usize>> {
        let mut current = node.parent();
        while let Some(parent) = current {
            if parent.kind() == "compound_statement" {
                return Some(parent.byte_range());
            }
            current = parent.parent();
        }
        None
    };
    let mut file: HashMap<String, StructureLayout> = HashMap::new();
    let mut blocks: HashMap<(String, usize, usize), (usize, StructureLayout)> = HashMap::new();
    let mut anonymous: HashMap<usize, StructureLayout> = HashMap::new();
    let mut aliases: Vec<(String, String)> = Vec::new();
    let mut refuted = HashSet::new();
    let mut stack = vec![*root];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "struct_specifier" | "union_specifier") {
            if let Some(body) = node.child_by_field_name("body") {
                let kind = &node.kind()[..node.kind().len() - "_specifier".len()];
                let mut layout = StructureLayout::default();
                layout.read(&body, "", source);
                match node.child_by_field_name("name") {
                    Some(name) => {
                        let key = format!("{kind} {}", text(&name));
                        match scope_of(&node) {
                            Some(scope) => {
                                let entry = blocks
                                    .entry((key, scope.start, scope.end))
                                    .or_insert((node.start_byte(), StructureLayout::default()));
                                entry.0 = entry.0.min(node.start_byte());
                                entry.1.merge(&layout);
                            }
                            None => file.entry(key).or_default().merge(&layout),
                        }
                    }
                    None if kind == "struct" => {
                        anonymous.insert(node.start_byte(), layout);
                    }
                    None => {}
                }
            }
        }
        if node.kind() == "type_definition" {
            let at_file_scope = scope_of(&node).is_none();
            let structure = node
                .child_by_field_name("type")
                .filter(|ty| ty.kind() == "struct_specifier");
            let mut cursor = node.walk();
            for declarator in node.children_by_field_name("declarator", &mut cursor) {
                let name = declarator_name(&declarator, source);
                if name.is_empty() {
                    continue;
                }
                if !at_file_scope {
                    refuted.insert(name);
                    continue;
                }
                let Some(ty) = structure.filter(|_| declarator.kind() == "type_identifier") else {
                    continue;
                };
                match ty.child_by_field_name("body") {
                    Some(body) => {
                        let mut layout = StructureLayout::default();
                        layout.read(&body, "", source);
                        file.entry(name).or_default().merge(&layout);
                    }
                    None => {
                        if let Some(tag) = ty.child_by_field_name("name") {
                            aliases.push((name, format!("struct {}", text(&tag))));
                        }
                    }
                }
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    StructureDefinitions {
        file,
        blocks,
        anonymous,
        aliases,
        refuted,
    }
}

/// The layouts of the structures `root` defines at file scope, unresolved:
/// every `struct tag { ... }` and `union tag { ... }` under its tag, and
/// every typedef name a file-scope `typedef` makes a structure, each `#if`
/// arm's definition read into one ([`structure_layouts`]). What a header
/// gives the files that include it
/// ([`crate::analyze::context::ProjectContext::record_layouts_by_file`]).
pub fn file_scope_layouts(root: &Node, source: &str) -> HashMap<String, StructureLayout> {
    let mut layouts = structure_definitions(root, source);
    for (alias, tag) in std::mem::take(&mut layouts.aliases) {
        if let Some(layout) = layouts.file.get(&tag).cloned() {
            layouts.file.entry(alias).or_default().merge(&layout);
        }
    }
    layouts.file
}

/// Read into `file` the layout of every structure the file names that
/// neither it defines at file scope nor a block redefines (`refuted`), from
/// the headers in reach of its translation unit (`types`): the type of each
/// declaration, and each member type `layouts` and those read leave
/// pending, so a nested header structure resolves too.
fn read_structures_in_reach<'l>(
    root: &Node,
    source: &str,
    types: &crate::analyze::file_types::FileTypes,
    file: &mut HashMap<String, StructureLayout>,
    refuted: &HashSet<String>,
    layouts: impl Iterator<Item = &'l StructureLayout>,
) {
    let text = |n: &Node| {
        n.utf8_text(source.as_bytes())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let mut wanted: Vec<String> = layouts
        .flat_map(|layout| layout.pending.iter().map(|(_, key)| key.clone()))
        .chain(
            file.values()
                .flat_map(|layout| layout.pending.iter().map(|(_, key)| key.clone())),
        )
        .collect();
    let mut stack = vec![*root];
    while let Some(node) = stack.pop() {
        if node.kind() == "declaration" {
            if let Some(ty) = node.child_by_field_name("type") {
                match ty.kind() {
                    "struct_specifier" if ty.child_by_field_name("body").is_none() => {
                        if let Some(name) = ty.child_by_field_name("name") {
                            wanted.push(format!("struct {}", text(&name)));
                        }
                    }
                    "type_identifier" => wanted.push(text(&ty)),
                    _ => {}
                }
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    let mut asked = HashSet::new();
    while let Some(key) = wanted.pop() {
        if file.contains_key(&key) || refuted.contains(&key) || !asked.insert(key.clone()) {
            continue;
        }
        let layout = types.structure_in_reach(&key).or_else(|| {
            // `typedef struct tag alias;`: the tag's layout, the file's own
            // or a header's.
            if key.contains(' ') {
                return None;
            }
            let tag = format!("struct {}", types.struct_alias(&key)?);
            file.get(&tag)
                .cloned()
                .or_else(|| types.structure_in_reach(&tag))
        });
        if let Some(layout) = layout {
            wanted.extend(layout.pending.iter().map(|(_, key)| key.clone()));
            file.insert(key, layout);
        }
    }
}

/// The identifier a declarator names (a variable's, a member's, a
/// parameter's or a typedef's), through pointer, array, function and
/// parenthesized declarators.
fn declarator_name(declarator: &Node, source: &str) -> String {
    let mut node = *declarator;
    loop {
        match node.kind() {
            "type_identifier" | "identifier" | "field_identifier" => {
                return node.utf8_text(source.as_bytes()).unwrap_or("").to_string()
            }
            _ => match node
                .child_by_field_name("declarator")
                .or_else(|| node.named_child(0))
            {
                Some(inner) => node = inner,
                None => return String::new(),
            },
        }
    }
}

/// What the scan knows of a value a store after a copy loop writes:
/// whether it is zero, the terminator a string reader stops at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Zeroness {
    Zero,
    /// Some build stores another value (ADR-0010 Decision 1).
    NonZero,
    /// A value the scan cannot see: a name nothing in reach defines, a macro
    /// two unrelated files define differently, a chain too long to follow.
    /// Not knowing the value is no proof the terminator is missing, so it
    /// accuses nothing.
    Unknown,
}

impl Zeroness {
    /// The value of a name with several definitions, each `#if` arm's
    /// included: zero only when every definition is, and another value as
    /// soon as one definition is (ADR-0010 Decision 1).
    fn all(values: impl IntoIterator<Item = Zeroness>) -> Zeroness {
        let mut all = Zeroness::Zero;
        for value in values {
            match value {
                Zeroness::NonZero => return Zeroness::NonZero,
                Zeroness::Unknown => all = Zeroness::Unknown,
                Zeroness::Zero => {}
            }
        }
        all
    }
}

/// Whether `value` may be the terminator a string reader stops at: a
/// constant worth zero, resolved by value, not spelling (ADR-0006) -- a
/// literal (`'\0'`, `'\x00'`, `0`, `0UL`), an expression of constants
/// (`1 - 1`, `(char)0`), `false`, or a name worth zero ([`name_zeroness`])
/// -- or a value the scan cannot see ([`Zeroness::Unknown`]). Only a value
/// known to be another one, in some build, leaves no terminator.
fn may_be_zero_value(value: Node, source: &str, config: &InitAnalysisConfig) -> bool {
    value_zeroness(value, source, config, 0) != Zeroness::NonZero
}

/// The most names [`may_be_zero_value`] follows from one value to another.
const ZERO_NAME_DEPTH: usize = 8;

/// [`may_be_zero_value`], `depth` names into the value.
fn value_zeroness(
    value: Node,
    source: &str,
    config: &InitAnalysisConfig,
    depth: usize,
) -> Zeroness {
    let mut value = strip_parens(value);
    while value.kind() == "cast_expression" {
        match value.child_by_field_name("value") {
            Some(inner) => value = strip_parens(inner),
            None => return Zeroness::Unknown,
        }
    }
    let text = value.utf8_text(source.as_bytes()).unwrap_or("").trim();
    match value.kind() {
        "identifier" => name_zeroness(&value, text, source, config, depth),
        // The parser's own node for `NULL` (and `nullptr`): a macro all the
        // same, which a file may define.
        "null" => macro_or_constant_zeroness(text, value.start_byte(), source, config, depth),
        "false" => Zeroness::Zero,
        "true" => Zeroness::NonZero,
        "char_literal" => {
            if is_zero_char_literal(text) {
                Zeroness::Zero
            } else {
                Zeroness::NonZero
            }
        }
        _ => match const_eval::try_evaluate_expr(&value, source, &config.file_scope_constants) {
            Some(0) => Zeroness::Zero,
            _ => Zeroness::NonZero,
        },
    }
}

/// What the name `name` at `ident` is worth, by what it refers to
/// (ADR-0006):
/// - an object declared in the function is zero when it is `const`, or
///   nothing in the function writes it or takes its address, and its
///   initializer is zero (`const char nul = '\0';`, `char z = 0;`); any
///   other holds a value the function gives it, so a local that shadows a
///   zero enumerator or macro holds its own value;
/// - any other name is what it is as a macro or a constant
///   ([`macro_or_constant_zeroness`]).
fn name_zeroness(
    ident: &Node,
    name: &str,
    source: &str,
    config: &InitAnalysisConfig,
    depth: usize,
) -> Zeroness {
    if depth >= ZERO_NAME_DEPTH {
        return Zeroness::Unknown;
    }
    if let Some((declaration, declarator)) =
        crate::utility::cert_c::ast_utils::resolve_identifier_declarator(ident, name, source)
    {
        let mut scope = declaration.parent();
        while let Some(s) = scope.filter(|s| s.kind() != "function_definition") {
            scope = s.parent();
        }
        if let Some(function) = scope.filter(|_| declaration.kind() != "enumerator") {
            let qualified = |qualifier: &str| {
                let mut cursor = declaration.walk();
                let found = declaration.children(&mut cursor).any(|c| {
                    c.kind() == "type_qualifier"
                        && c.utf8_text(source.as_bytes()).ok() == Some(qualifier)
                });
                found
            };
            let initializer = if declarator.kind() == "init_declarator" {
                Some(declarator)
            } else {
                declarator
                    .parent()
                    .filter(|p| p.kind() == "init_declarator")
            };
            // A local is named only in the block that declares it.
            let block = declaration.parent().unwrap_or(function);
            let fixed = declaration.kind() == "declaration"
                && !qualified("volatile")
                && (qualified("const")
                    || !written_after_declaration(&block, &declaration, name, source, ident));
            let zero_initialized = initializer
                .and_then(|d| d.child_by_field_name("value"))
                .is_some_and(|v| value_zeroness(v, source, config, depth + 1) == Zeroness::Zero);
            return if fixed && zero_initialized {
                Zeroness::Zero
            } else {
                Zeroness::NonZero
            };
        }
    }
    macro_or_constant_zeroness(name, ident.start_byte(), source, config, depth)
}

/// Whether the block `block`, the scope of the local `name` that
/// `declaration` declares, may write it anywhere but in its initializer:
/// an occurrence of the name bound to that declaration (ADR-0006) on the
/// left of an assignment, stepped (`z++`), with its address taken (`&z`),
/// or handed to a call that is not to a declared function, which may be a
/// macro that assigns it. Only a write that may come before `at` counts:
/// one before it, or one in a loop around it; and none in the operand of
/// `sizeof`, which is not evaluated.
fn written_after_declaration(
    function: &Node,
    declaration: &Node,
    name: &str,
    source: &str,
    at: &Node,
) -> bool {
    use crate::utility::cert_c::ast_utils::resolve_identifier_declarator;
    // A write after `at` reaches it only around a loop holding both.
    let reaches = |write: &Node| {
        write.start_byte() < at.start_byte()
            || crate::utility::cert_c::ast_utils::ancestors(at)
                .take_while(|a| a.id() != function.id())
                .any(|a| {
                    matches!(
                        a.kind(),
                        "for_statement" | "while_statement" | "do_statement"
                    ) && a.start_byte() <= write.start_byte()
                        && write.end_byte() <= a.end_byte()
                })
    };
    let mut stack = vec![*function];
    while let Some(node) = stack.pop() {
        // An operand of `sizeof` or `_Alignof` is not evaluated.
        if matches!(node.kind(), "sizeof_expression" | "alignof_expression") {
            continue;
        }
        if node.kind() == "identifier"
            && node.utf8_text(source.as_bytes()).ok() == Some(name)
            && !(node.start_byte() >= declaration.start_byte()
                && node.end_byte() <= declaration.end_byte())
        {
            let mut operand = node;
            let mut parent = node.parent();
            while let Some(p) = parent.filter(|p| p.kind() == "parenthesized_expression") {
                operand = p;
                parent = p.parent();
            }
            let writes = parent.is_some_and(|p| match p.kind() {
                "assignment_expression" => p
                    .child_by_field_name("left")
                    .is_some_and(|l| l.id() == operand.id()),
                "update_expression" => true,
                "pointer_expression" => p
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&"),
                // A function is handed the value; a macro (`SET(z)`) may
                // assign the name it is given.
                "argument_list" => !p
                    .parent()
                    .is_some_and(|call| calls_a_declared_function(&call, source)),
                _ => false,
            });
            if writes
                && reaches(&node)
                && resolve_identifier_declarator(&node, name, source)
                    .is_none_or(|(d, _)| d.id() == declaration.id())
            {
                return true;
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

/// Whether `call` calls a function the file declares (`void use(char c);`),
/// resolved by declaration (ADR-0006), and no function-like macro of the
/// file shares its name: what it is handed is a value it cannot change.
fn calls_a_declared_function(call: &Node, source: &str) -> bool {
    use crate::utility::cert_c::ast_utils::{define_line_re, resolve_identifier_declarator};
    let Some(function) = call
        .child_by_field_name("function")
        .filter(|f| call.kind() == "call_expression" && f.kind() == "identifier")
    else {
        return false;
    };
    let name = function.utf8_text(source.as_bytes()).unwrap_or("");
    let declared = resolve_identifier_declarator(&function, name, source)
        .is_some_and(|(_, declarator)| declarator.kind() == "function_declarator");
    declared
        && !define_line_re().captures_iter(source).any(|c| {
            c.get(1).is_some_and(|n| n.as_str() == name)
                && c.get(2).is_some_and(|rest| rest.as_str().starts_with('('))
        })
}

/// What `name`, used at the byte offset `at`, is worth as a macro or a
/// constant:
/// - a macro the file defines before `at`, what every definition of it in
///   force there is, each `#if` arm's included ([`macro_body_zeroness`]);
///   a definition after `at` is not the one the use expands;
/// - a name the project's files define as a character constant, an integer
///   literal or another name, what each definition is
///   ([`ProjectContext::char_macro_constants`](crate::analyze::context::ProjectContext::char_macro_constants)),
///   an `#ifndef` default and an alias into another header included; a
///   name two files define differently is not known;
/// - `NULL`, which no file in reach defines, a null pointer constant;
/// - a constant the file's constants know (an enumerator, a file-scope
///   constant, a project macro or global), its value, unless some
///   configuration changes it;
/// - a name nothing in reach defines (a macro of a header the scan does not
///   read), not known.
fn macro_or_constant_zeroness(
    name: &str,
    at: usize,
    source: &str,
    config: &InitAnalysisConfig,
    depth: usize,
) -> Zeroness {
    if depth >= ZERO_NAME_DEPTH {
        return Zeroness::Unknown;
    }
    let file = config
        .file_macro_bodies
        .get_or_init(|| const_eval::ObjectMacroEvents::of(source));
    if let Some(bodies) = file.bodies_before(name, at) {
        return Zeroness::all(bodies.iter().map(|body| match body.as_deref() {
            Some(body) => macro_body_zeroness(body, at, source, config, depth + 1),
            None => Zeroness::Unknown,
        }));
    }
    match config.char_macro_constants.get(name) {
        Some(const_eval::CharMacro::Defined(bodies)) => {
            return Zeroness::all(bodies.iter().map(|body| match body {
                const_eval::CharMacroBody::Value(0) => Zeroness::Zero,
                const_eval::CharMacroBody::Value(_) => Zeroness::NonZero,
                const_eval::CharMacroBody::Alias(target) => {
                    macro_or_constant_zeroness(target, at, source, config, depth + 1)
                }
                const_eval::CharMacroBody::Other => Zeroness::Unknown,
            }));
        }
        Some(const_eval::CharMacro::Conflict) => return Zeroness::Unknown,
        None => {}
    }
    // The standard library's `NULL` is a null pointer constant (C11
    // 7.19p3), zero in every implementation.
    if name == "NULL" {
        return Zeroness::Zero;
    }
    let constants = &config.file_scope_constants;
    if constants.withheld_macros.contains(name) {
        return Zeroness::NonZero;
    }
    match const_eval::ConstantLookup::get(constants, name) {
        Some(0) => Zeroness::Zero,
        Some(_) => Zeroness::NonZero,
        None => Zeroness::Unknown,
    }
}

/// What a macro's replacement list `body` is worth: under its parentheses
/// and casts (`((char)0)`), a character constant, an integer constant
/// expression, or a name ([`macro_or_constant_zeroness`]); anything else
/// (a call, a variable) is not known.
fn macro_body_zeroness(
    body: &str,
    at: usize,
    source: &str,
    config: &InitAnalysisConfig,
    depth: usize,
) -> Zeroness {
    let text = const_eval::strip_replacement_parens_and_casts(body);
    if let Some(value) = const_eval::char_literal_value(&text) {
        return if value == 0 {
            Zeroness::Zero
        } else {
            Zeroness::NonZero
        };
    }
    if !text.is_empty()
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !text.starts_with(|c: char| c.is_ascii_digit())
    {
        return macro_or_constant_zeroness(&text, at, source, config, depth);
    }
    match const_eval::try_evaluate_text_public(&text, &const_eval::MacroConstantMap::new()) {
        Some(0) => Zeroness::Zero,
        Some(_) => Zeroness::NonZero,
        None => Zeroness::Unknown,
    }
}

/// Whether `text` is a character literal worth zero: `'\0'`, `'\000'`,
/// `'\x0'`, `L'\0'`.
fn is_zero_char_literal(text: &str) -> bool {
    let Some(body) = text
        .trim_start_matches(['L', 'u', 'U', '8'])
        .strip_prefix('\'')
        .and_then(|t| t.strip_suffix('\''))
    else {
        return false;
    };
    body.strip_prefix("\\x")
        .or_else(|| body.strip_prefix('\\'))
        .is_some_and(|d| !d.is_empty() && d.chars().all(|c| c == '0'))
}

/// Whether the store to `left`, `d[i]`, is the statement right after a
/// loop that wrote `d[i]` once on every pass while counting `i` up by one
/// from 0: `for (i = 0; i < n && s[i]; i++) d[i] = s[i]; d[i] = '\0';`, or
/// the same loop as a `while` whose body ends with the step and an
/// `i = 0` before it. Every element below `i` was then written, by the
/// loop, and the store writes element `i`, so the elements up to the
/// store hold values whether the loop ran or not. Whether the store is of
/// a terminator, a value worth zero ([`may_be_zero_value`]), the caller asks:
/// only then is the string the loop copied one a reader such as `strlen`
/// stops in ([`VarInfo::unterminated`]). The loop body must
/// write `d[i]` unconditionally and hold no `break`, `continue` or `goto`
/// that could skip it, and nothing else in the loop may write `i`. A store
/// in a conditional arm of its own, the preprocessor's included, is not
/// right after the loop, so it credits nothing (ADR-0010 Decision 1).
fn stores_after_a_copy_loop(left: &Node, source: &str, config: &InitAnalysisConfig) -> bool {
    let text = |n: &Node| {
        n.utf8_text(source.as_bytes())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    if left.kind() != "subscript_expression" {
        return false;
    }
    let (Some(array), Some(index)) = (
        left.child_by_field_name("argument"),
        left.child_by_field_name("index"),
    ) else {
        return false;
    };
    if array.kind() != "identifier" || index.kind() != "identifier" {
        return false;
    }
    let (array, counter) = (text(&array), text(&index));
    // The store is a statement of its own: `d[i] = '\0';`.
    let Some(assignment) = left
        .parent()
        .filter(|a| a.kind() == "assignment_expression")
    else {
        return false;
    };
    if assignment
        .child_by_field_name("operator")
        .map(|o| text(&o))
        .as_deref()
        != Some("=")
    {
        return false;
    }
    let Some(statement) = assignment
        .parent()
        .filter(|s| s.kind() == "expression_statement")
    else {
        return false;
    };
    // A comment between the loop and the store changes nothing.
    let mut lp = statement.prev_named_sibling();
    while let Some(node) = lp.filter(|n| n.kind() == "comment") {
        lp = node.prev_named_sibling();
    }
    let Some(lp) = lp else {
        return false;
    };
    // The counter written through a pointer anywhere in the function
    // (`p = &i; ... *p += 1;`) may move where the loop does not show it.
    let mut function = statement.parent();
    while let Some(f) = function.filter(|f| f.kind() != "function_definition") {
        function = f.parent();
    }
    let Some(function) = function else {
        return false;
    };
    if takes_address_of(&function, &counter, source) {
        return false;
    }
    // A counter with static storage, or one the function does not declare,
    // may be stepped by any function the loop calls.
    if !resolves_to_automatic(&index, &counter, source) && has_call(&lp) {
        return false;
    }
    let mut root = function;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let functions = declared_functions(&root, source);
    // The loop's text must be all it does: a macro may hide a `continue` or
    // a step (`NEXT(i)`, `SKIP;`), and a name the loop declares again is
    // not the array or the counter the store names (ADR-0006).
    if hides_control_in_macros(&lp, source, config, &functions)
        || declares_in(&lp, &array, source)
        || declares_in(&lp, &counter, source)
    {
        return false;
    }
    match lp.kind() {
        "for_statement" => for_copy_loop(&lp, &array, &counter, source),
        "while_statement" => while_copy_loop(&lp, &array, &counter, source, config, &functions),
        _ => false,
    }
}

/// Whether `value`, stored by `d[i] = value;` right after a copy loop
/// ([`stores_after_a_copy_loop`]), is the element the loop's one exit test
/// reads: `for (i = 0; s[i]; i++) d[i] = s[i]; d[i] = s[i];`, or the test
/// `s[i] != '\0'`, either spelled `*(s + i)`, or the test `(c = s[i])` with
/// the store `d[i] = c`. The loop left only when that element was zero, with no
/// `break` and nothing run between the test and the store, so the store
/// copies the terminator. A test of more than the element (`i < n &&
/// s[i]`) may end the loop on another element, which stays reported.
fn stores_the_element_the_loop_stopped_on(left: &Node, value: &Node, source: &str) -> bool {
    let text = |n: &Node| -> String {
        n.utf8_text(source.as_bytes())
            .unwrap_or("")
            .split_whitespace()
            .collect()
    };
    let (Some(array), Some(index)) = (
        left.child_by_field_name("argument"),
        left.child_by_field_name("index"),
    ) else {
        return false;
    };
    let Some(statement) = left.parent().and_then(|assignment| assignment.parent()) else {
        return false;
    };
    let mut lp = statement.prev_named_sibling();
    while let Some(node) = lp.filter(|n| n.kind() == "comment") {
        lp = node.prev_named_sibling();
    }
    let Some(loop_node) = lp.filter(|l| matches!(l.kind(), "for_statement" | "while_statement"))
    else {
        return false;
    };
    let Some(condition) = loop_node.child_by_field_name("condition").map(strip_parens) else {
        return false;
    };
    let tested = if condition.kind() == "binary_expression"
        && condition
            .child_by_field_name("operator")
            .is_some_and(|o| o.kind() == "!=")
    {
        let (Some(a), Some(b)) = (
            condition.child_by_field_name("left"),
            condition.child_by_field_name("right"),
        ) else {
            return false;
        };
        let is_zero = |n: &Node| {
            let t = text(&strip_parens(*n));
            t == "0" || is_zero_char_literal(&t)
        };
        if is_zero(&b) {
            strip_parens(a)
        } else if is_zero(&a) {
            strip_parens(b)
        } else {
            return false;
        }
    } else {
        condition
    };
    let value = strip_parens(*value);
    // `(c = s[i])` tests the element it copies into `c`: a store of `c`
    // stores it, while nothing else in the loop writes `c`.
    let (tested, value) = if tested.kind() == "assignment_expression"
        && tested
            .child_by_field_name("operator")
            .is_some_and(|o| o.kind() == "=")
    {
        let (Some(copy), Some(element)) = (
            tested.child_by_field_name("left").map(strip_parens),
            tested.child_by_field_name("right").map(strip_parens),
        ) else {
            return false;
        };
        if copy.kind() != "identifier"
            || value.kind() != "identifier"
            || text(&copy) != text(&value)
            || writes_of(&loop_node, &text(&copy), source) != 1
        {
            return false;
        }
        (element, element)
    } else {
        (tested, value)
    };
    let (Some((tested_array, tested_index)), Some(stored)) = (
        indexed_element(&tested, source),
        indexed_element(&value, source),
    ) else {
        return false;
    };
    tested_index == text(&index)
        && tested_array != text(&array)
        && stored == (tested_array, tested_index)
}

/// The array and index names an element read spells with names only:
/// `("s", "i")` for `s[i]`, `*(s + i)` and `*(i + s)`, under parentheses.
fn indexed_element(node: &Node, source: &str) -> Option<(String, String)> {
    let text = |n: &Node| n.utf8_text(source.as_bytes()).unwrap_or("").to_string();
    let node = strip_parens(*node);
    let (array, index) = match node.kind() {
        "subscript_expression" => (
            strip_parens(node.child_by_field_name("argument")?),
            strip_parens(node.child_by_field_name("index")?),
        ),
        "pointer_expression" if node.child_by_field_name("operator")?.kind() == "*" => {
            let sum = strip_parens(node.child_by_field_name("argument")?);
            if sum.kind() != "binary_expression"
                || sum.child_by_field_name("operator")?.kind() != "+"
            {
                return None;
            }
            (
                strip_parens(sum.child_by_field_name("left")?),
                strip_parens(sum.child_by_field_name("right")?),
            )
        }
        _ => return None,
    };
    (array.kind() == "identifier" && index.kind() == "identifier")
        .then(|| (text(&array), text(&index)))
}

/// How many times `node` writes the variable spelled `name`: an assignment
/// to it, `++`/`--` on it, or its address taken.
fn writes_of(node: &Node, name: &str, source: &str) -> usize {
    let mut count = 0;
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" && n.utf8_text(source.as_bytes()).ok() == Some(name) {
            let mut operand = n;
            let mut parent = n.parent();
            while let Some(p) = parent.filter(|p| p.kind() == "parenthesized_expression") {
                operand = p;
                parent = p.parent();
            }
            if parent.is_some_and(|p| match p.kind() {
                "assignment_expression" => p
                    .child_by_field_name("left")
                    .is_some_and(|l| l.id() == operand.id()),
                "update_expression" => true,
                "pointer_expression" => p
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&"),
                _ => false,
            }) {
                count += 1;
            }
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    count
}

/// Whether `node` takes the address of the variable `name` (`&name`).
fn takes_address_of(node: &Node, name: &str, source: &str) -> bool {
    let text = |n: &Node| {
        n.utf8_text(source.as_bytes())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        if n.kind() == "pointer_expression"
            && n.child_by_field_name("operator")
                .map(|o| text(&o))
                .as_deref()
                == Some("&")
            && n.child_by_field_name("argument")
                .map(strip_parens)
                .is_some_and(|a| a.kind() == "identifier" && text(&a) == name)
        {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// Whether `node` holds a declaration of `name`, in any block of it.
fn declares_in(node: &Node, name: &str, source: &str) -> bool {
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        if n.kind() == "declaration" && declares_name(&n, name, source) {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// Whether `node` calls a name that may be a function-like macro, or holds
/// a statement that is a bare name (an object-like macro used as one,
/// `SKIP;`): either may expand to a `continue`, a `break` or a write the
/// text does not show. A called name is a function only when no macro the
/// file or the project defines has it and the file declares it as one
/// (`functions`, [`declared_functions`]) or it is a library function the
/// analysis knows; a name a header outside the project defines may be
/// either.
fn hides_control_in_macros(
    node: &Node,
    source: &str,
    config: &InitAnalysisConfig,
    functions: &HashSet<String>,
) -> bool {
    let text = |n: &Node| {
        n.utf8_text(source.as_bytes())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let may_be_macro = |name: &str| {
        config.function_macros.contains_key(name)
            || !(functions.contains(name)
                || match_initializing_function(name).is_some()
                || is_non_initializing_function(name))
    };
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "call_expression"
                if n.child_by_field_name("function")
                    .filter(|f| f.kind() == "identifier")
                    .is_some_and(|f| may_be_macro(&text(&f))) =>
            {
                return true;
            }
            "expression_statement"
                if n.named_child(0).is_some_and(|e| e.kind() == "identifier") =>
            {
                return true;
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// Whether `node` holds a call.
fn has_call(node: &Node) -> bool {
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        if n.kind() == "call_expression" {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// The names the file declares or defines as functions, at any scope.
fn declared_functions(root: &Node, source: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    let mut stack = vec![*root];
    while let Some(n) = stack.pop() {
        if n.kind() == "function_declarator" {
            if let Some(declarator) = n.child_by_field_name("declarator") {
                let name = declarator_name(&declarator, source);
                if !name.is_empty() {
                    names.insert(name);
                }
            }
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    names
}

/// Whether the occurrence `ident` of `name` resolves to an automatic
/// variable: a parameter of its function, or a variable a block of the
/// function declares without `static` or `extern`. Resolved by declaration,
/// so a same-named variable in a closed block or a block-scope prototype's
/// parameter is not the one `ident` names (ADR-0006).
fn resolves_to_automatic(ident: &Node, name: &str, source: &str) -> bool {
    use crate::utility::cert_c::ast_utils::resolve_identifier_declarator;
    let Some((declaration, _)) = resolve_identifier_declarator(ident, name, source) else {
        return false;
    };
    if declaration.kind() == "parameter_declaration" {
        return true;
    }
    let mut cursor = declaration.walk();
    let has_static_storage = declaration.children(&mut cursor).any(|c| {
        c.kind() == "storage_class_specifier"
            && matches!(
                c.utf8_text(source.as_bytes()).unwrap_or("").trim(),
                "static" | "extern"
            )
    });
    let mut scope = declaration.parent();
    while let Some(s) = scope.filter(|s| s.kind() != "function_definition") {
        scope = s.parent();
    }
    scope.is_some() && !has_static_storage
}

/// `for (i = 0; ...; i++) d[i] = ...;` per [`stores_after_a_copy_loop`].
fn for_copy_loop(lp: &Node, array: &str, counter: &str, source: &str) -> bool {
    let Some(initializer) = lp.child_by_field_name("initializer") else {
        return false;
    };
    // `for (int i = 0; ...)` declares a counter that ends with the loop: the
    // store's `i` is another variable.
    if initializer.kind() == "declaration" || !sets_to_zero(&initializer, counter, source) {
        return false;
    }
    let Some(update) = lp.child_by_field_name("update") else {
        return false;
    };
    if !steps_by_one(&update, counter, source) {
        return false;
    }
    let Some(body) = lp.child_by_field_name("body") else {
        return false;
    };
    if lp
        .child_by_field_name("condition")
        .is_some_and(|c| writes_name(&c, counter, source))
    {
        return false;
    }
    let statements = body_statements(&body);
    statements
        .iter()
        .any(|st| is_element_store(st, array, counter, source))
        && !statements.iter().any(|st| writes_name(st, counter, source))
        && !leaves_early(&body)
}

/// `i = 0; while (...) { d[i] = ...; i++; }` per [`stores_after_a_copy_loop`].
fn while_copy_loop(
    lp: &Node,
    array: &str,
    counter: &str,
    source: &str,
    config: &InitAnalysisConfig,
    functions: &HashSet<String>,
) -> bool {
    let Some(body) = lp.child_by_field_name("body") else {
        return false;
    };
    if lp
        .child_by_field_name("condition")
        .is_some_and(|c| writes_name(&c, counter, source))
    {
        return false;
    }
    let statements = body_statements(&body);
    let Some((step, rest)) = statements.split_last() else {
        return false;
    };
    let step_expression = (step.kind() == "expression_statement")
        .then(|| step.named_child(0))
        .flatten();
    if !step_expression.is_some_and(|e| steps_by_one(&e, counter, source)) {
        return false;
    }
    if !rest
        .iter()
        .any(|st| is_element_store(st, array, counter, source))
        || rest.iter().any(|st| writes_name(st, counter, source))
        || leaves_early(&body)
    {
        return false;
    }
    // The counter's last write before the loop sets it to 0.
    let mut before = lp.prev_named_sibling();
    while let Some(st) = before {
        // A macro between the reset and the loop may write the counter, and
        // a `goto` to a label between them skips the reset.
        if st.kind() == "labeled_statement"
            || hides_control_in_macros(&st, source, config, functions)
        {
            return false;
        }
        if st.kind() == "declaration" || writes_name(&st, counter, source) {
            if st.kind() == "declaration" && !declares_name(&st, counter, source) {
                before = st.prev_named_sibling();
                continue;
            }
            return sets_to_zero(&st, counter, source);
        }
        before = st.prev_named_sibling();
    }
    false
}

/// The statements a loop body runs on every pass, in order: a block's own
/// statements, or the one statement that is the body.
fn body_statements<'t>(body: &Node<'t>) -> Vec<Node<'t>> {
    if body.kind() == "compound_statement" {
        let mut cursor = body.walk();
        body.named_children(&mut cursor)
            .filter(|n| n.kind() != "comment")
            .collect()
    } else {
        vec![*body]
    }
}

/// Whether `node`, a statement, is `array[counter] = ...;`.
fn is_element_store(node: &Node, array: &str, counter: &str, source: &str) -> bool {
    let text = |n: &Node| {
        n.utf8_text(source.as_bytes())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let Some(assignment) = (node.kind() == "expression_statement")
        .then(|| node.named_child(0))
        .flatten()
        .filter(|a| a.kind() == "assignment_expression")
    else {
        return false;
    };
    if assignment
        .child_by_field_name("operator")
        .map(|o| text(&o))
        .as_deref()
        != Some("=")
    {
        return false;
    }
    let Some(target) = assignment.child_by_field_name("left") else {
        return false;
    };
    target.kind() == "subscript_expression"
        && target
            .child_by_field_name("argument")
            .is_some_and(|a| a.kind() == "identifier" && text(&a) == array)
        && target
            .child_by_field_name("index")
            .is_some_and(|i| i.kind() == "identifier" && text(&i) == counter)
}

/// Whether `node` is `counter = 0`, `T counter = 0` (as an expression, an
/// expression statement or a declaration), the only write it makes.
fn sets_to_zero(node: &Node, counter: &str, source: &str) -> bool {
    let text = |n: &Node| {
        n.utf8_text(source.as_bytes())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let is_zero = |n: &Node| {
        let t = text(n);
        matches!(t.as_str(), "0" | "0u" | "0U" | "0l" | "0L" | "0ul" | "0UL")
    };
    match node.kind() {
        "expression_statement" => node
            .named_child(0)
            .is_some_and(|e| sets_to_zero(&e, counter, source)),
        "assignment_expression" => {
            node.child_by_field_name("operator")
                .map(|o| text(&o))
                .as_deref()
                == Some("=")
                && node
                    .child_by_field_name("left")
                    .is_some_and(|l| l.kind() == "identifier" && text(&l) == counter)
                && node
                    .child_by_field_name("right")
                    .is_some_and(|r| is_zero(&r))
        }
        "declaration" => {
            let mut cursor = node.walk();
            let declarators: Vec<Node> = node
                .children_by_field_name("declarator", &mut cursor)
                .collect();
            declarators.iter().any(|d| {
                d.kind() == "init_declarator"
                    && d.child_by_field_name("declarator")
                        .is_some_and(|n| n.kind() == "identifier" && text(&n) == counter)
                    && d.child_by_field_name("value").is_some_and(|v| is_zero(&v))
            })
        }
        _ => false,
    }
}

/// Whether a declaration declares `name`, as a plain, pointer, array or
/// initialized declarator.
fn declares_name(declaration: &Node, name: &str, source: &str) -> bool {
    let mut cursor = declaration.walk();
    let declarators: Vec<Node> = declaration
        .children_by_field_name("declarator", &mut cursor)
        .collect();
    declarators
        .iter()
        .any(|d| declarator_name(d, source) == name)
}

/// `counter++`, `++counter`, `counter += 1` or `counter = counter + 1`.
fn steps_by_one(node: &Node, counter: &str, source: &str) -> bool {
    let text = |n: &Node| {
        n.utf8_text(source.as_bytes())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let compact: String = text(node).chars().filter(|c| !c.is_whitespace()).collect();
    [
        format!("{counter}++"),
        format!("++{counter}"),
        format!("{counter}+=1"),
        format!("{counter}={counter}+1"),
    ]
    .contains(&compact)
}

/// Whether anything in `node` writes the name: an assignment to it, an
/// increment or decrement of it, or its address taken.
fn writes_name(node: &Node, name: &str, source: &str) -> bool {
    let text = |n: &Node| {
        n.utf8_text(source.as_bytes())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let names = |n: Option<Node>| n.is_some_and(|n| n.kind() == "identifier" && text(&n) == name);
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        let hit = match n.kind() {
            "assignment_expression" => names(n.child_by_field_name("left")),
            "update_expression" => names(n.child_by_field_name("argument")),
            "pointer_expression" => {
                n.child_by_field_name("operator")
                    .map(|o| text(&o))
                    .as_deref()
                    == Some("&")
                    && names(n.child_by_field_name("argument"))
            }
            "declaration" => declares_name(&n, name, source),
            _ => false,
        };
        if hit {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// Whether a loop body holds a `break`, `continue` or `goto` (in a loop or
/// `switch` nested in it too: kept simple), or a preprocessor conditional,
/// any of which may skip the element store on some pass; or a label, which
/// a `goto` or a `switch` outside the loop may enter the body at, skipping
/// the counter's reset.
fn leaves_early(body: &Node) -> bool {
    let mut stack = vec![*body];
    while let Some(n) = stack.pop() {
        if matches!(
            n.kind(),
            "break_statement"
                | "continue_statement"
                | "goto_statement"
                | "labeled_statement"
                | "case_statement"
                | "preproc_if"
                | "preproc_ifdef"
        ) {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// Recursively search a node tree for init-relevant expressions (assignments,
/// calls, comma expressions) that may be nested inside conditions, casts, etc.
fn find_and_process_init_expressions(
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    tracked_vars: &mut HashSet<String>,
    config: &InitAnalysisConfig,
) {
    match node.kind() {
        "assignment_expression" | "call_expression" | "comma_expression" | "update_expression" => {
            process_expression(node, source, state, tracked_vars, config);
        }
        "gnu_asm_expression" => {
            process_gnu_asm(node, source, state);
        }
        _ => {
            for child in node.child_nodes() {
                find_and_process_init_expressions(&child, source, state, tracked_vars, config);
            }
        }
    }
}

/// Handle `__asm("..." : "=r"(var) ...)` which tree-sitter-c misparsed as a
/// `call_expression`. The output operands become nested `call_expression` nodes
/// with a `string_literal` as the function. Find any such operand whose
/// constraint contains `=` and mark its identifier argument as Initialized.
fn process_misparsed_asm_call(node: &Node, source: &str, state: &mut InitStateMap) {
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    collect_asm_output_inits(&args, source, state);
}

/// Recursively walk an argument-list (or ERROR node inside it) looking for
/// `"=r"(var)` / `"=m"(var)` patterns — misparsed asm output operands.
/// When found, mark the identifier argument as Initialized.
fn collect_asm_output_inits(node: &Node, source: &str, state: &mut InitStateMap) {
    for child in node.child_nodes() {
        match child.kind() {
            "call_expression" => {
                let Some(func) = child.child_by_field_name("function") else {
                    continue;
                };
                if func.kind() != "string_literal" {
                    continue;
                }
                let constraint = func.utf8_text(source.as_bytes()).unwrap_or("");
                if !constraint.contains('=') {
                    continue; // input operand
                }
                let Some(inner_args) = child.child_by_field_name("arguments") else {
                    continue;
                };
                for ident in inner_args.child_nodes() {
                    if ident.kind() == "identifier" {
                        let name = ident.utf8_text(source.as_bytes()).unwrap_or("");
                        if !name.is_empty() {
                            if let Some(info) = state.get_mut(name) {
                                info.initialize();
                                info.allocation_count = None;
                            }
                        }
                    }
                }
            }
            "ERROR" => {
                // Output operand may be nested inside an ERROR node
                collect_asm_output_inits(&child, source, state);
            }
            _ => {}
        }
    }
}

/// Mark variables written by GNU inline asm output operands as initialized.
///
/// Output operands appear as `gnu_asm_output_operand` nodes under the
/// `output_operands` field of the `gnu_asm_expression`. Each operand has a
/// `value` field that is the destination identifier (e.g., `result` in
/// `"=r"(result)`). These are written by the asm, not read, so they should
/// be treated as freshly initialized after the statement.
fn process_gnu_asm(node: &Node, source: &str, state: &mut InitStateMap) {
    let Some(output_list) = node.child_by_field_name("output_operands") else {
        return;
    };
    for child in output_list.child_nodes() {
        if child.kind() != "gnu_asm_output_operand" {
            continue;
        }
        if let Some(val) = child.child_by_field_name("value") {
            let name = val.utf8_text(source.as_bytes()).unwrap_or("");
            if !name.is_empty() {
                if let Some(info) = state.get_mut(name) {
                    info.initialize();
                    info.allocation_count = None;
                }
            }
        }
    }
}

/// Process a call expression for initialization effects.
fn process_call_expression(
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    _tracked_vars: &mut HashSet<String>,
    config: &InitAnalysisConfig,
) {
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let func_name = func.utf8_text(source.as_bytes()).unwrap_or("").to_string();
    let func_name_lower = func_name.to_lowercase();

    if !is_non_initializing_function(&func_name) {
        forget_elements_reached_by_arguments(node, source, state);
    }

    if try_process_misparsed_asm_output_operand(&func, &func_name, node, source, state) {
        return;
    }

    // `__asm(...)` / `__ASM(...)` are not recognised as gnu_asm_expression by
    // tree-sitter-c (only `asm` and `__asm__` are). They parse as call_expression,
    // and the output operands `"=r"(var)` become nested call_expressions whose
    // function is a string_literal. Walk the argument list and mark any identifier
    // that is the sole argument of a string_literal-function call with `=` in it.
    if func_name_lower.starts_with("__asm") || func_name_lower == "asm" {
        process_misparsed_asm_call(node, source, state);
        return;
    }

    if try_process_va_start(&func_name, node, source, state) {
        return;
    }
    if try_process_registered_macro(&func_name, node, source, state) {
        return;
    }
    if try_process_macro_output_params(&func_name, node, source, state, config) {
        return;
    }
    if try_process_known_initializing_function(&func_name, node, source, state) {
        return;
    }

    // Cross-file summary says this function writes through specific params
    // (a follow-on). Apply the marking, but don't treat it as a
    // complete answer: `modifies_params` is a flow-insensitive text scan that
    // can under-count (e.g. writes via a nested helper call), so still fall
    // through to `process_unknown_function_call`'s broader default below —
    // marking an already-Initialized var again is a harmless no-op, and
    // skipping that fallback here would silently drop the coverage it gives
    // to other params on the same call that the summary missed.
    try_process_cross_file_output_params(&func_name, node, source, state, config);

    // The same summary's MAY-minus-MUST half: a callee that writes the output
    // parameter on only some of its paths. Runs alongside the MUST marking
    // above (the two maps are disjoint by construction) and before the
    // `&var`-initializes fallback below, which
    // `process_unknown_function_call` now skips for these parameters -- it
    // would otherwise overwrite MaybeUninitialized with Initialized and
    // restore the very over-credit this models away.
    try_process_cross_file_conditional_output_params(&func_name, node, source, state, config);

    // Non-initializing functions: skip (they read, not write)
    if is_non_initializing_function(&func_name) {
        return;
    }

    process_unknown_function_call(&func_name, node, source, state, config);
}

/// A value that points into a buffer (`p`, `p + n`, `&p[n]`, as
/// [`buffers_reached_by_argument`] reads it) stored in another object, or a
/// pointer stepped (`p++`), leaves the buffer's element offsets behind:
/// writes through the copy (`q = p; q[3] = 7`) or through the stepped
/// pointer are not counted from the same start. Such a buffer is no longer
/// known element by element.
fn forget_elements_reached_by(value: &Node, source: &str, state: &mut InitStateMap) {
    let mut names = Vec::new();
    buffers_reached_by_argument(*value, source, &mut names);
    for name in names {
        if let Some(info) = state.get_mut(&name) {
            info.elements_written = None;
            info.elements_escaped = true;
        }
    }
}

/// The buffer a store through a pointer sum writes (`*(p + 2) = v`,
/// `*(2 + p) = v`, `*(p - 1) = v`): the operand the state tracks as a
/// malloc'd buffer, so that the store's element is counted
/// ([`constant_element_offset`]) or, at an offset that is not constant,
/// the buffer is written whole. `None` for any other lvalue.
fn pointer_sum_store_target(left: &Node, source: &str, state: &InitStateMap) -> Option<String> {
    let mut node = *left;
    while node.kind() == "parenthesized_expression" {
        node = node.named_child(0)?;
    }
    if node.kind() != "pointer_expression" || node.child_by_field_name("operator")?.kind() != "*" {
        return None;
    }
    let mut sum = node.child_by_field_name("argument")?;
    while sum.kind() == "parenthesized_expression" {
        sum = sum.named_child(0)?;
    }
    if sum.kind() != "binary_expression" {
        return None;
    }
    let operands: &[&str] = match sum.child_by_field_name("operator")?.kind() {
        "+" => &["left", "right"],
        "-" => &["left"],
        _ => return None,
    };
    operands
        .iter()
        .filter_map(|field| sum.child_by_field_name(field))
        .map(|operand| strip_arg_casts(&operand))
        .filter(|operand| operand.kind() == "identifier")
        .filter_map(|operand| operand.utf8_text(source.as_bytes()).ok())
        .find(|name| {
            state.get(*name).is_some_and(|info| {
                matches!(
                    info.state,
                    InitState::MallocUninitialized | InitState::MallocInitialized
                )
            })
        })
        .map(str::to_string)
}

/// A call that may write through its arguments, handed the buffer or a
/// pointer into it (`p`, `p + n`, `n + p`, `p - n`, `&p[n]`, under any casts
/// and parentheses), may write any element of it, so a buffer written only
/// at constant offsets ([`VarInfo::elements_written`]) is no longer known
/// element by element. `fgets(data + len, ...)` after `data[0] = '\0'`
/// fills the buffer from `data[len]`; the call handlers below credit only an
/// argument that names the variable, so without this the element set from
/// the terminator alone survived the call.
fn forget_elements_reached_by_arguments(node: &Node, source: &str, state: &mut InitStateMap) {
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    let mut names = Vec::new();
    for arg in args.child_nodes().filter(|a| a.is_named()) {
        buffers_reached_by_argument(arg, source, &mut names);
    }
    for name in names {
        if let Some(info) = state.get_mut(&name) {
            info.elements_written = None;
            info.elements_escaped = true;
        }
    }
}

/// The variables whose buffer the argument `arg` may point into, per
/// [`forget_elements_reached_by_arguments`]: both operands of a `+`, since
/// either may be the pointer, and the left of a `-`, wherever the value
/// holds one: in an initializer list or a compound literal, in either arm
/// of `?:`, or as the value of a comma or an assignment. A name that is not
/// a buffer has no element set to forget.
fn buffers_reached_by_argument(arg: Node, source: &str, names: &mut Vec<String>) {
    let node = strip_arg_casts(&arg);
    match node.kind() {
        "identifier" => {
            if let Ok(name) = node.utf8_text(source.as_bytes()) {
                names.push(name.to_string());
            }
        }
        "binary_expression" => {
            let Some(operator) = node.child_by_field_name("operator") else {
                return;
            };
            let operands: &[&str] = match operator.kind() {
                "+" => &["left", "right"],
                "-" => &["left"],
                _ => &[],
            };
            for field in operands {
                if let Some(operand) = node.child_by_field_name(field) {
                    buffers_reached_by_argument(operand, source, names);
                }
            }
        }
        // A value that holds the pointer among others: an initializer list
        // (`{ d + 1, 7 }`, `{ .buf = d }`) or a compound literal of one, an
        // arm of `?:`, or the last operand of a comma or an assignment.
        "initializer_list" => {
            for element in node.named_children(&mut node.walk()) {
                buffers_reached_by_argument(element, source, names);
            }
        }
        "initializer_pair" | "compound_literal_expression" => {
            if let Some(value) = node.child_by_field_name("value") {
                buffers_reached_by_argument(value, source, names);
            }
        }
        "conditional_expression" => {
            for field in ["consequence", "alternative"] {
                if let Some(arm) = node.child_by_field_name(field) {
                    buffers_reached_by_argument(arm, source, names);
                }
            }
        }
        "comma_expression" | "assignment_expression" => {
            if let Some(value) = node.child_by_field_name("right") {
                buffers_reached_by_argument(value, source, names);
            }
        }
        "pointer_expression" => {
            let is_address = node
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "&");
            let inner = node
                .child_by_field_name("argument")
                .map(|inner| strip_arg_casts(&inner))
                .filter(|inner| inner.kind() == "subscript_expression");
            if let (true, Some(inner)) = (is_address, inner) {
                if let Some(base) = inner.child_by_field_name("argument") {
                    buffers_reached_by_argument(base, source, names);
                }
            }
        }
        _ => {}
    }
}

/// Misparsed asm output operand: `"=r"(var)` or `"+r"(var)`. tree-sitter-c
/// sees the constraint string as the callee function. Mark the identifier
/// argument as initialized — it is written by the asm.
fn try_process_misparsed_asm_output_operand(
    func: &Node,
    func_name: &str,
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
) -> bool {
    if func.kind() != "string_literal" || !func_name.contains('=') {
        return false;
    }
    if let Some(args) = node.child_by_field_name("arguments") {
        for arg in args.child_nodes() {
            if arg.kind() != "identifier" {
                continue;
            }
            let name = arg.utf8_text(source.as_bytes()).unwrap_or("");
            if name.is_empty() {
                continue;
            }
            if let Some(info) = state.get_mut(name) {
                info.initialize();
                info.allocation_count = None;
            }
        }
    }
    true
}

/// `va_start`/`va_copy` initializes its first argument (the va_list variable).
fn try_process_va_start(
    func_name: &str,
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
) -> bool {
    if func_name != "va_start" && func_name != "va_copy" {
        return false;
    }
    if let Some(args) = node.child_by_field_name("arguments") {
        for arg in args.child_nodes() {
            if arg.kind() == "identifier" {
                let var_name = arg.utf8_text(source.as_bytes()).unwrap_or("").to_string();
                if let Some(info) = state.get_mut(&var_name) {
                    info.initialize();
                }
                break; // Only first arg
            }
        }
    }
    true
}

/// Iterator/find/output macros (utlist/uthash/BSD-queue): the macro writes
/// its iterator/temp/out positional args. Mark each as initialized. See
/// `macro_semantics` (Phase 1 of docs/design/macro-expansion.md) — this
/// replaces the old first-arg-only FOR_EACH_MACROS heuristic, which was wrong
/// for utlist/uthash where the head is the input at arg 0.
fn try_process_registered_macro(
    func_name: &str,
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
) -> bool {
    if !crate::analyze::macro_semantics::is_registered(func_name) {
        return false;
    }
    for (var_name, _role) in crate::analyze::macro_semantics::output_var_args(node, source) {
        if let Some(info) = state.get_mut(&var_name) {
            info.initialize();
        }
    }
    true
}

/// Function-like macros whose body assigns one of their parameters (e.g.
/// curl's `CF_DATA_SAVE(save, cf, data)` → `(save) = …`). The expander
/// (`macro_expand::macro_output_param_indices`) precomputes which positional
/// args are *written*; mark each bare-identifier output arg as initialized so
/// downstream reads of it are not "used uninitialized" FPs. Phase 2c-ii of
/// docs/design/macro-expansion.md.
fn try_process_macro_output_params(
    func_name: &str,
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    config: &InitAnalysisConfig,
) -> bool {
    let Some(out_indices) = config.macro_output_params.get(func_name) else {
        return false;
    };
    // Nothing to credit, so claiming the call was handled would suppress every
    // path below -- including the stdlib table. The same short-circuit
    // `try_process_known_initializing_function` carried.
    if out_indices.is_empty() {
        return false;
    }
    let args = crate::analyze::macro_semantics::positional_args(node);
    for &idx in out_indices {
        if let Some(arg) = args.get(idx) {
            // `extract_var_from_arg` rather than a bare-identifier test: it
            // unwraps the cast curl's `Curl_rand(data, (unsigned char *)rnd,
            // rnd_size)` needs AND roots `&st`, `&s.f`, `&a[i]`.
            //
            // Crediting only a bare identifier here was harmless only while
            // this map stayed empty for such macros. pure-ftpd's
            // `#define stat(A, B) fakestat(A, B)` is a forwarding macro whose
            // target gained an output parameter once library-call writes
            // became visible, which populated the map, armed the
            // `true` below, and dropped the credit `stat` -> arg 1 had always
            // got from the stdlib table -- reporting `st` uninitialised at
            // five pure-ftpd sites (a follow-up fix).
            let name = extract_var_from_arg(arg, source);
            if !name.is_empty() {
                if let Some(info) = state.get_mut(&name) {
                    info.initialize();
                    info.allocation_count = None;
                }
            }
        }
    }
    true
}

/// Cross-file functions whose write through an output parameter is only
/// conditional (`InitAnalysisConfig::cross_file_conditional_output_params`):
/// raise an `&var` argument from Uninitialized to MaybeUninitialized.
///
/// Not `Initialized`, because the callee may return without writing, and not
/// left Uninitialized either, because on the paths where it does write the
/// variable genuinely holds a value — MaybeUninitialized is the state the
/// lattice already has for "written on some paths", and it is what makes the
/// read report say "may be used uninitialized" rather than overclaiming.
///
/// Only ever raises: a variable already Initialized before the call (`x = 0;
/// f(&x);`) stays that way, since a callee that may write it cannot make it
/// less initialized. Restricted to the `&var` shape on purpose — a bare
/// pointer argument names the pointer, not the pointee, so demoting its state
/// would be a claim about the wrong variable.
fn try_process_cross_file_conditional_output_params(
    func_name: &str,
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    config: &InitAnalysisConfig,
) -> bool {
    let Some(cond_indices) = config.cross_file_conditional_output_params.get(func_name) else {
        return false;
    };
    let Some(args) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut arg_idx = 0;
    let mut matched = false;
    for arg in args.child_nodes() {
        if matches!(arg.kind(), "," | "(" | ")") {
            continue;
        }
        let this_idx = arg_idx;
        arg_idx += 1;
        if !cond_indices.contains(&this_idx) {
            continue;
        }
        let arg = strip_arg_casts(&arg);
        if arg.kind() != "pointer_expression"
            || !arg
                .utf8_text(source.as_bytes())
                .unwrap_or("")
                .starts_with('&')
        {
            continue;
        }
        let var_name = extract_var_from_arg(&arg, source);
        if var_name.is_empty() {
            continue;
        }
        if let Some(info) = state.get_mut(&var_name) {
            if matches!(info.state, InitState::Uninitialized) {
                info.state = InitState::MaybeUninitialized;
                info.unterminated = None;
                matched = true;
            }
        }
    }
    matched
}

/// Cross-file (in-repo) functions known from prescan `FunctionSummary::modifies_params`
/// to write through a pointer param: mark `&var`/bare-pointer output args as initialized.
/// Mirrors `try_process_known_initializing_function` but sourced from actual function
/// bodies rather than a curated stdlib name table.
fn try_process_cross_file_output_params(
    func_name: &str,
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    config: &InitAnalysisConfig,
) -> bool {
    let Some(output_indices) = config.cross_file_output_params.get(func_name) else {
        return false;
    };
    let Some(args) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut arg_idx = 0;
    let mut matched = false;
    for arg in args.child_nodes() {
        if matches!(arg.kind(), "," | "(" | ")") {
            continue;
        }
        if output_indices.contains(&arg_idx) {
            let var_name = extract_var_from_arg(&arg, source);
            if !var_name.is_empty() {
                if let Some(info) = state.get_mut(&var_name) {
                    info.initialize();
                    info.allocation_count = None;
                    matched = true;
                }
            }
        }
        arg_idx += 1;
    }
    matched
}

/// Is the return value of `call_node` (a `call_expression`) consumed by
/// its immediate context? Used to decide whether the scanf family's
/// variadic outputs may be credited as initialized -- an unchecked
/// partial-match sscanf leaves some outputs untouched.
///
/// Consumed: comparison, assignment RHS, `if`/`while`/`for` condition,
/// return statement, function-call argument, initializer of a
/// declaration, etc. -- anything that is not a bare
/// `expression_statement` wrapping the call.
///
/// The `(void)sscanf(...)` cast-to-void discard is uncommon and
/// deliberately treated as consumed (the cast node is between the call
/// and the expression_statement, so this check reads it as consumed).
/// If it becomes an FP class, a specific `cast_expression`-to-`void`
/// check can join here.
fn call_return_is_consumed(call_node: &Node) -> bool {
    call_node.parent().map(|p| p.kind()) != Some("expression_statement")
}

/// Known initializing functions (exact or suffix match): mark output args as initialized.
fn try_process_known_initializing_function(
    func_name: &str,
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
) -> bool {
    let Some(base_name) = match_initializing_function(func_name) else {
        return false;
    };
    let output_indices = get_output_arg_indices(base_name);
    let mut variadic_from = variadic_output_from_index(base_name);

    // scanf-family credit is CONDITIONAL on the call's return value being
    // consumed. `scanf` returns the count of successfully matched fields --
    // an unchecked partial match (e.g. `sscanf(s, "%d.%d.%d.%d", &a[0..3])`
    // when `s` only parses 2 fields) leaves some outputs uninitialized. The
    // previous blanket credit missed exactly that bug at hostap
    // wpa_supplicant/eapol_test.c:1042. Withhold the credit but
    // still short-circuit the caller: falling through would re-credit each
    // `&arg` via `process_unknown_function_call`'s permissive fallback --
    // the very hazard that an earlier fix's note above already warns about.
    let is_scanf_family = variadic_from.is_some();
    if is_scanf_family && !call_return_is_consumed(node) {
        variadic_from = None;
        if output_indices.is_empty() {
            return true;
        }
    }

    // Nothing to credit. Claiming the call was handled anyway suppresses the
    // caller's fallback -- `process_unknown_function_call` credits `&var` for
    // any name this table does not know -- so being listed here with no output
    // index was strictly worse than not being listed.
    // Same "must be additive, not a short-circuit" rule as
    // `try_process_cross_file_output_params`. The mbrlen/regexec group that
    // reaches this line is still denied credit, by
    // `is_non_initializing_function`, which is where that decision belongs.
    if output_indices.is_empty() && variadic_from.is_none() {
        return false;
    }
    if let Some(args) = node.child_by_field_name("arguments") {
        let mut arg_idx = 0;
        for arg in args.child_nodes() {
            if matches!(arg.kind(), "," | "(" | ")") {
                continue;
            }
            let is_output = output_indices.contains(&arg_idx)
                || variadic_from.is_some_and(|first| arg_idx >= first);
            if is_output {
                let var_name = extract_var_from_arg(&arg, source);
                if !var_name.is_empty() {
                    if let Some(info) = state.get_mut(&var_name) {
                        // memset on a malloc'd pointer → MallocInitialized
                        if base_name == "memset"
                            && matches!(
                                info.state,
                                InitState::MallocUninitialized | InitState::MallocInitialized
                            )
                        {
                            info.state = InitState::MallocInitialized;
                            info.elements_written = None;
                        } else {
                            info.initialize();
                        }
                    }
                }
            }
            arg_idx += 1;
        }
    }
    true
}

/// Unknown function: assume `&var` initializes (conservative — most
/// functions that take pointer params write to them), UNLESS the specific
/// parameter is known to be only conditionally initialized or read-only
/// dereferenced. Also handles arrays passed by name.
fn process_unknown_function_call(
    func_name: &str,
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    config: &InitAnalysisConfig,
) {
    let cond_param_indices = config.conditionally_init_fns.get(func_name);
    let read_only_indices = config.read_only_deref_fns.get(func_name);
    // Same suppression, sourced from the prescan summary rather than from the
    // file-local scan: `conditionally_init_fns` only ever holds callees
    // defined in the file being analysed (a real-world bug).
    let cross_file_cond_indices = config.cross_file_conditional_output_params.get(func_name);

    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    let mut arg_idx: usize = 0;
    for arg in args.child_nodes() {
        if matches!(arg.kind(), "," | "(" | ")") {
            continue;
        }
        let skip_this_arg = cond_param_indices.is_some_and(|indices| indices.contains(&arg_idx))
            || read_only_indices.is_some_and(|indices| indices.contains(&arg_idx));
        // Scoped to the `&var` branch below, not to the array-by-name one.
        // A conditional write through an array parameter is the normal case
        // -- `mqtt_encode_len(buf, len)` fills `buf[0..i]` and returns `i`,
        // and every caller reads only what it was told was written -- so the
        // whole-array granularity of this model turns "may not have written
        // all of it" into a report about code that is fine. The scalar
        // output parameter is where the distinction is real (a real-world
        // bug).
        let skip_addr_of_arg = skip_this_arg
            || cross_file_cond_indices.is_some_and(|indices| indices.contains(&arg_idx));
        // A cast or a redundant parenthesis around the argument changes
        // nothing about what the callee does with it, but the two shape tests
        // below are on the argument node itself -- so curl's and hostap's
        // `f((unsigned char *)&s.arr[0], n)` was never even offered to
        // `extract_var_from_arg`, which unwraps casts perfectly well once it
        // is reached.
        let arg = strip_arg_casts(&arg);
        // &var pattern — assume function writes to it (unless this param is conditionally-init)
        if !skip_addr_of_arg && arg.kind() == "pointer_expression" {
            let arg_text = arg.utf8_text(source.as_bytes()).unwrap_or("");
            if arg_text.starts_with('&') {
                let var_name = extract_var_from_arg(&arg, source);
                if !var_name.is_empty() {
                    if let Some(info) = state.get_mut(&var_name) {
                        info.initialize();
                    }
                }
            }
        }
        // Array passed by name — assume function writes to it
        if !skip_this_arg && arg.kind() == "identifier" {
            let var_name = arg.utf8_text(source.as_bytes()).unwrap_or("").to_string();
            if let Some(info) = state.get_mut(&var_name) {
                if info.is_array {
                    info.initialize();
                } else if info.state == InitState::MallocUninitialized
                    || info.elements_written.is_some()
                {
                    // A pointer passed by name is the same argument an array
                    // name decays to, so the callee may fill what it points
                    // at in exactly the same way. valkey-cli.c reads a byte
                    // at a time with `p = buf; readConn(c, p, 1); ... *p`,
                    // and `*p` was reported as uninitialized memory because
                    // only the array spelling `readConn(c, buf, 1)` counted
                    // as a write. The pointer itself was already set; only
                    // its pointee's state changes.
                    info.state = InitState::MallocInitialized;
                    info.elements_written = None;
                }
            }
        }
        arg_idx += 1;
    }
}

// ---------------------------------------------------------------------------
// Edge refinement: correlate a caller's checked-return guard with a
// cross-file conditional writer's proven return correlation.
// ---------------------------------------------------------------------------

/// Names of branch-hint wrappers that evaluate to their first argument's
/// truthiness unchanged -- the `likely(x)`/`unlikely(x)`-family macros and
/// GCC's `__builtin_expect`, which aurora-lint has no preprocessor to expand
/// (EXP10-C already treats `__builtin_expect` as evaluate-only for the same
/// reason). Matched by NAME, the same convention every project spelling
/// this idiom shares -- the Linux kernel's `likely`/`unlikely`, and lua's
/// `l_likely`/`l_unlikely`/`luai_likely`/`luai_unlikely` chain, which is
/// exactly what stands between `if (l_unlikely(!lua_getstack(...)))` and a
/// bare `!CALL(...)` guard `parse_call_return_guard` would otherwise miss.
fn is_transparent_branch_hint(name: &str) -> bool {
    matches!(
        name,
        "__builtin_expect"
            | "__builtin_expect_with_probability"
            | "likely"
            | "unlikely"
            | "LIKELY"
            | "UNLIKELY"
            | "l_likely"
            | "l_unlikely"
            | "luai_likely"
            | "luai_unlikely"
    )
}

/// Unwrap `parenthesized_expression` nodes and transparent branch-hint macro
/// calls to reach the expression whose truthiness they pass through
/// unchanged.
fn unwrap_condition_wrappers<'a>(node: &Node<'a>, source: &str) -> Node<'a> {
    let mut n = *node;
    loop {
        if n.kind() == "parenthesized_expression" {
            if let Some(inner) = n.named_child(0) {
                n = inner;
                continue;
            }
            break;
        }
        if n.kind() == "call_expression" {
            let Some(func) = n.child_by_field_name("function") else {
                break;
            };
            let name = func.utf8_text(source.as_bytes()).unwrap_or("");
            if is_transparent_branch_hint(name) {
                if let Some(first) = n
                    .child_by_field_name("arguments")
                    .and_then(|args| args.named_child(0))
                {
                    n = first;
                    continue;
                }
            }
        }
        break;
    }
    n
}

/// If `cond` is a guard on a call's return value -- `!CALL(...)`,
/// `CALL(...) == 0`, `CALL(...) != 0`, or a bare `CALL(...)` -- returns the
/// call expression and whether the condition evaluating to TRUE means the
/// call returned non-zero (truthy).
fn parse_call_return_guard<'a>(cond: &Node<'a>, source: &str) -> Option<(Node<'a>, bool)> {
    let cond = unwrap_condition_wrappers(cond, source);
    match cond.kind() {
        "call_expression" => Some((cond, true)),
        "unary_expression" => {
            let op = cond.child_by_field_name("operator")?;
            if op.utf8_text(source.as_bytes()).unwrap_or("") != "!" {
                return None;
            }
            let arg = unwrap_condition_wrappers(&cond.child_by_field_name("argument")?, source);
            if arg.kind() != "call_expression" {
                return None;
            }
            Some((arg, false))
        }
        "binary_expression" => {
            let op = cond.child_by_field_name("operator")?;
            let op_text = op.utf8_text(source.as_bytes()).unwrap_or("");
            if op_text != "==" && op_text != "!=" {
                return None;
            }
            let left = unwrap_condition_wrappers(&cond.child_by_field_name("left")?, source);
            let right = unwrap_condition_wrappers(&cond.child_by_field_name("right")?, source);
            let (call, other) = if left.kind() == "call_expression" {
                (left, right)
            } else if right.kind() == "call_expression" {
                (right, left)
            } else {
                return None;
            };
            if other.kind() != "number_literal"
                || other.utf8_text(source.as_bytes()).unwrap_or("") != "0"
            {
                return None;
            }
            // `== 0`: TRUE means the call returned falsy (zero).
            // `!= 0`: TRUE means the call returned truthy (non-zero).
            Some((call, op_text == "!="))
        }
        _ => None,
    }
}

/// On a `TrueBranch`/`FalseBranch` edge whose predecessor's condition is a
/// call-return guard (`parse_call_return_guard`) on a cross-file
/// conditional writer with a PROVEN return correlation
/// (`InitAnalysisConfig::cross_file_conditional_output_return_correlation`),
/// promote the matching `&var` argument from `Uninitialized`/
/// `MaybeUninitialized` to `Initialized` on the specific edge where the
/// correlation proves the write happened -- e.g. the fallthrough of
/// `if (!lua_getstack(L, level, &ar)) return;` proves `ar` was written,
/// because `lua_getstack` only returns non-zero on the path that wrote it.
///
/// Every other edge, or a condition this narrow parser does not recognize,
/// returns `pred_exit` unchanged -- this only ever ADDS certainty on top of
/// what `try_process_cross_file_conditional_output_params` already put
/// there, never removes it.
#[allow(clippy::too_many_arguments)]
fn apply_init_edge_refinement(
    pred_exit: &InitStateMap,
    pred_id: BlockId,
    edge_kind: &CfgEdge,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    config: &InitAnalysisConfig,
) -> InitStateMap {
    let is_true = matches!(edge_kind, CfgEdge::TrueBranch);
    let is_false = matches!(edge_kind, CfgEdge::FalseBranch);
    if !is_true && !is_false {
        return pred_exit.clone();
    }
    if config
        .cross_file_conditional_output_return_correlation
        .is_empty()
    {
        return pred_exit.clone();
    }
    let Some(pred_block) = cfg.get_block(pred_id) else {
        return pred_exit.clone();
    };
    let Some((cond_start, cond_end)) = pred_block.condition_range else {
        return pred_exit.clone();
    };
    let Some(cond_node) = find_node_at_range(body, cond_start, cond_end) else {
        return pred_exit.clone();
    };
    let Some((call, true_means_truthy)) = parse_call_return_guard(&cond_node, source) else {
        return pred_exit.clone();
    };
    let edge_is_truthy = if is_true {
        true_means_truthy
    } else {
        !true_means_truthy
    };
    let Some(func_node) = call.child_by_field_name("function") else {
        return pred_exit.clone();
    };
    if func_node.kind() != "identifier" {
        return pred_exit.clone();
    }
    let func_name = func_node.utf8_text(source.as_bytes()).unwrap_or("");
    let Some(correlations) = config
        .cross_file_conditional_output_return_correlation
        .get(func_name)
    else {
        return pred_exit.clone();
    };
    let Some(args) = call.child_by_field_name("arguments") else {
        return pred_exit.clone();
    };

    let mut state = pred_exit.clone();
    let mut arg_idx: usize = 0;
    for arg in args.child_nodes() {
        if matches!(arg.kind(), "," | "(" | ")") {
            continue;
        }
        let this_idx = arg_idx;
        arg_idx += 1;
        let Some(corr) = correlations.get(&this_idx) else {
            continue;
        };
        let write_happened = match corr {
            ReturnCorrelation::WriteOnTruthy => edge_is_truthy,
            ReturnCorrelation::WriteOnFalsy => !edge_is_truthy,
        };
        if !write_happened {
            continue;
        }
        let stripped = strip_arg_casts(&arg);
        let arg_text = stripped.utf8_text(source.as_bytes()).unwrap_or("");
        if stripped.kind() != "pointer_expression" || !arg_text.starts_with('&') {
            continue;
        }
        let var_name = extract_var_from_arg(&stripped, source);
        if var_name.is_empty() {
            continue;
        }
        if let Some(info) = state.get_mut(&var_name) {
            if matches!(
                info.state,
                InitState::Uninitialized | InitState::MaybeUninitialized
            ) {
                info.initialize();
            }
        }
    }
    state
}

// ---------------------------------------------------------------------------
// Worklist algorithm
// ---------------------------------------------------------------------------

/// Run init-state forward dataflow analysis on a function.
#[allow(dead_code)]
pub fn analyze_init_states(
    cfg: &FunctionCfg,
    func_node: &Node,
    source: &str,
) -> InitAnalysisResult {
    analyze_init_states_with_statics(
        cfg,
        func_node,
        source,
        &InitStateMap::new(),
        &InitAnalysisConfig::default(),
    )
}

/// Like `analyze_init_states` but seeds with file-scope static variable states.
pub fn analyze_init_states_with_statics(
    cfg: &FunctionCfg,
    func_node: &Node,
    source: &str,
    static_vars: &InitStateMap,
    config: &InitAnalysisConfig,
) -> InitAnalysisResult {
    analyze_init_states_in(
        cfg,
        func_node,
        source,
        static_vars,
        config,
        &crate::utility::cert_c::ast_utils::ScopeDeclarations::default(),
    )
}

/// [`analyze_init_states_with_statics`] resolving names through
/// `declarations`, held by a caller for the whole file.
pub fn analyze_init_states_in<'t>(
    cfg: &FunctionCfg,
    func_node: &Node<'t>,
    source: &str,
    static_vars: &InitStateMap,
    config: &InitAnalysisConfig,
    declarations: &crate::utility::cert_c::ast_utils::ScopeDeclarations<'t>,
) -> InitAnalysisResult {
    let body = match func_node.child_by_field_name("body") {
        Some(b) => b,
        None => {
            return InitAnalysisResult {
                block_entry_states: HashMap::new(),
                block_exit_states: HashMap::new(),
                tracked_vars: HashSet::new(),
            };
        }
    };

    let mut tracked_vars = HashSet::new();

    // Initialize entry state: parameters → Initialized, statics → from pre-scan
    let mut initial_state = InitStateMap::new();

    // Seed with static variable states
    for (name, info) in static_vars {
        initial_state.insert(name.clone(), info.clone());
        tracked_vars.insert(name.clone());
    }

    // Function parameters are always initialized (caller provides them)
    collect_param_init_state(func_node, source, &mut initial_state, &mut tracked_vars);

    let mut entry_states: HashMap<BlockId, InitStateMap> = HashMap::new();
    let mut exit_states: HashMap<BlockId, InitStateMap> = HashMap::new();

    // Initialize all blocks
    for block in &cfg.blocks {
        entry_states.insert(block.id, InitStateMap::new());
        exit_states.insert(block.id, InitStateMap::new());
    }

    // Entry block gets initial state
    entry_states.insert(cfg.entry, initial_state.clone());
    // One lookup for the body, shared by every block's transfer.
    let statements = StatementLookup::new(&body);
    let entry_exit = apply_transfer(
        &cfg.blocks[cfg.entry],
        &initial_state,
        &statements,
        source,
        &mut tracked_vars,
        config,
    );
    exit_states.insert(cfg.entry, entry_exit);

    // Worklist
    // Track which blocks have been visited (have computed exit states)
    let mut visited: HashSet<BlockId> = HashSet::new();
    visited.insert(cfg.entry);

    let mut worklist: VecDeque<BlockId> = VecDeque::new();
    for (succ, _) in cfg.successors(cfg.entry) {
        worklist.push_back(succ);
    }

    // Loop heads: the target of a back edge, or of a backward `goto` (a
    // label at or before the jump), the same widening points the value-range
    // analysis uses. Only these: the CFG's synthetic blocks (exit, empty
    // joins) have no source position, and accumulating at an ordinary join
    // would lock in a state computed before all of its predecessors were. Their entry states accumulate: each
    // visit joins the new entry into the old instead of replacing it. The
    // transfer and the goto-aware join are not monotone (whether a variable
    // is present in a predecessor's state changes as other blocks do, and a
    // name declared twice in sibling scopes swaps its type flags), and
    // without this a loop could alternate between two states forever --
    // sqlite's json.c and fts5_index.c and valkey's valkey-cli.c did, until
    // the iteration cap. The state lattice and the flags are finite and the
    // join only moves up, so accumulating at every loop head terminates;
    // where the transfer was monotone it changes nothing.
    let loop_heads: HashSet<BlockId> = cfg
        .edges
        .iter()
        .filter(|(from, to, e)| match e {
            CfgEdge::BackEdge => true,
            CfgEdge::Goto => cfg.blocks[*to].byte_range.0 <= cfg.blocks[*from].byte_range.0,
            _ => false,
        })
        .map(|(_, to, _)| *to)
        .collect();

    let mut iterations = 0;
    let max_iterations = 500 * cfg.blocks.len().max(1);
    // Each branch block's condition, folded once: it reads only the block,
    // the body and the constants, none of which a pass of the worklist
    // changes, and the worklist asks again at every visit of a successor.
    let mut conditions: HashMap<BlockId, Option<bool>> = HashMap::new();

    while let Some(block_id) = worklist.pop_front() {
        iterations += 1;
        crate::analyze::containment::checkpoint();
        if iterations > max_iterations {
            #[cfg(test)]
            tests::CAPPED.with(|c| c.set(true));
            // The loop heads accumulate, so the worklist converges and only a
            // runaway reaches the cap. The states so far may be unsound, so
            // it is reported like a crash (ADR-0017), not kept as a warning.
            crate::analyze::containment::cap_reached("the initialization-state worklist");
            break;
        }

        // Join predecessor exit states
        let preds = cfg.predecessors(block_id);
        let mut new_entry = InitStateMap::new();
        let mut first = true;

        for (pred_id, edge_kind) in &preds {
            if !visited.contains(pred_id) {
                continue;
            }

            // Dead-branch elimination: if a predecessor block has a condition
            // that evaluates to a known constant, skip the impossible edge.
            if matches!(edge_kind, CfgEdge::TrueBranch | CfgEdge::FalseBranch) {
                let pred_block = &cfg.blocks[*pred_id];
                let folded = *conditions.entry(*pred_id).or_insert_with(|| {
                    try_evaluate_block_condition(
                        pred_block,
                        &body,
                        source,
                        &config.file_scope_constants,
                        declarations,
                    )
                });
                if let Some(cond_val) = folded {
                    let on_true_edge = matches!(edge_kind, CfgEdge::TrueBranch);
                    if cond_val != on_true_edge {
                        continue; // dead edge — skip
                    }
                }
            }

            let pred_exit = exit_states.get(pred_id).cloned().unwrap_or_default();
            let pred_exit = apply_init_edge_refinement(
                &pred_exit, *pred_id, edge_kind, cfg, &body, source, config,
            );

            if first {
                new_entry = pred_exit;
                first = false;
            } else if matches!(edge_kind, CfgEdge::Goto) {
                // Goto edge: variables in new_entry but not pred_exit
                // were declared between goto and label (skipped).
                new_entry = join_with_goto(&new_entry, &pred_exit);
            } else {
                new_entry = join_states(&new_entry, &pred_exit);
            }
        }

        if first {
            // No predecessors (unreachable block) — skip
            continue;
        }

        if loop_heads.contains(&block_id) {
            if let Some(old_entry) = entry_states.get(&block_id) {
                new_entry = accumulate(old_entry, &new_entry);
            }
        }

        // Compute exit state
        let block = &cfg.blocks[block_id];
        let new_exit = apply_transfer(
            block,
            &new_entry,
            &statements,
            source,
            &mut tracked_vars,
            config,
        );

        // Check convergence
        let old_exit = exit_states.get(&block_id);
        let changed = match old_exit {
            None => true,
            Some(old) => *old != new_exit,
        };

        visited.insert(block_id);

        if changed {
            entry_states.insert(block_id, new_entry);
            exit_states.insert(block_id, new_exit);

            for (succ, _) in cfg.successors(block_id) {
                if !worklist.contains(&succ) {
                    worklist.push_back(succ);
                }
            }
        } else {
            entry_states.insert(block_id, new_entry);
        }
    }

    InitAnalysisResult {
        block_entry_states: entry_states,
        block_exit_states: exit_states,
        tracked_vars,
    }
}

// ---------------------------------------------------------------------------
// Point queries
// ---------------------------------------------------------------------------

/// Check if a variable is uninitialized at a given byte offset.
/// Returns Some(info) if unsafe, None if safe or unknown.
#[allow(dead_code)]
pub fn get_var_info_at(
    result: &InitAnalysisResult,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    var_name: &str,
    byte_offset: usize,
) -> Option<VarInfo> {
    get_var_info_at_with_config(
        result,
        cfg,
        body,
        source,
        var_name,
        byte_offset,
        &InitAnalysisConfig::default(),
    )
}

/// Like `get_var_info_at` but with explicit analysis config.
pub fn get_var_info_at_with_config(
    result: &InitAnalysisResult,
    cfg: &FunctionCfg,
    body: &Node,
    source: &str,
    var_name: &str,
    byte_offset: usize,
    config: &InitAnalysisConfig,
) -> Option<VarInfo> {
    get_var_info_at_in(
        result,
        cfg,
        &StatementLookup::new(body),
        source,
        var_name,
        byte_offset,
        config,
    )
}

/// [`get_var_info_at_with_config`] finding statements through `statements`,
/// a [`StatementLookup`] over the body, which a caller asking at every read
/// of one function builds once: a new one per read collects the body's
/// statements again, so the reads of a long function cost the square of
/// its length.
pub fn get_var_info_at_in(
    result: &InitAnalysisResult,
    cfg: &FunctionCfg,
    statements: &StatementLookup,
    source: &str,
    var_name: &str,
    byte_offset: usize,
    config: &InitAnalysisConfig,
) -> Option<VarInfo> {
    let block = find_block_containing(cfg, byte_offset)?;

    let entry = result.block_entry_states.get(&block.id)?;

    let mut state = entry.clone();
    let mut tracked = result.tracked_vars.clone();

    for &(start, end) in &block.statements {
        if start >= byte_offset {
            break;
        }
        // Each read replays its block from the top, so a block of n
        // statements costs n^2 over its reads: a step each, so the rule's
        // budget can stop a long one (ADR-0017).
        super::containment::checkpoint();
        if end <= byte_offset {
            if let Some(stmt_node) = statements.find(start, end) {
                process_statement(&stmt_node, source, &mut state, &mut tracked, config);
            }
        } else {
            // Statement contains byte_offset. For switch statements, replay
            // same-case sub-statements that precede the target. For
            // if/while/for, replay earlier clauses of a still-in-progress
            // short-circuited condition (see an earlier fix).
            if let Some(stmt_node) = statements.find(start, end) {
                if stmt_node.kind() == "switch_statement" {
                    replay_within_switch_case(
                        &stmt_node,
                        source,
                        &mut state,
                        &mut tracked,
                        config,
                        byte_offset,
                    );
                } else if let Some(chain) =
                    find_short_circuit_chain(&stmt_node, source, byte_offset)
                {
                    // `add_statement` records if/while/for conditions by their
                    // own byte range (not the enclosing statement's), so for
                    // those the node found here IS the condition expression
                    // itself. But a `&&`/`||` chain guarding a read of its own
                    // left operand's output param can also appear anywhere
                    // inside a return/declaration/assignment statement (e.g.
                    // `return f(&x) && use(x);`), not just as an if/while/for
                    // condition — search the whole statement for the chain
                    // rather than requiring it to BE the statement.
                    replay_short_circuit_operands(
                        &chain,
                        source,
                        &mut state,
                        &mut tracked,
                        config,
                        byte_offset,
                    );
                }
                // `return (s.b = 2, s.b);`: a member write the statement
                // finishes before the read is made.
                apply_nested_member_writes(
                    &stmt_node,
                    source,
                    &mut state,
                    Some(byte_offset),
                    config,
                );
            }
        }
    }

    state.get(var_name).cloned()
}

/// Find the basic block whose byte range contains the given offset.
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

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Collect function parameter initialization states.
fn collect_param_init_state(
    func_node: &Node,
    source: &str,
    state: &mut InitStateMap,
    tracked_vars: &mut HashSet<String>,
) {
    let declarator = match func_node.child_by_field_name("declarator") {
        Some(d) => d,
        None => return,
    };

    // Find the function_declarator (may be nested inside pointer_declarator)
    let func_decl = find_function_declarator(&declarator);
    let func_decl = match func_decl {
        Some(d) => d,
        None => return,
    };

    // Find parameter_list
    for child in func_decl.child_nodes() {
        if child.kind() == "parameter_list" {
            for param in child.child_nodes() {
                if param.kind() == "parameter_declaration" {
                    let param_name = get_declarator_name(&param, source);
                    if !param_name.is_empty() {
                        let type_text = extract_type_text(&param, source);
                        let is_unsigned_char =
                            type_text.contains("unsigned char") || type_text.contains("uint8_t");
                        let is_array = param_has_array_declarator(&param);
                        let mut info = VarInfo::new(InitState::Initialized);
                        info.is_unsigned_char = is_unsigned_char;
                        info.is_array = is_array;
                        state.insert(param_name.clone(), info);
                        tracked_vars.insert(param_name);
                    }
                }
            }
        }
    }
}

fn find_function_declarator<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    if node.kind() == "function_declarator" {
        return Some(*node);
    }
    for child in node.child_nodes() {
        if let Some(found) = find_function_declarator(&child) {
            return Some(found);
        }
    }
    None
}

/// Extract the type text from a declaration node.
fn extract_type_text(node: &Node, source: &str) -> String {
    let mut parts = Vec::new();
    for child in node.child_nodes() {
        match child.kind() {
            "primitive_type"
            | "sized_type_specifier"
            | "type_identifier"
            | "storage_class_specifier"
            | "type_qualifier" => {
                if let Ok(t) = child.utf8_text(source.as_bytes()) {
                    parts.push(t.to_string());
                }
            }
            _ => {}
        }
    }
    parts.join(" ")
}

/// Get the variable name from a declarator node.
fn get_declarator_name(node: &Node, source: &str) -> String {
    // Direct identifier
    for child in node.child_nodes() {
        if child.kind() == "identifier" {
            return child.utf8_text(source.as_bytes()).unwrap_or("").to_string();
        }
    }
    // Recurse into nested declarators
    for child in node.child_nodes() {
        match child.kind() {
            "init_declarator"
            | "pointer_declarator"
            | "array_declarator"
            | "function_declarator" => {
                let name = get_declarator_name(&child, source);
                if !name.is_empty() {
                    return name;
                }
            }
            _ => {}
        }
    }
    String::new()
}

/// True if `node` (a pointer_declarator/array_declarator) wraps a
/// `function_declarator` anywhere down its `declarator` chain -- i.e. this
/// is a function prototype (`extern const char *NAME(Params);`), not a
/// variable declaration, even though its outermost shape (pointer/array
/// wrapping) matches the variable-declarator arms in `process_declaration`.
/// `get_declarator_name` recurses on node kind alone and finds a name
/// either way, which is exactly why a pointer-returning function prototype
/// declared inside a function body used to get tracked as an uninitialized
/// pointer variable (an earlier fix category 8 -- sqlite's tclsqlite.c:
/// `extern const char *TCLSH_INIT_PROC(Tcl_Interp*);` under `#if
/// defined(TCLSH_INIT_PROC)`, later called as `zScript =
/// TCLSH_INIT_PROC(interp);` and flagged as reading an uninitialized
/// "variable").
fn is_function_declarator_chain(node: &Node) -> bool {
    match node.kind() {
        "function_declarator" => true,
        "pointer_declarator" | "array_declarator" => node
            .child_by_field_name("declarator")
            .map(|d| is_function_declarator_chain(&d))
            .unwrap_or(false),
        _ => false,
    }
}

fn is_array_declarator(node: &Node) -> bool {
    if node.kind() == "array_declarator" {
        return true;
    }
    for child in node.child_nodes() {
        if is_array_declarator(&child) {
            return true;
        }
    }
    false
}

fn param_has_array_declarator(node: &Node) -> bool {
    for child in node.child_nodes() {
        if child.kind() == "array_declarator" {
            return true;
        }
        if param_has_array_declarator(&child) {
            return true;
        }
    }
    false
}

fn is_type_keyword(s: &str) -> bool {
    matches!(
        s,
        "int"
            | "char"
            | "short"
            | "long"
            | "float"
            | "double"
            | "void"
            | "unsigned"
            | "signed"
            | "const"
            | "volatile"
            | "static"
            | "extern"
            | "register"
            | "auto"
            | "struct"
            | "union"
            | "enum"
            | "typedef"
    )
}

fn get_text(_parent: &Node, child: &Node, source: &str) -> String {
    child.utf8_text(source.as_bytes()).unwrap_or("").to_string()
}

/// Extract variable name from function argument (handles &var, var).
fn extract_var_from_arg(arg: &Node, source: &str) -> String {
    let arg = &strip_arg_casts(arg);
    if arg.kind() == "pointer_expression" {
        let text = arg.utf8_text(source.as_bytes()).unwrap_or("");
        if text.starts_with('&') {
            if let Some(inner) = arg.child_by_field_name("argument") {
                if let Some(root) = addressed_object_root(&inner) {
                    return root.utf8_text(source.as_bytes()).unwrap_or("").to_string();
                }
            }
        }
    } else if arg.kind() == "identifier" {
        return arg.utf8_text(source.as_bytes()).unwrap_or("").to_string();
    }
    String::new()
}

/// `(T *)x`, `(x)`, `((T *)x)` -> `x`. Any number of casts and parentheses
/// around a call argument, discarded — they change nothing about what the
/// callee does with it.
///
/// Replaced a casts-only `unwrap_cast`: the two sat side by side while the
/// macro output-param path wanted the narrower answer, and that path now goes
/// through `extract_var_from_arg` like every other credit funnel.
pub fn strip_arg_casts<'a>(arg: &Node<'a>) -> Node<'a> {
    let mut n = *arg;
    loop {
        let inner = match n.kind() {
            "cast_expression" => n.child_by_field_name("value"),
            "parenthesized_expression" => n.child(1),
            _ => None,
        };
        match inner {
            Some(child) => n = child,
            None => return n,
        }
    }
}

/// The variable whose own storage the address in `&lvalue` points into, if
/// any. `&s.len` roots at `s`, `&a[i]` at `a`, `&(x)` at `x`, `&s.in.v` at
/// `s`; `&p->f` and `&(*p).f` root at nothing.
///
/// The exact complement of `function_summary::deref_write_root`, which
/// requires a dereference somewhere on the path BEFORE the root identifier
/// counts, because `p->f = v` writes storage the caller owns. Here a
/// dereference must NOT have been crossed, for the mirror-image reason: an
/// address inside `*p` is an address inside the pointee, so a callee writing
/// through it says nothing about whether `p` -- the name a state map is keyed
/// on -- was ever written. That asymmetry is the whole rule; the traversals
/// are otherwise the same shape.
///
/// `ObjectFrame::object_of_lvalue` (`analyze::argument_objects`) asks the
/// neighbouring question -- WHICH object an `&lvalue` names, as a path string,
/// so two arguments can be compared for distinctness -- and needs a frame to
/// answer it. This needs none: a state-map key is a root name, and only the
/// root is wanted.
pub fn addressed_object_root<'a>(lvalue: &Node<'a>) -> Option<Node<'a>> {
    match lvalue.kind() {
        "identifier" => Some(*lvalue),
        "parenthesized_expression" => addressed_object_root(&lvalue.child(1)?),
        "cast_expression" => addressed_object_root(&lvalue.child_by_field_name("value")?),
        // `&a[i]` is an address inside `a` -- one element of it, which the
        // model has no state to say separately. Crediting the whole array
        // matches what a bare `f(a)` already gets from
        // `process_unknown_function_call`, so the coarseness is the model's,
        // not this walk's.
        "subscript_expression" => addressed_object_root(&lvalue.child_by_field_name("argument")?),
        "field_expression" => {
            let arrow = lvalue
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "->");
            if arrow {
                return None;
            }
            addressed_object_root(&lvalue.child_by_field_name("argument")?)
        }
        _ => None,
    }
}

/// Extract the target variable from a dereference: *ptr → "ptr"
fn extract_deref_target(node: &Node, source: &str) -> String {
    if let Some(arg) = node.child_by_field_name("argument") {
        if arg.kind() == "identifier" {
            return arg.utf8_text(source.as_bytes()).unwrap_or("").to_string();
        }
    }
    String::new()
}

/// Extract the base variable from a subscript: arr[i] → "arr"
fn extract_subscript_base(node: &Node, source: &str) -> String {
    extract_nested_base(node, source)
}

/// Recursively extract the base identifier from nested field/subscript expressions.
/// Handles chains like `arr[0].field`, `s.arr[0]`, `ptr->arr[i].field`, etc.
/// Returns (base_name, has_subscript_in_chain).
fn extract_nested_base_ex(node: &Node, source: &str) -> (String, bool) {
    for child in node.child_nodes() {
        match child.kind() {
            "identifier" => {
                let name = child.utf8_text(source.as_bytes()).unwrap_or("").to_string();
                return (name, false);
            }
            "subscript_expression" => {
                let (name, _) = extract_nested_base_ex(&child, source);
                if !name.is_empty() {
                    return (name, true);
                }
            }
            "field_expression" | "parenthesized_expression" => {
                let result = extract_nested_base_ex(&child, source);
                if !result.0.is_empty() {
                    return result;
                }
            }
            _ => {}
        }
    }
    (String::new(), false)
}

fn extract_nested_base(node: &Node, source: &str) -> String {
    extract_nested_base_ex(node, source).0
}

/// Collect file-scope static variable init states.
pub fn collect_file_scope_statics(root: &Node, source: &str) -> InitStateMap {
    let mut state = InitStateMap::new();
    collect_file_scope_statics_recursive(root, source, &mut state);
    state
}

fn collect_file_scope_statics_recursive(node: &Node, source: &str, state: &mut InitStateMap) {
    for child in node.child_nodes() {
        match child.kind() {
            "declaration" => {
                let type_text = extract_type_text(&child, source);
                let is_static = type_text.contains("static")
                    || crate::utility::cert_c::ast_utils::declaration_is_thread_local(
                        &child, source,
                    );
                if is_static {
                    let mut tracked = HashSet::new();
                    process_declaration(
                        &child,
                        source,
                        state,
                        &mut tracked,
                        &InitAnalysisConfig::default(),
                    );
                }
            }
            "preproc_ifdef" | "preproc_if" | "preproc_else" | "preproc_elif" => {
                collect_file_scope_statics_recursive(&child, source, state);
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// File-scope constant collection (for dead-branch elimination)
// ---------------------------------------------------------------------------

/// Collect file-scope constants for init-state dead-branch elimination:
/// `const TYPE NAME = VALUE;`, and `static TYPE NAME = VALUE;` only when
/// nothing in the file writes it or takes its address
/// ([`const_eval::file_static_never_written`]: Juliet's `staticFalse`).
/// A mutable object is not a constant because it happens to be `static`,
/// and a non-`static` one can be written from another file.
///
/// Every preprocessor arm is read (`#elifdef` included) except one the file
/// proves dead, and a name whose definitions disagree across arms, or one of
/// which is not a compile-time value, is left out: it has no single value in
/// every configuration (ADR-0010 D4). A tentative `static int g;` with no
/// initialized definition compiled beside it counts as 0.
///
/// Keyed by name, so a use must first be checked to bind to the file-scope
/// object rather than a local of the same name: [`constants_visible_at`].
pub fn collect_file_scope_constants(root: &Node, source: &str) -> HashMap<String, i64> {
    // name -> Some((value, needs the never-written check)), None = no one value
    let mut seen: ConstantSeen = HashMap::new();
    collect_constants_recursive(
        root,
        source,
        &file_proven_dead_lines(source),
        &HashSet::new(),
        &mut seen,
    );
    let function_macros = const_eval::function_macro_names(source);
    seen.into_iter()
        .filter_map(|(name, entry)| {
            let (value, needs_check) = entry?;
            (!needs_check
                || const_eval::file_static_never_written_among(
                    root,
                    source,
                    &name,
                    &function_macros,
                ))
            .then_some((name, value))
        })
        .collect()
}

/// `constants` less every name that some identifier in `expr` binds to a
/// local or a parameter rather than to the file-scope object (ADR-0006: a
/// name is not a variable). A local `debug` shadowing a file-scope
/// `static const int debug = 0;` must not fold to 0.
pub fn constants_visible_at<'a>(
    expr: &Node,
    source: &'a str,
    constants: &'a dyn const_eval::ConstantLookup,
) -> VisibleConstants<'a> {
    constants_visible_at_in(
        expr,
        source,
        constants,
        &crate::utility::cert_c::ast_utils::ScopeDeclarations::default(),
    )
}

/// [`constants_visible_at`] resolving through `declarations`, which a caller
/// asking of many expressions in one file holds for the whole file: each
/// resolution then reads the file's scopes as that value has already
/// gathered them, where a fresh one walked every file-scope item again.
pub fn constants_visible_at_in<'t, 'a>(
    expr: &Node<'t>,
    source: &'a str,
    constants: &'a dyn const_eval::ConstantLookup,
    declarations: &crate::utility::cert_c::ast_utils::ScopeDeclarations<'t>,
) -> VisibleConstants<'a> {
    use crate::utility::cert_c::ast_utils::{tree_root, IdentifierBinding};
    let root = tree_root(expr);
    let shadowed: Vec<&str> =
        lang_parsing_substrate::query::find_descendants_of_kind(*expr, "identifier")
            .into_iter()
            .filter_map(|id| {
                let name = id.utf8_text(source.as_bytes()).ok()?;
                (constants.get(name).is_some()
                    && matches!(
                        declarations.resolve_identifier_binding_in(&root, &id, name, source),
                        Some(IdentifierBinding::Local(_)) | Some(IdentifierBinding::Parameter(_))
                    ))
                .then_some(name)
            })
            .collect();
    VisibleConstants {
        constants,
        shadowed,
    }
}

/// [`constants_visible_at`]'s answer: the constants less the shadowed
/// names, read through rather than copied.
pub struct VisibleConstants<'a> {
    constants: &'a dyn const_eval::ConstantLookup,
    shadowed: Vec<&'a str>,
}

impl const_eval::ConstantLookup for VisibleConstants<'_> {
    fn get(&self, name: &str) -> Option<&i64> {
        if self.shadowed.contains(&name) {
            return None;
        }
        self.constants.get(name)
    }
}

/// Line ranges (1-based, inclusive) of the arms the file itself proves are
/// never compiled, such as `#if 0`. A definition there is no configuration
/// (ADR-0010 D2), so it can neither supply a folded value nor veto one. The
/// unseeded scanner, not the platform-seeded `DeadRegions`: a platform guess
/// is not proof for a fact that suppresses (ADR-0010 D3).
pub(crate) fn file_proven_dead_lines(source: &str) -> Vec<(usize, usize)> {
    lang_parsing_substrate::dead_code_ranges(source)
        .into_iter()
        .map(|r| (r.start_line, r.end_line))
        .collect()
}

/// The subset of [`file_proven_dead_lines`] dead by a literal condition
/// alone: `#if 0`, written with parentheses or a comment or not. A guard on
/// a macro the file never defines, or defines inside another conditional,
/// is left out: a build flag can still turn it on. For a text repair that
/// must not join a dead arm, but must not refuse a live one either.
pub(crate) fn literal_dead_lines(source: &str) -> Vec<(usize, usize)> {
    lang_parsing_substrate::dead_code_ranges(source)
        .into_iter()
        .filter(|r| r.reason == lang_parsing_substrate::DeadCodeReason::IfZero)
        .map(|r| (r.start_line, r.end_line))
        .collect()
}

/// Whether `node` starts inside one of `dead` ([`file_proven_dead_lines`]).
pub(crate) fn starts_in_dead_lines(node: &Node, dead: &[(usize, usize)]) -> bool {
    let line = node.start_position().row + 1;
    dead.iter().any(|&(s, e)| line >= s && line <= e)
}

type ConstantSeen = HashMap<String, Option<(i64, bool)>>;

/// The storage and qualifiers that decide whether a file-scope declaration
/// can hold a constant.
struct DeclQualifiers {
    is_const: bool,
    is_static: bool,
    is_extern: bool,
    is_volatile: bool,
}

fn decl_qualifiers(decl: &Node, source: &str) -> DeclQualifiers {
    let text_of = |n: Node| n.utf8_text(source.as_bytes()).unwrap_or("");
    let mut q = DeclQualifiers {
        is_const: false,
        is_static: false,
        is_extern: false,
        is_volatile: false,
    };
    for c in decl.child_nodes() {
        match c.kind() {
            "type_qualifier" if text_of(c) == "const" => q.is_const = true,
            "type_qualifier" if text_of(c) == "volatile" => q.is_volatile = true,
            "storage_class_specifier" if text_of(c) == "static" => q.is_static = true,
            "storage_class_specifier" if text_of(c) == "extern" => q.is_extern = true,
            _ => {}
        }
    }
    q
}

/// Names given an initialized definition directly in this arm (not in an arm
/// nested inside it): every configuration that compiles this arm compiles
/// that initializer.
fn initialized_names_in_arm(node: &Node, source: &str, dead: &[(usize, usize)]) -> HashSet<String> {
    let mut names = HashSet::new();
    for child in node.child_nodes() {
        if child.kind() != "declaration" || starts_in_dead_lines(&child, dead) {
            continue;
        }
        for j in 0..child.child_count() {
            if let Some(decl) = child.child(j).filter(|d| d.kind() == "init_declarator") {
                let name = get_declarator_name(&decl, source);
                if !name.is_empty() {
                    names.insert(name);
                }
            }
        }
    }
    names
}

/// Record one definition's value for `name`: definitions that disagree, or
/// one that is not a compile-time value, leave the name with no one value.
fn merge_constant(seen: &mut ConstantSeen, name: String, entry: Option<(i64, bool)>) {
    match seen.get(&name) {
        None => {
            seen.insert(name, entry);
        }
        Some(Some((old, old_check))) => {
            let merged = match entry {
                Some((v, check)) if v == *old => Some((v, check || *old_check)),
                _ => None,
            };
            seen.insert(name, merged);
        }
        Some(None) => {}
    }
}

/// The value a declaration's declarators give their names, in the
/// configurations that compile it. `initialized` names an initializer
/// compiled alongside it (this arm or an enclosing one).
fn declaration_constants(
    decl_node: &Node,
    source: &str,
    initialized: &HashSet<String>,
) -> Vec<(String, Option<(i64, bool)>)> {
    let q = decl_qualifiers(decl_node, source);
    // A volatile object may change by means the program cannot
    // see (C11 6.7.3p7), so it is never a constant.
    if (!q.is_const && !q.is_static) || q.is_volatile {
        return Vec::new();
    }
    let mut out = Vec::new();
    for decl in decl_node.child_nodes() {
        if decl.kind() == "identifier" && !q.is_extern {
            let Ok(name) = decl.utf8_text(source.as_bytes()) else {
                continue;
            };
            if initialized.contains(name) {
                // `static int flag; ... static int flag = 5;`: the
                // initializer is the value, in either order.
                continue;
            }
            // A tentative definition with no initialized one beside it is
            // initialized to 0 (C11 6.9.2p2). That holds within this
            // translation unit only, so only for a `static`; a non-static
            // name may be defined in another file.
            let entry = q.is_static.then_some((0, !q.is_const));
            out.push((name.to_string(), entry));
            continue;
        }
        if decl.kind() != "init_declarator" {
            continue;
        }
        // `static const char *p` is a mutable pointer; an array
        // is not one value either.
        if decl
            .child_by_field_name("declarator")
            .is_none_or(|d| d.kind() != "identifier")
        {
            continue;
        }
        let name = get_declarator_name(&decl, source);
        if name.is_empty() {
            continue;
        }
        let empty_macros: HashMap<String, i64> = HashMap::new();
        let value = decl
            .child_by_field_name("value")
            .and_then(|v| const_eval::try_evaluate_expr(&v, source, &empty_macros));
        out.push((name, value.map(|v| (v, !q.is_const))));
    }
    out
}

fn collect_constants_recursive(
    node: &Node,
    source: &str,
    dead: &[(usize, usize)],
    enclosing_initialized: &HashSet<String>,
    seen: &mut ConstantSeen,
) {
    let mut initialized = initialized_names_in_arm(node, source, dead);
    initialized.extend(enclosing_initialized.iter().cloned());
    for child in node.child_nodes() {
        match child.kind() {
            "declaration" if starts_in_dead_lines(&child, dead) => {}
            "declaration" => {
                for (name, entry) in declaration_constants(&child, source, &initialized) {
                    merge_constant(seen, name, entry);
                }
            }
            "preproc_ifdef" | "preproc_if" | "preproc_else" | "preproc_elif"
            | "preproc_elifdef" => {
                collect_constants_recursive(&child, source, dead, &initialized, seen);
            }
            _ => {}
        }
    }
}

/// Collect zero-argument functions with a single `return LITERAL;` body.
/// These are constant-valued functions that can be used in dead-branch elimination
/// (e.g., `staticReturnsTrue()`, `globalReturnsFalse()`).
///
/// Every preprocessor arm is read (`#elifdef` included) except one the file
/// proves dead ([`file_proven_dead_lines`]), and a folding fact
/// suppresses, so it must hold in every configuration (ADR-0010): a name
/// folds only if every definition of it returns the same literal. A
/// definition in one arm that computes its value, or does anything else,
/// leaves the name out, whatever another arm returns.
pub fn collect_constant_functions(root: &Node, source: &str) -> HashMap<String, i64> {
    // name -> Some(value) while every definition so far agrees; None once not.
    let mut seen: HashMap<String, Option<i64>> = HashMap::new();
    collect_constant_functions_in(root, source, &file_proven_dead_lines(source), &mut seen);
    seen.into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
        .collect()
}

fn collect_constant_functions_in(
    node: &Node,
    source: &str,
    dead: &[(usize, usize)],
    seen: &mut HashMap<String, Option<i64>>,
) {
    for child in node.child_nodes() {
        match child.kind() {
            "function_definition" if starts_in_dead_lines(&child, dead) => {}
            "function_definition" => {
                let Some(name) = crate::analyze::cfg::get_function_name(&child, source) else {
                    continue;
                };
                let value = extract_constant_function(&child, source).map(|(_, v)| v);
                let entry = seen.entry(name.to_string()).or_insert(value);
                if *entry != value {
                    *entry = None;
                }
            }
            "preproc_ifdef" | "preproc_if" | "preproc_else" | "preproc_elif"
            | "preproc_elifdef" => {
                collect_constant_functions_in(&child, source, dead, seen);
            }
            _ => {}
        }
    }
}

/// If `func_node` is a zero-argument function whose body is exactly `return LITERAL;`,
/// return `(name, value)`. Otherwise return `None`.
fn extract_constant_function(func_node: &Node, source: &str) -> Option<(String, i64)> {
    let declarator = func_node.child_by_field_name("declarator")?;
    let func_decl = find_function_declarator(&declarator)?;

    // Params must be empty or just "void"
    let params = func_decl.child_by_field_name("parameters")?;
    let named_count = params.named_child_count();
    if named_count > 1 {
        return None;
    }
    if named_count == 1 {
        let p = params.named_child(0)?;
        let text = p.utf8_text(source.as_bytes()).ok()?;
        if text != "void" {
            return None;
        }
    }

    // Extract function name
    let name = get_declarator_name(&func_decl, source);
    if name.is_empty() {
        return None;
    }

    // Body must contain exactly one return_statement with a constant value
    let body = func_node.child_by_field_name("body")?;
    let mut return_val: Option<i64> = None;
    let mut non_return_stmts = 0usize;
    for stmt in body.child_nodes() {
        match stmt.kind() {
            "{" | "}" => {}
            "return_statement" => {
                // Find the expression child (skip 'return' keyword and ';')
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

    if non_return_stmts > 0 {
        return None;
    }

    return_val.map(|v| (name, v))
}

/// Replay init-state transfers for sub-statements within the same switch case
/// as `byte_offset`, processing only those that end before `byte_offset`.
fn replay_within_switch_case(
    switch_node: &Node,
    source: &str,
    state: &mut InitStateMap,
    tracked: &mut HashSet<String>,
    config: &InitAnalysisConfig,
    byte_offset: usize,
) {
    // Find the switch body (compound_statement)
    for child in switch_node.child_nodes() {
        if child.kind() == "compound_statement" {
            // Find the case_statement whose range contains byte_offset
            for case_node in child.child_nodes() {
                if case_node.kind() == "case_statement"
                    && case_node.start_byte() < byte_offset
                    && case_node.end_byte() > byte_offset
                {
                    // Replay sub-statements of this case that end before byte_offset
                    for stmt in case_node.child_nodes() {
                        if stmt.end_byte() <= byte_offset {
                            process_statement(&stmt, source, state, tracked, config);
                        } else if stmt.start_byte() >= byte_offset {
                            break;
                        }
                    }
                    return;
                }
            }
            break;
        }
    }
}

/// Find the outermost `&&`/`||` `binary_expression` anywhere inside `node`
/// whose range contains `byte_offset`. Used to locate a still-in-progress
/// short-circuit chain even when it's embedded inside a larger statement
/// (a `return`, a declaration initializer, an assignment RHS) rather than
/// being the statement's own condition expression.
fn find_short_circuit_chain<'a>(
    node: &Node<'a>,
    source: &str,
    byte_offset: usize,
) -> Option<Node<'a>> {
    if byte_offset < node.start_byte() || byte_offset >= node.end_byte() {
        return None;
    }
    if node.kind() == "binary_expression" {
        let op = node
            .child_by_field_name("operator")
            .map(|o| o.utf8_text(source.as_bytes()).unwrap_or(""))
            .unwrap_or("");
        if op == "&&" || op == "||" {
            return Some(*node);
        }
    }
    for child in node.child_nodes() {
        if let Some(found) = find_short_circuit_chain(&child, source, byte_offset) {
            return Some(found);
        }
    }
    None
}

/// Recursively unwrap a (possibly parenthesized) short-circuit `&&`/`||`
/// chain and process every operand that lexically precedes `byte_offset`.
fn replay_short_circuit_operands(
    node: &Node,
    source: &str,
    state: &mut InitStateMap,
    tracked: &mut HashSet<String>,
    config: &InitAnalysisConfig,
    byte_offset: usize,
) {
    let mut n = *node;
    while n.kind() == "parenthesized_expression" {
        if let Some(inner) = n.child(1) {
            n = inner;
        } else {
            return;
        }
    }

    if n.kind() != "binary_expression" {
        return;
    }
    let op = n
        .child_by_field_name("operator")
        .map(|o| o.utf8_text(source.as_bytes()).unwrap_or(""))
        .unwrap_or("");
    if op != "&&" && op != "||" {
        return;
    }
    let (Some(left), Some(right)) = (
        n.child_by_field_name("left"),
        n.child_by_field_name("right"),
    ) else {
        return;
    };

    if byte_offset < right.start_byte() {
        // Target is within (or before) the left operand: recurse so any
        // earlier clauses nested further left are replayed too.
        replay_short_circuit_operands(&left, source, state, tracked, config, byte_offset);
    } else {
        // Target is within the right operand: the entire left operand has
        // already fully evaluated, so apply all of its effects, then
        // recurse into the right in case it is itself a nested chain.
        find_and_process_init_expressions(&left, source, state, tracked, config);
        replay_short_circuit_operands(&right, source, state, tracked, config, byte_offset);
    }
}

/// Try to evaluate a condition in a CFG block as a compile-time constant.
/// Returns `Some(true)` if always true, `Some(false)` if always false, `None` if unknown.
pub fn try_evaluate_block_condition<'t>(
    block: &BasicBlock,
    body: &Node<'t>,
    source: &str,
    constants: &dyn const_eval::ConstantLookup,
    declarations: &crate::utility::cert_c::ast_utils::ScopeDeclarations<'t>,
) -> Option<bool> {
    let (cond_start, cond_end) = block.condition_range?;
    let cond_node = body.descendant_for_byte_range(cond_start, cond_end)?;
    // File-scope constants stand in as macro constants, less any name the
    // condition binds to a local or parameter.
    let visible = constants_visible_at_in(&cond_node, source, constants, declarations);
    let val = const_eval::try_evaluate_expr(&cond_node, source, &visible)?;
    Some(val != 0) // C truthiness: 0 is false, anything else is true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::cfg::build_function_cfg;

    thread_local! {
        /// Set when the worklist stops at its iteration cap.
        pub(super) static CAPPED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn analyze_code(code: &str) -> (FunctionCfg, InitAnalysisResult, String) {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let root = tree.root_node();

        for child in root.child_nodes() {
            if child.kind() == "function_definition" {
                let cfg = build_function_cfg(&child, code).unwrap();
                let result = analyze_init_states(&cfg, &child, code);
                return (cfg, result, code.to_string());
            }
        }
        panic!("No function definition found");
    }

    /// Whether analysing the first function in `code` reaches the cap.
    fn caps(code: &str) -> bool {
        CAPPED.with(|c| c.set(false));
        let _ = analyze_code(code);
        CAPPED.with(|c| c.get())
    }

    #[test]
    fn one_name_declared_with_two_types_in_a_loop_converges() {
        // Reduced from sqlite's json.c (public domain): `char c` in one
        // case and `u8 c` in another, inside an endless loop left by goto.
        // The two declarations swapped the variable's type flags on every
        // trip, so the loop head alternated between two states until the
        // iteration cap.
        let code = r#"
static int json5Whitespace(const char *zIn){
  int n = 0, j;
  const unsigned char *z = (const unsigned char*)zIn;
  while( 1 /*exit by "goto whitespace_done"*/ ){
    switch( z[n] ){
      case 0x20: {
        n++;
        break;
      }
      case '/': {
        if( z[n+1]=='*' && z[n+2]!=0 ){
          for(j=n+3; z[j]!='/' || z[j-1]!='*'; j++){
            if( z[j]==0 ) goto whitespace_done;
          }
          n = j+1;
          break;
        }else if( z[n+1]=='/' ){
          char c;
          for(j=n+2; (c = z[j])!=0; j++){
            if( c=='\n' ) break;
          }
          n = j;
          break;
        }
        goto whitespace_done;
      }
      case 0xc2: {
        if( z[n+1]==0xa0 ){
          n += 2;
          break;
        }
        goto whitespace_done;
      }
      case 0xe1: {
        if( z[n+1]==0x9a && z[n+2]==0x80 ){
          n += 3;
          break;
        }
        goto whitespace_done;
      }
      default: {
        u8 c = z[n+2];
        if( c<0x80 ) goto whitespace_done;
        n += 3;
        break;
      }
    }
  }
whitespace_done:
  return n;
}
"#;
        assert!(!caps(code));
    }

    #[test]
    fn a_goto_into_a_label_after_a_declaring_loop_converges() {
        // The goto-aware join and the plain join disagree about a variable
        // one path declares and the other never had (the shape valkey-cli's
        // cleanup labels take): the state at the label alternated between
        // Initialized and MaybeUninitialized until the cap.
        let code = r#"
int f(struct item *it, char **err) {
    struct item *n;
    while ((n = next_item(it)) != NULL) {
        struct range *r = n->value;
    }
    if (fetch_reply(it) != 0) {
        if (err != NULL) {
        } else
            REPORT_ERROR(it);
        goto cleanup;
    }
cleanup:
    for (int i = 0; i < 4; i++) release(i);
    return 0;
}
"#;
        assert!(!caps(code));
    }
    /// Every read of a function of 300 guarded blocks gets the same answer
    /// through one [`StatementLookup`] as through a lookup built per read,
    /// and the body's statements are collected once for all of them: per
    /// read, each query collected the whole body again. Counted rather
    /// than timed.
    #[test]
    fn reads_through_one_lookup_collect_the_body_once() {
        let mut code = String::from("void f(int c, int *q) {\n    int *s;\n    int n;\n");
        for i in 0..300 {
            code.push_str(&format!(
                "    if (c == {i}) {{ s = q; n = *s; }}\n    use(s, n);\n"
            ));
        }
        code.push_str("}\n");
        let (cfg, result, source) = analyze_code(&code);
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let body = tree
            .root_node()
            .child(0)
            .unwrap()
            .child_by_field_name("body")
            .unwrap();
        let config = InitAnalysisConfig::default();
        let reads: Vec<(usize, &str)> = source
            .match_indices("use(s, n)")
            .flat_map(|(at, _)| [(at + 4, "s"), (at + 7, "n")])
            .collect();
        assert_eq!(reads.len(), 600);

        crate::analyze::dataflow::take_lookup_counts();
        let statements = StatementLookup::new(&body);
        let shared: Vec<Option<VarInfo>> = reads
            .iter()
            .map(|&(at, var)| {
                get_var_info_at_in(&result, &cfg, &statements, &source, var, at, &config)
            })
            .collect();
        let (built, collected) = crate::analyze::dataflow::take_lookup_counts();
        assert_eq!(built, 1);
        // Each node's children once: the body's and those of the blocks the
        // reads replay into, never the body's again per read.
        assert!(collected < 4 * body.descendant_count(), "{collected}");

        for (&(at, var), info) in reads.iter().zip(&shared) {
            assert_eq!(
                *info,
                get_var_info_at_with_config(&result, &cfg, &body, &source, var, at, &config),
                "{var} at byte {at}"
            );
        }
        assert!(shared
            .iter()
            .any(|i| i.as_ref().is_some_and(|i| i.state.is_unsafe())));
    }

    #[test]
    fn test_uninitialized_simple() {
        let code = "void foo() { int x; x = x + 1; }";
        let (cfg, result, source) = analyze_code(code);

        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let root = tree.root_node();
        let func = root.child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();

        // x should be uninitialized when first used
        let info = get_var_info_at(
            &result,
            &cfg,
            &body,
            &source,
            "x",
            code.find("x + 1").unwrap(),
        );
        assert!(info.is_some());
        assert!(info.unwrap().state.is_unsafe());
    }

    #[test]
    fn test_initialized_simple() {
        let code = "void foo() { int x = 5; int y = x + 1; }";
        let (cfg, result, source) = analyze_code(code);

        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();

        let info = get_var_info_at(
            &result,
            &cfg,
            &body,
            &source,
            "x",
            source.find("x + 1").unwrap(),
        );
        assert!(info.is_some());
        assert!(!info.unwrap().state.is_unsafe());
    }

    #[test]
    fn test_cross_file_output_param_marks_initialized() {
        // A follow-on: a cross-file (non-macro, non-stdlib) function
        // known from FunctionSummary::modifies_params to write through param
        // index 2 (mirrors hostap's `erp_parse_tlvs(pos, end, &tlvs, flag)`)
        // must mark the address-of'd variable as Initialized.
        let code = r#"
        void foo(void) {
            struct tlvs parse;
            if (erp_parse_tlvs(pos, end, &parse, 1) < 0)
                return;
            use(parse.keyname);
        }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let cfg = build_function_cfg(&func, code).unwrap();

        let mut cross_file_output_params = HashMap::new();
        cross_file_output_params.insert("erp_parse_tlvs".to_string(), HashSet::from([2usize]));
        let config = InitAnalysisConfig {
            cross_file_output_params,
            ..Default::default()
        };

        let result =
            analyze_init_states_with_statics(&cfg, &func, code, &InitStateMap::new(), &config);
        let use_pos = code.find("parse.keyname").unwrap();
        let info =
            get_var_info_at_with_config(&result, &cfg, &body, code, "parse", use_pos, &config);
        assert!(info.is_some());
        assert!(
            !info.unwrap().state.is_unsafe(),
            "parse should be Initialized via the cross-file output-param call, even though the call sits inside an if-condition and 'parse' is a plain top-level declaration"
        );
    }

    #[test]
    fn test_macro_output_param_marks_initialized_through_cast() {
        // an earlier fix: curl's `Curl_rand(data, (unsigned char *)rnd, rnd_size)`
        // casts the output arg to match the forwarded function's real
        // parameter type. The macro-output-param index (1, "rnd") must still
        // mark `rnd` Initialized even though the argument node at that
        // position is a cast_expression, not a bare identifier.
        let code = r#"
        void foo(void) {
            unsigned int *rnd;
            if (Curl_rand(data, (unsigned char *)rnd, rnd_size) == 0)
                use(rnd[0]);
        }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let cfg = build_function_cfg(&func, code).unwrap();

        let mut macro_output_params = HashMap::new();
        macro_output_params.insert("Curl_rand".to_string(), vec![1usize]);
        let config = InitAnalysisConfig {
            macro_output_params,
            ..Default::default()
        };

        let result =
            analyze_init_states_with_statics(&cfg, &func, code, &InitStateMap::new(), &config);
        let use_pos = code.find("rnd[0]").unwrap();
        let info = get_var_info_at_with_config(&result, &cfg, &body, code, "rnd", use_pos, &config);
        assert!(info.is_some());
        assert!(
            !info.unwrap().state.is_unsafe(),
            "rnd should be Initialized via the macro-output-param call, even through the cast wrapping it"
        );
    }

    #[test]
    fn test_cross_file_output_params_additive_not_short_circuit() {
        // A call recognized by cross_file_output_params for ONE param must not
        // suppress the pre-existing permissive fallback (process_unknown_function_call)
        // for OTHER params of the same call that the flow-insensitive summary
        // missed -- regression coverage for the short-circuit bug caught while
        // building this fix (short-circuiting dropped coverage and increased
        // hostap EXP33-C findings 1946->1984 before being made additive).
        let code = r#"
        void foo(void) {
            int a, b;
            writer(&a, &b);
            use(a);
            use(b);
        }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();
        let cfg = build_function_cfg(&func, code).unwrap();

        // Summary only knows about param 0 ("a"); param 1 ("b") is undercounted
        // by the flow-insensitive text scan, same as a real-world miss.
        let mut cross_file_output_params = HashMap::new();
        cross_file_output_params.insert("writer".to_string(), HashSet::from([0usize]));
        let config = InitAnalysisConfig {
            cross_file_output_params,
            ..Default::default()
        };

        let result =
            analyze_init_states_with_statics(&cfg, &func, code, &InitStateMap::new(), &config);
        let b_use = code.find("use(b)").unwrap();
        let info = get_var_info_at_with_config(&result, &cfg, &body, code, "b", b_use, &config);
        assert!(info.is_some());
        assert!(
            !info.unwrap().state.is_unsafe(),
            "b must still be marked Initialized via process_unknown_function_call's permissive \
             &var fallback, even though the summary only covers param 0"
        );
    }

    #[test]
    fn test_conditional_init_both_branches() {
        let code = r#"
        void foo(int c) {
            int x;
            if (c) {
                x = 1;
            } else {
                x = 2;
            }
            int y = x;
        }
        "#;
        let (cfg, result, source) = analyze_code(code);
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();

        // After if/else where both branches assign, x should be Initialized
        let use_pos = source.rfind("x;").unwrap();
        let info = get_var_info_at(&result, &cfg, &body, &source, "x", use_pos);
        assert!(info.is_some());
        assert!(
            !info.unwrap().state.is_unsafe(),
            "x should be initialized after if/else"
        );
    }

    #[test]
    fn test_conditional_init_one_branch() {
        let code = r#"
        void foo(int c) {
            int x;
            if (c) {
                x = 1;
            }
            int y = x;
        }
        "#;
        let (cfg, result, source) = analyze_code(code);
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();

        // Only one branch assigns — should be MaybeUninitialized
        let use_pos = source.rfind("x;").unwrap();
        let info = get_var_info_at(&result, &cfg, &body, &source, "x", use_pos);
        assert!(info.is_some());
        assert!(
            info.unwrap().state.is_unsafe(),
            "x should be maybe-uninitialized after if without else"
        );
    }

    #[test]
    fn test_malloc_uninitialized() {
        let code = r#"
        void foo() {
            int *p = malloc(sizeof(int));
            *p = 42;
        }
        "#;
        let (cfg, result, source) = analyze_code(code);
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();

        // After malloc, p itself is initialized but content is not
        let deref_pos = source.find("*p = 42").unwrap();
        let info = get_var_info_at(&result, &cfg, &body, &source, "p", deref_pos);
        assert!(info.is_some());
        let info = info.unwrap();
        assert_eq!(info.state, InitState::MallocUninitialized);
        assert!(!info.state.is_unsafe()); // pointer itself IS initialized
        assert!(info.state.is_content_unsafe()); // content is NOT
    }

    #[test]
    fn test_parameter_initialized() {
        let code = "void foo(int x) { int y = x; }";
        let (cfg, result, source) = analyze_code(code);
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let func = tree.root_node().child(0).unwrap();
        let body = func.child_by_field_name("body").unwrap();

        let info = get_var_info_at(
            &result,
            &cfg,
            &body,
            &source,
            "x",
            source.find("x;").unwrap(),
        );
        assert!(info.is_some());
        assert!(!info.unwrap().state.is_unsafe());
    }

    /// The element the first assignment in `statement` writes.
    fn first_lvalue_offset(statement: &str) -> Option<i64> {
        let code = format!("void f(int *p, int i) {{ {statement} }}");
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(&code, None).unwrap();
        let assignment = lang_parsing_substrate::query::find_descendants_of_kind(
            tree.root_node(),
            "assignment_expression",
        )
        .into_iter()
        .next()
        .unwrap();
        constant_element_offset(&assignment.child_by_field_name("left").unwrap(), &code)
    }

    #[test]
    fn a_constant_element_is_read_from_the_lvalue_that_writes_it() {
        assert_eq!(first_lvalue_offset("p[3] = 0;"), Some(3));
        assert_eq!(first_lvalue_offset("*p = 0;"), Some(0));
        assert_eq!(first_lvalue_offset("(p)[2 + 1] = 0;"), Some(3));
        assert_eq!(first_lvalue_offset("*(p + 2) = 0;"), Some(2));
        assert_eq!(first_lvalue_offset("*(1 + p) = 0;"), Some(1));
        assert_eq!(first_lvalue_offset("p[i] = 0;"), None);
        assert_eq!(first_lvalue_offset("*(p + i) = 0;"), None);
        assert_eq!(first_lvalue_offset("*(p - 1) = 0;"), None);
    }

    fn written(state: InitState, elements: Option<&[i64]>) -> VarInfo {
        VarInfo {
            elements_written: elements.map(|e| e.iter().copied().collect()),
            elements_escaped: false,
            ..VarInfo::new(state)
        }
    }

    #[test]
    fn joined_paths_cover_the_elements_either_wrote() {
        use InitState::*;
        let only = |e: &[i64]| Some(e.iter().copied().collect::<BTreeSet<i64>>());
        let zero = written(MallocInitialized, Some(&[0]));
        let one = written(MallocInitialized, Some(&[1]));
        let whole = written(MallocInitialized, None);
        let unwritten = written(MallocUninitialized, None);
        let joined = |a: &VarInfo, b: &VarInfo| join_var_info(a, b).elements_written;
        assert_eq!(joined(&zero, &one), only(&[0, 1]));
        assert_eq!(joined(&zero, &unwritten), only(&[0]));
        assert_eq!(joined(&unwritten, &zero), only(&[0]));
        assert_eq!(joined(&zero, &whole), None);
        assert_eq!(joined(&zero, &written(Initialized, None)), None);
        let mut a = InitStateMap::new();
        a.insert("p".into(), zero.clone());
        let mut b = InitStateMap::new();
        b.insert("p".into(), one.clone());
        assert_eq!(join_states(&a, &b)["p"].elements_written, only(&[0, 1]));
        assert!(zero.element_written(0) && !zero.element_written(1));
        assert!(whole.element_written(7));
    }
}
