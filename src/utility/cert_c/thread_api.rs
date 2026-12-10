//! Which thread-API operation a call performs: thread create/join/detach,
//! mutex lock/unlock, condition wait/signal, thread-specific storage and the
//! rest of [`ThreadOpKind`], and where its operands are.
//!
//! The concurrency rules read a hazard at the level CERT titles it, not the
//! spelling of one API (`docs/design/thread-api-families.md`). One query
//! serves every family:
//!
//! - C11 `<threads.h>`: always read.
//! - POSIX threads: read unless the project says its target is not POSIX
//!   (`settings::threads`).
//! - Shipped RTOS profiles the project names, and its own declared functions
//!   and types.
//!
//! Identity is by resolution, not spelling alone (ADR-0006). A callee that
//! resolves to a local, a parameter or a file-scope object of that name, such
//! as a function pointer, is that object and performs no operation. A call
//! whose argument count differs from the operation's arity is a different
//! function of the same name.
//!
//! A C11 or POSIX name the project defines itself (a shim implementing
//! `pthread_cond_wait` over another API, say) is the project's function, not
//! the library's: the call reaches that body, whatever the standard reserves
//! the name for. It performs no operation unless the project declares one
//! for it under `[environment.threads.functions]`, which is in force for
//! exactly those calls. The definition counts in this file (any linkage) or,
//! through the prescan's function summaries, in any other scanned file with
//! external linkage; another file's `static` is not reachable from here. A
//! shipped
//! profile's names are not shadowed this way: a project that carries the
//! RTOS kernel's source defines them as the profile describes.

use crate::analyze::check_macros::collect_conditional_macro_names;
use crate::analyze::context::{IncludeClosure, ProjectContext, ScopedTable};
use crate::analyze::dead_regions::{enclosing_arms, DeadRegions, EnclosingArm};
use crate::analyze::function_summary::{DefinitionFacts, FunctionSummary};
use crate::analyze::init_state::file_proven_dead_lines;
use crate::analyze::points_to::{lvalue_of, LValue};
use crate::analyze::source_identity::SourceIdentity;
use crate::settings::threads::{
    declared, Blocking, Profile, Role, ThreadDeclarations, ThreadOp, ThreadOpKind, ThreadTypeKind,
};
use crate::settings::AllocatorContract;
use crate::utility::cert_c::ast_utils::{
    collect_defined_macro_names, collect_undefined_macro_names, get_node_text, is_include_guard,
    resolve_identifier_binding, resolve_identifier_declarator, IdentifierBinding,
};
use crate::utility::cert_c::node_children::NodeChildren;
use crate::utility::cert_c::pp_tokens;
use lang_parsing_substrate::query;
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use tree_sitter::Node;

use ThreadOpKind as K;

const fn op(kind: ThreadOpKind, arity: usize) -> ThreadOp {
    ThreadOp {
        arity: Some(arity),
        ..ThreadOp::of(kind)
    }
}

/// C11 `<threads.h>` (C11 7.26).
const C11_OPS: &[(&str, ThreadOp)] = &[
    (
        "thrd_create",
        ThreadOp {
            handle: Some(1),
            entry: Some(2),
            arg: Some(3),
            ..op(K::ThreadCreate, 3)
        },
    ),
    (
        "thrd_join",
        ThreadOp {
            handle: Some(1),
            ..op(K::ThreadJoin, 2)
        },
    ),
    (
        "thrd_detach",
        ThreadOp {
            handle: Some(1),
            ..op(K::ThreadDetach, 1)
        },
    ),
    ("thrd_current", op(K::ThreadSelf, 0)),
    ("thrd_exit", op(K::ThreadExit, 1)),
    ("thrd_sleep", op(K::Sleep, 2)),
    (
        "mtx_init",
        ThreadOp {
            object: Some(1),
            ..op(K::MutexInit, 2)
        },
    ),
    (
        "mtx_lock",
        ThreadOp {
            object: Some(1),
            blocking: Some(Blocking::Always),
            ..op(K::MutexLock, 1)
        },
    ),
    (
        "mtx_timedlock",
        ThreadOp {
            object: Some(1),
            blocking: Some(Blocking::Timeout),
            ..op(K::MutexLock, 2)
        },
    ),
    (
        "mtx_trylock",
        ThreadOp {
            object: Some(1),
            blocking: Some(Blocking::Never),
            ..op(K::MutexLock, 1)
        },
    ),
    (
        "mtx_unlock",
        ThreadOp {
            object: Some(1),
            ..op(K::MutexUnlock, 1)
        },
    ),
    (
        "mtx_destroy",
        ThreadOp {
            object: Some(1),
            ..op(K::MutexDestroy, 1)
        },
    ),
    (
        "cnd_wait",
        ThreadOp {
            cond: Some(1),
            mutex: Some(2),
            spurious: Some(true),
            ..op(K::CondWait, 2)
        },
    ),
    (
        "cnd_timedwait",
        ThreadOp {
            cond: Some(1),
            mutex: Some(2),
            spurious: Some(true),
            ..op(K::CondWait, 3)
        },
    ),
    (
        "cnd_signal",
        ThreadOp {
            cond: Some(1),
            ..op(K::CondSignal, 1)
        },
    ),
    (
        "cnd_broadcast",
        ThreadOp {
            cond: Some(1),
            ..op(K::CondBroadcast, 1)
        },
    ),
    (
        "tss_create",
        ThreadOp {
            key: Some(1),
            destructor: Some(2),
            ..op(K::TssCreate, 2)
        },
    ),
    (
        "tss_set",
        ThreadOp {
            key: Some(1),
            value: Some(2),
            ..op(K::TssSet, 2)
        },
    ),
    (
        "tss_get",
        ThreadOp {
            key: Some(1),
            ..op(K::TssGet, 1)
        },
    ),
    (
        "tss_delete",
        ThreadOp {
            key: Some(1),
            ..op(K::TssDelete, 1)
        },
    ),
    (
        "call_once",
        ThreadOp {
            flag: Some(1),
            function: Some(2),
            ..op(K::Once, 2)
        },
    ),
];

const C11_TYPES: &[(&str, ThreadTypeKind)] = &[
    ("thrd_t", ThreadTypeKind::Thread),
    ("mtx_t", ThreadTypeKind::Mutex),
    ("cnd_t", ThreadTypeKind::Cond),
    ("tss_t", ThreadTypeKind::TssKey),
    ("once_flag", ThreadTypeKind::OnceFlag),
];

/// POSIX threads (`<pthread.h>`), with the sleeps POSIX adds.
const POSIX_OPS: &[(&str, ThreadOp)] = &[
    (
        "pthread_create",
        ThreadOp {
            handle: Some(1),
            entry: Some(3),
            arg: Some(4),
            ..op(K::ThreadCreate, 4)
        },
    ),
    (
        "pthread_join",
        ThreadOp {
            handle: Some(1),
            ..op(K::ThreadJoin, 2)
        },
    ),
    (
        "pthread_detach",
        ThreadOp {
            handle: Some(1),
            ..op(K::ThreadDetach, 1)
        },
    ),
    ("pthread_self", op(K::ThreadSelf, 0)),
    ("pthread_exit", op(K::ThreadExit, 1)),
    ("nanosleep", op(K::Sleep, 2)),
    ("sleep", op(K::Sleep, 1)),
    ("usleep", op(K::Sleep, 1)),
    (
        "pthread_mutex_init",
        ThreadOp {
            object: Some(1),
            ..op(K::MutexInit, 2)
        },
    ),
    (
        "pthread_mutex_lock",
        ThreadOp {
            object: Some(1),
            blocking: Some(Blocking::Always),
            ..op(K::MutexLock, 1)
        },
    ),
    (
        "pthread_mutex_timedlock",
        ThreadOp {
            object: Some(1),
            blocking: Some(Blocking::Timeout),
            ..op(K::MutexLock, 2)
        },
    ),
    (
        "pthread_mutex_clocklock",
        ThreadOp {
            object: Some(1),
            blocking: Some(Blocking::Timeout),
            ..op(K::MutexLock, 3)
        },
    ),
    (
        "pthread_mutex_trylock",
        ThreadOp {
            object: Some(1),
            blocking: Some(Blocking::Never),
            ..op(K::MutexLock, 1)
        },
    ),
    (
        "pthread_mutex_unlock",
        ThreadOp {
            object: Some(1),
            ..op(K::MutexUnlock, 1)
        },
    ),
    (
        "pthread_mutex_destroy",
        ThreadOp {
            object: Some(1),
            ..op(K::MutexDestroy, 1)
        },
    ),
    (
        "pthread_cond_wait",
        ThreadOp {
            cond: Some(1),
            mutex: Some(2),
            spurious: Some(true),
            ..op(K::CondWait, 2)
        },
    ),
    (
        "pthread_cond_timedwait",
        ThreadOp {
            cond: Some(1),
            mutex: Some(2),
            spurious: Some(true),
            ..op(K::CondWait, 3)
        },
    ),
    (
        "pthread_cond_clockwait",
        ThreadOp {
            cond: Some(1),
            mutex: Some(2),
            spurious: Some(true),
            ..op(K::CondWait, 4)
        },
    ),
    (
        "pthread_cond_signal",
        ThreadOp {
            cond: Some(1),
            ..op(K::CondSignal, 1)
        },
    ),
    (
        "pthread_cond_broadcast",
        ThreadOp {
            cond: Some(1),
            ..op(K::CondBroadcast, 1)
        },
    ),
    (
        "pthread_key_create",
        ThreadOp {
            key: Some(1),
            destructor: Some(2),
            ..op(K::TssCreate, 2)
        },
    ),
    (
        "pthread_setspecific",
        ThreadOp {
            key: Some(1),
            value: Some(2),
            ..op(K::TssSet, 2)
        },
    ),
    (
        "pthread_getspecific",
        ThreadOp {
            key: Some(1),
            ..op(K::TssGet, 1)
        },
    ),
    (
        "pthread_key_delete",
        ThreadOp {
            key: Some(1),
            ..op(K::TssDelete, 1)
        },
    ),
    (
        "pthread_once",
        ThreadOp {
            flag: Some(1),
            function: Some(2),
            ..op(K::Once, 2)
        },
    ),
];

const POSIX_TYPES: &[(&str, ThreadTypeKind)] = &[
    ("pthread_t", ThreadTypeKind::Thread),
    ("pthread_mutex_t", ThreadTypeKind::Mutex),
    ("pthread_cond_t", ThreadTypeKind::Cond),
    ("pthread_key_t", ThreadTypeKind::TssKey),
    ("pthread_once_t", ThreadTypeKind::OnceFlag),
];

/// FreeRTOS, checked against FreeRTOS-Kernel V11.2.0 (`task.h`, `semphr.h`).
///
/// Left out on purpose:
/// - `xSemaphoreTake`/`xSemaphoreGive` serve binary and counting semaphores
///   as well as mutexes, so a call is a lock only when its handle came from a
///   mutex-creating call. The recursive forms take only a recursive mutex.
/// - `vTaskDelete` ends the caller only when passed `NULL`.
/// - FreeRTOS has no condition variable, and a task has no join or detach.
///   The V11.2.0 kernel's thread-local storage slots take no destructor:
///   `vTaskSetThreadLocalStoragePointerAndDelCallback` is a vendor port's
///   addition, not in this kernel, so a project on such a port declares it
///   (`tss_set` with `destructor`).
///
/// The kernel's heap (`portable.h`) is read with the profile too:
/// `pvPortMalloc` allocates as `malloc` does and `vPortFree` frees its
/// argument ([`profile_allocator`], [`profile_deallocator`]).
const FREERTOS_OPS: &[(&str, ThreadOp)] = &[
    (
        "xTaskCreate",
        ThreadOp {
            entry: Some(1),
            arg: Some(4),
            handle: Some(6),
            ..op(K::ThreadCreate, 6)
        },
    ),
    (
        "xTaskCreateStatic",
        ThreadOp {
            entry: Some(1),
            arg: Some(4),
            ..op(K::ThreadCreate, 7)
        },
    ),
    ("xSemaphoreCreateMutex", op(K::MutexInit, 0)),
    ("xSemaphoreCreateRecursiveMutex", op(K::MutexInit, 0)),
    ("xSemaphoreCreateMutexStatic", op(K::MutexInit, 1)),
    ("xSemaphoreCreateRecursiveMutexStatic", op(K::MutexInit, 1)),
    (
        "xSemaphoreTakeRecursive",
        ThreadOp {
            object: Some(1),
            blocking: Some(Blocking::Timeout),
            ..op(K::MutexLock, 2)
        },
    ),
    (
        "xSemaphoreGiveRecursive",
        ThreadOp {
            object: Some(1),
            ..op(K::MutexUnlock, 1)
        },
    ),
    (
        "vTaskSetThreadLocalStoragePointer",
        ThreadOp {
            key: Some(2),
            value: Some(3),
            ..op(K::TssSet, 3)
        },
    ),
    (
        "pvTaskGetThreadLocalStoragePointer",
        ThreadOp {
            key: Some(2),
            ..op(K::TssGet, 2)
        },
    ),
    ("vTaskDelay", op(K::Sleep, 1)),
    ("xTaskDelayUntil", op(K::Sleep, 2)),
    ("vTaskDelayUntil", op(K::Sleep, 2)),
];

const FREERTOS_TYPES: &[(&str, ThreadTypeKind)] = &[("TaskHandle_t", ThreadTypeKind::Thread)];

/// FreeRTOS's heap, `portable.h` (V11.2.0).
const FREERTOS_ALLOCATORS: &[(&str, AllocatorContract)] =
    &[("pvPortMalloc", AllocatorContract::Malloc)];
/// The argument (0-based) each FreeRTOS heap function frees.
const FREERTOS_DEALLOCATORS: &[(&str, usize)] = &[("vPortFree", 0)];

/// The allocator contract a selected profile's kernel gives `name`.
pub fn profile_allocator(name: &str) -> Option<AllocatorContract> {
    declared().families.iter().find_map(|p| match p {
        Profile::Freertos => lookup(FREERTOS_ALLOCATORS, name),
    })
}

/// The argument (0-based) a selected profile's kernel function `name` frees.
pub fn profile_deallocator(name: &str) -> Option<usize> {
    declared().families.iter().find_map(|p| match p {
        Profile::Freertos => lookup(FREERTOS_DEALLOCATORS, name),
    })
}

/// Which family an operation belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// C11 `<threads.h>`.
    C11,
    /// POSIX threads.
    Posix,
    /// A shipped profile the project selected.
    Profile(Profile),
    /// The project's own `[environment.threads.functions]`.
    Project,
}

impl Family {
    /// Whether this family's thread-specific storage has keys a creating
    /// call hands out (C11 `tss_create`, POSIX `pthread_key_create`), which
    /// may carry a destructor. A family without one stores into fixed slots
    /// (FreeRTOS), so no destructor can ever clean a slot up.
    pub fn creates_storage_keys(self) -> bool {
        match self {
            Self::C11 | Self::Posix => true,
            Self::Profile(Profile::Freertos) => false,
            Self::Project => declared()
                .functions
                .values()
                .any(|op| op.op == ThreadOpKind::TssCreate),
        }
    }
}

impl Family {
    /// The name of this family's first function of `kind`: what a message
    /// shows when it suggests the call (`tss_get` for C11,
    /// `pthread_getspecific` for POSIX).
    pub fn function_of(self, kind: ThreadOpKind) -> Option<String> {
        let first = |table: &[(&str, ThreadOp)]| {
            table
                .iter()
                .find(|(_, op)| op.op == kind)
                .map(|(n, _)| (*n).to_string())
        };
        match self {
            Self::C11 => first(C11_OPS),
            Self::Posix => first(POSIX_OPS),
            Self::Profile(Profile::Freertos) => first(FREERTOS_OPS),
            Self::Project => declared()
                .functions
                .iter()
                .find(|(_, op)| op.op == kind)
                .map(|(n, _)| n.clone()),
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::C11 => "C11",
            Self::Posix => "POSIX",
            Self::Profile(Profile::Freertos) => "FreeRTOS",
            Self::Project => "declared",
        })
    }
}

fn lookup<T: Copy>(table: &[(&str, T)], name: &str) -> Option<T> {
    table.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

/// The built-in family (`"C11"` or `"POSIX"`) whose table holds the function
/// `name`, whether or not POSIX is read: what a declaration may not
/// redefine.
pub fn builtin_family_of(name: &str) -> Option<&'static str> {
    if lookup(C11_OPS, name).is_some() {
        Some("C11")
    } else if lookup(POSIX_OPS, name).is_some() {
        Some("POSIX")
    } else {
        None
    }
}

/// [`builtin_family_of`] for a type name.
pub fn builtin_type_family_of(name: &str) -> Option<&'static str> {
    if lookup(C11_TYPES, name).is_some() {
        Some("C11")
    } else if lookup(POSIX_TYPES, name).is_some() {
        Some("POSIX")
    } else {
        None
    }
}

/// The contract a shipped profile gives the function `name`.
pub fn profile_op(profile: Profile, name: &str) -> Option<ThreadOp> {
    match profile {
        Profile::Freertos => lookup(FREERTOS_OPS, name),
    }
}

fn profile_type(profile: Profile, name: &str) -> Option<ThreadTypeKind> {
    match profile {
        Profile::Freertos => lookup(FREERTOS_TYPES, name),
    }
}

/// The contract in force for the function `name`, and its family.
///
/// A C11 or POSIX name is asked `defined_by_project` first: when the project
/// defines the name itself, the call reaches that body, and only the
/// project's own declaration for it is in force. Otherwise C11, then POSIX
/// when read; a declaration of such a name does not apply to the library's
/// function. Any other name follows the selected profiles, then the
/// project's own declarations.
pub fn op_named(
    name: &str,
    defined_by_project: impl FnOnce() -> bool,
) -> Option<(Family, ThreadOp)> {
    let declarations = declared();
    if builtin_family_of(name).is_some() {
        if defined_by_project() {
            return declarations
                .functions
                .get(name)
                .map(|op| (Family::Project, *op));
        }
        if let Some(op) = lookup(C11_OPS, name) {
            return Some((Family::C11, op));
        }
        return declarations
            .posix
            .then(|| lookup(POSIX_OPS, name))
            .flatten()
            .map(|op| (Family::Posix, op));
    }
    for profile in &declarations.families {
        if let Some(op) = profile_op(*profile, name) {
            return Some((Family::Profile(*profile), op));
        }
    }
    declarations
        .functions
        .get(name)
        .map(|op| (Family::Project, *op))
}

/// Every function `declarations` give a contract, by name, in the order
/// [`op_named`] reads the families: C11, POSIX when read, the selected
/// profiles, then the project's own declarations. A project declaration of a
/// C11 or POSIX name is left out: it is in force only for a call that
/// reaches the project's own definition, which a name alone does not show.
pub fn functions_in_force(declarations: &ThreadDeclarations) -> Vec<(String, Family, ThreadOp)> {
    let posix: &[(&str, ThreadOp)] = if declarations.posix { POSIX_OPS } else { &[] };
    let builtin = C11_OPS
        .iter()
        .map(|(n, op)| (*n, Family::C11, *op))
        .chain(posix.iter().map(|(n, op)| (*n, Family::Posix, *op)));
    let profiles = declarations.families.iter().flat_map(|profile| {
        let table = match profile {
            Profile::Freertos => FREERTOS_OPS,
        };
        table
            .iter()
            .map(move |(n, op)| (*n, Family::Profile(*profile), *op))
    });
    let project = declarations
        .functions
        .iter()
        .filter(|(n, _)| builtin_family_of(n).is_none())
        .map(|(n, op)| (n.as_str(), Family::Project, *op));
    builtin
        .chain(profiles)
        .chain(project)
        .map(|(n, family, op)| (n.to_string(), family, op))
        .collect()
}

/// [`functions_in_force`] of `kind`.
pub fn functions_of_kind(
    declarations: &ThreadDeclarations,
    kind: ThreadOpKind,
) -> Vec<(String, Family, ThreadOp)> {
    functions_in_force(declarations)
        .into_iter()
        .filter(|(_, _, op)| op.op == kind)
        .collect()
}

/// What the type named `name` (after typedefs, if the caller resolved them)
/// holds, by the same families as [`op_named`].
pub fn type_kind(name: &str) -> Option<ThreadTypeKind> {
    let declarations = declared();
    lookup(C11_TYPES, name)
        .or_else(|| {
            declarations
                .posix
                .then(|| lookup(POSIX_TYPES, name))
                .flatten()
        })
        .or_else(|| {
            declarations
                .families
                .iter()
                .find_map(|p| profile_type(*p, name))
        })
        .or_else(|| declarations.types.get(name).copied())
}

/// One call that performs a thread-API operation.
#[derive(Debug, Clone)]
pub struct ThreadCall<'a> {
    /// The callee's name as written.
    pub name: String,
    /// The family whose contract the call follows.
    pub family: Family,
    /// The contract.
    pub op: ThreadOp,
    /// The call's arguments, in order.
    pub args: Vec<Node<'a>>,
}

impl<'a> ThreadCall<'a> {
    /// What the call does.
    pub fn kind(&self) -> ThreadOpKind {
        self.op.op
    }

    /// The argument the contract places `role` at, if it places it and the
    /// call has that many arguments.
    pub fn operand(&self, role: Role) -> Option<Node<'a>> {
        let position = self.op.position(role)?;
        self.args.get(position - 1).copied()
    }
}

/// The project's function definitions across every scanned file: the
/// prescan's function summaries, as a rule's `set_project_context` receives
/// them, scoped to the file being checked, with the macros some scanned
/// directive sets.
#[derive(Debug, Clone, Default)]
pub struct ProjectFunctions {
    summaries: ScopedTable<FunctionSummary>,
    /// [`ProjectContext::defined_macro_names`].
    defined_macros: Arc<HashSet<String>>,
    /// [`ProjectContext::undefined_macro_names`].
    undefined_macros: Arc<HashSet<String>>,
    /// [`ProjectContext::include_edges`].
    include_edges: Arc<HashMap<String, Vec<String>>>,
    /// [`ProjectContext::include_edges_beyond_search_path`].
    include_edges_beyond_search_path: Arc<HashMap<String, Vec<String>>>,
    /// The file being checked ([`ProjectFunctions::set_file`]).
    file: Option<PathBuf>,
    /// [`ProjectFunctions::reaches_unseen_header`], asked once per file.
    unseen_header: OnceCell<bool>,
    /// [`ProjectFunctions::definition_reaches_unseen_header`], by
    /// defining file.
    unseen_by_definition_file: RefCell<HashMap<String, bool>>,
}

impl ProjectFunctions {
    /// The project's functions as `context` holds them.
    pub fn of(context: &ProjectContext) -> Self {
        ProjectFunctions {
            summaries: context.function_summaries.clone(),
            defined_macros: Arc::clone(&context.defined_macro_names),
            undefined_macros: Arc::clone(&context.undefined_macro_names),
            include_edges: Arc::clone(&context.include_edges),
            include_edges_beyond_search_path: Arc::clone(&context.include_edges_beyond_search_path),
            file: None,
            unseen_header: OnceCell::new(),
            unseen_by_definition_file: RefCell::new(HashMap::new()),
        }
    }

    /// Name the file the calls asked about are in, as a rule's
    /// `set_file_path` receives it.
    pub fn set_file(&mut self, path: &Path) {
        self.file = Some(path.to_path_buf());
        self.unseen_header = OnceCell::new();
    }

    /// The prescan's function summaries, scoped to this file.
    pub fn summaries(&self) -> &ScopedTable<FunctionSummary> {
        &self.summaries
    }

    /// The summary `name` resolves to from this file.
    pub fn get(&self, name: &str) -> Option<&FunctionSummary> {
        self.summaries.get(name)
    }

    /// Whether a `#define` or `#undef` in some scanned file sets `name`, so
    /// that it is no build flag: no `-D` or `-U` undoes a directive.
    fn directive_sets(&self, name: &str) -> bool {
        self.defined_macros.contains(name) || self.undefined_macros.contains(name)
    }

    /// Whether the file being checked may include a header nothing in the
    /// scan shows ([`ProjectFunctions::unseen_from`]). `false` with no file
    /// named.
    fn reaches_unseen_header(&self) -> bool {
        *self.unseen_header.get_or_init(|| {
            self.file
                .as_deref()
                .is_some_and(|path| self.unseen_from(path))
        })
    }

    /// Whether the file a definition is in ([`DefinitionFacts::file`]) may
    /// include a header nothing in the scan shows, which may set the very
    /// flag its arms read (an autoconf `config.h` defining `HAVE_OWN_X`
    /// before `#ifdef HAVE_OWN_X`). A definition in a header outside the
    /// scan, whose file is not recorded, may too.
    ///
    /// [`DefinitionFacts::file`]: crate::analyze::function_summary::DefinitionFacts::file
    fn definition_reaches_unseen_header(&self, file: &str) -> bool {
        if file.is_empty() {
            return true;
        }
        if let Some(&known) = self.unseen_by_definition_file.borrow().get(file) {
            return known;
        }
        let unseen = self.unseen_from(Path::new(file));
        self.unseen_by_definition_file
            .borrow_mut()
            .insert(file.to_string(), unseen);
        unseen
    }

    /// Whether `path` may include a header nothing in the scan shows: a
    /// computed `#include`, or one that resolved to no file and names no
    /// file of the include closure nor a C standard or POSIX header
    /// ([`IncludeClosure`]). Such a header (a `config.h` outside the scan)
    /// may set any macro the file's conditionals read, so no macro there is
    /// known to be a build flag. A project's own header named like a
    /// standard one (a `signal.h` of its own outside the scan) is the
    /// limit of this: its spelling alone does not tell it from the
    /// system's. `false` when the include graph has no edge out of the
    /// file.
    fn unseen_from(&self, path: &Path) -> bool {
        let layers = [
            self.include_edges.as_ref(),
            self.include_edges_beyond_search_path.as_ref(),
        ];
        let Some(closure) = IncludeClosure::of_layers(&layers, path)
            .or_else(|| IncludeClosure::of_forced_includes(&layers))
        else {
            return false;
        };
        closure.any
            || closure.unresolved.iter().any(|spelling| {
                !is_standard_or_posix_header(spelling)
                    && !closure.files.iter().any(|f| {
                        f.strip_suffix(spelling.as_str())
                            .is_some_and(|dir| dir.ends_with('/'))
                    })
            })
    }
}

/// Whether `spelling` (an `#include` spelling, `/`-separated) names a
/// header of the C standard library or of POSIX: one that declares the
/// implementation's interfaces and sets none of a project's own macros.
/// POSIX's obsolescent `trace.h` and `stropts.h` are left out: a header of
/// either name is more often a project's own.
fn is_standard_or_posix_header(spelling: &str) -> bool {
    const HEADERS: &[&str] = &[
        // ISO C (C89 through C23).
        "assert.h",
        "complex.h",
        "ctype.h",
        "errno.h",
        "fenv.h",
        "float.h",
        "inttypes.h",
        "iso646.h",
        "limits.h",
        "locale.h",
        "math.h",
        "setjmp.h",
        "signal.h",
        "stdalign.h",
        "stdarg.h",
        "stdatomic.h",
        "stdbit.h",
        "stdbool.h",
        "stdckdint.h",
        "stddef.h",
        "stdint.h",
        "stdio.h",
        "stdlib.h",
        "stdnoreturn.h",
        "string.h",
        "tgmath.h",
        "threads.h",
        "time.h",
        "uchar.h",
        "wchar.h",
        "wctype.h",
        // POSIX.1-2017.
        "aio.h",
        "arpa/inet.h",
        "cpio.h",
        "dirent.h",
        "dlfcn.h",
        "fcntl.h",
        "fmtmsg.h",
        "fnmatch.h",
        "ftw.h",
        "glob.h",
        "grp.h",
        "iconv.h",
        "langinfo.h",
        "libgen.h",
        "monetary.h",
        "mqueue.h",
        "ndbm.h",
        "net/if.h",
        "netdb.h",
        "netinet/in.h",
        "netinet/tcp.h",
        "nl_types.h",
        "poll.h",
        "pthread.h",
        "pwd.h",
        "regex.h",
        "sched.h",
        "search.h",
        "semaphore.h",
        "spawn.h",
        "strings.h",
        "sys/ipc.h",
        "sys/mman.h",
        "sys/msg.h",
        "sys/resource.h",
        "sys/select.h",
        "sys/sem.h",
        "sys/shm.h",
        "sys/socket.h",
        "sys/stat.h",
        "sys/statvfs.h",
        "sys/time.h",
        "sys/times.h",
        "sys/types.h",
        "sys/uio.h",
        "sys/un.h",
        "sys/utsname.h",
        "sys/wait.h",
        "syslog.h",
        "tar.h",
        "termios.h",
        "ulimit.h",
        "unistd.h",
        "utime.h",
        "utmpx.h",
        "wordexp.h",
    ];
    HEADERS.contains(&spelling)
}

/// The thread-API operation `call` (a `call_expression`) performs, or `None`
/// when its callee is not a plain name, does not resolve to a function, or
/// matches no contract in force. `project` holds the definitions in other
/// files, for a C11 or POSIX name the project defines itself
/// ([`op_named`]); `None` reads this file's alone.
pub fn thread_op<'a>(
    call: &Node<'a>,
    source: &str,
    project: Option<&ProjectFunctions>,
) -> Option<ThreadCall<'a>> {
    if call.kind() != "call_expression" {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    if callee.kind() != "identifier" {
        return None;
    }
    let name = get_node_text(&callee, source);
    let (family, op) = op_named(name, || project_may_supply(call, name, source, project))?;
    if !names_a_function(&callee, name, source) {
        return None;
    }
    let args: Vec<Node<'a>> = call
        .child_by_field_name("arguments")
        .map(|list| {
            list.child_nodes()
                .filter(|n| n.is_named() && n.kind() != "comment")
                .collect()
        })
        .unwrap_or_default();
    if op.arity.is_some_and(|arity| arity != args.len()) {
        return None;
    }
    Some(ThreadCall {
        name: name.to_string(),
        family,
        op,
        args,
    })
}

/// [`thread_op`] for the call, when it performs `kind`.
pub fn thread_op_of_kind<'a>(
    call: &Node<'a>,
    source: &str,
    project: Option<&ProjectFunctions>,
    kind: ThreadOpKind,
) -> Option<ThreadCall<'a>> {
    thread_op(call, source, project).filter(|c| c.kind() == kind)
}

/// The library function `call` (a `call_expression`) calls: its callee's
/// name, when that is a plain name that resolves to a function (not an
/// object holding a pointer, ADR-0006) and the project does not supply a
/// function of that name for this call to reach ([`project_may_supply`]).
/// `None` when the project may supply the function itself. The same test
/// the thread-API contracts take, for a rule that asks what a standard
/// function does (blocks, for instance).
pub fn library_call<'a>(
    call: &Node,
    source: &'a str,
    project: Option<&ProjectFunctions>,
) -> Option<&'a str> {
    let callee = call.child_by_field_name("function")?;
    if callee.kind() != "identifier" {
        return None;
    }
    let name = get_node_text(&callee, source);
    (!project_may_supply(call, name, source, project) && names_a_function(&callee, name, source))
        .then_some(name)
}

/// Whether the project may supply `name` to `call` itself, so that a
/// contract of the library's function cannot be read into the call: a
/// macro of that name in force at the call, or any definition of it the
/// call could link against, unless some build is shown to compile the call
/// without every one of them ([`some_build_lacks`]). A definition this file
/// or another one has under `#ifdef TESTING`, where `TESTING` is a build
/// flag no scanned directive sets, leaves the build without it calling the
/// library (ADR-0010); one under a condition nothing reads, or in every
/// build of its own file, may be the one every build links, and the call
/// is left to it, as when any definition hid the library.
fn project_may_supply(
    call: &Node,
    name: &str,
    source: &str,
    project: Option<&ProjectFunctions>,
) -> bool {
    let root = root_of(call);
    let file = FileDefinitions::of(&root, source);
    if file.macro_replaces(&root, call, name, source) {
        return true;
    }
    let summary = project.and_then(|p| p.get(name));
    // A definition's build flags, less the macros a header the prescan
    // read after the definition's own file sets by a directive; none at
    // all where that file may include a header the scan cannot see.
    let flags = |d: &DefinitionFacts| -> Vec<(String, bool)> {
        match project {
            Some(p) if !d.exclusions.is_empty() => {
                if p.definition_reaches_unseen_header(&d.file) {
                    Vec::new()
                } else {
                    d.exclusions
                        .iter()
                        .filter(|(n, _)| !p.directive_sets(n))
                        .cloned()
                        .collect()
                }
            }
            _ => d.exclusions.clone(),
        }
    };
    // The build flags the prescan found no directive setting, across the
    // project, among the terms of this name's definitions.
    let free: Option<HashSet<String>> = summary.map(|s| {
        s.definitions
            .iter()
            .flat_map(|d| flags(d).into_iter().map(|(n, _)| n))
            .collect()
    });
    let mut found = false;
    let mut definitions: Vec<Vec<(String, bool)>> = Vec::new();
    for site in file.sites.get(name).into_iter().flatten() {
        found = true;
        if let Some(mut terms) = file.exclusions(&root, site, source) {
            if let Some(free) = &free {
                terms.retain(|(n, _)| free.contains(n));
            }
            definitions.push(terms);
        }
    }
    if let Some(summary) = summary {
        if summary.definitions.is_empty() && !summary.has_internal_linkage {
            found = true;
            definitions.push(Vec::new());
        }
        for d in summary.definitions.iter().filter(|d| !d.internal_linkage) {
            found = true;
            if !d.never_built {
                definitions.push(flags(d));
            }
        }
    }
    let at = CallArms::of(call, source);
    // A build the search chooses compiles the call only where the call's
    // arms are terms through and through: under `#if defined(A) ||
    // defined(B)`, or the `#else` of `#if defined(A) && defined(B)`, the
    // terms the arm requires leave room for a build without the call. And
    // only where each term is a build flag: a macro some scanned directive
    // sets may be tied to the very flag that leaves a definition out
    // (`#ifndef HAVE_SIGNAL` / `#define NO_SIGNAL` / `#else` the project's
    // own `signal`), and a build setting it the other way does not exist.
    let directive_set = at.fixed.iter().any(|(n, _)| {
        file.directive_sets(n, source) || project.is_some_and(|p| p.directive_sets(n))
    });
    // A header nothing in the scan shows may set them too.
    let unseen = project.is_some_and(ProjectFunctions::reaches_unseen_header);
    found
        && (!at.expressed || directive_set || unseen || !some_build_lacks(&definitions, &at.fixed))
}

/// Whether some build compiles a call whose arms fix `fixed` without any
/// of `definitions`, each given by the build flags that, set the other
/// way, leave it out ([`DefinitionFacts::exclusions`]): one choice of those
/// flags, consistent with `fixed`, that leaves every definition out. A
/// definition with no such flag is in every build the call is, as far as
/// anything here can show. The search gives up, answering `false`, after
/// [`EXCLUSION_STEPS`] choices.
fn some_build_lacks(definitions: &[Vec<(String, bool)>], fixed: &HashSet<(String, bool)>) -> bool {
    let mut flags: HashMap<&str, bool> = HashMap::new();
    for (name, defined) in fixed {
        if flags.insert(name.as_str(), *defined) == Some(!defined) {
            return false;
        }
    }
    let mut order: Vec<&[(String, bool)]> = definitions.iter().map(Vec::as_slice).collect();
    order.sort_by_key(|d| d.len());
    let mut steps = EXCLUSION_STEPS;
    leave_out(&order, &mut flags, &mut steps)
}

/// Choices [`some_build_lacks`] tries before it gives up.
const EXCLUSION_STEPS: usize = 4096;

fn leave_out<'d>(
    definitions: &[&'d [(String, bool)]],
    flags: &mut HashMap<&'d str, bool>,
    steps: &mut usize,
) -> bool {
    let Some((first, rest)) = definitions.split_first() else {
        return true;
    };
    if first
        .iter()
        .any(|(name, defined)| flags.get(name.as_str()) == Some(&!defined))
    {
        return leave_out(rest, flags, steps);
    }
    for (name, defined) in first.iter() {
        if *steps == 0 {
            return false;
        }
        *steps -= 1;
        if flags.contains_key(name.as_str()) {
            continue;
        }
        flags.insert(name.as_str(), !defined);
        if leave_out(rest, flags, steps) {
            return true;
        }
        flags.remove(name.as_str());
    }
    false
}

/// Which builds of its own file compile a file-scope definition
/// ([`FileBuilds::definition`]).
pub struct DefinitionBuilds {
    /// [`DefinitionFacts::every_build`].
    pub every_build: bool,
    /// [`DefinitionFacts::never_built`].
    pub never_built: bool,
    /// [`DefinitionFacts::exclusions`], before the prescan drops the macros
    /// other files set.
    pub exclusions: Vec<(String, bool)>,
}

/// One file's definitions, looked up on its first definition and kept for
/// the rest ([`FileBuilds::definition`]). Finding the file's table compares
/// the whole text with each kept text, so a lookup per definition would make
/// the prescan quadratic in a file of many functions. Hold one per text.
#[derive(Default)]
pub struct FileBuilds {
    file: OnceCell<Rc<FileDefinitions>>,
}

impl FileBuilds {
    /// Which builds of its own file compile `definition`, a file-scope item
    /// of `source`, as the prescan records them for a call in another file
    /// ([`DefinitionFacts`]).
    pub fn definition(&self, definition: &Node, source: &str) -> DefinitionBuilds {
        let root = root_of(definition);
        let file = self.file.get_or_init(|| FileDefinitions::of(&root, source));
        let site = DefinitionSite {
            line: definition.start_position().row + 1,
            levels: enclosing_arms(definition, source)
                .into_iter()
                .map(DefinitionArm::of)
                .collect(),
        };
        let exclusions = file.exclusions(&root, &site, source);
        DefinitionBuilds {
            every_build: file.every_build(&root, &site, source),
            never_built: exclusions.is_none(),
            exclusions: exclusions.unwrap_or_default(),
        }
    }
}

/// The root of the tree holding `node`.
fn root_of<'t>(node: &Node<'t>) -> Node<'t> {
    let mut root = *node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    root
}

/// Whether `call` (a `call_expression` whose callee is a plain name) reaches
/// the library function `target`: [`library_call`] when the callee is
/// spelled `target`, and for a callee a macro alias resolves to `target`
/// (`#define SYSTEM system`), the same test of `target` at the call, with
/// the callee spelled through the alias. A function the file or another
/// scanned file defines under `target`, or a macro of that name in force
/// at the call, is the project's own (ADR-0006).
pub fn reaches_library_function(
    call: &Node,
    target: &str,
    source: &str,
    project: Option<&ProjectFunctions>,
) -> bool {
    let Some(callee) = call.child_by_field_name("function") else {
        return false;
    };
    if callee.kind() != "identifier" {
        return false;
    }
    let spelled = get_node_text(&callee, source);
    let shadowed = file_defines(call, target, source)
        || project.is_some_and(|p| defined_elsewhere(p, target, call, source));
    !shadowed && names_a_function(&callee, spelled, source)
}

/// Whether a scanned file defines `name` with external linkage where
/// `call` is compiled, so the call reaches it. Another file's `static`
/// definition is that file's alone: a call here still reaches the library
/// (ADR-0006). This file's own definitions are also [`file_defines`]'.
///
/// The definition must be in every build that compiles the call (ADR-0010):
/// one its own file compiles in every build
/// ([`DefinitionFacts::every_build`]), one whose arms the call's own arms
/// already fix (none, for a definition no `#if` constrains;
/// `CONFIG_OWN_SIGNAL` defined, for a call under the same `#ifdef`), or a
/// pair of definitions in the two arms of one `#ifdef`. A definition only
/// where some macro is defined (a test double under `#ifdef TESTING`) leaves
/// the library's function in every other build, and one under a condition
/// no term expresses (`#if LEVEL > 2`) covers only a call under the same
/// condition. A definition in a header is compiled only where something
/// includes it, perhaps only under `#ifdef TESTING`, so it covers nothing
/// here.
fn defined_elsewhere(project: &ProjectFunctions, name: &str, call: &Node, source: &str) -> bool {
    let Some(summary) = project.get(name) else {
        return false;
    };
    if summary.definitions.is_empty() {
        return !summary.has_internal_linkage;
    }
    let at = CallArms::of(call, source);
    let linked: Vec<&DefinitionFacts> = summary
        .definitions
        .iter()
        .filter(|d| !d.internal_linkage && !d.in_header)
        .collect();
    if linked.iter().any(|d| d.every_build) {
        return true;
    }
    let usable: Vec<&[(String, bool)]> = linked
        .iter()
        .filter(|d| {
            d.unread_conditions
                .iter()
                .all(|c| at.conditions.contains(c.as_str()))
        })
        .map(|d| d.arms.as_slice())
        .collect();
    usable.iter().any(|arms| at.fixes(arms))
        || usable
            .iter()
            .any(|a| usable.iter().any(|b| complementary(a, b, &at)))
}

/// Whether the arm sets `a` and `b` differ only in one macro, defined in one
/// and undefined in the other, with every term they share fixed at the call:
/// the two arms of one `#ifdef`, between them in every build the call is.
fn complementary(a: &[(String, bool)], b: &[(String, bool)], at: &CallArms) -> bool {
    let only_a: Vec<&(String, bool)> = a.iter().filter(|t| !b.contains(t)).collect();
    let only_b: Vec<&(String, bool)> = b.iter().filter(|t| !a.contains(t)).collect();
    let split = matches!(
        (only_a.as_slice(), only_b.as_slice()),
        ([(m, d)], [(n, e)]) if m == n && d != e
    );
    split
        && at.fixes(
            &a.iter()
                .filter(|t| b.contains(t))
                .cloned()
                .collect::<Vec<_>>(),
        )
}

/// The preprocessor arms a call sits in ([`enclosing_arms`]), as a
/// definition's arms are judged against them.
struct CallArms {
    /// The byte range of each arm holding the call.
    arms: HashSet<(usize, usize)>,
    /// The terms every build compiling the call has
    /// ([`EnclosingArm::required`]).
    fixed: HashSet<(String, bool)>,
    /// The condition texts of first arms holding the call that no term
    /// expresses.
    conditions: HashSet<String>,
    /// Whether the terms of every arm holding the call express it whole
    /// ([`EnclosingArm::terms`]), so that `fixed` holds in a build exactly
    /// when the call is compiled.
    expressed: bool,
}

impl CallArms {
    fn of(call: &Node, source: &str) -> Self {
        let mut at = CallArms {
            arms: HashSet::new(),
            fixed: HashSet::new(),
            conditions: HashSet::new(),
            expressed: true,
        };
        for level in enclosing_arms(call, source) {
            match &level.terms {
                Some(terms) => at.fixed.extend(terms.iter().cloned()),
                None => at.expressed = false,
            }
            at.arms.insert(byte_range(&level.arm));
            at.fixed.extend(level.required);
            at.conditions.extend(level.condition);
        }
        at
    }

    /// Whether every build compiling the call has the macro states `terms`.
    fn fixes(&self, terms: &[(String, bool)]) -> bool {
        terms.iter().all(|t| self.fixed.contains(t))
    }
}

fn byte_range(node: &Node) -> (usize, usize) {
    (node.start_byte(), node.end_byte())
}

/// Whether the file holding `node` defines the function `name` itself: a
/// definition by that name, with any linkage, or a `static` declaration of
/// one (whose definition must follow in this file). A plain prototype still
/// declares the library's function. File-scope declarations only, through
/// preprocessor groups, never into a body. A macro of that name in force
/// at `node` is the project's own definition too ([`macro_replaces`]).
///
/// What the file defines is read once per text ([`FileDefinitions`]); a
/// call asks a table, not the tree.
fn file_defines(node: &Node, name: &str, source: &str) -> bool {
    let root = root_of(node);
    let file = FileDefinitions::of(&root, source);
    file.macro_replaces(&root, node, name, source)
        || file.functions.contains(name)
        || file.covers(&root, node, name, source)
}

/// The functions `root`'s file defines, or declares `static`, at file scope in
/// every build (ADR-0010): outside any conditional group, under an include
/// guard, or in every live arm of a group. One defined only in some arms (a
/// test double under `#ifdef TESTING`) leaves the other arms' calls to the
/// library function. An arm is dead only where the file itself proves it
/// ([`ProvenDead`]): `#if 0`, or `#ifdef X` after `#undef X`. A platform
/// macro is no proof (ADR-0010 Decisions 2 and 3), so `#ifndef _WIN32`
/// leaves a Windows build calling the library.
fn functions_in_every_build(root: &Node, source: &str, dead: &ProvenDead) -> HashSet<String> {
    region_functions(root, source, dead)
}

/// The lines (1-based, inclusive ranges) of `source` the file itself proves
/// are never compiled ([`file_proven_dead_lines`]), with the macro names
/// the file sets by a directive: a condition on any other name is a build
/// flag the file cannot decide, so asking the scanner about it is skipped.
struct ProvenDead {
    lines: Vec<(usize, usize)>,
    set: HashSet<String>,
    /// For each probe the file needs ([`Probe`]), by where it goes, whether
    /// the file proves it dead: all of them asked of the scanner at once,
    /// in one copy of the text, on the first question.
    probes: OnceCell<HashMap<(usize, Probe), bool>>,
}

/// What [`ProvenDead::probe`] puts at a byte of the text: an item alone (in an
/// arm with none), or an `#else` and an item (before an `#endif` with no
/// `#else` before it).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Probe {
    Item,
    Else,
}

impl ProvenDead {
    fn of(source: &str) -> Self {
        let mut set = HashSet::new();
        crate::utility::cert_c::ast_utils::collect_defined_macro_names(source, &mut set);
        crate::utility::cert_c::ast_utils::collect_undefined_macro_names(source, &mut set);
        ProvenDead {
            lines: file_proven_dead_lines(source),
            set,
            probes: OnceCell::new(),
        }
    }

    /// Whether the file proves the probe `probe` at byte `at` dead, for a
    /// node of the tree rooted at `root`. Every probe of the file is put
    /// into one copy of the text and the scanner asked once
    /// ([`all_probes`]): each only adds an arm or an item, which decides
    /// no other condition, so the answers are those of one probe at a time
    /// without a scan per group.
    fn probe(&self, root: &Node, source: &str, at: usize, probe: Probe) -> bool {
        let probes = self.probes.get_or_init(|| {
            let mut wanted = Vec::new();
            all_probes(root, source, self, &mut wanted);
            probes_dead(source, wanted)
        });
        match probes.get(&(at, probe)) {
            Some(&dead) => dead,
            None => probes_dead(source, vec![(at, probe)])[&(at, probe)],
        }
    }

    fn contains_line(&self, line: usize) -> bool {
        self.lines.iter().any(|&(s, e)| line >= s && line <= e)
    }

    fn contains_node(&self, node: &Node) -> bool {
        self.contains_line(node.start_position().row + 1)
    }

    /// Whether the file could decide some condition of the group opened by
    /// `group`: one naming a macro the file sets, or one with a number in
    /// it (`#if 1`; not the digits of a name such as `CFG_2`). Only then can the scanner prove an arm of it dead that
    /// has nothing in it to look up.
    fn may_decide(&self, group: &Node, source: &str) -> bool {
        let mut arm = Some(*group);
        while let Some(current) = arm {
            let condition = current
                .child_by_field_name("condition")
                .or_else(|| current.child_by_field_name("name"))
                .map_or("", |c| get_node_text(&c, source));
            if condition
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(|word| {
                    word.starts_with(|c: char| c.is_ascii_digit()) || self.set.contains(word)
                })
            {
                return true;
            }
            arm = current.child_by_field_name("alternative");
        }
        false
    }
}

/// [`functions_in_every_build`] of the items directly in `region`: a file, an
/// include guard, or one arm of a conditional group.
fn region_functions(region: &Node, source: &str, dead: &ProvenDead) -> HashSet<String> {
    let mut functions = HashSet::new();
    for child in region.child_nodes() {
        match child.kind() {
            "function_definition" => {
                if let Some(declarator) = child.child_by_field_name("declarator") {
                    functions.extend(
                        function_names(&declarator, source)
                            .into_iter()
                            .map(String::from),
                    );
                }
            }
            "declaration"
                if child.child_nodes().any(|c| {
                    c.kind() == "storage_class_specifier"
                        && get_node_text(&c, source).trim() == "static"
                }) =>
            {
                functions.extend(function_names(&child, source).into_iter().map(String::from));
            }
            "preproc_if" | "preproc_ifdef" if is_include_guard(&child, source) => {
                functions.extend(region_functions(&child, source, dead));
            }
            "preproc_if" | "preproc_ifdef" => {
                functions.extend(group_functions(&child, source, dead));
            }
            _ => {}
        }
    }
    functions
}

/// The functions every live arm of the conditional group opened by `group`
/// defines. A group without `#else` has an empty arm, where the condition is
/// false.
fn group_functions(group: &Node, source: &str, dead: &ProvenDead) -> HashSet<String> {
    let mut common: Option<HashSet<String>> = None;
    let mut arm = Some(*group);
    let mut has_else = false;
    while let Some(current) = arm {
        has_else |= current.kind() == "preproc_else";
        if !arm_is_dead(group, &current, source, dead) {
            let defined = region_functions(&current, source, dead);
            common = Some(match common {
                Some(common) => common.intersection(&defined).cloned().collect(),
                None => defined,
            });
        }
        arm = current.child_by_field_name("alternative");
    }
    let common = common.unwrap_or_default();
    if common.is_empty() || has_else || missing_else_is_dead(group, source, dead) {
        return common;
    }
    HashSet::new()
}

/// One conditional group around a file-scope definition
/// ([`EnclosingArm`]), by byte range, so a table kept per text answers for
/// any tree of it.
#[derive(Clone)]
struct DefinitionArm {
    group: (usize, usize),
    arm: (usize, usize),
    terms: Option<Vec<(String, bool)>>,
    required: Vec<(String, bool)>,
    condition: Option<String>,
}

/// One file-scope item defining, or declaring `static`, a function: its
/// first line, and the arms around it ([`DefinitionArm`]), innermost first.
#[derive(Clone)]
struct DefinitionSite {
    line: usize,
    levels: Vec<DefinitionArm>,
}

impl DefinitionArm {
    fn of(level: EnclosingArm) -> Self {
        DefinitionArm {
            group: byte_range(&level.group),
            arm: byte_range(&level.arm),
            terms: level.terms,
            required: level.required,
            condition: level.condition,
        }
    }
}

/// For each name `root`'s file defines, or declares `static`, as a function
/// at file scope, through preprocessor groups: the arms around each item.
fn definition_sites(root: &Node, source: &str) -> HashMap<String, Vec<DefinitionSite>> {
    let mut sites: HashMap<String, Vec<DefinitionSite>> = HashMap::new();
    let mut stack = vec![*root];
    while let Some(scope) = stack.pop() {
        for child in scope.child_nodes() {
            let names = match child.kind() {
                "function_definition" => child
                    .child_by_field_name("declarator")
                    .map(|d| function_names(&d, source))
                    .unwrap_or_default(),
                "declaration"
                    if child.child_nodes().any(|c| {
                        c.kind() == "storage_class_specifier"
                            && get_node_text(&c, source).trim() == "static"
                    }) =>
                {
                    function_names(&child, source)
                }
                kind if kind.starts_with("preproc_") => {
                    stack.push(child);
                    continue;
                }
                _ => continue,
            };
            if names.is_empty() {
                continue;
            }
            let site = DefinitionSite {
                line: child.start_position().row + 1,
                levels: enclosing_arms(&child, source)
                    .into_iter()
                    .map(DefinitionArm::of)
                    .collect(),
            };
            for name in names {
                sites
                    .entry(name.to_string())
                    .or_default()
                    .push(site.clone());
            }
        }
    }
    sites
}

/// The `preproc_if`/`preproc_ifdef` of `root`'s tree spanning `range`.
fn group_at<'t>(root: &Node<'t>, range: (usize, usize)) -> Option<Node<'t>> {
    let mut node = root.descendant_for_byte_range(range.0, range.1)?;
    loop {
        if byte_range(&node) == range && matches!(node.kind(), "preproc_if" | "preproc_ifdef") {
            return Some(node);
        }
        node = node.parent()?;
    }
}

/// Whether the file proves the `#else` that `group` lacks dead: its
/// condition holds in every build the file allows (`#define USE_SHIM 1`
/// before `#ifdef USE_SHIM`, `#if 1`). Asked of the scanner with an `#else`
/// and one item put before the group's `#endif`, when the file could decide
/// the condition at all ([`ProvenDead::may_decide`]).
fn missing_else_is_dead(group: &Node, source: &str, dead: &ProvenDead) -> bool {
    if !dead.may_decide(group, source) {
        return false;
    }
    let Some(at) = else_probe_at(group, source) else {
        return false;
    };
    dead.probe(&root_of(group), source, at, Probe::Else)
}

/// Where an `#else` goes in the group opened by `group`, which has none:
/// the start of its `#endif`'s line, so the `#else` is a directive of its
/// own.
fn else_probe_at(group: &Node, source: &str) -> Option<usize> {
    let endif = group.child_nodes().find(|c| c.kind() == "#endif")?;
    Some(
        source[..endif.start_byte()]
            .rfind('\n')
            .map_or(0, |n| n + 1),
    )
}

/// Where an item goes in the arm `arm`, which has none: the start of the
/// line after its directive.
fn item_probe_at(arm: &Node, source: &str) -> Option<usize> {
    let directive_end = arm
        .child_by_field_name("condition")
        .or_else(|| arm.child_by_field_name("name"))
        .map_or(arm.start_byte(), |c| c.end_byte());
    let newline = source[directive_end..].find('\n')?;
    Some(directive_end + newline + 1)
}

/// The items of the arm `arm` (not its directive, condition, comments or
/// the arms after it).
fn arm_items<'t>(arm: &Node<'t>) -> Vec<Node<'t>> {
    let alternative = arm.child_by_field_name("alternative");
    let mut cursor = arm.walk();
    arm.named_children(&mut cursor)
        .filter(|c| {
            Some(*c) != alternative
                && Some(*c) != arm.child_by_field_name("condition")
                && Some(*c) != arm.child_by_field_name("name")
                && c.kind() != "comment"
        })
        .collect()
}

/// Every probe [`missing_else_is_dead`] and [`arm_is_dead`] may ask about
/// under `node`: in each group the file could decide
/// ([`ProvenDead::may_decide`]), an item in each empty arm, and an `#else`
/// where it has none.
fn all_probes(node: &Node, source: &str, dead: &ProvenDead, wanted: &mut Vec<(usize, Probe)>) {
    for child in node.child_nodes() {
        if matches!(child.kind(), "preproc_if" | "preproc_ifdef") && dead.may_decide(&child, source)
        {
            let mut arm = Some(child);
            let mut has_else = false;
            while let Some(current) = arm {
                has_else |= current.kind() == "preproc_else";
                if arm_items(&current).is_empty() {
                    wanted.extend(item_probe_at(&current, source).map(|at| (at, Probe::Item)));
                }
                arm = current.child_by_field_name("alternative");
            }
            if !has_else {
                wanted.extend(else_probe_at(&child, source).map(|at| (at, Probe::Else)));
            }
        }
        all_probes(&child, source, dead, wanted);
    }
}

/// Whether the file proves each probe in `wanted` dead, all put into one
/// copy of `source` ([`file_proven_dead_lines`]).
fn probes_dead(source: &str, mut wanted: Vec<(usize, Probe)>) -> HashMap<(usize, Probe), bool> {
    wanted.sort_unstable();
    wanted.dedup();
    let mut probed = String::with_capacity(source.len() + wanted.len() * 24);
    let mut lines = Vec::with_capacity(wanted.len());
    let mut copied = 0;
    let mut line = 1;
    for &(at, probe) in &wanted {
        line += source[copied..at].matches('\n').count();
        probed.push_str(&source[copied..at]);
        copied = at;
        if probe == Probe::Else {
            probed.push_str("#else\n");
            line += 1;
        }
        probed.push_str("int probe;\n");
        lines.push(line);
        line += 1;
    }
    probed.push_str(&source[copied..]);
    let dead = file_proven_dead_lines(&probed);
    wanted
        .into_iter()
        .zip(lines)
        .map(|(key, line)| (key, dead.iter().any(|&(s, e)| line >= s && line <= e)))
        .collect()
}

/// Whether every item of the arm `arm` of the group opened by `group` (not
/// its directive, condition or the arms after it) sits in a region the file
/// proves dead ([`ProvenDead`]). An arm with no item is asked of the
/// scanner with one item put at its start (`#if 0` right before `#else`),
/// when the file could decide the group's conditions at all.
fn arm_is_dead(group: &Node, arm: &Node, source: &str, dead: &ProvenDead) -> bool {
    let items = arm_items(arm);
    if items.is_empty() {
        if !dead.may_decide(group, source) {
            return false;
        }
        let Some(at) = item_probe_at(arm, source) else {
            return false;
        };
        return dead.probe(&root_of(group), source, at, Probe::Item);
    }
    items.iter().all(|item| dead.contains_node(item))
}

/// The definitions of one file that [`file_defines`] asks about: the
/// functions it defines at file scope, and the macro directives
/// [`macro_replaces`] reads, built from the text and its tree on the first
/// question and kept per thread ([`FILE_DEFINITIONS`]).
struct FileDefinitions {
    /// Each name a file-scope `function_definition`'s declarator, or a
    /// file-scope `static` declaration, declares as a function
    /// ([`declares_function`]) in every build of the file
    /// ([`functions_in_every_build`]).
    functions: HashSet<String>,
    /// For each name the file defines or declares `static` as a function
    /// at file scope, each such item and the conditional arms around it
    /// ([`DefinitionSite`]), for [`FileDefinitions::covers`] and
    /// [`FileDefinitions::exclusions`].
    sites: HashMap<String, Vec<DefinitionSite>>,
    /// Whether each arm (by byte range) is the only live arm of its group,
    /// asked on the first call that needs it.
    only_live: RefCell<HashMap<(usize, usize), bool>>,
    /// What the file proves dead ([`ProvenDead`]).
    dead: ProvenDead,
    /// Whether the text names each name asked about right after a
    /// `define` ([`named_after_define`]).
    named: RefCell<HashMap<String, bool>>,
    /// The directives, built on the first name the text names after a
    /// `define`.
    directives: OnceCell<MacroDirectives>,
    /// Every name a `#define` or `#undef` of the file sets, built on the
    /// first question ([`FileDefinitions::directive_sets`]).
    directive_names: OnceCell<HashSet<String>>,
}

/// The `#define`s and `#undef`s of one file, by name, in the order
/// [`macro_replaces`] reads them.
struct MacroDirectives {
    /// For each directive in tree order, the greatest start byte of it
    /// and every one before it: the first directive at or after a node is
    /// where a reading in tree order stops.
    reach: Vec<usize>,
    /// For each name, the live directives that decide whether a macro of
    /// that name is in force after them, by index in tree order: `true`
    /// after a `#define` that replaces the name, `false` after one whose
    /// replacement names itself and after an `#undef`.
    by_name: HashMap<String, Vec<(usize, bool)>>,
    /// [`collect_conditional_macro_names`] of the text.
    conditional: HashSet<String>,
}

/// Texts [`FILE_DEFINITIONS`] keeps before it drops the oldest.
const FILE_DEFINITIONS_KEPT: usize = 4;

thread_local! {
    /// The [`FileDefinitions`] of the texts read last on this thread, each
    /// with its text's [`SourceIdentity`]: a reparse or another file can
    /// reuse a buffer's address.
    static FILE_DEFINITIONS: RefCell<Vec<(SourceIdentity, Rc<FileDefinitions>)>> =
        const { RefCell::new(Vec::new()) };
}

#[cfg(test)]
thread_local! {
    /// How many times this thread built a [`FileDefinitions`] table and a
    /// [`MacroDirectives`] table.
    static DEFINITION_BUILDS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

impl FileDefinitions {
    /// The definitions of the file `root` was parsed from, built on the
    /// first question about its text.
    fn of(root: &Node, source: &str) -> Rc<FileDefinitions> {
        if let Some(found) = FILE_DEFINITIONS.with(|kept| {
            kept.borrow()
                .iter()
                .find(|(text, _)| text.is(source))
                .map(|(_, f)| f.clone())
        }) {
            return found;
        }
        let built = Rc::new(Self::build(root, source));
        FILE_DEFINITIONS.with(|kept| {
            let mut kept = kept.borrow_mut();
            if kept.len() >= FILE_DEFINITIONS_KEPT {
                kept.remove(0);
            }
            kept.push((SourceIdentity::of(source), built.clone()));
        });
        built
    }

    fn build(root: &Node, source: &str) -> FileDefinitions {
        #[cfg(test)]
        DEFINITION_BUILDS.with(|n| n.set((n.get().0 + 1, n.get().1)));
        let dead = ProvenDead::of(source);
        let functions = functions_in_every_build(root, source, &dead);
        FileDefinitions {
            functions,
            sites: definition_sites(root, source),
            only_live: RefCell::new(HashMap::new()),
            dead,
            named: RefCell::new(HashMap::new()),
            directives: OnceCell::new(),
            directive_names: OnceCell::new(),
        }
    }

    /// Whether a `#define` or `#undef` of this file sets `name`, so that it
    /// is no build flag here, whatever the prescan saw.
    fn directive_sets(&self, name: &str, source: &str) -> bool {
        self.directive_names
            .get_or_init(|| {
                let mut names = HashSet::new();
                collect_defined_macro_names(source, &mut names);
                collect_undefined_macro_names(source, &mut names);
                names
            })
            .contains(name)
    }

    /// Whether a definition of `name` in this file is compiled in every
    /// build that compiles `call` (ADR-0010): each conditional around it
    /// holds the call in the same arm (a whole file wrapped in
    /// `#ifdef CONFIG_X`), has an arm whose terms the call's own arms
    /// already fix, or spells the same unread condition as one around the
    /// call, or the file proves its arm the only live one (`#define X 1`
    /// before `#ifdef X`).
    fn covers(&self, root: &Node, call: &Node, name: &str, source: &str) -> bool {
        let Some(sites) = self.sites.get(name) else {
            return false;
        };
        let at = CallArms::of(call, source);
        sites.iter().any(|site| {
            !self.dead.contains_line(site.line)
                && site.levels.iter().all(|level| {
                    at.arms.contains(&level.arm)
                        || level.terms.as_deref().is_some_and(|t| at.fixes(t))
                        || level
                            .condition
                            .as_ref()
                            .is_some_and(|c| at.conditions.contains(c))
                        || self.only_live_arm(root, level, source)
                })
        })
    }

    /// The build flags that, each set against the way `site`'s arms need
    /// it, leave the item out of the file's build
    /// ([`DefinitionFacts::exclusions`]), or `None` when the file proves the
    /// item never compiled. An arm the file proves the only live one of its
    /// group gives none, nor does a macro the file itself sets: the file,
    /// not the build, decides it.
    fn exclusions(
        &self,
        root: &Node,
        site: &DefinitionSite,
        source: &str,
    ) -> Option<Vec<(String, bool)>> {
        if self.dead.contains_line(site.line) {
            return None;
        }
        let mut out = Vec::new();
        for level in &site.levels {
            if self.only_live_arm(root, level, source) {
                continue;
            }
            out.extend(
                level
                    .required
                    .iter()
                    .filter(|(name, _)| !self.dead.set.contains(name))
                    .cloned(),
            );
        }
        out.sort();
        out.dedup();
        Some(out)
    }

    /// Whether the file compiles `site`'s item in every build: each arm
    /// around it is the only live one of its group.
    fn every_build(&self, root: &Node, site: &DefinitionSite, source: &str) -> bool {
        !self.dead.contains_line(site.line)
            && site
                .levels
                .iter()
                .all(|level| self.only_live_arm(root, level, source))
    }

    /// Whether `level`'s arm is the only arm of its group the file leaves
    /// live: every other arm, and a missing `#else`, is dead.
    fn only_live_arm(&self, root: &Node, level: &DefinitionArm, source: &str) -> bool {
        if let Some(&known) = self.only_live.borrow().get(&level.arm) {
            return known;
        }
        let dead = &self.dead;
        let only = group_at(root, level.group).is_some_and(|group| {
            let mut arm = Some(group);
            let mut has_else = false;
            let mut others_dead = true;
            while let Some(current) = arm {
                has_else |= current.kind() == "preproc_else";
                if byte_range(&current) != level.arm {
                    others_dead &= arm_is_dead(&group, &current, source, dead);
                }
                arm = current.child_by_field_name("alternative");
            }
            others_dead && (has_else || missing_else_is_dead(&group, source, dead))
        });
        self.only_live.borrow_mut().insert(level.arm, only);
        only
    }

    /// [`macro_replaces`], from this file's tables.
    fn macro_replaces(&self, root: &Node, node: &Node, name: &str, source: &str) -> bool {
        let named = *self
            .named
            .borrow_mut()
            .entry(name.to_string())
            .or_insert_with(|| named_after_define(name, source));
        if !named {
            return false;
        }
        let directives = self
            .directives
            .get_or_init(|| MacroDirectives::build(root, source));
        let Some(decisions) = directives.by_name.get(name) else {
            return false;
        };
        let before = directives
            .reach
            .partition_point(|&reach| reach < node.start_byte());
        let decided = decisions.partition_point(|&(at, _)| at < before);
        decided > 0 && decisions[decided - 1].1 && !directives.conditional.contains(name)
    }
}

impl MacroDirectives {
    fn build(root: &Node, source: &str) -> MacroDirectives {
        #[cfg(test)]
        DEFINITION_BUILDS.with(|n| n.set((n.get().0, n.get().1 + 1)));
        let dead = DeadRegions::of(source);
        let mut reach = Vec::new();
        let mut by_name: HashMap<String, Vec<(usize, bool)>> = HashMap::new();
        for (at, directive) in query::find_descendants_of_kinds(
            *root,
            &["preproc_def", "preproc_function_def", "preproc_call"],
        )
        .into_iter()
        .enumerate()
        {
            let start = directive.start_byte();
            reach.push(reach.last().map_or(start, |&r: &usize| r.max(start)));
            if dead.contains_node(&directive) {
                continue;
            }
            if directive.kind() == "preproc_call" {
                let undefines = directive
                    .child_by_field_name("directive")
                    .is_some_and(|d| get_node_text(&d, source).trim() == "#undef");
                if let Some(argument) = directive
                    .child_by_field_name("argument")
                    .filter(|_| undefines)
                {
                    let name = get_node_text(&argument, source).trim();
                    by_name
                        .entry(name.to_string())
                        .or_default()
                        .push((at, false));
                }
                continue;
            }
            if let Some(define) = pp_tokens::define_at(&directive, source) {
                let replaces = !define
                    .tokens()
                    .iter()
                    .any(|t| t.kind == pp_tokens::PpKind::Identifier && t.text == define.name);
                by_name
                    .entry(define.name.to_string())
                    .or_default()
                    .push((at, replaces));
            }
        }
        MacroDirectives {
            reach,
            by_name,
            conditional: collect_conditional_macro_names(source),
        }
    }
}

/// Whether a macro named `name`, `#define`d in this file before `node` and
/// not `#undef`ined since, replaces `name` at `node` with something other
/// than the library's function: `#define write(fd, b, n) nb_write(fd, b, n)`
/// is the project's own definition, the same as a function it defines
/// (ADR-0006). A replacement list that names `name` itself
/// (`#define write(fd, b, n) (count++, write(fd, b, n))`) still reaches the
/// library, since the preprocessor does not expand a macro inside its own
/// replacement. The last directive before `node` decides, and an `#undef` in
/// any arm ends the replacement. It counts only when every build that
/// compiles the file defines it, as for
/// [`library_function_replaced`](crate::analyze::noreturn::library_function_replaced)
/// (ADR-0010): not in a region the file proves dead ([`DeadRegions`]), and
/// not when the file defines the name only inside a live `#if`/`#ifdef` arm
/// ([`collect_conditional_macro_names`]), since a build without that arm
/// calls the library function.
///
/// [`FileDefinitions::macro_replaces`] answers it from tables read once
/// per text; this reading, every directive before `node` in tree order, is
/// the one they reproduce.
#[cfg(test)]
fn macro_replaces(root: &Node, node: &Node, name: &str, source: &str) -> bool {
    if !named_after_define(name, source) {
        return false;
    }
    let dead = DeadRegions::of(source);
    let mut replaces = false;
    for directive in query::find_descendants_of_kinds(
        *root,
        &["preproc_def", "preproc_function_def", "preproc_call"],
    ) {
        if directive.start_byte() >= node.start_byte() {
            break;
        }
        if dead.contains_node(&directive) {
            continue;
        }
        if directive.kind() == "preproc_call" {
            let undefines = directive
                .child_by_field_name("directive")
                .is_some_and(|d| get_node_text(&d, source).trim() == "#undef")
                && directive
                    .child_by_field_name("argument")
                    .is_some_and(|a| get_node_text(&a, source).trim() == name);
            if undefines {
                replaces = false;
            }
            continue;
        }
        if let Some(define) = pp_tokens::define_at(&directive, source) {
            if define.name == name {
                replaces = !define
                    .tokens()
                    .iter()
                    .any(|t| t.kind == pp_tokens::PpKind::Identifier && t.text == name);
            }
        }
    }
    replaces && !collect_conditional_macro_names(source).contains(name)
}

/// Whether `source` spells `name` right after a `define`, the text's
/// answer to whether the file can define a macro of that name. Most files
/// never do, which settles [`macro_replaces`] without the tree. White space
/// and line continuations may separate `define` from the name.
fn named_after_define(name: &str, source: &str) -> bool {
    source.match_indices("define").any(|(at, _)| {
        let rest = source[at + "define".len()..]
            .trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '\\');
        rest.strip_prefix(name)
            .is_some_and(|after| !after.starts_with(|c: char| c == '_' || c.is_alphanumeric()))
    })
}

/// The function `call` (a `call_expression`) calls, by name: its callee
/// when that is a plain identifier resolving to a function, not to a local,
/// a parameter or a file-scope function pointer (ADR-0006). `None` for a
/// call through a pointer or a member such as `ops->lock`. For a rule that
/// must still read a name no thread-API family describes.
pub fn called_function<'a>(call: &Node, source: &'a str) -> Option<&'a str> {
    let callee = call.child_by_field_name("function")?;
    if callee.kind() != "identifier" {
        return None;
    }
    let name = get_node_text(&callee, source);
    names_a_function(&callee, name, source).then_some(name)
}

/// Whether the occurrence `callee` of `name` names a function rather than an
/// object of that name (a local, a parameter, or a file-scope function
/// pointer).
fn names_a_function(callee: &Node, name: &str, source: &str) -> bool {
    match resolve_identifier_binding(callee, name, source) {
        None => true,
        Some(IdentifierBinding::Local(_) | IdentifierBinding::Parameter(_)) => false,
        Some(IdentifierBinding::Global(decl)) => declares_function(&decl, name, source),
    }
}

/// Every name `decl` declares as a function, in the sense of
/// [`declares_function`]: the `identifier` a `function_declarator` within
/// it names directly.
fn function_names<'s>(decl: &Node, source: &'s str) -> Vec<&'s str> {
    let mut names = Vec::new();
    let mut stack = vec![*decl];
    while let Some(node) = stack.pop() {
        if node.kind() == "function_declarator" {
            if let Some(inner) = node.child_by_field_name("declarator") {
                if inner.kind() == "identifier" {
                    names.push(get_node_text(&inner, source));
                }
            }
        }
        stack.extend(node.child_nodes());
    }
    names
}

/// Whether `decl` declares `name` as a function: a declarator that is
/// `name(...)` itself, as opposed to `(*name)(...)`.
fn declares_function(decl: &Node, name: &str, source: &str) -> bool {
    let mut stack = vec![*decl];
    while let Some(node) = stack.pop() {
        if node.kind() == "function_declarator" {
            if let Some(inner) = node.child_by_field_name("declarator") {
                if inner.kind() == "identifier" && get_node_text(&inner, source) == name {
                    return true;
                }
            }
        }
        stack.extend(node.child_nodes());
    }
    false
}

impl<'a> ThreadCall<'a> {
    /// The function a thread-create call starts the thread in: its
    /// [`Role::Entry`] operand, through casts, parentheses and `&`, when that
    /// names a function (not a function pointer held in an object of that
    /// name, ADR-0006). `None` for a call of any other kind, or an entry
    /// this file cannot name.
    pub fn entry_function(&self, source: &str) -> Option<String> {
        let mut entry = strip_to_operand(self.operand(Role::Entry)?);
        // `(thrd_start_t)&work` parses as `(thrd_start_t) & work` when the
        // typedef is not visible to the parser: a bitwise AND, which a start
        // routine can never be. Read it as the cast it is.
        if entry.kind() == "binary_expression"
            && entry
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "&")
            && entry
                .child_by_field_name("left")
                .is_some_and(|l| l.kind() == "parenthesized_expression")
        {
            entry = strip_to_operand(entry.child_by_field_name("right")?);
        } else if entry.kind() == "pointer_expression" {
            entry = strip_to_operand(entry.child_by_field_name("argument")?);
        }
        if entry.kind() != "identifier" {
            return None;
        }
        let name = get_node_text(&entry, source);
        names_a_function(&entry, name, source).then(|| name.to_string())
    }
}

/// Whether `operand` is a call that yields the calling thread's own handle
/// (C11 `thrd_current()`, POSIX `pthread_self()`, a declared family's), so
/// a join or detach of it acts on the thread that makes it.
pub fn is_own_thread(operand: &Node, source: &str, project: Option<&ProjectFunctions>) -> bool {
    let operand = strip_to_operand(*operand);
    thread_op_of_kind(&operand, source, project, ThreadOpKind::ThreadSelf).is_some()
}

/// `node` without the casts and parentheses around it.
fn strip_to_operand(node: Node) -> Node {
    match node.kind() {
        "cast_expression" => node
            .child_by_field_name("value")
            .map_or(node, strip_to_operand),
        "parenthesized_expression" => node
            .child_nodes()
            .find(|c| c.is_named() && c.kind() != "comment")
            .map_or(node, strip_to_operand),
        _ => node,
    }
}

/// Which synchronization object an operand names: a mutex, condition
/// variable, thread handle or key, identified by the declaration its name
/// resolves to and the member path below it (ADR-0006). `&m`, `m`, `(m)` and
/// `(&m)` are one object; `p->m` and `q->m` are two, and so are a global `m`
/// and a local `m` that shadows it.
///
/// An array element is keyed by its index too: `&locks[i]` twice is one
/// object, while `&locks[i]` and `&locks[j]`, or `&locks[1]`, are different
/// elements as far as the code shows. An index is keyed by its spelling
/// (see [`index_key`]). [`SyncObject::array`] drops the indices,
/// for a question about the whole array (were the handles stored into
/// `thr[i]` all joined, through `thr[j]` in another loop?).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SyncObject {
    /// Where the root name is declared: the declarator's start byte, or the
    /// name itself when no declaration in this file binds it.
    root: SyncRoot,
    /// The member path from the root, spelling-independent.
    path: LValue,
    /// The subscripts along the path, outermost last.
    indices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SyncRoot {
    Declared(usize),
    Undeclared(String),
}

impl SyncObject {
    /// The same object with its subscripts dropped: the whole array an
    /// element belongs to.
    pub fn array(&self) -> SyncObject {
        SyncObject {
            indices: Vec::new(),
            ..self.clone()
        }
    }

    /// Whether this object is `outer` or lies inside it: a member at any
    /// depth, or any element when `outer` is spelled with other subscripts
    /// or none. A call handed `&s` is handed `s.lock` too.
    pub fn within(&self, outer: &SyncObject) -> bool {
        self.root == outer.root && (self.path == outer.path || self.path.is_inside(&outer.path))
    }
}

/// The object `operand` names, or `None` when it names none this file can
/// pin down: a call's result, a literal, an arithmetic expression.
pub fn sync_object(operand: &Node, source: &str) -> Option<SyncObject> {
    let path = lvalue_of(operand, source)?;
    let mut indices = Vec::new();
    let root = root_identifier(*operand, &mut indices)?;
    let name = get_node_text(&root, source);
    let indices = indices
        .iter()
        .rev()
        .map(|index| index_key(*index, source))
        .collect();
    Some(SyncObject {
        root: declared_at(&root, name, source),
        path,
        indices,
    })
}

fn declared_at(ident: &Node, name: &str, source: &str) -> SyncRoot {
    match resolve_identifier_declarator(ident, name, source) {
        Some((_, declarator)) => SyncRoot::Declared(declarator.start_byte()),
        None => SyncRoot::Undeclared(name.to_string()),
    }
}

/// An index is a value, not an object: two loops that each declare their
/// own `i` walk the same elements as far as the code shows, so a lock loop
/// and an unlock loop over `m[i]` pair up. The index is therefore keyed by
/// its spelling without whitespace (casts and parentheses dropped), never by
/// the declaration a counter resolves to.
fn index_key(index: Node, source: &str) -> String {
    get_node_text(&strip_to_operand(index), source)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The identifier an lvalue chain bottoms out at, along the same unwraps
/// [`lvalue_of`] takes, collecting each subscript's index on the way in.
fn root_identifier<'a>(node: Node<'a>, indices: &mut Vec<Node<'a>>) -> Option<Node<'a>> {
    match node.kind() {
        "identifier" => Some(node),
        "subscript_expression" => {
            if let Some(index) = node.child_by_field_name("index") {
                indices.push(index);
            }
            root_identifier(node.child_by_field_name("argument")?, indices)
        }
        "field_expression" | "pointer_expression" => {
            root_identifier(node.child_by_field_name("argument")?, indices)
        }
        "cast_expression" => root_identifier(node.child_by_field_name("value")?, indices),
        "parenthesized_expression" => node
            .child_nodes()
            .find(|c| c.is_named() && c.kind() != "comment")
            .and_then(|c| root_identifier(c, indices)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lang_parsing_substrate::query;

    fn objects(source: &str) -> Vec<Option<SyncObject>> {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        let tree = parser.parse(source, None).unwrap();
        query::find_descendants_of_kind(tree.root_node(), "call_expression")
            .iter()
            .filter(|c| {
                c.child_by_field_name("function")
                    .is_some_and(|f| get_node_text(&f, source) == "use")
            })
            .map(|c| {
                let arg = c
                    .child_by_field_name("arguments")
                    .and_then(|a| a.named_child(0))
                    .unwrap();
                sync_object(&arg, source)
            })
            .collect()
    }

    #[test]
    fn one_object_however_it_is_spelled() {
        let o = objects(
            "int m; struct s { int a; } *p, *q;\n\
             void f(void) { use(&m); use(m); use((&(m))); use(&p->a); use(&q->a); use(&(*p).a); }",
        );
        assert_eq!(o[0], o[1]);
        assert_eq!(o[0], o[2]);
        assert_ne!(o[3], o[4]);
        assert_eq!(o[3], o[5]);
    }

    #[test]
    fn an_element_is_keyed_by_its_index() {
        let o = objects(
            "int m[4];\n\
             void f(int i, int j) { use(&m[i]); use(&(m[ i ])); use(&m[j]); use(&m[1]); use(&m[ 1 ]); \
               for (int k = 0; k < 4; k++) use(&m[k]); for (int k = 0; k < 4; k++) use(&m[k]); }",
        );
        assert_eq!(o[5], o[6]);
        assert_eq!(o[0], o[1]);
        assert_ne!(o[0], o[2]);
        assert_ne!(o[0], o[3]);
        assert_eq!(o[3], o[4]);
        let whole: Vec<_> = o.iter().map(|x| x.as_ref().unwrap().array()).collect();
        assert!(whole.iter().all(|w| *w == whole[0]));
    }

    #[test]
    fn a_shadowing_local_is_another_object() {
        let o = objects("int m;\nvoid f(void) { use(&m); { int m; use(&m); } }");
        assert_ne!(o[0], o[1]);
    }

    fn parse(source: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        parser.parse(source, None).unwrap()
    }

    #[test]
    fn a_thread_starts_in_the_function_its_entry_names() {
        let source = "#include <threads.h>\nint work(void *a);\n\
                      void f(thrd_t *t) { thrd_create(t, (thrd_start_t)&work, 0); }\n\
                      void g(thrd_t *t, thrd_start_t work) { thrd_create(t, work, 0); }";
        let tree = parse(source);
        let calls = query::find_descendants_of_kind(tree.root_node(), "call_expression");
        let entries: Vec<_> = calls
            .iter()
            .filter_map(|c| thread_op(c, source, None))
            .map(|c| c.entry_function(source))
            .collect();
        assert_eq!(entries, vec![Some("work".to_string()), None]);
    }

    #[test]
    fn the_own_handle_comes_from_a_thread_self_call() {
        let source = "#include <pthread.h>\n\
                      void f(pthread_t t) { pthread_detach((pthread_self())); pthread_detach(t); }";
        let tree = parse(source);
        let detaches: Vec<_> = query::find_descendants_of_kind(tree.root_node(), "call_expression")
            .into_iter()
            .filter_map(|c| thread_op(&c, source, None))
            .filter(|c| c.kind() == ThreadOpKind::ThreadDetach)
            .map(|c| is_own_thread(&c.operand(Role::Handle).unwrap(), source, None))
            .collect();
        assert_eq!(detaches, vec![true, false]);
    }

    #[test]
    fn a_call_result_names_no_object() {
        let o = objects("int *get(void);\nvoid f(void) { use(get()); }");
        assert_eq!(o[0], None);
    }

    /// What `library_call` reads at each call in `source`, in order.
    fn library_calls(source: &str) -> Vec<Option<String>> {
        let tree = parse(source);
        query::find_descendants_of_kind(tree.root_node(), "call_expression")
            .iter()
            .map(|c| library_call(c, source, None).map(str::to_string))
            .collect()
    }

    #[test]
    fn a_macro_of_the_name_is_the_projects_definition() {
        let calls = library_calls(
            "void a(int fd) { write(fd, 0, 0); }\n\
             #define write(fd, b, n) nb_write(fd, b, n)\n\
             void b(int fd) { write(fd, 0, 0); }\n\
             #undef write\n\
             void c(int fd) { write(fd, 0, 0); }\n\
             #define write nb_write\n\
             void d(int fd) { write(fd, 0, 0); }",
        );
        let write = Some("write".to_string());
        assert_eq!(calls, [write.clone(), None, write, None]);
    }

    #[test]
    fn a_macro_only_some_builds_define_does_not_replace() {
        let calls = library_calls(
            "#if 0\n#define write(fd, b, n) nb_write(fd, b, n)\n#endif\n\
             void a(int fd) { write(fd, 0, 0); }\n\
             #ifdef USE_NB\n#define write(fd, b, n) nb_write(fd, b, n)\n#endif\n\
             void b(int fd) { write(fd, 0, 0); }",
        );
        let write = Some("write".to_string());
        assert_eq!(calls, [write.clone(), write]);
    }

    #[test]
    fn a_macro_every_build_defines_replaces() {
        let calls = library_calls(
            "#ifdef USE_NB\n#define write(fd, b, n) nb_write(fd, b, n)\n\
             #else\n#define write(fd, b, n) slow_write(fd, b, n)\n#endif\n\
             void a(int fd) { write(fd, 0, 0); }\n\
             #  define \\\n  read(fd, b, n) nb_read(fd, b, n)\n\
             void b(int fd) { read(fd, 0, 0); }",
        );
        assert_eq!(calls, [None, None]);
    }

    #[test]
    fn a_macro_naming_itself_still_reaches_the_library() {
        let calls = library_calls(
            "extern int count;\n\
             #define write(fd, b, n) (count++, write(fd, b, n))\n\
             void f(int fd) { write(fd, 0, 0); }",
        );
        assert!(calls.contains(&Some("write".to_string())));
    }

    #[test]
    fn a_macro_of_a_thread_api_name_performs_no_operation() {
        let source = "#include <pthread.h>\n\
                      #define pthread_mutex_lock(m) my_lock(m)\n\
                      void f(pthread_mutex_t *m) { pthread_mutex_lock(m); }";
        let tree = parse(source);
        let calls = query::find_descendants_of_kind(tree.root_node(), "call_expression");
        assert!(calls.iter().all(|c| thread_op(c, source, None).is_none()));
    }

    /// [`file_defines`] as it read before its tables: every file-scope item
    /// and every directive before the call, at each question.
    fn file_defines_by_walk(node: &Node, name: &str, source: &str) -> bool {
        let mut root = *node;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        macro_replaces(&root, node, name, source)
            || functions_in_every_build(&root, source, &ProvenDead::of(source)).contains(name)
            || FileDefinitions::build(&root, source).covers(&root, node, name, source)
    }

    /// For every call of `source` and every identifier, the tables answer
    /// as the walk does; `questions` counts the calls asked about.
    fn assert_tables_agree_with_the_walk(source: &str) -> usize {
        let tree = parse(source);
        let root = tree.root_node();
        let names: HashSet<&str> = query::find_descendants_of_kind(root, "identifier")
            .iter()
            .map(|n| get_node_text(n, source))
            .collect();
        let calls = query::find_descendants_of_kind(root, "call_expression");
        for call in &calls {
            let callee = call
                .child_by_field_name("function")
                .map(|f| get_node_text(&f, source));
            for name in names.iter().copied().chain(callee) {
                assert_eq!(
                    file_defines(call, name, source),
                    file_defines_by_walk(call, name, source),
                    "`{name}` at byte {} of:\n{source}",
                    call.start_byte()
                );
            }
        }
        calls.len()
    }

    #[test]
    fn the_tables_answer_as_the_walk_does_on_definitions_and_directives() {
        let source = "\
#define take(x) mine(x)\n\
#define keep(x) (n++, keep(x))\n\
#ifdef SOME_PORT\n\
#define maybe(x) mine(x)\n\
#endif\n\
#if 0\n\
#define never(x) mine(x)\n\
#endif\n\
static int own(void);\n\
int proto(void);\n\
#ifdef HAVE_IT\n\
int shim(int a) { return a; }\n\
#endif\n\
void outer(int param(void)) { take(1); keep(2); maybe(3); never(4); own(); proto(); shim(5); later(6); }\n\
#undef take\n\
#define later(x) mine(x)\n\
void after(void) { take(1); later(6); own(); }\n\
# define \\\n spaced(x) mine(x)\n\
void last(void) { spaced(1); take(2); }\n";
        assert!(assert_tables_agree_with_the_walk(source) >= 10);
        // And the walk itself reads these as the comments of
        // `file_defines` say.
        let tree = parse(source);
        let calls = query::find_descendants_of_kind(tree.root_node(), "call_expression");
        let callee = |c: &Node| {
            get_node_text(&c.child_by_field_name("function").unwrap(), source).to_string()
        };
        let defined: Vec<(String, bool)> = calls
            .iter()
            .map(|c| (callee(c), file_defines(c, &callee(c), source)))
            .collect();
        let expect = [
            ("take", true),
            ("keep", false),
            ("maybe", false),
            ("never", false),
            ("own", true),
            ("proto", false),
            // Defined only where HAVE_IT is: the other build calls the library.
            ("shim", false),
            ("later", false),
            ("take", false),
            ("later", true),
            ("own", true),
            ("spaced", true),
            ("take", false),
        ];
        let expect: Vec<(String, bool)> = expect.iter().map(|(n, d)| (n.to_string(), *d)).collect();
        assert_eq!(defined, expect);
    }

    /// The tables answer as the walk does for every call in every rule
    /// fixture. Slow in a debug build; run with `--ignored` after changing
    /// [`FileDefinitions`].
    #[test]
    #[ignore]
    fn the_tables_answer_as_the_walk_does_on_every_fixture() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/rules");
        let mut pending = vec![root];
        let (mut files, mut calls) = (0, 0);
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                } else if crate::files::is_c_file(&path) {
                    let Ok(code) = std::fs::read_to_string(&path) else {
                        continue;
                    };
                    calls += assert_tables_agree_with_the_walk(&code);
                    files += 1;
                }
            }
        }
        assert!(files > 1000, "only {files} fixtures found");
        assert!(calls > 10_000, "only {calls} calls asked about");
    }

    /// A file's definitions and directives are read once however many
    /// calls ask about them: on the walk, each of 300 library calls read
    /// every file-scope item and every directive again.
    #[test]
    fn a_file_is_read_once_for_every_library_call() {
        let mut source = String::from("#define wrap(x) mine(x)\n#include <stdio.h>\n");
        for k in 0..100 {
            source.push_str(&format!("static int helper{k}(void) {{ return {k}; }}\n"));
        }
        source.push_str("void run(void) {\n");
        for k in 0..100 {
            source.push_str(&format!("  puts(\"x\"); wrap({k}); helper{k}();\n"));
        }
        source.push_str("}\n");
        let tree = parse(&source);
        FILE_DEFINITIONS.with(|kept| kept.borrow_mut().clear());
        DEFINITION_BUILDS.with(|n| n.set((0, 0)));
        let calls = query::find_descendants_of_kind(tree.root_node(), "call_expression");
        let library: Vec<_> = calls
            .iter()
            .filter_map(|c| library_call(c, &source, None))
            .collect();
        assert_eq!(calls.len(), 300);
        assert_eq!(library.len(), 100);
        assert!(library.iter().all(|name| *name == "puts"));
        assert_eq!(DEFINITION_BUILDS.with(|n| n.get()), (1, 1));
    }

    /// The tables answer for the text and not the buffer: another text in
    /// a buffer of the same address and length is read afresh.
    #[test]
    fn the_tables_answer_for_the_text_and_not_the_buffer() {
        let first = String::from("int mine(void) { return 0; }\nvoid f(void) { mine(); }\n");
        let tree = parse(&first);
        let call = query::find_descendants_of_kind(tree.root_node(), "call_expression")[0];
        assert!(library_call(&call, &first, None).is_none());
        let mut second = first;
        second.replace_range(4..8, "ours");
        let tree = parse(&second);
        let call = query::find_descendants_of_kind(tree.root_node(), "call_expression")[0];
        assert_eq!(library_call(&call, &second, None), Some("mine"));
    }
}
