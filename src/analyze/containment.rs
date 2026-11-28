//! Graceful failure: a crash or a runaway in one rule on one file costs that
//! rule's findings for that file, is always reported, and never ends the
//! scan or passes as clean (ADR-0017).
//!
//! A rule that panicked on one construct in one file used to take the whole
//! scan down with it: the panic crossed the rayon worker, `collect` re-raised
//! it on the main thread, and the process exited 101 with no findings at all.
//! A rule caught in a loop that never ends hung the scan the same way.
//!
//! [`contain`] runs one unit of work -- one rule's check of one file, one
//! file's parse and analysis, one file's prescan -- under `catch_unwind` and
//! under a [`checkpoint`] budget, and turns either way of not finishing into a
//! [`Failure`]. The caller records it as a [`ScanFailure`] and goes on.
//!
//! **Bounds are failures too.** Work that stops because it ran out of budget
//! has not shown there is nothing to report; treating it as "no finding"
//! would be unsound. So a budget hit is reported exactly like a crash: a
//! stderr line, a SARIF notification and exit [`EXIT_INCOMPLETE`].
//!
//! - The step budget is deterministic: [`checkpoint`] counts calls, so the
//!   same input on any machine stops at the same step.
//! - The time limit is the last resort for the one case a step count cannot
//!   see, a loop with no checkpoint in it: a checkpoint past the deadline
//!   unwinds the work, and the [watchdog](start_watchdog) ends the scan with
//!   exit 3 if a unit of work is still running long after its deadline.
//!
//! **Escalation** ([`Escalation`]): a rule that fails on
//! [`ABANDON_AFTER_FILES`] different files is abandoned for the scan; its
//! remaining files are skipped and all of its findings are withheld. Every
//! finding is withheld, not only those after the decision, so the output
//! does not depend on the order parallel workers met the failures.
//!
//! What a contained panic can leave behind. A rule gets a fresh instance per
//! file, so its own state dies with the file. Process-wide `Mutex`es in this
//! crate recover from poisoning (`lock().unwrap_or_else(|e| e.into_inner())`),
//! and a `OnceLock` whose initialiser panicked stays empty and is retried. The
//! one thread-local that carries rows across a rule's call is the
//! deallocator-candidate buffer, which the caller rolls back
//! ([`super::deallocator_candidates::pending_len`]). A per-file cache that a
//! failing rule had half-filled could still mislead a later rule on the SAME
//! file; that is why a failure names the file as well as the rule.

// Containment needs unwinding: under `panic = "abort"` `catch_unwind` catches
// nothing and a rule's panic ends the scan with no output again.
#[cfg(panic = "abort")]
compile_error!("aurora-lint contains rule panics and must be built with panic = \"unwind\"");

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, Once, OnceLock};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

/// The exit status of a scan that completed but is incomplete: some unit of
/// work crashed or ran out of budget. Distinct from `1` (findings over a
/// `--fail-on-*` threshold) and `2` (the scan could not run), and takes
/// precedence over `1`.
pub const EXIT_INCOMPLETE: i32 = 3;

/// How many different files a rule may fail on before the scan abandons it.
/// One failure is a construct the rule mishandles; three in one scan says the
/// rule cannot be trusted on this code base.
pub const ABANDON_AFTER_FILES: usize = 3;

/// The default step budget per unit of work: far above anything the
/// benchmark corpora reach (ADR-0017 records the measurement), so that only
/// a runaway hits it.
pub const DEFAULT_STEP_LIMIT: u64 = 50_000_000;

/// The default time limit per unit of work, in seconds.
pub const DEFAULT_TIME_LIMIT_SECS: u64 = 300;

/// [`DEFAULT_STEP_LIMIT`] as the command line's default text.
pub const DEFAULT_STEP_LIMIT_ARG: &str = "50000000";

/// [`DEFAULT_TIME_LIMIT_SECS`] as the command line's default text.
pub const DEFAULT_TIME_LIMIT_ARG: &str = "300";

/// Where in the scan a failure happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// The file was refused before parsing (`input_guard`): too large, or
    /// not source text. It contributes nothing.
    Input,
    /// Collecting one file's cross-file facts before any rule runs. The
    /// file's facts are missing, which can change findings in OTHER files
    /// in either direction.
    Prescan,
    /// Reading, parsing or analysing one file around its rules: the file
    /// contributes no findings.
    File,
    /// One rule's check of one file. Every other finding stands.
    Rule,
}

/// Why a unit of work did not finish. Serialized as its [`Cause::token`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum Cause {
    /// It panicked: a bug.
    #[serde(rename = "crash")]
    Panic,
    /// It reached its step budget: a runaway, or input far beyond anything
    /// measured.
    #[serde(rename = "step-limit")]
    StepLimit,
    /// It ran past its time limit.
    #[serde(rename = "time-limit")]
    TimeLimit,
    /// An analysis reached one of its own iteration caps, past which its
    /// results are not converged ([`cap_reached`]).
    #[serde(rename = "analysis-cap")]
    Cap,
    /// The file is over `--max-file-size`.
    #[serde(rename = "too-large")]
    TooLarge,
    /// The file is not source text (a binary format, NUL bytes).
    #[serde(rename = "not-source-text")]
    NotText,
    /// The file's syntax tree nests deeper than the scan can walk.
    #[serde(rename = "too-deep")]
    TooDeep,
    /// The file's parse reached its work budget: the parser's error recovery
    /// is quadratic on some malformed input.
    #[serde(rename = "parse-budget")]
    OverBudget,
}

impl Cause {
    /// The cause as SARIF's `properties.cause` gives it, one token a
    /// consumer can key on: `crash`, `not-source-text`, ...
    pub fn token(self) -> &'static str {
        match self {
            Cause::Panic => "crash",
            Cause::StepLimit => "step-limit",
            Cause::TimeLimit => "time-limit",
            Cause::Cap => "analysis-cap",
            Cause::TooLarge => "too-large",
            Cause::NotText => "not-source-text",
            Cause::TooDeep => "too-deep",
            Cause::OverBudget => "parse-budget",
        }
    }

    /// The short cause word a report gives: `crashed`, `time limit`, `too
    /// deep`, ...
    pub fn word(self) -> &'static str {
        match self {
            Cause::Panic => "crashed",
            Cause::StepLimit => "step limit",
            Cause::TimeLimit => "time limit",
            Cause::Cap => "analysis cap",
            Cause::TooLarge => "too large",
            Cause::NotText => "not source text",
            Cause::TooDeep => "too deep",
            Cause::OverBudget => "over parse budget",
        }
    }
}

/// One unit of work that did not finish, as [`contain`] returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// Why.
    pub cause: Cause,
    /// The panic message, or what the bound was.
    pub message: String,
    /// Where in aurora-lint's own source it stopped (`file:line:col`).
    pub location: Option<String>,
}

/// One failure, placed: which stage, file and rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScanFailure {
    /// Whether one rule, the whole file, or the file's cross-file facts were
    /// lost.
    pub stage: Stage,
    /// The file being analysed.
    pub file: String,
    /// The rule, for [`Stage::Rule`].
    pub rule_id: Option<String>,
    /// Why the work stopped.
    pub cause: Cause,
    /// The panic message, or what the bound was.
    pub message: String,
    /// Where in aurora-lint's own source it stopped (`file:line:col`).
    pub location: Option<String>,
}

/// Keep one input refusal per real file. The prescan and the scan each check
/// a file, under whatever spelling reached them (`./a.c`, `a.c`, a symlink to
/// it), and a refusal is about the file's bytes, so the second says nothing
/// new. Order is kept; the first spelling stands. A file whose real path
/// cannot be found is compared as spelled.
pub fn one_refusal_per_file(failures: &mut Vec<ScanFailure>) {
    let mut seen = std::collections::HashSet::new();
    failures.retain(|f| {
        f.stage != Stage::Input
            || seen.insert(
                std::path::Path::new(&f.file)
                    .canonicalize()
                    .unwrap_or_else(|_| std::path::PathBuf::from(&f.file)),
            )
    });
}

impl ScanFailure {
    /// Place a [`Failure`].
    pub fn new(stage: Stage, file: &str, rule_id: Option<&str>, failure: Failure) -> Self {
        Self {
            stage,
            file: file.to_string(),
            rule_id: rule_id.map(str::to_string),
            cause: failure.cause,
            message: failure.message,
            location: failure.location,
        }
    }

    /// A file `input_guard` refused.
    pub fn refused(file: &str, refusal: &crate::analyze::input_guard::Refusal) -> Self {
        use crate::analyze::input_guard::Refusal;
        Self {
            stage: Stage::Input,
            file: file.to_string(),
            rule_id: None,
            cause: match refusal {
                Refusal::TooLarge(_) => Cause::TooLarge,
                Refusal::NotText(_) => Cause::NotText,
                Refusal::TooDeep(_) => Cause::TooDeep,
                Refusal::OverBudget(_) => Cause::OverBudget,
            },
            message: refusal.detail().to_string(),
            location: None,
        }
    }

    /// One line, stable enough for a log scraper:
    /// `rule failure (CAUSE): RULE: FILE: MESSAGE [at LOCATION]`,
    /// `file failure (CAUSE): FILE: ...` or `prescan failure (CAUSE): FILE: ...`.
    pub fn render(&self) -> String {
        let at = self
            .location
            .as_deref()
            .map(|l| format!(" [at {l}]"))
            .unwrap_or_default();
        let cause = self.cause.word();
        match (self.stage, &self.rule_id) {
            (Stage::Rule, Some(rule)) => format!(
                "rule failure ({cause}): {rule}: {}: {}{at}",
                self.file, self.message
            ),
            (Stage::Input, _) => {
                format!("input skipped ({cause}): {}: {}", self.file, self.message)
            }
            (Stage::Prescan, _) => {
                format!(
                    "prescan failure ({cause}): {}: {}{at}",
                    self.file, self.message
                )
            }
            _ => format!(
                "file failure ({cause}): {}: {}{at}",
                self.file, self.message
            ),
        }
    }
}

// -- limits -----------------------------------------------------------------

/// The bounds every unit of work runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Checkpoints one unit of work may pass; `None` is unbounded.
    pub steps: Option<u64>,
    /// Wall-clock time one unit of work may take; `None` is unbounded.
    pub time: Option<Duration>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            steps: Some(DEFAULT_STEP_LIMIT),
            time: Some(Duration::from_secs(DEFAULT_TIME_LIMIT_SECS)),
        }
    }
}

static LIMITS: OnceLock<Mutex<Limits>> = OnceLock::new();

fn limits_cell() -> &'static Mutex<Limits> {
    LIMITS.get_or_init(|| Mutex::new(Limits::default()))
}

/// Set the bounds for this process's scans (`--rule-step-limit`,
/// `--rule-time-limit`).
pub fn set_limits(limits: Limits) {
    *limits_cell().lock().unwrap_or_else(|e| e.into_inner()) = limits;
}

/// The bounds in force.
pub fn limits() -> Limits {
    *limits_cell().lock().unwrap_or_else(|e| e.into_inner())
}

/// The payload a bound unwinds with, so [`contain`] can tell it from a bug.
#[derive(Debug)]
struct BoundHit(Cause, String);

/// One unit of work's budget, per thread.
#[derive(Clone, Copy)]
struct Budget {
    steps: u64,
    step_limit: Option<u64>,
    deadline: Option<Instant>,
    /// The [`TICK`] this unit last read the clock at.
    tick: u64,
}

/// How often the clock thread advances [`TICK`]: a deadline is noticed at
/// most this long, plus one step, after it passes.
const CLOCK_TICK: Duration = Duration::from_millis(250);

/// Steps between clock reads when [`TICK`] does not move (its thread could
/// not start): the cadence before the clock thread existed.
const FALLBACK_CLOCK_STRIDE: u64 = 4096;

/// A counter the clock thread ([`start_clock`]) advances every
/// [`CLOCK_TICK`]. [`checkpoint`] reads the clock only when it has moved, so
/// a fast step costs one relaxed load, and a deadline is noticed within a
/// tick whatever one step costs. Counting steps alone could not do both: a
/// unit whose steps turn slow (~70 ms each in value-range analysis of a
/// large header) ran for minutes between two reads 4096 steps apart, past
/// the watchdog's grace, which then ended the whole scan instead of the one
/// unit (ADR-0017).
static TICK: AtomicU64 = AtomicU64::new(0);

/// Start, once per process, the thread that advances [`TICK`]. Only a unit
/// with a deadline needs it, so a process that never sets a time limit
/// never starts it.
fn start_clock() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::thread::Builder::new()
            .name("aurora-lint-clock".into())
            .spawn(|| loop {
                std::thread::sleep(CLOCK_TICK);
                TICK.fetch_add(1, Ordering::Relaxed);
            })
            .ok();
    });
}

/// Test hook, in debug builds only: `AURORA_LINT_TEST_STEP_DELAY_MS` makes
/// every [`checkpoint`] inside a unit of work sleep that long, so a test can
/// run a unit whose steps are slow without an input that makes them so.
#[cfg(debug_assertions)]
fn test_step_delay() -> Option<Duration> {
    static DELAY: OnceLock<Option<Duration>> = OnceLock::new();
    *DELAY.get_or_init(|| {
        std::env::var("AURORA_LINT_TEST_STEP_DELAY_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .map(Duration::from_millis)
    })
}

thread_local! {
    /// Depth of [`contain`] calls active on this thread.
    static CONTAINING: Cell<usize> = const { Cell::new(0) };
    /// The message and location the hook saw for the panic being contained.
    static CAUGHT: RefCell<Option<(String, Option<String>)>> = const { RefCell::new(None) };
    /// The innermost unit of work's budget; `None` outside any.
    static BUDGET: Cell<Option<Budget>> = const { Cell::new(None) };
}

/// One step of possibly unbounded work: call it once per iteration of a
/// worklist, fixpoint or walk whose length the input decides. Free outside
/// [`contain`]; inside, a unit of work past its step budget or its deadline
/// stops here and is reported (ADR-0017).
#[inline]
pub fn checkpoint() {
    BUDGET.with(|b| {
        let Some(mut budget) = b.get() else {
            return;
        };
        #[cfg(debug_assertions)]
        if let Some(delay) = test_step_delay() {
            std::thread::sleep(delay);
        }
        budget.steps += 1;
        // The clock is read when the clock thread's tick has moved since the
        // last read, and every FALLBACK_CLOCK_STRIDE steps in case it never
        // moves.
        let tick = TICK.load(Ordering::Relaxed);
        let read_clock = budget.deadline.is_some()
            && (tick != budget.tick || budget.steps % FALLBACK_CLOCK_STRIDE == 0);
        if read_clock {
            budget.tick = tick;
        }
        b.set(Some(budget));
        if budget.step_limit.is_some_and(|limit| budget.steps > limit) {
            panic::panic_any(BoundHit(
                Cause::StepLimit,
                format!(
                    "stopped after {} steps (--rule-step-limit)",
                    budget.step_limit.unwrap_or_default()
                ),
            ));
        }
        if read_clock && budget.deadline.is_some_and(|d| Instant::now() > d) {
            panic::panic_any(BoundHit(
                Cause::TimeLimit,
                format!(
                    "stopped after {}s (--rule-time-limit)",
                    limits().time.unwrap_or_default().as_secs()
                ),
            ));
        }
    });
}

/// An analysis reached an iteration cap that only a runaway should reach
/// (`what` names it): its results past that point are not converged and may
/// be unsound, so inside [`contain`] the unit of work stops and is reported
/// like a crash (ADR-0017). Outside any unit of work -- a cross-file pass on
/// the main thread -- it warns on stderr once per cap and returns, and the
/// caller stops iterating as it always did.
pub fn cap_reached(what: &str) {
    if BUDGET.with(|b| b.get()).is_some() {
        panic::panic_any(BoundHit(
            Cause::Cap,
            format!("{what} reached its iteration cap without converging"),
        ));
    }
    static WARNED: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    let first = WARNED
        .get_or_init(|| Mutex::new(BTreeSet::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(what.to_string());
    if first {
        eprintln!(
            "Warning: {what} reached its iteration cap without converging; its results may be \
             incomplete"
        );
    }
}

/// An analysis reached an iteration cap that real code is known to reach,
/// because the analysis does not always converge: `what` names it. The
/// caller stops iterating as before and keeps what it has, so findings are
/// unchanged, but it is not silent: every occurrence is counted, and the
/// scan reports the counts as warnings on stderr and in SARIF
/// ([`take_not_converged`]). ADR-0017 records which analyses are on this
/// list and why; each one leaves it when its convergence is fixed.
pub fn not_converged(what: &'static str) {
    let captured = NOT_CONVERGED_HERE.with(|here| {
        here.borrow_mut()
            .as_mut()
            .map(|counts| *counts.entry(what).or_insert(0) += 1)
            .is_some()
    });
    if captured {
        return;
    }
    add_not_converged(&NotConverged::from([(what, 1)]));
}

/// An analysis stopped at a bound past which it checks no more, and what
/// it left unchecked is known: `message` says which file, and what was not
/// looked at. Findings already made stand and the run stays successful,
/// but it is not silent: the scan prints each message once as a warning
/// and writes it as a SARIF `warning` notification ([`take_bounds_reached`]).
pub fn bound_reached(message: String) {
    BOUNDS_REACHED
        .get_or_init(|| Mutex::new(BTreeSet::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(message);
}

static BOUNDS_REACHED: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();

/// Each [`bound_reached`] message of this process, once, sorted; the set
/// resets.
pub fn take_bounds_reached() -> Vec<String> {
    std::mem::take(
        &mut *BOUNDS_REACHED
            .get_or_init(|| Mutex::new(BTreeSet::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    )
    .into_iter()
    .collect()
}

/// [`not_converged`] counts, by analysis.
pub type NotConverged = std::collections::BTreeMap<&'static str, u64>;

thread_local! {
    /// Where this thread's [`not_converged`] counts go while
    /// [`counting_not_converged`] runs, instead of the scan's.
    static NOT_CONVERGED_HERE: std::cell::RefCell<Option<NotConverged>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `f`, returning the [`not_converged`] counts it made instead of adding
/// them to the scan's, so that two analyses of one file can be counted once
/// ([`add_not_converged`]).
pub fn counting_not_converged<R>(f: impl FnOnce() -> R) -> (R, NotConverged) {
    struct Restore(Option<NotConverged>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let outer = self.0.take();
            NOT_CONVERGED_HERE.with(|here| *here.borrow_mut() = outer);
        }
    }
    let outer = NOT_CONVERGED_HERE.with(|here| here.replace(Some(NotConverged::new())));
    let restore = Restore(outer);
    let out = f();
    let counts = NOT_CONVERGED_HERE
        .with(|here| here.borrow_mut().take())
        .unwrap_or_default();
    drop(restore);
    (out, counts)
}

/// Add `counts` to the scan's [`not_converged`] counts.
pub fn add_not_converged(counts: &NotConverged) {
    let mut all = NOT_CONVERGED
        .get_or_init(|| Mutex::new(std::collections::BTreeMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (what, n) in counts {
        *all.entry(what).or_insert(0) += n;
    }
}

static NOT_CONVERGED: OnceLock<Mutex<std::collections::BTreeMap<&'static str, u64>>> =
    OnceLock::new();

/// The files this scan skipped because they turned out not to be C.
static SKIPPED: Mutex<Option<std::collections::HashSet<String>>> = Mutex::new(None);

/// Record that `file` was selected and then not analysed because it is not C:
/// a header written in C++. Not a failure, so no finding's absence is at
/// stake, but the file was not scanned. (A file with NUL bytes in no text
/// layout is not source at all, and is refused as an input failure.)
pub fn note_skipped(file: &str) {
    SKIPPED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(Default::default)
        .insert(file.to_string());
}

/// The files [`note_skipped`] has recorded since the last call.
pub fn take_skipped() -> std::collections::HashSet<String> {
    SKIPPED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_default()
}

/// Each [`not_converged`] analysis and how many times it stopped short in
/// this process, sorted; the counts reset.
pub fn take_not_converged() -> Vec<(String, u64)> {
    std::mem::take(
        &mut *NOT_CONVERGED
            .get_or_init(|| Mutex::new(std::collections::BTreeMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    )
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

/// The most steps any one unit of work has taken in this process, for
/// measuring how far the busiest real input is from the step budget
/// (`AURORA_LINT_STEP_STATS=1` prints it after a scan).
static MAX_STEPS_SEEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static MAX_STEPS_LABEL: OnceLock<Mutex<String>> = OnceLock::new();

/// The busiest unit of work so far: (steps, label).
pub fn max_steps_seen() -> (u64, String) {
    let label = MAX_STEPS_LABEL
        .get_or_init(|| Mutex::new(String::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    (
        MAX_STEPS_SEEN.load(std::sync::atomic::Ordering::Relaxed),
        label,
    )
}

fn note_steps(steps: u64, label: &str) {
    use std::sync::atomic::Ordering;
    if steps > MAX_STEPS_SEEN.load(Ordering::Relaxed)
        && MAX_STEPS_SEEN.fetch_max(steps, Ordering::Relaxed) < steps
    {
        *MAX_STEPS_LABEL
            .get_or_init(|| Mutex::new(String::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = label.to_string();
    }
}

// -- containment --------------------------------------------------------------

/// Install, once per process, a panic hook that stays quiet about a panic
/// [`contain`] is about to catch (the scan reports it as a [`ScanFailure`]
/// instead of the default "thread panicked" text) and defers to the previous
/// hook for every other panic.
fn install_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if CONTAINING.with(|c| c.get()) == 0 {
                previous(info);
                return;
            }
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
            CAUGHT.with(|c| *c.borrow_mut() = Some((payload_text(info.payload()), location)));
        }));
    });
}

fn payload_text(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else if let Some(BoundHit(_, s)) = payload.downcast_ref::<BoundHit>() {
        s.clone()
    } else {
        "panic with a non-string payload".to_string()
    }
}

/// Run one unit of work, named `label` for the watchdog. A panic inside it,
/// or a [`checkpoint`] past its budget, becomes `Err(Failure)` instead of
/// unwinding further.
///
/// A nested call gets a budget of its own and gives the enclosing one back
/// when it returns, so a rule's steps are not charged to its file.
///
/// `AssertUnwindSafe` is deliberate: the closures this wraps borrow the
/// file's tree, source and shared context, none of which a check mutates
/// except through the interior-mutability cases the module doc lists.
pub fn contain<R>(label: &str, f: impl FnOnce() -> R) -> Result<R, Failure> {
    contain_within(limits(), label, f)
}

/// [`contain`] under `limits` instead of the process's.
fn contain_within<R>(limits: Limits, label: &str, f: impl FnOnce() -> R) -> Result<R, Failure> {
    install_hook();
    if limits.time.is_some() {
        start_clock();
    }
    let started = Instant::now();
    let outer = BUDGET.with(|b| {
        b.replace(Some(Budget {
            steps: 0,
            step_limit: limits.steps,
            deadline: limits.time.map(|t| started + t),
            tick: TICK.load(Ordering::Relaxed),
        }))
    });
    CONTAINING.with(|c| c.set(c.get() + 1));
    let token = watchdog_enter(label, started);
    let result = panic::catch_unwind(AssertUnwindSafe(f));
    watchdog_leave(token, started);
    CONTAINING.with(|c| c.set(c.get() - 1));
    // The enclosing unit's clock stops while this one runs: a file whose
    // rules each finish in time has not itself run long.
    let outer = outer.map(|mut o| {
        if let Some(deadline) = o.deadline.as_mut() {
            *deadline += started.elapsed();
        }
        o
    });
    if let Some(spent) = BUDGET.with(|b| b.replace(outer)) {
        note_steps(spent.steps, label);
    }
    result.map_err(|payload| {
        let (message, location) = CAUGHT
            .with(|c| c.borrow_mut().take())
            .unwrap_or_else(|| (payload_text(payload.as_ref()), None));
        let cause = payload
            .downcast_ref::<BoundHit>()
            .map_or(Cause::Panic, |b| b.0);
        Failure {
            cause,
            message,
            location,
        }
    })
}

// -- watchdog -------------------------------------------------------------------

/// Units of work running now: thread -> (label, started), innermost last. A
/// nested unit's budget and deadline are its own, so the watchdog judges the
/// innermost one.
type Running = Mutex<HashMap<ThreadId, Vec<(String, Instant)>>>;
static RUNNING: OnceLock<Running> = OnceLock::new();

fn running() -> &'static Running {
    RUNNING.get_or_init(|| Mutex::new(HashMap::new()))
}

fn watchdog_enter(label: &str, started: Instant) -> bool {
    if !WATCHING.get().copied().unwrap_or(false) {
        return false;
    }
    running()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(std::thread::current().id())
        .or_default()
        .push((label.to_string(), started));
    true
}

fn watchdog_leave(token: bool, started: Instant) {
    if !token {
        return;
    }
    let mut map = running().lock().unwrap_or_else(|e| e.into_inner());
    let id = std::thread::current().id();
    if let Some(stack) = map.get_mut(&id) {
        stack.pop();
        // The enclosing unit's clock stops while a nested one runs, as its
        // deadline does: between two rules, the file unit is the innermost
        // entry, and it must not look as old as all its rules together.
        if let Some(outer) = stack.last_mut() {
            outer.1 += started.elapsed();
        }
        if stack.is_empty() {
            map.remove(&id);
        }
    }
}

static WATCHING: OnceLock<bool> = OnceLock::new();

/// Start, once per process, the last-resort watchdog: a thread that ends the
/// scan with [`EXIT_INCOMPLETE`] when a unit of work is still running twice
/// its time limit (and at least a minute) after it started -- a loop with no
/// [`checkpoint`] in it, which no budget can stop from inside. It names the
/// unit on stderr first. A no-op when no time limit is set.
pub fn start_watchdog() {
    let Some(limit) = limits().time else {
        return;
    };
    if WATCHING.set(true).is_err() {
        return;
    }
    let grace = (limit * 2).max(limit + Duration::from_secs(60));
    std::thread::Builder::new()
        .name("aurora-lint-watchdog".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            let now = Instant::now();
            let stuck = running()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                // The innermost unit is the one running: a slow file whose
                // rules each finish is not a hang.
                .filter_map(|stack| stack.last())
                .find(|(_, started)| now.duration_since(*started) > grace)
                .map(|(label, started)| (label.clone(), now.duration_since(*started)));
            if let Some((label, ran)) = stuck {
                eprintln!(
                    "Error: hang: {label} has run {}s without reaching a checkpoint; \
                     ending the scan. Scan INCOMPLETE; no findings were written. \
                     This is an aurora-lint bug; please report it.",
                    ran.as_secs()
                );
                std::process::exit(EXIT_INCOMPLETE);
            }
        })
        .ok();
}

// -- escalation ------------------------------------------------------------------

/// Per-scan record of which rules failed on which files, shared by every
/// worker. See the module doc.
#[derive(Debug, Default)]
pub struct Escalation {
    failed: Mutex<HashMap<String, BTreeSet<String>>>,
}

impl Escalation {
    /// A fresh record.
    pub fn new() -> Self {
        Self::default()
    }

    /// Note that `rule` failed on `file`.
    pub fn record(&self, rule: &str, file: &str) {
        self.failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(rule.to_string())
            .or_default()
            .insert(file.to_string());
    }

    /// Whether `rule` has failed on enough files to be abandoned.
    pub fn abandoned(&self, rule: &str) -> bool {
        self.failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(rule)
            .is_some_and(|files| files.len() >= ABANDON_AFTER_FILES)
    }

    /// Every abandoned rule, sorted.
    pub fn abandoned_rules(&self) -> Vec<String> {
        let failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        let out: BTreeSet<&String> = failed
            .iter()
            .filter(|(_, files)| files.len() >= ABANDON_AFTER_FILES)
            .map(|(rule, _)| rule)
            .collect();
        out.into_iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unit whose every step is slow stops at its deadline, a tick or so
    /// after it, not thousands of steps later. With the clock read every
    /// 4096 steps this unit (20 ms a step, 300 ms allowed) ran for ~80 s.
    #[test]
    fn a_unit_whose_steps_are_slow_stops_soon_after_its_deadline() {
        let limits = Limits {
            steps: None,
            time: Some(Duration::from_millis(300)),
        };
        let started = Instant::now();
        let steps = Cell::new(0u64);
        let result = contain_within(limits, "slow", || loop {
            steps.set(steps.get() + 1);
            checkpoint();
            std::thread::sleep(Duration::from_millis(20));
        });
        let ran = started.elapsed();
        let steps = steps.get();
        let failure = result.expect_err("the unit is stopped");
        assert_eq!(failure.cause, Cause::TimeLimit, "{failure:?}");
        // The deadline, plus at most a couple of ticks and one step: far
        // below the watchdog's grace of at least a minute.
        assert!(
            ran < Duration::from_secs(5),
            "ran {ran:?} over {steps} steps"
        );
        assert!(steps < FALLBACK_CLOCK_STRIDE, "{steps} steps");
    }

    /// Fast steps still stop at the deadline: the clock is read once a tick
    /// moves, however many steps that takes.
    #[test]
    fn a_unit_whose_steps_are_fast_stops_at_its_deadline() {
        let limits = Limits {
            steps: None,
            time: Some(Duration::from_millis(300)),
        };
        let started = Instant::now();
        let result = contain_within(limits, "fast", || loop {
            checkpoint();
            std::hint::black_box(());
        });
        assert_eq!(result.err().map(|f| f.cause), Some(Cause::TimeLimit));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_cause_serializes_as_its_sarif_token() {
        for cause in [
            Cause::Panic,
            Cause::StepLimit,
            Cause::TimeLimit,
            Cause::Cap,
            Cause::TooLarge,
            Cause::NotText,
            Cause::TooDeep,
            Cause::OverBudget,
        ] {
            assert_eq!(
                serde_json::to_value(cause).unwrap(),
                serde_json::json!(cause.token())
            );
        }
    }

    #[test]
    fn a_value_passes_through() {
        assert_eq!(contain("t", || 7), Ok(7));
    }

    #[test]
    fn a_panic_becomes_its_message_and_location() {
        let f = contain("t", || -> () { panic!("boom {}", 1) }).unwrap_err();
        assert_eq!(f.cause, Cause::Panic);
        assert_eq!(f.message, "boom 1");
        assert!(f.location.unwrap().contains("containment.rs"));
    }

    #[test]
    fn a_slice_panic_is_contained() {
        let text = String::from("sizeof x) + (y");
        let (open, close) = (text.find('(').unwrap(), text.find(')').unwrap());
        let err = contain("t", || text[open + 1..close].len()).unwrap_err();
        assert!(err.message.contains("begin > end"), "{}", err.message);
    }

    #[test]
    fn nesting_keeps_the_hook_quiet_until_the_outermost_returns() {
        let outer = contain("outer", || {
            contain("inner", || -> () { panic!("inner") })
                .unwrap_err()
                .message
        });
        assert_eq!(outer.unwrap(), "inner");
    }

    #[test]
    fn a_checkpoint_outside_contain_is_free() {
        for _ in 0..10 {
            checkpoint();
        }
    }

    #[test]
    fn the_step_budget_stops_a_runaway_deterministically() {
        // A private budget: set via BUDGET directly so a parallel test that
        // reads the global limits is not affected.
        let run = || {
            contain("t", || {
                BUDGET.with(|b| {
                    b.set(Some(Budget {
                        steps: 0,
                        step_limit: Some(1000),
                        deadline: None,
                        tick: 0,
                    }))
                });
                let mut n = 0u64;
                loop {
                    checkpoint();
                    n += 1;
                    if n > 1_000_000 {
                        return n;
                    }
                }
            })
        };
        let f = run().unwrap_err();
        assert_eq!(f.cause, Cause::StepLimit);
        assert!(f.message.contains("1000 steps"), "{}", f.message);
        assert_eq!(run().unwrap_err(), f, "same input, same stop");
    }

    #[test]
    fn a_nested_unit_gives_the_outer_budget_back() {
        let steps_after = contain("outer", || {
            checkpoint();
            let _ = contain("inner", || {
                for _ in 0..100 {
                    checkpoint();
                }
            });
            BUDGET.with(|b| b.get().unwrap().steps)
        })
        .unwrap();
        assert_eq!(steps_after, 1);
    }

    #[test]
    fn leaving_a_nested_unit_moves_the_outer_start_forward() {
        let t0 = Instant::now();
        let id = std::thread::current().id();
        running()
            .lock()
            .unwrap()
            .insert(id, vec![("outer".into(), t0), ("inner".into(), t0)]);
        let inner_started = Instant::now();
        std::thread::sleep(Duration::from_millis(30));
        watchdog_leave(true, inner_started);
        let outer = running().lock().unwrap().get(&id).unwrap()[0].1;
        assert!(outer >= t0 + Duration::from_millis(30));
        running().lock().unwrap().remove(&id);
    }

    #[test]
    fn the_command_line_defaults_match() {
        assert_eq!(
            DEFAULT_STEP_LIMIT_ARG.parse::<u64>().unwrap(),
            DEFAULT_STEP_LIMIT
        );
        assert_eq!(
            DEFAULT_TIME_LIMIT_ARG.parse::<u64>().unwrap(),
            DEFAULT_TIME_LIMIT_SECS
        );
    }

    #[test]
    fn an_outer_deadline_does_not_count_nested_time() {
        let outer = contain("outer", || {
            let before = BUDGET.with(|b| b.get().unwrap().deadline);
            let _ = contain("inner", || std::thread::sleep(Duration::from_millis(30)));
            let after = BUDGET.with(|b| b.get().unwrap().deadline);
            (before, after)
        })
        .unwrap();
        if let (Some(b), Some(a)) = outer {
            assert!(a >= b + Duration::from_millis(30));
        }
    }

    #[test]
    fn escalation_abandons_after_three_files_whatever_the_order() {
        let e = Escalation::new();
        e.record("X", "c.c");
        e.record("X", "a.c");
        e.record("X", "a.c");
        assert!(!e.abandoned("X"), "one file twice is still one file");
        e.record("X", "b.c");
        assert!(e.abandoned("X"));
        assert!(!e.abandoned("Y"));
        assert_eq!(e.abandoned_rules(), vec!["X".to_string()]);
    }

    #[test]
    fn render_names_stage_cause_rule_and_file() {
        let f = ScanFailure {
            stage: Stage::Rule,
            file: "a.c".into(),
            rule_id: Some("MEM35-C".into()),
            cause: Cause::Panic,
            message: "begin > end".into(),
            location: Some("mem35_c.rs:180:50".into()),
        };
        assert_eq!(
            f.render(),
            "rule failure (crashed): MEM35-C: a.c: begin > end [at mem35_c.rs:180:50]"
        );
        let p = ScanFailure {
            stage: Stage::Prescan,
            rule_id: None,
            cause: Cause::StepLimit,
            ..f
        };
        assert!(p.render().starts_with("prescan failure (step limit): a.c:"));
    }
}
