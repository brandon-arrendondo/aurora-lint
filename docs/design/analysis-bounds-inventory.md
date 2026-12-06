# Inventory: where the analysis bounds its own work

**Status:** snapshot taken when ADR-0017 was adopted. Each entry names its
file and function; line numbers drift, so they are not given. Re-derive
before you rely on any one entry.

ADR-0017 says a bound that cuts an analysis short must be **reported**
(exit 3), unless its fallback is a **sound over-approximation**. Each bound
is classified below by what happens when it is hit:

- **reported**: the scan says so;
- **sound**: the fallback keeps findings conservative, e.g. widening to
  the type's range, or "not proven, so report";
- **silent**: it returns what it has, and a caller may read that as "no
  finding" or "proven safe".

Silent bounds are the follow-up work ADR-0017 names. Each becomes a sound
fallback or a reported bound.

Kinds:

- **a** recursion turned into an explicit stack;
- **b** depth cap;
- **c** fixpoint or worklist iteration cap;
- **d** size or count cap;
- **e** time limit.

## Measurements behind the defaults (one node, not project figures)

- **Step budget.** The busiest unit of work across the twelve corpora took
  about 125,000 checkpoint steps (MSC12-C on hostap's `ctrl_iface.c`),
  measured again once the init-state, null-state and value-range block
  replays took a step per statement; before them it was about 126,000
  (EXP34-C on lua's `lvm.c`). With the
  value-range and init-state iteration caps raised a hundredfold, the
  busiest took 5.5 million steps. So the 50 million default leaves about
  two orders of magnitude of headroom on real code.
- **Non-convergence.** The init-state cap was reached on three files across
  two of the twelve corpora (listed in its row), and still was at a hundred
  times the cap: its transfer is not monotone. Accumulating the entry
  states at loop heads fixed that, and none of the corpora reaches it now.
  The value-range cap was reached on four files for a missing widening
  point; after that fix none of the corpora reaches it, and the cap itself
  now falls back soundly.
- **Reported caps.** The reaching-definitions, null-state and init-state
  iteration caps are not reached on the twelve corpora (and the first two
  not on the Juliet suite), so ADR-0017 has them report: reaching one means
  a runaway.
- **Size ceiling.** The largest file the corpora scan is about 4 MiB
  (raylib's `miniaudio.h`). The largest real C inputs a scanner meets are
  amalgamations and SDK headers of 9-10 MiB (sqlite3.c, the Windows SDK's
  biggest WinRT header). The 64 MiB default is several times either.
- **Nesting ceiling.** On the scan's 16 MiB stacks, the prescan and the
  rules get through 10,000 tree levels of braces, parentheses, an operator
  chain and an `else if` ladder without overflowing, and braces,
  parentheses and the chain overflow by 20,000. The 5000 default is half
  the deepest that survives. (Near that depth a few rules still run past
  the rule time limit on a long chain or ladder. One whose slow loop has
  no checkpoint is not stopped by the limit; the watchdog ends the whole
  scan, exit 3, once it has run twice the limit, 600 s by default. That is
  a speed problem of those rules, not an overflow.) The deepest real
  header measured is 620 levels (the Windows SDK's `d3d9helper.h`); the
  deepest fixture, a stack-safety test of 2000 nested `if`s, is 4009.
- **Refusals the scan does not report.** Two outputs leave refused files
  out, for every cause (too large, not source text, too deep, parse
  budget). The
  interactive TUI skips a file its parse refuses without saying so; only
  the command line reports refusals. The JSON export (`-e FILE.json`) carries no
  refusals, where the text output and SARIF do. Both are known gaps.
- **Comment-heavy input.** A comment-heavy file used to cost time
  quadratic in its length: walks that took a node's children by index
  re-walked every earlier sibling, comments included, for each one. They
  iterate the children instead, and the cost is now linear: 2 MiB of comment padding takes about
  1.3 s under the default rules. A test checks the ratio, not the time.

## Checkpoint sites

`containment::checkpoint` is called once per iteration in:

- the reaching-definitions, null-state, init-state and value-range
  worklists;
- CFG construction (once per statement);
- the block replays behind the init-state, null-state and value-range
  queries (`get_var_info_at_with_config`, `is_null_deref_at`,
  `get_var_state_at`, `get_var_range_at` and `eval_expr_range_at`; once per
  replayed statement): each query replays its block from the top, so a
  block of n statements costs n² over its queries;
- macro rescans;
- the unknown-identifier repair loop;
- the per-expression loops of INT02-C, INT30-C and INT32-C (once per
  candidate operator);
- the per-node loops of ARR00-C, ARR37-C, EXP02-C and MSC12-C (once per
  candidate node);
- STR30-C's literal-origin trace (once per expression it asks about): a
  variable assigned from itself in many branches reaches the same
  questions by many paths, and the budget must see a trace that runs
  long.

## Scan level (ADR-0017)

| Where | Bound | Kind | On hit |
|---|---|---|---|
| `containment::checkpoint` | step budget, `--rule-step-limit` (50M) | d | reported |
| `containment::checkpoint` | `--rule-time-limit` (300 s), read when the 250 ms clock tick moves, and every 4096 steps if no tick does | e | reported |
| `containment::start_watchdog` | max(2× limit, limit + 60 s) | e | reported; ends the scan with exit 3 |
| `containment::Escalation` | 3 failing files | d | reported; the rule is abandoned |
| `analyze::WORKER_STACK_BYTES` | 16 MiB per analysis thread | a/b | a stack overflow aborts the process and cannot be contained |
| `input_guard::admit` | `--max-file-size` (64 MiB); the substrate's `classify_file` on the first 8 KiB | d | reported (stage `input`); the file is skipped, a header read only for its facts included, as is a source include resolution reads for the includes it names (a refused one adds no include edges) |
| `input_guard::admit_tree` (in `CParser::parse_file`) | `--max-nesting-depth` (5000 tree levels), measured after parsing | d | reported (stage `input`, cause `too deep`), a header read only for its facts or a source read for its includes included; the file is skipped by every parse caller, so no recursive walk sees it |
| `input_guard::parse_budget` (in `parse_with_recovery` and the C++ header check) | `--max-parse-steps-per-kib` (2,000 + 256/KiB steps) | d | reported (stage `input`, cause `parse-budget`), a header read only for its facts included; a header the C++ check cannot decide in budget is refused, not guessed |
| `input_guard::large_file_permit` | files over 8 MiB analysed one at a time | d | none needed: it orders the work, it does not drop any |

## CFG and dataflow

| Where | Bound | Kind | On hit | Effect if hit |
|---|---|---|---|---|
| `cfg::CfgBuilder::process_statement` and its siblings | none: native recursion per nesting level, with a checkpoint per statement | – | stack, see above | – |
| `mutex_lifetime::Walk::statement` (CON05-C, CON31-C, POS48-C, POS52-C) | an explicit stack of continuation frames, one per nesting level, on the heap | a | – | was native recursion of about six frames per level, which overflowed a debug build's 16 MiB scan stack near 850 levels, well inside `--max-nesting-depth` |
| `dataflow::compute_reaching_definitions` | blocks × (defs+1) + blocks | c | **reported** (`cap_reached`) | was silent: unvisited blocks read as "no reaching definition", so MSC13-C reported false positives |
| `null_state::run_null_state_worklist` | 500 × blocks | c | **reported** | was silent: missing state reads as not null, so EXP34-C missed findings |
| `init_state::analyze_init_states_with_statics` | 500 × blocks | c | **reported** | was a warning (`not_converged`): EXP33-C hit it on sqlite `ext/fts5/fts5_index.c` and `src/json.c`, and valkey `src/valkey-cli.c`, until loop-head entry states accumulated. Its `worklist.contains` is O(n) per push |

## Value ranges

| Where | Bound | Kind | On hit | Effect if hit |
|---|---|---|---|---|
| `value_range::analyze_value_ranges` | `VRA_BLOCK_LIMIT` = 150 blocks | d | silent: no ranges | **hit routinely**. Mostly lost suppressions, so extra findings in large functions |
| `value_range::analyze_value_ranges` | 500 × blocks iterations | c | **sound + warning**: the function gets no ranges (`not_converged` counts it) | was hit on four files (hostap `hostapd/ctrl_iface.c` and `wpa_supplicant/ctrl_iface_udp.c`, valkey `src/rdma.c`, pureftpd `src/bsd-getopt_long.c`) because a backward-goto loop head was never widened. Widening now applies there too, and none of the corpora reaches the cap |
| `value_range::maybe_widen` / `widen_typed` | widen after 3 visits | c | sound | – |
| `const_eval` `resolve_*_var_range` | 3 identifier hops | b | silent | unresolved range, either direction |

## Prescan and function summaries

| Where | Bound | Kind | On hit | Effect if hit |
|---|---|---|---|---|
| `prescan::collect_local_tainted_vars` | none: runs to its fixpoint (was `MAX_LOCAL_TAINT_PASSES` = 4) | – | terminates: each pass only adds to a finite set | – (the cap used to turn into a "clean" verdict for closed callees that FIO30-C trusted) |
| `prescan::propagate_param_buffer_sizes` | `MAX_BUFFER_PROP_PASSES` = 6 | c | silent | deep forwarders leave buffer sizes unknown |
| `prescan::propagate_param_null_states` | `MAX_PROPAGATION_PASSES` = 64 | c | warns on stderr, but no exit 3 | either direction; the measured worst case is 19 passes |
| `function_summary::propagate_*` (18 cross-file passes: frees, taint, stores, closes, clears, returns_allocation, may_leave_null, …) | none: each runs to its fixpoint (was 10 passes) | – | terminates: each pass only adds facts to a finite set or sets a flag one way | – (the cap used to stop wrapper chains deeper than 10; curl's store and hostap's free propagation ran past it) |
| `function_summary::macro_calls_taint_source` | 8 nested macros | b | silent | missed findings |
| `function_summary::writes_on_all_paths_capped` | depth 96 | b | sound (no write credit) | – |
| `function_summary::clean_paths` | depth 96 | b | silent ("claims nothing") | missed findings |
| `function_summary::compute_conditional_write_return_correlation` | 8 contexts | d | sound (no proof) | – |
| `out_param_nonnull::Walk::block` | 64 paths | d | sound | – |
| `noreturn::infer_terminating_definitions` | 4 rounds | c | silent | **also order-dependent**: it iterates a randomly seeded `HashMap` while updating it, so a chain of 5 or more terminating wrappers resolves or not from run to run. A determinism bug in its own right |
| `side_effects` SCC fixpoint, `tarjan_sccs` | none; monotone over a finite set | a | – | terminates |
| `side_effects` macro nesting | depth 4 | b | sound (opaque), except in lenient mode, where it reads nothing | lenient mode misses findings |
| `const_eval` macro constant and range resolution | none: runs to its fixpoint (was 5 rounds) | – | terminates: each round resolves at least one more name or stops | – (the cap used to leave `#define` chains written against file order unresolved) |
| `const_eval` alias chains | 8 links | b | silent | renamed allocator/free chains go unseen |
| `check_macros` | `MAX_DEPTH` = 8 | b | sound | – |

## Macro expansion

| Where | Bound | Kind | On hit | Effect if hit |
|---|---|---|---|---|
| `macro_expand` `expand_named` / `rescan` / `released_param_indices` | `MAX_EXPAND_DEPTH` = 32 (checkpoint per rescan) | b | silent: partial expansion | constructs hidden from rules |
| `macro_expand::nested_builds` | 32 | d | sound for "all" consumers | – |
| `macro_expand::evaluation_at_depth` | `MAX_MACRO_FORWARDING` = 4 | b | silent | under-counts multiple evaluation (PRE31/PRE12) |

## Preprocessor, parse repair, includes

| Where | Bound | Kind | On hit | Effect if hit |
|---|---|---|---|---|
| `unknown_identifier_recovery::parse_with_recovery` | 8 reparses (checkpoint per pass) | c | silent: ERROR subtrees remain | missed findings in macro-heavy files. Only `--report-macro-gaps` shows it |
| `unknown_identifier_recovery` lookback | 4 tokens | d | silent | same as above |
| `paren_preproc_guard` | 64-line statement lookback | d | silent | misparse, either direction |
| `compile_commands` response files | depth 8 | b | silent: the file is dropped | lost `-D`/`-I`, either direction |
| `resolve_includes`, `IncludeClosure`, `concurrency_roots` | explicit queue and visited set | a | – | terminate |
| `prescan::walk_beyond_search_path` (DCL31-C's stand-down decision only) | explicit queue and visited set; each file read once; suffix matches memoized per spelling | a | – | terminate |
| tree-sitter parse | `--max-parse-steps-per-kib` (2,000 + 256/KiB parser progress steps), each parse | d | the first parse: reported (stage `input`, cause `parse-budget`), the file is skipped. A repair's re-parse: silent, the repair is dropped and the first tree stands | error recovery is quadratic on some malformed input (a comment followed by 4,000 stray ` */` lines takes seconds, the repair loop re-parsing it several times); no file of the twelve corpora needs more than 0.023 steps per byte, against the default's 0.25 (measured in the substrate with tree-sitter 0.25, -c 0.24, -cpp 0.23; re-measure after a grammar bump) |

## Utility helpers

| Where | Bound | Kind | On hit |
|---|---|---|---|
| `guard_dominance::is_nonnull_by_exhaustive_case_guards` | 4 case variables | d | sound |
| `result_checks::tested_from` | 2 copy hops | b | sound |
| `signal_handlers::local_fn_ptr_targets` | depth 4 | b | silent: missed handler registrations (SIG rules) |
| `signal_handlers` forwarder discovery | 4 rounds | c | silent |

## Individual rules

Most rule-level bounds are ancestor walks or heuristic windows, depth 3 to
20, that stop looking for a guard. They are sound, because a guard not
found means the finding is reported. The silent ones that can miss
findings:

- EXP10-C `MAX_EXPR_DEPTH` = 256;
- DCL02-C `MAX_SCOPE_DEPTH` = 100;
- WIN05-C `MAX_WRAPPER_DEPTH` = 4;
- WIN00-C 4 flag-macro rounds;
- FIO30-C `MAX_TAINT_ITERATIONS` = 16;
- SIG30-C macro depth 8;
- ARR30-C alias-taint passes (4) and cast-alias passes (3);
- MEM33-C gives up on expressions over 200 characters;
- MEM35-C 10-ancestor walk;
- EXP03-C depth 20;
- INT34-C `OPERAND_TYPE_DEPTH` = 32, on how deep the shifted operand's type
  is followed through parentheses, casts, subscripts and arithmetic, and how
  many block-scope typedefs are followed. Past it the operand's type is
  unknown, so a constant amount is reported only when it reaches the width
  of every standard integer type or is negative: findings can only drop.
  Without it a machine-generated sum thousands of terms deep ran the rule
  past its time limit; hand-written operands nest a few levels, so 32 leaves
  ample room.

INT32-C `BOUNDED_ADDITION_NODES` = 64 is sound. It caps the size of a
signed addition whose operands' bounds are asked whether it stays in its
type. A larger addition is not proven in range, so it is reported as it was
before this check: every earlier skip still applies to it. Each `+` of a sum
is checked and its bounds type every operand beneath it again, so a
machine-generated sum a thousand terms long ran the rule past its time limit
without the cap.

INT31-C `MAX_CONFIGURATION_RUNS` = 16 is reported, not silent: it checks a
function once per build of each type name whose `#define`s differ in the
sign they give it (ADR-0010 D1), and a function with more builds than that
is checked in the first 16 only. The scan names the file, the function and
the type names left out as a warning (`containment::bound_reached`), and the
findings it made stand.

Two more INT31-C bounds are reported the same way, each once per file:

- `MAX_PATH_CONDITIONS` = 8: the sets of macro states kept per header for
  the `#include` paths reaching it from one file, after a set another one
  covers is dropped. A path past them is not followed, so a header it alone
  reaches is not read there, which can drop a finding or a build. The
  warning is given only when no unconditional path reached the header in
  the end.
- `MAX_OVERRIDE_CHOICES` = 64: the builds tried for one definition and use
  against the later conditional `#define`s and `#undef`s of the name.
  Overrides leaving one way out are tried first, so only overrides that
  leave a build a choice use it up. Past it the definition is read as in
  force, which keeps its finding.

Two rules slice text by byte offset and can panic on non-ASCII source:
FIO17-C's 200-character window and ARR00-C's 50-character lookback. Under
ADR-0017 that is now a reported rule failure, and each is a bug to fix.

## No bound at all

Nothing found iterates without a bound in a way that could fail to
terminate. The unbounded fixpoints are monotone over finite sets, and the
graph walks keep visited sets. The real exposures are:

- unchecked native recursion: CFG construction, dataflow definition
  extraction and the prescan collectors, all relying on the 16 MiB stack;
- the worklists whose termination rested on their caps. The null-state cap
  is never reached on the corpora and is now reported when hit. The
  value-range cap was reached for a missing widening point, now fixed. The
  init-state cap was reached on real code because its transfer is not
  monotone; its loop heads now accumulate, so it converges and is reported
  when hit.
