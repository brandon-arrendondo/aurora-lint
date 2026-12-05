# ADR conformance: known departures (v0.6.0)

**Status:** swept 2026-09-25 against `ca377036`, before the v0.6.0 freeze;
rows marked against main at `e7764d02` (2026-09-29), again at `0297353e`
(2026-10-01) and for the integer-facts rows at `aa24cca3` (2026-10-04). A
struck row is fixed,
with what landed beside it; a partly fixed row says what remains. This doc
goes stale as fixes land; the rows are the checklist.

## What this is

A read-only sweep of every rule and shared analysis primitive against the
labeling ADRs: ADR-0005 (misfires), ADR-0006 (resolve identifiers, don't
match spelling), ADR-0010 (every compilable configuration counts) and
ADR-0011 (what counts as proof). Each row is a place where detection
contradicts one of them. Assert handling (ADR-0010 Decision 5) was fixed
separately and is not listed.

## Tiers

- **Tier 1: fixed before v0.6.0.** Everything in section A (shared
  primitives), the EXP34-C rule-local proofs in section B, and STR38-C's
  nondeterministic output. One fix in a shared primitive changes many
  rules, and EXP34-C carries the published real-world figure.
- **Tier 2: known departures in v0.6.0, fixed in v0.6.x.** The rest of
  section B: rule-local rows, one change per rule family. Most are misfires
  (ADR-0005), so fixing them mainly removes false positives. Until a
  family lands, published per-rule figures for its rules carry this
  caveat.
- **Moved from Tier 1 to v0.6.x:** reaching definitions keyed by name
  (A4), MSC13-C's per-arm reads (A3), and the A2 rows that do not follow the
  data model yet (buffer sizes, alignment, a few rule-local tables). All are
  known departures in v0.6.0; section H lists the behaviours that remain.

Section C lists the rulings the fixes depend on; section D, items outside
these ADRs.

## Columns

- **Dir**: what a fix does to the output. `+` adds findings that a shortcut
  was suppressing; `-` removes findings a misfire was producing.
- **Conf**: C = confirmed in code; S = suspected, needs a probe; P = needs a
  policy ruling rather than a fix.
- **Covered**: whether a tracked change already covers it, or "new".
- Line numbers are approximate (±10). **[V]** rows were re-read a second
  time.

---

## A. Shared primitives. One fix reaches many rules, so do these first.

### A1. Caller-set proofs with no linkage gate (ADR-0011: caller set; libraries and -rdynamic count as external)

The correct pattern already exists as `prescan::seedable_param_states` and `callsite_param_proven_nonnull`, which are gated on `has_internal_linkage && !address_taken`. Every row below lacks that gate.

| where | shortcut | consumers | dir | size | conf | covered |
|---|---|---|---|---|---|---|
| ~~prescan.rs `aggregate_callsite_int_args` (2016), plus the per-file call in analyze/mod.rs:945 **[V]**~~ | A parameter is narrowed to the constants every caller passes. The only gate is `header_declared`. The per-file call passes `&HashSet::new()` as the header set, and its result overlays the project table. An exported fn with one in-file `f(2)` therefore gets range [2,2] in `value_range::build_initial_state`. **Fixed since the sweep:** Every caller-set aggregation now needs a closed caller set (internal linkage, address never taken), and the per-file call marks what this file and the prescan take the address of before it aggregates. | every VRA rule: ARR30, INT08/10/16/30/31/32/33/34 | + | 2 sites | C | new |
| ~~prescan.rs `aggregate_callsite_validated_args` (2570) → ARR30 `param_validated_by_callers`~~ | "Every call site guards the arg" makes the index parameter validated. No gate at all; its doc says header-declared fns are deliberately not skipped. **Fixed since the sweep:** A function whose caller set is open is skipped, and the header-declared exception is gone. | ARR30 | + | 1 fn (8 findings measured) | C | tracked |
| ~~prescan.rs `aggregate_callsite_buf_args` (2388), `_field_buffer_sizes` (2443), `_taint_args` **[V]**~~ | Gated only on `header_declared.contains(callee)`. A non-static fn with no header prototype, called through a pointer, or exported via -rdynamic is treated as having a closed caller set. **Fixed since the sweep:** Each is gated on a closed caller set; for an open one the taint aggregation records only a tainted verdict, never a clean one. | STR31 `caller_min_buffer_for_param`/`param_dest_bounded_by_caller`, ARR38 `copy_bounded_by_caller_struct_field`, STR02, FIO30 | + | 3 fns | C | new |
| int_provenance.rs `parameter_is_risky` (80) | A parameter counts as bounded when every known caller is taint-free. No linkage check, and the caller map is keyed by name. **Partly fixed since the sweep:** Needs a closed caller set with at least one caller, walked up the reverse call graph. Remaining: the caller map is keyed by bare name, and a taint-free caller still stands for one that passes bounded values. | INT30, INT31, INT32, FLP03 | + | +302 measured | C | tracked |
| ~~ENV03/ENV33/STR02 `callers_are_all_clean`~~ | Sink suppressed when every in-tree caller is clean. No linkage gate. ENV03 walks only one level. **Fixed since the sweep:** The three share one clean-caller check that needs a closed caller set, and ENV03 walks the whole chain. | ENV03, ENV33, STR02 | + | – | C | tracked |
| ~~FIO30-C `is_potentially_unsafe_format_string` (1211-1245)~~ | A format-string parameter is treated as safe when `has_local_caller && !param_is_interproc_tainted`. No linkage gate, and "not tainted" is weaker than "safe". **Fixed since the sweep:** Both clean-caller exits need a closed caller set. "Not tainted" is still weaker than "safe", but only over callers the scan sees in full. | FIO30 | + | small | C | new (same class as the taint caller vote) |
| ~~concurrency_roots.rs + prescan `compute_concurrency_reachable` (1057)~~ | Code that nothing reaches from a thread root in the tree is treated as not concurrent (`if !is_reachable { continue; }`). Exported fns and globals of libraries or -rdynamic executables have external callers. Roots are also under-collected: no sigaction, pthread_once or field-dispatch spawns. **Fixed since the sweep:** A function with an open caller set (exported, or its address escapes) is a thread root, which also covers sigaction, pthread_once and field-dispatch handlers. Roots are still matched by bare name. | CON03, CON07 | + | medium | C | new |
| ~~DCL19-C `check` (84-110)~~ | The message asserts "only used within this file" for a non-static fn without considering other translation units or external linkage. **Fixed since the sweep:** A function another scanned file calls is skipped, and the message says what was checked. | DCL19 | - / message | small | C | new |
| ~~ARR30 `check_unvalidated_param_index` (2689), `is_subscript_violation` (3487); ARR00 `check_subscript_bounds` (1374)~~ | A static fn with an enum- or typedef-typed index parameter is treated as proven safe, with no call-site check. A C enum does not constrain the value. **Fixed since the sweep:** The enum- and typedef-typed exemption is gone; the type only routes the parameter to the buffer-bound check. | ARR30, ARR00 | + | small | C | new |
| ~~ARR00 `check_loop_array_access` (1231)~~ | "Function parameters are assumed to be valid" **Fixed since the sweep:** The "parameters are valid" early return is gone. | ARR00 | + | trivial | C | new |

### A2. Implementation-defined widths used as proof (ADR-0011 basis 4)

**Ruling:** integer facts are declared, not assumed. The default credits only
what ISO C guarantees (C11 5.2.4.2.1: the minimum widths, the conversion-rank
order, the exact width of an exact-width type). A width, limit macro or
`sizeof` that neither the data model nor the project's own keys fix is
unknown, and no rule proves anything from it in either direction. Benchmark
corpora declare their model.

Landed for v0.6.0: a data model (`iso`, `ilp32`, `lp64`, `llp64`) is a named
bundle of plain keys (`int_bits`, `long_bits`, `pointer_bits`,
`wchar_t_bits`, `char_signed`, ...), read as if its lines were in the
project's configuration. Precedence, highest first: the command line, the
project's `[environment]` keys (each fact can be set on its own), the data
model's bundle, and the ISO floor. `iso`, the default, loads nothing. Each
question has a guaranteed answer, which a proof that a value fits may use,
and an exact one, which is unknown unless a fact fixes it. Rows below that
moved are struck; a row that did not move says why it waits for v0.6.x.

| where | shortcut | consumers | dir | conf | covered |
|---|---|---|---|---|---|
| ~~ast_utils.rs `integer_type_width` (1487)~~ | Its doc said: "pinned x86_64 LP64 model... callers use this to *suppress*". **Fixed:** It takes the resolved facts and answers only what they fix: the guaranteed minimum, and the exact width where one is declared. A spelling it does not recognize, a typedef included, gives no width. | INT08, INT31, INT34, API00 `is_defined_unsigned_shift`, EXP14 | + | C | landed |
| ~~const_eval.rs `BUILTIN_LIMIT_MACROS` (253), `resolve_sizeof_type` (297)~~ | INT_MAX=2^31-1, LONG_MAX=i64::MAX, CHAR_MIN=-128 and sizeof(long)=8 drove fits and non-zero proofs. The builtins won over a file's own #define. **Fixed:** The builtin table is built from the facts (`builtin_constants`): a limit macro or `sizeof` is a constant only where they fix it. Under iso an unfixed limit is a range bounded by its guaranteed minimum, and `sizeof` of an exact-width type lies between 1 and N/8. A file's own `#define` of such a name wins over the builtin. | INT08/10/30-34, FLP03, all const_eval users | both | C | landed |
| ~~const_eval `promoted_range_for_type` (233) + `PROMOTED_ARITH_BITS=32`~~ | "narrow op narrow can't leave int" is true only for a 32-bit int. **Fixed:** The constant is gone. `promoted_range_for_type` takes the model, and the width every operation is done in is the `int` width the facts guarantee: 32 on a declared model, 16 under iso. The no-overflow proof therefore holds on a declared model only; under iso a narrow operand's guaranteed range is a witness of overflow, not a proof of safety. | INT08, INT30, INT32 | + | P | landed |
| buffer_size.rs `sizeof_type_bytes` (118), `extract_sizeof_value` (168) | long/pointer/size_t = 8, wchar_t = 4. `extract_sizeof_value` falls back to a substring scan, then to "Default to pointer size" 8, so `sizeof(struct foo)` gives 8. **Moved to v0.6.x:** this table is shared by the buffer-size rules and does not follow the data model yet. | ARR30, ARR38, STR31 | both | C | v0.6.x |
| value_range `extract_var_type_from_declaration` (203) | char is signed 8-bit, long is 64-bit. **Partly fixed:** The width comes from the facts (`declared_width`), and an unknown width under iso leaves the range unbounded instead of guessing. Remaining: plain `char` is still taken as signed from its spelling, whatever `char_signed` says. | all VRA rules | both | C | landed (width), v0.6.x (char) |
| ~~overflow_helpers `is_portable_64bit_signed` (511)~~ | intptr_t and ptrdiff_t are called 64-bit "on every data model". **Fixed:** `is_64bit_signed` takes the model. `long long` and `int64_t` are 64-bit everywhere; `long`, `ptrdiff_t` and `intptr_t` only on a model that says so. | INT32 | + | C | landed |
| ~~rule-local, moved:~~ INT02 `classify` (410); INT30 `operand_width` (2376), `check_allocation_size_wrap` (1401), `calloc_product_fits` (1662); INT34 widths; INT08 narrow +/- (~215) | Same class, rule-side. **Fixed:** Each reads the facts. An operand's width is what the data model guarantees, and a product or sum is judged by the width it is guaranteed. | those rules | mostly + | C | landed |
| rule-local, not moved: ARR38 `sizeof_type` (3041, incl. `"twoIntsStruct" => 8`); size_analysis `find_element_size` (unknown → 4); EXP36 alignment table; API07 `check_type_confusion`; STR31 `%d` = 11 chars | Same class, rule-side. **Moved to v0.6.x:** ARR38 and `find_element_size` read the shared buffer-size table above, EXP36's alignment table and API07's text type map (int = 4, long = 8) are fixed by spelling, and STR31's formatted-length arithmetic assumes a 32-bit int. None follows the data model yet, so the ARR30, ARR38 and STR31 buffer sizes stay as they were. | those rules | mostly + | C | v0.6.x |

### A3. One configuration assumed, or exclusive #if arms merged (ADR-0010 D1/D4)

| where | shortcut | consumers | dir | conf |
|---|---|---|---|---|
| const_eval `collect_macro_constants` (484) → cfg.rs `evaluate_constant_condition` (917) | The first definition wins among live build-config arms (`#ifdef X #define F 0 #else #define F 1`), and the CFG then drops the branch as constant-false. The lookup is also by spelling, so a local that shadows a file-scope const or enumerator gets folded too (0006). **Partly fixed since the sweep:** The CFG prunes only on constants fixed in every configuration: a name whose live arms disagree, or an overridable `#ifndef` default, is not folded, and an identifier that binds to a local or parameter is never folded. Remaining: `collect_macro_constants` still keeps the first definition for its value consumers (VRA, INT ranges). A file's own `#define` of a limit name now wins over the builtin. | every CFG rule: EXP33, EXP34, MEM01, MSC13, ARR30, INT08/10/16/30-34, VRA | both | C |
| ~~init_state.rs `collect_file_scope_constants` (2543) **[V]**~~ | `type_text.contains("static") \|\| contains("const")`, so a mutable `static int debug = 0;` is a compile-time 0. It is keyed by name, so a shadowing local inherits it (0006). It walks every #if/#else arm and the last one wins. **Fixed since the sweep:** A const object folds; a static folds only when nothing is proven to write it. Arms that disagree give the name no value, `#elifdef` and tentative definitions are read, a file-proven-dead arm is skipped, and a name that binds to a local or parameter is dropped. | FIO30 dead-branch pruning, EXP33 | both | C |
| ~~const_eval `collect_non_const_static_defs` / `static_var_assigned_after` (666/726)~~ | A mutable static counts as constant if a text scan finds no `X =`, `op=`, `X++` or `X--`. It misses `++X`, `&X` passed out, and writes through pointers, so the CFG prunes live branches (0011 b3). **Fixed since the sweep:** The text scan is replaced by a write proof on the AST, by resolved occurrence: assignment, `++`/`--` either side, `&x`, a mention in a macro body or a function-like macro's arguments, and a block-scope `extern` all count as writes. | CFG rules | - (misfire) / + | C |
| macro_expand `collect_function_macros` (89), `collect_rec` (780) | The first definition wins among arms the platform profile can't settle. `macro_nulls/frees/writes_param_indices` and bodies of ALWAYS/NEVER-style macros describe one arbitrary configuration. dead_regions.rs counts about 451 such names, with sqlite ALWAYS → (1) as its example. **Partly fixed since the sweep:** Every live definition is kept; the parameter facts (frees, nulls, writes, outputs, clears) hold across all of them, merged in the direction each consumer names; only header definitions are alternatives across files. Remaining: expansion itself still uses the first definition, so the bodies of ALWAYS/NEVER-style macros and other expansion consumers still describe one configuration. | EXP33/34/10/36, MSC13/37, ARR30, DCL13/31/41, MEM03/12/30/31, INT32/34, PRE31, WIN05 | both | C |
| const_eval `collect_macro_aliases` (422) via `merged_macro_aliases` | `#define ALIAS x` is collected from every arm and the last wins. WIN05 is the example: an #ifdef HKLM/HKCU choice drops the HKLM finding. **Partly fixed since the sweep:** The single alias map holds only aliases with one target in every definition; WIN05, STR02, ERR33, ENV33, MEM30 and MEM31 see every target of one defined two ways. Remaining: ENV03, FIO30, WIN00, DCL31 and the other consumers use only settled aliases, so they now miss a finding through an alias with two targets. | WIN05, STR02, ERR33, ENV03, ENV33 and about 10 more | + | C (primitive), S (impact) |
| guard_dominance.rs `BLOCK_LIKE_KINDS` (652) **[V]** | `preproc_else`/`preproc_elif` are treated as block level, so a guard in one arm is credited for a site in the other. The doc admits it. | has_dominating_comparison (API00, ARR30, ARR38), dominating_conditions (EXP33, INT30), the limit guard (INT30, INT32), has_dominating_dereference (null_state), call_arg_guards (ARR30) | + | C |
| ~~noreturn.rs `infer_terminating_definitions` / `collect_noreturn_function_names` (158)~~ | Definitions from exclusive #if arms go into one name set, so a name terminating in any arm is noreturn in all. **Fixed since the sweep:** A name is noreturn only when every live definition terminates, and a definition in any file that can return removes it. | per-file CFG, MEM30, MEM31 | + | S |
| MEM31-C `statement_cannot_fall_through` `None => own` (4706), `visit_preproc_chain` (2382) | A lone #ifdef arm with no #else is assumed compiled. `#ifdef DEBUG return; #endif` hides a double free (reproduced by the auditor). | MEM31 | + | C |
| MEM31-C `analyze_node`/`visit` (1662, 1831) | State leaks out of `#if 0`: `#if 0 free(p); #endif free(p);` reports a double free (reproduced). | MEM31 | - | C |
| MEM30-C `uaf` (5146), `mark_arg_freed` (3957) via `preproc_conditional_between` (5398) | Any #if/#ifdef/#else/#endif line between free and use drops the finding, even a self-contained `#ifdef DEBUG log(); #endif`. | MEM30 | + | C |
| EXP33 `enclosing_ifdef_guard_key` (530), `has_macro_shadow_definition` (678) | Only the nearest #ifdef is compared, and any `#define var` in the body suppresses. | EXP33 | + | C |
| API00 `check_validation_patterns` (810) | Descends into #ifdef/#else, so a NULL check in one arm validates every configuration. | API00 | + | C |
| FIO22 `process_statement` (139-205) | `preproc_if`/`preproc_ifdef` fall to `_ => {}`, so every open, close and spawn inside a #if arm in a function body is invisible, including the usual `#ifndef _WIN32 ... fork()`. | FIO22 | + | C |
| FIO24 `check_close_call`/`check_fopen_call` (330/280); FIO46 (70-170); FIO01 `check_scope` (105-180); FIO13, FIO50, FIO45 sequencing; POS53, POS51 | Operations are sequenced in source order by argument text, so exclusive arms (and if/else) merge. Example: `#ifdef _WIN32 closesocket(s); #else close(s); #endif` is reported as a double close. `PreprocArms::exclusive` is the fix. | FIO24/46/01/13/50/45, POS53/51 | - | C |
| DCL36 `get_linkage` (51-62); DCL40 `check_node` (400-446); DCL07 `find_declaration_params` (183) | Declarations from all arms go into one name map (`#ifdef _WIN32 int f(HANDLE); #else int f(int);` is reported as "incompatible"). DCL36 also treats `extern` as Internal. | DCL36, DCL40, DCL07 | - | C |
| MSC13 `build_decl_start_to_group` (129), `macro_hides_use` (518); MSC37 `collect_returning_macros` (92) | A read in arm A credits arm B's declaration. A `return` in any arm, even a conditional one, makes the macro a path end. **Moved to v0.6.x** (known departure in v0.6.0). | MSC13, MSC37 | + | S / C |
| PRE31 `is_safe_macro_definition` (~205), `scan`/`check_macro_call` (78/122); PRE13 `check_node` (~200) | PRE31 checks only the first arm, and its "rest of the source" window runs to the end of the file. PRE13 pushes `defined(X)` into the #else arm. **Partly fixed since the sweep:** PRE31's first-arm check and rest-of-file window are gone: every arm is judged by how often it evaluates each argument, and a header's macro by every arm. Remaining: PRE13. | PRE31, PRE13 | + | C |
| DCL39 `find_safe_struct_types` (124) | Also 0011 b4: `__attribute__((packed))`/`#pragma pack` count as proof, `contains("padding")` too, and an `_MSC_VER`-only pack arm is credited. | DCL39 | + | C |
| EXP34 `assert_condition` (1804): the `ALWAYS` half | A statement-level `ALWAYS(p)` is credited as non-null. ALWAYS is (1) under SQLITE_OMIT_AUXILIARY_SAFETY_CHECKS. Handled together with the assert half, since it is the same function. **Partly fixed since the sweep:** Strict mode no longer credits `ALWAYS(p)`. Remaining: the default policy still credits it by name, as a strippable assert. | EXP34 | + | C |

### A4. Project-wide maps looked up by name (ADR-0006: a name is not a variable; a tag is not a type)

| where | shortcut | consumers | dir | conf |
|---|---|---|---|---|
| prescan.rs 661/663 `struct_field_types`/`typedef_types` `.extend` | A whole-struct, last-file-wins merge, and these rules read it without the file-first overlay that INT02 and ARR36 have. MEM31's case was reproduced by the auditor. **Partly fixed since the sweep:** A file's own struct tags and typedefs now win over the project's for about twenty rules, including every one listed here except DCL05. Remaining: the merge is still last-file-wins between other files, so a finding that depends on what a typedef names (its width or signedness) can change with the order the files are scanned. The typedef map is also keyed by bare name, so a block-scope typedef that shadows a file-scope one of the same name resolves to the file-scope one. DCL05 `pointer_typedef_names` unions the project's names over the file's own. | EXP14 (`field_type_text`/`width_of_type_text`), EXP36, EXP10, API00, MEM31 (`collect_value_only_fields`, `resolve_macro_based_field_type`), INT10, INT16 (`set_project_context` 98), INT30, INT31, INT32, DCL05 `pointer_typedef_names` | both | C (EXP14, EXP36, INT16, MEM31), S (rest) |
| ~~prescan.rs 667 `noreturn_functions.extend`~~ | A by-name union that includes inferred **static** fns, so file A's `static void fatal(){exit(1);}` makes file B's returning `fatal()` noreturn (reproduced in MEM31). **Fixed since the sweep:** A `.c` file's static noreturn helpers stay its own. | MEM30, MEM31, abort_check_macros (check_macros) | + | C |
| ~~prescan.rs 675 `global_var_null_states.extend`~~ | The doc says "joined across all files", but the code does a last-file-wins extend by bare name. **Fixed since the sweep:** The states are joined. | EXP34 extern globals | both | C |
| overflow_helpers `collect_variable_types` (94); float_typing `collect_variable_types` (180); pointer_typing `expr_is_pointer` (140) | A flat per-function name→type map, file-wide when handed the TU root (API00:159, INT10:136, INT30/32 fallbacks). `expr_is_pointer` resolves the declarator and then lets the map win over it. **Partly fixed since the sweep:** An identifier is typed from its resolved declaration first (locals, parameters, file scope) in the float, integer and pointer predicates, INT30, INT10 and FLP34, and the name map no longer overrides the declarator. INT30, INT32 and INT33 decide that an operand is floating by its resolved declaration and typedef chain, a floating operand making `+ - * /`, `?:` and unary `+`/`-` floating whatever the other operand's type, and an unknown type is never floating; INT33's own name map and textual alias copier are gone. Remaining: INT08 still uses the name map for the floating test, and the name map still answers when an occurrence does not resolve (a header-only global, a declaration under `#if`) and can return another function's local; rule-local maps are unchanged. | API00, INT00/02/08/10/30-33, FLP06/34, ARR36, MSC | both | C |
| dataflow.rs `Definition{variable: String}` / `compute_reaching_definitions` | Reaching definitions are keyed by name, so a shadowing inner x and the outer x are one variable. **Moved to v0.6.x** (known departure in v0.6.0). | MSC13, MEM30, MEM31 | both | C (shape) |
| variable_analysis.rs (all 4 pub fns); size_analysis.rs (`find_element_size`, `find_string_literal_length`, `find_allocation_size`) | Text scans such as `preceding_text.contains(&format!("&{}", var))` and `format!("{} =", var)` with no word boundary. | ARR00, ARR38 | both | C |
| buffer_size.rs `resolve_strlen_based_alloc_size` (562) | Any line in the function (not the reaching definition) with `var = malloc(strlen(..)+1)` returns usize::MAX ("safe"). | STR31, function_summary | + | C |
| ast_utils `is_likely_macro_constant` (2222) | Any ALL_CAPS name is taken to be a constant. | ARR32 and others | + | C |
| null_state `collect_param_pointer_state` (2018) | Pointer-ness from spelling: `name.contains("callback")`, `param_text.starts_with("FILE")`. | EXP34 | ~0 | C (low impact) |

### A5. Inference credited as proof (ADR-0011 b3/b5, "a prior dereference is not a check", name lists)

| where | shortcut | consumers | dir | conf |
|---|---|---|---|---|
| guard_dominance `preceding_if_conditions` / `has_dominating_limit_guard` / `is_integer_limit_name` (666/1081/1057) | Any evaluated comparison counts: the preceding `if` need not exit, and branch direction isn't checked. Any `*_MAX`/`*_MIN` name (e.g. BUF_MAX) counts as a type limit. | API00, ARR30, ARR38, INT30, INT32 | + | S |
| null_state.rs ~1828 → guard_dominance `has_dominating_dereference` (the only caller) | A disjunctive null edge (`if (p && ...)`) is discarded because `p->x` came earlier. That earlier dereference is usually of a parameter seeded NotNull, so it is never reported itself. This is not assert-related; The assert change covers only dereferences inside an assert. **Partly fixed since the sweep:** Policy-gated: strict mode no longer drops the later disjunct; the default keeps the first-site reading. | EXP34 and other null_state users | + | C (behavior), P (the "first site" reading) |
| function_summary `check_never_returns` (1629) | Text-only: no `"return "` in the body plus `contains("exit(1)"/"abort()")` anywhere gives never_returns. A void `if (e) exit(1); work();` qualifies, and so does `txn_abort()`. | ERR33 `is_safe_wrapper_function` (which also has its own `x`/`safe_`/`_or_die` name list), where it has no practical effect: it matters only for a function that is itself in CERT's table, that is, a project's own definition of a library function | + | C |
| init_state `INITIALIZER_SUFFIXES` (218), `match_initializing_function`, `process_unknown_function_call` (1589) | The `*_memset`/`*_strcpy` suffix match runs before the cross-file summary. POSIX read/recv/stat/getaddrinfo count as initializing unconditionally, and so does any unknown callee taking `&var`. | EXP33 (`is_read_in_argument_list` 1927, `check_identifier_read` 975: array → unknown callee counts as initialized), function_summary `library_written_roots` | + | C (order), S (impact) |
| ~~ast_utils `documented_nonnull_parameters` (1200)~~ | A doc comment saying "must not be NULL" exempts the parameter. That is an internal contract, weaker than a `nonnull` attribute, which ADR-0011 already rejects. The code comment says this was deliberate. **Fixed since the sweep:** The function and its prescan collection are gone; neither API00 nor EXP34 credits a documented precondition. | API00, EXP34 | + | P |
| int_provenance `operand_is_risky` (116-176), the opt-in taint gate | Fields, subscripts and untainted locals count as "bounded local state... practically non-overflowing" (`_ => false`). This is suppression by inference; ADR-0001 says it belongs in config. | INT30/31/32, FLP03 | + (large) | P |
| ~~noreturn.rs `NORETURN_ATTRIBUTE_MACRO_NAMES = ["NORETURN"]` (60) + `__attribute__((noreturn))`/`_Noreturn` credit~~ | A name list, and the attribute is compiler-level: a returning noreturn function is UB, not impossible. Under ADR-0011 b4 this is treated like nonnull, unless `_Noreturn` (C11 keyword, 6.7.4) is ruled basis 1. **Fixed since the sweep:** The name list is gone; the GNU attribute counts under neither policy and `_Noreturn` only under the default one (ADR-0015). | CFG rules, MEM30, MEM31, check_macros | + | P |
| null_state `is_nullable_function` (2074) vs dataflow `is_nullable_function` (500) | Two diverging name lists. One includes `"create_int"`, a Juliet leftover. They only add findings. | EXP34, dataflow users | - | C (low) |
| function_summary `is_allocator_name` (1412); argument_objects `allocation_object` (358) | `contains("malloc")`; `os_` prefix stripping (hostap-specific). | MEM rules | both | S |

---

## B. Rule-local rows, by family

These are mostly misfire generators (ADR-0005 via 0006) or single-rule suppressions. Each is small unless marked otherwise, and all are "new" unless a covering task is named.

### EXP
| where | ADR | shortcut | dir | conf |
|---|---|---|---|---|
| ~~EXP34 `is_dominated_by_null_check` / `has_dominating_null_check` (1274-1335) **[V]**~~ | 0011 b5 | Any earlier `if (p == NULL) {...}` before the dereference in byte order clears it, whether or not the branch exits and with no reassignment check. The code says: "programmer assumes error was handled". **Fixed since the sweep:** The check is gone. Only a NULL test whose NULL branch leaves guards a later dereference, through the null-state dataflow, which also sees an intervening write. | + | C |
| EXP34 `is_guarded_by_rc_success` (now 2090-2174) | 0011 b4/5, 0005 | `rc == SQLITE_OK` plus `&p` passed to the call makes p non-null for any callee, without consulting it. sqlite3_prepare itself returns SQLITE_OK with `*ppStmt = NULL` on empty SQL. The fix needs a summary fact, "out-param non-null on success". **Fixed since the sweep, by rewriting it:** The function remains, but a status test now proves the out-parameter only through that summary fact, which the callee's own body must establish; a callee that may store NULL through it leaves the pointer possibly NULL. | + | C |
| ~~EXP34 `is_sqlite_null_safe_api` (888)~~ | 0011 name list | sqlite3_column_*/bind_*/step/mprintf are NULL-tolerant by name in every corpus. **Fixed since the sweep:** The name list is gone. | + | S |
| EXP34 → macro_semantics `is_in_iterator_macro_body` | 0005 | A fixed name table (LL_FOREACH, TAILQ_FOREACH, ...) instead of macro_expand. | both | S |
| EXP37 `check_node` (43-48) | 0006 | `lines_before.contains("complex") && contains("=")` searches the whole earlier file, comments included. Same shape as the old INT02 bug. | - | C |
| EXP40 `find_const_ptr_ptr_decl` (310), `contains_const_keyword` (433) | 0006 | Any declaration in the file containing "const", "**" and the name as a substring. Same shape as the old EXP05 bug. | - | C |
| EXP39 ~~`infer_type_from_name` (844)~~, `check_realloc_cast` (399) | 0006 | ~~Identifiers starting with 'f' are float; `ch` is char.~~ **Partly fixed since the sweep:** The spelling inference is gone, and an undeclared operand is unknown. Operands are still typed from a per-function name map rather than resolved to their declaration, so a name declared with different types in two blocks of one function takes one of them. `source_after.contains("memset(p")` searches the rest of the file. | - / + | C |
| EXP08 `looks_like_struct_pointer`/`looks_like_offset_value` (216-250) | 0006 | Any single-letter identifier is a struct pointer; any name containing "offset" is a byte offset. | - | C |
| EXP43 `find_restrict_declarations`/`track_pointer_assignment` (259-340) | 0006 | `contains("restrict")`, and a function-wide alias map with no flow. | - | C |
| EXP16 `is_function_identifier` (363); EXP11 `collect_bitfield_variables` (145) | 0006 | File-wide name sets, so shadowing locals misfire. | - | C |
| EXP33 `check_deref_read` (1195), `check_subscript_read` (1300); `conditional_output_is_return_guarded` (1089); `collect_param_list_with_indices` (2231) | 0006 / 0011 b5 | Declarators aren't resolved, unlike `check_identifier_read`. Any dominating condition mentioning the result counts, in either polarity. Pointer-ness is taken from `contains('*')`. | both | C |

### MEM
| where | ADR | shortcut | dir | conf |
|---|---|---|---|---|
| ~~MEM31 `process_custom_deallocator` (3634, 3708)~~ | 0011 name list | `contains("safe")`, `destroy_*` or `*_destroy` suppresses a double free even when the summary proves the parameter is freed. **Fixed since the sweep:** The function and the `destroy_`/"safe" exemption are gone. A callee frees an argument only where its body, a macro's expansion or a project declaration proves it. A double free through a callee is reported when its body always frees the argument, and as possible when only some of its definitions do. | + | C |
| MEM31 `is_allocation_call` (4497) | 0005 | The name-prefix allocator heuristic (create_/new_/_dup/build_) runs before `summary.returns_allocation`. | - | C |
| MEM31 `check_for_return_macro` (1063) | 0005 | Any callee whose name contains RETURN, EXIT or ABORT reports every live allocation. Reproduced on `atexit(0)`. | - | C |
| MEM31 `is_this_function_owned_field_target` (2995); `track_allocation_guarded` (1412) | 0006 | Globals count as owned locals. A project-wide `value_only_globals.contains(name)` silences a shadowing local. | both | C |
| MEM30 `LValue::Var` freed state (4613), `union_typed_vars` (1962); `arg_can_be_freed` (3824); GlobalTracker `scan_call_expression` (898) / `scan_identifier_access` (957) | 0006 | Scope-flat freed state, the summaries lookup before identifier resolution, and bare `global_vars.contains(name)`. | both | C |
| MEM30 `is_all_caps_or_literal_constant` (1672) | 0006 / 0011 b4 | ALL_CAPS names are taken as distinct constants, so EAGAIN and EWOULDBLOCK count as disjoint and frees are dropped. | + | C |
| ~~MEM30 `process_call_expression` (3563) etc.; `check_field_access` (5054)~~ | 0005 | `upper_name.contains("REALLOC"/"FREE")` is checked before the summary. **Fixed since the sweep:** Neither name test decides a release. A callee frees only by proof (its body, a macro, or a declaration). A macro proves a free per side: MEM30, which accuses, starts a finding when any live definition frees (ADR-0010 Decision 1), and a direct callee needs only one freeing definition; MEM31, which forgives, needs every live definition to free. It invalidates its argument as realloc does only when it is realloc, is declared with realloc's contract, or its body is proven to reallocate its first parameter. | both | C |
| MEM33 flexible-array detection (1388-1568, 967, 173), `trace_variable_definition` (2457) | 0006 | `var_name.contains("flex")`, file-wide name sets, and `_ptr`/`alloc`/`data`/`buffer` suppressions. | both | C (medium) |
| MEM04 `has_preceding_zero_check` (261) | 0006 / 0011 b3 | A 50-line text window with a substring name. | + | C |
| MEM03 `scan_sensitive_vars_and_clears` (463) | 0006 | `decl_text.contains('*')` includes the initializer, so `size_t password_len = n * 2;` becomes a "sensitive buffer". | - | C |
| MEM02 `collect_var_types` (104) | 0006 | Function-wide name→type map. | - | C (low) |
| MEM00-C `name_has_destructor_token` (198) | 0005 | A name-list exemption: a function whose name has a free/destroy/close-like token (`free`, `destroy`, `delete`, `cleanup`, `release`, `close`, `deinit` and the like) is exempt from MEM00, with no proof it frees anything. | + | C |

### INT / FLP
| where | ADR | shortcut | dir | conf |
|---|---|---|---|---|
| INT00 `find_type_in_source` (338) | 0006 | `normalized_source.contains("long {var};")`, the textbook case. | both | C |
| INT00 `has_subtraction_guard` (601); INT16 `has_non_negative_guard` (702); INT08 `has_overflow_protection` (554/616); INT04 `collect_validations` (230); INT31 `collect_if_bounds_validation` (976), `is_inside_bounds_checked_block` (1789), `is_inside_non_negative_guard` (1876); INT32 `has_function_level_overflow_check_scoped` (3514); INT33 `is_struct_field_validated` (1637), `checks_for_zero` (922), `has_early_return_for_zero` (812), `is_in_safe_branch` (898); INT34 `checks_shift_bounds` (1022), `is_in_safe_branch` (1117); INT30 `has_function_context_check`/`has_preceding_overflow_check`/`has_postcondition_check`/`has_shift_overflow_check`/`uses_wider_type` (2529-2700); FLP03 `is_inside_division_guard` (459); FLP04 `has_validation_check` (143); FLP34 `has_range_checking` (283); FLP36 `has_precision_checking` (non-assert part) | 0006 / 0011 b3 | Guards credited by text co-occurrence: a substring name plus any comparison or limit macro, in any arm, not dominating, sometimes after the operation. **One class; suggest one task per rule family.** | + (large in aggregate) | C |
| INT01 `find_size_t_vars`/`find_int_vars` (107/126); INT08 and INT13 `parse_declaration` (125/96); INT10 `looks_unsigned` (406), `is_in_function_with_unsigned_params` (425), `operand_has_unsigned_type` (303); INT12 `check_field_declaration` (73); INT14 `collect_params_from_list` (111); INT15 `check_printf_cast` (174); INT18 `is_larger_type_variable`/`is_unsigned_variable`/`param_has_larger_type`; INT30 `infer_type` (1709), `is_variable_declared_unsigned` (1833); INT31 `is_signed_type`/`is_unsigned_type`/`is_narrow_type`/`is_wide_type` (2254-2323); INT32 `infer_type_from_identifier_name` (2434), `find_variable_declaration` (2461), `could_be_int_min` (2828); INT33 `extract_base_variable` (789), `find_zero_initialized_vars` (173); INT36 `check_pointer_to_integer_cast` (84); INT07 `is_plain_char_declaration` (172); overflow_helpers `is_short_unsigned_typedef` (460) | 0006 | Type or signedness decided from spelling or declaration text, e.g. `contains("size_t")` matches ssize_t, a name starting with 'u' is unsigned, `contains("ptr")` is a pointer. **One class; suggest one task per rule family.** **Partly fixed since the sweep:** INT10 `operand_has_unsigned_type` and INT30's identifier typing and `operand_width` type an identifier by its resolved declaration. Remaining: every other function listed, including INT10 `looks_unsigned` and INT30 `is_variable_declared_unsigned`. | both | C (INT07 S) |
| INT30 `check_subtraction` (665), `check_increment_decrement` (1219), `is_small_increment_of_opaque` (1864); INT32 `is_small_increment_of_opaque` (3012); INT30 `is_elapsed_time_subtraction` (2090) | 0011 b5 / name list | "practically never wraps" / unknown callee with k ≤ 10 is suppressed; Tick/Time/Clock in a name suppresses. | + | C |
| INT34 `shift_amount_bounded_by_modulo` (419), `mask_bounds_shift_amount` (355); INT31 `rhs_has_safe_mask` (2188) | 0011 b3 | `% N` with N ≤ 64 or `& M` with M ≤ 63 is accepted without comparing to the operand width. | + | C / S |
| FLP02 `collect_float_variables` (150); FLP03 `collect_float_vars` (93), `contains_fp_error_checking` (185); FLP07 `find_long_double_decl` (104); FLP36 `is_long_variable` (106) | 0006 | File-wide float name sets (initializer identifiers included), and `contains("_except"/"_try")` on every node. **Partly fixed since the sweep:** FLP02 and FLP03 type each operand by its declaration; the file-wide float sets are gone. Remaining: FLP03 `contains_fp_error_checking`, FLP07 `find_long_double_decl`, FLP36 `is_long_variable`. | both | C |

### ARR / STR / API
| where | ADR | shortcut | dir | conf |
|---|---|---|---|---|
| API00 `is_static_function` (1651); DCL15 `has_static_macro_in_prefix` (200); DCL19 `STATIC_MACROS` (153); ARR30/ARR00 same helper | 0010 / 0011 name list | Any prefix containing `STATIC`, or `PRIVATE`/`INTERNAL`/`LOCAL`, counts as static. mbedtls `MBEDTLS_STATIC_TESTABLE` expands to nothing under MBEDTLS_TEST_HOOKS (library/common.h:63), so those functions are external in that configuration. macro_expand should decide it. **Partly fixed since the sweep:** All now ask whether the declaration is static through the `#define`s whose body contains `static`, so an undefined or empty PRIVATE no longer counts and a project's own spelling does. Remaining: a macro that is `static` in any arm counts as static in every build, so MBEDTLS_STATIC_TESTABLE is still static under MBEDTLS_TEST_HOOKS. | + | C |
| API00 `extract_validated_params_from_condition` (1040), `check_return_statement_validation` (972) | 0006 | `format!("!{}", param)` substring matching, so parameter `s` is "validated" by `!strcmp(...)`. `condition_tests_null` exists. | + | C |
| API00 `is_callback_context_parameter` (1860), `is_debug_parameter` (1850), `is_comparator` (243) | 0011 b5 idiom | Parameters named priv/opaque/userdata/file/line are never checked; hostap driver ops dereference `void *priv`. | + | C |
| API00 `is_null_accepting_stdlib` (1436) | 0011 b4 / 0005 | `cfree`, `Memory_Free` and `dbus_set_error*` are NULL-safe by name, not ISO. | + | C |
| API00 `has_unchecked_arithmetic` (428-495) | 0011 b5 | A comment containing "will overflow" exempts the function; Tick/Time in the body counts as intentional wraparound. | + | C |
| ARR30 `TERMINATING_BOUNDED_WRITES` (7993) | 0011 b4 | `("strlcpy", 2)` credited as always terminating, by name. It is not ISO C. | + | C |
| ARR30 `check_if_bounds_against_size` (2151), `has_function_parameter_bounds_check` (1765), `pointer_walk_is_bounded` (~4725), `get_array_name_from_subscript` (1078) → `buffer_in_scope_at` (1147) | 0006 / 0011 b3 | `contains("< 10")` matches `< 100`; any `if` mentioning the parameter counts as its bound; `'>'` matches `->`; `s.buf[i]` is sized by member name file-wide. | both | C (medium) |
| ARR32 `has_prior_validation` (274), `has_nearby_bounds_check` (213) | 0006 | A VLA size `n` counts as validated by `if (len < x)`. | + | C |
| ARR38 `is_type_size_mismatch` (2848); ARR39 `looks_like_pointer` (527), `is_scaled_integer_expression` (499), `is_byte_type` (640); ARR01 `is_typedef_array_parameter` (286), `is_flexible_access` (733); ARR00 `find_array_size` (2430), `check_vla_size_validation` (407), `check_use_after_free` (1700), `is_loop_variable` (453), `find_pointer_source_array` (2276), `param_is_array_for` (~2600: `int a[]` parameter treated as an array, but C11 6.7.6.3p7 makes it a pointer) | 0006 | Spelling-based type, identity and size. **Partly fixed since the sweep:** ARR39 reads both operands by declaration and structure, and `looks_like_pointer`, `is_byte_type` and the name tests in `is_scaled_integer_expression` are gone, as are the text tests on `fgetws`/`fputws` and `memset`/`memcpy`/`memmove` arguments. Remaining: ARR38, ARR01 and ARR00. | both | C |
| STR02 `check_exec_family_call` (998); STR03 `find_length_check_in_scope`/`is_length_validation` (150-197) | 0006 | `scope_text.contains("strspn(")` counts as sanitization; any earlier `if` with strlen and `<` counts as the guard. | + | C |
| STR31 `check_strcpy_known_buffer_size` (963), `check_strcat_safety` (~1175), `check_sprintf_safety` (~1340), `check_strcpy_source_variable_safety` (1073); plus `find_define_constant` (150), `find_array_declaration_size` (240), `is_function_parameter` (1404), `traces_to_argv` (1382), `is_variable_from_getenv` (1120), `has_prior_safe_realloc` (813) | 0011 b5 / 0006 | A buffer of 256 or more is "safe for typical usage"; a source of 3 characters or fewer is always safe; a name containing hello/world is known safe. Whole-file `line.contains(var)` scans. | both | C (rewrite-sized) |
| STR38 `collect_var_types`/`check_calls` (64-200); STR09 `collect_char_vars` (65); STR30 `StringLiteralAnalyzer` (47-95), `is_function_returning_literal` (338), `check_unknown_function_literal_arg` (563); STR06 `collect_getenv_vars` (115); STR04 `find_variable_type` (134); STR34 `check_translation_unit` (60); STR00 `check` (104) | 0006 | File-wide name maps. STR38 also iterates a HashMap, so its output is **nondeterministic**. STR30 reports `curl_easy_setopt` as "may modify" because the name contains "set". **Partly fixed since the sweep:** STR38 reads each argument's width from its own declaration and reports in source order, so its output is deterministic. STR34 resolves each operand to its declaration. Remaining: STR09, STR30, STR06, STR04, STR00. | - | C (STR00 S) |
| API07 `is_pointer_modification` (414), `check_type_confusion` | 0006 / 0011 b4 | `"{var}++"` matches `cp++`; a text type map with int = 4 and long = 8. | - | C |

### DCL / FIO / POS / ENV / SIG / ERR
| where | ADR | shortcut | dir | conf |
|---|---|---|---|---|
| FIO05 `process_open_call_with_var`/`process_close_call`/`check_attribute_comparison` (318/368/427) | 0006 | Keyed by filename text; fd/FILE* identity by text equality; `contains("st_dev")` matches `first_dev`. An `fd = fopen(..)` is recorded twice, and the `fd_var=None` copy can report even when `fstat(fd)` exists (a misfire). **This is the named suspect.** | both | C (medium) |
| FIO08 `analyze_file_operations` (57-110) | 0006 / 0005 | A TU-wide set of open files keyed by filename text; fclose never removes an entry ("simplified here"). | - | C |
| FIO02 `check_node`/`is_canonicalized_var` (82/389) | 0006 | TU-wide tainted names; `arg_text.contains(var)`, so canonicalizing `p` clears any argument containing a "p". | both | C |
| FIO30 `could_be_user_input` (1325) | 0006 / name list | Names containing user/input/cmd/format are tainted; CONST_STYLE names are safe. | both | C |
| FIO18 `collect_strlen_assignments` (73); FIO44 `track_fpos_vars` (50); FIO42 `analyze_function` | 0006 | TU-wide name sets. | both | C (FIO42 S) |
| DCL30 `is_local_variable` → `contains_identifier_by_name` (725-801) | 0006 / 0005 | `char *q = p; return p;` reports "returns pointer to local 'p'". | - | C |
| DCL00 `has_const_qualifier`/`should_be_const` (113-218); DCL13 `READ_ONLY_FUNCTIONS` (326: lists stat/lstat, whose 2nd argument is an output); DCL17 (148); DCL08 (127); DCL05 (93); DCL31 (199) | 0006 / name list | Substring qualifiers and types; parameter-name heuristics; file-wide name sets; project typedef set unioned so the file's own doesn't win. | both | C |
| DCL19 `check_file_scope_variable` (238) | 0011 b5 | Every file-scope volatile skipped as "typically ISR-shared". | + | C |
| POS54 `check_node`/`statement_checks_error` (~100/223) | 0006 / 0005 | For `FILE *fp = fmemopen(..)` the recorded name is `*fp`, so `if (fp == NULL)` is never recognized (misfire). | - | C |
| POS34/38/39/48/49/50 (see the report for lines) | 0006 | Substring declaration and fd lookups (fd `f` matches inside `printf`; `&id` inside `&idx`; POS50 takes a static as automatic). | both | C |
| ENV30 `is_safe_function` (616) | 0011 name list | A callee containing copy/dup/_safe is assumed not to modify argument 1; the parameter's const should decide. | both | C |
| ENV03 `check_for_sanitization` (249) | 0011 b3 | clearenv/setenv anywhere in the function counts, even after the call. | + | S |
| SIG30 `ASYNC_SAFE_FUNCTIONS` (~290) | 0011 (beyond POSIX) | `execvp` listed as async-signal-safe; POSIX does not list it. | + | C |
| SIG31 `find_global_variables` (188) | 0011 b4 / 0006 | Any `atomic_*` counts as safe with no lock-free proof; parameters shadowing globals are reported. | both | C |
| SIG35 `check_handler_for_return` (~318) | 0011 b5 | A termination call anywhere in the handler with no `return` counts as compliant. | both | C |
| SIG02 `check_complex_handler` (225); ERR32 `is_in_signal_handler` (145), `has_errno_save_restore` (101) | name list | SIG02 takes a handler from a K&R-style parameter in the function's text (`(signo)`, `(sig)`, `(signal)`) or three WU-FTPD names (lostconn, myoob, dologout); ERR32 took one from a name containing "handler" or starting with "sig"; save/restore counts only under five variable names (`saved_errno`, ...). **Partly fixed since the sweep:** ERR32 resolves registered handlers by declaration, through the resolver the SIG rules share. SIG02 dropped its test: the rule now reports only a resolved `raise`/`pthread_kill`/`kill(getpid(), ...)` send. Remaining: ERR32's save/restore names. | - | C |
| ERR30 `check_errno_in_if` (85); ERR33 `find_error_check_in_context` (1215), `is_in_error_handling_context` (1454); ERR00 (179), ERR02 (41/61) | 0006 / 0011 b5 | `contains("errno")` matches any identifier containing errno (e.g. `last_errno`); `"!{var}"` substring; function names or nearby text containing "cleanup" credited. **Partly fixed since the sweep:** ERR33 decides whether a stored result is tested by resolving it, and the test must compare it with its error value before the object is next written. Remaining: ERR30, ERR00, ERR02. | both | C (ERR00/02 S) |

### MSC / PRE / CON / WIN
| where | ADR | shortcut | dir | conf |
|---|---|---|---|---|
| CON03 `collect_accessing_functions` (194), `has_atomic_type` (305), `is_synchronization_type` (321) | 0006 | Accessors are matched by text (CON07 already uses `resolve_identifier_binding`); `text.contains("atomic_")` or `"sem_t"` on the whole declaration, so `static int sem_total;` counts as a sync object. | both | C |
| CON03 volatile counted as synchronization (145) | 0011 b4 | C11 volatile gives no inter-thread ordering; CON02 in the same repo says so. | + | P |
| CON07 `check_function_for_non_atomic_operations` (281) **[V]** | 0011 b5 | `func_name.to_lowercase().contains("init")` skips the function. | + | C |
| CON07/08/09/32/43 `uses_mutex_lock`/`has_mutex_lock`/`has_synchronization_nearby` | 0011 / 0006 | Any lock call anywhere in the function exempts the whole function; never checks the access is in the critical section or which mutex. Needs a lock-region primitive. | + | C |
| CON02 `looks_like_synchronization_flag` (236) **[V]** | 0005 / 0006 | A non-volatile global is reported as "used for synchronization" because its name contains flag/done/stop/active; a non-volatile variable cannot violate CON02 (misfire). | - | C |
| CON31 `is_thread_function` (81); CON32 `collect_bitfield_accesses` (361), `is_potential_thread_function` (299); CON35 `has_conditional_lock_order` (140); CON34 `is_likely_allocated_param`; CON39 `search_for_thread_create`; CON04 `check` (70); CON40 (104-240); CON06; CON08 (160) / CON09 `has_hazard_pointer_protection`; CON43 `check_static_volatile`; CON37 `has_threading_functions` | 0006 / 0011 b5 / 0005 | Thread functions by name (anything without "main" is a thread); a lock-order proof from argument text such as first/second; identity by text. `concurrency_roots` exists and is not used. | both | C (CON37 S) |
| MSC13 `collect_single_invocation_locals` (160); MSC12 `mentions_volatile_operand` (867); MSC40 `find_static_references` (297); MSC22 `reassigned_outside` (145); MSC06 `check_unsafe_clear` (51) | 0006 | Name-set scope, and storage duration never resolved. MSC40 also flags `static const`, which C11 6.7.4p3 allows. | - | C |
| MSC13 `collect_unused_annotated_decls` (268) | 0011 b4/5 | `__attribute__((unused))` silences a variable that really is unused. The context doc calls this deliberate. | + | P |
| ~~PRE31 `is_unsafe_macro` (~170), `is_volatile_variable_access` (~470), pure-function list (~330); PRE05 `has_proper_wrapper`/`is_likely_helper_macro`; PRE32 `is_potentially_macro_function` (~660)~~ | 0005 / 0006 | Any ALL_CAPS name is a macro; `abs` and `putc` are listed despite C 7.1.4; math functions count as pure though they set errno; `CAT` matches `CATEGORY(` (the real `called_macros` is computed and unused). **Fixed since the sweep:** PRE31 treats a call as a macro only when some `#define` or the library rules (C11 7.1.4) make it one, resolves volatile reads, and reads library effects (math functions set errno; only getc/putc's stream argument may be evaluated twice). PRE05's name tests are gone, and PRE32 reads the macro names the scan defines. | both | C (PRE32 S) |
| WIN30 `check`; WIN00 `flags_provably_lack_search_path` (~25); WIN03 `check_handle_from_cmdline` (~211) | 0006 / 0005 | Any FormatMessage in the file makes every GlobalFree a FormatMessage free; any ALL_CAPS macro is taken to lack the flag. **Partly fixed since the sweep:** WIN00 evaluates the LoadLibraryEx flags through aliases and macro constants. Remaining: WIN30, WIN03. | - | C |

---

## C. Rulings needed before fixing (maintainer)

1. ~~**Widths (A2).** Does the tool pin a data model per corpus or stop suppressing on width?~~ Ruled: integer facts are declared, not assumed; the default credits only what ISO C guarantees; benchmark corpora declare their model.
2. **`_Noreturn` / `__attribute__((noreturn))` as proof (A5).** Decided (ADR-0015): `_Noreturn` is trusted under the default policy only, and the GNU attribute under neither.
3. ~~**Doc-comment non-NULL contracts (A5)**, `documented_nonnull_parameters` in API00 and EXP34: an internal contract, deliberately credited.~~ Fixed since the sweep: not proof under ADR-0011, and the credit is removed from both rules.
4. **int_provenance's opt-in taint gate (A5)**: suppression by inference, or config under ADR-0001?
5. **`has_dominating_dereference` (A5)**: decided as a policy option: the default keeps the first-site reading, strict does not.
6. **Attribute-unused (MSC13) and volatile-as-sync (CON03)**: deliberate or basis 4?
7. **EXP34 `assert_condition`'s ALWAYS half (A3)**: decided: handled with the assert change.

## D. Outside these ADRs (for completeness)

- **ADR-0001:** PRE08 `VENDOR_SDK_PREFIXES` is an in-rule suppression by vendor name.
- **ADR-0001:** ERR33 hard-suppresses ignored printf/puts results and `signal(..., SIG_IGN)`. Partly fixed since the sweep: a discarded output result is exempt only as ERR33-C-EX1 says (fprintf and fputs only to stdout or stderr; sprintf not at all). `signal(..., SIG_IGN/SIG_DFL)` is still suppressed.
- **MEM31:** once any `signal()` has been seen, every later allocation gets "may leak if handler terminates", with no path scoping.
- ~~**Determinism:** STR38's HashMap iteration makes its output nondeterministic.~~ Fixed since the sweep: it reports in source order.
- **Not audited in depth** (DCL16/18 have since moved to the preprocessing-token lexer): DCL02/03/04/09/10/11/12/16/18/20/21/23/37/38/41/42; float_typing, format_slots, fn_ptr_bindings, loop_consumption, clearing_extent, declarator_utils, points_to; the preprocessor-repair passes (which arm a keep-one-arm repair keeps was reviewed since; see G).

## E. Checked and conforming (coverage evidence, abbreviated)

- **Suppression and platform profile:** suppression.rs uses only the unseeded dead_code_ranges. dead_regions' platform profile only resolves names; no rule in any slice filters findings by it or by `_WIN32`/`_MSC_VER`.
- **Linkage and file-first overlays done right:**
  - `seedable_param_states` and `callsite_param_proven_nonnull` are gated on linkage and address-taken, as is EXP34's `collect_proven_nonnull_params`.
  - `merged_macro_constants` and `merged_macro_aliases` let the file's own definitions win.
  - INT02 and ARR36 apply the file-first struct/typedef overlay.
- **Declaration resolution in place:**
  - INT02 resolves operands.
  - FIO47 (its type-resolution fix holds) and FIO34 resolve types.
  - ENV34/ENV30 variables, MSC05/15 and CON07 `StaticVars::resolves` use the resolver.
  - ARR30 resolves plain identifiers.
  - MEM31 loop-array ownership resolves bindings.
- **#if arms as alternatives:** cfg.rs models arms as alternatives; ARR36's per-arm fix holds; MEM31 walks multi-arm chains as alternatives.
- **Function summaries:** `merge_summary_variant` unions MAY facts and intersects MUST facts. `ScopedTable` lets a file's own static win.
- **API00:** no longer uses the caller vote, doesn't credit dispatch-table callbacks, and has no assert-as-validation.
- **ISO or POSIX lists used as specified:** noreturn stdlib (abort, exit, _Exit, quick_exit, longjmp), CON33/38/41, FIO31/32/38-41/51, `call_roles`.
- **Proofs that are real:** INT33 `divisor_provably_nonzero` (VRA), `has_dominating_limit_guard`'s VRA path, FLP03 `divisor_provably_nonzero_fp`, INT34 `is_platform_width_long`, INT30 `calloc_args_are_function_params` (C11 7.22.3.2).

## F. Suggested order

1. **A1 linkage gates.** The pattern exists (`has_internal_linkage && !address_taken`), some already tracked. New: int_args, including the per-file path; buf/field/taint args; FIO30; concurrency reachability.
2. **A3 shared config primitives.** Constant folding plus first-wins macros, `collect_file_scope_constants`, `BLOCK_LIKE_KINDS`.
3. **A4 file-first overlay.** One shared overlay for struct_field_types/typedef_types, then the static-noreturn union.
4. ~~**EXP34 rule-local proofs.** `is_dominated_by_null_check` and `rc_success`: EXP34 is paper-central.~~ Fixed since the sweep (see the EXP rows in B).
5. **The rulings in C.**
6. **Rule-local 0006 misfire generators, by family.** Largest volume but lowest per-item leverage. Suggest one task per family with this table's rows as its checklist.

## G. Fixed since the sweep, not listed above

Departures from the same ADRs that the sweep did not list, fixed on main
since.

- **Caller votes (ADR-0011).** A callee's field and pointee null states are
  no longer seeded by a majority of its callers: one caller that can pass
  null wins. A `.c` file's static counts as address-taken only by its own
  file's references.
- **Null state at a call (ADR-0006).** An argument's null state comes from
  the assignment that dominates the call, not one whole-function state per
  name.
- **Global constants (ADR-0011, ADR-0010).** A global folds only when no
  scanned file writes it and every definition agrees on one value; a `.c`
  file's statics are not exported; a non-const global or a non-static
  function returning a literal folds only in a program the user declares
  closed. Constant-returning functions and globals need one value in every
  `#if` arm.
- **Function summaries (ADR-0010).** A free, store or escaping result from a
  definition under `#if` carries that definition's arms, and a call pairs
  only with the definitions it can compile with. Each definition keeps its
  own facts. A release (a free, a pointee or field free, a store, a clear or
  a close) forgives a finding in MEM31-C, MEM30-C, MEM03-C and FIO42-C only
  when every definition the call can link with makes it, settled through
  wrappers to any depth. A free that only some definitions make is a
  possible double free, and still a leak.
- **Frees by name (ADR-0011).** A callee's name (`*_free`, `destroy_*`,
  `*_release`, `*_close` and the like) is no longer evidence of a free
  anywhere in the analysis. A call frees an argument only through `free`, a
  body that frees it (through any chain of wrappers), a macro that expands
  to a free (per side: MEM30, which accuses, takes a free in any live
  definition; MEM31, which forgives, needs every live definition to free), or
  a project-declared deallocator. MEM00-C keeps one name exemption, listed in
  its row in section B.
  Realloc's contract is likewise by proof or declaration. `#define` alias
  chains are read per configuration. A deallocator-shaped callee that
  nothing proves is listed by `--report-deallocator-candidates` and changes
  no finding. The list holds only callees whose handed-in allocation MEM31
  reported as leaked.
- **Side effects (ADR-0006, ADR-0010).** PRE31-C judges a callee by
  mod/ref facts closed over the scanned call graph, whichever file defines
  it, not by a file-local walk. A callee name that binds to a parameter,
  local or function pointer is a call through a pointer, not the function
  of that spelling. A volatile read is decided by the declaration the name
  resolves to within a file. Across files it is a project-wide name set that
  leaves out a `.c` file's statics, and a name declared both ways is
  unproven. A local declared only in `#if` arms is the function's own
  storage, and a header macro is judged by every definition the headers
  give.
- **ERR33-C restartable conversions (ADR-0006).** Whether a test of
  `mbrtowc`'s result can see `(size_t)-1` depends on the signedness and
  rank of the stored object and of a cast constant. Both are typed by
  resolution, typedefs and members followed, not by spelling.
- **Parse repairs (ADR-0010).** A pre-parse repair that keeps one arm of a
  conditional tree-sitter cannot parse whole keeps the arm the scan's
  profile compiles, but only in `paren_preproc_guard`'s multi-arm path, in
  `initializer_preproc_guard` where the arms have no comma between them (it
  keeps every arm where they do) and for an opened header. A chain followed by a lone `{` still keeps the last
  incomplete arm, the one the brace follows, by position. Each condition is
  read in order, and a project name the profile does not declare reads as
  undefined. Anything else leaves the conditional unrepaired: a reserved or
  locally defined name, a comparison that reads a name as undefined, a macro
  call. Keeping an arm decides which
  code the rules see there. That is accepted only as a parse repair's cost,
  not as a profile deciding emission (ADR-0010 Decision 3).
- **MEM06-C (ADR-0006, ADR-0010).** A lock and an allocation are matched by
  object, not spelling; a lock in one `#ifdef` arm must be matched in every
  arm; lock facts must hold across every definition.
- **Signal handlers (ADR-0006).** Handlers are resolved by declaration for
  SIG00/01/30/31/34/35, ENV32 and CON. SIG34 no longer takes any function
  with one int parameter for a handler, SIG35 no longer credits every
  `sa_handler` assignment, and SIG30 judges every arm of a handler's macro.
- **Misfires (ADR-0005).** EXP47-C reports each `va_arg` once and types it
  by its specifiers, ignoring comments; FIO30-C judges a conditional or
  parenthesized format by what it selects, never counts a comment between
  arguments as one, judges a cast by its operand, and recognizes a
  vprintf-family format parameter through parentheses and casts; DCL31-C
  never takes a keyword for a callee.
- **Macro bodies as tokens.** PRE00/01/02/05/12/32 and DCL16/18 read a
  replacement list as preprocessing tokens, not text.
- **Conditional check macros (ADR-0010).** A name every arm of an
  `#if/#else` defines is not conditional.

## H. Known departures in v0.6.0, fixed in v0.6.x

Behaviours that remain after the integer-facts work, stated as what a user
can see.

- **Residual misfires under the default (`iso`) model.** Where the model does
  not fix a width, INT08-C, INT30-C and INT32-C can still report some shapes
  as a possible truncation or overflow, chiefly an operand that is a macro, a
  guard whose operand is a `sizeof` expression, and a narrowing inside a
  ternary; an operand whose typedef does not resolve is also checked at the
  narrowest width ISO C allows. Declaring a data model supplies the widths
  these shapes depend on.
- **Range ends that are open by magnitude.** Value ranges are kept as signed
  64-bit integers, and an end in the top or bottom half of that range counts
  as the open end of a type, not as a bound the code established. A bound
  that really is that large is therefore read as open, an unsigned 64-bit
  constant above `i64::MAX` has no range at all, and INT08-C's message for an
  open end says "at least N" even where a tighter bound is known. The loss is
  visible for a value declared through a typedef: the ranges are seeded from
  the spelling and know nothing of an alias, so a 32-bit unsigned alias says
  "at least 256" where the type's own limit would give `[256, 4294967295]`.
- **The name-keyed typedef map.** A typedef is looked up by bare name: a
  block-scope typedef that shadows a file-scope one of the same name resolves
  to the file-scope one, and between files the last one scanned wins, so a
  finding that depends on what the alias names can change with scan order.
  The row in A4 carries the merge itself.
- **INT08-C's destination type.** The type a store narrows into is read by
  splitting the declaration text on whitespace, so a qualifier, a storage
  class or an unusual spelling can misread it (ADR-0006). The matching row in
  section B lists the other rules that read a type from its spelling.
