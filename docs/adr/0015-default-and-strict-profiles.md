# 0015. Policy and environment are separate settings; `default` and `strict` are presets over them, and `pedantic` is a third

## Status

Accepted (Brandon, 2026-09-25).

## Context

The labeling ADRs aim at one consistent answer to every question. Applied at
full strictness, some of those answers make a rule noisy enough that a team
turns it off, and then it catches nothing. Three cases showed it:

- **Asserts.** ADR-0010 treated an `NDEBUG`-strippable `assert` as no guard,
  because the release build removes it. That's the reading safety-critical
  coding standards take: a check protects only when its failure leads to an
  explicit recovery action in the deployed code. But every mainstream
  analyzer surveyed (the Clang Static Analyzer, Polyspace, Coverity's
  models) treats a live assert as an assumption, CERT's own EXP34-C
  compliant solution uses one, and the strict reading has been called too
  harsh every time it came up. It flags a dereference the programmer
  explicitly asserted non-NULL.
- **Dependent sites.** When a caller dereferences a pointer unchecked and a
  callee dereferences it again, both lines violate the rule. Reporting both
  counts one missing check twice.
- **The standard library.** ISO C and POSIX specify, for example, that
  `free(NULL)` does nothing. A minimal libc for a small embedded target may
  drop that check to save memory, so safety-critical code can't rely on it.

Each has a defensible strict answer and a defensible everyday answer. Forcing
one answer on everyone either buries the average user in noise or leaves the
safety-critical user unprotected.

## Decision

1. **Two separate axes, never folded into one switch.**
   - **Policy** says what the rules require of the code: which findings are
     reported. It's the axis the assert question and the dependent-site
     question live on.
   - **Environment** says what the analyzer believes about the platform the
     code runs on: which library contracts hold. It's the axis the
     `free(NULL)` question lives on.
   An embedded team on newlib, which honors `free(NULL)`, can still want the
   strict policy. A desktop team behind a nonconforming allocator shim wants
   the default policy and a distrusted environment. One switch can't express
   either.
2. **Policy has two settings.**
   - **`default`**, for the average codebase: a dominating assert whose
     condition establishes the property is a guard, strippable or not (the
     assumption the analyzers above make); in a proof chain, only the first
     failing site is reported; a function declared `_Noreturn` (ISO C) is
     trusted not to return; and the rule-specific relaxations the tool's
     option list names (Decision 7).
   - **`strict`**, for safety-critical, MISRA-like and certified code: a
     strippable assert guards nothing; every violating line is reported;
     only a body verified never to return proves noreturn.
   In both, a violation inside an assert's argument is reported, and an
   assert macro no configuration strips, whose failure path never returns, is
   a guard.
3. **Environment is declared, never inferred.**
   - `hosted` (the default) trusts the ISO C and POSIX library contracts,
     such as `free(NULL)` doing nothing (ADR-0011 basis 1). (Revised by the
     2026-10-08 amendment, Decision 4.)
   - `freestanding` trusts no library semantics beyond the language (C11
     freestanding implementations guarantee only a few headers).
   - A `libc` model (for example glibc, musl, newlib, picolibc, or custom)
     selects a contract table, and per-contract overrides cover in-house
     libraries (for example `free_null_is_noop = false`).
   - Some **language** guarantees also rest on the environment behaving as
     the standard requires. Static storage is zeroed before `main` (C11
     6.7.9p10) only if the startup code does it: bare-metal startup that
     skips clearing `.bss` is nonconforming but real. `main`'s `argv`
     guarantees (C11 5.1.2.2.1) hold only in a hosted environment. So
     `freestanding` drops the hosted-only ones, and an override such as
     `static_zero_init = false` covers nonconforming startup. Then reading a
     static with no initializer is a use of an indeterminate value (EXP33-C).
   A declared environment is the user's own configuration (ADR-0001). The
   analyzer never guesses it from the host that runs the scan (ADR-0011
   basis 4).

   **Build facts improve results and are never required** (amended
   2026-09-30, Brandon). A build fact is anything a build knows that the
   source files alone don't say: a compile database's include paths and
   `-D` macros, declared allocators and deallocators, a declared closed
   program, which files make up the scan, and any later input of the same
   kind.
   - **Improve, never depend.** Every build fact is optional. With none
     declared, each rule takes its strict reading: no credit the source
     alone can't prove. A declaration may add or remove findings; its
     absence costs precision, and never gives credit the source doesn't
     support.
   - **Declared, never inferred.** A build fact comes from the project's
     own statement: a setting, a flag, or a build file the user passes. The
     tool never infers one from the host, from build output it finds in
     the tree, or from a guess. It doesn't go looking for a
     `compile_commands.json` it wasn't given.
   - **Derive from source structure where possible.** A fact the source
     establishes needs no declaration: each `.c` file is a translation
     unit, and a quoted `#include` of a header beside the including file
     resolves without `-I`. A build file may refine such a fact, but is
     never the only way to get it.
   - **Kept honest by tests with no build inputs.** Every rule fixture runs
     with no compile database and no declarations, under both presets.
     Each build fact must be tested both declared and absent.
4. **`default` and `strict` are named presets over both axes**, not the axes
   themselves:
   - the **default** preset is `policy = default`, `environment = hosted`;
   - the **strict** preset is `policy = strict`, `environment = freestanding`,
     for teams that trust nothing;
   - any combination can be set explicitly, for example strict policy on a
     hosted newlib target.

   **Presets enforce; facts describe the target** (amended 2026-10-03,
   Brandon). Two different things configure a scan.
   - A **preset** (`default`, `strict`) is a decision about rule
     enforcement. `strict` applies the rules as written (ADR-0001) with full
     pedantry; `default` applies a reasonable relaxation grounded in how C is
     typically built and used. Presets are values of the policy and
     environment axes. The `[environment]` section holds two different
     things that do not collide: the hosted or freestanding `kind`, which a
     preset picks as a trust choice about the library, and the target facts
     below, which a preset never sets.
   - **Facts** describe the target the code is built for: the integer data
     model and type sizes, the width of `wchar_t`, whether plain `char` is
     signed, and in future the language edition, library groupings such as
     POSIX, and alignment. Facts are optional context, like a compilation
     database. None is required, and each has a stated default: the ISO C
     guarantee, or unknown. A project that knows its target declares them, so
     that findings that would otherwise be noisy or wrong become precise.
     aurora-lint does not compile the code, but knowing what a compiler would
     know about the target improves its rule decisions.
   - A **data model** (`iso`, `ilp32`, `lp64`, `llp64`) is a named bundle of
     facts, not an enforcement preset. A project may override any fact key by
     key. Precedence is the command line, then the project's keys, then the
     bundle of the data model named in the same configuration, then the ISO
     minimum. A key that only repeats the value of the bundle its own
     configuration names declares nothing. A fact no bundle or key sets is
     unknown and receives only the ISO C guarantee.
   - Every declared fact is part of the settings hash. The run label names
     only the enforcement preset (Decision 8).
5. **The oracle is independent of both axes.** It records the strict,
   freestanding truth for each line (ADR-0014), plus a tag on every row a
   relaxation affects: assert-dominated, dependent site, or library-contract
   trust (naming the contract). Any setting's figures are computed from the
   same oracle. A rule-specific relaxation (Decision 7) adds its own tag.
   **Published benchmark figures use the ISO C and POSIX contract
   model**, never one libc's extensions, so they don't depend on the host
   (ADR-0011).

   **Tags follow the tool; they never lead it** (amended 2026-10-02,
   Brandon). A tag marks a row that an option already in the tool's list
   (Decision 7) relaxes, and only within that option's stated scope. A case
   that merely resembles a relaxed one keeps its strict verdict, untagged —
   for example, a project function shaped like a library function that a
   contract covers. A new relaxation is added in this order: first the named
   option in the tool, then its tag, then the affected rows relabeled. The
   oracle is never reinterpreted so that a default figure reads as a
   relaxation would make it read. The oracle is the oracle, independent of
   the tool (ADR-0014): relaxation happens in the tool, never in the oracle.
6. **Everything else is the same in every setting.** ADR-0011's rejected
   bases stay rejected: compiler and platform behavior the user hasn't
   declared, inference, and in-tree caller sets of anything publicly
   callable. So do ADR-0010 (every configuration counts), ADR-0006 (identify
   before judging) and ADR-0005 (misfires are bugs).
7. **Every relaxation is a named option, and the tool's list of options is
   the record** (amended 2026-09-25, Brandon).
   - **Cross-cutting relaxations** (asserts, dependent sites, `_Noreturn`)
     apply to many rules. Adding one requires an amendment to this ADR.
   - **Rule-specific relaxations** apply to one rule's checkable form. For
     example, FLP00-C's default policy doesn't report a floating-point
     comparison with exact zero, which Polyspace also exempts unless asked
     not to. These don't amend this ADR one by one.
   - **Either kind** needs evidence that mainstream analyzers make the same
     assumption, an oracle tag, and its own setting with its value under each
     preset, validated like rule behavior.
   - **Adding an environment contract** requires a citation to the standard
     or to the library's documentation.
   - **The record:** the tool lists every policy and environment option it
     supports, with each preset's value. The documentation is generated from
     the same table, so it can't disagree with the tool. That list is the
     complete record of what the default preset relaxes.
   - Removing noise any other way is suppression or configuration
     (ADR-0001).
8. **Every figure names its setting.** Published results report the default
   preset as the headline, with strict alongside. Juliet is run under both.
   A run whose settings are a preset plus a declared environment fact is
   named after both, as `-default+closed-{hash12}` and
   `-strict+closed-{hash12}` for a scan declared a closed program, never a
   bare `-preset-`, so the default and strict runs of one build stay distinct.

   **Labels name the preset, not the facts** (amended 2026-10-02, Brandon).
   A run id names the preset, as `-default-{hash12}` or `-strict-{hash12}`.
   The settings hash identifies every declared fact, and the full resolved
   settings are recorded with the run, so labels do not enumerate facts: they
   would grow with every new setting. The existing `+closed` token stays,
   because removing it would rename existing runs, but no further facts are
   added to labels. A published figure names its settings in its text or
   caption, from the recorded settings, not from the run id.

## Consequences

- ADR-0001's "report as written" describes the strict policy. The default
  policy is a deliberate, documented subset of it, and never a hidden one.
- ADR-0010 Decision 5 describes both policies (amended with this ADR).
- The README's "no build system required" claim rests on Decision 3's
  build-fact clause. A change that would make any build fact required, or
  infer one, needs an amendment to this ADR first.
- Oracle rows affected by a relaxation need their tags before default figures
  can be computed from the oracle.
- A team can start with the default preset and tighten either axis without
  the rules meaning something different: the same violations, fewer
  assumptions.
- Safety-critical and certified users get the reading safety-critical
  coding standards take: a check counts as protection only when its failure
  leads to an explicit recovery action in the deployed code (JPL's Power of
  Ten, Rule 5; JPL D-60411, Rule 16), and C lets `NDEBUG` remove
  `assert` entirely (C11 7.2p1). Everyone else gets the reading mainstream
  tools use.

## Amendment (2026-10-07, Brandon): a third preset, and how each preset reads a rule's text

**Status:** direction; the points settled below are implemented. The tool
accepts the `pedantic` preset (`--profile pedantic`) and lets any preset
decline a rule. "Relaxed" below names only `default`'s position on the axis,
not a flag.

### Decision

1. **One axis, centered on the rule's text.** For each rule, the presets
   are readings of its text, in order:
   - **cut, too loose:** a relaxation the maintainer rejects, or a rule the
     tool cannot reason about from the code (for example, one whose only
     checkable form needs the programmer's intent);
   - **`--default`:** a documented disagreement with the text in the
     relaxed direction. It may narrow a rule to the conditions where its
     findings are useful in everyday code. Every narrowing is a named
     option (Decision 7).
   - **`--strict`:** the rule as written, for any ruleset. It accepts the
     false positives that follow from enforcing the text.
   - **`--pedantic`:** a documented disagreement in the stricter direction:
     a closed-form reading beyond the text (reworded 2026-10-22; see that
     amendment). For example, where a
     standard permits `goto` under conditions, a reading that bans every
     `goto` is pedantic; so is holding a rule to the items its list names
     where that yields more findings (Decision 4).
   - **cut, too strict:** a stricter reading the maintainer rejects (a ban
     on `if` would be one), or one the tool cannot reason about from the
     code.
   The same test applies to a standard's own text. A rule past either end
   is not enforced in any preset.
2. **Imprecise detection is never a cut.** A rule with a checkable form
   ships with its imprecision declared, as ADR-0013's 2026-10-06 amendment
   (items 2 and 3) decides; a cut is about the reading, not about how well a
   detector implements it.
3. **The presets are not nested.** Any preset may take a rule out of play.
   A strict-only rule is legitimate: out under `--default` because it is
   too noisy for everyday use, out under `--pedantic` because the rule has
   no closed-form reading (reworded 2026-10-22; see that amendment).
   Pedantic may decline a rule rather than run a weaker
   form of it.
4. **A list in a rule's text is authoritative as written,** even when the
   text calls it open ("such as", "for example").
   `--strict` may extend it
   only with other authoritative material that bounds it better (for
   example, POSIX's list of async-signal-safe functions read with a CERT
   rule that names some of them). Which way a preset moves depends on what
   the list does: for a list of what is allowed, holding to the listed items
   alone is stricter; for a list of what is forbidden, it yields fewer
   findings, so it belongs to the relaxed side. (Restated 2026-10-31: a
   list that calls itself open is read by its general term, and `--strict`
   enforces a growing enumeration of it; see that amendment, ruling 1.)
5. **The oracle stays at `--strict`.** A CERT C oracle labels each rule as
   written, by definition (ADR-0014). `--default` and `--pedantic` are
   scored as differences from it: where either disagrees with the oracle,
   that is a documented move of the enforcement boundary, justified by the
   option or reading that makes it, and not an ordinary false positive or
   false negative. Each rule record states whether its verdict differs by
   preset, and the preset test matrix covers only those rules.
6. **The axis is not specific to CERT C.** The CWE ruleset, and any later
   ruleset, is read the same way around its own text.
7. **Where a finding is reported** does not change with the preset: at the
   line where the violation occurs, with related lines as secondary
   locations (ADR-0012).

### Rationale

- **Presets as approximations of a specification.** Let V(R) be the set of
  program points that violate rule R's text, and A the set a preset
  reports. `--strict` aims at A = V(R). `--pedantic` aims at V(R) ⊆ A, the
  relation a sound abstract interpretation keeps (Cousot and Cousot,
  "Abstract Interpretation: A Unified Lattice Model for Static Analysis of
  Programs by Construction or Approximation of Fixpoints", POPL 1977), or
  at a stricter specification V′ ⊇ V(R). `--default` aims at A ⊆ V(R): in
  O'Hearn's words, under-approximate reasoning "can prove the presence of
  bugs but not their absence" (O'Hearn, "Incorrectness Logic", Proceedings
  of the ACM on Programming Languages, 2020, echoing Dijkstra), or it aims
  at a narrower specification. The 2026-10-22 amendment below restates this
  bullet: a preset chooses the target, and these relations describe the
  report.
- **What can be checked exactly.** For a rule about a program's behavior,
  exact checking is impossible in general: every non-trivial semantic
  property of programs is undecidable (Rice, "Classes of Recursively
  Enumerable Sets and Their Decision Problems", Transactions of the
  American Mathematical Society, 1953). For such rules every preset
  enforces a checkable approximation, and `--strict`'s A = V(R) is a target
  met with declared imprecision. A rule about syntax (a ban on `goto`, a
  macro ending in a semicolon) can be checked exactly, so A = V(R) is
  attainable there.
- **Declining is two different things.** A preset declining a rule is a
  decision about the rule, made once. Withholding a verdict on one program
  point, because a fact the rule needs was not declared, is a decision
  about that program; it is the reject option of selective classification,
  where a classifier's risk (its loss on the cases it accepts) is reported
  against its coverage (the share it accepts) (El-Yaniv and Wiener, "On the
  Foundations of Noise-free Selective Classification", Journal of Machine
  Learning Research, 2010; Geifman and El-Yaniv, "Selective Classification
  for Deep Neural Networks", NIPS 2017). The two are scored separately.
- **The list principle and the canons of construction.** Decision 4 is a
  deliberate departure from the canons, not an application of them.
  Reading texts on the same subject as one (in pari materia) matches
  reading POSIX together with a CERT rule that cites it. But the canon that
  "the expression of one thing implies the exclusion of others" (expressio
  unius) is strongest when the listed items form an associated group or
  series, which an illustrative "such as" list is not; and *ejusdem
  generis*, which classically governs a general term that follows specific
  ones ("... and other X"), would extend such a list to items like the
  listed ones. Both canons are described in Brannon, "Statutory
  Interpretation: Theories, Tools, and Trends", Congressional Research
  Service report R45153, 2023. Judging likeness is a judgment a checker
  cannot make mechanically or reproducibly, so `--strict` treats the list
  as authoritative and leaves extension to authoritative material.
  The 2026-10-31 amendment below corrects this bullet's account of
  *ejusdem generis* and restates its basis from the primary source.

### Points this amendment does not settle

These earlier statements read differently under the amendment. They are
recorded here and left unchanged until decided. The 2026-10-08 amendment
below settles or carries forward each one.

- Decision 2 says "Policy has two settings"; Decision 4 names two presets.
- Decision 4's 2026-10-03 amendment says `strict` applies the rules as
  written "with full pedantry". This amendment separates the text
  (`--strict`) from readings beyond it (`--pedantic`).
- Decision 4 bundles `environment = freestanding` into the strict preset,
  and Decision 5 has the oracle record the "strict, freestanding truth".
  Whether distrusting the library is the text (`--strict`) or a reading
  beyond it (`--pedantic`) is open; ADR-0011's Consequences already speak of
  "a strict or pedantic mode that trusts no library behavior". The
  environment value of `--pedantic` is also open.
- Decision 2 and ADR-0010 Decision 5 make a strippable assert no guard
  under `strict`, citing C11 7.2p1 and CERT MSC11-C. Whether that is a
  rule's text or a reading beyond it is to be settled rule by rule.
- Decision 3's build-fact clause gives each rule "its strict reading" with
  no facts declared, and runs every fixture "under both presets"; a third
  preset needs its fixtures and a name for that reading.
- Decisions 5 and 7 require an oracle tag and a named option for each
  relaxation. Whether `--pedantic`'s boundary moves need the same is open.
- Decision 8 publishes `default` as the headline with `strict` alongside
  and runs Juliet under both; whether `--pedantic` figures are published,
  and whether Juliet runs under all three, is open. Its run labels name
  only `-default-` and `-strict-`.
- The Consequences say the default policy is "a deliberate, documented
  subset" of the strict one, with "the same violations, fewer
  assumptions". Under Decision 3 of this amendment the presets are not
  nested.
- ADR-0013 Decision 4 removes a rule from the tool entirely, while this
  amendment lets a preset decline a rule; and the 2026-10-07 amendment to
  ADR-0013 says of a tier-1 fact "The default is the strict reading",
  where neither word names a preset.

### Settled (2026-10-07, Brandon)

An audit of what `--strict` did beyond the text of the rules it reads
settled the environment points above and several rule readings.

1. **`--strict` assumes a hosted C library.** The strict preset is
   `policy = strict` with a `hosted` environment, so with no library
   declared the ISO C and POSIX contracts hold: `free(NULL)` does nothing,
   `exit` does not return, a library macro evaluates its argument once,
   `main`'s `argv` is valid. No rule's text distrusts them. Which edition
   holds comes from the facts (item 3). This replaces Decision 4's
   `environment = freestanding` for the strict preset, and the oracle
   (Decision 5) records the strict, hosted truth. A team that trusts no
   library still declares `freestanding` or `libc = "custom"`. (Revised
   by the 2026-10-08 amendment, Decision 4.)
2. **`--pedantic` trusts only a declared C library.** Small targets often
   link a reduced library ("embedded micros typically use tiny or micro
   variants"), so the pedantic preset is `policy = pedantic` with a
   `hosted` environment and no library implied. With none declared, the
   scan still runs, since Decision 3's build-fact clause makes every fact
   optional, but no library contract holds, and the scan says so: it names
   the `libc` key, and the enabled rules whose findings depend on a library
   contract, because the two remedies are to declare the library or to
   disable those rules. `--check-config` warns the same way, and the run's
   settings record `libc_declared = false`. A scan that refuses to run
   without a declaration would need its own opt-in and an amendment to
   Decision 3.
3. **The C library and the editions are facts**, in the sense of
   Decision 4's 2026-10-03 amendment: `libc`, `libc_version`,
   `c_standard` and `posix_version`. Each is declared, never inferred, and
   unknown unless declared; each enters the settings hash only when
   declared; a `--profile` keeps them. A library model grants a contract
   only with a citation to the library's documentation or source, and an
   in-house or vendor library with no citation grants none until
   per-contract overrides state them.
4. **Rule readings.** Under `--strict`:
   - a function declared `_Noreturn` is trusted not to return, as CERT
     MSC37-C-EX2 reads it; `--pedantic` accepts only a body shown never to
     return;
   - FLP36-C counts an `assert` whose condition compares compile-time
     constants, among them a standard integer limit or floating-point
     precision, as a precision check, in the spirit of CERT's compliant
     solution (whose assert itself calls functions); it has the same value
     in every build for one target. `--pedantic` does not;
   - ENV33-C does not report the Windows `_exec*` and `_spawn*` functions,
     which run a program without a command processor, as the rule's
     compliant `execve()` and `CreateProcess()` solutions do; `--pedantic`
     reports them;
   - EXP34-C reports every dependent site (`first_site_only` stays a
     relaxation of `--default`), and a strippable `assert` stays no guard
     (ADR-0010 Decision 5);
   - PRE31-C does not count a call to a library function the tool lists as
     free of side effects (`strlen`, `memcmp`, ...) as pure: CERT PRE31-C-EX1
     counts "even changing errno" as a side effect, and C11 7.5p3 lets any
     library function set `errno` unless its description says otherwise.
     That a library function known to have a side effect has one stays a
     library contract; that a listed one has none is a reading `--default`
     makes (`pre31_listed_library_calls_pure`).
   Each move of pedantic's boundary is a named option with its value under
   every preset, and an oracle tag, as Decision 7 requires of a relaxation.

Items 1 and 2 settle the third point above. Item 4 settles the fourth for
the rules it names, and items 1 to 3 and Decision 3's fixture clause are
read with three presets: a fixture runs under `default` and `strict`, and
under `pedantic` when its expectation names it, which it does where the
verdict differs.

### Coverage between rules (2026-10-09, Brandon)

Coverage claims are per preset and per declared environment. A cut or
deferral between rules needs complete coverage in every context: every
preset and every combination of declared facts (C library, `c_standard`,
POSIX, data model, target, rule options). See
`docs/design/cross-rule-overlap.md`, bar #2.

## Amendment (2026-10-08, Brandon): the reading and the environment are separate, and POSIX and the editions are declared facts

**Status:** ruled (Brandon, 2026-10-08, with the follow-up rulings of
2026-10-09 marked below); implemented for the gate, the compile-database
facts and the recorded sources. `--strict` with no POSIX declared no longer
trusts the POSIX contracts, a compile database supplies `c_standard`,
`posix_version` and a data model per translation unit, and the settings record
and hash each fact's source. The rules that name the POSIX fact in their
`rule-disposition.md` rows (FIO08-C, FIO14-C, FIO19-C, FIO24-C, MSC05-C, CON37-C
and SIG30-C) do not read it yet; the POSIX-only entries of the
`stdlib_noreturn` and `stdlib_call_effects` contracts do.

### Context

The 2026-10-07 amendment ordered the presets as readings of a rule's text,
and its settled item 1 made `--strict` assume a hosted C library whose ISO C
and POSIX contracts hold. That folds an assumption about the platform into
the reading. CERT C is written against hosted ISO C, and no rule's text
presupposes POSIX, so a strict scan of code for a non-POSIX target would
apply POSIX exemptions that nothing in the project declared.

Decision 3 also has only one source of facts, the configuration. A compile
database states many of the same facts (`-std=c11`,
`-D_POSIX_C_SOURCE=200809L`), and a project that passes one is declaring
its build.

### Decision

1. **A preset is a reading plus an environment stance.** The reading is
   the policy, ordered as the 2026-10-07 amendment orders it: `default`
   relaxed, `strict` as written, `pedantic` beyond the text. The stance is
   what the preset assumes about the platform when nothing is declared.
   - **`default`** assumes the typical case: a hosted ISO C library, POSIX,
     and a library that honors both contract sets. A project whose target
     differs declares the facts that differ.
     - That library is the ISO C and POSIX contract table
       (`libc = "iso-posix"`), the model Decision 5 publishes with, and not
       the `glibc` model and its extensions (Brandon, 2026-10-09).
     - `default` assumes POSIX but no edition of it: `posix_version` stays
       unknown until declared, and a function that an edition added or
       removed is read as unknown, the same way E4 of the 2026-10-07 rulings
       in `docs/design/rule-disposition.md` reads `c_standard` (Brandon,
       2026-10-09).
   - **`strict`** assumes what the rules' text presupposes: a hosted ISO C
     library. POSIX and the editions are facts (item 3). When a fact is
     unknown, no exemption that depends on it applies.
   - **`pedantic`** assumes nothing. It trusts only declared facts, and the
     scan names every missing fact and the enabled rules that depend on it,
     as it already does for the C library (2026-10-07 settled item 2).
2. **Any reading pairs with any environment.** The reading and the stance
   are set independently, for example the strict reading on a declared
   newlib target, or the default reading with POSIX declared absent. Every
   assumption a stance makes can be overridden by a declaration, including
   a declaration that a fact does not hold.
3. **Facts are declared, in one of two places.**
   - The facts are the C library and the editions (`libc`, `libc_version`,
     `c_standard`, `posix_version`; 2026-10-07 settled item 3). The target
     facts of Decision 4's 2026-10-03 amendment are declared the same way,
     including from a compile database (for example `-m32`), and they too
     never come from the host (Brandon, 2026-10-09, extending the
     2026-10-08 ruling).
   - A fact comes from the project's configuration (a configuration file or
     `--set`), or from a compile database the project passes
     (`--compile-commands`). A compile database is a declaration: a project
     that hands one over is stating facts about its build. There is no
     third, "discovered" class.
   - Nothing is inferred from the host that runs the scan (Decision 3;
     ADR-0011 basis 4). The tool still never looks for a compile database it
     was not given.
   - A configuration fact holds for the whole project; a compile-database
     fact may differ by translation unit. Where the two disagree for a
     translation unit, the configuration wins and the scan reports the
     conflict.
   - Each fact records its source, configuration or compile database, and
     enters the settings hash with it. `pedantic` accepts compile-database
     facts, because they are declarations.
4. **`hosted` means ISO C hosted.** The `hosted` environment kind trusts the
   ISO C hosted library contracts. The POSIX contracts move behind the
   `posix_version` fact. They hold when POSIX is declared, and under
   `default` through its stance, never through `hosted`. This revises the
   2026-10-07 settled item 1: with no library declared, `--strict` trusts
   the ISO C hosted contracts, and the POSIX contracts only when
   `posix_version` is declared.
5. **Official benchmarks declare their facts** alongside their dependency
   sets and build recipes (ADR-0018), or through the compile database a
   recipe produces. Strict scoring then never depends on the host, and the
   oracle's POSIX-dependent labels on the Linux corpora keep their meaning.
   A benchmark declares `posix_version` and `c_standard`, and its library
   stays the ISO C and POSIX model, so no library's extensions enter
   published figures (Brandon, 2026-10-09). ADR-0018 (still proposed) does
   not yet say that a benchmark declares these facts; it needs a follow-up
   amendment to do so. (Answered by ADR-0018's 2026-10-09 amendment, which
   says where a benchmark declares them.)

### The points the 2026-10-07 amendment left open

Each point is settled here, settled by a ruling already made, carried
forward, or left for Brandon's ruling. The last two kinds are collected
under "For Brandon's ruling" below.

1. **"Policy has two settings" (Decision 2) and two presets (Decision 4).**
   Settled. Policy has three settings and there are three presets,
   `default`, `strict` and `pedantic`, ordered as in the 2026-10-07
   amendment's Decision 1, each with the stance of Decision 1 above.
   Decision 2's description of `default` and `strict` stands as amended by
   the 2026-10-07 settled item 4, which gives `--strict` CERT's `_Noreturn`
   reading.
2. **"With full pedantry" (Decision 4, 2026-10-03).** Settled by the
   2026-10-07 amendment's Decision 1. `strict` applies the rules as written,
   and a reading beyond the text belongs to `pedantic`. The phrase no longer
   describes `strict`.
3. **A strippable assert under `strict` (Decision 2; ADR-0010 Decision 5).**
   Carried forward, rule by rule, as the 2026-10-07 amendment decided. Three
   rules are ruled:
   - EXP34-C: a strippable assert is no guard under `strict` (2026-10-07
     settled item 4).
   - FLP36-C: an assert comparing compile-time constants is a precision
     check under `strict`, not under `pedantic` (the same item).
   - ERR05-C: a plain `assert` is a termination only under `pedantic`, and
     an assert macro with no `NDEBUG` arm is one under every preset
     (Brandon, 2026-10-07).

   Every other rule keeps ADR-0010 Decision 5's strict reading until its own
   ruling.
4. **Fixtures "under both presets", and "its strict reading" (Decision 3).**
   Settled.
   - The 2026-10-07 settled section already reads the fixture clause with
     three presets: a fixture runs under `default` and `strict`, and under
     `pedantic` where its expectation names it.
   - "Its strict reading" means the reading the preset in force gives
     under its stance (Decision 1 above), with no fact declared, and no
     credit beyond it (Brandon, 2026-10-09). `default`'s assuming POSIX
     with nothing declared is its documented relaxation. For `strict` and
     `pedantic`, Decision 3's "no credit the source alone can't prove"
     still binds.
   - Each fact gets fixtures with it undeclared, declared in the
     configuration, declared by a compile database, and with the two in
     conflict.
5. **Oracle tags and named options for `pedantic`'s moves (Decisions 5 and
   7).** Settled by the 2026-10-07 settled item 4: each move of
   `pedantic`'s boundary is a named option, with its value under every
   preset, and an oracle tag.
6. **Publication, Juliet and run labels (Decision 8).**
   - **Juliet:** settled (Brandon, 2026-10-08). Official Juliet runs are
     built under `default` and `strict`. `pedantic` is added once this
     amendment is implemented and Juliet's facts are declared. Juliet runs
     in the benchmark environment against its declared set (ADR-0018).
   - **Run labels:** settled by Decision 8's 2026-10-02 amendment, which
     makes a label name the preset: a pedantic run is `-pedantic-{hash12}`.
   - **Whether `pedantic` figures are published,** and how they stand
     beside the `default` headline and `strict`: open, for Brandon's ruling.
7. **"A deliberate, documented subset" and "the same violations, fewer
   assumptions" (Consequences).** Settled by the 2026-10-07 amendment's
   Decision 3: the presets are not nested. The default policy is a
   deliberate, documented departure from the text, never a hidden one. A
   team can start with the default preset and move either axis, and every
   difference between two settings is a named option, a declared fact or a
   declined rule, each of which the run's settings name.
8. **ADR-0013 Decision 4 and a preset declining a rule; "the default is the
   strict reading" in ADR-0013's 2026-10-07 amendment.** Proposed, for
   Brandon's ruling:
   - Removing a rule (ADR-0013 Decision 4) decides that no preset enforces
     it. It is made once, with its changelog entry and its row in the
     published not-shipped list. A preset that declines a rule leaves it
     shipped and in play under the other presets. A rule every preset would
     decline is removed, not declined.
   - In ADR-0013's first tier, "the strict reading" means the rule's reading
     with the fact unknown, under every preset, except where a preset's
     stance assumes the fact. Only `default`'s stance assumes one: POSIX.
     ADR-0013's text is amended in its own file once this is ruled.

### For Brandon's ruling

- **The remaining per-rule assert readings** (point 3).
- **Whether `pedantic` figures are published** (point 6).
- **The ADR-0013 reconciliation** (point 8).

### Consequences

- The code change:
  - `strict` stops trusting the POSIX contracts unless `posix_version` is
    declared;
  - the edition facts are read from a compile database, per translation
    unit;
  - each fact's source is recorded in the run's settings;
  - the fixtures of point 4;
  - an A/B on the real-world corpora under `default` and `strict`.
- A `--strict` user scanning POSIX code without declaring POSIX gets the
  findings that the POSIX exemptions withheld before. Declaring
  `posix_version`, or passing a compile database that states it, restores
  the exemptions. The release that ships the change says so in its changelog.
- `rule-disposition.md` already reads POSIX this way (its E6, and the
  FIO08-C, FIO14-C, FIO19-C, FIO24-C, MSC05-C, CON37-C and SIG30-C rows).

## Amendment (2026-10-22): a preset chooses the reading; soundness describes the report

**Status:** proposed. The direction is Brandon's (2026-10-11 and
2026-10-09). It changes no behavior, fixture, or oracle label; it restates
the first Rationale bullet of the 2026-10-07 amendment.

### Context

That bullet maps each preset onto a relation between the report and the
rule's text: `--pedantic` aims at V(R) ⊆ A, `--default` at A ⊆ V(R). The
mapping mixes two questions. Soundness and under-approximation are
properties of an analysis measured against a specification; a preset is a
choice of the specification. Under the old mapping a `--strict` run that
over-reports would look like `--pedantic`, and a `--pedantic` run that
misses findings would look like `--default`, though neither changed its
reading of the rule.

### Decision

1. **A preset chooses the target set, per rule.** Let V(R) be the set of
   program points that violate rule R as written. `--strict` targets V(R).
   `--pedantic` may target a closed reading V′ ⊇ V(R), and `--default` a
   narrower reading V″ ⊆ V(R), each narrowing a named option (Decision 7).
   Any preset may decline the rule (Decision 3 of the 2026-10-07
   amendment). The choice is a reading of the rule's text, made by recorded
   rulings, and the oracle labels V(R) without reference to the tool.
2. **The presets may coincide.** For a well-formed rule, `--pedantic`
   equals `--strict` where the text already has a single closed reading,
   and `--default` equals `--strict` unless an everyday idiom needs an
   exemption. A rule record that says its verdict does not differ by preset
   is a normal outcome, not a gap.
3. **The approximation terms describe the report.** For the target T a
   preset chose, a report A with T ⊆ A is sound for T, the relation a sound
   abstract interpretation keeps (Cousot and Cousot, POPL 1977, cited
   above), and a report with A ⊆ T under-approximates T (O'Hearn, 2020,
   cited above). The 2026-10-07 point on exactness (Rice) applies to A
   against T, unchanged. aurora-lint claims neither soundness nor
   completeness for any preset; the distance between A and T is measured
   against the oracle, with `--default` and `--pedantic` scored as
   differences from it (Decision 5 of the 2026-10-07 amendment).

### Ruled (2026-10-22, Brandon): "sound" no longer describes a reading

The 2026-10-07 amendment called `--pedantic` "a sound or closed-form
reading beyond the text" (Decision 1), and said a strict-only rule is out
under `--pedantic` "because it cannot meet the sound standard" (Decision
3). That wording came from the mapping this amendment retires, in which
"sound" described the report. What pedantic needs is a closed-form reading:
one a checker can apply to the code without a judgment call. Where a rule
has none, pedantic declines it. Both phrases are reworded in place, each
marked with this date:

- Decision 1: "a closed-form reading beyond the text";
- Decision 3: "out under `--pedantic` because the rule has no closed-form
  reading".

The same wording is applied in `docs/configuration.rst` (the policy
description and the paragraph on declined rules), in `README.md`'s
example comment for `--profile pedantic`, and in the doc comment on the
pedantic preset in `src/settings/mod.rs`.

### Consequences

- The first Rationale bullet of the 2026-10-07 amendment is read through
  this one. Its citations stay.
- Rule records and documentation describe a preset by the reading it
  targets, and describe a detector's precision or recall against that
  target. They do not call a preset sound or unsound.

## Amendment (2026-10-31): the interpretive basis of the presets

**Status:** the rationale is proposed; the four points at the end are
ruled (Brandon, 2026-10-31) and not yet implemented. Its citations were
checked against the sources on 2026-11-25; the two taken at second hand
say so. It gives the reading
axis of the 2026-10-22 amendment its basis in the literature on reading
legal texts. It also corrects the 2026-10-07 Rationale bullet on lists,
which described the canons from a secondary source. The first ruling
restates Decision 4 of the 2026-10-07 amendment.

### Context

The 2026-10-22 amendment set out that a preset chooses a reading of the
rule, and that soundness describes the report. It did not say what kind of
reading each preset is, or why a reading is legitimate. Interpreting legal
texts has a long literature on exactly this, with names for the positions
and arguments for and against each. The sources are cited here for those
terms and their stated basis only, not for any position on law or politics.
The main textualist source is Scalia and Garner, *Reading Law: The
Interpretation of Legal Texts* (Thomson/West, 2012). It is an advocate's
book: its authors call it "unapologetically normative" (p. 9, as quoted
by Eskridge, n. 53, and Maxeiner, n. 5). Each point that relies on it is paired with its
critics:
- Eskridge, "The New Textualism and Normative Canons", *Columbia Law Review*
  113:531 (2013);
- Posner, "The Incoherence of Antonin Scalia", *The New Republic*, 2012;
- Maxeiner, "Scalia & Garner's Reading Law: A Civil Law for the Age of
  Statutes?", *Journal of Civil Law Studies* 6(1):1 (2013);
- the 2014 micro-symposium on the book in *Green Bag 2d* 18:105 and the
  *Journal of Law* 4:265.

### Rationale

1. **`--strict` is the rule's fair meaning, not strict construction.**
   Scalia and Garner call exclusive reliance on the text *textualism*, and
   say that in its purest form it "begins and ends with what the text says
   and fairly implies" (p. 16). They reject strict
   construction outright: "Adhering to the *fair meaning* of the text (the
   textualist's touchstone) does not limit one to the hyperliteral meaning
   of each word in the text", and "Strict constructionism, as opposed to
   fair-reading textualism, is not a doctrine to be taken seriously"
   (§ 62, p. 356). So "the rule as written" (Decision 1 of the 2026-10-07
   amendment) means the text as a competent reader of C and of the standard
   reads it, with what it fairly implies, and the preset's name refers to
   its position on the axis, not to the doctrine. One part of the book's
   fair meaning stays out of `--strict`: the absurdity doctrine (§ 37),
   which the book counts in (p. 356). Relief for a result no reasonable C
   developer would call a violation is `--default`'s (ruling 2 below). The
   book does the same in its own vehicles-in-the-park analysis, as Garner
   describes it: the text bars the ambulance, and other doctrines relieve
   it (*The New Republic*, September 10, 2012).
   Maxeiner distinguishes the book's "basic" textualism (the words are
   paramount, read fairly, plain meaning followed unless absurd) from its
   "pure" textualism, which excludes purposive argument even when the text
   is ambiguous (pp. 13-14); the "begins and ends" phrase is that purest
   form (p. 14). `--strict` is the basic kind. Where a rule's
   text is ambiguous, `--strict` takes the reading a recorded ruling
   settles; it does not treat its silence as an answer.
2. **The text bounds the reading, and pedantic crosses that bound openly.**
   Maxeiner's account of modern civil-law method: "Textualism defines the
   outer limits of decisions. Nontextualism determines how those rules are
   applied within the limits set" (p. 23). Eskridge, from the purposivist
   side, finds the same common ground: interpretation should advance a
   statute's purposes "so long as such interpretations do not impose on
   words a meaning they will not bear" (p. 532). `--default`'s narrowings
   stay inside that bound. `--pedantic`'s closed-form readings go past it
   on purpose, and that is the reason pedantic is opt-in, labeled as a
   reading beyond the text, scored as a difference from the oracle
   (Decision 5 of the 2026-10-07 amendment), and declines a rule rather
   than invent a reading where none is closed.
3. **A narrowing rests on the rule's evident purpose, not a broad one.**
   Scalia and Garner's chief objection to purposivism is that a provision's
   purpose "can be placed on a ladder of abstraction" (p. 18), and choosing
   the rung lets the reader change the text. They allow purpose "in its
   concrete manifestations as deduced from close reading of the text"
   (p. 20). A `--default` narrowing justified by what the rule's own text
   shows it is for is a fair reading. One justified by "security" or
   "safety" in general is a climb up the ladder, and has to stand as a
   named relaxation (Decision 7 above) on its own merits. The same pages warn
   that "no statute, and no private instrument for that matter, pursues its
   'broad purpose' at all costs" (p. 21): many rules are prophylactic, as a
   stop sign binds at 3 a.m. with no traffic about. That a finding is
   harmless at one site is therefore not, by itself, a ground for a
   narrowing.
   Eskridge is the critic here. He agrees that enacted purposes "are usually
   multiple (and potentially conflicting) and are set at a high level of
   generality", which makes them "less than determinate aids" (p. 560), but
   argues that almost all of the book's valid canons are themselves
   "dependent on norms that require an assessment of a statute's purpose to
   determine its application" (p. 531). So purpose returns through the
   canons. That is a further reason for a narrowing to name the purpose it
   relies on, and to rest it on the rule's own text.
4. **Lists: what the canons say, and how Decision 4 departs from them.**
   The book confines the three list canons as follows. This corrects the
   2026-10-07 bullet.
   - Negative implication (*expressio unius*) "properly applies only when
     the *unius* ... can reasonably be thought to be an expression of *all*
     that shares in the grant or prohibition involved" (§ 10, p. 107);
     "The more specific the enumeration, the greater the force of the
     canon" (p. 108).
   - "The verb *to include* introduces examples, not an exhaustive list"
     (§ 15, p. 132).
   - *Ejusdem generis* is "properly limited to its traditional application:
     a series of specifics followed by a general" (§ 32, p. 205). It does
     not extend a "such as" list to like items, as the 2026-10-07 bullet
     said. A general term followed by examples is read at its broadest
     (p. 205).

   On the drafting side, Eskridge reports Gluck and Bressman's survey of
   congressional drafting staff: they assume a list of exemptions is
   exhaustive, and use express language when they want to negate that
   inference. His own example of such language is "including" (p. 572). So
   the canons and drafting practice agree that a list which calls itself
   open is open, and that its general term governs. As first written,
   Decision 4 read such a list as closed at the items it names, which no
   canon supports. Ruling 1 below keeps the general term as the reading and
   makes the closed list the checker's current enumeration of it. That
   keeps both the fair meaning and the reproducibility the 2026-10-07
   bullet asked for. The critics are a caution on the enumeration, not a
   reason to drop it: Eskridge finds negative implication "highly
   manipulable in practice", and *ejusdem generis* likewise (n. 258).
5. **Reading CERT with ISO C and POSIX.** The related-statutes canon reads
   texts on the same subject together (*in pari materia*, § 39). Its basis
   is not that the drafters knew the related texts. It rests on two
   principles: "(1) that the body of the law should make sense, and (2)
   that it is the responsibility of the courts, within the permissible
   meanings of the text, to make it so" (p. 252). That is the basis for
   reading a CERT rule with the C standard and POSIX where the rule does not
   cite them. Applying the canon across standards bodies is this project's
   extension, not the book's. Posner reads the same basis as judges who
   "clean up after the legislators" (2012). The answer available to a
   checker is that the combined reading is a recorded ruling, with its
   sources, and is revised by a new ruling. The canon's own limit (p. 255) is
   that a later text does not change a provision that "has already been
   given an authoritative judicial interpretation". Its counterpart here
   would be: a new edition of a related standard does not silently reopen a
   settled ruling (ruling 3 below).
6. **The presets are a declared choice among canons.** The canons cut
   across one another. The book says so: "No canon of interpretation is
   absolute. Each may be overcome by the strength of differing principles
   that point in other directions" (§ 3, p. 59, as quoted by Eskridge,
   p. 540). It grants that the text "sometimes provides no clear answer"
   (p. 22), in answer to critics who say textualism, "with its
   cross-cutting canons and competing principles, does not always provide a
   clear answer" (p. 22). Eskridge finds as many as twelve to fifteen valid
   canons applicable to a hard case, "leaving considerable room for
   judicial cherry-picking" (p. 531); Posner says their variety gives "all
   the room needed to generate the outcome" a reader wants (2012). Hirsch,
   assessing Posner's charges at Garner's request, grants this much: using
   a canon for choosing among canons "enables you to treat that metacanon
   as the one controlling canon" (*Journal of Law* 4:278, 2014). The presets
   are such a metacanon, and this ADR declares them as one rather than
   claiming the canons decide. Three practices follow:
   - each ruling names the canon or option that decided it, and those that
     pointed the other way;
   - every per-preset difference is challenged, and coincidence is a normal
     outcome (Decision 2 of the 2026-10-22 amendment);
   - a ruling names only canons that predate it and are generally accepted.
     Smith: an interpretive rule "must be known and generally accepted to
     attain the rank of canon" (*Journal of Law* 4:270, 2014).
7. **Rulings are authoritative; a verdict on one finding is not.** Maxeiner,
   after Portalis, distinguishes doctrinal interpretation, which decides
   whether a case falls within a text and binds nothing later, from
   authoritative interpretation, which "settles issues and creates rules"
   (pp. 25-26). A recorded ruling binds every later run, so it is
   authoritative in this sense. That is why it carries its reasons on the
   record, as Maxeiner credits reasoned decisions with keeping
   decision-makers to approved grounds (p. 31). A reviewer's call on one
   finding is doctrinal.
8. **Where the presets agree, and what a ruling is.** Hart: general rules,
   "however smoothly they work over the great mass of ordinary cases, will,
   at some point where their application is in question, prove
   indeterminate; they will have what has been termed an *open texture*",
   and "Canons of 'interpretation' cannot eliminate, though they can
   diminish, these uncertainties" (*The Concept of Law*, Oxford, 1961,
   ch. VII, pp. 123-124). Every preset agrees in a rule's plain cases. The
   presets differ, and a ruling is needed, only at the open edge. Dworkin,
   Hart's leading critic, supplies the other half ("The Model of Rules",
   *University of Chicago Law Review* 35:14, 1967). Rules apply "in an
   all-or-nothing fashion", and "In theory, at least, the exceptions could
   all be listed, and the more of them that are, the more complete is the
   statement of the rule" (p. 25). Principles instead have "the dimension
   of weight or importance" (p. 27), and words like "reasonable" make a rule
   "more like a principle" (p. 28). A checker must treat a rule as a rule in
   Dworkin's sense, with its cases enumerated, and ruling 1 below is that
   enumeration growing. Where a rule turns on a word like "reasonable",
   enumeration is a recorded choice, and `--pedantic` declines where no
   closed form exists. Dworkin also separates discretion in a weak sense
   (the standards "cannot be applied mechanically but demand the use of
   judgment"; or the decision is final) from a strong sense (the official
   is "simply not bound" by the authority's standards) (pp. 32-33). The
   maintainer's rulings are discretion only in the weak senses: final for
   the project and needing judgment, but bound by the rule's text and their
   recorded basis. Hart's own phrase fits the second weak sense, finality:
   a scorer's rulings "are, though final, not infallible" (p. 140), which
   is why a ruling can be re-judged.

### Ruled (2026-10-31, Brandon)

1. **A list that calls itself open is read by its general term, and the
   checker enforces an enumeration of it that grows.** A checker needs a
   closed list to be deterministic, so `--strict` enforces a closed list.
   That list starts with the items the rule names and gains items that the
   general term covers as rulings recognize them, including items CERT's
   list does not name. Brandon: "if a sign says 'no animals allowed (e.g.
   dogs, cats, etc)' and on our reading we realize we need to detect birds
   and on further reading that means chickens too, and cows as well,
   earlier code adjudicated on dogs and cats missed the others." So
   `--strict`'s results drift as the enumeration grows. Each addition is a
   dated ruling. A run is reproduced at its pins (ADR-0018): the
   aurora-lint commit fixes the enumeration it enforced, and each oracle
   label records the rulings version it was judged under (ADR-0018's
   2026-10-09 rule-text amendment, Decision 4). The oracle labels the
   general term, so an item the enumeration does not yet hold is scored as
   a missed finding, not dropped from the count. This restates Decision 4
   of the 2026-10-07 amendment for lists that call themselves open. A list the
   text gives as complete stays as written. Extension by other
   authoritative material (POSIX's async-signal-safe list) stays as it was.
2. **`--strict` does not apply the absurdity doctrine.** It reports what
   the text, fairly read, forbids, including results no reasonable C
   developer would call a violation. Relief for those is `--default`'s, as
   named options (Decision 7 above): it "allows for what a reasonable C
   developer would expect" (Brandon).
3. **A settled ruling is reopened only when the rule's text changes.** That
   is, when the rule's pinned text moves (ADR-0018's 2026-10-09 rule-text
   amendment, Decision 5), not when a related standard gets a new edition.
   A changed text is re-judged by a new, dated ruling. Which CERT C text
   this project holds itself to is the rule-text pin, per rule, at a merged
   commit of CERT's own repository. That matters all the more because this
   project contributes changes to that text, and a pin never anticipates an
   unmerged proposal, this project's own included (the same rule-text
   amendment, Decision 7).
4. **Rule records name the deciding canon.** Each ruling records the canon
   or named option that decided it and those that pointed the other way
   (point 6).

### Consequences

- The 2026-10-07 Rationale bullet on lists is read through point 4 of this
  amendment. Its basis (reproducibility) stands; its account of *ejusdem
  generis* does not.
- Documentation that glosses `--strict` says "the rule's fair meaning" or
  "the rule as written". It does not say "strict construction".
- Ruling 1 changes how lists that call themselves open are implemented and
  labeled: each one's enumeration and its additions become rulings, and
  rule records say which enumeration a release enforces.
- Ruling 4 adds a field to rule records.
- Neither ruling 1 nor ruling 4 is implemented yet.
