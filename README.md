# aurora-lint

[![CI](https://github.com/brandon-arrendondo/aurora-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/brandon-arrendondo/aurora-lint/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/brandon-arrendondo/aurora-lint)](https://github.com/brandon-arrendondo/aurora-lint/releases/latest)
[![License](https://img.shields.io/github/license/brandon-arrendondo/aurora-lint)](LICENSE)

A static analysis tool for C code compliance with [SEI CERT C Coding Standards](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard). aurora-lint tracks 296 CERT C rules across 17 categories (292 implemented, 281 enabled by default), plus a CWE ruleset of 4 rules for weaknesses CERT C has no identifier for, with a CI/CD-ready command-line interface and an optional interactive terminal UI.

## Does It Find Real Bugs?

Yes, in shipping software. Audits of SQLite, hostap (hostapd +
wpa_supplicant), and raylib have produced 30 disclosed defects, reported to
each project's maintainers — **30 of 30 confirmed and fixed upstream**: the
SQLite team fixed all nine, most the same day they were filed; hostap's
Jouni Malinen fixed all eighteen — eight from the first disclosure within
two weeks, ten more from a follow-up disclosure the very next day; raylib's
three were merged the same day they were opened.
Defect-by-defect detail, including drafts and disclosures still in flight,
is tracked privately until every referenced item has landed upstream, rather
than kept as an in-repo record.

All 30 came out of the same file-at-a-time adjudication audit behind the
real-world precision figure below, but they are not all evidence for the
same thing. Fourteen are **tool-found**: aurora-lint emitted the finding and
adjudication confirmed it. Twelve are **audit-found**: the adjudicator,
reading the whole of a file the tool's findings had led it to, spotted a
defect no rule flagged. The remaining four (raylib's three and one SQLite
item) are not attributed by origin in the working record. The fourteen
are evidence for the rule set; the rest are evidence for the audit process
built around it — read "30 of 30" as the second claim, not the first.
Methodology: [`docs/testing-methodology.rst`](docs/testing-methodology.rst).

The same close reading applies to the standard itself, because CERT's examples
are used here as rule fixtures and each is read as a literal specification. That
reading showed that the POSIX compliant solution of recommendation SIG02-C did
not compile. Our fix was merged into CERT's secure-coding-standards repository
on 2 October 2026 ([PR #131](https://github.com/cmu-sei/secure-coding-standards/pull/131)).
This came from reviewing CERT's examples while building the rule fixtures.

## Why CERT C

aurora-lint targets the [SEI CERT C Coding
Standard](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard)
rather than MISRA C, and that is a deliberate fit-to-domain choice rather than
a fallback.

**CERT C is open.** The standard is public and freely implementable, so the
rules a tool enforces can be read, argued with, and checked against the
analyzer's behavior by anyone. Every rule aurora-lint implements cites its CERT C
entry, and the false-positive work in this repo is legible for the same
reason — you can look up what the rule actually says.

**The overlap with MISRA is strong.** The two standards address the same
defect classes for the most part; CERT C reaches further into security
(untrusted input, integer conversion, resource lifetime) while MISRA reaches
further into language-subsetting discipline.

**The remaining difference is process, not coverage.** MISRA's extra apparatus
— mandatory/required/advisory categories, language subsetting, a
certification-oriented deviation process — exists to satisfy a certification
body. aurora-lint does not implement that apparatus, which is a statement about what
aurora-lint is, not about who should use it: **nothing here is domain-restricted.**
If you write C for automotive, medical or aerospace, these rules apply to your
code exactly as they do to anyone else's, and aurora-lint is usable alongside whatever
MISRA tooling your certification process requires.

Two rules from NASA JPL's coding rules are also implemented alongside CERT C:
`BRULE-060` (no dynamic allocation after initialization, Power of Ten rule 3)
and `BRULE-065` (no more than two levels of pointer indirection in a
declaration, JPL D-60411 Rule 26). They are off by default; enable one
with `enabled = true` under `[rules.brules.BRULE-060]` or
`[rules.brules.BRULE-065]` in a manifest. See
[`docs/future-rulesets.rst`](docs/future-rulesets.rst) for other open
standards that could be added and why they were not needed first.

A small CWE ruleset ships too, enabled by default: checks for a weakness
CERT C has no identifier for, reported under the weakness's own CWE id.
`CWE-327` flags a weak cipher (DES, 3DES, RC2, RC4, RC5) selected through
Windows CryptoAPI or OpenSSL, `CWE-272` a registry write under
`HKEY_LOCAL_MACHINE` or `HKEY_CLASSES_ROOT` that needs administrator
rights, `CWE-428` an unquoted `CreateProcess*` command path containing a
space, and `CWE-666` socket calls out of order on one socket. They were
shipped under CERT-shaped ids before v0.7.0 (see Rules
Not Shipped below).

## What Makes It Different

**No build system. No compilation. No `compile_commands.json` required.** Point
aurora-lint at a directory of C source and it analyzes it. It parses with tree-sitter
rather than driving a compiler, so it needs neither your toolchain, your
headers, your defines, nor a working build — which means it runs on code you
*cannot* build: a partial checkout, a vendored tree, a CI job with no
cross-compiler installed, or a file an AI just generated. It will happily use
a `compile_commands.json` (with its `-I`/`-D` flags) and `-I` include paths
when given them, to resolve headers and macros across files; it just does not
depend on them. That is policy, not
accident: [ADR-0015](docs/adr/0015-default-and-strict-profiles.md) Decision 3
makes every build input optional, declared rather than inferred, and tested
with none present.

That is the trade it makes. Without a preprocessor, aurora-lint reasons about source
as written, which is why it has its own macro-expansion engine and why the
false-positive work in this repo is as substantial as the rule work.

**Imperfect on purpose, and measured about it.** aurora-lint reports every rule
violation as written rather than guessing which ones you meant, so it produces
false positives — the precision and recall [below](#how-well-does-it-work) are
measured against an adjudicated ground-truth oracle, not asserted (most of
its labels were written by a language model reading the whole file, the rest
by hand; the paper documents the protocol). What makes that workable is that the
noise judgment is yours: per-project rule manifests
([configuration](docs/configuration.rst)), inline and file-scoped
[suppression](docs/suppression.rst), and severity thresholds, so you tune it
to your codebase instead of accepting one global verdict. That same property
is what makes it cheap to drop into a CI gate or an AI-assisted development
loop as a repeated check.

**Scope: C.** aurora-lint analyzes `.c` and `.h` against CERT C, in any case: a
tree built on Windows that names its files `X.C` and `X.H` is C, not C++ as
GCC's convention would have it. It is not a C++ checker — it recognizes C++
constructs only well enough to avoid reporting nonsense on a C++ header it
encounters.

## Key Features

- **292 CERT C rules** implemented (296 tracked; see [Configuration](docs/configuration.rst) for the 4 tracked but not yet implemented) across 17 categories (API, ARR, CON, DCL, ENV, ERR, EXP, FIO, FLP, INT, MEM, MSC, POS, PRE, SIG, STR, WIN), 281 of them enabled by default, 9 withheld until rewritten, 1 withheld until its removal and 1 withheld until its ruled form is implemented
- **Optional interactive terminal UI** for browsing and managing violations (build with `--features tui`)
- **SARIF 2.1.0 export** (plus a plain JSON array); `scripts/sarif_convert.py` turns a report into CSV/XLSX
- **CI/CD ready**: exit codes, severity thresholds, diff-only mode, SARIF output
- **Cross-file analysis**: pre-scans directories for function definitions to reduce false positives
- **Fast**: tree-sitter based parsing with control-flow graphs and inter-procedural reasoning

## Rules Out of Scope for Static Analysis

aurora-lint tracks every CERT C rule and recommendation, but being tracked, enabled, and shipping a `.rs` file is not the same claim as "this reliably detects its defect." Most enabled rules produce real findings; the table below is a distinct, deliberately short list of rules where that claim is *not* made — a specific, checkable reason automated analysis of this kind cannot do the job, not merely a rule that hasn't produced a true positive yet (a low real-world hit rate alone doesn't belong here; see `docs/adr/0002`). This is not the same list as the [4 tracked-but-not-yet-implemented rules](docs/configuration.rst#tracked-but-not-implemented) above — those simply haven't been written; the rule below has been, on purpose, as a no-op.

| Rule | Description | Why it's out of scope |
|------|-------------|------------------------|
| FLP01-C | Take care in rearranging floating-point expressions | CERT itself classifies this rule as unenforceable through automated analysis. Telling an intentional floating-point reassociation from one that breaks a precision requirement needs to know what precision the code actually needs, which isn't recoverable from source text alone. aurora-lint ships a documented no-op rather than a heuristic CERT does not endorse. |

This table is expected to grow: it is the landing place for any rule where careful measurement across Juliet and the real-world corpus — not just a low score so far — establishes that no codebase shape lets this class of tool resolve it reliably. See [`docs/configuration.rst`](docs/configuration.rst#enabled-but-out-of-scope) for the fuller reasoning kept in sync with this table.

## Rules Not Shipped

A rule aurora-lint no longer ships is removed from the tool, not disabled
(ADR-0013): CERT says it can't be checked automatically, any checkable form
of it only approximates a judgment about intent, another shipped rule
already reports its construct, or CERT deprecated it. Each one, and why, is
listed here, generated from `rules_templates/removed-rules.toml`. A
configuration that still names one loads with a warning, and
`aurora-lint --list-rules` prints the same list.

<!-- REMOVED-RULES:START -->

| Rule | Removed in | Why | Instead |
|------|------------|-----|---------|
| CON50-C | v0.7.0 | not a CERT C guideline (C++ id): CERT C has no CON50-C; it is CERT C++'s CON50-CPP. CON31-C reports a mutex destroyed while locked, and CON34-C an automatic mutex shared with a thread | covered by CON31-C, CON34-C |
| DCL22-C | v0.7.0 | unenforceable: Whether an object can change asynchronously is a hardware or runtime fact the source does not mark; SIG31-C reports a signal handler's shared objects, and MSC22-C a local changed between setjmp and longjmp | - |
| ERR06-C | v0.7.0 | unenforceable: Its checkable form reports every assert in a program that registers an exit handler, which contradicts MSC11-C, and a narrower form needs the programmer's intent | - |
| FIO03-C | v0.7.0 | unenforceable: Whether opening a file for writing may replace an existing one is the programmer's intent, which the code does not show; the race on creating a file is FIO45-C's | - |
| FIO50-C | v0.7.0 | not a CERT C guideline (C++ id): CERT C has no FIO50-C; it is CERT C++'s FIO50-CPP. FIO39-C reports the same alternation of input and output on one stream | covered by FIO39-C |
| FIO51-C | v0.7.0 | not a CERT C guideline (C++ id): CERT C has no FIO51-C; it is CERT C++'s FIO51-CPP. FIO42-C reports the same file left open | covered by FIO42-C |
| FLP05-C | v0.7.0 | fails the criterion: Its checkable form, a constant below the normal minimum of its type, cannot reach CERT's example, where the value is computed at run time | - |
| INT14-C | v0.7.0 | fails the criterion: A readability recommendation, whose check reported CERT's own compliant exception for bit-vector serialization | - |
| MSC14-C | v0.7.0 | unenforceable: An unnecessary platform dependency has no checkable form; C23 settles CERT's two's-complement example, and the integer rules cover it | - |
| MSC42-C | v0.7.0 | moved to CWE ruleset: MSC42-C is not a CERT C identifier; the weak-cipher check is unchanged | reported as CWE-327 in the CWE ruleset |
| POS55-C | v0.7.0 | moved to CWE ruleset: CERT C never published a POS55-C; the socket-ordering check is unchanged | reported as CWE-666 in the CWE ruleset |
| PRE12-C | v0.7.0 | fails the criterion: CERT demoted it to a recommendation: a macro that evaluates a parameter more than once is a matter of style, and the hazard, an argument with side effects, is PRE31-C's | - |
| PRE13-C | v0.7.0 | fails the criterion: CERT's noncompliant example is well defined (an undefined macro in #if evaluates to 0), and the check reported a common, correct idiom | - |
| STR03-C | v0.7.0 | unenforceable: Whether truncating a string is acceptable is the programmer's intent (CERT's EX1), and CERT marks the rule unenforceable | - |
| WIN05-C | v0.7.0 | moved to CWE ruleset: CERT C never published a WIN05-C; its unquoted CreateProcess path check is unchanged, and its registry check now reports only a write under HKEY_LOCAL_MACHINE or HKEY_CLASSES_ROOT, as CWE-272 | reported as CWE-428 in the CWE ruleset |

<!-- REMOVED-RULES:END -->

## How Well Does It Work?

Measured, not asserted. Each check below has published methodology.

### Benchmark Highlights

<!-- BENCH:HIGHLIGHTS:START -->
| Metric | Value |
|--------|-------|
| **Juliet Precision** | 87.2% (v0.5.2) |
| **Juliet CWEs Scanned** | 79 (fast mode, CWE-matched rules) |
| **100% Precision CWEs** | 41 (zero false positives, with real detections) |
| **Per-File Detection** | 39.5% (19,838 / 50,256 files) |
| **Real-World Precision / Recall (vs. known TPs)** | 52.8% / 96.9% (v0.5.2, run #269, 78.3% label coverage) |
| **Real-World Projects** | curl, hostap, libcrc, lua, mbedtls, mosquitto, pure-ftpd, raylib, seL4, sqlite, valkey, Ventoy |
| **Basis** | `distinct/scored-projects/in_scope` (definitions `1`) |
<!-- BENCH:HIGHLIGHTS:END -->

Regenerate this table with `python -m bench render-docs --realworld-run RUN`
after a version bump or a fresh delta-adjudication.

**[NIST Juliet](https://samate.nist.gov/SARD/test-suites/112) is the
easier number**: its defects are planted and labeled by the suite itself, so
no adjudication stands between a finding and its verdict. That makes it a
clean regression check and a poor predictor of real-world behavior — a rule
can score perfectly on its Juliet CWE and still be mostly noise on shipping
code, and the paper documents rules that do exactly that. [`docs/juliet-history.rst`](docs/juliet-history.rst)
gives the current per-CWE figures; treat them as a floor on how a rule reads the
standard, not as a forecast of what it will do on your tree.

**[BenchProctor](https://github.com/TheAuditorTool/BenchProctor) runs
alongside Juliet.** It is an open, Apache-2.0 benchmark corpus maintained by
Code Reality Labs, whose C cases are labeled vulnerable or safe, with a CWE,
in a per-file answer key. Each aurora-lint release names the one BenchProctor
release it is checked against, pinned by its name and upstream commit. Its
scorer matches a finding to a case by file and CWE, so a BenchProctor score is
a CWE-matched, file-level figure, not CERT C precision or recall
([ADR-0020](docs/adr/0020-cert-use-of-cwe-benchmarks-and-a-cwe-oracle.md)).
Setup and scoring are in [`docs/benchmark-setup.rst`](docs/benchmark-setup.rst).

**The real-world codebases are the reference point**, and the harder one:
the projects listed in the table, scanned at pinned commits with findings
adjudicated into a ground-truth oracle — by an LLM for most labels, by hand
for the rest. Real code is messier than a test suite and the precision
figure reflects that.

> **The real-world figures are on a new basis from v0.5.0** and are not
> comparable to anything published before it. Commit `10745a46` re-enabled
> a block of rules that earlier manifests had held out of the benchmark as
> noise, which grew the oracle several-fold and moved the headline
> precision by a large step in one release. That step is a denominator
> effect, not a detection improvement: on a like-for-like basis (that block
> excluded) precision was flat across the change. Do not read the series
> across that break as a trend; the paper treats v0.5.0 as a fresh baseline
> and reports the like-for-like series beside it.

> **Recall is measured against *known* true positives**, not against all
> defects present — the known-TP set is built mostly from the tool's own
> adjudicated findings plus scoped audit hunts, so the figure is labeled-TP
> retention (a regression guard), not recall. No exhaustive false-negative
> hunt sits behind it, so true recall is unknown and lower than the figure
> above. The one detection figure the tool had no hand in assembling is
> Juliet's flaw-hit rate — the share of planted flaw lines it flags — which
> is far lower; the two measure different things and belong side by side.

How both numbers are produced, what they exclude, and why the Juliet
true-positive rate is not the whole story:
[`docs/testing-methodology.rst`](docs/testing-methodology.rst) and
[`docs/juliet-history.rst`](docs/juliet-history.rst).
To regenerate a published figure yourself from the analyzer tag, the public
label set and the corpus pins — no database, no credential — see
[`docs/reproducing-published-numbers.rst`](docs/reproducing-published-numbers.rst).

**The third check is the fixture corpus**, and it reproduces from a clone
with one command each. Every implemented rule ships C fixtures under its own
`tests/{fail,pass,expected_fail}/` — must-detect, must-not-detect, and
known-limitation — auto-generated into Rust tests at build time:

```bash
cargo test --package aurora-lint                                # every fixture, zero failures
python3 scripts/fixture_provenance.py --containment             # how many, from where, how faithful
```

The second command prints the corpus split by provenance — fixtures derived
from the CERT wiki's own compliant/noncompliant examples (third-party
evidence: SEI wrote them without knowledge of this tool) versus ones written
here to pin a regression — and the containment audit
([`scripts/audit_wiki_fixture_staleness.py`](scripts/audit_wiki_fixture_staleness.py)):
what fraction of each wiki example's lines still appear in the fixture that
claims to derive from it, so a fixture quietly rewritten to match the
checker would show up as low containment. Its rule count sits between the
implemented and tracked totals above because it counts rules *by fixture*:
two of the four tracked-but-unimplemented rules keep fixtures, which the
build generates and `#[ignore]`s.

## Installation

The crate, the binary and the man page are all named **`aurora-lint`** — that
is the canonical name to package under.

Each [GitHub release](https://github.com/brandon-arrendondo/aurora-lint/releases)
carries prebuilt binaries (Linux x86_64, macOS aarch64, Windows x86_64; a
`.deb`, an `.rpm` and an AppImage for Linux) and a CycloneDX SBOM. Or install
from crates.io:

```bash
cargo install aurora-lint
```

Or build from source:

```bash
git clone https://github.com/brandon-arrendondo/aurora-lint
cd aurora-lint
cargo build --release
```

The binary is at `target/release/aurora-lint`. Requires Rust 1.95 or later (stable toolchain) and a C compiler and linker, which some dependencies (e.g. `libgit2-sys`) build with. On a bare Debian/Ubuntu image, install `build-essential`.

> **Formerly `sqc`.** This tool was published on crates.io as `sqc` up to
> 0.4.123. That crate is abandoned and will not be updated — crates.io names
> are permanent, so it stays claimed and pointing here, but every release from
> the rename onward is `aurora-lint`. Existing `SQC-SUPPRESS` comments and
> `.sqc-suppress.toml` files keep working; see
> [`docs/suppression.rst`](docs/suppression.rst).

## Getting Started

### Analyze a project

```bash
# Analyze a directory (prints violations to stdout). The target is
# pre-scanned for its own definitions, so cross-file context within it
# is already there.
aurora-lint /path/to/project

# Add context from outside the target (reduces false positives). Once -d
# is given, name every directory you want context from, the target included.
aurora-lint /path/to/project -d /path/to/project -d /path/to/shared/headers
```

### Interactive mode

The terminal UI is disabled by default (CLI + CI/CD is the primary use case). Build with the `tui` feature to enable it:

```bash
cargo build --release --features tui
aurora-lint /path/to/project --interactive
```

### Export results

```bash
aurora-lint /path/to/project --export results.json
aurora-lint /path/to/project --export results.sarif

# Need a spreadsheet? Convert the SARIF report (.xlsx needs openpyxl)
python scripts/sarif_convert.py results.sarif findings.csv
```

### Filter by severity

```bash
# Only report Medium and above
aurora-lint /path/to/project --min-severity Medium

# Fail if any High+ violations found (for CI)
aurora-lint /path/to/project --fail-on-severity High
```

### Diff mode (only changed files)

```bash
# C files with uncommitted changes, staged or not, and untracked ones
aurora-lint /path/to/repo --diff

# A pull request: also the C files changed since the merge base with origin/main
aurora-lint /path/to/repo --diff-base origin/main
```

PATH must be the root of the git repository.

### Exclude files from a scan

```bash
# Leave test harnesses and generated/amalgamated files out entirely
aurora-lint /path/to/repo --exclude-all "tests/**" --exclude-all "**/onelua.c"

# Report nothing in vendored code the product links, but keep reading it
aurora-lint /path/to/repo --report-exclude "vendor/**"
```

`--exclude-all` leaves matching files out of everything: they are not
scanned, nothing is reported in them, and their definitions do not feed the
cross-file facts other files are checked against. `--report-exclude` (no
findings, still read) and `--prescan-exclude` (reported, not read) are the
partial cases; a manifest's `[scope]` table takes the same three lists. The
older `--exclude` is deprecated and means `--report-exclude`, as it always did. `-d` only adds
directories for cross-file context and never restricts what gets analyzed.

### Use a custom rules manifest

```bash
aurora-lint /path/to/project --manifest my-rules.toml
```

The default manifest (`rules_templates/rules-all.toml`) enables 281 of the 296 tracked rules, and the 4 CWE-ruleset rules. Of the other 15, 11 are implemented but withheld (9 misfire until their rewrites, 1 until its removal, 1 has no detector until its ruled form is implemented), and 4 are tracked but not yet implemented (2 parked on incomplete upstream CERT content) — see [Configuration](docs/configuration.rst), which also says how to run a withheld rule. See the [Developer Guide](docs/index.rst) for the manifest format.

First run against an existing codebase surfacing more findings than your team can triage at once? `--min-severity`/`--fail-on-severity` and `--exclude-all` are the fastest levers; [Configuration's "Strict vs. Relaxed Onboarding"](docs/configuration.rst) has the full discipline for building your own scoped-down manifest, and why this project doesn't ship a one-size-fits-all scoped-down one.

### Default, strict or pedantic reading

```bash
# The default preset is the relaxed reading mainstream analyzers make: a
# dominating assert is a guard, and the hosted C library's contracts hold
aurora-lint /path/to/project

# The strict preset applies each rule as written, on a hosted C library: a
# strippable assert is no guard, and every dependent site is reported. For
# MISRA-style and certified code
aurora-lint /path/to/project --profile strict

# The pedantic preset reads a rule beyond its text where the rule has a
# closed-form reading stricter than the text, and trusts only the C library
# you declare
aurora-lint /path/to/project --profile pedantic --libc newlib-nano

# Every option each preset sets, and its current value
aurora-lint --list-options
```

Policy (what is reported) and environment (what the platform guarantees) are
separate settings; see [Configuration](docs/configuration.rst) and the
generated [option list](docs/options.rst).

## Quick CI Example

```bash
# CI pipeline: the PR's changed files, Medium+ reporting, fail on High, SARIF export
aurora-lint . --diff-base origin/main --min-severity Medium --fail-on-severity High --export results.sarif
```

Exit codes: `0` = success, `1` = violations found (with `--fail-on-*`), `2` = the scan could not run (including a `--diff` PATH that is not a repository root), `3` = the scan is incomplete (part of the analysis crashed or ran out of its budget, an input file was skipped, or no files were selected, which `--allow-empty` accepts; reported on stderr and in SARIF). See [Error handling and exit codes](docs/error-handling.rst).

Ready-to-use workflow examples for [GitHub Actions and Azure DevOps](docs/cicd-integration.rst) are in the Developer Guide.

## Alternatives

Honest version: on the narrow set of defect classes clang-tidy checks, **clang-tidy
is more precise than aurora-lint** — 99.2% to 81.7% on the 15 Juliet CWEs it covers, and it
finds more true positives there too. It gets that by compiling your code. (These
comparison figures are a dated snapshot: aurora-lint v0.4.321 and the other tools'
versions measured in September 2026, not re-run since; the Juliet CWE counts below
are from the same snapshot.)

aurora-lint's case is breadth and reach, not beating clang-tidy at its fifteen:

| | CERT C coverage | Juliet CWEs | Needs a build? |
|---|---|---:|---|
| **aurora-lint** | **292 rules implemented** (296 tracked), 17 categories | **75** | **No** |
| clang-tidy | ~20 C `cert-*` checks (LLVM 21.1.8) | 15 | Yes |
| cppcheck | none (open-source CERT addon removed in 2.8; CERT checks are Cppcheck Premium) | 15 | No |
| [Infer](https://fbinfer.com/) | bug-type indexed | 10 | Yes |
| [Frama-C](https://frama-c.com/) | not rule-indexed | 6 | Yes |

cppcheck is the useful control, since it also runs without a build: on the same
15 CWEs it scores 36.7% against aurora-lint's 81.7%, and takes roughly ten times as long
on real code.

Per-CWE precision for all five tools, the speed measurements, and what the
build-vs-no-build trade actually costs:
**[`docs/tool-comparison.rst`](docs/tool-comparison.rst)**.

## Documentation

For advanced usage, CI/CD integration details, interactive UI reference, testing methodology, and contributing:

**[Developer Guide](docs/index.rst)** - comprehensive reference for all features and project internals. It is published at <https://brandon-arrendondo.github.io/aurora-lint>, with each release's copy kept under its tag.

| File | Contents |
|------|----------|
| [Developer Guide](docs/index.rst) | Advanced usage, CI/CD, UI reference, testing, architecture, contributing |
| [`docs/cli-usage.rst`](docs/cli-usage.rst) | Command-line usage; `man aurora-lint` and `--help` have every flag |
| [`docs/configuration.rst`](docs/configuration.rst) | Manifests, declaring the platform, withheld rules |
| [`docs/rule-presets.rst`](docs/rule-presets.rst) | The default, strict and pedantic readings, rule by rule |
| [`docs/suppression.rst`](docs/suppression.rst) | Suppressing a finding in source or in `suppress.toml` |
| [`docs/upgrading.rst`](docs/upgrading.rst) and [`CHANGELOG.md`](CHANGELOG.md) | What changed between releases |
| [`docs/juliet-history.rst`](docs/juliet-history.rst) | Juliet benchmark data: TP/FP history, per-CWE results |
| [`docs/future-rulesets.rst`](docs/future-rulesets.rst) | Why CERT C is the base standard, and which open standards could be added |
| [`docs/tool-comparison.rst`](docs/tool-comparison.rst) | aurora-lint vs cppcheck, clang-tidy, Frama-C, Infer — per-CWE precision, speed, build requirements |
| [`docs/testing-methodology.rst`](docs/testing-methodology.rst) | How the benchmark numbers are produced, and what they exclude |
| [`docs/reproducing-published-numbers.rst`](docs/reproducing-published-numbers.rst) | Reproduce a published figure from three SHAs: the aurora-lint tag, the `benchmark_adjudication` label commit, and the corpus pins |
| [CONTRIBUTORS.md](CONTRIBUTORS.md) | Who built this |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to submit a PR, DCO sign-off, licensing |

## AI Assistance

This project was developed with assistance from [Claude](https://claude.ai) (Anthropic). Claude was used throughout the development process for code generation, rule implementation, analysis, and documentation. From October 2026, [Codex](https://openai.com/codex/) (OpenAI) also contributed documentation fixes and the tooling that enforces the agent and commit guidelines. Each of its changes was reviewed before it was merged.

Their contribution is acknowledged once, here, and deliberately not with a co-author trailer on each of several thousand commits (a few early commits have one and keep it). See [CONTRIBUTORS.md](CONTRIBUTORS.md) for the people involved.

## License

Apache-2.0 for the code, and [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) for the documentation (`docs/` and the man page). Copyright 2025-2026 BISSELL Homecare, Inc.

Brandon Arrendondo is the accountable BISSELL Associate for aurora-lint, its maintainer, and the author of its documentation.

[LICENSE](LICENSE) is the unmodified Apache-2.0 text; copyright and
attribution live in [NOTICE](NOTICE), per Apache-2.0 section 4(d).

aurora-lint also carries third-party material from the SEI CERT C Coding Standard,
which keeps its own upstream terms: rule titles and descriptions under
CC BY 4.0, and CERT code examples under MIT. CMU's own notice is mirrored
verbatim in [thirdparty/cert/LICENSE](thirdparty/cert/LICENSE), and
[docs/licensing.rst](docs/licensing.rst) has the full breakdown and what a
distribution packager needs.

Carnegie Mellon and CERT are registered trademarks of Carnegie Mellon
University. aurora-lint is not affiliated with, endorsed by, or certified by CMU or
its Software Engineering Institute.
