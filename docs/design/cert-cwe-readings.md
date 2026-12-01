# CERT C and CWE: two readings of the same code, and where they disagree

**Status:** design reference, 2026-11-30. Decided by the maintainer the same
day: (1) a CWE-labelled benchmark is used for CERT only where CERT and CWE
agree on what should be flagged; (2) a CWE ruleset, planned for after v0.8,
gets its own oracle. Both are recorded in ADR-0020 (accepted 2026-12-01).
Everything else here is analysis to support those two rulings, not a
decision.

**Sources.** CERT's guideline pages and front matter are read from
`cmu-sei/secure-coding-standards` at `cff73483` (2026-11-25). MITRE's pages are
CWE 4.20, the version the TOMLs' `related_cwe` lists were built from; MITRE
released CWE 5.0 on 2026-10-28, so re-check a quotation there before citing it
for 5.0. aurora-lint's mappings are the rule TOMLs on `main`.
[`cwe-suite-exploration.md`](cwe-suite-exploration.md) (2026-09-25) asked
whether to grow a CWE suite at all and answered "not now". Its mapping-gap
pass (§4) and admission criteria (§5) still stand. The maintainer's direction
has since moved to a CWE ruleset after v0.8, and this document is the
groundwork for keeping that ruleset's verdicts apart from CERT's.

## 1. What each one is

**CERT C is a coding standard.** It says what code must or should not do.
Guidelines numbered 30 and above are rules, and 00 to 29 are recommendations.
Each guideline gives noncompliant and compliant code. A finding is a claim that
a line violates a guideline as written, under the reading our presets declare
(see [`rule-presets.rst`](../rule-presets.rst)).

**CWE is a taxonomy of weaknesses.** It names kinds of flaw, not rules for code.
Its entries sit at levels of abstraction, and each page says whether the entry
may be used to map real vulnerabilities. CWE-190, for example, is a Base entry,
with mapping usage "ALLOWED" because "the Base level of abstraction ... is a
preferred level of abstraction for mapping to the root causes of
vulnerabilities". A CWE label on a test case is a claim that the case exhibits
that weakness.

**MITRE's view of CERT C.** CWE-1154, "Weaknesses Addressed by the SEI CERT C
Coding Standard", collects the entries that "are fully or partially eliminated
by following the guidance" of the standard. "Fully or partially" is the point
of this document. The view's membership changes between CWE releases, so cite
the version.

**CERT's own relation vocabulary.** CERT's front matter ("How this coding
standard is organized", sections "Related Guidelines" and "CERT-CWE Mapping
Notes") treats each guideline and each weakness as a set of program conditions.
"If a condition of a program violates a CERT rule 'R' and also exhibits a CWE
weakness 'W', that condition is in the overlap between the rule and weakness."
Its relation labels are mostly MITRE's mapping-fit labels, with three named
differently:

| CERT term | MITRE term |
|---|---|
| Rule subset of CWE | CWE_More_Abstract |
| CWE subset of rule | CWE_More_Specific |
| Partial overlap | Imprecise |

The guideline pages then write the relation as set equations: `Union`,
`Intersection(A, B) = Ø` (disjoint), `Independent(...)` (pairwise disjoint), and
`A - B`. This document uses the same vocabulary: CERT writes its notes in it,
and its labels correspond to MITRE's.

## 2. aurora-lint's three mapping sources

| Source | Where | What it claims |
|---|---|---|
| `[references].cwe` | each rule TOML | CWEs whose Juliet cases exercise what the rule checks. Verified per ADR-0013. Drives Juliet CWE-matched scoring through `data/rule_cwe_map.json`. |
| `[references].related_cwe` | each rule TOML | CWEs that the rule's CERT page or cwe.mitre.org's CERT C taxonomy relates to the rule, minus verified ones. Unverified, informational, not scored. |
| CERT's mapping notes | the CERT guideline page | CERT's set relation between the guideline and the CWE. |

**They can disagree, and do.** The verified list follows **Juliet's directory
labels**. CERT's notes follow the **mechanism** each guideline names. At least
two verified pairs contradict CERT's own note at this document's date:

- **ARR30-C and CWE-122.** CERT: `Intersection( ARR30-C, CWE-122) = Ø`,
  because "CWE-122 specifically addresses buffer overflows on the heap
  operations, which occur in the context of string-copying. ARR30
  specifically addresses improper creation or references of array indices.
  Which might happen as part of a heap buffer overflow, but is on a lower
  programming level." The pair is in the verified list because, under
  ADR-0013's test, Juliet's `CWE122_Heap_Based_Buffer_Overflow` cases exercise
  ARR30-C's check. CERT's own page also points its past-the-end heap example
  at CWE-122 (Noncompliant Code Example, "Using Past-the-End Index"), so the
  page's note and its example disagree.
- **EXP33-C and CWE-665.** CERT: `Intersection( CWE-665, EXP33-C) = Ø`:
  "CWE-665 is about correctly initializing items (usually objects), not
  reading them later. EXP33-C is about reading memory later (that has not been
  initialized)."

Neither side is simply wrong. A test-suite label names the weakness a case was
written to show, and CERT's note names the coding mechanism. **Record which
source a mapping came from** wherever a mapping is used for scoring.

## 3. Where they disagree: the watch list

Each item says which way the disagreement runs, with a CERT or MITRE source,
and what it does to a score.

### 3.1 The rule prohibits more than the weakness (rule ⊃ CWE)

**ENV33-C and CWE-78.** CERT: `ENV33-C = Union( CWE-78, list), where list =
Invoking system() with completely trusted arguments`. A `system()` call whose
argument is validated, or is a constant, violates ENV33-C and exhibits no
CWE-78. A benchmark that labels that case safe for command injection is right
under CWE, and ENV33-C flagging it is right under CERT.

**Effect:** on a CWE-scored benchmark this counts as a CERT false positive
that is not one. **Exclude such cases from CERT scoring for that rule.** Do not
"fix" the rule to match.

**Where our reading and CERT's note run opposite ways.** Where CERT names a
function outright, our reading can take this shape while CERT's note states
the reverse. For CWE-676 (Use of Potentially Dangerous Function), the ENV33-C
page notes that the CWE "does not indicate what functions are 'potentially
dangerous'", and "We will assume that CERT rules mapped to CWE-676 specify
dangerous functions." So CERT writes `CWE-676 = Union( ENV33-C, list)`, and on
the MSC30-C page `CWE-676 = Union( MSC30-C, list)`: rule ⊂ CWE, labelled "Rule
subset of CWE". For MSC30-C it also writes `CWE-338 = Union( MSC30-C, list)`
(§3.4). Our reading differs where the CWE needs a security context and the
rule does not: a `rand()` call that shuffles a list with no security purpose
violates MSC30-C and shows no CWE-338. Record such a pair as our ruling
against CERT's note (§4, step 1), naming both. MSC24-C (deprecated or
obsolescent functions), a recommendation whose page lists CWE-676 with no
mapping note, raises the same question with no CERT note to weigh.

### 3.2 The weakness spans several rules (CWE ⊃ rule)

**CWE-330 and MSC30-C, MSC32-C, CON33-C.** CERT: `CWE-330 = Union( MSC30-C,
MSC32-C, CON33-C, list) where list = other improper use or creation of random
values`, and the three rules are pairwise disjoint. Likewise ARR30-C's page
writes `CWE-119 = Union( ARR30-C, ARR38-C)`, while STR31-C's and STR32-C's
pages write `CWE-119 = Union( STR31-C, list)` and
`CWE-119 = Union( STR32-C, list)`. The per-page equations are not mutually
consistent, so take the union across every page that notes the CWE, not one
page's equation.

**Effect:** a CWE-labelled vulnerable case may sit in the CWE but outside
every CERT guideline (the `list` part). That case is **out of CERT scope, not
a CERT false negative**. Only a case in the union of the named rules counts
for CERT recall, and then for the rule whose condition it shows.

### 3.3 Partial overlap (rule ∩ CWE ≠ Ø, neither contains the other)

**ENV33-C and CWE-88** (argument injection). CERT: `Intersection( CWE-88,
ENV33-C) = Allowing an argument to be injected during a call to system()`.
CWE-88 also covers other command interpreters, and ENV33-C also covers
`system()` calls with no injection. Only cases inside the intersection count
for either reading.

**Effect:** the most error-prone class to score. It needs the case-by-case
condition, not the pair.

### 3.4 The label and the mapping sit at different levels of the hierarchy

**MSC30-C and CWE-330 / CWE-338.** aurora-lint's verified list for MSC30-C is
CWE-338 (Juliet's "Weak PRNG"); CERT's page relates MSC30-C to both 338 and its
parent 330, and its note writes `CWE-338 = Union( MSC30-C, list)`. A benchmark
that labels weak-randomness cases CWE-330 and matches CWE ids exactly gives no
credit to an MSC30-C finding mapped to 338.

**Effect:** a scorer must declare a **CWE view and version** (for example
CWE-1000, Research Concepts, at 4.20) and say whether a finding's CWE matches a
label's ancestors, descendants, or only itself. The same choice decides
whether a finding mapped to CWE-119 counts on a case labelled CWE-121.

### 3.5 Overflow and wraparound

**CWE-190 is "Integer Overflow or Wraparound"**, and its page warns: "Be
careful of terminology problems with 'overflow,' 'underflow,' and
'wraparound'". CERT splits the ground: INT30-C ("Ensure that unsigned integer
operations do not wrap"), which CWE-190's taxonomy table marks "CWE More
Abstract", and INT32-C (signed overflow), marked "Imprecise".

**Effect:** unsigned wrap is defined behavior in C. CWE-190 describes a
weakness "when the logic assumes that the resulting value will always be
larger than the original value". INT30-C treats wrap as a violation unless an
exception applies, for example INT30-C-EX1: "Unsigned integers can exhibit
modulo behavior (wrapping) when necessary for the proper execution of the
program". A case labelled CWE-190 can be a CERT
violation under INT30-C or INT32-C, under both, or under neither. Classify by
the operation's signedness and the guideline's exceptions, not by the label.

### 3.6 Recommendations against weakness labels

CERT recommendations (00 to 29) are advice. Several carry verified CWEs:
EXP09-C (hard-coded sizes instead of `sizeof`) listed CWE-121 and CWE-122,
Juliet's directory labels, while CERT's page lists CWE-805. It now lists the
verified CWE-131, whose Juliet cases (the `CWE131` variants) sit inside those
two directories, and keeps CWE-805 as related. A recommendation finding on a
CWE-labelled file is evidence about style, not about the weakness.

**Effect:** on a per-file, per-CWE scorer, one EXP09-C finding anywhere in a
heap-buffer case scores as a heap-overflow detection, and on a safe case as a
false positive. **Score rules and recommendations separately**, and do not let
a recommendation decide a case's CERT verdict for the weakness.

### 3.7 Taint and attacker control

CWE's injection entries (CWE-78, 89, 90, 643, 918) need untrusted input
reaching a sink. Some CERT guidelines carry that condition (STR02-C,
"Sanitize data passed to complex subsystems"), and some do not (ENV33-C
forbids the call whatever its argument).

**Effect:** check whether the guideline's text requires a tainted source
before treating a CWE injection label as a CERT verdict.

### 3.8 The environment the reading assumes

CERT readings depend on the declared environment: hosted or freestanding, the
data model, the libc (our presets). A benchmark's CWE label assumes one
concrete platform, usually a hosted LP64 build with one compiler.

**Effect:** judge CERT/CWE agreement under a declared preset and data model,
and record both with the verdict.

### 3.9 Unit of verdict

| Oracle | Unit |
|---|---|
| aurora-lint's oracle | (project, commit, file, line, rule) |
| Juliet | the test-case function: `bad`/`good` blocks under `OMITBAD`/`OMITGOOD` |
| A per-file CWE answer key (for example BenchProctor's) | (file, CWE) |

**Effect:** a per-file key cannot say whether a finding points at the flawed
line. Agreement at file level is weaker evidence than at line level, and a
line-level verdict needs our own reading of the case.

### 3.10 Coverage gaps both ways

- **CWE without CERT.** Weaknesses no CERT C guideline addresses (where a
  CERT page or a `related_cwe` list names one, it is boilerplate; see
  `cwe-suite-exploration.md` §4): web, authorization and design weaknesses
  (see `cwe-suite-exploration.md` §3), and, among a C benchmark's classes,
  XPath injection (CWE-643), XXE (611), SSRF (918), weak hash (328) and SQL
  injection (89). CWE-89 appears only in a boilerplate block on three
  guideline pages (ERR07-C, MEM10-C and MSC24-C), and so in their
  `related_cwe`. These cases are outside CERT scoring entirely.
- **CERT without CWE.** Most recommendations name no CWE
  (`cwe-suite-exploration.md` §5), and many rules name none in a table or a
  note. "No row" means no evidence either way, not "no CWE
  applies".

### 3.11 The agreement zone

Where the rule's condition and the weakness are the same event, the readings
agree on every case. CERT's tables mark these pairs "Exact" (labels dated 2017,
against CWE 2.11): MEM30-C with CWE-416, MEM31-C with CWE-401, EXP33-C with
CWE-457 and CWE-456, and EXP34-C with CWE-476. MEM30-C also contains CWE-415
(`MEM30-C = Union( CWE-415, list)`), so the readings agree on every CWE-415
vulnerable case; a case labelled safe for CWE-415 may still violate MEM30-C.
These are also the classes a sanitizer or valgrind can confirm, which gives
their labels a dynamic provenance no reading has.

ADR-0020 Decision 3 lets one adjudication (recorded as an entry per ruleset),
a dynamic confirmation or a corroboration cross only on an equal link. A
containment such as MEM30-C ⊃ CWE-415 makes a CWE-415 vulnerable case strong
evidence for MEM30-C, and the case is still adjudicated for MEM30-C.

## 4. Using a CWE-labelled benchmark for CERT

The maintainer's ruling (2026-11-30): **adjudicate only where CERT and CWE
agree on what should be flagged.** Operationally:

1. **Classify each (guideline, CWE) pair** with CERT's relation where the page
   gives one, or with a written ruling where it does not: equal,
   CWE ⊃ guideline, guideline ⊃ CWE, partial overlap, or disjoint. Record the
   source.
2. **A case enters CERT scoring for a guideline only if its condition is in
   the intersection,** on both sides of the label:
   - a vulnerable case inside rule ∩ CWE: the guideline is expected to fire;
   - a safe case: the guideline is expected to stay silent only if the safe
     case's condition is outside the guideline too. A guarded `system()` call
     is outside CWE-78 and inside ENV33-C, so it is excluded for ENV33-C.
3. **Vulnerable cases in the intersection with no finding are CERT false
   negatives.** This is recall evidence the flagged-lines oracle cannot give.
4. **Never copy a CWE label as a CERT verdict.** The label is a challenger
   when our reading disagrees with it, never a vote.
5. **Provenance:** a dynamic confirmation (sanitizer, valgrind) counts only
   where the dynamic event is the guideline's condition (§3.11).
6. **Report CERT figures from CERT-scored cases only,** separately from any
   CWE-scored figure (as `cwe-suite-exploration.md` §5.6 already requires for
   suites).

## 5. What a CWE ruleset's oracle needs (after v0.8)

The ruling's second half: a CWE ruleset gets its own oracle. The CERT
oracle's verdicts do not transfer, for the reasons in §3. It needs at least:

- **Verdicts against the CWE entry's definition,** under a declared view and
  CWE version, so the hierarchy question in §3.4 is settled once in the
  oracle, not differently in each scorer.
- **A CWE-to-CERT link table** in CERT's vocabulary (§1), with each link's
  source (CERT note, MITRE taxonomy row, or our ruling). Where a link is
  equal, one adjudication can be recorded as an entry in each. Everywhere
  else, adjudicate per reading (ADR-0020 Decision 3).
- **Line-level truth,** since most CWE answer keys are per file or per test
  function (§3.9).
- **Provenance tiers:** dynamically confirmed, read under a written ruling,
  LLM-labelled. These are the same tiers the CERT oracle records, plus the
  dynamic one.
- **The admission bar** of `cwe-suite-exploration.md` §5 for each CWE rule.
  Its first criterion, "no CERT rule or recommendation covers it", becomes the
  link table's "disjoint" or "CWE outside every guideline" rows.

## 6. Open questions

- Which CWE view should be canonical: CWE-1000 (Research Concepts), or CWE-699
  (Software Development)? It decides ancestor matching (§3.4). Settled:
  CWE-1000 at CWE 5.0 (ADR-0020 Decision 4, the maintainer, 2026-12-01).
  Quotations in this document are from CWE 4.20; re-check them in 5.0 before
  citing them.
- Should `[references].cwe` record, per CWE, whether CERT's note agrees,
  disagrees (the two pairs in §2), or is silent?
- For partial-overlap pairs (§3.3), is a per-case condition list maintainable
  as data, or does it stay a reading done at adjudication time?
