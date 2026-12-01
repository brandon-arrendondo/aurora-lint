# 0020. A CWE-labelled benchmark is used for CERT C only where both readings agree; a CWE ruleset gets its own oracle

## Status

Proposed (2026-12-01), pending the maintainer's review of its wording. It
records two rulings the maintainer made on 2026-11-30, and the view and
version ruled on 2026-12-01 (Decision 4). Open item, kept as it is for now
and to be revisited: Juliet's CWE-matched scoring, including the pairs CERT
marks disjoint (Consequences).

## Context

Benchmarks label their cases with CWE ids. aurora-lint's shipped ruleset is
CERT C. A CERT C guideline and a CWE entry are two readings of the same code.
They agree on some cases and disagree on others
(`docs/design/cert-cwe-readings.md` §3):

- A guarded `system()` call violates ENV33-C, but it is not a CWE-78
  weakness.
- CERT's own notes give `Intersection = Ø` for two pairs that our rule TOMLs
  list as verified for Juliet scoring: ARR30-C/CWE-122 and EXP33-C/CWE-665.

Scoring a CERT finding against a CWE label without saying which reading
applies counts the disagreement as a tool error.

The maintainer's rulings (2026-11-30):

- "for now we would only wish to adjudicate where there is CERT+CWE agreement
  in what we should flag, for purposes of using the benchmark for CERT."
- "the CWE ruleset (post v8) would need its own oracle." "Post v8" means
  after v0.8.0.

ADR-0014's amendment (Decision 5) adds the ruleset to an oracle entry's key.
This ADR says how the two rulesets meet.

## Decision

1. **CERT C scoring of a CWE-labelled benchmark covers only the
   intersection.** The intersection is the set of case conditions that lie
   inside both the guideline and the CWE. The procedure is
   `cert-cwe-readings.md` §4. In brief:
   - Classify each (guideline, CWE) pair, with its source.
   - A case enters CERT scoring for a guideline only if its condition lies
     in the intersection, on both sides of the label.
   - A vulnerable case in the intersection with no finding is a CERT false
     negative.
   - A CWE label is never copied as a CERT verdict. When our reading
     disagrees with the label, the label is a challenger, not a vote.
   - CERT figures from such a benchmark are reported apart from any
     CWE-scored figure.
2. **A CWE ruleset gets its own oracle.**
   - Its entries carry the CWE ruleset in ADR-0014's key.
   - A CERT verdict never becomes a CWE verdict, and a CWE verdict never
     becomes a CERT verdict, except as one adjudication recorded for both
     on an equal link (Decision 3).
3. **Links between the rulesets are typed and sourced.**
   - Each link between a CERT C guideline and a CWE entry is one of five
     types:
     - equal (the same event);
     - CWE ⊃ guideline;
     - guideline ⊃ CWE;
     - partial overlap;
     - disjoint.
     ADR-0014 Decision 7 uses the same five.
   - Each link names its source: a CERT note, a MITRE taxonomy row, or our
     written ruling.
   - Only an equal link lets these cross between the oracles:
     - one adjudication, recorded as two entries, one per ruleset, each a
       verdict under its own reading;
     - a dynamic confirmation (sanitizer, valgrind), as a basis published
       under ADR-0014 Decision 6;
     - a corroboration that counts as agreement (ADR-0014 Decision 7).
   - On any other link, a case from one side enters the other only as
     evidence, and is adjudicated there under that side's reading. This
     holds even where one side contains the other: MEM30-C contains CWE-415,
     so every CWE-415 vulnerable case violates MEM30-C, yet the case is
     still adjudicated for MEM30-C.
   - For a benchmark case, Decision 1 bounds what this admits. A
     CWE-labelled case whose condition lies outside the intersection is not
     adjudicated for CERT C, even as evidence on a partial-overlap link.
4. **CWE verdicts are read under one declared view and a recorded CWE
   version.**
   - The view is **CWE-1000 (Research Concepts)**, read at **CWE 5.0** (the
     maintainer, 2026-12-01). A later CWE version is adopted by amending this
     Decision.
   - Ancestor and descendant matching follow that view. For example, MSC30-C
     is verified against CWE-338, a child of CWE-330.
   - That matching is decided once in the oracle, not differently in each
     scorer.
5. **Verdicts are line-level.** A per-file or per-function answer key
   supplies candidates and challengers, never line verdicts. Most CWE keys
   are per file or per test function (`cert-cwe-readings.md` §3.9).

## Consequences

- **Before v0.8.0.** Only Decision 1 applies, and the ruleset field in
  ADR-0014's key. Nothing else here asks for work. The link table can start
  from the pairs `cert-cwe-readings.md` already classifies.
- **Corroboration across rulesets.** Most other analyzers map their checks to
  CWE. Under Decision 3, their reports corroborate a CERT entry only through
  an equal link. The watch list in `cert-cwe-readings.md` §3 is where a
  tool contradicting a CERT verdict is expected, not suspicious.
- **Juliet: kept as it is for now, open to revisit** (the maintainer,
  2026-12-01, leaning keep). Juliet's CWE-matched scoring of CERT rules is
  the scoring of a CWE-labelled benchmark for CERT. For the present, the
  CWE-matched Juliet scoring that ADR-0013's verified mappings drive is kept
  as it is, including ARR30-C/CWE-122 and EXP33-C/CWE-665, which CERT marks
  disjoint. This is an explicit choice, not a default. The questions stay
  open, to be revisited:
  - whether Decision 1 applies to Juliet, and if not, how a published Juliet
    CWE-matched figure is labelled so that it is never read as CERT
    precision or recall;
  - whether the two disjoint pairs stay in that scoring;
  - whether ADR-0013 Decision 3 still counts them as verified.
- **The CWE rules aurora-lint already ships.** CWE-272, CWE-327, CWE-428 and
  CWE-666 came into the CWE ruleset in v0.7.0, from ids that are not CERT C.
  Their verdicts belong to this ADR's oracle, not to the CERT C oracle.
  Entries made under the old ids become CWE entries (ADR-0014 Decision 5).
- **Where the CWE ruleset starts.** The CWE ruleset's first candidates are the
  weaknesses no CERT C guideline addresses (`cert-cwe-readings.md` §3.10).
  The admission bar is `docs/design/cwe-suite-exploration.md` §5.
