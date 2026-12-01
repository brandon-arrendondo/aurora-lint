# 0014. The oracle is a CERT C oracle, independent of the tool; TP, FP, FN and TN come from pairing it with a run

## Status

Accepted (Brandon, 2026-09-25). Decision 10 accepted (the maintainer,
2026-12-01). Decisions 5-9 proposed 2026-12-01, pending the maintainer's
review of their wording; the removed-id and dynamic-basis points in them
were ruled the same day, as were the CERT C++-id entries (Decision 5) and
what a dynamic basis does not say (Decision 6).

## Context

The adjudication dataset stores verdicts as TP and FP, and the project has
talked about "TP labels" and "FP labels" for as long as it has had an
oracle. That vocabulary quietly ties each label to a finding aurora-lint
once produced. It has caused confusion as the tool improves:

- A finding the tool no longer reports still carries its old "FP" label.
  Is that label stale, wrong, or meaningless?
- A fix that removes a finding sitting on a line labeled "TP" looks like the
  label was wrong, when the tool was.
- Precision and recall get read as properties of the labels, when they are
  properties of one run measured against them.

## Decision

1. **The oracle is a CERT C oracle: a statement about the code,
   independent of any tool.**
   For a pinned commit, each entry keyed `(project, commit, file, line,
   rule)` (Decision 5 adds the ruleset) records whether the code at that
   place violates that CERT C rule as written, or doesn't. If aurora-lint
   didn't exist, the oracle could still exist. In principle one could take
   every line of a codebase and, for every rule, decide whether a static
   analyzer reporting that rule there would be right or wrong.
2. **TP, FP, FN and TN are defined only for a pairing of a run with the
   oracle,** and always for the rule the run reports:
   - **TP**: the run reports a violation of rule R, and the oracle says the
     code violates R there.
   - **FP**: the run reports a violation of rule R, and the oracle says it
     doesn't.
   - **FN**: the oracle says the code violates R there, and the run doesn't
     report it.
   - **TN**: the oracle says the code doesn't violate R there, and the run
     doesn't report it.
   Precision and recall are properties of the pairing, never of the oracle
   alone.
3. **The stored TP/FP vocabulary is kept for continuity** in Postgres and
   the public dataset. It means violation / not a violation. Renaming it
   would fork every historical row.
4. **Consequences of the pairing, stated so nobody reads them as label
   errors:**
   - A line the oracle marks "not a violation" that an older run reported
     (an FP then) and the current run doesn't report is now a **TN**. The
     tool improved.
   - A line the oracle marks "a violation" that an older run reported (a TP
     then) and the current run doesn't is now an **FN**. The tool lost a
     capability, or only appeared to have it (ADR-0005, right for the wrong
     reason).
   - Oracle entries on lines no run reports are not stale. They are the
     regression safety net. A **not-a-violation** entry there affects no
     figure until a run reports the line again, so it is re-examined then,
     not to keep up with new rulings. A **violation** entry there is an FN:
     it sits in the recall denominator of every run, so it is re-examined
     when a ruling changes its basis, like any emitted one.
   - An oracle verdict is revised only for the code's sake (a ruling that
     changes what counts as a violation, or a better reading of the code),
     never because a run changed.

Decisions 5-10 (proposed 2026-12-01) say what an entry records besides its
verdict. They are needed once candidates come from somewhere other than an
aurora-lint run: another analyzer, a local model used as a filter, or a
benchmark's answer key.

- **Tools rarely flag the same code.** In NIST's SATE IV, over two thirds of
  the weaknesses were reported by one tool only. The authors put this down
  to the tools looking for different weakness types, not to error (Okun et
  al., NIST SP 500-297, 2013, pp. 36-37).
- **Labels taken from tool output can be badly wrong.** Croft et al. (ICSE
  2023) found that over two thirds of D2A's labels were inaccurate.

So another tool's agreement is a fact worth recording about an entry, and
nothing more. SATE IV graded its associations between tools (p. 21) and
stored them apart from its correctness verdicts (p. 23). Decision 7 does
both.

5. **The ruleset is added to an entry's key** (proposed 2026-12-01).
   - The key gains a ruleset field next to the rule. The rest of the key
     stays as the dataset defines it, `rule_text_version` included.
   - Entries under a CERT C id are CERT C entries, so their verdicts keep
     their meaning.
   - Entries for different rulesets on one line are separate entries. They
     may disagree, and both can be right: ENV33-C on a guarded `system()`
     call is a violation, and the same line is not a CWE-78 weakness
     (`docs/design/cert-cwe-readings.md` §3).
   - A verdict never crosses from one ruleset to another, with one exception:
     on an equal link, one adjudication may be recorded as two entries, one
     per ruleset, each a verdict under its own reading (ADR-0020 Decision 3).
     Evidence may cross on any link, under ADR-0020.
   - **Entries under the ids moved to the CWE ruleset in v0.7.0 become CWE
     entries** (the maintainer, 2026-12-01;
     `rules_templates/removed-rules.toml`).
     - MSC42-C entries become CWE-327 entries, and POS55-C entries become
       CWE-666 entries.
     - WIN05-C was split into two checks. Each WIN05-C entry goes to the CWE
       of the check it belongs to: the unquoted `CreateProcess` path to
       CWE-428, the registry write to CWE-272.
     - As ADR-0013 Decision 9 says for a re-keyed detector, the rows "move
       with it and are re-derived". A verdict is re-derived under the CWE
       reading wherever the check narrowed (the registry check now reports
       only a write under `HKEY_LOCAL_MACHINE` or `HKEY_CLASSES_ROOT`).
   - **Entries under the CERT C++ ids removed in v0.7.0 are re-keyed to the
     CERT C guideline that covers them** (the maintainer, 2026-12-01;
     disposition `not-cert-c` in `rules_templates/removed-rules.toml`). They
     stay CERT C entries, re-derived as ADR-0013 Decision 9 says:
     - FIO50-C entries become FIO39-C entries, and FIO51-C entries become
       FIO42-C entries.
     - Each CON50-C entry goes to the guideline of its construct: a mutex
       destroyed while locked to CON31-C, an automatic mutex shared with a
       thread to CON34-C.
6. **Every entry records where its candidate came from and how its verdict
   was reached** (proposed 2026-12-01).
   - **Candidate source.** This is a new field. It is distinct from the
     dataset's `source` column, which is the batch id. It names one of:
     - an aurora-lint run (commit and preset);
     - another tool's run (the tool, its version as ADR-0018's image pins
       it, and the tool's native check id);
     - a filter model (model, version, prompt revision);
     - a benchmark answer key (benchmark, release);
     - a known miss;
     - the tool-independent random sample of Decision 10 (its seed and draw).
   - **Basis of the verdict.** One of:
     - dynamically confirmed, which counts only where the dynamic event is the
       rule's condition (`cert-cwe-readings.md` §3.11);
     - read under a written ruling;
     - labelled by an LLM (model and version).
   - **Publication of a dynamic basis** (the maintainer, 2026-12-01). The
     basis is a field of the label, and labels are published under ADR-0007,
     including labels on items not yet fixed upstream. So "dynamically
     confirmed" is published like any other label field.
     - What stays out of the public record until the fix lands is the
       vulnerability write-up, ADR-0007's extended layer: the reproducer and
       trigger input, the sanitizer or valgrind output, patches and drafts.
     - The basis names the kind of evidence, never the evidence itself.
     - This is a clarification of ADR-0007, recorded there by a pointer: a
       basis that names the kind of evidence does not "point at an
       unpublished reproducer" (ADR-0007, 2026-09-20 clarification).
       ADR-0007's 2026-09-25 exception still applies: a label on a
       CVE-worthy finding is withheld whole, its basis included, until the
       fix has landed.
     - **What the basis does not say** (the maintainer, 2026-12-01). On a
       row not yet fixed upstream, "dynamically confirmed" tells a reader
       that a reproducer was run. It says nothing about severity,
       reachability from untrusted input, or whether an issue will be filed.
       This project has seen TPs reverse to FPs on closer inspection, and
       findings first read as critical were downgraded once the code paths
       were found not to be actionable (ADR-0007, 2026-09-20
       clarification). A dynamic basis is evidence for the rule's condition
       at that line, and the verdict stays open to revision under Decision 4.
   - The candidate source never affects the verdict. It is recorded so that
     any figure can be split by it.
   - **Filling the fields for existing entries.** Where the fields can be
     derived from what the dataset already records, they are derived. For
     example, "labelled by an LLM" follows from the `adjudicator` column, and
     the dataset also keeps `provenance`, `confidence`, and the rule-text
     and rulings commits. Where a field cannot be derived, it reads
     "unrecorded". It is never filled in by guess.
7. **Another tool's agreement is corroboration: recorded, never a vote**
   (proposed 2026-12-01).
   - **The row.** For each independent tool that reports at the entry, record:
     - the tool, its version and its native check id;
     - the mapping file, and its hash, that turned the check into this rule;
     - the link type between the mapped class and the rule, in ADR-0020
       Decision 3's five types: equal, CWE ⊃ guideline, guideline ⊃ CWE,
       partial overlap, or disjoint;
     - the degree of match at the site: the same construct, or only related
       (the same sink or source, reached by another path or reported on
       another line). These are SATE IV's graded associations (p. 21).
     Most tools map their checks to CWE, not to CERT C. So "the tool agrees"
     is our reading of the tool's check, and the mapping hash makes that
     reading auditable.
   - **What counts as agreement.** A row counts as agreement only when its
     link is equal and it matches the same construct. Every other row is
     evidence: under another reading, or at a related site.
   - **Verdicts.** Corroboration never changes a verdict by itself. Decision 4
     already says a verdict is revised only for the code's sake.
   - **The first verdict is blind.** Before it is recorded, the adjudicator
     sees none of these:
     - the candidate source's own verdict or confidence;
     - any corroboration row;
     - a tool maker's review of its tool's findings;
     - the rule's own track record: its historical precision, or how often
       similar findings were labelled not a violation.
     A verdict is never reached from the rule's prior.
     This is stricter than SATE IV, whose analysts "communicated with each
     other" (p. 16) and used the teams' reviews of their own tools' warnings
     (pp. 7, 16).
   - **Independence.**
     - aurora-lint never corroborates its own findings, under any preset.
     - An LLM's agreement with an LLM-labelled verdict is recorded but does
       not count as independent, since their errors may be correlated.
   - **Disagreement.** Low overlap between tools is the normal case, not
     evidence of a wrong verdict. Re-examine:
     - every contradiction from a tool that is sound for that rule at that
       place;
     - a random sample of the other disagreements.
   - **When a tool counts as sound.** A tool counts as sound for a rule at a
     place only under a soundness claim that is recorded for that tool,
     rule and kind of place, with the claim's source (the tool's own
     documentation or a cited evaluation). The maintainer accepts each claim
     before it is used. A tool with no accepted claim is never treated as
     sound.
   - **A re-examined verdict is a challenged verdict.** Re-examination shows
     the adjudicator the contradiction, so its result is no longer blind.
     - It is recorded as challenged, naming the challenger: the tool and row
       that prompted it.
     - The first, blind verdict is kept beside it and never overwritten.
     - Decision 4 still holds: the verdict changes only for the code's sake.
       The record shows what prompted the second look.
     - Keeping the two apart is what lets Decision 9's comparison, and
       Decision 10's sample, rest on blind verdicts only.
8. **A tool's recall is reported twice** (proposed 2026-12-01):
   - over every violation entry;
   - over the violation entries that the tool's own runs did not select.
   An entry a tool's run selected counts in that tool's favour, so the first
   figure flatters the tools that contributed candidates. This applies to
   aurora-lint as well, whose runs selected most of today's entries.
9. **No corroboration figure appears in a headline** (proposed 2026-12-01)
   until an experiment has measured whether challenged labels beat blind
   ones against a blinded human consensus.
   - Until then a corroboration figure is descriptive: the share of entries
     that an independent tool agrees with under Decision 7's rule. It is
     never presented as accuracy.
   - Any such figure is pinned by each corroborating tool's version and
     mapping hash, on top of ADR-0018's five pins.
10. **A small tool-independent random sample is the base for every
    completeness or recall caveat** (accepted, the maintainer, 2026-12-01).
    - **The draw.** Functions are drawn at random from a pinned corpus, with
      the seed and the draw recorded.
    - **The adjudication.** Every applicable rule is adjudicated on each drawn
      function, blind as Decision 7 defines it (the rule's track record
      included), with no tool in the loop. The list of rules
      considered is recorded with the draw.
    - **The record.** A violation found in the sample is an ordinary entry,
      keyed by its line, with the sample as its candidate source. A rule
      found not violated anywhere in a function has no line to key on, so
      the sample keeps its own record. For each (function, rule) pair it
      holds:
      - the draw;
      - the function's location at the pinned commit;
      - the rule and its rule-text version;
      - whether that pair's adjudication was completed, and with what
        result.
      That record is the denominator for any recall or completeness figure
      drawn from the sample.
    - **Why it matters.** It is the only population whose selection no tool
      drove. So it is the only place where any tool's recall, aurora-lint's
      included, is measured without the selection bias that Decision 8 can
      only reduce.
    - **How it is reported.** It is small, so its figures carry intervals,
      and they are reported per rule wherever the counts allow. A figure
      about the oracle's completeness, or about recall beyond the known
      violations, cites this sample, or says that none was drawn.
    - **It does not wait on Decisions 6 and 7.** It needs only a field
      naming the sample as an entry's candidate source and a first verdict
      reached blind. It stands whatever the final wording of those two
      Decisions.

## Consequences

- "The label flipped" and "the finding went away" are different events,
  and a changelog of the oracle (label churn) is separate from a
  comparison of runs.
- **The oracle is incomplete by necessity.** A full CERT C oracle for a
  corpus means deciding every rule on every line, which is years of effort
  per codebase; building a suite like Juliet plausibly took years too. So
  the oracle covers the lines runs have reported plus the known misses,
  and, under Decision 10, the functions of the tool-independent sample.
  Lines no run has ever reported are mostly unadjudicated, so recall is
  measured against the violations the oracle knows about. That limit
  belongs in every recall figure's caveats (Brandon, 2026-09-25).
- ADR-0007's clarification of what a label is follows this definition.
- A second tool's run can be scored against the same oracle, which is what
  makes cross-tool comparison on our corpora meaningful.
- Relaxations live in the tool, never in the oracle: a tag only follows an
  option the tool already has (ADR-0015 Decision 5, amended 2026-10-02).
- **Candidates from a filter (Decision 6).** An oracle grown through a
  filter model leans toward what that model recognises. The filter's misses
  are measured only on a random sample that the adjudicator reads
  unfiltered, from the same population the filter is used on. A figure that
  rests on filtered entries quotes that audit. Decision 10's sample is the
  same audit with no filter at all.
- **Storage.** How Decisions 5-7 and 10 are stored is the dataset's business
  (ADR-0004). This ADR fixes what is recorded, not the schema.
- **The CWE oracle.** Decision 5 is what lets the CWE oracle planned for after
  v0.8.0 extend this model instead of forking it (ADR-0020).
- **ADR-0007's clarification** quotes the five-field key. Read that key
  with the ruleset added by Decision 5.
