# Architectural Decision Records

Settled policy questions about aurora-lint's fundamental behavior — the ones
that keep coming back up as "should we change this?" across independent
sessions and nodes. An ADR exists to stop that re-litigation: read the
relevant one before proposing to change a rule's core behavior, disable a
rule, or reinterpret what a benchmark result means.

Not in the Sphinx toctree, same as `docs/design/` — read directly.

## When to write one

When a question gets settled that isn't obvious from the code, isn't already
written in `docs/`, and is likely to be asked again by a different session
that lacks this conversation's context. Task-DB notes and commit messages are
for a specific piece of work; an ADR is for a standing policy that should
outlive any one task.

## Format

`NNNN-short-slug.md`, sequential, never renumbered or deleted. Each file:

- **Status** — where the decision stands, and whether it is implemented.
  See [Status](#status) below.
- **Context** — what prompted the question, in enough detail that the
  decision doesn't look arbitrary.
- **Decision** — the rule, stated so it can be applied without re-deriving
  the reasoning.
- **Consequences** — what this does and doesn't justify, concretely enough
  to catch someone about to misapply it.

## Status

A status has two parts: where the decision stands, and how far it is
implemented. For example: "Accepted (the maintainer, date); not yet
implemented."

### Where the decision stands

- **Proposed**: written down, but not decided. Nothing may cite it as
  settled policy. A proposal lists its open items.
- **Accepted**: the maintainer has decided it, and the status names who
  decided and when (the earliest ADRs say only "Accepted"). Amendments
  have said **ruled** or **settled** for the same thing. A status of
  **direction** is an accepted aim whose details are settled point by
  point; only the settled points bind. "The direction is the
  maintainer's" inside a Proposed status is different: it says who set
  the aim, and the text is still a proposal.
- **Rejected**: decided against. The text stays, and the status gives the
  reason, so the question is not raised again without new information.
- **Superseded**: replaced by a later ADR or amendment. The text stays as the
  record, with a note pointing to what replaced it.

An ADR or amendment may have parts that stand differently, most often a
proposed rationale with ruled points inside it. The status then names each
part, for example "the rationale is proposed; the four rulings are accepted
(the maintainer, 2026-10-31) and not yet implemented". The ruled parts bind;
the proposed parts may not be cited as settled.

An ADR is never deleted or renumbered, and its accepted text is not rewritten
to say something new. A change is made with an amendment.

### Moving from Proposed

A proposal is accepted when all of these hold:

1. **The maintainer rules on it.** Only the maintainer's ruling accepts a
   proposal; meeting the other conditions does not.
2. **Its sources are checked.** Every page number and quotation it cites
   has been checked against the source itself. When a point is cited from a
   secondary source, the text says so.
3. **It is consistent with every accepted ADR**, or it names the decision it
   amends or supersedes.
4. **Its known weak points are answered in the text.** An objection the
   proposal knows of is either answered or listed as an open item, and a
   claim the evidence does not support is narrowed.
5. **If it changes how rules are read or judged (not only how a reading is
   described), it has decided real cases.** The first rulings made under it
   follow from it as written, with no exception made for them, and the
   status names those rulings.

A proposal is rejected, or sent back for revision, when any of these holds:

- a source does not support the point it is cited for;
- a real case needs a reading the proposal argues against (revise the
  proposal; do not make a quiet exception);
- it conflicts with an accepted ADR without saying it supersedes it.

### Implementation

An accepted decision binds new work at once, but it changes what the tool
reports only when it is implemented. Until then the status says "not yet
implemented".

- A decision about rules may be implemented one rule at a time. The status
  says how far it has reached.
- A change in what existing output or options mean goes in the changelog
  under "Changed" (ADR-0009).
- A new ruling on how a rule is read adds new oracle labels for that
  rule only, and the earlier labels stay as history (ADR-0018's
  rule-text amendment).

### Amendments

An amendment is added at the end of the ADR it changes, under
`## Amendment (YYYY-MM-DD): subject`. It has its own status and goes through
the same steps as an ADR. When an amendment restates an earlier decision,
mark the earlier decision where it stands, with a short note that names the
amendment. Do not rewrite the earlier decision. A reader who stops at the
earlier text then still learns that it has changed.

## Index

- [0001 — Rules report violations as written; suppression/config is where
  codebase-specific judgment belongs](0001-report-as-written-suppression-is-configuration.md)
- [0002 — A 0% real-world true-positive rate doesn't mean a rule is broken or
  unneeded](0002-zero-real-world-tp-does-not-imply-rule-unneeded.md)
- [0003 — New reusable capability defaults to the utility layer; promote to
  `lang_parsing_substrate` only when genuinely cross-language](0003-utility-layer-vs-substrate.md)
- [0004 — Postgres is the single source of truth for published data; local
  storage is working data only](0004-postgres-is-the-single-source-of-truth.md)
- [0005 — Distinguish misfires from judgment false positives; only the
  former is always a rule bug](0005-misfires-vs-judgment-false-positives.md)
- [0006 — Resolve an identifier to its declaration; a name is not a
  variable, and a struct tag is not a
  type](0006-resolve-identifiers-to-declarations.md)
- [0007 — A disclosure becomes part of the published record only once it has
  landed upstream](0007-responsible-disclosure-gates-publication.md)
- [0008 — ERROR ancestry is not a suppression signal; fix the preprocessor
  misread instead](0008-error-ancestry-is-not-a-suppression-signal.md)
- [0009 — The changelog tells users what changed in aurora-lint; it is not a
  git log or a task list](0009-changelog-is-for-users-not-a-git-log.md)
- [0010 — Every compilable configuration counts; a preprocessor arm is live
  unless the file itself proves it dead](0010-every-compilable-configuration-counts.md)
- [0011 — What counts as proof: language guarantees and code as written, not
  compilers or inference](0011-what-counts-as-proof.md)
- [0012 — Where a finding lives: EXP34-C at the
  dereference, API00-C at the entry point](0012-where-a-finding-lives.md)
- [0013 — Which rules aurora-lint ships: decided by the rule's nature, not by
  benchmark counts](0013-which-rules-aurora-lint-ships.md)
- [0014 — The oracle is a CERT C oracle, independent of the tool; TP, FP, FN and TN come from
  pairing it with a run](0014-the-oracle-is-independent-of-the-tool.md)
- [0015 — Policy and environment are separate settings; `default` and
  `strict` are presets over them, and `pedantic` is a third](0015-default-and-strict-profiles.md)
- [0016 — A published artifact cites its sources, ships as a sanitized
  export, names its accountable reviewer, and discloses AI
  use](0016-published-artifacts.md)
- [0017 — A crash or a runaway costs one rule on one file, is always
  reported, and never passes as clean](0017-graceful-failure.md)
- [0018 — A benchmark run is pinned by five things, and the environment it
  ran in is one of them](0018-a-benchmark-run-is-pinned-by-five-things.md)
- [0019 — Every numeric gate default has a recorded source, calibration, or
  proposed change](0019-gate-defaults-have-a-recorded-basis.md)
- [0020 — A CWE-labelled benchmark is used for CERT C only where both
  readings agree; a CWE ruleset gets its own
  oracle](0020-cert-use-of-cwe-benchmarks-and-a-cwe-oracle.md)
