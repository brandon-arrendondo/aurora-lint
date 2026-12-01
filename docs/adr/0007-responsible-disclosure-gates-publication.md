# 0007. A disclosure becomes part of the published record only once it has landed upstream

## Status

Accepted. A 2026-12-01 clarification below (ruled; wording proposed) bounds
the one label field that names dynamic evidence.

## Context

Part of aurora-lint's real-world evaluation is running it against shipping
open-source codebases (SQLite, hostap, raylib, mosquitto, mbedtls, curl,
etc.) and adjudicating the findings. Some of those findings are real defects,
reported to the upstream maintainers as security or correctness disclosures.
Citing the fixed ones is a genuine, valuable proof point — it's evidence
aurora-lint catches real bugs in real shipping software, not just synthetic
Juliet cases, and it belongs in README as a highlight.

But the same adjudication process produces detail on defects that are
*not yet fixed*: drafts not yet sent, disclosures filed but unacknowledged,
findings deliberately held back pending a maintainer's fix. Publishing
project/file/line/mechanism detail on those is irresponsible disclosure — it
hands anyone reading this repo a roadmap to an unpatched vulnerability in
software other people are running.

This distinction wasn't enforced by anything except habit. `data/precision_audit/`
(adjudication findings against real codebases) and `docs/upstream-disclosures.rst`
(defect-by-defect disclosure detail, mixing already-fixed and still-in-flight
items) were both committed to git, and `docs/upstream-disclosures.rst` was
built and deployed to this project's public GitHub Pages site — live, not
just sitting in history. Both were purged from git history and local-only
storage on 2026-09-16 (see `CLAUDE.md`'s Benchmark Workflow section for
where `data/precision_audit`-equivalent working data lives now). This ADR is
the standing rule so the same thing doesn't happen again the next time
someone adds a disclosure.

## Decision

**A disclosure's detail — project, file, mechanism, timeline, or anything
specific enough to locate the defect — enters this repo's published record
(README, `docs/upstream-disclosures.rst` or equivalent, a commit message, a
gh-pages-deployed doc, the paper) only after the fix has actually landed
upstream** — merged or released in the upstream project, not merely
"reported," "acknowledged," or "fix drafted."

Until it lands:

- Working detail (drafts, adjudication notes, correspondence, timelines)
  stays in storage that never reaches `origin` — local files, a private
  store, whatever this session's working-data convention is (see
  `CLAUDE.md`) — never a git commit in this repo, and never anything that
  gets built into a Sphinx page deployed to gh-pages.
- Filing the disclosure with the maintainer, tracking it as pending, and
  doing the adjudication work that produced it are all fine and expected.
  The gate is specifically on what becomes part of this project's public,
  citable record — not on doing the disclosure work itself.

Once a fix lands, both defect-by-defect detail and aggregate stats
("N disclosed, N fixed, median time-to-fix") are fair game and should be
published — that evidence is one of the project's real highlights, not
something to undersell out of excess caution.

## Consequences

- `data/precision_audit/` and `docs/upstream-disclosures.rst` are gitignored
  as of 2026-09-16; disclosure-adjudication work happens in local,
  non-git-tracked storage until promotion.
- The adjudicated TP/FP/FN labels this work produces have a durable public
  home once ready: `benchmark_adjudication`, a separate PR-gated repo with
  its own reviewer checklist for exactly this ADR's concern (a free-text
  `reason`/`provenance` field naming an unlanded defect). That repo, not
  this one, is where labeled ground_truth becomes a shareable dataset —
  see its README for the review process.
- Before adding disclosure detail to README, `docs/upstream-disclosures.rst`,
  a commit message, or anything that reaches gh-pages: confirm the specific
  fix has landed upstream, not just that a report was sent.
- README's existing aggregate claims about already-fixed disclosures (e.g.
  "N of N confirmed and fixed upstream") are the sanctioned shape and don't
  need to be pulled — they describe landed fixes, which is exactly what this
  ADR clears for publication.
- Doesn't relitigate whether aurora-lint should do upstream disclosure at
  all — it should, and continuing to do so is expected. This governs only
  when the record of it becomes public.
- For everything else a published artifact must meet (citations, a
  sanitized export, the accountable reviewer, AI disclosure), see
  [ADR-0016](0016-published-artifacts.md), which extends this ADR to every
  artifact and leaves its defect-detail rule unchanged.

## Clarification (2026-09-20): what a label is, and what it is not

This does not soften the decision above. It says what the public labelled
data is, because an outside review read a TP/FN row as a vulnerability claim.

**A label is a statement about the code and the rule, not about exploitability.**
It is keyed `(project, codebase_commit, file_path, line, rule)`, and it says
only whether the code at that place departs from the rule as written (a
violation) or not. TP, FP, FN and TN are what you get by pairing one run of
the tool with the labels: a violation the run reports is a TP, a non-violation
it reports is an FP, a violation it doesn't report is an FN, and a
non-violation it doesn't report is a TN (ADR-0014). The stored
TP/FP vocabulary is kept for continuity, but it means violation / not a
violation of the code. A label on a key that no current run reports is kept as
a regression safety net and is re-examined if the finding reappears (amended
2026-09-25, Brandon).

A label does not say the code is a security vulnerability, that input an
attacker controls can reach it, or that anyone has exercised it. Many
violations are minor departures from the rule as written, of the kind a
stricter compiler warning level reports. Labels are also revised: re-review
has flipped a noticeable share of them over the project's life, so a label is
our current reading, not a finding of fact. Anyone can regenerate the finding
data by running aurora-lint at the pinned tag on the pinned commit; the
dataset adds a verdict, not new information about where to look.

**Calling something a vulnerability takes more evidence, and that evidence is
what this ADR guards — and that evidence has a real track record of changing
the answer.** A TP that reads as a critical security defect on first pass has
repeatedly been downgraded or flipped to FP once someone actually did the
further work: adversarial re-review, tracing whether the flagged value is
bounded elsewhere in the codebase, or attempting a reproducer. This isn't
hypothetical caution — it is this project's own recurring experience (e.g.
an adversarial re-review pass downgrading rows a first read called confirmed
defects, and an upstream maintainer characterizing a genuine out-of-bounds
subscript as a benign consequence once they looked at what was adjacent to
it). That is a second, independent reason the extended layer stays gated
until it is done and reviewed: not only can premature severity language leak
a roadmap to an unpatched issue, our own first-pass severity read is
frequently wrong until that further work happens. The base verdict does not
have this problem — "the construct is present, the rule fires here" doesn't
get revised by adversarial review the way "this is exploitable" does.

Before we claim a defect or file an issue upstream we
confirm it with dynamic testing (AddressSanitizer / UBSan / valgrind on a
reproducer) and by reading the path that reaches it. That evidence and its
write-up (reproducers and trigger inputs, sanitizer or valgrind output,
reachability and impact analysis, severity, patches, drafts, timelines) is the
disclosure material governed by the Decision above, and stays out of the
public record until the fix has landed upstream.

**Consequence for the `reason` text of a public row.** A reason records why
the verdict is what it is, in terms of the rule and the shape of the code. It
must not assert that a defect is exploitable or reachable from untrusted input,
quantify an overflow or over-read, name a triggering input (including a sample
query or command), or point at an unpublished reproducer, patch or draft. Once
the fix has landed upstream the reason may say that and cite the upstream
change. A key and verdict alone, for an item that is still unfixed, disclose
nothing a run of the tool would not; a reason that goes further is disclosure
material and belongs in local notes. A reason written earlier that goes further
is rewritten to the label basis; whether the text already in public git history
needs more than that is a separate decision (the 2026-09-16 purge is the
precedent).

**Unchanged:** nothing that locates or describes an unfixed defect beyond its
key and a label-basis reason is published; aggregate statistics about
disclosures are published once the fixes have landed; doing the disclosure work
is expected and is not what this ADR restricts.

## Clarification (2026-09-23): the gate is the content, not the disclosure status

Restated because it recurred as a live question: whether an item has been
reported upstream, is still pending, or is entirely undecided **is not a
condition on whether its key and verdict may be published.** It never was —
the Decision and the 2026-09-20 clarification above already say a key and
label-basis reason "disclose nothing a run of the tool would not," for an
item that is still unfixed. The only question that ever gates publication is
whether the `reason` text itself stays at label basis (what the construct is,
why it is TP/FP/FN at that line) or drifts into the extended layer this ADR
actually restricts (exploitability, reachability, severity, a triggering
input, a reproducer, a patch, or disclosure/filing status). That test is the
same for a TP, an FP, and an FN alike, and it does not change once a report
is filed, is pending, or hasn't been decided on at all.

The operational test: **could an independent person, given the pinned SHA and
the public tool, reach this same statement themselves?** Running aurora-lint
and reading the flagged code reproduces a key, a verdict, and its construct-
level basis — that's the tool's output plus an ordinary code read, not our
research. It does not reproduce a reachability trace, a sanitizer reproducer,
a severity judgment, or a disclosure timeline — reaching those takes the
*further* investigation this ADR gates, regardless of the underlying defect's
own fix/disclosure status.

Consequence: a real defect found by audit (not by aurora-lint's live output)
enters `benchmark_adjudication` as an ordinary FN row — key plus label-basis
reason — the moment it's confirmed, on the same terms as any other row. It is
never held back pending a decision on whether or when to report it upstream.
What stays local until a fix lands is only the extended layer: the
reachability/severity write-up, reproducer, draft report, and disclosure
status tracking — never the base verdict.

## Clarification (2026-09-25): why keys and verdicts stay public, and the exception

An external-alignment review found no precedent for publishing TP labels on
unfixed code that hasn't been reported, and noted that security venues expect
private notification before public detail. The decision stands, for these
reasons (Brandon, 2026-09-25):

- **The paper cites no finding** that hasn't been reported to its maintainers
  and fixed upstream. The disclosure gate above governs everything the paper
  says about a defect.
- **Every real-world corpus is pinned at a fixed, historical commit.** Many
  labeled violations are already fixed upstream by the time a label is
  published. In practice the ones found still open have been old,
  low-consequence code: not attacker-reachable, and not a vulnerability.
- **The oracle is reproducible by design.** Anyone with aurora-lint and the
  published adjudication rules (`docs/adjudication-rules.md`) can rebuild
  the same labels with a capable model and modest effort, and probably
  improve on them. Withholding the verdicts would protect little and cost the
  dataset's value as a public, checkable measurement.

**The exception.** If a finding turns out to be CVE-worthy (a
vulnerability, not only a rule violation), its label is withheld from the
public oracle until the fix has landed upstream, and it goes through the
disclosure process above. That case hasn't arisen; the policy will be
revisited when it does.

## Clarification (ruled 2026-12-01; wording proposed): the basis of a verdict

ADR-0014 Decision 6 records the basis of each verdict, and "dynamically
confirmed" is published like any other label field (the maintainer,
2026-12-01). A basis names the kind of evidence; it does not point at the
reproducer, the sanitizer output or any other part of the write-up, which
stays out of the public record as above.

This field is the one bounded exception to two lines above. The 2026-09-20
clarification says a label does not say "that anyone has exercised it", and
the 2026-09-23 test asks whether an independent person, given the SHA and the
public tool, could reach the statement. A "dynamically confirmed" basis says
the code was exercised, and no one can reach that from the tool alone. It is
permitted because it names only the kind of evidence. It says nothing about
severity, reachability or filing: first-pass reads of that kind have often
been revised, as the 2026-09-20 clarification records. The 2026-09-25
exception still holds: a label on a CVE-worthy finding is withheld in full,
its basis included, until the fix has landed upstream.
