Error Handling and Exit Codes
=============================

aurora-lint aims never to crash and never to run away, but it cannot
guarantee either. It is tested against the Juliet suite and a set of real
code bases, and real code eventually contains something no test covered.
This page explains what happens when a part of the analysis fails, how that
shows up in the output and the exit code, and what a CI pipeline should do
with it. The policy is recorded in ``docs/adr/0017-graceful-failure.md``.

The short version: a failure costs the one rule on the one file where it
happened, it is always reported, and it never passes as a clean scan.

Exit codes
----------

======  ======================================================================
Code    Meaning
======  ======================================================================
``0``   The scan completed. No finding reached a ``--fail-on-*`` threshold
        (or none was set).
``1``   The scan completed, and a finding reached ``--fail-on-violation`` or
        ``--fail-on-severity``.
``2``   The scan could not run: a usage or configuration error, such as a bad
        path, an invalid manifest or suppression file, or an unknown option.
``3``   The scan completed but is **incomplete**: some part of the analysis
        crashed or ran out of its budget, or the scan selected no files. The
        findings it did produce are printed and exported; the ones the failed
        part would have produced are missing.
======  ======================================================================

``3`` takes precedence over ``1``, and is returned whether or not a
``--fail-on-*`` option is set. A scan with a rule missing is never reported
as clean.

``--check-config`` does not scan. It exits ``0`` when the configuration is
valid and ``1`` when it is not, with one ``error:`` line per problem. A command-line argument the parser rejects
still exits ``2``.

A scan that selected no files
-----------------------------

A path with no ``.c`` or ``.h`` file under it, or one where the exclusions
removed them all, scans nothing. So does a tree whose only such files are
headers written in C++, which are skipped as not being C. Scanning nothing shows nothing about the code,
so it exits ``3`` rather than reading as a clean result:

.. code-block:: text

    Files scanned: 0
    Total violations: 0 (0 suppressed)
    Error: nothing to scan: the path holds no C source or C header, every such file was excluded, or each was skipped as not being C. Check the path and the exclusions, or pass --allow-empty if this is expected.

Where an empty selection is expected, ``--allow-empty`` accepts it: the scan
says so on stderr and exits ``0``. The flag covers only a selection with nothing
in it. A scan that selected files and could not read them is still incomplete.

A ``--diff`` or ``--diff-base`` scan needs no flag when the tree has C files and
none of them changed, as on a pull request that touches only documentation: it
has done its whole job, so it exits ``0`` and prints
``diff-only: no changed C files to analyze``. A diff scan of a tree with nothing
to scan, even if every file had changed, is an empty selection like any other.

An empty file is a selected file. It is scanned and counted, and finds nothing.

Every scan prints ``Files scanned: N`` above the violation count. A file that
was refused, failed before any rule's results could stand, or was skipped as not
being C is not counted, and the line says how many there were.

What fails, and what it costs
-----------------------------

The analysis runs in units of work, and each is contained on its own:

- **One rule on one file.** If a rule fails on a file, its findings for
  that file are dropped. Every other rule's findings for that file, and all
  findings in other files, stand.
- **One file.** If reading, parsing or analysing a file fails outside any
  one rule, that file contributes no findings.
- **One input file that is not source** (see below): skipped before it is
  parsed.
- **One file's prescan.** If collecting a file's cross-file facts (function
  summaries, macros, declared allocators) fails, those facts are missing.
  That can change findings in *other* files, in either direction, which is
  why it is reported as its own stage. An incomplete prescan is never saved
  with ``--save-prescan``.

A rule that fails on **three** different files in one scan is **abandoned**
(and reported once, as abandoned, rather than once per file it reached):
it is skipped for the rest of the scan and *all* of its findings are
withheld, including those from files where it succeeded. A rule failing that
often cannot be trusted on this code base, and withholding all of its
findings keeps the output the same however the parallel scan happened to
order the work.

Files that are not source
-------------------------

aurora-lint picks files by extension, so anything named ``.c`` or ``.h``, in
any case, is offered to the parser. Before parsing, each file is checked:

- **too large**: larger than ``--max-file-size`` MiB (default 64; ``0``
  removes the limit). The largest real C files are amalgamations and SDK
  headers of about 10 MiB, so the default refuses only something that is not
  ordinary source.
- **not source text**: the file starts like a binary or an archive (ELF,
  PE, Mach-O, zip, gzip, xz, 7z, zstd, tar, PDF, an image, and so on), or
  its first 8 KiB has too many NUL, control or invalid-UTF-8 bytes to be
  text. This is a heuristic, tuned so that real C source is never refused.
  A file with only a few NUL bytes passes that check, and is refused when
  it is read instead: aurora-lint does not read a file with a NUL byte
  outside a UTF-16 layout, even one a compiler accepts with a warning.
  A path that is not a regular readable file (a FIFO, a device) is refused
  the same way, since reading it could block.
  Files with a UTF-16 byte-order mark are text and are read normally, and
  empty files are fine.

While parsing, and after it:

- **over parse budget**: the parse ran past its work budget and was
  stopped. tree-sitter's error recovery is quadratic on some malformed
  input (a comment followed by thousands of stray ``*/`` lines takes
  seconds, and a 100 KB file of that shape minutes), so
  one such file could stall a scan. The budget counts the parser's progress
  steps, which depend only on the file and the grammar, so the refusal is
  the same on every machine: 2,000 steps plus
  ``--max-parse-steps-per-kib`` per KiB (default 256, a quarter of a step
  per byte; ``0`` removes the budget). No file of the benchmark corpora
  needs a tenth of that. The C++ check a
  ``.h`` file gets is held to the same budget, and a header it could not
  decide is refused rather than taken for C or C++.
- **too deep**: the file's syntax tree nests more than
  ``--max-nesting-depth`` levels (default 5000; ``0`` removes the limit).
  Many analyses walk the tree recursively, one level at a time, and a stack
  overflow ends the whole process before it can be reported, so a file too
  deep to walk is refused instead. A level is one node of the tree: a block,
  a parenthesis or an operator in a chain is about one, an ``else if`` two.
  Hand-written C stays in the hundreds; the limit is for generated code,
  such as an expression or ``else if`` ladder thousands of terms long.
  Raising it far past the default can crash the scan.

The same checks apply to a header a scanned file includes, which is read
only for its declarations and macros: leaving one out changes what the
scanned files' findings rest on. Two kinds of included file are not
reported as failures when refused:

- one under ``--exclude-all`` or ``--prescan-exclude``. An absolute glob
  reaches a header on a ``-I`` path outside the tree, and an include spelled
  with ``..`` is matched as the path it names. The scan prints a note
  instead, which does not change the exit status, once per file, on stderr
  and in SARIF (``aurora-lint/excluded-input-not-read``, level ``note``):

  .. code-block:: text

     Note: excluded input not read as source (not source text): gen/nul.h: holds 1 NUL byte(s), in no UTF-16 layout; a.c includes it and was analysed without its declarations

  When several files include it, the note names the first and counts the
  rest (``a.c and 2 other file(s) include it``); SARIF lists them all in
  ``properties.includers``.

- one reached only by an ``#include`` inside ``#if 0`` or another arm its
  file never compiles, directly or through the headers that include brings
  in. No note is printed: no compiled file includes it.

Either is reported as a failure if some other file includes it live, from a
path that is not excluded. A refused file is reported once, however many
paths or passes reached it.

A refused file is **skipped and reported**, never analysed, and the scan
exits ``3``:

.. code-block:: text

    Error: input skipped (not source text): build/blob.c: looks like binary data (Elf, application/x-executable)
    Error: input skipped (too large): gen/table.c: 83886080 bytes (80.00 MiB) is over --max-file-size 64 MiB
    Error: input skipped (too deep): gen/parser.c: its syntax tree nests 12004 levels deep, over --max-nesting-depth 5000
    Error: input skipped (over parse budget): gen/broken.c: parse stopped at its budget of 6011 steps for 16044 bytes, at byte 3134

If the file belongs in the tree but is not source, leave it out of the scan
with ``--exclude-all``. Excluded files are not reported. Files over 8 MiB are
analysed one at a time, so that several of them are never in memory at once.

Crashes and bounds
------------------

A unit of work stops for one of four reasons, each reported the same way:

- **crashed**: an internal error (a Rust panic). Always an aurora-lint
  bug; please report it with the message and the ``[at ...]`` location.
- **step limit**: the unit reached its step budget, ``--rule-step-limit``
  (default 50,000,000). Steps are counted at the loops whose length the
  input decides, so the budget is deterministic: the same input stops at
  the same point on any machine. The default is far above anything the
  benchmark corpora reach, so hitting it means a runaway or an input far
  larger than anything measured.
- **time limit**: the unit ran longer than ``--rule-time-limit`` seconds
  (default 300). This is the backstop for what a step count cannot see.
- **analysis cap**: an analysis reached an iteration cap past which its
  results would not have converged.

One analysis can stop short of converging and is reported as a warning
after the findings and a SARIF ``warning`` notification, without changing
the exit code: the **value-range analysis**. If it reaches its cap, that
function gets no value ranges at all: a sound fallback, which only costs
precision (checks that a range would have proven safe are reported).

.. code-block:: text

    Warning: value-range analysis did not converge 1 time(s); results there may be incomplete (a known issue, see docs/error-handling.rst)

A check that stops at a bound past which it looks at no more, and can say
what it left unchecked, is reported the same way, as a warning and a SARIF
``warning`` notification (``aurora-lint/bound-reached``) naming the file and
what was not checked. INT31-C checks a function once per build of each type
name whose ``#define`` differs between builds in the sign it gives, at most
16 builds per function; past that it names the function and the type names
whose other builds it did not check:

.. code-block:: text

    Warning: INT31-C checked at most 16 builds of `widen_all` in src/win.c; conversions of T9 were not checked in the others

INT31-C also follows at most 8 sets of conditions on the ``#include`` lines
that reach one header from a file; a header reached only past them is not
read there. It tries at most 64 builds of one type name against the later
conditional ``#define`` and ``#undef`` lines of that name, and past that it
reads the definition as in force, which keeps the finding. Each warning
names the file:

.. code-block:: text

    Warning: INT31-C followed at most 8 sets of conditions on the `#include`s reaching one header from src/win.c; a header reached only past them was not read there
    Warning: INT31-C tried at most 64 builds of `DWORD` against its later conditional `#define`s and `#undef`s in src/win.c; a definition past them was read as in force

Stopping early is never treated as "nothing found". An analysis that is cut
short has not shown that the code is safe, so treating it as safe would be
unsound. That is why a bound is reported exactly like a crash.

As a last resort, if a unit of work is still running at twice its time limit
(and at least a minute past it), aurora-lint names it on stderr and exits
``3`` without writing findings. This only happens for a loop that never
reaches a step checkpoint. It is always a bug.

``--rule-step-limit 0`` and ``--rule-time-limit 0`` remove the limits, if you
would rather wait for an unusually large input than have it reported.

How failures are reported
-------------------------

On stderr, after the findings, there is one line per failure, then a
summary:

.. code-block:: text

    Error: rule failure (crashed): MEM35-C: src/pool.c: begin > end (16 > 11) when slicing ... [at src/rules/cert_c/MEM/MEM35-C/mem35_c.rs:180:50]
    Error: rule failure (step limit): INT30-C: src/big.c: stopped after 50000000 steps (--rule-step-limit) [at ...]
    Error: file failure (crashed): src/odd.c: ... [at ...]
    Error: prescan failure (crashed): include/util.h: ... [at ...]
    Error: rule abandoned: MEM35-C: failed on 3 or more files; none of its findings are reported
    Error: scan INCOMPLETE: 4 unit(s) of work did not finish in 4 file(s) (rules INT30-C, MEM35-C); ...

The line formats are stable enough to parse.

In a **SARIF** export, the run's ``invocations[0]`` has
``executionSuccessful: false``, and each failure and abandoned rule is a
``toolExecutionNotifications`` entry at level ``error``. Each entry carries:

- ``descriptor.id``: ``aurora-lint/incomplete/rule``, ``.../file``,
  ``.../prescan`` or ``aurora-lint/rule-abandoned``;
- ``associatedRule`` and the file's location;
- ``properties.stage``, ``properties.cause`` and
  ``properties.sourceLocation``.

Code-scanning dashboards show these as tool errors. A complete scan has
``executionSuccessful: true`` and no error notifications.

The run's ``properties["aurora-lint/filesScanned"]`` holds the same count as the
``Files scanned`` line. The run's ``artifacts`` list only the files a result
points into, so this is what tells a clean scan of 400 files from a scan of none.

An empty selection is a notification with ``descriptor.id``
``aurora-lint/empty-selection``: at level ``error`` with
``executionSuccessful: false`` when it exits ``3``, and at level ``note`` with
``executionSuccessful: true`` under ``--allow-empty`` or on a diff scan where
nothing changed.

The **JSON** export is a list of findings only and does not change; for a
JSON consumer, the exit code is what says the list is incomplete.

What CI should do
-----------------

- Treat ``3`` as a failed job, separately from findings. The usual shell
  check, "fail on any nonzero status", already does. A script that tests
  for exactly ``1`` should handle ``3`` too:

  .. code-block:: bash

      aurora-lint . -d . --fail-on-severity High --export results.sarif
      case $? in
        0) echo "clean" ;;
        1) echo "findings at or above High"; exit 1 ;;
        3) echo "scan incomplete: see the 'Error:' lines above"; exit 1 ;;
        *) echo "aurora-lint could not run"; exit 1 ;;
      esac

- Keep the SARIF upload step running when the scan exits ``3``, for example
  with ``if: always()`` in GitHub Actions, so the findings that were
  produced still reach the dashboard alongside the tool error.
- Report a ``crashed`` line upstream. A ``step limit`` or ``time limit`` on
  unusually large generated code can be raised with ``--rule-step-limit`` /
  ``--rule-time-limit``. Raise it in the job, not by ignoring status ``3``.

Limits of this guarantee
------------------------

- A stack overflow aborts the process outright and cannot be contained.
  Analysis threads run on a large stack (16 MiB) so that deeply nested code
  does not reach it.
- Many internal analyses bound their own work by design. When a bound
  degrades to a *sound* approximation (for example widening a value range
  to the whole type, or "not proven, so report"), that is the analysis
  working as intended and is not reported. A small number of older bounds
  still stop silently. They are listed in
  ``docs/design/analysis-bounds-inventory.md``, and each is being converted
  either to a sound fallback or to a reported bound.
