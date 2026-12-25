Upgrading
=========

This page lists what a project scanning with one release has to check or
change to move to the next. The `changelog
<https://github.com/brandon-arrendondo/aurora-lint/blob/main/CHANGELOG.md>`_
lists every change; this page covers only the ones that can change a CI
result, a configuration file, a suppression or a tool that reads the SARIF
export.

From 0.7.0 to 0.8.0
-------------------

A scan that selects no files
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A path with no ``.c`` or ``.h`` file under it, or with all of them excluded, now
exits ``3`` instead of ``0``. A job that scans a tree which may legitimately hold
no C files should pass ``--allow-empty``. A ``--diff`` or ``--diff-base`` scan
where no C file changed still exits ``0``. See :doc:`error-handling`.

Text and SARIF output
~~~~~~~~~~~~~~~~~~~~~

The summary gains a ``Files scanned: N`` line above ``Total violations``, and the
SARIF run's ``properties`` gain ``aurora-lint/filesScanned``. Neither replaces
anything.

A shell started by ``exec`` under pedantic
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Under the pedantic preset, ENV33-C now reports an ``exec*`` or
``posix_spawn*`` call that starts a shell with a command to run, such as
``execl("/bin/sh", "sh", "-c", cmd, NULL)`` or ``cmd.exe /c``. The default and
strict presets do not change. A pedantic job that wants the old behaviour sets
the new option ``env33_shell_exec_exempt``; a manifest that sets it is refused
by 0.7.0, which does not know it.

Guards through ``abs`` and ``sqrt``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

INT31-C, INT08-C, INT32-C and the other rules that read value ranges now credit
an absolute-value guard, ``abs(x) <= 181`` (or ``labs``, ``llabs``, ``<``),
under every preset, strict and pedantic included, so a strict job may see
findings it reported before go away. The guard counts only when ``abs`` is the
library's (no ``#define`` of it in any scanned file or header, in any
``#if`` branch, and no definition or object of that name), and only when ``x``
cannot hold the parameter type's most negative value, whose absolute value is
undefined: under ISO C's widths alone, with no data model declared, that holds
only for a variable an earlier test has already bounded.

An unsigned ``x``, or a cast of one to a signed type, counts only when its type
is narrower than the signed type on every implementation the data model
allows. So:

- ``labs`` of an ``unsigned int`` counts on LP64, but not on ILP32 or LLP64.
- ``abs((int)u)`` of an ``unsigned int`` never counts.
- Under strict or pedantic with no data model declared, no unsigned ``x``
  counts, not even an ``unsigned char``: ISO C sets no upper bound on
  ``CHAR_BIT``.
- A 64-bit unsigned ``x`` never counts through ``labs`` or ``llabs``, since
  its values above ``LLONG_MAX`` convert to negative ones.

A bound written ``(long)sqrt((double)SHRT_MAX)`` is credited too, where the
new environment option ``iec_60559_sqrt`` holds: under the default preset on a
hosted target, or under strict and pedantic when it is declared, or when
``libc`` is ``glibc`` or ``musl``. A manifest that sets the option is refused
by 0.7.0, which does not know it.

A second ``close()`` of a descriptor
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

FIO46-C now reports a second ``close(fd)`` on a path from a first, with ``fd``
not assigned between, where POSIX holds. The default preset assumes POSIX, so it
reports these unless the project declares ``posix_version = "none"``. Strict and
pedantic report them only when POSIX is declared. A suppression of FIO46-C for a
double ``fclose()`` is unaffected.

Files refused before or while parsing
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Two kinds of file that a scan used to read, or skip quietly, are now refused,
and a refused input makes the scan exit ``3``:

- A ``.c`` or ``.h`` file with a NUL byte outside a UTF-16 layout is refused
  as not source text, even when only a few NUL bytes are in it. Before, it
  was skipped with only a warning, or not mentioned at all, and the scan
  could exit ``0``. A header that a scanned file includes is refused the same
  way, and the file that includes it is analysed without its declarations.
- A file whose parse runs past its work budget is refused as over parse
  budget (SARIF cause ``parse-budget``). The budget is 2,000 parser steps
  plus ``--max-parse-steps-per-kib`` steps per KiB of the file, with a
  default of 256. Ordinary source stays far below it. It is meant for
  malformed input on which the parser's error recovery would take minutes.
  The check that decides whether a ``.h`` file is C or C++ is held to the
  same budget, and a header it cannot decide within it is refused.

If such a file belongs in the tree but is not meant to be scanned, exclude it.
An included header under ``--exclude-all`` or ``--prescan-exclude`` gets a
note instead, which does not change the exit status. ``--max-parse-steps-per-kib
0`` removes the parse budget. 0.7.0 does not know the option. See
:doc:`error-handling`.

STR34-C runs by default again
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

0.7.0 withheld STR34-C from the default rule set because it could report
constructs that were not in the code. It has been fixed and runs by default
again, so a project that did not enable it may see new STR34-C findings. To
keep it off, set ``enabled = false`` for it in a manifest.

Uncalled static functions (MSC12-C)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

MSC12-C now reports a ``static`` function that nothing calls and whose
address never escapes, under every preset. A static used only in a header the
scan cannot resolve looks uncalled, so give the scan the include paths
(``-I``, ``-d`` or a compile database) before suppressing these findings.
Header statics, ``static inline`` functions, functions kept by
``constructor``, ``destructor``, ``used`` or ``retain``, files another file
includes and files that include a ``.c`` file are not judged.

The default preset also reports a ``static`` function called only from code
that never runs, such as the rest of a chain of uncalled statics, under its
own message. Strict and pedantic do not. To turn this off under the default
preset, set the new policy option ``msc12_dead_callers`` to ``false``, in
``[policy.overrides]`` or with ``--set msc12_dead_callers=false``. A manifest
that sets the option is refused by 0.7.0, which does not know it.

String terminator stores move from ARR30-C to STR31-C
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A store of a string terminator into a declared character array, at an index
that may fall outside the array, is now reported by STR31-C (medium) instead
of ARR30-C (high). Move an ARR30-C suppression on such a line to STR31-C, or
it stops matching and the finding is reported again under STR31-C. Where
STR31-C is not enabled, ARR30-C still reports these stores.

``rand_r`` needs a declared POSIX edition (MSC32-C)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

MSC32-C reports ``rand_r`` only where the project declares a POSIX edition
before POSIX.1-2024, which removed ``rand_r``. With no declared edition, or
with POSIX.1-2024, ``rand_r`` is not reported, so its MSC32-C suppressions
become unused. Where it is reported, the finding now depends on the seed
passed to ``rand_r``, not on an earlier ``srand`` call.

Scans take longer
~~~~~~~~~~~~~~~~~

Preprocessing and the repair of code the parser cannot read whole do more work
in this release, so a scan of the same tree takes noticeably longer than under
0.7.0. The difference is in reading the files, not in the rules. A CI job with
a tight time limit may need a larger one.

From 0.6.0 to 0.7.0
-------------------

Configuration files and command lines
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

No command-line option or manifest key was removed. A 0.6.0 manifest,
suppression file and command line load under 0.7.0 unchanged, apart from the
warnings for removed rules described below.

The reverse doesn't hold. 0.6.0 refuses a manifest with a key it doesn't
know, so a manifest that uses anything new in 0.7.0 stops loading under
0.6.0: ``profile = "pedantic"``, ``c_standard``, ``posix_version``,
``libc_version``, ``libc = "newlib-nano"`` or ``[environment.threads]``. It
also refuses an option name it doesn't know, in ``[policy.overrides]``,
``[environment.overrides]`` or ``--set``, and these options are new in 0.7.0:

- ``env33_locally_constructed_command_allowed`` and ``env33_exec_spawn_exempt``
- ``fio21_tmpfile_exempt_under_posix``
- ``flp00_exact_zero_comparison_exempt``
- ``flp36_constant_assert_is_guard``
- ``msc37_attribute_noreturn``
- ``pos34_main_frame_exempt`` and ``pos34_exit_path_exempt``
- ``pre31_listed_library_calls_pure``
- ``signal_handlers_persistent``

0.6.0 ignores, rather than refuses, a ``[rules.cwe.<ID>]`` block and a
``disabled_reason`` key, so under 0.6.0 the CWE rules don't run and a disabled
rule gives no reason. If several machines or pipelines share one
manifest, move them to 0.7.0 together, or pin the version in CI.

Exit status 3
~~~~~~~~~~~~~

0.7.0 adds exit status ``3``: the scan finished but is incomplete, because a
rule, a file or a file's prescan crashed or ran out of its budget, or an
input file was skipped. It takes precedence over ``1``, and is returned
whether or not ``--fail-on-violation`` or ``--fail-on-severity`` is set. A
CI step that tests for exactly ``1`` to mean "findings" should also handle
``3``. See :doc:`error-handling`.

The strict preset
~~~~~~~~~~~~~~~~~

In 0.6.0, ``--profile strict`` meant the strict policy on a freestanding
environment with no library model. In 0.7.0 it means the strict policy on a
hosted environment that assumes only ISO C:

- The ISO C library contracts are trusted unless you declare a different
  ``libc``: ``free(NULL)`` does nothing, ``exit``, ``abort`` and ``longjmp``
  don't return, and ``main``'s ``argv`` is valid. Findings that relied on
  distrusting them go away.
- POSIX contracts and exemptions apply only when POSIX is declared, with
  ``posix_version`` in the manifest or through ``--compile-commands``. A
  strict scan of POSIX code that declares neither reports what those
  exemptions used to withhold, and says which fact is missing.

To keep 0.6.0's strict reading, declare the environment in the manifest:

.. code-block:: toml

    profile = "strict"

    [environment]
    kind = "freestanding"

To give a strict scan of POSIX code its POSIX exemptions, declare the
edition:

.. code-block:: toml

    [environment]
    posix_version = "2008"

0.7.0 also adds named policy options for relaxations of the default preset,
each off under strict and pedantic (:doc:`options` lists them). Two of them
replace an exemption 0.6.0 applied under every preset, so a strict scan now
reports:

- every ``system()`` or ``popen()`` call with a command, including one built
  inside the function from literals (ENV33-C,
  ``env33_locally_constructed_command_allowed``);
- a floating-point comparison with an exact zero, such as ``x == 0.0``
  (FLP00-C, ``flp00_exact_zero_comparison_exempt``).

To keep 0.6.0's reading in a strict scan, set the option:

.. code-block:: toml

    [policy.overrides]
    flp00_exact_zero_comparison_exempt = true

or pass ``--set flp00_exact_zero_comparison_exempt=true``. The others relax
only the default preset, and a strict scan reports these constructs as 0.6.0
did: ``putenv()`` of an array in ``main``'s frame or before the process exits
(POS34-C, ``pos34_main_frame_exempt`` and ``pos34_exit_path_exempt``),
``tmpfile()`` where POSIX holds (FIO21-C,
``fio21_tmpfile_exempt_under_posix``), a function ending in a call to one with
the GNU ``noreturn`` attribute (MSC37-C, ``msc37_attribute_noreturn``), and a
call to ``strlen``, ``memcmp`` or a similar library function in a macro
argument (PRE31-C, ``pre31_listed_library_calls_pure``).

See *Policy and Environment Settings* in :doc:`configuration`.

The data model under the default preset
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

0.6.0 credited only the integer widths ISO C guarantees when no data model
was declared, under every preset. In 0.7.0 the default preset assumes LP64
on a hosted target (32-bit ``int``, 64-bit ``long`` and pointers), so
findings that only occur with a 16-bit ``int``, such as ``1024 * 1024`` or
``1U << 31``, are no longer reported by default. The strict preset still
credits only the ISO C widths.

For a target whose ``int`` is 16 bits, declare it, and the default preset
reports those findings again:

.. code-block:: toml

    [environment]
    int_bits = 16          # or a data_model, or -m32/-m64 in a compile database

Removed, renamed and withheld rules
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A manifest block, a ``--rules`` list or a suppression that names a rule 0.7.0
no longer ships still loads. It prints one warning naming the release that
removed the rule and the rules that cover it, and it no longer matches
anything. ``--list-rules`` lists every shipped rule and every removed one
with its reason.

- **Renamed.** Three checks were never CERT C identifiers and now report under
  CWE ids, unchanged: MSC42-C is CWE-327, POS55-C is CWE-666 and WIN05-C is
  CWE-428. WIN05-C's registry check is now CWE-272 and reports only a write
  under ``HKEY_LOCAL_MACHINE`` or ``HKEY_CLASSES_ROOT``. Rename these ids in
  manifests, ``--rules`` lists and suppressions, or they stop matching.
- **Removed.** FIO50-C, FIO51-C and CON50-C (CERT C++ identifiers; FIO39-C,
  FIO42-C, and CON31-C with CON34-C report the same constructs), DCL22-C
  (SIG31-C reports a signal handler's non-volatile shared object, and MSC22-C
  a local changed between ``setjmp`` and ``longjmp``), and ERR06-C, FIO03-C,
  FLP05-C, INT14-C, MSC14-C, PRE12-C, PRE13-C and STR03-C. A suppression for
  one of these can be deleted.
- **Moved.** A double ``fclose()`` is reported by FIO46-C, not FIO24-C, and a
  double ``close()``, ``closesocket()`` or ``CloseHandle()`` is no longer
  reported. Move FIO24-C suppressions for a double ``fclose()`` to FIO46-C.
- **Withheld.** EXP30-C, FIO01-C, FIO08-C, FIO30-C, FIO32-C, FLP32-C,
  INT15-C, MEM35-C, STR34-C and WIN30-C don't run by default until they are
  rewritten, because they can report constructs that aren't in the code.
  DCL11-C doesn't run by default until it is removed, because its type check
  guesses an argument's type from its name. To keep running one of these,
  enable it in a manifest. MSC39-C doesn't run by default, and reports
  nothing if enabled, until it detects the caller's use of a ``va_list``
  other than ``va_end()`` after passing it by value; it reported the callee
  that receives the list, which is permitted. Naming a withheld rule in
  ``--rules`` without enabling it prints a warning instead of giving a clean
  report.

Declarations the scan now needs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

EXP33-C treats a call as an allocation only when the callee is a standard
allocator or one you declare. A wrapper is no longer taken for an allocator
because its name contains ``malloc``, ``calloc`` or ``realloc``, or because
it returns ``realloc``'s result. Declare such wrappers to keep their
findings:

.. code-block:: toml

    [environment.allocators]
    xmalloc = "malloc"     # follows malloc's contract

0.6.0 made the same change for deallocators; ``--report-deallocator-candidates``
lists the callees that would change a finding.

SIG34-C applies its exception for a handler that changes its own signal
(CERT's SIG34-C-EX1, for implementations with persistent signal handlers)
only when the project declares that ``signal()`` handlers stay installed. In
0.6.0, a ``signal()`` call under an ``#if`` was enough. Declare it to keep
those handlers unreported:

.. code-block:: toml

    [environment.overrides]
    signal_handlers_persistent = true

EXP34-C now reports a dereference that comes before a later NULL test in a
function the scan can't see every caller of (one with external linkage, or a
``static`` one whose address escapes), even when every call site in the
scanned files passes a valid pointer. If the scanned files are the whole
program, nothing outside them linking against it or loading into it, declare
that, and the exemption returns for functions whose address doesn't escape:

.. code-block:: toml

    [environment.overrides]
    closed_program = true

Suppressions that move
~~~~~~~~~~~~~~~~~~~~~~

A per-line suppression carries a hash of the finding's line
(:doc:`suppression`), so a finding that now lands on a different line leaves
its suppression unused and is reported again. In 0.7.0, PRE01-C reports each
unparenthesized use of a macro parameter where it is written, not once per
parameter at the ``#define``. EXP19-C reports each unbraced ``if``,
``else``, ``for`` and ``while`` body where the body starts, not at its
keyword. FIO40-C reports a read of a buffer after a failed ``fgets()`` or
``fgetws()`` at the call, not at the read. Regenerate PRE01-C, EXP19-C and
FIO40-C suppressions with ``--generate-suppression``.

0.6.0 matched a suppression against a line's text after the parser's repairs,
so on a line where an empty object-like macro (an export macro that expands
to nothing, for example) or ``_Thread_local`` was blanked, the hash that
``--generate-suppression`` printed did not match and only a hash of the
blanked text did. 0.7.0 matches the line as written. A suppression whose hash
was taken over the blanked text no longer matches, and its finding is
reported again. Regenerate it with ``--generate-suppression``. 0.7.0 doesn't
report a suppression that matches nothing, so the finding coming back is the
only sign.

Saved prescan caches and the settings hash
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A prescan cache saved by 0.6.0 (``--save-prescan``) is refused by 0.7.0
with a message to re-create it. Save it again with 0.7.0.

The settings hash now covers each preset's column of the per-rule preset
table, so every preset's settings hash changes once at 0.7.0 with nothing
else changed. A trend or baseline keyed on the hash starts again from 0.7.0.

Severities
~~~~~~~~~~

Seven rules now report at the severity CERT gives them, which can move a
finding across a ``--fail-on-severity`` threshold: MSC37-C is High (was
Medium), SIG02-C is High for ``raise()`` (was Medium), FIO21-C is Medium (was
High), INT33-C and STR30-C are Low (were High), and DCL37-C and FIO14-C are
Low (were Medium).

SARIF output
~~~~~~~~~~~~

A tool that reads the SARIF export itself, rather than only uploading it,
should check three changes:

- A finding's suggestion is in ``properties.suggestion``. 0.6.0 put it in
  ``fixes[].description.text``, which SARIF 2.1.0 allows only in a fix that
  carries edits.
- ``startColumn`` counts UTF-16 code units, and the run declares
  ``columnKind`` as ``utf16CodeUnits``. On a line with non-ASCII text before
  the finding, the column is smaller than 0.6.0's byte column. JSON and text
  output still give a UTF-8 byte column.
- DCL05-C, CON43-C, CON32-C, FIO13-C, CON41-C and FLP32-C give the column of
  the construct a finding names: DCL05-C and CON43-C gave one column too few,
  and the other four gave 0. A location with no known column has no
  ``startColumn``, where 0.6.0 gave 0.

A code-scanning service that matches alerts across uploads by location may
close some alerts and open them again once, at the upgrade.

``--diff``
~~~~~~~~~~

``--diff PATH`` now refuses, with exit status ``2``, a path that isn't the
root of a git repository. In 0.6.0 it silently scanned every C file there.
In a pull-request job, the new ``--diff-base REF`` scans what the branch
changed since its merge base with ``REF``.
