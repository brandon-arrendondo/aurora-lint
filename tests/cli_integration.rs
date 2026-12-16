//! CLI integration tests for aurora-lint.
//!
//! These tests invoke the aurora-lint binary as a subprocess and verify:
//! - Export formats (JSON, CSV, SARIF)
//! - Exit codes (--fail-on-violation, --fail-on-severity)
//! - Filtering (--rules, --min-severity)
//! - Prescan caching (--save-prescan, --load-prescan)
//! - Suppression (inline comments and TOML file)
//! - Cross-file analysis (-d flag)
//! - Diff-only mode (--diff flag)
//! - Policy and environment settings (--profile, --set, --list-options)

use std::path::{Path, PathBuf};
use std::process::Command;

fn aurora_lint_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aurora-lint"))
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cli")
}

fn manifest_msc04() -> PathBuf {
    fixtures().join("manifest_msc04.toml")
}

fn manifest_dcl31() -> PathBuf {
    fixtures().join("manifest_dcl31.toml")
}

/// Run aurora-lint with given args, return (exit_code, stdout, stderr).
fn run_aurora_lint(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(aurora_lint_bin())
        .args(args)
        .output()
        .expect("failed to execute aurora-lint");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    (code, stdout, stderr)
}

/// Remove any git environment variables inherited from the parent process.
///
/// When the test suite runs from inside a git hook (e.g. the pre-commit hook
/// via `cargo llvm-cov`), `git commit` exports `GIT_DIR` and `GIT_INDEX_FILE`
/// into the environment. Subprocesses spawned with `Command` inherit them, so a
/// `git add` run with `current_dir(temp_repo)` would still mutate the *outer*
/// repo's commit index instead of the temp repo's — leaving a stray `clean.c`
/// entry that points at a blob in the temp object store and corrupting the
/// outer commit ("invalid object … Error building trees"). Scrub these, and
/// shut out global and system git config, so temp repos are fully isolated.
fn scrub_git_env(cmd: &mut Command) -> &mut Command {
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_PREFIX",
        "GIT_CONFIG_PARAMETERS",
    ] {
        cmd.env_remove(var);
    }
    // Nor may the user's or the system's git config reach them: a global
    // hooksPath or commit.gpgsign would fail every commit a test makes.
    let no_config = if cfg!(windows) { "NUL" } else { "/dev/null" };
    cmd.env("GIT_CONFIG_GLOBAL", no_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
}

/// Run a `git` subcommand scoped to `repo_dir` with the inherited git
/// environment scrubbed (see [`scrub_git_env`]).
fn git_in(repo_dir: &std::path::Path, args: &[&str]) {
    let status = scrub_git_env(&mut Command::new("git"))
        .args(args)
        .current_dir(repo_dir)
        .output()
        .expect("failed to execute git");
    assert!(
        status.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&status.stderr)
    );
}

// ─── Rule behaviour a fixture cannot pin ────────────────────────────────────

/// CON07-C judges each pointer a declaration declares by its own pointees,
/// in either order of the writes through them: only the write through the
/// pointer into the shared array is reported, naming that array. A fixture
/// says only whether a file reports, not which function does.
#[test]
fn con07_judges_each_pointer_of_one_declaration_by_its_own_pointees() {
    let dir = tempfile::tempdir().unwrap();
    let decl = "static int g_arr[4];\n\
                static _Thread_local int tls_arr[4];\n\
                static int *p = g_arr, *q = tls_arr;\n";
    let through_p = "void through_p(void) { (*p)++; }\n";
    let through_q = "void through_q(void) { (*q)++; }\n";
    for (name, first, second) in [
        ("p_first.c", through_p, through_q),
        ("q_first.c", through_q, through_p),
    ] {
        let src = dir.path().join(name);
        std::fs::write(&src, format!("{decl}{first}{second}")).unwrap();
        let out = dir.path().join(format!("{name}.json"));
        let (code, _, stderr) = run_aurora_lint(&[
            src.to_str().unwrap(),
            "--rules",
            "CON07-C",
            "-e",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "{name}: {stderr}");
        let violations: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        let p_line = if first == through_p { 4 } else { 5 };
        assert_eq!(violations.len(), 1, "{name}: {violations:?}");
        assert_eq!(violations[0]["line"], p_line, "{name}: {violations:?}");
        let message = violations[0]["message"].as_str().unwrap();
        assert!(message.contains("'g_arr'"), "{name}: {message}");
    }
}

/// Findings of `rule` in `main.c` of a project of `files`, scanned whole.
fn findings_in_main(files: &[(&str, &str)], rule: &str) -> Vec<serde_json::Value> {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.path().to_str().unwrap(),
        "--rules",
        rule,
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let found: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    found
        .into_iter()
        .filter(|v| v["file"].as_str().is_some_and(|f| f.ends_with("main.c")))
        .collect()
}

/// A string terminator store into a character array is STR31-C's. When
/// STR31-C does not run, ARR30-C keeps it, so that some rule still reports
/// it; when both run, only STR31-C does.
#[test]
fn a_terminator_store_stays_with_arr30_when_str31_does_not_run() {
    let main = "void use(char *);\n\
                void f(unsigned n) {\n\
                \x20   char buf[8];\n\
                \x20   buf[n] = '\\0';\n\
                \x20   use(buf);\n\
                }\n";
    let found = |rules: &str| -> Vec<(String, u64)> {
        let mut found: Vec<(String, u64)> = findings_in_main(&[("main.c", main)], rules)
            .iter()
            .map(|v| {
                (
                    v["rule_id"].as_str().unwrap().to_string(),
                    v["line"].as_u64().unwrap(),
                )
            })
            .collect();
        found.sort();
        found
    };
    assert_eq!(found("ARR30-C"), [("ARR30-C".to_string(), 4)]);
    assert_eq!(found("STR31-C"), [("STR31-C".to_string(), 4)]);
    assert_eq!(found("ARR30-C,STR31-C"), [("STR31-C".to_string(), 4)]);
}

#[test]
fn a_member_of_a_header_s_structure_is_bounded_only_where_every_definition_agrees() {
    let main = "#include \"rec.h\"\n\
                int f(struct rec *p, int x) { return x / (p->len + 200); }\n";
    let cast = "#include \"rec.h\"\n\
                int f(void *q, int x) { return x / (((struct rec *)q)->len + 200); }\n";
    for (header, user, expected) in [
        // `[-128, 127] + 200` is never zero.
        (
            "#include <stdint.h>\nstruct rec { int8_t len; };\n",
            main,
            0,
        ),
        (
            "#include <stdint.h>\nstruct rec { int8_t len; };\n",
            cast,
            0,
        ),
        (
            "typedef signed char s8;\nstruct rec { s8 len; };\n",
            main,
            0,
        ),
        ("struct rec { int len; };\n", main, 1),
        // The build that defines SMALL has the narrow member; the other
        // does not, and its division may be by zero.
        (
            "#include <stdint.h>\n#ifdef SMALL\nstruct rec { int8_t len; };\n\
             #else\nstruct rec { int len; };\n#endif\n",
            main,
            1,
        ),
        (
            "#ifdef SMALL\ntypedef signed char s8;\n#else\ntypedef int s8;\n#endif\n\
             struct rec { s8 len; };\n",
            main,
            1,
        ),
    ] {
        let found = findings_in_main(&[("rec.h", header), ("main.c", user)], "INT33-C");
        assert_eq!(found.len(), expected, "{header}{user}: {found:?}");
    }
}

#[test]
fn a_member_of_a_header_s_structure_is_read_uninitialized_only_where_no_write_covers_it() {
    let header = "struct point { int x; int y; };\n\
                  typedef struct { int w; int h; } size;\n\
                  typedef struct rect rect;\n\
                  struct rect { int left; int top; };\n\
                  struct tagged { int kind; union { int i; float f; }; char name[8]; };\n";
    let user = "#include \"shapes.h\"\n\
                void fill(char *out);\n\
                int a(void) { struct point p; p.x = 1; return p.y; }\n\
                int b(void) { size z; z.w = 1; return z.h; }\n\
                int c(void) { rect r; r.left = 1; return r.top; }\n\
                float d(void) { struct tagged t; t.kind = 0; t.i = 1; return t.f; }\n\
                char e(void) { struct tagged t; t.kind = 0; fill(t.name); return t.name[0]; }\n\
                int f(void) { struct point p; p.x = 1; p.y = 2; return p.y; }\n";
    let found = findings_in_main(&[("shapes.h", header), ("main.c", user)], "EXP33-C");
    let lines: Vec<i64> = found.iter().filter_map(|v| v["line"].as_i64()).collect();
    // `a`, `b` and `c` read a member no write covered. The anonymous union's
    // members share storage, an array member handed on whole may be filled,
    // and `f` writes the member it reads.
    assert_eq!(lines, vec![3, 4, 5], "{found:?}");
}

/// An array defined with `sizeof` of its own name, the name declared in a
/// header (`extern char buf[16];` then `char buf[sizeof(buf)];`), is
/// scanned to the end: the `sizeof` names the header's declaration, never
/// the one it sizes, so its size is not read from itself without end.
#[test]
fn an_array_sized_by_sizeof_of_its_own_name_declared_in_a_header_is_scanned() {
    let header = "extern char buf[16];\n";
    let user = "#include <string.h>\n\
                #include \"decl.h\"\n\
                char buf[sizeof(buf)];\n\
                size_t len(void) { buf[0] = '\\0'; return strlen(buf); }\n";
    for rules in ["STR31-C", "ARR30-C"] {
        let found = findings_in_main(&[("decl.h", header), ("main.c", user)], rules);
        assert!(found.is_empty(), "{rules}: {found:?}");
    }
}

#[test]
fn a_copy_loop_terminator_named_by_a_header_macro_is_read_by_its_value() {
    let header = "#define EOS '\\0'\n\
                  #define NUL_CHAR ((char)0)\n\
                  #define ZERO 0\n\
                  #define EOS_ALIAS EOS\n\
                  #ifdef DOTS\n#define END '.'\n#else\n#define END '\\0'\n#endif\n\
                  #define DOT '.'\n\
                  #define HEOS '\\0'\n\
                  #define TEOS '\\0'\n\
                  enum { HENUMZ = 0, HENUMQ = 'q' };\n";
    let guard = "#ifndef GNUL\n#define GNUL '\\0'\n#endif\n\
                 #ifdef WIDE\n#define AEOS L'\\0'\n#else\n#define AEOS '\\0'\n#endif\n";
    let alias = "#define XALIAS HEOS\n";
    // A program in the same tree that `main.c` never includes.
    let tool = "#define TEOS '$'\nint tool(void) { return TEOS; }\n";
    let copy = |store: &str| {
        format!(
            "size_t f(const char *s) {{ char d[16]; size_t i; \
             for (i = 0; i < 15 && s[i]; i++) d[i] = s[i]; d[i] = {store}; return strlen(d); }}\n"
        )
    };
    let stores = [
        "EOS",
        "NUL_CHAR",
        "ZERO",
        "EOS_ALIAS",
        "END",
        "DOT",
        "GNUL",
        "AEOS",
        "XALIAS",
        "HENUMZ",
        "HENUMQ",
        "TEOS",
    ];
    let user = format!(
        "#include <string.h>\n#include \"term.h\"\n#include \"guard.h\"\n#include \"alias.h\"\n{}",
        stores.iter().map(|store| copy(store)).collect::<String>()
    );
    let found = findings_in_main(
        &[
            ("term.h", header),
            ("guard.h", guard),
            ("alias.h", alias),
            ("tool.c", tool),
            ("main.c", &user),
        ],
        "EXP33-C",
    );
    let lines: Vec<i64> = found.iter().filter_map(|v| v["line"].as_i64()).collect();
    // Every definition of `EOS`, `NUL_CHAR`, `ZERO`, `EOS_ALIAS`, the
    // `#ifndef` default `GNUL`, both arms of `AEOS`, `XALIAS` (an alias of
    // another header's `HEOS`) and the enumerator `HENUMZ` is a zero, the
    // terminator `strlen` stops at. `END` is a dot in the build that
    // defines `DOTS`, and `DOT` and `HENUMQ` in every build. `TEOS` is
    // defined differently by an unrelated program in the tree, so which
    // value `main.c` sees is not known, and an unknown value accuses nothing.
    assert_eq!(lines, vec![9, 10, 15], "{found:?}");
}

#[test]
fn a_structure_whose_definition_is_out_of_reach_is_tracked_whole() {
    let header = "struct point { int x; int y; };\n";
    let user = "int a(void) { struct point p; p.x = 1; return p.y; }\n";
    // A header nothing includes defines nothing for `main.c`, and the
    // structure's members are not told apart.
    let found = findings_in_main(&[("unrelated.h", header), ("main.c", user)], "EXP33-C");
    assert!(found.is_empty(), "{found:?}");
    let missing = format!("#include \"missing.h\"\n{user}");
    let found = findings_in_main(&[("unrelated.h", header), ("main.c", &missing)], "EXP33-C");
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_structure_the_file_never_includes_does_not_bound_its_member() {
    let user = "int f(struct rec *p) { int x = p->len + 1; return x % 7; }\n";
    let elsewhere = "#include <stdint.h>\nstruct rec { uint8_t len; };\n";
    let unresolved = format!("#include \"missing.h\"\n{user}");
    let included = format!("#include \"rec.h\"\n{user}");
    // Behind an include that resolves to no file, the structure is unknown:
    // `other.c` is no header this file can include.
    let found = findings_in_main(
        &[("other.c", elsewhere), ("main.c", &unresolved)],
        "INT10-C",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    // A header nothing includes defines nothing for `main.c`.
    let found = findings_in_main(&[("unrelated.h", elsewhere), ("main.c", user)], "INT10-C");
    assert_eq!(found.len(), 1, "{found:?}");
    // Included, it bounds the member, and `x` is positive.
    let found = findings_in_main(&[("rec.h", elsewhere), ("main.c", &included)], "INT10-C");
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_header_member_as_wide_as_int_is_no_bound_on_arithmetic_in_int() {
    // `s->length + 1` overflows at `INT_MAX`: the member's type range is no
    // bound on the arithmetic it is done in.
    let found = findings_in_main(
        &[
            (
                "o.h",
                "typedef struct Obj { char *bytes; int length; } Obj;\n",
            ),
            (
                "main.c",
                "#include <string.h>\n#include \"o.h\"\n\
                 void f(Obj *d, Obj *s) { memcpy(d->bytes, s->bytes, s->length + 1); }\n",
            ),
        ],
        "INT32-C",
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn a_product_of_narrow_header_members_is_still_checked_in_int() {
    // Bounded, the members still multiply in int: four `uint8_t` or two
    // `uint16_t` exceed INT_MAX, one `uint8_t` squared does not.
    let found = findings_in_main(
        &[
            (
                "rec.h",
                "#include <stdint.h>\nstruct rec { uint8_t u8; uint16_t w; };\n",
            ),
            (
                "main.c",
                "#include <stdlib.h>\n#include \"rec.h\"\n\
                 void *a(struct rec *p) { return malloc(p->u8 * p->u8); }\n\
                 void *b(struct rec *p) { return malloc(p->u8 * p->u8 * p->u8 * p->u8); }\n\
                 void *c(struct rec *p) { return malloc(p->w * p->w); }\n",
            ),
        ],
        "INT32-C",
    );
    let lines: Vec<u64> = found.iter().filter_map(|v| v["line"].as_u64()).collect();
    assert_eq!(lines, [4, 5], "{found:?}");
}

#[test]
fn a_remainder_is_typed_through_the_types_the_file_sees() {
    // A width typed in a header: the product of a `uint16_t` and an
    // `unsigned` is unsigned, so its remainder by 8 is in [0, 7].
    let glyph = [
        (
            "glyph.h",
            "#include <stdint.h>\nstruct glyph { uint16_t width; unsigned char *bitmap; };\n",
        ),
        (
            "main.c",
            "#include \"glyph.h\"\n\
             unsigned f(struct glyph *src, unsigned i)\n\
             { unsigned bit = (src->width * i) % 8; return 1u << bit; }\n",
        ),
    ];
    assert!(findings_in_main(&glyph, "INT34-C").is_empty());
    let shift = "unsigned f(U x) { int s = x % 8; return 1u << s; }\n";
    let agreed = format!("typedef unsigned U;\n{shift}");
    assert!(findings_in_main(&[("main.c", &agreed)], "INT34-C").is_empty());
    // Where `U` is `long long`, `x % 8` may be negative.
    let per_arm =
        format!("#ifdef A\ntypedef unsigned U;\n#else\ntypedef long long U;\n#endif\n{shift}");
    assert_eq!(
        findings_in_main(&[("main.c", &per_arm)], "INT34-C").len(),
        1
    );
}

#[test]
fn a_remainder_of_a_member_is_typed_only_by_the_definitions_the_file_sees() {
    // `struct rec` is unsigned only in another file, or in a header nothing
    // includes: in main.c `p->len` is not known to be unsigned, so the
    // remainder may be negative and the shift by it is reported.
    let shift = "int g(struct rec *p) { int r = p->len % 8; return 1u << r; }\n";
    let other_file = [
        ("zz.c", "struct rec { unsigned len; };\n".to_string()),
        ("main.c", format!("struct rec;\n{shift}")),
    ];
    let unresolved = [
        ("zz.h", "struct rec { unsigned len; };\n".to_string()),
        ("main.c", format!("#include \"missing.h\"\n{shift}")),
    ];
    for files in [&other_file, &unresolved] {
        let files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (*n, t.as_str())).collect();
        assert_eq!(findings_in_main(&files, "INT34-C").len(), 1);
    }
}

#[test]
fn a_typedef_name_that_is_also_another_structure_s_tag_is_not_read_as_the_tag() {
    // `R` is `struct other`, whose `len` is an `int`; the tag `struct R`
    // beside it does not bound `p->len`.
    let header = "#include <stdint.h>\n\
                  struct other { int len; };\n\
                  typedef struct other R;\n\
                  struct R { uint8_t len; };\n";
    let main = "#include \"t.h\"\n\
                int g(R *p) { int x = p->len + 1; return x % 7; }\n";
    assert_eq!(
        findings_in_main(&[("t.h", header), ("main.c", main)], "INT10-C").len(),
        1
    );
}

#[test]
fn a_pointer_or_array_typedef_naming_another_structure_is_not_read_as_the_tag() {
    // `R` is a pointer to, or an array of, `struct other`, whose `len` is
    // an `int`; the tag `struct R` beside it does not type `p->len`.
    let header = |typedef: &str| {
        format!(
            "#include <stdint.h>\nstruct other {{ int len; }};\n{typedef}\n\
             struct R {{ uint8_t len; }};\n"
        )
    };
    let sum = "#include \"t.h\"\nint g(R p) { int x = p->len + 1; return x % 7; }\n";
    let shift = "#include \"t.h\"\nint g(R p) { int r = p->len % 8; return 1u << r; }\n";
    for (typedef, main, rule) in [
        ("typedef struct other *R;", sum, "INT10-C"),
        ("typedef struct other R[1];", sum, "INT10-C"),
        ("typedef struct other *R;", shift, "INT34-C"),
    ] {
        let header = header(typedef);
        assert_eq!(
            findings_in_main(&[("t.h", &header), ("main.c", main)], rule).len(),
            1,
            "{typedef} {rule}"
        );
    }
    // A typedef name that is its own record's still reads the record.
    let main = "#include \"t.h\"\nint g(R *p) { int x = p->len + 1; return x % 7; }\n";
    for header in [
        "#include <stdint.h>\ntypedef struct R R;\nstruct R { uint8_t len; };\n",
        "#include <stdint.h>\ntypedef struct { uint8_t len; } R;\n",
    ] {
        assert!(findings_in_main(&[("t.h", header), ("main.c", main)], "INT10-C").is_empty());
    }
}

#[test]
fn a_name_a_record_in_one_arm_and_a_pointer_in_another_is_read_by_its_operator() {
    // `p->len` on an `R p` compiles only where `R` is the pointer, and
    // there reads an `int`; `p.len` compiles only where `R` is the record.
    let arms = |other: &str| {
        format!(
            "#include <stdint.h>\nstruct other {{ int len; }};\n#ifdef A\n\
             typedef struct R R;\n#else\n{other}\n#endif\n\
             struct R {{ uint8_t len; }};\n"
        )
    };
    let arrow = "#include \"t.h\"\nint g(R p) { int x = p->len + 1; return x % 7; }\n";
    let dot = "#include \"t.h\"\nint g(R p) { int x = p.len + 1; return x % 7; }\n";
    for other in [
        "typedef struct other *R;",
        "typedef struct other R[1];",
        "typedef struct { int len; } *R;",
    ] {
        let header = arms(other);
        assert_eq!(
            findings_in_main(&[("t.h", &header), ("main.c", arrow)], "INT10-C").len(),
            1,
            "{other}"
        );
    }
    let header = arms("typedef struct other *R;");
    assert!(findings_in_main(&[("t.h", &header), ("main.c", dot)], "INT10-C").is_empty());
    // The pointer only a Windows build declares is the build that compiles.
    let header = "#include <stdint.h>\nstruct other { int len; };\n#ifdef _WIN32\n\
                  typedef struct other *R;\n#endif\nstruct R { uint8_t len; };\n";
    assert_eq!(
        findings_in_main(&[("t.h", header), ("main.c", arrow)], "INT10-C").len(),
        1
    );
    // The two definitions in two headers a computed include chooses between.
    let files = [
        (
            "t.h",
            "#include <stdint.h>\n#include CFG\nstruct R { uint8_t len; };\n",
        ),
        ("a.h", "typedef struct R R;\n"),
        (
            "b.h",
            "struct other { int len; };\ntypedef struct other *R;\n",
        ),
        ("main.c", arrow),
    ];
    assert_eq!(findings_in_main(&files, "INT10-C").len(), 1);
}

#[test]
fn an_alias_only_a_computed_include_supplies_still_refutes_the_tag() {
    // `R` exists only where `CFG` names a.h, and there it is `struct other`.
    let files = [
        (
            "t.h",
            "#include <stdint.h>\n#include CFG\nstruct R { uint8_t len; };\n",
        ),
        (
            "a.h",
            "struct other { int len; };\ntypedef struct other R;\n",
        ),
        (
            "main.c",
            "#include \"t.h\"\nint g(R *p) { int x = p->len + 1; return x % 7; }\n",
        ),
    ];
    assert_eq!(findings_in_main(&files, "INT10-C").len(), 1);
}

#[test]
fn fio21_does_not_report_an_open_of_a_buffer_overwritten_after_its_temporary_name() {
    // `tmpnam(buf)` itself is reported (form a); the opens are judged by
    // what `buf` holds when they run. After `strcpy`/`snprintf` that is no
    // longer the generated name, nor after `getcwd`/`realpath` fill it; an
    // overwrite some path skips, or a call
    // that only reads the buffer (`puts`), leaves it reaching the open.
    let src_text = "#include <fcntl.h>\n\
                    #include <stdio.h>\n\
                    #include <string.h>\n\
                    void copied(void) {\n\
                    \x20   char buf[64];\n\
                    \x20   tmpnam(buf);\n\
                    \x20   strcpy(buf, \"/home/u/out\");\n\
                    \x20   int fd = open(buf, O_WRONLY | O_CREAT, 0600);\n\
                    \x20   (void)fd;\n\
                    }\n\
                    void printed(int n) {\n\
                    \x20   char buf[64];\n\
                    \x20   tmpnam(buf);\n\
                    \x20   snprintf(buf, sizeof buf, \"/home/u/out%d\", n);\n\
                    \x20   FILE *fp = fopen(buf, \"w\");\n\
                    \x20   (void)fp;\n\
                    }\n\
                    void copied_on_one_path(int c) {\n\
                    \x20   char buf[64];\n\
                    \x20   tmpnam(buf);\n\
                    \x20   if (c)\n\
                    \x20       strcpy(buf, \"/home/u/out\");\n\
                    \x20   int fd = open(buf, O_WRONLY | O_CREAT, 0600);\n\
                    \x20   (void)fd;\n\
                    }\n\
                    void only_read(void) {\n\
                    \x20   char buf[64];\n\
                    \x20   tmpnam(buf);\n\
                    \x20   puts(buf);\n\
                    \x20   int fd = open(buf, O_WRONLY | O_CREAT, 0600);\n\
                    \x20   (void)fd;\n\
                    }\n\
                    void cwd(void) {\n\
                    \x20   char buf[64];\n\
                    \x20   tmpnam(buf);\n\
                    \x20   getcwd(buf, sizeof buf);\n\
                    \x20   int fd = open(buf, O_WRONLY | O_CREAT, 0600);\n\
                    \x20   (void)fd;\n\
                    }\n\
                    void resolved(const char *p) {\n\
                    \x20   char buf[4096];\n\
                    \x20   tmpnam(buf);\n\
                    \x20   realpath(p, buf);\n\
                    \x20   FILE *fp = fopen(buf, \"w\");\n\
                    \x20   (void)fp;\n\
                    }\n";
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("overwritten.c");
    std::fs::write(&src, src_text).unwrap();
    for preset in ["default", "strict"] {
        let out = dir.path().join(format!("{preset}.json"));
        let (code, _, stderr) = run_aurora_lint(&[
            src.to_str().unwrap(),
            "--rules",
            "FIO21-C",
            "--profile",
            preset,
            "-e",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "{preset}: {stderr}");
        let violations: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        let mut lines: Vec<u64> = violations
            .iter()
            .map(|v| v["line"].as_u64().unwrap())
            .collect();
        lines.sort_unstable();
        assert_eq!(
            lines,
            [6, 13, 20, 23, 28, 30, 35, 42],
            "{preset}: {violations:?}"
        );
    }
}

#[test]
fn a_finding_names_what_it_names_in_one_order_in_every_run() {
    // Each process seeds its hash sets differently, so only separate runs
    // show an order that comes from iterating one: in the names a message
    // lists, the one a line reports, or whether a deep macro is valued.
    let rules = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/rules/cert_c");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    for (rule, fixture, expected) in [
        (
            "EXP30-C",
            "EXP/EXP30-C/tests/fail/several_variables_modified_and_read_in_one_expression.c",
            &["10:", "16:"][..],
        ),
        (
            "API07-C",
            "API/API07-C/tests/fail/two_void_pointers_confused_on_one_line.c",
            &["14:"][..],
        ),
        (
            "WIN00-C",
            "WIN/WIN00-C/tests/fail/flags_through_a_long_chain_of_macros_without_search_path.c",
            &["23:"][..],
        ),
    ] {
        let fixture = rules.join(fixture);
        // EXP30-C is withheld from the default manifest, so it runs from
        // one that enables it.
        let manifest = fixtures().join("manifest_exp30.toml");
        let findings = || {
            let mut args = vec![
                fixture.to_str().unwrap(),
                "--rules",
                rule,
                "-e",
                out.to_str().unwrap(),
            ];
            if rule == "EXP30-C" {
                args.extend(["--manifest", manifest.to_str().unwrap()]);
            }
            let (code, _, stderr) = run_aurora_lint(&args);
            assert_eq!(code, 0, "{rule}: {stderr}");
            let violations: Vec<serde_json::Value> =
                serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
            violations
                .iter()
                .map(|v| format!("{}:{} {}", v["line"], v["column"], v["message"]))
                .collect::<Vec<_>>()
        };
        let first = findings();
        for line in expected {
            assert!(
                first.iter().any(|f| f.starts_with(line)),
                "{rule}: {first:?}"
            );
        }
        if rule == "API07-C" {
            // The confusion written first on the line, not the first name.
            assert!(first.iter().any(|f| f.contains("'wide'")), "{first:?}");
        }
        if rule == "EXP30-C" {
            assert!(
                first.iter().filter(|f| f.contains("'i', 'j', 'k'")).count() >= 2,
                "{first:?}"
            );
        }
        for _ in 0..7 {
            assert_eq!(findings(), first, "{rule}");
        }
    }
}

// ─── Export formats ──────────────────────────────────────────────────────────

#[test]
fn removed_per_rule_keys_warn_and_still_load() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        fixtures()
            .join("manifest_removed_keys.toml")
            .to_str()
            .unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    for key in ["category", "cert_id", "parameters"] {
        assert!(
            stderr.contains(&format!("Warning: ignoring `{key}` for rule MSC04-C")),
            "expected a warning naming `{key}` and the rule, stderr: {stderr}"
        );
    }

    // The rest of the manifest still applies: MSC04-C runs and reports.
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert_eq!(violations.len(), 1);
}

#[test]
fn export_json_structure() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert_eq!(violations.len(), 1);

    let v = &violations[0];
    assert_eq!(v["tool"], "aurora-lint");
    assert_eq!(v["rule_id"], "MSC04-C");
    assert_eq!(v["line"], 1);
    assert_eq!(v["severity"], "Medium");
    assert!(v["message"].as_str().unwrap().contains("infinite"));
}

#[test]
fn export_json_empty_for_clean_file() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("clean.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(violations.is_empty());
}

#[test]
fn export_rejects_spreadsheet_formats() {
    // CSV/XLSX are derived from SARIF by scripts/sarif_convert.py, not
    // written by the tool; the error has to say so rather than silently
    // falling back to some other format.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.csv");
    let (code, _, stderr) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("sarif_convert.py"), "stderr: {stderr}");
    assert!(!out.exists());
}

#[test]
fn export_sarif_structure() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.sarif");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let sarif: serde_json::Value = serde_json::from_str(&content).unwrap();

    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["$schema"].as_str().unwrap().contains("sarif"));

    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "aurora-lint");

    let results = &run["results"];
    assert_eq!(results.as_array().unwrap().len(), 1);
    assert_eq!(results[0]["ruleId"], "MSC04-C");

    // The report stands alone: the rule's own description (not a finding's
    // message), the flagged source line, and a content hash of its file.
    let rule = &run["tool"]["driver"]["rules"][0];
    assert_ne!(
        rule["shortDescription"]["text"],
        results[0]["message"]["text"]
    );
    assert_ne!(rule["shortDescription"]["text"], "Unknown rule");

    let location = &results[0]["locations"][0]["physicalLocation"];
    let source = std::fs::read_to_string(fixtures().join("violation.c")).unwrap();
    assert_eq!(
        location["region"]["snippet"]["text"],
        source.lines().next().unwrap().trim()
    );
    let index = location["artifactLocation"]["index"].as_u64().unwrap() as usize;
    let sha = run["artifacts"][index]["hashes"]["sha-256"]
        .as_str()
        .unwrap();
    assert_eq!(sha.len(), 64);
}

/// A rule in the report carries its verified CWE ids, the `[references].cwe`
/// list in its TOML, as `external/cwe/cwe-NNN` tags, which code-scanning tools
/// and CWE-scored benchmarks read; none of its unverified `related_cwe`. The
/// expectation is read from the rule's TOML, so the test follows the mapping.
#[test]
fn sarif_rules_carry_their_verified_cwes_as_tags() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("calls_system.c");
    std::fs::write(
        &src,
        "#include <stdlib.h>\nint main(void) { return system(\"ls\"); }\n",
    )
    .unwrap();
    let out = dir.path().join("out.sarif");
    let (code, _, stderr) = run_aurora_lint(&[
        src.to_str().unwrap(),
        "--rules",
        "ENV33-C",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let rule = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "ENV33-C")
        .unwrap_or_else(|| panic!("no ENV33-C rule entry: {sarif}"))
        .clone();

    let manifest =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/rules/cert_c/ENV/ENV33-C/ENV33-C.toml");
    let toml_value: toml::Value =
        toml::from_str(&std::fs::read_to_string(manifest).unwrap()).unwrap();
    let numbers = |key: &str| -> Vec<u32> {
        let mut n: Vec<u32> = toml_value["references"][key]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap()["CWE-".len()..].parse().unwrap())
            .collect();
        n.sort_unstable();
        n
    };
    let tag = |n: &u32| format!("external/cwe/cwe-{n:03}");
    let expected: Vec<String> = numbers("cwe").iter().map(tag).collect();
    assert!(!expected.is_empty(), "ENV33-C lists no verified CWE");
    assert_eq!(
        rule["properties"]["tags"],
        serde_json::json!(expected),
        "{rule}"
    );
    let tags = rule["properties"]["tags"].as_array().unwrap();
    for related in numbers("related_cwe") {
        assert!(
            !tags.contains(&serde_json::json!(tag(&related))),
            "unverified related CWE-{related} was tagged: {rule}"
        );
    }
}

/// A suggestion is prose with no edit to apply, so it is a property: SARIF
/// 2.1.0 requires every `fixes` entry to carry `artifactChanges`, and one
/// without them fails the whole log against the schema.
#[test]
fn sarif_carries_a_suggestion_as_a_property_not_a_fix() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.sarif");
    let (code, _, stderr) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let result = &sarif["runs"][0]["results"][0];
    assert!(result.get("fixes").is_none(), "{result}");
    assert!(
        result["properties"]["suggestion"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "{result}"
    );
}

/// The parts of SARIF 2.1.0 a result's shape can break, checked on every
/// result of several rules' fixtures: no `fixes` (no rule gives the edits
/// one needs), and a region's line and column, which start at 1 and are
/// always given. A region with no column, the export's answer to a column
/// of 0, is checked in `export::sarif`'s own tests.
/// `scripts/test_sarif_schema.py` validates against the whole schema where
/// `jsonschema` is installed.
#[test]
fn every_sarif_result_keeps_to_the_schema_s_fixes_and_region_bounds() {
    let rules = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/rules/cert_c");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.sarif");
    for tree in [
        "MSC/MSC04-C/tests",
        "DCL/DCL05-C/tests",
        "CONC/CON03-C/tests",
        "FIO/FIO13-C/tests",
    ] {
        let (_, _, stderr) = run_aurora_lint(&[
            rules.join(tree).to_str().unwrap(),
            "-e",
            out.to_str().unwrap(),
        ]);
        let sarif: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&out).unwrap_or_else(|e| panic!("{tree}: {e}: {stderr}")),
        )
        .unwrap();
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert!(!results.is_empty(), "{tree}: no results");
        for result in results {
            assert!(result.get("fixes").is_none(), "{tree}: {result}");
            let region = &result["locations"][0]["physicalLocation"]["region"];
            assert!(region["startLine"].as_u64() >= Some(1), "{tree}: {result}");
            assert!(
                region["startColumn"].as_u64() >= Some(1),
                "{tree}: {result}"
            );
        }
    }
}

/// A finding's column counts the line's UTF-8 bytes as the scan decoded it.
/// SARIF declares `columnKind` `utf16CodeUnits` and converts to it from the
/// line the export decodes the same way, so a viewer lands on the construct
/// past non-ASCII text whatever the file's encoding; JSON keeps the byte
/// column.
#[test]
fn sarif_gives_columns_in_utf16_code_units_and_json_in_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let text = |comment: &str| {
        format!(
            "#include <stdlib.h>\nvoid f(void) {{\n    \
             char *p = malloc(10); /* \u{e9} */ free(p); /* {comment} */ free(p);\n}}\n"
        )
    };
    // 'é' is two bytes and one unit, the emoji four bytes and two units, so
    // the second free() starts at byte column 56 and unit column 53. A
    // Latin-1 'é' is one byte in the file and two decoded, as UTF-16 text is
    // decoded before the scan reads it, and a BOM is no column at all.
    let utf8 = text("\u{1F600}");
    let mut with_bom = b"\xEF\xBB\xBF".to_vec();
    with_bom.extend(utf8.as_bytes());
    let latin1: Vec<u8> = text("\u{e9}").chars().map(|c| c as u8).collect();
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(utf8.encode_utf16().flat_map(u16::to_le_bytes));
    for (name, bytes, json_column, sarif_column) in [
        ("utf8.c", utf8.into_bytes(), 56, 53),
        ("bom.c", with_bom, 56, 53),
        ("latin1.c", latin1, 54, 52),
        ("utf16.c", utf16, 56, 53),
    ] {
        let source = dir.path().join(name);
        std::fs::write(&source, bytes).unwrap();
        let report = |export: &str| {
            let out = dir.path().join(export);
            let (_, _, stderr) = run_aurora_lint(&[
                source.to_str().unwrap(),
                "-m",
                fixtures().join("manifest_mem30.toml").to_str().unwrap(),
                "-e",
                out.to_str().unwrap(),
            ]);
            serde_json::from_str::<serde_json::Value>(
                &std::fs::read_to_string(&out).unwrap_or_else(|e| panic!("{name}: {e}: {stderr}")),
            )
            .unwrap()
        };
        let json = report("out.json");
        let finding = json
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["rule_id"] == "MEM30-C")
            .unwrap_or_else(|| panic!("{name}: {json}"));
        assert_eq!(
            (finding["line"].as_u64(), finding["column"].as_u64()),
            (Some(3), Some(json_column)),
            "{name}"
        );

        let sarif = report("out.sarif");
        let run = &sarif["runs"][0];
        assert_eq!(run["columnKind"], "utf16CodeUnits");
        let result = run["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["ruleId"] == "MEM30-C")
            .unwrap_or_else(|| panic!("{name}: {sarif}"));
        let region = &result["locations"][0]["physicalLocation"]["region"];
        assert_eq!(
            (region["startLine"].as_u64(), region["startColumn"].as_u64()),
            (Some(3), Some(sarif_column)),
            "{name}: {result}"
        );
    }
}

/// A header the scan cannot find is loud: one stderr line by default, every
/// row with -v, a SARIF note that leaves the run successful, and the whole
/// report with --report-headers. None of it changes a finding.
#[test]
fn missing_headers_are_reported_on_stderr_in_sarif_and_on_request() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("proj");
    let sys = dir.path().join("sys");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::create_dir_all(&sys).unwrap();
    std::fs::write(sys.join("lib.h"), "int lib_init(void);\n").unwrap();
    std::fs::write(
        proj.join("main.c"),
        "#include <lib.h>\n#include <missing_dep.h>\nint main(void) { return lib_init(); }\n",
    )
    .unwrap();
    let sarif = dir.path().join("out.sarif");
    let report = dir.path().join("headers.json");
    let manifest = manifest_msc04();
    let base = [
        proj.to_str().unwrap(),
        "-d",
        proj.to_str().unwrap(),
        "-I",
        sys.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
    ];

    let (code, _, stderr) = run_aurora_lint(&base);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stderr.contains(
            "Headers: 1 #include'd header(s) not found (1 named by project files, 0 only by \
             system headers): missing_dep.h. Declarations and macros they would supply were \
             not seen"
        ),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("unresolved #include"),
        "rows only with -v: {stderr}"
    );

    let mut args = base.to_vec();
    args.extend([
        "-v",
        "-e",
        sarif.to_str().unwrap(),
        "--report-headers",
        report.to_str().unwrap(),
    ]);
    let (code, _, stderr) = run_aurora_lint(&args);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stderr.contains("unresolved #include <missing_dep.h> from "),
        "{stderr}"
    );

    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif).unwrap()).unwrap();
    let run = &sarif["runs"][0];
    let invocation = &run["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], true);
    let notes = invocation["toolExecutionNotifications"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["level"], "note");
    assert_eq!(
        notes[0]["descriptor"]["id"],
        "aurora-lint/headers-not-found"
    );
    let headers = &run["properties"]["aurora-lint/headers"];
    assert_eq!(headers["unresolved"][0]["spelling"], "missing_dep.h");
    assert_eq!(headers["outsideHeaderCount"], 1);

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(report["unresolved"][0]["line"], 2);
    assert_eq!(
        report["outside_headers"][0]["sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
}

/// A header the scan refuses, found through an absolute `-I`, is named
/// relative to the current directory in the stderr line, the header report
/// and the SARIF notification, and a search directory spelled with `..` is
/// resolved before it is shown: back into the tree it is relative, out of it
/// it stays as written.
#[test]
fn a_refused_header_and_a_dotted_search_path_are_shown_relative_to_the_tree() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::create_dir_all(proj.join("inc")).unwrap();
    std::fs::create_dir_all(dir.path().join("other")).unwrap();
    std::fs::write(
        proj.join("src/main.c"),
        "#include <big.h>\nint main(void) { return 0; }\n",
    )
    .unwrap();
    // Over the 1 MiB --max-file-size below, so it is refused.
    std::fs::write(proj.join("inc/big.h"), "x".repeat(1_200_000)).unwrap();
    let inc = proj.join("inc");
    let back_in = format!("{}/../proj/inc", proj.display());
    let out_of = format!("{}/../other", proj.display());
    let manifest = manifest_msc04();
    let output = Command::new(aurora_lint_bin())
        .current_dir(&proj)
        .args([
            "src",
            "-I",
            inc.to_str().unwrap(),
            "-I",
            &back_in,
            "-I",
            &out_of,
            "-m",
            manifest.to_str().unwrap(),
            "--max-file-size",
            "1",
            "-e",
            "out.sarif",
            "--report-headers",
            "headers.json",
        ])
        .output()
        .expect("failed to execute aurora-lint");
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(output.status.code(), Some(3), "incomplete: {stderr}");
    assert!(
        stderr.contains("input skipped (too large): inc/big.h:"),
        "{stderr}"
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(proj.join("headers.json")).unwrap()).unwrap();
    assert_eq!(report["refused"][0]["path"], "inc/big.h", "{report}");
    assert_eq!(
        report["search_paths"],
        serde_json::json!(["inc", "inc", out_of]),
        "{report}"
    );
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(proj.join("out.sarif")).unwrap()).unwrap();
    let notes = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    let uris: Vec<&str> = notes
        .iter()
        .filter_map(|n| n["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].as_str())
        .collect();
    assert_eq!(uris, ["inc/big.h"], "{notes:?}");
}

/// The same tree checked out in two places, each scanned from its own root,
/// writes byte-identical SARIF, header report and -v listing: a path under
/// the current directory is given relative to it, as text output gives
/// finding paths, and one outside it (a host's system header directory) as
/// it is.
#[test]
fn the_header_report_does_not_depend_on_where_the_tree_is_checked_out() {
    let dir = tempfile::tempdir().unwrap();
    let sys = dir.path().join("sys");
    std::fs::create_dir_all(&sys).unwrap();
    std::fs::write(
        sys.join("lib.h"),
        "#include <libdep.h>\nint lib_init(void);\n",
    )
    .unwrap();
    let manifest = manifest_msc04();
    let outputs = |checkout: &Path| {
        std::fs::create_dir_all(checkout.join("src")).unwrap();
        std::fs::create_dir_all(checkout.join("inc")).unwrap();
        std::fs::write(
            checkout.join("src/main.c"),
            "#include \"generated.h\"\n#include <local.h>\n#include <lib.h>\n\
             int main(void) { return lib_init(); }\n",
        )
        .unwrap();
        std::fs::write(checkout.join("inc/local.h"), "#include \"config.h\"\n").unwrap();
        // One search directory spelled relative, one absolute, as a compile
        // database spells them.
        let inc = checkout.join("inc");
        let output = Command::new(aurora_lint_bin())
            .current_dir(checkout)
            .args([
                "src",
                "-I",
                "inc",
                "-I",
                inc.to_str().unwrap(),
                "-I",
                sys.to_str().unwrap(),
                "-m",
                manifest.to_str().unwrap(),
                "-v",
                "-e",
                "out.sarif",
                "--report-headers",
                "headers.json",
            ])
            .output()
            .expect("failed to execute aurora-lint");
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        (
            std::fs::read_to_string(checkout.join("out.sarif")).unwrap(),
            std::fs::read_to_string(checkout.join("headers.json")).unwrap(),
            stderr,
        )
    };
    let first = outputs(&dir.path().join("a/proj"));
    let second = outputs(&dir.path().join("b/elsewhere/proj"));
    assert_eq!(first.0, second.0, "SARIF");
    assert_eq!(first.1, second.1, "header report");
    assert_eq!(first.2, second.2, "-v listing");

    let sarif: serde_json::Value = serde_json::from_str(&first.0).unwrap();
    let headers = &sarif["runs"][0]["properties"]["aurora-lint/headers"];
    let includers: Vec<&str> = headers["unresolved"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["includer"].as_str().unwrap())
        .collect();
    let sys_header = sys.join("lib.h").canonicalize().unwrap();
    assert_eq!(
        includers,
        ["inc/local.h", "src/main.c", sys_header.to_str().unwrap()],
        "{headers}"
    );
    assert_eq!(headers["searchPaths"][1], "inc", "{headers}");
    let report: serde_json::Value = serde_json::from_str(&first.1).unwrap();
    let local = report["outside_headers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["path"] == "inc/local.h")
        .unwrap_or_else(|| panic!("{report}"));
    assert_eq!(local["sha256"].as_str().unwrap().len(), 64);
    assert!(
        first
            .2
            .contains("unresolved #include \"generated.h\" from src/main.c:1"),
        "{}",
        first.2
    );
}

/// A finding of a rule that reads header-supplied facts, in a file whose
/// includes reach a header a project file names and the scan could not find,
/// says it may depend on it; one whose project includes all resolved carries
/// no marker, even though a system header it includes names a `bits/` header
/// the scan could not find either. That miss is counted apart on stderr.
#[test]
fn a_finding_that_may_depend_on_a_missing_header_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("proj");
    let sys = dir.path().join("sys");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::create_dir_all(&sys).unwrap();
    std::fs::write(
        sys.join("lib.h"),
        "#include <bits/libc-header-start.h>\nint lib_init(void);\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("a.c"),
        "#include <lib.h>\n#include <missing_dep.h>\n\
         int main(void) { lib_init(); return dep_init(); }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("b.c"),
        "#include <lib.h>\nint b(void) { return other_undeclared(); }\n",
    )
    .unwrap();
    let manifest = manifest_dcl31();
    let json = dir.path().join("out.json");
    let sarif = dir.path().join("out.sarif");
    for out in [&json, &sarif] {
        let (code, _, stderr) = run_aurora_lint(&[
            proj.to_str().unwrap(),
            "-d",
            proj.to_str().unwrap(),
            "-I",
            sys.to_str().unwrap(),
            "-m",
            manifest.to_str().unwrap(),
            "-e",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(
            stderr.contains(
                "Headers: 1 #include'd header(s) not found (1 named by project files, 0 only by \
                 system headers): missing_dep.h."
            ),
            "stderr: {stderr}"
        );
        assert!(
            stderr.contains(
                "Not counted: 1 from the compiler's built-in and multiarch directories, which \
                 the scan searches only with --system-includes (bits/libc-header-start.h)."
            ),
            "stderr: {stderr}"
        );
    }

    let rows: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    let marker = |file: &str| {
        let row = rows
            .iter()
            .find(|r| r["file"].as_str().unwrap().ends_with(file))
            .unwrap_or_else(|| panic!("no finding in {file}: {rows:?}"));
        assert_eq!(row["rule_id"], "DCL31-C");
        row.get("missing_headers").cloned()
    };
    assert_eq!(marker("a.c"), Some(serde_json::json!(["missing_dep.h"])));
    assert_eq!(marker("b.c"), None);

    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif).unwrap()).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let a = results
        .iter()
        .find(|r| {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .ends_with("a.c")
        })
        .unwrap();
    assert_eq!(
        a["properties"]["missingHeaders"],
        serde_json::json!(["missing_dep.h"])
    );
}

/// A finding whose line spells a macro only a header outside the project
/// defines names that macro and the header (the libtomcrypt `XFREE` shape).
#[test]
fn a_finding_names_the_outside_header_a_macro_on_its_line_came_from() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("proj");
    let sys = dir.path().join("sys");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::create_dir_all(&sys).unwrap();
    std::fs::write(sys.join("tomcustom.h"), "#define XFREE free\n").unwrap();
    std::fs::write(
        proj.join("glue.c"),
        "#include <stdlib.h>\n#include <tomcustom.h>\n\
         void release(void) {\n    char *p = malloc(4);\n    XFREE(p);\n    XFREE(p);\n}\n",
    )
    .unwrap();
    let json = dir.path().join("out.json");
    let (code, stdout, stderr) = run_aurora_lint(&[
        proj.to_str().unwrap(),
        "-d",
        proj.to_str().unwrap(),
        "-I",
        sys.to_str().unwrap(),
        "--rules",
        "MEM30-C",
        "-v",
        "-e",
        json.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let header = std::fs::canonicalize(sys.join("tomcustom.h")).unwrap();
    let expected = format!("XFREE ({})", header.display());
    assert!(
        stdout.contains(&format!(
            "note: uses macro(s) defined only outside the project: {expected}"
        )),
        "stdout: {stdout}"
    );
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    let double_free = rows
        .iter()
        .find(|r| r["rule_id"] == "MEM30-C" && r["line"] == 6)
        .unwrap_or_else(|| panic!("no MEM30-C at line 6: {rows:?}"));
    assert_eq!(double_free["harvested_from"], serde_json::json!([expected]));
}

// ─── Policy and environment settings ─────────────────────────────────────────

/// Export `violation.c` as SARIF with `args` appended; return the run's
/// recorded settings block.
fn sarif_settings(manifest: &std::path::Path, args: &[&str]) -> serde_json::Value {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.sarif");
    let mut all = vec![
        fixtures().join("violation.c").to_str().unwrap().to_string(),
        "-m".to_string(),
        manifest.to_str().unwrap().to_string(),
        "-e".to_string(),
        out.to_str().unwrap().to_string(),
    ];
    all.extend(args.iter().map(|a| a.to_string()));
    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    let (code, _, stderr) = run_aurora_lint(&refs);
    assert_eq!(code, 0, "stderr: {stderr}");
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    sarif["runs"][0]["properties"]["aurora-lint/settings"].clone()
}

/// A scan of one unchecked `fopen` with only ERR33-C enabled, under `profile`:
/// its exit code, stdout and SARIF settings.
fn err33_scan(profile: &str) -> (i32, String, serde_json::Value) {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("a.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\nvoid f(void) { fopen(\"x\", \"r\"); }\n",
    )
    .unwrap();
    let manifest = dir.path().join("m.toml");
    std::fs::write(
        &manifest,
        "[metadata]\nname = \"t\"\nversion = \"1\"\ncert_version = \"2016\"\n\n\
         [rules.cert_c.ERR33-C]\nenabled = true\n",
    )
    .unwrap();
    let out = dir.path().join("out.sarif");
    let (code, stdout, stderr) = run_aurora_lint(&[
        src.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "--profile",
        profile,
        "--libc",
        "glibc",
        "--data-model",
        "lp64",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert!(code == 0 || code == 1, "{stderr}");
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    (code, stdout, sarif["runs"][0].clone())
}

#[test]
fn a_rule_the_policy_declines_does_not_run_and_every_output_says_why() {
    // The default preset reads ERR33-C; pedantic declines it.
    let (_, stdout, run) = err33_scan("default");
    assert!(!run["results"].as_array().unwrap().is_empty(), "{run}");
    assert!(!stdout.contains("Declined by"), "{stdout}");
    assert!(run["properties"]["aurora-lint/settings"]
        .get("declined")
        .is_none());

    let (_, stdout, run) = err33_scan("pedantic");
    assert!(run["results"].as_array().unwrap().is_empty(), "{run}");
    assert!(
        stdout.contains("Declined by the pedantic policy, so not run: ERR33-C"),
        "{stdout}"
    );
    assert!(stdout.contains("  ERR33-C: "), "{stdout}");
    // The settings name every rule the policy declines, whatever this
    // manifest enables, each with its reason.
    let settings = &run["properties"]["aurora-lint/settings"];
    assert_eq!(
        settings["declined_rules"],
        serde_json::json!(["ERR33-C", "FIO30-C", "POS54-C"])
    );
    let err33 = settings["declined"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["rule"] == "ERR33-C")
        .unwrap();
    assert!(
        err33["reason"]
            .as_str()
            .is_some_and(|r| r.contains("pedantic")),
        "{settings}"
    );

    let (code, stdout, stderr) = run_aurora_lint(&[
        "--check-config",
        "--profile",
        "pedantic",
        "--libc",
        "glibc",
        "--data-model",
        "lp64",
        "--rules",
        "ERR33-C",
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with("the pedantic policy declines ERR33-C, which does not run: ")),
        "{stdout}"
    );
}

fn manifest_disabled() -> PathBuf {
    fixtures().join("manifest_disabled.toml")
}

#[test]
fn rules_naming_a_disabled_rule_warns_instead_of_reporting_clean() {
    // The default configuration withholds EXP30-C, with a reason.
    let clean = fixtures().join("clean.c");
    let (code, _, stderr) = run_aurora_lint(&["--rules", "EXP30-C", clean.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    let warning = stderr
        .lines()
        .find(|l| l.starts_with("Warning: --rules names EXP30-C"))
        .unwrap_or_else(|| panic!("{stderr}"));
    assert!(
        warning.contains("which this configuration disables, so it does not run: withheld"),
        "{warning}"
    );
    assert!(
        warning.contains("set `enabled = true` in its [rules.cert_c.EXP30-C] block"),
        "{warning}"
    );

    // Any rule a manifest disables, with or without a reason; an enabled
    // rule named beside them says nothing.
    let (code, _, stderr) = run_aurora_lint(&[
        "--manifest",
        manifest_disabled().to_str().unwrap(),
        "--rules",
        "MSC04-C,DCL31-C,ARR30-C",
        clean.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains(
            "--rules names MSC04-C, which this configuration disables, so it does not run: \
             the project's comment style is checked by its own linter."
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "--rules names DCL31-C, which this configuration disables, so it does not run: \
             (no reason given)."
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("--rules names ARR30-C"), "{stderr}");
}

#[test]
fn rules_naming_a_rule_the_policy_declines_warns_under_each_preset() {
    // Pedantic declines ERR33-C; default and strict run it.
    let clean = fixtures().join("clean.c");
    for (profile, declines) in [("default", false), ("strict", false), ("pedantic", true)] {
        let (code, _, stderr) = run_aurora_lint(&[
            "--profile",
            profile,
            "--libc",
            "glibc",
            "--data-model",
            "lp64",
            "--rules",
            "ERR33-C,ARR30-C",
            clean.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "{profile}: {stderr}");
        let warning = stderr
            .lines()
            .find(|l| l.starts_with("Warning: --rules names ERR33-C"));
        assert_eq!(warning.is_some(), declines, "{profile}: {stderr}");
        if let Some(warning) = warning {
            assert!(
                warning.contains(
                    "which the pedantic policy declines, so it does not run: \
                     Default narrows"
                ),
                "{warning}"
            );
            assert!(
                warning.ends_with("To run it, scan with --policy default or --policy strict."),
                "{warning}"
            );
            assert!(!warning.contains(".."), "{warning}");
        }
        assert!(
            !stderr.contains("--rules names ARR30-C"),
            "{profile}: {stderr}"
        );
    }

    // A rule the default configuration withholds and pedantic declines gets
    // both warnings: enabling it alone would still not run it.
    let (code, _, stderr) = run_aurora_lint(&[
        "--policy",
        "pedantic",
        "--rules",
        "FIO30-C",
        clean.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("--rules names FIO30-C, which this configuration disables"),
        "{stderr}"
    );
    assert!(
        stderr.contains("--rules names FIO30-C, which the pedantic policy declines"),
        "{stderr}"
    );
}

#[test]
fn sarif_marks_each_rule_the_policy_declines_not_enabled_with_its_reason() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.sarif");
    // A file with results, so the declined entries have indices to keep
    // clear of.
    let (code, _, stderr) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "--profile",
        "pedantic",
        "--libc",
        "glibc",
        "--data-model",
        "lp64",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty(), "{sarif}");
    // Every ruleIndex still names its result's rule, and every rule that
    // did not run is listed after the last of them.
    let mut highest = 0;
    for result in results {
        let index = result["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[index]["id"], result["ruleId"], "{result}");
        assert_ne!(rules[index]["defaultConfiguration"]["enabled"], false);
        highest = highest.max(index);
    }
    for (index, rule) in rules.iter().enumerate() {
        if rule["defaultConfiguration"]["enabled"] == false {
            assert!(index > highest, "{} at {index}", rule["id"]);
        }
    }
    let rule = |id: &str| rules.iter().find(|r| r["id"] == id);
    let err33 = rule("ERR33-C").expect("ERR33-C listed");
    assert_eq!(err33["defaultConfiguration"]["enabled"], false);
    assert!(
        err33["properties"]["disabledReason"]
            .as_str()
            .is_some_and(|r| r.starts_with("the pedantic policy declines ERR33-C: ")),
        "{err33}"
    );
    // Still listed once, with the configuration's reason, when it is
    // withheld as well as declined.
    assert_eq!(rules.iter().filter(|r| r["id"] == "FIO30-C").count(), 1);
    // Under a policy that declines nothing, ERR33-C ran and is not listed.
    let (code, _, stderr) = run_aurora_lint(&[
        fixtures().join("clean.c").to_str().unwrap(),
        "--profile",
        "strict",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert!(!rules.iter().any(|r| r["id"] == "ERR33-C"), "{rules:?}");
}

#[test]
fn check_config_lists_each_disabled_rule_with_its_reason() {
    let (code, stdout, stderr) = run_aurora_lint(&[
        "--check-config",
        "--manifest",
        manifest_disabled().to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let disabled: Vec<&str> = stdout
        .lines()
        .filter(|l| l.starts_with("this configuration disables "))
        .collect();
    assert_eq!(
        disabled,
        [
            "this configuration disables DCL31-C, which does not run: (no reason given)",
            "this configuration disables MSC04-C, which does not run: \
             the project's comment style is checked by its own linter",
        ],
        "{stdout}"
    );

    // The default configuration: the withheld rules, and not the tracked
    // rules with no code, which no configuration can run.
    let (code, stdout, stderr) = run_aurora_lint(&["--check-config"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout
            .lines()
            .any(|l| l
                .starts_with("this configuration disables EXP30-C, which does not run: withheld")),
        "{stdout}"
    );
    assert!(
        !stdout.contains("disables ENV04-C"),
        "a tracked rule with no code is listed: {stdout}"
    );
}

#[test]
fn sarif_marks_each_disabled_rule_not_enabled_with_its_reason() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.sarif");
    let (code, _, stderr) = run_aurora_lint(&[
        fixtures().join("clean.c").to_str().unwrap(),
        "--manifest",
        manifest_disabled().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let rule = |id: &str| rules.iter().find(|r| r["id"] == id);
    let msc04 = rule("MSC04-C").expect("MSC04-C listed");
    assert_eq!(msc04["defaultConfiguration"]["enabled"], false);
    assert_eq!(
        msc04["properties"]["disabledReason"],
        "the project's comment style is checked by its own linter"
    );
    assert_ne!(msc04["shortDescription"]["text"], "Unknown rule");
    assert_eq!(
        rule("DCL31-C").expect("DCL31-C listed")["properties"]["disabledReason"],
        "(no reason given)"
    );
    // An enabled rule with no results is not listed, as before.
    assert!(rule("ARR30-C").is_none(), "{rules:?}");
}

#[test]
fn list_rules_json_carries_each_disabled_rule_s_reason() {
    let (code, stdout, stderr) = run_aurora_lint(&[
        "--list-rules",
        "json",
        "--manifest",
        manifest_disabled().to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let listing: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let rules = listing["rules"].as_array().unwrap();
    let rule = |id: &str| {
        rules
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("{id} not listed"))
    };
    assert_eq!(rule("MSC04-C")["enabled"], false);
    assert_eq!(
        rule("MSC04-C")["disabled_reason"],
        "the project's comment style is checked by its own linter"
    );
    // Disabled with no reason: the key is there, and null.
    assert!(rule("DCL31-C")["disabled_reason"].is_null());
    assert!(rule("DCL31-C").get("disabled_reason").is_some());
    // Enabled, or with no block in this configuration: no key.
    assert!(rule("ARR30-C").get("disabled_reason").is_none());
    assert!(rule("STR31-C").get("disabled_reason").is_none());

    // The default configuration gives each withheld rule its reason.
    let (_, stdout, _) = run_aurora_lint(&["--list-rules", "json"]);
    let listing: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let exp30 = listing["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "EXP30-C")
        .unwrap();
    assert!(
        exp30["disabled_reason"]
            .as_str()
            .is_some_and(|r| r.starts_with("withheld until its rewrite")),
        "{exp30}"
    );
}

#[test]
fn check_config_names_the_data_model_and_where_it_came_from() {
    for (args, line) in [
        (vec![], "data model: lp64 (assumed by the preset)"),
        (vec!["--profile", "strict"], "data model: iso (undeclared)"),
        (vec!["--data-model", "ilp32"], "data model: ilp32 (cli)"),
    ] {
        let mut all = vec!["--check-config"];
        all.extend(args);
        let (code, stdout, stderr) = run_aurora_lint(&all);
        assert_eq!(code, 0, "{stderr}");
        assert!(stdout.lines().any(|l| l == line), "{stdout}");
    }
}

#[test]
fn sarif_records_default_settings() {
    let s = sarif_settings(&manifest_msc04(), &[]);
    assert_eq!(s["preset"], "default");
    assert_eq!(s["policy"], "default");
    assert_eq!(s["environment"], "hosted");
    assert_eq!(s["libc"], "iso-posix");
    assert_eq!(s["options"]["assert_is_guard"], true);
    assert_eq!(s["options"]["free_null_is_noop"], true);
    // The hash names the settings: 64 hex characters, stable for equal
    // settings, different for different ones.
    let hash = s["hash"].as_str().unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(sarif_settings(&manifest_msc04(), &[])["hash"], s["hash"]);
    assert_ne!(
        sarif_settings(&manifest_msc04(), &["--profile", "strict"])["hash"],
        s["hash"]
    );
}

#[test]
fn the_pedantic_preset_is_named_in_the_settings_and_the_banner() {
    let s = sarif_settings(&manifest_msc04(), &["--profile", "pedantic"]);
    assert_eq!(s["preset"], "pedantic");
    assert_eq!(s["policy"], "pedantic");
    assert_eq!(s["environment"], "hosted");
    assert_eq!(s["libc"], serde_json::Value::Null);
    assert_eq!(s["libc_declared"], false);
    assert_eq!(s["options"]["trust_noreturn_keyword"], false);
    assert_ne!(
        s["hash"],
        sarif_settings(&manifest_msc04(), &["--profile", "strict"])["hash"]
    );
    let (code, stdout, stderr) = run_aurora_lint(&[
        fixtures().join("repeated_deref.c").to_str().unwrap(),
        "-m",
        fixtures().join("manifest_exp34.toml").to_str().unwrap(),
        "--profile",
        "pedantic",
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("Settings: pedantic preset (policy=pedantic, environment=hosted)"),
        "{stdout}"
    );
    // No library is declared: the scan names the key and the enabled rules
    // whose findings depend on one.
    assert!(
        stderr.contains("warning: the pedantic preset trusts only a declared C library"),
        "{stderr}"
    );
    assert!(stderr.contains("[environment] libc"), "{stderr}");
    assert!(
        stderr.contains("disable the rules whose findings depend on it: EXP34-C."),
        "{stderr}"
    );
    let (code, stdout, stderr) = run_aurora_lint(&[
        "--check-config",
        "-m",
        fixtures().join("manifest_exp34.toml").to_str().unwrap(),
        "--profile",
        "pedantic",
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(stdout.lines().next(), Some("configuration ok"), "{stdout}");
    assert!(
        stderr.starts_with("warning: the pedantic preset"),
        "{stderr}"
    );
    let (code, _stdout, stderr) = run_aurora_lint(&[
        "--check-config",
        "-m",
        fixtures().join("manifest_exp34.toml").to_str().unwrap(),
        "--profile",
        "pedantic",
        "--libc",
        "newlib-nano",
    ]);
    assert_eq!(code, 0, "{stderr}");
    // The library is declared; the data model is not, and pedantic says so.
    assert!(
        stderr.starts_with("warning: the pedantic preset assumes no data model"),
        "{stderr}"
    );
    let (code, stdout, stderr) = run_aurora_lint(&[
        "--check-config",
        "-m",
        fixtures().join("manifest_exp34.toml").to_str().unwrap(),
        "--profile",
        "pedantic",
        "--libc",
        "newlib-nano",
        "--data-model",
        "ilp32",
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    assert!(stdout.contains("data model: ilp32 (cli)"), "{stdout}");
}

#[test]
fn sarif_records_strict_preset_from_cli() {
    let s = sarif_settings(&manifest_msc04(), &["--profile", "strict"]);
    assert_eq!(s["preset"], "strict");
    assert_eq!(s["environment"], "hosted");
    assert_eq!(s["libc"], "iso-posix");
    assert_eq!(s["options"]["assert_is_guard"], false);
    assert_eq!(s["options"]["trust_noreturn_keyword"], true);
    assert_eq!(s["options"]["free_null_is_noop"], true);
    assert_eq!(s["options"]["main_argv_guarantees"], true);
}

#[test]
fn manifest_settings_apply_and_name_no_preset_when_overridden() {
    let manifest = fixtures().join("manifest_msc04_strict_newlib.toml");
    let s = sarif_settings(&manifest, &[]);
    // The strict preset on newlib, whose documented contracts are trusted,
    // with one startup guarantee withdrawn: not the preset any more.
    assert_eq!(s["preset"], serde_json::Value::Null);
    assert_eq!(s["policy"], "strict");
    assert_eq!(s["libc"], "newlib");
    assert_eq!(s["options"]["free_null_is_noop"], true);
    assert_eq!(s["options"]["main_argv_guarantees"], true);
    assert_eq!(s["options"]["static_zero_init"], false);
}

#[test]
fn cli_profile_restarts_from_the_preset() {
    let manifest = fixtures().join("manifest_msc04_strict_newlib.toml");
    let s = sarif_settings(&manifest, &["--profile", "default"]);
    assert_eq!(s["preset"], "default");
    let s = sarif_settings(&manifest, &["--set", "static_zero_init=true"]);
    assert_eq!(s["options"]["static_zero_init"], true);
    assert_eq!(s["libc"], "newlib");
}

#[test]
fn list_rules_lists_shipped_rules_then_removed_ones() {
    let (code, stdout, _) = run_aurora_lint(&["--list-rules"]);
    assert_eq!(code, 0);
    assert!(stdout.starts_with("Rules ("), "stdout: {stdout}");
    assert!(stdout.contains("  ARR30-C    on "), "stdout: {stdout}");
    assert!(stdout.contains("\nRemoved rules"), "stdout: {stdout}");
    let shipped: usize = stdout["Rules (".len()..]
        .split_once(" shipped")
        .and_then(|(n, _)| n.parse().ok())
        .unwrap_or_else(|| panic!("stdout: {stdout}"));

    let (code, stdout, _) = run_aurora_lint(&["--list-rules", "json"]);
    assert_eq!(code, 0);
    let listing: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    // Every shipped rule, enabled by default or not.
    assert_eq!(listing["rules"].as_array().unwrap().len(), shipped);
    assert!(listing["removed"].is_array());
}

#[test]
fn unknown_or_misplaced_option_is_refused() {
    let (code, _, stderr) = run_aurora_lint(&["--list-options", "--set", "no_such=true"]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("unknown option 'no_such'"),
        "stderr: {stderr}"
    );

    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("m.toml");
    std::fs::write(
        &manifest,
        "[metadata]\nname = \"m\"\nversion = \"1\"\ncert_version = \"2016\"\n\
         [rules.cert_c]\n[environment.overrides]\nassert_is_guard = false\n",
    )
    .unwrap();
    let (code, _, stderr) = run_aurora_lint(&["--list-options", "-m", manifest.to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("does not belong in [environment.overrides]"),
        "stderr: {stderr}"
    );
}

#[test]
fn first_site_only_reports_a_dependent_chain_once() {
    // `p` may be null and is dereferenced unchecked on four lines, all
    // depending on one missing check.
    let count = |preset: &str| {
        let (code, stdout, stderr) = run_aurora_lint(&[
            fixtures().join("repeated_deref.c").to_str().unwrap(),
            "-m",
            fixtures().join("manifest_exp34.toml").to_str().unwrap(),
            "--profile",
            preset,
        ]);
        assert_eq!(code, 0, "stderr: {stderr}");
        stdout.matches("EXP34-C:").count()
    };
    assert_eq!(count("default"), 1);
    assert_eq!(count("strict"), 4);
}

#[test]
fn options_doc_matches_the_table() {
    let (code, stdout, stderr) = run_aurora_lint(&["--list-options", "rst"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let committed =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/options.rst"))
            .unwrap();
    assert_eq!(
        committed, stdout,
        "docs/options.rst is stale: regenerate it with \
         `aurora-lint --list-options rst > docs/options.rst`"
    );
}

#[test]
fn list_options_json_names_every_option_under_every_preset() {
    let (code, stdout, _) = run_aurora_lint(&["--list-options", "json"]);
    assert_eq!(code, 0);
    let listing: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let options = listing["options"].as_array().unwrap();
    assert!(!options.is_empty());
    for o in options {
        for preset in ["default", "strict", "pedantic"] {
            assert!(o[preset].is_boolean(), "{preset}: {o}");
        }
        assert!(!o["basis"].as_str().unwrap().is_empty(), "{o}");
    }
}

// ─── Exit codes ──────────────────────────────────────────────────────────────

#[test]
fn exit_code_zero_no_violations() {
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("clean.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
}

#[test]
fn exit_code_zero_without_fail_flag() {
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
    ]);
    // Without --fail-on-violation, violations don't cause exit 1
    assert_eq!(code, 0);
}

#[test]
fn fail_on_violation_exits_one() {
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--fail-on-violation",
    ]);
    assert_eq!(code, 1);
}

#[test]
fn fail_on_violation_exits_zero_when_clean() {
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("clean.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--fail-on-violation",
    ]);
    assert_eq!(code, 0);
}

#[test]
fn fail_on_severity_exits_one_when_met() {
    // MSC04-C is Medium severity
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--fail-on-severity",
        "Medium",
    ]);
    assert_eq!(code, 1);
}

#[test]
fn fail_on_severity_exits_zero_when_below() {
    // MSC04-C is Medium — threshold High means no match
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--fail-on-severity",
        "High",
    ]);
    assert_eq!(code, 0);
}

// ─── Filtering ───────────────────────────────────────────────────────────────

#[test]
fn min_severity_filters_below_threshold() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    // MSC04-C is Medium — High threshold should filter it out
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--min-severity",
        "High",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(
        violations.is_empty(),
        "Medium violation should be filtered by High threshold"
    );
}

#[test]
fn min_severity_passes_at_threshold() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--min-severity",
        "Medium",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert_eq!(violations.len(), 1);
}

#[test]
fn rules_filter_includes_matching_rule() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--rules",
        "MSC04-C",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert_eq!(violations.len(), 1);
}

#[test]
fn rules_filter_excludes_non_matching() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--rules",
        "DCL31-C",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(
        violations.is_empty(),
        "MSC04-C should be excluded by DCL31-C filter"
    );
}

// ─── Prescan caching ─────────────────────────────────────────────────────────

#[test]
fn prescan_save_load_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("prescan.bin");
    let out1 = dir.path().join("save.json");
    let out2 = dir.path().join("load.json");

    let project_main = fixtures().join("project/main.c");
    let helpers_dir = fixtures().join("project/helpers");

    // Save prescan — with -d, DCL31-C violation is suppressed
    let (code, _, _) = run_aurora_lint(&[
        project_main.to_str().unwrap(),
        "-m",
        manifest_dcl31().to_str().unwrap(),
        "-d",
        helpers_dir.to_str().unwrap(),
        "--save-prescan",
        cache.to_str().unwrap(),
        "-e",
        out1.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    assert!(cache.exists(), "prescan cache file should be created");

    // Load prescan — same result without needing -d
    let (code, _, _) = run_aurora_lint(&[
        project_main.to_str().unwrap(),
        "-m",
        manifest_dcl31().to_str().unwrap(),
        "--load-prescan",
        cache.to_str().unwrap(),
        "-e",
        out2.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let save_violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out1).unwrap()).unwrap();
    let load_violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out2).unwrap()).unwrap();

    assert!(
        save_violations.is_empty(),
        "With -d, helper_compute should be known"
    );
    assert_eq!(
        save_violations.len(),
        load_violations.len(),
        "Loaded prescan should produce same results as live prescan"
    );
}

/// A cache records the include-name rule it was built under, since which
/// headers it read depends on it, and is refused under the other rule.
#[test]
fn prescan_cache_is_refused_under_other_include_names() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("prescan.bin");
    let main_c = fixtures().join("project/main.c");
    let scan = |names: &str, cache_flag: &str| {
        run_aurora_lint(&[
            main_c.to_str().unwrap(),
            "-m",
            manifest_dcl31().to_str().unwrap(),
            "--include-names",
            names,
            cache_flag,
            cache.to_str().unwrap(),
        ])
    };
    let (code, _, stderr) = scan("case-insensitive", "--save-prescan");
    assert_eq!(code, 0, "{stderr}");
    let (code, _, stderr) = scan("case-insensitive", "--load-prescan");
    assert_eq!(code, 0, "{stderr}");
    let (code, _, stderr) = scan("exact", "--load-prescan");
    assert_ne!(code, 0);
    assert!(
        stderr.contains("include_names = case-insensitive")
            && stderr.contains("include_names = exact"),
        "{stderr}"
    );
}

/// The prescan is the same whichever rules a scan enables, so a cache saved
/// under one rule set serves a scan under another exactly as a fresh prescan
/// would. Callee return ranges are the fact that once differed: computed only
/// when an enabled rule read value ranges, they were missing from a cache
/// saved under DCL15-C, and INT32-C loading it saw neither the callee that
/// returns near `INT_MAX` nor the one that returns 3.
#[test]
fn a_prescan_cache_saved_under_other_rules_scans_as_a_fresh_prescan() {
    let dir = tempfile::tempdir().unwrap();
    let lib = dir.path().join("lib");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::write(
        lib.join("counts.c"),
        "int small_count(void) { return 3; }\n\
         int wide_count(void) { return 2147483647; }\n",
    )
    .unwrap();
    let main_c = dir.path().join("main.c");
    std::fs::write(
        &main_c,
        "int small_count(void);\n\
         int wide_count(void);\n\
         int near_max(void) { int n = wide_count(); return n + 1; }\n\
         int bounded(int a) { int n = small_count(); if (a > 100 || a < 0) return 0; return a + n; }\n",
    )
    .unwrap();
    let main_c = main_c.to_str().unwrap();
    let lib = lib.to_str().unwrap();
    let int32_lines = |args: &[&str]| {
        let out = dir.path().join("out.json");
        let mut all = vec![main_c, "--rules", "INT32-C", "-e", out.to_str().unwrap()];
        all.extend_from_slice(args);
        let (code, _, stderr) = run_aurora_lint(&all);
        assert_eq!(code, 0, "stderr: {stderr}");
        let found: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        let mut lines: Vec<u64> = found.iter().map(|v| v["line"].as_u64().unwrap()).collect();
        lines.sort_unstable();
        lines
    };

    let fresh = int32_lines(&["-d", lib]);
    assert_eq!(fresh, vec![3], "only the near-INT_MAX sum overflows");

    for saved_under in ["DCL15-C", "INT32-C"] {
        let cache = dir.path().join(format!("{saved_under}.bin"));
        let cache = cache.to_str().unwrap();
        let (code, _, stderr) = run_aurora_lint(&[
            main_c,
            "-d",
            lib,
            "--rules",
            saved_under,
            "--save-prescan",
            cache,
        ]);
        assert_eq!(code, 0, "stderr: {stderr}");
        assert_eq!(
            int32_lines(&["--load-prescan", cache]),
            fresh,
            "a cache saved under {saved_under} differs from a fresh prescan"
        );
    }
}

/// Regression (Phase 2c-i): a function-like macro invocation
/// (`xfree(p)`, defined in a header reached via -d) must not be flagged by
/// DCL31-C as an undeclared function. This is the curl `curlx_free`/`curlx_calloc`
/// false-positive class — the prescan pre-pass collects the macro definitions
/// into ProjectContext.function_macros, which DCL31-C now consumes.
#[test]
fn function_like_macro_not_flagged_as_undeclared() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");

    let main_c = fixtures().join("macro_wrappers/main.c");
    let include_dir = fixtures().join("macro_wrappers/include");

    let (code, _, _) = run_aurora_lint(&[
        main_c.to_str().unwrap(),
        "-m",
        manifest_dcl31().to_str().unwrap(),
        "-d",
        include_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert!(
        violations.is_empty(),
        "function-like macros xfree/xcalloc must not be flagged as undeclared \
         functions; got: {violations:?}"
    );
}

fn manifest_exp33() -> PathBuf {
    fixtures().join("manifest_exp33.toml")
}

/// EXP33-C findings in `use.c` when the whole fixture directory is
/// prescanned with `-d`, optionally declaring the scan a closed program: the
/// branch on the flag is pruned only when the flag is a proven constant.
fn exp33_findings_in_use_c(fixture: &str, closed_program: bool) -> usize {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join(fixture);
    let use_c = fixture_dir.join("use.c");
    let manifest = manifest_exp33();
    let mut args = vec![
        use_c.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ];
    if closed_program {
        args.extend(["--set", "closed_program=true"]);
    }
    let (code, _, _) = run_aurora_lint(&args);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    violations
        .iter()
        .filter(|v| v["rule_id"] == "EXP33-C")
        .count()
}

/// Juliet's shape: in a declared closed program, a non-static flag no
/// scanned file writes folds, and the branch it guards is dead.
#[test]
fn exp33_never_written_global_prunes_its_branch_in_a_closed_program() {
    assert_eq!(
        exp33_findings_in_use_c("exp33_global_never_written", true),
        0
    );
}

/// Undeclared, the scan may be a library another translation unit writes
/// the flag from (ADR-0011), so it is not folded.
#[test]
fn exp33_never_written_global_is_not_folded_unless_the_program_is_closed() {
    assert_eq!(
        exp33_findings_in_use_c("exp33_global_never_written", false),
        1
    );
}

/// A non-static function that only returns a literal folds in a closed
/// program; otherwise another translation unit may interpose it.
#[test]
fn exp33_constant_returning_function_folds_only_in_a_closed_program() {
    assert_eq!(
        exp33_findings_in_use_c("exp33_constant_returning_function", true),
        0
    );
    assert_eq!(
        exp33_findings_in_use_c("exp33_constant_returning_function", false),
        1
    );
}

/// Another file writes the flag through its extern declaration, so it is
/// not a constant and the branch runs, closed program or not.
#[test]
fn exp33_global_written_in_another_file_does_not_prune() {
    assert_eq!(
        exp33_findings_in_use_c("exp33_global_written_elsewhere", true),
        1
    );
    assert_eq!(
        exp33_findings_in_use_c("exp33_global_written_elsewhere", false),
        1
    );
}

/// Two #if arms define the flag with different values: no one value holds,
/// so neither is folded (the last definition merged used to win).
#[test]
fn exp33_global_defined_differently_per_configuration_does_not_prune() {
    assert_eq!(
        exp33_findings_in_use_c("exp33_global_conflicting_arms", true),
        1
    );
}

/// The checked file's own non-static literal-returning function folds only
/// in a closed program, whether or not the file is in the prescan set.
#[test]
fn exp33_checked_files_own_constant_function_folds_only_in_a_closed_program() {
    assert_eq!(
        exp33_findings_in_use_c("exp33_constant_function_in_checked_file", true),
        0
    );
    assert_eq!(
        exp33_findings_in_use_c("exp33_constant_function_in_checked_file", false),
        1
    );
    // Against a prescan cache built from other files, which never saw this
    // function: the storage class alone must decide.
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("foreign.prescan");
    let out = dir.path().join("out.json");
    let foreign = fixtures().join("exp33_global_never_written");
    let use_c = fixtures().join("exp33_constant_function_in_checked_file/use.c");
    let manifest = manifest_exp33();
    let (code, _, _) = run_aurora_lint(&[
        foreign.join("use.c").to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "-d",
        foreign.to_str().unwrap(),
        "--save-prescan",
        cache.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let (code, _, _) = run_aurora_lint(&[
        use_c.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "--load-prescan",
        cache.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert_eq!(
        violations
            .iter()
            .filter(|v| v["rule_id"] == "EXP33-C")
            .count(),
        1
    );
}

/// A header's never-written static is each includer's own copy: an includer
/// that writes it must not have its branch folded.
#[test]
fn exp33_header_static_written_by_an_includer_does_not_prune() {
    assert_eq!(
        exp33_findings_in_use_c("exp33_header_static_written_by_includer", false),
        1
    );
}

/// The same when the header is also resolved from the includer (the search
/// path names its directory): the header's own constants come in again
/// there, and the written static must not come back with them.
#[test]
fn exp33_header_static_written_by_an_includer_does_not_prune_once_resolved() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("exp33_header_static_written_by_includer");
    let (code, _, stderr) = run_aurora_lint(&[
        fixture_dir.join("use.c").to_str().unwrap(),
        "-m",
        manifest_exp33().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-I",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(
        violations
            .iter()
            .filter(|v| v["rule_id"] == "EXP33-C")
            .count(),
        1
    );
}

/// A tentative `int globalOn;` in one #if arm is 0 in that build, so the
/// other arm's `= 1` is no constant for every configuration (ADR-0010).
#[test]
fn exp33_global_tentative_in_one_arm_does_not_fold() {
    assert_eq!(
        exp33_findings_in_use_c("exp33_global_tentative_in_one_arm", true),
        1
    );
}

/// An initializer the scan cannot evaluate in one #if arm leaves the global
/// no one value, whatever another arm initializes it to.
#[test]
fn exp33_global_computed_in_one_arm_does_not_fold() {
    assert_eq!(
        exp33_findings_in_use_c("exp33_global_computed_in_one_arm", true),
        1
    );
}

/// A volatile global is never a constant, closed program or not.
#[test]
fn exp33_volatile_global_does_not_prune() {
    assert_eq!(exp33_findings_in_use_c("exp33_volatile_global", true), 1);
}

/// A pointer global initialized to 0 is not the integer constant 0.
#[test]
fn exp33_pointer_global_is_not_an_integer_constant() {
    assert_eq!(exp33_findings_in_use_c("exp33_pointer_global", true), 1);
}

/// A never-written static in one file is not the same-named, written static
/// in another (ADR-0006): it must not fold that file's branch.
#[test]
fn exp33_static_in_one_file_does_not_fold_another_files_static() {
    assert_eq!(
        exp33_findings_in_use_c("exp33_static_scoped_per_file", true),
        1
    );
}

/// A variable written by a function-like *output* macro (the macro body assigns
/// it, e.g. curl's `CF_DATA_SAVE(save, …)`) must not be flagged by EXP33-C as
/// "used uninitialized" — neither at the macro's output-argument position nor at
/// a later read. The prescan collects the macro definition into
/// ProjectContext.function_macros; `macro_output_param_indices` identifies the
/// assigned parameter; EXP33-C's read-checker and the init-state transfer both
/// consume it. This is the curl CF_DATA_SAVE FP class (Phase 2c-ii).
#[test]
fn macro_output_arg_not_flagged_uninitialized() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");

    let main_c = fixtures().join("macro_out_param/main.c");
    let include_dir = fixtures().join("macro_out_param/include");

    let (code, _, _) = run_aurora_lint(&[
        main_c.to_str().unwrap(),
        "-m",
        manifest_exp33().to_str().unwrap(),
        "-d",
        include_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert!(
        violations.is_empty(),
        "macro-output variable `save` (written by DATA_SAVE) must not be flagged \
         as used-uninitialized; got: {violations:?}"
    );
}

/// An argument that one build's macro definition drops is not read at the
/// invocation: `GET(v)` is `((v) = f())` in one build and `0` in the other,
/// so `v` stays uninitialized in the second and EXP33-C reports the later
/// `use(v)`, not `GET(v)`, which reads nothing in either build. The
/// generated fixture test only sees that EXP33-C fires, so the line is
/// asserted here from the fixture's UNINIT-USE tag.
#[test]
fn a_dropped_macro_argument_is_reported_at_its_next_use() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "src/rules/cert_c/EXP/EXP33-C/tests/fail/\
         macro_that_drops_its_argument_in_one_arm_leaves_it_unwritten.c",
    );

    let (code, _, _) = run_aurora_lint(&[
        fixture.to_str().unwrap(),
        "-m",
        manifest_exp33().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let source = std::fs::read_to_string(&fixture).unwrap();
    let tagged = source
        .lines()
        .position(|text| text.contains("UNINIT-USE"))
        .map(|idx| idx as u64 + 1)
        .expect("fixture lost its UNINIT-USE tag");
    let lines: Vec<u64> = violations
        .iter()
        .filter_map(|v| v["line"].as_u64())
        .collect();
    assert_eq!(lines, vec![tagged], "got: {violations:?}");
}

// ─── Suppression ─────────────────────────────────────────────────────────────

#[test]
fn inline_suppression_hides_violation() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, stdout, _) = run_aurora_lint(&[
        fixtures().join("suppressed_inline.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    assert!(
        stdout.contains("1 suppressed"),
        "Should report 1 suppressed violation"
    );

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(
        violations.is_empty(),
        "Suppressed violation should not appear in JSON export"
    );
}

/// The pre-rename `SQC-SUPPRESS` spelling stays accepted (see
/// `inline_suppression_hides_violation`, whose fixture still uses it), but new
/// suppressions are written as `AURORA-SUPPRESS`. Both must resolve to the same
/// hash, since the hash covers only the code portion of the line.
#[test]
fn inline_suppression_accepts_canonical_directive() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, stdout, _) = run_aurora_lint(&[
        fixtures()
            .join("suppressed_inline_aurora.c")
            .to_str()
            .unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    assert!(
        stdout.contains("1 suppressed"),
        "AURORA-SUPPRESS should suppress just as SQC-SUPPRESS does"
    );

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(violations.is_empty());
}

#[test]
fn toml_suppression_hides_violation() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, stdout, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--suppress-file",
        fixtures().join("suppress.toml").to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    assert!(
        stdout.contains("1 suppressed"),
        "Should report 1 suppressed violation"
    );

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(
        violations.is_empty(),
        "TOML-suppressed violation should not appear in JSON export"
    );
}

/// `suppress.toml`'s `tool` field accepts the new name; the legacy `"sqc"`
/// value is covered by `toml_suppression_hides_violation`'s fixture.
#[test]
fn toml_suppression_accepts_canonical_tool_name() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, stdout, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--suppress-file",
        fixtures().join("suppress_aurora.toml").to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("1 suppressed"));

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(violations.is_empty());
}

/// A suppression file in a shape aurora-lint does not read stops the run
/// with a configuration error (exit 2) naming the table, instead of loading
/// no entries and reporting the findings it was written to suppress.
#[test]
fn suppress_file_with_unknown_table_is_an_error() {
    let (code, stdout, stderr) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--suppress-file",
        fixtures()
            .join("suppress_older_spelling.toml")
            .to_str()
            .unwrap(),
    ]);
    assert_eq!(code, 2, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("suppress_older_spelling.toml"), "{stderr}");
    assert!(stderr.contains("unknown table `wildcard`"), "{stderr}");
    assert!(!stdout.contains("Total violations"), "{stdout}");
}

#[test]
fn suppress_file_with_unknown_key_is_an_error() {
    let (code, _, stderr) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--suppress-file",
        fixtures()
            .join("suppress_unknown_key.toml")
            .to_str()
            .unwrap(),
    ]);
    assert_eq!(code, 2, "{stderr}");
    assert!(
        stderr.contains("suppress entry 'violation-msc04' has unknown key `reason`"),
        "{stderr}"
    );
    assert!(stderr.contains("allowed: name, tool,"), "{stderr}");
}

#[test]
fn fail_on_violation_ignores_suppressed() {
    // Suppressed violations should NOT trigger exit code 1
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("suppressed_inline.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--fail-on-violation",
    ]);
    assert_eq!(
        code, 0,
        "Suppressed violations should not trigger --fail-on-violation"
    );
}

#[test]
fn generate_suppression_outputs_hash() {
    let (code, stdout, _) = run_aurora_lint(&[
        "--generate-suppression",
        &format!(
            "{}:1:MSC04-C",
            fixtures().join("violation.c").to_str().unwrap()
        ),
        "-m",
        manifest_msc04().to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("AURORA-SUPPRESS: MSC04-C"));
    assert!(stdout.contains("tools:suppress aurora-lint:MSC04-C"));
    assert!(stdout.contains("HASH:745a35718a0e2d31"));
    assert!(stdout.contains("[[suppress]]"));
}

/// The parser respells `_Thread_local` for the grammar, but a suppression is
/// hashed from the file as written, and a finding quotes the line as written:
/// a suppression the tool generates for such a line still matches it.
#[test]
fn a_suppression_for_a_thread_local_line_matches_it() {
    let dir = tempfile::tempdir().unwrap();
    let code_line = "static _Thread_local int x = 1, y;";
    let plain = dir.path().join("plain.c");
    std::fs::write(&plain, format!("{code_line}\n")).unwrap();
    let out = dir.path().join("out.json");
    let (_, _, _) = run_aurora_lint(&[
        plain.to_str().unwrap(),
        "--rules",
        "DCL04-C",
        "-e",
        out.to_str().unwrap(),
    ]);
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(violations.len(), 1);
    let message = violations[0]["message"].as_str().unwrap();
    assert!(
        message.contains(code_line),
        "message misquotes the line: {message}"
    );

    let (code, stdout, _) = run_aurora_lint(&[
        "--generate-suppression",
        &format!("{}:1:DCL04-C", plain.to_str().unwrap()),
    ]);
    assert_eq!(code, 0);
    let comment = stdout
        .lines()
        .find(|l| l.starts_with("// tools:suppress"))
        .expect("a standalone suppression comment");
    let suppressed = dir.path().join("suppressed.c");
    std::fs::write(&suppressed, format!("{comment}\n{code_line}\n")).unwrap();
    let (_, stdout, _) = run_aurora_lint(&[suppressed.to_str().unwrap(), "--rules", "DCL04-C"]);
    assert!(
        stdout.contains("(1 suppressed)"),
        "the generated suppression should match: {stdout}"
    );
}

/// A repair pass that blanks a token (an empty export macro) keeps the line's
/// length, not its text; the suppression still matches the line as written.
#[test]
fn a_suppression_for_a_line_a_repair_pass_blanks_matches_it() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain.c");
    std::fs::write(&plain, "#define API\nAPI int x = 1, y;\n").unwrap();
    let (code, stdout, _) = run_aurora_lint(&[
        "--generate-suppression",
        &format!("{}:2:DCL04-C", plain.to_str().unwrap()),
    ]);
    assert_eq!(code, 0);
    let comment = stdout
        .lines()
        .find(|l| l.starts_with("// tools:suppress"))
        .expect("a standalone suppression comment");
    let suppressed = dir.path().join("suppressed.c");
    std::fs::write(
        &suppressed,
        format!("#define API\n{comment}\nAPI int x = 1, y;\n"),
    )
    .unwrap();
    let (_, stdout, _) = run_aurora_lint(&[suppressed.to_str().unwrap(), "--rules", "DCL04-C"]);
    assert!(
        stdout.contains("(1 suppressed)"),
        "the generated suppression should match: {stdout}"
    );
}

/// How a test file's text is written to disk.
#[derive(Clone, Copy, Debug)]
enum Encoding {
    Utf8Bom,
    Latin1,
    Utf16LeBom,
}

fn encode(encoding: Encoding, text: &str) -> Vec<u8> {
    match encoding {
        Encoding::Utf8Bom => [&[0xEF, 0xBB, 0xBF][..], text.as_bytes()].concat(),
        Encoding::Latin1 => text
            .chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap())
            .collect(),
        Encoding::Utf16LeBom => [0xFF, 0xFE]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
            .collect(),
    }
}

/// A SARIF snippet is the line the scan read, so a UTF-16 file's snippet is
/// its text, not NUL-interleaved bytes; the artifact hash stays over the
/// file's bytes.
#[test]
fn a_utf16_files_sarif_snippet_is_its_text_and_its_hash_its_bytes() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("wide.c");
    let bytes = encode(Encoding::Utf16LeBom, "int x = 1, y;\n");
    std::fs::write(&file, &bytes).unwrap();
    let out = dir.path().join("out.sarif");
    run_aurora_lint(&[
        file.to_str().unwrap(),
        "--rules",
        "DCL04-C",
        "-e",
        out.to_str().unwrap(),
    ]);
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let run = &sarif["runs"][0];
    let location = &run["results"][0]["locations"][0]["physicalLocation"];
    assert_eq!(location["region"]["snippet"]["text"], "int x = 1, y;");
    let index = location["artifactLocation"]["index"].as_u64().unwrap() as usize;
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(run["artifacts"][index]["hashes"]["sha-256"], digest);
}

/// A suppression for the finding on line 1 of a file in each encoding the
/// scan reads, in each form `--generate-suppression` prints (a standalone
/// comment above, the inline directive, a suppress.toml entry), matches it:
/// the generator hashes the text the scan reads, not the file's bytes.
#[test]
fn a_generated_line_one_suppression_matches_in_every_encoding() {
    // A Latin-1 byte in the comment, so the line's text depends on decoding.
    let code = "int x = 1, y; /* caf\u{e9} */";
    for encoding in [Encoding::Utf8Bom, Encoding::Latin1, Encoding::Utf16LeBom] {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.c");
        std::fs::write(&plain, encode(encoding, &format!("{code}\n"))).unwrap();
        let (status, stdout, stderr) = run_aurora_lint(&[
            "--generate-suppression",
            &format!("{}:1:DCL04-C", plain.to_str().unwrap()),
        ]);
        assert_eq!(status, 0, "{encoding:?}: {stderr}");
        let line_after = |prefix: &str| {
            stdout
                .lines()
                .find(|l| l.starts_with(prefix))
                .unwrap_or_else(|| panic!("{encoding:?}: no `{prefix}` line in {stdout}"))
                .to_string()
        };
        let standalone = line_after("// tools:suppress");
        let inline = line_after("// AURORA-SUPPRESS");
        let toml: String = stdout
            .lines()
            .skip_while(|l| *l != "[[suppress]]")
            .map(|l| format!("{l}\n"))
            .collect::<String>()
            .replace("plain.c", "toml.c");

        let cases = [
            ("standalone.c", format!("{standalone}\n{code}\n"), None),
            ("inline.c", format!("{code} {inline}\n"), None),
            ("toml.c", format!("{code}\n"), Some(toml)),
        ];
        for (name, text, suppress_file) in cases {
            let file = dir.path().join(name);
            std::fs::write(&file, encode(encoding, &text)).unwrap();
            let mut args = vec![
                file.to_str().unwrap().to_string(),
                "--rules".into(),
                "DCL04-C".into(),
            ];
            if let Some(toml) = suppress_file {
                let path = dir.path().join("suppress.toml");
                std::fs::write(&path, toml).unwrap();
                args.extend(["--suppress-file".into(), path.to_str().unwrap().to_string()]);
            }
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let (_, stdout, stderr) = run_aurora_lint(&args);
            assert!(
                stdout.contains("(1 suppressed)"),
                "{encoding:?} {name}: the generated suppression should match: {stdout}{stderr}"
            );
        }
    }
}

// ─── Cross-file analysis (-d) ────────────────────────────────────────────────

#[test]
fn without_d_flag_reports_undeclared_function() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("project/main.c").to_str().unwrap(),
        "-m",
        manifest_dcl31().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert_eq!(
        violations.len(),
        1,
        "Without -d, helper_compute should be flagged"
    );
    assert_eq!(violations[0]["rule_id"], "DCL31-C");
}

#[test]
fn without_d_flag_directory_target_is_its_own_context() {
    // Same helper_compute, but the target is the directory holding both the
    // caller and helpers/helper.c. With no -d the scan set itself is
    // prescanned, so the definition is known without naming the
    // directory a second time with -d.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("project").to_str().unwrap(),
        "-m",
        manifest_dcl31().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(
        violations.is_empty(),
        "A directory target must see its own helpers/helper.c without -d: {content}"
    );
}

#[test]
fn without_d_flag_single_file_sees_its_own_definitions() {
    // A single-file target with no -d: the two callees are defined later in
    // the same file. Before an earlier fix only sibling headers were consulted and
    // the file's own definitions were never prescanned, so both calls were
    // flagged -- and vanished the moment the same file's directory was
    // passed with -d.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures()
            .join("intrafile/forward_call.c")
            .to_str()
            .unwrap(),
        "-m",
        manifest_dcl31().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(
        violations.is_empty(),
        "A single-file target must see its own later definitions without -d: {content}"
    );
}

#[test]
fn with_d_flag_suppresses_cross_file_function() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("project/main.c").to_str().unwrap(),
        "-m",
        manifest_dcl31().to_str().unwrap(),
        "-d",
        fixtures().join("project/helpers").to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(
        violations.is_empty(),
        "With -d helpers/, helper_compute should be known"
    );
}

// ─── Cross-file global null (EXP34-C variant 68) ────────────────────────────

fn manifest_exp34() -> PathBuf {
    fixtures().join("manifest_exp34.toml")
}

#[test]
fn crossfile_global_null_deref_detected_with_d_flag() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("crossfile_null/sink.c").to_str().unwrap(),
        "-m",
        manifest_exp34().to_str().unwrap(),
        "-d",
        fixtures().join("crossfile_null").to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(
        !violations.is_empty(),
        "With -d, shared_buffer=NULL should be detected from source.c and flagged in sink.c"
    );
    assert_eq!(violations[0]["rule_id"], "EXP34-C");
}

#[test]
fn crossfile_global_null_guard_not_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures()
            .join("crossfile_null/sink_safe.c")
            .to_str()
            .unwrap(),
        "-m",
        manifest_exp34().to_str().unwrap(),
        "-d",
        fixtures().join("crossfile_null").to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let exp34_violations: Vec<&serde_json::Value> = violations
        .iter()
        .filter(|v| v["rule_id"] == "EXP34-C")
        .collect();
    assert!(
        exp34_violations.is_empty(),
        "With null guard, shared_buffer dereference should not be flagged"
    );
}

#[test]
fn crossfile_global_null_not_detected_without_d_flag() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("crossfile_null/sink.c").to_str().unwrap(),
        "-m",
        manifest_exp34().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let exp34_violations: Vec<&serde_json::Value> = violations
        .iter()
        .filter(|v| v["rule_id"] == "EXP34-C")
        .collect();
    assert!(
        exp34_violations.is_empty(),
        "Without -d, cross-file global null state is unknown — no EXP34-C violation expected"
    );
}

// ─── Diff mode ───────────────────────────────────────────────────────────────

#[test]
fn diff_mode_only_analyzes_modified_files() {
    // Set up a temporary git repo with one clean committed file
    // and one modified file with a violation
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path();

    // Init git repo. Scrub inherited git env vars (see git_in) so these commands
    // operate on the temp repo and not whatever repo a parent `git commit` hook
    // is building.
    git_in(repo_dir, &["init"]);
    git_in(repo_dir, &["config", "user.email", "test@test.com"]);
    git_in(repo_dir, &["config", "user.name", "Test"]);

    // Create and commit a clean file
    let clean = repo_dir.join("clean.c");
    std::fs::write(&clean, "int add(int a, int b) { return a + b; }\n").unwrap();
    git_in(repo_dir, &["add", "clean.c"]);
    git_in(repo_dir, &["commit", "-m", "initial"]);

    // Add an untracked file with a violation
    let violation = repo_dir.join("violation.c");
    std::fs::write(&violation, "void infinite(void) {\n    infinite();\n}\n").unwrap();

    // Copy manifest into the repo
    let manifest = repo_dir.join("manifest.toml");
    std::fs::copy(manifest_msc04(), &manifest).unwrap();

    let out = repo_dir.join("out.json");

    // --diff should only analyze the new/modified file
    // Must run from within the repo so aurora-lint detects the git context correctly.
    // Scrub inherited git env vars so aurora-lint's internal `git diff` targets this
    // temp repo, not a parent hook's repo (see git_in).
    let output = scrub_git_env(&mut Command::new(aurora_lint_bin()))
        .args([
            repo_dir.to_str().unwrap(),
            "-m",
            manifest.to_str().unwrap(),
            "--diff",
            "-e",
            out.to_str().unwrap(),
        ])
        .current_dir(repo_dir)
        .output()
        .expect("failed to execute aurora-lint");

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert_eq!(code, 0);
    assert!(
        stdout.contains("diff-only"),
        "Should indicate diff-only mode"
    );

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    // Should find MSC04-C in the new violation.c file
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0]["rule_id"], "MSC04-C");
    // Should NOT have analyzed clean.c (it's committed and unmodified)
}

/// A repository whose `main` holds a clean file plus one with a violation
/// (`old.c`) and one more (`gone.c`), and whose checked-out `feature` branch
/// commits a new violating file, renames `old.c` to `renamed.c` and deletes
/// `gone.c`. The working tree is clean, as in a CI checkout of a PR.
fn branch_repo(repo_dir: &std::path::Path) {
    const VIOLATION: &str = "void infinite(void) {\n    infinite();\n}\n";
    git_in(repo_dir, &["init", "-b", "main"]);
    git_in(repo_dir, &["config", "user.email", "test@test.com"]);
    git_in(repo_dir, &["config", "user.name", "Test"]);
    std::fs::write(
        repo_dir.join("clean.c"),
        "int add(int a, int b) { return a + b; }\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("old.c"),
        VIOLATION.replace("infinite", "loop1"),
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("gone.c"),
        VIOLATION.replace("infinite", "loop2"),
    )
    .unwrap();
    std::fs::copy(manifest_msc04(), repo_dir.join("manifest.toml")).unwrap();
    git_in(repo_dir, &["add", "."]);
    git_in(repo_dir, &["commit", "-m", "initial"]);
    git_in(repo_dir, &["checkout", "-b", "feature"]);
    std::fs::create_dir(repo_dir.join("src")).unwrap();
    std::fs::write(repo_dir.join("src/added.c"), VIOLATION).unwrap();
    git_in(repo_dir, &["add", "src/added.c"]);
    git_in(repo_dir, &["mv", "old.c", "renamed.c"]);
    git_in(repo_dir, &["rm", "-q", "gone.c"]);
    git_in(repo_dir, &["commit", "-m", "feature"]);
}

/// Run aurora-lint on `path` from `cwd` with a JSON export, git environment
/// scrubbed. Returns (exit code, stdout, stderr, the files with findings).
fn run_diff_scan(
    cwd: &std::path::Path,
    path: &std::path::Path,
    extra: &[&str],
) -> (i32, String, String, Vec<String>) {
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("out.json");
    let manifest = fixtures().join("manifest_msc04.toml");
    let output = scrub_git_env(&mut Command::new(aurora_lint_bin()))
        .arg(path)
        .args([
            "-m",
            manifest.to_str().unwrap(),
            "-e",
            out.to_str().unwrap(),
        ])
        .args(extra)
        .current_dir(cwd)
        .output()
        .expect("failed to execute aurora-lint");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let mut files: Vec<String> = std::fs::read_to_string(&out)
        .ok()
        .map(|c| {
            let v: Vec<serde_json::Value> = serde_json::from_str(&c).unwrap();
            v.iter()
                .map(|f| {
                    let file = f["file"].as_str().unwrap().replace('\\', "/");
                    file.rsplit_once(path.file_name().unwrap().to_str().unwrap())
                        .map_or(file.clone(), |(_, rest)| {
                            rest.trim_start_matches('/').to_string()
                        })
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    (code, stdout, stderr, files)
}

#[test]
fn diff_base_on_a_clean_tree_scans_the_files_the_branch_changed() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    branch_repo(&repo);
    let elsewhere = tempfile::tempdir().unwrap();

    // --diff alone sees no uncommitted change, so nothing is scanned: the
    // reason a pull-request job needs a base ref.
    let (code, stdout, stderr, files) = run_diff_scan(elsewhere.path(), &repo, &["--diff"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(files.is_empty(), "{files:?}");
    assert!(stdout.contains("diff-only: no changed C files"), "{stdout}");

    // From a directory outside the repository too: the added file and the
    // renamed one under its new name; the deleted file is no error.
    let (code, stdout, stderr, files) =
        run_diff_scan(elsewhere.path(), &repo, &["--diff-base", "main"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("merge base with main"), "{stdout}");
    assert_eq!(files, ["renamed.c", "src/added.c"]);

    // A CI checkout of a pull request is often a detached HEAD.
    git_in(&repo, &["checkout", "-q", "--detach"]);
    let (code, _, stderr, files) = run_diff_scan(elsewhere.path(), &repo, &["--diff-base", "main"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(files, ["renamed.c", "src/added.c"]);
}

#[test]
fn diff_base_also_scans_uncommitted_and_untracked_files() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    branch_repo(&repo);
    // An untracked file in an untracked directory, and an uncommitted edit.
    std::fs::create_dir(repo.join("new_dir")).unwrap();
    std::fs::write(
        repo.join("new_dir/untracked.c"),
        "void spin(void) {\n    spin();\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("clean.c"),
        "int add(int a, int b) { return a + b; }\nvoid again(void) {\n    again();\n}\n",
    )
    .unwrap();

    let (code, _, stderr, files) = run_diff_scan(&repo, &repo, &["--diff"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(files, ["clean.c", "new_dir/untracked.c"]);

    let (code, _, stderr, files) = run_diff_scan(&repo, &repo, &["--diff-base", "main"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(
        files,
        ["clean.c", "new_dir/untracked.c", "renamed.c", "src/added.c"]
    );
}

#[test]
fn diff_refuses_a_path_that_is_not_the_repository_root() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    branch_repo(&repo);

    for flags in [&["--diff"][..], &["--diff-base", "main"][..]] {
        let (code, _, stderr, files) = run_diff_scan(&repo, &repo.join("src"), flags);
        assert_eq!(code, 2, "{flags:?} stderr: {stderr}");
        assert!(stderr.contains("root of the git repository"), "{stderr}");
        assert!(stderr.contains("--report-exclude"), "{stderr}");
        let named = if flags.len() == 1 {
            "--diff needs"
        } else {
            "--diff/--diff-base needs"
        };
        assert!(stderr.contains(named), "{stderr}");
        assert!(files.is_empty());
    }

    // Outside any repository there is nothing to diff against either.
    let plain = tempfile::tempdir().unwrap();
    std::fs::write(plain.path().join("a.c"), "int x;\n").unwrap();
    let (code, _, stderr, _) = run_diff_scan(plain.path(), plain.path(), &["--diff"]);
    assert_eq!(code, 2, "stderr: {stderr}");
    assert!(stderr.contains("not inside one"), "{stderr}");
}

#[test]
fn diff_base_names_a_missing_ref_and_a_shallow_history() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    branch_repo(&repo);

    let (code, _, stderr, _) = run_diff_scan(&repo, &repo, &["--diff-base", "origin/main"]);
    assert_eq!(code, 2, "stderr: {stderr}");
    assert!(
        stderr.contains("'origin/main' does not name a commit") && stderr.contains("git fetch"),
        "{stderr}"
    );

    // A depth-1 single-branch clone, as actions/checkout makes by default,
    // holds only the branch being built.
    git_in(&repo, &["checkout", "-q", "main"]);
    std::fs::write(repo.join("later.c"), "int later;\n").unwrap();
    git_in(&repo, &["add", "later.c"]);
    git_in(&repo, &["commit", "-m", "main moves on"]);
    git_in(&repo, &["checkout", "-q", "feature"]);
    let url = format!("file://{}", repo.display());
    git_in(
        dir.path(),
        &["clone", "-q", "--depth", "1", &url, "shallow"],
    );
    let shallow = dir.path().join("shallow");
    let (code, _, stderr, _) = run_diff_scan(&shallow, &shallow, &["--diff-base", "origin/main"]);
    assert_eq!(code, 2, "stderr: {stderr}");
    assert!(
        stderr.contains("'origin/main' does not name a commit")
            && stderr.contains("shallow clone")
            && stderr.contains("fetch-depth: 0"),
        "{stderr}"
    );

    // Fetching the base at depth 1 too brings its tip but not the commit
    // joining the two.
    git_in(
        &shallow,
        &[
            "fetch",
            "-q",
            "--depth",
            "1",
            "origin",
            "main:refs/remotes/origin/main",
        ],
    );
    let (code, _, stderr, _) = run_diff_scan(&shallow, &shallow, &["--diff-base", "origin/main"]);
    assert_eq!(code, 2, "stderr: {stderr}");
    assert!(
        stderr.contains("found no merge base") && stderr.contains("fetch-depth: 0"),
        "{stderr}"
    );
}

// ─── SARIF suppression output ────────────────────────────────────────────────

#[test]
fn sarif_includes_suppressed_violations() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.sarif");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("suppressed_inline.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let sarif: serde_json::Value = serde_json::from_str(&content).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();

    // SARIF should include suppressed violations with suppression metadata
    let suppressed: Vec<_> = results
        .iter()
        .filter(|r| r.get("suppressions").is_some())
        .collect();
    assert!(
        !suppressed.is_empty(),
        "SARIF should include suppressed violations with suppressions array"
    );
}

// ─── Cross-file callsite null propagation (EXP34-C) ─────────────────────────

#[test]
fn crossfile_callsite_null_detected_with_d_flag() {
    // caller_bad.c calls process_data(NULL); callee.c dereferences param.
    // With -d, prescan should propagate NULL arg → EXP34-C flags dereference.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_callsite_null");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("callee.c").to_str().unwrap(),
        "-m",
        manifest_exp34().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let exp34: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "EXP34-C")
        .collect();
    assert!(
        !exp34.is_empty(),
        "With -d, callsite NULL propagation should cause EXP34-C to flag dereference in callee.c"
    );
}

#[test]
fn crossfile_callsite_null_not_detected_without_d_flag() {
    // Without -d, no cross-file context — callee.c alone has no reason to flag.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_callsite_null");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("callee.c").to_str().unwrap(),
        "-m",
        manifest_exp34().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let exp34: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "EXP34-C")
        .collect();
    assert!(
        exp34.is_empty(),
        "Without -d, callee.c has no NULL context — no EXP34-C expected"
    );
}

#[test]
fn crossfile_callsite_safe_not_flagged() {
    // caller_safe.c passes &value (NotNull) to process_data().
    // Analyzing callee.c with -d should NOT flag when all callers pass non-NULL.
    // We analyze with only callee.c + caller_safe.c (exclude caller_bad.c).
    let dir = tempfile::tempdir().unwrap();
    let safe_dir = dir.path().join("safe_only");
    std::fs::create_dir_all(&safe_dir).unwrap();
    let fixture_dir = fixtures().join("crossfile_callsite_null");

    // Copy only callee.c and caller_safe.c
    std::fs::copy(fixture_dir.join("callee.c"), safe_dir.join("callee.c")).unwrap();
    std::fs::copy(
        fixture_dir.join("caller_safe.c"),
        safe_dir.join("caller_safe.c"),
    )
    .unwrap();

    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        safe_dir.join("callee.c").to_str().unwrap(),
        "-m",
        manifest_exp34().to_str().unwrap(),
        "-d",
        safe_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let exp34: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "EXP34-C")
        .collect();
    assert!(
        exp34.is_empty(),
        "With only safe callers (non-NULL args), callee.c should not be flagged"
    );
}

// ─── Cross-file can_return_null (EXP34-C) ───────────────────────────────────

#[test]
fn crossfile_nullable_return_detected_with_d_flag() {
    // nullable_provider.c wraps malloc (can_return_null = true).
    // nullable_user_bad.c calls it and dereferences without NULL check.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_callsite_null");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("nullable_user_bad.c").to_str().unwrap(),
        "-m",
        manifest_exp34().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let exp34: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "EXP34-C")
        .collect();
    assert!(
        !exp34.is_empty(),
        "With -d, get_buffer() can_return_null → dereference without check should flag EXP34-C"
    );
}

#[test]
fn crossfile_nullable_return_safe_not_flagged() {
    // nullable_user_safe.c checks for NULL before dereference — no violation.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_callsite_null");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("nullable_user_safe.c").to_str().unwrap(),
        "-m",
        manifest_exp34().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let exp34: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "EXP34-C")
        .collect();
    assert!(
        exp34.is_empty(),
        "NULL check after get_buffer() should suppress EXP34-C"
    );
}

// ─── Safe-free macro (MEM30-C, Phase 2c-iii) ────────────────────────────────

fn manifest_mem30() -> PathBuf {
    fixtures().join("manifest_mem30.toml")
}

/// A pointer freed-and-nulled by a "safe free" function-like macro (the body
/// does `free(p); (p) = NULL;`, e.g. curl's `Curl_safefree`) must not be flagged
/// by MEM30-C as a double-free (a second safe-free is `free(NULL)`) or
/// use-after-free (the pointer is NULL, not dangling). MEM30-C already treats
/// the macro as a free via its name; the prescan-collected function_macros +
/// `macro_nulls_param_indices` reveal the hidden `= NULL` so the freed state is
/// cleared. Phase 2c-iii.
#[test]
fn safe_free_macro_not_flagged_double_free() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");

    let main_c = fixtures().join("safe_free_macro/main.c");
    let include_dir = fixtures().join("safe_free_macro/include");

    let (code, _, _) = run_aurora_lint(&[
        main_c.to_str().unwrap(),
        "-m",
        manifest_mem30().to_str().unwrap(),
        "-d",
        include_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert!(
        violations.is_empty(),
        "safe-free macro (frees + nulls) must not yield MEM30-C double-free / \
         use-after-free; got: {violations:?}"
    );
}

// ─── DCL18-C message value ──────────────────────────────────────────────────

/// DCL18-C states an octal constant's decimal value with its integer suffix
/// dropped (`017L` is 15, not the 0 a failed parse used to print), and states
/// none for digits that are not octal. Asserted per line from the fixture's
/// `VALUE n` / `VALUE none` tags; the generated fixture test only sees that
/// the rule fires.
#[test]
fn dcl18_message_states_the_octal_value_without_its_suffix() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/rules/cert_c/DCL/DCL18-C/tests/fail/suffixed_octal_reports_its_value.c");

    let (code, _, _) = run_aurora_lint(&[
        fixture.to_str().unwrap(),
        "-m",
        fixtures().join("manifest_dcl18.toml").to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let source = std::fs::read_to_string(&fixture).unwrap();
    let mut tagged = 0;
    for (idx, text) in source.lines().enumerate() {
        let Some(tag) = text.split("/* VALUE ").nth(1) else {
            continue;
        };
        let want = tag.trim_end_matches(" */").trim();
        tagged += 1;
        let line = idx as u64 + 1;
        let msg = violations
            .iter()
            .find(|v| v["line"].as_u64() == Some(line))
            .and_then(|v| v["message"].as_str())
            .unwrap_or_else(|| panic!("line {line}: no DCL18-C finding"));
        if want == "none" {
            assert!(
                msg.contains("not a valid octal constant") && !msg.contains("evaluates to"),
                "line {line}: {msg}"
            );
        } else {
            assert!(
                msg.contains(&format!("evaluates to {want} in decimal")),
                "line {line}: {msg}"
            );
        }
    }
    assert_eq!(tagged, 6, "fixture tags changed; update this count");
}

// ─── Cross-file frees_params (MEM31-C) ──────────────────────────────────────

fn manifest_mem31() -> PathBuf {
    fixtures().join("manifest_mem31.toml")
}

/// The loop-array check reports an array whose elements a loop allocates
/// only when this function is the one that should release them. Returned to
/// the caller, kept in a file-scope table, or released by an unwind loop
/// through a project deallocator: none is a loop-array finding. Every
/// real-world loop-array finding relocated to these shapes was one of them.
#[test]
fn loop_array_elements_owned_elsewhere_are_not_reported() {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cli/loop_array_ownership");
    for name in [
        "returned_to_caller.c",
        "global_table.c",
        "released_by_unwind_loop.c",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out.json");
        let (code, _, _) = run_aurora_lint(&[
            dir.join(name).to_str().unwrap(),
            "-m",
            manifest_mem31().to_str().unwrap(),
            "-e",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0);
        let violations: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        let loop_findings: Vec<_> = violations
            .iter()
            .filter(|v| {
                v["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("elements allocated in loop"))
            })
            .collect();
        assert!(loop_findings.is_empty(), "{name}: {loop_findings:?}");
    }
}

/// An array whose elements are allocated in a loop is reported at the
/// `array[i] = malloc(...)` that allocates them, not at line 1.
///
/// Both loop-array messages carried a hardcoded `line: 1, column: 1`, so every
/// such finding in one file shared the key (file, 1, MEM31-C) and named a
/// construct that is not on the line. The generated fixture test only sees
/// whether MEM31-C fires, so the line is asserted here from the fixture's own
/// LOOP-ALLOC-SITE tags.
#[test]
fn loop_allocated_array_is_reported_at_its_allocation_site() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "src/rules/cert_c/MEM/MEM31-C/tests/fail/\
         loop_allocated_array_reports_the_allocation_site.c",
    );

    let (code, _, _) = run_aurora_lint(&[
        fixture.to_str().unwrap(),
        "-m",
        manifest_mem31().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let loop_findings: Vec<_> = violations
        .iter()
        .filter(|v| {
            v["message"]
                .as_str()
                .is_some_and(|m| m.contains("elements allocated in loop"))
        })
        .collect();

    let source = std::fs::read_to_string(&fixture).unwrap();
    let tagged: Vec<u64> = source
        .lines()
        .enumerate()
        .filter(|(_, text)| text.contains("LOOP-ALLOC-SITE"))
        .map(|(idx, _)| idx as u64 + 1)
        .collect();
    assert_eq!(tagged.len(), 2, "fixture tags changed; update this count");

    assert_eq!(
        loop_findings.len(),
        tagged.len(),
        "expected one loop-array finding per tagged allocation, got {:?}",
        loop_findings
            .iter()
            .map(|v| (v["line"].clone(), v["message"].clone()))
            .collect::<Vec<_>>()
    );
    for line in &tagged {
        assert_eq!(
            loop_findings
                .iter()
                .filter(|v| v["line"].as_u64() == Some(*line))
                .count(),
            1,
            "line {line}: expected exactly one loop-array finding here"
        );
    }
    assert!(
        !violations
            .iter()
            .any(|v| v["line"].as_u64() == Some(1) && v["rule_id"] == "MEM31-C"),
        "a MEM31-C finding is still reported at line 1"
    );
}

#[test]
fn crossfile_frees_param_suppresses_leak() {
    // caller_good.c allocates and passes to cleanup_buffer() (defined in cleanup.c).
    // With -d, prescan knows cleanup_buffer frees param 0 → no MEM31-C leak.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_frees");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("caller_good.c").to_str().unwrap(),
        "-m",
        manifest_mem31().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let mem31: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "MEM31-C")
        .collect();
    assert!(
        mem31.is_empty(),
        "With -d, cleanup_buffer() frees param 0 → no MEM31-C leak in caller_good.c"
    );
}

#[test]
fn crossfile_frees_param_not_suppressed_without_d_flag() {
    // Without -d, aurora-lint can't know that cleanup_buffer frees param → MEM31-C flags leak.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_frees");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("caller_good.c").to_str().unwrap(),
        "-m",
        manifest_mem31().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let mem31: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "MEM31-C")
        .collect();
    assert!(
        !mem31.is_empty(),
        "Without -d, cleanup_buffer() is unknown → MEM31-C should flag leak"
    );
}

#[test]
fn crossfile_actual_leak_detected() {
    // caller_leak.c allocates and never frees — MEM31-C should flag regardless of -d.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_frees");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("caller_leak.c").to_str().unwrap(),
        "-m",
        manifest_mem31().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let mem31: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "MEM31-C")
        .collect();
    assert!(
        !mem31.is_empty(),
        "Actual leak (no free, no cleanup call) should be flagged even with -d"
    );
}

#[test]
fn crossfile_header_constructor_returns_allocation_flags_leak() {
    // make_thing() is a header-defined (static inline) constructor: it calls
    // os_zalloc(), itself header-defined, and returns the result. Both
    // functions are resolved only via #include + -I (not -d), so crediting
    // make_thing() with returns_allocation depends on propagate_returns_
    // allocation rerunning in resolve_includes's re-propagation block
    // . Before that fix this leak was dark.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_returns_allocation");
    let include_dir = fixtures().join("crossfile_returns_allocation_include");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("caller.c").to_str().unwrap(),
        "-m",
        manifest_mem31().to_str().unwrap(),
        "-I",
        include_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let mem31: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "MEM31-C")
        .collect();
    assert!(
        !mem31.is_empty(),
        "make_thing()'s header-defined constructor result is dropped — MEM31-C should flag the leak"
    );
}

// ─── DCL31-C's project-wide switch-off for missing generated headers ─────────

/// Scan `dcl31_offswitch/<project>` with `-I <include>` under DCL31-C and
/// return (lines DCL31-C flagged, stderr).
fn dcl31_offswitch_scan(project: &str, include: &str) -> (Vec<u64>, String) {
    let base = fixtures().join("dcl31_offswitch");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        base.join(project).to_str().unwrap(),
        "-m",
        manifest_dcl31().to_str().unwrap(),
        "-I",
        base.join(include).to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let lines = violations
        .iter()
        .filter(|v| v["rule_id"] == "DCL31-C")
        .map(|v| v["line"].as_u64().unwrap())
        .collect();
    (lines, stderr)
}

#[test]
fn an_include_inside_a_system_header_does_not_switch_dcl31_off() {
    // c-ares' ares.h, reduced: a header off the project, on the search path,
    // includes headers that don't exist on this host while a `sys/` directory
    // sits beside it. Those are the system's missing headers, not the
    // project's, so the undeclared-call check keeps running.
    let (lines, stderr) = dcl31_offswitch_scan("system_includer", "sysinc");
    assert_eq!(lines, vec![6], "never_declared() should be flagged");
    assert!(!stderr.contains("DCL31-C"), "{stderr}");
}

#[test]
fn an_include_in_a_file_proven_dead_arm_does_not_switch_dcl31_off() {
    let (lines, stderr) = dcl31_offswitch_scan("dead_arm", "dead_arm/include");
    assert_eq!(lines, vec![5], "never_declared() should be flagged");
    assert!(!stderr.contains("DCL31-C"), "{stderr}");
}

#[test]
fn a_project_header_off_the_search_path_does_not_switch_dcl31_off() {
    // hostap, reduced: wpa/main.c includes "utils/common.h", which the real
    // build finds through -I src. wpa/utils/ exists too, so the include looks
    // like a missing project header, but the project has the file: the
    // search path is incomplete, nothing was generated.
    let (lines, stderr) = dcl31_offswitch_scan("header_elsewhere", "header_elsewhere/wpa");
    assert_eq!(lines, vec![5], "never_declared() should be flagged");
    assert!(!stderr.contains("DCL31-C"), "{stderr}");
}

#[test]
fn dcl31_stands_down_only_in_files_that_reach_a_missing_generated_header() {
    // One file includes the generated header (through object/structures.h)
    // and goes quiet; its sibling includes nothing generated and is still
    // checked. The warning names the quiet files, not the whole project.
    let base = fixtures().join("dcl31_offswitch");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        base.join("generated_partial").to_str().unwrap(),
        "-m",
        manifest_dcl31().to_str().unwrap(),
        "-I",
        base.join("generated_partial/include").to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let flagged: Vec<(String, u64)> = violations
        .iter()
        .filter(|v| v["rule_id"] == "DCL31-C")
        .map(|v| {
            let file = v["file"].as_str().unwrap();
            let name = file.rsplit('/').next().unwrap().to_string();
            (name, v["line"].as_u64().unwrap())
        })
        .collect();
    assert_eq!(flagged, vec![("sibling.c".to_string(), 4)]);
    let warning = stderr
        .lines()
        .find(|l| l.contains("DCL31-C"))
        .unwrap_or_else(|| panic!("no stand-down warning in: {stderr}"));
    // Headers are scanned files too: object/structures.h itself includes the
    // generated header.
    assert!(warning.contains("2 of 3 files"), "{warning}");
    assert!(warning.contains("uses_gen.c"), "{warning}");
    assert!(!warning.contains("sibling.c"), "{warning}");
    assert!(warning.contains("object/structures_gen.h"), "{warning}");
}

#[test]
fn dcl31_follows_includes_beyond_the_search_path_to_a_generated_header() {
    // seL4, reduced: src/apic.c includes <arch/machine.h>, which only the
    // per-architecture -I include/arch/x86 would find. The scan is given -I
    // include, follows the project files whose path ends in arch/machine.h
    // (x86 and arm variants), and through the x86 one reaches the generated
    // arch/object/structures_gen.h, so apic.c stands down. other.c includes
    // nothing and is still checked.
    let base = fixtures().join("dcl31_offswitch");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        base.join("generated_beyond_search_path").to_str().unwrap(),
        "-m",
        manifest_dcl31().to_str().unwrap(),
        "-I",
        base.join("generated_beyond_search_path/include")
            .to_str()
            .unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let flagged: Vec<(String, u64)> = violations
        .iter()
        .filter(|v| v["rule_id"] == "DCL31-C")
        .map(|v| {
            let file = v["file"].as_str().unwrap();
            let name = file.rsplit('/').next().unwrap().to_string();
            (name, v["line"].as_u64().unwrap())
        })
        .collect();
    assert_eq!(flagged, vec![("other.c".to_string(), 3)]);
    let warning = stderr
        .lines()
        .find(|l| l.contains("DCL31-C"))
        .unwrap_or_else(|| panic!("no stand-down warning in: {stderr}"));
    assert!(warning.contains("apic.c"), "{warning}");
    assert!(
        warning.contains("arch/object/structures_gen.h"),
        "{warning}"
    );
}

#[test]
fn a_missing_generated_project_header_switches_dcl31_off_and_says_so() {
    // seL4's layout: the project has include/object/ but structures_gen.h is
    // emitted at build time, so every declaration in it is invisible and the
    // undeclared-call check stands down -- naming the rule, the project and
    // the header rather than going quiet.
    let (lines, stderr) = dcl31_offswitch_scan("generated", "generated/include");
    assert!(
        lines.is_empty(),
        "pte_new() is declared in the missing header"
    );
    let warning = stderr
        .lines()
        .find(|l| l.contains("DCL31-C"))
        .unwrap_or_else(|| panic!("no switch-off warning in: {stderr}"));
    assert!(warning.contains("dcl31_offswitch/generated"), "{warning}");
    assert!(warning.contains("object/structures_gen.h"), "{warning}");
}

// ─── Build-generated headers reach only the code their configuration compiles ─

/// A project whose build tree generated a declaration list with an inline
/// accessor (`obj/structs_gen.h`) and a configuration value (`MAX_NODES`), and
/// two sources that use them alike: `member.c`, which the database compiles,
/// and `other.c`, which it does not. Returns (tempdir, project, build).
fn generated_headers_project(entry_dir_is_project: bool) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let build = dir.path().join("build");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::create_dir_all(project.join("include/obj")).unwrap();
    std::fs::create_dir_all(build.join("gen/obj")).unwrap();
    std::fs::write(
        project.join("include/obj/types.h"),
        "struct widget { int size; };\nint cpu(void);\n",
    )
    .unwrap();
    std::fs::write(
        build.join("gen/obj/structs_gen.h"),
        "#include <obj/types.h>\n\
         static inline int widget_get_size(const struct widget *w) { return w->size; }\n\
         int widget_count(void);\n",
    )
    .unwrap();
    std::fs::write(build.join("gen/config_gen.h"), "#define MAX_NODES 1\n").unwrap();
    for f in ["member", "other"] {
        std::fs::write(
            project.join(format!("src/{f}.c")),
            format!(
                "#include <obj/structs_gen.h>\n#include <config_gen.h>\n\
                 #define LOG(x) ((void)0)\n\
                 int {f}_nodes[MAX_NODES];\n\
                 int {f}_use(const struct widget *w)\n{{\n\
                 \x20   LOG(widget_get_size(w));\n\
                 \x20   widget_count();\n\
                 \x20   {f}_only_accessor(w);\n\
                 \x20   return {f}_nodes[cpu()];\n}}\n"
            ),
        )
        .unwrap();
    }
    std::fs::write(
        project.join("manifest.toml"),
        "[metadata]\nname = \"generated headers\"\nversion = \"1.0.0\"\n\
         description = \"t\"\ncert_version = \"2016\"\n\n\
         [rules.cert_c.DCL31-C]\nenabled = true\n\n\
         [rules.cert_c.PRE31-C]\nenabled = true\n\n\
         [rules.cert_c.ARR30-C]\nenabled = true\n",
    )
    .unwrap();
    let entry_dir = if entry_dir_is_project {
        &project
    } else {
        &build
    };
    let db = serde_json::json!([{
        "directory": entry_dir,
        "file": project.join("src/member.c"),
        "arguments": ["cc", "-I", project.join("include"), "-I", build.join("gen"),
                      "-c", project.join("src/member.c")],
    }]);
    std::fs::write(build.join("compile_commands.json"), db.to_string()).unwrap();
    (dir, project, build)
}

/// Scan `project` under the strict policy; (exit code, stderr, sorted
/// "file:line:rule" keys).
fn generated_headers_scan(project: &std::path::Path, extra: &[&str]) -> (i32, String, Vec<String>) {
    let out = project.join("out.json");
    let manifest = project.join("manifest.toml");
    let mut args = vec![
        project.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "--profile",
        "strict",
        "-e",
        out.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let (code, _, stderr) = run_aurora_lint(&args);
    let mut keys: Vec<String> = std::fs::read_to_string(&out)
        .map(|c| {
            serde_json::from_str::<Vec<serde_json::Value>>(&c)
                .unwrap()
                .iter()
                .map(|v| {
                    let file = v["file"].as_str().unwrap().replace('\\', "/");
                    let name = file.rsplit('/').next().unwrap().to_string();
                    format!("{name}:{}:{}", v["line"], v["rule_id"].as_str().unwrap())
                })
                .collect()
        })
        .unwrap_or_default();
    keys.sort();
    (code, stderr, keys)
}

/// What a file the configuration compiles keeps, from the generated headers:
/// a pure callee body (no strict PRE31-C), the real size (ARR30-C), and its
/// own undeclared call (DCL31-C).
const MEMBER_FINDINGS: [&str; 2] = ["member.c:10:ARR30-C", "member.c:9:DCL31-C"];

#[test]
fn generated_headers_reach_only_the_files_their_configuration_compiles() {
    let (_dir, project, build) = generated_headers_project(false);
    let db = build.join("compile_commands.json");
    let (code, stderr, keys) =
        generated_headers_scan(&project, &["--compile-commands", db.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    // other.c is analysed as if the generated headers were missing: DCL31-C
    // stands down (and says so), ARR30-C has no size, and the accessor's body
    // is unknown, so strict PRE31-C reports the skipped argument.
    let mut want: Vec<String> = MEMBER_FINDINGS.iter().map(|s| s.to_string()).collect();
    want.push("other.c:7:PRE31-C".into());
    want.sort();
    assert_eq!(keys, want, "{stderr}");
    assert!(
        stderr.contains("2 build-generated header(s) recognised; 1 of 2 scanned .c files"),
        "{stderr}"
    );
    assert!(
        stderr.contains("undeclared-function check off in 1 of 2 files")
            && stderr.contains("other.c"),
        "{stderr}"
    );
}

#[test]
fn a_database_naming_sources_relative_to_its_build_directory_is_out_of_source() {
    // Meson writes `file` and include directories relative to the build
    // directory: `../project/src/member.c` is outside it, not inside.
    let (_dir, project, build) = generated_headers_project(false);
    let db = serde_json::json!([{
        "directory": build,
        "file": "../project/src/member.c",
        "arguments": ["cc", "-I", "../project/include", "-I", "gen",
                      "-c", "../project/src/member.c"],
    }]);
    let db_path = build.join("compile_commands.json");
    std::fs::write(&db_path, db.to_string()).unwrap();
    let (code, stderr, keys) =
        generated_headers_scan(&project, &["--compile-commands", db_path.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    let mut want: Vec<String> = MEMBER_FINDINGS.iter().map(|s| s.to_string()).collect();
    want.push("other.c:7:PRE31-C".into());
    want.sort();
    assert_eq!(keys, want, "{stderr}");
}

#[test]
fn an_in_source_build_needs_its_generated_tree_declared() {
    // The database's working directory is the project, so nothing in it marks
    // build/gen as the build's own: every file reads the generated headers.
    let (_dir, project, build) = generated_headers_project(true);
    let db = build.join("compile_commands.json");
    let (_, stderr, keys) =
        generated_headers_scan(&project, &["--compile-commands", db.to_str().unwrap()]);
    assert!(
        keys.contains(&"other.c:10:ARR30-C".to_string()),
        "{keys:?}\n{stderr}"
    );
    assert!(!stderr.contains("build-generated header"), "{stderr}");

    let gen = build.join("gen");
    let (code, stderr, keys) = generated_headers_scan(
        &project,
        &[
            "--compile-commands",
            db.to_str().unwrap(),
            "--generated-include",
            gen.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(
        !keys.contains(&"other.c:10:ARR30-C".to_string()),
        "{keys:?}"
    );
    assert!(keys.contains(&"other.c:7:PRE31-C".to_string()), "{keys:?}");
}

#[test]
fn a_generated_unit_names_the_sources_it_compiles_with_line_directives() {
    // A build that concatenates its sources into one generated unit lists
    // only that unit in its database; its #line markers name the members.
    let (_dir, project, build) = generated_headers_project(false);
    let unit = build.join("all.c");
    std::fs::write(
        &unit,
        format!(
            "#line 1 \"{}\"\nint member_use_placeholder;\n",
            project.join("src/member.c").display()
        ),
    )
    .unwrap();
    let db = serde_json::json!([{
        "directory": build,
        "file": unit,
        "arguments": ["cc", "-I", project.join("include"), "-I", build.join("gen"), "-c", unit],
    }]);
    let db_path = build.join("compile_commands.json");
    std::fs::write(&db_path, db.to_string()).unwrap();
    let (code, stderr, keys) =
        generated_headers_scan(&project, &["--compile-commands", db_path.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        keys.contains(&"member.c:10:ARR30-C".to_string()),
        "{keys:?}\n{stderr}"
    );
    assert!(
        !keys.contains(&"member.c:7:PRE31-C".to_string()),
        "{keys:?}"
    );
    assert!(keys.contains(&"other.c:7:PRE31-C".to_string()), "{keys:?}");
}

#[test]
fn a_saved_prescan_keeps_the_context_without_generated_headers() {
    let (dir, project, build) = generated_headers_project(false);
    let db = build.join("compile_commands.json");
    let cache = dir.path().join("prescan.bin");
    let (_, _, live) = generated_headers_scan(
        &project,
        &[
            "--compile-commands",
            db.to_str().unwrap(),
            "--save-prescan",
            cache.to_str().unwrap(),
        ],
    );
    let (code, stderr, loaded) = generated_headers_scan(
        &project,
        &[
            "--compile-commands",
            db.to_str().unwrap(),
            "--load-prescan",
            cache.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(loaded, live);
    // A run that recognises no generated headers refuses the split cache.
    let (code, stderr, _) =
        generated_headers_scan(&project, &["--load-prescan", cache.to_str().unwrap()]);
    assert_ne!(code, 0, "{stderr}");
}

#[test]
fn reports_name_what_is_missing_for_the_files_outside_the_configuration() {
    // other.c reaches the generated config through a project header; in its
    // context that header's #include is unresolved, and both reports say so.
    let (dir, project, build) = generated_headers_project(false);
    std::fs::write(
        project.join("include/common.h"),
        "#include <config_gen.h>\nint common_value(void);\n",
    )
    .unwrap();
    let other = project.join("src/other.c");
    let text = std::fs::read_to_string(&other).unwrap();
    std::fs::write(&other, format!("#include <common.h>\n{text}")).unwrap();
    let db = build.join("compile_commands.json");
    let headers = dir.path().join("headers.json");
    let gaps = dir.path().join("gaps.json");
    let gaps_arg = format!("--report-macro-gaps={}", gaps.display());
    let (code, stderr, _) = generated_headers_scan(
        &project,
        &[
            "--compile-commands",
            db.to_str().unwrap(),
            "--report-headers",
            headers.to_str().unwrap(),
            &gaps_arg,
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&headers).unwrap()).unwrap();
    let rows = report["unresolved"].as_array().unwrap();
    assert!(
        rows.iter().any(|r| r["spelling"] == "config_gen.h"
            && r["includer"].as_str().unwrap().ends_with("common.h")),
        "{report:#}"
    );
    let gaps: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&gaps).unwrap()).unwrap();
    assert!(
        gaps["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "unresolved-include"
                && g["name"]
                    .as_str()
                    .is_some_and(|n| n.contains("config_gen.h"))),
        "{gaps:#}"
    );
}

#[test]
fn arms_the_configuration_leaves_off_read_no_generated_facts() {
    // member.c is compiled, but its FEATURE_X arm and its MAX_NODES > 1 arm
    // are not: there, the accessor's declaration and the array size the
    // generated headers supply belong to another configuration.
    let (_dir, project, build) = generated_headers_project(false);
    std::fs::write(
        project.join("src/member.c"),
        "#include <obj/structs_gen.h>\n#include <config_gen.h>\n\
         int member_nodes[MAX_NODES];\n\
         int member_use(const struct widget *w)\n{\n\
         \x20   widget_count();\n\
         \x20   member_missing();\n\
         #ifdef FEATURE_X\n\
         \x20   feature_accessor(w);\n\
         #endif\n\
         #if MAX_NODES > 1\n\
         \x20   return member_nodes[cpu()];\n\
         #else\n\
         \x20   return member_nodes[cpu()] + widget_get_size(w);\n\
         #endif\n}\n",
    )
    .unwrap();
    let db = build.join("compile_commands.json");
    let (code, stderr, keys) =
        generated_headers_scan(&project, &["--compile-commands", db.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    let member: Vec<&String> = keys.iter().filter(|k| k.starts_with("member.c")).collect();
    // Compiled lines keep the generated facts: the real undeclared call and
    // the size-1 array in the #else arm the configuration takes.
    assert!(
        keys.contains(&"member.c:7:DCL31-C".to_string()),
        "{member:?}\n{stderr}"
    );
    assert!(
        keys.contains(&"member.c:14:ARR30-C".to_string()),
        "{member:?}"
    );
    // Excluded arms read the context without them: no undeclared accessor
    // (the declaration list is incomplete there), no size-1 array.
    assert!(
        !keys.contains(&"member.c:9:DCL31-C".to_string()),
        "{member:?}"
    );
    assert!(
        !keys.contains(&"member.c:12:ARR30-C".to_string()),
        "{member:?}"
    );
}

#[test]
fn arms_are_decided_the_same_way_on_every_run() {
    // h1.h derives MODE from A_ON, which only h2.h defines: whichever header
    // is read first, the configuration takes the MODE == 1 arm, on every
    // run.
    let (_dir, project, build) = generated_headers_project(false);
    std::fs::write(
        project.join("include/h1.h"),
        "#ifndef A_ON\n#define MODE 2\n#else\n#define MODE 1\n#endif\n",
    )
    .unwrap();
    std::fs::write(project.join("include/h2.h"), "#define A_ON 1\n").unwrap();
    std::fs::write(
        project.join("src/member.c"),
        "#include <obj/structs_gen.h>\n#include <config_gen.h>\n\
         #include <h1.h>\n#include <h2.h>\n\
         int member_nodes[MAX_NODES];\n\
         int member_use(void)\n{\n\
         #if MODE == 1\n\
         \x20   return member_nodes[cpu()];\n\
         #else\n\
         \x20   return member_nodes[cpu() + 1];\n\
         #endif\n}\n",
    )
    .unwrap();
    let db = build.join("compile_commands.json");
    let mut runs = Vec::new();
    for _ in 0..8 {
        let (code, stderr, keys) =
            generated_headers_scan(&project, &["--compile-commands", db.to_str().unwrap()]);
        assert_eq!(code, 0, "{stderr}");
        let member: Vec<String> = keys
            .into_iter()
            .filter(|k| k.starts_with("member.c"))
            .collect();
        // The compiled arm keeps the size-1 array; the other arm does not.
        assert!(
            member.contains(&"member.c:9:ARR30-C".to_string()),
            "{member:?}"
        );
        assert!(
            !member.contains(&"member.c:11:ARR30-C".to_string()),
            "{member:?}"
        );
        runs.push(member);
    }
    assert!(runs.windows(2).all(|w| w[0] == w[1]), "{runs:?}");
}

#[test]
fn a_split_file_the_input_guard_refuses_is_never_parsed() {
    // member.c is split by arm, but it is over --max-file-size: it is
    // refused, once, and neither pass parses it (ADR-0017).
    let (_dir, project, build) = generated_headers_project(false);
    let padding = "/* padding */\n".repeat(80 * 1024);
    std::fs::write(
        project.join("src/member.c"),
        format!(
            "#include <config_gen.h>\n\
             int member_nodes[MAX_NODES];\n\
             void member_use(void)\n{{\n\
             #if MAX_NODES > 1\n\
             \x20   int local[2];\n\
             \x20   local[5] = member_nodes[0];\n\
             #endif\n}}\n{padding}"
        ),
    )
    .unwrap();
    let db = build.join("compile_commands.json");
    let (code, stderr, keys) = generated_headers_scan(
        &project,
        &[
            "--compile-commands",
            db.to_str().unwrap(),
            "-j",
            "2",
            "--max-file-size",
            "1",
        ],
    );
    let member: Vec<&String> = keys.iter().filter(|k| k.starts_with("member.c")).collect();
    assert!(member.is_empty(), "{member:?}\n{stderr}");
    assert_eq!(code, 3, "{stderr}");
    assert!(
        stderr.contains("1 unit(s) of work did not finish in 1 file(s)"),
        "{stderr}"
    );
}

#[test]
fn a_generated_include_inside_the_scanned_tree_is_refused() {
    let (_dir, project, _build) = generated_headers_project(false);
    let inside = project.join("include");
    let (code, stderr, _) =
        generated_headers_scan(&project, &["--generated-include", inside.to_str().unwrap()]);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("inside the scanned tree"), "{stderr}");
}

// ─── Cross-file header-declared functions (DCL15-C) ─────────────────────────

fn manifest_dcl15() -> PathBuf {
    fixtures().join("manifest_dcl15.toml")
}

#[test]
fn crossfile_header_declared_suppresses_dcl15c() {
    // impl.c defines compute_value() and print_result() prototyped in public_api.h.
    // With -d, prescan sees the header prototypes → DCL15-C should NOT flag them.
    // internal_helper() has no header prototype → should still be flagged.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_header");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("impl.c").to_str().unwrap(),
        "-m",
        manifest_dcl15().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let dcl15: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "DCL15-C")
        .collect();

    // Should flag internal_helper but NOT compute_value or print_result
    let flagged_names: Vec<String> = dcl15
        .iter()
        .map(|v| v["message"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        !flagged_names.iter().any(|m| m.contains("compute_value")),
        "compute_value() has header prototype — DCL15-C should not flag it"
    );
    assert!(
        !flagged_names.iter().any(|m| m.contains("print_result")),
        "print_result() has header prototype — DCL15-C should not flag it"
    );
    assert!(
        flagged_names.iter().any(|m| m.contains("internal_helper")),
        "internal_helper() has no header prototype — DCL15-C should flag it"
    );
}

/// An `#include` in an arm the file proves is never compiled -- `#if 0`, or
/// an arm its own `#define` rules out -- is no include edge, so a header
/// reached only that way lends the file none of its definitions: a local
/// named `STATIC` stays a variable and keeps its DCL00-C finding. A live
/// include of the same header still makes `STATIC` the keyword.
#[test]
fn a_header_reached_only_through_a_dead_include_is_not_visible() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("s.h"),
        "#define STATIC static\ntypedef int myint;\n",
    )
    .unwrap();
    let local = "int f(void) {\n    int STATIC = 5;\n    return STATIC;\n}\n";
    std::fs::write(
        proj.join("if0.c"),
        format!("#if 0\n#include \"s.h\"\n#endif\n\n{local}"),
    )
    .unwrap();
    std::fs::write(
        proj.join("ruled_out.c"),
        format!("#define HAVE_S\n#ifndef HAVE_S\n#include \"s.h\"\n#endif\n{local}"),
    )
    .unwrap();
    std::fs::write(
        proj.join("live.c"),
        "#include \"s.h\"\nSTATIC myint helper(void) { return 1; }\n\
         int live_api(void) { return helper(); }\n",
    )
    .unwrap();
    let json = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        proj.to_str().unwrap(),
        "-d",
        proj.to_str().unwrap(),
        "--rules",
        "DCL00-C,DCL15-C",
        "-e",
        json.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    let found: Vec<(String, u64, String)> = rows
        .iter()
        .map(|r| {
            let file = r["file"].as_str().unwrap_or("");
            let name = file.rsplit('/').next().unwrap_or(file).to_string();
            (
                name,
                r["line"].as_u64().unwrap_or(0),
                r["rule_id"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    let has = |file: &str, line: u64, rule: &str| {
        found
            .iter()
            .any(|(f, l, r)| f == file && *l == line && r == rule)
    };
    assert!(has("if0.c", 6, "DCL00-C"), "{found:?}");
    assert!(has("ruled_out.c", 6, "DCL00-C"), "{found:?}");
    assert!(!has("live.c", 2, "DCL15-C"), "{found:?}");
}

/// A storage-class macro is read as its keyword only by the files that can
/// see its definition: a header's `#define STATIC static` repairs its
/// includer, an unrelated test stub's empty `#define STATIC` does not veto
/// it, and another file's `#define PRIVATE static` leaves a local named
/// `PRIVATE` alone in a file that never includes it. A header's `#ifndef`
/// default and a file's own empty redefinition keep the name as written.
#[test]
fn a_storage_class_macro_is_read_only_where_its_definition_is_visible() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("util.h"),
        "#ifndef UTIL_H\n#define UTIL_H\n#define STATIC static\ntypedef int myint;\n#endif\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("a.c"),
        "#include \"util.h\"\nSTATIC myint helper(void) { return 1; }\n\
         STATIC struct { int a; } s_state;\n\
         int a_api(void) { return helper() + s_state.a; }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("stub.c"),
        "#define STATIC\nSTATIC int stub(void) { return 0; }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("mod.c"),
        "#define PRIVATE static\nPRIVATE int counter;\nint mod_api(void) { return counter; }\n",
    )
    .unwrap();
    // other.c has an include graph that reaches neither mod.c nor stub.c.
    std::fs::write(proj.join("types.h"), "typedef int count_t;\n").unwrap();
    std::fs::write(
        proj.join("other.c"),
        "#include \"types.h\"\nint scale(int v) {\n    int PRIVATE = v * 2;\n\
         return PRIVATE + 1;\n}\nint bump(void) {\n    int PRIVATE;\n    return 0;\n}\n",
    )
    .unwrap();
    // A header's `#ifndef` default and a file's own empty redefinition are
    // configurations in which the name is not `static`.
    std::fs::write(
        proj.join("defaults.h"),
        "#ifndef PRIV_FN\n#define PRIV_FN static\n#endif\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("b.c"),
        "#include \"defaults.h\"\ntypedef int bint;\nPRIV_FN bint b_fn(void) { return 0; }\n\
         int b_api(void) { return b_fn(); }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("c.c"),
        "#include \"util.h\"\n#undef STATIC\n#define STATIC\n\
         STATIC myint c_fn(void) { return 0; }\nint c_api(void) { return c_fn(); }\n",
    )
    .unwrap();
    let json = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        proj.to_str().unwrap(),
        "-d",
        proj.to_str().unwrap(),
        "--rules",
        "DCL00-C,DCL15-C,DCL19-C,MSC13-C,MSC37-C",
        "-e",
        json.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    let found: Vec<(String, u64, String)> = rows
        .iter()
        .map(|r| {
            let file = r["file"].as_str().unwrap_or("");
            let name = file.rsplit('/').next().unwrap_or(file).to_string();
            (
                name,
                r["line"].as_u64().unwrap_or(0),
                r["rule_id"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    let has = |file: &str, line: u64, rule: &str| {
        found
            .iter()
            .any(|(f, l, r)| f == file && *l == line && r == rule)
    };
    for (line, rule) in [
        (2, "DCL15-C"),
        (2, "DCL19-C"),
        (3, "MSC13-C"),
        (3, "MSC37-C"),
    ] {
        assert!(!has("a.c", line, rule), "a.c:{line} {rule}: {found:?}");
    }
    assert!(has("stub.c", 2, "DCL15-C"), "{found:?}");
    assert!(has("b.c", 3, "DCL15-C"), "{found:?}");
    assert!(has("c.c", 4, "DCL15-C"), "{found:?}");
    assert!(has("other.c", 3, "DCL00-C"), "{found:?}");
    assert!(has("other.c", 7, "MSC13-C"), "{found:?}");
}

fn manifest_sig01() -> PathBuf {
    fixtures().join("manifest_sig01.toml")
}

#[test]
fn crossfile_header_declared_signal_handler_is_registered() {
    // main.c passes on_int to signal(); on_int is only declared, in
    // handlers.h, and defined in handlers.c. The handler resolves through
    // the project's header declarations, so SIG01-C sees the registration.
    // Before that, a handler with no declaration in the scanned file
    // registered nothing and the signal() call was dark.
    let fixture_dir = fixtures().join("crossfile_signal_handler");
    for with_d in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.json");
        let mut args = vec![
            fixture_dir.join("main.c").to_str().unwrap().to_string(),
            "-m".to_string(),
            manifest_sig01().to_str().unwrap().to_string(),
            "-e".to_string(),
            out.to_str().unwrap().to_string(),
        ];
        if with_d {
            args.push("-d".to_string());
            args.push(fixture_dir.to_str().unwrap().to_string());
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, _, _) = run_aurora_lint(&args);
        assert_eq!(code, 0);

        let content = std::fs::read_to_string(&out).unwrap();
        let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
        let sig01: Vec<_> = violations
            .iter()
            .filter(|v| v["rule_id"] == "SIG01-C" && v["line"] == 5)
            .collect();
        assert_eq!(
            sig01.len(),
            1,
            "signal(SIGINT, on_int) with a header-declared handler (with_d={with_d})"
        );
    }
}

fn manifest_sig34() -> PathBuf {
    fixtures().join("manifest_sig34.toml")
}

fn sig34_lines(file: &str) -> Vec<u64> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_sig34");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join(file).to_str().unwrap(),
        "-m",
        manifest_sig34().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    violations
        .iter()
        .filter(|v| v["rule_id"] == "SIG34-C")
        .map(|v| v["line"].as_u64().unwrap())
        .collect()
}

#[test]
fn crossfile_registered_handler_is_judged_where_it_is_defined() {
    // main.c registers on_int, which handlers.c defines and which calls
    // signal() on another signal. With -d the prescan carries the
    // registration across, so SIG34-C judges handlers.c's definition.
    assert_eq!(sig34_lines("handlers.c"), vec![6]);
}

#[test]
fn crossfile_registration_does_not_reach_a_static_namesake() {
    // other.c's static on_int is its own function, not the one main.c
    // registers, and nothing registers it.
    assert!(sig34_lines("other.c").is_empty());
}

fn sig31_lines(file: &str) -> Vec<u64> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_sig31");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join(file).to_str().unwrap(),
        "-m",
        fixtures().join("manifest_sig31.toml").to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    violations
        .iter()
        .filter(|v| v["rule_id"] == "SIG31-C")
        .map(|v| v["line"].as_u64().unwrap())
        .collect()
}

#[test]
fn sig31_handler_registered_in_another_file_is_checked_where_it_is_defined() {
    // main.c registers on_term, which handlers.c defines: its write to the
    // non-volatile sig_atomic_t is reported, the volatile one's is not.
    assert_eq!(sig31_lines("handlers.c"), vec![9]);
}

#[test]
fn sig31_registration_in_another_file_does_not_reach_a_static_namesake() {
    assert!(sig31_lines("other.c").is_empty());
}

/// SIG34-C findings in CERT's EX1 example, with or without the declared
/// persistent-handler environment.
fn sig34_ex1_lines(persistent: bool) -> Vec<u64> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let handler = fixtures().join("sig34_ex1").join("handler.c");
    let manifest = manifest_sig34();
    let mut args = vec![
        handler.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ];
    if persistent {
        args.extend(["--set", "signal_handlers_persistent=true"]);
    }
    let (code, _, _) = run_aurora_lint(&args);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let mut lines: Vec<u64> = violations
        .iter()
        .filter(|v| v["rule_id"] == "SIG34-C")
        .map(|v| v["line"].as_u64().unwrap())
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn sig34_ex1_needs_declared_persistent_handlers() {
    // Undeclared, the `#if !defined(_WIN32)` guard does not establish
    // persistence: both calls are reported.
    assert_eq!(sig34_ex1_lines(false), vec![5, 10]);
}

#[test]
fn sig34_ex1_covers_only_the_handlers_own_signal() {
    // Declared, the handler may reset its own signal (EX1), but changing
    // SIGUSR2's disposition is still reported.
    assert_eq!(sig34_ex1_lines(true), vec![10]);
}

/// FIO46-C findings, as `file:line`, for a directory where `fl.h` defines
/// `fclose` as a macro, `g.c` includes it, `h.c` includes it through `mid.h`,
/// and `f.c` does not include it.
fn fio46_unreached_macro_findings(search_path: bool) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let tree = fixtures().join("fio46_unreached_macro").join("f");
    let manifest = fixtures().join("manifest_fio46.toml");
    let mut args = vec![
        tree.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ];
    if search_path {
        args.extend(["-I", tree.to_str().unwrap()]);
    }
    let (code, _, _) = run_aurora_lint(&args);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let mut found: Vec<String> = violations
        .iter()
        .filter(|v| v["rule_id"] == "FIO46-C")
        .map(|v| {
            let file = v["file"].as_str().unwrap();
            let name = Path::new(file).file_name().unwrap().to_str().unwrap();
            format!("{name}:{}", v["line"])
        })
        .collect();
    found.sort();
    found
}

#[test]
fn fio46_macro_counts_only_where_its_header_is_included() {
    // `fl.h`'s `fclose` macro calls `fl_fclose`; only `f.c`'s `fclose` is
    // the library's.
    assert_eq!(fio46_unreached_macro_findings(true), vec!["f.c:5"]);
}

#[test]
fn fio46_macro_header_is_found_by_quoted_include_without_a_search_path() {
    // With no -I the prescan resolves no includes, but `#include "fl.h"`
    // and `#include "mid.h"` are found in the includer's own directory.
    assert_eq!(fio46_unreached_macro_findings(false), vec!["f.c:5"]);
}

/// FIO42-C findings, as `file:line`, for a directory where `close.h`
/// defines `CLOSE(f)` as `fclose(f)`, `a.c` includes it and `b.c` does not.
fn fio42_header_macro_findings() -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let tree = fixtures().join("fio42_header_macro").join("f");
    let manifest = fixtures().join("manifest_fio42.toml");
    let (code, _, _) = run_aurora_lint(&[
        tree.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let mut found: Vec<String> = violations
        .iter()
        .filter(|v| v["rule_id"] == "FIO42-C")
        .map(|v| {
            let file = v["file"].as_str().unwrap();
            let name = Path::new(file).file_name().unwrap().to_str().unwrap();
            format!("{name}:{}", v["line"])
        })
        .collect();
    found.sort();
    found
}

#[test]
fn fio42_close_macro_counts_where_its_header_is_included() {
    // `a.c` closes through the header's `CLOSE`; in `b.c` the name reaches
    // no definition, so nothing shows the stream closed.
    assert_eq!(fio42_header_macro_findings(), vec!["b.c:4"]);
}

fn manifest_sig30() -> PathBuf {
    fixtures().join("manifest_sig30.toml")
}

#[test]
fn signal_handler_macros_are_judged_by_where_they_are_defined() {
    // sysalias.h sits outside the project, as a C library header would:
    // its remapping of signal() is the implementation's, and its unsafe
    // siglongjmp() is reported by the name the code wrote. projalias.h is
    // the project's own: its remapping of alarm() is judged by the target.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("sig30_macro_origin");
    let project = fixture_dir.join("project");
    let (code, _, _) = run_aurora_lint(&[
        project.join("main.c").to_str().unwrap(),
        "-m",
        manifest_sig30().to_str().unwrap(),
        "-d",
        project.to_str().unwrap(),
        "-I",
        fixture_dir.join("system").to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let found: Vec<(u64, String)> = violations
        .iter()
        .filter(|v| v["rule_id"] == "SIG30-C")
        .map(|v| {
            (
                v["line"].as_u64().unwrap(),
                v["message"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let expected = [
        (17, "calls 'project_alarm()' (through macro 'alarm')"),
        // The macro's parameter is shown as the argument it was given.
        (18, "calls '(g)->log()' (through macro 'CB')"),
        (19, "calls 'siglongjmp()' which"),
    ];
    assert_eq!(found.len(), expected.len(), "{found:?}");
    for ((line, message), (want_line, want)) in found.iter().zip(expected) {
        assert_eq!(*line, want_line, "{found:?}");
        assert!(message.contains(want), "{message}");
    }
}

fn sig30_calls(args: &[&str]) -> Vec<(u64, String)> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let manifest = manifest_sig30();
    let mut argv: Vec<&str> = args.to_vec();
    argv.extend([
        "-m",
        manifest.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    let (code, _, _) = run_aurora_lint(&argv);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    violations
        .iter()
        .filter(|v| v["rule_id"] == "SIG30-C")
        .map(|v| {
            (
                v["line"].as_u64().unwrap(),
                v["message"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn a_loaded_prescan_keeps_system_macros_outside_the_project() {
    // A context loaded from a cache carries the system header's definitions
    // too; they must not start counting as the project's when -I resolves
    // the same header again.
    let fixture_dir = fixtures().join("sig30_macro_origin");
    let project = fixture_dir.join("project");
    let main_c = project.join("main.c");
    let system = fixture_dir.join("system");
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = cache_dir.path().join("prescan.bin");
    let direct = sig30_calls(&[
        main_c.to_str().unwrap(),
        "-d",
        project.to_str().unwrap(),
        "-I",
        system.to_str().unwrap(),
        "--save-prescan",
        cache.to_str().unwrap(),
    ]);
    let loaded = sig30_calls(&[
        main_c.to_str().unwrap(),
        "--load-prescan",
        cache.to_str().unwrap(),
        "-I",
        system.to_str().unwrap(),
    ]);
    assert_eq!(loaded, direct);
    assert!(
        loaded
            .iter()
            .all(|(_, m)| !m.contains("__sysv_signal") && !m.contains("__longjmp_chk")),
        "{loaded:?}"
    );
}

#[test]
fn a_single_file_targets_own_tree_is_the_project() {
    // Outside any git repository, a lone file's project is its directory: a
    // header under it, reached through -I, is the project's own remapping.
    let src = fixtures().join("sig30_single_file_root");
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("include")).unwrap();
    for f in ["main.c", "include/remap.h"] {
        std::fs::copy(src.join(f), dir.path().join(f)).unwrap();
    }
    let found = sig30_calls(&[
        dir.path().join("main.c").to_str().unwrap(),
        "-I",
        dir.path().join("include").to_str().unwrap(),
    ]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0]
        .1
        .contains("calls 'project_alarm()' (through macro 'alarm')"));
}

#[test]
fn crossfile_sibling_header_suppresses_public_api_without_d_flag() {
    // aurora-lint auto-scans sibling .h files even without -d, so public API functions
    // declared in public_api.h should NOT be flagged by DCL15-C.
    // Only internal_helper() — which has no header prototype — should be flagged.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_header");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("impl.c").to_str().unwrap(),
        "-m",
        manifest_dcl15().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let dcl15: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "DCL15-C")
        .collect();

    // compute_value and print_result are in public_api.h — should not be flagged
    let flagged_names: Vec<_> = dcl15.iter().filter_map(|v| v["message"].as_str()).collect();
    assert!(
        flagged_names
            .iter()
            .all(|m| !m.contains("compute_value") && !m.contains("print_result")),
        "Public API functions declared in sibling header should not be flagged: {:?}",
        flagged_names
    );

    // internal_helper has no header prototype and must still be flagged
    assert!(
        flagged_names.iter().any(|m| m.contains("internal_helper")),
        "internal_helper() has no header prototype — DCL15-C should still flag it (got: {:?})",
        flagged_names
    );
}

// ─── Cross-file caller validation (ARR30-C) ─────────────────────────────────

fn manifest_arr30() -> PathBuf {
    fixtures().join("manifest_arr30.toml")
}

/// The message the unvalidated-parameter-index family reports under.
fn unvalidated_index_findings(out: &std::path::Path) -> Vec<String> {
    let content = std::fs::read_to_string(out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    violations
        .iter()
        .filter(|v| v["rule_id"] == "ARR30-C")
        .filter_map(|v| v["message"].as_str())
        .filter(|m| m.contains("unvalidated function parameter index"))
        .map(str::to_string)
        .collect()
}

/// ARR30-C's out-of-bounds lines ("file:line") scanning `file` with `-d`
/// over `project`.
fn arr30_findings(project: &std::path::Path, file: &str) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        project.join(file).to_str().unwrap(),
        "-m",
        manifest_arr30().to_str().unwrap(),
        "-d",
        project.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let mut lines: Vec<String> = violations
        .iter()
        .filter(|v| v["rule_id"] == "ARR30-C")
        .map(|v| format!("{file}:{}", v["line"]))
        .collect();
    lines.sort();
    lines
}

/// A row of an array typedef an included header defines is as long as the
/// header says: the typedef itself, an alias of it in another header, and
/// an array of another, each indexed one past a row.
#[test]
fn arr30_rows_of_an_included_header_array_typedef_are_checked() {
    let project = fixtures().join("crossfile_arr30_header_typedef");
    assert_eq!(
        arr30_findings(&project, "use.c"),
        ["use.c:12", "use.c:18", "use.c:24", "use.c:25", "use.c:6"],
    );
}

/// No row is reported where the header's typedef is indexed in bounds,
/// where a block's typedef hides it, or where the typedef is in a header
/// the file does not include.
#[test]
fn arr30_header_array_typedef_rows_in_bounds_or_out_of_reach_are_clean() {
    let project = fixtures().join("crossfile_arr30_header_typedef");
    assert!(arr30_findings(&project, "clean.c").is_empty());
}

/// A recall limit, pinned so that a change to it is seen: where the
/// header's arms give a typedef's rows two lengths, an index past the
/// shorter row is out of bounds in a configuration that compiles that arm,
/// and so a finding (ADR-0010, Decision 1). ARR30-C gives the typedef rows
/// only when every definition in reach agrees, and so misses it. Reporting
/// it would take the row from the arm whose configuration is out of
/// bounds, never a length that combines arms (Decision 4).
#[test]
fn arr30_header_array_typedef_rows_that_arms_disagree_on_are_a_recall_limit() {
    let project = fixtures().join("crossfile_arr30_header_typedef");
    assert!(arr30_findings(&project, "arms.c").is_empty());
}

#[test]
fn arr30_unvalidated_index_flagged_without_d_flag() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures()
            .join("crossfile_arr30_validated/invoke.c")
            .to_str()
            .unwrap(),
        "-m",
        manifest_arr30().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let findings = unvalidated_index_findings(&out);
    assert!(
        findings.iter().any(|m| m.contains("index")),
        "Without -d there is no call site to summarise, so invoke_inject's \
         index parameter must still be flagged (got: {:?})",
        findings
    );
}

/// `invoke_inject` is exported (declared in a header, not `static`), so its
/// caller set is open: a caller outside the project can pass any index. The
/// range check its one in-tree caller makes is not proof about the parameter
/// (ADR-0011), and the unchecked index is still reported with `-d`.
#[test]
fn arr30_exported_callee_is_not_proven_by_a_crossfile_caller() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures()
            .join("crossfile_arr30_validated/invoke.c")
            .to_str()
            .unwrap(),
        "-m",
        manifest_arr30().to_str().unwrap(),
        "-d",
        fixtures()
            .join("crossfile_arr30_validated")
            .to_str()
            .unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let findings = unvalidated_index_findings(&out);
    assert!(
        findings.iter().any(|m| m.contains("index")),
        "an exported callee's caller-side range check is not proof: \
         invoke_inject's index must still be flagged with -d (got: {:?})",
        findings
    );
}

#[test]
fn arr30_unvalidated_index_survives_one_unguarded_caller() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures()
            .join("crossfile_arr30_unvalidated/invoke.c")
            .to_str()
            .unwrap(),
        "-m",
        manifest_arr30().to_str().unwrap(),
        "-d",
        fixtures()
            .join("crossfile_arr30_unvalidated")
            .to_str()
            .unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let findings = unvalidated_index_findings(&out);
    assert!(
        findings.iter().any(|m| m.contains("index")),
        "raw_inject passes index unchecked, which must disqualify the \
         position for every caller (got: {:?})",
        findings
    );
}

fn manifest_arr36() -> PathBuf {
    fixtures().join("manifest_arr36.toml")
}

/// The cross-file half of ARR36-C's parameter model.
///
/// `span(const char *pos, const char *end)` is checked with no caller in its
/// own file, so the rule's file-local call-site pass has nothing to read and
/// the two parameters stay assumed to share an object. Only the prescan sees
/// `caller.c` handing it two different declared arrays.
#[test]
fn arr36_cross_file_caller_proves_distinct_arrays() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let project = fixtures().join("crossfile_arr36/distinct");

    let (code, _, _) = run_aurora_lint(&[
        project.join("callee.c").to_str().unwrap(),
        "-m",
        manifest_arr36().to_str().unwrap(),
        "-d",
        project.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert_eq!(
        violations.len(),
        1,
        "cross-file caller passes two distinct arrays, so `end - pos` is reportable: {}",
        content
    );
    assert_eq!(violations[0]["rule_id"], "ARR36-C");
}

/// The control for the test above: the same callee, whose only caller passes a
/// cursor and its bound derived from ONE buffer. Nothing proves two objects,
/// so the parameter pair stays assumed to share one.
#[test]
fn arr36_cross_file_caller_passing_one_buffer_proves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let project = fixtures().join("crossfile_arr36/shared");

    let (code, _, _) = run_aurora_lint(&[
        project.join("callee.c").to_str().unwrap(),
        "-m",
        manifest_arr36().to_str().unwrap(),
        "-d",
        project.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(
        violations.is_empty(),
        "one buffer walked by a cursor and its bound is not two arrays: {}",
        content
    );
}

// ─── Cross-file static caller (ENV33-C callers walk) ────────────────────────

fn manifest_env33() -> PathBuf {
    fixtures().join("manifest_env33.toml")
}

/// ENV33-C lines reported in `sink.c` when the whole project is prescanned.
fn env33_sink_lines(project: &str) -> Vec<u64> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join(project).join("sink.c").to_str().unwrap(),
        "-m",
        manifest_env33().to_str().unwrap(),
        "-d",
        fixtures().join(project).to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    violations
        .iter()
        .filter(|v| v["rule_id"] == "ENV33-C")
        .map(|v| v["line"].as_u64().unwrap())
        .collect()
}

/// A callers walk that climbs from the static sink() to its `static` caller
/// reads that caller's own summary, even though another file defines an
/// unrelated static of the same name. Its caller is clean and the chain is
/// closed (every function on it is `static` or declares no parameters), so
/// sink() is not flagged -- and the other file's `getenv` does not count
/// against it. The chain stays in one file because a cross-file caller has
/// external linkage, and an open caller set proves nothing (ADR-0011).
#[test]
fn callers_walk_reads_the_static_caller_it_reached() {
    assert_eq!(
        env33_sink_lines("crossfile_static_caller_clean"),
        Vec::<u64>::new()
    );
}

/// A header's `#define hrun system` is the callee in every build where
/// none of the file's own `#undef`s of `hrun` applies: before the file's
/// `#undef`, and outside the `#ifdef UNIT_TEST` arm that undefines it to
/// declare a mock, or outside the arm that defines a mock `hrun`. A call
/// inside an arm that undefines it calls no alias. After an `#undef` every
/// build makes, `hrun` is the file's own function, which the file defines
/// there: that definition is not what the calls before the `#undef` call.
#[test]
fn a_header_alias_of_system_stands_where_the_file_does_not_undefine_it() {
    assert_eq!(
        env33_sink_lines("header_alias_of_system_undefined_by_the_file"),
        vec![5, 14, 23, 34]
    );
}

/// An alias that a header, or another scanned file, defines as `execl` in
/// one arm and `system` in the other is `system` at the call, whichever arm
/// comes first: the `system` build is reported in every preset.
#[test]
fn an_alias_that_is_an_exec_in_one_arm_and_system_in_another_is_system() {
    assert_eq!(
        env33_sink_lines("header_alias_that_is_an_exec_in_one_arm_and_system_in_another"),
        vec![5]
    );
    assert_eq!(
        env33_sink_lines("alias_in_another_file_that_is_an_exec_in_one_arm_and_system_in_another"),
        vec![4]
    );
}

/// Another file's private `#define run system` never reaches this one, and
/// a function the file defines as `run` is its own: the call before the
/// file's own `#define run safe_run` calls it, not `system`, and so does a
/// call to `run2`, which the file defines but never `#define`s. A
/// parameter function pointer named `run3` is that pointer.
#[test]
fn a_function_the_file_defines_is_not_another_files_alias() {
    assert_eq!(
        env33_sink_lines("own_function_named_like_another_files_alias"),
        Vec::<u64>::new()
    );
}

/// `rule` lines reported in `project/sink.c`, the project prescanned whole
/// under `manifest`, optionally declared a closed program.
fn closed_program_lines(
    project: &str,
    manifest: &str,
    rule: &str,
    closed_program: bool,
) -> Vec<u64> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let project = fixtures().join(project);
    let sink = project.join("sink.c");
    let manifest = fixtures().join(manifest);
    let setting = format!("closed_program={closed_program}");
    let (code, _, _) = run_aurora_lint(&[
        sink.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "-d",
        project.to_str().unwrap(),
        "--set",
        &setting,
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let mut lines: Vec<u64> = violations
        .iter()
        .filter(|v| v["rule_id"] == rule)
        .map(|v| v["line"].as_u64().unwrap())
        .collect();
    lines.sort_unstable();
    lines
}

/// Undeclared, a non-static sink's in-tree callers are not all of its
/// callers (ADR-0011), so the literal its one caller passes proves nothing
/// and every format-string sink is reported.
#[test]
fn an_exported_sinks_literal_caller_proves_nothing_unless_the_program_is_closed() {
    assert_eq!(
        closed_program_lines(
            "closed_program_callers",
            "manifest_fio30.toml",
            "FIO30-C",
            false
        ),
        vec![9, 14, 19]
    );
}

/// Declared a closed program, the in-tree callers are all of them, so the
/// literal show_fixed's caller passes proves its format string safe.
/// show_by_pointer's address is stored, so a call through the pointer is
/// one no scan collects; show_arg is reached from main, which the
/// environment calls. Both stay reported.
#[test]
fn a_closed_program_closes_an_exported_sinks_caller_set() {
    assert_eq!(
        closed_program_lines(
            "closed_program_callers",
            "manifest_fio30.toml",
            "FIO30-C",
            true
        ),
        vec![14, 19]
    );
}

/// A caller whose body reads no untrusted input can still pass the defect:
/// here a relative command. ENV33-C's clean-caller walk judges the caller,
/// not the value, so a declared closed program does not make it a proof and
/// the exported sink is reported either way.
#[test]
fn a_closed_program_does_not_turn_a_clean_bodied_caller_into_a_proof() {
    for closed_program in [false, true] {
        assert_eq!(
            closed_program_lines(
                "closed_program_clean_caller",
                "manifest_env33.toml",
                "ENV33-C",
                closed_program
            ),
            vec![9],
            "closed_program = {closed_program}"
        );
    }
}

/// EXP34-C's dereference before a later NULL test: the one call site of
/// `get` passes the address of an object, which proves `q` non-null only
/// over a closed caller set. Undeclared, `get`'s external linkage leaves it
/// open and `q->a` is reported; declared a closed program, the scanned call
/// site is all of them and the later test is redundant.
#[test]
fn exp34_an_exported_functions_nonnull_callers_prove_it_only_in_a_closed_program() {
    let lines = |closed| {
        closed_program_lines(
            "exp34_exported_nonnull_callers",
            "manifest_exp34.toml",
            "EXP34-C",
            closed,
        )
    };
    assert_eq!(lines(false), vec![8]);
    assert_eq!(lines(true), Vec::<u64>::new());
}

/// The caller-set proofs aggregated into a prescan cache depend on the
/// declaration, so a cache built under one is refused under the other.
#[test]
fn a_prescan_cache_is_refused_under_the_other_closed_program_declaration() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("prescan.bin");
    let out = dir.path().join("out.json");
    let project = fixtures().join("closed_program_callers");
    let sink = project.join("sink.c");
    let manifest = fixtures().join("manifest_fio30.toml");
    let run = |extra: &[&str]| {
        let mut args = vec![
            sink.to_str().unwrap(),
            "-m",
            manifest.to_str().unwrap(),
            "-e",
            out.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        run_aurora_lint(&args)
    };
    let (code, _, _) = run(&[
        "-d",
        project.to_str().unwrap(),
        "--save-prescan",
        cache.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let (code, _, _) = run(&["--load-prescan", cache.to_str().unwrap()]);
    assert_eq!(code, 0, "the same declaration reads the cache");
    let (code, stdout, stderr) = run(&[
        "--load-prescan",
        cache.to_str().unwrap(),
        "--set",
        "closed_program=true",
    ]);
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(
        format!("{stdout}{stderr}").contains("closed_program"),
        "{stdout}{stderr}"
    );
}

/// The same shape with the taint on the caller the walk reaches and none on
/// the unrelated same-named static: flagged. A walk that read the wrong
/// definition, or pooled both, could not tell these two projects apart.
#[test]
fn callers_walk_does_not_borrow_a_same_named_static() {
    assert_eq!(env33_sink_lines("crossfile_static_caller_tainted"), vec![9]);
}

/// A global's only writer is a `static` in another file whose name a third
/// file also defines static. ENV03-C reads the writer's summary to decide
/// whether the global brings in taint; it must reach that writer from the
/// file that reads the global, and here it writes a fixed command.
#[test]
fn global_writer_resolves_to_the_static_that_wrote_it() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, _) = run_aurora_lint(&[
        fixtures()
            .join("crossfile_static_writer/sink.c")
            .to_str()
            .unwrap(),
        "-m",
        fixtures().join("manifest_env03.toml").to_str().unwrap(),
        "-d",
        fixtures().join("crossfile_static_writer").to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(
        violations.iter().all(|v| v["rule_id"] != "ENV03-C"),
        "the writer is clean, so the global is not tainted: {violations:?}"
    );
}

/// A struct tag two files define differently resolves to the definition in
/// the file being checked. The project-wide table is keyed by tag and keeps
/// one definition; z_wide_field.c's `unsigned int flags` used to answer for
/// a_narrow_field.c's `unsigned char flags`, hiding its EXP14-C finding.
#[test]
fn struct_tag_defined_twice_resolves_to_the_files_own_definition() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cli/struct_tag_defined_twice");
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules_templates/rules-all.toml");
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.to_str().unwrap(),
        "-d",
        dir.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "--rules",
        "EXP14-C",
        "-j",
        "1",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let narrow: Vec<_> = violations
        .iter()
        .filter(|v| {
            v["rule_id"] == "EXP14-C"
                && v["file"]
                    .as_str()
                    .is_some_and(|f| f.ends_with("a_narrow_field.c"))
        })
        .collect();
    assert_eq!(narrow.len(), 1, "{violations:?}");
}

/// A .c file's static noreturn helper is not another file's same-named
/// static. a_exits.c's die() exits; b_returns.c's returns, so its
/// use-after-free and double free on the `e` path are reported.
#[test]
fn static_noreturn_helper_is_its_own_files() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cli/static_noreturn_defined_twice");
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules_templates/rules-all.toml");
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.to_str().unwrap(),
        "-d",
        dir.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "--rules",
        "MEM30-C",
        "-j",
        "1",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let in_b: Vec<_> = violations
        .iter()
        .filter(|v| {
            v["rule_id"] == "MEM30-C"
                && v["file"]
                    .as_str()
                    .is_some_and(|f| f.ends_with("b_returns.c"))
        })
        .collect();
    assert_eq!(in_b.len(), 2, "{violations:?}");
}

/// A file's own static shadows another file's external function of the same
/// name. a_exits.c's external die() exits; b_returns.c's static die()
/// returns, so its use-after-free and double free on the `e` path are
/// reported.
#[test]
fn own_static_shadows_another_files_external_noreturn() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cli/extern_noreturn_vs_own_static");
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules_templates/rules-all.toml");
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.to_str().unwrap(),
        "-d",
        dir.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "--rules",
        "MEM30-C",
        "-j",
        "1",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let found: Vec<_> = violations
        .iter()
        .filter(|v| {
            v["rule_id"] == "MEM30-C"
                && v["file"]
                    .as_str()
                    .is_some_and(|f| f.ends_with("b_returns.c"))
        })
        .collect();
    assert_eq!(found.len(), 2, "{violations:?}");
}

/// A .c file another .c file #includes is compiled as part of its includer,
/// so helpers.c's static die() ends main.c's `e` path: nothing there is used
/// after free.
#[test]
fn included_c_files_static_noreturn_helper_reaches_its_includer() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cli/included_c_static_noreturn");
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules_templates/rules-all.toml");
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.to_str().unwrap(),
        "-d",
        dir.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "--rules",
        "MEM30-C",
        "-j",
        "1",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let found: Vec<_> = violations
        .iter()
        .filter(|v| {
            v["rule_id"] == "MEM30-C" && v["file"].as_str().is_some_and(|f| f.ends_with("main.c"))
        })
        .collect();
    assert_eq!(found.len(), 0, "{violations:?}");
}

/// A pointer global's null state is joined across the files that define or
/// assign it. z_assigns_buffer.c's non-null assignment used to replace
/// a_defines_null.c's NULL, so m_dereferences.c's dereference went unreported.
#[test]
fn global_pointer_null_state_is_joined_across_files() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cli/global_null_state_joined");
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules_templates/rules-all.toml");
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.to_str().unwrap(),
        "-d",
        dir.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "--rules",
        "EXP34-C",
        "-j",
        "1",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let deref: Vec<_> = violations
        .iter()
        .filter(|v| {
            v["rule_id"] == "EXP34-C"
                && v["file"]
                    .as_str()
                    .is_some_and(|f| f.ends_with("m_dereferences.c"))
        })
        .collect();
    assert_eq!(deref.len(), 1, "{violations:?}");
}

// ---- compile_commands.json from an MSVC build -----------------------------

fn msvc_cdb_fixtures() -> PathBuf {
    fixtures().join("msvc_compile_commands")
}

/// Scan `source` (a file in the MSVC fixture directory) with ARR30-C, with a
/// one-entry compile database whose `command` is `cl_flags` when given, and
/// return the finding messages.
///
/// The source is copied into a project directory of its own and the fixture's
/// `sdk/` header beside it, *outside* the scan root, so only the database's
/// flags can reach the header. The driver is spelled as a Windows path, the
/// way CMake writes a cl database, so the `command` string is split with
/// Windows quoting as well.
fn arr30_messages_with_msvc_cdb(source: &str, cl_flags: Option<&str>) -> Vec<String> {
    arr30_scan_with_msvc_cdb(source, cl_flags, &[]).0
}

/// [`arr30_messages_with_msvc_cdb`] with `extra` arguments appended, also
/// returning stdout and stderr together.
fn arr30_scan_with_msvc_cdb(
    source: &str,
    cl_flags: Option<&str>,
    extra: &[&str],
) -> (Vec<String>, String) {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("proj");
    let sdk = dir.path().join("sdk");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&sdk).unwrap();
    std::fs::copy(msvc_cdb_fixtures().join(source), project.join(source)).unwrap();
    std::fs::copy(
        msvc_cdb_fixtures().join("sdk/msvc_idx.h"),
        sdk.join("msvc_idx.h"),
    )
    .unwrap();
    let src = project.join(source);
    let out = dir.path().join("out.json");
    let manifest = fixtures().join("manifest_arr30.toml");
    let mut args = vec![
        src.to_str().unwrap().to_string(),
        "-m".into(),
        manifest.to_str().unwrap().to_string(),
        "-e".into(),
        out.to_str().unwrap().to_string(),
    ];
    if let Some(flags) = cl_flags {
        let db = dir.path().join("compile_commands.json");
        let entry = serde_json::json!([{
            "directory": project.to_str().unwrap(),
            "file": src.to_str().unwrap(),
            "command": format!(r"C:\VS\bin\Hostx64\x86\cl.exe /nologo {flags} /W3 /O2 -c {source}"),
        }]);
        std::fs::write(&db, entry.to_string()).unwrap();
        args.push("--compile-commands".into());
        args.push(db.to_str().unwrap().to_string());
    }
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    args.extend_from_slice(extra);
    let (code, stdout, stderr) = run_aurora_lint(&args);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let messages = violations
        .iter()
        .map(|v| v["message"].as_str().unwrap().to_string())
        .collect();
    (messages, format!("{stdout}{stderr}"))
}

fn names_index_8(messages: &[String]) -> bool {
    messages.iter().any(|m| m.contains("at index 8"))
}

#[test]
fn msvc_slash_d_define_gates_a_finding() {
    let without = arr30_messages_with_msvc_cdb("define.c", None);
    assert!(!names_index_8(&without), "{without:?}");
    let with = arr30_messages_with_msvc_cdb("define.c", Some("/DIDX=8"));
    assert!(names_index_8(&with), "{with:?}");
    // cl's NAME#VALUE spelling and the separate-token form mean the same.
    let hash = arr30_messages_with_msvc_cdb("define.c", Some("/D IDX#8"));
    assert!(names_index_8(&hash), "{hash:?}");
}

#[test]
fn msvc_slash_i_include_path_gates_a_finding() {
    let without = arr30_messages_with_msvc_cdb("include.c", None);
    assert!(!names_index_8(&without), "{without:?}");
    let with = arr30_messages_with_msvc_cdb("include.c", Some("/I../sdk"));
    assert!(names_index_8(&with), "{with:?}");
}

#[test]
fn msvc_forced_include_gates_a_finding() {
    let without = arr30_messages_with_msvc_cdb("forced.c", Some("/I../sdk"));
    assert!(!names_index_8(&without), "{without:?}");
    let with = arr30_messages_with_msvc_cdb("forced.c", Some("/I ../sdk /FImsvc_idx.h"));
    assert!(names_index_8(&with), "{with:?}");
}

/// The same forced include with no `/I` at all: the header sits beside the
/// build, named by a path relative to the entry's directory.
#[test]
fn msvc_forced_include_resolves_with_no_include_path() {
    let with = arr30_messages_with_msvc_cdb("forced.c", Some("/FI../sdk/msvc_idx.h"));
    assert!(names_index_8(&with), "{with:?}");
}

#[test]
fn msvc_undefine_removes_a_define() {
    let msgs = arr30_messages_with_msvc_cdb("define.c", Some("/DIDX=8 /UIDX"));
    assert!(!names_index_8(&msgs), "{msgs:?}");
}

/// A file-local check macro that calls the file's own static exit helper is a
/// guard after `-I` header resolution too: resolve_includes rebuilds the
/// abort-check-macro table, and that rebuild must also see main.c's static
/// die(). Without -I only the first build runs, which the EXP34-C fixture
/// covers.
#[test]
fn check_macro_calling_a_static_exit_helper_survives_include_resolution() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cli/check_macro_static_exit_helper");
    let src = dir.join("src");
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules_templates/rules-all.toml");
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        src.to_str().unwrap(),
        "-d",
        src.to_str().unwrap(),
        "-I",
        dir.join("include").to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "--rules",
        "EXP34-C",
        "-j",
        "1",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let exp34: Vec<_> = violations
        .iter()
        .filter(|v| v["rule_id"] == "EXP34-C")
        .collect();
    assert!(exp34.is_empty(), "{violations:?}");
}

#[test]
fn msvc_database_matches_include_names_ignoring_case() {
    // `<MSVC_Idx.H>` names sdk/msvc_idx.h only to a toolchain that ignores
    // case. A cl database declares one, so the header is read and the index
    // it defines gates the finding.
    let (with, output) =
        arr30_scan_with_msvc_cdb("case.c", Some("/I../sdk"), &["--report-macro-gaps"]);
    assert!(names_index_8(&with), "{with:?}");
    assert!(
        output.contains("spelled in a different case") && output.contains("MSVC_Idx.H"),
        "{output}"
    );
    // An explicit setting wins over what the database implies. Exact
    // matching takes the file system's answer, so this half needs one that
    // matches case (not macOS APFS or drvfs).
    if temp_fs_ignores_case() {
        eprintln!("exact-mode half skipped: the temporary directory's file system ignores case");
        return;
    }
    let (exact, _) =
        arr30_scan_with_msvc_cdb("case.c", Some("/I../sdk"), &["--include-names", "exact"]);
    assert!(!names_index_8(&exact), "{exact:?}");
}

/// Whether the file system temporary directories live on ignores case,
/// probed by creating `A` and looking for `a`.
fn temp_fs_ignores_case() -> bool {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("A"), "").unwrap();
    dir.path().join("a").exists()
}

#[test]
fn msvc_database_names_include_matching_in_the_settings() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("compile_commands.json");
    std::fs::write(
        &db,
        serde_json::json!([{
            "directory": dir.path().to_str().unwrap(),
            "file": "a.c",
            "command": r"C:\VS\bin\cl.exe /nologo -c a.c",
        }])
        .to_string(),
    )
    .unwrap();
    let current = |extra: &[&str]| {
        let mut args = vec!["--list-options", "json"];
        args.extend_from_slice(extra);
        let (code, stdout, stderr) = run_aurora_lint(&args);
        assert_eq!(code, 0, "{stderr}");
        let listing: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        listing["current"].clone()
    };
    let plain = current(&[]);
    let cl = current(&["--compile-commands", db.to_str().unwrap()]);
    assert!(plain["include_names"].is_null());
    assert_eq!(cl["include_names"], "case-insensitive");
    assert_eq!(cl["preset"], "default");
    assert_ne!(cl["hash"], plain["hash"]);
}

#[test]
fn case_mismatch_is_reported_without_any_search_path() {
    // No -I and no database: only the per-file audit sees the include, and
    // it still names the spelling cl's rule tolerates.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("local.h"), "#define LOCAL 1\n").unwrap();
    let src = dir.path().join("a.c");
    std::fs::write(&src, "#include \"Local.H\"\nint a = LOCAL;\n").unwrap();
    let scan = |names: &str| {
        let (code, stdout, stderr) = run_aurora_lint(&[
            src.to_str().unwrap(),
            "-m",
            fixtures().join("manifest_arr30.toml").to_str().unwrap(),
            "--include-names",
            names,
            "--report-macro-gaps",
        ]);
        assert_eq!(code, 0, "{stderr}");
        format!("{stdout}{stderr}")
    };
    let cl = scan("case-insensitive");
    assert!(
        cl.contains("spelled in a different case") && cl.contains("Local.H"),
        "{cl}"
    );
    let exact = scan("exact");
    assert!(!exact.contains("spelled in a different case"), "{exact}");
}

/// Scan a project of `files` (name, contents) written to a fresh directory,
/// with the project prescan (`-d`) over the same directory, under `rules`;
/// return the finding lines.
fn scan_project(files: &[(&str, &str)], rules: &str) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    for (name, contents) in files {
        std::fs::write(dir.path().join(name), contents).unwrap();
    }
    let root = dir.path().to_str().unwrap();
    let (_, stdout, stderr) = run_aurora_lint(&[root, "-d", root, "--rules", rules]);
    assert!(!stderr.contains("error"), "stderr: {stderr}");
    stdout
        .lines()
        .filter(|l| l.contains("] ") && l.contains("-C: "))
        .map(str::to_string)
        .collect()
}

/// A function another file defines under a sink's name hides the library's
/// only in every build that compiles the call: under the same `#ifdef`, or
/// the same `#if` condition, as the call, it does; under a condition the
/// call's build need not meet, it does not.
#[test]
fn another_files_definition_of_a_sink_hides_it_only_where_the_call_is_built() {
    let own = |guard: &str| {
        format!(
            "#include <stdio.h>\n{guard}\nint system(const char *c) {{ return puts(c); }}\n#endif\n"
        )
    };
    let user = |guard: &str| {
        let (open, close) = if guard.is_empty() {
            ("", "")
        } else {
            (guard, "#endif")
        };
        format!(
            "#include <stdio.h>\n#include <stdlib.h>\n{open}\n\
             void run(void) {{ char b[100]; if (!fgets(b, sizeof b, stdin)) return; system(b); }}\n\
             {close}\n"
        )
    };
    let reported = |defined: &str, called: &str| {
        !scan_project(
            &[("own.c", &own(defined)), ("user.c", &user(called))],
            "STR02-C",
        )
        .is_empty()
    };
    // Every build compiling the call compiles the definition.
    assert!(!reported("#ifdef OWN_SHELL", "#ifdef OWN_SHELL"));
    assert!(!reported("#ifndef OMIT_SHELL", "#ifndef OMIT_SHELL"));
    assert!(!reported("#if SHELL_LEVEL > 2", "#if SHELL_LEVEL > 2"));
    // A build without the definition calls the C library's system.
    assert!(reported("#ifdef OWN_SHELL", ""));
    assert!(reported("#if SHELL_LEVEL > 2", ""));
    assert!(reported("#ifdef OWN_SHELL", "#ifdef OTHER"));
}

/// CON37-C reads the project's own `signal` the same way: one another file
/// defines under the `#ifdef` the call sits in is the one the call runs.
#[test]
fn another_files_signal_under_the_calls_own_ifdef_is_the_projects() {
    let own = "#ifdef CONFIG_OWN_SIGNAL\n\
               typedef void (*sh_t)(int);\n\
               sh_t signal(int s, sh_t h) { (void)s; return h; }\n\
               #endif\n";
    let user = |guard: &str| {
        format!(
            "#include <pthread.h>\n#include <signal.h>\n{guard}\n\
             static void on_term(int sig) {{ (void)sig; }}\n\
             static void *poller(void *arg) {{ return arg; }}\n\
             int start(void) {{ pthread_t t; signal(SIGTERM, on_term); pthread_create(&t, 0, poller, 0); return pthread_join(t, 0); }}\n\
             #endif\n"
        )
    };
    let found = scan_project(
        &[
            ("own.c", own),
            ("user.c", &user("#ifdef CONFIG_OWN_SIGNAL")),
        ],
        "CON37-C",
    );
    assert!(found.is_empty(), "{found:?}");
    let found = scan_project(
        &[("own.c", own), ("user.c", &user("#ifdef CONFIG_THREADS"))],
        "CON37-C",
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn another_files_signal_is_reported_only_where_a_build_lacks_it() {
    // A thread-API contract is read into the call only where some build is
    // shown to compile it without every one of the project's definitions.
    let user = "#include <pthread.h>\n#include <signal.h>\n\
                static void on_term(int sig) { (void)sig; }\n\
                static void *poller(void *arg) { return arg; }\n\
                int start(void) { pthread_t t; signal(SIGTERM, on_term); pthread_create(&t, 0, poller, 0); return pthread_join(t, 0); }\n";
    let own = |body: &str| format!("#include <signal.h>\ntypedef void (*sh_t)(int);\n{body}");
    let def = "sh_t signal(int s, sh_t h) { (void)s; return h; }\n";
    // Its own file compiles it in every build: `#define` before `#ifdef`.
    let found = scan_project(
        &[
            (
                "own.c",
                &own(&format!(
                    "#define USE_SHIM 1\n#ifdef USE_SHIM\n{def}#endif\n"
                )),
            ),
            ("user.c", user),
        ],
        "CON37-C",
    );
    assert!(found.is_empty(), "{found:?}");
    // Both arms of a condition nothing reads define it.
    let found = scan_project(
        &[
            (
                "own.c",
                &own(&format!("#if LEVEL > 2\n{def}#else\n{def}#endif\n")),
            ),
            ("user.c", user),
        ],
        "CON37-C",
    );
    assert!(found.is_empty(), "{found:?}");
    // Only a condition nothing reads guards it: no build is shown to lack it.
    let found = scan_project(
        &[
            ("own.c", &own(&format!("#if LEVEL > 2\n{def}#endif\n"))),
            ("user.c", user),
        ],
        "CON37-C",
    );
    assert!(found.is_empty(), "{found:?}");
    // A build without the flag USE_SHIM lacks it, whatever LEVEL is.
    let found = scan_project(
        &[
            (
                "own.c",
                &own(&format!(
                    "#if defined(USE_SHIM) && LEVEL > 2\n{def}#endif\n"
                )),
            ),
            ("user.c", user),
        ],
        "CON37-C",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    // A config header sets USE_SHIM, so it is no build flag.
    let found = scan_project(
        &[
            ("config.h", "#define USE_SHIM 1\n"),
            (
                "own.c",
                &own(&format!(
                    "#include \"config.h\"\n#ifdef USE_SHIM\n{def}#endif\n"
                )),
            ),
            ("user.c", user),
        ],
        "CON37-C",
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn another_files_signals_under_each_flag_cover_a_call_under_either() {
    // a.c defines signal() under A, b.c under B, and the call is compiled
    // only under defined(A) || defined(B): a build with neither flag lacks
    // both definitions but does not compile the call, so no build calls
    // the library's.
    let own = |flag: &str| {
        format!(
            "#include <signal.h>\ntypedef void (*sh_t)(int);\n#ifdef {flag}\n\
             sh_t signal(int s, sh_t h) {{ (void)s; return h; }}\n#endif\n"
        )
    };
    let user = "#include <pthread.h>\n#include <signal.h>\n\
                static void on_term(int sig) { (void)sig; }\n\
                static void *poller(void *arg) { return arg; }\n\
                #if defined(A) || defined(B)\n\
                int start(void) { pthread_t t; signal(SIGTERM, on_term); pthread_create(&t, 0, poller, 0); return pthread_join(t, 0); }\n\
                #endif\n";
    let found = scan_project(
        &[("a.c", &own("A")), ("b.c", &own("B")), ("user.c", user)],
        "CON37-C",
    );
    assert!(found.is_empty(), "{found:?}");
    // A call under B alone, with only a.c's definition (under A), is
    // compiled by a build with B and not A, which calls the library's.
    let found = scan_project(
        &[
            ("a.c", &own("A")),
            (
                "user.c",
                &user.replace("defined(A) || defined(B)", "defined(B)"),
            ),
        ],
        "CON37-C",
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn a_call_under_a_macro_a_config_header_sets_is_left_to_the_projects_signal() {
    // a.c defines signal() under B; config.h defines NO_SIG wherever B is
    // undefined; user.c includes config.h and calls signal() under
    // #ifndef NO_SIG. Every build compiling the call defines B and links
    // a.c's signal(): NO_SIG is set by a directive, so no build has
    // neither B nor NO_SIG.
    let own = "#include <signal.h>\ntypedef void (*sh_t)(int);\n#ifdef B\n\
               sh_t signal(int s, sh_t h) { (void)s; return h; }\n#endif\n";
    let user = "#include \"config.h\"\n#include <pthread.h>\n#include <signal.h>\n\
                static void on_term(int sig) { (void)sig; }\n\
                static void *poller(void *arg) { return arg; }\n\
                #ifndef NO_SIG\n\
                int start(void) { pthread_t t; signal(SIGTERM, on_term); pthread_create(&t, 0, poller, 0); return pthread_join(t, 0); }\n\
                #endif\n";
    let found = scan_project(
        &[
            ("a.c", own),
            ("config.h", "#ifndef B\n#define NO_SIG 1\n#endif\n"),
            ("user.c", user),
        ],
        "CON37-C",
    );
    assert!(found.is_empty(), "{found:?}");
    // With NO_SIG a build flag no directive sets, a build with neither B
    // nor NO_SIG compiles the call without a.c's signal().
    let found = scan_project(
        &[("a.c", own), ("config.h", "\n"), ("user.c", user)],
        "CON37-C",
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn a_call_under_a_macro_an_unseen_header_may_set_is_left_to_the_projects_signal() {
    // The config.h of the test above lives outside the scanned tree. Found
    // with -I, it is read and NO_SIG is no build flag. Not found, it may
    // still define NO_SIG wherever B is undefined, so no build is shown to
    // compile the call without a.c's signal(). Either way, CON37-C stays
    // silent.
    let dir = tempfile::tempdir().unwrap();
    let scan = dir.path().join("scan");
    let inc = dir.path().join("inc");
    std::fs::create_dir_all(&scan).unwrap();
    std::fs::create_dir_all(&inc).unwrap();
    std::fs::write(
        scan.join("a.c"),
        "#include <signal.h>\ntypedef void (*sh_t)(int);\n#ifdef B\n\
         sh_t signal(int s, sh_t h) { (void)s; return h; }\n#endif\n",
    )
    .unwrap();
    let user = |include: &str| {
        format!(
            "{include}#include <pthread.h>\n#include <signal.h>\n\
             static void on_term(int sig) {{ (void)sig; }}\n\
             static void *poller(void *arg) {{ return arg; }}\n\
             #ifndef NO_SIG\n\
             int start(void) {{ pthread_t t; signal(SIGTERM, on_term); pthread_create(&t, 0, poller, 0); return pthread_join(t, 0); }}\n\
             #endif\n"
        )
    };
    std::fs::write(
        inc.join("config.h"),
        "#ifndef B\n#define NO_SIG 1\n#endif\n",
    )
    .unwrap();
    let scan_with = |extra: &[&str]| -> Vec<String> {
        let root = scan.to_str().unwrap();
        let mut args = vec![root, "-d", root, "--rules", "CON37-C"];
        args.extend_from_slice(extra);
        let (_, stdout, stderr) = run_aurora_lint(&args);
        assert!(!stderr.contains("error"), "stderr: {stderr}");
        stdout
            .lines()
            .filter(|l| l.contains("] ") && l.contains("-C: "))
            .map(str::to_string)
            .collect()
    };
    std::fs::write(scan.join("user.c"), user("#include \"config.h\"\n")).unwrap();
    let found = scan_with(&["-I", inc.to_str().unwrap()]);
    assert!(found.is_empty(), "{found:?}");
    let found = scan_with(&[]);
    assert!(found.is_empty(), "{found:?}");
    // Without the include, NO_SIG is a build flag: a build with neither B
    // nor NO_SIG calls the library's signal().
    std::fs::write(scan.join("user.c"), user("")).unwrap();
    let found = scan_with(&[]);
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn a_definition_under_a_macro_its_own_unseen_header_may_set_is_in_every_build() {
    // a.c's own config.h, outside the scanned tree, defines B, so every
    // build of a.c defines signal(). Found with -I, it is read and B is no
    // build flag; not found, it may still define B. Either way no build is
    // shown to compile user.c's call without a.c's signal(), and CON37-C
    // stays silent.
    let dir = tempfile::tempdir().unwrap();
    let scan = dir.path().join("scan");
    let inc = dir.path().join("inc");
    std::fs::create_dir_all(&scan).unwrap();
    std::fs::create_dir_all(&inc).unwrap();
    std::fs::write(inc.join("config.h"), "#define B 1\n").unwrap();
    let a = |include: &str| {
        format!(
            "{include}#include <signal.h>\ntypedef void (*sh_t)(int);\n#ifdef B\n\
             sh_t signal(int s, sh_t h) {{ (void)s; return h; }}\n#endif\n"
        )
    };
    std::fs::write(
        scan.join("user.c"),
        "#include <pthread.h>\n#include <signal.h>\n\
         static void on_term(int sig) { (void)sig; }\n\
         static void *poller(void *arg) { return arg; }\n\
         #ifndef NO_SIG\n\
         int start(void) { pthread_t t; signal(SIGTERM, on_term); pthread_create(&t, 0, poller, 0); return pthread_join(t, 0); }\n\
         #endif\n",
    )
    .unwrap();
    let scan_with = |extra: &[&str]| -> Vec<String> {
        let root = scan.to_str().unwrap();
        let mut args = vec![root, "-d", root, "--rules", "CON37-C"];
        args.extend_from_slice(extra);
        let (_, stdout, stderr) = run_aurora_lint(&args);
        assert!(!stderr.contains("error"), "stderr: {stderr}");
        stdout
            .lines()
            .filter(|l| l.contains("] ") && l.contains("-C: "))
            .map(str::to_string)
            .collect()
    };
    for include in ["#include \"config.h\"\n", "#include <config.h>\n"] {
        std::fs::write(scan.join("a.c"), a(include)).unwrap();
        let found = scan_with(&["-I", inc.to_str().unwrap()]);
        assert!(found.is_empty(), "{include}: {found:?}");
        let found = scan_with(&[]);
        assert!(found.is_empty(), "{include}: {found:?}");
    }
    // Without the include, B is a build flag: a build with neither B nor
    // NO_SIG calls the library's signal().
    std::fs::write(scan.join("a.c"), a("")).unwrap();
    let found = scan_with(&[]);
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn a_literal_origin_found_with_depth_to_spare_reaches_a_later_write() {
    // The writes through p1 and p2 ask first whether v may hold F's literal.
    // z's write asks about F with more depth left and must still be found:
    // the fixture alone cannot tell, because p1 and p2 are reported either
    // way.
    let found = scan_project(
        &[(
            "w.c",
            "char *v;\n\
             char *F(void) { return ((((((((((\"lit\")))))))))); }\n\
             void s1(void) { v = (F()); }\n\
             void s2(void) { v = \"x\"; }\n\
             void w(void) {\n\
             \x20   char *t = v;\n\
             \x20   char *p1 = ((((((((((t))))))))));\n\
             \x20   p1[0] = 0;\n\
             \x20   char *p2 = t;\n\
             \x20   p2[0] = 0;\n\
             \x20   char *z = F();\n\
             \x20   z[0] = 0;\n\
             }\n",
        )],
        "STR30-C",
    );
    assert!(
        found
            .iter()
            .any(|l| l.contains("w.c:12:") && l.contains("'z'")),
        "{found:?}"
    );
}

#[test]
fn a_files_own_macro_decides_whether_it_reads_an_argument() {
    // a.c's TRACE drops its argument; b.c's reads it. In b.c, TRACE(w)
    // reads the uninitialized w whichever file the prescan met first.
    for (first, second) in [("a.c", "b.c"), ("b.c", "a.c")] {
        let dropping = "#define TRACE(v) 0\nvoid f(void) { int u = 0; TRACE(u); }\n";
        let reading =
            "void log_int(int);\n#define TRACE(v) log_int(v)\nvoid g(void) { int w; TRACE(w); }\n";
        let found = scan_project(&[(first, dropping), (second, reading)], "EXP33-C");
        assert!(
            found
                .iter()
                .any(|l| l.contains(second) && l.contains("'w'")),
            "{found:?}"
        );
    }
}

#[test]
fn a_c_files_private_alias_is_not_another_files_alternative() {
    // h.h makes XFREE free for everyone who includes it; a.c redefines it
    // privately. c.c's XFREE(p) is still free, so p does not leak.
    let found = scan_project(
        &[
            ("h.h", "#include <stdlib.h>\n#define XFREE free\n"),
            (
                "a.c",
                "#include \"h.h\"\nvoid my_free(void *);\n#undef XFREE\n#define XFREE my_free\n\
                 void a(void *q) { XFREE(q); }\n",
            ),
            (
                "c.c",
                "#include \"h.h\"\nvoid c(void) { char *p = malloc(4); if (p) p[0] = 0; XFREE(p); }\n",
            ),
        ],
        "MEM31-C",
    );
    assert!(!found.iter().any(|l| l.contains("c.c")), "{found:?}");
}

#[test]
fn a_c_files_private_macro_is_not_another_files_alternative() {
    // Each .c file defines GET privately; b.c's is not a build of a.c's,
    // so a.c's GET still writes `v`.
    let found = scan_project(
        &[
            (
                "a.c",
                "int read_val(void);\n#define GET(out) ((out) = read_val())\n\
                 int f(void) { int v; GET(v); return v; }\n",
            ),
            (
                "b.c",
                "void log_get(int);\n#define GET(out) log_get(out)\n\
                 void g(void) { int w = 0; GET(w); }\n",
            ),
        ],
        "EXP33-C",
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_headers_noreturn_keyword_survives_a_definition_ending_in_another_files_noreturn() {
    // die.c cannot see that bail() never returns, but die.h says die()
    // does not, and nothing in die()'s body comes back on its own: the
    // path through die() ends, so `p` is not used after the free.
    let found = scan_project(
        &[
            (
                "die.h",
                "_Noreturn void bail(int code);\n_Noreturn void die(const char *m);\n",
            ),
            (
                "bail.c",
                "#include <stdlib.h>\nvoid bail(int code) { exit(code); }\n",
            ),
            (
                "die.c",
                "void log_msg(const char *);\n\
                 void die(const char *m) { log_msg(m); bail(1); }\n",
            ),
            (
                "main.c",
                "#include <stdlib.h>\n#include \"die.h\"\n\
                 void h(char *p, int x) { if (x) { free(p); die(\"x\"); } p[0] = 1; }\n",
            ),
        ],
        "MEM30-C",
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_definition_in_another_file_that_returns_keeps_the_path() {
    // One program's fatal() aborts, another's returns: the name is not
    // noreturn for the caller, which uses `p` after the free in the build
    // linked with the second.
    let found = scan_project(
        &[
            (
                "hard.c",
                "#include <stdlib.h>\nvoid fatal(void) { abort(); }\n",
            ),
            (
                "soft.c",
                "void log_msg(const char *);\n\
                 void fatal(void) { log_msg(\"x\"); return; }\n",
            ),
            (
                "main.c",
                "#include <stdlib.h>\nvoid fatal(void);\n\
                 void h(char *p, int x) { if (x) { free(p); fatal(); } p[0] = 1; }\n",
            ),
        ],
        "MEM30-C",
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

fn manifest_pre31() -> PathBuf {
    fixtures().join("manifest_pre31.toml")
}

/// PRE31-C findings for `main.c` in one `crossfile_pre31` project, whose
/// macro is defined in a header the prescan reads.
fn pre31_crossfile_violations(case: &str) -> Vec<serde_json::Value> {
    let project = fixtures().join("crossfile_pre31").join(case);
    let project = project.to_str().unwrap();
    pre31_violations(&format!("{project}/main.c"), &["-d", project])
}

/// PRE31-C findings for one file, with `extra` arguments.
fn pre31_violations(file: &str, extra: &[&str]) -> Vec<serde_json::Value> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let manifest = manifest_pre31();
    let mut args = vec![file, "-m", manifest.to_str().unwrap()];
    args.extend_from_slice(extra);
    args.extend_from_slice(&["-e", out.to_str().unwrap()]);
    let (code, _, stderr) = run_aurora_lint(&args);
    assert_eq!(code, 0, "{stderr}");
    serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap()
}

/// A header's macro is judged by every `#if` arm it has, as one defined in
/// the calling file is: `DBG_COUNT`'s first arm evaluates its argument once,
/// but the release arm drops it, so `DBG_COUNT(n++)` is reportable.
#[test]
fn pre31_header_macro_judged_by_every_arm() {
    let violations = pre31_crossfile_violations("dropped_in_one_arm");
    assert_eq!(violations.len(), 1, "{:?}", violations);
    assert_eq!(violations[0]["rule_id"], "PRE31-C");
}

/// The control: every arm of the header's macro evaluates its argument
/// exactly once.
#[test]
fn pre31_header_macro_evaluating_once_in_every_arm_is_clean() {
    let violations = pre31_crossfile_violations("once_in_every_arm");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// A header arm is judged only against calls it can compile with (ADR-0010
/// D4): `get_opt` drops its argument only where `OMIT_GET` is defined, and
/// the call compiles only where it is not.
#[test]
fn pre31_header_arm_never_compiling_with_the_call_is_not_judged() {
    let violations = pre31_crossfile_violations("arm_never_compiles_with_the_call");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// The same header against a call that compiles in every build: the arm that
/// drops its argument is one of them.
#[test]
fn pre31_header_arm_compiling_with_the_call_is_judged() {
    let violations = pre31_crossfile_violations("arm_compiles_with_the_call");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// The file's own redefinition never compiles with the call, so the header's
/// definition, still in force, is the one judged.
#[test]
fn pre31_header_arm_in_force_when_the_files_own_is_excluded() {
    let violations =
        pre31_crossfile_violations("header_arm_in_force_when_the_files_own_is_excluded");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// A header's `#ifndef TWICE` around its own `TWICE` is no build flag: the
/// definition is in force at a call under `#if defined(TWICE)`.
#[test]
fn pre31_header_self_guard_is_no_build_flag() {
    let violations = pre31_crossfile_violations("header_self_guard_is_no_build_flag");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// A guard another include defines after the definition proves nothing at
/// the call: the definition made before it stands.
#[test]
fn pre31_guard_defined_by_a_later_include_is_no_build_flag() {
    let violations = pre31_crossfile_violations("guard_defined_by_a_later_include");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// Where no definition of a header macro compiles with the call, the name is
/// the function there and evaluates each argument once.
#[test]
fn pre31_header_macro_undefined_where_the_call_compiles_is_a_call() {
    let violations = pre31_crossfile_violations("macro_undefined_where_the_call_compiles");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// The same header against a call compiled in every build: the null macro
/// is in force in one of them.
#[test]
fn pre31_header_macro_defined_where_the_call_compiles_is_judged() {
    let violations = pre31_crossfile_violations("macro_defined_where_the_call_compiles");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// A header arm under a guard only some builds define is read, not lost as
/// dead: `conv` evaluates its argument once wherever it is defined.
#[test]
fn pre31_header_arm_under_a_guard_some_builds_define_is_read() {
    let violations = pre31_crossfile_violations("arm_under_a_guard_only_some_builds_define");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// A project header that replaces `assert` with one evaluating its
/// condition in every build is the definition in force after it is
/// included.
#[test]
fn pre31_assert_replaced_by_a_project_header_is_judged_by_it() {
    let violations = pre31_crossfile_violations("assert_replaced_by_project_header");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// `<assert.h>` included again after the replacing header defines `assert`
/// anew (C11 7.2p1), so the library's NDEBUG reading is back.
#[test]
fn pre31_assert_reincluded_after_the_project_header_is_the_librarys() {
    let violations = pre31_crossfile_violations("assert_reincluded_after_project_header");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// A fallback defined only under `#ifndef assert` replaces nothing where
/// `<assert.h>` came first.
#[test]
fn pre31_assert_fallback_under_ifndef_does_not_replace_the_librarys() {
    let violations = pre31_crossfile_violations("assert_fallback_only_where_undefined");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// An `#include` only some builds take (`#ifdef USE_MYASSERT`) replaces
/// `assert` only in those builds; the others keep the library's.
#[test]
fn pre31_assert_header_included_in_some_builds_leaves_the_librarys() {
    let violations = pre31_crossfile_violations("assert_header_included_in_some_builds");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// An `#include` inside the same `#ifdef` as the call is taken by every
/// build that compiles the call, so the project's `assert` replaces the
/// library's there.
#[test]
fn pre31_assert_header_included_with_the_call_replaces_the_librarys() {
    let violations = pre31_crossfile_violations("assert_header_included_with_the_call");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// A whole file wrapped in `#ifdef CONFIG_FEATURE` puts its includes and
/// its calls in the same builds.
#[test]
fn pre31_assert_file_wrapped_in_a_feature_ifdef_replaces_the_librarys() {
    let violations = pre31_crossfile_violations("assert_file_wrapped_in_a_feature_ifdef");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// An `#include` in the other arm of the conditional holding the call is
/// still one only some builds take.
#[test]
fn pre31_assert_header_in_the_other_arm_from_the_call_leaves_the_librarys() {
    let violations = pre31_crossfile_violations("assert_header_and_call_in_different_arms");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// A header's `#undef assert` that every build compiles, then one
/// definition in each arm of an `#if` nothing reads, replaces the library's
/// in every build; each arm evaluates the condition once.
#[test]
fn pre31_assert_undefined_then_defined_in_each_arm_replaces_the_librarys() {
    let violations =
        pre31_crossfile_violations("assert_replaced_in_each_arm_of_an_unread_condition");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// The same replacement is judged by each of its arms: one evaluating the
/// condition twice is reported.
#[test]
fn pre31_assert_undefined_then_defined_in_each_arm_is_judged_by_each() {
    let violations = pre31_crossfile_violations("assert_replaced_in_each_arm_one_evaluating_twice");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// A header whose `#undef assert` and definition sit under `#if
/// MY_ASSERT_LEVEL > 0` replaces it only in the builds that ask for it,
/// though nothing can read that condition.
#[test]
fn pre31_assert_replaced_under_an_unread_condition_leaves_the_librarys() {
    let violations = pre31_crossfile_violations("assert_replaced_only_above_a_level");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// The replacing header the file includes decides; another header's
/// `assert`, which evaluates nothing, is not in force in this file.
#[test]
fn pre31_assert_judged_by_the_replacing_header_the_file_includes() {
    let violations = pre31_crossfile_violations("assert_judged_by_the_reached_header_only");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// A header's default value (`#ifndef SQ_FAST` / `#define SQ_FAST 1`) leaves
/// the name defined in every build, so its `#else` arm is no build's.
#[test]
fn pre31_header_arm_under_a_default_value_guard_is_dead() {
    let violations = pre31_crossfile_violations("arm_under_a_default_value_guard");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// The argument quoted is the one the preprocessor passes, `rc =`, not the
/// `rc = work()` a C parser reads across the closing parenthesis.
#[test]
fn pre31_quotes_the_argument_the_preprocessor_passes() {
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/rules/cert_c/PRE/PRE31-C/tests/fail/store_split_by_the_closing_paren.c");
    let violations = pre31_violations(file.to_str().unwrap(), &[]);
    assert_eq!(violations.len(), 1, "{:?}", violations);
    let message = violations[0]["message"].as_str().unwrap();
    assert!(message.ends_with("argument 1: 'rc ='"), "{message}");
}

/// A name ending in `_t` that a header declares as a function pointer is
/// an object, not a type: `(handler_t)(1)` calls through it, an unproven
/// call the strict policy reports.
#[test]
fn pre31_parenthesized_header_pointer_named_like_a_type_is_a_call() {
    let project = fixtures().join("crossfile_pre31/parenthesized_header_pointer_named_like_a_type");
    let project = project.to_str().unwrap();
    let file = format!("{project}/main.c");
    assert!(pre31_violations(&file, &["-d", project]).is_empty());
    let strict = pre31_violations(&file, &["-d", project, "--profile", "strict"]);
    assert_eq!(strict.len(), 1, "{:?}", strict);
}

/// A header's `#define u32 unsigned int` makes `(u32) (a + b)` a cast of a
/// parenthesized operand, under the strict policy too.
#[test]
fn pre31_parenthesized_cast_to_a_header_macro_type_is_no_call() {
    let project = fixtures().join("crossfile_pre31/parenthesized_cast_to_a_header_macro_type");
    let project = project.to_str().unwrap();
    let file = format!("{project}/main.c");
    let strict = pre31_violations(&file, &["-d", project, "--profile", "strict"]);
    assert!(strict.is_empty(), "{:?}", strict);
}

/// A typedef in a header outside the project, reached header to header
/// through `-I` and chosen by an `#ifdef`/`#elif`/`#else` chain, still names
/// a type: `(wide64)(p - start)` in `assert` is a cast, under the strict
/// policy too.
#[test]
fn pre31_cast_to_an_outside_header_typedef_is_no_call() {
    let project = fixtures().join("pre31_outside_header_typedef");
    let proj = project.join("proj");
    let gen = project.join("gen");
    let file = proj.join("main.c");
    let strict = pre31_violations(
        file.to_str().unwrap(),
        &[
            "-d",
            proj.to_str().unwrap(),
            "-I",
            gen.to_str().unwrap(),
            "--profile",
            "strict",
        ],
    );
    assert!(strict.is_empty(), "{:?}", strict);
}

/// A typedef in a header another file includes declares nothing in this
/// one: `main.c` includes only a header declaring the function `wide64`,
/// so `(wide64) (1)` under TWICE calls it, and the strict policy reports it.
#[test]
fn pre31_outside_header_typedef_another_file_includes_is_no_type_here() {
    let project = fixtures().join("pre31_outside_header_typedef_in_another_file");
    let proj = project.join("proj");
    let gen = project.join("gen");
    let file = proj.join("main.c");
    let strict = pre31_violations(
        file.to_str().unwrap(),
        &[
            "-d",
            proj.to_str().unwrap(),
            "-I",
            gen.to_str().unwrap(),
            "--profile",
            "strict",
        ],
    );
    assert_eq!(strict.len(), 1, "{:?}", strict);
}

/// The same inside a function the argument calls: `called.c` includes only
/// the header declaring `wide64`, so `(wide64) (v)` in `wrap` calls it and
/// the strict policy reports `TWICE(wrap(1))`.
#[test]
fn pre31_outside_header_typedef_another_file_includes_is_no_type_in_a_callee() {
    let project = fixtures().join("pre31_outside_header_typedef_in_another_file");
    let proj = project.join("proj");
    let gen = project.join("gen");
    let file = proj.join("called.c");
    let strict = pre31_violations(
        file.to_str().unwrap(),
        &[
            "-d",
            proj.to_str().unwrap(),
            "-I",
            gen.to_str().unwrap(),
            "--profile",
            "strict",
        ],
    );
    assert_eq!(strict.len(), 1, "{:?}", strict);
}

/// A typedef in a header only another file includes is no type here:
/// `(step) (v)` calls the function the included header declares, which
/// nothing proves pure, so the strict policy reports `TWICE(wrap(1))`.
#[test]
fn pre31_parenthesized_name_a_header_another_file_includes_typedefs_is_a_call() {
    let violations = pre31_crossfile_strict_violations(
        "parenthesized_name_a_header_another_file_includes_typedefs",
    );
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// An alias is judged by its target's declaration: `STEP` names the
/// function `step`, which another .c file's typedef does not make a type.
#[test]
fn pre31_parenthesized_alias_another_c_file_typedefs_is_a_call() {
    let violations =
        pre31_crossfile_strict_violations("parenthesized_alias_another_c_file_typedefs");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// The alias's target typedef in a header the file includes makes
/// `(STEP) (v)` a cast, so nothing is reported under the strict policy.
#[test]
fn pre31_parenthesized_alias_to_an_included_header_typedef_is_pure() {
    let violations =
        pre31_crossfile_strict_violations("parenthesized_alias_to_an_included_header_typedef");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// PRE31-C findings for a cross-file case under the strict policy.
fn pre31_crossfile_strict_violations(case: &str) -> Vec<serde_json::Value> {
    let project = fixtures().join("crossfile_pre31").join(case);
    let project = project.to_str().unwrap();
    pre31_violations(
        &format!("{project}/main.c"),
        &["-d", project, "--profile", "strict"],
    )
}

/// A typedef in another .c file is no type in this one: `(step) (v)` calls
/// a function nothing proves pure, so the strict policy reports
/// `TWICE(wrap(1))`.
#[test]
fn pre31_parenthesized_name_another_c_file_typedefs_is_a_call() {
    let violations =
        pre31_crossfile_strict_violations("parenthesized_name_another_c_file_typedefs");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// The same typedef in a header the file includes makes `(step) (v)` a
/// cast, so `wrap` is pure and nothing is reported under the strict policy.
#[test]
fn pre31_parenthesized_cast_to_an_included_header_typedef_is_pure() {
    let violations =
        pre31_crossfile_strict_violations("parenthesized_cast_to_an_included_header_typedef");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// A function named `step_t`, declared in a header and defined in another
/// file, is the function the scan defines: it writes, so `(step_t)(1)`
/// under TWICE is reported under the default policy.
#[test]
fn pre31_parenthesized_function_named_like_a_type_is_the_scanned_function() {
    let violations =
        pre31_crossfile_violations("parenthesized_function_named_like_a_type_defined_elsewhere");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// The same guard with an arm evaluating its argument twice is judged.
#[test]
fn pre31_header_twice_arm_under_a_guard_some_builds_define_is_judged() {
    let violations = pre31_crossfile_violations("twice_arm_under_a_guard_only_some_builds_define");
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// A `#define` in another .c file is live only in that translation unit:
/// `a.c`'s own `TWICE` evaluates its argument twice, but `main.c` gets
/// `util.h`'s, which evaluates it once.
#[test]
fn pre31_macro_defined_in_another_c_file_does_not_apply() {
    let violations = pre31_crossfile_violations("unrelated_c_file");
    assert!(violations.is_empty(), "{:?}", violations);
}

/// The control: a `.c` file another `.c` file `#include`s is compiled in
/// its includer's translation unit, after the includer's own macros, so
/// `unit.c`'s `twice(x)` is in force in `part.c`.
#[test]
fn pre31_macro_of_the_c_file_including_this_one_applies() {
    let project = fixtures().join("crossfile_pre31/macro_of_the_c_file_that_includes_this_one");
    let violations = pre31_violations(
        project.join("part.c").to_str().unwrap(),
        &["-d", project.to_str().unwrap()],
    );
    assert_eq!(violations.len(), 1, "{:?}", violations);
    assert_eq!(violations[0]["rule_id"], "PRE31-C");
}

/// The control: where nothing but another `.c` file's macro gives a name a
/// meaning (a template meant to be pasted into that file), that macro is
/// still the reading.
#[test]
fn pre31_macro_only_meaning_of_the_name_still_applies() {
    let project = fixtures().join("crossfile_pre31/template_using_another_c_files_macro");
    let violations = pre31_violations(
        project.join("template.c").to_str().unwrap(),
        &["-d", project.to_str().unwrap()],
    );
    assert_eq!(violations.len(), 1, "{:?}", violations);
    assert_eq!(violations[0]["rule_id"], "PRE31-C");
}

/// A target narrower than `-d` (one file, a subdirectory) resolves only its
/// own `#include`s, so `main.c`, which compiles `part.c` and `sub/inline.h`
/// after `twice.h`, is no recorded includer: the units are unknown, and
/// `twice(x)` still applies, as it does when the whole tree is the target.
#[test]
fn pre31_macro_through_an_includer_outside_the_target_applies() {
    let project = fixtures().join("crossfile_pre31/macro_through_an_includer_outside_the_target");
    let dir = project.to_str().unwrap();
    for (target, expected) in [("part.c", 1), ("sub", 1), ("", 2)] {
        let violations = pre31_violations(project.join(target).to_str().unwrap(), &["-d", dir]);
        assert_eq!(violations.len(), expected, "{target}: {:?}", violations);
    }
}

/// A header no scanned file includes is compiled in units outside the scan,
/// after whatever they include first: a macro the project defines still
/// applies in it.
#[test]
fn pre31_macro_in_a_header_nothing_includes_applies() {
    let project = fixtures().join("crossfile_pre31/macro_before_a_header_nothing_includes");
    let violations = pre31_violations(
        project.to_str().unwrap(),
        &["-d", project.to_str().unwrap()],
    );
    assert_eq!(violations.len(), 1, "{:?}", violations);
    assert!(violations[0]["file"]
        .as_str()
        .unwrap()
        .ends_with("inline.h"));
}

/// A `.c` target outside every `-d` directory: `lib/core.c` compiles
/// `app/part.c` after `twice.h`, but the scan reads no `#include` of it, so
/// nothing says `part.c` is its own unit and `twice(x)` still applies.
#[test]
fn pre31_macro_through_an_includer_beside_the_scanned_directory_applies() {
    let project = fixtures().join("crossfile_pre31/includer_beside_the_scanned_directory");
    let lib = project.join("lib");
    for target in ["app", "app/part.c"] {
        let violations = pre31_violations(
            project.join(target).to_str().unwrap(),
            &["-d", lib.to_str().unwrap()],
        );
        assert_eq!(violations.len(), 1, "{target}: {:?}", violations);
    }
}

/// An includer above the scanned directory, with no `-d` or with `-d` the
/// directory itself: the prescan reads `sub/twice.h` but not `main.c`,
/// which compiles `sub/part.c` after it.
#[test]
fn pre31_macro_through_an_includer_above_the_scanned_directory_applies() {
    let project = fixtures().join("crossfile_pre31/includer_above_the_scanned_directory");
    let sub = project.join("sub");
    let sub = sub.to_str().unwrap();
    let part = project.join("sub/part.c");
    let part = part.to_str().unwrap();
    for (target, args) in [
        (sub, vec![]),
        (part, vec![]),
        (sub, vec!["-d", sub]),
        (part, vec!["-d", sub]),
    ] {
        let violations = pre31_violations(target, &args);
        assert_eq!(violations.len(), 1, "{target} {args:?}: {:?}", violations);
    }
}

/// A `.c` target outside every `-d` directory, compiled inside `lib/core.c`
/// after `twice.h`, where another program's `.c` file in the scan makes
/// `twice` a function: that meaning is in a translation unit `part.c` is
/// not compiled in, so the includer's macro still applies.
#[test]
fn pre31_macro_through_an_unread_includer_beside_a_function_of_the_name_applies() {
    let project = fixtures()
        .join("crossfile_pre31/includer_beside_the_scanned_directory_and_a_function_of_the_name");
    let lib = project.join("lib");
    for target in ["app", "app/part.c"] {
        let violations = pre31_violations(
            project.join(target).to_str().unwrap(),
            &["-d", lib.to_str().unwrap()],
        );
        assert_eq!(violations.len(), 1, "{target}: {:?}", violations);
    }
}

/// The project's own `offsetof`, which calls a function, reaches `part.c`
/// only through a unity file outside the scanned directory. A definition
/// anywhere in the scan keeps the name judged as that macro, so the call
/// `TWICE` repeats is still reported at strict.
#[test]
fn pre31_project_offsetof_through_an_unread_includer_applies() {
    let project = fixtures().join("crossfile_pre31/offsetof_from_an_unread_includer");
    let proj = project.join("proj");
    for extra in [
        &["--profile", "strict"][..],
        &["-d", proj.to_str().unwrap(), "--profile", "strict"][..],
    ] {
        let violations = pre31_violations(proj.to_str().unwrap(), extra);
        assert_eq!(violations.len(), 1, "{extra:?}: {:?}", violations);
    }
}

/// The control: an `#include` this scan cannot resolve may name the
/// scanned header of that spelling, and whatever that header includes, so
/// its macro still applies.
#[test]
fn pre31_macro_reached_through_an_unresolved_include_applies() {
    let violations = pre31_crossfile_violations("macro_through_an_unresolved_include");
    assert_eq!(violations.len(), 1, "{:?}", violations);
    assert_eq!(violations[0]["rule_id"], "PRE31-C");
}

/// A header found only through `-I` is judged by every arm, as one in a
/// scanned directory is.
#[test]
fn pre31_header_on_include_path_judged_by_every_arm() {
    let project = fixtures().join("crossfile_pre31/include_path");
    let src = project.join("src");
    let include = project.join("include");
    let violations = pre31_violations(
        src.join("main.c").to_str().unwrap(),
        &["-d", src.to_str().unwrap(), "-I", include.to_str().unwrap()],
    );
    assert_eq!(violations.len(), 1, "{:?}", violations);
}

/// The arms survive a prescan cache round trip: a scan from the saved
/// context reports what the scan that saved it did.
#[test]
fn pre31_header_macro_arms_survive_prescan_cache() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("prescan.bin");
    let cache = cache.to_str().unwrap();
    let project = fixtures().join("crossfile_pre31/dropped_in_one_arm");
    let main_c = project.join("main.c");
    let saved = pre31_violations(
        main_c.to_str().unwrap(),
        &["-d", project.to_str().unwrap(), "--save-prescan", cache],
    );
    let loaded = pre31_violations(main_c.to_str().unwrap(), &["--load-prescan", cache]);
    assert_eq!(saved.len(), 1, "{:?}", saved);
    assert_eq!(loaded, saved);
}

/// Scan one `declared_memory/` fixture under `manifest` with `args` appended;
/// return each finding as `(rule, line, message)`.
fn declared_memory_findings(
    file: &str,
    manifest: &str,
    args: &[&str],
) -> Vec<(String, u64, String)> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let path = fixtures().join("declared_memory").join(file);
    let manifest = fixtures().join(manifest);
    let mut all = vec![
        path.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ];
    all.extend(args);
    let (code, _, stderr) = run_aurora_lint(&all);
    assert!(code == 0 || code == 1, "stderr: {stderr}");
    let findings: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    findings
        .iter()
        .map(|f| {
            (
                f["rule_id"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["message"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn has(findings: &[(String, u64, String)], rule: &str, line: u64, text: &str) -> bool {
    findings
        .iter()
        .any(|(r, l, m)| r == rule && *l == line && m.contains(text))
}

#[test]
fn an_undeclared_hook_is_not_a_free_and_a_declared_one_is() {
    let bare = declared_memory_findings("hook_releases.c", "manifest_mem30_mem31.toml", &[]);
    assert!(
        bare.iter()
            .any(|(r, _, m)| r == "MEM31-C" && m.contains("not freed")),
        "an undeclared hook proves nothing, so the block leaks: {bare:?}"
    );
    let declared =
        declared_memory_findings("hook_releases.c", "manifest_declared_memory.toml", &[]);
    assert!(declared.is_empty(), "{declared:?}");
    // The command line says the same as the manifest.
    let cli = declared_memory_findings(
        "hook_releases.c",
        "manifest_mem30_mem31.toml",
        &["--deallocator", "platform_give_back"],
    );
    assert!(cli.is_empty(), "{cli:?}");
}

#[test]
fn a_declared_deallocator_accuses_as_well_as_excuses() {
    let bare = declared_memory_findings("hook_double_free.c", "manifest_mem30_mem31.toml", &[]);
    assert!(
        !bare.iter().any(|(_, _, m)| m.contains("ouble")),
        "an undeclared hook is no free to double: {bare:?}"
    );
    let declared =
        declared_memory_findings("hook_double_free.c", "manifest_declared_memory.toml", &[]);
    assert!(has(&declared, "MEM31-C", 7, "Double free"), "{declared:?}");
    assert!(has(&declared, "MEM30-C", 7, "Double-free"), "{declared:?}");
}

#[test]
fn a_wrapper_around_a_declared_hook_frees_by_its_summary() {
    let declared = declared_memory_findings(
        "wrapper_use_after_free.c",
        "manifest_declared_memory.toml",
        &[],
    );
    assert!(
        has(&declared, "MEM30-C", 11, "Use-after-free"),
        "{declared:?}"
    );
    let bare =
        declared_memory_findings("wrapper_use_after_free.c", "manifest_mem30_mem31.toml", &[]);
    assert!(!has(&bare, "MEM30-C", 11, "Use-after-free"), "{bare:?}");
}

#[test]
fn a_declared_deallocator_frees_only_the_argument_it_names() {
    let declared = declared_memory_findings(
        "pool_put_second_argument.c",
        "manifest_declared_memory.toml",
        &[],
    );
    assert!(has(&declared, "MEM31-C", 11, "'p'"), "{declared:?}");
    assert!(
        !declared.iter().any(|(_, _, m)| m.contains("'pool'")),
        "the pool is not freed: {declared:?}"
    );
    assert!(
        !declared.iter().any(|(_, _, m)| m.contains("not freed")),
        "{declared:?}"
    );
}

#[test]
fn exp33_classifies_an_aliased_call_by_the_declared_allocator_it_names() {
    let declared = declared_memory_findings(
        "aliased_declared_allocator.c",
        "manifest_exp33_declared_memory.toml",
        &[],
    );
    assert!(
        has(&declared, "EXP33-C", 10, "uninitialized"),
        "take is pool_take, a declared malloc: {declared:?}"
    );
    assert!(
        !has(&declared, "EXP33-C", 15, ""),
        "take_zeroed is pool_take_zeroed, a declared calloc: {declared:?}"
    );
    let bare = declared_memory_findings("aliased_declared_allocator.c", "manifest_exp33.toml", &[]);
    assert!(
        !bare.iter().any(|(r, _, _)| r == "EXP33-C"),
        "an undeclared function allocates nothing: {bare:?}"
    );
}

#[test]
fn exp33_reads_a_wrapper_as_an_allocator_only_once_it_is_declared() {
    // The CERT wiki's EXP33-C realloc example (the rule's expected_fail
    // fixture): `resize_array` wraps realloc, so its new elements are
    // uninitialized, but only a declaration says what it returns.
    let declared = declared_memory_findings(
        "declared_realloc_wrapper.c",
        "manifest_exp33_declared_memory.toml",
        &[],
    );
    assert!(
        has(&declared, "EXP33-C", 36, "uninitialized"),
        "resize_array is declared to follow realloc: {declared:?}"
    );
    let bare = declared_memory_findings("declared_realloc_wrapper.c", "manifest_exp33.toml", &[]);
    assert!(
        !bare.iter().any(|(r, _, _)| r == "EXP33-C"),
        "an undeclared wrapper allocates nothing: {bare:?}"
    );
}

#[test]
fn declared_allocators_allocate_and_a_realloc_like_one_releases_its_old_block() {
    let declared =
        declared_memory_findings("pool_allocators.c", "manifest_declared_memory.toml", &[]);
    assert!(
        has(&declared, "MEM31-C", 7, "'pool_take'"),
        "a declared allocator's block must be freed: {declared:?}"
    );
    assert!(
        has(&declared, "MEM30-C", 17, "Use-after-free"),
        "pool_grow follows realloc, which releases the old block: {declared:?}"
    );
    let bare = declared_memory_findings("pool_allocators.c", "manifest_mem30_mem31.toml", &[]);
    assert!(!has(&bare, "MEM31-C", 7, "'pool_take'"), "{bare:?}");
    assert!(!has(&bare, "MEM30-C", 17, "Use-after-free"), "{bare:?}");
}

#[test]
fn declarations_are_recorded_in_the_settings_and_their_hash() {
    let bare = sarif_settings(&manifest_msc04(), &[]);
    let declared = sarif_settings(
        &manifest_msc04(),
        &[
            "--deallocator",
            "pool_put=2",
            "--allocator",
            "pool_grow=realloc",
        ],
    );
    assert!(bare["deallocators"].is_null());
    assert_eq!(declared["deallocators"]["pool_put"], 2);
    assert_eq!(declared["allocators"]["pool_grow"], "realloc");
    assert_eq!(declared["preset"], "default");
    assert_ne!(declared["hash"], bare["hash"]);
}

#[test]
fn an_invalid_declaration_is_refused() {
    let path = fixtures().join("declared_memory/hook_releases.c");
    let manifest = fixtures().join("manifest_mem30_mem31.toml");
    for args in [
        ["--deallocator", "free=2"],
        ["--deallocator", "pool_put=0"],
        ["--allocator", "pool_take=new"],
    ] {
        let mut all = vec![path.to_str().unwrap(), "-m", manifest.to_str().unwrap()];
        all.extend(args);
        let (code, _, stderr) = run_aurora_lint(&all);
        assert_eq!(code, 2, "{args:?} should be refused; stderr: {stderr}");
    }
}

#[test]
fn a_prescan_cache_built_under_other_declarations_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("prescan.bin");
    let path = fixtures().join("declared_memory/hook_releases.c");
    let manifest = fixtures().join("manifest_mem30_mem31.toml");
    let (code, _, stderr) = run_aurora_lint(&[
        path.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "--save-prescan",
        cache.to_str().unwrap(),
    ]);
    assert!(code == 0 || code == 1, "stderr: {stderr}");
    let load = |extra: &[&str]| {
        let mut all = vec![
            path.to_str().unwrap(),
            "-m",
            manifest.to_str().unwrap(),
            "--load-prescan",
            cache.to_str().unwrap(),
        ];
        all.extend(extra);
        run_aurora_lint(&all)
    };
    let (code, _, stderr) = load(&[]);
    assert!(code == 0 || code == 1, "same declarations load: {stderr}");
    let (code, _, stderr) = load(&["--deallocator", "platform_give_back"]);
    assert_eq!(code, 2, "stderr: {stderr}");
    assert!(stderr.contains("declarations"), "{stderr}");
}

#[test]
fn an_alias_frees_only_where_every_arm_frees_the_same_argument() {
    let leaks = |args: &[&str]| {
        declared_memory_findings("two_arm_alias.c", "manifest_mem30_mem31.toml", args)
            .into_iter()
            .any(|(r, _, m)| r == "MEM31-C" && m.contains("not freed"))
    };
    assert!(leaks(&[]), "an undeclared arm proves nothing");
    assert!(!leaks(&["--deallocator", "HOOK_FREE"]));
    // The hook frees its second argument and `free` its first: the arms
    // disagree, so no build-independent free is proven.
    assert!(leaks(&["--deallocator", "HOOK_FREE=2"]));
}

#[test]
fn one_arm_that_is_a_declared_hook_accuses_a_double_free() {
    let double = |args: &[&str]| {
        has(
            &declared_memory_findings(
                "two_arm_hook_double_free.c",
                "manifest_mem30_mem31.toml",
                args,
            ),
            "MEM30-C",
            15,
            "Double-free",
        )
    };
    assert!(!double(&[]), "no arm is a known free");
    assert!(double(&["--deallocator", "HOOK_FREE"]));
}

#[test]
fn a_profile_keeps_the_manifests_declared_memory_functions() {
    // A preset chooses policy; what the project's own functions do survives
    // it, in the scan and in the settings it reports and hashes.
    let with_profile = declared_memory_findings(
        "hook_releases.c",
        "manifest_declared_memory.toml",
        &["--profile", "default"],
    );
    assert!(with_profile.is_empty(), "{with_profile:?}");
    let manifest = fixtures().join("manifest_declared_memory.toml");
    let options = |m: &str| {
        let (code, stdout, stderr) =
            run_aurora_lint(&["--list-options", "json", "--profile", "strict", "-m", m]);
        assert_eq!(code, 0, "stderr: {stderr}");
        let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        json["current"].clone()
    };
    let declared = options(manifest.to_str().unwrap());
    assert_eq!(declared["deallocators"]["platform_give_back"], 1);
    assert_eq!(declared["allocators"]["pool_grow"], "realloc");
    let plain = options(
        fixtures()
            .join("manifest_mem30_mem31.toml")
            .to_str()
            .unwrap(),
    );
    assert!(plain["deallocators"].is_null(), "{plain}");
    assert_ne!(declared["hash"], plain["hash"]);
}

#[test]
fn a_leak_through_a_two_arm_allocator_names_the_standard_allocator() {
    let found = declared_memory_findings(
        "two_arm_allocator.c",
        "manifest_mem30_mem31.toml",
        &["--allocator", "HOOK_CALLOC=calloc"],
    );
    let leaks: Vec<_> = found.iter().filter(|(r, _, _)| r == "MEM31-C").collect();
    assert!(!leaks.is_empty(), "{found:?}");
    assert!(
        leaks.iter().all(|(_, _, m)| m.contains("'calloc'")),
        "{found:?}"
    );
}

// ---- Scope: --exclude, --report-exclude, --prescan-exclude ----------------

/// A tree where `tests/stub.c` holds the only definition of `rel`, which
/// frees its argument, and a use-after-free of its own; `src/a.c` uses a
/// pointer after `rel(p)`. MEM30-C reports a.c only when the stub fed the
/// prescan, and the stub only when it was scanned.
fn write_scope_tree(dir: &std::path::Path) {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("tests")).unwrap();
    std::fs::write(
        dir.join("src/a.c"),
        "#include <stdlib.h>\nvoid rel(void *p);\n\
         void f(void) { char *p = malloc(4); if (!p) return; rel(p); p[0] = 1; }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("tests/stub.c"),
        "#include <stdlib.h>\nvoid rel(void *p) { free(p); }\n\
         void g(void) { char *q = malloc(4); if (!q) return; free(q); q[0] = 1; }\n",
    )
    .unwrap();
}

/// Which of the two files MEM30-C reports in, scanning the tree with `args`.
fn mem30_files_under(dir: &std::path::Path, args: &[&str]) -> (bool, bool) {
    let root = dir.to_str().unwrap();
    let mut all = vec![root, "-d", root, "--rules", "MEM30-C"];
    all.extend_from_slice(args);
    let (code, stdout, stderr) = run_aurora_lint(&all);
    assert_eq!(code, 0, "stderr: {stderr}");
    let reported = |file: &str| {
        stdout
            .lines()
            .any(|l| l.contains(file) && l.contains("MEM30-C"))
    };
    (reported("a.c"), reported("stub.c"))
}

#[test]
fn exclude_all_leaves_a_tree_out_of_findings_and_cross_file_facts() {
    let dir = tempfile::tempdir().unwrap();
    write_scope_tree(dir.path());
    assert_eq!(mem30_files_under(dir.path(), &[]), (true, true));
    assert_eq!(
        mem30_files_under(dir.path(), &["--exclude-all", "tests/**"]),
        (false, false)
    );
}

#[test]
fn report_exclude_keeps_a_tree_feeding_cross_file_facts() {
    let dir = tempfile::tempdir().unwrap();
    write_scope_tree(dir.path());
    assert_eq!(
        mem30_files_under(dir.path(), &["--report-exclude", "tests/**"]),
        (true, false)
    );
}

#[test]
fn prescan_exclude_still_reports_a_tree_it_keeps_out_of_cross_file_facts() {
    let dir = tempfile::tempdir().unwrap();
    write_scope_tree(dir.path());
    assert_eq!(
        mem30_files_under(dir.path(), &["--prescan-exclude", "tests/**"]),
        (false, true)
    );
}

/// A tree where `tests/inc/impl.h` holds the only definition of `rel2`,
/// which frees its argument, and only `tests/t.c` includes it; `src/use.c`
/// sees a prototype and uses a pointer after `rel2(p)`. With `-I tests/inc`,
/// include resolution reaches the header only through t.c -- unless
/// `use_includes` makes use.c include it too.
fn write_include_scope_tree(dir: &std::path::Path, use_includes: bool) {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("tests/inc")).unwrap();
    let include = if use_includes {
        "#include \"impl.h\"\n"
    } else {
        ""
    };
    std::fs::write(
        dir.join("src/use.c"),
        format!("{include}void rel2(char *p);\nvoid use(char *p) {{ rel2(p); p[0] = 1; }}\n"),
    )
    .unwrap();
    std::fs::write(
        dir.join("tests/inc/impl.h"),
        "#include <stdlib.h>\nvoid rel2(char *p) { free(p); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("tests/t.c"),
        "#include \"impl.h\"\nint main(void) { return 0; }\n",
    )
    .unwrap();
}

/// Whether MEM30-C reports use.c, scanning the tree with `-I tests/inc`,
/// with or without `-d`, plus `args`.
fn mem30_in_use_c_with_include_path(dir: &std::path::Path, with_d: bool, args: &[&str]) -> bool {
    let root = dir.to_str().unwrap();
    let inc = dir.join("tests/inc");
    let mut all = vec![root, "--rules", "MEM30-C", "-I", inc.to_str().unwrap()];
    if with_d {
        all.extend_from_slice(&["-d", root]);
    }
    all.extend_from_slice(args);
    let (code, stdout, stderr) = run_aurora_lint(&all);
    assert_eq!(code, 0, "stderr: {stderr}");
    stdout
        .lines()
        .any(|l| l.contains("use.c") && l.contains("MEM30-C"))
}

#[test]
fn an_excluded_file_is_no_includer_for_include_resolution() {
    let dir = tempfile::tempdir().unwrap();
    write_include_scope_tree(dir.path(), false);
    for with_d in [true, false] {
        assert!(mem30_in_use_c_with_include_path(dir.path(), with_d, &[]));
        for flag in ["--exclude-all", "--prescan-exclude"] {
            assert!(
                !mem30_in_use_c_with_include_path(dir.path(), with_d, &[flag, "tests/**"]),
                "{flag} (with -d: {with_d}) let the excluded t.c's header in"
            );
        }
    }
}

#[test]
fn a_header_an_in_scope_file_includes_is_read_though_its_tree_is_excluded() {
    let dir = tempfile::tempdir().unwrap();
    write_include_scope_tree(dir.path(), true);
    for with_d in [true, false] {
        assert!(mem30_in_use_c_with_include_path(
            dir.path(),
            with_d,
            &["--exclude-all", "tests/**"]
        ));
    }
}

/// Scan the scope tree with `args` (and a `toolchain.toml` ignoring
/// `tests/**` when `toolchain`), exporting SARIF: the run's recorded
/// settings, stdout and stderr.
fn scope_tree_run(toolchain: bool, args: &[&str]) -> (serde_json::Value, String, String) {
    let dir = tempfile::tempdir().unwrap();
    write_scope_tree(dir.path());
    if toolchain {
        std::fs::write(
            dir.path().join("toolchain.toml"),
            "[ignore]\npaths = [\"tests/**\"]\n",
        )
        .unwrap();
    }
    let out = dir.path().join("out.sarif");
    let root = dir.path().to_str().unwrap();
    let mut all = vec![
        root,
        "-d",
        root,
        "--rules",
        "MEM30-C",
        "-e",
        out.to_str().unwrap(),
    ];
    all.extend_from_slice(args);
    let (code, stdout, stderr) = run_aurora_lint(&all);
    assert_eq!(code, 0, "stderr: {stderr}");
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    (
        sarif["runs"][0]["properties"]["aurora-lint/settings"].clone(),
        stdout,
        stderr,
    )
}

fn reports(stdout: &str, file: &str) -> bool {
    stdout
        .lines()
        .any(|l| l.contains(file) && l.contains("MEM30-C"))
}

#[test]
fn a_toolchain_ignore_keeps_its_report_only_meaning_and_the_hash() {
    // toolchain.toml's ignores always meant "no findings here"; they still
    // feed cross-file facts, so neither the findings elsewhere nor the
    // settings identity change.
    let (plain, _, _) = scope_tree_run(false, &[]);
    let (ignored, stdout, _) = scope_tree_run(true, &[]);
    assert!(reports(&stdout, "a.c"), "{stdout}");
    assert!(!reports(&stdout, "stub.c"), "{stdout}");
    assert_eq!(ignored["prescan_scope"], serde_json::Value::Null);
    assert_eq!(ignored["hash"], plain["hash"]);
}

#[test]
fn deprecated_exclude_means_report_exclude_and_says_so() {
    let (deprecated, dep_out, dep_err) = scope_tree_run(false, &["--exclude", "tests/**"]);
    let (report, rep_out, rep_err) = scope_tree_run(false, &["--report-exclude", "tests/**"]);
    let findings = |out: &str| (reports(out, "a.c"), reports(out, "stub.c"));
    assert_eq!(findings(&dep_out), (true, false), "{dep_out}");
    assert_eq!(findings(&dep_out), findings(&rep_out));
    assert_eq!(deprecated["hash"], report["hash"]);
    // ...which is the hash of a scan that leaves nothing out.
    let (plain, _, _) = scope_tree_run(false, &[]);
    assert_eq!(report["hash"], plain["hash"]);
    assert!(
        dep_err.contains("--exclude is deprecated") && dep_err.contains("--exclude-all"),
        "stderr: {dep_err}"
    );
    assert!(!rep_err.contains("deprecated"), "stderr: {rep_err}");
}

#[test]
fn exclude_all_moves_the_settings_hash() {
    let (plain, _, _) = scope_tree_run(false, &[]);
    let (all, _, _) = scope_tree_run(false, &["--exclude-all", "tests/**"]);
    assert_eq!(all["prescan_scope"], serde_json::json!(["tests/**"]));
    assert_ne!(all["hash"], plain["hash"]);
}

#[test]
fn manifest_scope_table_adds_to_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    write_scope_tree(dir.path());
    let manifest = dir.path().join("rules.toml");
    std::fs::write(
        &manifest,
        "[metadata]\nname = \"scope\"\nversion = \"1\"\ncert_version = \"2016\"\n\n\
         [scope]\nexclude_all = [\"tests/**\"]\n\n\
         [rules.cert_c.MEM30-C]\nenabled = true\n",
    )
    .unwrap();
    assert_eq!(
        mem30_files_under(dir.path(), &["-m", manifest.to_str().unwrap()]),
        (false, false)
    );
}

/// A prescan cache records which files it was built without, and a scan
/// that leaves out others refuses it rather than reading definitions the
/// scan excludes.
#[test]
fn a_prescan_cache_is_refused_under_a_different_scope() {
    let dir = tempfile::tempdir().unwrap();
    write_scope_tree(dir.path());
    let root = dir.path().to_str().unwrap();
    let cache = dir.path().join("prescan.bin");
    let cache = cache.to_str().unwrap();
    let (code, _, stderr) = run_aurora_lint(&[
        root,
        "-d",
        root,
        "--rules",
        "MEM30-C",
        "--save-prescan",
        cache,
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let (code, _, stderr) = run_aurora_lint(&[
        root,
        "--rules",
        "MEM30-C",
        "--load-prescan",
        cache,
        "--exclude-all",
        "tests/**",
    ]);
    assert_ne!(code, 0);
    assert!(
        stderr
            .contains(r#"prescan_scope = (none), but this run uses prescan_scope = ["tests/**"]"#),
        "stderr: {stderr}"
    );
    let (code, _, stderr) = run_aurora_lint(&[root, "--rules", "MEM30-C", "--load-prescan", cache]);
    assert_eq!(code, 0, "stderr: {stderr}");

    // The reverse: a cache built leaving tests/ out is refused by a run that
    // leaves nothing out, and loads under the same prescan scope however it is
    // spelled.
    let (code, _, stderr) = run_aurora_lint(&[
        root,
        "-d",
        root,
        "--rules",
        "MEM30-C",
        "--exclude-all",
        "tests/**",
        "--save-prescan",
        cache,
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let (code, _, stderr) = run_aurora_lint(&[root, "--rules", "MEM30-C", "--load-prescan", cache]);
    assert_ne!(code, 0);
    assert!(
        stderr
            .contains(r#"prescan_scope = ["tests/**"], but this run uses prescan_scope = (none)"#),
        "stderr: {stderr}"
    );
    let (code, _, stderr) = run_aurora_lint(&[
        root,
        "--rules",
        "MEM30-C",
        "--load-prescan",
        cache,
        "--prescan-exclude",
        "tests/**",
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
}

/// PRE31-C's findings in `fixture/project/file`, with the project
/// prescanned and `fixture/system` on the search path.
fn pre31_findings(fixture: &str, file: &str, extra: &[&str]) -> Vec<(u64, String)> {
    let system = fixtures().join(fixture).join("system");
    let mut args = vec!["-I", system.to_str().unwrap()];
    args.extend(extra);
    pre31_findings_searching(fixture, file, &args)
}

/// [`pre31_findings`] with only the search paths `extra` gives.
fn pre31_findings_searching(fixture: &str, file: &str, extra: &[&str]) -> Vec<(u64, String)> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let project = fixtures().join(fixture).join("project");
    let mut argv: Vec<String> = vec![
        project.join(file).to_string_lossy().into_owned(),
        "-m".into(),
        fixtures()
            .join("manifest_pre31.toml")
            .to_string_lossy()
            .into_owned(),
        "-d".into(),
        project.to_string_lossy().into_owned(),
        "-e".into(),
        out.to_string_lossy().into_owned(),
    ];
    argv.extend(extra.iter().map(|s| s.to_string()));
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (code, _, stderr) = run_aurora_lint(&args);
    assert_eq!(code, 0, "{stderr}");
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    violations
        .iter()
        .filter(|v| v["rule_id"] == "PRE31-C")
        .map(|v| {
            (
                v["line"].as_u64().unwrap(),
                v["message"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn a_library_functions_own_macro_evaluates_each_argument_once() {
    // The system tolower reads its argument twice in its replacement list,
    // but C11 7.1.4 binds the implementation to evaluate it once. getc's
    // stream is the standard's own exception and stays reported.
    let found = pre31_findings("pre31_library_macro", "main.c", &[]);
    let lines: Vec<u64> = found.iter().map(|(l, _)| *l).collect();
    assert_eq!(lines, vec![11], "{found:?}");
    assert!(found[0].1.contains("'getc'"), "{found:?}");
}

#[test]
fn a_library_macro_is_judged_by_its_body_once_the_contract_is_withdrawn() {
    let found = pre31_findings(
        "pre31_library_macro",
        "main.c",
        &["--set", "library_macros_evaluate_once=false"],
    );
    let lines: Vec<u64> = found.iter().map(|(l, _)| *l).collect();
    assert_eq!(lines, vec![6, 11], "{found:?}");
}

#[test]
fn pedantic_withdraws_the_library_macro_contract_until_a_library_is_declared() {
    // Pedantic trusts only a declared C library; strict trusts the hosted one.
    let found = pre31_findings("pre31_library_macro", "main.c", &["--profile", "pedantic"]);
    assert_eq!(pre31_lines(&found), vec![6, 11], "{found:?}");
    let declared = pre31_findings(
        "pre31_library_macro",
        "main.c",
        &["--profile", "pedantic", "--libc", "glibc"],
    );
    let strict = pre31_findings("pre31_library_macro", "main.c", &["--profile", "strict"]);
    assert_eq!(pre31_lines(&declared), pre31_lines(&strict));
    assert_eq!(
        pre31_lines(&strict),
        pre31_lines(&pre31_findings("pre31_library_macro", "main.c", &[]))
    );
}

#[test]
fn a_project_macro_forwarding_to_a_library_macro_inherits_its_contract() {
    // LOWER hands c to the library's tolower, which evaluates it once; READ
    // hands f to getc, whose stream is the standard's exception.
    let found = pre31_findings("pre31_library_macro", "forward.c", &[]);
    assert_eq!(pre31_lines(&found), vec![10], "{found:?}");
    let withdrawn = pre31_findings(
        "pre31_library_macro",
        "forward.c",
        &["--set", "library_macros_evaluate_once=false"],
    );
    assert_eq!(pre31_lines(&withdrawn), vec![5, 10], "{withdrawn:?}");
}

#[test]
fn a_project_defined_library_name_is_judged_by_its_body() {
    let found = pre31_findings("pre31_own_library_name", "own.c", &[]);
    assert_eq!(pre31_lines(&found), vec![9], "{found:?}");
}

#[test]
fn a_project_macro_is_judged_by_the_header_its_file_includes() {
    // math_util.h and shapes.h define SQ two ways. stats.c includes the
    // first, which evaluates its argument twice; geometry.c reaches only the
    // second, through area.h, which evaluates it once.
    let stats = pre31_findings("pre31_include_closure", "stats.c", &[]);
    assert_eq!(
        stats.iter().map(|(l, _)| *l).collect::<Vec<_>>(),
        vec![7],
        "{stats:?}"
    );
    let geometry = pre31_findings("pre31_include_closure", "geometry.c", &[]);
    assert!(geometry.is_empty(), "{geometry:?}");
}

fn pre31_lines(found: &[(u64, String)]) -> Vec<u64> {
    found.iter().map(|(l, _)| *l).collect()
}

#[test]
fn with_no_search_path_a_quoted_include_still_decides_the_macro() {
    // No -I, but a "quoted" include is looked up beside its includer first,
    // which needs no flag: geometry.c still reaches only shapes.h's SQ, and
    // stats.c math_util.h's.
    let geometry = pre31_findings_searching("pre31_include_closure", "geometry.c", &[]);
    assert!(geometry.is_empty(), "{geometry:?}");
    let stats = pre31_findings_searching("pre31_include_closure", "stats.c", &[]);
    assert_eq!(pre31_lines(&stats), vec![7], "{stats:?}");
}

#[test]
fn with_no_search_path_only_a_quoted_include_is_found_beside_its_includer() {
    // A compiler looks a "quoted" include up in the includer's directory
    // first; an <angle> one only on the search path, of which there is none.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cfg.h"), "#define CFG 1\n").unwrap();
    std::fs::write(
        dir.path().join("a.c"),
        "#include \"cfg.h\"\n#include <cfg.h>\nint f(void) { return CFG; }\n",
    )
    .unwrap();
    let headers = dir.path().join("headers.json");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.path().join("a.c").to_str().unwrap(),
        "--report-headers",
        headers.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&headers).unwrap()).unwrap();
    let rows = report["unresolved"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{report}");
    assert_eq!(rows[0]["spelling"], "cfg.h", "{report}");
    assert_eq!(rows[0]["line"], 2, "{report}");
    assert!(
        stderr.contains(
            "The scan had no search path, so no <angle> include with a relative name could be found"
        ),
        "{stderr}"
    );
}

#[test]
fn a_missing_quoted_include_alone_does_not_ask_for_a_search_path() {
    // Only an <angle> include needs a search path; a "quoted" one missing
    // beside its includer is missing for some other reason.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.c"),
        "#include \"nope.h\"\nint f(void) { return 0; }\n",
    )
    .unwrap();
    let (code, _, stderr) = run_aurora_lint(&[dir.path().join("a.c").to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.contains("Headers:"), "{stderr}");
    assert!(!stderr.contains("no search path"), "{stderr}");
}

#[test]
fn a_forced_include_is_in_every_files_closure() {
    // cl's /FI puts math_util.h ahead of geometry.c's first line, so its
    // definition of SQ is one the file may compile with.
    let dir = tempfile::tempdir().unwrap();
    let project = fixtures().join("pre31_include_closure").join("project");
    let db = dir.path().join("compile_commands.json");
    let entry = serde_json::json!([{
        "directory": project.to_str().unwrap(),
        "file": project.join("geometry.c").to_str().unwrap(),
        "command": format!(
            r"C:\VS\bin\Hostx64\x86\cl.exe /nologo /I{} /FImath_util.h -c geometry.c",
            project.to_str().unwrap()
        ),
    }]);
    std::fs::write(&db, entry.to_string()).unwrap();
    let found = pre31_findings_searching(
        "pre31_include_closure",
        "geometry.c",
        &["--compile-commands", db.to_str().unwrap()],
    );
    assert_eq!(pre31_lines(&found), vec![5], "{found:?}");
}

#[test]
fn an_include_that_did_not_resolve_keeps_the_definitions_it_may_name() {
    // main.c includes defs.h, whose definition of SQ evaluates its argument
    // twice, and shapes.h, whose definition evaluates it once. With only
    // system/ searched, defs.h does not resolve, but the prescan read it, so
    // its definition still counts; once inc/ is searched it resolves.
    let fixture = "pre31_partial_include";
    let project = fixtures().join(fixture).join("project");
    let inc = project.join("inc");
    for extra in [vec![], vec!["-I", inc.to_str().unwrap()]] {
        let found = pre31_findings(fixture, "main.c", &extra);
        assert_eq!(pre31_lines(&found), vec![6], "{extra:?}: {found:?}");
    }
    let unsearched = pre31_findings_searching(fixture, "main.c", &[]);
    assert_eq!(pre31_lines(&unsearched), vec![6], "{unsearched:?}");
}

#[test]
fn an_unresolved_relative_include_keeps_the_header_it_climbs_to() {
    // "../common/twice.h" does not resolve from sub/ with only system/
    // searched, but it names inc/common/twice.h, whose CUBE reads its
    // argument three times; with -I inc/any it resolves outright.
    let fixture = "pre31_partial_include";
    let found = pre31_findings(fixture, "sub/relative.c", &[]);
    assert_eq!(pre31_lines(&found), vec![6], "{found:?}");
    let any = fixtures().join(fixture).join("project/inc/any");
    let resolved = pre31_findings(fixture, "sub/relative.c", &["-I", any.to_str().unwrap()]);
    assert_eq!(pre31_lines(&resolved), vec![6], "{resolved:?}");
}

#[test]
fn a_computed_include_may_bring_any_definition() {
    // `#include WHICH_DEFS` names a header the scan cannot know, so inc/
    // defs.h's definition of SQ may be the one compiled.
    let found = pre31_findings("pre31_partial_include", "computed.c", &[]);
    assert_eq!(pre31_lines(&found), vec![7], "{found:?}");
}

#[test]
fn a_release_the_scan_cannot_read_is_a_free_only_once_declared() {
    let uaf = |args: &[&str]| {
        has(
            &declared_memory_findings("opaque_release.c", "manifest_mem30_mem31.toml", args),
            "MEM30-C",
            23,
            "Use-after-free",
        )
    };
    assert!(!uaf(&[]), "a `_free` name is not evidence of a free");
    assert!(uaf(&["--deallocator", "amalg_free"]));
}

#[test]
fn a_bodiless_deallocator_leaks_until_declared() {
    let leaks = |args: &[&str]| {
        declared_memory_findings("opaque_release.c", "manifest_mem30_mem31.toml", args)
            .into_iter()
            .any(|(r, _, m)| r == "MEM31-C" && m.contains("'b'"))
    };
    assert!(leaks(&[]));
    assert!(!leaks(&["--deallocator", "lib_obj_free"]));
}

#[test]
fn the_deallocator_candidate_report_names_a_bodiless_free_and_changes_no_finding() {
    let dir = tempfile::tempdir().unwrap();
    let path = fixtures().join("declared_memory").join("opaque_release.c");
    let manifest = fixtures().join("manifest_mem30_mem31.toml");
    let scan = |extra: &[&str]| {
        let out = dir.path().join("out.json");
        let mut args = vec![
            path.to_str().unwrap(),
            "-m",
            manifest.to_str().unwrap(),
            "-e",
            out.to_str().unwrap(),
        ];
        args.extend(extra);
        let (code, stdout, stderr) = run_aurora_lint(&args);
        assert!(code == 0 || code == 1, "stderr: {stderr}");
        let findings = std::fs::read_to_string(&out).unwrap();
        (findings, stdout)
    };
    let report = dir.path().join("candidates.json");
    let flag = format!("--report-deallocator-candidates={}", report.display());
    let (plain, _) = scan(&[]);
    let (reported, stdout) = scan(&[&flag]);
    assert_eq!(plain, reported, "the report must not change a finding");
    assert!(stdout.contains("[environment.deallocators]"), "{stdout}");
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    let rows = json["candidates"].as_array().unwrap();
    // `amalg_free`'s body hands its one parameter to a function pointer, so
    // the block escapes and nothing leaks: it is not a candidate.
    assert_eq!(rows.len(), 1, "{json}");
    assert_eq!(rows[0]["callee"], "lib_obj_free");
    assert_eq!(rows[0]["argument"], 1);
    assert_eq!(rows[0]["count"], 1);
    assert_eq!(rows[0]["sample_line"], 35);
}

#[test]
fn a_realloc_wrapper_releases_its_argument_only_once_declared() {
    // CERT's MEM30-C noncompliant example: `gdRealloc` has no body in the
    // scan, and "realloc" in its name is not evidence.
    let uaf = |args: &[&str]| {
        has(
            &declared_memory_findings(
                "undeclared_realloc_wrapper.c",
                "manifest_mem30_mem31.toml",
                args,
            ),
            "MEM30-C",
            16,
            "Use-after-free",
        )
    };
    assert!(!uaf(&[]));
    assert!(uaf(&["--allocator", "gdRealloc=realloc"]));
}

#[test]
fn a_wrapper_over_an_alias_every_arm_frees_releases_its_argument() {
    let leaks = |args: &[&str]| {
        declared_memory_findings("two_arm_alias_wrapper.c", "manifest_mem30_mem31.toml", args)
            .into_iter()
            .any(|(r, _, m)| r == "MEM31-C" && m.contains("'p'"))
    };
    assert!(leaks(&[]), "an undeclared arm proves nothing");
    assert!(!leaks(&["--deallocator", "HOOK_FREE"]));
}

#[test]
fn every_definition_of_a_wrapper_over_an_alias_every_arm_frees_releases_its_argument() {
    let leaks = |args: &[&str]| {
        declared_memory_findings(
            "two_definition_alias_wrapper.c",
            "manifest_mem30_mem31.toml",
            args,
        )
        .into_iter()
        .any(|(r, _, m)| r == "MEM31-C" && m.contains("'p'"))
    };
    assert!(leaks(&[]), "an undeclared arm proves nothing");
    assert!(!leaks(&["--deallocator", "HOOK_FREE"]));
}

#[test]
fn each_allocation_into_one_variable_has_its_own_first_site() {
    // Two unchecked malloc() results reach `p` one after the other. Each is
    // its own value, so each is reported at its own first dereference; only
    // later sites of the same value are folded into its first.
    let found = scan_project(
        &[(
            "a.c",
            "#include <stdlib.h>\n\
             void f(void) {\n\
             \x20   char *p = malloc(10);\n\
             \x20   p[0] = 'x';\n\
             \x20   p[1] = 'y';\n\
             \x20   free(p);\n\
             \x20   p = malloc(20);\n\
             \x20   p[2] = 'a';\n\
             \x20   free(p);\n\
             }\n",
        )],
        "EXP34-C",
    );
    let lines: Vec<&str> = found.iter().filter_map(|l| l.split(':').nth(1)).collect();
    assert_eq!(lines, ["4", "8"], "{found:?}");
}

#[test]
fn a_later_null_test_reports_only_the_first_dereference_by_default() {
    // Each function dereferences `sta`, tests it, and dereferences it again.
    // The default policy reports the first dereference and folds the later
    // one into it; strict reports both.
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/rules/cert_c/EXP/EXP34-C/tests/fail/testcases_dereference_before_later_null_test.c"
    );
    let lines = |profile: &str| -> Vec<String> {
        let (_, stdout, _) =
            run_aurora_lint(&[fixture, "--rules", "EXP34-C", "--profile", profile]);
        stdout
            .lines()
            .filter(|l| l.contains("EXP34-C: "))
            .filter_map(|l| {
                l.rsplit(".c:")
                    .next()?
                    .split(':')
                    .next()
                    .map(str::to_string)
            })
            .collect()
    };
    assert_eq!(lines("default"), ["20", "32", "46"]);
    assert_eq!(lines("strict"), ["20", "26", "32", "39", "46", "50"]);
}

#[test]
fn a_compound_assignment_does_not_start_a_new_value() {
    // `p += 4` moves the same unchecked malloc() result along, so its later
    // use depends on the one missing check already reported at line 4.
    let found = scan_project(
        &[(
            "a.c",
            "#include <stdlib.h>\n\
             void f(void) {\n\
             \x20   char *p = malloc(10);\n\
             \x20   p[0] = 'x';\n\
             \x20   p += 4;\n\
             \x20   p[1] = 'y';\n\
             }\n",
        )],
        "EXP34-C",
    );
    let lines: Vec<&str> = found.iter().filter_map(|l| l.split(':').nth(1)).collect();
    assert_eq!(lines, ["4"], "{found:?}");
}

/// A directory scan of a deeply nested file plus any other file goes through
/// the parallel cross-file prescan on rayon's global pool, whose walks recurse
/// once per AST nesting level. A single-file scan, which every rule fixture
/// test is, never reaches that pool, so only a multi-file run can show the
/// pool's stack is big enough. The rule is immaterial: the prescan runs for
/// all of them. `RUST_MIN_STACK` is removed because `.cargo/config.toml` sets
/// it for everything cargo runs, which would hide the default a user's run
/// gets.
#[test]
fn multi_file_scan_of_deep_nesting_completes() {
    let dir = tempfile::tempdir().unwrap();
    let deep = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/rules/cert_c/MEM/MEM30-C/tests/pass/testcases_deep_if_nesting_stack_safety.c");
    std::fs::copy(&deep, dir.path().join("deep.c")).unwrap();
    std::fs::write(
        dir.path().join("other.c"),
        "int other(void) { return 0; }\n",
    )
    .unwrap();
    let output = Command::new(aurora_lint_bin())
        .args(["--rules", "ERR33-C", dir.path().to_str().unwrap()])
        .env_remove("RUST_MIN_STACK")
        .output()
        .expect("failed to execute aurora-lint");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "scan did not complete: {stderr}"
    );
}

/// The resolved settings `--list-options json` prints for `args`, or the
/// refusal text when they are invalid.
/// `settings` less who declared the data model (cli or config), which
/// names the layer and is not part of what was resolved.
fn without_declaring_layer(mut settings: serde_json::Value) -> serde_json::Value {
    if let Some(m) = settings
        .get_mut("data_model_in_force")
        .and_then(|m| m.as_object_mut())
    {
        m.remove("source");
    }
    settings
}

fn resolved_settings(args: &[&str]) -> Result<serde_json::Value, String> {
    let mut full = vec!["--list-options", "json"];
    full.extend_from_slice(args);
    let (code, stdout, stderr) = run_aurora_lint(&full);
    if code != 0 {
        return Err(stderr);
    }
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    Ok(json["current"].clone())
}

#[test]
fn an_integer_fact_overrides_the_data_model_and_enters_the_settings_hash() {
    let plain = resolved_settings(&["--data-model", "lp64"]).unwrap();
    let wide = resolved_settings(&["--data-model", "lp64", "--set", "int_bits=64"]).unwrap();
    let narrow = resolved_settings(&["--data-model", "lp64", "--set", "int_bits=16"]).unwrap();
    // A data model's own widths are named by the data model; only a declared override
    // is a key of its own.
    assert!(plain["int_bits"].is_null(), "{plain}");
    assert_eq!(narrow["int_bits"], 16, "{narrow}");
    assert_eq!(wide["int_bits"], 64, "{wide}");
    assert_eq!(narrow["data_model"], "lp64");
    // Every declared override changes the hash, and the same one does not.
    assert_ne!(plain["hash"], narrow["hash"]);
    assert_ne!(narrow["hash"], wide["hash"]);
    let again = resolved_settings(&["--data-model", "lp64", "--set", "int_bits=16"]).unwrap();
    assert_eq!(narrow["hash"], again["hash"]);
    // A yes/no fact is a boolean.
    let signed = resolved_settings(&["--set", "char_signed=true"]).unwrap();
    assert_eq!(signed["char_signed"], true, "{signed}");
}

#[test]
fn an_explicit_key_beats_the_data_model_whatever_the_order_and_the_command_line_beats_both() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("rules.toml");
    // The data model is named AFTER the override: the order of the lines is no part
    // of the precedence.
    std::fs::write(
        &manifest,
        "[metadata]\nname = \"t\"\nversion = \"1\"\ncert_version = \"2016\"\n\n\
         [environment]\nint_bits = 16\ndata_model = \"lp64\"\n\n[rules.cert_c]\n",
    )
    .unwrap();
    let m = manifest.to_str().unwrap();
    let from_manifest = resolved_settings(&["-m", m]).unwrap();
    assert_eq!(from_manifest["int_bits"], 16, "{from_manifest}");
    assert_eq!(from_manifest["data_model"], "lp64");
    let from_cli = resolved_settings(&["-m", m, "--set", "int_bits=64"]).unwrap();
    assert_eq!(from_cli["int_bits"], 64, "{from_cli}");
    // Repeating the data model's own value is the command line's to say, and still
    // beats the file's 16: the facts are the data model's, and so is the hash.
    let repeated = fact_values(&["-m", m, "--set", "int_bits=32"]);
    assert!(
        repeated.contains(&("int_bits".to_string(), "32".to_string())),
        "{repeated:?}"
    );
}

#[test]
fn a_width_below_the_iso_minimum_is_refused_naming_the_minimum() {
    for (fact, bits, minimum) in [
        ("short_bits", "8", "16"),
        ("int_bits", "8", "16"),
        ("long_bits", "16", "32"),
        ("long_long_bits", "32", "64"),
    ] {
        let err = resolved_settings(&["--set", &format!("{fact}={bits}")]).unwrap_err();
        assert!(
            err.contains(fact) && err.contains(&format!("below the {minimum} bits")),
            "{fact}: {err}"
        );
    }
}

#[test]
fn a_width_that_breaks_the_rank_order_is_refused() {
    let err = resolved_settings(&[
        "--data-model",
        "lp64",
        "--set",
        "int_bits=64",
        "--set",
        "long_bits=32",
    ])
    .unwrap_err();
    assert!(
        err.contains("int_bits = 64") && err.contains("ranks must not shrink"),
        "{err}"
    );
    // Only the widths that are known are ordered: int 64 over an unset long is
    // a configuration a project may mean.
    assert!(resolved_settings(&["--set", "int_bits=64"]).is_ok());
}

#[test]
fn an_unknown_fact_a_bad_value_and_an_unknown_data_model_are_each_refused() {
    let err = resolved_settings(&["--set", "int_bitz=16"]).unwrap_err();
    assert!(err.contains("unknown option 'int_bitz'"), "{err}");
    let err = resolved_settings(&["--set", "int_bits=wide"]).unwrap_err();
    assert!(err.contains("int_bits takes a number of bits"), "{err}");
    let err = resolved_settings(&["--set", "char_signed=maybe"]).unwrap_err();
    assert!(err.contains("char_signed takes true or false"), "{err}");
    let err = resolved_settings(&["--data-model", "ilp64"]).unwrap_err();
    assert!(err.contains("ilp64"), "{err}");
}

/// A manifest whose `[environment]` table is `environment`, written to a
/// fresh directory; returns the directory (kept alive) and the path.
fn manifest_with_environment(environment: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("rules.toml");
    std::fs::write(
        &manifest,
        format!(
            "[metadata]\nname = \"t\"\nversion = \"1\"\ncert_version = \"2016\"\n\n\
             [environment]\n{environment}\n\n[rules.cert_c]\n"
        ),
    )
    .unwrap();
    let path = manifest.to_str().unwrap().to_string();
    (dir, path)
}

#[test]
fn check_config_accepts_a_valid_configuration_and_scans_nothing() {
    let (_dir, m) = manifest_with_environment("data_model = \"ilp32\"\nwchar_t_bits = 16\n");
    // The path does not exist: nothing is scanned.
    let (code, stdout, stderr) = run_aurora_lint(&["--check-config", "-m", &m, "/no/such/path"]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(stdout.lines().next(), Some("configuration ok"), "{stdout}");
    assert!(stderr.is_empty(), "{stderr}");
}

#[test]
fn check_config_refuses_each_invalid_class_with_its_own_message() {
    for (environment, expected) in [
        ("int_bitz = 16\n", "unknown field `int_bitz`"),
        ("int_bits = \"wide\"\n", "invalid type: string \"wide\""),
        ("data_model = \"ilp64\"\n", "unknown variant `ilp64`"),
        ("int_bits = 8\n", "int_bits = 8 is below the 16 bits"),
        ("long_bits = 16\n", "long_bits = 16 is below the 32 bits"),
        (
            "int_bits = 64\nlong_bits = 32\n",
            "int_bits = 64 is wider than long_bits = 32",
        ),
        ("pointer_bits = 128\n", "up to 64 bits"),
    ] {
        let (_dir, m) = manifest_with_environment(environment);
        let (code, stdout, stderr) = run_aurora_lint(&["--check-config", "-m", &m]);
        assert_ne!(code, 0, "{environment}: {stdout}");
        assert!(stdout.is_empty(), "{environment}: {stdout}");
        assert!(stderr.starts_with("error:"), "{environment}: {stderr}");
        assert!(stderr.contains(expected), "{environment}: {stderr}");
    }
}

#[test]
fn check_config_reports_every_problem_on_a_line_of_its_own() {
    let (_dir, m) = manifest_with_environment("int_bits = 8\nlong_long_bits = 32\n");
    let (code, _stdout, stderr) = run_aurora_lint(&["--check-config", "-m", &m]);
    assert_ne!(code, 0);
    let errors: Vec<&str> = stderr.lines().filter(|l| l.starts_with("error:")).collect();
    assert!(errors.len() >= 2, "{stderr}");
    assert!(
        errors.iter().any(|l| l.contains("int_bits = 8")),
        "{stderr}"
    );
    assert!(
        errors.iter().any(|l| l.contains("long_long_bits = 32")),
        "{stderr}"
    );
}

#[test]
fn check_config_and_a_scan_judge_a_configuration_by_the_same_code() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a.c");
    std::fs::write(&file, "int main(void) { return 0; }\n").unwrap();
    let f = file.to_str().unwrap();
    // What --check-config refuses, a scan refuses with the same problem and
    // scans nothing; what it accepts, a scan runs.
    let (check_code, _out, check_err) =
        run_aurora_lint(&["--check-config", "--set", "int_bits=8", f]);
    let (scan_code, _out, scan_err) = run_aurora_lint(&["--set", "int_bits=8", f]);
    assert_ne!(check_code, 0);
    assert_ne!(scan_code, 0);
    assert!(
        check_err.contains("int_bits = 8 is below the 16 bits"),
        "{check_err}"
    );
    assert!(
        scan_err.contains("int_bits = 8 is below the 16 bits"),
        "{scan_err}"
    );
    let (ok_code, ok_out, _err) = run_aurora_lint(&["--check-config", "--set", "int_bits=16", f]);
    assert_eq!(ok_code, 0);
    assert_eq!(ok_out.lines().next(), Some("configuration ok"), "{ok_out}");
}

#[test]
fn list_options_names_the_source_of_every_integer_fact() {
    // A data model, a project override, and a command-line override of a
    // different fact: each fact carries the layer it came from.
    let (_dir, m) = manifest_with_environment("data_model = \"lp64\"\nint_bits = 16\n");
    let (code, stdout, stderr) = run_aurora_lint(&[
        "--list-options",
        "json",
        "-m",
        &m,
        "--set",
        "long_bits=64",
        "--set",
        "char_signed=true",
    ]);
    assert_eq!(code, 0, "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let source = |key: &str| -> (String, String) {
        let fact = json["facts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["key"] == key)
            .unwrap_or_else(|| panic!("no fact {key}: {stdout}"));
        (
            fact["value"].as_str().unwrap().to_string(),
            fact["source"].as_str().unwrap().to_string(),
        )
    };
    assert_eq!(
        source("short_bits"),
        ("16".to_string(), "data-model:lp64".to_string())
    );
    assert_eq!(source("int_bits"), ("16".to_string(), "config".to_string()));
    assert_eq!(source("long_bits"), ("64".to_string(), "cli".to_string()));
    assert_eq!(
        source("char_signed"),
        ("true".to_string(), "cli".to_string())
    );
    assert_eq!(
        source("wchar_t_bits"),
        ("unknown".to_string(), "unknown".to_string())
    );
    // Under no data model a width is only the ISO floor, which the strict
    // preset credits (the default one assumes lp64).
    let (code, stdout, _err) = run_aurora_lint(&["--list-options", "json", "--profile", "strict"]);
    assert_eq!(code, 0);
    let iso: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let int_bits = iso["facts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["key"] == "int_bits")
        .unwrap();
    assert_eq!(int_bits["value"], ">= 16");
    assert_eq!(int_bits["source"], "iso-floor");
    // The text listing shows the same lines.
    let (_code, text, _err) = run_aurora_lint(&["--list-options", "--data-model", "llp64"]);
    assert!(
        text.lines().any(|l| l.starts_with("wchar_t_bits")
            && l.contains("16")
            && l.contains("data-model:llp64")),
        "{text}"
    );
}

#[test]
fn a_profile_keeps_the_manifests_data_model() {
    // A data model chooses policy, not what the project is built for.
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("rules.toml");
    std::fs::write(
        &manifest,
        "[metadata]\nname = \"t\"\nversion = \"1\"\ncert_version = \"2016\"\n\n[environment]\ndata_model = \"lp64\"\n\n[rules.cert_c]\n",
    )
    .unwrap();
    let m = manifest.to_str().unwrap();
    for profile in ["default", "strict", "pedantic"] {
        let (code, stdout, stderr) =
            run_aurora_lint(&["--list-options", "json", "-m", m, "--profile", profile]);
        assert_eq!(code, 0, "{stderr}");
        let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(json["current"]["data_model"], "lp64", "{profile}: {stdout}");
    }
}

/// What `--write-config` writes for `args`, in a fresh directory.
fn written_config(args: &[&str]) -> (tempfile::TempDir, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("aurora.toml");
    let path = file.to_str().unwrap().to_string();
    let mut full = vec!["--write-config", path.as_str()];
    full.extend_from_slice(args);
    let (code, _stdout, stderr) = run_aurora_lint(&full);
    assert_eq!(code, 0, "{stderr}");
    let text = std::fs::read_to_string(&file).unwrap();
    (dir, path, text)
}

#[test]
fn a_written_config_passes_check_config_unchanged() {
    for args in [
        vec![],
        vec!["--data-model", "ilp32"],
        vec![
            "--data-model",
            "lp64",
            "--set",
            "int_bits=32",
            "--set",
            "char_signed=true",
        ],
        vec!["--data-model", "llp64"],
        vec!["--profile", "strict"],
        vec!["--profile", "pedantic"],
        vec!["--profile", "pedantic", "--environment", "hosted"],
    ] {
        let (_dir, path, _text) = written_config(&args);
        let (code, stdout, stderr) = run_aurora_lint(&["--check-config", "-m", &path]);
        assert_eq!(code, 0, "{args:?}: {stderr}");
        assert_eq!(stdout.lines().next(), Some("configuration ok"), "{stdout}");
    }
}

#[test]
fn a_written_config_resolves_to_the_facts_and_hash_of_running_without_it() {
    for model in [
        None,
        Some("iso"),
        Some("ilp32"),
        Some("lp64"),
        Some("llp64"),
    ] {
        let args: Vec<&str> = model.iter().flat_map(|m| ["--data-model", *m]).collect();
        let (_dir, path, _text) = written_config(&args);
        let with_file = vec!["--list-options", "json", "-m", path.as_str()];
        let from_file = run_aurora_lint(&with_file).1;
        let mut direct = vec!["--list-options", "json"];
        direct.extend_from_slice(&args);
        let from_flags = run_aurora_lint(&direct).1;
        // The resolved settings, hash included, and every fact's value agree;
        // a repeated line keeps its true source (config), which is not part
        // of what was resolved.
        let current = |text: &str| {
            without_declaring_layer(
                serde_json::from_str::<serde_json::Value>(text).unwrap()["current"].clone(),
            )
        };
        assert_eq!(current(&from_file), current(&from_flags), "{model:?}");
        assert_eq!(fact_values(&["-m", &path]), fact_values(&args), "{model:?}");
    }
}

#[test]
fn a_written_config_keeps_what_the_command_line_set_as_a_declaration() {
    let (_dir, path, text) = written_config(&["--data-model", "lp64", "--set", "int_bits=64"]);
    assert!(
        text.contains("\nint_bits = 64  # set on the command line\n"),
        "{text}"
    );
    assert!(
        text.contains("\nlong_bits = 64  # from data model: lp64\n"),
        "{text}"
    );
    let from_file = resolved_settings(&["-m", &path]).unwrap();
    let from_flags = resolved_settings(&["--data-model", "lp64", "--set", "int_bits=64"]).unwrap();
    assert_eq!(from_file["data_model_in_force"]["source"], "config");
    assert_eq!(from_flags["data_model_in_force"]["source"], "cli");
    assert_eq!(
        without_declaring_layer(from_file.clone()),
        without_declaring_layer(from_flags)
    );
    assert_eq!(from_file["int_bits"], 64);
}

#[test]
fn a_written_config_names_every_key_and_comments_out_the_defaults() {
    let (_dir, _path, text) = written_config(&[]);
    for key in [
        "profile",
        "level",
        "kind",
        "libc",
        "include_names",
        "data_model",
        "short_bits",
        "int_bits",
        "long_bits",
        "long_long_bits",
        "pointer_bits",
        "wchar_t_bits",
        "char_signed",
        "closed_program",
        "assert_is_guard",
    ] {
        assert!(text.contains(&format!("# {key} = ")), "{key}: {text}");
    }
    // Facts no data model sets are marked, never given a value of their own.
    assert!(
        text.contains("# char_signed = true  # unknown unless declared"),
        "{text}"
    );
    assert!(text.contains("# wchar_t_bits = "), "{text}");
    // At the defaults nothing outside the metadata and the rules is active.
    let settings = text.split("[metadata]").next().unwrap();
    assert!(
        settings
            .lines()
            .all(|l| l.is_empty() || l.starts_with('#') || l.starts_with('[')),
        "{settings}"
    );
}

#[test]
fn a_data_model_writes_its_bundle_as_active_lines_and_leaves_the_rest_unknown() {
    let (_dir, _path, text) = written_config(&["--data-model", "ilp32"]);
    assert!(text.contains("\ndata_model = \"ilp32\"\n"), "{text}");
    assert!(
        text.contains("\nint_bits = 32  # from data model: ilp32\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "# wchar_t_bits = 16  # unknown unless declared (16 on Windows, 32 on Linux)"
        ),
        "{text}"
    );
    assert!(
        text.contains("# char_signed = true  # unknown unless declared"),
        "{text}"
    );
}

/// Under each preset, the written file's `data_model` line shows the model
/// in force and why, commented out so writing the file declares nothing:
/// the file loads back to the same model, from the same source.
#[test]
fn a_written_config_shows_the_preset_data_model_without_declaring_it() {
    for (args, line) in [
        (
            vec!["--profile", "default"],
            "# data_model = \"lp64\"  # assumed by the default preset; declare it to make it yours\n",
        ),
        // The default preset assumes lp64 only on a hosted target.
        (
            vec!["--environment", "freestanding"],
            "# data_model = \"iso\"  # undeclared: the default preset credits only ISO C's minimums\n",
        ),
        (
            vec!["--profile", "strict"],
            "# data_model = \"iso\"  # undeclared: the strict preset credits only ISO C's minimums\n",
        ),
        (
            vec!["--profile", "pedantic"],
            "# data_model = \"iso\"  # undeclared: the pedantic preset credits only ISO C's minimums and reports it; declare one\n",
        ),
    ] {
        let profile = args.join(" ");
        let (_dir, path, text) = written_config(&args);
        assert!(text.contains(line), "{profile}: {text}");
        let model_line = |args: &[&str]| {
            let mut full = vec!["--check-config"];
            full.extend_from_slice(args);
            let (code, stdout, stderr) = run_aurora_lint(&full);
            assert_eq!(code, 0, "{profile}: {stderr}");
            stdout
                .lines()
                .find(|l| l.starts_with("data model:"))
                .map(str::to_string)
        };
        assert_eq!(model_line(&["-m", &path]), model_line(&args), "{profile}");
    }
}

#[test]
fn write_config_refuses_to_overwrite_unless_told_to() {
    let (_dir, path, first) = written_config(&[]);
    std::fs::write(&path, "# mine\n").unwrap();
    let (code, _out, stderr) = run_aurora_lint(&["--write-config", &path]);
    assert_ne!(code, 0);
    assert!(stderr.contains("exists; pass --overwrite"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "# mine\n");
    let (code, _out, stderr) = run_aurora_lint(&["--write-config", &path, "--overwrite"]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), first);
}

#[test]
fn write_config_to_a_dash_prints_the_file_and_nothing_else() {
    let (_dir, _path, file) = written_config(&["--data-model", "lp64"]);
    let (code, stdout, stderr) = run_aurora_lint(&["--write-config", "-", "--data-model", "lp64"]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(stdout, file);
}

#[test]
fn write_config_refuses_settings_a_scan_would_refuse() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("out.toml");
    let (code, _out, stderr) = run_aurora_lint(&[
        "--write-config",
        path.to_str().unwrap(),
        "--set",
        "int_bits=8",
    ]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("int_bits = 8 is below the 16 bits"),
        "{stderr}"
    );
    assert!(!path.exists());
}

#[test]
fn an_edited_written_config_is_checked_like_any_other() {
    let (_dir, path, text) = written_config(&["--data-model", "lp64"]);
    let edited = text.replace("int_bits = 32  # from data model: lp64", "int_bits = 8");
    std::fs::write(&path, edited).unwrap();
    let (code, _out, stderr) = run_aurora_lint(&["--check-config", "-m", &path]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("int_bits = 8 is below the 16 bits"),
        "{stderr}"
    );
}

/// The keys a data model loads, as `--list-options` reports them.
fn data_model_keys(model: &str) -> Vec<(String, String)> {
    let (code, stdout, stderr) =
        run_aurora_lint(&["--list-options", "json", "--data-model", model]);
    assert_eq!(code, 0, "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    json["facts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["source"].as_str().unwrap().starts_with("data-model:"))
        .map(|f| {
            (
                f["key"].as_str().unwrap().to_string(),
                f["value"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// The resolved facts of a run, key and value only, whatever their source.
fn fact_values(args: &[&str]) -> Vec<(String, String)> {
    let mut full = vec!["--list-options", "json"];
    full.extend_from_slice(args);
    let (code, stdout, stderr) = run_aurora_lint(&full);
    assert_eq!(code, 0, "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    json["facts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["key"].as_str().unwrap().to_string(),
                f["value"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// Every finding of a scan of the integer rules' fixtures, one per line.
fn fixture_findings(extra: &[&str]) -> Vec<String> {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut findings = Vec::new();
    for rule in ["INT/INT30-C", "INT/INT32-C", "EXP/EXP14-C"] {
        let dir = format!("{root}/src/rules/cert_c/{rule}/tests");
        let mut args = vec![dir.as_str(), "--rules", "INT30-C,INT32-C,EXP14-C"];
        args.extend_from_slice(extra);
        let (_code, stdout, _stderr) = run_aurora_lint(&args);
        findings.extend(
            stdout
                .lines()
                .filter(|l| l.contains("-C: "))
                .map(|l| l.replace(root, "")),
        );
    }
    findings.sort();
    findings
}

#[test]
fn a_data_model_is_exactly_the_keys_a_user_can_write() {
    for model in ["ilp32", "lp64", "llp64"] {
        let keys = data_model_keys(model);
        assert!(keys.len() >= 9, "{model}: {keys:?}");
        let sets: Vec<String> = keys.iter().map(|(k, v)| format!("{k}={v}")).collect();
        // On the ISO floor, not over the model the default preset assumes.
        let mut by_hand: Vec<&str> = vec!["--data-model", "iso"];
        for s in &sets {
            by_hand.extend(["--set", s.as_str()]);
        }
        // The same resolved facts as selecting the data model...
        assert_eq!(
            fact_values(&by_hand),
            fact_values(&["--data-model", model]),
            "{model}"
        );
        // ... and so the same findings.
        let hand_written = fixture_findings(&by_hand);
        let selected = fixture_findings(&["--data-model", model]);
        assert!(!selected.is_empty());
        assert_eq!(hand_written, selected, "{model}");
    }
}

#[test]
fn every_fact_is_a_key_a_project_can_write() {
    for key in [
        "char_bits",
        "short_bits",
        "int_bits",
        "long_bits",
        "long_long_bits",
        "pointer_bits",
        "wchar_t_bits",
        "float_bytes",
        "double_bytes",
        "long_double_bytes",
        "time_t_bytes",
        "off_t_bytes",
    ] {
        let value = if key.ends_with("_bytes") { "8" } else { "64" };
        let assignment = format!("{key}={value}");
        // On its own, as a project with no data model writes it.
        let (code, _out, stderr) = run_aurora_lint(&[
            "--check-config",
            "--data-model",
            "iso",
            "--set",
            &assignment,
        ]);
        assert_eq!(code, 0, "{key}: {stderr}");
    }
    let (code, _out, stderr) = run_aurora_lint(&["--check-config", "--set", "float_bytes=0"]);
    assert_ne!(code, 0);
    assert!(stderr.contains("a size is from 1 to 64 bytes"), "{stderr}");
}

#[test]
fn a_generated_config_yields_to_a_later_data_model_whole() {
    let (_dir, path, _text) = written_config(&["--data-model", "lp64"]);
    // The command line's model replaces the whole bundle, including the lines
    // the file only repeated from its own model.
    assert_eq!(
        fact_values(&["-m", &path, "--data-model", "ilp32"]),
        fact_values(&["--data-model", "ilp32"])
    );
    let facts = resolved_settings(&["-m", &path, "--data-model", "ilp32"]).unwrap();
    assert_eq!(facts["data_model"], "ilp32");
    assert!(facts["long_bits"].is_null(), "{facts}");
    assert!(facts["pointer_bits"].is_null(), "{facts}");
    // The hash is the model's own, as if the file had not been there.
    assert_eq!(
        facts["hash"],
        resolved_settings(&["--data-model", "ilp32"]).unwrap()["hash"]
    );
}

#[test]
fn a_genuine_override_in_a_file_survives_a_later_data_model() {
    let (_dir, path, text) = written_config(&["--data-model", "lp64"]);
    let edited = text.replace(
        "short_bits = 16  # from data model: lp64",
        "short_bits = 32",
    );
    assert_ne!(edited, text);
    std::fs::write(&path, edited).unwrap();
    for model in ["ilp32", "lp64"] {
        let facts = fact_values(&["-m", &path, "--data-model", model]);
        assert!(
            facts.contains(&("short_bits".to_string(), "32".to_string())),
            "{model}: {facts:?}"
        );
    }
}

#[test]
fn a_key_repeating_the_data_model_hashes_alike_from_the_command_line_and_a_file() {
    let bare = resolved_settings(&["--data-model", "lp64"]).unwrap();
    let by_flag = resolved_settings(&["--data-model", "lp64", "--set", "int_bits=32"]).unwrap();
    let (_dir, m) = manifest_with_environment("data_model = \"lp64\"\nint_bits = 32\n");
    let by_file = resolved_settings(&["-m", &m]).unwrap();
    assert_eq!(bare["hash"], by_flag["hash"]);
    assert_eq!(bare["hash"], by_file["hash"]);
    assert!(by_flag["int_bits"].is_null(), "{by_flag}");
    // ... while the listing still says who wrote the line.
    let source_of = |args: &[&str]| {
        let mut full = vec!["--list-options", "json"];
        full.extend_from_slice(args);
        let json: serde_json::Value = serde_json::from_str(&run_aurora_lint(&full).1).unwrap();
        json["facts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["key"] == "int_bits")
            .unwrap()["source"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(
        source_of(&["--data-model", "lp64", "--set", "int_bits=32"]),
        "cli"
    );
    assert_eq!(source_of(&["-m", &m]), "config");
}

#[test]
fn check_config_names_a_bad_set_and_a_bad_manifest_each_once_and_exits_one() {
    let (_dir, m) = manifest_with_environment("int_bits = 8\n");
    let (code, stdout, stderr) = run_aurora_lint(&[
        "--check-config",
        "-m",
        &m,
        "--set",
        "no_such_option=true",
        "--set",
        "long_bits=wide",
    ]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    let errors: Vec<&str> = stderr.lines().filter(|l| l.starts_with("error:")).collect();
    assert_eq!(errors.len(), 3, "{stderr}");
    assert!(
        errors.iter().any(|l| l.contains("no_such_option")),
        "{stderr}"
    );
    assert!(
        errors
            .iter()
            .any(|l| l.contains("long_bits takes a number")),
        "{stderr}"
    );
    assert!(
        errors.iter().any(|l| l.contains("int_bits = 8 is below")),
        "{stderr}"
    );
}

#[test]
fn check_config_gives_one_message_per_problem() {
    let (code, _out, stderr) = run_aurora_lint(&[
        "--check-config",
        "--set",
        "int_bits=1",
        "--set",
        "char_bits=7",
    ]);
    assert_eq!(code, 1, "{stderr}");
    let errors: Vec<&str> = stderr.lines().filter(|l| l.starts_with("error:")).collect();
    assert_eq!(errors.len(), 2, "{stderr}");
    assert!(
        errors.iter().any(|l| l.contains("char_bits = 7")),
        "{stderr}"
    );
    assert!(
        errors.iter().any(|l| l.contains("int_bits = 1")),
        "{stderr}"
    );
    // An argument the parser itself rejects is a syntax error: exit 2.
    let (code, _out, _stderr) = run_aurora_lint(&["--check-config", "--data-model", "lp128"]);
    assert_eq!(code, 2);
}

/// The messages INT08-C prints for `unsigned char r = p;` in the else branch
/// of `if (p <= UCHAR_MAX)`, one per line of the scanned source, under
/// `model`. The fixture harness checks that a FAIL fixture reports and never
/// what it says, so the wording of an open range end is guarded here.
fn int08_c_messages(model: &str, source: &str) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("scan.c");
    std::fs::write(&file, source).unwrap();
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        "--rules",
        "INT08-C",
        "--data-model",
        model,
        "-e",
        out.to_str().unwrap(),
        file.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let findings: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    findings
        .iter()
        .map(|v| v["message"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn int08_c_an_unsigned_64_bit_top_prints_as_at_least_never_as_a_bound() {
    // Spelled out and through a typedef: the range engine keeps the top of an
    // unsigned 64-bit type as the i64 limit, which is a clamp and not a bound
    // of the value, and a typedef name tells it nothing at all.
    let shapes = [
        "void f(unsigned long long p) { if (p <= UCHAR_MAX) {} else { unsigned char r = p; } }",
        "typedef unsigned long long u64;\n\
         void f(u64 p) { if (p <= UCHAR_MAX) {} else { unsigned char r = p; } }",
    ];
    for source in shapes {
        for model in ["iso", "lp64", "ilp32", "llp64"] {
            let messages = int08_c_messages(model, &format!("#include <limits.h>\n{source}\n"));
            assert_eq!(messages.len(), 1, "{model}: {source}: {messages:?}");
            assert!(
                messages[0].contains("is at least 256 "),
                "{model}: {source}: {}",
                messages[0]
            );
            assert!(
                !messages[0].contains("9223372036854775807"),
                "{model}: {source}: {}",
                messages[0]
            );
        }
    }
    // A local, not a parameter, with the store in the else of the cap.
    for model in ["iso", "lp64", "ilp32", "llp64"] {
        let source = "#include <limits.h>\n\
             typedef unsigned long long u64;\n\
             void f(void) { u64 d = ULLONG_MAX; if (d <= UCHAR_MAX) {} else { unsigned char r = d; } }\n";
        let messages = int08_c_messages(model, source);
        assert_eq!(messages.len(), 1, "{model}: {messages:?}");
        assert!(
            messages[0].contains("is at least 256 "),
            "{model}: {}",
            messages[0]
        );
        assert!(
            !messages[0].contains("9223372036854775807"),
            "{model}: {}",
            messages[0]
        );
    }
    // Under lp64 `unsigned long` is the same 64 bits, so it reads the same.
    for source in [
        "void f(unsigned long p) { if (p <= UCHAR_MAX) {} else { unsigned char r = p; } }",
        "typedef unsigned long ul_t;\n\
         void f(ul_t p) { if (p <= UCHAR_MAX) {} else { unsigned char r = p; } }",
    ] {
        let messages = int08_c_messages("lp64", &format!("#include <limits.h>\n{source}\n"));
        assert_eq!(messages.len(), 1, "{source}: {messages:?}");
        assert!(messages[0].contains("is at least 256 "), "{}", messages[0]);
        assert!(
            !messages[0].contains("9223372036854775807"),
            "{}",
            messages[0]
        );
    }
}

#[test]
fn int08_c_a_32_bit_unsigned_top_is_the_true_upper_bound() {
    let messages = int08_c_messages(
        "ilp32",
        "#include <limits.h>\n\
         void f(unsigned long p) { if (p <= UCHAR_MAX) {} else { unsigned char r = p; } }\n",
    );
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert!(
        messages[0].contains("in [256, 4294967295]"),
        "{}",
        messages[0]
    );
}

// ── Graceful failure: crashes and bounds (ADR-0017) ─────────────────────────
//
// `AURORA_LINT_TEST_FAIL` is a debug-build hook (src/analyze/mod.rs): it
// makes a named rule's check panic or spin, so these tests exercise
// containment without a buggy rule to hand. The hook is compiled only under
// `debug_assertions` and stays out of release builds, so every test that
// uses it is ignored under `cargo test --release`.

/// Run aurora-lint with `AURORA_LINT_TEST_FAIL=spec`.
fn run_failing(spec: &str, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(aurora_lint_bin())
        .env("AURORA_LINT_TEST_FAIL", spec)
        .args(args)
        .output()
        .expect("failed to execute aurora-lint");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

/// A directory holding `n` copies of the MSC04-C violation fixture.
fn copies_of_violation(n: usize) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let src = std::fs::read_to_string(fixtures().join("violation.c")).unwrap();
    for i in 0..n {
        std::fs::write(dir.path().join(format!("v{i}.c")), &src).unwrap();
    }
    dir
}

/// Nested loops that read and then clear a field of a subscripted element
/// made the null-state worklist oscillate until its iteration cap. Inside a
/// scan the cap is a contained failure (ADR-0017): the file lost its EXP34-C
/// findings and the scan exited 3. A rule fixture cannot see that -- outside a
/// unit of work the cap only warns -- so the scan itself is asserted here.
#[test]
fn null_state_converges_on_nested_loops_over_a_subscripted_field() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "src/rules/cert_c/EXP/EXP34-C/tests/fail/nested_loop_subscript_field_reaches_fixpoint.c",
    );
    let (code, stdout, stderr) = run_aurora_lint(&[
        fixture.to_str().unwrap(),
        "-m",
        fixtures().join("manifest_exp34.toml").to_str().unwrap(),
    ]);
    assert!(!stderr.contains("iteration cap"), "{stderr}");
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("nested_loop_subscript_field_reaches_fixpoint.c:27:12: [high] EXP34-C:"),
        "{stdout}"
    );
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "AURORA_LINT_TEST_FAIL hook is debug-only"
)]
fn a_crashing_rule_exits_three_ahead_of_fail_on_violation() {
    let (code, _, stderr) = run_failing(
        "MSC04-C:panic",
        &[
            fixtures().join("violation.c").to_str().unwrap(),
            "-m",
            manifest_msc04().to_str().unwrap(),
            "--fail-on-violation",
        ],
    );
    assert_eq!(code, 3, "{stderr}");
    assert!(
        stderr.contains("Error: rule failure (crashed): MSC04-C: "),
        "{stderr}"
    );
    assert!(stderr.contains("scan INCOMPLETE"), "{stderr}");
    assert!(
        !stderr.contains("panicked at"),
        "contained panics are quiet: {stderr}"
    );
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "AURORA_LINT_TEST_FAIL hook is debug-only"
)]
fn a_crash_costs_only_that_rule_and_file() {
    // MSC04-C crashes; DCL31-C on the same file still reports.
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("m.toml");
    std::fs::write(
        &manifest,
        "[metadata]\nname = \"t\"\nversion = \"1\"\ncert_version = \"2016\"\n\n\
         [rules.cert_c.MSC04-C]\nenabled = true\n\n[rules.cert_c.DCL31-C]\nenabled = true\n",
    )
    .unwrap();
    let src = dir.path().join("a.c");
    std::fs::write(&src, "void f(void) { g(); }\n").unwrap();
    let (code, stdout, stderr) = run_failing(
        "MSC04-C:panic",
        &[src.to_str().unwrap(), "-m", manifest.to_str().unwrap()],
    );
    assert_eq!(code, 3, "{stderr}");
    assert!(stdout.contains("DCL31-C"), "{stdout}");
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "AURORA_LINT_TEST_FAIL hook is debug-only"
)]
fn a_runaway_rule_stops_at_its_step_limit() {
    let (code, _, stderr) = run_failing(
        "MSC04-C:spin",
        &[
            fixtures().join("violation.c").to_str().unwrap(),
            "-m",
            manifest_msc04().to_str().unwrap(),
            "--rule-step-limit",
            "1000",
        ],
    );
    assert_eq!(code, 3, "{stderr}");
    assert!(
        stderr.contains("rule failure (step limit): MSC04-C: ")
            && stderr.contains("stopped after 1000 steps"),
        "{stderr}"
    );
    assert!(
        stderr.contains("--rule-step-limit / --rule-time-limit"),
        "{stderr}"
    );
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "AURORA_LINT_TEST_FAIL hook is debug-only"
)]
fn a_rule_failing_on_three_files_is_abandoned_and_withheld() {
    let dir = copies_of_violation(4);
    for jobs in ["1", "4"] {
        let (code, stdout, stderr) = run_failing(
            "MSC04-C:panic",
            &[
                dir.path().to_str().unwrap(),
                "-m",
                manifest_msc04().to_str().unwrap(),
                "-j",
                jobs,
            ],
        );
        assert_eq!(code, 3, "{stderr}");
        assert!(
            stderr.contains("Error: rule abandoned: MSC04-C: failed on 3 or more files"),
            "jobs {jobs}: {stderr}"
        );
        assert!(!stdout.contains("MSC04-C:"), "jobs {jobs}: {stdout}");
    }
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "AURORA_LINT_TEST_FAIL hook is debug-only"
)]
fn two_failures_do_not_abandon_a_rule() {
    let dir = copies_of_violation(2);
    let (code, _, stderr) = run_failing(
        "MSC04-C:panic",
        &[
            dir.path().to_str().unwrap(),
            "-m",
            manifest_msc04().to_str().unwrap(),
        ],
    );
    assert_eq!(code, 3, "{stderr}");
    assert!(!stderr.contains("rule abandoned"), "{stderr}");
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "AURORA_LINT_TEST_FAIL hook is debug-only"
)]
fn sarif_records_an_incomplete_scan() {
    let dir = tempfile::tempdir().unwrap();
    let sarif = dir.path().join("out.sarif");
    let (code, _, stderr) = run_failing(
        "MSC04-C:panic",
        &[
            fixtures().join("violation.c").to_str().unwrap(),
            "-m",
            manifest_msc04().to_str().unwrap(),
            "-e",
            sarif.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 3, "{stderr}");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif).unwrap()).unwrap();
    let inv = &doc["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], false);
    let n = &inv["toolExecutionNotifications"][0];
    assert_eq!(n["level"], "error");
    assert_eq!(n["associatedRule"]["id"], "MSC04-C");
    assert_eq!(n["descriptor"]["id"], "aurora-lint/incomplete/rule");
    assert_eq!(n["properties"]["cause"], "crash");
}

#[test]
fn sarif_records_a_complete_scan() {
    let dir = tempfile::tempdir().unwrap();
    let sarif = dir.path().join("out.sarif");
    let (code, _, _) = run_aurora_lint(&[
        fixtures().join("violation.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "-e",
        sarif.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif).unwrap()).unwrap();
    let inv = &doc["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], true);
    assert_eq!(inv["toolExecutionNotifications"], serde_json::json!([]));
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "AURORA_LINT_TEST_FAIL hook is debug-only"
)]
fn an_incomplete_prescan_is_reported_and_not_cached() {
    let dir = copies_of_violation(2);
    let cache = dir.path().join("ctx.prescan");
    let (code, _, stderr) = run_failing(
        "prescan:panic",
        &[
            dir.path().to_str().unwrap(),
            "-m",
            manifest_msc04().to_str().unwrap(),
            "-d",
            dir.path().to_str().unwrap(),
            "--save-prescan",
            cache.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 3, "{stderr}");
    assert!(stderr.contains("prescan failure (crashed): "), "{stderr}");
    assert!(stderr.contains("not saving the prescan cache"), "{stderr}");
    assert!(!cache.exists());
}

/// A crash while parsing a file to resolve its includes costs that file's
/// facts and is reported once, like a crash in its prescan; it does not end
/// the scan with the panic's exit code.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "AURORA_LINT_TEST_FAIL hook is debug-only"
)]
fn a_crash_reading_a_file_for_its_includes_is_contained_and_reported_once() {
    let dir = copies_of_violation(1);
    let (code, _, stderr) = run_failing(
        "header-read:panic",
        &[
            dir.path().to_str().unwrap(),
            "-m",
            manifest_msc04().to_str().unwrap(),
        ],
    );
    assert_eq!(code, 3, "{stderr}");
    assert_eq!(
        stderr.matches("prescan failure (crashed): ").count(),
        1,
        "{stderr}"
    );
}

// ── Input guard: non-source and oversized files (ADR-0017) ─────────────────

/// The first 64 bytes of a 64-bit ELF file: enough for a magic-number match.
fn elf_header() -> Vec<u8> {
    let mut h = b"\x7fELF\x02\x01\x01".to_vec();
    h.resize(64, 0);
    h
}

#[test]
fn a_binary_named_dot_c_is_skipped_and_reported() {
    let dir = copies_of_violation(1);
    std::fs::write(dir.path().join("blob.c"), elf_header()).unwrap();
    let mut nuls = b"int x;".to_vec();
    nuls.extend_from_slice(&[0u8; 32]);
    std::fs::write(dir.path().join("nul.c"), nuls).unwrap();
    let (code, stdout, stderr) = run_aurora_lint(&[
        dir.path().to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
    ]);
    assert_eq!(code, 3, "{stderr}");
    assert!(
        stderr.contains("input skipped (not source text): ")
            && stderr.contains("blob.c: looks like binary data (Elf"),
        "{stderr}"
    );
    assert!(stderr.contains("nul.c: looks like binary data"), "{stderr}");
    assert!(stderr.contains("--exclude-all"), "{stderr}");
    // The real source in the same scan is still analysed.
    assert!(stdout.contains("MSC04-C"), "{stdout}");
}

#[test]
fn a_file_over_the_size_ceiling_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big.c");
    let mut src = String::from("void infinite(void) {\n    infinite();\n}\n");
    while src.len() < 2 * 1024 * 1024 {
        src.push_str("/* padding padding padding padding padding padding padding */\n");
    }
    std::fs::write(&big, &src).unwrap();
    let (code, _, stderr) = run_aurora_lint(&[
        big.to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--max-file-size",
        "1",
    ]);
    assert_eq!(code, 3, "{stderr}");
    assert!(
        stderr.contains("input skipped (too large): ")
            && stderr.contains("is over --max-file-size 1 MiB"),
        "{stderr}"
    );
    // (Admission under the default ceiling is what every other test here
    // exercises; scanning this padded file in a debug build is slow.)
}

#[test]
fn a_file_nested_past_the_depth_limit_is_skipped_and_the_rest_analysed() {
    // Two copies of a file that violates MSC04-C, and one nested 60 levels
    // deep under a limit of 50: the deep one is refused with its depth, on a
    // multi-file scan, and the others are still analysed.
    let dir = copies_of_violation(2);
    std::fs::write(
        dir.path().join("deep.c"),
        format!("int y = {}1{};\n", "(".repeat(60), ")".repeat(60)),
    )
    .unwrap();
    let (code, stdout, stderr) = run_aurora_lint(&[
        dir.path().to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--max-nesting-depth",
        "50",
    ]);
    assert_eq!(code, 3, "{stderr}");
    assert!(
        stderr.contains("input skipped (too deep): ")
            && stderr.contains(
                "deep.c: its syntax tree nests 63 levels deep, over --max-nesting-depth 50"
            ),
        "{stderr}"
    );
    assert!(stdout.contains("MSC04-C"), "{stdout}");
    // 0 lifts the limit.
    let (code, _, stderr) = run_aurora_lint(&[
        dir.path().join("deep.c").to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--max-nesting-depth",
        "0",
    ]);
    assert_eq!(code, 0, "{stderr}");
}

#[test]
fn a_large_table_with_an_attribute_after_its_declarator_is_not_refused_as_too_deep() {
    // GCC accepts `blob[] __attribute__((aligned(4))) = { ... }`. Unrepaired,
    // the grammar read the list as a comma expression nested one level per
    // entry, so 6000 entries went over the default --max-nesting-depth and
    // the file was refused. The parser moves the attribute in front of the
    // declarator and the list parses flat.
    let dir = tempfile::tempdir().unwrap();
    let entries: Vec<String> = (0..6000).map(|n| format!("0x{:02x}", n % 256)).collect();
    let file = dir.path().join("blob.c");
    std::fs::write(
        &file,
        format!(
            "static const unsigned char blob[] __attribute__((aligned(4))) = {{ {} }};\n\
             unsigned char blob_byte(unsigned int i) {{ return blob[i % sizeof(blob)]; }}\n",
            entries.join(", ")
        ),
    )
    .unwrap();
    let (code, _stdout, stderr) = run_aurora_lint(&[file.to_str().unwrap()]);
    assert_ne!(code, 3, "{stderr}");
    assert!(!stderr.contains("input skipped"), "{stderr}");
}

#[test]
fn findings_on_a_line_whose_attribute_the_parser_moved_report_the_file_s_columns() {
    // The parser moves `big[] __attribute__((aligned(4096)))` to
    // `__attribute__((aligned(4096))) big[]` and spells the attribute after
    // `tbl[]`, the first of two declarators, `[[aligned(16)]]` in place. A
    // finding at the declarator or inside the attribute still reports the
    // column of that token in the file.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("attrs.c");
    let lines = [
        "static int big[] __attribute__((aligned(4096)));",
        "static const unsigned char tbl[] __attribute__((aligned(16))), o[2];",
    ];
    std::fs::write(&file, format!("{}\n{}\n", lines[0], lines[1])).unwrap();
    let out = dir.path().join("out.json");
    let (_, _, stderr) = run_aurora_lint(&[file.to_str().unwrap(), "-e", out.to_str().unwrap()]);
    let found: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap_or_else(|e| {
            panic!("{e}: {stderr}");
        });
    let at = |rule: &str, line: usize| -> Vec<usize> {
        found
            .iter()
            .filter(|v| v["rule_id"] == rule && v["line"] == line)
            .map(|v| v["column"].as_u64().unwrap() as usize)
            .collect()
    };
    let column_of = |line: usize, text: &str| lines[line - 1].find(text).unwrap() + 1;
    assert_eq!(at("ARR02-C", 1), vec![column_of(1, "big[]")], "{found:?}");
    assert_eq!(at("DCL06-C", 1), vec![column_of(1, "4096")], "{found:?}");
    assert_eq!(at("ARR02-C", 2), vec![column_of(2, "tbl[]")], "{found:?}");
    assert_eq!(at("DCL06-C", 2), vec![column_of(2, "16")], "{found:?}");
}

#[test]
fn an_included_header_nested_past_the_depth_limit_is_reported_not_dropped() {
    // A header outside the scanned tree, read only for its declarations and
    // macros, nests 153 levels deep under a limit of 100. Dropping it in
    // silence loses `MYFREE`, so the free through it reads as a leak: it must
    // be refused out loud instead, and the scan marked incomplete.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("inc")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("inc/deep.h"),
        format!(
            "#define MYFREE(p) free(p)\nstatic int z = {}1{};\n",
            "(".repeat(150),
            ")".repeat(150)
        ),
    )
    .unwrap();
    let main = dir.path().join("src/main.c");
    std::fs::write(
        &main,
        "#include <stdlib.h>\n#include \"deep.h\"\n\
         void g(void) { char *p = malloc(4); if (!p) return; MYFREE(p); }\n",
    )
    .unwrap();
    let inc = dir.path().join("inc");
    let sarif = dir.path().join("out.sarif");
    let headers = dir.path().join("headers.json");
    let (code, _, stderr) = run_aurora_lint(&[
        main.to_str().unwrap(),
        "-I",
        inc.to_str().unwrap(),
        "--max-nesting-depth",
        "100",
        "-e",
        sarif.to_str().unwrap(),
        "--report-headers",
        headers.to_str().unwrap(),
    ]);
    assert_eq!(code, 3, "{stderr}");
    assert!(
        stderr.contains("input skipped (too deep): ")
            && stderr.contains(
                "deep.h: its syntax tree nests 153 levels deep, over --max-nesting-depth 100"
            ),
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("input skipped (too deep)").count(),
        1,
        "{stderr}"
    );
    let sarif = std::fs::read_to_string(&sarif).unwrap();
    assert!(sarif.contains("too-deep"), "{sarif}");
    // The header report lists it with its cause.
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&headers).unwrap()).unwrap();
    let refused = report["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 1, "{report}");
    assert!(
        refused[0]["path"].as_str().unwrap().ends_with("deep.h")
            && refused[0]["cause"] == "too deep",
        "{report}"
    );
    // Under no limit the header is read and the free is seen.
    let (code, stdout, stderr) = run_aurora_lint(&[
        main.to_str().unwrap(),
        "-I",
        inc.to_str().unwrap(),
        "--max-nesting-depth",
        "0",
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stdout.contains("is not freed"), "{stdout}");
}

#[test]
fn a_header_refused_on_the_way_to_a_macro_is_reported_not_dropped() {
    // With no search path `a.c`'s quoted includes still resolve beside it,
    // which is how MSC30-C learns whether `rand` is the project's macro.
    // `ext/big.h`, outside the scanned tree, is over the size ceiling:
    // resolution stops there and never reaches `src/rng.h`, so the call
    // reads as the library's. That must be refused out loud.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("ext")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/rng.h"),
        "#define rand() my_rand()\nint my_rand(void);\n",
    )
    .unwrap();
    let mut big = String::from("#include \"../src/rng.h\"\n");
    while big.len() < 1024 * 1024 + 1 {
        big.push_str("/* padding padding padding padding padding padding padding */\n");
    }
    std::fs::write(dir.path().join("ext/big.h"), &big).unwrap();
    std::fs::write(
        dir.path().join("src/a.c"),
        "#include \"../ext/big.h\"\nint roll(void) { return rand(); }\n",
    )
    .unwrap();
    let src = dir.path().join("src");
    let headers = dir.path().join("headers.json");
    let (code, stdout, stderr) = run_aurora_lint(&[
        src.to_str().unwrap(),
        "--max-file-size",
        "1",
        "--report-headers",
        headers.to_str().unwrap(),
    ]);
    assert_eq!(code, 3, "{stderr}");
    assert!(stdout.contains("MSC30-C"), "{stdout}");
    assert_eq!(
        stderr.matches("input skipped (too large): ").count(),
        1,
        "{stderr}"
    );
    assert!(
        stderr.contains("big.h: ") && stderr.contains(" MiB) is over --max-file-size 1 MiB"),
        "{stderr}"
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&headers).unwrap()).unwrap();
    let refused = report["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 1, "{report}");
    assert!(
        refused[0]["path"].as_str().unwrap().ends_with("big.h")
            && refused[0]["cause"] == "too large",
        "{report}"
    );
    // Under no ceiling resolution reaches the macro: `rand` is the project's.
    let (code, stdout, stderr) = run_aurora_lint(&[src.to_str().unwrap(), "--max-file-size", "0"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stdout.contains("MSC30-C"), "{stdout}");
}

#[test]
fn a_refused_source_names_no_includes_for_the_include_closure() {
    // With a search path the prescan resolves includes, seeding them from
    // every scanned file. `big.h` is scanned but over the size ceiling, so
    // the include of `rng.h` it names is not read: `a.c` reaches `big.h`
    // and stops, and `rand` there is the library's. Refused once, not once
    // per reader.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("rng.h"),
        "#define rand() my_rand()\nint my_rand(void);\n",
    )
    .unwrap();
    let mut big = String::from("#include \"rng.h\"\n");
    while big.len() < 1024 * 1024 + 1 {
        big.push_str("/* padding padding padding padding padding padding padding */\n");
    }
    std::fs::write(src.join("big.h"), &big).unwrap();
    std::fs::write(
        src.join("a.c"),
        "#include \"big.h\"\nint roll(void) { return rand(); }\n",
    )
    .unwrap();
    let headers = dir.path().join("headers.json");
    let (code, stdout, stderr) = run_aurora_lint(&[
        src.to_str().unwrap(),
        "-I",
        src.to_str().unwrap(),
        "--max-file-size",
        "1",
        "--report-headers",
        headers.to_str().unwrap(),
    ]);
    assert_eq!(code, 3, "{stderr}");
    assert!(stdout.contains("MSC30-C"), "{stdout}");
    assert_eq!(
        stderr.matches("input skipped (too large): ").count(),
        1,
        "{stderr}"
    );
    assert!(
        stderr.contains("big.h: ") && stderr.contains(" MiB) is over --max-file-size 1 MiB"),
        "{stderr}"
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&headers).unwrap()).unwrap();
    let refused = report["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 1, "{report}");
    assert!(
        refused[0]["path"].as_str().unwrap().ends_with("big.h")
            && refused[0]["cause"] == "too large",
        "{report}"
    );
    // Under no ceiling `big.h` is read and its include reaches the macro.
    let (code, stdout, stderr) = run_aurora_lint(&[
        src.to_str().unwrap(),
        "-I",
        src.to_str().unwrap(),
        "--max-file-size",
        "0",
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stdout.contains("MSC30-C"), "{stdout}");
}

/// A file the input guard refuses contributes no cross-file facts, so a
/// prescan cache records the limits it was built under and is refused under
/// others.
#[test]
fn a_prescan_cache_is_refused_under_different_input_limits() {
    let dir = copies_of_violation(1);
    let root = dir.path().to_str().unwrap();
    let cache = dir.path().join("prescan.bin");
    let cache = cache.to_str().unwrap();
    let (code, _, stderr) = run_aurora_lint(&[root, "-d", root, "--save-prescan", cache]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let (code, _, stderr) =
        run_aurora_lint(&[root, "--load-prescan", cache, "--max-nesting-depth", "100"]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("max_nesting_depth = 5000, but this run uses max_nesting_depth = 100"),
        "stderr: {stderr}"
    );
    let (code, _, stderr) =
        run_aurora_lint(&[root, "--load-prescan", cache, "--max-file-size", "1"]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("max_file_size = 67108864, but this run uses max_file_size = 1048576"),
        "stderr: {stderr}"
    );
    let (code, _, stderr) = run_aurora_lint(&[root, "--load-prescan", cache]);
    assert_eq!(code, 0, "stderr: {stderr}");
}

#[test]
fn utf16_source_with_a_bom_is_not_mistaken_for_binary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wide.c");
    let src = std::fs::read_to_string(fixtures().join("violation.c")).unwrap();
    let mut bytes = vec![0xFF, 0xFE];
    for unit in src.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&path, bytes).unwrap();
    let (code, stdout, stderr) = run_aurora_lint(&[
        path.to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("MSC04-C"), "{stdout}");
}

#[test]
fn an_excluded_binary_is_not_reported() {
    let dir = copies_of_violation(1);
    std::fs::write(dir.path().join("blob.c"), elf_header()).unwrap();
    let (code, _, stderr) = run_aurora_lint(&[
        dir.path().to_str().unwrap(),
        "-m",
        manifest_msc04().to_str().unwrap(),
        "--exclude-all",
        "blob.c",
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains("input skipped"), "{stderr}");
}

/// A file's analysis time grows with its length, not its square, when most of
/// it is comments. Every comment is a child of the translation unit, and
/// tree-sitter answers `Node::child(i)` by walking from the first child, so a
/// pass that indexes the root's children one by one is quadratic in them. An
/// 8x longer file must cost about 8x, not about 64x: the ratio is checked
/// rather than a time, so a slow or loaded machine does not fail it.
#[test]
fn comment_padding_costs_linear_time() {
    let dir = tempfile::tempdir().unwrap();
    let padded = |kib: usize| {
        let head = "int f(int x)\n{\n    return x + 1;\n}\n";
        let line = "/* padding padding padding padding padding padding padding */\n";
        let path = dir.path().join(format!("pad{kib}.c"));
        std::fs::write(
            &path,
            head.to_string() + &line.repeat((kib * 1024 - head.len()) / line.len()),
        )
        .unwrap();
        path
    };
    let (small, large) = (padded(32), padded(256));
    let report = dir.path().join("report.json");
    let time = |path: &PathBuf| {
        let started = std::time::Instant::now();
        let (code, _, stderr) = run_aurora_lint(&[
            path.to_str().unwrap(),
            "--jobs",
            "1",
            "--export",
            report.to_str().unwrap(),
        ]);
        assert!(code == 0 || code == 1, "exit {code}: {stderr}");
        started.elapsed().as_secs_f64()
    };
    // The faster of two runs, so one fast outlier cannot inflate the ratio.
    let small_secs = time(&small).min(time(&small));
    let large_secs = time(&large);
    let ratio = large_secs / small_secs;
    assert!(
        ratio < 20.0,
        "8x the comment padding took {ratio:.1}x the time ({small_secs:.2} s -> {large_secs:.2} s)"
    );
}

fn manifest_int30() -> PathBuf {
    fixtures().join("manifest_int30.toml")
}

#[test]
fn crossfile_header_array_plus_integer_is_not_an_unsigned_sum() {
    // `cmd` is declared `extern char cmd[64]` in globals.h only. `cmd + scanned`
    // is pointer arithmetic, so INT30-C must not report it; the integer
    // `total`, a local that shadows the array's name, and a name declared as
    // an array in one file and an integer in another are all still sums.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_int30_array");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("parser.c").to_str().unwrap(),
        "-m",
        manifest_int30().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let lines: Vec<u64> = violations
        .iter()
        .filter(|v| v["rule_id"] == "INT30-C")
        .filter_map(|v| v["line"].as_u64())
        .collect();

    assert!(
        !lines.contains(&7),
        "cmd + scanned adds to a header-declared array: {lines:?}"
    );
    assert!(
        lines.contains(&13),
        "total + n is an unsigned sum: {lines:?}"
    );
    assert!(
        lines.contains(&19),
        "the local `cmd` is an unsigned int: {lines:?}"
    );
    assert!(
        lines.contains(&25),
        "`shared` is not known to be an array: {lines:?}"
    );
    assert!(
        !lines.contains(&34),
        "s->sme.assoc_req_ie is an array member of an anonymous struct: {lines:?}"
    );
    assert!(
        lines.contains(&40),
        "an integer member of the anonymous struct is still a sum: {lines:?}"
    );
}

#[test]
fn crossfile_struct_redefined_without_the_anonymous_member_keeps_its_own_sum() {
    // a.c's `struct S` has an anonymous `sme` with an array `ie`; b.c defines
    // the same tag with a named-type `sme` whose `ie` is a size_t. Scanning
    // b.c, its own definition wins: the other file's anonymous `sme` must not
    // turn `s->sme.ie + n` into pointer arithmetic.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_int30_shape_conflict");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("b.c").to_str().unwrap(),
        "-m",
        manifest_int30().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let lines: Vec<u64> = violations
        .iter()
        .filter(|v| v["rule_id"] == "INT30-C")
        .filter_map(|v| v["line"].as_u64())
        .collect();
    assert!(
        lines.contains(&16),
        "s->sme.ie is a size_t here, so the sum is still reported: {lines:?}"
    );
}

#[test]
fn crossfile_wrapper_macro_declared_array_plus_integer_is_not_an_unsigned_sum() {
    // globals.h declares `cmd` only as `GLOBAL0(char cmd[N]);` with
    // `#define GLOBAL0(A) extern A` (and `A` under DEFINE_GLOBALS), and
    // defining.h declares `wd` through a macro whose body is the parameter.
    // Neither is a declaration to the parser, but each expands to one, so
    // `cmd + n` and `wd + n` are pointer arithmetic. A macro-declared integer,
    // an invocation that never closes and a macro that is no wrapper declare
    // nothing an array, so their sums are still reported.
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture_dir = fixtures().join("crossfile_int30_macro_declared");
    let (code, _, _) = run_aurora_lint(&[
        fixture_dir.join("parser.c").to_str().unwrap(),
        "-m",
        manifest_int30().to_str().unwrap(),
        "-d",
        fixture_dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let lines: Vec<u64> = violations
        .iter()
        .filter(|v| v["rule_id"] == "INT30-C")
        .filter_map(|v| v["line"].as_u64())
        .collect();
    assert!(
        !lines.contains(&12),
        "cmd is an array declared through GLOBAL0: {lines:?}"
    );
    assert!(lines.contains(&18), "total is an integer: {lines:?}");
    assert!(
        !lines.contains(&24),
        "wd is an array declared through DEFINE: {lines:?}"
    );
    assert!(
        lines.contains(&30),
        "a malformed invocation declares nothing: {lines:?}"
    );
    assert!(
        lines.contains(&36),
        "a macro that is no wrapper declares nothing: {lines:?}"
    );
    assert!(
        lines.contains(&42),
        "arms that disagree do not make `both` an array: {lines:?}"
    );
    assert!(
        !lines.contains(&48),
        "label follows non-ASCII text and is an array: {lines:?}"
    );
}

// ---------------------------------------------------------------------------
// --detect-relevance and the CON* rules
// ---------------------------------------------------------------------------

/// Generate a relevance manifest for `fixture` with `extra` flags, scan the
/// fixture with it, and return (generated manifest, scan stdout).
fn relevance_scan(fixture: &str, extra: &[&str]) -> (String, String) {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("gated.toml");
    let src = fixtures().join(fixture);
    let src = src.to_str().unwrap();
    let mut args = vec![src, "--detect-relevance", "--write-manifest"];
    args.push(manifest.to_str().unwrap());
    args.extend_from_slice(extra);
    let (code, _, stderr) = run_aurora_lint(&args);
    assert_eq!(code, 0, "detect-relevance failed: {stderr}");
    let (_, stdout, _) = run_aurora_lint(&[
        src,
        "-m",
        manifest.to_str().unwrap(),
        "--rules",
        "CON03-C,CON07-C",
    ]);
    (std::fs::read_to_string(&manifest).unwrap(), stdout)
}

#[test]
fn detect_relevance_keeps_con_rules_on_interrupt_code_hosted_and_freestanding() {
    // The handler is `static` and never called, so the interrupt attribute is
    // what makes it a concurrency root; neither environment may lose the
    // findings to the generated manifest.
    for extra in [&[][..], &["--environment", "freestanding"][..]] {
        let (manifest, scan) = relevance_scan("relevance_interrupt_firmware", extra);
        assert!(manifest.contains("[rules.cert_c.CON03-C]\nenabled = true"));
        assert!(manifest.contains("[rules.cert_c.CON07-C]\nenabled = true"));
        assert!(!manifest.contains("kept:"), "{manifest}");
        assert!(scan.contains("CON03-C"), "{extra:?}: {scan}");
        assert!(scan.contains("CON07-C"), "{extra:?}: {scan}");
    }
}

#[test]
fn detect_relevance_con_comment_says_handlers_were_not_looked_for() {
    let (manifest, _) = relevance_scan("relevance_interrupt_firmware", &[]);
    assert!(manifest.contains("interrupt or signal handlers are not looked for"));
}

#[test]
fn detect_relevance_output_says_only_thread_or_atomic_apis_were_looked_for() {
    let src = fixtures().join("relevance_interrupt_firmware");
    let (code, stdout, _) = run_aurora_lint(&[src.to_str().unwrap(), "--detect-relevance"]);
    assert_eq!(code, 0);
    assert!(
        stdout
            .contains("thread or atomic APIs only; interrupt or signal handlers are not detected"),
        "{stdout}"
    );
}

#[test]
fn detect_relevance_leaves_con_rules_on_for_pthread_code() {
    let (manifest, scan) = relevance_scan("relevance_pthread_worker", &[]);
    assert!(manifest.contains("[rules.cert_c.CON03-C]\nenabled = true"));
    assert!(scan.contains("CON03-C"), "{scan}");
}

#[test]
fn detect_relevance_carries_a_cli_environment_into_the_generated_manifest() {
    // The scan below is not given --environment: the manifest alone must make
    // it resolve the environment detection was asked for.
    let (manifest, scan) = relevance_scan(
        "relevance_interrupt_firmware",
        &["--environment", "freestanding"],
    );
    assert!(manifest.contains("kind = \"freestanding\""), "{manifest}");
    assert!(
        manifest.contains("layered over them (--environment)"),
        "the comment should name the flag the value came from:\n{manifest}"
    );
    let (_, plain_scan) = relevance_scan("relevance_interrupt_firmware", &[]);
    assert!(
        !plain_scan.contains("environment=freestanding"),
        "{plain_scan}"
    );
    assert!(scan.contains("environment=freestanding"), "{scan}");
}

#[test]
fn detect_relevance_refuses_settings_a_scan_would_refuse() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("bad.toml");
    let src = fixtures().join("relevance_pthread_worker");
    let (code, _, stderr) = run_aurora_lint(&[
        src.to_str().unwrap(),
        "--detect-relevance",
        "--write-manifest",
        manifest.to_str().unwrap(),
        "--policy",
        "strict",
        "--set",
        "char_bits=7",
    ]);
    assert_ne!(code, 0, "an invalid manifest was written: {stderr}");
    assert!(stderr.contains("char_bits"), "{stderr}");
    assert!(!manifest.exists(), "no manifest should be written");
}

fn edition_db(dir: &std::path::Path, flags: &str) -> String {
    let db = dir.join("compile_commands.json");
    let unit = dir.join("a.c");
    let entry = serde_json::json!([{
        "directory": dir.to_str().unwrap(),
        "file": unit.to_str().unwrap(),
        "command": format!("cc {flags} -c a.c"),
    }]);
    std::fs::write(&db, entry.to_string()).unwrap();
    db.to_str().unwrap().to_string()
}

#[test]
fn strict_names_the_undeclared_posix_fact_and_a_compile_database_declares_it() {
    let manifest = fixtures().join("manifest_msc37.toml");
    let m = manifest.to_str().unwrap();
    let dir = tempfile::tempdir().unwrap();

    // No build inputs: strict credits no POSIX, and says which key and which
    // enabled rules that leaves waiting. Default assumes it and stays quiet.
    let (code, _out, stderr) = run_aurora_lint(&["--check-config", "-m", m, "--profile", "strict"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("warning: POSIX is not declared") && stderr.contains("posix_version"),
        "{stderr}"
    );
    let (_c, _o, stderr) = run_aurora_lint(&["--check-config", "-m", m, "--profile", "default"]);
    assert!(!stderr.contains("POSIX is not declared"), "{stderr}");

    // A compile database that defines the feature-test macro declares it.
    let db = edition_db(dir.path(), "-std=c11 -D_POSIX_C_SOURCE=200809L");
    let (code, _o, stderr) = run_aurora_lint(&[
        "--check-config",
        "-m",
        m,
        "--profile",
        "strict",
        "--compile-commands",
        &db,
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains("POSIX is not declared"), "{stderr}");
    assert!(
        !stderr.contains("compile database; the configuration wins"),
        "{stderr}"
    );

    // The configuration wins a disagreement, and the scan reports it.
    let (code, _o, stderr) = run_aurora_lint(&[
        "--check-config",
        "-m",
        m,
        "--profile",
        "strict",
        "--set",
        "posix_version=2001",
        "--compile-commands",
        &db,
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("posix_version is 2001 in the configuration and 2008 in the compile database; the configuration wins"),
        "{stderr}"
    );
}

/// MSC37-C's findings on `posix_exit_noreturn.c`, whose non-void function
/// ends in POSIX `_exit()`, under `args`.
fn posix_exit_findings(args: &[&str]) -> usize {
    let mut argv = vec![
        fixtures()
            .join("posix_exit_noreturn.c")
            .to_str()
            .unwrap()
            .to_string(),
        "-m".to_string(),
        fixtures()
            .join("manifest_msc37.toml")
            .to_str()
            .unwrap()
            .to_string(),
    ];
    argv.extend(args.iter().map(|a| a.to_string()));
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (code, stdout, stderr) = run_aurora_lint(&refs);
    assert!(code == 0 || code == 1, "{args:?}: {stderr}");
    stdout.matches("MSC37-C:").count()
}

#[test]
fn posix_exit_ends_a_path_only_where_posix_holds() {
    let dir = tempfile::tempdir().unwrap();
    // The default preset assumes POSIX; strict and pedantic need it declared.
    assert_eq!(posix_exit_findings(&["--profile", "default"]), 0);
    assert_eq!(posix_exit_findings(&["--profile", "strict"]), 1);
    assert_eq!(
        posix_exit_findings(&["--profile", "pedantic", "--libc", "iso-posix"]),
        1
    );
    // Declared in the configuration, POSIX holds for every preset, and
    // declared absent it holds for none.
    for preset in ["default", "strict", "pedantic"] {
        assert_eq!(
            posix_exit_findings(&[
                "--profile",
                preset,
                "--libc",
                "iso-posix",
                "--set",
                "posix_version=2008"
            ]),
            0,
            "{preset}"
        );
        assert_eq!(
            posix_exit_findings(&[
                "--profile",
                preset,
                "--libc",
                "iso-posix",
                "--set",
                "posix_version=none"
            ]),
            1,
            "{preset}"
        );
    }
    // Declared by a compile database, for the unit it compiles.
    let unit = fixtures().join("posix_exit_noreturn.c");
    let db = dir.path().join("compile_commands.json");
    let write_db = |flags: &str| {
        let entry = serde_json::json!([{
            "directory": fixtures().to_str().unwrap(),
            "file": unit.to_str().unwrap(),
            "command": format!("cc {flags} -c posix_exit_noreturn.c"),
        }]);
        std::fs::write(&db, entry.to_string()).unwrap();
    };
    write_db("-D_POSIX_C_SOURCE=200809L");
    let db_arg = db.to_str().unwrap().to_string();
    assert_eq!(
        posix_exit_findings(&["--profile", "strict", "--compile-commands", &db_arg]),
        0
    );
    // A compile database that declares nothing about POSIX leaves strict where it was.
    write_db("-std=c11");
    assert_eq!(
        posix_exit_findings(&["--profile", "strict", "--compile-commands", &db_arg]),
        1
    );
    // The configuration wins a conflict: it declares POSIX absent.
    write_db("-D_POSIX_C_SOURCE=200809L");
    assert_eq!(
        posix_exit_findings(&[
            "--profile",
            "strict",
            "--set",
            "posix_version=none",
            "--compile-commands",
            &db_arg
        ]),
        1
    );
}

// ─── CON03-C: a file's own typedef decides (ADR-0006) ───────────────────────

fn manifest_con03() -> PathBuf {
    fixtures().join("manifest_con03.toml")
}

/// Two files give `slot_t` and `handler_t` different meanings: an int in
/// `counter.c`, a mutex and a function type in `lock.c`. The project-wide
/// tables keep one definition per name, so whichever file the prescan read
/// last decided for both. Each file's own definition is the one in scope.
#[test]
fn con03_resolves_a_typedef_by_the_files_own_definition() {
    let project = fixtures().join("crossfile_con03_typedefs");
    let findings = |file: &str| -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.json");
        let (code, _, stderr) = run_aurora_lint(&[
            project.join(file).to_str().unwrap(),
            "-m",
            manifest_con03().to_str().unwrap(),
            "-d",
            project.to_str().unwrap(),
            "-e",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "stderr: {stderr}");
        let content = std::fs::read_to_string(&out).unwrap();
        let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
        violations
            .iter()
            .map(|v| v["message"].as_str().unwrap().to_string())
            .collect()
    };

    let counter = findings("counter.c");
    assert_eq!(counter.len(), 2, "both ints are shared: {counter:?}");
    assert!(
        counter.iter().any(|m| m.contains("'counter'")),
        "{counter:?}"
    );
    assert!(counter.iter().any(|m| m.contains("'ticks'")), "{counter:?}");

    let lock = findings("lock.c");
    assert!(
        lock.is_empty(),
        "a mutex and a function are not shared variables: {lock:?}"
    );
}

/// Scan one `declared_threads/` fixture under `manifest`; return each
/// finding as `(rule, line, message)`, or the scan's stderr when it refuses.
fn declared_threads_scan(file: &str, manifest: &str) -> Result<Vec<(String, u64, String)>, String> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let path = fixtures().join("declared_threads").join(file);
    let manifest = fixtures().join(manifest);
    let (code, _, stderr) = run_aurora_lint(&[
        path.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    if code != 0 && code != 1 {
        return Err(stderr);
    }
    let findings: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    Ok(findings
        .iter()
        .map(|f| {
            (
                f["rule_id"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["message"].as_str().unwrap().to_string(),
            )
        })
        .collect())
}

fn declared_threads_findings(file: &str, manifest: &str) -> Vec<(String, u64, String)> {
    declared_threads_scan(file, manifest).unwrap_or_else(|stderr| panic!("stderr: {stderr}"))
}

#[test]
fn a_freertos_slot_stored_and_never_freed_is_reported_once_the_family_is_declared() {
    let declared =
        declared_threads_findings("freertos_slot_leak.c", "manifest_threads_freertos.toml");
    assert!(
        has(
            &declared,
            "CON30-C",
            10,
            "vTaskSetThreadLocalStoragePointer"
        ),
        "{declared:?}"
    );
    let bare = declared_threads_findings("freertos_slot_leak.c", "manifest_con30_con36.toml");
    assert!(
        bare.is_empty(),
        "an undeclared family is unknown functions: {bare:?}"
    );
}

#[test]
fn a_freertos_slot_freed_through_its_get_call_is_clean() {
    let declared =
        declared_threads_findings("freertos_slot_freed.c", "manifest_threads_freertos.toml");
    assert!(declared.is_empty(), "{declared:?}");
}

#[test]
fn a_declared_wait_is_read_by_the_spurious_wake_up_it_states() {
    let spurious = declared_threads_findings(
        "project_wait_in_if.c",
        "manifest_threads_project_spurious.toml",
    );
    assert!(
        has(&spurious, "CON36-C", 10, "os_cond_wait"),
        "{spurious:?}"
    );
    let never = declared_threads_findings(
        "project_wait_in_if.c",
        "manifest_threads_project_no_spurious.toml",
    );
    assert!(never.is_empty(), "{never:?}");
    let bare = declared_threads_findings("project_wait_in_if.c", "manifest_con30_con36.toml");
    assert!(bare.is_empty(), "{bare:?}");
}

#[test]
fn posix_waits_are_read_unless_the_target_is_declared_not_posix() {
    let default = declared_threads_findings("posix_wait_in_if.c", "manifest_con30_con36.toml");
    assert!(
        has(&default, "CON36-C", 10, "pthread_cond_wait"),
        "{default:?}"
    );
    for manifest in [
        "manifest_threads_not_posix.toml",
        "manifest_threads_posix_off.toml",
    ] {
        let off = declared_threads_findings("posix_wait_in_if.c", manifest);
        assert!(off.is_empty(), "{manifest}: {off:?}");
    }
}

#[test]
fn a_posix_name_the_project_defines_is_its_own_function() {
    // The file's own pthread_cond_wait is not the POSIX wait.
    let own = declared_threads_findings("posix_shim_wait_in_if.c", "manifest_con30_con36.toml");
    assert!(own.is_empty(), "{own:?}");
    // A declaration for the name is in force for that definition...
    let declared = declared_threads_findings(
        "posix_shim_wait_in_if.c",
        "manifest_threads_posix_shim_spurious.toml",
    );
    assert!(
        has(&declared, "CON36-C", 11, "pthread_cond_wait"),
        "{declared:?}"
    );
    // ...and for no call that reaches the library's.
    let library = declared_threads_findings(
        "posix_wait_in_if.c",
        "manifest_threads_posix_shim_no_spurious.toml",
    );
    assert!(
        has(&library, "CON36-C", 10, "pthread_cond_wait"),
        "{library:?}"
    );
}

#[test]
fn a_posix_name_another_scanned_file_defines_is_the_projects_function() {
    let project = declared_threads_findings("shim_project", "manifest_con30_con36.toml");
    assert!(project.is_empty(), "{project:?}");
    // The calling file alone reaches the library's wait.
    let alone = declared_threads_findings("shim_project/use.c", "manifest_con30_con36.toml");
    assert!(has(&alone, "CON36-C", 9, "pthread_cond_wait"), "{alone:?}");
}

#[test]
fn another_files_static_definition_of_a_posix_name_does_not_shadow_the_library() {
    // shim.c's static pthread_cond_wait is its own; use.c's call reaches the
    // library's wait.
    let project = declared_threads_findings("static_shim_project", "manifest_con30_con36.toml");
    assert!(
        has(&project, "CON36-C", 9, "pthread_cond_wait"),
        "{project:?}"
    );
    assert!(
        project.iter().all(|(_, _, m)| !m.contains("local_wait")),
        "{project:?}"
    );
    assert_eq!(project.len(), 1, "{project:?}");
}

#[test]
fn a_freertos_slot_holding_no_allocation_or_freed_by_the_kernel_heap_is_clean() {
    let declared =
        declared_threads_findings("freertos_slot_not_heap.c", "manifest_threads_freertos.toml");
    assert!(declared.is_empty(), "{declared:?}");
}

#[test]
fn a_written_config_keeps_the_declared_thread_api_families() {
    for manifest in [
        "manifest_threads_freertos.toml",
        "manifest_threads_project_spurious.toml",
        "manifest_threads_posix_off.toml",
    ] {
        let original = fixtures().join(manifest);
        let original = original.to_str().unwrap();
        let (_dir, path, text) = written_config(&["-m", original]);
        assert!(text.contains("[environment.threads]"), "{manifest}: {text}");
        let current = |m: &str| {
            let (code, stdout, stderr) = run_aurora_lint(&["--list-options", "json", "-m", m]);
            assert_eq!(code, 0, "{manifest}: {stderr}");
            serde_json::from_str::<serde_json::Value>(&stdout).unwrap()["current"].clone()
        };
        assert_eq!(current(&path), current(original), "{manifest}: {text}");
        let (code, stdout, stderr) = run_aurora_lint(&["--check-config", "-m", &path]);
        assert_eq!(code, 0, "{manifest}: {stderr}");
        assert_eq!(stdout.lines().next(), Some("configuration ok"), "{stdout}");
    }
    let (_dir, _path, text) = written_config(&[
        "-m",
        fixtures()
            .join("manifest_threads_freertos.toml")
            .to_str()
            .unwrap(),
    ]);
    assert!(text.contains("\nfamilies = [\"freertos\"]\n"), "{text}");
}

/// MEM01-C findings for `a.c` in one `mem01_macro_scope` project, which calls
/// `log_it()` while a static still holds a freed address.
fn mem01_macro_scope_findings(case: &str) -> usize {
    mem01_project_findings("mem01_macro_scope", case)
}

/// MEM01-C findings for `a.c` in the project `group/case`, its directory
/// passed with `-d` so its headers are read.
fn mem01_project_findings(group: &str, case: &str) -> usize {
    let project = fixtures().join(group).join(case);
    let project = project.to_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let manifest = fixtures().join("manifest_mem01.toml");
    let (code, _, stderr) = run_aurora_lint(&[
        &format!("{project}/a.c"),
        "-m",
        manifest.to_str().unwrap(),
        "-d",
        project,
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let findings: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    findings
        .iter()
        .filter(|f| f["rule_id"] == "MEM01-C")
        .count()
}

/// A call is a macro expansion only where the file can see the macro: one in
/// a header it includes is, one in a header no file includes, or private to
/// another `.c` file, is not, so `log_it()` still calls the project function
/// that can read the dangling static.
#[test]
fn mem01_a_macro_counts_only_where_the_file_includes_it() {
    assert_eq!(mem01_macro_scope_findings("included_header"), 0);
    assert_eq!(mem01_macro_scope_findings("unrelated_header"), 1);
    assert_eq!(mem01_macro_scope_findings("sibling_c"), 1);
}

/// A header's `#define report() ((void)0)` under `#ifndef REPORT_FN`, after
/// the header gives `REPORT_FN` a default value, is no build's: `report()`
/// calls the project function, which can read the dangling static.
#[test]
fn mem01_a_macro_under_a_default_value_guard_is_no_builds() {
    assert_eq!(
        mem01_macro_scope_findings("arm_under_a_default_value_guard"),
        1
    );
}

/// A destructor's callee is read the way it compiles, with the headers the
/// file includes: a macro, object or union one declares can read the freed
/// member (`free(c->ssl); h(c); free(c);`), so the call still hands the
/// dangling value on. A struct a header declares, and a macro in a header the
/// file does not include, leave the callee proven.
#[test]
fn mem01_a_destructor_callee_is_read_with_the_headers_it_includes() {
    for case in [
        "function_macro_in_header",
        "field_name_macro_in_header",
        "union_member_in_header",
        "union_tag_in_header",
        "global_in_header",
        "anonymous_union_in_header_struct",
        "object_macro_in_header_naming_a_header_global",
        "object_macro_in_header_naming_an_object_another_macro_declares",
        "object_a_header_macro_declares",
        "object_macro_naming_an_object_another_file_typedefs",
        "object_macro_naming_an_object_another_file_aliases_a_struct",
    ] {
        assert_eq!(
            mem01_project_findings("mem01_destructor_headers", case),
            1,
            "{case}"
        );
    }
    for case in [
        "struct_in_header",
        "anonymous_struct_in_header_struct",
        "macro_in_unincluded_header",
        "object_macro_in_header_naming_only_constants",
    ] {
        assert_eq!(
            mem01_project_findings("mem01_destructor_headers", case),
            0,
            "{case}"
        );
    }
}

/// MSC37-C findings for `a.c` in one `msc37_macro_scope` project.
fn msc37_macro_scope_findings(case: &str) -> usize {
    let project = fixtures().join("msc37_macro_scope").join(case);
    let project = project.to_str().unwrap();
    let manifest = fixtures().join("manifest_msc37.toml");
    let (code, stdout, stderr) = run_aurora_lint(&[
        &format!("{project}/a.c"),
        "-m",
        manifest.to_str().unwrap(),
        "-d",
        project,
    ]);
    assert!(code == 0 || code == 1, "{stderr}");
    stdout.matches("MSC37-C:").count()
}

/// A project macro defines the callee only where the file may include it:
/// one in an included header ends the arm (`stop()` is `return -1`), while
/// another `.c` file's private `#define stop()` leaves `stop()` the real
/// function, which returns, so the `break` after it is reachable.
#[test]
fn msc37_a_macro_counts_only_where_the_file_includes_it() {
    assert_eq!(msc37_macro_scope_findings("included_header"), 0);
    assert_eq!(msc37_macro_scope_findings("sibling_c"), 1);
}

/// A header's default value (`#ifndef FATAL_ABORTS` / `#define FATAL_ABORTS
/// 1`) leaves the name defined in every build, so `FATAL` is `die` and never
/// returns; a default with another condition leaves the `log_msg` arm, which
/// returns, to the builds without it.
#[test]
fn msc37_an_arm_under_a_default_value_guard_is_dead() {
    assert_eq!(
        msc37_macro_scope_findings("arm_under_a_default_value_guard"),
        0
    );
    assert_eq!(
        msc37_macro_scope_findings("arm_under_a_default_with_another_condition"),
        1
    );
    // A platform's own `#define` before the default leaves it defined in
    // every build all the same.
    assert_eq!(
        msc37_macro_scope_findings("default_value_after_a_platform_define"),
        0
    );
}

/// The directive in force at the call decides: a macro `#undef`ed before the
/// call is the project function again, and a header's macro used before the
/// file `#undef`s and redefines it is still a macro at the call.
#[test]
fn mem01_the_macro_definition_in_force_at_the_call_decides() {
    assert_eq!(mem01_macro_scope_findings("undefined_before_the_call"), 1);
    assert_eq!(mem01_macro_scope_findings("redefined_after_the_call"), 0);
}

/// CWE-272 reads a mask or root key spelled as a macro from the scanned
/// file's own definition first, then only from headers the file can reach,
/// and never by which of several definitions was read first: (a) the file's
/// own `APP_ACCESS (KEY_READ)` wins over an unrelated header's KEY_WRITE;
/// (b) an unrelated header that disagrees with the included one changes
/// nothing, whichever directory it sits in; (c) a header the file never
/// includes does not apply. An included write mask or root still reports.
/// (d) A redefinition counts from its line; (e) one in every arm of a
/// conditional with an `#else` replaces the header's; (f) a default-value
/// `#ifndef` block, numeric or null-pointer, is not an include guard, while
/// one enclosing the whole file is.
#[test]
fn cwe272_macro_masks_and_roots_come_from_the_file_and_its_includes() {
    const HEAD: &str = "typedef void *HKEY; typedef long LONG; typedef unsigned long DWORD;\n\
         #define HKEY_LOCAL_MACHINE ((HKEY)(unsigned long)0x80000002)\n\
         #define HKEY_CURRENT_USER ((HKEY)(unsigned long)0x80000001)\n\
         #define KEY_READ 0x20019\n\
         #define KEY_WRITE 0x20006\n\
         #define KEY_SET_VALUE 0x0002\n\
         LONG RegOpenKeyExA(HKEY, const char *, DWORD, DWORD, HKEY *);\n";
    // (relative path, contents) per file; returns the findings' lines in a.c.
    let scan = |files: &[(&str, String)]| -> Vec<u64> {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let out = dir.path().join("out.json");
        let root = dir.path().to_str().unwrap();
        let (code, _, stderr) =
            run_aurora_lint(&[root, "--rules", "CWE-272", "-e", out.to_str().unwrap()]);
        assert!(code == 0 || code == 1, "stderr: {stderr}");
        let found: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        let mut lines: Vec<u64> = found.iter().map(|v| v["line"].as_u64().unwrap()).collect();
        lines.sort_unstable();
        lines
    };
    let call = |head: &str, mask: &str, root: &str| {
        format!(
            "{HEAD}{head}void f(void) {{ HKEY k; RegOpenKeyExA({root}, \"S\", 0, {mask}, &k); }}\n"
        )
    };
    let line_of_call = HEAD.lines().count() as u64 + 2;

    // (a) The file's own definition wins.
    let own = call(
        "#define APP_ACCESS (KEY_READ)\n",
        "APP_ACCESS",
        "HKEY_LOCAL_MACHINE",
    );
    assert!(scan(&[
        ("a.c", own),
        ("zzz/u.h", "#define APP_ACCESS KEY_WRITE\n".into())
    ])
    .is_empty());
    let own_root = call("#define ROOTK (HKEY_CURRENT_USER)\n", "KEY_WRITE", "ROOTK");
    assert!(scan(&[
        ("a.c", own_root),
        ("zzz/u.h", "#define ROOTK HKEY_LOCAL_MACHINE\n".into())
    ])
    .is_empty());

    // (b) An unrelated, disagreeing header changes nothing, wherever it sits.
    for unrelated in ["aaa/u.h", "other/u.h"] {
        let a = call(
            "#include \"inc/app.h\"\n",
            "APP_ACCESS",
            "HKEY_LOCAL_MACHINE",
        );
        let found = scan(&[
            ("a.c", a),
            ("inc/app.h", "#define APP_ACCESS (KEY_READ)\n".into()),
            (
                unrelated,
                "#define APP_ACCESS (KEY_READ | KEY_SET_VALUE)\n".into(),
            ),
        ]);
        assert!(found.is_empty(), "{unrelated}: {found:?}");
    }

    // (c) A header the file never includes does not apply.
    let bare = call("", "APP_ACCESS", "HKEY_LOCAL_MACHINE");
    assert!(scan(&[
        ("a.c", bare),
        ("zzz/u.h", "#define APP_ACCESS KEY_WRITE\n".into())
    ])
    .is_empty());

    // An included write mask, or root key, reports.
    let a = call(
        "#include \"inc/app.h\"\n",
        "APP_ACCESS",
        "HKEY_LOCAL_MACHINE",
    );
    assert_eq!(
        scan(&[
            ("a.c", a),
            ("inc/app.h", "#define APP_ACCESS KEY_WRITE\n".into())
        ]),
        vec![line_of_call]
    );
    let a = call("#include \"inc/app.h\"\n", "KEY_WRITE", "APP_ROOT");
    assert_eq!(
        scan(&[
            ("a.c", a),
            (
                "inc/app.h",
                "#define APP_ROOT (HKEY_LOCAL_MACHINE)\n".into()
            )
        ]),
        vec![line_of_call]
    );

    // (d) The file's own redefinition counts only from where it is: after
    // the call the header's write mask is still in force there, before it
    // the file's read replaces it.
    let after = format!(
        "{}#undef APP_ACCESS\n#define APP_ACCESS KEY_READ\n",
        call(
            "#include \"inc/app.h\"\n",
            "APP_ACCESS",
            "HKEY_LOCAL_MACHINE"
        )
    );
    assert_eq!(
        scan(&[
            ("a.c", after),
            ("inc/app.h", "#define APP_ACCESS KEY_WRITE\n".into())
        ]),
        vec![line_of_call]
    );
    let before = call(
        "#include \"inc/app.h\"\n#undef APP_ACCESS\n#define APP_ACCESS KEY_READ\n",
        "APP_ACCESS",
        "HKEY_LOCAL_MACHINE",
    );
    assert!(scan(&[
        ("a.c", before),
        ("inc/app.h", "#define APP_ACCESS KEY_WRITE\n".into())
    ])
    .is_empty());

    // (e) A conditional whose every arm, `#else` included, redefines the
    // name leaves the header's definition in no build; without the `#else`
    // a build that takes no arm keeps it.
    let header = "#define APP_ACCESS KEY_WRITE\n#define APP_ROOT HKEY_LOCAL_MACHINE\n";
    let redefine = |name: &str, body: &str, with_else: bool| {
        let arm = format!("#undef {name}\n#define {name} {body}\n");
        let other = if with_else {
            format!("#else\n{arm}")
        } else {
            String::new()
        };
        format!("#include \"inc/app.h\"\n#ifdef X\n{arm}{other}#endif\n")
    };
    for (name, body, mask, root) in [
        ("APP_ACCESS", "KEY_READ", "APP_ACCESS", "HKEY_LOCAL_MACHINE"),
        ("APP_ROOT", "HKEY_CURRENT_USER", "KEY_WRITE", "APP_ROOT"),
    ] {
        for (with_else, reports) in [(true, false), (false, true)] {
            let a = call(&redefine(name, body, with_else), mask, root);
            let found = scan(&[("a.c", a), ("inc/app.h", header.into())]);
            assert_eq!(
                found.len(),
                usize::from(reports),
                "{name}, #else {with_else}"
            );
        }
    }

    // (f) A file-level `#ifndef` that supplies a default is not an include
    // guard: where the header defined the name, its write still stands.
    let default = call(
        "#include \"inc/app.h\"\n#ifndef APP_ACCESS\n#define APP_ACCESS KEY_READ\n#endif\n",
        "APP_ACCESS",
        "HKEY_LOCAL_MACHINE",
    );
    assert_eq!(
        scan(&[("a.c", default), ("inc/app.h", header.into())]).len(),
        1
    );
    // Nor is one whose default is a number or a null pointer.
    for default in ["1", "(void *)0"] {
        let block = call(
            &format!(
                "#include \"inc/app.h\"\n#ifndef APP_ACCESS\n#define APP_ACCESS {default}\n#endif\n"
            ),
            "APP_ACCESS",
            "HKEY_LOCAL_MACHINE",
        );
        assert_eq!(
            scan(&[("a.c", block), ("inc/app.h", header.into())]).len(),
            1,
            "{default}"
        );
    }
    // A guard enclosing the whole file, after a licence comment and with a
    // numeric define, is still a guard: the redefinition inside it replaces
    // the header's write in every build. With code after its `#endif` it is
    // a conditional like any other, and the header's write stands.
    for (tail, reports) in [("", 0), ("int after;\n", 1)] {
        let guarded = format!(
            "/* Copyright\n   Licence text\n */\n#ifndef A_C\n#define A_C 1\n{HEAD}\
             #include \"inc/app.h\"\n#undef APP_ACCESS\n#define APP_ACCESS KEY_READ\n\
             void f(void) {{ HKEY k; RegOpenKeyExA(HKEY_LOCAL_MACHINE, \"S\", 0, APP_ACCESS, &k); }}\n\
             #endif\n{tail}"
        );
        assert_eq!(
            scan(&[("a.c", guarded), ("inc/app.h", header.into())]).len(),
            reports,
            "{tail:?}"
        );
    }
}

/// How long one scan of [`cwe272_cyclic_and_fanned_out_macros_finish_quickly`]
/// may run before it is taken to never end. It is a hang guard, not a time
/// bound: each case takes under a second, and the largest about 4 s in a
/// debug build alone, 8 s inside this suite and 32 s beside five busy
/// threads per core, so only a walk that does not end reaches it. A walk that expands every combination of a cycle or fan
/// does not end: twelve levels of six alternatives are 6^12 paths.
const MACRO_WALK_HANG_LIMIT: std::time::Duration = std::time::Duration::from_secs(300);

/// CWE-272 reads a mask or root key through macros whose definitions name
/// each other in a cycle, fan out into many `#if` alternatives at every
/// level, or define one name in many conditionals: a cycle that never
/// reaches a write or a privileged key accuses nothing. Each scan must end
/// ([`MACRO_WALK_HANG_LIMIT`]), and the file of many conditionals must cost
/// about linear time: 8x the conditionals may take at most 24x the time, a
/// ratio rather than a time, so a slow or loaded machine does not fail it.
/// It takes 7x to 10x, most of it the scan's own work rather than the
/// rule's; rereading the file's macros at every call, quadratic in the
/// conditionals, takes about 38x.
#[test]
fn cwe272_cyclic_and_fanned_out_macros_finish_quickly() {
    const HEAD: &str = "typedef void *HKEY; typedef long LONG; typedef unsigned long DWORD;\n\
         #define HKEY_LOCAL_MACHINE ((HKEY)(unsigned long)0x80000002)\n\
         #define KEY_READ 0x20019\n\
         #define KEY_WRITE 0x20006\n\
         LONG RegOpenKeyExA(HKEY, const char *, DWORD, DWORD, HKEY *);\n";
    let call = |root: &str, mask: &str| {
        format!("void f(void) {{ HKEY k; RegOpenKeyExA({root}, \"S\", 0, {mask}, &k); }}\n")
    };
    let mut fan = String::new();
    for i in 0..12 {
        for j in 0..6 {
            let directive = if j == 0 {
                format!("#if C{i}")
            } else {
                format!("#elif C{i}_{j}")
            };
            fan.push_str(&format!("{directive}\n#define X{i} (X{} | Y{j})\n", i + 1));
        }
        fan.push_str("#endif\n");
    }
    // One name defined in many conditionals, used after each.
    let conditional = |n: usize| {
        let mut source = String::new();
        for i in 0..n {
            source.push_str(&format!(
                "#ifdef Z{i}\n#define M K{i}\n#endif\nvoid g{i}(void) {{ use(M); }}\n"
            ));
        }
        format!("{source}#ifdef W\n#define M KEY_WRITE\n#endif\n")
    };
    // The time to scan `macros` then `body`, and whether it reported.
    let scan = |macros: &str, body: &str| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.c"), format!("{HEAD}{macros}{body}")).unwrap();
        let out = dir.path().join("out.json");
        let mut child = Command::new(aurora_lint_bin())
            .args([
                dir.path().to_str().unwrap(),
                "--rules",
                "CWE-272",
                "-e",
                out.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > MACRO_WALK_HANG_LIMIT {
                child.kill().unwrap();
                panic!("no answer in {MACRO_WALK_HANG_LIMIT:?} for:\n{macros}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let elapsed = started.elapsed();
        assert!(matches!(status.code(), Some(0 | 1)), "{status}:\n{macros}");
        let found: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        (elapsed, !found.is_empty())
    };
    let cases = [
        (
            "#ifdef X\n#define A B\n#else\n#define A (B)\n#endif\n\
             #ifdef Y\n#define B A\n#else\n#define B (A)\n#endif\n"
                .to_string(),
            call("HKEY_LOCAL_MACHINE", "A"),
            false,
        ),
        (
            "#ifdef X\n#define A B\n#else\n#define A B | (B|A)\n#endif\n\
             #ifdef Y\n#define B A\n#else\n#define B (A|B)\n#endif\n"
                .to_string(),
            call("HKEY_LOCAL_MACHINE", "A"),
            false,
        ),
        (
            "#ifdef X\n#define R S\n#else\n#define R (S)\n#endif\n\
             #ifdef Y\n#define S R\n#else\n#define S ((HKEY)R)\n#endif\n"
                .to_string(),
            call("R", "KEY_WRITE"),
            false,
        ),
        (
            format!("{fan}#define X12 KEY_READ\n"),
            call("HKEY_LOCAL_MACHINE", "X0"),
            false,
        ),
        (
            format!("{fan}#define X12 KEY_WRITE\n"),
            call("HKEY_LOCAL_MACHINE", "X0"),
            true,
        ),
    ];
    for (macros, body, reports) in cases {
        assert_eq!(scan(&macros, &body).1, reports, "{macros}");
    }
    // The faster of two runs at each size, taken in turn, so neither one
    // fast outlier nor a burst of load during one run decides the ratio.
    let body = call("HKEY_LOCAL_MACHINE", "M");
    let (small, large) = (conditional(188), conditional(1500));
    let mut times = [std::time::Duration::MAX; 2];
    for _ in 0..2 {
        for (i, macros) in [&small, &large].into_iter().enumerate() {
            let (elapsed, reported) = scan(macros, &body);
            assert!(reported, "{macros}");
            times[i] = times[i].min(elapsed);
        }
    }
    let ratio = times[1].as_secs_f64() / times[0].as_secs_f64();
    assert!(
        ratio < 24.0,
        "8x the conditionals took {ratio:.1}x the time ({:.2?} -> {:.2?})",
        times[0],
        times[1]
    );
}

/// Scan `dir` as a whole project and return each finding as
/// `(rule, lowercased file name, line)`, with the prescan's progress line
/// naming how many function definitions it found.
fn project_findings(dir: &Path) -> (Vec<(String, String, u64)>, String) {
    let out = dir.with_extension("json");
    let (code, stdout, stderr) = run_aurora_lint(&[
        dir.to_str().unwrap(),
        "-d",
        dir.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{}: {stderr}", dir.display());
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let mut found: Vec<(String, String, u64)> = violations
        .iter()
        .map(|v| {
            let file = Path::new(v["file"].as_str().unwrap());
            let name = file.file_name().unwrap().to_string_lossy().to_lowercase();
            let rule = v["rule_id"].as_str().unwrap().to_string();
            (rule, name, v["line"].as_u64().unwrap())
        })
        .collect();
    found.sort();
    let prescan = stdout
        .lines()
        .chain(stderr.lines())
        .find(|l| l.starts_with("Pre-scan complete:"))
        .unwrap_or_default()
        .to_string();
    (found, prescan)
}

#[test]
fn a_tree_with_uppercase_extensions_is_scanned_as_c() {
    // A supplier tree built on Windows names its files A.C and B.H. Those
    // are C, so the tree must report exactly what its lowercase twin does:
    // the header rule runs on B.H, and a macro defined in A.C stays private
    // to A.C instead of reaching c.c as if A.C were a header.
    let dir = tempfile::tempdir().unwrap();
    let a = "#include \"B.H\"\n#define FINISH(v) return (v)\n\
             int f(int a) { if (a) { return X; } FINISH(0); }\n";
    let b = "#define X 1\nint f(int a);\n";
    let c = "int g(int a) { if (a) { return 1; } FINISH(0); }\n";
    let upper = dir.path().join("upper");
    let lower = dir.path().join("lower");
    std::fs::create_dir(&upper).unwrap();
    std::fs::create_dir(&lower).unwrap();
    std::fs::write(upper.join("A.C"), a).unwrap();
    std::fs::write(upper.join("B.H"), b).unwrap();
    std::fs::write(upper.join("c.c"), c).unwrap();
    std::fs::write(lower.join("a.c"), a.replace("B.H", "b.h")).unwrap();
    std::fs::write(lower.join("b.h"), b).unwrap();
    std::fs::write(lower.join("c.c"), c).unwrap();
    // A header whose content is C++ is out of scope in either case.
    let cpp = "namespace n {\nclass K {\npublic:\n  int v;\n};\n}\n";
    std::fs::write(upper.join("D.H"), cpp).unwrap();
    std::fs::write(lower.join("d.h"), cpp).unwrap();

    let (upper_found, upper_prescan) = project_findings(&upper);
    let (lower_found, lower_prescan) = project_findings(&lower);
    assert_eq!(upper_found, lower_found);
    assert_eq!(upper_prescan, lower_prescan);
    assert!(
        !upper_prescan.contains("found 0 "),
        "no functions found: {upper_prescan}"
    );
    let has = |rule: &str, file: &str| upper_found.iter().any(|(r, f, _)| r == rule && f == file);
    assert!(has("PRE06-C", "b.h"), "{upper_found:?}");
    assert!(has("MSC37-C", "c.c"), "{upper_found:?}");
    assert!(
        upper_found.iter().all(|(_, f, _)| f != "d.h"),
        "{upper_found:?}"
    );

    // A single file named on the command line is accepted the same way: its
    // functions are pre-scanned and the header beside it is resolved.
    let single = |file: &Path| {
        let (code, stdout, stderr) = run_aurora_lint(&[file.to_str().unwrap()]);
        assert_eq!(code, 0, "{}: {stderr}", file.display());
        stdout
            .lines()
            .chain(stderr.lines())
            .filter(|l| l.contains(" complete: "))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let upper_single = single(&upper.join("A.C"));
    assert_eq!(
        upper_single,
        [
            "Pre-scan complete: found 2 function definitions",
            "Include resolution complete: parsed 1 header file",
        ],
        "A.C was not read as C"
    );
    assert_eq!(upper_single, single(&lower.join("a.c")));
}

#[test]
fn an_ignore_glob_matches_a_file_extension_in_any_case() {
    // Discovery takes `A.C` for C, so `--exclude-all 'gen/*.c'` leaves it
    // out as it does `b.c`; a directory name stays case-sensitive.
    let dir = tempfile::tempdir().unwrap();
    let body = "int z(int a) { if (a) { return 1; } }\n";
    for sub in ["gen", "Vendor"] {
        std::fs::create_dir(dir.path().join(sub)).unwrap();
    }
    for file in ["gen/A.C", "gen/b.c", "gen/c.C", "Vendor/v.c"] {
        std::fs::write(dir.path().join(file), body).unwrap();
    }
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.path().to_str().unwrap(),
        "--exclude-all",
        "gen/*.c",
        "--exclude-all",
        "vendor/**",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let mut files: Vec<String> = violations
        .iter()
        .map(|v| {
            let file = Path::new(v["file"].as_str().unwrap());
            let parent = file.parent().unwrap().file_name().unwrap();
            format!(
                "{}/{}",
                parent.to_string_lossy(),
                file.file_name().unwrap().to_string_lossy()
            )
        })
        .collect();
    files.dedup();
    assert_eq!(files, ["Vendor/v.c"]);
}

#[test]
fn a_c_header_naming_a_parameter_new_or_delete_is_scanned() {
    // `new` and `delete` are ordinary C names (the Linux list helpers take
    // `struct list_head *new`), and `a & b;` is a C expression statement.
    // A header written that way is C, so its functions are pre-scanned and
    // the header rule runs on it; a header whose content is C++ is not.
    let dir = tempfile::tempdir().unwrap();
    let list = "#define LIST_X 1\n\
                struct node { struct node *next; };\n\
                static inline void list_add(struct node *new, struct node *head)\n\
                {\n  new->next = head;\n}\n\
                static inline void list_put(int *delete) { *delete = 0; }\n\
                static inline void mask(int a, int b) { a & b; }\n";
    std::fs::write(dir.path().join("list.h"), list).unwrap();
    let cpp = "namespace n {\nclass K {\npublic:\n  int v;\n};\n}\n";
    std::fs::write(dir.path().join("k.h"), cpp).unwrap();
    std::fs::write(
        dir.path().join("main.c"),
        "#include \"list.h\"\nint main(void) { return LIST_X; }\n",
    )
    .unwrap();

    let (found, prescan) = project_findings(dir.path());
    assert_eq!(
        prescan, "Pre-scan complete: found 4 function definitions",
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|(r, f, _)| r == "PRE06-C" && f == "list.h"),
        "{found:?}"
    );
    assert!(found.iter().all(|(_, f, _)| f != "k.h"), "{found:?}");
}

/// MSC17-C findings for `sw.c`, scanned by its relative path from its own
/// directory, under a compile database whose one unit is compiled with
/// `std`.
fn msc17_findings_under_compile_db_edition(std: &str) -> usize {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().canonicalize().unwrap();
    std::fs::write(
        project.join("sw.c"),
        "int classify(int op)\n{\n    int r = 0;\n    switch (op) {\n    case 1:\n        \
         r = 10;\n        unreachable();\n    case 2:\n        r = 20;\n        break;\n    \
         }\n    return r;\n}\n",
    )
    .unwrap();
    let db = serde_json::json!([{
        "directory": project,
        "file": project.join("sw.c"),
        "arguments": ["cc", format!("-std={std}"), "-c", "sw.c"],
    }]);
    std::fs::write(project.join("compile_commands.json"), db.to_string()).unwrap();
    let out = project.join("out.json");
    let output = Command::new(aurora_lint_bin())
        .args([
            "sw.c",
            "--compile-commands",
            "compile_commands.json",
            "--rules",
            "MSC17-C",
            "-e",
            out.to_str().unwrap(),
        ])
        .current_dir(&project)
        .output()
        .expect("failed to execute aurora-lint");
    assert!(
        out.is_file(),
        "no report: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    findings
        .iter()
        .filter(|f| f["rule_id"] == "MSC17-C")
        .count()
}

#[test]
fn msc17_reads_the_compile_database_edition_for_a_relative_scan_path() {
    // Declared C23 for the unit: `unreachable()` ends the section.
    assert_eq!(msc17_findings_under_compile_db_edition("c23"), 0);
    // Declared C17: no `unreachable()` in the standard, so it falls through.
    assert_eq!(msc17_findings_under_compile_db_edition("c17"), 1);
}

fn manifest_exp19() -> PathBuf {
    fixtures().join("manifest_exp19.toml")
}

/// EXP19-C findings in one of its fail fixtures, as (line, column, keyword)
/// sorted, the keyword read from the head of the message.
fn exp19_findings(fixture: &str) -> Vec<(u64, u64, String)> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/rules/cert_c/EXP/EXP19-C/tests/fail")
        .join(fixture);

    let (code, _, _) = run_aurora_lint(&[
        fixture.to_str().unwrap(),
        "-m",
        manifest_exp19().to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);

    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let mut found: Vec<(u64, u64, String)> = violations
        .iter()
        .filter(|v| v["rule_id"] == "EXP19-C")
        .map(|v| {
            let keyword = v["message"].as_str().unwrap().split(' ').next().unwrap();
            (
                v["line"].as_u64().unwrap(),
                v["column"].as_u64().unwrap(),
                keyword.to_string(),
            )
        })
        .collect();
    found.sort();
    found
}

fn expected_exp19(rows: &[(u64, u64, &str)]) -> Vec<(u64, u64, String)> {
    rows.iter()
        .map(|&(l, c, k)| (l, c, k.to_string()))
        .collect()
}

/// EXP19-C reports each unbraced arm of an if/else where its body starts:
/// the else of an if whose own body is unbraced too, an if and an else on
/// one line as two findings, and a null `else ;` at its `;`. The generated
/// fixture test only sees whether the rule fires, so the locations are
/// asserted here.
#[test]
fn exp19_reports_each_unbraced_arm_at_its_body() {
    assert_eq!(
        exp19_findings("unbraced_else_after_an_unbraced_if.c"),
        expected_exp19(&[
            (16, 9, "if"),
            (18, 9, "else"),
            (24, 9, "else"),
            (27, 9, "if"),
            (29, 9, "if"),
            (31, 9, "else"),
            (33, 21, "if"),
            (33, 36, "else"),
            (37, 12, "else"),
        ])
    );
}

/// An unbraced for or while body is reported at the body too, and a body
/// that comes through #if arms at the first statement of the first arm.
#[test]
fn exp19_reports_loop_bodies_and_preprocessor_arms_at_the_body() {
    assert_eq!(
        exp19_findings("unbraced_body_through_preprocessor_arms_and_loops.c"),
        expected_exp19(&[
            (17, 9, "for"),
            (20, 9, "while"),
            (22, 14, "for"),
            (29, 9, "if"),
            (36, 9, "while"),
        ])
    );
}

/// DCL37-C findings for one file of the `crossfile_dcl37` project `case`,
/// scanned with the project as its directory.
fn dcl37_crossfile_violations(case: &str, file: &str) -> Vec<serde_json::Value> {
    let project = fixtures().join("crossfile_dcl37").join(case);
    let src = project.join(file);
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        src.to_str().unwrap(),
        "-d",
        project.to_str().unwrap(),
        "--rules",
        "DCL37-C",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap()
}

/// A library name is reserved where a header the file includes brings in
/// the standard header that defines it, however the include spells the
/// path to that header: `"../inc/compat.h"` and `"./inc/compat.h"` both
/// reach `<stdbool.h>`, so `false` and `true` are reported, and a header
/// that does not include it leaves them alone.
#[test]
fn dcl37_library_name_reserved_through_a_relative_include() {
    for file in ["sub/parent.c", "here.c"] {
        let violations = dcl37_crossfile_violations("library_name_through_relative_include", file);
        let names: Vec<&str> = violations
            .iter()
            .map(|v| v["message"].as_str().unwrap())
            .collect();
        assert_eq!(violations.len(), 2, "{file}: {names:?}");
        assert!(
            names[0].contains("'false'") && names[1].contains("'true'"),
            "{file}: {names:?}"
        );
    }
    let unrelated =
        dcl37_crossfile_violations("library_name_through_relative_include", "unrelated.c");
    assert!(unrelated.is_empty(), "{unrelated:?}");
}

// ─── FLP00-C's exact-zero macros from headers ────────────────────────────────

#[test]
fn flp00_takes_a_header_macro_for_zero_only_where_every_build_includes_it_first() {
    let dir = tempfile::tempdir().unwrap();
    let files: &[(&str, &str)] = &[
        ("zero.h", "#define ZERO 0.0\n#define AZ 0.0\n"),
        ("cond.h", "#ifdef Q\n#define CONDDEF 0.0\n#endif\n"),
        ("indirect.h", "#if 0\n#include \"zero.h\"\n#endif\n"),
        (
            "guarded.h",
            "#ifndef GUARDED_H\n#define GUARDED_H\n#include \"zero.h\"\n#endif\n",
        ),
        (
            "uses.c",
            "#include \"guarded.h\"\n\
             #include \"cond.h\"\n\
             int a(double x) { return x == ZERO; }\n\
             int b(double x) { return x == CONDDEF; }\n\
             int c(double x, double AZ) { return x == AZ; }\n",
        ),
        (
            "dead.c",
            "#if 0\n#include \"zero.h\"\n#endif\n\
             static double ZERO = 1e-9;\n\
             int d(double x) { return x == ZERO; }\n",
        ),
        (
            "late.c",
            "int e(double x, double ZERO) { return x == ZERO; }\n\
             #include \"zero.h\"\n\
             int f(double x) { return x == ZERO; }\n",
        ),
        (
            "transitive.c",
            "#include \"indirect.h\"\n\
             #ifdef Q\n#include \"zero.h\"\n#endif\n\
             int g(double x) { return x == AZ; }\n",
        ),
        ("tol.h", "#ifndef TOL\n#define TOL 0.0\n#endif\n"),
        (
            "default.c",
            "#include \"tol.h\"\nint h(double x) { return x == TOL; }\n",
        ),
        ("sz.h", "#ifdef FOO\n#define SZ 0.0\n#endif\n"),
        ("sub/sz.h", "#define SZ 0.0\n"),
        (
            "suffix.c",
            "#include \"sz.h\"\n#if 0\n#include \"sub/sz.h\"\n#endif\n\
             int i(double x) { return x == SZ; }\n",
        ),
        ("rz.h", "#undef ZERO\n#define ZERO 1.0\n"),
        (
            "computed.c",
            "#include \"zero.h\"\n#define RHDR \"rz.h\"\n#include RHDR\n\
             int j(double x) { return x == ZERO; }\n",
        ),
        ("sub/config.h", "#define CZ 0.0\n"),
        (
            "unresolved.c",
            "#include \"config.h\"\n#if 0\n#include \"sub/config.h\"\n#endif\n\
             int k(double x) { return x == CZ; }\n",
        ),
        ("inc/ez.h", "#define EZ 0.0\n"),
        (
            "angle.c",
            "#include <ez.h>\n#ifdef FOO\n#include \"inc/ez.h\"\n#endif\n\
             int l(double x) { return x == EZ; }\n",
        ),
        ("fz.h", "#define FZ 0.0\n"),
        (
            "beside.c",
            "#include <fz.h>\n#if 0\n#include \"fz.h\"\n#endif\n\
             int m(double x) { return x == FZ; }\n",
        ),
        ("qinc/qz.h", "#define QZ 0.0\n"),
        (
            "rel/rival.c",
            "#include <qz.h>\nint n(double x) { return x == QZ; }\n\
             #include \"../qz.h\"\nint o(double x) { return x == QZ; }\n",
        ),
    ];
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::create_dir(dir.path().join("inc")).unwrap();
    std::fs::create_dir_all(dir.path().join("qinc/sub")).unwrap();
    std::fs::create_dir(dir.path().join("rel")).unwrap();
    for (name, text) in files {
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    let out = dir.path().join("out.json");
    let search = dir.path().join("qinc/sub");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.path().to_str().unwrap(),
        "--rules",
        "FLP00-C",
        "-I",
        search.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let mut found: Vec<(String, u64)> = violations
        .iter()
        .map(|v| {
            let file = v["file"].as_str().unwrap();
            let name = std::path::Path::new(file).file_name().unwrap();
            (
                name.to_string_lossy().into_owned(),
                v["line"].as_u64().unwrap(),
            )
        })
        .collect();
    found.sort();
    // A header's zero counts through an include guard, and only after the
    // #include. A name bound to a variable or parameter is no macro, a
    // header included in a dead arm or only in some builds proves nothing,
    // and neither does a definition only some builds of the header make:
    // under #ifdef, or a header that is nothing but an #ifndef default. A
    // dead-arm #include whose path ends like a live one's is still dead, a
    // header is the include line's that names it, not a live line's that
    // resolved to nothing, and past a computed #include any name may have
    // been redefined. An unresolved `<qz.h>` above `"../qz.h"`, which the
    // search path resolves, could be the line the header came from, so
    // neither line surely names it.
    let expected: Vec<(String, u64)> = [
        ("angle.c", 5),
        ("beside.c", 5),
        ("computed.c", 4),
        ("dead.c", 5),
        ("default.c", 2),
        ("late.c", 1),
        ("rival.c", 2),
        ("rival.c", 4),
        ("suffix.c", 5),
        ("transitive.c", 5),
        ("unresolved.c", 5),
        ("uses.c", 4),
        ("uses.c", 5),
    ]
    .iter()
    .map(|(f, l)| (f.to_string(), *l))
    .collect();
    assert_eq!(found, expected);
}

// -- how much a scan covered: an empty selection is not a clean result --

/// Scan `path` under the MSC04-C manifest, exporting SARIF; return the exit
/// code, stdout, stderr and the report's one run.
fn coverage_scan(path: &Path, extra: &[&str]) -> (i32, String, String, serde_json::Value) {
    coverage_scan_in(None, path, extra)
}

/// [`coverage_scan`] run from `cwd`, so that `path` and `extra` may be
/// relative to it.
fn coverage_scan_in(
    cwd: Option<&Path>,
    path: &Path,
    extra: &[&str],
) -> (i32, String, String, serde_json::Value) {
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("out.sarif");
    let mut command = Command::new(aurora_lint_bin());
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let output = scrub_git_env(&mut command)
        .arg(path)
        .args(["-m", manifest_msc04().to_str().unwrap()])
        .args(["-e", out.to_str().unwrap()])
        .args(extra)
        .output()
        .expect("failed to execute aurora-lint");
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
        sarif["runs"][0].clone(),
    )
}

/// Long enough for the input guard to tell what it is, and refuse it.
fn elf_blob() -> Vec<u8> {
    [b"\x7fELF\x02\x01\x01\0".as_slice(), &[0u8; 4096]].concat()
}

/// Text enough to pass the input guard, with a NUL the parser then refuses it
/// for: the guard reads only the first 8 KiB, by ratio, and one NUL is under it.
const NUL_STREWN: &str = "int a;\0int b;\n";

/// The level of the run's empty-selection notification, if it has one.
fn empty_selection_level(run: &serde_json::Value) -> Option<String> {
    run["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["descriptor"]["id"] == "aurora-lint/empty-selection")
        .map(|n| n["level"].as_str().unwrap().to_string())
}

fn assert_refused_as_empty(code: i32, stdout: &str, stderr: &str, run: &serde_json::Value) {
    assert_eq!(code, 3, "stderr: {stderr}");
    assert!(stderr.contains("Error: nothing to scan"), "{stderr}");
    assert!(stdout.contains("Files scanned: 0"), "{stdout}");
    assert_eq!(run["properties"]["aurora-lint/filesScanned"], 0);
    assert_eq!(run["invocations"][0]["executionSuccessful"], false);
    assert_eq!(empty_selection_level(run).as_deref(), Some("error"));
}

#[test]
fn a_directory_with_no_files_is_an_incomplete_scan() {
    let dir = tempfile::tempdir().unwrap();
    let (code, stdout, stderr, run) = coverage_scan(dir.path(), &[]);
    assert_refused_as_empty(code, &stdout, &stderr, &run);
}

#[test]
fn a_directory_with_no_c_files_is_an_incomplete_scan() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("readme.md"), "hi\n").unwrap();
    let (code, stdout, stderr, run) = coverage_scan(dir.path(), &[]);
    assert_refused_as_empty(code, &stdout, &stderr, &run);
}

#[test]
fn excluding_every_file_is_an_incomplete_scan() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.c"), "int a;\n").unwrap();
    for flag in ["--exclude-all", "--report-exclude"] {
        let (code, stdout, stderr, run) = coverage_scan(dir.path(), &[flag, "**"]);
        assert_refused_as_empty(code, &stdout, &stderr, &run);
    }
}

#[test]
fn an_empty_selection_exits_three_under_a_fail_on_threshold_too() {
    let dir = tempfile::tempdir().unwrap();
    let (code, _, _, _) = coverage_scan(dir.path(), &["--fail-on-violation"]);
    assert_eq!(code, 3);
}

#[test]
fn allow_empty_accepts_an_empty_selection_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let (code, stdout, stderr, run) = coverage_scan(dir.path(), &["--allow-empty"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stderr.contains("Note: nothing to scan"), "{stderr}");
    assert!(stdout.contains("Files scanned: 0"), "{stdout}");
    assert_eq!(run["properties"]["aurora-lint/filesScanned"], 0);
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    assert_eq!(empty_selection_level(&run).as_deref(), Some("note"));
}

#[test]
fn allow_empty_changes_nothing_about_a_scan_with_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.c"), "void f(void) {\n    f();\n}\n").unwrap();
    let (code, stdout, stderr, run) =
        coverage_scan(dir.path(), &["--allow-empty", "--fail-on-violation"]);
    assert_eq!(code, 1, "stderr: {stderr}");
    assert!(!stderr.contains("nothing to scan"), "{stderr}");
    assert!(stdout.contains("Files scanned: 1"), "{stdout}");
    assert_eq!(empty_selection_level(&run), None);
}

#[test]
fn a_clean_scan_counts_its_files_including_empty_ones_and_headers() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.c"), "int a;\n").unwrap();
    std::fs::write(dir.path().join("b.h"), "extern int a;\n").unwrap();
    std::fs::write(dir.path().join("empty.c"), "").unwrap();
    std::fs::write(dir.path().join("readme.md"), "hi\n").unwrap();
    let (code, stdout, stderr, run) = coverage_scan(dir.path(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("Files scanned: 3\n"), "{stdout}");
    assert_eq!(run["properties"]["aurora-lint/filesScanned"], 3);
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    assert_eq!(empty_selection_level(&run), None);
}

#[test]
fn a_refused_file_is_selected_but_not_scanned() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.c"), "int a;\n").unwrap();
    std::fs::write(dir.path().join("blob.c"), elf_blob()).unwrap();
    let (code, stdout, stderr, run) = coverage_scan(dir.path(), &[]);
    assert_eq!(code, 3, "stderr: {stderr}");
    assert!(
        stdout.contains("Files scanned: 1 (1 more selected but failed or skipped)"),
        "{stdout}"
    );
    assert!(!stderr.contains("nothing to scan"), "{stderr}");
    assert_eq!(run["properties"]["aurora-lint/filesScanned"], 1);
    assert_eq!(empty_selection_level(&run), None);
}

#[test]
fn every_selected_file_refused_is_not_an_empty_selection() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("blob.c"), elf_blob()).unwrap();
    // --allow-empty is about a selection with nothing in it, not a scan that
    // failed on all it selected.
    let (code, stdout, stderr, run) = coverage_scan(dir.path(), &["--allow-empty"]);
    assert_eq!(code, 3, "stderr: {stderr}");
    assert!(
        stdout.contains("Files scanned: 0 (1 more selected but failed or skipped)"),
        "{stdout}"
    );
    assert_eq!(empty_selection_level(&run), None);
}

#[test]
fn a_file_skipped_as_not_c_is_not_counted_and_does_not_fail_the_scan() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.c"), "int a;\n").unwrap();
    std::fs::write(dir.path().join("wrapper.h"), CPP_HEADER).unwrap();
    let (code, stdout, stderr, run) = coverage_scan(dir.path(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("Files scanned: 1 (1 more selected but failed or skipped)"),
        "{stdout}"
    );
    assert_eq!(run["properties"]["aurora-lint/filesScanned"], 1);
    assert_eq!(empty_selection_level(&run), None);
}

/// A file with a NUL byte in no text layout is not source, however little of
/// it the input guard's first-8-KiB ratio sees: it is refused like any input
/// that is not source (ADR-0017 decision 9), and the scan is incomplete, with
/// or without `--allow-empty`. The other file in the tree is still analysed.
#[test]
fn a_file_with_a_few_nul_bytes_is_refused_and_the_scan_is_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.c"), "int a;\n").unwrap();
    std::fs::write(dir.path().join("nul.c"), NUL_STREWN).unwrap();
    for extra in [&[][..], &["--allow-empty"][..]] {
        let (code, stdout, stderr, run) = coverage_scan(dir.path(), extra);
        assert_eq!(code, 3, "{extra:?}: stderr: {stderr}");
        assert!(
            stderr.contains("input skipped (not source text): ")
                && stderr.contains("nul.c: holds 1 NUL byte(s), in no UTF-16 layout"),
            "{extra:?}: {stderr}"
        );
        assert!(!stderr.contains("Warning:"), "{extra:?}: {stderr}");
        assert!(
            stdout.contains("Files scanned: 1 (1 more selected but failed or skipped)"),
            "{extra:?}: {stdout}"
        );
        assert_eq!(run["invocations"][0]["executionSuccessful"], false);
    }
}

/// The other side of that line: a UTF-16 file with its byte-order mark is
/// NUL in every other byte and is text, read and analysed like any other.
#[test]
fn a_utf16_file_with_its_byte_order_mark_is_read_though_half_its_bytes_are_nul() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.c"), "int a;\n").unwrap();
    std::fs::write(
        dir.path().join("wide.c"),
        encode(Encoding::Utf16LeBom, "int wide;\n"),
    )
    .unwrap();
    let (code, stdout, stderr, run) = coverage_scan(dir.path(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stderr.contains("input skipped"), "{stderr}");
    assert!(stdout.contains("Files scanned: 2"), "{stdout}");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
}

/// An included header read only for its declarations and macros is refused for a NUL
/// byte the same way, since leaving it out changes what the scanned file's
/// findings rest on; the scanned file itself is still analysed.
#[test]
fn a_header_with_a_few_nul_bytes_read_for_its_declarations_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let inc = dir.path().join("inc");
    std::fs::create_dir(&src).unwrap();
    std::fs::create_dir(&inc).unwrap();
    std::fs::write(src.join("a.c"), "#include \"nul.h\"\nint a;\n").unwrap();
    std::fs::write(inc.join("nul.h"), NUL_STREWN).unwrap();
    let (code, stdout, stderr, run) = coverage_scan(&src, &["-I", inc.to_str().unwrap()]);
    assert_eq!(code, 3, "stderr: {stderr}");
    assert!(
        stderr.contains("input skipped (not source text): ")
            && stderr.contains("nul.h: holds 1 NUL byte(s), in no UTF-16 layout"),
        "{stderr}"
    );
    assert!(stdout.contains("Files scanned: 1"), "{stdout}");
    assert_eq!(run["invocations"][0]["executionSuccessful"], false);
}

/// How many input refusals stderr reports.
fn refusal_lines(stderr: &str) -> usize {
    stderr.matches("Error: input skipped").count()
}

/// The non-failing notes for excluded included files a scan's stderr holds.
fn excluded_notes(stderr: &str) -> Vec<&str> {
    stderr
        .lines()
        .filter(|l| l.starts_with("Note: excluded input not read as source"))
        .collect()
}

/// The SARIF notes for excluded included files in `run`'s invocation.
fn sarif_excluded_notes(run: &serde_json::Value) -> Vec<serde_json::Value> {
    run["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["descriptor"]["id"] == "aurora-lint/excluded-input-not-read")
        .cloned()
        .collect()
}

/// An excluded file an `#include` reaches that is not source makes no
/// failure, but one note, on stderr and in SARIF, names it and accounts for
/// every file analysed without its declarations, under each preset. Its
/// SARIF cause is the token a refusal that fails the scan carries.
#[test]
fn an_excluded_refused_include_gets_one_note_counting_its_includers() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("gen")).unwrap();
    std::fs::write(dir.path().join("a.c"), "#include \"gen/nul.h\"\nint a;\n").unwrap();
    std::fs::write(dir.path().join("b.c"), "#include \"./gen/nul.h\"\nint b;\n").unwrap();
    std::fs::write(dir.path().join("gen/nul.h"), NUL_STREWN).unwrap();
    for preset in ["default", "strict"] {
        let (code, _, stderr, run) = coverage_scan_in(
            Some(dir.path()),
            Path::new("."),
            &["-d", ".", "--profile", preset, "--exclude-all", "gen/*"],
        );
        assert_eq!(code, 0, "{preset}: stderr: {stderr}");
        assert_eq!(refusal_lines(&stderr), 0, "{preset}: {stderr}");
        let notes = excluded_notes(&stderr);
        assert_eq!(notes.len(), 1, "{preset}: {stderr}");
        assert!(
            notes[0].contains("(not source text): gen/nul.h: holds")
                && notes[0].ends_with(
                    "; a.c and 1 other file(s) include it and were analysed without its \
                     declarations"
                ),
            "{preset}: {}",
            notes[0]
        );
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
        let sarif = sarif_excluded_notes(&run);
        assert_eq!(sarif.len(), 1, "{preset}: {run}");
        assert_eq!(sarif[0]["level"], "note");
        assert_eq!(
            sarif[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "gen/nul.h"
        );
        assert_eq!(
            format!("Note: {}", sarif[0]["message"]["text"].as_str().unwrap()),
            notes[0]
        );
        assert_eq!(sarif[0]["properties"]["cause"], "not-source-text");
        assert_eq!(
            sarif[0]["properties"]["includers"],
            serde_json::json!(["a.c", "b.c"])
        );
    }

    // One includer is named alone.
    std::fs::remove_file(dir.path().join("b.c")).unwrap();
    let (_, _, stderr, _) = coverage_scan_in(
        Some(dir.path()),
        Path::new("."),
        &["-d", ".", "--exclude-all", "gen/*"],
    );
    let notes = excluded_notes(&stderr);
    assert_eq!(notes.len(), 1, "{stderr}");
    assert!(
        notes[0].ends_with("; a.c includes it and was analysed without its declarations"),
        "{}",
        notes[0]
    );
}

/// A file only a dead arm reaches gets no note: no compiled file includes
/// it, so no analysis lacks its declarations. A live include of it as well
/// gets the one note.
#[test]
fn a_file_only_a_dead_arm_reaches_gets_no_excluded_note() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("gen")).unwrap();
    std::fs::write(
        dir.path().join("a.c"),
        "#if 0\n#include \"gen/nul.inc\"\n#endif\nint a;\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("gen/nul.inc"), NUL_STREWN).unwrap();
    let root = dir.path().to_str().unwrap();
    for preset in ["default", "strict"] {
        let (code, _, stderr, run) = coverage_scan(
            dir.path(),
            &["-d", root, "--profile", preset, "--exclude-all", "gen/*"],
        );
        assert_eq!(code, 0, "{preset}: stderr: {stderr}");
        assert!(excluded_notes(&stderr).is_empty(), "{preset}: {stderr}");
        assert!(sarif_excluded_notes(&run).is_empty(), "{preset}");
    }
    std::fs::write(dir.path().join("b.c"), "#include \"gen/nul.inc\"\nint b;\n").unwrap();
    let (code, _, stderr, run) = coverage_scan(dir.path(), &["-d", root, "--exclude-all", "gen/*"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(excluded_notes(&stderr).len(), 1, "{stderr}");
    assert_eq!(sarif_excluded_notes(&run).len(), 1);
}

/// The user's exclusions reach a file an `#include` names: `--exclude-all`
/// over the included file leaves its refusal unreported, as the refusal's
/// own note advises, and the scan is complete.
#[test]
fn an_excluded_file_an_include_reaches_is_not_reported_when_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("gen")).unwrap();
    std::fs::write(dir.path().join("a.c"), "#include \"gen/nul.h\"\nint a;\n").unwrap();
    std::fs::write(dir.path().join("gen/nul.h"), NUL_STREWN).unwrap();
    let root = dir.path().to_str().unwrap();

    let (code, _, stderr, _) = coverage_scan(dir.path(), &["-d", root]);
    assert_eq!(code, 3, "stderr: {stderr}");
    assert_eq!(refusal_lines(&stderr), 1, "{stderr}");

    for glob in ["gen/*", "gen/**"] {
        let (code, stdout, stderr, run) =
            coverage_scan(dir.path(), &["-d", root, "--exclude-all", glob]);
        assert_eq!(code, 0, "{glob}: stderr: {stderr}");
        assert_eq!(refusal_lines(&stderr), 0, "{glob}: {stderr}");
        assert!(stdout.contains("Files scanned: 1\n"), "{glob}: {stdout}");
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    }
}

/// An include spelled with `..` that leaves the excluded tree names a file
/// the user did not exclude: its refusal is reported.
#[test]
fn a_file_an_include_climbs_out_of_an_excluded_tree_to_is_reported_when_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("gen")).unwrap();
    std::fs::create_dir(dir.path().join("other")).unwrap();
    std::fs::write(dir.path().join("a.c"), "#include \"gen/a.h\"\nint a;\n").unwrap();
    std::fs::write(
        dir.path().join("gen/a.h"),
        "#include \"../other/b.inc\"\n#include \"../c.inc\"\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("other/b.inc"), NUL_STREWN).unwrap();
    std::fs::write(dir.path().join("c.inc"), NUL_STREWN).unwrap();
    let root = dir.path().to_str().unwrap();
    for glob in ["gen/*", "gen/**"] {
        let (code, _, stderr, run) =
            coverage_scan(dir.path(), &["-d", root, "--exclude-all", glob]);
        assert_eq!(code, 3, "{glob}: stderr: {stderr}");
        assert_eq!(refusal_lines(&stderr), 2, "{glob}: {stderr}");
        assert!(stderr.contains("b.inc: holds"), "{glob}: {stderr}");
        assert!(stderr.contains("c.inc: holds"), "{glob}: {stderr}");
        assert_eq!(run["invocations"][0]["executionSuccessful"], false);
    }
}

/// An include spelled with `..` that climbs into the excluded tree names an
/// excluded file: its refusal is not reported.
#[test]
fn a_file_an_include_climbs_into_an_excluded_tree_to_is_not_reported_when_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("gen")).unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/a.c"),
        "#include \"../gen/nul.h\"\nint a;\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("gen/nul.h"), NUL_STREWN).unwrap();
    let root = dir.path().to_str().unwrap();
    for glob in ["gen/*", "gen/**"] {
        let (code, stdout, stderr, run) =
            coverage_scan(dir.path(), &["-d", root, "--exclude-all", glob]);
        assert_eq!(code, 0, "{glob}: stderr: {stderr}");
        assert_eq!(refusal_lines(&stderr), 0, "{glob}: {stderr}");
        assert!(stdout.contains("Files scanned: 1\n"), "{glob}: {stdout}");
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    }
}

/// A header outside the tree, found on a `-I` path, is excluded by an
/// absolute glob, from the prescan alone or from everything.
#[test]
fn an_excluded_header_on_an_include_path_is_not_reported_when_refused() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let inc = dir.path().join("inc");
    std::fs::create_dir(&src).unwrap();
    std::fs::create_dir(&inc).unwrap();
    std::fs::write(src.join("a.c"), "#include \"nul.h\"\nint a;\n").unwrap();
    std::fs::write(inc.join("nul.h"), NUL_STREWN).unwrap();
    let inc_dir = inc.to_str().unwrap();
    let glob = format!("{inc_dir}/**");
    for flag in ["--prescan-exclude", "--exclude-all"] {
        let (code, stdout, stderr, run) =
            coverage_scan(&src, &["-I", inc_dir, flag, glob.as_str()]);
        assert_eq!(code, 0, "{flag}: stderr: {stderr}");
        assert_eq!(refusal_lines(&stderr), 0, "{flag}: {stderr}");
        assert!(stdout.contains("Files scanned: 1\n"), "{flag}: {stdout}");
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    }
}

/// An `#include` in an arm its own file proves is never compiled is part of
/// no build, so a file only it reaches is not reported when refused.
#[test]
fn a_file_only_a_dead_arm_includes_is_not_reported_when_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.c"),
        "#if 0\n#include \"table.inc\"\n#endif\nint a;\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("table.inc"), NUL_STREWN).unwrap();
    let (code, stdout, stderr, run) = coverage_scan(dir.path(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(refusal_lines(&stderr), 0, "{stderr}");
    assert!(stdout.contains("Files scanned: 1\n"), "{stdout}");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
}

/// A header only a dead arm includes is part of no build, and neither is
/// what it includes, however deep.
#[test]
fn a_file_only_a_dead_arm_reaches_through_headers_is_not_reported_when_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.c"),
        "#if 0\n#include \"a.inc\"\n#endif\nint a;\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("a.inc"), "#include \"b.inc\"\n").unwrap();
    std::fs::write(dir.path().join("b.inc"), "#include \"c.inc\"\n").unwrap();
    std::fs::write(dir.path().join("c.inc"), NUL_STREWN).unwrap();
    let (code, stdout, stderr, run) = coverage_scan(dir.path(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(refusal_lines(&stderr), 0, "{stderr}");
    assert!(stdout.contains("Files scanned: 1\n"), "{stdout}");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
}

/// A live include of a header a dead arm reached first reports what that
/// header includes, at any depth, once; so does a live include of a file
/// deeper down.
#[test]
fn a_file_under_a_header_a_dead_arm_and_a_live_include_reach_is_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let dead = "#if 0\n#include \"a.inc\"\n#endif\nint a;\n";
    std::fs::write(dir.path().join("a.inc"), "#include \"b.inc\"\n").unwrap();
    std::fs::write(dir.path().join("b.inc"), "#include \"c.inc\"\n").unwrap();
    std::fs::write(dir.path().join("c.inc"), NUL_STREWN).unwrap();
    for live in ["a.inc", "b.inc", "c.inc"] {
        let live = format!("#include \"{live}\"\nint b;\n");
        for (first, second) in [(dead, live.as_str()), (live.as_str(), dead)] {
            std::fs::write(dir.path().join("a.c"), first).unwrap();
            std::fs::write(dir.path().join("b.c"), second).unwrap();
            let (code, _, stderr, run) = coverage_scan(dir.path(), &[]);
            assert_eq!(code, 3, "{live}: stderr: {stderr}");
            assert_eq!(refusal_lines(&stderr), 1, "{live}: {stderr}");
            assert!(stderr.contains("c.inc: holds"), "{live}: {stderr}");
            assert_eq!(run["invocations"][0]["executionSuccessful"], false);
        }
    }
}

/// A live include of the same file, from any file, makes the refusal count
/// again, whichever include is reached first, and it is reported once.
#[test]
fn a_file_a_dead_arm_and_a_live_include_both_reach_is_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let dead = "#if 0\n#include \"table.inc\"\n#endif\nint a;\n";
    let live = "#include \"table.inc\"\nint b;\n";
    for (first, second) in [(dead, live), (live, dead)] {
        std::fs::write(dir.path().join("a.c"), first).unwrap();
        std::fs::write(dir.path().join("b.c"), second).unwrap();
        std::fs::write(dir.path().join("table.inc"), NUL_STREWN).unwrap();
        let (code, _, stderr, run) = coverage_scan(dir.path(), &[]);
        assert_eq!(code, 3, "stderr: {stderr}");
        assert_eq!(refusal_lines(&stderr), 1, "{stderr}");
        assert!(
            stderr.contains("table.inc: holds 1 NUL byte(s)"),
            "{stderr}"
        );
        assert_eq!(run["invocations"][0]["executionSuccessful"], false);
    }
}

/// The prescan and the scan each check a refused file, under their own
/// spelling of its path; it is reported once, in text and in SARIF.
#[test]
fn a_file_the_prescan_and_the_scan_both_refuse_is_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.c"), "int a;\n").unwrap();
    std::fs::write(dir.path().join("blob.c"), elf_blob()).unwrap();
    std::fs::write(dir.path().join("nul.c"), NUL_STREWN).unwrap();
    let (code, stdout, stderr, run) =
        coverage_scan_in(Some(dir.path()), Path::new("."), &["-d", "."]);
    assert_eq!(code, 3, "stderr: {stderr}");
    assert_eq!(refusal_lines(&stderr), 2, "{stderr}");
    assert!(
        stdout.contains("Files scanned: 1 (2 more selected but failed or skipped)"),
        "{stdout}"
    );
    let notes = run["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert_eq!(
        notes
            .iter()
            .filter(|n| n["descriptor"]["id"] == "aurora-lint/incomplete/input")
            .count(),
        2,
        "{notes:?}"
    );
}

/// A symlink to a refused file is a second selected path to the same bytes:
/// both paths are counted as selected, and the refusal is reported once.
#[cfg(unix)]
#[test]
fn a_refused_file_and_a_symlink_to_it_are_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.c"), "int a;\n").unwrap();
    std::fs::write(dir.path().join("nul.h"), NUL_STREWN).unwrap();
    std::os::unix::fs::symlink("nul.h", dir.path().join("alias.h")).unwrap();
    for extra in [&[][..], &["-d", "."][..]] {
        let (code, stdout, stderr, _) = coverage_scan_in(Some(dir.path()), Path::new("."), extra);
        assert_eq!(code, 3, "{extra:?}: stderr: {stderr}");
        assert_eq!(refusal_lines(&stderr), 1, "{extra:?}: {stderr}");
        assert!(
            stdout.contains("Files scanned: 1 (2 more selected but failed or skipped)"),
            "{extra:?}: {stdout}"
        );
    }
}

/// A refused file is a selected file, not one skipped as not being C: a
/// tree of nothing else is not an empty selection, in a full scan or in a
/// diff with nothing changed, and the refusal alone makes it incomplete.
#[test]
fn a_tree_of_one_refused_file_is_not_an_empty_selection() {
    let dir = tempfile::tempdir().unwrap();
    let repo = repo_of(dir.path(), &[("nul.c", NUL_STREWN)]);

    let (code, stdout, stderr, run) = coverage_scan(&repo, &[]);
    assert_eq!(code, 3, "stderr: {stderr}");
    assert!(!stderr.contains("nothing to scan"), "{stderr}");
    assert_eq!(refusal_lines(&stderr), 1, "{stderr}");
    assert!(
        stdout.contains("Files scanned: 0 (1 more selected but failed or skipped)"),
        "{stdout}"
    );
    assert_eq!(empty_selection_level(&run), None);

    let (code, stdout, stderr, run) = coverage_scan(&repo, &["--diff"]);
    assert_eq!(code, 3, "stderr: {stderr}");
    assert!(!stderr.contains("nothing to scan"), "{stderr}");
    assert!(stdout.contains("no changed C files"), "{stdout}");
    assert_eq!(refusal_lines(&stderr), 1, "{stderr}");
    assert_eq!(run["invocations"][0]["executionSuccessful"], false);
}

#[test]
fn a_tree_of_nothing_but_skipped_files_scanned_nothing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("wrapper.h"), CPP_HEADER).unwrap();
    std::fs::write(dir.path().join("other.h"), CPP_HEADER).unwrap();
    let (code, _, stderr, run) = coverage_scan(dir.path(), &[]);
    assert_eq!(code, 3, "stderr: {stderr}");
    assert!(stderr.contains("Error: nothing to scan"), "{stderr}");
    assert_eq!(run["properties"]["aurora-lint/filesScanned"], 0);
    assert_eq!(empty_selection_level(&run).as_deref(), Some("error"));

    let (code, _, stderr, run) = coverage_scan(dir.path(), &["--allow-empty"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(empty_selection_level(&run).as_deref(), Some("note"));
}

#[test]
fn a_diff_with_no_changed_c_file_is_complete_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    branch_repo(&repo);
    let (code, stdout, stderr, run) = coverage_scan(&repo, &["--diff"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stderr.contains("nothing to scan"), "{stderr}");
    assert!(stdout.contains("Files scanned: 0"), "{stdout}");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    assert_eq!(empty_selection_level(&run).as_deref(), Some("note"));
}

#[test]
fn a_diff_of_a_tree_with_nothing_to_select_is_an_incomplete_scan() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    branch_repo(&repo);

    // Every C file excluded: the exclusion, not the change, emptied it.
    let (code, stdout, stderr, run) = coverage_scan(&repo, &["--diff", "--exclude-all", "**"]);
    assert_refused_as_empty(code, &stdout, &stderr, &run);

    let (code, _, stderr, run) =
        coverage_scan(&repo, &["--diff", "--exclude-all", "**", "--allow-empty"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(empty_selection_level(&run).as_deref(), Some("note"));
}

const CPP_HEADER: &str = "class A { public: int a; };\n";

/// A committed repository holding only `files`.
fn repo_of(dir: &Path, files: &[(&str, &str)]) -> PathBuf {
    let repo = dir.join("repo");
    std::fs::create_dir(&repo).unwrap();
    git_in(&repo, &["init", "-b", "main"]);
    git_in(&repo, &["config", "user.email", "test@test.com"]);
    git_in(&repo, &["config", "user.name", "Test"]);
    for (name, text) in files {
        std::fs::write(repo.join(name), text).unwrap();
    }
    git_in(&repo, &["add", "."]);
    git_in(&repo, &["commit", "-m", "initial"]);
    repo
}

#[test]
fn a_diff_agrees_with_a_full_scan_on_a_tree_of_only_skipped_files() {
    let dir = tempfile::tempdir().unwrap();
    let repo = repo_of(
        dir.path(),
        &[("wrapper.h", CPP_HEADER), ("other.h", CPP_HEADER)],
    );

    let (full, _, stderr, _) = coverage_scan(&repo, &[]);
    assert_eq!(full, 3, "stderr: {stderr}");

    let (code, stdout, stderr, run) = coverage_scan(&repo, &["--diff"]);
    assert_refused_as_empty(code, &stdout, &stderr, &run);
    // It is not a tree where nothing changed, so it does not say that too.
    assert!(!stdout.contains("no changed C files"), "{stdout}");

    let (code, _, stderr, run) = coverage_scan(&repo, &["--diff", "--allow-empty"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(empty_selection_level(&run).as_deref(), Some("note"));
}

#[test]
fn a_diff_of_a_tree_with_one_scannable_file_among_skipped_ones_is_complete() {
    let dir = tempfile::tempdir().unwrap();
    let repo = repo_of(
        dir.path(),
        &[("wrapper.h", CPP_HEADER), ("real.h", "int real(void);\n")],
    );
    let (code, stdout, stderr, run) = coverage_scan(&repo, &["--diff"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("no changed C files"), "{stdout}");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    assert_eq!(empty_selection_level(&run).as_deref(), Some("note"));
}

#[test]
fn a_diff_that_changed_only_a_skipped_file_is_complete() {
    let dir = tempfile::tempdir().unwrap();
    let repo = repo_of(
        dir.path(),
        &[("wrapper.h", CPP_HEADER), ("real.c", "int real;\n")],
    );
    std::fs::write(repo.join("wrapper.h"), format!("{CPP_HEADER}// more\n")).unwrap();
    let (code, stdout, stderr, run) = coverage_scan(&repo, &["--diff"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("no changed C files"), "{stdout}");
    assert_eq!(empty_selection_level(&run).as_deref(), Some("note"));
}

/// A guard through `abs` and `sqrt` that a header beside the scanned file
/// `#define`s: what the macros expand to bounds nothing, so the square is
/// reported; with the header defining neither, the guard is the library's
/// and the square is not.
#[test]
fn a_header_defining_abs_or_sqrt_as_a_macro_withdraws_the_guard() {
    const GUARDED: &str = "#include <limits.h>\n#include <math.h>\n#include <stdlib.h>\n\
        #include \"hdr.h\"\n\
        void printIntLine(int);\n\
        void f(short data)\n{\n    \
        if (abs(data) <= (long)sqrt((double)SHRT_MAX)) {\n        \
        short result = data * data;\n        printIntLine(result);\n    }\n}\n";
    let scan = |header: &str| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hdr.h"), header).unwrap();
        let file = dir.path().join("guard.c");
        std::fs::write(&file, GUARDED).unwrap();
        let (_, stdout, stderr) = run_aurora_lint(&[
            "--rules",
            "INT31-C",
            "--data-model",
            "lp64",
            "--set",
            "iec_60559_sqrt=true",
            file.to_str().unwrap(),
        ]);
        (stdout.matches("guard.c:9:").count(), stderr)
    };
    let (found, stderr) = scan("#define abs(x) (x)\n");
    assert_eq!(found, 1, "abs macro; stderr: {stderr}");
    let (found, stderr) = scan("#define sqrt(x) ((x) * 4.0)\n");
    assert_eq!(found, 1, "sqrt macro; stderr: {stderr}");
    let (found, stderr) = scan("#define ABS_OK 1\n");
    assert_eq!(found, 0, "no macro; stderr: {stderr}");
}

/// Scan `files` written into a fresh tree with ARR30-C alone; the sorted
/// "file:line" keys of its findings.
fn arr30_tree_scan(files: &[(&str, &str)]) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    let manifest = dir.path().join("manifest.toml");
    std::fs::write(
        &manifest,
        "[metadata]\nname = \"t\"\nversion = \"1.0.0\"\ndescription = \"t\"\n\
         cert_version = \"2016\"\n\n[rules.cert_c.ARR30-C]\nenabled = true\n",
    )
    .unwrap();
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.path().to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert!(code == 0 || code == 1, "stderr: {stderr}");
    let findings: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let mut keys: Vec<String> = findings
        .iter()
        .map(|v| {
            let file = v["file"].as_str().unwrap().replace('\\', "/");
            let name = file.rsplit('/').next().unwrap().to_string();
            format!("{name}:{}", v["line"])
        })
        .collect();
    keys.sort();
    keys
}

const ARR30_COUNT_USE: &str = "extern int next(void);\n\
int tbl[8];\n\
int f(void)\n\
{\n\
    unsigned i = next();\n\
    if (i >= ARRAY_SIZE(tbl))\n\
        return 0;\n\
    return tbl[i];\n\
}\n";

/// A guard through a count macro is credited by the definitions the file's
/// includes reach: a header elsewhere in the tree spelling a byte count
/// does not reach `counted.c`, and the one `bytes.c` includes is in force
/// although the file's own `#ifndef` fallback spells the element count.
#[test]
fn arr30_count_macro_reads_the_definitions_the_includes_reach() {
    let keys = arr30_tree_scan(&[
        (
            "count.h",
            "#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))\n",
        ),
        ("bytes.h", "#define ARRAY_SIZE(a) (sizeof(a))\n"),
        (
            "counted.c",
            &format!("#include \"count.h\"\n{ARR30_COUNT_USE}"),
        ),
        (
            "bytes.c",
            &format!(
                "#include \"bytes.h\"\n#ifndef ARRAY_SIZE\n\
                 #define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))\n#endif\n{ARR30_COUNT_USE}"
            ),
        ),
    ]);
    assert_eq!(keys, vec!["bytes.c:12".to_string()]);
}

/// Scan the tree `files` (paths under a fresh directory's `proj/`, and
/// under `env/`, outside the scan, for headers the environment supplies)
/// with INT31-C alone and `extra` arguments; the sorted "file:line" keys of
/// its findings.
fn int31_tree_scan(files: &[(&str, &str)], extra: &[&str]) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let project = dir.path().join("proj");
    std::fs::create_dir_all(&project).unwrap();
    let env = dir.path().join("env");
    let manifest = dir.path().join("manifest.toml");
    std::fs::write(
        &manifest,
        "[metadata]\nname = \"t\"\nversion = \"1.0.0\"\ndescription = \"t\"\n\
         cert_version = \"2016\"\n\n[rules.cert_c.INT31-C]\nenabled = true\n",
    )
    .unwrap();
    let out = dir.path().join("out.json");
    let mut args = vec![
        project.to_str().unwrap().to_string(),
        "-m".into(),
        manifest.to_str().unwrap().to_string(),
        "-e".into(),
        out.to_str().unwrap().to_string(),
    ];
    for arg in extra {
        args.push(arg.replace("{env}", env.to_str().unwrap()));
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, _, stderr) = run_aurora_lint(&args);
    assert!(code == 0 || code == 1, "stderr: {stderr}");
    let findings: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let mut keys: Vec<String> = findings
        .iter()
        .map(|v| {
            let file = v["file"].as_str().unwrap().replace('\\', "/");
            let name = file.rsplit('/').next().unwrap().to_string();
            format!("{name}:{}", v["line"])
        })
        .collect();
    keys.sort();
    keys
}

/// A project's typedef of a vendor type name decides its sign only in a
/// unit that can include it: a file elsewhere in the tree typing `DWORD`
/// as `int` leaves the SDK's unsigned reading, and the header a unit does
/// include answers before it, even past a computed `#include`.
#[test]
fn int31_a_vendor_type_name_reads_the_typedefs_the_unit_includes() {
    let cast = "int f(DWORD v) { return (int)v; }\n";
    let keys = int31_tree_scan(
        &[
            ("proj/other.c", "typedef int DWORD;\n"),
            ("proj/unsigned.h", "typedef unsigned int DWORD;\n"),
            ("proj/signed.h", "typedef int DWORD;\n"),
            ("proj/cfg.h", "#include PLATFORM_H\n"),
            ("proj/sdk.c", &format!("#include <windows.h>\n{cast}")),
            ("proj/mine.c", &format!("#include \"unsigned.h\"\n{cast}")),
            ("proj/int.c", &format!("#include \"signed.h\"\n{cast}")),
            (
                "proj/computed.c",
                &format!("#include \"cfg.h\"\n#include \"unsigned.h\"\n{cast}"),
            ),
        ],
        &[],
    );
    assert_eq!(keys, ["computed.c:3", "mine.c:2", "sdk.c:2"]);
}

/// A name the vocabulary does not know keeps the project's typedefs where
/// the include graph cannot place them: an include resolved to no file
/// without `-I`, and a file with no include at all.
#[test]
fn int31_a_project_typedef_counts_where_no_include_resolves_to_it() {
    let keys = int31_tree_scan(
        &[
            ("proj/inc/t.h", "typedef unsigned int u32_t;\n"),
            (
                "proj/src/use.c",
                "#include \"t.h\"\nint f(u32_t v) { return (int)v; }\n",
            ),
            ("proj/src/bare.c", "int g(u32_t v) { return (int)v; }\n"),
        ],
        &[],
    );
    assert_eq!(keys, ["bare.c:1", "use.c:2"]);
}

/// The environment's headers are what the vendor vocabulary models: an
/// SDK's `#ifdef` pair typing `DWORD` and `ULONG` through each other, its
/// `double ULONGLONG` arm, and a C library's `off_t` through an internal
/// macro leave the vocabulary's reading.
#[test]
fn int31_environment_headers_do_not_outrank_the_vocabulary() {
    let keys = int31_tree_scan(
        &[
            (
                "env/windows.h",
                "#include \"minwindef.h\"\n#include \"winsmcrd.h\"\n#include \"winnt.h\"\n",
            ),
            (
                "env/minwindef.h",
                "typedef unsigned long DWORD;\ntypedef unsigned long ULONG;\n",
            ),
            (
                "env/winsmcrd.h",
                "#ifdef _WINSCARD_H_\ntypedef DWORD ULONG;\n#else\ntypedef ULONG DWORD;\n#endif\n",
            ),
            (
                "env/winnt.h",
                "#if !defined(MIDL_PASS)\ntypedef unsigned __int64 ULONGLONG;\n\
                 #else\ntypedef double ULONGLONG;\n#endif\n",
            ),
            (
                "env/sys/types.h",
                "typedef __OFF_T_TYPE __off_t;\ntypedef __off_t off_t;\n",
            ),
            (
                "proj/use.c",
                "#include <windows.h>\n#include <sys/types.h>\n\
                 int f(DWORD v) { return (int)v; }\n\
                 int g(ULONGLONG v) { return (int)v; }\n\
                 unsigned h(off_t v) { return (unsigned)v; }\n",
            ),
        ],
        &["-I", "{env}"],
    );
    assert_eq!(keys, ["use.c:3", "use.c:4", "use.c:5"]);
}

/// A comment followed by `lines` stray ` */` lines: tree-sitter's error
/// recovery is quadratic on it, so its parse runs past the work budget.
fn stray_comment_closers(lines: usize) -> String {
    let mut src = format!("/* {}\n", "x".repeat(40));
    for _ in 0..lines {
        src.push_str(" */\n");
    }
    src
}

#[test]
fn a_file_whose_parse_runs_past_its_budget_is_refused_out_loud() {
    // A scanned file and an included header of the shape. Neither is
    // analysed or read for facts, and both are refused, not dropped: the
    // header's `MYFREE` is lost, so the scan is incomplete.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("inc")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("inc/stray.h"),
        format!("#define MYFREE(p) free(p)\n{}", stray_comment_closers(500)),
    )
    .unwrap();
    std::fs::write(dir.path().join("src/broken.c"), stray_comment_closers(500)).unwrap();
    std::fs::write(
        dir.path().join("src/main.c"),
        "#include <stdlib.h>\n#include \"stray.h\"\n\
         void g(void) { char *p = malloc(4); if (!p) return; MYFREE(p); }\n",
    )
    .unwrap();
    let inc = dir.path().join("inc");
    let sarif = dir.path().join("out.sarif");
    let headers = dir.path().join("headers.json");
    let (code, _, stderr) = run_aurora_lint(&[
        dir.path().join("src").to_str().unwrap(),
        "-I",
        inc.to_str().unwrap(),
        "-e",
        sarif.to_str().unwrap(),
        "--report-headers",
        headers.to_str().unwrap(),
    ]);
    // What proves the parse was cut short is the output, not the wall
    // clock: each file is reported as stopped at its budget, and the scan
    // exits 3. A time bound would measure the runner as much as the parse.
    assert_eq!(code, 3, "{stderr}");
    for file in ["broken.c", "stray.h"] {
        assert!(
            stderr
                .lines()
                .any(|l| l.contains("input skipped (over parse budget): ")
                    && l.contains(file)
                    && l.contains("parse stopped at its budget of ")),
            "{file}: {stderr}"
        );
    }
    assert!(
        stderr.contains("past its work budget was skipped"),
        "{stderr}"
    );
    let sarif = std::fs::read_to_string(&sarif).unwrap();
    assert!(sarif.contains("parse-budget"), "{sarif}");
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&headers).unwrap()).unwrap();
    let refused = report["refused"].as_array().unwrap();
    assert!(
        refused
            .iter()
            .any(|r| r["path"].as_str().unwrap().ends_with("stray.h")
                && r["cause"] == "over parse budget"),
        "{report}"
    );
}

#[test]
fn a_parse_budget_of_zero_reads_what_the_default_refuses() {
    // 500 lines of the shape are over the default budget, yet short enough
    // to parse unbounded in a moment. (At 4,000 the unbounded scan takes
    // minutes: the repair loop re-parses the file several times.)
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("broken.c"), stray_comment_closers(500)).unwrap();
    let (code, _, stderr) = run_aurora_lint(&[dir.path().to_str().unwrap()]);
    assert_eq!(code, 3, "{stderr}");
    assert!(
        stderr.contains("input skipped (over parse budget): "),
        "{stderr}"
    );
    let (code, _, stderr) = run_aurora_lint(&[
        dir.path().to_str().unwrap(),
        "--max-parse-steps-per-kib",
        "0",
    ]);
    assert!(!stderr.contains("over parse budget"), "{stderr}");
    assert_ne!(code, 3, "{stderr}");
}

/// MSC12-C's uncalled-static findings of a scan, as (file name, message).
fn msc12_uncalled(args: &[&str]) -> Vec<(String, String)> {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out.json");
    let mut all: Vec<&str> = args.to_vec();
    all.extend(["--rules", "MSC12-C", "-e", out.to_str().unwrap()]);
    let (_, _, stderr) = run_aurora_lint(&all);
    let content = std::fs::read_to_string(&out)
        .unwrap_or_else(|_| panic!("no JSON output; stderr: {stderr}"));
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    violations
        .iter()
        .filter_map(|v| {
            let message = v["message"].as_str()?.to_string();
            (message.contains("never called") || message.contains("never runs")).then(|| {
                let file = v["file"].as_str().unwrap_or("");
                let name = std::path::Path::new(file)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                (name, message)
            })
        })
        .collect()
}

/// A static that a file the includer pulls in names is used there: an
/// X-macro list included into an initializer, as a `.def` file or a scanned
/// header, and a template header whose code calls the includer's static.
#[test]
fn msc12_a_static_named_by_an_included_file_is_not_uncalled() {
    for dir in [
        "msc12_uncalled_xmacro_def",
        "msc12_uncalled_xmacro_h",
        "msc12_uncalled_template_header",
    ] {
        let found = msc12_uncalled(&[fixtures().join(dir).to_str().unwrap()]);
        assert!(found.is_empty(), "{dir}: {found:?}");
    }
}

/// A header that prototypes a static shares it with the files that include
/// it (a one-translation-unit build calls it from others), whether the
/// header is scanned with `-d` and reached by an `<angle>` spelling, or found
/// only on a `-I` search path.
#[test]
fn msc12_a_static_a_reached_header_prototypes_is_not_uncalled() {
    let root = fixtures().join("msc12_uncalled_header_prototype");
    let src = root.join("src");
    let include = root.join("include");
    for extra in ["-I", "-d"] {
        let found = msc12_uncalled(&[src.to_str().unwrap(), extra, include.to_str().unwrap()]);
        assert!(found.is_empty(), "{extra}: {found:?}");
    }
}

/// What another translation unit does, or a header nothing includes, is no
/// use of a static: a parameter of another file spelled like it, or a macro
/// in an unincluded header that calls it, leaves it uncalled.
#[test]
fn msc12_a_name_outside_the_translation_unit_does_not_use_a_static() {
    for (dir, name) in [
        ("msc12_uncalled_pooled_value", "'helper'"),
        ("msc12_uncalled_macro_elsewhere", "'cleanup'"),
    ] {
        let found = msc12_uncalled(&[fixtures().join(dir).to_str().unwrap()]);
        assert_eq!(found.len(), 1, "{dir}: {found:?}");
        assert_eq!(found[0].0, "a.c", "{dir}: {found:?}");
        assert!(found[0].1.contains(name), "{dir}: {found:?}");
    }
}

/// A keep-alive macro a header defines is read for what it expands to, not
/// for its name: `constructor` and `used` keep a function through it, written
/// before the definition or as a function-like macro, and a macro that
/// expands to `unused` keeps nothing, whatever its name spells.
#[test]
fn msc12_a_keep_alive_macro_from_a_header_is_read_by_its_body() {
    let found = msc12_uncalled(&[fixtures()
        .join("msc12_uncalled_keep_macro_in_header")
        .to_str()
        .unwrap()]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].1.contains("'check_it'"), "{found:?}");
}

/// A call whose name a header's pasting macro builds from its arguments is a
/// call, directly or through a macro that hands an argument on to it, when
/// the header is found on the include path.
#[test]
fn msc12_a_call_pasted_by_a_header_macro_is_a_call() {
    let root = fixtures().join("msc12_uncalled_paste_macro_in_header");
    let src = root.join("src");
    let include = root.join("inc");
    let found = msc12_uncalled(&[src.to_str().unwrap(), "-I", include.to_str().unwrap()]);
    assert!(found.is_empty(), "{found:?}");
}

/// Object-like macros that name one another are expanded to the names they
/// reach, each once: the scan finishes quickly, in bounded memory, and still
/// reports the static nothing calls.
#[test]
fn msc12_a_web_of_object_macros_is_expanded_once_per_name() {
    let started = std::time::Instant::now();
    let found = msc12_uncalled(&[fixtures()
        .join("msc12_uncalled_object_macro_web")
        .to_str()
        .unwrap()]);
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].1.contains("'dead_web'"), "{found:?}");
}

/// A registration macro a header defines expands to a whole constructor, so
/// it is an item of its own: its constructor attribute keeps the
/// constructor, not the static after it.
#[test]
fn msc12_a_header_registration_macro_keeps_nothing_after_it() {
    let root = fixtures().join("msc12_uncalled_after_header_registration_macro");
    let src = root.join("src");
    let include = root.join("include");
    let found = msc12_uncalled(&[src.to_str().unwrap(), "-I", include.to_str().unwrap()]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "dev.c", "{found:?}");
    assert!(found[0].1.contains("'dev_unused_helper'"), "{found:?}");
}

/// A bit-field whose type is a typedef of plain `int` defined in a header
/// the file includes is a plain int bit-field (C11 6.7.2p5), and one whose
/// typedef there is `unsigned int` is not.
#[test]
fn int12_follows_a_plain_int_typedef_from_an_included_header() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("types.h"),
        "typedef int word;\ntypedef unsigned int uword;\n",
    )
    .unwrap();
    let main = dir.path().join("flags.c");
    std::fs::write(
        &main,
        "#include \"types.h\"\nstruct flags { word mode : 3; uword level : 4; };\n",
    )
    .unwrap();
    let (_, stdout, stderr) = run_aurora_lint(&["--rules", "INT12-C", main.to_str().unwrap()]);
    let findings: Vec<&str> = stdout.lines().filter(|l| l.contains("INT12-C:")).collect();
    assert_eq!(findings.len(), 1, "stdout: {stdout}\nstderr: {stderr}");
    assert!(findings[0].contains("Bit-field 'mode'"), "{stdout}");
}

/// ARR39-C: a pointer object only an included header declares
/// (`extern int *g;`) is a pointer to the file that names it, so a scaled
/// integer added to it is reported. One the header declares as a byte
/// pointer takes a byte count, and a local of the same spelling is typed by
/// its own declaration (ADR-0006).
#[test]
fn arr39_types_a_pointer_object_from_an_included_header() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("globals.h"),
        "extern int *g_ptr_table;\nextern unsigned char *g_byte_buf;\n",
    )
    .unwrap();
    let main = dir.path().join("use.c");
    std::fs::write(
        &main,
        "#include <stddef.h>\n#include \"globals.h\"\n\
         int entry(size_t n) { return *(g_ptr_table + n * sizeof(int)); }\n\
         unsigned char *skip(size_t n) { return g_byte_buf + n * sizeof(int); }\n\
         long shadow(size_t n) { long g_ptr_table = 0; return g_ptr_table + n * sizeof(int); }\n",
    )
    .unwrap();
    let (_, stdout, stderr) = run_aurora_lint(&["--rules", "ARR39-C", main.to_str().unwrap()]);
    let findings: Vec<&str> = stdout.lines().filter(|l| l.contains("ARR39-C:")).collect();
    assert_eq!(findings.len(), 1, "stdout: {stdout}\nstderr: {stderr}");
    assert!(findings[0].contains("use.c:3:"), "{stdout}");
}

/// An enumerator or a macro a source file gives reaches no other file, so a
/// header's pointer object of that name is still what another file's
/// occurrence names, and adding a scaled integer to it is reported.
#[test]
fn arr39_types_a_header_pointer_name_another_source_file_makes_a_constant() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("globals.h"),
        "extern int *cur_buf;\nextern int *tab_buf;\nextern int *fn_buf;\nextern int *ok_buf;\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("other.c"),
        "enum { cur_buf = 8 };\n#define tab_buf 16\n#define fn_buf(x) (x)\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("use.c"),
        "#include <stddef.h>\n#include \"globals.h\"\n\
         int *cur(size_t n) { return cur_buf + n * sizeof(int); }\n\
         int *tab(size_t n) { return tab_buf + n * sizeof(int); }\n\
         int *fnm(size_t n) { return fn_buf + n * sizeof(int); }\n\
         int *ok(size_t n) { return ok_buf + n * sizeof(int); }\n",
    )
    .unwrap();
    let (_, stdout, stderr) =
        run_aurora_lint(&["--rules", "ARR39-C", dir.path().to_str().unwrap()]);
    let findings: Vec<&str> = stdout.lines().filter(|l| l.contains("ARR39-C:")).collect();
    assert_eq!(findings.len(), 4, "stdout: {stdout}\nstderr: {stderr}");
    for line in ["use.c:3:", "use.c:4:", "use.c:5:", "use.c:6:"] {
        assert!(
            findings.iter().any(|f| f.contains(line)),
            "{line}: {stdout}"
        );
    }
}

/// A header macro that renames a pointer object, `#define rbuf pfx_rbuf`
/// before `extern int *rbuf;`, is no constant: `rbuf` still names the
/// pointer object, so adding a scaled integer to it is reported. A macro
/// whose replacement is a number does hide it.
#[test]
fn arr39_types_a_header_pointer_name_a_rename_macro_gives() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("g.h"),
        "#define rbuf pfx_rbuf\n#define pbuf (pfx_pbuf) /* renamed */\n#define nbuf 16\n\
         extern int *rbuf;\nextern int *pbuf;\nextern int *nbuf;\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("use.c"),
        "#include <stddef.h>\n#include \"g.h\"\n\
         int *r(size_t n) { return rbuf + n * sizeof(int); }\n\
         int *p(size_t n) { return pbuf + n * sizeof(int); }\n\
         long c(size_t n) { return nbuf + n * sizeof(int); }\n",
    )
    .unwrap();
    let (_, stdout, stderr) =
        run_aurora_lint(&["--rules", "ARR39-C", dir.path().to_str().unwrap()]);
    let findings: Vec<&str> = stdout.lines().filter(|l| l.contains("ARR39-C:")).collect();
    assert_eq!(findings.len(), 2, "stdout: {stdout}\nstderr: {stderr}");
    for line in ["use.c:3:", "use.c:4:"] {
        assert!(
            findings.iter().any(|f| f.contains(line)),
            "{line}: {stdout}"
        );
    }
}

/// An enumerator declared in one function's block reaches no other
/// function, so a header's pointer object of that name is still what a
/// sibling function's occurrence names, and adding a scaled integer to it
/// there is reported.
#[test]
fn arr39_types_a_header_pointer_name_a_sibling_block_enum_does_not_reach() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("g.h"), "extern int *g_buf;\n").unwrap();
    std::fs::write(
        dir.path().join("use.c"),
        "#include <stddef.h>\n#include \"g.h\"\n\
         int *use(size_t n) { return g_buf + n * sizeof(int); }\n\
         long other(size_t n) { enum { g_buf = 1 }; return g_buf + n * sizeof(int); }\n",
    )
    .unwrap();
    let (_, stdout, stderr) =
        run_aurora_lint(&["--rules", "ARR39-C", dir.path().to_str().unwrap()]);
    let findings: Vec<&str> = stdout.lines().filter(|l| l.contains("ARR39-C:")).collect();
    assert_eq!(findings.len(), 1, "stdout: {stdout}\nstderr: {stderr}");
    assert!(findings[0].contains("use.c:3:"), "{stdout}");
}

/// A header's file-scope enumerator or object-like macro is a constant in
/// every file that includes it, so the pointer object another header
/// declares by that name is not known to be what an occurrence names.
#[test]
fn arr39_does_not_type_a_header_pointer_name_a_header_makes_a_constant() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("globals.h"),
        "extern int *cur_buf;\nextern int *tab_buf;\nextern int *fn_buf;\nextern int *ok_buf;\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("consts.h"),
        "enum { cur_buf = 8 };\n#define tab_buf 16\n#define fn_buf(x) (x)\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("use.c"),
        "#include <stddef.h>\n#include \"globals.h\"\n#include \"consts.h\"\n\
         long cur(size_t n) { return cur_buf + n * sizeof(int); }\n\
         long tab(size_t n) { return tab_buf + n * sizeof(int); }\n\
         int *fnm(size_t n) { return fn_buf + n * sizeof(int); }\n\
         int *ok(size_t n) { return ok_buf + n * sizeof(int); }\n",
    )
    .unwrap();
    let (_, stdout, stderr) =
        run_aurora_lint(&["--rules", "ARR39-C", dir.path().to_str().unwrap()]);
    let findings: Vec<&str> = stdout.lines().filter(|l| l.contains("ARR39-C:")).collect();
    assert_eq!(findings.len(), 2, "stdout: {stdout}\nstderr: {stderr}");
    for line in ["use.c:6:", "use.c:7:"] {
        assert!(
            findings.iter().any(|f| f.contains(line)),
            "{line}: {stdout}"
        );
    }
}

#[test]
fn con03_reads_a_typedef_a_macro_in_an_included_header_declares() {
    // `DECLARE_T(x_t)` and `DECLARE_HANDLE(WINDOW);` in a header reached
    // through -I declare their names only once expanded, as a Windows SDK's
    // `DECLARE_HANDLE(HWND);` does: with -I each is a defined type, and
    // `count` and `window` are shared objects. Without -I neither name has a
    // definition the scan read.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("inc")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("inc/decl.h"),
        "typedef void *HANDLE;\n\
         #define DECLARE_HANDLE(name) typedef HANDLE name\n\
         DECLARE_HANDLE(WINDOW);\n\
         #define DECLARE_T(n) typedef int n;\n\
         DECLARE_T(x_t)\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/main.c"),
        "#include <pthread.h>\n#include \"decl.h\"\n\n\
         static x_t count;\nstatic WINDOW window;\n\n\
         void *worker(void *arg) {\n    count++;\n    window = arg;\n    return arg;\n}\n\n\
         int main(void) {\n    pthread_t t;\n    pthread_create(&t, 0, worker, 0);\n\
         \x20   pthread_join(t, 0);\n    return count;\n}\n",
    )
    .unwrap();
    let src = dir.path().join("src");
    let inc = dir.path().join("inc");
    let reported = |extra: &[&str]| -> Vec<String> {
        let mut args = vec!["--rules", "CON03-C", src.to_str().unwrap()];
        args.extend_from_slice(extra);
        let (_, stdout, stderr) = run_aurora_lint(&args);
        stdout
            .lines()
            .chain(stderr.lines())
            .filter(|l| l.contains("CON03-C:"))
            .filter_map(|l| l.split('\'').nth(1).map(str::to_string))
            .collect()
    };
    assert_eq!(
        reported(&["-I", inc.to_str().unwrap()]),
        ["count", "window"]
    );
    assert!(reported(&[]).is_empty());
}

#[test]
fn con03_reads_a_typedef_a_pasting_or_nested_macro_in_an_included_header_declares() {
    // A header reached through -I declares `HWND` with DECLARE_HANDLE's
    // STRICT form, whose `##` pastes the struct's tag, `conn` through a
    // macro pasting `_s` onto its argument, and `level_t` through a macro
    // that invokes another. With -I each name is a defined type and the
    // objects declared with them are shared; without -I none has a
    // definition the scan read.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("inc")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("inc/handles.h"),
        "#define DECLARE_HANDLE(name) struct name##__ { int unused; }; \\\n\
         \x20   typedef struct name##__ *name\n\
         DECLARE_HANDLE(HWND);\n\
         #define DECL(n) typedef struct n##_s *n\n\
         DECL(conn);\n\
         #define INNER(n) typedef int n\n\
         #define OUTER(n) INNER(n)\n\
         OUTER(level_t);\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/main.c"),
        "#include <pthread.h>\n#include \"handles.h\"\n\n\
         static HWND window;\nstatic conn current;\nstatic level_t level;\n\n\
         void *worker(void *arg) {\n    window = arg;\n    current = arg;\n    level++;\n\
         \x20   return arg;\n}\n\n\
         int main(void) {\n    pthread_t t;\n    pthread_create(&t, 0, worker, 0);\n\
         \x20   pthread_join(t, 0);\n    return level;\n}\n",
    )
    .unwrap();
    let src = dir.path().join("src");
    let inc = dir.path().join("inc");
    let reported = |extra: &[&str]| -> Vec<String> {
        let mut args = vec!["--rules", "CON03-C", src.to_str().unwrap()];
        args.extend_from_slice(extra);
        let (_, stdout, stderr) = run_aurora_lint(&args);
        stdout
            .lines()
            .chain(stderr.lines())
            .filter(|l| l.contains("CON03-C:"))
            .filter_map(|l| l.split('\'').nth(1).map(str::to_string))
            .collect()
    };
    assert_eq!(
        reported(&["-I", inc.to_str().unwrap()]),
        ["window", "current", "level"]
    );
    assert!(reported(&[]).is_empty());
}

#[test]
fn con03_reads_a_typedef_only_from_the_files_its_translation_unit_includes() {
    // Two headers define `guard_t` differently: `lock.h` as a mutex,
    // `plain.h` as an `int`. `main.c` includes only `lock.h`, so its
    // `guard` is a lock and not reported, and `flag_t`, which only
    // `plain.h` defines, is a name main.c has no definition of. `other.c`
    // includes `plain.h`, so its `guard_t` and `flag_t` are `int`s and both
    // objects are shared. A typedef in a file the unit does not include
    // used to answer for the name too.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("lock.h"), "typedef pthread_mutex_t guard_t;\n").unwrap();
    std::fs::write(
        src.join("plain.h"),
        "typedef int guard_t;\ntypedef int flag_t;\n",
    )
    .unwrap();
    let unit = |header: &str, guard: &str, flag: &str, entry: &str| {
        format!(
            "#include <pthread.h>\n#include \"{header}\"\n\n\
             static guard_t {guard};\nstatic flag_t {flag};\n\n\
             void *{entry}(void *arg) {{\n    {flag} = 1;\n    (void){guard};\n\
             \x20   return arg;\n}}\n\n\
             int start_{entry}(void) {{\n    pthread_t t;\n\
             \x20   pthread_create(&t, 0, {entry}, 0);\n    pthread_join(t, 0);\n\
             \x20   return {flag};\n}}\n"
        )
    };
    std::fs::write(
        src.join("main.c"),
        unit("lock.h", "guard", "ready", "worker"),
    )
    .unwrap();
    std::fs::write(
        src.join("other.c"),
        unit("plain.h", "tally", "done", "helper"),
    )
    .unwrap();
    let (_, stdout, stderr) = run_aurora_lint(&["--rules", "CON03-C", src.to_str().unwrap()]);
    let mut reported: Vec<String> = stdout
        .lines()
        .chain(stderr.lines())
        .filter(|l| l.contains("CON03-C:"))
        .filter_map(|l| l.split('\'').nth(1).map(str::to_string))
        .collect();
    reported.sort();
    assert_eq!(reported, ["done", "tally"]);
}

#[test]
fn con03_reads_a_typedef_an_including_file_sees_in_a_c_file_it_includes() {
    // `part.c` includes no header: `main.c` includes `types.h` and then
    // `part.c`, so `part.c` is compiled in main.c's translation unit, where
    // `count_t` is an `int`. `alone.c`, which nothing includes, has no
    // definition of `tally_t` (only `other.h`, which it does not include,
    // has one), so its object is left unreported.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("types.h"), "typedef int count_t;\n").unwrap();
    std::fs::write(src.join("other.h"), "typedef int tally_t;\n").unwrap();
    std::fs::write(
        src.join("main.c"),
        "#include <pthread.h>\n#include \"types.h\"\n#include \"part.c\"\n",
    )
    .unwrap();
    let unit = |ty: &str, var: &str, entry: &str| {
        format!(
            "static {ty} {var};\n\n\
             void *{entry}(void *arg) {{\n    {var}++;\n    return arg;\n}}\n\n\
             int start_{entry}(void) {{\n    pthread_t t;\n\
             \x20   pthread_create(&t, 0, {entry}, 0);\n    pthread_join(t, 0);\n\
             \x20   return {var};\n}}\n"
        )
    };
    std::fs::write(src.join("part.c"), unit("count_t", "hits", "worker")).unwrap();
    std::fs::write(
        src.join("alone.c"),
        format!(
            "#include <pthread.h>\n{}",
            unit("tally_t", "misses", "helper")
        ),
    )
    .unwrap();
    let (_, stdout, stderr) = run_aurora_lint(&["--rules", "CON03-C", src.to_str().unwrap()]);
    let reported: Vec<String> = stdout
        .lines()
        .chain(stderr.lines())
        .filter(|l| l.contains("CON03-C:"))
        .filter_map(|l| l.split('\'').nth(1).map(str::to_string))
        .collect();
    assert_eq!(reported, ["hits"]);
}

#[test]
fn dcl03_reads_a_cast_to_a_qualified_typedef_from_a_header_as_a_constant() {
    // A cast to a qualified type is a cast to the unqualified one (C11
    // 6.5.4), so `(ai_t)8 > 4` and `(vu_t)8 > 4` are integer constant
    // expressions whichever qualifier the header's typedef gives the type,
    // and each assert is reported.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("ai.h"),
        "typedef _Atomic int ai_t;\ntypedef volatile unsigned vu_t;\n",
    )
    .unwrap();
    std::fs::write(
        src.join("use.c"),
        "#include <assert.h>\n#include \"ai.h\"\n\nvoid check(void) {\n\
         \x20   assert((ai_t)8 > 4);\n    assert((vu_t)8 > 4);\n}\n",
    )
    .unwrap();
    let (_, stdout, stderr) = run_aurora_lint(&["--rules", "DCL03-C", src.to_str().unwrap()]);
    let lines: Vec<&str> = stdout
        .lines()
        .chain(stderr.lines())
        .filter(|l| l.contains("DCL03-C:"))
        .collect();
    assert!(lines.iter().any(|l| l.contains("use.c:5:")), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("use.c:6:")), "{lines:?}");
}

#[test]
fn int12_reads_a_qualified_typedef_of_int_from_a_header_as_plain_int() {
    // `vword` is a `volatile int` defined in a header: a qualifier leaves
    // the bit-field's type a plain `int`, so it is reported as the
    // unqualified `word` is. `uword` is unsigned and is not.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("words.h"),
        "typedef int word;\ntypedef volatile int vword;\ntypedef volatile unsigned uword;\n",
    )
    .unwrap();
    std::fs::write(
        src.join("packet.c"),
        "#include \"words.h\"\n\nstruct packet {\n  word tag : 6;\n  vword flags : 3;\n  uword level : 4;\n};\n",
    )
    .unwrap();
    let (_, stdout, stderr) = run_aurora_lint(&["--rules", "INT12-C", src.to_str().unwrap()]);
    let findings: Vec<&str> = stdout
        .lines()
        .chain(stderr.lines())
        .filter(|l| l.contains("INT12-C:"))
        .collect();
    assert!(findings.iter().any(|l| l.contains("'tag'")), "{findings:?}");
    assert!(
        findings.iter().any(|l| l.contains("'flags'")),
        "{findings:?}"
    );
    assert!(
        !findings.iter().any(|l| l.contains("'level'")),
        "{findings:?}"
    );
}

#[test]
fn con03_reads_a_type_name_by_its_definition_and_stays_silent_without_one() {
    // `handler_fn` names a function type, so `static handler_fn on_read;`
    // declares a function; `counter_t` names `int`, so `hits` is a shared
    // object. Both come from a header outside the scanned tree, reached
    // through -I. Without -I neither name has a definition the scan read:
    // the type is unknown, and the rule does not guess it from the spelling.
    // Another file's `#define counter_t port_counter_t` is one more reading
    // of the name, not a replacement for the typedef. `sock_t`, from a
    // scanned header, is `SOCKET` or `int` by a macro the platform profile
    // does not settle: its `int` arm makes `spare` a shared object with or
    // without -I. `fd_t` is `HANDLE` in one scanned header and `int` in
    // another, so `log_fd` is one too. `tally_t` is defined in `sock.h` too, as
    // a name nothing defines: the scan read a definition of the declared
    // type, so `tally` is read by that name's spelling.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("inc")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("inc/kinds.h"),
        "typedef void (handler_fn)(void);\ntypedef int counter_t;\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/main.c"),
        "#include <pthread.h>\n#include \"kinds.h\"\n\n\
         #include \"sock.h\"\n\n\
         #include \"fd.h\"\n\n\
         static handler_fn on_read;\nstatic counter_t hits;\nstatic sock_t spare;\nstatic fd_t log_fd;\nstatic tally_t tally;\n\n\
         void *worker(void *arg) {\n    hits++;\n    spare = 1;\n    log_fd = 2;\n    tally++;\n    on_read();\n    return arg;\n}\n\n\
         int main(void) {\n    pthread_t t;\n    pthread_create(&t, 0, worker, 0);\n\
         \x20   pthread_join(t, 0);\n    return hits;\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/sock.h"),
        "#ifdef WIN32\ntypedef SOCKET sock_t;\n#else\ntypedef int sock_t;\n#endif\ntypedef ext_count_t tally_t;\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/fd.h"),
        "#ifdef WIN32\n#include \"fd_win.h\"\n#else\n#include \"fd_posix.h\"\n#endif\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("src/fd_win.h"), "typedef HANDLE fd_t;\n").unwrap();
    std::fs::write(dir.path().join("src/fd_posix.h"), "typedef int fd_t;\n").unwrap();
    std::fs::write(
        dir.path().join("src/port.c"),
        "#define counter_t port_counter_t\n",
    )
    .unwrap();
    let src = dir.path().join("src");
    let inc = dir.path().join("inc");
    let reported = |extra: &[&str]| -> Vec<String> {
        let mut args = vec!["--rules", "CON03-C", src.to_str().unwrap()];
        args.extend_from_slice(extra);
        let (_, stdout, stderr) = run_aurora_lint(&args);
        stdout
            .lines()
            .chain(stderr.lines())
            .filter(|l| l.contains("CON03-C:"))
            .filter_map(|l| l.split('\'').nth(1).map(str::to_string))
            .collect()
    };
    assert_eq!(
        reported(&["-I", inc.to_str().unwrap()]),
        ["hits", "spare", "log_fd", "tally"]
    );
    assert_eq!(reported(&[]), ["spare", "log_fd", "tally"]);
}

/// INT32-C's abs findings, as `file:line`, for a directory where `my_abs.h`
/// defines `abs` as a macro, `includer.c` includes it and `other.c` does
/// not, `own_static.c` defines its own `static abs`, `external_labs.c`
/// defines `labs` for every file, `undo.c` includes the header and
/// `#undef`s the macro, and `static_inline_user.c` includes `static_abs.h`,
/// which defines a `static inline abs` of its own.
fn int32_abs_library_name_findings() -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let tree = fixtures().join("int32_abs_library_names").join("f");
    let manifest = fixtures().join("manifest_int32.toml");
    let (code, _, _) = run_aurora_lint(&[
        tree.to_str().unwrap(),
        "-m",
        manifest.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let content = std::fs::read_to_string(&out).unwrap();
    let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    let mut found: Vec<String> = violations
        .iter()
        .filter(|v| {
            v["rule_id"] == "INT32-C"
                && v["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("most negative value"))
        })
        .map(|v| {
            let file = v["file"].as_str().unwrap();
            let name = Path::new(file).file_name().unwrap().to_str().unwrap();
            format!("{name}:{}", v["line"])
        })
        .collect();
    found.sort();
    found
}

#[test]
fn int32_abs_is_the_library_s_where_nothing_in_reach_replaces_it() {
    // `other.c` neither includes the header that makes `abs` a macro nor
    // defines one: another file's `static abs` is that file's own. `undo.c`
    // includes the macro and then undefines it. The macro reaches
    // `includer.c`, `own_static.c` calls its own function, and the external
    // `labs` is every file's.
    assert_eq!(
        int32_abs_library_name_findings(),
        vec!["other.c:4", "undo.c:6"]
    );
}

#[test]
#[cfg(debug_assertions)]
fn a_unit_whose_steps_are_slow_ends_in_a_time_limit_refusal_not_a_watchdog_abort() {
    // Every checkpoint sleeps 20 ms (a debug-build test hook), and each unit
    // of work may run 1 s, so the watchdog's grace is a minute. The deadline
    // must be noticed within a moment of passing: the unit is refused for
    // its time limit and the scan reports INCOMPLETE with its findings. Read
    // only every 4096 steps, the deadline went unnoticed: this unit ran
    // ~40 s against its 1 s limit, and one with more steps ran past the
    // grace, where the watchdog ends the whole scan with no findings.
    let dir = tempfile::tempdir().unwrap();
    let mut source = String::from("int buf[64];\nint walk(int n) {\n    int total = 0;\n");
    for i in 0..300 {
        source.push_str(&format!(
            "    if (n > {i}) {{ total += buf[n % 64]; }} else {{ total -= {i}; }}\n"
        ));
    }
    source.push_str("    return total;\n}\n");
    std::fs::write(dir.path().join("many_blocks.c"), source).unwrap();
    // An ordinary file in the same scan: its few steps finish inside the
    // limit, and its finding is still written beside the refusal.
    std::fs::write(
        dir.path().join("easy.c"),
        "int table[4];\nint last(void) { return table[4]; }\n",
    )
    .unwrap();
    let started = std::time::Instant::now();
    let output = Command::new(aurora_lint_bin())
        .args(["--rules", "ARR30-C", "--rule-time-limit", "1"])
        .arg(dir.path())
        .env("AURORA_LINT_TEST_STEP_DELAY_MS", "20")
        .output()
        .expect("failed to execute aurora-lint");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert!(!stderr.contains("hang:"), "{stderr}");
    assert!(stderr.contains("(time limit)"), "{stderr}");
    assert!(stderr.contains("scan INCOMPLETE"), "{stderr}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout
            .lines()
            .any(|l| l.contains("easy.c") && l.contains("ARR30-C")),
        "{stdout}\n{stderr}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(45),
        "took {:?}",
        started.elapsed()
    );
}

/// A `#define` of a type name in a header answers for that name in the
/// files whose include closure holds the header, and in no other: `use.c`
/// includes `types.h`, where `DWORD` is `int`, so widening a `DWORD` to
/// `size_t` changes its sign there; `plain.c` includes nothing, so its
/// `DWORD` is the Windows SDK's unsigned one; and `other.h`, which no file
/// includes, does not make `LONG` unsigned anywhere. `cond.h` defines
/// `QWORD` as `int` only under `#ifdef SIGNED_QWORD`, so widening it in
/// `cond.c` changes its sign in that build, which the finding names.
#[test]
fn int31_type_name_defined_by_an_included_header() {
    let project = fixtures().join("int31_header_type_macros");
    let findings = |file: &str| -> Vec<(u64, String)> {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.json");
        let (code, _, stderr) = run_aurora_lint(&[
            project.join(file).to_str().unwrap(),
            "--rules",
            "INT31-C",
            "-d",
            project.to_str().unwrap(),
            "-e",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "stderr: {stderr}");
        let content = std::fs::read_to_string(&out).unwrap();
        let violations: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
        violations
            .iter()
            .map(|v| {
                (
                    v["line"].as_u64().unwrap(),
                    v["message"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };

    let used = findings("use.c");
    assert_eq!(used.len(), 1, "{used:?}");
    assert_eq!(used[0].0, 6, "{used:?}");
    assert!(used[0].1.contains("Signed to unsigned"), "{used:?}");

    let plain = findings("plain.c");
    assert!(plain.is_empty(), "{plain:?}");

    let conditional = findings("cond.c");
    assert_eq!(conditional.len(), 1, "{conditional:?}");
    assert_eq!(conditional[0].0, 6, "{conditional:?}");
    assert!(
        conditional[0]
            .1
            .contains("in a build where `cond.h`, included at line 2, `#define`s `QWORD` as `int`"),
        "{conditional:?}"
    );

    // A header included only under `#ifdef SIGNED_ULONG` makes nothing in a
    // use under `#ifndef SIGNED_ULONG`, and is one more build where neither
    // arm is taken.
    let lines = |found: &[(u64, String)]| found.iter().map(|f| f.0).collect::<Vec<_>>();
    let included_under = findings("cond_include.c");
    assert_eq!(lines(&included_under), [16, 22], "{included_under:?}");
    assert!(
        included_under[0]
            .1
            .contains("`signed_ulong.h`, included at line 3, `#define`s `ULONG` as `int`"),
        "{included_under:?}"
    );

    // A header takes effect from the line that includes it.
    let below = findings("include_below.c");
    assert_eq!(lines(&below), [12], "{below:?}");
}

/// INT31-C's findings, as `file:line`, for one file of the
/// `int31_include_spellings` tree, scanned with the tree as its project.
fn int31_include_spelling_findings(file: &str) -> Vec<String> {
    let project = fixtures().join("int31_include_spellings");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        project.join(file).to_str().unwrap(),
        "--rules",
        "INT31-C",
        "--data-model",
        "lp64",
        "-d",
        project.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    violations
        .iter()
        .map(|v| {
            format!(
                "{}:{}{}",
                file,
                v["line"],
                if v["message"]
                    .as_str()
                    .unwrap()
                    .contains("reached through `wrap.h`")
                {
                    " via wrap.h"
                } else {
                    ""
                }
            )
        })
        .collect()
}

/// A header's `#define` counts from the `#include` line that names it, and
/// only in the builds that compile that line, however the line spells it:
/// `../inc/sgn.h` and `./local.h` under `#ifdef SIGNED_ULONG` make nothing
/// in a use under `#ifndef SIGNED_ULONG`, `../inc/sgn.h` below a use makes
/// nothing above it, and `cfg.h` names the header beside the file, not the
/// `a/cfg.h` another, conditional line includes. A header reached through
/// another is named with the one the line includes.
#[test]
fn int31_reads_a_header_from_the_line_that_names_it() {
    assert_eq!(
        int31_include_spelling_findings("src/parent.c"),
        ["src/parent.c:9"]
    );
    assert_eq!(
        int31_include_spelling_findings("src/below.c"),
        ["src/below.c:4"]
    );
    assert!(int31_include_spelling_findings("src/dot.c").is_empty());
    assert_eq!(int31_include_spelling_findings("m4/m4.c"), ["m4/m4.c:8"]);
    assert_eq!(
        int31_include_spelling_findings("src/through.c"),
        ["src/through.c:5 via wrap.h"]
    );
}

/// INT31-C's findings in `file` of the `int31_header_conditions` fixture,
/// each as `line` and whether its message names a build, scanned with
/// `extra` arguments.
fn int31_header_condition_findings(file: &str, extra: &[&str]) -> Vec<(u64, bool)> {
    let project = fixtures().join("int31_header_conditions");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let target = project.join(file);
    let mut args = vec![
        target.to_str().unwrap(),
        "--rules",
        "INT31-C",
        "--data-model",
        "lp64",
        "-d",
        project.to_str().unwrap(),
        "-e",
        out.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let (code, _, stderr) = run_aurora_lint(&args);
    assert_eq!(code, 0, "stderr: {stderr}");
    let violations: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    violations
        .iter()
        .map(|v| {
            (
                v["line"].as_u64().unwrap(),
                v["message"].as_str().unwrap().contains("in a build where"),
            )
        })
        .collect()
}

/// A header's `#define` reaches a use only in the builds its own arms and
/// the `#include`s down to it allow: sock.h makes `SOCKLEN` `int` only
/// under `_WIN32`, so a use under `#ifndef _WIN32` keeps it unsigned; wrap.h
/// takes in sgn.h only under `#ifdef Y`, so a use under `#ifndef Y` has no
/// `int` `DWORD`, and the unconditional use's finding names that build. A
/// header included under `#ifdef Y` does not reach `#if !defined(X) &&
/// !defined(Y)`, whatever `X` is. An unresolved `<cfg.h>` above
/// `"../cfg.h"`, which the search path resolves, could be the line the
/// header came from, so neither line surely names it; alone, the quoted
/// line does. A header's own `#include "cfg.h"` names the cfg.h beside it,
/// not the a/cfg.h it includes only under `#ifdef Y`. A later `#define` or
/// `#undef` of a name in a conditional arm, the header's or the file's own,
/// ends the earlier `#define` in every build that takes the arm, and so does
/// a header taken in below the file's `#define` that `#define`s or
/// `#undef`s the name, in every build that takes in the header. One under a
/// condition nothing reads leaves the definition unsure, as does an
/// `#include` under one: neither gives a finding. Overrides that leave one
/// way out are tried first, so many of them still give an exact answer.
/// A header's definition is ended by the file's own `#undef` below it, and
/// counts from the first `#include` that reaches it: a guarded header named
/// again below an override, directly or through another header, defines
/// nothing anew.
#[test]
fn int31_reads_a_headers_own_conditions() {
    assert_eq!(int31_header_condition_findings("sock.c", &[]), [(6, true)]);
    assert_eq!(
        int31_header_condition_findings("wrapped.c", &[]),
        [(6, true)]
    );
    assert_eq!(
        int31_header_condition_findings("ladder.c", &[]),
        [(9, true)]
    );
    assert_eq!(
        int31_header_condition_findings("nest/f.c", &[]),
        [(7, true)]
    );
    assert_eq!(int31_header_condition_findings("over.c", &[]), [(6, true)]);
    for silent in [
        "later/always.c",
        "later/undef.c",
        "later/cond/f.c",
        "later/unread_include.c",
        "later/unread_override.c",
        "later/again/f.c",
        "later/guarded/f.c",
        "later/guarded/q.c",
        "later/apart/f.c",
    ] {
        assert!(
            int31_header_condition_findings(silent, &[]).is_empty(),
            "{silent}"
        );
    }
    assert_eq!(
        int31_header_condition_findings("later/under_c.c", &[]),
        [(10, false), (12, true)]
    );
    assert_eq!(
        int31_header_condition_findings("later/forced.c", &[]),
        [(66, true)]
    );
    assert_eq!(
        int31_header_condition_findings("later/again/twice.c", &[]),
        [(4, false)]
    );
    assert_eq!(
        int31_header_condition_findings("later/guarded/cond.c", &[]),
        [(8, false)]
    );
    let project = fixtures().join("int31_header_conditions");
    let search = project.join("spell/inc/sub");
    let search = ["-I", search.to_str().unwrap()];
    assert!(int31_header_condition_findings("spell/src/rival.c", &search).is_empty());
    assert_eq!(
        int31_header_condition_findings("spell/src/alone.c", &search),
        [(2, false)]
    );
}

/// One function converting more type names that differ between builds than
/// INT31-C checks builds of in one function reports the builds it checked,
/// and names, on stderr and in SARIF, the file and the names left out.
#[test]
fn int31_names_the_builds_past_its_cap() {
    let project = fixtures().join("int31_build_cap");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.sarif");
    let (code, _, stderr) = run_aurora_lint(&[
        project.join("cap.c").to_str().unwrap(),
        "--rules",
        "INT31-C",
        "--data-model",
        "lp64",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let warning = "INT31-C checked at most 16 builds of `widen_all` in";
    assert!(
        stderr.contains(warning) && stderr.contains("conversions of T9 were not checked"),
        "{stderr}"
    );
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let run = &sarif["runs"][0];
    assert_eq!(run["results"].as_array().unwrap().len(), 8, "{run}");
    let notes = run["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert!(
        notes.iter().any(|n| n["level"] == "warning"
            && n["descriptor"]["id"] == "aurora-lint/bound-reached"
            && n["message"]["text"].as_str().unwrap().contains(warning)),
        "{notes:?}"
    );
}

/// `copy.c`, with `decl` between a strcpy length guard and its copy (line
/// 13), and `header` included, scanned under `-d` with `other` beside it:
/// how many of ARR30-C and STR31-C report the copy.
fn strcpy_guard_reports_with(header: &str, decl: &str, other: Option<&str>) -> usize {
    let copy = format!(
        "#include <stdio.h>\n\
         #include <string.h>\n\
         static char big[512];\n\
         #include \"local_types.h\"\n\
         void f(const char *in) {{\n\
         \x20   char src[256];\n\
         \x20   char dst[16];\n\
         \x20   strncpy(src, in, sizeof src - 1);\n\
         \x20   src[sizeof src - 1] = '\\0';\n\
         \x20   if (strlen(src) >= sizeof dst)\n\
         \x20       return;\n\
         \x20   {decl}\n\
         \x20   strcpy(dst, src);\n\
         \x20   puts(dst);\n\
         }}\n"
    );
    let mut files = vec![("local_types.h", header), ("copy.c", copy.as_str())];
    if let Some(other) = other {
        files.push(("other.c", other));
    }
    let found = scan_project(&files, "ARR30-C,STR31-C");
    found.iter().filter(|l| l.contains("copy.c:13:")).count()
}

#[test]
fn a_typedef_from_an_included_header_keeps_a_strcpy_length_guard() {
    // A type name between a length guard and its copy may be a macro hiding
    // a write of the source, unless it is a typedef the file can see: here
    // only the header it includes declares it, which the fixtures cannot
    // show without a project.
    for (header, decl) in [
        ("typedef unsigned long my_len;", "my_len n = 0; (void)n;"),
        ("typedef char *str_p;", "str_p q = 0; (void)q;"),
        (
            "typedef struct pt { int x; } point;",
            "point q = {0}; (void)q;",
        ),
        ("typedef int (*cb_fn)(int);", "cb_fn q = 0; (void)q;"),
    ] {
        assert_eq!(strcpy_guard_reports_with(header, decl, None), 0, "{header}");
    }
    // The control: no header declares the name.
    assert_eq!(
        strcpy_guard_reports_with("#define LOCAL_TYPES 1", "my_len n = 0; (void)n;", None),
        2
    );
}

#[test]
fn a_typedef_only_a_file_the_copy_does_not_include_declares_is_no_type_there() {
    // The included header makes `my_len` a macro writing the source; the
    // typedef by that name sits in a file nothing here includes.
    assert_eq!(
        strcpy_guard_reports_with(
            "#define my_len src[0] = 1; (void)",
            "my_len n = 0;",
            Some("typedef unsigned long my_len;\n"),
        ),
        2
    );
}

#[test]
fn a_macro_of_a_function_name_reads_only_when_the_function_does_too() {
    // DCL13-C: the header declares `get_config` a function taking a
    // pointer to non-const in one build and a macro that drops its
    // argument in the other; `uses` hands `cf` to it, and `const` there
    // would not compile in the first build. `fill` is `main.c`'s own
    // function, which writes, whatever another file's `#define fill`
    // reads.
    let header = "struct cf { int x; };\n\
                  struct cfg { int y; };\n\
                  #ifdef USE_SSL\n\
                  struct cfg *get_config(struct cf *cf);\n\
                  #else\n\
                  #define get_config(a) 0\n\
                  #endif\n";
    let other = "#define fill(x) ((void)(x))\n\
                 int other(void) { return 0; }\n";
    let user = "#include \"vtls.h\"\n\
                int uses(struct cf *cf) { struct cfg *c = get_config(cf); return c ? c->y : 0; }\n\
                static void fill(char *p) { *p = 0; }\n\
                void g(char *q) { fill(q); }\n";
    let found = findings_in_main(
        &[("vtls.h", header), ("other.c", other), ("main.c", user)],
        "DCL13-C",
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_static_function_speaks_only_for_its_own_file() {
    // DCL13-C: another file's `static int helper(const char *)` is not the
    // `helper` that `main.c` links against, whose header takes `char *`, so
    // `q` may be written. A `static` function `main.c` defines below its
    // call, and a `static inline` one in a header, are the callees there,
    // and both read.
    let header = "void helper(char *s);\n\
                  static inline int peek(const char *s) { return *s; }\n";
    let other = "static int helper(const char *s) { return *s; }\n\
                 int other_use(const char *s) { return helper(s); }\n";
    let user = "#include \"api.h\"\n\
                void linked(char *q) { helper(q); }\n\
                int own_static(char *r) { return later(r); }\n\
                static int later(const char *s) { return *s; }\n\
                int header_static(char *t) { return peek(t); }\n";
    let found = findings_in_main(
        &[("api.h", header), ("other.c", other), ("main.c", user)],
        "DCL13-C",
    );
    let lines: Vec<usize> = found
        .iter()
        .map(|f| f["line"].as_u64().unwrap() as usize)
        .collect();
    assert_eq!(lines, [3, 5], "{found:?}");
}

#[test]
fn a_header_type_macro_of_a_pointer_to_const_declares_a_read() {
    // DCL13-C: the header spells `send_to`'s address parameter through a
    // `#define` of `const struct addr *`, as glibc spells `sendto`'s, so
    // `drv`'s member handed there is only read; `get_name`'s macro spells a
    // pointer to non-const, which may write.
    let header = "struct addr { int family; };\n\
                  #define CONST_ADDR_ARG const struct addr *\n\
                  #define ADDR_ARG struct addr *\n\
                  long send_to(int fd, CONST_ADDR_ARG to, unsigned len);\n\
                  int get_name(int fd, ADDR_ARG to, unsigned *len);\n";
    let user = "#include \"net.h\"\n\
                struct drv { struct addr peer; int fd; };\n\
                long sent(struct drv *drv) { return send_to(drv->fd, &drv->peer, 4); }\n\
                int named(struct drv *drv, unsigned *n) { return get_name(drv->fd, &drv->peer, n); }\n";
    let found = findings_in_main(&[("net.h", header), ("main.c", user)], "DCL13-C");
    let lines: Vec<usize> = found
        .iter()
        .map(|f| f["line"].as_u64().unwrap() as usize)
        .collect();
    assert_eq!(lines, [3], "{found:?}");
}

#[test]
fn a_library_header_s_printf_macro_prototype_and_format_macros_are_read() {
    // DCL13-C: the header fortifies `printf` the way a C library does
    // (a call of a name reserved to the implementation), declares
    // `to_long` with an attribute macro after its parameter list, and
    // spells a conversion through object-like macros. `show` and `parse`
    // only read through their pointers; `count` hands its pointer to a
    // `%n` the macro spells, which stores through it.
    let header = "extern int printf(const char *format, ...);\n\
                  extern int __printf_chk(int flag, const char *format, ...);\n\
                  #define printf(...) __printf_chk(1, __VA_ARGS__)\n\
                  #define __THROW __attribute__((__nothrow__))\n\
                  extern long to_long(const char *nptr, char **endptr, int base) __THROW;\n\
                  #define PRI_PREFIX \"l\"\n\
                  #define PRI_LONG PRI_PREFIX \"d\"\n\
                  #define COUNT_FMT \"%n\"\n";
    let user = "#include \"lib.h\"\n\
                void show(char *s, long v) { printf(\"%s=%\" PRI_LONG, s, v); }\n\
                long parse(char *s) { char *end; return to_long(s, &end, 0); }\n\
                void count(int *n) { printf(COUNT_FMT, n); }\n";
    let found = findings_in_main(&[("lib.h", header), ("main.c", user)], "DCL13-C");
    let lines: Vec<usize> = found
        .iter()
        .map(|f| f["line"].as_u64().unwrap() as usize)
        .collect();
    assert_eq!(lines, [2, 3], "{found:?}");
}

/// A header outside the project declares another function of a name the
/// project declares itself, as a crypto library renaming its own
/// `block_encrypt` does: the project's `void *ctx` prototype is the one a
/// call reaches, so `seal`'s key may be written. `block_check` is only
/// the project's, declared `const void *`, so `check`'s key is only read.
#[test]
fn dcl13_an_outside_header_does_not_speak_for_a_function_the_project_declares() {
    let project = fixtures().join("dcl13_outside_header_declares_another_function_of_the_name");
    let proj = project.join("proj");
    let lib = project.join("lib");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let (code, _, stderr) = run_aurora_lint(&[
        proj.join("main.c").to_str().unwrap(),
        "-d",
        proj.to_str().unwrap(),
        "-I",
        lib.to_str().unwrap(),
        "--rules",
        "DCL13-C",
        "--profile",
        "strict",
        "-e",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let found: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let lines: Vec<u64> = found.iter().map(|f| f["line"].as_u64().unwrap()).collect();
    assert_eq!(lines, [4], "{found:?}");
}

#[test]
fn a_callee_a_header_declares_pointer_to_const_reads_what_it_is_handed() {
    // DCL13-C: a member array handed to a callee the header declares
    // `const unsigned char *` is only read, so `c` could point to const;
    // handed to one declared `unsigned char *`, it may be written. Neither
    // callee is declared in `main.c` itself.
    let header = "struct conf { unsigned char addr[6]; };\n\
                  int addr_ok(const unsigned char *addr);\n\
                  void addr_set(unsigned char *addr);\n\
                  int copy_out(unsigned char *dst, const unsigned char *src, int n);\n";
    let user = "#include \"api.h\"\n\
                int read_only(struct conf *c) { return addr_ok(c->addr); }\n\
                void written(struct conf *c) { addr_set(c->addr); }\n\
                int copied(struct conf *c, unsigned char *out) { return copy_out(out, c->addr, 6); }\n";
    let found = findings_in_main(&[("api.h", header), ("main.c", user)], "DCL13-C");
    let lines: Vec<usize> = found
        .iter()
        .map(|f| f["line"].as_u64().unwrap() as usize)
        .collect();
    assert_eq!(lines, [2, 4], "{found:?}");
}
