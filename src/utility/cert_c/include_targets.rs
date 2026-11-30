//! Which header an `#include` line resolves to, read from the scan's
//! include graph: FLP00-C follows a header's definitions from the line that
//! includes it, and INT31-C counts a header's `#define` of a type name only
//! from there.

use crate::analyze::check_macros::{IncludeLine, ObjectMacroTimeline};
use crate::analyze::compile_commands::real_path;
use std::collections::HashMap;

/// The headers the include graph may resolve `file`'s `include` to, each
/// with whether it is the one: a `"quoted"` spelling found beside `file` is,
/// as the preprocessor looks there first. Otherwise the edges whose real
/// path ends with the spelling (`.` and `..` segments dropped) are
/// candidates, and only a lone one is sure, unless another line
/// spelled differently names a path as long that the edge ends with
/// (`<cfg.h>` and `"../cfg.h"`): the include graph keeps no line numbers,
/// so either could be the one that resolved. The edges hold the `#include`
/// lines of `file` outside the arms it proves dead, and an include that
/// resolved to no file has none: an edge that another of `file`'s lines
/// spells more fully (`sub/x.h` for `x.h`), or finds beside `file`, is that
/// line's, not this one's.
pub fn targets_of(
    layers: &[&HashMap<String, Vec<String>>],
    file: &str,
    timeline: &ObjectMacroTimeline,
    include: &IncludeLine,
) -> Vec<(String, bool)> {
    let others: Vec<&IncludeLine> = timeline
        .includes()
        .iter()
        .chain(timeline.dead_includes())
        .filter(|other| !other.computed && other.line != include.line)
        .collect();
    targets_among(layers, file, &others, include)
}

/// [`targets_of`] for a file read only as its literal `#include` lines:
/// `others` is every other such line of `file`, in live arms and dead ones,
/// none computed. A header the scan resolved is read this way, from the
/// lines the prescan keeps of it
/// ([`crate::analyze::context::ProjectContext::include_arms_by_file`]).
pub fn targets_among(
    layers: &[&HashMap<String, Vec<String>>],
    file: &str,
    others: &[&IncludeLine],
    include: &IncludeLine,
) -> Vec<(String, bool)> {
    let edges: Vec<&String> = layers
        .iter()
        .filter_map(|edges| edges.get(file))
        .flatten()
        .collect();
    let dir = std::path::Path::new(file).parent();
    let beside = |line: &IncludeLine| {
        dir.filter(|_| line.quoted)
            .map(|dir| real_path(&dir.join(&line.spelling)))
            .filter(|path| edges.contains(&path))
    };
    if let Some(path) = beside(include) {
        return vec![(path, true)];
    }
    let spelling = normalized_spelling(&include.spelling);
    if spelling.is_empty() {
        return Vec::new();
    }
    let longer: Vec<String> = others
        .iter()
        .map(|other| normalized_spelling(&other.spelling))
        .filter(|other| other.len() > spelling.len())
        .collect();
    // Another line spelled differently that names a path at least as long
    // may be the one the edge came from: `<cfg.h>` that resolved to no file
    // above `"../cfg.h"` that resolved through the search path. Neither
    // line then surely names it. One spelled the same names the same file.
    let rivals: Vec<String> = others
        .iter()
        .filter(|other| other.spelling != include.spelling)
        .map(|other| normalized_spelling(&other.spelling))
        .filter(|other| other.len() == spelling.len())
        .collect();
    let found_beside: Vec<String> = others.iter().filter_map(|other| beside(other)).collect();
    let mut matches: Vec<String> = edges
        .iter()
        .filter(|target| ends_with_path(target, &spelling))
        .filter(|target| !longer.iter().any(|other| ends_with_path(target, other)))
        .filter(|target| !found_beside.contains(target))
        .map(|target| (*target).clone())
        .collect();
    matches.sort();
    matches.dedup();
    let sure = matches.len() == 1
        && !rivals
            .iter()
            .any(|other| ends_with_path(&matches[0], other));
    matches.into_iter().map(|m| (m, sure)).collect()
}

/// An include's spelling as a `/`-separated path, `.` and `..` segments
/// dropped.
pub fn normalized_spelling(spelling: &str) -> String {
    spelling
        .split(['/', '\\'])
        .filter(|segment| !matches!(*segment, "" | "." | ".."))
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether the real path `target` ends with the path `spelling`, at a
/// directory boundary.
pub fn ends_with_path(target: &str, spelling: &str) -> bool {
    target
        .strip_suffix(spelling)
        .is_some_and(|dir| dir.ends_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `targets_of` for the `#include` on `line` of `source`, a file at
    /// `/proj/src/f.c` whose include graph edges are `edges`.
    fn targets(source: &str, line: usize, edges: &[&str]) -> Vec<(String, bool)> {
        let file = "/proj/src/f.c";
        let graph: HashMap<String, Vec<String>> = HashMap::from([(
            file.to_string(),
            edges.iter().map(|e| e.to_string()).collect(),
        )]);
        let timeline = ObjectMacroTimeline::of(source);
        let include = timeline
            .includes()
            .iter()
            .find(|i| i.line == line)
            .expect("an include on that line")
            .clone();
        targets_of(&[&graph], file, &timeline, &include)
    }

    #[test]
    fn a_lone_edge_ending_with_the_spelling_is_sure() {
        let found = targets("#include \"../cfg.h\"\n", 1, &["/proj/inc/cfg.h"]);
        assert_eq!(found, [("/proj/inc/cfg.h".to_string(), true)]);
    }

    #[test]
    fn a_rival_spelling_of_the_same_length_makes_neither_line_sure() {
        let source = "#include <cfg.h>\nint a;\n#include \"../cfg.h\"\n";
        let edges = ["/proj/inc/cfg.h"];
        assert_eq!(
            targets(source, 1, &edges),
            [("/proj/inc/cfg.h".to_string(), false)]
        );
        assert_eq!(
            targets(source, 3, &edges),
            [("/proj/inc/cfg.h".to_string(), false)]
        );
    }

    #[test]
    fn the_same_spelling_twice_names_one_file() {
        let source = "#ifdef X\n#include \"cfg.h\"\n#endif\n#include \"cfg.h\"\n";
        let found = targets(source, 2, &["/proj/inc/cfg.h"]);
        assert_eq!(found, [("/proj/inc/cfg.h".to_string(), true)]);
    }

    #[test]
    fn a_longer_spelling_claims_its_edge() {
        let source = "#include \"cfg.h\"\n#include \"sub/cfg.h\"\n";
        let edges = ["/proj/inc/cfg.h", "/proj/inc/sub/cfg.h"];
        assert_eq!(
            targets(source, 1, &edges),
            [("/proj/inc/cfg.h".to_string(), true)]
        );
        assert_eq!(
            targets(source, 2, &edges),
            [("/proj/inc/sub/cfg.h".to_string(), true)]
        );
    }

    #[test]
    fn two_candidate_edges_are_unsure() {
        let found = targets("#include \"cfg.h\"\n", 1, &["/a/cfg.h", "/b/cfg.h"]);
        assert_eq!(
            found,
            [
                ("/a/cfg.h".to_string(), false),
                ("/b/cfg.h".to_string(), false)
            ]
        );
    }

    #[test]
    fn spellings_normalize_and_match_at_a_directory_boundary() {
        assert_eq!(normalized_spelling("./a/../b\\c.h"), "a/b/c.h");
        assert!(ends_with_path("/x/inc/cfg.h", "cfg.h"));
        assert!(!ends_with_path("/x/inc/mycfg.h", "cfg.h"));
    }
}
