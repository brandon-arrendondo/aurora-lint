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
/// candidates, and only a lone one is sure. The edges hold the `#include`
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
    let others: Vec<&IncludeLine> = timeline
        .includes()
        .iter()
        .chain(timeline.dead_includes())
        .filter(|other| !other.computed && other.line != include.line)
        .collect();
    let longer: Vec<String> = others
        .iter()
        .map(|other| normalized_spelling(&other.spelling))
        .filter(|other| other.len() > spelling.len())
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
    let sure = matches.len() == 1;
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
