use crate::analyze::SuppressedViolation;
use crate::manifest::{DisabledRule, Severity};
use crate::rules::{get_rule_description, RuleRegistry, RuleViolation};
use crate::settings::AnalysisSettings;
use crate::utility::hash::sha256_hex;

use anyhow::Result;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::BufWriter;

/// One scanned file as the report records it: its position in the SARIF
/// `artifacts` array, and its lines for `region.snippet` (`None` when the
/// file could not be read at export time -- the finding still exports, just
/// without a snippet or hash).
struct ArtifactInfo {
    index: usize,
    lines: Option<Vec<String>>,
}

/// Read every file a finding points into once, in first-seen order, and
/// build both the `artifacts` array (with content hashes, so a report pins
/// the exact file version it describes) and the per-file lookup results use.
fn collect_artifacts<'a>(
    findings: impl Iterator<Item = &'a RuleViolation>,
) -> (BTreeMap<&'a str, ArtifactInfo>, Vec<serde_json::Value>) {
    let mut infos: BTreeMap<&str, ArtifactInfo> = BTreeMap::new();
    let mut artifacts = Vec::new();
    for v in findings {
        if infos.contains_key(v.file_path.as_str()) {
            continue;
        }
        let content = fs::read(&v.file_path).ok();
        let mut artifact = serde_json::json!({ "location": { "uri": v.file_path } });
        if let Some(bytes) = &content {
            artifact["hashes"] = serde_json::json!({ "sha-256": sha256_hex(bytes) });
        }
        // The hash is over the file's bytes; a snippet is a line of the
        // text the scan read, so line numbers agree for a file with a BOM or
        // in Latin-1 or UTF-16.
        let lines = content
            .and_then(|bytes| crate::parser::decode_source_bytes(bytes).ok())
            .map(|text| text.lines().map(str::to_string).collect());
        infos.insert(
            &v.file_path,
            ArtifactInfo {
                index: artifacts.len(),
                lines,
            },
        );
        artifacts.push(artifact);
    }
    (infos, artifacts)
}

/// Each rule's verified CWE ids (`[references].cwe` in its TOML, ADR-0013),
/// sorted by rule id; built by `build.rs`. `related_cwe` is not in it.
static RULE_CWES: &[(&str, &[u32])] = include!(concat!(env!("OUT_DIR"), "/rule_cwe_table.rs"));

/// The rule's verified CWE ids, empty for a rule with none.
fn rule_cwes(rule_id: &str) -> &'static [u32] {
    RULE_CWES
        .binary_search_by(|(id, _)| (*id).cmp(rule_id))
        .map(|i| RULE_CWES[i].1)
        .unwrap_or(&[])
}

/// The rule's CWE ids as SARIF rule tags, in the `external/cwe/cwe-NNN` form
/// code-scanning tools read (CodeQL's, zero-padded to three digits). Empty
/// for a rule with no verified CWE.
fn cwe_tags(rule_id: &str) -> Vec<String> {
    rule_cwes(rule_id)
        .iter()
        .map(|n| format!("external/cwe/cwe-{n:03}"))
        .collect()
}

/// Where a viewer links a rule's documentation: the CWE entry for a rule in
/// the CWE ruleset, CERT's page for the rest. A CWE id has no page on
/// CERT's wiki.
fn help_uri(rule_id: &str) -> String {
    match rule_id.strip_prefix("CWE-") {
        Some(number) if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) => {
            format!("https://cwe.mitre.org/data/definitions/{number}.html")
        }
        _ => format!("https://wiki.sei.cmu.edu/confluence/display/c/{rule_id}"),
    }
}

fn severity_to_sarif_level(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// SARIF's `startColumn` for a finding at 1-indexed byte `column` of
/// `line`: the run declares `columnKind` `utf16CodeUnits`, the unit SARIF
/// assumes when none is named, and a finding's column counts the line's
/// UTF-8 bytes as the scan decoded it. The two agree on ASCII and drift
/// by a column or two for each non-ASCII character before the finding. A
/// column inside a character counts from that character's start; one past
/// the end of the line counts the bytes beyond it as single units.
fn utf16_column(line: &str, column: usize) -> usize {
    let bytes = column - 1;
    let mut end = bytes.min(line.len());
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line[..end].encode_utf16().count() + bytes.saturating_sub(line.len()) + 1
}

fn violation_to_sarif_result(
    v: &RuleViolation,
    rule_index: &BTreeMap<&str, usize>,
    artifacts: &BTreeMap<&str, ArtifactInfo>,
    headers: super::Headers<'_>,
) -> serde_json::Value {
    let idx = rule_index.get(v.rule_id.as_str()).copied().unwrap_or(0);
    let artifact = artifacts.get(v.file_path.as_str());
    let mut result = serde_json::json!({
        "ruleId": v.rule_id,
        "ruleIndex": idx,
        "level": severity_to_sarif_level(&v.severity),
        "message": {
            "text": v.message
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {
                    "uri": v.file_path,
                    "index": artifact.map(|a| a.index)
                },
                "region": {
                    "startLine": v.line
                }
            }
        }]
    });
    let snippet = artifact
        .and_then(|a| a.lines.as_ref())
        .and_then(|lines| lines.get(v.line.checked_sub(1)?));
    // Columns are 1-indexed, and SARIF's minimum is 1. A rule that reports
    // column 0 has no column to give, and a line the export cannot read
    // gives no way to convert one, so the region names the line alone
    // rather than failing the log against the schema or giving a column in
    // a unit the run does not declare.
    if let (Some(line), 1..) = (snippet, v.column) {
        result["locations"][0]["physicalLocation"]["region"]["startColumn"] =
            serde_json::json!(utf16_column(line, v.column));
    }
    if let Some(line) = snippet {
        result["locations"][0]["physicalLocation"]["region"]["snippet"] =
            serde_json::json!({ "text": line.trim() });
    }
    if let Some(suggestion) = &v.suggestion {
        // Prose, not an edit: a SARIF `fix` must carry `artifactChanges`
        // (2.1.0 §3.55), the replacements that apply it, and a fix without
        // them makes the whole log fail the schema.
        result["properties"]["suggestion"] = serde_json::json!(suggestion);
    }
    if v.needs_manual_review() {
        // SARIF's own extension point for tool-defined metadata that
        // doesn't fit the fixed schema -- there's no first-class "this
        // rule couldn't confidently decide" field, so a consuming SARIF
        // viewer sees this in properties rather than losing the signal
        // entirely (the CLI's own "severity?" marker is stdout-only).
        result["properties"]["requiresManualReview"] = serde_json::json!(true);
    }
    if let Some(missing) = headers.of(v) {
        // May, not does: the rule reads facts these headers would supply.
        result["properties"]["missingHeaders"] = serde_json::json!(missing);
    }
    if let Some(macros) = headers.harvested(v) {
        result["properties"]["harvestedFrom"] = serde_json::json!(macros);
    }
    result
}

/// The run's one `invocation`: `executionSuccessful` is false when anything
/// did not complete (ADR-0017), and each failure or abandoned rule is a
/// `toolExecutionNotifications` entry at level `error` -- where SARIF 2.1.0
/// puts "the tool hit a problem", and where code-scanning viewers show tool
/// errors.
///
/// Headers the scan could not find are a `note`, not an error: a missing
/// header is a difference in the scan's input, not an incomplete scan, so it
/// leaves `executionSuccessful` alone (ADR-0017).
///
/// A scan that selected no files has shown nothing about the code, so it is
/// unsuccessful too, unless the empty selection was accepted or is a diff with
/// nothing to look at: those are a `note`.
fn invocation(
    incomplete: super::Incomplete<'_>,
    headers: super::Headers<'_>,
    coverage: Option<super::Coverage>,
) -> serde_json::Value {
    use crate::analyze::containment::Stage;
    use crate::analyze::EmptySelection;
    let empty_selection = |level: &str, text: &str| {
        serde_json::json!({
            "level": level,
            "descriptor": { "id": "aurora-lint/empty-selection" },
            "message": { "text": text },
        })
    };
    let mut notifications: Vec<serde_json::Value> = incomplete
        .failures
        .iter()
        .map(|f| {
            let stage = match f.stage {
                Stage::Input => "input",
                Stage::Prescan => "prescan",
                Stage::File => "file",
                Stage::Rule => "rule",
            };
            let cause = f.cause.token();
            let mut n = serde_json::json!({
                "level": "error",
                "descriptor": { "id": format!("aurora-lint/incomplete/{stage}") },
                "message": { "text": f.render() },
                "locations": [{
                    "physicalLocation": { "artifactLocation": { "uri": f.file } }
                }],
                "properties": {
                    "stage": stage,
                    "cause": cause,
                    "sourceLocation": f.location,
                }
            });
            if let Some(rule) = &f.rule_id {
                n["associatedRule"] = serde_json::json!({ "id": rule });
            }
            n
        })
        .collect();
    notifications.extend(incomplete.abandoned_rules.iter().map(|rule| {
        serde_json::json!({
            "level": "error",
            "descriptor": { "id": "aurora-lint/rule-abandoned" },
            "message": { "text": format!(
                "rule {rule} abandoned for the scan after failing on {} or more files; \
                 all of its findings are withheld",
                crate::analyze::containment::ABANDON_AFTER_FILES
            ) },
            "associatedRule": { "id": rule },
        })
    }));
    let empty = coverage.and_then(|c| c.empty_selection);
    if empty == Some(EmptySelection::Refused) {
        notifications.push(empty_selection("error", super::EMPTY_REFUSED));
    }
    let successful = notifications.is_empty();
    match empty {
        Some(EmptySelection::Allowed) => {
            notifications.push(empty_selection("note", super::EMPTY_ALLOWED));
        }
        Some(EmptySelection::NothingChanged) => {
            notifications.push(empty_selection("note", super::EMPTY_NOTHING_CHANGED));
        }
        Some(EmptySelection::Refused) | None => {}
    }
    notifications.extend(incomplete.not_converged.iter().map(|(what, n)| {
        serde_json::json!({
            "level": "warning",
            "descriptor": { "id": "aurora-lint/not-converged" },
            "message": { "text": format!(
                "{what} did not converge {n} time(s); results there may be incomplete \
                 (a known issue, ADR-0017)"
            ) },
        })
    }));
    notifications.extend(incomplete.bounds_reached.iter().map(|message| {
        serde_json::json!({
            "level": "warning",
            "descriptor": { "id": "aurora-lint/bound-reached" },
            "message": { "text": message },
        })
    }));
    // An excluded file an `#include` reached that is not source: a `note`,
    // since the user left it out, but the includer was analysed without it.
    notifications.extend(
        headers
            .report
            .into_iter()
            .flat_map(|r| &r.excluded_refused)
            .map(|e| {
                serde_json::json!({
                    "level": "note",
                    "descriptor": { "id": "aurora-lint/excluded-input-not-read" },
                    "message": { "text": e.render() },
                    "locations": [{
                        "physicalLocation": { "artifactLocation": { "uri": e.path } }
                    }],
                    "properties": { "cause": e.cause.token(), "includers": e.includers },
                })
            }),
    );
    if let Some(summary) = headers.report.and_then(|r| r.summary_line()) {
        notifications.push(serde_json::json!({
            "level": "note",
            "descriptor": { "id": "aurora-lint/headers-not-found" },
            "message": { "text": summary },
        }));
    }
    serde_json::json!({
        "executionSuccessful": successful,
        "toolExecutionNotifications": notifications,
    })
}

/// Write a SARIF 2.1.0 report: active `violations` as plain results and
/// `suppressed` ones carrying an in-source `suppressions` entry. Each result
/// holds its source line as `region.snippet`, and each file its SHA-256 in
/// `artifacts`, so the report stands on its own without the scanned tree.
/// The run's `properties` record the policy and environment `settings` the
/// findings were produced under, since the same code yields different
/// findings under each, and the `#include`s the scan could not resolve
/// (`headers`), since a host's missing headers do too. Each rule that did
/// not run (`disabled`: the configuration disables it, or the policy declines
/// it) is in the driver's rules with `defaultConfiguration.enabled` false and
/// its reason, after the rules results point at, so a rule with no results
/// reads as not run rather than clean. `artifacts` holds only the files a
/// result points into, so the run's `properties` also record how many files
/// were scanned (`coverage`): a clean scan and an empty one differ there.
pub fn export_all_violations_to_sarif(
    violations: &[RuleViolation],
    suppressed: &[SuppressedViolation],
    sarif_path: &str,
    settings: &AnalysisSettings,
    incomplete: super::Incomplete<'_>,
    headers: super::Headers<'_>,
    disabled: &[DisabledRule],
    coverage: Option<super::Coverage>,
) -> Result<()> {
    // Collect unique rules from both active and suppressed violations
    let mut rules_map: BTreeMap<String, &RuleViolation> = BTreeMap::new();
    for v in violations {
        rules_map.entry(v.rule_id.clone()).or_insert(v);
    }
    for s in suppressed {
        rules_map
            .entry(s.violation.rule_id.clone())
            .or_insert(&s.violation);
    }

    // Build rule index for result references
    let rule_index: BTreeMap<&str, usize> = rules_map
        .keys()
        .enumerate()
        .map(|(i, k)| (k.as_str(), i))
        .collect();

    // The rule's own description, not a finding's message: viewers show
    // shortDescription as the rule's title for every result under it.
    let registry = RuleRegistry::new();
    let mut rules_array: Vec<serde_json::Value> = rules_map
        .iter()
        .map(|(rule_id, v)| {
            let mut rule = serde_json::json!({
                "id": rule_id,
                "shortDescription": {
                    "text": get_rule_description(&registry, rule_id)
                },
                "defaultConfiguration": {
                    "level": severity_to_sarif_level(&v.severity)
                },
                "helpUri": help_uri(rule_id)
            });
            let tags = cwe_tags(rule_id);
            if !tags.is_empty() {
                rule["properties"]["tags"] = serde_json::json!(tags);
            }
            rule
        })
        .collect();
    // Appended, so every ruleIndex above still points where it did. A
    // disabled rule never runs, so none has a result.
    rules_array.extend(
        disabled
            .iter()
            .filter(|d| !rules_map.contains_key(&d.id))
            .map(|d| {
                let mut configuration = serde_json::json!({ "enabled": false });
                if let Some(rule) = registry.get_rule(&d.id) {
                    configuration["level"] =
                        serde_json::json!(severity_to_sarif_level(&rule.severity()));
                }
                let mut rule = serde_json::json!({
                    "id": d.id,
                    "shortDescription": {
                        "text": get_rule_description(&registry, &d.id)
                    },
                    "defaultConfiguration": configuration,
                    "helpUri": help_uri(&d.id),
                    "properties": { "disabledReason": d.reason_text() }
                });
                let tags = cwe_tags(&d.id);
                if !tags.is_empty() {
                    rule["properties"]["tags"] = serde_json::json!(tags);
                }
                rule
            }),
    );

    let (artifact_infos, artifacts_array) = collect_artifacts(
        violations
            .iter()
            .chain(suppressed.iter().map(|s| &s.violation)),
    );

    // Build results: active violations
    let mut results_array: Vec<serde_json::Value> = violations
        .iter()
        .map(|v| violation_to_sarif_result(v, &rule_index, &artifact_infos, headers))
        .collect();

    // Append suppressed violations with SARIF suppressions array
    for s in suppressed {
        let mut result =
            violation_to_sarif_result(&s.violation, &rule_index, &artifact_infos, headers);
        result["suppressions"] = serde_json::json!([{
            "kind": "inSource",
            "justification": s.justification
        }]);
        results_array.push(result);
    }

    let mut sarif = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": super::TOOL_NAME,
                    "version": env!("CARGO_PKG_VERSION"),
                    // From Cargo.toml's `repository`, so a repo rename cannot leave a
                    // stale URL here (it was a `your-org/sqc` placeholder before).
                    "informationUri": env!("CARGO_PKG_REPOSITORY"),
                    "rules": rules_array
                }
            },
            "artifacts": artifacts_array,
            "columnKind": "utf16CodeUnits",
            "results": results_array,
            "invocations": [invocation(incomplete, headers, coverage)],
            "properties": {
                "aurora-lint/settings": settings.to_json(),
            }
        }]
    });
    // What #include resolution could not see, so two hosts' reports diff to
    // the cause of a header-driven difference. Absent when the export has no
    // report to give (the interactive UI's).
    if let Some(r) = headers.report {
        sarif["runs"][0]["properties"]["aurora-lint/headers"] = serde_json::json!({
            "searchPaths": r.search_paths,
            "forcedIncludes": r.forced_includes,
            "unresolved": r.unresolved,
            "outsideHeaderCount": r.outside_headers.len(),
        });
    }

    if let Some(c) = coverage {
        sarif["runs"][0]["properties"]["aurora-lint/filesScanned"] =
            serde_json::json!(c.files_scanned);
    }

    let file = File::create(sarif_path)?;
    let writer = BufWriter::new(file);
    serde_json::to_writer_pretty(writer, &sarif)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        cwe_tags, help_uri, rule_cwes, utf16_column, violation_to_sarif_result, ArtifactInfo,
        RULE_CWES,
    };
    use crate::rules::RuleViolation;
    use std::collections::BTreeMap;

    #[test]
    fn a_region_gives_no_column_for_a_violation_at_column_zero() {
        let lines = ["", "", "    x = y;"].map(String::from).to_vec();
        let artifacts = BTreeMap::from([(
            "a.c",
            ArtifactInfo {
                index: 0,
                lines: Some(lines),
            },
        )]);
        let region = |column, artifacts: &BTreeMap<&str, ArtifactInfo>| {
            let v = RuleViolation {
                rule_id: "DCL05-C".into(),
                file_path: "a.c".into(),
                line: 3,
                column,
                ..Default::default()
            };
            let mut region =
                violation_to_sarif_result(&v, &BTreeMap::new(), artifacts, Default::default())
                    ["locations"][0]["physicalLocation"]["region"]
                    .clone();
            region.as_object_mut().unwrap().remove("snippet");
            region
        };
        assert_eq!(region(0, &artifacts), serde_json::json!({ "startLine": 3 }));
        assert_eq!(
            region(5, &artifacts),
            serde_json::json!({ "startLine": 3, "startColumn": 5 })
        );
        // A line the export cannot read gives no unit to convert a column to.
        assert_eq!(
            region(5, &BTreeMap::new()),
            serde_json::json!({ "startLine": 3 })
        );
    }

    #[test]
    fn a_byte_column_is_given_in_utf16_code_units() {
        // ASCII: the same column.
        assert_eq!(utf16_column("int x;", 5), 5);
        // 'é' is two bytes and one unit, so 'x' at byte column 10 is unit 9.
        assert_eq!(utf16_column("/* é */ x", 10), 9);
        // An emoji is four bytes and a surrogate pair.
        assert_eq!(utf16_column("s = \"\u{1F600}\"; x", 13), 11);
        // A column inside a character counts from its start.
        assert_eq!(utf16_column("é", 2), 1);
        // Past the end of the line, each byte beyond it is one unit.
        assert_eq!(utf16_column("é;", 6), 5);
    }

    #[test]
    fn the_cwe_table_is_sorted_by_rule_id_for_its_binary_search() {
        assert!(!RULE_CWES.is_empty());
        assert!(
            RULE_CWES.windows(2).all(|w| w[0].0 < w[1].0),
            "RULE_CWES is not strictly sorted by rule id"
        );
        assert!(RULE_CWES.iter().all(|(_, cwes)| !cwes.is_empty()));
    }

    #[test]
    fn a_rule_is_tagged_with_its_cwes_in_the_code_scanning_form() {
        assert_eq!(cwe_tags("CWE-327"), vec!["external/cwe/cwe-327"]);
        // Zero-padded to three digits, as CodeQL writes them.
        assert!(RULE_CWES
            .iter()
            .flat_map(|(id, cwes)| cwes.iter().map(move |c| (id, c)))
            .all(|(id, c)| cwe_tags(id).contains(&format!("external/cwe/cwe-{c:03}"))));
        assert!(rule_cwes("NOT-A-RULE").is_empty());
        assert!(cwe_tags("NOT-A-RULE").is_empty());
    }

    #[test]
    fn a_cwe_rule_links_to_its_cwe_entry_and_a_cert_rule_to_cert() {
        assert_eq!(
            help_uri("CWE-327"),
            "https://cwe.mitre.org/data/definitions/327.html"
        );
        assert_eq!(
            help_uri("ARR30-C"),
            "https://wiki.sei.cmu.edu/confluence/display/c/ARR30-C"
        );
    }
}
