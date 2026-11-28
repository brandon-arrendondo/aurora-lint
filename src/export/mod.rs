mod json;
mod sarif;

use super::analyze::SuppressedViolation;
use super::manifest::DisabledRule;
use super::rules::RuleViolation;
use super::settings::AnalysisSettings;
use json::export_all_violations_to_json;
pub use sarif::export_all_violations_to_sarif;

use anyhow::{bail, Result};

/// Name every export format identifies its producer by. Stated overtly in
/// each format's own metadata slot (SARIF `tool.driver`, a JSON `tool` key)
/// so a report says what made it wherever it travels.
pub(crate) const TOOL_NAME: &str = "aurora-lint";

/// What did not complete in the scan an export describes (ADR-0017). SARIF
/// records it in `invocations`; the JSON array is findings only and stays
/// that way, so the exit code is what says a JSON export is incomplete.
#[derive(Debug, Default, Clone, Copy)]
pub struct Incomplete<'a> {
    /// Units of work that crashed or ran out of budget.
    pub failures: &'a [crate::analyze::containment::ScanFailure],
    /// Rules abandoned for the scan, whose findings are all withheld.
    pub abandoned_rules: &'a [String],
    /// Analyses known not to converge that stopped short, with how often:
    /// warnings, which leave the run successful.
    pub not_converged: &'a [(String, u64)],
    /// What analyses left unchecked at a bound, one message each: warnings,
    /// which leave the run successful.
    pub bounds_reached: &'a [String],
}

/// What an empty selection is called wherever it is reported.
pub const EMPTY_REFUSED: &str = "nothing to scan: the path holds no C source or C header, every \
     such file was excluded, or each was skipped as not being C. Check the path and the \
     exclusions, or pass --allow-empty if this is expected.";
/// The same, accepted by `--allow-empty`.
pub const EMPTY_ALLOWED: &str = "nothing to scan; --allow-empty accepts this";
/// A diff-only scan with nothing in scope changed.
pub const EMPTY_NOTHING_CHANGED: &str = "diff-only: no changed C files to analyze";

/// How much a scan covered, for an export. The interactive UI's export is a
/// selection of findings rather than a scan's whole report, so it has none.
#[derive(Debug, Clone, Copy)]
pub struct Coverage {
    /// Files the scan analysed.
    pub files_scanned: usize,
    /// What an empty selection amounted to, if the selection was empty.
    pub empty_selection: Option<super::analyze::EmptySelection>,
}

/// What a scan's `#include` resolution could not see, for an export: the
/// run's report and which findings may depend on it. Both are optional; an
/// export without them says nothing about headers.
#[derive(Debug, Default, Clone, Copy)]
pub struct Headers<'a> {
    /// The run's [`IncludeReport`](crate::analyze::context::IncludeReport).
    pub report: Option<&'a crate::analyze::context::IncludeReport>,
    /// Which findings may depend on a header the scan could not find.
    pub dependence: Option<&'a crate::analyze::context::HeaderDependence>,
}

impl Headers<'_> {
    /// The missing headers a finding may depend on, or `None`.
    pub fn of(&self, v: &RuleViolation) -> Option<&[String]> {
        self.dependence?.of(&v.rule_id, &v.file_path)
    }

    /// The outside-header macros on a finding's line, or `None`.
    pub fn harvested(&self, v: &RuleViolation) -> Option<&[String]> {
        self.dependence?
            .harvested_at(&v.rule_id, &v.file_path, v.line)
    }
}

/// Write `violations` (and, for SARIF, `suppressed`) to `export_path`,
/// dispatching on its extension: `.sarif`/`.sarif.json` for SARIF 2.1.0, or
/// `.json` for a plain array of violation objects.
///
/// SARIF is the one full-fidelity report. Spreadsheet formats are derived
/// from it outside the tool by `scripts/sarif_convert.py`. Only SARIF
/// records the rules that did not run (`disabled`), whether the configuration
/// disables them or the policy declines them.
pub fn export_all_violations(
    violations: &[RuleViolation],
    suppressed: &[SuppressedViolation],
    export_path: &str,
    settings: &AnalysisSettings,
    incomplete: Incomplete<'_>,
    headers: Headers<'_>,
    disabled: &[DisabledRule],
    coverage: Option<Coverage>,
) -> Result<()> {
    if export_path.ends_with(".sarif") || export_path.ends_with(".sarif.json") {
        return export_all_violations_to_sarif(
            violations,
            suppressed,
            export_path,
            settings,
            incomplete,
            headers,
            disabled,
            coverage,
        );
    }
    if export_path.ends_with(".json") {
        return export_all_violations_to_json(violations, export_path, headers);
    }
    bail!(
        "unsupported export format for '{export_path}': use .sarif (or .json); \
         for CSV/XLSX, convert the SARIF with scripts/sarif_convert.py"
    )
}
