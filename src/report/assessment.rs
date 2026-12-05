//! Markdown presentation of one target assessment, without file I/O or AI analysis.

use crate::model::PortStatus;
use crate::model::assessment::{AssessmentSettings, TargetAssessment};

/// Render the header, scan settings, and summary from all collected observations.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "Markdown export is not wired into the CLI yet")
)]
pub fn render_target_assessment(
    run_id: &str,
    tool_version: &str,
    _settings: &AssessmentSettings,
    target: &TargetAssessment,
) -> String {
    let _scan_method = _settings.method.as_str();
    let _effective_concurrency = match target.effective_concurrency {
        Some(effective) => effective.to_string(),
        None => "Not available".to_string(),
    };
    let _timeout_ms = _settings.timeout.as_millis();
    let _requested_concurrency = _settings.requested_concurrency;
    let _ports_tested = target.results.len();
    let _ports_open = target
        .results
        .iter()
        .filter(|result| result.status == PortStatus::Open)
        .count();
    format!(
        "# rmap assessment\n\n\
         - **Target:** {}\n\
         - **Run ID:** {run_id}\n\
         - **Tool version:** {tool_version}\n\
         - **Scan method:** {_scan_method}\n\
         - **Effective concurrency:** {_effective_concurrency}\n\
         - **Timeout (ms):** {_timeout_ms}\n\
         - **Requested concurrency:** {_requested_concurrency}\n\n\
         ## Summary\n\n\
         - **Ports tested:** {_ports_tested}\n\
         - **Ports observed open:** {_ports_open}\n\n\
         An open port indicates that a service responded to the probe. \
         It does not by itself establish a security vulnerability.\n",
        target.target,
    )
}

#[cfg(test)]
#[path = "../../tests/report/assessment.rs"]
mod tests;
