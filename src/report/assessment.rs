//! Markdown presentation of one target assessment, without file I/O or AI analysis.

use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::{PortStatus, ScanResult};

/// Summarize all observations, displaying only confirmed-open ports in the result table.
pub fn render_target_assessment(
    run_id: &str,
    tool_version: &str,
    _settings: &AssessmentSettings,
    target: &TargetAssessment,
) -> String {
    let mut _report = render_header(run_id, tool_version, target);
    _report.push_str(&render_scan_settings(
        _settings,
        target.effective_concurrency,
    ));
    _report.push_str(&render_summary(&target.results));
    _report.push_str(&render_results(&target.results));
    _report.push_str(&super::render_active_sections(target));
    _report
}

fn render_header(run_id: &str, tool_version: &str, target: &TargetAssessment) -> String {
    format!(
        "# rmap assessment\n\n\
         - **Target:** {}\n\
         - **Run ID:** {run_id}\n\
         - **Tool version:** {tool_version}\n\n",
        target.target,
    )
}

fn render_scan_settings(
    _settings: &AssessmentSettings,
    effective_concurrency: Option<usize>,
) -> String {
    let _scan_method = _settings.method.as_str();
    let _effective_concurrency = match effective_concurrency {
        Some(effective) => effective.to_string(),
        None => "Not available".to_string(),
    };
    let _timeout_ms = _settings.timeout.as_millis();
    let _requested_concurrency = _settings.requested_concurrency;
    format!(
        "## Scan details\n\n\
         - **Scan method:** {_scan_method}\n\
         - **Effective concurrency:** {_effective_concurrency}\n\
         - **Timeout (ms):** {_timeout_ms}\n\
         - **Requested concurrency:** {_requested_concurrency}\n\n",
    )
}

fn render_summary(_results: &[ScanResult]) -> String {
    let _ports_tested = _results.len();
    let _ports_open = _results
        .iter()
        .filter(|result| result.status == PortStatus::Open)
        .count();
    format!(
        "## Summary\n\n\
         - **Ports tested:** {_ports_tested}\n\
         - **Ports observed open:** {_ports_open}\n\n\
         An open port indicates that a service responded to the probe. \
         It does not by itself establish a security vulnerability.\n\n",
    )
}

fn render_results(_results: &[ScanResult]) -> String {
    let mut _report = String::from("## Results\n\n");
    if _results.is_empty() {
        _report.push_str("No port observations were recorded.\n");
        return _report;
    }
    if !_results
        .iter()
        .any(|result| result.status == PortStatus::Open)
    {
        _report.push_str(
            "No confirmed-open ports were observed. This does not establish that \
             all tested ports are closed; other states remain in the assessment record.\n",
        );
        return _report;
    }

    _report
        .push_str("Only confirmed-open ports are shown; summary counts include every probe.\n\n");
    _report.push_str(
        "| Port | Transport | Observed state | Identified service |\n\
         | --- | --- | --- | --- |\n",
    );
    for _result in _results
        .iter()
        .filter(|result| result.status == PortStatus::Open)
    {
        _report.push_str(&render_result_row(_result));
    }
    _report.push_str(
        "\nServices marked 'Not identified' have no confirmed identity; \
         a port's usual service name is not identification evidence.\n\n\
         'Filtered' is a tentative timeout label, not proof of filtering. \
         'Open or filtered' (open|filtered) means no matching response resolved the state. \
         'Unfiltered' is ACK response evidence and does not establish an open port. \
         'Undetermined' means the probe did not establish the port state.\n",
    );
    _report
}

fn render_result_row(_result: &ScanResult) -> String {
    let _service = _result
        .service
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("Not identified");
    format!(
        "| {} | {} | {} | {} |\n",
        _result.port,
        _result.transport.as_str().to_ascii_uppercase(),
        escape_table_cell(_result.status.as_str()),
        escape_table_cell(_service),
    )
}

pub(super) fn escape_table_cell(_text: &str) -> String {
    let mut _escaped = String::new();
    for _character in _text.chars() {
        match _character {
            '&' => _escaped.push_str("&amp;"),
            '<' => _escaped.push_str("&lt;"),
            '>' => _escaped.push_str("&gt;"),
            '|' => _escaped.push_str("&#124;"),
            '\\' => _escaped.push_str("&#92;"),
            '*' | '_' | '[' | ']' | '`' | '~' => {
                _escaped.push('\\');
                _escaped.push(_character);
            }
            value if value.is_control() => _escaped.push(' '),
            value => _escaped.push(value),
        }
    }
    _escaped
}

#[cfg(test)]
#[path = "../../tests/report/assessment.rs"]
mod tests;
