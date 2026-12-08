//! Coverage of every observed-open TCP port, never a service-safety score.
use super::assessment::escape_table_cell;
use super::constants::ERROR_PREVIEW_BYTES;
use crate::model::active_probe::{CoverageStatus, ProbeOutcome};
use crate::model::assessment::TargetAssessment;
use crate::utils::banner::escape_bytes;

const LIMIT_NOTE: &str = "Coverage is not a safety assessment. HTTP HEAD cannot assess arbitrary protocols; errors and unattempted ports remain unresolved.";

pub fn print_coverage(target: &TargetAssessment) {
    let Some(coverage) = &target.active_coverage else {
        return;
    };
    println!(
        "\nActive HTTP coverage: {} observed-open TCP ports",
        coverage.ports.len()
    );
    println!("{}", limits(target));
    for port in &coverage.ports {
        let (status, detail) = describe(&port.status, target);
        println!(
            "{}/tcp  {status}: {}",
            port.port,
            escape_bytes(detail.as_bytes(), ERROR_PREVIEW_BYTES)
        );
    }
    if let Some(notice) = &coverage.notice {
        println!(
            "Notice: {}",
            escape_bytes(notice.as_bytes(), ERROR_PREVIEW_BYTES)
        );
    }
    println!("{LIMIT_NOTE}");
}

pub(super) fn render_markdown(target: &TargetAssessment) -> String {
    let Some(coverage) = &target.active_coverage else {
        return String::new();
    };
    let mut output = format!(
        "\n## Active HTTP coverage\n\nObserved-open TCP ports: {}.\n\n{}\n\n| Port | Coverage | Detail |\n| --- | --- | --- |\n",
        coverage.ports.len(),
        limits(target)
    );
    for port in &coverage.ports {
        let (status, detail) = describe(&port.status, target);
        output.push_str(&format!(
            "| {}/tcp | {status} | {} |\n",
            port.port,
            escape_table_cell(&detail)
        ));
    }
    if let Some(notice) = &coverage.notice {
        output.push_str(&format!("\nNotice: {}\n", escape_table_cell(notice)));
    }
    output.push_str(&format!("\n{LIMIT_NOTE}\n"));
    output
}

fn limits(target: &TargetAssessment) -> String {
    let coverage = target.active_coverage.as_ref().unwrap();
    let mut responses = 0;
    let mut errors = 0;
    let mut unresolved = 0;
    for port in &coverage.ports {
        match &port.status {
            CoverageStatus::ExistingHttpResponse => responses += 1,
            CoverageStatus::Outcome { index } => match target.probe_outcomes.get(*index) {
                Some(ProbeOutcome::Attempted { result: Ok(_), .. }) => responses += 1,
                Some(ProbeOutcome::Attempted { result: Err(_), .. }) => errors += 1,
                _ => unresolved += 1,
            },
            _ => unresolved += 1,
        }
    }
    let elapsed = coverage
        .elapsed
        .map(|value| format!("{} ms", value.as_millis()))
        .unwrap_or_else(|| "incomplete".into());
    format!(
        "HTTP response evidence: {responses}; attempt errors: {errors}; unresolved/not attempted: {unresolved}. Action limit: {}; session limit: {} ms; per-probe limit: {} ms; elapsed: {elapsed}.",
        coverage.config.max_actions,
        coverage.config.session_timeout.as_millis(),
        coverage.probe_timeout.as_millis()
    )
}

fn describe(status: &CoverageStatus, target: &TargetAssessment) -> (&'static str, String) {
    match status {
        CoverageStatus::ExistingHttpResponse => (
            "Existing HTTP evidence",
            "Completed HTTP/HTTPS HEAD evidence retained in original scan; no duplicate follow-up"
                .into(),
        ),
        CoverageStatus::InProgress => (
            "Incomplete",
            "Execution started; no completed outcome (in progress or interrupted)".into(),
        ),
        CoverageStatus::NotAttempted { reason } => ("Not attempted", reason.clone()),
        CoverageStatus::Outcome { index } => match target.probe_outcomes.get(*index) {
            Some(ProbeOutcome::Attempted {
                result: Ok(result), ..
            }) => (
                "HTTP response",
                format!("{} {}", result.response.version, result.response.status),
            ),
            Some(ProbeOutcome::Attempted {
                result: Err(error), ..
            }) => ("Attempt error", error.clone()),
            Some(ProbeOutcome::Rejected { reason, .. }) => ("Rejected", reason.clone()),
            None => ("Incomplete", "Recorded outcome is unavailable".into()),
        },
    }
}

#[cfg(test)]
#[path = "../../tests/report/coverage.rs"]
mod tests;
