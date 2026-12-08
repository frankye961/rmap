//! Present follow-up outcomes separately from scan states and AI interpretation.

use super::assessment::escape_table_cell;
use super::constants::{ERROR_PREVIEW_BYTES, SCAN_TABLE_WIDTH};
use crate::model::active_probe::{ProbeKind, ProbeOutcome, ProbeRequest};
use crate::model::http::HttpProbeResult;
use crate::utils::banner::escape_bytes;
use std::io::{self, Write};
use std::time::Duration;

const OUTCOME_NOTE: &str = "Rejected proposals were not executed. Attempt errors do not establish a closed port. An HTTP response does not prove a vulnerability.";

struct ProbeView<'a> {
    request: &'a ProbeRequest,
    status: &'static str,
    elapsed: Option<Duration>,
    detail: String,
}

pub fn print_probe_outcomes(outcomes: &[ProbeOutcome]) {
    write_console(&mut io::stdout().lock(), outcomes).expect("Failed to print follow-up probes");
}

fn write_console(output: &mut impl Write, outcomes: &[ProbeOutcome]) -> io::Result<()> {
    if outcomes.is_empty() {
        return Ok(());
    }
    writeln!(output, "\nFollow-up probes\n")?;
    writeln!(output, "{}\n", summary(outcomes))?;
    writeln!(
        output,
        "{:<22} {:<12} {:<14} {:>11}  DETAIL",
        "ENDPOINT", "OPERATION", "OUTCOME", "ELAPSED"
    )?;
    writeln!(output, "{}", "-".repeat(SCAN_TABLE_WIDTH))?;
    for outcome in outcomes {
        let view = view(outcome);
        writeln!(
            output,
            "{:<22} {:<12} {:<14} {:>11}  {}",
            view.request.endpoint.to_string(),
            operation(view.request.kind),
            view.status,
            elapsed(view.elapsed),
            console_text(&view.detail),
        )?;
        writeln!(
            output,
            "  Proposed reason: {}",
            console_text(&view.request.reason)
        )?;
    }
    writeln!(output, "\n{OUTCOME_NOTE}")
}

pub(super) fn render_markdown(outcomes: &[ProbeOutcome]) -> String {
    if outcomes.is_empty() {
        return String::new();
    }
    let mut report = format!(
        "\n## Follow-up probes\n\n\
         These outcomes are separate from the original scan observations and AI interpretation.\n\n\
         {}\n\n\
         | Endpoint | Operation | Outcome | Elapsed | Proposed reason | Detail |\n\
         | --- | --- | --- | --- | --- | --- |\n",
        summary(outcomes),
    );
    for outcome in outcomes {
        let view = view(outcome);
        report.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            view.request.endpoint,
            operation(view.request.kind),
            view.status,
            elapsed(view.elapsed),
            escape_table_cell(&view.request.reason),
            escape_table_cell(&view.detail),
        ));
    }
    report.push_str(&format!("\n{OUTCOME_NOTE}\n"));
    report
}

fn view(outcome: &ProbeOutcome) -> ProbeView<'_> {
    match outcome {
        ProbeOutcome::Rejected { request, reason } => ProbeView {
            request,
            status: "Rejected",
            elapsed: None,
            detail: reason.clone(),
        },
        ProbeOutcome::Attempted {
            request,
            elapsed,
            result,
        } => ProbeView {
            request,
            status: if result.is_ok() {
                "HTTP response"
            } else {
                "Attempt error"
            },
            elapsed: Some(*elapsed),
            detail: match result {
                Ok(response) => response_detail(response),
                Err(error) => error.clone(),
            },
        },
    }
}

fn response_detail(result: &HttpProbeResult) -> String {
    let mut detail = format!(
        "{} {}; service: {}",
        result.response.version,
        result.response.status,
        result
            .information
            .service
            .as_deref()
            .unwrap_or("Not identified")
    );
    if let Some(product) = &result.information.product {
        detail.push_str(&format!("; reported product: {product}"));
    }
    if let Some(version) = &result.information.version {
        detail.push_str(&format!("; reported version: {version}"));
    }
    if let Some(observation) = &result.observation {
        detail.push_str(&format!("; {observation}"));
    }
    if result.response.headers_truncated {
        detail.push_str("; selected headers truncated");
    }
    detail
}

fn operation(kind: ProbeKind) -> &'static str {
    match kind {
        ProbeKind::HttpHead => "HTTP HEAD /",
    }
}

fn elapsed(duration: Option<Duration>) -> String {
    duration
        .map(|duration| format!("{:.2} ms", duration.as_secs_f64() * 1_000.0))
        .unwrap_or_else(|| "-".into())
}

fn console_text(text: &str) -> String {
    let mut preview = escape_bytes(text.as_bytes(), ERROR_PREVIEW_BYTES);
    if text.len() > ERROR_PREVIEW_BYTES {
        preview.push_str("... (preview truncated)");
    }
    preview
}

fn summary(outcomes: &[ProbeOutcome]) -> String {
    let mut rejected = 0;
    let mut responses = 0;
    let mut errors = 0;
    for outcome in outcomes {
        match outcome {
            ProbeOutcome::Rejected { .. } => rejected += 1,
            ProbeOutcome::Attempted { result: Ok(_), .. } => responses += 1,
            ProbeOutcome::Attempted { result: Err(_), .. } => errors += 1,
        }
    }
    format!(
        "Recorded: {}; rejected: {rejected}; HTTP responses: {responses}; errors: {errors}.",
        outcomes.len()
    )
}

#[cfg(test)]
#[path = "../../tests/report/probes.rs"]
mod tests;
