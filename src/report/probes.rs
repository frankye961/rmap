//! Present follow-up outcomes separately from scan states and AI interpretation.

use super::assessment::escape_table_cell;
use super::constants::{ERROR_PREVIEW_BYTES, MAX_WRAPPED_CHARS, SCAN_TABLE_WIDTH};
use crate::mapper::probe_explanation::{ProbeExplanation, explain};
use crate::model::active_probe::{ProbeKind, ProbeOutcome, ProbeRequest, ProbeResponse};
use crate::model::http::HttpProbeResult;
use crate::utils::banner::escape_bytes;
use std::io::{self, Write};
use std::time::Duration;

const OUTCOME_NOTE: &str = "Rejected proposals were not executed. Attempt errors do not establish a closed port. A protocol response does not prove a vulnerability.";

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
            console_text(&proposal_reason(view.request))
        )?;
        for (label, text) in explanation_fields(&explain(outcome)) {
            write_explanation(output, label, text)?;
        }
        writeln!(output)?;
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
            escape_table_cell(&proposal_reason(view.request)),
            escape_table_cell(&view.detail),
        ));
    }
    for (index, outcome) in outcomes.iter().enumerate() {
        let view = view(outcome);
        report.push_str(&format!(
            "\n### Probe {}: {} — {}\n\n",
            index + 1,
            view.request.endpoint,
            operation(view.request.kind)
        ));
        for (label, text) in explanation_fields(&explain(outcome)) {
            report.push_str(&format!("- **{label}:** {}\n", escape_table_cell(text)));
        }
    }
    report.push_str(&format!("\n{OUTCOME_NOTE}\n"));
    report
}

fn write_explanation(output: &mut impl Write, label: &str, text: &str) -> io::Result<()> {
    let mut preview = escape_bytes(text.as_bytes(), MAX_WRAPPED_CHARS);
    if text.len() > MAX_WRAPPED_CHARS {
        preview.push_str("... (preview truncated)");
    }
    let mut line = format!("  {label}:");
    for word in preview.split_whitespace() {
        if line.len() + word.len() + 1 > SCAN_TABLE_WIDTH {
            writeln!(output, "{line}")?;
            line = String::from("   ");
        }
        line.push(' ');
        line.push_str(word);
    }
    writeln!(output, "{line}")
}

fn explanation_fields(explanation: &ProbeExplanation) -> [(&'static str, &str); 5] {
    [
        ("Attempted", &explanation.attempted),
        ("Received", &explanation.received),
        ("Processed", &explanation.processed),
        (
            "Attack surface to review (unverified)",
            explanation.attack_surface,
        ),
        ("Limits", explanation.limits),
    ]
}

fn proposal_reason(request: &ProbeRequest) -> String {
    match &request.tool_call_id {
        Some(id) => format!("AI tool call {id}: {}", request.reason),
        None => request.reason.clone(),
    }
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
            status: match result {
                Ok(response) if response.error().is_none() => match response {
                    ProbeResponse::Http(_) => "HTTP response",
                    ProbeResponse::Protocol(_) => "Protocol reply",
                },
                _ => "Attempt error",
            },
            elapsed: Some(*elapsed),
            detail: match result {
                Ok(response) => response_detail(response),
                Err(error) => error.clone(),
            },
        },
    }
}

pub(super) fn response_detail(response: &ProbeResponse) -> String {
    match response {
        ProbeResponse::Http(result) => http_detail(result),
        ProbeResponse::Protocol(result) => {
            let service = result
                .information
                .as_ref()
                .and_then(|info| info.service.as_deref())
                .unwrap_or("Not identified");
            let observation = result
                .information
                .as_ref()
                .and_then(|info| info.observation.as_deref())
                .unwrap_or("");
            let mut detail = format!(
                "{}; service: {service}; {observation}; reply: {}",
                result.evidence.protocol,
                escape_bytes(
                    &result.evidence.response,
                    crate::utils::banner::PREVIEW_BYTES
                )
            );
            if let Some(error) = &result.evidence.error {
                detail.push_str(&format!("; {error}"));
            }
            if let Some(mappings) = &result.rpc_mappings {
                detail.push_str("; advertised RPC registrations (not probed): ");
                detail.push_str(
                    &mappings
                        .iter()
                        .map(|entry| {
                            format!(
                                "program {} v{} transport {} port {}",
                                entry.program, entry.program_version, entry.protocol, entry.port
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", "),
                );
            }
            detail
        }
    }
}

fn http_detail(result: &HttpProbeResult) -> String {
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
    crate::scan::probes::definition(kind).label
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
            ProbeOutcome::Attempted {
                result: Ok(response),
                ..
            } if response.error().is_none() => responses += 1,
            ProbeOutcome::Attempted { .. } => errors += 1,
        }
    }
    format!(
        "Recorded: {}; rejected: {rejected}; responses: {responses}; errors: {errors}.",
        outcomes.len()
    )
}

#[cfg(test)]
#[path = "../../tests/report/probes.rs"]
mod tests;
