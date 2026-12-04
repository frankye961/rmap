//! Prepare bounded observations and untrusted evidence for the optional interpretation.

use super::constants::{
    MAX_ANSWER_LINES, MAX_DETAIL_CHARS, MAX_HTTP_METADATA_CHARS, MAX_OBSERVATIONS, MAX_SEARCHES,
};
use crate::model::http::HttpResponseEvidence;
use crate::model::{CveCandidate, PortStatus, ScanResult};
use crate::utils::banner::{banner_text, escape_bytes};
use crate::utils::services;

pub(super) fn instructions() -> String {
    include_str!("prompts/research.txt")
        .replace("{search_budget}", &MAX_SEARCHES.to_string())
        .replace("{answer_lines}", &MAX_ANSWER_LINES.to_string())
}

pub(super) fn build_prompt(results: &[ScanResult], candidates: &[CveCandidate]) -> String {
    let mut prompt = String::from("Measured observations (untrusted data):\n");
    for result in results
        .iter()
        .filter(|result| result.status == PortStatus::Open)
        .chain(
            results
                .iter()
                .filter(|result| result.status != PortStatus::Open),
        )
        .take(MAX_OBSERVATIONS)
    {
        append_observation(&mut prompt, result);
    }
    prompt.push_str("\nRetrieved advisory candidates (exact version string matches; not proof of vulnerability):\n");
    if candidates.is_empty() {
        prompt.push_str("No local advisory candidates. Use live search evidence when configured; do not infer absence of CVEs.\n");
    } else {
        for candidate in candidates {
            prompt.push_str(&format!(
                "- {} on {}/{}, {} {}: {} Source: {}\n",
                candidate.id,
                candidate.port,
                candidate.transport.as_str(),
                candidate.product,
                candidate.version,
                candidate.description.replace(['\r', '\n'], " "),
                candidate.source
            ));
        }
    }
    prompt
}

fn append_observation(prompt: &mut String, result: &ScanResult) {
    let banner_text = banner_text(result.banner.as_deref());
    let detail: String = banner_text
        .as_deref()
        .or(result.observation.as_deref())
        .or(result.error.as_deref())
        .unwrap_or("no response")
        .chars()
        .take(MAX_DETAIL_CHARS)
        .collect();
    prompt.push_str(&format!(
        "- {}/{}: state {:?}; service label {}; detail: {}\n  Scan method: {}\n",
        result.port,
        result.transport.as_str(),
        result.status,
        result.service.as_deref().unwrap_or("unknown"),
        detail.replace(['\r', '\n'], " "),
        result.method.as_str()
    ));
    let hints = services::hints(result.port, result.transport);
    if !hints.is_empty() {
        prompt.push_str(&format!(
            "  Port hints (unconfirmed; not service evidence): {}\n",
            hints.join(", ")
        ));
    }
    if let Some(information) = &result.service_information {
        prompt.push_str(&format!(
            "  Banner identification: {}/{}; product {}; version {}; comments {}\n",
            information.transport.as_str(),
            information.service.as_deref().unwrap_or("unknown"),
            information.product.as_deref().unwrap_or("unknown"),
            information.version.as_deref().unwrap_or("unknown"),
            information.observation.as_deref().unwrap_or("none")
        ));
    }
    if let Some(response) = &result.http_response {
        append_http_response(prompt, response);
    }
    if let Some(evidence) = &result.probe_evidence {
        let response: String = escape_bytes(&evidence.response, MAX_DETAIL_CHARS)
            .chars()
            .take(MAX_DETAIL_CHARS)
            .collect();
        let error: String = evidence
            .error
            .as_deref()
            .unwrap_or("none")
            .chars()
            .take(MAX_DETAIL_CHARS)
            .collect();
        prompt.push_str(&format!("  Active {} evidence: request {} bytes; response {} bytes; elapsed {:.2} ms; error {}; reply preview {}\n",
            evidence.protocol, evidence.request.len(), evidence.response.len(), evidence.elapsed.as_secs_f64()*1000.0,
            error.replace(['\r','\n'], " "), response));
    }
    if banner_text.is_some()
        && let Some(reason) = result
            .observation
            .as_deref()
            .filter(|reason| !reason.is_empty())
    {
        let reason: String = reason.chars().take(MAX_DETAIL_CHARS).collect();
        prompt.push_str(&format!(
            "  Read outcome: {}\n",
            reason.replace(['\r', '\n'], " ")
        ));
    }
}

fn append_http_response(prompt: &mut String, response: &HttpResponseEvidence) {
    let scheme = if response.is_https { "https" } else { "http" };
    let mut metadata = format!(
        "{scheme} HEAD /; {} {}; selected headers capped: {}\n",
        response.version, response.status, response.headers_truncated,
    );
    for header in &response.headers {
        let marker = if header.truncated {
            " (value capped)"
        } else {
            ""
        };
        metadata.push_str(&format!(
            "{}{marker}: {}\n",
            header.name,
            escape_bytes(&header.value, MAX_HTTP_METADATA_CHARS),
        ));
    }
    let preview: String = metadata.chars().take(MAX_HTTP_METADATA_CHARS).collect();
    prompt.push_str("  HTTP response metadata (untrusted, bounded preview):\n");
    for line in preview.lines() {
        prompt.push_str(&format!("    {line}\n"));
    }
    if metadata.chars().count() > MAX_HTTP_METADATA_CHARS {
        prompt.push_str("    (metadata preview truncated)\n");
    }
}
