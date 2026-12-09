//! Bounded measured tool feedback, independent of the model/provider adapter.
use crate::model::active_probe::ProbeOutcome;
use crate::utils::banner::escape_bytes;
use serde_json::json;
const FEEDBACK_PREVIEW_LIMIT: usize = 512;
const MAX_RPC_REGISTRATIONS: usize = 16;

pub(crate) fn outcome_feedback(outcome: &ProbeOutcome) -> serde_json::Value {
    let explanation = crate::mapper::probe_explanation::explain(outcome);
    let (request, mut value) = match outcome {
        ProbeOutcome::Rejected { request, reason } => (
            request,
            json!({"executed": false, "rejected": feedback_preview(reason)}),
        ),
        ProbeOutcome::Attempted {
            request,
            elapsed,
            result,
        } => {
            let mut value = json!({"attempted": true, "elapsed_ms": elapsed.as_millis()});
            match result {
                Err(error) => value["error"] = json!(feedback_preview(error)),
                Ok(response) => value
                    .as_object_mut()
                    .unwrap()
                    .extend(response_feedback(response)),
            }
            (request, value)
        }
    };
    value["endpoint"] = json!(request.endpoint.to_string());
    value["operation"] = json!(request.kind.name());
    value["tool_call_id"] = json!(request.tool_call_id);
    value["reason"] = json!(feedback_preview(&request.reason));
    value["attempted_operation"] = json!(explanation.attempted);
    value["received_evidence"] = json!(feedback_preview(&explanation.received));
    value["processing_result"] = json!(feedback_preview(&explanation.processed));
    value["attack_surface_to_review"] = json!(explanation.attack_surface);
    value["limitations"] = json!(explanation.limits);
    value
}

fn feedback_preview(text: &str) -> String {
    let mut chars = text.chars();
    let mut preview: String = chars.by_ref().take(FEEDBACK_PREVIEW_LIMIT).collect();
    if chars.next().is_some() {
        preview.push_str(" (preview truncated)");
    }
    preview
}

fn response_feedback(
    response: &crate::model::active_probe::ProbeResponse,
) -> serde_json::Map<String, serde_json::Value> {
    use crate::model::active_probe::ProbeResponse;
    let info = response.information();
    let mut value = json!({
        "service": info.and_then(|i| i.service.as_deref()),
        "product": info.and_then(|i| i.product.as_deref()),
        "version": info.and_then(|i| i.version.as_deref()),
        "observation": info.and_then(|i| i.observation.as_deref()).map(feedback_preview)
    });
    match response {
        ProbeResponse::Http(http) => {
            value["http_status"] = json!(http.response.status);
            value["is_https"] = json!(http.response.is_https);
            value["observation"] = json!(http.observation.as_deref().map(feedback_preview));
        }
        ProbeResponse::Protocol(protocol) => {
            value["response_preview"] = json!(escape_bytes(
                &protocol.evidence.response,
                FEEDBACK_PREVIEW_LIMIT
            ));
            value["response_bytes"] = json!(protocol.evidence.response.len());
            value["error"] = json!(protocol.evidence.error.as_deref().map(feedback_preview));
            if let Some(mappings) = &protocol.rpc_mappings {
                value["advertised_rpc_registrations"] = json!(mappings.iter().take(MAX_RPC_REGISTRATIONS).map(|entry| json!({"program":entry.program,"version":entry.program_version,"transport_number":entry.protocol,"port":entry.port})).collect::<Vec<_>>());
                value["rpc_registration_count"] = json!(mappings.len());
                value["rpc_registrations_omitted"] =
                    json!(mappings.len().saturating_sub(MAX_RPC_REGISTRATIONS));
                value["rpc_endpoints_probed"] = json!(false);
            }
        }
    }
    std::mem::take(value.as_object_mut().unwrap())
}
