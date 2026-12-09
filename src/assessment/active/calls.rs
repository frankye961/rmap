//! Decode untrusted tool calls and coordinate only authorized operations.
use super::Executor;
use super::coverage::update_coverage;
use super::feedback::outcome_feedback;
use crate::model::active_probe::{
    CoverageStatus, ProbeKind, ProbeOutcome, ProbeRequest, ProbeSession, ProbeToolCall,
};
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::settings::MAX_PROBE_REASON_CHARS;
use serde::Deserialize;
use serde_json::json;
const MAX_ARGUMENT_BYTES: usize = 4096;
const MAX_CALL_ID_BYTES: usize = 256;

pub(super) async fn execute_call(
    call: &ProbeToolCall,
    batch: &[usize],
    settings: &AssessmentSettings,
    target: &mut TargetAssessment,
    session: &mut ProbeSession,
    execute: &mut Executor<'_>,
) -> serde_json::Value {
    let request = match decode_call(call) {
        Ok(request) => request,
        Err(error) => {
            target.active_coverage.as_mut().unwrap().notice =
                Some(format!("AI tool call rejected: {error}"));
            return json!({"rejected":error,"executed":false});
        }
    };
    let selected = batch_index(&request, batch, target);
    let index = target.probe_outcomes.len();
    if let Some(port_index) = selected {
        let previous = match target.active_coverage.as_ref().unwrap().ports[port_index].status {
            CoverageStatus::Outcome { index } => Some(index),
            _ => None,
        };
        target.active_coverage.as_mut().unwrap().ports[port_index].status =
            CoverageStatus::InProgress;
        execute(request, settings, target, session).await;
        if target.probe_outcomes.len() != index + 1 {
            return json!({"error":"Executor did not record an outcome"});
        }
        update_coverage(target, port_index, index, previous);
    } else {
        target.probe_outcomes.push(ProbeOutcome::Rejected {
            request,
            reason: "Endpoint is outside this target's active batch".into(),
        });
    }
    outcome_feedback(&target.probe_outcomes[index])
}

pub(super) fn reject_call(
    call: &ProbeToolCall,
    batch: &[usize],
    target: &mut TargetAssessment,
    reason: &str,
) -> serde_json::Value {
    let Ok(request) = decode_call(call) else {
        return json!({"executed":false,"rejected":reason});
    };
    let selected = batch_index(&request, batch, target);
    let index = target.probe_outcomes.len();
    target.probe_outcomes.push(ProbeOutcome::Rejected {
        request,
        reason: reason.into(),
    });
    if let Some(port) = selected {
        let previous = match target.active_coverage.as_ref().unwrap().ports[port].status {
            CoverageStatus::Outcome { index } => Some(index),
            _ => None,
        };
        update_coverage(target, port, index, previous);
    }
    outcome_feedback(&target.probe_outcomes[index])
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolArgs {
    endpoint: std::net::SocketAddrV4,
    reason: String,
}

pub(super) fn decode_call(call: &ProbeToolCall) -> Result<ProbeRequest, String> {
    let kind = ProbeKind::from_name(&call.name).ok_or("Unsupported probe tool")?;
    if call.id.trim().is_empty()
        || call.id.len() > MAX_CALL_ID_BYTES
        || call.arguments.to_string().len() > MAX_ARGUMENT_BYTES
    {
        return Err("Tool call exceeds its input limits".into());
    }
    let args: ToolArgs = serde_json::from_value(call.arguments.clone())
        .map_err(|_| "Invalid tool arguments; only endpoint and reason are allowed")?;
    if args.reason.trim().is_empty() || args.reason.chars().count() > MAX_PROBE_REASON_CHARS {
        return Err("Invalid probe reason length".into());
    }
    Ok(ProbeRequest {
        endpoint: args.endpoint,
        kind,
        reason: args.reason,
        tool_call_id: Some(call.id.clone()),
    })
}

fn batch_index(
    request: &ProbeRequest,
    batch: &[usize],
    target: &TargetAssessment,
) -> Option<usize> {
    if *request.endpoint.ip() != target.target {
        return None;
    }
    batch.iter().copied().find(|&index| {
        target.active_coverage.as_ref().unwrap().ports[index].port == request.endpoint.port()
    })
}
