//! Coordinate reservation and execution, retaining outcomes separately from scan evidence.

use super::session::reserve_probe_request;
use crate::model::active_probe::{ProbeKind, ProbeOutcome, ProbeRequest, ProbeSession};
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::http::HttpProbeResult;
use crate::scan::execute_http_head;
use std::future::Future;
use std::net::SocketAddrV4;
use std::time::Instant;

/// Reserve before execution and append its outcome to this target's ordered history.
/// Return a borrow of the stored record without cloning response evidence.
/// Rejections never invoke the executor; execution failures keep their reservation.
pub async fn execute_probe_request<'a>(
    _request: ProbeRequest,
    _settings: &AssessmentSettings,
    _target: &'a mut TargetAssessment,
    _active_enabled: bool,
    _session: &mut ProbeSession,
) -> &'a ProbeOutcome {
    let _timeout = _settings.timeout;
    execute_probe_request_with(
        _request,
        _settings,
        _target,
        _active_enabled,
        _session,
        move |endpoint, deadline| async move {
            let probe_deadline = Instant::now()
                .checked_add(_timeout)
                .unwrap_or(deadline)
                .min(deadline);
            execute_http_head(endpoint, probe_deadline).await
        },
    )
    .await
}

/// Tests inject an executor while exercising the same reservation and outcome path.
pub(super) async fn execute_probe_request_with<'a, F>(
    _request: ProbeRequest,
    _settings: &AssessmentSettings,
    _target: &'a mut TargetAssessment,
    _active_enabled: bool,
    _session: &mut ProbeSession,
    _execute_http: impl FnOnce(SocketAddrV4, Instant) -> F,
) -> &'a ProbeOutcome
where
    F: Future<Output = Result<HttpProbeResult, String>>,
{
    let _outcome =
        match reserve_probe_request(&_request, _settings, _target, _active_enabled, _session) {
            Err(_reason) => ProbeOutcome::Rejected {
                request: _request,
                reason: _reason,
            },
            Ok(()) => {
                let _started = Instant::now();
                let _result = match _request.kind {
                    ProbeKind::HttpHead => {
                        _execute_http(_request.endpoint, _session.deadline).await
                    }
                };
                ProbeOutcome::Attempted {
                    request: _request,
                    elapsed: _started.elapsed(),
                    result: _result,
                }
            }
        };
    let _index = _target.probe_outcomes.len();
    _target.probe_outcomes.push(_outcome);
    &_target.probe_outcomes[_index]
}

#[cfg(test)]
#[path = "../../tests/assessment/execution.rs"]
mod tests;
