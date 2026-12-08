//! Session reservation coordinates eligibility, duplicate history, and budget without executing probes.

use super::budget::reserve_probe_action;
use super::validation::validate_probe_request;
use crate::model::active_probe::{ProbeBudget, ProbeKey, ProbeRequest, ProbeSession};
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Initialize trusted limits once per target, before accepting any proposals.
pub fn start_probe_session(
    _target: Ipv4Addr,
    _max_actions: usize,
    _timeout: Duration,
) -> Result<ProbeSession, String> {
    if _max_actions == 0 {
        return Err("Probe session action limit must be greater than zero".into());
    }
    if _timeout.is_zero() {
        return Err("Probe session timeout must be greater than zero".into());
    }
    let _deadline = Instant::now()
        .checked_add(_timeout)
        .ok_or("Probe session timeout exceeds the monotonic clock range")?;
    Ok(ProbeSession {
        target: _target,
        budget: ProbeBudget {
            max_actions: _max_actions,
            action_used: 0,
        },
        reserved_probes: Vec::new(),
        deadline: _deadline,
    })
}

/// Validate a proposal and reserve its budget/key in the existing target session.
/// Rejections leave state unchanged. Later execution failure must not refund reservations.
/// The executor must also enforce this session's deadline during I/O.
pub fn reserve_probe_request(
    _request: &ProbeRequest,
    _settings: &AssessmentSettings,
    _target: &TargetAssessment,
    _active_enabled: bool,
    _session: &mut ProbeSession,
) -> Result<(), String> {
    reserve_probe_request_with_clock(
        _request,
        _settings,
        _target,
        _active_enabled,
        _session,
        Instant::now,
    )
}

fn reserve_probe_request_with_clock(
    _request: &ProbeRequest,
    _settings: &AssessmentSettings,
    _target: &TargetAssessment,
    _active_enabled: bool,
    _session: &mut ProbeSession,
    _now: impl FnOnce() -> Instant,
) -> Result<(), String> {
    validate_probe_request(_request, _settings, _target, _active_enabled)?;
    if _session.target != *_request.endpoint.ip() {
        return Err("Probe session belongs to another target".into());
    }
    if _session.budget.action_used != _session.reserved_probes.len() {
        return Err("Probe session budget and reservation history disagree".into());
    }
    let _key = ProbeKey {
        endpoint: _request.endpoint,
        kind: _request.kind,
    };
    if _session.reserved_probes.contains(&_key) {
        return Err("This probe has already been reserved for the endpoint".into());
    }
    if _now() >= _session.deadline {
        return Err("Probe session deadline reached".into());
    }
    reserve_probe_action(&mut _session.budget)?;
    _session.reserved_probes.push(_key);
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/assessment/session.rs"]
mod tests;
