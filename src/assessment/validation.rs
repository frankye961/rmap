use crate::model::active_probe::ProbeRequest;
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::{PortStatus, ScanMode};
use crate::settings::MAX_PROBE_REASON_CHARS;

/// Check explicit opt-in, requested scope, and completed open-TCP evidence without changing them.
/// Active-mode permission comes from trusted application settings, not the model or `--ai` alone.
/// Passing these base checks does not reserve a budget or prevent repeated actions.
pub fn validate_probe_request(
    _request: &ProbeRequest,
    _settings: &AssessmentSettings,
    _target: &TargetAssessment,
    _active_enabled: bool,
) -> Result<(), String> {
    if !_active_enabled {
        return Err("Active probing disabled".to_string());
    }
    validate_scope(_request, _settings)?;
    validate_target(_request, _target)?;
    if _request.reason.trim().is_empty() || _request.reason.chars().count() > MAX_PROBE_REASON_CHARS
    {
        return Err(format!(
            "Probe reason must contain 1 to {MAX_PROBE_REASON_CHARS} characters"
        ));
    }
    validate_tcp_evidence(_request, _settings, _target)
}

fn validate_scope(_request: &ProbeRequest, _settings: &AssessmentSettings) -> Result<(), String> {
    if !_settings.target_scope.contains(_request.endpoint.ip()) {
        return Err("Requested IP is outside the selected target scope".into());
    }
    let _port = _request.endpoint.port();
    if _port == 0 {
        return Err("Requested port must be greater than zero".into());
    }
    if !_settings.ports.contains(&_port) {
        return Err("Requested port is outside the selected port scope".into());
    }
    Ok(())
}

fn validate_target(_request: &ProbeRequest, _target: &TargetAssessment) -> Result<(), String> {
    if _target.target != *_request.endpoint.ip() {
        return Err("Target assessment does not match the requested IP".into());
    }
    if _target.finished_at.is_none() {
        return Err("Target scan has not finished".into());
    }
    if _target.error.is_some() {
        return Err("Target scan failed; partial observations do not qualify for probing".into());
    }
    Ok(())
}

fn validate_tcp_evidence(
    _request: &ProbeRequest,
    _settings: &AssessmentSettings,
    _target: &TargetAssessment,
) -> Result<(), String> {
    if !matches!(_settings.method, ScanMode::Tcp | ScanMode::Syn) {
        return Err("Follow-up probes require confirmed-open TCP connect or SYN evidence".into());
    }
    let _matching = _target.results.iter().any(|result| {
        result.port == _request.endpoint.port()
            && result.transport == ScanMode::Tcp
            && result.method == _settings.method
            && result.status == PortStatus::Open
    });
    if !_matching {
        return Err("No matching confirmed-open TCP observation for the requested port".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/assessment/validation.rs"]
mod tests;
