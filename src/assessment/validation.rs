use crate::model::active_probe::{ProbeKind, ProbeRequest};
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::{PortStatus, ScanMode};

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
    match _request.kind {
        ProbeKind::HttpHead => validate_http_head_evidence(_request, _settings, _target),
    }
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

fn validate_http_head_evidence(
    _request: &ProbeRequest,
    _settings: &AssessmentSettings,
    _target: &TargetAssessment,
) -> Result<(), String> {
    if !matches!(_settings.method, ScanMode::Tcp | ScanMode::Syn) {
        return Err("HTTP HEAD requires confirmed-open TCP connect or SYN evidence".into());
    }
    let mut _matching = _target.results.iter().filter(|result| {
        result.port == _request.endpoint.port()
            && result.transport == ScanMode::Tcp
            && result.method == _settings.method
            && result.status == PortStatus::Open
    });
    let Some(_first) = _matching.next() else {
        return Err("No matching confirmed-open TCP observation for the requested port".into());
    };
    if std::iter::once(_first).chain(_matching).any(|result| {
        result
            .http_response
            .as_ref()
            .is_some_and(|response| !response.is_https)
    }) {
        return Err(
            "A completed plain HTTP HEAD response is already recorded for this port".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/assessment/validation.rs"]
mod tests;
