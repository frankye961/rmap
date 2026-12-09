//! Coverage state transitions preserve earlier measurements and visible gaps.
use crate::model::active_probe::{
    ActiveCoverage, ActiveProbeConfig, CoverageStatus, OpenPortCoverage, ProbeOutcome,
};
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::{PortStatus, ScanMode};
use std::collections::HashSet;

pub(super) fn update_coverage(
    target: &mut TargetAssessment,
    port: usize,
    latest: usize,
    previous: Option<usize>,
) {
    let response = |index| matches!(&target.probe_outcomes[index], ProbeOutcome::Attempted { result: Ok(value), .. } if value.error().is_none());
    let index = previous
        .filter(|&old| response(old) && !response(latest))
        .unwrap_or(latest);
    target.active_coverage.as_mut().unwrap().ports[port].status = CoverageStatus::Outcome { index };
}

pub(super) fn validate_target(
    settings: &AssessmentSettings,
    target: &TargetAssessment,
) -> Result<(), String> {
    if target.active_coverage.is_some() || !target.probe_outcomes.is_empty() {
        return Err("Active assessment already started for this target".into());
    }
    if !matches!(settings.method, ScanMode::Tcp | ScanMode::Syn)
        || target.finished_at.is_none()
        || target.error.is_some()
        || !settings.target_scope.contains(&target.target)
    {
        return Err(
            "Active assessment requires a completed in-scope TCP connect or SYN scan".into(),
        );
    }
    Ok(())
}

pub(super) fn coverage(
    config: ActiveProbeConfig,
    settings: &AssessmentSettings,
    target: &TargetAssessment,
) -> ActiveCoverage {
    let mut seen = HashSet::new();
    let ports = target
        .results
        .iter()
        .filter(|result| result.status == PortStatus::Open && result.transport == ScanMode::Tcp)
        .filter(|result| seen.insert(result.port))
        .map(|result| OpenPortCoverage {
            port: result.port,
            status: CoverageStatus::NotAttempted {
                reason: "AI has not completed a probe for this port".into(),
            },
        })
        .collect();
    ActiveCoverage {
        config,
        probe_timeout: settings.timeout,
        elapsed: None,
        ports,
        notice: None,
    }
}

pub(super) fn mark_pending(target: &mut TargetAssessment, batch: &[usize], reason: &str) {
    for &index in batch {
        let port = &mut target.active_coverage.as_mut().unwrap().ports[index];
        if matches!(port.status, CoverageStatus::NotAttempted { .. }) {
            port.status = CoverageStatus::NotAttempted {
                reason: reason.into(),
            };
        }
    }
}
pub(super) fn stop_pending(target: &mut TargetAssessment, reason: &str) {
    let coverage = target.active_coverage.as_mut().unwrap();
    coverage.notice = Some(reason.into());
    for port in &mut coverage.ports {
        if matches!(port.status, CoverageStatus::NotAttempted { .. }) {
            port.status = CoverageStatus::NotAttempted {
                reason: reason.into(),
            };
        }
    }
}
