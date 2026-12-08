//! Account for every observed-open TCP port while executing bounded AI proposals.

use super::{execution::execute_probe_request, session::start_probe_session};
use crate::model::active_probe::{
    ActiveCoverage, ActiveProbeConfig, CoverageStatus, OpenPortCoverage, ProbeRequest,
};
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::{PortStatus, ScanMode};
use crate::settings::{ACTIVE_BATCH_SIZE, MAX_PROBE_REASON_CHARS};
use std::collections::HashSet;
use std::future::Future;
use std::net::SocketAddrV4;
use std::time::Instant;

pub async fn assess_target<F>(
    config: ActiveProbeConfig,
    settings: &AssessmentSettings,
    target: &mut TargetAssessment,
    planner: impl FnMut(Vec<SocketAddrV4>, Instant) -> F,
) -> Result<(), String>
where
    F: Future<Output = Result<Vec<ProbeRequest>, String>>,
{
    assess_target_with(
        config,
        settings,
        target,
        planner,
        |request, settings, target, session| {
            Box::pin(async move {
                execute_probe_request(request, settings, target, true, session).await;
            })
        },
    )
    .await
}

type Execution<'a> = std::pin::Pin<Box<dyn Future<Output = ()> + 'a>>;

/// Inject an executor in tests without weakening the native scope and reservation path in production.
async fn assess_target_with<F>(
    config: ActiveProbeConfig,
    settings: &AssessmentSettings,
    target: &mut TargetAssessment,
    mut planner: impl FnMut(Vec<SocketAddrV4>, Instant) -> F,
    mut execute: impl for<'a> FnMut(
        ProbeRequest,
        &'a AssessmentSettings,
        &'a mut TargetAssessment,
        &'a mut crate::model::active_probe::ProbeSession,
    ) -> Execution<'a>,
) -> Result<(), String>
where
    F: Future<Output = Result<Vec<ProbeRequest>, String>>,
{
    validate_target(settings, target)?;
    let started = Instant::now();
    let mut session =
        start_probe_session(target.target, config.max_actions, config.session_timeout)?;
    target.active_coverage = Some(coverage(config, settings, target));
    let pending: Vec<_> = target
        .active_coverage
        .as_ref()
        .unwrap()
        .ports
        .iter()
        .enumerate()
        .filter_map(|(index, port)| {
            matches!(port.status, CoverageStatus::NotAttempted { .. }).then_some(index)
        })
        .collect();
    let mut planned = 0;
    for batch in pending.chunks(ACTIVE_BATCH_SIZE) {
        if Instant::now() >= session.deadline
            || planned >= config.max_actions
            || session.budget.action_used >= session.budget.max_actions
        {
            stop_pending(target, "Active session deadline or action limit reached");
            break;
        }
        let remaining = config.max_actions - planned;
        let selected = &batch[..batch.len().min(remaining)];
        planned += selected.len();
        if let Err(error) = run_batch(
            selected,
            settings,
            target,
            &mut session,
            &mut planner,
            &mut execute,
        )
        .await
        {
            stop_pending(target, &error);
            break;
        }
        if selected.len() < batch.len() {
            stop_pending(target, "Active action limit reached");
            break;
        }
    }
    target.active_coverage.as_mut().unwrap().elapsed = Some(started.elapsed());
    Ok(())
}

fn validate_target(settings: &AssessmentSettings, target: &TargetAssessment) -> Result<(), String> {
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

async fn run_batch<F>(
    selected: &[usize],
    settings: &AssessmentSettings,
    target: &mut TargetAssessment,
    session: &mut crate::model::active_probe::ProbeSession,
    planner: &mut impl FnMut(Vec<SocketAddrV4>, Instant) -> F,
    execute: &mut impl for<'a> FnMut(
        ProbeRequest,
        &'a AssessmentSettings,
        &'a mut TargetAssessment,
        &'a mut crate::model::active_probe::ProbeSession,
    ) -> Execution<'a>,
) -> Result<(), String>
where
    F: Future<Output = Result<Vec<ProbeRequest>, String>>,
{
    let endpoints: Vec<_> = selected
        .iter()
        .map(|&index| {
            SocketAddrV4::new(
                target.target,
                target.active_coverage.as_ref().unwrap().ports[index].port,
            )
        })
        .collect();
    let requests = tokio::time::timeout_at(
        tokio::time::Instant::from_std(session.deadline),
        planner(endpoints.clone(), session.deadline),
    )
    .await
    .map_err(|_| "AI probe planning exceeded the active session deadline".to_string())??;
    for (index, request) in selected
        .iter()
        .copied()
        .zip(validate_plan(requests, &endpoints)?)
    {
        if Instant::now() >= session.deadline
            || session.budget.action_used >= session.budget.max_actions
        {
            return Err("Active session deadline or action limit reached".into());
        }
        target.active_coverage.as_mut().unwrap().ports[index].status = CoverageStatus::InProgress;
        let outcome_index = target.probe_outcomes.len();
        execute(request, settings, target, session).await;
        if target.probe_outcomes.len() != outcome_index + 1 {
            return Err("Executor returned without recording exactly one outcome".into());
        }
        target.active_coverage.as_mut().unwrap().ports[index].status = CoverageStatus::Outcome {
            index: outcome_index,
        };
    }
    Ok(())
}

fn coverage(
    config: ActiveProbeConfig,
    settings: &AssessmentSettings,
    target: &TargetAssessment,
) -> ActiveCoverage {
    let mut seen = HashSet::new();
    let existing: HashSet<_> = target
        .results
        .iter()
        .filter(|result| {
            result.status == PortStatus::Open
                && result.transport == ScanMode::Tcp
                && result.method == settings.method
                && result.http_response.is_some()
        })
        .map(|result| result.port)
        .collect();
    let ports = target
        .results
        .iter()
        .filter(|result| result.status == PortStatus::Open && result.transport == ScanMode::Tcp)
        .filter(|result| seen.insert(result.port))
        .map(|result| OpenPortCoverage {
            port: result.port,
            status: if existing.contains(&result.port) {
                CoverageStatus::ExistingHttpResponse
            } else {
                CoverageStatus::NotAttempted {
                    reason: "Not scheduled; active session incomplete".into(),
                }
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

fn stop_pending(target: &mut TargetAssessment, reason: &str) {
    let coverage = target.active_coverage.as_mut().unwrap();
    coverage.notice = Some(reason.to_string());
    for port in &mut coverage.ports {
        if matches!(port.status, CoverageStatus::NotAttempted { .. }) {
            port.status = CoverageStatus::NotAttempted {
                reason: reason.into(),
            };
        }
    }
}

/// Require a complete, exact batch; reorder requests by trusted endpoint order.
pub(crate) fn validate_plan(
    mut requests: Vec<ProbeRequest>,
    endpoints: &[SocketAddrV4],
) -> Result<Vec<ProbeRequest>, String> {
    if requests.len() != endpoints.len() {
        return Err("AI plan did not contain exactly one request per supplied endpoint".into());
    }
    let mut ordered = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let Some(index) = requests
            .iter()
            .position(|request| request.endpoint == *endpoint)
        else {
            return Err(
                "AI plan omitted an endpoint, repeated one, or requested another endpoint".into(),
            );
        };
        let request = requests.remove(index);
        if request.reason.trim().is_empty()
            || request.reason.chars().count() > MAX_PROBE_REASON_CHARS
        {
            return Err(format!(
                "AI probe reasons must contain 1 to {MAX_PROBE_REASON_CHARS} characters"
            ));
        }
        ordered.push(request);
    }
    Ok(ordered)
}

#[cfg(test)]
#[path = "../../tests/assessment/active.rs"]
mod tests;
