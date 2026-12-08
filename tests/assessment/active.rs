use super::{Execution, assess_target, assess_target_with, validate_plan};
use crate::assessment::execution::execute_probe_request_with;
use crate::assessment::probe_test_support::{fixture, http_fixture};
use crate::model::active_probe::{
    ActiveProbeConfig, CoverageStatus, ProbeKind, ProbeRequest, ProbeSession,
};
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::{PortStatus, ScanMode, ScanResult};
use std::cell::Cell;
use std::future::{Future, pending, poll_fn, ready};
use std::net::SocketAddrV4;
use std::task::Poll;
use std::time::Duration;

fn config(max_actions: usize) -> ActiveProbeConfig {
    ActiveProbeConfig {
        max_actions,
        session_timeout: Duration::from_secs(60),
    }
}
fn requests(endpoints: Vec<SocketAddrV4>) -> Vec<ProbeRequest> {
    endpoints
        .into_iter()
        .map(|endpoint| ProbeRequest {
            endpoint,
            kind: ProbeKind::HttpHead,
            reason: "Fixture HTTP responsiveness check".into(),
        })
        .collect()
}
fn execute<'a>(
    request: ProbeRequest,
    settings: &'a AssessmentSettings,
    target: &'a mut TargetAssessment,
    session: &'a mut ProbeSession,
) -> Execution<'a> {
    Box::pin(async move {
        execute_probe_request_with(request, settings, target, true, session, |_, _| {
            ready(Ok(http_fixture()))
        })
        .await;
    })
}

#[tokio::test]
async fn every_unique_open_tcp_port_including_identified_services_is_planned_and_recorded() {
    let (_, mut settings, mut target, _) = fixture();
    settings.ports = (1..=35).collect();
    target.results = settings
        .ports
        .iter()
        .map(|&port| {
            let mut result = ScanResult::new(port, ScanMode::Tcp, PortStatus::Open, Duration::ZERO);
            result.service = Some("ssh".into());
            result
        })
        .collect();
    target.results.push(ScanResult::new(
        1,
        ScanMode::Tcp,
        PortStatus::Open,
        Duration::ZERO,
    ));
    let original = format!("{:?}", target.results);
    let calls = Cell::new(0);
    assess_target_with(
        config(35),
        &settings,
        &mut target,
        |endpoints, _| {
            calls.set(calls.get() + 1);
            assert!(endpoints.len() <= crate::settings::ACTIVE_BATCH_SIZE);
            let mut proposed = requests(endpoints);
            proposed.reverse();
            ready(Ok(proposed))
        },
        execute,
    )
    .await
    .unwrap();
    assert_eq!(calls.get(), 3);
    assert_eq!(target.probe_outcomes.len(), 35);
    let coverage = target.active_coverage.as_ref().unwrap();
    assert_eq!(coverage.ports.len(), 35);
    assert!(
        coverage
            .ports
            .iter()
            .all(|port| matches!(port.status, CoverageStatus::Outcome { .. }))
    );
    assert!(coverage.elapsed.is_some());
    assert_eq!(format!("{:?}", target.results), original);
}

#[tokio::test]
async fn existing_http_evidence_is_reused_and_closed_or_uncertain_ports_are_not_scheduled() {
    let (_, settings, mut target, _) = fixture();
    target.results[0].http_response = Some(http_fixture().response);
    target.results[1].status = PortStatus::Closed;
    target.results.push(ScanResult::new(
        9002,
        ScanMode::Tcp,
        PortStatus::Filtered,
        Duration::ZERO,
    ));
    assess_target(
        config(2),
        &settings,
        &mut target,
        |_, _| -> std::future::Ready<Result<Vec<ProbeRequest>, String>> {
            panic!("No pending open TCP endpoint needs a duplicate request")
        },
    )
    .await
    .unwrap();
    assert!(target.probe_outcomes.is_empty());
    let coverage = target.active_coverage.as_ref().unwrap();
    assert_eq!(coverage.ports.len(), 1);
    assert!(matches!(
        coverage.ports[0].status,
        CoverageStatus::ExistingHttpResponse
    ));
}

#[tokio::test]
async fn budget_exhaustion_preserves_visible_unattempted_ports_instead_of_dropping_them() {
    let (_, settings, mut target, _) = fixture();
    assess_target_with(
        config(1),
        &settings,
        &mut target,
        |endpoints, _| ready(Ok(requests(endpoints))),
        execute,
    )
    .await
    .unwrap();
    let coverage = target.active_coverage.as_ref().unwrap();
    assert_eq!(coverage.ports.len(), 2);
    assert_eq!(target.probe_outcomes.len(), 1);
    assert!(matches!(
        coverage.ports[1].status,
        CoverageStatus::NotAttempted { .. }
    ));
    assert!(coverage.notice.as_ref().unwrap().contains("limit"));
}

#[tokio::test]
async fn invalid_or_missing_model_requests_execute_nothing_and_retain_scan_evidence() {
    let (_, settings, mut target, _) = fixture();
    let original = format!("{:?}", target.results);
    assess_target_with(
        config(2),
        &settings,
        &mut target,
        |endpoints, _| {
            let mut proposed = requests(endpoints);
            proposed.pop();
            ready(Ok(proposed))
        },
        |_, _, _, _| -> Execution<'_> { panic!("Incomplete model plan must never execute") },
    )
    .await
    .unwrap();
    assert!(target.probe_outcomes.is_empty());
    assert!(
        target
            .active_coverage
            .as_ref()
            .unwrap()
            .ports
            .iter()
            .all(|port| matches!(port.status, CoverageStatus::NotAttempted { .. }))
    );
    assert_eq!(format!("{:?}", target.results), original);
}

#[tokio::test(start_paused = true)]
async fn pending_planner_is_bounded_by_the_original_session_deadline() {
    let (_, settings, mut target, _) = fixture();
    tokio::time::timeout(
        Duration::from_secs(120),
        assess_target_with(
            config(2),
            &settings,
            &mut target,
            |_, _| pending::<Result<Vec<ProbeRequest>, String>>(),
            execute,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(target.probe_outcomes.is_empty());
    assert!(
        target
            .active_coverage
            .as_ref()
            .unwrap()
            .notice
            .as_ref()
            .unwrap()
            .contains("deadline")
    );
}

#[test]
fn planner_cannot_omit_duplicate_expand_scope_or_supply_unbounded_reasons() {
    let (request, _, _, _) = fixture();
    let endpoints = [request.endpoint];
    for mode in [0, 1, 2, 3] {
        let mut proposed = requests(endpoints.to_vec());
        match mode {
            0 => proposed.clear(),
            1 => proposed[0].endpoint.set_port(9002),
            2 => proposed[0].reason.clear(),
            _ => proposed[0].reason = "x".repeat(513),
        }
        assert!(validate_plan(proposed, &endpoints).is_err());
    }
    assert!(
        validate_plan(
            requests(vec![request.endpoint, request.endpoint]),
            &[
                request.endpoint,
                SocketAddrV4::new(*request.endpoint.ip(), 9001)
            ]
        )
        .is_err()
    );
}

#[tokio::test]
async fn interruption_remains_visible_and_cannot_reset_the_target_budget() {
    let (_, settings, mut target, _) = fixture();
    let mut operation = Box::pin(assess_target_with(
        config(2),
        &settings,
        &mut target,
        |endpoints, _| ready(Ok(requests(endpoints))),
        |request, settings, target, session| {
            Box::pin(async move {
                execute_probe_request_with(request, settings, target, true, session, |_, _| {
                    pending::<Result<crate::model::http::HttpProbeResult, String>>()
                })
                .await;
            })
        },
    ));
    poll_fn(|context| {
        assert!(operation.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(operation);
    let coverage = target.active_coverage.as_ref().unwrap();
    assert!(matches!(
        coverage.ports[0].status,
        CoverageStatus::InProgress
    ));
    assert!(matches!(
        coverage.ports[1].status,
        CoverageStatus::NotAttempted { .. }
    ));
    assert!(coverage.elapsed.is_none());
    assert!(target.probe_outcomes.is_empty());
    let error = assess_target(
        config(2),
        &settings,
        &mut target,
        |_, _| -> std::future::Ready<Result<Vec<ProbeRequest>, String>> {
            panic!("Interrupted assessments must not reset history")
        },
    )
    .await
    .unwrap_err();
    assert!(error.contains("already started"));
}
