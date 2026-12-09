//! Offline orchestration tests; successful and failed executor outcomes are fixtures, not scans.

use super::{execute_probe_request, execute_probe_request_with};
use crate::assessment::probe_test_support::{fixture, http_fixture};
use crate::model::PortStatus;
use crate::model::ScanMode;
use crate::model::active_probe::{ProbeKey, ProbeOutcome, ProbeRequest, ProbeSession};
use crate::model::active_probe::{ProbeKind, ProbeResponse};
use crate::model::assessment::TargetAssessment;
use std::cell::Cell;
use std::future::{Future, Ready, pending, poll_fn, ready};
use std::net::SocketAddrV4;
use std::task::Poll;
use std::time::{Duration, Instant};

fn never_execute(
    _: ProbeKind,
    _: SocketAddrV4,
    _: Instant,
) -> Ready<Result<ProbeResponse, String>> {
    panic!("A rejected proposal must not invoke the executor")
}

#[tokio::test]
async fn public_entry_point_rejects_disabled_active_mode_without_executing() {
    let (request, settings, mut target, mut session) = fixture();
    let endpoint = request.endpoint;
    let outcome = execute_probe_request(request, &settings, &mut target, false, &mut session).await;
    let ProbeOutcome::Rejected { request, reason } = outcome else {
        panic!("Disabled active mode must reject before execution")
    };
    assert_eq!(request.endpoint, endpoint);
    assert_eq!(reason, "Active probing disabled");
    assert_eq!(session.budget.action_used, 0);
    assert!(session.reserved_probes.is_empty());
    assert_eq!(target.probe_outcomes.len(), 1);
}

#[tokio::test]
async fn each_target_keeps_its_own_stored_history() {
    let (first_request, settings, mut first, mut first_session) = fixture();
    let (mut second_request, _, mut second, mut second_session) = fixture();
    second.target = settings.target_scope[1];
    second_request.endpoint.set_ip(second.target);
    second_session.target = second.target;
    execute_probe_request(
        first_request,
        &settings,
        &mut first,
        false,
        &mut first_session,
    )
    .await;
    execute_probe_request(
        second_request,
        &settings,
        &mut second,
        false,
        &mut second_session,
    )
    .await;
    for target in [&first, &second] {
        assert_eq!(target.probe_outcomes.len(), 1);
        let ProbeOutcome::Rejected { request, .. } = &target.probe_outcomes[0] else {
            panic!("Disabled proposals must be stored as rejections")
        };
        assert_eq!(*request.endpoint.ip(), target.target);
    }
}

type Mutation = fn(&mut ProbeRequest, &mut TargetAssessment, &mut ProbeSession);

#[tokio::test]
async fn reservation_rejections_preserve_state_and_never_reach_the_executor() {
    let cases: &[(Mutation, &str)] = &[
        (
            |request, _, _| request.endpoint.set_port(9002),
            "outside the selected port scope",
        ),
        (
            |_, target, _| target.results[0].status = PortStatus::Filtered,
            "No matching confirmed-open",
        ),
        (
            |_, target, _| target.error = Some("fixture target failure".into()),
            "Target scan failed",
        ),
        (
            |request, _, session| {
                session.reserved_probes.push(ProbeKey {
                    endpoint: request.endpoint,
                    kind: request.kind,
                });
                session.budget.action_used = 1;
            },
            "already been reserved",
        ),
        (
            |request, _, session| {
                let mut other = request.endpoint;
                other.set_port(9001);
                session.reserved_probes.push(ProbeKey {
                    endpoint: other,
                    kind: request.kind,
                });
                session.budget.max_actions = 1;
                session.budget.action_used = 1;
            },
            "Max actions reached",
        ),
        (
            |_, _, session| session.deadline = Instant::now() - Duration::from_secs(1),
            "deadline reached",
        ),
    ];
    for &(mutate, expected_reason) in cases {
        let (mut request, settings, mut target, mut session) = fixture();
        mutate(&mut request, &mut target, &mut session);
        let key = ProbeKey {
            endpoint: request.endpoint,
            kind: request.kind,
        };
        let explanation = request.reason.clone();
        let used = session.budget.action_used;
        let history = session.reserved_probes.clone();
        let deadline = session.deadline;
        let measurements = format!("{:?}", target.results);
        let outcome = execute_probe_request_with(
            request,
            &settings,
            &mut target,
            true,
            &mut session,
            never_execute,
        )
        .await;
        let ProbeOutcome::Rejected { request, reason } = outcome else {
            panic!("Expected rejection: {expected_reason}")
        };
        assert!(reason.contains(expected_reason), "{reason}");
        assert_eq!(request.endpoint, key.endpoint);
        assert_eq!(request.kind, key.kind);
        assert_eq!(request.reason, explanation);
        assert_eq!(session.budget.action_used, used);
        assert_eq!(session.reserved_probes, history);
        assert_eq!(session.deadline, deadline);
        assert_eq!(format!("{:?}", target.results), measurements);
        assert_eq!(target.probe_outcomes.len(), 1);
    }
}

#[tokio::test]
async fn successful_execution_retains_separate_evidence_and_passes_the_original_deadline() {
    for method in [ScanMode::Tcp, ScanMode::Syn] {
        let (request, mut settings, mut target, mut session) = fixture();
        settings.method = method;
        for result in &mut target.results {
            result.method = method;
        }
        let endpoint = request.endpoint;
        let kind = request.kind;
        let explanation = request.reason.clone();
        let measurements = format!("{:?}", target.results);
        let deadline = session.deadline;
        let response = http_fixture();
        let expected_response = response.response.clone();
        let calls = Cell::new(0);
        let started = Instant::now();
        let outcome = execute_probe_request_with(
            request,
            &settings,
            &mut target,
            true,
            &mut session,
            |kind, passed_endpoint, passed_deadline| {
                calls.set(calls.get() + 1);
                assert_eq!(kind, ProbeKind::HttpHead);
                assert_eq!(passed_endpoint, endpoint);
                assert_eq!(passed_deadline, deadline);
                ready(Ok(response.into()))
            },
        )
        .await;
        let total_elapsed = started.elapsed();
        let ProbeOutcome::Attempted {
            request,
            elapsed,
            result,
        } = outcome
        else {
            panic!("Eligible request must produce an attempted outcome")
        };
        assert_eq!(request.endpoint, endpoint);
        assert_eq!(request.reason, explanation);
        assert!(*elapsed <= total_elapsed);
        let ProbeResponse::Http(result) = result.as_ref().unwrap() else {
            panic!("Expected HTTP evidence")
        };
        assert_eq!(result.response, expected_response);
        assert_eq!(result.information.service.as_deref(), Some("http"));
        assert_eq!(result.observation.as_deref(), Some("Server: Fixture/1.0"));
        assert_eq!(calls.get(), 1);
        assert_eq!(session.budget.action_used, 1);
        assert_eq!(session.reserved_probes, vec![ProbeKey { endpoint, kind }]);
        assert_eq!(session.deadline, deadline);
        assert_eq!(format!("{:?}", target.results), measurements);
        assert_eq!(target.probe_outcomes.len(), 1);
    }
}

#[tokio::test]
async fn failed_execution_keeps_its_attempt_and_cannot_be_retried_with_a_new_reason() {
    for failure in [
        "HTTP probe session deadline reached",
        "HTTP HEAD request failed: fixture connection failure",
    ] {
        let (request, settings, mut target, mut session) = fixture();
        let measurements = format!("{:?}", target.results);
        let outcome = execute_probe_request_with(
            request,
            &settings,
            &mut target,
            true,
            &mut session,
            |_, _, _| ready(Err(failure.to_string())),
        )
        .await;
        let ProbeOutcome::Attempted {
            request, result, ..
        } = outcome
        else {
            panic!("Executor failures must retain an attempted outcome")
        };
        assert_eq!(result.as_ref().unwrap_err(), failure);
        let retry_request = ProbeRequest {
            tool_call_id: None,
            endpoint: request.endpoint,
            kind: request.kind,
            reason: "Try again with a different explanation".into(),
        };
        let retry = execute_probe_request_with(
            retry_request,
            &settings,
            &mut target,
            true,
            &mut session,
            never_execute,
        )
        .await;
        let ProbeOutcome::Rejected { reason, .. } = retry else {
            panic!("Failed attempts must not refund their reservation")
        };
        assert!(reason.contains("already been reserved"));
        assert_eq!(session.budget.action_used, 1);
        assert_eq!(session.reserved_probes.len(), 1);
        assert_eq!(format!("{:?}", target.results), measurements);
        assert_eq!(target.probe_outcomes.len(), 2);
        assert!(matches!(
            target.probe_outcomes[0],
            ProbeOutcome::Attempted { .. }
        ));
        assert!(matches!(
            target.probe_outcomes[1],
            ProbeOutcome::Rejected { .. }
        ));
    }
}

#[tokio::test]
async fn cancellation_keeps_the_reservation_without_inventing_a_completed_outcome() {
    let (request, settings, mut target, mut session) = fixture();
    let key = ProbeKey {
        endpoint: request.endpoint,
        kind: request.kind,
    };
    let deadline = session.deadline;
    let calls = Cell::new(0);
    let mut operation = Box::pin(execute_probe_request_with(
        request,
        &settings,
        &mut target,
        true,
        &mut session,
        |_, _, _| {
            calls.set(calls.get() + 1);
            pending::<Result<ProbeResponse, String>>()
        },
    ));
    // Poll once until the injected executor waits, then simulate caller cancellation.
    poll_fn(|context| {
        assert!(operation.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(operation);
    assert_eq!(calls.get(), 1);
    assert_eq!(session.budget.action_used, 1);
    assert_eq!(session.reserved_probes, vec![key]);
    assert_eq!(session.deadline, deadline);
    assert_eq!(target.results[0].status, PortStatus::Open);
    assert!(target.probe_outcomes.is_empty());
}
