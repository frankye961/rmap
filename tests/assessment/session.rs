//! Reservation-only fixtures: no sockets, sleeps, AI, or environment configuration.

use super::{reserve_probe_request, reserve_probe_request_with_clock, start_probe_session};
use crate::assessment::probe_test_support::fixture;
use crate::model::active_probe::{ProbeKey, ProbeSession};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

fn assert_rejection_leaves_session_unchanged(
    session: &mut ProbeSession,
    operation: impl FnOnce(&mut ProbeSession) -> Result<(), String>,
    reason: &str,
) {
    let before = (
        session.target,
        session.budget.max_actions,
        session.budget.action_used,
        session.reserved_probes.clone(),
        session.deadline,
    );
    let error = operation(session).unwrap_err();
    assert!(error.contains(reason), "unexpected rejection: {error}");
    assert_eq!(
        before,
        (
            session.target,
            session.budget.max_actions,
            session.budget.action_used,
            session.reserved_probes.clone(),
            session.deadline,
        )
    );
}

#[test]
fn initialization_sets_one_target_and_one_monotonic_deadline() {
    let ip = Ipv4Addr::new(192, 0, 2, 10);
    let timeout = Duration::from_secs(60);
    let before = Instant::now();
    let session = start_probe_session(ip, 2, timeout).unwrap();
    let after = Instant::now();
    assert_eq!(session.target, ip);
    assert_eq!(session.budget.max_actions, 2);
    assert_eq!(session.budget.action_used, 0);
    assert!(session.reserved_probes.is_empty());
    assert!(session.deadline >= before + timeout);
    assert!(session.deadline <= after + timeout);
}

#[test]
fn invalid_limits_and_unrepresentable_deadlines_are_rejected_without_panicking() {
    let ip = Ipv4Addr::new(192, 0, 2, 10);
    for (limit, timeout, reason) in [
        (0, Duration::from_secs(1), "action limit"),
        (1, Duration::ZERO, "timeout must be greater than zero"),
        (1, Duration::MAX, "clock range"),
    ] {
        let error = start_probe_session(ip, limit, timeout)
            .err()
            .expect("invalid limits must fail");
        assert!(error.contains(reason), "{error}");
    }
}

#[test]
fn successful_reservation_records_key_and_budget_without_changing_measurements_or_deadline() {
    let (request, settings, target, mut session) = fixture();
    let deadline = session.deadline;
    let measurements = format!("{target:?}");
    reserve_probe_request(&request, &settings, &target, true, &mut session).unwrap();
    assert_eq!(session.budget.action_used, 1);
    assert_eq!(
        session.reserved_probes,
        vec![ProbeKey {
            endpoint: request.endpoint,
            kind: request.kind,
        }]
    );
    assert_eq!(session.deadline, deadline);
    assert_eq!(format!("{target:?}"), measurements);
}

#[test]
fn rewording_a_request_does_not_bypass_duplicate_prevention() {
    let (mut request, settings, target, mut session) = fixture();
    let now = session.deadline - Duration::from_secs(1);
    reserve_probe_request_with_clock(&request, &settings, &target, true, &mut session, || now)
        .unwrap();
    request.reason = "Try again with a different explanation".into();
    assert_rejection_leaves_session_unchanged(
        &mut session,
        |session| {
            reserve_probe_request_with_clock(&request, &settings, &target, true, session, || now)
        },
        "already been reserved",
    );
}

#[test]
fn distinct_ports_share_the_same_budget_and_exhaustion_does_not_record_another_key() {
    let (mut request, settings, target, mut session) = fixture();
    let now = session.deadline - Duration::from_secs(1);
    session.budget.max_actions = 1;
    reserve_probe_request_with_clock(&request, &settings, &target, true, &mut session, || now)
        .unwrap();
    request.endpoint.set_port(9001);
    assert_rejection_leaves_session_unchanged(
        &mut session,
        |session| {
            reserve_probe_request_with_clock(&request, &settings, &target, true, session, || now)
        },
        "Max actions reached",
    );
}

#[test]
fn distinct_eligible_operations_can_be_reserved_before_the_limit() {
    let (mut request, settings, target, mut session) = fixture();
    let deadline = session.deadline;
    let now = deadline - Duration::from_secs(1);
    for port in [9000, 9001] {
        request.endpoint.set_port(port);
        reserve_probe_request_with_clock(&request, &settings, &target, true, &mut session, || now)
            .unwrap();
    }
    assert_eq!(session.budget.action_used, 2);
    assert_eq!(session.reserved_probes.len(), 2);
    assert_eq!(session.deadline, deadline);
}

#[test]
fn base_validation_rejections_cannot_consume_session_resources() {
    for case in ["disabled", "outside scope", "failed target"] {
        let (mut request, settings, mut target, mut session) = fixture();
        let now = session.deadline - Duration::from_secs(1);
        let reason = match case {
            "disabled" => "Active probing disabled",
            "outside scope" => {
                request.endpoint.set_port(9002);
                "outside the selected port scope"
            }
            _ => {
                target.error = Some("fixture failure".into());
                "Target scan failed"
            }
        };
        assert_rejection_leaves_session_unchanged(
            &mut session,
            |session| {
                reserve_probe_request_with_clock(
                    &request,
                    &settings,
                    &target,
                    case != "disabled",
                    session,
                    || now,
                )
            },
            reason,
        );
    }
}

#[test]
fn another_selected_target_cannot_reuse_the_session() {
    let (mut request, settings, mut target, mut session) = fixture();
    request.endpoint.set_ip(settings.target_scope[1]);
    target.target = settings.target_scope[1];
    let now = session.deadline - Duration::from_secs(1);
    assert_rejection_leaves_session_unchanged(
        &mut session,
        |session| {
            reserve_probe_request_with_clock(&request, &settings, &target, true, session, || now)
        },
        "another target",
    );
}

#[test]
fn inconsistent_bookkeeping_is_rejected_without_repairing_or_spending_it() {
    for history_only in [false, true] {
        let (request, settings, target, mut session) = fixture();
        if history_only {
            session.reserved_probes.push(ProbeKey {
                endpoint: request.endpoint,
                kind: request.kind,
            });
        } else {
            session.budget.action_used = 1;
        }
        let now = session.deadline - Duration::from_secs(1);
        assert_rejection_leaves_session_unchanged(
            &mut session,
            |session| {
                reserve_probe_request_with_clock(
                    &request,
                    &settings,
                    &target,
                    true,
                    session,
                    || now,
                )
            },
            "history disagree",
        );
    }
}

#[test]
fn deadline_is_exclusive_and_never_renewed_by_a_request() {
    for offset in [Duration::ZERO, Duration::from_secs(1)] {
        let (request, settings, target, mut session) = fixture();
        let now = session.deadline + offset;
        assert_rejection_leaves_session_unchanged(
            &mut session,
            |session| {
                reserve_probe_request_with_clock(
                    &request,
                    &settings,
                    &target,
                    true,
                    session,
                    || now,
                )
            },
            "deadline reached",
        );
    }
    let (request, settings, target, mut session) = fixture();
    let now = session.deadline - Duration::from_nanos(1);
    reserve_probe_request_with_clock(&request, &settings, &target, true, &mut session, || now)
        .unwrap();
}

#[test]
fn independent_sessions_do_not_share_budget_or_history() {
    let (request, settings, target, mut first) = fixture();
    let mut second = start_probe_session(target.target, 1, Duration::from_secs(60)).unwrap();
    for session in [&mut first, &mut second] {
        let now = session.deadline - Duration::from_secs(1);
        reserve_probe_request_with_clock(&request, &settings, &target, true, session, || now)
            .unwrap();
        assert_eq!(session.budget.action_used, 1);
        assert_eq!(session.reserved_probes.len(), 1);
    }
}
