//! Eligibility decision-table fixtures; no probes, sockets, model calls, or environment configuration.

use super::validate_probe_request;
use crate::model::active_probe::{ProbeKind, ProbeRequest};
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::{PortStatus, ScanMode, ScanResult};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, SystemTime};

fn fixture() -> (ProbeRequest, AssessmentSettings, TargetAssessment) {
    let ip = Ipv4Addr::new(192, 0, 2, 10);
    let request = ProbeRequest {
        endpoint: SocketAddrV4::new(ip, 9000),
        kind: ProbeKind::HttpHead,
        reason: "Investigate an unidentified open service".into(),
    };
    let settings = AssessmentSettings {
        method: ScanMode::Tcp,
        target_scope: vec![ip, Ipv4Addr::new(192, 0, 2, 11)],
        ports: vec![22, 9000],
        timeout: Duration::from_secs(1),
        requested_concurrency: 2,
    };
    let target = TargetAssessment {
        target: ip,
        started_at: SystemTime::UNIX_EPOCH,
        finished_at: Some(SystemTime::UNIX_EPOCH),
        effective_concurrency: Some(2),
        results: vec![ScanResult::new(
            9000,
            ScanMode::Tcp,
            PortStatus::Open,
            Duration::ZERO,
        )],
        error: None,
    };
    (request, settings, target)
}

#[test]
fn disabled_active_mode_rejects_an_otherwise_eligible_request() {
    let (request, settings, target) = fixture();
    assert_eq!(
        validate_probe_request(&request, &settings, &target, false).unwrap_err(),
        "Active probing disabled",
    );
}

#[test]
fn base_checks_accept_confirmed_open_tcp_and_syn_without_requiring_identification() {
    for method in [ScanMode::Tcp, ScanMode::Syn] {
        let (request, mut settings, mut target) = fixture();
        settings.method = method;
        target.results[0].method = method;
        // A subsequent identification failure must not erase the established open state.
        target.results[0].observation = Some("fixture banner read timed out".into());
        target.results[0].error = Some("fixture identification failed".into());
        assert!(target.results[0].service.is_none());
        assert!(validate_probe_request(&request, &settings, &target, true).is_ok());
        assert_eq!(target.results[0].status, PortStatus::Open);
    }
}

type Mutation = fn(&mut ProbeRequest, &mut AssessmentSettings, &mut TargetAssessment);

#[test]
fn scope_and_target_completion_decision_table_rejects_ineligible_requests() {
    let cases: &[(&str, Mutation, &str)] = &[
        (
            "IP not selected",
            |request, _, _| request.endpoint.set_ip(Ipv4Addr::new(192, 0, 2, 12)),
            "outside the selected target scope",
        ),
        (
            "port zero even if manually inserted into scope",
            |request, settings, _| {
                request.endpoint.set_port(0);
                settings.ports.push(0);
            },
            "greater than zero",
        ),
        (
            "open but unselected port",
            |request, _, target| {
                request.endpoint.set_port(9001);
                target.results[0].port = 9001;
            },
            "outside the selected port scope",
        ),
        (
            "different selected host's evidence",
            |request, _, _| request.endpoint.set_ip(Ipv4Addr::new(192, 0, 2, 11)),
            "does not match the requested IP",
        ),
        (
            "unfinished scan",
            |_, _, target| target.finished_at = None,
            "has not finished",
        ),
        (
            "failed scan with partial open result",
            |_, _, target| target.error = Some("fixture partial batch".into()),
            "Target scan failed",
        ),
        (
            "unprobed port",
            |_, _, target| target.results.clear(),
            "No matching confirmed-open",
        ),
        (
            "another port's open result",
            |_, _, target| target.results[0].port = 22,
            "No matching confirmed-open",
        ),
        (
            "wrong transport in observation",
            |_, _, target| target.results[0].transport = ScanMode::Udp,
            "No matching confirmed-open",
        ),
        (
            "wrong scan method in observation",
            |_, _, target| target.results[0].method = ScanMode::Syn,
            "No matching confirmed-open",
        ),
    ];
    for &(name, mutate, reason) in cases {
        let (mut request, mut settings, mut target) = fixture();
        mutate(&mut request, &mut settings, &mut target);
        let error = validate_probe_request(&request, &settings, &target, true).unwrap_err();
        assert!(error.contains(reason), "{name}: {error}");
    }
}

#[test]
fn non_open_states_never_qualify_as_tcp_service_evidence() {
    for state in [
        PortStatus::Closed,
        PortStatus::Filtered,
        PortStatus::OpenOrFiltered,
        PortStatus::Unknown,
        PortStatus::Unfiltered,
    ] {
        let (request, settings, mut target) = fixture();
        target.results[0].status = state;
        assert!(
            validate_probe_request(&request, &settings, &target, true).is_err(),
            "accepted {state:?}"
        );
    }
}

#[test]
fn udp_ack_and_fin_do_not_establish_open_tcp_evidence_even_if_state_is_inconsistent() {
    for method in [ScanMode::Udp, ScanMode::Ack, ScanMode::Fin] {
        let (request, mut settings, mut target) = fixture();
        settings.method = method;
        target.results[0] = ScanResult::new(9000, method, PortStatus::Open, Duration::ZERO);
        let error = validate_probe_request(&request, &settings, &target, true).unwrap_err();
        assert!(error.contains("TCP connect or SYN evidence"));
    }
}
