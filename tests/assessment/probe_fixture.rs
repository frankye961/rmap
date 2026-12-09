//! Shared completed-scan fixture for reservation and execution coordination tests.

use crate::assessment::session::start_probe_session;
use crate::mapper::service_information::map_tcp_service;
use crate::model::active_probe::{ProbeKind, ProbeRequest, ProbeSession};
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::http::{HttpHeaderEvidence, HttpProbeResult, HttpResponseEvidence};
use crate::model::{PortStatus, ScanMode, ScanResult};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, SystemTime};

pub(crate) fn fixture() -> (
    ProbeRequest,
    AssessmentSettings,
    TargetAssessment,
    ProbeSession,
) {
    let ip = Ipv4Addr::new(192, 0, 2, 10);
    let request = ProbeRequest {
        tool_call_id: None,
        endpoint: SocketAddrV4::new(ip, 9000),
        kind: ProbeKind::HttpHead,
        reason: "Investigate an unidentified open service".into(),
    };
    let settings = AssessmentSettings {
        method: ScanMode::Tcp,
        target_scope: vec![ip, Ipv4Addr::new(192, 0, 2, 11)],
        ports: vec![9000, 9001],
        timeout: Duration::from_secs(1),
        requested_concurrency: 2,
    };
    let target = TargetAssessment {
        target: ip,
        started_at: SystemTime::UNIX_EPOCH,
        finished_at: Some(SystemTime::UNIX_EPOCH),
        effective_concurrency: Some(2),
        results: settings
            .ports
            .iter()
            .map(|&port| ScanResult::new(port, ScanMode::Tcp, PortStatus::Open, Duration::ZERO))
            .collect(),
        error: None,
        probe_outcomes: Vec::new(),
        active_coverage: None,
    };
    let session = start_probe_session(ip, 2, Duration::from_secs(60)).unwrap();
    (request, settings, target, session)
}

pub(crate) fn http_fixture() -> HttpProbeResult {
    HttpProbeResult {
        information: map_tcp_service("http", Some("Fixture"), Some("1.0"), None),
        observation: Some("Server: Fixture/1.0".into()),
        response: HttpResponseEvidence {
            is_https: false,
            version: "HTTP/1.1".into(),
            status: 200,
            headers: vec![HttpHeaderEvidence {
                name: "server".into(),
                value: b"Fixture/1.0".to_vec(),
                truncated: false,
            }],
            headers_truncated: false,
        },
    }
}
