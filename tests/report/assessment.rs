use super::render_target_assessment;
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::{PortStatus, ScanMode, ScanResult};
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

fn render_summary(method: ScanMode, statuses: &[PortStatus]) -> String {
    let address = Ipv4Addr::new(192, 0, 2, 10);
    let ports: Vec<u16> = (1..=statuses.len() as u16).collect();
    let settings = AssessmentSettings {
        method,
        target_scope: vec![address],
        ports: ports.clone(),
        timeout: Duration::from_secs(1),
        requested_concurrency: 256,
    };
    let target = TargetAssessment {
        target: address,
        started_at: SystemTime::UNIX_EPOCH,
        finished_at: Some(SystemTime::UNIX_EPOCH),
        effective_concurrency: Some(2),
        results: ports
            .into_iter()
            .zip(statuses)
            .map(|(port, &status)| ScanResult::new(port, method, status, Duration::ZERO))
            .collect(),
        error: None,
    };
    render_target_assessment("fixture-run", "test-version", &settings, &target)
}

#[test]
fn summary_counts_all_observations_including_non_open_states() {
    let report = render_summary(
        ScanMode::Tcp,
        &[
            PortStatus::Open,
            PortStatus::Closed,
            PortStatus::Filtered,
            PortStatus::OpenOrFiltered,
            PortStatus::Unknown,
            PortStatus::Unfiltered,
        ],
    );

    assert!(report.contains("**Ports tested:** 6\n"));
    assert!(report.contains("**Ports observed open:** 1\n"));
    assert!(report.contains("does not by itself establish a security vulnerability"));
}

#[test]
fn uncertain_or_unfiltered_observations_do_not_establish_open_ports() {
    for (method, statuses) in [
        (
            ScanMode::Ack,
            vec![PortStatus::Unfiltered, PortStatus::Filtered],
        ),
        (ScanMode::Fin, vec![PortStatus::OpenOrFiltered]),
        (ScanMode::Udp, vec![PortStatus::OpenOrFiltered]),
        (ScanMode::Tcp, vec![]),
    ] {
        let report = render_summary(method, &statuses);
        assert!(report.contains(&format!("**Ports tested:** {}\n", statuses.len())));
        assert!(report.contains("**Ports observed open:** 0\n"));
        assert!(!report.contains("No open ports"));
    }
}
