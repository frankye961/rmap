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
        probe_outcomes: Vec::new(),
        active_coverage: None,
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

#[test]
fn results_table_shows_all_open_ports_in_collected_order_without_closed_or_uncertain_rows() {
    let report = render_summary(
        ScanMode::Tcp,
        &[
            PortStatus::Closed,
            PortStatus::Open,
            PortStatus::Filtered,
            PortStatus::Open,
        ],
    );

    let (_, results) = report.split_once("## Results\n\n").unwrap();
    assert!(results.contains(
        "| Port | Transport | Observed state | Identified service |\n\
         | --- | --- | --- | --- |\n\
         | 2 | TCP | open | Not identified |\n\
         | 4 | TCP | open | Not identified |\n"
    ));
    assert!(!results.contains("| 1 |"));
    assert!(!results.contains("| 3 |"));
    assert_eq!(report.matches("| Port | Transport |").count(), 1);
}

#[test]
fn empty_results_are_reported_without_inventing_port_rows() {
    let report = render_summary(ScanMode::Tcp, &[]);

    assert!(report.contains("## Results\n\nNo port observations were recorded.\n"));
    assert!(!report.contains("| Port | Transport |"));
}

#[test]
fn table_uses_response_identity_and_never_promotes_a_port_hint() {
    let mut result = ScanResult::new(1883, ScanMode::Tcp, PortStatus::Open, Duration::ZERO);
    let unidentified = super::render_results(std::slice::from_ref(&result));
    assert!(unidentified.contains("| 1883 | TCP | open | Not identified |"));
    assert!(!unidentified.contains("mqtt"));

    result.service = Some("ssh".into());
    let identified = super::render_results(std::slice::from_ref(&result));
    assert!(identified.contains("| 1883 | TCP | open | ssh |"));
    assert_eq!(result.service.as_deref(), Some("ssh"));
}

#[test]
fn raw_modes_never_promote_uncertainty_to_a_displayed_open_port() {
    for (method, status, label) in [
        (ScanMode::Syn, PortStatus::Open, "open"),
        (ScanMode::Ack, PortStatus::Unfiltered, "unfiltered"),
        (
            ScanMode::Fin,
            PortStatus::OpenOrFiltered,
            "open&#124;filtered",
        ),
        (ScanMode::Udp, PortStatus::Unknown, "undetermined"),
    ] {
        let result = ScanResult::new(443, method, status, Duration::ZERO);
        let report = super::render_results(&[result]);
        let transport = if method == ScanMode::Udp {
            "UDP"
        } else {
            "TCP"
        };
        if status == PortStatus::Open {
            assert!(report.contains(&format!("| 443 | {transport} | {label} | Not identified |")));
        } else {
            assert!(!report.contains("| 443 |"));
            assert!(report.contains("No confirmed-open ports were observed"));
            assert!(report.contains("does not establish that all tested ports are closed"));
        }
    }
}

#[test]
fn service_text_cannot_inject_table_rows_links_or_html() {
    let service = "ssh|fake\r\n<script>[link](https://example.invalid)*_`\\\u{1b}";
    let mut result = ScanResult::new(22, ScanMode::Tcp, PortStatus::Open, Duration::ZERO);
    result.service = Some(service.into());
    let row = super::render_result_row(&result);

    assert_eq!(row.lines().count(), 1);
    assert_eq!(row.matches('|').count(), 5);
    assert!(row.contains("ssh&#124;fake  &lt;script&gt;"));
    assert!(row.contains("\\[link\\]"));
    assert!(!row.contains('\r'));
    assert!(!row.contains('\u{1b}'));
    assert_eq!(result.service.as_deref(), Some(service));
}
