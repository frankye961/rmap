use super::render_markdown;
use crate::assessment::probe_test_support::{fixture, http_fixture};
use crate::model::active_probe::{
    ActiveCoverage, ActiveProbeConfig, CoverageStatus, OpenPortCoverage, ProbeOutcome,
};
use std::time::Duration;

#[test]
fn coverage_reports_every_open_endpoint_and_gaps_without_claiming_service_safety() {
    let (_, _, mut target, _) = fixture();
    assert!(render_markdown(&target).is_empty());
    target.probe_outcomes.push(ProbeOutcome::Attempted {
        request: crate::assessment::probe_test_support::fixture().0,
        elapsed: Duration::ZERO,
        result: Ok(http_fixture().into()),
    });
    target.active_coverage = Some(ActiveCoverage {
        config: ActiveProbeConfig {
            max_actions: 1,
            session_timeout: Duration::from_secs(1),
        },
        probe_timeout: Duration::from_millis(100),
        elapsed: None,
        notice: Some("Model failure <script>\n| injected".into()),
        ports: vec![
            OpenPortCoverage {
                port: 9000,
                status: CoverageStatus::Outcome { index: 0 },
            },
            OpenPortCoverage {
                port: 9001,
                status: CoverageStatus::NotAttempted {
                    reason: "Action limit".into(),
                },
            },
            OpenPortCoverage {
                port: 9002,
                status: CoverageStatus::InProgress,
            },
            OpenPortCoverage {
                port: 9003,
                status: CoverageStatus::Outcome { index: 99 },
            },
        ],
    });
    let markdown = render_markdown(&target);
    for port in [9000, 9001, 9002, 9003] {
        assert!(markdown.contains(&format!("| {port}/tcp |")));
    }
    assert!(markdown.contains("unresolved/not attempted: 3"));
    assert!(markdown.contains("Coverage is not a safety assessment"));
    assert!(!markdown.contains("<script>"));
    assert!(markdown.contains("outcome is unavailable"));
    assert!(markdown.contains("elapsed: incomplete"));
}
