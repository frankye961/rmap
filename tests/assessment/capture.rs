//! Assessment capture through injected scanner outcomes; no packets or provider requests.

use super::{capture_targets, start_assessment};
use crate::cli::parse_cli;
use crate::model::assessment::AssessmentRecord;
use crate::model::{PortStatus, ScanFailure, ScanMode, ScanOutcome, ScanResult};
use std::cell::Cell;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

fn record(targets: &str) -> AssessmentRecord {
    let args = [
        "--target",
        targets,
        "--ports",
        "22,80-81,443",
        "--concurrency",
        "8",
    ]
    .map(String::from);
    start_assessment(&parse_cli(&args).unwrap()).unwrap()
}

fn results() -> Vec<ScanResult> {
    let mut results: Vec<_> = [
        (22, PortStatus::Open),
        (80, PortStatus::Closed),
        (81, PortStatus::Filtered),
        (443, PortStatus::Unknown),
    ]
    .into_iter()
    .map(|(port, status)| ScanResult::new(port, ScanMode::Tcp, status, Duration::from_millis(37)))
    .collect();
    results[0].banner = Some(vec![b'S', b'S', b'H', 0xff, 0x1b]);
    results[0].observation = Some("fixture banner read stopped at limit".into());
    results[1].error = Some("fixture connection refused".into());
    results[2].error = Some("fixture timeout; filtering unconfirmed".into());
    results[3].error = Some("fixture local probe failure".into());
    results
}

#[test]
fn target_capture_retains_http_response_evidence_without_shortening_it() {
    use crate::model::http::{HttpHeaderEvidence, HttpResponseEvidence};

    let mut record = record("192.0.2.10");
    record.settings.ports = vec![80];
    let header = vec![b'x'; 200];
    let allocation = header.as_ptr();
    let mut result = ScanResult::new(80, ScanMode::Tcp, PortStatus::Open, Duration::ZERO);
    result.service = Some("http".into());
    result.http_response = Some(HttpResponseEvidence {
        is_https: false,
        version: "HTTP/1.1".into(),
        status: 200,
        headers: vec![HttpHeaderEvidence {
            name: "server".into(),
            value: header,
            truncated: false,
        }],
        headers_truncated: false,
    });
    let mut observations = Some(vec![result]);
    capture_targets(
        &mut record,
        |_, _| ScanOutcome {
            effective_concurrency: Some(1),
            result: Ok(observations.take().unwrap()),
        },
        |_, target| {
            assert!(target.results[0].http_response.is_some());
            Ok(())
        },
    )
    .unwrap();

    let response = record.targets[0].results[0].http_response.as_ref().unwrap();
    assert_eq!(response.headers[0].value.as_ptr(), allocation);
    assert_eq!(response.headers[0].value, vec![b'x'; 200]);
    assert_eq!(response.status, 200);
    assert!(record.finished_at.is_some());
}

#[test]
fn capture_rejects_reuse_without_rescanning_or_overwriting_prior_evidence() {
    for completed in [false, true] {
        let mut record = record("192.0.2.10");
        if completed {
            record.finished_at = Some(SystemTime::now());
        } else {
            record.targets.push(super::start_target_assessment(
                record.settings.target_scope[0],
            ));
        }
        let finished_at = record.finished_at;
        let attempts = record.targets.len();
        let error = capture_targets(
            &mut record,
            |_, _| panic!("Reusing a record must not launch scans"),
            |_, _| panic!("Reusing a record must not present new results"),
        )
        .unwrap_err();

        assert_eq!(error, "Assessment capture has already started");
        assert_eq!(record.finished_at, finished_at);
        assert_eq!(record.targets.len(), attempts);
    }
}

#[test]
fn retains_all_observations_and_per_target_worker_limits_without_cloning_results() {
    let mut record = record("192.0.2.10,192.0.2.11");
    let mut scanned = Vec::new();
    let mut presented = Vec::new();
    let allocation = Cell::new(std::ptr::null());
    let banners = Cell::new(std::ptr::null());

    capture_targets(
        &mut record,
        |address, settings| {
            assert_eq!(settings.requested_concurrency, 8);
            assert_eq!(settings.method, ScanMode::Tcp);
            assert_eq!(settings.ports, [22, 80, 81, 443]);
            let limit = if scanned.is_empty() { 2 } else { 1 };
            scanned.push(address);
            let results = results();
            allocation.set(results.as_ptr());
            banners.set(results[0].banner.as_ref().unwrap().as_ptr());
            ScanOutcome {
                effective_concurrency: Some(limit),
                result: Ok(results),
            }
        },
        |_, target| {
            assert!(target.finished_at.is_some());
            assert!(target.error.is_none());
            assert_eq!(target.results.as_ptr(), allocation.get());
            assert_eq!(
                target.results[0].banner.as_ref().unwrap().as_ptr(),
                banners.get()
            );
            presented.push(target.target);
            Ok(())
        },
    )
    .unwrap();

    assert_eq!(scanned, record.settings.target_scope);
    assert_eq!(presented, scanned);
    assert!(record.finished_at.is_some());
    assert_eq!(record.settings.requested_concurrency, 8);
    assert_eq!(record.targets.len(), 2);
    for (target, limit) in record.targets.iter().zip([2, 1]) {
        assert_eq!(target.effective_concurrency, Some(limit));
        assert!(target.started_at <= target.finished_at.unwrap());
        assert_eq!(target.results.len(), 4);
        assert_eq!(
            target.results[0].banner.as_deref(),
            Some(&[b'S', b'S', b'H', 0xff, 0x1b][..])
        );
        assert_eq!(
            target.results[0].observation.as_deref(),
            Some("fixture banner read stopped at limit")
        );
        assert_eq!(target.results[1].status, PortStatus::Closed);
        assert_eq!(target.results[2].status, PortStatus::Filtered);
        assert_eq!(target.results[3].status, PortStatus::Unknown);
        assert!(
            target
                .results
                .iter()
                .all(|result| result.elapsed == Duration::from_millis(37))
        );
    }
}

#[test]
fn setup_failure_retains_the_failed_target_and_earlier_results_then_stops() {
    let mut record = record("192.0.2.10,192.0.2.11,192.0.2.12");
    let mut scanned = Vec::new();
    let mut presented = Vec::new();
    let error = capture_targets(
        &mut record,
        |address, _| {
            scanned.push(address);
            if scanned.len() == 1 {
                ScanOutcome {
                    effective_concurrency: Some(2),
                    result: Ok(results()),
                }
            } else {
                ScanOutcome {
                    effective_concurrency: None,
                    result: Err("fixture raw-socket setup failure".into()),
                }
            }
        },
        |_, target| {
            presented.push(target.target);
            Ok(())
        },
    )
    .unwrap_err();

    assert_eq!(error, "fixture raw-socket setup failure");
    assert_eq!(scanned.len(), 2);
    assert_eq!(presented, [Ipv4Addr::new(192, 0, 2, 10)]);
    assert_eq!(record.settings.target_scope.len(), 3);
    assert_eq!(record.targets.len(), 2);
    assert!(record.finished_at.is_none());
    assert_eq!(record.targets[0].results.len(), 4);
    let failed = &record.targets[1];
    assert_eq!(failed.target, Ipv4Addr::new(192, 0, 2, 11));
    assert!(failed.finished_at.is_some());
    assert_eq!(failed.error.as_deref(), Some(error.as_str()));
    assert!(failed.effective_concurrency.is_none());
    assert!(failed.results.is_empty());
}

#[test]
fn scheduler_failure_keeps_the_worker_limit_when_it_was_already_selected() {
    let mut record = record("192.0.2.10");
    let error = capture_targets(
        &mut record,
        |_, _| ScanOutcome {
            effective_concurrency: Some(2),
            result: Err("fixture scheduling failure".into()),
        },
        |_, _| panic!("A failed scan must not invoke successful-target presentation"),
    )
    .unwrap_err();

    assert_eq!(error, "fixture scheduling failure");
    assert_eq!(record.targets[0].effective_concurrency, Some(2));
    assert_eq!(record.targets[0].error.as_deref(), Some(error.as_str()));
    assert!(record.finished_at.is_none());
}

#[test]
fn scan_failure_keeps_partial_measurements_from_the_failed_target() {
    let mut record = record("192.0.2.10,192.0.2.11");
    let error = capture_targets(
        &mut record,
        |_, _| ScanOutcome {
            effective_concurrency: Some(2),
            result: Err(ScanFailure {
                error: "fixture incomplete batch".into(),
                results: results(),
            }),
        },
        |_, _| panic!("A failed scan must not invoke successful-target presentation"),
    )
    .unwrap_err();

    assert_eq!(error, "fixture incomplete batch");
    assert!(record.finished_at.is_none());
    assert_eq!(record.targets.len(), 1);
    let target = &record.targets[0];
    assert_eq!(target.effective_concurrency, Some(2));
    assert!(target.finished_at.is_some());
    assert_eq!(target.results.len(), 4);
    assert_eq!(
        target.results[0].banner.as_deref(),
        Some(&[b'S', b'S', b'H', 0xff, 0x1b][..])
    );
    assert_eq!(target.results[2].status, PortStatus::Filtered);
    assert_eq!(target.error.as_deref(), Some(error.as_str()));
}

#[test]
fn per_port_unknown_results_do_not_become_a_target_level_failure() {
    let mut record = record("192.0.2.10,192.0.2.11");
    let mut presented = 0;
    capture_targets(
        &mut record,
        |_, _| {
            let results = [22, 80, 81, 443]
                .into_iter()
                .map(|port| {
                    let mut result =
                        ScanResult::new(port, ScanMode::Tcp, PortStatus::Unknown, Duration::ZERO);
                    result.error = Some("fixture failed probe".into());
                    result
                })
                .collect();
            ScanOutcome {
                effective_concurrency: Some(1),
                result: Ok(results),
            }
        },
        |_, _| {
            presented += 1;
            Ok(())
        },
    )
    .unwrap();

    assert_eq!(presented, 2);
    assert!(record.finished_at.is_some());
    for target in &record.targets {
        assert!(target.error.is_none());
        assert!(target.finished_at.is_some());
        assert_eq!(target.results[0].status, PortStatus::Unknown);
        assert_eq!(
            target.results[0].error.as_deref(),
            Some("fixture failed probe")
        );
    }
}

#[test]
fn target_finish_is_recorded_before_presentation_and_not_overwritten_afterward() {
    let mut record = record("192.0.2.10");
    let mut finished_when_presented = None;
    capture_targets(
        &mut record,
        |_, _| ScanOutcome {
            effective_concurrency: Some(1),
            result: Ok(results()),
        },
        |_, target| {
            assert!(target.finished_at.is_some());
            assert!(target.finished_at.unwrap() <= SystemTime::now());
            finished_when_presented = target.finished_at;
            Ok(())
        },
    )
    .unwrap();

    assert_eq!(record.targets[0].finished_at, finished_when_presented);
    assert!(record.finished_at.is_some());
}
