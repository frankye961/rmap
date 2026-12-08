//! In-memory initialization and settings error propagation; no scan or AI requests.

use super::{start_assessment, start_target_assessment};
use crate::cli::parse_cli;
use crate::model::ScanMode;
use std::net::Ipv4Addr;
use std::time::SystemTime;
use uuid::Uuid;

#[test]
fn initializes_run_context_without_claiming_completion_or_target_execution() {
    let config = parse_cli(
        &[
            "--fin",
            "--target",
            "192.0.2.10,192.0.2.11",
            "--ports",
            "22,443",
        ]
        .map(String::from),
    )
    .unwrap();
    let before = SystemTime::now();
    let record = start_assessment(&config).unwrap();
    let after = SystemTime::now();

    assert_eq!(
        Uuid::parse_str(&record.run_id).unwrap().get_version_num(),
        4
    );
    assert_eq!(record.tool_version, env!("CARGO_PKG_VERSION"));
    assert!(record.code_revision.is_none());
    assert!(record.started_at >= before && record.started_at <= after);
    assert!(record.finished_at.is_none());
    assert!(record.targets.is_empty());
    // Requested targets are preserved as scope, without inventing target executions.
    assert_eq!(record.settings.method, ScanMode::Fin);
    assert_eq!(
        record.settings.target_scope,
        [Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 11),]
    );
    assert_eq!(record.settings.ports, [22, 443]);
}

#[test]
fn starting_one_target_keeps_the_other_requested_target_unexecuted() {
    let config =
        parse_cli(&["--target", "192.0.2.10,192.0.2.11", "--ports", "443"].map(String::from))
            .unwrap();
    let mut record = start_assessment(&config).unwrap();
    let before = SystemTime::now();
    let target = start_target_assessment(record.settings.target_scope[0]);
    let after = SystemTime::now();
    record.targets.push(target);

    // A selected address alone is not evidence that its execution started.
    assert_eq!(record.settings.target_scope.len(), 2);
    assert_eq!(record.targets.len(), 1);
    let target = &record.targets[0];
    assert_eq!(target.target, Ipv4Addr::new(192, 0, 2, 10));
    assert!(target.started_at >= before && target.started_at <= after);
    assert!(target.finished_at.is_none());
    assert!(target.effective_concurrency.is_none());
    assert!(target.results.is_empty());
    assert!(target.probe_outcomes.is_empty());
    assert!(target.error.is_none());
    assert!(record.finished_at.is_none());
}

#[test]
fn separate_initializations_do_not_reuse_the_same_run_identifier() {
    let config =
        parse_cli(&["--target", "192.0.2.10", "--ports", "443"].map(String::from)).unwrap();
    let first = start_assessment(&config).unwrap();
    let second = start_assessment(&config).unwrap();

    assert_ne!(first.run_id, second.run_id);
    assert_eq!(
        Uuid::parse_str(&second.run_id).unwrap().get_version_num(),
        4
    );
    assert!(first.targets.is_empty() && second.targets.is_empty());
}

#[test]
fn initialization_preserves_target_and_port_conversion_errors() {
    for (target, port, expected) in [
        ("invalid", "443", "Could not parse target as ipv4"),
        ("192.0.2.10", "invalid", "Could not parse port as u16"),
    ] {
        let mut config =
            parse_cli(&["--target", "192.0.2.10", "--ports", "443"].map(String::from)).unwrap();
        // Simulate a caller supplying invalid fields without passing through CLI validation.
        config.target = vec![target.into()];
        config.ports = vec![port.into()];

        let error = start_assessment(&config).unwrap_err();
        assert_eq!(error, expected);
    }
}
