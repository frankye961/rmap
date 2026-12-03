//! Invalid FIN inputs must fail before raw-socket setup or scheduling.

use super::scan;
use crate::model::ScanMode;
use std::time::Duration;

#[test]
fn invalid_fin_configuration_is_rejected_before_socket_setup() {
    for (target, timeout, ports, concurrency, reason) in [
        ("192.0.2.20", Duration::ZERO, vec!["443"], 1, "timeout"),
        (
            "192.0.2.20",
            Duration::from_secs(1),
            vec!["443"],
            0,
            "Concurrency",
        ),
        ("invalid", Duration::from_secs(1), vec!["443"], 1, "IPv4"),
        (
            "192.0.2.20",
            Duration::from_secs(1),
            vec!["443", "invalid"],
            1,
            "Invalid port",
        ),
        (
            "192.0.2.20",
            Duration::from_secs(1),
            vec!["0"],
            1,
            "Ports must",
        ),
    ] {
        let outcome = scan(
            ScanMode::Fin,
            target.into(),
            timeout,
            &ports,
            concurrency,
            |_, _| panic!("Invalid inputs must not produce probe results"),
        );
        assert!(outcome.effective_concurrency.is_none());
        let error = outcome.result.unwrap_err();
        assert!(error.error.contains(reason), "Unexpected error: {error:?}");
    }
}

#[test]
fn empty_tcp_batch_reports_the_selected_scheduler_limit_without_probing() {
    let outcome = scan(
        ScanMode::Tcp,
        "192.0.2.20".into(),
        Duration::from_secs(1),
        &[],
        256,
        |_, _| panic!("An empty port list must never produce a probe result"),
    );
    // The existing empty-batch worker limit is one; this is a limit, not a measured active count.
    assert_eq!(outcome.effective_concurrency, Some(1));
    assert!(outcome.result.unwrap().is_empty());
}
