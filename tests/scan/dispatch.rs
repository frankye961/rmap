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
        let error = scan(
            ScanMode::Fin,
            target.into(),
            timeout,
            &ports,
            concurrency,
            |_, _| panic!("Invalid inputs must not produce probe results"),
        )
        .unwrap_err();
        assert!(error.contains(reason), "Unexpected error: {error}");
    }
}
