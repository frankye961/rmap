//! Resolved-scope capture checks; no sockets, environment settings, or AI calls.

use super::map_assessment_settings;
use crate::cli::{CliConfig, parse_cli};
use crate::model::ScanMode;
use std::net::Ipv4Addr;
use std::time::Duration;

fn config() -> CliConfig {
    parse_cli(&["--target", "192.0.2.10", "--ports", "443"].map(String::from)).unwrap()
}

#[test]
fn preserves_expanded_scope_exclusions_order_and_requested_concurrency() {
    let args = [
        "--fin",
        "--target",
        "192.0.2.3/30,192.0.2.10,192.0.2.1",
        "--ports",
        "443,80-82,443,22",
        "--exclude-ports",
        "81",
        "--timeout-ms",
        "1500",
        "--concurrency",
        "1024",
        "--ai",
    ]
    .map(String::from);
    let config = parse_cli(&args).unwrap();
    let settings = map_assessment_settings(&config).unwrap();

    assert_eq!(
        settings.target_scope,
        [
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            Ipv4Addr::new(192, 0, 2, 10),
        ]
    );
    assert_eq!(settings.ports, [443, 80, 82, 443, 22]);
    assert_eq!(settings.method, ScanMode::Fin);
    assert_eq!(settings.timeout, Duration::from_millis(1500));
    // Capture the request, not a limit capped by the number of ports or descriptors.
    assert_eq!(settings.requested_concurrency, 1024);
    // The borrowed configuration remains available to the normal scan path.
    assert_eq!(config.ports, ["443", "80", "82", "443", "22"]);
    assert!(config.open_only);
    assert!(config.use_ai);
}

#[test]
fn captures_resolved_cli_defaults_including_the_full_port_range() {
    let config = parse_cli(&["--target", "192.0.2.10"].map(String::from)).unwrap();
    let settings = map_assessment_settings(&config).unwrap();

    assert_eq!(settings.method, ScanMode::Tcp);
    assert_eq!(settings.ports.len(), usize::from(u16::MAX));
    assert_eq!(settings.ports.first(), Some(&1));
    assert_eq!(settings.ports.last(), Some(&u16::MAX));
    assert_eq!(settings.timeout.as_millis(), 1000);
    assert_eq!(settings.requested_concurrency, 256);
}

#[test]
fn retains_raw_scan_methods_instead_of_replacing_them_with_the_transport() {
    for method in [
        ScanMode::Tcp,
        ScanMode::Udp,
        ScanMode::Syn,
        ScanMode::Ack,
        ScanMode::Fin,
    ] {
        let mut config = config();
        config.mode = method;
        let settings = map_assessment_settings(&config).unwrap();
        assert_eq!(settings.method, method);
    }
}

#[test]
fn malformed_targets_return_errors_instead_of_panicking() {
    for value in ["", "invalid", "::1", "192.0.2.0/24", "256.0.0.1"] {
        let mut config = config();
        config.target = vec![value.into()];
        let error = map_assessment_settings(&config).unwrap_err();
        assert!(error.contains("target"));
    }
}

#[test]
fn malformed_ports_return_errors_instead_of_panicking() {
    for value in ["", "invalid", "-1", "65536", "80-82"] {
        let mut config = config();
        config.ports = vec![value.into()];
        let error = map_assessment_settings(&config).unwrap_err();
        assert!(error.contains("port"));
    }
}
