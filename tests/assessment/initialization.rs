//! Initialization must propagate settings errors before attempting later lifecycle steps.

use super::start_assessment;
use crate::cli::parse_cli;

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
