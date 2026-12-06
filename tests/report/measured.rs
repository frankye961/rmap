use std::time::Duration;

use super::format_result;
use crate::model::{PortStatus, ScanMode, ScanResult};

#[test]
fn port_hints_and_confirmed_services_have_different_columns() {
    let mut result = ScanResult::new(1883, ScanMode::Tcp, PortStatus::Open, Duration::ZERO);
    let line = format_result(&result);
    let fields: Vec<_> = line.split_whitespace().collect();
    assert_eq!(fields[2], "-");
    assert_eq!(fields[3], "mqtt");
    result.service = Some("ssh".into());
    let line = format_result(&result);
    let fields: Vec<_> = line.split_whitespace().collect();
    assert_eq!(fields[2], "ssh");
    assert_eq!(fields[3], "mqtt");
}

#[test]
fn registry_names_are_not_fabricated_for_unassigned_ports() {
    let result = ScanResult::new(0, ScanMode::Tcp, PortStatus::Open, Duration::ZERO);
    let line = format_result(&result);
    let fields: Vec<_> = line.split_whitespace().collect();
    assert_eq!(fields[2], "-");
    assert_eq!(fields[3], "-");
}
#[test]
fn console_filtering_does_not_remove_observations_from_the_assessment() {
    use crate::assessment::{capture_targets, start_assessment};
    use crate::model::ScanOutcome;

    let config =
        crate::cli::parse_cli(&["--target", "192.0.2.10", "--ports", "22-24"].map(String::from))
            .unwrap();
    let mut record = start_assessment(&config).unwrap();
    let mut output = Vec::new();
    capture_targets(
        &mut record,
        |_, _| ScanOutcome {
            effective_concurrency: Some(2),
            result: Ok([
                (22, PortStatus::Open),
                (23, PortStatus::Closed),
                (24, PortStatus::Filtered),
            ]
            .into_iter()
            .map(|(port, status)| ScanResult::new(port, ScanMode::Tcp, status, Duration::ZERO))
            .collect()),
        },
        |_, target| {
            super::write_results(
                &mut output,
                &target.target.to_string(),
                &target.results,
                config.open_only,
                config.mode,
            )
            .unwrap();
            Ok(())
        },
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("22/tcp"));
    assert!(!output.contains("23/tcp"));
    assert!(!output.contains("24/tcp"));
    assert_eq!(record.targets[0].results.len(), 3);
    assert_eq!(record.targets[0].results[1].status, PortStatus::Closed);
    assert_eq!(record.targets[0].results[2].status, PortStatus::Filtered);
}

#[test]
fn displays_ack_reachability_as_unfiltered_without_guessing_a_service() {
    let result = ScanResult::new(
        443,
        ScanMode::Tcp,
        PortStatus::Unfiltered,
        Duration::from_millis(10),
    );
    let line = format_result(&result);
    let mut columns = line.split_whitespace();
    assert_eq!(columns.next(), Some("443/tcp"));
    assert_eq!(columns.next(), Some("unfiltered"));
    assert_eq!(columns.next(), Some("-"));
}

fn ack_results() -> Vec<ScanResult> {
    [
        PortStatus::Unfiltered,
        PortStatus::Filtered,
        PortStatus::Unknown,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, status)| {
        let mut result = ScanResult::new(index as u16 + 1, ScanMode::Tcp, status, Duration::ZERO);
        match status {
            PortStatus::Unfiltered => result.observation = Some("Matching ACK-probe reset".into()),
            PortStatus::Filtered => result.error = Some("fixture ACK receive timeout".into()),
            _ => result.error = Some("fixture local socket failure".into()),
        }
        result
    })
    .collect()
}

fn fin_results() -> Vec<ScanResult> {
    [
        PortStatus::OpenOrFiltered,
        PortStatus::Closed,
        PortStatus::Unknown,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, status)| {
        let mut result = ScanResult::new(index as u16 + 1, ScanMode::Fin, status, Duration::ZERO);
        match status {
            PortStatus::OpenOrFiltered => {
                result.error = Some("No matching TCP response before FIN deadline".into())
            }
            PortStatus::Closed => result.observation = Some("Matching TCP RST/ACK received".into()),
            _ => result.error = Some("fixture local FIN failure".into()),
        }
        result
    })
    .collect()
}

#[test]
fn fin_cli_filtering_keeps_candidates_and_counts_closed_and_failed_probes() {
    let results = fin_results();
    for (ports, filtered) in [("1-3", true), ("1,2,3", false)] {
        let args = ["--fin", "--target", "192.0.2.21", "--ports", ports].map(String::from);
        let config = crate::cli::parse_cli(&args).unwrap();
        let mut output = Vec::new();
        super::write_results(
            &mut output,
            &config.target[0],
            &results,
            config.open_only,
            config.mode,
        )
        .unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(config.open_only, filtered);
        assert!(output.contains("Method: TCP FIN"));
        assert!(output.contains("1/tcp"));
        assert_eq!(output.contains("2/tcp"), !filtered);
        assert_eq!(output.contains("3/tcp"), !filtered);
        assert!(
            output.contains(
                "FIN summary: 1 open|filtered; 1 closed; 1 undetermined; ports scanned: 3."
            )
        );
        assert!(output.contains("silence does not confirm an open port or filtering"));
        assert!(output.contains("Example failure: fixture local FIN failure"));
        assert!(!output.contains("No open ports"));
        assert!(!output.contains("Open ports shown"));
        assert!(!output.contains("UDP"));
    }
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].status, PortStatus::OpenOrFiltered);
    assert_eq!(results[1].status, PortStatus::Closed);
    assert_eq!(results[2].status, PortStatus::Unknown);
}

#[test]
fn empty_or_closed_fin_reports_do_not_claim_that_no_open_ports_exist() {
    let results = fin_results();
    for results in [&[][..], &results[1..2], &results[1..]] {
        let mut output = Vec::new();
        super::write_results(&mut output, "192.0.2.21", results, true, ScanMode::Fin).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("Method: TCP FIN"));
        assert!(output.contains("FIN summary: 0 open|filtered;"));
        assert!(!output.contains("No open ports"));
        assert!(!output.contains("Open ports shown"));
    }
}

#[test]
fn ack_reports_keep_reset_rows_and_count_hidden_timeouts_and_local_failures() {
    let results = ack_results();
    for open_only in [false, true] {
        let mut output = Vec::new();
        super::write_results(
            &mut output,
            "192.0.2.21",
            &results,
            open_only,
            ScanMode::Ack,
        )
        .unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("Method: TCP ACK"));
        assert!(output.contains("1/tcp"));
        assert_eq!(output.contains("2/tcp"), !open_only);
        assert_eq!(output.contains("3/tcp"), !open_only);
        assert!(
            output.contains(
                "ACK summary: 1 unfiltered; 1 timed out; 1 undetermined; ports scanned: 3."
            )
        );
        assert!(output.contains("the port may be open or closed"));
        assert!(output.contains("does not prove a new TCP connection is allowed"));
        assert!(output.contains("filtering is unconfirmed"));
        assert!(output.contains("Example failure: fixture local socket failure"));
        assert!(!output.contains("No open ports"));
        assert!(!output.contains("Open ports shown"));
    }
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].status, PortStatus::Unfiltered);
    assert_eq!(results[1].status, PortStatus::Filtered);
    assert_eq!(results[2].status, PortStatus::Unknown);
}

#[test]
fn ack_report_without_resets_never_claims_no_open_ports_or_confirmed_filtering() {
    let results = ack_results();
    for results in [&results[1..2], &results[1..]] {
        let mut output = Vec::new();
        super::write_results(&mut output, "192.0.2.21", results, true, ScanMode::Ack).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("ACK summary: 0 unfiltered; 1 timed out;"));
        assert!(output.contains("filtering is unconfirmed"));
        assert!(!output.contains("No open ports"));
        assert!(!output.contains("Open ports shown"));
    }
}

#[test]
fn ack_cli_range_selection_reaches_the_report_without_hiding_resets() {
    let args = ["--ack", "--target", "192.0.2.21", "--ports", "1-3"].map(String::from);
    let config = crate::cli::parse_cli(&args).unwrap();
    let mut output = Vec::new();
    super::write_results(
        &mut output,
        &config.target[0],
        &ack_results(),
        config.open_only,
        config.mode,
    )
    .unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("1/tcp"));
    assert!(!output.contains("2/tcp"));
    assert!(!output.contains("3/tcp"));
    assert!(output.contains("ACK summary: 1 unfiltered; 1 timed out; 1 undetermined"));
}

#[test]
fn an_empty_ack_report_still_identifies_the_method() {
    let mut output = Vec::new();
    super::write_results(&mut output, "192.0.2.21", &[], true, ScanMode::Ack).unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("Method: TCP ACK"));
    assert!(
        output
            .contains("ACK summary: 0 unfiltered; 0 timed out; 0 undetermined; ports scanned: 0.")
    );
    assert!(!output.contains("No open ports"));
}

#[test]
fn displays_smb_dialect_as_protocol_evidence_without_a_software_version() {
    let detail = "SMB protocol dialect 0x0210 negotiated successfully";
    let information =
        crate::mapper::service_information::map_tcp_service("smb", None, None, Some(detail));
    let mut result = ScanResult {
        port: 445,
        method: ScanMode::Tcp,
        transport: ScanMode::Tcp,
        status: PortStatus::Open,
        service: None,
        elapsed: Duration::from_millis(17),
        error: None,
        observation: information.observation.clone(),
        banner: None,
        service_information: None,
        rpc_mappings: None,
        http_response: None,
        probe_evidence: None,
    };
    crate::mapper::service_information::apply_service_information(&mut result, information);
    let line = format_result(&result);
    assert!(line.starts_with("445/tcp"));
    assert!(line.contains("open"));
    assert!(line.contains("smb"));
    assert!(line.contains("17.00 ms"));
    assert!(line.contains(detail));
    let information = result.service_information.as_ref().unwrap();
    assert!(information.product.is_none());
    assert!(information.version.is_none());
}

#[test]
fn displays_mapped_rpc_information_without_a_fabricated_software_version() {
    let information = crate::mapper::service_information::map_portmapper_service(100000, 2);
    let mut result = ScanResult {
        port: 111,
        method: ScanMode::Tcp,
        transport: ScanMode::Tcp,
        status: PortStatus::Open,
        service: None,
        elapsed: Duration::from_millis(17),
        error: None,
        observation: information.observation.clone(),
        banner: None,
        service_information: None,
        rpc_mappings: None,
        http_response: None,
        probe_evidence: None,
    };
    crate::mapper::service_information::apply_service_information(&mut result, information);
    let line = format_result(&result);
    assert!(line.starts_with("111/tcp"));
    assert!(line.contains("open"));
    assert!(line.contains("rpcbind"));
    assert!(line.contains("17.00 ms"));
    assert!(line.contains("portmapper protocol version 2"));
    let information = result.service_information.as_ref().unwrap();
    assert!(information.product.is_none());
    assert!(information.version.is_none());
}

#[test]
fn syn_cleanup_diagnostic_is_visible_without_erasing_the_open_state() {
    let result = crate::mapper::syn::map_syn_result(
        "192.0.2.21:80".parse().unwrap(),
        PortStatus::Open,
        Duration::from_millis(20),
        None,
        Some("Matching TCP SYN/ACK received; RST cleanup failed: timed out".into()),
    );
    let line = format_result(&result);
    assert!(line.starts_with("80/tcp"));
    assert!(line.contains("open"));
    assert!(line.contains("RST cleanup failed"));
    assert!(result.banner.is_none());
    assert!(result.service_information.is_none());
}

#[test]
fn reports_transport_uncertainty_and_elapsed_time() {
    let mut result = ScanResult {
        port: 53,
        method: ScanMode::Udp,
        transport: ScanMode::Udp,
        status: PortStatus::OpenOrFiltered,
        service: None,
        elapsed: Duration::from_millis(1000),
        error: None,
        observation: Some("no response".into()),
        banner: None,
        service_information: None,
        rpc_mappings: None,
        http_response: None,
        probe_evidence: None,
    };
    let line = format_result(&result);
    assert!(line.starts_with("53/udp"));
    assert!(line.contains("open|filtered"));
    assert!(line.contains("1000.00 ms"));
    assert!(line.ends_with("no response"));
    result.transport = ScanMode::Tcp;
    result.status = PortStatus::Closed;
    assert!(format_result(&result).starts_with("53/tcp"));
}

#[test]
fn shows_safe_banner_preview_and_preserves_full_bytes_and_stop_reason() {
    let mut bytes = b"\x1bSSH-2.0-".to_vec();
    bytes.extend_from_slice(&[b'x'; 80]);
    bytes.extend_from_slice(b"\r\n");
    let mut result = ScanResult {
        port: 22,
        method: ScanMode::Tcp,
        transport: ScanMode::Tcp,
        status: PortStatus::Open,
        service: Some("ssh".into()),
        elapsed: Duration::ZERO,
        error: None,
        observation: None,
        banner: Some(bytes.clone()),
        service_information: None,
        rpc_mappings: None,
        http_response: None,
        probe_evidence: None,
    };
    for reason in ["read timed out", "banner byte limit reached (512 bytes)"] {
        result.observation = Some(reason.into());
        let line = format_result(&result);
        assert!(line.contains("\\x1bSSH-2.0-"));
        assert!(!line.contains('\x1b'));
        assert!(line.ends_with(&format!("(preview truncated) ({reason})")));
        assert_eq!(result.banner.as_deref(), Some(bytes.as_slice()));
    }
}

#[test]
fn retained_http_metadata_does_not_expand_the_console_row() {
    use crate::model::http::{HttpHeaderEvidence, HttpResponseEvidence};

    let mut result = ScanResult::new(80, ScanMode::Tcp, PortStatus::Open, Duration::ZERO);
    result.service = Some("http".into());
    result.observation = Some("Server: Caddy".into());
    let expected = format_result(&result);
    result.http_response = Some(HttpResponseEvidence {
        is_https: false,
        version: "HTTP/1.1".into(),
        status: 200,
        headers: vec![HttpHeaderEvidence {
            name: "server".into(),
            value: b"Caddy".to_vec(),
            truncated: false,
        }],
        headers_truncated: false,
    });

    assert_eq!(format_result(&result), expected);
    assert_eq!(
        result.http_response.as_ref().unwrap().headers[0].value,
        b"Caddy"
    );
}

#[test]
fn strips_banner_line_ending_without_quotes_or_empty_reason() {
    let result = ScanResult {
        port: 22,
        method: ScanMode::Tcp,
        transport: ScanMode::Tcp,
        status: PortStatus::Open,
        service: Some("ssh".into()),
        elapsed: Duration::ZERO,
        error: None,
        observation: Some(String::new()),
        banner: Some(b"SSH-2.0-OpenSSH_10.0\r\n".to_vec()),
        service_information: None,
        rpc_mappings: None,
        http_response: None,
        probe_evidence: None,
    };
    assert!(format_result(&result).ends_with("SSH-2.0-OpenSSH_10.0"));
}

fn measured_results() -> Vec<ScanResult> {
    [
        PortStatus::Open,
        PortStatus::Closed,
        PortStatus::Filtered,
        PortStatus::OpenOrFiltered,
        PortStatus::Unknown,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, status)| ScanResult {
        port: index as u16 + 1,
        method: ScanMode::Udp,
        transport: ScanMode::Udp,
        status,
        service: None,
        elapsed: Duration::ZERO,
        error: None,
        observation: None,
        banner: None,
        service_information: None,
        rpc_mappings: None,
        http_response: None,
        probe_evidence: None,
    })
    .collect()
}

#[test]
fn advertised_mapping_table_does_not_add_measured_open_ports() {
    let mut results = measured_results();
    results[0].port = 111;
    results[0].transport = ScanMode::Tcp;
    results[0].service = Some("rpcbind".into());
    results[0].rpc_mappings = Some(vec![
        crate::model::rpc::RpcMapping {
            program: 100000,
            program_version: 2,
            protocol: 6,
            port: 111,
        },
        crate::model::rpc::RpcMapping {
            program: 100000,
            program_version: 2,
            protocol: 17,
            port: 111,
        },
        crate::model::rpc::RpcMapping {
            program: 100123,
            program_version: 7,
            protocol: 250,
            port: 2049,
        },
    ]);
    let mut output = Vec::new();
    super::write_results(&mut output, "192.0.2.21", &results, true, ScanMode::Tcp).unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("RPC registrations advertised by 111/tcp"));
    assert!(output.contains("connectivity has not been tested by enumeration"));
    assert!(output.contains("PROGRAM"));
    assert!(output.contains("TRANSPORT"));
    for value in ["100000", "100123", "TCP", "UDP", "IP(250)", "2049"] {
        assert!(output.contains(value));
    }
    assert!(output.contains("Open ports shown: 1; ports scanned: 5."));
    assert!(!output.contains("2049/tcp"));
    assert_eq!(results.len(), 5);
    assert_eq!(
        results
            .iter()
            .filter(|result| result.status == PortStatus::Open)
            .count(),
        1
    );
}

#[test]
fn report_distinguishes_an_empty_dump_from_no_successful_enumeration() {
    let mut results = measured_results();
    results[0].port = 111;
    results[0].transport = ScanMode::Tcp;
    results[0].service = Some("rpcbind".into());
    let mut output = Vec::new();
    super::write_results(&mut output, "192.0.2.21", &results, false, ScanMode::Tcp).unwrap();
    assert!(
        !String::from_utf8(output)
            .unwrap()
            .contains("RPC registrations")
    );

    results[0].rpc_mappings = Some(Vec::new());
    let mut output = Vec::new();
    super::write_results(&mut output, "192.0.2.21", &results, false, ScanMode::Tcp).unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("RPC registrations advertised by 111/tcp"));
    assert!(output.contains("No registrations advertised."));
}

#[test]
fn only_open_onlys_hide_non_open_rows_without_changing_measurements() {
    let results = measured_results();
    for open_only in [false, true] {
        let mut output = Vec::new();
        super::write_results(
            &mut output,
            "192.0.2.21",
            &results,
            open_only,
            ScanMode::Tcp,
        )
        .unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("1/udp"));
        for port in 2..=5 {
            assert_eq!(output.contains(&format!("{port}/udp")), !open_only);
        }
        assert_eq!(output.contains("open|filtered ="), !open_only);
        assert_eq!(
            output.contains("Open ports shown: 1; ports scanned: 5."),
            open_only
        );
    }
    assert_eq!(results.len(), 5);
    assert_eq!(results[3].status, PortStatus::OpenOrFiltered);
}

#[test]
fn open_only_without_open_ports_prints_an_explicit_message() {
    let results = measured_results();
    let mut output = Vec::new();
    super::write_results(
        &mut output,
        "192.0.2.21",
        &results[1..],
        true,
        ScanMode::Tcp,
    )
    .unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("No open ports confirmed; 1 of 4 probes were undetermined."));
    assert!(output.contains("Undetermined probes: 1."));
    assert!(!output.contains("2/udp"));
}

#[test]
fn open_only_report_exposes_local_failures_without_printing_non_open_rows() {
    let results = [80, 443].map(|port| {
        crate::mapper::syn::map_syn_result(
            std::net::SocketAddr::from(([192, 0, 2, 21], port)),
            PortStatus::Unknown,
            Duration::ZERO,
            Some("Cannot prepare raw TCP socket: Too many open files".into()),
            None,
        )
    });
    let mut output = Vec::new();
    super::write_results(&mut output, "192.0.2.21", &results, true, ScanMode::Tcp).unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("No open ports confirmed; 2 of 2 probes were undetermined."));
    assert!(output.contains("Too many open files"));
    assert!(!output.contains("80/tcp"));
    assert!(!output.contains("443/tcp"));
}

#[test]
fn open_only_report_without_local_failures_keeps_the_empty_scan_message() {
    let mut output = Vec::new();
    let results = measured_results();
    super::write_results(
        &mut output,
        "192.0.2.21",
        &results[1..4],
        true,
        ScanMode::Tcp,
    )
    .unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("No open ports found among 3 scanned ports."));
    assert!(!output.contains("Undetermined probes:"));
}
