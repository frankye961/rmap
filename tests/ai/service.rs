use rig::completion::{CompletionError, PromptError};
use rig::http_client::Error as HttpError;

use super::describe_ai_error;

#[test]
fn ai_context_distinguishes_methods_even_when_state_and_detail_do_not_identify_them() {
    use crate::model::{PortStatus, ScanMode, ScanResult};
    use std::time::Duration;

    for (method, transport, label) in [
        (ScanMode::Tcp, "tcp", "tcp"),
        (ScanMode::Udp, "udp", "udp"),
        (ScanMode::Syn, "tcp", "syn"),
        (ScanMode::Ack, "tcp", "ack"),
        (ScanMode::Fin, "tcp", "fin"),
    ] {
        let mut result = ScanResult::new(1883, method, PortStatus::Unknown, Duration::ZERO);
        result.error = Some("fixture local failure".into());
        let prompt = super::build_prompt(&[result], &[]);

        assert!(prompt.contains(&format!(
            "1883/{transport}: state Unknown; service label unknown"
        )));
        assert!(prompt.contains(&format!("\n  Scan method: {label}\n")));
        assert!(prompt.contains("fixture local failure"));
    }
}

#[test]
fn fin_context_keeps_silence_and_reset_evidence_separate_from_confirmed_open_services() {
    use crate::model::{PortStatus, ScanMode, ScanResult};
    use std::time::Duration;

    let mut reset = ScanResult::new(443, ScanMode::Fin, PortStatus::Closed, Duration::ZERO);
    reset.observation = Some("Matching TCP RST/ACK received in response to FIN probe".into());
    let mut silent = ScanResult::new(
        80,
        ScanMode::Fin,
        PortStatus::OpenOrFiltered,
        Duration::from_secs(1),
    );
    silent.error = Some("No matching TCP response before FIN deadline".into());
    let prompt = super::build_prompt(&[reset, silent], &[]);
    assert!(prompt.contains("443/tcp: state Closed; service label unknown"));
    assert!(prompt.contains("Matching TCP RST/ACK"));
    assert!(prompt.contains("80/tcp: state OpenOrFiltered; service label unknown"));
    assert!(prompt.contains("No matching TCP response before FIN deadline"));
    assert_eq!(prompt.matches("\n  Scan method: fin\n").count(), 2);
    assert!(!prompt.contains("state Open;"));
}

#[test]
fn ack_context_preserves_reset_and_timeout_uncertainty_without_service_claims() {
    use crate::model::{PortStatus, ScanMode, ScanResult};
    use std::time::Duration;

    let mut reset = ScanResult::new(443, ScanMode::Ack, PortStatus::Unfiltered, Duration::ZERO);
    reset.observation = Some(
        "Matching TCP RST received in response to ACK probe; service state is undetermined".into(),
    );
    let mut silent = ScanResult::new(
        80,
        ScanMode::Ack,
        PortStatus::Filtered,
        Duration::from_secs(1),
    );
    silent.error = Some("ACK receive timed out; filtering is unconfirmed".into());
    let prompt = super::build_prompt(&[reset, silent], &[]);
    assert!(prompt.contains("443/tcp: state Unfiltered; service label unknown"));
    assert!(prompt.contains("service state is undetermined"));
    assert!(prompt.contains("80/tcp: state Filtered; service label unknown"));
    assert!(prompt.contains("ACK receive timed out; filtering is unconfirmed"));
    assert_eq!(prompt.matches("\n  Scan method: ack\n").count(), 2);
    assert!(!prompt.contains("state Open"));
}

#[test]
fn includes_smb_dialect_without_inventing_a_software_version_in_ai_context() {
    use crate::mapper::service_information::map_tcp_service;
    use crate::model::{PortStatus, ScanMode, ScanResult};
    use std::time::Duration;

    let detail = "SMB protocol dialect 0x0210 negotiated successfully";
    let result = ScanResult {
        port: 445,
        method: ScanMode::Tcp,
        transport: ScanMode::Tcp,
        status: PortStatus::Open,
        service: Some("smb".into()),
        elapsed: Duration::from_millis(17),
        error: None,
        observation: Some(detail.into()),
        banner: None,
        service_information: Some(map_tcp_service("smb", None, None, Some(detail))),
        rpc_mappings: None,
    };
    // Construct context only; do not initialize a provider or send an AI request.
    let prompt = super::build_prompt(&[result], &[]);
    assert!(prompt.contains("445/tcp: state Open; service label smb"));
    assert!(prompt.contains("product unknown; version unknown"));
    assert!(prompt.contains(detail));
}

#[test]
fn reports_provider_status_without_echoing_response_text() {
    let error = PromptError::CompletionError(CompletionError::HttpError(
        HttpError::InvalidStatusCodeWithMessage(
            "401".parse().unwrap(),
            "provider response may contain sensitive text".into(),
        ),
    ));
    let message = describe_ai_error(&error);
    assert!(message.contains("HTTP 401"));
    assert!(!message.contains("sensitive text"));
}

#[test]
fn reports_json_location_without_response_body() {
    let parse_error = serde_json::from_str::<String>("null").unwrap_err();
    let error = PromptError::CompletionError(CompletionError::JsonError(parse_error));
    let message = describe_ai_error(&error);
    assert!(message.contains("line 1, column 4"));
    assert!(!message.contains("null"));
}

#[test]
fn udp_observations_keep_their_transport() {
    use crate::model::{PortStatus, ScanMode, ScanResult};
    use std::time::Duration;

    let result = ScanResult {
        port: 53,
        method: ScanMode::Udp,
        transport: ScanMode::Udp,
        status: PortStatus::Open,
        service: None,
        elapsed: Duration::ZERO,
        error: None,
        observation: Some("response".into()),
        banner: None,
        service_information: None,
        rpc_mappings: None,
    };
    let prompt = super::build_prompt(&[result], &[]);
    assert!(prompt.contains("53/udp"));
    assert!(!prompt.contains("53/tcp"));
}

#[test]
fn closed_and_uncertain_ports_are_still_measured_observations() {
    use crate::model::{PortStatus, ScanMode, ScanResult};
    use std::time::Duration;

    let results: Vec<_> = [(80, PortStatus::Closed), (21, PortStatus::OpenOrFiltered)]
        .into_iter()
        .map(|(port, status)| ScanResult {
            port,
            method: ScanMode::Udp,
            transport: ScanMode::Udp,
            status,
            service: None,
            elapsed: Duration::from_secs(1),
            error: None,
            observation: Some("probe outcome".into()),
            banner: None,
            service_information: None,
            rpc_mappings: None,
        })
        .collect();
    let prompt = super::build_prompt(&results, &[]);
    assert!(prompt.contains("80/udp: state Closed"));
    assert!(prompt.contains("21/udp: state OpenOrFiltered"));
    assert!(!prompt.contains("Do not name any CVE"));
}

#[test]
fn research_reads_banner_beyond_console_preview_and_keeps_stop_reason() {
    use crate::model::{PortStatus, ScanMode, ScanResult};
    use std::time::Duration;

    let mut bytes = vec![b' '; 70];
    bytes.extend_from_slice(b"220 (vsFTPd 3.0.5)");
    let result = ScanResult {
        port: 21,
        method: ScanMode::Tcp,
        transport: ScanMode::Tcp,
        status: PortStatus::Open,
        service: None,
        elapsed: Duration::ZERO,
        error: None,
        observation: Some("read timed out".into()),
        banner: Some(bytes),
        service_information: None,
        rpc_mappings: None,
    };
    let prompt = super::build_prompt(&[result], &[]);
    assert!(prompt.contains("vsFTPd 3.0.5"));
    assert!(prompt.contains("Read outcome: read timed out"));
    assert!(!prompt.contains("preview truncated"));
}

#[test]
fn includes_structured_ssh_software_and_version_in_research_context() {
    use crate::mapper::service_information::map_tcp_service;
    use crate::model::{PortStatus, ScanMode, ScanResult};
    use std::time::Duration;

    let result = ScanResult {
        port: 2222,
        method: ScanMode::Tcp,
        transport: ScanMode::Tcp,
        status: PortStatus::Open,
        service: Some("ssh".into()),
        elapsed: Duration::ZERO,
        error: None,
        observation: Some("peer closed connection".into()),
        banner: Some(b"SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4\r\n".to_vec()),
        rpc_mappings: None,
        service_information: Some(map_tcp_service(
            "ssh",
            Some("OpenSSH"),
            Some("10.0p2"),
            Some("Debian-7+deb13u4"),
        )),
    };
    let prompt = super::build_prompt(&[result], &[]);
    assert!(prompt.contains("product OpenSSH; version 10.0p2; comments Debian-7+deb13u4"));
    assert!(prompt.contains("Read outcome: peer closed connection"));
}
