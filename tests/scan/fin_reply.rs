//! FIN correlation and bounded receive fixtures; no sockets or live probes.

use super::{finish_fin_probe, interpret_fin_reply, match_fin_probe, wait_for_fin_reply};
use crate::model::syn::{ParsedIpv4Packet, TcpReply};
use crate::model::{PortStatus, ScanMode, ScanResult};
use crate::scan::fin::FinProbe;
use std::cell::Cell;
use std::collections::VecDeque;
use std::future::{pending, ready};
use std::io::{self, ErrorKind};
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};
use tokio::time::Instant as Deadline;

// Independent wire fixture: 198.51.100.20:443 -> 192.0.2.10:40000,
// RST/ACK acknowledging FIN sequence 1000. IPv4 checksum 0x7c4a;
// IPv4 pseudo-header/TCP checksum 0x1d9a, computed outside production helpers.
const RESET_PACKET: [u8; 40] = [
    0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x00, 0x00, 0x40, 0x06, 0x7c, 0x4a, 0xc6, 0x33, 0x64, 0x14,
    0xc0, 0x00, 0x02, 0x0a, 0x01, 0xbb, 0x9c, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe9,
    0x50, 0x14, 0x04, 0x00, 0x1d, 0x9a, 0x00, 0x00,
];

fn reset_fixture(sequence_number: u32) -> (FinProbe, ParsedIpv4Packet<'static>, TcpReply) {
    let probe = FinProbe {
        source: SocketAddrV4::new([192, 0, 2, 10].into(), 40000),
        destination: SocketAddrV4::new([198, 51, 100, 20].into(), 443),
        sequence_number,
    };
    let packet = ParsedIpv4Packet {
        source: *probe.destination.ip(),
        destination: *probe.source.ip(),
        tcp_segment: &[], // Matching uses fields already validated by the parsers.
    };
    let reply = TcpReply {
        source_port: probe.destination.port(),
        destination_port: probe.source.port(),
        sequence_number: 0,
        acknowledgment_number: 1001,
        flags: 0x14, // Independent TCP wire value: RST | ACK.
    };
    (probe, packet, reply)
}

#[test]
fn accepts_the_acknowledgment_of_a_payload_free_fin() {
    let (probe, packet, reply) = reset_fixture(1000);
    assert!(match_fin_probe(&probe, &packet, &reply));
}

#[test]
fn rejects_each_incorrect_ip_address_or_port() {
    for field in 0..4 {
        let (probe, mut packet, mut reply) = reset_fixture(1000);
        match field {
            0 => packet.source = [203, 0, 113, 1].into(),
            1 => packet.destination = [203, 0, 113, 2].into(),
            2 => reply.source_port += 1,
            _ => reply.destination_port += 1,
        }
        assert!(!match_fin_probe(&probe, &packet, &reply));
    }
}

#[test]
fn rejects_wrong_acknowledgments_and_missing_ack_flag() {
    for acknowledgment in [0, 1000, 1002] {
        let (probe, packet, mut reply) = reset_fixture(1000);
        reply.acknowledgment_number = acknowledgment;
        assert!(!match_fin_probe(&probe, &packet, &reply));
    }

    let (probe, packet, mut reply) = reset_fixture(1000);
    reply.flags = 0x04; // RST without ACK; its acknowledgment field is not significant.
    assert!(!match_fin_probe(&probe, &packet, &reply));
}

#[test]
fn rejects_missing_reset_and_syn_or_fin_flag_combinations() {
    // Independent wire values: no flags, ACK, SYN/ACK, FIN/ACK,
    // and RST/ACK combined with SYN, FIN, or both.
    for flags in [0x00, 0x10, 0x12, 0x11, 0x16, 0x15, 0x17] {
        let (probe, packet, mut reply) = reset_fixture(1000);
        reply.flags = flags;
        assert!(
            !match_fin_probe(&probe, &packet, &reply),
            "Unexpected match for flags {flags:#04x}"
        );
    }
}

#[test]
fn wraps_the_expected_acknowledgment_at_the_sequence_boundary() {
    let (probe, packet, mut reply) = reset_fixture(u32::MAX);
    reply.acknowledgment_number = 0;
    assert!(match_fin_probe(&probe, &packet, &reply));

    let (probe, packet, mut reply) = reset_fixture(u32::MAX);
    reply.acknowledgment_number = u32::MAX;
    assert!(!match_fin_probe(&probe, &packet, &reply));
}

#[test]
fn interpretation_preserves_a_matching_reset_and_rejects_invalid_packets() {
    let (probe, _, _) = reset_fixture(1000);
    let (status, reply) = interpret_fin_reply(&RESET_PACKET, &probe)
        .unwrap()
        .expect("A matching reset should produce measured evidence");
    assert_eq!(status, PortStatus::Closed);
    assert_eq!(reply.source_port, 443);
    assert_eq!(reply.destination_port, 40000);
    assert_eq!(reply.sequence_number, 0);
    assert_eq!(reply.acknowledgment_number, 1001);
    assert_eq!(reply.flags, 0x14);

    let (unrelated_probe, _, _) = reset_fixture(2000);
    assert!(
        interpret_fin_reply(&RESET_PACKET, &unrelated_probe)
            .unwrap()
            .is_none()
    );

    let mut invalid_ip = RESET_PACKET;
    invalid_ip[8] ^= 1;
    let mut invalid_tcp = RESET_PACKET;
    invalid_tcp[24] ^= 1;
    for bytes in [
        Vec::new(),
        RESET_PACKET[..39].to_vec(),
        invalid_ip.to_vec(),
        invalid_tcp.to_vec(),
    ] {
        assert!(interpret_fin_reply(&bytes, &probe).is_err());
    }
}

#[tokio::test]
async fn receive_loop_discards_invalid_and_unrelated_packets_then_returns_evidence() {
    let (probe, _, _) = reset_fixture(1000);
    let mut unrelated = RESET_PACKET;
    unrelated[21] = 0xbc; // Source port 444; independently recomputed checksum.
    unrelated[36..38].copy_from_slice(&[0x1d, 0x99]);
    assert!(interpret_fin_reply(&unrelated, &probe).unwrap().is_none());
    let mut non_reset = RESET_PACKET;
    non_reset[33] = 0x10; // ACK only; independently recomputed checksum.
    non_reset[36..38].copy_from_slice(&[0x1d, 0x9e]);
    assert!(interpret_fin_reply(&non_reset, &probe).unwrap().is_none());

    let mut packets = VecDeque::from([
        Vec::new(),
        unrelated.to_vec(),
        non_reset.to_vec(),
        RESET_PACKET.to_vec(),
    ]);
    let deadline = Deadline::now() + Duration::from_secs(1);
    let reads = Cell::new(0);
    let mut receive = |passed_deadline| {
        assert_eq!(passed_deadline, deadline);
        reads.set(reads.get() + 1);
        ready(Ok(packets
            .pop_front()
            .expect("Read past the matching reset")))
    };

    let (status, reply) = wait_for_fin_reply(&probe, deadline, &mut receive)
        .await
        .unwrap();
    assert_eq!(reads.get(), 4);
    assert_eq!(status, PortStatus::Closed);
    assert_eq!(reply.source_port, 443);
    assert_eq!(reply.destination_port, 40000);
    assert_eq!(reply.sequence_number, 0);
    assert_eq!(reply.acknowledgment_number, 1001);
    assert_eq!(reply.flags, 0x14);
}

#[tokio::test]
async fn receive_loop_does_not_receive_after_an_expired_deadline() {
    let (probe, _, _) = reset_fixture(1000);
    let mut receive = |_| -> std::future::Ready<io::Result<Vec<u8>>> {
        panic!("Expired probes must not start another receive")
    };
    let error = wait_for_fin_reply(&probe, Deadline::now(), &mut receive)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
}

#[tokio::test]
async fn receive_loop_bounds_a_receiver_that_never_completes() {
    let (probe, _, _) = reset_fixture(1000);
    let deadline = Deadline::now() + Duration::from_millis(20);
    let mut receive = |passed_deadline| {
        assert_eq!(passed_deadline, deadline);
        pending::<io::Result<Vec<u8>>>()
    };
    let error = tokio::time::timeout(
        Duration::from_secs(1),
        wait_for_fin_reply(&probe, deadline, &mut receive),
    )
    .await
    .expect("The probe deadline must bound a pending receive")
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(Deadline::now() >= deadline);
}

#[tokio::test]
async fn receive_loop_preserves_receive_failures_after_discarding_a_packet() {
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::ConnectionReset,
        ErrorKind::TimedOut,
    ] {
        let (probe, _, _) = reset_fixture(1000);
        let deadline = Deadline::now() + Duration::from_secs(1);
        let reads = Cell::new(0);
        let mut receive = |passed_deadline| {
            assert_eq!(passed_deadline, deadline);
            reads.set(reads.get() + 1);
            ready(if reads.get() == 1 {
                Ok(Vec::new())
            } else {
                Err(io::Error::new(kind, "fixture receive failure"))
            })
        };
        let error = wait_for_fin_reply(&probe, deadline, &mut receive)
            .await
            .unwrap_err();
        assert_eq!(reads.get(), 2);
        assert_eq!(error.kind(), kind);
        assert_eq!(error.to_string(), "fixture receive failure");
    }
}

#[tokio::test]
async fn continuous_invalid_packets_do_not_extend_the_deadline() {
    let (probe, _, _) = reset_fixture(1000);
    let deadline = Deadline::now() + Duration::from_millis(20);
    let mut receive = |passed_deadline| {
        assert_eq!(passed_deadline, deadline);
        ready(Ok(vec![0; 3]))
    };
    let error = tokio::time::timeout(
        Duration::from_secs(1),
        wait_for_fin_reply(&probe, deadline, &mut receive),
    )
    .await
    .expect("Discarded packets must not keep a probe alive indefinitely")
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(Deadline::now() >= deadline);
}

#[tokio::test]
async fn discarded_packets_do_not_starve_other_futures() {
    let (probe, _, _) = reset_fixture(1000);
    let deadline = Deadline::now() + Duration::from_secs(1);
    let other_future_ran = Cell::new(false);
    let mut receive = |_| {
        ready(Ok(if other_future_ran.get() {
            RESET_PACKET.to_vec()
        } else {
            Vec::new()
        }))
    };
    let (result, ()) = tokio::join!(
        biased;
        wait_for_fin_reply(&probe, deadline, &mut receive),
        async { other_future_ran.set(true) },
    );
    assert_eq!(result.unwrap().0, PortStatus::Closed);
    assert!(other_future_ran.get());
}

fn assert_fin_metadata(result: &ScanResult, started: Instant) {
    assert_eq!(result.port, 443);
    assert_eq!(result.method, ScanMode::Fin);
    assert_eq!(result.transport, ScanMode::Tcp);
    assert!(result.elapsed >= Duration::from_millis(10));
    assert!(result.elapsed <= started.elapsed());
    assert!(result.service.is_none());
    assert!(result.banner.is_none());
    assert!(result.service_information.is_none());
    assert!(result.rpc_mappings.is_none());
}

#[tokio::test]
async fn finish_preserves_closed_status_and_matching_reset_evidence() {
    let (probe, _, _) = reset_fixture(1000);
    let started = Instant::now() - Duration::from_millis(10);
    let deadline = Deadline::now() + Duration::from_secs(1);
    let result = finish_fin_probe(&probe, started, deadline, |_| {
        ready(Ok(RESET_PACKET.to_vec()))
    })
    .await
    .unwrap();

    assert_fin_metadata(&result, started);
    assert_eq!(result.status, PortStatus::Closed);
    assert_eq!(
        result.observation.as_deref(),
        Some(
            "Matching TCP RST/ACK received in response to FIN probe; sequence 0; acknowledgment 1001"
        )
    );
    assert!(result.error.is_none());
}

#[tokio::test]
async fn finish_reports_silence_as_open_or_filtered_without_service_evidence() {
    let (probe, _, _) = reset_fixture(1000);
    let started = Instant::now() - Duration::from_millis(10);
    let deadline = Deadline::now() + Duration::from_millis(20);
    let result = finish_fin_probe(&probe, started, deadline, |_| {
        pending::<io::Result<Vec<u8>>>()
    })
    .await
    .unwrap();

    assert_fin_metadata(&result, started);
    assert_eq!(result.status, PortStatus::OpenOrFiltered);
    assert!(result.observation.is_none());
    let error = result
        .error
        .as_deref()
        .expect("Timeout must retain its reason");
    assert!(error.contains("No matching TCP response before FIN deadline"));
    assert!(error.contains("the port may be open or filtered"));
}

#[tokio::test]
async fn finish_preserves_local_failures_without_claiming_a_remote_state() {
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::ConnectionReset,
        ErrorKind::UnexpectedEof,
    ] {
        let (probe, _, _) = reset_fixture(1000);
        let started = Instant::now() - Duration::from_millis(10);
        let deadline = Deadline::now() + Duration::from_secs(1);
        let result = finish_fin_probe(&probe, started, deadline, |_| {
            ready(Err(io::Error::new(kind, "fixture receive failure")))
        })
        .await
        .unwrap();

        assert_fin_metadata(&result, started);
        assert_eq!(result.status, PortStatus::Unknown);
        assert!(result.observation.is_none());
        assert_eq!(
            result.error.as_deref(),
            Some("Raw TCP FIN receive failed: fixture receive failure")
        );
    }
}

#[tokio::test]
async fn cli_selected_fin_runs_through_the_worker_with_fixture_receive_outcomes() {
    let args = [
        "--tcp",
        "--fin",
        "--target",
        "198.51.100.20",
        "--ports",
        "443-445",
        "--concurrency",
        "2",
    ]
    .map(String::from);
    let config = crate::cli::parse_cli(&args).unwrap();
    let targets: Vec<std::net::SocketAddr> = config
        .ports
        .iter()
        .map(|port| format!("{}:{port}", config.target[0]).parse().unwrap())
        .collect();
    let mut completed = 0;
    let results = crate::scan::worker::run(
        &targets,
        config.concurrency,
        config.mode,
        |target| async move {
            let (mut probe, _, _) = reset_fixture(1000);
            probe.destination = match target {
                std::net::SocketAddr::V4(address) => address,
                _ => panic!("The CLI must select IPv4 targets"),
            };
            let deadline = Deadline::now() + Duration::from_secs(1);
            finish_fin_probe(&probe, Instant::now(), deadline, |_| {
                ready(match target.port() {
                    443 => Ok(RESET_PACKET.to_vec()),
                    444 => Err(io::Error::new(ErrorKind::TimedOut, "fixture silence")),
                    _ => Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "fixture local failure",
                    )),
                })
            })
            .await
            .unwrap()
        },
        |count, _| completed = count,
    )
    .await
    .unwrap();

    assert_eq!(completed, 3);
    assert_eq!(
        results.iter().map(|result| result.port).collect::<Vec<_>>(),
        [443, 444, 445]
    );
    assert_eq!(results[0].status, PortStatus::Closed);
    assert_eq!(results[1].status, PortStatus::OpenOrFiltered);
    assert_eq!(results[2].status, PortStatus::Unknown);
    assert!(
        results
            .iter()
            .all(|result| result.method == ScanMode::Fin && result.transport == ScanMode::Tcp)
    );
}
