//! FIN acknowledgment correlation fixtures; no sockets or live probes.

use super::match_fin_probe;
use crate::model::syn::{ParsedIpv4Packet, TcpReply};
use crate::scan::fin::FinProbe;
use std::net::SocketAddrV4;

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
    assert!(match_fin_probe(&probe, packet, reply));
}

#[test]
fn rejects_wrong_acknowledgments_and_missing_ack_flag() {
    for acknowledgment in [0, 1000, 1002] {
        let (probe, packet, mut reply) = reset_fixture(1000);
        reply.acknowledgment_number = acknowledgment;
        assert!(!match_fin_probe(&probe, packet, reply));
    }

    let (probe, packet, mut reply) = reset_fixture(1000);
    reply.flags = 0x04; // RST without ACK; its acknowledgment field is not significant.
    assert!(!match_fin_probe(&probe, packet, reply));
}

#[test]
fn wraps_the_expected_acknowledgment_at_the_sequence_boundary() {
    let (probe, packet, mut reply) = reset_fixture(u32::MAX);
    reply.acknowledgment_number = 0;
    assert!(match_fin_probe(&probe, packet, reply));

    let (probe, packet, mut reply) = reset_fixture(u32::MAX);
    reply.acknowledgment_number = u32::MAX;
    assert!(!match_fin_probe(&probe, packet, reply));
}
