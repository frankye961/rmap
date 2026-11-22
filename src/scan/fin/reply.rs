use crate::model::syn::{ParsedIpv4Packet, TcpReply};
use crate::scan::fin::FinProbe;
use crate::scan::raw_tcp::constants::{FLAG_ACK, FLAG_FIN, FLAG_SYN};

pub(super) fn match_fin_probe(
    _probe: &FinProbe,
    _parsed_ipv4_packet: ParsedIpv4Packet,
    _reply: TcpReply,
) -> bool {
    let _packet_src = _parsed_ipv4_packet.source;
    let _packet_dst = _parsed_ipv4_packet.destination;
    let _probe_src_ip = *_probe.source.ip();
    let _probe_src_port = _probe.source.port();
    let _probe_dest = *_probe.destination.ip();
    let _probe_port = _probe.destination.port();
    let _reply_src = _reply.source_port;
    let flag = _reply.flags;

    if _packet_src != _probe_dest {
        return false;
    }

    if _reply_src != _probe_port {
        return false;
    }

    if _packet_dst != _probe_src_ip {
        return false;
    }

    if flag == FLAG_SYN || flag == FLAG_FIN {
        return false;
    }

    // FIN occupies one sequence number, even when the probe carries no payload.
    if flag & FLAG_ACK == 0
        || _reply.acknowledgment_number != _probe.sequence_number.wrapping_add(1)
    {
        return false;
    }
    true
}

#[cfg(test)]
#[path = "../../../tests/scan/fin_reply.rs"]
mod tests;
