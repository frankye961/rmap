use crate::model::syn::{ParsedIpv4Packet, TcpReply};
use crate::model::{PortStatus, ScanMode, ScanResult};
use crate::scan::fin::FinProbe;
use crate::scan::raw_tcp::constants::{FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN};
use crate::scan::raw_tcp::packet::{parse_ipv4_packet, parse_tcp_reply, reply_matches_endpoints};
use crate::scan::raw_tcp::socket::{check_deadline, timeout_error};
use std::future::Future;
use std::io;
use std::time::Instant;
use tokio::time::{Instant as Deadline, timeout_at};

pub(super) fn match_fin_probe(
    _probe: &FinProbe,
    _parsed_ipv4_packet: &ParsedIpv4Packet,
    _reply: &TcpReply,
) -> bool {
    if !reply_matches_endpoints(
        _probe.source,
        _probe.destination,
        _parsed_ipv4_packet,
        _reply,
    ) {
        return false;
    }

    let flag = _reply.flags;
    if flag & FLAG_RST == 0 || flag & (FLAG_SYN | FLAG_FIN) != 0 {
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

/// Interpret one received packet and retain a matching FIN response as evidence.
pub(super) fn interpret_fin_reply(
    _bytes: &[u8],
    _probe: &FinProbe,
) -> Result<Option<(PortStatus, TcpReply)>, String> {
    let _ipv4_packet = parse_ipv4_packet(_bytes)?;
    let _reply = parse_tcp_reply(&_ipv4_packet)?;
    match match_fin_probe(_probe, &_ipv4_packet, &_reply) {
        true => Ok(Some((PortStatus::Closed, _reply))),
        false => Ok(None),
    }
}

/// Wait for a matching FIN response under one deadline; injectable I/O supports offline tests.
pub(super) async fn wait_for_fin_reply<R, RF>(
    _probe: &FinProbe,
    _deadline: Deadline,
    _receive: &mut R,
) -> io::Result<(PortStatus, TcpReply)>
where
    R: FnMut(Deadline) -> RF,
    RF: Future<Output = io::Result<Vec<u8>>>,
{
    loop {
        check_deadline(_deadline)?;
        let _bytes = timeout_at(_deadline, _receive(_deadline))
            .await
            .map_err(|_| timeout_error())??;
        check_deadline(_deadline)?;
        if let Ok(Some(_result)) = interpret_fin_reply(&_bytes, _probe) {
            return Ok(_result);
        }
        tokio::task::yield_now().await;
    }
}

/// Map a FIN receive outcome into a measured result, preserving uncertainty and errors.
pub(super) async fn finish_fin_probe<R, RF>(
    _probe: &FinProbe,
    _started: Instant,
    _deadline: Deadline,
    _receive: R,
) -> Result<ScanResult, String>
where
    R: FnMut(Deadline) -> RF,
    RF: Future<Output = io::Result<Vec<u8>>>,
{
    let mut _receive = _receive;
    let _outcome = wait_for_fin_reply(_probe, _deadline, &mut _receive).await;
    let (_status, _observation, _error) = match _outcome {
        Ok((_status, _reply)) => (
            _status,
            Some(format!(
                "Matching TCP RST/ACK received in response to FIN probe; sequence {}; acknowledgment {}",
                _reply.sequence_number, _reply.acknowledgment_number
            )),
            None,
        ),
        Err(_error) if _error.kind() == io::ErrorKind::TimedOut => (
            PortStatus::OpenOrFiltered,
            None,
            Some(format!(
                "No matching TCP response before FIN deadline; the port may be open or filtered: {_error}"
            )),
        ),
        Err(_error) => (
            PortStatus::Unknown,
            None,
            Some(format!("Raw TCP FIN receive failed: {_error}")),
        ),
    };
    let mut _result = ScanResult::new(
        _probe.destination.port(),
        ScanMode::Fin,
        _status,
        _started.elapsed(),
    );
    _result.observation = _observation;
    _result.error = _error;
    Ok(_result)
}

#[cfg(test)]
#[path = "../../../tests/scan/fin_reply.rs"]
mod tests;
