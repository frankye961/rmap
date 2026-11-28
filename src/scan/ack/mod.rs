use std::net::{SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use socket2::Socket;
use tokio::io::unix::AsyncFd;
use tokio::time::Instant as Deadline;

use self::constants::TCP_HEADER_BYTES;
use self::probe::prepare_probe;
use self::reply::finish_ack_probe;
use crate::mapper::scan_result::map_probe_failure;
use crate::model::{ScanMode, ScanResult};
use crate::scan::raw_tcp::socket::{receive_raw_packet, send_tcp_header};

mod constants;
mod packet;
mod probe;
mod reply;

/// Retain exactly the values sent so a response can be correlated with its request.
#[derive(Debug)]
pub(super) struct AckProbe {
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
    pub sequence_number: u32,
    pub acknowledgment_number: u32,
}

/// Keep the source-port reservation and raw socket alive for the whole exchange.
pub(super) struct PreparedProbe {
    pub _source_socket: Socket,
    pub probe: AckProbe,
    pub header: [u8; TCP_HEADER_BYTES],
    pub socket: AsyncFd<Socket>,
}

/// Keep both sockets alive while sending and receiving under the same deadline.
pub(super) async fn scan_port(_target: SocketAddr, _timeout: Duration) -> ScanResult {
    let _started = Instant::now();
    let _prepared = match prepare_probe(_target) {
        Ok(_prepared) => _prepared,
        Err(_error) => {
            return map_probe_failure(_target, ScanMode::Ack, _started.elapsed(), _error);
        }
    };
    let _deadline = Deadline::now() + _timeout;
    let _socket = &_prepared.socket;
    let _probe = &_prepared.probe;

    if let Err(_error) = send_tcp_header(
        _socket,
        &_prepared.header,
        *_probe.destination.ip(),
        _deadline,
    )
    .await
    {
        return map_probe_failure(
            _target,
            ScanMode::Ack,
            _started.elapsed(),
            format!("Failed to send ACK probe: {_error}"),
        );
    }

    match finish_ack_probe(_probe, _started, _deadline, |_deadline| {
        receive_raw_packet(_socket, _deadline)
    })
    .await
    {
        Ok(_result) => _result,
        Err(_error) => map_probe_failure(_target, ScanMode::Ack, _started.elapsed(), _error),
    }
}

#[cfg(test)]
#[path = "../../../tests/scan/ack_flow.rs"]
mod tests;
