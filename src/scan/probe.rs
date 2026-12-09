//! Shared bounded stream mechanics; protocol encoding and validation stay in their modules.

use crate::model::service_information::ServiceInformation;
use crate::model::service_probe::{ServiceProbeEvidence, ServiceProbeOutcome};
use std::net::SocketAddr;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant as Deadline, timeout_at};

pub(super) async fn connect(target: SocketAddr, deadline: Deadline) -> Result<TcpStream, String> {
    if Deadline::now() >= deadline {
        return Err("connection deadline expired".into());
    }
    timeout_at(deadline, TcpStream::connect(target))
        .await
        .map_err(|_| "connection timed out".to_string())?
        .map_err(|error| format!("connection failed: {error}"))
}

pub(super) async fn write(
    stream: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
    deadline: Deadline,
) -> Result<(), String> {
    if Deadline::now() >= deadline {
        return Err("write deadline expired".into());
    }
    timeout_at(deadline, stream.write_all(bytes))
        .await
        .map_err(|_| "write timed out".to_string())?
        .map_err(|error| format!("write failed: {error}"))
}

/// Retain partial bytes on EOF, timeout, or read error; check size before allocating.
pub(super) async fn read_to(
    stream: &mut (impl AsyncRead + Unpin),
    bytes: &mut Vec<u8>,
    length: usize,
    limit: usize,
    deadline: Deadline,
) -> Result<(), String> {
    if length > limit {
        return Err("response exceeds capture limit".into());
    }
    let mut chunk = [0; 64];
    while bytes.len() < length {
        if Deadline::now() >= deadline {
            return Err("read deadline expired".into());
        }
        let count = chunk.len().min(length - bytes.len());
        let received = timeout_at(deadline, stream.read(&mut chunk[..count]))
            .await
            .map_err(|_| "read timed out".to_string())?
            .map_err(|error| format!("read failed: {error}"))?;
        if received == 0 {
            return Err("peer closed an incomplete response".into());
        }
        bytes.extend_from_slice(&chunk[..received]);
    }
    Ok(())
}

pub(super) fn evidence(protocol: &str) -> ServiceProbeEvidence {
    ServiceProbeEvidence {
        protocol: protocol.into(),
        request: Vec::new(),
        response: Vec::new(),
        error: None,
        elapsed: Default::default(),
    }
}

pub(super) fn finish(
    mut evidence: ServiceProbeEvidence,
    result: Result<ServiceInformation, String>,
    started: Instant,
) -> ServiceProbeOutcome {
    evidence.elapsed = started.elapsed();
    let information = match result {
        Ok(information) => Some(information),
        Err(error) => {
            evidence.error = Some(error);
            None
        }
    };
    ServiceProbeOutcome {
        rpc_mappings: None,
        information,
        evidence,
    }
}

#[cfg(test)]
#[path = "../../tests/scan/probe.rs"]
mod tests;
