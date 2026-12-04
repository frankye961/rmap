//! MQTT 3.1.1 CONNECT/CONNACK identification, without publishing or subscribing.

use super::probe;
use crate::mapper::service_information::map_tcp_service;
use crate::model::service_information::ServiceInformation;
use crate::model::service_probe::ServiceProbeOutcome;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant as Deadline;

const PORT: u16 = 1883;
const MAX_CLIENT_ID: usize = 23;
const REPLY_BYTES: usize = 4;
const DISCONNECT: &[u8] = &[0xe0, 0x00];

pub(super) fn is_candidate(port: u16) -> bool {
    port == PORT
}

fn request(client_id: &str) -> Result<Vec<u8>, String> {
    if client_id.is_empty()
        || client_id.len() > MAX_CLIENT_ID
        || !client_id.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err("MQTT client ID must contain 1-23 ASCII letters or digits".into());
    }
    // MQTT name, protocol level 4, clean session, no will or credentials, keep-alive 5s.
    let mut bytes = vec![
        0x10,
        (12 + client_id.len()) as u8,
        0,
        4,
        b'M',
        b'Q',
        b'T',
        b'T',
        4,
        2,
        0,
        5,
        0,
        client_id.len() as u8,
    ];
    bytes.extend_from_slice(client_id.as_bytes());
    Ok(bytes)
}

fn response_information(bytes: &[u8]) -> Result<ServiceInformation, String> {
    if bytes.len() != REPLY_BYTES || bytes[..2] != [0x20, 2] || bytes[2] != 0 {
        return Err("invalid MQTT CONNACK header or clean-session flags".into());
    }
    let result = match bytes[3] {
        0 => "connection accepted",
        1 => "protocol level refused",
        2 => "client identifier refused",
        3 => "broker unavailable",
        4 => "credentials required or rejected",
        5 => "not authorized",
        _ => return Err("invalid MQTT CONNACK return code".into()),
    };
    Ok(map_tcp_service(
        "mqtt",
        None,
        None,
        Some(&format!("CONNACK to MQTT 3.1.1 CONNECT; {result}")),
    ))
}

async fn exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: &[u8],
    response: &mut Vec<u8>,
    deadline: Deadline,
) -> Result<ServiceInformation, String> {
    probe::write(stream, request, deadline).await?;
    probe::read_to(stream, response, REPLY_BYTES, REPLY_BYTES, deadline).await?;
    response_information(response)
}

pub(super) async fn probe(target: SocketAddr, timeout: Duration) -> ServiceProbeOutcome {
    let started = Instant::now();
    let deadline = Deadline::now() + timeout;
    let mut evidence = probe::evidence("mqtt");
    let result = async {
        let id = getrandom::u64().map_err(|e| format!("could not generate MQTT client ID: {e}"))?;
        evidence.request = request(&format!("rmap{id:016x}"))?;
        let mut stream = probe::connect(target, deadline).await?;
        let information = exchange(
            &mut stream,
            &evidence.request,
            &mut evidence.response,
            deadline,
        )
        .await?;
        if evidence.response[3] == 0
            && let Err(error) = probe::write(&mut stream, DISCONNECT, deadline).await
        {
            evidence.error = Some(format!("identified MQTT; disconnect failed: {error}"));
        }
        Ok(information)
    }
    .await;
    probe::finish(evidence, result, started)
}

#[cfg(test)]
#[path = "../../tests/scan/mqtt.rs"]
mod tests;
