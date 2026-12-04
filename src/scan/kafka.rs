//! Correlated, length-bounded Kafka ApiVersions v0 identification.

use super::probe;
use crate::mapper::service_information::map_tcp_service;
use crate::model::service_information::ServiceInformation;
use crate::model::service_probe::ServiceProbeOutcome;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant as Deadline;

const PORT: u16 = 9092;
const API_VERSIONS: i16 = 18;
const API_VERSION: i16 = 0;
const CLIENT_ID: &[u8] = b"rmap";
const MAX_RESPONSE_BYTES: usize = 4096;
const MAX_APIS: usize = 256;
const MIN_BODY_BYTES: usize = 10;
const API_ENTRY_BYTES: usize = 6;

pub(super) fn is_candidate(port: u16) -> bool {
    port == PORT
}

fn request(correlation: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&API_VERSIONS.to_be_bytes());
    body.extend_from_slice(&API_VERSION.to_be_bytes());
    body.extend_from_slice(&correlation.to_be_bytes());
    body.extend_from_slice(&(CLIENT_ID.len() as i16).to_be_bytes());
    body.extend_from_slice(CLIENT_ID);
    let mut frame = (body.len() as i32).to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    frame
}

fn response_information(frame: &[u8], correlation: u32) -> Result<ServiceInformation, String> {
    if frame.len() < 4 + MIN_BODY_BYTES || frame.len() > 4 + MAX_RESPONSE_BYTES {
        return Err("invalid Kafka response size".into());
    }
    let length = i32::from_be_bytes(frame[..4].try_into().unwrap());
    if length < 0 || length as usize != frame.len() - 4 {
        return Err("Kafka response length mismatch".into());
    }
    if frame[4..8] != correlation.to_be_bytes() {
        return Err("Kafka correlation ID mismatch".into());
    }
    let error = i16::from_be_bytes(frame[8..10].try_into().unwrap());
    if error != 0 {
        return Err(format!(
            "Kafka ApiVersions returned error {error}; identity unconfirmed"
        ));
    }
    let count = i32::from_be_bytes(frame[10..14].try_into().unwrap());
    if count <= 0
        || count as usize > MAX_APIS
        || length as usize != MIN_BODY_BYTES + count as usize * API_ENTRY_BYTES
    {
        return Err("invalid Kafka API array length".into());
    }
    let mut keys = HashSet::new();
    let mut supports_request = false;
    for entry in frame[14..].as_chunks::<API_ENTRY_BYTES>().0 {
        let key = i16::from_be_bytes(entry[..2].try_into().unwrap());
        let min = i16::from_be_bytes(entry[2..4].try_into().unwrap());
        let max = i16::from_be_bytes(entry[4..6].try_into().unwrap());
        if key < 0 || min < 0 || min > max || !keys.insert(key) {
            return Err("invalid or duplicate Kafka API entry".into());
        }
        supports_request |= key == API_VERSIONS && min == API_VERSION;
    }
    if !supports_request {
        return Err("Kafka response does not advertise requested ApiVersions v0".into());
    }
    Ok(map_tcp_service(
        "kafka",
        None,
        None,
        Some(&format!(
            "Kafka ApiVersions v0 response; {count} APIs advertised"
        )),
    ))
}

async fn exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: &[u8],
    response: &mut Vec<u8>,
    correlation: u32,
    deadline: Deadline,
) -> Result<ServiceInformation, String> {
    probe::write(stream, request, deadline).await?;
    probe::read_to(stream, response, 4, MAX_RESPONSE_BYTES + 4, deadline).await?;
    let length = i32::from_be_bytes(response[..4].try_into().unwrap());
    if length < MIN_BODY_BYTES as i32 || length as usize > MAX_RESPONSE_BYTES {
        return Err("invalid Kafka response frame length".into());
    }
    probe::read_to(
        stream,
        response,
        4 + length as usize,
        MAX_RESPONSE_BYTES + 4,
        deadline,
    )
    .await?;
    response_information(response, correlation)
}

pub(super) async fn probe(target: SocketAddr, timeout: Duration) -> ServiceProbeOutcome {
    let started = Instant::now();
    let deadline = Deadline::now() + timeout;
    let mut evidence = probe::evidence("kafka");
    let result = async {
        let correlation = getrandom::u32()
            .map_err(|e| format!("could not generate Kafka correlation ID: {e}"))?
            & i32::MAX as u32;
        evidence.request = request(correlation);
        let mut stream = probe::connect(target, deadline).await?;
        exchange(
            &mut stream,
            &evidence.request,
            &mut evidence.response,
            correlation,
            deadline,
        )
        .await
    }
    .await;
    probe::finish(evidence, result, started)
}

#[cfg(test)]
#[path = "../../tests/scan/kafka.rs"]
mod tests;
