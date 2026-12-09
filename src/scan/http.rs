//! HTTP and HTTPS response probes for open TCP candidate ports.

use std::future::Future;
use std::net::{SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use reqwest::{
    Client, Request, StatusCode, Version,
    header::{HeaderMap, HeaderValue, SERVER},
    redirect::Policy,
};

use super::identify;
use crate::model::http::HttpProbeResult;
use crate::model::service_information::ServiceInformation;
use crate::utils::banner::{PREVIEW_BYTES, escape_bytes};

mod constants;
mod evidence;

use constants::{HTTP_DEADLINE_ERROR, HTTP_PORTS, HTTPS_PORTS};

/// Decide whether an open port is a candidate for a plain HTTP probe.
///
/// Select a probe using the port as a hint; the response establishes the service.
pub(super) fn is_http_candidate(_port: u16) -> bool {
    HTTP_PORTS.contains(&_port)
}

/// Select a TLS-wrapped HTTP probe; the port alone does not identify HTTPS.
pub(super) fn is_https_candidate(_port: u16) -> bool {
    HTTPS_PORTS.contains(&_port)
}

fn client_builder(timeout: Duration) -> reqwest::ClientBuilder {
    Client::builder()
        .timeout(timeout)
        .redirect(Policy::none())
        .no_proxy()
}

fn client(timeout: Duration) -> Result<Client, reqwest::Error> {
    client_builder(timeout).build()
}

fn https_head_request(client: &Client, target: SocketAddr) -> Result<Request, reqwest::Error> {
    client.head(format!("https://{target}/")).build()
}

fn head_request(client: &Client, target: SocketAddr) -> Result<Request, reqwest::Error> {
    client.head(format!("http://{target}/")).build()
}

/// Select the request for a candidate already chosen by the TCP scanner.
fn probe_request(client: &Client, target: SocketAddr) -> Result<Request, reqwest::Error> {
    if is_http_candidate(target.port()) {
        head_request(client, target)
    } else {
        https_head_request(client, target)
    }
}

fn server_observation(server: Option<&HeaderValue>) -> Option<String> {
    server.map(|server| {
        let server_preview = escape_bytes(server.as_bytes(), PREVIEW_BYTES);
        format!("Server: {server_preview}")
    })
}

/// Interpret an HTTP response after execution succeeds, retaining its request scheme.
pub(super) fn response_information(
    server: Option<&HeaderValue>,
    is_https: bool,
) -> (ServiceInformation, Option<String>) {
    let mut information =
        identify::identify_http_server(server.and_then(|value| value.to_str().ok()));
    if is_https {
        information.service = Some("https".to_string());
    }
    (information, server_observation(server))
}

pub async fn probe(
    target: SocketAddr,
    timeout: Duration,
) -> Result<HttpProbeResult, reqwest::Error> {
    let client = client(timeout)?;
    let request = probe_request(&client, target)?;
    let is_https = request.url().scheme() == "https";
    let response = client.execute(request).await?;
    Ok(response_result(
        response.version(),
        response.status(),
        response.headers(),
        is_https,
    ))
}

/// Execute a reserved plain HTTP `HEAD /`, independently of candidate-port hints.
/// The caller must pass the reservation gate first. Recheck the session deadline
/// before connecting and enforce it throughout I/O, with redirects and proxies disabled.
/// Retain bounded response metadata without reading a response body or changing scan results.
pub(crate) async fn execute_http_head(
    _target: SocketAddrV4,
    _deadline: Instant,
) -> Result<HttpProbeResult, String> {
    execute_http_head_with(_target, _deadline, exchange_head).await
}

pub(crate) async fn execute_https_head(
    target: SocketAddrV4,
    deadline: Instant,
) -> Result<HttpProbeResult, String> {
    execute_head_with(target, deadline, true, exchange_head).await
}

async fn exchange_head(
    client: Client,
    request: Request,
) -> Result<HttpProbeResult, reqwest::Error> {
    let is_https = request.url().scheme() == "https";
    let response = client.execute(request).await?;
    Ok(response_result(
        response.version(),
        response.status(),
        response.headers(),
        is_https,
    ))
}

/// Inject the exchange in offline tests; request preparation and deadline enforcement stay shared.
async fn execute_http_head_with<F>(
    _target: SocketAddrV4,
    _deadline: Instant,
    _exchange: impl FnOnce(Client, Request) -> F,
) -> Result<HttpProbeResult, String>
where
    F: Future<Output = Result<HttpProbeResult, reqwest::Error>>,
{
    execute_head_with(_target, _deadline, false, _exchange).await
}

async fn execute_head_with<F>(
    _target: SocketAddrV4,
    _deadline: Instant,
    is_https: bool,
    _exchange: impl FnOnce(Client, Request) -> F,
) -> Result<HttpProbeResult, String>
where
    F: Future<Output = Result<HttpProbeResult, reqwest::Error>>,
{
    let _remaining_time = _deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(HTTP_DEADLINE_ERROR)?;
    let _client = client_builder(_remaining_time)
        .retry(reqwest::retry::never())
        .build()
        .map_err(|error| format!("HTTP client initialization failed: {error}"))?;
    let _sock_target = SocketAddr::V4(_target);
    let _req = if is_https {
        https_head_request(&_client, _sock_target)
    } else {
        head_request(&_client, _sock_target)
    }
    .map_err(|error| format!("HTTP HEAD request preparation failed: {error}"))?;

    if Instant::now() >= _deadline {
        return Err(HTTP_DEADLINE_ERROR.into());
    }
    let _tokio_deadline = tokio::time::Instant::from_std(_deadline);

    let _result =
        tokio::time::timeout_at(_tokio_deadline, async { _exchange(_client, _req).await })
            .await
            .map_err(|_| HTTP_DEADLINE_ERROR.to_string())?;
    // A ready future may finish on the same poll that reaches the timeout.
    if Instant::now() >= _deadline {
        return Err(HTTP_DEADLINE_ERROR.into());
    }
    _result.map_err(|error| format!("HTTP HEAD request failed: {error}"))
}

/// Keep bounded response evidence even when its Server header cannot be interpreted.
pub(super) fn response_result(
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    is_https: bool,
) -> HttpProbeResult {
    let response = evidence::capture_response(version, status, headers, is_https);
    let server = headers.get(SERVER);
    let server_complete = response
        .headers
        .iter()
        .any(|header| header.name == SERVER.as_str() && !header.truncated);
    let (information, mut observation) =
        response_information(server.filter(|_| server_complete), is_https);
    if !server_complete {
        observation = server_observation(server);
    }
    HttpProbeResult {
        information,
        observation,
        response,
    }
}

#[cfg(test)]
#[path = "../../tests/scan/http.rs"]
mod tests;
