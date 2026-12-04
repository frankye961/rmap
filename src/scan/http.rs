//! HTTP and HTTPS response probes for open TCP candidate ports.

use std::net::SocketAddr;
use std::time::Duration;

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

pub(super) use constants::PASSIVE_GREETING_WAIT;
use constants::{HTTP_PORTS, HTTPS_PORTS};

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

fn client(timeout: Duration) -> Result<Client, reqwest::Error> {
    Client::builder()
        .timeout(timeout)
        .redirect(Policy::none())
        .no_proxy()
        .build()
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
