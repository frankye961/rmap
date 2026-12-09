use std::cell::Cell;
use std::future::{pending, ready};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use reqwest::{
    Method, StatusCode, Version,
    header::{HeaderMap, HeaderValue, SERVER},
};

use super::constants::{MAX_HEADER_BYTES, MAX_HEADERS};
use super::{
    client, execute_http_head, execute_http_head_with, head_request, is_http_candidate,
    is_https_candidate, probe_request, response_information, response_result, server_observation,
};
use crate::model::ScanMode;
use crate::model::http::HttpProbeResult;

#[tokio::test]
async fn expired_http_executor_deadlines_are_rejected_before_execution() {
    let target = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 21), 9000);
    let now = Instant::now();
    for deadline in [now, now - Duration::from_secs(1)] {
        let error = execute_http_head(target, deadline).await.unwrap_err();
        assert_eq!(error, "HTTP probe deadline reached");
    }
}

#[tokio::test]
async fn expired_http_deadline_does_not_invoke_the_exchange() {
    let target = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 21), 9000);
    let error = execute_http_head_with(
        target,
        Instant::now(),
        |_, _| -> std::future::Ready<Result<HttpProbeResult, reqwest::Error>> {
            panic!("An expired request must never invoke the exchange")
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error, "HTTP probe deadline reached");
}

#[tokio::test]
async fn bounded_head_uses_plain_http_on_arbitrary_ports_and_retains_non_success_statuses() {
    for (port, status) in [
        (443, StatusCode::MOVED_PERMANENTLY),
        (9000, StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let target = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 21), port);
        let calls = Cell::new(0);
        let deadline = Instant::now() + Duration::from_secs(60);
        let result = execute_http_head_with(target, deadline, |_, request| {
            calls.set(calls.get() + 1);
            assert_eq!(request.method(), Method::HEAD);
            assert_eq!(request.url().scheme(), "http");
            assert_eq!(request.url().host_str(), Some("192.0.2.21"));
            assert_eq!(request.url().port_or_known_default(), Some(port));
            assert_eq!(request.url().path(), "/");
            assert!(request.url().query().is_none());
            assert!(request.body().is_none());
            let mut headers = HeaderMap::new();
            headers.insert(SERVER, HeaderValue::from_static("Apache/2.4.68"));
            // Simulated completed exchange, not a received network response.
            ready(Ok(response_result(
                Version::HTTP_11,
                status,
                &headers,
                false,
            )))
        })
        .await
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert!(!result.response.is_https);
        assert_eq!(result.response.status, status.as_u16());
        assert_eq!(result.response.headers[0].value, b"Apache/2.4.68");
        assert_eq!(result.information.service.as_deref(), Some("http"));
        assert_eq!(result.information.product.as_deref(), Some("Apache"));
    }
}

#[tokio::test]
async fn bounded_head_preserves_http_failures_separately_from_session_expiry() {
    let target = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 21), 9000);
    let deadline = Instant::now() + Duration::from_secs(60);
    let fixture_error = client(Duration::from_secs(1))
        .unwrap()
        .head("http://[invalid")
        .build()
        .unwrap_err();
    let expected = format!("HTTP HEAD request failed: {fixture_error}");
    let calls = Cell::new(0);
    let error = execute_http_head_with(target, deadline, |_, _| {
        calls.set(calls.get() + 1);
        ready(Err(fixture_error))
    })
    .await
    .unwrap_err();
    assert_eq!(calls.get(), 1);
    assert_eq!(error, expected);
}

#[tokio::test(start_paused = true)]
async fn session_deadline_cancels_an_exchange_that_never_completes() {
    struct DropFlag<'a>(&'a Cell<bool>);

    impl Drop for DropFlag<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    let target = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 21), 9000);
    let calls = Cell::new(0);
    let dropped = Cell::new(false);
    let deadline = Instant::now() + Duration::from_secs(60);
    let operation = execute_http_head_with(target, deadline, |_, _| {
        calls.set(calls.get() + 1);
        let flag = DropFlag(&dropped);
        async move {
            let _guard = flag;
            pending::<Result<HttpProbeResult, reqwest::Error>>().await
        }
    });
    let error = tokio::time::timeout(Duration::from_secs(120), operation)
        .await
        .expect("The original session deadline must bound a pending exchange")
        .unwrap_err();
    assert_eq!(error, "HTTP probe deadline reached");
    assert_eq!(calls.get(), 1);
    assert!(dropped.get(), "Timed-out exchanges must be dropped");
    assert!(tokio::time::Instant::now() >= tokio::time::Instant::from_std(deadline));
}

#[test]
fn selects_the_supported_plain_http_candidate_ports() {
    for port in [80, 8000, 8080, 8888, 9080] {
        assert!(is_http_candidate(port), "HTTP candidate {port} was skipped");
    }
}

#[test]
fn does_not_select_other_services_tls_ports_or_neighboring_ports() {
    for port in [
        0,
        21,
        22,
        79,
        81,
        443,
        7999,
        8001,
        8079,
        8081,
        8443,
        8887,
        8889,
        u16::MAX,
    ] {
        assert!(!is_http_candidate(port), "Unexpected HTTP candidate {port}");
    }
}

#[test]
fn selects_only_the_supported_https_candidate_ports() {
    for port in [443, 8443] {
        assert!(is_https_candidate(port));
        assert!(!is_http_candidate(port));
    }
    for port in [0, 22, 80, 442, 444, 8000, 8080, 8442, 8444, 8888, u16::MAX] {
        assert!(
            !is_https_candidate(port),
            "Unexpected HTTPS candidate {port}"
        );
    }
}

#[test]
fn builds_head_request_for_target() {
    let client = client(Duration::from_secs(2)).unwrap();
    for port in [80, 8000, 8080, 8888, 9080] {
        let target = SocketAddr::from(([127, 0, 0, 1], port));
        let request = head_request(&client, target).unwrap();

        assert_eq!(request.method(), Method::HEAD);
        assert_eq!(request.url().scheme(), "http");
        assert_eq!(request.url().host_str(), Some("127.0.0.1"));
        assert_eq!(request.url().port_or_known_default(), Some(port));
        assert_eq!(request.url().path(), "/");
        assert!(request.body().is_none());
    }
}

#[test]
fn selects_head_request_scheme_and_destination_for_each_candidate() {
    let client = client(Duration::from_secs(2)).unwrap();
    for (port, scheme) in [
        (80, "http"),
        (8000, "http"),
        (8080, "http"),
        (8888, "http"),
        (9080, "http"),
        (443, "https"),
        (8443, "https"),
    ] {
        let target = SocketAddr::from(([192, 0, 2, 21], port));
        let request = probe_request(&client, target).unwrap();
        assert_eq!(request.method(), Method::HEAD);
        assert_eq!(request.url().scheme(), scheme);
        assert_eq!(request.url().host_str(), Some("192.0.2.21"));
        assert_eq!(request.url().port_or_known_default(), Some(port));
        assert_eq!(request.url().path(), "/");
        assert!(request.body().is_none());
    }
}

#[test]
fn displays_server_header_without_status_or_byte_count() {
    let server = HeaderValue::from_static("Apache/2.4.68 (Debian)");
    assert_eq!(
        server_observation(Some(&server)).as_deref(),
        Some("Server: Apache/2.4.68 (Debian)")
    );
    assert_eq!(server_observation(None), None);
}

#[test]
fn http_response_supplies_structured_software_and_keeps_the_display_detail() {
    let server = HeaderValue::from_static("Apache/2.4.68 (Debian)");
    let (information, detail) = response_information(Some(&server), false);
    assert_eq!(information.service.as_deref(), Some("http"));
    assert_eq!(information.product.as_deref(), Some("Apache"));
    assert_eq!(information.version.as_deref(), Some("2.4.68"));
    assert_eq!(information.observation.as_deref(), Some("Debian"));
    assert_eq!(detail.as_deref(), Some("Server: Apache/2.4.68 (Debian)"));
}

#[test]
fn missing_or_undecodable_server_header_still_identifies_http() {
    let invalid_text = HeaderValue::from_bytes(b"Apache/\xff").unwrap();
    for server in [None, Some(&invalid_text)] {
        let (information, _) = response_information(server, false);
        assert_eq!(information.service.as_deref(), Some("http"));
        assert!(information.product.is_none());
        assert!(information.version.is_none());
        assert!(information.observation.is_none());
    }
    assert!(response_information(None, false).1.is_none());
    assert_eq!(
        response_information(Some(&invalid_text), false)
            .1
            .as_deref(),
        Some("Server: Apache/\\xff")
    );
}

#[test]
fn parses_the_original_header_before_truncating_its_console_preview() {
    let comment = "d".repeat(100);
    let header = format!("Apache/2.4.68 ({comment})");
    let server = HeaderValue::from_str(&header).unwrap();
    let (information, detail) = response_information(Some(&server), false);
    assert_eq!(information.observation.as_deref(), Some(comment.as_str()));
    assert_eq!(detail.unwrap(), format!("Server: {}", &header[..64]));
}

#[test]
fn https_response_keeps_structured_software_and_tcp_transport() {
    let server = HeaderValue::from_static("Apache/2.4.68 (Debian)");
    let (information, detail) = response_information(Some(&server), true);
    assert_eq!(information.transport, ScanMode::Tcp);
    assert_eq!(information.service.as_deref(), Some("https"));
    assert_eq!(information.product.as_deref(), Some("Apache"));
    assert_eq!(information.version.as_deref(), Some("2.4.68"));
    assert_eq!(information.observation.as_deref(), Some("Debian"));
    assert_eq!(detail.as_deref(), Some("Server: Apache/2.4.68 (Debian)"));
}

#[test]
fn missing_empty_malformed_or_undecodable_header_does_not_erase_https() {
    let empty = HeaderValue::from_static("");
    let malformed = HeaderValue::from_static("Apache/2.4.68/extra");
    let undecodable = HeaderValue::from_bytes(b"Apache/\xff").unwrap();
    for server in [None, Some(&empty), Some(&malformed), Some(&undecodable)] {
        let (information, _) = response_information(server, true);
        assert_eq!(information.transport, ScanMode::Tcp);
        assert_eq!(information.service.as_deref(), Some("https"));
        assert!(information.product.is_none());
        assert!(information.version.is_none());
        assert!(information.observation.is_none());
    }
    assert!(response_information(None, true).1.is_none());
}

#[test]
fn https_label_follows_the_selected_request_without_a_network_call() {
    let client = client(Duration::from_secs(1)).unwrap();
    let server = HeaderValue::from_static("Caddy");
    for (port, service) in [(80, "http"), (443, "https"), (8443, "https")] {
        let request = probe_request(&client, SocketAddr::from(([192, 0, 2, 21], port))).unwrap();
        // This fixture represents a response after successful request execution.
        let (information, _) =
            response_information(Some(&server), request.url().scheme() == "https");
        assert_eq!(information.service.as_deref(), Some(service));
        assert_eq!(information.product.as_deref(), Some("Caddy"));
        assert!(information.version.is_none());
    }
}

#[test]
fn http_evidence_keeps_full_selected_headers_separately_from_the_display_preview() {
    let server = format!("Apache/2.4.68 ({})", "x".repeat(100));
    let mut headers = HeaderMap::new();
    headers.insert(SERVER, HeaderValue::from_str(&server).unwrap());
    headers.insert("content-type", HeaderValue::from_static("text/html"));
    headers.insert(
        "set-cookie",
        HeaderValue::from_static("fixture-session=private"),
    );
    headers.insert(
        "authorization",
        HeaderValue::from_static("fixture-credential"),
    );
    headers.insert(
        "location",
        HeaderValue::from_static("/redirect?token=fixture-private"),
    );
    let probe = response_result(Version::HTTP_11, StatusCode::NOT_FOUND, &headers, true);

    assert!(probe.response.is_https);
    assert_eq!(probe.response.version, "HTTP/1.1");
    assert_eq!(probe.response.status, 404);
    assert!(!probe.response.headers_truncated);
    assert_eq!(probe.response.headers.len(), 2);
    let retained = &probe.response.headers[0];
    assert_eq!(retained.name, "server");
    assert_eq!(retained.value, server.as_bytes());
    assert!(!retained.truncated);
    assert_eq!(
        probe.observation,
        Some(format!("Server: {}", &server[..64]))
    );
    assert_eq!(probe.information.product.as_deref(), Some("Apache"));
}

#[test]
fn malformed_or_undecodable_server_headers_remain_available_as_evidence() {
    for server in [b"Apache/2.4.68/extra".as_slice(), b"Apache/\xff"] {
        let mut headers = HeaderMap::new();
        headers.insert(SERVER, HeaderValue::from_bytes(server).unwrap());
        let probe = response_result(Version::HTTP_11, StatusCode::OK, &headers, false);

        assert_eq!(probe.response.headers[0].value, server);
        assert!(!probe.response.headers_truncated);
        assert_eq!(probe.information.service.as_deref(), Some("http"));
        assert!(probe.information.product.is_none());
        assert!(probe.information.version.is_none());
    }
}

#[test]
fn oversized_server_headers_are_capped_without_parsing_a_partial_identity() {
    let server = format!("Apache/2.4.68 ({})", "x".repeat(MAX_HEADER_BYTES));
    let mut headers = HeaderMap::new();
    headers.insert(SERVER, HeaderValue::from_str(&server).unwrap());
    let probe = response_result(Version::HTTP_11, StatusCode::OK, &headers, false);

    assert!(probe.response.headers_truncated);
    assert_eq!(probe.response.headers.len(), 1);
    let header = &probe.response.headers[0];
    assert!(header.truncated);
    assert_eq!(header.name.len() + header.value.len(), MAX_HEADER_BYTES);
    assert_eq!(
        header.value,
        server.as_bytes()[..MAX_HEADER_BYTES - header.name.len()]
    );
    assert!(probe.information.product.is_none());
    assert!(probe.information.version.is_none());
    assert_eq!(probe.information.service.as_deref(), Some("http"));
}

#[test]
fn exact_header_byte_budget_is_complete_until_another_selected_header_is_omitted() {
    let server = "x".repeat(MAX_HEADER_BYTES - SERVER.as_str().len());
    let mut headers = HeaderMap::new();
    headers.insert(SERVER, HeaderValue::from_str(&server).unwrap());
    let probe = response_result(Version::HTTP_10, StatusCode::OK, &headers, false);
    assert!(!probe.response.headers_truncated);
    assert!(!probe.response.headers[0].truncated);
    assert_eq!(probe.information.product.as_deref(), Some(server.as_str()));

    headers.insert("content-type", HeaderValue::from_static("text/plain"));
    let probe = response_result(Version::HTTP_10, StatusCode::OK, &headers, false);
    assert!(probe.response.headers_truncated);
    assert_eq!(probe.response.headers.len(), 1);
    assert!(!probe.response.headers[0].truncated);
    assert_eq!(probe.information.product.as_deref(), Some(server.as_str()));
}

#[test]
fn repeated_headers_have_an_independent_entry_limit() {
    let mut headers = HeaderMap::new();
    for _ in 0..MAX_HEADERS {
        headers.append(SERVER, HeaderValue::from_static("Caddy"));
    }
    let probe = response_result(Version::HTTP_11, StatusCode::OK, &headers, false);
    assert_eq!(probe.response.headers.len(), MAX_HEADERS);
    assert!(!probe.response.headers_truncated);

    headers.append(SERVER, HeaderValue::from_static("Caddy"));
    let probe = response_result(Version::HTTP_11, StatusCode::OK, &headers, false);
    assert_eq!(probe.response.headers.len(), MAX_HEADERS);
    assert!(probe.response.headers_truncated);
    assert!(
        probe
            .response
            .headers
            .iter()
            .all(|header| !header.truncated)
    );
}

#[test]
fn empty_response_headers_preserve_status_and_protocol_without_inventing_software() {
    for (is_https, service) in [(false, "http"), (true, "https")] {
        let probe = response_result(
            Version::HTTP_11,
            StatusCode::METHOD_NOT_ALLOWED,
            &HeaderMap::new(),
            is_https,
        );
        assert_eq!(probe.response.status, 405);
        assert_eq!(probe.response.is_https, is_https);
        assert!(probe.response.headers.is_empty());
        assert!(!probe.response.headers_truncated);
        assert_eq!(probe.information.service.as_deref(), Some(service));
        assert!(probe.information.product.is_none());
        assert!(probe.observation.is_none());
    }
}

#[tokio::test]
async fn explicit_https_operation_uses_tls_on_any_authorized_port_without_reading_a_body() {
    use std::net::{Ipv4Addr, SocketAddrV4};
    let target = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 9444);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    let result = super::execute_head_with(target, deadline, true, |_, request| async move {
        assert_eq!(request.url().scheme(), "https");
        assert_eq!(request.url().port(), Some(9444));
        assert_eq!(request.method(), reqwest::Method::HEAD);
        assert_eq!(request.url().path(), "/");
        Ok(response_result(
            Version::HTTP_11,
            StatusCode::OK,
            &HeaderMap::new(),
            true,
        ))
    })
    .await
    .unwrap();
    assert!(result.response.is_https);
    assert_eq!(result.information.service.as_deref(), Some("https"));
}
