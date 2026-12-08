use super::{render_markdown, write_console};
use crate::assessment::probe_test_support::{fixture, http_fixture};
use crate::model::PortStatus;
use crate::model::active_probe::{ProbeKind, ProbeOutcome, ProbeRequest};
use crate::report::assessment::render_target_assessment;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

fn request(port: u16) -> ProbeRequest {
    ProbeRequest {
        endpoint: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), port),
        kind: ProbeKind::HttpHead,
        reason: "Investigate an unidentified service".into(),
    }
}

fn outcomes() -> Vec<ProbeOutcome> {
    let mut response = http_fixture();
    response.response.status = 401;
    response.response.headers_truncated = true;
    vec![
        ProbeOutcome::Rejected {
            request: request(9002),
            reason: "Requested port is outside the selected port scope".into(),
        },
        ProbeOutcome::Attempted {
            request: request(9000),
            elapsed: Duration::from_millis(10),
            result: Ok(response),
        },
        ProbeOutcome::Attempted {
            request: request(9001),
            elapsed: Duration::from_millis(20),
            result: Err("HTTP probe session deadline reached".into()),
        },
    ]
}

fn console(outcomes: &[ProbeOutcome]) -> String {
    let mut output = Vec::new();
    write_console(&mut output, outcomes).unwrap();
    String::from_utf8(output).unwrap()
}

#[test]
fn no_outcomes_adds_no_console_or_markdown_output() {
    assert!(console(&[]).is_empty());
    assert!(render_markdown(&[]).is_empty());
}

#[test]
fn both_formats_show_order_status_timing_and_counts_without_promoting_http_status_to_success() {
    let outcomes = outcomes();
    let before = format!("{outcomes:?}");
    for output in [console(&outcomes), render_markdown(&outcomes)] {
        assert!(output.contains("Recorded: 3; rejected: 1; HTTP responses: 1; errors: 1."));
        assert!(output.contains("Rejected"));
        assert!(output.contains("HTTP response"));
        assert!(output.contains("Attempt error"));
        assert!(output.contains("HTTP/1.1 401"));
        assert!(output.contains("reported product: Fixture"));
        assert!(output.contains("reported version: 1.0"));
        assert!(output.contains("selected headers truncated"));
        assert!(output.contains("10.00 ms"));
        assert!(output.contains("20.00 ms"));
        assert!(output.contains("errors do not establish a closed port"));
        assert!(output.find("192.0.2.10:9002").unwrap() < output.find("192.0.2.10:9000").unwrap());
        assert!(output.find("192.0.2.10:9000").unwrap() < output.find("192.0.2.10:9001").unwrap());
    }
    assert!(render_markdown(&outcomes).contains("| Rejected | - |"));
    assert_eq!(format!("{outcomes:?}"), before);
}

#[test]
fn untrusted_reasons_errors_and_service_details_cannot_inject_terminal_or_markdown_structure() {
    let mut outcomes = outcomes();
    let payload = "\x1b[31m\r\n| injected | <script> [link](fixture)";
    if let ProbeOutcome::Rejected { request, reason } = &mut outcomes[0] {
        request.reason = payload.into();
        *reason = payload.into();
    }
    if let ProbeOutcome::Attempted {
        result: Ok(response),
        ..
    } = &mut outcomes[1]
    {
        response.observation = Some(payload.into());
    }
    if let ProbeOutcome::Attempted {
        result: Err(error), ..
    } = &mut outcomes[2]
    {
        *error = payload.into();
    }
    let console = console(&outcomes);
    assert!(!console.contains('\x1b'));
    assert!(console.contains("\\x1b"));
    assert!(console.contains("\\r\\n"));
    let markdown = render_markdown(&outcomes);
    assert!(!markdown.contains('<'));
    assert!(!markdown.contains('\x1b'));
    assert!(!markdown.contains("\n| injected"));
    assert!(markdown.contains("&#124; injected &#124; &lt;script&gt;"));
    assert!(markdown.contains("\\[link\\]"));
    for row in markdown.lines().filter(|line| line.starts_with("| ")) {
        assert_eq!(
            row.matches('|').count(),
            7,
            "Injected table delimiter: {row}"
        );
    }
}

#[test]
fn console_previews_do_not_shorten_stored_errors_or_markdown_summaries() {
    let message = "x".repeat(500);
    let outcomes = vec![ProbeOutcome::Attempted {
        request: request(9000),
        elapsed: Duration::ZERO,
        result: Err(message.clone()),
    }];
    assert!(console(&outcomes).contains("preview truncated"));
    assert!(render_markdown(&outcomes).contains(&message));
    let ProbeOutcome::Attempted {
        result: Err(error), ..
    } = &outcomes[0]
    else {
        panic!("Stored failure changed")
    };
    assert_eq!(error, &message);
}

#[test]
fn target_markdown_keeps_follow_up_outcomes_separate_from_filtered_scan_rows_and_summary_counts() {
    let (_, settings, mut target, _) = fixture();
    target.results[1].status = PortStatus::Closed;
    let measurements = format!("{:?}", target.results);
    target.probe_outcomes = outcomes();
    let markdown = render_target_assessment("fixture-run", "test-version", &settings, &target);
    let (scan, follow_up) = markdown.split_once("## Follow-up probes").unwrap();
    assert!(scan.contains("**Ports tested:** 2"));
    assert!(scan.contains("**Ports observed open:** 1"));
    assert!(scan.contains("| 9000 | TCP | open | Not identified |"));
    assert!(!scan.contains("| 9001 |"));
    assert!(follow_up.contains("192.0.2.10:9001"));
    assert!(follow_up.contains("192.0.2.10:9002"));
    assert!(follow_up.contains("HTTP/1.1 401"));
    assert_eq!(format!("{:?}", target.results), measurements);
}
