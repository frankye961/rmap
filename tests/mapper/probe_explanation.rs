//! Explanations derive from retained outcomes; fixtures never contact a target.
use super::explain;
use crate::assessment::probe_test_support::{fixture, http_fixture};
use crate::mapper::service_information::map_tcp_service;
use crate::model::active_probe::{ProbeKind, ProbeOutcome};
use crate::model::service_probe::{ServiceProbeEvidence, ServiceProbeOutcome};
use std::time::Duration;

fn protocol(
    kind: ProbeKind,
    service: Option<&str>,
    observation: &str,
    bytes: &[u8],
    error: Option<&str>,
) -> ProbeOutcome {
    let mut request = fixture().0;
    request.kind = kind;
    ProbeOutcome::Attempted {
        request,
        elapsed: Duration::from_millis(5),
        result: Ok(ServiceProbeOutcome {
            rpc_mappings: None,
            information: service.map(|name| map_tcp_service(name, None, None, Some(observation))),
            evidence: ServiceProbeEvidence {
                protocol: kind.name().into(),
                request: vec![0x10],
                response: bytes.to_vec(),
                error: error.map(str::to_string),
                elapsed: Duration::from_millis(5),
            },
        }
        .into()),
    }
}

#[test]
fn http_explains_the_fixed_request_status_capture_and_untested_properties() {
    let mut reply = http_fixture();
    reply.response.status = 401;
    reply.response.headers_truncated = true;
    let outcome = ProbeOutcome::Attempted {
        request: fixture().0,
        elapsed: Duration::from_millis(5),
        result: Ok(reply.into()),
    };
    let before = format!("{outcome:?}");
    let explanation = explain(&outcome);
    assert!(explanation.attempted.contains("HTTP HEAD /"));
    assert!(explanation.received.contains("HTTP/1.1 401"));
    assert!(explanation.received.contains("1 selected header"));
    assert!(explanation.received.contains("truncated"));
    assert!(explanation.processed.contains("reported product: Fixture"));
    assert!(explanation.processed.contains("reported version: 1.0"));
    assert!(explanation.attack_surface.contains("entry point"));
    assert!(explanation.limits.contains("does not test login"));
    assert_eq!(format!("{outcome:?}"), before);
}

#[test]
fn mqtt_acceptance_is_distinguished_from_refusal_and_never_promoted_to_message_access() {
    let accepted = protocol(
        ProbeKind::MqttConnect,
        Some("mqtt"),
        "CONNACK; connection accepted",
        &[0x20, 2, 0, 0],
        None,
    );
    let explanation = explain(&accepted);
    assert!(
        explanation
            .processed
            .contains("header, clean-session flags, and return code")
    );
    assert!(explanation.received.contains("4 response bytes"));
    assert!(explanation.received.contains("1 request bytes prepared"));
    assert!(
        explanation
            .attack_surface
            .contains("accepted this CONNECT without credentials")
    );
    assert!(
        explanation
            .attack_surface
            .contains("not permission to publish")
    );

    let refused = protocol(
        ProbeKind::MqttConnect,
        Some("mqtt"),
        "CONNACK; not authorized",
        &[0x20, 2, 0, 5],
        None,
    );
    let explanation = explain(&refused);
    assert!(explanation.processed.contains("not authorized"));
    assert!(
        explanation
            .attack_surface
            .contains("did not establish an accepted session")
    );
    assert!(!explanation.attack_surface.contains("accepted this CONNECT"));
}

#[test]
fn kafka_and_greeting_processing_describe_only_supported_validation() {
    let kafka = protocol(
        ProbeKind::KafkaApiVersions,
        Some("kafka"),
        "Kafka ApiVersions v0 response; 3 APIs advertised",
        b"fixture",
        None,
    );
    let explanation = explain(&kafka);
    assert!(explanation.processed.contains("matching correlation ID"));
    assert!(explanation.processed.contains("3 APIs advertised"));
    assert!(
        explanation
            .attack_surface
            .contains("does not prove access to topics")
    );
    assert!(
        explanation
            .limits
            .contains("not the broker release version")
    );
    let greeting = protocol(
        ProbeKind::TcpBanner,
        Some("ssh"),
        "SSH identification",
        b"SSH-2.0-OpenSSH_10.0\r\n",
        None,
    );
    let explanation = explain(&greeting);
    assert!(
        explanation
            .attempted
            .contains("without sending application data")
    );
    assert!(explanation.processed.contains("greeting parser recognized"));
    assert!(explanation.limits.contains("self-reported"));
}

#[test]
fn partial_reply_errors_and_rejections_never_claim_success_or_a_completed_exchange() {
    let partial = protocol(
        ProbeKind::MqttConnect,
        None,
        "",
        &[0x20, 0xff],
        Some("invalid MQTT reply"),
    );
    let explanation = explain(&partial);
    assert!(explanation.received.contains("2 response bytes"));
    assert!(
        explanation
            .processed
            .contains("No supported protocol identity was validated")
    );
    assert!(explanation.processed.contains("invalid MQTT reply"));
    assert!(
        explanation
            .attack_surface
            .contains("did not establish additional protocol capabilities")
    );
    let failed = ProbeOutcome::Attempted {
        request: fixture().0,
        elapsed: Duration::ZERO,
        result: Err("Probe deadline reached".into()),
    };
    let explanation = explain(&failed);
    assert!(
        explanation
            .received
            .contains("partial I/O may have occurred")
    );
    assert!(explanation.processed.contains("stage was not retained"));
    let rejected = ProbeOutcome::Rejected {
        request: fixture().0,
        reason: "outside scope".into(),
    };
    let explanation = explain(&rejected);
    assert!(explanation.attempted.starts_with("Not executed"));
    assert!(explanation.processed.contains("outside scope"));
    assert!(explanation.attack_surface.contains("rejected proposal"));
}
