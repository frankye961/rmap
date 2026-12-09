//! Explain recorded probe outcomes without reparsing packets or inventing execution stages.

use crate::model::active_probe::{ProbeKind, ProbeOutcome, ProbeResponse};
use crate::model::service_information::ServiceInformation;
use crate::utils::banner::{PREVIEW_BYTES, escape_bytes};

pub struct ProbeExplanation {
    pub attempted: String,
    pub received: String,
    pub processed: String,
    pub attack_surface: &'static str,
    pub limits: &'static str,
}

pub fn explain(outcome: &ProbeOutcome) -> ProbeExplanation {
    match outcome {
        ProbeOutcome::Rejected { request, reason } => ProbeExplanation {
            attempted: format!(
                "Not executed. Proposed operation: {}",
                operation(request.kind)
            ),
            received: "No network response is claimed for a rejected request.".into(),
            processed: format!("Rejected before execution: {reason}"),
            attack_surface: "No additional attack-surface evidence from this rejected proposal.",
            limits: "This proposal adds no network measurement; original scan observations are unchanged.",
        },
        ProbeOutcome::Attempted {
            request, result, ..
        } => {
            let (received, processed) = match result {
                Ok(response) => response_explanation(request.kind, response),
                Err(error) => (
                    "No completed response evidence was retained; partial I/O may have occurred."
                        .into(),
                    format!(
                        "Executor returned an error: {error}. The exact connection/write/read stage was not retained."
                    ),
                ),
            };
            ProbeExplanation {
                attempted: format!("Invoked the executor to {}", operation(request.kind)),
                received,
                processed,
                attack_surface: match result {
                    Ok(response) if response.information().is_some() => {
                        attack_surface(request.kind, response)
                    }
                    _ => {
                        "This attempt did not establish additional protocol capabilities. The original open-port observation remains; an error does not establish safety."
                    }
                },
                limits: limitations(request.kind),
            }
        }
    }
}

fn attack_surface(kind: ProbeKind, response: &ProbeResponse) -> &'static str {
    match kind {
        ProbeKind::HttpHead => {
            "A responding HTTP interface is an application entry point. Missing access controls could expose sensitive routes; review authentication and authorization. HEAD alone did not test these or confirm an attack path."
        }
        ProbeKind::TcpBanner => {
            "The responding service exposes a connection entry point and possibly self-reported product/version information. Review the identified protocol's authentication and configuration; a greeting does not confirm an attack path."
        }
        ProbeKind::MqttConnect => match response {
            ProbeResponse::Protocol(reply) if reply.evidence.response.get(3) == Some(&0) => {
                "The broker accepted this CONNECT without credentials. This establishes session acceptance for this probe, not permission to publish, subscribe, or read messages. Permissive message ACLs could allow unauthorized reading or publishing; those permissions were not tested."
            }
            _ => {
                "The broker refused this CONNECT; this attempt did not establish an accepted session. The MQTT endpoint remains reachable, but no bypass or message access was demonstrated. Review the recorded refusal and intended access policy."
            }
        },
        ProbeKind::KafkaApiVersions => {
            "The endpoint answered a credential-free API capability request. Permissive topic ACLs could expose data or allow unauthorized publishing. API negotiation does not prove access to topics, messages, or administrative operations; those permissions were not tested."
        }
    }
}

fn operation(kind: ProbeKind) -> &'static str {
    match kind {
        ProbeKind::HttpHead => {
            "request plain HTTP HEAD / over TCP; no response body, redirects, proxy, or credentials."
        }
        ProbeKind::TcpBanner => {
            "connect over TCP and read a bounded server greeting without sending application data."
        }
        ProbeKind::MqttConnect => {
            "send MQTT 3.1.1 CONNECT with a clean session and no credentials; attempt DISCONNECT if accepted. No publish or subscribe operation."
        }
        ProbeKind::KafkaApiVersions => {
            "send a Kafka ApiVersions v0 metadata request with a correlation ID. No topic, message, or administrative operation."
        }
    }
}

fn limitations(kind: ProbeKind) -> &'static str {
    match kind {
        ProbeKind::HttpHead => {
            "A HEAD response does not test login, application authorization, response bodies, TLS, or vulnerabilities."
        }
        ProbeKind::TcpBanner => {
            "A greeting is self-reported identity evidence; authentication, cryptographic configuration, and vulnerabilities were not tested."
        }
        ProbeKind::MqttConnect => {
            "CONNECT acceptance alone does not establish publish/subscribe permissions. Broker software version, TLS, and vulnerabilities were not tested."
        }
        ProbeKind::KafkaApiVersions => {
            "Advertised API versions are capabilities, not the broker release version. Topic access, authentication, TLS, and vulnerabilities were not tested."
        }
    }
}

fn response_explanation(kind: ProbeKind, response: &ProbeResponse) -> (String, String) {
    match response {
        ProbeResponse::Http(http) => {
            let mut received = format!(
                "{} {}; retained {} selected header entries; response body not read.",
                http.response.version,
                http.response.status,
                http.response.headers.len()
            );
            if http.response.headers_truncated {
                received.push_str(" Selected headers truncated by capture limits.");
            }
            let mut processed = format!(
                "The HTTP client parsed a response; mapped {}",
                identity(&http.information)
            );
            if let Some(observation) = &http.observation {
                processed.push_str(&format!(" Observation: {observation}"));
            }
            (received, processed)
        }
        ProbeResponse::Protocol(protocol) => {
            let bytes = &protocol.evidence.response;
            let mut received = format!(
                "Retained {} response bytes; {} request bytes prepared (not a wire-delivery receipt).",
                bytes.len(),
                protocol.evidence.request.len()
            );
            if !bytes.is_empty() {
                received.push_str(&format!(
                    " Reply preview: {}",
                    escape_bytes(bytes, PREVIEW_BYTES)
                ));
                if bytes.len() > PREVIEW_BYTES {
                    received.push_str(" (preview truncated)");
                }
            }
            let mut processed = match &protocol.information {
                Some(info) => format!("{} Mapped {}", validation(kind), identity(info)),
                None => "No supported protocol identity was validated from this attempt.".into(),
            };
            if let Some(error) = &protocol.evidence.error {
                processed.push_str(&format!(" Recorded diagnostic: {error}"));
            }
            (received, processed)
        }
    }
}

fn validation(kind: ProbeKind) -> &'static str {
    match kind {
        ProbeKind::TcpBanner => "A supported greeting parser recognized the collected bytes.",
        ProbeKind::MqttConnect => {
            "Parsed MQTT CONNACK; checked header, clean-session flags, and return code."
        }
        ProbeKind::KafkaApiVersions => {
            "Parsed Kafka ApiVersions v0; checked frame length, matching correlation ID, and API entries/version ranges."
        }
        ProbeKind::HttpHead => "Parsed an HTTP response.",
    }
}

fn identity(info: &ServiceInformation) -> String {
    let mut text = format!(
        "service: {}",
        info.service.as_deref().unwrap_or("Not identified")
    );
    if let Some(product) = &info.product {
        text.push_str(&format!("; reported product: {product}"));
    }
    if let Some(version) = &info.version {
        text.push_str(&format!("; reported version: {version}"));
    }
    if let Some(observation) = &info.observation {
        text.push_str(&format!("; {observation}"));
    }
    text
}

#[cfg(test)]
#[path = "../../tests/mapper/probe_explanation.rs"]
mod tests;
