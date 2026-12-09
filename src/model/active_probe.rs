//! Proposed assessment actions and their outcomes, separate from scan observations and AI conclusions.

use super::http::HttpProbeResult;
use super::service_information::ServiceInformation;
use super::service_probe::ServiceProbeOutcome;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

/// A fixed operation supported by the native executor, not an arbitrary command or payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// Plain HTTP HEAD on `/` over TCP; HTTPS is not implied by the destination port.
    HttpHead,
    HttpsHead,
    PortmapperNull,
    PortmapperDump,
    NfsNull,
    SmbNegotiate,
    TcpBanner,
    MqttConnect,
    KafkaApiVersions,
}

impl ProbeKind {
    pub const ALL: [Self; 9] = [
        Self::HttpHead,
        Self::HttpsHead,
        Self::PortmapperNull,
        Self::PortmapperDump,
        Self::NfsNull,
        Self::SmbNegotiate,
        Self::TcpBanner,
        Self::MqttConnect,
        Self::KafkaApiVersions,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::HttpHead => "http_head",
            Self::HttpsHead => "https_head",
            Self::PortmapperNull => "portmapper_null",
            Self::PortmapperDump => "portmapper_dump",
            Self::NfsNull => "nfs_null",
            Self::SmbNegotiate => "smb_negotiate",
            Self::TcpBanner => "tcp_banner",
            Self::MqttConnect => "mqtt_connect",
            Self::KafkaApiVersions => "kafka_api_versions",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

#[derive(Debug)]
pub enum ProbeResponse {
    // Keep ordered outcome records compact while retaining the complete bounded evidence.
    Http(Box<HttpProbeResult>),
    Protocol(Box<ServiceProbeOutcome>),
}

impl From<HttpProbeResult> for ProbeResponse {
    fn from(value: HttpProbeResult) -> Self {
        Self::Http(Box::new(value))
    }
}
impl From<ServiceProbeOutcome> for ProbeResponse {
    fn from(value: ServiceProbeOutcome) -> Self {
        Self::Protocol(Box::new(value))
    }
}

impl ProbeResponse {
    pub fn information(&self) -> Option<&ServiceInformation> {
        match self {
            Self::Http(result) => Some(&result.information),
            Self::Protocol(result) => result.information.as_ref(),
        }
    }
    pub fn error(&self) -> Option<&str> {
        match self {
            Self::Http(_) => None,
            Self::Protocol(result) if result.information.is_none() => {
                result.evidence.error.as_deref()
            }
            Self::Protocol(_) => None,
        }
    }
}

/// An untrusted proposal. This type does not establish permission to contact its endpoint.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRequest {
    pub endpoint: SocketAddrV4,
    pub kind: ProbeKind,
    /// The proposer's explanation, retained as context rather than execution instructions.
    pub reason: String,
    /// Provider call identifier assigned by the coordinator, not model-controlled tool arguments.
    #[serde(default)]
    pub tool_call_id: Option<String>,
}

/// Identity used for duplicate checks; the proposal's explanation does not change the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeKey {
    pub endpoint: SocketAddrV4,
    pub kind: ProbeKind,
}

/// Record rejection separately so it cannot be mistaken for a network measurement.
#[derive(Debug)]
pub enum ProbeOutcome {
    /// Rejected before the executor is invoked; no response or probe timing is claimed.
    Rejected {
        request: ProbeRequest,
        reason: String,
    },
    /// The executor tried the probe; this alone does not prove that packets were sent.
    Attempted {
        request: ProbeRequest,
        elapsed: Duration,
        /// Reuse existing protocol evidence and identity; an error does not imply a closed port.
        result: Result<ProbeResponse, String>,
    },
}

pub struct ProbeBudget {
    pub max_actions: usize,
    pub action_used: usize,
}

/// Mutable state retained across follow-up requests for one target.
pub struct ProbeSession {
    pub target: Ipv4Addr,
    pub budget: ProbeBudget,
    /// Accepted reservations, including ones whose later execution fails; not proof of network traffic.
    pub reserved_probes: Vec<ProbeKey>,
    /// One monotonic deadline for the entire session; reservations never extend it.
    pub deadline: Instant,
}

#[derive(Debug, Clone, Copy)]
pub struct ActiveProbeConfig {
    pub max_actions: usize,
    pub session_timeout: Duration,
}

/// Coverage bookkeeping, not a second representation of measured scan states.
#[derive(Debug)]
pub struct ActiveCoverage {
    pub config: ActiveProbeConfig,
    pub probe_timeout: Duration,
    pub elapsed: Option<Duration>,
    pub ports: Vec<OpenPortCoverage>,
    pub notice: Option<String>,
}

impl ActiveCoverage {
    /// Counts use one retained coverage reference per endpoint, not the number of attempts.
    pub fn outcome_counts(&self, outcomes: &[ProbeOutcome]) -> (usize, usize, usize) {
        self.ports.iter().fold(
            (0, 0, 0),
            |(responses, errors, unresolved), port| match port.status {
                CoverageStatus::Outcome { index } => match outcomes.get(index) {
                    Some(ProbeOutcome::Attempted {
                        result: Ok(response),
                        ..
                    }) if response.error().is_none() => (responses + 1, errors, unresolved),
                    Some(ProbeOutcome::Attempted { .. }) => (responses, errors + 1, unresolved),
                    _ => (responses, errors, unresolved + 1),
                },
                _ => (responses, errors, unresolved + 1),
            },
        )
    }
}

#[derive(Debug)]
pub struct OpenPortCoverage {
    pub port: u16,
    pub status: CoverageStatus,
}

#[derive(Debug)]
pub enum CoverageStatus {
    InProgress,
    Outcome { index: usize },
    NotAttempted { reason: String },
}

#[derive(Debug, Clone)]
pub struct ProbeToolCall {
    pub id: String,
    pub name: String,
    pub arguments: serde_json::Value,
}
#[derive(Debug, Clone)]
pub struct ProbeToolFeedback {
    pub id: String,
    pub result: serde_json::Value,
}
