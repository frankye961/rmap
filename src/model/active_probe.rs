//! Proposed assessment actions and their outcomes, separate from scan observations and AI conclusions.

use super::http::HttpProbeResult;
use serde::Deserialize;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

/// A fixed operation supported by the future executor, not an arbitrary command or payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// Plain HTTP HEAD on `/` over TCP; HTTPS is not implied by the destination port.
    HttpHead,
}

/// An untrusted proposal. This type does not establish permission to contact its endpoint.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRequest {
    pub endpoint: SocketAddrV4,
    pub kind: ProbeKind,
    /// The proposer's explanation, retained as context rather than execution instructions.
    pub reason: String,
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
        /// Reuse existing HTTP metadata and identity; an error does not imply a closed port.
        result: Result<HttpProbeResult, String>,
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

#[derive(Debug)]
pub struct OpenPortCoverage {
    pub port: u16,
    pub status: CoverageStatus,
}

#[derive(Debug)]
pub enum CoverageStatus {
    ExistingHttpResponse,
    InProgress,
    Outcome { index: usize },
    NotAttempted { reason: String },
}
