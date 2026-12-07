//! Proposed assessment actions and their outcomes, separate from scan observations and AI conclusions.

use super::http::HttpProbeResult;
use std::net::SocketAddrV4;
use std::time::Duration;

/// A fixed operation supported by the future executor, not an arbitrary command or payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "Awaiting bounded probe execution")
)]
pub enum ProbeKind {
    /// Plain HTTP HEAD on `/` over TCP; HTTPS is not implied by the destination port.
    HttpHead,
}

/// An untrusted proposal. This type does not establish permission to contact its endpoint.
#[derive(Debug)]
#[expect(dead_code, reason = "Awaiting bounded probe validation and execution")]
pub struct ProbeRequest {
    pub endpoint: SocketAddrV4,
    pub kind: ProbeKind,
    /// The proposer's explanation, retained as context rather than execution instructions.
    pub reason: String,
}

/// Record rejection separately so it cannot be mistaken for a network measurement.
#[derive(Debug)]
#[expect(dead_code, reason = "Awaiting bounded probe validation and execution")]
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

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Probe budget initialization is a pending learning step"
    )
)]
pub struct ProbeBudget {
    pub max_actions: usize,
    pub action_used: usize,
}
