//! Structured scan measurements and separate AI analysis data.

pub mod active_probe;
mod ai;
pub mod assessment;
pub mod http;
pub mod rpc;
mod scan_outcome;
pub mod service_information;
pub mod service_probe;
pub mod smb;
pub mod syn;

use self::rpc::RpcMapping;
use self::service_information::ServiceInformation;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ScanMode {
    Tcp,
    Udp,
    Syn,
    Ack,
    Fin,
}

impl ScanMode {
    /// SYN, ACK, and FIN are scan techniques over TCP, not separate transport protocols.
    pub fn transport(self) -> Self {
        match self {
            Self::Syn | Self::Ack | Self::Fin => Self::Tcp,
            mode => mode,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Syn => "syn",
            Self::Ack => "ack",
            Self::Fin => "fin",
        }
    }
}

#[derive(Debug)]
pub struct ScanResult {
    pub port: u16,
    pub transport: ScanMode,
    pub status: PortStatus,
    pub service: Option<String>,
    pub elapsed: Duration,
    pub error: Option<String>,
    pub observation: Option<String>,
    pub banner: Option<Vec<u8>>,
    pub service_information: Option<ServiceInformation>,
    /// Bounded active HTTP metadata, independent of passive banner bytes and parsed identity.
    pub http_response: Option<http::HttpResponseEvidence>,
    pub probe_evidence: Option<service_probe::ServiceProbeEvidence>,
    /// Advertised registrations, separate from measured port states.
    /// None means no successful enumeration; Some(empty) means an empty DUMP result.
    pub rpc_mappings: Option<Vec<RpcMapping>>,
    /// Scan technique that produced this observation, separate from its transport.
    pub method: ScanMode,
}

impl ScanResult {
    /// Retain the scan method and derive its transport, without inferred service evidence.
    pub fn new(port: u16, method: ScanMode, status: PortStatus, elapsed: Duration) -> Self {
        Self {
            port,
            transport: method.transport(),
            status,
            elapsed,
            service: None,
            error: None,
            observation: None,
            banner: None,
            service_information: None,
            http_response: None,
            probe_evidence: None,
            rpc_mappings: None,
            method,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortStatus {
    Open,
    Closed,
    /// Tentative label for a connection timeout; filtering is not proven.
    Filtered,
    /// No matching response to a UDP or FIN probe; the port may be open or filtered.
    OpenOrFiltered,
    Unknown,
    /// A matching ACK-probe reset; does not establish whether a service is listening.
    Unfiltered,
}

impl PortStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Filtered => "filtered",
            Self::OpenOrFiltered => "open|filtered",
            Self::Unknown => "undetermined",
            Self::Unfiltered => "unfiltered",
        }
    }
}

pub use ai::{AiAnalysis, CveCandidate, WebSource};
pub use scan_outcome::{ScanFailure, ScanOutcome};

#[cfg(test)]
#[path = "../../tests/model/scan_result.rs"]
mod tests;
