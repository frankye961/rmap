//! Bounded request/response evidence from active protocol identification.

use super::rpc::RpcMapping;
use super::service_information::ServiceInformation;
use std::time::Duration;

#[derive(Debug)]
pub struct ServiceProbeEvidence {
    pub protocol: String,
    pub request: Vec<u8>,
    pub response: Vec<u8>,
    pub error: Option<String>,
    pub elapsed: Duration,
}

#[derive(Debug)]
pub struct ServiceProbeOutcome {
    pub information: Option<ServiceInformation>,
    pub evidence: ServiceProbeEvidence,
    /// Advertised registrations from a validated DUMP, never additional scan observations.
    pub rpc_mappings: Option<Vec<RpcMapping>>,
}
