//! Bounded HTTP response metadata, separate from inferred service identity and display text.

use super::service_information::ServiceInformation;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHeaderEvidence {
    pub name: String,
    pub value: Vec<u8>,
    pub truncated: bool,
}

/// Client-decoded metadata from a completed HEAD request, not original wire bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseEvidence {
    pub is_https: bool,
    pub version: String,
    pub status: u16,
    pub headers: Vec<HttpHeaderEvidence>,
    /// At least one selected header was shortened or omitted because of a capture limit.
    pub headers_truncated: bool,
}

#[derive(Debug)]
pub struct HttpProbeResult {
    pub information: ServiceInformation,
    pub observation: Option<String>,
    pub response: HttpResponseEvidence,
}
