//! Candidate hints and independent bounds for greeting collection and HTTP metadata.

use std::time::Duration;

pub(super) const HTTP_PORTS: &[u16] = &[80, 8000, 8080, 8888];
pub(super) const HTTPS_PORTS: &[u16] = &[443, 8443];
pub(in crate::scan) const PASSIVE_GREETING_WAIT: Duration = Duration::from_millis(200);
pub(super) const MAX_HEADER_BYTES: usize = 4096;
pub(super) const MAX_HEADERS: usize = 32;
/// Selected identification headers; cookie, credential, and redirect headers are excluded.
pub(super) const EVIDENCE_HEADERS: &[&str] = &[
    "server",
    "content-type",
    "allow",
    "via",
    "x-powered-by",
    "www-authenticate",
];
