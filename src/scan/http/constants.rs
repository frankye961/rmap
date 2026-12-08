//! Candidate hints and independent bounds for greeting collection and HTTP metadata.

pub(super) const HTTP_PORTS: &[u16] = &[80, 8000, 8080, 8888, 9080];
pub(super) const HTTPS_PORTS: &[u16] = &[443, 8443];
pub(super) const MAX_HEADER_BYTES: usize = 4096;
pub(super) const MAX_HEADERS: usize = 32;
pub(super) const HTTP_DEADLINE_ERROR: &str = "HTTP probe deadline reached";
/// Selected identification headers; cookie, credential, and redirect headers are excluded.
pub(super) const EVIDENCE_HEADERS: &[&str] = &[
    "server",
    "content-type",
    "allow",
    "via",
    "x-powered-by",
    "www-authenticate",
];
