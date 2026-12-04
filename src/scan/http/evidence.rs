//! Capture selected decoded headers without shortening the stored data to a display preview.

use super::constants::{EVIDENCE_HEADERS, MAX_HEADER_BYTES, MAX_HEADERS};
use crate::model::http::{HttpHeaderEvidence, HttpResponseEvidence};
use reqwest::{StatusCode, Version, header::HeaderMap};

pub(super) fn capture_response(
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    is_https: bool,
) -> HttpResponseEvidence {
    let mut response = HttpResponseEvidence {
        is_https,
        version: format!("{version:?}"),
        status: status.as_u16(),
        headers: Vec::new(),
        headers_truncated: false,
    };
    let mut remaining = MAX_HEADER_BYTES;
    'headers: for &name in EVIDENCE_HEADERS {
        for value in headers.get_all(name) {
            if response.headers.len() == MAX_HEADERS || remaining < name.len() {
                response.headers_truncated = true;
                break 'headers;
            }
            let bytes = value.as_bytes();
            let count = bytes.len().min(remaining - name.len());
            let truncated = count < bytes.len();
            response.headers.push(HttpHeaderEvidence {
                name: name.into(),
                value: bytes[..count].to_vec(),
                truncated,
            });
            remaining -= name.len() + count;
            if truncated {
                response.headers_truncated = true;
                break 'headers;
            }
        }
    }
    response
}
