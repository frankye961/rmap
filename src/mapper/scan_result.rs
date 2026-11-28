//! Common result construction for local probe failures, separate from remote-state classification.

use crate::model::{PortStatus, ScanMode, ScanResult};
use std::net::SocketAddr;
use std::time::Duration;

pub fn map_probe_failure(
    target: SocketAddr,
    method: ScanMode,
    elapsed: Duration,
    error: String,
) -> ScanResult {
    let mut result = ScanResult::new(target.port(), method, PortStatus::Unknown, elapsed);
    result.error = Some(error);
    result
}
