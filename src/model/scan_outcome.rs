//! Scanner return metadata, available independently of success or failure.

use super::ScanResult;

#[derive(Debug)]
pub struct ScanOutcome {
    /// The limit passed to the scheduler, not an observed peak worker count.
    /// None means setup failed before a limit was selected.
    pub effective_concurrency: Option<usize>,
    pub result: Result<Vec<ScanResult>, ScanFailure>,
}

/// A scan-level error may still carry measurements collected before it occurred.
#[derive(Debug)]
pub struct ScanFailure {
    pub error: String,
    pub results: Vec<ScanResult>,
}

impl From<String> for ScanFailure {
    fn from(error: String) -> Self {
        Self {
            error,
            results: Vec::new(),
        }
    }
}

impl From<&str> for ScanFailure {
    fn from(error: &str) -> Self {
        error.to_string().into()
    }
}
