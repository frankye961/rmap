//! Assessment record scaffolding: declared scope, execution context, and unchanged measurements.

use super::{ScanMode, ScanResult};
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

/// One CLI run, including its declared scope and any target assessments collected so far.
#[derive(Debug)]
pub struct AssessmentRecord {
    pub run_id: String,
    pub tool_version: String,
    /// Unknown until revision information is supplied; a version alone does not identify local edits.
    pub code_revision: Option<String>,
    pub started_at: SystemTime,
    /// None means completion has not been recorded, rather than a successful completed run.
    pub finished_at: Option<SystemTime>,
    pub settings: AssessmentSettings,
    pub targets: Vec<TargetAssessment>,
}

/// Resolved scan inputs before per-target resource budgeting; no AI credentials or interpretation.
#[derive(Debug)]
pub struct AssessmentSettings {
    pub method: ScanMode,
    /// The validated, expanded target scope, preserving the CLI's first-occurrence order.
    pub target_scope: Vec<Ipv4Addr>,
    /// The resolved port list after defaults, range expansion, and exclusions; preserve order.
    pub ports: Vec<u16>,
    pub timeout: Duration,
    pub requested_concurrency: usize,
}

/// One target's execution context and all collected port observations, before console filtering.
#[derive(Debug)]
pub struct TargetAssessment {
    pub target: Ipv4Addr,
    pub started_at: SystemTime,
    pub finished_at: Option<SystemTime>,
    /// None if scheduling was not reached or the effective limit was not recorded.
    pub effective_concurrency: Option<usize>,
    pub results: Vec<ScanResult>,
    /// A target-level scan failure; per-port failures remain inside their ScanResult.
    pub error: Option<String>,
}
