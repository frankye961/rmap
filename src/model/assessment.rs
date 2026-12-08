//! In-memory assessment context, target executions, and unchanged measurements.

use super::active_probe::{ActiveCoverage, ProbeOutcome};
use super::{ScanMode, ScanResult};
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

/// One CLI run, including its declared scope and any target assessments collected so far.
#[derive(Debug)]
pub struct AssessmentRecord {
    pub run_id: String,
    pub tool_version: String,
    /// Unknown until revision information is supplied; a version alone does not identify local edits.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "Pending revision metadata export")
    )]
    pub code_revision: Option<String>,
    #[cfg_attr(not(test), expect(dead_code, reason = "Pending run timing export"))]
    pub started_at: SystemTime,
    /// Set only after every selected target and its presentation callback completes.
    /// None also covers early scan failure; a finish time does not mean every probe succeeded.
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
    #[cfg_attr(not(test), expect(dead_code, reason = "Pending target timing export"))]
    pub started_at: SystemTime,
    /// When the scan attempt returned, including errors; recorded before reporting or AI.
    pub finished_at: Option<SystemTime>,
    /// The selected worker limit, not a measured peak; None if budgeting was not completed.
    pub effective_concurrency: Option<usize>,
    pub results: Vec<ScanResult>,
    /// Ordered follow-up outcomes, separate from the original scan measurements.
    pub probe_outcomes: Vec<ProbeOutcome>,
    pub active_coverage: Option<ActiveCoverage>,
    /// A target-level scan failure; per-port failures remain inside their ScanResult.
    pub error: Option<String>,
}
