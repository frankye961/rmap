pub mod active;
pub mod budget;
pub mod execution;
pub mod export;
pub mod session;
pub mod validation;

use crate::cli::CliConfig;
use crate::mapper::assessment::map_assessment_settings;
use crate::model::ScanOutcome;
use crate::model::assessment::{AssessmentRecord, AssessmentSettings, TargetAssessment};
use std::net::Ipv4Addr;
use std::time::SystemTime;
use uuid::Uuid;

/// Initialize one run's metadata and resolved settings before any target is scanned.
pub fn start_assessment(_config: &CliConfig) -> Result<AssessmentRecord, String> {
    let _started_at = SystemTime::now();
    let _executions: Vec<TargetAssessment> = Vec::new();
    let _tool_version = env!("CARGO_PKG_VERSION").to_string();
    let _settings = map_assessment_settings(_config)?;
    Ok(AssessmentRecord {
        run_id: generate_unique_id(),
        tool_version: _tool_version,
        code_revision: None,
        started_at: _started_at,
        finished_at: None,
        settings: _settings,
        targets: _executions,
    })
}

/// Begin one target execution without claiming results, completion, or an effective worker limit.
pub fn start_target_assessment(_target: Ipv4Addr) -> TargetAssessment {
    TargetAssessment {
        target: _target,
        started_at: SystemTime::now(),
        finished_at: None,
        effective_concurrency: None,
        results: Vec::new(),
        probe_outcomes: Vec::new(),
        active_coverage: None,
        error: None,
    }
}

/// Retain each attempt before propagating a scan or reporting error. Callbacks borrow stored data.
pub fn capture_targets(
    record: &mut AssessmentRecord,
    scan: impl FnMut(Ipv4Addr, &AssessmentSettings) -> ScanOutcome,
    on_target: impl FnMut(&AssessmentRecord, &TargetAssessment) -> Result<(), String>,
) -> Result<(), String> {
    capture_targets_with_processing(record, scan, |_, _, _, _| Ok(()), on_target)
}

/// Process the stored target through disjoint metadata borrows before the existing presentation callback.
pub fn capture_targets_with_processing(
    record: &mut AssessmentRecord,
    mut scan: impl FnMut(Ipv4Addr, &AssessmentSettings) -> ScanOutcome,
    mut process: impl FnMut(
        &str,
        &str,
        &AssessmentSettings,
        &mut TargetAssessment,
    ) -> Result<(), String>,
    mut on_target: impl FnMut(&AssessmentRecord, &TargetAssessment) -> Result<(), String>,
) -> Result<(), String> {
    if record.finished_at.is_some() || !record.targets.is_empty() {
        return Err("Assessment capture has already started".into());
    }
    for &address in &record.settings.target_scope {
        let mut target = start_target_assessment(address);
        let outcome = scan(address, &record.settings);
        finish_target_assessment(&mut target, outcome);
        let index = record.targets.len();
        record.targets.push(target);
        let stored = &record.targets[index];
        if let Some(error) = &stored.error {
            return Err(error.clone());
        }
        process(
            &record.run_id,
            &record.tool_version,
            &record.settings,
            &mut record.targets[index],
        )?;
        on_target(record, &record.targets[index])?;
    }
    record.finished_at = Some(SystemTime::now());
    Ok(())
}

fn finish_target_assessment(target: &mut TargetAssessment, outcome: ScanOutcome) {
    target.finished_at = Some(SystemTime::now());
    target.effective_concurrency = outcome.effective_concurrency;
    match outcome.result {
        Ok(results) => target.results = results,
        Err(failure) => {
            target.results = failure.results;
            target.error = Some(failure.error);
        }
    }
}

pub(super) fn generate_unique_id() -> String {
    let _id = Uuid::new_v4();
    _id.to_string()
}

#[cfg(test)]
#[path = "../../tests/assessment/initialization.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/assessment/capture.rs"]
mod capture_tests;

#[cfg(test)]
#[path = "../../tests/assessment/probe_fixture.rs"]
pub(crate) mod probe_test_support;
