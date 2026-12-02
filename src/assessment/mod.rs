use crate::cli::CliConfig;
use crate::mapper::assessment::map_assessment_settings;
use crate::model::assessment::{AssessmentRecord, TargetAssessment};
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
        error: None,
    }
}

pub(super) fn generate_unique_id() -> String {
    let _id = Uuid::new_v4();
    _id.to_string()
}

#[cfg(test)]
#[path = "../../tests/assessment/initialization.rs"]
mod tests;
