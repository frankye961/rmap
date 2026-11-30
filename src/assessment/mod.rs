use crate::cli::CliConfig;
use crate::mapper::assessment::map_assessment_settings;
use crate::model::assessment::AssessmentRecord;
use std::time::SystemTime;
use uuid::Uuid;

/// Initialize one run's metadata and resolved settings before any target is scanned.
pub fn start_assessment(_config: &CliConfig) -> Result<AssessmentRecord, String> {
    let _started_at = SystemTime::now();
    let _tool_version = env!("CARGO_PKG_VERSION").to_string();
    let _settings = map_assessment_settings(_config)?;
    Err("Assessment initialization is not implemented yet".into())
}

pub(super) fn generate_unique_id() -> String {
    let _id = Uuid::new_v4();
    _id.to_string()
}

#[cfg(test)]
#[path = "../../tests/assessment/initialization.rs"]
mod tests;
