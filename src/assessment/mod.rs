use crate::cli::CliConfig;
use crate::mapper::assessment::map_assessment_settings;
use crate::model::assessment::AssessmentRecord;

/// Initialize one run's metadata and resolved settings before any target is scanned.
pub fn start_assessment(_config: &CliConfig) -> Result<AssessmentRecord, String> {
    let _settings = map_assessment_settings(_config)?;
    Err("Assessment initialization is not implemented yet".into())
}

#[cfg(test)]
#[path = "../../tests/assessment/initialization.rs"]
mod tests;
