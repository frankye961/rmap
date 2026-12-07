//! Deterministic eligibility checks for proposed probes; no execution or model calls.

use crate::model::active_probe::ProbeRequest;
use crate::model::assessment::{AssessmentSettings, TargetAssessment};

/// Check explicit opt-in, requested scope, and completed open-TCP evidence without changing them.
/// Active-mode permission comes from trusted application settings, not the model or `--ai` alone.
/// Validation is not implemented yet; action budgets and repeat prevention are later steps.
#[expect(
    dead_code,
    reason = "Bounded probe validation is a pending learning step"
)]
pub fn validate_probe_request(
    _request: &ProbeRequest,
    _settings: &AssessmentSettings,
    _target: &TargetAssessment,
    _active_enabled: bool,
) -> Result<(), String> {
    Err("Bounded probe request validation is not implemented yet".into())
}
