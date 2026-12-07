use crate::model::active_probe::ProbeBudget;

/// Reserve one attempt by updating the caller's budget, or explain why it cannot be reserved.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Probe reservation is not wired into execution yet"
    )
)]
pub fn reserve_probe_action(_budget: &mut ProbeBudget) -> Result<(), String> {
    if _budget.action_used >= _budget.max_actions {
        return Err("Max actions reached".into());
    }
    _budget.action_used += 1;
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/assessment/budget.rs"]
mod tests;
