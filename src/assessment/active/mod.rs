//! Bounded model-directed coordination, independent of protocol and provider implementations.
use super::{execution::execute_probe_request, session::start_probe_session};
use crate::model::active_probe::{
    ActiveProbeConfig, ProbeRequest, ProbeSession, ProbeToolCall, ProbeToolFeedback,
};
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::settings::ACTIVE_BATCH_SIZE;
use std::future::Future;
use std::time::Instant;
mod calls;
mod context;
mod coverage;
mod feedback;
#[cfg(test)]
use calls::decode_call;
use calls::{execute_call, reject_call};
use context::context;
use coverage::{coverage, mark_pending, stop_pending, validate_target};
pub(crate) use feedback::outcome_feedback;
pub(crate) const MAX_AGENT_TURNS: usize = 8;
pub(crate) const MAX_CALLS_PER_TURN: usize = 16;

/// Provider-independent decisions; implementations propose actions but never authorize execution.
pub trait ProbeModel {
    fn start_batch(&mut self) {}
    async fn next(
        &mut self,
        context: String,
        feedback: Vec<ProbeToolFeedback>,
        deadline: Instant,
    ) -> Result<Vec<ProbeToolCall>, String>;
}

type Execution<'a> = std::pin::Pin<Box<dyn Future<Output = ()> + 'a>>;

type Executor<'a> = dyn for<'b> FnMut(
        ProbeRequest,
        &'b AssessmentSettings,
        &'b mut TargetAssessment,
        &'b mut ProbeSession,
    ) -> Execution<'b>
    + 'a;

pub async fn assess_target(
    config: ActiveProbeConfig,
    settings: &AssessmentSettings,
    target: &mut TargetAssessment,
    model: &mut impl ProbeModel,
) -> Result<(), String> {
    assess_target_with(
        config,
        settings,
        target,
        model,
        |request, settings, target, session| {
            Box::pin(async move {
                execute_probe_request(request, settings, target, true, session).await;
            })
        },
    )
    .await
}

async fn assess_target_with(
    config: ActiveProbeConfig,
    settings: &AssessmentSettings,
    target: &mut TargetAssessment,
    model: &mut impl ProbeModel,
    mut execute: impl for<'a> FnMut(
        ProbeRequest,
        &'a AssessmentSettings,
        &'a mut TargetAssessment,
        &'a mut ProbeSession,
    ) -> Execution<'a>,
) -> Result<(), String> {
    validate_target(settings, target)?;
    let started = Instant::now();
    let mut session =
        start_probe_session(target.target, config.max_actions, config.session_timeout)?;
    target.active_coverage = Some(coverage(config, settings, target));
    let indices: Vec<_> = (0..target.active_coverage.as_ref().unwrap().ports.len()).collect();
    let mut allowance = config.max_actions;
    for batch in indices.chunks(ACTIVE_BATCH_SIZE) {
        if allowance == 0 || Instant::now() >= session.deadline {
            stop_pending(target, "Active tool-call limit or session deadline reached");
            break;
        }
        model.start_batch();
        if let Err(error) = run_batch(
            batch,
            settings,
            target,
            &mut session,
            model,
            &mut execute,
            &mut allowance,
        )
        .await
        {
            stop_pending(target, &error);
            break;
        }
        mark_pending(
            target,
            batch,
            "AI ended this batch without completing a probe for this port",
        );
    }
    target.active_coverage.as_mut().unwrap().elapsed = Some(started.elapsed());
    Ok(())
}

async fn run_batch(
    batch: &[usize],
    settings: &AssessmentSettings,
    target: &mut TargetAssessment,
    session: &mut ProbeSession,
    model: &mut impl ProbeModel,
    execute: &mut Executor<'_>,
    allowance: &mut usize,
) -> Result<(), String> {
    let mut feedback = Vec::new();
    for _ in 0..MAX_AGENT_TURNS {
        let calls = next_calls(
            model,
            context(target, batch, *allowance),
            session.deadline,
            feedback,
        )
        .await?;
        if calls.is_empty() {
            return Ok(());
        }
        feedback = Vec::new();
        let exhausted = *allowance == 0;
        for call in calls {
            let result = if *allowance == 0 {
                reject_call(
                    &call,
                    batch,
                    target,
                    "Active tool-call allowance exhausted; no probe executed",
                )
            } else {
                *allowance -= 1;
                execute_call(&call, batch, settings, target, session, execute).await
            };
            feedback.push(ProbeToolFeedback {
                id: call.id,
                result,
            });
        }
        if exhausted {
            return Err(
                "AI requested more probes after its tool-call allowance was exhausted".into(),
            );
        }
    }
    Err("AI decision-turn limit reached; remaining ports are unattempted".into())
}

async fn next_calls(
    model: &mut impl ProbeModel,
    context: String,
    deadline: Instant,
    feedback: Vec<ProbeToolFeedback>,
) -> Result<Vec<ProbeToolCall>, String> {
    if Instant::now() >= deadline {
        return Err("Active session deadline reached".into());
    }
    let calls = tokio::time::timeout_at(deadline.into(), model.next(context, feedback, deadline))
        .await
        .map_err(|_| "AI tool decision exceeded the active deadline")??;
    if calls.len() > MAX_CALLS_PER_TURN {
        return Err("AI exceeded the per-turn tool-call limit".into());
    }
    Ok(calls)
}

#[cfg(test)]
#[path = "../../../tests/assessment/active.rs"]
mod tests;
