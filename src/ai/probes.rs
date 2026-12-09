//! Stateful provider tool calls with measured feedback, separate from native execution.
use super::config::AiConfig;
pub(super) use super::probe_context::evidence_context;
use crate::assessment::active::{MAX_CALLS_PER_TURN, ProbeModel};
use crate::model::active_probe::{ProbeToolCall, ProbeToolFeedback};
use rig::completion::message::{ToolCall, ToolResultContent, UserContent};
use rig::completion::{
    AssistantContent, CompletionModel, CompletionResponse, Message, ToolDefinition,
};
use rig::prelude::*;
use serde_json::json;
use std::time::Instant;

const MAX_TURN_BYTES: usize = 32_768;
const MAX_HISTORY_BYTES: usize = 131_072;
const MAX_TOKENS: u64 = 4096;

pub struct ProbeAgent<'a> {
    config: Option<&'a AiConfig>,
    history: Vec<Message>,
    pending: Vec<ToolCall>,
}

impl<'a> ProbeAgent<'a> {
    pub fn new(config: Option<&'a AiConfig>) -> Self {
        Self {
            config,
            history: Vec::new(),
            pending: Vec::new(),
        }
    }

    fn accept_response(
        &mut self,
        response: CompletionResponse,
    ) -> Result<Vec<ProbeToolCall>, String> {
        let calls = validated_calls(&response)?;
        let output = calls
            .iter()
            .map(|call| ProbeToolCall {
                id: call.id.to_string(),
                name: call.function.name.clone(),
                arguments: call.function.arguments.clone(),
            })
            .collect();
        self.history.push(Message::Assistant {
            id: None,
            content: response.choice,
        });
        self.pending = calls;
        Ok(output)
    }

    fn add_feedback(&mut self, feedback: Vec<ProbeToolFeedback>) -> Result<(), String> {
        if feedback.len() != self.pending.len() {
            return Err("Tool feedback did not match the model's calls".into());
        }
        if feedback
            .iter()
            .zip(&self.pending)
            .any(|(result, call)| result.id != call.id.to_string())
        {
            return Err("Tool feedback identifier mismatch".into());
        }
        for (feedback, call) in feedback.into_iter().zip(&self.pending) {
            self.history.push(Message::User {
                content: vec![UserContent::tool_result_for(
                    call.id.clone(),
                    call.provider.clone(),
                    call.function.name.clone(),
                    vec![ToolResultContent::text(feedback.result.to_string())],
                )],
            });
        }
        self.pending.clear();
        Ok(())
    }
}

impl ProbeModel for ProbeAgent<'_> {
    fn start_batch(&mut self) {
        self.history.clear();
        self.pending.clear();
    }

    async fn next(
        &mut self,
        context: String,
        feedback: Vec<ProbeToolFeedback>,
        deadline: Instant,
    ) -> Result<Vec<ProbeToolCall>, String> {
        self.add_feedback(feedback)?;
        self.history.push(Message::user(context));
        if serde_json::to_vec(&self.history)
            .map_err(|_| "Could not encode tool history")?
            .len()
            > MAX_HISTORY_BYTES
        {
            return Err("AI probe conversation reached its context limit".into());
        }
        let config = self
            .config
            .ok_or("AI configuration unavailable; no active probe was requested")?;
        let response = request_tools(config, &self.history, deadline).await?;
        self.accept_response(response)
    }
}

fn validated_calls(response: &CompletionResponse) -> Result<Vec<ToolCall>, String> {
    if serde_json::to_vec(&response.choice)
        .map_err(|_| "Invalid model tool response")?
        .len()
        > MAX_TURN_BYTES
    {
        return Err("AI tool response exceeded its limit".into());
    }
    let calls: Vec<_> = response
        .choice
        .iter()
        .filter_map(|content| {
            if let AssistantContent::ToolCall(call) = content {
                Some(call.clone())
            } else {
                None
            }
        })
        .collect();
    if calls.len() > MAX_CALLS_PER_TURN {
        return Err("AI exceeded the per-turn tool-call limit".into());
    }
    let mut ids = std::collections::HashSet::new();
    if calls.iter().any(|call| !ids.insert(call.id.to_string())) {
        return Err("AI repeated a tool-call identifier".into());
    }
    Ok(calls)
}

async fn request_tools(
    config: &AiConfig,
    history: &[Message],
    deadline: Instant,
) -> Result<CompletionResponse, String> {
    let client = super::providers::connect(config)?;
    let model = client.completion_model(config.model.clone());
    let prompt = history.last().unwrap().clone();
    let request = model
        .completion_request(prompt)
        .preamble(include_str!("prompts/probes.txt").into())
        .messages(history[..history.len() - 1].iter().cloned())
        .tools(definitions())
        .temperature(0.0)
        .max_tokens(MAX_TOKENS)
        .additional_params(super::providers::completion_parameters());
    let timeout = Instant::now()
        .checked_add(config.timeout)
        .unwrap_or(deadline)
        .min(deadline);
    let response = tokio::time::timeout_at(timeout.into(), request.send())
        .await
        .map_err(|_| "AI tool decision timed out")?
        .map_err(|error| {
            super::errors::describe_ai_error(&rig::completion::PromptError::CompletionError(error))
        })?;
    Ok(response)
}

fn definitions() -> Vec<ToolDefinition> {
    crate::scan::probes::registered().iter().map(|probe| {
        let metadata = probe.definition();
        ToolDefinition {
            name: metadata.kind.name().into(),
            description: metadata.description.into(),
            parameters: json!({
                "type": "object", "properties": {
                    "endpoint": {"type": "string", "description": "Exact IPv4:port endpoint from this batch"},
                    "reason": {"type": "string", "minLength": 1, "maxLength": crate::settings::MAX_PROBE_REASON_CHARS}
                },
                "required": ["endpoint", "reason"], "additionalProperties": false
            }),
        }
    }).collect()
}

#[cfg(test)]
#[path = "../../tests/ai/probes.rs"]
mod tests;
