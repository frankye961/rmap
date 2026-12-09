//! Provider-neutral orchestration of AI interpretation of completed, measured scan results.

pub(super) use super::errors::describe_ai_error;
use rig::completion::Prompt;
use rig::prelude::*;

use super::constants::{MAX_TOKENS, MAX_TURNS, TEMPERATURE};
use super::prompt::{build_prompt, instructions};
use crate::ai::config::AiConfig;
use crate::ai::retrieval;
use crate::model::{AiAnalysis, ScanResult};

#[tokio::main(flavor = "current_thread")]
pub async fn analyze(config: &AiConfig, results: &[ScanResult]) -> Result<AiAnalysis, String> {
    analyze_async(config, results, None).await
}

#[tokio::main(flavor = "current_thread")]
pub async fn analyze_assessment(
    config: &AiConfig,
    target: &crate::model::assessment::TargetAssessment,
) -> Result<AiAnalysis, String> {
    analyze_async(config, &target.results, Some(target)).await
}

async fn analyze_async(
    config: &AiConfig,
    results: &[ScanResult],
    target: Option<&crate::model::assessment::TargetAssessment>,
) -> Result<AiAnalysis, String> {
    let (candidates, local_notice) = load_advisories(config, results);
    let prompt = research_prompt(config, results, target, &candidates);
    let web_search = super::web::WebSearch::new(config.search_api_key.clone(), config.timeout)?;
    let response = request_interpretation(config, prompt, web_search.clone()).await?;
    let (web_sources, mut research_notes) = web_search.evidence();
    if let Some(notice) = local_notice {
        research_notes.push(notice);
    }
    Ok(AiAnalysis {
        interpretation: response,
        candidates,
        web_sources,
        research_notes,
    })
}

fn load_advisories(
    config: &AiConfig,
    results: &[ScanResult],
) -> (Vec<crate::model::CveCandidate>, Option<String>) {
    match retrieval::retrieve(config.cve_file.as_deref(), results) {
        Ok(candidates) => (candidates, None),
        Err(error) => (
            Vec::new(),
            Some(format!("Optional local advisory lookup failed: {error}")),
        ),
    }
}

fn research_prompt(
    config: &AiConfig,
    results: &[ScanResult],
    target: Option<&crate::model::assessment::TargetAssessment>,
    candidates: &[crate::model::CveCandidate],
) -> String {
    let mut prompt = build_prompt(results, candidates);
    if let Some(target) = target {
        prompt.push_str(&super::probes::evidence_context(target));
    }
    prompt.push_str(if config.search_api_key.is_some() {
        "\nLive web search is configured. Use search_web for CVE research and Exploit-DB references before answering.\n"
    } else {
        "\nLive web search is unavailable: RMAP_SEARCH_API_KEY is not configured. Explain this limitation and use only supplied local evidence.\n"
    });
    prompt
}

async fn request_interpretation(
    config: &AiConfig,
    prompt: String,
    web_search: super::web::WebSearch,
) -> Result<String, String> {
    let client = super::providers::connect(config)?;
    let agent = client
        .agent(config.model.clone())
        .preamble(&instructions())
        .max_tokens(MAX_TOKENS)
        .temperature(TEMPERATURE)
        .additional_params(super::providers::completion_parameters())
        .tool(web_search)
        .build();

    let response = tokio::time::timeout(config.timeout, agent.prompt(prompt).max_turns(MAX_TURNS))
        .await
        .map_err(|_| {
            "AI research timed out; increase RMAP_AI_TIMEOUT_MS for web searches and model calls"
                .to_string()
        })?
        .map_err(|error| describe_ai_error(&error))?;
    if response.trim().is_empty() {
        return Err("AI provider returned no final answer".into());
    }
    Ok(response)
}

#[cfg(test)]
#[path = "../../tests/ai/service.rs"]
mod tests;
