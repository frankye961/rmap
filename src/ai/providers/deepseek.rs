//! Current DeepSeek adapter; generic orchestration must not embed its request options.
use crate::ai::config::AiConfig;
use rig::providers::deepseek;

pub(in crate::ai) fn connect(config: &AiConfig) -> Result<deepseek::Client, String> {
    let mut builder = deepseek::Client::builder().api_key(config.api_key.clone());
    if let Some(base_url) = &config.base_url {
        builder = builder.base_url(base_url);
    }
    builder
        .build()
        .map_err(|_| "Could not initialize the AI provider client".into())
}

/// Provider-specific request options never belong in the generic orchestration loop.
pub(in crate::ai) fn completion_parameters() -> serde_json::Value {
    serde_json::json!({"thinking": {"type": "disabled"}})
}
