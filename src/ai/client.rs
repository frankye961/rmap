//! Shared provider construction; errors never include credentials or provider response bodies.
use super::config::AiConfig;
use rig::providers::deepseek;

pub(super) fn connect(config: &AiConfig) -> Result<deepseek::Client, String> {
    let mut builder = deepseek::Client::builder().api_key(config.api_key.clone());
    if let Some(base_url) = &config.base_url {
        builder = builder.base_url(base_url);
    }
    builder
        .build()
        .map_err(|_| "Could not initialize DeepSeek client".into())
}
