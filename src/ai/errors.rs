//! Sanitize provider failures without exposing response bodies or credentials.
use rig::completion::{CompletionError, PromptError};

pub(super) fn describe_ai_error(error: &PromptError) -> String {
    if let Some(status) = error.provider_response_status() {
        let explanation = match status.as_u16() {
            400 | 422 => {
                "AI provider rejected the request parameters; check the model and API endpoint"
            }
            401 => {
                "AI provider rejected the API key; check the key and any exported environment override"
            }
            402 => "AI provider reports insufficient account balance",
            403 => "AI provider denied access; check the key and account permissions",
            404 => "AI provider did not find the requested endpoint or model",
            429 => "AI provider rate limit reached",
            500..=599 => "AI provider server error; try again later",
            _ => "AI provider rejected the request",
        };
        return format!("{explanation} (HTTP {})", status.as_u16());
    }

    match error {
        PromptError::CompletionError(CompletionError::HttpError(_)) => {
            "Could not reach AI provider; check network, DNS, TLS, proxy, and API endpoint".into()
        }
        PromptError::CompletionError(CompletionError::JsonError(error)) => format!(
            "Rig could not decode AI provider's JSON response (line {}, column {}); the response shape may be incompatible with Rig 0.42",
            error.line(),
            error.column()
        ),
        PromptError::CompletionError(CompletionError::ResponseError(_)) => {
            "Rig could not use AI provider's response; it may lack final answer text".into()
        }
        PromptError::CompletionError(CompletionError::UrlError(_)) => {
            "Invalid AI provider API endpoint URL".into()
        }
        _ => "AI provider request failed before a usable response was received".into(),
    }
}
