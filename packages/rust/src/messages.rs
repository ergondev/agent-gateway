use serde_json::Value;

use crate::contract::{
    InferenceMessage, InferenceRequest, MessageContent, MessageContentPart, MessageRole,
};
use crate::errors::{GatewayClientError, GatewayErrorCode};

const RETIRED_PROVIDERS: &[&str] = &["kimi", "moonshot", "moonshotai"];

pub fn is_retired_provider(provider: &str) -> bool {
    let normalized = provider.trim().to_ascii_lowercase();
    RETIRED_PROVIDERS.contains(&normalized.as_str()) || normalized.starts_with("kimi")
}

pub fn validate_inference_request(request: &InferenceRequest) -> Result<(), GatewayClientError> {
    if request.model.trim().is_empty() {
        return Err(GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            "InferenceRequest.model is required",
        )
        .with_provider(request.provider.as_str()));
    }

    let has_prompt = request.prompt.as_deref().is_some_and(|p| !p.is_empty());
    let has_messages = request.messages.as_ref().is_some_and(|m| !m.is_empty());
    if !has_prompt && !has_messages {
        return Err(GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            "InferenceRequest requires either a non-empty prompt or messages array",
        )
        .with_provider(request.provider.as_str())
        .with_model(&request.model));
    }

    if let Some(timeout_ms) = request.timeout_ms {
        if timeout_ms == 0 {
            return Err(GatewayClientError::new(
                GatewayErrorCode::InvalidRequest,
                "InferenceRequest.timeoutMs must be a positive finite number",
            )
            .with_provider(request.provider.as_str())
            .with_model(&request.model));
        }
    }

    Ok(())
}

pub fn content_to_plain_text(content: &MessageContent) -> String {
    match content {
        MessageContent::Text(text) => text.clone(),
        MessageContent::Parts(parts) => parts
            .iter()
            .map(|part| match part {
                MessageContentPart::Text { text } => text.clone(),
                MessageContentPart::ToolResult { content, .. } => content.clone(),
                MessageContentPart::ImageUrl { url, .. } => format!("[image: {url}]"),
            })
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

pub struct NormalizedMessages {
    pub system: Option<String>,
    pub messages: Vec<InferenceMessage>,
}

pub fn normalize_messages(request: &InferenceRequest) -> NormalizedMessages {
    let mut system_parts: Vec<String> = Vec::new();
    if let Some(sys) = &request.system {
        if !sys.trim().is_empty() {
            system_parts.push(sys.clone());
        }
    }

    let mut messages: Vec<InferenceMessage> = Vec::new();
    if let Some(req_msgs) = &request.messages {
        for msg in req_msgs {
            if msg.role == MessageRole::System {
                let text = content_to_plain_text(&msg.content);
                if !text.is_empty() {
                    system_parts.push(text);
                }
            } else {
                messages.push(msg.clone());
            }
        }
    }

    if let Some(prompt) = &request.prompt {
        if !prompt.is_empty() {
            messages.push(InferenceMessage {
                role: MessageRole::User,
                content: MessageContent::Text(prompt.clone()),
                name: None,
                tool_call_id: None,
                tool_calls: None,
            });
        }
    }

    NormalizedMessages {
        system: if system_parts.is_empty() {
            None
        } else {
            Some(system_parts.join("\n\n"))
        },
        messages,
    }
}

pub fn build_single_prompt(request: &InferenceRequest) -> String {
    let normalized = normalize_messages(request);
    if normalized.messages.len() == 1
        && normalized.messages[0].role == MessageRole::User
        && normalized.system.is_none()
    {
        return content_to_plain_text(&normalized.messages[0].content);
    }

    let mut sections: Vec<String> = Vec::new();
    if let Some(system) = normalized.system {
        sections.push(format!("System:\n{system}"));
    }
    for msg in &normalized.messages {
        let label = match msg.role {
            MessageRole::System => "System",
            MessageRole::User => "User",
            MessageRole::Assistant => "Assistant",
            MessageRole::Tool => "Tool",
        };
        sections.push(format!("{label}:\n{}", content_to_plain_text(&msg.content)));
    }
    sections.join("\n\n")
}

pub fn safe_parse_json(json_text: &str) -> Option<Value> {
    serde_json::from_str(json_text).ok()
}
