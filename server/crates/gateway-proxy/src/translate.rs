use gateway_core::{
    assert_direct_http_allowed, CredentialKind, OAuthGuardInput, Track, UpstreamConfig,
};
use serde_json::{json, Map, Value};

use crate::error::ProxyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiDialect {
    OpenAiChat,
    AnthropicMessages,
    GeminiGenerateContent,
}

impl ApiDialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiChat => "openai_chat",
            Self::AnthropicMessages => "anthropic_messages",
            Self::GeminiGenerateContent => "gemini_generate_content",
        }
    }
}

/// Validates that opt-in cross-dialect translation is allowed for the target upstream.
/// Translation is strictly opt-in AND restricted to Track A `ApiKey` or `Local` upstreams.
/// It is hard-rejected for OAuth or `OAuthOfficialSdkCli` targets.
pub fn check_translation_allowed(
    upstream: &UpstreamConfig,
    opt_in: bool,
) -> Result<(), ProxyError> {
    if !opt_in {
        return Err(ProxyError::TranslationRejected {
            reason: "cross-dialect translation is strictly opt-in and was not requested"
                .to_string(),
        });
    }
    if upstream.track != Track::DirectHttp {
        return Err(ProxyError::TranslationRejected {
            reason: format!(
                "cross-dialect translation is forbidden for non-DirectHttp upstream \"{}\" (track: {:?})",
                upstream.name, upstream.track
            ),
        });
    }
    if !matches!(
        upstream.credential_kind,
        CredentialKind::ApiKey | CredentialKind::Local
    ) {
        return Err(ProxyError::TranslationRejected {
            reason: format!(
                "cross-dialect translation is only allowed for api_key or local credentials; upstream \"{}\" uses \"{}\"",
                upstream.name,
                upstream.credential_kind.as_str()
            ),
        });
    }

    let guard_input = OAuthGuardInput {
        provider: upstream.provider.as_str().to_string(),
        model: None,
        auth_mode: upstream.auth_mode.clone(),
        auth_modes: Vec::new(),
        credential_type: Some(upstream.credential_kind.as_str().to_string()),
        credential_types: Vec::new(),
        api_key: upstream.api_key.clone(),
        base_url: upstream.base_url.clone(),
        headers: upstream.headers.clone(),
    };
    assert_direct_http_allowed(&guard_input)?;
    Ok(())
}

/// Validates that a cross-dialect translation request does not contain unsupported fields
/// (`stream: true`, `tools`, image content blocks, or `safetySettings`) that would otherwise
/// be silently dropped during conversion.
pub fn validate_translation_request(body: &Value) -> Result<(), ProxyError> {
    let Some(obj) = body.as_object() else {
        return Err(ProxyError::TranslationFailed(
            "request body must be a JSON object".into(),
        ));
    };

    if obj.get("stream").and_then(Value::as_bool) == Some(true) {
        return Err(ProxyError::TranslationFailed(
            "streaming cross-dialect translation (stream: true) is not supported yet".into(),
        ));
    }

    if obj.get("tools").is_some_and(|v| !v.is_null()) {
        return Err(ProxyError::TranslationFailed(
            "cross-dialect translation does not support \"tools\" fields".into(),
        ));
    }

    if obj.get("safetySettings").is_some_and(|v| !v.is_null()) {
        return Err(ProxyError::TranslationFailed(
            "cross-dialect translation does not support \"safetySettings\" fields".into(),
        ));
    }

    if contains_image_content_block(obj) {
        return Err(ProxyError::TranslationFailed(
            "cross-dialect translation does not support image content blocks".into(),
        ));
    }

    Ok(())
}

fn contains_image_content_block(obj: &Map<String, Value>) -> bool {
    let check_parts = |parts: &[Value]| -> bool {
        parts.iter().any(|part| {
            if let Some(pobj) = part.as_object() {
                if let Some(ty) = pobj.get("type").and_then(Value::as_str) {
                    if matches!(ty, "image" | "image_url" | "input_image") {
                        return true;
                    }
                }
                if pobj.contains_key("inlineData") || pobj.contains_key("image_url") {
                    return true;
                }
            }
            false
        })
    };

    if let Some(messages) = obj.get("messages").and_then(Value::as_array) {
        for msg in messages {
            if let Some(parts) = msg.get("content").and_then(Value::as_array) {
                if check_parts(parts) {
                    return true;
                }
            }
        }
    }
    if let Some(contents) = obj.get("contents").and_then(Value::as_array) {
        for item in contents {
            if let Some(parts) = item.get("parts").and_then(Value::as_array) {
                if check_parts(parts) {
                    return true;
                }
            }
        }
    }
    false
}

/// Translates a JSON request payload between OpenAI Chat Completions, Anthropic Messages,
/// and Gemini `generateContent`.
pub fn translate_request(
    from: ApiDialect,
    to: ApiDialect,
    body: &Value,
    model_override: Option<&str>,
) -> Result<Value, ProxyError> {
    if from == to {
        return Ok(body.clone());
    }
    validate_translation_request(body)?;
    match (from, to) {
        (ApiDialect::OpenAiChat, ApiDialect::AnthropicMessages) => {
            openai_to_anthropic_request(body, model_override)
        }
        (ApiDialect::AnthropicMessages, ApiDialect::OpenAiChat) => {
            anthropic_to_openai_request(body, model_override)
        }
        (ApiDialect::OpenAiChat, ApiDialect::GeminiGenerateContent) => {
            openai_to_gemini_request(body)
        }
        (ApiDialect::GeminiGenerateContent, ApiDialect::OpenAiChat) => {
            gemini_to_openai_request(body, model_override)
        }
        (ApiDialect::AnthropicMessages, ApiDialect::GeminiGenerateContent) => {
            let mid = anthropic_to_openai_request(body, model_override)?;
            openai_to_gemini_request(&mid)
        }
        (ApiDialect::GeminiGenerateContent, ApiDialect::AnthropicMessages) => {
            let mid = gemini_to_openai_request(body, model_override)?;
            openai_to_anthropic_request(&mid, model_override)
        }
        _ => unreachable!(),
    }
}

/// Translates a JSON response payload between OpenAI Chat Completions, Anthropic Messages,
/// and Gemini `generateContent`.
pub fn translate_response(
    from: ApiDialect,
    to: ApiDialect,
    body: &Value,
    requested_model: Option<&str>,
) -> Result<Value, ProxyError> {
    if from == to {
        return Ok(body.clone());
    }
    match (from, to) {
        (ApiDialect::AnthropicMessages, ApiDialect::OpenAiChat) => {
            anthropic_to_openai_response(body, requested_model)
        }
        (ApiDialect::OpenAiChat, ApiDialect::AnthropicMessages) => {
            openai_to_anthropic_response(body, requested_model)
        }
        (ApiDialect::GeminiGenerateContent, ApiDialect::OpenAiChat) => {
            gemini_to_openai_response(body, requested_model)
        }
        (ApiDialect::OpenAiChat, ApiDialect::GeminiGenerateContent) => {
            openai_to_gemini_response(body)
        }
        (ApiDialect::GeminiGenerateContent, ApiDialect::AnthropicMessages) => {
            let mid = gemini_to_openai_response(body, requested_model)?;
            openai_to_anthropic_response(&mid, requested_model)
        }
        (ApiDialect::AnthropicMessages, ApiDialect::GeminiGenerateContent) => {
            let mid = anthropic_to_openai_response(body, requested_model)?;
            openai_to_gemini_response(&mid)
        }
        _ => unreachable!(),
    }
}

fn extract_text_content(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|part| {
                part.get("text")
                    .and_then(Value::as_str)
                    .or_else(|| part.as_str())
            })
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

fn openai_to_anthropic_request(
    body: &Value,
    model_override: Option<&str>,
) -> Result<Value, ProxyError> {
    let obj = body.as_object().ok_or_else(|| {
        ProxyError::TranslationFailed("request body must be a JSON object".into())
    })?;

    let messages = obj
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| ProxyError::TranslationFailed("missing \"messages\" array".into()))?;

    let mut system_parts = Vec::new();
    let mut anthropic_messages = Vec::new();
    for msg in messages {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
        let text = extract_text_content(msg.get("content"));
        if role == "system" || role == "developer" {
            if !text.is_empty() {
                system_parts.push(text);
            }
        } else {
            let mapped_role = if role == "assistant" {
                "assistant"
            } else {
                "user"
            };
            anthropic_messages.push(json!({
                "role": mapped_role,
                "content": text,
            }));
        }
    }

    let mut out = Map::new();
    if let Some(model) = model_override.or_else(|| obj.get("model").and_then(Value::as_str)) {
        out.insert("model".into(), Value::String(model.to_string()));
    }
    let max_tokens = obj
        .get("max_tokens")
        .or_else(|| obj.get("max_completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(1024);
    out.insert("max_tokens".into(), Value::from(max_tokens));
    out.insert("messages".into(), Value::Array(anthropic_messages));
    if !system_parts.is_empty() {
        out.insert("system".into(), Value::String(system_parts.join("\n\n")));
    }
    if let Some(temp) = obj.get("temperature") {
        out.insert("temperature".into(), temp.clone());
    }
    if let Some(top_p) = obj.get("top_p") {
        out.insert("top_p".into(), top_p.clone());
    }
    if let Some(stream) = obj.get("stream") {
        out.insert("stream".into(), stream.clone());
    }
    if let Some(stop) = obj.get("stop") {
        let sequences = match stop {
            Value::String(s) => vec![Value::String(s.clone())],
            Value::Array(arr) => arr.clone(),
            _ => Vec::new(),
        };
        if !sequences.is_empty() {
            out.insert("stop_sequences".into(), Value::Array(sequences));
        }
    }

    Ok(Value::Object(out))
}

fn anthropic_to_openai_request(
    body: &Value,
    model_override: Option<&str>,
) -> Result<Value, ProxyError> {
    let obj = body.as_object().ok_or_else(|| {
        ProxyError::TranslationFailed("request body must be a JSON object".into())
    })?;

    let messages = obj
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| ProxyError::TranslationFailed("missing \"messages\" array".into()))?;

    let mut openai_messages = Vec::new();
    let system_text = extract_text_content(obj.get("system"));
    if !system_text.is_empty() {
        openai_messages.push(json!({
            "role": "system",
            "content": system_text,
        }));
    }
    for msg in messages {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
        let text = extract_text_content(msg.get("content"));
        openai_messages.push(json!({
            "role": role,
            "content": text,
        }));
    }

    let mut out = Map::new();
    if let Some(model) = model_override.or_else(|| obj.get("model").and_then(Value::as_str)) {
        out.insert("model".into(), Value::String(model.to_string()));
    }
    out.insert("messages".into(), Value::Array(openai_messages));
    if let Some(max_tokens) = obj.get("max_tokens") {
        out.insert("max_tokens".into(), max_tokens.clone());
    }
    if let Some(temp) = obj.get("temperature") {
        out.insert("temperature".into(), temp.clone());
    }
    if let Some(top_p) = obj.get("top_p") {
        out.insert("top_p".into(), top_p.clone());
    }
    if let Some(stream) = obj.get("stream") {
        out.insert("stream".into(), stream.clone());
    }
    if let Some(stop_seq) = obj.get("stop_sequences") {
        out.insert("stop".into(), stop_seq.clone());
    }

    Ok(Value::Object(out))
}

fn openai_to_gemini_request(body: &Value) -> Result<Value, ProxyError> {
    let obj = body.as_object().ok_or_else(|| {
        ProxyError::TranslationFailed("request body must be a JSON object".into())
    })?;

    let messages = obj
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| ProxyError::TranslationFailed("missing \"messages\" array".into()))?;

    let mut system_parts = Vec::new();
    let mut contents = Vec::new();
    for msg in messages {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
        let text = extract_text_content(msg.get("content"));
        if role == "system" || role == "developer" {
            if !text.is_empty() {
                system_parts.push(text);
            }
        } else {
            let gemini_role = if role == "assistant" { "model" } else { "user" };
            contents.push(json!({
                "role": gemini_role,
                "parts": [{ "text": text }],
            }));
        }
    }

    let mut out = Map::new();
    out.insert("contents".into(), Value::Array(contents));
    if !system_parts.is_empty() {
        out.insert(
            "systemInstruction".into(),
            json!({
                "parts": [{ "text": system_parts.join("\n\n") }]
            }),
        );
    }

    let mut gen_config = Map::new();
    if let Some(temp) = obj.get("temperature") {
        gen_config.insert("temperature".into(), temp.clone());
    }
    if let Some(top_p) = obj.get("top_p") {
        gen_config.insert("topP".into(), top_p.clone());
    }
    if let Some(max_tokens) = obj
        .get("max_tokens")
        .or_else(|| obj.get("max_completion_tokens"))
    {
        gen_config.insert("maxOutputTokens".into(), max_tokens.clone());
    }
    if let Some(stop) = obj.get("stop") {
        let sequences = match stop {
            Value::String(s) => vec![Value::String(s.clone())],
            Value::Array(arr) => arr.clone(),
            _ => Vec::new(),
        };
        if !sequences.is_empty() {
            gen_config.insert("stopSequences".into(), Value::Array(sequences));
        }
    }
    if !gen_config.is_empty() {
        out.insert("generationConfig".into(), Value::Object(gen_config));
    }

    Ok(Value::Object(out))
}

fn gemini_to_openai_request(
    body: &Value,
    model_override: Option<&str>,
) -> Result<Value, ProxyError> {
    let obj = body.as_object().ok_or_else(|| {
        ProxyError::TranslationFailed("request body must be a JSON object".into())
    })?;

    let mut messages = Vec::new();
    if let Some(sys) = obj.get("systemInstruction") {
        let text = extract_text_content(sys.get("parts"));
        if !text.is_empty() {
            messages.push(json!({
                "role": "system",
                "content": text,
            }));
        }
    }

    if let Some(contents) = obj.get("contents").and_then(Value::as_array) {
        for item in contents {
            let role = match item.get("role").and_then(Value::as_str) {
                Some("model") => "assistant",
                _ => "user",
            };
            let text = extract_text_content(item.get("parts"));
            messages.push(json!({
                "role": role,
                "content": text,
            }));
        }
    }

    let mut out = Map::new();
    if let Some(model) = model_override {
        out.insert("model".into(), Value::String(model.to_string()));
    }
    out.insert("messages".into(), Value::Array(messages));
    if let Some(gen_cfg) = obj.get("generationConfig").and_then(Value::as_object) {
        if let Some(temp) = gen_cfg.get("temperature") {
            out.insert("temperature".into(), temp.clone());
        }
        if let Some(top_p) = gen_cfg.get("topP") {
            out.insert("top_p".into(), top_p.clone());
        }
        if let Some(max_tokens) = gen_cfg.get("maxOutputTokens") {
            out.insert("max_tokens".into(), max_tokens.clone());
        }
        if let Some(stop) = gen_cfg.get("stopSequences") {
            out.insert("stop".into(), stop.clone());
        }
    }

    Ok(Value::Object(out))
}

fn map_stop_reason_to_openai(reason: Option<&str>) -> &'static str {
    match reason {
        Some("end_turn") | Some("stop_sequence") | Some("STOP") => "stop",
        Some("max_tokens") | Some("MAX_TOKENS") => "length",
        Some("tool_use") => "tool_calls",
        _ => "stop",
    }
}

fn map_finish_reason_to_anthropic(reason: Option<&str>) -> &'static str {
    match reason {
        Some("stop") | Some("STOP") => "end_turn",
        Some("length") | Some("MAX_TOKENS") => "max_tokens",
        Some("tool_calls") | Some("tool_use") => "tool_use",
        _ => "end_turn",
    }
}

fn map_finish_reason_to_gemini(reason: Option<&str>) -> &'static str {
    match reason {
        Some("stop") | Some("end_turn") | Some("stop_sequence") => "STOP",
        Some("length") | Some("max_tokens") => "MAX_TOKENS",
        _ => "STOP",
    }
}

fn anthropic_to_openai_response(
    body: &Value,
    requested_model: Option<&str>,
) -> Result<Value, ProxyError> {
    let obj = body.as_object().ok_or_else(|| {
        ProxyError::TranslationFailed("response body must be a JSON object".into())
    })?;

    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("msg_translated");
    let model = obj
        .get("model")
        .and_then(Value::as_str)
        .or(requested_model)
        .unwrap_or("unknown");
    let text = extract_text_content(obj.get("content"));
    let finish_reason = map_stop_reason_to_openai(obj.get("stop_reason").and_then(Value::as_str));

    let mut out = json!({
        "id": id,
        "object": "chat.completion",
        "model": model,
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": text,
            },
            "finish_reason": finish_reason,
        }],
    });

    if let Some(usage) = obj.get("usage").and_then(Value::as_object) {
        let input = usage
            .get("input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let output = usage
            .get("output_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        out["usage"] = json!({
            "prompt_tokens": input,
            "completion_tokens": output,
            "total_tokens": input.saturating_add(output),
        });
    }

    Ok(out)
}

fn openai_to_anthropic_response(
    body: &Value,
    requested_model: Option<&str>,
) -> Result<Value, ProxyError> {
    let obj = body.as_object().ok_or_else(|| {
        ProxyError::TranslationFailed("response body must be a JSON object".into())
    })?;

    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("msg_translated");
    let model = obj
        .get("model")
        .and_then(Value::as_str)
        .or(requested_model)
        .unwrap_or("unknown");
    let first_choice = obj
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first());
    let text = extract_text_content(
        first_choice
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content")),
    );
    let stop_reason = map_finish_reason_to_anthropic(
        first_choice
            .and_then(|c| c.get("finish_reason"))
            .and_then(Value::as_str),
    );

    let mut out = json!({
        "id": id,
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{
            "type": "text",
            "text": text,
        }],
        "stop_reason": stop_reason,
    });

    if let Some(usage) = obj.get("usage").and_then(Value::as_object) {
        let input = usage
            .get("prompt_tokens")
            .or_else(|| usage.get("input_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let output = usage
            .get("completion_tokens")
            .or_else(|| usage.get("output_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        out["usage"] = json!({
            "input_tokens": input,
            "output_tokens": output,
        });
    }

    Ok(out)
}

fn gemini_to_openai_response(
    body: &Value,
    requested_model: Option<&str>,
) -> Result<Value, ProxyError> {
    let obj = body.as_object().ok_or_else(|| {
        ProxyError::TranslationFailed("response body must be a JSON object".into())
    })?;

    let candidate = obj
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first());
    let text = extract_text_content(
        candidate
            .and_then(|c| c.get("content"))
            .and_then(|content| content.get("parts")),
    );
    let finish_reason = map_stop_reason_to_openai(
        candidate
            .and_then(|c| c.get("finishReason"))
            .and_then(Value::as_str),
    );

    let mut out = json!({
        "id": "chatcmpl_gemini_translated",
        "object": "chat.completion",
        "model": requested_model.unwrap_or("gemini"),
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": text,
            },
            "finish_reason": finish_reason,
        }],
    });

    if let Some(usage) = obj.get("usageMetadata").and_then(Value::as_object) {
        let input = usage
            .get("promptTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let output = usage
            .get("candidatesTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = usage
            .get("totalTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| input.saturating_add(output));
        out["usage"] = json!({
            "prompt_tokens": input,
            "completion_tokens": output,
            "total_tokens": total,
        });
    }

    Ok(out)
}

fn openai_to_gemini_response(body: &Value) -> Result<Value, ProxyError> {
    let obj = body.as_object().ok_or_else(|| {
        ProxyError::TranslationFailed("response body must be a JSON object".into())
    })?;

    let first_choice = obj
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first());
    let text = extract_text_content(
        first_choice
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content")),
    );
    let finish_reason = map_finish_reason_to_gemini(
        first_choice
            .and_then(|c| c.get("finish_reason"))
            .and_then(Value::as_str),
    );

    let mut out = json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{ "text": text }],
            },
            "finishReason": finish_reason,
            "index": 0,
        }],
    });

    if let Some(usage) = obj.get("usage").and_then(Value::as_object) {
        let input = usage
            .get("prompt_tokens")
            .or_else(|| usage.get("input_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let output = usage
            .get("completion_tokens")
            .or_else(|| usage.get("output_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = usage
            .get("total_tokens")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| input.saturating_add(output));
        out["usageMetadata"] = json!({
            "promptTokenCount": input,
            "candidatesTokenCount": output,
            "totalTokenCount": total,
        });
    }

    Ok(out)
}
