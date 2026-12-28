//! Provider-agnostic transcript normalisation across all gateway dialects.
//!
//! Converts raw request and response payloads (buffered JSON, SSE streams, voice audio/JSON, and
//! runner JSONL event streams) into a single unified [`NormalisedTranscript`] schema without ever
//! dropping user or assistant content.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::model::{
    NormalisedContentPart, NormalisedMessage, NormalisedOutput, NormalisedRole,
    NormalisedTranscript, NORMALISED_SCHEMA_VERSION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranscriptDialect {
    AnthropicMessages,
    OpenAiChat,
    OpenAiResponses,
    GeminiGenerateContent,
    VoiceSpeech,
    VoiceTranscription,
    VoiceDesign,
    VoiceRealtime,
    RunnerCli,
    Unknown,
}

impl TranscriptDialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AnthropicMessages => "anthropic_messages",
            Self::OpenAiChat => "openai_chat",
            Self::OpenAiResponses => "openai_responses",
            Self::GeminiGenerateContent => "gemini_generate_content",
            Self::VoiceSpeech => "voice_speech",
            Self::VoiceTranscription => "voice_transcription",
            Self::VoiceDesign => "voice_design",
            Self::VoiceRealtime => "voice_realtime",
            Self::RunnerCli => "runner_cli",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "anthropic_messages" => Self::AnthropicMessages,
            "openai_chat" => Self::OpenAiChat,
            "openai_responses" => Self::OpenAiResponses,
            "gemini_generate_content" => Self::GeminiGenerateContent,
            "voice_speech" => Self::VoiceSpeech,
            "voice_transcription" => Self::VoiceTranscription,
            "voice_design" => Self::VoiceDesign,
            "voice_realtime" => Self::VoiceRealtime,
            "runner_cli" => Self::RunnerCli,
            _ => Self::Unknown,
        }
    }
}

/// Output of normalising one gateway turn.
#[derive(Debug, Clone)]
pub struct NormaliseOutput {
    pub normalised: NormalisedTranscript,
    /// Canonical UTF-8 bytes of the system prompt (when present), stored in `transcript_payloads`
    /// for content-addressed grouping/dedup.
    pub system_prompt_bytes: Option<Vec<u8>>,
    /// Canonical JSON bytes of the tool definitions (when present), stored in `transcript_payloads`
    /// for content-addressed grouping/dedup.
    pub tools_bytes: Option<Vec<u8>>,
}

/// Normalises raw request and response bytes into a unified [`NormalisedTranscript`].
pub fn normalize_turn(
    dialect: TranscriptDialect,
    request_body: Option<&[u8]>,
    response_body: Option<&[u8]>,
    response_content_type: Option<&str>,
    streaming: bool,
) -> NormaliseOutput {
    let mut normalised = NormalisedTranscript {
        schema_version: NORMALISED_SCHEMA_VERSION,
        dialect: dialect.as_str().to_string(),
        ..NormalisedTranscript::default()
    };
    let mut system_prompt_bytes = None;
    let mut tools_bytes = None;

    match dialect {
        TranscriptDialect::AnthropicMessages => {
            if let Some(req) = request_body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
                extract_anthropic_request(
                    &req,
                    &mut normalised,
                    &mut system_prompt_bytes,
                    &mut tools_bytes,
                );
            }
            if let Some(resp) = response_body {
                if is_sse(response_content_type, resp) {
                    normalised.output = extract_anthropic_sse_response(resp);
                } else if let Ok(v) = serde_json::from_slice::<Value>(resp) {
                    normalised.output = extract_anthropic_json_response(&v);
                } else if streaming {
                    normalised.output = extract_anthropic_sse_response(resp);
                }
            }
        }
        TranscriptDialect::OpenAiChat => {
            if let Some(req) = request_body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
                extract_openai_chat_request(
                    &req,
                    &mut normalised,
                    &mut system_prompt_bytes,
                    &mut tools_bytes,
                );
            }
            if let Some(resp) = response_body {
                if is_sse(response_content_type, resp) {
                    normalised.output = extract_openai_chat_sse_response(resp);
                } else if let Ok(v) = serde_json::from_slice::<Value>(resp) {
                    normalised.output = extract_openai_chat_json_response(&v);
                } else if streaming {
                    normalised.output = extract_openai_chat_sse_response(resp);
                }
            }
        }
        TranscriptDialect::OpenAiResponses => {
            if let Some(req) = request_body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
                extract_openai_responses_request(
                    &req,
                    &mut normalised,
                    &mut system_prompt_bytes,
                    &mut tools_bytes,
                );
            }
            if let Some(resp) = response_body {
                if is_sse(response_content_type, resp) {
                    normalised.output = extract_openai_responses_sse_response(resp);
                } else if let Ok(v) = serde_json::from_slice::<Value>(resp) {
                    normalised.output = extract_openai_responses_json_response(&v);
                } else if streaming {
                    normalised.output = extract_openai_responses_sse_response(resp);
                }
            }
        }
        TranscriptDialect::GeminiGenerateContent => {
            if let Some(req) = request_body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
                extract_gemini_request(
                    &req,
                    &mut normalised,
                    &mut system_prompt_bytes,
                    &mut tools_bytes,
                );
            }
            if let Some(resp) = response_body {
                if is_sse(response_content_type, resp) {
                    normalised.output = extract_gemini_sse_response(resp);
                } else if let Ok(v) = serde_json::from_slice::<Value>(resp) {
                    if let Some(arr) = v.as_array() {
                        normalised.output = extract_gemini_json_stream_array(arr);
                    } else {
                        normalised.output = extract_gemini_json_response(&v);
                    }
                } else if streaming {
                    normalised.output = extract_gemini_sse_response(resp);
                }
            }
        }
        TranscriptDialect::VoiceSpeech => {
            extract_voice_speech(
                request_body,
                response_body,
                response_content_type,
                &mut normalised,
            );
        }
        TranscriptDialect::VoiceTranscription => {
            extract_voice_transcription(request_body, response_body, &mut normalised);
        }
        TranscriptDialect::VoiceDesign => {
            extract_voice_design(request_body, response_body, &mut normalised);
        }
        TranscriptDialect::VoiceRealtime => {
            extract_voice_realtime(request_body, response_body, &mut normalised);
        }
        TranscriptDialect::RunnerCli => {
            extract_runner_cli(request_body, response_body, &mut normalised);
        }
        TranscriptDialect::Unknown => {
            if let Some(req) = request_body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
                normalised
                    .metadata
                    .insert("raw_request_keys".into(), json!(object_keys(&req)));
            }
            if let Some(resp) = response_body.and_then(|b| serde_json::from_slice::<Value>(b).ok())
            {
                if let Some(err) = extract_error_message(&resp) {
                    normalised.output.error = Some(err);
                }
            }
        }
    }

    NormaliseOutput {
        normalised,
        system_prompt_bytes,
        tools_bytes,
    }
}

fn is_sse(content_type: Option<&str>, body: &[u8]) -> bool {
    if content_type
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false)
    {
        return true;
    }
    let trimmed = trim_leading_ascii_ws(body);
    trimmed.starts_with(b"data:") || trimmed.starts_with(b"event:")
}

fn trim_leading_ascii_ws(bytes: &[u8]) -> &[u8] {
    let idx = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    &bytes[idx..]
}

fn object_keys(v: &Value) -> Vec<String> {
    v.as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

fn extract_error_message(v: &Value) -> Option<String> {
    if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
        if let Some(msg) = err.get("message").and_then(Value::as_str) {
            return Some(msg.to_string());
        }
        if let Some(s) = err.as_str() {
            return Some(s.to_string());
        }
        return Some(err.to_string());
    }
    None
}

fn parse_sse_json_events(body: &[u8]) -> Vec<Value> {
    let text = String::from_utf8_lossy(body);
    let mut events = Vec::new();
    let mut data_buf = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            if !data_buf.is_empty() {
                let joined = data_buf.join("\n");
                data_buf.clear();
                let trimmed = joined.trim();
                if trimmed != "[DONE]" {
                    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                        events.push(val);
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_buf.push(rest.trim_start().to_string());
        }
    }
    if !data_buf.is_empty() {
        let joined = data_buf.join("\n");
        let trimmed = joined.trim();
        if trimmed != "[DONE]" {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                events.push(val);
            }
        }
    }
    events
}

// ------------------------------------------------------------------ Anthropic Messages

fn extract_anthropic_request(
    req: &Value,
    out: &mut NormalisedTranscript,
    sys_bytes: &mut Option<Vec<u8>>,
    tools_bytes: &mut Option<Vec<u8>>,
) {
    if let Some(sys) = req.get("system") {
        let text = match sys {
            Value::String(s) => s.clone(),
            Value::Array(items) => items
                .iter()
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n"),
            other => other.to_string(),
        };
        if !text.is_empty() {
            *sys_bytes = Some(text.as_bytes().to_vec());
            out.system_prompt = Some(text);
        }
    }
    if let Some(tools) = req.get("tools").and_then(Value::as_array) {
        if !tools.is_empty() {
            *tools_bytes = serde_json::to_vec(tools).ok();
            out.tool_names = tools
                .iter()
                .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_string))
                .collect();
        }
    }
    if let Some(msgs) = req.get("messages").and_then(Value::as_array) {
        for msg in msgs {
            let role = match msg.get("role").and_then(Value::as_str) {
                Some("assistant") => NormalisedRole::Assistant,
                Some("system") => NormalisedRole::System,
                _ => NormalisedRole::User,
            };
            let parts = parse_anthropic_content(msg.get("content"));
            out.messages.push(NormalisedMessage { role, parts });
        }
    }
    for key in ["max_tokens", "temperature", "top_p", "thinking"] {
        if let Some(v) = req.get(key) {
            out.metadata.insert(key.to_string(), v.clone());
        }
    }
}

fn parse_anthropic_content(content: Option<&Value>) -> Vec<NormalisedContentPart> {
    let Some(content) = content else {
        return Vec::new();
    };
    match content {
        Value::String(s) => vec![NormalisedContentPart::Text { text: s.clone() }],
        Value::Array(blocks) => blocks
            .iter()
            .map(|b| match b.get("type").and_then(Value::as_str) {
                Some("text") => NormalisedContentPart::Text {
                    text: b
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                },
                Some("thinking") => NormalisedContentPart::Thinking {
                    text: b
                        .get("thinking")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                },
                Some("tool_use") => NormalisedContentPart::ToolCall {
                    id: b.get("id").and_then(Value::as_str).map(str::to_string),
                    name: b
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    arguments: b.get("input").cloned().unwrap_or(Value::Null),
                },
                Some("tool_result") => NormalisedContentPart::ToolResult {
                    tool_call_id: b
                        .get("tool_use_id")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    name: None,
                    content: b.get("content").cloned().unwrap_or(Value::Null),
                    is_error: b.get("is_error").and_then(Value::as_bool).unwrap_or(false),
                },
                Some("image") => NormalisedContentPart::Image {
                    media_type: b
                        .pointer("/source/media_type")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    detail: None,
                    bytes: b
                        .pointer("/source/data")
                        .and_then(Value::as_str)
                        .map(|s| s.len() as u64),
                },
                Some(kind) => NormalisedContentPart::Other {
                    kind: kind.to_string(),
                    data: b.clone(),
                },
                None => NormalisedContentPart::Other {
                    kind: "unknown".to_string(),
                    data: b.clone(),
                },
            })
            .collect(),
        other => vec![NormalisedContentPart::Other {
            kind: "raw".to_string(),
            data: other.clone(),
        }],
    }
}

fn extract_anthropic_json_response(v: &Value) -> NormalisedOutput {
    if let Some(err) = extract_error_message(v) {
        return NormalisedOutput {
            parts: Vec::new(),
            finish_reason: Some("error".to_string()),
            error: Some(err),
        };
    }
    NormalisedOutput {
        parts: parse_anthropic_content(v.get("content")),
        finish_reason: v
            .get("stop_reason")
            .and_then(Value::as_str)
            .map(normalize_finish_reason),
        error: None,
    }
}

fn extract_anthropic_sse_response(body: &[u8]) -> NormalisedOutput {
    let events = parse_sse_json_events(body);
    let mut blocks: BTreeMap<usize, (String, Option<String>, Option<String>, String)> =
        BTreeMap::new();
    let mut finish_reason = None;
    let mut error = None;

    for ev in events {
        match ev.get("type").and_then(Value::as_str) {
            Some("content_block_start") => {
                let idx = ev.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                let cb = &ev["content_block"];
                let kind = cb
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("text")
                    .to_string();
                let id = cb.get("id").and_then(Value::as_str).map(str::to_string);
                let name = cb.get("name").and_then(Value::as_str).map(str::to_string);
                let initial = cb
                    .get("text")
                    .or_else(|| cb.get("thinking"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                blocks.insert(idx, (kind, id, name, initial));
            }
            Some("content_block_delta") => {
                let idx = ev.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                let delta = &ev["delta"];
                let entry = blocks
                    .entry(idx)
                    .or_insert_with(|| ("text".to_string(), None, None, String::new()));
                if let Some(t) = delta.get("text").and_then(Value::as_str) {
                    entry.3.push_str(t);
                } else if let Some(t) = delta.get("thinking").and_then(Value::as_str) {
                    entry.0 = "thinking".to_string();
                    entry.3.push_str(t);
                } else if let Some(j) = delta.get("partial_json").and_then(Value::as_str) {
                    entry.3.push_str(j);
                }
            }
            Some("message_delta") => {
                if let Some(sr) = ev.pointer("/delta/stop_reason").and_then(Value::as_str) {
                    finish_reason = Some(normalize_finish_reason(sr));
                }
            }
            Some("error") => {
                error = extract_error_message(&ev).or_else(|| Some(ev.to_string()));
            }
            _ => {}
        }
    }

    let parts = blocks
        .into_values()
        .map(|(kind, id, name, buf)| match kind.as_str() {
            "thinking" => NormalisedContentPart::Thinking { text: buf },
            "tool_use" => NormalisedContentPart::ToolCall {
                id,
                name: name.unwrap_or_default(),
                arguments: serde_json::from_str(&buf).unwrap_or(Value::String(buf)),
            },
            _ => NormalisedContentPart::Text { text: buf },
        })
        .collect();

    NormalisedOutput {
        parts,
        finish_reason,
        error,
    }
}

// ------------------------------------------------------------------ OpenAI Chat Completions

fn extract_openai_chat_request(
    req: &Value,
    out: &mut NormalisedTranscript,
    sys_bytes: &mut Option<Vec<u8>>,
    tools_bytes: &mut Option<Vec<u8>>,
) {
    if let Some(tools) = req.get("tools").and_then(Value::as_array) {
        if !tools.is_empty() {
            *tools_bytes = serde_json::to_vec(tools).ok();
            out.tool_names = tools
                .iter()
                .filter_map(|t| {
                    t.pointer("/function/name")
                        .or_else(|| t.get("name"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect();
        }
    }
    let mut system_chunks = Vec::new();
    if let Some(msgs) = req.get("messages").and_then(Value::as_array) {
        for msg in msgs {
            let role_str = msg.get("role").and_then(Value::as_str).unwrap_or("user");
            let role = match role_str {
                "system" => NormalisedRole::System,
                "developer" => NormalisedRole::Developer,
                "assistant" => NormalisedRole::Assistant,
                "tool" => NormalisedRole::Tool,
                _ => NormalisedRole::User,
            };
            let mut parts = parse_openai_content(msg.get("content"));
            if role == NormalisedRole::Tool {
                let tool_call_id = msg
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let name = msg.get("name").and_then(Value::as_str).map(str::to_string);
                parts = vec![NormalisedContentPart::ToolResult {
                    tool_call_id,
                    name,
                    content: msg.get("content").cloned().unwrap_or(Value::Null),
                    is_error: false,
                }];
            }
            if let Some(tool_calls) = msg.get("tool_calls").and_then(Value::as_array) {
                for tc in tool_calls {
                    let args_raw = tc
                        .pointer("/function/arguments")
                        .and_then(Value::as_str)
                        .unwrap_or("{}");
                    parts.push(NormalisedContentPart::ToolCall {
                        id: tc.get("id").and_then(Value::as_str).map(str::to_string),
                        name: tc
                            .pointer("/function/name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        arguments: serde_json::from_str(args_raw)
                            .unwrap_or_else(|_| Value::String(args_raw.to_string())),
                    });
                }
            }
            if matches!(role, NormalisedRole::System | NormalisedRole::Developer) {
                for p in &parts {
                    if let NormalisedContentPart::Text { text } = p {
                        if !text.is_empty() {
                            system_chunks.push(text.clone());
                        }
                    }
                }
            }
            out.messages.push(NormalisedMessage { role, parts });
        }
    }
    if !system_chunks.is_empty() {
        let joined = system_chunks.join("\n");
        *sys_bytes = Some(joined.as_bytes().to_vec());
        out.system_prompt = Some(joined);
    }
    for key in [
        "max_tokens",
        "max_completion_tokens",
        "temperature",
        "top_p",
        "reasoning_effort",
    ] {
        if let Some(v) = req.get(key) {
            out.metadata.insert(key.to_string(), v.clone());
        }
    }
}

fn parse_openai_content(content: Option<&Value>) -> Vec<NormalisedContentPart> {
    let Some(content) = content else {
        return Vec::new();
    };
    match content {
        Value::String(s) => vec![NormalisedContentPart::Text { text: s.clone() }],
        Value::Array(items) => items
            .iter()
            .map(|item| match item.get("type").and_then(Value::as_str) {
                Some("text" | "input_text" | "output_text") => NormalisedContentPart::Text {
                    text: item
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                },
                Some("image_url" | "input_image") => NormalisedContentPart::Image {
                    media_type: None,
                    detail: item
                        .pointer("/image_url/detail")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    bytes: item
                        .pointer("/image_url/url")
                        .and_then(Value::as_str)
                        .map(|s| s.len() as u64),
                },
                Some("input_audio") => NormalisedContentPart::Audio {
                    media_type: item
                        .pointer("/input_audio/format")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    transcript: None,
                    bytes: item
                        .pointer("/input_audio/data")
                        .and_then(Value::as_str)
                        .map(|s| s.len() as u64),
                    duration_ms: None,
                },
                Some(kind) => NormalisedContentPart::Other {
                    kind: kind.to_string(),
                    data: item.clone(),
                },
                None => NormalisedContentPart::Other {
                    kind: "unknown".to_string(),
                    data: item.clone(),
                },
            })
            .collect(),
        Value::Null => Vec::new(),
        other => vec![NormalisedContentPart::Other {
            kind: "raw".to_string(),
            data: other.clone(),
        }],
    }
}

fn extract_openai_chat_json_response(v: &Value) -> NormalisedOutput {
    if let Some(err) = extract_error_message(v) {
        return NormalisedOutput {
            parts: Vec::new(),
            finish_reason: Some("error".to_string()),
            error: Some(err),
        };
    }
    let mut parts = Vec::new();
    let mut finish_reason = None;
    if let Some(choice) = v
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        finish_reason = choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .map(normalize_finish_reason);
        if let Some(msg) = choice.get("message") {
            if let Some(r) = msg
                .get("reasoning_content")
                .or_else(|| msg.get("reasoning"))
                .and_then(Value::as_str)
            {
                if !r.is_empty() {
                    parts.push(NormalisedContentPart::Thinking {
                        text: r.to_string(),
                    });
                }
            }
            parts.extend(parse_openai_content(msg.get("content")));
            if let Some(tool_calls) = msg.get("tool_calls").and_then(Value::as_array) {
                for tc in tool_calls {
                    let args_raw = tc
                        .pointer("/function/arguments")
                        .and_then(Value::as_str)
                        .unwrap_or("{}");
                    parts.push(NormalisedContentPart::ToolCall {
                        id: tc.get("id").and_then(Value::as_str).map(str::to_string),
                        name: tc
                            .pointer("/function/name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        arguments: serde_json::from_str(args_raw)
                            .unwrap_or_else(|_| Value::String(args_raw.to_string())),
                    });
                }
            }
        }
    }
    NormalisedOutput {
        parts,
        finish_reason,
        error: None,
    }
}

fn extract_openai_chat_sse_response(body: &[u8]) -> NormalisedOutput {
    let events = parse_sse_json_events(body);
    let mut text = String::new();
    let mut thinking = String::new();
    let mut tool_calls: BTreeMap<usize, (Option<String>, String, String)> = BTreeMap::new();
    let mut finish_reason = None;
    let mut error = None;

    for ev in events {
        if let Some(err) = extract_error_message(&ev) {
            error = Some(err);
        }
        let Some(choice) = ev
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        else {
            continue;
        };
        if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
            finish_reason = Some(normalize_finish_reason(fr));
        }
        let delta = &choice["delta"];
        if let Some(t) = delta.get("content").and_then(Value::as_str) {
            text.push_str(t);
        }
        if let Some(r) = delta
            .get("reasoning_content")
            .or_else(|| delta.get("reasoning"))
            .and_then(Value::as_str)
        {
            thinking.push_str(r);
        }
        if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
            for tc in tcs {
                let idx = tc.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                let entry = tool_calls
                    .entry(idx)
                    .or_insert_with(|| (None, String::new(), String::new()));
                if let Some(id) = tc.get("id").and_then(Value::as_str) {
                    entry.0 = Some(id.to_string());
                }
                if let Some(name) = tc.pointer("/function/name").and_then(Value::as_str) {
                    entry.1.push_str(name);
                }
                if let Some(args) = tc.pointer("/function/arguments").and_then(Value::as_str) {
                    entry.2.push_str(args);
                }
            }
        }
    }

    let mut parts = Vec::new();
    if !thinking.is_empty() {
        parts.push(NormalisedContentPart::Thinking { text: thinking });
    }
    if !text.is_empty() {
        parts.push(NormalisedContentPart::Text { text });
    }
    for (id, name, args) in tool_calls.into_values() {
        parts.push(NormalisedContentPart::ToolCall {
            id,
            name,
            arguments: serde_json::from_str(&args).unwrap_or(Value::String(args)),
        });
    }
    NormalisedOutput {
        parts,
        finish_reason,
        error,
    }
}

// ------------------------------------------------------------------ OpenAI Responses API

fn extract_openai_responses_request(
    req: &Value,
    out: &mut NormalisedTranscript,
    sys_bytes: &mut Option<Vec<u8>>,
    tools_bytes: &mut Option<Vec<u8>>,
) {
    if let Some(instr) = req.get("instructions").and_then(Value::as_str) {
        if !instr.is_empty() {
            *sys_bytes = Some(instr.as_bytes().to_vec());
            out.system_prompt = Some(instr.to_string());
        }
    }
    if let Some(tools) = req.get("tools").and_then(Value::as_array) {
        if !tools.is_empty() {
            *tools_bytes = serde_json::to_vec(tools).ok();
            out.tool_names = tools
                .iter()
                .filter_map(|t| {
                    t.get("name")
                        .or_else(|| t.get("type"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect();
        }
    }
    match req.get("input") {
        Some(Value::String(s)) => out.messages.push(NormalisedMessage {
            role: NormalisedRole::User,
            parts: vec![NormalisedContentPart::Text { text: s.clone() }],
        }),
        Some(Value::Array(items)) => {
            for item in items {
                match item.get("type").and_then(Value::as_str) {
                    Some("function_call") => {
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        let id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        let arguments = item.get("arguments").cloned().unwrap_or(Value::Null);
                        out.messages.push(NormalisedMessage {
                            role: NormalisedRole::Assistant,
                            parts: vec![NormalisedContentPart::ToolCall {
                                id,
                                name,
                                arguments,
                            }],
                        });
                    }
                    Some("function_call_output") => {
                        let tool_call_id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        let content = item.get("output").cloned().unwrap_or(Value::Null);
                        out.messages.push(NormalisedMessage {
                            role: NormalisedRole::Tool,
                            parts: vec![NormalisedContentPart::ToolResult {
                                tool_call_id,
                                name: None,
                                content,
                                is_error: false,
                            }],
                        });
                    }
                    _ => {
                        let role = match item.get("role").and_then(Value::as_str) {
                            Some("system") => NormalisedRole::System,
                            Some("developer") => NormalisedRole::Developer,
                            Some("assistant") => NormalisedRole::Assistant,
                            Some("tool") => NormalisedRole::Tool,
                            _ => NormalisedRole::User,
                        };
                        let parts = parse_openai_content(item.get("content"));
                        if !parts.is_empty() {
                            out.messages.push(NormalisedMessage { role, parts });
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn extract_openai_responses_json_response(v: &Value) -> NormalisedOutput {
    if let Some(err) = extract_error_message(v) {
        return NormalisedOutput {
            parts: Vec::new(),
            finish_reason: Some("error".to_string()),
            error: Some(err),
        };
    }
    let mut parts = Vec::new();
    if let Some(output) = v.get("output").and_then(Value::as_array) {
        for item in output {
            match item.get("type").and_then(Value::as_str) {
                Some("message") => {
                    parts.extend(parse_openai_content(item.get("content")));
                }
                Some("function_call") => {
                    let args_raw = item
                        .get("arguments")
                        .and_then(Value::as_str)
                        .unwrap_or("{}");
                    parts.push(NormalisedContentPart::ToolCall {
                        id: item
                            .get("call_id")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        name: item
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        arguments: serde_json::from_str(args_raw)
                            .unwrap_or_else(|_| Value::String(args_raw.to_string())),
                    });
                }
                Some("reasoning") => {
                    if let Some(summary) = item.get("summary").and_then(Value::as_array) {
                        for s in summary {
                            if let Some(t) = s.get("text").and_then(Value::as_str) {
                                parts.push(NormalisedContentPart::Thinking {
                                    text: t.to_string(),
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    } else if let Some(text) = v.get("output_text").and_then(Value::as_str) {
        parts.push(NormalisedContentPart::Text {
            text: text.to_string(),
        });
    }
    let finish_reason = v
        .get("status")
        .and_then(Value::as_str)
        .map(normalize_finish_reason);
    NormalisedOutput {
        parts,
        finish_reason,
        error: None,
    }
}

fn extract_openai_responses_sse_response(body: &[u8]) -> NormalisedOutput {
    let events = parse_sse_json_events(body);
    let mut text = String::new();
    let mut finish_reason = None;
    let mut error = None;
    for ev in &events {
        match ev.get("type").and_then(Value::as_str) {
            Some("response.output_text.delta") => {
                if let Some(d) = ev.get("delta").and_then(Value::as_str) {
                    text.push_str(d);
                }
            }
            Some("response.completed") => {
                if let Some(resp) = ev.get("response") {
                    let parsed = extract_openai_responses_json_response(resp);
                    if !parsed.parts.is_empty() {
                        return parsed;
                    }
                    finish_reason = parsed.finish_reason;
                }
            }
            Some("error" | "response.failed") => {
                error = extract_error_message(ev);
            }
            _ => {}
        }
    }
    let mut parts = Vec::new();
    if !text.is_empty() {
        parts.push(NormalisedContentPart::Text { text });
    }
    NormalisedOutput {
        parts,
        finish_reason,
        error,
    }
}

// ------------------------------------------------------------------ Google Gemini

fn extract_gemini_request(
    req: &Value,
    out: &mut NormalisedTranscript,
    sys_bytes: &mut Option<Vec<u8>>,
    tools_bytes: &mut Option<Vec<u8>>,
) {
    if let Some(sys) = req
        .get("systemInstruction")
        .or_else(|| req.get("system_instruction"))
    {
        let text = gemini_parts_text(sys.get("parts"));
        if !text.is_empty() {
            *sys_bytes = Some(text.as_bytes().to_vec());
            out.system_prompt = Some(text);
        }
    }
    if let Some(tools) = req.get("tools").and_then(Value::as_array) {
        if !tools.is_empty() {
            *tools_bytes = serde_json::to_vec(tools).ok();
            for tool in tools {
                if let Some(decls) = tool
                    .get("functionDeclarations")
                    .or_else(|| tool.get("function_declarations"))
                    .and_then(Value::as_array)
                {
                    for d in decls {
                        if let Some(name) = d.get("name").and_then(Value::as_str) {
                            out.tool_names.push(name.to_string());
                        }
                    }
                }
            }
        }
    }
    if let Some(contents) = req.get("contents").and_then(Value::as_array) {
        for c in contents {
            let role = match c.get("role").and_then(Value::as_str) {
                Some("model") => NormalisedRole::Assistant,
                Some("system") => NormalisedRole::System,
                _ => NormalisedRole::User,
            };
            let parts = parse_gemini_parts(c.get("parts"));
            out.messages.push(NormalisedMessage { role, parts });
        }
    }
    if let Some(cfg) = req
        .get("generationConfig")
        .or_else(|| req.get("generation_config"))
    {
        out.metadata
            .insert("generation_config".to_string(), cfg.clone());
    }
}

fn gemini_parts_text(parts: Option<&Value>) -> String {
    parts
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

fn parse_gemini_parts(parts: Option<&Value>) -> Vec<NormalisedContentPart> {
    let Some(arr) = parts.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|p| {
            if let Some(t) = p.get("text").and_then(Value::as_str) {
                if p.get("thought").and_then(Value::as_bool).unwrap_or(false) {
                    NormalisedContentPart::Thinking {
                        text: t.to_string(),
                    }
                } else {
                    NormalisedContentPart::Text {
                        text: t.to_string(),
                    }
                }
            } else if let Some(fc) = p.get("functionCall").or_else(|| p.get("function_call")) {
                NormalisedContentPart::ToolCall {
                    id: fc.get("id").and_then(Value::as_str).map(str::to_string),
                    name: fc
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    arguments: fc.get("args").cloned().unwrap_or(Value::Null),
                }
            } else if let Some(fr) = p
                .get("functionResponse")
                .or_else(|| p.get("function_response"))
            {
                NormalisedContentPart::ToolResult {
                    tool_call_id: fr.get("id").and_then(Value::as_str).map(str::to_string),
                    name: fr.get("name").and_then(Value::as_str).map(str::to_string),
                    content: fr.get("response").cloned().unwrap_or(Value::Null),
                    is_error: false,
                }
            } else if let Some(inline) = p.get("inlineData").or_else(|| p.get("inline_data")) {
                let mime = inline
                    .get("mimeType")
                    .or_else(|| inline.get("mime_type"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let bytes = inline
                    .get("data")
                    .and_then(Value::as_str)
                    .map(|s| s.len() as u64);
                if mime.as_deref().is_some_and(|m| m.starts_with("audio/")) {
                    NormalisedContentPart::Audio {
                        media_type: mime,
                        transcript: None,
                        bytes,
                        duration_ms: None,
                    }
                } else {
                    NormalisedContentPart::Image {
                        media_type: mime,
                        detail: None,
                        bytes,
                    }
                }
            } else {
                NormalisedContentPart::Other {
                    kind: "gemini_part".to_string(),
                    data: p.clone(),
                }
            }
        })
        .collect()
}

fn extract_gemini_json_response(v: &Value) -> NormalisedOutput {
    if let Some(err) = extract_error_message(v) {
        return NormalisedOutput {
            parts: Vec::new(),
            finish_reason: Some("error".to_string()),
            error: Some(err),
        };
    }
    let Some(cand) = v
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    else {
        return NormalisedOutput::default();
    };
    let parts = parse_gemini_parts(cand.pointer("/content/parts"));
    let finish_reason = cand
        .get("finishReason")
        .and_then(Value::as_str)
        .map(normalize_finish_reason);
    NormalisedOutput {
        parts,
        finish_reason,
        error: None,
    }
}

fn extract_gemini_json_stream_array(events: &[Value]) -> NormalisedOutput {
    extract_gemini_events(events)
}

fn extract_gemini_sse_response(body: &[u8]) -> NormalisedOutput {
    let events = parse_sse_json_events(body);
    extract_gemini_events(&events)
}

fn extract_gemini_events(events: &[Value]) -> NormalisedOutput {
    let mut text = String::new();
    let mut thinking = String::new();
    let mut other_parts = Vec::new();
    let mut finish_reason = None;
    let mut error = None;

    for ev in events {
        if let Some(err) = extract_error_message(ev) {
            error = Some(err);
        }
        let parsed = extract_gemini_json_response(ev);
        if parsed.finish_reason.is_some() {
            finish_reason = parsed.finish_reason;
        }
        for part in parsed.parts {
            match part {
                NormalisedContentPart::Text { text: t } => text.push_str(&t),
                NormalisedContentPart::Thinking { text: t } => thinking.push_str(&t),
                other => other_parts.push(other),
            }
        }
    }
    let mut parts = Vec::new();
    if !thinking.is_empty() {
        parts.push(NormalisedContentPart::Thinking { text: thinking });
    }
    if !text.is_empty() {
        parts.push(NormalisedContentPart::Text { text });
    }
    parts.extend(other_parts);
    NormalisedOutput {
        parts,
        finish_reason,
        error,
    }
}

// ------------------------------------------------------------------ Voice & Runner

fn extract_voice_speech(
    request_body: Option<&[u8]>,
    response_body: Option<&[u8]>,
    response_content_type: Option<&str>,
    out: &mut NormalisedTranscript,
) {
    if let Some(req) = request_body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
        if let Some(input) = req.get("input").and_then(Value::as_str) {
            out.messages.push(NormalisedMessage {
                role: NormalisedRole::User,
                parts: vec![NormalisedContentPart::Text {
                    text: input.to_string(),
                }],
            });
        }
        for key in ["voice", "response_format", "speed", "instructions"] {
            if let Some(v) = req.get(key) {
                out.metadata.insert(key.to_string(), v.clone());
            }
        }
    }
    if let Some(resp) = response_body {
        out.output.parts.push(NormalisedContentPart::Audio {
            media_type: response_content_type.map(str::to_string),
            transcript: None,
            bytes: Some(resp.len() as u64),
            duration_ms: None,
        });
        out.output.finish_reason = Some("stop".to_string());
    }
}

fn extract_voice_transcription(
    request_body: Option<&[u8]>,
    response_body: Option<&[u8]>,
    out: &mut NormalisedTranscript,
) {
    if let Some(req) = request_body {
        out.messages.push(NormalisedMessage {
            role: NormalisedRole::User,
            parts: vec![NormalisedContentPart::Audio {
                media_type: None,
                transcript: None,
                bytes: Some(req.len() as u64),
                duration_ms: None,
            }],
        });
    }
    if let Some(resp) = response_body {
        if let Ok(v) = serde_json::from_slice::<Value>(resp) {
            let text = v
                .get("text")
                .or_else(|| v.pointer("/results/channels/0/alternatives/0/transcript"))
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(t) = text {
                out.output
                    .parts
                    .push(NormalisedContentPart::Text { text: t });
                out.output.finish_reason = Some("stop".to_string());
            } else if let Some(err) = extract_error_message(&v) {
                out.output.error = Some(err);
                out.output.finish_reason = Some("error".to_string());
            }
        } else {
            let text = String::from_utf8_lossy(resp).into_owned();
            if !text.is_empty() {
                out.output.parts.push(NormalisedContentPart::Text { text });
                out.output.finish_reason = Some("stop".to_string());
            }
        }
    }
}

fn extract_voice_design(
    request_body: Option<&[u8]>,
    response_body: Option<&[u8]>,
    out: &mut NormalisedTranscript,
) {
    if let Some(req) = request_body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
        let mut parts = Vec::new();
        if let Some(desc) = req.get("voice_description").and_then(Value::as_str) {
            parts.push(NormalisedContentPart::Text {
                text: desc.to_string(),
            });
        }
        if let Some(text) = req.get("text").and_then(Value::as_str) {
            out.metadata.insert("preview_text".into(), json!(text));
        }
        if !parts.is_empty() {
            out.messages.push(NormalisedMessage {
                role: NormalisedRole::User,
                parts,
            });
        }
    }
    if let Some(resp) = response_body {
        out.output.parts.push(NormalisedContentPart::Audio {
            media_type: Some("application/json".to_string()),
            transcript: None,
            bytes: Some(resp.len() as u64),
            duration_ms: None,
        });
        out.output.finish_reason = Some("stop".to_string());
    }
}

fn extract_voice_realtime(
    request_body: Option<&[u8]>,
    response_body: Option<&[u8]>,
    out: &mut NormalisedTranscript,
) {
    if let Some(req) = request_body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
        out.metadata.insert("session_request".into(), req);
    }
    if let Some(resp) = response_body {
        out.output.parts.push(NormalisedContentPart::Audio {
            media_type: Some("application/x-ndjson".to_string()),
            transcript: None,
            bytes: Some(resp.len() as u64),
            duration_ms: None,
        });
    }
}

fn extract_runner_cli(
    request_body: Option<&[u8]>,
    response_body: Option<&[u8]>,
    out: &mut NormalisedTranscript,
) {
    if let Some(req) = request_body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
        if let Some(prompt) = req.get("prompt").and_then(Value::as_str) {
            out.messages.push(NormalisedMessage {
                role: NormalisedRole::User,
                parts: vec![NormalisedContentPart::Text {
                    text: prompt.to_string(),
                }],
            });
        }
        if let Some(sys) = req.get("system_prompt").and_then(Value::as_str) {
            out.system_prompt = Some(sys.to_string());
        }
    }
    if let Some(resp) = response_body {
        let mut thinking = String::new();
        let mut text = String::new();
        let mut finish_reason = None;
        let mut error = None;
        for line in String::from_utf8_lossy(resp).lines() {
            let Ok(ev) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            match ev.get("type").and_then(Value::as_str) {
                Some("thinking_delta") => {
                    if let Some(d) = ev.get("delta").and_then(Value::as_str) {
                        thinking.push_str(d);
                    }
                }
                Some("text_delta") => {
                    if let Some(d) = ev.get("delta").and_then(Value::as_str) {
                        text.push_str(d);
                    }
                }
                Some("done") => {
                    finish_reason = ev
                        .get("finishReason")
                        .or_else(|| ev.get("finish_reason"))
                        .and_then(Value::as_str)
                        .map(normalize_finish_reason);
                }
                Some("error") => {
                    error = ev
                        .pointer("/error/message")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or_else(|| Some(ev.to_string()));
                }
                _ => {}
            }
        }
        if !thinking.is_empty() {
            out.output
                .parts
                .push(NormalisedContentPart::Thinking { text: thinking });
        }
        if !text.is_empty() {
            out.output.parts.push(NormalisedContentPart::Text { text });
        }
        out.output.finish_reason = finish_reason;
        out.output.error = error;
    }
}

fn normalize_finish_reason(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "end_turn" | "stop" | "completed" => "stop".to_string(),
        "max_tokens" | "length" => "length".to_string(),
        "tool_use" | "tool_calls" => "tool_use".to_string(),
        "content_filter" | "safety" | "recitation" => "content_filter".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_anthropic_sse_with_thinking_text_and_tool_call() {
        let req = br#"{"model":"claude-sonnet-4","system":"Be concise.","tools":[{"name":"search"}],"messages":[{"role":"user","content":"Find X"}]}"#;
        let sse = concat!(
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Let me check.\"}}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Found X!\"}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n"
        );
        let out = normalize_turn(
            TranscriptDialect::AnthropicMessages,
            Some(req),
            Some(sse.as_bytes()),
            Some("text/event-stream"),
            true,
        );
        assert_eq!(out.normalised.system_prompt.as_deref(), Some("Be concise."));
        assert_eq!(out.normalised.tool_names, vec!["search"]);
        assert_eq!(out.normalised.output.finish_reason.as_deref(), Some("stop"));
        assert_eq!(
            out.normalised.output.parts,
            vec![
                NormalisedContentPart::Thinking {
                    text: "Let me check.".to_string()
                },
                NormalisedContentPart::Text {
                    text: "Found X!".to_string()
                }
            ]
        );
    }

    #[test]
    fn normalises_openai_chat_and_gemini_to_same_schema() {
        let openai_req = br#"{"model":"gpt-4o","messages":[{"role":"system","content":"Sys"},{"role":"user","content":"Hi"}]}"#;
        let openai_resp = br#"{"choices":[{"message":{"role":"assistant","content":"Hello"},"finish_reason":"stop"}]}"#;
        let o = normalize_turn(
            TranscriptDialect::OpenAiChat,
            Some(openai_req),
            Some(openai_resp),
            Some("application/json"),
            false,
        );

        let gem_req = br#"{"systemInstruction":{"parts":[{"text":"Sys"}]},"contents":[{"role":"user","parts":[{"text":"Hi"}]}]}"#;
        let gem_resp =
            br#"{"candidates":[{"content":{"parts":[{"text":"Hello"}]},"finishReason":"STOP"}]}"#;
        let g = normalize_turn(
            TranscriptDialect::GeminiGenerateContent,
            Some(gem_req),
            Some(gem_resp),
            Some("application/json"),
            false,
        );

        assert_eq!(o.normalised.system_prompt, g.normalised.system_prompt);
        assert_eq!(o.normalised.output, g.normalised.output);
    }

    #[test]
    fn openai_responses_null_error_is_not_treated_as_failure() {
        let req = br#"{"model":"gpt-5.2","input":"hi"}"#;
        let resp = br#"{
            "id": "resp_123",
            "status": "completed",
            "error": null,
            "output": [
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "hello"}]
                }
            ]
        }"#;
        let out = normalize_turn(
            TranscriptDialect::OpenAiResponses,
            Some(req),
            Some(resp),
            Some("application/json"),
            false,
        );
        assert_eq!(out.normalised.output.error, None);
        assert_eq!(out.normalised.output.finish_reason.as_deref(), Some("stop"));
        assert_eq!(
            out.normalised.output.parts,
            vec![NormalisedContentPart::Text {
                text: "hello".to_string()
            }]
        );
    }
}
