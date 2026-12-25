//! Translation between the OpenAI Chat, Anthropic Messages and Gemini `generateContent` formats.
//!
//! Each format has a reader into a common form and a writer from it. A reader refuses messages, content
//! and tools that the common form cannot hold. A silent loss would change a request, or would make a
//! failure look like an answer. Only settings that tune an answer, such as `seed`, get lost.

use gateway_core::{
    assert_direct_http_allowed, CredentialKind, OAuthGuardInput, Track, UpstreamConfig,
};
use serde_json::{json, Map, Value};

use crate::error::ProxyError;
use crate::payload::is_error_payload;

const MAX_MESSAGES: usize = 2048;
const MAX_ERROR_MESSAGE_CHARS: usize = 2048;
const DEFAULT_ANTHROPIC_MAX_TOKENS: u64 = 1024;

/// Request fields that change the answer and that the common form does not have.
const UNSUPPORTED_REQUEST_FIELDS: &[&str] = &[
    "tools",
    "functions",
    "toolConfig",
    "tool_config",
    "mcp_servers",
    "modalities",
    "output_config",
    "output_format",
    "response_format",
    "web_search_options",
    "safetySettings",
    "safety_settings",
    "cachedContent",
    "cached_content",
];

/// The same for the generation config of Gemini.
const UNSUPPORTED_GEMINI_CONFIG: &[&str] = &[
    "responseJsonSchema",
    "response_json_schema",
    "responseMimeType",
    "response_mime_type",
    "responseModalities",
    "response_modalities",
    "responseSchema",
    "response_schema",
];

type Object = Map<String, Value>;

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

/// Translates a request body to another dialect.
pub fn translate_request(
    from: ApiDialect,
    to: ApiDialect,
    body: &Value,
    model: Option<&str>,
) -> Result<Value, ProxyError> {
    if from == to {
        return Ok(body.clone());
    }
    let body = body
        .as_object()
        .ok_or_else(|| unsupported("the request body must be a JSON object"))?;
    refuse_fields(body, UNSUPPORTED_REQUEST_FIELDS)?;
    if optional(body, "stream").is_some_and(|stream| stream != false) {
        return Err(unsupported("\"stream\" is not supported"));
    }
    let mut chat = match from {
        ApiDialect::OpenAiChat => read_openai_request(body)?,
        ApiDialect::AnthropicMessages => read_anthropic_request(body)?,
        ApiDialect::GeminiGenerateContent => read_gemini_request(body)?,
    };
    if let Some(model) = model {
        chat.model = Some(model.to_string());
    }
    Ok(match to {
        ApiDialect::OpenAiChat => write_openai_request(chat),
        ApiDialect::AnthropicMessages => write_anthropic_request(chat),
        ApiDialect::GeminiGenerateContent => write_gemini_request(chat),
    })
}

/// Translates a response body to another dialect. An error inside the body stays an error.
pub fn translate_response(
    from: ApiDialect,
    to: ApiDialect,
    body: &Value,
    requested_model: Option<&str>,
) -> Result<Value, ProxyError> {
    translate_response_with_redactor(from, to, body, requested_model, str::to_string)
}

/// Translates a response body, running `redact` on any embedded error message before truncation so
/// secrets straddling the truncation boundary cannot leak a partial prefix.
pub(crate) fn translate_response_with_redactor(
    from: ApiDialect,
    to: ApiDialect,
    body: &Value,
    requested_model: Option<&str>,
    redact: impl FnOnce(&str) -> String,
) -> Result<Value, ProxyError> {
    if from == to {
        return Ok(body.clone());
    }
    if is_error_payload(body) {
        return Err(reported_error(body, redact));
    }
    let body = body
        .as_object()
        .ok_or_else(|| unusable("the body is not a JSON object"))?;
    let mut reply = match from {
        ApiDialect::OpenAiChat => read_openai_reply(body)?,
        ApiDialect::AnthropicMessages => read_anthropic_reply(body)?,
        ApiDialect::GeminiGenerateContent => read_gemini_reply(body)?,
    };
    if reply.model.is_none() {
        reply.model = requested_model.map(str::to_string);
    }
    Ok(match to {
        ApiDialect::OpenAiChat => write_openai_reply(reply),
        ApiDialect::AnthropicMessages => write_anthropic_reply(reply),
        ApiDialect::GeminiGenerateContent => write_gemini_reply(reply),
    })
}

fn unsupported(reason: impl Into<String>) -> ProxyError {
    ProxyError::TranslationFailed(reason.into())
}

fn unusable(reason: impl Into<String>) -> ProxyError {
    ProxyError::UpstreamResponse(reason.into())
}

/// Returns a field that is present and not `null`.
fn optional<'a>(object: &'a Object, name: &str) -> Option<&'a Value> {
    object.get(name).filter(|value| !value.is_null())
}

fn text<'a>(object: &'a Object, name: &str) -> Option<&'a str> {
    object.get(name).and_then(Value::as_str)
}

fn refuse_fields(object: &Object, names: &[&str]) -> Result<(), ProxyError> {
    match names.iter().find(|name| optional(object, name).is_some()) {
        Some(name) => Err(unsupported(format!("\"{name}\" is not supported"))),
        None => Ok(()),
    }
}

// ---- Requests ----

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    User,
    Assistant,
}

struct Turn {
    role: Role,
    text: String,
}

/// A chat request with the parts that all dialects have.
#[derive(Default)]
struct ChatRequest {
    model: Option<String>,
    system: Vec<String>,
    turns: Vec<Turn>,
    max_tokens: Option<u64>,
    temperature: Option<Value>,
    top_p: Option<Value>,
    stop: Vec<Value>,
}

impl ChatRequest {
    fn add_system(&mut self, text: String) {
        if !text.is_empty() {
            self.system.push(text);
        }
    }

    fn add_turn(&mut self, role: Role, text: String) {
        self.turns.push(Turn { role, text });
    }

    fn system_text(&self) -> Option<String> {
        (!self.system.is_empty()).then(|| self.system.join("\n\n"))
    }
}

/// Reads the list of messages. The limit and the type check keep the output close to the input size.
fn read_messages<'a>(
    body: &'a Object,
    name: &str,
) -> Result<impl Iterator<Item = &'a Object>, ProxyError> {
    let messages = body
        .get(name)
        .and_then(Value::as_array)
        .ok_or_else(|| unsupported(format!("\"{name}\" must be an array")))?;
    if messages.len() > MAX_MESSAGES {
        return Err(unsupported(format!(
            "\"{name}\" has more than {MAX_MESSAGES} entries"
        )));
    }
    if !messages.iter().all(Value::is_object) {
        return Err(unsupported(format!("\"{name}\" must contain objects")));
    }
    Ok(messages.iter().filter_map(Value::as_object))
}

/// Reads a string, or a list of text blocks as OpenAI and Anthropic write them.
fn read_text_blocks(content: &Value) -> Result<String, ProxyError> {
    match content {
        Value::String(text) => Ok(text.clone()),
        Value::Array(blocks) => blocks
            .iter()
            .map(|block| {
                let block = block
                    .as_object()
                    .ok_or_else(|| unsupported("a content block must be an object"))?;
                match (text(block, "type"), text(block, "text")) {
                    (Some("text"), Some(text)) => Ok(text),
                    (kind, _) => Err(unsupported(format!(
                        "content blocks of type {kind:?} are not supported"
                    ))),
                }
            })
            .collect(),
        _ => Err(unsupported("\"content\" must be text or a list of blocks")),
    }
}

/// Reads the text parts of Gemini. Other parts have the data in a field of their own.
fn read_gemini_parts(content: &Object) -> Result<String, ProxyError> {
    let parts = content
        .get("parts")
        .and_then(Value::as_array)
        .ok_or_else(|| unsupported("\"parts\" must be an array"))?;
    parts
        .iter()
        .map(|part| {
            let part = part
                .as_object()
                .ok_or_else(|| unsupported("a part must be an object"))?;
            match (part.len(), text(part, "text")) {
                (1, Some(text)) => Ok(text),
                _ => {
                    let other = part.keys().find(|key| *key != "text");
                    Err(unsupported(format!(
                        "parts with {other:?} are not supported"
                    )))
                }
            }
        })
        .collect()
}

fn read_max_tokens(value: Option<&Value>) -> Result<Option<u64>, ProxyError> {
    match value {
        None => Ok(None),
        Some(value) => match value.as_u64() {
            Some(tokens) if tokens > 0 => Ok(Some(tokens)),
            _ => Err(unsupported(
                "the maximum number of tokens must be a positive integer",
            )),
        },
    }
}

fn read_stop(value: Option<&Value>) -> Result<Vec<Value>, ProxyError> {
    match value {
        None => Ok(Vec::new()),
        Some(text @ Value::String(_)) => Ok(vec![text.clone()]),
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => Ok(items.clone()),
        Some(_) => Err(unsupported("stop sequences must be text")),
    }
}

fn read_openai_request(body: &Object) -> Result<ChatRequest, ProxyError> {
    let mut chat = ChatRequest {
        model: text(body, "model").map(str::to_string),
        max_tokens: read_max_tokens(
            optional(body, "max_tokens").or_else(|| optional(body, "max_completion_tokens")),
        )?,
        temperature: optional(body, "temperature").cloned(),
        top_p: optional(body, "top_p").cloned(),
        stop: read_stop(optional(body, "stop"))?,
        ..ChatRequest::default()
    };
    for message in read_messages(body, "messages")? {
        refuse_fields(
            message,
            &[
                "tool_calls",
                "tool_call_id",
                "function_call",
                "audio",
                "name",
            ],
        )?;
        let role = text(message, "role");
        let content = match (optional(message, "content"), text(message, "refusal")) {
            (Some(content), None) => read_text_blocks(content)?,
            // The answer in an earlier turn was a refusal.
            (None, Some(refusal)) if role == Some("assistant") => refusal.to_string(),
            _ => return Err(unsupported("a message must have \"content\"")),
        };
        match role {
            Some("system" | "developer") => chat.add_system(content),
            Some("user") => chat.add_turn(Role::User, content),
            Some("assistant") => chat.add_turn(Role::Assistant, content),
            role => return Err(unsupported(format!("role {role:?} is not supported"))),
        }
    }
    Ok(chat)
}

fn read_anthropic_request(body: &Object) -> Result<ChatRequest, ProxyError> {
    let mut chat = ChatRequest {
        model: text(body, "model").map(str::to_string),
        max_tokens: read_max_tokens(optional(body, "max_tokens"))?,
        temperature: optional(body, "temperature").cloned(),
        top_p: optional(body, "top_p").cloned(),
        stop: read_stop(optional(body, "stop_sequences"))?,
        ..ChatRequest::default()
    };
    if let Some(system) = optional(body, "system") {
        chat.add_system(read_text_blocks(system)?);
    }
    for message in read_messages(body, "messages")? {
        let content = optional(message, "content")
            .ok_or_else(|| unsupported("a message must have \"content\""))?;
        let content = read_text_blocks(content)?;
        match text(message, "role") {
            Some("user") => chat.add_turn(Role::User, content),
            Some("assistant") => chat.add_turn(Role::Assistant, content),
            role => return Err(unsupported(format!("role {role:?} is not supported"))),
        }
    }
    Ok(chat)
}

fn read_gemini_request(body: &Object) -> Result<ChatRequest, ProxyError> {
    let mut chat = ChatRequest::default();
    if let Some(system) = either_case(body, "systemInstruction", "system_instruction")? {
        let system = system
            .as_object()
            .ok_or_else(|| unsupported("the system instruction must be an object"))?;
        chat.add_system(read_gemini_parts(system)?);
    }
    if let Some(config) = either_case(body, "generationConfig", "generation_config")? {
        let config = config
            .as_object()
            .ok_or_else(|| unsupported("the generation config must be an object"))?;
        refuse_fields(config, UNSUPPORTED_GEMINI_CONFIG)?;
        chat.max_tokens =
            read_max_tokens(either_case(config, "maxOutputTokens", "max_output_tokens")?)?;
        chat.temperature = optional(config, "temperature").cloned();
        chat.top_p = either_case(config, "topP", "top_p")?.cloned();
        chat.stop = read_stop(either_case(config, "stopSequences", "stop_sequences")?)?;
    }
    for content in read_messages(body, "contents")? {
        let role = match optional(content, "role").map(Value::as_str) {
            None | Some(Some("user")) => Role::User,
            Some(Some("model")) => Role::Assistant,
            Some(role) => return Err(unsupported(format!("role {role:?} is not supported"))),
        };
        chat.add_turn(role, read_gemini_parts(content)?);
    }
    Ok(chat)
}

/// Gemini accepts a field in camel case and in snake case.
fn either_case<'a>(
    object: &'a Object,
    camel: &str,
    snake: &str,
) -> Result<Option<&'a Value>, ProxyError> {
    match (optional(object, camel), optional(object, snake)) {
        (Some(_), Some(_)) => Err(unsupported(format!(
            "\"{camel}\" and \"{snake}\" are the same field"
        ))),
        (one, other) => Ok(one.or(other)),
    }
}

/// Builds an object without the fields that have no value.
fn object<const N: usize>(fields: [(&str, Option<Value>); N]) -> Value {
    fields
        .into_iter()
        .filter_map(|(name, value)| Some((name.to_string(), value?)))
        .collect::<Object>()
        .into()
}

fn non_empty(items: Vec<Value>) -> Option<Value> {
    (!items.is_empty()).then_some(Value::Array(items))
}

fn write_openai_request(chat: ChatRequest) -> Value {
    let system = chat.system_text();
    let system = system.map(|text| json!({ "role": "system", "content": text }));
    let turns = chat.turns.into_iter().map(|turn| {
        let role = match turn.role {
            Role::User => "user",
            Role::Assistant => "assistant",
        };
        json!({ "role": role, "content": turn.text })
    });
    object([
        ("model", chat.model.map(Value::from)),
        ("messages", Some(system.into_iter().chain(turns).collect())),
        ("max_tokens", chat.max_tokens.map(Value::from)),
        ("temperature", chat.temperature),
        ("top_p", chat.top_p),
        ("stop", non_empty(chat.stop)),
    ])
}

fn write_anthropic_request(chat: ChatRequest) -> Value {
    let system = chat.system_text().map(Value::from);
    let messages = chat.turns.into_iter().map(|turn| {
        let role = match turn.role {
            Role::User => "user",
            Role::Assistant => "assistant",
        };
        json!({ "role": role, "content": turn.text })
    });
    let max_tokens = chat.max_tokens.unwrap_or(DEFAULT_ANTHROPIC_MAX_TOKENS);
    object([
        ("model", chat.model.map(Value::from)),
        ("system", system),
        ("messages", Some(messages.collect())),
        ("max_tokens", Some(max_tokens.into())),
        ("temperature", chat.temperature),
        ("top_p", chat.top_p),
        ("stop_sequences", non_empty(chat.stop)),
    ])
}

fn write_gemini_request(chat: ChatRequest) -> Value {
    let system = chat.system_text();
    let contents = chat.turns.into_iter().map(|turn| {
        let role = match turn.role {
            Role::User => "user",
            Role::Assistant => "model",
        };
        json!({ "role": role, "parts": [{ "text": turn.text }] })
    });
    let config = object([
        ("maxOutputTokens", chat.max_tokens.map(Value::from)),
        ("temperature", chat.temperature),
        ("topP", chat.top_p),
        ("stopSequences", non_empty(chat.stop)),
    ]);
    object([
        (
            "systemInstruction",
            system.map(|text| json!({ "parts": [{ "text": text }] })),
        ),
        ("contents", Some(contents.collect())),
        ("generationConfig", Some(config).filter(|c| *c != json!({}))),
    ])
}

// ---- Responses ----

enum Part {
    Text(String),
    ToolCall {
        id: String,
        name: String,
        arguments: Object,
    },
}

enum Finish {
    Stop,
    Length,
    ToolCalls,
    /// The provider refused to answer, or its safety filter stopped the answer. Has the reason that the
    /// upstream gave.
    Blocked(String),
}

struct Usage {
    input: u64,
    output: u64,
    total: Option<u64>,
}

/// An answer with the parts that all dialects have.
struct Reply {
    id: Option<String>,
    model: Option<String>,
    parts: Vec<Part>,
    /// The words of the model or the provider that explain a refusal.
    refusal: Option<String>,
    finish: Finish,
    usage: Option<Usage>,
}

impl Reply {
    fn new(
        body: &Object,
        parts: Vec<Part>,
        refusal: Option<String>,
        finish: Option<Finish>,
        usage: Option<Usage>,
    ) -> Result<Self, ProxyError> {
        let has_calls = parts
            .iter()
            .any(|part| matches!(part, Part::ToolCall { .. }));
        let finish = match finish {
            Some(Finish::Stop) | None if refusal.is_some() => {
                Finish::Blocked("refusal".to_string())
            }
            // Gemini, and some OpenAI-compatible servers, have no own reason for tool calls.
            Some(Finish::Stop) | None if has_calls => Finish::ToolCalls,
            Some(Finish::ToolCalls) if !has_calls => {
                return Err(unusable("a tool call is announced but missing"))
            }
            Some(finish) => finish,
            None if parts.is_empty() => return Err(unusable("there is no answer")),
            None => Finish::Stop,
        };
        Ok(Self {
            id: text(body, "id").map(str::to_string),
            model: text(body, "model").map(str::to_string),
            parts,
            refusal,
            finish,
            usage,
        })
    }

    /// The text for a dialect that has no field for a refusal.
    fn parts_with_refusal(self) -> impl Iterator<Item = Part> {
        self.parts.into_iter().chain(self.refusal.map(Part::Text))
    }
}

/// Keeps text blocks that follow each other in one part.
fn add_text(parts: &mut Vec<Part>, more: &str) {
    match parts.last_mut() {
        _ if more.is_empty() => {}
        Some(Part::Text(text)) => text.push_str(more),
        _ => parts.push(Part::Text(more.to_string())),
    }
}

fn reported_error(body: &Value, redact: impl FnOnce(&str) -> String) -> ProxyError {
    let error = body.get("error").unwrap_or(body);
    let message = [error.get("message"), Some(error), error.get("type")]
        .into_iter()
        .flatten()
        .find_map(Value::as_str)
        .unwrap_or("no message");
    let redacted = redact(message);
    let message: String = redacted.chars().take(MAX_ERROR_MESSAGE_CHARS).collect();
    unusable(format!(
        "the upstream reported an error with status 200: {message}"
    ))
}

fn read_usage(usage: Option<&Value>, input: [&str; 2], output: [&str; 2]) -> Option<Usage> {
    let usage = usage?.as_object()?;
    let count = |names: [&str; 2]| {
        names
            .iter()
            .find_map(|name| usage.get(*name).and_then(Value::as_u64))
    };
    Some(Usage {
        input: count(input).unwrap_or(0),
        output: count(output).unwrap_or(0),
        total: count(["total_tokens", "totalTokenCount"]),
    })
}

fn read_openai_reply(body: &Object) -> Result<Reply, ProxyError> {
    let choices = body
        .get("choices")
        .and_then(Value::as_array)
        .ok_or_else(|| unusable("there are no choices"))?;
    if choices.len() > 1 {
        return Err(unusable(
            "responses with multiple choices cannot be translated without dropping content",
        ));
    }
    let choice = choices
        .first()
        .ok_or_else(|| unusable("there are no choices"))?;
    let message = choice
        .get("message")
        .and_then(Value::as_object)
        .ok_or_else(|| unusable("the choice has no message"))?;
    if optional(message, "audio").is_some() {
        return Err(unusable("audio in an answer cannot be translated"));
    }

    let mut parts = Vec::new();
    let mut refusal = text(message, "refusal").map(str::to_string);
    match optional(message, "content") {
        None => {}
        Some(Value::String(text)) => add_text(&mut parts, text),
        Some(Value::Array(blocks)) => {
            for block in blocks {
                match (block["type"].as_str(), &block["text"], &block["refusal"]) {
                    (Some("text"), Value::String(text), _) => add_text(&mut parts, text),
                    (Some("refusal"), _, Value::String(text)) => refusal = Some(text.clone()),
                    (kind, ..) => return Err(unknown_block(kind)),
                }
            }
        }
        Some(_) => return Err(unusable("the content is not text")),
    }
    if let Some(calls) = optional(message, "tool_calls") {
        let calls = calls
            .as_array()
            .ok_or_else(|| unusable("the tool calls are not a list"))?;
        for call in calls {
            parts.push(read_openai_call(
                call.get("function"),
                call.get("id"),
                parts.len(),
            )?);
        }
    }
    if let Some(call) = optional(message, "function_call") {
        parts.push(read_openai_call(Some(call), None, parts.len())?);
    }

    let finish = match choice.get("finish_reason").and_then(Value::as_str) {
        None => None,
        // The other names come from OpenAI-compatible servers.
        Some("stop" | "end_turn" | "stop_sequence" | "eos" | "eos_token") => Some(Finish::Stop),
        Some("length") => Some(Finish::Length),
        Some("tool_calls" | "function_call") => Some(Finish::ToolCalls),
        Some(reason @ "content_filter") => Some(Finish::Blocked(reason.to_string())),
        Some(reason) => return Err(failed_finish(reason)),
    };
    let usage = read_usage(
        body.get("usage"),
        ["prompt_tokens", "input_tokens"],
        ["completion_tokens", "output_tokens"],
    );
    Reply::new(body, parts, refusal, finish, usage)
}

fn read_openai_call(
    function: Option<&Value>,
    id: Option<&Value>,
    index: usize,
) -> Result<Part, ProxyError> {
    let name = function
        .and_then(|function| function.get("name"))
        .and_then(Value::as_str)
        .ok_or_else(|| unusable("a tool call is not a function call"))?;
    let arguments = match function.and_then(|function| function.get("arguments")) {
        None | Some(Value::Null) => Object::new(),
        Some(Value::Object(arguments)) => arguments.clone(),
        Some(Value::String(text)) if text.trim().is_empty() => Object::new(),
        Some(Value::String(text)) => serde_json::from_str(text)
            .map_err(|_| unusable("the arguments of a tool call are not a JSON object"))?,
        Some(_) => return Err(unusable("the arguments of a tool call are not an object")),
    };
    Ok(Part::ToolCall {
        id: call_id(id, index),
        name: name.to_string(),
        arguments,
    })
}

fn read_anthropic_reply(body: &Object) -> Result<Reply, ProxyError> {
    let blocks = body
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| unusable("there is no content"))?;
    let mut parts = Vec::new();
    for block in blocks {
        match (block["type"].as_str(), &block["text"]) {
            (Some("text"), Value::String(text)) => add_text(&mut parts, text),
            (Some("tool_use"), _) => {
                parts.push(read_call(block, &block["input"], parts.len())?);
            }
            // The thoughts of the model are not a part of the answer.
            (Some("thinking" | "redacted_thinking"), _) => {}
            (kind, _) => return Err(unknown_block(kind)),
        }
    }
    let finish = match text(body, "stop_reason") {
        None => None,
        Some("end_turn" | "stop_sequence") => Some(Finish::Stop),
        Some("max_tokens" | "model_context_window_exceeded") => Some(Finish::Length),
        Some("tool_use") => Some(Finish::ToolCalls),
        Some(reason @ "refusal") => Some(Finish::Blocked(reason.to_string())),
        Some(reason) => return Err(failed_finish(reason)),
    };
    let usage = read_usage(
        body.get("usage"),
        ["input_tokens", "prompt_tokens"],
        ["output_tokens", "completion_tokens"],
    );
    Reply::new(body, parts, None, finish, usage)
}

fn read_gemini_reply(body: &Object) -> Result<Reply, ProxyError> {
    let usage = read_usage(
        body.get("usageMetadata"),
        ["promptTokenCount", "prompt_tokens"],
        ["candidatesTokenCount", "completion_tokens"],
    );
    let candidates = body.get("candidates").and_then(Value::as_array);
    if candidates.is_some_and(|list| list.len() > 1) {
        return Err(unusable(
            "responses with multiple candidates cannot be translated without dropping content",
        ));
    }
    let candidate = candidates
        .and_then(|list| list.first())
        .and_then(Value::as_object);
    let Some(candidate) = candidate else {
        // Gemini gives no candidate when it blocks the prompt.
        let reason = body
            .get("promptFeedback")
            .and_then(|feedback| feedback.get("blockReason"))
            .and_then(Value::as_str)
            .ok_or_else(|| unusable("there are no candidates"))?;
        let finish = Finish::Blocked(reason.to_string());
        return Reply::new(body, Vec::new(), None, Some(finish), usage);
    };

    let mut parts = Vec::new();
    let found = candidate
        .get("content")
        .and_then(|content| content.get("parts"))
        .and_then(Value::as_array);
    for part in found.into_iter().flatten() {
        if part["thought"] == true {
            continue;
        }
        match (&part["text"], &part["functionCall"]) {
            (Value::String(text), _) => add_text(&mut parts, text),
            (_, call @ Value::Object(_)) => {
                parts.push(read_call(call, &call["args"], parts.len())?);
            }
            _ => {
                let kind = part.as_object().and_then(|part| part.keys().next());
                return Err(unknown_block(kind.map(String::as_str)));
            }
        }
    }
    let finish = match text(candidate, "finishReason") {
        None | Some("FINISH_REASON_UNSPECIFIED") => None,
        Some("STOP") => Some(Finish::Stop),
        Some("MAX_TOKENS") => Some(Finish::Length),
        Some(
            reason @ ("SAFETY"
            | "RECITATION"
            | "PROHIBITED_CONTENT"
            | "BLOCKLIST"
            | "SPII"
            | "LANGUAGE"
            | "IMAGE_SAFETY"
            | "IMAGE_RECITATION"
            | "IMAGE_PROHIBITED_CONTENT"),
        ) => Some(Finish::Blocked(reason.to_string())),
        Some(reason) => return Err(failed_finish(reason)),
    };
    Reply::new(body, parts, None, finish, usage)
}

/// Reads a tool call of Anthropic or Gemini.
fn read_call(call: &Value, arguments: &Value, index: usize) -> Result<Part, ProxyError> {
    let name = call["name"]
        .as_str()
        .ok_or_else(|| unusable("a tool call has no name"))?;
    let arguments = match arguments {
        Value::Null => Object::new(),
        Value::Object(arguments) => arguments.clone(),
        _ => return Err(unusable("the arguments of a tool call are not an object")),
    };
    Ok(Part::ToolCall {
        id: call_id(call.get("id"), index),
        name: name.to_string(),
        arguments,
    })
}

/// Gemini often gives no ID for a call, but the other dialects need one.
fn call_id(id: Option<&Value>, index: usize) -> String {
    match id.and_then(Value::as_str) {
        Some(id) if !id.is_empty() => id.to_string(),
        _ => format!("call_{index}"),
    }
}

fn unknown_block(kind: Option<&str>) -> ProxyError {
    unusable(format!("content of type {kind:?} cannot be translated"))
}

fn failed_finish(reason: &str) -> ProxyError {
    unusable(format!("the model stopped with reason {reason:?}"))
}

fn write_openai_reply(reply: Reply) -> Value {
    let mut content = String::new();
    let mut calls = Vec::new();
    for part in reply.parts {
        match part {
            Part::Text(text) => content.push_str(&text),
            Part::ToolCall {
                id,
                name,
                arguments,
            } => calls.push(json!({
                "id": id,
                "type": "function",
                "function": { "name": name, "arguments": Value::Object(arguments).to_string() },
            })),
        }
    }
    let (finish_reason, refusal) = match reply.finish {
        Finish::Stop => ("stop", None),
        Finish::Length => ("length", None),
        Finish::ToolCalls => ("tool_calls", None),
        Finish::Blocked(reason) => (
            "content_filter",
            // An empty answer must show why it is empty.
            reply.refusal.or_else(|| {
                content
                    .is_empty()
                    .then(|| format!("The provider blocked the answer: {reason}"))
            }),
        ),
    };
    let has_text = !content.is_empty() || (calls.is_empty() && refusal.is_none());
    let message = object([
        ("role", Some("assistant".into())),
        ("content", Some(has_text.then_some(content).into())),
        ("refusal", refusal.map(Value::from)),
        ("tool_calls", non_empty(calls)),
    ]);
    object([
        (
            "id",
            Some(reply.id.unwrap_or("chatcmpl_translated".into()).into()),
        ),
        ("object", Some("chat.completion".into())),
        (
            "model",
            Some(reply.model.unwrap_or("unknown".into()).into()),
        ),
        (
            "choices",
            Some(json!([{ "index": 0, "message": message, "finish_reason": finish_reason }])),
        ),
        (
            "usage",
            reply.usage.map(|usage| {
                json!({
                    "prompt_tokens": usage.input,
                    "completion_tokens": usage.output,
                    "total_tokens": usage.total(),
                })
            }),
        ),
    ])
}

fn write_anthropic_reply(mut reply: Reply) -> Value {
    let id = reply.id.take().unwrap_or("msg_translated".into());
    let model = reply.model.take().unwrap_or("unknown".into());
    let usage = reply.usage.take();
    let stop_reason = match &reply.finish {
        Finish::Stop => "end_turn",
        Finish::Length => "max_tokens",
        Finish::ToolCalls => "tool_use",
        Finish::Blocked(_) => "refusal",
    };
    let content = reply.parts_with_refusal().map(|part| match part {
        Part::Text(text) => json!({ "type": "text", "text": text }),
        Part::ToolCall {
            id,
            name,
            arguments,
        } => json!({ "type": "tool_use", "id": id, "name": name, "input": arguments }),
    });
    object([
        ("id", Some(id.into())),
        ("type", Some("message".into())),
        ("role", Some("assistant".into())),
        ("model", Some(model.into())),
        ("content", Some(content.collect())),
        ("stop_reason", Some(stop_reason.into())),
        (
            "usage",
            usage
                .map(|usage| json!({ "input_tokens": usage.input, "output_tokens": usage.output })),
        ),
    ])
}

fn write_gemini_reply(mut reply: Reply) -> Value {
    let usage = reply.usage.take();
    let finish_reason = match &reply.finish {
        Finish::Stop | Finish::ToolCalls => "STOP",
        Finish::Length => "MAX_TOKENS",
        Finish::Blocked(_) => "SAFETY",
    };
    let parts = reply.parts_with_refusal().map(|part| match part {
        Part::Text(text) => json!({ "text": text }),
        Part::ToolCall {
            id,
            name,
            arguments,
        } => json!({ "functionCall": { "id": id, "name": name, "args": arguments } }),
    });
    object([
        (
            "candidates",
            Some(json!([{
                "content": { "role": "model", "parts": parts.collect::<Value>() },
                "finishReason": finish_reason,
                "index": 0,
            }])),
        ),
        (
            "usageMetadata",
            usage.map(|usage| {
                json!({
                    "promptTokenCount": usage.input,
                    "candidatesTokenCount": usage.output,
                    "totalTokenCount": usage.total(),
                })
            }),
        ),
    ])
}

impl Usage {
    fn total(&self) -> u64 {
        self.total
            .unwrap_or_else(|| self.input.saturating_add(self.output))
    }
}

#[cfg(test)]
mod tests {
    use super::ApiDialect::{AnthropicMessages, GeminiGenerateContent, OpenAiChat};
    use super::*;

    const DIALECTS: [ApiDialect; 3] = [OpenAiChat, AnthropicMessages, GeminiGenerateContent];

    fn other(dialect: ApiDialect) -> ApiDialect {
        if dialect == OpenAiChat {
            AnthropicMessages
        } else {
            OpenAiChat
        }
    }

    fn refused(from: ApiDialect, body: Value) -> String {
        match translate_request(from, other(from), &body, None) {
            Err(ProxyError::TranslationFailed(reason)) => reason,
            result => panic!("{body} gave {result:?}"),
        }
    }

    fn reply(from: ApiDialect, to: ApiDialect, body: Value) -> Result<Value, ProxyError> {
        translate_response(from, to, &body, Some("requested-model"))
    }

    #[test]
    fn a_request_keeps_its_meaning_in_each_direction() {
        let openai = json!({
            "model": "m",
            "messages": [
                { "role": "system", "content": "Be brief." },
                { "role": "user", "content": "Hi" },
                { "role": "assistant", "content": "Hello" },
                { "role": "user", "content": "Bye" },
            ],
            "max_tokens": 5,
            "temperature": 0.5,
            "top_p": 0.9,
            "stop": ["END"],
        });
        let anthropic = json!({
            "model": "m",
            "system": "Be brief.",
            "messages": [
                { "role": "user", "content": "Hi" },
                { "role": "assistant", "content": "Hello" },
                { "role": "user", "content": "Bye" },
            ],
            "max_tokens": 5,
            "temperature": 0.5,
            "top_p": 0.9,
            "stop_sequences": ["END"],
        });
        let gemini = json!({
            "systemInstruction": { "parts": [{ "text": "Be brief." }] },
            "contents": [
                { "role": "user", "parts": [{ "text": "Hi" }] },
                { "role": "model", "parts": [{ "text": "Hello" }] },
                { "role": "user", "parts": [{ "text": "Bye" }] },
            ],
            "generationConfig": {
                "maxOutputTokens": 5,
                "temperature": 0.5,
                "topP": 0.9,
                "stopSequences": ["END"],
            },
        });
        let forms = [openai, anthropic, gemini];
        for (from, source) in DIALECTS.into_iter().zip(&forms) {
            for (to, target) in DIALECTS.into_iter().zip(&forms) {
                let model = (from == GeminiGenerateContent && to != from).then_some("m");
                let result = translate_request(from, to, source, model).unwrap();
                assert_eq!(result, *target, "{from:?} to {to:?}");
            }
        }
    }

    #[test]
    fn gemini_fields_work_in_snake_case_but_not_twice() {
        let system = json!({ "parts": [{ "text": "Be brief." }] });
        let result = translate_request(
            GeminiGenerateContent,
            OpenAiChat,
            &json!({
                "system_instruction": system,
                "contents": [{ "parts": [{ "text": "Hi" }] }],
                "generation_config": { "max_output_tokens": 5, "stop_sequences": ["END"] },
            }),
            Some("m"),
        )
        .unwrap();
        assert_eq!(result["messages"][0]["content"], "Be brief.");
        assert_eq!(result["messages"][1]["role"], "user");
        assert_eq!(result["max_tokens"], 5);
        assert_eq!(result["stop"], json!(["END"]));

        let twice = json!({
            "system_instruction": system,
            "systemInstruction": system,
            "contents": [],
        });
        assert!(refused(GeminiGenerateContent, twice).contains("same field"));
    }

    #[test]
    fn a_message_list_is_limited_and_has_only_objects() {
        for (dialect, field) in DIALECTS
            .into_iter()
            .zip(["messages", "messages", "contents"])
        {
            let message = match dialect {
                GeminiGenerateContent => json!({ "parts": [{ "text": "a" }] }),
                _ => json!({ "role": "user", "content": "a" }),
            };
            for entry in [json!(0), json!(null), json!("a"), json!([])] {
                refused(dialect, json!({ field: [message, entry] }));
            }
            refused(dialect, json!({ field: "a" }));
            refused(dialect, json!({}));
            refused(dialect, json!([]));

            let list = |count: usize| json!({ field: vec![message.clone(); count] });
            assert!(translate_request(dialect, other(dialect), &list(2048), None).is_ok());
            assert!(refused(dialect, list(2049)).contains("2048"));
        }
    }

    #[test]
    fn content_that_would_get_lost_is_refused() {
        for block in [
            json!({ "type": "document", "source": {} }),
            json!({ "type": "tool_result", "tool_use_id": "t", "content": "x" }),
            json!({ "type": "tool_use", "id": "t", "name": "f", "input": {} }),
            json!({ "type": "image", "source": {} }),
            json!({ "type": "image_url", "image_url": {} }),
            json!({ "type": "text" }),
            json!({ "text": "no type" }),
            json!("text"),
        ] {
            let content = json!([{ "type": "text", "text": "a" }, block]);
            for dialect in [OpenAiChat, AnthropicMessages] {
                let messages = json!([{ "role": "user", "content": content }]);
                refused(dialect, json!({ "messages": messages }));
            }
            refused(
                AnthropicMessages,
                json!({ "system": content, "messages": [] }),
            );
        }
        for part in [
            json!({ "inlineData": { "data": "x" } }),
            json!({ "inline_data": { "data": "x" } }),
            json!({ "fileData": { "fileUri": "x" } }),
            json!({ "functionCall": { "name": "f" } }),
            json!({ "functionResponse": { "name": "f" } }),
            json!({ "text": "a", "thoughtSignature": "x" }),
            json!({}),
            json!("text"),
        ] {
            let parts = json!([{ "text": "a" }, part]);
            refused(
                GeminiGenerateContent,
                json!({ "contents": [{ "parts": parts }] }),
            );
            refused(
                GeminiGenerateContent,
                json!({ "systemInstruction": { "parts": parts }, "contents": [] }),
            );
        }
        for message in [
            json!({ "role": "tool", "tool_call_id": "t", "content": "x" }),
            json!({ "role": "assistant", "content": null, "tool_calls": [] }),
            json!({ "role": "user", "name": "alice", "content": "x" }),
            json!({ "role": "owner", "content": "x" }),
            json!({ "content": "x" }),
            json!({ "role": "user" }),
        ] {
            refused(OpenAiChat, json!({ "messages": [message] }));
        }
    }

    #[test]
    fn settings_that_change_the_kind_of_answer_are_refused() {
        for (name, value) in [
            ("stream", json!(true)),
            ("tools", json!([])),
            ("mcp_servers", json!([])),
            ("response_format", json!({ "type": "json_object" })),
            ("max_tokens", json!(-1)),
            ("stop", json!([1])),
        ] {
            let mut body = json!({ "messages": [] });
            body[name] = value;
            refused(OpenAiChat, body);
        }
        for (name, value) in [
            ("cachedContent", json!("x")),
            ("safety_settings", json!([])),
            ("generationConfig", json!({ "responseSchema": {} })),
            (
                "generation_config",
                json!({ "response_mime_type": "application/json" }),
            ),
        ] {
            let mut body = json!({ "contents": [] });
            body[name] = value;
            refused(GeminiGenerateContent, body);
        }
        let body = json!({ "messages": [], "stream": false, "tools": null, "seed": 1 });
        assert!(translate_request(OpenAiChat, AnthropicMessages, &body, None).is_ok());
    }

    /// The same answer with text and a tool call, in each dialect.
    fn tool_replies() -> [Value; 3] {
        [
            json!({
                "id": "r1",
                "object": "chat.completion",
                "model": "m",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "Let me look.",
                        "tool_calls": [{
                            "id": "t1",
                            "type": "function",
                            "function": { "name": "weather", "arguments": "{\"city\":\"Hanoi\"}" },
                        }],
                    },
                    "finish_reason": "tool_calls",
                }],
                "usage": { "prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7 },
            }),
            json!({
                "id": "r1",
                "type": "message",
                "role": "assistant",
                "model": "m",
                "content": [
                    { "type": "text", "text": "Let me look." },
                    { "type": "tool_use", "id": "t1", "name": "weather", "input": { "city": "Hanoi" } },
                ],
                "stop_reason": "tool_use",
                "usage": { "input_tokens": 3, "output_tokens": 4 },
            }),
            json!({
                "candidates": [{
                    "content": { "role": "model", "parts": [
                        { "text": "Let me look." },
                        { "functionCall": { "id": "t1", "name": "weather", "args": { "city": "Hanoi" } } },
                    ] },
                    "finishReason": "STOP",
                    "index": 0,
                }],
                "usageMetadata": {
                    "promptTokenCount": 3,
                    "candidatesTokenCount": 4,
                    "totalTokenCount": 7,
                },
            }),
        ]
    }

    #[test]
    fn a_tool_call_survives_in_each_direction() {
        let mut replies = tool_replies();
        for (from, source) in DIALECTS.into_iter().zip(tool_replies()) {
            // Gemini has no place for the ID and the model in this form.
            if from == GeminiGenerateContent {
                replies[0]["id"] = json!("chatcmpl_translated");
                replies[1]["id"] = json!("msg_translated");
                replies[0]["model"] = json!("requested-model");
                replies[1]["model"] = json!("requested-model");
            }
            for (to, target) in DIALECTS.into_iter().zip(&replies) {
                if from != to {
                    let result = reply(from, to, source.clone()).unwrap();
                    assert_eq!(result, *target, "{from:?} to {to:?}");
                }
            }
        }
    }

    #[test]
    fn a_tool_call_that_cannot_be_read_is_an_error() {
        let openai = |call: Value| {
            json!({ "choices": [{
                "message": { "content": null, "tool_calls": [call] },
                "finish_reason": "tool_calls",
            }] })
        };
        for call in [
            json!({ "id": "t", "function": { "name": "f", "arguments": "{\"a\":" } }),
            json!({ "id": "t", "function": { "name": "f", "arguments": "[1]" } }),
            json!({ "id": "t", "function": { "arguments": "{}" } }),
            json!({ "id": "t", "type": "custom", "custom": { "name": "f", "input": "x" } }),
        ] {
            let result = reply(OpenAiChat, AnthropicMessages, openai(call.clone()));
            assert!(
                matches!(result, Err(ProxyError::UpstreamResponse(_))),
                "{call}"
            );
        }
        let missing = json!({ "content": [], "stop_reason": "tool_use" });
        assert!(reply(AnthropicMessages, OpenAiChat, missing).is_err());

        // Two calls without an ID get different ones.
        let calls = json!({ "candidates": [{ "content": { "parts": [
            { "functionCall": { "name": "f" } },
            { "functionCall": { "name": "f", "args": {} } },
        ] } }] });
        let result = reply(GeminiGenerateContent, AnthropicMessages, calls).unwrap();
        assert_ne!(result["content"][0]["id"], result["content"][1]["id"]);
        assert_eq!(result["stop_reason"], "tool_use");
    }

    #[test]
    fn a_refusal_stays_a_refusal() {
        let refusal = json!({ "id": "r", "model": "m", "choices": [{
            "message": { "content": null, "refusal": "I cannot help." },
            "finish_reason": "stop",
        }] });
        let result = reply(OpenAiChat, AnthropicMessages, refusal.clone()).unwrap();
        assert_eq!(result["stop_reason"], "refusal");
        assert_eq!(result["content"][0]["text"], "I cannot help.");
        let result = reply(OpenAiChat, GeminiGenerateContent, refusal).unwrap();
        assert_eq!(result["candidates"][0]["finishReason"], "SAFETY");

        let filtered = json!({ "choices": [{
            "message": { "content": "" }, "finish_reason": "content_filter",
        }] });
        let result = reply(OpenAiChat, AnthropicMessages, filtered).unwrap();
        assert_eq!(result["stop_reason"], "refusal");

        let anthropic = json!({ "content": [], "stop_reason": "refusal" });
        let result = reply(AnthropicMessages, OpenAiChat, anthropic).unwrap();
        assert_eq!(result["choices"][0]["finish_reason"], "content_filter");
        assert!(result["choices"][0]["message"]["refusal"].is_string());

        for reason in [
            "SAFETY",
            "RECITATION",
            "PROHIBITED_CONTENT",
            "BLOCKLIST",
            "SPII",
        ] {
            for body in [
                json!({ "candidates": [{ "finishReason": reason }] }),
                json!({ "promptFeedback": { "blockReason": reason } }),
            ] {
                let result = reply(GeminiGenerateContent, OpenAiChat, body.clone()).unwrap();
                let choice = &result["choices"][0];
                assert_eq!(choice["finish_reason"], "content_filter", "{body}");
                assert!(choice["message"]["content"].is_null(), "{body}");
                let refusal = choice["message"]["refusal"].as_str().unwrap();
                assert!(refusal.contains(reason), "{body}");
                let result = reply(GeminiGenerateContent, AnthropicMessages, body).unwrap();
                assert_eq!(result["stop_reason"], "refusal");
            }
        }
    }

    #[test]
    fn a_failure_with_status_200_is_an_error() {
        for (from, body) in [
            (
                OpenAiChat,
                json!({ "error": { "message": "quota", "code": 429 } }),
            ),
            (OpenAiChat, json!({ "error": "quota", "choices": [] })),
            (OpenAiChat, json!({ "choices": [] })),
            (
                OpenAiChat,
                json!({ "choices": [{ "finish_reason": "stop" }] }),
            ),
            (
                OpenAiChat,
                json!({ "choices": [{ "message": { "content": 7 } }] }),
            ),
            (
                OpenAiChat,
                json!({ "choices": [{ "message": { "content": "a" }, "finish_reason": "error" }] }),
            ),
            (
                AnthropicMessages,
                json!({ "type": "error", "error": { "message": "quota" } }),
            ),
            (AnthropicMessages, json!({ "id": "m" })),
            (
                AnthropicMessages,
                json!({ "content": [{ "type": "server_tool_use" }], "stop_reason": "end_turn" }),
            ),
            (
                GeminiGenerateContent,
                json!({ "error": { "status": "UNAVAILABLE" } }),
            ),
            (GeminiGenerateContent, json!({})),
            (
                GeminiGenerateContent,
                json!({ "candidates": [{ "finishReason": "MALFORMED_FUNCTION_CALL" }] }),
            ),
            (
                GeminiGenerateContent,
                json!({ "candidates": [{ "content": { "parts": [{ "inlineData": {} }] } }] }),
            ),
            (OpenAiChat, json!("text")),
        ] {
            let error = reply(from, other(from), body.clone()).unwrap_err();
            assert_eq!(error.status_code(), http::StatusCode::BAD_GATEWAY, "{body}");
            if body.to_string().contains("quota") {
                assert!(error.to_string().contains("quota"), "{error}");
            }
        }
    }

    #[test]
    fn rejects_multi_choice_and_multi_candidate_responses() {
        let multi_openai = json!({
            "choices": [
                { "index": 0, "message": { "role": "assistant", "content": "one" }, "finish_reason": "stop" },
                { "index": 1, "message": { "role": "assistant", "content": null, "tool_calls": [
                    { "id": "t2", "type": "function", "function": { "name": "f", "arguments": "{}" } }
                ] }, "finish_reason": "tool_calls" }
            ]
        });
        let err = reply(OpenAiChat, AnthropicMessages, multi_openai).unwrap_err();
        assert_eq!(err.status_code(), http::StatusCode::BAD_GATEWAY);
        assert!(err.to_string().contains("multiple choices"), "{err}");

        let multi_gemini = json!({
            "candidates": [
                { "content": { "parts": [{ "text": "one" }] }, "finishReason": "STOP" },
                { "content": { "parts": [{ "functionCall": { "name": "f", "args": {} } }] }, "finishReason": "STOP" }
            ]
        });
        let err = reply(GeminiGenerateContent, AnthropicMessages, multi_gemini).unwrap_err();
        assert_eq!(err.status_code(), http::StatusCode::BAD_GATEWAY);
        assert!(err.to_string().contains("multiple candidates"), "{err}");
    }

    #[test]
    fn redacts_error_message_before_truncation() {
        let secret = "super-secret-value-123456";
        let prefix = "a".repeat(MAX_ERROR_MESSAGE_CHARS - 6);
        let body = json!({ "error": { "message": format!("{prefix}{secret}") } });
        let err =
            translate_response_with_redactor(OpenAiChat, AnthropicMessages, &body, None, |text| {
                text.replace(secret, "[REDACTED]")
            })
            .unwrap_err();
        let rendered = err.to_string();
        assert!(!rendered.contains("super-"), "{rendered}");
        assert!(!rendered.contains(secret), "{rendered}");
    }
}
