//! Tells an error from an answer in a JSON payload, and reads the token usage. It works on a payload of
//! any size, also while the payload passes.

use serde_json::Value;

use crate::redact::{PartCleaner, Secrets};
use crate::sse::TokenUsage;

/// The gateway holds an answer up to this size, to know whether it is an error before a part of it goes
/// out. A larger one passes in parts while it arrives.
pub(crate) const MAX_HELD_BYTES: usize = 256 * 1024;
/// Event names, and values of the `type` field, that announce a failure.
const ERROR_NAMES: &[&str] = &["error", "response.failed"];

pub(crate) fn is_error_name(name: &str) -> bool {
    ERROR_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

/// Whether a JSON payload reports a failure, although the HTTP status was 200. Gemini puts the error in
/// an array.
pub(crate) fn is_error_payload(json: &Value) -> bool {
    if let Value::Array(items) = json {
        return items.iter().any(is_error_payload);
    }
    let has_error_type = json
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(is_error_name);
    has_error_type
        || match json.get("error") {
            None | Some(Value::Null | Value::Bool(false)) => false,
            Some(Value::String(text)) => !text.is_empty(),
            Some(_) => true,
        }
}

/// Reads the usage of a complete payload.
pub fn extract_usage(json: &Value) -> Option<TokenUsage> {
    // OpenAI, and the last events of Anthropic. The first event of Anthropic has it in `message`, and
    // the last event of the Responses API has it in `response`. Gemini has its own name for it.
    let inside = |parent: &str| json.get(parent).and_then(|object| object.get("usage"));
    let mut usage = TokenUsage::default();
    for object in [
        json.get("usage"),
        inside("message"),
        inside("response"),
        json.get("usageMetadata"),
    ]
    .into_iter()
    .flatten()
    {
        usage.merge(&read_usage(object));
    }
    (usage != TokenUsage::default()).then_some(usage)
}

/// Reads a usage object of any provider.
fn read_usage(object: &Value) -> TokenUsage {
    let read = |names: &[&str]| {
        names
            .iter()
            .find_map(|name| object.get(name).and_then(Value::as_u64))
    };
    let read_nested = |parents: &[&str], key: &str| {
        parents.iter().find_map(|parent| {
            object
                .get(parent)
                .and_then(|sub| sub.get(key))
                .and_then(Value::as_u64)
        })
    };
    let cache_read_tokens =
        read(&["cache_read_input_tokens", "cachedContentTokenCount"]).or_else(|| {
            read_nested(
                &["prompt_tokens_details", "input_tokens_details"],
                "cached_tokens",
            )
        });
    let cache_write_tokens = read(&["cache_creation_input_tokens"]);
    let reasoning_tokens = read(&["thoughtsTokenCount"]).or_else(|| {
        read_nested(
            &["completion_tokens_details", "output_tokens_details"],
            "reasoning_tokens",
        )
    });
    TokenUsage {
        input_tokens: read(&["prompt_tokens", "input_tokens", "promptTokenCount"]),
        output_tokens: read(&["completion_tokens", "output_tokens", "candidatesTokenCount"]),
        total_tokens: read(&["total_tokens", "totalTokenCount"]),
        cache_read_tokens,
        cache_write_tokens,
        reasoning_tokens,
    }
}

/// Finds an error and the usage in JSON objects of any length, one byte at a time. The objects can be
/// alone, one after the other, or in an array.
#[derive(Default)]
pub(crate) struct PayloadScanner {
    /// 1 is directly in an object. An array around the objects does not count.
    depth: usize,
    in_string: bool,
    is_escaped: bool,
    /// The start of the last string at the top level, or one level below it.
    text: Vec<u8>,
    /// The key of the value that comes next, or that is read now.
    key: Option<ScannedKey>,
    /// Whether the value that comes next is the usage inside a `response` or a `message`.
    is_inner_usage: bool,
    /// The usage object that is read now, and the depth of its key.
    usage_text: Option<(Vec<u8>, usize)>,
    usage: TokenUsage,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScannedKey {
    Type,
    Error,
    Usage,
    /// An object that can have the usage in it.
    Parent,
    Other,
}

impl PayloadScanner {
    const MAX_TEXT_BYTES: usize = 32;
    const MAX_USAGE_BYTES: usize = 4 * 1024;

    pub fn usage(&self) -> &TokenUsage {
        &self.usage
    }

    /// Returns whether this byte completes an error.
    pub fn read(&mut self, byte: u8) -> bool {
        let is_error = if self.in_string {
            self.read_string(byte)
        } else {
            self.read_syntax(byte)
        };
        self.keep_usage(byte);
        is_error
    }

    fn read_syntax(&mut self, byte: u8) -> bool {
        let is_top = self.depth == 1;
        let is_error_value = is_top && self.key == Some(ScannedKey::Error);
        let is_in_parent = self.depth == 2 && self.key == Some(ScannedKey::Parent);
        match byte {
            b'"' => {
                self.in_string = true;
                self.text.clear();
            }
            b':' if is_top => {
                self.key = Some(match self.text.as_slice() {
                    b"type" => ScannedKey::Type,
                    b"error" => ScannedKey::Error,
                    b"usage" | b"usageMetadata" => ScannedKey::Usage,
                    b"response" | b"message" => ScannedKey::Parent,
                    _ => ScannedKey::Other,
                });
            }
            b':' if is_in_parent => self.is_inner_usage = self.text == b"usage",
            b',' if is_top => self.key = None,
            b',' if is_in_parent => self.is_inner_usage = false,
            b'[' if self.depth == 0 => {}
            b'{' | b'[' => {
                let is_usage = (is_top && self.key == Some(ScannedKey::Usage))
                    || (is_in_parent && self.is_inner_usage);
                if is_usage && byte == b'{' {
                    self.usage_text = Some((Vec::new(), self.depth));
                }
                if self.depth == 0 {
                    self.key = None;
                }
                if is_top {
                    self.is_inner_usage = false;
                }
                self.depth += 1;
                return is_error_value;
            }
            b'}' | b']' => self.depth = self.depth.saturating_sub(1),
            // `true` or a number. `null` and `false` mean that there is no error.
            b't' | b'-' | b'0'..=b'9' => return is_error_value,
            _ => {}
        }
        false
    }

    fn read_string(&mut self, byte: u8) -> bool {
        let is_end = byte == b'"' && !self.is_escaped;
        self.is_escaped = byte == b'\\' && !self.is_escaped;
        let is_top = self.depth == 1;
        if is_end {
            self.in_string = false;
        } else if matches!(self.depth, 1 | 2) && self.text.len() < Self::MAX_TEXT_BYTES {
            self.text.push(byte);
        }
        is_top
            && match self.key {
                Some(ScannedKey::Type) => {
                    is_end && is_error_name(&String::from_utf8_lossy(&self.text))
                }
                // The first byte tells it, so that the redaction covers the whole text.
                Some(ScannedKey::Error) => !is_end,
                _ => false,
            }
    }

    fn keep_usage(&mut self, byte: u8) {
        let Some((text, depth)) = &mut self.usage_text else {
            return;
        };
        text.push(byte);
        if self.depth == *depth {
            if let Ok(object) = serde_json::from_slice(text) {
                self.usage.merge(&read_usage(&object));
            }
            self.usage_text = None;
        } else if text.len() > Self::MAX_USAGE_BYTES {
            self.usage_text = None;
        }
    }
}

/// Cleans JSON objects while they pass. An object goes out when it is complete, because a client cannot
/// use a part of it. An object that is too large to hold goes out in parts.
pub(crate) struct JsonInspector {
    secrets: Secrets,
    cleaner: PartCleaner,
    scanner: PayloadScanner,
    /// The bytes of the current object.
    held: Vec<u8>,
    is_large: bool,
    is_error: bool,
}

impl JsonInspector {
    pub fn new(secrets: Secrets) -> Self {
        Self {
            cleaner: secrets.part_cleaner(),
            secrets,
            scanner: PayloadScanner::default(),
            held: Vec::new(),
            is_large: false,
            is_error: false,
        }
    }

    pub fn usage(&self) -> &TokenUsage {
        self.scanner.usage()
    }

    pub fn push(&mut self, part: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(part.len());
        let mut from = 0;
        for (at, &byte) in part.iter().enumerate() {
            let was_outside = self.scanner.depth == 0;
            self.is_error |= self.scanner.read(byte);
            match (was_outside, self.scanner.depth == 0) {
                (true, false) => {
                    out.extend(self.cleaner.push(&self.secrets, &part[from..at], false));
                    from = at;
                }
                // An error in one object says nothing about the next one.
                (false, true) => {
                    self.held.extend_from_slice(&part[from..=at]);
                    out.extend(self.end_object());
                    from = at + 1;
                }
                _ => {}
            }
        }
        let rest = &part[from..];
        if self.scanner.depth == 0 {
            out.extend(self.cleaner.push(&self.secrets, rest, false));
            return out;
        }
        self.held.extend_from_slice(rest);
        if self.is_large || self.held.len() > MAX_HELD_BYTES {
            self.is_large = true;
            out.extend(self.pass_held());
        }
        out
    }

    fn pass_held(&mut self) -> Vec<u8> {
        let held = std::mem::take(&mut self.held);
        self.cleaner.push(&self.secrets, &held, self.is_error)
    }

    fn end_object(&mut self) -> Vec<u8> {
        let is_large = std::mem::take(&mut self.is_large);
        let is_error = self.is_error;
        let mut out = Vec::new();
        if is_error && !is_large {
            // The bytes before the object can end with the start of a secret.
            out.extend(self.cleaner.filter.finish());
            let held = std::mem::take(&mut self.held);
            let text = String::from_utf8_lossy(&held);
            out.extend(self.secrets.redact_error_text(&text).into_bytes());
        } else {
            out.extend(self.pass_held());
            if is_error {
                out.extend(self.cleaner.finish(&self.secrets, true));
            }
        }
        self.is_error = false;
        out
    }

    /// Returns the bytes that are left at the end of the body.
    pub fn release_rest(&mut self) -> Vec<u8> {
        let mut out = self.end_object();
        out.extend(self.cleaner.finish(&self.secrets, false));
        out
    }
}
