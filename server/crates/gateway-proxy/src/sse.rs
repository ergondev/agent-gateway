//! Reads a server-sent event stream while it passes. It counts the errors inside an HTTP 200 stream,
//! reads the token usage, and removes secrets.

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

use crate::redact::{SecretFilter, Secrets};

/// A larger event passes in parts while it arrives.
const MAX_HELD_EVENT_BYTES: usize = 64 * 1024;
const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";
/// Event names, and values of the `type` field, that announce a failure.
const ERROR_NAMES: &[&str] = &["error", "response.failed"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
}

impl TokenUsage {
    fn merge(&mut self, other: &TokenUsage) {
        self.input_tokens = other.input_tokens.or(self.input_tokens);
        self.output_tokens = other.output_tokens.or(self.output_tokens);
        self.total_tokens = other.total_tokens.or(self.total_tokens);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseInspectionStats {
    pub error_events: u64,
    pub usage: TokenUsage,
}

/// Thread-safe counters for SSE mid-stream errors and extracted token usage.
#[derive(Debug, Default)]
pub struct SseStreamMetrics {
    pub stream_errors_total: AtomicU64,
    pub input_tokens_total: AtomicU64,
    pub output_tokens_total: AtomicU64,
    pub total_tokens_total: AtomicU64,
}

impl SseStreamMetrics {
    pub fn record(&self, errors: u64, usage: &TokenUsage) {
        for (counter, count) in [
            (&self.stream_errors_total, Some(errors)),
            (&self.input_tokens_total, usage.input_tokens),
            (&self.output_tokens_total, usage.output_tokens),
            (&self.total_tokens_total, usage.total_tokens),
        ] {
            counter.fetch_add(count.unwrap_or(0), Ordering::Relaxed);
        }
    }
}

/// Inspects and cleans an event stream that arrives in parts of any size.
pub struct SseInspector {
    secrets: Secrets,
    filter: SecretFilter,
    /// The bytes of the current event.
    held: Vec<u8>,
    /// Set while the current event is too large to hold.
    large: Option<LargeEvent>,
    line_has_text: bool,
    after_cr: bool,
    is_started: bool,
    stats: SseInspectionStats,
}

impl Default for SseInspector {
    fn default() -> Self {
        Self::with_secrets(Secrets::default())
    }
}

impl SseInspector {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_secrets(secrets: Secrets) -> Self {
        Self {
            filter: secrets.filter(),
            secrets,
            held: Vec::new(),
            large: None,
            line_has_text: false,
            after_cr: false,
            is_started: false,
            stats: SseInspectionStats::default(),
        }
    }

    pub fn stats(&self) -> &SseInspectionStats {
        &self.stats
    }

    /// Reads a part of the stream. Returns the number of new errors, and the usage if it changed.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> (u64, Option<TokenUsage>) {
        let before = self.stats.clone();
        self.push(chunk);
        self.changes_since(&before)
    }

    /// Reads an event that the end of the stream cut off.
    pub fn finish(&mut self) -> (u64, Option<TokenUsage>) {
        let before = self.stats.clone();
        self.release_rest();
        self.changes_since(&before)
    }

    fn changes_since(&self, before: &SseInspectionStats) -> (u64, Option<TokenUsage>) {
        (
            self.stats.error_events - before.error_events,
            (self.stats.usage != before.usage).then(|| self.stats.usage.clone()),
        )
    }

    /// Takes the next part of the stream and returns the bytes for the client. An event goes out when
    /// it is complete. A client cannot use it earlier.
    pub(crate) fn push(&mut self, part: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(part.len());
        let mut rest = part;
        while let Some(&first) = rest.first() {
            if std::mem::take(&mut self.after_cr) && first == b'\n' {
                // The second half of a CRLF. The event before it can be gone already.
                if self.held.is_empty() && self.large.is_none() {
                    out.push(b'\n');
                } else {
                    self.hold(b"\n", &mut out);
                }
                rest = &rest[1..];
                continue;
            }
            let newline = rest.iter().position(|b| matches!(b, b'\n' | b'\r'));
            let (line, after) = rest.split_at(newline.map_or(rest.len(), |at| at + 1));
            self.hold(line, &mut out);
            rest = after;
            let Some(text_len) = newline else {
                self.line_has_text = true;
                break;
            };
            self.after_cr = line[text_len] == b'\r';
            let had_text = std::mem::take(&mut self.line_has_text) || text_len > 0;
            if !had_text {
                self.end_event(&mut out);
            } else if self.held.first() == Some(&b':') {
                // A comment keeps the connection alive, so it does not wait for an event.
                let comment = std::mem::take(&mut self.held);
                out.extend(self.filter.clean(&comment));
            }
        }
        out
    }

    /// Returns the bytes that are left at the end of the stream.
    pub(crate) fn release_rest(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.end_event(&mut out);
        out
    }

    fn hold(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        if self.large.is_none() && self.held.len() + bytes.len() <= MAX_HELD_EVENT_BYTES {
            self.held.extend_from_slice(bytes);
            return;
        }
        let large = self.large.get_or_insert_default();
        for bytes in [std::mem::take(&mut self.held).as_slice(), bytes] {
            large.read(bytes);
            // Oversized events get full configured-secret and internal-address redaction even before
            // an error field is seen, so short credentials or private addresses cannot leak.
            large.error_text.extend_from_slice(bytes);
            if large.error_text.len() > MAX_HELD_EVENT_BYTES {
                let clean = self.secrets.redact_start(&mut large.error_text);
                out.extend(clean.into_bytes());
            }
        }
    }

    fn end_event(&mut self, out: &mut Vec<u8>) {
        let is_first = !std::mem::replace(&mut self.is_started, true);
        if let Some(large) = self.large.take() {
            if large.has_error {
                self.stats.error_events += 1;
            }
            let rest = String::from_utf8_lossy(&large.error_text);
            out.extend(self.secrets.redact_text(&rest).into_bytes());
            return;
        }
        let raw = std::mem::take(&mut self.held);
        let text = match raw.strip_prefix(UTF8_BOM) {
            Some(text) if is_first => text,
            _ => &raw,
        };
        let text = String::from_utf8_lossy(text);
        let event = Event::parse(&text);
        if event.is_error() {
            self.stats.error_events += 1;
            out.extend(event.redacted(&text, &self.secrets).into_bytes());
        } else {
            if let Some(usage) = event.json.as_ref().and_then(extract_usage) {
                self.stats.usage.merge(&usage);
            }
            out.extend(self.filter.clean(&raw));
        }
    }
}

/// The fields of one complete event.
struct Event<'a> {
    name: Option<&'a str>,
    data: Option<String>,
    json: Option<Value>,
}

impl<'a> Event<'a> {
    fn parse(text: &'a str) -> Self {
        let mut name = None;
        let mut data: Option<String> = None;
        for line in text.split(['\r', '\n']) {
            match split_field(line) {
                ("event", value) => name = Some(value.trim()),
                ("data", value) => match &mut data {
                    Some(data) => {
                        data.push('\n');
                        data.push_str(value);
                    }
                    None => data = Some(value.to_string()),
                },
                _ => {}
            }
        }
        let json = data
            .as_deref()
            .and_then(|data| serde_json::from_str(data).ok());
        Self { name, data, json }
    }

    fn is_error(&self) -> bool {
        self.name.is_some_and(is_error_name) || self.json.as_ref().is_some_and(is_error_payload)
    }

    /// Writes the event again without secrets. `text` is the event as it arrived.
    fn redacted(&self, text: &str, secrets: &Secrets) -> String {
        let newline = match text {
            _ if text.contains("\r\n") => "\r\n",
            _ if text.contains('\r') => "\r",
            _ => "\n",
        };
        let mut out = String::new();
        for line in text.split(['\r', '\n']) {
            if !line.is_empty() && split_field(line).0 != "data" {
                out.push_str(&secrets.redact_error_text(line));
                out.push_str(newline);
            }
        }
        if let Some(data) = &self.data {
            for line in secrets.redact_error_text(data).split('\n') {
                out.push_str("data: ");
                out.push_str(line);
                out.push_str(newline);
            }
        }
        // The blank line. After a `\r`, the `\n` of a CRLF comes with the next bytes of the stream.
        out.push_str(match text.chars().last() {
            Some('\r') => "\r",
            Some('\n') => "\n",
            _ => newline,
        });
        out
    }
}

/// Splits a line into its field name and value. A comment has an empty name.
fn split_field(line: &str) -> (&str, &str) {
    let (name, value) = line.split_once(':').unwrap_or((line, ""));
    (name, value.strip_prefix(' ').unwrap_or(value))
}

fn is_error_name(name: &str) -> bool {
    ERROR_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

/// Whether a JSON payload reports a failure, although the HTTP status was 200.
pub(crate) fn is_error_payload(json: &Value) -> bool {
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

/// Looks for an error in an event that is too large to hold.
#[derive(Default)]
struct LargeEvent {
    /// The current line up to its colon, or up to the length of the longest field name.
    field: Vec<u8>,
    /// The value of the current `event:` line.
    name: Vec<u8>,
    data: ErrorScanner,
    has_error: bool,
    /// The part of an error that did not go to the client yet.
    error_text: Vec<u8>,
}

impl LargeEvent {
    const MAX_FIELD_BYTES: usize = b"event:".len();
    const MAX_NAME_BYTES: usize = 64;

    fn read(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if matches!(byte, b'\r' | b'\n') {
                let name = String::from_utf8_lossy(&self.name);
                self.has_error |= is_error_name(name.trim());
                self.name.clear();
                self.field.clear();
                continue;
            }
            match self.field.as_slice() {
                b"data:" => self.has_error |= self.data.read(byte),
                b"event:" if self.name.len() < Self::MAX_NAME_BYTES => self.name.push(byte),
                // A BOM can come before the first field name.
                _ if UTF8_BOM.contains(&byte) => {}
                field if field.len() < Self::MAX_FIELD_BYTES => self.field.push(byte),
                _ => {}
            }
        }
    }
}

/// Finds an error at the top level of a JSON object of any length, one byte at a time.
#[derive(Default)]
struct ErrorScanner {
    depth: usize,
    in_string: bool,
    is_escaped: bool,
    /// The start of the last string at the top level.
    text: Vec<u8>,
    /// The key of the value that comes next, or that is read now.
    key: Option<ScannedKey>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScannedKey {
    Type,
    Error,
    Other,
}

impl ErrorScanner {
    const MAX_TEXT_BYTES: usize = 32;

    /// Returns whether this byte completes an error.
    fn read(&mut self, byte: u8) -> bool {
        if self.in_string {
            return self.read_string(byte);
        }
        let is_top = self.depth == 1;
        let is_error_value = is_top && self.key == Some(ScannedKey::Error);
        match byte {
            b'"' => {
                self.in_string = true;
                self.text.clear();
            }
            b':' if is_top => {
                self.key = Some(match self.text.as_slice() {
                    b"type" => ScannedKey::Type,
                    b"error" => ScannedKey::Error,
                    _ => ScannedKey::Other,
                });
            }
            b',' if is_top => self.key = None,
            b'{' | b'[' => {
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
        } else if is_top && self.text.len() < Self::MAX_TEXT_BYTES {
            self.text.push(byte);
        }
        is_top
            && match self.key {
                Some(ScannedKey::Type) => {
                    is_end && is_error_name(&String::from_utf8_lossy(&self.text))
                }
                // The first byte tells it, so that the redaction covers the whole text.
                Some(ScannedKey::Error) => !is_end,
                Some(ScannedKey::Other) | None => false,
            }
    }
}

fn extract_usage(json: &Value) -> Option<TokenUsage> {
    let read = |object: Option<&Value>, names: [&str; 2]| {
        let object = object?;
        names
            .iter()
            .find_map(|name| object.get(name).and_then(Value::as_u64))
    };
    let mut usage = TokenUsage::default();
    // OpenAI, and the last events of Anthropic. The first event of Anthropic has it in `message`.
    // Responses API puts it in `response.usage` on `response.completed`.
    for object in [
        json.get("usage"),
        json.get("message").and_then(|message| message.get("usage")),
        json.get("response")
            .and_then(|response| response.get("usage")),
    ] {
        usage.merge(&TokenUsage {
            input_tokens: read(object, ["prompt_tokens", "input_tokens"]),
            output_tokens: read(object, ["completion_tokens", "output_tokens"]),
            total_tokens: read(object, ["total_tokens", "total_tokens"]),
        });
    }
    let gemini = json.get("usageMetadata");
    usage.merge(&TokenUsage {
        input_tokens: read(gemini, ["promptTokenCount", "promptTokenCount"]),
        output_tokens: read(gemini, ["candidatesTokenCount", "candidatesTokenCount"]),
        total_tokens: read(gemini, ["totalTokenCount", "totalTokenCount"]),
    });
    (usage != TokenUsage::default()).then_some(usage)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use gateway_core::{CredentialKind, ProviderKind, Track, UpstreamConfig};

    use super::*;

    const KEY: &str = "opaque-gateway-key-1234567890";

    fn inspector() -> SseInspector {
        let upstream = UpstreamConfig {
            name: "u".to_string(),
            provider: ProviderKind::LocalLlm,
            track: Track::DirectHttp,
            credential_kind: CredentialKind::ApiKey,
            auth_mode: None,
            api_key: Some(KEY.to_string()),
            base_url: Some("http://10.1.2.3:8000".to_string()),
            headers: BTreeMap::from([("x-tenant-key".to_string(), "Bearer short-1".to_string())]),
            enabled: true,
        };
        SseInspector::with_secrets(Secrets::new(&upstream, &[]))
    }

    /// Sends the stream in parts of `size` bytes. Returns the output and the statistics.
    fn run(stream: &[u8], size: usize) -> (String, SseInspectionStats) {
        let mut inspector = inspector();
        let mut out = Vec::new();
        for part in stream.chunks(size) {
            out.extend(inspector.push(part));
        }
        out.extend(inspector.release_rest());
        (String::from_utf8(out).unwrap(), inspector.stats().clone())
    }

    #[test]
    fn a_clean_stream_passes_unchanged_in_parts_of_any_size() {
        let stream = "\u{feff}: hello\n\nid: 1\r\nevent: message\r\ndata: {\"t\":\"é😀\"}\r\n\r\n\
             data: a\rdata: b\r\r:keep-alive\ndata: [DONE]\n\n\n\ndata: {\"usage\":{\"input_tokens\":7}}";
        for size in 1..=stream.len() {
            let (out, stats) = run(stream.as_bytes(), size);
            assert_eq!(out, stream, "part size {size}");
            assert_eq!(stats.error_events, 0, "part size {size}");
            assert_eq!(stats.usage.input_tokens, Some(7), "part size {size}");
        }
    }

    #[test]
    fn events_and_comments_go_out_as_soon_as_they_are_complete() {
        let mut inspector = inspector();
        assert_eq!(inspector.push(b"data: {\"a\""), b"");
        assert_eq!(inspector.push(b":1}\n"), b"");
        assert_eq!(inspector.push(b"\n"), b"data: {\"a\":1}\n\n");
        assert_eq!(inspector.push(b": ping\n"), b": ping\n");
        assert_eq!(inspector.push(b"data: b\r\n\r"), b"data: b\r\n\r");
        assert_eq!(inspector.push(b"\n"), b"\n");
    }

    #[test]
    fn a_large_event_with_wide_characters_passes_unchanged() {
        for pad in 0..4 {
            for wide in ["é", "漢", "😀"] {
                let stream = format!(
                    "data: {{\"t\":\"{}{}\"}}\n\ndata: [DONE]\n\n",
                    "a".repeat(pad),
                    wide.repeat(40_000)
                );
                for size in [4096, 4097, stream.len()] {
                    let (out, stats) = run(stream.as_bytes(), size);
                    assert!(out == stream, "{wide} pad {pad} size {size}");
                    assert_eq!(stats.error_events, 0);
                }
            }
        }
    }

    #[test]
    fn finds_an_error_at_any_place_of_a_large_event() {
        let long = "é".repeat(70_000);
        for (stream, errors) in [
            (
                format!("data: {{\"t\":\"{long}\",\"error\":{{\"m\":1}}}}\n\n"),
                1,
            ),
            (
                format!("data: {{\"t\":\"{long}\",\"error\":\"broken\"}}\n\n"),
                1,
            ),
            (
                format!("data: {{\"t\":[{{\"x\":\"{long}\"}}],\"type\":\"error\"}}\n\n"),
                1,
            ),
            (format!("data: {{\"t\":\"{long}\"}}\nevent: error\n\n"), 1),
            (format!("\u{feff}event: error\ndata: {long}\n\n"), 1),
            (format!("event: response.failed\r\ndata: {long}\r\n\r\n"), 1),
            (
                format!("data: {{\"t\":\"{long}\",\ndata: \"error\":true}}\n\n"),
                1,
            ),
            // Text about errors, and an empty error field, are not errors.
            (
                format!("data: {{\"t\":\"{long} \\\"error\\\":{{\",\"error\":null}}\n\n"),
                0,
            ),
            (
                format!("data: {{\"t\":{{\"error\":{{}},\"x\":\"{long}\"}},\"error\":\"\"}}\n\n"),
                0,
            ),
            (
                format!("data: {{\"error_count\":1,\"t\":\"{long}\"}}\n\n"),
                0,
            ),
        ] {
            for size in [1000, 65_536, stream.len()] {
                let (out, stats) = run(stream.as_bytes(), size);
                assert!(out == stream, "{:?}", &stream[..20]);
                assert_eq!(stats.error_events, errors, "{:?} {size}", &stream[..20]);
            }
        }
    }

    #[test]
    fn finds_an_error_in_each_form_of_a_small_event() {
        for stream in [
            "event: error\ndata: {}\n\n",
            "event: error\rdata: {}\r\r",
            "event: error\r\ndata: {}\r\n\r\n",
            "\u{feff}event: error\ndata: {}\n\n",
            "data: {\"error\":{\"message\":\"x\"}}\n\n",
            "data: {\"type\":\"response.failed\"}\n\n",
            "data: {\"type\":\"error\"}",
        ] {
            for size in 1..=stream.len() {
                let (out, stats) = run(stream.as_bytes(), size);
                assert_eq!(stats.error_events, 1, "{stream:?} {size}");
                assert!(out.contains("data: {"), "{stream:?} {size}");
            }
        }
    }

    #[test]
    fn cleans_a_large_error_event_like_a_small_one() {
        let long = "é".repeat(80_000);
        let leak = format!("Bearer {KEY}, short-1 at http://10.1.2.3:8000/v1");
        let clean = "Bearer [REDACTED], [REDACTED] at http://[REDACTED]/v1";
        for stream in [
            format!("event: error\ndata: {long} {leak} {long}\n\n"),
            format!("data: {{\"error\":\"{long} {leak}\"}}\n\n"),
            format!("data: {{\"type\":\"error\",\"t\":\"{long}\",\"m\":\"{leak}\"}}\r\r"),
            format!("data: {{\"t\":\"{long}\",\"error\":{{\"m\":\"{leak}\"}}}}\r\n\r\n"),
            format!("event: error\ndata: {long} {leak}"),
        ] {
            for size in [7, 1000, 65_536, stream.len()] {
                let (out, stats) = run(stream.as_bytes(), size);
                assert!(out == stream.replace(&leak, clean), "{stream:.30} {size}");
                assert_eq!(stats.error_events, 1, "{stream:.30} {size}");
            }
        }
    }

    #[test]
    fn removes_secrets_from_errors_and_from_normal_events() {
        let large = "x".repeat(70_000);
        for stream in [
            format!(
                "event: error\ndata: {{\"error\":\"bad key {KEY} at 10.1.2.3:8000, short-1\"}}\n\n"
            ),
            format!("event: error\r\ndata: Bearer {KEY}\r\ndata: short-1\r\n\r\n"),
            format!(
                "data: {{\"error\":\"{}\"}}\n\n",
                KEY.replace('-', "\\u002d")
            ),
            format!("data: {{\"echo\":\"{KEY}\"}}\n\n"),
            format!(": {KEY}\n\n"),
            format!("data: {{\"echo\":\"{large}{KEY}\",\"error\":1}}\n\n"),
        ] {
            for size in [1, 7, stream.len()] {
                let (out, _) = run(stream.as_bytes(), size);
                assert!(out.contains("[REDACTED]"), "{size}");
                for secret in ["opaque", "u002d", "10.1.2.3", "short-1"] {
                    assert!(!out.contains(secret), "{secret} {size}");
                }
                let ending = if stream.contains('\r') {
                    "\r\n\r\n"
                } else {
                    "\n\n"
                };
                assert!(out.ends_with(ending), "{size}");
            }
        }
    }

    #[test]
    fn extracts_usage_from_responses_completed_event() {
        let stream = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"usage\":{\"input_tokens\":12,\"output_tokens\":34,\"total_tokens\":46}}}\n\n";
        let (out, stats) = run(stream.as_bytes(), stream.len());
        assert_eq!(out, stream);
        assert_eq!(stats.error_events, 0);
        assert_eq!(stats.usage.input_tokens, Some(12));
        assert_eq!(stats.usage.output_tokens, Some(34));
        assert_eq!(stats.usage.total_tokens, Some(46));
    }

    #[test]
    fn cleans_short_secret_and_internal_ip_before_error_in_oversized_event() {
        let long = "x".repeat(70_000);
        let stream = format!(
            "data: {{\"prefix\":\"short-1 http://10.1.2.3:8000/v1\",\"t\":\"{long}\",\"error\":{{\"m\":\"fail\"}}}}\n\n"
        );
        for size in [1024, 65_536, stream.len()] {
            let (out, stats) = run(stream.as_bytes(), size);
            assert_eq!(stats.error_events, 1, "size {size}");
            assert!(!out.contains("short-1"), "size {size}");
            assert!(!out.contains("10.1.2.3"), "size {size}");
            assert!(out.contains("[REDACTED]"), "size {size}");
        }
    }
}
