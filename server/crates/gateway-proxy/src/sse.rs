use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::Stream;
use gateway_core::MetricsRegistry;
use serde_json::Value;

const MAX_EVENT_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
}

impl TokenUsage {
    fn merge(&mut self, other: &TokenUsage) {
        if other.input_tokens.is_some() {
            self.input_tokens = other.input_tokens;
        }
        if other.output_tokens.is_some() {
            self.output_tokens = other.output_tokens;
        }
        if other.total_tokens.is_some() {
            self.total_tokens = other.total_tokens;
        }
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
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_error(&self) {
        self.stream_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_usage(&self, usage: &TokenUsage) {
        if let Some(input) = usage.input_tokens {
            self.input_tokens_total.fetch_add(input, Ordering::Relaxed);
        }
        if let Some(output) = usage.output_tokens {
            self.output_tokens_total
                .fetch_add(output, Ordering::Relaxed);
        }
        if let Some(total) = usage.total_tokens {
            self.total_tokens_total.fetch_add(total, Ordering::Relaxed);
        }
    }
}

/// Incremental SSE event inspector that detects mid-stream errors inside HTTP 200
/// responses and extracts OpenAI / Anthropic / Gemini token usage without buffering
/// the forwarded byte stream.
#[derive(Debug, Default)]
pub struct SseInspector {
    line_buf: Vec<u8>,
    current_event: Option<String>,
    current_data: String,
    data_overflowed: bool,
    stats: SseInspectionStats,
    last_reported_usage: TokenUsage,
}

impl SseInspector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stats(&self) -> &SseInspectionStats {
        &self.stats
    }

    /// Processes a raw byte chunk from the SSE stream and returns `(new_errors, usage_update)`.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> (u64, Option<TokenUsage>) {
        let prev_errors = self.stats.error_events;
        let prev_usage = self.stats.usage.clone();

        for &byte in chunk {
            if byte == b'\n' {
                self.process_line();
            } else if byte != b'\r' && self.line_buf.len() < MAX_EVENT_BUFFER_BYTES {
                self.line_buf.push(byte);
            }
        }

        let new_errors = self.stats.error_events - prev_errors;
        let usage_update = if self.stats.usage != prev_usage {
            Some(self.stats.usage.clone())
        } else {
            None
        };
        (new_errors, usage_update)
    }

    /// Flushes any trailing buffered line/event at end-of-stream.
    pub fn finish(&mut self) -> (u64, Option<TokenUsage>) {
        let prev_errors = self.stats.error_events;
        let prev_usage = self.stats.usage.clone();

        if !self.line_buf.is_empty() {
            self.process_line();
        }
        self.flush_event();

        let new_errors = self.stats.error_events - prev_errors;
        let usage_update = if self.stats.usage != prev_usage {
            Some(self.stats.usage.clone())
        } else {
            None
        };
        (new_errors, usage_update)
    }

    pub fn take_final_usage_delta(&mut self) -> Option<TokenUsage> {
        let delta = TokenUsage {
            input_tokens: self
                .stats
                .usage
                .input_tokens
                .filter(|v| Some(*v) != self.last_reported_usage.input_tokens),
            output_tokens: self
                .stats
                .usage
                .output_tokens
                .filter(|v| Some(*v) != self.last_reported_usage.output_tokens),
            total_tokens: self
                .stats
                .usage
                .total_tokens
                .filter(|v| Some(*v) != self.last_reported_usage.total_tokens),
        };
        if delta.input_tokens.is_some()
            || delta.output_tokens.is_some()
            || delta.total_tokens.is_some()
        {
            self.last_reported_usage = self.stats.usage.clone();
            Some(delta)
        } else {
            None
        }
    }

    fn process_line(&mut self) {
        let line = String::from_utf8_lossy(&self.line_buf).into_owned();
        self.line_buf.clear();

        if line.is_empty() {
            self.flush_event();
            return;
        }
        if line.starts_with(':') {
            return;
        }
        if let Some(event_name) = line.strip_prefix("event:") {
            self.current_event = Some(event_name.trim().to_ascii_lowercase());
        } else if let Some(data_val) = line.strip_prefix("data:") {
            if !self.data_overflowed {
                let piece = data_val.strip_prefix(' ').unwrap_or(data_val);
                if self.current_data.len() + piece.len() < MAX_EVENT_BUFFER_BYTES {
                    if !self.current_data.is_empty() {
                        self.current_data.push('\n');
                    }
                    self.current_data.push_str(piece);
                } else {
                    self.data_overflowed = true;
                }
            }
        }
    }

    fn flush_event(&mut self) {
        let event_name = self.current_event.take();
        let data = std::mem::take(&mut self.current_data);
        let overflowed = self.data_overflowed;
        self.data_overflowed = false;

        if event_name.as_deref() == Some("error") {
            self.stats.error_events += 1;
            return;
        }

        if overflowed || data.is_empty() || data.trim() == "[DONE]" {
            return;
        }

        if let Ok(val) = serde_json::from_str::<Value>(&data) {
            if is_sse_error_payload(&val) {
                self.stats.error_events += 1;
            }
            if let Some(usage) = extract_usage(&val) {
                self.stats.usage.merge(&usage);
            }
        }
    }
}

fn is_sse_error_payload(val: &Value) -> bool {
    if val
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("error"))
    {
        return true;
    }
    if val.get("error").is_some_and(Value::is_object) {
        return true;
    }
    false
}

fn extract_usage(val: &Value) -> Option<TokenUsage> {
    let mut usage = TokenUsage::default();
    let mut found = false;

    // OpenAI Chat/Responses & Anthropic top-level `usage`
    if let Some(u) = val.get("usage").and_then(Value::as_object) {
        if let Some(v) = u
            .get("prompt_tokens")
            .or_else(|| u.get("input_tokens"))
            .and_then(Value::as_u64)
        {
            usage.input_tokens = Some(v);
            found = true;
        }
        if let Some(v) = u
            .get("completion_tokens")
            .or_else(|| u.get("output_tokens"))
            .and_then(Value::as_u64)
        {
            usage.output_tokens = Some(v);
            found = true;
        }
        if let Some(v) = u.get("total_tokens").and_then(Value::as_u64) {
            usage.total_tokens = Some(v);
            found = true;
        }
    }

    // Anthropic `message_start` wraps usage inside `message.usage`
    if let Some(u) = val
        .get("message")
        .and_then(|m| m.get("usage"))
        .and_then(Value::as_object)
    {
        if let Some(v) = u.get("input_tokens").and_then(Value::as_u64) {
            usage.input_tokens = Some(v);
            found = true;
        }
        if let Some(v) = u.get("output_tokens").and_then(Value::as_u64) {
            usage.output_tokens = Some(v);
            found = true;
        }
    }

    // Gemini `usageMetadata`
    if let Some(u) = val.get("usageMetadata").and_then(Value::as_object) {
        if let Some(v) = u.get("promptTokenCount").and_then(Value::as_u64) {
            usage.input_tokens = Some(v);
            found = true;
        }
        if let Some(v) = u.get("candidatesTokenCount").and_then(Value::as_u64) {
            usage.output_tokens = Some(v);
            found = true;
        }
        if let Some(v) = u.get("totalTokenCount").and_then(Value::as_u64) {
            usage.total_tokens = Some(v);
            found = true;
        }
    }

    found.then_some(usage)
}

/// Zero-delay pass-through stream wrapper that inspects SSE frames inline.
pub struct SseInspectingStream<S> {
    inner: Pin<Box<S>>,
    inspector: SseInspector,
    sse_metrics: Arc<SseStreamMetrics>,
    registry: Option<Arc<MetricsRegistry>>,
    provider: String,
    upstream: String,
    finished: bool,
}

impl<S> SseInspectingStream<S> {
    pub fn new(
        inner: S,
        sse_metrics: Arc<SseStreamMetrics>,
        registry: Option<Arc<MetricsRegistry>>,
        provider: String,
        upstream: String,
    ) -> Self {
        Self {
            inner: Box::pin(inner),
            inspector: SseInspector::new(),
            sse_metrics,
            registry,
            provider,
            upstream,
            finished: false,
        }
    }

    fn record_errors(&self, count: u64) {
        for _ in 0..count {
            self.sse_metrics.record_error();
            if let Some(ref reg) = self.registry {
                reg.record_stream_error(&self.provider, &self.upstream);
            }
        }
    }
}

impl<S, E> Stream for SseInspectingStream<S>
where
    S: Stream<Item = Result<Bytes, E>>,
{
    type Item = Result<Bytes, E>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match this.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(bytes))) => {
                let (new_errors, _usage) = this.inspector.push_chunk(&bytes);
                if new_errors > 0 {
                    this.record_errors(new_errors);
                }
                Poll::Ready(Some(Ok(bytes)))
            }
            Poll::Ready(Some(Err(err))) => {
                if !this.finished {
                    this.finished = true;
                    let (new_errors, _) = this.inspector.finish();
                    if new_errors > 0 {
                        this.record_errors(new_errors);
                    }
                    if let Some(usage) = this.inspector.take_final_usage_delta() {
                        this.sse_metrics.record_usage(&usage);
                    }
                }
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                if !this.finished {
                    this.finished = true;
                    let (new_errors, _) = this.inspector.finish();
                    if new_errors > 0 {
                        this.record_errors(new_errors);
                    }
                    if let Some(usage) = this.inspector.take_final_usage_delta() {
                        this.sse_metrics.record_usage(&usage);
                    }
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
