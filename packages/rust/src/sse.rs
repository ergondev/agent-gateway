use crate::errors::{GatewayClientError, GatewayErrorCode};

pub const DEFAULT_MAX_SSE_LINE_BYTES: usize = 1_048_576;
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 4_194_304;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseMessage {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct SseParseOptions {
    pub max_line_bytes: usize,
    pub max_event_bytes: usize,
}

impl Default for SseParseOptions {
    fn default() -> Self {
        Self {
            max_line_bytes: DEFAULT_MAX_SSE_LINE_BYTES,
            max_event_bytes: DEFAULT_MAX_SSE_EVENT_BYTES,
        }
    }
}

/// Incremental bounded SSE parser operating on raw byte chunks.
pub struct SseParser {
    options: SseParseOptions,
    line_buf: Vec<u8>,
    current_event: Option<String>,
    current_id: Option<String>,
    data_lines: Vec<String>,
    current_event_bytes: usize,
}

impl SseParser {
    pub fn new(options: SseParseOptions) -> Self {
        Self {
            options,
            line_buf: Vec::new(),
            current_event: None,
            current_id: None,
            data_lines: Vec::new(),
            current_event_bytes: 0,
        }
    }

    fn flush(&mut self) -> Option<SseMessage> {
        if self.data_lines.is_empty() && self.current_event.is_none() && self.current_id.is_none() {
            return None;
        }
        let msg = SseMessage {
            event: self.current_event.take(),
            id: self.current_id.take(),
            data: self.data_lines.join("\n"),
        };
        self.data_lines.clear();
        self.current_event_bytes = 0;
        Some(msg)
    }

    fn process_line(&mut self, raw_line: &[u8]) -> Result<Option<SseMessage>, GatewayClientError> {
        let trimmed_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let line = String::from_utf8_lossy(trimmed_bytes);

        if line.is_empty() {
            return Ok(self.flush());
        }
        if line.starts_with(':') {
            return Ok(None);
        }

        let (field, rest) = match line.find(':') {
            Some(idx) => {
                let value = &line[idx + 1..];
                let stripped = value.strip_prefix(' ').unwrap_or(value);
                (&line[..idx], stripped)
            }
            None => (line.as_ref(), ""),
        };

        match field {
            "event" => {
                self.current_event = Some(rest.to_string());
            }
            "data" => {
                self.current_event_bytes = self.current_event_bytes.saturating_add(rest.len());
                if self.current_event_bytes > self.options.max_event_bytes {
                    return Err(GatewayClientError::new(
                        GatewayErrorCode::UpstreamError,
                        format!(
                            "SSE event exceeded maximum allowed size ({} bytes)",
                            self.options.max_event_bytes
                        ),
                    ));
                }
                self.data_lines.push(rest.to_string());
            }
            "id" => {
                self.current_id = Some(rest.to_string());
            }
            _ => {}
        }

        Ok(None)
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<SseMessage>, GatewayClientError> {
        let mut messages = Vec::new();
        let mut start = 0;
        while let Some(rel_nl) = chunk[start..].iter().position(|&b| b == b'\n') {
            let nl_idx = start + rel_nl;
            let piece = &chunk[start..nl_idx];
            if self.line_buf.len() + piece.len() > self.options.max_line_bytes {
                return Err(GatewayClientError::new(
                    GatewayErrorCode::UpstreamError,
                    format!(
                        "SSE line exceeded maximum allowed size ({} bytes)",
                        self.options.max_line_bytes
                    ),
                ));
            }
            if self.line_buf.is_empty() {
                if let Some(msg) = self.process_line(piece)? {
                    messages.push(msg);
                }
            } else {
                self.line_buf.extend_from_slice(piece);
                let line = std::mem::take(&mut self.line_buf);
                if let Some(msg) = self.process_line(&line)? {
                    messages.push(msg);
                }
            }
            start = nl_idx + 1;
        }

        let remainder = &chunk[start..];
        if !remainder.is_empty() {
            if self.line_buf.len() + remainder.len() > self.options.max_line_bytes {
                return Err(GatewayClientError::new(
                    GatewayErrorCode::UpstreamError,
                    format!(
                        "SSE line exceeded maximum allowed size ({} bytes)",
                        self.options.max_line_bytes
                    ),
                ));
            }
            self.line_buf.extend_from_slice(remainder);
        }

        Ok(messages)
    }

    pub fn finish(&mut self) -> Result<Option<SseMessage>, GatewayClientError> {
        if !self.line_buf.is_empty() {
            if self.line_buf.len() > self.options.max_line_bytes {
                return Err(GatewayClientError::new(
                    GatewayErrorCode::UpstreamError,
                    format!(
                        "SSE line exceeded maximum allowed size ({} bytes)",
                        self.options.max_line_bytes
                    ),
                ));
            }
            let trailing = std::mem::take(&mut self.line_buf);
            let _ = self.process_line(&trailing)?;
        }
        Ok(self.flush())
    }
}
