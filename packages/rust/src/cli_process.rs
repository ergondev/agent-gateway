use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::contract::{
    AuthMode, Clock, FinishReason, PartialUsageMetrics, ProviderId, TimingMetrics, ToolCall,
    UsageMetrics,
};
use crate::errors::{
    normalize_error_message, redact_secrets, ErrorContext, GatewayClientError, GatewayErrorCode,
};
use crate::events::{EventFactory, EventStream, StreamEvent};
use crate::messages::safe_parse_json;
use crate::usage::{merge_usage, usd_to_micros};

pub const DEFAULT_MAX_CLI_LINE_BYTES: usize = 1_048_576;
pub const DEFAULT_MAX_CLI_STDERR_BYTES: usize = 65_536;
pub const DEFAULT_KILL_GRACE_MS: u64 = 3_000;

const SAFE_BASE_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "LANG",
    "TMPDIR",
    "TEMP",
    "TMP",
    "TZ",
    "NO_COLOR",
    "COLORTERM",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "SYSTEMROOT",
    "COMSPEC",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
];

pub fn build_child_env(
    overrides: Option<&BTreeMap<String, Option<String>>>,
    inherit_process_env: bool,
) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    if inherit_process_env {
        for (k, v) in std::env::vars() {
            result.insert(k, v);
        }
    } else {
        for (k, v) in std::env::vars() {
            if SAFE_BASE_ENV_KEYS.contains(&k.as_str())
                || k.starts_with("LC_")
                || k.starts_with("XDG_")
            {
                result.insert(k, v);
            }
        }
    }

    if let Some(ov) = overrides {
        for (k, v) in ov {
            match v {
                Some(val) => {
                    result.insert(k.clone(), val.clone());
                }
                None => {
                    result.remove(k);
                }
            }
        }
    }
    result
}

pub fn validate_cli_model_name(
    provider: ProviderId,
    model: &str,
) -> Result<String, GatewayClientError> {
    let trimmed = model.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains('\0')
    {
        return Err(GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            "InferenceRequest.model must not start with '-' or contain control characters",
        )
        .with_provider(provider.as_str())
        .with_model(model));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone)]
pub struct CliAdapterCommonOptions {
    pub binary: String,
    pub extra_args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: Option<BTreeMap<String, Option<String>>>,
    pub inherit_process_env: bool,
    pub kill_grace_ms: u64,
    pub max_line_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl CliAdapterCommonOptions {
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            extra_args: Vec::new(),
            cwd: None,
            env: None,
            inherit_process_env: false,
            kill_grace_ms: DEFAULT_KILL_GRACE_MS,
            max_line_bytes: DEFAULT_MAX_CLI_LINE_BYTES,
            max_stderr_bytes: DEFAULT_MAX_CLI_STDERR_BYTES,
        }
    }
}

pub struct CliStreamConfig {
    pub binary: String,
    pub argv: Vec<String>,
    pub stdin_text: Option<String>,
    pub cwd: Option<PathBuf>,
    pub env: Option<BTreeMap<String, Option<String>>>,
    pub inherit_process_env: bool,
    pub kill_grace_ms: u64,
    pub max_line_bytes: usize,
    pub max_stderr_bytes: usize,
    pub provider: ProviderId,
    pub model: String,
    pub request_id: Option<String>,
    pub clock: Clock,
    pub cancel: Option<CancellationToken>,
    pub timeout_ms: Option<u64>,
}

fn extract_cli_usage(raw: &Value) -> Option<PartialUsageMetrics> {
    let obj = raw.as_object()?;
    let mut patch = PartialUsageMetrics::default();

    let input = obj
        .get("inputTokens")
        .or_else(|| obj.get("input_tokens"))
        .or_else(|| obj.get("prompt_tokens"))
        .and_then(Value::as_u64);
    let output = obj
        .get("outputTokens")
        .or_else(|| obj.get("output_tokens"))
        .or_else(|| obj.get("completion_tokens"))
        .and_then(Value::as_u64);
    let reasoning = obj
        .get("reasoningTokens")
        .or_else(|| obj.get("reasoning_tokens"))
        .or_else(|| obj.get("thoughts_tokens"))
        .and_then(Value::as_u64);
    let cache_read = obj
        .get("cacheReadTokens")
        .or_else(|| obj.get("cache_read_tokens"))
        .or_else(|| obj.get("cache_read_input_tokens"))
        .or_else(|| obj.get("cached_tokens"))
        .and_then(Value::as_u64);
    let cache_write = obj
        .get("cacheWriteTokens")
        .or_else(|| obj.get("cache_write_tokens"))
        .or_else(|| obj.get("cache_creation_input_tokens"))
        .and_then(Value::as_u64);
    let cost_micros = obj
        .get("costUsdMicros")
        .or_else(|| obj.get("cost_usd_micros"))
        .and_then(Value::as_u64);
    let cost_usd = obj
        .get("costUsd")
        .or_else(|| obj.get("cost_usd"))
        .or_else(|| obj.get("total_cost_usd"))
        .and_then(Value::as_f64);

    patch.input_tokens = input;
    patch.output_tokens = output;
    patch.reasoning_tokens = reasoning;
    patch.cache_read_tokens = cache_read;
    patch.cache_write_tokens = cache_write;
    if let Some(m) = cost_micros {
        patch.cost_usd_micros = Some(m);
    } else if let Some(usd) = cost_usd {
        patch.cost_usd_micros = Some(usd_to_micros(usd));
    }

    if patch.is_empty() {
        None
    } else {
        Some(patch)
    }
}

#[cfg(unix)]
fn send_signal_to_process_group(child: &Child, sig: nix::sys::signal::Signal) {
    use nix::sys::signal::killpg;
    use nix::unistd::Pid;

    if let Some(pid) = child.id() {
        if let Ok(raw_pid) = i32::try_from(pid) {
            if raw_pid > 0 {
                let _ = killpg(Pid::from_raw(raw_pid), sig);
            }
        }
    }
}

async fn terminate_child_process_group(child: &mut Child, kill_grace_ms: u64) {
    #[cfg(unix)]
    {
        send_signal_to_process_group(child, nix::sys::signal::Signal::SIGTERM);
        let grace = Duration::from_millis(kill_grace_ms.max(10));
        if tokio::time::timeout(grace, child.wait()).await.is_err() {
            send_signal_to_process_group(child, nix::sys::signal::Signal::SIGKILL);
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
        }
    }

    #[cfg(not(unix))]
    {
        let _ = kill_grace_ms;
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
    }
}

fn spawn_command_no_shell(cfg: &CliStreamConfig) -> std::io::Result<Child> {
    let mut std_cmd = std::process::Command::new(&cfg.binary);
    std_cmd.args(&cfg.argv);
    if let Some(cwd) = &cfg.cwd {
        std_cmd.current_dir(cwd);
    }
    std_cmd.env_clear();
    for (k, v) in build_child_env(cfg.env.as_ref(), cfg.inherit_process_env) {
        std_cmd.env(k, v);
    }
    std_cmd.stdin(Stdio::piped());
    std_cmd.stdout(Stdio::piped());
    std_cmd.stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        std_cmd.process_group(0);
    }

    let mut tokio_cmd = Command::from(std_cmd);
    tokio_cmd.kill_on_drop(true);
    tokio_cmd.spawn()
}

struct LineProcessorState<'a> {
    binary: &'a str,
    provider: ProviderId,
    model: &'a str,
    events: &'a EventFactory,
    ttft_ms: &'a mut Option<u64>,
    usage: &'a mut UsageMetrics,
    finish_reason: &'a mut FinishReason,
}

fn process_cli_line(line: &str, state: &mut LineProcessorState<'_>) -> (Vec<StreamEvent>, bool) {
    let mut out = Vec::new();
    if line.is_empty() {
        return (out, false);
    }

    let trimmed = line.trim();
    let parsed_obj = if trimmed.starts_with('{') && trimmed.ends_with('}') {
        serde_json::from_str::<Value>(trimmed)
            .ok()
            .and_then(|v| v.as_object().cloned())
    } else {
        None
    };

    let Some(json) = parsed_obj else {
        if state.ttft_ms.is_none() {
            *state.ttft_ms = Some(state.events.elapsed_ms());
        }
        out.push(state.events.text_delta(format!("{line}\n"), None));
        return (out, false);
    };

    let event_type = json.get("type").and_then(Value::as_str).unwrap_or("");

    match event_type {
        "thinking_delta" | "thinking" | "reasoning_delta" | "reasoning" => {
            let text = json
                .get("delta")
                .or_else(|| json.get("thinking"))
                .or_else(|| json.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !text.is_empty() {
                if state.ttft_ms.is_none() {
                    *state.ttft_ms = Some(state.events.elapsed_ms());
                }
                out.push(state.events.thinking_delta(text, None));
            }
        }
        "text_delta" | "text" | "content_delta" | "assistant_delta" | "message" => {
            let text = json
                .get("delta")
                .or_else(|| json.get("text"))
                .or_else(|| json.get("content"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !text.is_empty() {
                if state.ttft_ms.is_none() {
                    *state.ttft_ms = Some(state.events.elapsed_ms());
                }
                out.push(state.events.text_delta(text, None));
            }
        }
        "tool_call" => {
            if state.ttft_ms.is_none() {
                *state.ttft_ms = Some(state.events.elapsed_ms());
            }
            let raw_args = json
                .get("arguments")
                .or_else(|| json.get("input"))
                .cloned()
                .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
            let (arguments_json, arguments) = match raw_args {
                Value::String(s) => {
                    let parsed = safe_parse_json(&s);
                    (s, parsed)
                }
                other => {
                    let serialized = serde_json::to_string(&other).unwrap_or_else(|_| "{}".into());
                    (serialized, Some(other))
                }
            };
            let id = json
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("tool_{}", state.events.elapsed_ms()));
            let name = json
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            out.push(state.events.tool_call(
                ToolCall {
                    id,
                    name,
                    arguments_json,
                    arguments,
                },
                None,
            ));
        }
        "usage" => {
            let source = json.get("usage").cloned().unwrap_or(Value::Object(json.clone()));
            if let Some(patch) = extract_cli_usage(&source) {
                *state.usage = merge_usage(*state.usage, patch);
                out.push(state.events.usage(patch));
            }
        }
        "done" | "result" => {
            if let Some(u) = json.get("usage") {
                if let Some(patch) = extract_cli_usage(u) {
                    *state.usage = merge_usage(*state.usage, patch);
                    out.push(state.events.usage(patch));
                }
            }
            if let Some(text) = json
                .get("text")
                .or_else(|| json.get("result"))
                .and_then(Value::as_str)
            {
                if !text.is_empty() {
                    if state.ttft_ms.is_none() {
                        *state.ttft_ms = Some(state.events.elapsed_ms());
                    }
                    out.push(state.events.text_delta(text, None));
                }
            }
            if let Some(fr) = json.get("finishReason").and_then(Value::as_str) {
                *state.finish_reason = FinishReason::from_str_lossy(fr);
            }
        }
        "item.completed" => {
            // Codex `exec --json` item format
            if let Some(item) = json.get("item").and_then(Value::as_object) {
                let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                if item_type == "reasoning" {
                    if let Some(text) = item.get("text").and_then(Value::as_str) {
                        if !text.is_empty() {
                            if state.ttft_ms.is_none() {
                                *state.ttft_ms = Some(state.events.elapsed_ms());
                            }
                            out.push(state.events.thinking_delta(text, None));
                        }
                    }
                } else if item_type == "agent_message" {
                    if let Some(text) = item.get("text").and_then(Value::as_str) {
                        if !text.is_empty() {
                            if state.ttft_ms.is_none() {
                                *state.ttft_ms = Some(state.events.elapsed_ms());
                            }
                            out.push(state.events.text_delta(text, None));
                        }
                    }
                }
            }
        }
        "turn.completed" => {
            if let Some(u) = json.get("usage") {
                if let Some(patch) = extract_cli_usage(u) {
                    *state.usage = merge_usage(*state.usage, patch);
                    out.push(state.events.usage(patch));
                }
            }
        }
        "error" | "turn.failed" => {
            let msg = json
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| json.get("error").and_then(Value::as_str))
                .or_else(|| {
                    json.get("error")
                        .and_then(Value::as_object)
                        .and_then(|e| e.get("message"))
                        .and_then(Value::as_str)
                })
                .map(str::to_string)
                .unwrap_or_else(|| format!("{} CLI emitted an error event", state.binary));
            let ctx = ErrorContext {
                provider: Some(state.provider.as_str()),
                model: Some(state.model),
                fallback_code: Some(GatewayErrorCode::UpstreamError),
                secrets: &[],
            };
            out.push(state.events.error(normalize_error_message(None, &msg, &ctx)));
            return (out, true);
        }
        _ => {
            if let Some(text) = json.get("text").and_then(Value::as_str) {
                if !text.is_empty() {
                    if state.ttft_ms.is_none() {
                        *state.ttft_ms = Some(state.events.elapsed_ms());
                    }
                    out.push(state.events.text_delta(text, None));
                }
            } else if let Some(content) = json.get("content").and_then(Value::as_str) {
                if !content.is_empty() {
                    if state.ttft_ms.is_none() {
                        *state.ttft_ms = Some(state.events.elapsed_ms());
                    }
                    out.push(state.events.text_delta(content, None));
                }
            }
        }
    }

    (out, false)
}

pub fn stream_cli_process(cfg: CliStreamConfig) -> EventStream {
    let (tx, rx) = mpsc::channel(64);
    let internal_cancel = CancellationToken::new();
    let cancel_for_stream = internal_cancel.clone();

    tokio::spawn(async move {
        let events = EventFactory::new(cfg.provider, &cfg.model, cfg.clock.clone());
        let user_cancel = cfg.cancel.clone().unwrap_or_default();

        // Pre-flight cancellation check
        if user_cancel.is_cancelled() || internal_cancel.is_cancelled() {
            let err = GatewayClientError::new(GatewayErrorCode::Cancelled, "Request cancelled")
                .with_provider(cfg.provider.as_str())
                .with_model(&cfg.model);
            let _ = tx.send(Ok(events.error(err))).await;
            return;
        }

        let mut child = match spawn_command_no_shell(&cfg) {
            Ok(child) => child,
            Err(err) => {
                let msg = redact_secrets(
                    &format!("Failed to spawn \"{}\": {}", cfg.binary, err),
                    &[],
                );
                let gw_err = GatewayClientError::new(GatewayErrorCode::ProviderUnavailable, msg)
                    .with_provider(cfg.provider.as_str())
                    .with_model(&cfg.model);
                let _ = tx.send(Ok(events.error(gw_err))).await;
                return;
            }
        };

        // Emit start event
        if tx
            .send(Ok(events.start(Some(AuthMode::Cli), cfg.request_id.clone())))
            .await
            .is_err()
        {
            terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
            return;
        }

        // EPIPE-safe stdin writer task
        if let Some(mut stdin) = child.stdin.take() {
            let stdin_text = cfg.stdin_text.clone();
            tokio::spawn(async move {
                if let Some(text) = stdin_text {
                    let _ = stdin.write_all(text.as_bytes()).await;
                }
                let _ = stdin.shutdown().await;
            });
        }

        // Bounded stderr reader task
        let stderr_handle = child.stderr.take().map(|mut stderr| {
            let max_stderr = cfg.max_stderr_bytes;
            tokio::spawn(async move {
                let mut collected = Vec::new();
                let mut truncated = false;
                let mut buf = [0u8; 4096];
                loop {
                    match stderr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if !truncated {
                                let remaining = max_stderr.saturating_sub(collected.len());
                                if n > remaining {
                                    collected.extend_from_slice(&buf[..remaining]);
                                    truncated = true;
                                } else {
                                    collected.extend_from_slice(&buf[..n]);
                                }
                            }
                        }
                    }
                }
                let mut text = String::from_utf8_lossy(&collected).into_owned();
                if truncated {
                    text.push_str("... [truncated]");
                }
                text
            })
        });

        let mut stdout = match child.stdout.take() {
            Some(s) => s,
            None => {
                terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
                let err = GatewayClientError::new(
                    GatewayErrorCode::UpstreamError,
                    format!("Failed to capture stdout for \"{}\"", cfg.binary),
                )
                .with_provider(cfg.provider.as_str())
                .with_model(&cfg.model);
                let _ = tx.send(Ok(events.error(err))).await;
                return;
            }
        };

        let deadline = cfg
            .timeout_ms
            .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));

        let mut ttft_ms: Option<u64> = None;
        let mut usage = UsageMetrics::default();
        let mut finish_reason = FinishReason::Stop;
        let mut line_buf: Vec<u8> = Vec::new();
        let mut read_buf = [0u8; 8192];
        let mut emitted_error = false;
        let mut cancelled_reason: Option<GatewayClientError> = None;

        loop {
            let read_result = tokio::select! {
                biased;
                _ = user_cancel.cancelled() => {
                    cancelled_reason = Some(
                        GatewayClientError::new(GatewayErrorCode::Cancelled, "Request cancelled")
                            .with_provider(cfg.provider.as_str())
                            .with_model(&cfg.model),
                    );
                    break;
                }
                _ = internal_cancel.cancelled() => {
                    terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
                    return;
                }
                _ = async {
                    match deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    cancelled_reason = Some(
                        GatewayClientError::new(
                            GatewayErrorCode::Timeout,
                            format!("Request timed out after {}ms", cfg.timeout_ms.unwrap_or(0)),
                        )
                        .with_provider(cfg.provider.as_str())
                        .with_model(&cfg.model),
                    );
                    break;
                }
                res = stdout.read(&mut read_buf) => res,
            };

            let n = match read_result {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) => {
                    emitted_error = true;
                    let gw_err = GatewayClientError::new(
                        GatewayErrorCode::UpstreamError,
                        redact_secrets(&format!("Failed reading stdout: {err}"), &[]),
                    )
                    .with_provider(cfg.provider.as_str())
                    .with_model(&cfg.model);
                    let _ = tx.send(Ok(events.error(gw_err))).await;
                    break;
                }
            };

            let chunk = &read_buf[..n];
            let mut start = 0;
            while let Some(rel_nl) = chunk[start..].iter().position(|&b| b == b'\n') {
                let nl_idx = start + rel_nl;
                let piece = &chunk[start..nl_idx];
                if line_buf.len() + piece.len() > cfg.max_line_bytes {
                    emitted_error = true;
                    let gw_err = GatewayClientError::new(
                        GatewayErrorCode::UpstreamError,
                        format!(
                            "\"{}\" stdout line exceeded maximum allowed size ({} bytes)",
                            cfg.binary, cfg.max_line_bytes
                        ),
                    )
                    .with_provider(cfg.provider.as_str())
                    .with_model(&cfg.model);
                    let _ = tx.send(Ok(events.error(gw_err))).await;
                    break;
                }
                line_buf.extend_from_slice(piece);
                let raw_line = std::mem::take(&mut line_buf);
                let trimmed_bytes = raw_line.strip_suffix(b"\r").unwrap_or(&raw_line);
                let line = String::from_utf8_lossy(trimmed_bytes);

                let mut state = LineProcessorState {
                    binary: &cfg.binary,
                    provider: cfg.provider,
                    model: &cfg.model,
                    events: &events,
                    ttft_ms: &mut ttft_ms,
                    usage: &mut usage,
                    finish_reason: &mut finish_reason,
                };
                let (evts, is_err) = process_cli_line(&line, &mut state);
                for ev in evts {
                    if tx.send(Ok(ev)).await.is_err() {
                        terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
                        return;
                    }
                }
                if is_err {
                    emitted_error = true;
                    break;
                }
                start = nl_idx + 1;
            }

            if emitted_error {
                break;
            }

            let remainder = &chunk[start..];
            if !remainder.is_empty() {
                if line_buf.len() + remainder.len() > cfg.max_line_bytes {
                    emitted_error = true;
                    let gw_err = GatewayClientError::new(
                        GatewayErrorCode::UpstreamError,
                        format!(
                            "\"{}\" stdout line exceeded maximum allowed size ({} bytes)",
                            cfg.binary, cfg.max_line_bytes
                        ),
                    )
                    .with_provider(cfg.provider.as_str())
                    .with_model(&cfg.model);
                    let _ = tx.send(Ok(events.error(gw_err))).await;
                    break;
                }
                line_buf.extend_from_slice(remainder);
            }
        }

        if let Some(cancel_err) = cancelled_reason {
            terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
            let _ = tx.send(Ok(events.error(cancel_err))).await;
            return;
        }

        if emitted_error {
            terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
            return;
        }

        if !line_buf.is_empty() {
            let trimmed_bytes = line_buf.strip_suffix(b"\r").unwrap_or(&line_buf);
            let line = String::from_utf8_lossy(trimmed_bytes);
            let mut state = LineProcessorState {
                binary: &cfg.binary,
                provider: cfg.provider,
                model: &cfg.model,
                events: &events,
                ttft_ms: &mut ttft_ms,
                usage: &mut usage,
                finish_reason: &mut finish_reason,
            };
            let (evts, is_err) = process_cli_line(&line, &mut state);
            for ev in evts {
                if tx.send(Ok(ev)).await.is_err() {
                    terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
                    return;
                }
            }
            if is_err {
                terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
                return;
            }
        }

        let status = tokio::select! {
            biased;
            _ = user_cancel.cancelled() => {
                terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
                let err = GatewayClientError::new(GatewayErrorCode::Cancelled, "Request cancelled")
                    .with_provider(cfg.provider.as_str())
                    .with_model(&cfg.model);
                let _ = tx.send(Ok(events.error(err))).await;
                return;
            }
            _ = internal_cancel.cancelled() => {
                terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
                return;
            }
            _ = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                terminate_child_process_group(&mut child, cfg.kill_grace_ms).await;
                let err = GatewayClientError::new(
                    GatewayErrorCode::Timeout,
                    format!("Request timed out after {}ms", cfg.timeout_ms.unwrap_or(0)),
                )
                .with_provider(cfg.provider.as_str())
                .with_model(&cfg.model);
                let _ = tx.send(Ok(events.error(err))).await;
                return;
            }
            res = child.wait() => res,
        };

        let stderr_text = match stderr_handle {
            Some(handle) => handle.await.unwrap_or_default(),
            None => String::new(),
        };

        match status {
            Ok(exit_status) if exit_status.success() => {
                let timing = TimingMetrics {
                    started_at_ms: events.started_at_ms(),
                    ttft_ms,
                    duration_ms: events.elapsed_ms(),
                };
                let _ = tx
                    .send(Ok(events.done(finish_reason, Some(usage), Some(timing))))
                    .await;
            }
            Ok(exit_status) => {
                let cleaned_stderr = redact_secrets(stderr_text.trim(), &[]);
                let msg = if cleaned_stderr.is_empty() {
                    format!(
                        "\"{}\" exited with code {:?}",
                        cfg.binary,
                        exit_status.code()
                    )
                } else {
                    cleaned_stderr
                };
                let ctx = ErrorContext {
                    provider: Some(cfg.provider.as_str()),
                    model: Some(&cfg.model),
                    fallback_code: Some(GatewayErrorCode::UpstreamError),
                    secrets: &[],
                };
                let _ = tx
                    .send(Ok(events.error(normalize_error_message(None, &msg, &ctx))))
                    .await;
            }
            Err(err) => {
                let msg = redact_secrets(
                    &format!("Failed waiting for \"{}\": {err}", cfg.binary),
                    &[],
                );
                let gw_err = GatewayClientError::new(GatewayErrorCode::ProviderUnavailable, msg)
                    .with_provider(cfg.provider.as_str())
                    .with_model(&cfg.model);
                let _ = tx.send(Ok(events.error(gw_err))).await;
            }
        }
    });

    EventStream::from_receiver(rx, Some(cancel_for_stream))
}
