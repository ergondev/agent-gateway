use std::pin::Pin;
use std::task::{Context, Poll};

use futures_core::Stream;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::contract::{
    AuthMode, Clock, FinishReason, PartialUsageMetrics, ProviderId, TimingMetrics, ToolCall,
    UsageMetrics,
};
use crate::errors::GatewayClientError;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartEvent {
    pub timestamp_ms: u64,
    pub elapsed_ms: u64,
    pub provider: ProviderId,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<AuthMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThinkingDeltaEvent {
    pub timestamp_ms: u64,
    pub elapsed_ms: u64,
    pub provider: ProviderId,
    pub model: String,
    pub delta: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextDeltaEvent {
    pub timestamp_ms: u64,
    pub elapsed_ms: u64,
    pub provider: ProviderId,
    pub model: String,
    pub delta: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallDeltaEvent {
    pub timestamp_ms: u64,
    pub elapsed_ms: u64,
    pub provider: ProviderId,
    pub model: String,
    pub index: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub arguments_delta: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallEvent {
    pub timestamp_ms: u64,
    pub elapsed_ms: u64,
    pub provider: ProviderId,
    pub model: String,
    pub tool_call: ToolCall,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageEvent {
    pub timestamp_ms: u64,
    pub elapsed_ms: u64,
    pub provider: ProviderId,
    pub model: String,
    pub usage: PartialUsageMetrics,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoneEvent {
    pub timestamp_ms: u64,
    pub elapsed_ms: u64,
    pub provider: ProviderId,
    pub model: String,
    pub finish_reason: FinishReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<TimingMetrics>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorEvent {
    pub timestamp_ms: u64,
    pub elapsed_ms: u64,
    pub provider: ProviderId,
    pub model: String,
    pub error: GatewayClientError,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamEvent {
    Start(StartEvent),
    ThinkingDelta(ThinkingDeltaEvent),
    TextDelta(TextDeltaEvent),
    ToolCallDelta(ToolCallDeltaEvent),
    ToolCall(ToolCallEvent),
    Usage(UsageEvent),
    Done(DoneEvent),
    Error(ErrorEvent),
}

pub struct EventFactory {
    provider: ProviderId,
    model: String,
    clock: Clock,
    started_at_ms: u64,
}

impl EventFactory {
    pub fn new(provider: ProviderId, model: impl Into<String>, clock: Clock) -> Self {
        let started_at_ms = clock();
        Self {
            provider,
            model: model.into(),
            clock,
            started_at_ms,
        }
    }

    pub fn started_at_ms(&self) -> u64 {
        self.started_at_ms
    }

    pub fn elapsed_ms(&self) -> u64 {
        (self.clock)().saturating_sub(self.started_at_ms)
    }

    fn timestamps(&self) -> (u64, u64) {
        let now = (self.clock)();
        (now, now.saturating_sub(self.started_at_ms))
    }

    pub fn start(&self, auth_mode: Option<AuthMode>, request_id: Option<String>) -> StreamEvent {
        let (timestamp_ms, elapsed_ms) = self.timestamps();
        StreamEvent::Start(StartEvent {
            timestamp_ms,
            elapsed_ms,
            provider: self.provider,
            model: self.model.clone(),
            auth_mode,
            request_id,
        })
    }

    pub fn thinking_delta(&self, delta: impl Into<String>, index: Option<u64>) -> StreamEvent {
        let (timestamp_ms, elapsed_ms) = self.timestamps();
        StreamEvent::ThinkingDelta(ThinkingDeltaEvent {
            timestamp_ms,
            elapsed_ms,
            provider: self.provider,
            model: self.model.clone(),
            delta: delta.into(),
            index,
        })
    }

    pub fn text_delta(&self, delta: impl Into<String>, index: Option<u64>) -> StreamEvent {
        let (timestamp_ms, elapsed_ms) = self.timestamps();
        StreamEvent::TextDelta(TextDeltaEvent {
            timestamp_ms,
            elapsed_ms,
            provider: self.provider,
            model: self.model.clone(),
            delta: delta.into(),
            index,
        })
    }

    pub fn tool_call_delta(
        &self,
        index: u64,
        id: Option<String>,
        name: Option<String>,
        arguments_delta: impl Into<String>,
    ) -> StreamEvent {
        let (timestamp_ms, elapsed_ms) = self.timestamps();
        StreamEvent::ToolCallDelta(ToolCallDeltaEvent {
            timestamp_ms,
            elapsed_ms,
            provider: self.provider,
            model: self.model.clone(),
            index,
            id,
            name,
            arguments_delta: arguments_delta.into(),
        })
    }

    pub fn tool_call(&self, tool_call: ToolCall, index: Option<u64>) -> StreamEvent {
        let (timestamp_ms, elapsed_ms) = self.timestamps();
        StreamEvent::ToolCall(ToolCallEvent {
            timestamp_ms,
            elapsed_ms,
            provider: self.provider,
            model: self.model.clone(),
            tool_call,
            index,
        })
    }

    pub fn usage(&self, usage: PartialUsageMetrics) -> StreamEvent {
        let (timestamp_ms, elapsed_ms) = self.timestamps();
        StreamEvent::Usage(UsageEvent {
            timestamp_ms,
            elapsed_ms,
            provider: self.provider,
            model: self.model.clone(),
            usage,
        })
    }

    pub fn done(
        &self,
        finish_reason: FinishReason,
        usage: Option<UsageMetrics>,
        timing: Option<TimingMetrics>,
    ) -> StreamEvent {
        let (timestamp_ms, elapsed_ms) = self.timestamps();
        StreamEvent::Done(DoneEvent {
            timestamp_ms,
            elapsed_ms,
            provider: self.provider,
            model: self.model.clone(),
            finish_reason,
            usage,
            timing,
        })
    }

    pub fn error(&self, error: GatewayClientError) -> StreamEvent {
        let (timestamp_ms, elapsed_ms) = self.timestamps();
        StreamEvent::Error(ErrorEvent {
            timestamp_ms,
            elapsed_ms,
            provider: self.provider,
            model: self.model.clone(),
            error,
        })
    }
}

/// Async stream of normalized `StreamEvent` items.
/// Dropping the stream automatically triggers its internal cancellation token.
pub struct EventStream {
    rx: mpsc::Receiver<Result<StreamEvent, GatewayClientError>>,
    cancel_on_drop: Option<CancellationToken>,
}

impl EventStream {
    pub fn from_receiver(
        rx: mpsc::Receiver<Result<StreamEvent, GatewayClientError>>,
        cancel_on_drop: Option<CancellationToken>,
    ) -> Self {
        Self { rx, cancel_on_drop }
    }

    pub fn from_events(events: Vec<StreamEvent>) -> Self {
        let cap = events.len().max(1);
        let (tx, rx) = mpsc::channel(cap);
        for event in events {
            let _ = tx.try_send(Ok(event));
        }
        Self {
            rx,
            cancel_on_drop: None,
        }
    }
}

impl Drop for EventStream {
    fn drop(&mut self) {
        if let Some(token) = &self.cancel_on_drop {
            token.cancel();
        }
    }
}

impl Stream for EventStream {
    type Item = Result<StreamEvent, GatewayClientError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}
