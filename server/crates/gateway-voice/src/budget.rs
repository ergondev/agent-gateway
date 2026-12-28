//! The seam between the voice gateway and the code that counts money.
//!
//! The gateway measures what a request uses. A [`VoiceBudgetGuard`] knows the caps and the runaway
//! breaker, and decides. The gateway has no default guard, so nobody can run it without one.

use std::future::Future;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::Extensions;
use gateway_core::{ProviderKind, RequestAttribution};
use thiserror::Error;
use tokio::time::{timeout, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VoiceModality {
    Speech,
    Transcription,
    VoiceDesign,
    Realtime,
}

impl VoiceModality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Speech => "tts",
            Self::Transcription => "stt",
            Self::VoiceDesign => "voice_design",
            Self::Realtime => "realtime",
        }
    }
}

/// What a request or a live session used, counted from its start.
///
/// Each token is in one field only. Milliseconds and tokens of the same audio are two measures of
/// one thing, so both can be set, and a price must use one of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VoiceUsage {
    /// Text and image tokens that did not come from a cache.
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Text and image tokens that the provider read from its cache.
    pub cache_read_tokens: u64,
    pub cache_read_audio_tokens: u64,
    pub reasoning_tokens: u64,
    pub tts_characters: u64,
    pub audio_input_ms: u64,
    pub audio_output_ms: u64,
    pub audio_input_tokens: u64,
    pub audio_output_tokens: u64,
    /// Payload bytes from the client. No provider bills bytes, so they never need more budget.
    pub input_bytes: u64,
    /// Payload bytes from the upstream.
    pub output_bytes: u64,
}

/// The fields before the byte counts.
const BILLABLE: usize = 10;

/// What one second of speech can add to a session: 15 characters or 5 text tokens, and its audio.
const ONE_SECOND: [u64; 12] = [5, 5, 0, 0, 0, 15, 1_000, 1_000, 25, 25, 0, 0];

impl VoiceUsage {
    fn to_array(self) -> [u64; 12] {
        [
            self.input_tokens,
            self.output_tokens,
            self.cache_read_tokens,
            self.cache_read_audio_tokens,
            self.reasoning_tokens,
            self.tts_characters,
            self.audio_input_ms,
            self.audio_output_ms,
            self.audio_input_tokens,
            self.audio_output_tokens,
            self.input_bytes,
            self.output_bytes,
        ]
    }

    fn from_array(values: [u64; 12]) -> Self {
        let [input_tokens, output_tokens, cache_read_tokens, cache_read_audio_tokens, reasoning_tokens, tts_characters, audio_input_ms, audio_output_ms, audio_input_tokens, audio_output_tokens, input_bytes, output_bytes] =
            values;
        Self {
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_read_audio_tokens,
            reasoning_tokens,
            tts_characters,
            audio_input_ms,
            audio_output_ms,
            audio_input_tokens,
            audio_output_tokens,
            input_bytes,
            output_bytes,
        }
    }

    pub(crate) fn plus(self, other: Self) -> Self {
        let mut sum = self.to_array();
        for (total, value) in sum.iter_mut().zip(other.to_array()) {
            *total = total.saturating_add(value);
        }
        Self::from_array(sum)
    }

    pub(crate) fn minus(self, other: Self) -> Self {
        let mut rest = self.to_array();
        for (total, value) in rest.iter_mut().zip(other.to_array()) {
            *total = total.saturating_sub(value);
        }
        Self::from_array(rest)
    }

    fn fits(self, approved: Self) -> bool {
        self.to_array()
            .iter()
            .zip(approved.to_array())
            .take(BILLABLE)
            .all(|(needed, approved)| *needed <= approved)
    }

    pub(crate) fn costs_the_same(self, other: Self) -> bool {
        self.fits(other) && other.fits(self)
    }

    /// Adds some seconds of speech to each quantity that the session uses.
    pub(crate) fn ahead(self, seconds: u64) -> Self {
        let mut ahead = self.to_array();
        for (value, rate) in ahead.iter_mut().zip(ONE_SECOND) {
            if *value > 0 {
                *value = value.saturating_add(rate.saturating_mul(seconds));
            }
        }
        Self::from_array(ahead)
    }
}

/// A request that asks for a budget.
#[derive(Debug, Clone, Copy)]
pub struct VoiceRequest<'a> {
    pub attribution: &'a RequestAttribution,
    /// The extensions of the HTTP request. App authentication puts the model list and the caps of
    /// the app there.
    pub extensions: &'a Extensions,
    pub provider: ProviderKind,
    /// The name of the upstream in the gateway configuration.
    pub upstream: &'a str,
    pub model: &'a str,
    pub modality: VoiceModality,
    /// What the gateway knows before the request starts.
    pub estimate: VoiceUsage,
}

/// Why a request may not start, or must stop.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VoiceRefusal {
    #[error("{message}")]
    Refused {
        /// A word such as `daily_cap_reached`. Clients see it as the close reason of a WebSocket.
        code: &'static str,
        message: String,
        /// Set when the same request can succeed later.
        retry_after_secs: Option<u64>,
    },
    /// The store did not answer. Nothing would count the use, so the request cannot continue.
    #[error("the budget of the app is not available")]
    Unavailable,
}

/// What the provider bills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceBill {
    Usage(VoiceUsage),
    /// The provider refused the request, or never got it.
    Nothing,
    /// The answer did not arrive, and the provider can have done the work.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceReport {
    pub bill: VoiceBill,
    pub status_code: Option<u16>,
    /// Whether the client caused a failure. `None` when the result says nothing about the client.
    pub failed: Option<bool>,
}

/// Admits voice requests under the caps of their app.
///
/// The gateway waits for each call for `connect_timeout_secs` at most. After that,
/// `open` and `cover` count as [`VoiceRefusal::Unavailable`], and [`VoiceBudgetSession::settle`]
/// continues without the request. So a store that hangs cannot keep a session, a slot or the drain.
#[async_trait]
pub trait VoiceBudgetGuard: Send + Sync {
    /// Checks the model, the caps and the breaker, before the gateway contacts the provider.
    async fn open(
        &self,
        request: VoiceRequest<'_>,
    ) -> Result<Box<dyn VoiceBudgetSession>, VoiceRefusal>;
}

/// The budget of one running request or live session.
///
/// A session that is dropped without [`VoiceBudgetSession::settle`] lost its client before the
/// provider answered. The guard decides what it pays.
#[async_trait]
pub trait VoiceBudgetSession: Send {
    /// Makes sure that the session may use this much in total, counted from its start.
    ///
    /// The gateway calls this before it forwards the frame that needs the budget. It asks for some
    /// seconds ahead, so that not every frame needs a call. It also calls at a fixed interval, so
    /// that the guard can stop a quiet session.
    ///
    /// When the session ends during this call, the gateway drops the future and settles.
    async fn cover(&mut self, total: &VoiceUsage) -> Result<(), VoiceRefusal>;

    /// Why the session must stop now, for example because the runaway breaker tripped.
    ///
    /// The gateway asks before each frame and each second, so this must not wait.
    fn stopped(&self) -> Option<VoiceRefusal>;

    /// Optional hook to capture the raw request payload for forever transcript storage.
    fn record_raw_request(&mut self, _content_type: Option<&str>, _body: &[u8]) {}

    /// Optional hook to append a raw request chunk (used by realtime WebSocket relays).
    fn record_raw_request_chunk(&mut self, _content_type: Option<&str>, _chunk: &[u8]) {}

    /// Optional hook to capture raw response chunks for forever transcript storage.
    fn record_raw_response_chunk(&mut self, _content_type: Option<&str>, _chunk: &[u8]) {}

    /// Records the real use. It can be more than a cap, because the money is spent.
    ///
    /// The gateway calls this once, and does not know if it worked. So the implementation must:
    ///
    /// - Retry until the store has the report. The gateway never cancels this future. After
    ///   `connect_timeout_secs` it writes the report to the log and frees the slot of the request,
    ///   and the future continues in a task of its own.
    /// - Permit new requests of the app while this waits. Until it ends, the store has only the
    ///   budget that `open` and `cover` approved. Count that against the caps.
    /// - Keep that approved budget in the store, not only in memory. The process can stop before
    ///   this ends, and then the approved budget is all that is left to charge.
    async fn settle(self: Box<Self>, report: VoiceReport);
}

/// A budget session, with the part of the budget that is already approved.
pub(crate) struct Account {
    session: Box<dyn VoiceBudgetSession>,
    approved: VoiceUsage,
    step_secs: u64,
    /// Longest wait for an answer of the guard.
    limit: Duration,
}

/// Waits for the budget guard. No answer is a refusal, because nothing would count the use.
pub(crate) async fn answer<T>(
    limit: Duration,
    question: impl Future<Output = Result<T, VoiceRefusal>>,
) -> Result<T, VoiceRefusal> {
    timeout(limit, question)
        .await
        .unwrap_or(Err(VoiceRefusal::Unavailable))
}

impl Account {
    pub(crate) fn new(
        session: Box<dyn VoiceBudgetSession>,
        estimate: VoiceUsage,
        step_secs: u64,
        limit: Duration,
    ) -> Self {
        Self {
            session,
            approved: estimate,
            step_secs,
            limit,
        }
    }

    pub(crate) fn stopped(&self) -> Option<VoiceRefusal> {
        self.session.stopped()
    }

    pub(crate) async fn cover(&mut self, needed: VoiceUsage) -> Result<(), VoiceRefusal> {
        if let Some(refusal) = self.session.stopped() {
            return Err(refusal);
        }
        if needed.fits(self.approved) {
            return Ok(());
        }
        let ahead = needed.ahead(self.step_secs);
        self.approved = match answer(self.limit, self.session.cover(&ahead)).await {
            Ok(()) => ahead,
            // The seconds ahead do not fit into the cap. The frame itself still can.
            Err(VoiceRefusal::Refused { .. }) => {
                answer(self.limit, self.session.cover(&needed)).await?;
                needed
            }
            Err(unavailable) => return Err(unavailable),
        };
        Ok(())
    }

    /// Asks the guard again for a session that needs nothing more.
    pub(crate) async fn recheck(&mut self) -> Result<(), VoiceRefusal> {
        match self.session.stopped() {
            Some(refusal) => Err(refusal),
            None => answer(self.limit, self.session.cover(&self.approved)).await,
        }
    }

    pub(crate) fn record_raw_request(&mut self, content_type: Option<&str>, body: &[u8]) {
        self.session.record_raw_request(content_type, body);
    }

    pub(crate) fn record_raw_request_chunk(&mut self, content_type: Option<&str>, chunk: &[u8]) {
        self.session.record_raw_request_chunk(content_type, chunk);
    }

    pub(crate) fn record_raw_response_chunk(&mut self, content_type: Option<&str>, chunk: &[u8]) {
        self.session.record_raw_response_chunk(content_type, chunk);
    }

    pub(crate) async fn settle(self, report: VoiceReport) {
        let started = Instant::now();
        let mut settlement = tokio::spawn(self.session.settle(report));
        let ended = match timeout(self.limit, &mut settlement).await {
            Ok(ended) => ended,
            Err(_) => {
                tracing::error!(?report, "the budget guard is slow to settle, and continues");
                tokio::spawn(async move {
                    let ended = settlement.await;
                    let seconds = started.elapsed().as_secs();
                    log_settlement(ended.is_ok(), report, seconds);
                });
                return;
            }
        };
        if ended.is_err() {
            log_settlement(false, report, started.elapsed().as_secs());
        }
    }
}

fn log_settlement(is_settled: bool, report: VoiceReport, seconds: u64) {
    if is_settled {
        tracing::info!(seconds, "a slow settlement ended");
    } else {
        tracing::error!(?report, seconds, "the budget guard lost a report");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrays_keep_every_field() {
        let values = std::array::from_fn(|at| at as u64 + 1);
        assert_eq!(VoiceUsage::from_array(values).to_array(), values);
    }

    #[test]
    fn bytes_never_need_more_budget() {
        let usage = VoiceUsage {
            input_bytes: 10,
            output_bytes: 10,
            ..VoiceUsage::default()
        };
        assert!(usage.fits(VoiceUsage::default()));
        assert!(!VoiceUsage {
            audio_output_tokens: 1,
            ..usage
        }
        .fits(usage));
    }

    #[test]
    fn only_quantities_in_use_get_seconds_ahead() {
        let usage = VoiceUsage {
            tts_characters: 1,
            cache_read_tokens: 7,
            ..VoiceUsage::default()
        };
        let ahead = VoiceUsage {
            tts_characters: 31,
            ..usage
        };
        assert_eq!(usage.ahead(2), ahead);
    }
}
