//! Adapter connecting `gateway-voice` to `gateway-metering` and `gateway-server` policy.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_util::FutureExt;
use gateway_core::{
    ConfigError, ProviderKind, RequestAttribution, Track, VoiceConfig as CoreVoiceConfig,
    VoiceLimitsConfig as CoreVoiceLimitsConfig, VoiceRouteConfig as CoreVoiceRouteConfig,
};
use gateway_metering::{
    AppPolicy, Attribution, Bill, Caps, Meter, MeteringError, Modality, Outcome, Refusal, Turn,
    TurnReport, TurnRequest, Usage,
};
use gateway_transcripts::{
    RawCapture, TranscriptDialect, TranscriptModality, TranscriptRecorder, TranscriptUsage,
};
use gateway_voice::{
    VoiceBill, VoiceBudgetGuard, VoiceBudgetSession, VoiceConfig, VoiceGateway, VoiceLimits,
    VoiceModality, VoiceRefusal, VoiceReport, VoiceRequest, VoiceRoute, VoiceUsage,
};
use tokio_util::sync::CancellationToken;

use crate::{AppState, AuthenticatedApp};

/// Assigned when neither session nor agent attribution is supplied, matching `proxy_routes.rs`
/// so the runaway circuit breaker always tracks the scope.
const DEFAULT_SESSION_NAME: &str = "default";

/// Adapts `gateway-metering`'s [`Meter`] to `gateway-voice`'s [`VoiceBudgetGuard`].
///
/// Enforces policy parity with `gateway-server`'s text proxy routes:
/// - Global `allowed_providers`
/// - Global `deny_by_default_models` (deprecated, superseded by per-app `model_policy_mode`)
/// - Per-app `allowed_models`, `daily_token_cap`, and `daily_usd_micros_cap` from
///   [`AuthenticatedApp`] in the request extensions.
pub struct MeteringVoiceBudgetGuard {
    meter: Meter,
    allowed_providers: Vec<ProviderKind>,
    deny_by_default_models: bool,
    shutdown: CancellationToken,
    transcripts: Option<TranscriptRecorder>,
}

impl MeteringVoiceBudgetGuard {
    pub fn new(
        meter: Meter,
        allowed_providers: Vec<ProviderKind>,
        deny_by_default_models: bool,
        shutdown: CancellationToken,
    ) -> Self {
        Self {
            meter,
            allowed_providers,
            deny_by_default_models,
            shutdown,
            transcripts: None,
        }
    }

    pub fn with_transcripts(mut self, transcripts: TranscriptRecorder) -> Self {
        self.transcripts = Some(transcripts);
        self
    }

    pub fn from_state(state: &AppState) -> Self {
        Self::new(
            state.meter.clone(),
            state.allowed_providers.clone(),
            state.deny_by_default_models,
            state.stream_cancel.clone(),
        )
        .with_transcripts(state.transcripts.clone())
    }
}

#[async_trait]
impl VoiceBudgetGuard for MeteringVoiceBudgetGuard {
    async fn open(
        &self,
        request: VoiceRequest<'_>,
    ) -> Result<Box<dyn VoiceBudgetSession>, VoiceRefusal> {
        let Some(app) = request.extensions.get::<AuthenticatedApp>() else {
            return Err(VoiceRefusal::Refused {
                code: "unauthorized",
                message: "the request has no authenticated app".to_string(),
                retry_after_secs: None,
            });
        };

        let mut request_attribution = request.attribution.clone();
        if request_attribution.session.is_none() && request_attribution.agent.is_none() {
            request_attribution.session = Some(DEFAULT_SESSION_NAME.to_string());
        }

        let policy = AppPolicy {
            model_policy_mode: app.model_policy_mode,
            allowed_models: app.allowed_models.clone(),
            allowed_providers: self.allowed_providers.clone(),
            deny_by_default: self.deny_by_default_models,
            daily: Caps {
                usd_micros: app.daily_usd_micros_cap,
                tokens: app.daily_token_cap,
            },
            request: Caps::default(),
        };

        let attribution_for_transcript = request_attribution.clone();
        let mut attribution = Attribution::new(
            request_attribution,
            request.provider,
            request.model.to_string(),
            voice_modality_to_metering(request.modality),
            Track::DirectHttp,
        );
        attribution.account_id = Some(request.upstream.to_string());

        let turn_req = TurnRequest {
            attribution,
            estimate: voice_usage_to_metering(request.estimate),
            fingerprint: None,
        };

        let now = Utc::now();
        let started_instant = Instant::now();
        match self.meter.admit(turn_req, &policy, now).await {
            Ok(turn) => Ok(Box::new(MeteringVoiceSession {
                turn: Some(turn),
                shutdown: self.shutdown.clone(),
                stopped: None,
                transcripts: self.transcripts.clone(),
                app_id: app.app_name.clone(),
                attribution: attribution_for_transcript,
                provider: request.provider,
                upstream: request.upstream.to_string(),
                model: request.model.to_string(),
                modality: request.modality,
                recorded_at: now,
                started_instant,
                raw_request_content_type: None,
                raw_request_body: None,
                raw_request_truncated: false,
                raw_response_content_type: None,
                raw_response_body: Vec::new(),
                raw_response_truncated: false,
                reserved_live_bytes: 0,
                realtime_segment_index: 0,
                realtime_segment_gap: false,
            })),
            Err(MeteringError::Refused(refusal)) => Err(refusal_to_voice(&refusal, now)),
            Err(MeteringError::Store(err)) => {
                tracing::error!(
                    app = %app.app_name,
                    %err,
                    "metering store error during voice admission"
                );
                Err(VoiceRefusal::Unavailable)
            }
        }
    }
}

/// Maximum raw response bytes buffered in memory for a single HTTP voice transcript capture (16 MiB, H3).
const MAX_VOICE_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
/// Flush threshold for long-running Realtime WebSocket sessions (2 MiB, R3-1).
/// Emitting segmented transcript records keeps per-session memory small and prevents truncating
/// hour-long Realtime sessions at 16 MiB.
const REALTIME_SEGMENT_FLUSH_BYTES: usize = 2 * 1024 * 1024;

fn random_voice_capture_suffix() -> String {
    let mut bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut bytes);
    hex::encode(bytes)
}

/// Active voice turn backed by a `gateway-metering` [`Turn`].
pub struct MeteringVoiceSession {
    turn: Option<Turn>,
    shutdown: CancellationToken,
    /// Latched only for terminal breaker trips so `Account::cover` can still retry a smaller
    /// frame amount after a `daily_cap_reached` refusal on the look-ahead reservation.
    stopped: Option<VoiceRefusal>,
    transcripts: Option<TranscriptRecorder>,
    app_id: String,
    attribution: RequestAttribution,
    provider: ProviderKind,
    upstream: String,
    model: String,
    modality: VoiceModality,
    recorded_at: DateTime<Utc>,
    started_instant: Instant,
    raw_request_content_type: Option<String>,
    raw_request_body: Option<Vec<u8>>,
    raw_request_truncated: bool,
    raw_response_content_type: Option<String>,
    raw_response_body: Vec<u8>,
    raw_response_truncated: bool,
    reserved_live_bytes: usize,
    realtime_segment_index: u32,
    realtime_segment_gap: bool,
}

impl MeteringVoiceSession {
    fn reserve_bytes(&mut self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        if let Some(ref recorder) = self.transcripts {
            if !recorder.try_reserve_live_bytes_for_app(&self.app_id, bytes) {
                return false;
            }
        }
        self.reserved_live_bytes = self.reserved_live_bytes.saturating_add(bytes);
        true
    }

    fn release_reserved_bytes(&mut self) {
        if self.reserved_live_bytes > 0 {
            if let Some(ref recorder) = self.transcripts {
                recorder.release_live_bytes_for_app(&self.app_id, self.reserved_live_bytes);
            }
            self.reserved_live_bytes = 0;
        }
    }

    /// Flushes buffered Realtime WebSocket frames as an ordered transcript segment and releases
    /// the reserved live-buffer bytes so long sessions never accumulate >2 MiB in memory (R3-1).
    fn maybe_flush_realtime_segment(&mut self) {
        if self.modality != VoiceModality::Realtime {
            return;
        }
        let req_len = self.raw_request_body.as_ref().map_or(0, Vec::len);
        let resp_len = self.raw_response_body.len();
        if req_len.saturating_add(resp_len) < REALTIME_SEGMENT_FLUSH_BYTES {
            return;
        }
        self.flush_realtime_segment_now();
    }

    /// Immediately flushes any buffered Realtime WebSocket frames as a segment and releases the
    /// session's reserved live-buffer bytes (R4-1). Returns `true` if a segment was flushed.
    fn flush_realtime_segment_now(&mut self) -> bool {
        if self.modality != VoiceModality::Realtime {
            return false;
        }
        let req_len = self.raw_request_body.as_ref().map_or(0, Vec::len);
        let resp_len = self.raw_response_body.len();
        if req_len == 0 && resp_len == 0 {
            return false;
        }
        let Some(recorder) = self.transcripts.clone() else {
            return false;
        };
        let Some(turn_id) = self.turn.as_ref().map(Turn::id) else {
            return false;
        };
        let seg_idx = self.realtime_segment_index;
        self.realtime_segment_index = self.realtime_segment_index.saturating_add(1);
        let req_body = self.raw_request_body.take();
        let resp_body = (!self.raw_response_body.is_empty())
            .then(|| std::mem::take(&mut self.raw_response_body));
        let had_gap = std::mem::take(&mut self.realtime_segment_gap);
        self.release_reserved_bytes();

        let mut raw_request_headers = BTreeMap::new();
        raw_request_headers.insert(
            "x-gateway-realtime-segment".to_string(),
            vec![seg_idx.to_string()],
        );
        raw_request_headers.insert(
            "x-gateway-realtime-segment-final".to_string(),
            vec!["false".to_string()],
        );
        if had_gap {
            raw_request_headers.insert(
                "x-gateway-transcript-segment-gap".to_string(),
                vec!["true".to_string()],
            );
        }
        let now = Utc::now();
        recorder.record_background(RawCapture {
            source_record_id: Some(format!(
                "voice:{turn_id}:seg-{seg_idx}:{}",
                random_voice_capture_suffix()
            )),
            usage_ledger_v2_id: Some(turn_id),
            recorded_at: now,
            completed_at: Some(now),
            app_id: self.app_id.clone(),
            project: self.attribution.project.clone(),
            issue_id: self.attribution.issue.clone(),
            agent_id: self.attribution.agent.clone(),
            session_id: self.attribution.session.clone(),
            provider: self.provider.as_str().to_string(),
            account_id: Some(self.upstream.clone()),
            model: self.model.clone(),
            requested_model: Some(self.model.clone()),
            modality: TranscriptModality::Realtime,
            track: Track::DirectHttp.as_str().to_string(),
            dialect: TranscriptDialect::VoiceRealtime,
            http_method: Some("GET".to_string()),
            request_path: Some("/v1/realtime".to_string()),
            request_query: None,
            status_code: Some(101),
            latency_ms: Some(self.started_instant.elapsed().as_millis() as i64),
            streaming: true,
            usage: TranscriptUsage::default(),
            raw_request_headers,
            raw_response_headers: BTreeMap::new(),
            raw_request_body: req_body,
            raw_request_content_type: self.raw_request_content_type.clone(),
            raw_response_body: resp_body,
            raw_response_content_type: self.raw_response_content_type.clone(),
        });
        true
    }

    /// Reserves `bytes` for a Realtime frame, flushing the current segment first to reclaim this
    /// session's held bytes on budget pressure before giving up on the frame (R4-1).
    fn reserve_realtime_bytes(&mut self, bytes: usize) -> bool {
        if self.reserve_bytes(bytes) {
            return true;
        }
        if self.flush_realtime_segment_now() && self.reserve_bytes(bytes) {
            return true;
        }
        false
    }
}

impl Drop for MeteringVoiceSession {
    fn drop(&mut self) {
        self.release_reserved_bytes();
    }
}

#[async_trait]
impl VoiceBudgetSession for MeteringVoiceSession {
    fn record_raw_request(&mut self, content_type: Option<&str>, body: &[u8]) {
        if let Some(ct) = content_type {
            self.raw_request_content_type = Some(ct.to_string());
        }
        let capped_len = body.len().min(MAX_VOICE_CAPTURE_BYTES);
        if body.len() > MAX_VOICE_CAPTURE_BYTES {
            self.raw_request_truncated = true;
            tracing::warn!(
                max_bytes = MAX_VOICE_CAPTURE_BYTES,
                "voice transcript request body exceeded capture cap; truncating"
            );
        }
        if self.reserve_bytes(capped_len) {
            self.raw_request_body = Some(body[..capped_len].to_vec());
        } else {
            self.raw_request_truncated = true;
            tracing::warn!(
                "voice transcript request body exceeded global capture budget; truncating"
            );
        }
    }

    fn record_raw_request_chunk(&mut self, content_type: Option<&str>, chunk: &[u8]) {
        if self.raw_request_content_type.is_none() {
            if let Some(ct) = content_type {
                self.raw_request_content_type = Some(ct.to_string());
            }
        }
        if self.modality == VoiceModality::Realtime {
            let take = chunk.len().min(MAX_VOICE_CAPTURE_BYTES);
            if take < chunk.len() {
                self.realtime_segment_gap = true;
                tracing::warn!(
                    max_bytes = MAX_VOICE_CAPTURE_BYTES,
                    "realtime transcript request frame exceeded capture cap; truncating frame"
                );
            }
            if take == 0 {
                return;
            }
            let current_len = self.raw_request_body.as_ref().map_or(0, Vec::len);
            if current_len.saturating_add(take) > MAX_VOICE_CAPTURE_BYTES {
                self.flush_realtime_segment_now();
            }
            if self.reserve_realtime_bytes(take) {
                self.raw_request_body
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(&chunk[..take]);
                self.maybe_flush_realtime_segment();
            } else {
                self.realtime_segment_gap = true;
                tracing::warn!(
                    "realtime transcript request frame exceeded live capture budget; recording gap and continuing"
                );
            }
            return;
        }
        if self.raw_request_truncated {
            return;
        }
        let current_len = self.raw_request_body.as_ref().map_or(0, Vec::len);
        let remaining = MAX_VOICE_CAPTURE_BYTES.saturating_sub(current_len);
        let take = chunk.len().min(remaining);
        if take < chunk.len() {
            self.raw_request_truncated = true;
            tracing::warn!(
                max_bytes = MAX_VOICE_CAPTURE_BYTES,
                "voice transcript request stream exceeded capture cap; truncating"
            );
        }
        if take > 0 {
            if self.reserve_bytes(take) {
                self.raw_request_body
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(&chunk[..take]);
            } else {
                self.raw_request_truncated = true;
                tracing::warn!(
                    "voice transcript request stream exceeded global capture budget; truncating"
                );
            }
        }
    }

    fn record_raw_response_chunk(&mut self, content_type: Option<&str>, chunk: &[u8]) {
        if self.raw_response_content_type.is_none() {
            if let Some(ct) = content_type {
                self.raw_response_content_type = Some(ct.to_string());
            }
        }
        if self.modality == VoiceModality::Realtime {
            let take = chunk.len().min(MAX_VOICE_CAPTURE_BYTES);
            if take < chunk.len() {
                self.realtime_segment_gap = true;
                tracing::warn!(
                    max_bytes = MAX_VOICE_CAPTURE_BYTES,
                    "realtime transcript response frame exceeded capture cap; truncating frame"
                );
            }
            if take == 0 {
                return;
            }
            if self.raw_response_body.len().saturating_add(take) > MAX_VOICE_CAPTURE_BYTES {
                self.flush_realtime_segment_now();
            }
            if self.reserve_realtime_bytes(take) {
                self.raw_response_body.extend_from_slice(&chunk[..take]);
                self.maybe_flush_realtime_segment();
            } else {
                self.realtime_segment_gap = true;
                tracing::warn!(
                    "realtime transcript response frame exceeded live capture budget; recording gap and continuing"
                );
            }
            return;
        }
        if self.raw_response_truncated {
            return;
        }
        let remaining = MAX_VOICE_CAPTURE_BYTES.saturating_sub(self.raw_response_body.len());
        let take = chunk.len().min(remaining);
        if take < chunk.len() {
            self.raw_response_truncated = true;
            tracing::warn!(
                max_bytes = MAX_VOICE_CAPTURE_BYTES,
                "voice transcript response body exceeded capture cap; truncating"
            );
        }
        if take > 0 {
            if self.reserve_bytes(take) {
                self.raw_response_body.extend_from_slice(&chunk[..take]);
            } else {
                self.raw_response_truncated = true;
                tracing::warn!(
                    "voice transcript response body exceeded global capture budget; truncating"
                );
            }
        }
    }

    async fn cover(&mut self, total: &VoiceUsage) -> Result<(), VoiceRefusal> {
        if let Some(refusal) = self.stopped() {
            return Err(refusal);
        }
        let now = Utc::now();
        let usage = voice_usage_to_metering(*total);
        let Some(turn) = self.turn.as_mut() else {
            return Err(VoiceRefusal::Unavailable);
        };
        match turn.cover(&usage, now).await {
            Ok(()) => Ok(()),
            Err(MeteringError::Refused(refusal)) => {
                let voice_refusal = refusal_to_voice(&refusal, now);
                if matches!(*refusal, Refusal::RunawayCircuitOpen { .. }) {
                    self.stopped = Some(voice_refusal.clone());
                }
                Err(voice_refusal)
            }
            Err(MeteringError::Store(err)) => {
                tracing::error!(turn_id = turn.id(), %err, "metering store error during voice cover");
                Err(VoiceRefusal::Unavailable)
            }
        }
    }

    fn stopped(&self) -> Option<VoiceRefusal> {
        if let Some(refusal) = &self.stopped {
            return Some(refusal.clone());
        }
        if let Some(turn) = self.turn.as_ref() {
            if turn.abort_token().is_cancelled() {
                if let Some(refusal) = turn.aborted().now_or_never() {
                    return Some(refusal_to_voice(&refusal, Utc::now()));
                }
                return Some(VoiceRefusal::Refused {
                    code: "runaway_circuit_open",
                    message: "the runaway breaker stopped this voice session".to_string(),
                    retry_after_secs: None,
                });
            }
        }
        if self.shutdown.is_cancelled() {
            return Some(VoiceRefusal::Refused {
                code: "server_shutting_down",
                message: "server is shutting down".to_string(),
                retry_after_secs: Some(0),
            });
        }
        None
    }

    async fn settle(mut self: Box<Self>, report: VoiceReport) {
        self.release_reserved_bytes();
        let Some(turn) = self.turn.take() else {
            return;
        };
        let turn_id = turn.id();
        let completed_at = Utc::now();
        let latency_ms = self.started_instant.elapsed().as_millis() as i64;
        let transcripts = self.transcripts.take();
        let voice_usage = match report.bill {
            VoiceBill::Usage(u) => TranscriptUsage {
                input_tokens: u.input_tokens as i64,
                output_tokens: u.output_tokens as i64,
                audio_input_ms: u.audio_input_ms as i64,
                audio_output_ms: u.audio_output_ms as i64,
                tts_characters: u.tts_characters as i64,
                ..TranscriptUsage::default()
            },
            VoiceBill::Nothing | VoiceBill::Unknown => TranscriptUsage::default(),
        };
        let status_code = report.status_code.map(i32::from);
        let turn_report = voice_report_to_metering(report);
        if let Err(err) = turn.settle(turn_report, completed_at).await {
            tracing::error!(turn_id, %err, "metering store error while settling voice session");
        }
        if let Some(recorder) = transcripts {
            let (modality, dialect, path) = match self.modality {
                VoiceModality::Speech => (
                    TranscriptModality::Tts,
                    TranscriptDialect::VoiceSpeech,
                    "/v1/audio/speech",
                ),
                VoiceModality::Transcription => (
                    TranscriptModality::Stt,
                    TranscriptDialect::VoiceTranscription,
                    "/v1/audio/transcriptions",
                ),
                VoiceModality::VoiceDesign => (
                    TranscriptModality::VoiceDesign,
                    TranscriptDialect::VoiceDesign,
                    "/v1/voice/design",
                ),
                VoiceModality::Realtime => (
                    TranscriptModality::Realtime,
                    TranscriptDialect::VoiceRealtime,
                    "/v1/realtime",
                ),
            };
            let mut raw_request_headers = BTreeMap::new();
            // M6: Voice HTTP handlers capture reconstructed JSON or uploaded audio bytes rather
            // than the raw wire multipart/HTTP request. Mark this explicitly for audit/replay.
            if self.raw_request_body.is_some() && self.modality != VoiceModality::Realtime {
                raw_request_headers.insert(
                    "x-gateway-raw-request-reconstructed".to_string(),
                    vec!["true".to_string()],
                );
            }
            if self.modality == VoiceModality::Realtime && self.realtime_segment_index > 0 {
                raw_request_headers.insert(
                    "x-gateway-realtime-segment".to_string(),
                    vec![self.realtime_segment_index.to_string()],
                );
                raw_request_headers.insert(
                    "x-gateway-realtime-segment-final".to_string(),
                    vec!["true".to_string()],
                );
            }
            if self.realtime_segment_gap {
                raw_request_headers.insert(
                    "x-gateway-transcript-segment-gap".to_string(),
                    vec!["true".to_string()],
                );
            }
            if self.raw_request_truncated {
                raw_request_headers.insert(
                    "x-gateway-transcript-request-truncated".to_string(),
                    vec!["true".to_string()],
                );
            }
            let mut raw_response_headers = BTreeMap::new();
            if self.raw_response_truncated {
                raw_response_headers.insert(
                    "x-gateway-transcript-response-truncated".to_string(),
                    vec!["true".to_string()],
                );
            }
            recorder.record_background(RawCapture {
                source_record_id: Some(format!(
                    "voice:{turn_id}:{}",
                    random_voice_capture_suffix()
                )),
                usage_ledger_v2_id: Some(turn_id),
                recorded_at: self.recorded_at,
                completed_at: Some(completed_at),
                app_id: std::mem::take(&mut self.app_id),
                project: self.attribution.project.take(),
                issue_id: self.attribution.issue.take(),
                agent_id: self.attribution.agent.take(),
                session_id: self.attribution.session.take(),
                provider: self.provider.as_str().to_string(),
                account_id: Some(std::mem::take(&mut self.upstream)),
                model: self.model.clone(),
                requested_model: Some(std::mem::take(&mut self.model)),
                modality,
                track: Track::DirectHttp.as_str().to_string(),
                dialect,
                http_method: Some(if self.modality == VoiceModality::Realtime {
                    "GET".to_string()
                } else {
                    "POST".to_string()
                }),
                request_path: Some(path.to_string()),
                request_query: None,
                status_code,
                latency_ms: Some(latency_ms),
                streaming: matches!(
                    self.modality,
                    VoiceModality::Speech | VoiceModality::Realtime
                ),
                usage: voice_usage,
                raw_request_headers,
                raw_response_headers,
                raw_request_body: self.raw_request_body.take(),
                raw_request_content_type: self.raw_request_content_type.take(),
                raw_response_body: (!self.raw_response_body.is_empty())
                    .then(|| std::mem::take(&mut self.raw_response_body)),
                raw_response_content_type: self.raw_response_content_type.take(),
            });
        }
    }
}

/// Converts `gateway_core::VoiceConfig` into `gateway_voice::VoiceConfig`.
pub fn to_voice_config(
    cfg: &CoreVoiceConfig,
    allow_local_upstreams_for_tests: bool,
) -> VoiceConfig {
    VoiceConfig {
        limits: to_voice_limits(&cfg.limits),
        routes: cfg.routes.iter().map(to_voice_route).collect(),
        public_headers: cfg.public_headers.clone(),
        allow_local_upstreams_for_tests,
    }
}

fn to_voice_limits(limits: &CoreVoiceLimitsConfig) -> VoiceLimits {
    VoiceLimits {
        max_request_bytes: limits.max_request_bytes,
        max_upload_bytes: limits.max_upload_bytes,
        max_response_bytes: limits.max_response_bytes,
        max_frame_bytes: limits.max_frame_bytes,
        max_message_bytes: limits.max_message_bytes,
        max_concurrent: limits.max_concurrent,
        max_concurrent_per_app: limits.max_concurrent_per_app,
        connect_timeout_secs: limits.connect_timeout_secs,
        response_timeout_secs: limits.response_timeout_secs,
        idle_timeout_secs: limits.idle_timeout_secs,
        request_timeout_secs: limits.request_timeout_secs,
        max_session_secs: limits.max_session_secs,
        max_messages_per_second: limits.max_messages_per_second,
        budget_step_secs: limits.budget_step_secs,
    }
}

fn to_voice_route(route: &CoreVoiceRouteConfig) -> VoiceRoute {
    VoiceRoute {
        models: route.models.clone(),
        upstream: route.upstream.clone(),
    }
}

/// Builds the [`VoiceGateway`] from [`AppState`] when `config.voice` is configured.
pub fn build_voice_gateway(state: &AppState) -> Result<Option<VoiceGateway>, ConfigError> {
    let Some(core_voice) = &state.config.voice else {
        return Ok(None);
    };
    let voice_config = to_voice_config(core_voice, state.config.allow_local_upstreams_for_tests);
    let guard = Arc::new(MeteringVoiceBudgetGuard::from_state(state));
    let gateway = VoiceGateway::new(
        voice_config,
        &state.config.upstreams,
        guard,
        state.drain.clone(),
        state.metrics.clone(),
    )?;
    Ok(Some(gateway))
}

fn voice_modality_to_metering(modality: VoiceModality) -> Modality {
    match modality {
        VoiceModality::Speech => Modality::Tts,
        VoiceModality::Transcription => Modality::Stt,
        VoiceModality::VoiceDesign => Modality::VoiceDesign,
        VoiceModality::Realtime => Modality::Realtime,
    }
}

pub(crate) fn voice_usage_to_metering(usage: VoiceUsage) -> Usage {
    Usage {
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        cache_read_tokens: usage.cache_read_tokens,
        cache_read_audio_tokens: usage.cache_read_audio_tokens,
        cache_write_tokens: 0,
        cache_write_long_tokens: 0,
        reasoning_tokens: usage.reasoning_tokens,
        tts_characters: usage.tts_characters,
        audio_input_ms: usage.audio_input_ms,
        audio_output_ms: usage.audio_output_ms,
        audio_input_tokens: usage.audio_input_tokens,
        audio_output_tokens: usage.audio_output_tokens,
        extra_usd_micros: 0,
    }
}

fn voice_report_to_metering(report: VoiceReport) -> TurnReport {
    let bill = match report.bill {
        VoiceBill::Usage(usage) => Bill::Usage(voice_usage_to_metering(usage)),
        VoiceBill::Nothing => Bill::Nothing,
        VoiceBill::Unknown => Bill::Unknown,
    };
    let outcome = match report.failed {
        Some(true) => Outcome::ClientFault,
        Some(false) => Outcome::Answered,
        None => Outcome::Unknown,
    };
    TurnReport {
        bill,
        status_code: report.status_code,
        outcome,
    }
}

fn refusal_to_voice(refusal: &Refusal, now: DateTime<Utc>) -> VoiceRefusal {
    VoiceRefusal::Refused {
        code: refusal.code(),
        message: refusal.to_string(),
        retry_after_secs: refusal.retry_after_secs(now),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Extensions;
    use gateway_core::RequestAttribution;
    use gateway_metering::{
        CapReached, CircuitBreaker, InMemoryMeteringStore, Measure, PriceCatalog, RunawayLimits,
    };

    #[test]
    fn converts_voice_usage_and_report_fields_faithfully() {
        let vu = VoiceUsage {
            input_tokens: 1,
            output_tokens: 2,
            cache_read_tokens: 3,
            cache_read_audio_tokens: 4,
            reasoning_tokens: 5,
            tts_characters: 6,
            audio_input_ms: 7,
            audio_output_ms: 8,
            audio_input_tokens: 9,
            audio_output_tokens: 10,
            input_bytes: 999,
            output_bytes: 888,
        };
        let mu = voice_usage_to_metering(vu);
        assert_eq!(mu.input_tokens, 1);
        assert_eq!(mu.output_tokens, 2);
        assert_eq!(mu.cache_read_tokens, 3);
        assert_eq!(mu.cache_read_audio_tokens, 4);
        assert_eq!(mu.reasoning_tokens, 5);
        assert_eq!(mu.tts_characters, 6);
        assert_eq!(mu.audio_input_ms, 7);
        assert_eq!(mu.audio_output_ms, 8);
        assert_eq!(mu.audio_input_tokens, 9);
        assert_eq!(mu.audio_output_tokens, 10);

        let report = voice_report_to_metering(VoiceReport {
            bill: VoiceBill::Usage(vu),
            status_code: Some(101),
            failed: Some(false),
        });
        assert_eq!(report.bill, Bill::Usage(mu));
        assert_eq!(report.status_code, Some(101));
        assert_eq!(report.outcome, Outcome::Answered);
    }

    #[test]
    fn converts_daily_cap_refusal_with_code_and_retry_after() {
        let now: DateTime<Utc> = "2026-12-25T16:59:00Z".parse().unwrap();
        let resets_at: DateTime<Utc> = "2026-12-25T17:00:00Z".parse().unwrap();
        let refusal = Refusal::DailyCapReached {
            reached: CapReached {
                measure: Measure::Tokens,
                cap: 100,
                used: 95,
                needed: 10,
            },
            resets_at,
        };
        let voice_refusal = refusal_to_voice(&refusal, now);
        assert_eq!(
            voice_refusal,
            VoiceRefusal::Refused {
                code: "daily_cap_reached",
                message: refusal.to_string(),
                retry_after_secs: Some(60),
            }
        );
    }

    #[tokio::test]
    async fn open_rejects_missing_authenticated_app_extension() {
        let store = Arc::new(InMemoryMeteringStore::new());
        let breaker = CircuitBreaker::new(store.clone(), RunawayLimits::default());
        let meter = Meter::new(PriceCatalog::default(), store, breaker);
        let guard =
            MeteringVoiceBudgetGuard::new(meter, Vec::new(), false, CancellationToken::new());
        let attr = RequestAttribution::from_raw_headers("voice-app", None, None, None, None)
            .expect("valid attribution");
        let ext = Extensions::new();
        let req = VoiceRequest {
            attribution: &attr,
            extensions: &ext,
            provider: ProviderKind::OpenAi,
            upstream: "openai",
            model: "gpt-realtime-1",
            modality: VoiceModality::Realtime,
            estimate: VoiceUsage {
                audio_input_tokens: 1,
                ..VoiceUsage::default()
            },
        };
        let err = match guard.open(req).await {
            Ok(_) => panic!("expected missing AuthenticatedApp to fail"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            VoiceRefusal::Refused {
                code: "unauthorized",
                ..
            }
        ));
    }
}
