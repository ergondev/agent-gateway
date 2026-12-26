//! Adapter connecting `gateway-voice` to `gateway-metering` and `gateway-server` policy.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_util::FutureExt;
use gateway_core::{
    ConfigError, ProviderKind, Track, VoiceConfig as CoreVoiceConfig,
    VoiceLimitsConfig as CoreVoiceLimitsConfig, VoiceRouteConfig as CoreVoiceRouteConfig,
};
use gateway_metering::{
    AppPolicy, Attribution, Bill, Caps, Meter, MeteringError, Modality, Outcome, Refusal, Turn,
    TurnReport, TurnRequest, Usage,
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
        }
    }

    pub fn from_state(state: &AppState) -> Self {
        Self::new(
            state.meter.clone(),
            state.allowed_providers.clone(),
            state.deny_by_default_models,
            state.stream_cancel.clone(),
        )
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
        match self.meter.admit(turn_req, &policy, now).await {
            Ok(turn) => Ok(Box::new(MeteringVoiceSession {
                turn,
                shutdown: self.shutdown.clone(),
                stopped: None,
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

/// Active voice turn backed by a `gateway-metering` [`Turn`].
pub struct MeteringVoiceSession {
    turn: Turn,
    shutdown: CancellationToken,
    /// Latched only for terminal breaker trips so `Account::cover` can still retry a smaller
    /// frame amount after a `daily_cap_reached` refusal on the look-ahead reservation.
    stopped: Option<VoiceRefusal>,
}

#[async_trait]
impl VoiceBudgetSession for MeteringVoiceSession {
    async fn cover(&mut self, total: &VoiceUsage) -> Result<(), VoiceRefusal> {
        if let Some(refusal) = self.stopped() {
            return Err(refusal);
        }
        let now = Utc::now();
        let usage = voice_usage_to_metering(*total);
        match self.turn.cover(&usage, now).await {
            Ok(()) => Ok(()),
            Err(MeteringError::Refused(refusal)) => {
                let voice_refusal = refusal_to_voice(&refusal, now);
                if matches!(*refusal, Refusal::RunawayCircuitOpen { .. }) {
                    self.stopped = Some(voice_refusal.clone());
                }
                Err(voice_refusal)
            }
            Err(MeteringError::Store(err)) => {
                tracing::error!(turn_id = self.turn.id(), %err, "metering store error during voice cover");
                Err(VoiceRefusal::Unavailable)
            }
        }
    }

    fn stopped(&self) -> Option<VoiceRefusal> {
        if let Some(refusal) = &self.stopped {
            return Some(refusal.clone());
        }
        if self.turn.abort_token().is_cancelled() {
            if let Some(refusal) = self.turn.aborted().now_or_never() {
                return Some(refusal_to_voice(&refusal, Utc::now()));
            }
            return Some(VoiceRefusal::Refused {
                code: "runaway_circuit_open",
                message: "the runaway breaker stopped this voice session".to_string(),
                retry_after_secs: None,
            });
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

    async fn settle(self: Box<Self>, report: VoiceReport) {
        let turn_id = self.turn.id();
        let turn_report = voice_report_to_metering(report);
        if let Err(err) = self.turn.settle(turn_report, Utc::now()).await {
            tracing::error!(turn_id, %err, "metering store error while settling voice session");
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
