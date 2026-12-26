//! The voice routes, and what they share: admission, routing and concurrency limits.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{Extensions, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use gateway_core::{
    ConfigError, DrainController, DrainPhase, InflightGuard, MetricsRegistry, ProviderKind,
    RequestAttribution, Track, UpstreamConfig,
};

use crate::budget::{answer, Account, VoiceBudgetGuard, VoiceModality, VoiceRequest, VoiceUsage};
use crate::config::{invalid, VoiceConfig, VoiceLimits, VoiceRoute};
use crate::credentials::{check_headers, check_query};
use crate::error::{guard_code, VoiceError};
use crate::relay::{deepgram, elevenlabs, gemini, openai};
use crate::upstream::Upstream;
use crate::{design, speech, transcription};

/// The usage ledger accepts names up to this length.
const MAX_MODEL_LEN: usize = 2_048;

/// What a client asks for. Each operation needs an upstream that speaks its protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Speech,
    Transcription,
    VoiceDesign,
    OpenAiRealtime,
    GeminiLive,
    DeepgramListen,
    ElevenLabsStream,
}

impl Operation {
    const ALL: [Self; 7] = [
        Self::Speech,
        Self::Transcription,
        Self::VoiceDesign,
        Self::OpenAiRealtime,
        Self::GeminiLive,
        Self::DeepgramListen,
        Self::ElevenLabsStream,
    ];

    fn supports(self, provider: ProviderKind) -> bool {
        use ProviderKind::{Basalt, Deepgram, ElevenLabs, Gemini, LocalLlm, OpenAi};
        let openai = matches!(provider, OpenAi | LocalLlm | Basalt);
        match self {
            Self::Speech => openai || matches!(provider, Deepgram | ElevenLabs),
            Self::Transcription => openai || provider == Deepgram,
            Self::VoiceDesign | Self::ElevenLabsStream => provider == ElevenLabs,
            Self::OpenAiRealtime => openai,
            Self::GeminiLive => provider == Gemini,
            Self::DeepgramListen => provider == Deepgram,
        }
    }

    /// The smallest use of a live session. A session that starts has no use yet, but an app without
    /// budget for some seconds of it must get its refusal before the upgrade.
    pub(crate) fn first_use(self) -> VoiceUsage {
        let mut usage = VoiceUsage::default();
        match self.modality() {
            VoiceModality::Realtime => usage.audio_input_tokens = 1,
            VoiceModality::Transcription => usage.audio_input_ms = 1,
            VoiceModality::Speech | VoiceModality::VoiceDesign => usage.tts_characters = 1,
        }
        usage
    }

    pub(crate) fn modality(self) -> VoiceModality {
        match self {
            Self::Speech | Self::ElevenLabsStream => VoiceModality::Speech,
            Self::Transcription | Self::DeepgramListen => VoiceModality::Transcription,
            Self::VoiceDesign => VoiceModality::VoiceDesign,
            Self::OpenAiRealtime | Self::GeminiLive => VoiceModality::Realtime,
        }
    }
}

/// Serves voice and speech requests with paid API keys and self-hosted models.
#[derive(Clone)]
pub struct VoiceGateway {
    inner: Arc<Inner>,
}

struct Inner {
    limits: VoiceLimits,
    routes: Vec<(VoiceRoute, Arc<Upstream>)>,
    budget: Arc<dyn VoiceBudgetGuard>,
    drain: DrainController,
    metrics: Arc<MetricsRegistry>,
    /// Requests and sessions that run now, for each app.
    running: Mutex<HashMap<String, usize>>,
}

impl VoiceGateway {
    /// Checks the configuration. `upstreams` are those of the gateway configuration.
    pub fn new(
        config: VoiceConfig,
        upstreams: &[UpstreamConfig],
        budget: Arc<dyn VoiceBudgetGuard>,
        drain: DrainController,
        metrics: Arc<MetricsRegistry>,
    ) -> Result<Self, ConfigError> {
        config.limits.validate()?;
        let mut routes = Vec::new();
        for route in &config.routes {
            let field = "voice.routes.upstream";
            let name = &route.upstream;
            let upstream = upstreams
                .iter()
                .find(|upstream| upstream.name == *name)
                .ok_or_else(|| invalid(field, format!("upstream \"{name}\" does not exist")))?;
            if upstream.track != Track::DirectHttp {
                let message = format!("upstream \"{name}\" needs its official SDK or CLI");
                return Err(invalid(field, message));
            }
            if !Operation::ALL
                .iter()
                .any(|operation| operation.supports(upstream.provider))
            {
                return Err(invalid(
                    field,
                    format!("upstream \"{name}\" has no voice API"),
                ));
            }
            if upstream.enabled {
                let upstream = Upstream::new(upstream, &config)?;
                routes.push((route.clone(), Arc::new(upstream)));
            }
        }
        Ok(Self {
            inner: Arc::new(Inner {
                limits: config.limits,
                routes,
                budget,
                drain,
                metrics,
                running: Mutex::default(),
            }),
        })
    }

    /// The voice routes. Put them behind app authentication, which adds the
    /// [`RequestAttribution`] that they need.
    pub fn router(&self) -> Router {
        let limits = self.limits();
        let json_body = DefaultBodyLimit::max(limits.max_request_bytes);
        let upload = DefaultBodyLimit::max(limits.max_upload_bytes);
        Router::new()
            .route("/v1/audio/speech", post(speech::speech).layer(json_body))
            .route(
                "/v1/audio/transcriptions",
                post(transcription::transcribe).layer(upload),
            )
            .route("/v1/voice/design", post(design::design).layer(json_body))
            .route("/v1/realtime", get(openai::connect))
            .route(gemini::PATH, get(gemini::connect))
            .route("/v1/listen", get(deepgram::connect))
            .route(
                "/v1/text-to-speech/{voice_id}/stream-input",
                get(elevenlabs::connect),
            )
            .with_state(self.clone())
    }

    pub(crate) fn limits(&self) -> &VoiceLimits {
        &self.inner.limits
    }

    /// Live sessions stop when the process stops to wait for new requests.
    pub(crate) fn must_close_sessions(&self) -> bool {
        matches!(
            self.inner.drain.phase(),
            DrainPhase::DrainingInflight | DrainPhase::Stopped
        )
    }

    pub(crate) fn drain(&self) -> DrainController {
        self.inner.drain.clone()
    }

    /// Admits a short request. The process serves these until it stops to wait for them.
    pub(crate) fn admit(&self, request: &Request) -> Result<Caller, VoiceError> {
        self.admit_unless(self.must_close_sessions(), request)
    }

    /// Admits a live session. A process that is about to stop would cut it after some seconds.
    pub(crate) fn admit_session(&self, request: &Request) -> Result<Caller, VoiceError> {
        self.admit_unless(!self.inner.drain.is_ready(), request)
    }

    fn admit_unless(&self, draining: bool, request: &Request) -> Result<Caller, VoiceError> {
        let attribution = request
            .extensions()
            .get::<RequestAttribution>()
            .ok_or(VoiceError::Unauthenticated)?
            .clone();
        check_headers(request.headers())?;
        check_query(request.uri().query().unwrap_or_default())?;
        if draining {
            return Err(VoiceError::Draining {
                retry_after_secs: self.inner.drain.retry_after_secs(),
            });
        }
        Ok(Caller {
            slot: Slot::take(&self.inner, &attribution.app_name)?,
            inflight: self.inner.drain.acquire(),
            attribution,
            extensions: request.extensions().clone(),
            headers: request.headers().clone(),
        })
    }

    pub(crate) fn route(
        &self,
        operation: Operation,
        model: &str,
    ) -> Result<Arc<Upstream>, VoiceError> {
        if model.is_empty() || model.len() > MAX_MODEL_LEN || model.chars().any(char::is_control) {
            return Err(VoiceError::invalid("the model name is not valid"));
        }
        self.inner
            .routes
            .iter()
            .find(|(route, upstream)| {
                operation.supports(upstream.provider()) && route.has_model(model)
            })
            .map(|(_, upstream)| Arc::clone(upstream))
            .ok_or_else(|| VoiceError::UnknownModel(model.to_string()))
    }

    /// Whether the operator permits this model on this upstream.
    pub(crate) fn serves(&self, upstream: &Upstream, model: &str) -> bool {
        self.inner
            .routes
            .iter()
            .any(|(route, other)| other.name() == upstream.name() && route.has_model(model))
    }

    /// Asks the budget guard to admit a request.
    pub(crate) async fn open(
        &self,
        caller: &Caller,
        upstream: &Upstream,
        model: &str,
        modality: VoiceModality,
        estimate: VoiceUsage,
    ) -> Result<Account, VoiceError> {
        let request = VoiceRequest {
            attribution: &caller.attribution,
            extensions: &caller.extensions,
            provider: upstream.provider(),
            upstream: upstream.name(),
            model,
            modality,
            estimate,
        };
        let limits = self.limits();
        let limit = limits.connect_timeout();
        let session = answer(limit, self.inner.budget.open(request)).await?;
        let step_secs = limits.budget_step_secs;
        Ok(Account::new(session, estimate, step_secs, limit))
    }

    /// Asks the budget guard to admit a live session, which needs some seconds of budget to start.
    pub(crate) async fn open_session(
        &self,
        caller: &Caller,
        upstream: &Upstream,
        model: &str,
        operation: Operation,
    ) -> Result<Account, VoiceError> {
        let estimate = operation.first_use().ahead(self.limits().budget_step_secs);
        let modality = operation.modality();
        self.open(caller, upstream, model, modality, estimate).await
    }

    /// Counts a refused credential or address in the metrics.
    pub(crate) fn record_refusal(&self, error: &VoiceError) {
        let reason = match error {
            VoiceError::Guard(error) => guard_code(error),
            VoiceError::Blocked => "ssrf_blocked",
            _ => return,
        };
        self.inner
            .metrics
            .record_guard_rejection("direct_http", reason);
    }

    pub(crate) fn respond(&self, result: Result<Response, VoiceError>) -> Response {
        result.unwrap_or_else(|error| {
            self.record_refusal(&error);
            error.into_response()
        })
    }
}

/// An authenticated client request that has a free slot.
pub(crate) struct Caller {
    pub(crate) attribution: RequestAttribution,
    extensions: Extensions,
    pub(crate) headers: HeaderMap,
    #[expect(dead_code, reason = "its drop frees the slot")]
    slot: Slot,
    #[expect(dead_code, reason = "its drop tells the drain that the request ended")]
    inflight: InflightGuard,
}

struct Slot {
    gateway: Arc<Inner>,
    app: String,
}

impl Slot {
    fn take(gateway: &Arc<Inner>, app: &str) -> Result<Self, VoiceError> {
        let mut running = gateway.running();
        let total: usize = running.values().sum();
        let own = running.get(app).copied().unwrap_or_default();
        let limits = &gateway.limits;
        if total >= limits.max_concurrent || own >= limits.max_concurrent_per_app {
            return Err(VoiceError::Busy);
        }
        running.insert(app.to_string(), own + 1);
        Ok(Self {
            gateway: Arc::clone(gateway),
            app: app.to_string(),
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut running = self.gateway.running();
        if let Some(count) = running.get_mut(&self.app) {
            *count -= 1;
            if *count == 0 {
                running.remove(&self.app);
            }
        }
    }
}

impl Inner {
    fn running(&self) -> MutexGuard<'_, HashMap<String, usize>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Runs work that must end even when the client goes away, because the provider bills for it.
pub(crate) async fn to_the_end<T: Send + 'static>(
    work: impl Future<Output = Result<T, VoiceError>> + Send + 'static,
) -> Result<T, VoiceError> {
    tokio::spawn(work)
        .await
        .unwrap_or(Err(VoiceError::Internal))
}
