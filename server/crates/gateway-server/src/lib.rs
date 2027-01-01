#![forbid(unsafe_code)]

pub mod auth_routes;
pub mod efficiency;
pub mod mcp;
pub mod pools;
pub mod proxy_routes;
pub mod runner;
pub mod serve;
pub mod usage_sink;
pub mod voice;

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{MatchedPath, Request, State};
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use gateway_core::{
    normalize_http_method, AdminToken, DrainController, GatewayConfig, InflightGuard,
    MetricsRegistry, ProviderKind, PROMETHEUS_CONTENT_TYPE,
};
use gateway_metering::{
    CircuitBreaker, EfficiencyOutcomeStore, InMemoryMeteringStore, LedgerStore, LivePriceCatalog,
    Meter, PriceCatalogStatus, PriceCatalogSyncer, PriceEntry, PriceSyncError, RunawayLimits,
};
use gateway_pools::EnvelopeKeys;
use gateway_proxy::DirectHttpProxy;
use gateway_runner::{class_b_router, ClassBState, ConnectProxy, Runner};
use gateway_store::{
    AdminAuthStore, AppTokenStore, InMemoryAdminAuthStore, InMemoryStore, UsageLedgerStore,
};
use gateway_transcripts::{
    InMemoryTranscriptStore, TranscriptRecorder, TranscriptRecorderConfig, TranscriptStore,
};
use http_body::{Frame, SizeHint};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

pub use auth_routes::{
    admin_auth_middleware, admin_router, app_auth_middleware, AuthenticatedApp, ListAppsResponse,
    RevokeAppResponse, UpsertAppBody, UpsertAppResponse,
};
pub use pools::{
    compute_shutdown_budgets, persist_unstored_refreshes, recover_unstored_refreshes,
    report_quota_headers, run_maintenance_cycle, spawn_pool_maintenance, DelegatedTokenRefresher,
    HeaderQuotaReader, PoolMaintenanceHandle, PoolRuntime, QuotaReader, ShutdownBudgets,
    UnstoredPersistenceReport, DEFAULT_MAINTENANCE_INTERVAL, DEFAULT_MAINTENANCE_SHUTDOWN_TIMEOUT,
    DEFAULT_REFRESH_DRAIN_TIMEOUT, DEFAULT_UNSTORED_PERSIST_TIMEOUT, ENV_UNSTORED_REFRESH_PATH,
    SHUTDOWN_HEADROOM,
};
pub use runner::{
    build_class_b_runtime, build_connect_proxy, classify_and_judge_cooldown,
    custody_config_from_settings, load_class_b_keyring, record_runner_transcript,
    report_pool_failure_for_route, runner_binaries_from_config, runner_config_from_settings,
    scope_for_class_b_turn, shutdown_runner_bounded, spawn_lease_reconciler, start_runner_turn,
    start_runner_turn_recorded, to_connect_proxy_config, validate_class_b_shutdown_budget,
    BreakerLeaseGate, RecordedTurnHandle, RouteCooldownError, RouteFailureReport, RunnerTurnError,
    RunnerWiringError, LEASE_RECONCILE_INTERVAL, RUNNER_SHUTDOWN_OVERHEAD,
};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<GatewayConfig>,
    pub drain: DrainController,
    pub metrics: Arc<MetricsRegistry>,
    pub app_store: Arc<dyn AppTokenStore>,
    pub usage_store: Arc<dyn UsageLedgerStore>,
    pub admin_token: Option<AdminToken>,
    pub proxy: Arc<DirectHttpProxy>,
    pub meter: Meter,
    pub breaker: CircuitBreaker,
    pub report_ledger: Arc<dyn LedgerStore>,
    pub outcome_store: Arc<dyn EfficiencyOutcomeStore>,
    pub pricing: LivePriceCatalog,
    pub pricing_syncer: Option<Arc<PriceCatalogSyncer>>,
    pub deny_by_default_models: bool,
    pub allowed_providers: Vec<ProviderKind>,
    /// Cancelled during SIGTERM shutdown once the HTTP grace window elapses, aborting remaining
    /// active proxy streams cleanly before `CircuitBreaker::drain()` (M4).
    pub stream_cancel: CancellationToken,
    pub pool_runtime: PoolRuntime,
    pub class_b: Option<ClassBState>,
    pub runner: Option<Runner>,
    pub connect_proxy: Option<ConnectProxy>,
    pub transcripts: TranscriptRecorder,
    /// Read-only transcript store used by Admin API queries/exports (backed by `report_pool` in Postgres mode).
    pub report_transcripts: Arc<dyn TranscriptStore>,
    /// Admin console authentication store (users, identities, sessions, OIDC pending state).
    pub admin_auth_store: Arc<dyn AdminAuthStore>,
    /// Initialized OIDC provider clients for admin SSO.
    pub oidc_providers: Vec<Arc<gateway_admin::OidcClient>>,
    /// Optional Tailscale identity authenticator for admin SSO.
    pub tailscale_auth: Option<Arc<gateway_admin::TailscaleAuth>>,
}

impl AppState {
    pub fn new(config: GatewayConfig) -> Self {
        let drain = DrainController::new(
            std::time::Duration::from_secs(config.drain_delay_secs),
            std::time::Duration::from_secs(config.drain_inflight_secs),
            config.retry_after_secs,
        );
        let metrics = Arc::new(MetricsRegistry::new());
        metrics.set_upstreams_configured(config.enabled_upstream_count());
        let store = Arc::new(InMemoryStore::new());
        let deny_by_default_models = config.deny_by_default_models;
        let allowed_providers = config.allowed_providers.clone();
        let config_arc = Arc::new(config);
        let replica_id = resolve_replica_id_from_env(config_arc.replica_id.as_deref());
        let pool_runtime = PoolRuntime::in_memory(
            replica_id,
            EnvelopeKeys::ephemeral().ok().map(Arc::new),
            Arc::new(DelegatedTokenRefresher::new()),
        );
        let proxy = Arc::new(
            DirectHttpProxy::new(Arc::clone(&config_arc), Some(Arc::clone(&metrics)))
                .expect("failed to initialize DirectHttpProxy"),
        );
        let metering_store = Arc::new(InMemoryMeteringStore::new());
        let breaker = CircuitBreaker::new(metering_store.clone(), RunawayLimits::default());
        let pricing = LivePriceCatalog::empty();
        let meter =
            Meter::with_live_prices(pricing.clone(), metering_store.clone(), breaker.clone());
        let transcript_store: Arc<dyn TranscriptStore> = Arc::new(InMemoryTranscriptStore::new());
        let transcripts = TranscriptRecorder::new(
            Arc::clone(&transcript_store),
            TranscriptRecorderConfig::default(),
        );
        Self {
            config: config_arc,
            drain,
            metrics,
            app_store: store.clone(),
            usage_store: store,
            admin_token: None,
            proxy,
            meter,
            breaker,
            report_ledger: metering_store.clone(),
            outcome_store: metering_store,
            pricing,
            pricing_syncer: None,
            deny_by_default_models,
            allowed_providers,
            stream_cancel: CancellationToken::new(),
            pool_runtime,
            class_b: None,
            runner: None,
            connect_proxy: None,
            transcripts,
            report_transcripts: transcript_store,
            admin_auth_store: Arc::new(InMemoryAdminAuthStore::new()),
            oidc_providers: Vec::new(),
            tailscale_auth: None,
        }
    }

    pub fn with_components(
        config: Arc<GatewayConfig>,
        drain: DrainController,
        metrics: Arc<MetricsRegistry>,
    ) -> Self {
        metrics.set_upstreams_configured(config.enabled_upstream_count());
        let store = Arc::new(InMemoryStore::new());
        let deny_by_default_models = config.deny_by_default_models;
        let allowed_providers = config.allowed_providers.clone();
        let replica_id = resolve_replica_id_from_env(config.replica_id.as_deref());
        let pool_runtime = PoolRuntime::in_memory(
            replica_id,
            EnvelopeKeys::ephemeral().ok().map(Arc::new),
            Arc::new(DelegatedTokenRefresher::new()),
        );
        let proxy = Arc::new(
            DirectHttpProxy::new(Arc::clone(&config), Some(Arc::clone(&metrics)))
                .expect("failed to initialize DirectHttpProxy"),
        );
        let metering_store = Arc::new(InMemoryMeteringStore::new());
        let breaker = CircuitBreaker::new(metering_store.clone(), RunawayLimits::default());
        let pricing = LivePriceCatalog::empty();
        let meter =
            Meter::with_live_prices(pricing.clone(), metering_store.clone(), breaker.clone());
        let transcript_store: Arc<dyn TranscriptStore> = Arc::new(InMemoryTranscriptStore::new());
        let transcripts = TranscriptRecorder::new(
            Arc::clone(&transcript_store),
            TranscriptRecorderConfig::default(),
        );
        Self {
            config,
            drain,
            metrics,
            app_store: store.clone(),
            usage_store: store,
            admin_token: None,
            proxy,
            meter,
            breaker,
            report_ledger: metering_store.clone(),
            outcome_store: metering_store,
            pricing,
            pricing_syncer: None,
            deny_by_default_models,
            allowed_providers,
            stream_cancel: CancellationToken::new(),
            pool_runtime,
            class_b: None,
            runner: None,
            connect_proxy: None,
            transcripts,
            report_transcripts: transcript_store,
            admin_auth_store: Arc::new(InMemoryAdminAuthStore::new()),
            oidc_providers: Vec::new(),
            tailscale_auth: None,
        }
    }

    pub fn with_admin_token(mut self, admin_token: Option<AdminToken>) -> Self {
        self.admin_token = admin_token;
        self
    }

    pub fn with_stores(
        mut self,
        app_store: Arc<dyn AppTokenStore>,
        usage_store: Arc<dyn UsageLedgerStore>,
    ) -> Self {
        self.app_store = app_store;
        self.usage_store = usage_store;
        self
    }

    pub fn with_proxy(mut self, proxy: Arc<DirectHttpProxy>) -> Self {
        self.proxy = proxy;
        self
    }

    pub fn with_metering(
        mut self,
        meter: Meter,
        breaker: CircuitBreaker,
        report_ledger: Arc<dyn LedgerStore>,
    ) -> Self {
        self.meter = meter;
        self.breaker = breaker;
        self.report_ledger = report_ledger;
        self
    }

    pub fn with_outcome_store(mut self, outcome_store: Arc<dyn EfficiencyOutcomeStore>) -> Self {
        self.outcome_store = outcome_store;
        self
    }

    pub fn with_pricing(
        mut self,
        pricing: LivePriceCatalog,
        pricing_syncer: Option<Arc<PriceCatalogSyncer>>,
    ) -> Self {
        self.pricing = pricing;
        self.pricing_syncer = pricing_syncer;
        self
    }

    pub fn with_deny_by_default_models(mut self, deny: bool) -> Self {
        self.deny_by_default_models = deny;
        self
    }

    pub fn with_allowed_providers(mut self, providers: Vec<ProviderKind>) -> Self {
        self.allowed_providers = providers;
        self
    }

    pub fn with_stream_cancel(mut self, cancel: CancellationToken) -> Self {
        self.stream_cancel = cancel;
        self
    }

    pub fn with_pool_runtime(mut self, pool_runtime: PoolRuntime) -> Self {
        self.pool_runtime = pool_runtime;
        self
    }

    pub fn with_class_b(mut self, class_b: ClassBState) -> Self {
        self.class_b = Some(class_b);
        self
    }

    pub fn with_runner(mut self, runner: Runner) -> Self {
        self.runner = Some(runner);
        self
    }

    pub fn with_connect_proxy(mut self, connect_proxy: ConnectProxy) -> Self {
        self.connect_proxy = Some(connect_proxy);
        self
    }

    pub fn with_transcripts(mut self, transcripts: TranscriptRecorder) -> Self {
        self.report_transcripts = transcripts.store().clone();
        self.transcripts = transcripts;
        self
    }

    pub fn with_transcript_stores(
        mut self,
        transcripts: TranscriptRecorder,
        report_transcripts: Arc<dyn TranscriptStore>,
    ) -> Self {
        self.transcripts = transcripts;
        self.report_transcripts = report_transcripts;
        self
    }

    pub fn with_admin_auth(
        mut self,
        admin_auth_store: Arc<dyn AdminAuthStore>,
        oidc_providers: Vec<Arc<gateway_admin::OidcClient>>,
        tailscale_auth: Option<Arc<gateway_admin::TailscaleAuth>>,
    ) -> Self {
        self.admin_auth_store = admin_auth_store;
        self.oidc_providers = oidc_providers;
        self.tailscale_auth = tailscale_auth;
        self
    }
}

/// Spawns the replica's `CircuitBreaker::watch` loop alongside a periodic reaper for abandoned
/// reservations left open by crashed replicas. Both stop promptly when `cancel` is triggered.
pub fn spawn_metering_background_tasks(
    breaker: CircuitBreaker,
    meter: Meter,
    cancel: CancellationToken,
    reap_interval: Duration,
    abandoned_after: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let watch_cancel = cancel.clone();
        let watch_loop = async move {
            tokio::select! {
                () = watch_cancel.cancelled() => {}
                () = breaker.watch() => {}
            }
        };
        let reap_cancel = cancel.clone();
        let reap_loop = async move {
            let mut ticker = tokio::time::interval(reap_interval.max(Duration::from_millis(50)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate first tick on startup unless interval elapses, or reap once cleanly.
            loop {
                tokio::select! {
                    () = reap_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let now = Utc::now();
                        let delta = chrono::TimeDelta::from_std(abandoned_after)
                            .unwrap_or_else(|_| chrono::TimeDelta::seconds(300));
                        let older_than = now - delta;
                        match meter.reap_abandoned(older_than, now).await {
                            Ok(0) => {}
                            Ok(reaped) => {
                                tracing::warn!(
                                    reaped,
                                    "reaped abandoned metering reservations from crashed replicas"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(%err, "failed to reap abandoned metering reservations");
                            }
                        }
                    }
                }
            }
        };
        tokio::join!(watch_loop, reap_loop);
    })
}

/// Drains `CircuitBreaker` background tasks within a bounded timeout so total shutdown stays well
/// inside Kubernetes's grace period. Returns `true` if drain finished within `budget`.
pub async fn drain_breaker_bounded(breaker: &CircuitBreaker, budget: Duration) -> bool {
    tokio::time::timeout(budget, breaker.drain()).await.is_ok()
}

pub fn resolve_replica_id(
    configured: Option<&str>,
    pod_name: Option<&str>,
    hostname: Option<&str>,
) -> String {
    configured
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| pod_name.map(str::trim).filter(|s| !s.is_empty()))
        .or_else(|| hostname.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("replica-1")
        .to_string()
}

pub fn resolve_replica_id_from_env(configured: Option<&str>) -> String {
    let pod_name = std::env::var("POD_NAME").ok();
    let hostname = std::env::var("HOSTNAME").ok();
    resolve_replica_id(configured, pod_name.as_deref(), hostname.as_deref())
}

struct LivePricingControl {
    live: LivePriceCatalog,
    syncer: Option<Arc<PriceCatalogSyncer>>,
}

#[async_trait::async_trait]
impl gateway_admin::PricingControl for LivePricingControl {
    fn snapshot(&self) -> (PriceCatalogStatus, Vec<PriceEntry>) {
        self.live.snapshot()
    }

    async fn refresh_now(&self) -> Result<PriceCatalogStatus, gateway_admin::AdminError> {
        let Some(syncer) = &self.syncer else {
            return Err(gateway_admin::AdminError::NotSupported(
                "upstream pricing sync is not configured on this gateway".to_string(),
            ));
        };
        syncer.refresh_manual().await.map_err(|err| match err {
            PriceSyncError::Disabled => gateway_admin::AdminError::ServiceUnavailable {
                code: "pricing_sync_disabled",
                message: "remote pricing sync is disabled".to_string(),
            },
            PriceSyncError::Cooldown { retry_after_secs } => {
                gateway_admin::AdminError::TooManyRequests {
                    message: err.public_message(),
                    retry_after_secs,
                }
            }
            other => gateway_admin::AdminError::BadGateway(other.to_string()),
        })
    }
}

struct LiveTranscriptControl {
    recorder: TranscriptRecorder,
    read_store: Arc<dyn TranscriptStore>,
}

fn map_transcript_err(err: gateway_transcripts::TranscriptError) -> gateway_admin::AdminError {
    match err {
        gateway_transcripts::TranscriptError::InvalidInput(msg) => {
            gateway_admin::AdminError::invalid(msg)
        }
        gateway_transcripts::TranscriptError::Conflict(msg) => {
            gateway_admin::AdminError::Conflict(msg)
        }
        gateway_transcripts::TranscriptError::NotFound(msg) => {
            gateway_admin::AdminError::NotFound(msg)
        }
        gateway_transcripts::TranscriptError::ColdArchived { archive_ref } => {
            gateway_admin::AdminError::ServiceUnavailable {
                code: "transcript_cold_archived",
                message: format!("raw payload is stored in cold archive: {archive_ref}"),
            }
        }
        gateway_transcripts::TranscriptError::Integrity(msg)
        | gateway_transcripts::TranscriptError::Store(msg) => {
            gateway_admin::AdminError::Backend(msg)
        }
    }
}

#[async_trait::async_trait]
impl gateway_admin::TranscriptControl for LiveTranscriptControl {
    async fn list(
        &self,
        filter: &gateway_transcripts::TranscriptFilter,
    ) -> Result<gateway_transcripts::TranscriptPage, gateway_admin::AdminError> {
        self.read_store
            .list(filter)
            .await
            .map_err(map_transcript_err)
    }

    async fn get(
        &self,
        id: &str,
    ) -> Result<Option<gateway_transcripts::TranscriptRecord>, gateway_admin::AdminError> {
        self.read_store.get(id).await.map_err(map_transcript_err)
    }

    async fn get_raw_payload(
        &self,
        id: &str,
        direction: gateway_transcripts::RawPayloadDirection,
    ) -> Result<Option<(Option<String>, String, Vec<u8>)>, gateway_admin::AdminError> {
        let Some((bytes, content_type)) = self
            .read_store
            .get_raw_payload(id, direction)
            .await
            .map_err(map_transcript_err)?
        else {
            return Ok(None);
        };
        let sha256 = gateway_transcripts::sha256_hex(&bytes);
        Ok(Some((content_type, sha256, bytes)))
    }

    async fn stats(
        &self,
    ) -> Result<gateway_transcripts::TranscriptStorageStats, gateway_admin::AdminError> {
        self.read_store.stats().await.map_err(map_transcript_err)
    }

    async fn ingest(
        &self,
        ingest: gateway_transcripts::ExternalTranscriptIngest,
    ) -> Result<gateway_transcripts::IngestOutcome, gateway_admin::AdminError> {
        self.recorder
            .ingest_external(ingest)
            .await
            .map_err(map_transcript_err)
    }

    async fn export(
        &self,
        filter: &gateway_transcripts::TranscriptFilter,
        include_raw: bool,
    ) -> Result<Vec<gateway_transcripts::TranscriptExportItem>, gateway_admin::AdminError> {
        let page = self
            .read_store
            .list(filter)
            .await
            .map_err(map_transcript_err)?;
        let mut out = Vec::with_capacity(page.items.len());
        for summary in page.items {
            if let Some(item) = self.export_one(&summary.id, include_raw).await? {
                out.push(item);
            }
        }
        Ok(out)
    }

    async fn export_one(
        &self,
        id: &str,
        include_raw: bool,
    ) -> Result<Option<gateway_transcripts::TranscriptExportItem>, gateway_admin::AdminError> {
        let read_recorder = TranscriptRecorder::new(
            Arc::clone(&self.read_store),
            TranscriptRecorderConfig::default(),
        );
        read_recorder
            .export_one(id, include_raw)
            .await
            .map_err(map_transcript_err)
    }
}

pub fn build_router(state: AppState) -> Router {
    let replica_id = resolve_replica_id_from_env(state.config.replica_id.as_deref());
    let provider = gateway_admin::StoreAdminProvider::new(
        state.app_store.clone(),
        state.usage_store.clone(),
        gateway_admin::LocalReplica::new(replica_id, state.drain.clone()),
    )
    .with_policy_defaults(
        state.allowed_providers.clone(),
        state.deny_by_default_models,
    )
    .with_pools(state.pool_runtime.directory())
    .with_usage(Arc::new(gateway_admin::MeteringUsage::new(
        state.report_ledger.clone(),
    )))
    .with_runaway(Arc::new(gateway_admin::MeteringRunaway::new(
        state.breaker.clone(),
    )))
    .with_pricing(Arc::new(LivePricingControl {
        live: state.pricing.clone(),
        syncer: state.pricing_syncer.clone(),
    }))
    .with_transcripts(Arc::new(LiveTranscriptControl {
        recorder: state.transcripts.clone(),
        read_store: state.report_transcripts.clone(),
    }))
    .with_efficiency(Arc::new(
        gateway_admin::MeteringEfficiency::new(
            state.report_ledger.clone(),
            state.outcome_store.clone(),
            state.config.efficiency,
        )
        .with_metrics(state.metrics.clone()),
    ));
    let admin = gateway_admin::AdminApi::new(Arc::new(provider), state.admin_token.clone())
        .with_ui(state.config.admin_ui_enabled)
        .with_auth(
            &state.config.auth,
            state.admin_auth_store.clone(),
            state.oidc_providers.clone(),
            state.tailscale_auth.clone(),
        )
        .router();
    let proxy = proxy_routes::proxy_router().route_layer(middleware::from_fn_with_state(
        state.clone(),
        app_auth_middleware,
    ));
    let efficiency_routes = efficiency::efficiency_router().route_layer(
        middleware::from_fn_with_state(state.clone(), app_auth_middleware),
    );
    let class_b = state.class_b.clone();
    let connect_proxy = state.connect_proxy.clone();
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/v1/meta", get(meta))
        .merge(admin)
        .merge(proxy)
        .merge(efficiency_routes)
        .with_state(state.clone());
    if let Some(class_b_state) = class_b {
        router = router.merge(class_b_router(class_b_state));
    }
    if let Some(voice_gateway) =
        voice::build_voice_gateway(&state).expect("failed to initialize VoiceGateway")
    {
        let voice = voice_gateway
            .router()
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                app_auth_middleware,
            ));
        router = router.merge(voice);
    }
    if let Some(mcp_server) = mcp::build_mcp_server(&state).expect("failed to initialize McpServer")
    {
        router = router.merge(mcp_server.router());
    }
    let router = router
        .layer(middleware::from_fn_with_state(
            state.clone(),
            serve::limit_body_time,
        ))
        .layer(middleware::from_fn_with_state(
            state,
            track_inflight_and_metrics,
        ));
    match connect_proxy {
        Some(proxy) => proxy.mount(router),
        None => router,
    }
}

struct GuardedBody {
    inner: Body,
    guard: Option<InflightGuard>,
}

impl HttpBody for GuardedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_frame(cx);
        if matches!(poll, Poll::Ready(None) | Poll::Ready(Some(Err(_)))) {
            this.guard.take();
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub async fn track_inflight_and_metrics(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let method = normalize_http_method(req.method().as_str());
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "unmatched".to_string());

    let guard = state.drain.acquire();
    let start = Instant::now();
    let response = next.run(req).await;
    let duration = start.elapsed();

    state
        .metrics
        .record_request(method, &route, response.status().as_u16(), duration);

    response.map(|body| {
        Body::new(GuardedBody {
            inner: body,
            guard: Some(guard),
        })
    })
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

async fn healthz(State(state): State<AppState>) -> impl IntoResponse {
    if state.drain.is_alive() {
        (StatusCode::OK, Json(HealthResponse { status: "ok" }))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthResponse { status: "stopped" }),
        )
    }
}

#[derive(Serialize)]
struct ReadyResponse {
    status: &'static str,
    phase: &'static str,
}

async fn readyz(State(state): State<AppState>) -> Response {
    let phase = state.drain.phase();
    if phase.is_ready() {
        (
            StatusCode::OK,
            Json(ReadyResponse {
                status: "ready",
                phase: phase.as_str(),
            }),
        )
            .into_response()
    } else {
        let mut resp = (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ReadyResponse {
                status: "not_ready",
                phase: phase.as_str(),
            }),
        )
            .into_response();
        if let Ok(val) = HeaderValue::from_str(&state.drain.retry_after_secs().to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
        resp
    }
}

async fn metrics(State(state): State<AppState>) -> Response {
    let tm = state.transcripts.metrics();
    state.metrics.set_transcript_stats(
        tm.persisted_total,
        tm.spooled_total,
        tm.dropped_total,
        tm.queued_bytes as u64,
        tm.spool_queued_bytes as u64,
    );
    let sm = state.transcripts.s3_metrics();
    state.metrics.set_s3_stats(
        sm.parquet_flushes_total,
        sm.parquet_flush_errors_total,
        sm.parquet_dropped_rows_total,
        sm.mirror_dropped_total,
        sm.chunks_uploaded_total,
        sm.chunks_deduped_total,
    );
    let body = state.metrics.render_prometheus(&state.drain);
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
    );
    resp
}

#[derive(Serialize)]
struct MetaResponse {
    version: &'static str,
    admin_ui_enabled: bool,
    upstreams_configured: usize,
}

async fn meta(State(state): State<AppState>) -> Json<MetaResponse> {
    Json(MetaResponse {
        version: env!("CARGO_PKG_VERSION"),
        admin_ui_enabled: state.config.admin_ui_enabled,
        upstreams_configured: state.config.enabled_upstream_count(),
    })
}

#[cfg(test)]
mod tests {
    use super::resolve_replica_id;
    use gateway_core::GatewayConfig;

    #[test]
    fn replica_id_prefers_env_then_pod_name_then_hostname_then_default() {
        let mut config = GatewayConfig::default();
        config
            .apply_env_lookup(|key| match key {
                "GATEWAY_REPLICA_ID" => Some("  pod-x  ".to_string()),
                _ => None,
            })
            .unwrap();
        assert_eq!(config.replica_id.as_deref(), Some("pod-x"));
        assert_eq!(
            resolve_replica_id(
                config.replica_id.as_deref(),
                Some("pod-k8s"),
                Some("host-y")
            ),
            "pod-x"
        );

        let mut blank = GatewayConfig::default();
        blank
            .apply_env_lookup(|key| match key {
                "GATEWAY_REPLICA_ID" => Some("   ".to_string()),
                _ => None,
            })
            .unwrap();
        assert_eq!(blank.replica_id, None);
        assert_eq!(
            resolve_replica_id(
                blank.replica_id.as_deref(),
                Some("  pod-k8s  "),
                Some("  host-y  ")
            ),
            "pod-k8s"
        );
        assert_eq!(
            resolve_replica_id(blank.replica_id.as_deref(), Some("   "), Some("  host-y  ")),
            "host-y"
        );

        assert_eq!(
            resolve_replica_id(Some("  "), Some("  "), Some("  ")),
            "replica-1"
        );
        assert_eq!(resolve_replica_id(None, None, None), "replica-1");
    }
}
