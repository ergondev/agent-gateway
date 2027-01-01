#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gateway_core::{AdminToken, GatewayConfig};
use gateway_metering::{
    CircuitBreaker, InMemoryMeteringStore, LivePriceCatalog, Meter, PostgresMeteringStore,
    PriceCatalogSyncer, PriceSyncConfig, RunawayLimits,
};
use gateway_pools::{EnvelopeKeys, EnvelopeWriteFormat, PostgresPoolStore};
use gateway_runner::{harden_process, InMemoryClassBStore, PostgresClassBStore, Runner};
use gateway_server::serve::serve;
use gateway_server::usage_sink::{ParquetSinkLedgerStore, UsageSinkDrain};
use gateway_server::{
    build_class_b_runtime, build_connect_proxy, build_router, compute_shutdown_budgets,
    drain_breaker_bounded, load_class_b_keyring, persist_unstored_refreshes,
    recover_unstored_refreshes, resolve_replica_id_from_env, runner_config_from_settings,
    shutdown_runner_bounded, spawn_lease_reconciler, spawn_metering_background_tasks,
    spawn_pool_maintenance, validate_class_b_shutdown_budget, AppState, DelegatedTokenRefresher,
    PoolRuntime, DEFAULT_MAINTENANCE_INTERVAL, ENV_UNSTORED_REFRESH_PATH, LEASE_RECONCILE_INTERVAL,
};
use gateway_store::{
    create_pool, AdminAuthStore, InMemoryAdminAuthStore, InMemoryStore, PostgresAdminAuthStore,
    PostgresOptions, PostgresStore,
};
use gateway_transcripts::{
    DualTranscriptStore, InMemoryTranscriptStore, ParquetBufferConfig, PostgresTranscriptStore,
    S3Client, S3Config, S3TranscriptStore, TranscriptRecorder, TranscriptRecorderConfig,
    TranscriptStore, TranscriptStoreMode, DEFAULT_SOURCE_GATEWAY,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// Main pool size for gateway store, pool runtime, and Class B operations.
/// Keeps total max connections per pod at 16 + 16 + 4 + 4 = 40 so 3 surge pods stay at <= 120 role limit.
const MAIN_POOL_MAX_SIZE: usize = 16;
/// Small pool size for `--migrate-only` one-shot jobs.
const MIGRATE_POOL_MAX_SIZE: usize = 2;
/// Dedicated pool size for live metering admissions, raises, settlements, and circuit breaker.
const METERING_POOL_MAX_SIZE: usize = 16;
/// Separate small pool strictly for read-only admin usage reports and transcript admin reads/exports
/// so slow reports never block live admissions or request auth (H2 / PR #14 M1 / PR #31 H4).
const REPORT_POOL_MAX_SIZE: usize = 4;
/// Dedicated pool for background transcript writes and external ingest so transcript persistence
/// never starves request authentication on `MAIN_POOL` (PR #31 H4).
const TRANSCRIPT_POOL_MAX_SIZE: usize = 4;
/// Transcript background writer concurrency strictly below `TRANSCRIPT_POOL_MAX_SIZE`.
const TRANSCRIPT_MAX_CONCURRENT_WRITES: usize = 3;
/// Statement timeout for transcript writes.
const TRANSCRIPT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(15);
/// Lock timeout for transcript writes.
const TRANSCRIPT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Breaker background concurrency strictly below `METERING_POOL_MAX_SIZE` (3 semaphores * 4 = 12 < 16).
const BREAKER_MAX_CONCURRENCY: usize = 4;
/// Explicit Postgres statement timeout shorter than the store answer timeout.
const METERING_STATEMENT_TIMEOUT: Duration = Duration::from_secs(10);
/// Explicit Postgres lock timeout so contended writes fail fast.
const METERING_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Store answer timeout (must exceed `METERING_STATEMENT_TIMEOUT`).
const METERING_ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
/// How often this replica reaps abandoned reservations left open by crashed replicas (PR #14 M2).
const ABANDONED_REAP_INTERVAL: Duration = Duration::from_secs(60);
/// Upper bound reserved for `CircuitBreaker::drain` during shutdown so neither the runner nor the
/// breaker starves the other inside Kubernetes's 30s default termination grace period.
const MAX_BREAKER_DRAIN_BUDGET: Duration = Duration::from_secs(5);
/// Upper bound reserved for `TranscriptRecorder::drain` during shutdown so open streams cannot
/// consume the entire pre-breaker budget and skip transcript flushing (PR #31 H5).
const MAX_TRANSCRIPT_DRAIN_BUDGET: Duration = Duration::from_secs(3);
/// Bounded reserve for the final S3 Parquet flush executed AFTER `CircuitBreaker::drain()` so
/// late-settled usage rows are flushed without eating into the breaker's reserve.
const MAX_S3_FINAL_FLUSH_BUDGET: Duration = Duration::from_secs(2);

struct StartupEnv {
    config: GatewayConfig,
    addr: SocketAddr,
    admin_token: Option<AdminToken>,
    database_url: Option<String>,
    run_migrations: bool,
    migrate_only: bool,
    replica_id: String,
    envelope_keys: Option<Arc<EnvelopeKeys>>,
    class_b_keys: Option<Arc<gateway_runner::MasterKeyring>>,
    unstored_fallback_path: Option<PathBuf>,
    runner_shutdown_budget: Option<Duration>,
    s3_config: Option<S3Config>,
    transcript_store_mode: TranscriptStoreMode,
}

fn parse_bool_str(name: &str, raw: &str, default: bool) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default),
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(format!(
            "invalid boolean value for {name} (expected true, false, 1, 0, yes, or no)"
        )),
    }
}

fn parse_bool_env_flag(name: &str, default: bool) -> Result<bool, Box<dyn std::error::Error>> {
    match std::env::var(name) {
        Ok(raw) => Ok(parse_bool_str(name, &raw, default)?),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("invalid non-UTF-8 boolean value for {name}").into())
        }
    }
}

fn parse_cli_migrate_only(args: &[std::ffi::OsString]) -> Result<bool, String> {
    let mut cli_migrate_only = false;
    for arg in args {
        if arg == "--migrate-only" {
            cli_migrate_only = true;
        } else {
            return Err("unknown argument (only --migrate-only is supported)".to_string());
        }
    }
    Ok(cli_migrate_only)
}

const REQUIRED_SCHEMA_TABLES: &[&str] = &[
    // 0001_initial_schema.sql
    "app_tokens",
    "pools",
    "provider_accounts",
    "usage_ledger",
    "runaway_state",
    // 0002_pools_affinity.sql
    "accounts",
    "account_cooldowns",
    "account_quota_windows",
    "session_affinity",
    "refresh_token_uses",
    // 0003_classb_leases.sql
    "encrypted_credentials",
    "class_b_leases",
    "runner_sessions",
    // 0004_metering_runaway.sql
    "usage_ledger_v2",
    "app_daily_usage_ict",
    "runaway_circuit_states",
    // 0006_transcript_storage.sql
    "transcript_blobs",
    "transcript_payloads",
    "transcript_records",
    // 0008_admin_auth.sql
    "admin_users",
    "admin_identities",
    "admin_sessions",
    "admin_oidc_pending",
    // 0009_efficiency_outcomes.sql
    "efficiency_outcomes",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // First, before any env read or thread creation, prevent same-user processes from reading
    // `/proc/<pid>/environ` or gateway memory.
    harden_process()?;

    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let cli_migrate_only = parse_cli_migrate_only(&args)?;
    let migrate_only = cli_migrate_only || parse_bool_env_flag("GATEWAY_MIGRATE_ONLY", false)?;
    let run_migrations = parse_bool_env_flag("GATEWAY_RUN_MIGRATIONS", true)?;
    if migrate_only && !run_migrations {
        return Err(
            "conflicting configuration: --migrate-only / GATEWAY_MIGRATE_ONLY=true cannot be combined with GATEWAY_RUN_MIGRATIONS=false"
                .into(),
        );
    }

    // Load all environment variables and remove inline secrets strictly single-threaded, BEFORE
    // building the Tokio runtime or spawning any worker threads.
    let mut config = match std::env::var("GATEWAY_CONFIG_PATH") {
        Ok(path) if !path.trim().is_empty() => GatewayConfig::from_file(path)?,
        _ => GatewayConfig::default(),
    };
    config.apply_env_overrides()?;
    config.validate()?;

    let addr: SocketAddr = config.bind_addr.parse()?;
    let shutdown_grace = Duration::from_secs(config.shutdown_grace_secs);
    let shutdown_budgets = compute_shutdown_budgets(shutdown_grace);
    let (effective_drain_delay, effective_drain_inflight) = shutdown_budgets.effective_http_drain(
        Duration::from_secs(config.drain_delay_secs),
        Duration::from_secs(config.drain_inflight_secs),
    );
    config.drain_delay_secs = effective_drain_delay.as_secs();
    config.drain_inflight_secs = effective_drain_inflight.as_secs();

    let admin_token = AdminToken::from_env();
    let database_url = std::env::var("DATABASE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if migrate_only && database_url.is_none() {
        return Err("refusing to run --migrate-only without DATABASE_URL".into());
    }
    let has_track_a_upstreams = config
        .upstreams
        .iter()
        .any(|u| u.enabled && u.track == gateway_core::Track::DirectHttp);
    if !migrate_only && has_track_a_upstreams && database_url.is_none() && admin_token.is_none() {
        return Err(
            "refusing to start: Track A direct_http upstreams are configured without app auth (set DATABASE_URL or GATEWAY_ADMIN_TOKEN)"
                .into(),
        );
    }

    let replica_id = resolve_replica_id_from_env(config.replica_id.as_deref());
    // Initialize tracing before `load_class_b_keyring` so warnings about inline environment keys
    // are emitted. `tracing_subscriber::fmt().try_init()` spawns zero threads.
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .try_init();

    let envelope_keys = if migrate_only {
        None
    } else {
        // Validate GATEWAY_CREDENTIAL_ENVELOPE_FORMAT eagerly even if no envelope keys are set.
        let _ = EnvelopeWriteFormat::from_env()?;
        EnvelopeKeys::from_env()?.map(Arc::new)
    };
    let class_b_keys = if migrate_only {
        None
    } else {
        load_class_b_keyring(config.class_b.enabled)?
    };
    let (s3_config, transcript_store_mode) = if migrate_only {
        (None, TranscriptStoreMode::Postgres)
    } else {
        let s3_config = S3Config::from_env()?;
        let transcript_store_mode = TranscriptStoreMode::from_env(s3_config.is_some())?;
        (s3_config, transcript_store_mode)
    };
    let s3_enabled = s3_config.is_some()
        && matches!(
            transcript_store_mode,
            TranscriptStoreMode::S3 | TranscriptStoreMode::Dual
        );
    let runner_shutdown_budget = if !migrate_only && config.class_b.enabled {
        let runner_config = runner_config_from_settings(&config.class_b)?;
        let breaker_reserve = shutdown_budgets.total.min(MAX_BREAKER_DRAIN_BUDGET);
        let transcript_reserve = shutdown_budgets
            .total
            .saturating_sub(breaker_reserve)
            .min(MAX_TRANSCRIPT_DRAIN_BUDGET);
        let s3_reserve = if s3_enabled {
            shutdown_budgets
                .total
                .saturating_sub(breaker_reserve + transcript_reserve)
                .min(MAX_S3_FINAL_FLUSH_BUDGET)
        } else {
            Duration::ZERO
        };
        Some(validate_class_b_shutdown_budget(
            shutdown_budgets.total,
            runner_config.stop_grace,
            breaker_reserve + transcript_reserve + s3_reserve,
        )?)
    } else {
        None
    };
    let unstored_fallback_path: Option<PathBuf> = std::env::var(ENV_UNSTORED_REFRESH_PATH)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run_server(StartupEnv {
        config,
        addr,
        admin_token,
        database_url,
        run_migrations,
        migrate_only,
        replica_id,
        envelope_keys,
        class_b_keys,
        unstored_fallback_path,
        runner_shutdown_budget,
        s3_config,
        transcript_store_mode,
    }))
}

fn spawn_runner_shutdown(
    runner: Option<Runner>,
    budget: Duration,
) -> Option<JoinHandle<(Duration, bool)>> {
    let runner = runner?;
    Some(tokio::spawn(async move {
        let ok = shutdown_runner_bounded(&runner, budget).await;
        (budget, ok)
    }))
}

async fn run_server(startup: StartupEnv) -> Result<(), Box<dyn std::error::Error>> {
    let StartupEnv {
        config,
        addr,
        admin_token,
        database_url,
        run_migrations,
        migrate_only,
        replica_id,
        envelope_keys,
        class_b_keys,
        unstored_fallback_path,
        runner_shutdown_budget,
        s3_config,
        transcript_store_mode,
    } = startup;

    if migrate_only {
        let database_url = database_url.ok_or("DATABASE_URL is required for --migrate-only")?;
        let pg = Arc::new(PostgresStore::from_url_with_options(
            &database_url,
            migrate_postgres_options(),
        )?);
        pg.run_migrations_with(config.deny_by_default_models)
            .await?;
        let pg_pools = Arc::new(PostgresPoolStore::from_pool(pg.pool().clone()));
        pg_pools.run_migrations().await?;
        let pg_class_b = Arc::new(PostgresClassBStore::from_pool(pg.pool().clone()));
        pg_class_b.run_migrations().await?;
        let metering_store = Arc::new(
            PostgresMeteringStore::from_pool(pg.pool().clone())
                .with_answer_timeout(METERING_ANSWER_TIMEOUT),
        );
        metering_store.run_migrations().await?;
        let transcript_store = Arc::new(PostgresTranscriptStore::from_pool(pg.pool().clone()));
        transcript_store.run_migrations().await?;
        info!(
            replica = %replica_id,
            "applied all gateway migrations (0001-0009) in migrate-only mode"
        );
        return Ok(());
    }

    let admin_ui_enabled = config.admin_ui_enabled;
    let upstream_count = config.enabled_upstream_count();
    let shutdown_grace = Duration::from_secs(config.shutdown_grace_secs);
    let shutdown_budgets = compute_shutdown_budgets(shutdown_grace);
    let breaker_reserve = shutdown_budgets.total.min(MAX_BREAKER_DRAIN_BUDGET);
    let transcript_reserve = shutdown_budgets
        .total
        .saturating_sub(breaker_reserve)
        .min(MAX_TRANSCRIPT_DRAIN_BUDGET);
    let s3_enabled = s3_config.is_some()
        && matches!(
            transcript_store_mode,
            TranscriptStoreMode::S3 | TranscriptStoreMode::Dual
        );
    let s3_reserve = if s3_enabled {
        shutdown_budgets
            .total
            .saturating_sub(breaker_reserve + transcript_reserve)
            .min(MAX_S3_FINAL_FLUSH_BUDGET)
    } else {
        Duration::ZERO
    };
    let post_serve_reserve = breaker_reserve + transcript_reserve + s3_reserve;
    let limits = config.limits.clone();

    if admin_token.is_none() {
        warn!("GATEWAY_ADMIN_TOKEN is not set; /v1/admin/* routes will fail closed with 503");
    }

    let class_b_settings = config.class_b.clone();
    let connect_proxy_settings = config.connect_proxy.clone();
    let refresher = Arc::new(DelegatedTokenRefresher::new());
    if refresher.is_empty() {
        info!(
            "OAuth token refresh is inactive: no provider refresh adapters are registered yet (populated by gateway-runner integration)"
        );
    }

    let deny_by_default_models = config.deny_by_default_models;
    let mut dual_transcript_store: Option<Arc<DualTranscriptStore>> = None;
    let mut usage_sink_drain: Option<Arc<dyn UsageSinkDrain>> = None;
    let mut state = AppState::new(config).with_admin_token(admin_token.clone());
    // Construct dynamic pricing catalog & syncer and preload any cached/overlay prices synchronously
    // so restarts serve prices immediately without blocking on upstream HTTP.
    let pricing_config = PriceSyncConfig::from_env()?;
    let live_prices = LivePriceCatalog::empty();
    let price_syncer = Arc::new(PriceCatalogSyncer::new(
        pricing_config,
        live_prices.clone(),
    )?);
    let preloaded_pricing = price_syncer.preload_from_disk()?;
    info!(
        source_url = ?preloaded_pricing.source_url,
        entry_count = preloaded_pricing.entry_count,
        stale = preloaded_pricing.stale,
        "initialized live pricing catalog"
    );
    state = state.with_pricing(live_prices.clone(), Some(price_syncer.clone()));
    // Validate VoiceGateway and McpServer construction before running database migrations so
    // invalid configs fail cleanly instead of panicking in build_router.
    gateway_server::voice::build_voice_gateway(&state)?;
    gateway_server::mcp::build_mcp_server(&state)?;
    let spool_dir = std::env::var("GATEWAY_TRANSCRIPT_SPOOL_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let s3_store: Option<Arc<S3TranscriptStore>> = match s3_config {
        Some(cfg)
            if matches!(
                transcript_store_mode,
                TranscriptStoreMode::S3 | TranscriptStoreMode::Dual
            ) =>
        {
            let buf_cfg = ParquetBufferConfig::from_env(spool_dir.clone())?;
            let client = S3Client::new(cfg)?;
            info!(
                mode = transcript_store_mode.as_str(),
                bucket = %client.config().bucket,
                prefix = %client.config().prefix,
                max_buffer_rows = buf_cfg.max_buffer_rows,
                max_buffer_bytes = buf_cfg.max_buffer_bytes,
                flush_interval_secs = buf_cfg.flush_interval.as_secs(),
                "initialized direct-to-S3 buffered Parquet transcript store"
            );
            Some(Arc::new(S3TranscriptStore::new(client, buf_cfg)))
        }
        _ => None,
    };

    if let Some(database_url) = database_url {
        let pg = Arc::new(PostgresStore::from_url_with_options(
            &database_url,
            main_postgres_options(),
        )?);
        let pg_pools = Arc::new(PostgresPoolStore::from_pool(pg.pool().clone()));
        let pg_class_b = Arc::new(PostgresClassBStore::from_pool(pg.pool().clone()));
        if run_migrations {
            pg.run_migrations_with(deny_by_default_models).await?;
            pg_pools.run_migrations().await?;
            pg_class_b.run_migrations().await?;
            info!(
                replica = %replica_id,
                "connected to Postgres store and applied gateway, pool, and Class B migrations"
            );
        } else {
            gateway_store::verify_postgres_ready(pg.pool(), REQUIRED_SCHEMA_TABLES).await?;
            info!(
                replica = %replica_id,
                "verified Postgres connectivity and schema with GATEWAY_RUN_MIGRATIONS=false (skipping startup DDL)"
            );
        }
        if envelope_keys.is_none() {
            warn!(
                "GATEWAY_ENVELOPE_KEYS is not set; credential encryption and background OAuth refresh are disabled"
            );
        }
        let pool_runtime =
            PoolRuntime::from_postgres(pg_pools, replica_id.clone(), envelope_keys, refresher);

        // Dedicated pool for live metering admissions/settlements (M1).
        let metering_opts = PostgresOptions {
            max_size: Some(METERING_POOL_MAX_SIZE),
            statement_timeout: Some(METERING_STATEMENT_TIMEOUT),
            lock_timeout: Some(METERING_LOCK_TIMEOUT),
            ..PostgresOptions::default()
        };
        let metering_pool = create_pool(&database_url, &metering_opts)?;
        if !run_migrations {
            gateway_store::verify_postgres_ready(&metering_pool, &[]).await?;
        }
        let metering_store = Arc::new(
            PostgresMeteringStore::from_pool(metering_pool)
                .with_answer_timeout(METERING_ANSWER_TIMEOUT),
        );
        if run_migrations {
            metering_store.run_migrations().await?;
            info!("applied metering migrations 0004 and 0009");
        }

        // Dedicated small pool for background transcript writes and external ingest (PR #31 H4).
        let transcript_opts = PostgresOptions {
            max_size: Some(TRANSCRIPT_POOL_MAX_SIZE),
            statement_timeout: Some(TRANSCRIPT_STATEMENT_TIMEOUT),
            lock_timeout: Some(TRANSCRIPT_LOCK_TIMEOUT),
            ..PostgresOptions::default()
        };
        let transcript_pool = create_pool(&database_url, &transcript_opts)?;
        let transcript_store = Arc::new(PostgresTranscriptStore::from_pool(transcript_pool));
        if run_migrations {
            transcript_store.run_migrations().await?;
            info!("applied transcript storage migration 0006");
        }
        // Separate small pool strictly for read-only admin usage reports and transcript admin reads/exports (H2 / PR #14 M1 / PR #31 H4).
        let report_opts = PostgresOptions {
            max_size: Some(REPORT_POOL_MAX_SIZE),
            statement_timeout: Some(METERING_STATEMENT_TIMEOUT),
            lock_timeout: Some(METERING_LOCK_TIMEOUT),
            ..PostgresOptions::default()
        };
        let report_pool = create_pool(&database_url, &report_opts)?;
        let source_gateway = std::env::var("GATEWAY_SOURCE_GATEWAY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SOURCE_GATEWAY.to_string());
        let (active_transcript_store, report_transcripts): (
            Arc<dyn TranscriptStore>,
            Arc<dyn TranscriptStore>,
        ) = match (transcript_store_mode, s3_store.clone()) {
            (TranscriptStoreMode::S3, Some(s3)) => {
                info!("GATEWAY_TRANSCRIPT_STORE=s3: writing transcripts directly to S3 Parquet (zero Postgres BYTEA writes)");
                let s3_dyn: Arc<dyn TranscriptStore> = s3;
                (Arc::clone(&s3_dyn), s3_dyn)
            }
            (TranscriptStoreMode::Dual, Some(s3)) => {
                info!("GATEWAY_TRANSCRIPT_STORE=dual: dual-writing transcripts to Postgres and S3 Parquet");
                let pg_report: Arc<dyn TranscriptStore> =
                    Arc::new(PostgresTranscriptStore::from_pool(report_pool.clone()));
                let dual = Arc::new(DualTranscriptStore::new(transcript_store, s3));
                dual_transcript_store = Some(Arc::clone(&dual));
                let dual_dyn: Arc<dyn TranscriptStore> = dual;
                (dual_dyn, pg_report)
            }
            _ => {
                let pg_report: Arc<dyn TranscriptStore> =
                    Arc::new(PostgresTranscriptStore::from_pool(report_pool.clone()));
                (transcript_store, pg_report)
            }
        };
        let transcripts = TranscriptRecorder::new(
            active_transcript_store,
            TranscriptRecorderConfig {
                source_gateway,
                max_concurrent_writes: TRANSCRIPT_MAX_CONCURRENT_WRITES,
                spool_dir: spool_dir.clone(),
                ..TranscriptRecorderConfig::default()
            },
        );

        let report_store = Arc::new(
            PostgresMeteringStore::from_pool(report_pool)
                .with_answer_timeout(METERING_ANSWER_TIMEOUT),
        );
        // CircuitBreaker runs on the live metering pool so saturated admin reports never block
        // `Meter::admit`. Concurrency cap stays strictly below `METERING_POOL_MAX_SIZE`.
        let breaker = CircuitBreaker::with_max_concurrency(
            metering_store.clone(),
            RunawayLimits::default(),
            BREAKER_MAX_CONCURRENCY,
        );
        let live_ledger: Arc<dyn gateway_metering::LedgerStore> = match s3_store.clone() {
            Some(s3) => {
                let sink = Arc::new(ParquetSinkLedgerStore::new(metering_store, s3));
                usage_sink_drain = Some(sink.clone());
                sink
            }
            None => metering_store,
        };
        let meter = Meter::with_live_prices(live_prices.clone(), live_ledger, breaker.clone());
        if class_b_settings.enabled {
            let keys = class_b_keys
                .clone()
                .ok_or("Class B is enabled without master keys")?;
            let (class_b_state, class_b_runner) = build_class_b_runtime(
                pg_class_b,
                keys,
                &class_b_settings,
                pg.clone(),
                admin_token.clone(),
                state.metrics.clone(),
                breaker.clone(),
            )?;
            state = state
                .with_class_b(class_b_state)
                .with_runner(class_b_runner);
            info!("Class B custody routes and official CLI runner enabled");
        }
        let admin_auth_store: Arc<dyn AdminAuthStore> =
            Arc::new(PostgresAdminAuthStore::from_pool(pg.pool().clone()));
        state = state
            .with_stores(pg.clone(), pg)
            .with_pool_runtime(pool_runtime)
            .with_metering(meter, breaker, report_store.clone())
            .with_outcome_store(report_store)
            .with_transcript_stores(transcripts, report_transcripts)
            .with_admin_auth(admin_auth_store, Vec::new(), None);
    } else {
        eprintln!(
            "WARNING: DATABASE_URL is not set; using ephemeral in-memory store (app tokens, pools, and usage ledger will be lost on restart)"
        );
        warn!(
            "DATABASE_URL is not set; using ephemeral in-memory store (app tokens, pools, and usage ledger will be lost on restart)"
        );
        let mem = Arc::new(InMemoryStore::new());
        let keys = match envelope_keys {
            Some(keys) => keys,
            None => Arc::new(EnvelopeKeys::ephemeral()?),
        };
        let pool_runtime = PoolRuntime::in_memory(replica_id.clone(), Some(keys), refresher);
        if class_b_settings.enabled {
            let class_b_keys = class_b_keys
                .clone()
                .ok_or("Class B is enabled without master keys")?;
            let mem_class_b = Arc::new(InMemoryClassBStore::default());
            let (class_b_state, class_b_runner) = build_class_b_runtime(
                mem_class_b,
                class_b_keys,
                &class_b_settings,
                mem.clone(),
                admin_token.clone(),
                state.metrics.clone(),
                state.breaker.clone(),
            )?;
            state = state
                .with_class_b(class_b_state)
                .with_runner(class_b_runner);
            info!("Class B custody routes and official CLI runner enabled (in-memory store)");
        }
        let mem_metering = Arc::new(InMemoryMeteringStore::new());
        let mem_breaker = CircuitBreaker::new(mem_metering.clone(), RunawayLimits::default());
        let live_ledger: Arc<dyn gateway_metering::LedgerStore> = match s3_store.clone() {
            Some(s3) => {
                let sink = Arc::new(ParquetSinkLedgerStore::new(mem_metering.clone(), s3));
                usage_sink_drain = Some(sink.clone());
                sink
            }
            None => mem_metering.clone(),
        };
        let mem_meter =
            Meter::with_live_prices(live_prices.clone(), live_ledger, mem_breaker.clone());
        let active_mem_store: Arc<dyn TranscriptStore> = match s3_store.clone() {
            Some(s3) => s3,
            None => Arc::new(InMemoryTranscriptStore::new()),
        };
        let mem_transcripts = TranscriptRecorder::new(
            active_mem_store,
            TranscriptRecorderConfig {
                spool_dir,
                ..TranscriptRecorderConfig::default()
            },
        );
        let admin_auth_store: Arc<dyn AdminAuthStore> = Arc::new(InMemoryAdminAuthStore::new());
        state = state
            .with_stores(mem.clone(), mem)
            .with_pool_runtime(pool_runtime)
            .with_metering(mem_meter, mem_breaker, mem_metering.clone())
            .with_outcome_store(mem_metering)
            .with_transcripts(mem_transcripts)
            .with_admin_auth(admin_auth_store, Vec::new(), None);
    }

    // Initialize OIDC providers, Tailscale auth, and reconcile bootstrap admin users.
    let mut oidc_clients = Vec::with_capacity(state.config.auth.oidc.providers.len());
    for provider in &state.config.auth.oidc.providers {
        let secret_env = provider.effective_client_secret_env();
        let client_secret = match std::env::var(&secret_env) {
            Ok(val) if !val.trim().is_empty() => val,
            _ if provider.client_secret_env.is_some() => {
                return Err(format!(
                    "OIDC provider \"{}\" requires environment variable \"{secret_env}\" to be set and non-empty",
                    provider.id
                )
                .into());
            }
            _ => String::new(),
        };
        let client = gateway_admin::OidcClient::from_config(
            provider,
            client_secret,
            &state.config.auth.external_urls,
        )
        .map_err(|e| {
            format!(
                "failed to initialize OIDC provider \"{}\": {e}",
                provider.id
            )
        })?;
        oidc_clients.push(Arc::new(client));
    }
    let tailscale_auth = if let Some(ts_cfg) = &state.config.auth.tailscale {
        let trusted = state.config.auth.parsed_trusted_proxies()?;
        let oauth_id = std::env::var(ts_cfg.effective_oauth_client_id_env())
            .ok()
            .filter(|s| !s.is_empty());
        let oauth_secret = std::env::var(ts_cfg.effective_oauth_client_secret_env())
            .ok()
            .filter(|s| !s.is_empty());
        let ts = gateway_admin::TailscaleAuth::from_config(ts_cfg, trusted, oauth_id, oauth_secret)
            .map_err(|e| format!("failed to initialize Tailscale auth: {e}"))?;
        Some(Arc::new(ts))
    } else {
        None
    };
    if !state.config.auth.bootstrap_users.is_empty() {
        let default_tailnet = state
            .config
            .auth
            .tailscale
            .as_ref()
            .map(|t| t.tailnet.as_str());
        gateway_admin::reconcile_bootstrap_users(
            state.admin_auth_store.as_ref(),
            &state.config.auth.bootstrap_users,
            default_tailnet,
            |k| std::env::var(k).ok(),
        )
        .await
        .map_err(|e| format!("failed to reconcile bootstrap admin users: {e}"))?;
        info!(
            count = state.config.auth.bootstrap_users.len(),
            "reconciled bootstrap admin users"
        );
    }
    state.oidc_providers = oidc_clients;
    state.tailscale_auth = tailscale_auth;

    if let Some(connect_proxy) = build_connect_proxy(
        &connect_proxy_settings,
        state.app_store.clone(),
        state.drain.clone(),
    )? {
        state = state.with_connect_proxy(connect_proxy);
        info!("allowlisted HTTP CONNECT proxy enabled");
    }

    let refresh_manager = state.pool_runtime.refresh_manager();
    if let (Some(manager), Some(path)) = (
        refresh_manager.as_deref(),
        unstored_fallback_path.as_deref(),
    ) {
        recover_unstored_refreshes(manager, path).await;
    }

    let shutdown_cancel = CancellationToken::new();
    let drain = state.drain.clone();
    let breaker = state.breaker.clone();
    let meter = state.meter.clone();
    let runner = state.runner.clone();
    let transcripts = state.transcripts.clone();
    let stream_cancel = state.stream_cancel.clone();
    let watch_cancel = CancellationToken::new();
    // Keep abandonment threshold well past total upstream + request/response timeouts and the
    // configured voice max_session_secs so live slow turns and voice sessions are not reaped
    // prematurely (M2 / B1).
    let abandoned_after = abandoned_after_for_config(&state.config);
    let watch_handle = spawn_metering_background_tasks(
        breaker.clone(),
        meter,
        watch_cancel.clone(),
        ABANDONED_REAP_INTERVAL,
        abandoned_after,
    );
    let pricing_handle = price_syncer.spawn_background_loop(watch_cancel.clone());
    let session_prune_store = state.admin_auth_store.clone();
    let session_prune_cancel = watch_cancel.clone();
    let _session_prune_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = session_prune_cancel.cancelled() => break,
                _ = interval.tick() => {
                    if let Err(err) = session_prune_store.prune_expired_sessions(chrono::Utc::now()).await {
                        warn!(error = %err, "failed to prune expired admin sessions");
                    }
                }
            }
        }
    });
    let s3_flush_cancel = CancellationToken::new();
    let s3_flush_handle = s3_store
        .as_ref()
        .map(|s3| s3.spawn_flush_loop(s3_flush_cancel.clone()));
    let maintenance = spawn_pool_maintenance(
        state.pool_runtime.affinity_store(),
        refresh_manager.clone(),
        DEFAULT_MAINTENANCE_INTERVAL,
        shutdown_cancel.clone(),
    );
    let lease_reconciler = state
        .class_b
        .as_ref()
        .and_then(|cb| cb.lease_gate.clone())
        .map(|gate| spawn_lease_reconciler(gate, LEASE_RECONCILE_INTERVAL, watch_cancel.clone()));
    let app = build_router(state);

    let listener = TcpListener::bind(addr).await?;
    info!(
        %addr,
        admin_ui_enabled,
        upstream_count,
        shutdown_grace_secs = shutdown_grace.as_secs(),
        shutdown_budget_secs = shutdown_budgets.total.as_secs(),
        "agent-gateway server listening"
    );

    let (shutdown_started_tx, shutdown_started_rx) = oneshot::channel::<Instant>();
    let mut serve = std::pin::pin!(serve(
        listener,
        app,
        &limits,
        shutdown_signal(drain.clone(), shutdown_cancel.clone(), shutdown_started_tx),
    ));

    let runner_budget_on_signal = runner_shutdown_budget
        .unwrap_or_else(|| shutdown_budgets.total.saturating_sub(post_serve_reserve));
    let (shutdown_start, mut runner_shutdown_task) = tokio::select! {
        () = &mut serve => {
            let started = Instant::now();
            let task = spawn_runner_shutdown(runner.clone(), runner_budget_on_signal);
            (started, task)
        }
        started = shutdown_started_rx => {
            let started = started.unwrap_or_else(|_| Instant::now());
            // Start Class B Runner::shutdown concurrently with HTTP drain as soon as SIGTERM
            // arrives so CLIs have their full stop_grace + persistence overhead inside the budget.
            let task = spawn_runner_shutdown(runner.clone(), runner_budget_on_signal);
            let serve_deadline = started + shutdown_budgets.total.saturating_sub(post_serve_reserve);
            let serve_budget = shutdown_budgets
                .serve
                .min(serve_deadline.saturating_duration_since(Instant::now()));
            if tokio::time::timeout(serve_budget, &mut serve).await.is_err() {
                warn!(
                    serve_budget_secs = serve_budget.as_secs(),
                    "HTTP shutdown budget exceeded with open connections; cancelling active streams and proceeding to cleanup"
                );
                // Cancel remaining active proxy and voice streams so their turns settle cleanly before
                // CircuitBreaker::drain() runs (M4). Advance the drain phase to `Stopped` so hard-cancel
                // waiters unblock immediately without regressing a controller that already stopped.
                stream_cancel.cancel();
                drain.mark_stopped();
                const MAX_STREAM_SETTLE_BUDGET: Duration = Duration::from_secs(2);
                let settle_budget = serve_deadline
                    .saturating_duration_since(Instant::now())
                    .min(MAX_STREAM_SETTLE_BUDGET);
                if settle_budget > Duration::ZERO
                    && tokio::time::timeout(settle_budget, &mut serve)
                        .await
                        .is_err()
                {
                    warn!(
                        settle_budget_ms = settle_budget.as_millis(),
                        "active streams did not finish settling within bounded wait after cancel"
                    );
                }
            }
            (started, task)
        }
    };

    let shutdown_deadline = shutdown_start + shutdown_budgets.total;
    let non_breaker_deadline = shutdown_deadline - (breaker_reserve + s3_reserve);
    let pre_transcript_deadline = non_breaker_deadline - transcript_reserve;
    let remaining_total = || shutdown_deadline.saturating_duration_since(Instant::now());
    let remaining_before_breaker =
        || non_breaker_deadline.saturating_duration_since(Instant::now());
    let remaining_before_transcript =
        || pre_transcript_deadline.saturating_duration_since(Instant::now());

    let maint_budget = shutdown_budgets
        .maintenance
        .min(remaining_before_transcript());
    let _ = maintenance.shutdown(maint_budget).await;

    if let Some(refresh_manager) = refresh_manager {
        let drain_budget = shutdown_budgets.refresh_drain_budget(remaining_before_transcript());
        let drained = refresh_manager.drain(drain_budget).await;
        if !drained.unstored.is_empty() {
            let persist_budget = remaining_before_transcript();
            let report = persist_unstored_refreshes(
                refresh_manager.as_ref(),
                &drained.unstored,
                persist_budget,
                unstored_fallback_path.as_deref(),
            )
            .await;
            if !report.lost.is_empty() {
                warn!(
                    lost_accounts = ?report.lost,
                    stored_accounts = ?report.stored_in_pool_store,
                    fallback_accounts = ?report.written_to_fallback,
                    "shutdown completed with unpersisted OAuth refresh results"
                );
            }
        }
        if !drained.unfinished.is_empty() {
            warn!(
                unfinished_count = drained.unfinished.len(),
                unfinished_accounts = ?drained.unfinished,
                "OAuth refresh drain finished with unfinished in-flight refreshes"
            );
        } else if drained.unstored.is_empty() {
            info!("OAuth refresh manager drained cleanly");
        }
    }

    // Ensure any remaining streaming turns are cancelled before draining the circuit breaker (M4).
    stream_cancel.cancel();

    // Wait for the concurrent Class B runner shutdown before exiting, ensuring honest reporting on
    // zero budget, timeout, or task failure.
    if let Some(task) = runner_shutdown_task.take() {
        match task.await {
            Ok((budget, _)) if budget.is_zero() => {
                warn!("Class B runner shutdown skipped: zero remaining shutdown budget");
            }
            Ok((budget, false)) => {
                warn!(
                    runner_budget_secs = budget.as_secs(),
                    "Class B runner shutdown timed out before all CLIs persisted their logins"
                );
            }
            Ok((_, true)) => {
                info!("Class B runner shut down cleanly");
            }
            Err(err) => {
                warn!(%err, "Class B runner shutdown task failed before completing");
            }
        }
    }

    // Stop CircuitBreaker::watch, abandoned-reservation reaper, and lease reconciler promptly
    // after HTTP stops, sharing a single 2s deadline before CircuitBreaker::drain.
    watch_cancel.cancel();
    let background_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let watch_abort = watch_handle.abort_handle();
    if tokio::time::timeout_at(background_deadline, watch_handle)
        .await
        .is_err()
    {
        watch_abort.abort();
        warn!("metering background watcher timed out on shutdown; aborted");
    }
    let pricing_abort = pricing_handle.abort_handle();
    if tokio::time::timeout_at(background_deadline, pricing_handle)
        .await
        .is_err()
    {
        pricing_abort.abort();
        warn!("pricing catalog background syncer timed out on shutdown; aborted");
    }
    if let Some(reconciler_handle) = lease_reconciler {
        let reconciler_abort = reconciler_handle.abort_handle();
        if tokio::time::timeout_at(background_deadline, reconciler_handle)
            .await
            .is_err()
        {
            reconciler_abort.abort();
            warn!("Class B lease reconciler timed out on shutdown; aborted");
        }
    }

    // Drain all in-flight transcript writes within the dedicated reserved budget (PR #31 H5).
    let transcript_budget = remaining_before_breaker().min(MAX_TRANSCRIPT_DRAIN_BUDGET);
    let unfinished_transcripts = transcripts.drain(transcript_budget).await;
    if unfinished_transcripts > 0 {
        warn!(
            unfinished_transcripts,
            transcript_budget_ms = transcript_budget.as_millis(),
            "transcript drain finished with unfinished writes"
        );
    } else {
        info!("transcript recorder drained cleanly");
    }

    // Drain any in-flight breaker settlements within the dedicated reserved budget BEFORE
    // stopping the S3 flush loop and draining mirror queues so late-settled usage rows are
    // captured and flushed without starving the S3 flush reserve.
    let breaker_budget = remaining_total()
        .saturating_sub(s3_reserve)
        .min(MAX_BREAKER_DRAIN_BUDGET);
    if breaker_budget.is_zero() {
        warn!("circuit breaker drain skipped: zero remaining shutdown budget");
    } else if !drain_breaker_bounded(&breaker, breaker_budget).await {
        warn!(
            breaker_budget_secs = breaker_budget.as_secs(),
            "circuit breaker drain timed out before exit"
        );
    }

    // Stop the periodic S3 Parquet flush loop, drain both the dual transcript mirror queue and
    // the usage mirror queue, and then run the final deadline-bounded S3 flush (spilling any
    // in-flight or buffered rows atomically to disk if S3 stalls).
    s3_flush_cancel.cancel();
    if let Some(flush_handle) = s3_flush_handle {
        let abort = flush_handle.abort_handle();
        let loop_wait = remaining_total().min(Duration::from_millis(500));
        if tokio::time::timeout(loop_wait, flush_handle).await.is_err() {
            abort.abort();
            warn!(
                loop_wait_ms = loop_wait.as_millis(),
                "S3 Parquet periodic flush loop did not stop promptly; proceeding to deadline-bounded drain and spill"
            );
        }
    }
    if s3_store.is_some() {
        let s3_budget = remaining_total().min(MAX_S3_FINAL_FLUSH_BUDGET);
        let s3_deadline = tokio::time::Instant::now() + s3_budget;
        // Drain both mirror queues BEFORE running the final S3 flush so neither can starve the
        // other or eat the entire flush deadline before the second queue starts draining.
        let mirror_budget = s3_budget / 2;
        let mirror_deadline = tokio::time::Instant::now() + mirror_budget;
        match (&dual_transcript_store, &usage_sink_drain) {
            (Some(dual), Some(sink)) => {
                tokio::join!(
                    dual.drain_mirror(mirror_deadline),
                    sink.drain(mirror_deadline)
                );
            }
            (Some(dual), None) => {
                dual.drain_mirror(mirror_deadline).await;
            }
            (None, Some(sink)) => {
                sink.drain(mirror_deadline).await;
            }
            (None, None) => {}
        }
        if let Some(ref s3) = s3_store {
            if let Err(err) = s3.flush_with_deadline(s3_deadline).await {
                warn!(
                    %err,
                    s3_budget_ms = s3_budget.as_millis(),
                    "final S3 Parquet flush finished with error (unflushed rows spilled or counted as dropped)"
                );
            }
        }
    }

    info!("agent-gateway server stopped");
    Ok(())
}

async fn shutdown_signal(
    drain: gateway_core::DrainController,
    cancel: CancellationToken,
    shutdown_started_tx: oneshot::Sender<Instant>,
) {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received SIGINT, starting 3-phase graceful drain"),
        _ = terminate => info!("received SIGTERM, starting 3-phase graceful drain"),
    }

    // Cancel background pool maintenance immediately on signal so no new refresh/purge cycles start
    // while HTTP connections drain.
    cancel.cancel();
    let _ = shutdown_started_tx.send(Instant::now());

    let drained_cleanly = drain.run_graceful_drain().await;
    if drained_cleanly {
        info!("graceful drain completed with zero inflight requests");
    } else {
        warn!("graceful drain timed out with inflight requests remaining");
    }
}

fn main_postgres_options() -> PostgresOptions {
    PostgresOptions {
        max_size: Some(MAIN_POOL_MAX_SIZE),
        ..PostgresOptions::default()
    }
}

fn migrate_postgres_options() -> PostgresOptions {
    PostgresOptions {
        max_size: Some(MIGRATE_POOL_MAX_SIZE),
        ..PostgresOptions::default()
    }
}

fn abandoned_after_for_config(config: &GatewayConfig) -> Duration {
    let text_timeout_secs = u64::from(config.limits.upstream_total_timeout_secs)
        .saturating_add(u64::from(config.limits.body_read_timeout_secs))
        .saturating_add(u64::from(config.limits.response_write_timeout_secs));
    let voice_timeout_secs = config
        .voice
        .as_ref()
        .map_or(0, |voice| voice.limits.max_session_secs);
    Duration::from_secs(
        text_timeout_secs
            .max(voice_timeout_secs)
            .saturating_add(300),
    )
    .max(Duration::from_secs(600))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_core::{VoiceConfig, VoiceLimitsConfig};

    fn test_voice_limits(max_session_secs: u64) -> VoiceLimitsConfig {
        VoiceLimitsConfig {
            max_request_bytes: 65_536,
            max_upload_bytes: 1_048_576,
            max_response_bytes: 1_048_576,
            max_frame_bytes: 65_536,
            max_message_bytes: 65_536,
            max_concurrent: 16,
            max_concurrent_per_app: 4,
            connect_timeout_secs: 5,
            response_timeout_secs: 30,
            idle_timeout_secs: 60,
            request_timeout_secs: 30,
            max_session_secs,
            max_messages_per_second: 50,
            budget_step_secs: 5,
        }
    }

    #[test]
    fn abandoned_after_covers_voice_max_session_secs() {
        let mut config = GatewayConfig::default();
        config.limits.upstream_total_timeout_secs = 60;
        config.limits.body_read_timeout_secs = 30;
        config.limits.response_write_timeout_secs = 30;
        config.voice = Some(VoiceConfig {
            limits: test_voice_limits(7_200),
            routes: Vec::new(),
            public_headers: Vec::new(),
        });

        assert_eq!(
            abandoned_after_for_config(&config),
            Duration::from_secs(7_200 + 300)
        );
    }

    #[test]
    fn abandoned_after_uses_text_budget_when_larger_and_floors_at_600s() {
        let mut config = GatewayConfig::default();
        config.limits.upstream_total_timeout_secs = 600;
        config.limits.body_read_timeout_secs = 60;
        config.limits.response_write_timeout_secs = 60;
        config.voice = Some(VoiceConfig {
            limits: test_voice_limits(120),
            routes: Vec::new(),
            public_headers: Vec::new(),
        });
        assert_eq!(
            abandoned_after_for_config(&config),
            Duration::from_secs(600 + 60 + 60 + 300)
        );

        config.limits.upstream_total_timeout_secs = 30;
        config.limits.body_read_timeout_secs = 10;
        config.limits.response_write_timeout_secs = 10;
        config.voice = None;
        assert_eq!(
            abandoned_after_for_config(&config),
            Duration::from_secs(600)
        );
    }

    #[test]
    fn parse_bool_str_and_cli_migrate_only_work() {
        assert!(parse_bool_str("TEST_FLAG", "", true).unwrap());
        assert!(!parse_bool_str("TEST_FLAG", "", false).unwrap());
        assert!(parse_bool_str("TEST_FLAG", "true", false).unwrap());
        assert!(parse_bool_str("TEST_FLAG", "1", false).unwrap());
        assert!(parse_bool_str("TEST_FLAG", "YES", false).unwrap());
        assert!(!parse_bool_str("TEST_FLAG", "false", true).unwrap());
        assert!(!parse_bool_str("TEST_FLAG", "0", true).unwrap());
        assert!(!parse_bool_str("TEST_FLAG", "No", true).unwrap());
        let bad_bool_err = parse_bool_str("TEST_FLAG", "super-secret-value", true).unwrap_err();
        assert!(
            !bad_bool_err.contains("super-secret-value"),
            "{bad_bool_err}"
        );

        assert!(!parse_cli_migrate_only(&[]).unwrap());
        assert!(parse_cli_migrate_only(&[std::ffi::OsString::from("--migrate-only")]).unwrap());

        let bad_flag_err = parse_cli_migrate_only(&[std::ffi::OsString::from(
            "--database-url=postgres://u:hunter2@h/db",
        )])
        .unwrap_err();
        assert!(!bad_flag_err.contains("hunter2"), "{bad_flag_err}");

        let bad_short_err =
            parse_cli_migrate_only(&[std::ffi::OsString::from("-phunter2")]).unwrap_err();
        assert!(!bad_short_err.contains("hunter2"), "{bad_short_err}");

        let bad_pos_err =
            parse_cli_migrate_only(&[std::ffi::OsString::from("postgres://u:hunter2@h/db")])
                .unwrap_err();
        assert!(!bad_pos_err.contains("hunter2"), "{bad_pos_err}");

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = std::ffi::OsString::from_vec(b"--x=hunter2\xff".to_vec());
            let err = parse_cli_migrate_only(&[non_utf8]).unwrap_err();
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    #[test]
    fn postgres_options_cap_main_and_migrate_pools() {
        assert_eq!(main_postgres_options().max_size, Some(MAIN_POOL_MAX_SIZE));
        assert_eq!(
            migrate_postgres_options().max_size,
            Some(MIGRATE_POOL_MAX_SIZE)
        );
    }
}
