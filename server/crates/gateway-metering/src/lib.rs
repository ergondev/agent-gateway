//! Metering, caps and runaway protection for text and voice turns.
//!
//! [`Meter::admit`] checks the model allowlist, the caps of the app and the runaway breaker. It returns a [`Turn`], and
//! [`Turn::settle`] records the real use. All money is whole micro-USD, and each daily cap starts again at midnight ICT.
//!
//! ```
//! # use std::sync::Arc;
//! # use chrono::Utc;
//! # use gateway_core::{ProviderKind, RequestAttribution, Track};
//! use gateway_metering::{
//!     AppPolicy, Attribution, Caps, CircuitBreaker, Fingerprint, InMemoryMeteringStore, MeteringError, Meter, Modality,
//!     PriceCatalog, RunawayLimits, TurnReport, TurnRequest, Usage,
//! };
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), MeteringError> {
//! let store = Arc::new(InMemoryMeteringStore::new());
//! let breaker = CircuitBreaker::new(store.clone(), RunawayLimits::default());
//! let prices = PriceCatalog::empty().overlay_toml(r#"
//! [[prices]]
//! provider = "anthropic"
//! models = ["claude-*"]
//! rates = [
//!     { unit = "input_token", usd_micros = 4_000_000, per = 1_000_000 },
//!     { unit = "output_token", usd_micros = 20_000_000, per = 1_000_000 },
//! ]
//! "#).unwrap();
//! let meter = Meter::new(prices, store, breaker);
//! // Each replica needs this task. It stops turns when another replica opens a circuit.
//! let watched = meter.clone();
//! tokio::spawn(async move { watched.breaker().watch().await });
//!
//! let policy = AppPolicy {
//!     allowed_models: vec!["claude-*".to_string()],
//!     daily: Caps { usd_micros: Some(5_000_000), tokens: None },
//!     ..AppPolicy::default()
//! };
//! let headers = RequestAttribution::from_raw_headers("billing", None, None, Some("planner"), Some("session-1")).unwrap();
//! let (provider, track) = (ProviderKind::Anthropic, Track::DirectHttp);
//! let request = TurnRequest {
//!     attribution: Attribution::new(headers, provider, "claude-opus-5-6", Modality::Text, track),
//!     estimate: Usage { input_tokens: 2_000, output_tokens: 8_000, ..Usage::default() },
//!     fingerprint: Some(Fingerprint::of("the last message")),
//! };
//! let turn = meter.admit(request, &policy, Utc::now()).await?;
//!
//! # async fn call_provider() -> Usage { Usage { input_tokens: 1_900, output_tokens: 700, ..Usage::default() } }
//! let usage = tokio::select! {
//!     // The breaker stops a turn that already runs.
//!     refusal = turn.aborted() => return Err(refusal.into()),
//!     usage = call_provider() => usage,
//! };
//! turn.settle(TurnReport::answered(usage), Utc::now()).await?;
//!
//! // Before the process exits, wait for the turns that ended without their client.
//! meter.breaker().drain().await;
//! # Ok(())
//! # }
//! ```
//!
//! # What the gateway must do
//!
//! - Give the Postgres pool and its connections the time limits that [`PostgresMeteringStore::from_pool`] names, and call
//!   [`PostgresMeteringStore::run_migrations`] before the first turn.
//! - Run [`CircuitBreaker::watch`] in each replica, and call [`CircuitBreaker::drain`] before the process exits.
//! - Limit how many requests an app may send. A turn that the provider refuses costs nothing, but it leaves a ledger row.
//! - Delete old ledger rows that have settled. Nothing in this crate deletes them.
//! - Send only a [`Refusal`] to a client. A store error is for the log.
#![forbid(unsafe_code)]

mod breaker;
mod day;
mod efficiency;
mod ledger;
mod memory;
mod meter;
mod policy;
mod postgres;
mod pricing;
mod pricing_sync;
mod refusal;
mod report;
mod runaway;
mod usage;

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Locks a mutex of this crate. No code panics while it holds one, so the data is always complete.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub use breaker::{CircuitBreaker, RunningTurn};
pub use day::IctDay;
pub use efficiency::{
    compute_efficiency_scores, inverse_normalized_score, outcome_quality_score,
    resolve_efficiency_window, EfficiencyGroupBy, EfficiencyOutcomeFilter, EfficiencyOutcomeRecord,
    EfficiencyOutcomeStore, EfficiencyQuery, EfficiencyScoreRow, EfficiencyScoresResponse,
    EfficiencyValidationError, EfficiencyWindow, NewEfficiencyOutcome, QualitySource,
    VerificationOutcome, DEFAULT_EFFICIENCY_LIMIT, INVALID_LEDGER_ID_MESSAGE,
    MAX_EFFICIENCY_FIELD_LEN, MAX_EFFICIENCY_LEDGER_ROWS, MAX_EFFICIENCY_LIMIT,
    MAX_EFFICIENCY_OUTCOME_ROWS, MAX_EFFICIENCY_WINDOW_DAYS, MAX_RECORDED_AT_FUTURE_SECS,
    MAX_RECORDED_AT_PAST_DAYS, MAX_REWORK_COUNT,
};
pub use ledger::{Attribution, DailyUsage, LedgerStore, NewTurn, Receipt};
pub use memory::InMemoryMeteringStore;
pub use meter::{Bill, Meter, Turn, TurnReport, TurnRequest};
pub use policy::{AppPolicy, CapReached, Caps, Charge, Measure};
pub use postgres::{PostgresMeteringStore, EFFICIENCY_SCHEMA_SQL, METERING_SCHEMA_SQL};
pub use pricing::{
    Cost, LivePriceCatalog, PriceCatalog, PriceCatalogStatus, PriceEntry, PriceError, Rate,
    DEFAULT_PRICING_REFRESH_SECS, DEFAULT_PRICING_RETRY_SECS, DEFAULT_PRICING_SOURCE_URL,
};
pub use pricing_sync::{
    redact_source_url, validate_pricing_source_url, PriceCatalogSyncer, PriceSyncConfig,
    PriceSyncError, DEFAULT_MANUAL_REFRESH_COOLDOWN_SECS, DEFAULT_MAX_CATALOG_BYTES,
    ENV_PRICING_CACHE_PATH, ENV_PRICING_OVERLAY_PATH, ENV_PRICING_REFRESH_SECS,
    ENV_PRICING_SOURCE_URL,
};
pub use refusal::{MeteringError, Refusal};
pub use report::{
    Dimension, LedgerCursor, LedgerRow, TimeBucket, UsageFilter, UsageQuery, UsageRollup,
};
pub use runaway::{
    Circuit, Event, Figures, Fingerprint, Outcome, RunawayLimits, RunawayStore, Scope, ScopeFilter,
    ScopeState, ScopeStatus, StoredScope, TripReason,
};
pub use usage::{Modality, Unit, Usage};
