use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_core::{ConfigError, ProviderKind};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::policy::match_model;
use crate::usage::{Unit, Usage};

/// Default upstream LiteLLM pricing catalog URL.
pub const DEFAULT_PRICING_SOURCE_URL: &str =
    "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json";

/// Default refresh interval for upstream pricing sync (24 hours).
pub const DEFAULT_PRICING_REFRESH_SECS: u64 = 86_400;

/// Default retry interval after a failed upstream pricing sync (1 hour).
pub const DEFAULT_PRICING_RETRY_SECS: u64 = 3_600;

const PER_MILLION: u64 = 1_000_000;
const PER_MILLION_MS: u64 = 1_000_000;
const SECONDS_PER_MILLION_MS: f64 = 1_000.0;
const MICROS_PER_USD: f64 = 1_000_000.0;

/// The price of `per` units, in micro-USD (1 USD is 1,000,000).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    pub unit: Unit,
    pub usd_micros: u64,
    pub per: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriceEntry {
    pub provider: ProviderKind,
    /// Model names. A final `*` matches every name with that prefix.
    pub models: Vec<String>,
    /// The smallest prompt that this entry prices. Zero is the base price and a larger value is a long-context tier.
    #[serde(default)]
    pub min_prompt_tokens: u64,
    pub rates: Vec<Rate>,
}

impl PriceEntry {
    fn rate(&self, unit: Unit) -> Option<Rate> {
        self.rates.iter().copied().find(|rate| rate.unit == unit)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PriceFile {
    pub(crate) prices: Vec<PriceEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PriceError {
    #[error("model \"{model}\" of provider \"{provider}\" has no price")]
    UnknownModel {
        provider: &'static str,
        model: String,
    },

    #[error("model \"{model}\" of provider \"{provider}\" has no price for {unit}")]
    UnknownUnit {
        provider: &'static str,
        model: String,
        unit: Unit,
    },
}

/// The cost of one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cost {
    /// The cost of everything that has a price. It stops at `i64::MAX`.
    pub usd_micros: i64,
    /// Something in the request has no price, so its real cost is more than `usd_micros`.
    pub unpriced: Option<PriceError>,
}

/// Status metadata describing the currently active pricing catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceCatalogStatus {
    pub source_url: Option<String>,
    pub fetched_at: Option<DateTime<Utc>>,
    pub stale: bool,
    pub last_error: Option<String>,
    pub entry_count: usize,
}

struct LivePriceState {
    catalog: Arc<PriceCatalog>,
    source_url: Option<String>,
    fetched_at: Option<DateTime<Utc>>,
    entry_count: usize,
    last_error: Option<String>,
    refresh_interval: Duration,
}

impl LivePriceState {
    fn status(&self, now: DateTime<Utc>) -> PriceCatalogStatus {
        let stale = match (&self.source_url, self.fetched_at) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(_), Some(fetched_at)) => {
                let age = now.signed_duration_since(fetched_at);
                let max_age = chrono::TimeDelta::from_std(self.refresh_interval)
                    .unwrap_or(chrono::TimeDelta::MAX);
                age > max_age
            }
        };
        PriceCatalogStatus {
            source_url: self.source_url.clone(),
            fetched_at: self.fetched_at,
            stale,
            last_error: self.last_error.clone(),
            entry_count: self.entry_count,
        }
    }
}

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|err| err.into_inner())
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|err| err.into_inner())
}

/// Thread-safe handle to the active [`PriceCatalog`] and its sync metadata.
///
/// Readers take a cheap `Arc` clone under a read lock. Background refreshes swap the active
/// catalog atomically without blocking or restarting requests.
#[derive(Clone)]
pub struct LivePriceCatalog {
    inner: Arc<RwLock<LivePriceState>>,
}

impl LivePriceCatalog {
    /// Wraps a static catalog (no upstream source URL; never marked stale).
    pub fn new(catalog: PriceCatalog) -> Self {
        let entry_count = catalog.entries().len();
        Self {
            inner: Arc::new(RwLock::new(LivePriceState {
                catalog: Arc::new(catalog),
                source_url: None,
                fetched_at: None,
                entry_count,
                last_error: None,
                refresh_interval: Duration::from_secs(DEFAULT_PRICING_REFRESH_SECS),
            })),
        }
    }

    pub fn empty() -> Self {
        Self::new(PriceCatalog::empty())
    }

    /// Returns a snapshot handle to the currently active catalog.
    pub fn current(&self) -> Arc<PriceCatalog> {
        Arc::clone(&read_lock(&self.inner).catalog)
    }

    /// Returns metadata describing the active catalog and whether it is stale.
    pub fn status(&self) -> PriceCatalogStatus {
        read_lock(&self.inner).status(Utc::now())
    }

    /// Returns both status metadata and flattened effective entries from one consistent snapshot.
    pub fn snapshot(&self) -> (PriceCatalogStatus, Vec<PriceEntry>) {
        let (status, catalog) = {
            let state = read_lock(&self.inner);
            (state.status(Utc::now()), Arc::clone(&state.catalog))
        };
        let entries = catalog.entries();
        (status, entries)
    }

    /// Calculates the cost of one request against the currently active catalog.
    pub fn cost(&self, provider: ProviderKind, model: &str, usage: &Usage) -> Cost {
        self.current().cost(provider, model, usage)
    }

    /// Configures the upstream source URL and refresh interval used for staleness tracking.
    pub fn set_source_config(&self, source_url: Option<String>, refresh_interval: Duration) {
        let mut state = write_lock(&self.inner);
        state.source_url = source_url;
        state.refresh_interval = refresh_interval;
    }

    /// Atomically replaces the active catalog and updates sync metadata.
    pub fn replace(
        &self,
        catalog: PriceCatalog,
        source_url: Option<String>,
        fetched_at: Option<DateTime<Utc>>,
        last_error: Option<String>,
    ) {
        let entry_count = catalog.entries().len();
        let mut state = write_lock(&self.inner);
        state.catalog = Arc::new(catalog);
        state.source_url = source_url;
        state.fetched_at = fetched_at;
        state.entry_count = entry_count;
        state.last_error = last_error;
    }

    /// Records a sync failure without replacing the active catalog or `fetched_at`.
    pub fn record_error(&self, error: String) {
        write_lock(&self.inner).last_error = Some(error);
    }
}

impl Default for LivePriceCatalog {
    fn default() -> Self {
        Self::empty()
    }
}

/// Prices for each provider and model.
///
/// The default catalogue is empty (no hardcoded model prices). Load synced upstream prices
/// (for example LiteLLM's `model_prices_and_context_window.json`) and optional operator overlays.
/// An overlay adds entries that always win over the entries below it.
#[derive(Debug, Clone)]
pub struct PriceCatalog {
    layers: Vec<Vec<PriceEntry>>,
}

impl Default for PriceCatalog {
    fn default() -> Self {
        Self::empty()
    }
}

impl PriceCatalog {
    /// An empty catalogue with zero model prices.
    pub fn empty() -> Self {
        Self { layers: Vec::new() }
    }

    /// Returns the effective entries across all layers, with higher layers shadowing lower layers
    /// for the same `(provider, model)` (including any lower-layer long-context tiers).
    pub fn entries(&self) -> Vec<PriceEntry> {
        let mut shadowed_models: BTreeSet<(&'static str, String)> = BTreeSet::new();
        let mut result = Vec::new();
        for layer in self.layers.iter().rev() {
            let mut layer_models: BTreeSet<(&'static str, String)> = BTreeSet::new();
            for entry in layer {
                let provider_key = entry.provider.as_str();
                let models: Vec<String> = entry
                    .models
                    .iter()
                    .filter(|model| !shadowed_models.contains(&(provider_key, (*model).clone())))
                    .cloned()
                    .collect();
                if !models.is_empty() {
                    for model in &models {
                        layer_models.insert((provider_key, model.clone()));
                    }
                    result.push(PriceEntry {
                        provider: entry.provider,
                        models,
                        min_prompt_tokens: entry.min_prompt_tokens,
                        rates: entry.rates.clone(),
                    });
                }
            }
            shadowed_models.extend(layer_models);
        }
        result.sort_by(|a, b| {
            let a_model = a.models.first().map(String::as_str).unwrap_or("");
            let b_model = b.models.first().map(String::as_str).unwrap_or("");
            (a.provider.as_str(), a_model, a.min_prompt_tokens).cmp(&(
                b.provider.as_str(),
                b_model,
                b.min_prompt_tokens,
            ))
        });
        result
    }

    pub fn overlay_toml(self, input: &str) -> Result<Self, ConfigError> {
        let file: PriceFile =
            toml::from_str(input).map_err(|e| ConfigError::TomlParse(e.to_string()))?;
        self.overlay(file.prices)
    }

    pub fn overlay_json(self, input: &str) -> Result<Self, ConfigError> {
        let file: PriceFile =
            serde_json::from_str(input).map_err(|e| ConfigError::JsonParse(e.to_string()))?;
        self.overlay(file.prices)
    }

    /// Parses LiteLLM's `model_prices_and_context_window.json` format and layers it on top.
    pub fn overlay_litellm_json(self, input: &str) -> Result<Self, ConfigError> {
        let entries = parse_litellm_prices(input)?;
        self.overlay(entries)
    }

    /// Reads a `.json` file (either `PriceFile` `{ "prices": [...] }` or LiteLLM map format) and
    /// every other file as TOML.
    pub fn overlay_file(self, path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let entries = match path.extension().and_then(|e| e.to_str()) {
            Some("json") => parse_json_prices_auto(&contents)?,
            _ => {
                let file: PriceFile =
                    toml::from_str(&contents).map_err(|e| ConfigError::TomlParse(e.to_string()))?;
                file.prices
            }
        };
        if entries.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "overlay_path".to_string(),
                message: "pricing overlay file contained zero valid price entries".to_string(),
            });
        }
        self.overlay(entries)
    }

    /// Parses either `PriceFile` JSON (`{ "prices": [...] }`) or LiteLLM map JSON.
    pub fn overlay_json_auto(self, input: &str) -> Result<Self, ConfigError> {
        let entries = parse_json_prices_auto(input)?;
        if entries.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "prices".to_string(),
                message: "pricing overlay contained zero valid price entries".to_string(),
            });
        }
        self.overlay(entries)
    }

    pub fn overlay(mut self, entries: Vec<PriceEntry>) -> Result<Self, ConfigError> {
        validate(&entries).map_err(|message| ConfigError::InvalidValue {
            field: "prices".to_string(),
            message,
        })?;
        self.layers.push(entries);
        Ok(self)
    }

    /// Calculates the cost of one request.
    ///
    /// The sum is exact and is rounded up once to a whole micro.
    pub fn cost(&self, provider: ProviderKind, model: &str, usage: &Usage) -> Cost {
        let extra = i64::try_from(usage.extra_usd_micros).unwrap_or(i64::MAX);
        let Some(entry) = self.entry(provider, model, usage.prompt_tokens()) else {
            if matches!(provider, ProviderKind::LocalLlm | ProviderKind::Basalt) {
                return Cost {
                    usd_micros: extra,
                    unpriced: None,
                };
            }
            return Cost {
                usd_micros: extra,
                unpriced: Some(PriceError::UnknownModel {
                    provider: provider.as_str(),
                    model: model.to_string(),
                }),
            };
        };

        // Tokens are the exact measure of audio. Its duration counts when there are no tokens, or when they have no price.
        let mut usage = *usage;
        let heard = usage.audio_input_tokens > 0 || usage.cache_read_audio_tokens > 0;
        if usage.audio_input_ms == 0 || (heard && entry.rate(Unit::AudioInputToken).is_some()) {
            usage.audio_input_ms = 0;
        } else {
            usage.audio_input_tokens = 0;
            usage.cache_read_audio_tokens = 0;
        }
        let spoken = usage.audio_output_tokens > 0;
        let tts_billed = usage.tts_characters > 0 && entry.rate(Unit::TtsCharacter).is_some();
        if usage.audio_output_ms == 0
            || (spoken && entry.rate(Unit::AudioOutputToken).is_some())
            || (tts_billed && entry.rate(Unit::AudioOutputMs).is_none())
        {
            usage.audio_output_ms = 0;
        } else {
            usage.audio_output_tokens = 0;
        }
        // For token-priced TTS models (such as `gpt-4o-mini-tts`) that have no `TtsCharacter`
        // rate, exact `input_tokens` supersede the character estimate when both are present.
        if usage.input_tokens > 0
            && entry.rate(Unit::TtsCharacter).is_none()
            && entry.rate(Unit::InputToken).is_some()
        {
            usage.tts_characters = 0;
        }

        let mut lines: Vec<(u64, Rate)> = Vec::new();
        lines.extend(entry.rate(Unit::Request).map(|rate| (1, rate)));
        let mut unpriced = None;
        for (quantity, unit, fallback) in [
            (usage.input_tokens, Unit::InputToken, None),
            (usage.output_tokens, Unit::OutputToken, None),
            (
                usage.cache_read_tokens,
                Unit::CacheReadToken,
                Some(Unit::InputToken),
            ),
            (
                usage.cache_read_audio_tokens,
                Unit::CacheReadAudioToken,
                Some(Unit::AudioInputToken),
            ),
            (
                usage.cache_write_tokens,
                Unit::CacheWriteToken,
                Some(Unit::InputToken),
            ),
            (
                usage.cache_write_long_tokens,
                Unit::CacheWriteLongToken,
                None,
            ),
            (
                usage.reasoning_tokens,
                Unit::ReasoningToken,
                Some(Unit::OutputToken),
            ),
            (
                usage.tts_characters,
                Unit::TtsCharacter,
                Some(Unit::InputToken),
            ),
            (usage.audio_input_ms, Unit::AudioInputMs, None),
            (usage.audio_output_ms, Unit::AudioOutputMs, None),
            (usage.audio_input_tokens, Unit::AudioInputToken, None),
            (usage.audio_output_tokens, Unit::AudioOutputToken, None),
        ] {
            let rate = entry.rate(unit).or_else(|| entry.rate(fallback?));
            match rate {
                _ if quantity == 0 => {}
                Some(rate) => lines.push((quantity, rate)),
                None => {
                    unpriced.get_or_insert(PriceError::UnknownUnit {
                        provider: provider.as_str(),
                        model: model.to_string(),
                        unit,
                    });
                }
            }
        }
        Cost {
            usd_micros: total(&lines).saturating_add(extra),
            unpriced,
        }
    }

    /// Finds the last layer that knows the model, then its closest name, then its highest tier for the prompt.
    fn entry(&self, provider: ProviderKind, model: &str, prompt: u64) -> Option<&PriceEntry> {
        self.layers.iter().rev().find_map(|layer| {
            layer
                .iter()
                .filter(|entry| entry.provider == provider && entry.min_prompt_tokens <= prompt)
                .filter_map(|entry| {
                    let closeness = entry.models.iter().filter_map(|m| match_model(m, model));
                    Some((closeness.max()?, entry))
                })
                .max_by_key(|(closeness, entry)| (*closeness, entry.min_prompt_tokens))
                .map(|(_, entry)| entry)
        })
    }
}

/// Parses either a `PriceFile` JSON document (`{ "prices": [...] }`) or LiteLLM's
/// `model_prices_and_context_window.json` object map.
pub fn parse_json_prices_auto(input: &str) -> Result<Vec<PriceEntry>, ConfigError> {
    let value: Value =
        serde_json::from_str(input).map_err(|e| ConfigError::JsonParse(e.to_string()))?;
    let Some(map) = value.as_object() else {
        return Err(ConfigError::JsonParse(
            "expected a JSON object for price catalog".to_string(),
        ));
    };
    if map.contains_key("prices") {
        let file: PriceFile =
            serde_json::from_value(value).map_err(|e| ConfigError::JsonParse(e.to_string()))?;
        validate(&file.prices).map_err(|message| ConfigError::InvalidValue {
            field: "prices".to_string(),
            message,
        })?;
        Ok(file.prices)
    } else {
        parse_litellm_map(map)
    }
}

/// Parses either JSON (`PriceFile` or LiteLLM map) or TOML (`PriceFile`).
pub fn parse_price_entries_auto(input: &str) -> Result<Vec<PriceEntry>, ConfigError> {
    let trimmed = input.trim_start();
    if trimmed.starts_with('{') {
        parse_json_prices_auto(trimmed)
    } else {
        let file: PriceFile =
            toml::from_str(input).map_err(|e| ConfigError::TomlParse(e.to_string()))?;
        validate(&file.prices).map_err(|message| ConfigError::InvalidValue {
            field: "prices".to_string(),
            message,
        })?;
        Ok(file.prices)
    }
}

/// Parses LiteLLM's `model_prices_and_context_window.json` format into validated [`PriceEntry`] rows.
///
/// Entries with unsupported providers, non-object metadata (such as `sample_spec`), missing rates,
/// or negative/non-finite/non-numeric cost values are skipped cleanly.
pub fn parse_litellm_prices(input: &str) -> Result<Vec<PriceEntry>, ConfigError> {
    let map: Map<String, Value> =
        serde_json::from_str(input).map_err(|e| ConfigError::JsonParse(e.to_string()))?;
    parse_litellm_map(&map)
}

fn parse_litellm_map(map: &Map<String, Value>) -> Result<Vec<PriceEntry>, ConfigError> {
    // Process unprefixed keys before prefixed keys so canonical entries win if both exist.
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_by_key(|k| (k.contains('/'), k.as_str()));

    let mut seen: BTreeSet<(&'static str, String, u64)> = BTreeSet::new();
    let mut entries = Vec::new();

    for raw_key in keys {
        if raw_key == "sample_spec" || raw_key.is_empty() {
            continue;
        }
        let Some(obj) = map.get(raw_key).and_then(Value::as_object) else {
            continue;
        };
        let litellm_provider = obj
            .get("litellm_provider")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let Some((provider, model)) = infer_provider_and_model(raw_key, litellm_provider) else {
            continue;
        };
        if model.is_empty() || model.trim_end_matches('*').contains('*') {
            continue;
        }
        let provider_key = provider.as_str();
        if !seen.insert((provider_key, model.clone(), 0)) {
            continue;
        }

        let Some(mut base_rates) = extract_litellm_base_rates(obj) else {
            seen.remove(&(provider_key, model, 0));
            continue;
        };
        if base_rates.is_empty() {
            seen.remove(&(provider_key, model, 0));
            continue;
        }

        let Ok(tiers) = extract_litellm_tier_rates(provider, obj, &base_rates) else {
            seen.remove(&(provider_key, model, 0));
            continue;
        };
        for (min_prompt_tokens, tier_rates) in tiers {
            if seen.insert((provider_key, model.clone(), min_prompt_tokens)) {
                entries.push(PriceEntry {
                    provider,
                    models: vec![model.clone()],
                    min_prompt_tokens,
                    rates: tier_rates,
                });
            }
        }

        synthesize_audio_companion_rates(provider, &mut base_rates);
        entries.push(PriceEntry {
            provider,
            models: vec![model],
            min_prompt_tokens: 0,
            rates: base_rates,
        });
    }

    // Keep deterministic ordering with base tiers before long-context tiers.
    entries.sort_by(|a, b| {
        let a_model = a.models.first().map(String::as_str).unwrap_or("");
        let b_model = b.models.first().map(String::as_str).unwrap_or("");
        (a.provider.as_str(), a_model, a.min_prompt_tokens).cmp(&(
            b.provider.as_str(),
            b_model,
            b.min_prompt_tokens,
        ))
    });

    validate(&entries).map_err(|message| ConfigError::InvalidValue {
        field: "prices".to_string(),
        message,
    })?;
    Ok(entries)
}

fn infer_provider_and_model(
    raw_key: &str,
    litellm_provider: Option<&str>,
) -> Option<(ProviderKind, String)> {
    let provider = if let Some(lp) = litellm_provider {
        map_litellm_provider(&lp.to_ascii_lowercase())?
    } else if let Some((prefix, _)) = raw_key.split_once('/') {
        map_provider_prefix(&prefix.to_ascii_lowercase())?
    } else {
        infer_provider_from_model_name(&raw_key.to_ascii_lowercase())?
    };

    let model = strip_matching_provider_prefix(raw_key, provider);
    Some((provider, model.to_string()))
}

fn map_litellm_provider(lp: &str) -> Option<ProviderKind> {
    if lp == "vertex_ai" || lp.starts_with("vertex_ai-") || lp.starts_with("vertex_ai_") {
        return Some(ProviderKind::VertexAi);
    }
    match lp {
        "anthropic" | "anthropic_text" => Some(ProviderKind::Anthropic),
        "openai" | "text-completion-openai" => Some(ProviderKind::OpenAi),
        "gemini" | "google" => Some(ProviderKind::Gemini),
        "bedrock" | "bedrock_converse" => Some(ProviderKind::Bedrock),
        "xai" => Some(ProviderKind::Xai),
        "deepgram" => Some(ProviderKind::Deepgram),
        "elevenlabs" => Some(ProviderKind::ElevenLabs),
        "cloudflare" | "cloudflare_ai_gateway" => Some(ProviderKind::CloudflareAiGateway),
        "zai" => Some(ProviderKind::Zai),
        _ => None,
    }
}

fn map_provider_prefix(prefix: &str) -> Option<ProviderKind> {
    if prefix == "vertex_ai" || prefix.starts_with("vertex_ai-") || prefix.starts_with("vertex_ai_")
    {
        return Some(ProviderKind::VertexAi);
    }
    match prefix {
        "anthropic" => Some(ProviderKind::Anthropic),
        "openai" => Some(ProviderKind::OpenAi),
        "gemini" | "google" => Some(ProviderKind::Gemini),
        "bedrock" => Some(ProviderKind::Bedrock),
        "xai" => Some(ProviderKind::Xai),
        "deepgram" => Some(ProviderKind::Deepgram),
        "elevenlabs" => Some(ProviderKind::ElevenLabs),
        "cloudflare" | "cloudflare_ai_gateway" => Some(ProviderKind::CloudflareAiGateway),
        "zai" => Some(ProviderKind::Zai),
        _ => None,
    }
}

fn infer_provider_from_model_name(lower: &str) -> Option<ProviderKind> {
    if lower.starts_with("claude-") {
        Some(ProviderKind::Anthropic)
    } else if lower.starts_with("gpt-")
        || lower.starts_with("o1")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
        || lower.starts_with("codex-")
        || lower.starts_with("whisper-")
        || lower.starts_with("tts-")
        || lower.starts_with("text-embedding-")
    {
        Some(ProviderKind::OpenAi)
    } else if lower.starts_with("gemini-") {
        Some(ProviderKind::Gemini)
    } else if lower.starts_with("grok-") {
        Some(ProviderKind::Xai)
    } else if lower.starts_with("eleven_") {
        Some(ProviderKind::ElevenLabs)
    } else if lower.starts_with("nova-") {
        Some(ProviderKind::Deepgram)
    } else {
        None
    }
}

fn strip_matching_provider_prefix(raw_key: &str, provider: ProviderKind) -> &str {
    let Some((prefix, rest)) = raw_key.split_once('/') else {
        return raw_key;
    };
    let matches_provider = map_provider_prefix(&prefix.to_ascii_lowercase()) == Some(provider);
    if matches_provider && !rest.is_empty() {
        rest
    } else {
        raw_key
    }
}

/// Converts a per-unit USD float into a `Rate` in micro-USD per `per` units.
/// `scale_multiplier` is how many source units correspond to `per` target units
/// (e.g. `1_000_000.0` for per-token -> per 1M tokens, or `1_000.0` for per-second -> per 1,000,000 ms).
/// Returns `Err(())` if the field is present and invalid (negative, non-finite, non-numeric, or overflow).
fn parse_litellm_rate_scaled(
    obj: &Map<String, Value>,
    field: &str,
    unit: Unit,
    scale_multiplier: f64,
    per: u64,
) -> Result<Option<Rate>, ()> {
    let Some(value) = obj.get(field) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let cost_usd = value.as_f64().ok_or(())?;
    if !cost_usd.is_finite() || cost_usd < 0.0 {
        return Err(());
    }
    let scaled = cost_usd * MICROS_PER_USD * scale_multiplier;
    if !scaled.is_finite() || scaled < 0.0 || scaled > u64::MAX as f64 {
        return Err(());
    }
    Ok(Some(Rate {
        unit,
        usd_micros: scaled.round() as u64,
        per,
    }))
}

fn parse_litellm_rate(
    obj: &Map<String, Value>,
    field: &str,
    unit: Unit,
    per: u64,
) -> Result<Option<Rate>, ()> {
    parse_litellm_rate_scaled(obj, field, unit, per as f64, per)
}

fn parse_litellm_per_second_rate(
    obj: &Map<String, Value>,
    field: &str,
    unit: Unit,
) -> Result<Option<Rate>, ()> {
    parse_litellm_rate_scaled(obj, field, unit, SECONDS_PER_MILLION_MS, PER_MILLION_MS)
}

/// Derives companion audio duration rates from audio token or TTS character rates when LiteLLM
/// does not provide explicit per-second duration rates.
fn synthesize_audio_companion_rates(provider: ProviderKind, rates: &mut Vec<Rate>) {
    let has_unit = |rates: &[Rate], unit: Unit| rates.iter().any(|r| r.unit == unit);

    // Derive realtime/live audio duration fallback rates from audio token prices BEFORE checking
    // TTS character pricing so multimodal models with both `input_cost_per_character` and
    // `output_cost_per_audio_token` never receive a $0/ms AudioOutputMs rate.
    let (in_ms_per_million_tokens, out_ms_per_million_tokens) = match provider {
        ProviderKind::OpenAi => (100_000_000_u64, 50_000_000_u64),
        _ => (40_000_000_u64, 40_000_000_u64),
    };
    if !has_unit(rates, Unit::AudioInputMs) {
        if let Some(tok_rate) = rates
            .iter()
            .copied()
            .find(|r| r.unit == Unit::AudioInputToken)
        {
            if tok_rate.per == PER_MILLION {
                rates.push(Rate {
                    unit: Unit::AudioInputMs,
                    usd_micros: tok_rate.usd_micros,
                    per: in_ms_per_million_tokens,
                });
            }
        }
    }
    if !has_unit(rates, Unit::AudioOutputMs) {
        if let Some(tok_rate) = rates
            .iter()
            .copied()
            .find(|r| r.unit == Unit::AudioOutputToken)
        {
            if tok_rate.per == PER_MILLION {
                rates.push(Rate {
                    unit: Unit::AudioOutputMs,
                    usd_micros: tok_rate.usd_micros,
                    per: out_ms_per_million_tokens,
                });
            }
        }
    }

    // For pure TTS models billed per character (with no audio token or duration rate), synthesize
    // a zero-cost audio_output_ms companion rate so streaming duration metering under a USD cap
    // does not fail with ModelNotPriced.
    if has_unit(rates, Unit::TtsCharacter)
        && !has_unit(rates, Unit::AudioOutputMs)
        && !has_unit(rates, Unit::AudioOutputToken)
    {
        rates.push(Rate {
            unit: Unit::AudioOutputMs,
            usd_micros: 0,
            per: 1,
        });
    }
}

fn extract_litellm_base_rates(obj: &Map<String, Value>) -> Option<Vec<Rate>> {
    let token_fields = [
        ("input_cost_per_token", Unit::InputToken, PER_MILLION),
        ("output_cost_per_token", Unit::OutputToken, PER_MILLION),
        (
            "cache_read_input_token_cost",
            Unit::CacheReadToken,
            PER_MILLION,
        ),
        (
            "cache_creation_input_token_cost",
            Unit::CacheWriteToken,
            PER_MILLION,
        ),
        (
            "input_cost_per_audio_token",
            Unit::AudioInputToken,
            PER_MILLION,
        ),
        (
            "output_cost_per_audio_token",
            Unit::AudioOutputToken,
            PER_MILLION,
        ),
        (
            "cache_read_input_audio_token_cost",
            Unit::CacheReadAudioToken,
            PER_MILLION,
        ),
        (
            "output_cost_per_reasoning_token",
            Unit::ReasoningToken,
            PER_MILLION,
        ),
        ("input_cost_per_character", Unit::TtsCharacter, PER_MILLION),
    ];
    let mut rates = Vec::new();
    for (field, unit, per) in token_fields {
        if let Some(rate) = parse_litellm_rate(obj, field, unit, per).ok()? {
            rates.push(rate);
        }
    }

    // Long cache-write rates (1hr on Anthropic, 12hr on OpenAI).
    for field in [
        "cache_creation_input_token_cost_above_1hr",
        "cache_creation_input_token_cost_above_12hr",
    ] {
        if let Some(rate) =
            parse_litellm_rate(obj, field, Unit::CacheWriteLongToken, PER_MILLION).ok()?
        {
            rates.push(rate);
            break;
        }
    }

    // Per-second audio rates: prefer explicit `*_cost_per_second`, falling back to
    // `*_cost_per_audio_per_second`.
    for (fields, unit) in [
        (
            ["input_cost_per_second", "input_cost_per_audio_per_second"],
            Unit::AudioInputMs,
        ),
        (
            ["output_cost_per_second", "output_cost_per_audio_per_second"],
            Unit::AudioOutputMs,
        ),
    ] {
        for field in fields {
            if let Some(rate) = parse_litellm_per_second_rate(obj, field, unit).ok()? {
                rates.push(rate);
                break;
            }
        }
    }

    Some(rates)
}

fn parse_litellm_tier_field(field: &str) -> Option<(Unit, u64)> {
    let (prefix, suffix) = field.rsplit_once("_above_")?;
    let threshold_raw = suffix.strip_suffix("_tokens")?;
    let threshold = if let Some(k_part) = threshold_raw
        .strip_suffix('k')
        .or_else(|| threshold_raw.strip_suffix('K'))
    {
        k_part.parse::<u64>().ok()?.checked_mul(1_000)?
    } else {
        threshold_raw.parse::<u64>().ok()?
    };
    if threshold == 0 {
        return None;
    }
    let unit = match prefix {
        "input_cost_per_token" => Unit::InputToken,
        "output_cost_per_token" => Unit::OutputToken,
        "cache_read_input_token_cost" => Unit::CacheReadToken,
        "cache_creation_input_token_cost" => Unit::CacheWriteToken,
        "cache_creation_input_token_cost_above_1hr"
        | "cache_creation_input_token_cost_above_12hr" => Unit::CacheWriteLongToken,
        "input_cost_per_audio_token" => Unit::AudioInputToken,
        "output_cost_per_audio_token" => Unit::AudioOutputToken,
        "cache_read_input_audio_token_cost" => Unit::CacheReadAudioToken,
        "output_cost_per_reasoning_token" => Unit::ReasoningToken,
        _ => return None,
    };
    Some((unit, threshold.saturating_add(1)))
}

fn extract_litellm_tier_rates(
    provider: ProviderKind,
    obj: &Map<String, Value>,
    base_rates: &[Rate],
) -> Result<Vec<(u64, Vec<Rate>)>, ()> {
    let mut tiers: BTreeMap<u64, BTreeMap<Unit, Rate>> = BTreeMap::new();
    for field in obj.keys() {
        let Some((unit, min_prompt_tokens)) = parse_litellm_tier_field(field) else {
            continue;
        };
        if let Some(rate) = parse_litellm_rate(obj, field, unit, PER_MILLION)? {
            tiers
                .entry(min_prompt_tokens)
                .or_default()
                .insert(unit, rate);
        }
    }
    if tiers.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(tiers.len());
    let mut cumulative = base_rates.to_vec();
    for (min_prompt_tokens, mut overrides) in tiers {
        let mut merged = Vec::new();
        for rate in &cumulative {
            if let Some(overridden) = overrides.remove(&rate.unit) {
                merged.push(overridden);
            } else {
                merged.push(*rate);
            }
        }
        merged.extend(overrides.into_values());
        cumulative = merged.clone();
        synthesize_audio_companion_rates(provider, &mut merged);
        out.push((min_prompt_tokens, merged));
    }
    Ok(out)
}

/// Adds the lines over one common denominator, so that no line is rounded on its own.
fn total(lines: &[(u64, Rate)]) -> i64 {
    // `validate` makes sure that the denominator fits into 64 bits. So a sum that does not fit into 128 bits is a cost
    // that does not fit into 64 bits.
    let sum = || {
        let denominator = common_multiple(lines.iter().map(|(_, rate)| rate.per))?;
        let numerator = lines.iter().try_fold(0_u128, |sum, (quantity, rate)| {
            (u128::from(*quantity) * u128::from(rate.usd_micros))
                .checked_mul(denominator / u128::from(rate.per))?
                .checked_add(sum)
        })?;
        i64::try_from(numerator.div_ceil(denominator)).ok()
    };
    sum().unwrap_or(i64::MAX)
}

fn common_multiple(numbers: impl IntoIterator<Item = u64>) -> Option<u128> {
    numbers.into_iter().try_fold(1, |multiple: u128, number| {
        let number = u128::from(number);
        multiple.checked_mul(number / gcd(multiple, number))
    })
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

fn validate(entries: &[PriceEntry]) -> Result<(), String> {
    let mut tiers = BTreeSet::new();
    for entry in entries {
        let provider = entry.provider.as_str();
        if entry.models.is_empty() {
            return Err(format!("an entry of provider \"{provider}\" has no models"));
        }
        for model in &entry.models {
            if model.is_empty() || model.trim_end_matches('*').contains('*') {
                return Err(format!(
                    "model \"{model}\" must be a name or a prefix with one final *"
                ));
            }
            if !tiers.insert((provider, model.as_str(), entry.min_prompt_tokens)) {
                return Err(format!(
                    "model \"{model}\" of provider \"{provider}\" has two prices for the same prompt size"
                ));
            }
        }
        let mut units = BTreeSet::new();
        for rate in &entry.rates {
            if rate.per == 0 {
                return Err(format!(
                    "{} of provider \"{provider}\" has a zero `per`",
                    rate.unit
                ));
            }
            if !units.insert(rate.unit) {
                return Err(format!(
                    "provider \"{provider}\" lists {} twice in one entry",
                    rate.unit
                ));
            }
        }
        let denominator = common_multiple(entry.rates.iter().map(|rate| rate.per));
        if denominator.is_none_or(|denominator| denominator > u64::MAX.into()) {
            return Err(format!(
                "the `per` values in an entry of provider \"{provider}\" have no common multiple below 2^64"
            ));
        }
    }
    for (provider, model, _) in &tiers {
        if !tiers.contains(&(*provider, *model, 0)) {
            return Err(format!(
                "model \"{model}\" of provider \"{provider}\" has a long-context tier but no base price"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MILLION: u64 = 1_000_000;

    fn fixture_catalog() -> PriceCatalog {
        PriceCatalog::empty()
            .overlay_toml(
                r#"
                [[prices]]
                provider = "anthropic"
                models = ["claude-opus-5-6", "claude-opus-5-6-20*"]
                rates = [
                  { unit = "input_token", usd_micros = 4_000_000, per = 1_000_000 },
                  { unit = "output_token", usd_micros = 20_000_000, per = 1_000_000 },
                  { unit = "cache_read_token", usd_micros = 200_000, per = 1_000_000 },
                  { unit = "cache_write_token", usd_micros = 5_000_000, per = 1_000_000 },
                  { unit = "cache_write_long_token", usd_micros = 8_000_000, per = 1_000_000 },
                ]

                [[prices]]
                provider = "anthropic"
                models = ["claude-haiku-5-5", "claude-haiku-5-5-20*"]
                rates = [
                  { unit = "input_token", usd_micros = 100_000, per = 1_000_000 },
                  { unit = "output_token", usd_micros = 500_000, per = 1_000_000 },
                  { unit = "cache_read_token", usd_micros = 10_000, per = 1_000_000 },
                  { unit = "cache_write_token", usd_micros = 125_000, per = 1_000_000 },
                  { unit = "cache_write_long_token", usd_micros = 200_000, per = 1_000_000 },
                ]

                [[prices]]
                provider = "anthropic"
                models = ["claude-haiku-5-5", "claude-haiku-5-5-20*"]
                min_prompt_tokens = 100_001
                rates = [
                  { unit = "input_token", usd_micros = 500_000, per = 1_000_000 },
                  { unit = "output_token", usd_micros = 2_500_000, per = 1_000_000 },
                  { unit = "cache_read_token", usd_micros = 50_000, per = 1_000_000 },
                  { unit = "cache_write_token", usd_micros = 625_000, per = 1_000_000 },
                  { unit = "cache_write_long_token", usd_micros = 1_000_000, per = 1_000_000 },
                ]

                [[prices]]
                provider = "openai"
                models = ["gpt-6.2-sol", "gpt-6.2-sol-20*"]
                rates = [
                  { unit = "input_token", usd_micros = 2_000_000, per = 1_000_000 },
                  { unit = "output_token", usd_micros = 10_000_000, per = 1_000_000 },
                  { unit = "cache_read_token", usd_micros = 100_000, per = 1_000_000 },
                  { unit = "cache_write_token", usd_micros = 2_500_000, per = 1_000_000 },
                  { unit = "cache_write_long_token", usd_micros = 5_000_000, per = 1_000_000 },
                ]

                [[prices]]
                provider = "openai"
                models = ["gpt-realtime-2.1", "gpt-realtime-2.1-20*"]
                rates = [
                  { unit = "input_token", usd_micros = 4_000_000, per = 1_000_000 },
                  { unit = "output_token", usd_micros = 24_000_000, per = 1_000_000 },
                  { unit = "cache_read_token", usd_micros = 400_000, per = 1_000_000 },
                  { unit = "cache_read_audio_token", usd_micros = 400_000, per = 1_000_000 },
                  { unit = "audio_input_token", usd_micros = 32_000_000, per = 1_000_000 },
                  { unit = "audio_output_token", usd_micros = 64_000_000, per = 1_000_000 },
                  { unit = "audio_input_ms", usd_micros = 32_000_000, per = 100_000_000 },
                  { unit = "audio_output_ms", usd_micros = 64_000_000, per = 50_000_000 },
                ]

                [[prices]]
                provider = "openai"
                models = ["gpt-realtime-2.1-mini", "gpt-realtime-2.1-mini-20*"]
                rates = [
                  { unit = "input_token", usd_micros = 600_000, per = 1_000_000 },
                  { unit = "output_token", usd_micros = 2_400_000, per = 1_000_000 },
                  { unit = "cache_read_token", usd_micros = 60_000, per = 1_000_000 },
                  { unit = "cache_read_audio_token", usd_micros = 300_000, per = 1_000_000 },
                  { unit = "audio_input_token", usd_micros = 10_000_000, per = 1_000_000 },
                  { unit = "audio_output_token", usd_micros = 20_000_000, per = 1_000_000 },
                  { unit = "audio_input_ms", usd_micros = 10_000_000, per = 100_000_000 },
                  { unit = "audio_output_ms", usd_micros = 20_000_000, per = 50_000_000 },
                ]

                [[prices]]
                provider = "gemini"
                models = ["gemini-4-live"]
                rates = [
                  { unit = "audio_input_ms", usd_micros = 5_000, per = 60_000 },
                  { unit = "audio_output_ms", usd_micros = 18_000, per = 60_000 },
                ]

                [[prices]]
                provider = "deepgram"
                models = ["nova-3"]
                rates = [
                  { unit = "audio_input_ms", usd_micros = 4_300, per = 60_000 },
                ]

                [[prices]]
                provider = "elevenlabs"
                models = ["eleven_v4"]
                rates = [
                  { unit = "tts_character", usd_micros = 80, per = 1 },
                  { unit = "audio_output_ms", usd_micros = 0, per = 1 },
                ]
                "#,
            )
            .expect("valid test fixture")
    }

    fn cost(provider: ProviderKind, model: &str, usage: Usage) -> i64 {
        let cost = fixture_catalog().cost(provider, model, &usage);
        assert_eq!(cost.unpriced, None);
        cost.usd_micros
    }

    #[test]
    fn default_catalog_has_zero_hardcoded_prices() {
        let catalog = PriceCatalog::default();
        assert!(catalog.entries().is_empty());
        let usage = Usage {
            input_tokens: 1_000,
            ..Usage::default()
        };
        let result = catalog.cost(ProviderKind::Anthropic, "claude-opus-5-6", &usage);
        assert!(matches!(
            result.unpriced,
            Some(PriceError::UnknownModel { .. })
        ));
        let result = catalog.cost(ProviderKind::Gemini, "gemini-helium", &usage);
        assert!(matches!(
            result.unpriced,
            Some(PriceError::UnknownModel { .. })
        ));
    }

    #[test]
    fn litellm_json_parses_providers_tiers_and_skips_invalid_entries() {
        let json = r#"{
            "sample_spec": {
                "input_cost_per_token": "string"
            },
            "claude-sonnet-test": {
                "litellm_provider": "anthropic",
                "input_cost_per_token": 0.000003,
                "output_cost_per_token": 0.000015,
                "cache_read_input_token_cost": 0.0000003,
                "cache_creation_input_token_cost": 0.00000375,
                "input_cost_per_token_above_200k_tokens": 0.000006,
                "output_cost_per_token_above_200k_tokens": 0.0000225
            },
            "anthropic/claude-sonnet-test": {
                "litellm_provider": "anthropic",
                "input_cost_per_token": 0.99,
                "output_cost_per_token": 0.99
            },
            "openai/gpt-test": {
                "litellm_provider": "openai",
                "input_cost_per_token": 0.000002,
                "output_cost_per_token": 0.000008,
                "input_cost_per_audio_token": 0.000032,
                "output_cost_per_audio_token": 0.000064
            },
            "gemini/gemini-test": {
                "litellm_provider": "gemini",
                "input_cost_per_token": 0.000001,
                "output_cost_per_token": 0.000004
            },
            "xai/grok-test": {
                "input_cost_per_token": 0.000005,
                "output_cost_per_token": 0.000015
            },
            "grok-inferred": {
                "input_cost_per_token": 0.000002,
                "output_cost_per_token": 0.000010
            },
            "azure/gpt-ignored": {
                "litellm_provider": "azure",
                "input_cost_per_token": 0.000001
            },
            "openai/bad-negative": {
                "litellm_provider": "openai",
                "input_cost_per_token": -0.000001,
                "output_cost_per_token": 0.000002
            },
            "openai/bad-type": {
                "litellm_provider": "openai",
                "input_cost_per_token": "not-a-number"
            },
            "openai/no-rates": {
                "litellm_provider": "openai",
                "max_tokens": 4096
            }
        }"#;

        let catalog = PriceCatalog::empty().overlay_litellm_json(json).unwrap();

        // Base tier vs duplicate prefixed key (unprefixed canonical wins).
        // Keep total prompt tokens (input + cache_read + cache_write) <= 200_000.
        let base_usage = Usage {
            input_tokens: 50_000,
            output_tokens: 100_000,
            cache_read_tokens: 50_000,
            cache_write_tokens: 50_000,
            ..Usage::default()
        };
        let base = catalog.cost(ProviderKind::Anthropic, "claude-sonnet-test", &base_usage);
        assert_eq!(base.unpriced, None);
        // 50_000 * 3 + 100_000 * 15 + 50_000 * 0.3 + 50_000 * 3.75 = 150_000 + 1_500_000 + 15_000 + 187_500
        assert_eq!(base.usd_micros, 1_852_500);

        // Long-context tier > 200k prompt tokens inherits cache rates from base.
        let long_usage = Usage {
            input_tokens: 200_001,
            output_tokens: 1_000,
            ..Usage::default()
        };
        let long = catalog.cost(ProviderKind::Anthropic, "claude-sonnet-test", &long_usage);
        assert_eq!(long.unpriced, None);
        // 200_001 * 6 + 1_000 * 22.5 = 1_200_006 + 22_500 = 1_222_506
        assert_eq!(long.usd_micros, 1_222_506);

        // Prefixed provider entries strip prefix.
        let gpt = catalog.cost(
            ProviderKind::OpenAi,
            "gpt-test",
            &Usage {
                input_tokens: MILLION,
                audio_input_tokens: 100,
                ..Usage::default()
            },
        );
        assert_eq!(gpt.unpriced, None);
        assert_eq!(gpt.usd_micros, 2_000_000 + 3_200);

        let gemini = catalog.cost(
            ProviderKind::Gemini,
            "gemini-test",
            &Usage {
                input_tokens: MILLION,
                output_tokens: MILLION,
                ..Usage::default()
            },
        );
        assert_eq!((gemini.usd_micros, gemini.unpriced), (5_000_000, None));

        let grok = catalog.cost(
            ProviderKind::Xai,
            "grok-test",
            &Usage {
                input_tokens: MILLION,
                ..Usage::default()
            },
        );
        assert_eq!((grok.usd_micros, grok.unpriced), (5_000_000, None));

        let grok_inf = catalog.cost(
            ProviderKind::Xai,
            "grok-inferred",
            &Usage {
                input_tokens: MILLION,
                ..Usage::default()
            },
        );
        assert_eq!((grok_inf.usd_micros, grok_inf.unpriced), (2_000_000, None));

        // Ignored / invalid entries must not exist.
        for (prov, model) in [
            (ProviderKind::OpenAi, "gpt-ignored"),
            (ProviderKind::OpenAi, "bad-negative"),
            (ProviderKind::OpenAi, "bad-type"),
            (ProviderKind::OpenAi, "no-rates"),
        ] {
            let cost = catalog.cost(
                prov,
                model,
                &Usage {
                    input_tokens: 1,
                    ..Usage::default()
                },
            );
            assert!(
                matches!(cost.unpriced, Some(PriceError::UnknownModel { .. })),
                "{model}"
            );
        }
    }

    #[test]
    fn text_prices_match_the_published_prices() {
        let each_million = Usage {
            input_tokens: MILLION,
            output_tokens: MILLION,
            cache_read_tokens: MILLION,
            cache_write_tokens: MILLION,
            cache_write_long_tokens: MILLION,
            ..Usage::default()
        };
        // 4.00 + 20.00 + 0.20 + 5.00 + 8.00 USD.
        assert_eq!(
            cost(ProviderKind::Anthropic, "claude-opus-5-6", each_million),
            37_200_000
        );
        // A dated name has the same price.
        assert_eq!(
            cost(
                ProviderKind::Anthropic,
                "claude-opus-5-6-20261201",
                each_million
            ),
            37_200_000
        );
        // OpenAI also has a cache that lasts longer, for 5.00 USD.
        let long_cache = Usage {
            cache_write_long_tokens: MILLION / 10,
            ..Usage::default()
        };
        assert_eq!(
            cost(ProviderKind::OpenAi, "gpt-6.2-sol", long_cache),
            500_000
        );
        // A fee that no price covers, such as ten web searches.
        let search = Usage {
            extra_usd_micros: 100_000,
            ..each_million
        };
        assert_eq!(
            cost(ProviderKind::Anthropic, "claude-opus-5-6", search),
            37_300_000
        );
        // Reasoning tokens use the output price when a model has no other price for them.
        let reasoning = Usage {
            reasoning_tokens: 1_000,
            ..Usage::default()
        };
        assert_eq!(
            cost(ProviderKind::Anthropic, "claude-opus-5-6", reasoning),
            20_000
        );
    }

    #[test]
    fn a_long_prompt_uses_the_long_context_tier() {
        let prompt = |cache_read_tokens| Usage {
            input_tokens: 50_000,
            cache_read_tokens,
            ..Usage::default()
        };
        let model = "claude-haiku-5-5";
        // 100,000 tokens is the last prompt at the base price. Cached tokens count toward the size of the prompt.
        assert_eq!(
            cost(ProviderKind::Anthropic, model, prompt(50_000)),
            5_000 + 500
        );
        assert_eq!(
            cost(ProviderKind::Anthropic, model, prompt(50_001)),
            25_000 + 2_501
        );
    }

    #[test]
    fn voice_prices_cover_each_modality() {
        let speech = Usage {
            tts_characters: 1_234,
            audio_output_ms: 60_000,
            ..Usage::default()
        };
        assert_eq!(
            cost(ProviderKind::ElevenLabs, "eleven_v4", speech),
            1_234 * 80
        );

        // 0.0043 USD for each minute: 90.5 seconds is 6,485.83 micros.
        let transcription = Usage {
            audio_input_ms: 90_500,
            ..Usage::default()
        };
        assert_eq!(cost(ProviderKind::Deepgram, "nova-3", transcription), 6_486);

        // A minute of audio each way: 600 tokens in and 1,200 tokens out.
        let live_seconds = Usage {
            audio_input_ms: 60_000,
            audio_output_ms: 60_000,
            ..Usage::default()
        };
        let live_tokens = Usage {
            audio_input_tokens: 600,
            audio_output_tokens: 1_200,
            ..live_seconds
        };
        let expected = 600 * 32 + 1_200 * 64;
        assert_eq!(
            cost(ProviderKind::OpenAi, "gpt-realtime-2.1", live_seconds),
            expected
        );
        // Gemini also has a price before it reports its tokens: 0.005 USD for a minute in, and 0.018 USD for a minute out.
        assert_eq!(
            cost(ProviderKind::Gemini, "gemini-4-live", live_seconds),
            23_000
        );
        // Cached text and cached audio have different prices. The duration does not count the cached audio again.
        let cached = |cache_read_tokens, cache_read_audio_tokens| Usage {
            cache_read_tokens,
            cache_read_audio_tokens,
            audio_input_ms: 60_000,
            ..Usage::default()
        };
        let mini = |usage| cost(ProviderKind::OpenAi, "gpt-realtime-2.1-mini", usage);
        assert_eq!(mini(cached(0, MILLION)), 300_000);
        assert_eq!(mini(cached(MILLION, MILLION)), 360_000);
        // The duration and the tokens measure the same audio, so the cost does not double.
        assert_eq!(
            cost(ProviderKind::OpenAi, "gpt-realtime-2.1", live_tokens),
            expected
        );

        let design = PriceCatalog::empty()
            .overlay_toml(
                r#"prices = [{ provider = "elevenlabs", models = ["design"], rates = [{ unit = "request", usd_micros = 150_000, per = 1 }] }]"#,
            )
            .unwrap()
            .cost(ProviderKind::ElevenLabs, "design", &Usage::default());
        assert_eq!((design.usd_micros, design.unpriced), (150_000, None));
    }

    #[test]
    fn the_sum_is_exact_and_rounds_up_once() {
        let rate = |usd_micros, per| Rate {
            unit: Unit::Request,
            usd_micros,
            per,
        };
        assert_eq!(
            total(&[(1, rate(1, 3)), (1, rate(1, 6)), (1, rate(1, 2))]),
            1
        );
        assert_eq!(
            total(&[(10_000, rate(1, 10)), (10_000, rate(2, 10))]),
            3_000
        );
        assert_eq!(total(&[(1, rate(1, 1_000_000))]), 1);
        assert_eq!(total(&[(0, rate(1, 3))]), 0);
        assert_eq!(total(&[]), 0);
        let largest = i64::MAX as u64;
        assert_eq!(total(&[(u64::MAX, rate(u64::MAX, 1))]), i64::MAX);
        assert_eq!(total(&[(1, rate(largest + 1, 1))]), i64::MAX);
        assert_eq!(total(&[(u64::MAX, rate(largest, u64::MAX))]), i64::MAX);
        assert_eq!(
            total(&[(u64::MAX, rate(largest - 1, u64::MAX)), (1, rate(0, 3))]),
            i64::MAX - 1
        );
    }

    #[test]
    fn a_quantity_without_a_price_does_not_hide_the_others() {
        let catalog = fixture_catalog();
        let usage = Usage {
            input_tokens: MILLION,
            audio_input_ms: 10,
            extra_usd_micros: 5,
            ..Usage::default()
        };
        let cost = catalog.cost(ProviderKind::Anthropic, "claude-opus-5-6", &usage);
        assert_eq!(cost.usd_micros, 4_000_005);
        assert!(matches!(
            cost.unpriced,
            Some(PriceError::UnknownUnit {
                unit: Unit::AudioInputMs,
                ..
            })
        ));
        for model in ["not-listed", "gpt-4o-2024-05-13"] {
            let cost = catalog.cost(ProviderKind::OpenAi, model, &usage);
            assert_eq!(cost.usd_micros, 5);
            assert!(matches!(
                cost.unpriced,
                Some(PriceError::UnknownModel { .. })
            ));
        }
    }

    #[test]
    fn an_overlay_wins_over_base_prices_in_toml_and_json() {
        let toml = r#"
            [[prices]]
            provider = "anthropic"
            models = ["claude-haiku-*"]
            rates = [{ unit = "input_token", usd_micros = 7, per = 1 }]

            [[prices]]
            provider = "anthropic"
            models = ["claude-haiku-5-5"]
            rates = [{ unit = "input_token", usd_micros = 9, per = 1 }]
        "#;
        let json = r#"{"prices": [
            {"provider": "anthropic", "models": ["claude-haiku-*"], "rates": [{"unit": "input_token", "usd_micros": 7, "per": 1}]},
            {"provider": "anthropic", "models": ["claude-haiku-5-5"], "rates": [{"unit": "input_token", "usd_micros": 9, "per": 1}]}
        ]}"#;
        for catalog in [
            fixture_catalog().overlay_toml(toml).unwrap(),
            fixture_catalog().overlay_json(json).unwrap(),
        ] {
            let long = Usage {
                input_tokens: 200_000,
                ..Usage::default()
            };
            let cost = |model| {
                let cost = catalog.cost(ProviderKind::Anthropic, model, &long);
                (cost.usd_micros, cost.unpriced)
            };
            assert_eq!(cost("claude-haiku-5-5"), (1_800_000, None));
            assert_eq!(cost("claude-haiku-9"), (1_400_000, None));
            assert_eq!(cost("claude-opus-5-6"), (800_000, None));

            // Effective entries must not leak the shadowed long-context tier for claude-haiku-5-5.
            let shadowed_tiers = catalog
                .entries()
                .into_iter()
                .filter(|e| {
                    e.provider == ProviderKind::Anthropic
                        && e.models.iter().any(|m| m == "claude-haiku-5-5")
                        && e.min_prompt_tokens > 0
                })
                .count();
            assert_eq!(shadowed_tiers, 0);
        }
    }

    #[test]
    fn invalid_price_files_are_rejected() {
        let entry = |models: &str, floor: u64, rates: &str| {
            format!(
                "[[prices]]\nprovider = \"openai\"\nmodels = [{models}]\nmin_prompt_tokens = {floor}\nrates = [{rates}]\n"
            )
        };
        let rate = r#"{ unit = "input_token", usd_micros = 1, per = 1 }"#;
        let good = entry("\"a\"", 0, rate);
        assert!(PriceCatalog::empty().overlay_toml(&good).is_ok());
        for (name, bad) in [
            ("two prices for one model", format!("{good}{good}")),
            ("no models", entry("", 0, rate)),
            ("star inside a name", entry("\"a*b\"", 0, rate)),
            ("tier without a base price", entry("\"a\"", 5, rate)),
            (
                "unit listed twice",
                entry("\"a\"", 0, &format!("{rate}, {rate}")),
            ),
            (
                "zero per",
                entry("\"a\"", 0, &rate.replace("per = 1", "per = 0")),
            ),
            (
                "negative price",
                entry("\"a\"", 0, &rate.replace("micros = 1", "micros = -1")),
            ),
            (
                "fractional price",
                entry("\"a\"", 0, &rate.replace("micros = 1", "micros = 1.5")),
            ),
            ("retired provider", good.replace("openai", "kimi")),
            (
                "numbers that have no exact sum",
                entry(
                    "\"a\"",
                    0,
                    &format!(
                        "{}, {{ unit = \"output_token\", usd_micros = 1, per = {} }}",
                        rate.replace("per = 1", "per = 9223372036854775807"),
                        i64::MAX - 1
                    ),
                ),
            ),
        ] {
            assert!(PriceCatalog::empty().overlay_toml(&bad).is_err(), "{name}");
        }
    }

    #[test]
    fn live_price_catalog_tracks_staleness_and_errors() {
        let live = LivePriceCatalog::empty();
        assert!(!live.status().stale);
        live.set_source_config(
            Some("https://example.invalid/prices.json".to_string()),
            Duration::from_secs(60),
        );
        assert!(live.status().stale);

        live.replace(
            fixture_catalog(),
            Some("https://example.invalid/prices.json".to_string()),
            Some(Utc::now()),
            None,
        );
        let status = live.status();
        assert!(!status.stale);
        assert!(status.entry_count > 0);
        assert_eq!(status.last_error, None);

        live.record_error("upstream timeout".to_string());
        let after_err = live.status();
        assert_eq!(after_err.last_error.as_deref(), Some("upstream timeout"));
        assert_eq!(after_err.entry_count, status.entry_count);

        // Older than refresh interval -> marked stale.
        live.replace(
            fixture_catalog(),
            Some("https://example.invalid/prices.json".to_string()),
            Some(Utc::now() - chrono::TimeDelta::seconds(120)),
            Some("stale".to_string()),
        );
        assert!(live.status().stale);
    }

    #[test]
    fn litellm_regression_sample_covers_audio_tiers_tts_vertex_cache_write_and_local_providers() {
        let sample = r#"{
            "deepgram/nova-3": {
                "litellm_provider": "deepgram",
                "input_cost_per_second": 0.00007166666666666667
            },
            "claude-haiku-5-5": {
                "litellm_provider": "anthropic",
                "input_cost_per_token": 0.0000001,
                "output_cost_per_token": 0.0000005,
                "cache_creation_input_token_cost": 0.000000125,
                "cache_creation_input_token_cost_above_1hr": 0.0000002,
                "input_cost_per_token_above_100k_tokens": 0.0000005,
                "output_cost_per_token_above_100k_tokens": 0.0000025
            },
            "gpt-6.2-sol": {
                "litellm_provider": "openai",
                "input_cost_per_token": 0.000002,
                "output_cost_per_token": 0.00001,
                "cache_creation_input_token_cost_above_12hr": 0.000005,
                "input_cost_per_token_above_272k_tokens": 0.000004,
                "output_cost_per_token_above_272k_tokens": 0.00002
            },
            "tts-1": {
                "litellm_provider": "openai",
                "input_cost_per_character": 0.000015
            },
            "elevenlabs/eleven_v4": {
                "litellm_provider": "elevenlabs",
                "input_cost_per_character": 0.00008
            },
            "gpt-realtime-2.1": {
                "litellm_provider": "openai",
                "input_cost_per_token": 0.000004,
                "output_cost_per_token": 0.000024,
                "input_cost_per_audio_token": 0.000032,
                "output_cost_per_audio_token": 0.000064
            },
            "vertex_ai/gemini-4-pro": {
                "litellm_provider": "vertex_ai-language-models",
                "input_cost_per_token": 0.00000125,
                "output_cost_per_token": 0.00001
            }
        }"#;

        let catalog = PriceCatalog::empty().overlay_litellm_json(sample).unwrap();

        // C1: 60,000 ms (1 minute) of nova-3 at $0.0043/min must cost ~4,300 micro-USD (not $4.30).
        let nova = catalog.cost(
            ProviderKind::Deepgram,
            "nova-3",
            &Usage {
                audio_input_ms: 60_000,
                ..Usage::default()
            },
        );
        assert_eq!(nova.unpriced, None);
        assert!(
            (4_299..=4_301).contains(&nova.usd_micros),
            "expected ~4,300 micro-USD, got {}",
            nova.usd_micros
        );

        // H2 & M6: claude-haiku-5-5 _above_100k_tokens and _above_1hr cache write.
        let haiku_base = catalog.cost(
            ProviderKind::Anthropic,
            "claude-haiku-5-5",
            &Usage {
                input_tokens: 100_000,
                cache_write_long_tokens: 0,
                ..Usage::default()
            },
        );
        assert_eq!(haiku_base.unpriced, None);
        assert_eq!(haiku_base.usd_micros, 10_000);

        let haiku_long_cache = catalog.cost(
            ProviderKind::Anthropic,
            "claude-haiku-5-5",
            &Usage {
                cache_write_long_tokens: 100_000,
                ..Usage::default()
            },
        );
        assert_eq!(haiku_long_cache.unpriced, None);
        assert_eq!(haiku_long_cache.usd_micros, 20_000);

        let haiku_above_100k = catalog.cost(
            ProviderKind::Anthropic,
            "claude-haiku-5-5",
            &Usage {
                input_tokens: 100_001,
                ..Usage::default()
            },
        );
        assert_eq!(haiku_above_100k.unpriced, None);
        assert_eq!(haiku_above_100k.usd_micros, 50_001);

        // H2 & M6: gpt-6.2-sol _above_272k_tokens and _above_12hr cache write.
        let sol_base = catalog.cost(
            ProviderKind::OpenAi,
            "gpt-6.2-sol",
            &Usage {
                input_tokens: 272_000,
                ..Usage::default()
            },
        );
        assert_eq!(sol_base.unpriced, None);
        assert_eq!(sol_base.usd_micros, 544_000);

        let sol_above_272k = catalog.cost(
            ProviderKind::OpenAi,
            "gpt-6.2-sol",
            &Usage {
                input_tokens: 272_001,
                ..Usage::default()
            },
        );
        assert_eq!(sol_above_272k.unpriced, None);
        assert_eq!(sol_above_272k.usd_micros, 1_088_004);

        let sol_long_cache = catalog.cost(
            ProviderKind::OpenAi,
            "gpt-6.2-sol",
            &Usage {
                cache_write_long_tokens: 100_000,
                ..Usage::default()
            },
        );
        assert_eq!(sol_long_cache.unpriced, None);
        assert_eq!(sol_long_cache.usd_micros, 500_000);

        // H3: TTS character-billed models with audio_output_ms metered do not fail as unpriced.
        let tts = catalog.cost(
            ProviderKind::OpenAi,
            "tts-1",
            &Usage {
                tts_characters: 1_000,
                audio_output_ms: 15_000,
                ..Usage::default()
            },
        );
        assert_eq!(tts.unpriced, None);
        assert_eq!(tts.usd_micros, 15_000);

        let eleven = catalog.cost(
            ProviderKind::ElevenLabs,
            "eleven_v4",
            &Usage {
                tts_characters: 1_000,
                audio_output_ms: 12_000,
                ..Usage::default()
            },
        );
        assert_eq!(eleven.unpriced, None);
        assert_eq!(eleven.usd_micros, 80_000);

        // H3: Realtime model synthesizes duration fallback rates from audio token prices.
        let realtime = catalog.cost(
            ProviderKind::OpenAi,
            "gpt-realtime-2.1",
            &Usage {
                audio_input_ms: 60_000,
                audio_output_ms: 60_000,
                ..Usage::default()
            },
        );
        assert_eq!(realtime.unpriced, None);
        assert_eq!(realtime.usd_micros, 19_200 + 76_800);

        // H4: Self-hosted local providers are zero cost with no unpriced error.
        for provider in [ProviderKind::LocalLlm, ProviderKind::Basalt] {
            let local = catalog.cost(
                provider,
                "qwen3-coder-local",
                &Usage {
                    input_tokens: 10_000,
                    output_tokens: 4_000,
                    ..Usage::default()
                },
            );
            assert_eq!(local.unpriced, None);
            assert_eq!(local.usd_micros, 0);
        }

        // L1: Hyphenated vertex_ai-language-models maps to ProviderKind::VertexAi.
        let vertex = catalog.cost(
            ProviderKind::VertexAi,
            "gemini-4-pro",
            &Usage {
                input_tokens: MILLION,
                ..Usage::default()
            },
        );
        assert_eq!(vertex.unpriced, None);
        assert_eq!(vertex.usd_micros, 1_250_000);
    }

    #[test]
    fn multimodal_audio_token_overrides_character_tts_and_updates_tier_duration_rates() {
        let sample = r#"{
            "vertex_ai_beta/gemini-2.5-pro-live": {
                "litellm_provider": "vertex_ai-language-models",
                "input_cost_per_token": 0.00000125,
                "output_cost_per_token": 0.00001,
                "input_cost_per_character": 0.0000003,
                "input_cost_per_audio_token": 0.000003,
                "output_cost_per_audio_token": 0.000012,
                "input_cost_per_token_above_200k_tokens": 0.0000025,
                "input_cost_per_audio_token_above_200k_tokens": 0.000006,
                "output_cost_per_audio_token_above_200k_tokens": 0.000024
            },
            "claude-broken-tier": {
                "litellm_provider": "anthropic",
                "input_cost_per_token": 0.000003,
                "output_cost_per_token": 0.000015,
                "input_cost_per_token_above_200k_tokens": -0.000006
            }
        }"#;

        let catalog = PriceCatalog::empty().overlay_litellm_json(sample).unwrap();

        // Low/L1: `vertex_ai_beta/` prefix is stripped to `gemini-2.5-pro-live`.
        // Defect 2A: multimodal model with both input_cost_per_character and output_cost_per_audio_token
        // derives real AudioOutputMs (25 tok/s => 12_000_000 micro-USD / 40_000_000 ms => 18_000 for 60s),
        // NOT $0/ms.
        let base_audio = catalog.cost(
            ProviderKind::VertexAi,
            "gemini-2.5-pro-live",
            &Usage {
                input_tokens: 100_000,
                audio_output_ms: 60_000,
                ..Usage::default()
            },
        );
        assert_eq!(base_audio.unpriced, None);
        // 100k * 1.25 / 1M = 125_000 micro-USD + 60_000 * 12_000_000 / 40_000_000 = 18_000 micro-USD
        assert_eq!(base_audio.usd_micros, 125_000 + 18_000);

        // Defect 2B: above-200k tier re-derives AudioOutputMs from the tier's audio token rate (2x).
        let tier_audio = catalog.cost(
            ProviderKind::VertexAi,
            "gemini-2.5-pro-live",
            &Usage {
                input_tokens: 200_001,
                audio_output_ms: 60_000,
                ..Usage::default()
            },
        );
        assert_eq!(tier_audio.unpriced, None);
        // 200_001 * 2.5 / 1M = 500_003 (ceil) + 60_000 * 24_000_000 / 40_000_000 = 36_000
        assert_eq!(tier_audio.usd_micros, 500_003 + 36_000);

        // Defect 3: a model with an invalid/negative tier value is rejected completely rather
        // than silently dropping its long-context tiers and keeping the cheaper base price.
        let broken = catalog.cost(
            ProviderKind::Anthropic,
            "claude-broken-tier",
            &Usage {
                input_tokens: 1_000,
                ..Usage::default()
            },
        );
        assert!(broken.unpriced.is_some());
    }

    #[test]
    fn token_priced_tts_and_cumulative_multi_tier_inheritance_and_empty_overlay_rejection() {
        let sample = r#"{
            "gpt-4o-mini-tts": {
                "litellm_provider": "openai",
                "mode": "audio_speech",
                "input_cost_per_token": 0.0000006,
                "output_cost_per_audio_token": 0.000012
            },
            "claude-tiered-multi": {
                "litellm_provider": "anthropic",
                "input_cost_per_token": 0.000001,
                "output_cost_per_token": 0.000005,
                "output_cost_per_token_above_100k_tokens": 0.000010,
                "input_cost_per_token_above_200k_tokens": 0.000002
            }
        }"#;

        let catalog = PriceCatalog::empty().overlay_litellm_json(sample).unwrap();

        // Finding 1 (H3): token-priced TTS model admits with tts_characters (falls back to
        // InputToken) and bills streamed audio_output_ms via synthesized duration rate.
        let admit = catalog.cost(
            ProviderKind::OpenAi,
            "gpt-4o-mini-tts",
            &Usage {
                tts_characters: 1_000,
                ..Usage::default()
            },
        );
        assert_eq!(admit.unpriced, None);
        assert_eq!(admit.usd_micros, 600);

        let stream = catalog.cost(
            ProviderKind::OpenAi,
            "gpt-4o-mini-tts",
            &Usage {
                tts_characters: 1_000,
                audio_output_ms: 10_000,
                ..Usage::default()
            },
        );
        assert_eq!(stream.unpriced, None);
        assert_eq!(stream.usd_micros, 600 + 2_400);

        // Exact tokens supersede tts_characters so there is no double-billing on settlement.
        let settled = catalog.cost(
            ProviderKind::OpenAi,
            "gpt-4o-mini-tts",
            &Usage {
                input_tokens: 250,
                audio_output_tokens: 200,
                tts_characters: 1_000,
                audio_output_ms: 10_000,
                ..Usage::default()
            },
        );
        assert_eq!(settled.unpriced, None);
        // 250 * 0.6/1M = 150 + 200 * 12/1M = 2400 -> 2550 (exact: 250*600_000 + 200*12_000_000 = 2_550_000_000 / 1_000_000)
        assert_eq!(settled.usd_micros, 2_550);

        // Finding 3 (H2): >200k tier inherits >100k output override instead of reverting to base.
        let high_tier = catalog.cost(
            ProviderKind::Anthropic,
            "claude-tiered-multi",
            &Usage {
                input_tokens: 200_001,
                output_tokens: 100_000,
                ..Usage::default()
            },
        );
        assert_eq!(high_tier.unpriced, None);
        // input: 200_001 * 2/1M = 400_002; output: 100_000 * 10/1M = 1_000_000
        assert_eq!(high_tier.usd_micros, 400_002 + 1_000_000);

        // Finding 4 (M4): empty JSON overlay is rejected.
        assert!(PriceCatalog::empty().overlay_json_auto("{}").is_err());
        assert!(PriceCatalog::empty()
            .overlay_json_auto(r#"{"prices": []}"#)
            .is_err());
    }
}
