//! Conversion of one legacy ledger row to the row the importer stores.

use chrono::{DateTime, Utc};
use gateway_core::{sanitize_attribution_value, HEADER_GATEWAY_PROJECT, HEADER_GATEWAY_SESSION};
use gateway_store::UsageEvent;
use serde::{Deserialize, Serialize};

use crate::catalog::{track_name, LegacyProvider};
use crate::digest::{Digest, FieldHasher};
use crate::legacy::LegacyUsage;
use crate::money::parse_usd;

/// Model name of a row for which the legacy gateway recorded none.
pub const UNKNOWN_MODEL: &str = "unknown";
/// Track of a row whose legacy provider is not in the catalogue.
pub const UNKNOWN_TRACK: &str = "unknown";

/// One usage row across `usage_ledger` and `legacy_import_usage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageRecord {
    pub created_at: DateTime<Utc>,
    pub app_name: String,
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub provider: String,
    pub model: String,
    pub track: String,
    /// Uncached input and cache writes. `usage_ledger` has no column of its own for cache writes.
    pub input_tokens: i64,
    pub output_tokens: i64,
    /// Cache reads. They are not a part of `input_tokens`.
    pub cached_tokens: i64,
    pub status_code: i32,
    pub latency_ms: i64,

    pub legacy_provider: String,
    pub account: Option<String>,
    pub requested_model: Option<String>,
    pub client: Option<String>,
    pub status: String,
    /// A part of `input_tokens`.
    pub cache_write_tokens: i64,
    pub cache_write_1h_tokens: i64,
    /// A part of `output_tokens`.
    pub reasoning_tokens: Option<i64>,
    /// `None` when the legacy gateway had no price for the row.
    pub cost_usd_micros: Option<i64>,
}

/// A converted row and what the report says about it.
#[derive(Debug)]
pub struct ConvertedUsage {
    pub record: UsageRecord,
    /// `false` when the legacy ledger itself no longer counts the row.
    pub active: bool,
    pub model_missing: bool,
    /// The project or session has characters or a length that the gateway refuses in its headers.
    pub unusual_attribution: bool,
    pub cost_residual_nanos: i64,
}

impl UsageRecord {
    /// Converts a legacy row, or says why it cannot be stored. The reason never quotes a value.
    pub fn from_legacy(row: LegacyUsage) -> Result<ConvertedUsage, String> {
        let cache_write_1h_tokens = row.cache_write_1h_tokens.unwrap_or(0);
        for (name, value) in [
            ("input_tokens", row.input_tokens),
            ("output_tokens", row.output_tokens),
            ("cache_read_tokens", row.cache_read_tokens),
            ("cache_write_tokens", row.cache_write_tokens),
            ("cache_write_1h_tokens", cache_write_1h_tokens),
            ("reasoning_tokens", row.reasoning_tokens.unwrap_or(0)),
            ("latency_ms", row.latency_ms),
        ] {
            if value < 0 {
                return Err(format!("{name} is negative"));
            }
        }
        let input_tokens = row
            .input_tokens
            .checked_add(row.cache_write_tokens)
            .ok_or("the token counts are out of range")?;
        let cost = match &row.est_cost_usd {
            Some(raw) => Some(parse_usd(raw.get()).map_err(|err| format!("est_cost_usd {err}"))?),
            None => None,
        };

        let known = LegacyProvider::find(&row.provider);
        let provider = known.and_then(|entry| entry.provider);
        let unusual_attribution = [
            (HEADER_GATEWAY_PROJECT, &row.project),
            (HEADER_GATEWAY_SESSION, &row.session_key),
        ]
        .into_iter()
        .any(|(header, value)| {
            value
                .as_deref()
                .is_some_and(|value| sanitize_attribution_value(header, value).is_err())
        });

        let model_missing = row.model.is_none();
        let record = Self {
            created_at: row.ts,
            app_name: row.app,
            project_id: row.project,
            session_id: row.session_key,
            provider: provider.map_or_else(|| row.provider.clone(), |kind| kind.as_str().into()),
            model: row.model.unwrap_or_else(|| UNKNOWN_MODEL.to_string()),
            track: known
                .map_or(UNKNOWN_TRACK, |entry| track_name(entry.track()))
                .to_string(),
            input_tokens,
            output_tokens: row.output_tokens,
            cached_tokens: row.cache_read_tokens,
            status_code: row.http_status,
            latency_ms: row.latency_ms,
            legacy_provider: row.provider,
            // The legacy gateway writes "-" for a request it refused before it chose an account.
            account: Some(row.identity).filter(|name| !name.is_empty() && name != "-"),
            requested_model: row.requested_model,
            client: row.client,
            status: row.status,
            cache_write_tokens: row.cache_write_tokens,
            cache_write_1h_tokens,
            reasoning_tokens: row.reasoning_tokens,
            cost_usd_micros: cost.map(|amount| amount.micros),
        };
        if record.texts().any(|text| text.contains('\0')) {
            return Err("a text field holds a NUL character".to_string());
        }
        Ok(ConvertedUsage {
            record,
            active: row.historical_active.unwrap_or(true),
            model_missing,
            unusual_attribution,
            cost_residual_nanos: cost.map_or(0, |amount| amount.residual_nanos),
        })
    }

    fn texts(&self) -> impl Iterator<Item = &str> {
        [
            Some(&self.app_name),
            self.project_id.as_ref(),
            self.session_id.as_ref(),
            Some(&self.model),
            Some(&self.legacy_provider),
            self.account.as_ref(),
            self.requested_model.as_ref(),
            self.client.as_ref(),
            Some(&self.status),
        ]
        .into_iter()
        .flatten()
        .map(String::as_str)
    }

    /// SHA-256 over every field. Two rows share it only when they are equal.
    pub fn fingerprint(&self) -> Digest {
        FieldHasher::new("legacy-usage-v1")
            .time(self.created_at)
            .text(&self.app_name)
            .opt_text(self.project_id.as_deref())
            .opt_text(self.session_id.as_deref())
            .text(&self.provider)
            .text(&self.model)
            .text(&self.track)
            .int(self.input_tokens)
            .int(self.output_tokens)
            .int(self.cached_tokens)
            .int(i64::from(self.status_code))
            .int(self.latency_ms)
            .text(&self.legacy_provider)
            .opt_text(self.account.as_deref())
            .opt_text(self.requested_model.as_deref())
            .opt_text(self.client.as_deref())
            .text(&self.status)
            .int(self.cache_write_tokens)
            .int(self.cache_write_1h_tokens)
            .opt_int(self.reasoning_tokens)
            .opt_int(self.cost_usd_micros)
            .finish()
    }

    /// The part of the row that `usage_ledger` holds, as the gateway itself writes it.
    pub fn to_event(&self) -> UsageEvent {
        UsageEvent {
            app_name: self.app_name.clone(),
            project_id: self.project_id.clone(),
            issue_id: None,
            agent_id: None,
            session_id: self.session_id.clone(),
            provider: self.provider.clone(),
            model: self.model.clone(),
            track: self.track.clone(),
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cached_tokens: self.cached_tokens,
            voice_usd_micros: 0,
            status_code: self.status_code,
            latency_ms: self.latency_ms,
            timestamp: self.created_at,
        }
    }
}

/// Row count, tokens and cost of a set of rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct UsageTotals {
    pub rows: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub cost_micros: i64,
    /// Rows with tokens but without a price. While this is above zero, the cost is a lower bound.
    pub unpriced_rows: i64,
}

impl UsageTotals {
    /// Adds a row, or returns `None` when a sum does not fit in 64 bits.
    pub fn add(&mut self, record: &UsageRecord) -> Option<()> {
        self.rows += 1;
        self.input_tokens = self.input_tokens.checked_add(record.input_tokens)?;
        self.output_tokens = self.output_tokens.checked_add(record.output_tokens)?;
        self.cached_tokens = self.cached_tokens.checked_add(record.cached_tokens)?;
        self.cost_micros = self
            .cost_micros
            .checked_add(record.cost_usd_micros.unwrap_or(0))?;
        self.tokens()?;
        let has_tokens =
            record.input_tokens > 0 || record.output_tokens > 0 || record.cached_tokens > 0;
        self.unpriced_rows += i64::from(has_tokens && record.cost_usd_micros.is_none());
        Some(())
    }

    /// The sum of two totals, or `None` when it does not fit in 64 bits.
    pub fn plus(&self, other: &Self) -> Option<Self> {
        Some(Self {
            rows: self.rows.checked_add(other.rows)?,
            input_tokens: self.input_tokens.checked_add(other.input_tokens)?,
            output_tokens: self.output_tokens.checked_add(other.output_tokens)?,
            cached_tokens: self.cached_tokens.checked_add(other.cached_tokens)?,
            cost_micros: self.cost_micros.checked_add(other.cost_micros)?,
            unpriced_rows: self.unpriced_rows.checked_add(other.unpriced_rows)?,
        })
    }

    /// All tokens. The three classes do not overlap.
    pub fn tokens(&self) -> Option<i64> {
        self.input_tokens
            .checked_add(self.output_tokens)?
            .checked_add(self.cached_tokens)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy::decode;

    /// A row with the columns of the first legacy schema version, plus `extra`.
    fn convert(extra: &str) -> Result<ConvertedUsage, String> {
        let base = r#""ts":"2026-01-02T03:04:05.678+00:00","app":"a","provider":"claude","identity":"one",
            "input_tokens":1,"output_tokens":2,"cache_read_tokens":30,"cache_write_tokens":400,
            "status":"ok","http_status":200,"latency_ms":5"#;
        UsageRecord::from_legacy(decode(&format!("{{{base}{extra}}}")).unwrap())
    }

    #[test]
    fn a_row_from_the_first_schema_version_converts() {
        let converted = convert("").unwrap();
        let record = &converted.record;
        assert_eq!(record.provider, "anthropic");
        assert_eq!(record.track, "oauth_official_sdk_cli");
        assert_eq!(record.model, UNKNOWN_MODEL);
        assert_eq!(record.account.as_deref(), Some("one"));
        assert_eq!(record.cost_usd_micros, None);
        assert!(converted.active && converted.model_missing);
    }

    #[test]
    fn no_token_is_lost_or_counted_twice() {
        let mut totals = UsageTotals::default();
        totals.add(&convert("").unwrap().record).unwrap();
        assert_eq!(totals.tokens(), Some(1 + 2 + 30 + 400));
        // The legacy daily cap counts input, output and cache writes, but not cache reads.
        assert_eq!(totals.input_tokens + totals.output_tokens, 1 + 2 + 400);
        assert_eq!(totals.unpriced_rows, 1);
    }

    #[test]
    fn a_column_added_later_with_its_default_keeps_the_fingerprint() {
        let old = convert("").unwrap().record.fingerprint();
        let migrated = r#","model":null,"reasoning_tokens":null,"cache_write_1h_tokens":0,
            "historical_active":true,"thought_level":null"#;
        assert_eq!(old, convert(migrated).unwrap().record.fingerprint());
    }

    #[test]
    fn an_unknown_price_is_not_a_zero_price() {
        let unknown = convert("").unwrap().record;
        let zero = convert(r#","est_cost_usd":0"#).unwrap().record;
        assert_eq!(zero.cost_usd_micros, Some(0));
        assert_ne!(unknown.fingerprint(), zero.fingerprint());
    }

    #[test]
    fn a_row_that_cannot_be_stored_is_refused_without_quoting_it() {
        for (extra, reason) in [
            (r#","reasoning_tokens":-1"#, "reasoning_tokens is negative"),
            (
                r#","est_cost_usd":"NaN""#,
                "est_cost_usd is not a decimal number",
            ),
            (r#","est_cost_usd":-0.5"#, "est_cost_usd is negative"),
            (
                r#","client":"a\u0000b""#,
                "a text field holds a NUL character",
            ),
        ] {
            assert_eq!(convert(extra).unwrap_err(), reason);
        }
    }

    #[test]
    fn a_provider_the_gateway_does_not_serve_keeps_its_name() {
        for (provider, track) in [("kimi", "oauth_official_sdk_cli"), ("ali", UNKNOWN_TRACK)] {
            let row = format!(
                r#"{{"ts":"2026-01-02T03:04:05Z","app":"a","provider":"{provider}","identity":"-",
                "input_tokens":0,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0,
                "status":"rejected","http_status":429,"latency_ms":0}}"#
            );
            let record = UsageRecord::from_legacy(decode(&row).unwrap())
                .unwrap()
                .record;
            assert_eq!(record.provider, provider);
            assert_eq!(record.track, track);
            assert_eq!(record.account, None);
        }
    }
}
