//! Rows of the legacy gateway, decoded from the JSON text of `to_jsonb(row)`.
//!
//! The Postgres source and the export directory share these decoders, so both give the same result.

use chrono::{DateTime, Utc};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use serde_json::Value;

/// One row of `gateway_usage`. Columns that later legacy migrations added may be absent.
#[derive(Debug, Deserialize)]
pub struct LegacyUsage {
    #[serde(deserialize_with = "microseconds")]
    pub ts: DateTime<Utc>,
    pub app: String,
    pub provider: String,
    pub identity: String,
    pub model: Option<String>,
    pub requested_model: Option<String>,
    pub project: Option<String>,
    pub session_key: Option<String>,
    pub client: Option<String>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub cache_write_1h_tokens: Option<i64>,
    pub reasoning_tokens: Option<i64>,
    /// Kept as text, so the conversion to micro-USD never goes through a binary float.
    pub est_cost_usd: Option<Box<RawValue>>,
    pub status: String,
    pub http_status: i32,
    pub latency_ms: i64,
    /// `false` marks a history row that a newer one replaced. The legacy ledger does not count it.
    pub historical_active: Option<bool>,
}

/// The time of a usage row, readable even when another field is not.
#[derive(Debug, Deserialize)]
pub struct UsageTime {
    #[serde(deserialize_with = "microseconds")]
    pub ts: DateTime<Utc>,
}

/// One row of `gateway_apps`.
#[derive(Debug, Clone, Deserialize)]
pub struct LegacyApp {
    pub name: String,
    pub provider: String,
    #[serde(deserialize_with = "json_or_encoded_json")]
    pub target: AppTarget,
    #[serde(default, deserialize_with = "json_or_encoded_json")]
    pub models: Option<Vec<String>>,
    pub daily_tokens: Option<i64>,
    pub reserve_percent: Option<f64>,
    pub default_project: Option<String>,
    pub state: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum AppTarget {
    Pin { identity: String },
    Pool { route: Option<String> },
}

/// Decodes one row. The error gives a position only, because a decoder message can quote a value.
pub fn decode<T: DeserializeOwned>(json: &str) -> Result<T, String> {
    serde_json::from_str(json).map_err(|err| {
        if err.is_data() {
            "a field is missing or has the wrong type".to_string()
        } else {
            "the row is not valid JSON".to_string()
        }
    })
}

/// Drops what Postgres cannot store, so a time from a file still equals itself on the next run.
fn microseconds<'de, D: Deserializer<'de>>(deserializer: D) -> Result<DateTime<Utc>, D::Error> {
    let time = DateTime::<Utc>::deserialize(deserializer)?;
    DateTime::from_timestamp_micros(time.timestamp_micros())
        .ok_or_else(|| D::Error::custom("the time is out of range"))
}

/// Reads a `jsonb` column. The legacy gateway stores most of them as a JSON string inside the `jsonb`
/// value, and rows written by plain SQL hold the JSON itself.
fn json_or_encoded_json<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let value = match Value::deserialize(deserializer)? {
        Value::String(text) => serde_json::from_str(&text).map_err(D::Error::custom)?,
        value => value,
    };
    T::deserialize(value).map_err(D::Error::custom)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(target: &str, models: &str) -> Result<LegacyApp, String> {
        decode(&format!(
            r#"{{"name":"a","provider":"claude","target":{target},"models":{models},
                "state":"active","created_at":"2026-01-01T00:00:00+00:00"}}"#
        ))
    }

    #[test]
    fn app_target_and_models_accept_both_stored_forms() {
        for (target, models) in [
            (r#"{"kind":"pin","identity":"one"}"#, r#"["m"]"#),
            (
                r#""{\"kind\":\"pin\",\"identity\":\"one\"}""#,
                r#""[\"m\"]""#,
            ),
        ] {
            let app = app(target, models).unwrap();
            let identity = "one".to_string();
            assert_eq!(app.target, AppTarget::Pin { identity });
            assert_eq!(app.models.unwrap(), ["m"]);
        }
    }

    #[test]
    fn a_model_list_that_does_not_parse_is_an_error_and_not_an_absent_list() {
        let target = r#"{"kind":"pool"}"#;
        assert!(app(target, "null").unwrap().models.is_none());
        assert!(app(target, r#""[broken""#).is_err());
        assert!(app(target, r#"{"m":1}"#).is_err());
    }

    #[test]
    fn decode_errors_never_quote_a_value() {
        for json in [r#"{"ts":"hunter2"}"#, r#"{"ts":hunter2}"#] {
            let err = decode::<UsageTime>(json).unwrap_err();
            assert!(!err.contains("hunter2"), "{err}");
        }
    }
}
