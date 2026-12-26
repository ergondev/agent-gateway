use chrono::{DateTime, Utc};
use gateway_core::{ModelPolicyMode, ProviderKind};
use gateway_store::StoreError;
use serde::Serialize;
use serde_json::{json, Value};
use thiserror::Error;

use crate::policy::CapReached;
use crate::pricing::PriceError;
use crate::runaway::{Circuit, Scope};

fn format_model_not_allowed(app_id: &str, model: &str, mode: ModelPolicyMode) -> String {
    match mode {
        ModelPolicyMode::Allowlist => {
            format!("app \"{app_id}\" may not use model \"{model}\" (not matched by allowlist)")
        }
        ModelPolicyMode::Denylist => {
            format!("app \"{app_id}\" may not use model \"{model}\" (blocked by denylist)")
        }
    }
}

/// Why the gateway does not start a turn, or stops one.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Refusal {
    #[error("{}", format_model_not_allowed(app_id, model, *mode))]
    ModelNotAllowed {
        app_id: String,
        model: String,
        mode: ModelPolicyMode,
    },

    #[error("app \"{app_id}\" may not use provider \"{}\"", provider.as_str())]
    ProviderNotAllowed {
        app_id: String,
        provider: ProviderKind,
    },

    /// An app with a spend cap needs a price for each model that it uses.
    #[error("app \"{app_id}\" has a spend cap, but {source}")]
    ModelNotPriced { app_id: String, source: PriceError },

    #[error("the request needs {} {}, but one request may use {}", .0.needed, .0.measure, .0.cap)]
    RequestCapReached(CapReached),

    /// The request can also not pass on the next day.
    #[error("the request needs {} {}, but the app may use {} on one ICT day", .0.needed, .0.measure, .0.cap)]
    ExceedsDailyCap(CapReached),

    #[error(
        "the request needs {} {}, but the app has used or reserved {} of its {} for this ICT day",
        .reached.needed, .reached.measure, .reached.used, .reached.cap
    )]
    DailyCapReached {
        reached: CapReached,
        /// The end of the ICT day on which the turn started. For a turn that runs past midnight it is the present time,
        /// because its client can start again at once.
        resets_at: DateTime<Utc>,
    },

    #[error(
        "the runaway breaker stopped scope \"{}\": {}. It closes at {}, or sooner when an administrator resets it",
        .scope.key(), .circuit, .circuit.open_until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    )]
    RunawayCircuitOpen { scope: Scope, circuit: Box<Circuit> },
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ModelNotAllowed { .. } => "model_not_allowed",
            Self::ProviderNotAllowed { .. } => "provider_not_allowed",
            Self::ModelNotPriced { .. } => "model_not_priced",
            Self::RequestCapReached(_) => "request_cap_reached",
            Self::ExceedsDailyCap(_) => "exceeds_daily_cap",
            Self::DailyCapReached { .. } => "daily_cap_reached",
            Self::RunawayCircuitOpen { .. } => "runaway_circuit_open",
        }
    }

    /// 429 when the same request can succeed later, and 403 when it cannot.
    pub fn http_status(&self) -> u16 {
        match self.resets_at() {
            Some(_) => 429,
            None => 403,
        }
    }

    pub fn resets_at(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::DailyCapReached { resets_at, .. } => Some(*resets_at),
            Self::RunawayCircuitOpen { circuit, .. } => Some(circuit.open_until),
            _ => None,
        }
    }

    /// The value for a `Retry-After` header, rounded up to whole seconds.
    pub fn retry_after_secs(&self, now: DateTime<Utc>) -> Option<u64> {
        let wait = self.resets_at()? - now;
        let secs = wait.num_seconds() + i64::from(wait.subsec_nanos() > 0);
        Some(u64::try_from(secs).unwrap_or(0))
    }

    /// The JSON error object for the client.
    ///
    /// For an open circuit it names the scope key, which an administrator needs to reset or exempt the scope.
    pub fn to_json(&self, now: DateTime<Utc>) -> Value {
        let detail = match self {
            Self::RequestCapReached(reached)
            | Self::ExceedsDailyCap(reached)
            | Self::DailyCapReached { reached, .. } => json!({ "limit": reached }),
            Self::RunawayCircuitOpen { scope, circuit } => {
                json!({ "circuit": OpenCircuit { scope_key: scope.key(), scope, circuit } })
            }
            _ => json!({}),
        };
        let mut body = json!({
            "code": self.code(),
            "message": self.to_string(),
            "resets_at": self.resets_at(),
            "retry_after_secs": self.retry_after_secs(now),
        });
        if let (Value::Object(body), Value::Object(detail)) = (&mut body, detail) {
            body.extend(detail);
        }
        body
    }
}

#[derive(Serialize)]
struct OpenCircuit<'a> {
    scope_key: String,
    #[serde(flatten)]
    scope: &'a Scope,
    #[serde(flatten)]
    circuit: &'a Circuit,
}

/// Send only a [`Refusal`] to a client. The text of a store error can hold internal details.
#[derive(Debug, Error)]
pub enum MeteringError {
    #[error(transparent)]
    Refused(Box<Refusal>),

    /// The store did not answer. The turn must not start, because nothing would count it.
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<Refusal> for MeteringError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(Box::new(refusal))
    }
}

impl MeteringError {
    pub fn refusal(&self) -> Option<&Refusal> {
        match self {
            Self::Refused(refusal) => Some(refusal),
            Self::Store(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Measure;
    use crate::runaway::TripReason;

    fn at(time: &str) -> DateTime<Utc> {
        time.parse().unwrap()
    }

    #[test]
    fn a_full_day_says_when_the_cap_starts_again() {
        let refusal = Refusal::DailyCapReached {
            reached: CapReached {
                measure: Measure::UsdMicros,
                cap: 5_000_000,
                used: 4_999_000,
                needed: 1_001,
            },
            resets_at: at("2026-12-25T17:00:00Z"),
        };
        let expected = json!({
            "code": "daily_cap_reached",
            "message": "the request needs 1001 micro-USD, but the app has used or reserved 4999000 of its 5000000 for this ICT day",
            "resets_at": "2026-12-25T17:00:00Z",
            "retry_after_secs": 61,
            "limit": { "measure": "usd_micros", "cap": 5_000_000, "used": 4_999_000, "needed": 1_001 },
        });
        assert_eq!(refusal.to_json(at("2026-12-25T16:58:59.5Z")), expected);
        assert_eq!(refusal.http_status(), 429);
    }

    #[test]
    fn an_open_circuit_gives_the_key_for_a_reset() {
        let refusal = Refusal::RunawayCircuitOpen {
            scope: Scope::from_key("billing~s1").unwrap(),
            circuit: Box::new(Circuit {
                reason: TripReason::IdenticalTurns,
                observed: 21,
                limit: 20,
                opened_at: at("2026-12-25T03:00:00Z"),
                open_until: at("2026-12-25T03:15:00Z"),
                detail: None,
            }),
        };
        let expected = json!({
            "code": "runaway_circuit_open",
            "message": "the runaway breaker stopped scope \"billing~s1\": too many turns in a row that repeat earlier ones (21, limit 20). It closes at 2026-12-25T03:15:00Z, or sooner when an administrator resets it",
            "resets_at": "2026-12-25T03:15:00Z",
            "retry_after_secs": 900,
            "circuit": {
                "scope_key": "billing~s1",
                "app_id": "billing",
                "session_id": "s1",
                "agent_id": null,
                "reason": "identical_turns",
                "observed": 21,
                "limit": 20,
                "opened_at": "2026-12-25T03:00:00Z",
                "open_until": "2026-12-25T03:15:00Z",
            },
        });
        assert_eq!(refusal.to_json(at("2026-12-25T03:00:00Z")), expected);
        assert_eq!(refusal.http_status(), 429);
    }

    #[test]
    fn a_refusal_that_does_not_end_has_no_reset_time() {
        let refusal = Refusal::ModelNotAllowed {
            app_id: "billing".into(),
            model: "m".into(),
            mode: ModelPolicyMode::Allowlist,
        };
        let expected = json!({
            "code": "model_not_allowed",
            "message": "app \"billing\" may not use model \"m\" (not matched by allowlist)",
            "resets_at": null,
            "retry_after_secs": null,
        });
        assert_eq!(refusal.to_json(at("2026-12-25T03:00:00Z")), expected);
        assert_eq!(refusal.http_status(), 403);

        let denied = Refusal::ModelNotAllowed {
            app_id: "billing".into(),
            model: "grok-3".into(),
            mode: ModelPolicyMode::Denylist,
        };
        assert!(denied.to_string().contains("blocked by denylist"));
    }
}
