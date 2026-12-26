use std::fmt;

use gateway_core::{ModelPolicyMode, ProviderKind};
use gateway_store::AppTokenAuthRecord;
use serde::{Deserialize, Serialize};

/// How closely a pattern matches a model. An exact name beats every prefix, and a longer prefix beats a shorter one.
pub(crate) fn match_model(pattern: &str, model: &str) -> Option<usize> {
    match pattern.strip_suffix('*') {
        Some(prefix) => model.starts_with(prefix).then_some(prefix.len()),
        None => (pattern == model).then_some(usize::MAX),
    }
}

/// Longer than every real model name, also than an Amazon Bedrock ARN.
const MAX_MODEL_LEN: usize = 256;

/// Whether a client may send this text as a model name.
///
/// The ledger stores the name, a log line can hold it, and a caller can put it into the path of a URL. So it cannot leave
/// that path or name another host. Some URL parsers read `https:host/path` in the same way as `https://host/path`. The
/// same is true for the other schemes in the list, but `file:` names a local file.
pub(crate) fn is_model_name(model: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"-._:/@+[]".contains(&byte);
    let scheme = model.split(':').next().unwrap_or_default();
    let web = ["file", "ftp", "http", "https", "ws", "wss"].iter();
    (1..=MAX_MODEL_LEN).contains(&model.len())
        && model.bytes().all(allowed)
        && !model.split('/').any(|part| matches!(part, "" | "." | ".."))
        && !(model.contains(':') && web.into_iter().any(|web| scheme.eq_ignore_ascii_case(web)))
}

/// What one app may use.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppPolicy {
    /// How `allowed_models` is interpreted (`allowlist` by default, or `denylist`).
    ///
    /// In `allowlist` mode, an empty list denies all models. In `denylist` mode, an empty list
    /// allows all models.
    pub model_policy_mode: ModelPolicyMode,
    /// Model names or trailing `*` prefixes. Interpreted according to `model_policy_mode`.
    ///
    /// The meter also refuses a name that is not safe in a URL, for each app. A name that starts with `/` is one of these,
    /// so a local server that uses the path of a file as the name of its model must give the model another name.
    pub allowed_models: Vec<String>,
    /// Allowed providers for this app. When non-empty, requests targeting any other provider are refused.
    pub allowed_providers: Vec<ProviderKind>,
    /// Deprecated and ignored in favor of `model_policy_mode`. Kept for config deserialization compatibility.
    pub deny_by_default: bool,
    /// Limits for each calendar day in ICT.
    pub daily: Caps,
    /// Limits for one turn.
    pub request: Caps,
}

impl AppPolicy {
    /// Returns a policy that allows every model (`denylist` with empty pattern list) and has no caps.
    pub fn allow_all() -> Self {
        Self {
            model_policy_mode: ModelPolicyMode::Denylist,
            ..Self::default()
        }
    }

    pub fn allows_model(&self, model: &str) -> bool {
        self.model_policy_mode
            .allows_model(&self.allowed_models, model)
    }

    pub fn allows_provider(&self, provider: ProviderKind) -> bool {
        if self.allowed_providers.is_empty() {
            return true;
        }
        self.allowed_providers.contains(&provider)
    }

    pub(crate) fn limits_spend(&self) -> bool {
        self.daily.usd_micros.is_some() || self.request.usd_micros.is_some()
    }
}

/// Takes the model policy mode, pattern list, and daily caps from the app auth record.
impl From<&AppTokenAuthRecord> for AppPolicy {
    fn from(app: &AppTokenAuthRecord) -> Self {
        Self {
            model_policy_mode: app.model_policy_mode,
            allowed_models: app.allowed_models.clone(),
            daily: Caps {
                usd_micros: app.daily_usd_micros_cap,
                tokens: app.daily_token_cap,
            },
            ..Self::default()
        }
    }
}

/// The two measures that a cap can limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Measure {
    UsdMicros,
    Tokens,
}

impl fmt::Display for Measure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UsdMicros => "micro-USD",
            Self::Tokens => "tokens",
        })
    }
}

/// An amount in both measures. Cache reads do not count as tokens here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Charge {
    pub usd_micros: i64,
    pub tokens: i64,
}

impl Charge {
    pub(crate) fn plus(self, other: Self) -> Self {
        Self {
            usd_micros: self.usd_micros.saturating_add(other.usd_micros),
            tokens: self.tokens.saturating_add(other.tokens),
        }
    }

    /// The larger amount of each measure.
    pub(crate) fn max(self, other: Self) -> Self {
        Self {
            usd_micros: self.usd_micros.max(other.usd_micros),
            tokens: self.tokens.max(other.tokens),
        }
    }

    /// The part of `self` that is more than `other`. It is never negative.
    pub(crate) fn above(self, other: Self) -> Self {
        Self {
            usd_micros: self.usd_micros.saturating_sub(other.usd_micros).max(0),
            tokens: self.tokens.saturating_sub(other.tokens).max(0),
        }
    }
}

/// Limits for each measure. `None` means no limit.
///
/// Speech has characters and seconds instead of tokens, so only a spend cap limits it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Caps {
    pub usd_micros: Option<i64>,
    pub tokens: Option<i64>,
}

/// A cap that has no room for a turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CapReached {
    pub measure: Measure,
    pub cap: i64,
    /// Settled use and the reservations of running turns.
    pub used: i64,
    pub needed: i64,
}

impl Caps {
    fn measures(&self, used: Charge, needed: Charge) -> impl Iterator<Item = CapReached> {
        [
            (
                Measure::UsdMicros,
                self.usd_micros,
                used.usd_micros,
                needed.usd_micros,
            ),
            (Measure::Tokens, self.tokens, used.tokens, needed.tokens),
        ]
        .into_iter()
        .filter_map(|(measure, cap, used, needed)| {
            Some(CapReached {
                measure,
                cap: cap?,
                used,
                needed,
            })
        })
    }

    /// The first cap that has no room for a new turn.
    ///
    /// A cap that is reached has no room for any turn, also not for one that expects to use nothing.
    pub fn refuse_turn(&self, used: Charge, needed: Charge) -> Option<CapReached> {
        self.measures(used, needed)
            .find(|m| m.cap.saturating_sub(m.used) < m.needed.max(1))
    }

    /// The first cap that has no room for a running turn to use `more`.
    ///
    /// A cap that is reached does not matter when the turn needs no more of that measure.
    pub fn refuse_more(&self, used: Charge, more: Charge) -> Option<CapReached> {
        self.measures(used, more)
            .find(|m| m.needed > 0 && m.cap.saturating_sub(m.used) < m.needed)
    }

    /// What a turn reserves. A measure without a cap reserves nothing, so an absurd estimate cannot fill its total.
    pub(crate) fn hold(&self, charge: Charge) -> Charge {
        Charge {
            usd_micros: self.usd_micros.map_or(0, |_| charge.usd_micros),
            tokens: self.tokens.map_or(0, |_| charge.tokens),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(models: &[&str], mode: ModelPolicyMode) -> AppPolicy {
        AppPolicy {
            model_policy_mode: mode,
            allowed_models: models.iter().map(|m| m.to_string()).collect(),
            ..AppPolicy::default()
        }
    }

    #[test]
    fn the_allowlist_takes_exact_names_and_prefixes() {
        let listed = policy(&["claude-opus-5-6", "gpt-6*"], ModelPolicyMode::Allowlist);
        for (model, allowed) in [
            ("claude-opus-5-6", true),
            ("claude-opus-5-6-20261201", false),
            ("claude-opus-5", false),
            ("Claude-Opus-5-6", false),
            ("gpt-6", true),
            ("gpt-6.2-sol", true),
            ("gpt-5", false),
            ("my-gpt-6", false),
            ("", false),
        ] {
            assert_eq!(listed.allows_model(model), allowed, "{model}");
        }
        assert!(policy(&["*"], ModelPolicyMode::Allowlist).allows_model("anything"));
        // A star that is not at the end is part of the name, so the pattern stays strict.
        assert!(!policy(&["claude-*-5"], ModelPolicyMode::Allowlist).allows_model("claude-opus-5"));
    }

    #[test]
    fn the_denylist_blocks_matching_models_and_empty_allows_all() {
        assert!(policy(&[], ModelPolicyMode::Denylist).allows_model("any-model"));
        assert!(AppPolicy::allow_all().allows_model("any-model"));

        let blocked = policy(&["grok-*", "legacy-model"], ModelPolicyMode::Denylist);
        assert!(!blocked.allows_model("grok-3"));
        assert!(!blocked.allows_model("legacy-model"));
        assert!(blocked.allows_model("gpt-5"));
        assert!(blocked.allows_model("claude-opus-5-6"));
    }

    #[test]
    fn a_model_name_is_safe_in_a_path_and_in_a_log() {
        for name in [
            "claude-opus-5-6[1m]",
            "claude-opus-4@20250514",
            "ft:gpt-4o:org::a1b2",
            "projects/p/locations/l/publishers/google/models/gemini",
            "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.model-v1:0",
            "v1..2",
            "https",
            "http-model:8b",
        ] {
            assert!(is_model_name(name), "{name}");
        }
        for name in [
            "",
            "model\0",
            "model\nlog line",
            "flash-lite-20/../pro",
            "..",
            "model?key=1",
            "model#part",
            "model%2e%2e",
            "model name",
            "mod\u{202e}el",
            "https://evil.example/v1",
            "Https:evil.example/v1",
            "ws:evil.example",
            "ftp:evil.example/x",
            "FILE:evil.example/x",
            "//evil.example/v1",
            "/v1/files",
            "models//model",
            "models/",
            &"m".repeat(MAX_MODEL_LEN + 1),
        ] {
            assert!(!is_model_name(name), "{name:?}");
        }
    }

    #[test]
    fn an_empty_allowlist_denies_all_models() {
        assert!(!policy(&[], ModelPolicyMode::Allowlist).allows_model("any-model"));
        assert!(!AppPolicy::default().allows_model("any-model"));
        assert!(policy(&[], ModelPolicyMode::Denylist).allows_model("any-model"));
        // A non-empty allowlist still refuses unmatched models.
        assert!(!policy(&["a"], ModelPolicyMode::Allowlist).allows_model("b"));
    }

    #[test]
    fn the_closest_pattern_wins() {
        let closeness = |pattern| match_model(pattern, "claude-opus-5-6").unwrap();
        assert!(closeness("claude-opus-5-6") > closeness("claude-opus-5-6*"));
        assert!(closeness("claude-opus-*") > closeness("claude-*"));
        assert!(closeness("claude-*") > closeness("*"));
    }

    #[test]
    fn a_cap_has_room_up_to_its_exact_value() {
        let caps = Caps {
            usd_micros: Some(100),
            tokens: Some(10),
        };
        let charge = |usd_micros, tokens| Charge { usd_micros, tokens };
        let measure = |used, needed| caps.refuse_turn(used, needed).map(|r| r.measure);
        assert_eq!(measure(charge(60, 0), charge(40, 10)), None);
        assert_eq!(
            measure(charge(60, 0), charge(41, 0)),
            Some(Measure::UsdMicros)
        );
        assert_eq!(measure(charge(0, 9), charge(0, 2)), Some(Measure::Tokens));
        // A cap that is reached also refuses a turn with a zero estimate.
        assert_eq!(measure(charge(99, 0), charge(0, 0)), None);
        assert_eq!(
            measure(charge(100, 0), charge(0, 0)),
            Some(Measure::UsdMicros)
        );
        assert_eq!(
            measure(charge(i64::MAX, 0), charge(i64::MAX, 0)),
            Some(Measure::UsdMicros)
        );

        // A running turn can use more of one measure while the other measure is full.
        let more = |used, more| caps.refuse_more(used, more).map(|r| r.measure);
        assert_eq!(more(charge(100, 5), charge(0, 5)), None);
        assert_eq!(more(charge(100, 5), charge(0, 6)), Some(Measure::Tokens));
        assert_eq!(more(charge(100, 5), charge(1, 5)), Some(Measure::UsdMicros));

        // A cap of zero allows nothing, and no cap allows everything.
        let zero = Caps {
            usd_micros: Some(0),
            tokens: None,
        };
        assert!(zero.refuse_turn(charge(0, 0), charge(0, 0)).is_some());
        assert!(Caps::default()
            .refuse_turn(charge(i64::MAX, i64::MAX), charge(i64::MAX, i64::MAX))
            .is_none());
    }
}
