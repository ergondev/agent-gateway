use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// How an app's `allowed_models` pattern list is interpreted.
///
/// - [`ModelPolicyMode::Allowlist`] (default): only models matching a pattern in `allowed_models`
///   are allowed. An empty list denies all models.
/// - [`ModelPolicyMode::Denylist`]: every model is allowed except models matching a pattern in
///   `allowed_models`. An empty list allows all models.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelPolicyMode {
    #[default]
    Allowlist,
    Denylist,
}

impl ModelPolicyMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowlist => "allowlist",
            Self::Denylist => "denylist",
        }
    }

    /// Evaluates whether `model` is permitted given `patterns` under this mode.
    ///
    /// Patterns match exact names or trailing `*` prefixes (for example `grok-*`).
    /// In `Denylist` mode, matching is ASCII case-insensitive so e.g. `Grok-*` blocks `grok-4`.
    pub fn allows_model(self, patterns: &[String], model: &str) -> bool {
        let matches = match self {
            Self::Allowlist => patterns
                .iter()
                .any(|pattern| match pattern.strip_suffix('*') {
                    Some(prefix) => model.starts_with(prefix),
                    None => pattern == model,
                }),
            Self::Denylist => {
                let model_lower = model.to_ascii_lowercase();
                patterns
                    .iter()
                    .any(|pattern| match pattern.strip_suffix('*') {
                        Some(prefix) => model_lower.starts_with(&prefix.to_ascii_lowercase()),
                        None => pattern.to_ascii_lowercase() == model_lower,
                    })
            }
        };
        match self {
            Self::Allowlist => matches,
            Self::Denylist => !matches,
        }
    }
}

/// Validates a list of model policy patterns.
///
/// Rejects empty or blank strings, leading or trailing whitespace, and any `*` that is not a
/// single trailing wildcard (only exact names, `*`, or `prefix*` are allowed).
pub fn validate_model_patterns(patterns: &[String]) -> Result<(), String> {
    for pattern in patterns {
        if pattern.is_empty() {
            return Err("model pattern must not be empty".to_string());
        }
        if pattern.trim().is_empty() {
            return Err("model pattern must not be blank".to_string());
        }
        if pattern.trim() != pattern {
            return Err(format!(
                "model pattern {pattern:?} must not have leading or trailing whitespace"
            ));
        }
        let body = pattern.strip_suffix('*').unwrap_or(pattern);
        if body.contains('*') {
            return Err(format!(
                "model pattern {pattern:?} may only use '*' as a single trailing wildcard"
            ));
        }
    }
    Ok(())
}

impl fmt::Display for ModelPolicyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid model_policy_mode \"{0}\" (expected \"allowlist\" or \"denylist\")")]
pub struct ParseModelPolicyModeError(pub String);

impl FromStr for ModelPolicyMode {
    type Err = ParseModelPolicyModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allowlist" => Ok(Self::Allowlist),
            "denylist" => Ok(Self::Denylist),
            other => Err(ParseModelPolicyModeError(other.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pats(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn allowlist_and_denylist_semantics() {
        assert_eq!(ModelPolicyMode::default(), ModelPolicyMode::Allowlist);
        assert!(!ModelPolicyMode::Allowlist.allows_model(&[], "gpt-5"));
        assert!(ModelPolicyMode::Allowlist.allows_model(&pats(&["gpt-*"]), "gpt-5"));
        assert!(!ModelPolicyMode::Allowlist.allows_model(&pats(&["gpt-*"]), "grok-3"));

        assert!(ModelPolicyMode::Denylist.allows_model(&[], "anything"));
        assert!(!ModelPolicyMode::Denylist.allows_model(&pats(&["grok-*"]), "grok-3"));
        assert!(!ModelPolicyMode::Denylist.allows_model(&pats(&["Grok-*"]), "grok-4"));
        assert!(!ModelPolicyMode::Denylist.allows_model(&pats(&["GPT-5"]), "gpt-5"));
        assert!(ModelPolicyMode::Denylist.allows_model(&pats(&["grok-*"]), "gpt-5"));
    }

    #[test]
    fn validate_model_patterns_rejects_invalid_entries() {
        assert!(validate_model_patterns(&[]).is_ok());
        assert!(validate_model_patterns(&pats(&["*", "gpt-5", "claude-*"])).is_ok());
        assert!(validate_model_patterns(&pats(&[""])).is_err());
        assert!(validate_model_patterns(&pats(&["   "])).is_err());
        assert!(validate_model_patterns(&pats(&[" gpt-5"])).is_err());
        assert!(validate_model_patterns(&pats(&["gpt-5 "])).is_err());
        assert!(validate_model_patterns(&pats(&["claude-*-5"])).is_err());
        assert!(validate_model_patterns(&pats(&["**"])).is_err());
        assert!(validate_model_patterns(&pats(&["gpt-**"])).is_err());
    }

    #[test]
    fn parse_and_serde_roundtrip() {
        assert_eq!(
            ModelPolicyMode::from_str("allowlist").unwrap(),
            ModelPolicyMode::Allowlist
        );
        assert_eq!(
            ModelPolicyMode::from_str("denylist").unwrap(),
            ModelPolicyMode::Denylist
        );
        assert!(ModelPolicyMode::from_str("invalid").is_err());

        assert_eq!(
            serde_json::to_string(&ModelPolicyMode::Allowlist).unwrap(),
            "\"allowlist\""
        );
        assert_eq!(
            serde_json::to_string(&ModelPolicyMode::Denylist).unwrap(),
            "\"denylist\""
        );
    }
}
