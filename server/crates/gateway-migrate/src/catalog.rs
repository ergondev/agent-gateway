//! How each legacy provider maps to an `agent-gateway` provider, track and credential kind.

use gateway_core::{CredentialKind, ProviderKind, Track};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyProvider {
    pub name: &'static str,
    /// `None` when `agent-gateway` does not serve the provider. Its history is still imported.
    pub provider: Option<ProviderKind>,
    pub credential: CredentialKind,
}

pub const LEGACY_PROVIDERS: &[LegacyProvider] = &[
    served("claude", ProviderKind::Anthropic, CredentialKind::OAuth),
    served("codex", ProviderKind::OpenAi, CredentialKind::OAuth),
    served("gemini", ProviderKind::Gemini, CredentialKind::OAuth),
    served("grok", ProviderKind::Xai, CredentialKind::OAuth),
    served("zai", ProviderKind::Zai, CredentialKind::ApiKey),
    served("opencode", ProviderKind::OpenCode, CredentialKind::ApiKey),
    served("subq", ProviderKind::SubQ, CredentialKind::ApiKey),
    served("bedrock", ProviderKind::Bedrock, CredentialKind::ApiKey),
    served("localllm", ProviderKind::LocalLlm, CredentialKind::Local),
    served("basalt", ProviderKind::Basalt, CredentialKind::Local),
    history_only("kimi", CredentialKind::OAuth),
    history_only("grokbuild", CredentialKind::ApiKey),
];

const fn served(
    name: &'static str,
    provider: ProviderKind,
    credential: CredentialKind,
) -> LegacyProvider {
    LegacyProvider {
        name,
        provider: Some(provider),
        credential,
    }
}

const fn history_only(name: &'static str, credential: CredentialKind) -> LegacyProvider {
    LegacyProvider {
        name,
        provider: None,
        credential,
    }
}

impl LegacyProvider {
    pub fn find(name: &str) -> Option<&'static Self> {
        LEGACY_PROVIDERS.iter().find(|entry| entry.name == name)
    }

    pub fn is_served(name: &str) -> bool {
        Self::find(name).is_some_and(|entry| entry.provider.is_some())
    }

    /// OAuth accounts may only use the official SDK or CLI track.
    pub fn track(&self) -> Track {
        match self.credential {
            CredentialKind::OAuth => Track::OAuthOfficialSdkCli,
            _ => Track::DirectHttp,
        }
    }
}

/// The stored name of a track. It matches the name `Track` has in the gateway configuration.
pub fn track_name(track: Track) -> &'static str {
    match track {
        Track::DirectHttp => "direct_http",
        Track::OAuthOfficialSdkCli => "oauth_official_sdk_cli",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn track_names_match_the_gateway_configuration() {
        for track in [Track::DirectHttp, Track::OAuthOfficialSdkCli] {
            assert_eq!(
                serde_json::to_value(track).unwrap(),
                serde_json::Value::from(track_name(track))
            );
        }
    }

    #[test]
    fn oauth_accounts_never_map_to_direct_http() {
        for entry in LEGACY_PROVIDERS {
            assert_eq!(
                entry.track() == Track::OAuthOfficialSdkCli,
                entry.credential == CredentialKind::OAuth,
                "{}",
                entry.name
            );
        }
    }
}
