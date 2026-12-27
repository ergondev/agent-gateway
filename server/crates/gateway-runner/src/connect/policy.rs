//! Decides which hosts a tunnel may reach.

use std::collections::BTreeMap;
use std::net::IpAddr;

use gateway_core::{assert_direct_http_allowed, GuardError, OAuthGuardInput};
use serde::Deserialize;

use super::address::{is_private, is_public};

/// Domains with sign-in or subscription traffic.
///
/// A tunnel hides the credential, so in these domains only [`PAID_API_HOSTS`] may be reached when
/// explicitly allowlisted by the operator. All other hosts in these domains (for example
/// `claude.ai`, `console.anthropic.com`, `api-staging.anthropic.com`, `mcp-proxy.anthropic.com`,
/// `chatgpt.com`, and `auth.openai.com`) remain blocked as `OAuthHost`.
const OAUTH_DOMAINS: &[&str] = &[
    "anthropic.com",
    "antigravity.google",
    "auth0.com",
    "chatgpt.com",
    "claude.ai",
    "claude.com",
    "github.com",
    "githubcopilot.com",
    "google.com",
    "googleapis.com",
    "grok.com",
    "microsoftonline.com",
    "okta.com",
    "openai.com",
    "x.ai",
];

/// A host with one of these labels signs users in, in whatever domain it is.
const SIGN_IN_LABELS: &[&str] = &[
    "accounts",
    "auth",
    "cognito-identity",
    "cognito-idp",
    "identity",
    "idp",
    "login",
    "oauth",
    "oauth2",
    "oidc",
    "signin",
    "sso",
    "sts",
];

/// Paid API endpoints in [`OAUTH_DOMAINS`] that an operator may explicitly allowlist for tunnels.
///
/// Includes `api.anthropic.com`, `api.openai.com`, `api.x.ai`,
/// `generativelanguage.googleapis.com`, and `aiplatform.googleapis.com`. All other hosts in
/// [`OAUTH_DOMAINS`] remain blocked as `OAuthHost`.
const PAID_API_HOSTS: &[&str] = &[
    "aiplatform.googleapis.com",
    "api.anthropic.com",
    "api.openai.com",
    "api.x.ai",
    "eu.api.openai.com",
    "generativelanguage.googleapis.com",
    "us.api.openai.com",
];

/// Regional Vertex AI hosts, such as `europe-west4-aiplatform.googleapis.com`.
const VERTEX_REGION_SUFFIX: &str = "-aiplatform.googleapis.com";

/// What a tunnel target is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// A public TLS host that takes paid API keys.
    PaidApi,
    /// A model server on a private network.
    LocalModel,
}

/// One host and port on the operator's allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectTarget {
    pub host: String,
    pub port: u16,
    pub kind: TargetKind,
}

/// The allowlist holds a target that no tunnel may reach.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("\"{0}\" is not a valid host name or IP address")]
    InvalidHost(String),
    #[error("the port of \"{0}\" must not be 0")]
    InvalidPort(String),
    #[error("\"{0}\" serves sign-in or subscription traffic, so it cannot be a tunnel target")]
    OAuthHost(String),
    #[error("\"{0}\" needs a host name, because a paid API target is checked by its TLS name")]
    PaidApiNeedsName(String),
    #[error("\"{0}\" is not a private address, so it cannot be a local model target")]
    LocalModelNotPrivate(String),
    #[error("\"{0}\" is on the allowlist twice")]
    Duplicate(String),
    #[error("a limit of the CONNECT proxy must not be 0")]
    ZeroLimit,
    #[error("an enabled CONNECT proxy needs token_recheck_secs")]
    NoTokenRecheck,
    #[error(transparent)]
    Guard(#[from] GuardError),
}

/// Why the proxy refused a request before it opened a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum Refusal {
    #[error("the CONNECT target must be host:port")]
    BadTarget,
    #[error(
        "this host serves sign-in or subscription traffic, which only an official CLI may use"
    )]
    OAuthHost,
    #[error("this host and port are not on the allowlist")]
    NotAllowed,
    #[error("the host resolves to an address that this target may not reach")]
    BlockedAddress,
    #[error("the target cannot be reached")]
    Unreachable,
    #[error("this app has too many open tunnels")]
    AppTunnelLimit,
    #[error("the gateway has too many open tunnels")]
    TunnelLimit,
}

/// A target that passed the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Allowed {
    pub host: String,
    pub port: u16,
    pub kind: TargetKind,
}

impl Allowed {
    pub fn label(&self) -> String {
        label(&self.host, self.port)
    }

    /// Checks one resolved address of the target.
    pub fn accepts(&self, ip: IpAddr) -> bool {
        match self.kind {
            TargetKind::PaidApi => is_public(ip),
            // A public address here would skip the TLS name check.
            TargetKind::LocalModel => is_private(ip),
        }
    }
}

/// The operator's allowlist. An empty one refuses every tunnel.
#[derive(Debug, Clone, Default)]
pub(super) struct ConnectPolicy {
    targets: BTreeMap<(String, u16), TargetKind>,
}

impl ConnectPolicy {
    pub fn new(targets: impl IntoIterator<Item = ConnectTarget>) -> Result<Self, PolicyError> {
        let mut allowed = BTreeMap::new();
        for target in targets {
            let host = normal_host(&target.host)
                .ok_or_else(|| PolicyError::InvalidHost(target.host.clone()))?;
            let name = label(&host, target.port);
            if target.port == 0 {
                return Err(PolicyError::InvalidPort(host));
            }
            if is_oauth_host(&host) {
                return Err(PolicyError::OAuthHost(host));
            }
            // The shared guard also refuses retired vendors.
            assert_direct_http_allowed(&OAuthGuardInput {
                provider: "connect-proxy".to_string(),
                base_url: Some(format!("https://{name}")),
                ..OAuthGuardInput::default()
            })?;
            match (target.kind, host.parse::<IpAddr>()) {
                (TargetKind::PaidApi, Ok(_)) => return Err(PolicyError::PaidApiNeedsName(host)),
                (TargetKind::LocalModel, Ok(ip)) if !is_private(ip) => {
                    return Err(PolicyError::LocalModelNotPrivate(host));
                }
                _ => {}
            }
            if allowed.insert((host, target.port), target.kind).is_some() {
                return Err(PolicyError::Duplicate(name));
            }
        }
        Ok(Self { targets: allowed })
    }

    pub(super) fn check(&self, host: &str, port: u16) -> Result<Allowed, Refusal> {
        let host = normal_host(host).ok_or(Refusal::BadTarget)?;
        if is_oauth_host(&host) {
            return Err(Refusal::OAuthHost);
        }
        let key = (host, port);
        let kind = *self.targets.get(&key).ok_or(Refusal::NotAllowed)?;
        Ok(Allowed {
            host: key.0,
            port,
            kind,
        })
    }
}

fn label(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Returns the one spelling of a host that the policy compares.
pub(super) fn normal_host(raw: &str) -> Option<String> {
    let bracketed = raw.strip_prefix('[').and_then(|v| v.strip_suffix(']'));
    if let Ok(ip) = bracketed.unwrap_or(raw).parse::<IpAddr>() {
        return Some(ip.to_canonical().to_string());
    }
    let name = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    let valid = name.len() <= 253
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        });
    valid.then_some(name)
}

fn is_oauth_host(host: &str) -> bool {
    let in_domain = |domain: &&str| {
        host.strip_suffix(*domain)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    };
    let is_paid_api = PAID_API_HOSTS.contains(&host) || host.ends_with(VERTEX_REGION_SUFFIX);
    host.split('.').any(|part| SIGN_IN_LABELS.contains(&part))
        || (OAUTH_DOMAINS.iter().any(in_domain) && !is_paid_api)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str, port: u16, kind: TargetKind) -> ConnectTarget {
        ConnectTarget {
            host: host.to_string(),
            port,
            kind,
        }
    }

    fn paid(host: &str) -> ConnectTarget {
        target(host, 443, TargetKind::PaidApi)
    }

    /// Sign-in and backend hosts from the binaries of the four official CLIs, and sign-in hosts of
    /// other vendors.
    const OAUTH_HOSTS: &[&str] = &[
        "accounts.google.com",
        "accounts.x.ai",
        "antigravity.google",
        "api-staging.anthropic.com",
        "api.github.com",
        "api.githubcopilot.com",
        "auth.example.com",
        "auth.openai.com",
        "auth.x.ai",
        "chat.openai.com",
        "chatgpt.com",
        "claude.ai",
        "cli-chat-proxy.grok.com",
        "cloudcode-pa.googleapis.com",
        "codex-cloud-backend.chatgpt.com",
        "codex-portals.api.openai.com",
        "cognito-idp.us-east-1.amazonaws.com",
        "console.anthropic.com",
        "daily-cloudcode-pa.sandbox.googleapis.com",
        "login.microsoftonline.com",
        "mcp-proxy.anthropic.com",
        "oauth2.googleapis.com",
        "platform.claude.com",
        "portal.sso.eu-west-1.amazonaws.com",
        "sts.amazonaws.com",
        "sts.googleapis.com",
        "tenant.eu.auth0.com",
        "tenant.okta.com",
    ];

    #[test]
    fn oauth_hosts_cannot_be_configured() {
        for host in OAUTH_HOSTS {
            for kind in [TargetKind::PaidApi, TargetKind::LocalModel] {
                let result = ConnectPolicy::new([target(host, 443, kind)]);
                let expected = PolicyError::OAuthHost((*host).to_string());
                assert_eq!(result.err(), Some(expected), "{host}");
            }
        }
    }

    #[test]
    fn oauth_hosts_are_refused_in_every_spelling() {
        let policy = ConnectPolicy::new([paid("api.openai.com")]).expect("valid policy");
        for host in OAUTH_HOSTS {
            for spelling in [
                (*host).to_string(),
                host.to_ascii_uppercase(),
                format!("{host}."),
                format!("any.sub.{host}"),
            ] {
                let result = policy.check(&spelling, 443);
                assert_eq!(result, Err(Refusal::OAuthHost), "{spelling}");
            }
        }
    }

    #[test]
    fn only_the_exact_host_and_port_pass() {
        let policy = ConnectPolicy::new([paid("API.OpenAI.com."), paid("api.x.ai")]).expect("ok");
        assert_eq!(
            policy.check("Api.openai.com", 443).map(|t| t.label()),
            Ok("api.openai.com:443".to_string())
        );
        for (host, port) in [
            ("api.openai.com", 80),
            ("eu.api.openai.com", 443),
            ("api.openai.com.evil.example", 443),
            ("notopenai.com", 443),
            ("127.0.0.1", 443),
            ("2130706433", 443),
        ] {
            let result = policy.check(host, port);
            assert_eq!(result, Err(Refusal::NotAllowed), "{host}:{port}");
        }
        for host in [
            "",
            "a b",
            "user@api.openai.com",
            "..",
            "api.openai.com\r\nx: y",
        ] {
            assert_eq!(policy.check(host, 443), Err(Refusal::BadTarget), "{host:?}");
        }
    }

    #[test]
    fn paid_api_hosts_require_explicit_allowlist() {
        let empty = ConnectPolicy::default();
        for host in [
            "api.anthropic.com",
            "api.openai.com",
            "api.x.ai",
            "generativelanguage.googleapis.com",
            "aiplatform.googleapis.com",
        ] {
            assert_eq!(empty.check(host, 443), Err(Refusal::NotAllowed), "{host}");
            let policy = ConnectPolicy::new([paid(host)]).expect("valid policy");
            assert_eq!(
                policy.check(host, 443).map(|t| (t.host, t.port, t.kind)),
                Ok((host.to_string(), 443, TargetKind::PaidApi)),
                "{host}"
            );
        }
    }

    #[test]
    fn regional_paid_hosts_can_be_configured() {
        for host in [
            "eu.api.openai.com",
            "europe-west4-aiplatform.googleapis.com",
            "generativelanguage.googleapis.com",
            "bedrock-runtime.us-east-1.amazonaws.com",
            "api.deepgram.com",
            // Only a whole label names a sign-in host.
            "authors.example.com",
        ] {
            assert!(ConnectPolicy::new([paid(host)]).is_ok(), "{host}");
        }
    }

    #[test]
    fn retired_vendors_are_refused_by_the_shared_guard() {
        for host in ["api.moonshot.ai", "api.kimi.com"] {
            let result = ConnectPolicy::new([paid(host)]);
            assert!(matches!(
                result,
                Err(PolicyError::Guard(GuardError::RetiredProvider { .. }))
            ));
        }
    }

    #[test]
    fn target_kinds_must_match_their_addresses() {
        let local = |host| ConnectPolicy::new([target(host, 11434, TargetKind::LocalModel)]);
        assert!(local("10.0.0.5").is_ok());
        assert!(local("[::1]").is_ok());
        for host in [
            "169.254.169.254",
            "[fd00:ec2::254]",
            "[64:ff9b::a9fe:a9fe]",
            "8.8.8.8",
        ] {
            let error = local(host).err();
            assert!(
                matches!(error, Some(PolicyError::LocalModelNotPrivate(_))),
                "{host}"
            );
        }
        let literal = ConnectPolicy::new([paid("1.1.1.1")]).err();
        assert!(matches!(literal, Some(PolicyError::PaidApiNeedsName(_))));
    }

    #[test]
    fn resolved_addresses_follow_the_target_kind() {
        let allowed = |kind| Allowed {
            host: "model.example".to_string(),
            port: 443,
            kind,
        };
        let ip = |raw: &str| raw.parse::<IpAddr>().expect("valid test address");
        let paid = allowed(TargetKind::PaidApi);
        let local = allowed(TargetKind::LocalModel);
        assert!(paid.accepts(ip("1.1.1.1")) && !local.accepts(ip("1.1.1.1")));
        assert!(local.accepts(ip("10.0.0.5")) && !paid.accepts(ip("10.0.0.5")));
        for metadata in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "2002:a9fe:a9fe::1",
            "fd00:ec2::254",
        ] {
            assert!(!paid.accepts(ip(metadata)) && !local.accepts(ip(metadata)));
        }
    }
}
