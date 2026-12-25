//! Shadow comparison of a running legacy gateway and a running `agent-gateway`.
//!
//! Every request is refused before it reaches an account, or reads a probe. The report never names a
//! host, so it can be shared.

use std::time::Duration;

use axum::http::header::AUTHORIZATION;
use reqwest::redirect::Policy;
use reqwest::{Client, Method, Response, Url};
use serde_json::Value;

use super::scenarios::Scenarios;
use super::suite::{candidate_metric_checks, has_metric};
use super::{Check, Gate, Outcome};
use crate::error::MigrateError;
use crate::text::label;

const TIMEOUT: Duration = Duration::from_secs(5);
/// Longest answer that the harness reads. Only `/metrics` can need more.
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_METRICS_BYTES: usize = 1024 * 1024;
/// No app has this name, so the legacy gateway refuses it before it looks at a token.
const LEGACY_UNKNOWN_APP: &str = "/parity-harness-unknown-app/v1/messages";
/// Routes of `agent-gateway` that need a token. A build can have only some of them.
const CANDIDATE_PROTECTED_ROUTES: [(&str, Method, &str); 2] = [
    ("a model request", Method::POST, "/v1/messages"),
    ("an admin request", Method::GET, "/v1/admin/apps"),
];
/// Not a real credential. It only has the shape of one.
const FAKE_OAUTH_TOKEN: &str = "sk-ant-oat01-parity-harness";

/// Domains of model providers and of their logins. The harness sends an OAuth-shaped token over plain
/// HTTP requests, so it must never talk to one of them.
const PROVIDER_DOMAINS: &[&str] = &[
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "openai.com",
    "openai.azure.com",
    "chatgpt.com",
    "google.com",
    "googleapis.com",
    "x.ai",
    "z.ai",
    "bigmodel.cn",
    "opencode.ai",
    "subq.ai",
    "moonshot.ai",
    "moonshot.cn",
    "kimi.com",
    "deepgram.com",
    "elevenlabs.io",
    "openrouter.ai",
    "githubcopilot.com",
    "ai.cloudflare.com",
    "api.cloudflare.com",
    "microsoftonline.com",
];

/// The base URLs of two gateways, checked before any request.
#[derive(Debug, Clone)]
pub struct LiveUrls {
    legacy: Url,
    candidate: Url,
}

impl LiveUrls {
    /// The error names the option and never quotes the URL, because it can hold a credential.
    pub fn parse(legacy: &str, candidate: &str) -> Result<Self, MigrateError> {
        let parse = |option: &str, url: &str| {
            gateway_url(url).map_err(|reason| MigrateError::Config(format!("{option} {reason}")))
        };
        Ok(Self {
            legacy: parse("--legacy-url", legacy)?,
            candidate: parse("--candidate-url", candidate)?,
        })
    }
}

fn gateway_url(url: &str) -> Result<Url, &'static str> {
    let url = Url::parse(url).map_err(|_| "is not a valid URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("is not an HTTP URL");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not have a user name or a password");
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("must not have a query or a fragment");
    }
    match url.host_str() {
        Some(host) if is_provider_host(host) => {
            Err("is a model provider or a login service, and not a gateway")
        }
        Some(_) => Ok(url),
        None => Err("has no host"),
    }
}

/// `host` is lower case already, because `Url` changes it.
fn is_provider_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    let is_in = |domain: &str| {
        host.strip_suffix(domain)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    };
    // A gateway can run on another AWS service, so only the model and login endpoints are refused.
    let is_aws = (is_in("amazonaws.com") || is_in("api.aws"))
        && host.split('.').any(|part| {
            part.starts_with("bedrock") || matches!(part, "oidc" | "sts" | "cognito-idp")
        });
    is_aws || PROVIDER_DOMAINS.iter().any(|domain| is_in(domain))
}

struct Gateway<'a> {
    client: &'a Client,
    base: &'a Url,
}

fn unreachable(err: &reqwest::Error) -> String {
    let kind = if err.is_timeout() {
        "timeout"
    } else {
        "connection error"
    };
    format!("no answer ({kind})")
}

impl Gateway<'_> {
    /// Sends a request. A gateway that does not answer gives the reason instead.
    async fn send(
        &self,
        method: Method,
        path: &str,
        bearer: Option<&str>,
    ) -> Result<Response, String> {
        let url = format!("{}{path}", self.base.as_str().trim_end_matches('/'));
        let mut request = self.client.request(method, url);
        if let Some(token) = bearer {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        request.send().await.map_err(|err| unreachable(&err))
    }

    /// The status code only. The body is not read.
    async fn status(
        &self,
        method: Method,
        path: &str,
        bearer: Option<&str>,
    ) -> Result<u16, String> {
        let response = self.send(method, path, bearer).await?;
        Ok(response.status().as_u16())
    }

    /// The body of a `200` answer of at most `limit` bytes.
    async fn body(&self, path: &str, limit: usize) -> Result<String, String> {
        let mut response = self.send(Method::GET, path, None).await?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(format!("status {status}"));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| unreachable(&err))? {
            if body.len() + chunk.len() > limit {
                return Err(format!("an answer of more than {} KiB", limit / 1024));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }
}

fn shown(status: Result<u16, String>) -> String {
    status.map_or_else(|reason| reason, |status| status.to_string())
}

/// A protected route has to answer 401. A route that this build does not have proves nothing.
fn auth_check(name: String, status: Result<u16, String>) -> Check {
    let (outcome, actual) = match status {
        Ok(401) => (Outcome::Pass, "401".to_string()),
        Ok(404) => (
            Outcome::Unsupported,
            "404: this agent-gateway does not have the route".to_string(),
        ),
        // The admin API is off when the gateway has no admin token.
        Ok(503) => (
            Outcome::Unsupported,
            "503: this agent-gateway does not serve the route".to_string(),
        ),
        Ok(status @ 200..=299) => (
            Outcome::Fail,
            format!("{status}: the route answers without a valid token"),
        ),
        other => (Outcome::Fail, shown(other)),
    };
    Check::new(name, outcome, 401, actual)
}

async fn metrics_checks(
    name: &str,
    gateway: &Gateway<'_>,
    families: impl FnOnce(&str) -> Vec<Check>,
) -> Vec<Check> {
    let (answer, text) = match gateway.body("/metrics", MAX_METRICS_BYTES).await {
        Ok(text) => ("metrics".to_string(), text),
        Err(reason) => (reason, String::new()),
    };
    let mut checks = vec![Check::equal(
        format!("{name} /metrics"),
        "metrics".to_string(),
        answer,
    )];
    checks.extend(families(&text));
    checks
}

pub async fn run(urls: &LiveUrls, scenarios: &Scenarios) -> Result<Vec<Gate>, MigrateError> {
    let client = Client::builder()
        .timeout(TIMEOUT)
        .redirect(Policy::none())
        .build()
        .map_err(|_| MigrateError::Parity("cannot create the HTTP client".to_string()))?;
    let legacy = Gateway {
        client: &client,
        base: &urls.legacy,
    };
    let candidate = Gateway {
        client: &client,
        base: &urls.candidate,
    };

    let mut probes = Vec::new();
    for path in ["/healthz", "/readyz"] {
        for (name, gateway) in [("legacy", &legacy), ("agent-gateway", &candidate)] {
            let status = shown(gateway.status(Method::GET, path, None).await);
            probes.push(Check::equal(
                format!("{name} {path}"),
                "200".to_string(),
                status,
            ));
        }
    }

    let mut auth = vec![Check::equal(
        "legacy refuses an unknown app",
        "404".to_string(),
        shown(legacy.status(Method::GET, LEGACY_UNKNOWN_APP, None).await),
    )];
    for (request, method, path) in CANDIDATE_PROTECTED_ROUTES {
        for (token, bearer) in [
            ("without a token", None),
            ("with an OAuth token", Some(FAKE_OAUTH_TOKEN)),
        ] {
            let status = candidate.status(method.clone(), path, bearer).await;
            auth.push(auth_check(
                format!("agent-gateway refuses {request} {token}"),
                status,
            ));
        }
    }

    let mut metrics = metrics_checks("legacy", &legacy, |text| {
        scenarios
            .metrics
            .iter()
            .map(|pair| {
                Check::equal(
                    format!("legacy {}", pair.legacy),
                    true,
                    has_metric(text, &pair.legacy),
                )
            })
            .collect()
    })
    .await;
    metrics.extend(
        metrics_checks("agent-gateway", &candidate, |text| {
            candidate_metric_checks(scenarios, text)
        })
        .await,
    );

    // The recorded suite tests this build, so it says nothing about a gateway of another version.
    let version = match candidate.body("/v1/meta", MAX_BODY_BYTES).await {
        Ok(body) => serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|meta| meta["version"].as_str().map(label))
            .unwrap_or_else(|| "no version".to_string()),
        Err(reason) => reason,
    };
    let build = vec![Check::equal(
        "agent-gateway has the version of this harness",
        env!("CARGO_PKG_VERSION").to_string(),
        version,
    )];

    Ok(vec![
        Gate::new("live_probes", probes),
        Gate::new("live_app_auth", auth),
        Gate::new("live_metrics", metrics),
        Gate::new("live_version", build),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_probe_url_is_a_plain_gateway_address() {
        for url in [
            "http://127.0.0.1:8080",
            "https://gateway.example.com/base/",
            "http://gateway:8080",
            "http://[::1]:8080",
            // Not a provider, although the names look alike.
            "https://notopenai.com",
            "https://openai.com.example.com",
            "https://gateway-1.eu-west-1.elb.amazonaws.com",
        ] {
            assert!(gateway_url(url).is_ok(), "{url}");
        }
        for (url, reason) in [
            ("http://user@gateway:8080", "user name"),
            ("http://:hunter2@gateway:8080", "password"),
            ("http://gateway:8080/?key=hunter2", "query"),
            ("http://gateway:8080/#hunter2", "fragment"),
            ("ftp://gateway/hunter2", "HTTP URL"),
            ("hunter2", "valid URL"),
        ] {
            let err = LiveUrls::parse("http://127.0.0.1:1", url)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("--candidate-url") && err.contains(reason),
                "{err}"
            );
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    #[test]
    fn a_provider_or_a_login_service_is_refused_for_both_gateways() {
        for host in [
            "api.openai.com",
            "auth.openai.com",
            "API.Anthropic.com",
            "api.anthropic.com.",
            "platform.claude.com",
            "claude.ai",
            "chatgpt.com",
            "generativelanguage.googleapis.com",
            "oauth2.googleapis.com",
            "accounts.google.com",
            "api.x.ai",
            "api.z.ai",
            "opencode.ai",
            "api.subq.ai",
            "bedrock-runtime.us-east-1.amazonaws.com",
            "bedrock-mantle.us-east-1.api.aws",
            "oidc.us-east-1.amazonaws.com",
        ] {
            let (provider, local) = (format!("https://{host}:443/v1"), "http://127.0.0.1:1");
            for (legacy, candidate) in [(provider.as_str(), local), (local, provider.as_str())] {
                let err = LiveUrls::parse(legacy, candidate).unwrap_err();
                assert!(err.to_string().contains("model provider"), "{host}: {err}");
            }
        }
    }

    #[test]
    fn a_route_that_is_not_there_is_no_proof_of_authentication() {
        let outcome = |status| auth_check(String::new(), status).outcome;
        assert_eq!(outcome(Ok(401)), Outcome::Pass);
        assert_eq!(outcome(Ok(404)), Outcome::Unsupported);
        assert_eq!(outcome(Ok(503)), Outcome::Unsupported);
        for status in [200, 204, 302, 400, 403, 405, 500] {
            assert_eq!(outcome(Ok(status)), Outcome::Fail, "{status}");
        }
        assert_eq!(outcome(Err("no answer".to_string())), Outcome::Fail);
    }
}
