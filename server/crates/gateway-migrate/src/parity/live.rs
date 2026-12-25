//! Shadow comparison of a running legacy gateway and a running `agent-gateway`.
//!
//! Every request is refused before it reaches an account, or reads a probe. The report never names a
//! host, so it can be shared.

use std::time::Duration;

use axum::http::header::AUTHORIZATION;
use reqwest::redirect::Policy;
use reqwest::{Client, Method, Url};
use serde_json::Value;

use super::scenarios::Scenarios;
use super::suite::{candidate_metric_checks, has_metric};
use super::{Check, Gate};
use crate::error::MigrateError;

const TIMEOUT: Duration = Duration::from_secs(5);
/// No app has this name, so the legacy gateway refuses it before it looks at a token.
const LEGACY_UNKNOWN_APP: &str = "/parity-harness-unknown-app/v1/messages";
const CANDIDATE_MODEL_ROUTE: &str = "/v1/messages";
/// Not a real credential. It only has the shape of one.
const FAKE_OAUTH_TOKEN: &str = "sk-ant-oat01-parity-harness";

#[derive(Debug, Clone)]
pub struct LiveUrls {
    pub legacy: Url,
    pub candidate: Url,
}

struct Answer {
    status: u16,
    body: String,
}

struct Gateway<'a> {
    client: &'a Client,
    base: &'a Url,
}

impl Gateway<'_> {
    /// Sends a request. A gateway that does not answer gives the reason instead.
    async fn send(
        &self,
        method: Method,
        path: &str,
        bearer: Option<&str>,
    ) -> Result<Answer, String> {
        let url = format!("{}{path}", self.base.as_str().trim_end_matches('/'));
        let mut request = self.client.request(method, url);
        if let Some(token) = bearer {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let unreachable = |err: reqwest::Error| {
            let kind = if err.is_timeout() {
                "timeout"
            } else {
                "connection error"
            };
            format!("no answer ({kind})")
        };
        let response = request.send().await.map_err(unreachable)?;
        let status = response.status().as_u16();
        let body = response.text().await.map_err(unreachable)?;
        Ok(Answer { status, body })
    }

    async fn status(&self, method: Method, path: &str, bearer: Option<&str>) -> String {
        match self.send(method, path, bearer).await {
            Ok(answer) => answer.status.to_string(),
            Err(reason) => reason,
        }
    }

    async fn get(&self, path: &str) -> Result<Answer, String> {
        self.send(Method::GET, path, None).await
    }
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
            let status = gateway.status(Method::GET, path, None).await;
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
        legacy.status(Method::GET, LEGACY_UNKNOWN_APP, None).await,
    )];
    for (name, bearer) in [
        (
            "agent-gateway refuses a model request without a token",
            None,
        ),
        (
            "agent-gateway refuses a model request with an OAuth token",
            Some(FAKE_OAUTH_TOKEN),
        ),
    ] {
        // 404 is a failure too: the route must exist and must ask for a token.
        let status = candidate
            .status(Method::POST, CANDIDATE_MODEL_ROUTE, bearer)
            .await;
        auth.push(Check::equal(name, "401".to_string(), status));
    }

    let legacy_metrics = legacy
        .get("/metrics")
        .await
        .map_or_else(|_| String::new(), |a| a.body);
    let mut metrics: Vec<Check> = scenarios
        .metrics
        .iter()
        .map(|pair| {
            Check::equal(
                format!("legacy {}", pair.legacy),
                true,
                has_metric(&legacy_metrics, &pair.legacy),
            )
        })
        .collect();
    let candidate_metrics = candidate
        .get("/metrics")
        .await
        .map_or_else(|_| String::new(), |answer| answer.body);
    metrics.extend(candidate_metric_checks(scenarios, &candidate_metrics));

    // The recorded suite tests this build, so it says nothing about a gateway of another version.
    let version = match candidate.get("/v1/meta").await {
        Ok(answer) => serde_json::from_str::<Value>(&answer.body)
            .ok()
            .and_then(|meta| meta["version"].as_str().map(str::to_string))
            .unwrap_or_else(|| format!("no version (status {})", answer.status)),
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
