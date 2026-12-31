//! Tests of the Admin API through its public entry points: REST, gRPC, and the web console.

mod auth;
mod faults;
mod grpc;
mod postgres;
mod rest;
mod ui;

use std::cell::RefCell;
use std::io::Write;
use std::sync::{Arc, Once};
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use chrono::{DateTime, Utc};
use gateway_admin::{AdminApi, InMemoryAdminProvider, LedgerRow};
use gateway_core::{AdminToken, DrainController};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

pub(crate) const TOKEN: &str = "test-admin-token";

thread_local! {
    /// What the current test logged. Each test has a thread of its own.
    static LOG: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct ThreadLog;

impl Write for ThreadLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOG.with_borrow_mut(|log| log.write(bytes))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Starts one subscriber for all tests. `tracing` caches for the whole process which events
/// matter, so a subscriber of one test would miss events that another test saw first.
fn keep_logs() {
    static START: Once = Once::new();
    START.call_once(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(|| ThreadLog)
            .init();
    });
}

pub(crate) fn logged() -> String {
    LOG.with_borrow(|log| String::from_utf8(log.clone()).unwrap())
}

/// A gateway with in-memory backends.
pub(crate) struct Gateway {
    pub provider: Arc<InMemoryAdminProvider>,
    pub drain: DrainController,
    pub router: Router,
}

impl Gateway {
    pub fn new() -> Self {
        keep_logs();
        let drain = DrainController::new(Duration::ZERO, Duration::ZERO, 1);
        let provider = Arc::new(InMemoryAdminProvider::new("replica-1", drain.clone()));
        let router = AdminApi::new(provider.clone(), AdminToken::new(TOKEN)).router();
        Self {
            provider,
            drain,
            router,
        }
    }

    /// Adds the pool `main` with the paid accounts `first` and `second`, in this order.
    pub async fn with_accounts() -> Self {
        let gateway = Self::new();
        gateway
            .ok(
                "POST",
                "/pools",
                json!({"name": "main", "provider": "anthropic"}),
            )
            .await;
        for (priority, id) in ["first", "second"].into_iter().enumerate() {
            gateway
                .ok("POST", "/accounts", paid_account(id, "main", priority))
                .await;
        }
        gateway
    }

    /// Sends an admin request. `path` starts after `/v1/admin`.
    pub async fn call(&self, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/v1/admin{path}"))
            .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(CONTENT_TYPE, "application/json");
        if body.is_null() {
            request = request.header("content-length", "0");
        }
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        };
        let response = send(&self.router, request.body(body).unwrap()).await;
        let status = response.status();
        (status, json_body(response).await)
    }

    pub async fn ok(&self, method: &str, path: &str, body: Value) -> Value {
        let (status, answer) = self.call(method, path, body).await;
        assert!(status.is_success(), "{method} {path}: {status} {answer}");
        answer
    }

    pub async fn get(&self, path: &str) -> Value {
        self.ok("GET", path, Value::Null).await
    }

    /// Expects an error and returns its code.
    pub async fn refused(
        &self,
        method: &str,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> String {
        let (status, answer) = self.call(method, path, body).await;
        assert_eq!(status, expected, "{method} {path}: {answer}");
        assert!(answer["message"].as_str().is_some_and(|m| !m.is_empty()));
        answer["error"].as_str().unwrap().to_string()
    }
}

pub(crate) fn paid_account(id: &str, pool: &str, priority: usize) -> Value {
    json!({
        "id": id,
        "provider": "anthropic",
        "track": "direct_http",
        "credential_kind": "api_key",
        "pool_name": pool,
        "priority": priority,
        "api_key": format!("sk-ant-api03-{id}-0123456789abcdef"),
    })
}

pub(crate) fn ledger_row(app: &str, model: &str, cost: i64, at: &str) -> LedgerRow {
    LedgerRow {
        id: 0,
        occurred_at: at.parse::<DateTime<Utc>>().unwrap(),
        app_name: app.to_string(),
        project_id: Some("shop".to_string()),
        issue_id: None,
        agent_id: Some("reviewer".to_string()),
        session_id: None,
        provider: "anthropic".to_string(),
        model: model.to_string(),
        account_id: Some("first".to_string()),
        track: "direct_http".to_string(),
        modality: "text".to_string(),
        input_tokens: 100,
        output_tokens: 20,
        cached_tokens: 10,
        cost_usd_micros: cost,
        status_code: 200,
        latency_ms: 900,
    }
}

pub(crate) async fn send(router: &Router, request: Request<Body>) -> Response {
    router.clone().oneshot(request).await.unwrap()
}

pub(crate) fn request(method: Method, path: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .unwrap()
}

pub(crate) async fn text_body(response: Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn json_body(response: Response) -> Value {
    let text = text_body(response).await;
    if text.is_empty() {
        return Value::Null;
    }
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{err}: {text}"))
}
