//! The lease API over HTTP.

use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::get;
use axum::Router;
use gateway_core::{AdminToken, DrainController, MetricsRegistry};
use gateway_runner::{class_b_router, ClassBState, Engine};
use gateway_store::InMemoryStore;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::support::{app_token, login_json, Vault, ACCOUNT};

const ADMIN: &str = "adm_test_token";
const TOKEN: &str = "vendor-access-token-0001";
const NEW_TOKEN: &str = "vendor-access-token-0002";
const PAID_KEY: &str = "sk-ant-api03-notreal";

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|_| panic!("not JSON: {}", self.text))
    }

    fn error(&self) -> (u16, String) {
        let code = self.json()["error"].as_str().map(str::to_string);
        (self.status.as_u16(), code.expect("an error code"))
    }
}

struct Api {
    vault: Vault,
    apps: Arc<InMemoryStore>,
    metrics: Arc<MetricsRegistry>,
    router: Router,
}

impl Api {
    fn new(admin_token: Option<&str>) -> Self {
        let vault = Vault::new();
        let apps = Arc::new(InMemoryStore::new());
        let metrics = Arc::new(MetricsRegistry::new());
        let state = ClassBState {
            custody: vault.custody.clone(),
            app_tokens: apps.clone(),
            admin_token: admin_token.and_then(AdminToken::new),
            metrics: metrics.clone(),
            lease_gate: None,
        };
        Self {
            vault,
            apps,
            metrics,
            router: class_b_router(state),
        }
    }

    async fn send(&self, request: Request<Body>) -> Answer {
        let response = self.router.clone().oneshot(request).await;
        let (parts, body) = response.expect("the router answers").into_parts();
        let bytes = body.collect().await.expect("a whole body").to_bytes();
        Answer {
            status: parts.status,
            headers: parts.headers,
            text: String::from_utf8(bytes.to_vec()).expect("a text body"),
        }
    }

    async fn call(&self, method: &str, path: &str, token: &str, body: Value) -> Answer {
        self.send(request(method, path, token, body.to_string()))
            .await
    }

    async fn post(&self, path: &str, token: &str, body: Value) -> Answer {
        self.call("POST", path, token, body).await
    }

    /// Leases the one Claude login and returns the lease id.
    async fn lease(&self, token: &str) -> String {
        let answer = self.post("/v1/class-b/claude/leases", token, json!({}));
        let id = answer.await.json()["lease"]["lease_id"]
            .as_str()
            .map(str::to_string);
        id.expect("a lease id")
    }
}

fn request(method: &str, path: &str, token: &str, body: String) -> Request<Body> {
    let request = Request::builder().method(method).uri(path);
    request
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body))
        .expect("a valid request")
}

fn renew_path(lease_id: &str) -> String {
    format!("/v1/class-b/claude/leases/{lease_id}/renew")
}

fn revoke_path(lease_id: &str) -> String {
    format!("/v1/class-b/claude/leases/{lease_id}/revoke")
}

#[tokio::test]
async fn a_lease_lives_from_enrolment_to_revoke() {
    for engine in Engine::ALL {
        let api = Api::new(Some(ADMIN));
        let app = app_token(&api.apps, "app", &[&engine.scope()]).await;
        let old = login_json(engine, TOKEN);
        let new = login_json(engine, NEW_TOKEN);
        let enrol = format!("/v1/admin/class-b/{engine}/accounts/{ACCOUNT}");
        let answer = api.call("PUT", &enrol, ADMIN, old.clone()).await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text);

        let leases = format!("/v1/class-b/{engine}/leases");
        // An empty body asks for the defaults.
        let issued = api
            .send(request("POST", &leases, &app, String::new()))
            .await;
        assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.text);
        assert_eq!(issued.headers[CACHE_CONTROL], "no-store");
        let body = issued.json();
        assert_eq!(body["login"], old);
        assert_eq!(body["lease"]["engine"], engine.as_str());
        assert_eq!(body["lease"]["account_id"], ACCOUNT);
        assert_eq!(body["lease"]["state"], "active");
        let id = body["lease"]["lease_id"].as_str().expect("a lease id");

        let busy = api.post(&leases, &app, json!({})).await;
        assert_eq!(busy.error(), (503, "no_login_available".to_string()));

        // No app can replace the login, and a refused call leaves the lease as it was.
        for call in ["renew", "revoke"] {
            let path = format!("{leases}/{id}/{call}");
            let answer = api.post(&path, &app, json!({"login": new})).await;
            assert_eq!(answer.error(), (403, "login_not_accepted".to_string()));
            assert!(!answer.text.contains("vendor-access"));
        }

        let renew = json!({"ttl_secs": 1200});
        let renewed = api.post(&format!("{leases}/{id}/renew"), &app, renew).await;
        assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.text);
        assert!(!renewed.text.contains("vendor-access"));
        let expiry = &renewed.json()["lease"]["expires_at"];
        assert_ne!(*expiry, body["lease"]["expires_at"]);

        let revoke = format!("{leases}/{id}/revoke");
        let revoked = api.post(&revoke, &app, json!({})).await.json();
        assert_eq!(revoked["lease"]["state"], "revoked");
        assert_eq!(revoked["login_stored"], false);
        let again = api.post(&leases, &app, json!({"account_id": ACCOUNT}));
        assert_eq!(again.await.json()["login"], old);
    }
}

#[tokio::test]
async fn an_app_needs_a_token_with_the_scope_of_the_engine() {
    let api = Api::new(Some(ADMIN));
    api.vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let unscoped = app_token(&api.apps, "unscoped", &[]).await;
    let other = app_token(&api.apps, "other", &["class-b-codex", "*", "claude"]).await;
    let unknown = gateway_core::AppToken::generate().expect("random source");
    for (token, status, code) in [
        ("", 401, "unauthorized"),
        ("agw_short", 401, "unauthorized"),
        (unknown.expose(), 401, "unauthorized"),
        (ADMIN, 401, "unauthorized"),
        (&unscoped, 403, "scope_required"),
        (&other, 403, "scope_required"),
    ] {
        for path in [
            "/v1/class-b/claude/leases",
            &renew_path("cbl_x"),
            &revoke_path("cbl_x"),
        ] {
            let answer = api.post(path, token, json!({})).await;
            assert_eq!(answer.error(), (status, code.to_string()), "{path}");
            assert_eq!(answer.headers.contains_key(WWW_AUTHENTICATE), status == 401);
        }
    }
    assert!(api.vault.can_lease(Engine::Claude, ACCOUNT).await);
}

#[tokio::test]
async fn an_app_cannot_touch_the_lease_of_another_holder() {
    let api = Api::new(Some(ADMIN));
    api.vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let owner = app_token(&api.apps, "owner", &["class-b-claude"]).await;
    let thief = app_token(&api.apps, "thief", &["class-b-claude"]).await;
    let id = api.lease(&owner).await;
    for path in [renew_path(&id), revoke_path(&id)] {
        let body = json!({"login": login_json(Engine::Claude, NEW_TOKEN)});
        let answer = api.post(&path, &thief, body).await;
        assert_eq!(answer.error(), (404, "lease_not_found".to_string()));
    }
    let revoked = api.post(&revoke_path(&id), &owner, json!({})).await;
    assert_eq!(revoked.status, StatusCode::OK);

    // A lease of the gateway's own runner is out of reach even for the app that started the turn.
    let runner = api.vault.issue(Engine::Claude, "runner:owner").await;
    let path = revoke_path(&runner.lease.lease_id);
    let answer = api.post(&path, &owner, json!({})).await;
    assert_eq!(answer.error(), (404, "lease_not_found".to_string()));
}

#[tokio::test]
async fn a_paid_key_is_refused_wherever_it_is_sent() {
    let api = Api::new(Some(ADMIN));
    api.vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let app = app_token(&api.apps, "app", &["class-b-claude"]).await;
    let id = api.lease(&app).await;
    let leases = "/v1/class-b/claude/leases";
    let paid_login = login_json(Engine::Claude, PAID_KEY);
    let with_header = |name: &str, value: &str| {
        let mut request = request("POST", leases, &app, String::new());
        let name: axum::http::HeaderName = name.parse().expect("a header name");
        let value = value.parse().expect("a header value");
        request.headers_mut().append(name, value);
        request
    };
    let accounts = "/v1/admin/class-b/claude/accounts/new";
    let requests = [
        request("PUT", accounts, ADMIN, paid_login.to_string()),
        request(
            "POST",
            &renew_path(&id),
            &app,
            json!({"login": paid_login}).to_string(),
        ),
        request(
            "POST",
            &revoke_path(&id),
            &app,
            json!({"login": paid_login}).to_string(),
        ),
        request("POST", leases, PAID_KEY, String::new()),
        request(
            "POST",
            &format!("{leases}?key={PAID_KEY}"),
            &app,
            String::new(),
        ),
        with_header("x-api-key", "anything"),
        with_header("x-custom", PAID_KEY),
        // The second value of a repeated header counts too.
        with_header("authorization", &format!("Bearer {PAID_KEY}")),
        request(
            "POST",
            leases,
            &app,
            json!({"account_id": PAID_KEY}).to_string(),
        ),
    ];
    let count = requests.len();
    for request in requests {
        let shown = format!("{} {}", request.method(), request.uri());
        let answer = api.send(request).await;
        assert_eq!(
            answer.error(),
            (403, "paid_api_key_forbidden".to_string()),
            "{shown}"
        );
        assert!(!answer.text.contains("notreal"), "{}", answer.text);
        assert_eq!(answer.headers[CACHE_CONTROL], "no-store");
    }
    let metrics =
        api.metrics
            .render_prometheus(&DrainController::new(<_>::default(), <_>::default(), 1));
    let line = metrics
        .lines()
        .find(|line| line.starts_with("agent_gateway_guard_rejections_total{"))
        .expect("a counted rejection");
    assert!(line.contains("oauth_official_sdk_cli"), "{line}");
    assert!(line.ends_with(&format!(" {count}")), "{line}");

    // The refused calls changed nothing.
    let renewed = api.post(&renew_path(&id), &app, json!({})).await;
    assert_eq!(renewed.status, StatusCode::OK);
}

#[tokio::test]
async fn admin_routes_need_the_admin_token() {
    let api = Api::new(Some(ADMIN));
    let closed = Api::new(None);
    let app = app_token(&api.apps, "app", &["class-b-claude"]).await;
    api.vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let id = api.lease(&app).await;
    let revoke = format!("/v1/admin/class-b/claude/leases/{id}/revoke");
    for (method, path) in [
        ("PUT", "/v1/admin/class-b/claude/accounts/x"),
        ("POST", &revoke),
    ] {
        for token in ["", "wrong", &app] {
            let answer = api.call(method, path, token, json!({})).await;
            assert_eq!(answer.error(), (401, "unauthorized".to_string()));
        }
        let answer = closed.call(method, path, ADMIN, json!({})).await;
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    let answer = api.post(&revoke, ADMIN, json!({})).await;
    assert_eq!(answer.json()["lease"]["ended_by"], "operator");
    let answer = api.post(&renew_path(&id), &app, json!({})).await;
    assert_eq!(answer.error(), (409, "lease_revoked".to_string()));

    let path = format!("/v1/admin/class-b/claude/accounts/{ACCOUNT}");
    let fresh = login_json(Engine::Claude, NEW_TOKEN);
    let answer = api.call("PUT", &path, ADMIN, fresh.clone()).await;
    assert_eq!(answer.error(), (409, "login_in_use".to_string()));
    let forced = format!("{path}?end_active_lease=true");
    let answer = api.call("PUT", &forced, ADMIN, fresh).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_bad_request_gets_a_clear_answer_without_an_echo() {
    let api = Api::new(Some(ADMIN));
    api.vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let app = app_token(&api.apps, "app", &["class-b-claude"]).await;
    let leases = "/v1/class-b/claude/leases";
    let huge = "x".repeat(300 * 1024);
    for (path, body, status, code) in [
        ("/v1/class-b/gemini/leases", "", 404, "unknown_engine"),
        (leases, "{\"ttl_secs\": \"private\"}", 400, "invalid_body"),
        (leases, "{\"private\": 1}", 400, "invalid_body"),
        (leases, "private", 400, "invalid_body"),
        (leases, "{\"ttl_secs\": 0}", 400, "invalid_request"),
        (leases, "{\"account_id\": \"a b\"}", 400, "invalid_request"),
    ] {
        let answer = api.send(request("POST", path, &app, body.to_string()));
        let answer = answer.await;
        assert_eq!(answer.error(), (status, code.to_string()), "{body}");
        assert!(!answer.text.contains("private"), "{}", answer.text);
    }
    let answer = api.send(request("POST", leases, &app, huge)).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(api.vault.can_lease(Engine::Claude, ACCOUNT).await);
}

#[tokio::test]
async fn a_host_router_keeps_its_own_routes_and_fallback() {
    let mut api = Api::new(Some(ADMIN));
    let host = Router::new().route("/v1/direct", get(|| async { "direct" }));
    api.router = host.merge(api.router.clone());
    // The direct HTTP route may carry a paid key. The Class B guard must not see it.
    let answer = api
        .send(request("GET", "/v1/direct", PAID_KEY, String::new()))
        .await;
    assert_eq!(
        (answer.status, answer.text.as_str()),
        (StatusCode::OK, "direct")
    );
    let answer = api.send(request("GET", "/none", "", String::new())).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert!(!answer.headers.contains_key(CACHE_CONTROL));
}
