use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{ConnectInfo, Form, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE,
};
use axum::http::{Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use gateway_admin::{
    hash_password, reconcile_bootstrap_users, safe_next, AdminApi, CachedDirectory,
    DeviceDirectory, OidcClient, TailscaleAuth, TailscaleError, TailscaleUser, Whois,
    CSRF_HEADER_NAME, LOGIN_HEADER, OIDC_BINDER_COOKIE_NAME, SESSION_COOKIE_NAME,
};
use gateway_core::{
    AdminToken, AuthConfig, BootstrapIdentityConfig, BootstrapUserConfig, OidcAuthConfig,
    OidcProviderConfig, TailscaleAuthConfig, TailscaleSource,
};
use gateway_store::{
    AdminAuthStore, AdminAuthStoreError, AdminIdentityRecord, AdminRole, AdminUserRecord,
    IdentityMethod, InMemoryAdminAuthStore, UpdateAdminUserRequest,
};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::{json_body, request, send, Gateway, TOKEN};

fn cookie_value(response: &Response, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for hdr in response.headers().get_all(SET_COOKIE) {
        let s = hdr.to_str().ok()?;
        if let Some(rest) = s.strip_prefix(&prefix) {
            return rest.split(';').next().map(str::to_string);
        }
    }
    None
}

async fn seed_user(
    store: &InMemoryAdminAuthStore,
    username: &str,
    role: AdminRole,
    password: Option<&str>,
    disabled: bool,
) -> AdminUserRecord {
    let now = Utc::now();
    let rec = AdminUserRecord {
        id: Uuid::new_v4().to_string(),
        username: username.to_string(),
        display_name: format!("{username} display"),
        role,
        disabled,
        password_hash: password.map(|p| hash_password(p).unwrap()),
        created_at: now,
        updated_at: now,
    };
    store.create_user(rec).await.unwrap()
}

fn auth_config() -> AuthConfig {
    AuthConfig {
        external_urls: vec!["http://127.0.0.1:8080".to_string()],
        cookie_secure: false,
        local_enabled: true,
        admin_token_ui_enabled: true,
        ..AuthConfig::default()
    }
}

fn router_with_auth(
    config: &AuthConfig,
    store: Arc<InMemoryAdminAuthStore>,
    oidc_providers: Vec<Arc<OidcClient>>,
    tailscale: Option<Arc<TailscaleAuth>>,
    ui_enabled: bool,
) -> Router {
    let gw = Gateway::new();
    AdminApi::new(gw.provider, AdminToken::new(TOKEN))
        .with_ui(ui_enabled)
        .with_auth(config, store, oidc_providers, tailscale)
        .router()
}

async fn login_local(
    router: &Router,
    username: &str,
    password: &str,
) -> (StatusCode, Value, Option<String>) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": username, "password": password }).to_string(),
        ))
        .unwrap();
    let resp = send(router, req).await;
    let status = resp.status();
    let session = cookie_value(&resp, SESSION_COOKIE_NAME);
    let body = json_body(resp).await;
    (status, body, session)
}

#[tokio::test]
async fn root_redirect_follows_admin_ui_enabled() {
    let store = Arc::new(InMemoryAdminAuthStore::new());
    let cfg = auth_config();

    let enabled = router_with_auth(&cfg, store.clone(), vec![], None, true);
    let resp = send(&enabled, request(Method::GET, "/")).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[LOCATION], "/ui/");
    assert_eq!(resp.headers()[CACHE_CONTROL], "no-store");

    let disabled = router_with_auth(&cfg, store, vec![], None, false);
    let resp = send(&disabled, request(Method::GET, "/")).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[test]
fn auth_config_validation_enforces_security_invariants() {
    // Valid loopback dev config
    let mut cfg = auth_config();
    assert!(cfg.validate().is_ok());

    // Reject plain http on non-loopback
    cfg.external_urls = vec!["http://gateway.example.com".to_string()];
    assert!(cfg.validate().is_err());

    // Reject userinfo in URL
    cfg.external_urls = vec!["https://user:pass@gateway.example.com".to_string()];
    assert!(cfg.validate().is_err());

    // Reject cookie_secure = false with non-loopback HTTPS URL, accept with cookie_secure = true
    cfg.external_urls = vec!["https://gateway.example.com".to_string()];
    assert!(cfg.validate().is_err());
    cfg.cookie_secure = true;
    assert!(cfg.validate().is_ok());

    // Reject TTL outside [300, 2592000]
    cfg.session_ttl_secs = 299;
    assert!(cfg.validate().is_err());
    cfg.session_ttl_secs = 2_592_001;
    assert!(cfg.validate().is_err());
    cfg.session_ttl_secs = 3600;
    assert!(cfg.validate().is_ok());

    // Reject duplicate OIDC provider IDs
    cfg.oidc = OidcAuthConfig {
        providers: vec![
            OidcProviderConfig {
                id: "corp".to_string(),
                display_name: None,
                issuer: "https://idp.example.com".to_string(),
                client_id: "c1".to_string(),
                client_secret_env: None,
                redirect_url: None,
                scopes: vec![],
                auto_provision: false,
            },
            OidcProviderConfig {
                id: "corp".to_string(),
                display_name: None,
                issuer: "https://idp2.example.com".to_string(),
                client_id: "c2".to_string(),
                client_secret_env: None,
                redirect_url: None,
                scopes: vec![],
                auto_provision: false,
            },
        ],
    };
    assert!(cfg.validate().is_err());

    // Reject Tailscale header mode without trusted_proxies
    cfg.oidc.providers.clear();
    cfg.trusted_proxies.clear();
    cfg.tailscale = Some(TailscaleAuthConfig {
        source: TailscaleSource::Header,
        tailnet: "example.ts.net".to_string(),
        socket: None,
        forwarded_hops: None,
        oauth_client_id_env: None,
        oauth_client_secret_env: None,
        api_base_url: None,
        cache_ttl_secs: None,
        max_stale_secs: None,
        automatic_entry: false,
    });
    assert!(cfg.validate().is_err());

    cfg.trusted_proxies = vec!["10.0.0.0/8".to_string()];
    assert!(cfg.validate().is_ok());
}

#[test]
fn safe_next_blocks_open_redirects() {
    assert_eq!(safe_next(Some("/ui/apps")), "/ui/apps");
    assert_eq!(safe_next(Some("/ui/usage?range=7")), "/ui/usage?range=7");
    assert_eq!(safe_next(Some("https://evil.example/")), "/ui/overview");
    assert_eq!(safe_next(Some("//evil.example/ui")), "/ui/overview");
    assert_eq!(safe_next(Some("/api/other")), "/ui/overview");
    assert_eq!(safe_next(Some("/ui/../secret")), "/ui/overview");
    assert_eq!(safe_next(None), "/ui/overview");
}

#[tokio::test]
async fn local_login_enforces_password_disabled_and_throttling() {
    let store = Arc::new(InMemoryAdminAuthStore::new());
    seed_user(
        &store,
        "alice",
        AdminRole::Admin,
        Some("correct-horse-battery-staple"),
        false,
    )
    .await;
    seed_user(
        &store,
        "locked",
        AdminRole::Viewer,
        Some("another-strong-password-1"),
        true,
    )
    .await;
    let router = router_with_auth(&auth_config(), store, vec![], None, true);

    // Valid login succeeds and sets HttpOnly session cookie + CSRF token
    let (status, body, cookie) =
        login_local(&router, "alice", "correct-horse-battery-staple").await;
    assert_eq!(status, StatusCode::OK);
    assert!(cookie.is_some());
    assert!(body["csrf_token"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(body["role"], "admin");

    // Disabled user is rejected
    let (status, _, _) = login_local(&router, "locked", "another-strong-password-1").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Wrong password triggers throttling after 5 failures for same (IP, username)
    for _ in 0..5 {
        let (status, _, _) = login_local(&router, "alice", "wrong-password-123").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, _) = login_local(&router, "alice", "correct-horse-battery-staple").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn viewer_rbac_csrf_origin_and_last_admin_protection() {
    let store = Arc::new(InMemoryAdminAuthStore::new());
    let admin = seed_user(
        &store,
        "admin",
        AdminRole::Admin,
        Some("admin-password-1234"),
        false,
    )
    .await;
    let viewer = seed_user(
        &store,
        "viewer",
        AdminRole::Viewer,
        Some("viewer-password-1234"),
        false,
    )
    .await;
    let router = router_with_auth(&auth_config(), store.clone(), vec![], None, true);

    // Viewer logs in
    let (st, body, cookie) = login_local(&router, "viewer", "viewer-password-1234").await;
    assert_eq!(st, StatusCode::OK);
    let viewer_cookie = format!("{SESSION_COOKIE_NAME}={}", cookie.unwrap());
    let viewer_csrf = body["csrf_token"].as_str().unwrap().to_string();

    // Viewer can read GET endpoints
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/overview")
        .header(COOKIE, &viewer_cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::OK);

    // Viewer can call POST /v1/admin/dry-run/route with CSRF
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/dry-run/route")
        .header(COOKIE, &viewer_cookie)
        .header(CSRF_HEADER_NAME, &viewer_csrf)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"model": "gpt-4o", "provider": "openai"}).to_string(),
        ))
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::OK);

    // Viewer mutation is forbidden (403)
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/pools")
        .header(COOKIE, &viewer_cookie)
        .header(CSRF_HEADER_NAME, &viewer_csrf)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"name": "p1", "provider": "openai"}).to_string(),
        ))
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::FORBIDDEN);

    // Viewer cannot access /v1/admin/users
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/users")
        .header(COOKIE, &viewer_cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::FORBIDDEN);

    // Admin logs in
    let (st, body, cookie) = login_local(&router, "admin", "admin-password-1234").await;
    assert_eq!(st, StatusCode::OK);
    let admin_cookie = format!("{SESSION_COOKIE_NAME}={}", cookie.unwrap());
    let admin_csrf = body["csrf_token"].as_str().unwrap().to_string();

    // Missing CSRF on unsafe cookie request -> 403
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/pools")
        .header(COOKIE, &admin_cookie)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"name": "p1", "provider": "openai"}).to_string(),
        ))
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::FORBIDDEN);

    // Mismatched Origin on unsafe cookie request -> 403
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/pools")
        .header(COOKIE, &admin_cookie)
        .header(CSRF_HEADER_NAME, &admin_csrf)
        .header(ORIGIN, "https://attacker.example")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"name": "p1", "provider": "openai"}).to_string(),
        ))
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::FORBIDDEN);

    // Valid cookie + CSRF + matching Origin succeeds
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/pools")
        .header(COOKIE, &admin_cookie)
        .header(CSRF_HEADER_NAME, &admin_csrf)
        .header(ORIGIN, "http://127.0.0.1:8080")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"name": "p1", "provider": "openai"}).to_string(),
        ))
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::CREATED);

    // Admin token login creates synthetic system:admin-token row; last REAL admin is still protected
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/token")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "token": TOKEN }).to_string()))
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::OK);

    // Cannot disable, demote, or delete the last active real admin
    let err = store
        .update_user(
            &admin.id,
            UpdateAdminUserRequest {
                display_name: None,
                role: Some(AdminRole::Viewer),
                disabled: None,
                password_hash: None,
            },
            Utc::now(),
        )
        .await;
    assert!(matches!(err, Err(AdminAuthStoreError::LastAdmin)));

    let err = store
        .update_user(
            &admin.id,
            UpdateAdminUserRequest {
                display_name: None,
                role: None,
                disabled: Some(true),
                password_hash: None,
            },
            Utc::now(),
        )
        .await;
    assert!(matches!(err, Err(AdminAuthStoreError::LastAdmin)));

    let err = store.delete_user(&admin.id).await;
    assert!(matches!(err, Err(AdminAuthStoreError::LastAdmin)));

    // Viewer logout works with CSRF
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/logout")
        .header(COOKIE, &viewer_cookie)
        .header(CSRF_HEADER_NAME, &viewer_csrf)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::OK);

    // Viewer cookie is now revoked
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/overview")
        .header(COOKIE, &viewer_cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::UNAUTHORIZED);

    // Bearer GATEWAY_ADMIN_TOKEN continues to work without CSRF
    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/v1/admin/users/{}", viewer.id))
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&router, req).await.status(), StatusCode::NO_CONTENT);
}

#[derive(Clone)]
struct MockIdpState {
    issuer: String,
    keypair: Arc<EcdsaKeyPair>,
    jwks: Value,
    claims_override: Arc<Mutex<Option<Value>>>,
    last_verifier: Arc<Mutex<Option<String>>>,
}

fn sign_es256_jwt(keypair: &EcdsaKeyPair, kid: &str, claims: &Value) -> String {
    let header = json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{h}.{p}");
    let rng = SystemRandom::new();
    let sig = keypair.sign(&rng, signing_input.as_bytes()).unwrap();
    let s = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{signing_input}.{s}")
}

async fn start_mock_oidc_idp(
    claims_override: Arc<Mutex<Option<Value>>>,
) -> (String, Arc<Mutex<Option<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let keypair = Arc::new(
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap(),
    );
    let pub_bytes = keypair.public_key().as_ref();
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
    let jwks = json!({
        "keys": [{
            "kty": "EC",
            "kid": "k1",
            "alg": "ES256",
            "crv": "P-256",
            "x": x,
            "y": y
        }]
    });
    let last_verifier = Arc::new(Mutex::new(None));
    let state = MockIdpState {
        issuer: issuer.clone(),
        keypair,
        jwks,
        claims_override,
        last_verifier: last_verifier.clone(),
    };

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(s): State<MockIdpState>| async move {
                Json(json!({
                    "issuer": s.issuer,
                    "authorization_endpoint": format!("{}/authorize", s.issuer),
                    "token_endpoint": format!("{}/token", s.issuer),
                    "jwks_uri": format!("{}/jwks", s.issuer),
                }))
            }),
        )
        .route(
            "/jwks",
            get(|State(s): State<MockIdpState>| async move { Json(s.jwks) }),
        )
        .route(
            "/token",
            post(
                |State(s): State<MockIdpState>, Form(form): Form<HashMap<String, String>>| async move {
                    *s.last_verifier.lock().unwrap() = form.get("code_verifier").cloned();
                    let claims = s
                        .claims_override
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap();
                    let id_token = sign_es256_jwt(&s.keypair, "k1", &claims);
                    Json(json!({
                        "access_token": "mock-access-token",
                        "token_type": "Bearer",
                        "id_token": id_token,
                    }))
                    .into_response()
                },
            ),
        )
        .with_state(state);

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (issuer, last_verifier)
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    parsed
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn oidc_full_flow_and_security_rejections() {
    let claims_override = Arc::new(Mutex::new(None));
    let (issuer, last_verifier) = start_mock_oidc_idp(claims_override.clone()).await;

    let provider_cfg = OidcProviderConfig {
        id: "mock".to_string(),
        display_name: Some("Mock SSO".to_string()),
        issuer: issuer.clone(),
        client_id: "gw-client".to_string(),
        client_secret_env: None,
        redirect_url: Some("http://127.0.0.1:8080/v1/admin/auth/oidc/mock/callback".to_string()),
        scopes: vec!["openid".into(), "profile".into(), "email".into()],
        auto_provision: false,
    };
    let client =
        Arc::new(OidcClient::from_config(&provider_cfg, "mock-secret".to_string(), &[]).unwrap());

    let store = Arc::new(InMemoryAdminAuthStore::new());
    let alice = seed_user(&store, "alice@example.com", AdminRole::Admin, None, false).await;
    store
        .link_identity(AdminIdentityRecord {
            id: Uuid::new_v4().to_string(),
            user_id: alice.id.clone(),
            method: IdentityMethod::Oidc,
            issuer: issuer.clone(),
            subject: "sub-alice".to_string(),
            email: Some("alice@example.com".to_string()),
            created_at: Utc::now(),
        })
        .await
        .unwrap();

    let cfg = auth_config();
    let router = router_with_auth(&cfg, store.clone(), vec![client], None, true);

    let start_flow = |next: &str| {
        let r = router.clone();
        let uri = format!("/v1/admin/auth/oidc/mock/start?next={next}");
        async move {
            let resp = send(&r, request(Method::GET, &uri)).await;
            assert_eq!(resp.status(), StatusCode::SEE_OTHER);
            let loc = resp.headers()[LOCATION].to_str().unwrap().to_string();
            let binder = cookie_value(&resp, OIDC_BINDER_COOKIE_NAME).unwrap();
            let state = query_param(&loc, "state").unwrap();
            let nonce = query_param(&loc, "nonce").unwrap();
            let challenge = query_param(&loc, "code_challenge").unwrap();
            assert_eq!(query_param(&loc, "code_challenge_method").unwrap(), "S256");
            (state, nonce, challenge, binder)
        }
    };

    let now = Utc::now().timestamp();
    let callback = |state: &str, binder: &str| {
        let r = router.clone();
        let uri = format!("/v1/admin/auth/oidc/mock/callback?code=code-1&state={state}");
        let hdr = format!("{OIDC_BINDER_COOKIE_NAME}={binder}");
        async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(COOKIE, hdr)
                .body(Body::empty())
                .unwrap();
            send(&r, req).await
        }
    };

    // 1. Happy path + PKCE S256 verification + open-redirect sanitisation
    let (st, nonce, challenge, binder) = start_flow("https://evil.example/steal").await;
    *claims_override.lock().unwrap() = Some(json!({
        "iss": issuer,
        "aud": "gw-client",
        "sub": "sub-alice",
        "email": "alice@example.com",
        "nonce": nonce,
        "iat": now,
        "exp": now + 300,
    }));
    let resp = callback(&st, &binder).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[LOCATION], "/ui/overview");
    assert!(cookie_value(&resp, SESSION_COOKIE_NAME).is_some());

    // Confirm PKCE code_verifier hashes to code_challenge
    let verifier = last_verifier.lock().unwrap().clone().unwrap();
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    assert_eq!(computed, challenge);

    // 2. State replay rejected
    assert_eq!(
        callback(&st, &binder).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. Binder mismatch rejected
    let (st, nonce, _, _binder) = start_flow("/ui/apps").await;
    *claims_override.lock().unwrap() = Some(json!({
        "iss": issuer, "aud": "gw-client", "sub": "sub-alice", "nonce": nonce, "iat": now, "exp": now + 300,
    }));
    assert_eq!(
        callback(&st, "wrong-binder").await.status(),
        StatusCode::UNAUTHORIZED
    );

    // 4. Nonce mismatch rejected
    let (st, _nonce, _, binder) = start_flow("/ui/apps").await;
    *claims_override.lock().unwrap() = Some(json!({
        "iss": issuer, "aud": "gw-client", "sub": "sub-alice", "nonce": "wrong-nonce", "iat": now, "exp": now + 300,
    }));
    assert_eq!(
        callback(&st, &binder).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // 5. Wrong issuer rejected
    let (st, nonce, _, binder) = start_flow("/ui/apps").await;
    *claims_override.lock().unwrap() = Some(json!({
        "iss": "https://other-idp.example", "aud": "gw-client", "sub": "sub-alice", "nonce": nonce, "iat": now, "exp": now + 300,
    }));
    assert_eq!(
        callback(&st, &binder).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // 6. Wrong audience rejected
    let (st, nonce, _, binder) = start_flow("/ui/apps").await;
    *claims_override.lock().unwrap() = Some(json!({
        "iss": issuer, "aud": "other-client", "sub": "sub-alice", "nonce": nonce, "iat": now, "exp": now + 300,
    }));
    assert_eq!(
        callback(&st, &binder).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // 7. Strict (oidc, issuer, sub): same email as alice, different sub -> NOT linked (403 when auto_provision=false)
    let (st, nonce, _, binder) = start_flow("/ui/apps").await;
    *claims_override.lock().unwrap() = Some(json!({
        "iss": issuer,
        "aud": "gw-client",
        "sub": "sub-impostor",
        "email": "alice@example.com",
        "nonce": nonce,
        "iat": now,
        "exp": now + 300,
    }));
    assert_eq!(callback(&st, &binder).await.status(), StatusCode::FORBIDDEN);

    // 8. auto_provision = true creates a Viewer user for unknown (oidc, issuer, sub)
    let auto_cfg = OidcProviderConfig {
        auto_provision: true,
        ..provider_cfg
    };
    let auto_client =
        Arc::new(OidcClient::from_config(&auto_cfg, "mock-secret".into(), &[]).unwrap());
    let auto_router = router_with_auth(&cfg, store.clone(), vec![auto_client], None, true);
    let resp = send(
        &auto_router,
        request(Method::GET, "/v1/admin/auth/oidc/mock/start?next=/ui/apps"),
    )
    .await;
    let loc = resp.headers()[LOCATION].to_str().unwrap().to_string();
    let binder = cookie_value(&resp, OIDC_BINDER_COOKIE_NAME).unwrap();
    let st = query_param(&loc, "state").unwrap();
    let nonce = query_param(&loc, "nonce").unwrap();
    *claims_override.lock().unwrap() = Some(json!({
        "iss": issuer,
        "aud": "gw-client",
        "sub": "sub-new-user",
        "email": "new@example.com",
        "name": "New User",
        "nonce": nonce,
        "iat": now,
        "exp": now + 300,
    }));
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/v1/admin/auth/oidc/mock/callback?code=c2&state={st}"
        ))
        .header(COOKIE, format!("{OIDC_BINDER_COOKIE_NAME}={binder}"))
        .body(Body::empty())
        .unwrap();
    let resp = send(&auto_router, req).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[LOCATION], "/ui/apps");
    let ident = store
        .find_identity(IdentityMethod::Oidc, &issuer, "sub-new-user")
        .await
        .unwrap()
        .unwrap();
    let provisioned = store.get_user_by_id(&ident.user_id).await.unwrap().unwrap();
    assert_eq!(provisioned.role, AdminRole::Viewer);
}

struct StubWhois {
    users: HashMap<IpAddr, Option<TailscaleUser>>,
}

#[async_trait]
impl Whois for StubWhois {
    async fn whois(&self, ip: IpAddr) -> Result<Option<TailscaleUser>, TailscaleError> {
        Ok(self.users.get(&ip).cloned().flatten())
    }
}

struct FailingDirectory {
    fail: AtomicBool,
    entries: HashMap<IpAddr, Option<TailscaleUser>>,
}

#[async_trait]
impl DeviceDirectory for FailingDirectory {
    async fn fetch_devices(
        &self,
    ) -> Result<HashMap<IpAddr, Option<TailscaleUser>>, TailscaleError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(TailscaleError::Unavailable("upstream down"));
        }
        Ok(self.entries.clone())
    }
}

#[tokio::test]
async fn tailscale_header_trust_tagged_rejection_and_api_staleness() {
    let store = Arc::new(InMemoryAdminAuthStore::new());
    let alice = seed_user(&store, "alice-ts", AdminRole::Admin, None, false).await;
    store
        .link_identity(AdminIdentityRecord {
            id: Uuid::new_v4().to_string(),
            user_id: alice.id.clone(),
            method: IdentityMethod::Tailscale,
            issuer: "example.ts.net".to_string(),
            subject: "alice@example.com".to_string(),
            email: Some("alice@example.com".to_string()),
            created_at: Utc::now(),
        })
        .await
        .unwrap();

    // Header mode with trusted proxy 10.0.0.1
    let ts_cfg = TailscaleAuthConfig {
        source: TailscaleSource::Header,
        tailnet: "example.ts.net".to_string(),
        socket: None,
        forwarded_hops: None,
        oauth_client_id_env: None,
        oauth_client_secret_env: None,
        api_base_url: None,
        cache_ttl_secs: None,
        max_stale_secs: None,
        automatic_entry: false,
    };
    let ts = Arc::new(TailscaleAuth::with_whois(
        &ts_cfg,
        vec!["10.0.0.0/8".parse().unwrap()],
        Arc::new(StubWhois {
            users: HashMap::new(),
        }),
    ));
    let router = router_with_auth(&auth_config(), store.clone(), vec![], Some(ts), true);

    // Missing Origin on Tailscale POST when external_urls is set -> rejected (B10)
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/tailscale")
        .header(LOGIN_HEADER, "alice@example.com")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        1234,
    )));
    assert_eq!(send(&router, req).await.status(), StatusCode::FORBIDDEN);

    // Untrusted peer IP -> rejected
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/tailscale")
        .header(ORIGIN, "http://127.0.0.1:8080")
        .header(LOGIN_HEADER, "alice@example.com")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        1234,
    )));
    assert_eq!(send(&router, req).await.status(), StatusCode::UNAUTHORIZED);

    // Trusted proxy + tagged-devices -> rejected
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/tailscale")
        .header(ORIGIN, "http://127.0.0.1:8080")
        .header(LOGIN_HEADER, "tagged-devices")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        1234,
    )));
    assert_eq!(send(&router, req).await.status(), StatusCode::UNAUTHORIZED);

    // Trusted proxy + valid login + valid Origin -> succeeds
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/tailscale")
        .header(ORIGIN, "http://127.0.0.1:8080")
        .header(LOGIN_HEADER, "Alice@Example.com")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        1234,
    )));
    let resp = send(&router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(cookie_value(&resp, SESSION_COOKIE_NAME).is_some());

    // CachedDirectory fails closed when cache exceeds max_stale
    let ip: IpAddr = "100.64.0.1".parse().unwrap();
    let mut entries = HashMap::new();
    entries.insert(
        ip,
        Some(TailscaleUser {
            login: "alice@example.com".to_string(),
        }),
    );
    let dir = Arc::new(FailingDirectory {
        fail: AtomicBool::new(false),
        entries,
    });
    let cached = CachedDirectory::new(
        dir.clone(),
        Duration::from_millis(10),
        Duration::from_millis(50),
    );
    assert!(cached.whois(ip).await.unwrap().is_some());
    dir.fail.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(20)).await;
    // Within max_stale: still returns cached entry
    assert!(cached.whois(ip).await.unwrap().is_some());
    tokio::time::sleep(Duration::from_millis(60)).await;
    // Past max_stale: fails closed
    assert!(cached.whois(ip).await.is_err());
}

#[tokio::test]
async fn bootstrap_users_is_idempotent_and_defaults_tailscale_issuer() {
    let store = InMemoryAdminAuthStore::new();
    let cfg = AuthConfig {
        tailscale: Some(TailscaleAuthConfig {
            source: TailscaleSource::LocalApi,
            tailnet: "example.ts.net".to_string(),
            socket: None,
            forwarded_hops: None,
            oauth_client_id_env: None,
            oauth_client_secret_env: None,
            api_base_url: None,
            cache_ttl_secs: None,
            max_stale_secs: None,
            automatic_entry: false,
        }),
        bootstrap_users: vec![BootstrapUserConfig {
            username: "ops".to_string(),
            display_name: Some("Operations".to_string()),
            role: "admin".to_string(),
            password_env: None,
            identities: vec![BootstrapIdentityConfig {
                method: "tailscale".to_string(),
                issuer: None,
                subject: "ops@example.com".to_string(),
            }],
        }],
        ..AuthConfig::default()
    };

    reconcile_bootstrap_users(
        &store,
        &cfg.bootstrap_users,
        cfg.tailscale.as_ref().map(|t| t.tailnet.as_str()),
        |_| None,
    )
    .await
    .unwrap();
    reconcile_bootstrap_users(
        &store,
        &cfg.bootstrap_users,
        cfg.tailscale.as_ref().map(|t| t.tailnet.as_str()),
        |_| None,
    )
    .await
    .unwrap();

    let users = store.list_users().await.unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].role, AdminRole::Admin);
    let ids = store.list_identities_for_user(&users[0].id).await.unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].issuer, "example.ts.net");
    assert_eq!(ids[0].subject, "ops@example.com");

    // B11: Bootstrap must refuse to adopt/promote an existing non-bootstrap account with the same username.
    let _squatter = seed_user(&store, "future-admin", AdminRole::Viewer, None, false).await;
    let conflict_cfg = vec![BootstrapUserConfig {
        username: "future-admin".to_string(),
        display_name: None,
        role: "admin".to_string(),
        password_env: None,
        identities: vec![],
    }];
    let err = reconcile_bootstrap_users(&store, &conflict_cfg, None, |_| None)
        .await
        .unwrap_err();
    assert!(err.contains("conflicts with existing non-bootstrap account"));
}

#[tokio::test]
async fn security_regressions_xff_session_revocation_system_user_rbac_and_origin() {
    // B2 & B3: XFF spoofing (duplicate headers, unparsable entry) & trusted proxy never falls back to proxy IP.
    let mut whois_users = HashMap::new();
    whois_users.insert(
        "100.64.0.1".parse().unwrap(),
        Some(TailscaleUser {
            login: "victim@example.com".to_string(),
        }),
    );
    whois_users.insert(
        "10.0.0.1".parse().unwrap(),
        Some(TailscaleUser {
            login: "proxy-admin@example.com".to_string(),
        }),
    );
    let ts_cfg = TailscaleAuthConfig {
        source: TailscaleSource::LocalApi,
        tailnet: "example.ts.net".to_string(),
        socket: None,
        forwarded_hops: Some(1),
        oauth_client_id_env: None,
        oauth_client_secret_env: None,
        api_base_url: None,
        cache_ttl_secs: None,
        max_stale_secs: None,
        automatic_entry: false,
    };
    let ts = TailscaleAuth::with_whois(
        &ts_cfg,
        vec!["10.0.0.0/8".parse().unwrap()],
        Arc::new(StubWhois { users: whois_users }),
    );
    let proxy_ip: IpAddr = "10.0.0.1".parse().unwrap();

    // Missing XFF from trusted proxy must reject (never authenticate as proxy-admin).
    let empty_headers = axum::http::HeaderMap::new();
    assert!(ts
        .authenticate(Some(proxy_ip), &empty_headers)
        .await
        .is_err());

    // Duplicate XFF header: proxy's appended line (203.0.113.5) wins over attacker's first line (100.64.0.1).
    let mut dup_headers = axum::http::HeaderMap::new();
    dup_headers.append("x-forwarded-for", "100.64.0.1".parse().unwrap());
    dup_headers.append("x-forwarded-for", "203.0.113.5".parse().unwrap());
    assert!(ts.authenticate(Some(proxy_ip), &dup_headers).await.is_err());

    // Unparsable trailing entry must reject (never drop and shift to attacker's 100.64.0.1).
    let mut bad_entry = axum::http::HeaderMap::new();
    bad_entry.append(
        "x-forwarded-for",
        "100.64.0.1, 203.0.113.9:443".parse().unwrap(),
    );
    assert!(ts.authenticate(Some(proxy_ip), &bad_entry).await.is_err());

    // B6: Password change & identity unlink revoke active sessions; token rotation invalidates token sessions.
    let store = Arc::new(InMemoryAdminAuthStore::new());
    let alice = seed_user(
        &store,
        "alice-rev",
        AdminRole::Admin,
        Some("old-password-1234"),
        false,
    )
    .await;
    let viewer = seed_user(
        &store,
        "viewer-rev",
        AdminRole::Viewer,
        Some("viewer-password-1234"),
        false,
    )
    .await;
    let router = router_with_auth(&auth_config(), store.clone(), vec![], None, true);

    let (status, body, cookie) = login_local(&router, "alice-rev", "old-password-1234").await;
    assert_eq!(status, StatusCode::OK);
    let cookie = cookie.unwrap();
    let csrf = body["csrf_token"].as_str().unwrap().to_string();

    // Update password -> existing session must immediately return 401.
    let patch_req = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/v1/admin/users/{}", alice.id))
        .header(COOKIE, format!("{SESSION_COOKIE_NAME}={cookie}"))
        .header(CSRF_HEADER_NAME, &csrf)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "password": "new-password-5678" }).to_string(),
        ))
        .unwrap();
    assert_eq!(send(&router, patch_req).await.status(), StatusCode::OK);

    let after_pw = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/overview")
        .header(COOKIE, format!("{SESSION_COOKIE_NAME}={cookie}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&router, after_pw).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // Token session is invalidated when GATEWAY_ADMIN_TOKEN rotates.
    let tok_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/token")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "token": TOKEN }).to_string()))
        .unwrap();
    let tok_resp = send(&router, tok_req).await;
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_cookie = cookie_value(&tok_resp, SESSION_COOKIE_NAME).unwrap();

    let gw_rotated = Gateway::new();
    let router_rotated = AdminApi::new(gw_rotated.provider, AdminToken::new("rotated-admin-token"))
        .with_ui(true)
        .with_auth(&auth_config(), store.clone(), vec![], None)
        .router();
    let after_rotate = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/overview")
        .header(COOKIE, format!("{SESSION_COOKIE_NAME}={tok_cookie}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&router_rotated, after_rotate).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // B7: system:admin-token cannot be queried, patched, deleted, or linked; username "admin-token" is reserved.
    let sys_get = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/users/system:admin-token")
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&router, sys_get).await.status(), StatusCode::NOT_FOUND);

    let sys_patch = Request::builder()
        .method(Method::PATCH)
        .uri("/v1/admin/users/system:admin-token")
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "password": "backdoor-password-1234" }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        send(&router, sys_patch).await.status(),
        StatusCode::FORBIDDEN
    );

    let reserved_create = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/users")
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": "Admin-Token", "role": "admin" }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        send(&router, reserved_create).await.status(),
        StatusCode::BAD_REQUEST
    );

    // B9: Viewers can read /v1/admin/transcripts/stats, but NOT raw/list/export transcripts.
    let (v_status, _, v_cookie) =
        login_local(&router, &viewer.username, "viewer-password-1234").await;
    assert_eq!(v_status, StatusCode::OK);
    let v_cookie = v_cookie.unwrap();
    for forbidden_path in [
        "/v1/admin/transcripts",
        "/v1/admin/transcripts/export",
        "/v1/admin/transcripts/tx-1",
        "/v1/admin/transcripts/tx-1/raw/request",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(forbidden_path)
            .header(COOKIE, format!("{SESSION_COOKIE_NAME}={v_cookie}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            send(&router, req).await.status(),
            StatusCode::FORBIDDEN,
            "viewer must be forbidden on {forbidden_path}"
        );
    }

    // B10: DNS rebinding (Origin matching Host but NOT external_urls) & Sec-Fetch-Site: cross-site rejected.
    let rebind_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/login")
        .header("host", "attacker.example")
        .header(ORIGIN, "http://attacker.example")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": "alice-rev", "password": "new-password-5678" }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        send(&router, rebind_req).await.status(),
        StatusCode::FORBIDDEN
    );

    let cross_site_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/login")
        .header("sec-fetch-site", "cross-site")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": "alice-rev", "password": "new-password-5678" }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        send(&router, cross_site_req).await.status(),
        StatusCode::FORBIDDEN
    );

    // B5: Oversized username rejected with 400 before touching throttle.
    let huge_user = "a".repeat(200);
    let huge_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": huge_user, "password": "wrong-password-1234" }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        send(&router, huge_req).await.status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn security_r2_session_preconditions_proxied_throttles_singleflight_and_viewer_runaway() {
    use axum::extract::ConnectInfo;
    use gateway_store::SessionPrecondition;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // R2-1: Atomic create_session_if rejects stale password_hash or unlinked identity.
    let store = Arc::new(InMemoryAdminAuthStore::default());
    let now = Utc::now();
    let user = store
        .create_user(AdminUserRecord {
            id: "u-r2-1".to_string(),
            username: "r2-alice".to_string(),
            display_name: "R2 Alice".to_string(),
            role: AdminRole::Admin,
            password_hash: Some("hash-v1".to_string()),
            disabled: false,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
    let ident = store
        .link_identity(AdminIdentityRecord {
            id: "id-r2-1".to_string(),
            user_id: user.id.clone(),
            method: IdentityMethod::Oidc,
            issuer: "https://idp.example.com".to_string(),
            subject: "sub-r2-1".to_string(),
            email: Some("alice@example.com".to_string()),
            created_at: now,
        })
        .await
        .unwrap();
    // Simulate password reset after Argon2 verification started with hash-v1.
    store
        .update_user(
            &user.id,
            UpdateAdminUserRequest {
                password_hash: Some(Some("hash-v2".to_string())),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap();
    let stale_session = gateway_store::AdminSessionRecord {
        token_hash: "tok-stale".to_string(),
        user_id: user.id.clone(),
        csrf_token: "csrf-stale".to_string(),
        auth_method: "local".to_string(),
        created_at: now,
        expires_at: now + chrono::Duration::hours(1),
        last_seen_at: now,
    };
    assert!(matches!(
        store
            .create_session_if(
                stale_session.clone(),
                SessionPrecondition::LocalPasswordHash("hash-v1".to_string()),
            )
            .await,
        Err(gateway_store::AdminAuthStoreError::Conflict(_))
    ));
    // Matching hash succeeds.
    store
        .create_session_if(
            stale_session,
            SessionPrecondition::LocalPasswordHash("hash-v2".to_string()),
        )
        .await
        .unwrap();
    // Unlinking identity prevents in-flight OIDC session minting.
    store.unlink_identity(&user.id, &ident.id).await.unwrap();
    let oidc_session = gateway_store::AdminSessionRecord {
        token_hash: "tok-oidc-stale".to_string(),
        user_id: user.id.clone(),
        csrf_token: "csrf-oidc".to_string(),
        auth_method: "oidc".to_string(),
        created_at: now,
        expires_at: now + chrono::Duration::hours(1),
        last_seen_at: now,
    };
    assert!(matches!(
        store
            .create_session_if(
                oidc_session,
                SessionPrecondition::LinkedIdentity {
                    method: IdentityMethod::Oidc,
                    issuer: "https://idp.example.com".to_string(),
                    subject: "sub-r2-1".to_string(),
                },
            )
            .await,
        Err(gateway_store::AdminAuthStoreError::Conflict(_))
    ));

    // R2-2: Proxied clients behind trusted_proxies get separate throttle buckets.
    let auth_cfg = AuthConfig {
        external_urls: vec!["http://localhost:8080".to_string()],
        cookie_secure: false,
        trusted_proxies: vec!["10.0.0.0/8".to_string()],
        forwarded_hops: Some(1),
        local_enabled: true,
        admin_token_ui_enabled: false,
        ..AuthConfig::default()
    };
    auth_cfg.validate().unwrap();
    let proxy_store = Arc::new(InMemoryAdminAuthStore::default());
    let passwords = gateway_admin::password::PasswordService::default();
    let viewer_pw = passwords
        .hash("viewer-good-password".to_string())
        .await
        .unwrap();
    proxy_store
        .create_user(AdminUserRecord {
            id: "u-r2-viewer".to_string(),
            username: "viewer-r2".to_string(),
            display_name: "Viewer R2".to_string(),
            role: AdminRole::Viewer,
            password_hash: Some(viewer_pw),
            disabled: false,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
    let router = router_with_auth(&auth_cfg, proxy_store, vec![], None, false);
    let proxy_peer: SocketAddr = "10.0.0.5:44321".parse().unwrap();
    // Attacker (203.0.113.10) exhausts 10 failed logins behind proxy 10.0.0.5.
    for i in 0..10 {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/v1/admin/auth/login")
            .header("x-forwarded-for", "203.0.113.10")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "username": format!("missing-{i}"), "password": "wrong-password" })
                    .to_string(),
            ))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(proxy_peer));
        assert_eq!(send(&router, req).await.status(), StatusCode::UNAUTHORIZED);
    }
    // 11th attempt from attacker is rate-limited (429).
    let mut blocked = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/login")
        .header("x-forwarded-for", "203.0.113.10")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": "viewer-r2", "password": "viewer-good-password" }).to_string(),
        ))
        .unwrap();
    blocked.extensions_mut().insert(ConnectInfo(proxy_peer));
    assert_eq!(
        send(&router, blocked).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    // Legitimate client (203.0.113.20) behind the SAME proxy still logs in (200).
    let mut good = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/auth/login")
        .header("x-forwarded-for", "203.0.113.20")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": "viewer-r2", "password": "viewer-good-password" }).to_string(),
        ))
        .unwrap();
    good.extensions_mut().insert(ConnectInfo(proxy_peer));
    let good_resp = send(&router, good).await;
    assert_eq!(good_resp.status(), StatusCode::OK);
    let viewer_cookie = cookie_value(&good_resp, SESSION_COOKIE_NAME).unwrap();

    // NB1: Viewer can read /v1/admin/runaway (breaker overview panel).
    let runaway_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/runaway")
        .header(COOKIE, format!("{SESSION_COOKIE_NAME}={viewer_cookie}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&router, runaway_req).await.status(), StatusCode::OK);

    // R2-3: CachedDirectory serializes concurrent cold refreshes (single-flight) and backs off on error.
    struct SlowCountingDir {
        calls: Arc<AtomicUsize>,
        fail: bool,
    }
    #[async_trait::async_trait]
    impl gateway_admin::tailscale::DeviceDirectory for SlowCountingDir {
        async fn fetch_devices(
            &self,
        ) -> Result<HashMap<IpAddr, Option<TailscaleUser>>, gateway_admin::tailscale::TailscaleError>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(25)).await;
            if self.fail {
                return Err(gateway_admin::tailscale::TailscaleError::Unavailable(
                    "upstream down",
                ));
            }
            let mut m = HashMap::new();
            m.insert(
                "100.64.0.9".parse().unwrap(),
                Some(TailscaleUser {
                    login: "singleflight@example.com".to_string(),
                }),
            );
            Ok(m)
        }
    }
    let ok_calls = Arc::new(AtomicUsize::new(0));
    let cached_ok = Arc::new(CachedDirectory::new(
        Arc::new(SlowCountingDir {
            calls: ok_calls.clone(),
            fail: false,
        }),
        Duration::from_secs(60),
        Duration::from_secs(300),
    ));
    let mut handles = Vec::new();
    for _ in 0..40 {
        let c = cached_ok.clone();
        handles.push(tokio::spawn(async move {
            c.whois("100.64.0.9".parse().unwrap()).await
        }));
    }
    for h in handles {
        let res = h.await.unwrap().unwrap().unwrap();
        assert_eq!(res.login, "singleflight@example.com");
    }
    assert_eq!(
        ok_calls.load(Ordering::SeqCst),
        1,
        "cold cache stampede must execute exactly 1 upstream refresh"
    );

    let fail_calls = Arc::new(AtomicUsize::new(0));
    let cached_fail = Arc::new(
        CachedDirectory::new(
            Arc::new(SlowCountingDir {
                calls: fail_calls.clone(),
                fail: true,
            }),
            Duration::from_secs(60),
            Duration::from_secs(300),
        )
        .with_failure_backoff(Duration::from_secs(30)),
    );
    let mut fail_handles = Vec::new();
    for _ in 0..20 {
        let c = cached_fail.clone();
        fail_handles.push(tokio::spawn(async move {
            c.whois("100.64.0.9".parse().unwrap()).await
        }));
    }
    for h in fail_handles {
        assert!(h.await.unwrap().is_err());
    }
    assert_eq!(
        fail_calls.load(Ordering::SeqCst),
        1,
        "failed refresh must back off instead of stampeding"
    );

    // NB4 & NB5: Duplicate Tailscale-User-Login rejected; XFF from untrusted peer rejected.
    let header_ts = TailscaleAuth::with_whois(
        &TailscaleAuthConfig {
            source: TailscaleSource::Header,
            tailnet: "example.ts.net".to_string(),
            socket: None,
            forwarded_hops: None,
            oauth_client_id_env: None,
            oauth_client_secret_env: None,
            api_base_url: None,
            cache_ttl_secs: None,
            max_stale_secs: None,
            automatic_entry: false,
        },
        vec!["10.0.0.0/8".parse().unwrap()],
        Arc::new(StubWhois {
            users: HashMap::new(),
        }),
    );
    let mut dup_login = axum::http::HeaderMap::new();
    dup_login.append(
        "tailscale-user-login",
        "victim@example.com".parse().unwrap(),
    );
    dup_login.append(
        "tailscale-user-login",
        "attacker@example.com".parse().unwrap(),
    );
    assert!(header_ts
        .authenticate(Some("10.0.0.1".parse().unwrap()), &dup_login)
        .await
        .is_err());

    let untrusted_ts = TailscaleAuth::with_whois(
        &TailscaleAuthConfig {
            source: TailscaleSource::LocalApi,
            tailnet: "example.ts.net".to_string(),
            socket: None,
            forwarded_hops: None,
            oauth_client_id_env: None,
            oauth_client_secret_env: None,
            api_base_url: None,
            cache_ttl_secs: None,
            max_stale_secs: None,
            automatic_entry: false,
        },
        vec![],
        Arc::new(StubWhois {
            users: HashMap::from([(
                "100.64.0.1".parse().unwrap(),
                Some(TailscaleUser {
                    login: "proxy-owner@example.com".to_string(),
                }),
            )]),
        }),
    );
    let mut untrusted_xff = axum::http::HeaderMap::new();
    untrusted_xff.insert("x-forwarded-for", "203.0.113.5".parse().unwrap());
    assert!(untrusted_ts
        .authenticate(Some("100.64.0.1".parse().unwrap()), &untrusted_xff)
        .await
        .is_err());

    // NB8 & R2-2 config validation: cookie_secure=false with non-loopback URL rejected; forwarded_hops=0 with trusted_proxies rejected.
    let insecure_cookie = AuthConfig {
        external_urls: vec!["https://gw.example.com".to_string()],
        cookie_secure: false,
        ..AuthConfig::default()
    };
    assert!(insecure_cookie.validate().is_err());

    let zero_hops = AuthConfig {
        trusted_proxies: vec!["10.0.0.0/8".to_string()],
        forwarded_hops: Some(0),
        ..AuthConfig::default()
    };
    assert!(zero_hops.validate().is_err());
}
