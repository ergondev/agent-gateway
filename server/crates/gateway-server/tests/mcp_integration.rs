use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use gateway_core::{
    hash_token, CredentialKind, GatewayConfig, McpAclEffect, McpAclRule, McpConfig, McpPrincipal,
    McpRateLimitConfig, McpTokenRecord, McpTrustZone, ProviderKind, Track, UpstreamConfig,
};
use gateway_server::{build_router, AppState};
use gateway_store::UpsertAppTokenRequest;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

fn sha256_hex(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

fn post_mcp(host: &str, token: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", host)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn build_router_mounts_mcp_and_enforces_real_state_acls() {
    let mut cfg = GatewayConfig::default();
    cfg.upstreams.push(UpstreamConfig {
        name: "openai-prod".to_string(),
        provider: ProviderKind::OpenAi,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::ApiKey,
        auth_mode: None,
        api_key: Some("sk-test-secret-never-exposed".to_string()),
        base_url: None,
        headers: Default::default(),
        enabled: true,
    });
    cfg.mcp = Some(McpConfig {
        enabled: true,
        allowed_hosts: vec!["gateway.local".to_string()],
        allowed_origins: vec![],
        max_body_bytes: 8192,
        rate_limit: McpRateLimitConfig {
            requests_per_minute: 120,
            burst: 20,
        },
        tokens: vec![McpTokenRecord {
            token_id: "tok-e2e".to_string(),
            token_sha256_hex: sha256_hex("e2e-mcp-token"),
            enabled: true,
            principal: McpPrincipal {
                token_id: "tok-e2e".to_string(),
                trust_zone: McpTrustZone::InternalService,
                org: "ergondev".to_string(),
                workspace: "core".to_string(),
                pod: None,
                agent: "ops".to_string(),
            },
            rate_limit: None,
        }],
        acl_rules: vec![
            McpAclRule {
                id: "allow-read-status-and-providers".to_string(),
                effect: McpAclEffect::Allow,
                trust_zones: vec!["internal_service".to_string()],
                orgs: vec!["ergondev".to_string()],
                workspaces: vec!["core".to_string()],
                pods: vec!["none".to_string()],
                agents: vec!["ops".to_string()],
                tools: vec![
                    "gateway_status".to_string(),
                    "gateway_list_providers".to_string(),
                ],
                targets: vec!["*".to_string()],
            },
            McpAclRule {
                id: "allow-app-alpha".to_string(),
                effect: McpAclEffect::Allow,
                trust_zones: vec!["internal_service".to_string()],
                orgs: vec!["ergondev".to_string()],
                workspaces: vec!["core".to_string()],
                pods: vec!["none".to_string()],
                agents: vec!["ops".to_string()],
                tools: vec![
                    "gateway_get_app_policy".to_string(),
                    "gateway_get_usage".to_string(),
                    "gateway_dry_run".to_string(),
                ],
                targets: vec!["app:alpha".to_string()],
            },
        ],
    });
    cfg.validate().unwrap();

    let state = AppState::new(cfg);
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "alpha".to_string(),
            new_token_hash: hash_token("agw_alpha_secret"),
            overlap_secs: 300,
            rotate: false,
            force: false,
            model_policy_mode: Some(gateway_core::ModelPolicyMode::Allowlist),
            allowed_models: Some(vec!["gpt-*".to_string()]),
            daily_token_cap: Some(Some(50_000)),
            daily_usd_micros_cap: Some(Some(1_000_000)),
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: Utc::now(),
        })
        .await
        .unwrap();

    let app = build_router(state);

    // 1. gateway_status
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.local",
            "e2e-mcp-token",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "gateway_status" }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["result"]["structuredContent"]["ready"], true);
    assert_eq!(
        body["result"]["structuredContent"]["upstreams_configured"],
        1
    );

    // 2. gateway_list_providers never leaks API key
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.local",
            "e2e-mcp-token",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "gateway_list_providers" }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    let raw = serde_json::to_string(&body).unwrap();
    assert!(!raw.contains("sk-test-secret-never-exposed"));
    assert_eq!(
        body["result"]["structuredContent"]["providers"][0]["name"],
        "openai-prod"
    );

    // 3. gateway_get_app_policy for allowed app:alpha
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.local",
            "e2e-mcp-token",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "gateway_get_app_policy", "arguments": { "app_id": "alpha" } }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(
        body["result"]["structuredContent"]["policy"]["daily_token_cap"],
        50_000
    );
    assert_eq!(
        body["result"]["structuredContent"]["policy"]["model_policy_mode"],
        "allowlist"
    );

    // 4. gateway_dry_run allowed model vs denied model
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.local",
            "e2e-mcp-token",
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "gateway_dry_run",
                    "arguments": {
                        "app_id": "alpha",
                        "provider": "openai",
                        "model": "gpt-4o",
                        "estimated_tokens": 100
                    }
                }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["result"]["structuredContent"]["allowed"], true);

    // 4b. gateway_dry_run denied model in allowlist mode
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.local",
            "e2e-mcp-token",
            json!({
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {
                    "name": "gateway_dry_run",
                    "arguments": {
                        "app_id": "alpha",
                        "provider": "openai",
                        "model": "grok-3",
                        "estimated_tokens": 100
                    }
                }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["result"]["structuredContent"]["allowed"], false);
    assert_eq!(
        body["result"]["structuredContent"]["reasons"][0],
        "model_not_allowed"
    );

    // 5. Cross-tenant denial app:beta
    let resp = app
        .oneshot(post_mcp(
            "gateway.local",
            "e2e-mcp-token",
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "gateway_get_usage", "arguments": { "app_id": "beta" } }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[test]
fn mcp_config_validation_rejects_invalid_configs() {
    let mut cfg = McpConfig {
        enabled: true,
        allowed_hosts: vec![],
        allowed_origins: vec![],
        max_body_bytes: 1024,
        rate_limit: McpRateLimitConfig {
            requests_per_minute: 10,
            burst: 2,
        },
        tokens: vec![],
        acl_rules: vec![],
    };
    assert!(cfg.validate().is_err(), "empty allowed_hosts must fail");

    cfg.allowed_hosts = vec!["gateway.local".to_string()];
    cfg.max_body_bytes = 0;
    assert!(cfg.validate().is_err(), "zero max_body_bytes must fail");

    cfg.max_body_bytes = 1024;
    cfg.rate_limit.burst = 0;
    assert!(cfg.validate().is_err(), "zero burst must fail");

    cfg.rate_limit.burst = 2;
    cfg.tokens.push(McpTokenRecord {
        token_id: "t1".to_string(),
        token_sha256_hex: "not-hex".to_string(),
        enabled: true,
        principal: McpPrincipal {
            token_id: "t1".to_string(),
            trust_zone: McpTrustZone::ExternalAgent,
            org: "o".to_string(),
            workspace: "w".to_string(),
            pod: None,
            agent: "a".to_string(),
        },
        rate_limit: None,
    });
    assert!(cfg.validate().is_err(), "invalid sha256 hex must fail");

    cfg.tokens[0].token_sha256_hex = sha256_hex("ok");
    cfg.acl_rules.push(McpAclRule {
        id: "r1".to_string(),
        effect: McpAclEffect::Allow,
        trust_zones: vec![],
        orgs: vec!["*".to_string()],
        workspaces: vec!["*".to_string()],
        pods: vec!["*".to_string()],
        agents: vec!["*".to_string()],
        tools: vec!["*".to_string()],
        targets: vec!["*".to_string()],
    });
    assert!(cfg.validate().is_err(), "empty ACL matcher must fail");

    cfg.acl_rules[0].trust_zones = vec!["*".to_string()];
    assert!(cfg.validate().is_ok());
}
