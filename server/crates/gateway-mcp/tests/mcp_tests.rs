use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use gateway_core::DrainController;
use gateway_mcp::{
    AclEffect, AclEvaluator, AclRule, AppPolicyView, AppUsageView, DryRunParams, DryRunView,
    GatewayMcpBackend, GatewayStatusView, McpConfig, McpPrincipal, McpRateLimitConfig, McpServer,
    McpTokenRecord, PoolSummaryView, ProviderMetaView, RateLimiter, TokenAuthenticator, TrustZone,
    HEADER_MCP_PROTOCOL_VERSION, HEADER_MCP_SESSION_ID, JSONRPC_ACL_DENIED, JSONRPC_INVALID_PARAMS,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JSONRPC_RATE_LIMITED, JSONRPC_UNAUTHENTICATED,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

fn sha256_hex(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

struct MockBackend;

#[async_trait]
impl GatewayMcpBackend for MockBackend {
    async fn status(&self) -> Result<GatewayStatusView, String> {
        Ok(GatewayStatusView {
            ready: true,
            drain_phase: "serving".to_string(),
            replica_id: "replica-test".to_string(),
            upstreams_configured: 2,
        })
    }

    async fn list_providers(&self) -> Result<Vec<ProviderMetaView>, String> {
        Ok(vec![
            ProviderMetaView {
                name: "openai-main".to_string(),
                kind: "openai".to_string(),
                track: "direct_http".to_string(),
                enabled: true,
            },
            ProviderMetaView {
                name: "anthropic-main".to_string(),
                kind: "anthropic".to_string(),
                track: "direct_http".to_string(),
                enabled: true,
            },
        ])
    }

    async fn list_pools(&self) -> Result<Vec<PoolSummaryView>, String> {
        Ok(vec![
            PoolSummaryView {
                name: "pool-a".to_string(),
                provider: "openai".to_string(),
                strategy: "priority".to_string(),
                enabled: true,
                reserve_threshold_pct: Some(80),
            },
            PoolSummaryView {
                name: "pool-b".to_string(),
                provider: "anthropic".to_string(),
                strategy: "priority".to_string(),
                enabled: true,
                reserve_threshold_pct: None,
            },
        ])
    }

    async fn get_app_policy(&self, app_id: &str) -> Result<Option<AppPolicyView>, String> {
        Ok(Some(AppPolicyView {
            app_id: app_id.to_string(),
            enabled: true,
            model_policy_mode: gateway_core::ModelPolicyMode::Allowlist,
            allowed_models: vec!["gpt-*".to_string()],
            daily_token_cap: Some(100_000),
            daily_usd_micros_cap: Some(5_000_000),
        }))
    }

    async fn get_usage(&self, app_id: &str) -> Result<AppUsageView, String> {
        Ok(AppUsageView {
            app_id: app_id.to_string(),
            day_ict: "2026-12-27".to_string(),
            settled_tokens: 1_200,
            settled_usd_micros: 500,
            reserved_tokens: 300,
            reserved_usd_micros: 100,
        })
    }

    async fn dry_run(&self, params: DryRunParams) -> Result<DryRunView, String> {
        Ok(DryRunView {
            app_id: params.app_id,
            provider: params.provider,
            model: params.model,
            allowed: true,
            reasons: Vec::new(),
            daily_token_cap: Some(100_000),
            daily_usd_micros_cap: Some(5_000_000),
            used_tokens: 1_500,
            used_usd_micros: 600,
        })
    }
}

fn make_principal(
    token_id: &str,
    trust_zone: TrustZone,
    org: &str,
    workspace: &str,
    pod: Option<&str>,
    agent: &str,
) -> McpPrincipal {
    McpPrincipal {
        token_id: token_id.to_string(),
        trust_zone,
        org: org.to_string(),
        workspace: workspace.to_string(),
        pod: pod.map(str::to_string),
        agent: agent.to_string(),
    }
}

fn allow_all_rule(id: &str) -> AclRule {
    AclRule {
        id: id.to_string(),
        effect: AclEffect::Allow,
        trust_zones: vec!["*".to_string()],
        orgs: vec!["*".to_string()],
        workspaces: vec!["*".to_string()],
        pods: vec!["*".to_string()],
        agents: vec!["*".to_string()],
        tools: vec!["*".to_string()],
        targets: vec!["*".to_string()],
    }
}

fn base_config(rules: Vec<AclRule>) -> McpConfig {
    McpConfig {
        enabled: true,
        allowed_hosts: vec!["gateway.test".to_string(), "[::1]:8080".to_string()],
        allowed_origins: vec!["https://console.test".to_string()],
        max_body_bytes: 4096,
        rate_limit: McpRateLimitConfig {
            requests_per_minute: 600,
            burst: 50,
        },
        tokens: vec![
            McpTokenRecord {
                token_id: "tok-a".to_string(),
                token_sha256_hex: sha256_hex("secret-token-a"),
                enabled: true,
                principal: make_principal(
                    "tok-a",
                    TrustZone::InClusterPod,
                    "org-1",
                    "ws-1",
                    Some("pod-a"),
                    "agent-a",
                ),
                rate_limit: None,
            },
            McpTokenRecord {
                token_id: "tok-disabled".to_string(),
                token_sha256_hex: sha256_hex("secret-token-disabled"),
                enabled: false,
                principal: make_principal(
                    "tok-disabled",
                    TrustZone::ExternalAgent,
                    "org-1",
                    "ws-1",
                    None,
                    "agent-x",
                ),
                rate_limit: None,
            },
        ],
        acl_rules: rules,
    }
}

fn post_mcp(host: &str, token: Option<&str>, body: Value) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", host)
        .header("content-type", "application/json");
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn streamable_http_protocol_compliance() {
    let cfg = base_config(vec![allow_all_rule("allow-all")]);
    let drain = DrainController::new(Duration::from_secs(1), Duration::from_secs(1), 5);
    let server = McpServer::new(&cfg, Arc::new(MockBackend), drain.clone()).unwrap();
    let app = server.router();

    // GET, DELETE, PUT, PATCH, OPTIONS -> 405 with Allow: POST
    for method in ["GET", "DELETE", "PUT", "PATCH", "OPTIONS"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/mcp")
                    .header("host", "gateway.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(resp.headers().get("allow").unwrap(), "POST");
    }

    // Mcp-Session-Id -> 400
    let mut req = post_mcp(
        "gateway.test",
        Some("secret-token-a"),
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
    );
    req.headers_mut()
        .insert(HEADER_MCP_SESSION_ID, "sess-123".parse().unwrap());
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Unsupported MCP-Protocol-Version header -> 400
    let mut req = post_mcp(
        "gateway.test",
        Some("secret-token-a"),
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
    );
    req.headers_mut()
        .insert(HEADER_MCP_PROTOCOL_VERSION, "1999-01-01".parse().unwrap());
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Unlisted Host -> 403
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "evil.example",
            Some("secret-token-a"),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(resp).await["error"]["code"], JSONRPC_ACL_DENIED);

    // IPv6 host + configured port matches
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "[::1]:8080",
            Some("secret-token-a"),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Unlisted Origin -> 403
    let mut req = post_mcp(
        "GATEWAY.TEST:443",
        Some("secret-token-a"),
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
    );
    req.headers_mut()
        .insert("origin", "https://evil.test".parse().unwrap());
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Allowed Origin succeeds
    let mut req = post_mcp(
        "gateway.test",
        Some("secret-token-a"),
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
    );
    req.headers_mut()
        .insert("origin", "https://console.test/".parse().unwrap());
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Bad Content-Type -> 415
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "gateway.test")
                .header("authorization", "Bearer secret-token-a")
                .header("content-type", "text/plain")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Oversized body -> 413
    let huge = "x".repeat(5000);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "gateway.test")
                .header("authorization", "Bearer secret-token-a")
                .header("content-type", "application/json")
                .body(Body::from(huge))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Parse error -> -32700
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "gateway.test")
                .header("authorization", "Bearer secret-token-a")
                .header("content-type", "application/json")
                .body(Body::from("{not json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(resp).await["error"]["code"], JSONRPC_PARSE_ERROR);

    // Initialize with supported version and negotiate down for newer/unknown version
    for (req_ver, expected_ver) in [("2025-06-18", "2025-06-18"), ("2026-01-01", "2025-06-18")] {
        let mut req = post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": {
                    "protocolVersion": req_ver,
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "1.0" }
                }
            }),
        );
        req.headers_mut()
            .insert(HEADER_MCP_PROTOCOL_VERSION, "2025-06-18".parse().unwrap());
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key(HEADER_MCP_SESSION_ID));
        let body = read_json(resp).await;
        assert_eq!(body["result"]["protocolVersion"], expected_ver);
    }

    // notifications/initialized and other notifications -> 202 empty body
    for notif in ["notifications/initialized", "notifications/cancelled"] {
        let resp = app
            .clone()
            .oneshot(post_mcp(
                "gateway.test",
                Some("secret-token-a"),
                json!({"jsonrpc":"2.0","method":notif}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        assert!(to_bytes(resp.into_body(), 1024).await.unwrap().is_empty());
    }

    // Unknown method -> -32601
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({"jsonrpc":"2.0","id":2,"method":"resources/list"}),
        ))
        .await
        .unwrap();
    assert_eq!(
        read_json(resp).await["error"]["code"],
        JSONRPC_METHOD_NOT_FOUND
    );

    // tools/call with standard _meta (e.g. progressToken) succeeds
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({
                "jsonrpc":"2.0",
                "id":30,
                "method":"tools/call",
                "params": {
                    "name": "gateway_status",
                    "arguments": {},
                    "_meta": { "progressToken": "tok-1" }
                }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let meta_body = read_json(resp).await;
    assert_eq!(meta_body["result"]["isError"], false);

    // Invalid tool args (unknown field) -> -32602
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({
                "jsonrpc":"2.0",
                "id":3,
                "method":"tools/call",
                "params": {
                    "name": "gateway_status",
                    "arguments": { "extra": true }
                }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        read_json(resp).await["error"]["code"],
        JSONRPC_INVALID_PARAMS
    );

    // Readiness drain still serves stateless MCP calls; DrainingInflight returns 503 with Retry-After
    drain.begin_readiness_drain();
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({"jsonrpc":"2.0","id":98,"method":"ping"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    drain.begin_inflight_drain();
    let resp = app
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({"jsonrpc":"2.0","id":99,"method":"ping"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(resp.headers().contains_key("retry-after"));
}

#[tokio::test]
async fn auth_failures_and_secret_redaction() {
    let cfg = base_config(vec![allow_all_rule("allow-all")]);
    let debug_str = format!("{:?}", cfg.tokens[0]);
    assert!(!debug_str.contains(&cfg.tokens[0].token_sha256_hex));
    assert!(debug_str.contains("[REDACTED]"));

    let auth = TokenAuthenticator::new(&cfg.tokens, cfg.rate_limit).unwrap();
    let auth_debug = format!("{auth:?}");
    assert!(!auth_debug.contains(&cfg.tokens[0].token_sha256_hex));

    let drain = DrainController::new(Duration::from_secs(1), Duration::from_secs(1), 5);
    let server = McpServer::new(&cfg, Arc::new(MockBackend), drain).unwrap();
    let app = server.router();

    for token in [None, Some("wrong"), Some("secret-token-disabled")] {
        let resp = app
            .clone()
            .oneshot(post_mcp(
                "gateway.test",
                token,
                json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            read_json(resp).await["error"]["code"],
            JSONRPC_UNAUTHENTICATED
        );
    }
}

#[tokio::test]
async fn rate_limiting_per_principal_isolation() {
    let mut cfg = base_config(vec![allow_all_rule("allow-all")]);
    cfg.rate_limit = McpRateLimitConfig {
        requests_per_minute: 60,
        burst: 1,
    };
    cfg.tokens.push(McpTokenRecord {
        token_id: "tok-b".to_string(),
        token_sha256_hex: sha256_hex("secret-token-b"),
        enabled: true,
        principal: make_principal(
            "tok-b",
            TrustZone::InClusterPod,
            "org-1",
            "ws-1",
            Some("pod-b"),
            "agent-b",
        ),
        rate_limit: None,
    });

    let drain = DrainController::new(Duration::from_secs(1), Duration::from_secs(1), 5);
    let server = McpServer::new(&cfg, Arc::new(MockBackend), drain).unwrap();
    let app = server.router();

    let resp1 = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    let resp2 = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp2.headers().contains_key("retry-after"));
    assert_eq!(
        read_json(resp2).await["error"]["code"],
        JSONRPC_RATE_LIMITED
    );

    // Different principal is unaffected
    let resp_b = app
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-b"),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp_b.status(), StatusCode::OK);

    // Deterministic refill unit test
    let limiter = RateLimiter::new();
    let limit = McpRateLimitConfig {
        requests_per_minute: 60,
        burst: 1,
    };
    let t0 = Instant::now();
    assert!(limiter.check_at("p1", &limit, t0).is_ok());
    assert_eq!(limiter.check_at("p1", &limit, t0), Err(1));
    assert!(limiter
        .check_at("p1", &limit, t0 + Duration::from_secs(1))
        .is_ok());
}

#[test]
fn acl_seven_layer_default_deny_and_explicit_deny_override() {
    let p = make_principal(
        "tok-a",
        TrustZone::InClusterPod,
        "org-a",
        "ws-a",
        Some("pod-a"),
        "agent-a",
    );
    let p_no_pod = make_principal(
        "tok-ext",
        TrustZone::ExternalAgent,
        "org-a",
        "ws-a",
        None,
        "agent-a",
    );

    // Empty rules -> default deny
    let eval = AclEvaluator::new(vec![]);
    assert!(
        !eval
            .evaluate(&p, "gateway_status", "gateway:global")
            .allowed
    );
    assert_eq!(
        eval.evaluate(&p, "gateway_status", "gateway:global").reason,
        "default_deny"
    );

    // Exact 7-layer allow + explicit deny overrides allow
    let rules = vec![
        AclRule {
            id: "allow-app-a".to_string(),
            effect: AclEffect::Allow,
            trust_zones: vec!["in_cluster_pod".to_string()],
            orgs: vec!["org-a".to_string()],
            workspaces: vec!["ws-*".to_string()],
            pods: vec!["pod-a".to_string()],
            agents: vec!["agent-a".to_string()],
            tools: vec!["gateway_get_app_policy".to_string()],
            targets: vec!["app:a".to_string()],
        },
        AclRule {
            id: "deny-secret-app".to_string(),
            effect: AclEffect::Deny,
            trust_zones: vec!["*".to_string()],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["gateway_get_app_policy".to_string()],
            targets: vec!["app:secret".to_string()],
        },
        AclRule {
            id: "allow-all-policies".to_string(),
            effect: AclEffect::Allow,
            trust_zones: vec!["in_cluster_pod".to_string()],
            orgs: vec!["org-a".to_string()],
            workspaces: vec!["ws-a".to_string()],
            pods: vec!["pod-a".to_string()],
            agents: vec!["agent-a".to_string()],
            tools: vec!["gateway_get_app_policy".to_string()],
            targets: vec!["app:*".to_string()],
        },
        AclRule {
            id: "pod-scoped-deny-none".to_string(),
            effect: AclEffect::Allow,
            trust_zones: vec!["external_agent".to_string()],
            orgs: vec!["org-a".to_string()],
            workspaces: vec!["ws-a".to_string()],
            pods: vec!["pod-*".to_string()],
            agents: vec!["agent-a".to_string()],
            tools: vec!["gateway_status".to_string()],
            targets: vec!["gateway:global".to_string()],
        },
    ];
    let eval = AclEvaluator::new(rules);

    assert!(eval.evaluate(&p, "gateway_get_app_policy", "app:a").allowed);
    let denied = eval.evaluate(&p, "gateway_get_app_policy", "app:secret");
    assert!(!denied.allowed);
    assert_eq!(denied.matched_rule.as_deref(), Some("deny-secret-app"));

    // Non-wildcard pod pattern must not match pod: None
    assert!(
        !eval
            .evaluate(&p_no_pod, "gateway_status", "gateway:global")
            .allowed
    );

    // Explicit "none" pod pattern matches pod: None
    let eval_none = AclEvaluator::new(vec![AclRule {
        id: "allow-none-pod".to_string(),
        effect: AclEffect::Allow,
        trust_zones: vec!["external_agent".to_string()],
        orgs: vec!["org-a".to_string()],
        workspaces: vec!["ws-a".to_string()],
        pods: vec!["none".to_string()],
        agents: vec!["agent-a".to_string()],
        tools: vec!["gateway_status".to_string()],
        targets: vec!["gateway:global".to_string()],
    }]);
    assert!(
        eval_none
            .evaluate(&p_no_pod, "gateway_status", "gateway:global")
            .allowed
    );
}

#[tokio::test]
async fn tools_list_and_item_filtering_respect_acls() {
    let cfg = base_config(vec![
        AclRule {
            id: "allow-app-a-policy".to_string(),
            effect: AclEffect::Allow,
            trust_zones: vec!["in_cluster_pod".to_string()],
            orgs: vec!["org-1".to_string()],
            workspaces: vec!["ws-1".to_string()],
            pods: vec!["pod-a".to_string()],
            agents: vec!["agent-a".to_string()],
            tools: vec!["gateway_get_app_policy".to_string()],
            targets: vec!["app:a".to_string()],
        },
        AclRule {
            id: "allow-openai-only".to_string(),
            effect: AclEffect::Allow,
            trust_zones: vec!["in_cluster_pod".to_string()],
            orgs: vec!["org-1".to_string()],
            workspaces: vec!["ws-1".to_string()],
            pods: vec!["pod-a".to_string()],
            agents: vec!["agent-a".to_string()],
            tools: vec!["gateway_list_providers".to_string()],
            targets: vec!["provider:openai-main".to_string()],
        },
        AclRule {
            id: "allow-pools".to_string(),
            effect: AclEffect::Allow,
            trust_zones: vec!["in_cluster_pod".to_string()],
            orgs: vec!["org-1".to_string()],
            workspaces: vec!["ws-1".to_string()],
            pods: vec!["pod-a".to_string()],
            agents: vec!["agent-a".to_string()],
            tools: vec!["gateway_list_pools".to_string()],
            targets: vec!["pool:pool-a".to_string()],
        },
        // Allow status then blanket deny -> must hide from tools/list
        AclRule {
            id: "allow-status".to_string(),
            effect: AclEffect::Allow,
            trust_zones: vec!["*".to_string()],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["gateway_status".to_string()],
            targets: vec!["gateway:global".to_string()],
        },
        AclRule {
            id: "deny-status".to_string(),
            effect: AclEffect::Deny,
            trust_zones: vec!["*".to_string()],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["gateway_status".to_string()],
            targets: vec!["*".to_string()],
        },
    ]);

    let drain = DrainController::new(Duration::from_secs(1), Duration::from_secs(1), 5);
    let app = McpServer::new(&cfg, Arc::new(MockBackend), drain)
        .unwrap()
        .router();

    // tools/list hides gateway_status, gateway_get_usage, gateway_dry_run
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        ))
        .await
        .unwrap();
    let body = read_json(resp).await;
    let names: Vec<&str> = body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "gateway_list_providers",
            "gateway_list_pools",
            "gateway_get_app_policy"
        ]
    );

    // gateway_list_providers returns only openai-main
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({
                "jsonrpc":"2.0",
                "id":2,
                "method":"tools/call",
                "params": { "name": "gateway_list_providers" }
            }),
        ))
        .await
        .unwrap();
    let providers = read_json(resp).await;
    let list = providers["result"]["structuredContent"]["providers"]
        .as_array()
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["name"], "openai-main");

    // gateway_list_pools returns only pool-a
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({
                "jsonrpc":"2.0",
                "id":3,
                "method":"tools/call",
                "params": { "name": "gateway_list_pools" }
            }),
        ))
        .await
        .unwrap();
    let pools = read_json(resp).await;
    let list = pools["result"]["structuredContent"]["pools"]
        .as_array()
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["name"], "pool-a");

    // Cross-tenant isolation: app:a allowed, app:b denied
    let ok_resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({
                "jsonrpc":"2.0",
                "id":4,
                "method":"tools/call",
                "params": { "name": "gateway_get_app_policy", "arguments": { "app_id": "a" } }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    let denied_resp = app
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({
                "jsonrpc":"2.0",
                "id":5,
                "method":"tools/call",
                "params": { "name": "gateway_get_app_policy", "arguments": { "app_id": "b" } }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(denied_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json(denied_resp).await["error"]["code"],
        JSONRPC_ACL_DENIED
    );
}

struct FailingBackend;

#[async_trait]
impl GatewayMcpBackend for FailingBackend {
    async fn status(&self) -> Result<GatewayStatusView, String> {
        Err(
            "postgres driver error: password authentication failed for user internal_db"
                .to_string(),
        )
    }
    async fn list_providers(&self) -> Result<Vec<ProviderMetaView>, String> {
        Err("secret store error".to_string())
    }
    async fn list_pools(&self) -> Result<Vec<PoolSummaryView>, String> {
        Err("secret store error".to_string())
    }
    async fn get_app_policy(&self, _app_id: &str) -> Result<Option<AppPolicyView>, String> {
        Err("secret store error".to_string())
    }
    async fn get_usage(&self, _app_id: &str) -> Result<AppUsageView, String> {
        Err("secret store error".to_string())
    }
    async fn dry_run(&self, _params: DryRunParams) -> Result<DryRunView, String> {
        Err("secret store error".to_string())
    }
}

#[tokio::test]
async fn security_review_regressions() {
    // M1: Raw backend errors never leak to MCP callers.
    let cfg = base_config(vec![allow_all_rule("allow-all")]);
    let drain = DrainController::new(Duration::from_secs(1), Duration::from_secs(1), 5);
    let server = McpServer::new(&cfg, Arc::new(FailingBackend), drain.clone()).unwrap();
    let app = server.router();
    let resp = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            Some("secret-token-a"),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "gateway_status" }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = read_json(resp).await;
    assert_eq!(body["error"]["message"], "internal server error");
    assert!(!body.to_string().contains("postgres"));

    // N3: 401 includes WWW-Authenticate: Bearer.
    let unauth = app
        .clone()
        .oneshot(post_mcp(
            "gateway.test",
            None,
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
        ))
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unauth.headers().get("www-authenticate").unwrap(), "Bearer");

    // L2 & L3: strict IPv6/port host check and HTTP/2 :authority fallback/mismatch.
    for bad_host in ["[::1].evil.example", "[::1]:9999"] {
        let resp = app
            .clone()
            .oneshot(post_mcp(
                bad_host,
                Some("secret-token-a"),
                json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "host {bad_host}");
    }
    let h2_req = Request::builder()
        .method("POST")
        .uri("https://[::1]:8080/mcp")
        .header("content-type", "application/json")
        .header("authorization", "Bearer secret-token-a")
        .body(Body::from(
            serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})).unwrap(),
        ))
        .unwrap();
    let h2_resp = app.clone().oneshot(h2_req).await.unwrap();
    assert_eq!(h2_resp.status(), StatusCode::OK);

    let mismatch_req = Request::builder()
        .method("POST")
        .uri("https://gateway.test/mcp")
        .header("host", "[::1]:8080")
        .header("content-type", "application/json")
        .header("authorization", "Bearer secret-token-a")
        .body(Body::from(
            serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})).unwrap(),
        ))
        .unwrap();
    let mismatch_resp = app.oneshot(mismatch_req).await.unwrap();
    assert_eq!(mismatch_resp.status(), StatusCode::FORBIDDEN);

    // M2, L1, N1: config validation rejects malformed ACL rules, duplicate digests, and pod="none".
    let mut bad_wildcard = base_config(vec![AclRule {
        targets: vec!["app:*-secret".to_string()],
        ..allow_all_rule("bad-mid-wildcard")
    }]);
    assert!(bad_wildcard.validate().is_err());

    bad_wildcard.acl_rules[0].targets = vec![" app:secret".to_string()];
    assert!(bad_wildcard.validate().is_err());

    bad_wildcard.acl_rules[0].targets = vec!["*".to_string()];
    bad_wildcard.acl_rules[0].trust_zones = vec!["in-cluster-pod".to_string()];
    assert!(bad_wildcard.validate().is_err());

    bad_wildcard.acl_rules[0].trust_zones = vec!["*".to_string()];
    bad_wildcard.acl_rules[0].tools = vec!["gateway_get_app_polic".to_string()];
    assert!(bad_wildcard.validate().is_err());

    bad_wildcard.acl_rules[0].tools = vec!["*".to_string()];
    bad_wildcard.acl_rules[0].targets = vec!["unknown:foo".to_string()];
    assert!(bad_wildcard.validate().is_err());

    // L1: duplicate digest (case-insensitive) rejected.
    let mut dup_digest = base_config(vec![allow_all_rule("allow-all")]);
    dup_digest.tokens[1].token_sha256_hex = dup_digest.tokens[0].token_sha256_hex.to_uppercase();
    assert!(dup_digest.validate().is_err());

    // N1: reserved pod name "none" rejected.
    let mut reserved_pod = base_config(vec![allow_all_rule("allow-all")]);
    reserved_pod.tokens[0].principal.pod = Some("none".to_string());
    assert!(reserved_pod.validate().is_err());

    // L6: Deny gateway:* hides gateway_status from tools/list.
    let deny_gw = AclRule {
        id: "deny-gw".to_string(),
        effect: AclEffect::Deny,
        trust_zones: vec!["*".to_string()],
        orgs: vec!["*".to_string()],
        workspaces: vec!["*".to_string()],
        pods: vec!["*".to_string()],
        agents: vec!["*".to_string()],
        tools: vec!["gateway_status".to_string()],
        targets: vec!["gateway:*".to_string()],
    };
    let eval = gateway_mcp::AclEvaluator::new(vec![allow_all_rule("allow-all"), deny_gw]);
    assert!(!eval.can_see_tool(&cfg.tokens[0].principal, "gateway_status"));

    // L7: bracketed model suffixes such as claude-opus-5-6[1m] are valid.
    assert!(gateway_mcp::tools::validate_model_name("claude-opus-5-6[1m]").is_ok());
}
