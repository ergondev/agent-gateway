use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, WWW_AUTHENTICATE};
use axum::http::{Method, Request, StatusCode};
use chrono::{TimeDelta, Utc};
use gateway_admin::{AdminApi, BreakerRecord, LocalReplica, QuotaWindow, StoreAdminProvider};
use gateway_core::{verify_app_token_hashes, AdminToken, TokenVerification};
use gateway_store::{AppTokenStore, InMemoryStore};
use serde_json::{json, Value};

use crate::{ledger_row, logged, paid_account, request, send, text_body, Gateway, TOKEN};

const BAD: StatusCode = StatusCode::BAD_REQUEST;

// ---------------------------------------------------------------- Authentication

/// Method and path of every route in the OpenAPI document, with path parameters filled in.
async fn documented_routes(gateway: &Gateway) -> Vec<(Method, String)> {
    let document = gateway.get("/openapi.json").await;
    let mut routes = Vec::new();
    for (path, operations) in document["paths"].as_object().unwrap() {
        for method in operations.as_object().unwrap().keys() {
            let method = Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
            routes.push((
                method,
                path.replace("{name}", "x")
                    .replace("{id}", "x")
                    .replace("{direction}", "request"),
            ));
        }
    }
    routes
}

#[tokio::test]
async fn every_route_needs_the_admin_token() {
    let gateway = Gateway::new();
    let routes = documented_routes(&gateway).await;
    // Includes GET /v1/admin/efficiency/scores and POST /v1/admin/efficiency/outcomes.
    assert_eq!(routes.len(), 34);
    assert!(routes
        .iter()
        .any(|(m, p)| *m == Method::GET && p == "/v1/admin/efficiency/scores"));
    assert!(routes
        .iter()
        .any(|(m, p)| *m == Method::POST && p == "/v1/admin/efficiency/outcomes"));
    let headers = [
        None,
        Some(String::new()),
        Some("Bearer wrong".to_string()),
        Some(format!("Basic {TOKEN}")),
        Some(TOKEN.to_string()),
        Some(format!("Bearer {TOKEN}x")),
        Some(format!("Bearer {}", &TOKEN[1..])),
    ];
    for (method, path) in routes {
        for header in &headers {
            let mut request = request(method.clone(), &path);
            if let Some(value) = header {
                request
                    .headers_mut()
                    .insert(AUTHORIZATION, value.parse().unwrap());
            }
            let response = send(&gateway.router, request).await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {path} with {header:?}"
            );
            assert_eq!(
                response.headers()[WWW_AUTHENTICATE],
                "Bearer realm=\"admin\""
            );
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            assert!(!text_body(response).await.contains(TOKEN));
        }
    }
}

#[tokio::test]
async fn two_authorization_headers_are_refused() {
    let gateway = Gateway::new();
    let request = Request::get("/v1/admin/overview")
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(AUTHORIZATION, "Bearer other")
        .body(Body::empty())
        .unwrap();
    let response = send(&gateway.router, request).await;
    assert_eq!(response.status(), BAD);
}

#[tokio::test]
async fn a_gateway_without_a_token_fails_closed() {
    let gateway = Gateway::new();
    let router = AdminApi::new(gateway.provider.clone(), None).router::<()>();
    for (method, path) in documented_routes(&gateway).await {
        let mut request = request(method, &path);
        request
            .headers_mut()
            .insert(AUTHORIZATION, "Bearer anything".parse().unwrap());
        let response = send(&router, request).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
    }
}

#[tokio::test]
async fn logs_name_the_change_and_never_a_secret() {
    let gateway = Gateway::with_accounts().await;
    let app = gateway.ok("PUT", "/apps/bot", json!({})).await;
    let rotated = gateway
        .ok("PUT", "/apps/bot", json!({"rotate": true}))
        .await;
    let mut wrong = request(Method::GET, "/v1/admin/overview");
    wrong
        .headers_mut()
        .insert(AUTHORIZATION, "Bearer guessed-token".parse().unwrap());
    send(&gateway.router, wrong).await;

    let log = logged();
    assert!(log.contains("app.rotate") && log.contains("account.create"));
    let secrets = [
        TOKEN,
        "guessed-token",
        "sk-ant-api03",
        app["token"].as_str().unwrap(),
        rotated["token"].as_str().unwrap(),
    ];
    for secret in secrets {
        assert!(!log.contains(secret), "the log holds {secret}");
    }
}

// ---------------------------------------------------------------- OpenAPI

/// Calls `visit` with every object in a JSON tree.
fn walk(node: &Value, visit: &mut impl FnMut(&serde_json::Map<String, Value>)) {
    match node {
        Value::Object(map) => {
            visit(map);
            map.values().for_each(|child| walk(child, visit));
        }
        Value::Array(items) => items.iter().for_each(|child| walk(child, visit)),
        _ => {}
    }
}

#[tokio::test]
async fn the_openapi_document_is_complete() {
    let document = Gateway::new().get("/openapi.json").await;
    assert!(document["openapi"].as_str().unwrap().starts_with("3.1."));
    assert_eq!(document["security"], json!([{"adminBearer": []}]));
    let scheme = &document["components"]["securitySchemes"]["adminBearer"];
    assert_eq!(
        (&scheme["type"], &scheme["scheme"]),
        (&json!("http"), &json!("bearer"))
    );

    let schemas = document["components"]["schemas"].as_object().unwrap();
    let mut used = BTreeSet::new();
    walk(&document, &mut |node| {
        if let Some(target) = node.get("$ref").and_then(Value::as_str) {
            let name = target.strip_prefix("#/components/schemas/").unwrap();
            assert!(schemas.contains_key(name), "{target} leads nowhere");
            used.insert(name.to_string());
        }
    });
    let defined: BTreeSet<String> = schemas.keys().cloned().collect();
    assert_eq!(used, defined, "every schema has a use");

    let mut operations = BTreeSet::new();
    for (path, methods) in document["paths"].as_object().unwrap() {
        for operation in methods.as_object().unwrap().values() {
            let id = operation["operationId"].as_str().unwrap();
            assert!(operations.insert(id), "{id} is not unique");
            assert!(operation["summary"].is_string(), "{id} has no summary");
            assert!(operation["responses"]["401"].is_object(), "{id}");
            let declared = operation["parameters"].as_array().map_or(0, |parameters| {
                parameters.iter().filter(|p| p["in"] == "path").count()
            });
            assert_eq!(declared, path.matches('{').count(), "{id}");
        }
    }
}

#[tokio::test]
async fn api_keys_are_write_only_in_the_contract() {
    let document = Gateway::new().get("/openapi.json").await;
    let schemas = &document["components"]["schemas"];
    for name in ["CreateAccount", "UpdateAccount"] {
        let key = &schemas[name]["properties"]["api_key"];
        assert_eq!(key["writeOnly"], true, "{name}");
        assert_eq!(key["format"], "password", "{name}");
    }
    assert!(!schemas["AccountRecord"].to_string().contains("api_key\":"));
}

// ---------------------------------------------------------------- Overview

#[tokio::test]
async fn the_overview_sums_up_the_gateway() {
    let gateway = Gateway::with_accounts().await;
    gateway.ok("PUT", "/apps/bot", json!({})).await;
    gateway
        .ok("PUT", "/apps/bot", json!({"rotate": true}))
        .await;
    gateway
        .ok("PUT", "/apps/off", json!({"enabled": false}))
        .await;
    let mut row = ledger_row("bot", "m", 2_500, "2026-01-01T00:00:00Z");
    gateway.provider.usage.record(row.clone());
    row.occurred_at = Utc::now();
    gateway.provider.usage.record(row);
    gateway.provider.runaway.record(tripped("app:bot", "bot"));

    let overview = gateway.get("/overview").await;
    assert_eq!(overview["status"], "ok");
    assert_eq!(overview["status_reasons"], json!([]));
    assert_eq!(overview["replicas"]["scope"], "local");
    assert_eq!(overview["replicas"]["items"][0]["id"], "replica-1");
    assert_eq!(overview["accounts"]["available"], 2);
    assert_eq!(overview["pools"]["healthy"], 1);
    assert_eq!(
        overview["apps"],
        json!({"total": 2, "enabled": 1, "rotating": 1})
    );
    assert_eq!(
        overview["today"]["totals"]["cost_usd_micros"], 2_500,
        "today only"
    );
    assert_eq!(overview["runaway"], json!({"tracked": 1, "tripped": 1}));

    for id in ["first", "second"] {
        gateway
            .ok("PUT", &format!("/accounts/{id}"), json!({"enabled": false}))
            .await;
    }
    let overview = gateway.get("/overview").await;
    assert_eq!(overview["status"], "degraded");
    assert!(overview["status_reasons"][0]
        .as_str()
        .unwrap()
        .contains("main"));

    gateway.drain.begin_readiness_drain();
    let overview = gateway.get("/overview").await;
    assert_eq!(overview["status"], "draining");
    assert_eq!(overview["replicas"]["draining"], 1);
}

#[tokio::test]
async fn a_gateway_with_only_a_store_says_what_it_cannot_do() {
    let gateway = Gateway::new();
    let store = Arc::new(InMemoryStore::new());
    let replica = LocalReplica::new("replica-1", gateway.drain.clone());
    let provider = StoreAdminProvider::new(store.clone(), store, replica);
    let gateway = Gateway {
        router: AdminApi::new(Arc::new(provider), AdminToken::new(TOKEN)).router(),
        ..gateway
    };

    let overview = gateway.get("/overview").await;
    assert_eq!(overview["status"], "ok");
    assert_eq!(
        (&overview["pools"], &overview["runaway"]),
        (&Value::Null, &Value::Null)
    );
    assert_eq!(overview["today"]["totals"]["requests"], 0);
    let unsupported = [
        "/pools",
        "/accounts",
        "/runaway",
        "/usage/ledger",
        "/usage/summary?group_by=model",
        "/usage/summary?provider=anthropic",
    ];
    for path in unsupported {
        let code = gateway
            .refused("GET", path, Value::Null, StatusCode::NOT_IMPLEMENTED)
            .await;
        assert_eq!(code, "not_supported", "{path}");
    }
    gateway.ok("PUT", "/apps/bot", json!({})).await;
    assert_eq!(gateway.get("/apps").await["apps"][0]["app_name"], "bot");
}

// ---------------------------------------------------------------- Pools and accounts

#[tokio::test]
async fn a_pool_lives_through_its_changes() {
    let gateway = Gateway::new();
    let (status, pool) = gateway
        .call(
            "POST",
            "/pools",
            json!({"name": "main", "provider": "anthropic", "reserve_threshold_pct": 80}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        (&pool["status"], &pool["strategy"]),
        (&json!("empty"), &json!("priority"))
    );

    let pool = gateway
        .ok("PUT", "/pools/main", json!({"strategy": "round_robin"}))
        .await;
    assert_eq!(
        pool["reserve_threshold_pct"], 80,
        "a field that is not sent stays"
    );
    let pool = gateway
        .ok("PUT", "/pools/main", json!({"reserve_threshold_pct": null}))
        .await;
    assert_eq!(
        (&pool["reserve_threshold_pct"], &pool["strategy"]),
        (&Value::Null, &json!("round_robin"))
    );
    let pool = gateway
        .ok("PUT", "/pools/main", json!({"enabled": false}))
        .await;
    assert_eq!(pool["status"], "disabled");

    gateway
        .ok("POST", "/accounts", paid_account("first", "main", 0))
        .await;
    let conflict = StatusCode::CONFLICT;
    assert_eq!(
        gateway
            .refused("DELETE", "/pools/main", Value::Null, conflict)
            .await,
        "conflict"
    );
    gateway.ok("DELETE", "/accounts/first", Value::Null).await;
    let (status, _) = gateway.call("DELETE", "/pools/main", Value::Null).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(gateway.get("/pools").await["pools"], json!([]));
}

#[tokio::test]
async fn an_account_lives_through_its_changes() {
    let gateway = Gateway::with_accounts().await;
    let account = gateway.get("/accounts/first").await;
    assert_eq!(
        (&account["status"], &account["auth_class"]),
        (&json!("available"), &json!("class_a"))
    );
    assert_eq!(account["has_credentials"], true);
    assert!(!account.to_string().contains("sk-ant"));

    gateway
        .ok(
            "POST",
            "/pools",
            json!({"name": "spare", "provider": "anthropic"}),
        )
        .await;
    let account = gateway
        .ok(
            "PUT",
            "/accounts/first",
            json!({"pool_name": "spare", "priority": 7, "enabled": false}),
        )
        .await;
    assert_eq!(
        (&account["pool_name"], &account["priority"]),
        (&json!("spare"), &json!(7))
    );
    assert_eq!(account["status"], "disabled");

    let ids = |answer: Value| -> Vec<String> {
        let accounts = answer["accounts"].as_array().unwrap().clone();
        accounts
            .iter()
            .map(|a| a["id"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(ids(gateway.get("/accounts?pool=main").await), ["second"]);
    assert_eq!(
        ids(gateway.get("/accounts?status=disabled").await),
        ["first"]
    );
    assert_eq!(ids(gateway.get("/accounts?provider=openai").await), [""; 0]);

    gateway.ok("DELETE", "/accounts/first", Value::Null).await;
    let gone = StatusCode::NOT_FOUND;
    for (method, path) in [
        ("GET", "/accounts/first"),
        ("PUT", "/accounts/first"),
        ("DELETE", "/accounts/first"),
    ] {
        assert_eq!(
            gateway.refused(method, path, json!({}), gone).await,
            "not_found"
        );
    }

    let (status, body) = gateway
        .call("GET", "/accounts/marker-zzz", Value::Null)
        .await;
    assert_eq!(status, gone);
    assert_eq!(body["error"], "not_found");
    assert_eq!(body["message"], "account not found");
    assert!(!body.to_string().contains("marker-zzz"));
}

#[tokio::test]
async fn cooldowns_end_on_request() {
    let gateway = Gateway::with_accounts().await;
    let until = Utc::now() + TimeDelta::minutes(5);
    for id in ["first", "second"] {
        let reason = "429 for key sk-ant-api03-abcdefghijklmnopqrstuvwxyz";
        gateway
            .provider
            .pools
            .start_cooldown(id, until, reason)
            .unwrap();
    }
    let account = gateway.get("/accounts/first").await;
    assert_eq!(account["status"], "cooling_down");
    assert!(!account["cooldown_reason"]
        .as_str()
        .unwrap()
        .contains("abcdefghij"));
    let pool = gateway.get("/pools/main").await;
    assert_eq!(pool["status"], "exhausted");
    assert!(pool["next_available_at"].is_string());

    let reset = gateway
        .ok("POST", "/accounts/first/cooldown-reset", Value::Null)
        .await;
    assert_eq!(reset["reset_accounts"], json!(["first"]));
    let reset = gateway
        .ok("POST", "/pools/main/cooldown-reset", Value::Null)
        .await;
    assert_eq!(
        reset["reset_accounts"],
        json!(["second"]),
        "first is back already"
    );
    assert_eq!(gateway.get("/pools/main").await["status"], "healthy");
    let gone = StatusCode::NOT_FOUND;
    gateway
        .refused("POST", "/pools/nope/cooldown-reset", Value::Null, gone)
        .await;
}

#[tokio::test]
async fn bad_input_gets_a_clear_code() {
    let gateway = Gateway::with_accounts().await;
    gateway
        .ok(
            "POST",
            "/pools",
            json!({"name": "gpt", "provider": "openai"}),
        )
        .await;
    let account = |changes: Value| {
        let mut body = paid_account("new", "main", 0);
        body.as_object_mut()
            .unwrap()
            .extend(changes.as_object().unwrap().clone());
        body
    };
    let cases = [
        (
            "/pools",
            json!({"name": "../x", "provider": "openai"}),
            "invalid_name",
        ),
        (
            "/pools",
            json!({"name": "", "provider": "openai"}),
            "invalid_name",
        ),
        (
            "/pools",
            json!({"name": "a".repeat(129), "provider": "openai"}),
            "invalid_name",
        ),
        (
            "/pools",
            json!({"name": "x", "provider": "nobody"}),
            "invalid_provider",
        ),
        (
            "/pools",
            json!({"name": "x", "provider": "moonshot"}),
            "invalid_provider",
        ),
        (
            "/pools",
            json!({"name": "x", "provider": "openai", "strategy": "luck"}),
            "invalid_input",
        ),
        (
            "/pools",
            json!({"name": "x", "provider": "openai", "reserve_threshold_pct": 0}),
            "invalid_input",
        ),
        (
            "/pools",
            json!({"name": "x", "provider": "openai", "typo": 1}),
            "invalid_body",
        ),
        ("/pools", json!({"provider": "openai"}), "invalid_body"),
        ("/accounts", account(json!({"id": "a/b"})), "invalid_name"),
        (
            "/accounts",
            account(json!({"pool_name": "nope"})),
            "unknown_pool",
        ),
        (
            "/accounts",
            account(json!({"pool_name": "gpt"})),
            "provider_mismatch",
        ),
        (
            "/accounts",
            account(json!({"api_key": "  "})),
            "invalid_input",
        ),
        (
            "/accounts",
            account(json!({"track": "pigeon"})),
            "invalid_body",
        ),
        ("/dry-run/route", json!({"model": "m"}), "invalid_input"),
        (
            "/dry-run/route",
            json!({"model": " ", "provider": "openai"}),
            "invalid_input",
        ),
    ];
    for (path, body, code) in cases {
        assert_eq!(
            gateway.refused("POST", path, body.clone(), BAD).await,
            code,
            "{path} {body}"
        );
    }
    let conflict = StatusCode::CONFLICT;
    gateway
        .refused(
            "POST",
            "/pools",
            json!({"name": "gpt", "provider": "openai"}),
            conflict,
        )
        .await;
    gateway
        .refused(
            "POST",
            "/accounts",
            paid_account("first", "main", 0),
            conflict,
        )
        .await;
    // The sign of a far year needs an escape in a query.
    for time in [
        "since=%2B262142-01-01T00:00:00Z",
        "until=-262142-01-01T00:00:00Z",
        "until=0000-01-01T00:00:00Z",
    ] {
        for path in [
            "/usage/summary?group_by=day&",
            "/usage/summary?",
            "/usage/ledger?",
        ] {
            let path = format!("{path}{time}");
            let code = gateway.refused("GET", &path, Value::Null, BAD).await;
            assert_eq!(code, "invalid_input", "{path}");
        }
    }
    let code = gateway
        .refused("GET", "/accounts?colour=red", Value::Null, BAD)
        .await;
    assert_eq!(code, "invalid_query");
}

#[tokio::test]
async fn the_credential_guard_covers_accounts() {
    let gateway = Gateway::with_accounts().await;
    let account = |track: &str, kind: &str, key: Option<&str>| {
        let mut body = paid_account("new", "main", 0);
        body["track"] = json!(track);
        body["credential_kind"] = json!(kind);
        body["api_key"] = json!(key);
        body
    };
    let oauth_token = "sk-ant-oat01-0123456789abcdefghijklmnop";
    let refused = [
        account("direct_http", "oauth", None),
        account("direct_http", "api_key", Some(oauth_token)),
        account("oauth_official_sdk_cli", "api_key", None),
        account(
            "oauth_official_sdk_cli",
            "oauth",
            Some("sk-ant-api03-0123456789abcdef"),
        ),
        account("direct_http", "ai_cloud_sso", None),
    ];
    for body in refused {
        let (status, answer) = gateway.call("POST", "/accounts", body.clone()).await;
        assert_eq!(
            (status, &answer["error"]),
            (BAD, &json!("credential_guard")),
            "{body}"
        );
        assert!(!answer.to_string().contains("0123456789abcdef"), "{answer}");
    }
    let code = gateway
        .refused(
            "PUT",
            "/accounts/first",
            json!({"api_key": oauth_token}),
            BAD,
        )
        .await;
    assert_eq!(
        code, "credential_guard",
        "an update cannot go around the guard"
    );

    let login = gateway
        .ok(
            "POST",
            "/accounts",
            account("oauth_official_sdk_cli", "oauth", None),
        )
        .await;
    assert_eq!(
        (&login["auth_class"], &login["status"]),
        (&json!("class_b"), &json!("missing_credentials"))
    );
}

#[tokio::test]
async fn body_errors_do_not_repeat_a_credential() {
    let gateway = Gateway::with_accounts().await;
    let key = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789";
    for body in [
        json!({key: 1}),
        json!({"priority": key}),
        json!({"enabled": key}),
    ] {
        let (status, answer) = gateway.call("PUT", "/accounts/first", body).await;
        assert_eq!(status, BAD);
        assert!(!answer.to_string().contains("abcdefghij"), "{answer}");
    }
}

// ---------------------------------------------------------------- Apps

async fn check_token(gateway: &Gateway, token: &str) -> TokenVerification {
    let app = gateway
        .provider
        .apps
        .get_app_auth("bot")
        .await
        .unwrap()
        .unwrap();
    verify_app_token_hashes(
        token,
        app.current_token_hash.as_str(),
        app.previous_token_hash.as_ref().map(|hash| hash.as_str()),
        app.previous_expires_at.map(|at| at.timestamp()),
        Utc::now().timestamp(),
    )
}

#[tokio::test]
async fn a_rotation_keeps_the_old_token_for_the_overlap() {
    use TokenVerification::{Invalid, MatchedCurrent, MatchedPrevious};
    let gateway = Gateway::new();
    let (status, created) = gateway.call("PUT", "/apps/bot", json!({})).await;
    assert_eq!(status, StatusCode::CREATED);
    let token = |answer: &Value| answer["token"].as_str().unwrap().to_string();
    let first = token(&created);

    let rotated = gateway
        .ok(
            "PUT",
            "/apps/bot",
            json!({"rotate": true, "overlap_secs": 600}),
        )
        .await;
    let second = token(&rotated);
    assert_eq!(
        (&rotated["rotated"], &rotated["overlap_secs"]),
        (&json!(true), &json!(600))
    );
    assert_eq!(check_token(&gateway, &first).await, MatchedPrevious);
    assert_eq!(check_token(&gateway, &second).await, MatchedCurrent);

    let conflict = StatusCode::CONFLICT;
    gateway
        .refused("PUT", "/apps/bot", json!({"rotate": true}), conflict)
        .await;
    let forced = json!({"rotate": true, "force": true, "overlap_secs": 0});
    let third = token(&gateway.ok("PUT", "/apps/bot", forced).await);
    assert_eq!(check_token(&gateway, &first).await, Invalid);
    assert_eq!(check_token(&gateway, &second).await, Invalid, "no overlap");
    assert_eq!(check_token(&gateway, &third).await, MatchedCurrent);
}

#[tokio::test]
async fn app_policy_changes_keep_the_token() {
    let gateway = Gateway::new();
    let policy =
        json!({"allowed_models": ["m1"], "daily_token_cap": 10, "daily_usd_micros_cap": 20});
    let created = gateway.ok("PUT", "/apps/bot", policy).await;
    let changed = gateway
        .ok("PUT", "/apps/bot", json!({"daily_token_cap": null}))
        .await;
    assert_eq!(changed.get("token"), None);
    assert_eq!(
        (
            &changed["daily_token_cap"],
            &changed["daily_usd_micros_cap"]
        ),
        (&Value::Null, &json!(20))
    );
    assert_eq!(changed["allowed_models"], json!(["m1"]));
    let token = created["token"].as_str().unwrap();
    assert_eq!(
        check_token(&gateway, token).await,
        TokenVerification::MatchedCurrent
    );
    for path in ["/apps", "/apps/bot"] {
        assert!(!gateway.get(path).await.to_string().contains(token));
    }

    let codes = [
        ("/apps/bot", json!({"daily_token_cap": -1}), "invalid_body"),
        ("/apps/bot", json!({"unknown": 1}), "invalid_body"),
        ("/apps/.hidden", json!({}), "invalid_app_name"),
    ];
    for (path, body, code) in codes {
        assert_eq!(gateway.refused("PUT", path, body, BAD).await, code);
    }
    let revoked = gateway.ok("DELETE", "/apps/bot", Value::Null).await;
    assert_eq!(revoked, json!({"app_name": "bot", "revoked": true}));
    let gone = StatusCode::NOT_FOUND;
    gateway
        .refused("DELETE", "/apps/bot", Value::Null, gone)
        .await;
}

/// `gateway-server` serves these routes today, so clients rely on this exact form.
#[tokio::test]
async fn app_answers_keep_their_form() {
    let gateway = Gateway::new();
    let created = gateway.ok("PUT", "/apps/bot", Value::Null).await;
    let listed = gateway.get("/apps").await;
    let keys = |value: &Value| -> BTreeSet<String> {
        value.as_object().unwrap().keys().cloned().collect()
    };
    let app = [
        "allowed_models",
        "app_name",
        "created_at",
        "daily_token_cap",
        "daily_usd_micros_cap",
        "default_project",
        "enabled",
        "has_previous_token",
        "model_policy_mode",
        "previous_expires_at",
        "require_explicit_project",
        "updated_at",
    ];
    assert_eq!(keys(&listed["apps"][0]), app.map(String::from).into());
    let mut change: BTreeSet<String> = app.map(String::from).into();
    change.extend(["created", "overlap_secs", "rotated", "token"].map(String::from));
    assert_eq!(keys(&created), change);
}

#[tokio::test]
async fn create_only_rejects_existing_app_without_overwriting() {
    let gateway = Gateway::new();
    let (status, _) = gateway
        .call(
            "PUT",
            "/apps/bot",
            json!({
                "create_only": true,
                "allowed_models": ["gpt-5"],
                "daily_token_cap": 1000
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, err) = gateway
        .call(
            "PUT",
            "/apps/bot",
            json!({
                "create_only": true,
                "allowed_models": [],
                "daily_token_cap": null
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "conflict");

    let app = gateway.get("/apps/bot").await;
    assert_eq!(app["allowed_models"], json!(["gpt-5"]));
    assert_eq!(app["daily_token_cap"], json!(1000));
}

#[tokio::test]
async fn must_exist_rejects_deleted_app_without_reviving() {
    let gateway = Gateway::new();
    gateway
        .ok("PUT", "/apps/bot", json!({"create_only": true}))
        .await;
    gateway.ok("DELETE", "/apps/bot", Value::Null).await;

    for body in [
        json!({"must_exist": true, "rotate": true}),
        json!({"must_exist": true, "enabled": false}),
    ] {
        let (status, err) = gateway.call("PUT", "/apps/bot", body).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(err["error"], "not_found");
    }

    assert_eq!(gateway.get("/apps").await["apps"], json!([]));
}

#[tokio::test]
async fn validation_errors_do_not_echo_credentials() {
    let gateway = Gateway::new();
    let secret = "sk-ant-api03-supersecretvalue12345";
    let (status, err) = gateway
        .call(
            "POST",
            "/pools",
            json!({"name": "main", "provider": secret}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!err.to_string().contains(secret), "{err}");

    gateway
        .ok(
            "POST",
            "/pools",
            json!({"name": "main", "provider": "anthropic"}),
        )
        .await;
    let (status, err) = gateway
        .call(
            "POST",
            "/accounts",
            json!({
                "id": secret,
                "provider": "anthropic",
                "track": "direct_http",
                "credential_kind": "api_key",
                "pool_name": "main",
                "api_key": secret
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!err.to_string().contains(secret), "{err}");
}

// ---------------------------------------------------------------- Usage

async fn gateway_with_usage() -> Gateway {
    let gateway = Gateway::new();
    let rows = [
        ("bot", "large", 500, "2026-03-01T16:59:59Z"),
        ("bot", "small", 100, "2026-03-01T17:00:00Z"),
        ("bot", "small", 100, "2026-03-01T17:00:00Z"),
        ("web", "large", 300, "2026-03-02T09:00:00Z"),
        ("web", "small", 50, "2026-03-03T09:00:00Z"),
    ];
    for (app, model, cost, at) in rows {
        gateway
            .provider
            .usage
            .record(ledger_row(app, model, cost, at));
    }
    gateway
}

#[tokio::test]
async fn usage_adds_up_by_every_dimension() {
    let gateway = gateway_with_usage().await;
    let costs = |answer: &Value| -> Vec<(Value, i64)> {
        let groups = answer["groups"].as_array().unwrap().iter();
        groups
            .map(|g| {
                (
                    g["key"].clone(),
                    g["totals"]["cost_usd_micros"].as_i64().unwrap(),
                )
            })
            .collect()
    };
    let window = "since=2026-03-01T00:00:00Z&until=2026-03-04T00:00:00Z";
    let total = gateway.get(&format!("/usage/summary?{window}")).await;
    assert_eq!(
        (&total["groups"], &total["group_by"]),
        (&json!([]), &Value::Null)
    );
    assert_eq!(total["totals"]["cost_usd_micros"], 1050);
    assert_eq!(total["totals"]["total_tokens"], 600, "input plus output");

    let expected = BTreeMap::from([
        ("app", vec![(json!("bot"), 700), (json!("web"), 350)]),
        ("model", vec![(json!("large"), 800), (json!("small"), 250)]),
        ("issue", vec![(Value::Null, 1050)]),
        ("project", vec![(json!("shop"), 1050)]),
        ("agent", vec![(json!("reviewer"), 1050)]),
        ("provider", vec![(json!("anthropic"), 1050)]),
        ("account", vec![(json!("first"), 1050)]),
        ("modality", vec![(json!("text"), 1050)]),
        // 17:00 UTC is midnight in ICT.
        (
            "day",
            vec![
                (json!("2026-03-01"), 500),
                (json!("2026-03-02"), 500),
                (json!("2026-03-03"), 50),
            ],
        ),
    ]);
    for (dimension, groups) in expected {
        let answer = gateway
            .get(&format!("/usage/summary?{window}&group_by={dimension}"))
            .await;
        assert_eq!(costs(&answer), groups, "{dimension}");
        assert_eq!(answer["totals"], total["totals"], "{dimension}");
    }

    let answer = gateway
        .get(&format!("/usage/summary?{window}&app=bot&model=small"))
        .await;
    assert_eq!(answer["totals"]["requests"], 2);
    let day = "since=2026-03-01T17:00:00Z&until=2026-03-02T17:00:00Z";
    let answer = gateway.get(&format!("/usage/summary?{day}")).await;
    assert_eq!(
        answer["totals"]["requests"], 3,
        "the start counts and the end does not"
    );
    let empty = "/usage/summary?since=2026-03-02T00:00:00Z&until=2026-03-02T00:00:00Z";
    gateway.refused("GET", empty, Value::Null, BAD).await;
}

#[tokio::test]
async fn the_ledger_pages_through_every_row_once() {
    let gateway = gateway_with_usage().await;
    let window = "since=2026-03-01T00:00:00Z&until=2026-03-04T00:00:00Z";
    let mut seen = Vec::new();
    let mut path = format!("/usage/ledger?{window}&limit=2");
    loop {
        let page = gateway.get(&path).await;
        let rows = page["rows"].as_array().unwrap();
        assert!(rows.len() <= 2);
        seen.extend(rows.iter().map(|row| row["id"].as_i64().unwrap()));
        match page["next_cursor"].as_str() {
            Some(cursor) => path = format!("/usage/ledger?{window}&limit=2&cursor={cursor}"),
            None => break,
        }
    }
    assert_eq!(seen, [5, 4, 3, 2, 1], "newest first, also for equal times");
    let page = gateway
        .get(&format!("/usage/ledger?{window}&app=web&limit=2"))
        .await;
    assert_eq!(
        page["next_cursor"],
        Value::Null,
        "a full last page has no cursor"
    );

    for query in [
        "limit=0",
        "limit=501",
        "limit=x",
        "cursor=x",
        "cursor=1.2",
        "since=yesterday",
    ] {
        gateway
            .refused("GET", &format!("/usage/ledger?{query}"), Value::Null, BAD)
            .await;
    }
}

// ---------------------------------------------------------------- Runaway breakers

fn tripped(scope_key: &str, app: &str) -> BreakerRecord {
    let now = Utc::now();
    BreakerRecord {
        scope_key: scope_key.to_string(),
        app_name: Some(app.to_string()),
        tripped_until: Some(now + TimeDelta::minutes(5)),
        reason: Some("too many errors".to_string()),
        window_start: now,
        request_count: 9,
        token_count: 90,
        error_streak: 9,
        updated_at: now,
    }
}

#[tokio::test]
async fn a_tripped_breaker_can_be_reset() {
    let gateway = Gateway::new();
    let calm = BreakerRecord {
        tripped_until: Some(Utc::now() - TimeDelta::minutes(5)),
        ..tripped("app:a/session:1", "a")
    };
    gateway.provider.runaway.record(calm);
    gateway.provider.runaway.record(tripped("app:b", "b"));

    let all = gateway.get("/runaway").await;
    assert_eq!(
        all["breakers"][0]["scope_key"], "app:b",
        "tripped ones come first"
    );
    assert_eq!(all["breakers"][1]["tripped"], false, "its time is over");
    let open = gateway.get("/runaway?tripped=true").await;
    assert_eq!(open["breakers"].as_array().unwrap().len(), 1);

    gateway
        .ok("POST", "/runaway", json!({"scope_key": "app:b"}))
        .await;
    assert_eq!(
        gateway.get("/runaway?tripped=true").await["breakers"],
        json!([])
    );
    let gone = StatusCode::NOT_FOUND;
    gateway
        .refused("POST", "/runaway", json!({"scope_key": "app:b"}), gone)
        .await;
}

// ---------------------------------------------------------------- Dry run

#[tokio::test]
async fn a_dry_run_explains_the_route_and_changes_nothing() {
    let gateway = Gateway::with_accounts().await;
    let ask = json!({"model": "m", "provider": "anthropic"});
    let route = gateway.ok("POST", "/dry-run/route", ask.clone()).await;
    assert_eq!(route["outcome"], "routable");
    assert_eq!(route["selected"]["account_id"], "first");

    let until = Utc::now() + TimeDelta::minutes(5);
    gateway
        .provider
        .pools
        .start_cooldown("first", until, "429")
        .unwrap();
    let before = gateway.get("/accounts").await;
    let route = gateway.ok("POST", "/dry-run/route", ask.clone()).await;
    assert_eq!(route["selected"]["account_id"], "second");
    assert_eq!(
        route["candidates"][0]["skip_reasons"],
        json!(["cooling_down"])
    );
    assert_eq!(gateway.get("/accounts").await, before);

    let full = QuotaWindow {
        name: "day".to_string(),
        used_pct: 100.0,
        resets_at: Some(until),
    };
    gateway
        .provider
        .pools
        .record_use("second", Utc::now(), vec![full])
        .unwrap();
    let route = gateway.ok("POST", "/dry-run/route", ask).await;
    assert_eq!(
        (&route["outcome"], &route["selected"]),
        (&json!("no_capacity"), &Value::Null)
    );
    assert_eq!(
        route["candidates"][1]["skip_reasons"],
        json!(["quota_reserved"])
    );
}

#[tokio::test]
async fn a_dry_run_names_the_check_that_stops_the_request() {
    let gateway = Gateway::with_accounts().await;
    gateway
        .ok(
            "POST",
            "/pools",
            json!({"name": "off", "provider": "anthropic", "enabled": false}),
        )
        .await;
    for (name, policy) in [
        ("bot", json!({"allowed_models": ["m"]})),
        ("empty_allow", json!({})),
        (
            "allow_all",
            json!({"model_policy_mode": "denylist", "allowed_models": []}),
        ),
        (
            "deny_grok",
            json!({"model_policy_mode": "denylist", "allowed_models": ["grok-*"]}),
        ),
        ("off", json!({"enabled": false})),
        (
            "spent",
            json!({"model_policy_mode": "denylist", "daily_usd_micros_cap": 100}),
        ),
        (
            "busy",
            json!({"model_policy_mode": "denylist", "daily_token_cap": 120}),
        ),
        ("wild", json!({"model_policy_mode": "denylist"})),
    ] {
        gateway.ok("PUT", &format!("/apps/{name}"), policy).await;
    }
    for app in ["spent", "busy"] {
        let mut row = ledger_row(app, "m", 100, "2026-01-01T00:00:00Z");
        row.occurred_at = Utc::now();
        gateway.provider.usage.record(row);
    }
    gateway
        .provider
        .runaway
        .record(tripped("app:wild/session:7", "wild"));

    let cases = [
        (
            json!({"app_name": "bot", "model": "other", "provider": "anthropic"}),
            "model_allowlist",
        ),
        (
            json!({"app_name": "empty_allow", "model": "m", "provider": "anthropic"}),
            "model_allowlist",
        ),
        (
            json!({"app_name": "deny_grok", "model": "grok-3", "provider": "anthropic"}),
            "model_allowlist",
        ),
        (
            json!({"app_name": "off", "model": "m", "provider": "anthropic"}),
            "app",
        ),
        (
            json!({"app_name": "nobody", "model": "m", "provider": "anthropic"}),
            "app",
        ),
        (
            json!({"app_name": "wild", "model": "m", "provider": "anthropic", "session_id": "7"}),
            "runaway_guard",
        ),
        (
            json!({"app_name": "spent", "model": "m", "provider": "anthropic"}),
            "daily_caps",
        ),
        (
            json!({"app_name": "busy", "model": "m", "provider": "anthropic"}),
            "daily_caps",
        ),
        (json!({"model": "m", "pool_name": "off"}), "pool"),
        (
            json!({"model": "m", "pool_name": "nope", "provider": "anthropic"}),
            "pool",
        ),
        (
            json!({"model": "m", "pool_name": "main", "provider": "openai"}),
            "provider",
        ),
        (
            json!({"model": "kimi-k2", "provider": "anthropic"}),
            "provider",
        ),
        (json!({"model": "m", "provider": "nobody"}), "provider"),
    ];
    for (ask, check) in cases {
        let route = gateway.ok("POST", "/dry-run/route", ask.clone()).await;
        assert_eq!(
            (&route["outcome"], &route["selected"]),
            (&json!("rejected"), &Value::Null),
            "{ask}"
        );
        let failed = route["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["status"] == "fail");
        assert_eq!(failed.unwrap()["name"], check, "{ask}");
    }

    let ask = json!({"app_name": "bot", "model": "m", "pool_name": "main", "track": "oauth_official_sdk_cli"});
    let route = gateway.ok("POST", "/dry-run/route", ask).await;
    assert_eq!(route["outcome"], "no_capacity");
    assert_eq!(
        route["candidates"][0]["skip_reasons"],
        json!(["track_mismatch"])
    );
}

#[tokio::test]
async fn a_dry_run_applies_a_breaker_to_the_requests_that_it_covers() {
    let gateway = Gateway::with_accounts().await;
    gateway
        .ok(
            "PUT",
            "/apps/wild",
            json!({"model_policy_mode": "denylist"}),
        )
        .await;
    let outcome = async |session: Value| {
        let ask = json!({"app_name": "wild", "model": "m", "provider": "anthropic", "session_id": session});
        gateway.ok("POST", "/dry-run/route", ask).await["outcome"].clone()
    };
    let breaker = |scope_key| gateway.provider.runaway.record(tripped(scope_key, "wild"));

    breaker("app:wild/session:7");
    assert_eq!(outcome(json!("7")).await, "rejected");
    assert_eq!(outcome(json!("8")).await, "routable");
    assert_eq!(outcome(Value::Null).await, "routable");
    breaker("app:wild");
    assert_eq!(outcome(json!("8")).await, "rejected");
    assert_eq!(outcome(Value::Null).await, "rejected");
}
