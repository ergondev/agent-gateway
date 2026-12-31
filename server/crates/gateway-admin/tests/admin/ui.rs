use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::http::{Method, StatusCode};
use axum::routing::get;
use axum::Router;
use gateway_admin::AdminApi;
use gateway_core::{AdminToken, GatewayConfig};
use serde_json::json;

use crate::{request, send, text_body, Gateway, TOKEN};

const PATHS: [&str; 11] = [
    "/ui",
    "/ui/",
    "/ui/overview",
    "/ui/accounts",
    "/ui/apps",
    "/ui/usage",
    "/ui/dry-run",
    "/ui/users",
    "/ui/app.js",
    "/ui/app.css",
    "/ui/icon.svg",
];

fn console(enabled: bool) -> Router {
    AdminApi::new(Gateway::new().provider, AdminToken::new(TOKEN))
        .with_ui(enabled)
        .router()
}

async fn page(router: &Router, path: &str) -> String {
    let response = send(router, request(Method::GET, path)).await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    text_body(response).await
}

#[tokio::test]
async fn the_console_is_off_by_default() {
    assert!(!GatewayConfig::default().admin_ui_enabled);
    // The proxy of the gateway may own every other path. It must not see console paths.
    let gateway = Gateway::new()
        .router
        .route("/{*path}", get(|| async { "proxy" }));
    let off = console(false);
    for path in PATHS.into_iter().chain(["/ui/other", "/ui/a/b"]) {
        for method in [Method::GET, Method::HEAD, Method::POST] {
            for router in [&gateway, &off] {
                let response = send(router, request(method.clone(), path)).await;
                assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
                assert_eq!(text_body(response).await, "");
            }
        }
    }
}

#[tokio::test]
async fn the_console_serves_its_files_when_on() {
    let router = console(true);
    for path in PATHS {
        let response = send(&router, request(Method::GET, path)).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let headers = response.headers();
        let expected = match path.rsplit('.').next().unwrap() {
            "js" => "text/javascript; charset=utf-8",
            "css" => "text/css; charset=utf-8",
            "svg" => "image/svg+xml",
            _ => "text/html; charset=utf-8",
        };
        assert_eq!(headers[CONTENT_TYPE], expected, "{path}");
        let policy = headers[CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(policy.starts_with("default-src 'none'") && !policy.contains("unsafe"));
        assert!(policy.contains("frame-ancestors 'none'"));
    }
    for path in [
        "/ui/other",
        "/ui/../Cargo.toml",
        "/ui/%2e%2e/Cargo.toml",
        "/ui/app.js/x",
    ] {
        let response = send(&router, request(Method::GET, path)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn the_console_opens_without_a_token_and_the_api_does_not() {
    let router = console(true);
    page(&router, "/ui").await;
    let response = send(&router, request(Method::GET, "/v1/admin/overview")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_console_works_offline_and_builds_no_markup_from_data() {
    let router = console(true);
    for path in PATHS {
        let text = page(&router, path)
            .await
            .replace("http://www.w3.org/2000/svg", "");
        for outside in ["http://", "https://", "url(//", "src=\"//", "@import"] {
            assert!(!text.contains(outside), "{path} holds {outside}");
        }
        assert!(!text.contains(TOKEN), "{path}");
    }
    let script = page(&router, "/ui/app.js").await;
    for unsafe_call in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "localStorage",
    ] {
        assert!(!script.contains(unsafe_call), "app.js uses {unsafe_call}");
    }
    assert!(script.contains("sessionStorage"));
    // The content security policy blocks both.
    let html = page(&router, "/ui").await;
    assert!(!html.contains("style=") && !html.contains("<style") && !html.contains("<script>"));
}

/// Reads `const NAME = [ 'a', 'b' ]` from the script.
fn js_list(script: &str, name: &str) -> Vec<String> {
    let start = script.find(&format!("const {name} = [")).unwrap();
    let list = script[start..].split_once('[').unwrap().1;
    let quoted = list
        .split_once(']')
        .unwrap()
        .0
        .split('\'')
        .skip(1)
        .step_by(2);
    quoted.map(str::to_string).collect()
}

#[tokio::test]
async fn the_console_offers_providers_that_the_gateway_accepts() {
    let script = page(&console(true), "/ui/app.js").await;
    let providers = js_list(&script, "PROVIDERS");
    assert!(providers.len() > 10);
    let gateway = Gateway::new();
    for name in providers {
        let pool = gateway
            .ok("POST", "/pools", json!({"name": name, "provider": name}))
            .await;
        assert_eq!(
            pool["provider"],
            json!(name),
            "the console uses the canonical name"
        );
    }
}
