//! Built-in web console. It is a static page that calls the REST Admin API from the browser.

use axum::extract::Path;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;

const HTML: &str = "text/html; charset=utf-8";
const INDEX: &str = include_str!("../web/index.html");

/// Pages of the console. The page itself reads the path, so each one gets the same HTML.
const PAGES: [&str; 6] = ["overview", "accounts", "apps", "usage", "dry-run", "users"];

/// Lets the page load and call its own origin only.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                   connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub(crate) fn router<S: Clone + Send + Sync + 'static>(enabled: bool) -> Router<S> {
    if !enabled {
        // Explicit routes, so a catch-all route of the gateway can never pick up these paths.
        let off = any(|| async { StatusCode::NOT_FOUND });
        return Router::new()
            .route("/", off.clone())
            .route("/ui", off.clone())
            .route("/ui/", off.clone())
            .route("/ui/{*path}", off);
    }
    Router::new()
        .route("/", get(root_redirect))
        .route("/ui", get(|| async { asset(HTML, INDEX) }))
        .route("/ui/", get(|| async { asset(HTML, INDEX) }))
        .route("/ui/{*path}", get(serve))
}

async fn root_redirect() -> Response {
    (
        StatusCode::FOUND,
        [(LOCATION, "/ui/"), (CACHE_CONTROL, "no-store")],
    )
        .into_response()
}

async fn serve(Path(path): Path<String>) -> Response {
    match path.as_str() {
        "app.css" => asset("text/css; charset=utf-8", include_str!("../web/app.css")),
        "app.js" => asset(
            "text/javascript; charset=utf-8",
            include_str!("../web/app.js"),
        ),
        "icon.svg" => asset("image/svg+xml", include_str!("../web/icon.svg")),
        page if PAGES.contains(&page) => asset(HTML, INDEX),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (CONTENT_TYPE, content_type),
            (CACHE_CONTROL, "no-cache"),
            (CONTENT_SECURITY_POLICY, CSP),
            (REFERRER_POLICY, "no-referrer"),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}
