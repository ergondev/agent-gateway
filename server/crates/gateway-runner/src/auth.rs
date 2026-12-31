//! Caller authentication for the lease API and the CONNECT proxy.

use axum::http::HeaderMap;
use chrono::Utc;
use gateway_core::{
    has_valid_app_token_shape, hash_token, verify_app_token_hashes, AttributionError,
    ModelPolicyMode, RequestAttribution, HEADER_GATEWAY_AGENT, HEADER_GATEWAY_ISSUE,
    HEADER_GATEWAY_PROJECT, HEADER_GATEWAY_SESSION,
};
use gateway_store::{AppTokenStore, StoreError};

/// Authenticated app identity and project attribution policy returned by [`authenticate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthenticatedCaller {
    pub app_name: String,
    pub default_project: Option<String>,
    pub require_explicit_project: bool,
}

/// Why a caller may not proceed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AuthError {
    #[error("missing or invalid app bearer token")]
    Unauthorized,
    #[error("this app token lacks the scope \"{0}\"")]
    MissingScope(String),
    #[error("application token is disabled")]
    Disabled,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Checks an app token and its scope, and returns the app identity and project attribution policy.
///
/// Scopes live in the app's `allowed_models` list and are only granted when `model_policy_mode` is
/// [`ModelPolicyMode::Allowlist`]. An empty list never grants access to a login or to the proxy,
/// and in [`ModelPolicyMode::Denylist`] mode `allowed_models` holds blocked models so it must
/// never grant runner scopes.
pub(crate) async fn authenticate(
    store: &dyn AppTokenStore,
    token: Option<&str>,
    scope: &str,
) -> Result<AuthenticatedCaller, AuthError> {
    let token = token
        .filter(|token| has_valid_app_token_shape(token))
        .ok_or(AuthError::Unauthorized)?;
    let record = store
        .lookup_by_token_hash(hash_token(token).as_str())
        .await?
        .ok_or(AuthError::Unauthorized)?;
    let verified = verify_app_token_hashes(
        token,
        record.current_token_hash.as_str(),
        record
            .previous_token_hash
            .as_ref()
            .map(|hash| hash.as_str()),
        record.previous_expires_at.map(|at| at.timestamp()),
        Utc::now().timestamp(),
    );
    if !verified.is_valid() {
        return Err(AuthError::Unauthorized);
    }
    if !record.enabled {
        return Err(AuthError::Disabled);
    }
    if record.model_policy_mode != ModelPolicyMode::Allowlist
        || !record.allowed_models.iter().any(|entry| entry == scope)
    {
        return Err(AuthError::MissingScope(scope.to_string()));
    }
    Ok(AuthenticatedCaller {
        app_name: record.app_name,
        default_project: record.default_project,
        require_explicit_project: record.require_explicit_project,
    })
}

fn single_utf8_header<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<Option<&'a str>, String> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(format!("duplicate header \"{name}\" is not allowed"));
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| format!("header \"{name}\" must be valid UTF-8"))
}

/// Resolves `x-gateway-project` against the authenticated caller's policy.
pub(crate) fn resolve_caller_project(
    caller: &AuthenticatedCaller,
    headers: &HeaderMap,
) -> Result<RequestAttribution, crate::api_error::ApiError> {
    let project = single_utf8_header(headers, HEADER_GATEWAY_PROJECT).map_err(|msg| {
        crate::api_error::ApiError::new(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_attribution",
            msg,
        )
    })?;
    let issue = single_utf8_header(headers, HEADER_GATEWAY_ISSUE).map_err(|msg| {
        crate::api_error::ApiError::new(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_attribution",
            msg,
        )
    })?;
    let agent = single_utf8_header(headers, HEADER_GATEWAY_AGENT).map_err(|msg| {
        crate::api_error::ApiError::new(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_attribution",
            msg,
        )
    })?;
    let session = single_utf8_header(headers, HEADER_GATEWAY_SESSION).map_err(|msg| {
        crate::api_error::ApiError::new(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_attribution",
            msg,
        )
    })?;

    let mut attribution =
        RequestAttribution::from_raw_headers(&caller.app_name, project, issue, agent, session)
            .map_err(|err| {
                crate::api_error::ApiError::new(
                    axum::http::StatusCode::BAD_REQUEST,
                    "invalid_attribution",
                    err.to_string(),
                )
            })?;

    attribution
        .resolve_project(
            caller.default_project.as_deref(),
            caller.require_explicit_project,
        )
        .map_err(|err| match err {
            AttributionError::MissingProjectAttribution => crate::api_error::ApiError::new(
                axum::http::StatusCode::BAD_REQUEST,
                "missing_project_attribution",
                format!(
                    "app \"{}\" requires the \"{HEADER_GATEWAY_PROJECT}\" header",
                    caller.app_name
                ),
            ),
            other => crate::api_error::ApiError::new(
                axum::http::StatusCode::BAD_REQUEST,
                "invalid_attribution",
                other.to_string(),
            ),
        })?;

    Ok(attribution)
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use gateway_core::AppToken;
    use gateway_store::{InMemoryStore, UpsertAppTokenRequest};

    use super::*;

    #[tokio::test]
    async fn denylist_entries_never_grant_runner_scopes() {
        let store = InMemoryStore::new();
        let token = AppToken::generate().unwrap();
        store
            .create_app(UpsertAppTokenRequest {
                app_name: "blocked-app".to_string(),
                new_token_hash: token.hash(),
                overlap_secs: 0,
                rotate: false,
                force: false,
                model_policy_mode: Some(ModelPolicyMode::Denylist),
                allowed_models: Some(vec![
                    "class-b-claude".to_string(),
                    "connect-proxy".to_string(),
                ]),
                daily_token_cap: None,
                daily_usd_micros_cap: None,
                default_project: None,
                require_explicit_project: None,
                enabled: Some(true),
                now: Utc::now(),
            })
            .await
            .unwrap();

        for scope in ["class-b-claude", "connect-proxy"] {
            let err = authenticate(&store, Some(token.expose()), scope)
                .await
                .expect_err("denylist entry must not grant scope");
            assert!(
                matches!(err, AuthError::MissingScope(ref s) if s == scope),
                "unexpected error for {scope}: {err:?}"
            );
        }
    }

    #[test]
    fn resolve_caller_project_enforces_strict_policy_and_fallbacks() {
        use axum::http::{HeaderValue, StatusCode};

        let strict_caller = AuthenticatedCaller {
            app_name: "strict-app".to_string(),
            default_project: Some("fallback-proj".to_string()),
            require_explicit_project: true,
        };

        let err = resolve_caller_project(&strict_caller, &HeaderMap::new())
            .expect_err("strict caller without header must fail");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "missing_project_attribution");

        let mut blank_headers = HeaderMap::new();
        blank_headers.insert(HEADER_GATEWAY_PROJECT, HeaderValue::from_static("   "));
        let err = resolve_caller_project(&strict_caller, &blank_headers)
            .expect_err("strict caller with blank header must fail");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "missing_project_attribution");

        let mut explicit_headers = HeaderMap::new();
        explicit_headers.insert(HEADER_GATEWAY_PROJECT, HeaderValue::from_static("proj-a"));
        let resolved = resolve_caller_project(&strict_caller, &explicit_headers)
            .expect("strict caller with explicit header should pass");
        assert_eq!(resolved.project.as_deref(), Some("proj-a"));

        let default_caller = AuthenticatedCaller {
            app_name: "default-app".to_string(),
            default_project: Some("default-proj".to_string()),
            require_explicit_project: false,
        };
        let resolved = resolve_caller_project(&default_caller, &HeaderMap::new())
            .expect("default_project fallback should pass");
        assert_eq!(resolved.project.as_deref(), Some("default-proj"));

        let resolved = resolve_caller_project(&default_caller, &explicit_headers)
            .expect("explicit header should override default_project");
        assert_eq!(resolved.project.as_deref(), Some("proj-a"));

        let app_caller = AuthenticatedCaller {
            app_name: "app-only".to_string(),
            default_project: None,
            require_explicit_project: false,
        };
        let resolved = resolve_caller_project(&app_caller, &HeaderMap::new())
            .expect("app_name fallback should pass");
        assert_eq!(resolved.project.as_deref(), Some("app-only"));
    }
}
