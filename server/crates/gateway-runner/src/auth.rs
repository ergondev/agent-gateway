//! Caller authentication for the lease API and the CONNECT proxy.

use chrono::Utc;
use gateway_core::{
    has_valid_app_token_shape, hash_token, verify_app_token_hashes, ModelPolicyMode,
};
use gateway_store::{AppTokenStore, StoreError};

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

/// Checks an app token and its scope, and returns the app name.
///
/// Scopes live in the app's `allowed_models` list and are only granted when `model_policy_mode` is
/// [`ModelPolicyMode::Allowlist`]. An empty list never grants access to a login or to the proxy,
/// and in [`ModelPolicyMode::Denylist`] mode `allowed_models` holds blocked models so it must
/// never grant runner scopes.
pub(crate) async fn authenticate(
    store: &dyn AppTokenStore,
    token: Option<&str>,
    scope: &str,
) -> Result<String, AuthError> {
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
    Ok(record.app_name)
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
}
