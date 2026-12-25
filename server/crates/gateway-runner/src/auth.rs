//! Caller authentication for the lease API and the CONNECT proxy.

use chrono::Utc;
use gateway_core::{has_valid_app_token_shape, hash_token, verify_app_token_hashes};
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
/// Scopes live in the app's `allowed_models` list. An empty list means "every model" for model
/// calls, but it never grants access to a login or to the proxy.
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
    if !record.allowed_models.iter().any(|entry| entry == scope) {
        return Err(AuthError::MissingScope(scope.to_string()));
    }
    Ok(record.app_name)
}
