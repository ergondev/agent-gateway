//! Error answers shared by the lease API and the CONNECT proxy.

use axum::http::header::{PROXY_AUTHENTICATE, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use gateway_store::StoreError;
use serde::Serialize;

use crate::auth::AuthError;
use crate::error::ClassBError;

/// An error answer in the shape the other gateway routes use.
#[derive(Debug)]
pub(crate) struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    message: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(ErrorBody {
                error: self.code,
                message: self.message,
            }),
        )
            .into_response();
        let challenge = match self.status {
            StatusCode::UNAUTHORIZED => (WWW_AUTHENTICATE, "Bearer realm=\"class-b\""),
            StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
                (PROXY_AUTHENTICATE, "Basic realm=\"connect-proxy\"")
            }
            _ => return response,
        };
        response
            .headers_mut()
            .insert(challenge.0, HeaderValue::from_static(challenge.1));
        response
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        tracing::error!(error = %err, "Class B store failed");
        let (status, code) = match err {
            StoreError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            StoreError::InvalidInput(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            StoreError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable"),
            StoreError::Backend(_) => (StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        };
        Self::new(status, code, "the storage backend refused the request")
    }
}

impl From<AuthError> for ApiError {
    fn from(err: AuthError) -> Self {
        let message = err.to_string();
        match err {
            AuthError::Unauthorized => Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message),
            AuthError::MissingScope(_) => {
                Self::new(StatusCode::FORBIDDEN, "scope_required", message)
            }
            AuthError::Disabled => Self::new(StatusCode::FORBIDDEN, "app_disabled", message),
            AuthError::Store(err) => err.into(),
        }
    }
}

impl From<ClassBError> for ApiError {
    fn from(err: ClassBError) -> Self {
        let message = err.to_string();
        let (status, code) = match err {
            ClassBError::InvalidRequest(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            ClassBError::InvalidLogin(_) => (StatusCode::BAD_REQUEST, "invalid_login"),
            ClassBError::Guard(_) => (StatusCode::FORBIDDEN, "paid_api_key_forbidden"),
            ClassBError::LoginNotAccepted => (StatusCode::FORBIDDEN, "login_not_accepted"),
            ClassBError::AnotherAccount => (StatusCode::CONFLICT, "another_account"),
            ClassBError::NoLoginAvailable => {
                (StatusCode::SERVICE_UNAVAILABLE, "no_login_available")
            }
            ClassBError::LoginInUse => (StatusCode::CONFLICT, "login_in_use"),
            ClassBError::LeaseNotFound => (StatusCode::NOT_FOUND, "lease_not_found"),
            ClassBError::LeaseRevoked => (StatusCode::CONFLICT, "lease_revoked"),
            ClassBError::LeaseExpired => (StatusCode::CONFLICT, "lease_expired"),
            ClassBError::Store(err) => return err.into(),
            ClassBError::Crypto(err) => {
                tracing::error!(error = %err, "Class B encryption failed");
                return Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "custody_error",
                    "the stored login cannot be used",
                );
            }
        };
        Self::new(status, code, message)
    }
}
