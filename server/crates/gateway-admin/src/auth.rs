use gateway_core::{parse_bearer_token, verify_admin_token, AdminAuthResult, AdminToken};

/// Admin bearer check shared by the REST middleware and the gRPC interceptor.
#[derive(Debug, Clone, Default)]
pub(crate) struct AdminAuth {
    token: Option<AdminToken>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthFailure {
    DuplicateHeader,
    /// No admin token is set, so every call fails closed.
    NotConfigured,
    Unauthorized,
}

impl AuthFailure {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::DuplicateHeader => "duplicate Authorization headers are not allowed",
            Self::NotConfigured => {
                "admin API is disabled because GATEWAY_ADMIN_TOKEN is not configured"
            }
            Self::Unauthorized => "missing or invalid admin bearer token",
        }
    }
}

impl AdminAuth {
    pub(crate) fn new(token: Option<AdminToken>) -> Self {
        Self { token }
    }

    /// Checks every `Authorization` value of a request. `None` marks a value that is not text.
    ///
    /// `verify_admin_token` compares SHA-256 digests in constant time.
    pub(crate) fn check<'a>(
        &self,
        mut values: impl Iterator<Item = Option<&'a str>>,
    ) -> Result<(), AuthFailure> {
        let first = values.next();
        if values.next().is_some() {
            return Err(AuthFailure::DuplicateHeader);
        }
        let provided = first.flatten().and_then(parse_bearer_token);
        match verify_admin_token(provided, self.token.as_ref()) {
            AdminAuthResult::Authorized => Ok(()),
            AdminAuthResult::NotConfigured => Err(AuthFailure::NotConfigured),
            AdminAuthResult::Unauthorized => Err(AuthFailure::Unauthorized),
        }
    }
}
