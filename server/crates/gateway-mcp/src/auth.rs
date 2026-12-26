use std::fmt;

use gateway_core::{McpPrincipal, McpRateLimitConfig, McpTokenRecord};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Principal and effective rate limit resolved after constant-time bearer verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub principal: McpPrincipal,
    pub rate_limit: McpRateLimitConfig,
}

struct CompiledToken {
    digest: [u8; 32],
    enabled: bool,
    principal: McpPrincipal,
    rate_limit: McpRateLimitConfig,
}

/// Verifies `Authorization: Bearer <token>` headers against configured SHA-256 token digests
/// using constant-time comparison. Never exposes plaintext tokens or digests in `Debug`.
pub struct TokenAuthenticator {
    tokens: Vec<CompiledToken>,
}

impl fmt::Debug for TokenAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenAuthenticator")
            .field("token_count", &self.tokens.len())
            .finish()
    }
}

impl TokenAuthenticator {
    pub fn new(
        records: &[McpTokenRecord],
        default_rate_limit: McpRateLimitConfig,
    ) -> Result<Self, String> {
        let mut tokens = Vec::with_capacity(records.len());
        for record in records {
            let decoded = hex::decode(&record.token_sha256_hex).map_err(|_| {
                format!(
                    "token \"{}\" has invalid SHA-256 hex digest",
                    record.token_id
                )
            })?;
            let digest: [u8; 32] = decoded.try_into().map_err(|_| {
                format!(
                    "token \"{}\" SHA-256 digest must be exactly 32 bytes",
                    record.token_id
                )
            })?;
            tokens.push(CompiledToken {
                digest,
                enabled: record.enabled,
                principal: record.principal.clone(),
                rate_limit: record.rate_limit.unwrap_or(default_rate_limit),
            });
        }
        Ok(Self { tokens })
    }

    /// Authenticates an `Authorization` header value.
    ///
    /// Scans all configured records in constant time without early exit so timing does not leak
    /// which token index matched.
    pub fn authenticate(&self, auth_header: Option<&str>) -> Option<AuthenticatedPrincipal> {
        let raw_token = extract_bearer_token(auth_header)?;
        let presented_digest: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();

        let mut matched_index: Option<usize> = None;
        for (idx, entry) in self.tokens.iter().enumerate() {
            let is_match = bool::from(presented_digest.ct_eq(&entry.digest));
            if is_match && entry.enabled {
                matched_index = Some(idx);
            }
        }

        let entry = &self.tokens[matched_index?];
        Some(AuthenticatedPrincipal {
            principal: entry.principal.clone(),
            rate_limit: entry.rate_limit,
        })
    }
}

/// Extracts a non-empty bearer token from an `Authorization` header value.
pub fn extract_bearer_token(header: Option<&str>) -> Option<&str> {
    let value = header?.trim();
    let (scheme, rest) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(token)
}
