use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Prefix for all generated per-app bearer tokens.
pub const APP_TOKEN_PREFIX: &str = "agw_";

/// Number of cryptographically random bytes in a generated app token.
pub const APP_TOKEN_RANDOM_BYTES: usize = 32;

/// Default overlap window (in seconds) when rotating an app token.
pub const DEFAULT_ROTATION_OVERLAP_SECS: u64 = 300;

/// Environment variable name holding the Admin API bearer token.
pub const ENV_GATEWAY_ADMIN_TOKEN: &str = "GATEWAY_ADMIN_TOKEN";

/// Plaintext per-app bearer token with strict `Debug` redaction.
#[derive(Clone)]
pub struct AppToken(String);

impl AppToken {
    /// Generates a new cryptographically random `agw_...` bearer token.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut bytes = [0u8; APP_TOKEN_RANDOM_BYTES];
        getrandom::getrandom(&mut bytes)?;
        let encoded = URL_SAFE_NO_PAD.encode(bytes);
        Ok(Self(format!("{APP_TOKEN_PREFIX}{encoded}")))
    }

    /// Wraps an existing raw token string.
    pub fn from_raw(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// Exposes the plaintext token for one-time response delivery or hashing.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Computes the SHA-256 hex digest of this token.
    pub fn hash(&self) -> TokenHash {
        hash_token(&self.0)
    }
}

impl fmt::Debug for AppToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppToken(\"[REDACTED]\")")
    }
}

/// SHA-256 hex digest of an app token with strict `Debug` redaction.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenHash(String);

impl TokenHash {
    pub fn from_hex(hex: impl Into<String>) -> Self {
        Self(hex.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenHash(\"[REDACTED]\")")
    }
}

/// Configured Admin API bearer token with strict `Debug` redaction.
#[derive(Clone)]
pub struct AdminToken(String);

impl AdminToken {
    pub fn new(raw: impl Into<String>) -> Option<Self> {
        let value = raw.into();
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(Self(trimmed.to_string()))
        }
    }

    pub fn from_env() -> Option<Self> {
        std::env::var(ENV_GATEWAY_ADMIN_TOKEN)
            .ok()
            .and_then(Self::new)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminToken(\"[REDACTED]\")")
    }
}

/// Outcome of verifying a caller bearer token against an app's stored hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenVerification {
    Invalid,
    MatchedCurrent,
    MatchedPrevious,
}

impl TokenVerification {
    pub fn is_valid(self) -> bool {
        !matches!(self, Self::Invalid)
    }
}

/// Outcome of verifying an Admin API bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminAuthResult {
    Authorized,
    Unauthorized,
    NotConfigured,
}

/// Computes the lowercase hex SHA-256 digest of a token string.
pub fn hash_token(token: &str) -> TokenHash {
    let digest = sha256_bytes(token.as_bytes());
    TokenHash(hex_encode(&digest))
}

/// Verifies a plaintext candidate token against a stored SHA-256 hex digest in constant time.
pub fn verify_token_hash(candidate: &str, expected_hash_hex: &str) -> bool {
    let candidate_hex = hex_encode(&sha256_bytes(candidate.as_bytes()));
    let expected = expected_hash_hex.trim().to_ascii_lowercase();
    let expected_bytes = expected.as_bytes();
    let candidate_bytes = candidate_hex.as_bytes();
    if expected_bytes.len() != candidate_bytes.len() {
        return false;
    }
    bool::from(candidate_bytes.ct_eq(expected_bytes))
}

/// Verifies a caller bearer token against an app's current and optional overlapping previous hash.
///
/// Both hashes are compared in constant time before deciding the outcome.
pub fn verify_app_token_hashes(
    candidate: &str,
    current_hash: &str,
    previous_hash: Option<&str>,
    previous_expires_at_unix: Option<i64>,
    now_unix: i64,
) -> TokenVerification {
    let matches_current = verify_token_hash(candidate, current_hash);
    let matches_previous = match previous_hash {
        Some(prev) => verify_token_hash(candidate, prev),
        None => false,
    };
    let previous_active = previous_expires_at_unix.is_some_and(|exp| exp > now_unix);

    if matches_current {
        TokenVerification::MatchedCurrent
    } else if matches_previous && previous_active {
        TokenVerification::MatchedPrevious
    } else {
        TokenVerification::Invalid
    }
}

/// Verifies an Admin API bearer token against `GATEWAY_ADMIN_TOKEN`.
///
/// Fails closed (`AdminAuthResult::NotConfigured`) when no admin token is configured.
/// Both values are hashed with SHA-256 prior to constant-time comparison to avoid leaking length.
pub fn verify_admin_token(
    provided: Option<&str>,
    configured: Option<&AdminToken>,
) -> AdminAuthResult {
    let Some(expected) = configured else {
        return AdminAuthResult::NotConfigured;
    };
    let expected_str = expected.expose().trim();
    if expected_str.is_empty() {
        return AdminAuthResult::NotConfigured;
    }
    let Some(candidate) = provided.map(str::trim).filter(|s| !s.is_empty()) else {
        return AdminAuthResult::Unauthorized;
    };

    let candidate_digest = sha256_bytes(candidate.as_bytes());
    let expected_digest = sha256_bytes(expected_str.as_bytes());
    if bool::from(candidate_digest.ct_eq(&expected_digest)) {
        AdminAuthResult::Authorized
    } else {
        AdminAuthResult::Unauthorized
    }
}

/// Fast shape check for `agw_` app bearer tokens before querying the store.
pub fn has_valid_app_token_shape(token: &str) -> bool {
    let Some(rest) = token.strip_prefix(APP_TOKEN_PREFIX) else {
        return false;
    };
    !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Extracts the bearer token from an HTTP `Authorization` header value.
pub fn parse_bearer_token(header_value: &str) -> Option<&str> {
    let trimmed = header_value.trim();
    let (scheme, token) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() || token.chars().any(char::is_whitespace) {
        return None;
    }
    Some(token)
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
