//! Password hashing and verification using Argon2id with bounded concurrency.

use std::sync::Arc;

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use getrandom::getrandom;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

/// Minimum accepted password length in characters.
pub const MIN_PASSWORD_LEN: usize = 12;
/// Maximum accepted password length in characters.
pub const MAX_PASSWORD_LEN: usize = 128;
/// Default number of concurrent Argon2id hash/verify operations.
pub const DEFAULT_HASH_CONCURRENCY: usize = 4;

/// Static dummy Argon2id hash used to equalize response timing on unknown users.
/// Corresponds to an unguessable random string.
const DUMMY_PHC: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Errors produced by password hashing/verification.
#[derive(Debug, Clone, thiserror::Error)]
pub enum PasswordError {
    #[error("password length must be between {min} and {max} characters")]
    Length { min: usize, max: usize },
    #[error("password hashing failed")]
    Hash,
    #[error("too many concurrent password operations")]
    Busy,
}

/// Generate a cryptographically random URL-safe base64 token of `bytes` raw bytes.
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0_u8; bytes];
    getrandom(&mut buf).expect("OS CSPRNG unavailable");
    URL_SAFE_NO_PAD.encode(buf)
}

/// Compute lowercase hex SHA-256 digest of `input`.
pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest)
}

/// Constant-time string equality check.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    ab.ct_eq(bb).into()
}

/// Hash a password synchronously with Argon2id (OWASP default: 19 MiB, 2 passes, 1 lane).
pub fn hash_password(password: &str) -> Result<String, PasswordError> {
    let chars = password.chars().count();
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&chars) {
        return Err(PasswordError::Length {
            min: MIN_PASSWORD_LEN,
            max: MAX_PASSWORD_LEN,
        });
    }
    let mut salt_bytes = [0_u8; 16];
    getrandom(&mut salt_bytes).expect("OS CSPRNG unavailable");
    let salt = argon2::password_hash::SaltString::encode_b64(&salt_bytes)
        .map_err(|_| PasswordError::Hash)?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| PasswordError::Hash)
}

/// Verify a password synchronously against a PHC string in constant time.
/// Never matches malformed hashes or passwords longer than [`MAX_PASSWORD_LEN`].
pub fn verify_password(password: &str, phc: &str) -> bool {
    if password.chars().count() > MAX_PASSWORD_LEN {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Async password hasher/verifier guarded by a bounded semaphore so login floods cannot
/// exhaust CPU or memory.
#[derive(Clone)]
pub struct PasswordService {
    permits: Arc<Semaphore>,
}

impl Default for PasswordService {
    fn default() -> Self {
        Self::new(DEFAULT_HASH_CONCURRENCY)
    }
}

impl PasswordService {
    pub fn new(concurrency: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(concurrency.max(1))),
        }
    }

    pub async fn hash(&self, password: String) -> Result<String, PasswordError> {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| PasswordError::Hash)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hash_password(&password)
        })
        .await
        .map_err(|_| PasswordError::Hash)?
    }

    pub async fn verify(&self, password: String, phc: Option<String>) -> bool {
        let Ok(permit) = self.permits.clone().acquire_owned().await else {
            return false;
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match phc {
                Some(hash) => verify_password(&password, &hash),
                None => {
                    // Dummy verify so unknown usernames take similar CPU time as known users.
                    let _ = verify_password(&password, DUMMY_PHC);
                    false
                }
            }
        })
        .await
        .unwrap_or(false)
    }

    /// Bounded verification that fails fast with [`PasswordError::Busy`] when all concurrency
    /// slots are occupied, keeping the permit inside the blocking task even if the request is aborted.
    pub async fn verify_bounded(
        &self,
        password: String,
        phc: Option<String>,
    ) -> Result<bool, PasswordError> {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| PasswordError::Busy)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match phc {
                Some(hash) => verify_password(&password, &hash),
                None => {
                    let _ = verify_password(&password, DUMMY_PHC);
                    false
                }
            }
        })
        .await
        .map_err(|_| PasswordError::Hash)
    }
}
