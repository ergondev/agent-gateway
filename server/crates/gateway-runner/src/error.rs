use gateway_core::GuardError;
use gateway_store::StoreError;

use crate::crypto::CryptoError;

/// Failures of Class B custody and leases. No message holds a login or a token.
#[derive(Debug, thiserror::Error)]
pub enum ClassBError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("invalid login file: {0}")]
    InvalidLogin(&'static str),
    #[error(transparent)]
    Guard(#[from] GuardError),
    #[error("no login is available for this engine")]
    NoLoginAvailable,
    #[error("this login has an active lease")]
    LoginInUse,
    #[error("lease not found")]
    LeaseNotFound,
    #[error("lease was revoked")]
    LeaseRevoked,
    #[error("lease has expired")]
    LeaseExpired,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl ClassBError {
    /// True when the lease is gone for good, so the holder must stop its CLI at once.
    pub fn is_lease_lost(&self) -> bool {
        matches!(
            self,
            Self::LeaseNotFound | Self::LeaseRevoked | Self::LeaseExpired
        )
    }
}
