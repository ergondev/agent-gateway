use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_store::StoreError;

use crate::hash::{digest, hex};

/// Key of a session in the shared store.
///
/// It is a digest, because a session id can hold a user name. Pool and app are part of it, so two
/// apps that use the same session id never share a binding.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionKey(String);

impl SessionKey {
    pub fn new(pool: &str, app: &str, session: &str) -> Self {
        Self(hex(&digest(&[pool, app, session])))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionKey({}..)", &self.0[..8])
    }
}

/// The account that a session uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub account_id: String,
    pub expires_at: DateTime<Utc>,
}

/// Shared memory of which account a session uses.
#[async_trait]
pub trait AffinityStore: Send + Sync {
    /// The binding of a session, if it has not ended.
    async fn binding(
        &self,
        key: &SessionKey,
        now: DateTime<Utc>,
    ) -> Result<Option<Binding>, StoreError>;

    /// Binds a session if it is free, or if it is bound to `from` or already to the same account.
    ///
    /// Returns the binding that holds after the call. When another replica was faster, this is the
    /// binding of that replica.
    async fn bind(
        &self,
        key: &SessionKey,
        from: Option<&str>,
        to: &Binding,
        now: DateTime<Utc>,
    ) -> Result<Binding, StoreError>;

    /// Deletes bindings that have ended, and returns how many. Call it from time to time: sessions
    /// have no other end.
    async fn purge(&self, now: DateTime<Utc>) -> Result<u64, StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_do_not_collide_and_do_not_show_the_session() {
        let key = SessionKey::new("p", "app", "alice@example.com");
        assert_eq!(key, SessionKey::new("p", "app", "alice@example.com"));
        assert_ne!(key, SessionKey::new("p", "app2", "alice@example.com"));
        assert_ne!(
            SessionKey::new("ab", "c", "d"),
            SessionKey::new("a", "bc", "d")
        );
        assert_eq!(key.as_str().len(), 64);
        assert!(!format!("{key:?}{}", key.as_str()).contains("alice"));
    }
}
