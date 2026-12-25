use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Utc};
use gateway_core::redact_secrets;
use tokio::sync::broadcast;

/// Events that a slow watcher may fall behind by before it misses some.
const EVENT_BUFFER: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolEventKind {
    PoolCreated,
    PoolUpdated,
    PoolDeleted,
    AccountCreated,
    AccountUpdated,
    AccountDeleted,
    AccountEnabled,
    AccountDisabled,
    CooldownStarted,
    CooldownCleared,
    RunawayTripped,
    RunawayReset,
}

/// One change to a pool, an account, or a runaway breaker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolEvent {
    /// Set by [`PoolEventBus::publish`].
    pub sequence: u64,
    pub occurred_at: DateTime<Utc>,
    pub kind: PoolEventKind,
    pub pool_name: Option<String>,
    pub account_id: Option<String>,
    pub scope_key: Option<String>,
    pub detail: String,
    /// End of a cooldown or of a tripped breaker.
    pub until: Option<DateTime<Utc>>,
}

impl PoolEvent {
    pub fn new(kind: PoolEventKind, detail: impl Into<String>) -> Self {
        Self {
            sequence: 0,
            occurred_at: Utc::now(),
            kind,
            pool_name: None,
            account_id: None,
            scope_key: None,
            detail: detail.into(),
            until: None,
        }
    }

    pub fn pool(mut self, name: impl Into<String>) -> Self {
        self.pool_name = Some(name.into());
        self
    }

    pub fn account(mut self, id: impl Into<String>) -> Self {
        self.account_id = Some(id.into());
        self
    }

    pub fn scope(mut self, key: impl Into<String>) -> Self {
        self.scope_key = Some(key.into());
        self
    }

    pub fn until(mut self, until: DateTime<Utc>) -> Self {
        self.until = Some(until);
        self
    }
}

/// Fan-out of live events to `WatchPoolEvents` streams. Clones share one bus.
///
/// The Admin API publishes the changes that it makes. The pool and metering backends publish the
/// changes that traffic causes: a cooldown that starts, or a breaker that trips.
#[derive(Clone)]
pub struct PoolEventBus {
    sender: broadcast::Sender<PoolEvent>,
    sequence: Arc<Mutex<u64>>,
}

impl Default for PoolEventBus {
    fn default() -> Self {
        Self {
            sender: broadcast::Sender::new(EVENT_BUFFER),
            sequence: Arc::default(),
        }
    }
}

impl PoolEventBus {
    pub fn publish(&self, mut event: PoolEvent) {
        // Provider error text can quote the request, so it can hold a credential.
        event.detail = redact_secrets(&event.detail, &[]);
        // The lock covers the send too, so watchers receive events in sequence order.
        let mut sequence = self.sequence.lock().unwrap_or_else(PoisonError::into_inner);
        *sequence += 1;
        event.sequence = *sequence;
        // An error only means that nobody watches now.
        let _ = self.sender.send(event);
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<PoolEvent> {
        self.sender.subscribe()
    }
}
