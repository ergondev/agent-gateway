use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gateway_core::UpstreamConfig;

pub const DEFAULT_COOLDOWN_RATE_LIMIT: Duration = Duration::from_secs(30);
pub const DEFAULT_COOLDOWN_5XX: Duration = Duration::from_secs(15);
pub const DEFAULT_MIN_RETRY_AFTER: Duration = Duration::from_secs(1);
pub const DEFAULT_MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
pub struct CooldownPolicy {
    pub rate_limit_cooldown: Duration,
    pub server_error_cooldown: Duration,
    pub min_retry_after: Duration,
    pub max_retry_after: Duration,
}

impl Default for CooldownPolicy {
    fn default() -> Self {
        Self {
            rate_limit_cooldown: DEFAULT_COOLDOWN_RATE_LIMIT,
            server_error_cooldown: DEFAULT_COOLDOWN_5XX,
            min_retry_after: DEFAULT_MIN_RETRY_AFTER,
            max_retry_after: DEFAULT_MAX_RETRY_AFTER,
        }
    }
}

/// Returns true when an HTTP status code triggers pre-stream cooldown and failover.
pub fn should_failover_status(status: u16) -> bool {
    status == 429 || status == 529 || (500..=599).contains(&status)
}

#[derive(Debug, Clone)]
struct CooldownEntry {
    until: Instant,
    consecutive_failures: u32,
    last_status: u16,
}

/// Tracks per-upstream cooldown windows after HTTP 429, 529, and 5xx failures.
#[derive(Clone)]
pub struct CooldownTracker {
    policy: CooldownPolicy,
    entries: Arc<Mutex<BTreeMap<String, CooldownEntry>>>,
}

impl Default for CooldownTracker {
    fn default() -> Self {
        Self::new(CooldownPolicy::default())
    }
}

impl CooldownTracker {
    pub fn new(policy: CooldownPolicy) -> Self {
        Self {
            policy,
            entries: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn policy(&self) -> &CooldownPolicy {
        &self.policy
    }

    pub fn is_cooling_down(&self, upstream_name: &str, now: Instant) -> bool {
        self.cooldown_remaining(upstream_name, now).is_some()
    }

    pub fn cooldown_remaining(&self, upstream_name: &str, now: Instant) -> Option<Duration> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get(upstream_name) {
            if entry.until > now {
                return Some(entry.until.duration_since(now));
            }
            entries.remove(upstream_name);
        }
        None
    }

    pub fn record_failure(
        &self,
        upstream_name: &str,
        status: u16,
        retry_after_header: Option<&str>,
        now: Instant,
    ) -> Duration {
        let cooldown = self.compute_cooldown(status, retry_after_header);
        let until = now + cooldown;

        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = entries
            .entry(upstream_name.to_string())
            .or_insert(CooldownEntry {
                until,
                consecutive_failures: 0,
                last_status: status,
            });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_status = status;
        entry.until = until;

        cooldown
    }

    pub fn record_success(&self, upstream_name: &str) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.remove(upstream_name);
    }

    pub fn select_candidates<'a>(
        &self,
        upstreams: &'a [&'a UpstreamConfig],
        now: Instant,
    ) -> Vec<&'a UpstreamConfig> {
        upstreams
            .iter()
            .copied()
            .filter(|u| !self.is_cooling_down(&u.name, now))
            .collect()
    }

    pub fn last_status(&self, upstream_name: &str) -> Option<u16> {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.get(upstream_name).map(|e| e.last_status)
    }

    fn compute_cooldown(&self, status: u16, retry_after_header: Option<&str>) -> Duration {
        if let Some(raw) = retry_after_header {
            if let Ok(secs) = raw.trim().parse::<u64>() {
                let requested = Duration::from_secs(secs);
                return requested.clamp(self.policy.min_retry_after, self.policy.max_retry_after);
            }
        }
        if status == 429 || status == 529 {
            self.policy.rate_limit_cooldown
        } else {
            self.policy.server_error_cooldown
        }
    }
}
