use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gateway_core::UpstreamConfig;

pub const DEFAULT_COOLDOWN_RATE_LIMIT: Duration = Duration::from_secs(30);
pub const DEFAULT_COOLDOWN_5XX: Duration = Duration::from_secs(15);
pub const DEFAULT_MIN_RETRY_AFTER: Duration = Duration::from_secs(1);
pub const DEFAULT_MAX_RETRY_AFTER: Duration = Duration::from_secs(300);
pub const DEFAULT_5XX_FAILURE_THRESHOLD: u32 = 3;
pub const DEFAULT_5XX_FAILURE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct CooldownPolicy {
    pub rate_limit_cooldown: Duration,
    pub server_error_cooldown: Duration,
    pub min_retry_after: Duration,
    pub max_retry_after: Duration,
    /// Number of 5xx failures within `server_error_window` required before cooling down an upstream.
    pub server_error_threshold: u32,
    pub server_error_window: Duration,
}

impl Default for CooldownPolicy {
    fn default() -> Self {
        Self {
            rate_limit_cooldown: DEFAULT_COOLDOWN_RATE_LIMIT,
            server_error_cooldown: DEFAULT_COOLDOWN_5XX,
            min_retry_after: DEFAULT_MIN_RETRY_AFTER,
            max_retry_after: DEFAULT_MAX_RETRY_AFTER,
            server_error_threshold: DEFAULT_5XX_FAILURE_THRESHOLD,
            server_error_window: DEFAULT_5XX_FAILURE_WINDOW,
        }
    }
}

/// Returns true when an HTTP status code triggers pre-stream cooldown and failover.
pub fn should_failover_status(status: u16) -> bool {
    status == 429 || status == 529 || (500..=599).contains(&status)
}

#[derive(Debug, Clone)]
struct CooldownEntry {
    until: Option<Instant>,
    failure_timestamps: Vec<Instant>,
    consecutive_failures: u32,
    last_status: u16,
}

/// Tracks per-upstream (5xx/529) and per-(upstream, model) (429) cooldown windows.
#[derive(Clone)]
pub struct CooldownTracker {
    policy: CooldownPolicy,
    entries: Arc<Mutex<BTreeMap<String, CooldownEntry>>>,
    rate_limit_entries: Arc<Mutex<BTreeMap<(String, String), CooldownEntry>>>,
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
            rate_limit_entries: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn policy(&self) -> &CooldownPolicy {
        &self.policy
    }

    pub fn is_cooling_down(&self, upstream_name: &str, now: Instant) -> bool {
        self.cooldown_remaining(upstream_name, now).is_some()
    }

    pub fn is_model_cooling_down(
        &self,
        upstream_name: &str,
        model: Option<&str>,
        now: Instant,
    ) -> bool {
        if self.cooldown_remaining(upstream_name, now).is_some() {
            return true;
        }
        let model_key = model.unwrap_or("*").trim().to_ascii_lowercase();
        let mut rl = self
            .rate_limit_entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (upstream_name.to_string(), model_key);
        if let Some(entry) = rl.get(&key) {
            if let Some(until) = entry.until {
                if until > now {
                    return true;
                }
            }
            rl.remove(&key);
        }
        false
    }

    pub fn cooldown_remaining(&self, upstream_name: &str, now: Instant) -> Option<Duration> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get(upstream_name) {
            // Entry without `until` only tracks sliding-window failure timestamps.
            let until = entry.until?;
            if until > now {
                return Some(until.duration_since(now));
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
        self.record_failure_for_model(upstream_name, None, status, retry_after_header, now)
    }

    pub fn record_failure_for_model(
        &self,
        upstream_name: &str,
        model: Option<&str>,
        status: u16,
        retry_after_header: Option<&str>,
        now: Instant,
    ) -> Duration {
        let cooldown = self.compute_cooldown(status, retry_after_header);

        // 429 cooldowns are keyed by (upstream_name, model) so a single model's
        // rate limit does not cool down the entire upstream for other models.
        if status == 429 {
            let model_key = model.unwrap_or("*").trim().to_ascii_lowercase();
            let mut rl = self
                .rate_limit_entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let entry = rl
                .entry((upstream_name.to_string(), model_key))
                .or_insert(CooldownEntry {
                    until: Some(now + cooldown),
                    failure_timestamps: Vec::new(),
                    consecutive_failures: 0,
                    last_status: status,
                });
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            entry.last_status = status;
            entry.until = Some(now + cooldown);
            return cooldown;
        }

        // 529 (overloaded) cools down immediately; generic 5xx requires
        // `server_error_threshold` failures inside `server_error_window`.
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = entries
            .entry(upstream_name.to_string())
            .or_insert(CooldownEntry {
                until: None,
                failure_timestamps: Vec::new(),
                consecutive_failures: 0,
                last_status: status,
            });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_status = status;

        if status == 529 || self.policy.server_error_threshold <= 1 {
            entry.until = Some(now + cooldown);
            return cooldown;
        }

        let window = self.policy.server_error_window;
        entry
            .failure_timestamps
            .retain(|ts| now.saturating_duration_since(*ts) <= window);
        entry.failure_timestamps.push(now);

        if entry.failure_timestamps.len() >= self.policy.server_error_threshold as usize {
            entry.until = Some(now + cooldown);
            cooldown
        } else {
            Duration::ZERO
        }
    }

    pub fn record_success(&self, upstream_name: &str) {
        self.record_success_for_model(upstream_name, None);
    }

    pub fn record_success_for_model(&self, upstream_name: &str, model: Option<&str>) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.remove(upstream_name);
        drop(entries);

        if let Some(m) = model {
            let model_key = m.trim().to_ascii_lowercase();
            let mut rl = self
                .rate_limit_entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            rl.remove(&(upstream_name.to_string(), model_key));
        }
    }

    pub fn select_candidates<'a>(
        &self,
        upstreams: &'a [&'a UpstreamConfig],
        now: Instant,
    ) -> Vec<&'a UpstreamConfig> {
        self.select_candidates_for_model(upstreams, None, now)
    }

    /// Selects healthy candidate upstreams for the given model.
    /// Never cools down the last remaining upstream in a candidate set so a single
    /// caller cannot DoS the entire pool by forcing errors on every candidate.
    pub fn select_candidates_for_model<'a>(
        &self,
        upstreams: &'a [&'a UpstreamConfig],
        model: Option<&str>,
        now: Instant,
    ) -> Vec<&'a UpstreamConfig> {
        let healthy: Vec<&'a UpstreamConfig> = upstreams
            .iter()
            .copied()
            .filter(|u| !self.is_model_cooling_down(&u.name, model, now))
            .collect();
        if healthy.is_empty() {
            // Never lock out every upstream in the candidate set; allow the last candidate
            // (or all candidates if multiple) to be probed so recovery is immediate.
            upstreams.to_vec()
        } else {
            healthy
        }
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
