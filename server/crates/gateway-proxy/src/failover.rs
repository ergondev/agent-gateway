use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use gateway_core::UpstreamConfig;

pub const DEFAULT_COOLDOWN_RATE_LIMIT: Duration = Duration::from_secs(30);
pub const DEFAULT_COOLDOWN_5XX: Duration = Duration::from_secs(15);
pub const DEFAULT_MIN_RETRY_AFTER: Duration = Duration::from_secs(1);
pub const DEFAULT_MAX_RETRY_AFTER: Duration = Duration::from_secs(300);
pub const DEFAULT_5XX_FAILURE_THRESHOLD: u32 = 3;
pub const DEFAULT_5XX_FAILURE_WINDOW: Duration = Duration::from_secs(60);

/// Callers choose the model names, so the number of entries needs a limit.
pub const MAX_COOLDOWN_ENTRIES: usize = 4096;
/// A longer model name shares one entry with the requests that have no model.
const MAX_MODEL_KEY_BYTES: usize = 256;

#[derive(Debug, Clone)]
pub struct CooldownPolicy {
    pub rate_limit_cooldown: Duration,
    pub server_error_cooldown: Duration,
    pub min_retry_after: Duration,
    pub max_retry_after: Duration,
    /// Number of failures within `server_error_window` before an upstream cools down.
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

/// Whether another upstream can try the request after this status.
///
/// An answer costs money, so this names each status and does not take all of 5xx. Cloudflare sends 521 to
/// 523, 525, 526 and 530 when it cannot reach the upstream. It sends 520 and 524, and proxies send 504,
/// when the upstream has the request already, and can still work on it.
pub fn should_failover_status(status: u16) -> bool {
    matches!(
        status,
        429 | 500 | 502 | 503 | 521..=523 | 525 | 526 | 529 | 530
    )
}

/// Who a failure counts for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    /// The upstream does not accept connections. A caller cannot cause that, so it counts for all apps.
    Connection,
    /// Server errors and timeouts. One app can cause them with its own requests, so they count only
    /// for that app.
    App(String),
    /// A rate limit. The apps share the upstream key, so it counts for all of them, but only for the
    /// model.
    Model(String),
}

impl Scope {
    fn model(model: Option<&str>) -> Self {
        let name = model
            .map(str::trim)
            .filter(|m| m.len() <= MAX_MODEL_KEY_BYTES);
        Self::Model(name.unwrap_or("*").to_ascii_lowercase())
    }
}

/// The upstream, and who the failures count for.
type Key = (String, Scope);

struct Entry {
    /// The failures of an upstream that has no pause yet.
    failures: Vec<Instant>,
    is_paused: bool,
    /// The entry has no effect after this time.
    expires: Instant,
}

/// The entries, with an index by expiry. All requests share one lock, so nothing here reads the whole
/// map.
#[derive(Default)]
struct Entries {
    by_key: BTreeMap<Key, Entry>,
    by_expiry: BTreeSet<(Instant, Key)>,
}

impl Entries {
    fn insert(&mut self, key: Key, entry: Entry) {
        self.by_expiry.insert((entry.expires, key.clone()));
        self.by_key.insert(key, entry);
    }

    fn remove(&mut self, key: Key) -> Option<Entry> {
        let entry = self.by_key.remove(&key)?;
        self.by_expiry.remove(&(entry.expires, key));
        Some(entry)
    }

    /// Removes the expired entries. Removes more, first the ones that expire next, until there are at
    /// most `max` entries.
    fn trim(&mut self, max: usize, now: Instant) {
        while let Some((expires, _)) = self.by_expiry.first() {
            if *expires > now && self.by_key.len() <= max {
                break;
            }
            if let Some((_, key)) = self.by_expiry.pop_first() {
                self.by_key.remove(&key);
            }
        }
    }
}

/// Remembers which upstreams need a pause.
#[derive(Clone)]
pub struct CooldownTracker {
    policy: CooldownPolicy,
    entries: Arc<Mutex<Entries>>,
}

impl Default for CooldownTracker {
    fn default() -> Self {
        Self::new(CooldownPolicy::default())
    }
}

/// The cooldowns that one app sees.
#[derive(Clone, Copy)]
pub struct AppCooldowns<'a> {
    tracker: &'a CooldownTracker,
    app: &'a str,
}

impl CooldownTracker {
    pub fn new(policy: CooldownPolicy) -> Self {
        Self {
            policy,
            entries: Arc::default(),
        }
    }

    pub fn for_app<'a>(&'a self, app: &'a str) -> AppCooldowns<'a> {
        AppCooldowns { tracker: self, app }
    }

    /// Number of remembered entries.
    pub fn len(&self) -> usize {
        self.entries().by_key.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_cooling_down(&self, upstream: &str, now: Instant) -> bool {
        self.is_model_cooling_down(upstream, None, now)
    }

    pub fn is_model_cooling_down(&self, upstream: &str, model: Option<&str>, now: Instant) -> bool {
        self.for_app("").is_cooling_down(upstream, model, now)
    }

    pub fn record_failure(
        &self,
        upstream: &str,
        status: u16,
        retry_after: Option<&str>,
        now: Instant,
    ) -> Duration {
        self.record_failure_for_model(upstream, None, status, retry_after, now)
    }

    pub fn record_failure_for_model(
        &self,
        upstream: &str,
        model: Option<&str>,
        status: u16,
        retry_after: Option<&str>,
        now: Instant,
    ) -> Duration {
        self.for_app("")
            .record_status(upstream, model, status, retry_after, now)
    }

    pub fn record_success(&self, upstream: &str) {
        self.for_app("").record_success(upstream, None);
    }

    pub fn select_candidates_for_model<'a>(
        &self,
        upstreams: &[&'a UpstreamConfig],
        model: Option<&str>,
        now: Instant,
    ) -> Vec<&'a UpstreamConfig> {
        self.for_app("").select(upstreams, model, now)
    }

    fn entries(&self) -> MutexGuard<'_, Entries> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn record(
        &self,
        upstream: &str,
        scope: Scope,
        threshold: u32,
        cooldown: Duration,
        now: Instant,
    ) -> Duration {
        let window = self.policy.server_error_window;
        let key = (upstream.to_string(), scope);
        let mut entries = self.entries();
        entries.trim(MAX_COOLDOWN_ENTRIES, now);
        let known = entries.remove(key.clone());
        entries.trim(MAX_COOLDOWN_ENTRIES - 1, now);

        let was_paused = known.as_ref().is_some_and(|entry| entry.is_paused);
        let mut failures = known.map(|entry| entry.failures).unwrap_or_default();
        failures.retain(|at| now.saturating_duration_since(*at) <= window);
        failures.push(now);
        let entry = if was_paused || failures.len() >= threshold as usize {
            Entry {
                failures: Vec::new(),
                is_paused: true,
                expires: now + cooldown,
            }
        } else {
            Entry {
                failures,
                is_paused: false,
                expires: now + window,
            }
        };
        let pause = if entry.is_paused {
            cooldown
        } else {
            Duration::ZERO
        };
        entries.insert(key, entry);
        pause
    }

    fn cooldown_for(&self, status: u16, retry_after: Option<&str>) -> Duration {
        if let Some(secs) = retry_after.and_then(|raw| raw.trim().parse::<u64>().ok()) {
            return Duration::from_secs(secs)
                .clamp(self.policy.min_retry_after, self.policy.max_retry_after);
        }
        if matches!(status, 429 | 529) {
            self.policy.rate_limit_cooldown
        } else {
            self.policy.server_error_cooldown
        }
    }
}

impl AppCooldowns<'_> {
    pub fn is_cooling_down(&self, upstream: &str, model: Option<&str>, now: Instant) -> bool {
        let scopes = [
            Scope::Connection,
            Scope::App(self.app.to_string()),
            Scope::model(model),
        ];
        let mut entries = self.tracker.entries();
        entries.trim(MAX_COOLDOWN_ENTRIES, now);
        scopes.into_iter().any(|scope| {
            entries
                .by_key
                .get(&(upstream.to_string(), scope))
                .is_some_and(|entry| entry.is_paused)
        })
    }

    /// Records a failed response, or a timeout as status 504. Returns how long the upstream pauses.
    pub fn record_status(
        &self,
        upstream: &str,
        model: Option<&str>,
        status: u16,
        retry_after: Option<&str>,
        now: Instant,
    ) -> Duration {
        let cooldown = self.tracker.cooldown_for(status, retry_after);
        let (scope, threshold) = match status {
            429 => (Scope::model(model), 1),
            529 => (Scope::App(self.app.to_string()), 1),
            _ => (
                Scope::App(self.app.to_string()),
                self.tracker.policy.server_error_threshold,
            ),
        };
        self.tracker
            .record(upstream, scope, threshold, cooldown, now)
    }

    /// Records that no connection to the upstream was possible.
    pub fn record_connect_failure(&self, upstream: &str, now: Instant) -> Duration {
        self.tracker.record(
            upstream,
            Scope::Connection,
            self.tracker.policy.server_error_threshold,
            self.tracker.policy.server_error_cooldown,
            now,
        )
    }

    pub fn record_success(&self, upstream: &str, model: Option<&str>) {
        let mut entries = self.tracker.entries();
        for scope in [
            Scope::Connection,
            Scope::App(self.app.to_string()),
            Scope::model(model),
        ] {
            entries.remove((upstream.to_string(), scope));
        }
    }

    /// The upstreams without a pause. When all of them pause, it returns all of them, so that errors
    /// can never empty the pool.
    pub fn select<'u>(
        &self,
        upstreams: &[&'u UpstreamConfig],
        model: Option<&str>,
        now: Instant,
    ) -> Vec<&'u UpstreamConfig> {
        let healthy: Vec<_> = upstreams
            .iter()
            .copied()
            .filter(|upstream| !self.is_cooling_down(&upstream.name, model, now))
            .collect();
        if healthy.is_empty() {
            upstreams.to_vec()
        } else {
            healthy
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UPSTREAM: &str = "u";

    #[test]
    fn server_errors_of_one_app_do_not_pause_the_upstream_for_others() {
        let tracker = CooldownTracker::default();
        let now = Instant::now();
        for status in [500, 503, 504] {
            tracker
                .for_app("noisy")
                .record_status(UPSTREAM, Some("m"), status, None, now);
        }
        tracker
            .for_app("busy")
            .record_status(UPSTREAM, Some("m"), 529, None, now);
        for (app, pauses) in [("noisy", true), ("busy", true), ("quiet", false)] {
            let cooldowns = tracker.for_app(app);
            assert_eq!(cooldowns.is_cooling_down(UPSTREAM, Some("m"), now), pauses);
        }
    }

    #[test]
    fn rate_limits_and_connection_failures_pause_the_upstream_for_all_apps() {
        let tracker = CooldownTracker::default();
        let now = Instant::now();
        tracker
            .for_app("a")
            .record_status(UPSTREAM, Some("M"), 429, None, now);
        let other = tracker.for_app("b");
        assert!(other.is_cooling_down(UPSTREAM, Some("m"), now));
        assert!(!other.is_cooling_down(UPSTREAM, Some("n"), now));

        for app in ["a", "b", "c"] {
            assert!(!other.is_cooling_down("down", None, now));
            tracker.for_app(app).record_connect_failure("down", now);
        }
        assert!(other.is_cooling_down("down", Some("n"), now));
    }

    #[test]
    fn expired_entries_go_away_and_the_number_of_entries_has_a_limit() {
        let tracker = CooldownTracker::default();
        let start = Instant::now();
        let fail = |model: &str, retry_after: &str, now: Instant| {
            tracker.record_failure_for_model(UPSTREAM, Some(model), 429, Some(retry_after), now);
        };
        fail("important", "300", start);
        for i in 0..MAX_COOLDOWN_ENTRIES * 2 {
            fail(&format!("random-{i}"), "10", start);
        }
        assert_eq!(tracker.len(), MAX_COOLDOWN_ENTRIES);
        // The entry that would end first makes room, so the long cooldown survives.
        assert!(tracker.is_model_cooling_down(UPSTREAM, Some("important"), start));

        let later = start + Duration::from_secs(20);
        assert!(!tracker.is_model_cooling_down(UPSTREAM, Some("random-9000"), later));
        fail("new", "10", later);
        assert_eq!(tracker.len(), 2);
    }

    #[test]
    fn a_long_model_name_is_not_kept() {
        let tracker = CooldownTracker::default();
        let now = Instant::now();
        for i in 0..10 {
            let name = format!("{i}{}", "a".repeat(1024 * 1024));
            tracker.record_failure_for_model(UPSTREAM, Some(&name), 429, None, now);
            assert!(tracker.is_model_cooling_down(UPSTREAM, Some(&name), now));
        }
        assert_eq!(tracker.len(), 1);
        assert!(!tracker.is_model_cooling_down(UPSTREAM, Some("m"), now));
    }
}
