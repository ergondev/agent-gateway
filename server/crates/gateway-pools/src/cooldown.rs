use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use crate::model::{limit_applies, AccountRef};

/// Why an account rests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// Too many requests in a short time (HTTP 429).
    RateLimited,
    /// A quota window is full.
    QuotaExhausted,
    /// The provider failed or is overloaded (HTTP 5xx).
    ServerError,
    /// The provider refused the credential (HTTP 401 or 403).
    Unauthorized,
}

impl FailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RateLimited => "rate_limited",
            Self::QuotaExhausted => "quota_exhausted",
            Self::ServerError => "server_error",
            Self::Unauthorized => "unauthorized",
        }
    }
}

/// A request that failed because of the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The account that served the request. A report for an account that was deleted since never
    /// touches a new one with the same id.
    pub account: AccountRef,
    /// The only model that the failure is about. `None` rests the whole account.
    pub model: Option<String>,
    pub kind: FailureKind,
    /// When the provider said to come back (`Retry-After`, or the reset time of the window).
    pub retry_at: Option<DateTime<Utc>>,
    /// When the request that failed was sent.
    pub sent_at: DateTime<Utc>,
}

impl Failure {
    /// True when the provider refused credentials that have been replaced since. The new ones may
    /// be fine, so the account needs no rest.
    pub(crate) fn is_about_old_credentials(&self, stored_at: Option<DateTime<Utc>>) -> bool {
        self.kind == FailureKind::Unauthorized && stored_at.is_some_and(|at| self.sent_at < at)
    }
}

/// Rest of an account, or of one model of an account, for one reason.
///
/// Every reason has a rest of its own. So a server error never ends or weakens a rest that the
/// provider asked for, and new credentials end only the rest of the old ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cooldown {
    pub model: Option<String>,
    pub reason: FailureKind,
    /// The account can serve again from this time.
    pub until: DateTime<Utc>,
    /// Failures in a row, without a success in between.
    pub failures: u32,
    pub last_failure_at: DateTime<Utc>,
}

impl Cooldown {
    pub(crate) fn applies_to(&self, model: Option<&str>) -> bool {
        limit_applies(self.model.as_deref(), model)
    }

    /// Failures that still count at `now`. One is forgiven for every `forgive_after` that passes
    /// after the rest, so an account that gets no traffic does not keep a bad name.
    pub fn failures_at(&self, now: DateTime<Utc>, forgive_after: Duration) -> u32 {
        let quiet_ms = (now - self.until).num_milliseconds();
        let period_ms = to_delta(forgive_after).num_milliseconds().max(1);
        let forgiven = u32::try_from((quiet_ms / period_ms).max(0)).unwrap_or(u32::MAX);
        self.failures.saturating_sub(forgiven)
    }

    /// True when nothing depends on this cooldown any more.
    pub(crate) fn is_forgiven(&self, now: DateTime<Utc>, policy: &CooldownPolicy) -> bool {
        self.failures_at(now, policy.forgive_after) == 0
    }
}

/// Rest that doubles with every failure in a row, from `base` to `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    pub base: Duration,
    pub max: Duration,
}

impl Backoff {
    pub const fn new(base: Duration, max: Duration) -> Self {
        Self { base, max }
    }

    /// Rest after `failures` failures in a row. Zero failures need no rest.
    pub fn delay(&self, failures: u32) -> Duration {
        match failures {
            0 => Duration::ZERO,
            n => self
                .base
                .saturating_mul(2u32.saturating_pow(n - 1))
                .min(self.max),
        }
    }
}

/// How long accounts rest after a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CooldownPolicy {
    pub rate_limited: Backoff,
    pub quota_exhausted: Backoff,
    pub server_error: Backoff,
    pub unauthorized: Backoff,
    /// Longest rest that a provider can ask for. A wrong header must not remove an account forever.
    pub max_provider_rest: Duration,
    /// See [`Cooldown::failures_at`].
    pub forgive_after: Duration,
}

impl Default for CooldownPolicy {
    fn default() -> Self {
        const MINUTE: u64 = 60;
        const fn secs(base: u64, max: u64) -> Backoff {
            Backoff::new(Duration::from_secs(base), Duration::from_secs(max))
        }
        Self {
            rate_limited: secs(15, 10 * MINUTE),
            quota_exhausted: secs(MINUTE, 60 * MINUTE),
            server_error: secs(2, MINUTE),
            unauthorized: secs(10 * MINUTE, 60 * MINUTE),
            max_provider_rest: Duration::from_secs(31 * 24 * 60 * MINUTE),
            forgive_after: Duration::from_secs(5 * MINUTE),
        }
    }
}

impl CooldownPolicy {
    fn backoff(&self, kind: FailureKind) -> Backoff {
        match kind {
            FailureKind::RateLimited => self.rate_limited,
            FailureKind::QuotaExhausted => self.quota_exhausted,
            FailureKind::ServerError => self.server_error,
            FailureKind::Unauthorized => self.unauthorized,
        }
    }

    /// The cooldown after `failure`. `current` is the one that is stored now for the same account,
    /// model, and reason.
    ///
    /// - The time that the provider gave counts exactly for the first failure. For repeated
    ///   failures, the backoff also applies.
    /// - Requests that were sent before the rest ended are part of the same incident. They count
    ///   once, however many replicas report them.
    /// - A failure never makes a running rest shorter.
    pub fn after_failure(
        &self,
        current: Option<&Cooldown>,
        failure: &Failure,
        now: DateTime<Utc>,
    ) -> Cooldown {
        let failures = match current {
            Some(c) if failure.sent_at < c.until => c.failures.max(1),
            Some(c) => c.failures_at(now, self.forgive_after).saturating_add(1),
            None => 1,
        };
        let latest = add(now, self.max_provider_rest);
        let backoff = self.backoff(failure.kind);
        let until = match failure.retry_at.filter(|at| *at > now) {
            Some(at) => at.min(latest).max(add(now, backoff.delay(failures - 1))),
            None => add(now, backoff.delay(failures)),
        };
        Cooldown {
            model: failure.model.clone(),
            reason: failure.kind,
            until: current.map_or(until, |c| c.until.max(until)),
            failures,
            last_failure_at: current.map_or(now, |c| c.last_failure_at.max(now)),
        }
    }
}

pub(crate) fn to_delta(d: Duration) -> TimeDelta {
    TimeDelta::from_std(d).unwrap_or(TimeDelta::MAX)
}

pub(crate) fn add(at: DateTime<Utc>, d: Duration) -> DateTime<Utc> {
    at.checked_add_signed(to_delta(d))
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

#[cfg(test)]
mod tests {
    use gateway_core::{CredentialKind, ProviderKind};

    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).expect("test time")
    }

    fn failure(kind: FailureKind, sent: i64, retry_at: Option<i64>) -> Failure {
        Failure {
            account: AccountRef {
                id: "a".to_string(),
                uid: "1".to_string(),
                provider: ProviderKind::Anthropic,
                auth_class: CredentialKind::OAuth,
            },
            model: None,
            kind,
            retry_at: retry_at.map(at),
            sent_at: at(sent),
        }
    }

    #[test]
    fn backoff_doubles_up_to_the_maximum() {
        let b = Backoff::new(Duration::from_secs(15), Duration::from_secs(100));
        let secs: Vec<u64> = (0..6).map(|n| b.delay(n).as_secs()).collect();
        assert_eq!(secs, [0, 15, 30, 60, 100, 100]);
        assert_eq!(b.delay(u32::MAX), Duration::from_secs(100));
    }

    #[test]
    fn the_time_of_the_provider_counts_exactly_the_first_time() {
        let policy = CooldownPolicy::default();
        let first =
            policy.after_failure(None, &failure(FailureKind::RateLimited, 0, Some(3)), at(1));
        assert_eq!((first.until, first.failures), (at(3), 1));

        // The next request fails again after the rest: the backoff applies too.
        let second = policy.after_failure(
            Some(&first),
            &failure(FailureKind::RateLimited, 4, Some(6)),
            at(5),
        );
        assert_eq!((second.until, second.failures), (at(5 + 15), 2));

        // The provider asks for longer than the backoff.
        let third = policy.after_failure(
            Some(&second),
            &failure(FailureKind::RateLimited, 21, Some(9_000)),
            at(22),
        );
        assert_eq!((third.until, third.failures), (at(9_000), 3));
    }

    #[test]
    fn a_missing_past_or_absurd_time_uses_the_policy() {
        let policy = CooldownPolicy::default();
        for retry_at in [None, Some(-10), Some(1)] {
            let c =
                policy.after_failure(None, &failure(FailureKind::RateLimited, 0, retry_at), at(1));
            assert_eq!(c.until, at(1 + 15), "{retry_at:?}");
        }
        let mut absurd = failure(FailureKind::RateLimited, 0, None);
        absurd.retry_at = Some(DateTime::<Utc>::MAX_UTC);
        let c = policy.after_failure(None, &absurd, at(1));
        assert_eq!(c.until, add(at(1), policy.max_provider_rest));
    }

    #[test]
    fn one_incident_counts_once() {
        let policy = CooldownPolicy::default();
        let mut c = policy.after_failure(None, &failure(FailureKind::RateLimited, 0, None), at(1));
        for sent in [0, 1, 2, 15] {
            c = policy.after_failure(
                Some(&c),
                &failure(FailureKind::RateLimited, sent, None),
                at(3),
            );
        }
        assert_eq!(c.failures, 1);
        assert_eq!(c.until, at(3 + 15));

        let next = policy.after_failure(
            Some(&c),
            &failure(FailureKind::RateLimited, 18, None),
            at(19),
        );
        assert_eq!(
            next.failures, 2,
            "a request sent after the rest is a new failure"
        );
    }

    #[test]
    fn a_short_failure_does_not_cut_a_long_rest() {
        let policy = CooldownPolicy::default();
        let limited = |retry| failure(FailureKind::RateLimited, 0, Some(retry));
        let long = policy.after_failure(None, &limited(9_000), at(1));
        let after = policy.after_failure(Some(&long), &limited(5), at(2));
        assert_eq!((after.until, after.last_failure_at), (at(9_000), at(2)));
    }

    #[test]
    fn a_failure_always_counts() {
        let policy = CooldownPolicy::default();
        let empty = Cooldown {
            model: None,
            reason: FailureKind::RateLimited,
            until: at(10),
            failures: 0,
            last_failure_at: at(0),
        };
        for (sent, retry_at) in [(5, None), (5, Some(20)), (11, None), (11, Some(20))] {
            let failure = failure(FailureKind::RateLimited, sent, retry_at);
            let next = policy.after_failure(Some(&empty), &failure, at(12));
            assert_eq!(next.failures, 1);
            assert_eq!(next.until, at(retry_at.unwrap_or(12 + 15)));
        }
    }

    #[test]
    fn failures_are_forgiven_over_time() {
        let c = Cooldown {
            model: None,
            reason: FailureKind::RateLimited,
            until: at(100),
            failures: 3,
            last_failure_at: at(0),
        };
        let forgive = Duration::from_secs(60);
        for (now, expected) in [
            (0, 3),
            (100, 3),
            (159, 3),
            (160, 2),
            (220, 1),
            (280, 0),
            (99_999, 0),
        ] {
            assert_eq!(c.failures_at(at(now), forgive), expected, "at {now}");
        }
        assert_eq!(c.failures_at(DateTime::<Utc>::MAX_UTC, Duration::ZERO), 0);
        assert_eq!(c.failures_at(at(99_999), Duration::MAX), 3);
    }

    #[test]
    fn names_round_trip() {
        for kind in [
            FailureKind::RateLimited,
            FailureKind::QuotaExhausted,
            FailureKind::ServerError,
            FailureKind::Unauthorized,
        ] {
            assert_eq!(crate::model::from_name(kind.as_str()), Some(kind));
        }
    }
}
