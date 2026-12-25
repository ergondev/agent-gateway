//! Rules that decide which account serves a request. No I/O, so every replica that sees the same
//! state makes the same choice.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_core::{CredentialKind, Track};
use serde::{Deserialize, Serialize};

use crate::cooldown::{to_delta, FailureKind};
use crate::hash::fraction;
use crate::model::{track_allows, AccountState, Pool, PoolState, Strategy};

/// An account that can serve always keeps this share, so it gets the chance to recover.
const MIN_HEALTH: f64 = 0.01;

/// A request that needs an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectRequest {
    pub pool: String,
    /// The app that sends the request. Sessions of different apps never mix.
    pub app: String,
    pub track: Track,
    pub model: Option<String>,
    /// `None` accepts every engine.
    pub engine: Option<String>,
    /// Tags that the account must have.
    pub tags: BTreeSet<String>,
    /// Requests of one session stay on one account.
    pub session: Option<String>,
    /// Spreads requests that have no session. Use a value that differs for every request.
    pub request_id: String,
    /// Accounts that already failed for this request.
    pub exclude: BTreeSet<String>,
}

impl SelectRequest {
    pub fn new(
        pool: impl Into<String>,
        app: impl Into<String>,
        track: Track,
        request_id: impl Into<String>,
    ) -> Self {
        Self {
            pool: pool.into(),
            app: app.into(),
            track,
            model: None,
            engine: None,
            tags: BTreeSet::new(),
            session: None,
            request_id: request_id.into(),
            exclude: BTreeSet::new(),
        }
    }
}

/// Why an account cannot serve a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// The account already failed for this request.
    Excluded,
    /// The pool that owns the account is disabled.
    PoolDisabled,
    Disabled,
    WrongProvider,
    WrongTrack,
    WrongEngine,
    MissingTag,
    NoCredentials,
    /// The login has ended, and only a new login helps.
    LoginEnded,
    /// The access token has ended, and the next refresh must wait.
    RefreshWaits,
    CoolingDown,
    /// Only the reserve of the quota is left.
    Reserved,
    /// This version of the gateway cannot read the account. See [`PoolState::unreadable`].
    Unreadable,
}

/// An account that cannot serve a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    pub account_id: String,
    pub reason: SkipReason,
    /// When the account can serve again, if time alone solves it.
    pub until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Candidate<'a> {
    pub state: &'a AccountState,
    /// From `MIN_HEALTH` to 1.
    pub health: f64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Rules {
    pub forgive_after: Duration,
    pub max_reading_age: Duration,
}

enum Verdict {
    Open,
    /// Rests only because of server errors.
    Resting,
    Shut(SkipReason, Option<DateTime<Utc>>),
}

/// Accounts that can serve `request`, and the reason for every account that cannot.
///
/// When `track_filter` is `None`, track checking is skipped (used by dry-run queries that do not
/// specify a track).
pub(crate) fn candidates_with_optional_track<'a>(
    pool: &'a PoolState,
    request: &SelectRequest,
    check_track: bool,
    rules: Rules,
    now: DateTime<Utc>,
) -> (Vec<Candidate<'a>>, Vec<Skipped>) {
    let (mut open, mut resting) = (Vec::new(), Vec::new());
    let mut skipped: Vec<_> = pool
        .unreadable
        .iter()
        .map(|id| Skipped {
            account_id: id.clone(),
            reason: SkipReason::Unreadable,
            until: None,
        })
        .collect();
    for state in &pool.accounts {
        let line_pct = line_pct(&pool.pool, state);
        let candidate = Candidate {
            state,
            health: health(state, line_pct, request.model.as_deref(), rules, now),
        };
        let mut req_for_account;
        let effective_req = if check_track {
            request
        } else {
            req_for_account = request.clone();
            req_for_account.track = match state.account.auth_class {
                CredentialKind::OAuth => Track::OAuthOfficialSdkCli,
                _ => Track::DirectHttp,
            };
            &req_for_account
        };
        match judge(&pool.pool, state, line_pct, effective_req, rules, now) {
            Verdict::Open => open.push(candidate),
            Verdict::Resting => resting.push(candidate),
            Verdict::Shut(reason, until) => skipped.push(Skipped {
                account_id: state.account.id.clone(),
                reason,
                until,
            }),
        }
    }
    (if open.is_empty() { resting } else { open }, skipped)
}

/// Accounts that can serve `request`, and the reason for every account that cannot.
///
/// The rest after a server error is only a guess of the gateway. When nothing else is left, those
/// accounts serve anyway. Thus the gateway never makes an outage of the provider longer, and one
/// app that causes errors cannot close the pool for the others.
pub(crate) fn candidates<'a>(
    pool: &'a PoolState,
    request: &SelectRequest,
    rules: Rules,
    now: DateTime<Utc>,
) -> (Vec<Candidate<'a>>, Vec<Skipped>) {
    candidates_with_optional_track(pool, request, true, rules, now)
}

/// Percent of quota used at which the account is held back.
fn line_pct(pool: &Pool, state: &AccountState) -> f64 {
    match state.account.min_remaining_pct {
        Some(remaining) => 100.0 - f64::from(remaining),
        None => f64::from(pool.reserve_threshold_pct.unwrap_or(100)),
    }
}

fn judge(
    pool: &Pool,
    state: &AccountState,
    line_pct: f64,
    request: &SelectRequest,
    rules: Rules,
    now: DateTime<Utc>,
) -> Verdict {
    let (account, login) = (&state.account, &state.login);
    let model = request.model.as_deref();
    let needs_login = matches!(
        account.auth_class,
        CredentialKind::ApiKey | CredentialKind::OAuth
    );
    let token_ended = login.expires_at.is_some_and(|at| at <= now);
    let other_engine = match (&account.engine, &request.engine) {
        (Some(own), Some(wanted)) => own != wanted,
        _ => false,
    };

    let lasting = [
        (request.exclude.contains(&account.id), SkipReason::Excluded),
        (!pool.enabled, SkipReason::PoolDisabled),
        (!account.enabled, SkipReason::Disabled),
        (account.provider != pool.provider, SkipReason::WrongProvider),
        (
            !track_allows(request.track, account.auth_class),
            SkipReason::WrongTrack,
        ),
        (other_engine, SkipReason::WrongEngine),
        (
            !request.tags.is_subset(&account.tags),
            SkipReason::MissingTag,
        ),
        (needs_login && !login.stored, SkipReason::NoCredentials),
        (token_ended && !login.renewable, SkipReason::LoginEnded),
    ];
    if let Some((_, reason)) = lasting.into_iter().find(|(applies, _)| *applies) {
        return Verdict::Shut(reason, None);
    }

    let mut resting = false;
    let mut holds = Vec::new();
    if token_ended {
        holds.extend(
            login
                .refresh_retry_at
                .map(|at| (at, SkipReason::RefreshWaits)),
        );
    }
    for cooldown in state.cooldowns.iter().filter(|c| c.applies_to(model)) {
        if cooldown.reason == FailureKind::ServerError {
            resting |= cooldown.until > now;
        } else {
            holds.push((cooldown.until, SkipReason::CoolingDown));
        }
    }
    let max_age = to_delta(rules.max_reading_age);
    for window in state.windows.iter().filter(|w| w.applies_to(model)) {
        let until = window.held_until(line_pct, max_age, now);
        holds.extend(until.map(|at| (at, SkipReason::Reserved)));
    }

    // The account is back when its last hold ends.
    match holds.into_iter().max_by_key(|(until, _)| *until) {
        Some((until, reason)) if until > now => Verdict::Shut(reason, Some(until)),
        _ if resting => Verdict::Resting,
        _ => Verdict::Open,
    }
}

/// Share of the usable quota that is left, halved for every recent failure.
fn health(
    state: &AccountState,
    line_pct: f64,
    model: Option<&str>,
    rules: Rules,
    now: DateTime<Utc>,
) -> f64 {
    let used_pct = state
        .windows
        .iter()
        .filter(|w| w.applies_to(model))
        .map(|w| w.used_pct(now))
        .fold(0.0, f64::max);
    let failures = state
        .cooldowns
        .iter()
        .filter(|c| c.applies_to(model))
        .map(|c| c.failures_at(now, rules.forgive_after))
        .max()
        .unwrap_or(0);
    let quota_left = 1.0 - used_pct / line_pct;
    (quota_left * 0.5f64.powi(failures.min(16) as i32)).max(MIN_HEALTH)
}

/// Chooses between candidates. `key` names the session, or the request when there is no session.
///
/// Accounts that rank equal share the keys by weight and health (weighted rendezvous hashing). The
/// same key gets the same account on every replica, and an account that leaves moves only its own
/// keys.
pub(crate) fn pick<'c, 'a>(
    strategy: Strategy,
    candidates: &'c [Candidate<'a>],
    key: &str,
) -> Option<&'c Candidate<'a>> {
    let rank = |a: &Candidate<'_>, b: &Candidate<'_>| -> Ordering {
        let by_priority = a.state.account.priority.cmp(&b.state.account.priority);
        match strategy {
            Strategy::Priority => by_priority,
            Strategy::LeastUsed => b.health.total_cmp(&a.health).then(by_priority),
            Strategy::RoundRobin => Ordering::Equal,
        }
    };
    let best = candidates.iter().min_by(|a, b| rank(a, b))?;
    candidates
        .iter()
        .filter(|c| rank(c, best).is_eq())
        .map(|c| {
            let share = match strategy {
                Strategy::RoundRobin => 1.0,
                _ => f64::from(c.state.account.weight.max(1)) * c.health,
            };
            (-fraction(&[key, &c.state.account.id]).ln() / share, c)
        })
        .min_by(|(a, _), (b, _)| a.total_cmp(b))
        .map(|(_, c)| c)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::TimeDelta;
    use gateway_core::ProviderKind;

    use super::*;
    use crate::cooldown::Cooldown;
    use crate::model::{Account, LoginState};
    use crate::quota::{QuotaUse, QuotaWindow, WindowKind};

    const RULES: Rules = Rules {
        forgive_after: Duration::from_secs(300),
        max_reading_age: Duration::from_secs(900),
    };

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).expect("test time")
    }

    fn secs(n: i64) -> DateTime<Utc> {
        now() + TimeDelta::seconds(n)
    }

    fn oauth(id: &str) -> AccountState {
        AccountState {
            account: Account::new(id, "p", ProviderKind::Anthropic, CredentialKind::OAuth),
            login: LoginState {
                stored: true,
                expires_at: Some(secs(3600)),
                renewable: true,
                refresh_retry_at: None,
            },
            cooldowns: Vec::new(),
            windows: Vec::new(),
        }
    }

    fn rest(reason: FailureKind, until: i64, failures: u32, model: Option<&str>) -> Cooldown {
        Cooldown {
            model: model.map(str::to_string),
            reason,
            until: secs(until),
            failures,
            last_failure_at: secs(until - 30),
        }
    }

    fn used(used_pct: f64, resets: i64, model: Option<&str>) -> QuotaWindow {
        QuotaWindow {
            kind: WindowKind::Weekly,
            model: model.map(str::to_string),
            resets_at: Some(secs(resets)),
            usage: QuotaUse::Reported {
                used_pct,
                read_at: now(),
            },
        }
    }

    fn pool(strategy: Strategy, accounts: Vec<AccountState>) -> PoolState {
        PoolState {
            pool: Pool::new("p", ProviderKind::Anthropic, strategy),
            accounts,
            unreadable: Vec::new(),
        }
    }

    fn found<'a>(
        pool: &'a PoolState,
        request: &SelectRequest,
    ) -> Result<Vec<Candidate<'a>>, Vec<Skipped>> {
        let (open, skipped) = candidates(pool, request, RULES, now());
        if open.is_empty() {
            Err(skipped)
        } else {
            Ok(open)
        }
    }

    fn request(model: Option<&str>) -> SelectRequest {
        SelectRequest {
            model: model.map(str::to_string),
            ..SelectRequest::new("p", "app", Track::OAuthOfficialSdkCli, "r")
        }
    }

    /// Reason and end of the hold for a pool with one account.
    fn verdict(state: AccountState, req: &SelectRequest) -> Option<(SkipReason, Option<i64>)> {
        let pool = pool(Strategy::Priority, vec![state]);
        found(&pool, req).err().map(|skipped| {
            let s = &skipped[0];
            (s.reason, s.until.map(|at| (at - now()).num_seconds()))
        })
    }

    #[test]
    fn an_account_must_fit_the_request() {
        let req = request(None);
        assert_eq!(verdict(oauth("a"), &req), None);

        type Edit = fn(&mut AccountState);
        let cases: [(Edit, SkipReason); 7] = [
            (|s| s.account.enabled = false, SkipReason::Disabled),
            (
                |s| s.account.provider = ProviderKind::OpenAi,
                SkipReason::WrongProvider,
            ),
            (
                |s| s.account.auth_class = CredentialKind::ApiKey,
                SkipReason::WrongTrack,
            ),
            (
                |s| s.account.engine = Some("other".into()),
                SkipReason::WrongEngine,
            ),
            (|s| s.account.tags.clear(), SkipReason::MissingTag),
            (|s| s.login.stored = false, SkipReason::NoCredentials),
            (
                |s| {
                    s.login.expires_at = Some(now());
                    s.login.renewable = false;
                },
                SkipReason::LoginEnded,
            ),
        ];
        let mut strict = req.clone();
        strict.engine = Some("cli".into());
        strict.tags = BTreeSet::from(["eu".to_string()]);
        for (edit, reason) in cases {
            let mut state = oauth("a");
            state.account.engine = Some("cli".into());
            state.account.tags = BTreeSet::from(["eu".to_string(), "team".to_string()]);
            assert_eq!(verdict(state.clone(), &strict), None);
            edit(&mut state);
            assert_eq!(verdict(state, &strict), Some((reason, None)));
        }

        let mut again = req.clone();
        again.exclude.insert("a".into());
        assert_eq!(
            verdict(oauth("a"), &again),
            Some((SkipReason::Excluded, None))
        );

        let mut direct = req;
        direct.track = Track::DirectHttp;
        assert_eq!(
            verdict(oauth("a"), &direct),
            Some((SkipReason::WrongTrack, None)),
            "an OAuth login never serves direct HTTP"
        );
    }

    #[test]
    fn a_valid_access_token_is_enough() {
        let mut state = oauth("a");
        state.login.renewable = false;
        state.login.refresh_retry_at = Some(secs(60));
        assert_eq!(verdict(state.clone(), &request(None)), None);

        state.login.expires_at = Some(secs(-1));
        state.login.renewable = true;
        assert_eq!(
            verdict(state, &request(None)),
            Some((SkipReason::RefreshWaits, Some(60)))
        );
    }

    #[test]
    fn cooldowns_hold_only_what_they_name() {
        let mut state = oauth("a");
        state.cooldowns = vec![rest(FailureKind::RateLimited, 30, 1, Some("opus"))];
        assert_eq!(verdict(state.clone(), &request(Some("haiku"))), None);
        assert_eq!(verdict(state.clone(), &request(None)), None);
        assert_eq!(
            verdict(state.clone(), &request(Some("Opus"))),
            Some((SkipReason::CoolingDown, Some(30)))
        );

        state.cooldowns = vec![rest(FailureKind::RateLimited, 0, 1, None)];
        assert_eq!(verdict(state, &request(None)), None, "the rest is over");
    }

    #[test]
    fn the_last_hold_decides_when_an_account_is_back() {
        let mut state = oauth("a");
        state.cooldowns = vec![rest(FailureKind::RateLimited, 30, 1, None)];
        state.windows = vec![used(100.0, 600, None), used(100.0, 200, None)];
        assert_eq!(
            verdict(state, &request(None)),
            Some((SkipReason::Reserved, Some(600)))
        );
    }

    #[test]
    fn the_reserve_is_kept() {
        let held = |used_pct: f64, own: Option<u8>, pool_line: Option<u8>| {
            let mut state = oauth("a");
            state.account.min_remaining_pct = own;
            state.windows = vec![used(used_pct, 600, None)];
            let mut pool = pool(Strategy::Priority, vec![state]);
            pool.pool.reserve_threshold_pct = pool_line;
            found(&pool, &request(None)).is_err()
        };
        // No reserve: held only when full.
        assert!(!held(99.9, None, None));
        assert!(held(100.0, None, None));
        // The pool names the percent used.
        assert!(!held(89.9, None, Some(90)));
        assert!(held(90.0, None, Some(90)));
        // The account names the percent that must remain, and it wins.
        assert!(!held(79.9, Some(20), Some(50)));
        assert!(held(80.0, Some(20), Some(50)));
        assert!(!held(99.0, Some(0), Some(50)));

        let mut other_model = oauth("a");
        other_model.windows = vec![used(100.0, 600, Some("opus"))];
        assert_eq!(verdict(other_model.clone(), &request(Some("haiku"))), None);
        assert!(verdict(other_model, &request(Some("opus"))).is_some());
    }

    #[test]
    fn server_errors_never_close_the_pool() {
        let mut a = oauth("a");
        a.cooldowns = vec![rest(FailureKind::ServerError, 30, 1, None)];
        let ids = |accounts: Vec<AccountState>| {
            let pool = pool(Strategy::Priority, accounts);
            let found = found(&pool, &request(None));
            found.map(|c| {
                c.iter()
                    .map(|c| c.state.account.id.clone())
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(ids(vec![a.clone(), oauth("b")]).unwrap(), ["b"]);
        let mut b = a.clone();
        b.account.id = "b".into();
        assert_eq!(ids(vec![a.clone(), b.clone()]).unwrap(), ["a", "b"]);

        // A limit of the provider still counts.
        b.cooldowns
            .push(rest(FailureKind::RateLimited, 20, 1, None));
        assert_eq!(ids(vec![b.clone(), a]).unwrap(), ["a"]);
        assert_eq!(ids(vec![b]).unwrap_err()[0].until, Some(secs(20)));
    }

    #[test]
    fn health_follows_quota_and_failures() {
        let score =
            |state: &AccountState, line: f64| health(state, line, Some("opus"), RULES, now());
        let mut state = oauth("a");
        assert_eq!(score(&state, 100.0), 1.0);
        state.windows = vec![used(25.0, 600, None), used(50.0, 600, Some("opus"))];
        assert_eq!(score(&state, 100.0), 0.5);
        assert_eq!(
            score(&state, 50.0),
            MIN_HEALTH,
            "nothing left above the reserve"
        );
        state.windows.pop();
        state.cooldowns = vec![rest(FailureKind::RateLimited, 0, 2, None)];
        assert_eq!(score(&state, 100.0), 0.75 / 4.0);
        state.cooldowns = vec![rest(FailureKind::RateLimited, -300, 2, None)];
        assert_eq!(score(&state, 100.0), 0.75 / 2.0, "one failure is forgiven");
        state.cooldowns = vec![rest(FailureKind::RateLimited, 0, u32::MAX, None)];
        assert_eq!(score(&state, 100.0), MIN_HEALTH);
    }

    fn shares(strategy: Strategy, accounts: &[AccountState]) -> BTreeMap<String, usize> {
        let pool = pool(strategy, accounts.to_vec());
        let open = found(&pool, &request(None)).expect("open accounts");
        let mut counts = BTreeMap::new();
        for n in 0..10_000 {
            let chosen = pick(strategy, &open, &format!("s{n}")).expect("a choice");
            *counts.entry(chosen.state.account.id.clone()).or_insert(0) += 1;
        }
        counts
    }

    #[test]
    fn equal_priority_shares_by_weight_and_health() {
        let mut accounts = vec![oauth("a"), oauth("b"), oauth("c"), oauth("spare")];
        accounts[1].account.weight = 2;
        accounts[2].windows = vec![used(50.0, 600, None)];
        accounts[3].account.priority = 1;
        let got = shares(Strategy::Priority, &accounts);
        for (id, share) in [
            ("a", 10_000.0 / 3.5),
            ("b", 20_000.0 / 3.5),
            ("c", 5_000.0 / 3.5),
        ] {
            let n = got[id] as f64;
            assert!((n - share).abs() < 250.0, "{id}: {n} of {share}");
        }
        assert!(!got.contains_key("spare"), "a higher number waits");
    }

    #[test]
    fn an_account_that_leaves_moves_only_its_own_keys() {
        let all = pool(Strategy::Priority, vec![oauth("a"), oauth("b"), oauth("c")]);
        let mut fewer = all.clone();
        fewer.accounts.remove(1);
        fewer.accounts.reverse();
        let before = found(&all, &request(None)).expect("open");
        let after = found(&fewer, &request(None)).expect("open");
        for n in 0..1_000 {
            let key = format!("s{n}");
            let id = |c: &[Candidate<'_>]| {
                let chosen = pick(Strategy::Priority, c, &key).expect("a choice");
                chosen.state.account.id.clone()
            };
            let old = id(&before);
            if old != "b" {
                assert_eq!(old, id(&after), "{key}");
            }
        }
    }

    #[test]
    fn least_used_prefers_the_most_quota() {
        let mut accounts = vec![oauth("a"), oauth("b"), oauth("c")];
        accounts[0].windows = vec![used(30.0, 600, None)];
        accounts[1].windows = vec![used(20.0, 600, None)];
        accounts[1].account.priority = 9;
        accounts[2].windows = vec![used(40.0, 600, None)];
        assert_eq!(
            shares(Strategy::LeastUsed, &accounts),
            BTreeMap::from([("b".into(), 10_000)])
        );

        // Equal use: priority decides, then the weight.
        accounts[0].windows = vec![used(20.0, 600, None)];
        assert_eq!(
            shares(Strategy::LeastUsed, &accounts),
            BTreeMap::from([("a".into(), 10_000)])
        );
    }
}
