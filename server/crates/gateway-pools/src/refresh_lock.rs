//! Rules of the cluster-wide refresh lock. No I/O: every store applies them inside one transaction.
//!
//! Many providers replace the refresh token on every use. Sending a used token again can end the
//! whole login. So the lock does more than keep two refreshes apart. It also remembers every token
//! that was sent, and never lets one be sent a second time unless the provider clearly did not use
//! it.
//!
//! The lock belongs to the token, and not to the account. What is known about a token stays when
//! the account gets another login, when the account is deleted, and when the token comes back with
//! an import or a backup, also for another account.
//!
//! No rule that protects a token depends on a clock. A lease that ends too early, for example
//! because of clock skew, makes other replicas report the login as ended until the refresh stores
//! its result. It never makes them send the token.

use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_store::StoreError;
use serde::{Deserialize, Serialize};

use crate::cooldown::add;
use crate::envelope::SealedCredentials;
use crate::model::{from_name, AccountRef, LoginState};

/// Why a refresh token must never be sent again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockReason {
    /// The provider said that the token is not valid any more.
    Rejected,
    /// The token was sent, but nobody knows if the provider used it.
    UnknownOutcome,
    /// The provider replaced the token with a newer one.
    RotatedOut,
}

impl BlockReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::UnknownOutcome => "unknown_outcome",
            Self::RotatedOut => "rotated_out",
        }
    }
}

/// Whether a refresh token that was sent before can be sent again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenState {
    /// A refresh sends it, and has not reported yet.
    Sending,
    /// It can be sent. The provider did not use it the last time, or it keeps its tokens.
    Free,
    /// It must never be sent again.
    Blocked(BlockReason),
}

impl TokenState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sending => "sending",
            Self::Free => "free",
            Self::Blocked(reason) => reason.as_str(),
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "sending" => Some(Self::Sending),
            "free" => Some(Self::Free),
            reason => from_name(reason).map(Self::Blocked),
        }
    }
}

/// The refresh that sent a token last, and what is known about the token since then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenUse {
    pub attempt_id: String,
    /// The replica that ran the refresh.
    pub holder: String,
    pub lease_expires_at: DateTime<Utc>,
    /// True when the provider lets the token be sent again after a lost answer.
    pub reusable: bool,
    pub state: TokenState,
    /// True when the refresh has reported. It counts only once, so a report that comes again
    /// changes nothing.
    pub reported: bool,
}

impl TokenUse {
    /// Why the token must never be sent again, if that is recorded.
    pub(crate) fn blocked(&self) -> Option<BlockReason> {
        match self.state {
            TokenState::Blocked(reason) => Some(reason),
            TokenState::Sending | TokenState::Free => None,
        }
    }

    /// True when the refresh did not report in time. Its replica stopped, or lost the database.
    fn is_overdue(&self, now: DateTime<Utc>) -> bool {
        self.state == TokenState::Sending && self.lease_expires_at <= now
    }
}

/// How the refreshes of a login went. A new login starts with an empty record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefreshRecord {
    /// Failures in a row.
    pub failures: u32,
    /// No refresh starts before this time.
    pub retry_at: Option<DateTime<Utc>>,
    /// When the stored credentials came from a refresh. `None` after a new login.
    pub refreshed_at: Option<DateTime<Utc>>,
    /// The refresh that they came from.
    pub refreshed_by: Option<String>,
    /// Short code of the last failure. Never a message or a token.
    pub last_error: Option<String>,
}

/// Credentials of an account as they are stored now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCredentials {
    pub sealed: SealedCredentials,
    /// Grows with every write.
    pub version: i64,
    /// When this version was written.
    pub stored_at: DateTime<Utc>,
    pub refresh: RefreshRecord,
    /// What is known about the refresh token. `None` when it was never sent.
    pub token: Option<TokenUse>,
}

impl StoredCredentials {
    pub(crate) fn login_state(&self, now: DateTime<Utc>) -> LoginState {
        let has_token = self.sealed.refresh_fingerprint.is_some();
        login_state(
            self.sealed.expires_at,
            has_token,
            self.token.as_ref(),
            &self.refresh,
            now,
        )
    }

    fn holds(&self, fingerprint: &str) -> bool {
        self.sealed.refresh_fingerprint.as_deref() == Some(fingerprint)
    }
}

/// What selection needs to know about stored credentials.
pub(crate) fn login_state(
    expires_at: Option<DateTime<Utc>>,
    has_token: bool,
    token: Option<&TokenUse>,
    record: &RefreshRecord,
    now: DateTime<Utc>,
) -> LoginState {
    let can_be_sent = token.is_none_or(|token| {
        token.blocked().is_none() && (token.reusable || !token.is_overdue(now))
    });
    LoginState {
        stored: true,
        expires_at,
        renewable: has_token && can_be_sent,
        refresh_retry_at: record.retry_at,
    }
}

/// A replica that wants to refresh an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshStart {
    pub account: AccountRef,
    pub attempt_id: String,
    pub holder: String,
    /// Version of the credentials that the caller wants to replace.
    pub replaces: i64,
    /// SHA-256 of the refresh token that the caller wants to send.
    pub fingerprint: String,
    /// Must be longer than the refresh request takes.
    pub lease: Duration,
    /// True when the provider lets a refresh token be sent again after a lost answer.
    pub reusable_token: bool,
}

/// The right to send one refresh token once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshTicket {
    pub account: AccountRef,
    pub attempt_id: String,
    pub fingerprint: String,
    /// Failures in a row before this refresh.
    pub failures: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeginRefresh {
    /// Only this caller sends the token. It must report the result with `finish_refresh`.
    Go(RefreshTicket),
    /// Another replica stored newer credentials.
    Newer(StoredCredentials),
    /// Another replica refreshes now.
    Busy,
    /// The last refresh failed, and the next one must wait.
    Wait { until: DateTime<Utc> },
    /// The last refresh sent the token and never reported, for example because its replica stopped.
    /// One caller gets this answer. All later ones get `Blocked`.
    CutOff { holder: String },
    /// Only a new login helps.
    Blocked(BlockReason),
    /// No refresh token is stored.
    NotRenewable,
    /// The account has no credentials, or it was deleted. A new account with the same id does not
    /// count.
    Gone,
}

/// Result of a refresh. Codes are short fixed names such as `invalid_grant`. They must never hold a
/// token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefreshResult {
    Renewed(SealedCredentials),
    /// The provider did not use the token. It can be sent again at `retry_at`.
    NotUsed {
        code: String,
        retry_at: DateTime<Utc>,
    },
    /// The token must never be sent again.
    Lost {
        code: String,
        reason: BlockReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishRefresh {
    /// The new credentials are stored with this version.
    Stored { version: i64 },
    /// The failure is recorded.
    Recorded,
    /// The result says nothing about the credentials that are stored now, and did not change them.
    /// The account got a new login or was deleted, or a later refresh has sent the token since.
    Superseded,
}

/// Replaces the stored credentials with a new login or key. See [`check_new_token`].
pub(crate) fn new_login(
    current: Option<&StoredCredentials>,
    sealed: SealedCredentials,
    now: DateTime<Utc>,
) -> StoredCredentials {
    StoredCredentials {
        sealed,
        version: current.map_or(0, |c| c.version) + 1,
        stored_at: now,
        refresh: RefreshRecord::default(),
        token: None,
    }
}

/// Refuses a new login whose refresh token is used up, or may be. `token` is what is known about it.
///
/// An import or a backup can bring back a token that was sent long ago. Without this check, it
/// would replace a login that works with one that has ended.
///
/// The account can store the token that it holds again while a refresh sends it. The refresh then
/// delivers the successor.
pub(crate) fn check_new_token(
    current: Option<&StoredCredentials>,
    sealed: &SealedCredentials,
    token: Option<&TokenUse>,
) -> Result<(), StoreError> {
    let held = || {
        let fingerprint = sealed.refresh_fingerprint.as_deref();
        fingerprint.is_some_and(|new| current.is_some_and(|c| c.holds(new)))
    };
    let usable = match token.map(|token| token.state) {
        None | Some(TokenState::Free) => true,
        Some(TokenState::Sending) => held(),
        Some(TokenState::Blocked(_)) => false,
    };
    if usable {
        return Ok(());
    }
    Err(StoreError::Conflict(
        "this refresh token was already sent to the provider, and only a new login helps"
            .to_string(),
    ))
}

/// Decides if a refresh can start. Only `Go` and `CutOff` change `stored`.
pub(crate) fn begin(
    stored: &mut StoredCredentials,
    start: &RefreshStart,
    now: DateTime<Utc>,
) -> BeginRefresh {
    let changed = stored.version != start.replaces;
    let Some(fingerprint) = &stored.sealed.refresh_fingerprint else {
        return match changed {
            true => BeginRefresh::Newer(stored.clone()),
            false => BeginRefresh::NotRenewable,
        };
    };
    if changed || *fingerprint != start.fingerprint {
        return BeginRefresh::Newer(stored.clone());
    }
    if let Some(token) = &mut stored.token {
        if let Some(reason) = token.blocked() {
            return BeginRefresh::Blocked(reason);
        }
        let can_be_sent_again = token.reusable && start.reusable_token;
        if token.is_overdue(now) && !can_be_sent_again {
            // The attempt stays. If its replica was only slow, its result still counts.
            token.state = TokenState::Blocked(BlockReason::UnknownOutcome);
            let holder = token.holder.clone();
            stored.refresh.failures = stored.refresh.failures.saturating_add(1);
            stored.refresh.last_error = Some("cut_off".to_string());
            return BeginRefresh::CutOff { holder };
        }
        if token.state == TokenState::Sending && !token.is_overdue(now) {
            return BeginRefresh::Busy;
        }
    }
    if let Some(until) = stored.refresh.retry_at.filter(|at| *at > now) {
        return BeginRefresh::Wait { until };
    }
    stored.token = Some(TokenUse {
        attempt_id: start.attempt_id.clone(),
        holder: start.holder.clone(),
        lease_expires_at: add(now, start.lease),
        reusable: start.reusable_token,
        state: TokenState::Sending,
        reported: false,
    });
    BeginRefresh::Go(RefreshTicket {
        account: start.account.clone(),
        attempt_id: start.attempt_id.clone(),
        fingerprint: start.fingerprint.clone(),
        failures: stored.refresh.failures,
    })
}

/// Applies the result of a refresh. Call it again after a lost answer of the store: the answer is
/// then the same, and nothing changes.
///
/// `login` is what the account of the ticket holds now. It is `None` when that account does not
/// exist any more. `token` is what is known about the token of the ticket. It changes in every
/// case, because the token was sent, whatever became of the account.
pub(crate) fn finish(
    login: Option<&mut StoredCredentials>,
    token: Option<&mut TokenUse>,
    ticket: &RefreshTicket,
    result: &RefreshResult,
    now: DateTime<Utc>,
) -> FinishRefresh {
    // Only the refresh that sent the token last can report. The provider can keep its tokens, so
    // the token alone does not tell an old refresh from the one that runs now.
    let Some(token) = token.filter(|token| token.attempt_id == ticket.attempt_id) else {
        return FinishRefresh::Superseded;
    };
    if token.reported {
        return match login {
            Some(login) if login.refresh.refreshed_by.as_ref() == Some(&ticket.attempt_id) => {
                FinishRefresh::Stored {
                    version: login.version,
                }
            }
            Some(login)
                if login.holds(&ticket.fingerprint)
                    && !matches!(result, RefreshResult::Renewed(_)) =>
            {
                FinishRefresh::Recorded
            }
            _ => FinishRefresh::Superseded,
        };
    }
    token.reported = true;
    token.state = match result {
        RefreshResult::Renewed(sealed)
            if sealed.refresh_fingerprint.as_ref() == Some(&ticket.fingerprint) =>
        {
            TokenState::Free
        }
        RefreshResult::Renewed(_) => TokenState::Blocked(BlockReason::RotatedOut),
        RefreshResult::NotUsed { .. } => TokenState::Free,
        RefreshResult::Lost { reason, .. } => TokenState::Blocked(*reason),
    };

    let Some(login) = login.filter(|login| login.holds(&ticket.fingerprint)) else {
        return FinishRefresh::Superseded;
    };
    let (code, retry_at) = match result {
        RefreshResult::Renewed(sealed) => {
            login.sealed = sealed.clone();
            login.version += 1;
            login.stored_at = now;
            login.refresh = RefreshRecord {
                refreshed_at: Some(now),
                refreshed_by: Some(ticket.attempt_id.clone()),
                ..RefreshRecord::default()
            };
            return FinishRefresh::Stored {
                version: login.version,
            };
        }
        RefreshResult::NotUsed { code, retry_at } => (code, Some(*retry_at)),
        RefreshResult::Lost { code, .. } => (code, None),
    };
    login.refresh.failures = login.refresh.failures.saturating_add(1);
    login.refresh.retry_at = retry_at;
    login.refresh.last_error = Some(code.clone());
    FinishRefresh::Recorded
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use chrono::TimeDelta;
    use gateway_core::{CredentialKind, ProviderKind};

    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).expect("test time") + TimeDelta::seconds(secs)
    }

    fn sealed(token: &str) -> SealedCredentials {
        SealedCredentials {
            kind: CredentialKind::OAuth,
            envelope: token.as_bytes().to_vec(),
            expires_at: Some(at(3600)),
            refresh_fingerprint: Some(token.to_string()),
        }
    }

    fn renewed(token: &str) -> RefreshResult {
        RefreshResult::Renewed(sealed(token))
    }

    fn not_used(retry: i64) -> RefreshResult {
        RefreshResult::NotUsed {
            code: "http_429".into(),
            retry_at: at(retry),
        }
    }

    fn lost(reason: BlockReason) -> RefreshResult {
        RefreshResult::Lost {
            code: "invalid_grant".into(),
            reason,
        }
    }

    /// One account, and what is known about every token, as a store keeps them.
    #[derive(Debug, Clone, PartialEq)]
    struct Db {
        login: Option<StoredCredentials>,
        tokens: HashMap<String, TokenUse>,
    }

    impl Db {
        /// The first login has version 1.
        fn new(token: &str) -> Self {
            let mut db = Self {
                login: None,
                tokens: HashMap::new(),
            };
            db.sign_in(token).expect("first login");
            db
        }

        fn read(&self) -> StoredCredentials {
            let mut login = self.login.clone().expect("login");
            let token = login.sealed.refresh_fingerprint.as_ref();
            login.token = token.and_then(|token| self.tokens.get(token).cloned());
            login
        }

        fn write(&mut self, mut login: StoredCredentials) {
            let known = login.token.take();
            if let (Some(token), Some(known)) = (&login.sealed.refresh_fingerprint, known) {
                self.tokens.insert(token.clone(), known);
            }
            self.login = Some(login);
        }

        fn sign_in(&mut self, token: &str) -> Result<i64, StoreError> {
            let new = new_login(self.login.as_ref(), sealed(token), at(500));
            check_new_token(self.login.as_ref(), &new.sealed, self.tokens.get(token))?;
            let version = new.version;
            self.write(new);
            Ok(version)
        }

        fn begin_with(&mut self, attempt: &str, now: i64, reusable: bool) -> BeginRefresh {
            let mut login = self.read();
            let start = RefreshStart {
                account: AccountRef {
                    id: "a".into(),
                    uid: "1".into(),
                    provider: ProviderKind::Anthropic,
                    auth_class: CredentialKind::OAuth,
                },
                attempt_id: attempt.into(),
                holder: format!("replica of {attempt}"),
                replaces: login.version,
                fingerprint: login.sealed.refresh_fingerprint.clone().unwrap_or_default(),
                lease: Duration::from_secs(60),
                reusable_token: reusable,
            };
            let answer = begin(&mut login, &start, at(now));
            self.write(login);
            answer
        }

        fn begin(&mut self, attempt: &str, now: i64) -> BeginRefresh {
            self.begin_with(attempt, now, false)
        }

        fn go(&mut self, attempt: &str, now: i64) -> RefreshTicket {
            match self.begin(attempt, now) {
                BeginRefresh::Go(ticket) => ticket,
                other => panic!("expected Go, got {other:?}"),
            }
        }

        /// The answer to a replica that must not send the token.
        fn refused(&self, now: i64) -> BeginRefresh {
            let mut copy = self.clone();
            let answer = copy.begin("other", now);
            assert_eq!(&copy, self, "a refusal changes nothing");
            answer
        }

        fn finish(
            &mut self,
            ticket: &RefreshTicket,
            result: &RefreshResult,
            now: i64,
        ) -> FinishRefresh {
            let token = self.tokens.get_mut(&ticket.fingerprint);
            finish(self.login.as_mut(), token, ticket, result, at(now))
        }

        fn renewable(&self, now: i64) -> bool {
            self.read().login_state(at(now)).renewable
        }

        fn record(&self) -> &RefreshRecord {
            &self.login.as_ref().expect("login").refresh
        }
    }

    fn blocked(reason: BlockReason) -> BeginRefresh {
        BeginRefresh::Blocked(reason)
    }

    fn cut_off(attempt: &str) -> BeginRefresh {
        BeginRefresh::CutOff {
            holder: format!("replica of {attempt}"),
        }
    }

    #[track_caller]
    fn check_refused(answer: Result<i64, StoreError>) {
        assert!(matches!(answer, Err(StoreError::Conflict(_))), "{answer:?}");
    }

    #[test]
    fn a_token_is_sent_once() {
        let mut db = Db::new("t1");
        assert_eq!(
            (db.read().version, db.record()),
            (1, &RefreshRecord::default())
        );
        let ticket = db.go("x", 0);
        assert_eq!(db.refused(59), BeginRefresh::Busy);
        assert!(db.renewable(59));
        assert!(!db.renewable(60));
        // The lease ended without a result. Nobody knows if the provider used the token.
        assert_eq!(db.begin("y", 60), cut_off("x"));
        assert_eq!(db.record().last_error.as_deref(), Some("cut_off"));
        assert_eq!(db.refused(61), blocked(BlockReason::UnknownOutcome));
        assert!(!db.renewable(61));

        // The first replica was only slow. Its result still counts.
        let stored = FinishRefresh::Stored { version: 2 };
        assert_eq!(db.finish(&ticket, &renewed("t2"), 90), stored);
        assert!(db.renewable(90));
        assert_eq!(db.read().stored_at, at(90));
        assert_eq!(db.record().refreshed_at, Some(at(90)));

        // The answer of the store was lost, and the result is written again.
        let before = db.clone();
        assert_eq!(db.finish(&ticket, &renewed("t2"), 91), stored);
        assert_eq!(db, before);
    }

    #[test]
    fn a_caller_with_old_credentials_gets_the_new_ones() {
        let mut db = Db::new("t1");
        let old = db.read();
        let ticket = db.go("x", 0);
        db.finish(&ticket, &renewed("t2"), 1);
        for (replaces, fingerprint) in [(old.version, "t1"), (old.version, "t2"), (2, "t1")] {
            let start = RefreshStart {
                account: ticket.account.clone(),
                attempt_id: "y".into(),
                holder: "replica".into(),
                replaces,
                fingerprint: fingerprint.into(),
                lease: Duration::from_secs(60),
                reusable_token: false,
            };
            let answer = begin(&mut db.read(), &start, at(2));
            assert_eq!(
                answer,
                BeginRefresh::Newer(db.read()),
                "{replaces} {fingerprint}"
            );
        }
    }

    #[test]
    fn a_used_token_never_comes_back() {
        let mut db = Db::new("t1");
        for (now, next) in [(1, "t2"), (2, "t3"), (3, "t4")] {
            let ticket = db.go(next, now);
            db.finish(&ticket, &renewed(next), now);
        }
        for old in ["t1", "t2", "t3"] {
            let before = db.clone();
            check_refused(db.sign_in(old));
            assert_eq!(db, before, "the login that works stays");
        }
        // Something else has written the old token, for example a restored table.
        db.login = Some(new_login(db.login.as_ref(), sealed("t1"), at(9)));
        assert_eq!(db.refused(10), blocked(BlockReason::RotatedOut));
        assert!(!db.renewable(10));
    }

    #[test]
    fn a_token_that_is_being_sent_comes_back_only_to_its_login() {
        let mut db = Db::new("t1");
        let ticket = db.go("x", 0);
        assert_eq!(db.sign_in("t1").expect("the same login"), 2);
        assert_eq!(db.refused(1), BeginRefresh::Busy);

        assert_eq!(db.sign_in("n1").expect("a new login"), 3);
        check_refused(db.sign_in("t1"));
        let mut restored = db.clone();
        restored.login = Some(new_login(db.login.as_ref(), sealed("t1"), at(2)));
        assert_eq!(restored.refused(3), BeginRefresh::Busy);
        assert_eq!(restored.begin("y", 60), cut_off("x"));

        // The new login is free, and the late result does not touch it.
        db.go("y", 3);
        let before = db.login.clone();
        assert_eq!(
            db.finish(&ticket, &renewed("t2"), 4),
            FinishRefresh::Superseded
        );
        assert_eq!(db.login, before);
        check_refused(db.sign_in("t1"));
    }

    #[test]
    fn the_running_refresh_delivers_to_a_login_that_was_stored_again() {
        let mut db = Db::new("t1");
        let ticket = db.go("x", 0);
        db.sign_in("t1").expect("the same login");
        let done = db.finish(&ticket, &renewed("t2"), 2);
        assert_eq!(done, FinishRefresh::Stored { version: 3 });
        assert_eq!(db.read().sealed, sealed("t2"));
    }

    #[test]
    fn a_token_outlives_its_account() {
        for (result, usable) in [
            (None, false),
            (Some(lost(BlockReason::UnknownOutcome)), false),
            (Some(renewed("t2")), false),
            (Some(not_used(5)), true),
        ] {
            let mut db = Db::new("t1");
            let ticket = db.go("x", 0);
            db.login = None;
            if let Some(result) = &result {
                assert_eq!(db.finish(&ticket, result, 1), FinishRefresh::Superseded);
            }
            assert_eq!(db.sign_in("t1").is_ok(), usable, "{result:?}");
        }
    }

    #[test]
    fn an_old_refresh_cannot_report_again() {
        // This provider keeps its refresh tokens, so every refresh has the same one.
        let mut db = Db::new("t1");
        let first = db.go("x", 0);
        let stored = FinishRefresh::Stored { version: 2 };
        assert_eq!(db.finish(&first, &renewed("t1"), 1), stored);
        assert_eq!(db.finish(&first, &renewed("t1"), 2), stored, "lost answer");

        let second = db.go("y", 3);
        for result in [renewed("t1"), not_used(9), lost(BlockReason::Rejected)] {
            let before = db.clone();
            assert_eq!(db.finish(&first, &result, 4), FinishRefresh::Superseded);
            assert_eq!(
                db, before,
                "the lock and the login of the second refresh stay"
            );
        }
        assert_eq!(db.refused(5), BeginRefresh::Busy);
        let done = db.finish(&second, &renewed("t1"), 6);
        assert_eq!(done, FinishRefresh::Stored { version: 3 });
        let again = db.finish(&first, &renewed("t1"), 7);
        assert_eq!(again, FinishRefresh::Superseded);
        assert_eq!(db.read().version, 3);
    }

    #[test]
    fn a_lost_token_needs_a_new_login() {
        for reason in [BlockReason::Rejected, BlockReason::UnknownOutcome] {
            let mut db = Db::new("t1");
            let ticket = db.go("x", 0);
            for _ in 0..2 {
                // The second call comes after a lost answer.
                let done = db.finish(&ticket, &lost(reason), 1);
                assert_eq!(done, FinishRefresh::Recorded);
                assert_eq!(db.record().failures, 1);
            }
            assert_eq!(db.refused(99_999), blocked(reason));
            check_refused(db.sign_in("t1"));
            db.sign_in("t2").expect("a new login");
            db.go("y", 501);
        }
    }

    #[test]
    fn a_failure_that_did_not_use_the_token_waits() {
        let mut db = Db::new("t1");
        let ticket = db.go("x", 0);
        for _ in 0..2 {
            let done = db.finish(&ticket, &not_used(30), 1);
            assert_eq!(done, FinishRefresh::Recorded);
        }
        assert_eq!(db.refused(29), BeginRefresh::Wait { until: at(30) });
        assert_eq!(db.record().last_error.as_deref(), Some("http_429"));

        let ticket = db.go("y", 30);
        assert_eq!(ticket.failures, 1);
        db.finish(&ticket, &not_used(99), 31);
        let ticket = db.go("z", 99);
        assert_eq!(ticket.failures, 2);
        db.finish(&ticket, &renewed("t2"), 100);
        assert_eq!((db.record().failures, db.record().retry_at), (0, None));
    }

    #[test]
    fn a_slow_replica_can_still_report() {
        for (result, then) in [
            (not_used(90), BeginRefresh::Wait { until: at(90) }),
            (lost(BlockReason::Rejected), blocked(BlockReason::Rejected)),
        ] {
            let mut db = Db::new("t1");
            let ticket = db.go("x", 0);
            assert_eq!(db.begin("y", 60), cut_off("x"));
            assert_eq!(db.finish(&ticket, &result, 70), FinishRefresh::Recorded);
            assert_eq!(db.refused(71), then);
        }
    }

    #[test]
    fn a_lock_that_was_never_given_opens_nothing() {
        let mut db = Db::new("t1");
        let ticket = db.go("x", 0);
        db.finish(&ticket, &lost(BlockReason::UnknownOutcome), 1);
        // This caller lost the answer "Blocked", and gives back a lock that it does not have.
        let never = RefreshTicket {
            attempt_id: "never".into(),
            ..ticket
        };
        assert_eq!(
            db.finish(&never, &not_used(2), 2),
            FinishRefresh::Superseded
        );
        assert_eq!(db.refused(3), blocked(BlockReason::UnknownOutcome));
    }

    #[test]
    fn a_late_result_never_harms_a_new_login() {
        for result in [renewed("t2"), not_used(9), lost(BlockReason::Rejected)] {
            let mut db = Db::new("t1");
            let ticket = db.go("x", 0);
            db.sign_in("n1").expect("a new login");
            let before = db.login.clone();
            assert_eq!(db.finish(&ticket, &result, 501), FinishRefresh::Superseded);
            assert_eq!(db.login, before);
        }
    }

    #[test]
    fn a_reusable_token_can_be_sent_again_after_a_crash() {
        for (then, now) in [(true, false), (false, true), (true, true)] {
            let mut db = Db::new("t1");
            let first = db.begin_with("x", 0, then);
            assert!(matches!(first, BeginRefresh::Go(_)));
            assert_eq!(db.refused(59), BeginRefresh::Busy);
            assert_eq!(db.renewable(60), then);
            // The adapter must say so before the crash and after it.
            let second = db.begin_with("y", 60, now);
            assert_eq!(matches!(second, BeginRefresh::Go(_)), then && now);
        }
    }

    #[test]
    fn a_login_without_a_refresh_token_is_not_renewable() {
        let mut db = Db::new("t1");
        db.login.as_mut().expect("login").sealed.refresh_fingerprint = None;
        assert!(!db.renewable(0));
        assert_eq!(db.refused(0), BeginRefresh::NotRenewable);
        db.sign_in("t1").expect("a login can follow a key");
    }

    #[test]
    fn names_round_trip() {
        for state in [
            TokenState::Sending,
            TokenState::Free,
            TokenState::Blocked(BlockReason::Rejected),
            TokenState::Blocked(BlockReason::UnknownOutcome),
            TokenState::Blocked(BlockReason::RotatedOut),
        ] {
            assert_eq!(TokenState::from_name(state.as_str()), Some(state));
        }
        assert_eq!(TokenState::from_name("lost"), None);
    }
}
