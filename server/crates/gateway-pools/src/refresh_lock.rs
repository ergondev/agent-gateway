//! Rules of the cluster-wide refresh lock. No I/O: every store applies them inside one transaction.
//!
//! Many providers replace the refresh token on every use. Sending a used token again can end the
//! whole login. So the lock does more than keep two refreshes apart. It also remembers which token
//! was sent, and never lets that token be sent a second time unless the provider clearly did not
//! use it.
//!
//! No rule that protects a token depends on a clock. A lease that ends too early, for example
//! because of clock skew, makes other replicas report the login as ended until the refresh stores
//! its result. It never makes them send the token.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::cooldown::add;
use crate::envelope::SealedCredentials;
use crate::model::LoginState;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub fingerprint: String,
    pub reason: BlockReason,
}

/// A refresh that runs, or that ended without a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    pub id: String,
    /// The replica that runs it.
    pub holder: String,
    pub lease_expires_at: DateTime<Utc>,
    /// `None` when the provider lets a token be sent again.
    pub sent_fingerprint: Option<String>,
}

/// Refresh state of one account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefreshRecord {
    pub attempt: Option<Attempt>,
    pub block: Option<Block>,
    /// Failures in a row.
    pub failures: u32,
    /// No refresh starts before this time.
    pub retry_at: Option<DateTime<Utc>>,
    /// When the stored credentials came from a refresh. `None` after a new login.
    pub refreshed_at: Option<DateTime<Utc>>,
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
}

impl StoredCredentials {
    pub(crate) fn login_state(&self, now: DateTime<Utc>) -> LoginState {
        let token = self.sealed.refresh_fingerprint.as_deref();
        self.refresh.login_state(self.sealed.expires_at, token, now)
    }
}

/// A replica that wants to refresh an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshStart {
    pub account_id: String,
    pub attempt_id: String,
    pub holder: String,
    /// Version of the credentials that the caller wants to replace.
    pub replaces: i64,
    /// Must be longer than the refresh request takes.
    pub lease: Duration,
    /// True when the provider lets a refresh token be sent again after a lost answer.
    pub reusable_token: bool,
}

/// The right to send one refresh token once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshTicket {
    pub account_id: String,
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
}

/// Result of a refresh. Codes are short fixed names such as `invalid_grant`, so they can never hold
/// a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshResult {
    Renewed(SealedCredentials),
    /// The provider did not use the token. It can be sent again at `retry_at`.
    NotUsed {
        code: &'static str,
        retry_at: DateTime<Utc>,
    },
    /// The token must never be sent again.
    Lost {
        code: &'static str,
        reason: BlockReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishRefresh {
    /// The new credentials are stored with this version.
    Stored { version: i64 },
    /// The failure is recorded.
    Recorded,
    /// A new login replaced the credentials during the refresh. The result was dropped.
    Superseded,
}

impl RefreshRecord {
    /// Why the token with this fingerprint must not be sent, if that is recorded.
    pub(crate) fn blocks(&self, fingerprint: &str) -> Option<BlockReason> {
        let block = self.block.as_ref()?;
        (block.fingerprint == fingerprint).then_some(block.reason)
    }

    /// The refresh that sent this token and did not report in time. Its replica stopped, or lost
    /// the database.
    fn cut_off(&self, fingerprint: &str, now: DateTime<Utc>) -> Option<&Attempt> {
        self.attempt.as_ref().filter(|a| {
            a.lease_expires_at <= now && a.sent_fingerprint.as_deref() == Some(fingerprint)
        })
    }

    /// What selection needs to know about stored credentials.
    pub(crate) fn login_state(
        &self,
        expires_at: Option<DateTime<Utc>>,
        fingerprint: Option<&str>,
        now: DateTime<Utc>,
    ) -> LoginState {
        LoginState {
            stored: true,
            expires_at,
            renewable: fingerprint.is_some_and(|token| {
                self.blocks(token).is_none() && self.cut_off(token, now).is_none()
            }),
            refresh_retry_at: self.retry_at,
        }
    }
}

/// Replaces the stored credentials with a new login or key.
///
/// What is known about sent tokens stays. The new login can hold the same refresh token.
pub(crate) fn new_login(
    current: Option<StoredCredentials>,
    sealed: SealedCredentials,
    now: DateTime<Utc>,
) -> StoredCredentials {
    let (version, record) = current.map_or_else(Default::default, |c| (c.version, c.refresh));
    let token = sealed.refresh_fingerprint.as_deref();
    StoredCredentials {
        version: version + 1,
        stored_at: now,
        refresh: RefreshRecord {
            attempt: record
                .attempt
                .filter(|a| a.sent_fingerprint.is_some() && a.sent_fingerprint.as_deref() == token),
            block: record.block,
            ..RefreshRecord::default()
        },
        sealed,
    }
}

/// Decides if a refresh can start. Only `Go` and `CutOff` change `stored`.
pub(crate) fn begin(
    stored: &mut StoredCredentials,
    start: &RefreshStart,
    now: DateTime<Utc>,
) -> BeginRefresh {
    if stored.version != start.replaces {
        return BeginRefresh::Newer(stored.clone());
    }
    let Some(fingerprint) = stored.sealed.refresh_fingerprint.clone() else {
        return BeginRefresh::NotRenewable;
    };
    if let Some(reason) = stored.refresh.blocks(&fingerprint) {
        return BeginRefresh::Blocked(reason);
    }
    if let Some(attempt) = stored.refresh.cut_off(&fingerprint, now) {
        let holder = attempt.holder.clone();
        let record = &mut stored.refresh;
        // The attempt stays. If its replica was only slow, its result still counts.
        record.block = Some(Block {
            fingerprint,
            reason: BlockReason::UnknownOutcome,
        });
        record.failures = record.failures.saturating_add(1);
        record.last_error = Some("cut_off".to_string());
        return BeginRefresh::CutOff { holder };
    }
    let running = stored.refresh.attempt.as_ref();
    if running.is_some_and(|a| a.lease_expires_at > now) {
        return BeginRefresh::Busy;
    }
    if let Some(until) = stored.refresh.retry_at.filter(|at| *at > now) {
        return BeginRefresh::Wait { until };
    }
    stored.refresh.attempt = Some(Attempt {
        id: start.attempt_id.clone(),
        holder: start.holder.clone(),
        lease_expires_at: add(now, start.lease),
        sent_fingerprint: (!start.reusable_token).then(|| fingerprint.clone()),
    });
    let ticket = RefreshTicket {
        account_id: start.account_id.clone(),
        attempt_id: start.attempt_id.clone(),
        fingerprint,
        failures: stored.refresh.failures,
    };
    BeginRefresh::Go(ticket)
}

/// Applies the result of a refresh to `stored`. Call it again after a lost answer of the store.
pub(crate) fn finish(
    stored: &mut StoredCredentials,
    ticket: &RefreshTicket,
    result: &RefreshResult,
    now: DateTime<Utc>,
) -> FinishRefresh {
    let current = stored.sealed.refresh_fingerprint.as_deref();
    let record = &mut stored.refresh;
    let (code, retry_at, block) = match result {
        RefreshResult::Renewed(sealed) => {
            // The stored token is the one that was sent, so this is its successor. This holds even
            // when the lease has ended.
            if current == Some(&ticket.fingerprint) {
                let rotated = sealed.refresh_fingerprint.as_ref() != Some(&ticket.fingerprint);
                *record = RefreshRecord {
                    block: rotated.then(|| Block {
                        fingerprint: ticket.fingerprint.clone(),
                        reason: BlockReason::RotatedOut,
                    }),
                    refreshed_at: Some(now),
                    ..RefreshRecord::default()
                };
                stored.version += 1;
                stored.stored_at = now;
                stored.sealed = sealed.clone();
            } else if current != sealed.refresh_fingerprint.as_deref() {
                return FinishRefresh::Superseded;
            }
            return FinishRefresh::Stored {
                version: stored.version,
            };
        }
        RefreshResult::NotUsed { code, retry_at } => (code, Some(*retry_at), None),
        RefreshResult::Lost { code, reason } => (
            code,
            None,
            Some(Block {
                fingerprint: ticket.fingerprint.clone(),
                reason: *reason,
            }),
        ),
    };
    if record.attempt.as_ref().map(|a| &a.id) != Some(&ticket.attempt_id) {
        return FinishRefresh::Superseded;
    }
    record.attempt = None;
    // This result replaces what another replica recorded about a cut-off.
    let older = record.block.take();
    record.block = block.or(older.filter(|b| b.fingerprint != ticket.fingerprint));
    record.failures = record.failures.saturating_add(1);
    record.retry_at = retry_at;
    record.last_error = Some(code.to_string());
    FinishRefresh::Recorded
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use gateway_core::CredentialKind;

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

    fn stored(token: &str) -> StoredCredentials {
        StoredCredentials {
            sealed: sealed(token),
            version: 7,
            stored_at: at(-60),
            refresh: RefreshRecord::default(),
        }
    }

    fn renewable(db: &StoredCredentials, now: i64) -> bool {
        db.login_state(at(now)).renewable
    }

    fn start(attempt: &str) -> RefreshStart {
        RefreshStart {
            account_id: "a".into(),
            attempt_id: attempt.into(),
            holder: "replica".into(),
            replaces: 7,
            lease: Duration::from_secs(60),
            reusable_token: false,
        }
    }

    fn go(
        mut db: StoredCredentials,
        start: &RefreshStart,
        now: i64,
    ) -> (RefreshTicket, StoredCredentials) {
        match begin(&mut db, start, at(now)) {
            BeginRefresh::Go(ticket) => (ticket, db),
            other => panic!("expected Go, got {other:?}"),
        }
    }

    /// The answer to a replica that must not send the token.
    fn refused(db: &StoredCredentials, now: i64) -> BeginRefresh {
        let mut start = start("other");
        start.replaces = db.version;
        let mut copy = db.clone();
        let answer = begin(&mut copy, &start, at(now));
        assert_eq!(&copy, db, "a refusal changes nothing");
        answer
    }

    /// Another replica finds out that the refresh did not report in time.
    fn cut_off(db: &mut StoredCredentials, now: i64) {
        let holder = "replica".to_string();
        assert_eq!(
            begin(db, &start("other"), at(now)),
            BeginRefresh::CutOff { holder }
        );
        assert_eq!(db.refresh.last_error.as_deref(), Some("cut_off"));
    }

    fn login_again(db: StoredCredentials, token: &str) -> StoredCredentials {
        let version = db.version;
        let new = new_login(Some(db), sealed(token), at(500));
        assert_eq!((new.version, new.stored_at), (version + 1, at(500)));
        new
    }

    fn go_again(db: StoredCredentials, now: i64) -> (RefreshTicket, StoredCredentials) {
        let mut again = start("again");
        again.replaces = db.version;
        go(db, &again, now)
    }

    fn not_used(retry: i64) -> RefreshResult {
        RefreshResult::NotUsed {
            code: "http_429",
            retry_at: at(retry),
        }
    }

    #[test]
    fn a_token_is_sent_once() {
        let (ticket, mut db) = go(stored("t1"), &start("x"), 0);
        assert_eq!(refused(&db, 59), BeginRefresh::Busy);
        assert!(renewable(&db, 59));
        assert!(!renewable(&db, 60));
        // The lease ended without a result. Nobody knows if the provider used the token.
        cut_off(&mut db, 60);
        let lost = BeginRefresh::Blocked(BlockReason::UnknownOutcome);
        assert_eq!(refused(&db, 61), lost);
        assert!(!renewable(&db, 61));

        // The first replica was only slow. Its result still counts.
        let done = finish(
            &mut db,
            &ticket,
            &RefreshResult::Renewed(sealed("t2")),
            at(90),
        );
        assert_eq!(done, FinishRefresh::Stored { version: 8 });
        assert!(renewable(&db, 90));
        assert_eq!(
            (db.stored_at, db.refresh.refreshed_at),
            (at(90), Some(at(90)))
        );
        let late = begin(&mut db.clone(), &start("y"), at(90));
        assert_eq!(late, BeginRefresh::Newer(db.clone()));

        // The answer of the store was lost, and the result is written again.
        let again = finish(
            &mut db,
            &ticket,
            &RefreshResult::Renewed(sealed("t2")),
            at(91),
        );
        assert_eq!(
            (again, db.version),
            (FinishRefresh::Stored { version: 8 }, 8)
        );
    }

    #[test]
    fn an_old_token_that_comes_back_is_not_sent() {
        let (ticket, mut db) = go(stored("t1"), &start("x"), 0);
        finish(
            &mut db,
            &ticket,
            &RefreshResult::Renewed(sealed("t2")),
            at(1),
        );
        let db = login_again(db, "t1");
        assert_eq!(
            refused(&db, 501),
            BeginRefresh::Blocked(BlockReason::RotatedOut)
        );
    }

    #[test]
    fn a_provider_can_keep_the_token() {
        let (ticket, mut db) = go(stored("t1"), &start("x"), 0);
        finish(
            &mut db,
            &ticket,
            &RefreshResult::Renewed(sealed("t1")),
            at(1),
        );
        assert_eq!(db.refresh.block, None);
        go_again(db, 2);
    }

    #[test]
    fn a_lost_token_needs_a_new_login() {
        for reason in [BlockReason::Rejected, BlockReason::UnknownOutcome] {
            let (ticket, mut db) = go(stored("t1"), &start("x"), 0);
            let result = RefreshResult::Lost {
                code: "invalid_grant",
                reason,
            };
            assert_eq!(
                finish(&mut db, &ticket, &result, at(1)),
                FinishRefresh::Recorded
            );
            assert_eq!(refused(&db, 99_999), BeginRefresh::Blocked(reason));

            // The same token again does not help. A new token does.
            let db = login_again(db, "t1");
            assert_eq!(refused(&db, 501), BeginRefresh::Blocked(reason));
            go_again(login_again(db, "t2"), 501);
        }
    }

    #[test]
    fn a_failure_that_did_not_use_the_token_waits() {
        let (ticket, mut db) = go(stored("t1"), &start("x"), 0);
        assert_eq!(
            finish(&mut db, &ticket, &not_used(30), at(1)),
            FinishRefresh::Recorded
        );
        assert_eq!(refused(&db, 29), BeginRefresh::Wait { until: at(30) });
        assert_eq!(db.refresh.last_error.as_deref(), Some("http_429"));

        let (ticket, mut db) = go_again(db, 30);
        assert_eq!(ticket.failures, 1);
        finish(&mut db, &ticket, &not_used(99), at(31));
        let (ticket, mut db) = go_again(db, 99);
        assert_eq!(ticket.failures, 2);
        finish(
            &mut db,
            &ticket,
            &RefreshResult::Renewed(sealed("t2")),
            at(100),
        );
        assert_eq!((db.refresh.failures, db.refresh.retry_at), (0, None));
    }

    #[test]
    fn a_slow_replica_can_still_report() {
        let (ticket, mut db) = go(stored("t1"), &start("x"), 0);
        cut_off(&mut db, 60);
        assert_eq!(
            finish(&mut db, &ticket, &not_used(90), at(70)),
            FinishRefresh::Recorded
        );
        assert_eq!(refused(&db, 89), BeginRefresh::Wait { until: at(90) });
        go_again(db, 90);

        let (ticket, mut db) = go(stored("t1"), &start("x"), 0);
        cut_off(&mut db, 60);
        let rejected = RefreshResult::Lost {
            code: "invalid_grant",
            reason: BlockReason::Rejected,
        };
        finish(&mut db, &ticket, &rejected, at(70));
        assert_eq!(
            refused(&db, 71),
            BeginRefresh::Blocked(BlockReason::Rejected)
        );
    }

    #[test]
    fn a_lock_that_was_never_given_opens_nothing() {
        let (ticket, mut db) = go(stored("t1"), &start("x"), 0);
        let lost = RefreshResult::Lost {
            code: "timeout",
            reason: BlockReason::UnknownOutcome,
        };
        finish(&mut db, &ticket, &lost, at(1));
        // This caller lost the answer "Blocked", and gives back a lock that it does not have.
        let never = RefreshTicket {
            attempt_id: "never".into(),
            ..ticket
        };
        assert_eq!(
            finish(&mut db, &never, &not_used(2), at(2)),
            FinishRefresh::Superseded
        );
        let lost = BeginRefresh::Blocked(BlockReason::UnknownOutcome);
        assert_eq!(refused(&db, 3), lost);
    }

    #[test]
    fn a_late_result_never_harms_a_new_login() {
        let (ticket, db) = go(stored("t1"), &start("x"), 0);
        let mut db = login_again(db, "n1");
        let before = db.clone();
        let lost = RefreshResult::Lost {
            code: "invalid_grant",
            reason: BlockReason::Rejected,
        };
        for result in [RefreshResult::Renewed(sealed("t2")), not_used(9), lost] {
            assert_eq!(
                finish(&mut db, &ticket, &result, at(501)),
                FinishRefresh::Superseded
            );
            assert_eq!(db, before);
        }
    }

    #[test]
    fn storing_the_same_token_again_does_not_open_the_lock() {
        let (ticket, db) = go(stored("t1"), &start("x"), 0);
        let mut db = login_again(db, "t1");
        assert_eq!(refused(&db, 1), BeginRefresh::Busy);
        // The running refresh still delivers the successor of the stored token.
        let done = finish(
            &mut db,
            &ticket,
            &RefreshResult::Renewed(sealed("t2")),
            at(2),
        );
        assert_eq!(done, FinishRefresh::Stored { version: 9 });
        assert_eq!(db.sealed, sealed("t2"));
    }

    #[test]
    fn a_reusable_token_can_be_sent_again_after_a_crash() {
        let mut first = start("x");
        first.reusable_token = true;
        let (_, db) = go(stored("t1"), &first, 0);
        assert_eq!(refused(&db, 59), BeginRefresh::Busy);
        assert!(renewable(&db, 60));
        go(db, &first, 60);
    }

    #[test]
    fn a_login_without_a_refresh_token_is_not_renewable() {
        let mut db = stored("t1");
        db.sealed.refresh_fingerprint = None;
        assert!(!renewable(&db, 0));
        assert_eq!(refused(&db, 0), BeginRefresh::NotRenewable);
    }

    #[test]
    fn the_first_login_has_version_one() {
        let db = new_login(None, sealed("t1"), at(0));
        assert_eq!((db.version, db.refresh), (1, RefreshRecord::default()));
    }

    #[test]
    fn names_round_trip() {
        for r in [
            BlockReason::Rejected,
            BlockReason::UnknownOutcome,
            BlockReason::RotatedOut,
        ] {
            assert_eq!(crate::model::from_name(r.as_str()), Some(r));
        }
    }
}
