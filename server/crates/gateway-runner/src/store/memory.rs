use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use super::{
    ClassBStore, IssueRequest, NewSession, RenewRequest, RevokedLease, SessionEnd, SessionUsage,
    StoredLogin,
};
use crate::crypto::SealedLogin;
use crate::engine::Engine;
use crate::error::ClassBError;
use crate::lease::{self, Lease, LeaseSlot, Revoker};
use crate::route_class::CooldownOrder;

type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

struct LoginRow {
    sealed: SealedLogin,
    slot: LeaseSlot,
    last_leased_at: Option<DateTime<Utc>>,
    cooldown_until: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct Inner {
    logins: BTreeMap<(Engine, String), LoginRow>,
    leases: BTreeMap<String, Lease>,
    sessions: BTreeMap<String, (NewSession, Option<(SessionEnd, SessionUsage)>)>,
}

/// In-memory [`ClassBStore`] for tests and local development.
pub struct InMemoryClassBStore {
    inner: Mutex<Inner>,
    clock: Clock,
}

impl Default for InMemoryClassBStore {
    fn default() -> Self {
        Self::with_clock(Utc::now)
    }
}

impl InMemoryClassBStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Uses `clock` for every lease decision, so tests can move time.
    pub fn with_clock(clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            clock: Arc::new(clock),
        }
    }

    /// The encrypted row of one account.
    pub fn sealed_login(&self, engine: Engine, account_id: &str) -> Option<SealedLogin> {
        self.lock()
            .logins
            .get(&(engine, account_id.to_string()))
            .map(|row| row.sealed.clone())
    }

    /// Final state and usage of a finished session.
    pub fn finished_session(&self, session_id: &str) -> Option<(SessionEnd, SessionUsage)> {
        self.lock().sessions.get(session_id)?.1
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }
}

/// Loads a lease of `engine` together with the login row it was issued on.
fn lease_and_login<'a>(
    inner: &'a mut Inner,
    engine: Engine,
    lease_id: &str,
) -> Result<(&'a mut Lease, &'a mut LoginRow), ClassBError> {
    let lease = inner
        .leases
        .get_mut(lease_id)
        .filter(|lease| lease.engine == engine)
        .ok_or(ClassBError::LeaseNotFound)?;
    let row = inner
        .logins
        .get_mut(&(engine, lease.account_id.clone()))
        .ok_or(ClassBError::LeaseNotFound)?;
    Ok((lease, row))
}

#[async_trait]
impl ClassBStore for InMemoryClassBStore {
    async fn enrol(&self, login: StoredLogin, end_active_lease: bool) -> Result<(), ClassBError> {
        let now = self.now();
        let mut inner = self.lock();
        let inner = &mut *inner;
        let key = (login.engine, login.account_id);
        if let Some(row) = inner.logins.get_mut(&key) {
            if !row.slot.is_free(now) && !end_active_lease {
                return Err(ClassBError::LoginInUse);
            }
            if let Some(old) = row
                .slot
                .lease_id
                .as_ref()
                .and_then(|id| inner.leases.get_mut(id))
            {
                if old.is_live(now) {
                    lease::revoke(old, &mut row.slot, &Revoker::Operator, now)?;
                } else {
                    lease::supersede(old, now);
                }
            }
            row.slot = LeaseSlot::default();
            row.cooldown_until = None;
            row.sealed = login.sealed;
            return Ok(());
        }
        inner.logins.insert(
            key,
            LoginRow {
                sealed: login.sealed,
                slot: LeaseSlot::default(),
                last_leased_at: None,
                cooldown_until: None,
            },
        );
        Ok(())
    }

    async fn issue_lease(
        &self,
        request: IssueRequest,
    ) -> Result<(Lease, SealedLogin), ClassBError> {
        let now = self.now();
        let mut inner = self.lock();
        let inner = &mut *inner;
        let ((_, account_id), row) = inner
            .logins
            .iter_mut()
            .filter(|((engine, account), row)| {
                *engine == request.engine
                    && request.account_id.as_ref().is_none_or(|id| id == account)
                    && row.slot.is_free(now)
                    && row.cooldown_until.is_none_or(|until| until <= now)
            })
            .min_by_key(|((_, account), row)| (row.last_leased_at, account.clone()))
            .ok_or(ClassBError::NoLoginAvailable)?;
        let (lease, slot) = lease::issue(
            request.lease_id,
            request.engine,
            account_id.clone(),
            request.holder,
            request.ttl,
            now,
        )?;
        if let Some(old) = row
            .slot
            .lease_id
            .as_ref()
            .and_then(|id| inner.leases.get_mut(id))
        {
            lease::supersede(old, now);
        }
        row.slot = slot;
        row.last_leased_at = Some(now);
        inner.leases.insert(lease.lease_id.clone(), lease.clone());
        Ok((lease, row.sealed.clone()))
    }

    async fn find_lease(
        &self,
        engine: Engine,
        lease_id: &str,
    ) -> Result<Option<Lease>, ClassBError> {
        let inner = self.lock();
        let lease = inner.leases.get(lease_id);
        Ok(lease.filter(|lease| lease.engine == engine).cloned())
    }

    async fn find_login(
        &self,
        engine: Engine,
        account_id: &str,
    ) -> Result<Option<SealedLogin>, ClassBError> {
        Ok(self.sealed_login(engine, account_id))
    }

    async fn renew_lease(&self, request: RenewRequest) -> Result<Lease, ClassBError> {
        let now = self.now();
        let mut inner = self.lock();
        let (lease, row) = lease_and_login(&mut inner, request.engine, &request.lease_id)?;
        lease::renew(
            lease,
            &mut row.slot,
            &request.holder,
            request.ttl,
            request.max_lifetime,
            now,
        )?;
        if let Some(sealed) = request.updated {
            row.sealed = sealed;
        }
        Ok(lease.clone())
    }

    async fn revoke_lease(
        &self,
        engine: Engine,
        lease_id: &str,
        revoker: &Revoker,
        updated: Option<SealedLogin>,
    ) -> Result<RevokedLease, ClassBError> {
        let now = self.now();
        let mut inner = self.lock();
        let (lease, row) = lease_and_login(&mut inner, engine, lease_id)?;
        let accepts_login = lease::revoke(lease, &mut row.slot, revoker, now)?;
        let updated = updated.filter(|_| accepts_login);
        let login_stored = updated.is_some();
        if let Some(sealed) = updated {
            row.sealed = sealed;
        }
        Ok(RevokedLease {
            lease: lease.clone(),
            login_stored,
        })
    }

    async fn cool_down(&self, order: &CooldownOrder) -> Result<(), ClassBError> {
        let until = self.now().checked_add_signed(order.duration());
        let mut inner = self.lock();
        let key = (order.engine(), order.account_id().to_string());
        if let Some(row) = inner.logins.get_mut(&key) {
            row.cooldown_until = row.cooldown_until.max(until);
        }
        Ok(())
    }

    async fn logins_on_other_keys(
        &self,
        active_key_id: &str,
    ) -> Result<Vec<StoredLogin>, ClassBError> {
        let inner = self.lock();
        Ok(inner
            .logins
            .iter()
            .filter(|(_, row)| row.sealed.key_id != active_key_id)
            .map(|((engine, account_id), row)| StoredLogin {
                engine: *engine,
                account_id: account_id.clone(),
                sealed: row.sealed.clone(),
            })
            .collect())
    }

    async fn replace_key_wrap(
        &self,
        old: &StoredLogin,
        new: &SealedLogin,
    ) -> Result<bool, ClassBError> {
        let mut inner = self.lock();
        let row = inner
            .logins
            .get_mut(&(old.engine, old.account_id.clone()))
            .filter(|row| row.sealed == old.sealed);
        Ok(row.map(|row| row.sealed = new.clone()).is_some())
    }

    async fn start_session(&self, session: &NewSession) -> Result<(), ClassBError> {
        self.lock()
            .sessions
            .insert(session.session_id.clone(), (session.clone(), None));
        Ok(())
    }

    async fn finish_session(
        &self,
        session_id: &str,
        end: SessionEnd,
        usage: SessionUsage,
    ) -> Result<(), ClassBError> {
        if let Some((_, result @ None)) = self.lock().sessions.get_mut(session_id) {
            *result = Some((end, usage));
        }
        Ok(())
    }
}
