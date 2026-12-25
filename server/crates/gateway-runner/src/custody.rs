//! Encrypted custody of OAuth logins and the leases that hand them out.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use gateway_store::StoreError;
use tokio::time::timeout;

use crate::crypto::{random_id, MasterKeyring, SealedLogin};
use crate::engine::Engine;
use crate::error::ClassBError;
use crate::lease::{Lease, Revoker};
use crate::login::{guard_json, ValidatedLogin};
use crate::route_class::CooldownOrder;
use crate::store::{
    ClassBStore, IssueRequest, NewSession, RevokedLease, SessionEnd, SessionUsage, StoredLogin,
};

const MAX_ACCOUNT_ID_LEN: usize = 128;

/// Lease lengths, the login size limit and the patience with the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyConfig {
    pub default_ttl: Duration,
    pub max_ttl: Duration,
    pub max_login_bytes: usize,
    /// A store call that takes longer counts as an outage. A database that hangs therefore cannot
    /// hold a request, or a CLI past the end of its lease.
    pub store_timeout: Duration,
}

impl Default for CustodyConfig {
    fn default() -> Self {
        Self {
            default_ttl: Duration::from_secs(15 * 60),
            max_ttl: Duration::from_secs(60 * 60),
            max_login_bytes: 256 * 1024,
            store_timeout: Duration::from_secs(10),
        }
    }
}

/// A new lease and the login its holder may use until the lease ends.
#[derive(Debug, Clone)]
pub struct IssuedLease {
    pub lease: Lease,
    pub login: ValidatedLogin,
}

/// Seals logins, issues leases and takes updated logins back.
#[derive(Clone)]
pub struct Custody {
    store: Arc<dyn ClassBStore>,
    keys: Arc<MasterKeyring>,
    config: CustodyConfig,
}

impl Custody {
    pub fn new(
        store: Arc<dyn ClassBStore>,
        keys: Arc<MasterKeyring>,
        config: CustodyConfig,
    ) -> Result<Self, ClassBError> {
        if config.default_ttl.is_zero() || config.default_ttl > config.max_ttl {
            return Err(ClassBError::InvalidRequest(
                "default_ttl must be positive and at most max_ttl".to_string(),
            ));
        }
        if config.store_timeout.is_zero() {
            return Err(ClassBError::InvalidRequest(
                "store_timeout must be positive".to_string(),
            ));
        }
        Ok(Self {
            store,
            keys,
            config,
        })
    }

    pub fn config(&self) -> &CustodyConfig {
        &self.config
    }

    pub fn store(&self) -> &Arc<dyn ClassBStore> {
        &self.store
    }

    /// Stores a login that its owner created with the official CLI.
    pub async fn enrol(
        &self,
        account_id: &str,
        login: &ValidatedLogin,
        end_active_lease: bool,
    ) -> Result<(), ClassBError> {
        validate_account_id(login.engine(), account_id)?;
        let stored = StoredLogin {
            engine: login.engine(),
            account_id: account_id.to_string(),
            sealed: self.seal(account_id, login)?,
        };
        self.bounded(self.store.enrol(stored, end_active_lease))
            .await?;
        tracing::info!(engine = %login.engine(), account_id, "Class B login enrolled");
        Ok(())
    }

    /// Leases a login to `holder`, which names one app. Without `account_id` the store picks the
    /// least recently leased login of the engine.
    pub async fn issue_lease(
        &self,
        engine: Engine,
        account_id: Option<&str>,
        holder: &str,
        ttl: Option<Duration>,
    ) -> Result<IssuedLease, ClassBError> {
        if let Some(account_id) = account_id {
            validate_account_id(engine, account_id)?;
        }
        let request = IssueRequest {
            lease_id: random_id("cbl_")?,
            engine,
            account_id: account_id.map(str::to_string),
            holder: holder.to_string(),
            ttl: self.ttl(ttl)?,
        };
        let (lease, sealed) = self.bounded(self.store.issue_lease(request)).await?;
        match self.open(&lease, &sealed) {
            Ok(login) => {
                tracing::info!(%engine, account_id = %lease.account_id, lease_id = %lease.lease_id, holder, "Class B lease issued");
                Ok(IssuedLease { lease, login })
            }
            Err(err) => {
                tracing::error!(%engine, account_id = %lease.account_id, error = %err, "stored Class B login cannot be opened");
                // Nobody received the login, so the lease can end at once.
                self.revoke_lease(
                    engine,
                    &lease.lease_id,
                    &Revoker::Holder(holder.to_string()),
                    None,
                )
                .await?;
                Err(err)
            }
        }
    }

    /// Extends a live lease of `holder` and stores its refreshed login, if any.
    pub async fn renew_lease(
        &self,
        engine: Engine,
        lease_id: &str,
        holder: &str,
        ttl: Option<Duration>,
        updated: Option<&ValidatedLogin>,
    ) -> Result<Lease, ClassBError> {
        let ttl = self.ttl(ttl)?;
        let sealed = self.seal_update(engine, lease_id, updated).await?;
        let renewal = self
            .store
            .renew_lease(engine, lease_id, holder, ttl, sealed);
        self.bounded(renewal).await
    }

    /// Ends a lease. Its holder may hand a refreshed login back with this call.
    pub async fn revoke_lease(
        &self,
        engine: Engine,
        lease_id: &str,
        revoker: &Revoker,
        updated: Option<&ValidatedLogin>,
    ) -> Result<RevokedLease, ClassBError> {
        let sealed = self.seal_update(engine, lease_id, updated).await?;
        let revocation = self.store.revoke_lease(engine, lease_id, revoker, sealed);
        let revoked = self.bounded(revocation).await?;
        tracing::info!(%engine, account_id = %revoked.lease.account_id, lease_id, login_stored = revoked.login_stored, "Class B lease ended");
        Ok(revoked)
    }

    /// Keeps a login out of new leases. Only a failed `model` call can give such an order.
    pub async fn cool_down(&self, order: &CooldownOrder) -> Result<(), ClassBError> {
        self.bounded(self.store.cool_down(order)).await
    }

    /// Moves every stored login to the active master key. Returns how many rows changed.
    ///
    /// Every replica must hold the new key before this runs, or it cannot open the changed rows.
    pub async fn rewrap(&self) -> Result<usize, ClassBError> {
        let mut changed = 0;
        let old_rows = self.store.logins_on_other_keys(self.keys.active_key_id());
        for old in self.bounded(old_rows).await? {
            let Some(new) = self.keys.rewrap(old.engine, &old.account_id, &old.sealed)? else {
                continue;
            };
            let replaced = self.store.replace_key_wrap(&old, &new);
            if self.bounded(replaced).await? {
                changed += 1;
            }
        }
        Ok(changed)
    }

    pub(crate) async fn start_session(&self, session: &NewSession) -> Result<(), ClassBError> {
        self.bounded(self.store.start_session(session)).await
    }

    pub(crate) async fn finish_session(
        &self,
        session_id: &str,
        end: SessionEnd,
        usage: SessionUsage,
    ) -> Result<(), ClassBError> {
        self.bounded(self.store.finish_session(session_id, end, usage))
            .await
    }

    async fn bounded<T>(
        &self,
        call: impl Future<Output = Result<T, ClassBError>>,
    ) -> Result<T, ClassBError> {
        let answer = timeout(self.config.store_timeout, call).await;
        answer.unwrap_or_else(|_| {
            let message = "the store did not answer in time".to_string();
            Err(StoreError::Unavailable(message).into())
        })
    }

    fn ttl(&self, requested: Option<Duration>) -> Result<chrono::Duration, ClassBError> {
        let ttl = requested.unwrap_or(self.config.default_ttl);
        if ttl.is_zero() || ttl > self.config.max_ttl {
            return Err(ClassBError::InvalidRequest(format!(
                "ttl_secs must be between 1 and {}",
                self.config.max_ttl.as_secs()
            )));
        }
        chrono::Duration::from_std(ttl)
            .map_err(|_| ClassBError::InvalidRequest("ttl_secs is too large".to_string()))
    }

    pub(crate) fn check_size(&self, login: &[u8]) -> Result<(), ClassBError> {
        if login.len() > self.config.max_login_bytes {
            return Err(ClassBError::InvalidLogin("the login file is too large"));
        }
        Ok(())
    }

    fn seal(&self, account_id: &str, login: &ValidatedLogin) -> Result<SealedLogin, ClassBError> {
        self.check_size(login.expose())?;
        Ok(self.keys.seal(login.engine(), account_id, login.expose())?)
    }

    fn open(&self, lease: &Lease, sealed: &SealedLogin) -> Result<ValidatedLogin, ClassBError> {
        let plaintext = self.keys.open(lease.engine, &lease.account_id, sealed)?;
        // The guard runs again, so a rule added after enrolment also covers stored logins.
        ValidatedLogin::parse(lease.engine, plaintext.expose())
    }

    /// The seal binds the account, which only the lease row knows.
    async fn seal_update(
        &self,
        engine: Engine,
        lease_id: &str,
        updated: Option<&ValidatedLogin>,
    ) -> Result<Option<SealedLogin>, ClassBError> {
        let Some(login) = updated else {
            return Ok(None);
        };
        if login.engine() != engine {
            return Err(ClassBError::InvalidLogin("the login is for another engine"));
        }
        let lease = self
            .bounded(self.store.find_lease(engine, lease_id))
            .await?
            .ok_or(ClassBError::LeaseNotFound)?;
        self.seal(&lease.account_id, login).map(Some)
    }
}

/// Accepts an e-mail address and every id of an account pool. In a URL path, a slash is `%2F`.
fn validate_account_id(engine: Engine, account_id: &str) -> Result<(), ClassBError> {
    let valid = (1..=MAX_ACCOUNT_ID_LEN).contains(&account_id.len())
        && account_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/@+-".contains(&b));
    if !valid {
        return Err(ClassBError::InvalidRequest(format!(
            "account id must be 1 to {MAX_ACCOUNT_ID_LEN} characters from [A-Za-z0-9._:/@+-]"
        )));
    }
    // An API key pasted as an account id would reach logs and rows in plain text.
    guard_json(engine, &serde_json::Value::from(account_id))?;
    Ok(())
}
