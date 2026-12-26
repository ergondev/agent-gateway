use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use gateway_core::{CredentialKind, ProviderKind, Track};
use gateway_store::StoreError;
use serde::de::value::{Error as ValueError, StrDeserializer};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::cooldown::Cooldown;
use crate::quota::QuotaWindow;
use crate::store::deleted_account;

/// Longest name of a pool, account, engine, or tag, in bytes.
pub const MAX_NAME_LEN: usize = 128;

/// Longest model id, in bytes.
pub const MAX_MODEL_LEN: usize = 256;

/// How a pool shares new sessions between its accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    /// Uses the lowest priority number first. Accounts of equal priority share by weight and health.
    Priority,
    /// Uses the healthiest account first, which is the one with the most quota left.
    LeastUsed,
    /// Gives every account a turn, in order. Priority, weight, and health have no effect.
    RoundRobin,
}

impl Strategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Priority => "priority",
            Self::LeastUsed => "least_used",
            Self::RoundRobin => "round_robin",
        }
    }
}

fn default_true() -> bool {
    true
}

/// A group of accounts of one provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pool {
    pub name: String,
    pub provider: ProviderKind,
    pub strategy: Strategy,
    /// Percent of quota USED at which an account is held back. `None` means 100.
    pub reserve_threshold_pct: Option<u8>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Pool {
    pub fn new(name: impl Into<String>, provider: ProviderKind, strategy: Strategy) -> Self {
        Self {
            name: name.into(),
            provider,
            strategy,
            reserve_threshold_pct: None,
            enabled: true,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        check_name("pool name", &self.name)?;
        if self
            .reserve_threshold_pct
            .is_some_and(|pct| !(1..=100).contains(&pct))
        {
            return Err(StoreError::InvalidInput(
                "reserve_threshold_pct must be 1 to 100".to_string(),
            ));
        }
        Ok(())
    }
}

/// Partial update for an existing [`Pool`]. `None` fields remain unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PoolPatch {
    pub strategy: Option<Strategy>,
    /// `Some(None)` clears the threshold; `Some(Some(pct))` sets it; `None` leaves it unchanged.
    pub reserve_threshold_pct: Option<Option<u8>>,
    pub enabled: Option<bool>,
}

impl PoolPatch {
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        if self
            .reserve_threshold_pct
            .flatten()
            .is_some_and(|pct| !(1..=100).contains(&pct))
        {
            return Err(StoreError::InvalidInput(
                "reserve_threshold_pct must be 1 to 100".to_string(),
            ));
        }
        Ok(())
    }
}

/// Partial update for an existing [`Account`]. `None` fields remain unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountPatch {
    pub pool: Option<String>,
    pub priority: Option<i32>,
    pub enabled: Option<bool>,
}

impl AccountPatch {
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        if let Some(ref pool) = self.pool {
            check_name("pool name", pool)?;
        }
        Ok(())
    }
}

/// One login or key of a provider.
///
/// Provider and auth class never change after the account is created. Otherwise stored credentials
/// could end up on the wrong [`Track`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    /// Names this account for as long as it exists. The store sets it when it creates the account.
    /// An account that is deleted and created again has the same id, but another uid.
    ///
    /// `None` until a store returns the account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    pub pool: String,
    pub provider: ProviderKind,
    /// Runtime that serves the account, such as an official SDK or CLI. `None` means any.
    pub engine: Option<String>,
    /// How the account signs in. It decides which [`Track`] can use the account.
    pub auth_class: CredentialKind,
    /// Optional explicit routing track configured for this account (notably preserves track for
    /// `CredentialKind::None` accounts that are valid on either track).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track: Option<Track>,
    /// The lowest number is used first.
    pub priority: i32,
    /// Share of new sessions between accounts of equal priority.
    pub weight: u16,
    /// Percent of quota that must REMAIN. When only this is left, the account gets no more requests.
    /// `None` leaves the decision to [`Pool::reserve_threshold_pct`].
    pub min_remaining_pct: Option<u8>,
    pub enabled: bool,
    pub tags: BTreeSet<String>,
}

impl Account {
    /// An enabled account with priority 0 and weight 1.
    pub fn new(
        id: impl Into<String>,
        pool: impl Into<String>,
        provider: ProviderKind,
        auth_class: CredentialKind,
    ) -> Self {
        Self {
            id: id.into(),
            uid: None,
            pool: pool.into(),
            provider,
            engine: None,
            auth_class,
            track: None,
            priority: 0,
            weight: 1,
            min_remaining_pct: None,
            enabled: true,
            tags: BTreeSet::new(),
        }
    }

    /// Effective routing track for this account: uses the explicitly configured [`Self::track`]
    /// when set, otherwise infers it from [`Self::auth_class`].
    pub fn effective_track(&self) -> Track {
        self.track.unwrap_or(match self.auth_class {
            CredentialKind::OAuth => Track::OAuthOfficialSdkCli,
            CredentialKind::ApiKey
            | CredentialKind::Local
            | CredentialKind::AiCloudSso
            | CredentialKind::None => Track::DirectHttp,
        })
    }

    /// Names this account, and not only its id. `None` when no store has returned it yet.
    pub fn reference(&self) -> Option<AccountRef> {
        Some(AccountRef {
            id: self.id.clone(),
            uid: self.uid.clone()?,
            provider: self.provider,
            auth_class: self.auth_class,
        })
    }

    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        check_name("account id", &self.id)?;
        check_name("pool name", &self.pool)?;
        if let Some(engine) = &self.engine {
            check_name("engine", engine)?;
        }
        for tag in &self.tags {
            check_name("tag", tag)?;
        }
        if self.weight == 0 {
            return Err(StoreError::InvalidInput(
                "weight must be at least 1; disable the account to take it out of use".to_string(),
            ));
        }
        if self.min_remaining_pct.is_some_and(|pct| pct > 99) {
            return Err(StoreError::InvalidInput(
                "min_remaining_pct must be 0 to 99".to_string(),
            ));
        }
        if let Some(track) = self.track {
            if !track_allows(track, self.auth_class) {
                return Err(StoreError::InvalidInput(format!(
                    "track {:?} is not allowed with auth_class {}",
                    track,
                    self.auth_class.as_str()
                )));
            }
        }
        Ok(())
    }

    /// Checks that this change is meant for the account that is stored now.
    pub(crate) fn check_same_identity(&self, stored: &Account) -> Result<(), StoreError> {
        if self.uid.is_some() && self.uid != stored.uid {
            return Err(deleted_account(&self.id));
        }
        if (self.provider, self.auth_class) != (stored.provider, stored.auth_class) {
            return Err(StoreError::Conflict(format!(
                "account {:?} exists with provider {} and auth class {}; create a new account instead",
                stored.id,
                stored.provider.as_str(),
                stored.auth_class.as_str()
            )));
        }
        Ok(())
    }
}

/// The account that credentials belong to.
///
/// An id can be used again after its account was deleted, also for another provider or for another
/// kind of credential. So every call that reads or changes credentials names all four parts. When
/// one of them differs, the store acts as if the account did not exist.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AccountRef {
    pub id: String,
    pub uid: String,
    pub provider: ProviderKind,
    pub auth_class: CredentialKind,
}

/// The login of an account, as far as selection needs to know it. It holds no secret.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoginState {
    pub stored: bool,
    /// When the stored access token ends. `None` when it has no known end.
    pub expires_at: Option<DateTime<Utc>>,
    /// True when a refresh token is stored that can still be sent.
    pub renewable: bool,
    /// No refresh starts before this time.
    pub refresh_retry_at: Option<DateTime<Utc>>,
}

/// An account with everything that selection needs.
#[derive(Debug, Clone, PartialEq)]
pub struct AccountState {
    pub account: Account,
    pub login: LoginState,
    /// Only those that count for the model that was asked for.
    pub cooldowns: Vec<Cooldown>,
    /// Only those that count for the model that was asked for.
    pub windows: Vec<QuotaWindow>,
}

/// A pool with the state of its accounts, ordered by account id.
#[derive(Debug, Clone, PartialEq)]
pub struct PoolState {
    pub pool: Pool,
    pub accounts: Vec<AccountState>,
    /// Ids of accounts that this version of the gateway cannot read, for example because a newer
    /// version added their provider. They must not stop the other accounts.
    pub unreadable: Vec<String>,
}

/// A stored pool with its timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPool {
    pub pool: Pool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A stored account with its live state and timestamps.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredAccount {
    pub state: AccountState,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// True when requests of `track` can use accounts of `auth_class`.
///
/// An OAuth login never serves direct HTTP, and an API key never serves the official SDK or CLI
/// track. The guard in `gateway-core` checks the credential itself again before use.
pub fn track_allows(track: Track, auth_class: CredentialKind) -> bool {
    match track {
        Track::DirectHttp => auth_class != CredentialKind::OAuth,
        Track::OAuthOfficialSdkCli => {
            matches!(auth_class, CredentialKind::OAuth | CredentialKind::None)
        }
    }
}

pub(crate) fn check_name(what: &str, value: &str) -> Result<(), StoreError> {
    let allowed = |b: u8| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/' | b'@' | b'+')
    };
    if value.is_empty() || value.len() > MAX_NAME_LEN || !value.bytes().all(allowed) {
        return Err(StoreError::InvalidInput(format!(
            "{what} must be 1 to {MAX_NAME_LEN} characters of [A-Za-z0-9._:/@+-]"
        )));
    }
    Ok(())
}

/// Storage key of a model: lower case, and empty for the whole account.
pub(crate) fn model_key(model: Option<&str>) -> Result<String, StoreError> {
    let Some(model) = model else {
        return Ok(String::new());
    };
    if model.is_empty()
        || model.len() > MAX_MODEL_LEN
        || !model.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(StoreError::InvalidInput(format!(
            "model must be 1 to {MAX_MODEL_LEN} printable ASCII characters without spaces"
        )));
    }
    Ok(model.to_ascii_lowercase())
}

/// The reverse of [`model_key`].
pub(crate) fn model_from_key(key: String) -> Option<String> {
    (!key.is_empty()).then_some(key)
}

/// True when a limit for `limited` counts for a request for `requested`.
pub(crate) fn limit_applies(limited: Option<&str>, requested: Option<&str>) -> bool {
    limited.is_none_or(|own| requested.is_some_and(|model| model.eq_ignore_ascii_case(own)))
}

/// Reads an enum from the name that serde gives it.
pub(crate) fn from_name<T: DeserializeOwned>(name: &str) -> Option<T> {
    T::deserialize(StrDeserializer::<ValueError>::new(name)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_and_api_keys_never_share_a_track() {
        use CredentialKind::{AiCloudSso, ApiKey, Local, None, OAuth};
        for (kind, direct, sdk) in [
            (ApiKey, true, false),
            (AiCloudSso, true, false),
            (Local, true, false),
            (None, true, true),
            (OAuth, false, true),
        ] {
            assert_eq!(track_allows(Track::DirectHttp, kind), direct, "{kind:?}");
            assert_eq!(
                track_allows(Track::OAuthOfficialSdkCli, kind),
                sdk,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn names_and_limits_are_checked() {
        let account = |edit: fn(&mut Account)| {
            let mut a = Account::new("a", "p", ProviderKind::OpenAi, CredentialKind::ApiKey);
            edit(&mut a);
            a.validate().is_ok()
        };
        assert!(account(|_| {}));
        assert!(account(|a| a.min_remaining_pct = Some(99)));
        assert!(!account(|a| a.min_remaining_pct = Some(100)));
        assert!(!account(|a| a.weight = 0));
        assert!(!account(|a| a.id = String::new()));
        assert!(!account(|a| a.id = "a\nb".to_string()));
        assert!(!account(|a| a.engine = Some("x y".to_string())));
        assert!(!account(
            |a| a.tags = BTreeSet::from(["x".repeat(MAX_NAME_LEN + 1)])
        ));

        let mut pool = Pool::new("p", ProviderKind::OpenAi, Strategy::Priority);
        for (pct, ok) in [
            (Some(0), false),
            (Some(1), true),
            (Some(100), true),
            (Some(101), false),
            (None, true),
        ] {
            pool.reserve_threshold_pct = pct;
            assert_eq!(pool.validate().is_ok(), ok, "{pct:?}");
        }
    }

    #[test]
    fn a_model_has_one_key() {
        assert_eq!(model_key(None).unwrap(), "");
        assert_eq!(model_key(Some("Org/Model@1:0")).unwrap(), "org/model@1:0");
        for bad in [
            "",
            " gpt",
            "gpt\n5",
            "gpt 5",
            "modèle",
            &"x".repeat(MAX_MODEL_LEN + 1),
        ] {
            assert!(model_key(Some(bad)).is_err(), "{bad:?}");
        }
        assert!(limit_applies(None, None));
        assert!(limit_applies(None, Some("gpt-5")));
        assert!(limit_applies(Some("gpt-5"), Some("GPT-5")));
        assert!(!limit_applies(Some("gpt-5"), Some("gpt-5-mini")));
        assert!(!limit_applies(Some("gpt-5"), None));
    }

    #[test]
    fn names_round_trip() {
        for s in [
            Strategy::Priority,
            Strategy::LeastUsed,
            Strategy::RoundRobin,
        ] {
            assert_eq!(from_name(s.as_str()), Some(s));
        }
        assert_eq!(from_name::<Strategy>("random"), None);
        for p in [
            ProviderKind::OpenAi,
            ProviderKind::VertexAi,
            ProviderKind::CloudflareAiGateway,
            ProviderKind::LocalLlm,
            ProviderKind::ElevenLabs,
        ] {
            assert_eq!(from_name(p.as_str()), Some(p));
        }
        assert_eq!(from_name::<ProviderKind>("kimi"), None, "retired");
        for k in [
            CredentialKind::ApiKey,
            CredentialKind::AiCloudSso,
            CredentialKind::OAuth,
        ] {
            assert_eq!(from_name(k.as_str()), Some(k));
        }
    }
}
