//! Fixtures that several test modules share.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use gateway_core::AppToken;
use gateway_runner::{
    Custody, CustodyConfig, Engine, InMemoryClassBStore, IssuedLease, MasterKey, MasterKeyring,
    ValidatedLogin,
};
use gateway_store::{AppTokenStore, InMemoryStore, UpsertAppTokenRequest};
use serde_json::{json, Value};

pub const ACCOUNT: &str = "work@example.com";
/// A holder name of the internal runner. No app can have it.
pub const RUNNER: &str = "runner:app";

/// A clock that a test moves by hand.
#[derive(Clone)]
pub struct TestClock(Arc<Mutex<DateTime<Utc>>>);

impl TestClock {
    pub fn now(&self) -> DateTime<Utc> {
        *self.0.lock().expect("clock lock")
    }

    pub fn advance(&self, by: Duration) {
        *self.0.lock().expect("clock lock") += by;
    }
}

pub fn master_key(id: &str) -> MasterKey {
    let bytes: Vec<u8> = id.bytes().cycle().zip(0..32).map(|(b, i)| b ^ i).collect();
    MasterKey::from_bytes(id, &bytes).expect("valid test key")
}

/// A keyring that seals with the first id and still opens rows of the others.
pub fn keyring(ids: &[&str]) -> Arc<MasterKeyring> {
    let mut keys = ids.iter().map(|id| master_key(id));
    let active = keys.next().expect("at least one key");
    Arc::new(MasterKeyring::new(active, keys.collect()).expect("valid test keyring"))
}

/// A login file in the shape that the official CLI of `engine` writes.
pub fn login_json(engine: Engine, token: &str) -> Value {
    match engine {
        Engine::Agy => json!({"auth_method": "consumer", "token": {"access_token": token}}),
        Engine::Claude => json!({"claudeAiOauth": {"accessToken": token, "expiresAt": 1}}),
        Engine::Codex => {
            json!({"auth_mode": "chatgpt", "OPENAI_API_KEY": null, "tokens": {"access_token": token}})
        }
        Engine::Grok => json!({"https://auth.x.ai::client": {"key": token}}),
    }
}

/// An unsigned JWT with `claims`.
pub fn jwt(claims: &Value) -> String {
    let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
    format!(
        "{}.{}.c2lnbmF0dXJl",
        part(&json!({"alg": "RS256"})),
        part(claims)
    )
}

/// A login file that names the vendor account `owner`, in the way of its engine.
pub fn login_of(engine: Engine, token: &str, owner: &str) -> ValidatedLogin {
    let mut file = login_json(engine, token);
    match engine {
        Engine::Agy => file["id_token"] = json!(jwt(&json!({"sub": owner}))),
        Engine::Claude => file["organizationUuid"] = json!(owner),
        Engine::Codex => {
            let claims = json!({"https://api.openai.com/auth": {"chatgpt_account_id": owner}});
            file["tokens"]["id_token"] = json!(jwt(&claims));
        }
        Engine::Grok => file["https://auth.x.ai::client"]["user_id"] = json!(owner),
    }
    ValidatedLogin::from_value(engine, &file).expect("valid test login")
}

pub fn login(engine: Engine, token: &str) -> ValidatedLogin {
    ValidatedLogin::from_value(engine, &login_json(engine, token)).expect("valid test login")
}

/// Custody over an in-memory store with a clock that the test moves.
pub struct Vault {
    pub clock: TestClock,
    pub store: Arc<InMemoryClassBStore>,
    pub custody: Custody,
}

impl Vault {
    pub fn new() -> Self {
        Self::with_keys(keyring(&["k1"]))
    }

    pub fn with_keys(keys: Arc<MasterKeyring>) -> Self {
        Self::with_config(keys, CustodyConfig::default())
    }

    pub fn with_config(keys: Arc<MasterKeyring>, config: CustodyConfig) -> Self {
        let clock = TestClock(Arc::new(Mutex::new(Utc::now())));
        let now = clock.clone();
        let store = Arc::new(InMemoryClassBStore::with_clock(move || now.now()));
        let custody = Custody::new(store.clone(), keys, config).expect("valid configuration");
        Self {
            clock,
            store,
            custody,
        }
    }

    pub async fn enrol(&self, engine: Engine, account_id: &str, token: &str) {
        self.custody
            .enrol(account_id, &login(engine, token), false)
            .await
            .expect("the login is stored");
    }

    pub async fn issue(&self, engine: Engine, holder: &str) -> IssuedLease {
        self.custody
            .issue_lease(engine, None, holder, None)
            .await
            .expect("a login is free")
    }

    pub async fn can_lease(&self, engine: Engine, account_id: &str) -> bool {
        let issued = self
            .custody
            .issue_lease(engine, Some(account_id), "probe", None)
            .await;
        issued.is_ok()
    }
}

/// Registers an app with `scopes` and returns its bearer token.
pub async fn app_token(store: &InMemoryStore, name: &str, scopes: &[&str]) -> String {
    let token = AppToken::generate().expect("random source");
    store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: name.to_string(),
            new_token_hash: token.hash(),
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: Some(scopes.iter().map(|scope| (*scope).to_string()).collect()),
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: Utc::now(),
        })
        .await
        .expect("the app is stored");
    token.expose().to_string()
}
