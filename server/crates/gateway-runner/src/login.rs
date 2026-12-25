//! Validation of vendor login files before they enter custody.
//!
//! Every string in a file passes the shared OAuth-track guard, so a paid API key can never enter an
//! OAuth pool or a CLI auth file. The stored bytes are the bytes that were checked.
//!
//! A login file also names its account, in plain fields and in the claims of its JWTs. That catches a
//! file of another account, but it proves nothing about a file from an untrusted caller. Nobody
//! signed the plain fields, and the refresh token beside them is opaque. A caller could keep the names
//! and replace the token. Custody therefore takes a changed login only from the internal runner.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use gateway_core::{assert_oauth_track_allowed, GuardError, OAuthGuardInput};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::engine::Engine;
use crate::error::ClassBError;
use crate::secret::SecretBytes;

/// Shorter values, such as "Bearer" or a plan name, are not secrets worth scrubbing from output.
const MIN_SECRET_LEN: usize = 16;

/// Fields that name the vendor account, in the spelling of [`plain_name`].
const IDENTITY_FIELDS: &[&str] = &[
    "accountid",
    "accountuuid",
    "chatgptaccountid",
    "chatgptuserid",
    "email",
    "organizationid",
    "organizationuuid",
    "principalid",
    "sub",
    "teamid",
    "userid",
];

/// Every name of the vendor account that a login file holds, by field.
type Identity = BTreeMap<String, BTreeSet<String>>;

/// A login file that passed the guard and has the shape its official CLI writes.
#[derive(Clone)]
pub struct ValidatedLogin {
    engine: Engine,
    file: SecretBytes,
}

impl std::fmt::Debug for ValidatedLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedLogin")
            .field("engine", &self.engine)
            .field("file", &self.file)
            .finish()
    }
}

impl ValidatedLogin {
    pub fn parse(engine: Engine, raw: &[u8]) -> Result<Self, ClassBError> {
        let value = serde_json::from_slice(raw)
            .map_err(|_| ClassBError::InvalidLogin("the login must be a JSON object"))?;
        Self::from_value(engine, &value)
    }

    pub fn from_value(engine: Engine, value: &Value) -> Result<Self, ClassBError> {
        let object = value
            .as_object()
            .ok_or(ClassBError::InvalidLogin("the login must be a JSON object"))?;
        guard_json(engine, value)?;
        check_shape(engine, object)?;
        let file = serde_json::to_vec(value)
            .map_err(|_| ClassBError::InvalidLogin("the login cannot be encoded"))?;
        Ok(Self {
            engine,
            file: SecretBytes::new(file),
        })
    }

    pub fn engine(&self) -> Engine {
        self.engine
    }

    pub fn expose(&self) -> &[u8] {
        self.file.expose()
    }

    /// The file as JSON, for the one lease response that hands it to its holder.
    pub(crate) fn to_value(&self) -> Result<Value, ClassBError> {
        serde_json::from_slice(self.expose())
            .map_err(|_| ClassBError::InvalidLogin("the stored login is not JSON"))
    }

    /// Token strings to remove from CLI output.
    pub(crate) fn secret_strings(&self) -> Vec<Zeroizing<String>> {
        secret_strings(self.expose()).unwrap_or_default()
    }

    /// True when `returned` can be a refreshed form of this login.
    ///
    /// Every field that both files hold must name the same account. A file that lost all the names
    /// is refused. A login that never had a name matches every file.
    pub(crate) fn is_same_account(&self, returned: &Self) -> bool {
        let (known, returned) = (self.identity(), returned.identity());
        let mut shared = known
            .iter()
            .filter_map(|(field, names)| Some((names, returned.get(field)?)))
            .peekable();
        (known.is_empty() || shared.peek().is_some()) && shared.all(|(a, b)| a == b)
    }

    fn identity(&self) -> Identity {
        let mut identity = Identity::new();
        if let Ok(value) = self.to_value() {
            collect_identity(&value, &mut identity);
            collect_strings(&value, &mut |text| {
                if let Some(claims) = jwt_claims(text) {
                    collect_identity(&claims, &mut identity);
                }
            });
        }
        identity
    }
}

/// Token strings of a raw login file, or `None` while the file is not whole JSON. The file needs no
/// other check, because even a login that custody refuses must not show in the output.
pub(crate) fn secret_strings(file: &[u8]) -> Option<Vec<Zeroizing<String>>> {
    let value: Value = serde_json::from_slice(file).ok()?;
    let mut out = Vec::new();
    collect_strings(&value, &mut |text| {
        if text.len() >= MIN_SECRET_LEN && text.bytes().all(is_token_byte) {
            out.push(Zeroizing::new(text.to_string()));
        }
    });
    Some(out)
}

fn collect_identity(value: &Value, identity: &mut Identity) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let field = plain_name(key);
                match item.as_str() {
                    Some(name) if IDENTITY_FIELDS.contains(&field.as_str()) && !name.is_empty() => {
                        identity.entry(field).or_default().insert(name.to_string());
                    }
                    _ => collect_identity(item, identity),
                }
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|item| collect_identity(item, identity)),
        _ => {}
    }
}

/// Reads the claims of a JWT. The signature is not checked, see the module documentation.
fn jwt_claims(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let (_, claims, _) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let claims = Zeroizing::new(URL_SAFE_NO_PAD.decode(claims).ok()?);
    serde_json::from_slice(&claims)
        .ok()
        .filter(Value::is_object)
}

/// The characters of a bearer token (RFC 6750). Dates and URLs hold others.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~+/=".contains(&byte)
}

/// Runs the paid-key guard on every key and string of a JSON value.
pub(crate) fn guard_json(engine: Engine, value: &Value) -> Result<(), GuardError> {
    match value {
        Value::Object(map) => map.iter().try_for_each(|(key, item)| {
            guard_text(engine, key)?;
            if names_api_key(key) && !is_blank(item) {
                return Err(GuardError::PaidApiKeyOnOAuthTrack {
                    provider: engine.to_string(),
                    message: "the login holds an API-key field".to_string(),
                });
            }
            guard_json(engine, item)
        }),
        Value::Array(items) => items.iter().try_for_each(|item| guard_json(engine, item)),
        Value::String(text) => guard_text(engine, text),
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn guard_text(engine: Engine, text: &str) -> Result<(), GuardError> {
    assert_oauth_track_allowed(&OAuthGuardInput {
        provider: engine.to_string(),
        credential_type: Some("oauth".to_string()),
        api_key: Some(text.to_string()),
        ..OAuthGuardInput::default()
    })
}

/// Catches keys the guard cannot recognise by prefix, such as `"apiKey": "<hex>"`.
fn names_api_key(key: &str) -> bool {
    plain_name(key).ends_with("apikey")
}

/// Drops the case and the punctuation of a field name, which differ between the vendors.
fn plain_name(key: &str) -> String {
    key.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.trim().is_empty(),
        _ => false,
    }
}

fn check_shape(engine: Engine, login: &Map<String, Value>) -> Result<(), ClassBError> {
    let text = |parent: &str, field: &str| {
        login
            .get(parent)
            .and_then(|inner| inner.get(field))
            .and_then(Value::as_str)
            .is_some_and(|token| !token.trim().is_empty())
    };
    match engine {
        Engine::Claude if !text("claudeAiOauth", "accessToken") => Err(ClassBError::InvalidLogin(
            "claudeAiOauth.accessToken is missing",
        )),
        Engine::Codex if !text("tokens", "access_token") => {
            Err(ClassBError::InvalidLogin("tokens.access_token is missing"))
        }
        Engine::Codex => match login.get("auth_mode") {
            None | Some(Value::Null) => Ok(()),
            Some(mode) if mode.as_str() == Some("chatgpt") => Ok(()),
            Some(_) => Err(ClassBError::InvalidLogin("auth_mode must be chatgpt")),
        },
        Engine::Agy if !text("token", "access_token") => {
            Err(ClassBError::InvalidLogin("token.access_token is missing"))
        }
        Engine::Grok if !holds_token(&Value::Object(login.clone())) => {
            Err(ClassBError::InvalidLogin("no session token found"))
        }
        Engine::Agy | Engine::Claude | Engine::Grok => Ok(()),
    }
}

/// Grok keys its sessions by issuer, so any long string value counts as its session token.
fn holds_token(value: &Value) -> bool {
    let mut found = false;
    collect_strings(value, &mut |text| found |= text.len() >= MIN_SECRET_LEN);
    found
}

fn collect_strings(value: &Value, visit: &mut impl FnMut(&str)) {
    match value {
        Value::Object(map) => map.values().for_each(|item| collect_strings(item, visit)),
        Value::Array(items) => items.iter().for_each(|item| collect_strings(item, visit)),
        Value::String(text) => visit(text),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}
