//! Validation of vendor login files before they enter custody.
//!
//! Every string in a file passes the shared OAuth-track guard, so a paid API key can never enter an
//! OAuth pool or a CLI auth file. The stored bytes are the bytes that were checked.

use gateway_core::{assert_oauth_track_allowed, GuardError, OAuthGuardInput};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::engine::Engine;
use crate::error::ClassBError;
use crate::secret::SecretBytes;

/// Shorter values, such as "Bearer" or a plan name, are not secrets worth scrubbing from output.
const MIN_SECRET_LEN: usize = 16;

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
        let mut out = Vec::new();
        if let Ok(value) = self.to_value() {
            collect_strings(&value, &mut |text| {
                if text.len() >= MIN_SECRET_LEN && text.bytes().all(is_token_byte) {
                    out.push(Zeroizing::new(text.to_string()));
                }
            });
        }
        out
    }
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
    let plain: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    plain.ends_with("apikey")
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
