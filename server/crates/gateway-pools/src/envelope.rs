//! Credentials and the sealed form in which they leave the process.

use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use gateway_core::{
    hash_token, looks_like_oauth_credential, looks_like_paid_api_key, CredentialKind,
};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::hash::hex;
use crate::model::check_name;

const FORMAT: u8 = 1;
const KEY_LEN: usize = 32;

/// A token or key. It is wiped from memory on drop, and `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Tokens of an OAuth login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthTokens {
    pub access_token: Secret,
    /// `None` for a login that cannot be refreshed.
    pub refresh_token: Option<Secret>,
    /// When the access token ends. `None` when unknown.
    pub expires_at: Option<DateTime<Utc>>,
}

/// What an account signs in with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credentials {
    ApiKey(Secret),
    OAuth(OAuthTokens),
}

impl Credentials {
    pub fn kind(&self) -> CredentialKind {
        match self {
            Self::ApiKey(_) => CredentialKind::ApiKey,
            Self::OAuth(_) => CredentialKind::OAuth,
        }
    }

    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::ApiKey(_) => None,
            Self::OAuth(tokens) => tokens.expires_at,
        }
    }

    /// Refuses a token that is stored as the wrong kind. It would pass the track check of the
    /// scheduler and reach the wrong track.
    fn check(&self) -> Result<(), EnvelopeError> {
        let (secrets, wrong_kind) = match self {
            Self::ApiKey(key) => (vec![key], looks_like_oauth_credential(Some(key.expose()))),
            Self::OAuth(tokens) => {
                let secrets: Vec<&Secret> = std::iter::once(&tokens.access_token)
                    .chain(&tokens.refresh_token)
                    .collect();
                let wrong_kind = secrets
                    .iter()
                    .any(|s| looks_like_paid_api_key(Some(s.expose())));
                (secrets, wrong_kind)
            }
        };
        if secrets.iter().any(|s| s.expose().trim().is_empty()) {
            return Err(EnvelopeError::Invalid("a credential is empty"));
        }
        if wrong_kind {
            return Err(EnvelopeError::Invalid(
                "an API key cannot be stored as an OAuth login, or an OAuth token as an API key",
            ));
        }
        Ok(())
    }
}

/// SHA-256 of a refresh token. It names the token without showing it.
pub(crate) fn fingerprint(refresh_token: &Secret) -> String {
    hash_token(refresh_token.expose()).as_str().to_string()
}

/// Credentials in the form that is stored. Only a holder of the key can open them.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedCredentials {
    pub kind: CredentialKind,
    pub envelope: Vec<u8>,
    pub expires_at: Option<DateTime<Utc>>,
    /// SHA-256 of the refresh token.
    pub refresh_fingerprint: Option<String>,
}

impl fmt::Debug for SealedCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedCredentials")
            .field("kind", &self.kind)
            .field("envelope", &format_args!("{} bytes", self.envelope.len()))
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum EnvelopeError {
    #[error("invalid credential: {0}")]
    Invalid(&'static str),

    #[error("invalid envelope key: {0}")]
    InvalidKey(&'static str),

    #[error("the envelope was sealed with a key that this gateway does not have")]
    UnknownKey,

    #[error("the envelope is damaged, or it belongs to another account")]
    CannotOpen,

    #[error("the system random generator failed")]
    Random,
}

struct EnvelopeKey {
    id: String,
    key: LessSafeKey,
}

/// Seals and opens credentials with AES-256-GCM.
///
/// To rotate the key, make the new key the sealing key and keep the old one with
/// [`EnvelopeKeys::also_open_with`] until every credential has been written again.
pub struct EnvelopeKeys {
    sealing: EnvelopeKey,
    older: Vec<EnvelopeKey>,
    random: SystemRandom,
}

impl fmt::Debug for EnvelopeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let older: Vec<&str> = self.older.iter().map(|k| k.id.as_str()).collect();
        f.debug_struct("EnvelopeKeys")
            .field("sealing", &self.sealing.id)
            .field("older", &older)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
struct Payload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<DateTime<Utc>>,
}

impl Drop for Payload {
    fn drop(&mut self) {
        for secret in [
            &mut self.api_key,
            &mut self.access_token,
            &mut self.refresh_token,
        ] {
            secret.zeroize();
        }
    }
}

impl EnvelopeKeys {
    /// `key` is 32 random bytes in base64.
    pub fn new(id: &str, key: &Secret) -> Result<Self, EnvelopeError> {
        Ok(Self {
            sealing: parse_key(id, key)?,
            older: Vec::new(),
            random: SystemRandom::new(),
        })
    }

    pub fn also_open_with(mut self, id: &str, key: &Secret) -> Result<Self, EnvelopeError> {
        if self.sealing.id == id || self.older.iter().any(|k| k.id == id) {
            return Err(EnvelopeError::InvalidKey("two keys have the same id"));
        }
        self.older.push(parse_key(id, key)?);
        Ok(self)
    }

    /// Seals credentials for one account. No other account can open the result.
    pub fn seal(
        &self,
        account_id: &str,
        credentials: &Credentials,
    ) -> Result<SealedCredentials, EnvelopeError> {
        credentials.check()?;
        let copy = |s: &Secret| Some(s.expose().to_string());
        let payload = match credentials {
            Credentials::ApiKey(key) => Payload {
                api_key: copy(key),
                access_token: None,
                refresh_token: None,
                expires_at: None,
            },
            Credentials::OAuth(tokens) => Payload {
                api_key: None,
                access_token: copy(&tokens.access_token),
                refresh_token: tokens.refresh_token.as_ref().and_then(copy),
                expires_at: tokens.expires_at,
            },
        };
        let plain = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|_| EnvelopeError::Invalid("not serialisable"))?,
        );

        let mut nonce = [0u8; NONCE_LEN];
        self.random
            .fill(&mut nonce)
            .map_err(|_| EnvelopeError::Random)?;
        let mut sealed = Zeroizing::new(plain.to_vec());
        let tag = self
            .sealing
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(associated_data(account_id)),
                &mut sealed,
            )
            .map_err(|_| EnvelopeError::Invalid("too long"))?;

        let id = self.sealing.id.as_bytes();
        let mut envelope = vec![FORMAT, id.len() as u8];
        for part in [id, &nonce, &sealed, tag.as_ref()] {
            envelope.extend_from_slice(part);
        }
        Ok(SealedCredentials {
            kind: credentials.kind(),
            envelope,
            expires_at: credentials.expires_at(),
            refresh_fingerprint: match credentials {
                Credentials::OAuth(tokens) => tokens.refresh_token.as_ref().map(fingerprint),
                Credentials::ApiKey(_) => None,
            },
        })
    }

    /// A name that no other replica uses.
    pub(crate) fn random_id(&self) -> Result<String, EnvelopeError> {
        let mut bytes = [0u8; 16];
        self.random
            .fill(&mut bytes)
            .map_err(|_| EnvelopeError::Random)?;
        Ok(hex(&bytes))
    }

    pub fn open(
        &self,
        account_id: &str,
        sealed: &SealedCredentials,
    ) -> Result<Credentials, EnvelopeError> {
        let (key_id, nonce, body) = split(&sealed.envelope).ok_or(EnvelopeError::CannotOpen)?;
        let key = std::iter::once(&self.sealing)
            .chain(&self.older)
            .find(|k| k.id.as_bytes() == key_id)
            .ok_or(EnvelopeError::UnknownKey)?;
        let mut buffer = Zeroizing::new(body.to_vec());
        let plain = key
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(associated_data(account_id)),
                &mut buffer,
            )
            .map_err(|_| EnvelopeError::CannotOpen)?;
        let mut payload: Payload =
            serde_json::from_slice(plain).map_err(|_| EnvelopeError::CannotOpen)?;
        let credentials = match (payload.api_key.take(), payload.access_token.take()) {
            (Some(key), None) => Credentials::ApiKey(Secret::new(key)),
            (None, Some(access)) => Credentials::OAuth(OAuthTokens {
                access_token: Secret::new(access),
                refresh_token: payload.refresh_token.take().map(Secret::new),
                expires_at: payload.expires_at,
            }),
            _ => return Err(EnvelopeError::CannotOpen),
        };
        // The scheduler chose the track by the kind that is stored beside the envelope.
        if credentials.kind() != sealed.kind {
            return Err(EnvelopeError::CannotOpen);
        }
        Ok(credentials)
    }
}

fn parse_key(id: &str, key: &Secret) -> Result<EnvelopeKey, EnvelopeError> {
    check_name("key id", id).map_err(|_| EnvelopeError::InvalidKey("the id is not valid"))?;
    let bytes = Zeroizing::new(
        STANDARD
            .decode(key.expose().trim())
            .map_err(|_| EnvelopeError::InvalidKey("the key is not base64"))?,
    );
    if bytes.len() != KEY_LEN {
        return Err(EnvelopeError::InvalidKey("the key is not 32 bytes long"));
    }
    let key = UnboundKey::new(&AES_256_GCM, &bytes)
        .map_err(|_| EnvelopeError::InvalidKey("the key is not usable"))?;
    Ok(EnvelopeKey {
        id: id.to_string(),
        key: LessSafeKey::new(key),
    })
}

fn associated_data(account_id: &str) -> Vec<u8> {
    [b"agent-gateway/credentials/", account_id.as_bytes()].concat()
}

/// Key id, nonce, and ciphertext with tag.
fn split(envelope: &[u8]) -> Option<(&[u8], [u8; NONCE_LEN], &[u8])> {
    let (&[format, id_len], rest) = envelope.split_first_chunk::<2>()?;
    let (id, rest) = rest.split_at_checked(usize::from(id_len))?;
    let (nonce, body) = rest.split_first_chunk::<NONCE_LEN>()?;
    (format == FORMAT).then_some((id, *nonce, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(fill: u8) -> Secret {
        Secret::new(STANDARD.encode([fill; KEY_LEN]))
    }

    fn keys() -> EnvelopeKeys {
        EnvelopeKeys::new("k1", &key(1)).expect("valid key")
    }

    fn login() -> Credentials {
        Credentials::OAuth(OAuthTokens {
            access_token: Secret::new("access-SECRET-1"),
            refresh_token: Some(Secret::new("refresh-SECRET-1")),
            expires_at: DateTime::from_timestamp(1_800_000_000, 0),
        })
    }

    #[test]
    fn what_is_sealed_can_be_opened_again() {
        let keys = keys();
        let no_refresh = Credentials::OAuth(OAuthTokens {
            access_token: Secret::new("only \"access\" \u{1F511}"),
            refresh_token: None,
            expires_at: None,
        });
        for credentials in [
            login(),
            no_refresh,
            Credentials::ApiKey(Secret::new("sk-proj-SECRET")),
        ] {
            let sealed = keys.seal("a", &credentials).expect("seal");
            assert_eq!(keys.open("a", &sealed).expect("open"), credentials);
            assert_eq!(sealed.kind, credentials.kind());
            assert_eq!(sealed.expires_at, credentials.expires_at());
            let again = keys.seal("a", &credentials).expect("seal");
            assert_ne!(sealed.envelope, again.envelope, "the nonce must differ");
        }
    }

    #[test]
    fn a_changed_or_moved_envelope_does_not_open() {
        let keys = keys();
        let sealed = keys.seal("a", &login()).expect("seal");
        assert_eq!(keys.open("b", &sealed), Err(EnvelopeError::CannotOpen));
        let mut other_kind = sealed.clone();
        other_kind.kind = CredentialKind::ApiKey;
        assert_eq!(keys.open("a", &other_kind), Err(EnvelopeError::CannotOpen));
        for at in 0..sealed.envelope.len() {
            let mut changed = sealed.clone();
            changed.envelope[at] ^= 1;
            assert!(keys.open("a", &changed).is_err(), "byte {at}");
            let mut cut = sealed.clone();
            cut.envelope.truncate(at);
            assert!(keys.open("a", &cut).is_err(), "cut at {at}");
        }
    }

    #[test]
    fn keys_can_be_rotated() {
        let old = keys().seal("a", &login()).expect("seal");
        let new_only = EnvelopeKeys::new("k2", &key(2)).expect("valid key");
        assert_eq!(new_only.open("a", &old), Err(EnvelopeError::UnknownKey));

        let both = new_only.also_open_with("k1", &key(1)).expect("valid key");
        assert_eq!(both.open("a", &old).expect("open"), login());
        let new = both.seal("a", &login()).expect("seal");
        assert_eq!(keys().open("a", &new), Err(EnvelopeError::UnknownKey));
        assert!(both.also_open_with("k2", &key(3)).is_err(), "same id twice");

        // The right id with the wrong key.
        let wrong = EnvelopeKeys::new("k1", &key(9)).expect("valid key");
        assert_eq!(wrong.open("a", &old), Err(EnvelopeError::CannotOpen));
    }

    #[test]
    fn bad_keys_are_refused() {
        for (id, raw) in [
            ("k1", "not base64!".to_string()),
            ("k1", STANDARD.encode([1; 16])),
            ("", STANDARD.encode([1; KEY_LEN])),
        ] {
            assert!(EnvelopeKeys::new(id, &Secret::new(raw)).is_err());
        }
    }

    #[test]
    fn a_token_of_the_wrong_kind_is_refused() {
        let oauth = |access: &str, refresh: &str| {
            Credentials::OAuth(OAuthTokens {
                access_token: Secret::new(access),
                refresh_token: Some(Secret::new(refresh)),
                expires_at: None,
            })
        };
        for bad in [
            Credentials::ApiKey(Secret::new("sk-ant-oat01-abc")),
            Credentials::ApiKey(Secret::new(" ")),
            oauth("sk-ant-api03-abc", "sk-ant-ort01-abc"),
            oauth("sk-ant-oat01-abc", "sk-proj-abc"),
            oauth("sk-ant-oat01-abc", ""),
        ] {
            assert!(matches!(
                keys().seal("a", &bad),
                Err(EnvelopeError::Invalid(_))
            ));
        }
        assert!(keys()
            .seal("a", &oauth("sk-ant-oat01-abc", "sk-ant-ort01-abc"))
            .is_ok());
    }

    #[test]
    fn nothing_prints_a_secret() {
        let keys = keys();
        let sealed = keys.seal("a", &login()).expect("seal");
        let text = format!("{:?} {sealed:?} {keys:?}", login());
        assert!(!text.contains("SECRET"), "{text}");
        assert!(!text.contains(&STANDARD.encode([1; KEY_LEN])));
        assert!(!sealed.envelope.windows(6).any(|w| w == b"SECRET"));
    }
}
