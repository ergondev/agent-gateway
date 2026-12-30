//! Credentials and the sealed form in which they leave the process.

use std::fmt;

use agent_identities_core::{CoreError, EncryptedEnvelope, EnvelopeKeyring, KeyMaterial};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use gateway_core::{
    assert_direct_http_allowed, assert_oauth_track_allowed, hash_token, CredentialKind,
    OAuthGuardInput,
};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN as LEGACY_NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::hash::hex;
use crate::model::{check_name, AccountRef};

/// Legacy binary envelope format (AES-256-GCM via `ring`).
const LEGACY_FORMAT: u8 = 1;
/// Canonical envelope format wrapping `agent_identities_core::EncryptedEnvelope` (XChaCha20-Poly1305).
/// Framed as `[CORE_FORMAT, id_len: u8, gateway_key_id: [u8; id_len], core_envelope_json...]`.
const CORE_FORMAT: u8 = 2;
/// Fixed AAD field label passed to `agent_identities_core::EnvelopeKeyring`.
const CORE_AAD_FIELD: &str = "credentials";
/// Fixed AAD generation passed to `agent_identities_core::EnvelopeKeyring`.
///
/// Generation is currently fixed at `1` because database-level per-credential generation tracking
/// is deferred; pool name is omitted from AAD because accounts can move across pools, while the
/// immutable account `uid`, `id`, `provider`, and `auth_class` are cryptographically bound.
const CORE_AAD_GENERATION: u64 = 1;
/// Maximum core `kid` length accepted by `agent_identities_core::validate_identifier`.
const MAX_CORE_KID_LEN: usize = 128;
/// Prefix used when escaping gateway key IDs containing `/`, `@`, or `+` into core-safe `kid`s.
const CORE_KID_ESCAPE_PREFIX: &str = "gw_x_";
const KEY_LEN: usize = agent_identities_core::envelope::KEY_LEN;

/// Environment variable selecting the write format for new credential envelopes: `v1` (default)
/// or `v2`. Stage 1 deploys v2-capable readers while continuing to write `v1`. Stage 2 switches to
/// `v2` only after every replica runs a v2-capable build.
pub const ENV_ENVELOPE_FORMAT: &str = "GATEWAY_CREDENTIAL_ENVELOPE_FORMAT";

/// Wire format used when sealing new credential envelopes.
///
/// Defaults to [`Self::V1`] for zero-downtime rolling deploys:
/// 1. **Stage 1 (deploy readers):** Deploy with the default `v1`. All replicas read both v1 and v2
///    envelopes and write v1. Rollback is lossless.
/// 2. **Stage 2 (switch writes):** Set `GATEWAY_CREDENTIAL_ENVELOPE_FORMAT=v2` once every replica
///    supports v2, then optionally run [`crate::OAuthRefreshManager::reseal`] to upgrade stored v1
///    envelopes. After v2 envelopes are written, rollback must stay on a v2-capable build; older
///    binaries cannot decrypt v2 envelopes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EnvelopeWriteFormat {
    /// Legacy AES-256-GCM envelope format (version byte `1`).
    #[default]
    V1,
    /// Canonical `agent-identities-core` XChaCha20-Poly1305 envelope format (version byte `2`).
    V2,
}

impl EnvelopeWriteFormat {
    /// Parses `v1` or `v2` (trimmed, ASCII case-insensitive).
    pub fn parse(value: &str) -> Result<Self, EnvelopeError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "v1" => Ok(Self::V1),
            "v2" => Ok(Self::V2),
            _ => Err(EnvelopeError::InvalidKey(
                "invalid envelope write format (expected v1 or v2)",
            )),
        }
    }

    /// Reads [`ENV_ENVELOPE_FORMAT`] from the environment, defaulting to [`Self::V1`] when unset
    /// or blank.
    pub fn from_env() -> Result<Self, EnvelopeError> {
        match std::env::var(ENV_ENVELOPE_FORMAT) {
            Ok(raw) if !raw.trim().is_empty() => Self::parse(&raw),
            _ => Ok(Self::V1),
        }
    }
}

/// Environment variable holding envelope keys as `id:base64[,id:base64...]`.
/// The first entry is the sealing key; subsequent entries open older envelopes.
pub const ENV_ENVELOPE_KEYS: &str = "GATEWAY_ENVELOPE_KEYS";

/// Environment variable naming a file with envelope keys in the same `id:base64` format
/// (newline or comma separated). Takes precedence over [`ENV_ENVELOPE_KEYS`].
pub const ENV_ENVELOPE_KEYS_FILE: &str = "GATEWAY_ENVELOPE_KEYS_FILE";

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

    /// Refuses credentials that `account` must not sign in with. They would pass the track check of
    /// the scheduler and reach the wrong track.
    fn check(&self, account: &AccountRef) -> Result<(), EnvelopeError> {
        if self.kind() != account.auth_class {
            return Err(EnvelopeError::Invalid(
                "the account signs in with another kind of credential",
            ));
        }
        match self {
            Self::ApiKey(key) => check_secret(account, key),
            Self::OAuth(tokens) => std::iter::once(&tokens.access_token)
                .chain(&tokens.refresh_token)
                .try_for_each(|token| check_secret(account, token)),
        }
    }
}

/// Asks the guards of `gateway-core` if `account` can use this secret. The same guards protect the
/// routes, so a secret that passes here is not refused there.
pub(crate) fn check_secret(account: &AccountRef, secret: &Secret) -> Result<(), EnvelopeError> {
    if secret.expose().trim().is_empty() {
        return Err(EnvelopeError::Invalid("a credential is empty"));
    }
    let mut input = OAuthGuardInput {
        provider: account.provider.as_str().to_string(),
        credential_type: Some(account.auth_class.as_str().to_string()),
        api_key: Some(secret.expose().to_string()),
        ..OAuthGuardInput::default()
    };
    let (answer, refusal) = match account.auth_class {
        CredentialKind::ApiKey => (
            assert_direct_http_allowed(&input),
            "an OAuth token or a JWT cannot be used as an API key",
        ),
        CredentialKind::OAuth => (
            assert_oauth_track_allowed(&input),
            "an API key cannot be used as an OAuth token",
        ),
        _ => {
            return Err(EnvelopeError::Invalid(
                "an account of this kind has no credentials of its own",
            ))
        }
    };
    input.api_key.zeroize();
    // The error of the guard can name parts of the input, so only the fixed text goes on.
    answer.map_err(|_| EnvelopeError::Invalid(refusal))
}

/// SHA-256 of a refresh token. It names the token without showing it.
///
/// An import can add a line break. This must not turn a used token into a new one.
pub(crate) fn fingerprint(refresh_token: &Secret) -> String {
    hash_token(refresh_token.expose().trim())
        .as_str()
        .to_string()
}

/// Credentials in the form that is stored. Only a holder of the key can open them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedCredentials {
    pub kind: CredentialKind,
    pub envelope: Vec<u8>,
    pub expires_at: Option<DateTime<Utc>>,
    /// SHA-256 of the refresh token.
    pub refresh_fingerprint: Option<String>,
}

impl SealedCredentials {
    /// Id of the key that sealed the envelope. Empty when the envelope is damaged.
    pub fn key_id(&self) -> &str {
        if let Some((id, _)) = split_core(&self.envelope) {
            return std::str::from_utf8(id).unwrap_or_default();
        }
        split_legacy(&self.envelope)
            .and_then(|(id, ..)| std::str::from_utf8(id).ok())
            .unwrap_or_default()
    }

    /// True when the envelope uses the canonical `agent-identities-core` XChaCha20-Poly1305 format.
    pub fn is_core_format(&self) -> bool {
        self.envelope.first() == Some(&CORE_FORMAT)
    }

    /// True when the envelope uses the legacy AES-256-GCM format and should be resealed once
    /// [`EnvelopeWriteFormat::V2`] is enabled.
    pub fn is_legacy_format(&self) -> bool {
        self.envelope.first() == Some(&LEGACY_FORMAT)
    }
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

    #[error("unsupported envelope format version: {0}")]
    UnsupportedVersion(u8),

    #[error("the system random generator failed")]
    Random,
}

struct LegacyKey {
    id: String,
    key: LessSafeKey,
}

/// Seals and opens credentials using either legacy format v1 (AES-256-GCM) or canonical format v2
/// ([`agent_identities_core::EnvelopeKeyring`], XChaCha20-Poly1305), while always reading both
/// formats transparently.
///
/// The write format defaults to [`EnvelopeWriteFormat::V1`] for zero-downtime rolling deploys:
///
/// 1. **Stage 1:** Deploy v2-capable binaries with the default `GATEWAY_CREDENTIAL_ENVELOPE_FORMAT=v1`.
///    Replicas read both v1 and v2 while continuing to write v1.
/// 2. **Stage 2:** After all replicas are upgraded, set `GATEWAY_CREDENTIAL_ENVELOPE_FORMAT=v2` so
///    new seals emit canonical `agent-identities-core` envelopes.
/// 3. **Rollback boundary:** Before Stage 2 writes any v2 envelope, rollback to an older binary is
///    lossless. After v2 envelopes exist, keep replicas on a v2-capable binary; unstored refresh
///    recovery preserves unknown envelope versions on disk instead of dropping them as tampering.
///
/// All replicas share the stored credentials, so every replica must be able to open what any other
/// one seals. Replace a key in this order, and wait after each step until all replicas have it:
///
/// 1. Add the new key with [`EnvelopeKeys::also_open_with`]. The old key still seals.
/// 2. Make the new key the sealing key, and keep the old one with `also_open_with`.
/// 3. Call [`crate::OAuthRefreshManager::reseal`] on one replica. It seals every login and every API
///    key again with the active key (and upgrades v1 to v2 when `write_format` is `V2`).
/// 4. Remove the old key, when `reseal` reports no failures.
pub struct EnvelopeKeys {
    /// Original gateway key id for the active sealing key (preserving `/`, `@`, `+`).
    sealing_id: String,
    keyring: EnvelopeKeyring,
    /// Legacy AES-256-GCM keys (first entry matches `sealing_id`).
    legacy_keys: Vec<LegacyKey>,
    write_format: EnvelopeWriteFormat,
    random: SystemRandom,
}

impl fmt::Debug for EnvelopeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let older: Vec<&str> = self
            .legacy_keys
            .iter()
            .skip(1)
            .map(|k| k.id.as_str())
            .collect();
        f.debug_struct("EnvelopeKeys")
            .field("sealing", &self.sealing_id)
            .field("older", &older)
            .field("write_format", &self.write_format)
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
    /// `key` is 32 random bytes in base64. Defaults to [`EnvelopeWriteFormat::V1`].
    pub fn new(id: &str, key: &Secret) -> Result<Self, EnvelopeError> {
        let (core_kid, material, legacy) = parse_key(id, key)?;
        let keyring = EnvelopeKeyring::new(core_kid, material)
            .map_err(|_| EnvelopeError::InvalidKey("the id is not valid"))?;
        Ok(Self {
            sealing_id: id.to_string(),
            keyring,
            legacy_keys: vec![legacy],
            write_format: EnvelopeWriteFormat::V1,
            random: SystemRandom::new(),
        })
    }

    /// Sets the wire format used for new envelopes sealed by this keyring.
    pub fn with_write_format(mut self, format: EnvelopeWriteFormat) -> Self {
        self.write_format = format;
        self
    }

    /// Returns the wire format currently used for new envelopes sealed by this keyring.
    pub fn write_format(&self) -> EnvelopeWriteFormat {
        self.write_format
    }

    /// Generates an ephemeral random in-process key. For tests and ephemeral in-memory dev mode
    /// only — never use with a persistent database.
    pub fn ephemeral() -> Result<Self, EnvelopeError> {
        let material = KeyMaterial::generate();
        let encoded = Secret::new(material.to_base64());
        Self::new("ephemeral", &encoded)
    }

    /// Parses `id:base64[,id:base64...]` (or newline-separated entries). The first entry is the
    /// active sealing key and any following entries are added via [`Self::also_open_with`].
    pub fn parse(spec: &str) -> Result<Self, EnvelopeError> {
        let entries: Vec<&str> = spec
            .split([',', '\n', '\r'])
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .collect();
        let Some((first, rest)) = entries.split_first() else {
            return Err(EnvelopeError::InvalidKey("no envelope keys configured"));
        };
        let (first_id, first_b64) = first
            .split_once(':')
            .ok_or(EnvelopeError::InvalidKey("expected id:base64 entry"))?;
        let mut keys = Self::new(first_id.trim(), &Secret::new(first_b64.trim()))?;
        for entry in rest {
            let (id, b64) = entry
                .split_once(':')
                .ok_or(EnvelopeError::InvalidKey("expected id:base64 entry"))?;
            keys = keys.also_open_with(id.trim(), &Secret::new(b64.trim()))?;
        }
        Ok(keys)
    }

    /// Loads envelope keys from [`ENV_ENVELOPE_KEYS_FILE`] or [`ENV_ENVELOPE_KEYS`], and applies
    /// [`ENV_ENVELOPE_FORMAT`] (defaulting to [`EnvelopeWriteFormat::V1`]).
    /// Returns `Ok(None)` when neither key variable is set or both are blank.
    pub fn from_env() -> Result<Option<Self>, EnvelopeError> {
        let format = EnvelopeWriteFormat::from_env()?;
        if let Ok(path) = std::env::var(ENV_ENVELOPE_KEYS_FILE) {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                let raw =
                    Zeroizing::new(std::fs::read_to_string(trimmed).map_err(|_| {
                        EnvelopeError::InvalidKey("cannot read envelope keys file")
                    })?);
                return Self::parse(&raw).map(|keys| Some(keys.with_write_format(format)));
            }
        }
        if let Ok(raw) = std::env::var(ENV_ENVELOPE_KEYS) {
            let raw = Zeroizing::new(raw);
            if !raw.trim().is_empty() {
                return Self::parse(&raw).map(|keys| Some(keys.with_write_format(format)));
            }
        }
        Ok(None)
    }

    pub fn also_open_with(mut self, id: &str, key: &Secret) -> Result<Self, EnvelopeError> {
        if self.sealing_id == id || self.legacy_keys.iter().any(|k| k.id == id) {
            return Err(EnvelopeError::InvalidKey("two keys have the same id"));
        }
        let (core_kid, material, legacy) = parse_key(id, key)?;
        self.keyring
            .insert_key(core_kid, material)
            .map_err(|err| match err {
                CoreError::KeyConflict { .. } => {
                    EnvelopeError::InvalidKey("two keys have the same id")
                }
                _ => EnvelopeError::InvalidKey("the id is not valid"),
            })?;
        self.legacy_keys.push(legacy);
        Ok(self)
    }

    /// Original gateway id of the key that seals.
    pub fn sealing_key_id(&self) -> &str {
        &self.sealing_id
    }

    /// Borrow the underlying [`agent_identities_core::EnvelopeKeyring`].
    pub fn keyring(&self) -> &EnvelopeKeyring {
        &self.keyring
    }

    /// Seals credentials for one account, after the guards have checked them. No other account can
    /// open the result, also not a later one with the same id.
    pub fn seal(
        &self,
        account: &AccountRef,
        credentials: &Credentials,
    ) -> Result<SealedCredentials, EnvelopeError> {
        credentials.check(account)?;
        self.encrypt(account, credentials)
    }

    /// Opens credentials, and lets the guards check them again.
    pub fn open(
        &self,
        account: &AccountRef,
        sealed: &SealedCredentials,
    ) -> Result<Credentials, EnvelopeError> {
        let credentials = self.decrypt(account, sealed)?;
        credentials.check(account)?;
        Ok(credentials)
    }

    /// [`EnvelopeKeys::seal`] without the guards.
    ///
    /// Honours [`Self::write_format`]: emits legacy AES-256-GCM (v1) when configured as `V1`, or
    /// canonical `agent-identities-core` XChaCha20-Poly1305 (v2) when configured as `V2`.
    pub(crate) fn encrypt(
        &self,
        account: &AccountRef,
        credentials: &Credentials,
    ) -> Result<SealedCredentials, EnvelopeError> {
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

        let envelope = match self.write_format {
            EnvelopeWriteFormat::V1 => self.encrypt_legacy(account, &plain)?,
            EnvelopeWriteFormat::V2 => {
                let aad_id = core_account_id(account);
                let core_env = self
                    .keyring
                    .encrypt(&aad_id, CORE_AAD_FIELD, CORE_AAD_GENERATION, &plain)
                    .map_err(|_| EnvelopeError::Invalid("encryption failed"))?;
                let env_json = serde_json::to_vec(&core_env)
                    .map_err(|_| EnvelopeError::Invalid("not serialisable"))?;

                let id_bytes = self.sealing_id.as_bytes();
                let mut envelope = Vec::with_capacity(2 + id_bytes.len() + env_json.len());
                envelope.push(CORE_FORMAT);
                envelope.push(id_bytes.len() as u8);
                envelope.extend_from_slice(id_bytes);
                envelope.extend_from_slice(&env_json);
                envelope
            }
        };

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

    fn encrypt_legacy(&self, account: &AccountRef, plain: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        let active = self
            .legacy_keys
            .first()
            .ok_or(EnvelopeError::InvalidKey("no envelope keys configured"))?;
        let mut nonce = [0u8; LEGACY_NONCE_LEN];
        self.random
            .fill(&mut nonce)
            .map_err(|_| EnvelopeError::Random)?;
        let mut sealed = Zeroizing::new(plain.to_vec());
        let tag = active
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(legacy_associated_data(account)),
                &mut sealed,
            )
            .map_err(|_| EnvelopeError::Invalid("too long"))?;
        let id = active.id.as_bytes();
        let mut envelope = vec![LEGACY_FORMAT, id.len() as u8];
        for part in [id, &nonce, &sealed, tag.as_ref()] {
            envelope.extend_from_slice(part);
        }
        Ok(envelope)
    }

    /// A name that no other replica uses.
    pub(crate) fn random_id(&self) -> Result<String, EnvelopeError> {
        let mut bytes = [0u8; 16];
        self.random
            .fill(&mut bytes)
            .map_err(|_| EnvelopeError::Random)?;
        Ok(hex(&bytes))
    }

    /// [`EnvelopeKeys::open`] without the guards. Whoever hands a secret on must ask
    /// [`check_secret`] first.
    ///
    /// Supports both canonical format v2 (`agent-identities-core` XChaCha20-Poly1305) and
    /// legacy format v1 (AES-256-GCM) envelopes. Returns [`EnvelopeError::UnsupportedVersion`]
    /// for unrecognized version bytes so callers can preserve newer-format records during rollback.
    pub(crate) fn decrypt(
        &self,
        account: &AccountRef,
        sealed: &SealedCredentials,
    ) -> Result<Credentials, EnvelopeError> {
        let plain = match sealed.envelope.split_first() {
            Some((&CORE_FORMAT, _)) => {
                let (header_id, rest) =
                    split_core(&sealed.envelope).ok_or(EnvelopeError::CannotOpen)?;
                let header_id_str =
                    std::str::from_utf8(header_id).map_err(|_| EnvelopeError::CannotOpen)?;
                let core_env: EncryptedEnvelope =
                    serde_json::from_slice(rest).map_err(|_| EnvelopeError::CannotOpen)?;
                let expected_kid = encode_core_kid(header_id_str)?;
                if expected_kid != core_env.kid {
                    return Err(EnvelopeError::CannotOpen);
                }
                let aad_id = core_account_id(account);
                self.keyring
                    .decrypt(&aad_id, CORE_AAD_FIELD, CORE_AAD_GENERATION, &core_env)
                    .map_err(|err| match err {
                        CoreError::UnknownKeyId { .. } => EnvelopeError::UnknownKey,
                        _ => EnvelopeError::CannotOpen,
                    })?
            }
            Some((&LEGACY_FORMAT, _)) => self.decrypt_legacy(account, &sealed.envelope)?,
            Some((&version, _)) => return Err(EnvelopeError::UnsupportedVersion(version)),
            None => return Err(EnvelopeError::CannotOpen),
        };
        let mut payload: Payload =
            serde_json::from_slice(&plain).map_err(|_| EnvelopeError::CannotOpen)?;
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
        if credentials.kind() != sealed.kind || credentials.kind() != account.auth_class {
            return Err(EnvelopeError::CannotOpen);
        }
        Ok(credentials)
    }

    fn decrypt_legacy(
        &self,
        account: &AccountRef,
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
        let (key_id, nonce, body) = split_legacy(envelope).ok_or(EnvelopeError::CannotOpen)?;
        let key = self
            .legacy_keys
            .iter()
            .find(|k| k.id.as_bytes() == key_id)
            .ok_or(EnvelopeError::UnknownKey)?;
        let mut buffer = Zeroizing::new(body.to_vec());
        let plain = key
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(legacy_associated_data(account)),
                &mut buffer,
            )
            .map_err(|_| EnvelopeError::CannotOpen)?;
        Ok(Zeroizing::new(plain.to_vec()))
    }
}

/// Maps a gateway key id (`[A-Za-z0-9._:/@+-]`, up to 128 bytes) into a strictly injective,
/// invertible core-safe identifier (`[A-Za-z0-9._:-]`, up to 128 bytes) accepted by
/// `agent_identities_core::validate_identifier`.
pub(crate) fn encode_core_kid(id: &str) -> Result<String, EnvelopeError> {
    let needs_escape = id.starts_with(CORE_KID_ESCAPE_PREFIX)
        || id.bytes().any(|b| matches!(b, b'/' | b'@' | b'+'));
    if !needs_escape {
        return Ok(id.to_string());
    }
    let mut out = String::with_capacity(CORE_KID_ESCAPE_PREFIX.len() + id.len() + 4);
    out.push_str(CORE_KID_ESCAPE_PREFIX);
    for b in id.bytes() {
        match b {
            b'_' => out.push_str("_u"),
            b'/' => out.push_str("_s"),
            b'@' => out.push_str("_a"),
            b'+' => out.push_str("_p"),
            _ => out.push(b as char),
        }
    }
    if out.len() > MAX_CORE_KID_LEN {
        return Err(EnvelopeError::InvalidKey(
            "the id is too long after encoding for agent-identities-core",
        ));
    }
    Ok(out)
}

fn parse_key(id: &str, key: &Secret) -> Result<(String, KeyMaterial, LegacyKey), EnvelopeError> {
    check_name("key id", id).map_err(|_| EnvelopeError::InvalidKey("the id is not valid"))?;
    let core_kid = encode_core_kid(id)?;
    let raw = Zeroizing::new(
        STANDARD
            .decode(key.expose().trim())
            .map_err(|_| EnvelopeError::InvalidKey("the key is not base64"))?,
    );
    if raw.len() != KEY_LEN {
        return Err(EnvelopeError::InvalidKey("the key is not 32 bytes long"));
    }
    let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
    key_bytes.copy_from_slice(&raw);
    let material = KeyMaterial::from_bytes(*key_bytes);
    let unbound = UnboundKey::new(&AES_256_GCM, material.as_bytes())
        .map_err(|_| EnvelopeError::InvalidKey("the key is not usable"))?;
    Ok((
        core_kid,
        material,
        LegacyKey {
            id: id.to_string(),
            key: LessSafeKey::new(unbound),
        },
    ))
}

/// Deterministic, length-prefixed account binding string passed as `account_id` into
/// `agent_identities_core::build_aad`. Uses hex encoding so no control characters can appear.
fn core_account_id(account: &AccountRef) -> String {
    let mut data = b"agent-gateway/credentials/".to_vec();
    for part in [
        account.id.as_str(),
        account.uid.as_str(),
        account.provider.as_str(),
        account.auth_class.as_str(),
    ] {
        data.extend_from_slice(&(part.len() as u64).to_be_bytes());
        data.extend_from_slice(part.as_bytes());
    }
    hex(&data)
}

/// Legacy v1 AAD format (AES-256-GCM). Kept strictly for decrypting existing v1 envelopes.
fn legacy_associated_data(account: &AccountRef) -> Vec<u8> {
    let mut data = b"agent-gateway/credentials/".to_vec();
    for part in [
        account.id.as_str(),
        account.uid.as_str(),
        account.provider.as_str(),
        account.auth_class.as_str(),
    ] {
        data.extend_from_slice(&(part.len() as u64).to_be_bytes());
        data.extend_from_slice(part.as_bytes());
    }
    data
}

/// Canonical v2 envelope parser: gateway key id and `EncryptedEnvelope` JSON bytes.
fn split_core(envelope: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&[format, id_len], rest) = envelope.split_first_chunk::<2>()?;
    let (id, json) = rest.split_at_checked(usize::from(id_len))?;
    (format == CORE_FORMAT).then_some((id, json))
}

/// Legacy v1 envelope parser: key id, nonce, and ciphertext with tag.
fn split_legacy(envelope: &[u8]) -> Option<(&[u8], [u8; LEGACY_NONCE_LEN], &[u8])> {
    let (&[format, id_len], rest) = envelope.split_first_chunk::<2>()?;
    let (id, rest) = rest.split_at_checked(usize::from(id_len))?;
    let (nonce, body) = rest.split_first_chunk::<LEGACY_NONCE_LEN>()?;
    (format == LEGACY_FORMAT).then_some((id, *nonce, body))
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use gateway_core::ProviderKind;

    use super::*;

    fn key(fill: u8) -> Secret {
        Secret::new(STANDARD.encode([fill; KEY_LEN]))
    }

    fn keys() -> EnvelopeKeys {
        EnvelopeKeys::new("k1", &key(1)).expect("valid key")
    }

    fn account(id: &str, auth_class: CredentialKind) -> AccountRef {
        AccountRef {
            id: id.to_string(),
            uid: format!("uid-of-{id}"),
            provider: ProviderKind::Anthropic,
            auth_class,
        }
    }

    fn oauth(id: &str) -> AccountRef {
        account(id, CredentialKind::OAuth)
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
            let owner = account("a", credentials.kind());
            let sealed = keys.seal(&owner, &credentials).expect("seal");
            assert_eq!(keys.open(&owner, &sealed).expect("open"), credentials);
            assert_eq!(sealed.key_id(), "k1");
            assert_eq!(sealed.kind, credentials.kind());
            assert_eq!(sealed.expires_at, credentials.expires_at());
            let again = keys.seal(&owner, &credentials).expect("seal");
            assert_ne!(sealed.envelope, again.envelope, "the nonce must differ");
        }
    }

    #[test]
    fn spaces_around_a_token_do_not_make_it_another_one() {
        let name = |token: &str| fingerprint(&Secret::new(token));
        for same in ["t1\n", " t1", "\tt1\r\n"] {
            assert_eq!(name(same), name("t1"));
        }
        assert_ne!(name("t 1"), name("t1"));
    }

    #[test]
    fn a_changed_or_moved_envelope_does_not_open() {
        let keys = keys();
        let owner = oauth("a");
        let sealed = keys.seal(&owner, &login()).expect("seal");
        let others: [fn(&mut AccountRef); 4] = [
            |a| a.id = "b".to_string(),
            // The account was deleted, and its id was used again.
            |a| a.uid = "later".to_string(),
            |a| a.provider = ProviderKind::OpenAi,
            |a| a.auth_class = CredentialKind::ApiKey,
        ];
        for change in others {
            let mut other = owner.clone();
            change(&mut other);
            assert_eq!(keys.open(&other, &sealed), Err(EnvelopeError::CannotOpen));
        }
        let mut other_kind = sealed.clone();
        other_kind.kind = CredentialKind::ApiKey;
        for owner in [&owner, &account("a", CredentialKind::ApiKey)] {
            assert_eq!(
                keys.open(owner, &other_kind),
                Err(EnvelopeError::CannotOpen)
            );
        }
        for at in 0..sealed.envelope.len() {
            let mut changed = sealed.clone();
            changed.envelope[at] ^= 1;
            assert!(keys.open(&owner, &changed).is_err(), "byte {at}");
            let mut cut = sealed.clone();
            cut.envelope.truncate(at);
            assert!(keys.open(&owner, &cut).is_err(), "cut at {at}");
        }
    }

    #[test]
    fn every_step_of_a_key_rotation_opens_what_the_other_replicas_seal() {
        let new_key = || EnvelopeKeys::new("k2", &key(2)).expect("valid key");
        let steps = [
            keys(),
            keys().also_open_with("k2", &key(2)).expect("valid key"),
            new_key().also_open_with("k1", &key(1)).expect("valid key"),
            new_key(),
        ];
        let owner = oauth("a");
        // During a step, replicas of this step and of the last one run together. The last step comes
        // after `reseal`, so nothing is left that the old key sealed.
        for (one, other) in [(0, 1), (1, 0), (1, 2), (2, 1), (2, 3), (3, 2)] {
            let sealed = steps[one].seal(&owner, &login()).expect("seal");
            let opened = steps[other].open(&owner, &sealed);
            assert_eq!(opened, Ok(login()), "step {one} to step {other}");
        }

        let old = keys().seal(&owner, &login()).expect("seal");
        assert_eq!(new_key().open(&owner, &old), Err(EnvelopeError::UnknownKey));
        assert!(new_key().also_open_with("k2", &key(3)).is_err());
        // The right id with the wrong key.
        let wrong = EnvelopeKeys::new("k1", &key(9)).expect("valid key");
        assert_eq!(wrong.open(&owner, &old), Err(EnvelopeError::CannotOpen));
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

    fn tokens(access: &str, refresh: &str) -> Credentials {
        Credentials::OAuth(OAuthTokens {
            access_token: Secret::new(access),
            refresh_token: Some(Secret::new(refresh)),
            expires_at: None,
        })
    }

    /// The guards of `gateway-core` decide, when credentials are sealed and when they are opened.
    #[test]
    fn a_token_of_the_wrong_kind_is_refused() {
        let segment = |json: &str| URL_SAFE_NO_PAD.encode(json);
        // Neither of them has a claim that names OAuth.
        let jwt = format!(
            "{}.{}.c2ln",
            segment(r#"{"alg":"none"}"#),
            segment(r#"{"sub":"x"}"#)
        );
        let jwe = format!("{}.a2V5.aXY.dGV4dA.dGFn", segment(r#"{"alg":"dir"}"#));
        let keys = keys();
        for bad in [
            Credentials::ApiKey(Secret::new("sk-ant-oat01-abc")),
            Credentials::ApiKey(Secret::new("sk%2Dant%2Doat01%2Dabc")),
            Credentials::ApiKey(Secret::new("Bearer ya29.abc")),
            Credentials::ApiKey(Secret::new(jwt)),
            Credentials::ApiKey(Secret::new(jwe)),
            Credentials::ApiKey(Secret::new(" ")),
            tokens("sk-ant-api03-abc", "sk-ant-ort01-abc"),
            tokens("sk-ant-oat01-abc", "sk-proj-abc"),
            tokens("sk%2Dproj%2Dabc", "sk-ant-ort01-abc"),
            tokens("sk-ant-oat01-abc", "sk%252Dproj%252Dabc"),
            tokens(&STANDARD.encode("sk-proj-0123456789"), "sk-ant-ort01-abc"),
            tokens("sk-ant-oat01-abc", ""),
        ] {
            let owner = account("a", bad.kind());
            let refused = keys.seal(&owner, &bad);
            assert!(matches!(refused, Err(EnvelopeError::Invalid(_))));
            // Something else than this version of the gateway has sealed it.
            let sealed = keys.encrypt(&owner, &bad).expect("sealed");
            let refused = keys.open(&owner, &sealed);
            assert!(matches!(refused, Err(EnvelopeError::Invalid(_))));
        }
        for good in [
            tokens("sk-ant-oat01-abc", "sk-ant-ort01-abc"),
            // Random strings that only start like a key.
            tokens("sk_Q9opaque", "sK_Q9opaque"),
            tokens("sk-Q9opaque", "SK-vT7x2Lq9aBcDeFgHiJkLmNoPqRsTuVwXyZ-012_4"),
        ] {
            let sealed = keys.seal(&oauth("a"), &good).expect("seal");
            assert_eq!(keys.open(&oauth("a"), &sealed), Ok(good));
        }
        for (owner, credentials) in [
            (oauth("a"), Credentials::ApiKey(Secret::new("key"))),
            (account("a", CredentialKind::ApiKey), login()),
            (account("a", CredentialKind::Local), login()),
        ] {
            assert!(keys.seal(&owner, &credentials).is_err());
        }
    }

    #[test]
    fn nothing_prints_a_secret() {
        let keys = keys();
        let sealed = keys.seal(&oauth("a"), &login()).expect("seal");
        let text = format!("{:?} {sealed:?} {keys:?}", login());
        assert!(!text.contains("SECRET"), "{text}");
        assert!(!text.contains(&STANDARD.encode([1; KEY_LEN])));
        assert!(!sealed.envelope.windows(6).any(|w| w == b"SECRET"));
    }

    fn seal_legacy_v1(
        key_id: &str,
        key_bytes: [u8; KEY_LEN],
        account: &AccountRef,
        credentials: &Credentials,
    ) -> SealedCredentials {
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
        let plain = serde_json::to_vec(&payload).expect("serialize legacy payload");
        let nonce = [7u8; LEGACY_NONCE_LEN];
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).expect("valid legacy key");
        let less_safe = LessSafeKey::new(unbound);
        let mut ciphertext = plain;
        let tag = less_safe
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(legacy_associated_data(account)),
                &mut ciphertext,
            )
            .expect("legacy seal");
        let id = key_id.as_bytes();
        let mut envelope = vec![LEGACY_FORMAT, id.len() as u8];
        for part in [id, &nonce, &ciphertext, tag.as_ref()] {
            envelope.extend_from_slice(part);
        }
        SealedCredentials {
            kind: credentials.kind(),
            envelope,
            expires_at: credentials.expires_at(),
            refresh_fingerprint: match credentials {
                Credentials::OAuth(tokens) => tokens.refresh_token.as_ref().map(fingerprint),
                Credentials::ApiKey(_) => None,
            },
        }
    }

    #[test]
    fn write_format_defaults_to_v1_and_supports_staged_v2_rollout() {
        assert_eq!(EnvelopeWriteFormat::default(), EnvelopeWriteFormat::V1);
        assert_eq!(
            EnvelopeWriteFormat::parse("v1"),
            Ok(EnvelopeWriteFormat::V1)
        );
        assert_eq!(
            EnvelopeWriteFormat::parse(" V2 "),
            Ok(EnvelopeWriteFormat::V2)
        );
        assert!(EnvelopeWriteFormat::parse("v3").is_err());
        assert!(EnvelopeWriteFormat::parse("aes").is_err());

        let v1_keys = keys();
        assert_eq!(v1_keys.write_format(), EnvelopeWriteFormat::V1);
        let owner = oauth("legacy-acct");
        let creds = login();

        // Default V1 seals emit legacy format v1 (AES-256-GCM).
        let v1_sealed = v1_keys.seal(&owner, &creds).expect("v1 seal");
        assert!(v1_sealed.is_legacy_format());
        assert!(!v1_sealed.is_core_format());
        assert_eq!(v1_sealed.key_id(), "k1");
        assert_eq!(v1_keys.open(&owner, &v1_sealed).expect("open v1"), creds);

        // Stage 2 V2 seals emit canonical agent-identities-core XChaCha20-Poly1305 format.
        let v2_keys = keys().with_write_format(EnvelopeWriteFormat::V2);
        assert_eq!(v2_keys.write_format(), EnvelopeWriteFormat::V2);
        let core_sealed = v2_keys.seal(&owner, &creds).expect("core seal");
        assert!(core_sealed.is_core_format());
        assert!(!core_sealed.is_legacy_format());
        assert_eq!(core_sealed.key_id(), "k1");
        assert_eq!(
            v2_keys.open(&owner, &core_sealed).expect("open core"),
            creds
        );
        // Stage 1 readers (V1 write format) also read V2 envelopes seamlessly.
        assert_eq!(
            v1_keys
                .open(&owner, &core_sealed)
                .expect("v1 reader opens v2"),
            creds
        );

        // Existing legacy format v1 (AES-256-GCM) envelopes continue to decrypt cleanly.
        let legacy_sealed = seal_legacy_v1("k1", [1u8; KEY_LEN], &owner, &creds);
        assert!(legacy_sealed.is_legacy_format());
        assert!(!legacy_sealed.is_core_format());
        assert_eq!(legacy_sealed.key_id(), "k1");
        assert_eq!(
            v2_keys.open(&owner, &legacy_sealed).expect("open legacy"),
            creds
        );

        // Legacy envelope refuses wrong account.
        let mut other = owner.clone();
        other.uid = "different-uid".to_string();
        assert_eq!(
            v2_keys.open(&other, &legacy_sealed),
            Err(EnvelopeError::CannotOpen)
        );

        // Legacy envelope opens across key rotation and reseals into canonical core format.
        let rotated = EnvelopeKeys::new("k2", &key(2))
            .expect("k2")
            .also_open_with("k1", &key(1))
            .expect("k1")
            .with_write_format(EnvelopeWriteFormat::V2);
        let opened = rotated
            .open(&owner, &legacy_sealed)
            .expect("open legacy after rotation");
        assert_eq!(opened, creds);
        let resealed = rotated.seal(&owner, &opened).expect("reseal");
        assert!(resealed.is_core_format());
        assert_eq!(resealed.key_id(), "k2");
        assert_eq!(
            rotated.open(&owner, &resealed).expect("open resealed"),
            creds
        );
    }

    #[test]
    fn unknown_envelope_version_returns_unsupported_version() {
        let keys = keys();
        let owner = oauth("future-acct");
        let mut sealed = keys.seal(&owner, &login()).expect("seal");
        sealed.envelope[0] = 9;
        assert_eq!(
            keys.open(&owner, &sealed),
            Err(EnvelopeError::UnsupportedVersion(9))
        );
    }

    #[test]
    fn legacy_key_ids_with_slash_at_plus_round_trip_without_collisions() {
        let owner = oauth("special-kid");
        let creds = login();

        let encoded_slash = encode_core_kid("prod/2026").expect("encode slash");
        let encoded_at = encode_core_kid("ops@k1").expect("encode at");
        let encoded_plus = encode_core_kid("k+1").expect("encode plus");
        let encoded_prefix = encode_core_kid("gw_x_prod_s2026").expect("encode prefix");
        assert_ne!(encoded_slash, encoded_prefix);
        assert_ne!(encoded_slash, encoded_at);
        assert_ne!(encoded_at, encoded_plus);

        for (idx, kid) in ["prod/2026", "ops@k1", "k+1", "gw_x_prod_s2026"]
            .iter()
            .enumerate()
        {
            let k = key(10 + idx as u8);
            let ks = EnvelopeKeys::new(kid, &k)
                .expect("load special key id")
                .with_write_format(EnvelopeWriteFormat::V2);
            assert_eq!(ks.sealing_key_id(), *kid);

            // Opens legacy v1 envelope with original key id.
            let legacy = seal_legacy_v1(kid, [10 + idx as u8; KEY_LEN], &owner, &creds);
            assert_eq!(legacy.key_id(), *kid);
            assert_eq!(ks.open(&owner, &legacy).expect("open v1"), creds);

            // Round-trips canonical v2 envelope while preserving original key_id().
            let v2 = ks.seal(&owner, &creds).expect("seal v2");
            assert!(v2.is_core_format());
            assert_eq!(v2.key_id(), *kid);
            assert_eq!(ks.open(&owner, &v2).expect("open v2"), creds);

            // Rejects duplicate gateway key id.
            assert!(ks.also_open_with(kid, &key(99)).is_err());
        }

        // Rejects invalid key lengths explicitly.
        assert_eq!(
            EnvelopeKeys::new("prod/2026", &Secret::new(STANDARD.encode([1u8; 16]))).unwrap_err(),
            EnvelopeError::InvalidKey("the key is not 32 bytes long")
        );
        assert_eq!(
            EnvelopeKeys::new("prod/2026", &Secret::new("not-base64!")).unwrap_err(),
            EnvelopeError::InvalidKey("the key is not base64")
        );
    }

    #[test]
    fn canonical_envelope_is_interoperable_with_agent_identities_keyring() {
        let keys = keys().with_write_format(EnvelopeWriteFormat::V2);
        let owner = oauth("interop-acct");
        let creds = login();
        let sealed = keys.seal(&owner, &creds).expect("seal");
        assert_eq!(sealed.envelope[0], CORE_FORMAT);

        let (header_id, json_bytes) = split_core(&sealed.envelope).expect("split core");
        assert_eq!(header_id, b"k1");
        let parsed: EncryptedEnvelope =
            serde_json::from_slice(json_bytes).expect("core envelope json");
        assert_eq!(parsed.version, agent_identities_core::ENVELOPE_VERSION);
        assert_eq!(parsed.kid, "k1");

        let plain = keys
            .keyring()
            .decrypt(
                &core_account_id(&owner),
                CORE_AAD_FIELD,
                CORE_AAD_GENERATION,
                &parsed,
            )
            .expect("decrypt with raw agent-identities-core keyring");
        let payload: Payload = serde_json::from_slice(&plain).expect("payload json");
        assert_eq!(payload.access_token.as_deref(), Some("access-SECRET-1"));
        assert_eq!(payload.refresh_token.as_deref(), Some("refresh-SECRET-1"));
    }
}
