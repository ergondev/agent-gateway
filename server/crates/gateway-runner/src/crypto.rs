//! Envelope encryption for OAuth logins at rest.
//!
//! Each seal makes a fresh data key. The data key encrypts the login once, and a named master key
//! wraps the data key. Both layers authenticate the engine and account, so a row copied to another
//! account fails to open. A key rotation re-wraps the data key without reading the login.
//!
//! The kernel keeps the first environment of a process in `/proc/<pid>/environ`, and no later change
//! of a variable reaches that copy. Give the keys to the gateway in a file, and see
//! [`harden_process`](crate::harden_process).

use std::collections::BTreeMap;
use std::env::VarError;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::engine::Engine;
use crate::secret::SecretBytes;

/// Environment variable with the master keys: `id:base64[,id:base64...]`. The first key is active.
pub const ENV_CLASS_B_MASTER_KEYS: &str = "GATEWAY_CLASS_B_MASTER_KEYS";

/// Environment variable with the path of a file that holds the master keys. The file has the same
/// form as [`ENV_CLASS_B_MASTER_KEYS`], and a line break can stand for the comma.
pub const ENV_CLASS_B_MASTER_KEYS_FILE: &str = "GATEWAY_CLASS_B_MASTER_KEYS_FILE";

const KEY_LEN: usize = 32;
const WRAP_LABEL: &[u8] = b"agent-gateway/class-b/data-key/v1";
const LOGIN_LABEL: &[u8] = b"agent-gateway/class-b/login/v1";

/// Encryption failures. The messages never describe the plaintext.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("master key id must be 1 to 64 characters from [A-Za-z0-9._-]")]
    InvalidKeyId,
    #[error("master key must be base64 of 32 random bytes")]
    InvalidKey,
    #[error("master key id \"{0}\" is listed twice")]
    DuplicateKeyId(String),
    #[error("no master key is configured")]
    NoKey,
    #[error("the master key file cannot be read: {0}")]
    KeyFile(io::ErrorKind),
    #[error("set the master keys or the path of their file, not both")]
    TwoKeySources,
    #[error("master key \"{0}\" is not loaded")]
    UnknownKey(String),
    #[error("stored login failed authentication")]
    Rejected,
    #[error("the system random source failed")]
    Random,
}

/// A named 256-bit master key.
pub struct MasterKey {
    id: String,
    key: LessSafeKey,
}

impl MasterKey {
    pub fn from_base64(id: &str, encoded: &str) -> Result<Self, CryptoError> {
        let raw = Zeroizing::new(
            STANDARD
                .decode(encoded.trim())
                .map_err(|_| CryptoError::InvalidKey)?,
        );
        Self::from_bytes(id, &raw)
    }

    /// Takes the 32 raw bytes, such as a key that a KMS decrypted when the gateway started. The
    /// caller wipes its own copy.
    pub fn from_bytes(id: &str, raw: &[u8]) -> Result<Self, CryptoError> {
        let valid_id = (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !valid_id {
            return Err(CryptoError::InvalidKeyId);
        }
        // A key of one repeated byte is a placeholder, not a random key.
        if raw.len() != KEY_LEN || raw.iter().all(|b| *b == raw[0]) {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self {
            id: id.to_string(),
            key: aead_key(raw)?,
        })
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("id", &self.id)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// One encrypted login as stored. It holds no plaintext.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedLogin {
    pub key_id: String,
    pub wrap_nonce: Vec<u8>,
    pub wrapped_key: Vec<u8>,
    pub payload_nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedLogin")
            .field("key_id", &self.key_id)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// Master keys the gateway can open with, and the one it seals with.
pub struct MasterKeyring {
    active: String,
    keys: BTreeMap<String, LessSafeKey>,
    random: SystemRandom,
}

impl MasterKeyring {
    /// Builds a keyring that seals with `active` and still opens rows of the `previous` keys.
    pub fn new(active: MasterKey, previous: Vec<MasterKey>) -> Result<Self, CryptoError> {
        let active_id = active.id.clone();
        let mut keys = BTreeMap::new();
        for master in std::iter::once(active).chain(previous) {
            if keys.contains_key(&master.id) {
                return Err(CryptoError::DuplicateKeyId(master.id));
            }
            keys.insert(master.id, master.key);
        }
        Ok(Self {
            active: active_id,
            keys,
            random: SystemRandom::new(),
        })
    }

    /// Reads the file that [`ENV_CLASS_B_MASTER_KEYS_FILE`] names, or else
    /// [`ENV_CLASS_B_MASTER_KEYS`]. With a KMS, use [`MasterKey::from_bytes`] and
    /// [`MasterKeyring::new`] instead.
    ///
    /// Prefer the file. Keys in the environment are removed from it here, so no later child process
    /// inherits them, but `/proc/<pid>/environ` still shows them to the user of the gateway until
    /// [`harden_process`](crate::harden_process) runs. Call this function once, before the gateway
    /// starts other threads, because native code may read the environment at the same time.
    pub fn from_env() -> Result<Self, CryptoError> {
        let inline = std::env::var(ENV_CLASS_B_MASTER_KEYS).map(Zeroizing::new);
        if !matches!(inline, Err(VarError::NotPresent)) {
            std::env::remove_var(ENV_CLASS_B_MASTER_KEYS);
        }
        match (std::env::var_os(ENV_CLASS_B_MASTER_KEYS_FILE), inline) {
            (None, Ok(spec)) => {
                tracing::warn!(
                    "the Class B master keys come from the environment, a key file is safer"
                );
                Self::parse(&spec)
            }
            (None, Err(VarError::NotPresent)) => Err(CryptoError::NoKey),
            (None, Err(VarError::NotUnicode(_))) => Err(CryptoError::InvalidKey),
            (Some(path), Err(VarError::NotPresent)) => Self::from_file(path),
            (Some(_), _) => Err(CryptoError::TwoKeySources),
        }
    }

    /// Reads the master keys from a file. Only the gateway should be able to read it.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, CryptoError> {
        let raw = fs::read(path).map_err(|err| CryptoError::KeyFile(err.kind()))?;
        let raw = Zeroizing::new(raw);
        Self::parse(std::str::from_utf8(&raw).map_err(|_| CryptoError::InvalidKey)?)
    }

    /// Parses the `id:base64[,id:base64...]` form of [`ENV_CLASS_B_MASTER_KEYS`]. A line break can
    /// stand for the comma.
    pub fn parse(spec: &str) -> Result<Self, CryptoError> {
        let mut keys = spec
            .split([',', '\n'])
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let (id, encoded) = entry.split_once(':').ok_or(CryptoError::InvalidKey)?;
                MasterKey::from_base64(id.trim(), encoded)
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter();
        let active = keys.next().ok_or(CryptoError::NoKey)?;
        Self::new(active, keys.collect())
    }

    pub fn active_key_id(&self) -> &str {
        &self.active
    }

    pub fn seal(
        &self,
        engine: Engine,
        account_id: &str,
        login: &[u8],
    ) -> Result<SealedLogin, CryptoError> {
        let mut data_key = Zeroizing::new([0u8; KEY_LEN]);
        self.fill(&mut data_key[..])?;
        let (payload_nonce, ciphertext) = self.encrypt(
            &aead_key(&data_key[..])?,
            &associated_data(LOGIN_LABEL, engine, account_id, None),
            login,
        )?;
        let (wrap_nonce, wrapped_key) = self.wrap(engine, account_id, &data_key[..])?;
        Ok(SealedLogin {
            key_id: self.active.clone(),
            wrap_nonce,
            wrapped_key,
            payload_nonce,
            ciphertext,
        })
    }

    pub fn open(
        &self,
        engine: Engine,
        account_id: &str,
        sealed: &SealedLogin,
    ) -> Result<SecretBytes, CryptoError> {
        let data_key = self.unwrap(engine, account_id, sealed)?;
        let login = decrypt(
            &aead_key(data_key.expose())?,
            &sealed.payload_nonce,
            &associated_data(LOGIN_LABEL, engine, account_id, None),
            &sealed.ciphertext,
        )?;
        Ok(login)
    }

    /// Moves a row to the active master key. Returns `None` when it already uses that key.
    pub fn rewrap(
        &self,
        engine: Engine,
        account_id: &str,
        sealed: &SealedLogin,
    ) -> Result<Option<SealedLogin>, CryptoError> {
        if sealed.key_id == self.active {
            return Ok(None);
        }
        let data_key = self.unwrap(engine, account_id, sealed)?;
        let (wrap_nonce, wrapped_key) = self.wrap(engine, account_id, data_key.expose())?;
        Ok(Some(SealedLogin {
            key_id: self.active.clone(),
            wrap_nonce,
            wrapped_key,
            ..sealed.clone()
        }))
    }

    fn wrap(
        &self,
        engine: Engine,
        account_id: &str,
        data_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        let master = self.master(&self.active)?;
        let aad = associated_data(WRAP_LABEL, engine, account_id, Some(&self.active));
        self.encrypt(master, &aad, data_key)
    }

    fn unwrap(
        &self,
        engine: Engine,
        account_id: &str,
        sealed: &SealedLogin,
    ) -> Result<SecretBytes, CryptoError> {
        decrypt(
            self.master(&sealed.key_id)?,
            &sealed.wrap_nonce,
            &associated_data(WRAP_LABEL, engine, account_id, Some(&sealed.key_id)),
            &sealed.wrapped_key,
        )
    }

    fn master(&self, id: &str) -> Result<&LessSafeKey, CryptoError> {
        self.keys
            .get(id)
            .ok_or_else(|| CryptoError::UnknownKey(id.to_string()))
    }

    fn encrypt(
        &self,
        key: &LessSafeKey,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        self.fill(&mut nonce)?;
        let mut buffer = Zeroizing::new(plaintext.to_vec());
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut buffer,
            )
            .map_err(|_| CryptoError::Rejected)?;
        let mut sealed = buffer.to_vec();
        sealed.extend_from_slice(tag.as_ref());
        Ok((nonce.to_vec(), sealed))
    }

    fn fill(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.random.fill(out).map_err(|_| CryptoError::Random)
    }
}

impl fmt::Debug for MasterKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKeyring")
            .field("active", &self.active)
            .field("key_ids", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

fn aead_key(raw: &[u8]) -> Result<LessSafeKey, CryptoError> {
    UnboundKey::new(&AES_256_GCM, raw)
        .map(LessSafeKey::new)
        .map_err(|_| CryptoError::InvalidKey)
}

fn decrypt(
    key: &LessSafeKey,
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::Rejected)?;
    let mut buffer = Zeroizing::new(sealed.to_vec());
    let plaintext = key
        .open_in_place(nonce, Aad::from(aad), &mut buffer)
        .map_err(|_| CryptoError::Rejected)?;
    Ok(SecretBytes::new(plaintext.to_vec()))
}

/// Length-prefixes every field, so no two field lists share one encoding.
fn associated_data(
    label: &[u8],
    engine: Engine,
    account_id: &str,
    key_id: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::new();
    for field in [
        label,
        engine.as_str().as_bytes(),
        account_id.as_bytes(),
        key_id.unwrap_or_default().as_bytes(),
    ] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// Returns a random identifier with 128 bits of entropy, such as `cbl_<32 hex digits>`.
pub(crate) fn random_id(prefix: &str) -> Result<String, CryptoError> {
    let mut raw = [0u8; 16];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| CryptoError::Random)?;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{prefix}{hex}"))
}
