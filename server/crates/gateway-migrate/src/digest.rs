//! SHA-256 digests over unambiguous field encodings.

use std::fmt;

use chrono::{DateTime, Utc};
use sha2::{Digest as _, Sha256};

/// A SHA-256 digest used as a row fingerprint or as a content hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest([u8; 32]);

impl Digest {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; 32]>::try_from(bytes).ok().map(Self)
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Hashes a sequence of typed fields.
///
/// Every field carries a type tag and variable-length fields carry their length, so two different
/// field lists never share an encoding.
pub struct FieldHasher(Sha256);

impl FieldHasher {
    pub fn new(domain: &str) -> Self {
        let mut hasher = Self(Sha256::new());
        hasher.bytes(b'D', domain.as_bytes());
        hasher
    }

    fn bytes(&mut self, tag: u8, value: &[u8]) {
        self.0.update([tag]);
        self.0.update((value.len() as u64).to_be_bytes());
        self.0.update(value);
    }

    pub fn text(mut self, value: &str) -> Self {
        self.bytes(b'T', value.as_bytes());
        self
    }

    pub fn opt_text(mut self, value: Option<&str>) -> Self {
        match value {
            Some(value) => self.text(value),
            None => {
                self.0.update(b"N");
                self
            }
        }
    }

    pub fn int(mut self, value: i64) -> Self {
        self.0.update(b"I");
        self.0.update(value.to_be_bytes());
        self
    }

    pub fn opt_int(mut self, value: Option<i64>) -> Self {
        match value {
            Some(value) => self.int(value),
            None => {
                self.0.update(b"N");
                self
            }
        }
    }

    pub fn flag(self, value: bool) -> Self {
        self.int(i64::from(value))
    }

    /// Hashes a time at microsecond precision, which is what Postgres stores.
    pub fn time(self, value: DateTime<Utc>) -> Self {
        self.int(value.timestamp_micros())
    }

    pub fn list(self, values: &[String]) -> Self {
        let sized = self.int(values.len() as i64);
        values
            .iter()
            .fold(sized, |hasher, value| hasher.text(value))
    }

    pub fn finish(self) -> Digest {
        Digest(self.0.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_boundaries_and_absence_change_the_digest() {
        let two = |a: &str, b: &str| FieldHasher::new("t").text(a).text(b).finish();
        assert_ne!(two("ab", "c"), two("a", "bc"));
        assert_eq!(two("ab", "c"), two("ab", "c"));
        assert_ne!(
            FieldHasher::new("t").opt_text(None).finish(),
            FieldHasher::new("t").opt_text(Some("")).finish()
        );
        assert_ne!(
            FieldHasher::new("t").opt_int(None).finish(),
            FieldHasher::new("t").opt_int(Some(0)).finish()
        );
        assert_ne!(
            FieldHasher::new("a").int(1).finish(),
            FieldHasher::new("b").int(1).finish()
        );
    }
}
