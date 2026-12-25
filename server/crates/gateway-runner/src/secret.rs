use std::fmt;

use zeroize::Zeroizing;

/// Secret bytes that are wiped on drop and never printed.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Exposes the plaintext. Call it only to write a login file or answer a lease request.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// Removes known secret strings from streamed text, including a secret split over several chunks.
///
/// Only a tail that could still grow into a secret is held back, so normal text streams at once.
pub struct SecretScrubber {
    secrets: Vec<Zeroizing<String>>,
    pending: Zeroizing<String>,
}

const REDACTED: &str = "[REDACTED]";

impl SecretScrubber {
    pub fn new(mut secrets: Vec<Zeroizing<String>>) -> Self {
        secrets.retain(|secret| !secret.is_empty());
        // Longest first, so a secret that contains another one is replaced whole.
        secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        Self {
            secrets,
            pending: Zeroizing::new(String::new()),
        }
    }

    /// Adds a chunk and returns the text that is safe to release.
    pub fn push(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        self.replace_whole_secrets();
        let hold = self.held_tail_len();
        let cut = self.pending.len() - hold;
        let ready = self.pending[..cut].to_string();
        *self.pending = self.pending[cut..].to_string();
        ready
    }

    /// Releases the held tail at the end of the stream. A partial secret stays hidden.
    pub fn finish(&mut self) -> String {
        let tail = std::mem::take(&mut *self.pending);
        if tail.len() >= MIN_PARTIAL_SECRET && self.secrets.iter().any(|s| s.starts_with(&tail)) {
            return REDACTED.to_string();
        }
        tail
    }

    /// Removes secrets from one complete text, such as an error message.
    pub fn scrub(&self, text: &str) -> String {
        let mut out = text.to_string();
        for secret in &self.secrets {
            out = out.replace(secret.as_str(), REDACTED);
        }
        out
    }

    fn replace_whole_secrets(&mut self) {
        for secret in &self.secrets {
            if self.pending.contains(secret.as_str()) {
                *self.pending = self.pending.replace(secret.as_str(), REDACTED);
            }
        }
    }

    fn held_tail_len(&self) -> usize {
        self.pending
            .char_indices()
            .map(|(start, _)| &self.pending[start..])
            .find(|tail| self.secrets.iter().any(|s| s.starts_with(tail)))
            .map_or(0, str::len)
    }
}

/// A shorter leftover is ordinary text that happens to share its first letters with a secret.
const MIN_PARTIAL_SECRET: usize = 12;

impl fmt::Debug for SecretScrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretScrubber")
            .field("secrets", &self.secrets.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrubber(secrets: &[&str]) -> SecretScrubber {
        SecretScrubber::new(
            secrets
                .iter()
                .map(|s| Zeroizing::new((*s).to_string()))
                .collect(),
        )
    }

    #[test]
    fn removes_a_secret_split_over_chunks() {
        let mut s = scrubber(&["sk-ant-oat01-abcdefghijkl"]);
        let mut out = String::new();
        for chunk in ["token is sk-an", "t-oat01-abc", "defghijkl", " end"] {
            out.push_str(&s.push(chunk));
        }
        out.push_str(&s.finish());
        assert_eq!(out, "token is [REDACTED] end");
    }

    #[test]
    fn streams_normal_text_at_once() {
        let mut s = scrubber(&["sk-ant-oat01-abcdefghijkl"]);
        assert_eq!(s.push("Hello world"), "Hello world");
        assert_eq!(s.push(" again"), " again");
        assert_eq!(s.finish(), "");
    }

    #[test]
    fn hides_a_truncated_secret_but_keeps_a_short_tail() {
        let mut s = scrubber(&["sk-ant-oat01-abcdefghijkl"]);
        assert_eq!(s.push("x sk-ant-oat01-abc"), "x ");
        assert_eq!(s.finish(), "[REDACTED]");
        assert_eq!(s.push("ask"), "a");
        assert_eq!(s.finish(), "sk");
    }

    #[test]
    fn keeps_multibyte_text_intact() {
        let mut s = scrubber(&["éclair-secret-value"]);
        assert_eq!(s.push("café é"), "café ");
        assert_eq!(s.push("t"), "ét");
        assert_eq!(s.finish(), "");
    }

    #[test]
    fn debug_never_prints_the_secret() {
        let secret = SecretBytes::new(b"top-secret".to_vec());
        assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])");
        assert!(!format!("{:?}", scrubber(&["top-secret"])).contains("top-secret"));
    }
}
