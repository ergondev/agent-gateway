use std::fmt;
use std::ops::Range;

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

/// Which text of a turn a chunk belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Text,
    Thinking,
}

/// Removes known secret strings from streamed text, including a secret split over several chunks or
/// over both channels.
///
/// Only a tail that could still grow into a secret is held back, so normal text streams at once.
pub struct SecretScrubber {
    secrets: Vec<Zeroizing<String>>,
    pending: Zeroizing<String>,
    /// The channel of each byte of `pending`.
    channels: Vec<Channel>,
}

const REDACTED: &str = "[REDACTED]";

impl SecretScrubber {
    pub fn new(secrets: Vec<Zeroizing<String>>) -> Self {
        let mut scrubber = Self {
            secrets: Vec::new(),
            pending: Zeroizing::new(String::new()),
            channels: Vec::new(),
        };
        scrubber.add(secrets);
        scrubber
    }

    /// Adds secrets, such as the tokens of a login that was refreshed. The old ones stay secret.
    pub fn add(&mut self, secrets: Vec<Zeroizing<String>>) {
        for secret in secrets {
            if !secret.is_empty() && !self.secrets.contains(&secret) {
                self.secrets.push(secret);
            }
        }
        // Longest first, so a secret that contains another one is replaced whole.
        self.secrets
            .sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    }

    /// Adds a chunk and returns the texts that are safe to release, in their order.
    pub fn push(&mut self, channel: Channel, chunk: &str) -> Vec<(Channel, String)> {
        self.pending.push_str(chunk);
        self.channels.resize(self.pending.len(), channel);
        self.replace_whole_secrets();
        let cut = self.pending.len() - self.partial_secret_len(&self.pending);
        self.release(cut)
    }

    /// Releases the held tail at the end of the stream. A partial secret stays hidden.
    pub fn finish(&mut self) -> Vec<(Channel, String)> {
        let partial = self.partial_secret_len(&self.pending);
        if partial >= MIN_PARTIAL_SECRET {
            self.redact(self.pending.len() - partial..self.pending.len());
        }
        self.release(self.pending.len())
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
        for index in 0..self.secrets.len() {
            let mut from = 0;
            while let Some(found) = self.pending[from..].find(self.secrets[index].as_str()) {
                let start = from + found;
                self.redact(start..start + self.secrets[index].len());
                from = start + REDACTED.len();
            }
        }
    }

    /// Replaces a range of `pending`. The mark goes to the channel where the range starts.
    fn redact(&mut self, range: Range<usize>) {
        let channel = self.channels[range.start];
        self.pending.replace_range(range.clone(), REDACTED);
        self.channels
            .splice(range, std::iter::repeat_n(channel, REDACTED.len()));
    }

    /// Takes the first `cut` bytes, one text for each run of a channel. The end of a run that is a
    /// long part of a secret is hidden, because the rest of the stream did not complete it.
    fn release(&mut self, cut: usize) -> Vec<(Channel, String)> {
        let rest = Zeroizing::new(self.pending[cut..].to_string());
        let ready = std::mem::replace(&mut self.pending, rest);
        let channels: Vec<Channel> = self.channels.drain(..cut).collect();
        let mut out = Vec::new();
        let mut start = 0;
        for run in channels.chunk_by(|a, b| a == b) {
            let mut text = ready[start..start + run.len()].to_string();
            start += run.len();
            let partial = self.partial_secret_len(&text);
            if partial >= MIN_PARTIAL_SECRET {
                text.replace_range(text.len() - partial.., REDACTED);
            }
            out.push((run[0], text));
        }
        out
    }

    /// Length of the longest end of `text` that is the start of a secret.
    fn partial_secret_len(&self, text: &str) -> usize {
        text.char_indices()
            .map(|(start, _)| &text[start..])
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

    const SECRET: &str = "sk-ant-oat01-abcdefghijkl";

    fn joined(parts: Vec<(Channel, String)>) -> String {
        parts.into_iter().map(|(_, text)| text).collect()
    }

    /// Streams `chunks` and returns the text of each channel.
    fn stream(s: &mut SecretScrubber, chunks: &[(Channel, &str)]) -> (String, String) {
        let mut out = Vec::new();
        for (channel, chunk) in chunks {
            out.extend(s.push(*channel, chunk));
        }
        out.extend(s.finish());
        let of = |wanted| {
            let parts = out.iter().filter(|(channel, _)| *channel == wanted);
            parts.map(|(_, text)| text.as_str()).collect()
        };
        (of(Channel::Thinking), of(Channel::Text))
    }

    #[test]
    fn removes_a_secret_split_over_chunks() {
        let chunks = ["token is sk-an", "t-oat01-abc", "defghijkl", " end"];
        let chunks = chunks.map(|chunk| (Channel::Text, chunk));
        let (_, text) = stream(&mut scrubber(&[SECRET]), &chunks);
        assert_eq!(text, "token is [REDACTED] end");
    }

    #[test]
    fn removes_a_secret_split_over_the_channels_at_any_byte() {
        for first in [Channel::Thinking, Channel::Text] {
            let second = match first {
                Channel::Thinking => Channel::Text,
                Channel::Text => Channel::Thinking,
            };
            for cut in 1..SECRET.len() {
                let (head, tail) = SECRET.split_at(cut);
                let (head, tail) = (format!("a {head}"), format!("{tail} b"));
                let chunks = [(first, head.as_str()), (second, tail.as_str())];
                let (thinking, text) = stream(&mut scrubber(&[SECRET]), &chunks);
                let expected = match first {
                    Channel::Thinking => ("a [REDACTED]", " b"),
                    Channel::Text => (" b", "a [REDACTED]"),
                };
                assert_eq!((thinking.as_str(), text.as_str()), expected, "{cut}");
            }
        }
    }

    #[test]
    fn a_channel_change_keeps_normal_text_and_hides_a_long_part_of_a_secret() {
        for (thought, shown) in [("ask", "ask"), ("x sk-ant-oat01-abc", "x [REDACTED]")] {
            let chunks = [(Channel::Thinking, thought), (Channel::Text, "Hello")];
            let streamed = stream(&mut scrubber(&[SECRET]), &chunks);
            assert_eq!(streamed, (shown.to_string(), "Hello".to_string()));
        }
    }

    #[test]
    fn a_long_part_of_a_secret_over_both_channels_stays_hidden_at_the_end() {
        let chunks = [
            (Channel::Thinking, "x sk-ant-o"),
            (Channel::Text, "at01-abc"),
        ];
        let streamed = stream(&mut scrubber(&[SECRET]), &chunks);
        assert_eq!(streamed, ("x [REDACTED]".to_string(), String::new()));
    }

    #[test]
    fn an_added_secret_is_removed_like_the_first_one() {
        let mut s = scrubber(&["old-token-value-1"]);
        assert_eq!(joined(s.push(Channel::Text, "a new-token")), "a new-token");
        s.add(vec![Zeroizing::new("new-token-value-22".to_string())]);
        let (_, text) = stream(
            &mut s,
            &[(Channel::Text, "old-token-value-1 new-token-value-22.")],
        );
        assert_eq!(text, "[REDACTED] [REDACTED].");
        assert_eq!(s.scrub("new-token-value-22"), "[REDACTED]");
    }

    #[test]
    fn streams_normal_text_at_once() {
        let mut s = scrubber(&[SECRET]);
        assert_eq!(joined(s.push(Channel::Text, "Hello world")), "Hello world");
        assert_eq!(joined(s.push(Channel::Text, " again")), " again");
        assert_eq!(s.finish(), []);
    }

    #[test]
    fn hides_a_truncated_secret_but_keeps_a_short_tail() {
        let mut s = scrubber(&[SECRET]);
        assert_eq!(joined(s.push(Channel::Text, "x sk-ant-oat01-abc")), "x ");
        assert_eq!(joined(s.finish()), "[REDACTED]");
        assert_eq!(joined(s.push(Channel::Text, "ask")), "a");
        assert_eq!(joined(s.finish()), "sk");
    }

    #[test]
    fn keeps_multibyte_text_intact() {
        let mut s = scrubber(&["éclair-secret-value"]);
        assert_eq!(joined(s.push(Channel::Text, "café é")), "café ");
        assert_eq!(joined(s.push(Channel::Text, "t")), "ét");
        assert_eq!(s.finish(), []);
    }

    #[test]
    fn debug_never_prints_the_secret() {
        let secret = SecretBytes::new(b"top-secret".to_vec());
        assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])");
        assert!(!format!("{:?}", scrubber(&["top-secret"])).contains("top-secret"));
    }
}
