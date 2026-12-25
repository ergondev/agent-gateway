use std::fmt;

use serde::{Deserialize, Serialize};

/// The kind of work that a request does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Modality {
    Text,
    Tts,
    Stt,
    Realtime,
    VoiceDesign,
}

impl Modality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Tts => "tts",
            Self::Stt => "stt",
            Self::Realtime => "realtime",
            Self::VoiceDesign => "voice_design",
        }
    }
}

/// A quantity that a provider can bill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    /// A fixed fee for each request.
    Request,
    InputToken,
    OutputToken,
    /// Uses the input token price when a model has no price for it.
    CacheReadToken,
    /// Uses the input token price when a model has no price for it.
    CacheWriteToken,
    /// Uses the output token price when a model has no price for it.
    ReasoningToken,
    TtsCharacter,
    AudioInputMs,
    AudioOutputMs,
    AudioInputToken,
    AudioOutputToken,
}

impl Unit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::InputToken => "input_token",
            Self::OutputToken => "output_token",
            Self::CacheReadToken => "cache_read_token",
            Self::CacheWriteToken => "cache_write_token",
            Self::ReasoningToken => "reasoning_token",
            Self::TtsCharacter => "tts_character",
            Self::AudioInputMs => "audio_input_ms",
            Self::AudioOutputMs => "audio_output_ms",
            Self::AudioInputToken => "audio_input_token",
            Self::AudioOutputToken => "audio_output_token",
        }
    }
}

impl fmt::Display for Unit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What one request used, or the sum for many requests.
///
/// Each token is in one field only. OpenAI and the SDK `UsageMetrics` report totals that include cached and reasoning
/// tokens: call [`Usage::split_totals`] on those. Anthropic reports `input_tokens` without cached tokens.
///
/// Milliseconds and tokens of the same audio are two measures of one thing, so both can be set. The price uses one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Usage {
    /// Text prompt tokens that the provider did not read from or write to its cache.
    pub input_tokens: u64,
    /// Text answer tokens, without reasoning tokens.
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    pub tts_characters: u64,
    pub audio_input_ms: u64,
    pub audio_output_ms: u64,
    /// Audio prompt tokens that did not come from the cache. Cached audio tokens are `cache_read_tokens`.
    pub audio_input_tokens: u64,
    pub audio_output_tokens: u64,
}

impl Usage {
    /// The ledger columns, in the order of [`Usage::to_array`].
    pub(crate) const COLUMNS: [&'static str; 10] = [
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "reasoning_tokens",
        "tts_characters",
        "audio_input_ms",
        "audio_output_ms",
        "audio_input_tokens",
        "audio_output_tokens",
    ];

    /// Reads `input_tokens` and `output_tokens` as totals and removes the cached, reasoning and audio tokens from them.
    ///
    /// Returns `None` when the parts are larger than their total.
    pub fn split_totals(mut self) -> Option<Self> {
        self.input_tokens = self
            .input_tokens
            .checked_sub(self.cache_read_tokens)?
            .checked_sub(self.cache_write_tokens)?
            .checked_sub(self.audio_input_tokens)?;
        self.output_tokens = self
            .output_tokens
            .checked_sub(self.reasoning_tokens)?
            .checked_sub(self.audio_output_tokens)?;
        Some(self)
    }

    /// The size of the prompt, which selects a long-context price tier.
    pub fn prompt_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens)
            .saturating_add(self.audio_input_tokens)
    }

    /// The tokens that count toward a token cap: all tokens except cache reads.
    pub fn capped_tokens(&self) -> u64 {
        self.prompt_tokens()
            .saturating_sub(self.cache_read_tokens)
            .saturating_add(self.output_tokens)
            .saturating_add(self.reasoning_tokens)
            .saturating_add(self.audio_output_tokens)
    }

    /// The tokens in the type of the ledger and the caps.
    pub(crate) fn capped_tokens_i64(&self) -> i64 {
        i64::try_from(self.capped_tokens()).unwrap_or(i64::MAX)
    }

    pub(crate) fn plus(self, other: Self) -> Self {
        let mut sum = self.to_array();
        for (total, value) in sum.iter_mut().zip(other.to_array()) {
            *total = total.saturating_add(value);
        }
        Self::from_array(sum)
    }

    pub(crate) fn to_array(self) -> [u64; 10] {
        [
            self.input_tokens,
            self.output_tokens,
            self.cache_read_tokens,
            self.cache_write_tokens,
            self.reasoning_tokens,
            self.tts_characters,
            self.audio_input_ms,
            self.audio_output_ms,
            self.audio_input_tokens,
            self.audio_output_tokens,
        ]
    }

    pub(crate) fn from_array(values: [u64; 10]) -> Self {
        let [input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens, tts_characters, audio_input_ms, audio_output_ms, audio_input_tokens, audio_output_tokens] =
            values;
        Self {
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens,
            reasoning_tokens,
            tts_characters,
            audio_input_ms,
            audio_output_ms,
            audio_input_tokens,
            audio_output_tokens,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_split_into_parts_that_do_not_overlap() {
        let reported = Usage {
            input_tokens: 1_000,
            cache_read_tokens: 700,
            cache_write_tokens: 100,
            audio_input_tokens: 50,
            output_tokens: 300,
            reasoning_tokens: 120,
            audio_output_tokens: 80,
            ..Usage::default()
        };
        let split = reported.split_totals().unwrap();
        assert_eq!((split.input_tokens, split.output_tokens), (150, 100));
        assert_eq!(split.prompt_tokens(), 1_000);
        // Cache reads do not count toward a token cap.
        assert_eq!(split.capped_tokens(), 300 + 300);
        assert_eq!(Usage::from_array(split.to_array()), split);

        // Anthropic style counts are not totals, so they must not be split.
        let separate = Usage {
            input_tokens: 10,
            cache_read_tokens: 700,
            ..Usage::default()
        };
        assert_eq!(separate.split_totals(), None);
    }
}
