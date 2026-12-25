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
    /// Uses the audio input price when a model has no price for it.
    CacheReadAudioToken,
    /// Uses the input token price when a model has no price for it.
    CacheWriteToken,
    CacheWriteLongToken,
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
            Self::CacheReadAudioToken => "cache_read_audio_token",
            Self::CacheWriteToken => "cache_write_token",
            Self::CacheWriteLongToken => "cache_write_long_token",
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

/// Makes the struct and its array form from one list, so that both have the same order.
macro_rules! usage {
    ($(#[$about:meta])* pub struct Usage { $($(#[$doc:meta])* pub $field:ident: u64,)+ }) => {
        $(#[$about])*
        pub struct Usage {
            $($(#[$doc])* pub $field: u64,)+
        }

        impl Usage {
            /// The ledger columns, in the order of the array form.
            pub(crate) const COLUMNS: [&'static str; [$(stringify!($field)),+].len()] =
                [$(stringify!($field)),+];

            pub(crate) fn to_array(self) -> [u64; Self::COLUMNS.len()] {
                [$(self.$field),+]
            }

            pub(crate) fn from_array([$($field),+]: [u64; Self::COLUMNS.len()]) -> Self {
                Self { $($field),+ }
            }
        }
    };
}

usage! {
/// What one request used, or the sum for many requests.
///
/// Each token is in one field only. OpenAI and the SDK `UsageMetrics` report totals that include cached and reasoning
/// tokens: call [`Usage::split_totals`] on those. Anthropic reports `input_tokens` without cached tokens.
///
/// Milliseconds and tokens of the same audio are two measures of one thing, so both can be set. The price uses one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Usage {
    /// Text and image tokens of the prompt that the provider did not read from or write to its cache.
    pub input_tokens: u64,
    /// Answer tokens, without reasoning and audio.
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_read_audio_tokens: u64,
    /// Tokens that the provider keeps for its normal time, which is some minutes.
    pub cache_write_tokens: u64,
    /// Tokens that the provider keeps longer at a higher price: for one hour at Anthropic, and for 12 hours at OpenAI.
    pub cache_write_long_tokens: u64,
    pub reasoning_tokens: u64,
    pub tts_characters: u64,
    pub audio_input_ms: u64,
    pub audio_output_ms: u64,
    /// Audio prompt tokens that did not come from the cache.
    pub audio_input_tokens: u64,
    pub audio_output_tokens: u64,
    /// Fees that no price covers, such as a web search, a faster speed or a region.
    ///
    /// The catalogue has the prices of a normal request. A client can choose such an option in its request, so refuse
    /// the option or add its fee here. A spend cap cannot see it otherwise.
    pub extra_usd_micros: u64,
}
}

impl Usage {
    /// Reads `input_tokens` and `output_tokens` as totals and removes the cached, reasoning and audio tokens from them.
    ///
    /// Returns `None` when the parts are larger than their total.
    pub fn split_totals(mut self) -> Option<Self> {
        self.input_tokens = self
            .input_tokens
            .checked_sub(self.cache_read_tokens)?
            .checked_sub(self.cache_read_audio_tokens)?
            .checked_sub(self.cache_write_tokens)?
            .checked_sub(self.cache_write_long_tokens)?
            .checked_sub(self.audio_input_tokens)?;
        self.output_tokens = self
            .output_tokens
            .checked_sub(self.reasoning_tokens)?
            .checked_sub(self.audio_output_tokens)?;
        Some(self)
    }

    /// The size of the prompt, which selects a long-context price tier.
    pub fn prompt_tokens(&self) -> u64 {
        [
            self.input_tokens,
            self.cache_read_tokens,
            self.cache_read_audio_tokens,
            self.cache_write_tokens,
            self.cache_write_long_tokens,
            self.audio_input_tokens,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }

    /// The tokens that count toward a token cap: all tokens except cache reads.
    ///
    /// Characters and seconds are not tokens, so only a spend cap limits speech that has no token count.
    pub fn capped_tokens(&self) -> u64 {
        [
            self.input_tokens,
            self.cache_write_tokens,
            self.cache_write_long_tokens,
            self.audio_input_tokens,
            self.output_tokens,
            self.reasoning_tokens,
            self.audio_output_tokens,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }

    /// The tokens in the type of the ledger and the caps.
    pub(crate) fn capped_tokens_i64(&self) -> i64 {
        i64::try_from(self.capped_tokens()).unwrap_or(i64::MAX)
    }

    /// Each sum stops at the largest number that the ledger can hold.
    pub(crate) fn plus(self, other: Self) -> Self {
        let mut sum = self.to_array();
        for (total, value) in sum.iter_mut().zip(other.to_array()) {
            *total = total.saturating_add(value).min(i64::MAX as u64);
        }
        Self::from_array(sum)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_split_into_parts_that_do_not_overlap() {
        let reported = Usage {
            input_tokens: 1_000,
            cache_read_tokens: 600,
            cache_read_audio_tokens: 100,
            cache_write_tokens: 60,
            cache_write_long_tokens: 40,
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
        // Absurd numbers stop at a limit and never become small.
        let absurd = Usage {
            input_tokens: u64::MAX,
            cache_read_tokens: u64::MAX,
            ..split
        };
        assert_eq!(absurd.capped_tokens(), u64::MAX);
        assert_eq!(absurd.plus(absurd).input_tokens, i64::MAX as u64);

        // Anthropic style counts are not totals, so they must not be split.
        let separate = Usage {
            input_tokens: 10,
            cache_read_tokens: 700,
            ..Usage::default()
        };
        assert_eq!(separate.split_totals(), None);
    }
}
