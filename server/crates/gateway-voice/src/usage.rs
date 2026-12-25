//! Usage objects that the providers send.

use std::time::Duration;

use serde_json::Value;

use crate::budget::VoiceUsage;

/// The kind of tokens that a provider means when it gives a total without details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Text,
    Audio,
}

/// Tokens of one direction. The rest of the total is text or images.
#[derive(Debug, Clone, Copy, Default)]
struct Count {
    total: u64,
    audio: u64,
}

impl Count {
    fn new(total: Option<u64>, audio: Option<u64>, kind: Kind) -> Self {
        let total = total.or(audio).unwrap_or_default();
        let audio = match kind {
            Kind::Audio => audio.unwrap_or(total),
            Kind::Text => audio.unwrap_or_default(),
        };
        Self {
            total,
            audio: audio.min(total),
        }
    }
}

/// `input` includes the `cached` tokens.
fn tokens(input: Count, cached: Count, output: Count) -> VoiceUsage {
    let audio_input_tokens = input.audio.saturating_sub(cached.audio);
    VoiceUsage {
        input_tokens: input
            .total
            .saturating_sub(cached.total)
            .saturating_sub(audio_input_tokens),
        cache_read_tokens: cached.total - cached.audio,
        cache_read_audio_tokens: cached.audio,
        audio_input_tokens,
        output_tokens: output.total - output.audio,
        audio_output_tokens: output.audio,
        ..VoiceUsage::default()
    }
}

/// Reads the `usage` object of the OpenAI realtime, speech and transcription APIs.
///
/// It has tokens, or a duration for models that charge for time.
pub(crate) fn openai(usage: &Value, input: Kind, output: Kind) -> Option<VoiceUsage> {
    if let Some(duration) = usage["seconds"].as_f64().and_then(seconds) {
        return Some(VoiceUsage {
            audio_input_ms: millis(duration),
            ..VoiceUsage::default()
        });
    }
    let total = |name: &str| usage[name].as_u64();
    if total("input_tokens").is_none() && total("output_tokens").is_none() {
        return None;
    }
    let details = &usage["input_token_details"];
    let cached = Count::new(
        details["cached_tokens"].as_u64(),
        details["cached_tokens_details"]["audio_tokens"].as_u64(),
        Kind::Text,
    );
    let output_audio = usage["output_token_details"]["audio_tokens"].as_u64();
    Some(tokens(
        Count::new(
            total("input_tokens"),
            details["audio_tokens"].as_u64(),
            input,
        ),
        cached,
        Count::new(total("output_tokens"), output_audio, output),
    ))
}

/// Reads the `usageMetadata` object of the Gemini Live API.
pub(crate) fn gemini(usage: &Value) -> VoiceUsage {
    let count = |total: &str, details: &str| {
        let audio = usage[details].as_array().map(|details| {
            details
                .iter()
                .filter(|detail| detail["modality"] == "AUDIO")
                .filter_map(|detail| detail["tokenCount"].as_u64())
                .sum()
        });
        Count::new(usage[total].as_u64(), audio, Kind::Audio)
    };
    let usage_by_kind = tokens(
        count("promptTokenCount", "promptTokensDetails"),
        count("cachedContentTokenCount", "cacheTokensDetails"),
        count("responseTokenCount", "responseTokensDetails"),
    );
    // The provider counts these tokens apart from the prompt and the response.
    usage_by_kind.plus(VoiceUsage {
        input_tokens: usage["toolUsePromptTokenCount"]
            .as_u64()
            .unwrap_or_default(),
        reasoning_tokens: usage["thoughtsTokenCount"].as_u64().unwrap_or_default(),
        ..VoiceUsage::default()
    })
}

/// A duration that a provider reports. A negative or infinite number is not a duration.
pub(crate) fn seconds(value: f64) -> Option<Duration> {
    Duration::try_from_secs_f64(value).ok()
}

/// Whole milliseconds, rounded up.
pub(crate) fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn openai_cached_tokens_are_a_part_of_the_input() {
        let usage = json!({
            "total_tokens": 253, "input_tokens": 132, "output_tokens": 121,
            "input_token_details": {
                "text_tokens": 119, "audio_tokens": 13, "cached_tokens": 68,
                "cached_tokens_details": { "text_tokens": 64, "audio_tokens": 4 },
            },
            "output_token_details": { "text_tokens": 30, "audio_tokens": 91 },
        });
        assert_eq!(
            openai(&usage, Kind::Audio, Kind::Audio),
            Some(VoiceUsage {
                input_tokens: 55,
                audio_input_tokens: 9,
                cache_read_tokens: 64,
                cache_read_audio_tokens: 4,
                output_tokens: 30,
                audio_output_tokens: 91,
                ..VoiceUsage::default()
            })
        );
    }

    #[test]
    fn openai_totals_without_details_go_to_the_main_kind() {
        let usage = json!({ "input_tokens": 14, "output_tokens": 101 });
        let speech = openai(&usage, Kind::Text, Kind::Audio).unwrap();
        assert_eq!((speech.input_tokens, speech.audio_output_tokens), (14, 101));
        let transcript = openai(&usage, Kind::Audio, Kind::Text).unwrap();
        assert_eq!(transcript.audio_input_tokens, 14);
        assert_eq!(transcript.output_tokens, 101);
    }

    #[test]
    fn openai_duration_has_no_tokens() {
        let usage = json!({ "type": "duration", "seconds": 9 });
        let expected = VoiceUsage {
            audio_input_ms: 9_000,
            ..VoiceUsage::default()
        };
        assert_eq!(openai(&usage, Kind::Audio, Kind::Text), Some(expected));
        assert_eq!(openai(&Value::Null, Kind::Audio, Kind::Text), None);
    }

    #[test]
    fn gemini_counts_thoughts_and_tool_prompts_apart() {
        let usage = json!({
            "promptTokenCount": 100, "cachedContentTokenCount": 40, "responseTokenCount": 50,
            "toolUsePromptTokenCount": 7, "thoughtsTokenCount": 3, "totalTokenCount": 160,
            "promptTokensDetails": [
                { "modality": "TEXT", "tokenCount": 20 },
                { "modality": "AUDIO", "tokenCount": 70 },
                { "modality": "VIDEO", "tokenCount": 10 },
            ],
            "cacheTokensDetails": [{ "modality": "AUDIO", "tokenCount": 40 }],
            "responseTokensDetails": [{ "modality": "AUDIO", "tokenCount": 50 }],
        });
        assert_eq!(
            gemini(&usage),
            VoiceUsage {
                input_tokens: 37,
                audio_input_tokens: 30,
                cache_read_audio_tokens: 40,
                reasoning_tokens: 3,
                audio_output_tokens: 50,
                ..VoiceUsage::default()
            }
        );
    }

    #[test]
    fn details_larger_than_the_total_do_not_overflow() {
        let usage = json!({
            "input_tokens": 1, "output_tokens": 1,
            "input_token_details": { "audio_tokens": 9, "cached_tokens": 9 },
            "output_token_details": { "audio_tokens": 9 },
        });
        assert!(openai(&usage, Kind::Audio, Kind::Audio).is_some());
    }

    #[test]
    fn a_bad_duration_is_not_a_report() {
        assert_eq!(seconds(-1.0), None);
        assert_eq!(seconds(f64::INFINITY), None);
        assert_eq!(seconds(1.5).map(millis), Some(1_500));
        assert_eq!(millis(Duration::from_nanos(1)), 1);
    }
}
