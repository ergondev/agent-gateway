use std::collections::BTreeSet;
use std::path::Path;

use gateway_core::{ConfigError, ProviderKind};
use serde::Deserialize;
use thiserror::Error;

use crate::policy::match_model;
use crate::usage::{Unit, Usage};

const BUILT_IN_PRICES: &str = include_str!("../pricing/default.toml");

/// The price of `per` units, in micro-USD (1 USD is 1,000,000).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    pub unit: Unit,
    pub usd_micros: u64,
    pub per: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriceEntry {
    pub provider: ProviderKind,
    /// Model names. A final `*` matches every name with that prefix.
    pub models: Vec<String>,
    /// The smallest prompt that this entry prices. Zero is the base price and a larger value is a long-context tier.
    #[serde(default)]
    pub min_prompt_tokens: u64,
    pub rates: Vec<Rate>,
}

impl PriceEntry {
    fn rate(&self, unit: Unit) -> Option<Rate> {
        self.rates.iter().copied().find(|rate| rate.unit == unit)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PriceFile {
    prices: Vec<PriceEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PriceError {
    #[error("model \"{model}\" of provider \"{provider}\" has no price")]
    UnknownModel {
        provider: &'static str,
        model: String,
    },

    #[error("model \"{model}\" of provider \"{provider}\" has no price for {unit}")]
    UnknownUnit {
        provider: &'static str,
        model: String,
        unit: Unit,
    },
}

/// The cost of one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cost {
    /// The cost of everything that has a price. It stops at `i64::MAX`.
    pub usd_micros: i64,
    /// Something in the request has no price, so its real cost is more than `usd_micros`.
    pub unpriced: Option<PriceError>,
}

/// Prices for each provider and model.
///
/// The default catalogue holds public list prices. An overlay adds entries that always win over the entries below it.
#[derive(Debug, Clone)]
pub struct PriceCatalog {
    layers: Vec<Vec<PriceEntry>>,
}

impl Default for PriceCatalog {
    fn default() -> Self {
        Self::empty()
            .overlay_toml(BUILT_IN_PRICES)
            .expect("the built-in price list is valid")
    }
}

impl PriceCatalog {
    /// A catalogue without the built-in prices.
    pub fn empty() -> Self {
        Self { layers: Vec::new() }
    }

    pub fn overlay_toml(self, input: &str) -> Result<Self, ConfigError> {
        let file: PriceFile =
            toml::from_str(input).map_err(|e| ConfigError::TomlParse(e.to_string()))?;
        self.overlay(file.prices)
    }

    pub fn overlay_json(self, input: &str) -> Result<Self, ConfigError> {
        let file: PriceFile =
            serde_json::from_str(input).map_err(|e| ConfigError::JsonParse(e.to_string()))?;
        self.overlay(file.prices)
    }

    /// Reads a `.json` file as JSON and every other file as TOML.
    pub fn overlay_file(self, path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        match path.extension().and_then(|e| e.to_str()) {
            Some("json") => self.overlay_json(&contents),
            _ => self.overlay_toml(&contents),
        }
    }

    pub fn overlay(mut self, entries: Vec<PriceEntry>) -> Result<Self, ConfigError> {
        validate(&entries).map_err(|message| ConfigError::InvalidValue {
            field: "prices".to_string(),
            message,
        })?;
        self.layers.push(entries);
        Ok(self)
    }

    /// Calculates the cost of one request.
    ///
    /// The sum is exact and is rounded up once to a whole micro.
    pub fn cost(&self, provider: ProviderKind, model: &str, usage: &Usage) -> Cost {
        let extra = i64::try_from(usage.extra_usd_micros).unwrap_or(i64::MAX);
        let Some(entry) = self.entry(provider, model, usage.prompt_tokens()) else {
            return Cost {
                usd_micros: extra,
                unpriced: Some(PriceError::UnknownModel {
                    provider: provider.as_str(),
                    model: model.to_string(),
                }),
            };
        };

        // Tokens are the exact measure of audio. Its duration counts when there are no tokens, or when they have no price.
        let mut usage = *usage;
        let heard = usage.audio_input_tokens > 0 || usage.cache_read_audio_tokens > 0;
        if usage.audio_input_ms == 0 || (heard && entry.rate(Unit::AudioInputToken).is_some()) {
            usage.audio_input_ms = 0;
        } else {
            usage.audio_input_tokens = 0;
            usage.cache_read_audio_tokens = 0;
        }
        let spoken = usage.audio_output_tokens > 0;
        if usage.audio_output_ms == 0 || (spoken && entry.rate(Unit::AudioOutputToken).is_some()) {
            usage.audio_output_ms = 0;
        } else {
            usage.audio_output_tokens = 0;
        }

        let mut lines: Vec<(u64, Rate)> = Vec::new();
        lines.extend(entry.rate(Unit::Request).map(|rate| (1, rate)));
        let mut unpriced = None;
        for (quantity, unit, fallback) in [
            (usage.input_tokens, Unit::InputToken, None),
            (usage.output_tokens, Unit::OutputToken, None),
            (
                usage.cache_read_tokens,
                Unit::CacheReadToken,
                Some(Unit::InputToken),
            ),
            (
                usage.cache_read_audio_tokens,
                Unit::CacheReadAudioToken,
                Some(Unit::AudioInputToken),
            ),
            (
                usage.cache_write_tokens,
                Unit::CacheWriteToken,
                Some(Unit::InputToken),
            ),
            (
                usage.cache_write_long_tokens,
                Unit::CacheWriteLongToken,
                None,
            ),
            (
                usage.reasoning_tokens,
                Unit::ReasoningToken,
                Some(Unit::OutputToken),
            ),
            (usage.tts_characters, Unit::TtsCharacter, None),
            (usage.audio_input_ms, Unit::AudioInputMs, None),
            (usage.audio_output_ms, Unit::AudioOutputMs, None),
            (usage.audio_input_tokens, Unit::AudioInputToken, None),
            (usage.audio_output_tokens, Unit::AudioOutputToken, None),
        ] {
            let rate = entry.rate(unit).or_else(|| entry.rate(fallback?));
            match rate {
                _ if quantity == 0 => {}
                Some(rate) => lines.push((quantity, rate)),
                None => {
                    unpriced.get_or_insert(PriceError::UnknownUnit {
                        provider: provider.as_str(),
                        model: model.to_string(),
                        unit,
                    });
                }
            }
        }
        Cost {
            usd_micros: total(&lines).saturating_add(extra),
            unpriced,
        }
    }

    /// Finds the last layer that knows the model, then its closest name, then its highest tier for the prompt.
    fn entry(&self, provider: ProviderKind, model: &str, prompt: u64) -> Option<&PriceEntry> {
        self.layers.iter().rev().find_map(|layer| {
            layer
                .iter()
                .filter(|entry| entry.provider == provider && entry.min_prompt_tokens <= prompt)
                .filter_map(|entry| {
                    let closeness = entry.models.iter().filter_map(|m| match_model(m, model));
                    Some((closeness.max()?, entry))
                })
                .max_by_key(|(closeness, entry)| (*closeness, entry.min_prompt_tokens))
                .map(|(_, entry)| entry)
        })
    }
}

/// Adds the lines over one common denominator, so that no line is rounded on its own.
fn total(lines: &[(u64, Rate)]) -> i64 {
    // `validate` makes sure that the denominator fits into 64 bits. So a sum that does not fit into 128 bits is a cost
    // that does not fit into 64 bits.
    let sum = || {
        let denominator = common_multiple(lines.iter().map(|(_, rate)| rate.per))?;
        let numerator = lines.iter().try_fold(0_u128, |sum, (quantity, rate)| {
            (u128::from(*quantity) * u128::from(rate.usd_micros))
                .checked_mul(denominator / u128::from(rate.per))?
                .checked_add(sum)
        })?;
        i64::try_from(numerator.div_ceil(denominator)).ok()
    };
    sum().unwrap_or(i64::MAX)
}

fn common_multiple(numbers: impl IntoIterator<Item = u64>) -> Option<u128> {
    numbers.into_iter().try_fold(1, |multiple: u128, number| {
        let number = u128::from(number);
        multiple.checked_mul(number / gcd(multiple, number))
    })
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

fn validate(entries: &[PriceEntry]) -> Result<(), String> {
    let mut tiers = BTreeSet::new();
    for entry in entries {
        let provider = entry.provider.as_str();
        if entry.models.is_empty() {
            return Err(format!("an entry of provider \"{provider}\" has no models"));
        }
        for model in &entry.models {
            if model.is_empty() || model.trim_end_matches('*').contains('*') {
                return Err(format!(
                    "model \"{model}\" must be a name or a prefix with one final *"
                ));
            }
            if !tiers.insert((provider, model.as_str(), entry.min_prompt_tokens)) {
                return Err(format!(
                    "model \"{model}\" of provider \"{provider}\" has two prices for the same prompt size"
                ));
            }
        }
        let mut units = BTreeSet::new();
        for rate in &entry.rates {
            if rate.per == 0 {
                return Err(format!(
                    "{} of provider \"{provider}\" has a zero `per`",
                    rate.unit
                ));
            }
            if !units.insert(rate.unit) {
                return Err(format!(
                    "provider \"{provider}\" lists {} twice in one entry",
                    rate.unit
                ));
            }
        }
        let denominator = common_multiple(entry.rates.iter().map(|rate| rate.per));
        if denominator.is_none_or(|denominator| denominator > u64::MAX.into()) {
            return Err(format!(
                "the `per` values in an entry of provider \"{provider}\" have no common multiple below 2^64"
            ));
        }
    }
    for (provider, model, _) in &tiers {
        if !tiers.contains(&(*provider, *model, 0)) {
            return Err(format!(
                "model \"{model}\" of provider \"{provider}\" has a long-context tier but no base price"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MILLION: u64 = 1_000_000;

    fn cost(provider: ProviderKind, model: &str, usage: Usage) -> i64 {
        let cost = PriceCatalog::default().cost(provider, model, &usage);
        assert_eq!(cost.unpriced, None);
        cost.usd_micros
    }

    #[test]
    fn text_prices_match_the_published_prices() {
        let each_million = Usage {
            input_tokens: MILLION,
            output_tokens: MILLION,
            cache_read_tokens: MILLION,
            cache_write_tokens: MILLION,
            cache_write_long_tokens: MILLION,
            ..Usage::default()
        };
        // 4.00 + 20.00 + 0.20 + 5.00 + 8.00 USD.
        assert_eq!(
            cost(ProviderKind::Anthropic, "claude-opus-5-6", each_million),
            37_200_000
        );
        // A dated name has the same price.
        assert_eq!(
            cost(
                ProviderKind::Anthropic,
                "claude-opus-5-6-20261201",
                each_million
            ),
            37_200_000
        );
        // OpenAI also has a cache that lasts longer, for 5.00 USD.
        let long_cache = Usage {
            cache_write_long_tokens: MILLION / 10,
            ..Usage::default()
        };
        assert_eq!(
            cost(ProviderKind::OpenAi, "gpt-6.2-sol", long_cache),
            500_000
        );
        // A fee that no price covers, such as ten web searches.
        let search = Usage {
            extra_usd_micros: 100_000,
            ..each_million
        };
        assert_eq!(
            cost(ProviderKind::Anthropic, "claude-opus-5-6", search),
            37_300_000
        );
        // Reasoning tokens use the output price when a model has no other price for them.
        let reasoning = Usage {
            reasoning_tokens: 1_000,
            ..Usage::default()
        };
        assert_eq!(
            cost(ProviderKind::Anthropic, "claude-opus-5-6", reasoning),
            20_000
        );
    }

    #[test]
    fn a_long_prompt_uses_the_long_context_tier() {
        let prompt = |cache_read_tokens| Usage {
            input_tokens: 50_000,
            cache_read_tokens,
            ..Usage::default()
        };
        let model = "claude-haiku-5-5";
        // 100,000 tokens is the last prompt at the base price. Cached tokens count toward the size of the prompt.
        assert_eq!(
            cost(ProviderKind::Anthropic, model, prompt(50_000)),
            5_000 + 500
        );
        assert_eq!(
            cost(ProviderKind::Anthropic, model, prompt(50_001)),
            25_000 + 2_501
        );
    }

    #[test]
    fn voice_prices_cover_each_modality() {
        let speech = Usage {
            tts_characters: 1_234,
            audio_output_ms: 60_000,
            ..Usage::default()
        };
        assert_eq!(
            cost(ProviderKind::ElevenLabs, "eleven_v4", speech),
            1_234 * 80
        );

        // 0.0043 USD for each minute: 90.5 seconds is 6,485.83 micros.
        let transcription = Usage {
            audio_input_ms: 90_500,
            ..Usage::default()
        };
        assert_eq!(cost(ProviderKind::Deepgram, "nova-3", transcription), 6_486);

        // A minute of audio each way: 600 tokens in and 1,200 tokens out.
        let live_seconds = Usage {
            audio_input_ms: 60_000,
            audio_output_ms: 60_000,
            ..Usage::default()
        };
        let live_tokens = Usage {
            audio_input_tokens: 600,
            audio_output_tokens: 1_200,
            ..live_seconds
        };
        let expected = 600 * 32 + 1_200 * 64;
        assert_eq!(
            cost(ProviderKind::OpenAi, "gpt-realtime-2.1", live_seconds),
            expected
        );
        // Gemini also has a price before it reports its tokens: 0.005 USD for a minute in, and 0.018 USD for a minute out.
        assert_eq!(
            cost(ProviderKind::Gemini, "gemini-4-live", live_seconds),
            23_000
        );
        // Cached text and cached audio have different prices. The duration does not count the cached audio again.
        let cached = |cache_read_tokens, cache_read_audio_tokens| Usage {
            cache_read_tokens,
            cache_read_audio_tokens,
            audio_input_ms: 60_000,
            ..Usage::default()
        };
        let mini = |usage| cost(ProviderKind::OpenAi, "gpt-realtime-2.1-mini", usage);
        assert_eq!(mini(cached(0, MILLION)), 300_000);
        assert_eq!(mini(cached(MILLION, MILLION)), 360_000);
        // The duration and the tokens measure the same audio, so the cost does not double.
        assert_eq!(
            cost(ProviderKind::OpenAi, "gpt-realtime-2.1", live_tokens),
            expected
        );

        let design = PriceCatalog::empty()
            .overlay_toml(
                r#"prices = [{ provider = "elevenlabs", models = ["design"], rates = [{ unit = "request", usd_micros = 150_000, per = 1 }] }]"#,
            )
            .unwrap()
            .cost(ProviderKind::ElevenLabs, "design", &Usage::default());
        assert_eq!((design.usd_micros, design.unpriced), (150_000, None));
    }

    #[test]
    fn the_sum_is_exact_and_rounds_up_once() {
        let rate = |usd_micros, per| Rate {
            unit: Unit::Request,
            usd_micros,
            per,
        };
        // 1/3 + 1/6 + 1/2 is exactly one. A sum that rounds each line gives three.
        assert_eq!(
            total(&[(1, rate(1, 3)), (1, rate(1, 6)), (1, rate(1, 2))]),
            1
        );
        // 0.1 + 0.2 has no exact binary fraction. Ten thousand of each is exactly 3,000.
        assert_eq!(
            total(&[(10_000, rate(1, 10)), (10_000, rate(2, 10))]),
            3_000
        );
        assert_eq!(total(&[(1, rate(1, 1_000_000))]), 1);
        assert_eq!(total(&[(0, rate(1, 3))]), 0);
        assert_eq!(total(&[]), 0);
        // A cost that the ledger cannot hold stops at the largest number, and one that it can hold is exact.
        let largest = i64::MAX as u64;
        assert_eq!(total(&[(u64::MAX, rate(u64::MAX, 1))]), i64::MAX);
        assert_eq!(total(&[(1, rate(largest + 1, 1))]), i64::MAX);
        assert_eq!(total(&[(u64::MAX, rate(largest, u64::MAX))]), i64::MAX);
        assert_eq!(
            total(&[(u64::MAX, rate(largest - 1, u64::MAX)), (1, rate(0, 3))]),
            i64::MAX - 1
        );
    }

    #[test]
    fn a_quantity_without_a_price_does_not_hide_the_others() {
        let catalog = PriceCatalog::default();
        let usage = Usage {
            input_tokens: MILLION,
            audio_input_ms: 10,
            extra_usd_micros: 5,
            ..Usage::default()
        };
        let cost = catalog.cost(ProviderKind::Anthropic, "claude-opus-5-6", &usage);
        assert_eq!(cost.usd_micros, 4_000_005);
        assert!(matches!(
            cost.unpriced,
            Some(PriceError::UnknownUnit {
                unit: Unit::AudioInputMs,
                ..
            })
        ));
        // An old version can have another price than its family, so the list does not guess.
        for model in ["not-listed", "gpt-4o-2024-05-13"] {
            let cost = catalog.cost(ProviderKind::OpenAi, model, &usage);
            assert_eq!(cost.usd_micros, 5);
            assert!(matches!(
                cost.unpriced,
                Some(PriceError::UnknownModel { .. })
            ));
        }
    }

    #[test]
    fn an_overlay_wins_over_the_built_in_prices_in_toml_and_json() {
        let toml = r#"
            [[prices]]
            provider = "anthropic"
            models = ["claude-haiku-*"]
            rates = [{ unit = "input_token", usd_micros = 7, per = 1 }]

            [[prices]]
            provider = "anthropic"
            models = ["claude-haiku-5-5"]
            rates = [{ unit = "input_token", usd_micros = 9, per = 1 }]
        "#;
        let json = r#"{"prices": [
            {"provider": "anthropic", "models": ["claude-haiku-*"], "rates": [{"unit": "input_token", "usd_micros": 7, "per": 1}]},
            {"provider": "anthropic", "models": ["claude-haiku-5-5"], "rates": [{"unit": "input_token", "usd_micros": 9, "per": 1}]}
        ]}"#;
        for catalog in [
            PriceCatalog::default().overlay_toml(toml).unwrap(),
            PriceCatalog::default().overlay_json(json).unwrap(),
        ] {
            // The overlay has no long-context tier, so the built-in tier must not return for a long prompt.
            let long = Usage {
                input_tokens: 200_000,
                ..Usage::default()
            };
            let cost = |model| {
                let cost = catalog.cost(ProviderKind::Anthropic, model, &long);
                (cost.usd_micros, cost.unpriced)
            };
            assert_eq!(cost("claude-haiku-5-5"), (1_800_000, None));
            assert_eq!(cost("claude-haiku-9"), (1_400_000, None));
            assert_eq!(cost("claude-opus-5-6"), (800_000, None));
        }
    }

    #[test]
    fn invalid_price_files_are_rejected() {
        let entry = |models: &str, floor: u64, rates: &str| {
            format!(
                "[[prices]]\nprovider = \"openai\"\nmodels = [{models}]\nmin_prompt_tokens = {floor}\nrates = [{rates}]\n"
            )
        };
        let rate = r#"{ unit = "input_token", usd_micros = 1, per = 1 }"#;
        let good = entry("\"a\"", 0, rate);
        assert!(PriceCatalog::empty().overlay_toml(&good).is_ok());
        for (name, bad) in [
            ("two prices for one model", format!("{good}{good}")),
            ("no models", entry("", 0, rate)),
            ("star inside a name", entry("\"a*b\"", 0, rate)),
            ("tier without a base price", entry("\"a\"", 5, rate)),
            (
                "unit listed twice",
                entry("\"a\"", 0, &format!("{rate}, {rate}")),
            ),
            (
                "zero per",
                entry("\"a\"", 0, &rate.replace("per = 1", "per = 0")),
            ),
            (
                "negative price",
                entry("\"a\"", 0, &rate.replace("micros = 1", "micros = -1")),
            ),
            (
                "fractional price",
                entry("\"a\"", 0, &rate.replace("micros = 1", "micros = 1.5")),
            ),
            ("retired provider", good.replace("openai", "kimi")),
            (
                "numbers that have no exact sum",
                entry(
                    "\"a\"",
                    0,
                    &format!(
                        "{}, {{ unit = \"output_token\", usd_micros = 1, per = {} }}",
                        rate.replace("per = 1", "per = 9223372036854775807"),
                        i64::MAX - 1
                    ),
                ),
            ),
        ] {
            assert!(PriceCatalog::empty().overlay_toml(&bad).is_err(), "{name}");
        }
    }
}
