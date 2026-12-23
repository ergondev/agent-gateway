use crate::contract::{PartialUsageMetrics, UsageMetrics};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelPricing {
    pub input_per_million_usd: f64,
    pub output_per_million_usd: f64,
    pub reasoning_per_million_usd: Option<f64>,
    pub cache_read_per_million_usd: Option<f64>,
    pub cache_write_per_million_usd: Option<f64>,
}

pub fn merge_usage(base: UsageMetrics, patch: PartialUsageMetrics) -> UsageMetrics {
    UsageMetrics {
        input_tokens: patch.input_tokens.unwrap_or(base.input_tokens),
        output_tokens: patch.output_tokens.unwrap_or(base.output_tokens),
        reasoning_tokens: patch.reasoning_tokens.unwrap_or(base.reasoning_tokens),
        cache_read_tokens: patch.cache_read_tokens.unwrap_or(base.cache_read_tokens),
        cache_write_tokens: patch.cache_write_tokens.unwrap_or(base.cache_write_tokens),
        cost_usd_micros: patch.cost_usd_micros.unwrap_or(base.cost_usd_micros),
    }
}

pub fn usd_to_micros(usd: f64) -> u64 {
    if !usd.is_finite() || usd <= 0.0 {
        return 0;
    }
    (usd * 1_000_000.0).round() as u64
}

pub fn compute_cost_usd_micros(usage: UsageMetrics, pricing: Option<&ModelPricing>) -> u64 {
    if usage.cost_usd_micros > 0 {
        return usage.cost_usd_micros;
    }
    let Some(pricing) = pricing else {
        return usage.cost_usd_micros;
    };
    let input_cost = (usage.input_tokens as f64 * pricing.input_per_million_usd) / 1_000_000.0;
    let output_cost = (usage.output_tokens as f64 * pricing.output_per_million_usd) / 1_000_000.0;
    let reasoning_rate = pricing
        .reasoning_per_million_usd
        .unwrap_or(pricing.output_per_million_usd);
    let reasoning_cost = (usage.reasoning_tokens as f64 * reasoning_rate) / 1_000_000.0;
    let cache_read_cost = (usage.cache_read_tokens as f64
        * pricing.cache_read_per_million_usd.unwrap_or(0.0))
        / 1_000_000.0;
    let cache_write_cost = (usage.cache_write_tokens as f64
        * pricing.cache_write_per_million_usd.unwrap_or(0.0))
        / 1_000_000.0;
    usd_to_micros(input_cost + output_cost + reasoning_cost + cache_read_cost + cache_write_cost)
}
