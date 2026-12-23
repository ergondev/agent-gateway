from __future__ import annotations

import math
from dataclasses import dataclass

from ..contract import UsageMetrics, UsagePatch


@dataclass(frozen=True, slots=True)
class ModelPricing:
    input_per_million_usd: float
    output_per_million_usd: float
    reasoning_per_million_usd: float | None = None
    cache_read_per_million_usd: float | None = None
    cache_write_per_million_usd: float | None = None


def empty_usage() -> UsageMetrics:
    return UsageMetrics(
        input_tokens=0,
        output_tokens=0,
        reasoning_tokens=0,
        cache_read_tokens=0,
        cache_write_tokens=0,
        cost_usd_micros=0,
    )


def merge_usage(base: UsageMetrics, patch: UsagePatch | UsageMetrics) -> UsageMetrics:
    if isinstance(patch, UsageMetrics):
        return UsageMetrics(
            input_tokens=patch.input_tokens,
            output_tokens=patch.output_tokens,
            reasoning_tokens=patch.reasoning_tokens,
            cache_read_tokens=patch.cache_read_tokens,
            cache_write_tokens=patch.cache_write_tokens,
            cost_usd_micros=patch.cost_usd_micros,
        )
    return UsageMetrics(
        input_tokens=base.input_tokens if patch.input_tokens is None else patch.input_tokens,
        output_tokens=base.output_tokens if patch.output_tokens is None else patch.output_tokens,
        reasoning_tokens=(
            base.reasoning_tokens if patch.reasoning_tokens is None else patch.reasoning_tokens
        ),
        cache_read_tokens=(
            base.cache_read_tokens if patch.cache_read_tokens is None else patch.cache_read_tokens
        ),
        cache_write_tokens=(
            base.cache_write_tokens
            if patch.cache_write_tokens is None
            else patch.cache_write_tokens
        ),
        cost_usd_micros=(
            base.cost_usd_micros if patch.cost_usd_micros is None else patch.cost_usd_micros
        ),
    )


def usd_to_micros(usd: float) -> int:
    if not math.isfinite(usd) or usd <= 0:
        return 0
    return round(usd * 1_000_000)


def compute_cost_usd_micros(usage: UsageMetrics, pricing: ModelPricing | None) -> int:
    if usage.cost_usd_micros > 0 or pricing is None:
        return usage.cost_usd_micros
    input_cost = (usage.input_tokens * pricing.input_per_million_usd) / 1_000_000
    output_cost = (usage.output_tokens * pricing.output_per_million_usd) / 1_000_000
    reasoning_rate = (
        pricing.output_per_million_usd
        if pricing.reasoning_per_million_usd is None
        else pricing.reasoning_per_million_usd
    )
    reasoning_cost = (usage.reasoning_tokens * reasoning_rate) / 1_000_000
    cache_read_cost = (
        usage.cache_read_tokens * (pricing.cache_read_per_million_usd or 0.0)
    ) / 1_000_000
    cache_write_cost = (
        usage.cache_write_tokens * (pricing.cache_write_per_million_usd or 0.0)
    ) / 1_000_000
    return usd_to_micros(
        input_cost + output_cost + reasoning_cost + cache_read_cost + cache_write_cost
    )
