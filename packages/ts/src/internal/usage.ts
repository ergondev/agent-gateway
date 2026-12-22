import type { UsageMetrics } from "../contract.js";

export interface ModelPricing {
  readonly inputPerMillionUsd: number;
  readonly outputPerMillionUsd: number;
  readonly reasoningPerMillionUsd?: number;
  readonly cacheReadPerMillionUsd?: number;
  readonly cacheWritePerMillionUsd?: number;
}

export function emptyUsage(): UsageMetrics {
  return {
    inputTokens: 0,
    outputTokens: 0,
    reasoningTokens: 0,
    cacheReadTokens: 0,
    cacheWriteTokens: 0,
    costUsdMicros: 0,
  };
}

export function mergeUsage(
  base: UsageMetrics,
  patch: Partial<UsageMetrics>,
): UsageMetrics {
  return {
    inputTokens: patch.inputTokens ?? base.inputTokens,
    outputTokens: patch.outputTokens ?? base.outputTokens,
    reasoningTokens: patch.reasoningTokens ?? base.reasoningTokens,
    cacheReadTokens: patch.cacheReadTokens ?? base.cacheReadTokens,
    cacheWriteTokens: patch.cacheWriteTokens ?? base.cacheWriteTokens,
    costUsdMicros: patch.costUsdMicros ?? base.costUsdMicros,
  };
}

export function usdToMicros(usd: number): number {
  if (!Number.isFinite(usd) || usd <= 0) {
    return 0;
  }
  return Math.round(usd * 1_000_000);
}

export function computeCostUsdMicros(
  usage: UsageMetrics,
  pricing?: ModelPricing,
): number {
  if (usage.costUsdMicros > 0 || !pricing) {
    return usage.costUsdMicros;
  }
  const inputCost = (usage.inputTokens * pricing.inputPerMillionUsd) / 1_000_000;
  const outputCost = (usage.outputTokens * pricing.outputPerMillionUsd) / 1_000_000;
  const reasoningRate = pricing.reasoningPerMillionUsd ?? pricing.outputPerMillionUsd;
  const reasoningCost = (usage.reasoningTokens * reasoningRate) / 1_000_000;
  const cacheReadCost =
    (usage.cacheReadTokens * (pricing.cacheReadPerMillionUsd ?? 0)) / 1_000_000;
  const cacheWriteCost =
    (usage.cacheWriteTokens * (pricing.cacheWritePerMillionUsd ?? 0)) / 1_000_000;
  return usdToMicros(
    inputCost + outputCost + reasoningCost + cacheReadCost + cacheWriteCost,
  );
}
