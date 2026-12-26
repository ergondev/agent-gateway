use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use gateway_core::McpRateLimitConfig;

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Thread-safe per-principal token-bucket rate limiter keyed by `token_id`.
///
/// All limits come from operator-configured `McpRateLimitConfig` values; no arbitrary caps are
/// hardcoded.
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Consumes one token for `token_id` at the current instant.
    ///
    /// Returns `Err(retry_after_secs)` when the caller has exceeded its configured rate limit.
    pub fn check(&self, token_id: &str, config: &McpRateLimitConfig) -> Result<(), u64> {
        self.check_at(token_id, config, Instant::now())
    }

    /// Deterministic variant of [`Self::check`] accepting an explicit timestamp for testing.
    pub fn check_at(
        &self,
        token_id: &str,
        config: &McpRateLimitConfig,
        now: Instant,
    ) -> Result<(), u64> {
        let rate_per_sec = config.requests_per_minute as f64 / 60.0;
        let capacity = config.burst as f64;

        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = guard.entry(token_id.to_string()).or_insert_with(|| Bucket {
            tokens: capacity,
            last_refill: now,
        });

        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate_per_sec).min(capacity);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - bucket.tokens;
            let wait_secs = if rate_per_sec > 0.0 {
                (deficit / rate_per_sec).ceil().max(1.0) as u64
            } else {
                60
            };
            Err(wait_secs)
        }
    }
}
