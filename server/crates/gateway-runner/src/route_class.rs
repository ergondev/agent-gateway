//! Route classes, and the rule that only a `model` call may cool down or fail over an account.

use std::time::Duration;

pub use gateway_core::{RouteClass, UnsafePath};

use crate::engine::Engine;

/// What an upstream answer says about the account that served it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountSignal {
    Healthy,
    /// The request was at fault, not the account.
    ClientError,
    RateLimited {
        retry_after: Option<Duration>,
    },
    AuthFailed,
    ServerError,
}

impl AccountSignal {
    pub fn from_status(status: u16, retry_after: Option<Duration>) -> Self {
        match status {
            401 => Self::AuthFailed,
            402 | 429 => Self::RateLimited { retry_after },
            500..=599 => Self::ServerError,
            // With 403: a model that is not in the plan would otherwise rest every account in turn.
            400..=499 => Self::ClientError,
            _ => Self::Healthy,
        }
    }
}

/// An order to keep one login out of new leases.
///
/// Only [`CooldownPolicy::judge`] can make one, and only for a `model` call. A health probe or a
/// usage read therefore has no way to take an account out of the pool:
///
/// ```compile_fail
/// use gateway_runner::{CooldownOrder, Engine};
///
/// let order = CooldownOrder {
///     engine: Engine::Claude,
///     account_id: "work".to_string(),
///     duration: std::time::Duration::from_secs(60),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CooldownOrder {
    engine: Engine,
    account_id: String,
    duration: Duration,
}

impl CooldownOrder {
    pub fn engine(&self) -> Engine {
        self.engine
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn duration(&self) -> chrono::Duration {
        chrono::Duration::from_std(self.duration).unwrap_or(chrono::Duration::MAX)
    }
}

/// What the gateway does after an upstream answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verdict {
    /// Another account may serve the same request.
    pub failover: bool,
    pub cooldown: Option<CooldownOrder>,
}

/// Cooldown lengths for `model` calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CooldownPolicy {
    /// Used when a rate limit names no reset time.
    pub rate_limit: Duration,
    pub server_error: Duration,
    /// A refused login needs a new enrolment, so it rests longer than a server fault.
    pub auth_failure: Duration,
    pub min_retry_after: Duration,
    /// Vendor subscription limits reset weekly at the latest.
    pub max_retry_after: Duration,
}

impl Default for CooldownPolicy {
    fn default() -> Self {
        Self {
            rate_limit: Duration::from_secs(30),
            server_error: Duration::from_secs(15),
            auth_failure: Duration::from_secs(300),
            min_retry_after: Duration::from_secs(1),
            max_retry_after: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }
}

impl CooldownPolicy {
    /// Decides failover and cooldown. Every class except `Model` passes the answer through untouched.
    pub fn judge(
        &self,
        class: RouteClass,
        engine: Engine,
        account_id: &str,
        signal: AccountSignal,
    ) -> Verdict {
        if class != RouteClass::Model {
            return Verdict::default();
        }
        let duration = match signal {
            AccountSignal::Healthy | AccountSignal::ClientError => return Verdict::default(),
            AccountSignal::RateLimited { retry_after } => retry_after
                .unwrap_or(self.rate_limit)
                .max(self.min_retry_after)
                .min(self.max_retry_after),
            AccountSignal::AuthFailed => self.auth_failure,
            AccountSignal::ServerError => self.server_error,
        };
        Verdict {
            failover: true,
            cooldown: Some(CooldownOrder {
                engine,
                account_id: account_id.to_string(),
                duration,
            }),
        }
    }
}
