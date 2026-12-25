//! Route classes, and the rule that only a `model` call may cool down or fail over an account.

use std::time::Duration;

use serde::Serialize;

use crate::engine::Engine;

/// What a request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteClass {
    /// Generates output with a model.
    Model,
    /// Metadata: health probes, model lists, token counts, telemetry, uploads and other reads.
    Side,
    /// The gateway answers the request itself.
    Serve,
    /// Reads or changes the vendor account: usage, limits, billing or profile.
    Account,
}

/// The path hides its real target, for example with `..` or an encoded slash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the request path is not in a safe form")]
pub struct UnsafePath;

const SERVED_PATHS: &[&[&str]] = &[&["healthz"], &["readyz"], &["metrics"], &["v1", "meta"]];
const SERVED_TREES: &[&[&str]] = &[&["v1", "admin"], &["v1", "class-b"]];

/// `accounts` is not here, because some vendors put it in the path of every model call.
const ACCOUNT_SEGMENTS: &[&str] = &[
    "account",
    "billing",
    "credits",
    "limits",
    "oauth",
    "organizations",
    "profile",
    "rate_limits",
    "subscription",
    "usage",
    "wham",
];

const GENERATION_CALLS: &[&str] = &[
    "completions",
    "converse",
    "converse-stream",
    "embedcontent",
    "embeddings",
    "generatecontent",
    "invoke",
    "invoke-with-response-stream",
    "messages",
    "predict",
    "rawpredict",
    "responses",
    "streamgeneratecontent",
    "streamrawpredict",
];

/// Calls that open a model session with an upgrade. Codex does so for `responses`.
const REALTIME_CALLS: &[&str] = &["bidigeneratecontent", "realtime", "responses"];

/// Calls that a client sends with a `POST`, although no model runs.
const SIDE_CALLS: &[&str] = &[
    "cancel",
    "count-tokens",
    "count_tokens",
    "counttokens",
    "input_tokens",
    "tokenize-text",
];

/// Telemetry, uploads and tool servers. Clients send these with a `POST` too.
const SIDE_SEGMENTS: &[&str] = &[
    "analytics",
    "analytics-events",
    "event_logging",
    "files",
    "logs",
    "mcp",
    "metrics",
    "telemetry",
    "traces",
    "uploads",
];

/// The backend of Antigravity. Each of its calls is a `POST` to `v1internal:<name>`, and most of
/// them are metadata. So here an unknown name is not a model call.
const CODE_ASSIST_PREFIX: &str = "v1internal:";

/// Parts of the names of its model calls, such as `streamGenerateChat`.
const CODE_ASSIST_MODEL_WORDS: &[&str] = &[
    "chat",
    "completecode",
    "generate",
    "migratedatabasecode",
    "transformcode",
];

const CODE_ASSIST_ACCOUNT_CALLS: &[&str] = &[
    "claimbankedquotareset",
    "fetchadmincontrols",
    "fetchuserinfo",
    "onboarduser",
    "retrieveuserquota",
    "retrieveuserquotasummary",
];

const MAX_DECODE_ROUNDS: usize = 5;

impl RouteClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Side => "side",
            Self::Serve => "serve",
            Self::Account => "account",
        }
    }

    /// Classifies a request. An unknown `POST` counts as `Model`, so model limits still apply to it.
    pub fn classify(method: &str, path: &str) -> Result<Self, UnsafePath> {
        let segments = normal_segments(path)?;
        let names: Vec<&str> = segments.iter().map(String::as_str).collect();
        if SERVED_PATHS.contains(&names.as_slice())
            || SERVED_TREES.iter().any(|tree| names.starts_with(tree))
        {
            return Ok(Self::Serve);
        }
        let last = names.last().copied().unwrap_or_default();
        if let Some(call) = last.strip_prefix(CODE_ASSIST_PREFIX) {
            return Ok(Self::of_code_assist(call));
        }
        // `models/x:generateContent` and `Service.BidiGenerateContent` name the call at the end.
        let call = last.rsplit([':', '.']).next().unwrap_or_default();
        let is = |name: &str| method.eq_ignore_ascii_case(name);
        let is_post = is("POST");
        // HTTP/1.1 upgrades a `GET`, and HTTP/2 an extended `CONNECT`.
        let can_upgrade = is_post || is("GET") || is("CONNECT");
        if (can_upgrade && REALTIME_CALLS.contains(&call))
            || (is_post && GENERATION_CALLS.contains(&call))
        {
            return Ok(Self::Model);
        }
        let holds = |list: &[&str]| names.iter().any(|name| list.contains(name));
        if holds(ACCOUNT_SEGMENTS) {
            return Ok(Self::Account);
        }
        if !is_post || SIDE_CALLS.contains(&call) || holds(SIDE_SEGMENTS) {
            return Ok(Self::Side);
        }
        Ok(Self::Model)
    }

    fn of_code_assist(call: &str) -> Self {
        if CODE_ASSIST_MODEL_WORDS
            .iter()
            .any(|word| call.contains(word))
        {
            Self::Model
        } else if CODE_ASSIST_ACCOUNT_CALLS.contains(&call) {
            Self::Account
        } else {
            Self::Side
        }
    }
}

/// Splits a path into decoded, lower-case segments, and refuses paths with two readings.
fn normal_segments(path: &str) -> Result<Vec<String>, UnsafePath> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(normal_segment)
        .filter(|segment| !matches!(segment, Ok(name) if name.is_empty()))
        .collect()
}

fn normal_segment(raw: &str) -> Result<String, UnsafePath> {
    let mut current = raw.to_string();
    for _ in 0..MAX_DECODE_ROUNDS {
        let next = percent_decode(&current)?;
        if next == current {
            let name = current.split(';').next().unwrap_or_default();
            let hides_target = matches!(name, "." | "..")
                || name.contains(['/', '\\'])
                || name.contains(char::is_control);
            return if hides_target {
                Err(UnsafePath)
            } else {
                Ok(name.to_ascii_lowercase())
            };
        }
        current = next;
    }
    Err(UnsafePath)
}

fn percent_decode(input: &str) -> Result<String, UnsafePath> {
    let mut out = Vec::with_capacity(input.len());
    let mut bytes = input.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let mut digit = || {
            let value = char::from(bytes.next()?).to_digit(16)?;
            u8::try_from(value).ok()
        };
        let (high, low) = (digit().ok_or(UnsafePath)?, digit().ok_or(UnsafePath)?);
        out.push(high << 4 | low);
    }
    String::from_utf8(out).map_err(|_| UnsafePath)
}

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
