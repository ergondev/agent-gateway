//! The scenario file: what the legacy gateway does, and where `agent-gateway` differs on purpose.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use gateway_core::Track;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::error::MigrateError;
use crate::text::line;

const VERSION: u32 = 1;
const RECORDED: &str = include_str!("../../fixtures/parity/scenarios.json");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenarios {
    version: u32,
    pub recorded_from: String,
    pub probes: Vec<StatusCase<Probe>>,
    pub guard: Vec<GuardCase>,
    pub routes: Routes,
    pub app_auth: Vec<StatusCase<AuthRequest>>,
    pub token_rotation: Vec<StatusCase<RotationStep>>,
    pub usage: UsageScenario,
    pub metrics: Vec<MetricPair>,
}

/// A step the harness knows how to run, and the status code each gateway answers with.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusCase<Step> {
    pub step: Step,
    pub legacy: u16,
    /// The status of `agent-gateway` where it differs on purpose. It needs a `reason`.
    pub candidate: Option<u16>,
    pub reason: Option<String>,
}

/// The fixed list of steps of a gate. A scenario file has to cover each step exactly once.
pub trait Step: Copy + Ord + Serialize + 'static {
    const ALL: &'static [Self];

    fn name(self) -> String {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(name)) => name.replace('_', " "),
            _ => String::new(),
        }
    }
}

macro_rules! steps {
    ($(#[$doc:meta])* $name:ident { $($step:ident),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($step),+ }

        impl Step for $name {
            const ALL: &'static [Self] = &[$(Self::$step),+];
        }
    };
}

steps! {
    /// A health probe in one state of the gateway.
    Probe { HealthzServing, ReadyzServing, HealthzDraining, ReadyzDraining }
}

steps! {
    /// A request to a route that needs an app token.
    AuthRequest { NoToken, MalformedToken, UnknownToken, ValidToken, TokenOfRevokedApp }
}

steps! {
    /// A moment in the life of an app token.
    RotationStep {
        FirstToken,
        Rotate,
        OldTokenDuringOverlap,
        NewTokenDuringOverlap,
        RotateAgainDuringOverlap,
        OldTokenAfterOverlap,
        NewTokenAfterOverlap,
        OldTokenAfterRotationWithoutOverlap,
        ImportedAppBeforeFirstToken,
        ImportedAppWithFirstToken,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardVerdict {
    Allowed,
    OauthOnDirectHttp,
    PaidApiKeyOnOauth,
    RetiredProvider,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardCase {
    pub name: String,
    pub track: Track,
    pub provider: String,
    pub credential_type: Option<String>,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub verdict: GuardVerdict,
}

/// Legacy accounts and apps, with the accounts the legacy gateway may use for each app.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routes {
    pub registries: BTreeMap<String, Box<RawValue>>,
    pub apps: Vec<RouteCase>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteCase {
    /// A `gateway_apps` row.
    pub app: Box<RawValue>,
    pub provider: String,
    pub track: Track,
    pub accounts: BTreeSet<String>,
}

/// Legacy ledger rows, with the totals the legacy ledger gives for them.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageScenario {
    /// `gateway_usage` rows.
    pub rows: Vec<Box<RawValue>>,
    pub totals: Vec<UsageTotal>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageTotal {
    pub app: String,
    pub project: Option<String>,
    pub requests: i64,
    /// Input, output, cache read and cache write tokens.
    pub tokens: i64,
    /// Input, output and cache write tokens: what the legacy daily cap counts.
    pub cap_tokens: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricPair {
    pub legacy: String,
    /// `None` when `agent-gateway` has no metric for it. It needs a `reason`.
    pub candidate: Option<String>,
    pub reason: Option<String>,
}

impl Scenarios {
    /// The scenarios that ship with this build.
    pub fn recorded() -> Result<Self, MigrateError> {
        Self::parse(RECORDED)
    }

    pub fn read(path: &Path) -> Result<Self, MigrateError> {
        let json = std::fs::read_to_string(path).map_err(|err| {
            MigrateError::Config(format!("cannot read {}: {err}", path.display()))
        })?;
        Self::parse(&json)
    }

    pub fn parse(json: &str) -> Result<Self, MigrateError> {
        // The decoder can quote a value of the file, and a guard scenario can hold a credential.
        let invalid =
            |reason: String| MigrateError::Config(format!("invalid scenarios: {}", line(&reason)));
        let scenarios: Self = serde_json::from_str(json).map_err(|err| invalid(err.to_string()))?;
        if scenarios.version != VERSION {
            return Err(invalid(format!(
                "version {} is not supported",
                scenarios.version
            )));
        }
        check_steps(&scenarios.probes).map_err(invalid)?;
        check_steps(&scenarios.app_auth).map_err(invalid)?;
        check_steps(&scenarios.token_rotation).map_err(invalid)?;
        for pair in &scenarios.metrics {
            if pair.candidate.is_none() && pair.reason.is_none() {
                return Err(invalid(format!("{} needs a reason", pair.legacy)));
            }
        }
        Ok(scenarios)
    }
}

fn check_steps<S: Step>(cases: &[StatusCase<S>]) -> Result<(), String> {
    for step in S::ALL {
        let count = cases.iter().filter(|case| case.step == *step).count();
        if count != 1 {
            return Err(format!(
                "\"{}\" is there {count} times instead of once",
                step.name()
            ));
        }
    }
    match cases
        .iter()
        .find(|case| case.candidate.is_some() != case.reason.is_some())
    {
        Some(case) => Err(format!(
            "\"{}\" needs both a candidate status and a reason, or neither",
            case.step.name()
        )),
        None => Ok(()),
    }
}
