//! Checks that `agent-gateway` honours the contract the legacy gateway gives its clients.
//!
//! The recorded suite drives the router, guard and importer of this build in process. The live gates
//! send unauthenticated requests to two running gateways. No gate calls a model or changes data.

use std::fmt;

use serde::Serialize;

use crate::error::MigrateError;
use crate::text::line;

pub mod live;
pub mod scenarios;
mod suite;

pub use live::LiveUrls;
pub use scenarios::Scenarios;

/// What a passed report does not prove.
const NOT_COVERED: &[&str] = &[
    "the account that serves a request: agent-gateway does not select accounts from the database yet, so route_selection cannot pass",
    "daily caps and model lists: agent-gateway stores them and does not enforce them yet",
    "model requests: the harness sends none, so answers, streams and live ledger rows are not compared",
    "the exact build of a running agent-gateway: /v1/meta gives its version, which many builds share",
];

/// The result of a check, a gate or a report. The worst one of a group is the result of the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    /// `agent-gateway` has nothing to compare yet. This proves no parity, so it is not a pass.
    Unsupported,
    Fail,
}

impl Outcome {
    /// The worst result, or `Fail` for an empty group, because it proves nothing.
    fn worst(outcomes: impl Iterator<Item = Self>) -> Self {
        outcomes.max().unwrap_or(Self::Fail)
    }

    fn word(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Unsupported => "UNSUPPORTED",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: String,
    pub outcome: Outcome,
    pub expected: String,
    pub actual: String,
}

impl Check {
    pub fn equal<T: fmt::Display + PartialEq>(
        name: impl Into<String>,
        expected: T,
        actual: T,
    ) -> Self {
        let outcome = if expected == actual {
            Outcome::Pass
        } else {
            Outcome::Fail
        };
        Self::new(name, outcome, expected, actual)
    }

    /// The values can come from a scenario file or from a remote gateway, so they are cleaned.
    pub fn new(
        name: impl Into<String>,
        outcome: Outcome,
        expected: impl fmt::Display,
        actual: impl fmt::Display,
    ) -> Self {
        Self {
            name: line(&name.into()),
            outcome,
            expected: line(&expected.to_string()),
            actual: line(&actual.to_string()),
        }
    }
}

/// A required group of checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Gate {
    pub name: &'static str,
    pub outcome: Outcome,
    pub checks: Vec<Check>,
}

impl Gate {
    pub fn new(name: &'static str, checks: Vec<Check>) -> Self {
        Self {
            name,
            outcome: Outcome::worst(checks.iter().map(|check| check.outcome)),
            checks,
        }
    }
}

/// A difference that the scenarios declare. The candidate side is checked like any other value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Difference {
    pub name: String,
    pub legacy: String,
    pub candidate: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ParityReport {
    /// `true` only when every gate passed. An unsupported gate did not.
    pub passed: bool,
    pub outcome: Outcome,
    pub recorded_from: String,
    pub gates: Vec<Gate>,
    pub differences: Vec<Difference>,
    pub not_covered: &'static [&'static str],
}

/// Runs the recorded suite, and the live gates when URLs are given.
pub async fn run(
    scenarios: &Scenarios,
    live: Option<&LiveUrls>,
) -> Result<ParityReport, MigrateError> {
    let (mut gates, differences) = suite::run(scenarios).await?;
    if let Some(urls) = live {
        gates.extend(live::run(urls, scenarios).await?);
    }
    let outcome = Outcome::worst(gates.iter().map(|gate| gate.outcome));
    Ok(ParityReport {
        passed: outcome == Outcome::Pass,
        outcome,
        recorded_from: line(&scenarios.recorded_from),
        gates,
        differences,
        not_covered: NOT_COVERED,
    })
}

impl fmt::Display for ParityReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Parity: {}\n", self.outcome.word())?;
        writeln!(f, "{:<22}{:<13}{:>8}", "gate", "result", "checks")?;
        for gate in &self.gates {
            let is_pass = |check: &&Check| check.outcome == Outcome::Pass;
            let passed = gate.checks.iter().filter(is_pass).count();
            writeln!(
                f,
                "{:<22}{:<13}{:>8}",
                gate.name,
                gate.outcome.word(),
                format!("{passed}/{}", gate.checks.len())
            )?;
        }
        for (title, outcome) in [
            ("Failed checks", Outcome::Fail),
            ("Unsupported checks", Outcome::Unsupported),
        ] {
            let checks: Vec<_> = self
                .gates
                .iter()
                .flat_map(|gate| gate.checks.iter().map(move |check| (gate.name, check)))
                .filter(|(_, check)| check.outcome == outcome)
                .collect();
            if checks.is_empty() {
                continue;
            }
            writeln!(f, "\n{title}")?;
            for (gate, check) in checks {
                writeln!(
                    f,
                    "  - {gate}: {}: expected {}, got {}",
                    check.name, check.expected, check.actual
                )?;
            }
        }
        if !self.differences.is_empty() {
            writeln!(f, "\nDeclared differences")?;
            for difference in &self.differences {
                writeln!(
                    f,
                    "  - {}: legacy {}, agent-gateway {} ({})",
                    difference.name, difference.legacy, difference.candidate, difference.reason
                )?;
            }
        }
        writeln!(f, "\nNot covered")?;
        for gap in self.not_covered {
            writeln!(f, "  - {gap}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gate_has_the_worst_result_of_its_checks() {
        let (pass, fail) = (Check::equal("x", 1, 1), Check::equal("x", 1, 2));
        let unsupported = Check::new("x", Outcome::Unsupported, 1, "nothing");
        let outcome = |checks: &[&Check]| {
            Gate::new("gate", checks.iter().copied().cloned().collect()).outcome
        };
        assert_eq!(outcome(&[]), Outcome::Fail);
        assert_eq!(outcome(&[&pass]), Outcome::Pass);
        assert_eq!(outcome(&[&pass, &unsupported]), Outcome::Unsupported);
        assert_eq!(outcome(&[&fail, &unsupported, &pass]), Outcome::Fail);
    }

    #[test]
    fn a_check_never_shows_a_credential_or_a_terminal_sequence() {
        let check = Check::equal("a\u{1b}[2Jb", "sk-ant-oat01-hunter2", "\u{7}ok");
        assert_eq!((check.name.as_str(), check.actual.as_str()), ("ab", "ok"));
        assert_eq!(check.expected, "[REDACTED]");
    }
}
