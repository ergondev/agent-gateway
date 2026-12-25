//! Checks that `agent-gateway` honours the contract the legacy gateway gives its clients.
//!
//! The recorded suite drives the router, guard and importer of this build in process. The live gates
//! send unauthenticated requests to two running gateways. No gate calls a model or changes data.

use std::fmt;

use serde::Serialize;

use crate::error::MigrateError;

pub mod live;
pub mod scenarios;
mod suite;

pub use live::LiveUrls;
pub use scenarios::Scenarios;

/// What a passed report does not prove.
const NOT_COVERED: &[&str] = &[
    "the account a pool picks for one request: agent-gateway does not select accounts from the database yet",
    "daily caps and model lists: agent-gateway stores them and does not enforce them yet",
    "model requests: the harness sends none, so answers, streams and live ledger rows are not compared",
    "the exact build of a running agent-gateway: /v1/meta gives its version, which many builds share",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: String,
    pub passed: bool,
    pub expected: String,
    pub actual: String,
}

impl Check {
    pub fn equal<T: fmt::Display + PartialEq>(
        name: impl Into<String>,
        expected: T,
        actual: T,
    ) -> Self {
        Self {
            name: name.into(),
            passed: expected == actual,
            expected: expected.to_string(),
            actual: actual.to_string(),
        }
    }
}

/// A required group of checks. A gate without checks fails, because it proves nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Gate {
    pub name: &'static str,
    pub passed: bool,
    pub checks: Vec<Check>,
}

impl Gate {
    pub fn new(name: &'static str, checks: Vec<Check>) -> Self {
        Self {
            name,
            passed: !checks.is_empty() && checks.iter().all(|check| check.passed),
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
    /// `true` only when every gate passed.
    pub passed: bool,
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
    Ok(ParityReport {
        passed: gates.iter().all(|gate| gate.passed),
        recorded_from: scenarios.recorded_from.clone(),
        gates,
        differences,
        not_covered: NOT_COVERED,
    })
}

impl fmt::Display for ParityReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = |passed: bool| if passed { "PASS" } else { "FAIL" };
        writeln!(f, "Parity: {}\n", word(self.passed))?;
        writeln!(f, "{:<22}{:<8}{:>8}", "gate", "result", "checks")?;
        for gate in &self.gates {
            let passed = gate.checks.iter().filter(|check| check.passed).count();
            writeln!(
                f,
                "{:<22}{:<8}{:>8}",
                gate.name,
                word(gate.passed),
                format!("{passed}/{}", gate.checks.len())
            )?;
        }
        let failed: Vec<_> = self
            .gates
            .iter()
            .flat_map(|gate| gate.checks.iter().map(move |check| (gate.name, check)))
            .filter(|(_, check)| !check.passed)
            .collect();
        if !failed.is_empty() {
            writeln!(f, "\nFailed checks")?;
            for (gate, check) in failed {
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
    fn a_gate_without_checks_fails() {
        assert!(!Gate::new("empty", Vec::new()).passed);
        assert!(Gate::new("one", vec![Check::equal("x", 1, 1)]).passed);
        assert!(!Gate::new("one", vec![Check::equal("x", 1, 2)]).passed);
    }
}
