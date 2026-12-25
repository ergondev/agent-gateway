use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU32;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use gateway_store::StoreError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::policy::Charge;

/// The window is a row of slices, and the oldest slice leaves it first.
const SLICES: i32 = 10;

/// What the breaker watches or stops: one app, or one session or agent of that app.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Scope {
    pub app_id: String,
    pub session_id: Option<String>,
    pub agent_id: Option<String>,
}

impl Scope {
    /// A whole app.
    pub fn app(app_id: impl Into<String>) -> Self {
        Self {
            app_id: app_id.into(),
            session_id: None,
            agent_id: None,
        }
    }

    /// `app`, `app~session`, `app~~agent` or `app~session~agent`.
    ///
    /// `gateway-core` refuses app names and attribution values that contain `~`, so a key names one scope only.
    pub fn key(&self) -> String {
        let part = |value: &Option<String>| value.clone().unwrap_or_default();
        format!(
            "{}~{}~{}",
            self.app_id,
            part(&self.session_id),
            part(&self.agent_id)
        )
        .trim_end_matches('~')
        .to_string()
    }

    pub fn from_key(key: &str) -> Option<Self> {
        let mut parts = key
            .split('~')
            .map(|part| (!part.is_empty()).then(|| part.to_string()));
        let scope = Self {
            app_id: parts.next()??,
            session_id: parts.next().flatten(),
            agent_id: parts.next().flatten(),
        };
        parts.next().is_none().then_some(scope)
    }

    /// Whether a circuit of this scope also stops `other`.
    pub fn covers(&self, other: &Self) -> bool {
        let covers = |own: &Option<String>, other: &Option<String>| own.is_none() || own == other;
        self.app_id == other.app_id
            && covers(&self.session_id, &other.session_id)
            && covers(&self.agent_id, &other.agent_id)
    }

    /// The keys of every scope that covers this one, with its own key.
    pub(crate) fn covering_keys(&self) -> Vec<String> {
        let mut keys = Vec::new();
        for session_id in [&None, &self.session_id] {
            for agent_id in [&None, &self.agent_id] {
                keys.push(
                    Self {
                        app_id: self.app_id.clone(),
                        session_id: session_id.clone(),
                        agent_id: agent_id.clone(),
                    }
                    .key(),
                );
            }
        }
        keys.sort();
        keys.dedup();
        keys
    }

    /// The detector needs a session or an agent with a name. A whole app that is busy is not a loop.
    pub(crate) fn is_detectable(&self) -> bool {
        self.key() != self.app_id
    }
}

/// Limits of the runaway detector for one session and agent of an app.
///
/// A figure that goes over its limit opens the circuit. A limit of zero turns that check off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RunawayLimits {
    /// The length of the sliding window for all figures except `active_turns`.
    pub window_secs: NonZeroU32,
    /// How long a circuit stays open when nobody resets it.
    pub cooldown_secs: NonZeroU32,
    pub turns: u64,
    /// Cache reads do not count.
    pub tokens: u64,
    pub usd_micros: u64,
    /// Turns in a row with the same fingerprint.
    pub identical_turns: u64,
    /// Turns in a row that the client caused to fail, or in which a tool failed.
    pub failed_turns: u64,
    /// Turns that run at the same time.
    pub active_turns: u64,
    /// A turn that does not report for this long stops counting as active, because its replica can be gone.
    pub lease_secs: NonZeroU32,
    /// How often a replica looks for circuits that other replicas opened.
    pub poll_ms: NonZeroU32,
}

impl Default for RunawayLimits {
    fn default() -> Self {
        let nonzero = |value| NonZeroU32::new(value).expect("the value is not zero");
        Self {
            window_secs: nonzero(600),
            cooldown_secs: nonzero(900),
            turns: 600,
            tokens: 3_000_000,
            usd_micros: 50_000_000,
            identical_turns: 20,
            failed_turns: 20,
            active_turns: 100,
            lease_secs: nonzero(3600),
            poll_ms: nonzero(1000),
        }
    }
}

impl RunawayLimits {
    fn window(&self) -> TimeDelta {
        TimeDelta::seconds(self.window_secs.get().into())
    }

    fn lease(&self) -> TimeDelta {
        TimeDelta::seconds(self.lease_secs.get().into())
    }

    pub(crate) fn cooldown_end(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        now + TimeDelta::seconds(self.cooldown_secs.get().into())
    }
}

/// What one scope did inside the window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Figures {
    pub turns: u64,
    pub tokens: u64,
    pub usd_micros: u64,
    pub identical_turns: u64,
    pub failed_turns: u64,
    pub active_turns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TripReason {
    TurnRate,
    TokenRate,
    SpendRate,
    IdenticalTurns,
    FailedTurns,
    ActiveTurns,
    /// An administrator opened the circuit.
    Manual,
}

/// An open circuit. It refuses new turns in its scope and stops the turns that run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Circuit {
    pub reason: TripReason,
    /// The figure that went over its limit. Both are zero for a manual trip.
    pub observed: u64,
    pub limit: u64,
    pub opened_at: DateTime<Utc>,
    pub open_until: DateTime<Utc>,
}

impl fmt::Display for Circuit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cause = match self.reason {
            TripReason::TurnRate => "too many turns in the window",
            TripReason::TokenRate => "too many tokens in the window",
            TripReason::SpendRate => "too much spend in the window, in micro-USD",
            TripReason::IdenticalTurns => "too many identical turns in a row",
            TripReason::FailedTurns => "too many failed turns in a row",
            TripReason::ActiveTurns => "too many turns at the same time",
            TripReason::Manual => return f.write_str("an administrator stopped it"),
        };
        write!(f, "{cause} ({}, limit {})", self.observed, self.limit)
    }
}

/// A short hash that shows whether two turns are the same. It does not hold the content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Fingerprint(String);

impl Fingerprint {
    /// Hashes the part of a request that a loop repeats, such as its last message.
    ///
    /// Do not hash the whole body of an agent request. It holds the history, so it is different in each turn.
    pub fn of(content: impl AsRef<[u8]>) -> Self {
        let digest = Sha256::digest(content);
        Self(digest[..16].iter().map(|b| format!("{b:02x}")).collect())
    }
}

/// Something that happens to one scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A turn wants to start. It does not count when the circuit is open already.
    Start {
        turn_id: String,
        fingerprint: Option<Fingerprint>,
    },
    /// A running turn reports what it used since its start.
    Progress { turn_id: String, used: Charge },
    /// A turn ended and reports what it used since its start. The second end of the same turn changes nothing.
    End {
        turn_id: String,
        used: Charge,
        /// `None` when the result says nothing about the client, such as an outage of the provider.
        failed: Option<bool>,
    },
    /// An administrator opens the circuit. This also ends an exemption.
    Trip { open_until: DateTime<Utc> },
    /// An administrator closes the circuit and clears the figures. The detector ignores the scope until `exempt_until`.
    Reset { exempt_until: Option<DateTime<Utc>> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Slice {
    start: DateTime<Utc>,
    turns: u64,
    tokens: u64,
    usd_micros: u64,
    /// The part of the current streak that is in this slice.
    identical_turns: u64,
    failed_turns: u64,
}

/// The last report of a running turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Report {
    at: DateTime<Utc>,
    /// The use since the start of the turn, which the window has counted.
    used: Charge,
}

/// The state of one scope: its window, its running turns and its circuit.
///
/// It has no clock and no storage, so every [`RunawayStore`] decides in the same way.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScopeState {
    window: Vec<Slice>,
    last_fingerprint: Option<Fingerprint>,
    running: BTreeMap<String, Report>,
    circuit: Option<Circuit>,
    exempt_until: Option<DateTime<Utc>>,
}

impl ScopeState {
    /// Changes the state for one event. Returns the circuit when it is open after the event.
    pub fn apply(
        &mut self,
        event: &Event,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Option<Circuit> {
        self.expire(limits, now);
        match event {
            Event::Start { .. } if self.circuit.is_some() => {}
            Event::Start {
                turn_id,
                fingerprint,
            } => {
                if *fingerprint != self.last_fingerprint {
                    self.window.iter_mut().for_each(|s| s.identical_turns = 0);
                    self.last_fingerprint.clone_from(fingerprint);
                }
                let slice = self.slice(limits, now);
                slice.turns += 1;
                slice.identical_turns += u64::from(fingerprint.is_some());
                let used = Charge::default();
                self.running
                    .insert(turn_id.clone(), Report { at: now, used });
                self.detect(limits, now);
                if self.circuit.is_some() {
                    self.running.remove(turn_id);
                }
            }
            Event::Progress { turn_id, used } => {
                // A turn that was silent for longer than its lease starts again from here.
                let unknown = Report {
                    at: now,
                    used: *used,
                };
                let last = self.running.entry(turn_id.clone()).or_insert(unknown);
                let (more, since) = (used.above(last.used), last.at);
                *last = Report {
                    at: now,
                    used: last.used.plus(more),
                };
                self.add(more, since, limits, now);
                self.detect(limits, now);
            }
            Event::End {
                turn_id,
                used,
                failed,
            } => {
                if let Some(last) = self.running.remove(turn_id) {
                    self.add(used.above(last.used), last.at, limits, now);
                    match failed {
                        Some(true) => self.slice(limits, now).failed_turns += 1,
                        Some(false) => self.window.iter_mut().for_each(|s| s.failed_turns = 0),
                        None => {}
                    }
                    self.detect(limits, now);
                }
            }
            Event::Trip { open_until } => {
                self.exempt_until = None;
                self.circuit = Some(Circuit {
                    reason: TripReason::Manual,
                    observed: 0,
                    limit: 0,
                    opened_at: now,
                    open_until: *open_until,
                });
            }
            Event::Reset { exempt_until } => {
                *self = Self {
                    running: std::mem::take(&mut self.running),
                    exempt_until: *exempt_until,
                    ..Self::default()
                };
            }
        }
        self.circuit.clone()
    }

    pub fn figures(&self) -> Figures {
        let mut sum = Figures {
            active_turns: self.running.len() as u64,
            ..Figures::default()
        };
        for slice in &self.window {
            sum.turns += slice.turns;
            sum.tokens = sum.tokens.saturating_add(slice.tokens);
            sum.usd_micros = sum.usd_micros.saturating_add(slice.usd_micros);
            sum.identical_turns += slice.identical_turns;
            sum.failed_turns += slice.failed_turns;
        }
        sum
    }

    pub fn circuit(&self) -> Option<&Circuit> {
        self.circuit.as_ref()
    }

    pub fn exempt_until(&self) -> Option<DateTime<Utc>> {
        self.exempt_until
    }

    /// When the state holds nothing that still counts, so that a store can delete it.
    pub fn expires_at(&self, limits: &RunawayLimits, now: DateTime<Utc>) -> DateTime<Utc> {
        let window_end = self.window.last().map(|s| s.start + limits.window());
        let circuit_end = self.circuit.as_ref().map(|c| c.open_until);
        let lease_ends = self.running.values().map(|last| last.at + limits.lease());
        [window_end, circuit_end, self.exempt_until]
            .into_iter()
            .flatten()
            .chain(lease_ends)
            .fold(now, DateTime::max)
    }

    /// Removes everything that no longer counts.
    pub fn expire(&mut self, limits: &RunawayLimits, now: DateTime<Utc>) {
        if self.circuit.as_ref().is_some_and(|c| c.open_until <= now) {
            // The old figures would open the circuit again at once.
            self.circuit = None;
            self.window.clear();
        }
        if self.exempt_until.is_some_and(|until| until <= now) {
            // The turns that the exemption allowed must not open the circuit after it.
            self.exempt_until = None;
            self.window.clear();
        }
        self.window.retain(|s| s.start + limits.window() > now);
        self.running
            .retain(|_, last| last.at + limits.lease() > now);
    }

    fn slice(&mut self, limits: &RunawayLimits, now: DateTime<Utc>) -> &mut Slice {
        let length = limits.window() / SLICES;
        if self.window.last().is_none_or(|s| s.start + length <= now) {
            self.window.push(Slice {
                start: now,
                turns: 0,
                tokens: 0,
                usd_micros: 0,
                identical_turns: 0,
                failed_turns: 0,
            });
        }
        self.window.last_mut().expect("the window has a slice")
    }

    /// Counts what a turn used after its last report.
    ///
    /// A long turn that reports only at its end did not use everything just now. Only its share of the window counts.
    fn add(
        &mut self,
        charge: Charge,
        since: DateTime<Utc>,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) {
        let window = limits.window().num_milliseconds();
        let elapsed = (now - since).num_milliseconds().max(window);
        let share = |amount: i64| {
            let share = i128::from(amount) * i128::from(window) / i128::from(elapsed);
            u64::try_from(share).unwrap_or(0)
        };
        let slice = self.slice(limits, now);
        slice.tokens = slice.tokens.saturating_add(share(charge.tokens));
        slice.usd_micros = slice.usd_micros.saturating_add(share(charge.usd_micros));
    }

    /// Opens the circuit when a figure is over its limit.
    fn detect(&mut self, limits: &RunawayLimits, now: DateTime<Utc>) {
        if self.circuit.is_some() || self.exempt_until.is_some() {
            return;
        }
        let figures = self.figures();
        self.circuit = [
            (TripReason::TurnRate, figures.turns, limits.turns),
            (TripReason::TokenRate, figures.tokens, limits.tokens),
            (TripReason::SpendRate, figures.usd_micros, limits.usd_micros),
            (
                TripReason::IdenticalTurns,
                figures.identical_turns,
                limits.identical_turns,
            ),
            (
                TripReason::FailedTurns,
                figures.failed_turns,
                limits.failed_turns,
            ),
            (
                TripReason::ActiveTurns,
                figures.active_turns,
                limits.active_turns,
            ),
        ]
        .into_iter()
        .find(|(_, observed, limit)| *limit > 0 && observed > limit)
        .map(|(reason, observed, limit)| Circuit {
            reason,
            observed,
            limit,
            opened_at: now,
            open_until: limits.cooldown_end(now),
        });
    }
}

/// One scope that the breaker knows, for the Admin API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeStatus {
    pub scope_key: String,
    #[serde(flatten)]
    pub scope: Scope,
    pub figures: Figures,
    pub circuit: Option<Circuit>,
    pub exempt_until: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl ScopeStatus {
    pub(crate) fn new(
        scope: Scope,
        mut state: ScopeState,
        updated_at: DateTime<Utc>,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Self {
        state.expire(limits, now);
        Self {
            scope_key: scope.key(),
            scope,
            figures: state.figures(),
            exempt_until: state.exempt_until,
            circuit: state.circuit,
            updated_at,
        }
    }
}

/// The state that all replicas share. A circuit that one replica opens stops new turns on every replica.
#[async_trait]
pub trait RunawayStore: Send + Sync {
    /// Reads the state of a scope, applies the event with [`ScopeState::apply`], and writes the state back.
    ///
    /// No other change of the same scope may happen between the read and the write.
    async fn apply(
        &self,
        scope: &Scope,
        event: &Event,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Option<Circuit>, StoreError>;

    /// The open circuit that covers the scope. When there are more, the one that stays open the longest, then the first key.
    async fn covering_circuit(
        &self,
        scope: &Scope,
        now: DateTime<Utc>,
    ) -> Result<Option<(Scope, Circuit)>, StoreError>;

    async fn open_circuits(&self, now: DateTime<Utc>) -> Result<Vec<(Scope, Circuit)>, StoreError>;

    /// Every scope with state, in the order of the keys.
    async fn scopes(
        &self,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Vec<ScopeStatus>, StoreError>;

    /// Deletes the state of scopes for which nothing counts any more.
    async fn prune(&self, now: DateTime<Utc>) -> Result<(), StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    /// Limits that are all off, with a window of 100 seconds and slices of 10 seconds.
    fn off() -> RunawayLimits {
        RunawayLimits {
            window_secs: NonZeroU32::new(100).unwrap(),
            cooldown_secs: NonZeroU32::new(30).unwrap(),
            turns: 0,
            tokens: 0,
            usd_micros: 0,
            identical_turns: 0,
            failed_turns: 0,
            active_turns: 0,
            ..RunawayLimits::default()
        }
    }

    fn start(turn: i64) -> Event {
        start_with(turn, None)
    }

    fn start_with(turn: i64, content: Option<&str>) -> Event {
        Event::Start {
            turn_id: turn.to_string(),
            fingerprint: content.map(Fingerprint::of),
        }
    }

    fn progress(turn: i64, tokens: i64, usd_micros: i64) -> Event {
        Event::Progress {
            turn_id: turn.to_string(),
            used: Charge { usd_micros, tokens },
        }
    }

    fn end(turn: i64, tokens: i64, usd_micros: i64, failed: Option<bool>) -> Event {
        Event::End {
            turn_id: turn.to_string(),
            used: Charge { usd_micros, tokens },
            failed,
        }
    }

    fn reason(circuit: Option<Circuit>) -> Option<TripReason> {
        circuit.map(|c| c.reason)
    }

    #[test]
    fn a_key_names_one_scope() {
        for (key, session, agent) in [
            ("billing", None, None),
            ("billing~s1", Some("s1"), None),
            ("billing~~planner", None, Some("planner")),
            ("billing~s1~planner", Some("s1"), Some("planner")),
        ] {
            let scope = Scope {
                app_id: "billing".into(),
                session_id: session.map(Into::into),
                agent_id: agent.map(Into::into),
            };
            assert_eq!(scope.key(), key);
            assert_eq!(scope.is_detectable(), key != "billing");
            assert_eq!(Scope::from_key(key), Some(scope));
        }
        for bad in ["", "~s1", "a~b~c~d"] {
            assert_eq!(Scope::from_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_scope_covers_the_scopes_below_it() {
        let scope = |key: &str| Scope::from_key(key).unwrap();
        let turn = scope("billing~s1~planner");
        assert_eq!(
            turn.covering_keys(),
            [
                "billing",
                "billing~s1",
                "billing~s1~planner",
                "billing~~planner"
            ]
        );
        for key in turn.covering_keys() {
            assert!(scope(&key).covers(&turn), "{key}");
        }
        for key in ["bill", "billing~s2", "billing~s1~coder", "billing~~coder"] {
            assert!(!scope(key).covers(&turn), "{key}");
        }
        assert!(!turn.covers(&scope("billing~s1")));
        assert_eq!(scope("billing").covering_keys(), ["billing"]);
    }

    #[test]
    fn the_turn_after_the_limit_opens_the_circuit() {
        let limits = RunawayLimits { turns: 3, ..off() };
        let mut state = ScopeState::default();
        for turn in 0..3 {
            assert_eq!(state.apply(&start(turn), &limits, at(turn)), None);
        }
        let circuit = state.apply(&start(3), &limits, at(3)).unwrap();
        assert_eq!(
            circuit,
            Circuit {
                reason: TripReason::TurnRate,
                observed: 4,
                limit: 3,
                opened_at: at(3),
                open_until: at(33),
            }
        );
        // The refused turn does not run, and more refused turns do not move the end of the circuit.
        assert_eq!(state.figures().active_turns, 3);
        assert_eq!(state.apply(&start(4), &limits, at(20)), Some(circuit));
        assert_eq!(state.figures().turns, 4);
    }

    #[test]
    fn a_circuit_closes_after_the_cooldown_with_clean_figures() {
        let limits = RunawayLimits { turns: 1, ..off() };
        let mut state = ScopeState::default();
        state.apply(&start(0), &limits, at(0));
        assert!(state.apply(&start(1), &limits, at(1)).is_some());
        assert!(state.apply(&start(2), &limits, at(30)).is_some());
        // The turns of the first second are still inside the window of 100 seconds.
        assert_eq!(state.apply(&start(3), &limits, at(31)), None);
        assert_eq!(state.figures().turns, 1);
    }

    #[test]
    fn old_turns_leave_the_window() {
        let limits = RunawayLimits { turns: 10, ..off() };
        let mut state = ScopeState::default();
        // One turn every 10 seconds is 10 turns in each window, for as long as it lasts.
        for turn in 0..1_000 {
            assert_eq!(state.apply(&start(turn), &limits, at(turn * 10)), None);
            assert!(state.window.len() <= 10);
        }
        // Twice that rate is too fast.
        let tripped = (0..20).any(|turn| {
            let now = at(10_000 + turn * 5);
            state.apply(&start(turn), &limits, now).is_some()
        });
        assert!(tripped);
    }

    #[test]
    fn tokens_and_spend_count_when_a_turn_reports_them() {
        let limits = RunawayLimits {
            tokens: 100,
            usd_micros: 1_000,
            ..off()
        };
        let mut state = ScopeState::default();
        state.apply(&start(0), &limits, at(0));
        state.apply(&start(1), &limits, at(0));
        assert_eq!(state.apply(&end(0, 100, 0, None), &limits, at(1)), None);
        // The second report of the same end does not count.
        assert_eq!(state.apply(&end(0, 100, 0, None), &limits, at(1)), None);
        assert_eq!(
            reason(state.apply(&progress(1, 0, 1_001), &limits, at(2))),
            Some(TripReason::SpendRate)
        );

        let mut state = ScopeState::default();
        state.apply(&start(0), &limits, at(0));
        assert_eq!(
            reason(state.apply(&end(0, 101, 0, None), &limits, at(1))),
            Some(TripReason::TokenRate)
        );
    }

    #[test]
    fn a_report_counts_only_what_is_new() {
        let limits = RunawayLimits {
            lease_secs: NonZeroU32::new(50).unwrap(),
            ..off()
        };
        let mut state = ScopeState::default();
        let mut tokens = |event, secs| {
            state.apply(&event, &limits, at(secs));
            state.figures().tokens
        };
        assert_eq!(tokens(start(0), 0), 0);
        assert_eq!(tokens(progress(0, 10, 0), 1), 10);
        // The same report again, or a smaller one, adds nothing.
        assert_eq!(tokens(progress(0, 10, 0), 2), 10);
        assert_eq!(tokens(progress(0, 4, 0), 3), 10);
        assert_eq!(tokens(progress(0, 15, 0), 4), 15);
        // A reset clears the window, but the use before it must not come back.
        assert_eq!(tokens(Event::Reset { exempt_until: None }, 5), 0);
        assert_eq!(tokens(progress(0, 18, 0), 6), 3);
        // After its lease, the turn starts again from its next report.
        assert_eq!(tokens(progress(0, 500, 0), 60), 3);
        assert_eq!(tokens(end(0, 507, 0, None), 61), 10);
        assert_eq!(tokens(end(0, 900, 0, None), 62), 10);
    }

    #[test]
    fn a_long_turn_counts_only_its_share_of_the_window() {
        let limits = RunawayLimits {
            tokens: 100,
            ..off()
        };
        // 1,000 tokens in 1,000 seconds is 100 tokens in each window of 100 seconds.
        let mut state = ScopeState::default();
        state.apply(&start(0), &limits, at(0));
        assert_eq!(
            state.apply(&end(0, 1_000, 0, None), &limits, at(1_000)),
            None
        );
        assert_eq!(state.figures().tokens, 100);
        // The same tokens in one window are ten times too many.
        let mut state = ScopeState::default();
        state.apply(&start(0), &limits, at(0));
        assert_eq!(
            reason(state.apply(&end(0, 1_000, 0, None), &limits, at(100))),
            Some(TripReason::TokenRate)
        );
    }

    #[test]
    fn only_identical_turns_in_a_row_count() {
        let limits = RunawayLimits {
            identical_turns: 3,
            ..off()
        };
        let mut state = ScopeState::default();
        let same = |turn| start_with(turn, Some("read file a"));
        for turn in 0..3 {
            assert_eq!(state.apply(&same(turn), &limits, at(turn)), None);
        }
        // Another request ends the streak, and so does a turn without a fingerprint.
        let other = start_with(3, Some("read file b"));
        assert_eq!(state.apply(&other, &limits, at(3)), None);
        for turn in 4..7 {
            assert_eq!(state.apply(&same(turn), &limits, at(turn)), None);
        }
        assert_eq!(state.apply(&start(7), &limits, at(7)), None);
        assert_eq!(state.figures().identical_turns, 0);
        for turn in 8..11 {
            assert_eq!(state.apply(&same(turn), &limits, at(turn)), None);
        }
        assert_eq!(
            reason(state.apply(&same(11), &limits, at(11))),
            Some(TripReason::IdenticalTurns)
        );

        // The same request once a minute, such as a health check, is not a loop.
        let mut state = ScopeState::default();
        for turn in 0..500 {
            assert_eq!(state.apply(&same(turn), &limits, at(turn * 60)), None);
        }
    }

    #[test]
    fn only_failures_of_the_client_in_a_row_count() {
        let limits = RunawayLimits {
            failed_turns: 2,
            ..off()
        };
        let mut state = ScopeState::default();
        let mut turn = 0;
        let mut finish = |failed| {
            turn += 1;
            state.apply(&start(turn), &limits, at(turn));
            reason(state.apply(&end(turn, 0, 0, failed), &limits, at(turn)))
        };
        assert_eq!(finish(Some(true)), None);
        assert_eq!(finish(Some(true)), None);
        assert_eq!(finish(Some(false)), None);
        assert_eq!(finish(Some(true)), None);
        // An outage of the provider does not add to the streak and does not end it.
        assert_eq!(finish(None), None);
        assert_eq!(finish(Some(true)), None);
        assert_eq!(finish(Some(true)), Some(TripReason::FailedTurns));
    }

    #[test]
    fn a_turn_counts_as_active_until_it_ends_or_its_lease_ends() {
        let limits = RunawayLimits {
            active_turns: 2,
            lease_secs: NonZeroU32::new(50).unwrap(),
            ..off()
        };
        let mut state = ScopeState::default();
        assert_eq!(state.apply(&start(0), &limits, at(0)), None);
        assert_eq!(state.apply(&start(1), &limits, at(0)), None);
        state.apply(&end(0, 0, 0, None), &limits, at(1));
        assert_eq!(state.apply(&start(2), &limits, at(1)), None);
        // The replica of turn 1 is gone, but turn 2 still reports.
        state.apply(&progress(2, 0, 0), &limits, at(40));
        assert_eq!(state.apply(&start(3), &limits, at(60)), None);
        assert_eq!(state.figures().active_turns, 2);
        assert_eq!(
            reason(state.apply(&start(4), &limits, at(60))),
            Some(TripReason::ActiveTurns)
        );
    }

    #[test]
    fn an_administrator_can_trip_reset_and_exempt_a_scope() {
        let limits = RunawayLimits { turns: 1, ..off() };
        let mut state = ScopeState::default();
        let exempt = Event::Reset {
            exempt_until: Some(at(50)),
        };
        assert_eq!(state.apply(&exempt, &limits, at(0)), None);
        for turn in 0..20 {
            assert_eq!(state.apply(&start(turn), &limits, at(turn)), None);
        }
        assert_eq!(state.expires_at(&limits, at(20)), at(3_619));

        // A manual trip is stronger than an exemption.
        let trip = Event::Trip { open_until: at(40) };
        assert_eq!(
            reason(state.apply(&trip, &limits, at(20))),
            Some(TripReason::Manual)
        );
        assert_eq!(state.exempt_until(), None);

        let reset = Event::Reset { exempt_until: None };
        assert_eq!(state.apply(&reset, &limits, at(21)), None);
        assert_eq!(state.figures().turns, 0);
        assert_eq!(state.figures().active_turns, 20);
        assert_eq!(state.apply(&start(20), &limits, at(22)), None);
        assert!(state.apply(&start(21), &limits, at(23)).is_some());

        // The limits apply again when an exemption ends, but not to the turns that it allowed.
        assert_eq!(state.apply(&exempt, &limits, at(24)), None);
        state.apply(&start(22), &limits, at(48));
        assert_eq!(state.apply(&start(23), &limits, at(49)), None);
        assert_eq!(state.apply(&start(24), &limits, at(50)), None);
        assert!(state.apply(&start(25), &limits, at(51)).is_some());
    }

    #[test]
    fn the_state_survives_storage_and_limits_keep_their_defaults() {
        let limits = RunawayLimits::default();
        let mut state = ScopeState::default();
        state.apply(&start_with(1, Some("x")), &limits, at(0));
        state.apply(&Event::Trip { open_until: at(9) }, &limits, at(1));
        let stored = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<ScopeState>(&stored).unwrap(), state);
        assert_eq!(
            serde_json::from_str::<ScopeState>("{}").unwrap(),
            ScopeState::default()
        );

        // A file that sets one limit must not turn the others off.
        let partial: RunawayLimits = toml::from_str("turns = 5").unwrap();
        assert_eq!(partial, RunawayLimits { turns: 5, ..limits });
        // Zero turns a check off, but it must not turn the breaker itself off.
        for name in ["window_secs", "cooldown_secs", "lease_secs", "poll_ms"] {
            assert!(toml::from_str::<RunawayLimits>(&format!("{name} = 0")).is_err());
        }
        assert!(toml::from_str::<RunawayLimits>("turn = 5").is_err());
    }
}
