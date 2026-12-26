use std::cmp::Reverse;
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

    /// Reads only the exact form of [`Scope::key`], so a key with a typing error does not name another scope.
    pub fn from_key(key: &str) -> Option<Self> {
        let mut parts = key
            .split('~')
            .map(|part| (!part.is_empty()).then(|| part.to_string()));
        let scope = Self {
            app_id: parts.next()??,
            session_id: parts.next().flatten(),
            agent_id: parts.next().flatten(),
        };
        (scope.key() == key).then_some(scope)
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

    /// The session of this scope, with all its agents.
    pub(crate) fn session(&self) -> Option<Self> {
        self.session_id.as_ref()?;
        Some(Self {
            agent_id: None,
            ..self.clone()
        })
    }

    /// The detector needs a session or an agent with a name. A whole app that is busy is not a loop.
    pub(crate) fn is_detectable(&self) -> bool {
        self.key() != self.app_id
    }
}

/// Limits of the runaway detector.
///
/// A figure that goes over its limit opens a circuit. A limit of zero turns that check off.
///
/// The detector only knows the names that a client sends. A client that sends a new session name with each turn stays
/// under these limits, and then only the daily caps of the app stop it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RunawayLimits {
    /// The length of the sliding window for all figures except the active turns.
    pub window_secs: NonZeroU32,
    /// How long a circuit stays open when nobody resets it.
    pub cooldown_secs: NonZeroU32,
    /// Turns of one agent in one session. The next limits are also for one agent in one session.
    pub turns: u64,
    /// Cache reads do not count.
    pub tokens: u64,
    pub usd_micros: u64,
    /// Turns in a row that are the same as one of the `loop_steps` turns before them. A turn without a fingerprint does
    /// not count and does not end the row. Only the part of a row inside the window counts, so a slow loop can pass.
    pub identical_turns: u64,
    /// The longest loop that `identical_turns` finds. A loop of two steps does A, B, A, B.
    pub loop_steps: u8,
    /// Turns in a row that the client caused to fail, or in which a tool failed. Only the part inside the window counts.
    pub failed_turns: u64,
    /// Turns that run at the same time. This also limits the size of the state, which each report of a turn writes again.
    pub active_turns: u64,
    /// Turns of a session with all its agents. The breaker adds up a session at the next poll after a report of one of its
    /// turns, so a burst can go over the limits of a session for a moment.
    pub session_turns: u64,
    pub session_tokens: u64,
    pub session_usd_micros: u64,
    pub session_active_turns: u64,
    /// How long a turn counts as active after the last sign of life from its replica.
    ///
    /// The background work of the breaker, which is [`CircuitBreaker::watch`] and [`CircuitBreaker::check_sessions`], gives
    /// up a call to the store after a third of this time. The other calls end at the limits of the store.
    ///
    /// [`CircuitBreaker::watch`]: crate::CircuitBreaker::watch
    /// [`CircuitBreaker::check_sessions`]: crate::CircuitBreaker::check_sessions
    pub lease_secs: NonZeroU32,
    /// How often a replica adds up its sessions, and looks for circuits that other replicas opened.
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
            loop_steps: 4,
            failed_turns: 20,
            active_turns: 100,
            session_turns: 3_000,
            session_tokens: 15_000_000,
            session_usd_micros: 250_000_000,
            session_active_turns: 500,
            lease_secs: nonzero(300),
            poll_ms: nonzero(1000),
        }
    }
}

impl RunawayLimits {
    pub(crate) fn window(&self) -> TimeDelta {
        TimeDelta::seconds(self.window_secs.get().into())
    }

    pub(crate) fn cooldown(&self) -> TimeDelta {
        TimeDelta::seconds(self.cooldown_secs.get().into())
    }

    pub(crate) fn lease(&self) -> TimeDelta {
        TimeDelta::seconds(self.lease_secs.get().into())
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

impl Figures {
    /// The figures of a session with all its agents. A row of turns belongs to one agent, so those figures stay zero.
    pub(crate) fn of_session(
        agents: impl IntoIterator<Item = StoredScope>,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Self {
        let mut sum = Self::default();
        for agent in agents {
            let figures = agent.status(limits, now).figures;
            sum.turns += figures.turns;
            sum.tokens = sum.tokens.saturating_add(figures.tokens);
            sum.usd_micros = sum.usd_micros.saturating_add(figures.usd_micros);
            sum.active_turns += figures.active_turns;
        }
        sum
    }
}

/// Why a circuit is open.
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
    /// Optional operator-supplied reason persisted for manual trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl fmt::Display for Circuit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cause = match self.reason {
            TripReason::TurnRate => "too many turns in the window",
            TripReason::TokenRate => "too many tokens in the window",
            TripReason::SpendRate => "too much spend in the window, in micro-USD",
            TripReason::IdenticalTurns => "too many turns in a row that repeat earlier ones",
            TripReason::FailedTurns => "too many failed turns in a row",
            TripReason::ActiveTurns => "too many turns at the same time",
            TripReason::Manual => {
                if let Some(detail) = self
                    .detail
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return f.write_str(detail);
                }
                return f.write_str("an administrator stopped it");
            }
        };
        write!(f, "{cause} ({}, limit {})", self.observed, self.limit)
    }
}

/// A short hash that shows whether two turns are the same. It does not hold the content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Fingerprint(String);

impl Fingerprint {
    /// Hashes what shows that a session goes in circles: its last tool call with the input and the result, or its last
    /// message. An agent that makes progress must get a new value.
    ///
    /// Do not hash the whole body of an agent request. It holds the history, so it is different in each turn.
    /// The hash has no secret key, so a person who can read the store can test a guess of a short text.
    pub fn of(content: impl AsRef<[u8]>) -> Self {
        let digest = Sha256::digest(content);
        Self(digest[..16].iter().map(|b| format!("{b:02x}")).collect())
    }
}

/// How a turn ended, as far as it says something about the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Answered,
    /// The request was wrong, or a tool of the client failed.
    ClientFault,
    /// An outage or a limit of the provider. A client that sends the same request again is not in a loop.
    ProviderFault,
    /// The turn stopped before its end.
    Unknown,
}

/// Something that happens to one scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A turn wants to start. It does not count when the circuit is open already.
    ///
    /// Only this event adds a turn. The other events change nothing for a turn that the state does not hold, so a late
    /// report cannot bring back a turn that ended, or one from before a reset.
    Start {
        turn_id: String,
        fingerprint: Option<Fingerprint>,
    },
    /// The answer to a start got lost, so the turn does not run.
    ///
    /// When a start can still be on its way to the store, the store must write the state also when it does not hold the
    /// turn, and keep it for at least one lease. The late start then finds a newer state, and does nothing.
    Withdraw { turn_id: String },
    /// The replica of these turns still runs them.
    Alive { turn_ids: Vec<String> },
    /// A running turn reports what it used since its start.
    Progress { turn_id: String, used: Charge },
    /// A turn ended and reports what it used since its start.
    End {
        turn_id: String,
        used: Charge,
        outcome: Outcome,
    },
    /// Opens the circuit, unless its end has passed. An automatic circuit replaces no other circuit and no exemption, and
    /// a manual one replaces both.
    Open(Circuit),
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

/// A turn that runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ActiveTurn {
    /// The last sign of life. The turn leaves the state one lease after it.
    seen_at: DateTime<Utc>,
    /// The time of the last report of `used`, which the window has counted.
    reported_at: DateTime<Utc>,
    used: Charge,
    fingerprint: Option<Fingerprint>,
}

/// The state of one scope: its window, its running turns, its circuit and its exemption.
///
/// It has no clock and no storage, so every [`RunawayStore`] decides in the same way.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScopeState {
    window: Vec<Slice>,
    running: BTreeMap<String, ActiveTurn>,
    /// The fingerprints of the last turns that ended, oldest first.
    recent: Vec<Fingerprint>,
    circuit: Option<Circuit>,
    exempt_until: Option<DateTime<Utc>>,
}

impl ScopeState {
    /// A state that only tells the detector to ignore the scope.
    pub fn exempt(until: DateTime<Utc>) -> Self {
        Self {
            exempt_until: Some(until),
            ..Self::default()
        }
    }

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
                self.slice(limits, now).turns += 1;
                let turn = ActiveTurn {
                    seen_at: now,
                    reported_at: now,
                    used: Charge::default(),
                    fingerprint: fingerprint.clone(),
                };
                self.running.insert(turn_id.clone(), turn);
                self.detect(limits, now);
                if self.circuit.is_some() {
                    self.running.remove(turn_id);
                }
            }
            Event::Withdraw { turn_id } => {
                self.running.remove(turn_id);
            }
            Event::Alive { turn_ids } => {
                for turn_id in turn_ids {
                    if let Some(turn) = self.running.get_mut(turn_id) {
                        turn.seen_at = now;
                    }
                }
            }
            Event::Progress { turn_id, used } => {
                if let Some(turn) = self.running.get_mut(turn_id) {
                    let (more, since) = (used.above(turn.used), turn.reported_at);
                    turn.used = turn.used.plus(more);
                    turn.seen_at = now;
                    turn.reported_at = now;
                    self.add(more, since, limits, now);
                    self.detect(limits, now);
                }
            }
            Event::End {
                turn_id,
                used,
                outcome,
            } => {
                if let Some(turn) = self.running.remove(turn_id) {
                    self.add(used.above(turn.used), turn.reported_at, limits, now);
                    self.judge(turn.fingerprint, *outcome, limits, now);
                    self.detect(limits, now);
                }
            }
            Event::Open(circuit) if circuit.open_until <= now => {}
            Event::Open(circuit) => {
                let free = self.circuit.is_none() && self.exempt_until.is_none();
                if free || circuit.reason == TripReason::Manual {
                    self.circuit = Some(circuit.clone());
                    self.exempt_until = None;
                }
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

    pub fn open_circuit(&self, now: DateTime<Utc>) -> Option<&Circuit> {
        self.circuit.as_ref().filter(|c| c.open_until > now)
    }

    pub fn is_exempt(&self, now: DateTime<Utc>) -> bool {
        self.exempt_until.is_some_and(|until| until > now)
    }

    /// The end of the circuit, open or not. A store can search by it.
    pub(crate) fn open_until(&self) -> Option<DateTime<Utc>> {
        self.circuit.as_ref().map(|c| c.open_until)
    }

    pub(crate) fn exempt_until(&self) -> Option<DateTime<Utc>> {
        self.exempt_until
    }

    /// When the state holds nothing that still counts, so that a store can delete it.
    pub fn expires_at(&self, limits: &RunawayLimits, now: DateTime<Utc>) -> DateTime<Utc> {
        let window_end = self.window.last().map(|s| s.start + limits.window());
        let lease_ends = self.running.values().map(|t| t.seen_at + limits.lease());
        [window_end, self.open_until(), self.exempt_until]
            .into_iter()
            .flatten()
            .chain(lease_ends)
            .fold(now, DateTime::max)
    }

    /// Removes everything that no longer counts.
    fn expire(&mut self, limits: &RunawayLimits, now: DateTime<Utc>) {
        if self.circuit.as_ref().is_some_and(|c| c.open_until <= now) {
            // The old figures would open the circuit again at once.
            self.circuit = None;
            self.window.clear();
        }
        self.exempt_until = self.exempt_until.filter(|until| *until > now);
        self.window.retain(|s| s.start + limits.window() > now);
        self.running
            .retain(|_, turn| turn.seen_at + limits.lease() > now);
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
        if charge == Charge::default() {
            return;
        }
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

    /// Counts what the end of a turn says about its client.
    fn judge(
        &mut self,
        fingerprint: Option<Fingerprint>,
        outcome: Outcome,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) {
        match outcome {
            Outcome::ProviderFault => return,
            Outcome::ClientFault => self.slice(limits, now).failed_turns += 1,
            Outcome::Answered => self.window.iter_mut().for_each(|s| s.failed_turns = 0),
            Outcome::Unknown => {}
        }
        let Some(fingerprint) = fingerprint else {
            return;
        };
        if self.recent.contains(&fingerprint) {
            self.slice(limits, now).identical_turns += 1;
        } else {
            self.window.iter_mut().for_each(|s| s.identical_turns = 0);
        }
        self.recent.push(fingerprint);
        let old = self.recent.len().saturating_sub(limits.loop_steps.into());
        self.recent.drain(..old);
    }

    /// Opens the circuit when a figure is over its limit.
    fn detect(&mut self, limits: &RunawayLimits, now: DateTime<Utc>) {
        if self.circuit.is_some() || self.exempt_until.is_some() {
            return;
        }
        let sum = self.figures();
        let checks = [
            (TripReason::TurnRate, sum.turns, limits.turns),
            (TripReason::TokenRate, sum.tokens, limits.tokens),
            (TripReason::SpendRate, sum.usd_micros, limits.usd_micros),
            (
                TripReason::IdenticalTurns,
                sum.identical_turns,
                limits.identical_turns,
            ),
            (
                TripReason::FailedTurns,
                sum.failed_turns,
                limits.failed_turns,
            ),
            (
                TripReason::ActiveTurns,
                sum.active_turns,
                limits.active_turns,
            ),
        ];
        self.circuit = first_over_limit(checks, now, now + limits.cooldown());
    }
}

fn first_over_limit(
    checks: impl IntoIterator<Item = (TripReason, u64, u64)>,
    opened_at: DateTime<Utc>,
    open_until: DateTime<Utc>,
) -> Option<Circuit> {
    checks
        .into_iter()
        .find(|(_, observed, limit)| *limit > 0 && observed > limit)
        .map(|(reason, observed, limit)| Circuit {
            reason,
            observed,
            limit,
            opened_at,
            open_until,
            detail: None,
        })
}

/// The state of one scope in a [`RunawayStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredScope {
    pub scope: Scope,
    pub state: ScopeState,
    pub updated_at: DateTime<Utc>,
}

impl StoredScope {
    pub fn status(mut self, limits: &RunawayLimits, now: DateTime<Utc>) -> ScopeStatus {
        self.state.expire(limits, now);
        ScopeStatus {
            scope_key: self.scope.key(),
            scope: self.scope,
            window_start: now - limits.window(),
            figures: self.state.figures(),
            circuit: self.state.circuit,
            exempt_until: self.state.exempt_until,
            updated_at: self.updated_at,
        }
    }
}

/// The circuit that stops a turn. When more than one covers it, its client must wait for the one that is open longest.
pub(crate) fn stopped_by<'a>(
    covering: impl IntoIterator<Item = &'a StoredScope>,
    now: DateTime<Utc>,
) -> Option<(&'a Scope, &'a Circuit)> {
    covering
        .into_iter()
        .filter_map(|stored| Some((&stored.scope, stored.state.open_circuit(now)?)))
        .min_by_key(|(scope, circuit)| (Reverse(circuit.open_until), scope.key()))
}

/// The circuit that a session needs when all its agents together are over a limit.
pub(crate) fn session_circuit(
    sum: &Figures,
    limits: &RunawayLimits,
    now: DateTime<Utc>,
) -> Option<Circuit> {
    let checks = [
        (TripReason::TurnRate, sum.turns, limits.session_turns),
        (TripReason::TokenRate, sum.tokens, limits.session_tokens),
        (
            TripReason::SpendRate,
            sum.usd_micros,
            limits.session_usd_micros,
        ),
        (
            TripReason::ActiveTurns,
            sum.active_turns,
            limits.session_active_turns,
        ),
    ];
    // The agents keep their own figures. The circuit must not close while the old ones still count.
    let open_for = limits.cooldown().max(limits.window());
    first_over_limit(checks, now, now + open_for)
}

/// One scope that the breaker knows, for the Admin API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeStatus {
    pub scope_key: String,
    #[serde(flatten)]
    pub scope: Scope,
    /// The figures count from this time.
    pub window_start: DateTime<Utc>,
    /// The figures of this scope only. A session does not include its agents.
    pub figures: Figures,
    pub circuit: Option<Circuit>,
    pub exempt_until: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

/// Selects scopes for the Admin API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScopeFilter {
    pub app_id: Option<String>,
    /// Only scopes whose circuit is open.
    pub stopped: bool,
}

/// The state that all replicas share. A circuit that one replica opens stops new turns on every replica.
#[async_trait]
pub trait RunawayStore: Send + Sync {
    /// Reads the state of a scope, applies the event with [`ScopeState::apply`], and writes the state back.
    ///
    /// No other change of the same scope may happen between the read and the write. When the caller stops to wait, the
    /// event may still happen later.
    async fn apply(
        &self,
        scope: &Scope,
        event: &Event,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Option<Circuit>, StoreError>;

    /// The scopes that cover this one, with itself, and that have an open circuit or an exemption.
    async fn covering(
        &self,
        scope: &Scope,
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError>;

    /// The figures of these sessions, each one with all its agents. A session for which nothing counts can be missing.
    ///
    /// A row of turns belongs to one agent, so `identical_turns` and `failed_turns` are zero.
    async fn session_figures(
        &self,
        sessions: &[Scope],
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Vec<(Scope, Figures)>, StoreError>;

    /// The scopes with these keys whose circuit is open.
    async fn stopped(
        &self,
        keys: &[String],
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError>;

    /// Deletes the state of a scope and of every scope that it covers, and then exempts it when there is an end time.
    /// Returns whether there was a state.
    async fn reset(
        &self,
        scope: &Scope,
        exempt_until: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;

    /// Up to `limit` scopes in the order of their keys, from the first one after the key `after`.
    async fn scopes(
        &self,
        filter: &ScopeFilter,
        after: Option<&str>,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError>;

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
            session_turns: 0,
            session_tokens: 0,
            session_usd_micros: 0,
            session_active_turns: 0,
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

    fn end(turn: i64, tokens: i64, usd_micros: i64) -> Event {
        end_with(turn, Charge { usd_micros, tokens }, Outcome::Unknown)
    }

    fn end_with(turn: i64, used: Charge, outcome: Outcome) -> Event {
        Event::End {
            turn_id: turn.to_string(),
            used,
            outcome,
        }
    }

    fn alive(turn: i64) -> Event {
        Event::Alive {
            turn_ids: vec![turn.to_string()],
        }
    }

    fn open(reason: TripReason, open_until: DateTime<Utc>) -> Event {
        Event::Open(Circuit {
            reason,
            observed: 0,
            limit: 0,
            opened_at: at(0),
            open_until,
            detail: None,
        })
    }

    /// One scope of a store, after one turn with this use.
    fn stored(key: &str, tokens: i64) -> StoredScope {
        let mut state = ScopeState::default();
        state.apply(&start(0), &off(), at(0));
        state.apply(&progress(0, tokens, 0), &off(), at(0));
        StoredScope {
            scope: Scope::from_key(key).unwrap(),
            state,
            updated_at: at(0),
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
        // A typing error must not name the whole app.
        for bad in ["", "~s1", "a~b~c~d", "billing~", "billing~~", "billing~s1~"] {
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
        assert_eq!(turn.session(), Some(scope("billing~s1")));
        assert_eq!(scope("billing~~planner").session(), None);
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
                detail: None,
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
        assert_eq!(state.apply(&end(0, 100, 0), &limits, at(1)), None);
        // The second report of the same end does not count.
        assert_eq!(state.apply(&end(0, 100, 0), &limits, at(1)), None);
        assert_eq!(
            reason(state.apply(&progress(1, 0, 1_001), &limits, at(2))),
            Some(TripReason::SpendRate)
        );

        let mut state = ScopeState::default();
        state.apply(&start(0), &limits, at(0));
        assert_eq!(
            reason(state.apply(&end(0, 101, 0), &limits, at(1))),
            Some(TripReason::TokenRate)
        );
    }

    #[test]
    fn a_report_counts_only_what_is_new() {
        let mut state = ScopeState::default();
        let mut tokens = |event, secs| {
            state.apply(&event, &off(), at(secs));
            state.figures().tokens
        };
        assert_eq!(tokens(start(0), 0), 0);
        assert_eq!(tokens(progress(0, 10, 0), 1), 10);
        // The same report again, or a smaller one, adds nothing.
        assert_eq!(tokens(progress(0, 10, 0), 2), 10);
        assert_eq!(tokens(progress(0, 4, 0), 3), 10);
        assert_eq!(tokens(progress(0, 15, 0), 4), 15);
        assert_eq!(tokens(end(0, 18, 0), 5), 18);
    }

    #[test]
    fn only_a_start_adds_a_turn() {
        let limits = RunawayLimits {
            failed_turns: 1,
            ..off()
        };
        // The state of these turns is gone, because of a reset or because their replica was silent for too long.
        let mut state = ScopeState::default();
        let used = Charge {
            usd_micros: 5,
            tokens: 5,
        };
        let withdraw = Event::Withdraw {
            turn_id: "0".into(),
        };
        for event in [
            withdraw,
            alive(0),
            progress(0, 5, 5),
            end_with(0, used, Outcome::ClientFault),
        ] {
            assert_eq!(state.apply(&event, &limits, at(0)), None);
            assert_eq!(state, ScopeState::default());
        }
    }

    #[test]
    fn a_long_turn_counts_only_its_share_of_the_window() {
        let limits = RunawayLimits {
            tokens: 100,
            lease_secs: NonZeroU32::new(300).unwrap(),
            ..off()
        };
        // 1,000 tokens in 1,000 seconds is 100 tokens in each window of 100 seconds.
        let mut state = ScopeState::default();
        state.apply(&start(0), &limits, at(0));
        for secs in (100..1_000).step_by(100) {
            // A sign of life keeps the turn, but it does not say that the turn used nothing until now.
            state.apply(&alive(0), &limits, at(secs));
        }
        assert_eq!(state.apply(&end(0, 1_000, 0), &limits, at(1_000)), None);
        assert_eq!(state.figures().tokens, 100);
        // The same tokens in one window are ten times too many.
        let mut state = ScopeState::default();
        state.apply(&start(0), &limits, at(0));
        assert_eq!(
            reason(state.apply(&end(0, 1_000, 0), &limits, at(100))),
            Some(TripReason::TokenRate)
        );
    }

    /// Runs one turn after the other, one each second, and returns how many ended before the circuit opened.
    fn run(
        limits: &RunawayLimits,
        turns: impl IntoIterator<Item = (&'static str, Outcome)>,
    ) -> usize {
        let mut state = ScopeState::default();
        (0..)
            .zip(turns)
            .take_while(|(turn, (content, outcome))| {
                state.apply(&start_with(*turn, Some(content)), limits, at(*turn));
                let end = end_with(*turn, Charge::default(), *outcome);
                state.apply(&end, limits, at(*turn)).is_none()
            })
            .count()
    }

    #[test]
    fn a_session_that_goes_in_circles_is_found() {
        let limits = RunawayLimits {
            identical_turns: 5,
            loop_steps: 3,
            ..off()
        };
        let cycle = |steps: &[&'static str]| {
            let steps = steps.iter().copied().cycle().take(60);
            run(&limits, steps.map(|step| (step, Outcome::Answered)))
        };
        // The first round of a loop is new, and the sixth repeat after it opens the circuit.
        assert_eq!(cycle(&["a"]), 6);
        assert_eq!(cycle(&["a", "b"]), 7);
        assert_eq!(cycle(&["a", "b", "c"]), 8);
        assert_eq!(cycle(&["a", "b", "c", "d"]), 60);
        // Something new in each round is progress.
        assert_eq!(cycle(&["a", "a", "a", "a", "a", "b", "c", "d"]), 60);

        // A client that hangs up and asks again is in a loop. One that tries again in an outage is not.
        let retries = |outcome| run(&limits, vec![("a", outcome); 60]);
        assert_eq!(retries(Outcome::Unknown), 6);
        assert_eq!(retries(Outcome::ProviderFault), 60);

        // The same request once a minute, such as a health check, is not a loop.
        let mut state = ScopeState::default();
        for turn in 0..500 {
            let now = at(turn * 60);
            state.apply(&start_with(turn, Some("ping")), &limits, now);
            assert_eq!(state.apply(&end(turn, 0, 0), &limits, now), None);
        }
        // Without a fingerprint, nothing shows a repeat.
        for turn in 0..500 {
            state.apply(&start(turn), &limits, at(90_000));
            assert_eq!(state.apply(&end(turn, 0, 0), &limits, at(90_000)), None);
        }
        // A voice agent that goes in circles also speaks and listens, and those turns have no fingerprint.
        let found = (0..60).any(|turn| {
            let content = (turn % 3 == 0).then_some("a");
            state.apply(&start_with(turn, content), &limits, at(90_001));
            state.apply(&end(turn, 0, 0), &limits, at(90_001)).is_some()
        });
        assert!(found);
    }

    #[test]
    fn only_failures_of_the_client_in_a_row_count() {
        use Outcome::{Answered, ClientFault, ProviderFault, Unknown};
        let limits = RunawayLimits {
            failed_turns: 2,
            ..off()
        };
        let turns = |outcomes: &[Outcome]| {
            let outcomes = outcomes.iter().copied();
            run(&limits, outcomes.map(|outcome| ("a", outcome)))
        };
        assert_eq!(turns(&[ClientFault, ClientFault, ClientFault]), 2);
        assert_eq!(turns(&[ClientFault, ClientFault, Answered, ClientFault]), 4);
        // An outage of the provider does not add to the streak and does not end it.
        let outage = [
            ClientFault,
            ProviderFault,
            ClientFault,
            Unknown,
            ClientFault,
        ];
        assert_eq!(turns(&outage), 4);
    }

    #[test]
    fn a_turn_counts_as_active_until_it_ends_or_its_replica_is_gone() {
        let limits = RunawayLimits {
            active_turns: 2,
            lease_secs: NonZeroU32::new(50).unwrap(),
            ..off()
        };
        let mut state = ScopeState::default();
        assert_eq!(state.apply(&start(0), &limits, at(0)), None);
        assert_eq!(state.apply(&start(1), &limits, at(0)), None);
        state.apply(&end(0, 0, 0), &limits, at(1));
        assert_eq!(state.apply(&start(2), &limits, at(1)), None);
        // The replica of turn 1 is gone, but the one of turn 2 still runs.
        state.apply(&alive(2), &limits, at(40));
        assert_eq!(state.expires_at(&limits, at(40)), at(100));
        assert_eq!(state.apply(&start(3), &limits, at(60)), None);
        assert_eq!(state.figures().active_turns, 2);
        assert_eq!(
            reason(state.apply(&start(4), &limits, at(60))),
            Some(TripReason::ActiveTurns)
        );
    }

    #[test]
    fn an_administrator_is_stronger_than_the_detector() {
        let limits = RunawayLimits { turns: 1, ..off() };
        let mut state = ScopeState::exempt(at(50));
        assert_eq!(state.expires_at(&limits, at(0)), at(50));
        for turn in 0..9 {
            assert_eq!(state.apply(&start(turn), &limits, at(turn)), None);
        }
        let automatic = open(TripReason::SpendRate, at(90));
        assert_eq!(state.apply(&automatic, &limits, at(10)), None);
        let manual = open(TripReason::Manual, at(40));
        let circuit = state.apply(&manual, &limits, at(10));
        assert_eq!(reason(circuit), Some(TripReason::Manual));
        assert!(!state.is_exempt(at(10)));
        // An automatic circuit does not replace the one of the administrator.
        let circuit = state.apply(&automatic, &limits, at(11)).unwrap();
        assert_eq!(circuit.open_until, at(40));
        assert_eq!(state.open_circuit(at(39)), Some(&circuit));
        assert_eq!(state.open_circuit(at(40)), None);
        // A circuit that ends now is not open, so it must not stop the turns that run.
        let ended = open(TripReason::Manual, at(40));
        assert_eq!(state.apply(&ended, &limits, at(40)), None);

        // The limits apply again when an exemption ends.
        let mut state = ScopeState::exempt(at(50));
        assert!(state.is_exempt(at(49)) && !state.is_exempt(at(50)));
        assert_eq!(state.apply(&start(0), &limits, at(50)), None);
        assert!(state.apply(&start(1), &limits, at(51)).is_some());
    }

    #[test]
    fn the_agents_of_a_session_count_together() {
        let limits = RunawayLimits {
            session_tokens: 100,
            ..off()
        };
        let session = |tokens: &[i64], now| {
            let agents = tokens.iter().enumerate();
            let agents = agents.map(|(agent, tokens)| stored(&format!("a~s~{agent}"), *tokens));
            session_circuit(&Figures::of_session(agents, &limits, now), &limits, now)
        };
        assert_eq!(session(&[60, 40], at(1)), None);
        let circuit = session(&[60, 40, 1], at(1)).unwrap();
        assert_eq!(
            (circuit.reason, circuit.observed),
            (TripReason::TokenRate, 101)
        );
        // The cool-down is 30 seconds, but the figures of the agents stay in the window for 100 seconds.
        assert_eq!(circuit.open_until, at(101));
        assert_eq!(session(&[60, 40, 1], circuit.open_until), None);

        for (name, reason) in [
            ("session_turns", TripReason::TurnRate),
            ("session_active_turns", TripReason::ActiveTurns),
        ] {
            let mut limits = toml::Table::try_from(off()).unwrap();
            limits.insert(name.into(), 2.into());
            let limits = limits.try_into().unwrap();
            let agents = |count| vec![stored("a~s~1", 0); count];
            let circuit = |count| {
                let sum = Figures::of_session(agents(count), &limits, at(1));
                session_circuit(&sum, &limits, at(1))
            };
            assert_eq!(circuit(2), None);
            let circuit = circuit(3).unwrap();
            assert_eq!((circuit.reason, circuit.observed), (reason, 3));
        }
    }

    #[test]
    fn the_circuit_that_stays_open_longest_stops_the_turn() {
        let with_circuit = |key, secs| {
            let mut stored = stored(key, 0);
            let circuit = open(TripReason::Manual, at(secs));
            stored.state.apply(&circuit, &off(), at(0));
            stored
        };
        let covering = [
            with_circuit("a", 10),
            with_circuit("a~s", 30),
            with_circuit("a~~x", 30),
            stored("a~s~x", 0),
        ];
        let stopped = |secs| stopped_by(&covering, at(secs)).map(|(scope, _)| scope.key());
        assert_eq!(stopped(9), Some("a~s".into()));
        assert_eq!(stopped(30), None);
    }

    #[test]
    fn the_state_survives_storage_and_limits_keep_their_defaults() {
        let limits = RunawayLimits::default();
        let mut state = ScopeState::default();
        state.apply(&start_with(1, Some("x")), &limits, at(0));
        state.apply(&start_with(2, Some("y")), &limits, at(0));
        state.apply(&end(1, 5, 5), &limits, at(1));
        state.apply(&open(TripReason::Manual, at(9)), &limits, at(1));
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
