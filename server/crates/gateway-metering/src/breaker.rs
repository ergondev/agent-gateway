use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_store::StoreError;
use tokio::runtime::Handle;
use tokio::task::JoinSet;
use tokio::time::{interval, sleep, timeout, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::Instrument;

use crate::lock;
use crate::policy::Charge;
use crate::refusal::{MeteringError, Refusal};
use crate::runaway::{
    session_circuit, stopped_by, Circuit, Event, Fingerprint, Outcome, RunawayLimits, RunawayStore,
    Scope, ScopeFilter, ScopeStatus, TripReason,
};

/// How often a turn in the background tries again. The waits double from one second to about nine minutes.
const RETRIES: u32 = 10;

/// Stops runaway sessions and agents on every replica.
///
/// All replicas share one [`RunawayStore`]. A circuit that opens stops the running turns of its own replica at once and
/// refuses new turns on all replicas at once. [`CircuitBreaker::watch`] stops the running turns of the other replicas.
///
/// The times in the store come from the replicas, so their clocks must agree, for example with NTP.
#[derive(Clone)]
pub struct CircuitBreaker {
    shared: Arc<Shared>,
}

struct Shared {
    store: Arc<dyn RunawayStore>,
    limits: RunawayLimits,
    /// The turns that run on this replica.
    running: Mutex<HashMap<u64, Arc<Running>>>,
    /// The sessions of which a turn reported something since the breaker last added them up.
    changed: Mutex<BTreeSet<Scope>>,
    next: AtomicU64,
    background: TaskTracker,
    runtime: Handle,
}

struct Running {
    scope: Scope,
    /// The keys of the scopes that cover the turn.
    keys: Vec<String>,
    /// The id of the turn in the store. It is not set when the detector does not count the turn.
    id: OnceLock<String>,
    abort: CancellationToken,
    /// Why the breaker stopped the turn. It is set before `abort` is cancelled.
    cause: OnceLock<Refusal>,
}

fn circuit_open(scope: &Scope, circuit: &Circuit) -> Refusal {
    Refusal::RunawayCircuitOpen {
        scope: scope.clone(),
        circuit: circuit.clone(),
    }
}

impl CircuitBreaker {
    /// Call it inside a Tokio runtime. That runtime later finishes the turns that their owner dropped.
    pub fn new(store: Arc<dyn RunawayStore>, limits: RunawayLimits) -> Self {
        Self {
            shared: Arc::new(Shared {
                store,
                limits,
                running: Mutex::default(),
                changed: Mutex::default(),
                next: AtomicU64::new(0),
                background: TaskTracker::new(),
                runtime: Handle::current(),
            }),
        }
    }

    pub fn limits(&self) -> &RunawayLimits {
        &self.shared.limits
    }

    /// Refuses when a circuit covers the scope.
    pub async fn check(&self, scope: &Scope, now: DateTime<Utc>) -> Result<(), MeteringError> {
        self.is_counted(scope, now).await.map(drop)
    }

    /// Refuses when a circuit covers the scope. Returns whether the detector counts its turns.
    async fn is_counted(&self, scope: &Scope, now: DateTime<Utc>) -> Result<bool, MeteringError> {
        let covering = self.shared.store.covering(scope, now).await?;
        if let Some((scope, circuit)) = stopped_by(&covering, now) {
            return Err(circuit_open(scope, circuit).into());
        }
        let exempt = covering.iter().any(|stored| stored.state.is_exempt(now));
        Ok(scope.is_detectable() && !exempt)
    }

    /// Starts to watch a turn, or a provider login that a worker leases. Refuses when a circuit covers its scope.
    ///
    /// Give out the login only after this returns a [`RunningTurn`]. The id must be unique in the scope. The ledger id
    /// of the turn is a good choice.
    pub async fn start(
        &self,
        scope: Scope,
        turn_id: impl Into<String>,
        fingerprint: Option<Fingerprint>,
        now: DateTime<Utc>,
    ) -> Result<RunningTurn, MeteringError> {
        let turn_id = turn_id.into();
        let turn = self.enter(scope, now).await?;
        self.run_to_end(turn.count(turn_id, fingerprint, now)).await
    }

    /// Puts a turn on the list of this replica. Refuses when a circuit covers its scope.
    pub(crate) async fn enter(
        &self,
        scope: Scope,
        now: DateTime<Utc>,
    ) -> Result<RunningTurn, MeteringError> {
        // The turn is on the list before the check, so a circuit that opens at this moment still finds it.
        let mut turn = self.register(scope, now);
        turn.is_counted = self.is_counted(&turn.running.scope, now).await?;
        Ok(turn)
    }

    /// Runs the start of a turn in a task of its own, which goes on when the client goes away.
    ///
    /// The turn that nobody takes then ends itself. Without the task, its end could reach the store before its start.
    pub(crate) async fn run_to_end<T: Send + 'static>(
        &self,
        start: impl Future<Output = Result<T, MeteringError>> + Send + 'static,
    ) -> Result<T, MeteringError> {
        let Shared {
            background,
            runtime,
            ..
        } = &*self.shared;
        let start = background.spawn_on(start.in_current_span(), runtime);
        start
            .await
            .map_err(|error| StoreError::Unavailable(format!("the turn did not start: {error}")))?
    }

    /// Opens a circuit by hand. It covers every scope below it, so the scope can be a whole app.
    ///
    /// Without an end time, the circuit stays open for the normal cool-down.
    pub async fn trip(
        &self,
        scope: &Scope,
        open_until: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let circuit = Circuit {
            reason: TripReason::Manual,
            observed: 0,
            limit: 0,
            opened_at: now,
            open_until: open_until.unwrap_or_else(|| now + self.limits().cooldown()),
        };
        self.apply(scope, &Event::Open(circuit), now).await?;
        Ok(())
    }

    /// Closes the circuits of a scope and of every scope below it, and clears their figures. The scope can be a whole app.
    /// Returns `false` when the breaker knows nothing about the scope.
    ///
    /// The detector does not count the turns that start before `exempt_until`. It also forgets the turns that run now.
    /// A circuit of a scope above this one stays open. A replica that adds up a session at the same moment can still open
    /// its circuit from the old figures.
    pub async fn reset(
        &self,
        scope: &Scope,
        exempt_until: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let known = self.shared.store.reset(scope, exempt_until, now).await?;
        tracing::info!(scope = %scope.key(), known, "an administrator reset the runaway breaker");
        Ok(known)
    }

    /// A page of the scopes that the breaker knows, in the order of their keys. The next page starts after its last key.
    pub async fn scopes(
        &self,
        filter: &ScopeFilter,
        after: Option<&str>,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<Vec<ScopeStatus>, StoreError> {
        let scopes = self.shared.store.scopes(filter, after, limit, now).await?;
        Ok(scopes
            .into_iter()
            .map(|stored| stored.status(self.limits(), now))
            .collect())
    }

    /// Keeps this replica in step with the others. Never returns.
    ///
    /// Run it once in each replica for as long as the replica serves turns. It stops the turns whose circuit opened on
    /// another replica, it adds up the sessions, and it tells the store which turns still run. Without it, nothing limits
    /// a session with many agents, the breaker keeps the name of each session in memory, and a turn that is silent for
    /// longer than its lease does not count.
    pub async fn watch(&self) {
        let limits = self.limits();
        let window = Duration::from_secs(limits.window_secs.get().into());
        let renewal = Duration::from_secs(limits.lease_secs.get().into()) / 3;
        let poll = Duration::from_millis(limits.poll_ms.get().into());
        // One slow step does not hold back the others.
        tokio::join!(
            repeat(poll, || async {
                match self.sync(Utc::now()).await {
                    Ok(0) => {}
                    Ok(stopped) => {
                        tracing::warn!(stopped, "another replica opened a runaway circuit");
                    }
                    Err(error) => tracing::warn!(%error, "cannot read the open runaway circuits"),
                }
            }),
            repeat(poll, || async {
                if let Err(error) = self.check_sessions(Utc::now()).await {
                    tracing::warn!(%error, "cannot add up the sessions");
                }
            }),
            repeat(renewal, || async {
                // An app that takes too long must not delay the next renewal of the others.
                let too_slow = |_| Err(StoreError::Unavailable("it takes too long".to_string()));
                let renewed = timeout(renewal, self.renew(Utc::now())).await;
                if let Err(error) = renewed.unwrap_or_else(too_slow) {
                    tracing::warn!(%error, "cannot renew all running turns");
                }
            }),
            repeat(window, || async {
                if let Err(error) = self.shared.store.prune(Utc::now()).await {
                    tracing::warn!(%error, "cannot delete old runaway states");
                }
            }),
        );
    }

    /// Stops the turns of this replica whose circuit is open, and returns their number. [`CircuitBreaker::watch`] does it
    /// at each poll. A turn that starts while a circuit opens can run until the poll after that.
    pub async fn sync(&self, now: DateTime<Utc>) -> Result<usize, StoreError> {
        // A turn that starts later checks the circuits itself. The answer below can be too old for it.
        let turns = self.turns();
        let keys: BTreeSet<&String> = turns.iter().flat_map(|turn| &turn.keys).collect();
        if keys.is_empty() {
            return Ok(0);
        }
        let keys: Vec<String> = keys.into_iter().cloned().collect();
        let stopped = self.shared.store.stopped(&keys, now).await?;
        let stopped: HashMap<String, _> = stopped
            .into_iter()
            .map(|stored| (stored.scope.key(), stored))
            .collect();
        Ok(abort(&turns, |turn| {
            let covering = turn.keys.iter().filter_map(|key| stopped.get(key));
            let (scope, circuit) = stopped_by(covering, now)?;
            Some(circuit_open(scope, circuit))
        }))
    }

    /// Adds up each session of which a turn of this replica reported something since the last call, and opens its circuit
    /// when all its agents together are over a limit. [`CircuitBreaker::watch`] does it at each poll.
    pub async fn check_sessions(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        let Shared { store, changed, .. } = &*self.shared;
        let sessions = std::mem::take(&mut *lock(changed));
        if sessions.is_empty() {
            return Ok(());
        }
        let sessions: Vec<Scope> = sessions.into_iter().collect();
        let figures = store.session_figures(&sessions, self.limits(), now).await;
        // After an error, the next call looks at the same sessions again.
        let figures = figures.inspect_err(|_| lock(changed).extend(sessions))?;
        let mut result = Ok(());
        for (session, sum) in figures {
            if let Some(circuit) = session_circuit(&sum, self.limits(), now) {
                let opened = self.apply(&session, &Event::Open(circuit), now).await;
                if let Err(error) = opened {
                    lock(changed).insert(session);
                    result = Err(error);
                }
            }
        }
        result
    }

    /// Tells the store which turns of this replica still run. [`CircuitBreaker::watch`] does it three times in each lease.
    pub async fn renew(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        let mut apps: HashMap<String, HashMap<Scope, Vec<String>>> = HashMap::new();
        for turn in lock(&self.shared.running).values() {
            if let Some(id) = turn.id.get() {
                let scopes = apps.entry(turn.scope.app_id.clone()).or_default();
                let turn_ids = scopes.entry(turn.scope.clone()).or_default();
                turn_ids.push(id.clone());
            }
        }
        // An app with very many turns does not hold back the others.
        let mut renewals = JoinSet::new();
        for scopes in apps.into_values() {
            let breaker = self.clone();
            renewals.spawn(async move {
                let mut result = Ok(());
                for (scope, turn_ids) in scopes {
                    let alive = Event::Alive { turn_ids };
                    let renewed = breaker.apply(&scope, &alive, now).await;
                    result = result.and(renewed.map(drop));
                }
                result
            });
        }
        let results = renewals.join_all().await;
        results.into_iter().fold(Ok(()), Result::and)
    }

    /// Waits until the store knows the end of each turn that ended or was dropped.
    ///
    /// Call it when the last turn has ended, before the process exits. Give it a time limit, because it tries again for
    /// about a quarter of an hour when the store does not answer.
    pub async fn drain(&self) {
        self.shared.background.close();
        self.shared.background.wait().await;
    }

    /// Finishes a turn that its owner dropped, or that the store did not accept.
    ///
    /// The step must be safe to repeat, because an answer can get lost.
    pub(crate) fn finish_in_background<F, T>(&self, step: impl Fn() -> F + Send + 'static)
    where
        F: Future<Output = Result<T, StoreError>> + Send,
        T: Send,
    {
        let retry = async move {
            for retry in 0..RETRIES {
                match step().await {
                    Ok(_) => return,
                    Err(error) => tracing::warn!(%error, "cannot finish a turn yet"),
                }
                sleep(Duration::from_secs(1 << retry)).await;
            }
            if let Err(error) = step().await {
                tracing::error!(%error, "a turn did not finish, so it keeps its reservation");
            }
        };
        // The owner can drop a turn on a thread that has no runtime.
        let Shared {
            background,
            runtime,
            ..
        } = &*self.shared;
        background.spawn_on(retry, runtime);
    }

    /// Sends an event of a turn to the store.
    async fn report(
        &self,
        scope: &Scope,
        event: &Event,
        now: DateTime<Utc>,
    ) -> Result<Option<Circuit>, StoreError> {
        let result = self.apply(scope, event, now).await;
        // The store can hold the event also after an error.
        lock(&self.shared.changed).extend(scope.session());
        result
    }

    async fn apply(
        &self,
        scope: &Scope,
        event: &Event,
        now: DateTime<Utc>,
    ) -> Result<Option<Circuit>, StoreError> {
        let store = &self.shared.store;
        let circuit = store.apply(scope, event, self.limits(), now).await?;
        if let Some(circuit) = &circuit {
            let stopped = abort(&self.turns(), |turn| {
                let covers = scope.covers(&turn.scope);
                covers.then(|| circuit_open(scope, circuit))
            });
            if circuit.opened_at == now {
                tracing::warn!(scope = %scope.key(), %circuit, stopped, "the runaway breaker opened");
            }
        }
        Ok(circuit)
    }

    /// The turns of this replica that no circuit has stopped.
    fn turns(&self) -> Vec<Arc<Running>> {
        let running = lock(&self.shared.running);
        let turns = running.values().filter(|turn| !turn.abort.is_cancelled());
        turns.cloned().collect()
    }

    fn register(&self, scope: Scope, now: DateTime<Utc>) -> RunningTurn {
        let running = Arc::new(Running {
            keys: scope.covering_keys(),
            scope,
            id: OnceLock::new(),
            abort: CancellationToken::new(),
            cause: OnceLock::new(),
        });
        let slot = self.shared.next.fetch_add(1, Ordering::Relaxed);
        lock(&self.shared.running).insert(slot, Arc::clone(&running));
        RunningTurn {
            breaker: self.clone(),
            slot,
            running,
            clock: Clock::start(now),
            is_counted: false,
            end: None,
        }
    }
}

/// Stops the turns for which there is a cause, and returns their number.
fn abort(turns: &[Arc<Running>], cause: impl Fn(&Running) -> Option<Refusal>) -> usize {
    let mut stopped = 0;
    for turn in turns {
        if let Some(cause) = cause(turn) {
            // A second circuit does not replace the cause.
            let _ = turn.cause.set(cause);
            turn.abort.cancel();
            stopped += 1;
        }
    }
    stopped
}

async fn repeat<F: Future<Output = ()>>(period: Duration, step: impl Fn() -> F) {
    let mut period = interval(period);
    period.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        period.tick().await;
        step().await;
    }
}

/// The clock of one turn. It continues from the time that the caller gave.
///
/// A turn that is dropped needs it, because nobody gives it the time of its end.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Clock {
    pub(crate) started_at: DateTime<Utc>,
    start: Instant,
}

impl Clock {
    fn start(now: DateTime<Utc>) -> Self {
        Self {
            started_at: now,
            start: Instant::now(),
        }
    }

    pub(crate) fn now(self) -> DateTime<Utc> {
        self.started_at + self.start.elapsed()
    }
}

/// A turn that the breaker can stop. It stops counting as active when it ends or is dropped.
pub struct RunningTurn {
    breaker: CircuitBreaker,
    slot: u64,
    running: Arc<Running>,
    pub(crate) clock: Clock,
    is_counted: bool,
    /// What ends the turn in the store when its owner drops it. `None` when the store does not hold the turn.
    end: Option<Event>,
}

impl RunningTurn {
    /// Counts the turn. Refuses when a circuit covers its scope, or opens because of this turn.
    ///
    /// Run it with [`CircuitBreaker::run_to_end`].
    pub(crate) async fn count(
        mut self,
        turn_id: String,
        fingerprint: Option<Fingerprint>,
        now: DateTime<Utc>,
    ) -> Result<Self, MeteringError> {
        if self.is_counted && self.stopped().is_none() {
            self.running.id.get_or_init(|| turn_id.clone());
            // Without an answer, nobody knows whether the store counts the turn.
            self.end = Some(Event::Withdraw {
                turn_id: turn_id.clone(),
            });
            let start = Event::Start {
                turn_id,
                fingerprint,
            };
            if let Some(refusal) = self.report(&start, now).await? {
                self.end = None;
                return Err(refusal.into());
            }
            self.assume(Charge::default());
        }
        // Another turn or an administrator can have opened a circuit since the check.
        match self.stopped() {
            Some(refusal) => Err(refusal.into()),
            None => Ok(self),
        }
    }

    fn stopped(&self) -> Option<Refusal> {
        self.running.cause.get().cloned()
    }

    /// A token that is cancelled when the breaker stops the turn. Give it to the code that runs the turn.
    pub fn abort_token(&self) -> CancellationToken {
        // A child, so that its holder cannot cancel the turn itself.
        self.running.abort.child_token()
    }

    /// Waits until the breaker stops the turn, and returns the reason.
    pub async fn aborted(&self) -> Refusal {
        self.running.abort.cancelled().await;
        self.stopped().expect("the cause is set")
    }

    /// Reports that the turn still runs, and what it used since its start. Refuses when the turn must stop.
    pub async fn progress(&self, used: Charge, now: DateTime<Utc>) -> Result<(), MeteringError> {
        // The circuit can be of a scope above this one, which the event below does not read.
        if let Some(refusal) = self.stopped() {
            return Err(refusal.into());
        }
        if let Some(turn_id) = self.running.id.get().cloned() {
            let event = Event::Progress { turn_id, used };
            if let Some(refusal) = self.report(&event, now).await? {
                return Err(refusal.into());
            }
        }
        Ok(())
    }

    /// Reports that the turn ended, and what it used since its start.
    ///
    /// After an error, the report continues in the background for some time.
    pub async fn end(
        mut self,
        used: Charge,
        outcome: Outcome,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        // The turn ended, so a circuit that opens now must not count it as stopped.
        self.unregister();
        // When this future is dropped, the background sends the same event.
        self.end = self.end_event(used, outcome);
        if let Some(event) = &self.end {
            self.report(event, now).await?;
            self.end = None;
        }
        Ok(())
    }

    /// Sets what the turn reports when its owner drops it.
    pub(crate) fn assume(&mut self, used: Charge) {
        self.end = self.end_event(used, Outcome::Unknown);
    }

    fn end_event(&self, used: Charge, outcome: Outcome) -> Option<Event> {
        let turn_id = self.running.id.get()?.clone();
        Some(Event::End {
            turn_id,
            used,
            outcome,
        })
    }

    async fn report(
        &self,
        event: &Event,
        now: DateTime<Utc>,
    ) -> Result<Option<Refusal>, StoreError> {
        let scope = &self.running.scope;
        let circuit = self.breaker.report(scope, event, now).await?;
        Ok(circuit.map(|circuit| circuit_open(scope, &circuit)))
    }

    fn unregister(&self) {
        lock(&self.breaker.shared.running).remove(&self.slot);
    }
}

impl Drop for RunningTurn {
    fn drop(&mut self) {
        self.unregister();
        if let Some(event) = self.end.take() {
            let breaker = self.breaker.clone();
            let (running, clock) = (Arc::clone(&self.running), self.clock);
            self.breaker.finish_in_background(move || {
                let (breaker, running, event) =
                    (breaker.clone(), Arc::clone(&running), event.clone());
                async move { breaker.report(&running.scope, &event, clock.now()).await }
            });
        }
    }
}
