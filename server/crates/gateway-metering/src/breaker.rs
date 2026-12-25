use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_store::StoreError;
use tokio::runtime::Handle;
use tokio::time::{interval, sleep, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::policy::Charge;
use crate::refusal::{MeteringError, Refusal};
use crate::runaway::{
    Circuit, Event, Fingerprint, RunawayLimits, RunawayStore, Scope, ScopeStatus,
};

/// How often a turn in the background tries again. The waits double from one second to about nine minutes.
const RETRIES: u32 = 10;

/// Stops runaway sessions and agents on every replica.
///
/// All replicas share one [`RunawayStore`]. A circuit that opens stops the running turns of its own replica at once and
/// refuses new turns on all replicas at once. [`CircuitBreaker::watch`] stops the running turns of the other replicas.
#[derive(Clone)]
pub struct CircuitBreaker {
    shared: Arc<Shared>,
}

struct Shared {
    store: Arc<dyn RunawayStore>,
    limits: RunawayLimits,
    /// The turns that run on this replica.
    running: Mutex<HashMap<u64, Arc<Running>>>,
    next: AtomicU64,
    background: TaskTracker,
    runtime: Handle,
}

struct Running {
    scope: Scope,
    abort: CancellationToken,
    /// Why the breaker stopped the turn. It is set before `abort` is cancelled.
    cause: OnceLock<Refusal>,
}

impl CircuitBreaker {
    /// Call it inside a Tokio runtime. That runtime later finishes the turns that their owner dropped.
    pub fn new(store: Arc<dyn RunawayStore>, limits: RunawayLimits) -> Self {
        Self {
            shared: Arc::new(Shared {
                store,
                limits,
                running: Mutex::default(),
                next: AtomicU64::new(0),
                background: TaskTracker::new(),
                runtime: Handle::current(),
            }),
        }
    }

    pub fn limits(&self) -> &RunawayLimits {
        &self.shared.limits
    }

    /// Refuses when a circuit covers the scope. Call it before you lease a provider login to a worker.
    pub async fn check(&self, scope: &Scope, now: DateTime<Utc>) -> Result<(), MeteringError> {
        match self.shared.store.covering_circuit(scope, now).await? {
            Some((scope, circuit)) => Err(Refusal::RunawayCircuitOpen { scope, circuit }.into()),
            None => Ok(()),
        }
    }

    /// Starts to watch a turn, or a lease that a worker holds. Refuses when a circuit covers its scope.
    ///
    /// The id must be unique in the scope. The ledger id of the turn is a good choice.
    pub async fn start(
        &self,
        scope: Scope,
        turn_id: impl Into<String>,
        fingerprint: Option<Fingerprint>,
        now: DateTime<Utc>,
    ) -> Result<RunningTurn, MeteringError> {
        // The turn is on the list before the check, so a circuit that opens at this moment still finds it.
        let mut turn = self.register(scope, turn_id.into());
        self.check(&turn.running.scope, now).await?;
        if turn.running.scope.is_detectable() {
            let event = Event::Start {
                turn_id: turn.id.clone(),
                fingerprint,
            };
            turn.end = Some(turn.end_event(Charge::default(), None));
            if let Some(refusal) = turn.report(&event, now).await? {
                turn.end = None;
                return Err(refusal.into());
            }
        }
        Ok(turn)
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
        let open_until = open_until.unwrap_or_else(|| self.limits().cooldown_end(now));
        self.apply(scope, &Event::Trip { open_until }, now).await?;
        Ok(())
    }

    /// Closes a circuit and clears its figures. The detector ignores the scope until `exempt_until`.
    pub async fn reset(
        &self,
        scope: &Scope,
        exempt_until: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.apply(scope, &Event::Reset { exempt_until }, now)
            .await?;
        tracing::info!(scope = %scope.key(), "an administrator reset the runaway breaker");
        Ok(())
    }

    /// Every scope that the breaker knows, for the Admin API.
    pub async fn scopes(&self, now: DateTime<Utc>) -> Result<Vec<ScopeStatus>, StoreError> {
        self.shared.store.scopes(self.limits(), now).await
    }

    /// Stops the turns of this replica when another replica opened their circuit. Never returns.
    ///
    /// Run it once in each replica for as long as the replica serves turns.
    pub async fn watch(&self) {
        let limits = self.limits();
        let window = Duration::from_secs(limits.window_secs.get().into());
        let mut poll = interval(Duration::from_millis(limits.poll_ms.get().into()));
        poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut pruned_at = Instant::now();
        loop {
            poll.tick().await;
            match self.sync(Utc::now()).await {
                Ok(0) => {}
                Ok(stopped) => tracing::warn!(stopped, "another replica opened a runaway circuit"),
                Err(error) => tracing::warn!(%error, "cannot read the open runaway circuits"),
            }
            if pruned_at.elapsed() >= window {
                pruned_at = Instant::now();
                if let Err(error) = self.shared.store.prune(Utc::now()).await {
                    tracing::warn!(%error, "cannot delete old runaway states");
                }
            }
        }
    }

    /// One step of [`CircuitBreaker::watch`]. Returns the number of turns that it stopped.
    pub async fn sync(&self, now: DateTime<Utc>) -> Result<usize, StoreError> {
        if self.lock().is_empty() {
            return Ok(0);
        }
        let circuits = self.shared.store.open_circuits(now).await?;
        Ok(circuits
            .iter()
            .map(|(scope, circuit)| self.abort(scope, circuit))
            .sum())
    }

    /// Waits until the store knows the end of each turn that ended or was dropped.
    ///
    /// Call it when the last turn has ended, before the process exits. Give it a time limit, because it tries again for
    /// about a quarter of an hour when the store does not answer.
    pub async fn drain(&self) {
        self.shared.background.close();
        self.shared.background.wait().await;
    }

    /// The work that [`CircuitBreaker::drain`] waits for.
    pub(crate) fn background(&self) -> &TaskTracker {
        &self.shared.background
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
        self.background().spawn_on(retry, &self.shared.runtime);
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
            let stopped = self.abort(scope, circuit);
            if circuit.opened_at == now {
                tracing::warn!(scope = %scope.key(), %circuit, stopped, "the runaway breaker opened");
            }
        }
        Ok(circuit)
    }

    /// Stops the turns of this replica that the circuit covers.
    fn abort(&self, scope: &Scope, circuit: &Circuit) -> usize {
        let covered: Vec<_> = self
            .lock()
            .values()
            .filter(|turn| scope.covers(&turn.scope) && !turn.abort.is_cancelled())
            .cloned()
            .collect();
        for turn in &covered {
            // A second circuit does not replace the cause.
            let _ = turn.cause.set(Refusal::RunawayCircuitOpen {
                scope: scope.clone(),
                circuit: circuit.clone(),
            });
            turn.abort.cancel();
        }
        covered.len()
    }

    fn register(&self, scope: Scope, id: String) -> RunningTurn {
        let running = Arc::new(Running {
            scope,
            abort: CancellationToken::new(),
            cause: OnceLock::new(),
        });
        let slot = self.shared.next.fetch_add(1, Ordering::Relaxed);
        self.lock().insert(slot, Arc::clone(&running));
        RunningTurn {
            breaker: self.clone(),
            slot,
            id,
            running,
            end: None,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<u64, Arc<Running>>> {
        // No code panics while it holds the lock, so the map is always complete.
        self.shared
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// A turn that the breaker can stop. It stops counting as active when it ends or is dropped.
pub struct RunningTurn {
    breaker: CircuitBreaker,
    slot: u64,
    id: String,
    running: Arc<Running>,
    /// What ends the turn in the store when its owner drops it. `None` when the store does not hold the turn.
    end: Option<Event>,
}

impl RunningTurn {
    /// A token that is cancelled when the breaker stops the turn. Give it to the code that runs the turn.
    pub fn abort_token(&self) -> CancellationToken {
        // A child, so that its holder cannot cancel the turn itself.
        self.running.abort.child_token()
    }

    /// Waits until the breaker stops the turn, and returns the reason.
    pub async fn aborted(&self) -> Refusal {
        self.running.abort.cancelled().await;
        self.running.cause.get().expect("the cause is set").clone()
    }

    /// Reports that the turn still runs, and what it used since its start. Refuses when the turn must stop.
    pub async fn progress(&self, used: Charge, now: DateTime<Utc>) -> Result<(), MeteringError> {
        // The circuit can be of a scope above this one, which the event below does not read.
        if let Some(refusal) = self.running.cause.get() {
            return Err(refusal.clone().into());
        }
        if self.end.is_some() {
            let turn_id = self.id.clone();
            let event = Event::Progress { turn_id, used };
            if let Some(refusal) = self.report(&event, now).await? {
                return Err(refusal.into());
            }
        }
        Ok(())
    }

    /// Reports that the turn ended, and what it used since its start.
    ///
    /// `failed` is `None` when the result says nothing about the client, such as an outage of the provider.
    /// After an error, the report continues in the background for some time.
    pub async fn end(
        mut self,
        used: Charge,
        failed: Option<bool>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        // The turn ended, so a circuit that opens now must not count it as stopped.
        self.unregister();
        if self.end.is_some() {
            let event = self.end_event(used, failed);
            // When this future is dropped, the background sends the same event.
            self.end = Some(event.clone());
            self.report(&event, now).await?;
            self.end = None;
        }
        Ok(())
    }

    /// Sets what the turn reports when its owner drops it.
    pub(crate) fn assume(&mut self, used: Charge) {
        if self.end.is_some() {
            self.end = Some(self.end_event(used, None));
        }
    }

    fn end_event(&self, used: Charge, failed: Option<bool>) -> Event {
        Event::End {
            turn_id: self.id.clone(),
            used,
            failed,
        }
    }

    async fn report(
        &self,
        event: &Event,
        now: DateTime<Utc>,
    ) -> Result<Option<Refusal>, StoreError> {
        let scope = &self.running.scope;
        let circuit = self.breaker.apply(scope, event, now).await?;
        Ok(circuit.map(|circuit| Refusal::RunawayCircuitOpen {
            scope: scope.clone(),
            circuit,
        }))
    }

    fn unregister(&self) {
        self.breaker.lock().remove(&self.slot);
    }
}

impl Drop for RunningTurn {
    fn drop(&mut self) {
        self.unregister();
        if let Some(event) = self.end.take() {
            let breaker = self.breaker.clone();
            let running = Arc::clone(&self.running);
            self.breaker.finish_in_background(move || {
                let (breaker, running, event) =
                    (breaker.clone(), Arc::clone(&running), event.clone());
                async move { breaker.apply(&running.scope, &event, Utc::now()).await }
            });
        }
    }
}
