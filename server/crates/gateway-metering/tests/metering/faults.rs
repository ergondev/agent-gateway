//! What happens when the store fails, or when the client goes away at a bad moment.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use gateway_metering::{
    AppPolicy, Caps, Charge, Circuit, CircuitBreaker, DailyUsage, Event, Figures, IctDay,
    InMemoryMeteringStore, LedgerCursor, LedgerRow, LedgerStore, Meter, MeteringError, NewTurn,
    Outcome, Receipt, Refusal, RunawayLimits, RunawayStore, Scope, ScopeFilter, StoredScope, Turn,
    TurnReport, UsageFilter, UsageQuery, UsageRollup,
};
use gateway_store::StoreError;
use tokio::time::{sleep, timeout};

use crate::support::{input, meter, morning, no_limits, refusal, scopes, text, Store};

#[derive(Debug, Clone, Copy, PartialEq)]
enum Fault {
    /// The call fails and does nothing.
    Fail,
    /// The call does its work, but its answer gets lost.
    LoseAnswer,
    /// The call does its work, but its answer takes a minute.
    Slow,
    /// The call does its work after a minute, also when nobody waits for it. A statement on its way to Postgres does so.
    Late,
    /// The call never does its work, and it never answers.
    Stuck,
    /// The call never does its work, and it fails after 30 seconds. The Postgres store does so when a row is locked.
    TimeOut,
    /// Another turn holds the room under the cap for a moment.
    NoRoom,
}

#[derive(Default)]
struct FaultyStore {
    inner: Arc<InMemoryMeteringStore>,
    faults: Mutex<Vec<(&'static str, Fault)>>,
    /// Each call with this name for this scope, or for one below it, has the fault.
    broken: Mutex<Vec<(&'static str, Scope, Fault)>>,
    calls: Mutex<Vec<&'static str>>,
}

impl FaultyStore {
    fn plan(&self, call: &'static str, fault: Fault, times: usize) {
        let mut faults = self.faults.lock().unwrap();
        faults.extend(vec![(call, fault); times]);
    }

    fn break_scope(&self, call: &'static str, key: &str, fault: Fault) {
        let scope = Scope::from_key(key).unwrap();
        self.broken.lock().unwrap().push((call, scope, fault));
    }

    fn next_fault(&self, call: &str, scopes: &[Scope]) -> Option<Fault> {
        let covers = |broken: &Scope| scopes.iter().any(|scope| broken.covers(scope));
        let broken = self.broken.lock().unwrap();
        let broken = broken
            .iter()
            .find(|(name, scope, _)| *name == call && covers(scope));
        if let Some((_, _, fault)) = broken {
            return Some(*fault);
        }
        let mut faults = self.faults.lock().unwrap();
        let next = faults.iter().position(|(name, _)| *name == call)?;
        Some(faults.remove(next).1)
    }

    fn count(&self, call: &str) -> usize {
        let calls = self.calls.lock().unwrap();
        calls.iter().filter(|name| **name == call).count()
    }

    async fn run<T: Send + 'static>(
        &self,
        call: &'static str,
        scopes: &[Scope],
        work: impl Future<Output = Result<T, StoreError>> + Send + 'static,
        no_room: Option<T>,
    ) -> Result<T, StoreError> {
        self.calls.lock().unwrap().push(call);
        let fault = self.next_fault(call, scopes);
        let outage = || StoreError::Unavailable("a planned outage".into());
        match fault {
            None => work.await,
            Some(Fault::Fail) => Err(outage()),
            Some(Fault::LoseAnswer) => {
                work.await?;
                Err(outage())
            }
            Some(Fault::Slow) => {
                let answer = work.await;
                sleep(Duration::from_secs(60)).await;
                answer
            }
            Some(Fault::Late) => {
                let late = tokio::spawn(async move {
                    sleep(Duration::from_secs(60)).await;
                    work.await
                });
                late.await.unwrap()
            }
            Some(Fault::Stuck) => std::future::pending().await,
            Some(Fault::TimeOut) => {
                sleep(Duration::from_secs(30)).await;
                Err(outage())
            }
            Some(Fault::NoRoom) => Ok(no_room.expect("the call can have no room")),
        }
    }
}

#[async_trait]
impl LedgerStore for FaultyStore {
    async fn reserve(&self, turn: &NewTurn, caps: &Caps) -> Result<Option<i64>, StoreError> {
        let (inner, turn, caps) = (self.inner.clone(), turn.clone(), *caps);
        let work = async move { inner.reserve(&turn, &caps).await };
        self.run("reserve", &[], work, Some(None)).await
    }

    async fn raise(
        &self,
        app_id: &str,
        id: i64,
        reserved: Charge,
        caps: &Caps,
    ) -> Result<bool, StoreError> {
        let (inner, app_id, caps) = (self.inner.clone(), app_id.to_string(), *caps);
        let work = async move { inner.raise(&app_id, id, reserved, &caps).await };
        self.run("raise", &[], work, Some(false)).await
    }

    async fn settle(&self, app_id: &str, id: i64, receipt: &Receipt) -> Result<bool, StoreError> {
        let (inner, app_id, receipt) = (self.inner.clone(), app_id.to_string(), receipt.clone());
        let work = async move { inner.settle(&app_id, id, &receipt).await };
        self.run("settle", &[], work, None).await
    }

    async fn daily_usage(&self, app_id: &str, day: IctDay) -> Result<DailyUsage, StoreError> {
        self.inner.daily_usage(app_id, day).await
    }

    async fn rollup(&self, query: &UsageQuery) -> Result<Vec<UsageRollup>, StoreError> {
        self.inner.rollup(query).await
    }

    async fn rows(
        &self,
        filter: &UsageFilter,
        after: Option<LedgerCursor>,
        limit: u32,
    ) -> Result<Vec<LedgerRow>, StoreError> {
        self.inner.rows(filter, after, limit).await
    }

    async fn reap_abandoned(
        &self,
        older_than: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError> {
        self.inner.reap_abandoned(older_than, now).await
    }

    async fn reap_abandoned_rows(
        &self,
        older_than: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<Vec<LedgerRow>, StoreError> {
        self.inner.reap_abandoned_rows(older_than, now).await
    }
}

#[async_trait]
impl RunawayStore for FaultyStore {
    async fn apply(
        &self,
        scope: &Scope,
        event: &Event,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Option<Circuit>, StoreError> {
        let inner = self.inner.clone();
        let (of, event, limits) = (scope.clone(), event.clone(), limits.clone());
        let work = async move { inner.apply(&of, &event, &limits, now).await };
        self.run("apply", std::slice::from_ref(scope), work, None)
            .await
    }

    async fn covering(
        &self,
        scope: &Scope,
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError> {
        let (inner, scope) = (self.inner.clone(), scope.clone());
        let work = async move { inner.covering(&scope, now).await };
        self.run("covering", &[], work, None).await
    }

    async fn session_figures(
        &self,
        sessions: &[Scope],
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Vec<(Scope, Figures)>, StoreError> {
        let (inner, all, limits) = (self.inner.clone(), sessions.to_vec(), limits.clone());
        let work = async move { inner.session_figures(&all, &limits, now).await };
        self.run("session_figures", sessions, work, None).await
    }

    async fn stopped(
        &self,
        keys: &[String],
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError> {
        let (inner, keys) = (self.inner.clone(), keys.to_vec());
        let work = async move { inner.stopped(&keys, now).await };
        self.run("stopped", &[], work, None).await
    }

    async fn reset(
        &self,
        scope: &Scope,
        exempt_until: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        self.inner.reset(scope, exempt_until, now).await
    }

    async fn scopes(
        &self,
        filter: &ScopeFilter,
        after: Option<&str>,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError> {
        self.inner.scopes(filter, after, limit, now).await
    }

    async fn prune(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        let inner = self.inner.clone();
        let work = async move { inner.prune(now).await };
        self.run("prune", &[], work, None).await
    }
}

fn setup() -> (Arc<FaultyStore>, Meter) {
    setup_with(&no_limits())
}

fn setup_with(limits: &RunawayLimits) -> (Arc<FaultyStore>, Meter) {
    let store = Arc::new(FaultyStore::default());
    let shared: Arc<dyn Store> = store.clone();
    (store, meter(&shared, limits))
}

fn policy() -> AppPolicy {
    AppPolicy {
        daily: Caps {
            usd_micros: Some(1_000),
            tokens: Some(1_000),
        },
        ..AppPolicy::allow_all()
    }
}

/// A client that waits for one second only. The clock of these tests is paused, so no test waits for real.
async fn impatient<T>(meter: &Meter, call: impl Future<Output = T>) -> Option<T> {
    let answer = timeout(Duration::from_secs(1), call).await.ok();
    meter.breaker().drain().await;
    answer
}

async fn usage(store: &FaultyStore, day: IctDay) -> DailyUsage {
    store.daily_usage("billing", day).await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_turn_that_does_not_start_costs_nothing() {
    for (call, fault) in [
        ("covering", Fault::Fail),
        ("covering", Fault::Slow),
        ("reserve", Fault::Fail),
        ("reserve", Fault::Slow),
        ("reserve", Fault::Late),
        ("apply", Fault::Fail),
        ("apply", Fault::LoseAnswer),
        ("apply", Fault::Slow),
        ("apply", Fault::Late),
    ] {
        let (store, meter) = setup();
        let now = morning();
        store.plan(call, fault, 1);
        let turn = impatient(&meter, meter.admit(text("s", 10), &policy(), now)).await;
        // Without the store nothing counts the turn, so it must not run.
        let store_error = matches!(turn, Some(Err(MeteringError::Store(_))));
        let gave_up = turn.is_none();
        let slow = matches!(fault, Fault::Slow | Fault::Late);
        assert_eq!((store_error, gave_up), (!slow, slow), "{call} {fault:?}");

        let used = usage(&store, IctDay::of(now)).await;
        assert_eq!(used, DailyUsage::default(), "{call} {fault:?}");
        let total = store.rollup(&UsageQuery::default()).await.unwrap();
        assert!(total.iter().all(|total| total.open_turns == 0));
        let scopes = scopes(meter.breaker(), now).await;
        assert!(scopes.iter().all(|scope| scope.figures.active_turns == 0));
    }
}

#[tokio::test(start_paused = true)]
async fn a_worker_that_gives_up_leaves_no_lease() {
    for (call, fault) in [
        ("covering", Fault::Slow),
        ("apply", Fault::Fail),
        ("apply", Fault::LoseAnswer),
        ("apply", Fault::Slow),
        ("apply", Fault::Late),
    ] {
        let (store, meter) = setup();
        let now = morning();
        store.plan(call, fault, 1);
        let scope = text("s", 1).attribution.scope();
        let lease = meter.breaker().start(scope, "lease", None, now);
        let lease = impatient(&meter, lease).await;
        assert!(!matches!(lease, Some(Ok(_))), "{call} {fault:?}");
        let scopes = scopes(meter.breaker(), now).await;
        assert!(scopes.iter().all(|scope| scope.figures.active_turns == 0));
    }
}

#[tokio::test(start_paused = true)]
async fn a_circuit_that_opens_during_the_start_refuses_the_turn() {
    // The administrator stops the app after the store checked the turn, and before its owner gets the turn.
    for call in ["covering", "reserve", "apply"] {
        let (store, meter) = setup();
        let (policy, now) = (policy(), morning());
        store.plan(call, Fault::Slow, 1);
        let app = Scope::app("billing");
        let trip = async {
            sleep(Duration::from_secs(1)).await;
            meter.breaker().trip(&app, None, now).await.unwrap();
        };
        let (turn, ()) = tokio::join!(meter.admit(text("s", 10), &policy, now), trip);
        assert_eq!(refusal(turn).code(), "runaway_circuit_open");
        meter.breaker().drain().await;
        let used = usage(&store, IctDay::of(now)).await;
        assert_eq!(used, DailyUsage::default());
        let scopes = scopes(meter.breaker(), now).await;
        assert!(scopes.iter().all(|scope| scope.figures.active_turns == 0));
        // The store counts the turn only when the circuit opened after that.
        assert_eq!(scopes.len(), 1 + usize::from(call == "apply"), "{call}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_answer_does_not_stop_a_turn_that_started_after_a_reset() {
    let (store, meter) = setup();
    let (policy, now) = (policy(), morning());
    let old = meter.admit(text("s", 10), &policy, now).await.unwrap();
    let other_replica = CircuitBreaker::new(store.clone(), no_limits());
    let app = Scope::app("billing");
    other_replica.trip(&app, None, now).await.unwrap();
    store.plan("stopped", Fault::Slow, 1);
    let restart = async {
        sleep(Duration::from_secs(1)).await;
        other_replica.reset(&app, None, now).await.unwrap();
        meter.admit(text("s", 10), &policy, now).await.unwrap()
    };
    let (stopped, new) = tokio::join!(meter.breaker().sync(now), restart);
    assert_eq!(stopped.unwrap(), 1);
    assert!(old.abort_token().is_cancelled());
    assert!(!new.abort_token().is_cancelled());
}

/// A breaker that lets a session have one turn.
fn setup_one_turn_a_session() -> (Arc<FaultyStore>, Meter) {
    setup_with(&RunawayLimits {
        session_turns: 1,
        ..no_limits()
    })
}

/// Starts a turn for each of two agents. Together they are too many for one session.
async fn two_agents(meter: &Meter, app: &str, session: &str, now: DateTime<Utc>) -> [Turn; 2] {
    [
        agent(meter, app, session, "1", now).await,
        agent(meter, app, session, "2", now).await,
    ]
}

async fn agent(meter: &Meter, app: &str, session: &str, name: &str, now: DateTime<Utc>) -> Turn {
    let mut request = text(session, 10);
    request.attribution.app_id = app.into();
    request.attribution.agent_id = Some(name.into());
    let turn = meter.admit(request, &AppPolicy::allow_all(), now).await;
    turn.unwrap()
}

fn are_stopped(turns: &[Turn; 2]) -> bool {
    let [first, second] = turns
        .each_ref()
        .map(|turn| turn.abort_token().is_cancelled());
    assert_eq!(first, second, "a circuit stops the whole session");
    first
}

#[tokio::test(start_paused = true)]
async fn the_breaker_adds_up_a_session_again_after_an_error() {
    let (store, meter) = setup_one_turn_a_session();
    let (breaker, now) = (meter.breaker(), morning());
    // No turn waits for the sum of its session when it starts, so only the breaker finds the error.
    store.plan("session_figures", Fault::Fail, 1);
    let turns = two_agents(&meter, "a", "s", now).await;
    breaker.check_sessions(now).await.unwrap_err();
    store.plan("apply", Fault::Fail, 1);
    breaker.check_sessions(now).await.unwrap_err();
    assert!(!are_stopped(&turns));
    breaker.check_sessions(now).await.unwrap();
    assert!(are_stopped(&turns));
    // No turn reported something since then, so the next poll does not read the session.
    store.plan("session_figures", Fault::Fail, 1);
    breaker.check_sessions(now).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_breaker_adds_up_a_session_again_when_nobody_waited_for_the_sum() {
    for call in ["session_figures", "apply"] {
        let (store, meter) = setup_one_turn_a_session();
        let (breaker, now) = (meter.breaker(), morning());
        let turns = two_agents(&meter, "a", "s", now).await;
        store.plan(call, Fault::Stuck, 1);
        let check = breaker.check_sessions(now);
        assert!(timeout(Duration::from_secs(1), check).await.is_err());
        sleep(Duration::from_millis(1)).await;
        breaker.check_sessions(now).await.unwrap();
        assert!(are_stopped(&turns), "{call}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_broken_session_does_not_hide_the_others() {
    let (store, meter) = setup_one_turn_a_session();
    let (breaker, now) = (meter.breaker(), morning());
    let mut sessions = Vec::new();
    for session in 0..50 {
        sessions.push(two_agents(&meter, "a", &session.to_string(), now).await);
    }
    let stopped = || sessions.iter().filter(|turns| are_stopped(turns)).count();
    store.break_scope("session_figures", "a~7", Fault::Fail);
    breaker.check_sessions(now).await.unwrap_err();
    assert!((1..49).contains(&stopped()), "{}", stopped());
    // Each session of the failed sum now has a sum of its own.
    breaker.check_sessions(now).await.unwrap_err();
    assert_eq!(stopped(), 49);
    assert!(!are_stopped(&sessions[7]));
}

#[tokio::test(start_paused = true)]
async fn a_late_sum_counts_one_window() {
    let (store, meter) = setup_one_turn_a_session();
    let (breaker, now) = (meter.breaker(), morning());
    let mut calm = Vec::new();
    for session in 10..30 {
        calm.push(agent(&meter, "a", &session.to_string(), "1", now).await);
    }
    // One turn leaves the window of 600 seconds while the breaker waits for the sum of the first 20 sessions.
    let before = now - TimeDelta::seconds(550);
    let slow = [
        agent(&meter, "a", "slow", "1", before).await,
        agent(&meter, "a", "slow", "2", now).await,
    ];
    let runaway = two_agents(&meter, "a", "too-fast", now).await;
    store.plan("session_figures", Fault::Slow, 1);
    breaker.check_sessions(now).await.unwrap();
    assert!(!are_stopped(&slow));
    assert!(are_stopped(&runaway));
    let refusal = runaway[0].aborted().await;
    let Refusal::RunawayCircuitOpen { circuit, .. } = refusal else {
        panic!("{refusal:?}");
    };
    assert!(circuit.opened_at >= now + TimeDelta::seconds(60));
}

#[tokio::test(start_paused = true)]
async fn a_locked_session_does_not_hide_the_ones_after_it() {
    let (store, meter) = setup_one_turn_a_session();
    let breaker = meter.breaker().clone();
    let locked = two_agents(&meter, "a", "1", Utc::now()).await;
    let next = two_agents(&meter, "a", "2", Utc::now()).await;
    store.break_scope("apply", "a~1", Fault::Stuck);
    let watch = tokio::spawn(async move { breaker.watch().await });
    // The breaker gives up a call after a third of the lease, and goes on.
    sleep(Duration::from_secs(150)).await;
    assert!(are_stopped(&next));
    assert!(!are_stopped(&locked));
    watch.abort();
}

#[tokio::test(start_paused = true)]
async fn calm_apps_share_the_calls_for_their_sums() {
    let (store, meter) = setup_one_turn_a_session();
    let (breaker, now) = (meter.breaker(), morning());
    let mut apps = Vec::new();
    for app in 0..100 {
        apps.push(two_agents(&meter, &app.to_string(), "s", now).await);
    }
    breaker.check_sessions(now).await.unwrap();
    assert!(apps.iter().all(are_stopped));
    assert_eq!(store.count("session_figures"), 5);
}

#[tokio::test(start_paused = true)]
async fn an_outage_does_not_start_all_calls_at_once() {
    let (store, meter) = setup_one_turn_a_session();
    let (breaker, now) = (meter.breaker(), morning());
    let mut apps = Vec::new();
    for app in 0..100 {
        apps.push(two_agents(&meter, &app.to_string(), "s", now).await);
    }
    store.plan("session_figures", Fault::Fail, 5);
    breaker.check_sessions(now).await.unwrap_err();
    assert!(!apps.iter().any(are_stopped));

    store.plan("session_figures", Fault::Slow, 100);
    let check = tokio::spawn({
        let breaker = breaker.clone();
        async move { breaker.check_sessions(now).await }
    });
    sleep(Duration::from_secs(1)).await;
    assert_eq!(store.count("session_figures"), 5 + 20);
    check.await.unwrap().unwrap();
    assert!(apps.iter().all(are_stopped));

    // The apps share their calls again.
    let before = store.count("session_figures");
    let mut calm = Vec::new();
    for app in 0..100 {
        calm.push(agent(&meter, &app.to_string(), "calm", "1", now).await);
    }
    breaker.check_sessions(now).await.unwrap();
    assert_eq!(store.count("session_figures") - before, 5);
}

#[tokio::test(start_paused = true)]
async fn an_app_with_a_broken_session_shares_no_call() {
    let (store, meter) = setup_one_turn_a_session();
    let (breaker, now) = (meter.breaker(), morning());
    store.break_scope("session_figures", "a", Fault::Fail);
    let mut broken = vec![two_agents(&meter, "a", "1", now).await];
    breaker.check_sessions(now).await.unwrap_err();
    broken.push(two_agents(&meter, "a", "2", now).await);
    let calm = two_agents(&meter, "b", "1", now).await;
    breaker.check_sessions(now).await.unwrap_err();
    assert!(are_stopped(&calm));
    assert!(!broken.iter().any(are_stopped));
}

#[tokio::test(start_paused = true)]
async fn broken_apps_do_not_hold_back_the_calm_ones() {
    for (call, fault, secs) in [
        // An app that cannot open a circuit holds back nobody.
        ("apply", Fault::Fail, 1),
        ("apply", Fault::Stuck, 1),
        // A broken app holds back the sum that it shares, and then its call takes one of the 20 places.
        ("session_figures", Fault::Fail, 2),
        ("session_figures", Fault::Stuck, 202),
    ] {
        let (store, meter) = setup_one_turn_a_session();
        let (mut calm, mut broken) = (Vec::new(), Vec::new());
        for app in 0..100 {
            let app_id = format!("{app:02}");
            let turns = two_agents(&meter, &app_id, "s", Utc::now()).await;
            if app % 3 == 0 {
                store.break_scope(call, &app_id, fault);
                broken.push(turns);
            } else {
                calm.push(turns);
            }
        }
        let breaker = meter.breaker().clone();
        let watch = tokio::spawn(async move { breaker.watch().await });
        sleep(Duration::from_secs(secs)).await;
        let running = calm.iter().filter(|turns| !are_stopped(turns)).count();
        assert_eq!(running, 0, "{call} {fault:?}");
        assert!(!broken.iter().any(are_stopped), "{call} {fault:?}");
        watch.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_app_has_one_call_at_a_time() {
    let (store, meter) = setup_one_turn_a_session();
    let breaker = meter.breaker().clone();
    store.plan("session_figures", Fault::Stuck, 100);
    let watch = tokio::spawn(async move { breaker.watch().await });
    let mut turns = Vec::new();
    for name in 0..20 {
        turns.push(agent(&meter, "a", "s", &name.to_string(), Utc::now()).await);
        sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(store.count("session_figures"), 1);
    watch.abort();
}

#[tokio::test(start_paused = true)]
async fn an_app_has_its_next_check_while_another_one_is_stuck() {
    let (store, meter) = setup_one_turn_a_session();
    let stuck = two_agents(&meter, "a", "1", Utc::now()).await;
    let first = two_agents(&meter, "b", "1", Utc::now()).await;
    store.break_scope("apply", "a", Fault::Stuck);
    let breaker = meter.breaker().clone();
    let watch = tokio::spawn(async move { breaker.watch().await });
    sleep(Duration::from_millis(500)).await;
    let next = two_agents(&meter, "b", "2", Utc::now()).await;
    sleep(Duration::from_secs(1)).await;
    assert!(are_stopped(&first));
    assert!(are_stopped(&next));
    assert!(!are_stopped(&stuck));
    watch.abort();
}

#[tokio::test(start_paused = true)]
async fn a_report_that_nobody_waited_for_counts_for_its_session() {
    let (store, meter) = setup_with(&RunawayLimits {
        session_tokens: 100,
        ..no_limits()
    });
    let mut turns = two_agents(&meter, "a", "s", Utc::now()).await;
    let breaker = meter.breaker().clone();
    let watch = tokio::spawn(async move { breaker.watch().await });
    sleep(Duration::from_millis(500)).await;
    store.plan("apply", Fault::Late, 1);
    let used = input(200);
    let report = turns[0].cover(&used, Utc::now());
    let report = timeout(Duration::from_secs(1), report).await;
    assert!(report.is_err());
    // The store holds the report after a minute. The breaker looks at the turns that run three times in each lease.
    sleep(Duration::from_secs(101)).await;
    assert!(are_stopped(&turns));
    watch.abort();
}

#[tokio::test(start_paused = true)]
async fn an_error_does_not_hold_back_the_other_renewals() {
    let (store, meter) = setup();
    let (policy, now) = (policy(), morning());
    let mut turns = Vec::new();
    for session in ["1", "2", "3"] {
        let turn = meter.admit(text(session, 10), &policy, now).await;
        turns.push(turn.unwrap());
    }
    let later = now + TimeDelta::seconds(60);
    store.plan("apply", Fault::Fail, 1);
    meter.breaker().renew(later).await.unwrap_err();
    let scopes = scopes(meter.breaker(), later).await;
    let renewed = scopes.iter().filter(|scope| scope.updated_at == later);
    assert_eq!(renewed.count(), 2);
}

#[tokio::test(start_paused = true)]
async fn the_breaker_does_not_renew_all_apps_at_once() {
    let (store, meter) = setup();
    let now = morning();
    let mut turns = Vec::new();
    for app in 0..100 {
        turns.push(agent(&meter, &app.to_string(), "s", "1", now).await);
    }
    let before = store.count("apply");
    store.plan("apply", Fault::Slow, 100);
    let breaker = meter.breaker().clone();
    let renewal = tokio::spawn(async move { breaker.renew(now).await });
    sleep(Duration::from_secs(1)).await;
    // The turns wait behind these calls for a connection.
    assert_eq!(store.count("apply") - before, 20);
    renewal.await.unwrap().unwrap();
    assert_eq!(store.count("apply") - before, 100);
}

#[tokio::test(start_paused = true)]
async fn slow_apps_do_not_keep_all_places_of_the_renewals() {
    for fault in [Fault::TimeOut, Fault::Slow] {
        let (store, meter) = setup();
        let now = morning();
        let mut turns = Vec::new();
        for app in 0..30 {
            let app_id = format!("slow-{app}");
            for name in ["1", "2", "3", "4"] {
                turns.push(agent(&meter, &app_id, "s", name, now).await);
            }
            store.break_scope("apply", &app_id, fault);
        }
        for app in 0..50 {
            for name in 0..10 {
                let app_id = format!("calm-{app}");
                turns.push(agent(&meter, &app_id, "s", &name.to_string(), now).await);
            }
        }
        let later = now + TimeDelta::seconds(60);
        // The breaker gives up a pass after a third of a lease.
        let pass = timeout(Duration::from_secs(100), meter.breaker().renew(later)).await;
        assert!(pass.is_err());
        let scopes = scopes(meter.breaker(), later).await;
        let calm = scopes.iter().filter(|s| s.scope.app_id.starts_with("calm"));
        let renewed = calm.filter(|scope| scope.updated_at == later);
        assert_eq!(renewed.count(), 500, "{fault:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_stuck_app_does_not_hold_back_the_watch() {
    let (store, meter) = setup();
    let begin = Utc::now();
    let mut turns = Vec::new();
    for app in ["a", "b"] {
        let mut request = text("s", 10);
        request.attribution.app_id = app.into();
        turns.push(meter.admit(request, &policy(), begin).await.unwrap());
    }
    let (old, limits) = (Scope::app("old"), no_limits());
    let start = Event::Start {
        turn_id: "1".into(),
        fingerprint: None,
    };
    let yesterday = begin - TimeDelta::days(1);
    let start = store.apply(&old, &start, &limits, yesterday);
    start.await.unwrap();

    store.plan("apply", Fault::Stuck, 1);
    let breaker = meter.breaker().clone();
    let watch = tokio::spawn(async move { breaker.watch().await });
    let renewed_since = |since| {
        let breaker = meter.breaker();
        async move {
            let scopes = scopes(breaker, Utc::now()).await;
            // The watch deletes the old state.
            assert_eq!(scopes.len(), 2);
            scopes.iter().filter(|s| s.updated_at > since).count()
        }
    };
    sleep(Duration::from_secs(1)).await;
    assert_eq!(renewed_since(begin).await, 1);
    // The lease is 300 seconds, so the next pass begins after 100 seconds.
    let first_pass = Utc::now();
    sleep(Duration::from_secs(100)).await;
    assert_eq!(renewed_since(first_pass).await, 2);
    watch.abort();
}

#[tokio::test(start_paused = true)]
async fn a_slow_app_does_not_hold_back_the_session_limits_of_the_others() {
    for call in ["session_figures", "apply"] {
        let (store, meter) = setup_one_turn_a_session();
        let breaker = meter.breaker().clone();
        let watch = tokio::spawn(async move { breaker.watch().await });
        // The first poll is over, and the next one is half a second away.
        sleep(Duration::from_millis(500)).await;
        let slow = two_agents(&meter, "slow", "s", Utc::now()).await;
        store.plan(call, Fault::Stuck, 1);
        sleep(Duration::from_secs(1)).await;
        let other = two_agents(&meter, "other", "s", Utc::now()).await;
        sleep(Duration::from_secs(1)).await;
        assert!(are_stopped(&other), "{call}");
        assert!(!are_stopped(&slow), "{call}");
        // The breaker gives up after a third of the lease, and the next poll looks at the slow app again.
        sleep(Duration::from_secs(100)).await;
        assert!(are_stopped(&slow), "{call}");
        watch.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn a_call_that_never_ends_does_not_stop_the_watch() {
    let (store, meter) = setup();
    let begin = Utc::now();
    let turn = meter.admit(text("s", 10), &policy(), begin).await.unwrap();
    let yesterday = begin - TimeDelta::days(1);
    let other_replica = CircuitBreaker::new(store.clone(), no_limits());
    let old = Scope::app("old");
    other_replica.trip(&old, None, yesterday).await.unwrap();
    for call in ["stopped", "prune"] {
        store.plan(call, Fault::Stuck, 1);
    }
    let breaker = meter.breaker().clone();
    let watch = tokio::spawn(async move { breaker.watch().await });
    sleep(Duration::from_secs(1)).await;
    let app = Scope::app("billing");
    other_replica.trip(&app, None, begin).await.unwrap();
    // Each step gives up after a third of the lease.
    sleep(Duration::from_secs(100)).await;
    assert!(turn.abort_token().is_cancelled());
    // The breaker deletes old states once in each window.
    assert_eq!(scopes(meter.breaker(), begin).await.len(), 3);
    sleep(Duration::from_secs(500)).await;
    assert_eq!(scopes(meter.breaker(), begin).await.len(), 2);
    watch.abort();
}

#[tokio::test(start_paused = true)]
async fn the_end_of_a_turn_counts_once() {
    for call in ["settle", "apply"] {
        for (fault, times) in [
            (Fault::Fail, 4),
            (Fault::LoseAnswer, 2),
            (Fault::Slow, 1),
            (Fault::Late, 1),
        ] {
            let (store, meter) = setup();
            let now = morning();
            let turn = meter.admit(text("s", 10), &policy(), now).await.unwrap();
            store.plan(call, fault, times);
            let report = TurnReport {
                outcome: Outcome::ClientFault,
                ..TurnReport::answered(input(7))
            };
            let end = impatient(&meter, turn.settle(report, now)).await;
            assert!(!matches!(end, Some(Ok(()))), "{call} {fault:?}");

            let used = usage(&store, IctDay::of(now)).await;
            let expected = Charge {
                usd_micros: 14,
                tokens: 7,
            };
            assert_eq!(used.settled, expected, "{call} {fault:?}");
            assert_eq!(used.reserved, Charge::default());
            let rows = store.rows(&UsageFilter::default(), None, 10).await.unwrap();
            assert_eq!((rows[0].usage, rows[0].estimated), (input(7), false));
            let figures = scopes(meter.breaker(), now).await[0].figures;
            assert_eq!(figures.active_turns, 0, "{call} {fault:?}");
            assert_eq!((figures.tokens, figures.failed_turns), (7, 1));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_reports_again_counts_once() {
    let (store, meter) = setup();
    let now = morning();
    let mut turn = meter.admit(text("s", 10), &policy(), now).await.unwrap();
    for (call, fault) in [
        ("raise", Fault::Fail),
        ("raise", Fault::LoseAnswer),
        ("apply", Fault::Fail),
        ("apply", Fault::LoseAnswer),
    ] {
        store.plan(call, fault, 1);
        let part = turn.cover(&input(20), now).await;
        assert!(
            matches!(part, Err(MeteringError::Store(_))),
            "{call} {fault:?}"
        );
    }
    turn.cover(&input(20), now).await.unwrap();
    assert_eq!(usage(&store, IctDay::of(now)).await.reserved.tokens, 20);
    let figures = scopes(meter.breaker(), now).await[0].figures;
    assert_eq!((figures.tokens, figures.usd_micros), (20, 40));
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_stops_pays_what_the_ledger_can_hold() {
    let settled = |used: DailyUsage| (used.settled.tokens, used.reserved.tokens);
    // The client goes away, or the answer gets lost, while the store raises the reservation to 20.
    for fault in [Fault::Slow, Fault::Late, Fault::LoseAnswer] {
        let (store, meter) = setup();
        let now = morning();
        let mut turn = meter.admit(text("s", 10), &policy(), now).await.unwrap();
        store.plan("raise", fault, 1);
        let part = timeout(Duration::from_secs(1), turn.cover(&input(20), now)).await;
        assert!(!matches!(part, Ok(Ok(()))));
        sleep(Duration::from_secs(100)).await;
        drop(turn);
        meter.breaker().drain().await;
        let used = usage(&store, IctDay::of(now)).await;
        assert_eq!(settled(used), (20, 0), "{fault:?}");
        let figures = scopes(meter.breaker(), now).await[0].figures;
        assert_eq!(figures.tokens, 20, "{fault:?}");
    }

    // A cap refused the next part, so the stream never used it.
    let (store, meter) = setup();
    let now = morning();
    let mut turn = meter.admit(text("s", 10), &policy(), now).await.unwrap();
    let _other = meter.admit(text("s", 480), &policy(), now).await.unwrap();
    refusal(turn.cover(&input(100), now).await);
    drop(turn);
    meter.breaker().drain().await;
    let used = usage(&store, IctDay::of(now)).await;
    assert_eq!(settled(used), (10, 480));
}

#[tokio::test(start_paused = true)]
async fn a_turn_that_can_never_settle_keeps_its_reservation() {
    let (store, meter) = setup();
    let now = morning();
    let turn = meter.admit(text("s", 10), &policy(), now).await.unwrap();
    store.plan("settle", Fault::Fail, 1_000);
    impatient(&meter, turn.settle(TurnReport::answered(input(7)), now)).await;
    let used = usage(&store, IctDay::of(now)).await;
    assert_eq!((used.settled.tokens, used.reserved.tokens), (0, 10));
}

#[tokio::test(start_paused = true)]
async fn a_cap_that_has_room_again_does_not_refuse() {
    let (store, meter) = setup();
    let now = morning();
    store.plan("reserve", Fault::NoRoom, 5);
    let mut turn = meter.admit(text("s", 10), &policy(), now).await.unwrap();
    store.plan("raise", Fault::NoRoom, 5);
    turn.cover(&input(20), now).await.unwrap();
    assert_eq!(usage(&store, IctDay::of(now)).await.reserved.tokens, 20);

    // A store that never agrees with itself must not hold the client forever.
    store.plan("raise", Fault::NoRoom, 6);
    let more = turn.cover(&input(30), now).await;
    assert!(matches!(
        more,
        Err(MeteringError::Store(StoreError::Unavailable(_)))
    ));
    store.plan("reserve", Fault::NoRoom, 6);
    let next = meter.admit(text("s", 10), &policy(), now).await;
    assert!(matches!(
        next,
        Err(MeteringError::Store(StoreError::Unavailable(_)))
    ));
}
