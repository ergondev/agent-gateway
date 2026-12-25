//! What happens when the store fails, or when the client goes away at a bad moment.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_metering::{
    AppPolicy, Caps, Charge, Circuit, DailyUsage, Event, IctDay, InMemoryMeteringStore,
    LedgerCursor, LedgerRow, LedgerStore, Meter, MeteringError, NewTurn, Receipt, RunawayLimits,
    RunawayStore, Scope, ScopeStatus, TurnReport, UsageFilter, UsageQuery, UsageRollup,
};
use gateway_store::StoreError;
use tokio::time::{sleep, timeout};

use crate::support::{input, meter, no_limits, text, Store};

#[derive(Debug, Clone, Copy, PartialEq)]
enum Fault {
    /// The call fails and does nothing.
    Fail,
    /// The call does its work, but its answer gets lost.
    LoseAnswer,
    /// The call does its work, but its answer takes a minute.
    Slow,
    /// Another turn holds the room under the cap for a moment.
    NoRoom,
}

#[derive(Default)]
struct FaultyStore {
    inner: InMemoryMeteringStore,
    faults: Mutex<Vec<(&'static str, Fault)>>,
}

impl FaultyStore {
    fn plan(&self, call: &'static str, fault: Fault, times: usize) {
        let mut faults = self.faults.lock().unwrap();
        faults.extend(vec![(call, fault); times]);
    }

    async fn run<T>(
        &self,
        call: &'static str,
        work: impl Future<Output = Result<T, StoreError>>,
        no_room: Option<T>,
    ) -> Result<T, StoreError> {
        let fault = {
            let mut faults = self.faults.lock().unwrap();
            let next = faults.iter().position(|(name, _)| *name == call);
            next.map(|next| faults.remove(next).1)
        };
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
            Some(Fault::NoRoom) => Ok(no_room.expect("the call can have no room")),
        }
    }
}

#[async_trait]
impl LedgerStore for FaultyStore {
    async fn reserve(&self, turn: &NewTurn, caps: &Caps) -> Result<Option<i64>, StoreError> {
        let work = self.inner.reserve(turn, caps);
        self.run("reserve", work, Some(None)).await
    }

    async fn raise(&self, id: i64, reserved: Charge, caps: &Caps) -> Result<bool, StoreError> {
        let work = self.inner.raise(id, reserved, caps);
        self.run("raise", work, Some(false)).await
    }

    async fn settle(&self, id: i64, receipt: &Receipt) -> Result<bool, StoreError> {
        self.run("settle", self.inner.settle(id, receipt), None)
            .await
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
        let work = self.inner.apply(scope, event, limits, now);
        self.run("apply", work, None).await
    }

    async fn covering_circuit(
        &self,
        scope: &Scope,
        now: DateTime<Utc>,
    ) -> Result<Option<(Scope, Circuit)>, StoreError> {
        let work = self.inner.covering_circuit(scope, now);
        self.run("covering_circuit", work, None).await
    }

    async fn open_circuits(&self, now: DateTime<Utc>) -> Result<Vec<(Scope, Circuit)>, StoreError> {
        self.inner.open_circuits(now).await
    }

    async fn scopes(
        &self,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Vec<ScopeStatus>, StoreError> {
        self.inner.scopes(limits, now).await
    }

    async fn prune(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        self.inner.prune(now).await
    }
}

fn setup() -> (Arc<FaultyStore>, Meter) {
    let store = Arc::new(FaultyStore::default());
    let shared: Arc<dyn Store> = store.clone();
    (store, meter(&shared, &no_limits()))
}

fn policy() -> AppPolicy {
    AppPolicy {
        daily: Caps {
            usd_micros: Some(1_000),
            tokens: Some(1_000),
        },
        ..AppPolicy::default()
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
        ("covering_circuit", Fault::Fail),
        ("covering_circuit", Fault::Slow),
        ("reserve", Fault::Fail),
        ("reserve", Fault::Slow),
        ("apply", Fault::Fail),
        ("apply", Fault::LoseAnswer),
        ("apply", Fault::Slow),
    ] {
        let (store, meter) = setup();
        let now = Utc::now();
        store.plan(call, fault, 1);
        let turn = impatient(&meter, meter.admit(text("s", 10), &policy(), now)).await;
        // Without the store nothing counts the turn, so it must not run.
        let store_error = matches!(turn, Some(Err(MeteringError::Store(_))));
        let gave_up = turn.is_none();
        assert_eq!(
            (store_error, gave_up),
            (fault != Fault::Slow, fault == Fault::Slow)
        );

        let used = usage(&store, IctDay::of(now)).await;
        assert_eq!(used, DailyUsage::default(), "{call} {fault:?}");
        let total = store.rollup(&UsageQuery::default()).await.unwrap();
        assert!(total.iter().all(|total| total.open_turns == 0));
        let scopes = meter.breaker().scopes(now).await.unwrap();
        assert!(scopes.iter().all(|scope| scope.figures.active_turns == 0));
    }
}

#[tokio::test(start_paused = true)]
async fn the_end_of_a_turn_counts_once() {
    for call in ["settle", "apply"] {
        for (fault, times) in [(Fault::Fail, 4), (Fault::LoseAnswer, 2), (Fault::Slow, 1)] {
            let (store, meter) = setup();
            let now = Utc::now();
            let turn = meter.admit(text("s", 10), &policy(), now).await.unwrap();
            store.plan(call, fault, times);
            let report = TurnReport {
                failed: Some(true),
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
            let figures = meter.breaker().scopes(now).await.unwrap()[0].figures;
            assert_eq!(figures.active_turns, 0, "{call} {fault:?}");
            assert_eq!((figures.tokens, figures.failed_turns), (7, 1));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_reports_again_counts_once() {
    let (store, meter) = setup();
    let now = Utc::now();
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
    let figures = meter.breaker().scopes(now).await.unwrap()[0].figures;
    assert_eq!((figures.tokens, figures.usd_micros), (20, 40));
}

#[tokio::test(start_paused = true)]
async fn a_turn_that_can_never_settle_keeps_its_reservation() {
    let (store, meter) = setup();
    let now = Utc::now();
    let turn = meter.admit(text("s", 10), &policy(), now).await.unwrap();
    store.plan("settle", Fault::Fail, 1_000);
    impatient(&meter, turn.settle(TurnReport::answered(input(7)), now)).await;
    let used = usage(&store, IctDay::of(now)).await;
    assert_eq!((used.settled.tokens, used.reserved.tokens), (0, 10));
}

#[tokio::test(start_paused = true)]
async fn a_cap_that_has_room_again_does_not_refuse() {
    let (store, meter) = setup();
    let now = Utc::now();
    store.plan("reserve", Fault::NoRoom, 5);
    let mut turn = meter.admit(text("s", 10), &policy(), now).await.unwrap();
    store.plan("raise", Fault::NoRoom, 5);
    turn.cover(&input(20), now).await.unwrap();
    assert_eq!(usage(&store, IctDay::of(now)).await.reserved.tokens, 20);

    // A store that never agrees with itself must not hold the client forever.
    store.plan("raise", Fault::NoRoom, 6);
    let more = turn.cover(&input(30), now).await;
    assert!(matches!(more, Err(MeteringError::Store(_))));
    store.plan("reserve", Fault::NoRoom, 6);
    let next = meter.admit(text("s", 10), &policy(), now).await;
    assert!(matches!(next, Err(MeteringError::Store(_))));
}
