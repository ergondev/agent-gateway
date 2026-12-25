//! What only Postgres can show.

use std::future::Future;
use std::net::{Ipv4Addr, TcpListener};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deadpool_postgres::{Connect, Manager, ManagerConfig, Pool, Runtime};
use gateway_metering::{
    Caps, Charge, CircuitBreaker, Event, IctDay, LedgerStore, MeteringError, NewTurn, Outcome,
    PostgresMeteringStore, RunawayStore, Scope, ScopeFilter, UsageFilter,
};
use gateway_store::{StoreError, INITIAL_SCHEMA_SQL};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::{sleep, timeout, Instant};
use tokio_postgres::NoTls;

use crate::support::{morning, new_database, no_limits, text};

#[tokio::test(flavor = "multi_thread")]
async fn the_migration_is_safe_to_run_again_and_on_all_replicas_at_once() {
    let Some(database) = new_database().await else {
        return;
    };
    let mut replicas = JoinSet::new();
    for _ in 0..8 {
        let store = PostgresMeteringStore::from_pool(database.pool());
        replicas.spawn(async move { store.run_migrations().await });
    }
    for replica in replicas.join_all().await {
        replica.unwrap();
    }

    // The first migration of the gateway can run before or after this one, and neither deletes data.
    let pool = database.pool();
    let store = PostgresMeteringStore::from_pool(pool.clone());
    let turn = NewTurn {
        attribution: text("s", 1).attribution,
        admitted_at: morning(),
        reserved: Charge::default(),
    };
    store.reserve(&turn, &Caps::default()).await.unwrap();
    let client = pool.get().await.unwrap();
    client.batch_execute(INITIAL_SCHEMA_SQL).await.unwrap();
    store.run_migrations().await.unwrap();
    client.batch_execute(INITIAL_SCHEMA_SQL).await.unwrap();
    let rows = store.rows(&UsageFilter::default(), None, 10).await;
    assert_eq!(rows.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_day_in_postgres_is_the_day_of_the_caps() {
    let Some(database) = new_database().await else {
        return;
    };
    let pool = database.pool();
    let store = PostgresMeteringStore::from_pool(pool.clone());
    store.run_migrations().await.unwrap();
    // The time zone of the connection must not move a day or a report.
    let client = pool.get().await.unwrap();
    let zone = "ALTER DATABASE CURRENT_CATALOG SET timezone TO 'America/New_York'";
    let name: String = client
        .query_one("SELECT current_database()", &[])
        .await
        .unwrap()
        .get(0);
    let zone = zone.replace("CURRENT_CATALOG", &name);
    client.batch_execute(&zone).await.unwrap();
    drop(client);

    let store = PostgresMeteringStore::from_pool(database.pool());
    let turn = NewTurn {
        attribution: text("s", 1).attribution,
        admitted_at: morning(),
        reserved: Charge {
            usd_micros: 5,
            tokens: 1,
        },
    };
    store.reserve(&turn, &Caps::default()).await.unwrap();
    let day = IctDay::of(morning());
    let used = store.daily_usage("billing", day).await.unwrap();
    assert_eq!(used.reserved, turn.reserved);
    let query = gateway_metering::UsageQuery {
        bucket: Some(gateway_metering::TimeBucket::Day),
        ..Default::default()
    };
    let rollups = store.rollup(&query).await.unwrap();
    assert_eq!(rollups[0].bucket_start, Some(day.start()));
}

/// A new database with the tables, and a store that uses its pool.
async fn new_store() -> Option<(Pool, PostgresMeteringStore)> {
    let pool = new_database().await?.pool();
    let store = PostgresMeteringStore::from_pool(pool.clone());
    store.run_migrations().await.unwrap();
    Some((pool, store))
}

fn start(turn_id: &str) -> Event {
    Event::Start {
        turn_id: turn_id.into(),
        fingerprint: None,
    }
}

fn trip() -> Event {
    Event::Open(gateway_metering::Circuit {
        reason: gateway_metering::TripReason::Manual,
        observed: 0,
        limit: 0,
        opened_at: morning(),
        open_until: morning() + chrono::TimeDelta::hours(1),
    })
}

/// A client that must not wait for the others.
async fn at_once<T>(call: impl Future<Output = Result<T, StoreError>>) -> T {
    let answer = timeout(Duration::from_secs(20), call).await;
    answer.expect("there is a free connection").unwrap()
}

/// Waits until this many statements of the database wait for a lock.
async fn until_waiting(pool: &Pool, statements: i64) {
    let client = pool.get().await.unwrap();
    let sql = "SELECT COUNT(*) FROM pg_stat_activity \
               WHERE datname = current_database() AND wait_event_type = 'Lock'";
    let waiting = async {
        while client.query_one(sql, &[]).await.unwrap().get::<_, i64>(0) < statements {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(Duration::from_secs(20), waiting).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_began_before_a_reset_does_not_undo_it() {
    let Some((pool, store)) = new_store().await else {
        return;
    };
    let scope = Scope::from_key("billing~s").unwrap();
    let limits = no_limits();
    for turn in ["1", "2", "3"] {
        let start = start(turn);
        let apply = store.apply(&scope, &start, &limits, morning());
        apply.await.unwrap();
    }
    // Turn 4 reads the state with three turns, and then its write has to wait for the reset.
    let mut admin = pool.get().await.unwrap();
    let reset = admin.transaction().await.unwrap();
    let lock = "SELECT 1 FROM runaway_circuit_states FOR UPDATE";
    reset.execute(lock, &[]).await.unwrap();
    let late = tokio::spawn({
        let (store, scope) = (store.clone(), scope.clone());
        async move {
            let start = start("4");
            store.apply(&scope, &start, &no_limits(), morning()).await
        }
    });
    until_waiting(&pool, 1).await;
    let delete = "DELETE FROM runaway_circuit_states";
    reset.execute(delete, &[]).await.unwrap();
    reset.commit().await.unwrap();
    late.await.unwrap().unwrap();
    let all = ScopeFilter::default();
    let scopes = store.scopes(&all, None, 10, morning()).await.unwrap();
    assert_eq!((scopes.len(), scopes[0].state.figures().turns), (1, 1));
}

/// Opens connections that a test can cut. A statement on its way then still runs in Postgres.
#[derive(Clone, Default)]
struct Cable(Arc<Mutex<Vec<AbortHandle>>>);

impl Cable {
    fn cut(&self) {
        for connection in self.0.lock().unwrap().drain(..) {
            connection.abort();
        }
    }
}

type Connected = (tokio_postgres::Client, JoinHandle<()>);

impl Connect for Cable {
    fn connect(
        &self,
        config: &tokio_postgres::Config,
    ) -> Pin<Box<dyn Future<Output = Result<Connected, tokio_postgres::Error>> + Send + '_>> {
        let config = config.clone();
        Box::pin(async move {
            let (client, connection) = config.connect(NoTls).await?;
            let connection = tokio::spawn(async move {
                // The client gets the error too.
                let _ = connection.await;
            });
            self.0.lock().unwrap().push(connection.abort_handle());
            Ok((client, connection))
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_whose_answer_got_lost_does_not_count() {
    let Some(database) = new_database().await else {
        return;
    };
    let pool = database.pool();
    let other_replica = PostgresMeteringStore::from_pool(pool.clone());
    other_replica.run_migrations().await.unwrap();
    let cable = Cable::default();
    let config = ManagerConfig::default();
    let manager = Manager::from_connect(database.config(), cable.clone(), config);
    let store = PostgresMeteringStore::from_pool(Pool::builder(manager).build().unwrap());
    let breaker = CircuitBreaker::new(Arc::new(store), no_limits());
    let scope = Scope::from_key("billing~s").unwrap();
    // The first start adds the row of the scope, and the second one changes it.
    for lease in ["1", "2"] {
        // Nobody can write while a transaction holds this lock.
        let mut admin = pool.get().await.unwrap();
        let slow = admin.transaction().await.unwrap();
        let lock = "LOCK TABLE runaway_circuit_states IN SHARE MODE";
        slow.batch_execute(lock).await.unwrap();
        let start = tokio::spawn({
            let (breaker, scope) = (breaker.clone(), scope.clone());
            async move { breaker.start(scope, lease, None, morning()).await }
        });
        until_waiting(&pool, 1).await;
        cable.cut();
        let lost = start.await.unwrap();
        assert!(matches!(
            lost,
            Err(MeteringError::Store(StoreError::Unavailable(_)))
        ));
        // Postgres does not know that the client is gone. The start and its withdrawal both wait for the lock.
        until_waiting(&pool, 2).await;
        slow.commit().await.unwrap();
        breaker.drain().await;
        let all = ScopeFilter::default();
        let scopes = other_replica.scopes(&all, None, 10, morning()).await;
        assert_eq!(scopes.unwrap()[0].state.figures().active_turns, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_app_leaves_connections_for_the_others() {
    let Some((pool, store)) = new_store().await else {
        return;
    };
    let turn = |app_id: &str| {
        let mut attribution = text("s", 1).attribution;
        attribution.app_id = app_id.into();
        NewTurn {
            attribution,
            admitted_at: morning(),
            reserved: Charge::default(),
        }
    };
    store
        .reserve(&turn("busy"), &Caps::default())
        .await
        .unwrap();
    // The turns of the busy app wait for the totals of its day, and each one holds a connection.
    let mut admin = pool.get().await.unwrap();
    let slow = admin.transaction().await.unwrap();
    let lock = "SELECT 1 FROM app_daily_usage_ict FOR UPDATE";
    slow.execute(lock, &[]).await.unwrap();
    let mut busy = JoinSet::new();
    for _ in 0..50 {
        let (store, turn) = (store.clone(), turn("busy"));
        busy.spawn(async move { store.reserve(&turn, &Caps::default()).await });
    }
    // The pool has 8 connections.
    until_waiting(&pool, 4).await;
    let (calm, no_caps) = (turn("calm"), Caps::default());
    at_once(store.reserve(&calm, &no_caps)).await;

    // The clients go away, but their statements still wait in Postgres. The next clients find no more room than before.
    busy.shutdown().await;
    until_waiting(&pool, 4).await;
    for _ in 0..50 {
        let (store, turn) = (store.clone(), turn("busy"));
        busy.spawn(async move { store.reserve(&turn, &Caps::default()).await });
    }
    let (scope, limits) = (Scope::from_key("busy~s").unwrap(), no_limits());
    let waiting = tokio::spawn({
        let (store, scope) = (store.clone(), scope.clone());
        async move {
            let start = start("1");
            store.apply(&scope, &start, &no_limits(), morning()).await
        }
    });
    sleep(Duration::from_millis(100)).await;
    at_once(store.reserve(&calm, &no_caps)).await;
    assert!(!waiting.is_finished());

    // An administrator can still stop the busy app, and its turns can still show that they run.
    let alive = Event::Alive { turn_ids: vec![] };
    for event in [alive, trip()] {
        at_once(store.apply(&scope, &event, &limits, morning())).await;
    }
    slow.commit().await.unwrap();
    for turn in busy.join_all().await {
        assert!(turn.unwrap().is_some());
    }
    let circuit = waiting.await.unwrap().unwrap();
    assert!(circuit.is_some(), "the circuit opened before the start");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_scope_leaves_connections_for_the_rest_of_its_app() {
    let Some((pool, store)) = new_store().await else {
        return;
    };
    let count = |session: &str, turn: usize| {
        let store = store.clone();
        let scope = Scope::from_key(&format!("billing~{session}")).unwrap();
        async move {
            let start = start(&turn.to_string());
            store.apply(&scope, &start, &no_limits(), morning()).await
        }
    };
    count("busy", 0).await.unwrap();
    // The write of another replica takes long, so every change of this scope has to wait.
    let mut other_replica = pool.get().await.unwrap();
    let slow = other_replica.transaction().await.unwrap();
    let lock = "SELECT 1 FROM runaway_circuit_states FOR UPDATE";
    slow.execute(lock, &[]).await.unwrap();
    let mut busy = JoinSet::new();
    for turn in 1..=50 {
        busy.spawn(count("busy", turn));
    }
    until_waiting(&pool, 1).await;
    sleep(Duration::from_millis(100)).await;
    at_once(count("calm", 1)).await;
    slow.commit().await.unwrap();
    for start in busy.join_all().await {
        start.unwrap();
    }
    let all = ScopeFilter::default();
    let scopes = store.scopes(&all, None, 10, morning()).await.unwrap();
    assert_eq!(scopes[0].state.figures().turns, 51);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_state_from_a_newer_version_does_not_hide_the_others() {
    let Some((pool, store)) = new_store().await else {
        return;
    };
    let scope = |key: &str| Scope::from_key(key).unwrap();
    let (old, new) = (scope("billing~old"), scope("billing~new"));
    let limits = no_limits();
    for scope in [&old, &new] {
        for event in [start("1"), trip()] {
            let apply = store.apply(scope, &event, &limits, morning());
            apply.await.unwrap();
        }
    }
    let client = pool.get().await.unwrap();
    let newer = "UPDATE runaway_circuit_states \
                 SET state = jsonb_set(state, '{circuit,reason}', '\"from_the_future\"') \
                 WHERE scope_key = 'billing~new'";
    assert_eq!(client.execute(newer, &[]).await.unwrap(), 1);

    // The other circuits still stop their turns.
    let keys = [old.key(), new.key()];
    let stopped = store.stopped(&keys, morning()).await.unwrap();
    assert_eq!((stopped.len(), &stopped[0].scope), (1, &old));
    let all = ScopeFilter::default();
    for limit in [1, 10] {
        // A short page is the end of the list, so a scope that nobody can read does not take a place.
        let page = store.scopes(&all, None, limit, morning()).await.unwrap();
        assert_eq!((page.len(), &page[0].scope), (1, &old), "{limit}");
    }
    let sessions = [old.clone(), new.clone()];
    let figures = store.session_figures(&sessions, &limits, morning()).await;
    let turns = figures.unwrap().into_iter().map(|(_, sum)| sum.turns);
    assert_eq!(turns.collect::<Vec<_>>(), [1, 1]);
    // Nobody knows whether the turns of this scope may run, so they do not.
    let unknown = store.covering(&new, morning()).await;
    assert!(matches!(unknown, Err(StoreError::Backend(_))));
    let start = start("1");
    let next = store.apply(&new, &start, &limits, morning());
    assert!(matches!(next.await, Err(StoreError::Backend(_))));
}

/// The clock of this test is paused, so it does not wait for real.
#[tokio::test(start_paused = true)]
async fn a_turn_waits_only_as_long_as_the_pool_allows() {
    // It accepts connections and never answers.
    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut config = tokio_postgres::Config::new();
    config
        .host(Ipv4Addr::LOCALHOST.to_string())
        .port(silent.local_addr().unwrap().port())
        .user("postgres");
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(100)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_secs(5)))
        .create_timeout(Some(Duration::from_secs(2)))
        .build()
        .unwrap();
    let store = PostgresMeteringStore::from_pool(pool);

    let begin = Instant::now();
    let mut ends = JoinSet::new();
    for turn in 0..50 {
        let store = store.clone();
        ends.spawn(async move {
            let end = Event::End {
                turn_id: turn.to_string(),
                used: Charge::default(),
                outcome: Outcome::Unknown,
            };
            let scope = Scope::from_key("billing~s").unwrap();
            store.apply(&scope, &end, &no_limits(), morning()).await
        });
    }
    for end in ends.join_all().await {
        assert!(matches!(end, Err(StoreError::Unavailable(_))), "{end:?}");
    }
    assert!(
        begin.elapsed() < Duration::from_secs(10),
        "{:?}",
        begin.elapsed()
    );
}
