//! What only Postgres can show.

use std::net::{Ipv4Addr, TcpListener};
use std::time::Duration;

use deadpool_postgres::{Manager, Pool, Runtime};
use gateway_metering::{
    Caps, Charge, Event, IctDay, LedgerStore, NewTurn, PostgresMeteringStore, RunawayStore, Scope,
    UsageFilter,
};
use gateway_store::{StoreError, INITIAL_SCHEMA_SQL};
use tokio::task::JoinSet;
use tokio::time::Instant;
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

/// The clock of this test is paused, so it does not wait for real.
#[tokio::test(start_paused = true)]
async fn turns_do_not_wait_for_each_other_when_postgres_is_silent() {
    // It accepts connections and never answers.
    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut config = tokio_postgres::Config::new();
    config
        .host(Ipv4Addr::LOCALHOST.to_string())
        .port(silent.local_addr().unwrap().port())
        .user("postgres");
    let limit = Some(Duration::from_secs(5));
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(100)
        .runtime(Runtime::Tokio1)
        .wait_timeout(limit)
        .create_timeout(limit)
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
                failed: None,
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
