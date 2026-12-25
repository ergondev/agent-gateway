//! What only a real Postgres can show.

use gateway_metering::{
    Caps, Charge, IctDay, LedgerStore, NewTurn, PostgresMeteringStore, UsageFilter,
};
use gateway_store::INITIAL_SCHEMA_SQL;
use tokio::task::JoinSet;

use crate::support::{morning, new_database, text};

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
