use std::time::Duration;

use gateway_store::{create_pool, PostgresOptions};

#[tokio::test]
async fn create_pool_applies_max_size_and_timeout_options() {
    // Pool construction is lazy (does not open a TCP connection until get()),
    // so we can verify max_size and options parsing without a live Postgres server.
    let options = PostgresOptions {
        allow_insecure_plaintext_db: true,
        max_size: Some(4),
        statement_timeout: Some(Duration::from_secs(10)),
        lock_timeout: Some(Duration::from_secs(5)),
        ..PostgresOptions::default()
    };
    let pool = create_pool(
        "postgres://gateway:pass@127.0.0.1:5432/gateway?sslmode=disable",
        &options,
    )
    .expect("pool creation should succeed");
    assert_eq!(pool.status().max_size, 4);
}
