//! Integration tests for `PriceCatalogSyncer`: disk cache, overlay precedence, and failure retention.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use gateway_core::ProviderKind;
use gateway_metering::{
    LivePriceCatalog, PriceCatalogSyncer, PriceSyncConfig, PriceSyncError, Usage,
    DEFAULT_PRICING_REFRESH_SECS, DEFAULT_PRICING_SOURCE_URL, ENV_PRICING_CACHE_PATH,
    ENV_PRICING_OVERLAY_PATH, ENV_PRICING_REFRESH_SECS, ENV_PRICING_SOURCE_URL,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

async fn spawn_mock_http(
    handler: impl Fn(usize) -> (u16, String) + Send + Sync + 'static,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(handler);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let seq = counter.fetch_add(1, Ordering::SeqCst);
                let (status, body) = handler(seq);
                let reason = match status {
                    200 => "OK",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}/prices.json"), handle)
}

#[test]
fn sync_config_parses_env_lookup() {
    let defaults = PriceSyncConfig::from_lookup(|_| None).unwrap();
    assert_eq!(
        defaults.source_url.as_deref(),
        Some(DEFAULT_PRICING_SOURCE_URL)
    );
    assert_eq!(
        defaults.refresh_interval,
        Duration::from_secs(DEFAULT_PRICING_REFRESH_SECS)
    );
    assert!(defaults.cache_path.is_none());
    assert!(defaults.overlay_path.is_none());

    for off in ["", "off", "OFF", "none", "disabled"] {
        let cfg = PriceSyncConfig::from_lookup(|k| {
            if k == ENV_PRICING_SOURCE_URL {
                Some(off.to_string())
            } else {
                None
            }
        })
        .unwrap();
        assert_eq!(cfg.source_url, None, "value {off:?} should disable sync");
    }

    let custom = PriceSyncConfig::from_lookup(|k| match k {
        ENV_PRICING_SOURCE_URL => Some("https://example.invalid/catalog.json".to_string()),
        ENV_PRICING_CACHE_PATH => Some("/var/cache/prices.json".to_string()),
        ENV_PRICING_OVERLAY_PATH => Some("/etc/gateway/overlay.toml".to_string()),
        ENV_PRICING_REFRESH_SECS => Some("120".to_string()),
        _ => None,
    })
    .unwrap();
    assert_eq!(
        custom.source_url.as_deref(),
        Some("https://example.invalid/catalog.json")
    );
    assert_eq!(
        custom.cache_path.as_deref(),
        Some(std::path::Path::new("/var/cache/prices.json"))
    );
    assert_eq!(
        custom.overlay_path.as_deref(),
        Some(std::path::Path::new("/etc/gateway/overlay.toml"))
    );
    assert_eq!(custom.refresh_interval, Duration::from_secs(120));

    assert!(PriceSyncConfig::from_lookup(|k| {
        (k == ENV_PRICING_REFRESH_SECS).then(|| "0".to_string())
    })
    .is_err());
    assert!(PriceSyncConfig::from_lookup(|k| {
        (k == ENV_PRICING_REFRESH_SECS).then(|| "abc".to_string())
    })
    .is_err());
}

#[tokio::test]
async fn syncer_writes_atomic_cache_reloads_on_restart_applies_overlay_and_retains_on_error() {
    let dir = TempDir::new().unwrap();
    let cache_path = dir.path().join("nested").join("pricing-cache.json");
    let overlay_path = dir.path().join("overlay.toml");

    std::fs::write(
        &overlay_path,
        r#"
        [[prices]]
        provider = "openai"
        models = ["gpt-overlay"]
        rates = [
            { unit = "input_token", usd_micros = 9_000_000, per = 1_000_000 },
            { unit = "output_token", usd_micros = 18_000_000, per = 1_000_000 },
        ]
        "#,
    )
    .unwrap();

    let litellm_v1 = r#"{
        "claude-sync-test": {
            "litellm_provider": "anthropic",
            "input_cost_per_token": 0.000003,
            "output_cost_per_token": 0.000015
        },
        "openai/gpt-overlay": {
            "litellm_provider": "openai",
            "input_cost_per_token": 0.000001,
            "output_cost_per_token": 0.000002
        }
    }"#;

    let (url, server) = spawn_mock_http(move |seq| match seq {
        0 => (200, litellm_v1.to_string()),
        _ => (500, "boom".to_string()),
    })
    .await;

    let live = LivePriceCatalog::empty();
    let syncer = Arc::new(
        PriceCatalogSyncer::new(
            PriceSyncConfig {
                source_url: Some(url.clone()),
                cache_path: Some(cache_path.clone()),
                overlay_path: Some(overlay_path.clone()),
                refresh_interval: Duration::from_secs(3600),
                retry_interval: Duration::from_secs(60),
                request_timeout: Duration::from_secs(5),
            },
            live.clone(),
        )
        .unwrap(),
    );

    // First refresh succeeds, writes cache atomically, and layers overlay on top.
    let status = syncer.refresh_now().await.unwrap();
    assert!(!status.stale);
    assert_eq!(status.last_error, None);
    assert!(status.fetched_at.is_some());
    assert_eq!(status.entry_count, 2);
    assert!(cache_path.exists());

    // Ensure no temp files were left behind next to the cache file.
    let siblings: Vec<_> = std::fs::read_dir(cache_path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(siblings, vec!["pricing-cache.json".to_string()]);

    let million = Usage {
        input_tokens: 1_000_000,
        ..Usage::default()
    };
    assert_eq!(
        live.cost(ProviderKind::Anthropic, "claude-sync-test", &million)
            .usd_micros,
        3_000_000
    );
    // Overlay wins over synced upstream price (9 USD/M instead of 1 USD/M).
    assert_eq!(
        live.cost(ProviderKind::OpenAi, "gpt-overlay", &million)
            .usd_micros,
        9_000_000
    );

    // Failed refresh returns error, records last_error, and retains last-good catalog.
    let err = syncer.refresh_now().await.unwrap_err();
    assert!(matches!(err, PriceSyncError::HttpStatus(500)));
    let after_err = live.status();
    assert_eq!(after_err.entry_count, 2);
    assert!(after_err.last_error.as_deref().unwrap().contains("500"));
    assert_eq!(
        live.cost(ProviderKind::Anthropic, "claude-sync-test", &million)
            .usd_micros,
        3_000_000
    );

    // Simulated restart: fresh LivePriceCatalog + syncer preloads disk cache + overlay synchronously.
    let restarted_live = LivePriceCatalog::empty();
    let restarted_syncer = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: None,
            cache_path: Some(cache_path),
            overlay_path: Some(overlay_path),
            refresh_interval: Duration::from_secs(3600),
            retry_interval: Duration::from_secs(60),
            request_timeout: Duration::from_secs(5),
        },
        restarted_live.clone(),
    )
    .unwrap();
    let preloaded = restarted_syncer.preload_from_disk();
    assert_eq!(preloaded.entry_count, 2);
    assert_eq!(preloaded.source_url.as_deref(), Some(url.as_str()));
    assert!(preloaded.fetched_at.is_some());
    assert_eq!(
        restarted_live
            .cost(ProviderKind::Anthropic, "claude-sync-test", &million)
            .usd_micros,
        3_000_000
    );
    assert_eq!(
        restarted_live
            .cost(ProviderKind::OpenAi, "gpt-overlay", &million)
            .usd_micros,
        9_000_000
    );

    // Background loop exits promptly when cancelled.
    let cancel = CancellationToken::new();
    let handle = syncer.spawn_background_loop(cancel.clone());
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("background loop should exit on cancel")
        .unwrap();

    server.abort();
}
