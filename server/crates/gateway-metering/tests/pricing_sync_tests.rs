//! Integration tests for `PriceCatalogSyncer`: disk cache, overlay precedence, and failure retention.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use gateway_core::{ProviderKind, RequestAttribution, Track};
use gateway_metering::{
    redact_source_url, validate_pricing_source_url, AppPolicy, Attribution, Caps, CircuitBreaker,
    InMemoryMeteringStore, LivePriceCatalog, Meter, Modality, PriceCatalog, PriceCatalogSyncer,
    PriceSyncConfig, PriceSyncError, RunawayLimits, TurnReport, TurnRequest, Usage,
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
                allow_local_url_for_tests: true,
                ..PriceSyncConfig::default()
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
            ..PriceSyncConfig::default()
        },
        restarted_live.clone(),
    )
    .unwrap();
    let preloaded = restarted_syncer.preload_from_disk().unwrap();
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

#[test]
fn url_validation_rejects_http_userinfo_and_private_hosts_and_redacts_query() {
    assert!(validate_pricing_source_url("https://example.invalid/prices.json", false).is_ok());
    assert!(validate_pricing_source_url("http://example.invalid/prices.json", false).is_err());
    assert!(
        validate_pricing_source_url("https://user:pass@example.invalid/p.json", false).is_err()
    );
    assert!(validate_pricing_source_url("https://token@example.invalid/p.json", false).is_err());
    assert!(validate_pricing_source_url("https://127.0.0.1/prices.json", false).is_err());
    assert!(
        validate_pricing_source_url("https://169.254.169.254/latest/meta-data", false).is_err()
    );
    assert!(validate_pricing_source_url("https://169.254.169.254/latest/meta-data", true).is_err());
    assert!(PriceSyncConfig::from_lookup(|k| {
        (k == ENV_PRICING_SOURCE_URL).then(|| "http://example.invalid/prices.json".to_string())
    })
    .is_err());

    assert_eq!(
        redact_source_url("https://user:secret@example.invalid/catalog.json?api_key=abc#frag"),
        "https://example.invalid/catalog.json"
    );
}

#[tokio::test]
async fn empty_and_shrinking_catalogs_are_rejected_and_preserve_last_good() {
    let dir = TempDir::new().unwrap();
    let cache_path = dir.path().join("pricing-cache.json");

    // Build a 12-model catalog for the initial good response.
    let mut big_map = serde_json::Map::new();
    for i in 0..12 {
        big_map.insert(
            format!("claude-model-{i}"),
            serde_json::json!({
                "litellm_provider": "anthropic",
                "input_cost_per_token": 0.000003,
                "output_cost_per_token": 0.000015
            }),
        );
    }
    let big_json = serde_json::to_string(&big_map).unwrap();
    let tiny_json = r#"{
        "claude-model-0": {
            "litellm_provider": "anthropic",
            "input_cost_per_token": 0.000003
        }
    }"#
    .to_string();

    let (url, server) = spawn_mock_http(move |seq| match seq {
        0 => (200, big_json.clone()),
        1 => (200, "{}".to_string()),
        _ => (200, tiny_json.clone()),
    })
    .await;

    let live = LivePriceCatalog::empty();
    let syncer = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: Some(url),
            cache_path: Some(cache_path.clone()),
            allow_local_url_for_tests: true,
            ..PriceSyncConfig::default()
        },
        live.clone(),
    )
    .unwrap();

    let ok = syncer.refresh_now().await.unwrap();
    assert_eq!(ok.entry_count, 12);
    let cache_before = std::fs::read_to_string(&cache_path).unwrap();

    // Empty `{}` response must be rejected without wiping catalog or overwriting cache.
    let err = syncer.refresh_now().await.unwrap_err();
    assert!(matches!(err, PriceSyncError::Rejected(_)));
    assert_eq!(live.status().entry_count, 12);
    assert_eq!(std::fs::read_to_string(&cache_path).unwrap(), cache_before);

    // Shrinking from 12 -> 1 must be rejected without wiping catalog or overwriting cache.
    let err = syncer.refresh_now().await.unwrap_err();
    assert!(matches!(err, PriceSyncError::Rejected(_)));
    assert_eq!(live.status().entry_count, 12);
    assert_eq!(std::fs::read_to_string(&cache_path).unwrap(), cache_before);

    server.abort();
}

#[tokio::test]
async fn response_size_cap_rejects_oversized_catalog() {
    let oversized = format!(
        "{{\"claude-huge\": {{\"litellm_provider\": \"anthropic\", \"input_cost_per_token\": 0.000003, \"pad\": \"{}\"}}}}",
        "a".repeat(2048)
    );
    let (url, server) = spawn_mock_http(move |_| (200, oversized.clone())).await;

    let live = LivePriceCatalog::empty();
    let syncer = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: Some(url),
            max_response_bytes: 512,
            allow_local_url_for_tests: true,
            ..PriceSyncConfig::default()
        },
        live.clone(),
    )
    .unwrap();

    let err = syncer.refresh_now().await.unwrap_err();
    assert!(matches!(
        err,
        PriceSyncError::ResponseTooLarge { max_bytes: 512 }
    ));
    assert_eq!(live.status().entry_count, 0);

    server.abort();
}

#[tokio::test]
async fn single_flight_and_manual_cooldown_prevent_concurrent_races() {
    let body = r#"{
        "claude-single-flight": {
            "litellm_provider": "anthropic",
            "input_cost_per_token": 0.000003
        }
    }"#
    .to_string();
    let (url, server) = spawn_mock_http(move |_| (200, body.clone())).await;

    let live = LivePriceCatalog::empty();
    let syncer = Arc::new(
        PriceCatalogSyncer::new(
            PriceSyncConfig {
                source_url: Some(url),
                manual_refresh_cooldown: Duration::from_secs(30),
                allow_local_url_for_tests: true,
                ..PriceSyncConfig::default()
            },
            live,
        )
        .unwrap(),
    );

    let s1 = Arc::clone(&syncer);
    let s2 = Arc::clone(&syncer);
    let (r1, r2) = tokio::join!(s1.refresh_manual(), s2.refresh_manual());
    let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    let cooldown_count = usize::from(matches!(r1, Err(PriceSyncError::Cooldown { .. })))
        + usize::from(matches!(r2, Err(PriceSyncError::Cooldown { .. })));
    assert_eq!(ok_count, 1);
    assert_eq!(cooldown_count, 1);

    server.abort();
}

#[test]
fn invalid_configured_overlay_fails_startup_preload() {
    let dir = TempDir::new().unwrap();
    let bad_overlay = dir.path().join("broken.toml");
    std::fs::write(&bad_overlay, "not valid toml = = =").unwrap();

    let live = LivePriceCatalog::empty();
    let syncer = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: None,
            overlay_path: Some(bad_overlay),
            ..PriceSyncConfig::default()
        },
        live,
    )
    .unwrap();

    assert!(syncer.preload_from_disk().is_err());
}

#[tokio::test]
async fn cache_source_url_mismatch_forces_immediate_refresh() {
    let dir = TempDir::new().unwrap();
    let cache_path = dir.path().join("pricing-cache.json");

    let body_v1 = r#"{
        "claude-old": {
            "litellm_provider": "anthropic",
            "input_cost_per_token": 0.000003
        }
    }"#
    .to_string();
    let body_v2 = r#"{
        "claude-new": {
            "litellm_provider": "anthropic",
            "input_cost_per_token": 0.000004
        }
    }"#
    .to_string();

    let (url1, server1) = spawn_mock_http(move |_| (200, body_v1.clone())).await;
    let (url2, server2) = spawn_mock_http(move |_| (200, body_v2.clone())).await;

    // Populate cache from url1.
    let syncer1 = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: Some(url1),
            cache_path: Some(cache_path.clone()),
            refresh_interval: Duration::from_secs(86_400),
            allow_local_url_for_tests: true,
            ..PriceSyncConfig::default()
        },
        LivePriceCatalog::empty(),
    )
    .unwrap();
    syncer1.refresh_now().await.unwrap();

    // Restart pointing at url2 with the same cache file.
    let live2 = LivePriceCatalog::empty();
    let syncer2 = Arc::new(
        PriceCatalogSyncer::new(
            PriceSyncConfig {
                source_url: Some(url2),
                cache_path: Some(cache_path),
                refresh_interval: Duration::from_secs(86_400),
                allow_local_url_for_tests: true,
                ..PriceSyncConfig::default()
            },
            live2.clone(),
        )
        .unwrap(),
    );
    let preloaded = syncer2.preload_from_disk().unwrap();
    // Cached entries stay active, but fetched_at is cleared so status is stale and loop refreshes immediately.
    assert_eq!(preloaded.entry_count, 1);
    assert!(preloaded.stale);
    assert!(preloaded.fetched_at.is_none());

    let cancel = CancellationToken::new();
    let handle = syncer2.spawn_background_loop(cancel.clone());
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !live2.status().stale
                && live2
                    .cost(
                        ProviderKind::Anthropic,
                        "claude-new",
                        &Usage {
                            input_tokens: 1_000_000,
                            ..Usage::default()
                        },
                    )
                    .unpriced
                    .is_none()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("cache source mismatch should trigger immediate refresh");
    cancel.cancel();
    handle.await.unwrap();

    server1.abort();
    server2.abort();
}

#[tokio::test]
async fn usd_capped_meter_admits_and_covers_tts_and_local_providers() {
    let sample = r#"{
        "tts-1": {
            "litellm_provider": "openai",
            "input_cost_per_character": 0.000015
        }
    }"#;
    let catalog = PriceCatalog::empty().overlay_litellm_json(sample).unwrap();
    let store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(store.clone(), RunawayLimits::default());
    let meter = Meter::new(catalog, store, breaker);

    let policy = AppPolicy {
        allowed_models: vec!["*".to_string()],
        daily: Caps {
            usd_micros: Some(1_000_000),
            tokens: None,
        },
        ..AppPolicy::default()
    };
    let headers =
        RequestAttribution::from_raw_headers("voice-app", None, None, None, None).unwrap();
    let now = Utc::now();

    // TTS admission with tts_characters followed by cover() with audio_output_ms.
    let mut tts_turn = meter
        .admit(
            TurnRequest {
                attribution: Attribution::new(
                    headers.clone(),
                    ProviderKind::OpenAi,
                    "tts-1",
                    Modality::Tts,
                    Track::DirectHttp,
                ),
                estimate: Usage {
                    tts_characters: 100,
                    ..Usage::default()
                },
                fingerprint: None,
            },
            &policy,
            now,
        )
        .await
        .unwrap();
    tts_turn
        .cover(
            &Usage {
                tts_characters: 100,
                audio_output_ms: 4_500,
                ..Usage::default()
            },
            now,
        )
        .await
        .unwrap();
    tts_turn
        .settle(
            TurnReport::answered(Usage {
                tts_characters: 100,
                audio_output_ms: 4_500,
                ..Usage::default()
            }),
            now,
        )
        .await
        .unwrap();

    // Self-hosted local_llm and basalt admit and settle at zero cost under USD cap.
    for provider in [ProviderKind::LocalLlm, ProviderKind::Basalt] {
        let turn = meter
            .admit(
                TurnRequest {
                    attribution: Attribution::new(
                        headers.clone(),
                        provider,
                        "local-model-v1",
                        Modality::Text,
                        Track::DirectHttp,
                    ),
                    estimate: Usage {
                        input_tokens: 5_000,
                        output_tokens: 1_000,
                        ..Usage::default()
                    },
                    fingerprint: None,
                },
                &policy,
                now,
            )
            .await
            .unwrap();
        turn.settle(
            TurnReport::answered(Usage {
                input_tokens: 5_000,
                output_tokens: 1_000,
                ..Usage::default()
            }),
            now,
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn shrink_guard_ignores_overlay_entries_and_source_url_switch() {
    let dir = TempDir::new().unwrap();
    let cache_path = dir.path().join("prices-cache.json");
    let overlay_path = dir.path().join("overlay.toml");

    // 12 overlay models (> SHRINK_GUARD_MIN_PREV_ENTRIES = 10) while upstream only has 4 models.
    let mut overlay_toml = String::new();
    for i in 0..12 {
        overlay_toml.push_str(&format!(
            "[[prices]]\nprovider = \"openai\"\nmodels = [\"overlay-model-{i}\"]\nrates = [{{ unit = \"input_token\", usd_micros = 1000, per = 1000000 }}]\n\n"
        ));
    }
    std::fs::write(&overlay_path, overlay_toml).unwrap();

    // Upstream A has 12 models; Upstream B has 3 models (< 50% of 12).
    let mut map_a = serde_json::Map::new();
    for i in 0..12 {
        map_a.insert(
            format!("gpt-a-{i}"),
            serde_json::json!({
                "litellm_provider": "openai",
                "input_cost_per_token": 0.000001
            }),
        );
    }
    let body_a = serde_json::Value::Object(map_a).to_string();

    let mut map_b = serde_json::Map::new();
    for i in 0..3 {
        map_b.insert(
            format!("gpt-b-{i}"),
            serde_json::json!({
                "litellm_provider": "openai",
                "input_cost_per_token": 0.000002
            }),
        );
    }
    let body_b = serde_json::Value::Object(map_b).to_string();

    let (url_a, server_a) = spawn_mock_http(move |_| (200, body_a.clone())).await;
    let (url_b, server_b) = spawn_mock_http(move |_| (200, body_b.clone())).await;

    // Step 1: Sync from URL B with 12-entry overlay preloaded (total 15 entries).
    // Must succeed both on cold start and on repeat sync (raw upstream is 3, not 15).
    let live_b = LivePriceCatalog::empty();
    let syncer_b = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: Some(url_b.clone()),
            cache_path: Some(cache_path.clone()),
            overlay_path: Some(overlay_path.clone()),
            allow_local_url_for_tests: true,
            manual_refresh_cooldown: Duration::ZERO,
            ..PriceSyncConfig::default()
        },
        live_b.clone(),
    )
    .unwrap();
    syncer_b.preload_from_disk().unwrap();
    assert_eq!(live_b.status().entry_count, 12);
    let first = syncer_b.refresh_now().await.unwrap();
    assert_eq!(first.entry_count, 15);
    let second = syncer_b.refresh_now().await.unwrap();
    assert_eq!(second.entry_count, 15);

    // Step 2: Populate cache from URL A (12 entries), then switch source_url to URL B (3 entries).
    let live_a = LivePriceCatalog::empty();
    let syncer_a = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: Some(url_a.clone()),
            cache_path: Some(cache_path.clone()),
            allow_local_url_for_tests: true,
            manual_refresh_cooldown: Duration::ZERO,
            ..PriceSyncConfig::default()
        },
        live_a,
    )
    .unwrap();
    assert_eq!(syncer_a.refresh_now().await.unwrap().entry_count, 12);

    // Restart pointing at URL B with URL A's 12-entry cache on disk: switch must NOT be blocked
    // by the >50% shrink guard.
    let live_switch = LivePriceCatalog::empty();
    let syncer_switch = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: Some(url_b),
            cache_path: Some(cache_path),
            allow_local_url_for_tests: true,
            manual_refresh_cooldown: Duration::ZERO,
            ..PriceSyncConfig::default()
        },
        live_switch,
    )
    .unwrap();
    let preloaded = syncer_switch.preload_from_disk().unwrap();
    assert!(preloaded.fetched_at.is_none());
    let switched = syncer_switch.refresh_now().await.unwrap();
    assert_eq!(switched.entry_count, 3);

    server_a.abort();
    server_b.abort();
}

#[tokio::test]
async fn fetch_error_redacts_query_string_from_error_message() {
    // Unreachable localhost port with a secret query token in source_url.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let secret_url = format!("http://127.0.0.1:{port}/prices.json?token=super-secret-query-token");
    let live = LivePriceCatalog::empty();
    let syncer = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: Some(secret_url),
            allow_local_url_for_tests: true,
            request_timeout: Duration::from_secs(2),
            ..PriceSyncConfig::default()
        },
        live,
    )
    .unwrap();

    let err = syncer.refresh_now().await.unwrap_err();
    let rendered = err.to_string();
    assert!(
        !rendered.contains("super-secret-query-token"),
        "reqwest error leaked query string: {rendered}"
    );
}

#[tokio::test]
async fn turn_pins_price_catalog_snapshot_across_live_refresh() {
    let v1 = PriceCatalog::empty()
        .overlay_litellm_json(
            r#"{
                "gpt-pin-test": {
                    "litellm_provider": "openai",
                    "input_cost_per_token": 0.000001
                }
            }"#,
        )
        .unwrap();
    let v2 = PriceCatalog::empty()
        .overlay_litellm_json(
            r#"{
                "gpt-pin-test": {
                    "litellm_provider": "openai",
                    "input_cost_per_token": 0.000010
                }
            }"#,
        )
        .unwrap();

    let live = LivePriceCatalog::new(v1);
    let store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(store.clone(), RunawayLimits::default());
    let meter = Meter::with_live_prices(live.clone(), store.clone(), breaker);

    let policy = AppPolicy {
        allowed_models: vec!["*".to_string()],
        daily: Caps {
            usd_micros: Some(1_000_000),
            tokens: None,
        },
        ..AppPolicy::default()
    };
    let headers = RequestAttribution::from_raw_headers("pin-app", None, None, None, None).unwrap();
    let now = Utc::now();

    let mut turn = meter
        .admit(
            TurnRequest {
                attribution: Attribution::new(
                    headers.clone(),
                    ProviderKind::OpenAi,
                    "gpt-pin-test",
                    Modality::Text,
                    Track::DirectHttp,
                ),
                estimate: Usage {
                    input_tokens: 1_000_000,
                    ..Usage::default()
                },
                fingerprint: None,
            },
            &policy,
            now,
        )
        .await
        .unwrap();

    // Swap live catalog to 10x price while the turn is in flight.
    live.replace(v2, None, Some(now), None);

    // Existing turn must stay pinned to v1 ($1.00 = 1_000_000 micros), NOT fail daily cap at $10.
    turn.cover(
        &Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        },
        now,
    )
    .await
    .unwrap();
    turn.settle(
        TurnReport::answered(Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        }),
        now,
    )
    .await
    .unwrap();

    // Next turn sees v2 ($10.00 > $1.00 daily cap) and is refused.
    let next = meter
        .admit(
            TurnRequest {
                attribution: Attribution::new(
                    headers,
                    ProviderKind::OpenAi,
                    "gpt-pin-test",
                    Modality::Text,
                    Track::DirectHttp,
                ),
                estimate: Usage {
                    input_tokens: 1_000_000,
                    ..Usage::default()
                },
                fingerprint: None,
            },
            &policy,
            now,
        )
        .await;
    assert!(next.is_err());
}

#[tokio::test]
async fn broken_overlay_does_not_overwrite_disk_cache_and_query_change_forces_refresh() {
    let dir = TempDir::new().unwrap();
    let cache_path = dir.path().join("prices-cache.json");
    let overlay_path = dir.path().join("overlay.json");

    std::fs::write(
        &overlay_path,
        r#"{"prices": [{"provider": "openai", "models": ["overlay-ok"], "rates": [{"unit": "input_token", "usd_micros": 1000, "per": 1000000}]}]}"#,
    )
    .unwrap();

    let body_v1 = r#"{"gpt-v1": {"litellm_provider": "openai", "input_cost_per_token": 0.000001}}"#;
    let body_v2 = r#"{"gpt-v2": {"litellm_provider": "openai", "input_cost_per_token": 0.000002}}"#;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = Arc::clone(&calls);
    let (base_url, server) = spawn_mock_http(move |_| {
        let n = calls_bg.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            (200, body_v1.to_string())
        } else {
            (200, body_v2.to_string())
        }
    })
    .await;

    let url_q1 = format!("{base_url}?channel=v1&token=secret-q1");
    let live = LivePriceCatalog::empty();
    let syncer = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: Some(url_q1),
            cache_path: Some(cache_path.clone()),
            overlay_path: Some(overlay_path.clone()),
            allow_local_url_for_tests: true,
            manual_refresh_cooldown: Duration::ZERO,
            ..PriceSyncConfig::default()
        },
        live,
    )
    .unwrap();
    syncer.refresh_now().await.unwrap();
    let cache_before = std::fs::read_to_string(&cache_path).unwrap();
    assert!(cache_before.contains("gpt-v1"));
    assert!(!cache_before.contains("secret-q1"));

    // Corrupt overlay to empty JSON `{}`: refresh must fail AND leave disk cache untouched (still gpt-v1).
    std::fs::write(&overlay_path, "{}").unwrap();
    let err = syncer.refresh_now().await.unwrap_err();
    assert!(matches!(err, PriceSyncError::Overlay(_)));
    let cache_after = std::fs::read_to_string(&cache_path).unwrap();
    assert_eq!(cache_before, cache_after);

    // Fix overlay, change ONLY the query string in source_url, and preload from disk:
    // source_url_sha256 mismatch must clear fetched_at to force immediate refresh.
    std::fs::write(
        &overlay_path,
        r#"{"prices": [{"provider": "openai", "models": ["overlay-ok"], "rates": [{"unit": "input_token", "usd_micros": 1000, "per": 1000000}]}]}"#,
    )
    .unwrap();
    let url_q2 = format!("{base_url}?channel=v2&token=secret-q2");
    let live2 = LivePriceCatalog::empty();
    let syncer2 = PriceCatalogSyncer::new(
        PriceSyncConfig {
            source_url: Some(url_q2),
            cache_path: Some(cache_path),
            overlay_path: Some(overlay_path),
            allow_local_url_for_tests: true,
            manual_refresh_cooldown: Duration::ZERO,
            ..PriceSyncConfig::default()
        },
        live2,
    )
    .unwrap();
    let preloaded = syncer2.preload_from_disk().unwrap();
    assert!(
        preloaded.fetched_at.is_none(),
        "query-only source_url change must invalidate cache freshness"
    );

    server.abort();
}
