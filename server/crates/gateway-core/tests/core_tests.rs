use std::collections::BTreeMap;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use gateway_core::{
    assert_direct_http_allowed, assert_oauth_track_allowed, redact_secrets, ConfigError,
    DrainController, DrainPhase, GatewayConfig, GuardError, MetricsRegistry, OAuthGuardInput,
    METRIC_NAMES,
};

fn make_jwt(payload_json: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(payload_json);
    let sig = URL_SAFE_NO_PAD.encode("signature-bytes");
    format!("{header}.{payload}.{sig}")
}

#[test]
fn config_defaults_admin_ui_disabled() {
    let cfg = GatewayConfig::default();
    assert!(!cfg.admin_ui_enabled);
    assert_eq!(cfg.bind_addr, "0.0.0.0:8080");
    cfg.validate().expect("default config should validate");

    let from_empty = GatewayConfig::from_toml_str("").expect("empty TOML should parse");
    assert!(!from_empty.admin_ui_enabled);
}

#[test]
fn config_env_overrides_work() {
    let mut cfg = GatewayConfig::default();
    cfg.apply_env_lookup(|k| match k {
        "GATEWAY_BIND_ADDR" => Some("127.0.0.1:9090".to_string()),
        "ADMIN_UI_ENABLED" => Some("true".to_string()),
        "GATEWAY_DRAIN_DELAY_SECS" => Some("7".to_string()),
        "GATEWAY_DRAIN_INFLIGHT_SECS" => Some("15".to_string()),
        "GATEWAY_SHUTDOWN_GRACE_SECS" => Some("25".to_string()),
        "GATEWAY_RETRY_AFTER_SECS" => Some("3".to_string()),
        _ => None,
    })
    .expect("valid env overrides");

    assert_eq!(cfg.bind_addr, "127.0.0.1:9090");
    assert!(cfg.admin_ui_enabled);
    assert_eq!(cfg.drain_delay_secs, 7);
    assert_eq!(cfg.drain_inflight_secs, 15);
    assert_eq!(cfg.shutdown_grace_secs, 25);
    assert_eq!(cfg.retry_after_secs, 3);
    cfg.validate().expect("overridden config should validate");
}

#[test]
fn config_rejects_retired_kimi_and_moonshot() {
    let kimi_toml = r#"
[[upstreams]]
name = "kimi-main"
provider = "kimi"
track = "direct_http"
credential_kind = "api_key"
api_key = "sk-proj-example123456"
"#;
    let err = GatewayConfig::from_toml_str(kimi_toml).expect_err("kimi must be rejected");
    assert!(err.to_string().to_lowercase().contains("retired"));

    let moonshot_json = r#"{
        "upstreams": [{
            "name": "moonshot-main",
            "provider": "moonshot",
            "track": "direct_http",
            "credential_kind": "api_key",
            "api_key": "sk-proj-example123456"
        }]
    }"#;
    let err = GatewayConfig::from_json_str(moonshot_json).expect_err("moonshot must be rejected");
    assert!(err.to_string().to_lowercase().contains("retired"));
}

#[test]
fn config_validates_bidirectional_guard_at_load_time() {
    let oauth_on_direct = r#"
[[upstreams]]
name = "bad-direct-oauth-kind"
provider = "openai"
track = "direct_http"
credential_kind = "oauth"
"#;
    let err = GatewayConfig::from_toml_str(oauth_on_direct)
        .expect_err("oauth credential_kind on direct_http must fail");
    assert!(matches!(
        err,
        ConfigError::GuardViolation {
            source: GuardError::OAuthOnDirectHttp { .. },
            ..
        }
    ));

    let aisg_on_direct = r#"
[[upstreams]]
name = "bad-direct-aisg-token"
provider = "openai"
track = "direct_http"
credential_kind = "api_key"
api_key = "aisg_secret_token_123456"
"#;
    let err = GatewayConfig::from_toml_str(aisg_on_direct)
        .expect_err("aisg_ token on direct_http must fail");
    assert!(matches!(
        err,
        ConfigError::GuardViolation {
            source: GuardError::OAuthOnDirectHttp { .. },
            ..
        }
    ));
    assert!(
        !err.to_string().contains("aisg_secret_token_123456"),
        "error must not leak secret token"
    );

    let api_key_on_oauth = r#"
[[upstreams]]
name = "bad-oauth-apikey-kind"
provider = "anthropic"
track = "oauth_official_sdk_cli"
credential_kind = "api_key"
"#;
    let err = GatewayConfig::from_toml_str(api_key_on_oauth)
        .expect_err("api_key credential_kind on oauth track must fail");
    assert!(matches!(
        err,
        ConfigError::GuardViolation {
            source: GuardError::PaidApiKeyOnOAuthTrack { .. },
            ..
        }
    ));

    let paid_key_on_oauth = r#"
[[upstreams]]
name = "bad-oauth-paid-key"
provider = "openai"
track = "oauth_official_sdk_cli"
credential_kind = "oauth"
api_key = "sk-proj-verysecretvalue999"
"#;
    let err = GatewayConfig::from_toml_str(paid_key_on_oauth)
        .expect_err("sk-proj- key on oauth track must fail");
    assert!(matches!(
        err,
        ConfigError::GuardViolation {
            source: GuardError::PaidApiKeyOnOAuthTrack { .. },
            ..
        }
    ));
    assert!(
        !err.to_string().contains("sk-proj-verysecretvalue999"),
        "error must not leak secret token"
    );
}

#[test]
fn config_accepts_valid_direct_and_oauth_upstreams() {
    let toml_cfg = r#"
[[upstreams]]
name = "openai-api"
provider = "openai"
track = "direct_http"
credential_kind = "api_key"
auth_mode = "api_key"
api_key = "sk-proj-validkey123456789"
base_url = "https://api.openai.com/v1"

[[upstreams]]
name = "local-vllm"
provider = "local_llm"
track = "direct_http"
credential_kind = "local"
auth_mode = "local"
base_url = "http://127.0.0.1:8000/v1"

[[upstreams]]
name = "cf-sso"
provider = "cloudflare_ai_gateway"
track = "direct_http"
credential_kind = "ai_cloud_sso"
auth_mode = "ai_cloud_sso"

[[upstreams]]
name = "gemini-cli"
provider = "gemini"
track = "oauth_official_sdk_cli"
credential_kind = "oauth"
"#;
    let cfg = GatewayConfig::from_toml_str(toml_cfg).expect("valid config should pass");
    assert_eq!(cfg.enabled_upstream_count(), 4);
}

#[test]
fn direct_http_guard_blocks_oauth_variants() {
    let jwt_entra = make_jwt(r#"{"tid":"tenant-1","oid":"obj-1","scp":"api.read"}"#);
    let jwt_openai = make_jwt(r#"{"iss":"https://auth.openai.com","sub":"user-1"}"#);
    let basic_ya29 = format!("Basic {}", STANDARD.encode("user:ya29.a0AfH6SMB_secret"));
    let percent_encoded = "aisg%5Fsecret%5Fvalue";
    let quoted_colon = "Bearer:\"sk-ant-oat01-secret\"";

    let bad_tokens = [
        "aisg_1234567890",
        "ya29.a0ARrdaM_example",
        "1//0gExampleRefreshToken",
        "gho_1234567890abcdef",
        "ghu_1234567890abcdef",
        "ghs_1234567890abcdef",
        "ghr_1234567890abcdef",
        "sk-ant-oat01-secretvalue",
        "sk-ant-ort01-secretvalue",
        jwt_entra.as_str(),
        jwt_openai.as_str(),
        basic_ya29.as_str(),
        percent_encoded,
        quoted_colon,
    ];

    for token in bad_tokens {
        let input = OAuthGuardInput {
            provider: "openai".to_string(),
            auth_mode: Some("api_key".to_string()),
            credential_type: Some("api_key".to_string()),
            api_key: Some(token.to_string()),
            ..Default::default()
        };
        assert!(
            matches!(
                assert_direct_http_allowed(&input),
                Err(GuardError::OAuthOnDirectHttp { .. })
            ),
            "expected direct HTTP guard to block token variant: {token}"
        );
    }

    // URL query param
    let url_input = OAuthGuardInput {
        provider: "gemini".to_string(),
        auth_mode: Some("api_key".to_string()),
        base_url: Some("https://generativelanguage.googleapis.com/v1?access_token=abc".to_string()),
        ..Default::default()
    };
    assert!(assert_direct_http_allowed(&url_input).is_err());

    // Header
    let mut headers = BTreeMap::new();
    headers.insert(
        "Authorization".to_string(),
        "Bearer ya29.secret".to_string(),
    );
    let header_input = OAuthGuardInput {
        provider: "gemini".to_string(),
        auth_mode: Some("api_key".to_string()),
        headers,
        ..Default::default()
    };
    assert!(assert_direct_http_allowed(&header_input).is_err());

    // Non-allowlisted auth_mode
    let mode_input = OAuthGuardInput {
        provider: "openai".to_string(),
        auth_mode: Some("oauth".to_string()),
        ..Default::default()
    };
    assert!(assert_direct_http_allowed(&mode_input).is_err());

    // Retired provider
    let kimi_input = OAuthGuardInput {
        provider: "kimi-k2".to_string(),
        auth_mode: Some("api_key".to_string()),
        ..Default::default()
    };
    assert!(matches!(
        assert_direct_http_allowed(&kimi_input),
        Err(GuardError::RetiredProvider { .. })
    ));
}

#[test]
fn oauth_track_guard_blocks_paid_api_keys() {
    let basic_sk = format!("Basic {}", STANDARD.encode("key:sk-proj-secret123456"));
    let percent_xai = "xai%2Dsecretkey123456";

    let bad_keys = [
        "sk-proj-1234567890abcdef",
        "sk-ant-api03-1234567890abcdef",
        "AIzaSyDummyKeyForTesting123",
        "xai-1234567890abcdef",
        basic_sk.as_str(),
        percent_xai,
    ];

    for key in bad_keys {
        let input = OAuthGuardInput {
            provider: "openai".to_string(),
            credential_type: Some("oauth".to_string()),
            api_key: Some(key.to_string()),
            ..Default::default()
        };
        assert!(
            matches!(
                assert_oauth_track_allowed(&input),
                Err(GuardError::PaidApiKeyOnOAuthTrack { .. })
            ),
            "expected OAuth track guard to block paid key: {key}"
        );
    }

    let api_key_type = OAuthGuardInput {
        provider: "anthropic".to_string(),
        credential_type: Some("api_key".to_string()),
        ..Default::default()
    };
    assert!(matches!(
        assert_oauth_track_allowed(&api_key_type),
        Err(GuardError::PaidApiKeyOnOAuthTrack { .. })
    ));

    let valid_oauth = OAuthGuardInput {
        provider: "gemini".to_string(),
        credential_type: Some("oauth".to_string()),
        api_key: Some("ya29.valid_oauth_token".to_string()),
        ..Default::default()
    };
    assert!(assert_oauth_track_allowed(&valid_oauth).is_ok());
}

#[test]
fn redact_secrets_scrubs_tokens_and_headers() {
    let raw = "Authorization: Bearer aisg_supersecret https://user:pass@example.com/v1?key=AIzaSy1234567890 sk-proj-abcdef1234";
    let redacted = redact_secrets(raw, &["custom_secret_xyz"]);
    assert!(!redacted.contains("aisg_supersecret"));
    assert!(!redacted.contains("user:pass"));
    assert!(!redacted.contains("AIzaSy1234567890"));
    assert!(!redacted.contains("sk-proj-abcdef1234"));
    assert!(redacted.contains("[REDACTED]"));
}

#[tokio::test]
async fn drain_controller_waits_for_inflight_then_stops() {
    let drain = DrainController::new(Duration::from_millis(20), Duration::from_secs(2), 5);
    assert_eq!(drain.phase(), DrainPhase::Serving);
    assert!(drain.is_ready());
    assert!(drain.is_alive());

    let guard = drain.acquire();
    assert_eq!(drain.inflight_count(), 1);

    let drain_clone = drain.clone();
    let task = tokio::spawn(async move { drain_clone.run_graceful_drain().await });

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(drain.phase(), DrainPhase::DrainingInflight);
    assert!(!drain.is_ready());
    assert!(drain.is_alive());

    drop(guard);
    let drained_cleanly = task.await.expect("drain task panicked");
    assert!(drained_cleanly);
    assert_eq!(drain.phase(), DrainPhase::Stopped);
    assert!(!drain.is_alive());
}

#[tokio::test]
async fn drain_controller_times_out_when_inflight_stuck() {
    let drain = DrainController::new(Duration::from_millis(10), Duration::from_millis(40), 5);
    let _stuck_guard = drain.acquire();

    let drained_cleanly = drain.run_graceful_drain().await;
    assert!(!drained_cleanly);
    assert_eq!(drain.phase(), DrainPhase::Stopped);
    assert_eq!(drain.inflight_count(), 1);
}

#[test]
fn metrics_registry_exports_all_declared_metric_names() {
    let drain = DrainController::new(Duration::from_secs(1), Duration::from_secs(1), 5);
    let registry = MetricsRegistry::new();
    registry.set_upstreams_configured(3);
    registry.record_request("GET", "/healthz", 200, Duration::from_millis(12));
    registry.record_guard_rejection("direct_http", "oauth_token");

    let rendered = registry.render_prometheus(&drain);
    for name in METRIC_NAMES {
        assert!(
            rendered.contains(&format!("# HELP {name} ")),
            "missing HELP for {name}"
        );
        assert!(
            rendered.contains(&format!("# TYPE {name} ")),
            "missing TYPE for {name}"
        );
        assert!(rendered.contains(name), "missing metric series for {name}");
    }
}
