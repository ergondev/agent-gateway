use std::collections::BTreeMap;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use gateway_core::{
    assert_direct_http_allowed, assert_oauth_track_allowed, contains_foreign_oauth_credential,
    contains_oauth_credential, is_oauth_host, is_oauth_token_value, looks_like_paid_api_key,
    redact_secrets, ConfigError, DrainController, DrainPhase, GatewayConfig, GuardError,
    MetricsRegistry, OAuthGuardInput, METRIC_NAMES,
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
    let percent_xai = "xai%2DSecretKey1234567890AbCdEf";

    let bad_keys = [
        "sk-proj-1234567890abcdef",
        "sk-ant-api03-1234567890abcdef",
        "AIzaSyDummyKeyForTesting123456789012345",
        "xai-SecretKey1234567890AbCdEf",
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

#[test]
fn h1_metrics_collapses_unknown_http_methods_to_other() {
    let drain = DrainController::new(Duration::from_secs(1), Duration::from_secs(1), 5);
    let registry = MetricsRegistry::new();
    registry.record_request("FOOBAR", "/healthz", 405, Duration::from_millis(1));
    registry.record_request("INVENTED_METHOD", "/healthz", 405, Duration::from_millis(1));
    registry.record_request("GET", "/healthz", 200, Duration::from_millis(1));

    let rendered = registry.render_prometheus(&drain);
    assert!(!rendered.contains("FOOBAR"));
    assert!(!rendered.contains("INVENTED_METHOD"));
    assert!(rendered.contains("method=\"OTHER\""));
    assert!(rendered.contains("method=\"GET\""));
}

#[test]
fn an_opaque_oauth_token_can_start_like_an_underscore_key() {
    let on_oauth_track = |key: &str| {
        assert_oauth_track_allowed(&OAuthGuardInput {
            provider: "anthropic".to_string(),
            credential_type: Some("oauth".to_string()),
            api_key: Some(key.to_string()),
            ..Default::default()
        })
    };
    let hex = "0123456789abcdef".repeat(3);
    for token in [
        "sk_Q9opaque",
        "sK_Q9opaque",
        "SK_vT7-x2Lq_9aBcDeFgHiJkLmNoPqRsTuVwXyZ01234",
        "sk_Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFy",
        &format!("sk_{}", &hex[..31]),
    ] {
        assert!(!looks_like_paid_api_key(Some(token)), "{token}");
        assert!(on_oauth_track(token).is_ok(), "{token}");
    }
    for key in [
        "sk_live_1234567890abcdef",
        "sk_test_1234567890abcdef",
        "sk_car_1234567890abcdef",
        &format!("sk_{hex}"),
        &format!("Bearer sk_{hex}"),
        &format!("sk%5F{hex}"),
        "sk%5Flive%5F1234567890abcdef",
    ] {
        assert!(on_oauth_track(key).is_err(), "{key}");
    }
}

#[test]
fn an_opaque_oauth_token_can_start_like_a_dash_key() {
    let on_oauth_track = |key: &str| {
        assert_oauth_track_allowed(&OAuthGuardInput {
            provider: "anthropic".to_string(),
            credential_type: Some("oauth".to_string()),
            api_key: Some(key.to_string()),
            ..Default::default()
        })
    };
    // 32 random bytes in base64url, without the first characters.
    let random = "vT7x2Lq9aBcDeFgHiJkLmNoPqRsTuVwXyZ-012_4";
    let upper_hex = "0123456789ABCDEF".repeat(2);
    for token in [
        &format!("SK-{random}"),
        &format!("Sk-{random}"),
        &format!("sK-{random}"),
        &format!("sk-{random}"),
        &format!("Bearer SK-{random}"),
        // Without any other sign, and in another letter case than the keys have.
        &format!("sk-{}", random.replace(['-', '_'], "x")),
        &format!("SK-{}", upper_hex.to_lowercase()),
        &format!("sk-{upper_hex}"),
    ] {
        assert!(!looks_like_paid_api_key(Some(token)), "{token}");
        assert!(on_oauth_track(token).is_ok(), "{token}");
    }
    let hex = "0123456789abcdef".repeat(2);
    let mixed = "aB3".repeat(16);
    // In two parts, so that no secret scanner takes this file for a leak.
    let openai_mark = ["T3Blbk", "FJ"].concat();
    for key in [
        "sk-proj-aB_3-x",
        "SK-PROJ-aB_3-x",
        "sk-ant-api03-aB_3-x",
        "sk-ant-admin01-aB_3-x",
        "sk-ant-future-aB_3-x",
        "sk-or-v1-0123",
        "sk-or-v2-0123",
        "sk-svcacct-aB_3-x",
        "sk-admin-aB_3-x",
        &format!("sk-{hex}"),
        &format!("sk-{mixed}"),
        &format!("Bearer sk-{mixed}"),
        &format!("sk%2D{hex}"),
        &format!("sk-my-team-aB3{openai_mark}aB3"),
    ] {
        assert!(on_oauth_track(key).is_err(), "{key}");
    }
}

#[test]
fn ordinary_identifiers_starting_like_vendor_keys_are_allowed() {
    let on_oauth_track = |value: &str| {
        assert_oauth_track_allowed(&OAuthGuardInput {
            provider: "openai".to_string(),
            credential_type: Some("oauth".to_string()),
            api_key: Some(value.to_string()),
            ..Default::default()
        })
    };

    for allowed in [
        "aizawa@example.com",
        "Aizawa@example.com",
        "akiane@example.com",
        "AKIAne@example.com",
        "xai-ops@example.com",
        "xai-ops-team@example.com",
        "xai-engineering@example.com",
        "xai-engineering2@example.com",
        "xai-operations01@example.com",
        "xai-marketing2026@example.com",
        "xai-prod2026team@example.com",
        "xai-service-account@example.com",
        "xai-infrastructureteam@example.com",
        "sk-team@example.com",
        "AIzaShortKey",
        "AKIA1234567890",
        "AKIAiosfodnn7example",
        "xai-short123",
        "xai-",
    ] {
        assert!(!looks_like_paid_api_key(Some(allowed)), "{allowed}");
        assert!(on_oauth_track(allowed).is_ok(), "{allowed}");
    }

    let google_key = "AIzaSyDummyKeyForTesting123456789012345";
    let aws_key = "AKIAIOSFODNN7EXAMPLE";
    let xai_key_mixed = "xai-AbCdEf1234567890GhIj";
    let xai_key_long = "xai-AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEf";
    let xai_key_realistic = format!("xai-{}", "aB3dE6fG9hI2jK5l".repeat(5));
    let xai_key_underscore = format!("xai-{}_aB3dE6fG9hI2jK5l", "aB3dE6fG9hI2jK5_".repeat(4));
    let xai_token_prefix = format!("xai-token-{}", "aB3dE6fG9hI2jK5l".repeat(5));
    let xai_pct = "xai%2DSecretKey1234567890AbCdEf";
    let xai_underscore_basic = format!(
        "Basic {}",
        STANDARD.encode(format!("u:{xai_key_underscore}"))
    );
    let xai_underscore_b64 = STANDARD.encode(&xai_key_underscore);
    let xai_underscore_pct = xai_key_underscore.replace('-', "%2D");

    let mut blocked_values = vec![
        google_key.to_string(),
        format!("Bearer {google_key}"),
        format!(r#"{{"token":"{google_key}"}}"#),
        format!("AIzaSy{}1234567890_-abcde", "A".repeat(16)),
        aws_key.to_string(),
        format!("Bearer {aws_key}"),
        format!(r#"{{"id":"{aws_key}"}}"#),
        xai_key_mixed.to_string(),
        format!("Bearer {xai_key_mixed}"),
        xai_key_long.to_string(),
        xai_key_realistic.clone(),
        format!(r#"{{"key":"{xai_key_realistic}"}}"#),
        xai_key_underscore.clone(),
        format!("Bearer {xai_key_underscore}"),
        format!(r#""{xai_key_underscore}""#),
        format!(r#"{{"key":"{xai_key_underscore}"}}"#),
        xai_underscore_pct.clone(),
        xai_underscore_b64,
        xai_underscore_basic,
        xai_token_prefix.clone(),
        format!("Bearer {xai_token_prefix}"),
        xai_pct.to_string(),
    ];
    // Trailing punctuation must not hide a valid key.
    for key in [google_key, aws_key, xai_key_underscore.as_str()] {
        for suffix in [".", ".json", "-", "_"] {
            blocked_values.push(format!("{key}{suffix}"));
            blocked_values.push(format!("Bearer {key}{suffix}"));
        }
    }
    for val in blocked_values.drain(..) {
        assert!(on_oauth_track(&val).is_err(), "expected blocked: {val}");
    }

    // URL query / path / fragment contexts must remain blocked.
    for url in [
        format!("https://example.com/v1?token={google_key}"),
        format!("https://example.com/{aws_key}/call"),
        format!("https://example.com/v1#{xai_key_mixed}"),
        format!("https://example.com/v1?k={xai_key_underscore}"),
        format!("https://example.com/v1?p={xai_pct}"),
    ] {
        let input = OAuthGuardInput {
            provider: "openai".to_string(),
            credential_type: Some("oauth".to_string()),
            base_url: Some(url.clone()),
            ..Default::default()
        };
        assert!(
            assert_oauth_track_allowed(&input).is_err(),
            "expected URL blocked: {url}"
        );
    }

    // HTTP header context must remain blocked.
    for key in [
        google_key,
        aws_key,
        xai_key_mixed,
        xai_key_underscore.as_str(),
        xai_pct,
    ] {
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), format!("Bearer {key}"));
        let input = OAuthGuardInput {
            provider: "openai".to_string(),
            credential_type: Some("oauth".to_string()),
            headers,
            ..Default::default()
        };
        assert!(
            assert_oauth_track_allowed(&input).is_err(),
            "expected header blocked: {key}"
        );
    }
}

#[test]
fn h2_oauth_track_blocks_paid_keys_modes_headers_and_url_leaks() {
    let paid_keys = [
        "sk-svcacct-1234567890abcdef",
        "sk-admin-1234567890abcdef",
        "sk-legacy1234567890abcdef",
        "sk-ant-admin01-1234567890",
        "sk-or-v1-1234567890abcdef",
        "sk_live_1234567890abcdef",
        "AKIAIOSFODNN7EXAMPLE",
    ];
    for key in paid_keys {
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
            "expected Track B to reject paid key: {key}"
        );
    }

    // Explicit Anthropic OAuth tokens remain allowed on Track B
    for oauth_tok in ["sk-ant-oat01-validtoken", "sk-ant-ort01-validtoken"] {
        let input = OAuthGuardInput {
            provider: "anthropic".to_string(),
            credential_type: Some("oauth".to_string()),
            api_key: Some(oauth_tok.to_string()),
            ..Default::default()
        };
        assert!(
            assert_oauth_track_allowed(&input).is_ok(),
            "expected Track B to allow OAuth token: {oauth_tok}"
        );
    }

    // Non-allowlisted modes rejected
    for bad_mode in ["apiKey", "api-key", "apikey", "api_key", "bogus"] {
        let input = OAuthGuardInput {
            provider: "openai".to_string(),
            auth_mode: Some(bad_mode.to_string()),
            ..Default::default()
        };
        assert!(
            assert_oauth_track_allowed(&input).is_err(),
            "expected Track B to reject mode: {bad_mode}"
        );
    }

    // API-key headers rejected by name regardless of opaque value
    for hdr in [
        "x-api-key",
        "x-goog-api-key",
        "api-key",
        "anthropic-api-key",
    ] {
        let mut headers = BTreeMap::new();
        headers.insert(hdr.to_string(), "opaque-value-123".to_string());
        let input = OAuthGuardInput {
            provider: "anthropic".to_string(),
            credential_type: Some("oauth".to_string()),
            headers,
            ..Default::default()
        };
        assert!(
            assert_oauth_track_allowed(&input).is_err(),
            "expected Track B to reject header: {hdr}"
        );
    }

    // URL fragment and query param name
    for bad_url in [
        "https://api.example.com/v1?api_key=opaque",
        "https://api.example.com/v1?apikey=opaque",
        "https://api.example.com/v1#api_key=opaque",
        "https://api.example.com/v1#sk-proj-secret1234",
    ] {
        let input = OAuthGuardInput {
            provider: "openai".to_string(),
            credential_type: Some("oauth".to_string()),
            base_url: Some(bad_url.to_string()),
            ..Default::default()
        };
        assert!(
            assert_oauth_track_allowed(&input).is_err(),
            "expected Track B to reject URL: {bad_url}"
        );
    }
}

#[test]
fn h3_config_parse_errors_do_not_leak_secrets() {
    let secret = "opaque_super_secret_token_987654321";
    let bad_toml = format!("bind_addr = \"127.0.0.1:8080\"\napi_key = \"{secret}\"\nbroken = [");
    let err = GatewayConfig::from_toml_str(&bad_toml).expect_err("malformed TOML must fail");
    let msg = err.to_string();
    assert!(!msg.contains(secret), "TOML error leaked secret: {msg}");
    assert!(msg.to_lowercase().contains("toml"));

    let bad_json = format!(r#"{{"unknown": "{secret}", broken}}"#);
    let err = GatewayConfig::from_json_str(&bad_json).expect_err("malformed JSON must fail");
    let msg = err.to_string();
    assert!(!msg.contains(secret), "JSON error leaked secret: {msg}");
    assert!(msg.to_lowercase().contains("json"));
}

#[test]
fn m1_direct_http_blocks_jwt_jwe_nested_encoding_boundaries_and_url_parts() {
    // Generic 3-part JWT without eyJ prefix (whitespace before `{`)
    let header_non_eyj = URL_SAFE_NO_PAD.encode(r#" {"alg":"HS256"}"#);
    let payload_generic = URL_SAFE_NO_PAD.encode(r#"{"sub":"user-1"}"#);
    let sig = URL_SAFE_NO_PAD.encode("sig");
    let non_eyj_jwt = format!("{header_non_eyj}.{payload_generic}.{sig}");

    // 5-part JWE
    let jwe = format!(
        "{}.{}.{}.{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"dir","enc":"A256GCM"}"#),
        "",
        URL_SAFE_NO_PAD.encode("ivbytes12345"),
        URL_SAFE_NO_PAD.encode("ciphertext12345"),
        URL_SAFE_NO_PAD.encode("authtag12345678"),
    );

    // JWT with auth.x.ai, sts.windows.net, and aud+roles
    let jwt_xai = make_jwt(r#"{"iss":"https://auth.x.ai","sub":"u1"}"#);
    let jwt_sts = make_jwt(r#"{"iss":"https://sts.windows.net/tenant","sub":"u1"}"#);
    let jwt_roles = make_jwt(r#"{"aud":"api://app","roles":["admin"]}"#);

    // Nested percent-encoding exceeding max iterations (fails closed)
    let mut deeply_encoded = "opaque".to_string();
    for _ in 0..8 {
        deeply_encoded = deeply_encoded.replace('%', "%25");
        deeply_encoded = format!("%25{deeply_encoded}");
    }

    // Token Basic wrapper and bare base64 payload
    let token_basic = format!("Token Basic {}", STANDARD.encode("user:aisg_secret_token"));
    let bare_b64 = STANDARD.encode("aisg_secret_token_99");

    // Non-alphanumeric boundaries including zero-width space
    let boundary_variants = [
        "prefix|aisg_secret_123",
        "prefix<ya29.secret_123>",
        "user@gho_secret12345",
        "dir\\oauth_secret1234",
        "`sk-ant-oat01-secret`",
        "prefix\u{200B}aisg_zwsp_secret",
    ];

    for val in [
        non_eyj_jwt.as_str(),
        jwe.as_str(),
        jwt_xai.as_str(),
        jwt_sts.as_str(),
        jwt_roles.as_str(),
        deeply_encoded.as_str(),
        token_basic.as_str(),
        bare_b64.as_str(),
    ]
    .into_iter()
    .chain(boundary_variants)
    {
        let input = OAuthGuardInput {
            provider: "openai".to_string(),
            auth_mode: Some("api_key".to_string()),
            api_key: Some(val.to_string()),
            ..Default::default()
        };
        assert!(
            assert_direct_http_allowed(&input).is_err(),
            "expected Track A to block: {val}"
        );
    }

    // URL hostname, fragment, query param names
    for bad_url in [
        "https://aisg_sub.example.com/v1",
        "https://example.com/v1#access_token=opaque",
        "https://example.com/v1?token=opaque",
        "https://example.com/v1?access_token=opaque",
        "https://example.com/v1?id_token=opaque",
    ] {
        let input = OAuthGuardInput {
            provider: "openai".to_string(),
            auth_mode: Some("api_key".to_string()),
            base_url: Some(bad_url.to_string()),
            ..Default::default()
        };
        assert!(
            assert_direct_http_allowed(&input).is_err(),
            "expected Track A to block URL: {bad_url}"
        );
    }
}

#[test]
fn m2_config_rejects_unknown_fields() {
    let toml_cfg = r#"
access_token = "secret"
"#;
    assert!(GatewayConfig::from_toml_str(toml_cfg).is_err());

    let upstream_unknown = r#"
[[upstreams]]
name = "openai-api"
provider = "openai"
track = "direct_http"
credential_kind = "api_key"
extra_field = "nope"
"#;
    assert!(GatewayConfig::from_toml_str(upstream_unknown).is_err());
}

#[test]
fn m3_retired_providers_blocked_in_model_and_base_url() {
    let model_kimi = OAuthGuardInput {
        provider: "openai".to_string(),
        model: Some("kimi-k2".to_string()),
        auth_mode: Some("api_key".to_string()),
        ..Default::default()
    };
    assert!(matches!(
        assert_direct_http_allowed(&model_kimi),
        Err(GuardError::RetiredProvider { .. })
    ));

    let model_moonshot = OAuthGuardInput {
        provider: "openai".to_string(),
        model: Some("moonshot-v1-8k".to_string()),
        credential_type: Some("oauth".to_string()),
        ..Default::default()
    };
    assert!(matches!(
        assert_oauth_track_allowed(&model_moonshot),
        Err(GuardError::RetiredProvider { .. })
    ));

    for host in [
        "https://api.moonshot.cn/v1",
        "https://api.moonshot.ai/v1",
        "https://gw.kimi.example.com/v1",
    ] {
        let input = OAuthGuardInput {
            provider: "openai".to_string(),
            auth_mode: Some("api_key".to_string()),
            base_url: Some(host.to_string()),
            ..Default::default()
        };
        assert!(
            matches!(
                assert_direct_http_allowed(&input),
                Err(GuardError::RetiredProvider { .. })
            ),
            "expected retired host rejection for {host}"
        );
    }
}

#[test]
fn m4_config_validates_drain_within_shutdown_grace() {
    let cfg = GatewayConfig {
        drain_delay_secs: 10,
        drain_inflight_secs: 25,
        shutdown_grace_secs: 30,
        ..Default::default()
    };
    assert!(cfg.validate().is_err());
}

#[test]
fn m6_l2_redact_secrets_comprehensive() {
    let jwt = make_jwt(r#"{"sub":"u1"}"#);
    let raw = format!(
        "Authorization: Basic dXNlcjpzZWNyZXQ= \"x-api-key\":\"k123456\" \"authorization\":\"Bearer tok1234\" \"api_key\":\"mykey123\" {jwt} https://ex.com/#access_token=fragsecret aisg%5Fpct AISG_UPPER sk_live_abc123 AKIAIOSFODNN7EXAMPLE"
    );
    let redacted = redact_secrets(&raw, &["abcd", "abcdefghij"]);
    assert!(!redacted.contains("dXNlcjpzZWNyZXQ="));
    assert!(!redacted.contains("k123456"));
    assert!(!redacted.contains("tok1234"));
    assert!(!redacted.contains("mykey123"));
    assert!(!redacted.contains(&jwt));
    assert!(!redacted.contains("fragsecret"));
    assert!(!redacted.contains("aisg%5Fpct"));
    assert!(!redacted.contains("AISG_UPPER"));
    assert!(!redacted.contains("sk_live_abc123"));
    assert!(!redacted.contains("AKIAIOSFODNN7EXAMPLE"));

    // L2: longest extra secret replaced first
    let l2 = redact_secrets("token=abcdefghij", &["abcd", "abcdefghij"]);
    assert_eq!(l2, "token=[REDACTED]");
}

#[test]
fn m7_ai_cloud_sso_restricted_to_cloud_providers() {
    for allowed in ["bedrock", "vertex_ai", "cloudflare_ai_gateway"] {
        let input = OAuthGuardInput {
            provider: allowed.to_string(),
            auth_mode: Some("ai_cloud_sso".to_string()),
            credential_type: Some("ai_cloud_sso".to_string()),
            ..Default::default()
        };
        assert!(
            assert_direct_http_allowed(&input).is_ok(),
            "expected ai_cloud_sso allowed for {allowed}"
        );
    }
    for disallowed in ["openai", "anthropic", "gemini"] {
        let input = OAuthGuardInput {
            provider: disallowed.to_string(),
            auth_mode: Some("ai_cloud_sso".to_string()),
            credential_type: Some("ai_cloud_sso".to_string()),
            ..Default::default()
        };
        assert!(
            assert_direct_http_allowed(&input).is_err(),
            "expected ai_cloud_sso rejected for {disallowed}"
        );
    }
}

#[test]
fn l1_api_key_omitted_from_serialize_and_redacted_in_debug() {
    let secret = "sk-proj-do-not-serialize-me";
    let input = OAuthGuardInput {
        provider: "openai".to_string(),
        api_key: Some(secret.to_string()),
        ..Default::default()
    };
    let json = serde_json::to_string(&input).expect("serialize OAuthGuardInput");
    assert!(!json.contains(secret));
    assert!(!format!("{input:?}").contains(secret));

    let toml_cfg = format!(
        r#"
[[upstreams]]
name = "openai-api"
provider = "openai"
track = "direct_http"
credential_kind = "api_key"
api_key = "{secret}"
"#
    );
    let cfg = GatewayConfig::from_toml_str(&toml_cfg).expect("parse config");
    let cfg_json = serde_json::to_string(&cfg).expect("serialize GatewayConfig");
    assert!(!cfg_json.contains(secret));
    assert!(!format!("{cfg:?}").contains(secret));
}

#[test]
fn l5_remote_base_url_requires_https() {
    let remote_http = r#"
[[upstreams]]
name = "openai-http"
provider = "openai"
track = "direct_http"
credential_kind = "api_key"
base_url = "http://api.openai.com/v1"
"#;
    assert!(GatewayConfig::from_toml_str(remote_http).is_err());

    let local_provider_http = r#"
[[upstreams]]
name = "basalt-http"
provider = "basalt"
track = "direct_http"
credential_kind = "local"
base_url = "http://10.0.0.5:8000/v1"
"#;
    assert!(GatewayConfig::from_toml_str(local_provider_http).is_ok());
}

fn upstream_toml(provider: &str, extra: &str) -> String {
    format!(
        "[[upstreams]]\nname = \"u\"\nprovider = \"{provider}\"\ntrack = \"direct_http\"\ncredential_kind = \"api_key\"\n{extra}\n"
    )
}

#[test]
fn r2_direct_http_upstreams_cannot_use_oauth_hosts() {
    for host in [
        "auth.openai.com",
        "chatgpt.com",
        "claude.ai",
        "console.anthropic.com",
        "accounts.google.com",
        "oauth2.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "login.microsoftonline.com",
        "tenant.eu.auth0.com",
        "ACME.okta.com.",
    ] {
        assert!(is_oauth_host(host), "{host}");
        for provider in ["openai", "anthropic", "gemini", "local_llm"] {
            let cfg = upstream_toml(provider, &format!("base_url = \"https://{host}/v1\""));
            let error = GatewayConfig::from_toml_str(&cfg).unwrap_err();
            assert!(
                matches!(
                    error,
                    ConfigError::GuardViolation {
                        source: GuardError::OAuthOnDirectHttp { .. },
                        ..
                    }
                ),
                "{provider} {host}: {error}"
            );
        }
    }
    for host in [
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
        "api.x.ai",
        "acme.openai.azure.com",
        "notauth0.com",
        "claude.ai.example.com",
    ] {
        assert!(!is_oauth_host(host), "{host}");
        let cfg = upstream_toml("openai", &format!("base_url = \"https://{host}/v1\""));
        assert!(GatewayConfig::from_toml_str(&cfg).is_ok(), "{host}");
    }
}

#[test]
fn r2_only_local_providers_can_use_internal_addresses() {
    let loads = |provider: &str, url: &str| {
        let cfg = upstream_toml(provider, &format!("base_url = \"{url}\""));
        GatewayConfig::from_toml_str(&cfg).is_ok()
    };
    for host in [
        "127.0.0.1:8000",
        "localhost:8000",
        "llm.localhost:8000",
        "[::1]:8000",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.2",
        "[fd00::1]",
    ] {
        for scheme in ["http", "https"] {
            let url = format!("{scheme}://{host}/v1");
            for provider in ["openai", "anthropic", "gemini", "bedrock", "opencode"] {
                assert!(!loads(provider, &url), "{provider} {url}");
            }
            for provider in ["local_llm", "basalt"] {
                assert!(loads(provider, &url), "{provider} {url}");
            }
        }
    }
    // Carrier-grade NAT, and never a metadata service.
    assert!(!loads("openai", "https://100.64.0.1/v1"));
    assert!(loads("local_llm", "https://100.64.0.1/v1"));
    assert!(!loads("local_llm", "http://169.254.169.254/v1"));

    // Only code can open the addresses for a test.
    assert!(GatewayConfig::from_toml_str("allow_local_upstreams_for_tests = true").is_err());
    let cfg = GatewayConfig {
        allow_local_upstreams_for_tests: true,
        ..GatewayConfig::default()
    };
    assert!(!serde_json::to_string(&cfg).unwrap().contains("for_tests"));
}

#[test]
fn r2_headers_and_keys_that_http_cannot_carry_fail_at_load_time() {
    let loads = |extra: &str| GatewayConfig::from_toml_str(&upstream_toml("openai", extra)).is_ok();
    assert!(loads(r#"headers = { "X-Tenant" = "a", "x-other" = "b" }"#));
    for extra in [
        r#"headers = { "x tenant" = "a" }"#,
        r#"headers = { "" = "a" }"#,
        r#"headers = { "x-tenant" = "a\r\nx-evil: 1" }"#,
        r#"headers = { "X-Tenant" = "a", "x-tenant" = "b" }"#,
        r#"api_key = "sk-proj-a\nb""#,
    ] {
        assert!(!loads(extra), "{extra}");
    }
    let error = GatewayConfig::from_toml_str(&upstream_toml(
        "openai",
        r#"headers = { "x-tenant" = "hidden-value\n" }"#,
    ))
    .unwrap_err();
    assert!(!error.to_string().contains("hidden-value"), "{error}");
}

#[test]
fn r2_limits_have_defaults_and_are_checked() {
    let limits = |body: &str| GatewayConfig::from_toml_str(&format!("[limits]\n{body}"));
    let config = limits("max_concurrent_requests = 300").unwrap();
    assert_eq!(config.limits.max_concurrent_requests, 300);
    assert_eq!(config.limits.max_body_bytes, 16 * 1024 * 1024);
    assert!(!config.allow_upstream_pinning);
    // Without a queue, a request that finds no free slot fails at once.
    assert!(limits("queue_timeout_secs = 0").is_ok());
    for body in [
        "max_body_bytes = 0",
        "max_concurrent_requests = 0",
        "max_concurrent_requests_per_app = 0",
        "max_concurrent_requests = 10",
        "header_read_timeout_secs = 0",
        "body_read_timeout_secs = 0",
        "response_write_timeout_secs = 0",
        "upstream_connect_timeout_secs = 0",
        "upstream_read_timeout_secs = 0",
        "upstream_total_timeout_secs = 0",
        "upstream_total_timeout_secs = 5000000000",
        "unknown = 1",
    ] {
        assert!(limits(body).is_err(), "{body}");
    }
}

#[test]
fn r2_token_checks_find_hidden_tokens_and_leave_normal_text() {
    let plain_jwt = make_jwt(r#"{"sub":"1"}"#);
    let oauth_jwt = make_jwt(r#"{"scope":"openid"}"#);
    let openai_jwt = make_jwt(r#"{"iss":"https://auth.openai.com"}"#);
    let google_jwt = make_jwt(r#"{"iss":"https://accounts.google.com"}"#);
    for value in [
        "aisg_abc",
        "my-agent/1.0 (key AISG_abc)",
        "aisg%5Fabc",
        "aisg%255Fabc",
        "x:ya29.a0AfH6SM",
        "sk-ant-sid01-abc",
        &STANDARD.encode("aisg_secret_token"),
        &plain_jwt,
        &oauth_jwt,
    ] {
        assert!(contains_oauth_credential(value), "{value}");
    }
    for value in [
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
        "openai-python/1.99.0",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "0190a3f2-7c1e-7d5a-9b1c-2f3e4d5c6b7a",
        "application/json; charset=utf-8",
        "prompt-caching-2024-07-31,files-api-2025-04-14",
        "sk-proj-abcdef0123456789",
    ] {
        assert!(!contains_oauth_credential(value), "{value}");
    }

    // An encrypted session token with a direct key, so its second segment is empty.
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"dir","enc":"A256GCM"}"#);
    let session = format!("{header}..aXY.Y2lwaGVydGV4dA.dGFn");
    let huge = make_jwt(&format!("[{}0]", "0,".repeat(100_000)));
    for value in [
        "aisg_abc",
        "Bearer ya29.abc",
        "\"sk-ant-oat01-a\"",
        &oauth_jwt,
        &session,
        &huge,
        "1//0gAbCdEf-GhIjKlMnOpQrStUvWx_Yz",
    ] {
        assert!(is_oauth_token_value(value), "{value}");
    }
    for value in [
        "What is aisg_abc?",
        "aisg_",
        "AISG_TOKEN",
        "1//2",
        "ghs_short",
        "oauth_login",
        "eyebrow",
        "eyes. nose. mouth",
        "eyJ.a.b",
        "1//8AAAAAAAAAAAAA/AAAAAAAA+AAAA==",
        &plain_jwt,
    ] {
        assert!(!is_oauth_token_value(value), "{value}");
    }

    // Google services take Google tokens, and nothing from another vendor.
    for value in ["ya29.a0AfH6SM", &google_jwt, &plain_jwt] {
        assert!(!contains_foreign_oauth_credential(value), "{value}");
    }
    for value in [
        "x sk-ant-oat01-abc",
        "aisg_abc",
        "1//0refresh-token",
        &openai_jwt,
    ] {
        assert!(contains_foreign_oauth_credential(value), "{value}");
    }
}

#[test]
fn r2_metrics_name_the_provider_and_not_the_upstream() {
    let registry = MetricsRegistry::new();
    registry.record_stream_errors("openai", 2);
    registry.record_stream_errors("openai", 1);
    let drain = DrainController::new(Duration::ZERO, Duration::ZERO, 5);
    let text = registry.render_prometheus(&drain);
    assert!(text.contains("agent_gateway_stream_errors_total{provider=\"openai\"} 3"));
    assert!(!text.contains("upstream="), "{text}");
}

#[test]
fn request_duration_histogram_emits_extended_buckets_and_inf() {
    let registry = MetricsRegistry::new();
    registry.record_request("POST", "/v1/chat/completions", 200, Duration::from_secs(5));
    registry.record_request("POST", "/v1/chat/completions", 200, Duration::from_secs(45));
    registry.record_request(
        "POST",
        "/v1/chat/completions",
        200,
        Duration::from_secs(360),
    );
    let drain = DrainController::new(Duration::ZERO, Duration::ZERO, 5);
    let rendered = registry.render_prometheus(&drain);

    let prefix =
        "agent_gateway_request_duration_seconds_bucket{method=\"POST\",route=\"/v1/chat/completions\"";
    for (le, expected) in [
        ("0.005", 0),
        ("0.01", 0),
        ("0.025", 0),
        ("0.05", 0),
        ("0.1", 0),
        ("0.25", 0),
        ("0.5", 0),
        ("1", 0),
        ("2.5", 0),
        ("5", 1),
        ("10", 1),
        ("30", 1),
        ("60", 2),
        ("120", 2),
        ("300", 2),
        ("+Inf", 3),
    ] {
        let line = format!("{prefix},le=\"{le}\"}} {expected}");
        assert!(
            rendered.lines().any(|l| l == line),
            "missing expected bucket line: {line}\nrendered:\n{rendered}"
        );
    }

    assert!(rendered.lines().any(|l| {
        l == "agent_gateway_request_duration_seconds_sum{method=\"POST\",route=\"/v1/chat/completions\"} 410"
    }));
    assert!(rendered.lines().any(|l| {
        l == "agent_gateway_request_duration_seconds_count{method=\"POST\",route=\"/v1/chat/completions\"} 3"
    }));
}

#[test]
fn deny_by_default_models_resolves_from_toml_and_env_on() {
    let from_toml =
        GatewayConfig::from_toml_str("deny_by_default_models = true\n").expect("toml config");
    assert!(from_toml.deny_by_default_models);

    let mut from_env = GatewayConfig::default();
    from_env
        .apply_env_lookup(|key| match key {
            "GATEWAY_DENY_BY_DEFAULT_MODELS" => Some("on".to_string()),
            _ => None,
        })
        .expect("env override with on");
    from_env.validate().expect("validate config");
    assert!(from_env.deny_by_default_models);
}
