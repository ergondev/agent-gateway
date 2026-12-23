use std::collections::BTreeMap;

use agent_gateway::{
    assert_direct_http_allowed, looks_like_oauth_credential, redact_secrets, GatewayErrorCode,
    OAuthGuardInput, OAUTH_TOKEN_PREFIXES,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

fn make_jwt(payload_json: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(payload_json);
    format!("{header}.{payload}.signature_part")
}

#[test]
fn oauth_prefix_list_includes_aisg() {
    assert!(OAUTH_TOKEN_PREFIXES.contains(&"aisg_"));
    assert!(looks_like_oauth_credential(Some(
        "aisg_live_pool_token_123456"
    )));
    assert!(looks_like_oauth_credential(Some(
        "Bearer aisg_live_pool_token_123456"
    )));
}

#[test]
fn blocks_aisg_tokens_across_all_http_channels() {
    // 1. In apiKey
    let err = assert_direct_http_allowed(&OAuthGuardInput {
        provider: "openai".into(),
        model: Some("gpt-4o-mini".into()),
        auth_mode: Some("api_key".into()),
        api_key: Some("aisg_pool_secret_abcdef".into()),
        ..Default::default()
    })
    .expect_err("aisg_ apiKey must be blocked");
    assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);
    assert!(!err.retryable);

    // 2. In Authorization header
    let mut headers = BTreeMap::new();
    headers.insert(
        "Authorization".into(),
        "Bearer aisg_pool_secret_abcdef".into(),
    );
    let err = assert_direct_http_allowed(&OAuthGuardInput {
        provider: "openai".into(),
        auth_mode: Some("api_key".into()),
        headers,
        ..Default::default()
    })
    .expect_err("aisg_ Authorization header must be blocked");
    assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);

    // 3. In Cookie header
    let mut cookie_headers = BTreeMap::new();
    cookie_headers.insert("cookie".into(), "gw=aisg_pool_secret_abcdef; path=/".into());
    let err = assert_direct_http_allowed(&OAuthGuardInput {
        provider: "anthropic".into(),
        auth_mode: Some("api_key".into()),
        headers: cookie_headers,
        ..Default::default()
    })
    .expect_err("aisg_ cookie must be blocked");
    assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);

    // 4. In URL query / fragment / userinfo
    for url in [
        "https://gateway.example.test/v1?token=aisg_pool_secret_abcdef",
        "https://gateway.example.test/v1#aisg_pool_secret_abcdef",
        "https://user:aisg_pool_secret_abcdef@gateway.example.test/v1",
    ] {
        let err = assert_direct_http_allowed(&OAuthGuardInput {
            provider: "openai".into(),
            auth_mode: Some("api_key".into()),
            base_url: Some(url.into()),
            ..Default::default()
        })
        .expect_err("aisg_ in URL must be blocked");
        assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);
    }

    // 5. Redaction hides aisg_ tokens
    let redacted = redact_secrets("Upstream rejected aisg_pool_secret_abcdef", &[]);
    assert!(!redacted.contains("aisg_pool_secret_abcdef"));
    assert!(redacted.contains("[REDACTED]"));
}

#[test]
fn rejects_oauth_jwts_and_allows_non_oauth_tokens() {
    let oauth_jwt = make_jwt(r#"{"iss":"https://auth.openai.com","scope":"openid profile"}"#);
    assert!(looks_like_oauth_credential(Some(&oauth_jwt)));

    let err = assert_direct_http_allowed(&OAuthGuardInput {
        provider: "openai".into(),
        auth_mode: Some("api_key".into()),
        api_key: Some(oauth_jwt),
        ..Default::default()
    })
    .expect_err("OAuth JWT must be rejected");
    assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);

    // Standard paid API keys are allowed
    for key in [
        "sk-proj-paid-openai-key-1234",
        "sk-ant-api03-paid-anthropic-key-1234",
        "AIzaSyPaidGeminiKeyExample12345",
    ] {
        assert_direct_http_allowed(&OAuthGuardInput {
            provider: "openai".into(),
            auth_mode: Some("api_key".into()),
            credential_type: Some("api_key".into()),
            api_key: Some(key.into()),
            ..Default::default()
        })
        .unwrap_or_else(|e| panic!("paid key {key} should be allowed: {e}"));
    }
}

#[test]
fn rejects_all_denied_prefixes_and_credential_type_conflicts() {
    for prefix in [
        "ya29.abc123456",
        "sk-ant-oat01-abc123",
        "sk-ant-ort01-abc123",
        "oauth_token_123",
        "oauth2_token_123",
        "gho_token_123",
        "ghu_token_123",
        "aisg_token_123",
    ] {
        let err = assert_direct_http_allowed(&OAuthGuardInput {
            provider: "openai".into(),
            api_key: Some(prefix.into()),
            ..Default::default()
        })
        .expect_err("denied prefix must be rejected");
        assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);
    }

    // Provider config says oauth2 while request says api_key -> still rejected
    let err = assert_direct_http_allowed(&OAuthGuardInput {
        provider: "xai".into(),
        auth_mode: Some("api_key".into()),
        credential_type: Some("api_key".into()),
        credential_types: vec![Some("oauth2".into()), Some("api_key".into())],
        api_key: Some("opaque-key".into()),
        ..Default::default()
    })
    .expect_err("oauth2 in credential_types must be rejected");
    assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);
}
