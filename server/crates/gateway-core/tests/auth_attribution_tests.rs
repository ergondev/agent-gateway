use gateway_core::{
    has_valid_app_token_shape, hash_token, parse_bearer_token, redact_secrets,
    sanitize_attribution_value, validate_app_name, validate_default_project, verify_admin_token,
    verify_app_token_hashes, verify_token_hash, AdminAuthResult, AdminToken, AppToken,
    AttributionError, ProjectAttributionSource, RequestAttribution, TokenVerification,
    APP_TOKEN_PREFIX, HEADER_GATEWAY_PROJECT, MAX_ATTRIBUTION_LEN,
};

#[test]
fn app_token_generation_and_debug_redaction() {
    let t1 = AppToken::generate().expect("generate token 1");
    let t2 = AppToken::generate().expect("generate token 2");
    assert!(t1.expose().starts_with(APP_TOKEN_PREFIX));
    assert!(t2.expose().starts_with(APP_TOKEN_PREFIX));
    assert_ne!(t1.expose(), t2.expose());

    let hash = t1.hash();
    let admin = AdminToken::new("super-secret-admin-token").expect("admin token");

    let dbg_token = format!("{t1:?}");
    let dbg_hash = format!("{hash:?}");
    let dbg_admin = format!("{admin:?}");

    assert!(!dbg_token.contains(t1.expose()));
    assert!(!dbg_hash.contains(hash.as_str()));
    assert!(!dbg_admin.contains(admin.expose()));
    assert!(dbg_token.contains("REDACTED"));
    assert!(dbg_hash.contains("REDACTED"));
    assert!(dbg_admin.contains("REDACTED"));
}

#[test]
fn token_hash_verification_and_overlap_window() {
    let old_tok = AppToken::generate().unwrap();
    let new_tok = AppToken::generate().unwrap();
    let other_tok = AppToken::generate().unwrap();

    let old_hash = hash_token(old_tok.expose());
    let new_hash = hash_token(new_tok.expose());

    assert!(verify_token_hash(old_tok.expose(), old_hash.as_str()));
    assert!(!verify_token_hash(other_tok.expose(), old_hash.as_str()));
    assert!(!verify_token_hash(old_tok.expose(), "short"));

    let now = 1_700_000_000;
    let expires_at = now + 300;

    assert_eq!(
        verify_app_token_hashes(
            new_tok.expose(),
            new_hash.as_str(),
            Some(old_hash.as_str()),
            Some(expires_at),
            now,
        ),
        TokenVerification::MatchedCurrent
    );

    assert_eq!(
        verify_app_token_hashes(
            old_tok.expose(),
            new_hash.as_str(),
            Some(old_hash.as_str()),
            Some(expires_at),
            now + 299,
        ),
        TokenVerification::MatchedPrevious
    );

    assert_eq!(
        verify_app_token_hashes(
            old_tok.expose(),
            new_hash.as_str(),
            Some(old_hash.as_str()),
            Some(expires_at),
            expires_at,
        ),
        TokenVerification::Invalid
    );

    assert_eq!(
        verify_app_token_hashes(
            other_tok.expose(),
            new_hash.as_str(),
            Some(old_hash.as_str()),
            Some(expires_at),
            now,
        ),
        TokenVerification::Invalid
    );
}

#[test]
fn admin_token_verification_fails_closed() {
    assert_eq!(
        verify_admin_token(Some("anything"), None),
        AdminAuthResult::NotConfigured
    );
    assert!(AdminToken::new("   ").is_none());

    let configured = AdminToken::new("adm_secret_12345").unwrap();
    assert_eq!(
        verify_admin_token(None, Some(&configured)),
        AdminAuthResult::Unauthorized
    );
    assert_eq!(
        verify_admin_token(Some("wrong"), Some(&configured)),
        AdminAuthResult::Unauthorized
    );
    assert_eq!(
        verify_admin_token(Some("adm_secret_12345"), Some(&configured)),
        AdminAuthResult::Authorized
    );
}

#[test]
fn parse_bearer_token_handles_valid_and_malformed_headers() {
    assert_eq!(parse_bearer_token("Bearer agw_abc123"), Some("agw_abc123"));
    assert_eq!(
        parse_bearer_token("bearer   agw_abc123 "),
        Some("agw_abc123")
    );
    assert_eq!(parse_bearer_token("Basic dXNlcjpwYXNz"), None);
    assert_eq!(parse_bearer_token("Bearer "), None);
    assert_eq!(parse_bearer_token("Bearer two words"), None);
}

#[test]
fn attribution_validation_and_injection_rejection() {
    assert_eq!(
        validate_app_name("my-app_01.prod").unwrap(),
        "my-app_01.prod"
    );
    assert!(validate_app_name("").is_err());
    assert!(validate_app_name("-starts-with-dash").is_err());
    assert!(validate_app_name("has space").is_err());
    assert!(validate_app_name(&"a".repeat(65)).is_err());

    let attr = RequestAttribution::from_raw_headers(
        "planner",
        Some("  ergondev/agent-gateway "),
        Some("issue-123"),
        Some("worker:1"),
        Some("sess_abc-123"),
    )
    .expect("valid attribution");
    assert_eq!(attr.project.as_deref(), Some("ergondev/agent-gateway"));
    assert_eq!(attr.issue.as_deref(), Some("issue-123"));
    assert_eq!(attr.agent.as_deref(), Some("worker:1"));
    assert_eq!(attr.session.as_deref(), Some("sess_abc-123"));

    assert_eq!(
        sanitize_attribution_value(HEADER_GATEWAY_PROJECT, "   ").unwrap(),
        None
    );

    assert!(matches!(
        sanitize_attribution_value(HEADER_GATEWAY_PROJECT, "proj\r\ninjected"),
        Err(AttributionError::InvalidHeaderValue { .. })
    ));
    assert!(matches!(
        sanitize_attribution_value(HEADER_GATEWAY_PROJECT, "proj\"}"),
        Err(AttributionError::InvalidHeaderValue { .. })
    ));
    assert!(matches!(
        sanitize_attribution_value(HEADER_GATEWAY_PROJECT, &"x".repeat(MAX_ATTRIBUTION_LEN + 1)),
        Err(AttributionError::HeaderTooLong { .. })
    ));
}

#[test]
fn redact_secrets_scrubs_agw_tokens() {
    let tok = AppToken::generate().expect("generate token");
    let raw = format!("failed auth with {} and agw_abc-123_XYZ", tok.expose());
    let redacted = redact_secrets(&raw, &[]);
    assert!(!redacted.contains(tok.expose()));
    assert!(!redacted.contains("agw_abc-123_XYZ"));
    assert!(redacted.contains("[REDACTED]"));
}

#[test]
fn app_token_shape_precheck() {
    let tok = AppToken::generate().expect("generate token");
    assert!(has_valid_app_token_shape(tok.expose()));
    assert!(has_valid_app_token_shape("agw_abc-123_XYZ"));
    assert!(!has_valid_app_token_shape("agw_"));
    assert!(!has_valid_app_token_shape("sk-proj-123456"));
    assert!(!has_valid_app_token_shape("agw_bad!char"));
}

#[test]
fn resolve_project_precedence_and_require_explicit() {
    // 1. Header wins over app default and app_id
    let mut attr =
        RequestAttribution::from_raw_headers("my-app", Some("hdr-proj"), None, None, None).unwrap();
    let src = attr
        .resolve_project(Some("default-proj"), true)
        .expect("header satisfies require_explicit");
    assert_eq!(src, ProjectAttributionSource::Header);
    assert_eq!(attr.project.as_deref(), Some("hdr-proj"));

    // 2. App default wins over app_id when header is absent
    let mut attr = RequestAttribution::from_raw_headers("my-app", None, None, None, None).unwrap();
    let src = attr
        .resolve_project(Some("  default-proj  "), false)
        .expect("app default used");
    assert_eq!(src, ProjectAttributionSource::AppDefault);
    assert_eq!(attr.project.as_deref(), Some("default-proj"));

    // 3. Fallback to app_id when header and app default are absent/blank
    let mut attr = RequestAttribution::from_raw_headers("my-app", None, None, None, None).unwrap();
    let src = attr
        .resolve_project(Some("   "), false)
        .expect("app_id fallback used");
    assert_eq!(src, ProjectAttributionSource::AppId);
    assert_eq!(attr.project.as_deref(), Some("my-app"));

    // 4. Reject when require_explicit_project is true and header is absent/blank
    let mut attr = RequestAttribution::from_raw_headers("my-app", None, None, None, None).unwrap();
    assert!(matches!(
        attr.resolve_project(Some("default-proj"), true),
        Err(AttributionError::MissingProjectAttribution)
    ));
}

#[test]
fn validate_default_project_rules() {
    assert_eq!(
        validate_default_project("  ergondev/agent-gateway ").unwrap(),
        "ergondev/agent-gateway"
    );
    assert!(matches!(
        validate_default_project("   "),
        Err(AttributionError::InvalidHeaderValue { .. })
    ));
    assert!(matches!(
        validate_default_project("bad\nproj"),
        Err(AttributionError::InvalidHeaderValue { .. })
    ));
    assert!(matches!(
        validate_default_project(&"a".repeat(MAX_ATTRIBUTION_LEN + 1)),
        Err(AttributionError::HeaderTooLong { .. })
    ));
}
