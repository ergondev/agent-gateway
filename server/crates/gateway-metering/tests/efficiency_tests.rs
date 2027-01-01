//! Unit tests for weighted efficiency score computation, validation, and in-memory parity.

use std::collections::BTreeSet;

use chrono::{TimeDelta, Utc};
use gateway_core::RequestAttribution;
use gateway_core::{EfficiencyConfig, EfficiencyWeights, GatewayConfig, ProviderKind, Track};
use gateway_metering::{
    compute_efficiency_scores, inverse_normalized_score, outcome_quality_score, Attribution, Caps,
    EfficiencyGroupBy, EfficiencyOutcomeFilter, EfficiencyOutcomeStore, EfficiencyQuery,
    InMemoryMeteringStore, LedgerStore, Modality, NewEfficiencyOutcome, NewTurn, QualitySource,
    Receipt, Usage, VerificationOutcome,
};

#[test]
fn efficiency_weights_and_config_toml_validation() {
    let default_cfg = EfficiencyConfig::default();
    assert!(default_cfg.validate().is_ok());

    let parsed = GatewayConfig::from_toml_str(
        r#"
[efficiency]
reference_cost_usd_micros = 50000
reference_latency_ms = 2500
rework_penalty = 0.05
default_window_days = 14

[efficiency.weights]
quality = 0.60
cost = 0.25
speed = 0.15
"#,
    )
    .unwrap();
    assert!(parsed.validate().is_ok());
    assert_eq!(parsed.efficiency.reference_cost_usd_micros, 50_000);
    assert_eq!(parsed.efficiency.default_window_days, 14);

    // Weights not summing to 1.0 must fail.
    let bad_sum = EfficiencyWeights {
        quality: 0.5,
        cost: 0.5,
        speed: 0.5,
    };
    assert!(bad_sum.validate().is_err());

    // Negative or NaN weights must fail.
    let nan_weight = EfficiencyWeights {
        quality: f64::NAN,
        cost: 0.5,
        speed: 0.5,
    };
    assert!(nan_weight.validate().is_err());

    let neg_weight = EfficiencyWeights {
        quality: -0.1,
        cost: 0.6,
        speed: 0.5,
    };
    assert!(neg_weight.validate().is_err());

    let zero_ref = EfficiencyConfig {
        reference_cost_usd_micros: 0,
        ..EfficiencyConfig::default()
    };
    assert!(zero_ref.validate().is_err());
}

#[test]
fn score_formulas_are_bounded_monotonic_and_nan_safe() {
    assert_eq!(inverse_normalized_score(0.0, 100.0), 1.0);
    assert_eq!(inverse_normalized_score(-5.0, 100.0), 1.0);
    assert_eq!(inverse_normalized_score(f64::NAN, 100.0), 1.0);
    assert_eq!(inverse_normalized_score(f64::INFINITY, 100.0), 1.0);
    assert_eq!(inverse_normalized_score(100.0, 0.0), 0.0);

    let low_cost = inverse_normalized_score(10_000.0, 100_000.0);
    let mid_cost = inverse_normalized_score(100_000.0, 100_000.0);
    let high_cost = inverse_normalized_score(500_000.0, 100_000.0);
    assert!(low_cost > mid_cost && mid_cost > high_cost);
    assert!((mid_cost - 0.5).abs() < 1e-9);
    assert!((0.0..=1.0).contains(&high_cost));
}

#[test]
fn outcome_validation_rejects_bad_inputs() {
    let base = NewEfficiencyOutcome {
        ledger_id: Some(1),
        app_id: "router-app".to_string(),
        project: Some("proj".to_string()),
        issue_id: Some("mo-h3vr5g".to_string()),
        session_id: Some("sess-1".to_string()),
        provider: "anthropic".to_string(),
        model: "claude-sonnet".to_string(),
        task_type: Some("coding".to_string()),
        outcome: VerificationOutcome::Passed,
        verification_score: Some(0.9),
        rework_count: 1,
        recorded_at: Utc::now(),
    };
    assert!(base.validate().is_ok());

    let mut bad_score = base.clone();
    bad_score.verification_score = Some(1.5);
    assert!(bad_score.validate().is_err());

    bad_score.verification_score = Some(f64::NAN);
    assert!(bad_score.validate().is_err());

    bad_score.verification_score = Some(f64::NEG_INFINITY);
    assert!(bad_score.validate().is_err());

    let mut bad_rework = base.clone();
    bad_rework.rework_count = -1;
    assert!(bad_rework.validate().is_err());

    let mut bad_ledger = base.clone();
    bad_ledger.ledger_id = Some(0);
    assert!(bad_ledger.validate().is_err());

    let mut empty_provider = base;
    empty_provider.provider = "   ".to_string();
    assert!(empty_provider.validate().is_err());
}

#[tokio::test]
async fn compute_scores_supports_fallback_verification_and_mixed_quality() {
    let store = InMemoryMeteringStore::new();
    let now = Utc::now();
    let t0 = now - TimeDelta::hours(2);
    let caps = Caps::default();

    // Fast cheap group with settlement fallback only (no verification outcome).
    let req_a =
        RequestAttribution::from_raw_headers("app-a", Some("proj-1"), None, None, None).unwrap();
    let id_a = store
        .reserve(
            &NewTurn {
                attribution: Attribution::new(
                    req_a,
                    ProviderKind::Gemini,
                    "gemini-helium",
                    Modality::Text,
                    Track::DirectHttp,
                ),
                admitted_at: t0,
                reserved: Default::default(),
            },
            &caps,
        )
        .await
        .unwrap()
        .unwrap();
    store
        .settle(
            "app-a",
            id_a,
            &Receipt {
                settled_at: t0 + TimeDelta::milliseconds(1_000),
                provider: ProviderKind::Gemini,
                account_id: None,
                model: "gemini-helium".to_string(),
                usage: Usage::default(),
                cost_usd_micros: Some(10_000),
                charged_tokens: 500,
                unpriced: false,
                estimated: false,
                status_code: Some(200),
            },
        )
        .await
        .unwrap();

    // Group with 2 settled turns and 1 verification outcome -> QualitySource::Mixed.
    let mut mixed_ids = Vec::new();
    for i in 0..2 {
        let req = RequestAttribution::from_raw_headers("app-a", Some("proj-1"), None, None, None)
            .unwrap();
        let id = store
            .reserve(
                &NewTurn {
                    attribution: Attribution::new(
                        req,
                        ProviderKind::Anthropic,
                        "claude-sonnet",
                        Modality::Text,
                        Track::DirectHttp,
                    ),
                    admitted_at: t0 + TimeDelta::seconds(i),
                    reserved: Default::default(),
                },
                &caps,
            )
            .await
            .unwrap()
            .unwrap();
        store
            .settle(
                "app-a",
                id,
                &Receipt {
                    settled_at: t0 + TimeDelta::seconds(i) + TimeDelta::milliseconds(10_000),
                    provider: ProviderKind::Anthropic,
                    account_id: None,
                    model: "claude-sonnet".to_string(),
                    usage: Usage::default(),
                    cost_usd_micros: Some(100_000),
                    charged_tokens: 1_500,
                    unpriced: false,
                    estimated: false,
                    status_code: Some(200),
                },
            )
            .await
            .unwrap();
        mixed_ids.push(id);
    }

    let recorded = store
        .record_outcome(&NewEfficiencyOutcome {
            ledger_id: Some(mixed_ids[0]),
            app_id: "app-a".to_string(),
            project: Some("proj-1".to_string()),
            issue_id: Some("mo-h3vr5g".to_string()),
            session_id: None,
            provider: "anthropic".to_string(),
            model: "claude-sonnet".to_string(),
            task_type: Some("coding".to_string()),
            outcome: VerificationOutcome::Passed,
            verification_score: Some(0.8),
            rework_count: 2,
            recorded_at: now - TimeDelta::minutes(30),
        })
        .await
        .unwrap();
    // 0.8 - 2 * 0.1 = 0.6
    assert!((outcome_quality_score(&recorded, 0.1) - 0.6).abs() < 1e-9);

    let ledger_rows = store.rows(&Default::default(), None, 100).await.unwrap();
    let outcomes = store
        .list_outcomes(&EfficiencyOutcomeFilter::default(), 100)
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);

    let cfg = EfficiencyConfig::default();
    let query = EfficiencyQuery {
        since: now - TimeDelta::days(7),
        until: now + TimeDelta::minutes(1),
        group_by: EfficiencyQuery::default_group_by(),
        provider: None,
        model: None,
        project: None,
        app_id: None,
        task_type: None,
        min_samples: 0,
    };
    let resp = compute_efficiency_scores(&ledger_rows, &outcomes, &query, &cfg);
    assert_eq!(resp.scores.len(), 2);
    // Sorted descending by efficiency_score: gemini-helium (faster, cheaper, 1.0 fallback quality) first.
    assert_eq!(resp.scores[0].provider.as_deref(), Some("gemini"));
    assert_eq!(
        resp.scores[0].quality_source,
        QualitySource::SettlementFallback
    );
    assert_eq!(resp.scores[0].verification_pass_rate, None);

    assert_eq!(resp.scores[1].provider.as_deref(), Some("anthropic"));
    assert_eq!(resp.scores[1].quality_source, QualitySource::Mixed);
    assert_eq!(resp.scores[1].outcome_samples, 1);
    assert_eq!(resp.scores[1].verification_pass_rate, Some(1.0));
    assert!((resp.scores[1].quality_score - 0.8).abs() < 1e-9); // mean(0.6, 1.0 fallback)
    assert!((resp.scores[1].reward_score - resp.scores[1].efficiency_score).abs() < 1e-12);

    // Grouping by task_type resolves task_type from linked ledger_id.
    let mut group_by_task = BTreeSet::new();
    group_by_task.insert(EfficiencyGroupBy::Provider);
    group_by_task.insert(EfficiencyGroupBy::Model);
    group_by_task.insert(EfficiencyGroupBy::TaskType);
    let resp_task = compute_efficiency_scores(
        &ledger_rows,
        &outcomes,
        &EfficiencyQuery {
            group_by: group_by_task,
            task_type: Some("coding".to_string()),
            ..query
        },
        &cfg,
    );
    assert_eq!(resp_task.scores.len(), 1);
    assert_eq!(resp_task.scores[0].task_type.as_deref(), Some("coding"));
    assert_eq!(
        resp_task.scores[0].quality_source,
        QualitySource::Verification
    );
}
