use std::sync::Arc;

use chrono::{Duration as ChronoDuration, Utc};
use gateway_core::{ProviderKind, RequestAttribution, Track};
use gateway_metering::{
    AppPolicy, Attribution, Caps, CircuitBreaker, InMemoryMeteringStore, LedgerStore, Meter,
    MeteringError, Modality, PriceCatalog, Refusal, RunawayLimits, TurnRequest, Usage, UsageFilter,
};

fn request_for(app: &str, provider: ProviderKind, model: &str, tokens: u64) -> TurnRequest {
    let attr = Attribution::new(
        RequestAttribution {
            app_name: app.to_string(),
            project: None,
            issue: None,
            agent: None,
            session: Some("sess-1".to_string()),
        },
        provider,
        model.to_string(),
        Modality::Text,
        Track::DirectHttp,
    );
    TurnRequest {
        attribution: attr,
        estimate: Usage {
            input_tokens: tokens,
            output_tokens: 0,
            ..Usage::default()
        },
        fingerprint: None,
    }
}

#[tokio::test]
async fn abandoned_reservations_are_reaped_and_budget_is_released() {
    let store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::with_max_concurrency(store.clone(), RunawayLimits::default(), 2);
    let meter = Meter::new(PriceCatalog::default(), store.clone(), breaker);

    let policy = AppPolicy {
        daily: Caps {
            tokens: Some(100),
            usd_micros: None,
        },
        ..AppPolicy::default()
    };

    let t0 = Utc::now();
    // Admit a turn reserving 80 tokens, and forget it (no Drop/settle) to simulate a crashed replica.
    let abandoned_turn = meter
        .admit(
            request_for("app-a", ProviderKind::OpenAi, "gpt-4o-mini", 80),
            &policy,
            t0,
        )
        .await
        .expect("first turn admitted");
    std::mem::forget(abandoned_turn);

    // A second turn needing 50 tokens is refused because 80 of 100 daily tokens are still reserved.
    let err = match meter
        .admit(
            request_for("app-a", ProviderKind::OpenAi, "gpt-4o-mini", 50),
            &policy,
            t0 + ChronoDuration::seconds(10),
        )
        .await
    {
        Ok(_) => panic!("expected DailyCapReached while reservation is pinned"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            MeteringError::Refused(ref r) if matches!(r.as_ref(), Refusal::DailyCapReached { .. })
        ),
        "expected DailyCapReached while reservation is pinned, got {err:?}"
    );

    // Reaping with cutoff BEFORE t0 does not touch the reservation.
    let reaped_early = meter
        .reap_abandoned(
            t0 - ChronoDuration::seconds(1),
            t0 + ChronoDuration::seconds(30),
        )
        .await
        .expect("reap_abandoned succeeds");
    assert_eq!(reaped_early, 0);

    // Reaping with cutoff AFTER t0 moves the abandoned reservation into settled spend (fail-closed).
    let t_reap = t0 + ChronoDuration::minutes(20);
    let reaped = meter
        .reap_abandoned(t0 + ChronoDuration::minutes(5), t_reap)
        .await
        .expect("reap_abandoned succeeds");
    assert_eq!(reaped, 1);

    // A 50-token turn is STILL refused because 80 of 100 daily tokens were charged by the reaper.
    let err_after = meter
        .admit(
            request_for("app-a", ProviderKind::OpenAi, "gpt-4o-mini", 50),
            &policy,
            t_reap + ChronoDuration::seconds(1),
        )
        .await;
    assert!(
        matches!(
            err_after,
            Err(MeteringError::Refused(ref r)) if matches!(r.as_ref(), Refusal::DailyCapReached { .. })
        ),
        "expected DailyCapReached after reaped turn charged 80 tokens"
    );

    // A 20-token turn fits in the remaining 20 tokens.
    let second = meter
        .admit(
            request_for("app-a", ProviderKind::OpenAi, "gpt-4o-mini", 20),
            &policy,
            t_reap + ChronoDuration::seconds(2),
        )
        .await
        .expect("20-token turn admitted after reap");
    drop(second);

    // Check ledger row for the reaped turn: settled, estimated=true, charged_tokens=80.
    let rows = store
        .rows(&UsageFilter::default(), None, 10)
        .await
        .expect("rows query");
    let reaped_row = rows
        .iter()
        .find(|r| r.settled_at.is_some() && r.reserved_tokens == 80)
        .expect("reaped row");
    assert!(reaped_row.estimated);
    assert_eq!(reaped_row.charged_tokens, 80);
    assert_eq!(
        reaped_row.cost_usd_micros,
        Some(reaped_row.reserved_usd_micros)
    );
    assert_eq!(reaped_row.cost_usd_micros, Some(0));
}

#[tokio::test]
async fn allowed_providers_and_deny_by_default_are_enforced() {
    let store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::with_max_concurrency(store.clone(), RunawayLimits::default(), 2);
    let meter = Meter::new(PriceCatalog::default(), store, breaker.clone());
    let now = Utc::now();

    // L2: allowed_providers restricts providers even when model is allowed.
    let provider_policy = AppPolicy {
        allowed_providers: vec![ProviderKind::Anthropic],
        ..AppPolicy::default()
    };
    let err = match meter
        .admit(
            request_for("app-b", ProviderKind::OpenAi, "gpt-4o-mini", 10),
            &provider_policy,
            now,
        )
        .await
    {
        Ok(_) => panic!("expected ProviderNotAllowed"),
        Err(err) => err,
    };
    match err {
        MeteringError::Refused(refusal) => {
            assert_eq!(refusal.code(), "provider_not_allowed");
            assert_eq!(refusal.http_status(), 403);
        }
        other => panic!("expected ProviderNotAllowed, got {other:?}"),
    }

    let ok = meter
        .admit(
            request_for("app-b", ProviderKind::Anthropic, "claude-sonnet-4", 10),
            &provider_policy,
            now,
        )
        .await;
    assert!(ok.is_ok(), "allowed provider should be admitted");

    // L3: empty allowed_models with deny_by_default refuses all models.
    let deny_policy = AppPolicy {
        allowed_models: Vec::new(),
        deny_by_default: true,
        ..AppPolicy::default()
    };
    let err = match meter
        .admit(
            request_for("app-c", ProviderKind::OpenAi, "gpt-4o-mini", 10),
            &deny_policy,
            now,
        )
        .await
    {
        Ok(_) => panic!("expected ModelNotAllowed"),
        Err(err) => err,
    };
    match err {
        MeteringError::Refused(refusal) => {
            assert_eq!(refusal.code(), "model_not_allowed");
            assert_eq!(refusal.http_status(), 403);
        }
        other => panic!("expected ModelNotAllowed, got {other:?}"),
    }

    // CircuitBreaker::with_max_concurrency drains cleanly.
    breaker.drain().await;
}
