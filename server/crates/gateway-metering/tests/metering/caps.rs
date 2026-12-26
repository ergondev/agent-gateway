use chrono::TimeDelta;
use gateway_core::ProviderKind;
use gateway_metering::{
    AppPolicy, Caps, Charge, DailyUsage, IctDay, LedgerRow, Measure, NewTurn, Refusal, TurnReport,
    Usage, UsageFilter, UsageQuery, UsageRollup,
};
use tokio::task::JoinSet;

use crate::support::{
    input, meter, morning, no_limits, on_each_store, refusal, speech, text, utc, Replicas, Store,
};

on_each_store!(
    a_store_refuses_exactly_what_the_caps_refuse,
    concurrent_turns_never_pass_a_cap,
    concurrent_streams_never_pass_a_cap,
    the_daily_totals_match_the_ledger,
    a_cap_starts_again_at_midnight_ict,
    a_turn_pays_its_real_use_and_can_end_over_the_cap,
    a_dropped_turn_pays_its_reservation,
    a_stream_can_use_more_until_a_cap_is_full,
    a_full_cap_only_stops_a_stream_that_needs_it,
    one_request_has_its_own_cap,
    only_allowed_models_reach_the_ledger,
    a_capped_app_cannot_use_a_model_without_a_price,
    a_failover_changes_what_the_turn_pays,
    a_failover_cannot_leave_the_allowlist,
    a_use_without_a_price_does_not_hide_the_rest,
    each_request_of_an_agent_run_has_its_own_price,
    an_agent_run_that_stops_pays_for_the_requests_that_ended,
    text_and_voice_share_one_spend_cap,
    reap_abandoned_charges_reservation_and_allows_late_settle,
);

fn daily(usd_micros: Option<i64>, tokens: Option<i64>) -> AppPolicy {
    AppPolicy {
        daily: Caps { usd_micros, tokens },
        ..AppPolicy::allow_all()
    }
}

fn charge(usd_micros: i64, tokens: i64) -> Charge {
    Charge { usd_micros, tokens }
}

async fn used(store: &dyn Store, day: IctDay) -> DailyUsage {
    store.daily_usage("billing", day).await.unwrap()
}

async fn rows(store: &dyn Store) -> Vec<LedgerRow> {
    let all = UsageFilter::default();
    store.rows(&all, None, 1_000).await.unwrap()
}

async fn total(store: &dyn Store) -> UsageRollup {
    let mut totals = store.rollup(&UsageQuery::default()).await.unwrap();
    totals.pop().unwrap_or_default()
}

/// Postgres has the rules of the caps in SQL, so each edge must give the same answer as the Rust code.
async fn a_store_refuses_exactly_what_the_caps_refuse(replicas: Replicas) {
    let store = &replicas[0];
    let mut apps = 0;
    let mut new_app = |reserved| {
        apps += 1;
        let mut attribution = text("s", 0).attribution;
        attribution.app_id = format!("app-{apps}");
        NewTurn {
            attribution,
            admitted_at: morning(),
            reserved,
        }
    };
    for (cap, used) in [0, 1, 5]
        .map(|cap| [0, 1, 4, 5, 6].map(|used| (cap, used)))
        .concat()
    {
        for more in [0, 1, 2, 5] {
            let money = |amount| charge(amount, 0);
            let tokens = |amount| charge(0, amount);
            let cases = [
                (
                    daily(Some(cap), None).daily,
                    [used, more, used + more].map(money),
                ),
                (
                    daily(None, Some(cap)).daily,
                    [used, more, used + more].map(tokens),
                ),
            ];
            for (caps, [used, more, sum]) in cases {
                let mut turn = new_app(used);
                store.reserve(&turn, &Caps::default()).await.unwrap();
                turn.reserved = more;
                let admitted = store.reserve(&turn, &caps).await.unwrap().is_some();
                let expected = caps.refuse_turn(used, more).is_none();
                assert_eq!(admitted, expected, "new turn: {caps:?} {used:?} {more:?}");

                let turn = new_app(used);
                let id = store.reserve(&turn, &Caps::default()).await.unwrap();
                let app_id = &turn.attribution.app_id;
                let raised = store.raise(app_id, id.unwrap(), sum, &caps).await.unwrap();
                let expected = caps.refuse_more(used, more).is_none();
                assert_eq!(raised, expected, "running turn: {caps:?} {used:?} {more:?}");
            }
        }
    }
}

async fn concurrent_turns_never_pass_a_cap(replicas: Replicas) {
    // Each turn reserves 60 micros and 30 tokens, so the spend cap has room for 33 of them.
    let policy = daily(Some(2_000), Some(100_000));
    let mut turns = JoinSet::new();
    for number in 0..200 {
        let meter = meter(&replicas[number % 2], &no_limits());
        let policy = policy.clone();
        turns.spawn(async move { meter.admit(text("s", 30), &policy, morning()).await });
    }
    let (admitted, refused): (Vec<_>, Vec<_>) =
        turns.join_all().await.into_iter().partition(Result::is_ok);
    assert_eq!(admitted.len(), 33);
    assert_eq!(refused.len(), 167);
    for turn in refused {
        let Refusal::DailyCapReached { reached, resets_at } = refusal(turn) else {
            panic!("another refusal");
        };
        assert_eq!(reached.measure, Measure::UsdMicros);
        assert_eq!((reached.cap, reached.needed), (2_000, 60));
        assert!(reached.used + reached.needed > reached.cap);
        assert_eq!(resets_at, utc("2026-12-25T17:00:00Z"));
    }
    let day = IctDay::of(morning());
    let usage = used(&*replicas[0], day).await;
    assert_eq!(usage.reserved, charge(33 * 60, 33 * 30));
    assert_eq!(usage.settled, Charge::default());

    // The turns end at the same time and use a third of their reservation.
    let mut ends = JoinSet::new();
    for turn in admitted {
        ends.spawn(
            turn.unwrap()
                .settle(TurnReport::answered(input(10)), morning()),
        );
    }
    for end in ends.join_all().await {
        end.unwrap();
    }
    let usage = used(&*replicas[1], day).await;
    assert_eq!(usage.settled, charge(33 * 20, 33 * 10));
    assert_eq!(usage.reserved, Charge::default());
    let total = total(&*replicas[1]).await;
    assert_eq!((total.turns, total.open_turns), (33, 0));
    assert_eq!(total.cost_usd_micros, 33 * 20);
}

async fn concurrent_streams_never_pass_a_cap(replicas: Replicas) {
    // 20 streams start with one token each. Then they ask for ten tokens at a time until the cap is full.
    let policy = daily(None, Some(1_000));
    let mut started = Vec::new();
    for number in 0..20 {
        let meter = meter(&replicas[number % 2], &no_limits());
        let turn = meter.admit(text("s", 1), &policy, morning()).await;
        started.push(turn.unwrap());
    }
    let mut streams = JoinSet::new();
    for mut turn in started {
        streams.spawn(async move {
            let mut tokens = 1;
            while turn.cover(&input(tokens + 10), morning()).await.is_ok() {
                tokens += 10;
            }
            (turn, tokens)
        });
    }
    let streams = streams.join_all().await;
    let tokens: u64 = streams.iter().map(|(_, tokens)| tokens).sum();
    assert_eq!(tokens, 20 + 980);
    let usage = used(&*replicas[0], IctDay::of(morning())).await;
    assert_eq!(usage.total(), charge(0, 1_000));
    // A cap that is exactly full refuses every new turn, also one that expects to use nothing.
    let meter = meter(&replicas[0], &no_limits());
    let refused = refusal(meter.admit(text("s", 0), &policy, morning()).await);
    assert_eq!(refused.code(), "daily_cap_reached");
}

async fn the_daily_totals_match_the_ledger(replicas: Replicas) {
    let policy = daily(Some(3_000), Some(1_200));
    let midnight = utc("2026-12-25T17:00:00Z");
    let days = [IctDay::of(morning()), IctDay::of(midnight)];
    let fits = |total: Charge| total.usd_micros <= 3_000 && total.tokens <= 1_200;
    let meters = [0, 1].map(|replica| meter(&replicas[replica], &no_limits()));

    // Turns of both days start, grow, end and disappear at the same time. No turn uses more than it reserved.
    let mut turns = JoinSet::new();
    for number in 0..300_u64 {
        let meter = meters[number as usize % 2].clone();
        let policy = policy.clone();
        turns.spawn(async move {
            let at = midnight + TimeDelta::seconds(number as i64 % 7 - 3);
            let size = 1 + number * 37 % 40;
            let is_full = |refused: &Refusal| refused.code() == "daily_cap_reached";
            let mut turn = match meter.admit(text("s", size), &policy, at).await {
                Ok(turn) => turn,
                refused => {
                    assert!(is_full(&refusal(refused)));
                    return false;
                }
            };
            if number % 3 == 0 {
                let more = turn.cover(&input(size + 15), at).await;
                assert!(more.is_ok() || is_full(&refusal(more)));
            }
            let report = match number % 5 {
                0 => return true,
                1 => TurnReport::refused(500),
                2 => TurnReport::interrupted(),
                _ => TurnReport::answered(input(size / 2)),
            };
            turn.settle(report, at).await.unwrap();
            true
        });
    }
    let mut admitted = 0;
    while let Some(turn) = turns.join_next().await {
        admitted += usize::from(turn.unwrap());
        for day in days {
            assert!(fits(used(&*replicas[0], day).await.total()));
        }
    }
    for meter in &meters {
        meter.breaker().drain().await;
    }

    let rows = rows(&*replicas[0]).await;
    assert_eq!(rows.len(), admitted);
    assert!((50..300).contains(&admitted), "{admitted}");
    for day in days {
        let mut settled = Charge::default();
        for row in rows.iter().filter(|row| row.ict_day == day) {
            settled.usd_micros += row.cost_usd_micros.unwrap();
            settled.tokens += row.charged_tokens;
        }
        let usage = used(&*replicas[1], day).await;
        assert_eq!(
            (usage.settled, usage.reserved),
            (settled, Charge::default())
        );
        assert!(settled.tokens > 300);
    }
}

async fn a_cap_starts_again_at_midnight_ict(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = daily(None, Some(100));
    let midnight = utc("2026-12-25T17:00:00Z");
    let before = midnight - TimeDelta::microseconds(1);
    let (today, tomorrow) = (IctDay::of(before), IctDay::of(midnight));

    let late = meter.admit(text("s", 100), &policy, before).await.unwrap();
    let refused = refusal(meter.admit(text("s", 1), &policy, before).await);
    assert_eq!(refused.code(), "daily_cap_reached");
    assert_eq!(refused.http_status(), 429);
    assert_eq!(refused.resets_at(), Some(midnight));
    assert_eq!(refused.retry_after_secs(before), Some(1));

    // The same request passes on the next day, while the turn of the day before still runs.
    let early = meter.admit(text("s", 60), &policy, midnight).await.unwrap();
    assert_eq!(used(&*replicas[0], tomorrow).await.reserved, charge(0, 60));

    // The late turn ends after midnight, and it counts toward the day on which it started.
    let end = midnight + TimeDelta::minutes(5);
    let report = TurnReport::answered(input(90));
    late.settle(report, end).await.unwrap();
    early.settle(report, end).await.unwrap();
    assert_eq!(used(&*replicas[0], today).await.total(), charge(180, 90));
    assert_eq!(used(&*replicas[0], tomorrow).await.total(), charge(180, 90));
    let refused = refusal(meter.admit(text("s", 11), &policy, end).await);
    assert_eq!(refused.resets_at(), Some(utc("2026-12-26T17:00:00Z")));

    let days: Vec<_> = rows(&*replicas[0])
        .await
        .into_iter()
        .map(|row| (row.ict_day, row.admitted_at, row.settled_at))
        .collect();
    let expected = [(tomorrow, midnight, Some(end)), (today, before, Some(end))];
    assert_eq!(days, expected);
}

async fn a_turn_pays_its_real_use_and_can_end_over_the_cap(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = daily(Some(100), None);
    // A turn that is larger than a whole day can never pass, so there is no time to try again.
    for tokens in [51, u64::MAX] {
        let refused = refusal(meter.admit(text("s", tokens), &policy, morning()).await);
        assert_eq!(refused.code(), "exceeds_daily_cap");
        assert_eq!((refused.http_status(), refused.resets_at()), (403, None));
    }
    assert_eq!(rows(&*replicas[0]).await, []);
    let turn = meter
        .admit(text("s", 10), &policy, morning())
        .await
        .unwrap();
    assert_eq!(rows(&*replicas[0]).await[0].id, turn.id());
    let end = morning() + TimeDelta::seconds(3);
    turn.settle(TurnReport::answered(input(70)), end)
        .await
        .unwrap();

    let day = IctDay::of(morning());
    assert_eq!(used(&*replicas[0], day).await.settled, charge(140, 70));
    let row = &rows(&*replicas[0]).await[0];
    assert_eq!(row.cost_usd_micros, Some(140));
    assert_eq!((row.usage, row.estimated), (input(70), false));
    assert_eq!((row.settled_at, row.status_code), (Some(end), Some(200)));

    // The money is spent, so the next turn has no room, also when it expects to use nothing.
    let refused = refusal(meter.admit(text("s", 0), &policy, end).await);
    assert_eq!(refused.code(), "daily_cap_reached");

    // A turn that the provider refused costs nothing.
    let turn = meter
        .admit(text("s", 10), &daily(Some(1_000), None), end)
        .await
        .unwrap();
    turn.settle(TurnReport::refused(529), end).await.unwrap();
    assert_eq!(used(&*replicas[0], day).await.total(), charge(140, 70));
    assert_eq!(rows(&*replicas[0]).await[0].cost_usd_micros, Some(0));
}

async fn a_dropped_turn_pays_its_reservation(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = daily(Some(1_000), Some(1_000));
    let turn = meter
        .admit(text("s", 10), &policy, morning())
        .await
        .unwrap();
    // The owner can be a thread outside the async runtime.
    std::thread::spawn(move || drop(turn)).join().unwrap();
    let store = &replicas[0];
    meter.breaker().drain().await;
    let day = IctDay::of(morning());
    let usage = used(&**store, day).await;
    assert_eq!(usage.settled, charge(20, 10));
    assert_eq!(usage.reserved, Charge::default());
    let row = &rows(&**store).await[0];
    assert_eq!((row.cost_usd_micros, row.estimated), (Some(20), true));

    // Without a spend cap there is no reservation, so the cost is unknown and not zero.
    drop(
        meter
            .admit(text("s", 10), &daily(None, None), morning())
            .await,
    );
    meter.breaker().drain().await;
    let total = total(&**store).await;
    assert_eq!((total.unpriced_turns, total.estimated_turns), (1, 2));
    assert_eq!(total.cost_usd_micros, 20);
}

async fn a_stream_can_use_more_until_a_cap_is_full(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = daily(Some(1_000), Some(100));
    let day = IctDay::of(morning());
    let mut stream = meter
        .admit(text("s", 10), &policy, morning())
        .await
        .unwrap();
    // Less than the reservation needs no more room.
    stream.cover(&input(5), morning()).await.unwrap();
    assert_eq!(used(&*replicas[0], day).await.reserved, charge(20, 10));
    stream.cover(&input(60), morning()).await.unwrap();
    assert_eq!(used(&*replicas[0], day).await.reserved, charge(120, 60));

    let other = meter
        .admit(text("s", 30), &policy, morning())
        .await
        .unwrap();
    let refused = refusal(stream.cover(&input(71), morning()).await);
    let Refusal::DailyCapReached { reached, .. } = refused else {
        panic!("another refusal");
    };
    assert_eq!((reached.used, reached.needed), (90, 11));
    // The refusal changed nothing, and there is room again when the other turn ends.
    assert_eq!(used(&*replicas[0], day).await.reserved, charge(180, 90));
    let nothing = TurnReport::refused(500);
    other.settle(nothing, morning()).await.unwrap();
    stream.cover(&input(71), morning()).await.unwrap();

    // One stream can use the whole day. After midnight, its client can start a new turn at once.
    let tomorrow = morning() + TimeDelta::days(1);
    let refused = refusal(stream.cover(&input(101), tomorrow).await);
    assert_eq!(refused.resets_at(), Some(tomorrow));
    assert_eq!(refused.retry_after_secs(tomorrow), Some(0));

    stream
        .settle(TurnReport::interrupted(), tomorrow)
        .await
        .unwrap();
    assert_eq!(used(&*replicas[0], day).await.settled, charge(142, 71));
}

async fn a_full_cap_only_stops_a_stream_that_needs_it(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = daily(Some(100), Some(1_000));
    let mut free = text("s", 1);
    free.attribution.provider = ProviderKind::LocalLlm;
    let mut stream = meter.admit(free.clone(), &policy, morning()).await.unwrap();
    let paid = meter
        .admit(text("s", 50), &policy, morning())
        .await
        .unwrap();
    paid.settle(TurnReport::answered(input(70)), morning())
        .await
        .unwrap();

    // The app spent too much, but the stream needs only more tokens.
    stream.cover(&input(900), morning()).await.unwrap();
    let refused = refusal(stream.cover(&input(931), morning()).await);
    let Refusal::DailyCapReached { reached, .. } = refused else {
        panic!("another refusal");
    };
    assert_eq!((reached.measure, reached.used), (Measure::Tokens, 970));
    // A new turn is different: it needs room under each cap.
    let refused = refusal(meter.admit(free, &policy, morning()).await);
    let Refusal::DailyCapReached { reached, .. } = refused else {
        panic!("another refusal");
    };
    assert_eq!((reached.measure, reached.used), (Measure::UsdMicros, 140));
}

async fn one_request_has_its_own_cap(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = AppPolicy {
        request: Caps {
            usd_micros: Some(100),
            tokens: Some(1_000),
        },
        ..AppPolicy::allow_all()
    };
    let refused = refusal(meter.admit(text("s", 51), &policy, morning()).await);
    assert_eq!(refused.code(), "request_cap_reached");
    // The same request can never pass, so the client must not try again.
    assert_eq!((refused.http_status(), refused.resets_at()), (403, None));
    assert_eq!(rows(&*replicas[0]).await, []);

    let mut turn = meter
        .admit(text("s", 50), &policy, morning())
        .await
        .unwrap();
    let refused = refusal(turn.cover(&input(51), morning()).await);
    assert_eq!(refused.code(), "request_cap_reached");
}

async fn only_allowed_models_reach_the_ledger(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = AppPolicy {
        allowed_models: vec!["claude-sonnet-*".into()],
        ..AppPolicy::default()
    };
    let refused = refusal(meter.admit(text("s", 1), &policy, morning()).await);
    assert_eq!(
        (refused.code(), refused.http_status()),
        ("model_not_allowed", 403)
    );
    let deny = AppPolicy::default();
    let refused = refusal(meter.admit(text("s", 1), &deny, morning()).await);
    assert_eq!(refused.code(), "model_not_allowed");
    // Postgres cannot store this name, so it must not reach the ledger of an app that allows every model.
    let mut request = text("s", 1);
    request.attribution.model = "claude-\0".into();
    let refused = refusal(
        meter
            .admit(request, &AppPolicy::allow_all(), morning())
            .await,
    );
    assert_eq!(refused.code(), "model_not_allowed");
    assert_eq!(rows(&*replicas[0]).await, []);

    let mut request = text("s", 1);
    request.attribution.model = "claude-sonnet-5-6".into();
    assert!(meter.admit(request, &policy, morning()).await.is_ok());
}

async fn a_capped_app_cannot_use_a_model_without_a_price(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let mut request = text("s", 10);
    request.attribution.model = "new-model".into();
    let refused = refusal(
        meter
            .admit(request.clone(), &daily(Some(1_000_000), None), morning())
            .await,
    );
    assert_eq!(
        (refused.code(), refused.http_status()),
        ("model_not_priced", 403)
    );

    // Without a spend cap the turn runs, and the ledger says that its cost is not known.
    let turn = meter
        .admit(request, &daily(None, Some(1_000)), morning())
        .await
        .unwrap();
    turn.settle(TurnReport::answered(input(8)), morning())
        .await
        .unwrap();
    let row = &rows(&*replicas[0]).await[0];
    assert_eq!((row.cost_usd_micros, row.unpriced), (None, true));
    assert!(!row.estimated);
    let usage = used(&*replicas[0], IctDay::of(morning())).await;
    assert_eq!(usage.settled, charge(0, 8));

    // An absurd estimate of an app without caps does not fill its totals.
    let huge = meter
        .admit(text("s", u64::MAX), &AppPolicy::allow_all(), morning())
        .await
        .unwrap();
    let day = IctDay::of(morning());
    let usage = used(&*replicas[0], day).await;
    assert_eq!(usage.reserved, charge(0, 0));
    huge.settle(TurnReport::answered(input(1)), morning())
        .await
        .unwrap();
    let usage = used(&*replicas[0], day).await;
    assert_eq!(usage.settled, charge(2, 9));

    // An absurd use that a provider reports is not free. It fills the caps of the day.
    let policy = daily(Some(1_000), None);
    let turn = meter.admit(text("s", 1), &policy, morning()).await;
    let end = TurnReport::answered(input(u64::MAX));
    turn.unwrap().settle(end, morning()).await.unwrap();
    let refused = refusal(meter.admit(text("s", 1), &policy, morning()).await);
    assert_eq!(refused.code(), "daily_cap_reached");
}

async fn a_failover_changes_what_the_turn_pays(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = daily(Some(1_000), None);
    let mut turn = meter
        .admit(text("s", 10), &policy, morning())
        .await
        .unwrap();
    turn.served_by(ProviderKind::Anthropic, Some("backup".into()), "claude-x")
        .unwrap();
    turn.settle(TurnReport::answered(input(10)), morning())
        .await
        .unwrap();
    let row = &rows(&*replicas[0]).await[0];
    assert_eq!(row.account_id.as_deref(), Some("backup"));
    assert_eq!(
        (row.model.as_str(), row.cost_usd_micros),
        ("claude-x", Some(20))
    );

    // The model of the new provider has no price, so a spend cap would not see what it uses.
    let no_cap = AppPolicy::allow_all();
    for (policy, provider, cost) in [(&policy, "anthropic", Some(8)), (&no_cap, "openai", None)] {
        let turn = meter.admit(text("s", 10), policy, morning()).await;
        let mut turn = turn.unwrap();
        let change = turn.served_by(ProviderKind::OpenAi, None, "gpt-6");
        let code = change.err().map(|refused| refused.code());
        assert_eq!(code, cost.map(|_| "model_not_priced"));
        // A refusal changes nothing.
        let end = TurnReport::answered(input(4));
        turn.settle(end, morning()).await.unwrap();
        let row = &rows(&*replicas[0]).await[0];
        assert_eq!((row.provider.as_str(), row.usage), (provider, input(4)));
        assert_eq!((row.cost_usd_micros, row.unpriced), (cost, cost.is_none()));
    }
}

async fn each_request_of_an_agent_run_has_its_own_price(replicas: Replicas) {
    let store = replicas[0].as_ref();
    let now = morning();
    let meter = meter(&replicas[0], &no_limits());
    let policy = daily(Some(1_000), None);
    let mut turn = meter.admit(text("s", 1), &policy, now).await.unwrap();

    // Together these prompts are long, but each one of them has the price of a short prompt.
    turn.served_by(ProviderKind::Anthropic, None, "claude-haiku-5-5")
        .unwrap();
    for _ in 0..3 {
        turn.cover(&input(100), now).await.unwrap();
        turn.add_request(&input(100));
    }
    // A request of the same run can use another model.
    turn.served_by(ProviderKind::Anthropic, None, "claude-opus-5-6")
        .unwrap();
    turn.add_request(&input(50));

    // The run has used 400 micros, so its next request can use 600.
    turn.cover(&input(300), now).await.unwrap();
    let Refusal::DailyCapReached { reached, .. } = refusal(turn.cover(&input(301), now).await)
    else {
        panic!("another refusal");
    };
    assert_eq!((reached.used, reached.needed), (1_000, 2));

    let last = TurnReport::answered(input(10));
    turn.settle(last, now).await.unwrap();
    let day = used(store, IctDay::of(now)).await;
    assert_eq!(
        (day.settled, day.reserved),
        (charge(420, 360), charge(0, 0))
    );
    let row = &rows(store).await[0];
    assert_eq!((row.cost_usd_micros, row.usage), (Some(420), input(360)));
    assert!(!row.estimated);
}

async fn an_agent_run_that_stops_pays_for_the_requests_that_ended(replicas: Replicas) {
    let store = replicas[0].as_ref();
    let now = morning();
    let meter = meter(&replicas[0], &no_limits());
    let policy = daily(Some(10_000), None);
    let run = || async { meter.admit(text("s", 50), &policy, now).await.unwrap() };

    // The provider refused the last request, so only the requests before it cost something.
    let mut turn = run().await;
    turn.add_request(&input(30));
    turn.settle(TurnReport::refused(500), now).await.unwrap();
    let row = &rows(store).await[0];
    assert_eq!((row.cost_usd_micros, row.usage), (Some(60), input(30)));

    // Nobody knows what the last request used. The run pays what it expected to use, or more when it used more.
    for (ended, cost) in [(30, 100), (80, 160)] {
        let mut turn = run().await;
        turn.add_request(&input(ended));
        turn.settle(TurnReport::interrupted(), now).await.unwrap();
        let row = &rows(store).await[0];
        assert_eq!((row.cost_usd_micros, row.usage), (Some(cost), input(ended)));
        assert!(row.estimated);
    }

    // One use without a price makes the cost of the whole run unknown.
    let mut turn = run().await;
    let speech = Usage {
        audio_input_tokens: 5,
        ..Usage::default()
    };
    turn.add_request(&speech);
    let refused = refusal(turn.cover(&input(1), now).await);
    assert!(matches!(refused, Refusal::ModelNotPriced { .. }));
    turn.settle(TurnReport::answered(input(1)), now)
        .await
        .unwrap();
    let row = &rows(store).await[0];
    let used = Usage {
        input_tokens: 1,
        ..speech
    };
    assert_eq!((row.cost_usd_micros, row.usage), (Some(100), used));
    assert!(row.estimated && row.unpriced);
}

async fn a_failover_cannot_leave_the_allowlist(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = AppPolicy {
        model_policy_mode: gateway_core::ModelPolicyMode::Allowlist,
        allowed_models: vec!["claude-opus-*".into()],
        ..daily(Some(1_000), None)
    };
    let turn = meter.admit(text("s", 10), &policy, morning()).await;
    let mut turn = turn.unwrap();
    // Postgres cannot store the last one, so the turn could never settle.
    for model in ["claude-sonnet-5-6", "claude-opus-\0"] {
        let refused = turn.served_by(ProviderKind::OpenAi, None, model);
        assert_eq!(refused.unwrap_err().code(), "model_not_allowed");
    }
    let end = TurnReport::answered(input(10));
    turn.settle(end, morning()).await.unwrap();
    let row = &rows(&*replicas[0]).await[0];
    assert_eq!(
        (row.provider.as_str(), row.model.as_str()),
        ("anthropic", "claude-opus-5-6")
    );
    assert_eq!(row.cost_usd_micros, Some(20));
}

async fn a_use_without_a_price_does_not_hide_the_rest(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = daily(Some(10_000), None);
    let run = |tokens| meter.admit(text("s", tokens), &policy, morning());
    let speak = |input_tokens| Usage {
        audio_input_tokens: 5,
        ..input(input_tokens)
    };
    // The audio has no price. The turn pays at least for its text, and at least its reservation.
    for (estimate, used, cost) in [(10, 1_000, 2_000), (100, 1, 200)] {
        let turn = run(estimate).await.unwrap();
        let end = TurnReport::answered(speak(used));
        turn.settle(end, morning()).await.unwrap();
        let row = &rows(&*replicas[0]).await[0];
        assert_eq!((row.cost_usd_micros, row.estimated), (Some(cost), true));
        assert_eq!((row.usage, row.unpriced), (speak(used), true));
    }

    // The caller knows the fee of an option that has no price.
    let search = Usage {
        extra_usd_micros: 7_700,
        ..input(1)
    };
    let end = TurnReport::answered(search);
    let turn = run(1).await.unwrap();
    turn.settle(end, morning()).await.unwrap();
    let day = used(&*replicas[0], IctDay::of(morning())).await;
    assert_eq!(day.settled.usd_micros, 2_000 + 200 + 7_702);
    assert_eq!(refusal(run(50).await).code(), "daily_cap_reached");
    let before = total(&*replicas[0]).await;
    assert_eq!((before.unpriced_turns, before.estimated_turns), (2, 2));

    // Without a spend cap there is no reservation. The ledger has the known part, and says that it is not all.
    for (model, usage, cost) in [
        ("claude-opus-5-6", speak(1_000), Some(2_000)),
        ("new-model", search, Some(7_700)),
        ("new-model", input(1), None),
    ] {
        let mut request = text("s", 1);
        request.attribution.model = model.into();
        let turn = meter
            .admit(request, &AppPolicy::allow_all(), morning())
            .await;
        let end = TurnReport::answered(usage);
        turn.unwrap().settle(end, morning()).await.unwrap();
        let row = &rows(&*replicas[0]).await[0];
        assert_eq!((row.cost_usd_micros, row.unpriced), (cost, true));
        assert!(!row.estimated);
    }
    let after = total(&*replicas[0]).await;
    assert_eq!((after.unpriced_turns, after.estimated_turns), (5, 2));
}

async fn text_and_voice_share_one_spend_cap(replicas: Replicas) {
    let policy = daily(Some(1_000), None);
    let talk = meter(&replicas[0], &no_limits())
        .admit(speech("s", 12), &policy, morning())
        .await
        .unwrap();
    let write = meter(&replicas[1], &no_limits());
    let refused = refusal(write.admit(text("s", 21), &policy, morning()).await);
    assert_eq!(refused.code(), "daily_cap_reached");
    assert!(write.admit(text("s", 20), &policy, morning()).await.is_ok());

    let report = TurnReport::answered(speech("s", 11).estimate);
    talk.settle(report, morning()).await.unwrap();
    let row = rows(&*replicas[0]).await.pop().unwrap();
    assert_eq!(
        (row.modality.as_str(), row.usage.tts_characters),
        ("tts", 11)
    );
    assert_eq!(row.cost_usd_micros, Some(880));
}

async fn reap_abandoned_charges_reservation_and_allows_late_settle(replicas: Replicas) {
    let meter = meter(&replicas[0], &no_limits());
    let policy = daily(Some(1_000), Some(100));
    let t0 = morning();
    let day = IctDay::of(t0);

    // 1. Admit a turn reserving 80 tokens and simulate a crashed replica via mem::forget.
    let abandoned = meter
        .admit(text("reap-sess", 80), &policy, t0)
        .await
        .expect("admit 80-token turn");
    std::mem::forget(abandoned);

    assert_eq!(used(&*replicas[0], day).await.reserved.tokens, 80);
    assert_eq!(
        refusal(meter.admit(text("reap-sess", 50), &policy, t0).await).code(),
        "daily_cap_reached"
    );

    // Cutoff before admitted_at does not reap.
    assert_eq!(
        meter
            .reap_abandoned(t0 - TimeDelta::seconds(1), t0 + TimeDelta::seconds(10))
            .await
            .unwrap(),
        0
    );

    // Cutoff after admitted_at reaps the row and charges its reservation (H1).
    let t_reap = t0 + TimeDelta::minutes(30);
    assert_eq!(
        meter
            .reap_abandoned(t0 + TimeDelta::minutes(5), t_reap)
            .await
            .unwrap(),
        1
    );

    let after_reap = used(&*replicas[0], day).await;
    assert_eq!(after_reap.reserved, Charge::default());
    assert_eq!(after_reap.settled.tokens, 80);
    assert_eq!(after_reap.settled.usd_micros, 160);

    // A 50-token turn is still refused because the reaped turn charged 80 of 100 tokens.
    assert_eq!(
        refusal(meter.admit(text("reap-sess", 50), &policy, t_reap).await).code(),
        "daily_cap_reached"
    );
    // A 20-token turn fits within the remaining 20 tokens.
    let small = meter
        .admit(text("reap-sess", 20), &policy, t_reap)
        .await
        .expect("20-token turn fits remaining budget");
    small
        .settle(
            TurnReport::answered(input(20)),
            t_reap + TimeDelta::seconds(1),
        )
        .await
        .unwrap();

    let all_rows = rows(&*replicas[0]).await;
    let reaped_row = all_rows
        .iter()
        .find(|r| r.estimated)
        .expect("reaped row present");
    assert!(reaped_row.settled_at.is_some());
    assert_eq!(reaped_row.charged_tokens, 80);
    assert_eq!(reaped_row.cost_usd_micros, Some(160));

    // 2. Late settle on a reaped turn updates real usage/spend without losing spend or
    // double-counting (M2).
    let t_slow = t_reap + TimeDelta::minutes(1);
    let slow_policy = daily(Some(10_000), Some(1_000));
    let slow = meter
        .admit(text("slow-sess", 30), &slow_policy, t_slow)
        .await
        .expect("admit slow turn");
    let slow_id = slow.id();

    // Suppose the reaper fires before the slow turn finishes.
    assert_eq!(
        meter
            .reap_abandoned(
                t_slow + TimeDelta::minutes(1),
                t_slow + TimeDelta::minutes(2),
            )
            .await
            .unwrap(),
        1
    );
    let before_late = used(&*replicas[0], day).await;
    assert_eq!(before_late.settled.tokens, 80 + 20 + 30);

    // Late settle arrives with real usage (50 tokens > 30 reserved).
    slow.settle(
        TurnReport::answered(input(50)),
        t_slow + TimeDelta::minutes(3),
    )
    .await
    .unwrap();

    let after_late = used(&*replicas[0], day).await;
    assert_eq!(after_late.reserved, Charge::default());
    assert_eq!(after_late.settled.tokens, 80 + 20 + 50);
    assert_eq!(after_late.settled.usd_micros, 160 + 40 + 100);

    let updated_row = rows(&*replicas[0])
        .await
        .into_iter()
        .find(|r| r.id == slow_id)
        .expect("slow row present");
    assert!(!updated_row.estimated);
    assert_eq!(updated_row.status_code, Some(200));
    assert_eq!(updated_row.charged_tokens, 50);
    assert_eq!(updated_row.cost_usd_micros, Some(100));
}
