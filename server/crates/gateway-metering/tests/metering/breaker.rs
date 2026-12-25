use std::num::NonZeroU32;
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use gateway_metering::{
    AppPolicy, Caps, Charge, Event, Figures, Fingerprint, Meter, MeteringError, Refusal,
    RunawayLimits, Scope, TripReason, Turn, TurnReport, UsageFilter,
};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::support::{
    input, meter, morning, no_limits, on_each_store, refusal, speech, text, Replicas,
};

on_each_store!(
    a_loop_is_refused_on_every_replica,
    the_turns_of_all_replicas_count_together,
    replicas_that_meet_on_a_new_scope_both_count,
    a_circuit_stops_the_running_turns_of_every_replica,
    a_replica_watches_the_circuits_of_the_others,
    a_session_that_repeats_itself_is_stopped,
    a_session_that_only_fails_is_stopped,
    a_session_that_spends_too_fast_is_stopped,
    a_client_that_always_hangs_up_is_stopped,
    a_worker_lease_follows_the_same_rules,
    an_administrator_can_stop_an_app_and_start_it_again,
    an_administrator_can_exempt_a_session,
    the_admin_api_can_list_the_scopes,
);

fn meters(replicas: &Replicas, limits: &RunawayLimits) -> [Meter; 2] {
    [0, 1].map(|replica| meter(&replicas[replica], limits))
}

async fn admit(meter: &Meter, session: &str) -> Result<Turn, MeteringError> {
    let policy = AppPolicy::default();
    meter.admit(text(session, 10), &policy, morning()).await
}

async fn run(meter: &Meter, session: &str, report: TurnReport) {
    let turn = admit(meter, session).await.unwrap();
    turn.settle(report, morning()).await.unwrap();
}

#[track_caller]
fn reason(refusal: &Refusal) -> TripReason {
    match refusal {
        Refusal::RunawayCircuitOpen { circuit, .. } => circuit.reason,
        other => panic!("another refusal: {other}"),
    }
}

async fn a_loop_is_refused_on_every_replica(replicas: Replicas) {
    let limits = RunawayLimits {
        turns: 10,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    for meter in [&first, &second].into_iter().cycle().take(10) {
        run(meter, "loop", TurnReport::answered(input(10))).await;
    }
    let refused = refusal(admit(&first, "loop").await);
    assert_eq!(reason(&refused), TripReason::TurnRate);
    assert_eq!(refused.http_status(), 429);
    let closed = morning() + TimeDelta::seconds(900);
    assert_eq!(refused.resets_at(), Some(closed));

    // The other replica refuses the text, the voice and the worker leases of this session at once.
    let policy = AppPolicy::default();
    let later = closed - TimeDelta::microseconds(1);
    let scope = text("loop", 1).attribution.scope();
    let breaker = second.breaker();
    let write = second.admit(text("loop", 1), &policy, later).await;
    assert_eq!(refusal(write), refused);
    let speak = second.admit(speech("loop", 1), &policy, later).await;
    assert_eq!(refusal(speak), refused);
    assert_eq!(refusal(breaker.check(&scope, later).await), refused);
    let lease = breaker.start(scope, "lease", None, later).await;
    assert_eq!(refusal(lease), refused);
    // Only the turn that opened the circuit is in the ledger, and it costs nothing.
    first.breaker().drain().await;
    let rows = replicas[0].rows(&UsageFilter::default(), None, 100).await;
    let rows = rows.unwrap();
    assert_eq!((rows.len(), rows[0].cost_usd_micros), (11, Some(0)));

    // Other sessions and other apps go on.
    assert!(admit(&second, "calm").await.is_ok());
    let mut search = text("loop", 1);
    search.attribution.app_id = "search".into();
    assert!(second.admit(search, &policy, later).await.is_ok());

    let again = second.admit(text("loop", 1), &policy, closed).await;
    assert!(again.is_ok());
}

async fn the_turns_of_all_replicas_count_together(replicas: Replicas) {
    let limits = RunawayLimits {
        turns: 50,
        ..no_limits()
    };
    let meters = meters(&replicas, &limits);
    let mut turns = JoinSet::new();
    for number in 0..120 {
        let meter = meters[number % 2].clone();
        turns.spawn(async move { admit(&meter, "loop").await });
    }
    let (admitted, refused): (Vec<_>, Vec<_>) =
        turns.join_all().await.into_iter().partition(Result::is_ok);
    assert_eq!((admitted.len(), refused.len()), (50, 70));
    for turn in refused {
        let Refusal::RunawayCircuitOpen { circuit, .. } = refusal(turn) else {
            panic!("another refusal");
        };
        assert_eq!((circuit.observed, circuit.limit), (51, 50));
    }
}

async fn replicas_that_meet_on_a_new_scope_both_count(replicas: Replicas) {
    let mut starts = JoinSet::new();
    for number in 0..200 {
        let store = replicas[number % 2].clone();
        let scope = Scope {
            session_id: Some(format!("s{}", number / 2)),
            ..Scope::app("billing")
        };
        let start = Event::Start {
            turn_id: number.to_string(),
            fingerprint: None,
        };
        // The clocks of two replicas are never exactly the same.
        let now = morning() + TimeDelta::microseconds(number as i64 % 2);
        starts.spawn(async move { store.apply(&scope, &start, &no_limits(), now).await });
    }
    for start in starts.join_all().await {
        start.unwrap();
    }
    let scopes = replicas[0].scopes(&no_limits(), morning()).await.unwrap();
    assert_eq!(scopes.len(), 100);
    for scope in scopes {
        assert_eq!(scope.figures.turns, 2, "{}", scope.scope_key);
    }
}

async fn a_circuit_stops_the_running_turns_of_every_replica(replicas: Replicas) {
    let limits = RunawayLimits {
        turns: 2,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    let here = admit(&first, "loop").await.unwrap();
    let mut there = admit(&second, "loop").await.unwrap();
    let calm = [
        admit(&first, "calm").await.unwrap(),
        admit(&second, "calm").await.unwrap(),
    ];
    // A runner in another task holds only the token.
    let token = here.abort_token();
    let runner = tokio::spawn(async move { token.cancelled().await });

    let refused = refusal(admit(&first, "loop").await);
    timeout(Duration::from_secs(20), runner)
        .await
        .expect("the runner stops")
        .unwrap();
    assert_eq!(here.aborted().await, refused);

    // The other replica finds the circuit when it looks.
    assert!(!there.abort_token().is_cancelled());
    assert_eq!(second.breaker().sync(morning()).await.unwrap(), 1);
    assert_eq!(there.aborted().await, refused);
    let more = there.cover(&input(11), morning()).await;
    assert_eq!(refusal(more), refused);
    assert_eq!(second.breaker().sync(morning()).await.unwrap(), 0);
    assert!(calm.iter().all(|turn| !turn.abort_token().is_cancelled()));

    // A turn that was stopped still records what it used.
    let id = there.id();
    let used = TurnReport::answered(input(7));
    there.settle(used, morning()).await.unwrap();
    let rows = replicas[0].rows(&UsageFilter::default(), None, 100).await;
    let row = rows.unwrap().into_iter().find(|row| row.id == id).unwrap();
    assert_eq!((row.usage, row.cost_usd_micros), (input(7), Some(14)));
}

async fn a_replica_watches_the_circuits_of_the_others(replicas: Replicas) {
    let limits = RunawayLimits {
        poll_ms: NonZeroU32::new(5).unwrap(),
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    let watched = second.breaker().clone();
    let watch = tokio::spawn(async move { watched.watch().await });
    let policy = AppPolicy::default();
    let turn = second
        .admit(text("s", 1), &policy, Utc::now())
        .await
        .unwrap();
    let app = Scope::app("billing");
    first.breaker().trip(&app, None, Utc::now()).await.unwrap();
    let refused = timeout(Duration::from_secs(20), turn.aborted())
        .await
        .expect("the watch stops the turn");
    assert_eq!(reason(&refused), TripReason::Manual);
    watch.abort();
}

async fn a_session_that_repeats_itself_is_stopped(replicas: Replicas) {
    let limits = RunawayLimits {
        identical_turns: 3,
        ..no_limits()
    };
    let meters = meters(&replicas, &limits);
    let policy = AppPolicy::default();
    let mut results = Vec::new();
    for (number, message) in ["a", "a", "a", "b", "a", "a", "a", "a"].iter().enumerate() {
        let mut request = text("loop", 1);
        request.fingerprint = Some(Fingerprint::of(message));
        let meter = &meters[number % 2];
        results.push(meter.admit(request, &policy, morning()).await);
    }
    let last = results.pop().unwrap();
    assert!(results.iter().all(Result::is_ok));
    assert_eq!(reason(&refusal(last)), TripReason::IdenticalTurns);
}

async fn a_session_that_only_fails_is_stopped(replicas: Replicas) {
    let limits = RunawayLimits {
        failed_turns: 3,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    // An outage or a rate limit of the provider is not a loop of the client.
    for status in [401, 402, 403, 429, 500, 503, 529] {
        run(&first, "s", TurnReport::refused(status)).await;
    }
    for meter in [&first, &second, &first] {
        run(meter, "s", TurnReport::refused(400)).await;
    }
    run(&second, "s", TurnReport::answered(input(1))).await;
    for meter in [&first, &second, &first, &second] {
        run(meter, "s", TurnReport::refused(400)).await;
    }
    let refused = refusal(admit(&first, "s").await);
    assert_eq!(reason(&refused), TripReason::FailedTurns);
}

async fn a_session_that_spends_too_fast_is_stopped(replicas: Replicas) {
    // An input token costs 2 micros.
    let limits = RunawayLimits {
        usd_micros: 1_000,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    let mut running = admit(&first, "s").await.unwrap();
    run(&second, "s", TurnReport::answered(input(501))).await;
    let refused = refusal(admit(&second, "s").await);
    assert_eq!(reason(&refused), TripReason::SpendRate);
    // A stream on the other replica stops at its next report, also when nothing watches there.
    let more = running.cover(&input(1), morning()).await;
    assert_eq!(refusal(more), refused);
    assert_eq!(running.aborted().await, refused);

    // One long stream can go over the limit alone.
    let mut stream = admit(&first, "stream").await.unwrap();
    for tokens in [100, 300, 500] {
        stream.cover(&input(tokens), morning()).await.unwrap();
    }
    let refused = refusal(stream.cover(&input(501), morning()).await);
    assert_eq!(reason(&refused), TripReason::SpendRate);
    // Its end does not count the same use again.
    let used = TurnReport::answered(input(502));
    stream.settle(used, morning()).await.unwrap();
    let scopes = first.breaker().scopes(morning()).await.unwrap();
    assert_eq!(scopes[1].scope_key, "billing~stream");
    assert_eq!(scopes[1].figures.tokens, 502);
    assert_eq!(scopes[1].figures.usd_micros, 1_004);
}

async fn a_client_that_always_hangs_up_is_stopped(replicas: Replicas) {
    let limits = RunawayLimits {
        usd_micros: 1_000,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    // The breaker counts the estimate, also for an app that has no caps and reserves nothing.
    for (session, usd_micros) in [("capped", Some(1_000_000)), ("not-capped", None)] {
        let policy = AppPolicy {
            daily: Caps {
                usd_micros,
                tokens: None,
            },
            ..AppPolicy::default()
        };
        // A dropped turn reports with the real clock, so this scenario uses it too.
        // Each turn expects to use 200 micros, and one of them grows to 210.
        for (number, meter) in [&first, &second, &first, &second, &first]
            .iter()
            .enumerate()
        {
            let turn = meter.admit(text(session, 100), &policy, Utc::now()).await;
            let mut turn = turn.unwrap();
            if number == 0 {
                turn.cover(&input(105), Utc::now()).await.unwrap();
            }
            drop(turn);
            meter.breaker().drain().await;
        }
        let refused = refusal(first.admit(text(session, 100), &policy, Utc::now()).await);
        let Refusal::RunawayCircuitOpen { circuit, .. } = refused else {
            panic!("another refusal");
        };
        assert_eq!(
            (circuit.reason, circuit.observed),
            (TripReason::SpendRate, 1_010)
        );
    }
}

async fn a_worker_lease_follows_the_same_rules(replicas: Replicas) {
    let limits = RunawayLimits {
        active_turns: 2,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits).map(|meter| meter.breaker().clone());
    let scope = Scope {
        app_id: "billing".into(),
        session_id: None,
        agent_id: Some("coder".into()),
    };
    let now = Utc::now();
    let lease = |breaker, id| {
        let scope = scope.clone();
        let breaker: &gateway_metering::CircuitBreaker = breaker;
        breaker.start(scope, id, None, now)
    };
    let one = lease(&first, "1").await.unwrap();
    let two = lease(&second, "2").await.unwrap();
    // A lease makes room when it ends, also when its owner only drops it.
    one.end(Charge::default(), Some(false), now).await.unwrap();
    let three = lease(&second, "3").await.unwrap();
    drop(two);
    second.drain().await;
    let four = lease(&first, "4").await.unwrap();

    let refused = refusal(lease(&second, "5").await);
    assert_eq!(reason(&refused), TripReason::ActiveTurns);
    assert_eq!(three.aborted().await, refused);
    first.sync(now).await.unwrap();
    assert_eq!(four.aborted().await, refused);
}

async fn an_administrator_can_stop_an_app_and_start_it_again(replicas: Replicas) {
    let [first, second] = meters(&replicas, &no_limits());
    let policy = AppPolicy::default();
    let mut running = admit(&second, "a").await.unwrap();
    let app = Scope::app("billing");
    let until = morning() + TimeDelta::hours(6);
    let trip = first.breaker().trip(&app, Some(until), morning());
    trip.await.unwrap();

    let refused = refusal(admit(&second, "b").await);
    assert_eq!(reason(&refused), TripReason::Manual);
    assert_eq!(refused.resets_at(), Some(until));
    let mut bare = text("", 1);
    bare.attribution.session_id = None;
    let bare_turn = second.admit(bare.clone(), &policy, morning()).await;
    assert_eq!(refusal(bare_turn), refused);
    let session = text("a", 1).attribution.scope();
    let lease = second
        .breaker()
        .start(session.clone(), "lease", None, morning());
    assert_eq!(refusal(lease.await), refused);
    second.breaker().sync(morning()).await.unwrap();
    assert_eq!(running.aborted().await, refused);
    assert_eq!(refusal(running.cover(&input(11), morning()).await), refused);
    let mut search = text("a", 1);
    search.attribution.app_id = "search".into();
    assert!(second.admit(search, &policy, morning()).await.is_ok());

    // A circuit of one session under it stays when the app starts again.
    let trip = first.breaker().trip(&session, None, morning());
    trip.await.unwrap();
    let reset = second.breaker().reset(&app, None, morning());
    reset.await.unwrap();
    assert!(admit(&first, "b").await.is_ok());
    assert!(first.admit(bare, &policy, morning()).await.is_ok());
    assert_eq!(
        reason(&refusal(admit(&first, "a").await)),
        TripReason::Manual
    );
}

async fn an_administrator_can_exempt_a_session(replicas: Replicas) {
    let limits = RunawayLimits {
        turns: 2,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    let policy = AppPolicy::default();
    for _ in 0..2 {
        run(&first, "import", TurnReport::answered(input(1))).await;
    }
    let refused = refusal(admit(&first, "import").await);

    // The error of the client holds the key that an administrator needs.
    let error = refused.to_json(morning());
    let key = error["circuit"]["scope_key"].as_str().unwrap();
    let scope = Scope::from_key(key).unwrap();
    let until = morning() + TimeDelta::hours(1);
    let reset = second.breaker().reset(&scope, Some(until), morning());
    reset.await.unwrap();
    for _ in 0..10 {
        run(&first, "import", TurnReport::answered(input(1))).await;
    }

    // The limits apply again after the exemption.
    for allowed in [true, true, false] {
        let turn = first.admit(text("import", 1), &policy, until).await;
        assert_eq!(turn.is_ok(), allowed);
    }
}

async fn the_admin_api_can_list_the_scopes(replicas: Replicas) {
    let limits = RunawayLimits {
        turns: 1,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    run(&first, "b", TurnReport::answered(input(10))).await;
    let _running = admit(&second, "a").await.unwrap();
    refusal(admit(&second, "a").await);
    let unknown = Scope::app("unknown");
    let reset = second.breaker().reset(&unknown, None, morning());
    reset.await.unwrap();

    let scopes = first.breaker().scopes(morning()).await.unwrap();
    let [a, b] = scopes.as_slice() else {
        panic!("{scopes:?}");
    };
    assert_eq!((&*a.scope_key, &*b.scope_key), ("billing~a", "billing~b"));
    assert_eq!(a.scope, text("a", 1).attribution.scope());
    assert_eq!((a.figures.turns, a.figures.active_turns), (2, 1));
    assert_eq!(a.circuit.as_ref().unwrap().reason, TripReason::TurnRate);
    let expected = Figures {
        turns: 1,
        tokens: 10,
        usd_micros: 20,
        ..Figures::default()
    };
    assert_eq!((b.figures, &b.circuit), (expected, &None));

    // Nothing of "b" counts after its window. The circuit and the lease of "a" last longer.
    let store = &replicas[1];
    let window_end = morning() + TimeDelta::seconds(600);
    let keys = || async {
        let scopes = first.breaker().scopes(window_end).await.unwrap();
        scopes.into_iter().map(|scope| scope.scope_key)
    };
    let before = window_end - TimeDelta::microseconds(1);
    store.prune(before).await.unwrap();
    assert!(keys().await.eq(["billing~a", "billing~b"]));
    store.prune(window_end).await.unwrap();
    assert!(keys().await.eq(["billing~a"]));
    // A circuit that ended is not open in the list, also before the store deletes it.
    let circuit_end = morning() + TimeDelta::seconds(900);
    let scopes = first.breaker().scopes(circuit_end).await.unwrap();
    assert_eq!(scopes[0].circuit, None);
}
