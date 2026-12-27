use std::num::NonZeroU32;
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use gateway_core::Track;
use gateway_metering::{
    AppPolicy, Caps, Charge, Circuit, Event, Figures, Fingerprint, Meter, MeteringError, Outcome,
    Refusal, RunawayLimits, Scope, ScopeFilter, TripReason, Turn, TurnReport, TurnRequest,
    UsageFilter,
};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::support::{
    input, meter, morning, no_limits, on_each_store, refusal, scopes, speech, text, Replicas,
};

on_each_store!(
    a_loop_is_refused_on_every_replica,
    the_turns_of_all_replicas_count_together,
    replicas_that_meet_on_a_new_scope_both_count,
    a_circuit_stops_the_running_turns_of_every_replica,
    a_replica_watches_its_sessions_and_the_circuits_of_the_others,
    the_agents_of_a_session_count_together,
    a_session_is_the_sum_of_its_agents,
    a_session_that_repeats_itself_is_stopped,
    a_session_that_only_fails_is_stopped,
    a_session_that_spends_too_fast_is_stopped,
    a_client_that_always_hangs_up_is_stopped,
    a_worker_lease_follows_the_same_rules,
    a_silent_turn_counts_while_its_replica_runs,
    an_administrator_can_stop_an_app_and_start_it_again,
    an_administrator_can_exempt_a_session_or_an_app,
    a_reset_forgets_the_turns_of_a_lost_replica,
    the_admin_api_can_list_the_scopes,
);

fn meters(replicas: &Replicas, limits: &RunawayLimits) -> [Meter; 2] {
    [0, 1].map(|replica| meter(&replicas[replica], limits))
}

async fn admit(meter: &Meter, session: &str) -> Result<Turn, MeteringError> {
    let policy = AppPolicy::allow_all();
    meter.admit(text(session, 10), &policy, morning()).await
}

fn agent_turn(agent: impl ToString) -> TurnRequest {
    let mut turn = text("s", 10);
    turn.attribution.agent_id = Some(agent.to_string());
    turn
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
    let policy = AppPolicy::allow_all();
    let later = closed - TimeDelta::microseconds(1);
    let scope = text("loop", 1).attribution.scope();
    let breaker = second.breaker();
    let write = second.admit(text("loop", 1), &policy, later).await;
    assert_eq!(refusal(write), refused);
    let speak = second.admit(speech("loop", 1), &policy, later).await;
    assert_eq!(refusal(speak), refused);
    let mut agent_run = text("loop", 1);
    agent_run.attribution.track = Track::OAuthOfficialSdkCli;
    let agent_run = second.admit(agent_run, &policy, later).await;
    assert_eq!(refusal(agent_run), refused);
    assert_eq!(refusal(breaker.check(&scope, later).await), refused);
    let lease = breaker.start(scope, "lease", None, later).await;
    assert_eq!(refusal(lease), refused);
    // Only the turn that opened the circuit is in the ledger. It costs nothing, and its status says why.
    first.breaker().drain().await;
    let rows = replicas[0].rows(&UsageFilter::default(), None, 100).await;
    let rows = rows.unwrap();
    assert_eq!((rows.len(), rows[0].cost_usd_micros), (11, Some(0)));
    assert_eq!(rows[0].status_code, Some(429));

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
    let admit_at_once = |count| {
        let mut turns = JoinSet::new();
        for number in 0..count {
            let meter = meters[number % 2].clone();
            turns.spawn(async move { admit(&meter, "loop").await });
        }
        turns.join_all()
    };
    // Both replicas write at the same time, and no turn gets lost.
    let admitted = admit_at_once(50).await;
    assert!(admitted.iter().all(Result::is_ok));
    for turn in admit_at_once(70).await {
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
    let all = ScopeFilter::default();
    let scopes = replicas[0].scopes(&all, None, 1_000, morning()).await;
    let scopes = scopes.unwrap();
    assert_eq!(scopes.len(), 100);
    for scope in scopes {
        assert_eq!(scope.state.figures().turns, 2, "{}", scope.scope.key());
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

async fn a_replica_watches_its_sessions_and_the_circuits_of_the_others(replicas: Replicas) {
    let limits = RunawayLimits {
        session_turns: 1,
        poll_ms: NonZeroU32::new(5).unwrap(),
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    let watched = second.breaker().clone();
    let watch = tokio::spawn(async move { watched.watch().await });
    let admit = |turn| {
        let meter = &second;
        async move {
            let policy = AppPolicy::allow_all();
            meter.admit(turn, &policy, Utc::now()).await
        }
    };
    let stopped = |turn: Turn| async move {
        let refused = timeout(Duration::from_secs(20), turn.aborted()).await;
        reason(&refused.expect("the watch stops the turn"))
    };
    let calm = admit(text("calm", 1)).await.unwrap();
    let one = admit(agent_turn("1")).await.unwrap();
    // The watch can find the circuit before the second turn is in the hands of its owner.
    let two = admit(agent_turn("2")).await;
    assert_eq!(stopped(one).await, TripReason::TurnRate);
    if let Ok(two) = two {
        assert_eq!(stopped(two).await, TripReason::TurnRate);
    }
    assert!(!calm.abort_token().is_cancelled());

    let app = Scope::app("billing");
    first.breaker().trip(&app, None, Utc::now()).await.unwrap();
    assert_eq!(stopped(calm).await, TripReason::Manual);
    watch.abort();
}

async fn the_agents_of_a_session_count_together(replicas: Replicas) {
    let policy = AppPolicy::allow_all();
    // Each agent stays far below the limit for one agent.
    for (limits, reason_of_it) in [
        (
            RunawayLimits {
                turns: 5,
                session_active_turns: 20,
                ..no_limits()
            },
            TripReason::ActiveTurns,
        ),
        (
            RunawayLimits {
                active_turns: 5,
                session_turns: 20,
                ..no_limits()
            },
            TripReason::TurnRate,
        ),
    ] {
        let meters = meters(&replicas, &limits);
        let mut running = Vec::new();
        for number in 0..21 {
            // The breaker adds up the session at each poll. A session at its limit goes on.
            for meter in &meters {
                meter.breaker().check_sessions(morning()).await.unwrap();
            }
            let turn = agent_turn(format!("sub-{number}"));
            let turn = meters[number % 2].admit(turn, &policy, morning()).await;
            running.push(turn.unwrap());
        }
        assert!(!running.iter().any(|turn| turn.abort_token().is_cancelled()));
        meters[0].breaker().check_sessions(morning()).await.unwrap();

        // It stops all agents of the session on both replicas, and a new agent cannot start.
        let next = meters[1].admit(agent_turn("sub-21"), &policy, morning());
        let refused = refusal(next.await);
        assert_eq!(reason(&refused), reason_of_it);
        let session = text("s", 1).attribution.scope();
        let Refusal::RunawayCircuitOpen { scope, circuit } = &refused else {
            unreachable!();
        };
        assert_eq!((scope, circuit.observed), (&session, 21));
        meters[1].breaker().sync(morning()).await.unwrap();
        for turn in &running {
            assert_eq!(turn.aborted().await, refused);
        }
        assert!(admit(&meters[1], "other").await.is_ok());

        drop(running);
        for meter in &meters {
            meter.breaker().drain().await;
        }
        let app = Scope::app("billing");
        let known = meters[1].breaker().reset(&app, None, morning()).await;
        assert!(known.unwrap());
        assert_eq!(scopes(meters[0].breaker(), morning()).await, []);
    }
}

/// Postgres adds up the stored states in SQL, so each rule must give the same answer as the Rust code.
async fn a_session_is_the_sum_of_its_agents(replicas: Replicas) {
    let store = &replicas[0];
    let limits = &no_limits();
    let at = |secs| morning() + TimeDelta::seconds(secs);
    let scope = |key| Scope::from_key(key).unwrap();
    let start = |turn_id: &str| Event::Start {
        turn_id: turn_id.into(),
        fingerprint: None,
    };
    let progress = Event::Progress {
        turn_id: "1".into(),
        used: Charge {
            usd_micros: 10,
            tokens: 5,
        },
    };
    let end = Event::End {
        turn_id: "3".into(),
        used: Charge {
            usd_micros: 7,
            tokens: 3,
        },
        outcome: Outcome::Answered,
    };
    let short_circuit = Event::Open(Circuit {
        reason: TripReason::Manual,
        observed: 0,
        limit: 0,
        opened_at: at(500),
        open_until: at(550),
        detail: None,
    });
    for (secs, key, event) in [
        (0, "billing~s~a", start("1")),
        (0, "billing~s~a", progress),
        (500, "billing~s~a", start("2")),
        (500, "billing~s~b", start("3")),
        (500, "billing~s~b", end),
        (500, "billing~s", start("4")),
        // The figures of this agent start again when its circuit ends, but its turn still runs.
        (500, "billing~s~c", start("5")),
        (500, "billing~s~c", short_circuit),
        // These have the same names, and they belong to other sessions.
        (500, "billing~t~a", start("6")),
        (500, "search~s~a", start("7")),
        (500, "billing~~a", start("8")),
    ] {
        let scope = scope(key);
        let apply = store.apply(&scope, &event, limits, at(secs));
        apply.await.unwrap();
    }
    let figures = |turns, tokens, usd_micros, active_turns| Figures {
        turns,
        tokens,
        usd_micros,
        active_turns,
        ..Figures::default()
    };
    for (secs, expected) in [
        (549, figures(5, 8, 17, 3)),
        // Now the short circuit is over.
        (550, figures(4, 8, 17, 3)),
        // The oldest slice leaves the window of 600 seconds.
        (600, figures(3, 3, 7, 3)),
        // The turns gave no sign of life for 300 seconds.
        (800, figures(3, 3, 7, 0)),
        (1_100, figures(0, 0, 0, 0)),
    ] {
        let sessions = ["billing~s", "billing~t", "billing~unknown"].map(scope);
        let sums = store.session_figures(&sessions, limits, at(secs)).await;
        let sums = sums.unwrap();
        let of = |session| {
            let mut sums = sums.iter().filter(|(scope, _)| scope == session);
            let sum = sums.next().map(|(_, figures)| *figures);
            assert!(sums.next().is_none());
            sum.unwrap_or_default()
        };
        assert_eq!(of(&sessions[0]), expected, "{secs}");
        assert_eq!(of(&sessions[1]).turns, u64::from(secs < 1_100));
        assert_eq!(of(&sessions[2]), Figures::default());
    }
}

async fn a_session_that_repeats_itself_is_stopped(replicas: Replicas) {
    let limits = RunawayLimits {
        identical_turns: 5,
        loop_steps: 2,
        ..no_limits()
    };
    let meters = meters(&replicas, &limits);
    let policy = AppPolicy::allow_all();
    // The agent reads a file and fails to change it, again and again.
    let mut ended = 0;
    let refused = loop {
        let mut request = text("loop", 1);
        request.fingerprint = Some(Fingerprint::of(["read a", "write a"][ended % 2]));
        match meters[ended % 2].admit(request, &policy, morning()).await {
            Ok(turn) => {
                let end = TurnReport::answered(input(1));
                turn.settle(end, morning()).await.unwrap();
                ended += 1;
            }
            refused => break refusal(refused),
        }
    };
    assert_eq!(reason(&refused), TripReason::IdenticalTurns);
    assert_eq!(ended, 2 + 6);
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
    let scopes = scopes(first.breaker(), morning()).await;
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
            ..AppPolicy::allow_all()
        };
        // Each turn expects to use 200 micros, and one of them grows to 210.
        for (number, meter) in [&first, &second, &first, &second, &first]
            .iter()
            .enumerate()
        {
            let turn = meter.admit(text(session, 100), &policy, morning()).await;
            let mut turn = turn.unwrap();
            if number == 0 {
                turn.cover(&input(105), morning()).await.unwrap();
            }
            // The gateway can see that the client is gone, or it only drops the turn.
            if number % 2 == 0 {
                drop(turn);
            } else {
                let end = TurnReport::interrupted();
                turn.settle(end, morning()).await.unwrap();
            }
            meter.breaker().drain().await;
        }
        let refused = refusal(first.admit(text(session, 100), &policy, morning()).await);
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
    let now = morning();
    let lease = |breaker, id| {
        let scope = scope.clone();
        let breaker: &gateway_metering::CircuitBreaker = breaker;
        breaker.start(scope, id, None, now)
    };
    let one = lease(&first, "1").await.unwrap();
    let two = lease(&second, "2").await.unwrap();
    // A lease makes room when it ends, also when its owner only drops it.
    let ended = one.end(Charge::default(), Outcome::Answered, now);
    ended.await.unwrap();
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

async fn a_silent_turn_counts_while_its_replica_runs(replicas: Replicas) {
    let limits = RunawayLimits {
        window_secs: NonZeroU32::new(100).unwrap(),
        lease_secs: NonZeroU32::new(60).unwrap(),
        active_turns: 1,
        tokens: 1_000,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    let policy = AppPolicy::allow_all();
    let at = |secs| morning() + TimeDelta::seconds(secs);
    // A run of an official CLI reports its use only at its end.
    let silent = first.admit(text("s", 10), &policy, at(0)).await.unwrap();
    for secs in (0..400).step_by(20) {
        first.breaker().renew(at(secs)).await.unwrap();
        second.breaker().renew(at(secs)).await.unwrap();
    }
    let figures = scopes(second.breaker(), at(400)).await[0].figures;
    assert_eq!(figures.active_turns, 1);
    // A quarter of its use was in the window of 100 seconds.
    let end = TurnReport::answered(input(4_004));
    silent.settle(end, at(400)).await.unwrap();
    let refused = refusal(second.admit(text("s", 10), &policy, at(400)).await);
    let Refusal::RunawayCircuitOpen { circuit, .. } = refused else {
        panic!("another refusal");
    };
    assert_eq!(
        (circuit.reason, circuit.observed),
        (TripReason::TokenRate, 1_001)
    );

    // Nothing renews the turns of a replica that is gone, so they make room for others.
    let lost = first.admit(text("lost", 10), &policy, at(0)).await.unwrap();
    let next = second.admit(text("lost", 10), &policy, at(60)).await;
    assert!(next.is_ok());
    assert!(!lost.abort_token().is_cancelled());
}

async fn an_administrator_can_stop_an_app_and_start_it_again(replicas: Replicas) {
    let [first, second] = meters(&replicas, &no_limits());
    let policy = AppPolicy::allow_all();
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

    // The reset of a session does not start the app. The reset of the app also starts its sessions.
    let trip = first.breaker().trip(&session, None, morning());
    trip.await.unwrap();
    let breaker = second.breaker();
    let reset = |scope| async move { breaker.reset(scope, None, morning()).await.unwrap() };
    assert!(reset(&session).await);
    assert_eq!(refusal(admit(&first, "a").await), refused);
    let trip = first.breaker().trip(&session, None, morning());
    trip.await.unwrap();
    assert!(reset(&app).await);
    assert!(admit(&first, "a").await.is_ok());
    assert!(first.admit(bare, &policy, morning()).await.is_ok());
    // A wrong name gives an answer that an administrator can see.
    assert!(!reset(&Scope::app("unknown")).await);
}

async fn an_administrator_can_exempt_a_session_or_an_app(replicas: Replicas) {
    let limits = RunawayLimits {
        turns: 2,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    let one = || TurnReport::answered(input(1));
    for exempt_app in [false, true] {
        for _ in 0..2 {
            run(&first, "import", one()).await;
        }
        let refused = refusal(admit(&first, "import").await);

        // The error of the client holds the key that an administrator needs.
        let error = refused.to_json(morning());
        let key = error["circuit"]["scope_key"].as_str().unwrap();
        let mut scope = Scope::from_key(key).unwrap();
        if exempt_app {
            scope = Scope::app("billing");
        }
        let until = morning() + TimeDelta::hours(1);
        let reset = second.breaker().reset(&scope, Some(until), morning());
        assert!(reset.await.unwrap());
        let list = scopes(first.breaker(), morning()).await;
        assert_eq!(list[0].exempt_until, Some(until));
        for _ in 0..10 {
            run(&first, "import", one()).await;
        }
        let runs = |meter: Meter, session, now| async move {
            let policy = AppPolicy::allow_all();
            meter.admit(text(session, 1), &policy, now).await.is_ok()
        };
        // The exemption of an app is also for sessions that have no name yet.
        for allowed in [true, true, exempt_app] {
            assert_eq!(runs(second.clone(), "new", morning()).await, allowed);
        }

        // The limits apply again after the exemption, and the turns before do not count.
        for allowed in [true, true, false] {
            assert_eq!(runs(first.clone(), "import", until).await, allowed);
        }
        let app = Scope::app("billing");
        let reset = first.breaker().reset(&app, None, until);
        reset.await.unwrap();
    }

    // An administrator can stop an app that has an exemption.
    let app = Scope::app("billing");
    let until = morning() + TimeDelta::hours(1);
    let reset = first.breaker().reset(&app, Some(until), morning());
    assert!(!reset.await.unwrap());
    let trip = second.breaker().trip(&app, None, morning());
    trip.await.unwrap();
    assert_eq!(
        reason(&refusal(admit(&first, "new").await)),
        TripReason::Manual
    );
}

async fn a_reset_forgets_the_turns_of_a_lost_replica(replicas: Replicas) {
    let limits = RunawayLimits {
        active_turns: 2,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    let _lost = [
        admit(&first, "s").await.unwrap(),
        admit(&first, "s").await.unwrap(),
    ];
    let refused = refusal(admit(&second, "s").await);
    assert_eq!(reason(&refused), TripReason::ActiveTurns);
    let session = text("s", 1).attribution.scope();
    let reset = second.breaker().reset(&session, None, morning());
    assert!(reset.await.unwrap());
    // A late sign of life does not bring them back.
    first.breaker().renew(morning()).await.unwrap();
    let running = [
        admit(&second, "s").await.unwrap(),
        admit(&second, "s").await.unwrap(),
    ];
    let figures = scopes(first.breaker(), morning()).await[0].figures;
    assert_eq!(figures.active_turns, 2);
    drop(running);
}

async fn the_admin_api_can_list_the_scopes(replicas: Replicas) {
    let limits = RunawayLimits {
        turns: 1,
        ..no_limits()
    };
    let [first, second] = meters(&replicas, &limits);
    let policy = AppPolicy::allow_all();
    run(&first, "b", TurnReport::answered(input(10))).await;
    let _running = admit(&second, "a").await.unwrap();
    refusal(admit(&second, "a").await);
    let mut search = text("a", 1);
    search.attribution.app_id = "Search".into();
    let _search = second.admit(search, &policy, morning()).await.unwrap();

    let list = scopes(first.breaker(), morning()).await;
    let [search, a, b] = list.as_slice() else {
        panic!("{list:?}");
    };
    // The order of the keys does not depend on the language of the database.
    assert_eq!(search.scope_key, "Search~a");
    assert_eq!((&*a.scope_key, &*b.scope_key), ("billing~a", "billing~b"));
    assert_eq!(a.scope, text("a", 1).attribution.scope());
    assert_eq!((a.figures.turns, a.figures.active_turns), (2, 1));
    assert_eq!(a.circuit.as_ref().unwrap().reason, TripReason::TurnRate);
    assert_eq!(a.window_start, morning() - TimeDelta::seconds(600));
    let expected = Figures {
        turns: 1,
        tokens: 10,
        usd_micros: 20,
        ..Figures::default()
    };
    assert_eq!((b.figures, &b.circuit), (expected, &None));

    let page = |app_id: Option<&str>, stopped, after, limit, now| {
        let breaker = second.breaker().clone();
        let app_id = app_id.map(str::to_string);
        async move {
            let filter = ScopeFilter { app_id, stopped };
            let page = breaker.scopes(&filter, after, limit, now).await.unwrap();
            let keys = page.into_iter().map(|scope| scope.scope_key);
            keys.collect::<Vec<_>>()
        }
    };
    let now = morning();
    assert_eq!(
        page(None, false, None, 2, now).await,
        ["Search~a", "billing~a"]
    );
    let next = page(None, false, Some("billing~a"), 2, now).await;
    assert_eq!(next, ["billing~b"]);
    let app = page(Some("billing"), false, None, 9, now).await;
    assert_eq!(app, ["billing~a", "billing~b"]);
    assert_eq!(page(None, true, None, 9, now).await, ["billing~a"]);
    // A circuit that ended is not open in the list, also before the store deletes it.
    let circuit_end = now + TimeDelta::seconds(900);
    assert_eq!(page(None, true, None, 9, circuit_end).await, [""; 0]);
    let list = scopes(first.breaker(), circuit_end).await;
    assert_eq!(list[1].circuit, None);

    // Nothing of "b" counts after its window. The circuit of "a" lasts longer.
    let store = &replicas[1];
    let window_end = now + TimeDelta::seconds(600);
    store
        .prune(window_end - TimeDelta::microseconds(1))
        .await
        .unwrap();
    assert_eq!(page(None, false, None, 9, now).await.len(), 3);
    store.prune(window_end).await.unwrap();
    assert_eq!(page(None, false, None, 9, now).await, ["billing~a"]);
}
