use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use gateway_core::{AdminToken, GatewayConfig, METRIC_NAMES};
use gateway_migrate::parity::{run, Gate, LiveUrls, Outcome, ParityReport, Scenarios};
use gateway_server::{build_router, AppState};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const RECORDED: &str = include_str!("../fixtures/parity/scenarios.json");

/// The recorded scenarios with the value at `pointer` replaced.
fn with(pointer: &str, value: Value) -> String {
    let mut scenarios: Value = serde_json::from_str(RECORDED).unwrap();
    *scenarios.pointer_mut(pointer).expect(pointer) = value;
    scenarios.to_string()
}

fn failed_gates(report: &ParityReport) -> Vec<&'static str> {
    gates_with(report, Outcome::Fail)
}

fn gates_with(report: &ParityReport, outcome: Outcome) -> Vec<&'static str> {
    let gates = report.gates.iter().filter(|gate| gate.outcome == outcome);
    gates.map(|gate| gate.name).collect()
}

fn gate<'a>(report: &'a ParityReport, name: &str) -> &'a Gate {
    report.gates.iter().find(|gate| gate.name == name).unwrap()
}

#[tokio::test]
async fn this_build_passes_every_recorded_gate_that_it_supports() {
    let report = run(&Scenarios::recorded().unwrap(), None).await.unwrap();
    assert!(failed_gates(&report).is_empty(), "{report}");
    assert_eq!(
        gates_with(&report, Outcome::Unsupported),
        ["route_selection"]
    );
    let gates: Vec<_> = report.gates.iter().map(|gate| gate.name).collect();
    assert_eq!(
        gates,
        [
            "health_readiness",
            "guard_direct_http",
            "guard_oauth_track",
            "route_selection",
            "app_auth",
            "token_rotation",
            "usage_attribution",
            "metrics",
        ]
    );
    assert_eq!(report.differences.len(), 5);
    assert!(!report.not_covered.is_empty());
}

#[tokio::test]
async fn each_gate_fails_when_the_gateways_disagree() {
    for (pointer, value, gate) in [
        ("/probes/3/legacy", json!(200), "health_readiness"),
        ("/guard/3/verdict", json!("allowed"), "guard_direct_http"),
        (
            "/guard/0/verdict",
            json!("oauth_on_direct_http"),
            "guard_direct_http",
        ),
        ("/guard/10/verdict", json!("allowed"), "guard_oauth_track"),
        (
            "/guard/8/verdict",
            json!("paid_api_key_on_oauth"),
            "guard_oauth_track",
        ),
        (
            "/routes/apps/0/accounts",
            json!(["claude-alpha"]),
            "route_selection",
        ),
        (
            "/routes/apps/0/track",
            json!("direct_http"),
            "route_selection",
        ),
        (
            "/routes/apps/3/accounts",
            json!(["codex-alpha"]),
            "route_selection",
        ),
        ("/app_auth/3/legacy", json!(401), "app_auth"),
        ("/app_auth/4/candidate", json!(200), "app_auth"),
        ("/token_rotation/2/legacy", json!(401), "token_rotation"),
        ("/token_rotation/5/legacy", json!(200), "token_rotation"),
        ("/token_rotation/8/candidate", json!(200), "token_rotation"),
        ("/usage/totals/2/tokens", json!(3_437), "usage_attribution"),
        (
            "/usage/totals/2/cap_tokens",
            json!(3_436),
            "usage_attribution",
        ),
        (
            "/usage/totals/0/project",
            json!("acme/shop"),
            "usage_attribution",
        ),
        (
            "/metrics/0/candidate",
            json!("agent_gateway_absent"),
            "metrics",
        ),
    ] {
        let scenarios = Scenarios::parse(&with(pointer, value)).unwrap();
        let report = run(&scenarios, None).await.unwrap();
        assert!(!report.passed, "{pointer}");
        assert_eq!(failed_gates(&report), [gate], "{pointer}");
    }
}

#[tokio::test]
async fn route_parity_never_passes_for_an_account_that_the_import_cannot_reach() {
    let report = run(&Scenarios::recorded().unwrap(), None).await.unwrap();
    assert!(!report.passed);
    assert_eq!(report.outcome, Outcome::Unsupported);
    let checks = &gate(&report, "route_selection").checks;
    for (app, dropped) in [
        ("pool-with-exclusions", "column for the provider"),
        ("pin-by-alias", "column for the account pin"),
        ("pin-outside-the-pool", "column for the account pin"),
        ("no-pool-record", "column for the provider"),
    ] {
        let name = format!("{app}: accounts the app can use after the import");
        let check = checks.iter().find(|check| check.name == name).unwrap();
        assert_eq!(check.outcome, Outcome::Unsupported, "{check:?}");
        assert!(check
            .actual
            .starts_with("{}, because accounts arrive disabled"));
        assert!(check.actual.ends_with(dropped), "{check:?}");
    }
    let unsupported = |check: &&gateway_migrate::parity::Check| check.outcome != Outcome::Pass;
    assert_eq!(checks.iter().filter(unsupported).count(), 4);
    assert!(report.to_string().contains("Unsupported checks"));

    // A revoked app must not be reported as one that still routes.
    let revoked = with("/routes/apps/0/app/state", json!("revoked"));
    let report = run(&Scenarios::parse(&revoked).unwrap(), None)
        .await
        .unwrap();
    assert!(failed_gates(&report).is_empty(), "{report}");
}

#[tokio::test]
async fn a_guard_gate_without_a_refused_case_fails() {
    let mut scenarios: Value = serde_json::from_str(RECORDED).unwrap();
    let cases = scenarios["guard"].as_array_mut().unwrap();
    cases.retain(|case| case["verdict"] == "allowed");
    let scenarios = Scenarios::parse(&scenarios.to_string()).unwrap();
    let report = run(&scenarios, None).await.unwrap();
    assert_eq!(
        failed_gates(&report),
        ["guard_direct_http", "guard_oauth_track"]
    );
}

#[test]
fn a_scenario_error_never_quotes_a_credential() {
    let token = "sk-ant-oat01-hunter2\u{1b}[2J";
    for pointer in ["/version", "/guard/3/verdict", "/guard/3/track"] {
        let err = Scenarios::parse(&with(pointer, json!(token)))
            .unwrap_err()
            .to_string();
        assert!(!err.contains("hunter2") && !err.contains('\u{1b}'), "{err}");
        assert!(err.contains("[REDACTED]"), "{err}");
    }
}

#[test]
fn incomplete_scenarios_are_refused() {
    for (pointer, value, reason) in [
        ("/version", json!(2), "version 2 is not supported"),
        ("/probes", json!([]), "healthz serving"),
        (
            "/token_rotation/1/step",
            json!("first_token"),
            "first token",
        ),
        ("/app_auth/4/reason", Value::Null, "token of revoked app"),
        ("/metrics/7/reason", Value::Null, "needs a reason"),
        (
            "/probes/0",
            json!({"step":"healthz_serving","legacy":200,"typo":1}),
            "typo",
        ),
    ] {
        let err = Scenarios::parse(&with(pointer, value))
            .unwrap_err()
            .to_string();
        assert!(err.contains(reason), "{pointer}: {err}");
    }
}

/// A gateway that answers like a real one, except for one path.
#[derive(Clone)]
struct Stub {
    legacy: bool,
    override_path: &'static str,
    override_status: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Stub {
    fn new(legacy: bool) -> Self {
        Self {
            legacy,
            override_path: "",
            override_status: 0,
            requests: Arc::default(),
        }
    }

    fn with(mut self, path: &'static str, status: u16) -> Self {
        (self.override_path, self.override_status) = (path, status);
        self
    }

    async fn serve(self) -> String {
        serve(Router::new().fallback(answer).with_state(self)).await
    }
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

async fn answer(State(stub): State<Stub>, request: Request) -> (StatusCode, String) {
    let path = request.uri().path().to_string();
    let line = format!("{} {path}", request.method());
    stub.requests.lock().unwrap().push(line);
    if path == stub.override_path {
        return (
            StatusCode::from_u16(stub.override_status).unwrap(),
            String::new(),
        );
    }
    let families = |names: &[&str]| -> String {
        names
            .iter()
            .map(|name| format!("# TYPE {name} counter\n"))
            .collect()
    };
    match (stub.legacy, path.as_str()) {
        (_, "/healthz" | "/readyz") => (StatusCode::OK, "ok".to_string()),
        (true, "/metrics") => {
            let scenarios = Scenarios::recorded().unwrap();
            let names: Vec<_> = scenarios
                .metrics
                .iter()
                .map(|m| m.legacy.as_str())
                .collect();
            (StatusCode::OK, families(&names))
        }
        (false, "/metrics") => (StatusCode::OK, families(METRIC_NAMES)),
        (false, "/v1/messages" | "/v1/admin/apps") => (StatusCode::UNAUTHORIZED, String::new()),
        (false, "/v1/meta") => {
            let version = env!("CARGO_PKG_VERSION");
            (StatusCode::OK, json!({ "version": version }).to_string())
        }
        _ => (StatusCode::NOT_FOUND, String::new()),
    }
}

async fn run_live(legacy: Stub, candidate: Stub) -> ParityReport {
    compare(&legacy.serve().await, &candidate.serve().await).await
}

async fn compare(legacy: &str, candidate: &str) -> ParityReport {
    let urls = LiveUrls::parse(legacy, candidate).unwrap();
    run(&Scenarios::recorded().unwrap(), Some(&urls))
        .await
        .unwrap()
}

/// The result of the auth gate against the router of this build, with one extra route.
async fn real_router_auth(admin: Option<AdminToken>, extra: Router) -> (Outcome, Vec<String>) {
    let state = AppState::new(GatewayConfig::default()).with_admin_token(admin);
    let candidate = serve(build_router(state).merge(extra)).await;
    let report = compare(&Stub::new(true).serve().await, &candidate).await;
    for name in ["live_probes", "live_metrics", "live_version"] {
        assert_eq!(gate(&report, name).outcome, Outcome::Pass, "{report}");
    }
    let auth = gate(&report, "live_app_auth");
    let actual = auth.checks.iter().map(|check| check.actual.clone());
    (auth.outcome, actual.collect())
}

#[tokio::test]
async fn the_router_of_this_build_is_probed_on_the_routes_that_it_has() {
    let admin = || AdminToken::new("an-admin-token-for-this-test-only");
    assert!(admin().is_some());
    let missing = "404: this agent-gateway does not have the route";

    let (outcome, actual) = real_router_auth(admin(), Router::new()).await;
    assert_eq!(outcome, Outcome::Unsupported);
    assert_eq!(actual, ["404", missing, missing, "401", "401"]);

    let disabled = "503: this agent-gateway does not serve the route";
    let (outcome, actual) = real_router_auth(None, Router::new()).await;
    assert_eq!(outcome, Outcome::Unsupported);
    assert_eq!(actual, ["404", missing, missing, disabled, disabled]);

    let open = Router::new().route("/v1/messages", axum::routing::post(|| async { "hello" }));
    let (outcome, actual) = real_router_auth(admin(), open).await;
    assert_eq!(outcome, Outcome::Fail);
    assert_eq!(actual[1], "200: the route answers without a valid token");
}

/// Answers each request with `200` and a body that never ends.
async fn serve_endless() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = socket.read(&mut [0; 1024]).await;
                let head = b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n";
                let _ = socket.write_all(head).await;
                while socket.write_all(&[b'a'; 8_192]).await.is_ok() {}
            });
        }
    });
    url
}

#[tokio::test]
async fn an_oversized_answer_is_refused_and_a_status_check_reads_no_body() {
    let started = std::time::Instant::now();
    let report = compare(&Stub::new(true).serve().await, &serve_endless().await).await;
    // Reading one of these bodies to its end would take the whole timeout of 5 seconds.
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
    assert_eq!(gate(&report, "live_probes").outcome, Outcome::Pass);
    assert_eq!(
        failed_gates(&report),
        ["live_app_auth", "live_metrics", "live_version"]
    );
    let version = &gate(&report, "live_version").checks[0];
    assert_eq!(version.actual, "an answer of more than 64 KiB");
    let text = report.to_string();
    assert!(
        text.contains("got an answer of more than 1024 KiB"),
        "{text}"
    );
}

#[tokio::test]
async fn a_remote_version_cannot_leak_a_credential_or_control_a_terminal() {
    let meta = || async {
        let version = format!("\u{1b}[2Jsk-ant-oat01-hunter2\n{}", "x".repeat(5_000));
        json!({ "version": version }).to_string()
    };
    let candidate = serve(Router::new().route("/v1/meta", get(meta))).await;
    let report = compare(&Stub::new(true).serve().await, &candidate).await;
    let version = &gate(&report, "live_version").checks[0].actual;
    assert!(
        version.starts_with("[REDACTED]") && version.len() < 250,
        "{version:?}"
    );
    assert!(!version.contains("hunter2") && !version.contains(char::is_control));
}

#[tokio::test]
async fn two_gateways_that_agree_pass_the_live_gates() {
    let (legacy, candidate) = (Stub::new(true), Stub::new(false));
    let (legacy_requests, candidate_requests) =
        (legacy.requests.clone(), candidate.requests.clone());
    let report = run_live(legacy, candidate).await;
    assert!(failed_gates(&report).is_empty(), "{report}");
    assert_eq!(
        gates_with(&report, Outcome::Unsupported),
        ["route_selection"]
    );
    assert_eq!(report.gates.len(), 12);
    assert_eq!(
        *legacy_requests.lock().unwrap(),
        [
            "GET /healthz",
            "GET /readyz",
            "GET /parity-harness-unknown-app/v1/messages",
            "GET /metrics",
        ]
    );
    let writes = |line: &&String| !line.starts_with("GET ");
    let requests = candidate_requests.lock().unwrap();
    let writes: Vec<_> = requests.iter().filter(writes).collect();
    assert_eq!(writes, ["POST /v1/messages", "POST /v1/messages"]);
}

#[tokio::test]
async fn a_live_gate_fails_when_one_gateway_is_wrong() {
    let legacy = || Stub::new(true);
    let candidate = || Stub::new(false);
    for (legacy, candidate, gate) in [
        (legacy().with("/readyz", 503), candidate(), "live_probes"),
        (legacy(), candidate().with("/healthz", 500), "live_probes"),
        // A gateway that forwards without a token, and one with an open admin API.
        (
            legacy(),
            candidate().with("/v1/admin/apps", 200),
            "live_app_auth",
        ),
        (
            legacy(),
            candidate().with("/v1/messages", 200),
            "live_app_auth",
        ),
        (legacy().with("/metrics", 500), candidate(), "live_metrics"),
        (legacy(), candidate().with("/metrics", 200), "live_metrics"),
        (legacy(), candidate().with("/v1/meta", 200), "live_version"),
    ] {
        let report = run_live(legacy, candidate).await;
        assert_eq!(failed_gates(&report), [gate]);
    }
}

#[tokio::test]
async fn a_gateway_that_does_not_answer_fails_and_is_not_named() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let candidate = format!("http://127.0.0.1:{port}");
    let report = compare(&Stub::new(true).serve().await, &candidate).await;
    let live = [
        "live_probes",
        "live_app_auth",
        "live_metrics",
        "live_version",
    ];
    assert_eq!(failed_gates(&report), live);
    let text = format!("{report}{}", serde_json::to_string(&report).unwrap());
    assert!(text.contains("no answer (connection error)"));
    assert!(!text.contains(&port.to_string()));
}
