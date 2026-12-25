use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::Router;
use gateway_core::METRIC_NAMES;
use gateway_migrate::parity::{run, LiveUrls, ParityReport, Scenarios};
use serde_json::{json, Value};

const RECORDED: &str = include_str!("../fixtures/parity/scenarios.json");

/// The recorded scenarios with the value at `pointer` replaced.
fn with(pointer: &str, value: Value) -> String {
    let mut scenarios: Value = serde_json::from_str(RECORDED).unwrap();
    *scenarios.pointer_mut(pointer).expect(pointer) = value;
    scenarios.to_string()
}

fn failed_gates(report: &ParityReport) -> Vec<&'static str> {
    let failed = report.gates.iter().filter(|gate| !gate.passed);
    failed.map(|gate| gate.name).collect()
}

#[tokio::test]
async fn this_build_passes_every_recorded_gate() {
    let report = run(&Scenarios::recorded().unwrap(), None).await.unwrap();
    assert!(report.passed, "{report}");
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

    async fn serve(self) -> reqwest::Url {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let app = Router::new().fallback(answer).with_state(self);
        tokio::spawn(async move { axum::serve(listener, app).await });
        url.parse().unwrap()
    }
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
        (false, "/v1/messages") => (StatusCode::UNAUTHORIZED, String::new()),
        (false, "/v1/meta") => {
            let version = env!("CARGO_PKG_VERSION");
            (StatusCode::OK, json!({ "version": version }).to_string())
        }
        _ => (StatusCode::NOT_FOUND, String::new()),
    }
}

async fn run_live(legacy: Stub, candidate: Stub) -> ParityReport {
    let urls = LiveUrls {
        legacy: legacy.serve().await,
        candidate: candidate.serve().await,
    };
    run(&Scenarios::recorded().unwrap(), Some(&urls))
        .await
        .unwrap()
}

#[tokio::test]
async fn two_gateways_that_agree_pass_the_live_gates() {
    let (legacy, candidate) = (Stub::new(true), Stub::new(false));
    let (legacy_requests, candidate_requests) =
        (legacy.requests.clone(), candidate.requests.clone());
    let report = run_live(legacy, candidate).await;
    assert!(report.passed, "{report}");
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
        // A gateway without model routes, and one that forwards without a token.
        (
            legacy(),
            candidate().with("/v1/messages", 404),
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
    let urls = LiveUrls {
        legacy: Stub::new(true).serve().await,
        candidate: format!("http://user:hunter2@127.0.0.1:{port}")
            .parse()
            .unwrap(),
    };
    let report = run(&Scenarios::recorded().unwrap(), Some(&urls))
        .await
        .unwrap();
    let live = [
        "live_probes",
        "live_app_auth",
        "live_metrics",
        "live_version",
    ];
    assert_eq!(failed_gates(&report), live);
    let text = format!("{report}{}", serde_json::to_string(&report).unwrap());
    assert!(text.contains("no answer (connection error)"));
    assert!(!text.contains("hunter2") && !text.contains(&port.to_string()));
}
