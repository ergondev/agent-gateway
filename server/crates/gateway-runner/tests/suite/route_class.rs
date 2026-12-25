//! Route classes, and the rule that only a `model` call can rest an account.

use std::time::Duration;

use gateway_runner::{
    AccountSignal, ClassBStore, CooldownPolicy, Engine, RouteClass, UnsafePath, Verdict,
};

use crate::support::{Vault, ACCOUNT};

const TOKEN: &str = "vendor-access-token-0001";
const FAILURES: &[u16] = &[401, 402, 403, 408, 429, 500, 502, 503, 529];

#[test]
fn requests_get_the_class_of_their_purpose() {
    use RouteClass::{Account, Model, Serve, Side};
    for (method, path, class) in [
        ("POST", "/v1/messages", Model),
        ("POST", "/v1/messages?beta=true", Model),
        ("post", "//V1//Messages/", Model),
        ("POST", "/v1/%6dessages;v=1", Model),
        ("POST", "/v1/chat/completions", Model),
        ("POST", "/v1/responses", Model),
        ("POST", "/v1beta/models/gemini-x:generateContent", Model),
        (
            "POST",
            "/v1beta/models/gemini-x:streamGenerateContent",
            Model,
        ),
        ("POST", "/client/v4/accounts/id/ai/v1/messages", Model),
        ("GET", "/v1/realtime", Model),
        // HTTP/2 opens a WebSocket with an extended `CONNECT`.
        ("CONNECT", "/v1/realtime", Model),
        // Codex opens this path as a WebSocket.
        ("GET", "/backend-api/codex/responses", Model),
        ("POST", "/v1internal:streamGenerateContent?alt=sse", Model),
        ("POST", "/gateway/v1internal:generateChat", Model),
        (
            "POST",
            "/v1/projects/metrics/locations/x/models/claude-x:streamRawPredict",
            Model,
        ),
        // A caller can choose the name of a project or a model.
        (
            "POST",
            "/v1/projects/usage/locations/files/publishers/google/models/veo-x:predictLongRunning",
            Model,
        ),
        ("POST", "/v1beta/models/files:batchGenerateContent", Model),
        (
            "POST",
            "/v1/projects/billing/locations/x/models/gemini-x:batchGenerateContent",
            Model,
        ),
        (
            "POST",
            "/v1/projects/logs/models/x:batchEmbedContents",
            Model,
        ),
        (
            "POST",
            "/v1/projects/mcp/models/x:serverStreamingPredict",
            Model,
        ),
        ("POST", "/model/usage/converse", Model),
        ("POST", "/v1/something-new", Model),
        ("GET", "/v1/models", Side),
        ("GET", "/v1/models/claude-x", Side),
        ("HEAD", "/", Side),
        ("HEAD", "/v1/realtime", Side),
        ("OPTIONS", "/v1/messages", Side),
        ("POST", "/v1/messages/count_tokens", Side),
        ("POST", "/v1beta/models/gemini-x:countTokens", Side),
        ("GET", "/v1beta/models/gemini-x:batchGenerateContent", Side),
        ("POST", "/model/claude-x/count-tokens", Side),
        ("POST", "/model/claude-x/converse-stream", Model),
        // The model id is an ARN with an encoded slash.
        (
            "POST",
            "/model/arn%3Aaws%3Abedrock%3Ax%3A1%3Ainference-profile%2Fus.claude-x/converse",
            Model,
        ),
        ("POST", "/v1%2Fmessages", Model),
        ("GET", "/v1/realtime%2F", Model),
        ("GET", "/v1/something-new", Side),
        ("GET", "/v1/responses/resp_1", Side),
        ("POST", "/v1/responses/resp_1/cancel", Side),
        ("POST", "/v1/files", Side),
        ("POST", "/otlp/v1/metrics", Side),
        ("POST", "/api/event_logging/batch", Side),
        ("POST", "/backend-api/codex/analytics-events/events", Side),
        ("POST", "/v1internal:loadCodeAssist", Side),
        ("POST", "/v1internal:countTokens", Side),
        ("POST", "/v1internal:something-new", Side),
        ("GET", "/healthz", Serve),
        ("GET", "/metrics", Serve),
        ("POST", "/v1/class-b/claude/leases", Serve),
        ("PUT", "/v1/admin/apps/x", Serve),
        ("PUT", "/v1/admin/class-b/codex/accounts/pool%2Fwork", Serve),
        ("GET", "/api/oauth/usage", Account),
        ("GET", "/v1/organizations/x/billing", Account),
        ("GET", "/backend-api/wham/usage", Account),
        ("POST", "/v1/oauth/token", Account),
        ("POST", "/v1internal:retrieveUserQuotaSummary", Account),
    ] {
        assert_eq!(
            RouteClass::classify(method, path),
            Ok(class),
            "{method} {path}"
        );
    }
}

#[test]
fn a_path_with_two_readings_has_no_class() {
    for path in [
        "/v1/models/../messages",
        "/v1/%2e%2e/messages",
        "/v1/%252e%252e/messages",
        "/v1/models%2f..%2fmessages",
        "/v1/usage;x%2f..%2fmessages",
        "/v1/usage;x%5c..%5cmessages",
        "/v1/usage/..;x/messages",
        "/v1\\messages",
        "/v1/%00messages",
        "/v1/%zz",
        "/v1/%ff",
        "/v1/%2525252525252e",
    ] {
        assert_eq!(
            RouteClass::classify("POST", path),
            Err(UnsafePath),
            "{path}"
        );
    }
}

#[tokio::test]
async fn side_and_account_failures_never_rest_a_healthy_account() {
    let policy = CooldownPolicy::default();
    let vault = Vault::new();
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    for class in [RouteClass::Side, RouteClass::Account, RouteClass::Serve] {
        for status in FAILURES {
            let retry_after = Some(Duration::from_secs(3600));
            let signal = AccountSignal::from_status(*status, retry_after);
            let verdict = policy.judge(class, Engine::Claude, ACCOUNT, signal);
            assert_eq!(verdict, Verdict::default(), "{class:?} {status}");
        }
    }
    assert!(vault.can_lease(Engine::Claude, ACCOUNT).await);
}

#[tokio::test]
async fn a_model_failure_rests_only_its_own_account() {
    let policy = CooldownPolicy::default();
    for (status, retry_after, rest) in [
        (429, None, 30),
        (429, Some(120), 120),
        (429, Some(0), 1),
        (402, None, 30),
        (401, None, 300),
        (503, None, 15),
    ] {
        let vault = Vault::new();
        for engine in [Engine::Claude, Engine::Codex] {
            vault.enrol(engine, ACCOUNT, TOKEN).await;
        }
        let signal = AccountSignal::from_status(status, retry_after.map(Duration::from_secs));
        let verdict = policy.judge(RouteClass::Model, Engine::Claude, ACCOUNT, signal);
        assert!(verdict.failover);
        let order = verdict.cooldown.expect("a cooldown");
        vault.store.cool_down(&order).await.expect("stored");

        assert!(vault.can_lease(Engine::Codex, ACCOUNT).await);
        vault.clock.advance(Duration::from_secs(rest - 1));
        assert!(!vault.can_lease(Engine::Claude, ACCOUNT).await, "{status}");
        vault.clock.advance(Duration::from_secs(1));
        assert!(vault.can_lease(Engine::Claude, ACCOUNT).await, "{status}");
    }
}

#[test]
fn a_bad_request_is_not_the_fault_of_the_account() {
    let policy = CooldownPolicy::default();
    for status in [200, 304, 400, 403, 404, 413, 422] {
        let signal = AccountSignal::from_status(status, None);
        let verdict = policy.judge(RouteClass::Model, Engine::Claude, ACCOUNT, signal);
        assert_eq!(verdict, Verdict::default(), "{status}");
    }
}

#[tokio::test]
async fn a_short_cooldown_never_cuts_a_longer_one_and_an_enrolment_ends_it() {
    let policy = CooldownPolicy::default();
    let vault = Vault::new();
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    for (status, retry_after) in [(429, Some(Duration::from_secs(3600))), (503, None)] {
        let signal = AccountSignal::from_status(status, retry_after);
        let verdict = policy.judge(RouteClass::Model, Engine::Claude, ACCOUNT, signal);
        let order = verdict.cooldown.expect("a cooldown");
        vault.store.cool_down(&order).await.expect("stored");
    }
    vault.clock.advance(Duration::from_secs(3599));
    assert!(!vault.can_lease(Engine::Claude, ACCOUNT).await);
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    assert!(vault.can_lease(Engine::Claude, ACCOUNT).await);
}

#[test]
fn probe_route_classes() {
    let cases = [
        (
            "GET",
            "/ws/google.ai.generativelanguage.v1alpha.GenerativeService.BidiGenerateContentConstrained",
            RouteClass::Model,
        ),
        (
            "POST",
            "/v1/projects/p/locations/l/publishers/google/models/m:computeTokens",
            RouteClass::Side,
        ),
        (
            "POST",
            "/v1/projects/p/locations/l/publishers/google/models/m:fetchPredictOperation",
            RouteClass::Side,
        ),
        (
            "POST",
            "/v1/projects/billing/locations/l/batchPredictionJobs",
            RouteClass::Model,
        ),
        (
            "POST",
            "/openai/deployments/usage/images/generations",
            RouteClass::Model,
        ),
    ];
    let mut wrong = 0;
    for (method, path, expected) in cases {
        let class = RouteClass::classify(method, path);
        assert_eq!(class, Ok(expected), "{method} {path}");
        wrong += usize::from(class != Ok(expected));
    }
    assert_eq!(wrong, 0);
}
