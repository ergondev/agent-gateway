//! The runner with real processes. `fixtures/fake-cli.sh` stands in for the official CLIs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::RequestAttribution;
use gateway_runner::{
    ClassBError, ClassBStore, CooldownOrder, Custody, CustodyConfig, Engine, FinishReason,
    InMemoryClassBStore, IssueRequest, Lease, NewSession, RenewRequest, RevokedLease, Revoker,
    Runner, RunnerConfig, RunnerError, SealedLogin, SessionEnd, SessionUsage, StartError,
    StoredLogin, Turn, TurnError, TurnErrorCode, TurnEventKind, TurnHandle,
};
use gateway_store::StoreError;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::spec::assert_stream_event;
use crate::support::{keyring, login, login_of, Vault, ACCOUNT};

const TOKEN: &str = "vendor-access-token-0001";
/// The token that the stand-in writes when it refreshes its login.
const NEW_TOKEN: &str = "vendor-access-token-0002";
const FAKE_CLI: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake-cli.sh");
/// Far more than any step needs, so a busy machine cannot fail a test.
const PATIENCE: Duration = Duration::from_secs(20);
/// What the stand-in counts for each response of its model.
const SPENT: SessionUsage = SessionUsage {
    input_tokens: 3,
    output_tokens: 2,
    reasoning_tokens: 0,
    cache_read_tokens: 0,
    cache_write_tokens: 0,
};

/// A directory for one test, removed at its end.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let name = format!("{name}-{}", std::process::id());
        // The runner creates the directory itself.
        Self(Path::new(env!("CARGO_TARGET_TMPDIR")).join(name))
    }

    fn config(&self) -> RunnerConfig {
        let binaries = Engine::ALL.map(|engine| (engine, PathBuf::from(FAKE_CLI)));
        RunnerConfig {
            turn_timeout: PATIENCE,
            stop_grace: PATIENCE,
            max_line_bytes: 64 * 1024,
            ..RunnerConfig::new(self.0.clone(), BTreeMap::from(binaries))
        }
    }

    /// What the stand-in reported, once it did.
    async fn report(&self, name: &str) -> String {
        let path = self.0.join(name);
        wait_for(|| fs::read_to_string(&path).is_ok_and(|text| text.ends_with('\n'))).await;
        fs::read_to_string(&path).expect("a text report")
    }

    async fn wait_until_child_is_dead(&self) {
        let pid = self.report("child").await;
        let stat = PathBuf::from(format!("/proc/{}/stat", pid.trim()));
        // A dead process can stay as a zombie until its new parent collects it.
        wait_for(|| fs::read_to_string(&stat).map_or(true, |stat| stat.contains(") Z "))).await;
    }

    fn homes(&self) -> usize {
        let entries = fs::read_dir(&self.0).expect("the scratch directory exists");
        let names = entries.map(|entry| entry.expect("a readable entry").file_name());
        names
            .filter(|name| name.to_string_lossy().starts_with("cbs_"))
            .count()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn wait_for(condition: impl Fn() -> bool) {
    let poll = async {
        while !condition() {
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(PATIENCE, poll).await.expect("the condition holds");
}

struct Fixture {
    vault: Vault,
    runner: Runner,
    scratch: Scratch,
}

impl Fixture {
    async fn new(name: &str) -> Self {
        Self::with(name, CustodyConfig::default(), PATIENCE).await
    }

    /// Starts with one login for each engine.
    async fn with(name: &str, custody: CustodyConfig, turn_timeout: Duration) -> Self {
        let scratch = Scratch::new(name);
        let vault = Vault::with_config(keyring(&["k1"]), custody);
        for engine in Engine::ALL {
            vault.enrol(engine, ACCOUNT, TOKEN).await;
        }
        let config = RunnerConfig {
            turn_timeout,
            stop_grace: PATIENCE.min(custody.default_ttl / 20),
            ..scratch.config()
        };
        let runner = Runner::new(vault.custody.clone(), config).expect("a valid configuration");
        Self {
            vault,
            runner,
            scratch,
        }
    }

    fn start(&self, engine: Engine, scenario: &str) -> TurnHandle {
        let turn = turn(engine, scenario);
        self.runner.start(turn).expect("the turn starts")
    }

    async fn run(&self, engine: Engine, scenario: &str) -> Vec<TurnEventKind> {
        rest(&mut self.start(engine, scenario)).await
    }

    async fn stored_token_is(&self, engine: Engine, token: &str) -> bool {
        let issued = self.vault.issue(engine, "probe").await;
        issued.login.expose() == login(engine, token).expose()
    }
}

fn turn(engine: Engine, scenario: &str) -> Turn {
    Turn {
        engine,
        model: scenario.to_string(),
        prompt: "What is the \"answer\"?".to_string(),
        account_id: None,
        attribution: RequestAttribution {
            app_name: "app".to_string(),
            project: None,
            issue: None,
            agent: None,
            session: None,
        },
        runaway_abort: None,
    }
}

/// Reads all events that are left. Each one must follow the shared contract.
async fn rest(handle: &mut TurnHandle) -> Vec<TurnEventKind> {
    let mut events = Vec::new();
    while let Some(event) = timeout(PATIENCE, handle.next())
        .await
        .expect("the turn ends")
    {
        assert_stream_event(&serde_json::to_value(&event).expect("plain JSON"));
        events.push(event.kind);
    }
    events
}

fn error_of(mut events: Vec<TurnEventKind>) -> TurnError {
    match events.pop() {
        Some(TurnEventKind::Error { error }) => error,
        other => panic!("the turn did not fail: {other:?}"),
    }
}

fn text_of(events: &[TurnEventKind]) -> String {
    let texts = events.iter().filter_map(|event| match event {
        TurnEventKind::TextDelta { delta } => Some(delta.as_str()),
        _ => None,
    });
    texts.collect()
}

#[tokio::test]
async fn every_official_cli_runs_a_turn_in_a_private_home() {
    for engine in Engine::ALL {
        let test = Fixture::new(&format!("turn-{engine}")).await;
        let mut handle = test.start(engine, "ok");
        let session = handle.session_id().to_string();
        let events = rest(&mut handle).await;

        let mut expected = vec![TurnEventKind::Start {
            auth_mode: "cli",
            request_id: session.clone(),
        }];
        if engine != Engine::Agy {
            let delta = "Hm.".to_string();
            expected.push(TurnEventKind::ThinkingDelta { delta });
        }
        let delta = "Hello".to_string();
        expected.push(TurnEventKind::TextDelta { delta });
        expected.push(TurnEventKind::Usage { usage: SPENT });
        expected.push(TurnEventKind::Done {
            finish_reason: FinishReason::Stop,
            usage: SPENT,
        });
        assert_eq!(events, expected, "{engine}");

        let report = |name: &str| fs::read_to_string(test.scratch.0.join(name)).expect("a report");
        assert_eq!(report("login").as_bytes(), login(engine, TOKEN).expose());
        // A directory below a set-group-ID directory has that bit too. Only the access bits count.
        let modes = report("modes");
        let access = modes.lines().map(|mode| {
            let mode = u32::from_str_radix(mode, 8).expect("an octal mode");
            mode & 0o777
        });
        assert_eq!(access.collect::<Vec<_>>(), [0o600, 0o700], "{modes}");
        assert!(report("stdin").contains("answer"));
        // Every user of the host can read the arguments of a process.
        let args = report("args");
        assert!(!args.contains("answer") && !args.contains("vendor-access"));

        let recorded = test.vault.store.finished_session(&session);
        assert_eq!(recorded, Some((SessionEnd::Completed, SPENT)));
        assert_eq!(test.scratch.homes(), 0);
        assert!(test.vault.can_lease(engine, ACCOUNT).await);
    }
}

const ENVIRONMENT_TEST: &str = "runner::a_cli_gets_exactly_the_documented_environment";

#[tokio::test]
async fn a_cli_gets_exactly_the_documented_environment() {
    const SHARED: &[&str] = &[
        "DBUS_SESSION_BUS_ADDRESS",
        "HOME",
        "LANG",
        "NO_COLOR",
        "PATH",
        "TERM",
        "TMPDIR",
    ];
    let own: [(Engine, &[&str]); 4] = [
        (Engine::Agy, &[]),
        (
            Engine::Claude,
            &[
                "CLAUDE_CODE_DISABLE_ATTACHMENTS",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
                "CLAUDE_CONFIG_DIR",
            ],
        ),
        (Engine::Codex, &["CODEX_HOME"]),
        (
            Engine::Grok,
            &[
                "GROK_DISABLE_AUTOUPDATER",
                "GROK_HOME",
                "GROK_TELEMETRY_ENABLED",
            ],
        ),
    ];
    for (engine, own) in own {
        let test = Fixture::new(&format!("env-{engine}")).await;
        test.run(engine, "ok").await;
        let report = test.scratch.report("env").await;
        let env: BTreeMap<&str, &str> = report
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        let names: BTreeSet<&str> = env.keys().copied().collect();
        let expected: BTreeSet<&str> = SHARED.iter().chain(own).copied().collect();
        assert_eq!(names, expected, "{engine}");

        let home = env["HOME"];
        assert!(Path::new(home).starts_with(&test.scratch.0), "{home}");
        for name in ["TMPDIR", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "GROK_HOME"] {
            let path = env.get(name).copied().unwrap_or(home);
            assert!(path.starts_with(home), "{engine}: {name}={path}");
        }
        // The host keyring holds the logins of the host user.
        let bus = env["DBUS_SESSION_BUS_ADDRESS"];
        assert!(bus.starts_with(&format!("unix:path={home}/")), "{bus}");
    }
}

#[test]
fn a_cli_never_sees_the_proxy_the_keys_or_the_logins_of_the_gateway() {
    // A second process runs the exact check above, so no other test sees these variables.
    let this_test_binary = std::env::current_exe().expect("a path");
    let output = Command::new(this_test_binary)
        .args(["--exact", ENVIRONMENT_TEST])
        .envs(
            [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "https_proxy",
                "AGY_LLM_GATEWAY_URL",
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_BASE_URL",
                "CLAUDE_CODE_OAUTH_TOKEN",
                "CLAUDE_CONFIG_DIR",
                "CLOUD_CODE_URL",
                "CODEX_HOME",
                "GATEWAY_CLASS_B_MASTER_KEYS",
                "GOOGLE_APPLICATION_CREDENTIALS",
                "LD_PRELOAD_TEST",
                "NODE_OPTIONS_TEST",
                "OPENAI_API_KEY",
                "XAI_API_KEY",
            ]
            .map(|name| (name, "/from-the-gateway")),
        )
        .output()
        .expect("the test binary runs");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("1 passed"), "{text}");
}

#[tokio::test]
async fn a_login_that_the_cli_refreshed_replaces_the_stored_one() {
    for engine in Engine::ALL {
        let test = Fixture::new(&format!("refresh-{engine}")).await;
        test.run(engine, "refresh").await;
        assert!(test.stored_token_is(engine, NEW_TOKEN).await, "{engine}");
    }
}

#[tokio::test]
async fn a_paid_key_in_the_login_file_never_reaches_custody() {
    for engine in Engine::ALL {
        let test = Fixture::new(&format!("swap-{engine}")).await;
        test.run(engine, "swap-in-paid-key").await;
        assert!(test.stored_token_is(engine, TOKEN).await, "{engine}");
    }
}

#[tokio::test]
async fn a_login_file_that_is_too_large_does_not_keep_the_lease_open() {
    let test = Fixture::new("bloat").await;
    let events = test.run(Engine::Claude, "bloat").await;
    assert_eq!(text_of(&events), "Hello");
    assert!(test.stored_token_is(Engine::Claude, TOKEN).await);
}

#[tokio::test]
async fn the_login_never_shows_in_the_output_or_an_error() {
    let test = Fixture::new("leak").await;
    for engine in [Engine::Agy, Engine::Claude, Engine::Grok] {
        let events = test.run(engine, "leak").await;
        assert_eq!(text_of(&events), "It is [REDACTED].", "{engine}");
    }
    let error = error_of(test.run(Engine::Claude, "limit").await);
    assert_eq!(error.message, "limit of [REDACTED]");
}

#[tokio::test]
async fn a_login_that_was_refreshed_in_the_turn_never_shows_either() {
    let test = Fixture::new("leak-refreshed").await;
    for engine in Engine::ALL {
        test.vault.enrol(engine, ACCOUNT, TOKEN).await;
        let events = test.run(engine, "leak-refreshed").await;
        let text = text_of(&events).replace("\n\n", "");
        let expected = "HelloIt is [REDACTED], not [REDACTED].";
        assert_eq!(text, expected, "{engine}");
    }
    test.vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let error = error_of(test.run(Engine::Claude, "crash-refreshed").await);
    assert_eq!(error.message, "bad [REDACTED]");
}

#[tokio::test]
async fn a_login_split_over_thinking_and_text_never_shows() {
    let test = Fixture::new("leak-channels").await;
    for engine in [Engine::Claude, Engine::Codex, Engine::Grok] {
        let events = test.run(engine, "leak-over-channels").await;
        let shown: String = events
            .iter()
            .filter_map(|event| match event {
                TurnEventKind::ThinkingDelta { delta } | TurnEventKind::TextDelta { delta } => {
                    Some(delta.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(shown, "Hm.It is [REDACTED].", "{engine}");
        assert_eq!(text_of(&events), ".", "{engine}");
    }
}

#[tokio::test]
async fn a_cli_cannot_put_another_vendor_account_into_custody() {
    let test = Fixture::new("swap-account").await;
    let owned = login_of(Engine::Claude, TOKEN, "work");
    let enrolled = test.vault.custody.enrol(ACCOUNT, &owned, false).await;
    enrolled.expect("the login is stored");
    let events = test.run(Engine::Claude, "swap-account").await;
    assert_eq!(text_of(&events), "Hello");
    // The lease ended, and the account still has its own login.
    let next = test.vault.issue(Engine::Claude, "probe").await;
    assert_eq!(next.login.expose(), owned.expose());
}

#[tokio::test]
async fn a_prompt_that_an_error_quotes_never_rests_an_account() {
    let test = Fixture::new("quote-prompt").await;
    for engine in Engine::ALL {
        let error = error_of(test.run(engine, "quote-prompt").await);
        assert!(error.message.contains("status 401"), "{engine}: {error:?}");
        let status = (engine == Engine::Claude).then_some(400);
        assert_eq!(error.status_code, status, "{engine}");
        assert!(test.vault.can_lease(engine, ACCOUNT).await, "{engine}");
    }
}

#[tokio::test]
async fn a_cli_cannot_read_the_environment_of_the_gateway() {
    let test = Fixture::new("peek").await;
    test.run(Engine::Claude, "ok").await;
    assert_eq!(nix::sys::prctl::get_dumpable(), Ok(false));
    // The kernel lets root read every process.
    if !nix::unistd::geteuid().is_root() {
        assert_eq!(test.scratch.report("parent").await, "closed\n");
    }
}

#[tokio::test]
async fn a_rate_limit_rests_the_account_until_its_reset() {
    for (engine, rest_secs) in [(Engine::Claude, 3600), (Engine::Agy, 30)] {
        let test = Fixture::new(&format!("limit-{engine}")).await;
        let mut handle = test.start(engine, "limit");
        let session = handle.session_id().to_string();
        let error = error_of(rest(&mut handle).await);
        assert_eq!(error.code, TurnErrorCode::RateLimited, "{engine}");
        assert_eq!(error.status_code, Some(429));
        assert!(error.retryable);
        // The result has no counts, but the model answered once before the limit.
        let recorded = test.vault.store.finished_session(&session);
        let end = SessionEnd::Failed("rate_limited");
        assert_eq!(recorded, Some((end, SPENT)), "{engine}");
        // The vendor's reset time has whole seconds, so allow a few of them.
        test.vault
            .clock
            .advance(Duration::from_secs(rest_secs - 10));
        assert!(!test.vault.can_lease(engine, ACCOUNT).await, "{engine}");

        // Another account takes over at once.
        test.vault.enrol(engine, "spare", TOKEN).await;
        let events = test.run(engine, "ok").await;
        assert_eq!(text_of(&events), "Hello");

        test.vault.clock.advance(Duration::from_secs(11));
        assert!(test.vault.can_lease(engine, ACCOUNT).await, "{engine}");
    }
}

#[tokio::test]
async fn a_refused_login_fails_over_but_a_crash_does_not_blame_the_account() {
    let test = Fixture::new("failures").await;
    let mut handle = test.start(Engine::Claude, "crash");
    let session = handle.session_id().to_string();
    let error = error_of(rest(&mut handle).await);
    assert_eq!(error.code, TurnErrorCode::UpstreamError);
    assert_eq!(error.status_code, None);
    let recorded = test.vault.store.finished_session(&session);
    let end = SessionEnd::Failed("upstream_error");
    assert_eq!(recorded, Some((end, SessionUsage::default())));

    // The account still works, so this turn gets a lease and only then fails.
    let error = error_of(test.run(Engine::Claude, "unauthorized").await);
    assert_eq!(error.code, TurnErrorCode::AuthFailed);
    assert!(error.retryable, "another account can serve the request");
    let error = error_of(test.run(Engine::Claude, "ok").await);
    assert_eq!(error.code, TurnErrorCode::ProviderUnavailable);
}

#[tokio::test]
async fn a_tool_call_or_an_endless_line_ends_the_turn_at_once() {
    for scenario in ["tool", "long-line"] {
        let test = Fixture::new(scenario).await;
        let error = error_of(test.run(Engine::Claude, scenario).await);
        assert_eq!(error.code, TurnErrorCode::UpstreamError, "{scenario}");
        assert_eq!(error.retryable, scenario != "tool", "{scenario}");
        test.scratch.wait_until_child_is_dead().await;
        assert!(test.vault.can_lease(Engine::Claude, ACCOUNT).await);
    }
}

#[tokio::test]
async fn a_cancel_kills_every_process_and_returns_the_login() {
    let test = Fixture::new("cancel").await;
    let mut handle = test.start(Engine::Claude, "refresh-and-hang");
    let session = handle.session_id().to_string();
    test.scratch.report("child").await;
    handle.cancel_token().cancel();
    let error = error_of(rest(&mut handle).await);
    assert_eq!(error.code, TurnErrorCode::Cancelled);
    assert!(!error.retryable);
    test.scratch.wait_until_child_is_dead().await;
    let recorded = test.vault.store.finished_session(&session);
    assert_eq!(
        recorded,
        Some((SessionEnd::Cancelled, SessionUsage::default()))
    );
    assert_eq!(test.scratch.homes(), 0);
    assert!(test.stored_token_is(Engine::Claude, NEW_TOKEN).await);
}

#[tokio::test]
async fn a_stopped_turn_still_reports_the_tokens_that_it_spent() {
    // Codex counts only at the end of a turn.
    for engine in [Engine::Agy, Engine::Claude, Engine::Grok] {
        let test = Fixture::new(&format!("spent-{engine}")).await;
        let mut handle = test.start(engine, "spend-and-hang");
        let session = handle.session_id().to_string();
        test.scratch.report("child").await;
        handle.cancel_token().cancel();
        let events = rest(&mut handle).await;
        let usage = TurnEventKind::Usage { usage: SPENT };
        assert!(events.contains(&usage), "{engine}: {events:?}");
        let recorded = test.vault.store.finished_session(&session);
        assert_eq!(recorded, Some((SessionEnd::Cancelled, SPENT)), "{engine}");
    }
}

#[tokio::test]
async fn a_stopped_turn_counts_the_tokens_that_nobody_had_read_yet() {
    for engine in [Engine::Agy, Engine::Claude, Engine::Grok] {
        let test = Fixture::new(&format!("late-{engine}")).await;
        let mut handle = test.start(engine, "spend-when-stopped");
        let session = handle.session_id().to_string();
        test.scratch.report("child").await;
        handle.cancel_token().cancel();
        let events = rest(&mut handle).await;
        let usage = TurnEventKind::Usage { usage: SPENT };
        assert!(events.contains(&usage), "{engine}: {events:?}");
        let recorded = test.vault.store.finished_session(&session);
        assert_eq!(recorded, Some((SessionEnd::Cancelled, SPENT)), "{engine}");
    }
}

#[tokio::test]
async fn a_runaway_breaker_stops_the_turn_and_forbids_a_retry() {
    let test = Fixture::new("runaway").await;
    let abort = CancellationToken::new();
    let watched = Turn {
        runaway_abort: Some(abort.clone()),
        ..turn(Engine::Claude, "spend-and-hang")
    };
    let mut handle = test.runner.start(watched.clone()).expect("the turn starts");
    let session = handle.session_id().to_string();
    test.scratch.report("child").await;
    abort.cancel();
    let error = error_of(rest(&mut handle).await);
    assert_eq!(error.code, TurnErrorCode::Cancelled);
    assert!(error.runaway && !error.retryable, "{error:?}");
    test.scratch.wait_until_child_is_dead().await;
    let recorded = test.vault.store.finished_session(&session);
    assert_eq!(recorded, Some((SessionEnd::Runaway, SPENT)));

    // The breaker is open already, so the next turn needs neither a login nor a CLI.
    let mut handle = test.runner.start(watched).expect("the turn starts");
    let events = rest(&mut handle).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(error_of(events).runaway);
    // The account did nothing wrong.
    assert!(test.vault.can_lease(Engine::Claude, ACCOUNT).await);
}

#[tokio::test]
async fn a_cli_that_ignores_the_stop_signal_is_killed() {
    let test = Fixture::with("ignore-stop", short_lease(), PATIENCE).await;
    let mut handle = test.start(Engine::Grok, "ignore-stop");
    test.scratch.report("child").await;
    handle.cancel_token().cancel();
    let error = error_of(rest(&mut handle).await);
    assert_eq!(error.code, TurnErrorCode::Cancelled);
    test.scratch.wait_until_child_is_dead().await;
    assert!(test.vault.can_lease(Engine::Grok, ACCOUNT).await);
}

#[tokio::test]
async fn a_daemon_that_left_the_process_group_dies_too() {
    let test = Fixture::new("daemon").await;
    let events = test.run(Engine::Codex, "daemon").await;
    assert_eq!(text_of(&events), "Hello");
    test.scratch.wait_until_child_is_dead().await;
}

#[tokio::test]
async fn a_dropped_handle_stops_its_turn() {
    let test = Fixture::new("drop").await;
    let handle = test.start(Engine::Codex, "hang");
    test.scratch.report("child").await;
    drop(handle);
    test.scratch.wait_until_child_is_dead().await;
    wait_for(|| test.scratch.homes() == 0).await;
}

#[tokio::test]
async fn a_turn_that_takes_too_long_is_stopped() {
    let limit = Duration::from_millis(500);
    let test = Fixture::with("timeout", CustodyConfig::default(), limit).await;
    let error = error_of(test.run(Engine::Claude, "hang").await);
    assert_eq!(error.code, TurnErrorCode::Timeout);
    assert_eq!(test.scratch.homes(), 0);
    assert!(test.vault.can_lease(Engine::Claude, ACCOUNT).await);
}

/// A lease that a running turn renews after two seconds.
fn short_lease() -> CustodyConfig {
    CustodyConfig {
        default_ttl: Duration::from_secs(6),
        ..CustodyConfig::default()
    }
}

#[tokio::test]
async fn a_lost_lease_stops_the_cli() {
    let test = Fixture::with("lost", short_lease(), PATIENCE).await;
    let mut handle = test.start(Engine::Claude, "hang");
    test.scratch.report("child").await;
    assert!(!test.vault.can_lease(Engine::Claude, ACCOUNT).await);
    let fresh = login(Engine::Claude, NEW_TOKEN);
    let enrolled = test.vault.custody.enrol(ACCOUNT, &fresh, true).await;
    enrolled.expect("the owner replaces the login");
    let error = error_of(rest(&mut handle).await);
    assert_eq!(error.code, TurnErrorCode::ProviderUnavailable);
    test.scratch.wait_until_child_is_dead().await;
    // The late return of the old login did not overwrite the new one.
    assert!(test.stored_token_is(Engine::Claude, NEW_TOKEN).await);
}

#[tokio::test]
async fn a_turn_stops_before_the_longest_lifetime_of_its_lease() {
    let lifetime = Duration::from_secs(4);
    let config = CustodyConfig {
        default_ttl: Duration::from_secs(3),
        max_ttl: Duration::from_secs(3),
        max_lease_lifetime: Some(lifetime),
        ..CustodyConfig::default()
    };
    let test = Fixture::with("lifetime", config, PATIENCE).await;
    let started = Instant::now();
    let mut handle = test.start(Engine::Claude, "hang");
    test.scratch.wait_until_child_is_dead().await;
    // Renewed once, so it outlived the first expiry, but not the last one.
    let took = started.elapsed();
    assert!(took > config.default_ttl && took < lifetime, "{took:?}");
    let error = error_of(rest(&mut handle).await);
    assert_eq!(error.code, TurnErrorCode::ProviderUnavailable);
}

#[tokio::test]
async fn a_renewal_saves_a_refreshed_login_while_the_turn_runs() {
    let test = Fixture::with("renew", short_lease(), PATIENCE).await;
    let row = || test.vault.store.sealed_login(Engine::Claude, ACCOUNT);
    let before = row();
    let mut handle = test.start(Engine::Claude, "refresh-and-hang");
    wait_for(|| row() != before).await;
    assert!(!test.vault.can_lease(Engine::Claude, ACCOUNT).await);
    handle.cancel_token().cancel();
    rest(&mut handle).await;
    assert!(test.stored_token_is(Engine::Claude, NEW_TOKEN).await);
}

#[tokio::test]
async fn a_shutdown_waits_until_every_login_is_back() {
    let test = Fixture::new("shutdown").await;
    let mut handle = test.start(Engine::Grok, "refresh-and-hang");
    test.scratch.report("child").await;
    let stopped = timeout(PATIENCE, test.runner.shutdown()).await;
    stopped.expect("the shutdown ends");
    assert!(test.stored_token_is(Engine::Grok, NEW_TOKEN).await);
    assert_eq!(test.scratch.homes(), 0);
    let error = error_of(rest(&mut handle).await);
    assert_eq!(error.code, TurnErrorCode::ProviderUnavailable);
    let refused = test.runner.start(turn(Engine::Grok, "ok"));
    assert!(matches!(refused, Err(StartError::ShuttingDown)));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Health {
    Up,
    Down,
    /// The connection stays open, but no answer comes.
    Hangs,
    /// Every answer comes, but late.
    Slow,
}

/// A store that a test can take down.
struct Outage {
    store: Arc<InMemoryClassBStore>,
    health: Mutex<Health>,
    /// When the last lease that a caller got will end.
    leased_until: Mutex<DateTime<Utc>>,
}

impl Outage {
    /// Starts a runner over a store that works, with one Claude login in it.
    async fn new(scratch: &Scratch, default_ttl: Duration) -> (Arc<Self>, Custody, Runner) {
        let store = Arc::new(Self {
            store: Arc::new(InMemoryClassBStore::new()),
            health: Mutex::new(Health::Up),
            leased_until: Mutex::default(),
        });
        let config = CustodyConfig {
            default_ttl,
            store_timeout: Duration::from_millis(200),
            ..CustodyConfig::default()
        };
        let custody = Custody::new(store.clone(), keyring(&["k1"]), config).expect("valid");
        let old = login(Engine::Claude, TOKEN);
        custody.enrol(ACCOUNT, &old, false).await.expect("stored");
        let config = RunnerConfig {
            stop_grace: PATIENCE.min(default_ttl / 4),
            ..scratch.config()
        };
        let runner = Runner::new(custody.clone(), config).expect("valid");
        (store, custody, runner)
    }

    fn set(&self, health: Health) {
        *self.health.lock().expect("health lock") = health;
    }

    fn note(&self, lease: &Lease) {
        *self.leased_until.lock().expect("lease lock") = lease.expires_at;
    }

    async fn up(&self) -> Result<&InMemoryClassBStore, ClassBError> {
        let health = *self.health.lock().expect("health lock");
        match health {
            Health::Up => Ok(&self.store),
            Health::Down => Err(StoreError::Unavailable("test outage".to_string()).into()),
            Health::Hangs => std::future::pending().await,
            Health::Slow => {
                sleep(Duration::from_millis(100)).await;
                Ok(&self.store)
            }
        }
    }
}

#[async_trait]
impl ClassBStore for Outage {
    async fn enrol(&self, login: StoredLogin, end: bool) -> Result<(), ClassBError> {
        self.up().await?.enrol(login, end).await
    }

    async fn issue_lease(
        &self,
        request: IssueRequest,
    ) -> Result<(Lease, SealedLogin), ClassBError> {
        let (lease, login) = self.up().await?.issue_lease(request).await?;
        self.note(&lease);
        Ok((lease, login))
    }

    async fn find_lease(&self, engine: Engine, id: &str) -> Result<Option<Lease>, ClassBError> {
        self.up().await?.find_lease(engine, id).await
    }

    async fn find_login(
        &self,
        engine: Engine,
        account_id: &str,
    ) -> Result<Option<SealedLogin>, ClassBError> {
        self.up().await?.find_login(engine, account_id).await
    }

    async fn renew_lease(&self, request: RenewRequest) -> Result<Lease, ClassBError> {
        let lease = self.up().await?.renew_lease(request).await?;
        self.note(&lease);
        Ok(lease)
    }

    async fn revoke_lease(
        &self,
        engine: Engine,
        id: &str,
        revoker: &Revoker,
        updated: Option<SealedLogin>,
    ) -> Result<RevokedLease, ClassBError> {
        self.up()
            .await?
            .revoke_lease(engine, id, revoker, updated)
            .await
    }

    async fn cool_down(&self, order: &CooldownOrder) -> Result<(), ClassBError> {
        self.up().await?.cool_down(order).await
    }

    async fn logins_on_other_keys(&self, active: &str) -> Result<Vec<StoredLogin>, ClassBError> {
        self.up().await?.logins_on_other_keys(active).await
    }

    async fn replace_key_wrap(
        &self,
        old: &StoredLogin,
        new: &SealedLogin,
    ) -> Result<bool, ClassBError> {
        self.up().await?.replace_key_wrap(old, new).await
    }

    async fn start_session(&self, session: &NewSession) -> Result<(), ClassBError> {
        self.up().await?.start_session(session).await
    }

    async fn finish_session(
        &self,
        id: &str,
        end: SessionEnd,
        usage: SessionUsage,
    ) -> Result<(), ClassBError> {
        self.up().await?.finish_session(id, end, usage).await
    }
}

#[tokio::test]
async fn a_refreshed_login_survives_a_store_outage() {
    for outage in [Health::Down, Health::Hangs] {
        let scratch = Scratch::new(&format!("outage-{outage:?}"));
        let ttl = CustodyConfig::default().default_ttl;
        let (store, custody, runner) = Outage::new(&scratch, ttl).await;

        let started = runner.start(turn(Engine::Claude, "refresh-and-hang"));
        let mut handle = started.expect("the turn starts");
        scratch.report("child").await;
        store.set(outage);
        let refused = custody.issue_lease(Engine::Claude, None, "app", None);
        let refused = timeout(PATIENCE, refused).await.expect("an answer");
        assert!(matches!(refused, Err(ClassBError::Store(_))), "{outage:?}");
        handle.cancel_token().cancel();
        // The caller hears about the end although the store is away.
        let error = error_of(rest(&mut handle).await);
        assert_eq!(error.code, TurnErrorCode::Cancelled);
        store.set(Health::Up);

        timeout(PATIENCE, runner.shutdown())
            .await
            .expect("the login is returned");
        let issued = custody.issue_lease(Engine::Claude, None, "app", None).await;
        let returned = issued.expect("the lease ended").login;
        assert_eq!(returned.expose(), login(Engine::Claude, NEW_TOKEN).expose());
    }
}

#[tokio::test]
async fn a_cli_is_gone_before_a_lease_ends_that_nobody_can_renew() {
    let scratch = Scratch::new("no-renewal");
    // The runner starts to renew 4 seconds before the lease ends, and gives up 3 seconds before.
    let ttl = Duration::from_secs(6);
    let (store, _custody, runner) = Outage::new(&scratch, ttl).await;
    let started = runner.start(turn(Engine::Claude, "hang"));
    let mut handle = started.expect("the turn starts");
    scratch.report("child").await;
    store.set(Health::Hangs);
    scratch.wait_until_child_is_dead().await;
    // After that, the store may give the login to another holder.
    let left = *store.leased_until.lock().expect("lease lock") - Utc::now();
    assert!(left > chrono::Duration::zero(), "{left}");
    store.set(Health::Up);
    let error = error_of(rest(&mut handle).await);
    assert_eq!(error.code, TurnErrorCode::ProviderUnavailable);
}

#[tokio::test]
async fn a_turn_without_a_free_login_fails_before_it_starts_a_cli() {
    let test = Fixture::new("no-login").await;
    test.vault.issue(Engine::Claude, "other").await;
    let events = test.run(Engine::Claude, "ok").await;
    assert_eq!(events.len(), 1);
    assert_eq!(error_of(events).code, TurnErrorCode::ProviderUnavailable);
    assert!(!test.scratch.0.join("args").exists());

    let missing = Turn {
        account_id: Some("unknown".to_string()),
        ..turn(Engine::Codex, "ok")
    };
    let mut handle = test.runner.start(missing).expect("the turn starts");
    let error = error_of(rest(&mut handle).await);
    assert_eq!(error.code, TurnErrorCode::ProviderUnavailable);
}

#[tokio::test]
async fn an_invalid_turn_is_refused() {
    let test = Fixture::new("invalid").await;
    for model in ["", "-p", "a b", "a\nb", "é", &"x".repeat(129)] {
        let result = test.runner.start(turn(Engine::Claude, model));
        assert!(
            matches!(result, Err(StartError::InvalidTurn(_))),
            "{model:?}"
        );
    }
    for paid in [
        "sk-ant-api03-notreal",
        "sk-proj-notreal",
        "AIzaNotReal0000000000000000000000000000",
    ] {
        let error = test.runner.start(turn(Engine::Claude, paid)).err();
        assert!(matches!(error, Some(StartError::Guard(_))), "{paid}");
        assert!(!error.expect("an error").to_string().contains("otreal"));
    }
    let silent = Turn {
        prompt: " \n".to_string(),
        ..turn(Engine::Claude, "ok")
    };
    let shown = format!("{silent:?}");
    assert!(shown.contains("prompt_bytes: 2"), "{shown}");
    let result = test.runner.start(silent);
    assert!(matches!(result, Err(StartError::InvalidTurn(_))));
}

#[tokio::test]
async fn an_unsafe_configuration_is_refused() {
    let scratch = Scratch::new("config");
    let vault = Vault::new();
    let runner = |config| Runner::new(vault.custody.clone(), config);

    let mut config = scratch.config();
    let relative = PathBuf::from("claude");
    config.binaries.insert(Engine::Claude, relative);
    let error = runner(config).err();
    assert!(matches!(
        error,
        Some(RunnerError::RelativeBinary(Engine::Claude))
    ));

    let mut config = scratch.config();
    config.stop_grace = Duration::from_secs(300);
    assert!(matches!(
        runner(config).err(),
        Some(RunnerError::GraceTooLong)
    ));

    for endpoint in [
        "",
        "gateway.example",
        "http://gateway.example",
        "http://127.0.0.1.gateway.example",
        "ftp://127.0.0.1",
        "https://user:hidden@gateway.example",
        "https://gateway.example/?key=hidden",
        "https://gateway.example/#hidden",
    ] {
        let mut config = scratch.config();
        config.cloud_code_endpoint = Some(endpoint.to_string());
        let error = runner(config).err().expect("an error");
        assert!(
            matches!(error, RunnerError::CloudCodeEndpoint(_)),
            "{endpoint}"
        );
        assert!(!error.to_string().contains("hidden"), "{error}");
    }

    fs::create_dir_all(scratch.0.join("cbs_old/.claude")).expect("created");
    let mode = |mode| fs::set_permissions(&scratch.0, Permissions::from_mode(mode));
    mode(0o770).expect("the test owns the directory");
    let error = runner(scratch.config()).err();
    assert!(matches!(error, Some(RunnerError::Scratch(_))), "{error:?}");
    mode(0o700).expect("the test owns the directory");

    // A home that a crash left behind holds a login, so the next start removes it.
    fs::write(scratch.0.join("cbs_old/.claude/.credentials.json"), TOKEN).expect("written");
    let mut config = scratch.config();
    config.binaries.remove(&Engine::Grok);
    let first = runner(config).expect("a valid configuration");
    assert_eq!(scratch.homes(), 0);
    let result = first.start(turn(Engine::Grok, "ok"));
    assert!(matches!(result, Err(StartError::NoCli(Engine::Grok))));

    // A second runner would remove the homes of the first one.
    let error = runner(scratch.config()).err();
    assert!(matches!(error, Some(RunnerError::Scratch(_))));
}

#[tokio::test]
async fn antigravity_talks_to_the_configured_gateway() {
    for (given, used) in [
        (
            "https://gateway.example/agy/",
            "https://gateway.example/agy",
        ),
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
        ("http://[::1]:8080/", "http://[::1]:8080"),
        ("http://localhost:8080", "http://localhost:8080"),
    ] {
        let scratch = Scratch::new("endpoint");
        let vault = Vault::new();
        vault.enrol(Engine::Agy, ACCOUNT, TOKEN).await;
        let mut config = scratch.config();
        config.cloud_code_endpoint = Some(given.to_string());
        let runner = Runner::new(vault.custody.clone(), config).expect("a valid configuration");
        let mut handle = runner
            .start(turn(Engine::Agy, "ok"))
            .expect("the turn starts");
        rest(&mut handle).await;
        let env = scratch.report("env").await;
        let line = format!("CLOUD_CODE_URL={used}");
        assert!(env.lines().any(|found| found == line), "{env}");
    }
}

#[tokio::test]
async fn a_new_runner_ends_the_clis_that_a_crash_left_behind() {
    let scratch = Scratch::new("leftover");
    fs::create_dir_all(&scratch.0).expect("created");
    fs::set_permissions(&scratch.0, Permissions::from_mode(0o700)).expect("our directory");
    let root = scratch.0.canonicalize().expect("a real path");
    let sleeper = |home: PathBuf| {
        let mut command = Command::new("sleep");
        command.arg("300").env_clear().env("HOME", home);
        command.env("PATH", "/usr/bin:/bin").spawn()
    };
    let mut leftover = sleeper(root.join("cbs_old")).expect("sleep runs");
    let mut stranger = sleeper(root.join("other")).expect("sleep runs");

    let runner = Runner::new(Vault::new().custody, scratch.config());
    let survived = stranger.try_wait().expect("a child");
    stranger.kill().expect("our child");
    stranger.wait().expect("our child");
    runner.expect("a valid configuration");
    assert_eq!(leftover.wait().expect("our child").signal(), Some(9));
    assert_eq!(survived, None);
}

#[tokio::test]
async fn a_changed_link_cannot_move_a_login() {
    let scratch = Scratch::new("link");
    let [real, other, link] = ["real", "other", "link"].map(|name| scratch.0.join(name));
    for directory in [&real, &other] {
        fs::create_dir_all(directory).expect("created");
        fs::set_permissions(directory, Permissions::from_mode(0o700)).expect("our directory");
    }
    symlink(&real, &link).expect("linked");
    let vault = Vault::new();
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let mut config = scratch.config();
    config.scratch_dir = link.clone();
    let runner = Runner::new(vault.custody.clone(), config).expect("a valid configuration");

    fs::remove_file(&link).expect("our link");
    symlink(&other, &link).expect("linked");
    let started = runner.start(turn(Engine::Claude, "ok"));
    rest(&mut started.expect("the turn starts")).await;
    assert!(real.join("login").exists());
    assert_eq!(fs::read_dir(&other).expect("our directory").count(), 0);
}

#[test]
fn the_crate_has_no_http_client() {
    let manifest = include_str!("../../Cargo.toml");
    for client in ["reqwest", "ureq", "curl", "isahc", "hyper-rustls", "client"] {
        assert!(!manifest.contains(client), "{client}");
    }
}

mod probes {
    use super::*;

    fn elapsed_error(start: Instant, events: Vec<TurnEventKind>) -> (Duration, TurnError) {
        (start.elapsed(), error_of(events))
    }

    /// Runner finding 1 (mo-chaz2p).
    #[tokio::test]
    async fn p01_a_crashed_cli_with_a_helper_ends_the_turn_at_once() {
        let test = Fixture::with("p01", CustodyConfig::default(), Duration::from_secs(12)).await;
        let start = Instant::now();
        let events = test.run(Engine::Grok, "crash-with-child").await;
        let (after, error) = elapsed_error(start, events);
        assert!(
            after < Duration::from_secs(5),
            "ended after {after:?} with {:?}: {}",
            error.code,
            error.message
        );
    }

    /// Runner finding 2 (mo-chaz2p): the outage is longer than the lease TTL.
    #[tokio::test]
    async fn p02_a_refreshed_login_survives_a_long_outage() {
        let scratch = Scratch::new("p02");
        let (store, custody, runner) = Outage::new(&scratch, Duration::from_secs(4)).await;
        let mut handle = runner
            .start(turn(Engine::Claude, "refresh-and-hang"))
            .expect("starts");
        scratch.report("child").await;
        store.set(Health::Down);
        let _error = error_of(rest(&mut handle).await);
        sleep(Duration::from_secs(8)).await;
        store.set(Health::Up);
        timeout(PATIENCE, runner.shutdown())
            .await
            .expect("the shutdown ends");
        let issued = custody
            .issue_lease(Engine::Claude, None, "app", None)
            .await
            .expect("free");
        assert_eq!(
            issued.login.expose(),
            login(Engine::Claude, NEW_TOKEN).expose(),
            "the refreshed login is lost, and the store hands out the old one"
        );
    }

    /// Runner finding 3 (mo-chaz2p).
    #[tokio::test]
    async fn p08_a_read_only_directory_cannot_keep_a_login_on_disk() {
        let scratch = Scratch::new("p08");
        let vault = Vault::new();
        vault.enrol(Engine::Codex, ACCOUNT, TOKEN).await;
        let runner = Runner::new(vault.custody.clone(), scratch.config()).expect("valid");
        let mut handle = runner
            .start(turn(Engine::Codex, "read-only-home"))
            .expect("starts");
        rest(&mut handle).await;
        runner.shutdown().await;
        drop(runner);
        let left = scratch.homes();
        let again = Runner::new(vault.custody.clone(), scratch.config()).map(|_| ());
        let _ = Command::new("chmod")
            .args(["-R", "u+rwx"])
            .arg(&scratch.0)
            .status();
        assert_eq!(left, 0, "a home stays on disk");
        assert!(again.is_ok(), "the next runner fails: {again:?}");
    }

    /// Runner finding 5 (mo-chaz2p).
    #[tokio::test]
    async fn p12_absurd_token_counts_still_give_a_last_event() {
        let test = Fixture::new("p12").await;
        let events = test.run(Engine::Grok, "huge-usage").await;
        let free = test.vault.can_lease(Engine::Grok, ACCOUNT).await;
        assert!(matches!(
            events.last(),
            Some(TurnEventKind::Done { .. } | TurnEventKind::Error { .. })
        ));
        assert!(free, "the login stays leased");
    }

    /// Runner finding 4 (mo-chaz2p).
    #[tokio::test]
    async fn p13_a_turn_cancelled_during_the_lease_call_starts_no_cli() {
        let scratch = Scratch::new("p13");
        let (store, custody, runner) = Outage::new(&scratch, Duration::from_secs(60)).await;
        let mut started = 0;
        for _ in 0..10 {
            store.set(Health::Slow);
            let mut handle = runner.start(turn(Engine::Claude, "ok")).expect("starts");
            sleep(Duration::from_millis(30)).await;
            handle.cancel_token().cancel();
            let events = rest(&mut handle).await;
            store.set(Health::Up);
            started += usize::from(
                events
                    .iter()
                    .any(|e| matches!(e, TurnEventKind::Start { .. })),
            );
            let leased = custody
                .issue_lease(Engine::Claude, None, "probe", None)
                .await
                .expect("the cancelled turn released its lease");
            custody
                .revoke_lease(
                    Engine::Claude,
                    &leased.lease.lease_id,
                    &Revoker::Holder("probe".to_string()),
                    None,
                )
                .await
                .expect("probe lease released");
        }
        assert_eq!(started, 0);
    }

    #[tokio::test]
    async fn shutdown_completes_promptly_when_store_is_down() {
        for scenario in ["refresh-and-hang", "hang"] {
            let scratch = Scratch::new(&format!("shutdown-down-{scenario}"));
            let (store, _custody, runner) = Outage::new(&scratch, Duration::from_secs(60)).await;
            let mut handle = runner
                .start(turn(Engine::Claude, scenario))
                .expect("starts");
            scratch.report("child").await;
            store.set(Health::Down);
            handle.cancel_token().cancel();
            let _events = rest(&mut handle).await;
            let start = Instant::now();
            timeout(Duration::from_secs(5), runner.shutdown())
                .await
                .expect("shutdown completes promptly even while the store is down");
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{scenario}: shutdown took {:?}",
                start.elapsed()
            );
        }
    }

    #[tokio::test]
    async fn slow_consumer_receives_all_buffered_deltas_after_fast_exit() {
        let test = Fixture::new("burst-deltas").await;
        let mut handle = test
            .runner
            .start(turn(Engine::Claude, "burst-deltas"))
            .expect("starts");
        let mut deltas = 0usize;
        let mut saw_done = false;
        while let Some(event) = handle.next().await {
            sleep(Duration::from_millis(15)).await;
            match event.kind {
                TurnEventKind::TextDelta { .. } => deltas += 1,
                TurnEventKind::Done { .. } => saw_done = true,
                TurnEventKind::Error { error } => {
                    panic!("unexpected error after {deltas} deltas: {}", error.message);
                }
                _ => {}
            }
        }
        assert_eq!(deltas, 200);
        assert!(saw_done);
    }

    #[tokio::test]
    async fn no_refresh_lease_return_retries_after_turn_longer_than_default_ttl() {
        let scratch = Scratch::new("long-turn-return");
        let (store, custody, runner) = Outage::new(&scratch, Duration::from_secs(6)).await;
        let mut handle = runner
            .start(turn(Engine::Claude, "long-turn"))
            .expect("starts");
        // Wait until the turn is about to finish (longer than 6s default TTL), then cause a brief outage.
        sleep(Duration::from_millis(6500)).await;
        store.set(Health::Down);
        let events = rest(&mut handle).await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, TurnEventKind::Done { .. })),
            "expected turn to finish with Done: {events:?}"
        );
        // Outage ends after the turn finished; retry deadline was measured from turn end, not lease start.
        sleep(Duration::from_millis(1500)).await;
        store.set(Health::Up);
        timeout(Duration::from_secs(5), runner.shutdown())
            .await
            .expect("shutdown completes after lease return retry");
        let leased = custody
            .issue_lease(Engine::Claude, None, "probe", None)
            .await
            .expect("lease was returned after store recovery");
        custody
            .revoke_lease(
                Engine::Claude,
                &leased.lease.lease_id,
                &Revoker::Holder("probe".to_string()),
                None,
            )
            .await
            .expect("probe lease released");
    }
}
