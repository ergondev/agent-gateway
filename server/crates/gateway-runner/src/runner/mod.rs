//! Runs turns on the official vendor CLIs.
//!
//! This is the only place where the gateway itself uses an OAuth login. A turn leases a login,
//! writes it to a private home, starts the vendor's own CLI there and streams the answer. The four
//! CLIs are fixed in code, so no caller can add a runner that talks HTTP to a vendor.
//!
//! Vendor settings under `/etc` still apply to a CLI. Keep them out of the runner image. A CLI runs
//! as the gateway's own user and outlives a gateway that is killed. The next runner on the same
//! scratch directory ends such a CLI, but one container for both ends it at once. In a container,
//! start the gateway under an init process, which collects the dead helpers of a CLI.

mod cli;
mod event;
mod home;
mod process;

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gateway_core::{
    assert_oauth_track_allowed, redact_secrets, GuardError, OAuthGuardInput, RequestAttribution,
};
use tokio::fs::File;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio::time::{sleep, sleep_until, timeout_at, Instant};
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;
use url::{Host, Url};

pub use self::event::{FinishReason, TurnError, TurnErrorCode, TurnEvent, TurnEventKind};

use self::cli::{official_cli, status_in_text, CliEvent, OfficialCli};
use self::home::{PrivateHome, ScratchRoot, SESSION_PREFIX};
use self::process::CliProcess;
use crate::crypto::{random_id, CryptoError};
use crate::custody::Custody;
use crate::engine::Engine;
use crate::error::ClassBError;
use crate::lease::{EndedBy, Revoker};
use crate::login::ValidatedLogin;
use crate::route_class::{CooldownPolicy, RouteClass};
use crate::secret::SecretScrubber;
use crate::store::{NewSession, SessionEnd, SessionUsage};

/// Start of the lease holder name of a turn. An app name cannot hold a colon, so no app can renew
/// or end a runner lease through the lease API.
const HOLDER_PREFIX: &str = "runner:";

/// Events that wait for a slow reader before the CLI has to wait too.
const EVENT_BUFFER: usize = 64;

/// Pause between two attempts to reach the store while it is down.
const STORE_RETRY: Duration = Duration::from_secs(1);

const MAX_MODEL_LEN: usize = 128;

/// Settings of a [`Runner`].
#[derive(Debug, Clone)]
pub struct RunnerConfig {
    /// Holds the private homes. Use a memory-backed path. The runner creates the directory, and
    /// refuses an existing one that other users can open.
    pub scratch_dir: PathBuf,
    /// Absolute paths of the installed official CLIs.
    pub binaries: BTreeMap<Engine, PathBuf>,
    /// The gateway address that Antigravity uses instead of its vendor's own backend. The CLI sends
    /// its OAuth login there. No turn can change this address, and it needs TLS or loopback.
    pub cloud_code_endpoint: Option<String>,
    pub turn_timeout: Duration,
    /// Time a CLI gets to exit before it is killed.
    pub stop_grace: Duration,
    pub max_line_bytes: usize,
    pub cooldown: CooldownPolicy,
}

impl RunnerConfig {
    pub fn new(scratch_dir: PathBuf, binaries: BTreeMap<Engine, PathBuf>) -> Self {
        Self {
            scratch_dir,
            binaries,
            cloud_code_endpoint: None,
            turn_timeout: Duration::from_secs(30 * 60),
            // Grok needs more than 10 seconds to stop cleanly.
            stop_grace: Duration::from_secs(15),
            max_line_bytes: 4 * 1024 * 1024,
            cooldown: CooldownPolicy::default(),
        }
    }
}

/// The runner cannot start with this configuration.
#[derive(Debug, thiserror::Error)]
pub enum RunnerError {
    #[error("the path of the {0} CLI must be absolute")]
    RelativeBinary(Engine),
    #[error("stop_grace must be at most a quarter of the default lease")]
    GraceTooLong,
    #[error("cloud_code_endpoint {0}")]
    CloudCodeEndpoint(&'static str),
    #[error("the scratch directory cannot be used: {0}")]
    Scratch(#[from] io::Error),
}

/// The turn was refused before it used a login.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("invalid turn: {0}")]
    InvalidTurn(&'static str),
    #[error("no official CLI is configured for {0}")]
    NoCli(Engine),
    #[error("the runner is shutting down")]
    ShuttingDown,
    #[error(transparent)]
    Guard(#[from] GuardError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// One request to a model through its official CLI.
#[derive(Clone)]
pub struct Turn {
    pub engine: Engine,
    pub model: String,
    pub prompt: String,
    /// Uses only this account. Without it the store picks the least recently leased login.
    pub account_id: Option<String>,
    pub attribution: RequestAttribution,
    /// The abort token of a runaway breaker. The turn stops when it is cancelled, and its last
    /// event says that the caller must not retry.
    pub runaway_abort: Option<CancellationToken>,
}

impl fmt::Debug for Turn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Turn")
            .field("engine", &self.engine)
            .field("model", &self.model)
            .field("prompt_bytes", &self.prompt.len())
            .field("account_id", &self.account_id)
            .field("attribution", &self.attribution)
            .finish_non_exhaustive()
    }
}

impl Turn {
    fn check(&self) -> Result<(), StartError> {
        // A vendor error can quote the model name. Without a space, no name can pass for a status or
        // a reset time there and rest an account.
        let valid_model = (1..=MAX_MODEL_LEN).contains(&self.model.len())
            && !self.model.starts_with('-')
            && self
                .model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._:/@+[]".contains(&b));
        if !valid_model {
            return Err(StartError::InvalidTurn("the model name is not valid"));
        }
        if self.prompt.trim().is_empty() {
            return Err(StartError::InvalidTurn("the prompt is empty"));
        }
        Ok(assert_oauth_track_allowed(&OAuthGuardInput {
            provider: self.engine.to_string(),
            model: Some(self.model.clone()),
            auth_mode: Some("oauth_cli".to_string()),
            credential_type: Some("class_b_lease".to_string()),
            // The model name is stored in plain text, so it must not be a pasted key.
            api_key: Some(self.model.clone()),
            ..OAuthGuardInput::default()
        })?)
    }

    /// Returns when the runaway breaker stops this turn. Without a breaker it never returns.
    async fn runaway(&self) {
        match &self.runaway_abort {
            Some(abort) => abort.cancelled().await,
            None => std::future::pending().await,
        }
    }
}

/// A running turn. Dropping it stops the turn.
#[derive(Debug)]
pub struct TurnHandle {
    session_id: String,
    events: mpsc::Receiver<TurnEvent>,
    cancel: CancellationToken,
    _cancel_on_drop: DropGuard,
}

impl TurnHandle {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the next event, or `None` after the last one.
    ///
    /// The last event waits until the CLI is gone and its login is back in custody. A CLI can need
    /// some seconds for that after its last text.
    pub async fn next(&mut self) -> Option<TurnEvent> {
        self.events.recv().await
    }

    /// Stops the turn when cancelled, from any task. The last event still arrives.
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }
}

/// Starts and supervises turns.
#[derive(Clone)]
pub struct Runner(Arc<Inner>);

struct Inner {
    custody: Custody,
    config: RunnerConfig,
    scratch: ScratchRoot,
    turns: TaskTracker,
    stop_all: CancellationToken,
}

impl Runner {
    /// Takes the scratch directory for itself, and ends the CLIs and removes the logins that a crash
    /// left there.
    pub fn new(custody: Custody, mut config: RunnerConfig) -> Result<Self, RunnerError> {
        if let Some((engine, _)) = config.binaries.iter().find(|(_, path)| path.is_relative()) {
            return Err(RunnerError::RelativeBinary(*engine));
        }
        if config.stop_grace * 4 > custody.config().default_ttl {
            return Err(RunnerError::GraceTooLong);
        }
        if let Some(endpoint) = &mut config.cloud_code_endpoint {
            *endpoint = checked_endpoint(endpoint)?;
        }
        let scratch = ScratchRoot::open(&config.scratch_dir)?;
        Ok(Self(Arc::new(Inner {
            custody,
            config,
            scratch,
            turns: TaskTracker::new(),
            stop_all: CancellationToken::new(),
        })))
    }

    /// Starts a turn. Every later failure, including a missing login, arrives as the last event.
    pub fn start(&self, turn: Turn) -> Result<TurnHandle, StartError> {
        let inner = Arc::clone(&self.0);
        // `shutdown` waits for this token, so it cannot miss a turn that starts at the same time.
        let _starting = self.0.turns.token();
        if inner.stop_all.is_cancelled() {
            return Err(StartError::ShuttingDown);
        }
        if !inner.config.binaries.contains_key(&turn.engine) {
            return Err(StartError::NoCli(turn.engine));
        }
        turn.check()?;
        let session_id = random_id(SESSION_PREFIX)?;
        let cancel = CancellationToken::new();
        let (sender, events) = mpsc::channel(EVENT_BUFFER);
        let handle = TurnHandle {
            session_id: session_id.clone(),
            events,
            cancel: cancel.clone(),
            _cancel_on_drop: cancel.clone().drop_guard(),
        };
        let turn = ActiveTurn {
            turn,
            session_id,
            started: Instant::now(),
            cancel,
            events: sender,
        };
        self.0.turns.spawn(async move {
            // The reserved place lets the turn end even when nobody reads the other events.
            let Ok(last) = turn.events.clone().reserve_owned().await else {
                return;
            };
            let Outcome { usage, result } = inner.run(&turn).await;
            last.send(turn.event(match result {
                Ok(finish_reason) => TurnEventKind::Done {
                    finish_reason,
                    usage,
                },
                Err(error) => TurnEventKind::Error { error },
            }));
        });
        Ok(handle)
    }

    /// Stops every turn and waits until each login is back in custody. Call it before exit,
    /// because a CLI may have replaced a refresh token that the store does not know yet.
    pub async fn shutdown(&self) {
        self.0.stop_all.cancel();
        self.0.turns.close();
        self.0.turns.wait().await;
    }
}

/// A turn from its start to its last event.
struct ActiveTurn {
    turn: Turn,
    session_id: String,
    started: Instant,
    cancel: CancellationToken,
    events: mpsc::Sender<TurnEvent>,
}

impl ActiveTurn {
    fn event(&self, kind: TurnEventKind) -> TurnEvent {
        TurnEvent {
            timestamp_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or_default(),
            elapsed_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            provider: self.turn.engine,
            model: self.turn.model.clone(),
            kind,
        }
    }

    async fn send(&self, kind: TurnEventKind) {
        // A closed channel means that the handle was dropped, which already stops the turn.
        let _ = self.events.send(self.event(kind)).await;
    }
}

/// How a turn ended.
struct Outcome {
    usage: SessionUsage,
    result: Result<FinishReason, TurnError>,
}

impl From<TurnError> for Outcome {
    fn from(error: TurnError) -> Self {
        Self {
            usage: SessionUsage::default(),
            result: Err(error),
        }
    }
}

/// A lease that a turn holds.
struct HeldLease {
    engine: Engine,
    id: String,
    account_id: String,
    holder: String,
    login: ValidatedLogin,
    /// The lease is certainly valid until then, by the local clock.
    valid_until: Instant,
}

impl Inner {
    async fn run(self: &Arc<Self>, active: &ActiveTurn) -> Outcome {
        let turn = &active.turn;
        if active.cancel.is_cancelled() {
            return cancelled().into();
        }
        let abort = turn.runaway_abort.as_ref();
        if abort.is_some_and(CancellationToken::is_cancelled) {
            return runaway().into();
        }
        let holder = format!("{HOLDER_PREFIX}{}", turn.attribution.app_name);
        let asked = Instant::now();
        let issued = self
            .custody
            .issue_lease(turn.engine, turn.account_id.as_deref(), &holder, None)
            .await;
        let issued = match issued {
            Ok(issued) => issued,
            Err(err) => return lease_error(err).into(),
        };
        let lease = HeldLease {
            engine: turn.engine,
            id: issued.lease.lease_id,
            account_id: issued.lease.account_id,
            holder,
            login: issued.login,
            valid_until: asked + self.custody.config().default_ttl,
        };

        let (mut outcome, refreshed) = self.run_leased(active, &lease).await;
        if let Err(error) = &mut outcome.result {
            // Before the login returns, so that no other turn picks a login that just failed.
            self.cool_down(&lease, error).await;
        }
        if !self.return_login(&lease, refreshed.as_ref()).await {
            let inner = Arc::clone(self);
            // The lease has surely ended by then, and another holder may have refreshed the login.
            let give_up = Instant::now() + self.custody.config().default_ttl;
            self.turns.spawn(async move {
                while Instant::now() < give_up {
                    sleep(STORE_RETRY).await;
                    if inner.return_login(&lease, refreshed.as_ref()).await {
                        return;
                    }
                }
            });
        }
        let end = match &outcome.result {
            Ok(_) => SessionEnd::Completed,
            Err(error) if error.runaway => SessionEnd::Runaway,
            Err(error) if error.code == TurnErrorCode::Cancelled => SessionEnd::Cancelled,
            Err(error) => SessionEnd::Failed(error.code.as_str()),
        };
        if let Err(err) = self
            .custody
            .finish_session(&active.session_id, end, outcome.usage)
            .await
        {
            tracing::error!(session_id = %active.session_id, error = %err, "cannot record the end of a turn");
        }
        outcome
    }

    /// Runs the CLI in a private home. Returns the login too when the CLI refreshed it.
    async fn run_leased(
        self: &Arc<Self>,
        active: &ActiveTurn,
        lease: &HeldLease,
    ) -> (Outcome, Option<ValidatedLogin>) {
        let session_id = active.session_id.as_str();
        let session = NewSession {
            session_id: session_id.to_string(),
            lease_id: lease.id.clone(),
            engine: lease.engine,
            account_id: lease.account_id.clone(),
            model: active.turn.model.clone(),
            attribution: active.turn.attribution.clone(),
        };
        if let Err(err) = self.custody.start_session(&session).await {
            tracing::error!(session_id, error = %err, "cannot record a turn");
            return (unavailable("the turn cannot be recorded").into(), None);
        }
        let endpoint = self.config.cloud_code_endpoint.as_deref();
        let mut cli = official_cli(lease.engine, endpoint);
        let home = match self
            .create_home(session_id, cli.login_file(), &lease.login)
            .await
        {
            Ok(home) => home,
            Err(err) => {
                tracing::error!(session_id, error = %err, "cannot create a private home");
                return (
                    unavailable("the private home cannot be created").into(),
                    None,
                );
            }
        };
        let login_path = home.path().join(cli.login_file());
        let outcome = match self.spawn(&active.turn, cli.as_ref(), &home) {
            Ok(process) => {
                self.supervise(active, lease, process, cli.as_mut(), &login_path)
                    .await
            }
            Err(err) => {
                tracing::error!(session_id, engine = %lease.engine, error = %err, "cannot start the official CLI");
                unavailable("the official CLI cannot be started").into()
            }
        };
        let refreshed = self.refreshed_login(lease, &login_path).await;
        // A CLI leaves many small files, so their removal must not block the runtime.
        let _ = tokio::task::spawn_blocking(move || drop(home)).await;
        (outcome, refreshed)
    }

    async fn create_home(
        self: &Arc<Self>,
        session_id: &str,
        login_file: &'static str,
        login: &ValidatedLogin,
    ) -> io::Result<PrivateHome> {
        let inner = Arc::clone(self);
        let session_id = session_id.to_string();
        let login = login.clone();
        tokio::task::spawn_blocking(move || {
            PrivateHome::create(&inner.scratch, &session_id, login_file, login.expose())
        })
        .await
        .map_err(io::Error::other)?
    }

    fn spawn(
        &self,
        turn: &Turn,
        cli: &dyn OfficialCli,
        home: &PrivateHome,
    ) -> io::Result<CliProcess> {
        let binary = self
            .config
            .binaries
            .get(&turn.engine)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let mut env = home.environment(binary);
        env.extend(
            cli.env(home.path())
                .into_iter()
                .map(|(name, value)| (name, value.into())),
        );
        CliProcess::spawn(
            binary,
            &cli.args(&turn.model),
            env,
            home,
            cli.input(&turn.prompt),
        )
    }

    /// Reads the CLI until its turn ends or must stop, and returns after its last process is gone.
    async fn supervise(
        &self,
        active: &ActiveTurn,
        lease: &HeldLease,
        mut process: CliProcess,
        cli: &mut dyn OfficialCli,
        login_path: &Path,
    ) -> Outcome {
        let start = TurnEventKind::Start {
            auth_mode: "cli",
            request_id: active.session_id.clone(),
        };
        active.send(start).await;
        let mut output = Output {
            turn: active,
            scrubber: SecretScrubber::new(lease.login.secret_strings()),
            thinking: false,
            usage: SessionUsage::default(),
        };
        let ending = tokio::select! {
            error = self.stop_reason(active, lease, login_path) => Ending::Stopped(error),
            ending = read_turn(&mut process, cli, &mut output, self.config.max_line_bytes) => ending,
        };
        let reported = matches!(ending, Ending::Reported(_));
        let stderr = process.stop(reported, self.config.stop_grace).await;
        let usage = output.usage;
        let mut error = match ending {
            Ending::Reported(Ok(finish_reason)) => {
                return Outcome {
                    usage,
                    result: Ok(finish_reason),
                };
            }
            Ending::Reported(Err(error)) if error.status_code.is_some() => error,
            Ending::Reported(Err(error)) => {
                TurnError::upstream(error.message, cli.status_from_stderr(&stderr))
            }
            Ending::Silent(message) => TurnError::upstream(message, status_in_text(&stderr)),
            Ending::Stopped(error) => error,
        };
        let clean = |text: &str| redact_secrets(&output.scrubber.scrub(text), &[]);
        error.message = clean(&error.message);
        // The text can quote the prompt, so it is logged only when the CLI reported nothing itself.
        let stderr = if reported {
            String::new()
        } else {
            clean(&stderr)
        };
        tracing::warn!(
            session_id = %active.session_id,
            engine = %lease.engine,
            account_id = %lease.account_id,
            code = error.code.as_str(),
            message = %error.message,
            stderr,
            "turn failed"
        );
        Outcome {
            usage,
            result: Err(error),
        }
    }

    /// Returns when the turn must stop, although the CLI still runs.
    async fn stop_reason(
        &self,
        active: &ActiveTurn,
        lease: &HeldLease,
        login_path: &Path,
    ) -> TurnError {
        tokio::select! {
            () = active.cancel.cancelled() => cancelled(),
            () = active.turn.runaway() => runaway(),
            () = self.stop_all.cancelled() => unavailable("the gateway is shutting down"),
            () = sleep(self.config.turn_timeout) => {
                TurnError::new(TurnErrorCode::Timeout, "the turn took too long")
            }
            () = self.lose_lease(lease, login_path) => unavailable("the login lease was lost"),
        }
    }

    /// Returns when the lease cannot be kept.
    async fn lose_lease(&self, lease: &HeldLease, login_path: &Path) {
        let ttl = self.custody.config().default_ttl;
        let mut valid_until = lease.valid_until;
        loop {
            sleep_until(valid_until - ttl * 2 / 3).await;
            // The CLI gets its grace at most twice, and it must be gone before another holder can
            // get the login.
            let latest = valid_until - self.config.stop_grace * 2;
            match timeout_at(latest, self.renew(lease, login_path)).await {
                Ok(Some(renewed)) => valid_until = renewed,
                Ok(None) | Err(_) => return,
            }
        }
    }

    /// Renews the lease, and tries again while the store is down. Returns the new local deadline, or
    /// `None` when the lease is gone.
    ///
    /// Each renewal also saves a refreshed login, so a gateway crash cannot lose it.
    async fn renew(&self, lease: &HeldLease, login_path: &Path) -> Option<Instant> {
        loop {
            let asked = Instant::now();
            let refreshed = self.refreshed_login(lease, login_path).await;
            let renewal = self
                .custody
                .renew_lease(
                    lease.engine,
                    &lease.id,
                    &lease.holder,
                    None,
                    refreshed.as_ref(),
                )
                .await;
            match renewal {
                Ok(_) => return Some(asked + self.custody.config().default_ttl),
                Err(err) if err.is_lease_lost() => return None,
                Err(err) => {
                    tracing::warn!(lease_id = %lease.id, error = %err, "cannot renew a lease");
                }
            }
            sleep(STORE_RETRY).await;
        }
    }

    /// Rests an account that caused the failure. A failure without a vendor status never does.
    async fn cool_down(&self, lease: &HeldLease, error: &mut TurnError) {
        let Some(signal) = error.signal() else {
            return;
        };
        let verdict =
            self.config
                .cooldown
                .judge(RouteClass::Model, lease.engine, &lease.account_id, signal);
        error.retryable |= verdict.failover;
        let Some(order) = verdict.cooldown else {
            return;
        };
        if let Err(err) = self.custody.cool_down(&order).await {
            tracing::error!(account_id = %lease.account_id, error = %err, "cannot cool down an account");
        }
    }

    /// Ends the lease and stores a refreshed login. Returns false when it makes sense to try again.
    async fn return_login(&self, lease: &HeldLease, refreshed: Option<&ValidatedLogin>) -> bool {
        let holder = Revoker::Holder(lease.holder.clone());
        let result = self
            .custody
            .revoke_lease(lease.engine, &lease.id, &holder, refreshed)
            .await;
        match result {
            Ok(ended) => {
                // A repeat finds that an earlier try of this turn already stored the login.
                let ended_here = ended.lease.ended_by == Some(EndedBy::Holder);
                if refreshed.is_some() && !ended_here {
                    tracing::warn!(lease_id = %lease.id, account_id = %lease.account_id, "a refreshed login came too late");
                }
                true
            }
            Err(err) => {
                tracing::error!(lease_id = %lease.id, account_id = %lease.account_id, error = %err, "cannot return a login");
                !matches!(err, ClassBError::Store(_))
            }
        }
    }

    /// Reads the login file and returns it when the CLI changed it.
    async fn refreshed_login(&self, lease: &HeldLease, path: &Path) -> Option<ValidatedLogin> {
        let login = self
            .read_login(lease.engine, path)
            .await
            .inspect_err(|err| {
                tracing::warn!(lease_id = %lease.id, account_id = %lease.account_id, error = %err, "the CLI left no usable login file");
            })
            .ok()?;
        (login.expose() != lease.login.expose()).then_some(login)
    }

    /// Accepts only a login that custody will accept too. Another one would block the renewal and
    /// the return of the lease.
    async fn read_login(&self, engine: Engine, path: &Path) -> io::Result<ValidatedLogin> {
        let max_bytes = self.custody.config().max_login_bytes;
        let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        let mut raw = Vec::new();
        // One byte above the limit shows that the file is too large.
        let mut file = File::open(path).await?.take(limit.saturating_add(1));
        file.read_to_end(&mut raw).await?;
        self.custody.check_size(&raw).map_err(io::Error::other)?;
        let login = ValidatedLogin::parse(engine, &raw).map_err(io::Error::other)?;
        self.custody
            .check_size(login.expose())
            .map_err(io::Error::other)?;
        Ok(login)
    }
}

/// How a CLI's part of the turn ended.
enum Ending {
    /// The CLI reported its result and exits on its own.
    Reported(Result<FinishReason, TurnError>),
    /// The output ended, or could not be read, before a result.
    Silent(String),
    Stopped(TurnError),
}

async fn read_turn(
    process: &mut CliProcess,
    cli: &mut dyn OfficialCli,
    output: &mut Output<'_>,
    max_line_bytes: usize,
) -> Ending {
    loop {
        let line = match process.next_line(max_line_bytes).await {
            Ok(Some(line)) => line,
            Ok(None) => {
                return Ending::Silent("the official CLI ended without a result".to_string())
            }
            Err(err) => return Ending::Silent(err.to_string()),
        };
        // A line that is not JSON is a notice for people.
        let Ok(line) = serde_json::from_slice(&line) else {
            continue;
        };
        match cli.read(&line) {
            None => {}
            Some(CliEvent::Thinking(text)) => output.send(true, &text).await,
            Some(CliEvent::Text(text)) => output.send(false, &text).await,
            Some(CliEvent::Breach(reason)) => {
                return Ending::Stopped(TurnError {
                    retryable: false,
                    ..TurnError::new(TurnErrorCode::UpstreamError, reason)
                });
            }
            Some(CliEvent::End(usage, result)) => {
                output.flush().await;
                // A failed turn can end without counts, although it spent tokens before.
                if usage != SessionUsage::default() {
                    output.count(usage).await;
                }
                return Ending::Reported(result);
            }
        }
        if let Some(usage) = cli.usage_so_far(&line) {
            output.count(usage).await;
        }
    }
}

/// Streams the answer without the strings of the login. Tools are off, so this is a second wall.
struct Output<'a> {
    turn: &'a ActiveTurn,
    scrubber: SecretScrubber,
    thinking: bool,
    /// The last known tokens of the turn. They also count when the turn fails or is stopped.
    usage: SessionUsage,
}

impl Output<'_> {
    async fn count(&mut self, usage: SessionUsage) {
        if usage != self.usage {
            self.usage = usage;
            self.turn.send(TurnEventKind::Usage { usage }).await;
        }
    }

    async fn send(&mut self, thinking: bool, text: &str) {
        if thinking != self.thinking {
            self.flush().await;
            self.thinking = thinking;
        }
        let ready = self.scrubber.push(text);
        self.emit(ready).await;
    }

    async fn flush(&mut self) {
        let tail = self.scrubber.finish();
        self.emit(tail).await;
    }

    async fn emit(&self, delta: String) {
        if delta.is_empty() {
            return;
        }
        let kind = if self.thinking {
            TurnEventKind::ThinkingDelta { delta }
        } else {
            TurnEventKind::TextDelta { delta }
        };
        self.turn.send(kind).await;
    }
}

fn cancelled() -> TurnError {
    TurnError::new(TurnErrorCode::Cancelled, "the turn was cancelled")
}

fn runaway() -> TurnError {
    TurnError {
        runaway: true,
        ..TurnError::new(
            TurnErrorCode::Cancelled,
            "the runaway breaker stopped the turn",
        )
    }
}

/// Antigravity sends its OAuth login to this address, so nobody else may read the traffic. Returns
/// the one form that the CLI can append its paths to. An error never quotes the address.
fn checked_endpoint(raw: &str) -> Result<String, RunnerError> {
    let refused = |reason| Err(RunnerError::CloudCodeEndpoint(reason));
    let Ok(url) = Url::parse(raw) else {
        return refused("is not a URL");
    };
    let is_loopback = match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback) {
        return refused("must use https, or http on a loopback address");
    }
    let has_user = !url.username().is_empty() || url.password().is_some();
    if has_user || url.query().is_some() || url.fragment().is_some() {
        return refused("must not have a user, a query or a fragment");
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

fn unavailable(message: &str) -> TurnError {
    TurnError::new(TurnErrorCode::ProviderUnavailable, message)
}

fn lease_error(err: ClassBError) -> TurnError {
    match err {
        ClassBError::InvalidRequest(_) => {
            TurnError::new(TurnErrorCode::InvalidRequest, err.to_string())
        }
        ClassBError::NoLoginAvailable => unavailable(&err.to_string()),
        other => {
            tracing::error!(error = %other, "cannot lease a login");
            unavailable("the login cannot be leased")
        }
    }
}
