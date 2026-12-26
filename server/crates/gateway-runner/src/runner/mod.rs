//! Runs turns on the official vendor CLIs.
//!
//! This is the only place where the gateway itself uses an OAuth login. A turn leases a login,
//! writes it to a private home, starts the vendor's own CLI there and streams the answer. The four
//! CLIs are fixed in code, so no caller can add a runner that talks HTTP to a vendor.
//!
//! Vendor settings under `/etc` still apply to a CLI. Keep them out of the runner image. A CLI
//! outlives a gateway that is killed. The next runner on the same scratch directory ends such a CLI,
//! but one container for both ends it at once. In a container, start the gateway under an init process,
//! which collects the dead helpers of a CLI.
//!
//! # The boundary between a CLI and the gateway
//!
//! A CLI runs as the user of the gateway. This module gives it no tools, no inherited variable and a
//! home of its own, and [`Runner::new`] stops other processes from reading the memory and the
//! environment of the gateway. These measures hold as long as the CLI itself is honest. They are no
//! sandbox. A CLI with hostile code could still read each file of that user:
//!
//! - the login files of the other turns that run at the same time, because mode `0700` separates users
//!   and not processes
//! - the master key file and every other secret file that the user of the gateway can read
//!
//! An operator who must also stop that needs a boundary of the operating system. Run one gateway for
//! each trust domain, in its own container or as its own user, with its own scratch directory and only
//! the accounts of that domain. Let the key file be readable only at the start, or take the keys from a
//! KMS. This crate cannot start each CLI as another user, because that needs root rights in the gateway.

mod cli;
mod event;
mod home;
mod process;

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gateway_core::{
    assert_oauth_track_allowed, redact_secrets, GuardError, OAuthGuardInput, RequestAttribution,
};
use tokio::fs::{self, File};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio::time::{sleep, sleep_until, timeout, timeout_at, Instant};
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;
use url::{Host, Url};
use zeroize::Zeroizing;

pub use self::event::{FinishReason, TurnError, TurnErrorCode, TurnEvent, TurnEventKind};

use self::cli::{official_cli, CliEvent, OfficialCli};
use self::home::{PrivateHome, ScratchRoot, SESSION_PREFIX};
use self::process::{CliProcess, Lines, PIPE_WAIT};
use crate::crypto::{random_id, CryptoError};
use crate::custody::{Custody, RUNNER_HOLDER_PREFIX};
use crate::engine::Engine;
use crate::error::ClassBError;
use crate::harden::harden_process;
use crate::lease::{EndedBy, Revoker};
use crate::login::{secret_strings, ValidatedLogin};
use crate::route_class::{CooldownPolicy, RouteClass};
use crate::secret::{Channel, SecretScrubber};
use crate::store::{NewSession, SessionEnd, SessionUsage};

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
    #[error("the gateway process cannot be protected: {0}")]
    Harden(io::Error),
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
        // The name becomes an argument of the CLI, so it must not look like an option.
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
    /// left there. It also calls [`harden_process`], before any CLI can start.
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
        harden_process().map_err(RunnerError::Harden)?;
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
    /// Just before the gateway asked for the lease, by the local clock.
    asked: Instant,
}

impl HeldLease {
    fn clone_for_retry(&self) -> Self {
        Self {
            engine: self.engine,
            id: self.id.clone(),
            account_id: self.account_id.clone(),
            holder: self.holder.clone(),
            login: self.login.clone(),
            asked: self.asked,
        }
    }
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
        let holder = format!("{RUNNER_HOLDER_PREFIX}{}", turn.attribution.app_name);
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
            asked,
        };

        // Re-check stop signals immediately after acquiring the lease so a turn cancelled during
        // `issue_lease` never creates a private home or spawns the CLI.
        let stop_early = if active.cancel.is_cancelled() {
            Some(cancelled())
        } else if abort.is_some_and(CancellationToken::is_cancelled) {
            Some(runaway())
        } else if self.stop_all.is_cancelled() {
            Some(unavailable("the gateway is shutting down"))
        } else {
            None
        };
        if let Some(error) = stop_early {
            self.return_login_with_retry(&lease, None).await;
            return error.into();
        }

        let (mut outcome, refreshed, all_gone) = self.run_leased(active, &lease).await;
        if let Err(error) = &mut outcome.result {
            // Before the login returns, so that no other turn picks a login that just failed.
            self.cool_down(&lease, error).await;
        }
        if all_gone {
            self.return_login_with_retry(&lease, refreshed.as_ref())
                .await;
        } else {
            tracing::error!(
                lease_id = %lease.id,
                account_id = %lease.account_id,
                "keeping lease held until expiry because a CLI process survived kill"
            );
            if let Some(refreshed) = refreshed.as_ref() {
                self.persist_refreshed_with_retry(&lease, refreshed).await;
            }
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

    /// Runs the CLI in a private home. Returns the login too when the CLI refreshed it, and whether
    /// every process of the CLI exited cleanly.
    async fn run_leased(
        self: &Arc<Self>,
        active: &ActiveTurn,
        lease: &HeldLease,
    ) -> (Outcome, Option<ValidatedLogin>, bool) {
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
            return (
                unavailable("the turn cannot be recorded").into(),
                None,
                true,
            );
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
                    true,
                );
            }
        };
        let login_path = home.path().join(cli.login_file());
        let (outcome, all_gone) = match self.spawn(&active.turn, cli.as_ref(), &home) {
            Ok((process, lines)) => {
                self.supervise(active, lease, process, lines, cli.as_mut(), &login_path)
                    .await
            }
            Err(err) => {
                tracing::error!(session_id, engine = %lease.engine, error = %err, "cannot start the official CLI");
                (
                    unavailable("the official CLI cannot be started").into(),
                    true,
                )
            }
        };
        let refreshed = self.refreshed_login(lease, &login_path).await;
        // A CLI leaves many small files, so their removal must not block the runtime.
        let _ = tokio::task::spawn_blocking(move || drop(home)).await;
        (outcome, refreshed, all_gone)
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
    ) -> io::Result<(CliProcess, Lines)> {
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
        mut lines: Lines,
        cli: &mut dyn OfficialCli,
        login_path: &Path,
    ) -> (Outcome, bool) {
        let start = TurnEventKind::Start {
            auth_mode: "cli",
            request_id: active.session_id.clone(),
        };
        active.send(start).await;
        let mut output = Output {
            turn: active,
            scrubber: SecretScrubber::new(lease.login.secret_strings()),
            login: LoginWatch {
                path: login_path,
                seen: None,
            },
            usage: SessionUsage::default(),
            reported: SessionUsage::default(),
        };
        let max_line_bytes = self.config.max_line_bytes;
        let ending = tokio::select! {
            error = self.stop_reason(active, lease, login_path) => Ending::Stopped(error),
            ending = read_turn(&mut lines, cli, &mut output, max_line_bytes, &mut process) => ending,
        };
        let reported = matches!(ending, Ending::Reported(_));
        // The CLI may have counted tokens that nobody has read yet, and it can write more until it is
        // gone. The end of its output comes only after that.
        let stop = process.stop(reported, self.config.stop_grace);
        let (stderr, all_gone) = if reported {
            stop.await
        } else {
            let rest = read_usage(&mut lines, cli, &mut output, max_line_bytes);
            tokio::pin!(stop, rest);
            tokio::select! {
                stopped = &mut stop => {
                    let _ = timeout(PIPE_WAIT, rest).await;
                    stopped
                }
                () = &mut rest => stop.await,
            }
        };
        output.offer_usage();
        // The CLI may have refreshed its login after its last line, or while it stopped.
        output.learn_new_secrets().await;
        let usage = output.usage;
        let mut error = match ending {
            Ending::Reported(Ok(finish_reason)) => {
                return (
                    Outcome {
                        usage,
                        result: Ok(finish_reason),
                    },
                    all_gone,
                );
            }
            Ending::Reported(Err(error)) if error.status_code.is_some() => error,
            Ending::Reported(Err(error)) => {
                TurnError::upstream(error.message, cli.status_from_stderr(&stderr, true))
            }
            Ending::Silent(message) => {
                TurnError::upstream(message, cli.status_from_stderr(&stderr, false))
            }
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
        (
            Outcome {
                usage,
                result: Err(error),
            },
            all_gone,
        )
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
        let config = self.custody.config();
        let ttl = config.default_ttl;
        let last = config.max_lease_lifetime.map(|max| lease.asked + max);
        // The lease is certainly valid until then, by the local clock.
        let valid_until = |asked: Instant| last.map_or(asked + ttl, |last| last.min(asked + ttl));
        let mut end = valid_until(lease.asked);
        loop {
            // The CLI gets its grace at most twice, and it must be gone before another holder can
            // get the login.
            let latest = end - self.config.stop_grace * 2;
            if last == Some(end) {
                sleep_until(latest).await;
                return;
            }
            sleep_until(end - ttl * 2 / 3).await;
            match timeout_at(latest, self.renew(lease, login_path)).await {
                Ok(Some(asked)) => end = valid_until(asked),
                Ok(None) | Err(_) => return,
            }
        }
    }

    /// Renews the lease, and tries again while the store is down. Returns when it asked, or `None`
    /// when the lease is gone.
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
                Ok(_) => return Some(asked),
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

    /// Returns the login now, or retries in the background while the runner stays alive.
    ///
    /// When `refreshed` is `None`, retries stop once `default_ttl` has passed from the turn end
    /// because the lease expires on its own. When `refreshed` is `Some`, retries continue across
    /// longer outages so a rotated refresh token is not lost. In both cases, cancellation of
    /// `stop_all` ends the loop after at most one attempt so [`Runner::shutdown`] never hangs
    /// during a store outage.
    async fn return_login_with_retry(
        self: &Arc<Self>,
        lease: &HeldLease,
        refreshed: Option<&ValidatedLogin>,
    ) {
        if self.return_login(lease, refreshed).await || self.stop_all.is_cancelled() {
            return;
        }
        let inner = Arc::clone(self);
        let lease = lease.clone_for_retry();
        let refreshed = refreshed.cloned();
        let deadline = refreshed
            .is_none()
            .then(|| Instant::now() + self.custody.config().default_ttl);
        // Retry while the runner lives (or until the lease expires when nothing was refreshed).
        // The store refuses a late login if another holder already leased the account.
        self.turns.spawn(async move {
            loop {
                let wait = async {
                    match deadline {
                        Some(deadline) => {
                            let target = (Instant::now() + STORE_RETRY).min(deadline);
                            sleep_until(target).await;
                            Instant::now() >= deadline
                        }
                        None => {
                            sleep(STORE_RETRY).await;
                            false
                        }
                    }
                };
                let expired = tokio::select! {
                    biased;
                    () = inner.stop_all.cancelled() => {
                        let _ = inner.return_login(&lease, refreshed.as_ref()).await;
                        return;
                    }
                    expired = wait => expired,
                };
                if expired {
                    tracing::warn!(
                        lease_id = %lease.id,
                        account_id = %lease.account_id,
                        "stopping lease return retries because the lease expired"
                    );
                    return;
                }
                if inner.return_login(&lease, refreshed.as_ref()).await
                    || inner.stop_all.is_cancelled()
                {
                    return;
                }
            }
        });
    }

    /// Saves a refreshed login via lease renewal without releasing the lease.
    ///
    /// Retries across store outages while the runner stays alive, and exits after at most one
    /// attempt when `stop_all` is cancelled so [`Runner::shutdown`] never hangs.
    async fn persist_refreshed_with_retry(
        self: &Arc<Self>,
        lease: &HeldLease,
        refreshed: &ValidatedLogin,
    ) {
        if self.persist_refreshed(lease, refreshed).await || self.stop_all.is_cancelled() {
            return;
        }
        let inner = Arc::clone(self);
        let lease = lease.clone_for_retry();
        let refreshed = refreshed.clone();
        self.turns.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = inner.stop_all.cancelled() => {
                        let _ = inner.persist_refreshed(&lease, &refreshed).await;
                        return;
                    }
                    () = sleep(STORE_RETRY) => {}
                }
                if inner.persist_refreshed(&lease, &refreshed).await
                    || inner.stop_all.is_cancelled()
                {
                    return;
                }
            }
        });
    }

    /// Persists a refreshed login while keeping the lease held. Returns false when retrying may help.
    async fn persist_refreshed(&self, lease: &HeldLease, refreshed: &ValidatedLogin) -> bool {
        let result = self
            .custody
            .renew_lease(
                lease.engine,
                &lease.id,
                &lease.holder,
                None,
                Some(refreshed),
            )
            .await;
        match result {
            Ok(_) => true,
            // If the lease expired during a store outage, fall back to revoke which accepts a
            // rotated login while no other holder took over, and never releases an active lease.
            Err(ClassBError::LeaseExpired) => self.return_login(lease, Some(refreshed)).await,
            Err(err) if err.is_lease_lost() => {
                tracing::warn!(
                    lease_id = %lease.id,
                    account_id = %lease.account_id,
                    "a refreshed login came too late"
                );
                true
            }
            Err(err) => {
                tracing::error!(
                    lease_id = %lease.id,
                    account_id = %lease.account_id,
                    error = %err,
                    "cannot persist a refreshed login"
                );
                !matches!(err, ClassBError::Store(_))
            }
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
            .read_login(lease, path)
            .await
            .inspect_err(|err| {
                tracing::warn!(lease_id = %lease.id, account_id = %lease.account_id, error = %err, "the CLI left no usable login file");
            })
            .ok()?;
        (login.expose() != lease.login.expose()).then_some(login)
    }

    /// Accepts only a login that custody will accept too. Another one would block the renewal and
    /// the return of the lease.
    async fn read_login(&self, lease: &HeldLease, path: &Path) -> io::Result<ValidatedLogin> {
        let max_bytes = self.custody.config().max_login_bytes;
        let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        let mut raw = Vec::new();
        // One byte above the limit shows that the file is too large.
        let mut file = File::open(path).await?.take(limit.saturating_add(1));
        file.read_to_end(&mut raw).await?;
        self.custody.check_size(&raw).map_err(io::Error::other)?;
        let login = ValidatedLogin::parse(lease.engine, &raw).map_err(io::Error::other)?;
        self.custody
            .check_size(login.expose())
            .map_err(io::Error::other)?;
        if !lease.login.is_same_account(&login) {
            return Err(io::Error::other(ClassBError::AnotherAccount));
        }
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
    lines: &mut Lines,
    cli: &mut dyn OfficialCli,
    output: &mut Output<'_>,
    max_line_bytes: usize,
    process: &mut CliProcess,
) -> Ending {
    let mut exited = false;
    loop {
        let next_line = if !exited {
            tokio::select! {
                res = lines.next(max_line_bytes) => res,
                () = process.wait_exit() => {
                    // Drain remaining buffered output briefly so a fast exit never loses a final
                    // line, while a helper holding stdout open cannot stall the turn.
                    exited = true;
                    continue;
                }
            }
        } else {
            // Only bound reading from the child pipe after exit; consumer backpressure on
            // `output.send` is bounded by `turn_timeout`.
            match timeout(PIPE_WAIT, lines.next(max_line_bytes)).await {
                Ok(res) => res,
                Err(_) => {
                    return Ending::Silent("the official CLI ended without a result".to_string());
                }
            }
        };
        let line = match next_line {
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
        // Before the first pause, so that a stop cannot lose the count.
        output.count(cli.usage_so_far(&line));
        output.learn_new_secrets().await;
        match cli.read(&line) {
            None => {}
            Some(CliEvent::Thinking(text)) => output.send(Channel::Thinking, &text).await,
            Some(CliEvent::Text(text)) => output.send(Channel::Text, &text).await,
            Some(CliEvent::Breach(reason)) => {
                return Ending::Stopped(TurnError {
                    retryable: false,
                    ..TurnError::new(TurnErrorCode::UpstreamError, reason)
                });
            }
            Some(CliEvent::End(usage, result)) => {
                // A failed turn can end without counts, although it spent tokens before.
                output.count(Some(usage).filter(|usage| *usage != SessionUsage::default()));
                output.flush().await;
                output.send_usage().await;
                return Ending::Reported(result);
            }
        }
        output.send_usage().await;
    }
}

/// Reads the output of a turn that already ended, only for its token counts.
async fn read_usage(
    lines: &mut Lines,
    cli: &mut dyn OfficialCli,
    output: &mut Output<'_>,
    max_line_bytes: usize,
) {
    while let Ok(Some(line)) = lines.next(max_line_bytes).await {
        let Ok(line) = serde_json::from_slice(&line) else {
            continue;
        };
        output.count(cli.usage_so_far(&line));
        if let Some(CliEvent::End(usage, _)) = cli.read(&line) {
            output.count(Some(usage).filter(|usage| *usage != SessionUsage::default()));
        }
    }
}

/// The login file of a running CLI, which can refresh it at any time.
struct LoginWatch<'a> {
    path: &'a Path,
    /// Inode, size and change time of the last version that was read whole.
    seen: Option<(u64, u64, i64, i64)>,
}

impl LoginWatch<'_> {
    /// Returns the tokens of the login file when it changed since the last call.
    async fn changed(&mut self) -> Option<Vec<Zeroizing<String>>> {
        let file = fs::metadata(self.path).await.ok()?;
        let version = (file.ino(), file.size(), file.ctime(), file.ctime_nsec());
        if self.seen == Some(version) {
            return None;
        }
        let raw = Zeroizing::new(fs::read(self.path).await.ok()?);
        // A file that the CLI still writes is read again at the next line.
        let secrets = secret_strings(&raw)?;
        self.seen = Some(version);
        Some(secrets)
    }
}

/// Streams the answer without the strings of the login. Tools are off, so this is a second wall.
struct Output<'a> {
    turn: &'a ActiveTurn,
    scrubber: SecretScrubber,
    login: LoginWatch<'a>,
    /// The last known tokens of the turn. They also count when the turn fails or is stopped.
    usage: SessionUsage,
    /// The tokens of the last usage event.
    reported: SessionUsage,
}

impl Output<'_> {
    fn count(&mut self, usage: Option<SessionUsage>) {
        self.usage = usage.unwrap_or(self.usage);
    }

    async fn send_usage(&mut self) {
        if self.usage != self.reported {
            self.reported = self.usage;
            let usage = self.usage;
            self.turn.send(TurnEventKind::Usage { usage }).await;
        }
    }

    /// Sends the last counts of a stopped turn, unless a slow reader left no room. The turn must end
    /// even when nobody reads its events.
    fn offer_usage(&mut self) {
        if self.usage != self.reported {
            self.reported = self.usage;
            let usage = self.usage;
            let event = self.turn.event(TurnEventKind::Usage { usage });
            let _ = self.turn.events.try_send(event);
        }
    }

    async fn learn_new_secrets(&mut self) {
        if let Some(secrets) = self.login.changed().await {
            self.scrubber.add(secrets);
        }
    }

    async fn send(&mut self, channel: Channel, text: &str) {
        let ready = self.scrubber.push(channel, text);
        self.emit(ready).await;
    }

    async fn flush(&mut self) {
        let tail = self.scrubber.finish();
        self.emit(tail).await;
    }

    async fn emit(&self, texts: Vec<(Channel, String)>) {
        for (channel, delta) in texts {
            let kind = match channel {
                Channel::Thinking => TurnEventKind::ThinkingDelta { delta },
                Channel::Text => TurnEventKind::TextDelta { delta },
            };
            self.turn.send(kind).await;
        }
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::*;
    use crate::crypto::{MasterKey, MasterKeyring};
    use crate::custody::CustodyConfig;
    use crate::store::InMemoryClassBStore;

    #[tokio::test]
    async fn persist_refreshed_keeps_lease_held_and_stores_rotated_login() {
        let store = Arc::new(InMemoryClassBStore::new());
        let key: Vec<u8> = (1..=32u8).collect();
        let master = MasterKey::from_bytes("k1", &key).expect("master key");
        let keyring = Arc::new(MasterKeyring::new(master, Vec::new()).expect("keyring"));
        let custody = Custody::new(
            store,
            keyring,
            CustodyConfig {
                default_ttl: Duration::from_secs(60),
                ..CustodyConfig::default()
            },
        )
        .expect("custody");
        let old = ValidatedLogin::parse(
            Engine::Claude,
            br#"{"claudeAiOauth":{"accessToken":"old-access","refreshToken":"old-refresh"}}"#,
        )
        .expect("old login");
        let rotated = ValidatedLogin::parse(
            Engine::Claude,
            br#"{"claudeAiOauth":{"accessToken":"new-access","refreshToken":"new-refresh"}}"#,
        )
        .expect("rotated login");
        custody
            .enrol("acct-1", &old, false)
            .await
            .expect("enrolled");

        let holder = format!("{RUNNER_HOLDER_PREFIX}test-app");
        let issued = custody
            .issue_lease(Engine::Claude, Some("acct-1"), &holder, None)
            .await
            .expect("issued");
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let scratch_dir = base.join(format!(
            "gateway-runner-persist-test-{}",
            random_id("t").expect("id")
        ));
        let mut config = RunnerConfig::new(scratch_dir.clone(), BTreeMap::new());
        config.stop_grace = Duration::from_millis(200);
        let runner = Runner::new(custody.clone(), config).expect("runner");
        let lease = HeldLease {
            engine: Engine::Claude,
            id: issued.lease.lease_id.clone(),
            account_id: issued.lease.account_id.clone(),
            holder: holder.clone(),
            login: issued.login,
            asked: Instant::now(),
        };

        runner
            .0
            .persist_refreshed_with_retry(&lease, &rotated)
            .await;

        // Lease must stay held so no other caller can acquire it while the surviving process lives.
        let busy = custody
            .issue_lease(Engine::Claude, Some("acct-1"), "other-holder", None)
            .await;
        assert!(matches!(busy, Err(ClassBError::NoLoginAvailable)));

        // Once the lease is later released, the rotated login must be persisted in the store.
        custody
            .revoke_lease(Engine::Claude, &lease.id, &Revoker::Holder(holder), None)
            .await
            .expect("revoked");
        let next = custody
            .issue_lease(Engine::Claude, Some("acct-1"), "next-holder", None)
            .await
            .expect("re-issued");
        assert_eq!(next.login.expose(), rotated.expose());
        let _ = std::fs::remove_dir_all(scratch_dir);
    }

    #[tokio::test]
    async fn persist_refreshed_saves_rotated_login_after_lease_expires() {
        let store = Arc::new(InMemoryClassBStore::new());
        let key: Vec<u8> = (1..=32u8).collect();
        let master = MasterKey::from_bytes("k1", &key).expect("master key");
        let keyring = Arc::new(MasterKeyring::new(master, Vec::new()).expect("keyring"));
        let custody = Custody::new(
            store,
            keyring,
            CustodyConfig {
                default_ttl: Duration::from_secs(1),
                ..CustodyConfig::default()
            },
        )
        .expect("custody");
        let old = ValidatedLogin::parse(
            Engine::Claude,
            br#"{"claudeAiOauth":{"accessToken":"old-access","refreshToken":"old-refresh"}}"#,
        )
        .expect("old login");
        let rotated = ValidatedLogin::parse(
            Engine::Claude,
            br#"{"claudeAiOauth":{"accessToken":"new-access","refreshToken":"new-refresh"}}"#,
        )
        .expect("rotated login");
        custody
            .enrol("acct-1", &old, false)
            .await
            .expect("enrolled");

        let holder = format!("{RUNNER_HOLDER_PREFIX}test-app");
        let issued = custody
            .issue_lease(Engine::Claude, Some("acct-1"), &holder, None)
            .await
            .expect("issued");
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let scratch_dir = base.join(format!(
            "gateway-runner-expired-persist-test-{}",
            random_id("t").expect("id")
        ));
        let mut config = RunnerConfig::new(scratch_dir.clone(), BTreeMap::new());
        config.stop_grace = Duration::from_millis(200);
        let runner = Runner::new(custody.clone(), config).expect("runner");
        let lease = HeldLease {
            engine: Engine::Claude,
            id: issued.lease.lease_id,
            account_id: issued.lease.account_id,
            holder,
            login: issued.login,
            asked: Instant::now(),
        };

        // Let the lease expire without another holder taking over.
        sleep(Duration::from_millis(1200)).await;

        runner
            .0
            .persist_refreshed_with_retry(&lease, &rotated)
            .await;

        let next = custody
            .issue_lease(Engine::Claude, Some("acct-1"), "next-holder", None)
            .await
            .expect("re-issued");
        assert_eq!(next.login.expose(), rotated.expose());
        let _ = std::fs::remove_dir_all(scratch_dir);
    }
}
