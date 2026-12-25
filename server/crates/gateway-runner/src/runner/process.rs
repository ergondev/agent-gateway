//! One CLI process, started without a shell in its own process group.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::thread;
use std::time::Duration;

use nix::sys::signal::{kill, killpg, Signal};
use nix::unistd::Pid;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdout, Command};
use tokio::task::{spawn_blocking, JoinHandle};
use tokio::time::timeout;

use super::home::PrivateHome;

/// How much of the end of stderr is kept for an error message.
const STDERR_TAIL_BYTES: usize = 8 * 1024;

/// How long stderr may stay open after every process of the CLI is dead.
const STDERR_WAIT: Duration = Duration::from_millis(500);

/// A killed process needs a moment to disappear.
const SWEEP_ROUNDS: u32 = 100;
const SWEEP_PAUSE: Duration = Duration::from_millis(10);

pub(super) struct CliProcess {
    child: Child,
    group: Pid,
    home: PathBuf,
    stdout: BufReader<ChildStdout>,
    stderr: JoinHandle<Vec<u8>>,
}

impl CliProcess {
    /// Starts the CLI with exactly `env` and sends `input` to it. `env` sets `HOME` to `home`.
    pub fn spawn(
        binary: &Path,
        args: &[String],
        env: Vec<(&'static str, OsString)>,
        home: &PrivateHome,
        input: Vec<u8>,
    ) -> io::Result<Self> {
        let mut child = Command::new(binary)
            .args(args)
            .env_clear()
            .envs(env)
            .current_dir(home.work_dir())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()?;
        let missing = || io::Error::other("the CLI process has no pipe");
        let pid = child.id().and_then(|id| i32::try_from(id).ok());
        let group = Pid::from_raw(pid.ok_or_else(missing)?);
        let mut stdin = child.stdin.take().ok_or_else(missing)?;
        let stdout = child.stdout.take().ok_or_else(missing)?;
        let stderr = child.stderr.take().ok_or_else(missing)?;
        // A separate task, so a long prompt cannot block the reader. A CLI that closes its input
        // early explains itself on its output.
        tokio::spawn(async move {
            let _ = stdin.write_all(&input).await;
        });
        Ok(Self {
            child,
            group,
            home: home.path().to_path_buf(),
            stdout: BufReader::new(stdout),
            stderr: tokio::spawn(read_tail(stderr)),
        })
    }

    /// Reads one line of output, or `None` at the end.
    pub async fn next_line(&mut self, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
        let mut line = Vec::new();
        let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        let len = (&mut self.stdout)
            .take(limit)
            .read_until(b'\n', &mut line)
            .await?;
        if len == max_bytes && !line.ends_with(b"\n") {
            return Err(io::Error::other("the CLI sent a line that is too long"));
        }
        Ok((len > 0).then_some(line))
    }

    /// Ends every process of the CLI and returns the last lines of stderr.
    ///
    /// A CLI that finished its turn first gets `grace` to exit on its own, because it may still
    /// save a refreshed login.
    pub async fn stop(mut self, finished: bool, grace: Duration) -> String {
        let exited = finished && timeout(grace, self.child.wait()).await.is_ok();
        if !exited {
            self.signal(Signal::SIGTERM);
            let _ = timeout(grace, self.child.wait()).await;
        }
        // Also ends descendants that ignored SIGTERM or outlived the CLI.
        self.signal(Signal::SIGKILL);
        let _ = self.child.wait().await;
        let home = self.home.clone();
        let _ = spawn_blocking(move || kill_by_home(&home)).await;
        let tail = match timeout(STDERR_WAIT, &mut self.stderr).await {
            Ok(Ok(tail)) => tail,
            _ => Vec::new(),
        };
        self.stderr.abort();
        String::from_utf8_lossy(&tail).into_owned()
    }

    fn signal(&self, signal: Signal) {
        // The group is gone when every member has exited. That is the goal, not a failure.
        let _ = killpg(self.group, signal);
    }
}

impl Drop for CliProcess {
    fn drop(&mut self) {
        // `id` is empty once `stop` has collected the process.
        if self.child.id().is_some() {
            self.signal(Signal::SIGKILL);
            kill_by_home(&self.home);
        }
    }
}

/// Kills every process whose `HOME` starts with `home`.
///
/// A daemon can leave the process group of its CLI, but it still has this variable. It must not live
/// on, because it could use or refresh a login that already went to another holder.
pub(super) fn kill_by_home(home: &Path) {
    let marker = [b"HOME=", home.as_os_str().as_bytes()].concat();
    for _ in 0..SWEEP_ROUNDS {
        let found = processes_with(&marker);
        if found.is_empty() {
            return;
        }
        for pid in found {
            let _ = kill(pid, Signal::SIGKILL);
        }
        thread::sleep(SWEEP_PAUSE);
    }
    tracing::error!(home = %home.display(), "a process of an official CLI does not end");
}

/// Finds processes with an environment variable that starts with `marker`. Only the environment of
/// the gateway's own user can be read, and every CLI runs as that user.
fn processes_with(marker: &[u8]) -> Vec<Pid> {
    let entries = fs::read_dir("/proc").into_iter().flatten().flatten();
    entries
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| {
            fs::read(format!("/proc/{pid}/environ")).is_ok_and(|env| {
                env.split(|byte| *byte == 0)
                    .any(|variable| variable.starts_with(marker))
            })
        })
        .map(Pid::from_raw)
        .collect()
}

async fn read_tail(mut stderr: impl AsyncRead + Unpin) -> Vec<u8> {
    let mut tail = Vec::new();
    while let Ok(len) = stderr.read_buf(&mut tail).await {
        if len == 0 {
            break;
        }
        let excess = tail.len().saturating_sub(STDERR_TAIL_BYTES);
        tail.drain(..excess);
    }
    tail
}
