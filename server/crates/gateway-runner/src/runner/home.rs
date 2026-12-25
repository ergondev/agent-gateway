//! Private home directories, one for each CLI process.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::{Flock, FlockArg};
use nix::unistd::geteuid;

use super::process::kill_by_home;

/// Prefix of a session id, and so of its home directory.
pub(super) const SESSION_PREFIX: &str = "cbs_";

/// The directory that holds every private home. One runner owns it at a time.
#[derive(Debug)]
pub(super) struct ScratchRoot {
    path: PathBuf,
    _lock: Flock<File>,
}

impl ScratchRoot {
    /// Locks the directory. Then ends the CLIs and removes the homes that a crash left behind,
    /// because they hold logins.
    pub fn open(path: &Path) -> io::Result<Self> {
        private_dir(path)?;
        // Every home uses this path, so a link that changes later cannot move a login.
        let path = path.canonicalize()?;
        let directory = fs::metadata(&path)?;
        if directory.mode() & 0o077 != 0 || directory.uid() != geteuid().as_raw() {
            // Someone else could swap a home for their own.
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "another user can open or owns the directory",
            ));
        }
        let lock = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path.join(".lock"))?;
        let lock = Flock::lock(lock, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, errno)| io::Error::from(errno))?;
        kill_by_home(&path.join(SESSION_PREFIX));
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            if entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(SESSION_PREFIX.as_bytes())
            {
                fs::remove_dir_all(entry.path())?;
            }
        }
        Ok(Self { path, _lock: lock })
    }
}

/// A home that only the gateway user can read. Dropping it removes it.
#[derive(Debug)]
pub(super) struct PrivateHome {
    path: PathBuf,
}

impl PrivateHome {
    /// Creates the home of one session with its login file at `login_file`.
    pub fn create(
        root: &ScratchRoot,
        session_id: &str,
        login_file: &str,
        login: &[u8],
    ) -> io::Result<Self> {
        let path = root.path.join(session_id);
        DirBuilder::new().mode(0o700).create(&path)?;
        let home = Self { path };
        private_dir(&home.work_dir())?;
        private_dir(&home.path.join("tmp"))?;
        let login_path = home.path.join(login_file);
        if let Some(parent) = login_path.parent() {
            private_dir(parent)?;
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(login_path)?
            .write_all(login)?;
        Ok(home)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn work_dir(&self) -> PathBuf {
        self.path.join("work")
    }

    /// The variables that every CLI gets. The process inherits nothing from the gateway, so no
    /// proxy, endpoint override, API key or host login can reach it.
    pub fn environment(&self, binary: &Path) -> Vec<(&'static str, OsString)> {
        // A CLI that is a script finds its interpreter beside itself or in the system directories.
        let mut path = binary
            .parent()
            .unwrap_or(Path::new("/"))
            .as_os_str()
            .to_owned();
        path.push(":/usr/local/bin:/usr/bin:/bin");
        let mut no_bus = OsString::from("unix:path=");
        no_bus.push(self.path.join("no-bus"));
        vec![
            ("PATH", path),
            ("HOME", self.path.clone().into()),
            ("TMPDIR", self.path.join("tmp").into()),
            // Without a value, a CLI finds the host session bus by itself, and with it the login
            // in the host keyring.
            ("DBUS_SESSION_BUS_ADDRESS", no_bus),
            ("LANG", "C.UTF-8".into()),
            ("TERM", "dumb".into()),
            ("NO_COLOR", "1".into()),
        ]
    }
}

impl Drop for PrivateHome {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.path) {
            tracing::error!(home = %self.path.display(), error = %err, "cannot remove a private home");
        }
    }
}

fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}
