//! Private home directories, one for each CLI process.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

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
        let _ = kill_by_home(&path.join(SESSION_PREFIX));
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            if entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(SESSION_PREFIX.as_bytes())
            {
                remove_home(&entry.path(), None)?;
            }
        }
        Ok(Self { path, _lock: lock })
    }
}

/// A home that only the gateway user can read. Dropping it removes it.
#[derive(Debug)]
pub(super) struct PrivateHome {
    path: PathBuf,
    login_file: &'static str,
}

impl PrivateHome {
    /// Creates the home of one session with its login file at `login_file`.
    pub fn create(
        root: &ScratchRoot,
        session_id: &str,
        login_file: &'static str,
        login: &[u8],
    ) -> io::Result<Self> {
        let path = root.path.join(session_id);
        DirBuilder::new().mode(0o700).create(&path)?;
        let home = Self { path, login_file };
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
        if let Err(err) = remove_home(&self.path, Some(self.login_file)) {
            tracing::error!(home = %self.path.display(), error = %err, "cannot remove a private home");
        }
    }
}

/// Removes a private home, deleting the login file first and restoring owner write permission on
/// read-only subdirectories so a CLI cannot leave credentials behind.
fn remove_home(path: &Path, login_file: Option<&str>) -> io::Result<()> {
    if let Some(rel) = login_file {
        if let Some(login_path) = safe_login_path(path, rel) {
            match fs::remove_file(&login_path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    tracing::error!(login = %login_path.display(), error = %err, "cannot remove a login file from a private home");
                }
            }
        }
    }
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            make_tree_writable(path);
            fs::remove_dir_all(path)
        }
        Err(err) => Err(err),
    }
}

/// Resolves `rel` beneath `root` without following symlinks in any parent directory, restoring
/// owner write permission on real parent directories along the way.
fn safe_login_path(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut current = root.to_path_buf();
    let mut components = Path::new(rel).components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return None;
        };
        let is_leaf = components.peek().is_none();
        if !is_leaf {
            let meta = fs::symlink_metadata(&current).ok()?;
            if !meta.file_type().is_dir() {
                return None;
            }
            make_dir_writable(&current);
        }
        current.push(name);
        if !is_leaf {
            let meta = fs::symlink_metadata(&current).ok()?;
            if !meta.file_type().is_dir() {
                return None;
            }
            make_dir_writable(&current);
        }
    }
    Some(current)
}

fn make_dir_writable(dir: &Path) {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_dir() {
            let mut perms = meta.permissions();
            let mode = perms.mode();
            if mode & 0o700 != 0o700 {
                perms.set_mode(mode | 0o700);
                let _ = fs::set_permissions(dir, perms);
            }
        }
    }
}

fn make_tree_writable(dir: &Path) {
    make_dir_writable(dir);
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_dir() {
                make_tree_writable(&path);
            }
        }
    }
}

fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn safe_login_path_refuses_symlinked_parent_directory() {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let root = base.join(format!(
            "gateway-runner-symlink-test-{}",
            std::process::id()
        ));
        let home = root.join("home");
        let outside = root.join("outside");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(&outside).expect("outside");
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o500)).expect("ro outside");
        let target_login = outside.join("auth.json");
        symlink(&outside, home.join(".codex")).expect("symlink parent");

        assert!(safe_login_path(&home, ".codex/auth.json").is_none());
        let mode = fs::symlink_metadata(&outside)
            .expect("outside meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o500, "symlinked parent must not be chmodded");
        assert!(!target_login.exists());

        fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).expect("restore");
        let _ = fs::remove_dir_all(&root);
    }
}
