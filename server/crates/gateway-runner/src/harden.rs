//! Protection of the gateway process against other processes of the same user.

use std::io;

/// Marks the gateway process as not dumpable (`PR_SET_DUMPABLE = 0`).
///
/// The official CLIs run as the user of the gateway. By default such a process can read
/// `/proc/<gateway>/environ` and the memory of the gateway, and with them every master key. After this
/// call the kernel refuses both, unless the reader has `CAP_SYS_PTRACE`. The gateway then writes no
/// core dump either. A CLI does not inherit the setting, because `exec` resets it.
///
/// Call it first in `main`. [`Runner::new`](crate::Runner::new) calls it too, so no CLI ever starts
/// beside a readable gateway. Other systems than Linux have no such setting, and the call does nothing
/// there.
pub fn harden_process() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_dumpable(false)?;
    Ok(())
}
