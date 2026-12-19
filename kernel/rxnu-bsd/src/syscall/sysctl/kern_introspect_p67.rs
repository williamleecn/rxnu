#![forbid(unsafe_code)]

//! Phase LXVII (`M332`, `v66.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Darwin 25 `CTL_KERN` `[1, 313..=318]` POSIX & IPC introspection sysctl leaves.
//!
//! Keeps `syscall/sysctl/mod.rs`, `syscall/sysctl/darwin_ident_p63.rs`, and
//! `syscall/sysctl_tree.rs` strictly `<= 360` lines with zero duplicate sysctl names or OIDs
//! and zero regression on Phase LXV `[1, 300..=306]` or Phase LXVI `[1, 307..=312]`.

use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub(super) const KERN_POSIX1VERSION: i32 = 200_112;
pub(super) const KERN_JOB_CONTROL: i32 = 1;
pub(super) const KERN_COREDUMP: i32 = 1;
pub(super) const KERN_SUGID_COREDUMP: i32 = 0;
pub(super) const KERN_IPC_SOMAXCONN: i32 = 128;
pub(super) const KERN_IPC_NMBCLUSTERS: i32 = 32_768;

/// Evaluates `CTL_KERN` leaves `313..=318` added in Phase LXVII (`M332`).
///
/// All six leaves are genuine Darwin 25 `CTLFLAG_RD | CTLTYPE_INT` (`"I"`) sysctls absent
/// from `darwin_ident_p63.rs`, `sysctl_tree.rs`, and `sysctl_phase25.rs`:
/// - `313`: `kern.posix1version` (`200112`)
/// - `314`: `kern.job_control` (`1`)
/// - `315`: `kern.coredump` (`1`)
/// - `316`: `kern.sugid_coredump` (`0`)
/// - `317`: `kern.ipc.somaxconn` (`128`)
/// - `318`: `kern.ipc.nmbclusters` (`32768`)
pub(super) fn try_evaluate_kern_p67(_proc: &BsdProcess, leaf: i32) -> BsdResult<(Vec<u8>, bool)> {
    let val = match leaf {
        313 => KERN_POSIX1VERSION,
        314 => KERN_JOB_CONTROL,
        315 => KERN_COREDUMP,
        316 => KERN_SUGID_COREDUMP,
        317 => KERN_IPC_SOMAXCONN,
        318 => KERN_IPC_NMBCLUSTERS,
        _ => return Err(Errno::Enoent),
    };
    Ok((val.to_le_bytes().to_vec(), true))
}
