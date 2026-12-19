#![forbid(unsafe_code)]

//! Phase LXIX (`M342`, `v68.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Darwin 25 `CTL_KERN` `[1, 325..=330]` socket/pipe/SysV-SHM/signal introspection leaves.
//!
//! Keeps `syscall/sysctl/mod.rs`, `syscall/sysctl/darwin_ident_p63.rs`, and
//! `syscall/sysctl_tree.rs` strictly `<= 365` lines with zero duplicate sysctl names or OIDs
//! and zero regression on Phase LXV `[1, 300..=306]`, Phase LXVI `[1, 307..=312]`,
//! Phase LXVII `[1, 313..=318]`, or Phase LXVIII `[1, 319..=324]`.

use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub(super) const KERN_IPC_MAXSOCKETS: i32 = 512;
pub(super) const KERN_IPC_NUMOPENSOCKETS: i32 = 16;
pub(super) const KERN_IPC_PIPEKVA: i32 = 65_536;
pub(super) const KERN_IPC_MAXPIPEKVA: i32 = 16_777_216;
pub(super) const KERN_SYSV_SHMMAX_PAGES: i32 = 8_192;
pub(super) const KERN_LOGSIGEXIT: i32 = 0;

/// Evaluates `CTL_KERN` leaves `325..=330` added in Phase LXIX (`M342`).
///
/// All six leaves are genuine Darwin 25 `CTLFLAG_RD | CTLTYPE_INT` (`"I"`) sysctls absent
/// from `darwin_ident_p63.rs`, `sysctl_tree.rs`, `sysctl_phase25.rs`, and `kern_introspect_p68.rs`:
/// - `325`: `kern.ipc.maxsockets` (`512`)
/// - `326`: `kern.ipc.numopensockets` (`16`)
/// - `327`: `kern.ipc.pipekva` (`65536`)
/// - `328`: `kern.ipc.maxpipekva` (`16777216`)
/// - `329`: `kern.sysv.shmmax_pages` (`8192`)
/// - `330`: `kern.logsigexit` (`0`)
pub(super) fn try_evaluate_kern_p69(_proc: &BsdProcess, leaf: i32) -> BsdResult<(Vec<u8>, bool)> {
    let val = match leaf {
        325 => KERN_IPC_MAXSOCKETS,
        326 => KERN_IPC_NUMOPENSOCKETS,
        327 => KERN_IPC_PIPEKVA,
        328 => KERN_IPC_MAXPIPEKVA,
        329 => KERN_SYSV_SHMMAX_PAGES,
        330 => KERN_LOGSIGEXIT,
        _ => return Err(Errno::Enoent),
    };
    Ok((val.to_le_bytes().to_vec(), true))
}
