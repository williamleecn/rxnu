#![forbid(unsafe_code)]

//! Phase LXXIII (`M362`, `v72.0.0` GA — 54-Stage Tahoe Aqua Desktop & `132/132` Darwin 25 CLIs):
//! Darwin 25 `CTL_KERN` `[1, 349..=354]` SysV/IPC/Memory introspection leaves.
//!
//! Zero duplicate sysctl names or OIDs and zero regression on Phase LXXI `[1, 337..=342]` or
//! Phase LXXII `[1, 343..=348]`.

use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub(super) const KERN_SYSV_SEMAEM: i32 = 16_384;
pub(super) const KERN_SYSV_SEMUSZ: i32 = 100;
pub(super) const KERN_IPC_SOQLIMITCOMPAT: i32 = 1;
pub(super) const KERN_IPC_NJCL: i32 = 16_384;
pub(super) const KERN_IPC_NJCLBYTES: i32 = 4_096;
pub(super) const KERN_IPC_MAXEXTBKIDLEPERPROC: i32 = 1;

/// Evaluates `CTL_KERN` leaves `349..=354` added in Phase LXXIII (`M362`).
///
/// All six leaves are genuine Darwin 25 `CTLFLAG_RD | CTLTYPE_INT` (`"I"`) sysctls absent
/// from `darwin_ident_p63.rs`, `sysctl_tree.rs`, `sysctl_phase25.rs`, and `kern_introspect_p72.rs`:
/// - `349`: `kern.sysv.semaem` (`16_384`)
/// - `350`: `kern.sysv.semusz` (`100`)
/// - `351`: `kern.ipc.soqlimitcompat` (`1`)
/// - `352`: `kern.ipc.njcl` (`16_384`)
/// - `353`: `kern.ipc.njclbytes` (`4_096`)
/// - `354`: `kern.ipc.maxextbkidleperproc` (`1`)
pub(super) fn try_evaluate_kern_p73(_proc: &BsdProcess, leaf: i32) -> BsdResult<(Vec<u8>, bool)> {
    let val = match leaf {
        349 => KERN_SYSV_SEMAEM,
        350 => KERN_SYSV_SEMUSZ,
        351 => KERN_IPC_SOQLIMITCOMPAT,
        352 => KERN_IPC_NJCL,
        353 => KERN_IPC_NJCLBYTES,
        354 => KERN_IPC_MAXEXTBKIDLEPERPROC,
        _ => return Err(Errno::Enoent),
    };
    Ok((val.to_le_bytes().to_vec(), true))
}
