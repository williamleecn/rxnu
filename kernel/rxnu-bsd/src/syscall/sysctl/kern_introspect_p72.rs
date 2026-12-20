#![forbid(unsafe_code)]

//! Phase LXXII (`M357`, `v71.0.0` GA — 52-Stage Tahoe Aqua Desktop & `126/126` Darwin 25 CLIs):
//! Darwin 25 `CTL_KERN` `[1, 343..=348]` SysV Semaphore/Shared-Memory introspection leaves.
//!
//! Zero duplicate sysctl names or OIDs and zero regression on Phase LXX `[1, 331..=336]` or
//! Phase LXXI `[1, 337..=342]`.

use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub(super) const KERN_SYSV_SHMMAX: i32 = 4_194_304;
pub(super) const KERN_SYSV_SHMALL: i32 = 1_024;
pub(super) const KERN_SYSV_SEMMSL: i32 = 87_381;
pub(super) const KERN_SYSV_SEMOPM: i32 = 5;
pub(super) const KERN_SYSV_SEMUME: i32 = 10;
pub(super) const KERN_SYSV_SEMVMX: i32 = 32_767;

/// Evaluates `CTL_KERN` leaves `343..=348` added in Phase LXXII (`M357`).
///
/// All six leaves are genuine Darwin 25 `CTLFLAG_RD | CTLTYPE_INT` (`"I"`) sysctls absent
/// from `darwin_ident_p63.rs`, `sysctl_tree.rs`, `sysctl_phase25.rs`, and `kern_introspect_p71.rs`:
/// - `343`: `kern.sysv.shmmax` (`4_194_304`)
/// - `344`: `kern.sysv.shmall` (`1_024`)
/// - `345`: `kern.sysv.semmsl` (`87_381`)
/// - `346`: `kern.sysv.semopm` (`5`)
/// - `347`: `kern.sysv.semume` (`10`)
/// - `348`: `kern.sysv.semvmx` (`32_767`)
pub(super) fn try_evaluate_kern_p72(_proc: &BsdProcess, leaf: i32) -> BsdResult<(Vec<u8>, bool)> {
    let val = match leaf {
        343 => KERN_SYSV_SHMMAX,
        344 => KERN_SYSV_SHMALL,
        345 => KERN_SYSV_SEMMSL,
        346 => KERN_SYSV_SEMOPM,
        347 => KERN_SYSV_SEMUME,
        348 => KERN_SYSV_SEMVMX,
        _ => return Err(Errno::Enoent),
    };
    Ok((val.to_le_bytes().to_vec(), true))
}
