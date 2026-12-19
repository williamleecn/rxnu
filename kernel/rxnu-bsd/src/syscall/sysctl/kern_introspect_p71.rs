#![forbid(unsafe_code)]

//! Phase LXXI (`M352`, `v70.0.0` GA — Historic 70th Major Septuagesimal Release):
//! Darwin 25 `CTL_KERN` `[1, 337..=342]` SysV IPC introspection leaves.
//!
//! Zero duplicate sysctl names or OIDs and zero regression on Phase LXVIII `[1, 319..=324]`,
//! Phase LXIX `[1, 325..=330]`, or Phase LXX `[1, 331..=336]`.

use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub(super) const KERN_SYSV_SEMMNI: i32 = 87_381;
pub(super) const KERN_SYSV_SEMMNS: i32 = 87_381;
pub(super) const KERN_SYSV_SEMMNU: i32 = 87_381;
pub(super) const KERN_SYSV_SHMMIN: i32 = 1;
pub(super) const KERN_SYSV_SHMMNI: i32 = 32;
pub(super) const KERN_SYSV_SHMSEG: i32 = 8;

/// Evaluates `CTL_KERN` leaves `337..=342` added in Phase LXXI (`M352`).
///
/// All six leaves are genuine Darwin 25 `CTLFLAG_RD | CTLTYPE_INT` (`"I"`) sysctls absent
/// from `darwin_ident_p63.rs`, `sysctl_tree.rs`, `sysctl_phase25.rs`, and `kern_introspect_p70.rs`:
/// - `337`: `kern.sysv.semmni` (`87_381`)
/// - `338`: `kern.sysv.semmns` (`87_381`)
/// - `339`: `kern.sysv.semmnu` (`87_381`)
/// - `340`: `kern.sysv.shmmin` (`1`)
/// - `341`: `kern.sysv.shmmni` (`32`)
/// - `342`: `kern.sysv.shmseg` (`8`)
pub(super) fn try_evaluate_kern_p71(_proc: &BsdProcess, leaf: i32) -> BsdResult<(Vec<u8>, bool)> {
    let val = match leaf {
        337 => KERN_SYSV_SEMMNI,
        338 => KERN_SYSV_SEMMNS,
        339 => KERN_SYSV_SEMMNU,
        340 => KERN_SYSV_SHMMIN,
        341 => KERN_SYSV_SHMMNI,
        342 => KERN_SYSV_SHMSEG,
        _ => return Err(Errno::Enoent),
    };
    Ok((val.to_le_bytes().to_vec(), true))
}
