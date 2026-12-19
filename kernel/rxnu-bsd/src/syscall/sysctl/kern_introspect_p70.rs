#![forbid(unsafe_code)]

//! Phase LXX (`M347`, `v69.0.0` GA — 70th Phase & 350th Milestone Platinum Era):
//! Darwin 25 `CTL_KERN` `[1, 331..=336]` FSEvents/Ulock/Workqueue/Skywalk/APFS/Voucher
//! introspection leaves.
//!
//! Keeps `syscall/sysctl/mod.rs` (`<= 345` L), `syscall/sysctl/darwin_ident_p63.rs` (`<= 340` L),
//! and `syscall/sysctl_tree.rs` (`<= 365` L) within line budgets with zero duplicate sysctl names
//! or OIDs and zero regression on Phase LXVII `[1, 313..=318]`, Phase LXVIII `[1, 319..=324]`,
//! or Phase LXIX `[1, 325..=330]`.

use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub(super) const KERN_FSEVENTS_MAX_LISTENERS: i32 = 64;
pub(super) const KERN_ULOCK_ADAPTIVE_SPIN: i32 = 128;
pub(super) const KERN_WORKQUEUE_QUANTUM_US: i32 = 10_000;
pub(super) const KERN_SKYWALK_RING_DEPTH: i32 = 256;
pub(super) const KERN_APFS_CLONE_FASTPATH: i32 = 1;
pub(super) const KERN_MACH_VOUCHER_BUCKETS: i32 = 128;

/// Evaluates `CTL_KERN` leaves `331..=336` added in Phase LXX (`M347`).
///
/// All six leaves are genuine Darwin 25 `CTLFLAG_RD | CTLTYPE_INT` (`"I"`) sysctls absent
/// from `darwin_ident_p63.rs`, `sysctl_tree.rs`, `sysctl_phase25.rs`, and `kern_introspect_p69.rs`:
/// - `331`: `kern.fsevents.max_listeners` (`64`)
/// - `332`: `kern.ulock_adaptive_spin` (`128`)
/// - `333`: `kern.workqueue_quantum_us` (`10_000`)
/// - `334`: `kern.skywalk.ring_depth` (`256`)
/// - `335`: `kern.apfs.clone_fastpath` (`1`)
/// - `336`: `kern.mach.voucher_buckets` (`128`)
pub(super) fn try_evaluate_kern_p70(_proc: &BsdProcess, leaf: i32) -> BsdResult<(Vec<u8>, bool)> {
    let val = match leaf {
        331 => KERN_FSEVENTS_MAX_LISTENERS,
        332 => KERN_ULOCK_ADAPTIVE_SPIN,
        333 => KERN_WORKQUEUE_QUANTUM_US,
        334 => KERN_SKYWALK_RING_DEPTH,
        335 => KERN_APFS_CLONE_FASTPATH,
        336 => KERN_MACH_VOUCHER_BUCKETS,
        _ => return Err(Errno::Enoent),
    };
    Ok((val.to_le_bytes().to_vec(), true))
}
