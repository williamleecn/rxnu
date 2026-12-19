#![forbid(unsafe_code)]

//! Phase LXVIII (`M337`, `v67.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Darwin 25 `CTL_KERN` `[1, 319..=324]` vnode/file/thread/console/PTY/timer introspection leaves.
//!
//! Keeps `syscall/sysctl/mod.rs`, `syscall/sysctl/darwin_ident_p63.rs`, and
//! `syscall/sysctl_tree.rs` strictly `<= 360` lines with zero duplicate sysctl names or OIDs
//! and zero regression on Phase LXV `[1, 300..=306]`, Phase LXVI `[1, 307..=312]`, or
//! Phase LXVII `[1, 313..=318]`.

use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub(super) const KERN_NUM_VNODES: i32 = 4_096;
pub(super) const KERN_NUM_FILES: i32 = 256;
pub(super) const KERN_MAXTHREADS: i32 = 2_048;
pub(super) const KERN_CONSOLE_RING_SIZE: i32 = 65_536;
pub(super) const KERN_TTY_PTMX_MAX: i32 = 511;
pub(super) const KERN_TIMER_COALESCING_ENABLED: i32 = 1;

/// Evaluates `CTL_KERN` leaves `319..=324` added in Phase LXVIII (`M337`).
///
/// All six leaves are genuine Darwin 25 `CTLFLAG_RD | CTLTYPE_INT` (`"I"`) sysctls absent
/// from `darwin_ident_p63.rs`, `sysctl_tree.rs`, `sysctl_phase25.rs`, and `kern_introspect_p67.rs`:
/// - `319`: `kern.num_vnodes` (`4096`)
/// - `320`: `kern.num_files` (`256`)
/// - `321`: `kern.maxthreads` (`2048`)
/// - `322`: `kern.console_ring_size` (`65536`)
/// - `323`: `kern.tty.ptmx_max` (`511`)
/// - `324`: `kern.timer.coalescing_enabled` (`1`)
pub(super) fn try_evaluate_kern_p68(_proc: &BsdProcess, leaf: i32) -> BsdResult<(Vec<u8>, bool)> {
    let val = match leaf {
        319 => KERN_NUM_VNODES,
        320 => KERN_NUM_FILES,
        321 => KERN_MAXTHREADS,
        322 => KERN_CONSOLE_RING_SIZE,
        323 => KERN_TTY_PTMX_MAX,
        324 => KERN_TIMER_COALESCING_ENABLED,
        _ => return Err(Errno::Enoent),
    };
    Ok((val.to_le_bytes().to_vec(), true))
}
