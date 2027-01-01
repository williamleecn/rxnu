#![forbid(unsafe_code)]

//! Stage M190 (`v37.0.0` 190-Milestone & 38-VT-d-Domain 5-Root-Port 6-Bus Major
//! Architecture GA!) — Darwin 24.2 `x86_THREAD_STATE64` / `sigreturn` `SipHash-2-4`
//! Anti-SROP Thread-State Seal & Privileged `RFLAGS` Sanitizer (`/dev/thstatepac`):
//! - Bounded `TSPAC_MAX_FRAMES` (`64`) Sealed Thread-State Table across one-shot BSD
//!   `sigreturn` signal frames (`THSTATE_CTX_SIGRETURN_UC = 1`) and reusable Mach
//!   `thread_set_state` contexts (`THSTATE_CTX_MACH_SET_STATE = 2`)
//! - Ring-3 Canonical Lower-Half (`< 0x0000_8000_0000_0000`), 8-Byte `RSP` Alignment,
//!   and Privileged `RFLAGS` (`IOPL | NT | VM`) Sanitizer (`TSPAC_IOC_SEAL_FRAME`)
//! - Constant-Time `SipHash-2-4` PAC Authentication, Anti-SROP `RIP`/`RSP` Pivot Trap,
//!   and Bounded 64-Entry One-Shot Consumed-Sigframe Tombstone Ring (`TSPAC_IOC_AUTH_RESTORE`)
//! - Character Device `/dev/thstatepac` (`ioctl`, `ioctl_dev_thstatepac`, `read_at`,
//!   `poll_readiness`), `on_process_exit`, and `sysctl [1, 271]`
//!   (`kern.pac_thread_state_v37_summary`).

#[path = "pac_thread_state_v37_ext.rs"]
mod pac_thread_state_v37_ext;

pub use crate::pac_thread_state_v37_consts::*;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/thstatepac` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PAC_THREAD_STATE_V37: PacThreadStateV37Subsystem =
    PacThreadStateV37Subsystem::new();

/// Read-only diagnostic snapshot of an active or consumed sealed thread-state frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedThreadStateSnapshot {
    pub owner_pid: u32,
    pub tid: u32,
    pub ctx_flavor: u32,
    pub frame_handle: u64,
    pub user_rip: u64,
    pub user_rsp: u64,
    pub user_rflags: u64,
    pub pac_tag: u64,
    pub restore_count: u64,
    pub consumed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SealedThreadStateRecord {
    owner_pid: u32,
    tid: u32,
    ctx_flavor: u32,
    frame_handle: u64,
    user_rip: u64,
    user_rsp: u64,
    user_rflags: u64,
    pac_tag: u64,
    restore_count: u64,
    consumed: bool,
}

impl SealedThreadStateRecord {
    #[inline]
    const fn to_snapshot(self) -> SealedThreadStateSnapshot {
        SealedThreadStateSnapshot {
            owner_pid: self.owner_pid,
            tid: self.tid,
            ctx_flavor: self.ctx_flavor,
            frame_handle: self.frame_handle,
            user_rip: self.user_rip,
            user_rsp: self.user_rsp,
            user_rflags: self.user_rflags,
            pac_tag: self.pac_tag,
            restore_count: self.restore_count,
            consumed: self.consumed,
        }
    }
}

struct PacThreadStateTable {
    boot_k0: u64,
    boot_k1: u64,
    next_seq: u64,
    active_frames: Vec<SealedThreadStateRecord>,
    consumed_ring: Vec<SealedThreadStateRecord>,
}

impl PacThreadStateTable {
    const fn new() -> Self {
        Self {
            boot_k0: TSPAC_DEFAULT_BOOT_K0,
            boot_k1: TSPAC_DEFAULT_BOOT_K1,
            next_seq: 0,
            active_frames: Vec::new(),
            consumed_ring: Vec::new(),
        }
    }
}

/// Kernel-wide Stage M190 (`v37.0.0` Major GA) Darwin 24.2 `x86_THREAD_STATE64` /
/// `sigreturn` `SipHash-2-4` Anti-SROP Thread-State Seal & Privileged `RFLAGS`
/// Sanitizer (`/dev/thstatepac`).
pub struct PacThreadStateV37Subsystem {
    table: ActivePidRwLock<PacThreadStateTable>,
    frames_sealed: AtomicU64,
    frames_restored: AtomicU64,
    srop_guard_traps: AtomicU64,
}

impl Default for PacThreadStateV37Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl PacThreadStateV37Subsystem {
    /// Const-constructible `PacThreadStateV37Subsystem` with per-boot SipHash-2-4 secret keys,
    /// empty active thread-state table & consumed-sigframe tombstone ring, and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: ActivePidRwLock::new(PacThreadStateTable::new()),
            frames_sealed: AtomicU64::new(0),
            frames_restored: AtomicU64::new(0),
            srop_guard_traps: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/thstatepac` in-memory wire `ioctl` commands on behalf of `(caller_pid, caller_euid)`:
    /// - `TSPAC_IOC_SEAL_FRAME` (`0xC030_5401`, `48` bytes)
    /// - `TSPAC_IOC_AUTH_RESTORE` (`0xC028_5402`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            TSPAC_IOC_SEAL_FRAME => {
                let mut wire = ThreadStateSealWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (frame_handle, pac_tag) = self.seal_frame_raw(
                    caller_pid,
                    wire.ctx_flavor,
                    wire.tid,
                    wire.user_rip,
                    wire.user_rsp,
                    wire.user_rflags,
                )?;
                wire.out_frame_handle = frame_handle;
                wire.out_pac_tag = pac_tag;
                wire.encode_into(arg_buf);
                Ok(THREAD_STATE_SEAL_WIRE_LEN)
            }
            TSPAC_IOC_AUTH_RESTORE => {
                let mut wire = ThreadStateAuthWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.auth_restore_raw(
                    caller_pid,
                    caller_euid,
                    wire.frame_handle,
                    wire.verify_rip,
                    wire.verify_rsp,
                    wire.verify_pac_tag,
                ) {
                    Ok(traps) => {
                        wire.out_restored_ok = 1;
                        wire.out_srop_traps = traps;
                        wire.encode_into(arg_buf);
                        Ok(THREAD_STATE_AUTH_WIRE_LEN)
                    }
                    Err(Errno::Eperm) => {
                        wire.out_restored_ok = 0;
                        wire.out_srop_traps = self.srop_guard_traps_count() as u32;
                        wire.encode_into(arg_buf);
                        Err(Errno::Eperm)
                    }
                    Err(err) => Err(err),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Sanitizes and PAC-seals a Ring-3 `x86_THREAD_STATE64` / `sigreturn` frame (`TSPAC_IOC_SEAL_FRAME`):
    /// - Validates `caller_pid != 0`, `ctx_flavor` in `{1, 2}`, and `tid != 0` (`Err(Errno::Einval)`).
    /// - Enforces Ring-3 lower-half canonical `user_rip`/`user_rsp` (`1 .. USER_CANONICAL_UPPER_LIMIT`),
    ///   8-byte `user_rsp` alignment (`(user_rsp & 0x7) == 0`), and privileged `RFLAGS` mask
    ///   (`(user_rflags & RFLAGS_PRIV_FORBIDDEN_MASK) == 0`); on any violation, increments
    ///   `srop_guard_traps` and returns `Err(Errno::Eperm)`.
    /// - Enforces `TSPAC_MAX_FRAMES` (`64`) active capacity (`Err(Errno::Enomem)` when full).
    /// - Allocates `frame_handle = 0x5453_0037_0000_0000 | ((ctx_flavor as u64) << 24) | (seq as u64)`,
    ///   computes keyed `SipHash-2-4` `pac_tag` over
    ///   `(boot_secret, caller_pid, tid, ctx_flavor, frame_handle, user_rip, user_rsp, user_rflags)`,
    ///   increments `frames_sealed`, and returns `Ok((frame_handle, pac_tag))`.
    pub fn seal_frame_raw(
        &self,
        caller_pid: u32,
        ctx_flavor: u32,
        tid: u32,
        user_rip: u64,
        user_rsp: u64,
        user_rflags: u64,
    ) -> BsdResult<(u64, u64)> {
        if caller_pid == 0 || !is_valid_thstate_ctx_flavor(ctx_flavor) || tid == 0 {
            return Err(Errno::Einval);
        }
        if !is_sanitized_ring3_thread_state(user_rip, user_rsp, user_rflags) {
            self.srop_guard_traps.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let (frame_handle, pac_tag) = {
            let mut tbl = self.table.write();
            if tbl.active_frames.len() >= TSPAC_MAX_FRAMES {
                return Err(Errno::Enomem);
            }
            tbl.next_seq = tbl.next_seq.wrapping_add(1).max(1);
            let seq = tbl.next_seq;
            let handle = synthesize_thread_state_handle(ctx_flavor, seq);
            let tag = siphash24_thread_state_pac_tag(
                tbl.boot_k0,
                tbl.boot_k1,
                caller_pid,
                tid,
                ctx_flavor,
                handle,
                user_rip,
                user_rsp,
                user_rflags,
            );
            tbl.active_frames.push(SealedThreadStateRecord {
                owner_pid: caller_pid,
                tid,
                ctx_flavor,
                frame_handle: handle,
                user_rip,
                user_rsp,
                user_rflags,
                pac_tag: tag,
                restore_count: 0,
                consumed: false,
            });
            (handle, tag)
        };

        self.frames_sealed.fetch_add(1, Ordering::Relaxed);
        Ok((frame_handle, pac_tag))
    }

    /// Authenticates and restores a PAC-sealed thread-state frame (`TSPAC_IOC_AUTH_RESTORE`):
    /// - Traps with `srop_guard_traps += 1` and `Err(Errno::Eperm)` if:
    ///   1. `frame_handle` is already in the consumed `SIGRETURN_UC` tombstone ring (one-shot replay!),
    ///   2. `frame_handle` is unknown / forged,
    ///   3. `rec.owner_pid != caller_pid && caller_euid != 0` (cross-process theft!),
    ///   4. `rec.user_rip != verify_rip` (SROP `RIP` pivot!),
    ///   5. `rec.user_rsp != verify_rsp` (SROP stack pivot!), or
    ///   6. Constant-time `SipHash-2-4` `verify_pac_tag` verification fails.
    /// - Otherwise increments `frames_restored`, retires `THSTATE_CTX_SIGRETURN_UC` (`1`) frames
    ///   into the bounded 64-entry consumed-sigframe tombstone ring (leaving
    ///   `THSTATE_CTX_MACH_SET_STATE` (`2`) active and reusable), and returns `Ok(current_traps)`.
    pub fn auth_restore_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        frame_handle: u64,
        verify_rip: u64,
        verify_rsp: u64,
        verify_pac_tag: u64,
    ) -> BsdResult<u32> {
        let verified = {
            let mut tbl = self.table.write();
            if tbl
                .consumed_ring
                .iter()
                .any(|t| t.frame_handle == frame_handle)
            {
                false
            } else if let Some(idx) = tbl
                .active_frames
                .iter()
                .position(|f| f.frame_handle == frame_handle)
            {
                let rec = tbl.active_frames[idx];
                if rec.consumed || (rec.owner_pid != caller_pid && caller_euid != 0) {
                    false
                } else {
                    let expected_tag = siphash24_thread_state_pac_tag(
                        tbl.boot_k0,
                        tbl.boot_k1,
                        rec.owner_pid,
                        rec.tid,
                        rec.ctx_flavor,
                        rec.frame_handle,
                        verify_rip,
                        verify_rsp,
                        rec.user_rflags,
                    );
                    let ok = constant_time_thread_state_match(
                        rec.user_rip,
                        verify_rip,
                        rec.user_rsp,
                        verify_rsp,
                        rec.pac_tag,
                        verify_pac_tag,
                        expected_tag,
                    );
                    if ok {
                        if rec.ctx_flavor == THSTATE_CTX_SIGRETURN_UC {
                            let mut tombstone = tbl.active_frames.remove(idx);
                            tombstone.restore_count = tombstone.restore_count.saturating_add(1);
                            tombstone.consumed = true;
                            if tbl.consumed_ring.len() >= TSPAC_TOMBSTONE_RING_CAP {
                                tbl.consumed_ring.remove(0);
                            }
                            tbl.consumed_ring.push(tombstone);
                        } else {
                            tbl.active_frames[idx].restore_count =
                                tbl.active_frames[idx].restore_count.saturating_add(1);
                        }
                    }
                    ok
                }
            } else {
                false
            }
        };

        if !verified {
            self.srop_guard_traps.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        self.frames_restored.fetch_add(1, Ordering::Relaxed);
        Ok(self.srop_guard_traps_count() as u32)
    }
}

trait PidItemCount {
    fn active_pid_item_count(&self) -> usize;
}

struct ActivePidRwLock<T: PidItemCount> {
    lock: IrqRwLock<T>,
    active_pid_items: core::sync::atomic::AtomicUsize,
}

impl<T: PidItemCount> ActivePidRwLock<T> {
    const fn new(inner: T) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: core::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(core::sync::atomic::Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, T> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> ActivePidWriteGuard<'_, T> {
        ActivePidWriteGuard {
            guard: self.lock.write(),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct ActivePidWriteGuard<'a, T: PidItemCount> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, T>,
    active_pid_items: &'a core::sync::atomic::AtomicUsize,
}

impl<T: PidItemCount> core::ops::Deref for ActivePidWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T: PidItemCount> core::ops::DerefMut for ActivePidWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T: PidItemCount> Drop for ActivePidWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        let count = self.guard.active_pid_item_count();
        self.active_pid_items
            .store(count, core::sync::atomic::Ordering::Release);
    }
}

impl PidItemCount for PacThreadStateTable {
    #[inline]
    fn active_pid_item_count(&self) -> usize {
        self.active_frames.iter().filter(|r| r.owner_pid != 0).count() + self.consumed_ring.iter().filter(|r| r.owner_pid != 0).count()
    }
}
