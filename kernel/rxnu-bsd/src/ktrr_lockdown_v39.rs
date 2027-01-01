#![forbid(unsafe_code)]

//! Bicentennial Phase XL Stage M200 (`v39.0.0` Bicentennial 200-Milestone &
//! 40-VT-d-Domain Full 7-Root-Port 8-Bus `Bus 0..=7` Major Architecture GA!) —
//! Darwin 24.2 `KTRR / RoZone` Post-Boot Immutable Kernel Security-Anchor
//! Lockdown & Cross-Subsystem Invariant Attestation (`/dev/ktrrseal`):
//! - Bounded `KTRR_MAX_ANCHORS` (`32`) `RoZone` Kernel Security-Anchor Table
//!   covering `SYSCALL_TABLE`, `MACF_POLICY_OPS`, `VTD_ROOT_PTR`, and
//!   `CRED_ROZONE` across 4 KiB page-aligned higher-half kernel virtual memory
//!   (`>= 0xFFFF_8000_0000_0000`) (`KTRR_IOC_REGISTER_ANCHOR`)
//! - Root-Only (`caller_euid == 0`) Irreversible Per-Session/PID `KTRR` Lockdown
//!   Freeze (`FREEZE_KTRR_LOCKDOWN`) trapping any post-freeze registration or
//!   repeated freeze (`ktrr_violation_traps += 1`, `Err(Errno::Eperm)`), with
//!   automatic `on_process_exit(pid)` domain cleanup for Ring-3 multi-session isolation
//! - Constant-Time `SipHash-2-4` Seal MAC Verification, Cross-Subsystem Digest
//!   Attestation, and Write-Mutation Trap Enforcement (`KTRR_IOC_ATTEST_INVARIANT`)
//! - Character Device `/dev/ktrrseal` (`ioctl`, `ioctl_dev_ktrrseal`, `read_at`,
//!   `poll_readiness`) and `sysctl [1, 281]` (`kern.ktrr_lockdown_v39_summary`).

#[path = "ktrr_lockdown_v39_ext.rs"]
mod ktrr_lockdown_v39_ext;

pub use crate::ktrr_lockdown_v39_consts::*;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/ktrrseal` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_KTRR_LOCKDOWN_V39: KtrrLockdownV39Subsystem = KtrrLockdownV39Subsystem::new();

/// Read-only diagnostic snapshot of a locked `KTRR / RoZone` kernel security anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoZoneAnchorSnapshot {
    pub owner_pid: u32,
    pub anchor_class: u32,
    pub anchor_base: u64,
    pub anchor_len: u64,
    pub anchor_digest: u64,
    pub anchor_handle: u64,
    pub seal_mac: u64,
    pub attest_count: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RoZoneAnchorRecord {
    owner_pid: u32,
    anchor_class: u32,
    anchor_base: u64,
    anchor_len: u64,
    anchor_digest: u64,
    anchor_handle: u64,
    seal_mac: u64,
    attest_count: u64,
}

impl RoZoneAnchorRecord {
    #[inline]
    const fn to_snapshot(self) -> RoZoneAnchorSnapshot {
        RoZoneAnchorSnapshot {
            owner_pid: self.owner_pid,
            anchor_class: self.anchor_class,
            anchor_base: self.anchor_base,
            anchor_len: self.anchor_len,
            anchor_digest: self.anchor_digest,
            anchor_handle: self.anchor_handle,
            seal_mac: self.seal_mac,
            attest_count: self.attest_count,
        }
    }
}

struct KtrrLockdownTable {
    boot_k0: u64,
    boot_k1: u64,
    next_seq: u64,
    anchors: Vec<RoZoneAnchorRecord>,
    lockdown_frozen_pids: Vec<u32>,
}

impl KtrrLockdownTable {
    const fn new() -> Self {
        Self {
            boot_k0: KTRR_DEFAULT_BOOT_K0,
            boot_k1: KTRR_DEFAULT_BOOT_K1,
            next_seq: 0,
            anchors: Vec::new(),
            lockdown_frozen_pids: Vec::new(),
        }
    }
}

/// Kernel-wide Stage M200 (`v39.0.0` Bicentennial Major GA) Darwin 24.2
/// `KTRR / RoZone` Post-Boot Immutable Kernel Security-Anchor Lockdown &
/// Cross-Subsystem Invariant Attestation Subsystem (`/dev/ktrrseal`).

struct ActiveTrackedLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: IrqRwWriteGuard<'a, T>,
    active_pid_items: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active_pid_items
            .store((self.count_fn)(&self.guard), Ordering::Release);
    }
}

impl<T> ActiveTrackedLock<T> {
    #[inline]
    const fn new(inner: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: self.inner.write(),
            active_pid_items: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

#[inline]
fn count_active_pid_items(tbl: &KtrrLockdownTable) -> usize {
    tbl.anchors.len() + tbl.lockdown_frozen_pids.len()
}

pub struct KtrrLockdownV39Subsystem {
    table: ActiveTrackedLock<KtrrLockdownTable>,
    attestations_passed: AtomicU64,
    ktrr_violation_traps: AtomicU64,
}

impl Default for KtrrLockdownV39Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl KtrrLockdownV39Subsystem {
    /// Const-constructible `KtrrLockdownV39Subsystem` with per-boot SipHash-2-4 secret keys,
    /// empty `RoZone` anchor table, unfrozen session set, and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: ActiveTrackedLock::new(KtrrLockdownTable::new(), count_active_pid_items),
            attestations_passed: AtomicU64::new(0),
            ktrr_violation_traps: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/ktrrseal` in-memory wire `ioctl` commands on behalf of `(caller_pid, caller_euid)`:
    /// - `KTRR_IOC_REGISTER_ANCHOR` (`0xC030_4B01`, `48` bytes)
    /// - `KTRR_IOC_ATTEST_INVARIANT` (`0xC028_4B02`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            KTRR_IOC_REGISTER_ANCHOR => {
                let mut wire = KtrrAnchorLockWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (out_handle, out_mac) = self.register_or_freeze_raw(
                    caller_pid,
                    caller_euid,
                    wire.op,
                    wire.anchor_class,
                    wire.anchor_base,
                    wire.anchor_len,
                    wire.anchor_digest,
                )?;
                wire.out_anchor_handle = out_handle;
                wire.out_ktrr_seal_mac = out_mac;
                wire.encode_into(arg_buf);
                Ok(KTRR_ANCHOR_WIRE_LEN)
            }
            KTRR_IOC_ATTEST_INVARIANT => {
                let mut wire = KtrrAttestMutationWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.attest_invariant_raw(
                    caller_pid,
                    caller_euid,
                    wire.audit_op,
                    wire.anchor_handle,
                    wire.seal_mac,
                    wire.observed_digest,
                ) {
                    Ok(traps) => {
                        wire.out_intact = 1;
                        wire.out_violation_traps = traps;
                        wire.encode_into(arg_buf);
                        Ok(KTRR_ATTEST_WIRE_LEN)
                    }
                    Err(Errno::Eperm) => {
                        wire.out_intact = 0;
                        wire.out_violation_traps = self.ktrr_violation_traps_count() as u32;
                        wire.encode_into(arg_buf);
                        Err(Errno::Eperm)
                    }
                    Err(err) => Err(err),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Executes `KTRR_IOC_REGISTER_ANCHOR` (`REGISTER_ROZONE_ANCHOR` or `FREEZE_KTRR_LOCKDOWN`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_or_freeze_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        op: u32,
        anchor_class: u32,
        anchor_base: u64,
        anchor_len: u64,
        anchor_digest: u64,
    ) -> BsdResult<(u64, u64)> {
        if caller_pid == 0 || !is_valid_ktrr_op(op) {
            return Err(Errno::Einval);
        }

        let mut tbl = self.table.write();
        if tbl.lockdown_frozen_pids.contains(&caller_pid) {
            drop(tbl);
            self.ktrr_violation_traps.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        match op {
            KTRR_OP_REGISTER_ROZONE_ANCHOR => {
                if !is_valid_anchor_class(anchor_class)
                    || !is_valid_rozone_anchor_range(anchor_base, anchor_len)
                    || anchor_digest == 0
                {
                    return Err(Errno::Einval);
                }
                if tbl.anchors.len() >= KTRR_MAX_ANCHORS {
                    return Err(Errno::Enomem);
                }
                tbl.next_seq = tbl.next_seq.wrapping_add(1).max(1);
                let seq = tbl.next_seq;
                let handle = synthesize_ktrr_anchor_handle(seq);
                let mac = siphash24_ktrr_seal_mac(
                    tbl.boot_k0,
                    tbl.boot_k1,
                    caller_pid,
                    handle,
                    anchor_class,
                    anchor_base,
                    anchor_len,
                    anchor_digest,
                );
                tbl.anchors.push(RoZoneAnchorRecord {
                    owner_pid: caller_pid,
                    anchor_class,
                    anchor_base,
                    anchor_len,
                    anchor_digest,
                    anchor_handle: handle,
                    seal_mac: mac,
                    attest_count: 0,
                });
                Ok((handle, mac))
            }
            KTRR_OP_FREEZE_KTRR_LOCKDOWN => {
                if caller_euid != 0 {
                    drop(tbl);
                    self.ktrr_violation_traps.fetch_add(1, Ordering::Relaxed);
                    return Err(Errno::Eperm);
                }
                let mut count = 0u64;
                let mut acc = 0u64;
                for rec in &tbl.anchors {
                    if rec.owner_pid == caller_pid {
                        count += 1;
                        acc = acc.rotate_left(13) ^ rec.seal_mac ^ rec.anchor_digest;
                    }
                }
                if count == 0 {
                    return Err(Errno::Enoent);
                }
                tbl.lockdown_frozen_pids.push(caller_pid);
                let freeze_mac =
                    siphash24_ktrr_freeze_mac(tbl.boot_k0, tbl.boot_k1, caller_pid, count, acc);
                Ok((count, freeze_mac))
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Convenience helper for `KTRR_OP_REGISTER_ROZONE_ANCHOR (1)`.
    #[inline]
    pub fn register_anchor_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        anchor_class: u32,
        anchor_base: u64,
        anchor_len: u64,
        anchor_digest: u64,
    ) -> BsdResult<(u64, u64)> {
        self.register_or_freeze_raw(
            caller_pid,
            caller_euid,
            KTRR_OP_REGISTER_ROZONE_ANCHOR,
            anchor_class,
            anchor_base,
            anchor_len,
            anchor_digest,
        )
    }

    /// Convenience helper for `KTRR_OP_FREEZE_KTRR_LOCKDOWN (2)`.
    #[inline]
    pub fn freeze_lockdown_raw(&self, caller_pid: u32, caller_euid: u32) -> BsdResult<(u64, u64)> {
        self.register_or_freeze_raw(
            caller_pid,
            caller_euid,
            KTRR_OP_FREEZE_KTRR_LOCKDOWN,
            0,
            0,
            0,
            0,
        )
    }

    /// Attests a locked `KTRR / RoZone` security anchor or traps unauthorized mutations
    /// (`KTRR_IOC_ATTEST_INVARIANT`).
    pub fn attest_invariant_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        audit_op: u32,
        anchor_handle: u64,
        seal_mac: u64,
        observed_digest: u64,
    ) -> BsdResult<u32> {
        if !is_valid_audit_op(audit_op) {
            return Err(Errno::Einval);
        }

        let intact = {
            let mut tbl = self.table.write();
            if let Some(idx) = tbl
                .anchors
                .iter()
                .position(|r| r.anchor_handle == anchor_handle)
            {
                let rec = tbl.anchors[idx];
                let expected_mac = siphash24_ktrr_seal_mac(
                    tbl.boot_k0,
                    tbl.boot_k1,
                    rec.owner_pid,
                    rec.anchor_handle,
                    rec.anchor_class,
                    rec.anchor_base,
                    rec.anchor_len,
                    rec.anchor_digest,
                );
                let owner_ok = rec.owner_pid == caller_pid || caller_euid == 0;
                let mac_ok = constant_time_seal_mac_match(rec.seal_mac, seal_mac, expected_mac);
                let op_ok = audit_op == KTRR_AUDIT_ATTEST_INTACT;
                let digest_ok = constant_time_u64_eq(observed_digest, rec.anchor_digest);
                if owner_ok && mac_ok && op_ok && digest_ok {
                    tbl.anchors[idx].attest_count = tbl.anchors[idx].attest_count.saturating_add(1);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };

        if !intact {
            self.ktrr_violation_traps.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        self.attestations_passed.fetch_add(1, Ordering::Relaxed);
        Ok(self.ktrr_violation_traps_count() as u32)
    }

    /// Simulates an in-kernel `seal_mac` corruption on an active `RoZone` anchor for
    /// deterministic SipHash-2-4 MAC tamper auditing; returns `true` if found and updated.
    pub fn corrupt_live_seal_mac_for_audit(&self, anchor_handle: u64, forged_mac: u64) -> bool {
        let mut tbl = self.table.write();
        if let Some(slot) = tbl
            .anchors
            .iter_mut()
            .find(|r| r.anchor_handle == anchor_handle)
        {
            slot.seal_mac = forged_mac;
            true
        } else {
            false
        }
    }
}
