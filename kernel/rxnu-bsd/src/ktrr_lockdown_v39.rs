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

pub use crate::ktrr_lockdown_v39_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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
pub struct KtrrLockdownV39Subsystem {
    table: IrqRwLock<KtrrLockdownTable>,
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
            table: IrqRwLock::new(KtrrLockdownTable::new()),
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

    /// Executes `KTRR_IOC_REGISTER_ANCHOR` (`REGISTER_ROZONE_ANCHOR` or `FREEZE_KTRR_LOCKDOWN`):
    /// - Validates `caller_pid != 0` and `op` in `1..=2` (`Err(Errno::Einval)`).
    /// - If `caller_pid`'s `KTRR` lockdown domain is already frozen, ANY `REGISTER_ROZONE_ANCHOR (1)`
    ///   or repeated `FREEZE_KTRR_LOCKDOWN (2)` increments `ktrr_violation_traps` and returns `Err(Errno::Eperm)`.
    /// - `REGISTER_ROZONE_ANCHOR (1)`: validates `anchor_class` in `1..=4`, 4 KiB page-aligned
    ///   `anchor_base >= KERNEL_HIGH_HALF_MIN`, 4 KiB page-aligned `anchor_len` in `4096..=67_108_864`,
    ///   and `anchor_digest != 0` (`Einval`); enforces `KTRR_MAX_ANCHORS` (`32`) capacity (`Enomem`);
    ///   allocates `anchor_handle = 0x4B54_0039_0000_0000 | seq` and keyed `SipHash-2-4` `seal_mac`.
    /// - `FREEZE_KTRR_LOCKDOWN (2)`: requires `caller_euid == 0` (else increments `ktrr_violation_traps`
    ///   and returns `Err(Errno::Eperm)`), requires `>= 1` registered anchor for `caller_pid` (`Enoent`),
    ///   marks `caller_pid`'s `KTRR` domain irreversibly frozen, and returns `(count, domain_seal_mac)`.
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
    /// (`KTRR_IOC_ATTEST_INVARIANT`):
    /// - Validates `audit_op` in `1..=2` (`Err(Errno::Einval)`).
    /// - Looks up `anchor_handle`: if unknown, `(rec.owner_pid != caller_pid && caller_euid != 0)`,
    ///   constant-time `SipHash-2-4` `seal_mac` mismatch, `audit_op == KTRR_AUDIT_ATTEMPT_WRITE_MUTATION (2)`,
    ///   or constant-time `observed_digest != rec.anchor_digest` -> increments `ktrr_violation_traps`
    ///   and returns `Err(Errno::Eperm)`.
    /// - Otherwise increments `attestations_passed` and returns `Ok(current_violation_traps)`.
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

    /// Services VFS `/dev/ktrrseal` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_ktrrseal(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            KTRR_IOC_REGISTER_ANCHOR => KTRR_ANCHOR_WIRE_LEN,
            KTRR_IOC_ATTEST_INVARIANT => KTRR_ATTEST_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut raw) {
            Ok(_) => {
                Self::write_user(proc, ptr, &raw)?;
                Ok(0)
            }
            Err(Errno::Eperm) if cmd == KTRR_IOC_ATTEST_INVARIANT => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/ktrrseal` telemetry snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status();
        let bytes = status.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/ktrrseal`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/ktrrseal` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_KTRRSEAL_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.ktrr_lockdown_v39_summary` (`[1, 281]`) exact `v39.0.0` Bicentennial GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let (locked_anchors, lockdown_frozen) = {
            let tbl = self.table.read();
            (
                tbl.anchors.len(),
                u32::from(!tbl.lockdown_frozen_pids.is_empty()),
            )
        };
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} locked_anchors={} lockdown_frozen={} attestations_passed={} ktrr_violation_traps={}",
            RXNU_V39_RELEASE_TAG,
            RXNU_V39_MILESTONE_COUNT,
            RXNU_V39_VTD_DOMAINS,
            RXNU_V39_BSD_SYSCALLS,
            RXNU_V39_BSD_SYSCALLS,
            locked_anchors,
            lockdown_frozen,
            self.attestations_passed_count(),
            self.ktrr_violation_traps_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase40Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase40Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all locked `RoZone` anchors and clears per-PID `KTRR` lockdown freeze state owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.table.write();
        tbl.anchors.retain(|rec| rec.owner_pid != pid);
        tbl.lockdown_frozen_pids.retain(|&frozen_pid| frozen_pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, sequence counter, `RoZone` anchor table, freeze state, and counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = KTRR_DEFAULT_BOOT_K0;
            tbl.boot_k1 = KTRR_DEFAULT_BOOT_K1;
            tbl.next_seq = 0;
            tbl.anchors.clear();
            tbl.lockdown_frozen_pids.clear();
        }
        self.attestations_passed.store(0, Ordering::Relaxed);
        self.ktrr_violation_traps.store(0, Ordering::Relaxed);
    }

    /// Returns read-only snapshots of all currently locked `RoZone` anchors.
    pub fn snapshot_locked_anchors(&self) -> Vec<RoZoneAnchorSnapshot> {
        self.table
            .read()
            .anchors
            .iter()
            .copied()
            .map(RoZoneAnchorRecord::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn locked_anchors_count(&self) -> usize {
        self.table.read().anchors.len()
    }

    #[inline]
    pub fn is_lockdown_frozen(&self) -> bool {
        !self.table.read().lockdown_frozen_pids.is_empty()
    }

    #[inline]
    pub fn is_pid_lockdown_frozen(&self, pid: u32) -> bool {
        self.table.read().lockdown_frozen_pids.contains(&pid)
    }

    #[inline]
    pub fn frozen_pids_count(&self) -> usize {
        self.table.read().lockdown_frozen_pids.len()
    }

    #[inline]
    pub fn attestations_passed_count(&self) -> u64 {
        self.attestations_passed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn ktrr_violation_traps_count(&self) -> u64 {
        self.ktrr_violation_traps.load(Ordering::Relaxed)
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
