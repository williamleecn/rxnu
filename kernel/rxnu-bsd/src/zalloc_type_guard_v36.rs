#![forbid(unsafe_code)]

//! Stage M185 (`v36.0.0` 185-Milestone & 37-VT-d-Domain Full 4-Root-Port 5-Bus
//! Major Architecture GA!) — Darwin 24.2 `zalloc` `zone_require` Type-Isolated
//! Kernel Zone Guard & `kalloc_type` Signature Anti-Confusion Trap (`/dev/zoneguard`):
//! - Bounded `ZGUARD_MAX_ELEMS` (`64`) Type-Isolated Kernel Zone Table across 4
//!   hardened Darwin zones (`KZONE_IPC_PORT`, `KZONE_TASK_CRED`,
//!   `KZONE_IOKIT_USERCLIENT`, `KZONE_SOCKET_PCB`) with deterministic synthetic
//!   high-half handles (`0xFFFF_8036_0000_0000 | (zone_id << 24) | seq`) and keyed
//!   `SipHash-2-4` authentication tags (`ZGUARD_IOC_ALLOC_FREE`)
//! - Bounded 64-Entry Quarantine Tombstone Ring trapping double-free and
//!   use-after-free (`quarantined == true`) alongside cross-zone confusion,
//!   `kalloc_type` signature mismatches, unknown pointers, and MAC tampering
//!   with `Err(Errno::Eperm)` + `type_confusion_traps` (`ZGUARD_IOC_ZONE_REQUIRE`)
//! - Character Device `/dev/zoneguard` (`ioctl`, `ioctl_dev_zoneguard`, `read_at`,
//!   `poll_readiness`), `on_process_exit`, and `sysctl [1, 266]`
//!   (`kern.zalloc_type_guard_v36_summary`).

pub use crate::zalloc_type_guard_v36_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/zoneguard` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_ZALLOC_TYPE_GUARD_V36: ZallocTypeGuardV36Subsystem =
    ZallocTypeGuardV36Subsystem::new();

/// Read-only diagnostic snapshot of a live or quarantined typed kernel zone element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypedZoneElemSnapshot {
    pub owner_pid: u32,
    pub zone_id: u32,
    pub type_signature: u64,
    pub elem_handle: u64,
    pub auth_tag: u64,
    pub epoch: u64,
    pub quarantined: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TypedZoneElemRecord {
    owner_pid: u32,
    zone_id: u32,
    type_signature: u64,
    elem_handle: u64,
    auth_tag: u64,
    epoch: u64,
    quarantined: bool,
}

impl TypedZoneElemRecord {
    #[inline]
    const fn to_snapshot(self) -> TypedZoneElemSnapshot {
        TypedZoneElemSnapshot {
            owner_pid: self.owner_pid,
            zone_id: self.zone_id,
            type_signature: self.type_signature,
            elem_handle: self.elem_handle,
            auth_tag: self.auth_tag,
            epoch: self.epoch,
            quarantined: self.quarantined,
        }
    }
}

struct ZallocZoneGuardTable {
    boot_k0: u64,
    boot_k1: u64,
    next_seq: u64,
    next_epoch: u64,
    live_elems: Vec<TypedZoneElemRecord>,
    quarantine_ring: Vec<TypedZoneElemRecord>,
}

impl ZallocZoneGuardTable {
    const fn new() -> Self {
        Self {
            boot_k0: ZGUARD_DEFAULT_BOOT_K0,
            boot_k1: ZGUARD_DEFAULT_BOOT_K1,
            next_seq: 0,
            next_epoch: 0,
            live_elems: Vec::new(),
            quarantine_ring: Vec::new(),
        }
    }
}

/// Kernel-wide Stage M185 (`v36.0.0` Major GA) Darwin 24.2 `zalloc` `zone_require`
/// Type-Isolated Kernel Zone Guard & `kalloc_type` Signature Anti-Confusion Trap (`/dev/zoneguard`).
pub struct ZallocTypeGuardV36Subsystem {
    table: IrqRwLock<ZallocZoneGuardTable>,
    typed_allocs: AtomicU64,
    zone_verifications: AtomicU64,
    type_confusion_traps: AtomicU64,
}

impl Default for ZallocTypeGuardV36Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl ZallocTypeGuardV36Subsystem {
    /// Const-constructible `ZallocTypeGuardV36Subsystem` with per-boot SipHash-2-4 secret keys,
    /// empty live zone table & quarantine tombstone ring, and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            table: IrqRwLock::new(ZallocZoneGuardTable::new()),
            typed_allocs: AtomicU64::new(0),
            zone_verifications: AtomicU64::new(0),
            type_confusion_traps: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/zoneguard` in-memory wire `ioctl` commands on behalf of `(caller_pid, caller_euid)`:
    /// - `ZGUARD_IOC_ALLOC_FREE` (`0xC028_5A01`, `40` bytes)
    /// - `ZGUARD_IOC_ZONE_REQUIRE` (`0xC020_5A02`, `32` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            ZGUARD_IOC_ALLOC_FREE => {
                let mut wire = ZallocTypedElemWire::decode(arg_buf).ok_or(Errno::Einval)?;
                if !is_valid_kzone_id(wire.zone_id) {
                    return Err(Errno::Einval);
                }
                match wire.op {
                    ZGUARD_OP_ALLOC_TYPED => {
                        let (elem_handle, auth_tag) = self.alloc_typed_raw(
                            caller_pid,
                            wire.zone_id,
                            wire.type_signature,
                        )?;
                        wire.out_elem_handle = elem_handle;
                        wire.out_auth_tag = auth_tag;
                        wire.encode_into(arg_buf);
                        Ok(ZALLOC_TYPED_ELEM_WIRE_LEN)
                    }
                    ZGUARD_OP_FREE_QUARANTINE => {
                        self.free_quarantine_raw(
                            caller_pid,
                            caller_euid,
                            wire.zone_id,
                            wire.elem_handle_in,
                        )?;
                        wire.out_elem_handle = wire.elem_handle_in;
                        wire.out_auth_tag = 0;
                        wire.encode_into(arg_buf);
                        Ok(ZALLOC_TYPED_ELEM_WIRE_LEN)
                    }
                    _ => Err(Errno::Einval),
                }
            }
            ZGUARD_IOC_ZONE_REQUIRE => {
                let mut wire = ZoneRequireVerifyWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.zone_require_raw(
                    wire.expected_zone_id,
                    wire.expected_type_sig,
                    wire.elem_handle,
                ) {
                    Ok(traps) => {
                        wire.out_verified_ok = 1;
                        wire.out_confusion_traps = traps;
                        wire.encode_into(arg_buf);
                        Ok(ZONE_REQUIRE_VERIFY_WIRE_LEN)
                    }
                    Err(Errno::Eperm) => {
                        wire.out_verified_ok = 0;
                        wire.out_confusion_traps = self.type_confusion_traps_count() as u32;
                        wire.encode_into(arg_buf);
                        Err(Errno::Eperm)
                    }
                    Err(err) => Err(err),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Allocates a type-isolated kernel zone element (`ZGUARD_OP_ALLOC_TYPED`):
    /// - Validates `caller_pid != 0`, `zone_id` in `1..=4`, and `type_signature != 0`
    ///   (`Err(Errno::Einval)` otherwise).
    /// - Enforces `ZGUARD_MAX_ELEMS` (`64`) live element capacity (`Err(Errno::Enomem)` when full).
    /// - Synthesizes deterministic high-half handle
    ///   `0xFFFF_8036_0000_0000 | ((zone_id as u64) << 24) | (seq as u64)`, computes keyed
    ///   `SipHash-2-4` `auth_tag` over `(boot_secret, zone_id, type_signature, elem_handle, epoch)`,
    ///   stores live record owned by `caller_pid`, increments `typed_allocs`, and returns
    ///   `Ok((elem_handle, auth_tag))`.
    pub fn alloc_typed_raw(
        &self,
        caller_pid: u32,
        zone_id: u32,
        type_signature: u64,
    ) -> BsdResult<(u64, u64)> {
        if caller_pid == 0 || !is_valid_kzone_id(zone_id) || type_signature == 0 {
            return Err(Errno::Einval);
        }

        let (elem_handle, auth_tag) = {
            let mut tbl = self.table.write();
            if tbl.live_elems.len() >= ZGUARD_MAX_ELEMS {
                return Err(Errno::Enomem);
            }
            tbl.next_seq = tbl.next_seq.wrapping_add(1).max(1);
            tbl.next_epoch = tbl.next_epoch.wrapping_add(1).max(1);
            let seq = tbl.next_seq;
            let epoch = tbl.next_epoch;
            let handle = synthesize_typed_elem_handle(zone_id, seq);
            let tag = siphash24_zone_elem_tag(
                tbl.boot_k0,
                tbl.boot_k1,
                zone_id,
                type_signature,
                handle,
                epoch,
            );
            tbl.live_elems.push(TypedZoneElemRecord {
                owner_pid: caller_pid,
                zone_id,
                type_signature,
                elem_handle: handle,
                auth_tag: tag,
                epoch,
                quarantined: false,
            });
            (handle, tag)
        };

        self.typed_allocs.fetch_add(1, Ordering::Relaxed);
        Ok((elem_handle, auth_tag))
    }

    /// Frees and quarantines an allocated typed zone element (`ZGUARD_OP_FREE_QUARANTINE`):
    /// - Validates `zone_id` in `1..=4` (`Err(Errno::Einval)` otherwise).
    /// - If `elem_handle_in` is already in the quarantine tombstone ring (`quarantined == true`),
    ///   increments `type_confusion_traps` (double-free / quarantine trap) and returns `Err(Errno::Eperm)`.
    /// - If `elem_handle_in` was never allocated (or evicted), returns `Err(Errno::Enoent)`.
    /// - Enforces `rec.owner_pid == caller_pid || caller_euid == 0` (`Err(Errno::Eperm)` otherwise).
    /// - If `rec.zone_id != zone_id` (cross-zone `zfree` mismatch), increments `type_confusion_traps`
    ///   and returns `Err(Errno::Eperm)`.
    /// - Marks record `quarantined = true` and inserts it into the bounded 64-entry quarantine
    ///   tombstone ring so subsequent `zone_require` calls catch use-after-free (`UAF`).
    pub fn free_quarantine_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        zone_id: u32,
        elem_handle_in: u64,
    ) -> BsdResult<()> {
        if !is_valid_kzone_id(zone_id) {
            return Err(Errno::Einval);
        }

        let mut tbl = self.table.write();
        if tbl
            .quarantine_ring
            .iter()
            .any(|q| q.elem_handle == elem_handle_in)
        {
            drop(tbl);
            self.type_confusion_traps.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let Some(live_idx) = tbl
            .live_elems
            .iter()
            .position(|e| e.elem_handle == elem_handle_in)
        else {
            return Err(Errno::Enoent);
        };

        let rec = tbl.live_elems[live_idx];
        if rec.owner_pid != caller_pid && caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if rec.zone_id != zone_id {
            drop(tbl);
            self.type_confusion_traps.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let mut tombstone = tbl.live_elems.remove(live_idx);
        tombstone.quarantined = true;
        if tbl.quarantine_ring.len() >= ZGUARD_QUARANTINE_RING_CAP {
            tbl.quarantine_ring.remove(0);
        }
        tbl.quarantine_ring.push(tombstone);
        Ok(())
    }

    /// Performs Darwin 24.2 `zone_require` + `kalloc_type` signature & `SipHash-2-4` integrity
    /// verification (`ZGUARD_IOC_ZONE_REQUIRE`):
    /// - Validates `expected_zone_id` in `1..=4` and `expected_type_sig != 0` (`Err(Errno::Einval)`).
    /// - Traps with `type_confusion_traps += 1` and `Err(Errno::Eperm)` if:
    ///   1. `elem_handle` is unknown,
    ///   2. `elem_handle` is quarantined (`quarantined == true`, use-after-free!),
    ///   3. `rec.zone_id != expected_zone_id` (cross-zone type confusion!),
    ///   4. `rec.type_signature != expected_type_sig` (`kalloc_type` signature mismatch!), or
    ///   5. Keyed `SipHash-2-4` authentication tag verification fails.
    /// - Otherwise increments `zone_verifications` and returns `Ok(current_confusion_traps)`.
    pub fn zone_require_raw(
        &self,
        expected_zone_id: u32,
        expected_type_sig: u64,
        elem_handle: u64,
    ) -> BsdResult<u32> {
        if !is_valid_kzone_id(expected_zone_id) || expected_type_sig == 0 {
            return Err(Errno::Einval);
        }

        let verified = {
            let tbl = self.table.read();
            if tbl
                .quarantine_ring
                .iter()
                .any(|q| q.elem_handle == elem_handle)
            {
                false
            } else if let Some(rec) = tbl
                .live_elems
                .iter()
                .copied()
                .find(|e| e.elem_handle == elem_handle)
            {
                if rec.quarantined {
                    false
                } else {
                    let expected_tag = siphash24_zone_elem_tag(
                        tbl.boot_k0,
                        tbl.boot_k1,
                        expected_zone_id,
                        expected_type_sig,
                        rec.elem_handle,
                        rec.epoch,
                    );
                    constant_time_zone_elem_match(
                        rec.zone_id,
                        expected_zone_id,
                        rec.type_signature,
                        expected_type_sig,
                        rec.auth_tag,
                        expected_tag,
                    )
                }
            } else {
                false
            }
        };

        if !verified {
            self.type_confusion_traps.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        self.zone_verifications.fetch_add(1, Ordering::Relaxed);
        Ok(self.type_confusion_traps_count() as u32)
    }

    /// Simulates an in-kernel `auth_tag` corruption on a live element for deterministic
    /// MAC/PAC tamper-trap auditing; returns `true` if `elem_handle` was found and updated.
    pub fn corrupt_live_auth_tag_for_audit(&self, elem_handle: u64, forged_tag: u64) -> bool {
        let mut tbl = self.table.write();
        if let Some(slot) = tbl
            .live_elems
            .iter_mut()
            .find(|e| e.elem_handle == elem_handle)
        {
            slot.auth_tag = forged_tag;
            true
        } else {
            false
        }
    }

    /// Services VFS `/dev/zoneguard` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_zoneguard(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            ZGUARD_IOC_ALLOC_FREE => ZALLOC_TYPED_ELEM_WIRE_LEN,
            ZGUARD_IOC_ZONE_REQUIRE => ZONE_REQUIRE_VERIFY_WIRE_LEN,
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
            Err(Errno::Eperm) if cmd == ZGUARD_IOC_ZONE_REQUIRE => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/zoneguard` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/zoneguard`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/zoneguard` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_ZONEGUARD_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.zalloc_type_guard_v36_summary` (`[1, 266]`) exact `v36.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_elems={} typed_allocs={} zone_verifications={} type_confusion_traps={}",
            RXNU_V36_RELEASE_TAG,
            RXNU_V36_MILESTONE_COUNT,
            RXNU_V36_VTD_DOMAINS,
            RXNU_V36_BSD_SYSCALLS,
            RXNU_V36_BSD_SYSCALLS,
            self.active_elems_count(),
            self.typed_allocs_count(),
            self.zone_verifications_count(),
            self.type_confusion_traps_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase37Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase37Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all live typed zone elements and quarantine tombstones owned by exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.table.write();
        tbl.live_elems.retain(|rec| rec.owner_pid != pid);
        tbl.quarantine_ring.retain(|rec| rec.owner_pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, sequence/epoch counters, live & quarantined records,
    /// and all telemetry counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = ZGUARD_DEFAULT_BOOT_K0;
            tbl.boot_k1 = ZGUARD_DEFAULT_BOOT_K1;
            tbl.next_seq = 0;
            tbl.next_epoch = 0;
            tbl.live_elems.clear();
            tbl.quarantine_ring.clear();
        }
        self.typed_allocs.store(0, Ordering::Relaxed);
        self.zone_verifications.store(0, Ordering::Relaxed);
        self.type_confusion_traps.store(0, Ordering::Relaxed);
    }

    /// Returns snapshots of all currently active live typed zone elements.
    pub fn snapshot_live_elems(&self) -> Vec<TypedZoneElemSnapshot> {
        self.table
            .read()
            .live_elems
            .iter()
            .copied()
            .map(TypedZoneElemRecord::to_snapshot)
            .collect()
    }

    /// Returns snapshots of all quarantined tombstones currently in the bounded 64-entry ring.
    pub fn snapshot_quarantined_elems(&self) -> Vec<TypedZoneElemSnapshot> {
        self.table
            .read()
            .quarantine_ring
            .iter()
            .copied()
            .map(TypedZoneElemRecord::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_elems_count(&self) -> usize {
        self.table.read().live_elems.len()
    }

    #[inline]
    pub fn quarantined_elems_count(&self) -> usize {
        self.table.read().quarantine_ring.len()
    }

    #[inline]
    pub fn typed_allocs_count(&self) -> u64 {
        self.typed_allocs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn zone_verifications_count(&self) -> u64 {
        self.zone_verifications.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn type_confusion_traps_count(&self) -> u64 {
        self.type_confusion_traps.load(Ordering::Relaxed)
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
