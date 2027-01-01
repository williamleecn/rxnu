#![forbid(unsafe_code)]

//! Stage M195 (`v38.0.0` 195-Milestone & 39-VT-d-Domain 6-Root-Port 7-Bus Major
//! Architecture GA!) — Darwin 24.2 `VM_FLAGS_PERMANENT` / `mach_vm_protect`
//! Irreversible VMA Permission Seal & `PPL`-Style Downgrade-Only Guard
//! (`/dev/vmmapseal`):
//! - Bounded `VMSEAL_MAX_REGIONS` (`64`) Sealed VMA Region Table enforcing
//!   per-process VMA non-overlap (`Eexist`), 4 KiB page alignment, Ring-3 lower-half
//!   user canonical bounds (`<= 0x0000_8000_0000_0000`), and strict `W^X` admission
//!   (`VMSEAL_IOC_SEAL_REGION`)
//! - Constant-Time `SipHash-2-4` VMA Seal Authentication, `VM_FLAGS_PERMANENT`
//!   anti-unmap / anti-`MAP_FIXED` overwrite trap, `IMMUTABLE_PROT` lock, and
//!   `PPL`-style irreversible monotonic permission-lattice downgrade narrowing
//!   (`cur_max_prot` subset enforcement in `VMSEAL_IOC_AUDIT_MUTATION`)
//! - Character Device `/dev/vmmapseal` (`ioctl`, `ioctl_dev_vmmapseal`, `read_at`,
//!   `poll_readiness`), `on_process_exit`, and `sysctl [1, 276]`
//!   (`kern.vm_map_seal_v38_summary`).

#[path = "vm_map_seal_v38_p63.rs"]
mod vm_map_seal_v38_p63;

pub use crate::vm_map_seal_v38_consts::*;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/vmmapseal` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_VM_MAP_SEAL_V38: VmMapSealV38Subsystem = VmMapSealV38Subsystem::new();

/// Read-only diagnostic snapshot of an active sealed VMA region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedVmaRegionSnapshot {
    pub owner_pid: u32,
    pub seal_flags: u32,
    pub init_prot: u32,
    pub cur_max_prot: u32,
    pub vma_base: u64,
    pub vma_len: u64,
    pub seal_handle: u64,
    pub seal_tag: u64,
    pub narrow_count: u64,
    pub last_audit_addr: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SealedVmaRegionRecord {
    owner_pid: u32,
    seal_flags: u32,
    init_prot: u32,
    cur_max_prot: u32,
    vma_base: u64,
    vma_len: u64,
    seal_handle: u64,
    seal_tag: u64,
    narrow_count: u64,
    last_audit_addr: u64,
}

impl SealedVmaRegionRecord {
    #[inline]
    const fn to_snapshot(self) -> SealedVmaRegionSnapshot {
        SealedVmaRegionSnapshot {
            owner_pid: self.owner_pid,
            seal_flags: self.seal_flags,
            init_prot: self.init_prot,
            cur_max_prot: self.cur_max_prot,
            vma_base: self.vma_base,
            vma_len: self.vma_len,
            seal_handle: self.seal_handle,
            seal_tag: self.seal_tag,
            narrow_count: self.narrow_count,
            last_audit_addr: self.last_audit_addr,
        }
    }
}

struct VmMapSealTable {
    boot_k0: u64,
    boot_k1: u64,
    next_seq: u64,
    sealed_regions: Vec<SealedVmaRegionRecord>,
}

impl VmMapSealTable {
    const fn new() -> Self {
        Self {
            boot_k0: VMSEAL_DEFAULT_BOOT_K0,
            boot_k1: VMSEAL_DEFAULT_BOOT_K1,
            next_seq: 0,
            sealed_regions: Vec::new(),
        }
    }
}

/// Kernel-wide Stage M195 (`v38.0.0` Major GA) Darwin 24.2 `VM_FLAGS_PERMANENT` /
/// `mach_vm_protect` Irreversible VMA Permission Seal & `PPL`-Style Downgrade-Only
/// Guard (`/dev/vmmapseal`).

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
fn count_active_pid_items(tbl: &VmMapSealTable) -> usize {
    tbl.sealed_regions.len()
}

pub struct VmMapSealV38Subsystem {
    table: ActiveTrackedLock<VmMapSealTable>,
    seals_applied: AtomicU64,
    valid_narrowings: AtomicU64,
    vma_seal_guard_traps: AtomicU64,
}

impl Default for VmMapSealV38Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl VmMapSealV38Subsystem {
    /// Const-constructible `VmMapSealV38Subsystem` with per-boot SipHash-2-4 secret keys,
    /// empty sealed VMA region table, and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: ActiveTrackedLock::new(VmMapSealTable::new(), count_active_pid_items),
            seals_applied: AtomicU64::new(0),
            valid_narrowings: AtomicU64::new(0),
            vma_seal_guard_traps: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/vmmapseal` in-memory wire `ioctl` commands on behalf of `(caller_pid, caller_euid)`:
    /// - `VMSEAL_IOC_SEAL_REGION` (`0xC030_5601`, `48` bytes)
    /// - `VMSEAL_IOC_AUDIT_MUTATION` (`0xC028_5602`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            VMSEAL_IOC_SEAL_REGION => {
                let mut wire = VmMapRegionSealWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (seal_handle, seal_tag, sealed_regions) = self.seal_region_raw(
                    caller_pid,
                    wire.seal_flags,
                    wire.init_prot,
                    wire.vma_base,
                    wire.vma_len,
                )?;
                wire.out_seal_handle = seal_handle;
                wire.out_seal_tag = seal_tag;
                wire.out_sealed_regions = sealed_regions;
                wire.encode_into(arg_buf);
                Ok(VMMAP_REGION_SEAL_WIRE_LEN)
            }
            VMSEAL_IOC_AUDIT_MUTATION => {
                let mut wire = VmMapMutationAuditWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.audit_mutation_raw(
                    caller_pid,
                    caller_euid,
                    wire.mutation_op,
                    wire.new_prot,
                    wire.seal_handle,
                    wire.seal_tag,
                    wire.target_addr,
                ) {
                    Ok(traps) => {
                        wire.out_allowed = 1;
                        wire.out_seal_traps = traps;
                        wire.encode_into(arg_buf);
                        Ok(VMMAP_MUTATION_AUDIT_WIRE_LEN)
                    }
                    Err(Errno::Eperm) => {
                        wire.out_allowed = 0;
                        wire.out_seal_traps = self.vma_seal_guard_traps_count() as u32;
                        wire.encode_into(arg_buf);
                        Err(Errno::Eperm)
                    }
                    Err(err) => Err(err),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Validates, seals, and authenticates a user VMA region (`VMSEAL_IOC_SEAL_REGION`):
    /// - Validates `caller_pid != 0`, `seal_flags` in `0x01..=0x0F`, `init_prot` in `0..=7`,
    ///   4 KiB page-aligned `vma_base >= 0x1000` & `vma_len >= 0x1000`, and
    ///   `vma_base.checked_add(vma_len) <= USER_VMA_UPPER_LIMIT` (`Err(Errno::Einval)`).
    /// - Rejects `W+X` (`(init_prot & VMSEAL_PROT_WX_MASK) == VMSEAL_PROT_WX_MASK`),
    ///   incrementing `vma_seal_guard_traps` and returning `Err(Errno::Eperm)`.
    /// - Rejects overlapping VMA seals within `caller_pid` (`Err(Errno::Eexist)`).
    /// - Enforces `VMSEAL_MAX_REGIONS` (`64`) capacity (`Err(Errno::Enomem)`).
    /// - Allocates `seal_handle = 0x564D_0038_0000_0000 | seq`, computes keyed `SipHash-2-4`
    ///   `seal_tag`, stores `cur_max_prot = init_prot`, increments `seals_applied`, and
    ///   returns `Ok((seal_handle, seal_tag, sealed_regions_count))`.
    pub fn seal_region_raw(
        &self,
        caller_pid: u32,
        seal_flags: u32,
        init_prot: u32,
        vma_base: u64,
        vma_len: u64,
    ) -> BsdResult<(u64, u64, u32)> {
        if caller_pid == 0
            || !is_valid_seal_flags(seal_flags)
            || !is_valid_vmseal_prot(init_prot)
            || !is_valid_user_vma_range(vma_base, vma_len)
        {
            return Err(Errno::Einval);
        }
        if is_wx_prot(init_prot) {
            self.vma_seal_guard_traps.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let (seal_handle, seal_tag, active_count) = {
            let mut tbl = self.table.write();
            if tbl.sealed_regions.iter().any(|rec| {
                rec.owner_pid == caller_pid
                    && vma_ranges_overlap(rec.vma_base, rec.vma_len, vma_base, vma_len)
            }) {
                return Err(Errno::Eexist);
            }
            if tbl.sealed_regions.len() >= VMSEAL_MAX_REGIONS {
                return Err(Errno::Enomem);
            }
            tbl.next_seq = tbl.next_seq.wrapping_add(1).max(1);
            let seq = tbl.next_seq;
            let handle = synthesize_vma_seal_handle(seq);
            let tag = siphash24_vma_seal_tag(
                tbl.boot_k0,
                tbl.boot_k1,
                caller_pid,
                handle,
                vma_base,
                vma_len,
                seal_flags,
            );
            tbl.sealed_regions.push(SealedVmaRegionRecord {
                owner_pid: caller_pid,
                seal_flags,
                init_prot,
                cur_max_prot: init_prot,
                vma_base,
                vma_len,
                seal_handle: handle,
                seal_tag: tag,
                narrow_count: 0,
                last_audit_addr: vma_base,
            });
            (handle, tag, tbl.sealed_regions.len() as u32)
        };

        self.seals_applied.fetch_add(1, Ordering::Relaxed);
        Ok((seal_handle, seal_tag, active_count))
    }

    /// Audits and enforces irreversible VMA seal policies (`VMSEAL_IOC_AUDIT_MUTATION`):
    /// - Validates `mutation_op` in `1..=3` and `(new_prot & !0x07) == 0` (`Err(Errno::Einval)`).
    /// - Verifies `seal_handle` existence, `rec.owner_pid == caller_pid || caller_euid == 0`,
    ///   and constant-time `SipHash-2-4` `seal_tag` authenticity; traps with
    ///   `vma_seal_guard_traps += 1` and `Err(Errno::Eperm)` on any failure.
    /// - `VMSEAL_OP_UNMAP_DEALLOCATE (2)`: traps (`Eperm`) if `VMSEAL_FLAG_PERMANENT_MAPPING` is set;
    ///   otherwise removes the sealed VMA region.
    /// - `VMSEAL_OP_MMAP_FIXED_OVERWRITE (3)`: traps (`Eperm`) if `VMSEAL_FLAG_NO_OVERWRITE_REMAP`
    ///   or `VMSEAL_FLAG_PERMANENT_MAPPING` is set.
    /// - `VMSEAL_OP_PROTECT_CHANGE (1)`: traps (`Eperm`) if `W+X`, if `VMSEAL_FLAG_IMMUTABLE_PROT`
    ///   and `new_prot != rec.cur_max_prot`, or if `(new_prot & !rec.cur_max_prot) != 0`
    ///   (escalating beyond irreversibly narrowed `cur_max_prot`); otherwise irreversibly
    ///   narrows `rec.cur_max_prot = new_prot` and increments `valid_narrowings`.
    #[allow(clippy::too_many_arguments)]
    pub fn audit_mutation_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        mutation_op: u32,
        new_prot: u32,
        seal_handle: u64,
        seal_tag: u64,
        target_addr: u64,
    ) -> BsdResult<u32> {
        if !is_valid_mutation_op(mutation_op) || !is_valid_vmseal_prot(new_prot) {
            return Err(Errno::Einval);
        }

        let mut narrowed = false;
        let allowed = {
            let mut tbl = self.table.write();
            if let Some(idx) = tbl
                .sealed_regions
                .iter()
                .position(|r| r.seal_handle == seal_handle)
            {
                let rec = tbl.sealed_regions[idx];
                if rec.owner_pid != caller_pid && caller_euid != 0 {
                    false
                } else {
                    let expected_tag = siphash24_vma_seal_tag(
                        tbl.boot_k0,
                        tbl.boot_k1,
                        rec.owner_pid,
                        rec.seal_handle,
                        rec.vma_base,
                        rec.vma_len,
                        rec.seal_flags,
                    );
                    if !constant_time_seal_tag_match(rec.seal_tag, seal_tag, expected_tag) {
                        false
                    } else {
                        match mutation_op {
                            VMSEAL_OP_UNMAP_DEALLOCATE => {
                                if (rec.seal_flags & VMSEAL_FLAG_PERMANENT_MAPPING) != 0 {
                                    false
                                } else {
                                    tbl.sealed_regions.remove(idx);
                                    true
                                }
                            }
                            VMSEAL_OP_MMAP_FIXED_OVERWRITE => {
                                if (rec.seal_flags & VMSEAL_FLAG_NO_OVERWRITE_REMAP) != 0
                                    || (rec.seal_flags & VMSEAL_FLAG_PERMANENT_MAPPING) != 0
                                {
                                    false
                                } else {
                                    tbl.sealed_regions[idx].last_audit_addr = target_addr;
                                    true
                                }
                            }
                            VMSEAL_OP_PROTECT_CHANGE => {
                                let immutable_violation =
                                    (rec.seal_flags & VMSEAL_FLAG_IMMUTABLE_PROT) != 0
                                        && new_prot != rec.cur_max_prot;
                                let lattice_escalation = (new_prot & !rec.cur_max_prot) != 0;
                                if is_wx_prot(new_prot) || immutable_violation || lattice_escalation
                                {
                                    false
                                } else {
                                    tbl.sealed_regions[idx].cur_max_prot = new_prot;
                                    tbl.sealed_regions[idx].narrow_count =
                                        tbl.sealed_regions[idx].narrow_count.saturating_add(1);
                                    tbl.sealed_regions[idx].last_audit_addr = target_addr;
                                    narrowed = true;
                                    true
                                }
                            }
                            _ => false,
                        }
                    }
                }
            } else {
                false
            }
        };

        if !allowed {
            self.vma_seal_guard_traps.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if narrowed {
            self.valid_narrowings.fetch_add(1, Ordering::Relaxed);
        }
        Ok(self.vma_seal_guard_traps_count() as u32)
    }
}
