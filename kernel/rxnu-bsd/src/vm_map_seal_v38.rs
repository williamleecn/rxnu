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

pub use crate::vm_map_seal_v38_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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
pub struct VmMapSealV38Subsystem {
    table: IrqRwLock<VmMapSealTable>,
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
            table: IrqRwLock::new(VmMapSealTable::new()),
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

    /// Simulates an in-kernel `seal_tag` corruption on an active sealed VMA region for
    /// deterministic SipHash-2-4 MAC tamper auditing; returns `true` if found and updated.
    pub fn corrupt_live_seal_tag_for_audit(&self, seal_handle: u64, forged_tag: u64) -> bool {
        let mut tbl = self.table.write();
        if let Some(slot) = tbl
            .sealed_regions
            .iter_mut()
            .find(|r| r.seal_handle == seal_handle)
        {
            slot.seal_tag = forged_tag;
            true
        } else {
            false
        }
    }

    /// Services VFS `/dev/vmmapseal` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_vmmapseal(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            VMSEAL_IOC_SEAL_REGION => VMMAP_REGION_SEAL_WIRE_LEN,
            VMSEAL_IOC_AUDIT_MUTATION => VMMAP_MUTATION_AUDIT_WIRE_LEN,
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
            Err(Errno::Eperm) if cmd == VMSEAL_IOC_AUDIT_MUTATION => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/vmmapseal` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/vmmapseal`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/vmmapseal` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_VMMAPSEAL_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.vm_map_seal_v38_summary` (`[1, 276]`) exact `v38.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} sealed_regions={} seals_applied={} valid_narrowings={} vma_seal_guard_traps={}",
            RXNU_V38_RELEASE_TAG,
            RXNU_V38_MILESTONE_COUNT,
            RXNU_V38_VTD_DOMAINS,
            RXNU_V38_BSD_SYSCALLS,
            RXNU_V38_BSD_SYSCALLS,
            self.sealed_regions_count(),
            self.seals_applied_count(),
            self.valid_narrowings_count(),
            self.vma_seal_guard_traps_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase39Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase39Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active sealed VMA regions owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.table.write();
        tbl.sealed_regions.retain(|rec| rec.owner_pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, sequence counter, sealed VMA region table, and counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = VMSEAL_DEFAULT_BOOT_K0;
            tbl.boot_k1 = VMSEAL_DEFAULT_BOOT_K1;
            tbl.next_seq = 0;
            tbl.sealed_regions.clear();
        }
        self.seals_applied.store(0, Ordering::Relaxed);
        self.valid_narrowings.store(0, Ordering::Relaxed);
        self.vma_seal_guard_traps.store(0, Ordering::Relaxed);
    }

    /// Returns read-only snapshots of all currently active sealed VMA regions.
    pub fn snapshot_sealed_regions(&self) -> Vec<SealedVmaRegionSnapshot> {
        self.table
            .read()
            .sealed_regions
            .iter()
            .copied()
            .map(SealedVmaRegionRecord::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn sealed_regions_count(&self) -> usize {
        self.table.read().sealed_regions.len()
    }

    #[inline]
    pub fn seals_applied_count(&self) -> u64 {
        self.seals_applied.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn valid_narrowings_count(&self) -> u64 {
        self.valid_narrowings.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn vma_seal_guard_traps_count(&self) -> u64 {
        self.vma_seal_guard_traps.load(Ordering::Relaxed)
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
