#![forbid(unsafe_code)]

//! Stage M135 (`v26.0.0` Major Architecture GA — 135th Milestone & 27 Intel VT-d IOMMU Domains!)
//! — Apple `Hypervisor.framework` `/dev/hv` Paravirtualization Security Sandbox:
//! - Per-PID isolated guest VM Extended Page Table (`EPT`) GPA-to-HVA ledger (`48-bit` GPA limit)
//! - Framekernel W^X guest EPT guard (`HV_MEMORY_WRITE | HV_MEMORY_EXEC` -> `Err(Errno::Eacces)`)
//! - Whitelisted x86_64 vCPU/VMCS state machine (`<= 8` vCPUs/VM, `reg_id <= 31`)
//! - `HV_CAPABILITY_*` queries, `/dev/hv` character device `ioctl` dispatch, and
//!   `sysctl [1, 216]` (`kern.hypervisor_hv_v26_summary`).

pub use crate::hypervisor_hv_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/hv` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_HYPERVISOR_HV: HypervisorHvSubsystem = HypervisorHvSubsystem::new();

/// Maps a Darwin BSD `Errno` onto its corresponding Apple `Hypervisor/hv_error.h` `hv_return_t`.
#[inline]
pub const fn hv_return_from_errno(err: Errno) -> i32 {
    match err {
        Errno::Ebusy => HV_BUSY,
        Errno::Einval | Errno::Eexist | Errno::Efault => HV_BAD_ARGUMENT,
        Errno::Enomem | Errno::Enospc => HV_NO_RESOURCES,
        Errno::Enodev | Errno::Enxio | Errno::Enoent => HV_NO_DEVICE,
        Errno::Enotsup | Errno::Enosys | Errno::Enotty => HV_UNSUPPORTED,
        _ => HV_ERROR,
    }
}

/// Validated non-overlapping W^X guest EPT GPA-to-HVA region descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvEptRegion {
    pub uva: u64,
    pub gpa: u64,
    pub size: u64,
    pub flags: u64,
}

#[derive(Clone, Debug)]
struct HvVcpuState {
    regs: [u64; HV_X86_REG_COUNT],
}

impl HvVcpuState {
    fn new_reset() -> Self {
        let mut regs = [0u64; HV_X86_REG_COUNT];
        regs[HV_X86_RIP as usize] = HV_X86_RESET_RIP;
        regs[HV_X86_RFLAGS as usize] = HV_X86_RESET_RFLAGS;
        regs[HV_X86_CR0 as usize] = HV_X86_RESET_CR0;
        Self { regs }
    }
}

#[derive(Clone, Debug)]
struct HvVmContext {
    create_flags: u64,
    ept_regions: Vec<HvEptRegion>,
    vcpus: Vec<HvVcpuState>,
}

impl HvVmContext {
    fn new(create_flags: u64) -> Self {
        Self {
            create_flags,
            ept_regions: Vec::new(),
            vcpus: Vec::new(),
        }
    }

    fn mapped_pages(&self) -> u64 {
        self.ept_regions
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.size / HV_PAGE_SIZE))
    }
}

struct HvVmTable {
    vms: BTreeMap<u32, HvVmContext>,
    mapped_ept_pages: u64,
}

impl HvVmTable {
    const fn new() -> Self {
        Self {
            vms: BTreeMap::new(),
            mapped_ept_pages: 0,
        }
    }
}

/// Kernel-wide Stage M135 (`v26.0.0` GA) Apple `Hypervisor.framework` `/dev/hv` Paravirtualization
/// Security Sandbox managing per-PID isolated guest EPT mappings and whitelisted vCPU contexts.
pub struct HypervisorHvSubsystem {
    table: IrqRwLock<HvVmTable>,
    vm_creates: AtomicU64,
    vm_destroys: AtomicU64,
    ept_map_ops: AtomicU64,
    wx_rejections: AtomicU64,
    vcpu_creates: AtomicU64,
    vcpu_reg_ops: AtomicU64,
}

impl Default for HypervisorHvSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl HypervisorHvSubsystem {
    /// Const-constructible `HypervisorHvSubsystem` with empty VM table and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: IrqRwLock::new(HvVmTable::new()),
            vm_creates: AtomicU64::new(0),
            vm_destroys: AtomicU64::new(0),
            ept_map_ops: AtomicU64::new(0),
            wx_rejections: AtomicU64::new(0),
            vcpu_creates: AtomicU64::new(0),
            vcpu_reg_ops: AtomicU64::new(0),
        }
    }

    /// Queries an Apple `Hypervisor.framework` capability (`HV_CAPABILITY_VCPU_MAX` or
    /// `HV_CAPABILITY_ADDRSPACE_MAX`).
    #[inline]
    pub const fn query_capability_raw(&self, cap: u64) -> BsdResult<u64> {
        match cap {
            HV_CAPABILITY_VCPU_MAX => Ok(HV_MAX_VCPUS_PER_VM as u64),
            HV_CAPABILITY_ADDRSPACE_MAX => Ok(1),
            _ => Err(Errno::Einval),
        }
    }

    /// Creates an isolated per-PID VM EPT sandbox (`hv_vm_create`), rejecting `flags > 1`
    /// (`Einval`) and duplicate active VM contexts for `pid` (`Ebusy`).
    pub fn vm_create_raw(&self, pid: u32, flags: u64) -> BsdResult<()> {
        if flags > HV_VM_MAX_FLAGS {
            return Err(Errno::Einval);
        }
        {
            let mut tbl = self.table.write();
            if tbl.vms.contains_key(&pid) {
                return Err(Errno::Ebusy);
            }
            tbl.vms.insert(pid, HvVmContext::new(flags));
        }
        self.vm_creates.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Destroys `pid`'s active VM sandbox (`hv_vm_destroy`), reclaiming all mapped EPT pages
    /// and vCPUs (`Enoent` if `pid` has no active VM).
    pub fn vm_destroy_raw(&self, pid: u32) -> BsdResult<()> {
        {
            let mut tbl = self.table.write();
            let vm = tbl.vms.remove(&pid).ok_or(Errno::Enoent)?;
            tbl.mapped_ept_pages = tbl.mapped_ept_pages.saturating_sub(vm.mapped_pages());
        }
        self.vm_destroys.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Maps `[uva, uva + size)` onto `[gpa, gpa + size)` inside `pid`'s isolated guest EPT ledger,
    /// enforcing 4 KiB page alignment, the 48-bit GPA ceiling (`HV_MAX_GPA_LIMIT`), non-empty valid
    /// `HV_MEMORY_*` flags, strict Framekernel W^X protection (`HV_MEMORY_WRITE | HV_MEMORY_EXEC` ->
    /// `Err(Errno::Eacces)` + `wx_rejections += 1`), and non-overlapping GPA intervals (`Eexist`).
    pub fn vm_map_gpa_raw(
        &self,
        pid: u32,
        uva: u64,
        gpa: u64,
        size: u64,
        flags: u64,
    ) -> BsdResult<()> {
        if size == 0
            || (uva & HV_PAGE_OFFSET_MASK) != 0
            || (gpa & HV_PAGE_OFFSET_MASK) != 0
            || (size & HV_PAGE_OFFSET_MASK) != 0
            || gpa >= HV_MAX_GPA_LIMIT
            || size > HV_MAX_GPA_LIMIT
            || gpa.saturating_add(size) > HV_MAX_GPA_LIMIT
            || (flags & !HV_MEMORY_ALL_MASK) != 0
            || flags == 0
        {
            return Err(Errno::Einval);
        }

        let wx_mask = HV_MEMORY_WRITE | HV_MEMORY_EXEC;
        let is_wx = (flags & wx_mask) == wx_mask;

        {
            let mut tbl = self.table.write();
            let vm = tbl.vms.get_mut(&pid).ok_or(Errno::Einval)?;
            if is_wx {
                drop(tbl);
                self.wx_rejections.fetch_add(1, Ordering::Relaxed);
                return Err(Errno::Eacces);
            }
            let end_gpa = gpa.saturating_add(size);
            for existing in &vm.ept_regions {
                let existing_end = existing.gpa.saturating_add(existing.size);
                if gpa < existing_end && existing.gpa < end_gpa {
                    return Err(Errno::Eexist);
                }
            }
            vm.ept_regions.push(HvEptRegion {
                uva,
                gpa,
                size,
                flags,
            });
            tbl.mapped_ept_pages = tbl.mapped_ept_pages.saturating_add(size / HV_PAGE_SIZE);
        }

        self.ept_map_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Unmaps `[gpa, gpa + size)` from `pid`'s guest EPT ledger (`Einval` on bad alignment or
    /// missing VM, `Enoent` when `[gpa, gpa + size)` is not covered by an active mapping).
    pub fn vm_unmap_gpa_raw(&self, pid: u32, gpa: u64, size: u64) -> BsdResult<()> {
        if size == 0
            || (gpa & HV_PAGE_OFFSET_MASK) != 0
            || (size & HV_PAGE_OFFSET_MASK) != 0
            || gpa >= HV_MAX_GPA_LIMIT
            || size > HV_MAX_GPA_LIMIT
            || gpa.saturating_add(size) > HV_MAX_GPA_LIMIT
        {
            return Err(Errno::Einval);
        }
        let unmap_end = gpa.saturating_add(size);

        let mut tbl = self.table.write();
        let vm = tbl.vms.get_mut(&pid).ok_or(Errno::Einval)?;
        let Some(idx) = vm.ept_regions.iter().position(|r| {
            let r_end = r.gpa.saturating_add(r.size);
            gpa >= r.gpa && unmap_end <= r_end
        }) else {
            return Err(Errno::Enoent);
        };

        let region = vm.ept_regions.remove(idx);
        let r_end = region.gpa.saturating_add(region.size);
        if gpa > region.gpa {
            vm.ept_regions.push(HvEptRegion {
                uva: region.uva,
                gpa: region.gpa,
                size: gpa - region.gpa,
                flags: region.flags,
            });
        }
        if unmap_end < r_end {
            let right_offset = unmap_end - region.gpa;
            vm.ept_regions.push(HvEptRegion {
                uva: region.uva.saturating_add(right_offset),
                gpa: unmap_end,
                size: r_end - unmap_end,
                flags: region.flags,
            });
        }
        tbl.mapped_ept_pages = tbl.mapped_ept_pages.saturating_sub(size / HV_PAGE_SIZE);
        Ok(())
    }

    /// Creates a new whitelisted vCPU (`0..HV_MAX_VCPUS_PER_VM`) inside `pid`'s VM context with
    /// architectural x86 reset state (`RIP = 0xFFF0`, `RFLAGS = 0x2`, `CR0 = 0x6000_0010`).
    pub fn vcpu_create_raw(&self, pid: u32) -> BsdResult<u32> {
        let vcpu_id = {
            let mut tbl = self.table.write();
            let vm = tbl.vms.get_mut(&pid).ok_or(Errno::Einval)?;
            if vm.vcpus.len() >= HV_MAX_VCPUS_PER_VM {
                return Err(Errno::Enomem);
            }
            let id = vm.vcpus.len() as u32;
            vm.vcpus.push(HvVcpuState::new_reset());
            id
        };
        self.vcpu_creates.fetch_add(1, Ordering::Relaxed);
        Ok(vcpu_id)
    }

    /// Writes `val` to whitelisted x86 register `reg_id` (`<= HV_X86_MAX_REG_ID`) on `(pid, vcpu_id)`.
    pub fn vcpu_write_reg_raw(
        &self,
        pid: u32,
        vcpu_id: u32,
        reg_id: u32,
        val: u64,
    ) -> BsdResult<()> {
        if reg_id > HV_X86_MAX_REG_ID {
            return Err(Errno::Einval);
        }
        {
            let mut tbl = self.table.write();
            let vm = tbl.vms.get_mut(&pid).ok_or(Errno::Einval)?;
            let vcpu = vm.vcpus.get_mut(vcpu_id as usize).ok_or(Errno::Einval)?;
            vcpu.regs[reg_id as usize] = val;
        }
        self.vcpu_reg_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Reads whitelisted x86 register `reg_id` (`<= HV_X86_MAX_REG_ID`) from `(pid, vcpu_id)`.
    pub fn vcpu_read_reg_raw(&self, pid: u32, vcpu_id: u32, reg_id: u32) -> BsdResult<u64> {
        if reg_id > HV_X86_MAX_REG_ID {
            return Err(Errno::Einval);
        }
        let val = {
            let tbl = self.table.read();
            let vm = tbl.vms.get(&pid).ok_or(Errno::Einval)?;
            let vcpu = vm.vcpus.get(vcpu_id as usize).ok_or(Errno::Einval)?;
            vcpu.regs[reg_id as usize]
        };
        self.vcpu_reg_ops.fetch_add(1, Ordering::Relaxed);
        Ok(val)
    }

    /// Services Apple `Hypervisor.framework` `/dev/hv` character device `ioctl` commands:
    /// - `HV_IOC_VM_CREATE` (`0x8008_4801`)
    /// - `HV_IOC_VM_MAP` (`0x8020_4802`)
    /// - `HV_IOC_VCPU_CREATE` (`0xC008_4803`)
    /// - `HV_IOC_VCPU_REG_RW` (`0xC018_4804`)
    /// - `HV_IOC_VM_DESTROY` (`0x2000_4805`)
    pub fn ioctl_dev_hv(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            HV_IOC_VM_CREATE => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, HV_VM_CREATE_WIRE_LEN)?;
                let flags = u64::from_le_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ]);
                self.vm_create_raw(proc.pid, flags)?;
                Ok(0)
            }
            HV_IOC_VM_MAP => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, HV_VM_MAP_WIRE_LEN)?;
                let req = HvVmMapWire::decode(&raw).ok_or(Errno::Einval)?;
                self.vm_map_gpa_raw(proc.pid, req.uva, req.gpa, req.size, req.flags)?;
                Ok(0)
            }
            HV_IOC_VCPU_CREATE => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, HV_VCPU_CREATE_WIRE_LEN)?;
                let mut req = HvVcpuCreateWire::decode(&raw).ok_or(Errno::Einval)?;
                if req.flags != 0 {
                    return Err(Errno::Einval);
                }
                req.out_vcpu_id = self.vcpu_create_raw(proc.pid)?;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            HV_IOC_VCPU_REG_RW => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, HV_VCPU_REG_WIRE_LEN)?;
                let mut req = HvVcpuRegWire::decode(&raw).ok_or(Errno::Einval)?;
                match req.is_write {
                    1 => {
                        self.vcpu_write_reg_raw(proc.pid, req.vcpu_id, req.reg_id, req.value)?;
                    }
                    0 => {
                        req.value = self.vcpu_read_reg_raw(proc.pid, req.vcpu_id, req.reg_id)?;
                        Self::write_user(proc, ptr, &req.encode())?;
                    }
                    _ => return Err(Errno::Einval),
                }
                Ok(0)
            }
            HV_IOC_VM_DESTROY => {
                self.vm_destroy_raw(proc.pid)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Reclaims `pid`'s active VM sandbox, mapped EPT pages, and vCPUs on process exit.
    pub fn on_process_exit(&self, pid: u32) {
        let mut tbl = self.table.write();
        if let Some(vm) = tbl.vms.remove(&pid) {
            tbl.mapped_ept_pages = tbl.mapped_ept_pages.saturating_sub(vm.mapped_pages());
        }
    }

    /// Returns `true` if `pid` currently owns an active VM sandbox.
    #[inline]
    pub fn has_vm(&self, pid: u32) -> bool {
        self.table.read().vms.contains_key(&pid)
    }

    /// Returns creation flags for `pid`'s active VM sandbox, if present.
    pub fn vm_flags_for_pid(&self, pid: u32) -> Option<u64> {
        self.table.read().vms.get(&pid).map(|vm| vm.create_flags)
    }

    /// Returns a snapshot of mapped EPT regions for `pid`'s active VM sandbox, if present.
    pub fn inspect_vm_mappings(&self, pid: u32) -> Option<Vec<HvEptRegion>> {
        self.table
            .read()
            .vms
            .get(&pid)
            .map(|vm| vm.ept_regions.clone())
    }

    #[inline]
    pub fn active_vms_count(&self) -> usize {
        self.table.read().vms.len()
    }

    #[inline]
    pub fn mapped_ept_pages_count(&self) -> u64 {
        self.table.read().mapped_ept_pages
    }

    #[inline]
    pub fn vm_creates_count(&self) -> u64 {
        self.vm_creates.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn vm_destroys_count(&self) -> u64 {
        self.vm_destroys.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn ept_map_ops_count(&self) -> u64 {
        self.ept_map_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn wx_rejections_count(&self) -> u64 {
        self.wx_rejections.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn vcpu_creates_count(&self) -> u64 {
        self.vcpu_creates.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn vcpu_reg_ops_count(&self) -> u64 {
        self.vcpu_reg_ops.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.hypervisor_hv_v26_summary` (`[1, 216]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_vms={} ept_pages={} vm_creates={} ept_maps={} wx_rejects={} vcpu_creates={} vcpu_reg_ops={}",
            RXNU_V26_RELEASE_TAG,
            RXNU_V26_MILESTONE_COUNT,
            RXNU_V26_VTD_DOMAINS,
            RXNU_V26_BSD_SYSCALL_PARITY,
            RXNU_V26_BSD_SYSCALL_PARITY,
            self.active_vms_count(),
            self.mapped_ept_pages_count(),
            self.vm_creates_count(),
            self.ept_map_ops_count(),
            self.wx_rejections_count(),
            self.vcpu_creates_count(),
            self.vcpu_reg_ops_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase27Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    /// Serves a newline-terminated human-readable `/dev/hv` telemetry snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let line = format!("{}\n", self.format_summary());
        let bytes = line.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/hv`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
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
