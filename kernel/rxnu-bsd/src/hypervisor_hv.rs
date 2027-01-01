#![forbid(unsafe_code)]

//! Stage M135 (`v26.0.0` Major Architecture GA — 135th Milestone & 27 Intel VT-d IOMMU Domains!)
//! — Apple `Hypervisor.framework` `/dev/hv` Paravirtualization Security Sandbox:
//! - Per-PID isolated guest VM Extended Page Table (`EPT`) GPA-to-HVA ledger (`48-bit` GPA limit)
//! - Framekernel W^X guest EPT guard (`HV_MEMORY_WRITE | HV_MEMORY_EXEC` -> `Err(Errno::Eacces)`)
//! - Whitelisted x86_64 vCPU/VMCS state machine (`<= 8` vCPUs/VM, `reg_id <= 31`)
//! - `HV_CAPABILITY_*` queries, `/dev/hv` character device `ioctl` dispatch, and
//!   `sysctl [1, 216]` (`kern.hypervisor_hv_v26_summary`).

#[path = "hypervisor_hv_p63.rs"]
mod hypervisor_hv_p63;

pub use crate::hypervisor_hv_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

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
struct HvVmTableLock {
    lock: IrqRwLock<HvVmTable>,
    active_pid_items: AtomicUsize,
}

impl HvVmTableLock {
    const fn new(inner: HvVmTable) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, HvVmTable> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> HvVmTableWriteGuard<'_> {
        HvVmTableWriteGuard {
            guard: Some(self.lock.write()),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct HvVmTableWriteGuard<'a> {
    guard: Option<rxnu_hal::sync::IrqRwWriteGuard<'a, HvVmTable>>,
    active_pid_items: &'a AtomicUsize,
}

impl core::ops::Deref for HvVmTableWriteGuard<'_> {
    type Target = HvVmTable;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard active")
    }
}

impl core::ops::DerefMut for HvVmTableWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard active")
    }
}

impl Drop for HvVmTableWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let inner: &HvVmTable = &guard;
            self.active_pid_items
                .store(inner.vms.len(), Ordering::Release);
            drop(guard);
        }
    }
}

pub struct HypervisorHvSubsystem {
    table: HvVmTableLock,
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
            table: HvVmTableLock::new(HvVmTable::new()),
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

    /// Maps `[uva, uva + size)` onto `[gpa, gpa + size)` inside `pid`'s isolated guest EPT ledger.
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
            let mut tbl_guard = self.table.write();
            let tbl = &mut *tbl_guard;
            let vm = tbl.vms.get_mut(&pid).ok_or(Errno::Einval)?;
            if is_wx {
                drop(tbl_guard);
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

    /// Unmaps `[gpa, gpa + size)` from `pid`'s guest EPT ledger.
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

        let mut tbl_guard = self.table.write();
        let tbl = &mut *tbl_guard;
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

    /// Creates a new whitelisted vCPU (`0..HV_MAX_VCPUS_PER_VM`) inside `pid`'s VM context.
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
}
