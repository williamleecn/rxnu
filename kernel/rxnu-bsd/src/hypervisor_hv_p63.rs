#![forbid(unsafe_code)]

//! `/dev/hv` Character Device `ioctl`, Process-Exit Cleanup, and `sysctl [1, 216]` Telemetry
//! (extracted from `hypervisor_hv.rs`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{HvEptRegion, HypervisorHvSubsystem};
use crate::errno::{BsdResult, Errno};
use crate::hypervisor_hv_consts::*;
use crate::proc::BsdProcess;

impl HypervisorHvSubsystem {
    /// Services Apple `Hypervisor.framework` `/dev/hv` character device `ioctl` commands.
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
        if self.table.active_pid_items() == 0 {
            return;
        }
        if !self.table.read().vms.contains_key(&pid) {
            return;
        }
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
