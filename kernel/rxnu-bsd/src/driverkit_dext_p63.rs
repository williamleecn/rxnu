#![forbid(unsafe_code)]

//! `/dev/dext` VFS Character Device `ioctl`, Crash-Safe Process-Exit Recovery, and
//! `sysctl kern.driverkit_dext_v27_summary` Telemetry (extracted from `driverkit_dext.rs`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{DextDmaWindow, DextServerContext, DextServerSnapshot, DriverKitDextSubsystem};
use crate::driverkit_dext_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

impl DriverKitDextSubsystem {
    /// Serves a newline-terminated human-readable `/dev/dext` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/dext`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Apple `DriverKit` `/dev/dext` character device `ioctl` commands.
    pub fn ioctl_dev_dext(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            DEXT_IOC_SERVER_CHECKIN => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, DEXT_SERVER_CHECKIN_WIRE_LEN)?;
                let mut req = DextServerCheckinWire::decode(&raw).ok_or(Errno::Einval)?;
                let caller_euid = proc.euid.load(Ordering::Relaxed);
                let (server_id, rpc_tag) = self.checkin_user_server_raw(
                    caller_euid,
                    proc.pid,
                    req.bundle_hash,
                    req.vtd_domain_hint,
                )?;
                req.out_server_id = server_id;
                req.out_rpc_tag = rpc_tag;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            DEXT_IOC_PIN_DMA_IOVA => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, DEXT_DMA_PIN_WIRE_LEN)?;
                let mut req = DextDmaPinWire::decode(&raw).ok_or(Errno::Einval)?;
                req.out_iova = self.pin_dext_dma_iova_raw(
                    proc.pid,
                    req.server_id,
                    req.uva,
                    req.size_bytes,
                    req.dma_flags,
                )?;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            DEXT_IOC_EMIT_IOREPORT => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, DEXT_IOREPORT_WIRE_LEN)?;
                let mut req = DextIoReportWire::decode(&raw).ok_or(Errno::Einval)?;
                req.out_total_value = self.emit_ioreport_sample_raw(
                    proc.pid,
                    req.server_id,
                    req.channel_id,
                    req.delta_value,
                )?;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            DEXT_IOC_SERVER_TEARDOWN => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, DEXT_SERVER_TEARDOWN_WIRE_LEN)?;
                let server_id = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                self.teardown_user_server_raw(proc.pid, server_id)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Crash-safe `DriverKit` process exit recovery: tears down every active `IOUserServer`
    /// owned by `pid`, reclaiming all pinned VT-d DMA pages and flushing IOTLB contexts.
    pub fn on_process_exit(&self, pid: u32) {
        if self.table.active_pid_items() == 0 {
            return;
        }
        if !self
            .table
            .read()
            .servers
            .values()
            .any(|srv| srv.owner_pid == pid)
        {
            return;
        }
        let reaped = {
            let mut tbl = self.table.write();
            let owned_ids: Vec<u32> = tbl
                .servers
                .iter()
                .filter_map(|(&sid, srv)| (srv.owner_pid == pid).then_some(sid))
                .collect();
            if owned_ids.is_empty() {
                return;
            }
            let mut count = 0u64;
            for sid in owned_ids {
                if let Some(removed) = tbl.servers.remove(&sid) {
                    tbl.total_pinned_pages =
                        tbl.total_pinned_pages.saturating_sub(removed.pinned_pages);
                    count = count.saturating_add(1);
                }
            }
            count
        };
        if reaped > 0 {
            self.iotlb_teardowns.fetch_add(reaped, Ordering::Relaxed);
        }
    }

    /// Returns an immutable snapshot of `server_id` if currently active.
    pub fn inspect_server(&self, server_id: u32) -> Option<DextServerSnapshot> {
        self.table
            .read()
            .servers
            .get(&server_id)
            .map(DextServerContext::snapshot)
    }

    /// Returns all currently pinned VT-d DMA windows for `server_id` if active.
    pub fn inspect_server_dma_windows(&self, server_id: u32) -> Option<Vec<DextDmaWindow>> {
        self.table
            .read()
            .servers
            .get(&server_id)
            .map(|srv| srv.dma_windows.clone())
    }

    #[inline]
    pub fn active_dext_servers_count(&self) -> usize {
        self.table.read().servers.len()
    }

    #[inline]
    pub fn pinned_dma_pages_count(&self) -> u64 {
        self.table.read().total_pinned_pages
    }

    #[inline]
    pub fn servers_checked_in_count(&self) -> u64 {
        self.servers_checked_in.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn dma_pins_count(&self) -> u64 {
        self.dma_pins.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn wx_dma_rejects_count(&self) -> u64 {
        self.wx_dma_rejects.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn iotlb_teardowns_count(&self) -> u64 {
        self.iotlb_teardowns.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn ioreport_samples_count(&self) -> u64 {
        self.ioreport_samples.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.driverkit_dext_v27_summary` (`[1, 221]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_dexts={} pinned_pages={} servers_checked_in={} dma_pins={} wx_dma_rejects={} iotlb_teardowns={} ioreport_samples={}",
            RXNU_V27_RELEASE_TAG,
            RXNU_V27_MILESTONE_COUNT,
            RXNU_V27_VTD_DOMAINS,
            RXNU_V27_BSD_SYSCALL_PARITY,
            RXNU_V27_BSD_SYSCALL_PARITY,
            self.active_dext_servers_count(),
            self.pinned_dma_pages_count(),
            self.servers_checked_in_count(),
            self.dma_pins_count(),
            self.wx_dma_rejects_count(),
            self.iotlb_teardowns_count(),
            self.ioreport_samples_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase28Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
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
