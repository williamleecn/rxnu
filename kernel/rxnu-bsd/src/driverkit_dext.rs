#![forbid(unsafe_code)]

//! Stage M140 (`v27.0.0` Major Architecture GA — 140th Milestone & 28 Intel VT-d IOMMU Domains!)
//! — Apple `DriverKit` User-Space Driver Runtime (`/dev/dext`):
//! - `IOUserServer` Check-In RPC Sandbox (`caller_euid == 0`, monotonic `server_id >= 1`,
//!   deterministic `rpc_tag = bundle_hash ^ (0xDE70_0000 | server_id)`, `<= 16` servers)
//! - `IOMemoryDescriptor` / `IODMACommand` VT-d W^X User-Space DMA IOVA Pinning
//!   (`DEXT_DMA_EXEC_FORBIDDEN` -> `Err(Errno::Eacces)`, `<= 512` pages/server, `IOVA >= 0x5000_0000`)
//! - Crash-Safe IOTLB Teardown (`on_process_exit`, `unpin_all_server_dma_raw`, `teardown_user_server_raw`)
//! - `IOReporter` Telemetry Channels (`emit_ioreport_sample_raw`) and
//!   `sysctl [1, 221]` (`kern.driverkit_dext_v27_summary`).

pub use crate::driverkit_dext_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/dext` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_DRIVERKIT_DEXT: DriverKitDextSubsystem = DriverKitDextSubsystem::new();

/// Validated non-executable VT-d user-space DMA IOVA pin descriptor owned by an `IOUserServer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DextDmaWindow {
    pub uva: u64,
    pub iova: u64,
    pub size_bytes: u64,
    pub dma_flags: u32,
}

/// Read-only inspection snapshot for an active `IOUserServer` instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DextServerSnapshot {
    pub server_id: u32,
    pub owner_pid: u32,
    pub bundle_hash: u32,
    pub vtd_domain_hint: u32,
    pub rpc_tag: u32,
    pub pinned_pages: u64,
}

struct DextServerContext {
    server_id: u32,
    owner_pid: u32,
    bundle_hash: u32,
    vtd_domain_hint: u32,
    rpc_tag: u32,
    pinned_pages: u64,
    dma_windows: Vec<DextDmaWindow>,
    ioreport_channels: BTreeMap<u32, u64>,
}

impl DextServerContext {
    fn new(
        server_id: u32,
        owner_pid: u32,
        bundle_hash: u32,
        vtd_domain_hint: u32,
        rpc_tag: u32,
    ) -> Self {
        Self {
            server_id,
            owner_pid,
            bundle_hash,
            vtd_domain_hint,
            rpc_tag,
            pinned_pages: 0,
            dma_windows: Vec::new(),
            ioreport_channels: BTreeMap::new(),
        }
    }

    fn snapshot(&self) -> DextServerSnapshot {
        DextServerSnapshot {
            server_id: self.server_id,
            owner_pid: self.owner_pid,
            bundle_hash: self.bundle_hash,
            vtd_domain_hint: self.vtd_domain_hint,
            rpc_tag: self.rpc_tag,
            pinned_pages: self.pinned_pages,
        }
    }
}

struct DextServerTable {
    servers: BTreeMap<u32, DextServerContext>,
    next_server_id: u32,
    next_iova: u64,
    total_pinned_pages: u64,
}

impl DextServerTable {
    const fn new() -> Self {
        Self {
            servers: BTreeMap::new(),
            next_server_id: 1,
            next_iova: DEXT_USER_IOVA_BASE,
            total_pinned_pages: 0,
        }
    }
}

/// Kernel-wide Stage M140 (`v27.0.0` GA) Apple `DriverKit` `/dev/dext` User-Space Driver Runtime
/// managing `IOUserServer` check-in sandboxes, W^X VT-d user-space DMA IOVA pins, crash-safe
/// IOTLB teardown, and `IOReporter` channel counters.
pub struct DriverKitDextSubsystem {
    table: IrqRwLock<DextServerTable>,
    servers_checked_in: AtomicU64,
    dma_pins: AtomicU64,
    wx_dma_rejects: AtomicU64,
    iotlb_teardowns: AtomicU64,
    ioreport_samples: AtomicU64,
}

impl Default for DriverKitDextSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl DriverKitDextSubsystem {
    /// Const-constructible `DriverKitDextSubsystem` with empty server table and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: IrqRwLock::new(DextServerTable::new()),
            servers_checked_in: AtomicU64::new(0),
            dma_pins: AtomicU64::new(0),
            wx_dma_rejects: AtomicU64::new(0),
            iotlb_teardowns: AtomicU64::new(0),
            ioreport_samples: AtomicU64::new(0),
        }
    }

    /// Checks in a user-space `.dext` `IOUserServer`, requiring root privilege (`caller_euid == 0`
    /// -> `Eperm`), non-zero `bundle_hash` (`Einval`), and capacity under `DEXT_MAX_SERVERS`
    /// (`Enomem`). Allocates monotonic `server_id >= 1` and deterministic
    /// `rpc_tag = bundle_hash ^ (0xDE70_0000 | server_id)`.
    pub fn checkin_user_server_raw(
        &self,
        caller_euid: u32,
        pid: u32,
        bundle_hash: u32,
        vtd_domain_hint: u32,
    ) -> BsdResult<(u32, u32)> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if bundle_hash == 0 {
            return Err(Errno::Einval);
        }
        let (server_id, rpc_tag) = {
            let mut tbl = self.table.write();
            if tbl.servers.len() >= DEXT_MAX_SERVERS || tbl.next_server_id == 0 {
                return Err(Errno::Enomem);
            }
            let sid = tbl.next_server_id;
            tbl.next_server_id = tbl.next_server_id.checked_add(1).unwrap_or(0);
            let tag = bundle_hash ^ (DEXT_RPC_TAG_PREFIX | sid);
            tbl.servers.insert(
                sid,
                DextServerContext::new(sid, pid, bundle_hash, vtd_domain_hint, tag),
            );
            (sid, tag)
        };
        self.servers_checked_in.fetch_add(1, Ordering::Relaxed);
        Ok((server_id, rpc_tag))
    }

    /// Pins a 4 KiB-aligned user-space DMA buffer into an isolated Intel VT-d IOVA window
    /// (`>= DEXT_USER_IOVA_BASE`) for `(pid, server_id)`:
    /// - Framekernel W^X DMA guard immediately rejects `(dma_flags & DEXT_DMA_EXEC_FORBIDDEN) != 0`
    ///   with `Err(Errno::Eacces)` and increments `wx_dma_rejects`.
    /// - Validates `server_id` exists and belongs to `pid` (`Enoent`).
    /// - Validates page-aligned `uva >= 0x1000`, non-zero page-aligned `size_bytes`, and non-zero
    ///   `dma_flags` within `0x3` (`Einval`).
    /// - Enforces per-server `DEXT_MAX_PINNED_PAGES_PER_SERVER` (`512` pages -> `Enomem`).
    pub fn pin_dext_dma_iova_raw(
        &self,
        pid: u32,
        server_id: u32,
        uva: u64,
        size_bytes: u64,
        dma_flags: u32,
    ) -> BsdResult<u64> {
        if (dma_flags & DEXT_DMA_EXEC_FORBIDDEN) != 0 {
            self.wx_dma_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eacces);
        }

        let iova = {
            let mut tbl = self.table.write();
            let Some(srv) = tbl.servers.get(&server_id) else {
                return Err(Errno::Enoent);
            };
            if srv.owner_pid != pid {
                return Err(Errno::Enoent);
            }
            if uva < DEXT_MIN_USER_VA
                || (uva & DEXT_PAGE_OFFSET_MASK) != 0
                || size_bytes == 0
                || (size_bytes & DEXT_PAGE_OFFSET_MASK) != 0
                || uva.checked_add(size_bytes).is_none()
                || (dma_flags & !DEXT_DMA_VALID_RW_MASK) != 0
                || dma_flags == 0
            {
                return Err(Errno::Einval);
            }

            let add_pages = size_bytes / DEXT_PAGE_SIZE;
            let new_server_pages = srv
                .pinned_pages
                .checked_add(add_pages)
                .ok_or(Errno::Enomem)?;
            if new_server_pages > DEXT_MAX_PINNED_PAGES_PER_SERVER {
                return Err(Errno::Enomem);
            }

            let assigned_iova = tbl.next_iova;
            let next_iova = assigned_iova
                .checked_add(size_bytes)
                .ok_or(Errno::Enomem)?;
            tbl.next_iova = next_iova;
            tbl.total_pinned_pages = tbl.total_pinned_pages.saturating_add(add_pages);

            if let Some(srv_mut) = tbl.servers.get_mut(&server_id) {
                srv_mut.pinned_pages = new_server_pages;
                srv_mut.dma_windows.push(DextDmaWindow {
                    uva,
                    iova: assigned_iova,
                    size_bytes,
                    dma_flags,
                });
            }
            assigned_iova
        };

        self.dma_pins.fetch_add(1, Ordering::Relaxed);
        Ok(iova)
    }

    /// Reclaims all pinned VT-d DMA pages owned by `(pid, server_id)` (`Enoent` if missing or
    /// owned by another PID), incrementing `iotlb_teardowns` if any pages were pinned and
    /// returning the reclaimed 4 KiB page count.
    pub fn unpin_all_server_dma_raw(&self, pid: u32, server_id: u32) -> BsdResult<u64> {
        let reclaimed = {
            let mut tbl = self.table.write();
            let srv = tbl.servers.get_mut(&server_id).ok_or(Errno::Enoent)?;
            if srv.owner_pid != pid {
                return Err(Errno::Enoent);
            }
            let pages = srv.pinned_pages;
            srv.pinned_pages = 0;
            srv.dma_windows.clear();
            tbl.total_pinned_pages = tbl.total_pinned_pages.saturating_sub(pages);
            pages
        };
        if reclaimed > 0 {
            self.iotlb_teardowns.fetch_add(1, Ordering::Relaxed);
        }
        Ok(reclaimed)
    }

    /// Accumulates `delta` into `IOReporter` telemetry channel `channel_id` on `(pid, server_id)`
    /// (`Enoent` if missing/wrong `pid`, `Einval` if `channel_id == 0`), increments
    /// `ioreport_samples`, and returns the updated channel total.
    pub fn emit_ioreport_sample_raw(
        &self,
        pid: u32,
        server_id: u32,
        channel_id: u32,
        delta: u64,
    ) -> BsdResult<u64> {
        let new_total = {
            let mut tbl = self.table.write();
            let srv = tbl.servers.get_mut(&server_id).ok_or(Errno::Enoent)?;
            if srv.owner_pid != pid {
                return Err(Errno::Enoent);
            }
            if channel_id == 0 {
                return Err(Errno::Einval);
            }
            let counter = srv.ioreport_channels.entry(channel_id).or_insert(0);
            *counter = counter.saturating_add(delta);
            *counter
        };
        self.ioreport_samples.fetch_add(1, Ordering::Relaxed);
        Ok(new_total)
    }

    /// Unpins all VT-d DMA pages, flushes IOTLB (`iotlb_teardowns += 1`), and removes
    /// `(pid, server_id)` (`Enoent` if missing or owned by another PID).
    pub fn teardown_user_server_raw(&self, pid: u32, server_id: u32) -> BsdResult<()> {
        {
            let mut tbl = self.table.write();
            let Some(existing) = tbl.servers.get(&server_id) else {
                return Err(Errno::Enoent);
            };
            if existing.owner_pid != pid {
                return Err(Errno::Enoent);
            }
            if let Some(removed) = tbl.servers.remove(&server_id) {
                tbl.total_pinned_pages =
                    tbl.total_pinned_pages.saturating_sub(removed.pinned_pages);
            }
        }
        self.iotlb_teardowns.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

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

    /// Services Apple `DriverKit` `/dev/dext` character device `ioctl` commands:
    /// - `DEXT_IOC_SERVER_CHECKIN` (`0xC010_4B01`)
    /// - `DEXT_IOC_PIN_DMA_IOVA` (`0xC020_4B02`)
    /// - `DEXT_IOC_EMIT_IOREPORT` (`0xC018_4B03`)
    /// - `DEXT_IOC_SERVER_TEARDOWN` (`0x8004_4B04`)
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
