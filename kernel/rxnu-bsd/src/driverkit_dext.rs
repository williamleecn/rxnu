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

#[path = "driverkit_dext_p63.rs"]
mod driverkit_dext_p63;

pub use crate::driverkit_dext_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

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
struct DextServerTableLock {
    lock: IrqRwLock<DextServerTable>,
    active_pid_items: AtomicUsize,
}

impl DextServerTableLock {
    const fn new(inner: DextServerTable) -> Self {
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
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, DextServerTable> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> DextServerTableWriteGuard<'_> {
        DextServerTableWriteGuard {
            guard: Some(self.lock.write()),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct DextServerTableWriteGuard<'a> {
    guard: Option<rxnu_hal::sync::IrqRwWriteGuard<'a, DextServerTable>>,
    active_pid_items: &'a AtomicUsize,
}

impl core::ops::Deref for DextServerTableWriteGuard<'_> {
    type Target = DextServerTable;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard active")
    }
}

impl core::ops::DerefMut for DextServerTableWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard active")
    }
}

impl Drop for DextServerTableWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let inner: &DextServerTable = &guard;
            self.active_pid_items
                .store(inner.servers.len(), Ordering::Release);
            drop(guard);
        }
    }
}

pub struct DriverKitDextSubsystem {
    table: DextServerTableLock,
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
            table: DextServerTableLock::new(DextServerTable::new()),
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
    /// (`>= DEXT_USER_IOVA_BASE`) for `(pid, server_id)`.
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

    /// Reclaims all pinned VT-d DMA pages owned by `(pid, server_id)`.
    pub fn unpin_all_server_dma_raw(&self, pid: u32, server_id: u32) -> BsdResult<u64> {
        let reclaimed = {
            let mut tbl_guard = self.table.write();
            let tbl = &mut *tbl_guard;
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

    /// Accumulates `delta` into `IOReporter` telemetry channel `channel_id` on `(pid, server_id)`.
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

    /// Unpins all VT-d DMA pages, flushes IOTLB (`iotlb_teardowns += 1`), and removes `(pid, server_id)`.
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
}
