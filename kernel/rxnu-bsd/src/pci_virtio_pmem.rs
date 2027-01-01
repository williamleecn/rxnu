#![forbid(unsafe_code)]

//! Stage M184 (`v35.4.0`, Phase XXXVII) — 100% `#![forbid(unsafe_code)]` BSD `/dev/vpmem0` VirtIO
//! 1.2 §5.13 Persistent Memory (`virtio-pmem-pci`, `1af4:105b`, Secondary PCIe Bus `04:00.0`
//! behind `00:1e.3` `pcie-root-port` `rp4`, Intel VT-d Domain `37`, `IOVA = 0x4E00_0000`) Device
//! Introspection & DAX Persistent Window Flush Virtqueue Probe Character Device Subsystem,
//! Hardware Bridge Hooks, Deterministic 64-Slot `(window_offset_4k, u64)` Simulated Persistent
//! Cache Fallback, Human-Readable Status `read`/`pread` Snapshot, and Lock-Free `SeqLock`
//! Telemetry (`sysctl [1, 265]` `kern.pci_virtio_pmem_summary`).

#[path = "pci_virtio_pmem_ext.rs"]
mod pci_virtio_pmem_ext;

use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_virtio_pmem_consts::*;

/// Hardware VirtIO-pmem (`1af4:105b`)
/// `(pci_bus, region_base_pa, region_size_bytes, dma_iova_base)`
/// device query callback registered by `virtio_pmem_boot.rs`.
pub type VirtioPmemHwInfoFn = fn() -> Option<(u8, u64, u64, u64)>;

/// Hardware VirtIO-pmem (`1af4:105b`) DAX persistent window write + `req_vq` flush probe callback
/// `(op, window_offset_4k, write_pattern) -> Some((flush_ret, flushes_completed, readback_pattern))`
/// registered by `virtio_pmem_boot.rs`.
pub type VirtioPmemHwProbeFn = fn(u32, u32, u64) -> Option<(u32, u32, u64)>;

#[derive(Clone, Copy)]
struct VirtioPmemHwHooks {
    info_fn: Option<VirtioPmemHwInfoFn>,
    probe_fn: Option<VirtioPmemHwProbeFn>,
}

impl VirtioPmemHwHooks {
    const fn empty() -> Self {
        Self {
            info_fn: None,
            probe_fn: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.info_fn.is_some() || self.probe_fn.is_some()
    }
}

static HAS_PCI_VIRTIO_PMEM_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_VIRTIO_PMEM_HW_HOOKS: IrqRwLock<VirtioPmemHwHooks> =
    IrqRwLock::new(VirtioPmemHwHooks::empty());

/// Global static `/dev/vpmem0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_VIRTIO_PMEM: PciVirtioPmemSubsystem = PciVirtioPmemSubsystem::new();

/// Registers live PCI `1af4:105b` (`virtio-pmem-pci`) device info and DAX persistent window flush
/// probe bridge callbacks from `virtio_pmem_boot.rs`.
pub fn register_pci_virtio_pmem_hw_hooks(
    info_fn: Option<VirtioPmemHwInfoFn>,
    probe_fn: Option<VirtioPmemHwProbeFn>,
) {
    let hooks = VirtioPmemHwHooks { info_fn, probe_fn };
    let present = hooks.is_present();
    *GLOBAL_PCI_VIRTIO_PMEM_HW_HOOKS.write() = hooks;
    HAS_PCI_VIRTIO_PMEM_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCI `virtio-pmem-pci` (`1af4:105b`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_virtio_pmem() -> bool {
    HAS_PCI_VIRTIO_PMEM_HW_HOOKS.load(Ordering::Acquire)
}

#[derive(Clone, Copy)]
struct SimPmemCacheEntry {
    valid: bool,
    window_offset_4k: u32,
    pattern: u64,
}

impl SimPmemCacheEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            window_offset_4k: 0,
            pattern: 0,
        }
    }
}

struct PciVirtioPmemMeta {
    hw_attached: bool,
    flushes_completed: u32,
    cache_entries: [SimPmemCacheEntry; VPMEM_SIM_CACHE_SLOTS],
    cache_evict_cursor: usize,
    last_caller_pid: u32,
    last_op: u32,
    last_window_offset_4k: u32,
    last_write_pattern: u64,
    last_flush_ret: u32,
    last_flushes_completed: u32,
    last_readback_pattern: u64,
    snap: PciVirtioPmemBsdTelemetrySnapshot,
}

impl PciVirtioPmemMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            flushes_completed: 0,
            cache_entries: [SimPmemCacheEntry::empty(); VPMEM_SIM_CACHE_SLOTS],
            cache_evict_cursor: 0,
            last_caller_pid: 0,
            last_op: VIRTIO_PMEM_REQ_TYPE_FLUSH,
            last_window_offset_4k: 0,
            last_write_pattern: 0,
            last_flush_ret: VIRTIO_PMEM_FLUSH_RET_OK,
            last_flushes_completed: 0,
            last_readback_pattern: 0,
            snap: PciVirtioPmemBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciVirtioPmemBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }

    fn store_and_readback_cache(&mut self, window_offset_4k: u32, write_pattern: u64) -> u64 {
        let mut target_slot = None;
        let mut first_free = None;
        for (idx, slot) in self.cache_entries.iter().enumerate() {
            if slot.valid && slot.window_offset_4k == window_offset_4k {
                target_slot = Some(idx);
                break;
            }
            if !slot.valid && first_free.is_none() {
                first_free = Some(idx);
            }
        }
        let slot_idx = match (target_slot, first_free) {
            (Some(existing), _) => existing,
            (None, Some(free_idx)) => free_idx,
            (None, None) => {
                let victim = self.cache_evict_cursor % VPMEM_SIM_CACHE_SLOTS;
                self.cache_evict_cursor = (victim + 1) % VPMEM_SIM_CACHE_SLOTS;
                victim
            }
        };
        self.cache_entries[slot_idx] = SimPmemCacheEntry {
            valid: true,
            window_offset_4k,
            pattern: write_pattern,
        };
        self.cache_entries[slot_idx].pattern
    }

    fn lookup_cache(&self, window_offset_4k: u32) -> Option<u64> {
        self.cache_entries
            .iter()
            .find(|slot| slot.valid && slot.window_offset_4k == window_offset_4k)
            .map(|slot| slot.pattern)
    }

    fn valid_cache_count(&self) -> usize {
        self.cache_entries.iter().filter(|slot| slot.valid).count()
    }

    fn eval_fallback_probe(
        &mut self,
        window_offset_4k: u32,
        write_pattern: u64,
    ) -> (u32, u32, u64) {
        let readback = self.store_and_readback_cache(window_offset_4k, write_pattern);
        self.flushes_completed = self.flushes_completed.saturating_add(1);
        (VIRTIO_PMEM_FLUSH_RET_OK, self.flushes_completed, readback)
    }
}

/// Kernel-wide `/dev/vpmem0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live VirtIO-pmem (`1af4:105b`) secondary PCIe bus MMIO & `req_vq` flush probe
/// bridge hooks, deterministic 64-slot `(window_offset_4k, u64)` simulated persistent cache
/// fallback (`64 MiB` = `16,384` 4-KiB pages), and lock-free
/// `SeqLock<PciVirtioPmemBsdTelemetrySnapshot>` telemetry.
pub struct PciVirtioPmemSubsystem {
    telemetry_seqlock: SeqLock<PciVirtioPmemBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciVirtioPmemMeta>,
}

impl Default for PciVirtioPmemSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciVirtioPmemSubsystem {
    /// Const-constructible `/dev/vpmem0` subsystem initialized to VirtIO-pmem `1af4:105b`,
    /// secondary PCIe `pci_bus = 4` (`04:00.0` behind `00:1e.3` `rp4`),
    /// `region_base_pa = 0x1_0400_0000` (`4 GiB + 64 MiB`), `region_size_bytes = 64 MiB`,
    /// `dma_iova_base = 0x4E00_0000`, and Intel VT-d Domain `37`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciVirtioPmemBsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciVirtioPmemMeta::new()),
        }
    }

    /// Synchronizes PCI `1af4:105b` (`virtio-pmem-pci`) presence, secondary PCIe bus number,
    /// DAX persistent region base PA, region span bytes, VT-d DMA IOVA base, and Intel VT-d
    /// domain (`37`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        pci_bus: u8,
        region_base_pa: u64,
        region_size_bytes: u64,
        dma_iova_base: u64,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_virtio_pmem();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.pci_bus = if pci_bus == 0 {
            VPMEM_SECONDARY_BUS_DEFAULT
        } else {
            pci_bus
        };
        m.snap.region_base_pa = if region_base_pa == 0 {
            VPMEM_REGION_BASE_PA_DEFAULT
        } else {
            region_base_pa
        };
        m.snap.region_size_bytes = if region_size_bytes == 0 {
            VPMEM_REGION_SIZE_BYTES_DEFAULT
        } else {
            region_size_bytes
        };
        m.snap.dma_iova_base = if dma_iova_base == 0 {
            VPMEM_DMA_IOVA_BASE_DEFAULT
        } else {
            dma_iova_base
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            VPMEM_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `virtio-pmem-pci` (`1af4:105b`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_virtio_pmem()
    }

    /// Returns the cumulative completed flush count tracked by the subsystem.
    #[inline]
    pub fn flushes_completed(&self) -> u32 {
        self.meta.read().flushes_completed
    }

    /// Returns the number of populated entries (`0..=64`) in the simulated persistent cache table.
    #[inline]
    pub fn cached_slot_count(&self) -> usize {
        self.meta.read().valid_cache_count()
    }

    /// Looks up a previously flushed 64-bit pattern by 4-KiB DAX page index in the simulated
    /// 64-slot persistent cache table.
    #[inline]
    pub fn lookup_cached_pattern(&self, window_offset_4k: u32) -> Option<u64> {
        self.meta.read().lookup_cache(window_offset_4k)
    }

    /// Samples `(pci_bus, region_base_pa, region_size_bytes, dma_iova_base)` via
    /// `VirtioPmemHwInfoFn` when registered, increments `info_queries` in `SeqLock`, and returns
    /// `VirtioPmemInfoWire`.
    pub fn query_device_info_raw(&self) -> VirtioPmemInfoWire {
        let hooks = if HAS_PCI_VIRTIO_PMEM_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_VIRTIO_PMEM_HW_HOOKS.read()
        } else {
            VirtioPmemHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.write();
        if let Some((pci_bus, base_pa, size_bytes, iova_base)) = hw_info {
            if pci_bus != 0 {
                m.snap.pci_bus = pci_bus;
            }
            if base_pa != 0 {
                m.snap.region_base_pa = base_pa;
            }
            if size_bytes != 0 {
                m.snap.region_size_bytes = size_bytes;
            }
            if iova_base != 0 {
                m.snap.dma_iova_base = iova_base;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        VirtioPmemInfoWire::new(
            VPMEM_BSD_VENDOR_ID,
            VPMEM_BSD_DEVICE_ID,
            snap.vtd_domain,
            snap.pci_bus,
            u8::from(snap.hw_pci),
            snap.region_base_pa,
            snap.region_size_bytes,
            snap.dma_iova_base,
        )
    }

    /// Alias matching `query_controller_info_raw()` across BSD PCI character device subsystems.
    #[inline]
    pub fn query_controller_info_raw(&self) -> VirtioPmemInfoWire {
        self.query_device_info_raw()
    }

    /// Superuser-gated (`caller_euid == 0`, else `Errno::Eperm`) VirtIO-pmem DAX persistent window
    /// flush probe: validates `op == VIRTIO_PMEM_REQ_TYPE_FLUSH` (`0`) and
    /// `window_offset_4k < 16384` (`Errno::Einval` otherwise), invokes `VirtioPmemHwProbeFn` when
    /// registered (or deterministic 64-slot simulated persistent cache fallback), increments
    /// `flush_probes`, and updates `SeqLock`.
    pub fn submit_flush_probe_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        op: u32,
        window_offset_4k: u32,
        write_pattern: u64,
    ) -> BsdResult<(u32, u32, u64)> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if op != VIRTIO_PMEM_REQ_TYPE_FLUSH || window_offset_4k >= VPMEM_MAX_WINDOW_4K_PAGES {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_VIRTIO_PMEM_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_VIRTIO_PMEM_HW_HOOKS.read()
        } else {
            VirtioPmemHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_res = hooks
            .probe_fn
            .and_then(|f| f(op, window_offset_4k, write_pattern));

        let mut m = self.meta.write();
        let (flush_ret, flushes_completed, readback_pattern) = match hw_res {
            Some((ret, completed, readback)) => {
                m.flushes_completed = completed;
                (ret, completed, readback)
            }
            None => m.eval_fallback_probe(window_offset_4k, write_pattern),
        };
        m.last_caller_pid = caller_pid;
        m.last_op = op;
        m.last_window_offset_4k = window_offset_4k;
        m.last_write_pattern = write_pattern;
        m.last_flush_ret = flush_ret;
        m.last_flushes_completed = flushes_completed;
        m.last_readback_pattern = readback_pattern;
        m.snap.flush_probes = m.snap.flush_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok((flush_ret, flushes_completed, readback_pattern))
    }

    /// Returns `(caller_pid, op, window_offset_4k, write_pattern, flush_ret, flushes_completed, readback_pattern)`
    /// recorded by the most recent VirtIO-pmem flush probe.
    #[inline]
    pub fn last_probe_record(&self) -> (u32, u32, u32, u64, u32, u32, u64) {
        let m = self.meta.read();
        (
            m.last_caller_pid,
            m.last_op,
            m.last_window_offset_4k,
            m.last_write_pattern,
            m.last_flush_ret,
            m.last_flushes_completed,
            m.last_readback_pattern,
        )
    }
}
