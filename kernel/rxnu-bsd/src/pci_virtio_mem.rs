#![forbid(unsafe_code)]

//! Stage M179 (`v34.4.0`, Phase XXXVI) — 100% `#![forbid(unsafe_code)]` BSD `/dev/vmem0` VirtIO
//! 1.2 §5.15 Hotplug Memory Expander (`virtio-mem-pci`, `1af4:1058`, Secondary PCIe Bus `03:00.0`
//! behind `00:1e.2` `pcie-root-port` `rp3`, Intel VT-d Domain `36`, `IOVA = 0x4D00_0000`) Device
//! Introspection & Sub-Block Plug/Unplug/State Probe Character Device Subsystem, Hardware Bridge
//! Hooks, Deterministic 32-Bit Block-Bitmap Fallback (`32 x 2 MiB = 64 MiB`, `16 MiB` Quota),
//! Human-Readable Status `read`/`pread` Snapshot, and Lock-Free `SeqLock` Telemetry
//! (`sysctl [1, 260]` `kern.pci_virtio_mem_summary`).

#[path = "pci_virtio_mem_ext.rs"]
mod pci_virtio_mem_ext;

use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_virtio_mem_consts::*;

/// Hardware VirtIO-mem (`1af4:1058`)
/// `(pci_bus, region_base_pa, region_size_bytes, block_size_bytes, plugged_mb, dma_iova_base)`
/// device query callback registered by `virtio_mem_boot.rs`.
pub type VirtioMemHwInfoFn = fn() -> Option<(u8, u64, u64, u32, u32, u64)>;

/// Hardware VirtIO-mem (`1af4:1058`) sub-block request virtqueue probe callback
/// `(req_type, nb_blocks, block_offset_idx) -> Some((resp_type, state, plugged_bytes, requested_bytes))`
/// registered by `virtio_mem_boot.rs`.
pub type VirtioMemHwProbeFn = fn(u16, u16, u32) -> Option<(u32, u32, u64, u64)>;

#[derive(Clone, Copy)]
struct VirtioMemHwHooks {
    info_fn: Option<VirtioMemHwInfoFn>,
    probe_fn: Option<VirtioMemHwProbeFn>,
}

impl VirtioMemHwHooks {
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

static HAS_PCI_VIRTIO_MEM_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_VIRTIO_MEM_HW_HOOKS: IrqRwLock<VirtioMemHwHooks> =
    IrqRwLock::new(VirtioMemHwHooks::empty());

/// Global static `/dev/vmem0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_VIRTIO_MEM: PciVirtioMemSubsystem = PciVirtioMemSubsystem::new();

/// Registers live PCI `1af4:1058` (`virtio-mem-pci`) device info and sub-block plug/unplug/state
/// probe bridge callbacks from `virtio_mem_boot.rs`.
pub fn register_pci_virtio_mem_hw_hooks(
    info_fn: Option<VirtioMemHwInfoFn>,
    probe_fn: Option<VirtioMemHwProbeFn>,
) {
    let hooks = VirtioMemHwHooks { info_fn, probe_fn };
    let present = hooks.is_present();
    *GLOBAL_PCI_VIRTIO_MEM_HW_HOOKS.write() = hooks;
    HAS_PCI_VIRTIO_MEM_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCI `virtio-mem-pci` (`1af4:1058`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_virtio_mem() -> bool {
    HAS_PCI_VIRTIO_MEM_HW_HOOKS.load(Ordering::Acquire)
}

#[inline]
const fn subblock_range_mask(block_offset_idx: u32, nb_blocks: u16) -> u32 {
    if nb_blocks == 0 || block_offset_idx >= VMEM_MAX_SUBBLOCKS {
        0
    } else if nb_blocks as u32 >= VMEM_MAX_SUBBLOCKS && block_offset_idx == 0 {
        u32::MAX
    } else {
        ((1u32 << (nb_blocks as u32)) - 1) << block_offset_idx
    }
}

#[inline]
const fn subblock_range_state(bitmap: u32, mask: u32) -> u32 {
    if mask == 0 {
        return if bitmap == 0 {
            VIRTIO_MEM_STATE_UNPLUGGED
        } else {
            VIRTIO_MEM_STATE_MIXED
        };
    }
    let masked = bitmap & mask;
    if masked == mask {
        VIRTIO_MEM_STATE_PLUGGED
    } else if masked == 0 {
        VIRTIO_MEM_STATE_UNPLUGGED
    } else {
        VIRTIO_MEM_STATE_MIXED
    }
}

#[inline]
const fn seed_bitmap_from_plugged_mb(plugged_mb: u32, block_size_bytes: u32) -> u32 {
    let block_mb = block_size_bytes / (1024 * 1024);
    if plugged_mb == 0 || block_mb == 0 {
        return 0;
    }
    let blocks = plugged_mb / block_mb;
    if blocks >= VMEM_MAX_SUBBLOCKS {
        u32::MAX
    } else {
        (1u32 << blocks) - 1
    }
}

struct PciVirtioMemMeta {
    hw_attached: bool,
    plugged_bitmap: u32,
    requested_bytes: u64,
    last_caller_pid: u32,
    last_req_type: u16,
    last_nb_blocks: u16,
    last_block_offset_idx: u32,
    last_resp_type: u32,
    last_state: u32,
    last_plugged_bytes: u64,
    last_requested_bytes: u64,
    snap: PciVirtioMemBsdTelemetrySnapshot,
}

impl PciVirtioMemMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            plugged_bitmap: 0,
            requested_bytes: VMEM_REQUESTED_BYTES_DEFAULT,
            last_caller_pid: 0,
            last_req_type: 0,
            last_nb_blocks: 0,
            last_block_offset_idx: 0,
            last_resp_type: VIRTIO_MEM_RESP_ACK,
            last_state: VIRTIO_MEM_STATE_UNPLUGGED,
            last_plugged_bytes: 0,
            last_requested_bytes: VMEM_REQUESTED_BYTES_DEFAULT,
            snap: PciVirtioMemBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciVirtioMemBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }

    fn eval_fallback_probe(
        &mut self,
        req_type: u16,
        nb_blocks: u16,
        block_offset_idx: u32,
    ) -> (u32, u32, u64, u64) {
        let block_bytes = u64::from(self.snap.block_size_bytes);
        let requested_bytes = self.requested_bytes;
        let mask = subblock_range_mask(block_offset_idx, nb_blocks);
        let (resp_type, state) = match req_type {
            VIRTIO_MEM_REQ_PLUG => {
                let candidate = self.plugged_bitmap | mask;
                let candidate_bytes = u64::from(candidate.count_ones()).saturating_mul(block_bytes);
                if candidate_bytes <= requested_bytes {
                    self.plugged_bitmap = candidate;
                    (VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_PLUGGED)
                } else {
                    (VIRTIO_MEM_RESP_NACK, subblock_range_state(self.plugged_bitmap, mask))
                }
            }
            VIRTIO_MEM_REQ_UNPLUG => {
                self.plugged_bitmap &= !mask;
                (VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_UNPLUGGED)
            }
            VIRTIO_MEM_REQ_UNPLUG_ALL => {
                self.plugged_bitmap = 0;
                (VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_UNPLUGGED)
            }
            _ => (VIRTIO_MEM_RESP_ACK, subblock_range_state(self.plugged_bitmap, mask)),
        };
        let plugged_bytes =
            u64::from(self.plugged_bitmap.count_ones()).saturating_mul(block_bytes);
        (resp_type, state, plugged_bytes, requested_bytes)
    }
}

/// Kernel-wide `/dev/vmem0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live VirtIO-mem (`1af4:1058`) secondary PCIe bus MMIO & virtqueue request probe
/// bridge hooks, deterministic 32-bit sub-block bitmap fallback (`32 x 2 MiB = 64 MiB`,
/// `16 MiB` requested quota), and lock-free `SeqLock<PciVirtioMemBsdTelemetrySnapshot>` telemetry.
pub struct PciVirtioMemSubsystem {
    telemetry_seqlock: SeqLock<PciVirtioMemBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciVirtioMemMeta>,
}

impl Default for PciVirtioMemSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciVirtioMemSubsystem {
    /// Const-constructible `/dev/vmem0` subsystem initialized to VirtIO-mem `1af4:1058`, secondary
    /// PCIe `pci_bus = 3` (`03:00.0` behind `00:1e.2` `rp3`), `region_base_pa = 0x1_0000_0000`
    /// (`4 GiB`), `region_size_bytes = 64 MiB`, `block_size_bytes = 2 MiB`, `plugged_mb = 0`,
    /// `dma_iova_base = 0x4D00_0000`, and Intel VT-d Domain `36`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciVirtioMemBsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciVirtioMemMeta::new()),
        }
    }

    /// Synchronizes PCI `1af4:1058` (`virtio-mem-pci`) presence, secondary PCIe bus number,
    /// hotplug region base PA, region span bytes, sub-block size bytes, plugged MiB, VT-d DMA IOVA
    /// base, and Intel VT-d domain (`36`).
    #[allow(clippy::too_many_arguments)]
    pub fn attach_pci_presence(
        &self,
        online: bool,
        pci_bus: u8,
        region_base_pa: u64,
        region_size_bytes: u64,
        block_size_bytes: u32,
        plugged_mb: u32,
        dma_iova_base: u64,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_virtio_mem();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.pci_bus = if pci_bus == 0 { VMEM_SECONDARY_BUS_DEFAULT } else { pci_bus };
        m.snap.region_base_pa =
            if region_base_pa == 0 { VMEM_REGION_BASE_PA_DEFAULT } else { region_base_pa };
        m.snap.region_size_bytes = if region_size_bytes == 0 {
            VMEM_REGION_SIZE_BYTES_DEFAULT
        } else {
            region_size_bytes
        };
        m.snap.block_size_bytes =
            if block_size_bytes == 0 { VMEM_BLOCK_SIZE_BYTES_DEFAULT } else { block_size_bytes };
        m.snap.plugged_mb = plugged_mb;
        m.plugged_bitmap = seed_bitmap_from_plugged_mb(plugged_mb, m.snap.block_size_bytes);
        m.snap.dma_iova_base =
            if dma_iova_base == 0 { VMEM_DMA_IOVA_BASE_DEFAULT } else { dma_iova_base };
        m.snap.vtd_domain = if vtd_domain == 0 { VMEM_VTD_DOMAIN_ID } else { vtd_domain };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `virtio-mem-pci` (`1af4:1058`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_virtio_mem()
    }

    /// Returns the deterministic 32-bit sub-block bitmap tracked when no hardware probe hook is set.
    #[inline]
    pub fn plugged_bitmap(&self) -> u32 {
        self.meta.read().plugged_bitmap
    }

    /// Samples `(pci_bus, region_base_pa, region_size_bytes, block_size_bytes, plugged_mb, dma_iova_base)`
    /// via `VirtioMemHwInfoFn` when registered, increments `info_queries` in `SeqLock`, and returns
    /// `VirtioMemInfoWire`.
    pub fn query_device_info_raw(&self) -> VirtioMemInfoWire {
        let hooks = if HAS_PCI_VIRTIO_MEM_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_VIRTIO_MEM_HW_HOOKS.read()
        } else {
            VirtioMemHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.write();
        if let Some((pci_bus, base_pa, size_bytes, block_bytes, plugged_mb, iova_base)) = hw_info {
            if pci_bus != 0 {
                m.snap.pci_bus = pci_bus;
            }
            if base_pa != 0 {
                m.snap.region_base_pa = base_pa;
            }
            if size_bytes != 0 {
                m.snap.region_size_bytes = size_bytes;
            }
            if block_bytes != 0 {
                m.snap.block_size_bytes = block_bytes;
            }
            m.snap.plugged_mb = plugged_mb;
            if iova_base != 0 {
                m.snap.dma_iova_base = iova_base;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        VirtioMemInfoWire::new(
            VMEM_BSD_VENDOR_ID,
            VMEM_BSD_DEVICE_ID,
            snap.vtd_domain,
            snap.pci_bus,
            u8::from(snap.hw_pci),
            snap.region_base_pa,
            snap.region_size_bytes,
            snap.block_size_bytes,
            snap.plugged_mb,
            snap.dma_iova_base,
        )
    }

    /// Alias matching `query_controller_info_raw()` across BSD PCI character device subsystems.
    #[inline]
    pub fn query_controller_info_raw(&self) -> VirtioMemInfoWire {
        self.query_device_info_raw()
    }

    /// Superuser-gated (`caller_euid == 0`, else `Errno::Eperm`) VirtIO-mem sub-block probe:
    /// validates `req_type <= 3`, `block_offset_idx < 32`, and (for `req_type != 2`)
    /// `1 <= nb_blocks <= 32` with `block_offset_idx + nb_blocks <= 32` (`Errno::Einval`
    /// otherwise), invokes `VirtioMemHwProbeFn` when registered (or deterministic 32-bit
    /// block-bitmap fallback up to `16 MiB` `requested_bytes`), updates `plugged_mb`, increments
    /// `plug_probes`, and updates `SeqLock`.
    pub fn submit_plug_probe_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req_type: u16,
        nb_blocks: u16,
        block_offset_idx: u32,
    ) -> BsdResult<(u32, u32, u64, u64)> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if req_type > VIRTIO_MEM_REQ_STATE || block_offset_idx >= VMEM_MAX_SUBBLOCKS {
            return Err(Errno::Einval);
        }
        if req_type != VIRTIO_MEM_REQ_UNPLUG_ALL {
            let nb = u32::from(nb_blocks);
            if nb == 0
                || nb > VMEM_MAX_SUBBLOCKS
                || block_offset_idx.saturating_add(nb) > VMEM_MAX_SUBBLOCKS
            {
                return Err(Errno::Einval);
            }
        }

        let hooks = if HAS_PCI_VIRTIO_MEM_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_VIRTIO_MEM_HW_HOOKS.read()
        } else {
            VirtioMemHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_res = hooks
            .probe_fn
            .and_then(|f| f(req_type, nb_blocks, block_offset_idx));

        let mut m = self.meta.write();
        let (resp_type, state, plugged_bytes, requested_bytes) = match hw_res {
            Some(res) => res,
            None => m.eval_fallback_probe(req_type, nb_blocks, block_offset_idx),
        };
        m.last_caller_pid = caller_pid;
        m.last_req_type = req_type;
        m.last_nb_blocks = nb_blocks;
        m.last_block_offset_idx = block_offset_idx;
        m.last_resp_type = resp_type;
        m.last_state = state;
        m.last_plugged_bytes = plugged_bytes;
        m.last_requested_bytes = requested_bytes;
        m.snap.plugged_mb = (plugged_bytes / (1024 * 1024)) as u32;
        m.snap.plug_probes = m.snap.plug_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok((resp_type, state, plugged_bytes, requested_bytes))
    }

    /// Returns `(caller_pid, req_type, nb_blocks, block_offset_idx, resp_type, state, plugged_bytes, requested_bytes)`
    /// recorded by the most recent VirtIO-mem plug/unplug/state probe.
    #[inline]
    pub fn last_probe_record(&self) -> (u32, u16, u16, u32, u32, u32, u64, u64) {
        let m = self.meta.read();
        (
            m.last_caller_pid,
            m.last_req_type,
            m.last_nb_blocks,
            m.last_block_offset_idx,
            m.last_resp_type,
            m.last_state,
            m.last_plugged_bytes,
            m.last_requested_bytes,
        )
    }
}
