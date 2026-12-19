#![forbid(unsafe_code)]

//! Stage M184 (`v35.4.0`, Phase XXXVII) — PCI `BAR4` Capability Mapper, Heap-Allocated `16 KiB`
//! (`Box<[u8; 0x4000]>`) QEMU 7.2.22 `virtio-pmem-pci` (`1af4:105b`) `BAR4` MMIO Device Model,
//! Sparse Shadow Byte-Addressable Persistent Memory Window, `VirtioPmemAperture`, Compact `4 KiB`
//! Host `IoMem` Seeder, and Virtqueue `0` (`req_vq`) `FLUSH` Ring Processor.

#[path = "sim_bar4.rs"]
mod sim_bar4;
pub use sim_bar4::*;

use crate::consts::*;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use bus_pcie::{
    PciDevice, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

pub type ShadowDmaPages = [[u8; VIRTIO_PMEM_DMA_PAGE_BYTES]; VIRTIO_PMEM_DMA_PAGES];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

/// Sparse shadow backing for the `64 MiB`+ byte-addressable persistent memory window during host
/// tests (`SimulatedVirtioPmemBar4` and `4096B` `IoMem::alloc_ram_backed_test_window`), separating
/// volatile CPU store staging from `req_vq` `FLUSH`-committed durable persistence.
#[derive(Clone, Debug, Default)]
pub struct ShadowPmemWindow {
    pub staged_pages: BTreeMap<u32, u64>,
    pub persisted_pages: BTreeMap<u32, u64>,
    pub device_flushes: u64,
}

impl ShadowPmemWindow {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn write_u64_at_page(&mut self, window_offset_4k: u32, pattern: u64) {
        self.staged_pages.insert(window_offset_4k, pattern);
    }

    #[inline]
    pub fn read_u64_at_page(&self, window_offset_4k: u32) -> u64 {
        self.staged_pages
            .get(&window_offset_4k)
            .or_else(|| self.persisted_pages.get(&window_offset_4k))
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    pub fn read_persisted_u64_at_page(&self, window_offset_4k: u32) -> u64 {
        self.persisted_pages
            .get(&window_offset_4k)
            .copied()
            .unwrap_or(0)
    }

    pub fn commit_flush(&mut self) {
        for (&page_idx, &val) in &self.staged_pages {
            self.persisted_pages.insert(page_idx, val);
        }
        self.staged_pages.clear();
        self.device_flushes = self.device_flushes.saturating_add(1);
    }
}

/// Resolved `BAR4` register sub-region layout (`16 KiB` hardware/simulated vs. `4 KiB` host `IoMem`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VirtioPmemBarLayout {
    pub common_off: usize,
    pub isr_off: usize,
    pub device_off: usize,
    pub notify_off: usize,
    pub notify_mult: usize,
    pub bar_bytes: usize,
    pub compact_4k: bool,
}

impl VirtioPmemBarLayout {
    #[inline]
    pub const fn full_16k() -> Self {
        Self {
            common_off: VIRTIO_PMEM_COMMON_CFG_OFFSET,
            isr_off: VIRTIO_PMEM_ISR_CFG_OFFSET,
            device_off: VIRTIO_PMEM_DEVICE_CFG_OFFSET,
            notify_off: VIRTIO_PMEM_NOTIFY_CFG_OFFSET,
            notify_mult: VIRTIO_PMEM_NOTIFY_OFF_MULTIPLIER_DEFAULT,
            bar_bytes: VIRTIO_PMEM_BAR4_MMIO_BYTES,
            compact_4k: false,
        }
    }

    #[inline]
    pub const fn compact_4k() -> Self {
        Self {
            common_off: VIRTIO_PMEM_COMPACT_4K_COMMON_CFG_OFFSET,
            isr_off: VIRTIO_PMEM_COMPACT_4K_ISR_CFG_OFFSET,
            device_off: VIRTIO_PMEM_COMPACT_4K_DEVICE_CFG_OFFSET,
            notify_off: VIRTIO_PMEM_COMPACT_4K_NOTIFY_CFG_OFFSET,
            notify_mult: VIRTIO_PMEM_NOTIFY_OFF_MULTIPLIER_DEFAULT,
            bar_bytes: VIRTIO_PMEM_MIN_MMIO_BYTES,
            compact_4k: true,
        }
    }
}

pub(crate) fn map_virtio_pmem_bar4(
    dev: &PciDevice,
) -> Result<(usize, Revocable<IoMem>, Option<Revocable<IoMem>>, VirtioPmemBarLayout), KernReturn> {
    let common_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_COMMON_CFG).ok().flatten();
    let isr_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_ISR_CFG).ok().flatten();
    let device_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG).ok().flatten();
    let notify_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_NOTIFY_CFG).ok().flatten();

    let preferred_bar = common_cap
        .map(|c| c.bar as usize)
        .unwrap_or(VIRTIO_PMEM_BAR4_MMIO_INDEX);
    let mut chosen = None;
    for bar_idx in [preferred_bar, VIRTIO_PMEM_BAR4_MMIO_INDEX, 0, 1, 2, 3, 5] {
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            let len = mmio.try_access().map(|io| io.len()).unwrap_or(0);
            if len >= VIRTIO_PMEM_MIN_MMIO_BYTES {
                chosen = Some((bar_idx, mmio, len));
                break;
            }
        }
    }
    let (bar_index, bar4_mmio, bar_len) = chosen.ok_or(KernReturn::NotSupported)?;

    let mut layout = if bar_len >= VIRTIO_PMEM_BAR4_MMIO_BYTES {
        VirtioPmemBarLayout::full_16k()
    } else {
        VirtioPmemBarLayout::compact_4k()
    };
    layout.bar_bytes = bar_len;

    if let Some(cc) = common_cap {
        if (cc.bar as usize) == bar_index && (cc.offset as usize) + 0x38 <= bar_len {
            layout.common_off = cc.offset as usize;
        }
    }
    if let Some(ic) = isr_cap {
        if (ic.bar as usize) == bar_index && (ic.offset as usize) < bar_len {
            layout.isr_off = ic.offset as usize;
        }
    }
    if let Some(dc) = device_cap {
        if (dc.bar as usize) == bar_index && (dc.offset as usize) + VIRTIO_PMEM_CONFIG_BYTES <= bar_len {
            layout.device_off = dc.offset as usize;
        }
    }

    let mut separate_notify = None;
    if let Some(nc) = notify_cap {
        let mult = if nc.notify_off_multiplier == 0 {
            VIRTIO_PMEM_NOTIFY_OFF_MULTIPLIER_DEFAULT
        } else {
            nc.notify_off_multiplier as usize
        };
        if (nc.bar as usize) == bar_index && (nc.offset as usize) + 2 <= bar_len {
            layout.notify_off = nc.offset as usize;
            layout.notify_mult = mult;
        } else if (nc.bar as usize) != bar_index {
            let n_mmio = kfail(dev.map_bar_mmio(nc.bar as usize))?;
            layout.notify_off = nc.offset as usize;
            layout.notify_mult = mult;
            separate_notify = Some(n_mmio);
        }
    }
    Ok((bar_index, bar4_mmio, separate_notify, layout))
}

pub(crate) fn read_pci_aer_and_ats_offsets(dev: &PciDevice) -> (u16, u16) {
    let (mut aer_off, mut ats_off) = (
        VIRTIO_PMEM_QEMU_AER_CAP_OFFSET_DEFAULT,
        VIRTIO_PMEM_QEMU_ATS_CAP_OFFSET_DEFAULT,
    );
    let mut ptr = PCI_EXT_CAP_OFFSET_START;
    for _ in 0..PCI_EXT_CAP_MAX_HOPS {
        if !(PCI_EXT_CAP_OFFSET_START..=0x0FF0).contains(&ptr) || (ptr & 3) != 0 {
            break;
        }
        let Ok(hdr) = dev.read_cfg_u32(ptr) else { break };
        if hdr == 0 || hdr == u32::MAX {
            break;
        }
        let cap_id = (hdr & 0xFFFF) as u16;
        if cap_id == PCI_EXT_CAP_ID_AER {
            aer_off = ptr as u16;
        } else if cap_id == PCI_EXT_CAP_ID_ATS {
            ats_off = ptr as u16;
        }
        ptr = ((hdr >> 20) & 0x0FFC) as usize;
    }
    (aer_off, ats_off)
}

/// Passive RAM-backed `4096`-byte host `IoMem` companion state for `from_mmio_for_test`.
pub struct PassiveRamVirtioPmemState {
    pub cfg: VirtioPmemConfigWire,
    pub window: ShadowPmemWindow,
    pub dev_used_idx: u16,
}

impl PassiveRamVirtioPmemState {
    pub fn new(cfg: VirtioPmemConfigWire) -> Self {
        Self {
            cfg,
            window: ShadowPmemWindow::new(),
            dev_used_idx: 0,
        }
    }
}

#[path = "sim_p65.rs"]
mod sim_p65;
pub use self::sim_p65::*;
