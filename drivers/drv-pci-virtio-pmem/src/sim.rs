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

/// Hardware (`16 KiB` `BAR4` / `4 KiB` host `IoMem`) or simulated `BAR4` MMIO aperture.
pub enum VirtioPmemAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedVirtioPmemBar4>),
}

impl VirtioPmemAperture {
    pub fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(b) => Ok(b.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(s) => Ok(s.regs.len()),
        }
    }

    pub fn read_u8(&mut self, off: usize) -> Result<u8, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u8(off))
            }
            Self::Simulated(s) => s.read_u8(off),
        }
    }

    pub fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.write_u8(off, val))
            }
            Self::Simulated(s) => s.write_u8(off, val),
        }
    }

    pub fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 1) != 0 || off + 2 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u16(off))
            }
            Self::Simulated(s) => s.read_u16(off),
        }
    }

    pub fn write_u16(&mut self, off: usize, val: u16) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 1) != 0 || off + 2 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.write_u16(off, val))
            }
            Self::Simulated(s) => s.write_u16(off, val),
        }
    }

    pub fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 3) != 0 || off + 4 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u32(off))
            }
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 3) != 0 || off + 4 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.write_u32(off, val))
            }
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }

    pub fn read_u64(&self, off: usize) -> Result<u64, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 7) != 0 || off + 8 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u64(off))
            }
            Self::Simulated(s) => s.read_u64(off),
        }
    }
}

/// Seeds a `4096`-byte `IoMem::alloc_ram_backed_test_window(4096)` with VirtIO 1.2 `COMMON_CFG`
/// (`+0x0000`), `ISR_CFG` (`+0x0100`), `16B` `virtio_pmem_config` (`+0x0200`), and `NOTIFY_CFG` (`+0x0300`).
pub fn seed_compact_4k_bar4_window(
    io: &IoMem,
    cfg: &VirtioPmemConfigWire,
    device_off: usize,
    notify_off: usize,
) -> Result<(), KernReturn> {
    if io.len() < VIRTIO_PMEM_MIN_MMIO_BYTES {
        return Err(KernReturn::NotSupported);
    }
    kfail(io.write_u32(COMMON_CFG_DF, VIRTIO_PMEM_QEMU_DF1_DEFAULT))?;
    kfail(io.write_u16(COMMON_CFG_MSIX, VIRTIO_MSI_NO_VECTOR))?;
    kfail(io.write_u16(COMMON_CFG_NUMQ, VIRTIO_PMEM_QEMU_NUM_QUEUES))?;
    kfail(io.write_u16(COMMON_CFG_Q_SIZE, VIRTIO_PMEM_QUEUE_SIZE_DEFAULT))?;
    kfail(io.write_u16(COMMON_CFG_Q_MSIX, VIRTIO_MSI_NO_VECTOR))?;
    let raw_cfg = cfg.encode();
    for off in (0..VIRTIO_PMEM_CONFIG_BYTES).step_by(4) {
        let w = u32::from_le_bytes([raw_cfg[off], raw_cfg[off + 1], raw_cfg[off + 2], raw_cfg[off + 3]]);
        kfail(io.write_u32(device_off + off, w))?;
    }
    kfail(io.write_u16(notify_off, VIRTIO_PMEM_NOTIFY_DOORBELL_IDLE))
}

/// Processes pending Split Virtqueue `0` (`req_vq`) 2-descriptor `FLUSH` chains in `shadow_dma`.
pub fn process_shadow_virtqueue0(
    shadow_dma: &mut ShadowDmaPages,
    page3_bus_addr: u64,
    q_size: u16,
    dev_used_idx: &mut u16,
    window: &mut ShadowPmemWindow,
) -> Result<usize, KernReturn> {
    if q_size < 2 {
        return Err(KernReturn::NotSupported);
    }
    let avail_idx = u16::from_le_bytes([
        shadow_dma[VIRTIO_PMEM_DMA_AVAIL_PAGE_IDX][VRING_AVAIL_IDX_OFF],
        shadow_dma[VIRTIO_PMEM_DMA_AVAIL_PAGE_IDX][VRING_AVAIL_IDX_OFF + 1],
    ]);
    let mut processed = 0usize;
    while *dev_used_idx != avail_idx && processed < (q_size as usize) {
        let a_off = VRING_AVAIL_RING_OFF + ((*dev_used_idx % q_size) as usize) * 2;
        if a_off + 2 > VIRTIO_PMEM_DMA_PAGE_BYTES {
            return Err(KernReturn::Failure);
        }
        let head = u16::from_le_bytes([
            shadow_dma[VIRTIO_PMEM_DMA_AVAIL_PAGE_IDX][a_off],
            shadow_dma[VIRTIO_PMEM_DMA_AVAIL_PAGE_IDX][a_off + 1],
        ]);
        if head >= q_size {
            return Err(KernReturn::Failure);
        }

        let d0 =
            &shadow_dma[VIRTIO_PMEM_DMA_DESC_PAGE_IDX][(head as usize) * 16..(head as usize) * 16 + 16];
        let req_addr = u64::from_le_bytes([d0[0], d0[1], d0[2], d0[3], d0[4], d0[5], d0[6], d0[7]]);
        let req_len = u32::from_le_bytes([d0[8], d0[9], d0[10], d0[11]]) as usize;
        let flags0 = u16::from_le_bytes([d0[12], d0[13]]);
        let next0 = u16::from_le_bytes([d0[14], d0[15]]);
        if (flags0 & VRING_DESC_F_NEXT) == 0
            || (flags0 & VRING_DESC_F_WRITE) != 0
            || req_len < VIRTIO_PMEM_REQ_BYTES
            || next0 >= q_size
        {
            return Err(KernReturn::Failure);
        }

        let d1 =
            &shadow_dma[VIRTIO_PMEM_DMA_DESC_PAGE_IDX][(next0 as usize) * 16..(next0 as usize) * 16 + 16];
        let resp_addr = u64::from_le_bytes([d1[0], d1[1], d1[2], d1[3], d1[4], d1[5], d1[6], d1[7]]);
        let resp_len = u32::from_le_bytes([d1[8], d1[9], d1[10], d1[11]]) as usize;
        let flags1 = u16::from_le_bytes([d1[12], d1[13]]);
        if (flags1 & VRING_DESC_F_WRITE) == 0 || resp_len < VIRTIO_PMEM_RESP_BYTES {
            return Err(KernReturn::Failure);
        }

        let req_off = req_addr
            .checked_sub(page3_bus_addr)
            .map(|v| v as usize)
            .ok_or(KernReturn::Failure)?;
        let resp_off = resp_addr
            .checked_sub(page3_bus_addr)
            .map(|v| v as usize)
            .ok_or(KernReturn::Failure)?;
        if req_off.saturating_add(VIRTIO_PMEM_REQ_BYTES) > VIRTIO_PMEM_DMA_PAGE_BYTES
            || resp_off.saturating_add(VIRTIO_PMEM_RESP_BYTES) > VIRTIO_PMEM_DMA_PAGE_BYTES
        {
            return Err(KernReturn::Failure);
        }

        let req = VirtioPmemReqWire::decode(
            &shadow_dma[VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX][req_off..req_off + VIRTIO_PMEM_REQ_BYTES],
        )
        .ok_or(KernReturn::Failure)?;
        let resp = eval_qemu_virtio_pmem_req(&req);
        if resp.ret == VIRTIO_PMEM_RESP_RET_OK {
            window.commit_flush();
        }
        shadow_dma[VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX][resp_off..resp_off + VIRTIO_PMEM_RESP_BYTES]
            .copy_from_slice(&resp.encode());

        let u_off = VRING_USED_RING_OFF + ((*dev_used_idx % q_size) as usize) * VRING_USED_ELEM_STRIDE;
        shadow_dma[VIRTIO_PMEM_DMA_USED_PAGE_IDX][u_off..u_off + 4]
            .copy_from_slice(&(head as u32).to_le_bytes());
        shadow_dma[VIRTIO_PMEM_DMA_USED_PAGE_IDX][u_off + 4..u_off + 8]
            .copy_from_slice(&(VIRTIO_PMEM_RESP_BYTES as u32).to_le_bytes());
        *dev_used_idx = dev_used_idx.wrapping_add(1);
        shadow_dma[VIRTIO_PMEM_DMA_USED_PAGE_IDX][VRING_USED_IDX_OFF..VRING_USED_IDX_OFF + 2]
            .copy_from_slice(&dev_used_idx.to_le_bytes());
        processed += 1;
    }
    Ok(processed)
}
