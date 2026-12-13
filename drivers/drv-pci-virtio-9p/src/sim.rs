#![forbid(unsafe_code)]

//! Stage M204 (`v39.4.0`, Phase XLI) — PCI `BAR4` Capability Mapper, Heap-Allocated `16 KiB`
//! QEMU 7.2.22 `virtio-9p-pci` (`1af4:1049`) `BAR4` MMIO Device Model (`COMMON_CFG +0x0000`,
//! `ISR_CFG +0x1000`, `DEVICE_CFG +0x2000`, `NOTIFY_CFG +0x3000`), Pure `9P2000.L` IPC Tag RPC
//! Server (`Tversion`/`Rversion`, `Tattach`/`Rattach`/`Rlerror`, `Tclunk`/`Rclunk`), Compact
//! `4096`-Byte Host `IoMem` Seeder, and Split Virtqueue `0` Ring Processor.

use crate::consts::*;
use alloc::boxed::Box;
use alloc::vec;
use bus_pcie::{
    PciDevice, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

pub type ShadowDmaPages = [[u8; VIRTIO_9P_DMA_PAGE_BYTES]; VIRTIO_9P_DMA_PAGES];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

/// Pure `9P2000.L` IPC Tag RPC responder modeling QEMU 7.2.22 `hw/9pfs/9p.c` (`virtio-9p-pci`).
#[derive(Copy, Clone, Debug)]
pub struct SimP9ServerState {
    pub negotiated_msize: u32,
    pub attached_fid: Option<u32>,
    pub root_qid: P9QidWire,
    pub attach_lerror: Option<u32>,
    pub rpcs_handled: u64,
}

impl Default for SimP9ServerState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SimP9ServerState {
    #[inline]
    pub const fn new(attach_lerror: Option<u32>) -> Self {
        Self {
            negotiated_msize: P9_DEFAULT_MSIZE,
            attached_fid: None,
            root_qid: P9QidWire::root_dir_default(),
            attach_lerror,
            rpcs_handled: 0,
        }
    }

    fn write_rlerror(tag: u16, ecode: u32, out: &mut [u8]) -> Option<usize> {
        if out.len() < P9_RLERROR_WIRE_BYTES {
            return None;
        }
        out[0..7].copy_from_slice(
            &P9HeaderWire::new(P9_RLERROR_WIRE_BYTES as u32, P9_RLERROR, tag).encode(),
        );
        out[7..11].copy_from_slice(&ecode.to_le_bytes());
        Some(P9_RLERROR_WIRE_BYTES)
    }

    pub fn handle_pdu(&mut self, req: &[u8], out: &mut [u8]) -> Option<usize> {
        let hdr = P9HeaderWire::decode(req)?;
        let pdu_len = hdr.size as usize;
        if pdu_len < P9_HEADER_BYTES || pdu_len > req.len() {
            return None;
        }
        let pdu = &req[..pdu_len];
        self.rpcs_handled = self.rpcs_handled.saturating_add(1);

        match hdr.ptype {
            P9_TVERSION => {
                let ver = P9VersionWire::decode(pdu)?;
                if ver.version != P9_VERSION_STR || out.len() < P9VersionWire::SIZE {
                    return Self::write_rlerror(hdr.tag, 22, out);
                }
                let neg = ver.msize.clamp(P9_QEMU_MIN_MSIZE, P9_DEFAULT_MSIZE);
                self.negotiated_msize = neg;
                self.attached_fid = None;
                let reply = P9VersionWire {
                    ptype: P9_RVERSION,
                    tag: hdr.tag,
                    msize: neg,
                    version: P9_VERSION_STR,
                };
                out[..P9VersionWire::SIZE].copy_from_slice(&reply.encode());
                Some(P9VersionWire::SIZE)
            }
            P9_TATTACH => {
                let tatt = P9TattachWire::decode(pdu)?;
                if let Some(ecode) = self.attach_lerror {
                    return Self::write_rlerror(hdr.tag, ecode, out);
                }
                if out.len() < P9_RATTACH_WIRE_BYTES {
                    return None;
                }
                self.attached_fid = Some(tatt.fid);
                out[0..7].copy_from_slice(
                    &P9HeaderWire::new(P9_RATTACH_WIRE_BYTES as u32, P9_RATTACH, hdr.tag).encode(),
                );
                out[7..20].copy_from_slice(&self.root_qid.encode());
                Some(P9_RATTACH_WIRE_BYTES)
            }
            P9_TCLUNK => {
                let tclk = P9TclunkWire::decode(pdu)?;
                if self.attached_fid != Some(tclk.fid) {
                    return Self::write_rlerror(hdr.tag, 9, out);
                }
                if out.len() < P9_RCLUNK_WIRE_BYTES {
                    return None;
                }
                self.attached_fid = None;
                out[0..7].copy_from_slice(
                    &P9HeaderWire::new(P9_RCLUNK_WIRE_BYTES as u32, P9_RCLUNK, hdr.tag).encode(),
                );
                Some(P9_RCLUNK_WIRE_BYTES)
            }
            _ => Self::write_rlerror(hdr.tag, 95, out),
        }
    }
}

/// Resolved `BAR4` register sub-region layout (`16 KiB` hardware/simulated vs. `4 KiB` host `IoMem`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Virtio9pBarLayout {
    pub common_off: usize,
    pub isr_off: usize,
    pub device_off: usize,
    pub notify_off: usize,
    pub notify_mult: usize,
    pub bar_bytes: usize,
    pub compact_4k: bool,
}

impl Virtio9pBarLayout {
    #[inline]
    pub const fn full_16k() -> Self {
        Self {
            common_off: VIRTIO_9P_COMMON_CFG_OFFSET,
            isr_off: VIRTIO_9P_ISR_CFG_OFFSET,
            device_off: VIRTIO_9P_DEVICE_CFG_OFFSET,
            notify_off: VIRTIO_9P_NOTIFY_CFG_OFFSET,
            notify_mult: VIRTIO_9P_NOTIFY_OFF_MULTIPLIER_DEFAULT,
            bar_bytes: VIRTIO_9P_BAR4_MMIO_BYTES,
            compact_4k: false,
        }
    }

    #[inline]
    pub const fn compact_4k() -> Self {
        Self {
            common_off: VIRTIO_9P_COMPACT_4K_COMMON_CFG_OFFSET,
            isr_off: VIRTIO_9P_COMPACT_4K_ISR_CFG_OFFSET,
            device_off: VIRTIO_9P_COMPACT_4K_DEVICE_CFG_OFFSET,
            notify_off: VIRTIO_9P_COMPACT_4K_NOTIFY_CFG_OFFSET,
            notify_mult: VIRTIO_9P_NOTIFY_OFF_MULTIPLIER_DEFAULT,
            bar_bytes: VIRTIO_9P_MIN_MMIO_BYTES,
            compact_4k: true,
        }
    }
}

pub(crate) fn map_virtio_9p_bar4(
    dev: &PciDevice,
) -> Result<(usize, Revocable<IoMem>, Option<Revocable<IoMem>>, Virtio9pBarLayout), KernReturn> {
    let common_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_COMMON_CFG).ok().flatten();
    let isr_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_ISR_CFG).ok().flatten();
    let device_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG).ok().flatten();
    let notify_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_NOTIFY_CFG).ok().flatten();

    let preferred_bar = common_cap.map(|c| c.bar as usize).unwrap_or(VIRTIO_9P_BAR4_MMIO_INDEX);
    let mut chosen = None;
    for bar_idx in [preferred_bar, VIRTIO_9P_BAR4_MMIO_INDEX, 0, 2, 3, 5, 1] {
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            let len = mmio.try_access().map(|io| io.len()).unwrap_or(0);
            if len >= VIRTIO_9P_MIN_MMIO_BYTES {
                chosen = Some((bar_idx, mmio, len));
                break;
            }
        }
    }
    let (bar_index, bar4_mmio, bar_len) = chosen.ok_or(KernReturn::NotSupported)?;

    let mut layout = if bar_len >= VIRTIO_9P_BAR4_MMIO_BYTES {
        Virtio9pBarLayout::full_16k()
    } else {
        Virtio9pBarLayout::compact_4k()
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
        if (dc.bar as usize) == bar_index && (dc.offset as usize) + 4 <= bar_len {
            layout.device_off = dc.offset as usize;
        }
    }

    let mut separate_notify = None;
    if let Some(nc) = notify_cap {
        let mult = if nc.notify_off_multiplier == 0 {
            VIRTIO_9P_NOTIFY_OFF_MULTIPLIER_DEFAULT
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
        VIRTIO_9P_QEMU_AER_CAP_OFFSET_DEFAULT,
        VIRTIO_9P_QEMU_ATS_CAP_OFFSET_DEFAULT,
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
pub struct PassiveRamVirtio9pState {
    pub cfg: Virtio9pConfigWire,
    pub server: SimP9ServerState,
    pub dev_used_idx: u16,
}

impl PassiveRamVirtio9pState {
    pub fn new(cfg: Virtio9pConfigWire) -> Self {
        Self { cfg, server: SimP9ServerState::new(None), dev_used_idx: 0 }
    }
}

/// Hardware (`16 KiB` `BAR4` / `4 KiB` host `IoMem`) or simulated `BAR4` MMIO aperture.
pub enum Virtio9pAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedVirtio9pBar4>),
}

impl Virtio9pAperture {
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
                if off >= io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.read_u8(off))
            }
            Self::Simulated(s) => s.read_u8(off),
        }
    }

    pub fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.write_u8(off, val))
            }
            Self::Simulated(s) => s.write_u8(off, val),
        }
    }

    pub fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 1) != 0 || off + 2 > io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.read_u16(off))
            }
            Self::Simulated(s) => s.read_u16(off),
        }
    }

    pub fn write_u16(&mut self, off: usize, val: u16) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 1) != 0 || off + 2 > io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.write_u16(off, val))
            }
            Self::Simulated(s) => s.write_u16(off, val),
        }
    }

    pub fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 3) != 0 || off + 4 > io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.read_u32(off))
            }
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 3) != 0 || off + 4 > io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.write_u32(off, val))
            }
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }
}

/// Seeds a `4096`-byte `IoMem::alloc_ram_backed_test_window(4096)` with VirtIO 1.2 `COMMON_CFG`
/// (`+0x0000`), `ISR_CFG` (`+0x0100`), `virtio_9p_config` (`+0x0200`), and `NOTIFY_CFG` (`+0x0300`).
pub fn seed_compact_4k_bar4_window(
    io: &IoMem,
    cfg: &Virtio9pConfigWire,
    device_off: usize,
    notify_off: usize,
) -> Result<(), KernReturn> {
    if io.len() < VIRTIO_9P_MIN_MMIO_BYTES {
        return Err(KernReturn::NotSupported);
    }
    kfail(io.write_u32(COMMON_CFG_DF, VIRTIO_9P_QEMU_DF1_DEFAULT))?;
    kfail(io.write_u16(COMMON_CFG_MSIX, VIRTIO_MSI_NO_VECTOR))?;
    kfail(io.write_u16(COMMON_CFG_NUMQ, VIRTIO_9P_QEMU_NUM_QUEUES))?;
    kfail(io.write_u16(COMMON_CFG_Q_SIZE, VIRTIO_9P_QUEUE_SIZE_DEFAULT))?;
    kfail(io.write_u16(COMMON_CFG_Q_MSIX, VIRTIO_MSI_NO_VECTOR))?;
    let raw_cfg = cfg.encode();
    for (idx, &b) in raw_cfg.iter().enumerate() {
        kfail(io.write_u8(device_off + idx, b))?;
    }
    kfail(io.write_u16(notify_off, VIRTIO_9P_NOTIFY_DOORBELL_IDLE))
}

/// Processes pending Split Virtqueue `0` 2-descriptor `9P2000.L` RPC chains in `shadow_dma`.
pub fn process_shadow_virtqueue0(
    shadow_dma: &mut ShadowDmaPages,
    page3_bus_addr: u64,
    q_size: u16,
    dev_used_idx: &mut u16,
    server: &mut SimP9ServerState,
) -> Result<usize, KernReturn> {
    if q_size < 2 {
        return Err(KernReturn::NotSupported);
    }
    let avail_idx = u16::from_le_bytes([
        shadow_dma[VIRTIO_9P_DMA_AVAIL_PAGE_IDX][VRING_AVAIL_IDX_OFF],
        shadow_dma[VIRTIO_9P_DMA_AVAIL_PAGE_IDX][VRING_AVAIL_IDX_OFF + 1],
    ]);
    let mut processed = 0usize;
    while *dev_used_idx != avail_idx && processed < (q_size as usize) {
        let a_off = VRING_AVAIL_RING_OFF + ((*dev_used_idx % q_size) as usize) * 2;
        if a_off + 2 > VIRTIO_9P_DMA_PAGE_BYTES { return Err(KernReturn::Failure); }
        let head = u16::from_le_bytes([
            shadow_dma[VIRTIO_9P_DMA_AVAIL_PAGE_IDX][a_off],
            shadow_dma[VIRTIO_9P_DMA_AVAIL_PAGE_IDX][a_off + 1],
        ]);
        if head >= q_size { return Err(KernReturn::Failure); }

        let d0 = &shadow_dma[VIRTIO_9P_DMA_DESC_PAGE_IDX][(head as usize) * 16..(head as usize) * 16 + 16];
        let req_addr = u64::from_le_bytes([d0[0], d0[1], d0[2], d0[3], d0[4], d0[5], d0[6], d0[7]]);
        let req_len = u32::from_le_bytes([d0[8], d0[9], d0[10], d0[11]]) as usize;
        let flags0 = u16::from_le_bytes([d0[12], d0[13]]);
        let next0 = u16::from_le_bytes([d0[14], d0[15]]);
        if (flags0 & VRING_DESC_F_NEXT) == 0
            || (flags0 & VRING_DESC_F_WRITE) != 0
            || req_len < P9_HEADER_BYTES
            || next0 >= q_size
        {
            return Err(KernReturn::Failure);
        }

        let d1 = &shadow_dma[VIRTIO_9P_DMA_DESC_PAGE_IDX][(next0 as usize) * 16..(next0 as usize) * 16 + 16];
        let resp_addr = u64::from_le_bytes([d1[0], d1[1], d1[2], d1[3], d1[4], d1[5], d1[6], d1[7]]);
        let resp_len = u32::from_le_bytes([d1[8], d1[9], d1[10], d1[11]]) as usize;
        let flags1 = u16::from_le_bytes([d1[12], d1[13]]);
        if (flags1 & VRING_DESC_F_WRITE) == 0 || resp_len < P9_HEADER_BYTES {
            return Err(KernReturn::Failure);
        }

        let req_off = req_addr.checked_sub(page3_bus_addr).map(|v| v as usize).ok_or(KernReturn::Failure)?;
        let resp_off = resp_addr.checked_sub(page3_bus_addr).map(|v| v as usize).ok_or(KernReturn::Failure)?;
        if req_off.saturating_add(req_len) > VIRTIO_9P_DMA_PAGE_BYTES
            || resp_off.saturating_add(resp_len) > VIRTIO_9P_DMA_PAGE_BYTES
        {
            return Err(KernReturn::Failure);
        }

        let mut req_copy = [0u8; VIRTIO_9P_REQ_MAX_BYTES];
        let copy_in = req_len.min(VIRTIO_9P_REQ_MAX_BYTES);
        req_copy[..copy_in].copy_from_slice(&shadow_dma[VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX][req_off..req_off + copy_in]);

        let written = server
            .handle_pdu(
                &req_copy[..copy_in],
                &mut shadow_dma[VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX][resp_off..resp_off + resp_len],
            )
            .ok_or(KernReturn::Failure)?;

        let u_off = VRING_USED_RING_OFF + ((*dev_used_idx % q_size) as usize) * VRING_USED_ELEM_STRIDE;
        shadow_dma[VIRTIO_9P_DMA_USED_PAGE_IDX][u_off..u_off + 4].copy_from_slice(&(head as u32).to_le_bytes());
        shadow_dma[VIRTIO_9P_DMA_USED_PAGE_IDX][u_off + 4..u_off + 8].copy_from_slice(&(written as u32).to_le_bytes());
        *dev_used_idx = dev_used_idx.wrapping_add(1);
        shadow_dma[VIRTIO_9P_DMA_USED_PAGE_IDX][VRING_USED_IDX_OFF..VRING_USED_IDX_OFF + 2]
            .copy_from_slice(&dev_used_idx.to_le_bytes());
        processed += 1;
    }
    Ok(processed)
}

/// Heap-allocated `16 KiB` simulated QEMU 7.2.22 `virtio-9p-pci` (`1af4:1049`) `BAR4` model.
pub struct SimulatedVirtio9pBar4 {
    pub regs: Box<[u8]>,
    pub cfg: Virtio9pConfigWire,
    pub server: SimP9ServerState,
    pub dfselect: u32,
    pub gfselect: u32,
    pub driver_features_lo: u32,
    pub driver_features_hi: u32,
    pub q_select: u16,
    pub q_size: u16,
    pub q_msix: u16,
    pub q_enable: u16,
    pub dev_used_idx: u16,
    pub doorbell_pending: bool,
    pub doorbell_count: u64,
}

impl SimulatedVirtio9pBar4 {
    pub fn new(cfg: Virtio9pConfigWire, attach_lerror: Option<u32>) -> Box<Self> {
        let mut sim = Box::new(Self {
            regs: vec![0u8; VIRTIO_9P_BAR4_MMIO_BYTES].into_boxed_slice(),
            cfg,
            server: SimP9ServerState::new(attach_lerror),
            dfselect: 0,
            gfselect: 0,
            driver_features_lo: 0,
            driver_features_hi: 0,
            q_select: 0,
            q_size: VIRTIO_9P_QUEUE_SIZE_DEFAULT,
            q_msix: VIRTIO_MSI_NO_VECTOR,
            q_enable: 0,
            dev_used_idx: 0,
            doorbell_pending: false,
            doorbell_count: 0,
        });
        sim.reset_common_regs();
        sim.sync_device_cfg_regs(false);
        sim
    }

    fn reset_common_regs(&mut self) {
        self.dfselect = 0;
        self.gfselect = 0;
        self.driver_features_lo = 0;
        self.driver_features_hi = 0;
        self.q_select = 0;
        self.q_size = VIRTIO_9P_QUEUE_SIZE_DEFAULT;
        self.q_msix = VIRTIO_MSI_NO_VECTOR;
        self.q_enable = 0;
        self.dev_used_idx = 0;
        self.doorbell_pending = false;
        self.regs[0..0x40].fill(0);
        self.regs[COMMON_CFG_DF..COMMON_CFG_DF + 4].copy_from_slice(&VIRTIO_9P_QEMU_DF0_DEFAULT.to_le_bytes());
        self.regs[COMMON_CFG_MSIX..COMMON_CFG_MSIX + 2].copy_from_slice(&VIRTIO_MSI_NO_VECTOR.to_le_bytes());
        self.regs[COMMON_CFG_NUMQ..COMMON_CFG_NUMQ + 2].copy_from_slice(&VIRTIO_9P_QEMU_NUM_QUEUES.to_le_bytes());
        self.regs[COMMON_CFG_Q_SIZE..COMMON_CFG_Q_SIZE + 2].copy_from_slice(&self.q_size.to_le_bytes());
        self.regs[COMMON_CFG_Q_MSIX..COMMON_CFG_Q_MSIX + 2].copy_from_slice(&self.q_msix.to_le_bytes());
        self.regs[VIRTIO_9P_ISR_CFG_OFFSET] = 0;
    }

    pub fn sync_device_cfg_regs(&mut self, bump_cfggen: bool) {
        let enc = self.cfg.encode();
        self.regs[VIRTIO_9P_DEVICE_CFG_OFFSET..VIRTIO_9P_DEVICE_CFG_OFFSET + Virtio9pConfigWire::SIZE]
            .copy_from_slice(&enc);
        if bump_cfggen {
            self.regs[COMMON_CFG_CFGGEN] = self.regs[COMMON_CFG_CFGGEN].wrapping_add(1);
        }
    }

    pub fn read_u8(&mut self, off: usize) -> Result<u8, KernReturn> {
        if off >= self.regs.len() { return Err(KernReturn::InvalidArgument); }
        let val = self.regs[off];
        if off == VIRTIO_9P_ISR_CFG_OFFSET { self.regs[VIRTIO_9P_ISR_CFG_OFFSET] = 0; }
        Ok(val)
    }

    pub fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        if off >= self.regs.len() { return Err(KernReturn::InvalidArgument); }
        if off == COMMON_CFG_STATUS {
            if val == 0 {
                self.reset_common_regs();
            } else if (val & VIRTIO_STATUS_FEATURES_OK) != 0
                && (self.driver_features_hi & VIRTIO_F_VERSION_1_HI) == 0
            {
                self.regs[COMMON_CFG_STATUS] = val & !VIRTIO_STATUS_FEATURES_OK;
            } else {
                self.regs[COMMON_CFG_STATUS] = val;
            }
            return Ok(());
        }
        self.regs[off] = val;
        Ok(())
    }

    pub fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        if (off & 1) != 0 || off + 2 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        Ok(u16::from_le_bytes([self.regs[off], self.regs[off + 1]]))
    }

    pub fn write_u16(&mut self, off: usize, val: u16) -> Result<(), KernReturn> {
        if (off & 1) != 0 || off + 2 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        self.regs[off..off + 2].copy_from_slice(&val.to_le_bytes());
        match off {
            COMMON_CFG_Q_SELECT => {
                self.q_select = val;
                let (qs, qm, qe) = if val == 0 {
                    (self.q_size, self.q_msix, self.q_enable)
                } else {
                    (0, VIRTIO_MSI_NO_VECTOR, 0)
                };
                self.regs[COMMON_CFG_Q_SIZE..COMMON_CFG_Q_SIZE + 2].copy_from_slice(&qs.to_le_bytes());
                self.regs[COMMON_CFG_Q_MSIX..COMMON_CFG_Q_MSIX + 2].copy_from_slice(&qm.to_le_bytes());
                self.regs[COMMON_CFG_Q_ENABLE..COMMON_CFG_Q_ENABLE + 2].copy_from_slice(&qe.to_le_bytes());
                self.regs[COMMON_CFG_Q_NOFF..COMMON_CFG_Q_NOFF + 2].copy_from_slice(&0u16.to_le_bytes());
            }
            COMMON_CFG_Q_SIZE if self.q_select == 0 && val > 0 && val <= VIRTIO_9P_QUEUE_SIZE_DEFAULT => {
                self.q_size = val;
            }
            COMMON_CFG_Q_MSIX if self.q_select == 0 => self.q_msix = val,
            COMMON_CFG_Q_ENABLE if self.q_select == 0 => self.q_enable = val,
            _ if off >= VIRTIO_9P_NOTIFY_CFG_OFFSET && val == VIRTIO_9P_VQ_REQUESTS => {
                self.doorbell_count = self.doorbell_count.saturating_add(1);
                self.doorbell_pending = true;
            }
            _ => {}
        }
        Ok(())
    }

    pub fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        let s = &self.regs[off..off + 4];
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
        match off {
            COMMON_CFG_DFSELECT => {
                self.dfselect = val;
                let df = match val {
                    0 => VIRTIO_9P_QEMU_DF0_DEFAULT,
                    1 => VIRTIO_9P_QEMU_DF1_DEFAULT,
                    _ => 0,
                };
                self.regs[COMMON_CFG_DF..COMMON_CFG_DF + 4].copy_from_slice(&df.to_le_bytes());
            }
            COMMON_CFG_GFSELECT => {
                self.gfselect = val;
                let gf = match val {
                    0 => self.driver_features_lo,
                    1 => self.driver_features_hi,
                    _ => 0,
                };
                self.regs[COMMON_CFG_GF..COMMON_CFG_GF + 4].copy_from_slice(&gf.to_le_bytes());
            }
            COMMON_CFG_GF => {
                if self.gfselect == 0 {
                    self.driver_features_lo = val;
                } else if self.gfselect == 1 {
                    self.driver_features_hi = val;
                }
            }
            _ => {}
        }
        Ok(())
    }
}
