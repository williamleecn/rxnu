//! `drv-pci-cxl-type3` BAR2 MMIO mapper, PCIe DSN/DOE capability scanner, simulated `4 KiB`
//! QEMU 7.2.22 `cxl-type3` `BAR2` MMIO device model, `CxlType3Aperture`, and `CxlType3HwState`.

use crate::consts::*;
use alloc::boxed::Box;
use alloc::vec::Vec;
use bus_pcie::PciDevice;
use core::sync::atomic::{fence, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

pub(crate) fn map_cxl_type3_bar2(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>), KernReturn> {
    for bar_idx in [CXL_TYPE3_BAR2_MMIO_INDEX, 0, 1, 3, 4, 5] {
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            if mmio.try_access().map(|io| io.len()).unwrap_or(0) >= CXL_TYPE3_MIN_MMIO_BYTES {
                return Ok((bar_idx, mmio));
            }
        }
    }
    Err(KernReturn::NotSupported)
}

pub(crate) fn read_pci_dsn_and_doe_offset(dev: &PciDevice) -> (u64, u16) {
    let mut dsn_lo = dev.read_cfg_u32(PCI_EXT_CAP_DSN_LO_OFFSET).unwrap_or(0);
    let mut dsn_hi = dev.read_cfg_u32(PCI_EXT_CAP_DSN_HI_OFFSET).unwrap_or(0);
    let mut doe_off = CXL_QEMU_DOE_CAP_OFFSET_DEFAULT;
    let mut ptr = PCI_EXT_CAP_OFFSET_START;
    for _ in 0..PCI_EXT_CAP_MAX_HOPS {
        if !(PCI_EXT_CAP_OFFSET_START..=0x0FF0).contains(&ptr) || (ptr & 3) != 0 { break; }
        let Ok(hdr) = dev.read_cfg_u32(ptr) else { break };
        if hdr == 0 || hdr == u32::MAX { break; }
        let cap_id = (hdr & 0xFFFF) as u16;
        if cap_id == PCI_EXT_CAP_ID_DSN && ptr + 12 <= 0x1000 {
            if let (Ok(lo), Ok(hi)) = (dev.read_cfg_u32(ptr + 4), dev.read_cfg_u32(ptr + 8)) {
                dsn_lo = lo;
                dsn_hi = hi;
            }
        } else if cap_id == PCI_EXT_CAP_ID_DOE {
            doe_off = ptr as u16;
        }
        ptr = ((hdr >> 20) & 0x0FFC) as usize;
    }
    let raw = ((dsn_hi as u64) << 32) | (dsn_lo as u64);
    (if raw == 0 || raw == u64::MAX { CXL_TYPE3_DEFAULT_SERIAL_NUMBER } else { raw }, doe_off)
}

/// Heap-allocated `4 KiB` (`0x1000`) simulated QEMU 7.2.22 `cxl-type3` `BAR2` MMIO device model.
pub struct SimulatedCxlType3Bar2 {
    regs: [u8; CXL_TYPE3_BAR2_MMIO_BYTES],
    lsa_window: [u8; CXL_TYPE3_DMA_PAGE_BYTES],
    identify: CxlIdentifyMemDevWire,
    doorbell_count: u64,
}

impl SimulatedCxlType3Bar2 {
    pub fn new(total_multiples_256m: u64, lsa_size_bytes: u64) -> Box<Self> {
        let mut regs = [0u8; CXL_TYPE3_BAR2_MMIO_BYTES];
        seed_qemu_bar2_layout(&mut regs);
        Box::new(Self {
            regs, lsa_window: [0u8; CXL_TYPE3_DMA_PAGE_BYTES],
            identify: CxlIdentifyMemDevWire::with_capacities(total_multiples_256m, lsa_size_bytes),
            doorbell_count: 0,
        })
    }

    fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        let s = &self.regs[off..off + 4];
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&self, off: usize) -> Result<u64, KernReturn> {
        if (off & 7) != 0 || off + 8 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        let s = &self.regs[off..off + 8];
        Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }

    fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
        if off == CXL_MB_CTRL_OFFSET && (val & CXL_MB_CTRL_DOORBELL) != 0 {
            self.doorbell_count = self.doorbell_count.saturating_add(1);
            let cmd = CxlMboxCmdRegWire::decode_u64(self.read_u64(CXL_MB_CMD_OFFSET)?);
            let in_len = (cmd.payload_len as usize).min(CXL_MB_PAYLOAD_BYTES);
            let mut sram = [0u8; CXL_MB_PAYLOAD_BYTES];
            sram.copy_from_slice(&self.regs[CXL_MB_PAYLOAD_OFFSET..CXL_MB_PAYLOAD_END_OFFSET]);
            let (ret, out_len) = eval_qemu_cxl_mailbox_cmd(cmd.opcode, in_len, &mut sram, &self.identify, &mut self.lsa_window);
            self.regs[CXL_MB_PAYLOAD_OFFSET..CXL_MB_PAYLOAD_END_OFFSET].copy_from_slice(&sram);
            self.regs[CXL_MB_CMD_OFFSET..CXL_MB_CMD_OFFSET + 8].copy_from_slice(&CxlMboxCmdRegWire::new(0, out_len as u32).encode_u64().to_le_bytes());
            self.regs[CXL_MB_STS_OFFSET..CXL_MB_STS_OFFSET + 8].copy_from_slice(&CxlMboxStsRegWire::new(false, ret, 0).encode_u64().to_le_bytes());
            self.regs[CXL_MB_CTRL_OFFSET..CXL_MB_CTRL_OFFSET + 4].copy_from_slice(&(val & !CXL_MB_CTRL_DOORBELL).to_le_bytes());
        }
        Ok(())
    }

    fn write_u64(&mut self, off: usize, val: u64) -> Result<(), KernReturn> {
        if (off & 7) != 0 || off + 8 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        self.regs[off..off + 8].copy_from_slice(&val.to_le_bytes());
        Ok(())
    }
}

/// Hardware or simulated `4 KiB` `BAR2` MMIO aperture for Intel CXL 2.0 Type-3 (`8086:0d93`).
pub enum CxlType3Aperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedCxlType3Bar2>),
}

impl CxlType3Aperture {
    pub(crate) fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(b) => Ok(b.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(s) => Ok(s.regs.len()),
        }
    }

    pub(crate) fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > CXL_TYPE3_BAR2_MMIO_BYTES { return Err(KernReturn::InvalidArgument); }
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub(crate) fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > CXL_TYPE3_BAR2_MMIO_BYTES { return Err(KernReturn::InvalidArgument); }
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val)),
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }

    pub(crate) fn read_u64(&self, off: usize) -> Result<u64, KernReturn> {
        if (off & 7) != 0 || off + 8 > CXL_TYPE3_BAR2_MMIO_BYTES { return Err(KernReturn::InvalidArgument); }
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.read_u64(off)),
            Self::Simulated(s) => s.read_u64(off),
        }
    }

    pub(crate) fn write_u64(&mut self, off: usize, val: u64) -> Result<(), KernReturn> {
        if (off & 7) != 0 || off + 8 > CXL_TYPE3_BAR2_MMIO_BYTES { return Err(KernReturn::InvalidArgument); }
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.write_u64(off, val)),
            Self::Simulated(s) => s.write_u64(off, val),
        }
    }

    fn write_payload_words(&mut self, base_off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if src.len() > CXL_MB_PAYLOAD_BYTES || base_off + CXL_MB_PAYLOAD_BYTES > CXL_TYPE3_BAR2_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        for w in 0..src.len().div_ceil(4) {
            let start = w * 4;
            let mut buf = [0u8; 4];
            let take = (src.len() - start).min(4);
            buf[..take].copy_from_slice(&src[start..start + take]);
            self.write_u32(base_off + start, u32::from_le_bytes(buf))?;
        }
        Ok(())
    }

    fn read_payload_words(&self, base_off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if dst.len() > CXL_MB_PAYLOAD_BYTES || base_off + CXL_MB_PAYLOAD_BYTES > CXL_TYPE3_BAR2_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        for w in 0..dst.len().div_ceil(4) {
            let start = w * 4;
            let raw = self.read_u32(base_off + start)?.to_le_bytes();
            let take = (dst.len() - start).min(4);
            dst[start..start + take].copy_from_slice(&raw[..take]);
        }
        Ok(())
    }
}

pub(crate) type ShadowDmaPages = [[u8; CXL_TYPE3_DMA_PAGE_BYTES]; CXL_TYPE3_DMA_PAGES];

pub(crate) struct CxlType3HwState {
    pub(crate) bar2: CxlType3Aperture,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; CXL_TYPE3_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; CXL_TYPE3_DMA_PAGES]>,
    pub(crate) shadow_dma: Option<Box<ShadowDmaPages>>,
    pub(crate) ram_test_lsa: Option<Box<[u8; CXL_TYPE3_DMA_PAGE_BYTES]>>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; CXL_TYPE3_DMA_PAGES],
    pub(crate) mbox_base_off: usize,
    pub(crate) mdev_sts_off: usize,
    pub(crate) mbox_payload_cap: usize,
    pub(crate) last_identify: CxlIdentifyMemDevWire,
    pub(crate) last_cdat: CxlCdatSummaryWire,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: CxlType3Telemetry,
}

impl CxlType3HwState {
    fn write_dma_page(&mut self, page: usize, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page >= CXL_TYPE3_DMA_PAGES || off + src.len() > CXL_TYPE3_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (idx, &byte) in src.iter().enumerate() { kfail(ios[page].write_u8(off + idx, byte))?; }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    pub(crate) fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if page >= CXL_TYPE3_DMA_PAGES || off + dst.len() > CXL_TYPE3_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (idx, byte) in dst.iter_mut().enumerate() { *byte = kfail(ios[page].read_u8(off + idx))?; }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    fn clear_dma_range(&mut self, page: usize, off: usize, len: usize) -> Result<(), KernReturn> {
        if page >= CXL_TYPE3_DMA_PAGES || off + len > CXL_TYPE3_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let zeros = [0u8; 64];
        let mut cur = 0usize;
        while cur < len {
            let step = (len - cur).min(zeros.len());
            self.write_dma_page(page, off + cur, &zeros[..step])?;
            cur += step;
        }
        Ok(())
    }

    fn emulate_passive_ram_doorbell(&mut self) -> Result<(), KernReturn> {
        let Some(ref mut lsa_box) = self.ram_test_lsa else { return Ok(()); };
        let (ctrl_off, cmd_off, sts_off, pay_off) =
            (self.mbox_base_off + 0x04, self.mbox_base_off + 0x08, self.mbox_base_off + 0x10, self.mbox_base_off + 0x20);
        let ctrl = self.bar2.read_u32(ctrl_off)?;
        if (ctrl & CXL_MB_CTRL_DOORBELL) == 0 { return Ok(()); }
        let cmd = CxlMboxCmdRegWire::decode_u64(self.bar2.read_u64(cmd_off)?);
        let in_len = (cmd.payload_len as usize).min(CXL_MB_PAYLOAD_BYTES);
        let mut sram = [0u8; CXL_MB_PAYLOAD_BYTES];
        if in_len > 0 { self.bar2.read_payload_words(pay_off, &mut sram[..in_len])?; }
        let (ret, out_len) = eval_qemu_cxl_mailbox_cmd(cmd.opcode, in_len, &mut sram, &self.last_identify, lsa_box);
        if out_len > 0 { self.bar2.write_payload_words(pay_off, &sram[..out_len])?; }
        self.bar2.write_u64(cmd_off, CxlMboxCmdRegWire::new(0, out_len as u32).encode_u64())?;
        self.bar2.write_u64(sts_off, CxlMboxStsRegWire::new(false, ret, 0).encode_u64())?;
        self.bar2.write_u32(ctrl_off, ctrl & !CXL_MB_CTRL_DOORBELL)
    }

    pub(crate) fn execute_mailbox_cmd(&mut self, opcode: u16, payload_in: &[u8]) -> Result<(u16, usize), KernReturn> {
        if opcode == 0 || payload_in.len() > self.mbox_payload_cap {
            return Err(KernReturn::InvalidArgument);
        }
        let (ctrl_off, cmd_off, sts_off, pay_off) =
            (self.mbox_base_off + 0x04, self.mbox_base_off + 0x08, self.mbox_base_off + 0x10, self.mbox_base_off + 0x20);
        for _ in 0..CXL_MBOX_POLL_MAX_SPINS {
            if (self.bar2.read_u32(ctrl_off)? & CXL_MB_CTRL_DOORBELL) == 0 { break; }
            core::hint::spin_loop();
        }
        if (self.bar2.read_u32(ctrl_off)? & CXL_MB_CTRL_DOORBELL) != 0 {
            return Err(KernReturn::OperationTimedOut);
        }
        if !payload_in.is_empty() {
            self.write_dma_page(CXL_TYPE3_DMA_MBOX_IN_PAGE_IDX, 0, payload_in)?;
            self.bar2.write_payload_words(pay_off, payload_in)?;
        }
        self.bar2.write_u64(cmd_off, CxlMboxCmdRegWire::new(opcode, payload_in.len() as u32).encode_u64())?;
        fence(Ordering::SeqCst);
        self.bar2.write_u32(ctrl_off, CXL_MB_CTRL_DOORBELL)?;
        if self.ram_test_lsa.is_some() { self.emulate_passive_ram_doorbell()?; }

        let mut done = false;
        for _ in 0..CXL_MBOX_POLL_MAX_SPINS {
            if (self.bar2.read_u32(ctrl_off)? & CXL_MB_CTRL_DOORBELL) == 0 { done = true; break; }
            core::hint::spin_loop();
        }
        if !done { return Err(KernReturn::OperationTimedOut); }

        fence(Ordering::SeqCst);
        let sts = CxlMboxStsRegWire::decode_u64(self.bar2.read_u64(sts_off)?);
        let out_cmd = CxlMboxCmdRegWire::decode_u64(self.bar2.read_u64(cmd_off)?);
        let out_len = (out_cmd.payload_len as usize).min(self.mbox_payload_cap);
        self.clear_dma_range(CXL_TYPE3_DMA_MBOX_OUT_PAGE_IDX, 0, out_len.max(64))?;
        if out_len > 0 {
            let mut out_buf = [0u8; CXL_MB_PAYLOAD_BYTES];
            self.bar2.read_payload_words(pay_off, &mut out_buf[..out_len])?;
            self.write_dma_page(CXL_TYPE3_DMA_MBOX_OUT_PAGE_IDX, 0, &out_buf[..out_len])?;
            if opcode == CXL_MBOX_OP_IDENTIFY_MEMDEV && sts.ret_code == CXL_MBOX_RET_SUCCESS && out_len >= CXL_IDENTIFY_MEMDEV_PAYLOAD_LEN {
                if let Some(id) = CxlIdentifyMemDevWire::decode(&out_buf[..out_len]) {
                    self.last_identify = id;
                    self.write_dma_page(CXL_TYPE3_DMA_IDENTIFY_PAGE_IDX, 0, &out_buf[..CXL_IDENTIFY_MEMDEV_PAYLOAD_LEN])?;
                    let cdat = CxlCdatSummaryWire::from_identify(&id, 1);
                    self.last_cdat = cdat;
                    self.write_dma_page(CXL_TYPE3_DMA_IDENTIFY_PAGE_IDX, CXL_TYPE3_CDAT_SUMMARY_DMA_OFFSET, &cdat.encode())?;
                    self.snap.total_mem_bytes = id.total_capacity_bytes();
                    self.snap.total_mem_mb = id.total_mem_mb();
                    self.snap.lsa_size_kb = id.lsa_size_kb();
                }
            } else if opcode == CXL_MBOX_OP_GET_LSA && sts.ret_code == CXL_MBOX_RET_SUCCESS {
                self.write_dma_page(CXL_TYPE3_DMA_LSA_PAGE_IDX, 0, &out_buf[..out_len])?;
            }
        }
        Ok((sts.ret_code, out_len))
    }

    pub(crate) fn init_hardware(&mut self, pci_bus: u8, serial_number: u64, doe_cap_offset: u16) -> Result<(), KernReturn> {
        for page in 0..CXL_TYPE3_DMA_PAGES { self.clear_dma_range(page, 0, CXL_TYPE3_DMA_PAGE_BYTES)?; }
        let hdr0 = self.bar2.read_u64(CXL_DEV_CAP_ARRAY_OFFSET)?;
        let cap_count = ((hdr0 >> 32) & 0xFFFF) as u16;
        if (hdr0 & 0xFFFF) as u16 != CXL_DEV_CAP_ARRAY_ID || cap_count == 0 {
            return Err(KernReturn::NotSupported);
        }
        let (mut found_mbox, mut found_mdev) = (None, None);
        for idx in 0..(cap_count as usize).min(16) {
            let off = CXL_DEV_CAP_DESC_START_OFFSET + idx * CXL_DEV_CAP_DESC_BYTES;
            if off + CXL_DEV_CAP_DESC_BYTES > CXL_TYPE3_BAR2_MMIO_BYTES { break; }
            let mut raw = [0u8; 16];
            raw[0..4].copy_from_slice(&self.bar2.read_u32(off)?.to_le_bytes());
            raw[4..8].copy_from_slice(&self.bar2.read_u32(off + 4)?.to_le_bytes());
            raw[8..12].copy_from_slice(&self.bar2.read_u32(off + 8)?.to_le_bytes());
            if let Some(e) = CxlDevCapEntryWire::decode(&raw) {
                if e.cap_id == CXL_DEV_CAP_ID_PRIMARY_MAILBOX { found_mbox = Some((e.offset as usize, e.length as usize)); }
                else if e.cap_id == CXL_DEV_CAP_ID_MEMDEV_STATUS { found_mdev = Some(e.offset as usize); }
            }
        }
        let (mbox_off, mbox_len) = found_mbox.ok_or(KernReturn::NotSupported)?;
        if mbox_len < 0x20 || mbox_off.saturating_add(mbox_len) > CXL_TYPE3_BAR2_MMIO_BYTES {
            return Err(KernReturn::NotSupported);
        }
        self.mbox_base_off = mbox_off;
        if let Some(mdev_off) = found_mdev {
            if mdev_off + 4 <= CXL_TYPE3_BAR2_MMIO_BYTES {
                self.mdev_sts_off = mdev_off;
                let mdev_sts = self.bar2.read_u32(mdev_off)?;
                if (mdev_sts & CXL_MEMDEV_STS_DEVICE_FATAL) != 0 || (mdev_sts & CXL_MEMDEV_STS_MBOX_READY) == 0 {
                    return Err(KernReturn::Failure);
                }
            }
        }
        let log2 = self.bar2.read_u32(self.mbox_base_off)? & CXL_MB_CAP_PAYLOAD_SIZE_MASK;
        if !(8..=11).contains(&log2) { return Err(KernReturn::NotSupported); }
        self.mbox_payload_cap = (1usize << log2).min(CXL_MB_PAYLOAD_BYTES);

        let effective_bus = if pci_bus == 0 { CXL_TYPE3_SECONDARY_BUS_DEFAULT } else { pci_bus };
        self.snap = CxlType3Telemetry {
            online: true, vtd_domain_id: VTD_CXL_TYPE3_DOMAIN_ID, pci_bus: effective_bus, cap_count,
            doe_cap_offset, total_mem_mb: 0, lsa_size_kb: 0, total_mem_bytes: 0, serial_number,
            iova_base: CXL_TYPE3_DMA_IOVA_BASE, mbox_commands: 0,
            last_opcode: CXL_MBOX_OP_IDENTIFY_MEMDEV, last_ret_code: 0, last_payload_out_len: 0,
        };
        let (ret, out_len) = self.execute_mailbox_cmd(CXL_MBOX_OP_IDENTIFY_MEMDEV, &[])?;
        if ret != CXL_MBOX_RET_SUCCESS || out_len < CXL_IDENTIFY_MEMDEV_PAYLOAD_LEN {
            return Err(KernReturn::Failure);
        }
        self.snap.last_ret_code = ret as u32;
        self.snap.last_payload_out_len = out_len as u32;
        Ok(())
    }
}

impl Drop for CxlType3HwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() { let _ = self.bar2.write_u32(self.mbox_base_off + 0x04, 0); }
    }
}
