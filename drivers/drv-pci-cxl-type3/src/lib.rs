#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-cxl-type3` — Secondary PCIe `Bus 2` (`02:00.0` behind `00:1e.1` `pcie-root-port` `rp2`
//! `1b36:000c`) Intel CXL 2.0 Type-3 Compute Express Link Memory Expander & Primary Mailbox / HDM /
//! DOE Controller (`cxl-type3` `8086:0d93`, Class `0x05/0x02/0x10`, `BAR0` `64 KiB` + `BAR2` `4 KiB`
//! Device Status & Primary Mailbox MMIO + `BAR4` MSI-X under Intel VT-d Domain `35`,
//! `IOVA = 0x4C00_0000`, Stage M174 `v33.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{fence, Ordering};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY Intel / QEMU CXL 2.0 Type-3 (`8086:0d93`).
pub static CXL_TYPE3_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(CXL_TYPE3_PCI_VENDOR_ID, CXL_TYPE3_PCI_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

fn map_cxl_type3_bar2(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>), KernReturn> {
    for bar_idx in [CXL_TYPE3_BAR2_MMIO_INDEX, 0, 1, 3, 4, 5] {
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            if mmio.try_access().map(|io| io.len()).unwrap_or(0) >= CXL_TYPE3_MIN_MMIO_BYTES {
                return Ok((bar_idx, mmio));
            }
        }
    }
    Err(KernReturn::NotSupported)
}

fn read_pci_dsn_and_doe_offset(dev: &PciDevice) -> (u64, u16) {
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
    fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(b) => Ok(b.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(s) => Ok(s.regs.len()),
        }
    }

    fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > CXL_TYPE3_BAR2_MMIO_BYTES { return Err(KernReturn::InvalidArgument); }
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > CXL_TYPE3_BAR2_MMIO_BYTES { return Err(KernReturn::InvalidArgument); }
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val)),
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }

    fn read_u64(&self, off: usize) -> Result<u64, KernReturn> {
        if (off & 7) != 0 || off + 8 > CXL_TYPE3_BAR2_MMIO_BYTES { return Err(KernReturn::InvalidArgument); }
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.read_u64(off)),
            Self::Simulated(s) => s.read_u64(off),
        }
    }

    fn write_u64(&mut self, off: usize, val: u64) -> Result<(), KernReturn> {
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

type ShadowDmaPages = [[u8; CXL_TYPE3_DMA_PAGE_BYTES]; CXL_TYPE3_DMA_PAGES];

struct CxlType3HwState {
    bar2: CxlType3Aperture,
    _dma_pages: Vec<DmaCoherent<[u8; CXL_TYPE3_DMA_PAGE_BYTES]>>,
    dma_ios: Option<[IoMem; CXL_TYPE3_DMA_PAGES]>,
    shadow_dma: Option<Box<ShadowDmaPages>>,
    ram_test_lsa: Option<Box<[u8; CXL_TYPE3_DMA_PAGE_BYTES]>>,
    _vtd_domain: Option<VtdDomain>,
    page_bus_addrs: [u64; CXL_TYPE3_DMA_PAGES],
    mbox_base_off: usize,
    mdev_sts_off: usize,
    mbox_payload_cap: usize,
    last_identify: CxlIdentifyMemDevWire,
    last_cdat: CxlCdatSummaryWire,
    last_vtd_fsts: u32,
    snap: CxlType3Telemetry,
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

    fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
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

    fn execute_mailbox_cmd(&mut self, opcode: u16, payload_in: &[u8]) -> Result<(u16, usize), KernReturn> {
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

    fn init_hardware(&mut self, pci_bus: u8, serial_number: u64, doe_cap_offset: u16) -> Result<(), KernReturn> {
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

/// Hardware controller for Secondary PCIe `Bus 2` (`02:00.0` behind `00:1e.1` `pcie-root-port` `rp2`)
/// Intel CXL 2.0 Type-3 Memory Expander (`8086:0d93`) isolated in Intel VT-d Domain `35`
/// (`IOVA = 0x4C00_0000`) and published as `AppleIntelCxlType3Controller`.
pub struct PciCxlType3Controller {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<CxlType3Telemetry>,
    state: IrqSpinLock<CxlType3HwState>,
}

pub type CxlType3PciController = PciCxlType3Controller;
pub type CxlType3Controller = PciCxlType3Controller;

impl PciCxlType3Controller {
    fn default_vtd_bus_addrs() -> [u64; CXL_TYPE3_DMA_PAGES] {
        [CXL_TYPE3_IDENTIFY_DMA_IOVA, CXL_TYPE3_MBOX_IN_DMA_IOVA, CXL_TYPE3_MBOX_OUT_DMA_IOVA, CXL_TYPE3_LSA_DMA_IOVA]
    }

    fn from_test_aperture(
        pci_bus: u8, serial_number: u64, bar2: CxlType3Aperture,
        ram_test_lsa: Option<Box<[u8; CXL_TYPE3_DMA_PAGE_BYTES]>>,
    ) -> Result<Arc<Self>, KernReturn> {
        let effective_bus = if pci_bus == 0 { CXL_TYPE3_SECONDARY_BUS_DEFAULT } else { pci_bus };
        let effective_sn = if serial_number == 0 { CXL_TYPE3_DEFAULT_SERIAL_NUMBER } else { serial_number };
        let shadow = Box::new([[0u8; CXL_TYPE3_DMA_PAGE_BYTES]; CXL_TYPE3_DMA_PAGES]);
        let mut hw = CxlType3HwState {
            bar2, _dma_pages: Vec::new(), dma_ios: None, shadow_dma: Some(shadow), ram_test_lsa,
            _vtd_domain: None, page_bus_addrs: Self::default_vtd_bus_addrs(),
            mbox_base_off: CXL_MB_REG_BASE_OFFSET, mdev_sts_off: CXL_MEMDEV_STS_OFFSET,
            mbox_payload_cap: CXL_MB_PAYLOAD_BYTES, last_identify: CxlIdentifyMemDevWire::qemu_default(),
            last_cdat: CxlCdatSummaryWire::default(), last_vtd_fsts: 0, snap: CxlType3Telemetry::zeroed(),
        };
        hw.init_hardware(effective_bus, effective_sn, CXL_QEMU_DOE_CAP_OFFSET_DEFAULT)?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            _pci_dev: None, vtd: None, bdf: PciBdf { bus: effective_bus, device: 0, function: 0 },
            bar_index: CXL_TYPE3_BAR2_MMIO_INDEX, vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciCxlType3Driver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    pub fn probe_and_init_cxl_type3(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != CXL_TYPE3_PCI_VENDOR_ID || dev.device_id != CXL_TYPE3_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar2_mmio) = map_cxl_type3_bar2(dev)?;
        let (serial_number, doe_cap_offset) = read_pci_dsn_and_doe_offset(dev);

        let mut dma_pages = Vec::with_capacity(CXL_TYPE3_DMA_PAGES);
        for _ in 0..CXL_TYPE3_DMA_PAGES {
            dma_pages.push(DmaCoherent::<[u8; CXL_TYPE3_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?);
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), CXL_TYPE3_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), CXL_TYPE3_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), CXL_TYPE3_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), CXL_TYPE3_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_CXL_TYPE3_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = CXL_TYPE3_DMA_IOVA_BASE + (idx as u64) * (CXL_TYPE3_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }

        let vtd_iova_active = !vtd.is_passthrough()
            && (0..CXL_TYPE3_DMA_PAGES).all(|idx| {
                let iova = CXL_TYPE3_DMA_IOVA_BASE + (idx as u64) * (CXL_TYPE3_DMA_PAGE_BYTES as u64);
                domain.translate_iova(iova) == Some(dma_pages[idx].iova())
            });
        let page_bus_addrs = if vtd.is_passthrough() {
            [dma_pages[0].iova(), dma_pages[1].iova(), dma_pages[2].iova(), dma_pages[3].iova()]
        } else {
            Self::default_vtd_bus_addrs()
        };

        let mut hw = CxlType3HwState {
            bar2: CxlType3Aperture::Mmio(bar2_mmio), _dma_pages: dma_pages, dma_ios: Some(dma_ios),
            shadow_dma: None, ram_test_lsa: None, _vtd_domain: Some(domain), page_bus_addrs,
            mbox_base_off: CXL_MB_REG_BASE_OFFSET, mdev_sts_off: CXL_MEMDEV_STS_OFFSET,
            mbox_payload_cap: CXL_MB_PAYLOAD_BYTES, last_identify: CxlIdentifyMemDevWire::qemu_default(),
            last_cdat: CxlCdatSummaryWire::default(), last_vtd_fsts: 0, snap: CxlType3Telemetry::zeroed(),
        };
        hw.init_hardware(dev.bdf.bus, serial_number, doe_cap_offset)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 { return Err(KernReturn::Failure); }
        hw.last_vtd_fsts = post_fsts;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)), vtd: Some(Arc::clone(vtd)), bdf: dev.bdf, bar_index,
            vtd_iova_active, telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    #[inline]
    pub fn probe_pci_device(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        Self::probe_and_init_cxl_type3(dev, vtd)
    }

    pub fn from_mmio_for_test(bar2: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar2.len() < CXL_TYPE3_MIN_MMIO_BYTES { return Err(KernReturn::NotSupported); }
        if kfail(bar2.read_u64(CXL_DEV_CAP_ARRAY_OFFSET))? == 0 {
            let mut seed = [0u8; CXL_TYPE3_BAR2_MMIO_BYTES];
            seed_qemu_bar2_layout(&mut seed);
            for off in (0..0x040).step_by(4) {
                kfail(bar2.write_u32(off, u32::from_le_bytes([seed[off], seed[off + 1], seed[off + 2], seed[off + 3]])))?;
            }
            kfail(bar2.write_u32(CXL_MB_CAP_OFFSET, CXL_MB_PAYLOAD_LOG2_DEFAULT))?;
            kfail(bar2.write_u32(CXL_MEMDEV_STS_OFFSET, CXL_MEMDEV_STS_QEMU_DEFAULT))?;
        }
        Self::from_test_aperture(
            CXL_TYPE3_SECONDARY_BUS_DEFAULT, CXL_TYPE3_DEFAULT_SERIAL_NUMBER,
            CxlType3Aperture::Mmio(Revocable::new(bar2)), Some(Box::new([0u8; CXL_TYPE3_DMA_PAGE_BYTES])),
        )
    }

    pub fn from_simulated_for_test(pci_bus: u8) -> Result<Arc<Self>, KernReturn> {
        Self::from_simulated_with_config_for_test(
            pci_bus, CXL_DEFAULT_MEM_MULTIPLES_256M, CXL_DEFAULT_LSA_SIZE_BYTES, CXL_TYPE3_DEFAULT_SERIAL_NUMBER,
        )
    }

    pub fn from_simulated_with_config_for_test(
        pci_bus: u8, total_mem_multiples_256m: u64, lsa_size_bytes: u64, serial_number: u64,
    ) -> Result<Arc<Self>, KernReturn> {
        if total_mem_multiples_256m == 0 { return Err(KernReturn::InvalidArgument); }
        let sim = SimulatedCxlType3Bar2::new(total_mem_multiples_256m, lsa_size_bytes);
        Self::from_test_aperture(pci_bus, serial_number, CxlType3Aperture::Simulated(sim), None)
    }

    #[inline] pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline] pub fn pci_bus_number(&self) -> u8 { self.telemetry_seqlock.read().pci_bus }
    #[inline] pub fn pci_bus(&self) -> u8 { self.pci_bus_number() }
    #[inline] pub fn total_mem_mb(&self) -> u32 { self.telemetry_seqlock.read().total_mem_mb }
    #[inline] pub fn total_mem_bytes(&self) -> u64 { self.telemetry_seqlock.read().total_mem_bytes }
    #[inline] pub fn lsa_size_kb(&self) -> u32 { self.telemetry_seqlock.read().lsa_size_kb }
    #[inline] pub fn lsa_size_bytes(&self) -> u64 { self.state.lock().last_identify.lsa_size }
    #[inline] pub fn serial_number(&self) -> u64 { self.telemetry_seqlock.read().serial_number }
    #[inline] pub fn dma_iova_base(&self) -> u64 { self.telemetry_seqlock.read().iova_base }
    #[inline] pub fn vtd_domain_id(&self) -> u16 { self.telemetry_seqlock.read().vtd_domain_id }
    #[inline] pub fn mapped_bar_index(&self) -> usize { self.bar_index }
    #[inline] pub fn bar2_len_bytes(&self) -> usize { self.state.lock().bar2.len().unwrap_or(0) }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline] pub fn last_identify(&self) -> CxlIdentifyMemDevWire { self.state.lock().last_identify }
    #[inline] pub fn last_cdat_summary(&self) -> CxlCdatSummaryWire { self.state.lock().last_cdat }
    #[inline] pub fn page_bus_addrs(&self) -> [u64; CXL_TYPE3_DMA_PAGES] { self.state.lock().page_bus_addrs }
    #[inline] pub fn telemetry_snapshot(&self) -> CxlType3Telemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    #[inline]
    pub fn controller_info(&self) -> (u8, u32, u32, u64, u64) {
        let t = self.telemetry_seqlock.read();
        (t.pci_bus, t.total_mem_mb, t.lsa_size_kb, t.serial_number, t.iova_base)
    }

    pub fn read_reg_u32(&self, reg_offset: usize) -> Result<u32, KernReturn> { self.state.lock().bar2.read_u32(reg_offset) }
    pub fn read_reg_u64(&self, reg_offset: usize) -> Result<u64, KernReturn> { self.state.lock().bar2.read_u64(reg_offset) }

    pub fn read_identify_dma_mirror(&self) -> Result<CxlIdentifyMemDevWire, KernReturn> {
        let mut raw = [0u8; CXL_IDENTIFY_MEMDEV_PAYLOAD_LEN];
        self.state.lock().read_dma_page(CXL_TYPE3_DMA_IDENTIFY_PAGE_IDX, 0, &mut raw)?;
        CxlIdentifyMemDevWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_cdat_dma_mirror(&self) -> Result<CxlCdatSummaryWire, KernReturn> {
        let mut raw = [0u8; CxlCdatSummaryWire::SIZE];
        self.state.lock().read_dma_page(CXL_TYPE3_DMA_IDENTIFY_PAGE_IDX, CXL_TYPE3_CDAT_SUMMARY_DMA_OFFSET, &mut raw)?;
        CxlCdatSummaryWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_mbox_out_dma_mirror(&self, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() { return Ok(0); }
        let take = dst.len().min(CXL_MB_PAYLOAD_BYTES);
        self.state.lock().read_dma_page(CXL_TYPE3_DMA_MBOX_OUT_PAGE_IDX, 0, &mut dst[..take])?;
        Ok(take)
    }

    fn audit_vtd_clean(&self, st: &mut CxlType3HwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    pub fn submit_mailbox_payload(
        &self, opcode: u16, payload_in: &[u8], payload_out: &mut [u8],
    ) -> Result<(u32, u32, u64), KernReturn> {
        if opcode == 0 || payload_in.len() > CXL_MB_PAYLOAD_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        if payload_in.len() > st.mbox_payload_cap { return Err(KernReturn::InvalidArgument); }
        let (ret, out_len) = st.execute_mailbox_cmd(opcode, payload_in)?;
        if out_len > 0 && !payload_out.is_empty() {
            let copy_len = payload_out.len().min(out_len);
            st.read_dma_page(CXL_TYPE3_DMA_MBOX_OUT_PAGE_IDX, 0, &mut payload_out[..copy_len])?;
        }
        self.audit_vtd_clean(&mut st)?;
        st.snap.mbox_commands = st.snap.mbox_commands.saturating_add(1);
        st.snap.last_opcode = opcode;
        st.snap.last_ret_code = ret as u32;
        st.snap.last_payload_out_len = out_len as u32;
        let cap_bytes = st.snap.total_mem_bytes;
        self.telemetry_seqlock.write(st.snap);
        Ok((ret as u32, out_len as u32, cap_bytes))
    }

    pub fn probe_mailbox_command(&self, opcode: u16, payload_in_len: u16) -> Result<(u32, u32, u64), KernReturn> {
        if opcode == 0 || (payload_in_len as usize) > CXL_MB_PAYLOAD_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let in_buf = [0u8; CXL_MB_PAYLOAD_BYTES];
        self.submit_mailbox_payload(opcode, &in_buf[..(payload_in_len as usize)], &mut [])
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} pci_bus={} iova_base=0x{:x} mem_mb={} lsa_kb={} sn=0x{:016x} mbox_cmds={} last_op=0x{:04x} last_ret=0x{:x} last_out={} seqlock_seq={}",
            u8::from(t.online), t.vtd_domain_id, u8::from(self.vtd_iova_active), t.pci_bus,
            t.iova_base, t.total_mem_mb, t.lsa_size_kb, t.serial_number, t.mbox_commands,
            t.last_opcode, t.last_ret_code, t.last_payload_out_len, self.telemetry_sequence(),
        )
    }
}

#[inline]
pub fn probe_and_init_cxl_type3(
    dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>,
) -> Result<Arc<PciCxlType3Controller>, KernReturn> {
    PciCxlType3Controller::probe_and_init_cxl_type3(dev, vtd)
}

impl ServiceInstance for PciCxlType3Controller {
    fn class_name(&self) -> &'static str { IOREG_CXL_TYPE3_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_CXL_TYPE3_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_CXL_TYPE3_CLASS));
        out.insert("Transport", OsValue::string(IOREG_CXL_TYPE3_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("TotalMemoryMB", OsValue::u64(t.total_mem_mb as u64));
        out.insert("TotalMemoryBytes", OsValue::u64(t.total_mem_bytes));
        out.insert("LsaSizeKB", OsValue::u64(t.lsa_size_kb as u64));
        out.insert("SerialNumber", OsValue::u64(t.serial_number));
        out.insert("DoeCapOffset", OsValue::u64(t.doe_cap_offset as u64));
        out.insert("MailboxCommands", OsValue::u64(t.mbox_commands));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Intel CXL 2.0 Type-3 (`8086:0d93`) and
/// publishing `AppleIntelCxlType3Controller` in `IoRegistry`.
pub struct PciCxlType3Driver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciCxlType3Controller>>>,
}

pub type CxlType3PciDriver = PciCxlType3Driver;

impl PciCxlType3Driver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_ctrl: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<PciCxlType3Controller>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciCxlType3Driver {
    fn driver_name(&self) -> &'static str { IOREG_CXL_TYPE3_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_CXL_TYPE3_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &CXL_TYPE3_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciCxlType3Controller::probe_and_init_cxl_type3(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
