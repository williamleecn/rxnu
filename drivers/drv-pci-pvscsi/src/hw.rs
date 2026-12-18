//! VMware `PVSCSI` `BAR0` MMIO/simulated aperture and multi-ring DMA hardware state.

use alloc::boxed::Box;
use alloc::vec::Vec;
use bus_pcie::PciDevice;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use crate::consts::*;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
fn make_init_snap(pci_bus: u8, adapter_resets: u32) -> PvscsiTelemetry {
    PvscsiTelemetry {
        online: true,
        vtd_domain_id: VTD_PVSCSI_DOMAIN_ID,
        pci_bus: if pci_bus == 0 { PVSCSI_SECONDARY_BUS_DEFAULT } else { pci_bus },
        req_ring_slots: PVSCSI_REQ_RING_SLOTS as u32,
        cmp_ring_slots: PVSCSI_CMP_RING_SLOTS as u32,
        iova_base: PVSCSI_DMA_IOVA_BASE,
        adapter_resets,
        inquiry_probes: 0,
        last_host_status: BTSTAT_SUCCESS as u32,
        last_xfer_bytes: 0,
    }
}

pub(crate) fn map_pvscsi_bar0(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>), KernReturn> {
    for bar_idx in [PVSCSI_BAR0_MMIO_INDEX, 1, 2, 3, 4, 5] {
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            if mmio.try_access().map(|io| io.len()).unwrap_or(0) >= PVSCSI_MIN_MMIO_BYTES {
                return Ok((bar_idx, mmio));
            }
        }
    }
    Err(KernReturn::NotSupported)
}

/// Heap-allocated `32 KiB` (`0x8000`) simulated VMware `PVSCSI` `BAR0` MMIO model supporting the
/// full `0x0000..0x8000` register map (`COMMAND`, `COMMAND_DATA`, `COMMAND_STATUS`, `INTR_STATUS`,
/// `INTR_MASK`, `KICK_NON_RW_IO`, `KICK_RW_IO`) on host tests.
pub struct SimulatedPvscsiBar0 {
    regs: [u8; PVSCSI_BAR0_MMIO_BYTES],
    active_cmd: u32,
    cmd_words_written: usize,
    setup_words: [u32; PVSCSI_SETUP_RINGS_CMD_WORDS],
    rings_configured: bool,
    adapter_resets: u32,
    kick_non_rw_count: u64,
    kick_rw_count: u64,
    pub(crate) attached_target_mask: u16,
}

impl SimulatedPvscsiBar0 {
    pub fn new(attached_target_mask: u16) -> Box<Self> {
        Box::new(Self {
            regs: [0u8; PVSCSI_BAR0_MMIO_BYTES],
            active_cmd: 0,
            cmd_words_written: 0,
            setup_words: [0u32; PVSCSI_SETUP_RINGS_CMD_WORDS],
            rings_configured: false,
            adapter_resets: 0,
            kick_non_rw_count: 0,
            kick_rw_count: 0,
            attached_target_mask,
        })
    }

    #[inline]
    fn raw_u32(&self, off: usize) -> u32 {
        let r = &self.regs[off..off + 4];
        u32::from_le_bytes([r[0], r[1], r[2], r[3]])
    }

    #[inline]
    fn set_raw_u32(&mut self, off: usize, val: u32) {
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(self.raw_u32(off))
    }

    fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        match off {
            PVSCSI_REG_OFFSET_COMMAND => {
                self.set_raw_u32(off, val);
                self.active_cmd = val;
                self.cmd_words_written = 0;
                if val == PVSCSI_CMD_ADAPTER_RESET {
                    self.rings_configured = false;
                    self.adapter_resets = self.adapter_resets.saturating_add(1);
                    self.set_raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS, 0);
                    self.set_raw_u32(PVSCSI_REG_OFFSET_INTR_MASK, 0);
                    self.set_raw_u32(
                        PVSCSI_REG_OFFSET_COMMAND_STATUS,
                        PVSCSI_COMMAND_PROCESSING_SUCCEEDED,
                    );
                } else if (PVSCSI_CMD_ISSUE_SCSI..=PVSCSI_CMD_DEVICE_UNPLUG).contains(&val) {
                    self.set_raw_u32(
                        PVSCSI_REG_OFFSET_COMMAND_STATUS,
                        PVSCSI_COMMAND_PROCESSING_SUCCEEDED,
                    );
                } else {
                    self.set_raw_u32(
                        PVSCSI_REG_OFFSET_COMMAND_STATUS,
                        PVSCSI_COMMAND_PROCESSING_FAILED,
                    );
                }
            }
            PVSCSI_REG_OFFSET_COMMAND_DATA => {
                self.set_raw_u32(off, val);
                if self.active_cmd == PVSCSI_CMD_SETUP_RINGS {
                    if self.cmd_words_written < PVSCSI_SETUP_RINGS_CMD_WORDS {
                        self.setup_words[self.cmd_words_written] = val;
                        self.cmd_words_written += 1;
                        if self.cmd_words_written == PVSCSI_SETUP_RINGS_CMD_WORDS {
                            let valid = self.setup_words[0] == PVSCSI_REQ_RING_NUM_PAGES
                                && self.setup_words[1] == PVSCSI_CMP_RING_NUM_PAGES;
                            self.rings_configured = valid;
                            let st = if valid {
                                PVSCSI_COMMAND_PROCESSING_SUCCEEDED
                            } else {
                                PVSCSI_COMMAND_PROCESSING_FAILED
                            };
                            self.set_raw_u32(PVSCSI_REG_OFFSET_COMMAND_STATUS, st);
                        }
                    } else {
                        self.set_raw_u32(
                            PVSCSI_REG_OFFSET_COMMAND_STATUS,
                            PVSCSI_COMMAND_PROCESSING_FAILED,
                        );
                    }
                }
            }
            PVSCSI_REG_OFFSET_INTR_STATUS => {
                let cur = self.raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS);
                self.set_raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS, cur & !val);
            }
            PVSCSI_REG_OFFSET_KICK_NON_RW_IO => {
                self.set_raw_u32(off, val);
                self.kick_non_rw_count = self.kick_non_rw_count.saturating_add(1);
                let cur = self.raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS);
                self.set_raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS, cur | PVSCSI_INTR_CMPL_0);
            }
            PVSCSI_REG_OFFSET_KICK_RW_IO => {
                self.set_raw_u32(off, val);
                self.kick_rw_count = self.kick_rw_count.saturating_add(1);
                let cur = self.raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS);
                self.set_raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS, cur | PVSCSI_INTR_CMPL_0);
            }
            _ => self.set_raw_u32(off, val),
        }
        Ok(())
    }
}

/// Hardware or simulated `BAR0` MMIO aperture for VMware `PVSCSI`.
pub enum PvscsiAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedPvscsiBar0>),
}

impl PvscsiAperture {
    pub(crate) fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(b) => Ok(b.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(s) => Ok(s.regs.len()),
        }
    }

    pub(crate) fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > PVSCSI_BAR0_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= PVSCSI_MIN_MMIO_BYTES && off + 4 > io.len() {
                    return Ok(0);
                }
                kfail(io.read_u32(off))
            }
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub(crate) fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > PVSCSI_BAR0_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= PVSCSI_MIN_MMIO_BYTES && off + 4 > io.len() {
                    return Ok(());
                }
                kfail(io.write_u32(off, val))
            }
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }
}

pub(crate) type ShadowDmaPages = [[u8; PVSCSI_DMA_PAGE_BYTES]; PVSCSI_DMA_PAGES];

pub(crate) struct PvscsiHwState {
    pub(crate) bar0: PvscsiAperture,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; PVSCSI_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; PVSCSI_DMA_PAGES]>,
    pub(crate) shadow_dma: Option<Box<ShadowDmaPages>>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; PVSCSI_DMA_PAGES],
    pub(crate) last_setup_rings: PvscsiCmdDescSetupRingsWire,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: PvscsiTelemetry,
}

impl PvscsiHwState {
    pub(crate) fn write_dma_page(
        &mut self,
        page: usize,
        off: usize,
        src: &[u8],
    ) -> Result<(), KernReturn> {
        if page >= PVSCSI_DMA_PAGES || off + src.len() > PVSCSI_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (idx, &byte) in src.iter().enumerate() {
                kfail(ios[page].write_u8(off + idx, byte))?;
            }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    pub(crate) fn read_dma_page(
        &self,
        page: usize,
        off: usize,
        dst: &mut [u8],
    ) -> Result<(), KernReturn> {
        if page >= PVSCSI_DMA_PAGES || off + dst.len() > PVSCSI_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (idx, byte) in dst.iter_mut().enumerate() {
                *byte = kfail(ios[page].read_u8(off + idx))?;
            }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    pub(crate) fn write_rings_state_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        self.write_dma_page(PVSCSI_DMA_RINGS_STATE_PAGE_IDX, off, &val.to_le_bytes())
    }

    pub(crate) fn read_rings_state_u32(&self, off: usize) -> Result<u32, KernReturn> {
        let mut raw = [0u8; 4];
        self.read_dma_page(PVSCSI_DMA_RINGS_STATE_PAGE_IDX, off, &mut raw)?;
        Ok(u32::from_le_bytes(raw))
    }

    pub(crate) fn clear_dma_range(
        &mut self,
        page: usize,
        off: usize,
        len: usize,
    ) -> Result<(), KernReturn> {
        if page >= PVSCSI_DMA_PAGES || off + len > PVSCSI_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let zero_chunk = [0u8; 64];
        let mut cur = 0usize;
        while cur < len {
            let step = (len - cur).min(zero_chunk.len());
            self.write_dma_page(page, off + cur, &zero_chunk[..step])?;
            cur += step;
        }
        Ok(())
    }

    pub(crate) fn synthesize_ring_completion(&mut self, target_mask: u16) -> Result<(), KernReturn> {
        let mut rs_raw = [0u8; PvscsiRingsStateWire::SIZE];
        self.read_dma_page(PVSCSI_DMA_RINGS_STATE_PAGE_IDX, 0, &mut rs_raw)?;
        let mut rs = PvscsiRingsStateWire::decode(&rs_raw).ok_or(KernReturn::Failure)?;

        while rs.req_cons_idx != rs.req_prod_idx {
            let req_slot = (rs.req_cons_idx as usize) & (PVSCSI_REQ_RING_SLOTS - 1);
            let mut req_raw = [0u8; PvscsiRingReqDescWire::SIZE];
            self.read_dma_page(
                PVSCSI_DMA_REQ_RING_PAGE_IDX,
                req_slot * PvscsiRingReqDescWire::SIZE,
                &mut req_raw,
            )?;
            let req = PvscsiRingReqDescWire::decode(&req_raw).ok_or(KernReturn::Failure)?;

            let present =
                req.target < PVSCSI_MAX_TARGETS && (target_mask & (1u16 << (req.target as u32))) != 0;
            let cmp = if present {
                let inq = build_spc3_inquiry_36();
                let xfer = (req.data_len as usize)
                    .min(inq.len())
                    .min(PVSCSI_DMA_PAGE_BYTES);
                self.write_dma_page(PVSCSI_DMA_DATA_PAGE_IDX, 0, &inq[..xfer])?;
                PvscsiRingCmpDescWire::new(
                    req.context,
                    xfer as u64,
                    0,
                    BTSTAT_SUCCESS,
                    SCSI_STATUS_GOOD,
                )
            } else {
                PvscsiRingCmpDescWire::new(req.context, 0, 0, BTSTAT_SELTIMEO, SCSI_STATUS_GOOD)
            };

            let cmp_slot = (rs.cmp_prod_idx as usize) & (PVSCSI_CMP_RING_SLOTS - 1);
            self.write_dma_page(
                PVSCSI_DMA_CMP_RING_PAGE_IDX,
                cmp_slot * PvscsiRingCmpDescWire::SIZE,
                &cmp.encode(),
            )?;
            rs.req_cons_idx = rs.req_cons_idx.wrapping_add(1);
            rs.cmp_prod_idx = rs.cmp_prod_idx.wrapping_add(1);
        }
        self.write_dma_page(PVSCSI_DMA_RINGS_STATE_PAGE_IDX, 0, &rs.encode())
    }

    pub(crate) fn init_hardware(&mut self, pci_bus: u8) -> Result<(), KernReturn> {
        for page in 0..PVSCSI_DMA_PAGES {
            self.clear_dma_range(page, 0, PVSCSI_DMA_PAGE_BYTES)?;
        }
        self.bar0
            .write_u32(PVSCSI_REG_OFFSET_COMMAND, PVSCSI_CMD_ADAPTER_RESET)?;
        if self.bar0.read_u32(PVSCSI_REG_OFFSET_COMMAND_STATUS)? == PVSCSI_COMMAND_PROCESSING_FAILED
        {
            return Err(KernReturn::Failure);
        }
        self.bar0.write_u32(PVSCSI_REG_OFFSET_INTR_MASK, 0)?;
        self.bar0
            .write_u32(PVSCSI_REG_OFFSET_INTR_STATUS, PVSCSI_INTR_ALL_SUPPORTED)?;

        let rs_ppn = self.page_bus_addrs[PVSCSI_DMA_RINGS_STATE_PAGE_IDX] >> PVSCSI_PAGE_SHIFT;
        let req_ppn = self.page_bus_addrs[PVSCSI_DMA_REQ_RING_PAGE_IDX] >> PVSCSI_PAGE_SHIFT;
        let cmp_ppn = self.page_bus_addrs[PVSCSI_DMA_CMP_RING_PAGE_IDX] >> PVSCSI_PAGE_SHIFT;
        let setup = PvscsiCmdDescSetupRingsWire::from_single_page_ppns(rs_ppn, req_ppn, cmp_ppn);

        self.bar0
            .write_u32(PVSCSI_REG_OFFSET_COMMAND, PVSCSI_CMD_SETUP_RINGS)?;
        for &word in &setup.encode_words() {
            self.bar0.write_u32(PVSCSI_REG_OFFSET_COMMAND_DATA, word)?;
        }
        if self.bar0.read_u32(PVSCSI_REG_OFFSET_COMMAND_STATUS)?
            != PVSCSI_COMMAND_PROCESSING_SUCCEEDED
        {
            return Err(KernReturn::Failure);
        }
        self.last_setup_rings = setup;

        let req_log2 = self.read_rings_state_u32(PVSCSI_RINGS_STATE_REQ_NUM_LOG2_OFF)?;
        let cmp_log2 = self.read_rings_state_u32(PVSCSI_RINGS_STATE_CMP_NUM_LOG2_OFF)?;
        if req_log2 == 0 && cmp_log2 == 0 {
            let init_rs = PvscsiRingsStateWire::initialized();
            self.write_dma_page(PVSCSI_DMA_RINGS_STATE_PAGE_IDX, 0, &init_rs.encode())?;
        }

        let resets = match self.bar0 {
            PvscsiAperture::Mmio(_) => 1,
            PvscsiAperture::Simulated(ref s) => s.adapter_resets.max(1),
        };
        self.snap = make_init_snap(pci_bus, resets);
        Ok(())
    }
}

impl Drop for PvscsiHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar0.write_u32(PVSCSI_REG_OFFSET_INTR_MASK, 0);
            let _ = self
                .bar0
                .write_u32(PVSCSI_REG_OFFSET_COMMAND, PVSCSI_CMD_ADAPTER_RESET);
        }
    }
}
