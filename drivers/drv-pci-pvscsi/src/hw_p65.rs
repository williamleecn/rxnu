#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `hw.rs`.

use super::*;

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
