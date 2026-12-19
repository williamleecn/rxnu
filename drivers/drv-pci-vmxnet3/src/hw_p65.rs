#![forbid(unsafe_code)]

use super::*;

pub(crate) struct Vmxnet3HwState {
    pub(crate) bars: Vmxnet3Apertures,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; VMXNET3_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; VMXNET3_DMA_NUM_PAGES]>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; VMXNET3_DMA_NUM_PAGES],
    pub(crate) tx_prod: usize,
    pub(crate) tx_gen: bool,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: Vmxnet3Telemetry,
}

impl Vmxnet3HwState {
    pub(crate) fn write_dma_page(
        &mut self,
        page_idx: usize,
        offset: usize,
        src: &[u8],
    ) -> Result<(), KernReturn> {
        if let Some(ref ios) = self.dma_ios {
            write_iomem_bytes(&ios[page_idx], offset, src)?;
        } else if let Vmxnet3Apertures::Simulated(ref mut sim) = self.bars {
            sim.dma_pages[page_idx][offset..offset + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    pub(crate) fn read_dma_page(
        &self,
        page_idx: usize,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<(), KernReturn> {
        if let Some(ref ios) = self.dma_ios {
            read_iomem_bytes(&ios[page_idx], offset, dst)?;
        } else if let Vmxnet3Apertures::Simulated(ref sim) = self.bars {
            dst.copy_from_slice(&sim.dma_pages[page_idx][offset..offset + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }
}

impl Drop for Vmxnet3HwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self
                .bars
                .write_bar1_u32(VMXNET3_REG_CMD, VMXNET3_CMD_QUIESCE_DEV);
        }
    }
}
