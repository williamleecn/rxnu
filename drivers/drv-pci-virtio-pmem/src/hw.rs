//! `drv-pci-virtio-pmem` internal VirtIO 1.2 `BAR4` & `req_vq` Virtqueue `0` DMA hardware state.

use crate::consts::*;
use crate::sim::{
    process_shadow_virtqueue0, PassiveRamVirtioPmemState, ShadowDmaPages, VirtioPmemAperture,
    VirtioPmemBarLayout,
};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

pub(crate) struct VirtioPmemHwState {
    pub(crate) bar4: VirtioPmemAperture,
    pub(crate) separate_notify_bar: Option<Revocable<IoMem>>,
    pub(crate) layout: VirtioPmemBarLayout,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; VIRTIO_PMEM_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; VIRTIO_PMEM_DMA_PAGES]>,
    pub(crate) shadow_dma: Option<Box<ShadowDmaPages>>,
    pub(crate) passive_ram: Option<PassiveRamVirtioPmemState>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; VIRTIO_PMEM_DMA_PAGES],
    pub(crate) qsize: u16,
    pub(crate) q_notify_off: u16,
    pub(crate) avail_idx: u16,
    pub(crate) last_used_idx: u16,
    pub(crate) next_pair_idx: usize,
    pub(crate) last_cfg: VirtioPmemConfigWire,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: VirtioPmemTelemetry,
}

impl VirtioPmemHwState {
    pub(crate) fn write_dma_page(&mut self, page: usize, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page >= VIRTIO_PMEM_DMA_PAGES || off.saturating_add(src.len()) > VIRTIO_PMEM_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, &b) in src.iter().enumerate() { kfail(ios[page].write_u8(off + i, b))?; }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    pub(crate) fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if page >= VIRTIO_PMEM_DMA_PAGES || off.saturating_add(dst.len()) > VIRTIO_PMEM_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, byte) in dst.iter_mut().enumerate() { *byte = kfail(ios[page].read_u8(off + i))?; }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    fn read_dma_u16(&self, page: usize, off: usize) -> Result<u16, KernReturn> {
        let mut b = [0u8; 2];
        self.read_dma_page(page, off, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    fn write_dma_u16(&mut self, page: usize, off: usize, val: u16) -> Result<(), KernReturn> {
        self.write_dma_page(page, off, &val.to_le_bytes())
    }

    fn clear_dma_page(&mut self, page: usize) -> Result<(), KernReturn> {
        let zeros = [0u8; 64];
        for off in (0..VIRTIO_PMEM_DMA_PAGE_BYTES).step_by(64) {
            self.write_dma_page(page, off, &zeros)?;
        }
        Ok(())
    }

    fn write_desc(&mut self, slot: u16, addr: u64, len: u32, flags: u16, next: u16) -> Result<(), KernReturn> {
        let mut raw = [0u8; VRING_DESC_STRIDE];
        raw[0..8].copy_from_slice(&addr.to_le_bytes());
        raw[8..12].copy_from_slice(&len.to_le_bytes());
        raw[12..14].copy_from_slice(&flags.to_le_bytes());
        raw[14..16].copy_from_slice(&next.to_le_bytes());
        self.write_dma_page(VIRTIO_PMEM_DMA_DESC_PAGE_IDX, (slot as usize) * VRING_DESC_STRIDE, &raw)
    }

    fn read_device_config_consistent(&mut self) -> Result<VirtioPmemConfigWire, KernReturn> {
        let (c_off, d_off) = (self.layout.common_off, self.layout.device_off);
        let mut raw = [0u8; VIRTIO_PMEM_CONFIG_BYTES];
        for _ in 0..8 {
            let gen0 = self.bar4.read_u8(c_off + COMMON_CFG_CFGGEN)?;
            for off in (0..VIRTIO_PMEM_CONFIG_BYTES).step_by(4) {
                raw[off..off + 4].copy_from_slice(&self.bar4.read_u32(d_off + off)?.to_le_bytes());
            }
            if gen0 == self.bar4.read_u8(c_off + COMMON_CFG_CFGGEN)? { break; }
        }
        let cfg = VirtioPmemConfigWire::decode(&raw).ok_or(KernReturn::Failure)?;
        self.last_cfg = cfg;
        self.write_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_CFG_MIRROR_DMA_OFFSET, &raw)?;
        Ok(cfg)
    }

    fn sync_snap_from_cfg(&mut self, cfg: &VirtioPmemConfigWire) {
        self.snap.region_base_pa = cfg.start;
        self.snap.region_size_bytes = cfg.size;
        self.snap.region_mb = cfg.region_mb();
        self.snap.window_pages_4k = cfg.window_pages_4k();
    }

    pub(crate) fn stage_shadow_window_write(&mut self, window_offset_4k: u32, pattern: u64) -> Result<(), KernReturn> {
        if let VirtioPmemAperture::Simulated(ref mut sim) = self.bar4 {
            sim.window.write_u64_at_page(window_offset_4k, pattern);
            Ok(())
        } else if let Some(ref mut pram) = self.passive_ram {
            pram.window.write_u64_at_page(window_offset_4k, pattern);
            Ok(())
        } else {
            Err(KernReturn::NotSupported)
        }
    }

    pub(crate) fn read_shadow_window_u64(&self, window_offset_4k: u32, persisted_only: bool) -> Result<u64, KernReturn> {
        if let VirtioPmemAperture::Simulated(ref sim) = self.bar4 {
            Ok(if persisted_only {
                sim.window.read_persisted_u64_at_page(window_offset_4k)
            } else {
                sim.window.read_u64_at_page(window_offset_4k)
            })
        } else if let Some(ref pram) = self.passive_ram {
            Ok(if persisted_only {
                pram.window.read_persisted_u64_at_page(window_offset_4k)
            } else {
                pram.window.read_u64_at_page(window_offset_4k)
            })
        } else {
            Err(KernReturn::NotSupported)
        }
    }

    fn ring_doorbell_and_emulate(&mut self) -> Result<(), KernReturn> {
        let n_off = self.layout.notify_off + (self.q_notify_off as usize) * self.layout.notify_mult;
        if let Some(ref sep) = self.separate_notify_bar {
            kfail(sep.try_access().ok_or(KernReturn::Failure)?.write_u16(n_off, VIRTIO_PMEM_VQ_REQ))?;
        } else {
            self.bar4.write_u16(n_off, VIRTIO_PMEM_VQ_REQ)?;
        }

        let page3_bus = self.page_bus_addrs[VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX];
        if let (VirtioPmemAperture::Simulated(ref mut sim), Some(ref mut shadow)) =
            (&mut self.bar4, &mut self.shadow_dma)
        {
            if sim.doorbell_pending {
                sim.doorbell_pending = false;
                let n = process_shadow_virtqueue0(
                    shadow, page3_bus, self.qsize, &mut sim.dev_used_idx, &mut sim.window,
                )?;
                if n > 0 { sim.regs[VIRTIO_PMEM_ISR_CFG_OFFSET] |= 0x01; }
            }
        } else if let (Some(ref mut pram), Some(ref mut shadow)) = (&mut self.passive_ram, &mut self.shadow_dma) {
            if self.bar4.read_u16(n_off)? == VIRTIO_PMEM_VQ_REQ {
                let n = process_shadow_virtqueue0(
                    shadow, page3_bus, self.qsize, &mut pram.dev_used_idx, &mut pram.window,
                )?;
                if n > 0 { self.bar4.write_u8(self.layout.isr_off, 1)?; }
                self.bar4.write_u16(n_off, VIRTIO_PMEM_NOTIFY_DOORBELL_IDLE)?;
            }
        }
        Ok(())
    }

    pub(crate) fn execute_flush_vq0(&mut self, req: &VirtioPmemReqWire) -> Result<VirtioPmemRespWire, KernReturn> {
        if self.qsize < 2 { return Err(KernReturn::NotSupported); }
        self.last_used_idx = self.read_dma_u16(VIRTIO_PMEM_DMA_USED_PAGE_IDX, VRING_USED_IDX_OFF)?;
        let num_pairs = (self.qsize as usize) / 2;
        let pair = self.next_pair_idx % num_pairs;
        self.next_pair_idx = (pair + 1) % num_pairs;
        let (head, resp_slot) = ((pair * 2) as u16, (pair * 2 + 1) as u16);

        self.write_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_REQ_DMA_OFFSET, &req.encode())?;
        self.write_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_RESP_DMA_OFFSET, &[0xFFu8; VIRTIO_PMEM_RESP_BYTES])?;

        let p3_bus = self.page_bus_addrs[VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX];
        self.write_desc(head, p3_bus + (VIRTIO_PMEM_REQ_DMA_OFFSET as u64), VIRTIO_PMEM_REQ_BYTES as u32, VRING_DESC_F_NEXT, resp_slot)?;
        self.write_desc(resp_slot, p3_bus + (VIRTIO_PMEM_RESP_DMA_OFFSET as u64), VIRTIO_PMEM_RESP_BYTES as u32, VRING_DESC_F_WRITE, 0)?;

        let avail_slot = (self.avail_idx % self.qsize) as usize;
        self.write_dma_u16(VIRTIO_PMEM_DMA_AVAIL_PAGE_IDX, VRING_AVAIL_RING_OFF + avail_slot * 2, head)?;
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.write_dma_u16(VIRTIO_PMEM_DMA_AVAIL_PAGE_IDX, VRING_AVAIL_IDX_OFF, self.avail_idx)?;
        fence(Ordering::SeqCst);

        self.ring_doorbell_and_emulate()?;

        let mut completed = false;
        for _ in 0..VIRTIO_PMEM_POLL_MAX_SPINS {
            fence(Ordering::SeqCst);
            let cur_used = self.read_dma_u16(VIRTIO_PMEM_DMA_USED_PAGE_IDX, VRING_USED_IDX_OFF)?;
            if cur_used != self.last_used_idx {
                self.last_used_idx = cur_used;
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed { return Err(KernReturn::OperationTimedOut); }

        fence(Ordering::SeqCst);
        let mut resp_raw = [0u8; VIRTIO_PMEM_RESP_BYTES];
        self.read_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_RESP_DMA_OFFSET, &mut resp_raw)?;
        VirtioPmemRespWire::decode(&resp_raw).ok_or(KernReturn::Failure)
    }

    pub(crate) fn init_hardware(
        &mut self,
        pci_bus: u8,
        aer_cap_offset: u16,
        ats_cap_offset: u16,
        passthrough_phys_addrs: Option<[u64; VIRTIO_PMEM_DMA_PAGES]>,
    ) -> Result<bool, KernReturn> {
        for page in 0..VIRTIO_PMEM_DMA_PAGES { self.clear_dma_page(page)?; }
        let c_off = self.layout.common_off;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, 0)?;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE)?;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER)?;

        self.bar4.write_u32(c_off + COMMON_CFG_DFSELECT, 0)?;
        let feat_lo = self.bar4.read_u32(c_off + COMMON_CFG_DF)?;
        self.bar4.write_u32(c_off + COMMON_CFG_DFSELECT, 1)?;
        let feat_hi = self.bar4.read_u32(c_off + COMMON_CFG_DF)?;
        if (feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::NotSupported);
        }

        let neg_lo = feat_lo & VIRTIO_PMEM_F_SHMEM_REGION;
        let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
        self.bar4.write_u32(c_off + COMMON_CFG_GFSELECT, 0)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GF, neg_lo)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GFSELECT, 1)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GF, neg_hi)?;

        let st_feat = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, st_feat)?;
        if (self.bar4.read_u8(c_off + COMMON_CFG_STATUS)? & VIRTIO_STATUS_FEATURES_OK) == 0 {
            self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::Failure);
        }

        let access_platform = (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;
        if let Some(phys) = passthrough_phys_addrs {
            if !access_platform || self._vtd_domain.is_some() { self.page_bus_addrs = phys; }
        }

        self.bar4.write_u16(c_off + COMMON_CFG_Q_SELECT, VIRTIO_PMEM_VQ_REQ)?;
        let max_q = self.bar4.read_u16(c_off + COMMON_CFG_Q_SIZE)?;
        if max_q < 2 {
            self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::NotSupported);
        }
        let q_size = max_q.min(VIRTIO_PMEM_QUEUE_SIZE_DEFAULT);
        self.bar4.write_u16(c_off + COMMON_CFG_Q_SIZE, q_size)?;
        let noff = self.bar4.read_u16(c_off + COMMON_CFG_Q_NOFF)?;

        let [desc_bus, avail_bus, used_bus, _] = self.page_bus_addrs;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_DESCLO, desc_bus as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_DESCHI, (desc_bus >> 32) as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_AVAILLO, avail_bus as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_AVAILHI, (avail_bus >> 32) as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_USEDLO, used_bus as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_USEDHI, (used_bus >> 32) as u32)?;
        self.bar4.write_u16(c_off + COMMON_CFG_Q_ENABLE, 1)?;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK)?;

        self.qsize = q_size;
        self.q_notify_off = noff;
        self.avail_idx = 0;
        self.last_used_idx = 0;
        self.next_pair_idx = 0;

        let cfg = self.read_device_config_consistent()?;
        if !cfg.is_valid_geometry() { return Err(KernReturn::NotSupported); }

        let effective_bus = if pci_bus == 0 { VIRTIO_PMEM_SECONDARY_BUS_DEFAULT } else { pci_bus };
        self.snap = VirtioPmemTelemetry::zeroed();
        self.snap.online = true;
        self.snap.vtd_domain_id = VTD_VIRTIO_PMEM_DOMAIN_ID;
        self.snap.pci_bus = effective_bus;
        self.snap.aer_cap_offset = aer_cap_offset;
        self.snap.ats_cap_offset = ats_cap_offset;
        self.snap.shmem_region_feature = (neg_lo & VIRTIO_PMEM_F_SHMEM_REGION) != 0;
        self.snap.iova_base = VIRTIO_PMEM_DMA_IOVA_BASE;
        self.sync_snap_from_cfg(&cfg);
        Ok(access_platform)
    }
}

impl Drop for VirtioPmemHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar4.write_u8(self.layout.common_off + COMMON_CFG_STATUS, 0);
        }
    }
}
