#![forbid(unsafe_code)]

//! VirtIO-9P split-virtqueue 0 hardware state, DMA page staging, and BAR4 doorbell/mount-tag helpers.

#[path = "hw_p64.rs"]
mod hw_p64;

use alloc::boxed::Box;
use alloc::vec::Vec;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use crate::consts::*;
use crate::sim::{
    process_shadow_virtqueue0, PassiveRamVirtio9pState, ShadowDmaPages, Virtio9pAperture,
    Virtio9pBarLayout,
};

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

pub(crate) struct Virtio9pHwState {
    pub(crate) bar4: Virtio9pAperture,
    pub(crate) separate_notify_bar: Option<Revocable<IoMem>>,
    pub(crate) layout: Virtio9pBarLayout,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; VIRTIO_9P_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; VIRTIO_9P_DMA_PAGES]>,
    pub(crate) shadow_dma: Option<Box<ShadowDmaPages>>,
    pub(crate) passive_ram: Option<PassiveRamVirtio9pState>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; VIRTIO_9P_DMA_PAGES],
    pub(crate) qsize: u16,
    pub(crate) q_notify_off: u16,
    pub(crate) avail_idx: u16,
    pub(crate) last_used_idx: u16,
    pub(crate) next_pair_idx: usize,
    pub(crate) next_rpc_tag: u16,
    pub(crate) last_cfg: Virtio9pConfigWire,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: Virtio9pTelemetry,
}

impl Virtio9pHwState {
    pub(crate) fn alloc_rpc_tag(&mut self) -> u16 {
        let tag = if self.next_rpc_tag == 0 || self.next_rpc_tag == P9_NOTAG {
            1
        } else {
            self.next_rpc_tag
        };
        self.next_rpc_tag = if tag >= P9_NOTAG - 1 { 1 } else { tag + 1 };
        tag
    }

    pub(crate) fn write_dma_page(
        &mut self,
        page: usize,
        off: usize,
        src: &[u8],
    ) -> Result<(), KernReturn> {
        if page >= VIRTIO_9P_DMA_PAGES || off.saturating_add(src.len()) > VIRTIO_9P_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, &b) in src.iter().enumerate() {
                kfail(ios[page].write_u8(off + i, b))?;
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
        if page >= VIRTIO_9P_DMA_PAGES || off.saturating_add(dst.len()) > VIRTIO_9P_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, byte) in dst.iter_mut().enumerate() {
                *byte = kfail(ios[page].read_u8(off + i))?;
            }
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
        for off in (0..VIRTIO_9P_DMA_PAGE_BYTES).step_by(64) {
            self.write_dma_page(page, off, &zeros)?;
        }
        Ok(())
    }

    fn write_desc(
        &mut self,
        slot: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) -> Result<(), KernReturn> {
        let mut raw = [0u8; VRING_DESC_STRIDE];
        raw[0..8].copy_from_slice(&addr.to_le_bytes());
        raw[8..12].copy_from_slice(&len.to_le_bytes());
        raw[12..14].copy_from_slice(&flags.to_le_bytes());
        raw[14..16].copy_from_slice(&next.to_le_bytes());
        self.write_dma_page(
            VIRTIO_9P_DMA_DESC_PAGE_IDX,
            (slot as usize) * VRING_DESC_STRIDE,
            &raw,
        )
    }

    fn read_mount_tag_consistent(
        &mut self,
        has_tag_feat: bool,
    ) -> Result<Virtio9pConfigWire, KernReturn> {
        if !has_tag_feat {
            let fallback = Virtio9pConfigWire::qemu_default();
            self.last_cfg = fallback;
            self.write_dma_page(
                VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX,
                VIRTIO_9P_CFG_MIRROR_DMA_OFFSET,
                &fallback.encode(),
            )?;
            return Ok(fallback);
        }
        let (c_off, d_off) = (self.layout.common_off, self.layout.device_off);
        let mut raw_tag = [0u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES];
        let mut raw_len = 0u16;
        for _ in 0..8 {
            let gen0 = self.bar4.read_u8(c_off + COMMON_CFG_CFGGEN)?;
            raw_len = self.bar4.read_u16(d_off + VIRTIO_9P_CFG_TAG_LEN_OFFSET)?;
            raw_tag.fill(0);
            let copy_len = (raw_len as usize).min(VIRTIO_9P_MOUNT_TAG_BUF_BYTES);
            for (idx, dst) in raw_tag.iter_mut().enumerate().take(copy_len) {
                if d_off + VIRTIO_9P_CFG_TAG_BYTES_OFFSET + idx < self.layout.bar_bytes {
                    *dst = self.bar4.read_u8(d_off + VIRTIO_9P_CFG_TAG_BYTES_OFFSET + idx)?;
                }
            }
            if gen0 == self.bar4.read_u8(c_off + COMMON_CFG_CFGGEN)? {
                break;
            }
        }
        let cfg = if raw_len == 0 || raw_len == u16::MAX {
            Virtio9pConfigWire::qemu_default()
        } else {
            let take = (raw_len as usize).min(VIRTIO_9P_MOUNT_TAG_BUF_BYTES);
            Virtio9pConfigWire::from_tag_bytes(&raw_tag[..take])
        };
        self.last_cfg = cfg;
        self.write_dma_page(
            VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX,
            VIRTIO_9P_CFG_MIRROR_DMA_OFFSET,
            &cfg.encode(),
        )?;
        Ok(cfg)
    }

    fn ring_doorbell_and_emulate(&mut self) -> Result<(), KernReturn> {
        let n_off =
            self.layout.notify_off + (self.q_notify_off as usize) * self.layout.notify_mult;
        if let Some(ref sep) = self.separate_notify_bar {
            kfail(
                sep.try_access()
                    .ok_or(KernReturn::Failure)?
                    .write_u16(n_off, VIRTIO_9P_VQ_REQUESTS),
            )?;
        } else {
            self.bar4.write_u16(n_off, VIRTIO_9P_VQ_REQUESTS)?;
        }

        let page3_bus = self.page_bus_addrs[VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX];
        if let (Virtio9pAperture::Simulated(ref mut sim), Some(ref mut shadow)) =
            (&mut self.bar4, &mut self.shadow_dma)
        {
            if sim.doorbell_pending {
                sim.doorbell_pending = false;
                let n = process_shadow_virtqueue0(
                    shadow,
                    page3_bus,
                    self.qsize,
                    &mut sim.dev_used_idx,
                    &mut sim.server,
                )?;
                if n > 0 {
                    sim.regs[VIRTIO_9P_ISR_CFG_OFFSET] |= 0x01;
                }
            }
        } else if let (Some(ref mut pram), Some(ref mut shadow)) =
            (&mut self.passive_ram, &mut self.shadow_dma)
        {
            if self.bar4.read_u16(n_off)? == VIRTIO_9P_VQ_REQUESTS {
                let n = process_shadow_virtqueue0(
                    shadow,
                    page3_bus,
                    self.qsize,
                    &mut pram.dev_used_idx,
                    &mut pram.server,
                )?;
                if n > 0 {
                    self.bar4.write_u8(self.layout.isr_off, 1)?;
                }
                self.bar4.write_u16(n_off, VIRTIO_9P_NOTIFY_DOORBELL_IDLE)?;
            }
        }
        Ok(())
    }
}
