#![forbid(unsafe_code)]

use crate::*;
use core::sync::atomic::{fence, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

pub(crate) struct SplitVirtqueueDma {
    ring_dma: DmaCoherent<[u8; VIRTIO_BALLOON_PAGE_BYTES]>,
    ring_io: IoMem,
    buf_dma: DmaCoherent<[u8; VIRTIO_BALLOON_PAGE_BYTES]>,
    buf_io: IoMem,
    ring_iova_off: u64,
    buf_iova_off: u64,
    buf_dev_addr: u64,
    pub(crate) qsize: u16,
    pub(crate) notify_off: u16,
    last_used_idx: u16,
    avail_idx: u16,
    next_slot: usize,
}

impl SplitVirtqueueDma {
    pub(crate) fn alloc(ring_iova_off: u64, buf_iova_off: u64) -> Result<Self, KernReturn> {
        let ring_dma = DmaCoherent::<[u8; VIRTIO_BALLOON_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let ring_io = kfail(IoMem::from_phys_range(
            ring_dma.iova(),
            VIRTIO_BALLOON_PAGE_BYTES,
        ))?;
        let buf_dma = DmaCoherent::<[u8; VIRTIO_BALLOON_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let buf_io = kfail(IoMem::from_phys_range(
            buf_dma.iova(),
            VIRTIO_BALLOON_PAGE_BYTES,
        ))?;
        Ok(Self {
            ring_dma,
            ring_io,
            buf_dma,
            buf_io,
            ring_iova_off,
            buf_iova_off,
            buf_dev_addr: 0,
            qsize: 0,
            notify_off: 0,
            last_used_idx: 0,
            avail_idx: 0,
            next_slot: 0,
        })
    }

    pub(crate) fn map_into_vtd(
        &self,
        domain: &VtdDomain,
        dev_writes_buf: bool,
    ) -> Result<(), KernReturn> {
        let ring_va = VIRTIO_BALLOON_IOVA_BASE + self.ring_iova_off;
        let buf_va = VIRTIO_BALLOON_IOVA_BASE + self.buf_iova_off;
        kfail(domain.map_iova_4k(ring_va, self.ring_dma.iova(), true, true))?;
        kfail(domain.map_iova_4k(buf_va, self.buf_dma.iova(), !dev_writes_buf, dev_writes_buf))
    }

    pub(crate) fn enable_on_device(
        &mut self,
        mmio: &IoMem,
        c_off: usize,
        q_idx: u16,
        iova_active: bool,
    ) -> Result<bool, KernReturn> {
        let ring_addr = if iova_active {
            VIRTIO_BALLOON_IOVA_BASE + self.ring_iova_off
        } else {
            self.ring_dma.iova()
        };
        self.buf_dev_addr = if iova_active {
            VIRTIO_BALLOON_IOVA_BASE + self.buf_iova_off
        } else {
            self.buf_dma.iova()
        };
        kfail(mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, q_idx))?;
        let max_sz = kfail(mmio.read_u16(c_off + COMMON_CFG_Q_SIZE))?;
        if max_sz == 0 {
            return Ok(false);
        }
        let q_size = max_sz.min(BALLOON_QUEUE_SIZE);
        kfail(mmio.write_u16(c_off + COMMON_CFG_Q_SIZE, q_size))?;
        let noff = kfail(mmio.read_u16(c_off + COMMON_CFG_Q_NOFF))?;
        kfail(mmio.write_u64(c_off + COMMON_CFG_Q_DESCLO, ring_addr))?;
        kfail(mmio.write_u64(c_off + COMMON_CFG_Q_AVAILLO, ring_addr + VRING_AVAIL_OFF))?;
        kfail(mmio.write_u64(c_off + COMMON_CFG_Q_USEDLO, ring_addr + VRING_USED_OFF))?;
        kfail(mmio.write_u16(c_off + COMMON_CFG_Q_ENABLE, 1))?;
        self.qsize = q_size;
        self.notify_off = noff;
        Ok(true)
    }

    fn write_desc(&self, slot: usize, addr: u64, len: u32, flags: u16) -> Result<(), KernReturn> {
        let d = slot * VRING_DESC_STRIDE;
        kfail(self.ring_io.write_u64(d, addr))?;
        kfail(self.ring_io.write_u32(d + 8, len))?;
        kfail(self.ring_io.write_u16(d + 12, flags))?;
        kfail(self.ring_io.write_u16(d + 14, 0))
    }

    pub(crate) fn submit_out_payload(&mut self, payload: &[u8]) -> Result<(), KernReturn> {
        if self.qsize == 0 || payload.is_empty() || payload.len() > BALLOON_SLOT_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Ok(cur_used) = self.ring_io.read_u16(VRING_USED_IDX_OFF) {
            self.last_used_idx = cur_used;
        }
        if (self.avail_idx.wrapping_sub(self.last_used_idx) as usize) >= BALLOON_RING_SLOTS {
            return Err(KernReturn::NoSpace);
        }
        let slot = self.next_slot % BALLOON_RING_SLOTS;
        self.next_slot = (slot + 1) % BALLOON_RING_SLOTS;
        let in_page_off = slot * BALLOON_SLOT_BYTES;
        for (i, &b) in payload.iter().enumerate() {
            kfail(self.buf_io.write_u8(in_page_off + i, b))?;
        }
        let addr = self.buf_dev_addr + (in_page_off as u64);
        self.write_desc(slot, addr, payload.len() as u32, 0)?;
        let ring_slot = (self.avail_idx % self.qsize) as usize;
        kfail(
            self.ring_io
                .write_u16(VRING_AVAIL_RING_OFF + ring_slot * 2, slot as u16),
        )?;
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        kfail(self.ring_io.write_u16(VRING_AVAIL_IDX_OFF, self.avail_idx))?;
        fence(Ordering::SeqCst);
        Ok(())
    }

    pub(crate) fn poll_completion(&mut self) -> Result<(), KernReturn> {
        for _ in 0..BALLOON_POLL_SPINS {
            fence(Ordering::SeqCst);
            let used_idx = kfail(self.ring_io.read_u16(VRING_USED_IDX_OFF))?;
            if used_idx != self.last_used_idx {
                self.last_used_idx = used_idx;
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Ok(())
    }
}

pub(crate) struct VirtioBalloonHwState {
    pub(crate) common_bar_mmio: Revocable<IoMem>,
    pub(crate) notify_bar_mmio: Revocable<IoMem>,
    pub(crate) dev_bar_mmio: Option<Revocable<IoMem>>,
    pub(crate) dev_cfg_off: usize,
    pub(crate) dev_cfg_len: usize,
    pub(crate) notify_base_off: usize,
    pub(crate) notify_mult: usize,
    pub(crate) inflate_vq: SplitVirtqueueDma,
    pub(crate) deflate_vq: SplitVirtqueueDma,
    pub(crate) stats_vq: SplitVirtqueueDma,
    pub(crate) _vtd_domain: VtdDomain,
    pub(crate) must_tell_host: bool,
    pub(crate) stats_vq_active: bool,
    pub(crate) snap: VirtioBalloonTelemetry,
}

impl VirtioBalloonHwState {
    pub(crate) fn ring_doorbell(&self, q_notify_off: u16, q_idx: u16) -> Result<(), KernReturn> {
        let off = self.notify_base_off + (q_notify_off as usize) * self.notify_mult;
        let mmio = self
            .notify_bar_mmio
            .try_access()
            .ok_or(KernReturn::Failure)?;
        kfail(mmio.write_u16(off, q_idx))
    }

    pub(crate) fn read_cfg_pages(&self) -> Option<(u32, u32)> {
        if self.dev_cfg_len < CFG_BALLOON_MIN_BYTES {
            return None;
        }
        let dmmio = self.dev_bar_mmio.as_ref()?.try_access()?;
        let num_pages = dmmio
            .read_u32(self.dev_cfg_off + CFG_NUM_PAGES_OFFSET)
            .ok()?;
        let actual = dmmio.read_u32(self.dev_cfg_off + CFG_ACTUAL_OFFSET).ok()?;
        Some((num_pages, actual))
    }

    pub(crate) fn write_cfg_actual(&self, actual_pages: u32) -> Result<(), KernReturn> {
        if self.dev_cfg_len < CFG_BALLOON_MIN_BYTES {
            return Ok(());
        }
        let Some(rev) = self.dev_bar_mmio.as_ref() else {
            return Ok(());
        };
        let dmmio = rev.try_access().ok_or(KernReturn::Failure)?;
        kfail(dmmio.write_u32(self.dev_cfg_off + CFG_ACTUAL_OFFSET, actual_pages))
    }
}

pub(crate) fn read_initial_balloon_cfg(
    dmmio_opt: Option<&IoMem>,
    d_off: usize,
    d_len: usize,
) -> (u32, u32) {
    if let Some(dmmio) = dmmio_opt {
        if d_len >= CFG_BALLOON_MIN_BYTES {
            let target = dmmio.read_u32(d_off + CFG_NUM_PAGES_OFFSET).unwrap_or(0);
            let actual = dmmio.read_u32(d_off + CFG_ACTUAL_OFFSET).unwrap_or(0);
            return (target, actual);
        }
    }
    (0, 0)
}
