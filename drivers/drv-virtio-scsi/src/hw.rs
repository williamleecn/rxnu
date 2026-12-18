//! VirtIO-SCSI split-virtqueue 2-descriptor CDB request/response DMA engine and config helpers.

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use crate::consts::*;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

pub(crate) struct SplitVirtqueueDma {
    pub(crate) ring_dma: DmaCoherent<[u8; VIRTIO_SCSI_PAGE_BYTES]>,
    pub(crate) ring_io: IoMem,
    pub(crate) out_dma: DmaCoherent<[u8; VIRTIO_SCSI_PAGE_BYTES]>,
    pub(crate) out_io: IoMem,
    pub(crate) in_dma: Option<DmaCoherent<[u8; VIRTIO_SCSI_PAGE_BYTES]>>,
    pub(crate) in_io: Option<IoMem>,
    pub(crate) ring_iova_off: u64,
    pub(crate) out_iova_off: u64,
    pub(crate) in_iova_off: u64,
    pub(crate) out_dev_addr: u64,
    pub(crate) in_dev_addr: u64,
    pub(crate) qsize: u16,
    pub(crate) notify_off: u16,
    pub(crate) last_used_idx: u16,
    pub(crate) avail_idx: u16,
    pub(crate) next_pair_slot: usize,
}

impl SplitVirtqueueDma {
    pub(crate) fn alloc_single(ring_iova_off: u64, buf_iova_off: u64) -> Result<Self, KernReturn> {
        let ring_dma = DmaCoherent::<[u8; VIRTIO_SCSI_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let ring_io = kfail(IoMem::from_phys_range(
            ring_dma.iova(),
            VIRTIO_SCSI_PAGE_BYTES,
        ))?;
        let out_dma = DmaCoherent::<[u8; VIRTIO_SCSI_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let out_io = kfail(IoMem::from_phys_range(
            out_dma.iova(),
            VIRTIO_SCSI_PAGE_BYTES,
        ))?;
        Ok(Self {
            ring_dma,
            ring_io,
            out_dma,
            out_io,
            in_dma: None,
            in_io: None,
            ring_iova_off,
            out_iova_off: buf_iova_off,
            in_iova_off: 0,
            out_dev_addr: 0,
            in_dev_addr: 0,
            qsize: 0,
            notify_off: 0,
            last_used_idx: 0,
            avail_idx: 0,
            next_pair_slot: 0,
        })
    }

    pub(crate) fn alloc_duplex(
        ring_iova_off: u64,
        out_iova_off: u64,
        in_iova_off: u64,
    ) -> Result<Self, KernReturn> {
        let mut vq = Self::alloc_single(ring_iova_off, out_iova_off)?;
        let in_dma = DmaCoherent::<[u8; VIRTIO_SCSI_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let in_io = kfail(IoMem::from_phys_range(
            in_dma.iova(),
            VIRTIO_SCSI_PAGE_BYTES,
        ))?;
        vq.in_dma = Some(in_dma);
        vq.in_io = Some(in_io);
        vq.in_iova_off = in_iova_off;
        Ok(vq)
    }

    pub(crate) fn map_into_vtd(&self, domain: &VtdDomain) -> Result<(), KernReturn> {
        let ring_va = VIRTIO_SCSI_IOVA_BASE + self.ring_iova_off;
        let out_va = VIRTIO_SCSI_IOVA_BASE + self.out_iova_off;
        kfail(domain.map_iova_4k(ring_va, self.ring_dma.iova(), true, true))?;
        kfail(domain.map_iova_4k(out_va, self.out_dma.iova(), true, true))?;
        if let Some(in_dma) = self.in_dma.as_ref() {
            let in_va = VIRTIO_SCSI_IOVA_BASE + self.in_iova_off;
            kfail(domain.map_iova_4k(in_va, in_dma.iova(), true, true))?;
        }
        Ok(())
    }

    pub(crate) fn enable_on_device(
        &mut self,
        mmio: &IoMem,
        c_off: usize,
        q_idx: u16,
        iova_active: bool,
    ) -> Result<bool, KernReturn> {
        let ring_addr = if iova_active {
            VIRTIO_SCSI_IOVA_BASE + self.ring_iova_off
        } else {
            self.ring_dma.iova()
        };
        self.out_dev_addr = if iova_active {
            VIRTIO_SCSI_IOVA_BASE + self.out_iova_off
        } else {
            self.out_dma.iova()
        };
        if let Some(in_dma) = self.in_dma.as_ref() {
            self.in_dev_addr = if iova_active {
                VIRTIO_SCSI_IOVA_BASE + self.in_iova_off
            } else {
                in_dma.iova()
            };
        }
        kfail(mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, q_idx))?;
        let max_sz = kfail(mmio.read_u16(c_off + COMMON_CFG_Q_SIZE))?;
        if max_sz < 2 {
            return Ok(false);
        }
        let q_size = max_sz.min(SCSI_QUEUE_SIZE);
        kfail(mmio.write_u16(c_off + COMMON_CFG_Q_SIZE, q_size))?;
        let noff = kfail(mmio.read_u16(c_off + COMMON_CFG_Q_NOFF))?;
        kfail(mmio.write_u64(c_off + COMMON_CFG_Q_DESCLO, ring_addr))?;
        kfail(
            mmio.write_u64(c_off + COMMON_CFG_Q_AVAILLO, ring_addr + VRING_AVAIL_OFF),
        )?;
        kfail(
            mmio.write_u64(c_off + COMMON_CFG_Q_USEDLO, ring_addr + VRING_USED_OFF),
        )?;
        kfail(mmio.write_u16(c_off + COMMON_CFG_Q_ENABLE, 1))?;
        self.qsize = q_size;
        self.notify_off = noff;
        Ok(true)
    }

    fn write_desc(
        &self,
        slot: usize,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) -> Result<(), KernReturn> {
        let d = slot * VRING_DESC_STRIDE;
        kfail(self.ring_io.write_u64(d, addr))?;
        kfail(self.ring_io.write_u32(d + 8, len))?;
        kfail(self.ring_io.write_u16(d + 12, flags))?;
        kfail(self.ring_io.write_u16(d + 14, next))
    }

    /// Submits a 2-descriptor VirtIO 1.2 Sec 5.6.6.1 request chain:
    /// - `desc0` (device-readable, `VRING_DESC_F_NEXT = 1` -> `desc1`): `[VirtioScsiCmdReq (51B) + data_out]`
    /// - `desc1` (device-writable, `VRING_DESC_F_WRITE = 2`): `[VirtioScsiCmdResp (108B) + data_in]`
    pub(crate) fn submit_request_chain(
        &mut self,
        req_hdr: &[u8; VirtioScsiCmdReq::SIZE],
        data_out: &[u8],
        max_data_in: usize,
    ) -> Result<(), KernReturn> {
        if self.qsize < 2 {
            return Err(KernReturn::NotSupported);
        }
        let out_total = VirtioScsiCmdReq::SIZE
            .checked_add(data_out.len())
            .ok_or(KernReturn::InvalidArgument)?;
        let in_total = VirtioScsiCmdResp::SIZE
            .checked_add(max_data_in)
            .ok_or(KernReturn::InvalidArgument)?;
        if out_total > VIRTIO_SCSI_PAGE_BYTES || in_total > VIRTIO_SCSI_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let in_io = self.in_io.as_ref().ok_or(KernReturn::NotSupported)?;

        if let Ok(cur_used) = self.ring_io.read_u16(VRING_USED_IDX_OFF) {
            self.last_used_idx = cur_used;
        }
        let max_pairs = (self.qsize as usize) / 2;
        if (self.avail_idx.wrapping_sub(self.last_used_idx) as usize) >= max_pairs {
            return Err(KernReturn::NoSpace);
        }

        for (i, &b) in req_hdr.iter().enumerate() {
            kfail(self.out_io.write_u8(i, b))?;
        }
        for (i, &b) in data_out.iter().enumerate() {
            kfail(self.out_io.write_u8(VirtioScsiCmdReq::SIZE + i, b))?;
        }
        for i in 0..in_total {
            kfail(in_io.write_u8(i, 0))?;
        }
        kfail(in_io.write_u8(11, VIRTIO_SCSI_RESP_PENDING_SENTINEL))?;

        let pair_idx = self.next_pair_slot % max_pairs;
        self.next_pair_slot = (pair_idx + 1) % max_pairs;
        let desc0 = pair_idx * 2;
        let desc1 = desc0 + 1;

        self.write_desc(
            desc0,
            self.out_dev_addr,
            out_total as u32,
            VRING_DESC_F_NEXT,
            desc1 as u16,
        )?;
        self.write_desc(
            desc1,
            self.in_dev_addr,
            in_total as u32,
            VRING_DESC_F_WRITE,
            0,
        )?;

        let ring_slot = (self.avail_idx % self.qsize) as usize;
        kfail(
            self.ring_io
                .write_u16(VRING_AVAIL_RING_OFF + ring_slot * 2, desc0 as u16),
        )?;
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        kfail(self.ring_io.write_u16(VRING_AVAIL_IDX_OFF, self.avail_idx))?;
        fence(Ordering::SeqCst);
        Ok(())
    }

    pub(crate) fn poll_completion(&mut self) -> Result<u32, KernReturn> {
        for _ in 0..SCSI_POLL_SPINS {
            fence(Ordering::SeqCst);
            let used_idx = kfail(self.ring_io.read_u16(VRING_USED_IDX_OFF))?;
            if used_idx != self.last_used_idx {
                fence(Ordering::SeqCst);
                let elem_slot = (self.last_used_idx % self.qsize) as usize;
                let len_off = VRING_USED_RING_OFF + elem_slot * VRING_USED_ELEM_STRIDE + 4;
                let used_len = kfail(self.ring_io.read_u32(len_off))?;
                self.last_used_idx = used_idx;
                return Ok(used_len);
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::OperationTimedOut)
    }

    pub(crate) fn read_response_and_data_in(
        &self,
        max_data_in: usize,
        used_len: u32,
    ) -> Result<(VirtioScsiCmdResp, Vec<u8>), KernReturn> {
        let in_io = self.in_io.as_ref().ok_or(KernReturn::NotSupported)?;
        let mut raw_resp = [0u8; VirtioScsiCmdResp::SIZE];
        for (i, byte) in raw_resp.iter_mut().enumerate() {
            *byte = kfail(in_io.read_u8(i))?;
        }
        let resp = VirtioScsiCmdResp::decode(&raw_resp).ok_or(KernReturn::Failure)?;
        if resp.response == VIRTIO_SCSI_RESP_PENDING_SENTINEL {
            return Err(KernReturn::Failure);
        }

        let mut actual_in = if max_data_in > 0 && resp.response == VIRTIO_SCSI_S_OK {
            if (resp.resid as usize) <= max_data_in {
                max_data_in - (resp.resid as usize)
            } else {
                0
            }
        } else {
            0
        };
        if (used_len as usize) >= VirtioScsiCmdResp::SIZE {
            actual_in = actual_in.min((used_len as usize) - VirtioScsiCmdResp::SIZE);
        }

        let mut data_in = Vec::with_capacity(actual_in);
        for i in 0..actual_in {
            data_in.push(kfail(in_io.read_u8(VirtioScsiCmdResp::SIZE + i))?);
        }
        Ok((resp, data_in))
    }
}

pub(crate) struct VirtioScsiHwState {
    pub(crate) common_bar_mmio: Revocable<IoMem>,
    pub(crate) notify_bar_mmio: Revocable<IoMem>,
    pub(crate) _dev_bar_mmio: Option<Revocable<IoMem>>,
    pub(crate) notify_base_off: usize,
    pub(crate) notify_mult: usize,
    pub(crate) _control_vq: SplitVirtqueueDma,
    pub(crate) _event_vq: SplitVirtqueueDma,
    pub(crate) request0_vq: SplitVirtqueueDma,
    pub(crate) _vtd_domain: VtdDomain,
    pub(crate) inout_supported: bool,
    pub(crate) next_tag: u64,
    pub(crate) snap: VirtioScsiTelemetry,
}

impl VirtioScsiHwState {
    pub(crate) fn ring_doorbell(&self, q_notify_off: u16, q_idx: u16) -> Result<(), KernReturn> {
        let off = self.notify_base_off + (q_notify_off as usize) * self.notify_mult;
        let mmio = self
            .notify_bar_mmio
            .try_access()
            .ok_or(KernReturn::Failure)?;
        kfail(mmio.write_u16(off, q_idx))
    }
}

pub(crate) fn configure_and_read_scsi_cfg(
    dmmio_opt: Option<&IoMem>,
    d_off: usize,
    d_len: usize,
) -> (u16, u32) {
    let Some(dmmio) = dmmio_opt else {
        return (VIRTIO_SCSI_DEFAULT_MAX_TARGET, VIRTIO_SCSI_DEFAULT_MAX_LUN);
    };
    if d_len >= CFG_CDB_SIZE + 4 {
        let _ = dmmio.write_u32(
            d_off + CFG_SENSE_SIZE,
            VIRTIO_SCSI_SENSE_DEFAULT_SIZE as u32,
        );
        let _ = dmmio.write_u32(d_off + CFG_CDB_SIZE, VIRTIO_SCSI_CDB_DEFAULT_SIZE as u32);
    }
    if d_len >= CFG_SCSI_MIN_BYTES {
        let _ = dmmio.read_u32(d_off + CFG_NUM_QUEUES);
        let _ = dmmio.read_u32(d_off + CFG_SEG_MAX);
        let _ = dmmio.read_u32(d_off + CFG_MAX_SECTORS);
        let _ = dmmio.read_u32(d_off + CFG_CMD_PER_LUN);
        let _ = dmmio.read_u16(d_off + CFG_MAX_CHANNEL);
        let max_target = dmmio
            .read_u16(d_off + CFG_MAX_TARGET)
            .unwrap_or(VIRTIO_SCSI_DEFAULT_MAX_TARGET);
        let max_lun = dmmio
            .read_u32(d_off + CFG_MAX_LUN)
            .unwrap_or(VIRTIO_SCSI_DEFAULT_MAX_LUN);
        return (max_target, max_lun);
    }
    (VIRTIO_SCSI_DEFAULT_MAX_TARGET, VIRTIO_SCSI_DEFAULT_MAX_LUN)
}
