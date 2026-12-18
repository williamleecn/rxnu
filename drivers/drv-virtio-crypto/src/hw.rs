//! `drv-virtio-crypto` internal `dataq0` / `controlq` Split Virtqueue DMA rings,
//! session tracking, and device configuration reader (`VirtioCryptoHwState`).

use crate::consts::*;
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

type RawDmaPage = (DmaCoherent<[u8; VIRTIO_CRYPTO_PAGE_BYTES]>, IoMem);

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

fn alloc_dma_page() -> Result<RawDmaPage, KernReturn> {
    let dma = DmaCoherent::<[u8; VIRTIO_CRYPTO_PAGE_BYTES]>::alloc_zeroed()
        .map_err(|_| KernReturn::NoSpace)?;
    let io = kfail(IoMem::from_phys_range(dma.iova(), VIRTIO_CRYPTO_PAGE_BYTES))?;
    Ok((dma, io))
}

#[inline]
fn map_crypto_status(status: u8) -> KernReturn {
    match status {
        VIRTIO_CRYPTO_BADMSG | VIRTIO_CRYPTO_INVSESS => KernReturn::InvalidArgument,
        VIRTIO_CRYPTO_NOTSUPP => KernReturn::NotSupported,
        VIRTIO_CRYPTO_NOSPC => KernReturn::NoSpace,
        _ => KernReturn::Failure,
    }
}

pub(crate) struct SplitVirtqueueDma {
    ring_dma: DmaCoherent<[u8; VIRTIO_CRYPTO_PAGE_BYTES]>,
    ring_io: IoMem,
    out_dma: DmaCoherent<[u8; VIRTIO_CRYPTO_PAGE_BYTES]>,
    out_io: IoMem,
    in_dma: DmaCoherent<[u8; VIRTIO_CRYPTO_PAGE_BYTES]>,
    in_io: IoMem,
    ring_iova_off: u64,
    out_iova_off: u64,
    in_iova_off: u64,
    out_dev_addr: u64,
    in_dev_addr: u64,
    qsize: u16,
    notify_off: u16,
    last_used_idx: u16,
    avail_idx: u16,
    next_pair_slot: usize,
}

impl SplitVirtqueueDma {
    pub(crate) fn alloc_duplex(ring_iova_off: u64, out_iova_off: u64, in_iova_off: u64) -> Result<Self, KernReturn> {
        let (ring_dma, ring_io) = alloc_dma_page()?;
        let (out_dma, out_io) = alloc_dma_page()?;
        let (in_dma, in_io) = alloc_dma_page()?;
        Ok(Self {
            ring_dma, ring_io, out_dma, out_io, in_dma, in_io,
            ring_iova_off, out_iova_off, in_iova_off,
            out_dev_addr: 0, in_dev_addr: 0, qsize: 0, notify_off: 0,
            last_used_idx: 0, avail_idx: 0, next_pair_slot: 0,
        })
    }

    pub(crate) fn map_into_vtd(&self, domain: &VtdDomain) -> Result<(), KernReturn> {
        let base = VIRTIO_CRYPTO_IOVA_BASE;
        kfail(domain.map_iova_4k(base + self.ring_iova_off, self.ring_dma.iova(), true, true))?;
        kfail(domain.map_iova_4k(base + self.out_iova_off, self.out_dma.iova(), true, true))?;
        kfail(domain.map_iova_4k(base + self.in_iova_off, self.in_dma.iova(), true, true))
    }

    pub(crate) fn enable_on_device(&mut self, mmio: &IoMem, c_off: usize, q_idx: u16, iova_active: bool) -> Result<bool, KernReturn> {
        let base = VIRTIO_CRYPTO_IOVA_BASE;
        let ring_addr = if iova_active { base + self.ring_iova_off } else { self.ring_dma.iova() };
        self.out_dev_addr = if iova_active { base + self.out_iova_off } else { self.out_dma.iova() };
        self.in_dev_addr = if iova_active { base + self.in_iova_off } else { self.in_dma.iova() };

        kfail(mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, q_idx))?;
        let max_sz = kfail(mmio.read_u16(c_off + COMMON_CFG_Q_SIZE))?;
        if max_sz < 2 {
            return Ok(false);
        }
        let q_size = max_sz.min(CRYPTO_QUEUE_SIZE);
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

    fn write_desc(&self, slot: usize, addr: u64, len: u32, flags: u16, next: u16) -> Result<(), KernReturn> {
        let d = slot * VRING_DESC_STRIDE;
        kfail(self.ring_io.write_u64(d, addr))?;
        kfail(self.ring_io.write_u32(d + 8, len))?;
        kfail(self.ring_io.write_u16(d + 12, flags))?;
        kfail(self.ring_io.write_u16(d + 14, next))
    }

    fn submit_duplex_chain(
        &mut self,
        hdr: &[u8],
        seg1: &[u8],
        seg2: &[u8],
        in_total: usize,
        sentinel_off: usize,
    ) -> Result<(), KernReturn> {
        if self.qsize < 2 || in_total == 0 || sentinel_off >= in_total {
            return Err(KernReturn::InvalidArgument);
        }
        let out_total = hdr
            .len()
            .checked_add(seg1.len())
            .and_then(|n| n.checked_add(seg2.len()))
            .ok_or(KernReturn::InvalidArgument)?;
        if out_total > VIRTIO_CRYPTO_PAGE_BYTES || in_total > VIRTIO_CRYPTO_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Ok(cur_used) = self.ring_io.read_u16(VRING_USED_IDX_OFF) {
            self.last_used_idx = cur_used;
        }
        let max_pairs = (self.qsize as usize) / 2;
        if (self.avail_idx.wrapping_sub(self.last_used_idx) as usize) >= max_pairs {
            return Err(KernReturn::NoSpace);
        }

        let mut cursor = 0usize;
        for slice in [hdr, seg1, seg2] {
            for &b in slice {
                kfail(self.out_io.write_u8(cursor, b))?;
                cursor += 1;
            }
        }
        for i in 0..in_total {
            kfail(self.in_io.write_u8(i, 0))?;
        }
        kfail(self.in_io.write_u8(sentinel_off, VIRTIO_CRYPTO_STATUS_PENDING_SENTINEL))?;

        let pair_idx = self.next_pair_slot % max_pairs;
        self.next_pair_slot = (pair_idx + 1) % max_pairs;
        let (desc0, desc1) = (pair_idx * 2, pair_idx * 2 + 1);
        self.write_desc(desc0, self.out_dev_addr, out_total as u32, VRING_DESC_F_NEXT, desc1 as u16)?;
        self.write_desc(desc1, self.in_dev_addr, in_total as u32, VRING_DESC_F_WRITE, 0)?;

        let ring_slot = (self.avail_idx % self.qsize) as usize;
        kfail(self.ring_io.write_u16(VRING_AVAIL_RING_OFF + ring_slot * 2, desc0 as u16))?;
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        kfail(self.ring_io.write_u16(VRING_AVAIL_IDX_OFF, self.avail_idx))?;
        fence(Ordering::SeqCst);
        Ok(())
    }

    fn poll_completion(&mut self) -> Result<u32, KernReturn> {
        for _ in 0..CRYPTO_POLL_SPINS {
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

    fn read_in_bytes(&self, dst: &mut [u8]) -> Result<(), KernReturn> {
        for (i, slot) in dst.iter_mut().enumerate() {
            *slot = kfail(self.in_io.read_u8(i))?;
        }
        Ok(())
    }

    fn read_in_u8(&self, offset: usize) -> Result<u8, KernReturn> {
        kfail(self.in_io.read_u8(offset))
    }
}

pub(crate) struct TrackedCipherSession {
    pub(crate) primary_id: u64,
    pub(crate) hw_algo: u32,
    pub(crate) hw_dir: u32,
    pub(crate) key: Vec<u8>,
    pub(crate) companion_id: Option<u64>,
}

pub(crate) struct VirtioCryptoHwState {
    pub(crate) common_bar_mmio: Revocable<IoMem>,
    pub(crate) notify_bar_mmio: Revocable<IoMem>,
    pub(crate) _dev_bar_mmio: Option<Revocable<IoMem>>,
    pub(crate) notify_base_off: usize,
    pub(crate) notify_mult: usize,
    pub(crate) data0_vq: SplitVirtqueueDma,
    pub(crate) control_vq: SplitVirtqueueDma,
    pub(crate) _vtd_domain: VtdDomain,
    pub(crate) zero_based_op_dir: bool,
    pub(crate) sessions: Vec<TrackedCipherSession>,
    pub(crate) snap: VirtioCryptoTelemetry,
}

impl VirtioCryptoHwState {
    fn ring_doorbell(&self, q_notify_off: u16, q_idx: u16) -> Result<(), KernReturn> {
        let off = self.notify_base_off + (q_notify_off as usize) * self.notify_mult;
        let mmio = self.notify_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
        kfail(mmio.write_u16(off, q_idx))
    }

    pub(crate) fn submit_raw_create_session(&mut self, hw_algo: u32, hw_dir: u32, key: &[u8], controlq_idx: u16) -> Result<u64, KernReturn> {
        let req_wire = VirtioCryptoOpCtrlReq::cipher_create_session(hw_algo, key.len() as u32, hw_dir, VQ_DATAQ0 as u32).encode();
        self.control_vq.submit_duplex_chain(&req_wire, key, &[], VirtioCryptoSessionInput::SIZE, 8)?;
        self.ring_doorbell(self.control_vq.notify_off, controlq_idx)?;
        let _used = self.control_vq.poll_completion()?;
        let mut raw_in = [0u8; VirtioCryptoSessionInput::SIZE];
        self.control_vq.read_in_bytes(&mut raw_in)?;
        let sess_in = VirtioCryptoSessionInput::decode(&raw_in).ok_or(KernReturn::Failure)?;
        if !sess_in.is_ok() {
            return Err(map_crypto_status((sess_in.status & 0xFF) as u8));
        }
        Ok(sess_in.session_id)
    }

    pub(crate) fn submit_raw_destroy_session(&mut self, session_id: u64, controlq_idx: u16) -> Result<(), KernReturn> {
        let req_wire = VirtioCryptoOpCtrlReq::cipher_destroy_session(session_id).encode();
        self.control_vq.submit_duplex_chain(&req_wire, &[], &[], VirtioCryptoInhdr::SIZE, 0)?;
        self.ring_doorbell(self.control_vq.notify_off, controlq_idx)?;
        let _used = self.control_vq.poll_completion()?;
        let status = self.control_vq.read_in_u8(0)?;
        if status != VIRTIO_CRYPTO_OK {
            return Err(map_crypto_status(status));
        }
        Ok(())
    }

    fn ensure_direction_session(&mut self, session_id: u64, needed_dir: u32, controlq_idx: u16) -> Result<u64, KernReturn> {
        let Some(pos) = self.sessions.iter().position(|s| s.primary_id == session_id) else {
            return Ok(session_id);
        };
        if self.sessions[pos].hw_dir == needed_dir {
            return Ok(session_id);
        }
        if let Some(comp) = self.sessions[pos].companion_id {
            return Ok(comp);
        }
        let (hw_algo, key_copy) = (self.sessions[pos].hw_algo, self.sessions[pos].key.clone());
        let comp_id = self.submit_raw_create_session(hw_algo, needed_dir, &key_copy, controlq_idx)?;
        self.sessions[pos].companion_id = Some(comp_id);
        Ok(comp_id)
    }

    pub(crate) fn submit_raw_cipher_data(
        &mut self,
        opcode: u32,
        hw_algo: u32,
        session_id: u64,
        iv: &[u8],
        src: &[u8],
        controlq_idx: u16,
    ) -> Result<Vec<u8>, KernReturn> {
        let needed_dir = if opcode == VIRTIO_CRYPTO_CIPHER_ENCRYPT { VIRTIO_CRYPTO_OP_ENCRYPT } else { VIRTIO_CRYPTO_OP_DECRYPT };
        let eff_sess = self.ensure_direction_session(session_id, needed_dir, controlq_idx)?;
        let len32 = src.len() as u32;
        let req_wire = VirtioCryptoOpDataReq::cipher_data(opcode, hw_algo, eff_sess, iv.len() as u32, len32, len32).encode();
        self.data0_vq.submit_duplex_chain(&req_wire, iv, src, src.len() + VirtioCryptoInhdr::SIZE, src.len())?;
        self.ring_doorbell(self.data0_vq.notify_off, VQ_DATAQ0)?;
        let _used = self.data0_vq.poll_completion()?;

        let status = self.data0_vq.read_in_u8(src.len())?;
        if status != VIRTIO_CRYPTO_OK {
            return Err(map_crypto_status(status));
        }
        let mut dst = alloc::vec![0u8; src.len()];
        self.data0_vq.read_in_bytes(&mut dst)?;
        Ok(dst)
    }
}

pub(crate) struct CryptoConfigCaps {
    pub(crate) status: u32,
    pub(crate) max_dataqueues: u16,
    pub(crate) services_mask: u32,
    pub(crate) cipher_algo_l: u32,
    pub(crate) hash_algo: u32,
}

pub(crate) fn read_crypto_device_cfg(dmmio_opt: Option<&IoMem>, d_off: usize, d_len: usize) -> CryptoConfigCaps {
    let Some(dmmio) = dmmio_opt else {
        return CryptoConfigCaps {
            status: VIRTIO_CRYPTO_S_HW_READY,
            max_dataqueues: DEFAULT_VQ_CONTROLQ,
            services_mask: VIRTIO_CRYPTO_SVC_CIPHER_MASK,
            cipher_algo_l: 0,
            hash_algo: 0,
        };
    };
    let rd32 = |off: usize, def: u32| -> u32 {
        if d_len >= off + 4 { dmmio.read_u32(d_off + off).unwrap_or(def) } else { def }
    };
    if d_len >= CFG_MAX_SIZE + 8 {
        for off in [CFG_CIPHER_ALGO_H, CFG_MAC_ALGO_L, CFG_MAC_ALGO_H, CFG_AEAD_ALGO, CFG_MAX_CIPHER_KEY_LEN, CFG_MAX_AUTH_KEY_LEN] {
            let _ = dmmio.read_u32(d_off + off);
        }
        let _ = dmmio.read_u64(d_off + CFG_MAX_SIZE);
    }
    CryptoConfigCaps {
        status: rd32(CFG_STATUS, VIRTIO_CRYPTO_S_HW_READY),
        max_dataqueues: rd32(CFG_MAX_DATAQUEUES, 1).max(1).min(u16::MAX as u32) as u16,
        services_mask: rd32(CFG_CRYPTO_SERVICES, 0),
        cipher_algo_l: rd32(CFG_CIPHER_ALGO_L, 0),
        hash_algo: rd32(CFG_HASH_ALGO, 0),
    }
}
