#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-crypto` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0/1.2 Modern Crypto
//! Accelerator Driver (`virtio-crypto-pci`, Spec 5.9, `1af4:1054`) with Isolated Intel VT-d IOMMU
//! (`Domain 19`, `IOVA 0x3C00_0000`), `dataq0` / `controlq` Split Virtqueues, Chained 2-Descriptor
//! 72-Byte `VirtioCryptoOpCtrlReq` & `VirtioCryptoOpDataReq` Session/Cipher/Hash Engine,
//! `SeqLock<VirtioCryptoTelemetry>`, and `AppleVirtIOCrypto` `IORegistry` Service (`Stage M94` — `v17.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use core::sync::atomic::{fence, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub static VIRTIO_CRYPTO_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_CRYPTO_MODERN_DEV_ID)];

type RawDmaPage = (DmaCoherent<[u8; VIRTIO_CRYPTO_PAGE_BYTES]>, IoMem);

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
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

struct SplitVirtqueueDma {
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
    fn alloc_duplex(ring_iova_off: u64, out_iova_off: u64, in_iova_off: u64) -> Result<Self, KernReturn> {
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

    fn map_into_vtd(&self, domain: &VtdDomain) -> Result<(), KernReturn> {
        let base = VIRTIO_CRYPTO_IOVA_BASE;
        kfail(domain.map_iova_4k(base + self.ring_iova_off, self.ring_dma.iova(), true, true))?;
        kfail(domain.map_iova_4k(base + self.out_iova_off, self.out_dma.iova(), true, true))?;
        kfail(domain.map_iova_4k(base + self.in_iova_off, self.in_dma.iova(), true, true))
    }

    fn enable_on_device(&mut self, mmio: &IoMem, c_off: usize, q_idx: u16, iova_active: bool) -> Result<bool, KernReturn> {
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

struct TrackedCipherSession {
    primary_id: u64,
    hw_algo: u32,
    hw_dir: u32,
    key: Vec<u8>,
    companion_id: Option<u64>,
}

struct VirtioCryptoHwState {
    common_bar_mmio: Revocable<IoMem>,
    notify_bar_mmio: Revocable<IoMem>,
    _dev_bar_mmio: Option<Revocable<IoMem>>,
    notify_base_off: usize,
    notify_mult: usize,
    data0_vq: SplitVirtqueueDma,
    control_vq: SplitVirtqueueDma,
    _vtd_domain: VtdDomain,
    zero_based_op_dir: bool,
    sessions: Vec<TrackedCipherSession>,
    snap: VirtioCryptoTelemetry,
}

impl VirtioCryptoHwState {
    fn ring_doorbell(&self, q_notify_off: u16, q_idx: u16) -> Result<(), KernReturn> {
        let off = self.notify_base_off + (q_notify_off as usize) * self.notify_mult;
        let mmio = self.notify_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
        kfail(mmio.write_u16(off, q_idx))
    }

    fn submit_raw_create_session(&mut self, hw_algo: u32, hw_dir: u32, key: &[u8], controlq_idx: u16) -> Result<u64, KernReturn> {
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

    fn submit_raw_destroy_session(&mut self, session_id: u64, controlq_idx: u16) -> Result<(), KernReturn> {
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

    fn submit_raw_cipher_data(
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

struct CryptoConfigCaps {
    status: u32,
    max_dataqueues: u16,
    services_mask: u32,
    cipher_algo_l: u32,
    hash_algo: u32,
}

fn read_crypto_device_cfg(dmmio_opt: Option<&IoMem>, d_off: usize, d_len: usize) -> CryptoConfigCaps {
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

pub struct VirtioCryptoController {
    pci_dev: Arc<PciDevice>,
    common_cfg_off: usize,
    bdf: PciBdf,
    vtd_iova_active: bool,
    dev_status: u32,
    services_mask: u32,
    max_dataqueues: u16,
    controlq_idx: u16,
    cipher_algo_l: u32,
    hash_algo: u32,
    telemetry_seqlock: SeqLock<VirtioCryptoTelemetry>,
    state: IrqSpinLock<VirtioCryptoHwState>,
}

impl VirtioCryptoController {
    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool {
        self.vtd_iova_active
    }

    /// Returns `(status, services_mask, max_dataqueues)` advertised by `virtio_crypto_config`.
    #[inline]
    pub fn device_caps(&self) -> (u32, u32, u16) {
        (self.dev_status, self.services_mask, self.max_dataqueues)
    }

    #[inline]
    pub fn controlq_index(&self) -> u16 {
        self.controlq_idx
    }

    #[inline]
    pub fn cipher_algo_mask(&self) -> u32 {
        self.cipher_algo_l
    }

    #[inline]
    pub fn hash_algo_mask(&self) -> u32 {
        self.hash_algo
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> VirtioCryptoTelemetry {
        self.telemetry_seqlock.read()
    }

    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Submits a 72-byte `VirtioCryptoOpCtrlReq` + `key` across `controlq` (`max_dataqueues`)
    /// and decodes the 16-byte `VirtioCryptoSessionInput` to return `session_id`.
    pub fn create_cipher_session(&self, algo: u32, op_dir: u32, key: &[u8]) -> Result<u64, KernReturn> {
        if key.is_empty()
            || VirtioCryptoOpCtrlReq::SIZE
                .checked_add(key.len())
                .map_or(true, |n| n > VIRTIO_CRYPTO_PAGE_BYTES)
        {
            return Err(KernReturn::InvalidArgument);
        }

        let mut st = self.state.lock();
        let hw_dir = match op_dir {
            0 => {
                st.zero_based_op_dir = true;
                VIRTIO_CRYPTO_OP_ENCRYPT
            }
            1 if st.zero_based_op_dir => VIRTIO_CRYPTO_OP_DECRYPT,
            1 => VIRTIO_CRYPTO_OP_ENCRYPT,
            2 => VIRTIO_CRYPTO_OP_DECRYPT,
            _ => return Err(KernReturn::InvalidArgument),
        };
        let hw_algo = resolve_hw_cipher_algo(algo, self.cipher_algo_l);

        match st.submit_raw_create_session(hw_algo, hw_dir, key, self.controlq_idx) {
            Ok(session_id) => {
                st.sessions.retain(|s| s.primary_id != session_id);
                st.sessions.push(TrackedCipherSession {
                    primary_id: session_id, hw_algo, hw_dir, key: key.to_vec(), companion_id: None,
                });
                st.snap.sessions_created = st.snap.sessions_created.saturating_add(1);
                self.telemetry_seqlock.write(st.snap);
                Ok(session_id)
            }
            Err(err) => {
                st.snap.errors = st.snap.errors.saturating_add(1);
                self.telemetry_seqlock.write(st.snap);
                Err(err)
            }
        }
    }

    /// Destroys an active cipher session via `VIRTIO_CRYPTO_CIPHER_DESTROY_SESSION` on `controlq`.
    pub fn destroy_session(&self, session_id: u64) -> Result<(), KernReturn> {
        let mut st = self.state.lock();
        let companion = st
            .sessions
            .iter()
            .position(|s| s.primary_id == session_id)
            .and_then(|idx| st.sessions.swap_remove(idx).companion_id);
        if let Some(comp_id) = companion {
            let _ = st.submit_raw_destroy_session(comp_id, self.controlq_idx);
        }
        if let Err(err) = st.submit_raw_destroy_session(session_id, self.controlq_idx) {
            st.snap.errors = st.snap.errors.saturating_add(1);
            self.telemetry_seqlock.write(st.snap);
            return Err(err);
        }
        Ok(())
    }

    /// Submits a 72-byte `VirtioCryptoOpDataReq` + `iv` + `src` across `dataq0` (`VQ_DATAQ0 = 0`),
    /// verifies the trailing 1-byte `VirtioCryptoInhdr` status, and returns the `dst` output buffer.
    pub fn execute_cipher_data(
        &self,
        opcode: u32,
        algo: u32,
        session_id: u64,
        iv: &[u8],
        src: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if (opcode != VIRTIO_CRYPTO_CIPHER_ENCRYPT && opcode != VIRTIO_CRYPTO_CIPHER_DECRYPT)
            || src.is_empty()
        {
            return Err(KernReturn::InvalidArgument);
        }
        let out_ok = VirtioCryptoOpDataReq::SIZE
            .checked_add(iv.len())
            .and_then(|n| n.checked_add(src.len()))
            .map_or(false, |n| n <= VIRTIO_CRYPTO_PAGE_BYTES);
        let in_ok = src
            .len()
            .checked_add(VirtioCryptoInhdr::SIZE)
            .map_or(false, |n| n <= VIRTIO_CRYPTO_PAGE_BYTES);
        if !out_ok || !in_ok {
            return Err(KernReturn::InvalidArgument);
        }

        let mut st = self.state.lock();
        let hw_algo = resolve_hw_cipher_algo(algo, self.cipher_algo_l);
        match st.submit_raw_cipher_data(opcode, hw_algo, session_id, iv, src, self.controlq_idx) {
            Ok(dst) => {
                st.snap.data_ops = st.snap.data_ops.saturating_add(1);
                st.snap.bytes_processed = st.snap.bytes_processed.saturating_add(src.len() as u64);
                self.telemetry_seqlock.write(st.snap);
                Ok(dst)
            }
            Err(err) => {
                st.snap.errors = st.snap.errors.saturating_add(1);
                self.telemetry_seqlock.write(st.snap);
                Err(err)
            }
        }
    }

    /// Programs PCIe MSI-X Entry 0 -> `(apic_id, vector)` and binds `dataq0` & `controlq`.
    pub fn enable_msix_interrupt_vector(&self, apic_id: u8, vector: u8) -> Result<(usize, u8), KernReturn> {
        let (cap_off, bir) = kfail(self.pci_dev.enable_msix_entry(0, apic_id, vector))?;
        let st = self.state.lock();
        let mmio = st.common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
        let c_off = self.common_cfg_off;
        for q in [VQ_DATAQ0, self.controlq_idx] {
            kfail(mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, q))?;
            kfail(mmio.write_u16(c_off + COMMON_CFG_Q_MSIX, 0))?;
            if kfail(mmio.read_u16(c_off + COMMON_CFG_Q_MSIX))? == VIRTIO_MSI_NO_VECTOR {
                return Err(KernReturn::Failure);
            }
        }
        Ok((cap_off, bir))
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online=1 vtd_domain={} iova_active={} hw_ready={} max_dataqueues={} controlq={} services=0x{:x} sessions={} data_ops={} bytes={} errors={} seqlock_seq={}",
            t.vtd_domain_id, u8::from(self.vtd_iova_active), t.hw_ready, t.max_dataqueues,
            self.controlq_idx, t.services_mask, t.sessions_created, t.data_ops,
            t.bytes_processed, t.errors, self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for VirtioCryptoController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOCrypto"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string("org.rxnu.driver.VirtioCrypto"));
        out.insert("IOClass", OsValue::string("AppleVirtIOCrypto"));
        out.insert("Transport", OsValue::string("PCIe-VirtIO-Crypto"));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_CRYPTO_IOVA_BASE));
        out.insert("HwReady", OsValue::Bool(t.hw_ready != 0));
        out.insert("MaxDataqueues", OsValue::u64(t.max_dataqueues as u64));
        out.insert("ControlQueueIndex", OsValue::u64(self.controlq_idx as u64));
        out.insert("ServicesMask", OsValue::u64(t.services_mask as u64));
        out.insert("SessionsCreated", OsValue::u64(t.sessions_created));
        out.insert("DataOps", OsValue::u64(t.data_ops));
        out.insert("BytesProcessed", OsValue::u64(t.bytes_processed));
        out.insert("Errors", OsValue::u64(t.errors));
    }
}

pub struct VirtioCryptoDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_crypto: IrqSpinLock<Option<Arc<VirtioCryptoController>>>,
}

impl VirtioCryptoDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_crypto: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<VirtioCryptoController>> {
        self.bound_crypto.lock().clone()
    }
}

impl Driver<PciBus> for VirtioCryptoDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOCryptoDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioCrypto"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_CRYPTO_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let common_cap = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_COMMON_CFG))?.ok_or(KernReturn::NotSupported)?;
        let notify_cap = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_NOTIFY_CFG))?.ok_or(KernReturn::NotSupported)?;
        let dev_cap_opt = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG))?;

        let common_bar_mmio = kfail(dev.map_bar_mmio(common_cap.bar as usize))?;
        let notify_bar_mmio = kfail(dev.map_bar_mmio(notify_cap.bar as usize))?;
        let (dev_bar_mmio, d_off, d_len) = match dev_cap_opt {
            Some(dc) => (Some(kfail(dev.map_bar_mmio(dc.bar as usize))?), dc.offset as usize, dc.length as usize),
            None => (None, 0, 0),
        };
        let c_off = common_cap.offset as usize;

        let mut data0_vq = SplitVirtqueueDma::alloc_duplex(IOVA_OFF_DATAQ0_RING, IOVA_OFF_DATAQ0_OUT_BUF, IOVA_OFF_DATAQ0_IN_BUF)?;
        let mut control_vq = SplitVirtqueueDma::alloc_duplex(IOVA_OFF_CONTROLQ_RING, IOVA_OFF_CONTROLQ_OUT_BUF, IOVA_OFF_CONTROLQ_IN_BUF)?;

        let domain = kfail(self.vtd.create_domain(VIRTIO_CRYPTO_VTD_DOMAIN_ID))?;
        data0_vq.map_into_vtd(&domain)?;
        control_vq.map_into_vtd(&domain)?;
        kfail(self.vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;

        let (iova_active, caps, controlq_idx, snap_init) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, 0))?;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE))?;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER))?;

            kfail(mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 0))?;
            let _feat_lo = kfail(mmio.read_u32(c_off + COMMON_CFG_DF))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 1))?;
            let feat_hi = kfail(mmio.read_u32(c_off + COMMON_CFG_DF))?;

            let neg_lo = 0u32;
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active = !self.vtd.is_passthrough() && (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            kfail(mmio.write_u32(c_off + COMMON_CFG_GFSELECT, 0))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GF, neg_lo))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GFSELECT, 1))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GF, neg_hi))?;

            let st_feat = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat))?;
            if (kfail(mmio.read_u8(c_off + COMMON_CFG_STATUS))? & VIRTIO_STATUS_FEATURES_OK) == 0 {
                return Err(KernReturn::Failure);
            }

            let d_guard = dev_bar_mmio.as_ref().and_then(|r| r.try_access());
            let caps = read_crypto_device_cfg(d_guard.as_deref(), d_off, d_len);
            let controlq_idx = caps.max_dataqueues.max(1);

            if !data0_vq.enable_on_device(&mmio, c_off, VQ_DATAQ0, iova_active)? {
                return Err(KernReturn::NotSupported);
            }
            if !control_vq.enable_on_device(&mmio, c_off, controlq_idx, iova_active)? {
                return Err(KernReturn::NotSupported);
            }
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK))?;

            let mut snap = VirtioCryptoTelemetry::zeroed();
            snap.hw_ready = u8::from((caps.status & VIRTIO_CRYPTO_S_HW_READY) != 0);
            snap.max_dataqueues = caps.max_dataqueues;
            snap.services_mask = caps.services_mask;
            (iova_active, caps, controlq_idx, snap)
        };

        let hw_state = VirtioCryptoHwState {
            common_bar_mmio, notify_bar_mmio, _dev_bar_mmio: dev_bar_mmio,
            notify_base_off: notify_cap.offset as usize,
            notify_mult: notify_cap.notify_off_multiplier as usize,
            data0_vq, control_vq, _vtd_domain: domain,
            zero_based_op_dir: false, sessions: Vec::new(), snap: snap_init,
        };
        let ctrl = Arc::new(VirtioCryptoController {
            pci_dev: Arc::clone(dev), common_cfg_off: c_off, bdf: dev.bdf,
            vtd_iova_active: iova_active, dev_status: caps.status,
            services_mask: caps.services_mask, max_dataqueues: caps.max_dataqueues,
            controlq_idx, cipher_algo_l: caps.cipher_algo_l, hash_algo: caps.hash_algo,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(hw_state),
        });
        *self.bound_crypto.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
