#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-crypto` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0/1.2 Modern Crypto
//! Accelerator Driver (`virtio-crypto-pci`, Spec 5.9, `1af4:1054`) with Isolated Intel VT-d IOMMU
//! (`Domain 19`, `IOVA 0x3C00_0000`), `dataq0` / `controlq` Split Virtqueues, Chained 2-Descriptor
//! 72-Byte `VirtioCryptoOpCtrlReq` & `VirtioCryptoOpDataReq` Session/Cipher/Hash Engine,
//! `SeqLock<VirtioCryptoTelemetry>`, and `AppleVirtIOCrypto` `IORegistry` Service (`Stage M94` — `v17.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub use consts::*;
pub mod consts_v12;
pub use consts_v12::*;

use crate::hw::{
    kfail, read_crypto_device_cfg, SplitVirtqueueDma, TrackedCipherSession, VirtioCryptoHwState,
};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use core::sync::atomic::{AtomicUsize, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqRwLock, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub static VIRTIO_CRYPTO_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_CRYPTO_MODERN_DEV_ID)];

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
    state: IrqRwLock<VirtioCryptoHwState>,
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

        let mut st = self.state.write();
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
        let mut st = self.state.write();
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

        let mut st = self.state.write();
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
        let st = self.state.write();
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
    bound_count: AtomicUsize,
    bound_crypto: IrqRwLock<Option<Arc<VirtioCryptoController>>>,
}

impl VirtioCryptoDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_crypto: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<VirtioCryptoController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_crypto.read().clone()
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
            state: IrqRwLock::new(hw_state),
        });
        *self.bound_crypto.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
