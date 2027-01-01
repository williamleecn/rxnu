#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-scsi` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0/1.2 Modern SCSI Host Bus
//! Adapter Driver (`virtio-scsi-pci`, Spec 5.6, `1af4:1048` / `1af4:1004`) with Isolated Intel
//! VT-d IOMMU (`Domain 18`, `IOVA 0x3B00_0000`), `controlq`/`eventq`/`requestq` Split Virtqueues,
//! Chained 2-Descriptor 51-Byte `VirtioScsiCmdReq` + 108-Byte `VirtioScsiCmdResp` CDB Engine,
//! `SeqLock<VirtioScsiTelemetry>`, and `AppleVirtIOSCSI` `IORegistry` Service (`Stage M89` — `v16.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub use consts::*;

use crate::hw::{configure_and_read_scsi_cfg, kfail, SplitVirtqueueDma, VirtioScsiHwState};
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
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub static VIRTIO_SCSI_PCI_MATCH_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_SCSI_MODERN_DEV_ID),
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_SCSI_TRANSITIONAL_DEV_ID),
];

pub struct VirtioScsiController {
    pci_dev: Arc<PciDevice>,
    common_cfg_off: usize,
    bdf: PciBdf,
    vtd_iova_active: bool,
    max_target: u16,
    max_lun: u32,
    telemetry_seqlock: SeqLock<VirtioScsiTelemetry>,
    state: IrqSpinLock<VirtioScsiHwState>,
}

impl VirtioScsiController {
    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool {
        self.vtd_iova_active
    }

    /// Returns `(max_target, max_lun)` advertised by `virtio_scsi_config`.
    #[inline]
    pub fn max_target_lun(&self) -> (u16, u32) {
        (self.max_target, self.max_lun)
    }

    /// Lock-free `SeqLock` snapshot of all VirtIO-SCSI CDB, byte, error, and VT-d counters.
    #[inline]
    pub fn telemetry_snapshot(&self) -> VirtioScsiTelemetry {
        self.telemetry_seqlock.read()
    }

    /// Current `SeqLock` even sequence counter (`>= 2` once live CDB executions occur).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Submits a chained 2-descriptor SCSI CDB request across `VQ_REQUEST0` (`requestq`):
    /// `desc0` (`VRING_DESC_F_NEXT`): `[VirtioScsiCmdReq (51B) + data_out]` ->
    /// `desc1` (`VRING_DESC_F_WRITE`): `[VirtioScsiCmdResp (108B) + data_in]`.
    pub fn execute_cdb(
        &self,
        target: u8,
        lun: u16,
        cdb: &[u8],
        data_out: &[u8],
        max_data_in: usize,
    ) -> Result<(VirtioScsiCmdResp, Vec<u8>), KernReturn> {
        if cdb.is_empty() || cdb.len() > VIRTIO_SCSI_CDB_DEFAULT_SIZE {
            return Err(KernReturn::InvalidArgument);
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

        let mut st = self.state.lock();
        if !data_out.is_empty() && max_data_in > 0 && !st.inout_supported {
            return Err(KernReturn::NotSupported);
        }

        let tag = st.next_tag;
        st.next_tag = st.next_tag.wrapping_add(1).max(1);
        let req = VirtioScsiCmdReq::new(target, lun, tag, cdb);
        let req_wire = req.encode();

        if let Err(err) = st
            .request0_vq
            .submit_request_chain(&req_wire, data_out, max_data_in)
        {
            st.snap.errors = st.snap.errors.saturating_add(1);
            self.telemetry_seqlock.write(st.snap);
            return Err(err);
        }

        let notify_off = st.request0_vq.notify_off;
        if let Err(err) = st.ring_doorbell(notify_off, VQ_REQUEST0) {
            st.snap.errors = st.snap.errors.saturating_add(1);
            self.telemetry_seqlock.write(st.snap);
            return Err(err);
        }

        let used_len = match st.request0_vq.poll_completion() {
            Ok(len) => len,
            Err(err) => {
                st.snap.errors = st.snap.errors.saturating_add(1);
                self.telemetry_seqlock.write(st.snap);
                return Err(err);
            }
        };

        let (resp, data_in) = match st
            .request0_vq
            .read_response_and_data_in(max_data_in, used_len)
        {
            Ok(pair) => pair,
            Err(err) => {
                st.snap.errors = st.snap.errors.saturating_add(1);
                self.telemetry_seqlock.write(st.snap);
                return Err(err);
            }
        };

        st.snap.cdb_requests = st.snap.cdb_requests.saturating_add(1);
        if resp.is_ok() {
            st.snap.tx_bytes = st.snap.tx_bytes.saturating_add(data_out.len() as u64);
            st.snap.rx_bytes = st.snap.rx_bytes.saturating_add(data_in.len() as u64);
        } else {
            st.snap.errors = st.snap.errors.saturating_add(1);
        }
        self.telemetry_seqlock.write(st.snap);
        Ok((resp, data_in))
    }

    /// Programs PCIe MSI-X Entry 0 -> `(apic_id, vector)` and binds all 3 VirtIO-SCSI virtqueues.
    pub fn enable_msix_interrupt_vector(
        &self,
        apic_id: u8,
        vector: u8,
    ) -> Result<(usize, u8), KernReturn> {
        let (cap_off, bir) = kfail(self.pci_dev.enable_msix_entry(0, apic_id, vector))?;
        let st = self.state.lock();
        let mmio = st
            .common_bar_mmio
            .try_access()
            .ok_or(KernReturn::Failure)?;
        let c_off = self.common_cfg_off;
        for q in [VQ_CONTROL, VQ_EVENT, VQ_REQUEST0] {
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
            "online=1 vtd_domain={} iova_active={} max_target={} max_lun={} cdb_requests={} tx_bytes={} rx_bytes={} errors={} seqlock_seq={}",
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.max_target,
            t.max_lun,
            t.cdb_requests,
            t.tx_bytes,
            t.rx_bytes,
            t.errors,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for VirtioScsiController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOSCSI"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert(
            "CFBundleIdentifier",
            OsValue::string("org.rxnu.driver.VirtioSCSI"),
        );
        out.insert("IOClass", OsValue::string("AppleVirtIOSCSI"));
        out.insert("Transport", OsValue::string("PCIe-VirtIO-SCSI"));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_SCSI_IOVA_BASE));
        out.insert("MaxTarget", OsValue::u64(t.max_target as u64));
        out.insert("MaxLun", OsValue::u64(t.max_lun as u64));
        out.insert("CdbRequests", OsValue::u64(t.cdb_requests));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
        out.insert("RxBytes", OsValue::u64(t.rx_bytes));
        out.insert("Errors", OsValue::u64(t.errors));
    }
}

pub struct VirtioScsiDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_scsi: IrqRwLock<Option<Arc<VirtioScsiController>>>,
}

impl VirtioScsiDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_scsi: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<VirtioScsiController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_scsi.read().clone()
    }
}

impl Driver<PciBus> for VirtioScsiDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOSCSIDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioSCSI"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_SCSI_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;

        let common_cap = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_COMMON_CFG))?
            .ok_or(KernReturn::NotSupported)?;
        let notify_cap = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_NOTIFY_CFG))?
            .ok_or(KernReturn::NotSupported)?;
        let dev_cap_opt = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG))?;

        let common_bar_mmio = kfail(dev.map_bar_mmio(common_cap.bar as usize))?;
        let notify_bar_mmio = kfail(dev.map_bar_mmio(notify_cap.bar as usize))?;
        let (dev_bar_mmio, d_off, d_len) = match dev_cap_opt {
            Some(dc) => (
                Some(kfail(dev.map_bar_mmio(dc.bar as usize))?),
                dc.offset as usize,
                dc.length as usize,
            ),
            None => (None, 0, 0),
        };
        let c_off = common_cap.offset as usize;

        let mut control_vq =
            SplitVirtqueueDma::alloc_single(IOVA_OFF_CONTROL_RING, IOVA_OFF_CONTROL_BUF)?;
        let mut event_vq =
            SplitVirtqueueDma::alloc_single(IOVA_OFF_EVENT_RING, IOVA_OFF_EVENT_BUF)?;
        let mut request0_vq = SplitVirtqueueDma::alloc_duplex(
            IOVA_OFF_REQ0_RING,
            IOVA_OFF_REQ0_OUT_BUF,
            IOVA_OFF_REQ0_IN_BUF,
        )?;

        let domain = kfail(self.vtd.create_domain(VIRTIO_SCSI_VTD_DOMAIN_ID))?;
        control_vq.map_into_vtd(&domain)?;
        event_vq.map_into_vtd(&domain)?;
        request0_vq.map_into_vtd(&domain)?;
        kfail(
            self.vtd
                .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain),
        )?;

        let (iova_active, inout_supported, max_target, max_lun, snap_init) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, 0))?;
            kfail(
                mmio.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE),
            )?;
            kfail(mmio.write_u8(
                c_off + COMMON_CFG_STATUS,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            ))?;

            kfail(mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 0))?;
            let feat_lo = kfail(mmio.read_u32(c_off + COMMON_CFG_DF))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 1))?;
            let feat_hi = kfail(mmio.read_u32(c_off + COMMON_CFG_DF))?;

            let neg_lo =
                feat_lo & (VIRTIO_SCSI_F_INOUT | VIRTIO_SCSI_F_HOTPLUG | VIRTIO_SCSI_F_CHANGE);
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active =
                !self.vtd.is_passthrough() && (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            kfail(mmio.write_u32(c_off + COMMON_CFG_GFSELECT, 0))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GF, neg_lo))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GFSELECT, 1))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GF, neg_hi))?;

            let st_feat =
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat))?;
            if (kfail(mmio.read_u8(c_off + COMMON_CFG_STATUS))? & VIRTIO_STATUS_FEATURES_OK) == 0 {
                return Err(KernReturn::Failure);
            }

            let d_guard = dev_bar_mmio.as_ref().and_then(|r| r.try_access());
            let (max_target, max_lun) =
                configure_and_read_scsi_cfg(d_guard.as_deref(), d_off, d_len);

            if !control_vq.enable_on_device(&mmio, c_off, VQ_CONTROL, iova_active)? {
                return Err(KernReturn::NotSupported);
            }
            if !event_vq.enable_on_device(&mmio, c_off, VQ_EVENT, iova_active)? {
                return Err(KernReturn::NotSupported);
            }
            if !request0_vq.enable_on_device(&mmio, c_off, VQ_REQUEST0, iova_active)? {
                return Err(KernReturn::NotSupported);
            }

            kfail(
                mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK),
            )?;

            let mut snap = VirtioScsiTelemetry::zeroed();
            snap.max_target = max_target;
            snap.max_lun = max_lun;
            let inout = (neg_lo & VIRTIO_SCSI_F_INOUT) != 0;
            (iova_active, inout, max_target, max_lun, snap)
        };

        let hw_state = VirtioScsiHwState {
            common_bar_mmio,
            notify_bar_mmio,
            _dev_bar_mmio: dev_bar_mmio,
            notify_base_off: notify_cap.offset as usize,
            notify_mult: notify_cap.notify_off_multiplier as usize,
            _control_vq: control_vq,
            _event_vq: event_vq,
            request0_vq,
            _vtd_domain: domain,
            inout_supported,
            next_tag: 1,
            snap: snap_init,
        };

        let ctrl = Arc::new(VirtioScsiController {
            pci_dev: Arc::clone(dev),
            common_cfg_off: c_off,
            bdf: dev.bdf,
            vtd_iova_active: iova_active,
            max_target,
            max_lun,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(hw_state),
        });
        *self.bound_scsi.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
