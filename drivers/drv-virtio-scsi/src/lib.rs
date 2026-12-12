#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-scsi` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0/1.2 Modern SCSI Host Bus
//! Adapter Driver (`virtio-scsi-pci`, Spec 5.6, `1af4:1048` / `1af4:1004`) with Isolated Intel
//! VT-d IOMMU (`Domain 18`, `IOVA 0x3B00_0000`), `controlq`/`eventq`/`requestq` Split Virtqueues,
//! Chained 2-Descriptor 51-Byte `VirtioScsiCmdReq` + 108-Byte `VirtioScsiCmdResp` CDB Engine,
//! `SeqLock<VirtioScsiTelemetry>`, and `AppleVirtIOSCSI` `IORegistry` Service (`Stage M89` — `v16.4.0`).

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

pub static VIRTIO_SCSI_PCI_MATCH_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_SCSI_MODERN_DEV_ID),
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_SCSI_TRANSITIONAL_DEV_ID),
];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

struct SplitVirtqueueDma {
    ring_dma: DmaCoherent<[u8; VIRTIO_SCSI_PAGE_BYTES]>,
    ring_io: IoMem,
    out_dma: DmaCoherent<[u8; VIRTIO_SCSI_PAGE_BYTES]>,
    out_io: IoMem,
    in_dma: Option<DmaCoherent<[u8; VIRTIO_SCSI_PAGE_BYTES]>>,
    in_io: Option<IoMem>,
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
    fn alloc_single(ring_iova_off: u64, buf_iova_off: u64) -> Result<Self, KernReturn> {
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

    fn alloc_duplex(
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

    fn map_into_vtd(&self, domain: &VtdDomain) -> Result<(), KernReturn> {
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

    fn enable_on_device(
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
    fn submit_request_chain(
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

    fn poll_completion(&mut self) -> Result<u32, KernReturn> {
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

    fn read_response_and_data_in(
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

struct VirtioScsiHwState {
    common_bar_mmio: Revocable<IoMem>,
    notify_bar_mmio: Revocable<IoMem>,
    _dev_bar_mmio: Option<Revocable<IoMem>>,
    notify_base_off: usize,
    notify_mult: usize,
    _control_vq: SplitVirtqueueDma,
    _event_vq: SplitVirtqueueDma,
    request0_vq: SplitVirtqueueDma,
    _vtd_domain: VtdDomain,
    inout_supported: bool,
    next_tag: u64,
    snap: VirtioScsiTelemetry,
}

impl VirtioScsiHwState {
    fn ring_doorbell(&self, q_notify_off: u16, q_idx: u16) -> Result<(), KernReturn> {
        let off = self.notify_base_off + (q_notify_off as usize) * self.notify_mult;
        let mmio = self
            .notify_bar_mmio
            .try_access()
            .ok_or(KernReturn::Failure)?;
        kfail(mmio.write_u16(off, q_idx))
    }
}

fn configure_and_read_scsi_cfg(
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
    bound_scsi: IrqSpinLock<Option<Arc<VirtioScsiController>>>,
}

impl VirtioScsiDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_scsi: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<VirtioScsiController>> {
        self.bound_scsi.lock().clone()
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
        *self.bound_scsi.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
