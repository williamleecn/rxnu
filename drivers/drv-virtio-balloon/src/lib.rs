#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-balloon` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0/1.2 Modern Dynamic Memory
//! Balloon Driver (`virtio-balloon-pci`, Spec 5.5, `1af4:1045` / `1af4:1002`) with Isolated Intel
//! VT-d IOMMU (`Domain 17`, `IOVA 0x3A00_0000`), `inflateq`/`deflateq`/`statsq` Split Virtqueues,
//! 10-Byte `VirtioBalloonStat` & `BalloonPfnBatch` Wire Codecs, `SeqLock<VirtioBalloonTelemetry>`,
//! and `AppleVirtIOBalloon` `IORegistry` Service (`Stage M84` — `v15.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub use consts::*;

use crate::hw::{kfail, read_initial_balloon_cfg, SplitVirtqueueDma, VirtioBalloonHwState};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub static VIRTIO_BALLOON_PCI_MATCH_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_BALLOON_MODERN_DEV_ID),
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_BALLOON_TRANSITIONAL_DEV_ID),
];

pub struct VirtioBalloonController {
    pci_dev: Arc<PciDevice>,
    common_cfg_off: usize,
    bdf: PciBdf,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<VirtioBalloonTelemetry>,
    state: IrqSpinLock<VirtioBalloonHwState>,
}

impl VirtioBalloonController {
    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool {
        self.vtd_iova_active
    }

    #[inline]
    pub fn deflate_on_oom(&self) -> bool {
        self.telemetry_seqlock.read().deflate_on_oom
    }

    #[inline]
    pub fn must_tell_host(&self) -> bool {
        self.state.lock().must_tell_host
    }

    #[inline]
    pub fn stats_vq_active(&self) -> bool {
        self.state.lock().stats_vq_active
    }

    /// Lock-free `SeqLock` snapshot of all VirtIO-Balloon counters, page targets, and VT-d metadata.
    #[inline]
    pub fn telemetry_snapshot(&self) -> VirtioBalloonTelemetry {
        self.telemetry_seqlock.read()
    }

    /// Current `SeqLock` even sequence counter (`>= 2` once live inflate/deflate/config updates occur).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Reads `(num_pages, actual)` (`u32` LE requested target & actual 4 KiB pages) from `virtio_balloon_config`.
    pub fn read_target_actual_pages(&self) -> (u32, u32) {
        let mut st = self.state.lock();
        if let Some((target, actual)) = st.read_cfg_pages() {
            if st.snap.target_pages != target || st.snap.actual_pages != actual {
                st.snap.target_pages = target;
                st.snap.actual_pages = actual;
                self.telemetry_seqlock.write(st.snap);
            }
            (target, actual)
        } else {
            (st.snap.target_pages, st.snap.actual_pages)
        }
    }

    /// Writes `actual_pages` (`u32` LE) to `virtio_balloon_config.actual` (`CFG_ACTUAL_OFFSET = 4`).
    pub fn write_actual_pages(&self, actual_pages: u32) -> Result<(), KernReturn> {
        let mut st = self.state.lock();
        st.write_cfg_actual(actual_pages)?;
        if let Some((target, _)) = st.read_cfg_pages() {
            st.snap.target_pages = target;
        }
        st.snap.actual_pages = actual_pages;
        self.telemetry_seqlock.write(st.snap);
        Ok(())
    }

    /// Submits 4 KiB `u32` guest PFNs in `<= 64`-PFN (`256`-byte) batches across `inflateq` (`VQ_INFLATE = 0`).
    pub fn inflate_pfns(&self, pfns: &[u32]) -> Result<usize, KernReturn> {
        if pfns.is_empty() {
            return Ok(0);
        }
        let mut st = self.state.lock();
        if st.inflate_vq.qsize == 0 {
            return Err(KernReturn::NotSupported);
        }
        for chunk in pfns.chunks(BALLOON_PFN_BATCH_MAX) {
            let batch = BalloonPfnBatch::from_pfns(chunk).ok_or(KernReturn::InvalidArgument)?;
            let (wire, wire_len) = batch.encode_fixed();
            st.inflate_vq.submit_out_payload(&wire[..wire_len])?;
            let notify_off = st.inflate_vq.notify_off;
            st.ring_doorbell(notify_off, VQ_INFLATE)?;
            st.inflate_vq.poll_completion()?;

            st.snap.inflate_batches = st.snap.inflate_batches.saturating_add(1);
            st.snap.inflated_pages_total = st
                .snap
                .inflated_pages_total
                .saturating_add(chunk.len() as u64);
            st.snap.actual_pages = st.snap.actual_pages.saturating_add(chunk.len() as u32);
            let _ = st.write_cfg_actual(st.snap.actual_pages);
            if let Some((target, _)) = st.read_cfg_pages() {
                st.snap.target_pages = target;
            }
            self.telemetry_seqlock.write(st.snap);
        }
        Ok(pfns.len())
    }

    /// Submits reclaimed 4 KiB `u32` guest PFNs in `<= 64`-PFN (`256`-byte) batches across `deflateq` (`VQ_DEFLATE = 1`).
    pub fn deflate_pfns(&self, pfns: &[u32]) -> Result<usize, KernReturn> {
        if pfns.is_empty() {
            return Ok(0);
        }
        let mut st = self.state.lock();
        if st.deflate_vq.qsize == 0 {
            return Err(KernReturn::NotSupported);
        }
        for chunk in pfns.chunks(BALLOON_PFN_BATCH_MAX) {
            let batch = BalloonPfnBatch::from_pfns(chunk).ok_or(KernReturn::InvalidArgument)?;
            let (wire, wire_len) = batch.encode_fixed();
            st.deflate_vq.submit_out_payload(&wire[..wire_len])?;
            let notify_off = st.deflate_vq.notify_off;
            st.ring_doorbell(notify_off, VQ_DEFLATE)?;
            st.deflate_vq.poll_completion()?;

            st.snap.deflate_batches = st.snap.deflate_batches.saturating_add(1);
            st.snap.deflated_pages_total = st
                .snap
                .deflated_pages_total
                .saturating_add(chunk.len() as u64);
            st.snap.actual_pages = st.snap.actual_pages.saturating_sub(chunk.len() as u32);
            let _ = st.write_cfg_actual(st.snap.actual_pages);
            if let Some((target, _)) = st.read_cfg_pages() {
                st.snap.target_pages = target;
            }
            self.telemetry_seqlock.write(st.snap);
        }
        Ok(pfns.len())
    }

    /// Publishes 10-byte packed `VirtioBalloonStat` records across `statsq` (`VQ_STATS = 2`) when negotiated.
    pub fn push_memory_stats(&self, stats: &[VirtioBalloonStat]) -> Result<usize, KernReturn> {
        if stats.is_empty() {
            return Ok(0);
        }
        let mut st = self.state.lock();
        if !st.stats_vq_active || st.stats_vq.qsize == 0 {
            return Err(KernReturn::NotSupported);
        }
        let take = stats.len().min(BALLOON_STATS_MAX_COUNT);
        let mut wire = [0u8; BALLOON_SLOT_BYTES];
        for (i, item) in stats.iter().take(take).enumerate() {
            let off = i * VirtioBalloonStat::SIZE;
            wire[off..off + VirtioBalloonStat::SIZE].copy_from_slice(&item.encode());
        }
        let byte_len = take * VirtioBalloonStat::SIZE;
        st.stats_vq.submit_out_payload(&wire[..byte_len])?;
        let notify_off = st.stats_vq.notify_off;
        st.ring_doorbell(notify_off, VQ_STATS)?;
        st.stats_vq.poll_completion()?;
        st.snap.stats_pushes = st.snap.stats_pushes.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Ok(take)
    }

    /// Programs PCIe MSI-X Entry 0 -> `(apic_id, vector)` and binds active balloon virtqueues.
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
        let active_qs: &[u16] = if st.stats_vq_active {
            &[VQ_INFLATE, VQ_DEFLATE, VQ_STATS]
        } else {
            &[VQ_INFLATE, VQ_DEFLATE]
        };
        for &q in active_qs {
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
            "online=1 vtd_domain={} iova_active={} deflate_on_oom={} target_pages={} actual_pages={} inflate_batches={} deflate_batches={} inflated_pages_total={} deflated_pages_total={} stats_pushes={} seqlock_seq={}",
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            u8::from(t.deflate_on_oom),
            t.target_pages,
            t.actual_pages,
            t.inflate_batches,
            t.deflate_batches,
            t.inflated_pages_total,
            t.deflated_pages_total,
            t.stats_pushes,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for VirtioBalloonController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOBalloon"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert(
            "CFBundleIdentifier",
            OsValue::string("org.rxnu.driver.VirtioBalloon"),
        );
        out.insert("IOClass", OsValue::string("AppleVirtIOBalloon"));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_BALLOON_IOVA_BASE));
        out.insert("DeflateOnOom", OsValue::Bool(t.deflate_on_oom));
        out.insert("TargetPages", OsValue::u64(t.target_pages as u64));
        out.insert("ActualPages", OsValue::u64(t.actual_pages as u64));
        out.insert("InflateBatches", OsValue::u64(t.inflate_batches));
        out.insert("DeflateBatches", OsValue::u64(t.deflate_batches));
        out.insert("InflatedPagesTotal", OsValue::u64(t.inflated_pages_total));
        out.insert("DeflatedPagesTotal", OsValue::u64(t.deflated_pages_total));
        out.insert("StatsPushes", OsValue::u64(t.stats_pushes));
    }
}

pub struct VirtioBalloonDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_balloon: IrqSpinLock<Option<Arc<VirtioBalloonController>>>,
}

impl VirtioBalloonDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_balloon: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<VirtioBalloonController>> {
        self.bound_balloon.lock().clone()
    }
}

impl Driver<PciBus> for VirtioBalloonDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOBalloonDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioBalloon"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_BALLOON_PCI_MATCH_RULES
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

        let mut inflate_vq =
            SplitVirtqueueDma::alloc(IOVA_OFF_INFLATE_RING, IOVA_OFF_INFLATE_BUF)?;
        let mut deflate_vq =
            SplitVirtqueueDma::alloc(IOVA_OFF_DEFLATE_RING, IOVA_OFF_DEFLATE_BUF)?;
        let mut stats_vq = SplitVirtqueueDma::alloc(IOVA_OFF_STATS_RING, IOVA_OFF_STATS_BUF)?;

        let domain = kfail(self.vtd.create_domain(VIRTIO_BALLOON_VTD_DOMAIN_ID))?;
        inflate_vq.map_into_vtd(&domain, false)?;
        deflate_vq.map_into_vtd(&domain, false)?;
        stats_vq.map_into_vtd(&domain, false)?;
        kfail(
            self.vtd
                .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain),
        )?;

        let (iova_active, must_tell_host, stats_vq_active, snap_init) = {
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

            let neg_lo = feat_lo
                & (VIRTIO_BALLOON_F_MUST_TELL_HOST
                    | VIRTIO_BALLOON_F_STATS_VQ
                    | VIRTIO_BALLOON_F_DEFLATE_ON_OOM);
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

            let must_tell = (neg_lo & VIRTIO_BALLOON_F_MUST_TELL_HOST) != 0;
            let has_stats_vq = (neg_lo & VIRTIO_BALLOON_F_STATS_VQ) != 0;
            let deflate_oom = (neg_lo & VIRTIO_BALLOON_F_DEFLATE_ON_OOM) != 0;

            let d_guard = dev_bar_mmio.as_ref().and_then(|r| r.try_access());
            let (target_pages, actual_pages) =
                read_initial_balloon_cfg(d_guard.as_deref(), d_off, d_len);

            if !inflate_vq.enable_on_device(&mmio, c_off, VQ_INFLATE, iova_active)? {
                return Err(KernReturn::NotSupported);
            }
            if !deflate_vq.enable_on_device(&mmio, c_off, VQ_DEFLATE, iova_active)? {
                return Err(KernReturn::NotSupported);
            }
            let stats_active = has_stats_vq
                && stats_vq.enable_on_device(&mmio, c_off, VQ_STATS, iova_active)?;

            kfail(
                mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK),
            )?;

            let mut snap = VirtioBalloonTelemetry::zeroed();
            snap.deflate_on_oom = deflate_oom;
            snap.target_pages = target_pages;
            snap.actual_pages = actual_pages;
            (iova_active, must_tell, stats_active, snap)
        };

        let hw_state = VirtioBalloonHwState {
            common_bar_mmio,
            notify_bar_mmio,
            dev_bar_mmio,
            dev_cfg_off: d_off,
            dev_cfg_len: d_len,
            notify_base_off: notify_cap.offset as usize,
            notify_mult: notify_cap.notify_off_multiplier as usize,
            inflate_vq,
            deflate_vq,
            stats_vq,
            _vtd_domain: domain,
            must_tell_host,
            stats_vq_active,
            snap: snap_init,
        };

        let ctrl = Arc::new(VirtioBalloonController {
            pci_dev: Arc::clone(dev),
            common_cfg_off: c_off,
            bdf: dev.bdf,
            vtd_iova_active: iova_active,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(hw_state),
        });
        *self.bound_balloon.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
