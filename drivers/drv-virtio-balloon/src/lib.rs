#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-balloon` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0/1.2 Modern Dynamic Memory
//! Balloon Driver (`virtio-balloon-pci`, Spec 5.5, `1af4:1045` / `1af4:1002`) with Isolated Intel
//! VT-d IOMMU (`Domain 17`, `IOVA 0x3A00_0000`), `inflateq`/`deflateq`/`statsq` Split Virtqueues,
//! 10-Byte `VirtioBalloonStat` & `BalloonPfnBatch` Wire Codecs, `SeqLock<VirtioBalloonTelemetry>`,
//! and `AppleVirtIOBalloon` `IORegistry` Service (`Stage M84` — `v15.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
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

pub static VIRTIO_BALLOON_PCI_MATCH_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_BALLOON_MODERN_DEV_ID),
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_BALLOON_TRANSITIONAL_DEV_ID),
];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

struct SplitVirtqueueDma {
    ring_dma: DmaCoherent<[u8; VIRTIO_BALLOON_PAGE_BYTES]>,
    ring_io: IoMem,
    buf_dma: DmaCoherent<[u8; VIRTIO_BALLOON_PAGE_BYTES]>,
    buf_io: IoMem,
    ring_iova_off: u64,
    buf_iova_off: u64,
    buf_dev_addr: u64,
    qsize: u16,
    notify_off: u16,
    last_used_idx: u16,
    avail_idx: u16,
    next_slot: usize,
}

impl SplitVirtqueueDma {
    fn alloc(ring_iova_off: u64, buf_iova_off: u64) -> Result<Self, KernReturn> {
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

    fn map_into_vtd(&self, domain: &VtdDomain, dev_writes_buf: bool) -> Result<(), KernReturn> {
        let ring_va = VIRTIO_BALLOON_IOVA_BASE + self.ring_iova_off;
        let buf_va = VIRTIO_BALLOON_IOVA_BASE + self.buf_iova_off;
        kfail(domain.map_iova_4k(ring_va, self.ring_dma.iova(), true, true))?;
        kfail(domain.map_iova_4k(buf_va, self.buf_dma.iova(), !dev_writes_buf, dev_writes_buf))
    }

    fn enable_on_device(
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

    fn submit_out_payload(&mut self, payload: &[u8]) -> Result<(), KernReturn> {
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

    fn poll_completion(&mut self) -> Result<(), KernReturn> {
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

struct VirtioBalloonHwState {
    common_bar_mmio: Revocable<IoMem>,
    notify_bar_mmio: Revocable<IoMem>,
    dev_bar_mmio: Option<Revocable<IoMem>>,
    dev_cfg_off: usize,
    dev_cfg_len: usize,
    notify_base_off: usize,
    notify_mult: usize,
    inflate_vq: SplitVirtqueueDma,
    deflate_vq: SplitVirtqueueDma,
    stats_vq: SplitVirtqueueDma,
    _vtd_domain: VtdDomain,
    must_tell_host: bool,
    stats_vq_active: bool,
    snap: VirtioBalloonTelemetry,
}

impl VirtioBalloonHwState {
    fn ring_doorbell(&self, q_notify_off: u16, q_idx: u16) -> Result<(), KernReturn> {
        let off = self.notify_base_off + (q_notify_off as usize) * self.notify_mult;
        let mmio = self
            .notify_bar_mmio
            .try_access()
            .ok_or(KernReturn::Failure)?;
        kfail(mmio.write_u16(off, q_idx))
    }

    fn read_cfg_pages(&self) -> Option<(u32, u32)> {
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

    fn write_cfg_actual(&self, actual_pages: u32) -> Result<(), KernReturn> {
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

fn read_initial_balloon_cfg(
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
