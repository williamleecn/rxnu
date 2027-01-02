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

mod driver_p65;
pub use self::driver_p65::VirtioBalloonDriver;
pub use consts::*;
pub mod consts_v12;
pub use consts_v12::*;

use crate::hw::{kfail, read_initial_balloon_cfg, SplitVirtqueueDma, VirtioBalloonHwState};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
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

pub static VIRTIO_BALLOON_PCI_MATCH_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_BALLOON_MODERN_DEV_ID),
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_BALLOON_TRANSITIONAL_DEV_ID),
];

pub struct VirtioBalloonController {
    pci_dev: Arc<PciDevice>,
    common_cfg_off: usize,
    bdf: PciBdf,
    vtd_iova_active: bool,
    must_tell_host: bool,
    stats_vq_active: bool,
    telemetry_seqlock: SeqLock<VirtioBalloonTelemetry>,
    state: IrqRwLock<VirtioBalloonHwState>,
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
        self.must_tell_host
    }

    #[inline]
    pub fn stats_vq_active(&self) -> bool {
        self.stats_vq_active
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
        let mut st = self.state.write();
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
        let mut st = self.state.write();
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
        let mut st = self.state.write();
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
        let mut st = self.state.write();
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
        let mut st = self.state.write();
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
        let st = self.state.write();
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

