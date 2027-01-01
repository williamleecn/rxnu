#![forbid(unsafe_code)]

//! Runtime accessors, DMA mirror readers, persistent-memory `FLUSH` probe submission,
//! MSI-X vector configuration, and summary formatting for `PciVirtioPmemController`.

use crate::consts::*;
use crate::hw::{kfail, VirtioPmemHwState};
use crate::PciVirtioPmemController;
use alloc::format;
use alloc::string::String;
use bus_pcie::PciBdf;
use core::sync::atomic::{fence, Ordering};
use rxnu_hal::io::IoMem;
use rxnu_mach::KernReturn;

impl PciVirtioPmemController {
    #[inline] pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline] pub fn pci_bus_number(&self) -> u8 { self.telemetry_seqlock.read().pci_bus }
    #[inline] pub fn pci_bus(&self) -> u8 { self.pci_bus_number() }
    #[inline] pub fn region_base_pa(&self) -> u64 { self.telemetry_seqlock.read().region_base_pa }
    #[inline] pub fn region_size_bytes(&self) -> u64 { self.telemetry_seqlock.read().region_size_bytes }
    #[inline] pub fn region_mb(&self) -> u32 { self.telemetry_seqlock.read().region_mb }
    #[inline] pub fn window_pages_4k(&self) -> u32 { self.telemetry_seqlock.read().window_pages_4k }
    #[inline] pub fn dma_iova_base(&self) -> u64 { self.telemetry_seqlock.read().iova_base }
    #[inline] pub fn vtd_domain_id(&self) -> u16 { self.telemetry_seqlock.read().vtd_domain_id }
    #[inline] pub fn flushes_completed(&self) -> u32 { self.telemetry_seqlock.read().flushes_completed }
    #[inline] pub fn mapped_bar_index(&self) -> usize { self.bar_index }
    #[inline] pub fn bar4_len_bytes(&self) -> usize { self.state.read().bar4.len().unwrap_or(0) }
    #[inline] pub fn is_compact_4k_mmio(&self) -> bool { self.state.read().layout.compact_4k }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.read().last_vtd_fsts }
    #[inline] pub fn last_config(&self) -> VirtioPmemConfigWire { self.state.read().last_cfg }
    #[inline] pub fn page_bus_addrs(&self) -> [u64; VIRTIO_PMEM_DMA_PAGES] { self.state.read().page_bus_addrs }
    #[inline] pub fn telemetry_snapshot(&self) -> VirtioPmemTelemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    /// Returns `(pci_bus, region_base_pa, region_size_bytes, dma_iova_base)`.
    #[inline]
    pub fn controller_info(&self) -> (u8, u64, u64, u64) {
        let t = self.telemetry_seqlock.read();
        (t.pci_bus, t.region_base_pa, t.region_size_bytes, t.iova_base)
    }

    pub fn read_reg_u32(&self, reg_offset: usize) -> Result<u32, KernReturn> { self.state.read().bar4.read_u32(reg_offset) }
    pub fn read_reg_u64(&self, reg_offset: usize) -> Result<u64, KernReturn> { self.state.read().bar4.read_u64(reg_offset) }

    pub fn read_config_dma_mirror(&self) -> Result<VirtioPmemConfigWire, KernReturn> {
        let mut raw = [0u8; VIRTIO_PMEM_CONFIG_BYTES];
        self.state.read().read_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_CFG_MIRROR_DMA_OFFSET, &mut raw)?;
        VirtioPmemConfigWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_last_req_dma_mirror(&self) -> Result<VirtioPmemReqWire, KernReturn> {
        let mut raw = [0u8; VIRTIO_PMEM_REQ_BYTES];
        self.state.read().read_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_REQ_DMA_OFFSET, &mut raw)?;
        VirtioPmemReqWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_last_resp_dma_mirror(&self) -> Result<VirtioPmemRespWire, KernReturn> {
        let mut raw = [0u8; VIRTIO_PMEM_RESP_BYTES];
        self.state.read().read_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_RESP_DMA_OFFSET, &mut raw)?;
        VirtioPmemRespWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_staging_dma_mirror(&self) -> Result<u64, KernReturn> {
        let mut raw = [0u8; VIRTIO_PMEM_STAGING_PATTERN_BYTES];
        self.state.read().read_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_STAGING_DMA_OFFSET, &mut raw)?;
        Ok(u64::from_le_bytes(raw))
    }

    /// Reads the `64`-bit word at `+0x00` of a `4096`-byte persistent memory window page inside `[start .. start + size)`.
    pub fn read_persisted_window_u64(&self, window_offset_4k: u32) -> Result<u64, KernReturn> {
        let st = self.state.read();
        let page_pa = st.last_cfg.window_page_pa(window_offset_4k).ok_or(KernReturn::InvalidArgument)?;
        if self.pci_dev.is_some() {
            let win = kfail(IoMem::map_mmio(page_pa, VIRTIO_PMEM_WINDOW_PAGE_BYTES))?;
            kfail(win.read_u64(0))
        } else {
            st.read_shadow_window_u64(window_offset_4k, true)
        }
    }

    fn audit_vtd_clean(&self, st: &mut VirtioPmemHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    /// Writes `write_pattern` at `+0x00` of the `4096`-byte byte-addressable persistent memory
    /// window `start + window_offset_4k * 4096`, submits `VIRTIO_PMEM_REQ_TYPE_FLUSH (0)` across
    /// Virtqueue `0` (`req_vq`), verifies `resp.ret == 0` & `vtd.fault_status() == 0`, reads back
    /// `readback_pattern`, increments `flushes_completed`, and publishes `SeqLock<VirtioPmemTelemetry>`.
    pub fn submit_flush_probe(
        &self,
        req_type: u32,
        window_offset_4k: u32,
        write_pattern: u64,
    ) -> Result<(u32, u32, u64), KernReturn> {
        let req = VirtioPmemReqWire::from_checked_type(req_type).ok_or(KernReturn::InvalidArgument)?;
        let mut st = self.state.write();
        let page_pa = st.last_cfg.window_page_pa(window_offset_4k).ok_or(KernReturn::InvalidArgument)?;

        st.write_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_STAGING_DMA_OFFSET, &write_pattern.to_le_bytes())?;

        let (resp, readback_pattern) = if self.pci_dev.is_some() {
            let win = kfail(IoMem::map_mmio(page_pa, VIRTIO_PMEM_WINDOW_PAGE_BYTES))?;
            kfail(win.write_u64(0, write_pattern))?;
            fence(Ordering::SeqCst);
            let resp = st.execute_flush_vq0(&req)?;
            self.audit_vtd_clean(&mut st)?;
            if resp.ret != VIRTIO_PMEM_RESP_RET_OK { return Err(KernReturn::Failure); }
            fence(Ordering::SeqCst);
            (resp, kfail(win.read_u64(0))?)
        } else {
            st.stage_shadow_window_write(window_offset_4k, write_pattern)?;
            let resp = st.execute_flush_vq0(&req)?;
            self.audit_vtd_clean(&mut st)?;
            if resp.ret != VIRTIO_PMEM_RESP_RET_OK { return Err(KernReturn::Failure); }
            (resp, st.read_shadow_window_u64(window_offset_4k, true)?)
        };

        st.write_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_STAGING_DMA_OFFSET, &readback_pattern.to_le_bytes())?;
        st.snap.flushes_completed = st.snap.flushes_completed.saturating_add(1);
        st.snap.flush_requests_total = st.snap.flush_requests_total.saturating_add(1);
        st.snap.last_req_type = req.req_type;
        st.snap.last_flush_ret = resp.ret;
        st.snap.last_window_offset_4k = window_offset_4k;
        st.snap.last_write_pattern = write_pattern;
        st.snap.last_readback_pattern = readback_pattern;
        self.telemetry_seqlock.write(st.snap);

        Ok((resp.ret, st.snap.flushes_completed, readback_pattern))
    }

    pub fn enable_msix_interrupt_vector(&self, apic_id: u8, vector: u8) -> Result<(usize, u8), KernReturn> {
        let dev = self.pci_dev.as_ref().ok_or(KernReturn::NotSupported)?;
        let (cap_off, bir) = kfail(dev.enable_msix_entry(0, apic_id, vector))?;
        let mut st = self.state.write();
        let c_off = st.layout.common_off;
        st.bar4.write_u16(c_off + COMMON_CFG_Q_SELECT, VIRTIO_PMEM_VQ_REQ)?;
        st.bar4.write_u16(c_off + COMMON_CFG_Q_MSIX, 0)?;
        if st.bar4.read_u16(c_off + COMMON_CFG_Q_MSIX)? == VIRTIO_MSI_NO_VECTOR {
            return Err(KernReturn::Failure);
        }
        Ok((cap_off, bir))
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} pci_bus={} iova_base=0x{:x} region_pa=0x{:x} region_bytes={} region_mb={} pages_4k={} flushes={} last_ret={} last_off_4k={} last_readback=0x{:016x} seqlock_seq={}",
            u8::from(t.online), t.vtd_domain_id, u8::from(self.vtd_iova_active), t.pci_bus,
            t.iova_base, t.region_base_pa, t.region_size_bytes, t.region_mb, t.window_pages_4k,
            t.flushes_completed, t.last_flush_ret, t.last_window_offset_4k, t.last_readback_pattern,
            self.telemetry_sequence(),
        )
    }
}
