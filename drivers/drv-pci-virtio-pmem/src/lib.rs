#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-virtio-pmem` — Secondary PCIe `Bus 4` (`04:00.0` behind `00:1e.3` `pcie-root-port` `rp4`
//! `1b36:000c`) OASIS VirtIO 1.2 Byte-Addressable Physical Persistent Memory Window & Async Flush
//! Virtqueue Controller (`virtio-pmem-pci` `1af4:105b`, pure single `BAR4` `16 KiB` 64-bit MMIO +
//! `64 MiB` byte-addressable window at `0x1_0400_0000` + `req_vq` Virtqueue `0` `FLUSH` Bus-Master
//! DMA under Intel VT-d Domain `37`, `IOVA = 0x4E00_0000`, Stage M184 `v35.4.0`).

extern crate alloc;

pub mod consts;
pub mod sim;
pub use consts::*;
pub use sim::{
    ShadowPmemWindow, SimulatedVirtioPmemBar4, VirtioPmemAperture, VirtioPmemBarLayout,
};

use crate::sim::{
    map_virtio_pmem_bar4, process_shadow_virtqueue0, read_pci_aer_and_ats_offsets,
    seed_compact_4k_bar4_window, PassiveRamVirtioPmemState, ShadowDmaPages,
};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{fence, Ordering};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY OASIS VirtIO 1.2 `virtio-pmem-pci` (`1af4:105b`).
pub static VIRTIO_PMEM_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(PCI_VENDOR_ID, VIRTIO_PMEM_PCI_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

struct VirtioPmemHwState {
    bar4: VirtioPmemAperture,
    separate_notify_bar: Option<Revocable<IoMem>>,
    layout: VirtioPmemBarLayout,
    _dma_pages: Vec<DmaCoherent<[u8; VIRTIO_PMEM_DMA_PAGE_BYTES]>>,
    dma_ios: Option<[IoMem; VIRTIO_PMEM_DMA_PAGES]>,
    shadow_dma: Option<Box<ShadowDmaPages>>,
    passive_ram: Option<PassiveRamVirtioPmemState>,
    _vtd_domain: Option<VtdDomain>,
    page_bus_addrs: [u64; VIRTIO_PMEM_DMA_PAGES],
    qsize: u16,
    q_notify_off: u16,
    avail_idx: u16,
    last_used_idx: u16,
    next_pair_idx: usize,
    last_cfg: VirtioPmemConfigWire,
    last_vtd_fsts: u32,
    snap: VirtioPmemTelemetry,
}

impl VirtioPmemHwState {
    fn write_dma_page(&mut self, page: usize, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page >= VIRTIO_PMEM_DMA_PAGES || off.saturating_add(src.len()) > VIRTIO_PMEM_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, &b) in src.iter().enumerate() { kfail(ios[page].write_u8(off + i, b))?; }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if page >= VIRTIO_PMEM_DMA_PAGES || off.saturating_add(dst.len()) > VIRTIO_PMEM_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, byte) in dst.iter_mut().enumerate() { *byte = kfail(ios[page].read_u8(off + i))?; }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    fn read_dma_u16(&self, page: usize, off: usize) -> Result<u16, KernReturn> {
        let mut b = [0u8; 2];
        self.read_dma_page(page, off, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    fn write_dma_u16(&mut self, page: usize, off: usize, val: u16) -> Result<(), KernReturn> {
        self.write_dma_page(page, off, &val.to_le_bytes())
    }

    fn clear_dma_page(&mut self, page: usize) -> Result<(), KernReturn> {
        let zeros = [0u8; 64];
        for off in (0..VIRTIO_PMEM_DMA_PAGE_BYTES).step_by(64) {
            self.write_dma_page(page, off, &zeros)?;
        }
        Ok(())
    }

    fn write_desc(&mut self, slot: u16, addr: u64, len: u32, flags: u16, next: u16) -> Result<(), KernReturn> {
        let mut raw = [0u8; VRING_DESC_STRIDE];
        raw[0..8].copy_from_slice(&addr.to_le_bytes());
        raw[8..12].copy_from_slice(&len.to_le_bytes());
        raw[12..14].copy_from_slice(&flags.to_le_bytes());
        raw[14..16].copy_from_slice(&next.to_le_bytes());
        self.write_dma_page(VIRTIO_PMEM_DMA_DESC_PAGE_IDX, (slot as usize) * VRING_DESC_STRIDE, &raw)
    }

    fn read_device_config_consistent(&mut self) -> Result<VirtioPmemConfigWire, KernReturn> {
        let (c_off, d_off) = (self.layout.common_off, self.layout.device_off);
        let mut raw = [0u8; VIRTIO_PMEM_CONFIG_BYTES];
        for _ in 0..8 {
            let gen0 = self.bar4.read_u8(c_off + COMMON_CFG_CFGGEN)?;
            for off in (0..VIRTIO_PMEM_CONFIG_BYTES).step_by(4) {
                raw[off..off + 4].copy_from_slice(&self.bar4.read_u32(d_off + off)?.to_le_bytes());
            }
            if gen0 == self.bar4.read_u8(c_off + COMMON_CFG_CFGGEN)? { break; }
        }
        let cfg = VirtioPmemConfigWire::decode(&raw).ok_or(KernReturn::Failure)?;
        self.last_cfg = cfg;
        self.write_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_CFG_MIRROR_DMA_OFFSET, &raw)?;
        Ok(cfg)
    }

    fn sync_snap_from_cfg(&mut self, cfg: &VirtioPmemConfigWire) {
        self.snap.region_base_pa = cfg.start;
        self.snap.region_size_bytes = cfg.size;
        self.snap.region_mb = cfg.region_mb();
        self.snap.window_pages_4k = cfg.window_pages_4k();
    }

    fn stage_shadow_window_write(&mut self, window_offset_4k: u32, pattern: u64) -> Result<(), KernReturn> {
        if let VirtioPmemAperture::Simulated(ref mut sim) = self.bar4 {
            sim.window.write_u64_at_page(window_offset_4k, pattern);
            Ok(())
        } else if let Some(ref mut pram) = self.passive_ram {
            pram.window.write_u64_at_page(window_offset_4k, pattern);
            Ok(())
        } else {
            Err(KernReturn::NotSupported)
        }
    }

    fn read_shadow_window_u64(&self, window_offset_4k: u32, persisted_only: bool) -> Result<u64, KernReturn> {
        if let VirtioPmemAperture::Simulated(ref sim) = self.bar4 {
            Ok(if persisted_only {
                sim.window.read_persisted_u64_at_page(window_offset_4k)
            } else {
                sim.window.read_u64_at_page(window_offset_4k)
            })
        } else if let Some(ref pram) = self.passive_ram {
            Ok(if persisted_only {
                pram.window.read_persisted_u64_at_page(window_offset_4k)
            } else {
                pram.window.read_u64_at_page(window_offset_4k)
            })
        } else {
            Err(KernReturn::NotSupported)
        }
    }

    fn ring_doorbell_and_emulate(&mut self) -> Result<(), KernReturn> {
        let n_off = self.layout.notify_off + (self.q_notify_off as usize) * self.layout.notify_mult;
        if let Some(ref sep) = self.separate_notify_bar {
            kfail(sep.try_access().ok_or(KernReturn::Failure)?.write_u16(n_off, VIRTIO_PMEM_VQ_REQ))?;
        } else {
            self.bar4.write_u16(n_off, VIRTIO_PMEM_VQ_REQ)?;
        }

        let page3_bus = self.page_bus_addrs[VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX];
        if let (VirtioPmemAperture::Simulated(ref mut sim), Some(ref mut shadow)) =
            (&mut self.bar4, &mut self.shadow_dma)
        {
            if sim.doorbell_pending {
                sim.doorbell_pending = false;
                let n = process_shadow_virtqueue0(
                    shadow, page3_bus, self.qsize, &mut sim.dev_used_idx, &mut sim.window,
                )?;
                if n > 0 { sim.regs[VIRTIO_PMEM_ISR_CFG_OFFSET] |= 0x01; }
            }
        } else if let (Some(ref mut pram), Some(ref mut shadow)) = (&mut self.passive_ram, &mut self.shadow_dma) {
            if self.bar4.read_u16(n_off)? == VIRTIO_PMEM_VQ_REQ {
                let n = process_shadow_virtqueue0(
                    shadow, page3_bus, self.qsize, &mut pram.dev_used_idx, &mut pram.window,
                )?;
                if n > 0 { self.bar4.write_u8(self.layout.isr_off, 1)?; }
                self.bar4.write_u16(n_off, VIRTIO_PMEM_NOTIFY_DOORBELL_IDLE)?;
            }
        }
        Ok(())
    }

    fn execute_flush_vq0(&mut self, req: &VirtioPmemReqWire) -> Result<VirtioPmemRespWire, KernReturn> {
        if self.qsize < 2 { return Err(KernReturn::NotSupported); }
        self.last_used_idx = self.read_dma_u16(VIRTIO_PMEM_DMA_USED_PAGE_IDX, VRING_USED_IDX_OFF)?;
        let num_pairs = (self.qsize as usize) / 2;
        let pair = self.next_pair_idx % num_pairs;
        self.next_pair_idx = (pair + 1) % num_pairs;
        let (head, resp_slot) = ((pair * 2) as u16, (pair * 2 + 1) as u16);

        self.write_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_REQ_DMA_OFFSET, &req.encode())?;
        self.write_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_RESP_DMA_OFFSET, &[0xFFu8; VIRTIO_PMEM_RESP_BYTES])?;

        let p3_bus = self.page_bus_addrs[VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX];
        self.write_desc(head, p3_bus + (VIRTIO_PMEM_REQ_DMA_OFFSET as u64), VIRTIO_PMEM_REQ_BYTES as u32, VRING_DESC_F_NEXT, resp_slot)?;
        self.write_desc(resp_slot, p3_bus + (VIRTIO_PMEM_RESP_DMA_OFFSET as u64), VIRTIO_PMEM_RESP_BYTES as u32, VRING_DESC_F_WRITE, 0)?;

        let avail_slot = (self.avail_idx % self.qsize) as usize;
        self.write_dma_u16(VIRTIO_PMEM_DMA_AVAIL_PAGE_IDX, VRING_AVAIL_RING_OFF + avail_slot * 2, head)?;
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.write_dma_u16(VIRTIO_PMEM_DMA_AVAIL_PAGE_IDX, VRING_AVAIL_IDX_OFF, self.avail_idx)?;
        fence(Ordering::SeqCst);

        self.ring_doorbell_and_emulate()?;

        let mut completed = false;
        for _ in 0..VIRTIO_PMEM_POLL_MAX_SPINS {
            fence(Ordering::SeqCst);
            let cur_used = self.read_dma_u16(VIRTIO_PMEM_DMA_USED_PAGE_IDX, VRING_USED_IDX_OFF)?;
            if cur_used != self.last_used_idx {
                self.last_used_idx = cur_used;
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed { return Err(KernReturn::OperationTimedOut); }

        fence(Ordering::SeqCst);
        let mut resp_raw = [0u8; VIRTIO_PMEM_RESP_BYTES];
        self.read_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_RESP_DMA_OFFSET, &mut resp_raw)?;
        VirtioPmemRespWire::decode(&resp_raw).ok_or(KernReturn::Failure)
    }

    fn init_hardware(
        &mut self,
        pci_bus: u8,
        aer_cap_offset: u16,
        ats_cap_offset: u16,
        passthrough_phys_addrs: Option<[u64; VIRTIO_PMEM_DMA_PAGES]>,
    ) -> Result<bool, KernReturn> {
        for page in 0..VIRTIO_PMEM_DMA_PAGES { self.clear_dma_page(page)?; }
        let c_off = self.layout.common_off;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, 0)?;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE)?;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER)?;

        self.bar4.write_u32(c_off + COMMON_CFG_DFSELECT, 0)?;
        let feat_lo = self.bar4.read_u32(c_off + COMMON_CFG_DF)?;
        self.bar4.write_u32(c_off + COMMON_CFG_DFSELECT, 1)?;
        let feat_hi = self.bar4.read_u32(c_off + COMMON_CFG_DF)?;
        if (feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::NotSupported);
        }

        let neg_lo = feat_lo & VIRTIO_PMEM_F_SHMEM_REGION;
        let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
        self.bar4.write_u32(c_off + COMMON_CFG_GFSELECT, 0)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GF, neg_lo)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GFSELECT, 1)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GF, neg_hi)?;

        let st_feat = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, st_feat)?;
        if (self.bar4.read_u8(c_off + COMMON_CFG_STATUS)? & VIRTIO_STATUS_FEATURES_OK) == 0 {
            self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::Failure);
        }

        let access_platform = (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;
        if let Some(phys) = passthrough_phys_addrs {
            if !access_platform || self._vtd_domain.is_some() { self.page_bus_addrs = phys; }
        }

        self.bar4.write_u16(c_off + COMMON_CFG_Q_SELECT, VIRTIO_PMEM_VQ_REQ)?;
        let max_q = self.bar4.read_u16(c_off + COMMON_CFG_Q_SIZE)?;
        if max_q < 2 {
            self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::NotSupported);
        }
        let q_size = max_q.min(VIRTIO_PMEM_QUEUE_SIZE_DEFAULT);
        self.bar4.write_u16(c_off + COMMON_CFG_Q_SIZE, q_size)?;
        let noff = self.bar4.read_u16(c_off + COMMON_CFG_Q_NOFF)?;

        let [desc_bus, avail_bus, used_bus, _] = self.page_bus_addrs;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_DESCLO, desc_bus as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_DESCHI, (desc_bus >> 32) as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_AVAILLO, avail_bus as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_AVAILHI, (avail_bus >> 32) as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_USEDLO, used_bus as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_USEDHI, (used_bus >> 32) as u32)?;
        self.bar4.write_u16(c_off + COMMON_CFG_Q_ENABLE, 1)?;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK)?;

        self.qsize = q_size;
        self.q_notify_off = noff;
        self.avail_idx = 0;
        self.last_used_idx = 0;
        self.next_pair_idx = 0;

        let cfg = self.read_device_config_consistent()?;
        if !cfg.is_valid_geometry() { return Err(KernReturn::NotSupported); }

        let effective_bus = if pci_bus == 0 { VIRTIO_PMEM_SECONDARY_BUS_DEFAULT } else { pci_bus };
        self.snap = VirtioPmemTelemetry::zeroed();
        self.snap.online = true;
        self.snap.vtd_domain_id = VTD_VIRTIO_PMEM_DOMAIN_ID;
        self.snap.pci_bus = effective_bus;
        self.snap.aer_cap_offset = aer_cap_offset;
        self.snap.ats_cap_offset = ats_cap_offset;
        self.snap.shmem_region_feature = (neg_lo & VIRTIO_PMEM_F_SHMEM_REGION) != 0;
        self.snap.iova_base = VIRTIO_PMEM_DMA_IOVA_BASE;
        self.sync_snap_from_cfg(&cfg);
        Ok(access_platform)
    }
}

impl Drop for VirtioPmemHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar4.write_u8(self.layout.common_off + COMMON_CFG_STATUS, 0);
        }
    }
}

/// Hardware controller for Secondary PCIe `Bus 4` (`04:00.0` behind `00:1e.3` `pcie-root-port` `rp4`)
/// OASIS VirtIO 1.2 Byte-Addressable Physical Persistent Memory (`virtio-pmem-pci` `1af4:105b`)
/// isolated in Intel VT-d Domain `37` (`IOVA = 0x4E00_0000`) and published as `AppleVirtIOPmemController`.
pub struct PciVirtioPmemController {
    pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<VirtioPmemTelemetry>,
    state: IrqSpinLock<VirtioPmemHwState>,
}

pub type VirtioPmemPciController = PciVirtioPmemController;
pub type VirtioPmemController = PciVirtioPmemController;

impl PciVirtioPmemController {
    #[inline]
    pub const fn default_vtd_bus_addrs() -> [u64; VIRTIO_PMEM_DMA_PAGES] {
        [VIRTIO_PMEM_DESC_DMA_IOVA, VIRTIO_PMEM_AVAIL_DMA_IOVA, VIRTIO_PMEM_USED_DMA_IOVA, VIRTIO_PMEM_PAYLOAD_DMA_IOVA]
    }

    fn from_test_aperture(
        pci_bus: u8,
        bar4: VirtioPmemAperture,
        layout: VirtioPmemBarLayout,
        passive_ram: Option<PassiveRamVirtioPmemState>,
    ) -> Result<Arc<Self>, KernReturn> {
        let effective_bus = if pci_bus == 0 { VIRTIO_PMEM_SECONDARY_BUS_DEFAULT } else { pci_bus };
        let shadow = Box::new([[0u8; VIRTIO_PMEM_DMA_PAGE_BYTES]; VIRTIO_PMEM_DMA_PAGES]);
        let mut hw = VirtioPmemHwState {
            bar4, separate_notify_bar: None, layout, _dma_pages: Vec::new(), dma_ios: None,
            shadow_dma: Some(shadow), passive_ram, _vtd_domain: None,
            page_bus_addrs: Self::default_vtd_bus_addrs(), qsize: 0, q_notify_off: 0,
            avail_idx: 0, last_used_idx: 0, next_pair_idx: 0,
            last_cfg: VirtioPmemConfigWire::qemu_default(), last_vtd_fsts: 0, snap: VirtioPmemTelemetry::zeroed(),
        };
        hw.init_hardware(effective_bus, VIRTIO_PMEM_QEMU_AER_CAP_OFFSET_DEFAULT, VIRTIO_PMEM_QEMU_ATS_CAP_OFFSET_DEFAULT, None)?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: None, vtd: None, bdf: PciBdf { bus: effective_bus, device: 0, function: 0 },
            bar_index: VIRTIO_PMEM_BAR4_MMIO_INDEX, vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciVirtioPmemDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    pub fn probe_and_init_virtio_pmem(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != PCI_VENDOR_ID || dev.device_id != VIRTIO_PMEM_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar4_mmio, separate_notify_bar, layout) = map_virtio_pmem_bar4(dev)?;
        let (aer_cap_offset, ats_cap_offset) = read_pci_aer_and_ats_offsets(dev);

        let mut dma_pages = Vec::with_capacity(VIRTIO_PMEM_DMA_PAGES);
        for _ in 0..VIRTIO_PMEM_DMA_PAGES {
            dma_pages.push(DmaCoherent::<[u8; VIRTIO_PMEM_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?);
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), VIRTIO_PMEM_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), VIRTIO_PMEM_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), VIRTIO_PMEM_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), VIRTIO_PMEM_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_VIRTIO_PMEM_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = VIRTIO_PMEM_DMA_IOVA_BASE + (idx as u64) * (VIRTIO_PMEM_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }

        let slpt_verified = !vtd.is_passthrough()
            && (0..VIRTIO_PMEM_DMA_PAGES).all(|idx| {
                let iova = VIRTIO_PMEM_DMA_IOVA_BASE + (idx as u64) * (VIRTIO_PMEM_DMA_PAGE_BYTES as u64);
                domain.translate_iova(iova) == Some(dma_pages[idx].iova())
            });
        let phys_addrs = [dma_pages[0].iova(), dma_pages[1].iova(), dma_pages[2].iova(), dma_pages[3].iova()];
        let passthrough_opt = if vtd.is_passthrough() { Some(phys_addrs) } else { None };

        let mut hw = VirtioPmemHwState {
            bar4: VirtioPmemAperture::Mmio(bar4_mmio), separate_notify_bar, layout,
            _dma_pages: dma_pages, dma_ios: Some(dma_ios), shadow_dma: None, passive_ram: None,
            _vtd_domain: Some(domain), page_bus_addrs: Self::default_vtd_bus_addrs(),
            qsize: 0, q_notify_off: 0, avail_idx: 0, last_used_idx: 0, next_pair_idx: 0,
            last_cfg: VirtioPmemConfigWire::qemu_default(), last_vtd_fsts: 0, snap: VirtioPmemTelemetry::zeroed(),
        };
        let access_platform = hw.init_hardware(dev.bdf.bus, aer_cap_offset, ats_cap_offset, passthrough_opt)?;
        if !vtd.is_passthrough() && !access_platform { return Err(KernReturn::NotSupported); }
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 { return Err(KernReturn::Failure); }
        hw.last_vtd_fsts = post_fsts;
        let vtd_iova_active = slpt_verified && access_platform;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: Some(Arc::clone(dev)), vtd: Some(Arc::clone(vtd)), bdf: dev.bdf, bar_index,
            vtd_iova_active, telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    #[inline]
    pub fn probe_pci_device(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        Self::probe_and_init_virtio_pmem(dev, vtd)
    }

    pub fn from_mmio_for_test(bar4: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar4.len() < VIRTIO_PMEM_MIN_MMIO_BYTES { return Err(KernReturn::NotSupported); }
        let mut layout = if bar4.len() >= VIRTIO_PMEM_BAR4_MMIO_BYTES {
            VirtioPmemBarLayout::full_16k()
        } else {
            VirtioPmemBarLayout::compact_4k()
        };
        layout.bar_bytes = bar4.len();
        let default_cfg = VirtioPmemConfigWire::qemu_default();
        if kfail(bar4.read_u64(layout.device_off + VIRTIO_PMEM_CFG_SIZE_OFFSET))? == 0 {
            seed_compact_4k_bar4_window(&bar4, &default_cfg, layout.device_off, layout.notify_off)?;
        }
        let mut buf = [0u8; VIRTIO_PMEM_CONFIG_BYTES];
        for off in (0..VIRTIO_PMEM_CONFIG_BYTES).step_by(4) {
            buf[off..off + 4].copy_from_slice(&kfail(bar4.read_u32(layout.device_off + off))?.to_le_bytes());
        }
        let seeded_cfg = VirtioPmemConfigWire::decode(&buf).unwrap_or(default_cfg);
        Self::from_test_aperture(
            VIRTIO_PMEM_SECONDARY_BUS_DEFAULT,
            VirtioPmemAperture::Mmio(Revocable::new(bar4)),
            layout,
            Some(PassiveRamVirtioPmemState::new(seeded_cfg)),
        )
    }

    pub fn from_simulated_for_test(pci_bus: u8) -> Result<Arc<Self>, KernReturn> {
        let sim = SimulatedVirtioPmemBar4::new(VirtioPmemConfigWire::qemu_default())?;
        Self::from_test_aperture(pci_bus, VirtioPmemAperture::Simulated(sim), VirtioPmemBarLayout::full_16k(), None)
    }

    pub fn from_simulated_with_config_for_test(
        pci_bus: u8, region_base_pa: u64, region_size_bytes: u64,
    ) -> Result<Arc<Self>, KernReturn> {
        let cfg = VirtioPmemConfigWire::with_geometry(region_base_pa, region_size_bytes);
        let sim = SimulatedVirtioPmemBar4::new(cfg)?;
        Self::from_test_aperture(pci_bus, VirtioPmemAperture::Simulated(sim), VirtioPmemBarLayout::full_16k(), None)
    }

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
    #[inline] pub fn bar4_len_bytes(&self) -> usize { self.state.lock().bar4.len().unwrap_or(0) }
    #[inline] pub fn is_compact_4k_mmio(&self) -> bool { self.state.lock().layout.compact_4k }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline] pub fn last_config(&self) -> VirtioPmemConfigWire { self.state.lock().last_cfg }
    #[inline] pub fn page_bus_addrs(&self) -> [u64; VIRTIO_PMEM_DMA_PAGES] { self.state.lock().page_bus_addrs }
    #[inline] pub fn telemetry_snapshot(&self) -> VirtioPmemTelemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    /// Returns `(pci_bus, region_base_pa, region_size_bytes, dma_iova_base)`.
    #[inline]
    pub fn controller_info(&self) -> (u8, u64, u64, u64) {
        let t = self.telemetry_seqlock.read();
        (t.pci_bus, t.region_base_pa, t.region_size_bytes, t.iova_base)
    }

    pub fn read_reg_u32(&self, reg_offset: usize) -> Result<u32, KernReturn> { self.state.lock().bar4.read_u32(reg_offset) }
    pub fn read_reg_u64(&self, reg_offset: usize) -> Result<u64, KernReturn> { self.state.lock().bar4.read_u64(reg_offset) }

    pub fn read_config_dma_mirror(&self) -> Result<VirtioPmemConfigWire, KernReturn> {
        let mut raw = [0u8; VIRTIO_PMEM_CONFIG_BYTES];
        self.state.lock().read_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_CFG_MIRROR_DMA_OFFSET, &mut raw)?;
        VirtioPmemConfigWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_last_req_dma_mirror(&self) -> Result<VirtioPmemReqWire, KernReturn> {
        let mut raw = [0u8; VIRTIO_PMEM_REQ_BYTES];
        self.state.lock().read_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_REQ_DMA_OFFSET, &mut raw)?;
        VirtioPmemReqWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_last_resp_dma_mirror(&self) -> Result<VirtioPmemRespWire, KernReturn> {
        let mut raw = [0u8; VIRTIO_PMEM_RESP_BYTES];
        self.state.lock().read_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_RESP_DMA_OFFSET, &mut raw)?;
        VirtioPmemRespWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_staging_dma_mirror(&self) -> Result<u64, KernReturn> {
        let mut raw = [0u8; VIRTIO_PMEM_STAGING_PATTERN_BYTES];
        self.state.lock().read_dma_page(VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_PMEM_STAGING_DMA_OFFSET, &mut raw)?;
        Ok(u64::from_le_bytes(raw))
    }

    /// Reads the `64`-bit word at `+0x00` of a `4096`-byte persistent memory window page inside `[start .. start + size)`.
    pub fn read_persisted_window_u64(&self, window_offset_4k: u32) -> Result<u64, KernReturn> {
        let st = self.state.lock();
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
        let mut st = self.state.lock();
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
        let mut st = self.state.lock();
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

#[inline]
pub fn probe_and_init_virtio_pmem(
    dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>,
) -> Result<Arc<PciVirtioPmemController>, KernReturn> {
    PciVirtioPmemController::probe_and_init_virtio_pmem(dev, vtd)
}

impl ServiceInstance for PciVirtioPmemController {
    fn class_name(&self) -> &'static str { IOREG_VIRTIO_PMEM_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_VIRTIO_PMEM_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_VIRTIO_PMEM_CLASS));
        out.insert("Transport", OsValue::string(IOREG_VIRTIO_PMEM_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("RegionBasePA", OsValue::u64(t.region_base_pa));
        out.insert("RegionSizeBytes", OsValue::u64(t.region_size_bytes));
        out.insert("RegionMB", OsValue::u64(t.region_mb as u64));
        out.insert("WindowPages4K", OsValue::u64(t.window_pages_4k as u64));
        out.insert("FlushesCompleted", OsValue::u64(t.flushes_completed as u64));
        out.insert("FlushRequestsTotal", OsValue::u64(t.flush_requests_total));
        out.insert("LastWindowOffset4K", OsValue::u64(t.last_window_offset_4k as u64));
        out.insert("LastReadbackPattern", OsValue::u64(t.last_readback_pattern));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding OASIS VirtIO 1.2 `virtio-pmem-pci` (`1af4:105b`)
/// and publishing `AppleVirtIOPmemController` in `IoRegistry`.
pub struct PciVirtioPmemDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciVirtioPmemController>>>,
}

pub type VirtioPmemPciDriver = PciVirtioPmemDriver;

impl PciVirtioPmemDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_ctrl: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<PciVirtioPmemController>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciVirtioPmemDriver {
    fn driver_name(&self) -> &'static str { IOREG_VIRTIO_PMEM_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_VIRTIO_PMEM_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &VIRTIO_PMEM_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciVirtioPmemController::probe_and_init_virtio_pmem(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
