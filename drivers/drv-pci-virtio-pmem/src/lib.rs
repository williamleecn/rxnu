#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-virtio-pmem` — Secondary PCIe `Bus 4` (`04:00.0` behind `00:1e.3` `pcie-root-port` `rp4`
//! `1b36:000c`) OASIS VirtIO 1.2 Byte-Addressable Physical Persistent Memory Window & Async Flush
//! Virtqueue Controller (`virtio-pmem-pci` `1af4:105b`, pure single `BAR4` `16 KiB` 64-bit MMIO +
//! `64 MiB` byte-addressable window at `0x1_0400_0000` + `req_vq` Virtqueue `0` `FLUSH` Bus-Master
//! DMA under Intel VT-d Domain `37`, `IOVA = 0x4E00_0000`, Stage M184 `v35.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
mod ops_p69;
pub mod sim;
pub use consts::*;
pub use sim::{
    ShadowPmemWindow, SimulatedVirtioPmemBar4, VirtioPmemAperture, VirtioPmemBarLayout,
};

use crate::hw::{kfail, VirtioPmemHwState};
use crate::sim::{
    map_virtio_pmem_bar4, read_pci_aer_and_ats_offsets, seed_compact_4k_bar4_window,
    PassiveRamVirtioPmemState,
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY OASIS VirtIO 1.2 `virtio-pmem-pci` (`1af4:105b`).
pub static VIRTIO_PMEM_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(PCI_VENDOR_ID, VIRTIO_PMEM_PCI_DEVICE_ID)];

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
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciVirtioPmemController>>>,
}

pub type VirtioPmemPciDriver = PciVirtioPmemDriver;

impl PciVirtioPmemDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_ctrl: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<PciVirtioPmemController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PciVirtioPmemDriver {
    fn driver_name(&self) -> &'static str { IOREG_VIRTIO_PMEM_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_VIRTIO_PMEM_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &VIRTIO_PMEM_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciVirtioPmemController::probe_and_init_virtio_pmem(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
