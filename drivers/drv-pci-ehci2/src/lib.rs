#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-ehci2` — Intel ICH9 Secondary High-Speed USB 2.0 Host Controller `ich9-usb-ehci2`
//! (`8086:293c`, Class `0x0C03`, ProgIF `0x20`, BAR0 `4 KiB` 32-bit MMIO + `4 KiB`
//! `PERIODICLISTBASE` 1024-Slot Periodic Frame List, Interrupt `QH`/`qTD` & High-Speed
//! Isochronous `iTD` Bus-Master DMA under Intel VT-d Domain `30`, `IOVA = 0x4700_0000`,
//! `SeqLock` lock-free telemetry, Stage M149 `v28.4.0`).

extern crate alloc;

pub mod consts;
mod sim_hw;
pub use consts::*;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use sim_hw::{
    init_ehci2_hardware, kfail, make_init_snap, BarAperture, Ehci2HwState, SimulatedEhci2Bar,
};

/// Exact PCI match rule binding ONLY Intel ICH9 Secondary USB2 EHCI #2 (`8086:293c`) so there is
/// zero overlap with primary `8086:293a` (`drv-pci-ehci`) or `bus-xhci`.
pub static EHCI2_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(EHCI2_PCI_VENDOR_ID, EHCI2_PCI_DEVICE_ID)];

/// Hardware controller for Intel ICH9 Secondary High-Speed USB 2.0 Host Controller
/// `ich9-usb-ehci2` (`8086:293c`) isolated in Intel VT-d Domain `30` (`IOVA = 0x4700_0000`)
/// and published as `AppleUSBEHCIPCI2`.
pub struct PciEhci2Controller {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    cap_len: u8,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<Ehci2Telemetry>,
    state: IrqSpinLock<Ehci2HwState>,
}

impl PciEhci2Controller {
    fn default_test_page_bus_addrs() -> [u32; EHCI2_DMA_PAGE_COUNT] {
        let base = EHCI2_DMA_IOVA_BASE as u32;
        [base, base + 0x1000, base + 0x2000, base + 0x3000]
    }

    fn from_test_aperture(mut bar0: BarAperture) -> Result<Arc<Self>, KernReturn> {
        let addrs = Self::default_test_page_bus_addrs();
        let (cap_len, ver, ports, mask) = init_ehci2_hardware(&mut bar0, None, &addrs, false)?;
        let snap = make_init_snap(ver, ports, mask);
        Ok(Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf { bus: 0, device: 0, function: 0 },
            cap_len: cap_len as u8,
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(Ehci2HwState {
                bar0,
                cap_len,
                _dma_pages: None,
                dma_ios: None,
                _vtd_domain: None,
                last_vtd_fsts: 0,
                snap,
            }),
        }))
    }

    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = PciEhci2Driver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Enables PCI Memory + Bus Master on Intel `8086:293c`, maps BAR0 (`>= 0x100` bytes),
    /// allocates a 16 KiB (`4` pages) `DmaCoherent` region mapped into Intel VT-d Domain `30`
    /// (`IOVA = 0x4700_0000`), programs the 1024-entry `PERIODICLISTBASE`, Interrupt `QH`/`qTD`,
    /// High-Speed Isochronous `iTD`, `ASYNCLISTADDR`, `CONFIGFLAG = 1`, and `USBCMD = RS | PSE | ASE`.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(EHCI2_BAR0_INDEX))?;
        if bar0_mmio.try_access().ok_or(KernReturn::Failure)?.len() < EHCI2_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }

        let p0 = DmaCoherent::<[u8; EHCI2_DMA_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let p1 = DmaCoherent::<[u8; EHCI2_DMA_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let p2 = DmaCoherent::<[u8; EHCI2_DMA_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let p3 = DmaCoherent::<[u8; EHCI2_DMA_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let dma_pages = [p0, p1, p2, p3];
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), EHCI2_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), EHCI2_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), EHCI2_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), EHCI2_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_EHCI2_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let iova = EHCI2_DMA_IOVA_BASE + (idx as u64) * (EHCI2_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }

        let vtd_iova_active = !vtd.is_passthrough()
            && (0..EHCI2_DMA_PAGE_COUNT).all(|idx| {
                let iova = EHCI2_DMA_IOVA_BASE + (idx as u64) * (EHCI2_DMA_PAGE_BYTES as u64);
                domain.translate_iova(iova) == Some(dma_pages[idx].iova())
            });
        let mut page_bus_addrs = [0u32; EHCI2_DMA_PAGE_COUNT];
        for (idx, slot) in page_bus_addrs.iter_mut().enumerate() {
            let addr = if vtd.is_passthrough() {
                dma_pages[idx].iova()
            } else {
                EHCI2_DMA_IOVA_BASE + (idx as u64) * (EHCI2_DMA_PAGE_BYTES as u64)
            };
            if addr > (u32::MAX as u64) {
                return Err(KernReturn::NotSupported);
            }
            *slot = addr as u32;
        }

        let mut bar0 = BarAperture::Mmio(bar0_mmio);
        let (cap_len, hci_version, num_ports, connected_mask) =
            init_ehci2_hardware(&mut bar0, Some(&dma_ios), &page_bus_addrs, true)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = bar0.write_u32(cap_len + EHCI2_OP_USBCMD, 0);
            return Err(KernReturn::Failure);
        }

        let snap = make_init_snap(hci_version, num_ports, connected_mask);
        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            cap_len: cap_len as u8,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(Ehci2HwState {
                bar0,
                cap_len,
                _dma_pages: Some(dma_pages),
                dma_ios: Some(dma_ios),
                _vtd_domain: Some(domain),
                last_vtd_fsts: post_fsts,
                snap,
            }),
        }))
    }

    pub fn from_mmio_for_test(bar0: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < EHCI2_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_aperture(BarAperture::Mmio(Revocable::new(bar0)))
    }

    pub fn from_simulated_for_test(
        num_ports: u8,
        connected_mask: u32,
    ) -> Result<Arc<Self>, KernReturn> {
        Self::from_test_aperture(BarAperture::Simulated(Box::new(SimulatedEhci2Bar::new(
            num_ports,
            connected_mask,
        ))))
    }

    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }
    #[inline]
    pub fn cap_length(&self) -> u8 {
        self.cap_len
    }
    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool {
        self.vtd_iova_active
    }
    #[inline]
    pub fn last_vtd_fsts(&self) -> u32 {
        self.state.lock().last_vtd_fsts
    }
    #[inline]
    pub fn hci_version(&self) -> u16 {
        self.telemetry_seqlock.read().hci_version
    }
    #[inline]
    pub fn num_ports(&self) -> u8 {
        self.telemetry_seqlock.read().num_ports
    }
    #[inline]
    pub fn connected_port_mask(&self) -> u32 {
        self.telemetry_seqlock.read().connected_mask
    }

    fn audit_vtd_clean(&self, st: &mut Ehci2HwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        Ok(())
    }

    /// Reads Root Hub downstream `PORTSC[port_idx]` (`BAR0 + cap_len + 0x44 + 4 * port_idx`).
    pub fn read_port_status(&self, port_idx: u8) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        if port_idx >= st.snap.num_ports {
            return Err(KernReturn::InvalidArgument);
        }
        let cap = st.cap_len;
        st.bar0.read_u32(cap + EHCI2_OP_PORTSC0 + (port_idx as usize) * 4)
    }

    /// Reads 32-bit Periodic Frame List link pointer `slot` (`0..1024`) from DMA Page 0.
    pub fn read_periodic_frame_entry(&self, slot: usize) -> Result<u32, KernReturn> {
        if slot >= EHCI2_PERIODIC_FRAME_COUNT {
            return Err(KernReturn::InvalidArgument);
        }
        let st = self.state.lock();
        let mut raw = [0u8; 4];
        st.read_dma_page(EHCI2_DMA_PAGE_PERIODIC_LIST, slot * 4, &mut raw)?;
        Ok(u32::from_le_bytes(raw))
    }

    /// Reads Operational `USBCMD`, `USBSTS`, `PERIODICLISTBASE`, `ASYNCLISTADDR`, `CONFIGFLAG`.
    pub fn read_operational_u32(&self, op_offset: usize) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        let cap = st.cap_len;
        st.bar0.read_u32(cap + op_offset)
    }

    /// Re-scans `FRINDEX` and `PORTSC[0..num_ports]`, updates `connected_mask`, increments
    /// `periodic_polls` in `SeqLock<Ehci2Telemetry>`, and returns `Ok(connected_mask)`.
    pub fn poll_periodic_schedule(&self) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        let cap = st.cap_len;
        let _frindex = st.bar0.read_u32(cap + EHCI2_OP_FRINDEX)? & EHCI2_FRINDEX_MASK;
        let mut connected_mask = 0u32;
        for i in 0..st.snap.num_ports {
            let port_off = cap + EHCI2_OP_PORTSC0 + (i as usize) * 4;
            if (st.bar0.read_u32(port_off)? & EHCI2_PORTSC_CCS) != 0 {
                connected_mask |= 1u32 << (i as u32);
            }
        }
        self.audit_vtd_clean(&mut st)?;
        st.snap.connected_mask = connected_mask;
        st.snap.periodic_polls = st.snap.periodic_polls.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Ok(connected_mask)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> Ehci2Telemetry {
        self.telemetry_seqlock.read()
    }
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} hci_ver=0x{:04x} ports={} connected_mask=0x{:x} periodic_polls={} seqlock_seq={}",
            u8::from(t.online),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.hci_version,
            t.num_ports,
            t.connected_mask,
            t.periodic_polls,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciEhci2Controller {
    fn class_name(&self) -> &'static str {
        IOREG_EHCI2_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_EHCI2_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_EHCI2_CLASS));
        out.insert("Transport", OsValue::string(IOREG_EHCI2_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("EhciHciVersion", OsValue::u64(t.hci_version as u64));
        out.insert("NumPorts", OsValue::u64(t.num_ports as u64));
        out.insert("ConnectedPortMask", OsValue::u64(t.connected_mask as u64));
        out.insert("PeriodicPolls", OsValue::u64(t.periodic_polls));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Intel ICH9 Secondary USB2 EHCI (`8086:293c`).
pub struct PciEhci2Driver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciEhci2Controller>>>,
}

impl PciEhci2Driver {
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

    pub fn controller(&self) -> Option<Arc<PciEhci2Controller>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PciEhci2Driver {
    fn driver_name(&self) -> &'static str {
        IOREG_EHCI2_DRIVER_NAME
    }
    fn bundle_id(&self) -> &'static str {
        IOREG_EHCI2_BUNDLE_ID
    }
    fn match_rules(&self) -> &[PciMatchRule] {
        &EHCI2_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciEhci2Controller::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
