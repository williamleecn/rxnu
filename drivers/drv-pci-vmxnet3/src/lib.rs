#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-vmxnet3` — VMware `vmxnet3` `10GbE` Paravirtual PCIe Ethernet Controller
//! (`15ad:07b0`, Class `0x0200`, BAR0 `4 KiB` PT Passthrough Doorbell MMIO + BAR1 `4 KiB` VD
//! Virtual Driver Command MMIO + `16B` TX/RX/Comp Bus-Master DMA Rings, Intel VT-d Domain `27`
//! `IOVA = 0x4400_0000`, Stage M134 `v25.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub use consts::*;

use crate::hw::{
    init_vmxnet3_hardware, kfail, make_init_snap, SimulatedVmxnet3Bars, Vmxnet3Apertures,
    Vmxnet3HwState,
};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// PCI match rule table binding VMware `15ad:07b0` (`VMXNET3` `10GbE` Paravirtual Ethernet).
pub static VMXNET3_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(VMXNET3_PCI_VENDOR_ID, VMXNET3_PCI_DEVICE_ID)];

/// Hardware controller for VMware `vmxnet3` `10GbE` Paravirtual Ethernet (`15ad:07b0`) isolated
/// in Intel VT-d Domain `27` (`IOVA = 0x4400_0000`) and published as `AppleVMXNET3Ethernet`.
pub struct PciVmxnet3Controller {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<Vmxnet3Telemetry>,
    state: IrqSpinLock<Vmxnet3HwState>,
}

impl PciVmxnet3Controller {
    fn default_test_bus_addrs() -> [u64; VMXNET3_DMA_NUM_PAGES] {
        [
            VMXNET3_DMA_IOVA_BASE,
            VMXNET3_DMA_IOVA_BASE + 0x1000,
            VMXNET3_DMA_IOVA_BASE + 0x2000,
            VMXNET3_DMA_IOVA_BASE + 0x3000,
        ]
    }

    fn from_test_apertures(mut bars: Vmxnet3Apertures) -> Result<Arc<Self>, KernReturn> {
        let page_bus_addrs = Self::default_test_bus_addrs();
        let (ver_mask, link_up, speed_mbps, mac) =
            init_vmxnet3_hardware(&mut bars, None, &page_bus_addrs)?;
        let snap = make_init_snap(ver_mask, link_up, speed_mbps, mac);
        Ok(Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf {
                bus: 0,
                device: 0,
                function: 0,
            },
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(Vmxnet3HwState {
                bars,
                _dma_pages: Vec::new(),
                dma_ios: None,
                _vtd_domain: None,
                page_bus_addrs,
                tx_prod: 0,
                tx_gen: true,
                last_vtd_fsts: 0,
                snap,
            }),
        }))
    }

    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = PciVmxnet3Driver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Enables PCI Memory + Bus Master on VMware `15ad:07b0`, maps BAR0 (`PT`) & BAR1 (`VD`),
    /// allocates a 16 KiB (`4`-page) `DmaCoherent` region in Intel VT-d Domain `27`
    /// (`IOVA = 0x4400_0000`), and executes the bounded `VMXNET3` revision/MAC/link handshake.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(VMXNET3_BAR0_PT_INDEX))?;
        if bar0_mmio.try_access().ok_or(KernReturn::Failure)?.len() < VMXNET3_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }
        let bar1_mmio = kfail(dev.map_bar_mmio(VMXNET3_BAR1_VD_INDEX))?;
        if bar1_mmio.try_access().ok_or(KernReturn::Failure)?.len() < VMXNET3_BAR1_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }

        let mut dma_pages = Vec::with_capacity(VMXNET3_DMA_NUM_PAGES);
        for _ in 0..VMXNET3_DMA_NUM_PAGES {
            dma_pages.push(
                DmaCoherent::<[u8; VMXNET3_DMA_PAGE_BYTES]>::alloc_zeroed()
                    .map_err(|_| KernReturn::NoSpace)?,
            );
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), VMXNET3_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), VMXNET3_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), VMXNET3_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), VMXNET3_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_VMXNET3_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = VMXNET3_DMA_IOVA_BASE + (idx as u64) * (VMXNET3_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }

        let vtd_iova_active = !vtd.is_passthrough()
            && (0..VMXNET3_DMA_NUM_PAGES).all(|idx| {
                let iova = VMXNET3_DMA_IOVA_BASE + (idx as u64) * (VMXNET3_DMA_PAGE_BYTES as u64);
                domain.translate_iova(iova) == Some(dma_pages[idx].iova())
            });
        let page_bus_addrs = if vtd.is_passthrough() {
            [
                dma_pages[0].iova(),
                dma_pages[1].iova(),
                dma_pages[2].iova(),
                dma_pages[3].iova(),
            ]
        } else {
            Self::default_test_bus_addrs()
        };

        let mut bars = Vmxnet3Apertures::Mmio {
            bar0: bar0_mmio,
            bar1: bar1_mmio,
        };
        let (ver_mask, link_up, speed_mbps, mac) =
            init_vmxnet3_hardware(&mut bars, Some(&dma_ios), &page_bus_addrs)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = bars.write_bar1_u32(VMXNET3_REG_CMD, VMXNET3_CMD_QUIESCE_DEV);
            return Err(KernReturn::Failure);
        }

        let snap = make_init_snap(ver_mask, link_up, speed_mbps, mac);
        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(Vmxnet3HwState {
                bars,
                _dma_pages: dma_pages,
                dma_ios: Some(dma_ios),
                _vtd_domain: Some(domain),
                page_bus_addrs,
                tx_prod: 0,
                tx_gen: true,
                last_vtd_fsts: post_fsts,
                snap,
            }),
        }))
    }

    pub fn from_mmio_for_test(bar0: IoMem, bar1: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < VMXNET3_BAR0_MIN_BYTES || bar1.len() < VMXNET3_BAR1_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_apertures(Vmxnet3Apertures::Mmio {
            bar0: Revocable::new(bar0),
            bar1: Revocable::new(bar1),
        })
    }

    pub fn from_simulated_for_test(
        mac: [u8; 6],
        speed_mbps: u32,
    ) -> Result<Arc<Self>, KernReturn> {
        Self::from_test_apertures(Vmxnet3Apertures::Simulated(Box::new(
            SimulatedVmxnet3Bars::new(mac, speed_mbps),
        )))
    }

    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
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
    pub fn mac_address(&self) -> [u8; 6] {
        self.telemetry_seqlock.read().mac_addr
    }
    #[inline]
    pub fn link_speed_mbps(&self) -> u32 {
        self.telemetry_seqlock.read().speed_mbps
    }
    #[inline]
    pub fn is_link_up(&self) -> bool {
        self.telemetry_seqlock.read().link_up
    }
    #[inline]
    pub fn ver_mask(&self) -> u32 {
        self.telemetry_seqlock.read().ver_mask
    }

    /// Reads back the BAR0 `VMXNET3_REG_TXPROD` (`0x600`) producer doorbell register when mapped.
    pub fn read_txprod_doorbell(&self) -> Result<u32, KernReturn> {
        let st = self.state.lock();
        if st.bars.bar0_len()? >= VMXNET3_REG_TXPROD + 4 {
            st.bars.read_bar0_u32(VMXNET3_REG_TXPROD)
        } else {
            Ok(st.tx_prod as u32)
        }
    }

    /// Reads back a 16-byte `Vmxnet3TxDescWire` slot (`0..VMXNET3_TX_RING_LEN`) from the TX DMA ring.
    pub fn read_tx_ring_desc(&self, slot: usize) -> Result<Vmxnet3TxDescWire, KernReturn> {
        if slot >= VMXNET3_TX_RING_LEN {
            return Err(KernReturn::InvalidArgument);
        }
        let st = self.state.lock();
        let mut raw = [0u8; Vmxnet3TxDescWire::SIZE];
        st.read_dma_page(
            VMXNET3_DMA_TX_RING_PAGE_IDX,
            slot * Vmxnet3TxDescWire::SIZE,
            &mut raw,
        )?;
        Vmxnet3TxDescWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    fn audit_vtd_clean(&self, st: &mut Vmxnet3HwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        Ok(())
    }

    /// Validates `(14..=1518).contains(&frame_bytes.len())`, stages `frame_bytes` + `16B`
    /// `Vmxnet3TxDescWire` (`EOP | CQ | GEN`) into VT-d Domain `27` (`0x4400_0000`), rings BAR0
    /// `VMXNET3_REG_TXPROD (0x600)`, and updates `tx_packets` & `tx_bytes` in `SeqLock`.
    pub fn transmit_probe_frame(&self, frame_bytes: &[u8]) -> Result<usize, KernReturn> {
        let frame_len = frame_bytes.len();
        if !(VMXNET3_ETH_MIN_FRAME_BYTES..=VMXNET3_ETH_MAX_FRAME_BYTES).contains(&frame_len) {
            return Err(KernReturn::InvalidArgument);
        }

        let mut st = self.state.lock();
        st.write_dma_page(VMXNET3_DMA_PKT_BUF_PAGE_IDX, 0, frame_bytes)?;

        let (slot, gen, pkt_iova) = (
            st.tx_prod,
            st.tx_gen,
            st.page_bus_addrs[VMXNET3_DMA_PKT_BUF_PAGE_IDX],
        );
        let tx_desc = Vmxnet3TxDescWire::new_frame(pkt_iova, frame_len as u16, gen, true, true);
        st.write_dma_page(
            VMXNET3_DMA_TX_RING_PAGE_IDX,
            slot * Vmxnet3TxDescWire::SIZE,
            &tx_desc.encode(),
        )?;

        let next_prod = (slot + 1) % VMXNET3_TX_RING_LEN;
        if next_prod == 0 {
            st.tx_gen = !st.tx_gen;
        }
        st.tx_prod = next_prod;

        if st.bars.bar0_len()? >= VMXNET3_REG_TXPROD + 4 {
            st.bars.write_bar0_u32(VMXNET3_REG_TXPROD, next_prod as u32)?;
        }

        self.audit_vtd_clean(&mut st)?;
        st.snap.tx_packets = st.snap.tx_packets.saturating_add(1);
        st.snap.tx_bytes = st.snap.tx_bytes.saturating_add(frame_len as u64);
        self.telemetry_seqlock.write(st.snap);
        Ok(frame_len)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> Vmxnet3Telemetry {
        self.telemetry_seqlock.read()
    }
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        let m = t.mac_addr;
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} ver_mask=0x{:x} link_up={} speed_mbps={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} tx_packets={} tx_bytes={} seqlock_seq={}",
            u8::from(t.online),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.ver_mask,
            u8::from(t.link_up),
            t.speed_mbps,
            m[0],
            m[1],
            m[2],
            m[3],
            m[4],
            m[5],
            t.tx_packets,
            t.tx_bytes,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciVmxnet3Controller {
    fn class_name(&self) -> &'static str {
        IOREG_VMXNET3_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_VMXNET3_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_VMXNET3_CLASS));
        out.insert("Transport", OsValue::string(IOREG_VMXNET3_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("Vmxnet3VersionMask", OsValue::u64(t.ver_mask as u64));
        out.insert("LinkUp", OsValue::Bool(t.link_up));
        out.insert("LinkSpeedMbps", OsValue::u64(t.speed_mbps as u64));
        out.insert("IOMACAddress", OsValue::Data(t.mac_addr.to_vec()));
        out.insert("TxPackets", OsValue::u64(t.tx_packets));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding VMware `vmxnet3` `10GbE` (`15ad:07b0`).
pub struct PciVmxnet3Driver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciVmxnet3Controller>>>,
}

impl PciVmxnet3Driver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<PciVmxnet3Controller>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciVmxnet3Driver {
    fn driver_name(&self) -> &'static str {
        IOREG_VMXNET3_DRIVER_NAME
    }
    fn bundle_id(&self) -> &'static str {
        IOREG_VMXNET3_BUNDLE_ID
    }
    fn match_rules(&self) -> &[PciMatchRule] {
        &VMXNET3_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciVmxnet3Controller::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
