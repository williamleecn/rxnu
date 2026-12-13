#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-rocker` — Red Hat / QEMU `Rocker` Hardware OF-DPA Multi-Port 10GbE OpenFlow Switch
//! Controller (`1b36:0006`, Class `0x0280`, `BAR0` `8 KiB` 32-Bit MMIO Registers + `32B`
//! `RockerDescWire` & `8B` `RockerTlvHdrWire` 64-Bit `CMD`/`EVENT`/`TX`/`RX` Bus-Master DMA Ring,
//! Intel VT-d Domain `33` `IOVA = 0x4A00_0000`, Stage M164 `v31.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY Red Hat / QEMU `Rocker` (`1b36:0006`).
pub static ROCKER_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(ROCKER_PCI_VENDOR_ID, ROCKER_PCI_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
fn make_init_snap(bogus_magic: u32, switch_id: u64, phys_ports: u32) -> RockerTelemetry {
    RockerTelemetry {
        online: true,
        vtd_domain_id: VTD_ROCKER_DOMAIN_ID,
        iova_base: ROCKER_DMA_IOVA_BASE,
        bogus_magic,
        switch_id,
        phys_ports,
        ofdpa_cmd_probes: 0,
    }
}

fn map_rocker_bar0(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>), KernReturn> {
    if let Ok(mmio) = dev.map_bar_mmio(ROCKER_BAR0_MMIO_INDEX) {
        if mmio.try_access().map(|io| io.len()).unwrap_or(0) >= ROCKER_MIN_MMIO_BYTES {
            return Ok((ROCKER_BAR0_MMIO_INDEX, mmio));
        }
    }
    for bar_idx in 0..6usize {
        if bar_idx != ROCKER_BAR0_MMIO_INDEX {
            if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
                if mmio.try_access().map(|io| io.len()).unwrap_or(0) >= ROCKER_MIN_MMIO_BYTES {
                    return Ok((bar_idx, mmio));
                }
            }
        }
    }
    Err(KernReturn::NotSupported)
}

struct SimulatedRockerBar0 {
    regs: [u8; ROCKER_MIN_MMIO_BYTES],
}

impl SimulatedRockerBar0 {
    fn new(bogus_magic: u32, switch_id: u64, phys_ports: u32) -> Self {
        let mut s = Self {
            regs: [0u8; ROCKER_MIN_MMIO_BYTES],
        };
        for off in [
            ROCKER_REG_BOGUS0,
            ROCKER_REG_BOGUS1,
            ROCKER_REG_BOGUS2,
            ROCKER_REG_BOGUS3,
        ] {
            s.regs[off..off + 4].copy_from_slice(&bogus_magic.to_le_bytes());
        }
        s.regs[ROCKER_REG_PORT_PHYS_COUNT..ROCKER_REG_PORT_PHYS_COUNT + 4]
            .copy_from_slice(&phys_ports.to_le_bytes());
        let sw_lo = switch_id as u32;
        let sw_hi = (switch_id >> 32) as u32;
        s.regs[ROCKER_REG_SWITCH_ID_LO..ROCKER_REG_SWITCH_ID_LO + 4]
            .copy_from_slice(&sw_lo.to_le_bytes());
        s.regs[ROCKER_REG_SWITCH_ID_HI..ROCKER_REG_SWITCH_ID_HI + 4]
            .copy_from_slice(&sw_hi.to_le_bytes());
        s
    }
}

enum RockerAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedRockerBar0>),
}

impl RockerAperture {
    fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(s) => {
                if (off & 3) != 0 || off + 4 > s.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                let r = &s.regs[off..off + 4];
                Ok(u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
            }
        }
    }

    fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val)),
            Self::Simulated(s) => {
                if (off & 3) != 0 || off + 4 > s.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                // Authentic QEMU `rocker` `TEST_REG` (`0x0010`) doubles written value on readback.
                let stored = if off == ROCKER_REG_TEST_REG {
                    val.wrapping_mul(2)
                } else {
                    val
                };
                s.regs[off..off + 4].copy_from_slice(&stored.to_le_bytes());
                Ok(())
            }
        }
    }
}

type ShadowDmaPages = [[u8; ROCKER_DMA_PAGE_BYTES]; ROCKER_DMA_NUM_PAGES];

struct RockerHwState {
    bar0: RockerAperture,
    _dma_pages: Vec<DmaCoherent<[u8; ROCKER_DMA_PAGE_BYTES]>>,
    dma_ios: Option<[IoMem; ROCKER_DMA_NUM_PAGES]>,
    shadow_dma: Option<Box<ShadowDmaPages>>,
    _vtd_domain: Option<VtdDomain>,
    page_bus_addrs: [u64; ROCKER_DMA_NUM_PAGES],
    cmd_slot: usize,
    last_vtd_fsts: u32,
    snap: RockerTelemetry,
}

impl RockerHwState {
    fn write_dma_page(&mut self, page: usize, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page >= ROCKER_DMA_NUM_PAGES || off + src.len() > ROCKER_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (idx, &byte) in src.iter().enumerate() {
                kfail(ios[page].write_u8(off + idx, byte))?;
            }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if page >= ROCKER_DMA_NUM_PAGES || off + dst.len() > ROCKER_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (idx, byte) in dst.iter_mut().enumerate() {
                *byte = kfail(ios[page].read_u8(off + idx))?;
            }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    fn stage_cmd_slot(
        &mut self,
        slot: usize,
        cmd_type: u16,
        cookie: u64,
    ) -> Result<(), KernReturn> {
        if slot >= ROCKER_CMD_RING_SLOTS {
            return Err(KernReturn::InvalidArgument);
        }
        let desc_off = slot * RockerDescWire::SIZE;
        let tlv_off = slot * ROCKER_TLV_SLOT_BYTES;
        let tlv_iova = self.page_bus_addrs[ROCKER_DMA_TLV_PAGE_IDX] + (tlv_off as u64);

        let hdr = RockerTlvHdrWire::new(cmd_type as u32, RockerTlvHdrWire::SIZE as u32);
        let desc = RockerDescWire::new(
            tlv_iova,
            cookie,
            ROCKER_TLV_SLOT_BYTES as u16,
            RockerTlvHdrWire::SIZE as u16,
        );

        self.write_dma_page(ROCKER_DMA_TLV_PAGE_IDX, tlv_off, &hdr.encode())?;
        self.write_dma_page(ROCKER_DMA_CMD_PAGE_IDX, desc_off, &desc.encode())?;
        Ok(())
    }

    fn init_hardware(&mut self) -> Result<(), KernReturn> {
        // 1. Sample `ROCKER_REG_BOGUS0` (`+0x0000`), defaulting to `0xDEAD_BABE` if `0`.
        let raw_bogus = self.bar0.read_u32(ROCKER_REG_BOGUS0)?;
        let bogus_magic = if raw_bogus == 0 {
            ROCKER_BOGUS_MAGIC
        } else {
            raw_bogus
        };

        // 2. Sample `ROCKER_REG_PORT_PHYS_COUNT` (`+0x0304`), defaulting to `2` if `0`.
        let raw_ports = self.bar0.read_u32(ROCKER_REG_PORT_PHYS_COUNT)?;
        let phys_ports = if raw_ports == 0 {
            ROCKER_DEFAULT_PHYS_PORTS
        } else {
            raw_ports
        };

        // 3. Sample 64-bit `SWITCH_ID` (`+0x0320` low / `+0x0324` high), defaulting if `0`.
        let sw_lo = self.bar0.read_u32(ROCKER_REG_SWITCH_ID_LO)?;
        let sw_hi = self.bar0.read_u32(ROCKER_REG_SWITCH_ID_HI)?;
        let raw_sw_id = ((sw_hi as u64) << 32) | (sw_lo as u64);
        let switch_id = if raw_sw_id == 0 {
            ROCKER_DEFAULT_SWITCH_ID
        } else {
            raw_sw_id
        };

        // 4. Stage initial `32B` `RockerDescWire` + `8B` `RockerTlvHdrWire` in VT-d DMA memory
        //    (`0x4A00_0000`) WITHOUT ringing live `DESC_HEAD` or `TEST_DMA_CTRL`.
        self.stage_cmd_slot(0, ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD, 0)?;
        self.cmd_slot = 0;
        self.snap = make_init_snap(bogus_magic, switch_id, phys_ports);
        Ok(())
    }
}

/// Hardware controller for Red Hat / QEMU `Rocker` OF-DPA Multi-Port 10GbE OpenFlow Switch
/// (`1b36:0006`) isolated in Intel VT-d Domain `33` (`IOVA = 0x4A00_0000`) and published as
/// `AppleRockerOfDpaSwitch`.
pub struct PciRockerController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<RockerTelemetry>,
    state: IrqSpinLock<RockerHwState>,
}

impl PciRockerController {
    fn default_vtd_bus_addrs() -> [u64; ROCKER_DMA_NUM_PAGES] {
        [
            ROCKER_CMD_RING_IOVA_BASE,
            ROCKER_EVENT_RING_IOVA_BASE,
            ROCKER_TLV_BUF_IOVA_BASE,
            ROCKER_TXRX_RING_IOVA_BASE,
        ]
    }

    fn from_test_aperture(bar0: RockerAperture) -> Result<Arc<Self>, KernReturn> {
        let shadow = Box::new([[0u8; ROCKER_DMA_PAGE_BYTES]; ROCKER_DMA_NUM_PAGES]);
        let mut hw = RockerHwState {
            bar0,
            _dma_pages: Vec::new(),
            dma_ios: None,
            shadow_dma: Some(shadow),
            _vtd_domain: None,
            page_bus_addrs: Self::default_vtd_bus_addrs(),
            cmd_slot: 0,
            last_vtd_fsts: 0,
            snap: RockerTelemetry::zeroed(),
        };
        hw.init_hardware()?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf {
                bus: 0,
                device: 0,
                function: 0,
            },
            bar_index: ROCKER_BAR0_MMIO_INDEX,
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = PciRockerDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Verifies exact `1b36:0006` PCI vendor/device IDs, enables PCI Memory + Bus Master, maps
    /// `BAR0` (`>= 0x400` bytes), allocates `16 KiB` (`4`-page) `DmaCoherent` memory in Intel
    /// VT-d Domain `33` (`0x4A00_0000`), reads `BOGUS0` (`0xDEAD_BABE`), `PORT_PHYS_COUNT`, and
    /// 64-bit `SWITCH_ID`, stages an initial `32B` `RockerDescWire` + `8B` `RockerTlvHdrWire`
    /// without ringing `DESC_HEAD` or `TEST_DMA_CTRL`, and audits `vtd.fault_status() == 0`.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != ROCKER_PCI_VENDOR_ID || dev.device_id != ROCKER_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar0_mmio) = map_rocker_bar0(dev)?;

        let mut dma_pages = Vec::with_capacity(ROCKER_DMA_NUM_PAGES);
        for _ in 0..ROCKER_DMA_NUM_PAGES {
            let pg = DmaCoherent::<[u8; ROCKER_DMA_PAGE_BYTES]>::alloc_zeroed()
                .map_err(|_| KernReturn::NoSpace)?;
            dma_pages.push(pg);
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(
                dma_pages[0].iova(),
                ROCKER_DMA_PAGE_BYTES,
            ))?,
            kfail(IoMem::from_phys_range(
                dma_pages[1].iova(),
                ROCKER_DMA_PAGE_BYTES,
            ))?,
            kfail(IoMem::from_phys_range(
                dma_pages[2].iova(),
                ROCKER_DMA_PAGE_BYTES,
            ))?,
            kfail(IoMem::from_phys_range(
                dma_pages[3].iova(),
                ROCKER_DMA_PAGE_BYTES,
            ))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_ROCKER_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = ROCKER_DMA_IOVA_BASE + (idx as u64) * (ROCKER_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }

        let vtd_iova_active = !vtd.is_passthrough()
            && (0..ROCKER_DMA_NUM_PAGES).all(|idx| {
                let iova = ROCKER_DMA_IOVA_BASE + (idx as u64) * (ROCKER_DMA_PAGE_BYTES as u64);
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
            Self::default_vtd_bus_addrs()
        };

        let mut hw = RockerHwState {
            bar0: RockerAperture::Mmio(bar0_mmio),
            _dma_pages: dma_pages,
            dma_ios: Some(dma_ios),
            shadow_dma: None,
            _vtd_domain: Some(domain),
            page_bus_addrs,
            cmd_slot: 0,
            last_vtd_fsts: 0,
            snap: RockerTelemetry::zeroed(),
        };
        hw.init_hardware()?;

        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            return Err(KernReturn::Failure);
        }
        hw.last_vtd_fsts = post_fsts;
        let snap = hw.snap;

        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            bar_index,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(hw),
        }))
    }

    pub fn from_mmio_for_test(bar0: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < ROCKER_MIN_MMIO_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_aperture(RockerAperture::Mmio(Revocable::new(bar0)))
    }

    pub fn from_simulated_for_test(
        bogus_magic: u32,
        switch_id: u64,
        phys_ports: u32,
    ) -> Result<Arc<Self>, KernReturn> {
        let sim = SimulatedRockerBar0::new(bogus_magic, switch_id, phys_ports);
        Self::from_test_aperture(RockerAperture::Simulated(Box::new(sim)))
    }

    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub fn mapped_bar_index(&self) -> usize {
        self.bar_index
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
    pub fn active_cmd_slot(&self) -> usize {
        self.state.lock().cmd_slot
    }

    #[inline]
    pub fn bogus_magic(&self) -> u32 {
        self.telemetry_seqlock.read().bogus_magic
    }

    #[inline]
    pub fn switch_id(&self) -> u64 {
        self.telemetry_seqlock.read().switch_id
    }

    #[inline]
    pub fn phys_port_count(&self) -> u32 {
        self.telemetry_seqlock.read().phys_ports
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> RockerTelemetry {
        self.telemetry_seqlock.read()
    }

    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn read_reg_u32(&self, reg_offset: usize) -> Result<u32, KernReturn> {
        self.state.lock().bar0.read_u32(reg_offset)
    }

    /// Writes `val` to `ROCKER_REG_TEST_REG` (`+0x0010`) and returns the readback word (`val * 2`
    /// on live QEMU `rocker` hardware and simulated `BAR0`).
    pub fn write_test_reg(&self, val: u32) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        st.bar0.write_u32(ROCKER_REG_TEST_REG, val)?;
        st.bar0.read_u32(ROCKER_REG_TEST_REG)
    }

    pub fn read_staged_cmd_desc(&self, slot: usize) -> Result<RockerDescWire, KernReturn> {
        if slot >= ROCKER_CMD_RING_SLOTS {
            return Err(KernReturn::InvalidArgument);
        }
        let mut raw = [0u8; RockerDescWire::SIZE];
        let off = slot * RockerDescWire::SIZE;
        self.state
            .lock()
            .read_dma_page(ROCKER_DMA_CMD_PAGE_IDX, off, &mut raw)?;
        RockerDescWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_staged_tlv_hdr(&self, slot: usize) -> Result<RockerTlvHdrWire, KernReturn> {
        if slot >= ROCKER_CMD_RING_SLOTS {
            return Err(KernReturn::InvalidArgument);
        }
        let mut raw = [0u8; RockerTlvHdrWire::SIZE];
        let off = slot * ROCKER_TLV_SLOT_BYTES;
        self.state
            .lock()
            .read_dma_page(ROCKER_DMA_TLV_PAGE_IDX, off, &mut raw)?;
        RockerTlvHdrWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    fn audit_vtd_clean(&self, st: &mut RockerHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        Ok(())
    }

    /// Rejects `cmd_type == 0` with `KernReturn::InvalidArgument`, stages a `32B` `RockerDescWire`
    /// + `8B` `RockerTlvHdrWire` in the VT-d Domain `33` DMA ring (`0x4A00_0000`) without ringing
    /// live `DESC_HEAD` or `TEST_DMA_CTRL`, samples `ROCKER_REG_BOGUS0`, increments
    /// `ofdpa_cmd_probes` in `SeqLock`, and returns `Ok(self.bogus_magic())`.
    pub fn stage_ofdpa_flow_probe(&self, cmd_type: u16) -> Result<u32, KernReturn> {
        if cmd_type == ROCKER_TLV_CMD_TYPE_NONE {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        let slot = st.cmd_slot;
        let next_probes = st.snap.ofdpa_cmd_probes.saturating_add(1);

        st.stage_cmd_slot(slot, cmd_type, next_probes)?;
        st.cmd_slot = (slot + 1) % ROCKER_CMD_RING_SLOTS;

        let raw_bogus = st.bar0.read_u32(ROCKER_REG_BOGUS0)?;
        let bogus_magic = if raw_bogus == 0 {
            if st.snap.bogus_magic == 0 {
                ROCKER_BOGUS_MAGIC
            } else {
                st.snap.bogus_magic
            }
        } else {
            raw_bogus
        };
        st.snap.bogus_magic = bogus_magic;

        self.audit_vtd_clean(&mut st)?;
        st.snap.ofdpa_cmd_probes = next_probes;
        self.telemetry_seqlock.write(st.snap);
        Ok(bogus_magic)
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} bogus_magic=0x{:08x} switch_id=0x{:016x} phys_ports={} ofdpa_cmd_probes={} seqlock_seq={}",
            u8::from(t.online),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.bogus_magic,
            t.switch_id,
            t.phys_ports,
            t.ofdpa_cmd_probes,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciRockerController {
    fn class_name(&self) -> &'static str {
        IOREG_ROCKER_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_ROCKER_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_ROCKER_CLASS));
        out.insert("Transport", OsValue::string(IOREG_ROCKER_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("BogusMagic", OsValue::u64(t.bogus_magic as u64));
        out.insert("SwitchId", OsValue::u64(t.switch_id));
        out.insert("PhysPorts", OsValue::u64(t.phys_ports as u64));
        out.insert("OfdpaCmdProbes", OsValue::u64(t.ofdpa_cmd_probes));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Red Hat / QEMU `Rocker` (`1b36:0006`).
pub struct PciRockerDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciRockerController>>>,
}

impl PciRockerDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<PciRockerController>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciRockerDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_ROCKER_DRIVER_NAME
    }

    fn bundle_id(&self) -> &'static str {
        IOREG_ROCKER_BUNDLE_ID
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &ROCKER_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciRockerController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
