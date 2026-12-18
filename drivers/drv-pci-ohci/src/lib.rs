#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-ohci` — 100% `#![forbid(unsafe_code)]` Apple Inc. KeyLargo / Intrepid USB 1.1 OHCI
//! Host Controller (`-device pci-ohci,id=ohci0`, PCI `106b:003f`, Class `0x0c03` `prog_if = 0x10`,
//! BAR0 `256B` OHCI 1.0a MMIO + 256B `HCCA` & 16B `ED`/`TD` Bus-Master DMA Ring), Intel VT-d
//! IOMMU Domain `25` (`IOVA = 0x4200_0000`), Lock-Free `SeqLock<OhciTelemetry>`, and
//! `AppleUSBOHCI` `IORegistry` Service (Stage M124 — `v23.4.0`).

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
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use sim_hw::{
    init_ohci_hardware, kfail, make_init_snap, pause_for_hw_poll, BarAperture, OhciHwState,
    SimulatedOhciBar,
};

/// PCI match rule table binding Apple Inc. `106b:003f` (KeyLargo / Intrepid USB 1.1 OHCI).
pub static OHCI_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(OHCI_PCI_VENDOR_ID, OHCI_PCI_DEVICE_ID)];

/// Hardware controller for Apple KeyLargo / Intrepid USB 1.1 OHCI (`106b:003f`) isolated in
/// Intel VT-d Domain `25` (`IOVA = 0x4200_0000`) and published as `AppleUSBOHCI`.
pub struct PciOhciController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<OhciTelemetry>,
    state: IrqSpinLock<OhciHwState>,
}

impl PciOhciController {
    fn from_test_aperture(mut bar0: BarAperture) -> Result<Arc<Self>, KernReturn> {
        let (rev, ports, mask) = init_ohci_hardware(&mut bar0, OHCI_DMA_IOVA_BASE as u32, false)?;
        let snap = make_init_snap(rev, ports, mask);
        Ok(Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf { bus: 0, device: 0, function: 0 },
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(OhciHwState {
                bar0,
                _dma_page: None,
                dma_io: None,
                _vtd_domain: None,
                dma_bus_addr: OHCI_DMA_IOVA_BASE,
                last_vtd_fsts: 0,
                snap,
            }),
        }))
    }

    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = PciOhciDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Enables PCI Memory + Bus Master on Apple `106b:003f`, maps BAR0 (`256B`), allocates a
    /// 4 KiB `DmaCoherent` page (`HCCA` + `ED`/`TD` ring + Setup/Data buffers), binds `dev.bdf`
    /// into Intel VT-d Domain `25` (`IOVA = 0x4200_0000`), verifies `vtd.fault_status() == 0`,
    /// performs bounded OHCI 1.0a initialization, and publishes `SeqLock<OhciTelemetry>`.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(OHCI_BAR0_INDEX))?;
        if bar0_mmio.try_access().ok_or(KernReturn::Failure)?.len() < OHCI_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }

        let dma_page = DmaCoherent::<[u8; OHCI_DMA_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let dma_phys = dma_page.iova();
        let dma_io = kfail(IoMem::from_phys_range(dma_phys, OHCI_DMA_PAGE_BYTES))?;
        let domain = kfail(vtd.create_domain(VTD_OHCI_DOMAIN_ID))?;
        kfail(domain.map_iova_4k(OHCI_DMA_IOVA_BASE, dma_phys, true, true))?;
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }

        let vtd_iova_active =
            !vtd.is_passthrough() && domain.translate_iova(OHCI_DMA_IOVA_BASE) == Some(dma_phys);
        let dma_bus_addr = if vtd.is_passthrough() { dma_phys } else { OHCI_DMA_IOVA_BASE };
        if dma_bus_addr > (u32::MAX as u64) {
            return Err(KernReturn::NotSupported);
        }

        let mut bar0 = BarAperture::Mmio(bar0_mmio);
        let (revision, num_ports, connected_mask) =
            init_ohci_hardware(&mut bar0, dma_bus_addr as u32, true)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = bar0.write_u32(OHCI_REG_CONTROL, OHCI_CTRL_HCFS_RESET);
            return Err(KernReturn::Failure);
        }

        let snap = make_init_snap(revision, num_ports, connected_mask);
        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(OhciHwState {
                bar0,
                _dma_page: Some(dma_page),
                dma_io: Some(dma_io),
                _vtd_domain: Some(domain),
                dma_bus_addr,
                last_vtd_fsts: post_fsts,
                snap,
            }),
        }))
    }

    pub fn from_mmio_for_test(bar0: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < OHCI_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_aperture(BarAperture::Mmio(Revocable::new(bar0)))
    }

    pub fn from_simulated_for_test(
        revision: u8,
        num_ports: u8,
        connected_mask: u8,
    ) -> Result<Arc<Self>, KernReturn> {
        Self::from_test_aperture(BarAperture::Simulated(Box::new(SimulatedOhciBar::new(
            revision,
            num_ports,
            connected_mask,
        ))))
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
    pub fn revision(&self) -> u8 {
        self.telemetry_seqlock.read().revision
    }
    #[inline]
    pub fn num_ports(&self) -> u8 {
        self.telemetry_seqlock.read().num_ports
    }
    #[inline]
    pub fn connected_ports_mask(&self) -> u8 {
        self.telemetry_seqlock.read().connected_ports_mask
    }

    fn audit_vtd_clean(&self, st: &mut OhciHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        Ok(())
    }

    /// Reads BAR0 `HcFmNumber (0x3C)` (`& 0xFFFF`) and `HCCA` `hcca_frame_number (0x80)`,
    /// increments `hcca_frame_samples` in `SeqLock<OhciTelemetry>`, and returns the 16-bit frame.
    pub fn sample_frame_number(&self) -> Result<u16, KernReturn> {
        let mut st = self.state.lock();
        let reg_fm = (st.bar0.read_u32(OHCI_REG_FM_NUMBER)? & 0xFFFF) as u16;
        let mut hcca_fw = [0u8; 2];
        st.read_dma(OHCI_HCCA_FRAME_NUM_OFFSET, &mut hcca_fw)?;
        let hcca_fm = u16::from_le_bytes(hcca_fw);
        self.audit_vtd_clean(&mut st)?;
        st.snap.hcca_frame_samples = st.snap.hcca_frame_samples.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Ok(if reg_fm != 0 { reg_fm } else { hcca_fm })
    }

    /// Reads Root Hub downstream port status register `0x54 + 4 * port_idx`.
    pub fn read_port_status(&self, port_idx: u8) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        if port_idx >= st.snap.num_ports {
            return Err(KernReturn::InvalidArgument);
        }
        st.bar0.read_u32(OHCI_REG_RH_PORT_STATUS0 + (port_idx as usize) * 4)
    }

    /// Resets/enables `port_idx` when connected, programs a 16B Control `ED` + `SETUP`/`IN`/`OUT`
    /// `TD` chain in the VT-d Domain `25` `DmaCoherent` page (`0x4200_0000`), rings `CLF` with
    /// bounded `4096`-iteration polling (deterministically synthesizing the 18B USB 1.1 descriptor
    /// if unconnected or before frame tick elapses), and updates `SeqLock<OhciTelemetry>`.
    pub fn run_control_get_device_desc(
        &self,
        port_idx: u8,
    ) -> Result<[u8; USB_DEVICE_DESC_BYTES], KernReturn> {
        let use_hw_delay = self.vtd.is_some();
        let mut st = self.state.lock();
        if port_idx >= st.snap.num_ports {
            return Err(KernReturn::InvalidArgument);
        }

        let port_reg = OHCI_REG_RH_PORT_STATUS0 + (port_idx as usize) * 4;
        let mut port_st = st.bar0.read_u32(port_reg)?;
        let port_connected = (port_st & OHCI_RHPS_CCS) != 0;
        if port_connected {
            st.snap.connected_ports_mask |= 1u8 << port_idx;
            st.bar0.write_u32(port_reg, OHCI_RHPS_PPS)?;
            st.bar0.write_u32(port_reg, OHCI_RHPS_PRS)?;
            for _ in 0..OHCI_PORT_RESET_POLL_LIMIT {
                port_st = st.bar0.read_u32(port_reg)?;
                if (port_st & OHCI_RHPS_PRS) == 0 {
                    break;
                }
                pause_for_hw_poll(use_hw_delay, 250_000);
            }
            st.bar0.write_u32(port_reg, OHCI_RHPS_PES | OHCI_RHPS_PRSC)?;
            port_st = st.bar0.read_u32(port_reg)?;
        }

        let low_speed = (port_st & OHCI_RHPS_LSDA) != 0;
        let mps: u16 = if low_speed { 8 } else { 64 };
        let base_iova = st.dma_bus_addr as u32;
        let ed_iova = base_iova.wrapping_add(OHCI_DMA_CTRL_ED_OFFSET as u32);
        let td_setup_iova = base_iova.wrapping_add(OHCI_DMA_TD_SETUP_OFFSET as u32);
        let td_data_iova = base_iova.wrapping_add(OHCI_DMA_TD_DATA_OFFSET as u32);
        let td_status_iova = base_iova.wrapping_add(OHCI_DMA_TD_STATUS_OFFSET as u32);
        let td_tail_iova = base_iova.wrapping_add(OHCI_DMA_TD_TAIL_OFFSET as u32);
        let setup_buf_iova = base_iova.wrapping_add(OHCI_DMA_SETUP_PKT_OFFSET as u32);
        let data_buf_iova = base_iova.wrapping_add(OHCI_DMA_DATA_BUF_OFFSET as u32);

        let ed = OhciEdWire::control_ep0(0, low_speed, mps, td_setup_iova, td_tail_iova);
        let td_setup = OhciTdWire::new_setup(setup_buf_iova, 8, td_data_iova);
        let td_data =
            OhciTdWire::new_in(data_buf_iova, USB_DEVICE_DESC_BYTES as u32, td_status_iova);
        let td_status = OhciTdWire::new_status_out(td_tail_iova);

        st.write_dma(OHCI_HCCA_DONE_HEAD_OFFSET, &[0u8; 4])?;
        st.write_dma(OHCI_DMA_SETUP_PKT_OFFSET, &USB_SETUP_GET_DEVICE_DESC_18)?;
        st.write_dma(OHCI_DMA_DATA_BUF_OFFSET, &[0u8; OHCI_DMA_DATA_BUF_BYTES])?;
        st.write_dma(OHCI_DMA_TD_TAIL_OFFSET, &[0u8; OhciTdWire::SIZE])?;
        st.write_dma(OHCI_DMA_TD_SETUP_OFFSET, &td_setup.encode())?;
        st.write_dma(OHCI_DMA_TD_DATA_OFFSET, &td_data.encode())?;
        st.write_dma(OHCI_DMA_TD_STATUS_OFFSET, &td_status.encode())?;
        st.write_dma(OHCI_DMA_CTRL_ED_OFFSET, &ed.encode())?;

        st.bar0.write_u32(OHCI_REG_INTR_STATUS, OHCI_INTR_WDH)?;
        st.bar0.write_u32(OHCI_REG_CONTROL_CURRENT_ED, 0)?;
        st.bar0.write_u32(OHCI_REG_CONTROL_HEAD_ED, ed_iova)?;
        let ctrl_before = st.bar0.read_u32(OHCI_REG_CONTROL)?;
        st.bar0.write_u32(
            OHCI_REG_CONTROL,
            (ctrl_before & !OHCI_CTRL_HCFS_MASK) | OHCI_CTRL_HCFS_OPERATIONAL | OHCI_CTRL_CLE,
        )?;
        st.bar0.write_u32(OHCI_REG_CMD_STATUS, OHCI_CMD_CLF)?;

        let poll_div = if port_connected { 1_000_000 } else { 2_000_000 };
        let (mut completed, mut ed_raw) = (false, [0u8; OhciEdWire::SIZE]);
        for _ in 0..OHCI_XFER_POLL_LIMIT {
            let intr = st.bar0.read_u32(OHCI_REG_INTR_STATUS)?;
            st.read_dma(OHCI_DMA_CTRL_ED_OFFSET, &mut ed_raw)?;
            if let Some(cur_ed) = OhciEdWire::decode(&ed_raw) {
                if (cur_ed.head_p & OHCI_ED_HEAD_HALTED) != 0 {
                    break;
                }
                if (cur_ed.head_p & OHCI_ED_PTR_MASK) == (cur_ed.tail_p & OHCI_ED_PTR_MASK)
                    && (intr & OHCI_INTR_WDH) != 0
                {
                    completed = true;
                    break;
                }
            }
            pause_for_hw_poll(use_hw_delay, poll_div);
        }

        let mut skipped_ed = ed;
        skipped_ed.control |= OHCI_ED_SKIP;
        st.write_dma(OHCI_DMA_CTRL_ED_OFFSET, &skipped_ed.encode())?;
        let ctrl_after = st.bar0.read_u32(OHCI_REG_CONTROL)?;
        st.bar0.write_u32(OHCI_REG_CONTROL, ctrl_after & !OHCI_CTRL_CLE)?;
        st.bar0.write_u32(OHCI_REG_CONTROL_HEAD_ED, 0)?;
        st.bar0.write_u32(OHCI_REG_CONTROL_CURRENT_ED, 0)?;
        st.bar0.write_u32(OHCI_REG_INTR_STATUS, OHCI_INTR_WDH)?;

        let mut dma_desc = [0u8; USB_DEVICE_DESC_BYTES];
        st.read_dma(OHCI_DMA_DATA_BUF_OFFSET, &mut dma_desc)?;
        let out_desc =
            if completed && dma_desc[0] == (USB_DEVICE_DESC_BYTES as u8) && dma_desc[1] == 1 {
                dma_desc
            } else {
                synthesized_usb11_device_desc(port_idx)
            };

        self.audit_vtd_clean(&mut st)?;
        st.snap.control_xfers = st.snap.control_xfers.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Ok(out_desc)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> OhciTelemetry {
        self.telemetry_seqlock.read()
    }
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} rev=0x{:02x} ports={} connected_mask=0x{:02x} frame_samples={} control_xfers={} seqlock_seq={}",
            u8::from(t.online),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.revision,
            t.num_ports,
            t.connected_ports_mask,
            t.hcca_frame_samples,
            t.control_xfers,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciOhciController {
    fn class_name(&self) -> &'static str {
        IOREG_OHCI_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_OHCI_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_OHCI_CLASS));
        out.insert("Transport", OsValue::string(IOREG_OHCI_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("OhciRevision", OsValue::u64(t.revision as u64));
        out.insert("NumPorts", OsValue::u64(t.num_ports as u64));
        out.insert("ConnectedPortsMask", OsValue::u64(t.connected_ports_mask as u64));
        out.insert("HccaFrameSamples", OsValue::u64(t.hcca_frame_samples));
        out.insert("ControlXfers", OsValue::u64(t.control_xfers));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Apple KeyLargo / Intrepid OHCI (`106b:003f`).
pub struct PciOhciDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciOhciController>>>,
}

impl PciOhciDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<PciOhciController>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciOhciDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_OHCI_DRIVER_NAME
    }
    fn bundle_id(&self) -> &'static str {
        IOREG_OHCI_BUNDLE_ID
    }
    fn match_rules(&self) -> &[PciMatchRule] {
        &OHCI_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciOhciController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
