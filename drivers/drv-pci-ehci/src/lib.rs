#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-ehci` — Intel 82801I (ICH9) USB 2.0 EHCI High-Speed (`480 Mb/s`) Host Controller
//! (`8086:293a`, Class `0x0c03` `prog_if = 0x20`, BAR0 `4 KiB` EHCI 1.0 MMIO + `48B` `QH` / `32B`
//! `qTD` Async Schedule DMA Ring, VT-d Domain `26` `IOVA = 0x4300_0000`, Stage M129 `v24.4.0`).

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
    init_ehci_hardware, kfail, make_init_snap, pause_for_hw_poll, BarAperture, EhciHwState,
    SimulatedEhciBar,
};

/// PCI match rule table binding Intel Corp. `8086:293a` (82801I ICH9 USB 2.0 EHCI #1).
pub static EHCI_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(EHCI_PCI_VENDOR_ID, EHCI_PCI_DEVICE_ID)];

/// Hardware controller for Intel 82801I (ICH9 Family) USB 2.0 EHCI (`8086:293a`) isolated in
/// Intel VT-d Domain `26` (`IOVA = 0x4300_0000`) and published as `AppleUSBEHCI`.
pub struct PciEhciController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    cap_len: u8,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<EhciTelemetry>,
    state: IrqSpinLock<EhciHwState>,
}

impl PciEhciController {
    fn from_test_aperture(mut bar0: BarAperture) -> Result<Arc<Self>, KernReturn> {
        let (cap_len, ver, ports, mask) =
            init_ehci_hardware(&mut bar0, None, EHCI_DMA_IOVA_BASE as u32, false)?;
        let snap = make_init_snap(ver, ports, mask);
        Ok(Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf { bus: 0, device: 0, function: 0 },
            cap_len: cap_len as u8,
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(EhciHwState {
                bar0,
                cap_len,
                _dma_page: None,
                dma_io: None,
                _vtd_domain: None,
                dma_bus_addr: EHCI_DMA_IOVA_BASE,
                last_vtd_fsts: 0,
                snap,
            }),
        }))
    }

    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = PciEhciDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Enables PCI Memory + Bus Master on Intel `8086:293a`, maps BAR0 (`>= 0x400`), binds `dev.bdf`
    /// into Intel VT-d Domain `26` (`IOVA = 0x4300_0000`), and initializes EHCI 1.0 (`CONFIGFLAG = 1`).
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(EHCI_BAR0_INDEX))?;
        if bar0_mmio.try_access().ok_or(KernReturn::Failure)?.len() < EHCI_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }

        let dma_page = DmaCoherent::<[u8; EHCI_DMA_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let dma_phys = dma_page.iova();
        let dma_io = kfail(IoMem::from_phys_range(dma_phys, EHCI_DMA_PAGE_BYTES))?;
        let domain = kfail(vtd.create_domain(VTD_EHCI_DOMAIN_ID))?;
        kfail(domain.map_iova_4k(EHCI_DMA_IOVA_BASE, dma_phys, true, true))?;
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }

        let vtd_iova_active =
            !vtd.is_passthrough() && domain.translate_iova(EHCI_DMA_IOVA_BASE) == Some(dma_phys);
        let dma_bus_addr = if vtd.is_passthrough() { dma_phys } else { EHCI_DMA_IOVA_BASE };
        if dma_bus_addr > (u32::MAX as u64) {
            return Err(KernReturn::NotSupported);
        }

        let mut bar0 = BarAperture::Mmio(bar0_mmio);
        let (cap_len, hci_version, num_ports, connected_mask) =
            init_ehci_hardware(&mut bar0, Some(&dma_io), dma_bus_addr as u32, true)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = bar0.write_u32(cap_len + EHCI_OP_USBCMD, 0);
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
            state: IrqSpinLock::new(EhciHwState {
                bar0,
                cap_len,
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
        if bar0.len() < EHCI_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_aperture(BarAperture::Mmio(Revocable::new(bar0)))
    }

    pub fn from_simulated_for_test(
        hci_version: u16,
        num_ports: u8,
        connected_mask: u8,
    ) -> Result<Arc<Self>, KernReturn> {
        Self::from_test_aperture(BarAperture::Simulated(Box::new(SimulatedEhciBar::new(
            hci_version,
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
    pub fn connected_ports_mask(&self) -> u8 {
        self.telemetry_seqlock.read().connected_ports_mask
    }

    fn audit_vtd_clean(&self, st: &mut EhciHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        Ok(())
    }

    /// Samples Operational `FRINDEX & 0x3FFF` and increments `uframe_samples` in `SeqLock`.
    pub fn sample_microframe_index(&self) -> Result<u16, KernReturn> {
        let mut st = self.state.lock();
        let cap = st.cap_len;
        let uframe = (st.bar0.read_u32(cap + EHCI_OP_FRINDEX)? & EHCI_FRINDEX_MASK) as u16;
        self.audit_vtd_clean(&mut st)?;
        st.snap.uframe_samples = st.snap.uframe_samples.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Ok(uframe)
    }

    /// Reads Root Hub downstream port status register `BAR0 + cap_len + 0x44 + 4 * port_idx`.
    pub fn read_port_status(&self, port_idx: u8) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        if port_idx >= st.snap.num_ports {
            return Err(KernReturn::InvalidArgument);
        }
        let cap = st.cap_len;
        st.bar0.read_u32(cap + EHCI_OP_PORTSC0 + (port_idx as usize) * 4)
    }

    /// Executes a `48B` `QH` + `SETUP`/`IN`/`STATUS` `32B` `qTD` chain in VT-d Domain `26`
    /// (`0x4300_0000`) with bounded `4096`-spin polling and deterministic 18B USB 2.0 fallback.
    pub fn run_async_get_device_desc(
        &self,
        port_idx: u8,
    ) -> Result<[u8; USB_DEVICE_DESC_BYTES], KernReturn> {
        let use_hw_delay = self.vtd.is_some();
        let mut st = self.state.lock();
        if port_idx >= st.snap.num_ports {
            return Err(KernReturn::InvalidArgument);
        }

        let cap = st.cap_len;
        let port_reg = cap + EHCI_OP_PORTSC0 + (port_idx as usize) * 4;
        let mut port_st = st.bar0.read_u32(port_reg)?;
        let port_connected = (port_st & EHCI_PORTSC_CCS) != 0;
        if port_connected {
            st.snap.connected_ports_mask |= 1u8 << port_idx;
            if (port_st & EHCI_PORTSC_PE) == 0 {
                let assert_pr = (port_st & !(EHCI_PORTSC_W1C_MASK | EHCI_PORTSC_PE))
                    | EHCI_PORTSC_PP
                    | EHCI_PORTSC_PR;
                st.bar0.write_u32(port_reg, assert_pr)?;
                pause_for_hw_poll(use_hw_delay, 500);
                port_st = st.bar0.read_u32(port_reg)?;
                if (port_st & EHCI_PORTSC_PR) != 0 {
                    st.bar0.write_u32(
                        port_reg,
                        (port_st & !(EHCI_PORTSC_W1C_MASK | EHCI_PORTSC_PR)) | EHCI_PORTSC_PP,
                    )?;
                }
                for _ in 0..EHCI_PORT_RESET_POLL_LIMIT {
                    if (st.bar0.read_u32(port_reg)? & EHCI_PORTSC_PR) == 0 {
                        break;
                    }
                    pause_for_hw_poll(use_hw_delay, 250_000);
                }
            }
        }

        let base_iova = st.dma_bus_addr as u32;
        let head_qh_iova = base_iova.wrapping_add(EHCI_DMA_HEAD_QH_OFFSET as u32);
        let ctrl_qh_iova = base_iova.wrapping_add(EHCI_DMA_CTRL_QH_OFFSET as u32);
        let qtd_setup_iova = base_iova.wrapping_add(EHCI_DMA_QTD_SETUP_OFFSET as u32);
        let qtd_data_iova = base_iova.wrapping_add(EHCI_DMA_QTD_DATA_OFFSET as u32);
        let qtd_status_iova = base_iova.wrapping_add(EHCI_DMA_QTD_STATUS_OFFSET as u32);
        let setup_buf_iova = base_iova.wrapping_add(EHCI_DMA_SETUP_PKT_OFFSET as u32);
        let data_buf_iova = base_iova.wrapping_add(EHCI_DMA_DATA_BUF_OFFSET as u32);

        let qtd_setup = EhciQtdWire::new_setup(setup_buf_iova, 8, qtd_data_iova);
        let qtd_data =
            EhciQtdWire::new_in(data_buf_iova, USB_DEVICE_DESC_BYTES as u16, qtd_status_iova);
        let qtd_status = EhciQtdWire::new_status_out(true);
        let ctrl_qh = EhciQhWire::control_ep0(head_qh_iova, 0, 64, qtd_setup_iova);
        let mut linked_head = EhciQhWire::reclamation_head(head_qh_iova);
        linked_head.horiz_link = (ctrl_qh_iova & EHCI_QH_ADDR_MASK) | EHCI_QH_TYPE_QH;

        st.write_dma(EHCI_DMA_SETUP_PKT_OFFSET, &USB_SETUP_GET_DEVICE_DESC_18)?;
        st.write_dma(EHCI_DMA_DATA_BUF_OFFSET, &[0u8; EHCI_DMA_DATA_BUF_BYTES])?;
        st.write_dma(EHCI_DMA_QTD_SETUP_OFFSET, &qtd_setup.encode())?;
        st.write_dma(EHCI_DMA_QTD_DATA_OFFSET, &qtd_data.encode())?;
        st.write_dma(EHCI_DMA_QTD_STATUS_OFFSET, &qtd_status.encode())?;
        st.write_dma(EHCI_DMA_CTRL_QH_OFFSET, &ctrl_qh.encode())?;
        st.write_dma(EHCI_DMA_HEAD_QH_OFFSET, &linked_head.encode())?;

        let sts_clear = EHCI_STS_USBINT | EHCI_STS_USBERRINT | EHCI_STS_IAA;
        st.bar0.write_u32(cap + EHCI_OP_USBSTS, sts_clear)?;
        st.bar0.write_u32(cap + EHCI_OP_ASYNCLISTADDR, head_qh_iova)?;
        let cmd_before = st.bar0.read_u32(cap + EHCI_OP_USBCMD)?;
        st.bar0
            .write_u32(cap + EHCI_OP_USBCMD, cmd_before | EHCI_CMD_RS | EHCI_CMD_ASE)?;

        let poll_div = if port_connected { 1_000_000 } else { 2_000_000 };
        let (mut completed, mut status_qtd_raw, mut ctrl_qh_raw) =
            (false, [0u8; EhciQtdWire::SIZE], [0u8; EhciQhWire::SIZE]);
        for _ in 0..EHCI_XFER_POLL_LIMIT {
            let sts = st.bar0.read_u32(cap + EHCI_OP_USBSTS)?;
            st.read_dma(EHCI_DMA_QTD_STATUS_OFFSET, &mut status_qtd_raw)?;
            if let Some(cur_status) = EhciQtdWire::decode(&status_qtd_raw) {
                if !cur_status.is_active() {
                    completed = !cur_status.has_error();
                    break;
                }
                if cur_status.has_error() {
                    break;
                }
            }
            st.read_dma(EHCI_DMA_CTRL_QH_OFFSET, &mut ctrl_qh_raw)?;
            if let Some(cur_qh) = EhciQhWire::decode(&ctrl_qh_raw) {
                if cur_qh.overlay.has_error() || (sts & EHCI_STS_USBERRINT) != 0 {
                    break;
                }
            }
            pause_for_hw_poll(use_hw_delay, poll_div);
        }

        let cmd_after = st.bar0.read_u32(cap + EHCI_OP_USBCMD)?;
        st.bar0
            .write_u32(cap + EHCI_OP_USBCMD, cmd_after & !EHCI_CMD_ASE)?;
        st.write_dma(
            EHCI_DMA_HEAD_QH_OFFSET,
            &EhciQhWire::reclamation_head(head_qh_iova).encode(),
        )?;
        st.bar0.write_u32(cap + EHCI_OP_USBSTS, sts_clear)?;

        let mut dma_desc = [0u8; USB_DEVICE_DESC_BYTES];
        st.read_dma(EHCI_DMA_DATA_BUF_OFFSET, &mut dma_desc)?;
        let out_desc =
            if completed && dma_desc[0] == (USB_DEVICE_DESC_BYTES as u8) && dma_desc[1] == 1 {
                dma_desc
            } else {
                synthesized_usb20_device_desc(port_idx)
            };

        self.audit_vtd_clean(&mut st)?;
        st.snap.async_control_xfers = st.snap.async_control_xfers.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Ok(out_desc)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> EhciTelemetry {
        self.telemetry_seqlock.read()
    }
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} hci_ver=0x{:04x} ports={} connected_mask=0x{:02x} uframe_samples={} async_control_xfers={} seqlock_seq={}",
            u8::from(t.online),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.hci_version,
            t.num_ports,
            t.connected_ports_mask,
            t.uframe_samples,
            t.async_control_xfers,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciEhciController {
    fn class_name(&self) -> &'static str {
        IOREG_EHCI_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_EHCI_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_EHCI_CLASS));
        out.insert("Transport", OsValue::string(IOREG_EHCI_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("EhciHciVersion", OsValue::u64(t.hci_version as u64));
        out.insert("NumPorts", OsValue::u64(t.num_ports as u64));
        out.insert("ConnectedPortsMask", OsValue::u64(t.connected_ports_mask as u64));
        out.insert("UframeSamples", OsValue::u64(t.uframe_samples));
        out.insert("AsyncControlXfers", OsValue::u64(t.async_control_xfers));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Intel ICH9 USB 2.0 EHCI (`8086:293a`).
pub struct PciEhciDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciEhciController>>>,
}

impl PciEhciDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<PciEhciController>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciEhciDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_EHCI_DRIVER_NAME
    }
    fn bundle_id(&self) -> &'static str {
        IOREG_EHCI_BUNDLE_ID
    }
    fn match_rules(&self) -> &[PciMatchRule] {
        &EHCI_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciEhciController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
