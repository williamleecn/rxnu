#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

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
