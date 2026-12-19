#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

impl ServiceInstance for PciLsi53c895aController {
    fn class_name(&self) -> &'static str {
        IOREG_LSI53C_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_LSI53C_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_LSI53C_CLASS));
        out.insert("Transport", OsValue::string(IOREG_LSI53C_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("InitiatorId", OsValue::u64(t.initiator_id as u64));
        out.insert("ScratchaSignature", OsValue::u64(t.scratcha_sig as u64));
        out.insert("ScriptsSramBytes", OsValue::u64(t.sram_bytes as u64));
        out.insert("ScriptsProbes", OsValue::u64(t.scripts_probes));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding LSI / Symbios Logic `53C895A` (`1000:0012`).
pub struct PciLsi53c895aDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciLsi53c895aController>>>,
}

impl PciLsi53c895aDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<PciLsi53c895aController>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciLsi53c895aDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_LSI53C_DRIVER_NAME
    }
    fn bundle_id(&self) -> &'static str {
        IOREG_LSI53C_BUNDLE_ID
    }
    fn match_rules(&self) -> &[PciMatchRule] {
        &LSI53C_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciLsi53c895aController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
