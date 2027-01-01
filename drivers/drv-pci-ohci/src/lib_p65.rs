#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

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
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciOhciController>>>,
}

impl PciOhciDriver {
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

    pub fn controller(&self) -> Option<Arc<PciOhciController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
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
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
