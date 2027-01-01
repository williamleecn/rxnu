#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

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
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciRockerController>>>,
}

impl PciRockerDriver {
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

    pub fn controller(&self) -> Option<Arc<PciRockerController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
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
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
