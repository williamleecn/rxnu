#![forbid(unsafe_code)]

use super::*;

impl ServiceInstance for PvPanicPciController {
    fn class_name(&self) -> &'static str {
        IOREG_PVPANIC_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_PVPANIC_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_PVPANIC_CLASS));
        out.insert("Transport", OsValue::string(IOREG_PVPANIC_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("HostCaps", OsValue::u64(t.host_caps as u64));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert(
            "CrashLoadedHandshakes",
            OsValue::u64(t.crash_loaded_handshakes),
        );
        out.insert("FatalPanicsSignaled", OsValue::u64(t.fatal_panics_signaled));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding QEMU `pvpanic-pci` (`1b36:0011`).
pub struct PvPanicPciDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PvPanicPciController>>>,
}

impl PvPanicPciDriver {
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

    pub fn controller(&self) -> Option<Arc<PvPanicPciController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PvPanicPciDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_PVPANIC_DRIVER_NAME
    }

    fn bundle_id(&self) -> &'static str {
        IOREG_PVPANIC_BUNDLE_ID
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &PVPANIC_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PvPanicPciController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
