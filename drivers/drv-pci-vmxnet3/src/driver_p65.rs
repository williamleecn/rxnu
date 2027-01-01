#![forbid(unsafe_code)]

use super::*;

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
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciVmxnet3Controller>>>,
}

impl PciVmxnet3Driver {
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

    pub fn controller(&self) -> Option<Arc<PciVmxnet3Controller>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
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
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
