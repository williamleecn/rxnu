#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

#[inline]
pub fn probe_and_init_i82559c(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<PciI82559cController>, KernReturn> {
    PciI82559cController::probe_and_init_i82559c(dev, vtd)
}

impl ServiceInstance for PciI82559cController {
    fn class_name(&self) -> &'static str { IOREG_I82559C_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_I82559C_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_I82559C_CLASS));
        out.insert("BSD Name", OsValue::string(I82559C_IFNAME));
        out.insert("Transport", OsValue::string(IOREG_I82559C_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("Bar0LenBytes", OsValue::u64(t.bar0_len_bytes));
        out.insert("Bar2FlashLenBytes", OsValue::u64(t.bar2_flash_len_bytes));
        out.insert("LinkUp", OsValue::Bool(t.link_up));
        out.insert("LinkSpeedMbps", OsValue::u64(t.link_speed_mbps as u64));
        out.insert("IOMACAddress", OsValue::Data(t.mac_addr.to_vec()));
        out.insert("SelfTestSignature", OsValue::u64(t.selftest_signature as u64));
        out.insert("SelfTestStatus", OsValue::u64(t.selftest_status as u64));
        out.insert("ScbStatus", OsValue::u64(t.scb_status as u64));
        out.insert("MdiBmsr", OsValue::u64(t.mdi_bmsr as u64));
        out.insert("CuCmdsCompleted", OsValue::u64(t.cu_cmds_completed as u64));
        out.insert("TxPackets", OsValue::u64(t.tx_packets));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Intel `82559C` PRO/100+ (`8086:1229`).
pub struct PciI82559cDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciI82559cController>>>,
}

pub type I82559cPciDriver = PciI82559cDriver;

impl PciI82559cDriver {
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

    pub fn controller(&self) -> Option<Arc<PciI82559cController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PciI82559cDriver {
    fn driver_name(&self) -> &'static str { IOREG_I82559C_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_I82559C_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &I82559C_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciI82559cController::probe_and_init_i82559c(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
