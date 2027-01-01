#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

#[inline]
pub fn probe_and_init_e1000_82545em(
    dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>,
) -> Result<Arc<PciE100082545emController>, KernReturn> {
    PciE100082545emController::probe_and_init_e1000_82545em(dev, vtd)
}

impl ServiceInstance for PciE100082545emController {
    fn class_name(&self) -> &'static str { IOREG_EM82545_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_EM82545_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_EM82545_CLASS));
        out.insert("BSD Name", OsValue::string(EM82545_IFNAME));
        out.insert("IONetworkBSDName", OsValue::string(EM82545_IFNAME));
        out.insert("Transport", OsValue::string(IOREG_EM82545_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("PciSourceId", OsValue::u64(self.pci_source_id() as u64));
        out.insert("Bar0LenBytes", OsValue::u64(t.bar0_len_bytes));
        out.insert("LinkUp", OsValue::Bool(t.link_up));
        out.insert("LinkSpeedMbps", OsValue::u64(t.link_speed_mbps as u64));
        out.insert("IOMACAddress", OsValue::Data(t.mac_addr.to_vec()));
        out.insert("PhyId1", OsValue::u64(t.phy_id1 as u64));
        out.insert("PhyId2", OsValue::u64(t.phy_id2 as u64));
        out.insert("MdiBmsr", OsValue::u64(t.mdi_bmsr as u64));
        out.insert("StatusReg", OsValue::u64(t.status_reg as u64));
        out.insert("DmaOpsCompleted", OsValue::u64(t.dma_ops_completed as u64));
        out.insert("TxPackets", OsValue::u64(t.tx_packets));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
        out.insert("RxPackets", OsValue::u64(t.rx_packets));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Intel `82545EM` Copper GbE (`8086:100f`).
pub struct PciE100082545emDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciE100082545emController>>>,
}

pub type Em82545Driver = PciE100082545emDriver;
pub type E100082545emDriver = PciE100082545emDriver;

impl PciE100082545emDriver {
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

    pub fn controller(&self) -> Option<Arc<PciE100082545emController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PciE100082545emDriver {
    fn driver_name(&self) -> &'static str { IOREG_EM82545_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_EM82545_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &E1000_82545EM_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciE100082545emController::probe_and_init_e1000_82545em(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
