#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

impl ServiceInstance for IvshmemPciController {
    fn class_name(&self) -> &'static str {
        IOREG_IVSHMEM_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_IVSHMEM_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_IVSHMEM_CLASS));
        out.insert("Transport", OsValue::string(IOREG_IVSHMEM_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("IVPosition", OsValue::u64(t.ivposition as u64));
        out.insert("ShmSizeBytes", OsValue::u64(t.shm_size_bytes));
        out.insert("DoorbellsRung", OsValue::u64(t.doorbells_rung));
        out.insert("ShmReads", OsValue::u64(t.shm_reads));
        out.insert("ShmWrites", OsValue::u64(t.shm_writes));
        out.insert("BytesTransferred", OsValue::u64(t.bytes_transferred));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding QEMU `ivshmem-plain` (`1af4:1110`).
pub struct IvshmemPciDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<IvshmemPciController>>>,
}

impl IvshmemPciDriver {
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

    pub fn controller(&self) -> Option<Arc<IvshmemPciController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for IvshmemPciDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_IVSHMEM_DRIVER_NAME
    }

    fn bundle_id(&self) -> &'static str {
        IOREG_IVSHMEM_BUNDLE_ID
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &IVSHMEM_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = IvshmemPciController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
