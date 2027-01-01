#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

#[inline]
pub fn probe_and_init_virtio_9p(
    dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>,
) -> Result<Arc<PciVirtio9pController>, KernReturn> {
    PciVirtio9pController::probe_and_init_virtio_9p(dev, vtd)
}

impl ServiceInstance for PciVirtio9pController {
    fn class_name(&self) -> &'static str { IOREG_VIRTIO_9P_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_VIRTIO_9P_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_VIRTIO_9P_CLASS));
        out.insert("Transport", OsValue::string(IOREG_VIRTIO_9P_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("PciSourceId", OsValue::u64(self.pci_source_id() as u64));
        out.insert("Bar4LenBytes", OsValue::u64(t.bar4_len_bytes));
        out.insert("MountTag", OsValue::string(&self.mount_tag_str()));
        out.insert("MountTagLen", OsValue::u64(t.mount_tag_len as u64));
        out.insert("NegotiatedMsize", OsValue::u64(t.negotiated_msize as u64));
        out.insert("CompletedRpcs", OsValue::u64(t.completed_rpcs as u64));
        out.insert("LastProbeDigest", OsValue::u64(t.last_probe_digest));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` (`BusDriver<PciBus>`) binding OASIS VirtIO 1.2 `virtio-9p-pci`
/// (`1af4:1049`) and publishing `AppleVirtIO9PTransport` in `IoRegistry`.
pub struct PciVirtio9pDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciVirtio9pController>>>,
}

pub type Virtio9pPciDriver = PciVirtio9pDriver;

impl PciVirtio9pDriver {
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

    pub fn controller(&self) -> Option<Arc<PciVirtio9pController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PciVirtio9pDriver {
    fn driver_name(&self) -> &'static str { IOREG_VIRTIO_9P_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_VIRTIO_9P_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &VIRTIO_9P_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciVirtio9pController::probe_and_init_virtio_9p(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
