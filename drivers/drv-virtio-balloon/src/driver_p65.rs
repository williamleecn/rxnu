#![forbid(unsafe_code)]

use super::*;

impl ServiceInstance for VirtioBalloonController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOBalloon"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert(
            "CFBundleIdentifier",
            OsValue::string("org.rxnu.driver.VirtioBalloon"),
        );
        out.insert("IOClass", OsValue::string("AppleVirtIOBalloon"));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_BALLOON_IOVA_BASE));
        out.insert("DeflateOnOom", OsValue::Bool(t.deflate_on_oom));
        out.insert("TargetPages", OsValue::u64(t.target_pages as u64));
        out.insert("ActualPages", OsValue::u64(t.actual_pages as u64));
        out.insert("InflateBatches", OsValue::u64(t.inflate_batches));
        out.insert("DeflateBatches", OsValue::u64(t.deflate_batches));
        out.insert("InflatedPagesTotal", OsValue::u64(t.inflated_pages_total));
        out.insert("DeflatedPagesTotal", OsValue::u64(t.deflated_pages_total));
        out.insert("StatsPushes", OsValue::u64(t.stats_pushes));
    }
}

pub struct VirtioBalloonDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_balloon: IrqRwLock<Option<Arc<VirtioBalloonController>>>,
}

impl VirtioBalloonDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_balloon: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<VirtioBalloonController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_balloon.read().clone()
    }
}

impl Driver<PciBus> for VirtioBalloonDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOBalloonDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioBalloon"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_BALLOON_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;

        let common_cap = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_COMMON_CFG))?
            .ok_or(KernReturn::NotSupported)?;
        let notify_cap = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_NOTIFY_CFG))?
            .ok_or(KernReturn::NotSupported)?;
        let dev_cap_opt = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG))?;

        let common_bar_mmio = kfail(dev.map_bar_mmio(common_cap.bar as usize))?;
        let notify_bar_mmio = kfail(dev.map_bar_mmio(notify_cap.bar as usize))?;
        let (dev_bar_mmio, d_off, d_len) = match dev_cap_opt {
            Some(dc) => (
                Some(kfail(dev.map_bar_mmio(dc.bar as usize))?),
                dc.offset as usize,
                dc.length as usize,
            ),
            None => (None, 0, 0),
        };
        let c_off = common_cap.offset as usize;

        let mut inflate_vq =
            SplitVirtqueueDma::alloc(IOVA_OFF_INFLATE_RING, IOVA_OFF_INFLATE_BUF)?;
        let mut deflate_vq =
            SplitVirtqueueDma::alloc(IOVA_OFF_DEFLATE_RING, IOVA_OFF_DEFLATE_BUF)?;
        let mut stats_vq = SplitVirtqueueDma::alloc(IOVA_OFF_STATS_RING, IOVA_OFF_STATS_BUF)?;

        let domain = kfail(self.vtd.create_domain(VIRTIO_BALLOON_VTD_DOMAIN_ID))?;
        inflate_vq.map_into_vtd(&domain, false)?;
        deflate_vq.map_into_vtd(&domain, false)?;
        stats_vq.map_into_vtd(&domain, false)?;
        kfail(
            self.vtd
                .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain),
        )?;

        let (iova_active, must_tell_host, stats_vq_active, snap_init) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, 0))?;
            kfail(
                mmio.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE),
            )?;
            kfail(mmio.write_u8(
                c_off + COMMON_CFG_STATUS,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            ))?;

            kfail(mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 0))?;
            let feat_lo = kfail(mmio.read_u32(c_off + COMMON_CFG_DF))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 1))?;
            let feat_hi = kfail(mmio.read_u32(c_off + COMMON_CFG_DF))?;

            let neg_lo = feat_lo
                & (VIRTIO_BALLOON_F_MUST_TELL_HOST
                    | VIRTIO_BALLOON_F_STATS_VQ
                    | VIRTIO_BALLOON_F_DEFLATE_ON_OOM);
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active =
                !self.vtd.is_passthrough() && (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            kfail(mmio.write_u32(c_off + COMMON_CFG_GFSELECT, 0))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GF, neg_lo))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GFSELECT, 1))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GF, neg_hi))?;

            let st_feat =
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat))?;
            if (kfail(mmio.read_u8(c_off + COMMON_CFG_STATUS))? & VIRTIO_STATUS_FEATURES_OK) == 0 {
                return Err(KernReturn::Failure);
            }

            let must_tell = (neg_lo & VIRTIO_BALLOON_F_MUST_TELL_HOST) != 0;
            let has_stats_vq = (neg_lo & VIRTIO_BALLOON_F_STATS_VQ) != 0;
            let deflate_oom = (neg_lo & VIRTIO_BALLOON_F_DEFLATE_ON_OOM) != 0;

            let d_guard = dev_bar_mmio.as_ref().and_then(|r| r.try_access());
            let (target_pages, actual_pages) =
                read_initial_balloon_cfg(d_guard.as_deref(), d_off, d_len);

            if !inflate_vq.enable_on_device(&mmio, c_off, VQ_INFLATE, iova_active)? {
                return Err(KernReturn::NotSupported);
            }
            if !deflate_vq.enable_on_device(&mmio, c_off, VQ_DEFLATE, iova_active)? {
                return Err(KernReturn::NotSupported);
            }
            let stats_active = has_stats_vq
                && stats_vq.enable_on_device(&mmio, c_off, VQ_STATS, iova_active)?;

            kfail(
                mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK),
            )?;

            let mut snap = VirtioBalloonTelemetry::zeroed();
            snap.deflate_on_oom = deflate_oom;
            snap.target_pages = target_pages;
            snap.actual_pages = actual_pages;
            (iova_active, must_tell, stats_active, snap)
        };

        let hw_state = VirtioBalloonHwState {
            common_bar_mmio,
            notify_bar_mmio,
            dev_bar_mmio,
            dev_cfg_off: d_off,
            dev_cfg_len: d_len,
            notify_base_off: notify_cap.offset as usize,
            notify_mult: notify_cap.notify_off_multiplier as usize,
            inflate_vq,
            deflate_vq,
            stats_vq,
            _vtd_domain: domain,
            stats_vq_active,
            snap: snap_init,
        };

        let ctrl = Arc::new(VirtioBalloonController {
            pci_dev: Arc::clone(dev),
            common_cfg_off: c_off,
            bdf: dev.bdf,
            vtd_iova_active: iova_active,
            must_tell_host,
            stats_vq_active,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(hw_state),
        });
        *self.bound_balloon.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
