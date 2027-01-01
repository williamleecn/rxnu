#![forbid(unsafe_code)]

use super::*;

impl ServiceInstance for VirtioConsoleController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOConsole"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string("org.rxnu.driver.VirtioConsole"));
        out.insert("IOClass", OsValue::string("AppleVirtIOConsole"));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_CONSOLE_IOVA_BASE));
        out.insert("Cols", OsValue::u64(t.cols as u64));
        out.insert("Rows", OsValue::u64(t.rows as u64));
        out.insert("MaxPorts", OsValue::u64(t.max_ports as u64));
        out.insert("Multiport", OsValue::Bool(t.multiport));
        out.insert("TxRingSlots", OsValue::u64(CONSOLE_TX_SLOTS as u64));
        out.insert("RxRingSlots", OsValue::u64(CONSOLE_RX_SLOTS as u64));
        out.insert("TxFrames", OsValue::u64(t.tx_frames));
        out.insert("RxFrames", OsValue::u64(t.rx_frames));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
        out.insert("RxBytes", OsValue::u64(t.rx_bytes));
        out.insert("CtrlEvents", OsValue::u64(t.ctrl_events));
        out.insert("TxRotations", OsValue::u64(t.tx_rotations));
    }
}

pub struct VirtioConsoleDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_console: IrqRwLock<Option<Arc<VirtioConsoleController>>>,
}

impl VirtioConsoleDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_console: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<VirtioConsoleController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_console.read().clone()
    }
}

impl Driver<PciBus> for VirtioConsoleDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOConsoleDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioConsole"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_CONSOLE_PCI_MATCH_RULES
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

        let mut port0_rx = SplitVirtqueueDma::alloc(IOVA_OFF_PORT0_RX_RING, IOVA_OFF_PORT0_RX_BUF)?;
        let mut port0_tx = SplitVirtqueueDma::alloc(IOVA_OFF_PORT0_TX_RING, IOVA_OFF_PORT0_TX_BUF)?;
        let mut ctrl_rx = SplitVirtqueueDma::alloc(IOVA_OFF_CTRL_RX_RING, IOVA_OFF_CTRL_RX_BUF)?;
        let mut ctrl_tx = SplitVirtqueueDma::alloc(IOVA_OFF_CTRL_TX_RING, IOVA_OFF_CTRL_TX_BUF)?;

        let domain = kfail(self.vtd.create_domain(VIRTIO_CONSOLE_VTD_DOMAIN_ID))?;
        port0_rx.map_into_vtd(&domain, true)?;
        port0_tx.map_into_vtd(&domain, false)?;
        ctrl_rx.map_into_vtd(&domain, true)?;
        ctrl_tx.map_into_vtd(&domain, false)?;
        kfail(self.vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;

        let (iova_active, emerg_write_supported, ctrl_queues_active, snap_init) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, 0))?;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE))?;
            kfail(mmio.write_u8(
                c_off + COMMON_CFG_STATUS,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            ))?;

            kfail(mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 0))?;
            let feat_lo = kfail(mmio.read_u32(c_off + COMMON_CFG_DF))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 1))?;
            let feat_hi = kfail(mmio.read_u32(c_off + COMMON_CFG_DF))?;

            let neg_lo = feat_lo
                & (VIRTIO_CONSOLE_F_SIZE | VIRTIO_CONSOLE_F_MULTIPORT | VIRTIO_CONSOLE_F_EMERG_WRITE);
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

            let has_size = (neg_lo & VIRTIO_CONSOLE_F_SIZE) != 0;
            let multiport = (neg_lo & VIRTIO_CONSOLE_F_MULTIPORT) != 0;
            let emerg_wr = (neg_lo & VIRTIO_CONSOLE_F_EMERG_WRITE) != 0;
            let d_guard = dev_bar_mmio.as_ref().and_then(|r| r.try_access());
            let (cols, rows, max_ports) =
                read_console_device_cfg(d_guard.as_deref(), d_off, d_len, has_size, multiport);

            if !port0_rx.enable_on_device(&mmio, c_off, VQ_PORT0_RX, iova_active)? {
                return Err(KernReturn::NotSupported);
            }
            port0_rx.prepost_rx_slots(CONSOLE_RX_SLOTS, CONSOLE_SLOT_BYTES)?;
            if !port0_tx.enable_on_device(&mmio, c_off, VQ_PORT0_TX, iova_active)? {
                return Err(KernReturn::NotSupported);
            }

            let mut ctrl_active = false;
            if multiport
                && ctrl_rx.enable_on_device(&mmio, c_off, VQ_CTRL_RX, iova_active)?
                && ctrl_tx.enable_on_device(&mmio, c_off, VQ_CTRL_TX, iova_active)?
            {
                ctrl_rx.prepost_rx_slots(CONSOLE_CTRL_RX_SLOTS, CONSOLE_CTRL_SLOT_BYTES)?;
                ctrl_active = true;
            }

            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK))?;

            let mut snap = VirtioConsoleTelemetry::zeroed();
            snap.cols = cols;
            snap.rows = rows;
            snap.max_ports = max_ports;
            snap.multiport = multiport;
            (iova_active, emerg_wr, ctrl_active, snap)
        };

        let mut hw_state = VirtioConsoleHwState {
            common_bar_mmio,
            notify_bar_mmio,
            dev_bar_mmio,
            dev_cfg_off: d_off,
            dev_cfg_len: d_len,
            notify_base_off: notify_cap.offset as usize,
            notify_mult: notify_cap.notify_off_multiplier as usize,
            port0_rx,
            port0_tx,
            ctrl_rx,
            ctrl_tx,
            _vtd_domain: domain,
            emerg_write_supported,
            ctrl_queues_active,
            tx_rotator: ConsoleTxRotator::new(),
            snap: snap_init,
        };

        let _ = hw_state.ring_doorbell(hw_state.port0_rx.notify_off, VQ_PORT0_RX);
        if ctrl_queues_active {
            let _ = hw_state.ring_doorbell(hw_state.ctrl_rx.notify_off, VQ_CTRL_RX);
            let _ = hw_state.submit_ctrl_tx(VirtioConsoleControl::new(
                0,
                VIRTIO_CONSOLE_DEVICE_READY,
                1,
            ));
            let _ = hw_state.drain_ctrl_rx();
        }

        let final_snap = hw_state.snap;
        let ctrl = Arc::new(VirtioConsoleController {
            pci_dev: Arc::clone(dev),
            common_cfg_off: c_off,
            bdf: dev.bdf,
            vtd_iova_active: iova_active,
            telemetry_seqlock: SeqLock::new(final_snap),
            state: IrqSpinLock::new(hw_state),
        });
        *self.bound_console.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
