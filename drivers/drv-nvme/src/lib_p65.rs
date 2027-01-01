#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

impl ServiceInstance for NvmeController {
    fn class_name(&self) -> &'static str {
        "AppleNVMeController"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("NVMeVersion", OsValue::u32(self.version));
        out.insert("Model", OsValue::string(&self.model));
        out.insert("SerialNumber", OsValue::string(&self.serial));
        out.insert("Namespace1Sectors", OsValue::u64(self.ns1_sectors));
        out.insert("MaxTransferBytes", OsValue::u64(NVME_MAX_IO_BYTES as u64));
        out.insert("IoQueuePairs", OsValue::u64(self.io_queues.len() as u64));
        out.insert("VtdDomainId", OsValue::u64(NVME_VTD_DOMAIN_ID as u64));
    }
}

pub struct NvmeDriver {
    vtd: Arc<IntelVtdEngine>,
    has_bound_ctrl: AtomicBool,
    bound_ctrl: IrqRwLock<Option<Arc<NvmeController>>>,
}

impl NvmeDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            has_bound_ctrl: AtomicBool::new(false),
            bound_ctrl: IrqRwLock::new(None),
        })
    }

    /// Lock-free check indicating whether an `NvmeController` has been bound.
    #[inline]
    pub fn has_controller(&self) -> bool {
        self.has_bound_ctrl.load(Ordering::Acquire)
    }

    /// Lock-free fast-path when unbound; shared read lock when bound so concurrent
    /// `UserClient` / `BlockDevice` callers never serialize on `bound_ctrl`.
    pub fn controller(&self) -> Option<Arc<NvmeController>> {
        if !self.has_bound_ctrl.load(Ordering::Acquire) {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

static NVME_MATCH_RULES: [PciMatchRule; 1] = [PciMatchRule::class(0x01, 0x08, 0x02)];

fn trim_ascii_str(raw: &[u8]) -> String {
    let s = core::str::from_utf8(raw).unwrap_or("").trim();
    String::from(s)
}

impl Driver<PciBus> for NvmeDriver {
    fn driver_name(&self) -> &'static str {
        "AppleNVMeDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.NVMe"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &NVME_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;

        let bar0 = Arc::new(dev.map_bar_mmio(0).map_err(|_| KernReturn::Failure)?);
        let passthrough = self.vtd.is_passthrough();

        let asq_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let acq_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let ident_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;

        let asq_io = IoMem::from_phys_range(asq_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let acq_io = IoMem::from_phys_range(acq_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let ident_io =
            IoMem::from_phys_range(ident_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;

        let domain = self
            .vtd
            .create_domain(NVME_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        let asq_dev = if passthrough {
            asq_dma.iova()
        } else {
            domain
                .map_iova_4k(NVME_IOVA_BASE, asq_dma.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
            NVME_IOVA_BASE
        };
        let acq_dev = if passthrough {
            acq_dma.iova()
        } else {
            let va = NVME_IOVA_BASE + 0x1000;
            domain
                .map_iova_4k(va, acq_dma.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
            va
        };
        let ident_dev = if passthrough {
            ident_dma.iova()
        } else {
            let va = NVME_IOVA_BASE + 0x2000;
            domain
                .map_iova_4k(va, ident_dma.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
            va
        };
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (version, db_stride) = {
            let mmio = bar0.try_access().ok_or(KernReturn::Failure)?;
            let cap = mmio.read_u64(NVME_REG_CAP).map_err(|_| KernReturn::Failure)?;
            let vs = mmio.read_u32(NVME_REG_VS).map_err(|_| KernReturn::Failure)?;
            let dstrd = ((cap >> 32) & 0xF) as usize;
            let stride = 4usize << dstrd;

            let cc0 = mmio.read_u32(NVME_REG_CC).map_err(|_| KernReturn::Failure)?;
            if (cc0 & 1) != 0 {
                mmio.write_u32(NVME_REG_CC, cc0 & !1)
                    .map_err(|_| KernReturn::Failure)?;
                for poll_iter in 0..200_000u32 {
                    if (mmio.read_u32(NVME_REG_CSTS).map_err(|_| KernReturn::Failure)? & 1) == 0 {
                        break;
                    }
                    if (poll_iter & 63) == 0 {
                        let _ = rxnu_hal::smp_tlb::service_local_tlb_shootdown_poll();
                    }
                    core::hint::spin_loop();
                }
            }

            let aqa: u32 = (((Q_DEPTH - 1) as u32) << 16) | ((Q_DEPTH - 1) as u32);
            mmio.write_u32(NVME_REG_AQA, aqa)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(NVME_REG_ASQ, asq_dev)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(NVME_REG_ACQ, acq_dev)
                .map_err(|_| KernReturn::Failure)?;

            let cc_en: u32 = (4 << 20) | (6 << 16) | 1;
            mmio.write_u32(NVME_REG_CC, cc_en)
                .map_err(|_| KernReturn::Failure)?;
            let mut ready = false;
            for poll_iter in 0..500_000u32 {
                if (mmio.read_u32(NVME_REG_CSTS).map_err(|_| KernReturn::Failure)? & 1) != 0 {
                    ready = true;
                    break;
                }
                if (poll_iter & 63) == 0 {
                    let _ = rxnu_hal::smp_tlb::service_local_tlb_shootdown_poll();
                }
                core::hint::spin_loop();
            }
            if !ready {
                return Err(KernReturn::Failure);
            }
            if passthrough {
                // Mask all legacy INTx / MSI interrupts in pure RAM-polling passthrough mode.
                let _ = mmio.write_u32(NVME_REG_INTMS, 0xFFFF_FFFF);
            }
            (vs, stride)
        };

        let mut admin = NvmeAdminState {
            bar0: Arc::clone(&bar0),
            db_stride,
            _asq_dma: asq_dma,
            asq_io,
            _acq_dma: acq_dma,
            acq_io,
            _ident_dma: ident_dma,
            _vtd_domain: domain,
            admin_sq_tail: 0,
            admin_cq_head: 0,
            admin_cq_phase: 1,
            next_cid: 1,
        };

        // Enable MSI-X under active VT-d (preserving M12/M16 vector 0x32 IRQ telemetry);
        // in passthrough mode we stay 100% pure RAM polling with INTMS masked to avoid IRQ storms.
        let msix_vec1_ok = !passthrough
            && dev.enable_msix_entry(0, 0, NVME_MSIX_VECTOR).is_ok()
            && dev.enable_msix_entry(1, 0, NVME_MSIX_VECTOR).is_ok();

        let _ = admin.submit_and_poll_admin(ADMIN_OPC_IDENTIFY, 0, ident_dev, 1, 0)?;
        let mut sn_raw = [0u8; 20];
        let mut mn_raw = [0u8; 40];
        let _ = ident_io.read_bytes(4, &mut sn_raw);
        let _ = ident_io.read_bytes(24, &mut mn_raw);
        let serial = trim_ascii_str(&sn_raw);
        let model = trim_ascii_str(&mn_raw);

        let _ = admin.submit_and_poll_admin(ADMIN_OPC_IDENTIFY, 1, ident_dev, 0, 0)?;
        let ns1_sectors = ident_io.read_u64(0).map_err(|_| KernReturn::Failure)?;

        // Negotiate per-CPU hardware I/O SQ/CQ pairs via NVMe `SET_FEATURES(FID=0x07)`!
        let want_queues = (online_cpu_count() as usize).clamp(1, NVME_MAX_IO_QUEUES);
        let num_io_queues = if want_queues > 1 {
            let req_0b = (want_queues - 1) as u32;
            let cdw11 = (req_0b << 16) | req_0b;
            match admin.submit_and_poll_admin(ADMIN_OPC_SET_FEATURES, 0, 0, 0x07, cdw11) {
                Ok(dw0) => {
                    let alloc_sq = ((dw0 & 0xFFFF) as usize) + 1;
                    let alloc_cq = (((dw0 >> 16) & 0xFFFF) as usize) + 1;
                    want_queues.min(alloc_sq).min(alloc_cq).max(1)
                }
                Err(_) => 1,
            }
        } else {
            1
        };

        let mut io_queues = Vec::with_capacity(num_io_queues);
        for q_idx in 0..num_io_queues {
            let qid = (q_idx + 1) as u16;
            let q_iova_base = NVME_IOQ0_IOVA_BASE + (q_idx as u64) * NVME_IOQ_IOVA_STRIDE;

            let iosq_dma =
                DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let iocq_dma =
                DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let prp_list_dma =
                DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let iosq_io =
                IoMem::from_phys_range(iosq_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
            let iocq_io =
                IoMem::from_phys_range(iocq_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
            let prp_list_io = IoMem::from_phys_range(prp_list_dma.iova(), 4096)
                .map_err(|_| KernReturn::Failure)?;

            let mut data_dmas = Vec::with_capacity(NVME_MAX_SG_PAGES);
            let mut data_ios = Vec::with_capacity(NVME_MAX_SG_PAGES);
            let mut data_dev_addrs = Vec::with_capacity(NVME_MAX_SG_PAGES);
            for p_idx in 0..NVME_MAX_SG_PAGES {
                let d =
                    DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
                let io =
                    IoMem::from_phys_range(d.iova(), 4096).map_err(|_| KernReturn::Failure)?;
                let dev_addr = if passthrough {
                    d.iova()
                } else {
                    let va = q_iova_base + ((3 + p_idx) as u64) * 0x1000;
                    admin
                        ._vtd_domain
                        .map_iova_4k(va, d.iova(), true, true)
                        .map_err(|_| KernReturn::Failure)?;
                    va
                };
                data_dmas.push(d);
                data_ios.push(io);
                data_dev_addrs.push(dev_addr);
            }

            let iosq_dev = if passthrough {
                iosq_dma.iova()
            } else {
                admin
                    ._vtd_domain
                    .map_iova_4k(q_iova_base, iosq_dma.iova(), true, true)
                    .map_err(|_| KernReturn::Failure)?;
                q_iova_base
            };
            let iocq_dev = if passthrough {
                iocq_dma.iova()
            } else {
                let va = q_iova_base + 0x1000;
                admin
                    ._vtd_domain
                    .map_iova_4k(va, iocq_dma.iova(), true, true)
                    .map_err(|_| KernReturn::Failure)?;
                va
            };
            let prp_list_dev_addr = if passthrough {
                prp_list_dma.iova()
            } else {
                let va = q_iova_base + 0x2000;
                admin
                    ._vtd_domain
                    .map_iova_4k(va, prp_list_dma.iova(), true, true)
                    .map_err(|_| KernReturn::Failure)?;
                va
            };

            let cq_cdw10 = (((Q_DEPTH - 1) as u32) << 16) | (qid as u32);
            // QID=1 enables MSI-X vector 1 (preserving M12 IRQ telemetry); polling-only queues
            // (or passthrough when MSI-X is unnecessary) keep PC=1 with IEN=0 to avoid IRQ storms!
            let cq_cdw11 = if qid == 1 && msix_vec1_ok && !passthrough {
                (1u32 << 16) | 0x0003
            } else {
                0x0001 // Physically Contiguous = 1, Interrupts Enabled = 0 (pure RAM CQ polling!)
            };
            let _ = admin.submit_and_poll_admin(
                ADMIN_OPC_CREATE_IO_CQ,
                0,
                iocq_dev,
                cq_cdw10,
                cq_cdw11,
            )?;

            let sq_cdw10 = (((Q_DEPTH - 1) as u32) << 16) | (qid as u32);
            let sq_cdw11 = ((qid as u32) << 16) | 0x0001; // CQID = qid, PC = 1
            let _ = admin.submit_and_poll_admin(
                ADMIN_OPC_CREATE_IO_SQ,
                0,
                iosq_dev,
                sq_cdw10,
                sq_cdw11,
            )?;

            let sq_db = 0x1000 + (2 * (qid as usize)) * db_stride;
            let cq_db = 0x1000 + (2 * (qid as usize) + 1) * db_stride;
            io_queues.push(AlignedQueueSlot::new(NvmeIoQueue {
                bar0: Arc::clone(&bar0),
                sq_db,
                cq_db,
                _iosq_dma: iosq_dma,
                iosq_io,
                _iocq_dma: iocq_dma,
                iocq_io,
                _prp_list_dma: prp_list_dma,
                prp_list_io,
                prp_list_dev_addr,
                _data_dmas: data_dmas,
                data_ios,
                data_dev_addrs,
                io_sq_tail: 0,
                io_cq_head: 0,
                io_cq_phase: 1,
                next_cid: 1,
            }));
        }

        let ctrl = Arc::new(NvmeController {
            bdf: dev.bdf,
            version,
            serial,
            model,
            ns1_sectors,
            io_reads: AtomicU64::new(0),
            io_writes: AtomicU64::new(0),
            prp2_direct_cmds: AtomicU64::new(0),
            prp_list_cmds: AtomicU64::new(0),
            io_queue_spillovers: AtomicU64::new(0),
            _admin: IrqSpinLock::new(admin),
            io_queues,
        });
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.has_bound_ctrl.store(true, Ordering::Release);
        Ok(ctrl)
    }
}
