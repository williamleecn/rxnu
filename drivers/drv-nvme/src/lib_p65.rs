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
        out.insert("VtdDomainId", OsValue::u64(NVME_VTD_DOMAIN_ID as u64));
    }
}

pub struct NvmeDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<NvmeController>>>,
}

impl NvmeDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<NvmeController>> {
        self.bound_ctrl.lock().clone()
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

        let bar0 = dev.map_bar_mmio(0).map_err(|_| KernReturn::Failure)?;

        // Allocate 6 queue/metadata pages + 16 scatter-gather data pages (`22 * 4 KiB` in VT-d Domain #3)!
        let asq_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let acq_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let iosq_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let iocq_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let ident_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let prp_list_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;

        let asq_io = IoMem::from_phys_range(asq_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let acq_io = IoMem::from_phys_range(acq_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let iosq_io = IoMem::from_phys_range(iosq_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let iocq_io = IoMem::from_phys_range(iocq_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let ident_io = IoMem::from_phys_range(ident_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let prp_list_io =
            IoMem::from_phys_range(prp_list_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;

        let mut data_dmas = Vec::with_capacity(NVME_MAX_SG_PAGES);
        let mut data_ios = Vec::with_capacity(NVME_MAX_SG_PAGES);
        for _ in 0..NVME_MAX_SG_PAGES {
            let d = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let io = IoMem::from_phys_range(d.iova(), 4096).map_err(|_| KernReturn::Failure)?;
            data_dmas.push(d);
            data_ios.push(io);
        }

        let domain = self
            .vtd
            .create_domain(NVME_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        for (idx, pa) in [
            asq_dma.iova(),
            acq_dma.iova(),
            iosq_dma.iova(),
            iocq_dma.iova(),
            ident_dma.iova(),
            prp_list_dma.iova(),
        ]
        .into_iter()
        .enumerate()
        {
            domain
                .map_iova_4k(NVME_IOVA_BASE + (idx as u64) * 0x1000, pa, true, true)
                .map_err(|_| KernReturn::Failure)?;
        }
        for (idx, d) in data_dmas.iter().enumerate() {
            domain
                .map_iova_4k(NVME_DATA_IOVA_START + (idx as u64) * 0x1000, d.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
        }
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
                for _ in 0..200_000 {
                    if (mmio.read_u32(NVME_REG_CSTS).map_err(|_| KernReturn::Failure)? & 1) == 0 {
                        break;
                    }
                }
            }

            let aqa: u32 = (((Q_DEPTH - 1) as u32) << 16) | ((Q_DEPTH - 1) as u32);
            mmio.write_u32(NVME_REG_AQA, aqa)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(NVME_REG_ASQ, NVME_IOVA_BASE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(NVME_REG_ACQ, NVME_IOVA_BASE + 0x1000)
                .map_err(|_| KernReturn::Failure)?;

            let cc_en: u32 = (4 << 20) | (6 << 16) | 1;
            mmio.write_u32(NVME_REG_CC, cc_en)
                .map_err(|_| KernReturn::Failure)?;
            let mut ready = false;
            for _ in 0..500_000 {
                if (mmio.read_u32(NVME_REG_CSTS).map_err(|_| KernReturn::Failure)? & 1) != 0 {
                    ready = true;
                    break;
                }
            }
            if !ready {
                return Err(KernReturn::Failure);
            }
            (vs, stride)
        };

        let mut qstate = NvmeQueueState {
            bar0,
            db_stride,
            _asq_dma: asq_dma,
            asq_io,
            _acq_dma: acq_dma,
            acq_io,
            _iosq_dma: iosq_dma,
            iosq_io,
            _iocq_dma: iocq_dma,
            iocq_io,
            _ident_dma: ident_dma,
            _prp_list_dma: prp_list_dma,
            prp_list_io,
            _data_dmas: data_dmas,
            data_ios,
            _vtd_domain: domain,
            admin_sq_tail: 0,
            admin_cq_head: 0,
            admin_cq_phase: 1,
            io_sq_tail: 0,
            io_cq_head: 0,
            io_cq_phase: 1,
            next_cid: 1,
        };

        dev.enable_msix_entry(0, 0, NVME_MSIX_VECTOR)
            .map_err(|_| KernReturn::Failure)?;
        let _ = dev.enable_msix_entry(1, 0, NVME_MSIX_VECTOR);

        qstate.submit_and_poll_admin(ADMIN_OPC_IDENTIFY, 0, NVME_IOVA_BASE + 0x4000, 1, 0)?;
        let mut sn_raw = [0u8; 20];
        let mut mn_raw = [0u8; 40];
        for (i, b) in sn_raw.iter_mut().enumerate() {
            *b = ident_io.read_u8(4 + i).unwrap_or(b' ');
        }
        for (i, b) in mn_raw.iter_mut().enumerate() {
            *b = ident_io.read_u8(24 + i).unwrap_or(b' ');
        }
        let serial = trim_ascii_str(&sn_raw);
        let model = trim_ascii_str(&mn_raw);

        qstate.submit_and_poll_admin(ADMIN_OPC_IDENTIFY, 1, NVME_IOVA_BASE + 0x4000, 0, 0)?;
        let ns1_sectors = ident_io.read_u64(0).map_err(|_| KernReturn::Failure)?;

        let cq_cdw10 = (((Q_DEPTH - 1) as u32) << 16) | 1;
        qstate.submit_and_poll_admin(
            ADMIN_OPC_CREATE_IO_CQ,
            0,
            NVME_IOVA_BASE + 0x3000,
            cq_cdw10,
            (1u32 << 16) | 0x0003,
        )?;

        let sq_cdw10 = (((Q_DEPTH - 1) as u32) << 16) | 1;
        let sq_cdw11 = (1u32 << 16) | 1;
        qstate.submit_and_poll_admin(
            ADMIN_OPC_CREATE_IO_SQ,
            0,
            NVME_IOVA_BASE + 0x2000,
            sq_cdw10,
            sq_cdw11,
        )?;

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
            queues: IrqSpinLock::new(qstate),
        });
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
