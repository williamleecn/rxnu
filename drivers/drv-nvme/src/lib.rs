#![no_std]
#![forbid(unsafe_code)]

//! `drv-nvme` — 100% `#![forbid(unsafe_code)]` PCIe NVMe 1.4 Multi-Queue Storage Driver
//! (`Class 01:08:02`) with Admin & I/O Submission/Completion Queues, Multi-Page `PRP1`/`PRP2`
//! & 4KiB `PRP List` Scatter-Gather DMA (up to 64 KiB / 16 pages per single command),
//! Intel VT-d IOMMU (`DID=3`, non-identity `IOVA = 0xD020_0000`), and PCIe MSI-X (`Vector 0x32`)!

extern crate alloc;

pub mod queues;
pub use queues::*;

use crate::queues::{
    NvmeQueueState, ADMIN_OPC_CREATE_IO_CQ, ADMIN_OPC_CREATE_IO_SQ, ADMIN_OPC_IDENTIFY,
    NVME_DATA_IOVA_START, NVME_REG_ACQ, NVME_REG_AQA, NVME_REG_ASQ, NVME_REG_CAP, NVME_REG_CC,
    NVME_REG_CSTS, NVME_REG_VS, NVM_OPC_FLUSH, NVM_OPC_READ, NVM_OPC_WRITE, Q_DEPTH,
};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{AtomicU64, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

pub struct NvmeController {
    bdf: PciBdf,
    version: u32,
    serial: String,
    model: String,
    ns1_sectors: u64,
    io_reads: AtomicU64,
    io_writes: AtomicU64,
    prp2_direct_cmds: AtomicU64,
    prp_list_cmds: AtomicU64,
    queues: IrqSpinLock<NvmeQueueState>,
}

impl NvmeController {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn serial(&self) -> &str {
        &self.serial
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn io_counters(&self) -> (u64, u64) {
        (
            self.io_reads.load(Ordering::Acquire),
            self.io_writes.load(Ordering::Acquire),
        )
    }

    /// Returns `(prp2_direct_2page_cmds, prp_list_multipage_cmds)` scatter-gather DMA telemetry.
    pub fn scatter_gather_counters(&self) -> (u64, u64) {
        (
            self.prp2_direct_cmds.load(Ordering::Acquire),
            self.prp_list_cmds.load(Ordering::Acquire),
        )
    }
}

impl BlockDevice for NvmeController {
    fn total_sectors(&self) -> u64 {
        self.ns1_sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if dst.is_empty() || (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let total_secs = (dst.len() / SECTOR_SIZE) as u64;
        if lba.saturating_add(total_secs) > self.ns1_sectors {
            return Err(StorageError::OutOfBounds);
        }

        let mut q = self.queues.lock();
        let mut off = 0usize;
        while off < dst.len() {
            let chunk = (dst.len() - off).min(NVME_MAX_IO_BYTES);
            let nlb = (chunk / SECTOR_SIZE) as u32;
            let cur_lba = lba + ((off / SECTOR_SIZE) as u64);
            let (prp1, prp2, mode) = q.build_prp_pointers(chunk)?;
            q.submit_and_poll_io(
                NVM_OPC_READ,
                1,
                prp1,
                prp2,
                cur_lba as u32,
                (cur_lba >> 32) as u32,
                nlb - 1,
            )?;
            if mode == 1 {
                self.prp2_direct_cmds.fetch_add(1, Ordering::Relaxed);
            } else if mode == 2 {
                self.prp_list_cmds.fetch_add(1, Ordering::Relaxed);
            }

            let mut copied = 0usize;
            while copied < chunk {
                let page_idx = copied / 4096;
                let page_len = (chunk - copied).min(4096);
                let dio = &q.data_ios[page_idx];
                for i in (0..page_len).step_by(8) {
                    if i + 8 <= page_len {
                        let word = dio.read_u64(i).map_err(|_| StorageError::IoError)?;
                        dst[off + copied + i..off + copied + i + 8]
                            .copy_from_slice(&word.to_le_bytes());
                    } else {
                        for b in i..page_len {
                            dst[off + copied + b] =
                                dio.read_u8(b).map_err(|_| StorageError::IoError)?;
                        }
                    }
                }
                copied += page_len;
            }
            self.io_reads.fetch_add(1, Ordering::Relaxed);
            off += chunk;
        }
        Ok(())
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        if src.is_empty() || (src.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let total_secs = (src.len() / SECTOR_SIZE) as u64;
        if lba.saturating_add(total_secs) > self.ns1_sectors {
            return Err(StorageError::OutOfBounds);
        }

        let mut q = self.queues.lock();
        let mut off = 0usize;
        while off < src.len() {
            let chunk = (src.len() - off).min(NVME_MAX_IO_BYTES);
            let nlb = (chunk / SECTOR_SIZE) as u32;
            let cur_lba = lba + ((off / SECTOR_SIZE) as u64);

            let mut copied = 0usize;
            while copied < chunk {
                let page_idx = copied / 4096;
                let page_len = (chunk - copied).min(4096);
                let dio = &q.data_ios[page_idx];
                for i in (0..page_len).step_by(8) {
                    if i + 8 <= page_len {
                        let mut bytes = [0u8; 8];
                        bytes.copy_from_slice(&src[off + copied + i..off + copied + i + 8]);
                        dio.write_u64(i, u64::from_le_bytes(bytes))
                            .map_err(|_| StorageError::IoError)?;
                    } else {
                        for b in i..page_len {
                            dio.write_u8(b, src[off + copied + b])
                                .map_err(|_| StorageError::IoError)?;
                        }
                    }
                }
                copied += page_len;
            }

            let (prp1, prp2, mode) = q.build_prp_pointers(chunk)?;
            q.submit_and_poll_io(
                NVM_OPC_WRITE,
                1,
                prp1,
                prp2,
                cur_lba as u32,
                (cur_lba >> 32) as u32,
                nlb - 1,
            )?;
            if mode == 1 {
                self.prp2_direct_cmds.fetch_add(1, Ordering::Relaxed);
            } else if mode == 2 {
                self.prp_list_cmds.fetch_add(1, Ordering::Relaxed);
            }
            self.io_writes.fetch_add(1, Ordering::Relaxed);
            off += chunk;
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), StorageError> {
        let mut q = self.queues.lock();
        q.submit_and_poll_io(NVM_OPC_FLUSH, 1, 0, 0, 0, 0, 0)
    }
}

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
