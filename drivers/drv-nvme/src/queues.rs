//! `drv-nvme` constants, register offsets, opcodes, and Admin / I/O Submission & Completion
//! Queue + Multi-Page `PRP1`/`PRP2` / `PRP List` scatter-gather DMA engine (`NvmeQueueState`).

use alloc::vec::Vec;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;
use rxnu_storage::StorageError;

pub const NVME_VTD_DOMAIN_ID: u16 = 3;
pub const NVME_IOVA_BASE: u64 = 0x0000_0000_D020_0000;
pub const NVME_MSIX_VECTOR: u8 = 0x32;
/// Maximum scatter-gather pages transferred in a single NVMe command (`16 * 4 KiB = 64 KiB`).
pub const NVME_MAX_SG_PAGES: usize = 16;
pub const NVME_MAX_IO_BYTES: usize = NVME_MAX_SG_PAGES * 4096;

const NVME_PRP_LIST_IOVA: u64 = NVME_IOVA_BASE + 0x5000;
pub(crate) const NVME_DATA_IOVA_START: u64 = NVME_IOVA_BASE + 0x6000;

pub(crate) const NVME_REG_CAP: usize = 0x0000;
pub(crate) const NVME_REG_VS: usize = 0x0008;
pub(crate) const NVME_REG_CC: usize = 0x0014;
pub(crate) const NVME_REG_CSTS: usize = 0x001C;
pub(crate) const NVME_REG_AQA: usize = 0x0024;
pub(crate) const NVME_REG_ASQ: usize = 0x0028;
pub(crate) const NVME_REG_ACQ: usize = 0x0030;

pub(crate) const ADMIN_OPC_CREATE_IO_SQ: u8 = 0x01;
pub(crate) const ADMIN_OPC_CREATE_IO_CQ: u8 = 0x05;
pub(crate) const ADMIN_OPC_IDENTIFY: u8 = 0x06;

pub(crate) const NVM_OPC_FLUSH: u8 = 0x00;
pub(crate) const NVM_OPC_WRITE: u8 = 0x01;
pub(crate) const NVM_OPC_READ: u8 = 0x02;

pub(crate) const Q_DEPTH: u16 = 16;

pub(crate) struct NvmeQueueState {
    pub(crate) bar0: Revocable<IoMem>,
    pub(crate) db_stride: usize,
    pub(crate) _asq_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) asq_io: IoMem,
    pub(crate) _acq_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) acq_io: IoMem,
    pub(crate) _iosq_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) iosq_io: IoMem,
    pub(crate) _iocq_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) iocq_io: IoMem,
    pub(crate) _ident_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) _prp_list_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) prp_list_io: IoMem,
    pub(crate) _data_dmas: Vec<DmaCoherent<[u8; 4096]>>,
    pub(crate) data_ios: Vec<IoMem>,
    pub(crate) _vtd_domain: VtdDomain,
    pub(crate) admin_sq_tail: u16,
    pub(crate) admin_cq_head: u16,
    pub(crate) admin_cq_phase: u16,
    pub(crate) io_sq_tail: u16,
    pub(crate) io_cq_head: u16,
    pub(crate) io_cq_phase: u16,
    pub(crate) next_cid: u16,
}

impl NvmeQueueState {
    /// Builds `PRP1` and `PRP2` (direct second-page IOVA or `PRP List` IOVA) for `chunk_bytes`.
    pub(crate) fn build_prp_pointers(&mut self, chunk_bytes: usize) -> Result<(u64, u64, u8), StorageError> {
        let num_pages = (chunk_bytes + 4095) / 4096;
        if num_pages == 0 || num_pages > NVME_MAX_SG_PAGES {
            return Err(StorageError::UnalignedBuffer);
        }
        let prp1 = NVME_DATA_IOVA_START;
        if num_pages == 1 {
            Ok((prp1, 0, 0))
        } else if num_pages == 2 {
            Ok((prp1, NVME_DATA_IOVA_START + 0x1000, 1))
        } else {
            for idx in 1..num_pages {
                let page_iova = NVME_DATA_IOVA_START + (idx as u64) * 0x1000;
                self.prp_list_io
                    .write_u64((idx - 1) * 8, page_iova)
                    .map_err(|_| StorageError::IoError)?;
            }
            Ok((prp1, NVME_PRP_LIST_IOVA, 2))
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn submit_and_poll_io(
        &mut self,
        opcode: u8,
        nsid: u32,
        prp1: u64,
        prp2: u64,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
    ) -> Result<(), StorageError> {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        let sq_off = (self.io_sq_tail as usize) * 64;

        for z in (0..64).step_by(8) {
            self.iosq_io
                .write_u64(sq_off + z, 0)
                .map_err(|_| StorageError::IoError)?;
        }
        let cdw0: u32 = ((cid as u32) << 16) | (opcode as u32);
        self.iosq_io
            .write_u32(sq_off, cdw0)
            .map_err(|_| StorageError::IoError)?;
        self.iosq_io
            .write_u32(sq_off + 4, nsid)
            .map_err(|_| StorageError::IoError)?;
        self.iosq_io
            .write_u64(sq_off + 24, prp1)
            .map_err(|_| StorageError::IoError)?;
        self.iosq_io
            .write_u64(sq_off + 32, prp2)
            .map_err(|_| StorageError::IoError)?;
        self.iosq_io
            .write_u32(sq_off + 40, cdw10)
            .map_err(|_| StorageError::IoError)?;
        self.iosq_io
            .write_u32(sq_off + 44, cdw11)
            .map_err(|_| StorageError::IoError)?;
        self.iosq_io
            .write_u32(sq_off + 48, cdw12)
            .map_err(|_| StorageError::IoError)?;

        self.io_sq_tail = (self.io_sq_tail + 1) % Q_DEPTH;
        let sq1_db = 0x1000 + 2 * self.db_stride; // QID=1 SQ Tail Doorbell
        let cq1_db = 0x1000 + 3 * self.db_stride; // QID=1 CQ Head Doorbell
        {
            let mmio = self.bar0.try_access().ok_or(StorageError::IoError)?;
            mmio.write_u32(sq1_db, self.io_sq_tail as u32)
                .map_err(|_| StorageError::IoError)?;
        }

        let cq_off = (self.io_cq_head as usize) * 16;
        for _ in 0..500_000 {
            let status_cid = self
                .iocq_io
                .read_u32(cq_off + 12)
                .map_err(|_| StorageError::IoError)?;
            let status = (status_cid >> 16) as u16;
            if (status & 1) == self.io_cq_phase {
                self.io_cq_head += 1;
                if self.io_cq_head >= Q_DEPTH {
                    self.io_cq_head = 0;
                    self.io_cq_phase ^= 1;
                }
                let mmio = self.bar0.try_access().ok_or(StorageError::IoError)?;
                mmio.write_u32(cq1_db, self.io_cq_head as u32)
                    .map_err(|_| StorageError::IoError)?;
                if (status >> 1) != 0 {
                    return Err(StorageError::IoError);
                }
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(StorageError::IoError)
    }

    pub(crate) fn submit_and_poll_admin(
        &mut self,
        opcode: u8,
        nsid: u32,
        prp1: u64,
        cdw10: u32,
        cdw11: u32,
    ) -> Result<(), KernReturn> {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        let sq_off = (self.admin_sq_tail as usize) * 64;

        for z in (0..64).step_by(8) {
            self.asq_io
                .write_u64(sq_off + z, 0)
                .map_err(|_| KernReturn::Failure)?;
        }
        let cdw0: u32 = ((cid as u32) << 16) | (opcode as u32);
        self.asq_io
            .write_u32(sq_off, cdw0)
            .map_err(|_| KernReturn::Failure)?;
        self.asq_io
            .write_u32(sq_off + 4, nsid)
            .map_err(|_| KernReturn::Failure)?;
        self.asq_io
            .write_u64(sq_off + 24, prp1)
            .map_err(|_| KernReturn::Failure)?;
        self.asq_io
            .write_u32(sq_off + 40, cdw10)
            .map_err(|_| KernReturn::Failure)?;
        self.asq_io
            .write_u32(sq_off + 44, cdw11)
            .map_err(|_| KernReturn::Failure)?;

        self.admin_sq_tail = (self.admin_sq_tail + 1) % Q_DEPTH;
        let sq0_db = 0x1000;
        let cq0_db = 0x1000 + self.db_stride;
        {
            let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(sq0_db, self.admin_sq_tail as u32)
                .map_err(|_| KernReturn::Failure)?;
        }

        let cq_off = (self.admin_cq_head as usize) * 16;
        for _ in 0..500_000 {
            let status_cid = self
                .acq_io
                .read_u32(cq_off + 12)
                .map_err(|_| KernReturn::Failure)?;
            let status = (status_cid >> 16) as u16;
            if (status & 1) == self.admin_cq_phase {
                self.admin_cq_head += 1;
                if self.admin_cq_head >= Q_DEPTH {
                    self.admin_cq_head = 0;
                    self.admin_cq_phase ^= 1;
                }
                let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
                mmio.write_u32(cq0_db, self.admin_cq_head as u32)
                    .map_err(|_| KernReturn::Failure)?;
                if (status >> 1) != 0 {
                    return Err(KernReturn::Failure);
                }
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::Failure)
    }
}
