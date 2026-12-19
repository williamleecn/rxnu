#![forbid(unsafe_code)]
#![no_std]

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

mod lib_p65;
pub use self::lib_p65::*;
