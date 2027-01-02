#![forbid(unsafe_code)]
#![no_std]

//! `drv-nvme` — 100% `#![forbid(unsafe_code)]` PCIe NVMe 1.4 Multi-Queue Storage Driver
//! (`Class 01:08:02`) with Admin & I/O Submission/Completion Queues, Multi-Page `PRP1`/`PRP2`
//! & 4KiB `PRP List` Scatter-Gather DMA (up to 64 KiB / 16 pages per single command),
//! Intel VT-d IOMMU (`DID=3`, non-identity `IOVA = 0xD020_0000`), and PCIe MSI-X (`Vector 0x32`)!

extern crate alloc;

pub mod queues;
pub use queues::*;

pub mod spec_consts;
pub use self::spec_consts::*;

use crate::queues::{
    NvmeAdminState, NvmeIoQueue, ADMIN_OPC_CREATE_IO_CQ, ADMIN_OPC_CREATE_IO_SQ,
    ADMIN_OPC_IDENTIFY, ADMIN_OPC_SET_FEATURES, NVME_IOQ0_IOVA_BASE, NVME_IOQ_IOVA_STRIDE,
    NVME_REG_ACQ, NVME_REG_AQA, NVME_REG_ASQ, NVME_REG_CAP, NVME_REG_CC, NVME_REG_CSTS,
    NVME_REG_INTMS, NVME_REG_VS, NVM_OPC_FLUSH, NVM_OPC_READ, NVM_OPC_WRITE, Q_DEPTH,
};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::smp_tlb::current_cpu_slot;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard};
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
    io_queue_spillovers: AtomicU64,
    _admin: IrqRwLock<NvmeAdminState>,
    io_queues: Vec<AlignedQueueSlot<NvmeIoQueue>>,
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

    pub fn io_queue_count(&self) -> usize {
        self.io_queues.len()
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

    /// Returns total number of I/O commands that spilled over to a sibling queue pair.
    pub fn io_queue_spillovers(&self) -> u64 {
        self.io_queue_spillovers.load(Ordering::Acquire)
    }

    /// Returns per-queue `(submits, spillovers)` counters across all hardware I/O queue pairs.
    pub fn io_queue_stats(&self) -> Vec<(u64, u64)> {
        self.io_queues.iter().map(|q| q.stats()).collect()
    }

    /// Returns the compile-time alignment (bytes) of each per-queue-pair lock slot.
    pub fn io_queue_lock_alignment(&self) -> usize {
        core::mem::align_of::<AlignedQueueSlot<NvmeIoQueue>>()
    }

    #[inline]
    fn acquire_io_queue(&self) -> IrqRwWriteGuard<'_, NvmeIoQueue> {
        let (_qidx, spilled, guard) = acquire_io_queue_slot(&self.io_queues, current_cpu_slot());
        if spilled {
            self.io_queue_spillovers.fetch_add(1, Ordering::Relaxed);
        }
        guard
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

        let mut q = self.acquire_io_queue();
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
                q.data_ios[page_idx]
                    .read_bytes(0, &mut dst[off + copied..off + copied + page_len])
                    .map_err(|_| StorageError::IoError)?;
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

        let mut q = self.acquire_io_queue();
        let mut off = 0usize;
        while off < src.len() {
            let chunk = (src.len() - off).min(NVME_MAX_IO_BYTES);
            let nlb = (chunk / SECTOR_SIZE) as u32;
            let cur_lba = lba + ((off / SECTOR_SIZE) as u64);

            let mut copied = 0usize;
            while copied < chunk {
                let page_idx = copied / 4096;
                let page_len = (chunk - copied).min(4096);
                q.data_ios[page_idx]
                    .write_bytes(0, &src[off + copied..off + copied + page_len])
                    .map_err(|_| StorageError::IoError)?;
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
        let mut q = self.acquire_io_queue();
        q.submit_and_poll_io(NVM_OPC_FLUSH, 1, 0, 0, 0, 0, 0)
    }
}

mod lib_p65;
pub use self::lib_p65::*;
