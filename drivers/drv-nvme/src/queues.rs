//! `drv-nvme` constants, register offsets, opcodes, and Multi-Queue Admin / Per-CPU I/O
//! Submission & Completion Queue + Multi-Page `PRP1`/`PRP2` / `PRP List` scatter-gather DMA engine.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicU64, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::smp_tlb::service_local_tlb_shootdown_poll;
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard, Revocable};
use rxnu_mach::KernReturn;
use rxnu_storage::StorageError;

pub const NVME_VTD_DOMAIN_ID: u16 = 3;
pub const NVME_IOVA_BASE: u64 = 0x0000_0000_D020_0000;
pub const NVME_MSIX_VECTOR: u8 = 0x32;
/// Maximum scatter-gather pages transferred in a single NVMe command (`16 * 4 KiB = 64 KiB`).
pub const NVME_MAX_SG_PAGES: usize = 16;
pub const NVME_MAX_IO_BYTES: usize = NVME_MAX_SG_PAGES * 4096;
/// Maximum hardware I/O Submission/Completion Queue pairs created (1 per vCPU up to 8).
pub const NVME_MAX_IO_QUEUES: usize = 8;

/// IOVA stride per I/O queue (`SQ` + `CQ` + `PRP List` + `16` data pages = `19` pages, padded to `32` = `128 KiB`).
pub(crate) const NVME_IOQ_IOVA_STRIDE: u64 = 32 * 0x1000;
pub(crate) const NVME_IOQ0_IOVA_BASE: u64 = NVME_IOVA_BASE + 0x4000;

pub(crate) const NVME_REG_CAP: usize = 0x0000;
pub(crate) const NVME_REG_VS: usize = 0x0008;
pub(crate) const NVME_REG_INTMS: usize = 0x000C;
pub(crate) const NVME_REG_CC: usize = 0x0014;
pub(crate) const NVME_REG_CSTS: usize = 0x001C;
pub(crate) const NVME_REG_AQA: usize = 0x0024;
pub(crate) const NVME_REG_ASQ: usize = 0x0028;
pub(crate) const NVME_REG_ACQ: usize = 0x0030;

pub(crate) const ADMIN_OPC_CREATE_IO_SQ: u8 = 0x01;
pub(crate) const ADMIN_OPC_CREATE_IO_CQ: u8 = 0x05;
pub(crate) const ADMIN_OPC_IDENTIFY: u8 = 0x06;
pub(crate) const ADMIN_OPC_SET_FEATURES: u8 = 0x09;

pub(crate) const NVM_OPC_FLUSH: u8 = 0x00;
pub(crate) const NVM_OPC_WRITE: u8 = 0x01;
pub(crate) const NVM_OPC_READ: u8 = 0x02;

pub(crate) const Q_DEPTH: u16 = 32;

/// Controller-wide Admin Queue + VT-d Domain owner (kept alive for the lifetime of `NvmeController`).
pub(crate) struct NvmeAdminState {
    pub(crate) bar0: Arc<Revocable<IoMem>>,
    pub(crate) db_stride: usize,
    pub(crate) _asq_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) asq_io: IoMem,
    pub(crate) _acq_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) acq_io: IoMem,
    pub(crate) _ident_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) _vtd_domain: VtdDomain,
    pub(crate) admin_sq_tail: u16,
    pub(crate) admin_cq_head: u16,
    pub(crate) admin_cq_phase: u16,
    pub(crate) next_cid: u16,
}

/// Independent hardware NVMe I/O Submission + Completion Queue pair (`QID = 1..=NVME_MAX_IO_QUEUES`)
/// with its own `IrqRwLock`, `PRP List`, and `64 KiB` scatter-gather DMA pages so all vCPUs submit
/// concurrent NVMe reads/writes with ZERO cross-CPU lock contention!
pub(crate) struct NvmeIoQueue {
    pub(crate) bar0: Arc<Revocable<IoMem>>,
    pub(crate) sq_db: usize,
    pub(crate) cq_db: usize,
    pub(crate) _iosq_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) iosq_io: IoMem,
    pub(crate) _iocq_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) iocq_io: IoMem,
    pub(crate) _prp_list_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) prp_list_io: IoMem,
    pub(crate) prp_list_dev_addr: u64,
    pub(crate) _data_dmas: Vec<DmaCoherent<[u8; 4096]>>,
    pub(crate) data_ios: Vec<IoMem>,
    pub(crate) data_dev_addrs: Vec<u64>,
    pub(crate) io_sq_tail: u16,
    pub(crate) io_cq_head: u16,
    pub(crate) io_cq_phase: u16,
    pub(crate) next_cid: u16,
}

impl NvmeIoQueue {
    /// Builds `PRP1` and `PRP2` (direct second-page address or `PRP List` address) for `chunk_bytes`.
    pub(crate) fn build_prp_pointers(
        &mut self,
        chunk_bytes: usize,
    ) -> Result<(u64, u64, u8), StorageError> {
        let num_pages = (chunk_bytes + 4095) / 4096;
        if num_pages == 0 || num_pages > NVME_MAX_SG_PAGES {
            return Err(StorageError::UnalignedBuffer);
        }
        let prp1 = self.data_dev_addrs[0];
        if num_pages == 1 {
            Ok((prp1, 0, 0))
        } else if num_pages == 2 {
            Ok((prp1, self.data_dev_addrs[1], 1))
        } else {
            let mut prp_buf = [0u8; (NVME_MAX_SG_PAGES - 1) * 8];
            for idx in 1..num_pages {
                let off = (idx - 1) * 8;
                prp_buf[off..off + 8]
                    .copy_from_slice(&self.data_dev_addrs[idx].to_le_bytes());
            }
            let prp_bytes = (num_pages - 1) * 8;
            self.prp_list_io
                .write_bytes(0, &prp_buf[..prp_bytes])
                .map_err(|_| StorageError::IoError)?;
            Ok((prp1, self.prp_list_dev_addr, 2))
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

        let mut sqe = [0u8; 64];
        let cdw0: u32 = ((cid as u32) << 16) | (opcode as u32);
        sqe[0..4].copy_from_slice(&cdw0.to_le_bytes());
        sqe[4..8].copy_from_slice(&nsid.to_le_bytes());
        sqe[24..32].copy_from_slice(&prp1.to_le_bytes());
        sqe[32..40].copy_from_slice(&prp2.to_le_bytes());
        sqe[40..44].copy_from_slice(&cdw10.to_le_bytes());
        sqe[44..48].copy_from_slice(&cdw11.to_le_bytes());
        sqe[48..52].copy_from_slice(&cdw12.to_le_bytes());
        self.iosq_io
            .write_bytes(sq_off, &sqe)
            .map_err(|_| StorageError::IoError)?;

        self.io_sq_tail = (self.io_sq_tail + 1) % Q_DEPTH;
        {
            let mmio = self.bar0.try_access().ok_or(StorageError::IoError)?;
            mmio.write_u32(self.sq_db, self.io_sq_tail as u32)
                .map_err(|_| StorageError::IoError)?;
        }

        // Poll guest RAM Completion Queue (ZERO MMIO VMEXITs while waiting!) and service peer
        // TLB shootdowns periodically so multi-vCPU page faults never stall on an I/O-waiting core.
        // Use a real 5-second wall-clock deadline (with a high spin cap fallback before timer init)
        // so fast host CPUs never spuriously time out during a momentary qcow2 host I/O stall.
        let cq_off = (self.io_cq_head as usize) * 16;
        let t0_ns = rxnu_hal::time::monotonic_ns();
        const IO_TIMEOUT_NS: u64 = 5_000_000_000;
        let mut poll_iter: u32 = 0;
        loop {
            let status_cid = self
                .iocq_io
                .read_u32(cq_off + 12)
                .map_err(|_| StorageError::IoError)?;
            let status = (status_cid >> 16) as u16;
            let cqe_cid = (status_cid & 0xFFFF) as u16;
            if (status & 1) == self.io_cq_phase {
                fence(Ordering::Acquire);
                self.io_cq_head += 1;
                if self.io_cq_head >= Q_DEPTH {
                    self.io_cq_head = 0;
                    self.io_cq_phase ^= 1;
                }
                let mmio = self.bar0.try_access().ok_or(StorageError::IoError)?;
                mmio.write_u32(self.cq_db, self.io_cq_head as u32)
                    .map_err(|_| StorageError::IoError)?;
                if (status >> 1) != 0 || cqe_cid != cid {
                    return Err(StorageError::IoError);
                }
                return Ok(());
            }
            if (poll_iter & 63) == 0 {
                let _ = service_local_tlb_shootdown_poll();
            }
            if (poll_iter & 1023) == 1023 {
                let now_ns = rxnu_hal::time::monotonic_ns();
                if now_ns > t0_ns {
                    if now_ns.saturating_sub(t0_ns) >= IO_TIMEOUT_NS {
                        return Err(StorageError::IoError);
                    }
                } else if poll_iter >= 200_000_000 {
                    return Err(StorageError::IoError);
                }
            }
            poll_iter = poll_iter.wrapping_add(1);
            core::hint::spin_loop();
        }
    }
}

impl NvmeAdminState {
    /// Submits an Admin command and returns CQE `DW0` on success.
    pub(crate) fn submit_and_poll_admin(
        &mut self,
        opcode: u8,
        nsid: u32,
        prp1: u64,
        cdw10: u32,
        cdw11: u32,
    ) -> Result<u32, KernReturn> {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        let sq_off = (self.admin_sq_tail as usize) * 64;

        let mut sqe = [0u8; 64];
        let cdw0: u32 = ((cid as u32) << 16) | (opcode as u32);
        sqe[0..4].copy_from_slice(&cdw0.to_le_bytes());
        sqe[4..8].copy_from_slice(&nsid.to_le_bytes());
        sqe[24..32].copy_from_slice(&prp1.to_le_bytes());
        sqe[40..44].copy_from_slice(&cdw10.to_le_bytes());
        sqe[44..48].copy_from_slice(&cdw11.to_le_bytes());
        self.asq_io
            .write_bytes(sq_off, &sqe)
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
        for poll_iter in 0..2_000_000u32 {
            let status_cid = self
                .acq_io
                .read_u32(cq_off + 12)
                .map_err(|_| KernReturn::Failure)?;
            let status = (status_cid >> 16) as u16;
            let cqe_cid = (status_cid & 0xFFFF) as u16;
            if (status & 1) == self.admin_cq_phase {
                fence(Ordering::Acquire);
                let cqe_dw0 = self
                    .acq_io
                    .read_u32(cq_off)
                    .map_err(|_| KernReturn::Failure)?;
                self.admin_cq_head += 1;
                if self.admin_cq_head >= Q_DEPTH {
                    self.admin_cq_head = 0;
                    self.admin_cq_phase ^= 1;
                }
                let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
                mmio.write_u32(cq0_db, self.admin_cq_head as u32)
                    .map_err(|_| KernReturn::Failure)?;
                if (status >> 1) != 0 || cqe_cid != cid {
                    return Err(KernReturn::Failure);
                }
                return Ok(cqe_dw0);
            }
            if (poll_iter & 63) == 0 {
                let _ = service_local_tlb_shootdown_poll();
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::Failure)
    }
}

/// 64-byte cache-line-aligned per-queue lock slot preventing false sharing between
/// adjacent NVMe hardware I/O Submission/Completion Queue pairs.
#[repr(align(64))]
pub struct AlignedQueueSlot<T> {
    lock: IrqRwLock<T>,
    submits: AtomicU64,
    spillovers: AtomicU64,
}

impl<T> AlignedQueueSlot<T> {
    pub fn new(inner: T) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            submits: AtomicU64::new(0),
            spillovers: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn try_write(&self) -> Option<IrqRwWriteGuard<'_, T>> {
        self.lock.try_write()
    }

    #[inline]
    pub fn write(&self) -> IrqRwWriteGuard<'_, T> {
        self.lock.write()
    }

    #[inline]
    pub fn try_read(&self) -> Option<IrqRwReadGuard<'_, T>> {
        self.lock.try_read()
    }

    #[inline]
    pub fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.lock.read()
    }

    /// Source-compatible alias for `try_write()` so existing callers stay unchanged.
    #[inline]
    pub fn try_lock(&self) -> Option<IrqRwWriteGuard<'_, T>> {
        self.lock.try_write()
    }

    /// Source-compatible alias for `write()` so existing callers stay unchanged.
    #[inline]
    pub fn lock(&self) -> IrqRwWriteGuard<'_, T> {
        self.lock.write()
    }

    #[inline]
    pub fn record_submit(&self, is_spillover: bool) {
        self.submits.fetch_add(1, Ordering::Relaxed);
        if is_spillover {
            self.spillovers.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.submits.load(Ordering::Acquire),
            self.spillovers.load(Ordering::Acquire),
        )
    }
}

/// Selects the per-CPU primary I/O queue slot and probes sibling slots via `try_write`
/// when contended before blocking on the primary slot via `write`.
///
/// Returns `(selected_queue_index, is_spillover, guard)`.
#[inline]
pub fn acquire_io_queue_slot<T>(
    queues: &[AlignedQueueSlot<T>],
    preferred_cpu: usize,
) -> (usize, bool, IrqRwWriteGuard<'_, T>) {
    let n = queues.len();
    debug_assert!(n > 0);
    let primary = preferred_cpu % n;
    if let Some(guard) = queues[primary].try_write() {
        queues[primary].record_submit(false);
        return (primary, false, guard);
    }
    if n > 1 {
        for off in 1..n {
            let idx = (primary + off) % n;
            if let Some(guard) = queues[idx].try_write() {
                queues[idx].record_submit(true);
                return (idx, true, guard);
            }
        }
    }
    let guard = queues[primary].write();
    queues[primary].record_submit(false);
    (primary, false, guard)
}
