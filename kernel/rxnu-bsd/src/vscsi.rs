#![forbid(unsafe_code)]

//! Stage M89 (`v16.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/vscsi0` VirtIO-SCSI Subsystem,
//! Hardware PCIe `VirtioScsiController` CDB Bridge Hook, Sparse `IrqRwLock<BTreeMap<u32, [u8; 512]>>`
//! 2048-Sector (`1 MiB`) Target 0 LUN 0 SPC-4 / SBC-3 Deterministic Emulator (`TEST_UNIT_READY`,
//! `INQUIRY`, `READ_CAPACITY_10`, `READ_10`, `WRITE_10`), and Lock-Free `SeqLock` Telemetry
//! (`sysctl [1, 170]`).
//!
//! Wave 11 Track 5: upgraded all `IrqSpinLock` instances to `IrqRwLock` with `Drop`-synced
//! atomic fast-path counters (`active_targets`, `pending_events`, hook `present` flag).

#[path = "vscsi_p64.rs"]
mod vscsi_p64;
pub use vscsi_p64::*;

use alloc::collections::BTreeMap;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::vscsi_consts::*;

pub(super) struct SyncedVscsiHookSlot {
    present: AtomicBool,
    slot: IrqRwLock<Option<HwVscsiExecCdbFn>>,
}

struct SyncedVscsiHookWriteGuard<'a> {
    present: &'a AtomicBool,
    guard: IrqRwWriteGuard<'a, Option<HwVscsiExecCdbFn>>,
}

impl Drop for SyncedVscsiHookWriteGuard<'_> {
    fn drop(&mut self) {
        self.present.store(self.guard.is_some(), Ordering::Release);
    }
}

impl SyncedVscsiHookSlot {
    const fn new() -> Self {
        Self {
            present: AtomicBool::new(false),
            slot: IrqRwLock::new(None),
        }
    }

    #[inline]
    pub(super) fn is_some(&self) -> bool {
        self.present.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn get(&self) -> Option<HwVscsiExecCdbFn> {
        if !self.present.load(Ordering::Acquire) {
            return None;
        }
        *self.slot.read()
    }

    #[inline]
    pub(super) fn set(&self, val: Option<HwVscsiExecCdbFn>) {
        let mut g = SyncedVscsiHookWriteGuard {
            present: &self.present,
            guard: self.slot.write(),
        };
        *g.guard = val;
    }
}

pub(super) static GLOBAL_HW_VSCSI_HOOK: SyncedVscsiHookSlot = SyncedVscsiHookSlot::new();

/// Global static `/dev/vscsi0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_VIRTIO_SCSI: VirtioScsiSubsystem = VirtioScsiSubsystem::new();

pub(super) struct VscsiInner {
    pub(super) ramdisk: BTreeMap<u32, [u8; VSCSI_SECTOR_SIZE]>,
    pub(super) hw_attached: bool,
    pub(super) max_target: u16,
    pub(super) max_lun: u16,
    pub(super) total_blocks: u64,
    pub(super) snap: VscsiTelemetrySnapshot,
}

impl VscsiInner {
    const fn new() -> Self {
        Self {
            ramdisk: BTreeMap::new(),
            hw_attached: false,
            max_target: DEFAULT_VSCSI_MAX_TARGET,
            max_lun: DEFAULT_VSCSI_MAX_LUN,
            total_blocks: VSCSI_RAMDISK_BLOCKS as u64,
            snap: VscsiTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    pub(super) fn sync_snapshot(&mut self, hw_hook_present: bool) -> VscsiTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

pub(super) struct VscsiWriteGuard<'a> {
    active_targets: &'a AtomicUsize,
    pending_events: &'a AtomicUsize,
    guard: IrqRwWriteGuard<'a, VscsiInner>,
}

impl Deref for VscsiWriteGuard<'_> {
    type Target = VscsiInner;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for VscsiWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for VscsiWriteGuard<'_> {
    fn drop(&mut self) {
        self.active_targets
            .store(self.guard.max_target as usize, Ordering::Release);
        self.pending_events
            .store(self.guard.ramdisk.len(), Ordering::Release);
    }
}

pub struct VirtioScsiSubsystem {
    pub(super) telemetry_seqlock: SeqLock<VscsiTelemetrySnapshot>,
    active_targets: AtomicUsize,
    pending_events: AtomicUsize,
    pub(super) inner: IrqRwLock<VscsiInner>,
}

impl Default for VirtioScsiSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioScsiSubsystem {
    /// Const-constructible `/dev/vscsi0` subsystem with zero upfront RAM allocation (`BTreeMap::new()`).
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(VscsiTelemetrySnapshot::initial()),
            active_targets: AtomicUsize::new(DEFAULT_VSCSI_MAX_TARGET as usize),
            pending_events: AtomicUsize::new(0),
            inner: IrqRwLock::new(VscsiInner::new()),
        }
    }

    #[inline]
    pub(super) fn write_inner(&self) -> VscsiWriteGuard<'_> {
        VscsiWriteGuard {
            active_targets: &self.active_targets,
            pending_events: &self.pending_events,
            guard: self.inner.write(),
        }
    }

    /// Marks PCIe `VirtioScsiController` attachment state and HBA `(max_target, max_lun)` limits.
    pub fn set_hw_attached(&self, attached: bool, max_target: u16, max_lun: u16) {
        let hw_hook = has_hw_vscsi_pci();
        let mut g = self.write_inner();
        g.hw_attached = attached;
        g.max_target = if !attached && max_target == 0 {
            DEFAULT_VSCSI_MAX_TARGET
        } else {
            max_target
        };
        g.max_lun = if !attached && max_lun == 0 {
            DEFAULT_VSCSI_MAX_LUN
        } else {
            max_lun
        };
        let snap = g.sync_snapshot(hw_hook);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `VirtioScsiController` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.inner.read().hw_attached || has_hw_vscsi_pci()
    }

    /// Number of active SCSI targets configured on the HBA (zero-lock atomic fast-path).
    #[inline]
    pub fn active_targets(&self) -> usize {
        self.active_targets.load(Ordering::Acquire)
    }

    /// Number of non-zero 512-byte sectors currently materialized in the sparse LUN 0 backing store
    /// (zero-lock atomic fast-path).
    #[inline]
    pub fn allocated_ramdisk_sectors(&self) -> usize {
        self.pending_events.load(Ordering::Acquire)
    }

    /// Builds the 24-byte `VscsiInfoWire` descriptor for `VSCSI_IOC_GET_INFO` (`0x4018_5301`).
    pub fn info_wire(&self) -> VscsiInfoWire {
        let hw_hook = has_hw_vscsi_pci();
        let g = self.inner.read();
        let hw_online = u32::from(g.hw_attached || hw_hook);
        VscsiInfoWire::new(
            hw_online,
            VIRTIO_SCSI_VTD_DOMAIN,
            g.max_target,
            g.max_lun,
            VSCSI_SECTOR_BYTES,
            g.total_blocks,
        )
    }

    /// Encodes the 24-byte `VscsiInfoWire` payload for `VSCSI_IOC_GET_INFO`.
    #[inline]
    pub fn encode_info_wire(&self) -> [u8; VSCSI_INFO_WIRE_LEN] {
        self.info_wire().encode()
    }

    /// Reads the 24-byte `VscsiInfoWire` snapshot when `/dev/vscsi0` is read via `SYS_READ`.
    pub fn read_bytes(&self, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let wire = self.encode_info_wire();
        let take = dst.len().min(wire.len());
        dst[..take].copy_from_slice(&wire[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (VSCSI_INFO_WIRE_LEN, true)
    }

    /// Executes a `VscsiExecCdbWire` SCSI command against live PCIe `virtio-scsi-pci` Target 0
    /// (when attached and responding with `response_code == 0 && scsi_status == 0`), falling back
    /// seamlessly to the built-in deterministic 2048-sector sparse Target 0 LUN 0 SPC-4 / SBC-3 target.
    pub fn execute_cdb_wire(&self, req: &mut VscsiExecCdbWire) -> BsdResult<()> {
        let cdb_len = req.cdb_len as usize;
        let data_len = req.data_len as usize;
        if !(VSCSI_MIN_CDB_LEN..=VSCSI_MAX_CDB_LEN).contains(&cdb_len)
            || data_len > VSCSI_MAX_DATA_LEN
            || req.direction > VSCSI_DIR_OUT
        {
            return Err(Errno::Einval);
        }

        let opcode = req.cdb[0];
        if matches!(opcode, SCSI_OP_READ_10 | SCSI_OP_WRITE_10) && cdb_len < 10 {
            return Err(Errno::Einval);
        }

        req.scsi_status = SCSI_STATUS_GOOD;
        req.response_code = VIRTIO_SCSI_S_OK;
        req.sense_prefix = [0u8; VSCSI_SENSE_PREFIX_LEN];

        let hw_hook = GLOBAL_HW_VSCSI_HOOK.get();
        let hw_hook_present = hw_hook.is_some();
        let try_hw = req.lun == 0 && hw_hook_present;

        if try_hw {
            if let Some(exec_fn) = hw_hook {
                let cdb_slice = &req.cdb[..cdb_len];
                let data_out: &[u8] = if req.direction == VSCSI_DIR_OUT {
                    &req.data[..data_len]
                } else {
                    &[]
                };
                let max_data_in = if req.direction == VSCSI_DIR_IN {
                    data_len
                } else {
                    0
                };
                if let Some((hw_status, hw_resp, hw_sense, hw_data)) =
                    exec_fn(0, req.lun, cdb_slice, data_out, max_data_in)
                {
                    if hw_resp == VIRTIO_SCSI_S_OK && hw_status == SCSI_STATUS_GOOD {
                        req.scsi_status = SCSI_STATUS_GOOD;
                        req.response_code = VIRTIO_SCSI_S_OK;
                        req.sense_prefix = hw_sense;
                        let mut xfer_bytes = 0u64;
                        if req.direction == VSCSI_DIR_IN {
                            req.data.fill(0);
                            let copy_len = hw_data.len().min(data_len).min(VSCSI_MAX_DATA_LEN);
                            req.data[..copy_len].copy_from_slice(&hw_data[..copy_len]);
                            xfer_bytes = copy_len as u64;
                        } else if req.direction == VSCSI_DIR_OUT {
                            xfer_bytes = data_len as u64;
                        }
                        let mut g = self.write_inner();
                        if opcode == SCSI_OP_READ_CAPACITY_10 && hw_data.len() >= 8 {
                            let last_lba = u32::from_be_bytes([
                                hw_data[0], hw_data[1], hw_data[2], hw_data[3],
                            ]);
                            let blk_len = u32::from_be_bytes([
                                hw_data[4], hw_data[5], hw_data[6], hw_data[7],
                            ]);
                            let blocks = (last_lba as u64).saturating_add(1);
                            if blk_len == VSCSI_SECTOR_BYTES
                                && blocks >= (VSCSI_RAMDISK_BLOCKS as u64)
                            {
                                g.total_blocks = blocks;
                            }
                        }
                        self.record_telemetry_locked(&mut g, hw_hook_present, opcode, xfer_bytes);
                        return Ok(());
                    }
                }
            }
        }

        self.emulate_builtin_target(req, hw_hook_present)
    }

    pub(super) fn record_telemetry_locked(
        &self,
        g: &mut VscsiInner,
        hw_hook_present: bool,
        opcode: u8,
        xfer_bytes: u64,
    ) {
        g.snap.cdb_ops = g.snap.cdb_ops.saturating_add(1);
        if opcode == SCSI_OP_INQUIRY {
            g.snap.inquiry_ops = g.snap.inquiry_ops.saturating_add(1);
        } else if opcode == SCSI_OP_READ_10 && xfer_bytes > 0 {
            g.snap.read_blocks = g.snap.read_blocks.saturating_add(1);
        } else if opcode == SCSI_OP_WRITE_10 && xfer_bytes > 0 {
            g.snap.write_blocks = g.snap.write_blocks.saturating_add(1);
        }
        g.snap.bytes_xfer = g.snap.bytes_xfer.saturating_add(xfer_bytes);
        let snap = g.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }
}
