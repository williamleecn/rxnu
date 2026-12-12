#![forbid(unsafe_code)]

//! Stage M89 (`v16.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/vscsi0` VirtIO-SCSI Subsystem,
//! Hardware PCIe `VirtioScsiController` CDB Bridge Hook, Sparse `IrqSpinLock<BTreeMap<u32, [u8; 512]>>`
//! 2048-Sector (`1 MiB`) Target 0 LUN 0 SPC-4 / SBC-3 Deterministic Emulator (`TEST_UNIT_READY`,
//! `INQUIRY`, `READ_CAPACITY_10`, `READ_10`, `WRITE_10`), and Lock-Free `SeqLock` Telemetry
//! (`sysctl [1, 170]`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
pub use crate::vscsi_consts::*;

/// Hardware CDB execution bridge hook:
/// `fn(target, lun, cdb, data_out, max_data_in) -> Option<(scsi_status, response_code, sense_prefix, data_in)>`.
pub type HwVscsiExecCdbFn = fn(u8, u16, &[u8], &[u8], usize) -> Option<(u8, u8, [u8; 16], Vec<u8>)>;

static GLOBAL_HW_VSCSI_HOOK: IrqSpinLock<Option<HwVscsiExecCdbFn>> = IrqSpinLock::new(None);

/// Global static `/dev/vscsi0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_VIRTIO_SCSI: VirtioScsiSubsystem = VirtioScsiSubsystem::new();

/// Registers the live PCIe `1af4:1048` / `1af4:1004` `VirtioScsiController` CDB execution bridge hook.
pub fn register_hw_vscsi_hook(hook: Option<HwVscsiExecCdbFn>) {
    *GLOBAL_HW_VSCSI_HOOK.lock() = hook;
}

/// Returns `true` when a live PCIe `VirtioScsiController` CDB bridge hook is registered.
#[inline]
pub fn has_hw_vscsi_pci() -> bool {
    GLOBAL_HW_VSCSI_HOOK.lock().is_some()
}

struct VscsiInner {
    ramdisk: BTreeMap<u32, [u8; VSCSI_SECTOR_SIZE]>,
    hw_attached: bool,
    max_target: u16,
    max_lun: u16,
    total_blocks: u64,
    snap: VscsiTelemetrySnapshot,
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
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> VscsiTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

pub struct VirtioScsiSubsystem {
    telemetry_seqlock: SeqLock<VscsiTelemetrySnapshot>,
    inner: IrqSpinLock<VscsiInner>,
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
            inner: IrqSpinLock::new(VscsiInner::new()),
        }
    }

    /// Marks PCIe `VirtioScsiController` attachment state and HBA `(max_target, max_lun)` limits.
    pub fn set_hw_attached(&self, attached: bool, max_target: u16, max_lun: u16) {
        let hw_hook = has_hw_vscsi_pci();
        let mut g = self.inner.lock();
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
        self.inner.lock().hw_attached || has_hw_vscsi_pci()
    }

    /// Number of non-zero 512-byte sectors currently materialized in the sparse LUN 0 backing store.
    #[inline]
    pub fn allocated_ramdisk_sectors(&self) -> usize {
        self.inner.lock().ramdisk.len()
    }

    /// Builds the 24-byte `VscsiInfoWire` descriptor for `VSCSI_IOC_GET_INFO` (`0x4018_5301`).
    pub fn info_wire(&self) -> VscsiInfoWire {
        let hw_hook = has_hw_vscsi_pci();
        let g = self.inner.lock();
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

        let hw_hook = *GLOBAL_HW_VSCSI_HOOK.lock();
        let hw_hook_present = hw_hook.is_some();
        let try_hw = req.lun == 0 && (self.inner.lock().hw_attached || hw_hook_present);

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
                        let mut g = self.inner.lock();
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

    fn record_telemetry_locked(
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

    fn emulate_builtin_target(
        &self,
        req: &mut VscsiExecCdbWire,
        hw_hook_present: bool,
    ) -> BsdResult<()> {
        let data_len = req.data_len as usize;
        let opcode = req.cdb[0];

        if req.lun != 0 {
            req.response_code = VIRTIO_SCSI_S_OK;
            req.scsi_status = SCSI_STATUS_CHECK_CONDITION;
            req.sense_prefix = build_illegal_request_sense(SCSI_ASC_LOGICAL_UNIT_NOT_SUPPORTED);
            let mut g = self.inner.lock();
            self.record_telemetry_locked(&mut g, hw_hook_present, opcode, 0);
            return Ok(());
        }

        match opcode {
            SCSI_OP_TEST_UNIT_READY => {
                req.response_code = VIRTIO_SCSI_S_OK;
                req.scsi_status = SCSI_STATUS_GOOD;
                let mut g = self.inner.lock();
                self.record_telemetry_locked(&mut g, hw_hook_present, opcode, 0);
                Ok(())
            }
            SCSI_OP_INQUIRY => {
                let cdb_alloc = u16::from_be_bytes([req.cdb[3], req.cdb[4]]) as usize;
                let max_out = if cdb_alloc == 0 {
                    data_len
                } else {
                    data_len.min(cdb_alloc)
                };
                let std_inq = build_spc4_inquiry_response();
                let copy_len = if req.direction == VSCSI_DIR_NONE {
                    0
                } else {
                    std_inq.len().min(max_out)
                };
                req.data.fill(0);
                req.data[..copy_len].copy_from_slice(&std_inq[..copy_len]);
                req.response_code = VIRTIO_SCSI_S_OK;
                req.scsi_status = SCSI_STATUS_GOOD;
                let mut g = self.inner.lock();
                self.record_telemetry_locked(&mut g, hw_hook_present, opcode, copy_len as u64);
                Ok(())
            }
            SCSI_OP_READ_CAPACITY_10 => {
                let mut cap = [0u8; SCSI_READ_CAPACITY_10_LEN];
                cap[0..4].copy_from_slice(&(VSCSI_RAMDISK_BLOCKS - 1).to_be_bytes());
                cap[4..8].copy_from_slice(&VSCSI_SECTOR_BYTES.to_be_bytes());
                let copy_len = if req.direction == VSCSI_DIR_NONE {
                    0
                } else {
                    cap.len().min(data_len)
                };
                req.data.fill(0);
                req.data[..copy_len].copy_from_slice(&cap[..copy_len]);
                req.response_code = VIRTIO_SCSI_S_OK;
                req.scsi_status = SCSI_STATUS_GOOD;
                let mut g = self.inner.lock();
                self.record_telemetry_locked(&mut g, hw_hook_present, opcode, copy_len as u64);
                Ok(())
            }
            SCSI_OP_WRITE_10 => {
                let lba = u32::from_be_bytes([req.cdb[2], req.cdb[3], req.cdb[4], req.cdb[5]]);
                let xfer_blocks = u16::from_be_bytes([req.cdb[7], req.cdb[8]]);
                if lba >= VSCSI_RAMDISK_BLOCKS || xfer_blocks > 1 {
                    req.response_code = VIRTIO_SCSI_S_OK;
                    req.scsi_status = SCSI_STATUS_CHECK_CONDITION;
                    req.sense_prefix = build_illegal_request_sense(SCSI_ASC_LBA_OUT_OF_RANGE);
                    let mut g = self.inner.lock();
                    self.record_telemetry_locked(&mut g, hw_hook_present, opcode, 0);
                    return Ok(());
                }
                if data_len < VSCSI_SECTOR_SIZE {
                    return Err(Errno::Einval);
                }
                let mut g = self.inner.lock();
                if req.data.iter().all(|&b| b == 0) {
                    g.ramdisk.remove(&lba);
                } else {
                    g.ramdisk.insert(lba, req.data);
                }
                req.response_code = VIRTIO_SCSI_S_OK;
                req.scsi_status = SCSI_STATUS_GOOD;
                self.record_telemetry_locked(
                    &mut g,
                    hw_hook_present,
                    opcode,
                    VSCSI_SECTOR_SIZE as u64,
                );
                Ok(())
            }
            SCSI_OP_READ_10 => {
                let lba = u32::from_be_bytes([req.cdb[2], req.cdb[3], req.cdb[4], req.cdb[5]]);
                let xfer_blocks = u16::from_be_bytes([req.cdb[7], req.cdb[8]]);
                if lba >= VSCSI_RAMDISK_BLOCKS || xfer_blocks > 1 {
                    req.response_code = VIRTIO_SCSI_S_OK;
                    req.scsi_status = SCSI_STATUS_CHECK_CONDITION;
                    req.sense_prefix = build_illegal_request_sense(SCSI_ASC_LBA_OUT_OF_RANGE);
                    let mut g = self.inner.lock();
                    self.record_telemetry_locked(&mut g, hw_hook_present, opcode, 0);
                    return Ok(());
                }
                if data_len < VSCSI_SECTOR_SIZE {
                    return Err(Errno::Einval);
                }
                let mut g = self.inner.lock();
                if let Some(sector) = g.ramdisk.get(&lba) {
                    req.data = *sector;
                } else {
                    req.data.fill(0);
                }
                req.response_code = VIRTIO_SCSI_S_OK;
                req.scsi_status = SCSI_STATUS_GOOD;
                self.record_telemetry_locked(
                    &mut g,
                    hw_hook_present,
                    opcode,
                    VSCSI_SECTOR_SIZE as u64,
                );
                Ok(())
            }
            _ => {
                req.response_code = VIRTIO_SCSI_S_OK;
                req.scsi_status = SCSI_STATUS_CHECK_CONDITION;
                req.sense_prefix = build_illegal_request_sense(SCSI_ASC_INVALID_COMMAND_OPCODE);
                let mut g = self.inner.lock();
                self.record_telemetry_locked(&mut g, hw_hook_present, opcode, 0);
                Ok(())
            }
        }
    }

    /// Handles Darwin character device `ioctl` commands on `/dev/vscsi0`:
    /// - `VSCSI_IOC_GET_INFO` (`0x4018_5301`)
    /// - `VSCSI_IOC_EXEC_CDB` (`0xC228_5302`, requires `euid == 0` for `WRITE_10` -> `Errno::Eperm`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            VSCSI_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.encode_info_wire();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            VSCSI_IOC_EXEC_CDB => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VSCSI_EXEC_CDB_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = VscsiExecCdbWire::decode(&raw).ok_or(Errno::Einval)?;
                if req.cdb[0] == SCSI_OP_WRITE_10 && proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                self.execute_cdb_wire(&mut req)?;
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Alias matching `VirtioBalloonSubsystem::ioctl_dev_vballoon0(cmd, arg_va, proc)` argument ordering.
    #[inline]
    pub fn ioctl_dev_vscsi0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> VscsiTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    /// Lock-free `SeqLock` sequence counter read.
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Lock-free `SeqLock`-backed telemetry summary for `sysctl [1, 170]` (`kern.virtio_scsi_summary`).
    pub fn telemetry_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_vscsi_pci();
        snap.format_sysctl_summary(hw_pci, seq)
    }
}
