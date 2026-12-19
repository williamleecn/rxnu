#![forbid(unsafe_code)]

//! Stage M89 (`v16.4.0` / `M320`) — Hardware PCIe `VirtioScsiController` CDB Bridge Hook,
//! Built-In Target 0 LUN 0 SPC-4 / SBC-3 Deterministic Emulator, `/dev/vscsi0` `ioctl`
//! Handler, & Lock-Free `SeqLock` Telemetry (`sysctl [1, 170]`).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{GLOBAL_HW_VSCSI_HOOK, VirtioScsiSubsystem};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vscsi_consts::*;

/// Hardware CDB execution bridge hook:
/// `fn(target, lun, cdb, data_out, max_data_in) -> Option<(scsi_status, response_code, sense_prefix, data_in)>`.
pub type HwVscsiExecCdbFn = fn(u8, u16, &[u8], &[u8], usize) -> Option<(u8, u8, [u8; 16], Vec<u8>)>;

/// Registers the live PCIe `1af4:1048` / `1af4:1004` `VirtioScsiController` CDB execution bridge hook.
pub fn register_hw_vscsi_hook(hook: Option<HwVscsiExecCdbFn>) {
    *GLOBAL_HW_VSCSI_HOOK.lock() = hook;
}

/// Returns `true` when a live PCIe `VirtioScsiController` CDB bridge hook is registered.
#[inline]
pub fn has_hw_vscsi_pci() -> bool {
    GLOBAL_HW_VSCSI_HOOK.lock().is_some()
}

impl VirtioScsiSubsystem {
    pub(super) fn emulate_builtin_target(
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
