#![forbid(unsafe_code)]

//! `/dev/cxl0` character-device `ioctl` handlers, human-readable status `read_at`,
//! and `SeqLock` `sysctl [1, 255]` telemetry accessors for `PciCxlType3Subsystem`.

use super::*;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use crate::proc::BsdProcess;

impl PciCxlType3Subsystem {
    /// Buffer-based Darwin `/dev/cxl0` `ioctl` dispatcher:
    /// - `CXL3_IOC_GET_INFO` (`0x4020_5801`, `32` bytes)
    /// - `CXL3_IOC_MBOX_PROBE` (`0xC018_5802`, `24` bytes, requires `caller_euid == 0`)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            CXL3_IOC_GET_INFO => {
                if arg_buf.len() < CXL3_INFO_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let wire = self.query_device_info_raw().encode();
                arg_buf[..CXL3_INFO_WIRE_LEN].copy_from_slice(&wire);
                Ok(CXL3_INFO_WIRE_LEN)
            }
            CXL3_IOC_MBOX_PROBE => {
                if arg_buf.len() < CXL3_MBOX_PROBE_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                if caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                let mut req = CxlMailboxProbeWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (ret_code, payload_out_len, mem_capacity_bytes) = self.submit_mbox_probe_raw(
                    caller_pid,
                    caller_euid,
                    req.opcode,
                    req.payload_in_len,
                    req.flags,
                )?;
                req.out_ret_code = ret_code;
                req.out_payload_len = payload_out_len;
                req.out_mem_capacity_bytes = mem_capacity_bytes;
                let out = req.encode();
                arg_buf[..CXL3_MBOX_PROBE_WIRE_LEN].copy_from_slice(&out);
                Ok(CXL3_MBOX_PROBE_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-aware buffer-based `ioctl` wrapper extracting `(pid, euid)` from `proc_opt`.
    pub fn ioctl_for_proc(
        &self,
        proc_opt: Option<&BsdProcess>,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let (caller_pid, caller_euid) = match proc_opt {
            Some(p) => (p.pid, p.euid.load(Ordering::Acquire)),
            None => (0, u32::MAX),
        };
        self.ioctl(caller_pid, caller_euid, cmd, arg_buf)
    }

    /// Virtual-address Darwin `/dev/cxl0` character device `ioctl` handler operating on `proc`
    /// user memory (`arg_va`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        match cmd {
            CXL3_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let mut buf = [0u8; CXL3_INFO_WIRE_LEN];
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CXL3_IOC_MBOX_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, CXL3_MBOX_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut buf = [0u8; CXL3_MBOX_PROBE_WIRE_LEN];
                buf.copy_from_slice(&raw);
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/cxl0`.
    #[inline]
    pub fn ioctl_dev_cxl0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `cxl` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_cxl(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching explicit `cxl_type3` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_cxl_type3(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Formats the human-readable `"CXL3 8086:0d93 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/cxl0`.
    pub fn format_status(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "CXL3 8086:0d93 hw_pci={} vtd_domain={} pci_bus={} iova=0x{:x} mem_mb={} lsa_kb={} serial=0x{:016x} info_queries={} mbox_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            snap.pci_bus,
            snap.dma_iova_base,
            snap.total_mem_mb,
            snap.lsa_size_kb,
            snap.serial_number,
            snap.info_queries,
            snap.mbox_probes,
        )
    }

    /// Alias matching `format_status_snapshot()` across BSD PCI character device subsystems.
    #[inline]
    pub fn format_status_snapshot(&self) -> String {
        self.format_status()
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"CXL3 8086:0d93 ...\n"`
    /// status snapshot starting at byte `offset` (`Ok(0)` at/past EOF or when `dst.is_empty()`).
    pub fn read_status_bytes(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status();
        let bytes = status.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// VFS `read_at` alias delegating directly to `read_status_bytes`.
    #[inline]
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        self.read_status_bytes(offset, dst)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), false)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciCxlType3BsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_cxl_type3() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 255]` (`kern.pci_cxl_type3_summary`) string:
    /// `hw_pci={} vtd_domain={} pci_bus={} mem_mb={} lsa_kb={} info_queries={} mbox_probes={} seqlock_seq={}`.
    pub fn format_sysctl_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_cxl_type3();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `format_summary()` across BSD `sysctl` subsystems.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Resets device presence, probe history, and telemetry counters back to initial defaults
    /// while preserving monotonic even-parity `SeqLock` updates.
    pub fn reset_for_test(&self) {
        let hw_present = has_hw_pci_cxl_type3();
        let mut m = self.meta.write();
        *m = PciCxlType3Meta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
