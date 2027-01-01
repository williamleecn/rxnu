#![forbid(unsafe_code)]

//! Stage M189 (`v36.4.0`, Phase XXXVIII) — `/dev/fxp0` `ioctl` Dispatchers (`FXP_IOC_GET_INFO`,
//! `FXP_IOC_DMA_PROBE`), Human-Readable Status Snapshot `read`/`pread`, and Lock-Free `SeqLock`
//! `sysctl [1, 270]` (`kern.pci_i82559c_summary`) Telemetry.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use super::{has_hw_pci_i82559c, PciI82559cMeta, PciI82559cSubsystem};
use crate::errno::{BsdResult, Errno};
use crate::pci_i82559c_consts::{
    I82559cDmaProbeWire, PciI82559cBsdTelemetrySnapshot, FXP_DMA_PROBE_WIRE_LEN, FXP_INFO_WIRE_LEN,
    FXP_IOC_DMA_PROBE, FXP_IOC_GET_INFO,
};
use crate::proc::BsdProcess;

impl PciI82559cSubsystem {
    /// Buffer-based Darwin `/dev/fxp0` `ioctl` dispatcher:
    /// - `FXP_IOC_GET_INFO` (`0x4020_4601`, `32` bytes)
    /// - `FXP_IOC_DMA_PROBE` (`0xC020_4602`, `32` bytes, requires `caller_euid == 0`)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            FXP_IOC_GET_INFO => {
                if arg_buf.len() < FXP_INFO_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let wire = self.query_device_info_raw().encode();
                arg_buf[..FXP_INFO_WIRE_LEN].copy_from_slice(&wire);
                Ok(FXP_INFO_WIRE_LEN)
            }
            FXP_IOC_DMA_PROBE => {
                if arg_buf.len() < FXP_DMA_PROBE_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                if caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                let mut req = I82559cDmaProbeWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (selftest_status, cu_cmds_completed, echo_cookie) = self.submit_dma_probe_raw(
                    caller_pid,
                    caller_euid,
                    req.op,
                    req.payload_len,
                    req.probe_cookie,
                )?;
                req.out_selftest_status = selftest_status;
                req.out_cu_cmds_completed = cu_cmds_completed;
                req.out_echo_cookie = echo_cookie;
                let out = req.encode();
                arg_buf[..FXP_DMA_PROBE_WIRE_LEN].copy_from_slice(&out);
                Ok(FXP_DMA_PROBE_WIRE_LEN)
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

    /// Virtual-address Darwin `/dev/fxp0` character device `ioctl` handler operating on `proc`
    /// user memory (`arg_va`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        match cmd {
            FXP_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let mut buf = [0u8; FXP_INFO_WIRE_LEN];
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            FXP_IOC_DMA_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, FXP_DMA_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut buf = [0u8; FXP_DMA_PROBE_WIRE_LEN];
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/fxp0`.
    #[inline]
    pub fn ioctl_dev_fxp0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `fxp` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_fxp(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching explicit `i82559c` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_i82559c(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Formats the human-readable `"FXP0 8086:1229 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/fxp0`.
    pub fn format_status(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "FXP0 8086:1229 hw_pci={} vtd_domain={} pci_bus={} iova=0x{:x} bar0_len={} speed_mbps={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} info_queries={} dma_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            snap.pci_bus,
            snap.dma_iova_base,
            snap.bar0_len_bytes,
            snap.link_speed_mbps,
            snap.mac_addr[0],
            snap.mac_addr[1],
            snap.mac_addr[2],
            snap.mac_addr[3],
            snap.mac_addr[4],
            snap.mac_addr[5],
            snap.info_queries,
            snap.dma_probes,
        )
    }

    /// Alias matching `format_status_snapshot()` across BSD PCI character device subsystems.
    #[inline]
    pub fn format_status_snapshot(&self) -> String {
        self.format_status()
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"FXP0 8086:1229 ...\n"`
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
    pub fn telemetry_snapshot(&self) -> PciI82559cBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_i82559c() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 270]` (`kern.pci_i82559c_summary`) string:
    /// `hw_pci={} vtd_domain={} pci_bus={} speed_mbps={} info_queries={} dma_probes={} seqlock_seq={}`.
    pub fn format_sysctl_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_i82559c();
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

    /// Resets device presence, CU command counter, probe history, and telemetry counters back to
    /// initial defaults while preserving monotonic even-parity `SeqLock` updates.
    pub fn reset_for_test(&self) {
        let hw_present = has_hw_pci_i82559c();
        let mut m = self.meta.write();
        *m = PciI82559cMeta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
