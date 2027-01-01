#![forbid(unsafe_code)]

//! Stage M199 (`v38.4.0`, Bicentennial Phase XL) — `/dev/em0` `ioctl` Dispatchers
//! (`EM82545_IOC_GET_INFO`, `EM82545_IOC_DMA_PROBE`), Human-Readable Status Snapshot `read`/`pread`,
//! and Lock-Free `SeqLock` `sysctl [1, 280]` (`kern.pci_e1000_82545em_summary`) Telemetry.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use super::{has_hw_pci_e1000_82545em, PciE100082545emMeta, PciE100082545emSubsystem};
use crate::errno::{BsdResult, Errno};
use crate::pci_e1000_82545em_consts::{
    Em82545DmaProbeWire, PciE100082545emBsdTelemetrySnapshot, EM82545_DMA_PROBE_WIRE_LEN,
    EM82545_INFO_WIRE_LEN, EM82545_IOC_DMA_PROBE, EM82545_IOC_GET_INFO,
};
use crate::proc::BsdProcess;

impl PciE100082545emSubsystem {
    /// Buffer-based Darwin `/dev/em0` `ioctl` dispatcher:
    /// - `EM82545_IOC_GET_INFO` (`0x4028_4501`, `40` bytes)
    /// - `EM82545_IOC_DMA_PROBE` (`0xC020_4502`, `32` bytes, requires `caller_euid == 0`)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            EM82545_IOC_GET_INFO => {
                if arg_buf.len() < EM82545_INFO_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let wire = self.query_device_info_raw().encode();
                arg_buf[..EM82545_INFO_WIRE_LEN].copy_from_slice(&wire);
                Ok(EM82545_INFO_WIRE_LEN)
            }
            EM82545_IOC_DMA_PROBE => {
                if arg_buf.len() < EM82545_DMA_PROBE_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                if caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                let mut req = Em82545DmaProbeWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (out_status, out_dma_ops_completed, out_digest_or_phy) = self
                    .submit_dma_probe_raw(
                        caller_pid,
                        caller_euid,
                        req.op,
                        req.frame_len,
                        req.probe_tag,
                    )?;
                req.out_status = out_status;
                req.out_dma_ops_completed = out_dma_ops_completed;
                req.out_digest_or_phy = out_digest_or_phy;
                let out = req.encode();
                arg_buf[..EM82545_DMA_PROBE_WIRE_LEN].copy_from_slice(&out);
                Ok(EM82545_DMA_PROBE_WIRE_LEN)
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

    /// Virtual-address Darwin `/dev/em0` character device `ioctl` handler operating on `proc`
    /// user memory (`arg_va`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        match cmd {
            EM82545_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let mut buf = [0u8; EM82545_INFO_WIRE_LEN];
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            EM82545_IOC_DMA_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, EM82545_DMA_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut buf = [0u8; EM82545_DMA_PROBE_WIRE_LEN];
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/em0`.
    #[inline]
    pub fn ioctl_dev_em0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `em` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_em(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching explicit `e1000_82545em` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_e1000_82545em(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Formats the human-readable `"EM0 8086:100f ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/em0`.
    pub fn format_status(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "EM0 8086:100f hw_pci={} vtd_domain={} pci_bus={} iova=0x{:x} bar0_len={} speed_mbps={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} info_queries={} dma_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            snap.pci_bus,
            snap.dma_iova_base,
            snap.bar0_len_bytes,
            snap.speed_mbps,
            snap.mac[0],
            snap.mac[1],
            snap.mac[2],
            snap.mac[3],
            snap.mac[4],
            snap.mac[5],
            snap.info_queries,
            snap.dma_probes,
        )
    }

    /// Alias matching `format_status_snapshot()` across BSD PCI character device subsystems.
    #[inline]
    pub fn format_status_snapshot(&self) -> String {
        self.format_status()
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"EM0 8086:100f ...\n"`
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
    pub fn telemetry_snapshot(&self) -> PciE100082545emBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_e1000_82545em() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 280]` (`kern.pci_e1000_82545em_summary`) string:
    /// `hw_pci={} vtd_domain={} pci_bus={} speed_mbps={} info_queries={} dma_probes={} seqlock_seq={}`.
    pub fn format_sysctl_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_e1000_82545em();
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

    /// Resets device presence, DMA operation counter, probe history, and telemetry counters back
    /// to initial defaults while preserving monotonic even-parity `SeqLock` updates.
    pub fn reset_for_test(&self) {
        let hw_present = has_hw_pci_e1000_82545em();
        let mut m = self.meta.write();
        *m = PciE100082545emMeta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
