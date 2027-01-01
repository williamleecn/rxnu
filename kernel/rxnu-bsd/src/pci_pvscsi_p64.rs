#![forbid(unsafe_code)]

//! `/dev/pvscsi0` Character Device `ioctl` Dispatch, Human-Readable Status `read`/`pread`,
//! and Lock-Free `SeqLock` Telemetry (`sysctl [1, 250]`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    has_hw_pci_pvscsi, PciPvscsiBsdTelemetrySnapshot, PciPvscsiMeta, PciPvscsiSubsystem,
    PvscsiRingProbeWire, PVSCSI_INFO_WIRE_LEN, PVSCSI_IOC_GET_INFO, PVSCSI_IOC_INQUIRY_PROBE,
    PVSCSI_RING_PROBE_WIRE_LEN,
};

impl PciPvscsiSubsystem {
    /// Buffer-based Darwin `/dev/pvscsi0` `ioctl` dispatcher:
    /// - `PVSCSI_IOC_GET_INFO` (`0x4018_5601`, `24` bytes)
    /// - `PVSCSI_IOC_INQUIRY_PROBE` (`0xC010_5602`, `16` bytes, requires `caller_euid == 0`)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            PVSCSI_IOC_GET_INFO => {
                if arg_buf.len() < PVSCSI_INFO_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let wire = self.query_controller_info_raw().encode();
                arg_buf[..PVSCSI_INFO_WIRE_LEN].copy_from_slice(&wire);
                Ok(PVSCSI_INFO_WIRE_LEN)
            }
            PVSCSI_IOC_INQUIRY_PROBE => {
                if arg_buf.len() < PVSCSI_RING_PROBE_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                if caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                let mut req = PvscsiRingProbeWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (host_status, xfer_bytes) = self.submit_inquiry_probe_raw(
                    caller_pid,
                    caller_euid,
                    req.cdb_opcode,
                    req.target_id,
                    req.alloc_len,
                )?;
                req.out_host_status = host_status;
                req.out_xfer_bytes = xfer_bytes;
                let out = req.encode();
                arg_buf[..PVSCSI_RING_PROBE_WIRE_LEN].copy_from_slice(&out);
                Ok(PVSCSI_RING_PROBE_WIRE_LEN)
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

    /// Virtual-address Darwin `/dev/pvscsi0` character device `ioctl` handler operating on `proc`
    /// user memory (`arg_va`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        match cmd {
            PVSCSI_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let mut buf = [0u8; PVSCSI_INFO_WIRE_LEN];
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            PVSCSI_IOC_INQUIRY_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, PVSCSI_RING_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut buf = [0u8; PVSCSI_RING_PROBE_WIRE_LEN];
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/pvscsi0`.
    #[inline]
    pub fn ioctl_dev_pvscsi0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `pvscsi` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_pvscsi(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Formats the human-readable `"PVSCSI 15ad:07c0 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/pvscsi0`.
    pub fn format_status(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "PVSCSI 15ad:07c0 hw_pci={} vtd_domain={} pci_bus={} iova=0x{:x} req_slots={} cmp_slots={} info_queries={} inquiry_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            snap.pci_bus,
            snap.dma_iova_base,
            snap.req_ring_slots,
            snap.cmp_ring_slots,
            snap.info_queries,
            snap.inquiry_probes,
        )
    }

    /// Alias matching `format_status_snapshot()` across BSD PCI character device subsystems.
    #[inline]
    pub fn format_status_snapshot(&self) -> String {
        self.format_status()
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"PVSCSI 15ad:07c0 ...\n"`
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
    pub fn telemetry_snapshot(&self) -> PciPvscsiBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_pvscsi() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 250]` (`kern.pci_pvscsi_summary`) string:
    /// `hw_pci={} vtd_domain={} pci_bus={} req_slots={} cmp_slots={} info_queries={} inquiry_probes={} seqlock_seq={}`.
    pub fn format_sysctl_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_pvscsi();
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

    /// Resets controller presence, probe history, and telemetry counters back to initial defaults
    /// while preserving monotonic even-parity `SeqLock` updates.
    pub fn reset_for_test(&self) {
        let hw_present = has_hw_pci_pvscsi();
        let mut m = self.meta.write();
        *m = PciPvscsiMeta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
