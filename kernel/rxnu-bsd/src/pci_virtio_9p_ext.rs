#![forbid(unsafe_code)]

//! Stage M204 (`v39.4.0`, Phase XLI) — `/dev/v9p0` `ioctl` Dispatchers (`V9P_IOC_GET_INFO`,
//! `V9P_IOC_RPC_PROBE`), Human-Readable Status Snapshot `read`/`pread`, and Lock-Free `SeqLock`
//! `sysctl [1, 285]` (`kern.pci_virtio_9p_summary`) Telemetry.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use super::{has_hw_pci_virtio_9p, PciVirtio9pMeta, PciVirtio9pSubsystem, Process};
use crate::errno::{BsdResult, Errno};
use crate::pci_virtio_9p_consts::{
    PciVirtio9pBsdTelemetrySnapshot, Virtio9pRpcProbeWire, V9P_INFO_WIRE_LEN, V9P_IOC_GET_INFO,
    V9P_IOC_RPC_PROBE, V9P_RPC_PROBE_WIRE_LEN,
};
use crate::proc::BsdProcess;

impl PciVirtio9pSubsystem {
    /// Buffer-based Darwin `/dev/v9p0` `ioctl` dispatcher:
    /// - `V9P_IOC_GET_INFO` (`0x4030_3901`, `48` bytes)
    /// - `V9P_IOC_RPC_PROBE` (`0xC020_3902`, `32` bytes, requires `caller_euid == 0`)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            V9P_IOC_GET_INFO => {
                if arg_buf.len() < V9P_INFO_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let wire = self.query_device_info_raw().encode();
                arg_buf[..V9P_INFO_WIRE_LEN].copy_from_slice(&wire);
                Ok(V9P_INFO_WIRE_LEN)
            }
            V9P_IOC_RPC_PROBE => {
                if arg_buf.len() < V9P_RPC_PROBE_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let mut req = Virtio9pRpcProbeWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (out_negotiated_msize, out_completed_rpcs, out_reply_digest64) = self
                    .submit_rpc_probe_raw(
                        caller_pid,
                        caller_euid,
                        req.op,
                        req.requested_msize,
                        req.probe_cookie,
                    )?;
                req.out_negotiated_msize = out_negotiated_msize;
                req.out_completed_rpcs = out_completed_rpcs;
                req.out_reply_digest64 = out_reply_digest64;
                let out = req.encode();
                arg_buf[..V9P_RPC_PROBE_WIRE_LEN].copy_from_slice(&out);
                Ok(V9P_RPC_PROBE_WIRE_LEN)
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

    /// Virtual-address Darwin `/dev/v9p0` character device `ioctl` handler operating on `proc`
    /// user memory (`arg_uptr`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_uptr: u64) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        match cmd {
            V9P_IOC_GET_INFO => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let mut buf = [0u8; V9P_INFO_WIRE_LEN];
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            V9P_IOC_RPC_PROBE => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, V9P_RPC_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut buf = [0u8; V9P_RPC_PROBE_WIRE_LEN];
                buf.copy_from_slice(&raw);
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Character device `ioctl` entry point `(cmd, arg_uptr, proc) -> BsdResult<i64>` for `/dev/v9p0`.
    #[inline]
    pub fn ioctl_dev_v9p0(&self, cmd: u64, arg_uptr: u64, proc: &Process) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_uptr)
    }

    /// Alias matching generic `v9p` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_v9p(&self, cmd: u64, arg_uptr: u64, proc: &Process) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_uptr)
    }

    /// Alias matching explicit `virtio_9p` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_virtio_9p(&self, cmd: u64, arg_uptr: u64, proc: &Process) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_uptr)
    }

    /// Formats the human-readable `"V9P0 1af4:1049 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/v9p0`.
    pub fn format_status(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "V9P0 1af4:1049 hw_pci={} vtd_domain={} pci_bus={} iova=0x{:x} bar4_len={} msize={} tag={} info_queries={} rpc_probes={} perm_denials={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            snap.pci_bus,
            snap.dma_iova_base,
            snap.bar4_len_bytes,
            snap.negotiated_msize,
            snap.mount_tag_str(),
            snap.info_queries,
            snap.rpc_probes,
            snap.perm_denials,
        )
    }

    /// Alias matching `format_status_snapshot()` across BSD PCI character device subsystems.
    #[inline]
    pub fn format_status_snapshot(&self) -> String {
        self.format_status()
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"V9P0 1af4:1049 ...\n"`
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
    pub fn telemetry_snapshot(&self) -> PciVirtio9pBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_virtio_9p() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 285]` (`kern.pci_virtio_9p_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=41 pci_bus=<bus> msize=<msize> info_queries=<N> rpc_probes=<N> seqlock_seq=<N>`.
    pub fn format_sysctl_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_virtio_9p();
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

    /// Resets device presence, RPC counter, probe history, and telemetry counters back to initial
    /// defaults while preserving monotonic even-parity `SeqLock` updates.
    pub fn reset_for_test(&self) {
        let hw_present = has_hw_pci_virtio_9p();
        let mut m = self.meta.write();
        *m = PciVirtio9pMeta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
