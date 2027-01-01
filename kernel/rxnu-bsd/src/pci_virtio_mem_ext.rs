#![forbid(unsafe_code)]

//! `/dev/vmem0` VFS character device `ioctl` / `read_at` / `poll_readiness` entry points
//! and lock-free `SeqLock` `sysctl kern.pci_virtio_mem_summary` (`[1, 260]`) formatters.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    has_hw_pci_virtio_mem, PciVirtioMemBsdTelemetrySnapshot, PciVirtioMemMeta,
    PciVirtioMemSubsystem, VirtioMemPlugProbeWire, VMEM_INFO_WIRE_LEN, VMEM_IOC_GET_INFO,
    VMEM_IOC_PLUG_PROBE, VMEM_PLUG_PROBE_WIRE_LEN,
};

impl PciVirtioMemSubsystem {
    /// Buffer-based Darwin `/dev/vmem0` `ioctl` dispatcher:
    /// - `VMEM_IOC_GET_INFO` (`0x4028_4D01`, `40` bytes)
    /// - `VMEM_IOC_PLUG_PROBE` (`0xC020_4D02`, `32` bytes, requires `caller_euid == 0`)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            VMEM_IOC_GET_INFO => {
                if arg_buf.len() < VMEM_INFO_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let wire = self.query_device_info_raw().encode();
                arg_buf[..VMEM_INFO_WIRE_LEN].copy_from_slice(&wire);
                Ok(VMEM_INFO_WIRE_LEN)
            }
            VMEM_IOC_PLUG_PROBE => {
                if arg_buf.len() < VMEM_PLUG_PROBE_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                if caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                let mut req = VirtioMemPlugProbeWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (resp_type, state, plugged_bytes, requested_bytes) = self
                    .submit_plug_probe_raw(
                        caller_pid,
                        caller_euid,
                        req.req_type,
                        req.nb_blocks,
                        req.block_offset_idx,
                    )?;
                req.out_resp_type = resp_type;
                req.out_state = state;
                req.out_plugged_bytes = plugged_bytes;
                req.out_requested_bytes = requested_bytes;
                let out = req.encode();
                arg_buf[..VMEM_PLUG_PROBE_WIRE_LEN].copy_from_slice(&out);
                Ok(VMEM_PLUG_PROBE_WIRE_LEN)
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

    /// Virtual-address Darwin `/dev/vmem0` character device `ioctl` handler operating on `proc`
    /// user memory (`arg_va`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        match cmd {
            VMEM_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let mut buf = [0u8; VMEM_INFO_WIRE_LEN];
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            VMEM_IOC_PLUG_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VMEM_PLUG_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut buf = [0u8; VMEM_PLUG_PROBE_WIRE_LEN];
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/vmem0`.
    #[inline]
    pub fn ioctl_dev_vmem0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `vmem` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_vmem(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching explicit `virtio_mem` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_virtio_mem(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Formats the human-readable `"VMEM 1af4:1058 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/vmem0`.
    pub fn format_status(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "VMEM 1af4:1058 hw_pci={} vtd_domain={} pci_bus={} iova=0x{:x} base_pa=0x{:x} region_mb={} block_kb={} plugged_mb={} info_queries={} plug_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            snap.pci_bus,
            snap.dma_iova_base,
            snap.region_base_pa,
            snap.region_mb(),
            snap.block_kb(),
            snap.plugged_mb,
            snap.info_queries,
            snap.plug_probes,
        )
    }

    /// Alias matching `format_status_snapshot()` across BSD PCI character device subsystems.
    #[inline]
    pub fn format_status_snapshot(&self) -> String {
        self.format_status()
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"VMEM 1af4:1058 ...\n"`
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
    pub fn telemetry_snapshot(&self) -> PciVirtioMemBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_virtio_mem() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 260]` (`kern.pci_virtio_mem_summary`) string:
    /// `hw_pci={} vtd_domain={} pci_bus={} region_mb={} block_kb={} plugged_mb={} info_queries={} plug_probes={} seqlock_seq={}`.
    pub fn format_sysctl_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_virtio_mem();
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

    /// Resets device presence, 32-bit plugged bitmap, probe history, and telemetry counters back to
    /// initial defaults while preserving monotonic even-parity `SeqLock` updates.
    pub fn reset_for_test(&self) {
        let hw_present = has_hw_pci_virtio_mem();
        let mut m = self.meta.write();
        *m = PciVirtioMemMeta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
