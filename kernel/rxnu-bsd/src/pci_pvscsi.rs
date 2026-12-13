#![forbid(unsafe_code)]

//! Stage M169 (`v32.4.0`, Phase XXXIV) — 100% `#![forbid(unsafe_code)]` BSD `/dev/pvscsi0` VMware
//! Paravirtual SCSI (`PVSCSI`, `15ad:07c0`, Secondary PCIe Bus `01:00.0` behind `00:1e.0`
//! `pcie-root-port`, Intel VT-d Domain `34`, `IOVA = 0x4B00_0000`) Controller Introspection & Ring
//! `INQUIRY` Probe Character Device Subsystem, Hardware Bridge Hooks, Human-Readable Status
//! `read`/`pread` Snapshot, and Lock-Free `SeqLock` Telemetry (`sysctl [1, 250]`
//! `kern.pci_pvscsi_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_pvscsi_consts::*;
use crate::proc::BsdProcess;

/// Hardware VMware `PVSCSI` (`15ad:07c0`) `(pci_bus, req_ring_slots, cmp_ring_slots, dma_iova_base)`
/// controller query callback registered by `pvscsi_boot.rs`.
pub type PvscsiHwInfoFn = fn() -> Option<(u8, u32, u32, u64)>;

/// Hardware VMware `PVSCSI` (`15ad:07c0`) request/completion ring SCSI CDB DMA probe callback
/// `(cdb_opcode, target_id, alloc_len) -> Some((host_status, xfer_bytes))` registered by
/// `pvscsi_boot.rs`.
pub type PvscsiHwProbeFn = fn(u8, u8, u32) -> Option<(u32, u32)>;

#[derive(Clone, Copy)]
struct PvscsiHwHooks {
    info_fn: Option<PvscsiHwInfoFn>,
    probe_fn: Option<PvscsiHwProbeFn>,
}

impl PvscsiHwHooks {
    const fn empty() -> Self {
        Self {
            info_fn: None,
            probe_fn: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.info_fn.is_some() || self.probe_fn.is_some()
    }
}

static GLOBAL_PCI_PVSCSI_HW_HOOKS: IrqSpinLock<PvscsiHwHooks> =
    IrqSpinLock::new(PvscsiHwHooks::empty());

/// Global static `/dev/pvscsi0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_PVSCSI: PciPvscsiSubsystem = PciPvscsiSubsystem::new();

/// Registers live PCI `15ad:07c0` (`PVSCSI`) controller info and VT-d Bus-Master ring SCSI CDB
/// DMA probe bridge callbacks from `pvscsi_boot.rs`.
pub fn register_pci_pvscsi_hw_hooks(
    info_fn: Option<PvscsiHwInfoFn>,
    probe_fn: Option<PvscsiHwProbeFn>,
) {
    *GLOBAL_PCI_PVSCSI_HW_HOOKS.lock() = PvscsiHwHooks { info_fn, probe_fn };
}

/// Returns `true` when live PCI `PVSCSI` (`15ad:07c0`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_pvscsi() -> bool {
    GLOBAL_PCI_PVSCSI_HW_HOOKS.lock().is_present()
}

struct PciPvscsiMeta {
    hw_attached: bool,
    last_caller_pid: u32,
    last_cdb_opcode: u8,
    last_target_id: u8,
    last_host_status: u32,
    last_xfer_bytes: u32,
    snap: PciPvscsiBsdTelemetrySnapshot,
}

impl PciPvscsiMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            last_caller_pid: 0,
            last_cdb_opcode: 0,
            last_target_id: 0,
            last_host_status: PVSCSI_BTSTAT_SUCCESS,
            last_xfer_bytes: 0,
            snap: PciPvscsiBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciPvscsiBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/pvscsi0` character device subsystem backed by `IrqSpinLock` writer
/// serialization, live VMware `PVSCSI` (`15ad:07c0`) secondary PCIe bus MMIO & VT-d Bus-Master
/// ring `INQUIRY` DMA bridge hooks, deterministic controller fallback, and lock-free
/// `SeqLock<PciPvscsiBsdTelemetrySnapshot>` telemetry.
pub struct PciPvscsiSubsystem {
    telemetry_seqlock: SeqLock<PciPvscsiBsdTelemetrySnapshot>,
    meta: IrqSpinLock<PciPvscsiMeta>,
}

impl Default for PciPvscsiSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciPvscsiSubsystem {
    /// Const-constructible `/dev/pvscsi0` subsystem initialized to VMware `PVSCSI` `15ad:07c0`,
    /// secondary PCIe `pci_bus = 1` (`01:00.0`), `req_ring_slots = 32`, `cmp_ring_slots = 128`,
    /// `dma_iova_base = 0x4B00_0000`, and Intel VT-d Domain `34`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciPvscsiBsdTelemetrySnapshot::initial()),
            meta: IrqSpinLock::new(PciPvscsiMeta::new()),
        }
    }

    /// Synchronizes PCI `15ad:07c0` (`PVSCSI`) presence, secondary PCIe bus number, request &
    /// completion ring slot capacities, VT-d DMA IOVA base, and Intel VT-d domain (`34`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        pci_bus: u8,
        req_ring_slots: u32,
        cmp_ring_slots: u32,
        dma_iova_base: u64,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_pvscsi();
        let mut m = self.meta.lock();
        m.hw_attached = online;
        m.snap.pci_bus = if pci_bus == 0 {
            PVSCSI_SECONDARY_BUS_DEFAULT
        } else {
            pci_bus
        };
        m.snap.req_ring_slots = if req_ring_slots == 0 {
            PVSCSI_REQ_RING_SLOTS_DEFAULT
        } else {
            req_ring_slots
        };
        m.snap.cmp_ring_slots = if cmp_ring_slots == 0 {
            PVSCSI_CMP_RING_SLOTS_DEFAULT
        } else {
            cmp_ring_slots
        };
        m.snap.dma_iova_base = if dma_iova_base == 0 {
            PVSCSI_DMA_IOVA_BASE_DEFAULT
        } else {
            dma_iova_base
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            PVSCSI_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `PVSCSI` (`15ad:07c0`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.lock().hw_attached || has_hw_pci_pvscsi()
    }

    /// Samples `(pci_bus, req_ring_slots, cmp_ring_slots, dma_iova_base)` via `PvscsiHwInfoFn`
    /// when registered, increments `info_queries` in `SeqLock`, and returns `PvscsiInfoWire`.
    pub fn query_controller_info_raw(&self) -> PvscsiInfoWire {
        let hooks = *GLOBAL_PCI_PVSCSI_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.lock();
        if let Some((pci_bus, req_ring_slots, cmp_ring_slots, dma_iova_base)) = hw_info {
            if pci_bus != 0 {
                m.snap.pci_bus = pci_bus;
            }
            if req_ring_slots != 0 {
                m.snap.req_ring_slots = req_ring_slots;
            }
            if cmp_ring_slots != 0 {
                m.snap.cmp_ring_slots = cmp_ring_slots;
            }
            if dma_iova_base != 0 {
                m.snap.dma_iova_base = dma_iova_base;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        PvscsiInfoWire::new(
            PVSCSI_BSD_VENDOR_ID,
            PVSCSI_BSD_DEVICE_ID,
            snap.vtd_domain,
            snap.pci_bus,
            u8::from(snap.hw_pci),
            snap.req_ring_slots,
            snap.cmp_ring_slots,
            snap.dma_iova_base,
        )
    }

    /// Superuser-gated (`caller_euid == 0`, else `Errno::Eperm`) `PVSCSI` ring CDB probe:
    /// validates `cdb_opcode != 0`, `target_id < 16`, and `alloc_len` in `1..=4096`
    /// (`Errno::Einval` otherwise), invokes `PvscsiHwProbeFn` when registered (or deterministic
    /// `(PVSCSI_BTSTAT_SUCCESS, alloc_len.min(PVSCSI_INQUIRY_STD_LEN))` fallback), increments
    /// `inquiry_probes`, and updates `SeqLock`.
    pub fn submit_inquiry_probe_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cdb_opcode: u8,
        target_id: u8,
        alloc_len: u32,
    ) -> BsdResult<(u32, u32)> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if cdb_opcode == 0 {
            return Err(Errno::Einval);
        }
        if target_id >= PVSCSI_MAX_TARGETS {
            return Err(Errno::Einval);
        }
        if !(PVSCSI_PROBE_MIN_ALLOC_LEN..=PVSCSI_PROBE_MAX_ALLOC_LEN).contains(&alloc_len) {
            return Err(Errno::Einval);
        }

        let hooks = *GLOBAL_PCI_PVSCSI_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let (host_status, xfer_bytes) = hooks
            .probe_fn
            .and_then(|f| f(cdb_opcode, target_id, alloc_len))
            .unwrap_or((PVSCSI_BTSTAT_SUCCESS, alloc_len.min(PVSCSI_INQUIRY_STD_LEN)));

        let mut m = self.meta.lock();
        m.last_caller_pid = caller_pid;
        m.last_cdb_opcode = cdb_opcode;
        m.last_target_id = target_id;
        m.last_host_status = host_status;
        m.last_xfer_bytes = xfer_bytes;
        m.snap.inquiry_probes = m.snap.inquiry_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok((host_status, xfer_bytes))
    }

    /// Returns `(caller_pid, cdb_opcode, target_id, host_status, xfer_bytes)` recorded by the most
    /// recent `PVSCSI` ring probe.
    #[inline]
    pub fn last_probe_record(&self) -> (u32, u8, u8, u32, u32) {
        let m = self.meta.lock();
        (
            m.last_caller_pid,
            m.last_cdb_opcode,
            m.last_target_id,
            m.last_host_status,
            m.last_xfer_bytes,
        )
    }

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
        let mut m = self.meta.lock();
        *m = PciPvscsiMeta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
