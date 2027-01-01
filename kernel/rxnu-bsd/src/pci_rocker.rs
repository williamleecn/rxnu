#![forbid(unsafe_code)]

//! Stage M164 (`v31.4.0`, Phase XXXIII) — 100% `#![forbid(unsafe_code)]` BSD `/dev/rocker0` QEMU
//! `Rocker` Hardware OF-DPA Multi-Port 10GbE OpenFlow Switch (`1b36:0006`, Intel VT-d Domain `33`,
//! `IOVA = 0x4A00_0000`) Switch Introspection & OF-DPA TLV Flow Probe Character Device Subsystem,
//! Hardware Bridge Hooks, Human-Readable Status `read`/`pread` Snapshot, and Lock-Free `SeqLock`
//! Telemetry (`sysctl [1, 245]` `kern.pci_rocker_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_rocker_consts::*;
use crate::proc::BsdProcess;

/// Hardware QEMU `Rocker` (`1b36:0006`) `(bogus_magic, switch_id, phys_ports)` switch query
/// callback registered by `rocker_boot.rs`.
pub type RockerHwInfoFn = fn() -> Option<(u32, u64, u32)>;

/// Hardware QEMU `Rocker` (`1b36:0006`) OF-DPA TLV command ring DMA probe callback taking
/// `cmd_type` and returning `Some(bogus_magic)` registered by `rocker_boot.rs`.
pub type RockerHwProbeFn = fn(u16) -> Option<u32>;

#[derive(Clone, Copy)]
struct RockerHwHooks {
    info_fn: Option<RockerHwInfoFn>,
    probe_fn: Option<RockerHwProbeFn>,
}

impl RockerHwHooks {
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

static HAS_PCI_ROCKER_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_ROCKER_HW_HOOKS: IrqRwLock<RockerHwHooks> =
    IrqRwLock::new(RockerHwHooks::empty());

/// Global static `/dev/rocker0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_ROCKER: PciRockerSubsystem = PciRockerSubsystem::new();

/// Registers live PCI `1b36:0006` (`Rocker`) switch info and VT-d Bus-Master OF-DPA TLV command
/// ring DMA probe bridge callbacks from `rocker_boot.rs`.
pub fn register_pci_rocker_hw_hooks(
    info_fn: Option<RockerHwInfoFn>,
    probe_fn: Option<RockerHwProbeFn>,
) {
    let hooks = RockerHwHooks { info_fn, probe_fn };
    let present = hooks.is_present();
    *GLOBAL_PCI_ROCKER_HW_HOOKS.write() = hooks;
    HAS_PCI_ROCKER_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCI `Rocker` (`1b36:0006`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_rocker() -> bool {
    HAS_PCI_ROCKER_HW_HOOKS.load(Ordering::Acquire)
}

struct PciRockerMeta {
    hw_attached: bool,
    last_cmd_type: u16,
    last_bogus_magic: u32,
    snap: PciRockerBsdTelemetrySnapshot,
}

impl PciRockerMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            last_cmd_type: 0,
            last_bogus_magic: ROCKER_BOGUS_MAGIC,
            snap: PciRockerBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciRockerBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/rocker0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live QEMU `Rocker` (`1b36:0006`) MMIO & Bus-Master OF-DPA TLV command ring DMA
/// bridge hooks, deterministic switch fallback, and lock-free
/// `SeqLock<PciRockerBsdTelemetrySnapshot>` telemetry.
pub struct PciRockerSubsystem {
    telemetry_seqlock: SeqLock<PciRockerBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciRockerMeta>,
}

impl Default for PciRockerSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciRockerSubsystem {
    /// Const-constructible `/dev/rocker0` subsystem initialized to QEMU `Rocker` `1b36:0006`,
    /// `bogus_magic = 0xDEAD_BABE`, `switch_id = 0x5258_4E55_0000_0033`, `phys_ports = 4`,
    /// and Intel VT-d Domain `33`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciRockerBsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciRockerMeta::new()),
        }
    }

    /// Synchronizes PCI `1b36:0006` (`Rocker`) switch presence, `BOGUS_REG` signature, 64-bit
    /// OpenFlow switch ID, physical 10GbE port count, and Intel VT-d domain (`33`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        bogus_magic: u32,
        switch_id: u64,
        phys_ports: u32,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_rocker();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.bogus_magic = if bogus_magic == 0 {
            ROCKER_BOGUS_MAGIC
        } else {
            bogus_magic
        };
        m.snap.switch_id = if switch_id == 0 {
            ROCKER_DEFAULT_SWITCH_ID
        } else {
            switch_id
        };
        m.snap.phys_ports = if phys_ports == 0 {
            ROCKER_DEFAULT_PHYS_PORTS
        } else {
            phys_ports
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            ROCKER_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `Rocker` (`1b36:0006`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_rocker()
    }

    /// Samples `(bogus_magic, switch_id, phys_ports)` via `RockerHwInfoFn` when registered,
    /// increments `info_queries` in `SeqLock`, and returns the 24-byte `RockerInfoWire`.
    pub fn query_switch_info_raw(&self) -> RockerInfoWire {
        let hooks = if HAS_PCI_ROCKER_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_ROCKER_HW_HOOKS.read()
        } else {
            RockerHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.write();
        if let Some((bogus_magic, switch_id, phys_ports)) = hw_info {
            if bogus_magic != 0 {
                m.snap.bogus_magic = bogus_magic;
            }
            if switch_id != 0 {
                m.snap.switch_id = switch_id;
            }
            if phys_ports != 0 {
                m.snap.phys_ports = phys_ports;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        let phys_ports = snap.phys_ports.min(u8::MAX as u32) as u8;
        let cmd_probes = snap.ofdpa_probes.min(u32::MAX as u64) as u32;
        RockerInfoWire::new(
            ROCKER_VENDOR_ID,
            ROCKER_DEVICE_ID,
            snap.vtd_domain,
            phys_ports,
            u8::from(snap.hw_pci),
            snap.bogus_magic,
            cmd_probes,
            snap.switch_id,
        )
    }

    /// Submits an OF-DPA TLV command ring probe (`Errno::Einval` if `cmd_type == 0`),
    /// delegating to `RockerHwProbeFn` when registered (or `bogus_magic` fallback),
    /// incrementing `ofdpa_probes` in `SeqLock`, and returning non-zero `Ok(bogus_magic)`.
    pub fn submit_ofdpa_probe_raw(&self, cmd_type: u16) -> BsdResult<u32> {
        if cmd_type == ROCKER_CMD_INVALID {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_ROCKER_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_ROCKER_HW_HOOKS.read()
        } else {
            RockerHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_magic = hooks.probe_fn.and_then(|f| f(cmd_type));

        let mut m = self.meta.write();
        if let Some(magic) = hw_magic {
            if magic != 0 {
                m.snap.bogus_magic = magic;
            }
        }
        let magic = match hw_magic {
            Some(v) if v != 0 => v,
            _ => {
                if m.snap.bogus_magic != 0 {
                    m.snap.bogus_magic
                } else {
                    ROCKER_BOGUS_MAGIC
                }
            }
        };
        m.last_cmd_type = cmd_type;
        m.last_bogus_magic = magic;
        m.snap.ofdpa_probes = m.snap.ofdpa_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(magic)
    }

    /// Returns `(last_cmd_type, last_bogus_magic)` recorded by the most recent OF-DPA TLV probe.
    #[inline]
    pub fn last_ofdpa_record(&self) -> (u16, u32) {
        let m = self.meta.read();
        (m.last_cmd_type, m.last_bogus_magic)
    }

    /// Formats the human-readable `"Rocker 1b36:0006 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/rocker0`.
    pub fn format_status_snapshot(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "Rocker 1b36:0006 hw_pci={} vtd_domain={} iova=0x{:x} ports={} magic=0x{:08x} switch_id=0x{:016x} info_queries={} ofdpa_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            ROCKER_DMA_IOVA_BASE,
            snap.phys_ports,
            snap.bogus_magic,
            snap.switch_id,
            snap.info_queries,
            snap.ofdpa_probes,
        )
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"Rocker 1b36:0006 ...\n"`
    /// status snapshot starting at byte `offset` (`Ok(0)` at/past EOF or when `dst.is_empty()`).
    pub fn read_status_bytes(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status_snapshot();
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
        (self.format_status_snapshot().len(), false)
    }

    /// Handles Darwin `/dev/rocker0` `ioctl` commands:
    /// - `ROCKER_IOC_GET_INFO` (`0x4018_5201`)
    /// - `ROCKER_IOC_OFDPA_PROBE` (`0xC008_5202`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            ROCKER_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.query_switch_info_raw().encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            ROCKER_IOC_OFDPA_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, ROCKER_OFDPA_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = RockerOfdpaProbeWire::decode(&raw).ok_or(Errno::Einval)?;
                req.out_bogus_magic = self.submit_ofdpa_probe_raw(req.cmd_type)?;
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/rocker0`.
    #[inline]
    pub fn ioctl_dev_rocker0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `rocker` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_rocker(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciRockerBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_rocker() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 245]` (`kern.pci_rocker_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> ports=<n> magic=0x<08x> switch_id=0x<016x> info_queries=<n> ofdpa_probes=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_rocker();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
