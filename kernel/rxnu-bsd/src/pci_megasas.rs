#![forbid(unsafe_code)]

//! Stage M154 (`v29.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/megasas0` LSI `MegaRAID SAS 2108`
//! (`megasas-gen2`, `1000:0079`, Intel VT-d Domain `31`, `IOVA = 0x4800_0000`) MFI Gen2 HBA
//! Introspection & DCMD Probe Character Device Subsystem, Hardware Bridge Hooks, Human-Readable
//! Status `read`/`pread` Snapshot, and Lock-Free `SeqLock` Telemetry (`sysctl [1, 235]`
//! `kern.pci_megasas_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_megasas_consts::*;
use crate::proc::BsdProcess;

/// Hardware LSI MegaRAID SAS 2108 (`1000:0079`) `(fw_state, max_cmds, max_sge)` HBA query
/// callback registered by `megasas_boot.rs`.
pub type MegasasHwInfoFn = fn() -> Option<(u32, u16, u8)>;

/// Hardware LSI MegaRAID SAS 2108 (`1000:0079`) MFI DCMD management frame probe callback
/// taking `dcmd_opcode` and returning `Some(mfi_status)` registered by `megasas_boot.rs`.
pub type MegasasHwDcmdFn = fn(u32) -> Option<u32>;

#[derive(Clone, Copy)]
struct MegasasHwHooks {
    info_fn: Option<MegasasHwInfoFn>,
    dcmd_fn: Option<MegasasHwDcmdFn>,
}

impl MegasasHwHooks {
    const fn empty() -> Self {
        Self {
            info_fn: None,
            dcmd_fn: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.info_fn.is_some() || self.dcmd_fn.is_some()
    }
}

static HAS_PCI_MEGASAS_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_MEGASAS_HW_HOOKS: IrqRwLock<MegasasHwHooks> =
    IrqRwLock::new(MegasasHwHooks::empty());

/// Global static `/dev/megasas0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_MEGASAS: PciMegasasSubsystem = PciMegasasSubsystem::new();

/// Registers live PCIe `1000:0079` (`MegaRAID SAS 2108`) HBA info and VT-d Bus-Master MFI DCMD
/// DMA probe bridge callbacks from `megasas_boot.rs`.
pub fn register_pci_megasas_hw_hooks(
    info_fn: Option<MegasasHwInfoFn>,
    dcmd_fn: Option<MegasasHwDcmdFn>,
) {
    let hooks = MegasasHwHooks { info_fn, dcmd_fn };
    let present = hooks.is_present();
    *GLOBAL_PCI_MEGASAS_HW_HOOKS.write() = hooks;
    HAS_PCI_MEGASAS_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCIe `MegaRAID SAS 2108` (`1000:0079`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_megasas() -> bool {
    HAS_PCI_MEGASAS_HW_HOOKS.load(Ordering::Acquire)
}

struct PciMegasasMeta {
    hw_attached: bool,
    last_dcmd_opcode: u32,
    last_dcmd_status: u32,
    snap: PciMegasasBsdTelemetrySnapshot,
}

impl PciMegasasMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            last_dcmd_opcode: 0,
            last_dcmd_status: MFI_STAT_OK,
            snap: PciMegasasBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciMegasasBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/megasas0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live LSI `MegaRAID SAS 2108` (`1000:0079`) MMIO & Bus-Master MFI DCMD DMA
/// bridge hooks, deterministic MFI Gen2 operational fallback, and lock-free
/// `SeqLock<PciMegasasBsdTelemetrySnapshot>` telemetry.
pub struct PciMegasasSubsystem {
    telemetry_seqlock: SeqLock<PciMegasasBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciMegasasMeta>,
}

impl Default for PciMegasasSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciMegasasSubsystem {
    /// Const-constructible `/dev/megasas0` subsystem initialized to LSI `1000:0079`,
    /// MFI operational firmware state (`0xC000_0000`), `max_cmds = 128`, `max_sge = 128`,
    /// and Intel VT-d Domain `31`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciMegasasBsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciMegasasMeta::new()),
        }
    }

    /// Synchronizes PCIe `1000:0079` (`MegaRAID SAS 2108`) HBA presence, MFI outbound firmware
    /// state word, maximum concurrent commands, maximum SGE count, and VT-d IOMMU domain (`31`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        fw_state: u32,
        max_cmds: u16,
        max_sge: u8,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_megasas();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.fw_state = if fw_state == 0 {
            MEGASAS_DEFAULT_FW_STATE
        } else {
            fw_state
        };
        m.snap.max_cmds = if max_cmds == 0 {
            MEGASAS_DEFAULT_MAX_CMDS
        } else {
            max_cmds
        };
        m.snap.max_sge = if max_sge == 0 {
            MEGASAS_DEFAULT_MAX_SGE
        } else {
            max_sge
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            MEGASAS_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `MegaRAID SAS 2108` (`1000:0079`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_megasas()
    }

    /// Samples `(fw_state, max_cmds, max_sge)` via `MegasasHwInfoFn` when registered,
    /// increments `info_queries` in `SeqLock`, and returns the 20-byte `MegasasInfoWire`.
    pub fn query_hba_info_raw(&self) -> MegasasInfoWire {
        let hooks = if HAS_PCI_MEGASAS_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_MEGASAS_HW_HOOKS.read()
        } else {
            MegasasHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.write();
        if let Some((fw_state, max_cmds, max_sge)) = hw_info {
            if fw_state != 0 {
                m.snap.fw_state = fw_state;
            }
            if max_cmds != 0 {
                m.snap.max_cmds = max_cmds;
            }
            if max_sge != 0 {
                m.snap.max_sge = max_sge;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        let dcmd_count = snap.dcmd_probes.min(u32::MAX as u64) as u32;
        MegasasInfoWire::new(
            MEGASAS_VENDOR_ID,
            MEGASAS_DEVICE_ID,
            snap.vtd_domain,
            snap.max_cmds,
            snap.max_sge,
            u8::from(snap.hw_pci),
            snap.fw_state,
            dcmd_count,
        )
    }

    /// Submits an MFI DCMD management probe (`Errno::Einval` if `dcmd_opcode == 0`), delegating
    /// to `MegasasHwDcmdFn` when registered (or `MFI_STAT_OK` fallback), incrementing
    /// `dcmd_probes` in `SeqLock`, and returning `Ok(mfi_status)`.
    pub fn submit_dcmd_probe_raw(&self, dcmd_opcode: u32) -> BsdResult<u32> {
        if dcmd_opcode == 0 {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_MEGASAS_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_MEGASAS_HW_HOOKS.read()
        } else {
            MegasasHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let status = hooks
            .dcmd_fn
            .and_then(|f| f(dcmd_opcode))
            .unwrap_or(MFI_STAT_OK);

        let mut m = self.meta.write();
        m.last_dcmd_opcode = dcmd_opcode;
        m.last_dcmd_status = status;
        m.snap.dcmd_probes = m.snap.dcmd_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(status)
    }

    /// Returns `(last_dcmd_opcode, last_dcmd_status)` recorded by the most recent DCMD probe.
    #[inline]
    pub fn last_dcmd_record(&self) -> (u32, u32) {
        let m = self.meta.read();
        (m.last_dcmd_opcode, m.last_dcmd_status)
    }

    /// Formats the human-readable `"LsiMegaSAS2108 1000:0079 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/megasas0`.
    pub fn format_status_snapshot(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "LsiMegaSAS2108 1000:0079 hw_pci={} vtd_domain={} iova=0x{:x} fw_state=0x{:08x} max_cmds={} max_sge={} info_queries={} dcmd_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            MEGASAS_DMA_IOVA_BASE,
            snap.fw_state,
            snap.max_cmds,
            snap.max_sge,
            snap.info_queries,
            snap.dcmd_probes,
        )
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"LsiMegaSAS2108 1000:0079 ...\n"`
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

    /// Handles Darwin `/dev/megasas0` `ioctl` commands:
    /// - `MEGASAS_IOC_GET_INFO` (`0x4014_4D01`)
    /// - `MEGASAS_IOC_DCMD_PROBE` (`0xC008_4D02`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            MEGASAS_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.query_hba_info_raw().encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            MEGASAS_IOC_DCMD_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, MEGASAS_DCMD_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = MegasasDcmdProbeWire::decode(&raw).ok_or(Errno::Einval)?;
                req.out_status = self.submit_dcmd_probe_raw(req.dcmd_opcode)?;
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/megasas0`.
    #[inline]
    pub fn ioctl_dev_megasas0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `megasas` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_megasas(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciMegasasBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_megasas() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 235]` (`kern.pci_megasas_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> fw_state=0x<08x> max_cmds=<n> max_sge=<n> info_queries=<n> dcmd_probes=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_megasas();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
