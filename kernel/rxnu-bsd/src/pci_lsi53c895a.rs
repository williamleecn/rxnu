#![forbid(unsafe_code)]

//! Stage M159 (`v30.4.0`, Phase XXXII) — 100% `#![forbid(unsafe_code)]` BSD `/dev/lsi0` LSI /
//! Symbios `53C895A` Ultra2 Wide SCSI HBA (`1000:0012`, Intel VT-d Domain `32`,
//! `IOVA = 0x4900_0000`) SCRIPTS SRAM & Inquiry Probe Character Device Subsystem, Hardware Bridge
//! Hooks, Human-Readable Status `read`/`pread` Snapshot, and Lock-Free `SeqLock` Telemetry
//! (`sysctl [1, 240]` `kern.pci_lsi53c895a_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_lsi53c895a_consts::*;
use crate::proc::BsdProcess;

/// Hardware LSI / Symbios `53C895A` (`1000:0012`) `(initiator_id, scratcha_sig, sram_bytes)` HBA
/// query callback registered by `lsi53c895a_boot.rs`.
pub type Lsi53cHwInfoFn = fn() -> Option<(u8, u32, u32)>;

/// Hardware LSI / Symbios `53C895A` (`1000:0012`) SCRIPTS SRAM & SCSI opcode DMA probe callback
/// taking `scsi_opcode` and returning `Some(scratcha_sig)` registered by `lsi53c895a_boot.rs`.
pub type Lsi53cHwScriptsFn = fn(u8) -> Option<u32>;

#[derive(Clone, Copy)]
struct Lsi53cHwHooks {
    info_fn: Option<Lsi53cHwInfoFn>,
    scripts_fn: Option<Lsi53cHwScriptsFn>,
}

impl Lsi53cHwHooks {
    const fn empty() -> Self {
        Self {
            info_fn: None,
            scripts_fn: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.info_fn.is_some() || self.scripts_fn.is_some()
    }
}

static HAS_PCI_LSI53C895A_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_LSI53C895A_HW_HOOKS: IrqRwLock<Lsi53cHwHooks> =
    IrqRwLock::new(Lsi53cHwHooks::empty());

/// Global static `/dev/lsi0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_LSI53C895A: PciLsi53c895aSubsystem = PciLsi53c895aSubsystem::new();

/// Registers live PCI `1000:0012` (`53C895A`) HBA info and VT-d Bus-Master SCRIPTS SRAM DMA probe
/// bridge callbacks from `lsi53c895a_boot.rs`.
pub fn register_pci_lsi53c895a_hw_hooks(
    info_fn: Option<Lsi53cHwInfoFn>,
    scripts_fn: Option<Lsi53cHwScriptsFn>,
) {
    let hooks = Lsi53cHwHooks {
        info_fn,
        scripts_fn,
    };
    let present = hooks.is_present();
    *GLOBAL_PCI_LSI53C895A_HW_HOOKS.write() = hooks;
    HAS_PCI_LSI53C895A_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCI `53C895A` (`1000:0012`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_lsi53c895a() -> bool {
    HAS_PCI_LSI53C895A_HW_HOOKS.load(Ordering::Acquire)
}

struct PciLsi53c895aMeta {
    hw_attached: bool,
    last_scsi_opcode: u8,
    last_scratcha_sig: u32,
    snap: PciLsi53c895aBsdTelemetrySnapshot,
}

impl PciLsi53c895aMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            last_scsi_opcode: 0,
            last_scratcha_sig: LSI_SCRATCHA_MAGIC,
            snap: PciLsi53c895aBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciLsi53c895aBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/lsi0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live LSI / Symbios `53C895A` (`1000:0012`) MMIO & Bus-Master SCRIPTS SRAM DMA
/// bridge hooks, deterministic Ultra2 Wide SCSI fallback, and lock-free
/// `SeqLock<PciLsi53c895aBsdTelemetrySnapshot>` telemetry.
pub struct PciLsi53c895aSubsystem {
    telemetry_seqlock: SeqLock<PciLsi53c895aBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciLsi53c895aMeta>,
}

impl Default for PciLsi53c895aSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciLsi53c895aSubsystem {
    /// Const-constructible `/dev/lsi0` subsystem initialized to LSI `1000:0012`,
    /// `initiator_id = 7`, `scratcha_sig = 0x5343_5349` (`"SCSI"`), `sram_bytes = 8192`,
    /// and Intel VT-d Domain `32`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciLsi53c895aBsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciLsi53c895aMeta::new()),
        }
    }

    /// Synchronizes PCI `1000:0012` (`53C895A`) HBA presence, Wide SCSI host initiator ID,
    /// `SCRATCHA` SCRIPTS DMA verification signature, SCRIPTS SRAM byte size, and VT-d domain (`32`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        initiator_id: u8,
        scratcha_sig: u32,
        sram_bytes: u32,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_lsi53c895a();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.initiator_id = if initiator_id == 0 {
            LSI53C_DEFAULT_INITIATOR_ID
        } else {
            initiator_id
        };
        m.snap.scratcha_sig = if scratcha_sig == 0 {
            LSI_SCRATCHA_MAGIC
        } else {
            scratcha_sig
        };
        m.snap.sram_bytes = if sram_bytes == 0 {
            LSI53C_DEFAULT_SRAM_BYTES
        } else {
            sram_bytes
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            LSI53C_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `53C895A` (`1000:0012`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_lsi53c895a()
    }

    /// Samples `(initiator_id, scratcha_sig, sram_bytes)` via `Lsi53cHwInfoFn` when registered,
    /// increments `info_queries` in `SeqLock`, and returns the 20-byte `Lsi53cInfoWire`.
    pub fn query_hba_info_raw(&self) -> Lsi53cInfoWire {
        let hooks = if HAS_PCI_LSI53C895A_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_LSI53C895A_HW_HOOKS.read()
        } else {
            Lsi53cHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.write();
        if let Some((initiator_id, scratcha_sig, sram_bytes)) = hw_info {
            if initiator_id != 0 {
                m.snap.initiator_id = initiator_id;
            }
            if scratcha_sig != 0 {
                m.snap.scratcha_sig = scratcha_sig;
            }
            if sram_bytes != 0 {
                m.snap.sram_bytes = sram_bytes;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        let scripts_probes = snap.scripts_probes.min(u32::MAX as u64) as u32;
        Lsi53cInfoWire::new(
            LSI53C_VENDOR_ID,
            LSI53C_DEVICE_ID,
            snap.vtd_domain,
            snap.initiator_id,
            u8::from(snap.hw_pci),
            snap.scratcha_sig,
            snap.sram_bytes,
            scripts_probes,
        )
    }

    /// Submits a SCRIPTS SRAM & SCSI opcode DMA probe (`Errno::Einval` if `scsi_opcode == 0xFF`),
    /// delegating to `Lsi53cHwScriptsFn` when registered (or `scratcha_sig` fallback),
    /// incrementing `scripts_probes` in `SeqLock`, and returning `Ok(scratcha_sig)`.
    pub fn submit_scripts_probe_raw(&self, scsi_opcode: u8) -> BsdResult<u32> {
        if scsi_opcode == SCSI_OP_INVALID {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_LSI53C895A_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_LSI53C895A_HW_HOOKS.read()
        } else {
            Lsi53cHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_sig = hooks.scripts_fn.and_then(|f| f(scsi_opcode));

        let mut m = self.meta.write();
        if let Some(sig) = hw_sig {
            if sig != 0 {
                m.snap.scratcha_sig = sig;
            }
        }
        let sig = hw_sig.unwrap_or(m.snap.scratcha_sig);
        m.last_scsi_opcode = scsi_opcode;
        m.last_scratcha_sig = sig;
        m.snap.scripts_probes = m.snap.scripts_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(sig)
    }

    /// Returns `(last_scsi_opcode, last_scratcha_sig)` recorded by the most recent SCRIPTS probe.
    #[inline]
    pub fn last_scripts_record(&self) -> (u8, u32) {
        let m = self.meta.read();
        (m.last_scsi_opcode, m.last_scratcha_sig)
    }

    /// Formats the human-readable `"Lsi53c895a 1000:0012 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/lsi0`.
    pub fn format_status_snapshot(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "Lsi53c895a 1000:0012 hw_pci={} vtd_domain={} iova=0x{:x} initiator_id={} scratcha=0x{:08x} sram_bytes={} info_queries={} scripts_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            LSI53C_DMA_IOVA_BASE,
            snap.initiator_id,
            snap.scratcha_sig,
            snap.sram_bytes,
            snap.info_queries,
            snap.scripts_probes,
        )
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"Lsi53c895a 1000:0012 ...\n"`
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

    /// Handles Darwin `/dev/lsi0` `ioctl` commands:
    /// - `LSI53C_IOC_GET_INFO` (`0x4014_4C01`)
    /// - `LSI53C_IOC_SCRIPTS_PROBE` (`0xC008_4C02`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            LSI53C_IOC_GET_INFO => {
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
            LSI53C_IOC_SCRIPTS_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, LSI53C_SCRIPTS_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = Lsi53cScriptsProbeWire::decode(&raw).ok_or(Errno::Einval)?;
                req.out_scratcha_sig = self.submit_scripts_probe_raw(req.scsi_opcode)?;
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/lsi0`.
    #[inline]
    pub fn ioctl_dev_lsi0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `lsi` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_lsi(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciLsi53c895aBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_lsi53c895a() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 240]` (`kern.pci_lsi53c895a_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> initiator_id=<n> scratcha=0x<08x> sram_bytes=<n> info_queries=<n> scripts_probes=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_lsi53c895a();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
