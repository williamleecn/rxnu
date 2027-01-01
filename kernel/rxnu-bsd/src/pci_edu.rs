#![forbid(unsafe_code)]

//! Stage M119 (`v22.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/edu0` Hardware DMA &
//! Factorial Accelerator Character Device Subsystem (`1234:11e8`, Intel VT-d Domain `24`,
//! `IOVA = 0x4100_0000`), Hardware Liveness / Factorial / Bus-Master DMA Bridge Hooks,
//! Synchronized `4 KiB` (`4096B`) Fallback SRAM Mirror, and Lock-Free `SeqLock` Telemetry
//! (`sysctl [1, 200]` `kern.pci_edu_dma_summary`).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_edu_consts::*;
use crate::proc::BsdProcess;

/// Hardware BAR0 `0x04` liveness inversion callback `input -> Some(!input)` registered by `edu_boot.rs`.
pub type EduHwLivenessFn = fn(u32) -> Option<u32>;

/// Hardware BAR0 `0x08` factorial accelerator callback `n -> Some(n!)` registered by `edu_boot.rs`.
pub type EduHwFactorialFn = fn(u32) -> Option<u32>;

/// Hardware Bus-Master VT-d DMA SRAM read callback `(offset, dst) -> Some(bytes_read)` registered by `edu_boot.rs`.
pub type EduHwDmaReadFn = fn(usize, &mut [u8]) -> Option<usize>;

/// Hardware Bus-Master VT-d DMA SRAM write callback `(offset, src) -> Some(bytes_written)` registered by `edu_boot.rs`.
pub type EduHwDmaWriteFn = fn(usize, &[u8]) -> Option<usize>;

#[derive(Clone, Copy)]
struct EduHwHooks {
    liveness: Option<EduHwLivenessFn>,
    factorial: Option<EduHwFactorialFn>,
    dma_read: Option<EduHwDmaReadFn>,
    dma_write: Option<EduHwDmaWriteFn>,
}

impl EduHwHooks {
    const fn empty() -> Self {
        Self {
            liveness: None,
            factorial: None,
            dma_read: None,
            dma_write: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.liveness.is_some()
            || self.factorial.is_some()
            || self.dma_read.is_some()
            || self.dma_write.is_some()
    }
}

static HAS_PCI_EDU_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_EDU_HW_HOOKS: IrqRwLock<EduHwHooks> =
    IrqRwLock::new(EduHwHooks::empty());

/// Global static `/dev/edu0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_EDU: PciEduSubsystem = PciEduSubsystem::new();

/// Registers live PCIe `1234:11e8` (`edu`) BAR0 liveness, factorial, and VT-d Bus-Master DMA
/// bridge callbacks from `edu_boot.rs`.
pub fn register_pci_edu_hw_hooks(
    liveness: Option<EduHwLivenessFn>,
    factorial: Option<EduHwFactorialFn>,
    dma_read: Option<EduHwDmaReadFn>,
    dma_write: Option<EduHwDmaWriteFn>,
) {
    let hooks = EduHwHooks {
        liveness,
        factorial,
        dma_read,
        dma_write,
    };
    let present = hooks.is_present();
    *GLOBAL_PCI_EDU_HW_HOOKS.write() = hooks;
    HAS_PCI_EDU_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCIe `edu` hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_edu() -> bool {
    HAS_PCI_EDU_HW_HOOKS.load(Ordering::Acquire)
}

struct PciEduMeta {
    hw_attached: bool,
    fallback_sram: Vec<u8>,
    snap: PciEduBsdTelemetrySnapshot,
}

impl PciEduMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            fallback_sram: Vec::new(),
            snap: PciEduBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciEduBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/edu0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live BAR0 & Bus-Master DMA bridge hooks, synchronized `4096B` fallback
/// SRAM mirror, and lock-free `SeqLock<PciEduBsdTelemetrySnapshot>` telemetry (`+2` per op).
pub struct PciEduSubsystem {
    telemetry_seqlock: SeqLock<PciEduBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciEduMeta>,
}

impl Default for PciEduSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciEduSubsystem {
    /// Const-constructible `/dev/edu0` subsystem initialized to VT-d Domain `24` and `4096B` SRAM.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciEduBsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciEduMeta::new()),
        }
    }

    /// Synchronizes PCIe `1234:11e8` (`edu`) controller presence, BAR0 hardware identification
    /// register (`0x010000ed`), and Intel VT-d IOMMU domain (`24`).
    pub fn attach_pci_presence(&self, online: bool, hw_ident: u32, vtd_domain: u16) {
        let hw_hook_present = has_hw_pci_edu();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.hw_ident = hw_ident;
        m.snap.vtd_domain = if vtd_domain == 0 {
            EDU_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `edu` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_edu()
    }

    /// Returns the fixed `4096`-byte on-device DMA SRAM capacity (`EDU_SRAM_BYTES`).
    #[inline]
    pub fn sram_size_bytes(&self) -> usize {
        EDU_SRAM_BYTES
    }

    /// Builds the 16-byte `EduInfoWire` descriptor for `EDU_IOC_GET_INFO` (`0x4010_4501`).
    #[inline]
    pub fn info_wire(&self) -> EduInfoWire {
        let snap = self.telemetry_snapshot();
        EduInfoWire::new(
            snap.hw_ident,
            snap.vtd_domain,
            u16::from(snap.hw_pci),
            EDU_SRAM_BYTES as u32,
            0,
        )
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (EDU_SRAM_BYTES, true)
    }

    /// Executes BAR0 `0x04` liveness inversion via `EduHwLivenessFn` when registered (falling
    /// back to `!input`), incrementing `liveness_checks` in `SeqLock`.
    pub fn check_liveness_raw(&self, input: u32) -> u32 {
        let hooks = if HAS_PCI_EDU_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_EDU_HW_HOOKS.read()
        } else {
            EduHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let inverted = hooks.liveness.and_then(|f| f(input)).unwrap_or(!input);

        let mut m = self.meta.write();
        m.snap.liveness_checks = m.snap.liveness_checks.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        inverted
    }

    /// Computes `n!` (`Einval` when `n > EDU_MAX_FACTORIAL_N`) via `EduHwFactorialFn` when
    /// registered (falling back to pure-Rust `(1..=n).product()`), incrementing `factorial_ops`
    /// in `SeqLock`.
    pub fn compute_factorial_raw(&self, n: u32) -> BsdResult<u32> {
        if n > EDU_MAX_FACTORIAL_N {
            return Err(Errno::Einval);
        }
        let hooks = if HAS_PCI_EDU_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_EDU_HW_HOOKS.read()
        } else {
            EduHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let result = hooks
            .factorial
            .and_then(|f| f(n))
            .unwrap_or_else(|| (1..=n).product());

        let mut m = self.meta.write();
        m.snap.factorial_ops = m.snap.factorial_ops.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(result)
    }

    /// Reads up to `dst.len()` bytes from the `4096B` SRAM starting at `offset` (`Ok(0)` when
    /// `dst.is_empty()` or `offset >= 4096`), delegating to `EduHwDmaReadFn` when registered
    /// (else fallback `4096B` RAM buffer) and incrementing `dma_reads` (`+1`) & `dma_bytes` (`+n`)
    /// in `SeqLock`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() || offset >= EDU_SRAM_BYTES {
            return Ok(0);
        }
        let max_take = dst.len().min(EDU_SRAM_BYTES - offset);
        let hooks = if HAS_PCI_EDU_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_EDU_HW_HOOKS.read()
        } else {
            EduHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_read = hooks
            .dma_read
            .and_then(|read_fn| read_fn(offset, &mut dst[..max_take]));

        let mut m = self.meta.write();
        let n = if let Some(hw_n) = hw_read {
            hw_n.min(max_take)
        } else {
            if m.fallback_sram.is_empty() {
                dst[..max_take].fill(0);
            } else {
                dst[..max_take].copy_from_slice(&m.fallback_sram[offset..offset + max_take]);
            }
            max_take
        };

        m.snap.dma_reads = m.snap.dma_reads.saturating_add(1);
        m.snap.dma_bytes = m.snap.dma_bytes.saturating_add(n as u64);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(n)
    }

    /// Writes `src` into the `4096B` SRAM starting at `offset` (`Enospc` if `offset >= 4096` and
    /// `!src.is_empty()`), delegating to `EduHwDmaWriteFn` when registered while mirroring into
    /// the fallback `4096B` RAM buffer, and incrementing `dma_writes` (`+1`) & `dma_bytes` (`+n`)
    /// in `SeqLock`.
    pub fn write_at(&self, offset: usize, src: &[u8]) -> BsdResult<usize> {
        if src.is_empty() {
            return Ok(0);
        }
        if offset >= EDU_SRAM_BYTES {
            return Err(Errno::Enospc);
        }

        let max_write = src.len().min(EDU_SRAM_BYTES - offset);
        let slice = &src[..max_write];
        let hooks = if HAS_PCI_EDU_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_EDU_HW_HOOKS.read()
        } else {
            EduHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let n = if let Some(write_fn) = hooks.dma_write {
            match write_fn(offset, slice) {
                Some(0) => return Err(Errno::Enospc),
                Some(written) => written.min(max_write),
                None => max_write,
            }
        } else {
            max_write
        };

        let mut m = self.meta.write();
        if m.fallback_sram.len() < EDU_SRAM_BYTES {
            m.fallback_sram.resize(EDU_SRAM_BYTES, 0);
        }
        m.fallback_sram[offset..offset + n].copy_from_slice(&slice[..n]);
        m.snap.dma_writes = m.snap.dma_writes.saturating_add(1);
        m.snap.dma_bytes = m.snap.dma_bytes.saturating_add(n as u64);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(n)
    }

    /// Handles Darwin `/dev/edu0` `ioctl` commands:
    /// - `EDU_IOC_GET_INFO` (`0x4010_4501`)
    /// - `EDU_IOC_LIVENESS` (`0xC008_4502`)
    /// - `EDU_IOC_FACTORIAL` (`0xC008_4503`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            EDU_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.info_wire().encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            EDU_IOC_LIVENESS => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, EDU_LIVENESS_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = EduLivenessWire::decode(&raw).ok_or(Errno::Einval)?;
                req.inverted = self.check_liveness_raw(req.input);
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            EDU_IOC_FACTORIAL => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, EDU_FACTORIAL_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = EduFactorialWire::decode(&raw).ok_or(Errno::Einval)?;
                req.result = self.compute_factorial_raw(req.n)?;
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/edu0`.
    #[inline]
    pub fn ioctl_dev_edu0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciEduBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_edu() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 200]` (`kern.pci_edu_dma_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> hw_ident=0x<hex> liveness_checks=<n> factorial_ops=<n> dma_reads=<n> dma_writes=<n> dma_bytes=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_edu();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
